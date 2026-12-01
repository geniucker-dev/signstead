import { expect } from '@playwright/test';
import { admin, primary, secondary } from './network.mjs';

const consoleApi='/api/console';
const projectApi='/api/project';
const peerEmail='recovery-issuer@example.test';
const peerPassword='distinct recovery issuer password';
const newOwnerPassword='console recovered again for passkey test';
const recoveredMemberPassword='member recovered password for passkey test again';

async function json(page, path, body) {
  return page.evaluate(async ({path,body})=>{
    const base=path.startsWith('/api/console')?'/api/console':'/api/project';
    const {csrf}=await (await fetch(base+'/csrf')).json();
    const response=await fetch(path,body===undefined?{}:{method:'POST',headers:{
      'Content-Type':'application/json','X-CSRF-Token':csrf,
    },body:JSON.stringify(body)});
    return {status:response.status,body:response.status===204?null:await response.json()};
  },{path,body});
}

async function login(page, origin, email, password) {
  await page.goto(origin+(origin===admin?'/console':'/login'));
  await page.getByLabel('Email',{exact:true}).fill(email);
  await page.getByLabel('Password',{exact:true}).fill(password);
  await page.getByRole('button',{name:'Sign in',exact:true}).click();
  await expect(page.getByRole('heading',{name:origin===admin?'Projects':email,exact:true})).toBeVisible();
}

async function invite(owner, peer, {instance,projects=[],existing}) {
  const response=await json(owner,consoleApi+'/administrators/invite',{
    email:peerEmail,instance_admin:instance,project_ids:projects,
  });
  expect(response.status).toBe(200);
  await peer.goto(response.body.url);
  if (existing) {
    await peer.getByLabel('Current password',{exact:true}).fill(peerPassword);
    await peer.getByRole('button',{name:'Confirm password',exact:true}).click();
  } else {
    await peer.getByLabel('New password',{exact:true}).fill(peerPassword);
    await peer.getByLabel('Confirm password',{exact:true}).fill(peerPassword);
  }
  await peer.getByRole('button',{name:'Accept administrator invitation',exact:true}).click();
  await expect(peer.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
}

async function issue(page, project, user) {
  const result=await json(page,consoleApi+'/projects/'+project+'/recover',{user});
  expect(result.status).toBe(200);
  return result.body.url;
}

async function checkLink(page, url, accepted) {
  await page.goto(url);
  if (accepted) {
    await expect(page.getByRole('button',{name:'Reset password',exact:true})).toBeVisible();
  } else {
    await expect(page.getByRole('alert')).toContainText('expired');
    const token=new URLSearchParams(new URL(url).hash.slice(1)).get('token');
    const attempt=await json(page,projectApi+'/recover/finish',{token,password:'fixture reset should never succeed'});
    expect(attempt).toMatchObject({status:400,body:{error:'invalid_member_recovery'}});
    expect((await json(page,projectApi+'/account')).status).toBe(401);
  }
}

async function staleSecurity(browser,{origin,from,to}) {
  const context=await browser.newContext();
  try {
    const stale=await context.newPage();
    const switcher=await context.newPage();
    await login(stale,origin,...from);
    await stale.getByRole('link',{name:'Account security',exact:true}).click();
    const securityAccount=stale.locator('.page-header .page-subtitle');
    await expect(securityAccount).toContainText(from[0]);
    await stale.evaluate(()=>{
      window.registrationStarted=0;
      const create=navigator.credentials.create.bind(navigator.credentials);
      navigator.credentials.create=(...input)=>{window.registrationStarted++;return create(...input);};
    });
    if(origin===admin){
      await switcher.goto(admin+'/console');
      await switcher.getByRole('button',{name:'Sign out',exact:true}).click();
      await expect(switcher.getByRole('heading',{name:'Sign in to Signstead'})).toBeVisible();
    }
    await login(switcher,origin,...to);
    await stale.getByLabel('New passkey name').fill('Must not register on stale account');
    await stale.getByRole('button',{name:'Add passkey',exact:true}).click();
    await expect(stale.getByRole('alert')).toContainText('signed-in account changed');
    await expect(securityAccount).toContainText(to[0]);
    await expect(securityAccount).not.toContainText(from[0]);
    await expect(stale.getByRole('button',{name:'Add passkey',exact:true})).toBeDisabled();
    expect(await stale.evaluate(()=>window.registrationStarted)).toBe(0);
    await stale.getByLabel('Current password',{exact:true}).fill(to[1]);
    await stale.getByRole('button',{name:'Confirm password',exact:true}).click();
    await expect(stale.getByRole('button',{name:'Add passkey',exact:true})).toBeEnabled();
    await expect(stale.getByLabel('New passkey name')).toHaveValue('');
  } finally {
    await context.close();
  }
}

export async function exercisePasskeyReview({owner,browser,email,memberPassword}) {
  const peer=await browser.newPage();
  const member=await browser.newPage();
  try {
    await expect(owner.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
    const listing=await json(owner,consoleApi+'/projects');
    expect(listing.status).toBe(200);
    const projects=listing.body.projects;
    const personal=projects.find(item=>item.name==='Personal').id;
    const second=projects.find(item=>item.name==='Second').id;
    const target=async (project,address)=>(await json(owner,consoleApi+'/projects/'+project)).body.members.find(user=>user.email===address).id;
    const userA=await target(personal,email);
    const userB=await target(second,email);
    const other=await target(personal,'group-only@example.test');
    await invite(owner,peer,{instance:true});
    await invite(owner,peer,{instance:false,projects:[personal],existing:true});
    const id=(await json(owner,consoleApi+'/administrators')).body.users.find(user=>user.email===peerEmail).id;
    const role=async (operation,project_id)=>expect((await json(owner,consoleApi+'/administrators/'+id+'/access',{operation,project_id})).status).toBe(204);
    const linkA=await issue(peer,personal,userA);
    const linkB=await issue(peer,second,userB);
    const differentIssuer=await issue(owner,personal,other);
    await role('remove_project',personal);
    await checkLink(member,linkA,true);
    await invite(owner,peer,{instance:false,projects:[personal],existing:true});
    await role('remove_instance');
    await checkLink(member,linkA,true);
    await checkLink(member,linkB,false);
    await role('remove_project',personal);
    await checkLink(member,linkA,false);
    await invite(owner,peer,{instance:false,projects:[personal],existing:true});
    await checkLink(member,linkA,false);
    await checkLink(member,differentIssuer,true);

    const next=await issue(peer,personal,userA);
    await role('disable');
    await checkLink(member,next,false);
    await role('enable');
    await checkLink(member,next,false);
    await login(peer,admin,peerEmail,peerPassword);
    await invite(owner,peer,{instance:true,existing:true});
    const compromised=await issue(peer,personal,userA);
    const recovery=Bun.spawnSync(['script','-qec','../target/debug/signstead recovery reset-console '+peerEmail+' --revoke-passkeys','/dev/null']);
    expect(recovery.exitCode).toBe(0);
    await checkLink(member,compromised,false);
    await checkLink(member,differentIssuer,true);

    await staleSecurity(browser,{origin:primary,from:[email,recoveredMemberPassword],to:['group-only@example.test',memberPassword]});
    const resetPage=await browser.newPage();
    try {
      await resetPage.goto(recovery.stdout.toString().trim());
      await resetPage.getByLabel('New password',{exact:true}).fill(peerPassword);
      await resetPage.getByLabel('Confirm password',{exact:true}).fill(peerPassword);
      await resetPage.getByRole('button',{name:'Reset password',exact:true}).click();
      await expect(resetPage.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
    } finally {
      await resetPage.context().close();
    }
    await staleSecurity(browser,{origin:admin,from:[peerEmail,peerPassword],to:[email,newOwnerPassword]});
  } finally {
    await peer.context().close();
    await member.context().close();
  }
}
