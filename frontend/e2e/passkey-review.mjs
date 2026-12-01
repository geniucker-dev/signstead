import {apiRequest as json,checkedRequest,claimProjectInvitation,projectAdminApi,instanceNavigation} from './console-ui.mjs';
import { expect } from '@playwright/test';
import { admin, primary, secondary } from './network.mjs';

const consoleApi='/api/console';
const projectApi='/api/project';
const peerEmail='recovery-issuer@example.test';
const peerPassword='distinct recovery issuer password';
const newOwnerPassword='console recovered again for passkey test';
const recoveredMemberPassword='member recovered password for passkey test again';

async function login(page, origin, email, password) {
  await page.goto(origin+(origin===admin?'/console':'/login'));
  await page.getByLabel('Email',{exact:true}).fill(email);
  await page.getByLabel('Password',{exact:true}).fill(password);
  await page.getByRole('button',{name:'Sign in',exact:true}).click();
  await expect(page.getByRole('heading',{name:origin===admin?'Projects':email,exact:true})).toBeVisible();
}

async function issue(page,user) {
  return (await checkedRequest(page,projectAdminApi+'/recover',{user})).url;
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
    if (origin===admin) await instanceNavigation(stale).getByRole('button',{name:'Account security',exact:true}).click();
    else await stale.getByRole('link',{name:'Account security',exact:true}).click();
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

export async function exercisePasskeyReview({operator,projectAdmin,projectB,browser,email,memberPassword}) {
  const peer=await browser.newPage();
  const member=await browser.newPage();
  try {
    const workspace=projectAdminApi+'/workspace';
    const users=(await checkedRequest(projectAdmin,workspace)).members;
    const userA=users.find(user=>user.email===email).id;
    const userB=(await checkedRequest(projectB,workspace)).members.find(user=>user.email===email).id;
    const other=users.find(user=>user.email==='group-only@example.test').id;
    const added=await checkedRequest(projectAdmin,projectAdminApi+'/invite',{email:peerEmail,role:'admin'});
    await claimProjectInvitation(peer,added.url,peerPassword,{admin:true});
    const {current_account_id:id}=await checkedRequest(peer,workspace);
    const role=(role,expected_role)=>checkedRequest(projectAdmin,projectAdminApi+'/member/role',{id,role,expected_role});
    const linkA=await issue(peer,userA);
    const linkB=await issue(projectB,userB);
    const differentIssuer=await issue(projectAdmin,other);
    await role('member','admin');
    await checkLink(member,linkA,false);
    await checkLink(member,linkB,true);
    await checkLink(member,differentIssuer,true);
    await role('admin','member');
    await checkLink(member,linkA,false);

    const consoleInvite=await checkedRequest(operator,consoleApi+'/administrators/invite',{email:peerEmail});
    await peer.goto(consoleInvite.url);
    await peer.getByLabel('New password',{exact:true}).fill(peerPassword);
    await peer.getByLabel('Confirm password',{exact:true}).fill(peerPassword);
    await peer.getByRole('button',{name:'Accept administrator invitation',exact:true}).click();
    await expect(peer).toHaveURL(admin+'/console');

    const {project:idView,current_account_id:adminId}=await checkedRequest(projectAdmin,workspace);
    const recoverPath=consoleApi+'/projects/'+idView.id+'/admin-recoveries';
    const {url:compromised}=await checkedRequest(peer,recoverPath,{user:adminId});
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
    await Promise.all([peer.context().close(),member.context().close()]);
  }
}
