import { createHash } from 'node:crypto';
import { expect } from '@playwright/test';
import {focusAndVerifyDelivery,hideUnfocusedWindow,holdConsoleCall,observeCredential,simulatedFocus,simulatedVisibility} from './console-races.mjs';

const base='/api/console';
const rolePath=(id, operation) => [base+'/administrators/'+id+'/access', operation];

async function request(page, path, body) {
  return page.evaluate(async ({path,body}) => {
    const csrf=(await (await fetch('/api/console/csrf')).json()).csrf;
    const response=await fetch(path,body === undefined ? {} : {
      method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify(body),
    });
    return {status:response.status,body:response.status===204 ? null : await response.json()};
  },{path,body});
}

async function invitation(page, email, projects, instance=false) {
  await page.getByLabel('Administrator email').fill(email);
  if (instance) await page.getByRole('radio',{name:/^Instance administrator/}).check();
  for (const name of projects) await page.getByRole('checkbox',{name:new RegExp('^'+name+' ')}).check();
  await page.getByRole('button',{name:'Create administrator invitation'}).click();
  const dialog=page.getByRole('dialog');
  await expect(dialog).toContainText(email);
  const url=await dialog.getByLabel('Administrator invitation link').inputValue();
  await dialog.getByRole('button',{name:'Done'}).click();
  return url;
}

async function pauseDeliveryReview(page,path,submit,label) {
  let posts=0;
  const onRequest=request=>{
    if(request.method()==='POST' && new URL(request.url()).pathname===path) posts++;
  };
  page.on('request',onRequest);
  await page.route('**'+path.replace(/\/invite$/,'/delivery-status'),route=>
    route.fulfill({status:503,json:{error:'server_error'}}),{times:1});
  const posted=page.waitForResponse(response=>response.request().method()==='POST' && new URL(response.url()).pathname===path);
  await page.getByRole('button',{name:submit}).click();
  const receipt=await (await posted).json();
  const dialog=page.getByRole('dialog');
  await expect(dialog.getByRole('button',{name:'Retry access check'})).toBeVisible();
  await expect(dialog.getByLabel(label)).toHaveCount(0);
  return {dialog,receipt,finish:()=>{
    page.off('request',onRequest);
    expect(posts).toBe(1);
  }};
}

async function join(page, url, password) {
  await page.goto(url);
  await page.getByLabel('New password',{exact:true}).fill(password);
  await page.getByLabel('Confirm password',{exact:true}).fill(password);
  await page.getByRole('button',{name:'Accept administrator invitation'}).click();
  await expect(page.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
}

function sessionTimes(email) {
  const pg=process.env.PG_BIN??Bun.spawnSync(['pg_config','--bindir']).stdout.toString().trim();
  const sql="SELECT authenticated_at::text || '/' || expires_at::text FROM console_sessions "+
    "WHERE user_id=(SELECT id FROM console_users WHERE email=:'email') ORDER BY digest";
  const output=Bun.spawnSync([pg+'/psql',process.env.DATABASE_URL,'-At','-v','ON_ERROR_STOP=1','-v','email='+email],{stdin:Buffer.from(sql)});
  expect(output.exitCode).toBe(0);
  return output.stdout.toString().trim().split(String.fromCharCode(10));
}

async function checkExpiredDelivery({page,browser,email,password,ageRecords,holdConsoleResponse}) {
  for(const modalAlreadyVisible of [false,true]) {
    const stale=await browser.newPage();
    await stale.goto(new URL('/console',page.url()).href);
    await stale.getByLabel('Email').fill(email);
    await stale.getByLabel('Password',{exact:true}).fill(password);
    await stale.getByRole('button',{name:'Sign in',exact:true}).click();
    await stale.getByRole('button',{name:'Personal',exact:true}).click();
    await expect(stale.locator('.page-header')).toContainText('Personal');
    const session=(await stale.context().cookies()).find(cookie=>cookie.name==='__Host-signstead-console');
    const digest=createHash('sha256').update(session.value).digest('hex');
    let pending;
    if (modalAlreadyVisible) {
      await stale.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Applications/}).click();
      pending=await holdConsoleResponse(stale,'','GET',true);
      await stale.locator('.page-header').getByRole('button',{name:'Register application',exact:true}).click();
      await stale.getByLabel('Website name').fill('Stale delivery fixture');
      await stale.getByLabel('Exact HTTPS callback URL').fill('https://website.signstead.test/auth/callback');
      await stale.getByLabel('Website login URL').fill('https://website.signstead.test/auth/login');
      await stale.getByRole('checkbox',{name:/Trust this first-party/}).check();
      await stale.getByRole('button',{name:'Register website',exact:true}).click();
      await expect(stale.getByRole('dialog')).toBeVisible();
    } else {
      await stale.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Members & invites/}).click();
      pending=await holdConsoleResponse(stale,'/invite','POST');
      await stale.getByRole('button',{name:'Invite members',exact:true}).click();
      await stale.getByLabel('Member email addresses',{exact:true}).fill('late-delivery@example.test');
      await stale.getByRole('button',{name:'Generate invitation links'}).click();
    }
    await pending.seen;
    ageRecords("UPDATE console_sessions SET expires_at=clock_timestamp()-interval '1 second' WHERE digest=decode('"+digest+"','hex')");
    await pending.release();
    await expect(stale.getByRole('heading',{name:'Sign in to Signstead'})).toBeVisible({timeout:15000});
    await expect(stale.getByRole('dialog')).toHaveCount(0);
    await stale.context().close();
  }
}

async function checkInstanceDelivery({page,browser,email,password}) {
  const stale=await (await browser.newContext()).newPage();
  const other=await stale.context().newPage();
  const home=new URL('/console',page.url()).href;
  async function signIn(tab) {
    await tab.getByLabel('Email').fill(email);
    await tab.getByLabel('Password',{exact:true}).fill(password);
    await tab.getByRole('button',{name:'Sign in',exact:true}).click();
    await expect(tab.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
  }
  const issue=async(address, scoped=true)=>{
    await stale.getByLabel('Administrator email').fill(address);
    if (scoped) await stale.getByRole('checkbox',{name:/^Personal /}).check();
    await stale.getByRole('button',{name:'Create administrator invitation'}).click();
  };
  const dialog=stale.getByRole('dialog');
  const label='Administrator invitation link';
  const status=base+'/administrators/delivery-status';
  try {
    await stale.goto(home);
    await signIn(stale);
    await stale.getByRole('button',{name:'Administrators',exact:true}).click();
    await other.goto(home);
    const old=await holdConsoleCall(stale,status);
    const sawNoOldValue=await observeCredential(stale,label);
    await issue('foreground-instance@example.test');
    const previous=await old.captured;
    expect(previous.status).toBe(200);
    await other.getByRole('button',{name:'Sign out',exact:true}).click();
    await signIn(other);
    const latest=await holdConsoleCall(stale,status);
    await stale.evaluate(()=>window.dispatchEvent(new FocusEvent('blur')));
    await simulatedFocus(stale);
    const now=await latest.captured;
    expect(now.status).toBe(200);
    expect(now.body.current_session_id).not.toBe(previous.body.current_session_id);
    await old.release();
    await expect(dialog.getByLabel(label)).toHaveCount(0);
    await sawNoOldValue();
    await latest.release();
    await expect(dialog).toHaveCount(0);
    await expect(stale.getByRole('button',{name:/^Projects(?: |$)/})).toBeEnabled();

    await stale.reload();
    await expect(stale.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
    await stale.getByRole('button',{name:'Administrators',exact:true}).click();
    const post=await holdConsoleCall(stale,base+'/administrators/invite','POST');
    await issue('discard-failed-instance@example.test',false);
    expect((await post.captured).status).toBe(400);
    await stale.getByRole('button',{name:'Discard delivery'}).click();
    await stale.getByRole('button',{name:/^Projects(?: |$)/}).click();
    await stale.getByRole('button',{name:'Administrators',exact:true}).click();
    const pendingInvite=await holdConsoleCall(stale,base+'/administrators/invite','POST');
    await issue('next-instance-delivery@example.test');
    const currentValue=(await pendingInvite.captured).body.url;
    const sawNoPendingValue=await observeCredential(stale,label);
    await hideUnfocusedWindow(stale);
    await simulatedVisibility(stale,false);
    const backgroundCheck=await holdConsoleCall(stale,status);
    await pendingInvite.release();
    expect((await backgroundCheck.captured).status).toBe(200);
    await backgroundCheck.release();
    await sawNoPendingValue();
    await focusAndVerifyDelivery(stale,status,label,currentValue,sawNoPendingValue);
    await post.release();
    await expect(dialog.getByLabel(label)).toHaveValue(currentValue);
    await dialog.getByRole('button',{name:'Done'}).click();
    await expect(stale.getByRole('button',{name:/^Projects(?: |$)/})).toBeEnabled();
  } finally { await stale.context().close(); }
}

export async function exerciseDelegation({page,browser,email,consolePassword,memberPassword,ageRecords,holdConsoleResponse}) {
  await checkExpiredDelivery({page,browser,email,password:consolePassword,ageRecords,holdConsoleResponse});
  await checkInstanceDelivery({page,browser,email,password:consolePassword});
  const password='private delegated administrator password';
  const peerEmail='instance-peer@example.test';
  const projects=(await request(page,base+'/projects')).body.projects;
  const personal=projects.find(p=>p.name==='Personal').id;
  const second=projects.find(p=>p.name==='Second').id;
  await page.getByRole('button',{name:'Administrators',exact:true}).click();

  await page.getByLabel('Administrator email').fill('group-only@example.test');
  await page.getByRole('checkbox',{name:/^Personal /}).check();
  await page.context().clearCookies({name:'__Host-signstead-csrf'});
  await page.getByRole('button',{name:'Create administrator invitation'}).click();
  await expect(page.getByRole('alert')).toContainText('Review the change and submit again');
  const stillPending=(await request(page,base+'/administrators')).body.invites;
  expect(stillPending.some(item=>item.email==='group-only@example.test')).toBe(false);
  await expect(page.getByRole('checkbox',{name:/^Personal /})).toBeChecked();

  const delegated=await browser.newPage();
  // Same address as the existing business member. The console password is independent.
  const adminDelivery=await pauseDeliveryReview(page,base+'/administrators/invite',
    'Create administrator invitation','Administrator invitation link');
  await adminDelivery.dialog.getByRole('button',{name:'Retry access check'}).click();
  const inviteLink=adminDelivery.dialog.getByLabel('Administrator invitation link');
  await expect(inviteLink).toHaveValue(adminDelivery.receipt.url);
  await adminDelivery.dialog.getByRole('button',{name:'Done'}).click();
  adminDelivery.finish();
  await join(delegated,adminDelivery.receipt.url,password);
  const directory=async admin=>(await request(admin,base+'/administrators')).body;
  const owner=(await directory(page)).users.find(u=>u.email===email);
  const delegate=(await directory(page)).users.find(u=>u.email==='group-only@example.test');
  expect(delegate.instance_admin).toBe(false);
  expect(delegate.projects).toEqual([personal]);
  expect(sessionTimes(delegate.email)).toHaveLength(1);
  expect((await request(delegated,base+'/login',{email:delegate.email,password:memberPassword})).status).toBe(401);
  await expect(delegated.getByRole('button',{name:'Personal',exact:true})).toBeVisible();
  await expect(delegated.getByRole('button',{name:'Second',exact:true})).toHaveCount(0);
  await expect(delegated.getByRole('button',{name:'Administrators',exact:true})).toHaveCount(0);
  expect((await request(delegated,base+'/administrators')).status).toBe(403);
  expect((await request(delegated,base+'/administrators/invite',{email:'blocked@example.test',instance_admin:true})).status).toBe(403);
  expect((await request(delegated,base+'/projects',{name:'Blocked',host:projects.find(p=>p.id===personal).host})).status).toBe(403);
  expect((await request(delegated,base+'/projects/'+second)).status).toBe(404);
  for (const operation of ['activate','retire']) {
    expect((await request(delegated,base+'/projects/'+personal+'/'+operation,{probe:'fixture'})).status).toBe(403);
  }

  const extra=await invitation(page,delegate.email,['Personal','Second']);
  const fresh=await (await browser.newContext()).newPage();
  await fresh.goto(extra);
  await fresh.getByLabel('Email').fill(delegate.email);
  await fresh.getByLabel('Password',{exact:true}).fill(password);
  await fresh.context().clearCookies({name:'__Host-signstead-csrf'});
  await fresh.getByRole('button',{name:'Sign in',exact:true}).click();
  await fresh.getByLabel('Current password',{exact:true}).fill(password);
  await fresh.getByRole('button',{name:'Confirm password'}).click();
  await expect(fresh.getByRole('button',{name:'Accept administrator invitation'})).toBeVisible();
  ageRecords("UPDATE console_sessions SET authenticated_at=clock_timestamp()-interval '11 minutes' WHERE user_id=(SELECT id FROM console_users WHERE email='group-only@example.test')");
  await fresh.getByRole('button',{name:'Accept administrator invitation'}).click();
  await fresh.getByLabel('Current password',{exact:true}).fill(password);
  await fresh.getByRole('button',{name:'Confirm password'}).click();
  await expect(fresh.getByRole('button',{name:'Accept administrator invitation'})).toBeVisible();
  const previous=sessionTimes(delegate.email);
  expect(previous).toHaveLength(2);
  await fresh.getByRole('button',{name:'Accept administrator invitation'}).click();
  await expect(fresh.getByRole('button',{name:'Second',exact:true})).toBeVisible();
  expect(sessionTimes(delegate.email)).toEqual(previous);
  expect((await directory(page)).users.find(u=>u.id===delegate.id).projects.sort()).toEqual([personal,second].sort());
  const reused=await browser.newPage();
  await reused.goto(extra);
  await expect(reused.getByRole('alert')).toContainText('already used');
  await reused.context().close();

  await fresh.getByRole('button',{name:'Second',exact:true}).click();
  await fresh.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Groups/}).click();
  await fresh.getByLabel('Create a group',{exact:true}).fill('Delegated operations');
  await fresh.getByRole('button',{name:'Create group',exact:true}).click();
  await expect(fresh.getByRole('heading',{name:'Delegated operations'})).toBeVisible();
  const businessInvite=await request(fresh,base+'/projects/'+second+'/invite',{email:'invited-by-delegate@example.test'});
  expect(businessInvite.status).toBe(200);
  expect(new URL(businessInvite.body.url).host).toBe(projects.find(p=>p.id===second).host);
  await fresh.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Audit log/}).click();
  await expect(fresh.getByText('group.created',{exact:true}).first()).toBeVisible();

  await fresh.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Groups/}).click();
  const group=(await request(fresh,base+'/projects/'+second)).body.groups.find(item=>item.name==='Delegated operations');
  expect((await request(fresh,base+'/projects/'+second+'/groups/'+group.id+'/delete',{})).status).toBe(204);
  const deletedGroup=fresh.getByRole('region',{name:'Delegated operations'});
  await deletedGroup.locator('summary').filter({hasText:'Rename'}).click();
  await deletedGroup.getByRole('button',{name:'Rename group'}).click();
  await expect(fresh.getByRole('alert')).toContainText('This item is unavailable');
  await expect(fresh.locator('.page-header')).toContainText('Second');

  await fresh.getByRole('combobox',{name:'Switch project'}).selectOption(personal);
  await fresh.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Groups/}).click();
  await delegated.getByRole('button',{name:/^Projects(?: |$)/}).click();
  await delegated.getByRole('button',{name:'Personal',exact:true}).click();
  await delegated.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Members & invites/}).click();
  const oldListing=await fresh.context().newPage();
  await oldListing.goto(new URL('/console',page.url()).href);
  await expect(oldListing.getByRole('button',{name:'Personal',exact:true})).toBeVisible();

  const pending=await invitation(page,delegate.email,['Personal','Second']);
  const deliveryTab=await fresh.context().newPage();
  await deliveryTab.goto(new URL('/console',page.url()).href);
  await deliveryTab.getByRole('button',{name:'Personal',exact:true}).click();
  await deliveryTab.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Members & invites/}).click();
  await deliveryTab.getByRole('button',{name:'Invite members',exact:true}).click();
  await deliveryTab.getByLabel('Member email addresses',{exact:true}).fill('retained-delivery@example.test');
  await deliveryTab.route('**'+base+'/projects/'+personal,route=>
    route.fulfill({status:503,json:{error:'server_error'}}),{times:1});
  const retained=await pauseDeliveryReview(deliveryTab,base+'/projects/'+personal+'/invite',
    'Generate invitation links','Invitation link');
  await retained.dialog.getByRole('button',{name:'Retry access check'}).click();
  await expect(retained.dialog.getByLabel('Invitation link')).toHaveValue(retained.receipt.links[0].url);
  const statusPath=base+'/projects/'+personal+'/delivery-status';
  await hideUnfocusedWindow(deliveryTab);
  await expect(retained.dialog.getByLabel('Invitation link')).toHaveCount(0);
  const sawNoRetainedValue=await observeCredential(deliveryTab,'Invitation link');
  const backgroundPoll=await holdConsoleCall(deliveryTab,statusPath);
  await simulatedVisibility(deliveryTab,false);
  expect((await backgroundPoll.captured).status).toBe(200);
  await backgroundPoll.release();
  await sawNoRetainedValue();
  await focusAndVerifyDelivery(deliveryTab,statusPath,'Invitation link',retained.receipt.links[0].url,sawNoRetainedValue);
  await retained.dialog.getByRole('button',{name:'Done'}).click();
  retained.finish();
  await deliveryTab.getByRole('button',{name:'Invite members',exact:true}).click();
  await deliveryTab.getByLabel('Member email addresses',{exact:true}).fill('revoked-delivery@example.test');
  const invitationPath=base+'/projects/'+personal+'/invite';
  const posted=deliveryTab.waitForResponse(r=>new URL(r.url()).pathname===invitationPath && r.request().method()==='POST');
  await deliveryTab.getByRole('button',{name:'Generate invitation links'}).click();
  expect((await posted).status()).toBe(200);
  const dialog=deliveryTab.getByRole('dialog');
  await expect(dialog.getByLabel('Invitation link')).toBeVisible();
  const oldPoll=await holdConsoleCall(deliveryTab,statusPath);
  expect((await oldPoll.captured).status).toBe(200);
  await hideUnfocusedWindow(deliveryTab);
  await expect(dialog.getByLabel('Invitation link')).toHaveCount(0);
  const neverRevealed=await observeCredential(deliveryTab,'Invitation link');
  const row=page.getByRole('listitem')
    .filter({has:page.getByText(delegate.email,{exact:true})})
    .filter({has:page.getByRole('button',{name:'Disable account',exact:true})});
  const personalAccess=row.getByText(/^Personal \(/);
  await personalAccess.locator('..').getByRole('button',{name:'Revoke project access'}).click();
  await expect(personalAccess).toHaveCount(0);
  const latest=await holdConsoleCall(deliveryTab,statusPath);
  const deniedDetails=await holdConsoleCall(deliveryTab,base+'/projects/'+personal);
  await simulatedVisibility(deliveryTab,false);
  expect((await latest.captured).status).toBe(404);
  expect((await deniedDetails.captured).status).toBe(404);
  await oldPoll.release();
  await expect(dialog.getByLabel('Invitation link')).toHaveCount(0);
  await neverRevealed();
  // The current details denial clears the dialog before the status GET returns.
  await deniedDetails.release();
  await expect(dialog).toHaveCount(0);
  await expect(deliveryTab.getByRole('button',{name:'Personal',exact:true})).toHaveCount(0);
  await latest.release();
  await neverRevealed();
  await deliveryTab.close();
  expect((await request(delegated,base+'/projects/'+personal)).status).toBe(404);
  expect((await request(delegated,base+'/projects/'+personal+'/groups',{name:'Outside scope'})).status).toBe(404);
  expect((await request(delegated,base+'/projects/'+second)).status).toBe(200);
  expect((await request(delegated,base+'/projects/'+second+'/groups',{name:'After scope change'})).status).toBe(204);
  await fresh.getByLabel('Create a group',{exact:true}).fill('Revoked project group');
  await fresh.getByRole('button',{name:'Create group',exact:true}).click();
  await expect(fresh.getByRole('button',{name:'Second',exact:true})).toBeVisible();
  await expect(fresh.getByRole('button',{name:'Personal',exact:true})).toHaveCount(0);
  await fresh.getByRole('button',{name:'Second',exact:true}).click();
  await expect(fresh.getByRole('combobox',{name:'Switch project'}).locator('option')).toHaveText(['Second']);
  await fresh.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Groups/}).click();
  await fresh.getByLabel('Create a group',{exact:true}).fill('Scope refresh operations');
  await fresh.getByRole('button',{name:'Create group',exact:true}).click();
  await expect(fresh.getByRole('heading',{name:'Scope refresh operations'})).toBeVisible();

  const staleScope=await holdConsoleResponse(delegated,null,'GET');
  await delegated.getByRole('button',{name:'Invite members',exact:true}).click();
  await delegated.getByLabel('Member email addresses',{exact:true}).fill('revoked-project-link@example.test');
  await delegated.getByRole('button',{name:'Generate invitation links'}).click();
  await staleScope.seen;
  try {
    await delegated.getByRole('dialog',{name:'Invite members',exact:true})
      .getByRole('button',{name:'Cancel',exact:true}).click();
    await delegated.getByRole('combobox',{name:'Switch project'}).selectOption(second);
    await expect(delegated.locator('.page-header')).toContainText('Second');
  } finally {
    await staleScope.release();
  }
  await expect(delegated.getByRole('combobox',{name:'Switch project'}).locator('option')).toHaveText(['Second']);
  await expect(delegated.getByRole('dialog')).toHaveCount(0);
  await expect(delegated.getByRole('alert')).toHaveCount(0);

  const revoked=await browser.newPage();
  await revoked.goto(pending);
  await expect(revoked.getByRole('alert')).toContainText('revoked');
  await revoked.context().close();

  const disabledScope=await holdConsoleResponse(oldListing,null,'GET',true);
  await oldListing.getByRole('button',{name:'Personal',exact:true}).click();
  await disabledScope.seen;
  try {
    expect((await request(page,...rolePath(delegate.id,{operation:'disable'}))).status).toBe(204);
  } finally {
    await disabledScope.release();
  }
  await expect(oldListing.getByRole('heading',{name:'Sign in to Signstead'})).toBeVisible();
  await expect(oldListing.getByRole('alert')).toContainText('Your session expired');
  expect((await request(page,...rolePath(delegate.id,{operation:'enable'}))).status).toBe(204);

  const manual=await invitation(page,'revoked-admin@example.test',['Second']);
  await page.locator('li').filter({hasText:'revoked-admin@example.test'}).getByRole('button',{name:'Revoke invitation'}).click();
  const expired=await invitation(page,'expired-admin@example.test',['Second']);
  ageRecords("UPDATE console_invites SET expires_at=clock_timestamp()-interval '1 minute' WHERE email='expired-admin@example.test'");
  for(const url of [manual,expired]) {
    const denied=await browser.newPage();
    await denied.goto(url);
    await expect(denied.getByRole('alert')).toContainText('expired');
    await denied.context().close();
  }

  const peer=await (await browser.newContext()).newPage();
  await join(peer,await invitation(page,peerEmail,[],true),password);
  await expect(peer.getByRole('button',{name:'Administrators',exact:true})).toBeVisible();
  const peerID=(await directory(page)).users.find(u=>u.email===peerEmail).id;
  async function acceptExisting(url) {
    await peer.goto(url);
    await peer.getByLabel('Current password',{exact:true}).fill(password);
    await peer.getByRole('button',{name:'Confirm password'}).click();
    await peer.getByRole('button',{name:'Accept administrator invitation'}).click();
    await expect(peer.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
  }
  await acceptExisting(await invitation(page,peerEmail,['Second']));
  await peer.getByRole('button',{name:'Administrators',exact:true}).click();
  await peer.locator('li').filter({has:peer.getByText(peerEmail,{exact:true})})
    .getByRole('button',{name:'Remove instance access'}).click();
  await expect(peer.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
  await expect(peer.getByRole('heading',{name:'Console accounts'})).toHaveCount(0);
  await expect(peer.getByRole('button',{name:'Second',exact:true})).toBeVisible();
  await expect(peer.getByRole('button',{name:'Personal',exact:true})).toHaveCount(0);
  await expect(peer.getByRole('alert')).toHaveCount(0);
  await acceptExisting(await invitation(page,peerEmail,[],true));
  const peerDirectory=await peer.context().newPage();
  await peerDirectory.goto(new URL('/console',page.url()).href);
  await peerDirectory.getByRole('button',{name:'Administrators',exact:true}).click();
  await expect(peerDirectory.getByRole('heading',{name:'Console accounts'})).toBeVisible();
  expect((await request(page,...rolePath(peerID,{operation:'remove_instance'}))).status).toBe(204);
  await peer.getByRole('button',{name:'Administrators',exact:true}).click();
  await expect(peer.getByRole('button',{name:'Administrators',exact:true})).toHaveCount(0);
  await expect(peer.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
  await peerDirectory.getByLabel('Administrator email').fill('after-demotion@example.test');
  await peerDirectory.getByRole('radio',{name:/^Instance administrator/}).check();
  await peerDirectory.getByRole('button',{name:'Create administrator invitation'}).click();
  await expect(peerDirectory.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
  await expect(peerDirectory.getByRole('heading',{name:'Console accounts'})).toHaveCount(0);
  await expect(peerDirectory.getByRole('button',{name:'Create administrator invitation'})).toHaveCount(0);
  await expect(peerDirectory.getByRole('button',{name:'Second',exact:true})).toBeVisible();
  await acceptExisting(await invitation(page,peerEmail,[],true));
  const pendingByOwner=await invitation(page,'issued-by-group-only@example.test',['Second']);
  await peer.getByRole('button',{name:'Administrators',exact:true}).click();
  const pendingByPeer=await invitation(peer,'issued-by-peer@example.test',['Second']);
  const attempts=await Promise.all([
    request(page,...rolePath(owner.id,{operation:'disable'})),
    request(peer,...rolePath(peerID,{operation:'disable'})),
  ]);
  expect(attempts.map(result=>result.status).sort()).toEqual([204,409]);
  expect(attempts.find(result=>result.status===409).body.error).toBe('last_instance_admin');
  const ownerDisabled=attempts[0].status===204;
  const survivor=ownerDisabled?peer:page;
  const locked=ownerDisabled?page:peer;
  expect((await request(locked,base+'/projects')).status).toBe(401);
  expect((await directory(survivor)).users.filter(u=>u.instance_admin&&!u.disabled)).toHaveLength(1);
  expect((await request(survivor,...rolePath(ownerDisabled?peerID:owner.id,{operation:'remove_instance'}))).body.error)
    .toBe('last_instance_admin');
  const orphan=await browser.newPage();
  await orphan.goto(ownerDisabled?pendingByOwner:pendingByPeer);
  await expect(orphan.getByRole('alert')).toContainText('revoked');
  await orphan.context().close();

  const oldSession=(await page.context().cookies()).find(cookie=>cookie.name==='__Host-signstead-console');
  const recover=Bun.spawnSync(['script','-qec','../target/debug/signstead recovery reset-console '+email,'/dev/null']);
  expect(recover.exitCode).toBe(0);
  const recovery=recover.stdout.toString().trim();
  expect((await request(page,base+'/projects')).status).toBe(401);
  await page.goto(recovery);
  await expect(page.getByText(email)).toBeVisible();
  await page.getByLabel('New password',{exact:true}).fill('recovered private administrator password');
  await page.getByLabel('Confirm password',{exact:true}).fill('recovered private administrator password');
  await page.getByRole('button',{name:'Reset password'}).click();
  await expect(page.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
  expect((await directory(page)).users.find(u=>u.email===email).id).toBe(owner.id);
  const old=await browser.newContext();
  if(oldSession) await old.addCookies([oldSession]);
  const oldPage=await old.newPage();
  await oldPage.goto(new URL('/console',recovery).href);
  await expect(oldPage.getByRole('heading',{name:'Sign in to Signstead'})).toBeVisible();
  await oldPage.goto(recovery);
  await expect(oldPage.getByRole('alert')).toContainText('already used');
  await old.close();

  for(const tab of [delegated,fresh,peer]) await tab.context().close();
  await page.getByRole('button',{name:'Personal',exact:true}).click();
  await expect(page.locator('.page-header')).toContainText('Personal');
}
