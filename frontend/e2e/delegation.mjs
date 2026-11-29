import { expect } from '@playwright/test';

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
  if (instance) await page.getByRole('checkbox',{name:'Grant instance administrator access'}).check();
  for (const name of projects) await page.getByRole('checkbox',{name:new RegExp('^'+name+' ')}).check();
  await page.getByRole('button',{name:'Create administrator invitation'}).click();
  const dialog=page.getByRole('dialog');
  await expect(dialog).toContainText(email);
  const url=await dialog.getByLabel('Administrator invitation link').inputValue();
  await dialog.getByRole('button',{name:'Done'}).click();
  return url;
}

async function join(page, url, password) {
  await page.goto(url);
  await page.getByLabel('New password').fill(password);
  await page.getByRole('button',{name:'Accept administrator invitation'}).click();
  await expect(page.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
}

export async function exerciseDelegation({page,browser,email,memberPassword,ageRecords}) {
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
  await join(delegated,await invitation(page,'group-only@example.test',['Personal']),password);
  const directory=async admin=>(await request(admin,base+'/administrators')).body;
  const owner=(await directory(page)).users.find(u=>u.email===email);
  const delegate=(await directory(page)).users.find(u=>u.email==='group-only@example.test');
  expect(delegate.instance_admin).toBe(false);
  expect(delegate.projects).toEqual([personal]);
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
  const fresh=await browser.newPage();
  await fresh.goto(extra);
  await fresh.getByLabel('Email').fill(delegate.email);
  await fresh.getByLabel('Password').fill(password);
  await fresh.context().clearCookies({name:'__Host-signstead-csrf'});
  await fresh.getByRole('button',{name:'Sign in',exact:true}).click();
  await fresh.getByLabel('Current password').fill(password);
  await fresh.getByRole('button',{name:'Confirm password'}).click();
  await expect(fresh.getByRole('button',{name:'Accept administrator invitation'})).toBeVisible();
  ageRecords("UPDATE console_sessions SET authenticated_at=clock_timestamp()-interval '11 minutes' WHERE user_id=(SELECT id FROM console_users WHERE email='group-only@example.test')");
  await fresh.getByRole('button',{name:'Accept administrator invitation'}).click();
  await fresh.getByLabel('Current password').fill(password);
  await fresh.getByRole('button',{name:'Confirm password'}).click();
  await fresh.getByRole('button',{name:'Accept administrator invitation'}).click();
  await expect(fresh.getByRole('button',{name:'Second',exact:true})).toBeVisible();
  expect((await directory(page)).users.find(u=>u.id===delegate.id).projects.sort()).toEqual([personal,second].sort());
  const reused=await browser.newPage();
  await reused.goto(extra);
  await expect(reused.getByRole('alert')).toContainText('already used');
  await reused.context().close();

  await fresh.getByRole('button',{name:'Second',exact:true}).click();
  await fresh.getByRole('button',{name:'Groups',exact:true}).click();
  await fresh.getByLabel('Group name').first().fill('Delegated operations');
  await fresh.getByRole('button',{name:'Create group',exact:true}).click();
  await expect(fresh.getByRole('heading',{name:'Delegated operations'})).toBeVisible();
  const businessInvite=await request(fresh,base+'/projects/'+second+'/invite',{email:'invited-by-delegate@example.test'});
  expect(businessInvite.status).toBe(200);
  expect(new URL(businessInvite.body.url).host).toBe(projects.find(p=>p.id===second).host);
  await fresh.getByRole('button',{name:'Audit',exact:true}).click();
  await expect(fresh.getByText('group.created',{exact:true}).first()).toBeVisible();

  const pending=await invitation(page,delegate.email,['Personal','Second']);
  const row=page.locator('li').filter({has:page.getByRole('heading',{name:delegate.email,exact:true})});
  await row.locator('li').filter({hasText:'Personal'}).getByRole('button',{name:'Revoke project access'}).click();
  await expect(row.locator('li').filter({hasText:'Personal'})).toHaveCount(0);
  expect((await request(delegated,base+'/projects/'+personal)).status).toBe(404);
  expect((await request(delegated,base+'/projects/'+personal+'/groups',{name:'Outside scope'})).status).toBe(404);
  expect((await request(delegated,base+'/projects/'+second)).status).toBe(200);
  expect((await request(delegated,base+'/projects/'+second+'/groups',{name:'After scope change'})).status).toBe(204);
  await delegated.reload();
  await expect(delegated.getByRole('button',{name:'Second',exact:true})).toBeVisible();
  await expect(delegated.getByRole('button',{name:'Personal',exact:true})).toHaveCount(0);
  const revoked=await browser.newPage();
  await revoked.goto(pending);
  await expect(revoked.getByRole('alert')).toContainText('revoked');
  await revoked.context().close();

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

  const peer=await browser.newPage();
  await join(peer,await invitation(page,peerEmail,[],true),password);
  await expect(peer.getByRole('button',{name:'Administrators',exact:true})).toBeVisible();
  const peerID=(await directory(page)).users.find(u=>u.email===peerEmail).id;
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
  await page.getByLabel('New password').fill('recovered private administrator password');
  await page.getByRole('button',{name:'Reset password'}).click();
  await expect(page.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
  expect((await directory(page)).users.find(u=>u.email===email).id).toBe(owner.id);
  const old=await browser.newContext();
  if(oldSession) await old.addCookies([oldSession]);
  const oldPage=await old.newPage();
  await oldPage.goto(new URL('/console',recovery).href);
  await expect(oldPage.getByRole('heading',{name:'Sign in to the console'})).toBeVisible();
  await oldPage.goto(recovery);
  await expect(oldPage.getByRole('alert')).toContainText('already used');
  await old.close();

  for(const tab of [delegated,fresh,peer]) await tab.context().close();
  await page.getByRole('button',{name:'Personal',exact:true}).click();
  await expect(page.locator('.page-heading')).toContainText('Personal');
}
