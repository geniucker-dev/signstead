import {apiRequest as api,checkedRequest as ok,createActiveProject,projectAdminApi,createWebsite,createResource,createMcpClient} from './console-ui.mjs';
import {test,expect} from '@playwright/test';
import {createHash} from 'node:crypto';
import {admin,primary,secondary,rp,fixtureFetch} from './network.mjs';
import {resourceURI,clientCallback} from './mcp-fixture.mjs';

const email='self-security@example.test';
const otherEmail='other-security@example.test';
const oldPassword='synthetic original password';
const projectPassword='synthetic changed project password';
const consolePassword='synthetic changed console password';
const consoleApi='/api/console';
const projectApi='/api/project';
const fixtureHeaders={'x-fixture-admin':process.env.SIGNSTEAD_TEST_FIXTURE_KEY};

function sql(statement) {
  const result=Bun.spawnSync([process.env.PG_BIN+'/psql',process.env.DATABASE_URL,'-XqAt','-v','ON_ERROR_STOP=1','-c',statement]);
  expect(result.exitCode,result.stderr.toString()).toBe(0);
  return result.stdout.toString().trim();
}

async function signIn(page,origin,recipient,password) {
  await page.goto(origin+(origin===admin?'/console':'/login'));
  await page.getByLabel('Email',{exact:true}).fill(recipient);
  await page.getByLabel('Password',{exact:true}).fill(password);
  await page.getByRole('button',{name:'Sign in',exact:true}).click();
  if (origin===admin) await expect(page.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
  else await expect(page).toHaveURL(origin+'/account');
}

async function enroll(page,name) {
  await page.addInitScript(()=>{ PublicKeyCredential.isConditionalMediationAvailable=async()=>false; });
  const cdp=await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',ctap2Version:'ctap2_1',
    transport:'internal',hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
  await page.getByLabel('New passkey name').fill(name);
  await page.getByRole('button',{name:'Add passkey',exact:true}).click();
  await expect(page.getByText(name,{exact:true})).toBeVisible();
}

async function accept(operator,target,recipient) {
  const {url}=await ok(operator,projectAdminApi+'/invite',{email:recipient});
  await target.goto(url);
  await target.getByLabel('New password',{exact:true}).fill(oldPassword);
  await target.getByLabel('Confirm password',{exact:true}).fill(oldPassword);
  await target.getByRole('button',{name:'Accept invitation',exact:true}).click();
  await expect(target).toHaveURL(new URL(url).origin+'/account');
  return ok(target,projectApi+'/account');
}

const proof=snapshot=>({account_id:snapshot.account.id,current_session_id:snapshot.sessions.find(row=>row.current).id});
async function fillNew(page,password) {
  await page.getByLabel('New password',{exact:true}).fill(password);
  await page.getByLabel('Confirm new password',{exact:true}).fill(password);
}

async function exerciseProjectCsrf({projectAdmin,browser,first}) {
  const context=await browser.newContext();
  const target=await context.newPage();
  const refreshed=target.getByRole('alert').filter({hasText:'This form was refreshed'});
  const clearCsrf=()=>context.clearCookies({name:'__Host-signstead-csrf'});
  const recipient='csrf-invite@example.test';
  const recoveryPassword='synthetic password after CSRF recovery';
  const posts=(tab,endpoint)=>{
    const statuses=[];
    tab.on('response',response=>{
      if(new URL(response.url()).pathname===projectApi+endpoint && response.request().method()==='POST'){
        statuses.push(response.status());
      }
    });
    return statuses;
  };
  async function openWithStalePreview(url,endpoint) {
    await clearCsrf();
    const statuses=posts(target,endpoint);
    await target.route('**/api/project/csrf',async route=>{
      // A second real CSRF context changes the cookie between initialization
      // and the preview's POST, while the form retains the first response body.
      const original=await fixtureFetch(primary+projectApi+'/csrf');
      const other=await fixtureFetch(primary+projectApi+'/csrf');
      await route.fulfill({status:original.status,contentType:'application/json',
        headers:{'set-cookie':other.headers.get('set-cookie')},body:await original.text()});
    },{times:1});
    await target.goto(url);
    await expect.poll(()=>statuses).toEqual([403,200]);
    expect(new URL(target.url()).hash).toBe('');
  }
  async function retryExplicitly(password,label,endpoint) {
    const statuses=posts(target,endpoint);
    const field=target.getByLabel('New password',{exact:true});
    await field.fill(password);
    await target.getByLabel(label==='Reset password'?'Confirm new password':'Confirm password',{exact:true}).fill(password);
    await clearCsrf();
    await target.getByRole('button',{name:label,exact:true}).click();
    await expect(refreshed).toBeVisible();
    expect(statuses).toEqual([403]);
    await expect(field).toHaveValue(password);
    expect(new URL(target.url()).hash).toBe('');
    await target.getByRole('button',{name:label,exact:true}).click();
    await expect(target).toHaveURL(primary+'/account');
    expect(statuses).toEqual([403,204]);
  }
  try {
    const invitation=await ok(projectAdmin,projectAdminApi+'/invite',{email:recipient});
    await openWithStalePreview(invitation.url,'/invite');
    await retryExplicitly(oldPassword,'Accept invitation','/invite/accept');
    expect((await ok(target,projectApi+'/account')).email).toBe(recipient);

    const recovery=await ok(projectAdmin,projectAdminApi+'/recover',{user:first.id});
    await openWithStalePreview(recovery.url,'/recover');
    await retryExplicitly(recoveryPassword,'Reset password','/recover/finish');
    expect((await ok(target,projectApi+'/account')).id).toBe(first.id);
    await target.goto(recovery.url);
    await expect(target.getByRole('alert')).toContainText('This password recovery link expired or was already used.');
    await expect(target.getByRole('button',{name:'Reset password',exact:true})).toHaveCount(0);

    await target.goto(primary+'/login');
    await target.getByLabel('Email',{exact:true}).fill(email);
    await target.getByLabel('Password',{exact:true}).fill(recoveryPassword);
    const statuses=posts(target,'/login');
    await clearCsrf();
    const other=await context.newPage();
    await signIn(other,primary,otherEmail,oldPassword);
    await target.getByRole('button',{name:'Sign in',exact:true}).click();
    await expect(refreshed).toBeVisible();
    expect(statuses).toEqual([403]);
    expect((await ok(other,projectApi+'/account')).email).toBe(otherEmail);
    await expect(target.getByLabel('Email',{exact:true})).toHaveValue(email);
    await expect(target.getByLabel('Password',{exact:true})).toHaveValue(recoveryPassword);
    await target.getByRole('button',{name:'Sign in',exact:true}).click();
    await expect(target).toHaveURL(primary+'/account');
    expect(statuses).toEqual([403,204]);
    expect((await ok(other,projectApi+'/account')).id).toBe(first.id);
  } finally {
    await context.close();
  }
}

test('personal session management and password changes preserve account and project boundaries',async({page,browser})=>{
  test.setTimeout(180_000);
  page.setDefaultTimeout(15_000);
  await page.goto(process.env.SIGNSTEAD_TEST_CLAIM);
  await page.getByLabel('Administrator email',{exact:true}).fill(email);
  await page.getByLabel('Password',{exact:true}).fill(oldPassword);
  await page.getByLabel('Confirm password',{exact:true}).fill(oldPassword);
  await page.getByRole('button',{name:'Claim instance & create administrator'}).click();
  await expect(page.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
  const projectAdmin=await browser.newPage();
  await createActiveProject(page,'Security A',primary,{email:'primary-admin@example.test',password:oldPassword,administrator:projectAdmin});
  const secondaryAdmin=await browser.newPage();
  await createActiveProject(page,'Security B',secondary,{email:'secondary-admin@example.test',password:oldPassword,administrator:secondaryAdmin});
  const member=await page.context().newPage();
  const secondaryMember=await page.context().newPage();
  const remote=await browser.newPage();
  const swapContext=await browser.newContext();
  const swap=await swapContext.newPage();
  const switchTab=await swapContext.newPage();
  for(const current of [member,secondaryMember,remote,swap,switchTab]) current.setDefaultTimeout(15_000);
  try {
    const first=await accept(projectAdmin,member,email);
    const second=await accept(secondaryAdmin,secondaryMember,email);
    const other=await accept(projectAdmin,swap,otherEmail);
    await member.goto(primary+'/account/security');
    await expect(member.getByRole('button',{name:'Add passkey',exact:true})).toBeVisible();
    await member.evaluate(()=>{location.hash='token=security-regression';});
    await expect(member).toHaveURL(primary+'/account/security');
    await enroll(member,'Project security key');
    await page.goto(admin+'/console/security');
    await enroll(page,'Console security key');

    // Recreate the v16 session schema with these still-live cookies, and let
    // the normal startup perform the actual SQLx migration.
    sql('ALTER TABLE console_sessions DROP COLUMN id; ALTER TABLE project_sessions DROP COLUMN id; DELETE FROM _sqlx_migrations WHERE version=17');
    expect((await fixtureFetch(rp+'/fixture/restart?keep-hosts=1',{method:'POST',headers:fixtureHeaders})).status).toBe(200);
    expect((await ok(member,projectApi+'/account')).id).toBe(first.id);
    expect((await ok(secondaryMember,projectApi+'/account')).id).toBe(second.id);
    const consoleOwner=(await ok(page,consoleApi+'/passkeys')).account.id;
    sql(`INSERT INTO project_sessions(project_id,user_id,digest,last_seen)
      SELECT project_id,id,decode(repeat('a1',32),'hex'),clock_timestamp()-interval '8 days'
      FROM project_users WHERE id='${first.id}';
      INSERT INTO console_sessions(user_id,digest,expires_at)
      VALUES ('${consoleOwner}',decode(repeat('a2',32),'hex'),clock_timestamp()-interval '1 second')`);
    expect((await ok(page,consoleApi+'/passkeys')).sessions).toHaveLength(1);

    await signIn(remote,primary,email,oldPassword);
    await remote.goto(primary+'/account/security');
    await member.reload();
    const memberSnapshot=await ok(member,projectApi+'/passkeys');
    const remoteSnapshot=await ok(remote,projectApi+'/passkeys');
    const foreignSnapshot=await ok(swap,projectApi+'/passkeys');
    const secondarySnapshot=await ok(secondaryMember,projectApi+'/passkeys');
    expect(memberSnapshot.sessions).toHaveLength(2);
    expect(remoteSnapshot.sessions).toHaveLength(2);
    expect(proof(memberSnapshot).current_session_id).not.toBe(proof(remoteSnapshot).current_session_id);
    const cookie=(await member.context().cookies(primary)).find(value=>value.name==='__Host-signstead-project');
    const publicState=JSON.stringify(memberSnapshot);
    expect(publicState.includes(cookie.value)).toBe(false);
    expect(publicState.includes(createHash('sha256').update(cookie.value).digest('hex'))).toBe(false);
    for(const snapshot of [foreignSnapshot,secondarySnapshot]){
      const id=proof(snapshot).current_session_id;
      expect(memberSnapshot.sessions.some(row=>row.id===id)).toBe(false);
      await ok(member,projectApi+'/sessions/revoke',{...proof(memberSnapshot),id});
    }
    expect((await ok(swap,projectApi+'/account')).id).toBe(other.id);
    expect((await ok(secondaryMember,projectApi+'/account')).id).toBe(second.id);

    const website=await createWebsite(projectAdmin,{name:'Security test website',trusted:true,
      login_uri:rp+'/auth/login',redirect_uri:rp+'/auth/callback'});
    await ok(projectAdmin,projectAdminApi+'/grant',{client_id:website.id,user_id:first.id,allow:true});
    expect((await fixtureFetch(rp+'/fixture/config',{method:'POST',headers:fixtureHeaders,
      body:JSON.stringify({issuer:primary,client:website.id,secret:website.secret})})).status).toBe(200);
    await remote.goto(rp+'/auth/login');
    await expect(remote).toHaveURL(rp+'/');
    const site=await ok(remote,rp+'/');
    const oldTokens=await (await fixtureFetch(rp+'/fixture/tokens?issuer='+encodeURIComponent(primary),{headers:fixtureHeaders})).json();
    await expect(member.getByText('This session',{exact:true})).toHaveCount(1);
    await member.getByRole('button',{name:'End this session',exact:true}).click();
    await expect(member.getByRole('button',{name:'End this session',exact:true})).toHaveCount(0);
    expect((await ok(remote,rp+'/')).id).toBe(site.id);
    expect((await fixtureFetch(primary+'/oauth/userinfo',{headers:{authorization:'Bearer '+oldTokens.access}})).status).toBe(401);
    await remote.goto(primary+'/login');
    expect((await api(remote,projectApi+'/account')).status).toBe(401);
    await ok(remote,projectApi+'/login',{email,password:oldPassword});

    // Keep a confirmation form open while a second tab switches accounts.
    await signIn(swap,primary,email,oldPassword);
    await swap.goto(primary+'/account/security');
    const stale=proof(await ok(swap,projectApi+'/passkeys'));
    sql(`UPDATE project_sessions SET authenticated_at=clock_timestamp()-interval '11 minutes' WHERE id='${stale.current_session_id}'`);
    await fillNew(swap,'synthetic stale replacement password');
    await swap.getByRole('button',{name:'Change password',exact:true}).click();
    await expect(swap.getByRole('heading',{name:'Confirm your identity',exact:true})).toBeVisible();
    await signIn(switchTab,primary,otherEmail,oldPassword);
    await swap.getByLabel('Current password',{exact:true}).fill(oldPassword);
    await swap.getByRole('button',{name:'Confirm password',exact:true}).click();
    await expect(swap.getByRole('alert')).toContainText('The signed-in account changed');
    await expect(swap.getByLabel('New password',{exact:true})).toHaveValue('');
    expect((await api(swap,projectApi+'/password',{...stale,password:projectPassword})).status).toBe(409);
    expect((await ok(swap,projectApi+'/account')).id).toBe(other.id);

    const resource=await createResource(projectAdmin,{name:'Security test resource',uri:resourceURI,
      scopes:[{scope:'sample.read',description:'Read a synthetic sample'}]});
    const mcp=await createMcpClient(projectAdmin,resource,{name:'Security test client',resource:resource.id,redirect_uri:clientCallback,
      scopes:['sample.read'],allow_offline:true});
    await ok(projectAdmin,projectAdminApi+'/mcp/access',{resource:resource.id,scope:'sample.read',kind:'member',subject:first.id,allow:true});
    expect((await fixtureFetch(rp+'/fixture/mcp/config',{method:'POST',headers:fixtureHeaders,body:JSON.stringify({
      issuer:primary,uri:resourceURI,owner:first.id,resourceID:resource.id,resourceSecret:resource.secret,clientID:mcp.id,
      clientSecret:mcp.secret,token_auth_method:'client_secret_basic',
    })})).status).toBe(204);
    await remote.goto(rp+'/mcp-client/connect?offline=1');
    await remote.getByRole('checkbox',{name:/use the listed permissions after I leave/i}).check();
    await remote.getByRole('button',{name:'Allow connection',exact:true}).click();
    await expect(remote).toHaveURL(rp+'/mcp-client');
    await expect(remote.locator('body')).toContainText('"offline":true');
    const refreshMcp=()=>remote.evaluate(async()=>{
      const response=await fetch('/mcp-client/refresh',{method:'POST'});
      return {status:response.status,body:await response.json()};
    });
    expect((await refreshMcp()).status).toBe(200);
    expect((await api(remote,rp+'/mcp-client/call')).status).toBe(200);

    const recovery=await ok(projectAdmin,projectAdminApi+'/recover',{user:first.id});
    const mainProof=proof(await ok(member,projectApi+'/passkeys'));
    expect((await api(member,projectApi+'/password',{...mainProof,password:oldPassword})).body.error).toBe('password_unchanged');
    sql(`UPDATE project_sessions SET authenticated_at=clock_timestamp()-interval '11 minutes' WHERE id='${mainProof.current_session_id}'`);
    await fillNew(member,projectPassword);
    await member.getByRole('button',{name:'Change password',exact:true}).click();
    await expect(member.getByText('Identity confirmed. Retry the change.',{exact:true})).toBeVisible();
    await expect(member.getByRole('alert').filter({hasText:'Confirm your password, then retry'})).toHaveCount(0);
    await member.getByRole('button',{name:'Change password',exact:true}).click();
    await expect(member).toHaveURL(primary+'/login');
    expect((await api(remote,rp+'/mcp-client/call')).status).toBe(401);
    expect(await refreshMcp()).toMatchObject({status:400,body:{error:'invalid_grant'}});
    await remote.goto(primary+'/login');
    expect((await api(remote,projectApi+'/account')).status).toBe(401);
    expect((await api(member,projectApi+'/login',{email,password:oldPassword})).status).toBe(401);
    const recoveryToken=new URLSearchParams(new URL(recovery.url).hash.slice(1)).get('token');
    expect((await api(member,projectApi+'/recover',{token:recoveryToken})).status).toBe(400);
    await ok(member,projectApi+'/login',{email,password:projectPassword});
    expect((await ok(member,projectApi+'/account')).id).toBe(first.id);
    await member.goto(primary+'/account/security');
    await member.getByRole('button',{name:'Sign out of this session',exact:true}).click();
    await expect(member).toHaveURL(primary+'/login');
    await member.getByRole('button',{name:'Sign in with a passkey',exact:true}).click();
    await expect(member).toHaveURL(primary+'/account');
    expect((await ok(member,projectApi+'/account')).id).toBe(first.id);
    expect((await ok(secondaryMember,projectApi+'/account')).id).toBe(second.id);
    expect((await ok(swap,projectApi+'/account')).id).toBe(other.id);
    await remote.goto(rp+'/');
    expect((await ok(remote,rp+'/')).id).toBe(site.id);

    // Keep the security card's passkey list stale while another tab removes the last key.
    await member.goto(primary+'/account/security');
    await expect(member.getByText('Project security key',{exact:true})).toBeVisible();
    const removalTab=await member.context().newPage();
    try {
      await removalTab.goto(primary+'/account/security');
      const snapshot=await ok(removalTab,projectApi+'/passkeys');
      expect(snapshot.keys).toHaveLength(1);
      await ok(removalTab,projectApi+'/passkeys/change',{id:snapshot.keys[0].id,...proof(snapshot)});
      sql(`UPDATE project_sessions SET authenticated_at=clock_timestamp()-interval '11 minutes'
        WHERE id='${proof(snapshot).current_session_id}'`);
    } finally {
      await removalTab.close();
    }
    await expect(member.getByText('Project security key',{exact:true})).toBeVisible();
    await fillNew(member,'synthetic stale passkey replacement password');
    const missing=member.waitForResponse(response=>
      new URL(response.url()).pathname===projectApi+'/passkeys/assert/start' && response.status()===400);
    await member.getByRole('button',{name:'Change password',exact:true}).click();
    expect(await (await missing).json()).toMatchObject({error:'passkey_missing'});
    await expect(member.getByRole('heading',{name:'Confirm your identity',exact:true})).toBeVisible();
    await expect(member.getByText('No passkeys registered yet',{exact:false})).toBeVisible();
    await expect(member.getByRole('button',{name:/confirm with a passkey|waiting for passkey/i})).toHaveCount(0);
    await expect(member.getByRole('alert')).toHaveCount(0);
    await member.getByLabel('Current password',{exact:true}).fill(projectPassword);
    await member.getByRole('button',{name:'Confirm password',exact:true}).click();
    await expect(member.getByText('Identity confirmed. Retry the change.',{exact:true})).toBeVisible();

    await signIn(remote,admin,email,oldPassword);
    await page.reload();
    await expect(page.getByText('This session',{exact:true})).toBeVisible();
    await page.getByRole('button',{name:'End this session',exact:true}).click();
    await expect(page.getByRole('button',{name:'End this session',exact:true})).toHaveCount(0);
    expect((await api(remote,consoleApi+'/projects')).status).toBe(401);
    await ok(remote,consoleApi+'/login',{email,password:oldPassword});
    const consoleProof=proof(await ok(page,consoleApi+'/passkeys'));
    sql(`UPDATE console_sessions SET authenticated_at=clock_timestamp()-interval '11 minutes' WHERE id='${consoleProof.current_session_id}'`);
    expect((await api(page,consoleApi+'/password',{...consoleProof,password:consolePassword})).body.error).toBe('recent_login_required');
    await ok(page,consoleApi+'/reauthenticate',{account_id:consoleOwner,password:oldPassword});
    const both=await Promise.all([1,2].map(()=>api(page,consoleApi+'/password',{...consoleProof,password:consolePassword})));
    expect(both.map(response=>response.status).sort()).toEqual([204,401]);
    expect((await api(remote,consoleApi+'/projects')).status).toBe(401);
    expect((await api(page,consoleApi+'/login',{email,password:oldPassword})).status).toBe(401);
    await ok(page,consoleApi+'/login',{email,password:consolePassword});
    expect((await ok(page,consoleApi+'/passkeys')).account.id).toBe(consoleOwner);
    await page.reload();
    await page.getByRole('button',{name:'Sign out of this session',exact:true}).click();
    await expect(page).toHaveURL(admin+'/console');
    await page.getByRole('button',{name:'Sign in with a passkey',exact:true}).click();
    await expect(page.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
    expect((await ok(page,consoleApi+'/passkeys')).account.id).toBe(consoleOwner);
    expect(sql(`SELECT count(*) FROM audit_events WHERE action='account.password_changed'
      AND ((project_id IS NOT NULL AND actor_id='${first.id}') OR (project_id IS NULL AND actor_id='${consoleOwner}'))`)).toBe('2');
    await exerciseProjectCsrf({projectAdmin,browser,first});
  } finally {
    await remote.context().close();
    await swapContext.close();
  }
});
