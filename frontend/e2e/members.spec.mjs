import {apiRequest,checkedRequest as checked,claimProjectInvitation,createActiveProject,createWebsite,createResource,createMcpClient,projectAdminApi,projectNavigation} from './console-ui.mjs';
import {test,expect} from '@playwright/test';
import {createHash,randomBytes,randomUUID} from 'node:crypto';
import {primary,secondary,rp,fixtureFetch} from './network.mjs';
import {resourceURI,clientCallback} from './mcp-fixture.mjs';

const owner='members-admin@example.test';
const alice='alice@example.test';
const bob='bob@example.test';
const password='Synthetic project password';
const credentials=(id,secret)=>'Basic '+Buffer.from(id+':'+secret).toString('base64');

async function accept(page,url,existing=false) {
  await page.goto(url);
  await page.getByLabel(existing?'Current password':'New password',{exact:true}).fill(password);
  if (!existing) await page.getByLabel('Confirm password',{exact:true}).fill(password);
  await page.getByRole('button',{name:'Accept invitation',exact:true}).click();
  await expect(page).toHaveURL(url.split('/invite')[0]+'/account');
}

async function oneInvite(page,path,email,groups=[]) {
  return (await checked(page,path+'/invite',{emails:[email],days:3,group_ids:groups,request_id:randomUUID()})).links[0].url;
}

function authorize(origin,website,cookie,prompt) {
  const verifier=randomBytes(32).toString('base64url');
  const fields={client_id:website.id,redirect_uri:rp+'/auth/callback',response_type:'code',scope:'openid profile',
    state:randomUUID(),code_challenge:createHash('sha256').update(verifier).digest('base64url'),code_challenge_method:'S256'};
  if(prompt)fields.prompt=prompt;
  return fixtureFetch(origin+'/oauth/authorize?'+new URLSearchParams(fields),{headers:{cookie}})
    .then(response=>({response,verifier}));
}

async function exchange(website,flow) {
  const code=new URL(flow.response.headers.get('location')).searchParams.get('code');
  expect(code).toBeTruthy();
  return fixtureFetch(primary+'/oauth/token',{method:'POST',headers:{authorization:credentials(website.id,website.secret)},
    body:new URLSearchParams({grant_type:'authorization_code',code,redirect_uri:rp+'/auth/callback',code_verifier:flow.verifier})});
}

test('batch invitations and member offboarding preserve account identity and isolate projects',async({page,browser})=>{
  test.setTimeout(240_000);
  await page.goto(process.env.SIGNSTEAD_TEST_CLAIM);
  await page.getByLabel('Administrator email',{exact:true}).fill(owner);
  await page.getByLabel('Password',{exact:true}).fill(password);
  await page.getByLabel('Confirm password',{exact:true}).fill(password);
  await page.getByRole('button',{name:'Claim instance & create administrator'}).click();
  await expect(page.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
  const operator=page;
  page=await operator.context().newPage();
  page.setDefaultTimeout(12_000);
  const projectB=await operator.context().newPage();
  await createActiveProject(operator,'Personal',primary,{password,administrator:page});
  await createActiveProject(operator,'Members B',secondary,{password,administrator:projectB});
  const a=projectAdminApi;
  const b=projectAdminApi;
  await checked(page,a+'/groups',{name:'Readers'});
  await checked(page,a+'/groups',{name:'Returning'});
  const roster=await checked(page,a+'/workspace');
  const readers=roster.groups.find(group=>group.name==='Readers').id;
  const returning=roster.groups.find(group=>group.name==='Returning').id;
  await page.reload();
  await page.evaluate(()=>window.addEventListener('focus',event=>event.stopImmediatePropagation(),true));
  await projectNavigation(page).getByRole('button',{name:'Members & invites',exact:true}).click();
  await page.getByRole('button',{name:'Invite members',exact:true}).click();
  const emails=page.getByRole('textbox',{name:'Member email addresses',exact:true});
  await emails.fill(alice+'\nnot-an-email');
  await page.getByRole('button',{name:'Generate invitation links',exact:true}).click();
  await expect(page.getByRole('alert')).toContainText('valid email address');
  expect((await checked(page,a+'/workspace')).invites.filter(invite=>invite.role==='member')).toEqual([]);
  await emails.fill(alice+'\nreader@example.test:443');
  await page.getByRole('button',{name:'Generate invitation links',exact:true}).click();
  await expect(page.getByRole('alert')).toContainText('valid email address');
  expect((await checked(page,a+'/workspace')).invites.filter(invite=>invite.role==='member')).toEqual([]);
  await emails.fill(alice+'\n'+alice.toUpperCase());
  await page.getByRole('button',{name:'Generate invitation links',exact:true}).click();
  await expect(page.getByRole('alert')).toContainText('appears more than once');
  expect((await checked(page,a+'/workspace')).invites.filter(invite=>invite.role==='member')).toEqual([]);
  await emails.fill(alice+'\n'+bob);
  await page.getByRole('radio',{name:'3 days',exact:true}).click();
  await page.getByRole('checkbox',{name:'Readers',exact:true}).check();
  const sent=page.waitForRequest(req=>req.method()==='POST'&&req.url().endsWith(a+'/invite'));
  await page.getByRole('button',{name:'Generate invitation links',exact:true}).click();
  const batch=(await sent).postDataJSON();
  const dialog=page.getByRole('dialog');
  const aliceLink=await dialog.getByLabel('Invitation link for '+alice,{exact:true}).inputValue();
  const firstBob=await dialog.getByLabel('Invitation link for '+bob,{exact:true}).inputValue();
  expect(firstBob).not.toBe(aliceLink);
  await dialog.getByRole('button',{name:'Done',exact:true}).click();
  expect((await apiRequest(page,a+'/invite',batch)).body.error).toBe('invite_batch_already_sent');
  expect((await apiRequest(page,a+'/invite',{...batch,request_id:randomUUID(),emails:[bob,'untouched@example.test']})).body.error)
    .toBe('invite_already_pending');
  const invitations=(await checked(page,a+'/workspace')).invites.filter(invite=>invite.role==='member');
  expect(invitations).toHaveLength(2);
  const firstBobId=invitations.find(invite=>invite.email===bob).id;
  for(const invite of invitations) {
    expect(invite.groups).toEqual(['Readers']);
    expect(Date.parse(invite.expires_at)-Date.now()).toBeGreaterThan(2.99*86400000);
  }
  await page.getByRole('tab',{name:/^Invitation history/}).click();
  const pendingBob=page.getByRole('listitem',{name:bob+' Pending',exact:true});
  await pendingBob.getByRole('button',{name:'Replace & resend',exact:true}).click();
  await pendingBob.getByRole('checkbox',{name:'Replace the old link',exact:true}).check();
  await pendingBob.getByRole('button',{name:'Resend invitation',exact:true}).click();
  const secondBob=await dialog.getByLabel('Invitation link',{exact:true}).inputValue();
  await dialog.getByRole('button',{name:'Done',exact:true}).click();
  expect((await apiRequest(page,a+'/invite/resend',{id:firstBobId,expected_status:'pending'})).body.error).toBe('invite_status_changed');
  const {url:adminLink}=await checked(page,a+'/invite',{email:'invite-peer@example.test',role:'admin'});
  const peer=await browser.newPage();
  try {
    await claimProjectInvitation(peer,adminLink,password,{admin:true});
    await peer.evaluate(()=>window.addEventListener('focus',event=>event.stopImmediatePropagation(),true));
    await projectNavigation(peer).getByRole('button',{name:'Members & invites',exact:true}).click();
    await peer.getByRole('tab',{name:/^Invitation history/}).click();
    const stale=peer.getByRole('listitem',{name:bob+' Pending',exact:true});
    await stale.getByRole('button',{name:'Replace & resend',exact:true}).click();
    await stale.getByRole('checkbox',{name:'Replace the old link',exact:true}).check();
    await projectNavigation(page).getByRole('button',{name:'Members & invites',exact:true}).click();
    await page.getByRole('tab',{name:/^Invitation history/}).click();
    await pendingBob.getByRole('button',{name:'Revoke invitation',exact:true}).click();
    await expect(page.getByRole('listitem',{name:bob+' Revoked',exact:true})).toBeVisible();
    const staleResponse=peer.waitForResponse(response=>response.url().endsWith('/invite/resend') && response.request().method()==='POST');
    await stale.getByRole('button',{name:'Resend invitation',exact:true}).click();
    expect(await (await staleResponse).json()).toEqual({error:'invite_status_changed'});
    await expect(peer.getByRole('alert').filter({hasText:'This invitation has changed.'})).toBeVisible();
    const revoked=peer.getByRole('listitem',{name:bob+' Revoked',exact:true});
    await expect(revoked).toBeVisible();
    if (await revoked.getByRole('button',{name:'Replace & resend',expanded:false}).isVisible()) {
      await revoked.getByRole('button',{name:'Replace & resend',expanded:false}).click();
    }
    await expect(revoked.getByRole('checkbox',{name:'Replace the old link',exact:true})).not.toBeChecked();
    await expect(revoked.getByRole('button',{name:'Resend invitation',exact:true})).toBeVisible();
    await expect(peer.getByRole('dialog')).toHaveCount(0);
    const bobInvites=(await checked(peer,a+'/workspace')).invites.filter(invite=>invite.email===bob);
    expect(bobInvites.map(invite=>invite.status).sort()).toEqual(['replaced','revoked']);
    await revoked.getByRole('checkbox',{name:'Replace the old link',exact:true}).check();
    await revoked.getByRole('button',{name:'Resend invitation',exact:true}).click();
    const renewed=await peer.getByRole('dialog').getByLabel('Invitation link',{exact:true}).inputValue();
    expect(renewed).not.toBe(secondBob);
    await peer.getByRole('dialog').getByRole('button',{name:'Done',exact:true}).click();
    const invited=await browser.newPage();
    try {
      await invited.goto(renewed);
      await expect(invited.getByText(bob,{exact:true})).toBeVisible();
      await expect(invited.getByLabel('New password',{exact:true})).toBeVisible();
    } finally {
      await invited.context().close();
    }
    await expect(peer.getByRole('listitem',{name:bob+' Pending',exact:true})).toBeVisible();

    // The other administrator still sees the revoked row after the replacement.
    const staleRevoked=page.getByRole('listitem',{name:bob+' Revoked',exact:true});
    await staleRevoked.getByRole('button',{name:'Replace & resend',exact:true}).click();
    await staleRevoked.getByRole('checkbox',{name:'Replace the old link',exact:true}).check();
    const replacedResponse=page.waitForResponse(response=>response.url().endsWith('/invite/resend') && response.request().method()==='POST');
    await staleRevoked.getByRole('button',{name:'Resend invitation',exact:true}).click();
    expect(await (await replacedResponse).json()).toEqual({error:'invite_status_changed'});
    await expect(page.getByRole('alert').filter({hasText:'This invitation has changed.'})).toBeVisible();
    const closed=page.getByRole('listitem',{name:bob+' Replaced or closed',exact:true});
    await expect(staleRevoked).toHaveCount(0);
    await expect(closed).toHaveCount(2);
    await expect(closed.getByRole('button',{name:'Resend invitation',exact:true})).toHaveCount(0);
    expect((await checked(page,a+'/workspace')).invites.filter(invite=>invite.email===bob)).toHaveLength(3);
  } finally {
    await peer.context().close();
  }
  const visitor=await browser.newPage();
  for(const link of [firstBob,secondBob]) {
    await visitor.goto(link);
    await expect(visitor.getByRole('alert')).toContainText('expired, was used, or is invalid');
  }
  await visitor.context().close();

  const member=await browser.newPage();
  const other=await browser.newPage();
  try {
    await accept(member,aliceLink);
    const identity=(await checked(member,'/api/project/account')).id;
    await accept(other,await oneInvite(projectB,b,alice));
    const alternate=(await checked(other,'/api/project/account')).id;
    expect(alternate).not.toBe(identity);
    await member.addInitScript(()=>{ PublicKeyCredential.isConditionalMediationAvailable=async()=>false; });
    const cdp=await member.context().newCDPSession(member);
    await cdp.send('WebAuthn.enable');
    await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',ctap2Version:'ctap2_1',
      transport:'internal',hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
    await member.getByRole('link',{name:'Account security',exact:true}).click();
    await member.getByLabel('New passkey name').fill('Existing device');
    await member.getByRole('button',{name:'Add passkey',exact:true}).click();
    await expect(member.getByText('Existing device',{exact:true})).toBeVisible();

    const returnLink=await oneInvite(page,a,alice,[readers,returning]);
    await member.goto(returnLink);
    await member.getByLabel('Current password',{exact:true}).fill('Different password');
    await member.getByRole('button',{name:'Accept invitation',exact:true}).click();
    await expect(member.getByRole('alert')).toContainText('Check your email and password');
    await accept(member,returnLink,true);
    expect((await checked(member,'/api/project/account')).id).toBe(identity);
    const groups=(await checked(page,a+'/workspace')).groups.filter(group=>group.member_ids.includes(identity)).map(group=>group.name);
    expect(groups.sort()).toEqual(['Readers','Returning']);
    await member.getByRole('link',{name:'Account security',exact:true}).click();
    await expect(member.getByText('Existing device',{exact:true})).toBeVisible();

    const website=await createWebsite(page,{name:'Private test website',redirect_uri:rp+'/auth/callback',login_uri:rp+'/auth/login',trusted:true});
    await checked(page,a+'/grant',{user_id:identity,client_id:website.id,allow:true});
    const fixtureHeaders={'x-fixture-admin':process.env.SIGNSTEAD_TEST_FIXTURE_KEY};
    expect((await fixtureFetch(rp+'/fixture/config',{method:'POST',headers:fixtureHeaders,
      body:JSON.stringify({issuer:primary,client:website.id,secret:website.secret})})).status).toBe(200);
    await member.goto(rp+'/auth/login');
    await expect(member).toHaveURL(rp+'/');
    expect(await member.evaluate(async()=> (await fetch('/note',{method:'POST',body:'private test note'})).status)).toBe(200);
    await member.reload();
    const websiteIdentity=await member.locator('body').innerText();
    expect(JSON.parse(websiteIdentity)).toMatchObject({issuer:primary,subject:identity,note:'private test note'});
    async function deniedData(read) {
      for(const path of ['/','/note']) {
        const response=await read(path);
        expect(response.status).toBe(401);
        expect(response.body).toEqual({error:'signed_out'});
      }
    }
    await deniedData(async path=>{
      const response=await fixtureFetch(rp+path);
      return {status:response.status,body:await response.json()};
    });
    const unassigned=await browser.newPage();
    try {
      await accept(unassigned,await oneInvite(page,a,'unassigned@example.test'));
      await unassigned.goto(rp+'/auth/login');
      await expect(unassigned.getByRole('heading',{name:'Application access required',exact:true})).toBeVisible();
      await unassigned.getByRole('button',{name:'Return to application',exact:true}).click();
      await expect(unassigned.locator('body')).toContainText('access_denied');
      await deniedData(path=>unassigned.evaluate(async path=>{
        const response=await fetch(path);
        return {status:response.status,body:await response.json()};
      },path));
    } finally {
      await unassigned.context().close();
    }

    const resource=await createResource(page,{name:'Offline fixture',uri:resourceURI,
      scopes:[{scope:'sample.read',description:'Read a synthetic sample'}]});
    const client=await createMcpClient(page,resource,{name:'Offline reader',redirect_uri:clientCallback,
      resource:resource.id,scopes:['sample.read'],allow_offline:true});
    await checked(page,a+'/mcp/access',{resource:resource.id,scope:'sample.read',kind:'member',subject:identity,allow:true});
    expect((await fixtureFetch(rp+'/fixture/mcp/config',{method:'POST',headers:fixtureHeaders,
      body:JSON.stringify({issuer:primary,uri:resourceURI,resourceID:resource.id,resourceSecret:resource.secret,
        clientID:client.id,clientSecret:client.secret,token_auth_method:client.token_endpoint_auth_method,owner:identity})})).status).toBe(204);
    await member.goto(rp+'/mcp-client/connect?offline=1');
    await member.getByRole('checkbox',{name:/Allow this client to use the listed permissions/}).check();
    await member.getByRole('button',{name:'Allow connection',exact:true}).click();
    await expect(member).toHaveURL(rp+'/mcp-client');
    await expect(member.locator('body')).toContainText('"offline":true');

    const session=(await member.context().cookies(primary)).find(cookie=>cookie.name==='__Host-signstead-project');
    const cookie=session.name+'='+session.value;
    const tokens=await (await exchange(website,await authorize(primary,website,cookie))).json();
    const code=await authorize(primary,website,cookie);
    const pending=await authorize(primary,website,cookie,'login');
    const pendingTransaction=new URL(pending.response.headers.get('location'),primary).searchParams.get('transaction');
    const pendingCookie=pending.response.headers.get('set-cookie').split(';')[0];
    const pendingEndpoint=primary+'/api/project/authorization?transaction='+pendingTransaction;
    expect((await fixtureFetch(pendingEndpoint,{headers:{cookie:pendingCookie}})).status).toBe(200);
    const recover=(await checked(page,a+'/recover',{user:identity})).url;
    const oldInvite=await oneInvite(page,a,alice);
    await page.reload();
    await projectNavigation(page).getByRole('button',{name:'Members & invites',exact:true}).click();
    await page.getByRole('tab',{name:/^Members/}).click();
    const row=page.getByRole('listitem').filter({has:page.getByText(alice,{exact:true})});
    await row.getByRole('button',{name:'Disable member',exact:true}).click();
    await row.getByRole('checkbox',{name:'Confirm membership change',exact:true}).check();
    await row.locator('.row-action-panel').getByRole('button',{name:'Disable member',exact:true}).click();
    await expect(row.getByText(/Disabled$/)).toBeVisible();

    const ensureRevoked=async()=>{
      expect((await fixtureFetch(primary+'/api/project/account',{headers:{cookie}})).status).toBe(401);
      expect((await fixtureFetch(primary+'/oauth/userinfo',{headers:{authorization:'Bearer '+tokens.access_token}})).status).toBe(401);
      expect((await exchange(website,code)).status).toBe(400);
      expect((await fixtureFetch(pendingEndpoint,{headers:{cookie:pendingCookie}})).status).toBe(400);
      for(const link of [recover,oldInvite]) {
        const preview=link.includes('/recover')?'recover':'invite';
        expect((await checked(other,'/api/project/account')).id).toBe(alternate);
        const probe=await browser.newPage();
        await probe.goto(link);
        await expect(probe.getByRole('alert')).toBeVisible();
        expect(new URL(probe.url()).pathname).toBe('/'+preview);
        await probe.context().close();
      }
      await member.goto(rp+'/mcp-client');
      expect(await member.evaluate(async()=> (await fetch('/mcp-client/refresh',{method:'POST'})).status)).toBe(400);
      expect(await member.evaluate(async()=> (await fetch('/mcp-client/call')).status)).toBe(401);
    };
    await ensureRevoked();
    await member.goto(rp+'/');
    expect(await member.locator('body').innerText()).toBe(websiteIdentity);
    await member.goto(primary+'/login');
    expect((await apiRequest(member,'/api/project/login',{email:alice,password})).status).toBe(401);
    await member.getByRole('button',{name:'Sign in with a passkey',exact:true}).click();
    await expect(member.getByRole('alert')).toContainText('could not be verified');

    await row.getByRole('button',{name:'Enable member',exact:true}).click();
    await row.getByRole('checkbox',{name:'Confirm membership change',exact:true}).check();
    await row.locator('.row-action-panel').getByRole('button',{name:'Enable member',exact:true}).click();
    await expect(row.getByText(/Disabled$/)).toHaveCount(0);
    await ensureRevoked();
    await member.goto(primary+'/login');
    await member.getByRole('button',{name:'Sign in with a passkey',exact:true}).click();
    await expect(member).toHaveURL(primary+'/account');
    expect((await checked(member,'/api/project/account')).id).toBe(identity);
    await expect(member.getByRole('link',{name:/^Private test website(?: |$)/})).toBeVisible();
    const audit=await checked(page,a+'/audit');
    expect(audit.events.map(event=>event.action)).toEqual(expect.arrayContaining(['member.enabled','member.disabled','member.invite_resent','member.invite_revoked']));
  } finally {
    await member.context().close();
    await other.context().close();
  }
});
