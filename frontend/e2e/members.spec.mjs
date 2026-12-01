import {createDraft,openExternalCheck} from './console-ui.mjs';
import {test,expect} from '@playwright/test';
import {createHash,randomBytes,randomUUID} from 'node:crypto';
import {admin,primary,secondary,rp,fixtureFetch} from './network.mjs';
import {resourceURI,clientCallback} from './mcp-fixture.mjs';

const owner='alice@example.test';
const alice=owner;
const bob='bob@example.test';
const password='Synthetic project password';
const csrf={'content-type':'application/json'};
const credentials=(id,secret)=>'Basic '+Buffer.from(id+':'+secret).toString('base64');

async function api(page,path,body) {
  return page.evaluate(async ({path,body,csrf})=>{
    if (body===undefined) return (await fetch(path)).json();
    const prefix=path.startsWith('/api/console')?'/api/console':'/api/project';
    const {csrf:token}=await (await fetch(prefix+'/csrf')).json();
    const result=await fetch(path,{method:'POST',headers:{...csrf,'x-csrf-token':token},body:JSON.stringify(body)});
    return {status:result.status,body:result.status===204?null:await result.json()};
  },{path,body,csrf});
}

async function checked(page,path,body) {
  const result=await api(page,path,body);
  expect(result.status).toBeLessThan(300);
  return result.body;
}

async function activate(page,name,origin) {
  await page.getByRole('button',{name:/^Projects(?: |$)/}).click();
  await createDraft(page,name,new URL(origin).hostname);
  await openExternalCheck(page);
  await expect(page.locator('.page-header')).toContainText(name);
  await page.getByLabel('Probe response').fill(await (await fixtureFetch(origin+'/.well-known/signstead-domain-verify')).text());
  await page.getByRole('button',{name:'Confirm and activate'}).click();
  await expect(page.getByRole('link',{name:'Open OIDC discovery'})).toBeVisible({timeout:30_000});
  const {projects}=await api(page,'/api/console/projects');
  return '/api/console/projects/'+projects.find(item=>item.name===name).id;
}

async function openProject(page,name) {
  await page.getByRole('button',{name:/^Projects(?: |$)/}).click();
  await page.getByRole('button',{name,exact:true}).click();
  await page.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Members & invites/}).click();
}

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
  const a=await activate(page,'Personal',primary);
  const b=await activate(page,'Members B',secondary);
  await checked(page,a+'/groups',{name:'Readers'});
  await checked(page,a+'/groups',{name:'Returning'});
  const roster=await api(page,a);
  const readers=roster.groups.find(group=>group.name==='Readers').id;
  const returning=roster.groups.find(group=>group.name==='Returning').id;
  await openProject(page,'Personal');
  await page.getByRole('button',{name:'Invite members',exact:true}).click();
  const emails=page.getByRole('textbox',{name:'Member email addresses',exact:true});
  await emails.fill(alice+'\nnot-an-email');
  await page.getByRole('button',{name:'Generate invitation links',exact:true}).click();
  await expect(page.getByRole('alert')).toContainText('valid email address');
  expect((await api(page,a)).invites).toEqual([]);
  await emails.fill(alice+'\nreader@example.test:443');
  await page.getByRole('button',{name:'Generate invitation links',exact:true}).click();
  await expect(page.getByRole('alert')).toContainText('valid email address');
  expect((await api(page,a)).invites).toEqual([]);
  await emails.fill(alice+'\n'+alice.toUpperCase());
  await page.getByRole('button',{name:'Generate invitation links',exact:true}).click();
  await expect(page.getByRole('alert')).toContainText('appears more than once');
  expect((await api(page,a)).invites).toEqual([]);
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
  expect((await api(page,a+'/invite',batch)).body.error).toBe('invite_batch_already_sent');
  expect((await api(page,a+'/invite',{...batch,request_id:randomUUID(),emails:[bob,'untouched@example.test']})).body.error)
    .toBe('invite_already_pending');
  const invitations=(await api(page,a)).invites;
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
  expect((await api(page,a+'/invite/resend',{id:firstBobId,expected_status:'pending'})).body.error).toBe('invite_status_changed');
  await page.getByRole('button',{name:'Administrators',exact:true}).click();
  await page.getByLabel('Administrator email').fill('invite-peer@example.test');
  await page.getByRole('checkbox',{name:/^Personal /}).check();
  await page.getByRole('button',{name:'Create administrator invitation',exact:true}).click();
  const adminLink=await dialog.getByLabel('Administrator invitation link').inputValue();
  await dialog.getByRole('button',{name:'Done',exact:true}).click();
  const peer=await browser.newPage();
  try {
    await peer.goto(adminLink);
    await peer.getByLabel('New password',{exact:true}).fill(password);
    await peer.getByLabel('Confirm password',{exact:true}).fill(password);
    await peer.getByRole('button',{name:'Accept administrator invitation',exact:true}).click();
    await expect(peer.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
    await openProject(peer,'Personal');
    await peer.getByRole('tab',{name:/^Invitation history/}).click();
    const stale=peer.getByRole('listitem',{name:bob+' Pending',exact:true});
    await stale.getByRole('button',{name:'Replace & resend',exact:true}).click();
    await stale.getByRole('checkbox',{name:'Replace the old link',exact:true}).check();
    await openProject(page,'Personal');
    await page.getByRole('tab',{name:/^Invitation history/}).click();
    await pendingBob.getByRole('button',{name:'Revoke invitation',exact:true}).click();
    await expect(page.getByRole('listitem',{name:bob+' Revoked',exact:true})).toBeVisible();
    await stale.getByRole('button',{name:'Resend invitation',exact:true}).click();
    const revoked=peer.getByRole('listitem',{name:bob+' Revoked',exact:true});
    await expect(revoked).toBeVisible();
    const conflict=peer.getByRole('alert').filter({hasText:'This invitation has changed.'});
    await expect(conflict).toBeVisible();
    if (await revoked.getByRole('button',{name:'Replace & resend',expanded:false}).isVisible()) {
      await revoked.getByRole('button',{name:'Replace & resend',expanded:false}).click();
    }
    await expect(revoked.getByRole('checkbox',{name:'Replace the old link',exact:true})).not.toBeChecked();
    await expect(revoked.getByRole('button',{name:'Resend invitation',exact:true})).toBeVisible();
    await expect(peer.getByRole('dialog')).toHaveCount(0);
    const bobInvites=(await api(peer,a)).invites.filter(invite=>invite.email===bob);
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
    await expect(conflict).toHaveCount(0);

    // The other administrator still sees the revoked row after the replacement.
    const staleRevoked=page.getByRole('listitem',{name:bob+' Revoked',exact:true});
    await staleRevoked.getByRole('button',{name:'Replace & resend',exact:true}).click();
    await staleRevoked.getByRole('checkbox',{name:'Replace the old link',exact:true}).check();
    await staleRevoked.getByRole('button',{name:'Resend invitation',exact:true}).click();
    const closed=page.getByRole('listitem',{name:bob+' Replaced or closed',exact:true});
    await expect(staleRevoked).toHaveCount(0);
    await expect(closed).toHaveCount(2);
    await expect(closed.getByRole('button',{name:'Resend invitation',exact:true})).toHaveCount(0);
    await expect(page.getByRole('alert').filter({hasText:'This invitation has changed.'})).toBeVisible();
    expect((await api(page,a)).invites.filter(invite=>invite.email===bob)).toHaveLength(3);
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
    const identity=(await api(member,'/api/project/account')).id;
    await accept(other,await oneInvite(page,b,alice));
    const alternate=(await api(other,'/api/project/account')).id;
    expect(alternate).not.toBe(identity);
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
    expect((await api(member,'/api/project/account')).id).toBe(identity);
    const groups=(await api(page,a)).groups.filter(group=>group.member_ids.includes(identity)).map(group=>group.name);
    expect(groups.sort()).toEqual(['Readers','Returning']);
    await member.getByRole('link',{name:'Account security',exact:true}).click();
    await expect(member.getByText('Existing device',{exact:true})).toBeVisible();

    const website=await checked(page,a+'/clients',{name:'Private test website',redirect_uri:rp+'/auth/callback',login_uri:rp+'/auth/login',trusted:true});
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
      await expect(unassigned.getByRole('heading',{name:'Website access required',exact:true})).toBeVisible();
      await unassigned.getByRole('button',{name:'Return to website',exact:true}).click();
      await expect(unassigned.locator('body')).toContainText('access_denied');
      await deniedData(path=>unassigned.evaluate(async path=>{
        const response=await fetch(path);
        return {status:response.status,body:await response.json()};
      },path));
    } finally {
      await unassigned.context().close();
    }

    const resource=await checked(page,a+'/mcp/resources',{name:'Offline fixture',uri:resourceURI,
      scopes:[{scope:'sample.read',description:'Read a synthetic sample'}]});
    const client=await checked(page,a+'/mcp/clients',{name:'Offline reader',redirect_uri:clientCallback,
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
    await openProject(page,'Personal');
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
        expect((await api(other,'/api/project/account')).id).toBe(alternate);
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
    expect((await api(member,'/api/project/login',{email:alice,password})).status).toBe(401);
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
    expect((await api(member,'/api/project/account')).id).toBe(identity);
    await expect(member.getByRole('link',{name:/^Private test website(?: |$)/})).toBeVisible();
    const state=await api(page,a);
    expect(state.events.map(event=>event.action)).toEqual(expect.arrayContaining(['member.enabled','member.disabled','member.invite_resent','member.invite_revoked']));
  } finally {
    await member.context().close();
    await other.context().close();
  }
});
