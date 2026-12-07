import {addVirtualPasskeyDevice,finishBlurredPasskey,installBlurPasskeyPrompt} from './passkeys.mjs';
import {ensureCardExpanded,revealCardSecret,revealSecret,checkedRequest,loginProjectAdmin,openInstanceProject,projectAdminApi} from './console-ui.mjs';
import {expect} from '@playwright/test';
import {backgroundAuthorization,firstAuthorizationFocus,foregroundAuthorization,holdAuthorizationRead,mountWithoutFocus} from './pending-authorization.mjs';
import {fixtureFetch, primary, secondary, rp} from './network.mjs';
import {resourceURI, rootResourceURI, otherResourceURI, clientCallback, metadataPath} from './mcp-fixture.mjs';

const fixtureHeaders={'x-fixture-admin':process.env.SIGNSTEAD_TEST_FIXTURE_KEY};
const scope='sample.read';
const definitions=[
  ['sample.read','Read a synthetic sample'],
  ['sample.summary','Summarize a synthetic sample'],
];

async function fixture(path,body) {
  return fixtureFetch(rp+path,{method:'POST',headers:fixtureHeaders,body:JSON.stringify(body)});
}

async function fillResource(page,name,uri) {
  await page.locator('.page-header, .empty-state').getByRole('button',{name:'Add API resource',exact:true}).click();
  const dialog=page.getByRole('dialog',{name:'Add API resource',exact:true});
  await dialog.getByLabel('Resource name',{exact:true}).fill(name);
  await dialog.getByLabel('Resource URI',{exact:true}).fill(uri);
  await dialog.getByRole('button',{name:'Add scope',exact:true}).click();
  for(const [index,[scope,description]] of definitions.entries()) {
    await dialog.getByLabel('Scope',{exact:true}).nth(index).fill(scope);
    await dialog.getByLabel('Description',{exact:true}).nth(index).fill(description);
  }
  await dialog.getByRole('button',{name:'Add API resource',exact:true}).click();
  return dialog;
}

async function registerClient(page,region,name,scopes,offline=false) {
  await ensureCardExpanded(region);
  await region.getByRole('button',{name:'Add client for this resource',exact:true}).click();
  const dialog=page.getByRole('dialog',{name:'Add application',exact:true});
  await dialog.getByLabel('Application name',{exact:true}).fill(name);
  await dialog.getByLabel('Redirect URI 1',{exact:true}).fill(clientCallback);
  for(const scope of scopes) await dialog.getByRole('checkbox',{name:scope}).check();
  const offlineAccess=dialog.getByRole('checkbox',{name:'Allow this client to request offline access',exact:true});
  await expect(offlineAccess).not.toBeChecked();
  await offlineAccess.setChecked(offline);
  await dialog.getByRole('button',{name:'Add application',exact:true}).click();
  await expect(dialog).toHaveCount(0);
  const {applications}=await checkedRequest(page,projectAdminApi+'/workspace');
  const client=applications.find(row=>row.name===name);
  return {id:client.id,token_auth_method:client.token_auth_method,secret:await revealSecret(page,'mcp-client',client)};
}

async function setOfflineAccess(page,client,allowed) {
  await client.getByRole('button',{name:'Edit',exact:true}).click();
  const dialog=page.getByRole('dialog',{name:'Edit application',exact:true});
  const offline=dialog.getByRole('checkbox',{name:'Allow this client to request offline access',exact:true});
  await expect(offline).toBeChecked({checked:!allowed});
  await offline.setChecked(allowed);
  await dialog.getByRole('button',{name:'Save changes',exact:true}).click();
  await expect(dialog).toHaveCount(0);
  await expect(client.getByText('Offline allowed',{exact:true})).toHaveCount(allowed?1:0);
}

async function registerResource(page,name,uri) {
  await page.getByRole('navigation',{name:'Project admin'}).getByRole('button',{name:'API Resources',exact:true}).click();
  await fillResource(page,name,uri);
  const card=page.getByRole('region',{name,exact:true});
  await expect(card.getByText('No permissions assigned.',{exact:true})).toBeVisible();
  const id=await card.getByLabel('Resource ID',{exact:true}).inputValue();
  return {id,secret:await revealCardSecret(card,'Resource secret')};
}

async function postFromPage(page,path,body,area='console') {
  return page.evaluate(async ({path,body,area})=>{
    const {csrf}=await (await fetch('/api/'+area+'/csrf')).json();
    const result=await fetch(path,{method:'POST',headers:{'content-type':'application/json','x-csrf-token':csrf},body:JSON.stringify(body)});
    return {status:result.status,body:await result.json()};
  },{path,body,area});
}

async function directory(page,email) {
  const {members}=await checkedRequest(page,projectAdminApi+'/workspace');
  return members.find(user=>user.email===email).id;
}

async function call(page,suffix='') {
  return page.evaluate(async suffix=>{
    const response=await fetch('/mcp-client/call'+suffix);
    return {body:await response.json(),status:response.status,challenge:response.headers.get('www-authenticate')};
  },suffix);
}

function permissionRow(region,subject) {
  const label=subject.startsWith('Group ')?subject:'Member '+subject;
  return region.getByRole('listitem').filter({has:region.page().getByText(label,{exact:true})});
}

function scopeCheckbox(panel,scopeName) {
  return panel.locator('.scope-check-row').filter({has:panel.page().getByText(scopeName,{exact:true})}).getByRole('checkbox');
}

async function applyPermission(region,subject,scopes=[scope]) {
  const row=permissionRow(region,subject);
  const existing=await row.count()>0;
  let panel;
  if(existing) {
    await row.getByRole('button',{name:'Edit',exact:true}).click();
    panel=row;
  } else {
    await region.getByRole('button',{name:'Add permission',exact:true}).click();
    panel=region.locator('.permission-add-panel');
    await panel.getByRole('combobox',{name:'Member or group',exact:true}).selectOption({label:subject});
  }
  for (const scopeName of [scopes].flat()) await scopeCheckbox(panel,scopeName).check();
  const submit=panel.getByRole('button',{name:existing?'Save changes':'Assign permissions',exact:true});
  if (existing && await submit.isDisabled()) await panel.getByRole('button',{name:'Cancel',exact:true}).click();
  else await submit.click();
  await expect(region.locator('.permission-add-panel, .permission-source-row + .row-action-panel')).toHaveCount(0);
}

async function editPermissionRemoval(row,scopeName) {
  await row.getByRole('button',{name:'Edit',exact:true}).click();
  await scopeCheckbox(row,scopeName).uncheck();
  return row.getByRole('button',{name:'Save changes',exact:true});
}

async function connect(page,requested='',parameters={}) {
  const query=new URLSearchParams(parameters);
  if(requested)query.set('scope',requested);
  await page.goto(rp+'/mcp-client/connect?'+query);
  await expect(page.getByRole('heading',{name:/^Connect /})).toBeVisible();
}

async function allow(page,offline=false) {
  await page.getByRole('button',{name:'Allow connection',exact:true}).click();
  await expect(page).toHaveURL(rp+'/mcp-client');
  await expect(page.locator('body')).toContainText('"connected":true');
  await expect(page.locator('body')).toContainText('"offline":'+offline);
}

async function pauseAndResumePersonalProject(operator,whilePaused) {
  await openInstanceProject(operator,'Personal');
  await operator.getByRole('checkbox',{name:/Pause sign-in and revoke/}).check();
  await operator.getByRole('button',{name:'Pause login domain',exact:true}).click();
  await expect(operator.locator('.page-header').getByText('Paused',{exact:true})).toBeVisible();
  await whilePaused();
  await operator.getByRole('checkbox',{name:/still points to this Signstead instance/}).check();
  await operator.getByRole('button',{name:'Confirm & resume domain',exact:true}).click();
  await expect(operator.getByRole('link',{name:'Open OIDC discovery',exact:true})).toBeVisible();
}

export async function exerciseMcp({owner,projectB,operator,browser,email,projectAdminEmail,consolePassword,memberPassword,reviewedMember,websiteAccess,ageRecords}) {
  const resourceName='Synthetic sample resource';
  owner.setDefaultTimeout(10_000);
  const other=await registerResource(projectB,'Secondary sample resource',otherResourceURI);
  const secondUser=await directory(projectB,email);
  const otherPanel=projectB.getByRole('region',{name:'Secondary sample resource',exact:true});
  const secondClient=await registerClient(projectB,otherPanel,'Secondary read-only client',[scope]);
  expect((await fixture('/fixture/mcp/config',{issuer:secondary,uri:otherResourceURI,slot:'secondary',
    resourceID:other.id,resourceSecret:other.secret,owner:secondUser,clientID:secondClient.id,
    clientSecret:secondClient.secret,token_auth_method:secondClient.token_auth_method})).status).toBe(204);
  await applyPermission(otherPanel,email);
  await expect(otherPanel.getByRole('listitem').filter({hasText:'Member '+email})).toBeVisible();
  const secondBrowser=await browser.newPage();
  try {
    await installBlurPasskeyPrompt(secondBrowser, '/consent');
    await addVirtualPasskeyDevice(secondBrowser);
    await connect(secondBrowser,'',{client:'secondary'});
    await expect(secondBrowser).toHaveURL(new RegExp('^'+secondary+'/consent'));
    await expect(secondBrowser.getByText('Second',{exact:true})).toBeVisible();
    await secondBrowser.getByLabel('Email',{exact:true}).fill(email);
    await secondBrowser.getByLabel('Password',{exact:true}).fill(memberPassword+' second');
    await secondBrowser.getByRole('button',{name:'Sign in',exact:true}).click();
    await allow(secondBrowser);
    expect((await call(secondBrowser)).status).toBe(200);
    expect((await call(secondBrowser,'?tool=summary')).status).toBe(403);
    await secondBrowser.goto(secondary+'/account/security');
    await secondBrowser.getByLabel('New passkey name').fill('Consent test key');
    await secondBrowser.getByRole('button',{name:'Add passkey',exact:true}).click();
    await expect(secondBrowser.getByText('Consent test key',{exact:true})).toBeVisible();
    for (const mode of ['explicit', 'conditional']) {
      await secondBrowser.goto(secondary+'/account');
      await secondBrowser.getByRole('button',{name:'Sign out',exact:true}).click();
      await expect(secondBrowser).toHaveURL(secondary+'/login');
      await secondBrowser.evaluate(mode => sessionStorage.setItem('blurPasskeyMode', mode), mode);
      await connect(secondBrowser,'',{client:'secondary'});
      await expect(secondBrowser).toHaveURL(url => url.origin === secondary && url.pathname === '/consent' && url.searchParams.has('transaction'));
      await finishBlurredPasskey(secondBrowser, mode);
      await expect(secondBrowser.getByText('Checking sign-in…',{exact:true})).toBeVisible();
      await expect(secondBrowser.getByRole('button',{name:'Sign in',exact:true})).toBeDisabled();
      await expect(secondBrowser.getByRole('button',{name:'Allow connection',exact:true})).toHaveCount(0);
      await foregroundAuthorization(secondBrowser);
      await expect(secondBrowser.getByRole('button',{name:'Allow connection',exact:true})).toBeEnabled();
      await allow(secondBrowser);
      expect((await call(secondBrowser)).status).toBe(200);
    }
  } finally {
    await secondBrowser.context().close();
  }

  await owner.reload();
  const resource=await registerResource(owner,resourceName,resourceURI);
  await projectB.getByRole('navigation',{name:'Project admin'}).getByRole('button',{name:'API Resources',exact:true}).click();
  await expect(projectB.getByRole('region',{name:resourceName,exact:true})).toHaveCount(0);
  await owner.reload();
  await owner.getByRole('navigation',{name:'Project admin'}).getByRole('button',{name:'API Resources',exact:true}).click();
  const region=owner.getByRole('region',{name:resourceName,exact:true});
  await ensureCardExpanded(region,resourceName);
  const resourceID=resource.id;
  await expect(region.getByLabel('Resource ID',{exact:true})).toHaveValue(resourceID);
  await expect(region.getByLabel('Resource secret',{exact:true})).toHaveValue('••••••••••••••••');
  const client=await registerClient(owner,region,'Local sample reader',[scope,'sample.summary']);
  const subject=await directory(owner,email);
  expect((await fixture('/fixture/mcp/config',{issuer:primary,uri:resourceURI,resourceID,
    resourceSecret:resource.secret,clientID:client.id,clientSecret:client.secret,token_auth_method:client.token_auth_method,owner:subject})).status).toBe(204);

  const metadata=await (await fixtureFetch(primary+'/.well-known/oauth-authorization-server')).json();
  expect(metadata).toMatchObject({issuer:primary, grant_types_supported:['authorization_code'],
    code_challenge_methods_supported:['S256'],introspection_endpoint:primary+'/oauth/introspect',
    revocation_endpoint:primary+'/oauth/revoke'});
  expect(metadata).not.toHaveProperty('registration_endpoint');
  expect(metadata).not.toHaveProperty('client_id_metadata_document_supported');
  expect(await (await fixtureFetch(rp+metadataPath+'/mcp')).json()).toMatchObject({
    resource:resourceURI,authorization_servers:[primary],scopes_supported:['sample.read','sample.summary'],
  });
  const opposite=await fixtureFetch(secondary+'/oauth/introspect',{
    method:'POST',headers:{authorization:'Basic '+Buffer.from(other.id+':'+other.secret).toString('base64')},
    body:new URLSearchParams({token:websiteAccess}),
  });
  expect(await opposite.json()).toEqual({active:false});
  for(const [endpoint,entry] of [['introspect',resource],['revoke',client]]){
    for(const body of [new URLSearchParams(),new URLSearchParams([['token','one'],['token','two']])]){
      const failure=await fixtureFetch(primary+'/oauth/'+endpoint,{method:'POST',
        headers:{authorization:'Basic '+Buffer.from(entry.id+':'+entry.secret).toString('base64')},body});
      expect(failure.status).toBe(400);
      expect(await failure.json()).toEqual({error:'invalid_request'});
    }
    const extensions=new URLSearchParams({token:'unknown',client_id:other.id});
    expect((await fixtureFetch(primary+'/oauth/'+endpoint,{method:'POST',body:extensions})).status).toBe(401);
    const authorization='Basic '+Buffer.from(entry.id+':'+entry.secret).toString('base64');
    const unknown=await fixtureFetch(primary+'/oauth/'+endpoint,{method:'POST',headers:{authorization},body:extensions});
    if(endpoint==='introspect') {
      expect(unknown.status).toBe(200);
      expect(await unknown.json()).toEqual({active:false});
    } else {
      expect(unknown.status).toBe(400);
      expect(await unknown.json()).toEqual({error:'invalid_request'});
      const sameClient=new URLSearchParams({token:'unknown',client_id:entry.id});
      expect((await fixtureFetch(primary+'/oauth/revoke',{method:'POST',headers:{authorization},body:sameClient})).status).toBe(200);
    }
  }
  const registration=await fillResource(owner,resourceName,resourceURI);
  await expect(registration.getByRole('alert')).toContainText('This resource URI is already registered in this project.');
  await registration.getByRole('button',{name:'Cancel',exact:true}).click();

  await applyPermission(region,email);
  const direct=region.getByRole('listitem').filter({hasText:'Member '+email});
  await expect(direct).toBeVisible();
  await owner.getByRole('navigation',{name:'Project admin'}).getByRole('button',{name:/^Groups/}).click();
  await owner.getByLabel('Create a group',{exact:true}).fill('Sample readers');
  await owner.getByRole('button',{name:'Create group',exact:true}).click();
  const group=owner.getByRole('region',{name:'Sample readers',exact:true});
  await group.getByRole('combobox',{name:'Add member to group',exact:true}).selectOption({label:email});
  await group.getByRole('button',{name:'Add member',exact:true}).click();
  await expect(group.getByRole('button',{name:'Remove member',exact:true})).toBeVisible();
  await owner.getByRole('navigation',{name:'Project admin'}).getByRole('button',{name:'API Resources',exact:true}).click();
  await applyPermission(region,'Group Sample readers');
  const grouped=region.getByRole('listitem').filter({hasText:'Group Sample readers'});
  await expect(grouped).toBeVisible();

  const clientContext=await browser.newContext();
  const browserClient=await clientContext.newPage();
  browserClient.setDefaultTimeout(10_000);
  try {
    await connect(browserClient);
    await expect(browserClient.getByText('Local sample reader',{exact:true})).toBeVisible();
    await expect(browserClient.getByLabel('Email',{exact:true})).toBeVisible();
    const pendingConsent=browserClient.url();
    const contextPath='/api/project/mcp/consent';
    const loginTab=await clientContext.newPage();
    const oldRead=await holdAuthorizationRead(browserClient,contextPath);
    await backgroundAuthorization(browserClient,loginTab);
    await foregroundAuthorization(browserClient);
    expect(await oldRead.captured).toMatchObject({status:'login'});
    await expect(browserClient.getByRole('button',{name:'Sign in',exact:true})).toBeDisabled();
    await backgroundAuthorization(browserClient,loginTab);
    await loginTab.goto(primary+'/login');
    await signInForConsent(loginTab,email);
    await expect(loginTab).toHaveURL(primary+'/account');
    const read=browserClient.waitForResponse(response=>new URL(response.url()).pathname===contextPath);
    await foregroundAuthorization(browserClient);
    const {review}=await (await read).json();
    await expect(browserClient.getByText(email,{exact:true})).toBeVisible();
    await oldRead.release({status:503,json:{error:'server_error'}});
    await expect(browserClient).toHaveURL(pendingConsent);
    await expect(browserClient.getByRole('button',{name:'Sign in',exact:true})).toHaveCount(0);
    await expect(browserClient.getByText('Read a synthetic sample',{exact:false})).toBeVisible();
    await expect(browserClient.getByText(resourceName,{exact:true})).toBeVisible();
    await expect(browserClient.getByText(resourceURI,{exact:true})).toBeVisible();
    const transaction=new URL(pendingConsent).searchParams.get('transaction');
    await backgroundAuthorization(browserClient,loginTab);
    await loginTab.goto(primary+'/login');
    await signInForConsent(loginTab,email);
    await expect(loginTab).toHaveURL(primary+'/account');
    expect(await postFromPage(browserClient,contextPath,{transaction,review,allow:true},'project')).toEqual({
      status:409,body:{error:'authorization_context_changed'}});
    await foregroundAuthorization(browserClient);
    await allow(browserClient);
    expect((await call(browserClient)).status).toBe(200);
    // A separate attempt still requires a decision and can be explicitly denied.
    await connect(browserClient);
    await browserClient.getByRole('button',{name:'Deny connection',exact:true}).click();
    await expect(browserClient.locator('body')).toContainText('access_denied');
    await loginTab.close();

    await connect(browserClient,'sample.summary');
    await expect(browserClient.getByText(/cannot grant all requested operations/)).toBeVisible();
    await expect(browserClient.getByRole('button',{name:'Allow connection',exact:true})).toHaveCount(0);
    await browserClient.getByRole('button',{name:'Deny connection',exact:true}).click();
    await expect(browserClient.locator('body')).toContainText('access_denied');

    await connect(browserClient);
    await allow(browserClient);
    expect(await call(browserClient)).toMatchObject({status:200,body:{result:{structuredContent:{sample_id:'synthetic-1',probability:0.42}}}});
    expect(await call(browserClient,'?tool=summary')).toMatchObject({status:403,body:{error:'insufficient_scope'}});
    expect(await call(browserClient,'?object=unowned')).toMatchObject({status:200,body:{result:{isError:true}}});
    expect((await call(browserClient,'?target=other')).status).toBe(401);
    expect(await browserClient.evaluate(async ()=>(await fetch('/mcp-client/userinfo')).status)).toBe(401);
    await verifyIntrospectionFailure(browserClient);
    await verifyAccountSnapshot({browser,region,email,memberPassword});

    await direct.getByRole('button',{name:'Remove',exact:true}).click();
    await expect(direct).toHaveCount(0);
    expect((await call(browserClient)).status).toBe(200);
    await owner.getByRole('navigation',{name:'Project admin'}).getByRole('button',{name:/^Groups/}).click();
    await group.getByRole('button',{name:'Remove member',exact:true}).click();
    await expect(group.getByRole('button',{name:'Remove member',exact:true})).toHaveCount(0);
    expect(await call(browserClient)).toMatchObject({status:401,body:{error:'invalid_token'}});
    await owner.getByRole('navigation',{name:'Project admin'}).getByRole('button',{name:'API Resources',exact:true}).click();
    await applyPermission(region,email);
    await ensureCardExpanded(region,resourceName);
    await expect(direct).toBeVisible();
    expect((await call(browserClient)).status).toBe(401);

    await connect(browserClient);
    await allow(browserClient);
    await browserClient.goto(primary+'/account');
    await browserClient.getByRole('button',{name:'Disconnect',exact:true}).click();
    await expect(browserClient.getByRole('heading',{name:'Authorized connections',exact:true})).toHaveCount(0);
    await browserClient.goto(rp+'/mcp-client');
    expect((await call(browserClient)).status).toBe(401);

    await connect(browserClient);
    await allow(browserClient);
    await owner.reload();
    await owner.getByRole('navigation',{name:'Project admin'}).getByRole('button',{name:'API Resources',exact:true}).click();
    await ensureCardExpanded(region,resourceName);
    await region.getByRole('button',{name:'Disconnect member',exact:true}).click();
    await expect(region.getByText('No member connections.',{exact:true})).toBeVisible();
    expect((await call(browserClient)).status).toBe(401);

    await connect(browserClient);
    await allow(browserClient);
    expect(await browserClient.evaluate(async ()=>(await fetch('/mcp-client/revoke',{method:'POST'})).status)).toBe(200);
    expect((await call(browserClient)).status).toBe(401);

    await connect(browserClient);
    await allow(browserClient);
    expect((await fixture('/fixture/mcp/online',{online:false})).status).toBe(204);
    expect(await call(browserClient)).toEqual({status:503,body:{error:'introspection_unavailable'},challenge:null});
    expect((await fixture('/fixture/mcp/online',{online:true})).status).toBe(204);
    expect((await call(browserClient)).status).toBe(200);

    await region.locator('.card-footer').getByRole('button',{name:'Disable',exact:true}).click();
    await expect(region.locator('.card-footer').getByRole('button',{name:'Enable',exact:true})).toBeVisible();
    expect((await call(browserClient)).status).toBe(401);
    await region.locator('.card-footer').getByRole('button',{name:'Enable',exact:true}).click();
    await expect(region.locator('.card-footer').getByRole('button',{name:'Disable',exact:true})).toBeVisible();
    expect((await call(browserClient)).status).toBe(401);
    await connect(browserClient);
    await allow(browserClient);

    for(const disabled of [true,false]) {
      await owner.getByRole('navigation',{name:'Project admin'}).getByRole('button',{name:/^Members & invites/}).click();
      const member=owner.getByRole('listitem').filter({has:owner.getByText(email,{exact:true})});
      await member.getByRole('button',{name:disabled?'Disable member':'Enable member',exact:true}).click();
      await member.getByRole('checkbox',{name:'Confirm membership change'}).check();
      await member.locator('.row-action-panel').getByRole('button',{name:disabled?'Disable member':'Enable member',exact:true}).click();
      await expect(member.getByText('Disabled',{exact:true})).toHaveCount(disabled?1:0);
      await owner.getByRole('navigation',{name:'Project admin'}).getByRole('button',{name:'API Resources',exact:true}).click();
      await expect(direct).toBeVisible();
      await expect(direct.getByText('Unavailable: member disabled',{exact:true})).toHaveCount(disabled?1:0);
      expect((await call(browserClient)).status).toBe(401);
    }
    await connect(browserClient);
    await signInForConsent(browserClient,email);
    await allow(browserClient);
    expect((await call(browserClient)).status).toBe(200);
    await pauseAndResumePersonalProject(operator,async()=>{
      expect((await fixtureFetch(primary+'/api/project/admin/workspace')).status).toBe(404);
      expect(await call(browserClient)).toEqual({status:503,body:{error:'introspection_unavailable'},challenge:null});
    });
    await loginProjectAdmin(owner,primary,projectAdminEmail,consolePassword);
    await owner.getByRole('navigation',{name:'Project admin'}).getByRole('button',{name:'API Resources',exact:true}).click();
    await ensureCardExpanded(region,resourceName);
    await expect(direct).toBeVisible();
    expect((await call(browserClient)).status).toBe(401);
    expect((await fixtureFetch(secondary+'/.well-known/openid-configuration')).status).toBe(200);
    await exerciseOffline({owner,operator,browser,email,region,ageRecords,projectAdminEmail,consolePassword,memberPassword,reviewedMember});
    await exerciseRootResource({owner,browser,email,subject});
  } finally {
    await clientContext.close();
  }
}

async function refresh(page,parameters={}) {
  return page.evaluate(async query=>{
    const response=await fetch('/mcp-client/refresh?'+query,{method:'POST'});
    return {status:response.status,body:await response.json()};
  },new URLSearchParams(parameters).toString());
}

const offlineConsent='Allow this client to use the listed permissions after I leave, for up to 30 days.';
const bothScopes='sample.read sample.summary';

async function signInForConsent(page,email) {
  await foregroundAuthorization(page);
  await page.getByLabel('Email',{exact:true}).fill(email);
  await page.getByLabel('Password',{exact:true}).fill('member recovered password for passkey test again');
  let response;
  // The full workflow repeatedly signs in the same member across isolated browser contexts.
  await expect.poll(async()=>{
    const signedIn=page.waitForResponse(response=>response.url()===primary+'/api/project/login' &&
      response.request().method()==='POST',{timeout:10_000});
    await page.getByRole('button',{name:'Sign in',exact:true}).click();
    response=await signedIn;
    return response.status();
  },{intervals:[5_000],timeout:65_000}).not.toBe(429);
  expect(response.ok(), 'Password sign-in returned HTTP '+response.status()).toBe(true);
}

async function approveOffline(page,client,operations=scope) {
  await connect(page,operations,{client,offline:'1'});
  const choice=page.getByRole('checkbox',{name:offlineConsent,exact:true});
  await expect(choice).not.toBeChecked();
  await choice.check();
  await allow(page,true);
}

async function exerciseRootResource({owner,browser,email,subject}) {
  await owner.reload();
  const name='Root sample resource';
  const resource=await registerResource(owner,name,rootResourceURI);
  const trailingSlash=await registerResource(owner,'Root with slash',rootResourceURI+'/');
  expect(resource.id).not.toBe(trailingSlash.id);
  const region=owner.getByRole('region',{name,exact:true});
  const client=await registerClient(owner,region,'Root sample client',[scope],true);
  await applyPermission(region,email);
  expect((await fixture('/fixture/mcp/config',{issuer:primary,uri:rootResourceURI,slot:'root',
    resourceID:resource.id,resourceSecret:resource.secret,owner:subject,clientID:client.id,
    clientSecret:client.secret,token_auth_method:client.token_auth_method})).status).toBe(204);
  const page=await browser.newPage();
  try {
    await connect(page,scope,{client:'root',offline:'1'});
    await signInForConsent(page,email);
    await expect(page.getByText(name,{exact:true})).toBeVisible();
    await expect(page.getByText(rootResourceURI,{exact:true})).toBeVisible();
    await page.getByRole('checkbox',{name:offlineConsent,exact:true}).check();
    await allow(page,true);
    expect((await call(page)).status).toBe(200);
    expect(await refresh(page,{mode:'wrong-resource'})).toMatchObject({status:400,body:{error:'invalid_target'}});
    expect(await refresh(page)).toMatchObject({status:200,body:{scope}});
    expect((await call(page)).status).toBe(200);
  } finally {
    await page.context().close();
  }
}

async function verifyOfflineReview({browser,region,email,reviewedMember,memberPassword}) {
  const otherEmail=reviewedMember;
  const slot='offline-review';
  await applyPermission(region,otherEmail,scope);
  const context=await browser.newContext();
  try {
    const consent=await context.newPage();
    const login=await context.newPage();
    const enter=async(address,password)=>{
      await login.goto(primary+'/login');
      await login.getByLabel('Email',{exact:true}).fill(address);
      await login.getByLabel('Password',{exact:true}).fill(password);
      await login.getByRole('button',{name:'Sign in',exact:true}).click();
      await expect(login.getByText(address,{exact:true})).toBeVisible();
    };
    const endpoint='/api/project/mcp/consent';
    const read=()=>consent.waitForResponse(r=>new URL(r.url()).pathname===endpoint && r.request().method()==='GET');
    const choice=consent.getByRole('checkbox',{name:offlineConsent,exact:true});
    await mountWithoutFocus(consent,'/consent');
    let reads=0;
    consent.on('request',r=>{if(new URL(r.url()).pathname===endpoint) reads++;});
    await connect(consent,scope,{client:slot,offline:'1'});
    await expect(consent.getByText('Checking sign-in…',{exact:true})).toBeVisible();
    await expect(consent.getByRole('button',{name:'Sign in',exact:true})).toHaveCount(0);
    const ownerPassword='member recovered password for passkey test again';
    await enter(email,ownerPassword);
    expect(reads).toBe(0);
    await firstAuthorizationFocus(consent);
    await expect(consent.getByText(email,{exact:true})).toBeVisible();
    await expect(choice).not.toBeChecked();
    await choice.check();
    await backgroundAuthorization(consent,login);
    const sameReview=read();
    await foregroundAuthorization(consent);
    await sameReview;
    await expect(choice).toBeChecked();

    // Keep the old UI in the headless shell, then let the real stale submit
    // return 409 and drive the page's own read path.
    await enter(email,ownerPassword);
    const conflict=consent.waitForResponse(r=>new URL(r.url()).pathname===endpoint && r.status()===409);
    await consent.getByRole('button',{name:'Allow connection'}).click();
    await conflict;
    await expect(choice).not.toBeChecked();

    await choice.check();
    await backgroundAuthorization(consent,login);
    await enter(otherEmail,memberPassword);
    await foregroundAuthorization(consent);
    await expect(consent.getByText(otherEmail,{exact:true})).toBeVisible();
    await expect(choice).not.toBeChecked();
    await allow(consent);
    expect(await refresh(consent)).toMatchObject({status:400,body:{error:'no_refresh_token'}});
    await approveOffline(consent,slot);
    expect(await refresh(consent)).toMatchObject({status:200,body:{scope}});
    await consent.goto(primary+'/account');
    const connection=consent.getByRole('listitem').filter({has:consent.getByText('Offline review client',{exact:true})});
    await connection.getByRole('button',{name:'Disconnect',exact:true}).click();
    await expect(connection).toHaveCount(0);
  } finally { await context.close(); }
}

async function exerciseOffline({owner,operator,browser,email,region,ageRecords,projectAdminEmail,consolePassword,memberPassword,reviewedMember}) {
  await owner.getByRole('navigation',{name:'Project admin'}).getByRole('button',{name:'API Resources',exact:true}).click();
  async function register(name,slot,allowOffline) {
    const client=await registerClient(owner,region,name,[scope,'sample.summary'],allowOffline);
    expect((await fixture('/fixture/mcp/config',{issuer:primary,uri:resourceURI,
      clientID:client.id,clientSecret:client.secret,token_auth_method:client.token_auth_method,slot})).status).toBe(204);
    return client.id;
  }

  const metadata=async()=> (await (await fixtureFetch(primary+'/.well-known/oauth-authorization-server')).json()).grant_types_supported;
  expect(await metadata()).toEqual(['authorization_code']);
  const id=await register('Offline sample reader','offline',false);
  const client=region.locator('.surface-inset').filter({has:owner.getByRole('heading',{name:'Offline sample reader',exact:true})});
  await applyPermission(region,email,[scope,'sample.summary']);
  const memberPermissions=permissionRow(region,email);
  await expect(memberPermissions).toHaveCount(1);
  const summarySource=memberPermissions.filter({has:region.page().locator('.permission-scope-tags code').filter({hasText:/^sample\.summary$/})});
  await expect(memberPermissions.locator('.permission-scope-tags code')).toHaveText([scope,'sample.summary']);

  const first=await (await browser.newContext()).newPage();
  const independent=await browser.newPage();
  try {
    for(const page of [first,independent])page.setDefaultTimeout(10_000);
    await first.goto(rp+'/mcp-client/connect?client=offline&offline=1');
    await expect(first.locator('body')).toContainText('invalid_scope');
    await setOfflineAccess(owner,client,true);
    expect(await metadata()).toEqual(['authorization_code','refresh_token']);
    expect((await (await fixtureFetch(primary+'/.well-known/openid-configuration')).json()).grant_types_supported)
      .toEqual(['authorization_code']);
    await register('Independent sample reader','independent',true);
    await register('Offline review client','offline-review',true);
    await verifyOfflineReview({browser,region,email,reviewedMember,memberPassword});

    await connect(first,scope,{client:'offline',offline:'1'});
    await signInForConsent(first,email);
    await expect(first.getByRole('checkbox',{name:offlineConsent,exact:true})).not.toBeChecked();
    await allow(first);
    expect(await refresh(first)).toMatchObject({status:400,body:{error:'no_refresh_token'}});
    expect((await call(first)).status).toBe(200);

    await connect(first,scope,{client:'offline',offline:'1'});
    await first.getByRole('checkbox',{name:offlineConsent,exact:true}).check();
    const callbackStarted=Promise.withResolvers();
    const callbackRelease=Promise.withResolvers();
    const holdCallback=async route=>{
      callbackStarted.resolve();
      await callbackRelease.promise;
      await route.fulfill({json:{held:true}});
    };
    await first.route(request=>request.href.startsWith(clientCallback+'?'),holdCallback,{times:1});
    const portal=await first.context().newPage();
    const submit=first.getByRole('button',{name:'Allow connection',exact:true}).click();
    try {
      await callbackStarted.promise;
      await portal.goto(primary+'/account');
      await expect(portal.getByText(/Waiting for the client to redeem/)).toBeVisible();
      ageRecords("UPDATE mcp_codes c SET expires_at=clock_timestamp()-interval '1 second' FROM mcp_grants g WHERE (g.project_id,g.id)=(c.project_id,c.grant_id) AND g.client_id='"+id+"'");
      await portal.reload();
      await expect(portal.getByText('Offline access has ended.',{exact:true})).toBeVisible();
      await expect(portal.getByRole('button',{name:'Disconnect',exact:true})).toBeVisible();
    } finally {
      callbackRelease.resolve();
      await submit;
      await portal.close();
    }
    await expect(first.locator('body')).toContainText('"held":true');
    await approveOffline(first,'offline',bothScopes);
    await first.goto(primary+'/account');
    await expect(first.getByText(/while you are away until/)).toBeVisible();
    await expect(first.getByText(bothScopes.replace(' ',' · '),{exact:true})).toBeVisible();
    await first.getByRole('button',{name:'Sign out',exact:true}).click();
    await expect(first).toHaveURL(primary+'/login');
    await first.goto(rp+'/mcp-client');
    // Join by the connection id. Its deadline must survive every rotation unchanged.
    const binding=" FROM mcp_refresh_families f JOIN mcp_grants g ON (g.project_id,g.id)=(f.project_id,f.grant_id) WHERE g.client_id='"+id+"'";
    const deadline=ageRecords('SELECT f.expires_at'+binding);
    const lifetime=Number(ageRecords("SELECT extract(epoch FROM (f.expires_at-clock_timestamp()))::integer"+binding));
    expect(lifetime).toBeGreaterThan(2591940);
    expect(lifetime).toBeLessThanOrEqual(2592000);
    ageRecords("UPDATE mcp_tokens t SET expires_at=clock_timestamp()-interval '1 second' FROM mcp_grants g WHERE (g.project_id,g.id)=(t.project_id,t.grant_id) AND g.client_id='"+id+"'");
    expect((await call(first)).status).toBe(401);
    expect(await refresh(first,{mode:'wrong-resource'})).toMatchObject({status:400,body:{error:'invalid_target'}});
    expect(await refresh(first,{mode:'wrong-client'})).toMatchObject({status:400,body:{error:'invalid_grant'}});
    expect(await refresh(first,{mode:'different-client-id'})).toMatchObject({status:400,body:{error:'invalid_request'}});
    expect(await refresh(first,{mode:'matching-client-id'})).toMatchObject({status:200,body:{scope:bothScopes,expires_in:300}});
    expect(ageRecords('SELECT f.expires_at'+binding)).toBe(deadline);
    expect((await call(first)).status).toBe(200);

    await (await editPermissionRemoval(memberPermissions,'sample.summary')).click();
    await expect(summarySource).toHaveCount(0);
    await applyPermission(region,email,'sample.summary');
    await expect(summarySource).toBeVisible();
    expect(await refresh(first,{scope:'sample.summary'})).toMatchObject({status:400,body:{error:'invalid_scope'}});
    expect(await refresh(first)).toMatchObject({status:200,body:{scope}});
    expect((await call(first,'?tool=summary')).status).toBe(403);

    await connect(independent,scope,{client:'independent',offline:'1'});
    await signInForConsent(independent,email);
    await independent.getByRole('checkbox',{name:offlineConsent,exact:true}).check();
    await allow(independent,true);
    const race=await refresh(first,{mode:'race'});
    expect(race.body.map(result=>result.status).sort()).toEqual([200,400]);
    expect(race.body).toContainEqual(expect.objectContaining({status:400,error:'invalid_grant'}));
    expect(await refresh(first)).toMatchObject({status:400,body:{error:'invalid_grant'}});
    expect((await call(first)).status).toBe(401);
    expect(await refresh(independent)).toMatchObject({status:200,body:{scope}});
    expect((await call(independent)).status).toBe(200);

    await connect(first,scope,{client:'offline',offline:'1'});
    await signInForConsent(first,email);
    await first.getByRole('checkbox',{name:offlineConsent,exact:true}).check();
    await allow(first,true);
    await first.goto(primary+'/account');
    const connection=first.getByRole('listitem').filter({has:first.getByText('Offline sample reader',{exact:true})});
    await connection.getByRole('button',{name:'Disconnect',exact:true}).click();
    await expect(connection).toHaveCount(0);
    await first.goto(rp+'/mcp-client');
    expect(await refresh(first)).toMatchObject({status:400,body:{error:'invalid_grant'}});
    expect(await refresh(independent)).toMatchObject({status:200,body:{scope}});

    await approveOffline(first,'offline');
    const readSource=memberPermissions.filter({has:region.page().locator('.permission-scope-tags code').filter({hasText:/^sample\.read$/})});
    const saveRemoval=await editPermissionRemoval(memberPermissions,scope);
    const [duringRemoval]=await Promise.all([refresh(first),saveRemoval.click()]);
    expect([200,400]).toContain(duringRemoval.status);
    await expect(readSource).toHaveCount(0);
    await applyPermission(region,email);
    await expect(readSource).toBeVisible();
    expect(await refresh(first)).toMatchObject({status:400,body:{error:'invalid_grant'}});
    expect((await call(first)).status).toBe(401);

    await approveOffline(first,'offline');
    await setOfflineAccess(owner,client,false);
    await setOfflineAccess(owner,client,true);
    expect(await refresh(first)).toMatchObject({status:400,body:{error:'invalid_grant'}});
    await approveOffline(first,'offline');
    expect(await first.evaluate(async()=> (await fetch('/mcp-client/revoke?type=refresh',{method:'POST'})).status)).toBe(200);
    expect(await refresh(first)).toMatchObject({status:400,body:{error:'invalid_grant'}});
    expect((await call(first)).status).toBe(401);

    await approveOffline(first,'offline');
    const adjustDeadline=seconds=>ageRecords("UPDATE mcp_refresh_families f SET expires_at=clock_timestamp()+make_interval(secs=>"+seconds+
      ") FROM mcp_grants g WHERE (g.project_id,g.id)=(f.project_id,f.grant_id) AND g.client_id='"+id+"'");
    adjustDeadline(45);
    const nearExpiry=await refresh(first);
    expect(nearExpiry.status).toBe(200);
    expect(nearExpiry.body.expires_in).toBeGreaterThan(0);
    expect(nearExpiry.body.expires_in).toBeLessThanOrEqual(45);
    adjustDeadline(-1);
    expect(await refresh(first)).toMatchObject({status:400,body:{error:'invalid_grant'}});
    await first.goto(primary+'/account');
    await expect(first.getByText('Offline access has ended.',{exact:true})).toBeVisible();
    ageRecords("DELETE FROM mcp_refresh_families WHERE expires_at<=clock_timestamp()");
    await first.reload();
    await expect(first.getByText('Offline access has ended.',{exact:true})).toBeVisible();
    await expect(first.getByRole('button',{name:'Disconnect',exact:true})).toBeVisible();


    await approveOffline(first,'offline');
    const navigation=owner.getByRole('navigation',{name:'Project admin'});
    await navigation.getByRole('button',{name:'Applications',exact:true}).click();
    const application=owner.getByRole('region',{name:'Offline sample reader',exact:true});
    await ensureCardExpanded(application,'Offline sample reader');
    await application.getByRole('button',{name:'Disable',exact:true}).click();
    await application.getByRole('button',{name:'Enable',exact:true}).click();
    await expect(application.getByRole('button',{name:'Disable',exact:true})).toBeVisible();
    await navigation.getByRole('button',{name:'API Resources',exact:true}).click();
    expect(await refresh(first)).toMatchObject({status:400,body:{error:'invalid_grant'}});

    await approveOffline(first,'offline');
    await region.locator('.card-footer').getByRole('button',{name:'Disable',exact:true}).click();
    await expect(region.locator('.card-footer').getByRole('button',{name:'Enable',exact:true})).toBeVisible();
    expect(await metadata()).toEqual(['authorization_code']);
    await region.locator('.card-footer').getByRole('button',{name:'Enable',exact:true}).click();
    await expect(region.locator('.card-footer').getByRole('button',{name:'Disable',exact:true})).toBeVisible();
    expect(await refresh(first)).toMatchObject({status:400,body:{error:'invalid_grant'}});

    await approveOffline(first,'offline');
    await pauseAndResumePersonalProject(operator,async()=>{
      expect((await refresh(first)).status).toBe(404);
    });
    await loginProjectAdmin(owner,primary,projectAdminEmail,consolePassword);
    expect(await refresh(first)).toMatchObject({status:400,body:{error:'invalid_grant'}});

    await connect(first,scope,{client:'offline',offline:'1'});
    await signInForConsent(first,email);
    await first.getByRole('checkbox',{name:offlineConsent,exact:true}).check();
    await allow(first,true);
    await owner.getByRole('navigation',{name:'Project admin'}).getByRole('button',{name:/^Members & invites/}).click();
    const member=owner.getByRole('listitem').filter({has:owner.getByText(email,{exact:true})});
    await member.getByRole('button',{name:'Recover account',exact:true}).click();
    await member.getByRole('checkbox',{name:'Revoke existing passkeys and sessions now',exact:true}).check();
    await member.getByRole('button',{name:'Create recovery link',exact:true}).click();
    const recovery=owner.getByRole('dialog');
    await expect(recovery.getByText('Existing passkeys, sessions, connected apps, and personal access tokens were revoked immediately.',{exact:true})).toBeVisible();
    await recovery.getByRole('button',{name:'Done',exact:true}).click();
    expect(await refresh(first)).toMatchObject({status:400,body:{error:'invalid_grant'}});
    expect((await call(first)).status).toBe(401);
  } finally {
    await first.context().close();
    await independent.context().close();
  }
}

async function verifyIntrospectionFailure(page) {
  const probe=async variant=>{
    const response=await (variant===undefined
      ? fixtureFetch(rp+'/fixture/mcp/introspection',{headers:fixtureHeaders})
      : fixture('/fixture/mcp/introspection',{case:variant}));
    expect(response.status).toBe(200);
    return (await response.json()).executions;
  };
  const before=await probe();
  try {
    for(const variant of ['active_string','scope_array','issuer_missing','issuer_array','subject_number','client_boolean',
      'expiry_string','expiry_fraction','bad_audience','token_type_object','array','null','malformed_json']){
      expect(await probe(variant)).toBe(before);
      expect(await call(page,'?direct=1')).toEqual({status:503,body:{error:'introspection_unavailable'},challenge:null});
    }
    await probe('inactive');
    expect(await call(page,'?direct=1')).toMatchObject({status:401,body:{error:'invalid_token'}});
    await probe('insufficient');
    expect(await call(page,'?direct=1')).toMatchObject({status:403,body:{error:'insufficient_scope'}});
    expect(await probe()).toBe(before);
  } finally {
    await probe('normal');
  }
  expect((await call(page,'?direct=1')).status).toBe(200);
  expect(await probe()).toBe(before+1);
}

async function verifyAccountSnapshot({browser,region,email,memberPassword}) {
  const otherEmail='group-only@example.test';
  await applyPermission(region,otherEmail,'sample.summary');
  await expect(region.getByRole('listitem').filter({hasText:'Member '+otherEmail}).filter({hasText:'sample.summary'})).toBeVisible();

  const context=await browser.newContext();
  const release=Promise.withResolvers();
  try {
    const old=await context.newPage();
    const swapped=await context.newPage();
    for(const page of [old,swapped])page.setDefaultTimeout(10_000);
    async function signIn(page,login,password) {
      await page.goto(primary+'/login');
      await page.getByLabel('Email',{exact:true}).fill(login);
      await page.getByLabel('Password',{exact:true}).fill(password);
      await page.getByRole('button',{name:'Sign in',exact:true}).click();
      await expect(page.getByText(login,{exact:true})).toBeVisible();
    }
    const snapshot=page=>page.evaluate(async()=> (await fetch('/api/project/account')).json());
    const aPassword='member recovered password for passkey test again';
    await signIn(old,email,aPassword);
    const a=await snapshot(old);
    expect(a.connections.map(connection=>connection.scopes)).toEqual([['sample.read']]);
    const started=Promise.withResolvers();
    const pathname='**/api/project/account';
    const delay=async route=>{
      started.resolve();
      await release.promise;
      await route.fulfill({json:a});
    };
    await old.route(pathname,delay,{times:1});
    await old.reload({waitUntil:'domcontentloaded'});
    await started.promise;

    await connect(swapped,'sample.summary');
    await expect(swapped.getByText('Personal',{exact:true})).toBeVisible();
    await expect(swapped.getByText(/cannot grant all requested operations/)).toBeVisible();
    const transaction=new URL(swapped.url()).searchParams.get('transaction');
    const prior=await swapped.evaluate(async transaction=>(await (await fetch('/api/project/mcp/consent?transaction='+transaction)).json()).review,transaction);
    await swapped.getByRole('button',{name:'Switch account',exact:true}).click();
    await swapped.getByLabel('Email',{exact:true}).fill(otherEmail);
    await swapped.getByLabel('Password',{exact:true}).fill(memberPassword);
    await swapped.getByRole('button',{name:'Sign in',exact:true}).click();
    await expect(swapped.getByRole('button',{name:'Allow connection',exact:true})).toBeVisible();
    expect(await postFromPage(swapped,'/api/project/mcp/consent',{transaction,review:prior,allow:true},'project')).toEqual({
      status:409,body:{error:'authorization_context_changed'}});
    await allow(swapped);
    await swapped.goto(primary+'/account');
    const b=await snapshot(swapped);
    expect(b.connections.map(connection=>connection.scopes)).toEqual([['sample.summary']]);
    expect(b.id).not.toBe(a.id);
    release.resolve();

    await expect(old.getByText(email,{exact:true})).toBeVisible();
    await expect(old.getByText('sample.read',{exact:true})).toBeVisible();
    await expect(old.getByText('sample.summary',{exact:true})).toHaveCount(0);

    const mutate=(account_id,id)=>swapped.evaluate(async ({input,session})=>{
      const {csrf}=await (await fetch('/api/project/csrf')).json();
      const response=await fetch('/api/project/mcp/connections',{method:'POST',
        headers:{'content-type':'application/json','x-csrf-token':csrf,'x-signstead-delivery-session':session},body:JSON.stringify(input)});
      return {status:response.status,body:await response.json()};
    },{input:{account_id,id},session:b.current_session_id});
    expect(await mutate(a.id,b.connections[0].id)).toEqual({status:409,body:{error:'mcp_account_changed'}});
    expect((await mutate(b.id,a.connections[0].id)).status).toBe(404);

    await old.getByRole('button',{name:'Disconnect',exact:true}).click();
    await expect(old.getByRole('status')).toHaveText('The signed-in account changed. Review its connections before making changes.');
    await expect(old.getByText(otherEmail,{exact:true})).toBeVisible();
    await expect(old.getByText('sample.summary',{exact:true})).toBeVisible();
    await expect(old.getByText('sample.read',{exact:true})).toHaveCount(0);
    expect((await snapshot(old)).connections).toEqual(b.connections);
    await signIn(swapped,otherEmail,memberPassword);
    const fresh = await snapshot(swapped);
    expect(fresh.id).toBe(b.id);
    expect(fresh.current_session_id).not.toBe(b.current_session_id);
    const disconnectButton = old.getByRole('button', { name: 'Disconnect', exact: true });
    await disconnectButton.click();
    await expect(old.getByText('Your sign-in session changed. Review the current session before continuing.')).toBeVisible();
    await expect(disconnectButton).toBeEnabled();
    expect((await snapshot(old)).connections).toEqual(b.connections);

    const session = fresh.current_session_id;
    expect(session).toMatch(/^[0-9a-f-]{36}$/);
    const aged = Bun.spawnSync([
      process.env.PG_BIN + '/psql', process.env.DATABASE_URL, '-XqAt', '-v', 'ON_ERROR_STOP=1', '-c',
      `UPDATE project_sessions SET authenticated_at = clock_timestamp() - interval '11 minutes' WHERE id = '${session}'`,
    ]);
    expect(aged.exitCode, aged.stderr.toString()).toBe(0);
    const confirmation = old.getByRole('dialog', { name: 'Confirm your identity', exact: true });
    await disconnectButton.click();
    await expect(confirmation).toBeVisible();
    await confirmation.getByRole('button', { name: 'Cancel', exact: true }).click();
    await expect(confirmation).toHaveCount(0);
    await expect(disconnectButton).toBeEnabled();
    expect((await snapshot(old)).connections).toEqual(b.connections);

    await disconnectButton.click();
    await confirmation.getByLabel('Current password', { exact: true }).fill(memberPassword);
    const disconnect = old.waitForResponse(response => response.url().endsWith('/api/project/mcp/connections')
      && response.request().method() === 'POST' && response.status() === 204, { timeout: 10_000 });
    await confirmation.getByRole('button', { name: 'Confirm password', exact: true }).click();
    const result=await disconnect;
    expect(result.status(),result.ok()?undefined:await result.text()).toBe(204);
    await expect(old.getByRole('heading',{name:'Authorized connections',exact:true})).toHaveCount(0);
    expect((await snapshot(swapped)).connections).toEqual([]);

    await signIn(swapped,email,aPassword);
    expect((await snapshot(swapped)).connections).toEqual(a.connections);
  } finally {
    release.resolve();
    await context.close();
  }
}
