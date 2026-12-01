import {expect} from '@playwright/test';
import {backgroundAuthorization,firstAuthorizationFocus,foregroundAuthorization,holdAuthorizationRead,mountWithoutFocus} from './pending-authorization.mjs';
import {fixtureFetch, primary, secondary, rp} from './network.mjs';
import {resourceURI, rootResourceURI, otherResourceURI, clientCallback, metadataPath} from './mcp-fixture.mjs';

const fixtureHeaders={'x-fixture-admin':process.env.SIGNSTEAD_TEST_FIXTURE_KEY};
const scope='sample.read';
const definitions='sample.read Read a synthetic sample\nsample.summary Summarize a synthetic sample';

async function fixture(path,body) {
  return fixtureFetch(rp+path,{method:'POST',headers:fixtureHeaders,body:JSON.stringify(body)});
}

async function openProject(page,name) {
  await page.getByRole('button',{name:/^Projects(?: |$)/}).click();
  await page.getByRole('button',{name,exact:true}).click();
  await expect(page.locator('.page-header')).toContainText(name);
}

async function delivery(page,label) {
  const dialog=page.getByRole('dialog');
  await expect(dialog.getByLabel(label)).toBeVisible();
  const result={id:await dialog.locator('code:not([data-token-authentication])').innerText(),secret:await dialog.getByLabel(label).inputValue()};
  if(label==='MCP client secret') {
    result.token_auth_method=await dialog.locator('[data-token-authentication]').innerText();
    expect(result.token_auth_method).toBe('client_secret_basic');
  }
  await dialog.getByRole('button',{name:'Done',exact:true}).click();
  return result;
}

async function registerResource(page,name,uri) {
  await page.getByRole('button',{name:'MCP authorization',exact:true}).click();
  await page.locator('.page-header').getByRole('button',{name:'Register MCP resource',exact:true}).click();
  await page.getByLabel('Resource name',{exact:true}).fill(name);
  await page.getByLabel('Exact MCP resource URI',{exact:true}).fill(uri);
  await page.getByLabel('Scopes and descriptions',{exact:true}).fill(definitions);
  await page.getByRole('button',{name:'Register resource',exact:true}).click();
  const result=await delivery(page,'Resource secret');
  await expect(page.getByRole('region',{name,exact:true}).getByText('No permissions assigned.',{exact:true})).toBeVisible();
  return result;
}

async function postFromPage(page,path,body,area='console') {
  return page.evaluate(async ({path,body,area})=>{
    const {csrf}=await (await fetch('/api/'+area+'/csrf')).json();
    const result=await fetch(path,{method:'POST',headers:{'content-type':'application/json','x-csrf-token':csrf},body:JSON.stringify(body)});
    return {status:result.status,body:await result.json()};
  },{path,body,area});
}

async function directory(page,project,email) {
  return page.evaluate(async ({project,email})=>{
    const base='/api/console/projects';
    const {projects}=await (await fetch(base)).json();
    const {members}=await (await fetch(base+'/'+projects.find(item=>item.name===project).id)).json();
    return members.find(user=>user.email===email).id;
  },{project,email});
}

async function call(page,suffix='') {
  return page.evaluate(async suffix=>{
    const response=await fetch('/mcp-client/call'+suffix);
    return {body:await response.json(),status:response.status,challenge:response.headers.get('www-authenticate')};
  },suffix);
}

async function applyPermission(region,subject,operation=scope) {
  await region.getByRole('combobox',{name:'Member or group',exact:true}).selectOption({label:subject});
  await region.getByRole('combobox',{name:'Permission scope',exact:true}).selectOption(operation);
  await region.getByRole('button',{name:'Assign resource permission',exact:true}).click();
}

async function connect(page,requested='',parameters={}) {
  const query=new URLSearchParams(parameters);
  if(requested)query.set('scope',requested);
  await page.goto(rp+'/mcp-client/connect?'+query);
  await expect(page.getByRole('heading',{name:'Connect an MCP client',exact:true})).toBeVisible();
}

async function allow(page,offline=false) {
  await page.getByRole('button',{name:'Allow connection',exact:true}).click();
  await expect(page).toHaveURL(rp+'/mcp-client');
  await expect(page.locator('body')).toContainText('"connected":true');
  await expect(page.locator('body')).toContainText('"offline":'+offline);
}

export async function exerciseMcp({owner,browser,email,memberPassword,reviewedMember,websiteAccess,ageRecords}) {
  const resourceName='Synthetic sample resource';
  owner.setDefaultTimeout(10_000);
  await openProject(owner,'Second');
  const other=await registerResource(owner,'Secondary sample resource',otherResourceURI);
  const secondUser=await directory(owner,'Second',email);
  const otherPanel=owner.getByRole('region',{name:'Secondary sample resource',exact:true});
  await otherPanel.locator('summary').filter({hasText:'Register MCP client'}).click();
  await otherPanel.getByLabel('MCP client name',{exact:true}).fill('Secondary read-only client');
  await otherPanel.getByLabel('MCP callback URL',{exact:true}).fill(clientCallback);
  await otherPanel.getByRole('checkbox',{name:/sample.read /}).check();
  await otherPanel.getByRole('button',{name:'Register MCP client',exact:true}).click();
  const secondClient=await delivery(owner,'MCP client secret');
  expect((await fixture('/fixture/mcp/config',{issuer:secondary,uri:otherResourceURI,slot:'secondary',
    resourceID:other.id,resourceSecret:other.secret,owner:secondUser,clientID:secondClient.id,
    clientSecret:secondClient.secret,token_auth_method:secondClient.token_auth_method})).status).toBe(204);
  await applyPermission(otherPanel,email);
  await expect(otherPanel.getByRole('listitem').filter({hasText:'Member '+email})).toBeVisible();
  const secondBrowser=await browser.newPage();
  try {
    await connect(secondBrowser,'',{client:'secondary'});
    await expect(secondBrowser).toHaveURL(new RegExp('^'+secondary+'/consent'));
    await expect(secondBrowser.getByText('Second',{exact:true})).toBeVisible();
    await secondBrowser.getByLabel('Email',{exact:true}).fill(email);
    await secondBrowser.getByLabel('Password',{exact:true}).fill(memberPassword+' second');
    await secondBrowser.getByRole('button',{name:'Sign in',exact:true}).click();
    await allow(secondBrowser);
    expect((await call(secondBrowser)).status).toBe(200);
    expect((await call(secondBrowser,'?tool=summary')).status).toBe(403);
  } finally {
    await secondBrowser.context().close();
  }

  await openProject(owner,'Personal');
  const resource=await registerResource(owner,resourceName,resourceURI);
  await openProject(owner,'Second');
  await owner.getByRole('button',{name:'MCP authorization',exact:true}).click();
  await expect(owner.locator('main')).not.toContainText(resource.id);
  await openProject(owner,'Personal');
  await owner.getByRole('button',{name:'MCP authorization',exact:true}).click();
  const region=owner.getByRole('region',{name:resourceName,exact:true});
  const resourceID=resource.id;
  await expect(region).toContainText(resourceID);
  await expect(owner.getByLabel('Resource secret')).toHaveCount(0);
  await region.locator('summary').filter({hasText:'Register MCP client'}).click();
  await region.getByLabel('MCP client name',{exact:true}).fill('Local sample reader');
  await region.getByLabel('MCP callback URL',{exact:true}).fill(clientCallback);
  await region.getByRole('checkbox',{name:/sample.read /}).check();
  await region.getByRole('checkbox',{name:/sample.summary /}).check();
  await region.getByRole('button',{name:'Register MCP client',exact:true}).click();
  const client=await delivery(owner,'MCP client secret');
  const subject=await directory(owner,'Personal',email);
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
    const unknown=await fixtureFetch(primary+'/oauth/'+endpoint,{method:'POST',
      headers:{authorization:'Basic '+Buffer.from(entry.id+':'+entry.secret).toString('base64')},body:extensions});
    expect(unknown.status).toBe(200);
    if(endpoint==='introspect')expect(await unknown.json()).toEqual({active:false});
  }
  await owner.locator('.page-header').getByRole('button',{name:'Register MCP resource',exact:true}).click();
  await owner.getByLabel('Resource name',{exact:true}).fill(resourceName);
  await owner.getByLabel('Exact MCP resource URI',{exact:true}).fill(resourceURI);
  await owner.getByLabel('Scopes and descriptions',{exact:true}).fill(definitions);
  await owner.getByRole('button',{name:'Register resource',exact:true}).click();
  const registration=owner.getByRole('dialog',{name:'Register an MCP resource',exact:true});
  await expect(registration.getByRole('alert')).toContainText('This resource URI is already registered in this project.');
  await registration.getByRole('button',{name:'Cancel',exact:true}).click();

  await applyPermission(region,email);
  const direct=region.getByRole('listitem').filter({hasText:'Member '+email});
  await expect(direct).toBeVisible();
  await owner.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Groups/}).click();
  await owner.getByLabel('Create a group',{exact:true}).fill('Sample readers');
  await owner.getByRole('button',{name:'Create group',exact:true}).click();
  const group=owner.getByRole('region',{name:'Sample readers',exact:true});
  await group.getByRole('combobox',{name:'Add member to group',exact:true}).selectOption({label:email});
  await group.getByRole('button',{name:'Add member',exact:true}).click();
  await expect(group.getByRole('button',{name:'Remove member',exact:true})).toBeVisible();
  await owner.getByRole('button',{name:'MCP authorization',exact:true}).click();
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

    await direct.getByRole('button',{name:'Remove resource permission',exact:true}).click();
    await expect(direct).toHaveCount(0);
    expect((await call(browserClient)).status).toBe(200);
    await owner.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Groups/}).click();
    await group.getByRole('button',{name:'Remove member',exact:true}).click();
    await expect(group.getByRole('button',{name:'Remove member',exact:true})).toHaveCount(0);
    expect(await call(browserClient)).toMatchObject({status:401,body:{error:'invalid_token'}});
    await owner.getByRole('button',{name:'MCP authorization',exact:true}).click();
    await applyPermission(region,email);
    await expect(direct).toBeVisible();
    expect((await call(browserClient)).status).toBe(401);

    await connect(browserClient);
    await allow(browserClient);
    await browserClient.goto(primary+'/account');
    await browserClient.getByRole('button',{name:'Disconnect',exact:true}).click();
    await expect(browserClient.getByRole('heading',{name:'Connected MCP tools',exact:true})).toHaveCount(0);
    await browserClient.goto(rp+'/mcp-client');
    expect((await call(browserClient)).status).toBe(401);

    await connect(browserClient);
    await allow(browserClient);
    await openProject(owner,'Personal');
    await owner.getByRole('button',{name:'MCP authorization',exact:true}).click();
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

    await region.locator('summary').filter({hasText:'Disable resource'}).click();
    await region.getByRole('checkbox',{name:/Disconnect existing grants for this resource/}).check();
    await region.getByRole('button',{name:'Disable resource',exact:true}).click();
    await expect(region.getByRole('button',{name:'Enable resource',exact:true})).toBeVisible();
    expect((await call(browserClient)).status).toBe(401);
    await region.getByRole('button',{name:'Enable resource',exact:true}).click();
    await expect(region.locator('summary').filter({hasText:'Disable resource'})).toBeVisible();
    expect((await call(browserClient)).status).toBe(401);
    await connect(browserClient);
    await allow(browserClient);

    for(const disabled of [true,false]) {
      await owner.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Members & invites/}).click();
      const member=owner.getByRole('listitem').filter({has:owner.getByText(email,{exact:true})});
      await member.getByRole('button',{name:disabled?'Disable member':'Enable member',exact:true}).click();
      await member.getByRole('checkbox',{name:'Confirm membership change'}).check();
      await member.locator('.row-action-panel').getByRole('button',{name:disabled?'Disable member':'Enable member',exact:true}).click();
      await expect(member.getByText('Disabled',{exact:true})).toHaveCount(disabled?1:0);
      await owner.getByRole('button',{name:'MCP authorization',exact:true}).click();
      await expect(direct).toBeVisible();
      await expect(direct.getByText('Unavailable: member disabled',{exact:true})).toHaveCount(disabled?1:0);
      expect((await call(browserClient)).status).toBe(401);
    }
    await connect(browserClient);
    await signInForConsent(browserClient,email);
    await allow(browserClient);
    expect((await call(browserClient)).status).toBe(200);
    await owner.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Overview/}).click();
    await owner.getByRole('checkbox',{name:/Pause sign-in and revoke/}).check();
    await owner.getByRole('button',{name:'Pause login domain',exact:true}).click();
    await expect(owner.locator('.page-eyebrow').getByText('Paused',{exact:true})).toBeVisible();
    await owner.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Applications/}).click();
    await expect(owner.getByText('Project sign-in is unavailable. Saved assignments are shown below.')).toBeVisible();
    await owner.getByRole('button',{name:'MCP authorization',exact:true}).click();
    await expect(owner.getByText('MCP is unavailable for this project. Saved permissions are shown below.')).toBeVisible();
    await expect(direct).toBeVisible();
    await owner.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Overview/}).click();
    expect(await call(browserClient)).toEqual({status:503,body:{error:'introspection_unavailable'},challenge:null});
    await owner.getByRole('checkbox',{name:/still points to this Signstead instance/}).check();
    await owner.getByRole('button',{name:'Confirm & resume domain',exact:true}).click();
    await expect(owner.getByRole('link',{name:'Open OIDC discovery',exact:true})).toBeVisible();
    expect((await call(browserClient)).status).toBe(401);
    expect((await fixtureFetch(secondary+'/.well-known/openid-configuration')).status).toBe(200);
    await exerciseOffline({owner,browser,email,region,ageRecords,memberPassword,reviewedMember});
    await exerciseRootResource({owner,browser,email,subject});
    await owner.getByRole('button',{name:/^Projects(?: |$)/}).click();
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
  await page.getByLabel('Email',{exact:true}).fill(email);
  await page.getByLabel('Password',{exact:true}).fill('member recovered password for passkey test again');
  await page.getByRole('button',{name:'Sign in',exact:true}).click();
}

async function approveOffline(page,client,operations=scope) {
  await connect(page,operations,{client,offline:'1'});
  const choice=page.getByRole('checkbox',{name:offlineConsent,exact:true});
  await expect(choice).not.toBeChecked();
  await choice.check();
  await allow(page,true);
}

async function exerciseRootResource({owner,browser,email,subject}) {
  await openProject(owner,'Personal');
  const name='Root sample resource';
  const resource=await registerResource(owner,name,rootResourceURI);
  const trailingSlash=await registerResource(owner,'Root with slash',rootResourceURI+'/');
  expect(resource.id).not.toBe(trailingSlash.id);
  const region=owner.getByRole('region',{name,exact:true});
  await region.locator('summary').filter({hasText:'Register MCP client'}).click();
  await region.getByLabel('MCP client name',{exact:true}).fill('Root sample client');
  await region.getByLabel('MCP callback URL',{exact:true}).fill(clientCallback);
  await region.getByRole('checkbox',{name:/sample.read /}).check();
  await region.getByRole('checkbox',{name:'Allow this client to request offline access',exact:true}).check();
  await region.getByRole('button',{name:'Register MCP client',exact:true}).click();
  const client=await delivery(owner,'MCP client secret');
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

async function exerciseOffline({owner,browser,email,region,ageRecords,memberPassword,reviewedMember}) {
  await owner.getByRole('button',{name:'MCP authorization',exact:true}).click();
  async function register(name,slot,allowOffline) {
    const formToggle=region.locator('summary').filter({hasText:'Register MCP client'});
    const clientName=region.getByLabel('MCP client name',{exact:true});
    await expect(formToggle).toBeVisible();
    if (!(await clientName.isVisible())) await formToggle.click();
    await clientName.fill(name);
    await region.getByLabel('MCP callback URL',{exact:true}).fill(clientCallback);
    await region.getByRole('checkbox',{name:/sample.read /}).check();
    await region.getByRole('checkbox',{name:/sample.summary /}).check();
    await region.getByRole('checkbox',{name:'Allow this client to request offline access',exact:true}).setChecked(allowOffline);
    await region.getByRole('button',{name:'Register MCP client',exact:true}).click();
    const client=await delivery(owner,'MCP client secret');
    await expect(region.getByRole('checkbox',{name:'Allow this client to request offline access',exact:true})).not.toBeChecked();
    expect((await fixture('/fixture/mcp/config',{issuer:primary,uri:resourceURI,
      clientID:client.id,clientSecret:client.secret,token_auth_method:client.token_auth_method,slot})).status).toBe(204);
    return client.id;
  }

  const metadata=async()=> (await (await fixtureFetch(primary+'/.well-known/oauth-authorization-server')).json()).grant_types_supported;
  expect(await metadata()).toEqual(['authorization_code']);
  const id=await register('Offline sample reader','offline',false);
  const client=region.locator('.surface-inset').filter({has:owner.getByRole('heading',{name:'Offline sample reader',exact:true})});
  await applyPermission(region,email,'sample.summary');
  const summarySource=region.getByRole('listitem').filter({hasText:'Member '+email}).filter({hasText:'sample.summary'});
  await expect(summarySource).toBeVisible();

  const first=await (await browser.newContext()).newPage();
  const independent=await browser.newPage();
  try {
    for(const page of [first,independent])page.setDefaultTimeout(10_000);
    await first.goto(rp+'/mcp-client/connect?client=offline&offline=1');
    await expect(first.locator('body')).toContainText('invalid_scope');
    await client.getByRole('button',{name:'Allow offline requests',exact:true}).click();
    await expect(client.getByRole('button',{name:'Disable offline access',exact:true})).toBeVisible();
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

    await summarySource.getByRole('button',{name:'Remove resource permission',exact:true}).click();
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
    const readSource=region.getByRole('listitem').filter({hasText:'Member '+email}).filter({hasText:'sample.read'});
    const [duringRemoval]=await Promise.all([
      refresh(first),readSource.getByRole('button',{name:'Remove resource permission',exact:true}).click(),
    ]);
    expect([200,400]).toContain(duringRemoval.status);
    await expect(readSource).toHaveCount(0);
    await applyPermission(region,email);
    await expect(readSource).toBeVisible();
    expect(await refresh(first)).toMatchObject({status:400,body:{error:'invalid_grant'}});
    expect((await call(first)).status).toBe(401);

    await approveOffline(first,'offline');
    await client.getByRole('checkbox',{name:/Disconnect existing offline grants/}).check();
    await client.getByRole('button',{name:'Disable offline access',exact:true}).click();
    await expect(client.getByRole('button',{name:'Allow offline requests',exact:true})).toBeVisible();
    await client.getByRole('button',{name:'Allow offline requests',exact:true}).click();
    await expect(client.getByRole('button',{name:'Disable offline access',exact:true})).toBeVisible();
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
    await client.getByRole('checkbox',{name:/Disconnect existing grants for this client/}).check();
    await client.getByRole('button',{name:'Disable MCP client',exact:true}).click();
    await client.getByRole('button',{name:'Enable MCP client',exact:true}).click();
    await expect(client.getByRole('button',{name:'Disable MCP client',exact:true})).toBeVisible();
    expect(await refresh(first)).toMatchObject({status:400,body:{error:'invalid_grant'}});

    await approveOffline(first,'offline');
    await region.locator('summary').filter({hasText:'Disable resource'}).click();
    await region.getByRole('checkbox',{name:/Disconnect existing grants for this resource/}).check();
    await region.getByRole('button',{name:'Disable resource',exact:true}).click();
    await expect(region.getByRole('button',{name:'Enable resource',exact:true})).toBeVisible();
    expect(await metadata()).toEqual(['authorization_code']);
    await region.getByRole('button',{name:'Enable resource',exact:true}).click();
    await expect(region.locator('summary').filter({hasText:'Disable resource'})).toBeVisible();
    expect(await refresh(first)).toMatchObject({status:400,body:{error:'invalid_grant'}});

    await approveOffline(first,'offline');
    await owner.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Overview/}).click();
    await owner.getByRole('checkbox',{name:/Pause sign-in and revoke/}).check();
    await owner.getByRole('button',{name:'Pause login domain',exact:true}).click();
    await expect(owner.locator('.page-eyebrow').getByText('Paused',{exact:true})).toBeVisible();
    expect((await refresh(first)).status).toBe(404);
    await owner.getByRole('checkbox',{name:/still points to this Signstead instance/}).check();
    await owner.getByRole('button',{name:'Confirm & resume domain',exact:true}).click();
    await expect(owner.getByRole('link',{name:'Open OIDC discovery',exact:true})).toBeVisible();
    expect(await refresh(first)).toMatchObject({status:400,body:{error:'invalid_grant'}});

    await connect(first,scope,{client:'offline',offline:'1'});
    await signInForConsent(first,email);
    await first.getByRole('checkbox',{name:offlineConsent,exact:true}).check();
    await allow(first,true);
    await owner.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Members & invites/}).click();
    const member=owner.getByRole('listitem').filter({has:owner.getByText(email,{exact:true})});
    await member.getByRole('button',{name:'Recover account',exact:true}).click();
    await member.getByRole('checkbox',{name:'Revoke existing passkeys and sessions now',exact:true}).check();
    await member.getByRole('button',{name:'Create recovery link',exact:true}).click();
    const recovery=owner.getByRole('dialog');
    await expect(recovery.getByText('Existing passkeys and sessions were revoked immediately.',{exact:true})).toBeVisible();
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

    const mutate=(account_id,id)=>swapped.evaluate(async input=>{
      const {csrf}=await (await fetch('/api/project/csrf')).json();
      const response=await fetch('/api/project/mcp/connections',{method:'POST',
        headers:{'content-type':'application/json','x-csrf-token':csrf},body:JSON.stringify(input)});
      return {status:response.status,body:await response.json()};
    },{account_id,id});
    expect(await mutate(a.id,b.connections[0].id)).toEqual({status:409,body:{error:'mcp_account_changed'}});
    expect((await mutate(b.id,a.connections[0].id)).status).toBe(404);

    await old.getByRole('button',{name:'Disconnect',exact:true}).click();
    await expect(old.getByRole('status')).toHaveText('The signed-in account changed. Review its connections before making changes.');
    await expect(old.getByText(otherEmail,{exact:true})).toBeVisible();
    await expect(old.getByText('sample.summary',{exact:true})).toBeVisible();
    await expect(old.getByText('sample.read',{exact:true})).toHaveCount(0);
    expect((await snapshot(old)).connections).toEqual(b.connections);
    await old.getByRole('button',{name:'Disconnect',exact:true}).click();
    await expect(old.getByRole('heading',{name:'Connected MCP tools',exact:true})).toHaveCount(0);
    expect((await snapshot(swapped)).connections).toEqual([]);

    await signIn(swapped,email,aPassword);
    expect((await snapshot(swapped)).connections).toEqual(a.connections);
  } finally {
    release.resolve();
    await context.close();
  }
}
