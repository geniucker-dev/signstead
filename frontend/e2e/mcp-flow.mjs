import {expect} from '@playwright/test';
import {fixtureFetch, primary, secondary, rp} from './network.mjs';
import {resourceURI, otherResourceURI, clientCallback, metadataPath} from './mcp-fixture.mjs';

const fixtureHeaders={'x-fixture-admin':process.env.SIGNSTEAD_TEST_FIXTURE_KEY};
const scope='sample.read';
const definitions='sample.read Read a synthetic sample\nsample.summary Summarize a synthetic sample';

async function fixture(path,body) {
  return fixtureFetch(rp+path,{method:'POST',headers:fixtureHeaders,body:JSON.stringify(body)});
}

async function openProject(page,name) {
  await page.getByRole('button',{name:'Projects',exact:true}).click();
  await page.getByRole('button',{name,exact:true}).click();
  await expect(page.locator('.page-heading')).toContainText(name);
}

async function delivery(page,label) {
  const dialog=page.getByRole('dialog');
  await expect(dialog.getByLabel(label)).toBeVisible();
  const result={id:await dialog.locator('code').innerText(),secret:await dialog.getByLabel(label).inputValue()};
  await dialog.getByRole('button',{name:'Done',exact:true}).click();
  return result;
}

async function registerResource(page,name,uri) {
  await page.getByRole('button',{name:'MCP resources',exact:true}).click();
  await page.getByLabel('Resource name',{exact:true}).fill(name);
  await page.getByLabel('Exact MCP resource URI',{exact:true}).fill(uri);
  await page.getByLabel('Scopes and descriptions',{exact:true}).fill(definitions);
  await page.getByRole('button',{name:'Register resource',exact:true}).click();
  const result=await delivery(page,'Resource secret');
  await expect(page.getByRole('region',{name,exact:true}).getByText('No permissions assigned.',{exact:true})).toBeVisible();
  return result;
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

async function connect(page,requested='') {
  await page.goto(rp+'/mcp-client/connect'+(requested?'?scope='+encodeURIComponent(requested):''));
  await expect(page.getByRole('heading',{name:'Connect an MCP client',exact:true})).toBeVisible();
}

async function allow(page) {
  await page.getByRole('button',{name:'Allow connection',exact:true}).click();
  await expect(page).toHaveURL(rp+'/mcp-client');
  await expect(page.locator('body')).toContainText('"connected":true');
}

export async function exerciseMcp({owner,browser,email,memberPassword,websiteAccess}) {
  const resourceName='Synthetic Sample';
  owner.setDefaultTimeout(10_000);
  await openProject(owner,'Second');
  const other=await registerResource(owner,'Separate Sample resource',otherResourceURI);
  const secondUser=await directory(owner,'Second',email);
  expect((await fixture('/fixture/mcp/config',{issuer:secondary,uri:otherResourceURI,
    resourceID:other.id,resourceSecret:other.secret,owner:secondUser})).status).toBe(204);

  await openProject(owner,'Personal');
  const resource=await registerResource(owner,resourceName,resourceURI);
  const region=owner.getByRole('region',{name:resourceName,exact:true});
  await region.getByLabel('MCP client name',{exact:true}).fill('Local Sample reader');
  await region.getByLabel('MCP callback URL',{exact:true}).fill(clientCallback);
  await region.getByRole('checkbox',{name:/sample.read /}).check();
  await region.getByRole('checkbox',{name:/sample.summary /}).check();
  await region.getByRole('button',{name:'Register MCP client',exact:true}).click();
  const client=await delivery(owner,'MCP client secret');
  const subject=await directory(owner,'Personal',email);
  expect((await fixture('/fixture/mcp/config',{issuer:primary,uri:resourceURI,resourceID:resource.id,
    resourceSecret:resource.secret,clientID:client.id,clientSecret:client.secret,owner:subject})).status).toBe(204);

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

  await applyPermission(region,email);
  const direct=region.getByRole('listitem').filter({hasText:'Member '+email});
  await expect(direct).toBeVisible();
  await owner.getByRole('button',{name:'Groups',exact:true}).click();
  await owner.getByLabel('Group name',{exact:true}).first().fill('Sample readers');
  await owner.getByRole('button',{name:'Create group',exact:true}).click();
  const group=owner.getByRole('region',{name:'Sample readers',exact:true});
  await group.getByRole('combobox',{name:'Member',exact:true}).selectOption({label:email});
  await group.getByRole('button',{name:'Add member',exact:true}).click();
  await expect(group.getByRole('button',{name:'Remove member',exact:true})).toBeVisible();
  await owner.getByRole('button',{name:'MCP resources',exact:true}).click();
  await applyPermission(region,'Group Sample readers');
  const grouped=region.getByRole('listitem').filter({hasText:'Group Sample readers'});
  await expect(grouped).toBeVisible();

  const browserClient=await browser.newPage();
  browserClient.setDefaultTimeout(10_000);
  try {
    await connect(browserClient);
    await expect(browserClient.getByText('Local Sample reader',{exact:true})).toBeVisible();
    await browserClient.getByLabel('Email',{exact:true}).fill(email);
    await browserClient.getByLabel('Password',{exact:true}).fill('member recovered password for passkey test again');
    await browserClient.getByRole('button',{name:'Sign in',exact:true}).click();
    await expect(browserClient.getByText('Read a synthetic sample',{exact:false})).toBeVisible();
    await expect(browserClient.getByText(resourceName+' · '+resourceURI,{exact:true})).toBeVisible();
    await browserClient.getByRole('button',{name:'Deny connection',exact:true}).click();
    await expect(browserClient.locator('body')).toContainText('access_denied');
    expect((await call(browserClient)).status).toBe(401);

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
    await owner.getByRole('button',{name:'Groups',exact:true}).click();
    await group.getByRole('button',{name:'Remove member',exact:true}).click();
    await expect(group.getByRole('button',{name:'Remove member',exact:true})).toHaveCount(0);
    expect(await call(browserClient)).toMatchObject({status:401,body:{error:'invalid_token'}});
    await owner.getByRole('button',{name:'MCP resources',exact:true}).click();
    await applyPermission(region,email);
    await expect(direct).toBeVisible();
    expect((await call(browserClient)).status).toBe(401);

    await connect(browserClient);
    await allow(browserClient);
    await browserClient.goto(primary+'/account');
    await browserClient.getByRole('button',{name:'Disconnect',exact:true}).click();
    await expect(browserClient.getByText('No active connections.',{exact:true})).toBeVisible();
    await browserClient.goto(rp+'/mcp-client');
    expect((await call(browserClient)).status).toBe(401);

    await connect(browserClient);
    await allow(browserClient);
    await openProject(owner,'Personal');
    await owner.getByRole('button',{name:'MCP resources',exact:true}).click();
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

    await region.getByRole('checkbox',{name:/Disconnect existing grants for this resource/}).check();
    await region.getByRole('button',{name:'Disable resource',exact:true}).click();
    await expect(region.getByRole('button',{name:'Enable resource',exact:true})).toBeVisible();
    expect((await call(browserClient)).status).toBe(401);
    await region.getByRole('button',{name:'Enable resource',exact:true}).click();
    await expect(region.getByRole('button',{name:'Disable resource',exact:true})).toBeVisible();
    expect((await call(browserClient)).status).toBe(401);
    await connect(browserClient);
    await allow(browserClient);

    await owner.getByRole('button',{name:'Overview',exact:true}).click();
    await owner.getByRole('checkbox',{name:/Pause sign-in/}).check();
    await owner.getByRole('button',{name:'Pause login domain',exact:true}).click();
    await expect(owner.getByText('Paused',{exact:true})).toBeVisible();
    expect(await call(browserClient)).toEqual({status:503,body:{error:'introspection_unavailable'},challenge:null});
    await owner.getByRole('button',{name:'Start same-domain review',exact:true}).click();
    await expect(owner.getByRole('link',{name:'Open HTTPS probe',exact:true})).toBeVisible();
    await owner.getByLabel('Probe response',{exact:true}).fill(await (await fixtureFetch(primary+'/.well-known/signstead-domain-verify')).text());
    await owner.getByRole('button',{name:'Confirm and resume',exact:true}).click();
    await expect(owner.getByRole('link',{name:'OIDC discovery',exact:true})).toBeVisible();
    expect((await call(browserClient)).status).toBe(401);
    expect((await fixtureFetch(secondary+'/.well-known/openid-configuration')).status).toBe(200);
    await owner.getByRole('button',{name:'Projects',exact:true}).click();
  } finally {
    await browserClient.context().close();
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
      expect(await call(page)).toEqual({status:503,body:{error:'introspection_unavailable'},challenge:null});
    }
    await probe('inactive');
    expect(await call(page)).toMatchObject({status:401,body:{error:'invalid_token'}});
    await probe('insufficient');
    expect(await call(page)).toMatchObject({status:403,body:{error:'insufficient_scope'}});
    expect(await probe()).toBe(before);
  } finally {
    await probe('normal');
  }
  expect((await call(page)).status).toBe(200);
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

    await signIn(swapped,otherEmail,memberPassword);
    await connect(swapped,'sample.summary');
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
    await expect(old.getByText('No active connections.',{exact:true})).toBeVisible();
    expect((await snapshot(swapped)).connections).toEqual([]);

    await signIn(swapped,email,aPassword);
    expect((await snapshot(swapped)).connections).toEqual(a.connections);
  } finally {
    release.resolve();
    await context.close();
  }
}
