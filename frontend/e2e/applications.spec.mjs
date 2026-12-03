import {checkedRequest,chooseLanguage,createActiveProject,ensureCardExpanded,projectAdminApi,revealCardSecret} from './console-ui.mjs';
import {expect,test} from '@playwright/test';
import {createHash,createPublicKey,randomBytes,verify} from 'node:crypto';
import {mkdir} from 'node:fs/promises';
import {createServer} from 'node:http';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {admin,fixtureFetch,primary,rp} from './network.mjs';

const password='synthetic applications fixture password';
const email='member@example.test';
const project='Northstar Studio';
const website='Studio Library';
const renamedWebsite='Studio Archive';
const resource='Studio Data API';
const callback=rp+'/auth/callback';
const secondCallback=rp+'/auth/alternate-callback';
const launch='https://portal.signstead.test/library';
const revisedLaunch='https://portal.signstead.test/archive';
const screenshots=process.env.SIGNSTEAD_TEST_LIVE_SHOTS ?? (process.env.SIGNSTEAD_TEST_APPLICATION_SHOTS==='1'
  ? fileURLToPath(new URL('../test-results/live-shots/', import.meta.url)) : undefined);
const desktop={width:1440,height:900};
const mobile={width:390,height:844};
const applicationPage=page=>page.locator('.page-header, .empty-state').getByRole('button',{name:'Add application',exact:true});
const card=(page,name)=>page.locator('section.card').filter({has:page.getByRole('heading',{name,exact:true})});
const button=(page,name)=>page.getByRole('button',{name,exact:true});
const dialog=(page,name)=>page.getByRole('dialog',{name,exact:true});
const fixtureHeaders={'x-fixture-admin':process.env.SIGNSTEAD_TEST_FIXTURE_KEY};

async function screenshot(page,name,{sidebar=false,desktopTarget,mobileDetail}={}) {
  if(!screenshots) return;
  await mkdir(screenshots,{recursive:true});
  for(const [layout,size] of [['desktop',desktop],['mobile',mobile]]) {
    await page.setViewportSize(size);
    if (sidebar && layout==='mobile') await page.getByRole('button',{name:/Open navigation|打开导航/}).click();
    await page.evaluate(()=>window.scrollTo(0,0));
    if (layout==='desktop' && desktopTarget) await desktopTarget.scrollIntoViewIfNeeded();
    await page.screenshot({path:join(screenshots,name+'-'+layout+'.png'),animations:'disabled'});
    if (layout==='mobile' && mobileDetail) {
      await mobileDetail.target.scrollIntoViewIfNeeded();
      await page.screenshot({path:join(screenshots,name+'-'+mobileDetail.name+'-mobile.png'),animations:'disabled'});
    }
    if (sidebar && layout==='mobile') {
      await page.getByRole('button',{name:/Close navigation|关闭导航/}).click();
      await page.screenshot({path:join(screenshots,name+'-content-mobile.png'),animations:'disabled'});
    }
  }
  await page.setViewportSize(desktop);
}

async function registerCredentials(page,name) {
  const application=card(page,name);
  await expect(application.locator('.card-collapse-trigger')).toHaveAttribute('aria-expanded','true');
  await expect(dialog(page,'Client credentials')).toHaveCount(0);
  const client=await application.getByLabel('Client ID',{exact:true}).inputValue();
  return {client,secret:await revealCardSecret(application,'Client secret')};
}


function basic({client,secret}) {
  return 'Basic '+Buffer.from(client+':'+secret).toString('base64');
}

function authorization(client,redirect) {
  const verifier=randomBytes(32).toString('base64url');
  const state=randomBytes(16).toString('hex');
  const query=new URLSearchParams({
    client_id:client,redirect_uri:redirect,response_type:'code',scope:'openid profile',state,
    code_challenge:createHash('sha256').update(verifier).digest('base64url'),
    code_challenge_method:'S256',
  });
  return {url:primary+'/oauth/authorize?'+query,verifier,state};
}

async function redeem(credentials,redirect,flow,code,resourceUri) {
  expect(code).toBeTruthy();
  const body=new URLSearchParams({
    grant_type:'authorization_code',code,redirect_uri:redirect,code_verifier:flow.verifier,
  });
  if(resourceUri) body.set('resource',resourceUri);
  if(!credentials.secret) body.set('client_id',credentials.client);
  const headers=credentials.secret?{authorization:basic(credentials)}:{};
  const response=await fixtureFetch(primary+'/oauth/token',{method:'POST',headers,body});
  expect(response.status).toBe(200);
  const tokens=await response.json();
  expect(tokens).toMatchObject({access_token:expect.any(String),id_token:expect.any(String),token_type:'Bearer'});
  return tokens;
}

async function oauthCookie(context) {
  const cookie=(await context.cookies(primary)).find(item=>item.name==='__Host-signstead-project');
  expect(cookie).toBeDefined();
  return {cookie:cookie.name+'='+cookie.value};
}

const decodeJwtPart = part => JSON.parse(Buffer.from(part, 'base64url').toString());

async function exerciseMcpIdentity(member, { name, uri, redirect, offline }) {
  const clientName = offline ? 'ChatGPT Notes Connector' : 'Identity Notes Connector';
  const scope = offline ? 'openid email notes:read offline_access' : 'openid email notes:read';
  const registration = await fixtureFetch(primary + '/oauth/register', {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: rp },
    body: JSON.stringify({
      client_name: clientName, redirect_uris: [redirect], token_endpoint_auth_method: 'none',
      grant_types: ['authorization_code'], scope,
    }),
  });
  expect(registration.status).toBe(201);
  const { client_id, grant_types, scope: registeredScope } = await registration.json();
  expect(grant_types).toEqual(['authorization_code', 'refresh_token']);
  expect(registeredScope).toBe('notes:read openid email offline_access');

  const nonce = randomBytes(16).toString('hex');
  const flow = authorization(client_id, redirect);
  const url = new URL(flow.url);
  url.searchParams.set('resource', uri);
  url.searchParams.set('scope', scope);
  url.searchParams.set('nonce', nonce);
  await member.route(redirect + '?*', route => route.fulfill({ body: 'Connector callback received' }));
  await member.goto(url.href);
  await expect(member.getByRole('heading', { name: 'Connect ' + clientName })).toBeVisible();
  await expect(member.locator('.consent-scopes code')).toHaveText(['notes:read']);
  await expect(member.locator('.auth-card-consent .callout-info')).toHaveCount(1);
  const disclosure = member.locator('.consent-scopes + .callout-info');
  const decisions = member.locator('.consent-scopes + .callout-info + form.consent-actions');
  if (offline) {
    await expect(disclosure.getByText('Account details shared on approval', { exact: true })).toBeVisible();
    await expect(disclosure.locator('.consent-disclosure-list > li')).toHaveText([
      `Signed access tokens issued to ${clientName} for ${name} include your email address (${email}).`,
      `An ID token for ${clientName} includes your account identifier and email address (${email}).`,
    ]);
    const optIn = decisions.getByRole('checkbox', { name: /Allow this client to use the listed permissions/ });
    await expect(optIn).not.toBeChecked();
    await optIn.check();
  } else {
    await expect(disclosure).toHaveText(
      `If you allow this connection, ${clientName} will also receive an ID token with your account identifier and email address (${email}).`,
    );
  }
  await Promise.all([
    member.waitForURL(result => result.origin + result.pathname === redirect),
    button(decisions, 'Allow connection').click(),
  ]);
  const result = new URL(member.url());
  expect(result.searchParams.get('state')).toBe(flow.state);
  const tokens = await redeem({ client: client_id }, redirect, flow, result.searchParams.get('code'), uri);
  expect(tokens.scope).toBe('notes:read');
  const [accessHeader, accessClaims] = tokens.access_token.split('.');
  const accessPayload = decodeJwtPart(accessClaims);
  const [idHeader, idPayload] = tokens.id_token.split('.');
  expect(decodeJwtPart(accessHeader)).toMatchObject({ alg: 'RS256', typ: 'at+jwt' });
  expect(accessPayload).toMatchObject({ aud: uri, scope: 'notes:read' });
  expect(decodeJwtPart(idHeader)).toMatchObject({ alg: 'RS256', typ: 'JWT' });
  expect(decodeJwtPart(idPayload)).toMatchObject({
    iss: primary, aud: client_id, sub: expect.stringMatching(/\S/), nonce, email, email_verified: false,
  });

  if (!offline) {
    expect(accessPayload).not.toHaveProperty('email');
    expect(tokens).not.toHaveProperty('refresh_token');
    for (const token of [tokens.access_token, tokens.id_token]) {
      const userinfo = await fixtureFetch(primary + '/oauth/userinfo', {
        headers: { authorization: 'Bearer ' + token },
      });
      expect(userinfo.status).toBe(401);
    }
    return;
  }

  expect(accessPayload).toMatchObject({ email, email_verified: false });
  const firstRefresh = tokens.refresh_token;
  expect(firstRefresh).toEqual(expect.stringMatching(/\S/));
  const refresh = refreshToken => fixtureFetch(primary + '/oauth/token', {
    method: 'POST',
    body: new URLSearchParams({
      grant_type: 'refresh_token', client_id, resource: uri, scope, refresh_token: refreshToken,
    }),
  });
  const rotated = await refresh(firstRefresh);
  expect(rotated.status).toBe(200);
  const renewed = await rotated.json();
  expect(renewed).toMatchObject({
    access_token: expect.stringMatching(/\S/), refresh_token: expect.stringMatching(/\S/), scope: 'notes:read',
  });
  expect(renewed.refresh_token).not.toBe(firstRefresh);
  expect(renewed).not.toHaveProperty('id_token');
  for (const token of [firstRefresh, renewed.refresh_token]) {
    const rejected = await refresh(token);
    expect(rejected.status).toBe(400);
    expect(await rejected.json()).toMatchObject({ error: 'invalid_grant' });
  }
}

async function exerciseDynamicJwt(page, member, navigation) {
  const name = 'JWT Notes API';
  const connector = 'Dynamic Notes Connector';
  const uri = rp + '/mcp/notes';
  const redirect = rp + '/dynamic-callback';
  await page.bringToFront();
  await button(navigation, 'API Resources').click();
  await button(page, 'Add API resource').click();
  const editor = dialog(page, 'Add API resource');
  await expect(editor).toHaveClass(/\bdialog-content-wide\b/);
  await editor.getByLabel('Resource name', { exact: true }).fill(name);
  await editor.getByLabel('Resource URI', { exact: true }).fill(uri);
  const formats = editor.locator('.choice-grid');
  await expect(formats.getByRole('radio', { name: 'Opaque token', exact: true })).toBeChecked();
  const jwtChoice = formats.locator('.choice-card').filter({
    has: page.getByRole('radio', { name: 'Signed JWT', exact: true }),
  });
  const jwtRadio = jwtChoice.getByRole('radio');
  await expect(jwtRadio).toHaveAccessibleDescription(/RS256 at\+jwt.*5 minutes/);
  await jwtChoice.click();
  await expect(jwtRadio).toBeChecked();
  await editor.getByRole('checkbox', { name: 'Allow Dynamic Client Registration (RFC 7591)' }).check();
  const offlineOption = 'Allow dynamically registered clients to request offline access';
  await editor.locator('.row-action-panel').getByRole('checkbox', { name: offlineOption, exact: true }).check();
  await editor.getByLabel('Scope', { exact: true }).fill('notes:read');
  await editor.getByLabel('Description', { exact: true }).fill('Read notes');
  await button(editor, 'Add API resource').click();
  await expect(editor).toHaveCount(0);
  await expect(dialog(page, 'Resource introspection credentials')).toHaveCount(0);
  const resourceCard = card(page, name);
  const resourceMeta = resourceCard.locator('.card-header .meta-inline');
  const editResource = button(resourceCard.locator('.card-header'), 'Edit');
  await expect(resourceMeta.getByText('JWT (RS256)', { exact: true })).toBeVisible();
  await expect(resourceMeta.getByText('Dynamic registration', { exact: true })).toBeVisible();
  await expect(resourceMeta.getByText('Dynamic offline', { exact: true })).toBeVisible();
  for (const registration of [
    { redirect_uris: [redirect] },
    {
      redirect_uris: [redirect], token_endpoint_auth_method: 'none',
      grant_types: ['authorization_code', 'refresh_token'],
    },
  ]) {
    const response = await fixtureFetch(primary + '/oauth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(registration),
    });
    expect(response.status).toBe(201);
    expect((await response.json()).grant_types).toEqual(['authorization_code', 'refresh_token']);
  }
  await expect(button(resourceCard, 'Rotate secret')).toHaveCount(0);
  await expect(resourceMeta.getByText('Email claim', { exact: true })).toHaveCount(0);

  const endpoints = resourceCard.locator('.application-endpoints');
  const primaryEndpoints = endpoints.locator(':scope > .copy-field').getByRole('textbox');
  await expect(primaryEndpoints).toHaveCount(3);
  await expect(primaryEndpoints.first()).toHaveAccessibleName('Resource URI');
  for (const [label, value] of [
    ['Resource URI', uri], ['JWKS URL', primary + '/oauth/jwks'],
    ['Registration endpoint', primary + '/oauth/register'],
  ]) {
    const field = endpoints.getByRole('textbox', { name: label, exact: true });
    await expect(field).toBeVisible();
    await expect(field).toHaveValue(value);
  }
  const protocol = endpoints.locator('details.disclosure');
  const issuerUrl = protocol.getByLabel('Issuer URL', { exact: true });
  await expect(issuerUrl).toBeHidden();
  const metadataUrl = protocol.getByLabel('OAuth Metadata URL', { exact: true });
  const resourceId = protocol.getByLabel('Resource ID', { exact: true });
  await expect(metadataUrl).toBeHidden();
  await expect(resourceId).toBeHidden();
  await protocol.locator('summary').getByText('Protocol endpoints', { exact: true }).click();
  await expect(issuerUrl).toHaveValue(primary);
  await expect(metadataUrl).toBeVisible();
  await expect(metadataUrl).toHaveValue(primary + '/.well-known/oauth-authorization-server');
  await expect(resourceId).toBeVisible();
  await expect(resourceId).toHaveValue(/\S+/);

  await button(resourceCard, 'Add permission').click();
  await resourceCard.getByRole('combobox', { name: 'Member or group' }).selectOption({ label: email });
  await expect(resourceCard.getByRole('checkbox', { name: /notes:read/ })).toBeChecked();
  await button(resourceCard, 'Assign permissions').click();
  await expect(resourceCard.getByText('Member ' + email, { exact: true })).toBeVisible();
  await exerciseMcpIdentity(member, { name, uri, redirect: rp + '/identity-callback', offline: false });

  await editResource.click();
  const edit = dialog(page, 'Edit API resource');
  const accessTokens = edit.getByRole('group', { name: 'Access tokens', exact: true });
  await expect(accessTokens.getByText('Signed JWT · RS256 (at+jwt)', { exact: true })).toBeVisible();
  await expect(accessTokens.getByRole('radio')).toHaveCount(0);
  const emailOption = edit.getByRole('checkbox', { name: 'Include member email in JWT access tokens' });
  const registrationOption = edit.getByRole('checkbox', { name: 'Allow Dynamic Client Registration (RFC 7591)' });
  const offline = edit.getByRole('checkbox', { name: offlineOption, exact: true });
  const warnings = edit.getByRole('status').and(edit.locator('.callout-warning'));
  const emailWarning = warnings.filter({ hasText: 'Saving this change disconnects active member connections for this resource.' });
  const offlineWarning = warnings.filter({ hasText: 'Saving this change revokes offline access and active refresh tokens for dynamically registered clients on this resource.' });
  await expect(emailWarning).toHaveCount(0);
  await expect(offlineWarning).toHaveCount(0);
  await emailOption.check();
  await expect(emailWarning).toBeVisible();
  await expect(offline).toBeChecked();
  await offline.uncheck();
  await expect(offlineWarning).toBeVisible();
  await offline.check();
  await expect(offlineWarning).toHaveCount(0);
  await registrationOption.uncheck();
  await expect(offline).toHaveCount(0);
  await expect(offlineWarning).toBeVisible();
  await registrationOption.check();
  await expect(offline).not.toBeChecked();
  await expect(offlineWarning).toBeVisible();
  await button(edit, 'Save changes').click();
  await expect(edit).toHaveCount(0);
  await expect(resourceMeta.getByText('Email claim', { exact: true })).toBeVisible();
  await expect(resourceMeta.getByText('Dynamic offline', { exact: true })).toHaveCount(0);

  const metadata = await (await fixtureFetch(primary + '/.well-known/oauth-authorization-server')).json();
  expect(metadata.registration_endpoint).toBe(primary + '/oauth/register');
  expect(metadata.scopes_supported).toContain('notes:read');
  const registered = await fixtureFetch(metadata.registration_endpoint, {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: rp },
    body: JSON.stringify({
      client_name: connector, redirect_uris: [redirect], token_endpoint_auth_method: 'none',
    }),
  });
  expect(registered.status).toBe(201);
  expect(registered.headers.get('access-control-allow-origin')).toBe('*');
  const { client_id, grant_types, token_endpoint_auth_method } = await registered.json();
  expect(grant_types).toEqual(['authorization_code']);
  expect(token_endpoint_auth_method).toBe('none');
  await page.reload();
  await button(navigation, 'API Resources').click();
  await ensureCardExpanded(resourceCard,name);
  await expect(resourceCard.getByRole('heading', { name: connector })).toHaveCount(0);

  const flow = authorization(client_id, redirect);
  const authorizationUrl = new URL(flow.url);
  authorizationUrl.searchParams.delete('scope');
  await member.route(redirect + '?*', route => route.fulfill({ body: 'Connector callback received' }));
  await member.goto(authorizationUrl.href);
  await expect(member.getByRole('heading', { name: 'Connect ' + connector })).toBeVisible();
  await expect(member.getByText('Read notes', { exact: true })).toBeVisible();
  const orderedDisclosure = member.locator('.consent-trust + .consent-scopes + .callout-info');
  await expect(orderedDisclosure.getByText(
    `If you allow this connection, signed access tokens issued to ${connector} for ${name} will include your email address (${email}).`,
    { exact: true },
  )).toBeVisible();
  const decisions = member.locator('.consent-scopes + .callout-info + form.consent-actions');
  await expect(button(decisions, 'Deny connection')).toBeVisible();
  await Promise.all([
    member.waitForURL(url => url.origin + url.pathname === redirect),
    button(decisions, 'Allow connection').click(),
  ]);
  const result = new URL(member.url());
  expect(result.searchParams.get('state')).toBe(flow.state);
  const response = await fixtureFetch(metadata.token_endpoint, {
    method: 'POST',
    body: new URLSearchParams({
      grant_type: 'authorization_code', client_id, code: result.searchParams.get('code'),
      redirect_uri: redirect, code_verifier: flow.verifier,
    }),
  });
  expect(response.status).toBe(200);
  const tokens = await response.json();
  expect(tokens).toMatchObject({ expires_in: 300, token_type: 'Bearer', scope: 'notes:read' });
  const [header, payload, signature] = tokens.access_token.split('.');
  const jwtHeader = decodeJwtPart(header);
  expect(jwtHeader).toMatchObject({ alg: 'RS256', typ: 'at+jwt', kid: expect.any(String) });
  const { keys } = await (await fixtureFetch(metadata.jwks_uri)).json();
  const key = createPublicKey({ format: 'jwk', key: keys.find(key => key.kid === jwtHeader.kid) });
  expect(verify('RSA-SHA256', Buffer.from(header + '.' + payload), key, Buffer.from(signature, 'base64url'))).toBe(true);
  expect(decodeJwtPart(payload)).toMatchObject({
    iss: primary, aud: uri, client_id, scope: 'notes:read', email, email_verified: false,
  });

  await page.reload();
  await button(navigation, 'API Resources').click();
  await ensureCardExpanded(resourceCard,name);
  const resourceConnector = resourceCard.locator('.resource-client-row').filter({
    has: page.getByRole('heading', { name: connector, exact: true }),
  });
  await expect(resourceConnector.locator('.meta-inline').getByText('Dynamic', { exact: true })).toBeVisible();
  await button(resourceConnector,'Edit').click();
  await expect(dialog(page,'Edit application')).toBeVisible();
  await button(dialog(page,'Edit application'),'Cancel').click();
  await button(resourceConnector,`Disable ${connector} across project`).click();
  await button(resourceConnector,`Enable ${connector} across project`).click();
  await expect(button(resourceConnector,`Disable ${connector} across project`)).toBeVisible();
  await button(navigation, 'Applications').click();
  const connectorsTab=page.getByRole('tab',{name:/Dynamic connectors/});
  await connectorsTab.click();
  const connectorCard=card(page,connector);
  await expect(connectorCard.locator('.card-header .meta-inline').getByText('Dynamic', { exact: true })).toBeVisible();
  await expect(connectorCard.locator('.card-collapse-trigger')).toHaveAttribute('aria-expanded','false');
  const hash='#'+await connectorCard.getAttribute('id');
  await page.evaluate(hash=>{location.hash=hash;},hash);
  await expect(connectorCard).toBeFocused();
  await expect(connectorCard.getByLabel('Client ID',{exact:true})).toHaveValue(client_id);
  await expect(connectorCard.getByLabel('Issuer URL',{exact:true})).toHaveCount(0);
  await expect(connectorCard.getByRole('button',{name:'Show',exact:true})).toHaveCount(0);
  await page.reload();
  await expect(connectorsTab).toHaveAttribute('aria-selected','true');
  await expect(connectorCard).toBeFocused();
  await page.evaluate(()=>history.replaceState(null,'',location.pathname+location.search));

  await button(navigation, 'API Resources').click();
  await ensureCardExpanded(resourceCard,name);
  await editResource.click();
  await offline.check();
  await button(edit, 'Save changes').click();
  await expect(edit).toHaveCount(0);
  await expect(resourceMeta.getByText('Dynamic offline', { exact: true })).toBeVisible();
  await exerciseMcpIdentity(member, { name, uri, redirect: rp + '/chatgpt-callback', offline: true });
  await page.bringToFront();
  await page.reload();
  await button(navigation, 'API Resources').click();
  await ensureCardExpanded(resourceCard,name);
  const {applications}=await checkedRequest(page,projectAdminApi+'/workspace');
  for (const app of applications.filter(app=>app.dynamic)) {
    const row=resourceCard.locator('.resource-client-row').filter({
      has:page.getByRole('heading',{name:app.name,exact:true}),
    });
    await expect(row).toBeVisible();
    await button(row,'Delete').click();
    const deletion=dialog(page,'Delete connector');
    await deletion.getByRole('checkbox').check();
    await button(deletion,'Delete connector').click();
    await expect(row).toHaveCount(0);
  }
  await button(navigation, 'Applications').click();
  await expect(page.getByRole('tab',{name:/Dynamic connectors/})).toHaveCount(0);
  await expect(card(page,renamedWebsite)).toBeVisible();
}

test('unified applications, exact redirects, public CLI, explicit consent and system languages',async({page,browser})=>{
  const pageErrors=[];
  page.setDefaultTimeout(12_000);
  const consoleErrors=[];
  function observe(tab) {
    tab.on('pageerror',error=>pageErrors.push(error.message));
    tab.on('console',message=>{
      const source=message.location().url || tab.url();
      if(message.type()==='error' && [admin,primary].some(origin=>source===origin || source.startsWith(origin+'/'))) {
        // Chromium reports expected 4xx API responses as network diagnostics.
        if(!/^Failed to load resource: the server responded with a status of 4\d\d/.test(message.text())) {
          consoleErrors.push(message.text());
        }
      }
    });
  }
  const contexts=[];
  async function open(options={}) {
    const context=await browser.newContext(options);
    contexts.push(context);
    const tab=await context.newPage();
    tab.setDefaultTimeout(12_000);
    observe(tab);
    return tab;
  }

  try {
    observe(page);
    await page.setViewportSize(desktop);
    await page.goto(process.env.SIGNSTEAD_TEST_CLAIM);
    await page.getByLabel('Administrator email',{exact:true}).fill('operator@example.test');
    await page.getByLabel('Password',{exact:true}).fill(password);
    await page.getByLabel('Confirm password',{exact:true}).fill(password);
    await button(page,'Claim instance & create administrator').click();
    const operator=page;
    page=await operator.context().newPage();
    observe(page);
    await createActiveProject(operator,project,primary,{password,administrator:page});

    const navigation=page.getByRole('navigation',{name:'Project admin'});
    const projectNavigation=navigation;
    await expect(projectNavigation.getByRole('button')).toHaveCount(6);
    for(const name of ['Overview','Applications','API Resources','Members & invites','Groups','Audit log']) {
      await expect(projectNavigation.getByRole('button',{name:new RegExp('^'+name)})).toBeVisible();
    }
    await expect(navigation.getByRole('button',{name:/MCP authorization/})).toHaveCount(0);
    await screenshot(page,'01-overview-en',{sidebar:true});
    await page.locator('.language-menu-trigger').click();
    for(const name of [/Follow system/,'English','简体中文']) {
      await expect(page.getByRole('menuitemradio',{name,exact:typeof name==='string'})).toBeVisible();
    }
    await screenshot(page,'02-language-menu');
    await page.keyboard.press('Escape');

    const enConsole=await open({locale:'ja-JP',viewport:desktop});
    await enConsole.goto(admin+'/console');
    await expect(enConsole.getByRole('heading',{name:'Sign in to Signstead'})).toBeVisible();
    await expect(enConsole.locator('html')).toHaveAttribute('lang','en');
    await enConsole.goto(primary+'/login');
    await expect(button(enConsole,'Sign in')).toBeVisible();
    await expect(enConsole.locator('html')).toHaveAttribute('lang','en');

    const zhConsole=await open({locale:'zh-CN',viewport:desktop,storageState:{cookies:await page.context().cookies(admin),origins:[]}});
    await zhConsole.goto(admin+'/console');
    await expect(zhConsole.getByRole('heading',{name:'项目',exact:true})).toBeVisible();
    await expect(zhConsole.locator('html')).toHaveAttribute('lang','zh-CN');
    expect(await zhConsole.evaluate(()=>localStorage.getItem('signstead-language'))).toBeNull();
    await button(zhConsole,project).click();
    await expect(zhConsole.getByRole('heading',{name:project,exact:true})).toBeVisible();
    await screenshot(zhConsole,'03-overview-zh-CN',{sidebar:true});
    await chooseLanguage(zhConsole,'English');
    await expect(zhConsole.getByText('Infrastructure & handoff',{exact:true})).toBeVisible();
    await expect(zhConsole.locator('html')).toHaveAttribute('lang','en');
    await chooseLanguage(zhConsole,/Follow system/);
    await expect(zhConsole.getByRole('heading',{name:project,exact:true})).toBeVisible();
    await expect(zhConsole.locator('html')).toHaveAttribute('lang','zh-CN');
    await zhConsole.goto(primary+'/login');
    await expect(button(zhConsole,'登录')).toBeVisible();
    await expect(zhConsole.locator('html')).toHaveAttribute('lang','zh-CN');

    await page.bringToFront();
    await navigation.getByRole('button',{name:/^Members & invites/}).click();
    await button(page,'Invite members').click();
    await page.getByLabel('Member email addresses',{exact:true}).fill(email);
    await button(page,'Generate invitation links').click();
    const invitation=await page.getByLabel('Invitation link',{exact:true}).inputValue();
    await button(page,'Done').click();
    const member=await open({viewport:desktop});
    await member.goto(invitation);
    await member.getByLabel('New password',{exact:true}).fill(password);
    await member.getByLabel('Confirm password',{exact:true}).fill(password);
    await button(member,'Accept invitation').click();
    await expect(member).toHaveURL(primary+'/account');

    await page.bringToFront();
    await navigation.getByRole('button',{name:/^Applications/}).click();
    await applicationPage(page).click();
    const add=dialog(page,'Add application');
    const kindGrid=add.locator('.application-kind-grid');
    const columnCount=element=>getComputedStyle(element).gridTemplateColumns.split(' ').length;
    expect(await kindGrid.evaluate(columnCount)).toBe(3);
    expect((await add.boundingBox()).width).toBeGreaterThan(640);
    await page.setViewportSize(mobile);
    expect(await kindGrid.evaluate(columnCount)).toBe(1);
    expect((await add.boundingBox()).width).toBeLessThan(mobile.width);
    await page.setViewportSize(desktop);
    await add.getByLabel('Application name',{exact:true}).fill(website);
    await add.getByLabel('Redirect URI 1',{exact:true}).fill(callback);
    await button(add,'Add redirect URI').click();
    await add.getByLabel('Redirect URI 2',{exact:true}).fill(secondCallback);
    await add.getByLabel('Launch URL (optional)',{exact:true}).fill(launch);
    await add.getByText('Advanced settings',{exact:true}).click();
    await screenshot(page,'04-add-oidc',{
      mobileDetail:{name:'advanced',target:add.getByRole('radiogroup',{name:'Token authentication'})},
    });
    await button(add,'Add application').click();
    const oidc=await registerCredentials(page,website);
    const original=card(page,website);
    await page.evaluate(() => Object.defineProperty(navigator,'clipboard',{
      configurable:true,value:{writeText:async value=>{ window.testClipboard=value; }},
    }));
    await button(original,'Copy ID').click();
    await expect(button(original,'Copied')).toBeVisible();
    await expect(original.locator('.card-collapse-trigger')).toHaveAttribute('aria-expanded','true');
    expect(await page.evaluate(()=>window.testClipboard)).toBe(oidc.client);
    await button(original,'Assign website').click();
    await expect(button(original,'Remove access')).toBeVisible();
    const filters=page.getByRole('radiogroup',{name:'Application type'});
    await expect(filters).toHaveCount(0);
    await screenshot(page,'05-applications-oidc-only');

    const session=await oauthCookie(member.context());
    for(const redirect of [callback,secondCallback]) {
      const flow=authorization(oidc.client,redirect);
      const response=await fixtureFetch(flow.url,{headers:session});
      expect(response.status).toBe(303);
      const destination=new URL(response.headers.get('location'));
      expect(destination.origin+destination.pathname).toBe(redirect);
      expect(destination.searchParams.get('state')).toBe(flow.state);
      await redeem(oidc,redirect,flow,destination.searchParams.get('code'));
    }
    await member.reload();
    await expect(member.getByRole('link',{name:website})).toHaveAttribute('href',launch);

    await page.bringToFront();
    await applicationPage(page).click();
    await add.getByRole('radio',{name:'MCP / API client',exact:true}).check();
    await expect(button(add,'Add application')).toBeDisabled();
    await button(add,'Create an API resource first').click();
    await expect(page.locator('button[aria-current=page]')).toHaveText('API Resources');
    const addResource=dialog(page,'Add API resource');
    await expect(addResource.getByLabel('Launch URL (optional)',{exact:true})).toHaveCount(0);
    await addResource.getByLabel('Resource name',{exact:true}).fill(resource);
    await addResource.getByLabel('Resource URI',{exact:true}).fill(rp+'/mcp');
    await button(addResource,'Add scope').click();
    for(const [index,[scope,description]] of [['studio.read','Read studio records'],['studio.write','Update studio records']].entries()) {
      await addResource.getByLabel('Scope',{exact:true}).nth(index).fill(scope);
      await addResource.getByLabel('Description',{exact:true}).nth(index).fill(description);
    }
    await screenshot(page,'06-add-api-mcp');
    await button(addResource,'Add API resource').click();
    await expect(dialog(page,'Resource introspection credentials')).toHaveCount(0);
    await expect(card(page,resource).getByLabel('Resource secret',{exact:true})).toHaveValue('••••••••••••••••');
    await expect(original).toHaveCount(0);
    await chooseLanguage(page,'简体中文');
    await expect(page.locator('.sidebar-nav').getByRole('button',{name:'API 资源',exact:true})).toBeVisible();
    await expect(button(page,'添加 API 资源')).toBeVisible();
    await chooseLanguage(page,'English');

    const resourceCard=card(page,resource);
    const resourceTrigger=resourceCard.locator('.card-collapse-trigger');
    await resourceTrigger.click();
    await button(resourceCard,'Copy URI').click();
    await expect(button(resourceCard,'Copied')).toBeVisible();
    await expect(resourceTrigger).toHaveAttribute('aria-expanded','false');
    expect(await page.evaluate(()=>window.testClipboard)).toBe(rp+'/mcp');
    await ensureCardExpanded(resourceCard,resource);

    await button(navigation,'Applications').click();
    await applicationPage(page).click();
    const optionalEditor=dialog(page,'Add application');
    const optionalAccess=optionalEditor.locator('details').filter({hasText:'Optional: API resource access'});
    await expect(optionalAccess).not.toHaveAttribute('open','');
    await optionalAccess.locator('summary').click();
    await expect(optionalAccess.getByRole('checkbox',{name:resource,exact:true})).not.toBeChecked();
    await optionalAccess.getByRole('checkbox',{name:resource,exact:true}).check();
    await expect(optionalAccess.locator('.tab-count')).toHaveText('1');
    await button(optionalEditor,'Cancel').click();
    await button(navigation,'API Resources').click();
    await button(resourceCard,'Add client for this resource').click();
    const addClient=dialog(page,'Add application');
    await expect(addClient.getByRole('radio',{name:'MCP / API client',exact:true})).toBeChecked();
    await expect(addClient.getByRole('checkbox',{name:resource,exact:true})).toBeChecked();
    await addClient.getByLabel('Application name',{exact:true}).fill('Studio Integration');
    await addClient.getByLabel('Redirect URI 1',{exact:true}).evaluate((element, uris)=>{
      const clipboardData=new DataTransfer();
      clipboardData.setData('text/plain',uris.join('\n'));
      element.dispatchEvent(new ClipboardEvent('paste',{clipboardData,bubbles:true,cancelable:true}));
    },[callback,rp+'/alternate-connector']);
    await expect(addClient.getByLabel('Redirect URI 2',{exact:true})).toHaveValue(rp+'/alternate-connector');
    await expect(addClient.getByRole('status')).toHaveText('Select at least one scope for each selected API resource.');
    await expect(button(addClient,'Add application')).toBeDisabled();
    await addClient.getByRole('checkbox',{name:resource,exact:true}).uncheck();
    await expect(addClient.getByRole('status')).toHaveText('Select at least one API resource and one scope for each selected resource.');
    await addClient.getByRole('checkbox',{name:resource,exact:true}).check();
    await addClient.getByRole('checkbox',{name:/studio\.read/}).check();
    await button(addClient,'Add application').click();
    await expect(dialog(page,'MCP client credentials')).toHaveCount(0);
    await expect(resourceCard.getByRole('heading',{name:'Studio Integration',exact:true})).toBeVisible();
    await button(resourceCard.locator('.resource-client-row').filter({hasText:'Studio Integration'}),'Edit').click();
    const editClient=dialog(page,'Edit application');
    await editClient.getByLabel('Application name',{exact:true}).fill('Updated Integration');
    await editClient.getByLabel('Redirect URI 1',{exact:true}).fill(secondCallback);
    await button(editClient,'Save changes').click();
    await expect(resourceCard.getByRole('heading',{name:'Updated Integration',exact:true})).toBeVisible();
    await button(navigation,'Applications').click();
    const integration=card(page,'Updated Integration');
    await expect(integration.getByText(secondCallback,{exact:true})).toBeVisible();
    await expect(resourceCard).toHaveCount(0);
    await integration.getByRole('link',{name:resource,exact:true}).click();
    await expect(resourceCard).toBeFocused();
    await button(navigation,'Applications').click();
    await screenshot(page,'07-applications');
    await button(integration,'Delete application').click();
    const deleteClient=dialog(page,'Delete application');
    await deleteClient.getByRole('checkbox').check();
    await button(deleteClient,'Delete application').click();
    await expect(integration).toHaveCount(0);

    await button(original,'Edit').click();
    const edit=dialog(page,'Edit application');
    await edit.getByLabel('Application name',{exact:true}).fill(renamedWebsite);
    const redirectInputs=edit.getByRole('textbox',{name:/^Redirect URI [0-9]+$/});
    const redirects=await redirectInputs.evaluateAll(inputs=>inputs.map(input=>input.value));
    expect(redirects).toEqual(expect.arrayContaining([callback,secondCallback]));
    await button(edit,'Remove redirect URI '+(redirects.indexOf(secondCallback)+1)).click();
    await button(edit,'Add redirect URI').click();
    await edit.getByLabel('Redirect URI 2',{exact:true}).fill(rp+'/new-callback');
    await edit.getByLabel('Launch URL (optional)',{exact:true}).fill(revisedLaunch);
    await edit.getByRole('radio',{name:'Ask for consent',exact:true}).check();
    await screenshot(page,'08-edit-application');
    await button(edit,'Save changes').click();
    const updated=card(page,renamedWebsite);
    await expect(updated.getByText(callback,{exact:true})).toBeVisible();
    await expect(updated.getByText(rp+'/new-callback',{exact:true})).toBeVisible();
    await expect(updated.getByText(secondCallback,{exact:true})).toHaveCount(0);
    const rejected=await fixtureFetch(authorization(oidc.client,secondCallback).url,{headers:session});
    expect(rejected.status).toBe(400);
    expect(rejected.headers.get('location')).toBeNull();

    const result=await fixtureFetch(rp+'/fixture/config',{
      method:'POST',headers:fixtureHeaders,body:JSON.stringify({issuer:primary,...oidc}),
    });
    expect(result.status).toBe(200);
    await member.goto(primary+'/account');
    await button(member,'Sign out').click();
    await expect(member).toHaveURL(primary+'/login');
    await member.goto(rp+'/auth/login');
    await expect(member.getByRole('heading',{name:'Sign in to '+renamedWebsite,exact:true})).toBeVisible();
    await member.getByLabel('Email',{exact:true}).fill(email);
    await member.getByLabel('Password',{exact:true}).fill(password);
    await button(member,'Sign in').click();
    const consent=member.getByRole('heading',{name:'Authorize '+renamedWebsite,exact:true});
    async function expectConsent() {
      await expect(member).toHaveURL(new RegExp('^'+primary+'/login'));
      await expect(consent).toBeVisible();
      await expect(member.getByText('Requested information',{exact:true})).toBeVisible();
      await expect(member.getByText('Account identifier',{exact:true})).toBeVisible();
      await expect(member.getByText('Profile name and username',{exact:true})).toBeVisible();
    }
    await expectConsent();
    await screenshot(member,'09-website-consent');
    await button(member,'Deny').click();
    await expect(member.locator('body')).toContainText('access_denied');
    await member.goto(rp+'/auth/login');
    await expectConsent();
    await button(member,'Allow').click();
    await expect(member).toHaveURL(rp+'/');
    await expect(member.locator('body')).toContainText('"subject"');
    await member.goto(rp+'/auth/login');
    await expect(member).toHaveURL(rp+'/');
    await expect(member.locator('body')).toContainText('"subject"');

    await member.goto(primary+'/account');
    await expect(member.getByRole('link',{name:renamedWebsite})).toHaveAttribute('href',revisedLaunch);
    const connections=card(member,'Authorized connections');
    const connection=connections.getByRole('listitem').filter({hasText:renamedWebsite});
    await expect(connection).toContainText('openid · profile');
    await screenshot(member,'10-member-account',{
      desktopTarget:connections,mobileDetail:{name:'connections',target:connections},
    });
    await button(connection,'Disconnect').click();
    await expect(connection).toHaveCount(0);
    await member.goto(rp+'/auth/login');
    await expectConsent();
    await button(member,'Allow').click();
    await expect(member).toHaveURL(rp+'/');

    await page.bringToFront();
    await button(updated,'Edit').click();
    await edit.getByLabel('Launch URL (optional)',{exact:true}).clear();
    await button(edit,'Save changes').click();
    await expect(updated.getByText('Launch URL not set',{exact:true})).toBeVisible();
    await member.goto(primary+'/account');
    await expect(member.getByRole('link',{name:renamedWebsite})).toHaveCount(0);
    await member.goto(rp+'/auth/login');
    await expect(member).toHaveURL(rp+'/');
    await expect(member.locator('body')).toContainText('"subject"');

    await page.bringToFront();
    await button(updated,'Disable').click();
    await expect(button(updated,'Enable')).toBeVisible();
    const currentSession=await oauthCookie(member.context());
    const disabled=await fixtureFetch(authorization(oidc.client,callback).url,{headers:currentSession});
    expect(disabled.status).toBe(303);
    const disabledCallback=new URL(disabled.headers.get('location'));
    expect(disabledCallback.searchParams.get('error')).toBe('unauthorized_client');
    expect(disabledCallback.searchParams.has('code')).toBe(false);
    await button(updated,'Enable').click();
    await expect(button(updated,'Disable')).toBeVisible();

    await applicationPage(page).click();
    const nativeName='Studio CLI';
    await add.getByLabel('Application name',{exact:true}).fill(nativeName);
    await add.getByRole('radio',{name:'Native / CLI',exact:true}).check();
    await add.getByLabel('Redirect URI 1',{exact:true}).fill('http://localhost/callback');
    await expect(add.getByText('Use the loopback IP address instead of localhost.',{exact:true})).toBeVisible();
    await expect(button(add,'Add application')).toBeDisabled();
    await add.getByLabel('Redirect URI 1',{exact:true}).fill('http://127.0.0.1/callback');
    await button(add,'Add application').click();
    await expect(add).toHaveCount(0);
    await expect(page.getByRole('dialog')).toHaveCount(0);
    const nativeCard=card(page,nativeName);
    await expect(nativeCard.getByText('Rotate secret',{exact:true})).toHaveCount(0);
    const native={client:await nativeCard.getByLabel('Client ID',{exact:true}).inputValue()};
    await expect(nativeCard.getByText('none',{exact:true})).toBeVisible();
    await button(nativeCard,'Assign website').click();
    await expect(button(nativeCard,'Remove access')).toBeVisible();

    const listener=createServer((request,response)=>response.end(request.url));
    await new Promise((resolve,reject)=>listener.listen(0,'127.0.0.1',resolve).once('error',reject));
    try {
      const redirect='http://127.0.0.1:'+listener.address().port+'/callback';
      const flow=authorization(native.client,redirect);
      const response=await fixtureFetch(flow.url,{headers:currentSession});
      expect(response.status).toBe(303);
      const destination=new URL(response.headers.get('location'));
      expect(destination.origin+destination.pathname).toBe(redirect);
      await member.goto(destination.href);
      await expect(member.locator('body')).toContainText(flow.state);
      const tokens=await redeem(native,redirect,flow,destination.searchParams.get('code'));
      const userinfo=()=>fixtureFetch(primary+'/oauth/userinfo',{headers:{authorization:'Bearer '+tokens.access_token}});
      expect((await userinfo()).status).toBe(200);
      const revoked=await fixtureFetch(primary+'/oauth/revoke',{
        method:'POST',body:new URLSearchParams({client_id:native.client,token:tokens.access_token}),
      });
      expect(revoked.status).toBe(200);
      expect((await userinfo()).status).toBe(401);
    } finally {
      await new Promise(resolve=>listener.close(resolve));
    }

    await exerciseDynamicJwt(page, member, navigation);
    await ensureCardExpanded(updated,renamedWebsite);

    await page.bringToFront();
    await button(updated,'Delete application').click();
    const deletion=dialog(page,'Delete application');
    await expect(deletion.getByRole('checkbox')).not.toBeChecked();
    await screenshot(page,'11-delete-application');
    await button(deletion,'Cancel').click();
    await expect(updated).toBeVisible();
    const age=Bun.spawnSync([process.env.PG_BIN+'/psql',process.env.DATABASE_URL,'-v','ON_ERROR_STOP=1','-c',
      "UPDATE project_sessions SET authenticated_at=clock_timestamp()-interval '30 minutes'"]);
    expect(age.exitCode,age.stderr.toString()).toBe(0);
    await button(updated,'Delete application').click();
    await deletion.getByRole('checkbox').check();
    const refused=page.waitForResponse(r=>r.request().method()==='DELETE' && r.url().includes('/applications/'));
    await button(deletion,'Delete application').click();
    expect(await (await refused).json()).toEqual({error:'recent_login_required'});
    const reauth=dialog(page,'Confirm your identity');
    await reauth.getByLabel('Current password',{exact:true}).fill(password);
    let deleteReplays=0;
    page.on('request',request=>{
      if(request.method()==='DELETE' && request.url().includes('/applications/')) deleteReplays++;
    });
    await page.route('**/api/project/reauthenticate', route => route.fulfill({json:{}}), {times:1});
    await button(reauth,'Confirm password').click();
    await expect(reauth.getByRole('alert')).toBeVisible();
    expect(deleteReplays).toBe(0);
    await button(reauth,'Confirm password').click();
    await expect(reauth).toHaveCount(0);
    await expect(deletion).toHaveCount(0);
    await expect(updated).toHaveCount(0);
  } finally {
    await Promise.all(contexts.map(context=>context.close()));
    expect(pageErrors,'uncaught browser errors').toEqual([]);
    expect(consoleErrors,'application console.error messages').toEqual([]);
  }
});
