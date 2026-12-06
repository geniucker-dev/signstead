import {ensureCardExpanded,revealCardSecret} from './console-ui.mjs';
import {simulatedFocus} from './console-races.mjs';
import {createDraft,openExternalCheck,chooseLanguage,claimProjectInvitation,loginProjectAdmin,openInstanceProject} from './console-ui.mjs';
import { exerciseMcp } from './mcp-flow.mjs';
import { backgroundAuthorization, firstAuthorizationFocus, foregroundAuthorization, holdAuthorizationRead, mountWithoutFocus, restoreVisibilityWithoutFocus } from './pending-authorization.mjs';
import { exercisePasskeyReview } from './passkey-review.mjs';
import { exercisePasskeys } from './passkeys.mjs';
import { exerciseDomains } from './domains.mjs';
import { exerciseGroupAccess } from './groups.mjs';
import { expect, test } from '@playwright/test';
import { randomBytes, createHash } from 'node:crypto';
import { request } from 'node:http';
import { admin, primary, secondary, rp, fixtureFetch } from './network.mjs';

const email = 'owner@example.test';
const projectAdminEmail='workspace-admin@example.test';
const consolePassword = 'private console password';
const memberPassword = 'private project password';
const callback = rp + '/auth/callback';
const login = rp + '/auth/login';
const fixtureHeaders = {'x-fixture-admin':process.env.SIGNSTEAD_TEST_FIXTURE_KEY};
const account = async page => JSON.parse(await page.locator('body').innerText());

function ageRecords(sql) {
  const pg = process.env.PG_BIN ?? Bun.spawnSync(['pg_config','--bindir']).stdout.toString().trim();
  const result = Bun.spawnSync([pg + '/psql',process.env.DATABASE_URL,'-v','ON_ERROR_STOP=1','-At','-c',sql]);
  expect(result.exitCode).toBe(0);
  return result.stdout.toString().trim();
}

// Send the authority as an HTTP header to the real listener, as a local reverse proxy would.
function upstream(port, path, host) {
  return new Promise((resolve, reject) => {
    const call = request({hostname:'127.0.0.1',port,path,headers:{Host:host}}, response => {
      response.setEncoding('utf8');
      let body = '';
      response.on('data', chunk => { body += chunk; });
      response.on('error', reject);
      response.on('end', () => resolve({status:response.statusCode,body}));
    });
    call.on('error', reject);
    call.end();
  });
}
const rawConsole = (path, host) => upstream(process.env.SIGNSTEAD_TEST_ADMIN_PORT, path, host);
const rawProject = (path, host) => upstream(process.env.SIGNSTEAD_TEST_AUTH_PORT, path, host);
const mixedHost = origin => new URL(origin).hostname.replace(/[a-z]/g, (letter, i) =>
  i % 2 ? letter : letter.toUpperCase());

async function activate(page, name, issuer, administrator) {
  await createDraft(page,name,new URL(issuer).hostname);
  await openExternalCheck(page);
  await expect(page.locator('.page-header')).toContainText(name);
  await expect(page.getByLabel('Probe response')).toBeVisible();
  await page.getByLabel('Administrator email',{exact:true}).fill(projectAdminEmail);
  expect((await fixtureFetch(issuer + '/.well-known/openid-configuration')).status).toBe(404);
  const probe = await fixtureFetch(issuer + '/.well-known/signstead-domain-verify');
  expect(probe.headers.get('cache-control')).toBe('no-store');
  const expected = await probe.text();
  expect(expected).toMatch(/^[A-Za-z0-9_-]{43}$/);
  const probePath = '/.well-known/signstead-domain-verify';
  expect(await rawProject(probePath, mixedHost(issuer)+':443')).toEqual({status:200,body:expected});
  expect((await rawProject('/.well-known/openid-configuration', mixedHost(issuer)+':443')).status).toBe(404);
  await page.getByLabel('Probe response').fill('wrong');
  await page.getByRole('button',{name:'Confirm and activate'}).click();
  await expect(page.getByRole('alert')).toContainText('expected value');
  await page.getByLabel('Probe response').fill(expected);
  await page.getByRole('button',{name:'Confirm and activate'}).click();
  const delivery=page.getByRole('dialog',{name:'Project administrator invitation'});
  const input=delivery.getByLabel('Invitation link');
  await expect(input).toBeVisible({timeout:45_000});
  const url=await input.inputValue();
  await delivery.getByRole('button',{name:'Done',exact:true}).click();
  await claimProjectInvitation(administrator,url,consolePassword,{admin:true});
  await expect(administrator.getByRole('heading',{name,exact:true})).toBeVisible();
  expect((await rawProject(probePath, mixedHost(issuer)+':443')).status).toBe(404);
  expect((await fixtureFetch(issuer + probePath)).status).toBe(404);
  for (const wellKnown of ['openid-configuration','oauth-authorization-server']) {
    const discovery = await fixtureFetch(issuer + '/.well-known/' + wellKnown);
    expect(await discovery.json()).toMatchObject({
      issuer,request_uri_parameter_supported:false,
      token_endpoint_auth_methods_supported:['client_secret_basic','client_secret_post','none'],
      code_challenge_methods_supported:['S256']
    });
  }
}

async function holdConsoleResponse(page, endpoint, method, beforeForward = false) {
  const path = '/api/console/projects';
  const pattern = new RegExp(new URL(page.url()).origin===admin
    ? endpoint === null ? path+'$' : path+'/[^/]+(?:'+endpoint+')$'
    : '/api/project/admin'+(endpoint || '/workspace')+'$');
  const arrived = Promise.withResolvers();
  const gate = Promise.withResolvers();
  const sent = Promise.withResolvers();
  let pending = false;
  let heldRequest;
  const handler = async route => {
    const request = route.request();
    if (request.method() !== method || pending) return route.fallback();
    pending = true;
    heldRequest = request;
    try {
      if (beforeForward) { arrived.resolve(); await gate.promise; }
      const response = await fixtureFetch(request.url(), {
        method, headers:await request.allHeaders(), body:request.postData() ?? undefined
      });
      if (!beforeForward) { arrived.resolve(); await gate.promise; }
      await route.fulfill({status:response.status,contentType:'application/json',body:await response.text()});
    } catch (error) {
      arrived.reject(error);
      throw error;
    } finally { sent.resolve(); }
  };
  await page.route(pattern,handler);
  return {seen:arrived.promise, release:async () => {
    const delivered=page.waitForResponse(response=>response.request()===heldRequest);
    gate.resolve();
    await Promise.all([sent.promise,delivered]);
    await page.unroute(pattern,handler);
  }};
}

async function invite(page, delayedProject) {
  await page.bringToFront();
  await page.getByRole('navigation',{name:'Project admin'}).getByRole('button',{name:/^Members & invites/}).click();
  if (delayedProject) {
    await page.getByRole('tab',{name:/^Invitation history/}).click();
    const pending=page.getByRole('listitem',{name:email+' Pending',exact:true});
    const delayed=await holdConsoleResponse(page,'/invite/resend','POST');
    await pending.getByRole('button',{name:'Replace & resend',exact:true}).click();
    await pending.getByRole('checkbox',{name:'Replace the old link',exact:true}).check();
    await pending.getByRole('button',{name:'Resend invitation',exact:true}).click();
    await delayed.seen;
    await delayed.release();
    await page.bringToFront();
    await simulatedFocus(page);
    const dialog = page.getByRole('dialog');
    await expect(dialog).toContainText(delayedProject.name,{timeout:30_000});
    await expect(dialog).toContainText(new URL(delayedProject.issuer).host);
    await expect(dialog).toContainText(email);
    await page.keyboard.press('Escape');
    await page.mouse.click(4,4);
    await expect(dialog).toBeVisible();
    await expect(dialog.getByRole('button',{name:'Copy'})).toBeVisible();
  } else {
    await page.getByRole('button',{name:'Invite members',exact:true}).click();
    await page.getByLabel('Member email addresses',{exact:true}).fill(email);
    await page.getByRole('button',{name:'Generate invitation links'}).click();
  }
  const url = await page.getByLabel('Invitation link').inputValue();
  await page.getByRole('button',{name:'Done'}).click();
  return url;
}
async function accept(page, url, password) {
  await page.goto(url);
  await expect(page.getByText(email,{exact:true})).toBeVisible({timeout:15_000});
  await page.getByLabel('New password',{exact:true}).fill(password);
  await page.getByLabel('Confirm password',{exact:true}).fill(password);
  await page.getByRole('button',{name:'Accept invitation'}).click();
  await expect(page.getByRole('heading',{name:email,exact:true})).toBeVisible();
}
async function register(page, issuer, loginUri, {
  name = 'Test website', configure = true, delayedProject, authMethod = 'client_secret_basic', allowNoPkce = false
} = {}) {
  await page.bringToFront();
  await page.getByRole('navigation',{name:'Project admin'}).getByRole('button',{name:/^Applications/}).click();
  await page.locator('.page-header, .empty-state').getByRole('button',{name:'Add application',exact:true}).click();
  await page.getByLabel('Application name').fill(name);
  await page.getByLabel('Redirect URI 1',{exact:true}).fill(callback);
  await page.getByLabel('Launch URL (optional)').fill(loginUri);
  await page.getByText('Advanced settings',{exact:true}).click();
  await page.getByRole('radio',{name:authMethod,exact:true}).click();
  if (authMethod === 'client_secret_post') {
    const exception = page.getByRole('checkbox',{name:/Allow legacy clients to omit PKCE/});
    await expect(exception).not.toBeChecked();
    if (allowNoPkce) await exception.check();
  }
  const delayed = delayedProject && await holdConsoleResponse(page,'/applications','POST');
  await page.getByRole('dialog',{name:'Add application',exact:true}).getByRole('button',{name:'Add application',exact:true}).click();
  if (delayed) {
    await delayed.seen;
    await delayed.release();
    await page.bringToFront();
    await simulatedFocus(page);
  }
  const card=page.getByRole('region',{name,exact:true});
  await expect(card.locator('.card-collapse-trigger')).toHaveAttribute('aria-expanded','true');
  const client=await card.getByLabel('Client ID',{exact:true}).inputValue();
  const secret=await revealCardSecret(card,'Client secret');
  if (configure) {
    const configured = await fixtureFetch(rp + '/fixture/config', {
      method:'POST',headers:fixtureHeaders,body:JSON.stringify({issuer,client,secret})
    });
    expect(configured.status).toBe(200);
  }
  return {client, secret, authMethod};
}
async function signIn(page, expectedIssuer, password, address=email) {
  await expect(page).toHaveURL(new RegExp('^' + expectedIssuer + '/login'));
  await page.getByLabel('Email',{exact:true}).fill(address);
  await page.getByLabel('Password',{exact:true}).fill(password);
  await page.getByRole('button',{name:'Sign in',exact:true}).click();
}
async function tokenExchange(issuer, credentials, code, verifier, redirect = callback, overrideMethod, extra = {}) {
  const method = overrideMethod ?? credentials.authMethod;
  const body = new URLSearchParams({grant_type:'authorization_code', code, redirect_uri:redirect});
  const headers = {'content-type':'application/x-www-form-urlencoded'};
  if (verifier !== undefined) body.set('code_verifier',verifier);
  if (method === 'client_secret_post' || method === 'mixed') {
    body.set('client_id',credentials.client);
    body.set('client_secret',credentials.secret);
  }
  if (method !== 'client_secret_post') {
    headers.authorization = 'Basic '+Buffer.from(credentials.client+':'+credentials.secret).toString('base64');
  }
  for (const [key, value] of Object.entries(extra.body ?? {})) body.set(key,value);
  if (extra.authorization !== undefined) headers.authorization = extra.authorization;
  return fixtureFetch(issuer + '/oauth/token',{method:'POST',headers,body});
}

async function userinfo(issuer, token) {
  return fixtureFetch(issuer + '/oauth/userinfo',{headers:{authorization:'Bearer '+token}});
}

test('claim, activate two projects, invite, assign, sign in and preserve RP data', async ({browser,page}) => {
  test.setTimeout(420_000);
  page.setDefaultTimeout(12_000);
  const memberContext = await browser.newContext();
  const member = await memberContext.newPage();
  await member.setViewportSize({width:390,height:844});
  const otherContext = await browser.newContext();
  const other = await otherContext.newPage();
  // The browser resolver and certificate settings apply to browser pages, while
  // direct HTTP assertions use Bun's HTTPS transport.
  await page.goto(process.env.SIGNSTEAD_TEST_CLAIM);
  await chooseLanguage(page,'简体中文');
  await expect(page.getByRole('heading',{name:'创建首位实例管理员'})).toBeVisible();
  await chooseLanguage(page,'English');
  await page.getByLabel('Administrator email',{exact:true}).fill(email);
  await page.getByLabel('Password',{exact:true}).fill(consolePassword);
  const claims=[];
  page.on('request',request=>{
    if (request.method()==='POST' && request.url()===admin+'/api/console/claim') {
      claims.push(Object.keys(request.postDataJSON()).sort());
    }
  });
  await page.getByLabel('Confirm password',{exact:true}).fill('Different synthetic password');
  await page.getByRole('button',{name:'Claim instance & create administrator'}).click();
  await expect(page.getByRole('alert')).toHaveText('The two passwords must match.');
  await expect(page.getByLabel('Password',{exact:true})).toHaveValue(consolePassword);
  await expect(page.getByLabel('Confirm password',{exact:true})).toHaveValue('Different synthetic password');
  expect(claims).toEqual([]);
  await page.getByLabel('Confirm password',{exact:true}).fill(consolePassword);
  await page.getByRole('button',{name:'Claim instance & create administrator'}).click();
  await expect(page.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
  expect(claims).toEqual([['email','password','token']]);

  await page.goto(admin + '/');
  await expect(page).toHaveURL(admin + '/console');
  await page.getByRole('button',{name:'Sign out',exact:true}).click();
  await expect(page.getByRole('heading',{name:'Sign in to Signstead'})).toBeVisible();
  await expect(page.getByLabel('Confirm password',{exact:true})).toHaveCount(0);
  await page.getByLabel('Email').fill(email);
  await page.getByLabel('Password',{exact:true}).fill('wrong password');
  await page.getByRole('button',{name:'Sign in',exact:true}).click();
  await expect(page.getByRole('alert')).toHaveText('Check your email and password.');
  await page.getByLabel('Password',{exact:true}).fill(consolePassword);
  await page.getByRole('button',{name:'Sign in',exact:true}).click();
  await expect(page.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
  ageRecords("UPDATE console_sessions SET authenticated_at=clock_timestamp()-interval '11 minutes'");
  await createDraft(page,'Personal',new URL(primary).host);
  const reauth=page.getByRole('dialog',{name:'Confirm your identity',exact:true});
  const editor=page.getByRole('main').locator('section').filter({
    has:page.getByRole('heading',{name:'Create project',exact:true}),
  });
  await expect(reauth).toBeVisible();
  await reauth.getByRole('button',{name:'Cancel',exact:true}).click();
  await expect(editor.getByLabel('Project name')).toHaveValue('Personal');
  await expect(editor.getByRole('alert')).toHaveCount(0);
  await editor.getByRole('button',{name:'Save as draft for DNS verification',exact:true}).click();
  await reauth.getByLabel('Current password',{exact:true}).fill(consolePassword);
  await reauth.getByRole('button',{name:'Confirm password',exact:true}).click();
  await expect(reauth).toHaveCount(0);
  await expect(editor).toHaveCount(0);
  await expect(page.locator('.page-header')).toContainText('Personal');
  await page.getByLabel('Confirm this change').check();
  await page.getByRole('button',{name:'Release draft'}).click();
  await expect(page.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
  const operator=page;
  const personal=await page.context().newPage();
  const projectB=await page.context().newPage();
  for (const tab of [personal,projectB]) tab.setDefaultTimeout(12_000);
  await activate(operator,'Personal',primary,personal);
  ageRecords("UPDATE console_sessions SET last_seen=clock_timestamp()-interval '13 hours'");
  await page.getByRole('button',{name:/^Projects(?: |$)/}).click();
  await expect(page.getByRole('heading',{name:'Sign in to Signstead'})).toBeVisible();
  await expect(page.getByRole('alert')).toHaveText('Your session expired. Sign in again.');
  await page.getByLabel('Email').fill(email);
  await page.getByLabel('Password',{exact:true}).fill(consolePassword);
  await page.getByRole('button',{name:'Sign in',exact:true}).click();
  await expect(page.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
  await activate(operator,'Second',secondary,projectB);
  page=projectB;
  const inviteB = await invite(page);
  await accept(other,inviteB,memberPassword + ' second');
  const second = await register(page,secondary,login + '?project=b');
  await page.getByLabel('Member',{exact:true}).selectOption({label:email});
  await page.getByRole('button',{name:'Assign website'}).click();
  await expect(page.getByRole('button',{name:'Remove access'})).toBeVisible();
  await other.goto(secondary + '/');
  await expect(other).toHaveURL(secondary + '/account');
  await other.getByRole('link',{name:'Test website'}).click();
  await expect(other).toHaveURL(rp + '/');
  const separate = await account(other);

  page=personal;
  const replacedInvitation = await invite(page);
  const invitation = await invite(page,{name:'Personal',issuer:primary});
  await member.goto(replacedInvitation);
  await expect(member.getByRole('alert')).toContainText('was used');
  await member.goto(invitation);
  await expect(member.getByText(email)).toBeVisible();
  const parsedInvitation = new URL(invitation);
  await other.goto(secondary + parsedInvitation.pathname + parsedInvitation.hash);
  await expect(other.getByRole('alert')).toContainText('was used');
  // The pending invitation still works on A after presenting it to B.
  await member.getByLabel('New password',{exact:true}).fill(memberPassword);
  await member.getByLabel('Confirm password',{exact:true}).fill(memberPassword);
  await member.getByRole('button',{name:'Accept invitation'}).click();
  await expect(member.getByRole('heading',{name:email,exact:true})).toBeVisible();
  await other.goto(invitation);
  await expect(other.getByRole('alert')).toContainText('was used');

  const delayedDetails = await holdConsoleResponse(operator,'','GET');
  const staleSelection=operator.getByRole('button',{name:'Personal',exact:true});
  await operator.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:'Projects',exact:true}).click();
  await staleSelection.click();
  await delayedDetails.seen;
  await openInstanceProject(operator,'Second');
  await delayedDetails.release();
  await expect(operator.getByRole('heading',{name:'Second',exact:true})).toBeVisible();
  const first = await register(page,primary,login,{delayedProject:'Personal'});
  await page.reload();
  await page.getByRole('navigation',{name:'Project admin'}).getByRole('button',{name:'Applications',exact:true}).click();
  await ensureCardExpanded(page.getByRole('region',{name:'Test website',exact:true}),'Test website');
  await member.goto(login);
  await expect(member.getByRole('heading',{name:'Application access required'})).toBeVisible();
  await expect(member.locator('main')).toContainText(email);
  await expect(member.locator('main')).toContainText('Test website');
  await chooseLanguage(member,'简体中文');
  await expect(member.getByRole('heading',{name:'需要应用访问权限'})).toBeVisible();
  await chooseLanguage(member,'English');
  await member.getByRole('button',{name:'Switch account'}).click();
  await expect(member.getByLabel('Email')).toBeVisible();
  await signIn(member,primary,memberPassword);
  await expect(member.getByRole('heading',{name:'Application access required'})).toBeVisible();
  await member.getByRole('button',{name:'Return to application'}).click();
  await expect(member.locator('body')).toContainText('access_denied');
  await page.getByLabel('Member',{exact:true}).selectOption({label:email});
  await page.getByRole('button',{name:'Assign website'}).click();
  await expect(page.getByRole('button',{name:'Remove access'})).toBeVisible();

  await member.goto(primary + '/account');
  await member.getByRole('button',{name:'Sign out',exact:true}).click();
  await expect(member).toHaveURL(primary + '/login');
  await member.goto(login);
  await signIn(member,primary,memberPassword);
  await expect(member).toHaveURL(rp + '/');
  const original = await account(member);
  expect(original.issuer).toBe(primary);
  expect(original.subject).toMatch(/^[a-f0-9-]{36}$/);
  expect(await member.evaluate(async () => (await fetch('/note',{method:'POST',body:'saved test note'})).status)).toBe(200);
  await member.evaluate(() => fetch('/auth/logout',{method:'POST'}).then(response => response.status));
  await member.goto(login);
  await expect(member).toHaveURL(rp + '/');
  expect(await account(member)).toEqual({...original,note:'saved test note'});
  await member.evaluate(() => fetch('/auth/logout',{method:'POST'}).then(response => response.status));
  await member.goto(primary + '/');
  await expect(member).toHaveURL(primary + '/account');
  await member.getByRole('button',{name:'Sign out',exact:true}).click();
  await expect(member).toHaveURL(primary + '/login');
  await member.goto(login);
  await signIn(member,primary,memberPassword);
  await expect(member).toHaveURL(rp + '/');
  expect(await account(member)).toEqual({...original,note:'saved test note'});

  const issued = await (await fixtureFetch(rp+'/fixture/tokens?issuer='+encodeURIComponent(primary),{headers:fixtureHeaders})).json();
  const profile = await userinfo(primary,issued.access);
  expect(profile.headers.get('cache-control')).toBe('no-store');
  expect(await profile.json()).toEqual({sub:original.subject});
  expect((await userinfo(primary,issued.id)).status).toBe(401);
  const postProfile = await fixtureFetch(primary + '/oauth/userinfo',{
    method:'POST',headers:{authorization:'Bearer '+issued.access}
  });
  expect(postProfile.status).toBe(200);
  expect((await postProfile.json()).sub).toBe(original.subject);
  expect((await tokenExchange(primary,first,issued.code,issued.verifier)).status).toBe(400);

  const tryAuth = async overrides => {
    // Same-browser requests go through Chromium so they carry the IdP session.
    const verifier = randomBytes(32).toString('base64url');
    const state = 'roundtrip+opaque-state';
    const query = new URLSearchParams({client_id:first.client,redirect_uri:callback,response_type:'code',
      scope:'openid email',code_challenge:createHash('sha256').update(verifier).digest('base64url'),code_challenge_method:'S256',state,...overrides});
    return member.evaluate(async ({url,verifier,state}) => {
      const response = await fetch(url,{redirect:'manual'});
      return {status:response.status,type:response.type,verifier,state};
    },{url:primary + '/oauth/authorize?' + query,verifier,state});
  };
  await member.goto(primary + '/account');
  expect((await tryAuth({redirect_uri:callback+'-other'})).status).toBe(400);
  // Read non-followed authorization redirects without injecting headers into Chromium.
  const projectCookie = (await memberContext.cookies(primary)).find(c => c.name === '__Host-signstead-project');
  expect(projectCookie).toMatchObject({domain:new URL(primary).hostname, secure:true,httpOnly:true,sameSite:'Lax',path:'/'});
  const authRequest = async (overrides = {}, append, authenticated = true, usePkce = true) => {
    const verifier = randomBytes(32).toString('base64url');
    const state = 'roundtrip+opaque-state';
    const query = new URLSearchParams({client_id:first.client,redirect_uri:callback,response_type:'code',
      scope:'openid email',code_challenge:createHash('sha256').update(verifier).digest('base64url'),code_challenge_method:'S256',state,...overrides});
    if (!usePkce) {
      query.delete('code_challenge');
      query.delete('code_challenge_method');
    }
    if (append) query.append(...append);
    const headers = authenticated ? {cookie:`${projectCookie.name}=${projectCookie.value}`} : {};
    const result = await fixtureFetch(primary + '/oauth/authorize?' + query,{redirect:'manual',headers});
    return {result,verifier,state};
  };
  function expectCallbackError({result,state}, error) {
    expect(result.status).toBe(303);
    const target = new URL(result.headers.get('location'));
    expect(target.origin + target.pathname).toBe(callback);
    expect(target.searchParams.get('error')).toBe(error);
    expect(target.searchParams.get('iss')).toBe(primary);
    expect(target.searchParams.get('state')).toBe(state);
    expect(target.searchParams.has('code')).toBe(false);
  }
  expectCallbackError(await authRequest({code_challenge_method:'plain'}),'invalid_request');
  expectCallbackError(await authRequest({},['scope','profile']),'invalid_request');
  expectCallbackError(await authRequest({request_uri:rp+'/unsupported'}),'invalid_request');
  expectCallbackError(await authRequest({prompt:'none'},undefined,false),'login_required');
  const silentSuccess = await authRequest({prompt:'none'});
  expect(new URL(silentSuccess.result.headers.get('location')).searchParams.has('code')).toBe(true);
  await member.goto(primary + '/oauth/authorize?client_id=invalid');
  await expect(member.getByRole('heading',{name:'Application sign-in unavailable'})).toBeVisible();
  await expect(member.getByRole('link',{name:'Go to your account'})).toHaveAttribute('href','/account');

  await member.evaluate(() => localStorage.removeItem('signstead-language'));
  const expiredTab = await memberContext.newPage();
  await expiredTab.goto(primary + '/account');
  await expiredTab.evaluate(async url => {
    // The fixture transport does not store browser cookies, so start this flow in Chromium.
    location.assign(url);
  }, primary + '/oauth/authorize?' + new URLSearchParams({
    client_id:first.client,redirect_uri:callback,response_type:'code',scope:'openid',
    code_challenge:'x'.repeat(43),code_challenge_method:'S256',prompt:'login',ui_locales:'zh-CN'
  }));
  await expect(expiredTab.getByRole('heading',{name:'登录以访问 Test website',exact:true})).toBeVisible();
  await expect(expiredTab.locator('html')).toHaveAttribute('lang','zh-CN');
  const expiredTransaction = new URL(expiredTab.url()).searchParams.get('transaction');
  ageRecords("UPDATE authorizations SET expires_at=clock_timestamp()-interval '1 second'");
  await expiredTab.goto(primary + '/oauth/continue?transaction=' + expiredTransaction);
  await expect(expiredTab.getByText(/expired or was already used/)).toBeVisible();
  await expiredTab.close();
  for (const duplicate of [['client_id',first.client],['redirect_uri',callback]]) {
    const {result} = await authRequest({},duplicate);
    expect(result.status).toBe(400);
    expect(result.headers.has('location')).toBe(false);
  }
  const tabs = await browser.newContext();
  const contextRead = '/api/project/authorization';
  async function openPending(state, prompt, delay=false, unfocused=false, prepareTab) {
    const tab = await tabs.newPage();
    await prepareTab?.(tab);
    const held = delay ? await holdAuthorizationRead(tab,contextRead) : undefined;
    if (unfocused) await mountWithoutFocus(tab,'/login');
    let reads=0;
    tab.on('request',r=>{if(new URL(r.url()).pathname===contextRead) reads++;});
    await tab.bringToFront();
    const verifier = randomBytes(32).toString('base64url');
    await tab.goto(primary + '/oauth/authorize?' + new URLSearchParams({
      client_id:first.client,redirect_uri:callback,response_type:'code',scope:'openid',state,
      code_challenge:createHash('sha256').update(verifier).digest('base64url'),code_challenge_method:'S256',
      ...(prompt ? {prompt} : {})
    }));
    if (held) {
      expect(await held.captured).toMatchObject({status:'login'});
      await expect(tab.getByText('Checking sign-in…', { exact: true })).toBeVisible();
    } else if (unfocused) {
      await expect(tab.getByText('Checking sign-in…',{exact:true})).toBeVisible();
      await expect(tab.getByRole('button',{name:'Sign in',exact:true})).toHaveCount(0);
    } else await expect(tab.getByLabel('Email')).toBeVisible();
    return {tab,state,verifier,held,reads:()=>reads};
  }
  const attempts = [await openPending('tab-one'),await openPending('tab-two',undefined,true)];
  const {tab:secondTab,held:initial} = attempts[1];
  const pendingWebsite = secondTab.url();
  await backgroundAuthorization(secondTab,attempts[0].tab);
  await signIn(attempts[0].tab,primary,memberPassword);
  await expect(attempts[0].tab).toHaveURL(url => url.origin + url.pathname === callback);
  await foregroundAuthorization(secondTab);
  await expect(secondTab.getByText(email,{exact:true})).toBeVisible();
  await initial.release();
  await expect(secondTab).toHaveURL(pendingWebsite);
  await expect(secondTab.getByRole('button',{name:'Sign in',exact:true})).toHaveCount(0);
  await secondTab.getByRole('button',{name:'Continue to application'}).click();
  await expect(secondTab).toHaveURL(url => url.origin + url.pathname === callback);
  for (const {tab,state,verifier} of attempts) {
    const result = new URL(tab.url()).searchParams;
    expect(result.get('state')).toBe(state);
    expect((await tokenExchange(primary,first,result.get('code'),verifier)).status).toBe(200);
  }

  let backgrounding = false;
  const preBlurPosts = [];
  const blockedPosts = [];
  const assertionStart = '/api/project/passkeys/assert/start';
  let rateLimitedStart;
  const forced = await openPending('fresh-tab','login',false,false,async tab => {
    await tab.addInitScript(() => {
      PublicKeyCredential.isConditionalMediationAvailable = async () => true;
    });
    await tab.route(url=>url.pathname===assertionStart, route=>route.fulfill({
      status:429,json:{error:'try_again_later'},
    }));
    rateLimitedStart = tab.waitForResponse(response=>new URL(response.url()).pathname===assertionStart && response.status()===429);
    tab.on('request', request => {
      if (request.method()==='POST') (backgrounding ? blockedPosts : preBlurPosts).push(new URL(request.url()).pathname);
    });
  });
  const forcedTab = forced.tab;
  const oldForm = forcedTab.getByRole('button',{name:'Sign in',exact:true});
  expect(await (await rateLimitedStart).json()).toEqual({error:'try_again_later'});
  await forcedTab.getByLabel('Email',{exact:true}).fill(email);
  await forcedTab.getByLabel('Password',{exact:true}).fill(memberPassword);
  const focusRead = await holdAuthorizationRead(forcedTab,contextRead);
  backgrounding = true;
  await backgroundAuthorization(forcedTab,secondTab);
  expect(preBlurPosts).toEqual([assertionStart]);
  const beforeVisible=forced.reads();
  await restoreVisibilityWithoutFocus(forcedTab);
  await expect(oldForm).toBeDisabled();
  expect(forced.reads()).toBe(beforeVisible);
  await firstAuthorizationFocus(forcedTab);
  expect(await focusRead.captured).toMatchObject({status:'login'});
  await expect(oldForm).toBeDisabled();
  await expect(forcedTab.getByRole('button',{name:'Sign in with a passkey'})).toBeDisabled();
  await oldForm.evaluate(button=>button.form.requestSubmit());
  await focusRead.release({status:503,json:{error:'server_error'}});
  await expect(forcedTab.getByRole('button',{name:'Retry sign-in check'})).toBeVisible();
  await expect(oldForm).toBeDisabled();
  expect(blockedPosts).toEqual([]);
  await expect(forcedTab.getByLabel('Password',{exact:true})).toHaveValue(memberPassword);
  await forcedTab.getByRole('button',{name:'Retry sign-in check'}).click();
  await expect(oldForm).toBeEnabled();
  await expect(forcedTab.getByRole('button',{name:'Continue to application'})).toHaveCount(0);
  await forcedTab.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));
  expect(blockedPosts.filter(path=>path===assertionStart)).toEqual([]);
  await oldForm.click();
  await expect(forcedTab).toHaveURL(url=>url.origin+url.pathname===callback);
  expect((await tokenExchange(primary,first,new URL(forcedTab.url()).searchParams.get('code'),forced.verifier)).status).toBe(200);

  const expired = (await openPending('expires-in-background','login')).tab;
  ageRecords("UPDATE authorizations SET expires_at=clock_timestamp()-interval '1 second' WHERE request->>'state'='expires-in-background'");
  await backgroundAuthorization(expired,secondTab);
  await foregroundAuthorization(expired);
  await expect(expired.getByRole('heading',{name:'Application sign-in unavailable'})).toBeVisible();
  await expect(expired.getByRole('button',{name:'Sign in',exact:true})).toHaveCount(0);

  const secondEmail='reviewed-website-member@example.test';
  await page.getByRole('navigation',{name:'Project admin'}).getByRole('button',{name:/^Members & invites/}).click();
  await page.getByRole('button',{name:'Invite members',exact:true}).click();
  await page.getByLabel('Member email addresses',{exact:true}).fill(secondEmail);
  await page.getByRole('button',{name:'Generate invitation links'}).click();
  const secondLink=await page.getByLabel('Invitation link').inputValue();
  await page.getByRole('button',{name:'Done'}).click();
  const secondMember=await browser.newContext();
  const join=await secondMember.newPage();
  await join.goto(secondLink);
  await join.getByLabel('New password',{exact:true}).fill(memberPassword);
  await join.getByLabel('Confirm password',{exact:true}).fill(memberPassword);
  await join.getByRole('button',{name:'Accept invitation'}).click();
  await expect(join).toHaveURL(primary+'/account');
  const secondSubject=await join.evaluate(async()=>(await (await fetch('/api/project/account')).json()).id);
  await secondMember.close();
  await page.reload();
  await page.getByRole('navigation',{name:'Project admin'}).getByRole('button',{name:/^Applications/}).click();
  await ensureCardExpanded(page.getByRole('region',{name:'Test website',exact:true}),'Test website');
  const assignedApp=page.locator('section.card').filter({has:page.getByRole('heading',{name:'Test website',exact:true})});
  await assignedApp.getByLabel('Member',{exact:true}).selectOption({label:secondEmail});
  await assignedApp.getByRole('button',{name:'Assign website'}).click();
  await expect(assignedApp.getByRole('button',{name:'Remove access'})).toHaveCount(2);

  const stale = await openPending('reviewed-account','login',false,true);
  const reviewed = stale.tab;
  const loginTab = await tabs.newPage();
  const loginAs = async address => {
    await loginTab.goto(primary+'/login');
    await signIn(loginTab,primary,memberPassword,address);
    await expect(loginTab).toHaveURL(primary+'/account');
  };
  const capture = () => reviewed.waitForResponse(response=>new URL(response.url()).pathname===contextRead);
  await loginAs(email);
  expect(stale.reads()).toBe(0);
  const current=capture();
  await firstAuthorizationFocus(reviewed);
  let proof=(await (await current).json()).review;
  await expect(reviewed.getByText(email,{exact:true})).toBeVisible();
  const transaction=new URL(reviewed.url()).searchParams.get('transaction');
  const continueWith = review => primary+'/oauth/continue?'+new URLSearchParams({transaction,...(review?{review}:{})});
  for (const address of [email,secondEmail]) {
    await backgroundAuthorization(reviewed,loginTab);
    await loginAs(address);
    // Replay the exact continuation URL a stale button would use.
    await reviewed.goto(continueWith(proof));
    await expect(reviewed).toHaveURL(url=>url.pathname==='/login' && url.searchParams.get('transaction')===transaction);
    await expect(reviewed.getByText(address,{exact:true})).toBeVisible();
    expect(ageRecords("SELECT count(*) FROM authorization_codes WHERE request->>'state'='reviewed-account'")).toBe('0');
    proof=await reviewed.evaluate(async transaction=>{
      const response=await fetch('/api/project/authorization?transaction='+transaction);
      return (await response.json()).review;
    },transaction);
  }
  await reviewed.goto(continueWith());
  await expect(reviewed.getByText(secondEmail,{exact:true})).toBeVisible();
  await reviewed.getByRole('button',{name:'Continue to application'}).click();
  await expect(reviewed).toHaveURL(url=>url.origin+url.pathname===callback);
  const exchanged=await tokenExchange(primary,first,new URL(reviewed.url()).searchParams.get('code'),stale.verifier);
  expect(exchanged.status).toBe(200);
  expect((await (await userinfo(primary,(await exchanged.json()).access_token)).json()).sub).toBe(secondSubject);
  await tabs.close();
  await assignedApp.getByRole('listitem').filter({has:page.getByText(secondEmail,{exact:true})})
    .getByRole('button',{name:'Remove access'}).click();
  await expect(assignedApp.getByRole('button',{name:'Remove access'})).toHaveCount(1);
  const alternate = await register(page,primary,login,{name:'Second client in Personal',configure:false});
  const alternateApp = page.locator('section.card').filter({has:page.getByRole('heading',{name:'Second client in Personal',exact:true})});
  await alternateApp.getByLabel('Member',{exact:true}).selectOption({label:email});
  await alternateApp.getByRole('button',{name:'Assign website'}).click();
  await expect(alternateApp.getByRole('button',{name:'Remove access'})).toBeVisible();
  const alternateAuth = await authRequest({client_id:alternate.client});
  const alternateCode = new URL(alternateAuth.result.headers.get('location')).searchParams.get('code');
  expect((await tokenExchange(primary,alternate,alternateCode,alternateAuth.verifier)).status).toBe(200);

  const inFlight = await authRequest();
  const code = new URL(inFlight.result.headers.get('location')).searchParams.get('code');
  expect(code.length).toBe(43);
  expect((await tokenExchange(primary,first,code,randomBytes(32).toString('base64url'))).status).toBe(400);
  expect((await tokenExchange(primary,first,code,inFlight.verifier, callback + '?x=1')).status).toBe(400);
  expect((await tokenExchange(primary,{...first,secret:'x'.repeat(43)},code,inFlight.verifier)).status).toBe(401);
  expect(await (await tokenExchange(secondary,second,code,inFlight.verifier)).json()).toEqual({error:'invalid_grant'});
  expect(await (await tokenExchange(primary,alternate,code,inFlight.verifier)).json()).toEqual({error:'invalid_grant'});
  expect((await userinfo(primary,issued.access)).status).toBe(200);
  expect((await userinfo(secondary,issued.access)).status).toBe(401);
  expect((await userinfo(primary,issued.access)).status).toBe(200);
  const exchangeWithBasic = extra => tokenExchange(primary,first,code,inFlight.verifier,callback,undefined,extra);
  for (const body of [{client_id:alternate.client},{client_id:'invalid'},{client_id:first.client,client_secret:''}]) {
    const rejected = await exchangeWithBasic({body});
    expect(rejected.status).toBe(400);
    expect(await rejected.json()).toEqual({error:'invalid_request'});
  }
  const malformedBasic = await exchangeWithBasic({body:{client_id:first.client},authorization:'Basic !'});
  expect(malformedBasic.status).toBe(401);
  expect(malformedBasic.headers.get('www-authenticate')).toMatch(/^Basic /);
  expect(await malformedBasic.json()).toEqual({error:'invalid_client'});
  const race = await Promise.all([
    exchangeWithBasic({body:{client_id:first.client.toUpperCase()}}),
    exchangeWithBasic({body:{client_id:first.client}}),
  ]);
  expect(race.map(response => response.status).sort()).toEqual([200,400]);
  const mailToken = (await race.find(response => response.ok).json()).access_token;
  expect(await (await userinfo(primary,mailToken)).json()).toEqual({sub:original.subject,email,email_verified:false});

  expectCallbackError(await authRequest({},undefined,true,false),'invalid_request');
  async function registerPost(name, allowNoPkce) {
    const client = await register(page,primary,login,{
      name, configure:false, authMethod:'client_secret_post', allowNoPkce
    });
    const app = page.locator('section.card').filter({has:page.getByRole('heading',{name,exact:true})});
    await app.getByLabel('Member',{exact:true}).selectOption({label:email});
    await app.getByRole('button',{name:'Assign website'}).click();
    await expect(app.getByRole('button',{name:'Remove access'})).toBeVisible();
    return client;
  }
  const legacy = await registerPost('Legacy POST client',true);
  expectCallbackError(await authRequest({client_id:legacy.client},['code_challenge_method','S256'],true,false),'invalid_request');
  const legacyRequest = await authRequest({client_id:legacy.client},undefined,true,false);
  const legacyCode = new URL(legacyRequest.result.headers.get('location')).searchParams.get('code');
  expect(legacyCode).toBeTruthy();
  expect((await tokenExchange(primary,legacy,legacyCode,undefined,callback,'client_secret_basic',{
    body:{client_id:legacy.client},
  })).status).toBe(401);
  expect((await tokenExchange(primary,legacy,legacyCode,undefined,callback,'mixed')).status).toBe(400);
  expect((await tokenExchange(primary,legacy,legacyCode,legacyRequest.verifier)).status).toBe(400);
  const legacyTokens = await tokenExchange(primary,legacy,legacyCode,undefined);
  expect(legacyTokens.status).toBe(200);
  const legacyAccess = (await legacyTokens.json()).access_token;
  expect((await (await userinfo(primary,legacyAccess)).json()).email_verified).toBe(false);
  const protectedRequest = await authRequest({client_id:legacy.client});
  const protectedCode = new URL(protectedRequest.result.headers.get('location')).searchParams.get('code');
  expect((await tokenExchange(primary,legacy,protectedCode,undefined)).status).toBe(400);
  expect((await tokenExchange(primary,legacy,protectedCode,'x'.repeat(43))).status).toBe(400);
  expect((await tokenExchange(primary,legacy,protectedCode,protectedRequest.verifier)).status).toBe(200);

  await page.locator('.page-header, .empty-state').getByRole('button',{name:'Add application',exact:true}).click();
  await expect(page.getByLabel('Application name')).toHaveValue('');
  await expect(page.getByLabel('Redirect URI 1',{exact:true})).toHaveValue('');
  await expect(page.getByLabel('Launch URL (optional)')).toHaveValue('');
  await expect(page.getByRole('radio',{name:'Skip consent (First-party)',exact:true})).toBeChecked();
  await page.getByText('Advanced settings',{exact:true}).click();
  await expect(page.getByRole('radio',{name:'client_secret_basic',exact:true})).toBeChecked();
  await expect(page.getByRole('checkbox',{name:/Allow legacy clients to omit PKCE/})).toHaveCount(0);
  await page.getByRole('dialog',{name:'Add application'}).getByRole('button',{name:'Cancel',exact:true}).click();
  const strictPost = await registerPost('Strict POST client',false);
  expectCallbackError(await authRequest({client_id:strictPost.client},undefined,true,false),'invalid_request');
  const strict = await authRequest({client_id:strictPost.client});
  const strictCode = new URL(strict.result.headers.get('location')).searchParams.get('code');
  expect((await tokenExchange(primary,strictPost,strictCode,strict.verifier)).status).toBe(200);


  await exerciseGroupAccess({
    page,projectB,member,browser,issuer:primary,login,email,password:memberPassword,client:first,
    authRequest,tokenExchange,userinfo,
  });

  const freshGrant = await authRequest();
  const freshCode = new URL(freshGrant.result.headers.get('location')).searchParams.get('code');
  const beforeRevokeAccess = (await (await tokenExchange(primary,first,freshCode,freshGrant.verifier)).json()).access_token;
  expect((await userinfo(primary,beforeRevokeAccess)).status).toBe(200);
  const beforeRevoke = await authRequest();
  const revokedCode = new URL(beforeRevoke.result.headers.get('location')).searchParams.get('code');
  const primaryApp = page.locator('section.card').filter({has:page.getByRole('heading',{name:'Test website',exact:true})});
  await primaryApp.getByRole('button',{name:'Remove access'}).click();
  await expect(primaryApp.getByRole('button',{name:'Assign website'})).toBeVisible();
  expect((await userinfo(primary,beforeRevokeAccess)).status).toBe(401);
  expect((await tokenExchange(primary,first,revokedCode,beforeRevoke.verifier)).status).toBe(400);
  await member.goto(rp + '/');
  expect((await account(member)).id).toBe(original.id);
  expectCallbackError(await authRequest({prompt:'none'}),'access_denied');
  await member.goto(login);
  await expect(member.getByRole('heading',{name:'Application access required'})).toBeVisible();
  await member.getByRole('button',{name:'Return to application'}).click();
  await expect(member.locator('body')).toContainText('access_denied');
  let throttled;
  for (let i = 0; i <= 120; i++) {
    const attempt = await authRequest({},undefined,false);
    if (attempt.result.headers.get('location')?.startsWith(callback)) {
      throttled = attempt;
      break;
    }
    expect(attempt.result.headers.get('location')).toMatch(/^\/login\?transaction=/);
  }
  expect(throttled).toBeDefined();
  expectCallbackError(throttled,'temporarily_unavailable');

  await exerciseDomains({page:operator,browser,other,expectedSecond:separate,password:memberPassword,ageRecords,register,invite,accept,signIn,tokenExchange,userinfo,holdConsoleResponse});


  page=projectB;
  await loginProjectAdmin(page,secondary,projectAdminEmail,consolePassword);
  const navigationName = 'Website with a root login address';
  await register(page,secondary,'https://'+new URL(rp).hostname.toUpperCase()+':443',{
    name:navigationName,configure:false,
  });
  const navigationApp = page.locator('section.card').filter({has:page.getByRole('heading',{name:navigationName,exact:true})});
  await navigationApp.getByLabel('Member',{exact:true}).selectOption({label:email});
  await navigationApp.getByRole('button',{name:'Assign website'}).click();
  await other.goto(secondary+'/account');
  const navigationLink = other.getByRole('link',{name:navigationName});
  await expect(navigationLink).toHaveJSProperty('href',rp+'/');
  await navigationLink.click();
  await expect(other).toHaveURL(rp+'/');
  const key = async issuer => (await (await fixtureFetch(issuer+'/oauth/jwks')).json()).keys[0];
  expect((await key(secondary)).n).not.toBe((await key(primary)).n);
  const wrongSession = await fixtureFetch(secondary+'/api/project/account',{headers:{cookie:`${projectCookie.name}=${projectCookie.value}`}});
  expect(wrongSession.status).toBe(401);
  expect((await fixtureFetch(primary+'/api/project/account',{headers:{cookie:`${projectCookie.name}=${projectCookie.value}`}})).status).toBe(200);
  expect(separate.issuer).toBe(secondary);
  expect(separate.subject).not.toBe(original.subject);
  expect(separate.id).not.toBe(original.id);
  expect(separate.note).toBe('');

  for (const host of [mixedHost(admin),new URL(admin).hostname+':443',mixedHost(admin)+':443']) {
    expect((await rawConsole('/console', host)).status).toBe(200);
  }
  const discoveryPath = '/.well-known/openid-configuration';
  for (const issuer of [primary,secondary]) {
    const originalDiscovery = await (await fixtureFetch(issuer+discoveryPath)).json();
    expect(originalDiscovery.issuer).toBe(issuer);
    for (const host of [mixedHost(issuer),new URL(issuer).hostname+':443',mixedHost(issuer)+':443']) {
      const result = await rawProject(discoveryPath, host);
      expect(result.status).toBe(200);
      expect(JSON.parse(result.body)).toEqual(originalDiscovery);
    }
    expect((await rawConsole('/console', mixedHost(issuer)+':443')).status).toBe(404);
  }
  for (const host of [mixedHost(admin)+':443',mixedHost(primary)+':8443',mixedHost(primary)+'.','unknown.signstead.test:443']) {
    expect((await rawProject(discoveryPath, host)).status).toBe(404);
  }
  expect((await rawConsole('/console', mixedHost(admin)+':8443')).status).toBe(404);
  expect((await rawProject(secondary+discoveryPath, mixedHost(primary)+':443')).status).toBe(404);

  expect((await fixtureFetch(admin+'/.well-known/openid-configuration')).status).toBe(404);
  expect((await fixtureFetch(primary+'/console')).status).toBe(404);
  const local = path => `http://127.0.0.1:${process.env.SIGNSTEAD_TEST_AUTH_PORT}${path}`;
  expect((await fetch(local('/.well-known/openid-configuration'),{headers:{host:'unknown.signstead.test','x-forwarded-host':new URL(primary).host}})).status).toBe(404);
  expect((await fetch(local('/.well-known/openid-configuration'),{headers:{host:new URL(admin).host,'x-forwarded-host':new URL(primary).host}})).status).toBe(404);
  const csrf = await fixtureFetch(secondary+'/api/project/csrf');
  const csrfToken = (await csrf.json()).csrf;
  expect((await fixtureFetch(secondary+'/api/project/logout',{
    method:'POST',headers:{origin:primary,cookie:`__Host-signstead-csrf=${csrfToken}`,'x-csrf-token':csrfToken}
  })).status).toBe(403);

  const bCookie = (await otherContext.cookies(secondary)).find(c => c.name === '__Host-signstead-project');
  const bHeaders = {cookie:`${bCookie.name}=${bCookie.value}`};
  const activeB = await (await fixtureFetch(rp+'/fixture/tokens?issuer='+encodeURIComponent(secondary),{headers:fixtureHeaders})).json();
  expect((await userinfo(secondary,activeB.access)).status).toBe(200);
  expect((await fixtureFetch(secondary+'/api/project/account',{headers:bHeaders})).status).toBe(200);
  const beforeRetire = await fixtureFetch(secondary+'/oauth/authorize?'+new URLSearchParams({
    client_id:second.client,redirect_uri:callback,response_type:'code',scope:'openid',
    code_challenge:createHash('sha256').update(activeB.verifier).digest('base64url'),code_challenge_method:'S256'
  }),{headers:bHeaders,redirect:'manual'});
  const bCode = new URL(beforeRetire.headers.get('location')).searchParams.get('code');
  expect(bCode).toBeTruthy();

  await exercisePasskeys({operator,projectAdmin:personal,browser,email,consolePassword,projectAdminEmail,memberPassword,ageRecords,register,
    expectedAccount:{...original,note:'saved test note'}});
  await exercisePasskeyReview({operator,projectAdmin:personal,projectB,browser,email,memberPassword});
  await exerciseMcp({owner:personal,projectB,operator,browser,email,projectAdminEmail,consolePassword,memberPassword,reviewedMember:secondEmail,websiteAccess:activeB.access,ageRecords});
  page=operator;
  await openInstanceProject(page,'Second');
  await page.getByLabel('Confirm this change').check();
  await page.getByRole('button',{name:'Permanently retire project'}).click();
  await expect(page.locator('.page-header').getByText('Retired',{exact:true})).toBeVisible();
  expect((await fixtureFetch(secondary+'/.well-known/openid-configuration')).status).toBe(404);
  expect((await fixtureFetch(secondary+'/api/project/account',{headers:bHeaders})).status).toBe(404);
  expect((await userinfo(secondary,activeB.access)).status).toBe(404);
  expect((await tokenExchange(secondary,second,bCode,activeB.verifier)).status).toBe(404);
  expect((await fixtureFetch(primary+'/.well-known/openid-configuration')).status).toBe(200);
  await memberContext.close();
  await otherContext.close();
});
