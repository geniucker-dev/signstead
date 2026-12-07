import {instanceNavigation,loginProjectAdmin,openInstanceProject,projectNavigation} from './console-ui.mjs';
import {firstAuthorizationFocus,mountWithoutFocus} from './pending-authorization.mjs';
import { expect } from '@playwright/test';
import { admin, primary, secondary, rp, fixtureFetch } from './network.mjs';

const deviceOptions={protocol:'ctap2',ctap2Version:'ctap2_1',transport:'usb',
  hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true};
const probe='/.well-known/signstead-domain-verify';

async function signInPassword(page, origin, email, password) {
  const login=origin+(origin===admin?'/console':'/login');
  if (origin===admin || page.url()!==login) await page.goto(login);
  await page.getByLabel('Email',{exact:true}).fill(email);
  await page.getByLabel('Password',{exact:true}).fill(password);
  await page.getByRole('button',{name:'Sign in',exact:true}).click();
  await expect(page).toHaveURL(origin+(origin===admin?'/console':'/account'));
}

async function add(page,name) {
  await page.getByLabel('New passkey name').fill(name);
  await addAndExpect(page,name);
}

async function addAndExpect(page,name) {
  await page.getByRole('button',{name:'Add passkey',exact:true}).click();
  await expect(page.getByText(name,{exact:true})).toBeVisible({timeout:12000});
}

async function jsonInPage(page,path,body) {
  return page.evaluate(async ({path,body})=>{
    const csrf=(await (await fetch('/api/project/csrf')).json()).csrf;
    const response=await fetch(path,{method:'POST',headers:{
      'content-type':'application/json','x-csrf-token':csrf,
    },body:JSON.stringify(body)});
    return {status:response.status,body:response.status===204?null:await response.json()};
  },{path,body});
}

async function challengeAssertion(page) {
  const start=await jsonInPage(page,'/api/project/passkeys/assert/start',{});
  expect(start.status).toBe(200);
  const credential=await page.evaluate(async options=>{
    const publicKey=PublicKeyCredential.parseRequestOptionsFromJSON(options);
    return (await navigator.credentials.get({publicKey})).toJSON();
  }, start.body.publicKey);
  return {id:start.body.id,credential};
}

async function issueRecovery(operator, email, revoke, effectiveRevocation = revoke) {
  await projectNavigation(operator).getByRole('button',{name:/^Members & invites/}).click();
  const row=operator.getByRole('listitem').filter({has:operator.getByText(email,{exact:true})});
  if (!(await row.getByRole('button',{name:'Create recovery link',exact:true}).isVisible())) {
    await row.getByText('Recover account',{exact:true}).click();
  }
  const revocation=row.getByRole('checkbox',{name:'Revoke existing passkeys and sessions now'});
  await expect(revocation).not.toBeChecked();
  if (revoke) await revocation.check();
  await row.getByRole('button',{name:'Create recovery link',exact:true}).click();
  const dialog=operator.getByRole('dialog');
  const url=await dialog.getByLabel('Recovery link').inputValue();
  await expect(dialog.getByText(email,{exact:true})).toBeVisible();
  await expect(dialog.getByText(effectiveRevocation
    ? 'Existing passkeys, sessions, connected apps, and personal access tokens were revoked immediately.'
    : 'Existing passkeys were kept. Sessions, connected apps, and active personal access tokens will be revoked when the password is reset.',{exact:true})).toBeVisible();
  await dialog.getByRole('button',{name:'Done'}).click();
  await row.getByRole('button',{name:'Recover account',exact:true,expanded:false}).click();
  await expect(revocation).not.toBeChecked();
  return url;
}

export async function installBlurPasskeyPrompt(page, pathname) {
  await page.addInitScript(pathname => {
    if (!window.PublicKeyCredential) return;
    const get = navigator.credentials.get.bind(navigator.credentials);
    const blurMode = location.pathname === pathname && new URLSearchParams(location.search).has('transaction')
      ? sessionStorage.getItem('blurPasskeyMode') : null;
    PublicKeyCredential.isConditionalMediationAvailable = async () => blurMode !== 'explicit';
    navigator.credentials.get = async options => {
      const conditional = options.mediation === 'conditional';
      if (blurMode && conditional === (blurMode === 'conditional')) {
        const result = get(options);
        void result.catch(() => {});
        await new Promise(resolve => {
          window.releasePasskeyPrompt = resolve;
          window.passkeyPromptSignal = options.signal;
          window.dispatchEvent(new FocusEvent('blur'));
        });
        return result;
      }
      if (!conditional) {
        if (window.conditionalPasskey) {
          sessionStorage.setItem('modalAfterConditionalAbort', String(window.conditionalPasskey.aborted));
        }
        return get(options);
      }
      if (sessionStorage.getItem('allowNativeConditional') === '1') return get(options);
      window.conditionalPasskey = options.signal;
      return new Promise((_, reject) => options.signal.addEventListener('abort', () => reject(options.signal.reason), {once:true}));
    };
  }, pathname);
}

export async function finishBlurredPasskey(page, mode) {
  const button = page.getByRole('button', {name:'Sign in with a passkey', exact:true});
  if (mode === 'explicit') await button.click();
  await expect.poll(() => page.evaluate(() => Boolean(window.releasePasskeyPrompt))).toBe(true);
  await expect(page.getByRole('button', {name:'Use email with a passkey', exact:true})).toBeDisabled();
  expect(await page.evaluate(() => ({
    hidden: document.hidden,
    aborted: window.passkeyPromptSignal?.aborted ?? false,
  }))).toEqual({hidden:false, aborted:false});
  const finish = page.waitForResponse(response => new URL(response.url()).pathname === '/api/project/passkeys/assert/finish');
  await page.evaluate(() => { window.releasePasskeyPrompt(); });
  expect((await finish).ok()).toBe(true);
}

export async function addVirtualPasskeyDevice(page) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', {options:deviceOptions});
}

export async function exercisePasskeys({operator,projectAdmin,browser,email,consolePassword,projectAdminEmail,memberPassword,ageRecords,expectedAccount,register}) {
  const context=await browser.newContext();
  try {
    const page=await context.newPage();
    await installBlurPasskeyPrompt(page, '/login');
    const cdp=await context.newCDPSession(page);
    await cdp.send('WebAuthn.enable');
    const addDevice=async client=>(await client.send('WebAuthn.addVirtualAuthenticator',{options:deviceOptions})).authenticatorId;
    const device=await addDevice(cdp);
    await signInPassword(page,primary,email,memberPassword);
    await page.getByRole('link',{name:'Account security',exact:true}).click();
    const nameField=page.getByLabel('New passkey name',{exact:true});
    await expect(nameField).toHaveAccessibleDescription(/Leave blank/);
    await expect(nameField).toHaveValue('');
    await addAndExpect(page,'Security key');
    const first=(await cdp.send('WebAuthn.getCredentials',{authenticatorId:device})).credentials[0];
    expect(first).toMatchObject({rpId:new URL(primary).hostname,isResidentCredential:true});
    const portablePage=await context.newPage();
    const portableCdp=await context.newCDPSession(portablePage);
    await portableCdp.send('WebAuthn.enable');
    const portableDevice=await addDevice(portableCdp);
    await portablePage.goto(primary+'/account/security');
    await expect(portablePage.getByLabel('New passkey name',{exact:true})).toHaveValue('');
    await addAndExpect(portablePage,'Security key 2');
    const second=(await portableCdp.send('WebAuthn.getCredentials',{authenticatorId:portableDevice})).credentials[0];
    await portablePage.close();
    await page.reload();
    expect(second.userHandle).toBe(first.userHandle);
    expect(second.credentialId).not.toBe(first.credentialId);

    ageRecords("UPDATE project_sessions SET authenticated_at=clock_timestamp()-interval '11 minutes' WHERE user_id IN (SELECT id FROM project_users WHERE project_id=(SELECT id FROM projects WHERE name='Personal') AND role='member')");
    const portable=page.getByRole('listitem').filter({has:page.getByText('Security key 2',{exact:true})});
    await portable.getByRole('button',{name:'Rename',exact:true}).click();
    await portable.getByLabel('Passkey name').fill('Primary spare');
    await portable.getByRole('button',{name:'Rename passkey'}).click();
    const spare=page.getByRole('listitem').filter({has:page.getByText('Primary spare',{exact:true})});
    await expect(spare).toBeVisible();
    await expect(page.getByRole('dialog')).toHaveCount(0);
    await spare.getByRole('button',{name:'Remove',exact:true}).click();
    await spare.getByLabel('Confirm removal').check();
    await spare.getByRole('button',{name:'Remove passkey'}).click();
    await expect(page.getByText('Primary spare',{exact:true})).toHaveCount(0);

    await signInPassword(page,secondary,email,memberPassword+' second');
    await page.getByRole('link',{name:'Account security',exact:true}).click();
    await expect(page.getByText('No passkeys registered yet (up to 8 per host).')).toBeVisible();
    await add(page,'Secondary device');
    await page.goto(secondary+'/account');
    await page.getByRole('button',{name:'Sign out',exact:true}).click();
    await expect(page.getByLabel('Email',{exact:true})).toHaveAttribute('autocomplete','username webauthn');
    await expect.poll(()=>page.evaluate(()=>Boolean(window.conditionalPasskey))).toBe(true);
    const passkeyButton=page.getByRole('button',{name:'Sign in with a passkey',exact:true});
    await expect(passkeyButton).toHaveClass(/btn-primary/);
    await expect(page.getByRole('button',{name:'Sign in',exact:true})).toHaveClass(/btn-secondary/);
    expect(await page.evaluate(()=>localStorage.getItem('signstead.passkey_preferred'))).toBe('1');
    if (process.env.SIGNSTEAD_PASSKEY_SHOTS) {
      await page.screenshot({path:process.env.SIGNSTEAD_PASSKEY_SHOTS+'/preferred-passkey-login.png',animations:'disabled'});
    }
    await passkeyButton.click();
    await expect(page).toHaveURL(secondary+'/account');
    expect(await page.evaluate(()=>sessionStorage.getItem('modalAfterConditionalAbort'))).toBe('true');

    await signInPassword(page,admin,email,consolePassword);
    await instanceNavigation(page).getByRole('button',{name:'Account security',exact:true}).click();
    await expect(page.getByText('No passkeys registered yet (up to 8 per host).')).toBeVisible();
    await add(page,'Management device');
    const credentials=(await cdp.send('WebAuthn.getCredentials',{authenticatorId:device})).credentials;
    expect(new Set(credentials.map(key=>key.rpId))).toEqual(
      new Set([primary,secondary,admin].map(origin=>new URL(origin).hostname)));
    expect(new Set(credentials.map(key=>key.userHandle)).size).toBe(3);
    await page.evaluate(()=>sessionStorage.setItem('allowNativeConditional','1'));
    const conditionalSignIn=page.waitForResponse(response=>response.url().endsWith('/api/console/passkeys/assert/finish') && response.ok());
    await page.getByRole('button',{name:'Sign out',exact:true}).click();
    await conditionalSignIn;
    await expect(page.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
    await page.evaluate(()=>sessionStorage.removeItem('allowNativeConditional'));

    await register(projectAdmin,primary,rp+'/auth/login',{name:'Passkey test website'});
    const app=projectAdmin.locator('section.card').filter({has:projectAdmin.getByRole('heading',{name:'Passkey test website',exact:true})});
    await app.getByLabel('Member',{exact:true}).selectOption({label:email});
    await app.getByRole('button',{name:'Assign website',exact:true}).click();
    await expect(app.getByRole('button',{name:'Remove access',exact:true})).toBeVisible();

    await page.goto(primary+'/account');
    await page.getByRole('button',{name:'Sign out',exact:true}).click();
    await expect(page).toHaveURL(primary+'/login');
    await page.goto(rp+'/auth/login');
    await expect(page).toHaveURL(new RegExp('^'+primary+'/login'));
    await page.getByRole('button',{name:'Use email with a passkey',exact:true}).click();
    await page.getByLabel('Passkey email').fill(email);
    await page.getByRole('button',{name:'Continue with passkey',exact:true}).click();
    await expect(page).toHaveURL(rp+'/');
    expect(JSON.parse(await page.locator('body').innerText())).toEqual(expectedAccount);

    for (const mode of ['explicit', 'conditional']) {
      await page.goto(primary+'/account');
      await page.getByRole('button',{name:'Sign out',exact:true}).click();
      await expect(page).toHaveURL(primary+'/login');
      await page.evaluate(mode => sessionStorage.setItem('blurPasskeyMode', mode), mode);
      const starts = [];
      const recordStart = request => {
        if (new URL(request.url()).pathname === '/api/project/passkeys/assert/start') starts.push(request);
      };
      if (mode === 'conditional') {
        await page.evaluate(() => sessionStorage.removeItem('fixture-unfocused'));
        await mountWithoutFocus(page, '/login');
        page.on('request', recordStart);
      }
      await page.goto(rp+'/auth/login');
      await expect(page).toHaveURL(url => url.origin === primary && url.pathname === '/login' && url.searchParams.has('transaction'));
      if (mode === 'conditional') {
        await expect(page.getByText('Checking sign-in…',{exact:true})).toBeVisible();
        expect(starts).toHaveLength(0);
        await firstAuthorizationFocus(page);
      }
      await finishBlurredPasskey(page, mode);
      if (mode === 'conditional') {
        expect(starts).toHaveLength(1);
        page.off('request', recordStart);
      }
      await expect(page).toHaveURL(rp+'/');
      expect(JSON.parse(await page.locator('body').innerText())).toEqual(expectedAccount);
    }

    // Finish a normal authenticator ceremony after the project was paused and restored.
    await page.goto(primary+'/login');
    const pending=await challengeAssertion(page);
    await openInstanceProject(operator,'Personal');
    await operator.getByRole('checkbox',{name:/Pause sign-in and revoke/}).check();
    await operator.getByRole('button',{name:'Pause login domain'}).click();
    await expect(operator.locator('.page-header').getByText('Paused',{exact:true})).toBeVisible();
    await operator.getByRole('checkbox',{name:/still points to this Signstead instance/}).check();
    await operator.getByRole('button',{name:'Confirm & resume domain',exact:true}).click();
    await expect(operator.getByRole('link',{name:'Open OIDC discovery'})).toBeVisible();
    expect((await jsonInPage(page,'/api/project/passkeys/assert/finish',pending)).body.error).toBe('passkey_invalid');
    await page.getByRole('button',{name:'Sign in with a passkey',exact:true}).click();
    await expect(page.getByRole('heading',{name:email,exact:true})).toBeVisible();

    const password='member recovered password for passkey test';
    await loginProjectAdmin(projectAdmin,primary,projectAdminEmail,consolePassword);
    const ordinary=await issueRecovery(projectAdmin,email,false);
    await page.goto(ordinary);
    await expect(page.getByText(/keeps registered passkeys/)).toBeVisible();
    await page.getByLabel('New password',{exact:true}).fill(password);
    await page.getByLabel('Confirm new password',{exact:true}).fill(password);
    await page.getByRole('button',{name:'Reset password',exact:true}).click();
    await expect(page).toHaveURL(primary+'/account');
    await page.getByRole('link',{name:'Account security',exact:true}).click();
    await expect(page.getByText('Security key',{exact:true})).toBeVisible();
    await page.goto(ordinary);
    await expect(page.getByRole('alert')).toContainText('already used');

    const firstCompromise=await issueRecovery(projectAdmin,email,true);
    const compromise=await issueRecovery(projectAdmin,email,false,true);
    expect(compromise).not.toBe(firstCompromise);
    await page.goto(firstCompromise);
    await expect(page.getByRole('alert')).toContainText('already used');
    await page.goto(compromise);
    await expect(page.getByText(/sessions, passkeys, connected apps, and personal access tokens are revoked/)).toBeVisible();
    await page.getByLabel('New password',{exact:true}).fill(password+' again');
    await page.getByLabel('Confirm new password',{exact:true}).fill(password+' again');
    await page.getByRole('button',{name:'Reset password',exact:true}).click();
    await expect(page).toHaveURL(primary+'/account');
    await page.getByRole('link',{name:'Account security',exact:true}).click();
    await expect(page.getByText('No passkeys registered yet (up to 8 per host).')).toBeVisible();
    await page.goto(primary+'/account');
    await page.getByRole('button',{name:'Sign out',exact:true}).click();
    await expect(page).toHaveURL(primary+'/login');
    await signInPassword(page,primary,email,password+' again');
    await page.goto(secondary+'/account/security');
    await expect(page.getByText('Secondary device',{exact:true})).toBeVisible();
    await page.goto(admin+'/console/security');
    await expect(page.getByText('Management device',{exact:true})).toBeVisible();

    const reset=Bun.spawnSync(['script','-qec','../target/debug/signstead recovery reset-console '+email+' --revoke-passkeys','/dev/null']);
    expect(reset.exitCode).toBe(0);
    await page.goto(reset.stdout.toString().trim());
    await expect(page.getByText('Existing console sessions and passkeys are revoked.')).toBeVisible();
    await page.getByLabel('New password',{exact:true}).fill('console recovered again for passkey test');
    await page.getByLabel('Confirm password',{exact:true}).fill('console recovered again for passkey test');
    await page.getByRole('button',{name:'Reset password',exact:true}).click();
    await expect(page.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
    await instanceNavigation(page).getByRole('button',{name:'Account security',exact:true}).click();
    await expect(page.getByText('No passkeys registered yet (up to 8 per host).')).toBeVisible();
    await page.goto(secondary+'/account/security');
    await expect(page.getByText('Secondary device',{exact:true})).toBeVisible();
    await page.getByRole('button',{name:'Remove',exact:true}).click();
    await page.getByLabel('Confirm removal').check();
    await page.getByRole('button',{name:'Remove passkey',exact:true}).click();
    await expect(page.getByText('No passkeys registered yet (up to 8 per host).')).toBeVisible();
    expect(await page.evaluate(()=>localStorage.getItem('signstead.passkey_preferred'))).toBeNull();
    await signInPassword(operator,admin,email,'console recovered again for passkey test');
  } finally {
    await context.close();
  }
}
