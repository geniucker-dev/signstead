import { createPublicKey, verify } from 'node:crypto';
import { expect, test } from '@playwright/test';
import {
  checkedRequest as ok, claimProjectInvitation, createActiveProject, createResource, ensureCardExpanded,
  projectAdminApi, projectNavigation,
} from './console-ui.mjs';
import { resourceURI } from './mcp-fixture.mjs';
import { fixtureFetch, primary, rp } from './network.mjs';

const projectApi = '/api/project';
const email = 'pat-member@example.test';
const password = 'synthetic personal token test password';
const read = 'sample.read';
const summary = 'sample.summary';
const scopes = [
  { scope: read, description: 'Read a synthetic sample' },
  { scope: summary, description: 'Summarize a synthetic sample' },
];
const opaqueName = 'Sample MCP';
const jwtName = 'Fast Note Sync MCP';
const jwtScopes = [...scopes,
  { scope: 'notes.list', description: 'List synthetic notes' },
  { scope: 'notes.update', description: 'Update a synthetic note' },
  { scope: 'notes.export', description: 'Export synthetic notes' },
];
const sectionName = 'API resource access tokens';
const zhSectionName = 'API 资源访问令牌';
const optIn = 'Allow personal access tokens';

const button = (root, name) => root.getByRole('button', { name, exact: true });
const dialog = (page, name) => page.getByRole('dialog', { name, exact: true });
const card = (page, name) => page.getByRole('region', { name, exact: true });
const row = (root, name) => root.getByRole('listitem').filter({ has: root.page().getByText(name, { exact: true }) });
const checkbox = (root, name) => root.getByRole('checkbox', { name, exact: typeof name === 'string' });

async function openResources(page) {
  await button(projectNavigation(page), 'API Resources').click();
}

async function grant(page, resource, subject, permitted) {
  await ok(page, projectAdminApi + '/mcp/access', { resource, kind: 'member', subject, scopes: permitted });
}

async function ageSession(page) {
  const { current_session_id: id } = await ok(page, projectApi + '/account');
  expect(id).toMatch(/^[0-9a-f-]{36}$/);
  const result = Bun.spawnSync([
    process.env.PG_BIN + '/psql', process.env.DATABASE_URL, '-XqAt', '-v', 'ON_ERROR_STOP=1', '-c',
    `UPDATE project_sessions SET authenticated_at = clock_timestamp() - interval '11 minutes' WHERE id = '${id}'`,
  ]);
  expect(result.exitCode, result.stderr.toString()).toBe(0);
}

async function stepUp(page) {
  const confirmation = dialog(page, 'Confirm your identity');
  await expect(button(confirmation, 'Confirm with a passkey')).toHaveCount(0);
  await expect(button(confirmation, 'Confirm password')).toHaveClass(/btn-primary/);
  if (process.env.SIGNSTEAD_PASSKEY_SHOTS) {
    await page.screenshot({ path: process.env.SIGNSTEAD_PASSKEY_SHOTS + '/password-only-step-up.png', animations: 'disabled' });
  }
  await confirmation.getByLabel('Current password', { exact: true }).fill(password);
  await button(confirmation, 'Confirm password').click();
  await expect(confirmation).toHaveCount(0);
}

async function editResource(root, allowed) {
  await button(root.locator('.card-header'), 'Edit').click();
  const edit = dialog(root.page(), 'Edit API resource');
  await checkbox(edit, optIn).setChecked(allowed);
  return edit;
}

async function saveEdit(edit) {
  await button(edit, 'Save changes').click();
  await expect(edit).toHaveCount(0);
}

async function openCreate(page, name, permitted, resource = opaqueName) {
  await button(card(page, resource), 'Create token').click();
  const create = dialog(page, 'Create personal access token');
  await expect(create.locator('.pat-target-card')).toContainText(resource);
  await create.getByLabel('Token name', { exact: true }).fill(name);
  for (const scope of permitted) await checkbox(create, new RegExp(scope.replace('.', '\\.'))).check();
  return create;
}

async function delivery(page, { localized = false, uri, slug } = {}) {
  const shown = dialog(page, localized ? '个人访问令牌已创建' : 'Personal access token created');
  const raw = shown.getByLabel(localized ? '个人访问令牌' : 'Personal access token', { exact: true });
  await expect(raw).toHaveValue(/^\S+$/, { timeout: 25_000 });
  const token = await raw.inputValue();
  await shown.locator('summary').click();
  await expect(shown.getByLabel(localized ? 'Authorization 请求头' : 'Authorization header', { exact: true }))
    .toHaveValue('Bearer ' + token);
  const snippet = JSON.parse(await shown.locator('.pat-snippet-pre').innerText());
  expect(snippet).toEqual({ mcpServers: { [slug]: { url: uri, headers: { Authorization: 'Bearer ' + token } } } });
  return {
    token,
    async done() {
      await button(shown, localized ? '完成' : 'Done').click();
      await expect(shown).toHaveCount(0);
      const hasRaw = await page.evaluate(value => document.body.textContent.includes(value) ||
        [...document.querySelectorAll('input')].some(input => input.value.includes(value)), token);
      expect(hasRaw).toBe(false);
    },
  };
}

async function introspect(resource, token) {
  const response = await fixtureFetch(primary + '/oauth/introspect', {
    method: 'POST',
    headers: { authorization: 'Basic ' + Buffer.from(resource.id + ':' + resource.secret).toString('base64') },
    body: new URLSearchParams({ token, token_type_hint: 'access_token' }),
  });
  expect(response.status).toBe(200);
  return response.json();
}

function callTool(token, name) {
  return fixtureFetch(resourceURI, {
    method: 'POST',
    headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: {
      name, arguments: { sample_id: 'synthetic-1' },
    } }),
  });
}

async function jwks() {
  const response = await fixtureFetch(primary + '/oauth/jwks');
  expect(response.status).toBe(200);
  return (await response.json()).keys;
}

async function verifyJwt(token, uri, subject) {
  const parts = token.split('.');
  expect(parts).toHaveLength(3);
  const [head, payload, signature] = parts;
  const decode = part => JSON.parse(Buffer.from(part, 'base64url').toString());
  const header = decode(head);
  expect(header).toMatchObject({ typ: 'at+jwt', alg: 'RS256', kid: expect.any(String) });
  const key = (await jwks()).find(jwk => jwk.kid === header.kid);
  expect(key).toBeDefined();
  expect(verify('RSA-SHA256', Buffer.from(head + '.' + payload), createPublicKey({ key, format: 'jwk' }),
    Buffer.from(signature, 'base64url'))).toBe(true);
  expect(decode(payload)).toMatchObject({ iss: primary, aud: uri, sub: subject, email, scope: read });
  return header.kid;
}

async function expectKidRemoved(kid) {
  expect((await jwks()).some(key => key.kid === kid)).toBe(false);
}

async function fitViewport(page, focus = page.locator('main')) {
  for (const viewport of [{ width: 1440, height: 900 }, { width: 390, height: 844 }]) {
    await page.setViewportSize(viewport);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    expect(await focus.evaluate(element => element.scrollWidth <= element.clientWidth)).toBe(true);
  }
}

async function expectFieldsInDialogViewport(dialog, nameLabel, expirationLabel) {
  const container = await dialog.boundingBox();
  for (const field of [
    dialog.getByLabel(nameLabel, { exact: true }),
    dialog.getByRole('radiogroup', { name: expirationLabel, exact: true }),
  ]) {
    const box = await field.boundingBox();
    expect(box.y).toBeGreaterThanOrEqual(container.y);
    expect(box.y + box.height).toBeLessThanOrEqual(container.y + container.height);
  }
}

test('personal access tokens for opaque and signed JWT resources', async ({ page, browser }) => {
  test.setTimeout(180_000);
  await page.goto(process.env.SIGNSTEAD_TEST_CLAIM);
  await page.getByLabel('Administrator email', { exact: true }).fill('pat-owner@example.test');
  await page.getByLabel('Password', { exact: true }).fill(password);
  await page.getByLabel('Confirm password', { exact: true }).fill(password);
  await button(page, 'Claim instance & create administrator').click();
  await expect(page.getByRole('heading', { name: 'Projects', exact: true })).toBeVisible();
  const owner = await browser.newPage();
  const member = await browser.newPage();
  try {
    await createActiveProject(page, 'Personal token test', primary, {
      email: 'pat-admin@example.test', password, administrator: owner,
    });
    const invitation = await ok(owner, projectAdminApi + '/invite', { email });
    await claimProjectInvitation(member, invitation.url, password);
    const { id: subject } = await ok(member, projectApi + '/account');
    const opaque = await createResource(owner, { name: opaqueName, uri: resourceURI, scopes });
    await grant(owner, opaque.id, subject, scopes.map(scope => scope.scope));
    await owner.reload();
    await openResources(owner);
    const opaqueCard = card(owner, opaqueName);

    await test.step('disabled PATs add no account or resource UI', async () => {
      await member.reload();
      await expect(member.getByText(email, { exact: true }).first()).toBeVisible();
      await expect(card(member, sectionName)).toHaveCount(0);
      await expect(opaqueCard.locator('.meta-inline').getByText(/personal tokens?/i)).toHaveCount(0);
      await ensureCardExpanded(opaqueCard, opaqueName);
      await expect(opaqueCard.getByRole('heading', { name: 'Personal access tokens' })).toHaveCount(0);
      await saveEdit(await editResource(opaqueCard, true));
      await expect(opaqueCard.getByText('Personal tokens', { exact: true })).toBeVisible();
      await expect(opaqueCard.getByText('No active personal access tokens.', { exact: true })).toBeVisible();
      const shortcut = opaqueCard.getByRole('link', { name: 'Create token for my account →', exact: true });
      await expect(shortcut).toHaveAttribute('href', '/account?create_token=' + opaque.id + '#personal-tokens');
      await shortcut.click();
      const missing = card(owner, sectionName);
      await expect(missing.getByRole('status')).toContainText('Your account does not have any scopes on this API resource yet.');
      await expect(owner).toHaveURL(primary + '/account#personal-tokens');
      await expect(missing.locator('.pat-resource-group')).toHaveCount(0);
      await owner.goto(primary + '/admin');
      await openResources(owner);
    });

    await test.step('opaque issuance, least privilege, cap, and member and admin revocation', async () => {
      const config = await fixtureFetch(rp + '/fixture/mcp/config', {
        method: 'POST', headers: { 'x-fixture-admin': process.env.SIGNSTEAD_TEST_FIXTURE_KEY },
        body: JSON.stringify({ issuer: primary, uri: resourceURI, resourceID: opaque.id, resourceSecret: opaque.secret, owner: subject }),
      });
      expect(config.status).toBe(204);
      await member.reload();
      const resource = card(member, opaqueName);
      const trigger = button(resource, opaqueName);
      await expect(trigger).toHaveAttribute('aria-expanded', 'false');
      await expect(resource.getByText('0/5 tokens', { exact: true })).toBeVisible();
      await expect(resource.getByText('No tokens created for this resource yet.')).toBeHidden();
      await fitViewport(member, card(member, sectionName));
      await member.setViewportSize({ width: 1440, height: 900 });
      await ageSession(member);
      const create = await openCreate(member, 'Read samples', []);
      await expect(create.getByText('Target API resource', { exact: true })).toBeVisible();
      await expect(create.getByRole('combobox')).toHaveCount(0);
      await fitViewport(member, create);
      await member.setViewportSize({ width: 1440, height: 900 });
      await expect(create.getByRole('checkbox', { checked: true })).toHaveCount(0);
      await expect(button(create, 'Create token')).toBeDisabled();
      await checkbox(create, /sample\.read/).check();
      await button(create, 'Create token').click();
      const issueResponse = member.waitForResponse(response =>
        response.url() === primary + projectApi + '/personal-tokens' && response.status() === 200);
      await stepUp(member);
      expect((await issueResponse).headers()['cache-control']).toBe('no-store');
      const issued = await delivery(member, { uri: resourceURI, slug: 'sample-mcp' });
      await issued.done();
      await expect(trigger).toHaveAttribute('aria-expanded', 'true');
      await expect(row(card(member, sectionName), 'Read samples').getByText('Never used')).toBeVisible();

      for (const [tab, path] of [[member, projectApi + '/account'], [owner, projectAdminApi + '/workspace']]) {
        expect(JSON.stringify(await ok(tab, path))).not.toContain(issued.token);
      }
      expect(await introspect(opaque, issued.token)).toMatchObject({ active: true, aud: resourceURI, sub: subject, scope: read });
      const allowed = await callTool(issued.token, 'read_sample');
      expect(allowed.status).toBe(200);
      expect((await allowed.json()).result.structuredContent.sample_id).toBe('synthetic-1');
      expect((await callTool(issued.token, 'summarize_sample')).status).toBe(403);
      await member.reload();
      await expect(trigger).toHaveAttribute('aria-expanded', 'false');
      await trigger.click();
      const tokenRow = row(card(member, sectionName), 'Read samples');
      await expect(tokenRow.locator('span').filter({ hasText: /^Last used / }).locator('time')).toHaveAttribute('datetime', /T/);

      for (let i = 2; i <= 5; i++) {
        await button(await openCreate(member, 'Sample token ' + i, [read]), 'Create token').click();
        await (await delivery(member, { uri: resourceURI, slug: 'sample-mcp' })).done();
      }
      await expect(button(resource, 'Create token')).toBeDisabled();
      await expect(resource.getByText('5/5 active · limit reached', { exact: true })).toBeVisible();
      await expect(button(resource, 'Create token')).toHaveAttribute('title', /Up to 5 active tokens/);
      await member.goto(primary + '/account?lang=en&create_token=' + opaque.id + '#personal-tokens');
      await expect(trigger).toHaveAttribute('aria-expanded', 'true');
      await expect(dialog(member, 'Create personal access token')).toHaveCount(0);
      await expect(member).toHaveURL(primary + '/account?lang=en#personal-tokens');

      const cdp = await member.context().newCDPSession(member);
      await cdp.send('WebAuthn.enable');
      await cdp.send('WebAuthn.addVirtualAuthenticator', { options: {
        protocol: 'ctap2', transport: 'internal', hasResidentKey: true,
        hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true,
      } });
      await member.goto(primary + '/account/security');
      await member.getByLabel('New passkey name').fill('Member security key');
      await button(member, 'Add passkey').click();
      await expect(member.getByText('Member security key', { exact: true })).toBeVisible();
      await member.goto(primary + '/account#personal-tokens');
      if (await trigger.getAttribute('aria-expanded') !== 'true') await trigger.click();
      await ageSession(member);
      const asserted = member.waitForResponse(response => response.url().endsWith('/passkeys/assert/finish') && response.status() === 204);
      await button(tokenRow, 'Revoke').click();
      await asserted;
      await expect(dialog(member, 'Confirm your identity')).toHaveCount(0);
      await expect(tokenRow).toHaveCount(0);
      expect(await introspect(opaque, issued.token)).toEqual({ active: false });
      await owner.reload();
      await openResources(owner);
      await ensureCardExpanded(opaqueCard, opaqueName);
      const adminRow = row(opaqueCard, 'Sample token 2');
      await expect(adminRow.getByText(email, { exact: true })).toBeVisible();
      await button(adminRow, 'Revoke').click();
      await expect(adminRow).toHaveCount(0);
      await member.reload();
      await button(resource, opaqueName).click();
      await expect(row(resource, 'Sample token 2')).toHaveCount(0);
    });

    await test.step('same-member session replacement refreshes the dialog and next request', async () => {
      const original = await ok(member, projectApi + '/account');
      const stale = await openCreate(member, 'Stale session token', [read]);
      const replacement = await browser.newPage();
      let replacementId;
      try {
        await replacement.goto(primary + '/login');
        await replacement.getByLabel('Email', { exact: true }).fill(email);
        await replacement.getByLabel('Password', { exact: true }).fill(password);
        await button(replacement, 'Sign in').click();
        await expect(replacement).toHaveURL(primary + '/account');
        const signedIn = await ok(replacement, projectApi + '/account');
        expect(signedIn.id).toBe(original.id);
        expect(signedIn.current_session_id).not.toBe(original.current_session_id);
        replacementId = signedIn.current_session_id;
        const cookies = await replacement.context().cookies(primary);
        const session = cookies.find(cookie => cookie.name === '__Host-signstead-project');
        expect(session).toBeDefined();
        await member.context().addCookies([session]);
      } finally {
        await replacement.context().close();
      }

      const issuance = response => response.url() === primary + projectApi + '/personal-tokens'
        && response.request().method() === 'POST';
      const rejected = member.waitForResponse(issuance);
      await button(stale, 'Create token').click();
      const conflict = await rejected;
      expect(conflict.status()).toBe(409);
      expect(await conflict.json()).toMatchObject({ error: 'security_session_changed' });
      expect(conflict.request().postDataJSON()).toMatchObject({ jwt_include_email: false });
      await expect(stale).toHaveCount(0);

      const retry = await openCreate(member, 'Replacement session token', [read]);
      const accepted = member.waitForResponse(issuance);
      await button(retry, 'Create token').click();
      const success = await accepted;
      expect(success.status()).toBe(200);
      expect(success.request().headers()['x-signstead-delivery-session']).toBe(replacementId);
      await (await delivery(member, { uri: resourceURI, slug: 'sample-mcp' })).done();
    });

    await test.step('JWT signing keys disappear on scope narrowing, member revoke, and opt-out', async () => {
      const uri = rp + '/fast-note-sync';
      await button(owner.locator('.page-header, .empty-state'), 'Add API resource').click();
      const add = dialog(owner, 'Add API resource');
      await add.getByLabel('Resource name', { exact: true }).fill(jwtName);
      await add.getByLabel('Resource URI', { exact: true }).fill(uri);
      await add.getByRole('radio', { name: 'Signed JWT', exact: true }).check();
      await checkbox(add, 'Include member email in JWT access tokens').check();
      await checkbox(add, optIn).check();
      for (let i = 1; i < jwtScopes.length; i++) await button(add, 'Add scope').click();
      for (const [index, scope] of jwtScopes.entries()) {
        await add.getByLabel('Scope', { exact: true }).nth(index).fill(scope.scope);
        await add.getByLabel('Description', { exact: true }).nth(index).fill(scope.description);
      }
      await button(add, 'Add API resource').click();
      await expect(add).toHaveCount(0);
      const jwtCard = card(owner, jwtName);
      const { resources } = await ok(owner, projectAdminApi + '/workspace');
      const jwt = resources.find(resource => resource.name === jwtName);
      await grant(owner, jwt.id, subject, jwtScopes.map(scope => scope.scope));

      await member.goto(primary + '/account?lang=en&create_token=' + jwt.id + '#personal-tokens');
      const target = card(member, jwtName);
      const otherResource = card(member, opaqueName);
      const deepLink = dialog(member, 'Create personal access token');
      await expect(deepLink.locator('.pat-target-card')).toContainText(jwtName);
      await expect(deepLink.getByRole('group', { name: 'Scopes for this resource 0/5' })).toBeVisible();
      await expect(member).toHaveURL(primary + '/account?lang=en#personal-tokens');
      await member.setViewportSize({ width: 1440, height: 900 });
      await expectFieldsInDialogViewport(deepLink, 'Token name', 'Expiration');
      await button(deepLink, 'Cancel').click();
      await expect(button(target, jwtName)).toHaveAttribute('aria-expanded', 'true');
      await expect(button(otherResource, opaqueName)).toHaveAttribute('aria-expanded', 'false');
      await button(target, jwtName).click();
      await expect(deepLink).toHaveCount(0);

      await member.goto(primary + '/account?lang=zh-CN');
      const localizedSection = card(member, zhSectionName);
      await expect(button(target, jwtName)).toHaveAttribute('aria-expanded', 'false');
      await expect(button(otherResource, opaqueName)).toHaveAttribute('aria-expanded', 'false');
      await fitViewport(member, localizedSection);
      await button(target, '为此资源创建令牌').click();
      const zhCreate = dialog(member, '创建个人访问令牌');
      await expect(zhCreate.locator('.pat-target-card')).toContainText(jwtName);
      await expect(zhCreate.getByText('目标 API 资源', { exact: true })).toBeVisible();
      const scopeHeading = zhCreate.locator('.scope-checklist-header');
      await expect(scopeHeading.getByText('0/5', { exact: true })).toBeVisible();
      await button(scopeHeading, '全选').click();
      await expect(scopeHeading.getByText('5/5', { exact: true })).toBeVisible();
      await button(scopeHeading, '清空').click();
      await expect(scopeHeading.getByText('0/5', { exact: true })).toBeVisible();
      await fitViewport(member, zhCreate);
      await member.setViewportSize({ width: 1440, height: 900 });
      await expectFieldsInDialogViewport(zhCreate, '令牌名称', '有效期');
      await button(zhCreate, '取消').click();

      async function issue(name, explicitScope = true) {
        await member.goto(primary + '/account');
        const create = await openCreate(member, name, explicitScope ? [read] : [], jwtName);
        await expect(create.getByText(new RegExp(email.replaceAll('.', '\\.')))).toBeVisible();
        await expect(create.getByText(/Revoking this token removes its signing key from JWKS/)).toBeVisible();
        if (!explicitScope) await expect(checkbox(create, /sample\.read/)).toBeChecked();
        const issuedResponse = member.waitForResponse(response =>
          response.url() === primary + projectApi + '/personal-tokens' && response.status() === 200);
        await button(create, 'Create token').click();
        expect((await issuedResponse).request().postDataJSON()).toMatchObject({ jwt_include_email: true });
        const issued = await delivery(member, { uri, slug: 'fast-note-sync-mcp' });
        const kid = await verifyJwt(issued.token, uri, subject);
        await issued.done();
        return kid;
      }

      const narrowed = await issue('T3 Code MCP');
      await grant(owner, jwt.id, subject, [summary]);
      await expectKidRemoved(narrowed);
      await grant(owner, jwt.id, subject, [read]);
      await expectKidRemoved(narrowed);

      const revoked = await issue('Member revoked JWT', false);
      expect(revoked).not.toBe(narrowed);
      await button(row(card(member, sectionName), 'Member revoked JWT'), 'Revoke').click();
      await expect(row(card(member, sectionName), 'Member revoked JWT')).toHaveCount(0);
      await expectKidRemoved(revoked);

      await member.goto(primary + '/account?lang=zh-CN');
      await fitViewport(member, card(member, zhSectionName));
      await button(card(member, jwtName), '为此资源创建令牌').click();
      const localized = dialog(member, '创建个人访问令牌');
      await expect(checkbox(localized, /sample\.read/)).toBeChecked();
      await localized.getByLabel('令牌名称', { exact: true }).fill('Localized JWT');
      await button(localized, '创建令牌').click();
      const issued = await delivery(member, { localized: true, uri, slug: 'fast-note-sync-mcp' });
      expect(issued.token.length).toBeGreaterThan(650);
      const localizedDelivery = dialog(member, '个人访问令牌已创建');
      await fitViewport(member, localizedDelivery);
      const snippetScrollLeft = await localizedDelivery.locator('.pat-snippet-pre').evaluate(snippet => {
        snippet.scrollLeft = 50;
        return snippet.scrollLeft;
      });
      expect(snippetScrollLeft).toBeGreaterThan(0);
      const disabled = await verifyJwt(issued.token, uri, subject);
      expect(disabled).not.toBe(revoked);
      await issued.done();

      await owner.reload();
      await openResources(owner);
      const edit = await editResource(jwtCard, false);
      await expect(edit.locator('.callout-warning').getByText(/removes their signing keys from JWKS immediately/)).toBeVisible();
      await saveEdit(edit);
      await expectKidRemoved(disabled);
      await member.reload();
      await expect(localizedSection).toBeVisible();
      await expect(localizedSection.getByText('Localized JWT', { exact: true })).toHaveCount(0);
    });
  } finally {
    await member.context().close();
    await owner.context().close();
  }
});
