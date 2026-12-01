import {createDraft,openExternalCheck} from './console-ui.mjs';
import {test,expect} from '@playwright/test';
import {createHash,randomBytes} from 'node:crypto';
import {copyFileSync,mkdirSync,writeFileSync} from 'node:fs';
import {admin,primary,rp,fixtureFetch} from './network.mjs';
import {resourceURI,clientCallback} from './mcp-fixture.mjs';

const administrator='restore-admin@example.test';
const memberEmail='restore-member@example.test';
const password='Synthetic restore password';
const callback=rp+'/auth/callback';
const websiteLogin=rp+'/auth/login';
const consolePath='/api/console/projects';
const fixtureHeaders={'x-fixture-admin':process.env.SIGNSTEAD_TEST_FIXTURE_KEY};
const source=process.env.DATABASE_URL;
const destination=process.env.SIGNSTEAD_TEST_RESTORED_DATABASE_URL;
const work=process.env.SIGNSTEAD_TEST_WORK;
const pg=process.env.PG_BIN;
const restoreSelection={PGHOST:work+'/restored-socket',PGPORT:'5432',PGUSER:'signstead',PGDATABASE:'signstead_restore'};
const restoreEnv={...process.env,...restoreSelection};
delete restoreEnv.DATABASE_URL;
delete restoreEnv.DATABASE_URL_FILE;

const runtime=['bootstrap','console_sessions','console_recoveries','project_sessions','project_recoveries',
  'passkey_ceremonies','authorizations','authorization_codes','access_tokens','mcp_requests','mcp_grants',
  'mcp_codes','mcp_tokens','mcp_refresh_families','mcp_refresh_tokens'];
const durable=['console_users','project_admins','projects','signing_keys','kek_policy','kek_versions','project_users',
  'passkeys','clients','website_grants','project_groups','group_members','website_group_grants','invite_groups',
  'console_invite_projects','member_invite_batches','mcp_resources','mcp_clients','mcp_scopes','mcp_client_scopes','mcp_user_scopes','mcp_group_scopes'];

async function api(page,path,body) {
  return page.evaluate(async ({path,body})=>{
    let options;
    if(body!==undefined){
      const prefix=path.startsWith('/api/console')?'/api/console':'/api/project';
      const {csrf}=await (await fetch(prefix+'/csrf')).json();
      options={method:'POST',headers:{'content-type':'application/json','x-csrf-token':csrf},body:JSON.stringify(body)};
    }
    const result=await fetch(path,options);
    return {status:result.status,body:result.status===204?null:await result.json()};
  },{path,body});
}

async function ok(page,path,body) {
  const result=await api(page,path,body);
  expect(result.status,path+' '+(result.body?.error??'')).toBeLessThan(300);
  return result.body;
}

async function fixture(path,body) {
  return fixtureFetch(rp+path,{method:'POST',headers:fixtureHeaders,body:body===undefined?undefined:JSON.stringify(body)});
}

function command(args,env=process.env) {
  const result=Bun.spawnSync(args,{env});
  return {status:result.exitCode,out:result.stdout.toString().trim(),err:result.stderr.toString().trim()};
}

function sql(database,statement) {
  const result=command([pg+'/psql',database,'-XqAt','-v','ON_ERROR_STOP=1','-c',statement]);
  expect(result.err).toBe('');
  expect(result.status).toBe(0);
  return result.out;
}

function counts(database,tables) {
  return sql(database,tables.map(table=>'SELECT count(*) FROM '+table).join(';')).split('\n').map(Number);
}

function snapshot(database) {
  const history=[
    "SELECT to_jsonb(t)-'revoked_at' AS record_json FROM invites t",
    "SELECT to_jsonb(t)-'revoked_at' AS record_json FROM console_invites t",
    "SELECT to_jsonb(t) AS record_json FROM audit_events t WHERE action<>'recovery.runtime_revoked'"
  ];
  return sql(database,[...durable.map(table=>'SELECT to_jsonb(t) AS record_json FROM '+table+' t'),...history]
    .map(rows=>`SELECT md5(COALESCE(jsonb_agg(record_json ORDER BY record_json)::text,'[]')) FROM (${rows}) records`).join(';'));
}

const token=url=>new URLSearchParams(new URL(url).hash.slice(1)).get('token');

function backupAndRestore() {
  const env={...restoreEnv,SIGNSTEAD_TEST_SOURCE_URL:source,GNUPGHOME:work+'/openpgp'};
  mkdirSync(env.GNUPGHOME,{mode:0o700});
  writeFileSync(work+'/archive-passphrase',randomBytes(32).toString('hex'),{mode:0o600});
  mkdirSync(work+'/offline-keys',{mode:0o700});
  mkdirSync(work+'/recovery-tools',{mode:0o700});
  mkdirSync(work+'/restored-socket',{mode:0o700});
  writeFileSync(work+'/recovery-tools/gpg',`#!/usr/bin/env bash
exec "$SIGNSTEAD_TEST_REAL_GPG" --batch --pinentry-mode loopback --no-symkey-cache \
  --passphrase-file "$SIGNSTEAD_TEST_WORK/archive-passphrase" "$@"
`,{mode:0o700});
  copyFileSync(process.env.SIGNSTEAD_KEK_FILE,work+'/offline-keys/1.key');
  const result=command(['bash','-euo','pipefail','-c',`
    umask 077
    "$PG_BIN/pg_dump" --format=custom --no-owner --no-acl --dbname="$SIGNSTEAD_TEST_SOURCE_URL" |
      gpg --batch --pinentry-mode loopback --no-symkey-cache --passphrase-file "$SIGNSTEAD_TEST_WORK/archive-passphrase" \
        --symmetric --cipher-algo AES256 --output "$SIGNSTEAD_TEST_WORK/recovery.dump.gpg"
    "$PG_BIN/initdb" -A trust -U signstead -D "$SIGNSTEAD_TEST_WORK/restored-pg" >"$SIGNSTEAD_TEST_WORK/restored-initdb.log"
    "$PG_BIN/pg_ctl" -D "$SIGNSTEAD_TEST_WORK/restored-pg" -l "$SIGNSTEAD_TEST_WORK/restored-postgres.log" -w start \
      -o "-c listen_addresses='' -k '$SIGNSTEAD_TEST_WORK/restored-socket'"
    export SIGNSTEAD_TEST_REAL_GPG=$(command -v gpg)
    export PATH="$SIGNSTEAD_TEST_WORK/recovery-tools:$PG_BIN:$PATH"
    export SIGNSTEAD_BIN="$SIGNSTEAD_TEST_APP" TMPDIR="$SIGNSTEAD_TEST_WORK" PGSSLMODE=disable
    # A valid archive restores its table and rows before the omitted parent
    # makes the post-data foreign-key command fail.
    psql -Xq --dbname=postgres -v ON_ERROR_STOP=1 <<'SQL'
    CREATE TABLE public.rollback_parent (id integer PRIMARY KEY);
    CREATE TABLE public.rollback_child (id integer REFERENCES public.rollback_parent);
    INSERT INTO public.rollback_parent VALUES (1);
    INSERT INTO public.rollback_child VALUES (1);
SQL
    pg_dump --dbname=postgres --format=custom --table=public.rollback_child |
      gpg --symmetric --cipher-algo AES256 --output "$SIGNSTEAD_TEST_WORK/rollback.dump.gpg"
    if PGDATABASE=signstead_rollback bash ../scripts/restore-database.sh "$SIGNSTEAD_TEST_WORK/rollback.dump.gpg" signstead >"$SIGNSTEAD_TEST_WORK/rollback.log" 2>&1; then
      exit 1
    fi
    grep -Fq 'relation "public.rollback_parent" does not exist' "$SIGNSTEAD_TEST_WORK/rollback.log"
    test "$(psql -XqAt --dbname=signstead_rollback -v ON_ERROR_STOP=1 -c "
      SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public'
    ")" = 0
    SIGNSTEAD_BIN="$SIGNSTEAD_TEST_APP" bash ../scripts/restore-database.sh "$SIGNSTEAD_TEST_WORK/recovery.dump.gpg" signstead
  `],env);
  expect(result.status,result.err).toBe(0);
  copyFileSync(work+'/offline-keys/1.key',work+'/restored-kek');
}

async function enroll(page,name) {
  const cdp=await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',ctap2Version:'ctap2_1',transport:'internal',
    hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
  await page.getByRole('link',{name:'Account security',exact:true}).click();
  await page.getByLabel('New passkey name').fill(name);
  await page.getByRole('button',{name:'Add passkey',exact:true}).click();
  await expect(page.getByText(name,{exact:true})).toBeVisible();
}

const basic=credential=>'Basic '+Buffer.from(credential.id+':'+credential.secret).toString('base64');
const verifier=randomBytes(32).toString('base64url');
function authorize(client,redirect,claims) {
  return primary+'/oauth/authorize?'+new URLSearchParams({
    client_id:client.id,redirect_uri:redirect,response_type:'code',
    code_challenge:createHash('sha256').update(verifier).digest('base64url'),code_challenge_method:'S256',
    state:randomBytes(12).toString('hex'),...claims,
  });
}

async function interceptCode(page,path,action) {
  let code;
  const pattern=url=>url.origin+url.pathname===path;
  await page.route(pattern,route=>{
    code=new URL(route.request().url()).searchParams.get('code');
    return route.fulfill({body:'Synthetic callback held for recovery'});
  });
  try {
    await action();
    await expect(page.locator('body')).toContainText('Synthetic callback held for recovery');
    expect(Boolean(code)).toBe(true);
    return code;
  } finally {
    await page.unroute(pattern);
  }
}

test('restores an encrypted backup and revokes only Signstead runtime state',async({page,browser})=>{
  test.setTimeout(150_000);
  page.setDefaultTimeout(12_000);
  const claim=process.env.SIGNSTEAD_TEST_CLAIM;
  await page.goto(claim);
  await page.getByLabel('Administrator email',{exact:true}).fill(administrator);
  await page.getByLabel('Password',{exact:true}).fill(password);
  await page.getByLabel('Confirm password',{exact:true}).fill(password);
  await page.getByRole('button',{name:'Claim instance & create administrator'}).click();
  await expect(page.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
  await enroll(page,'Console recovery device');
  const reset=command(['script','-qec','exec "$SIGNSTEAD_TEST_APP" recovery reset-console restore-admin@example.test','/dev/null']);
  expect(reset.status).toBe(0);
  expect(reset.out.startsWith(admin+'/console/recovery#token=')).toBe(true);
  const adminRecovery=reset.out;
  await ok(page,'/api/console/login',{email:administrator,password});
  await page.goto(admin+'/console');
  await createDraft(page,'Restore drill',new URL(primary).hostname);
  await openExternalCheck(page);
  const probe=await fixtureFetch(primary+'/.well-known/signstead-domain-verify');
  await page.getByLabel('Probe response').fill(await probe.text());
  await page.getByRole('button',{name:'Confirm and activate'}).click();
  await expect(page.getByRole('link',{name:'Open OIDC discovery',exact:true})).toBeVisible({timeout:30_000});
  const project=(await ok(page,consolePath)).projects[0];
  const path=consolePath+'/'+project.id;
  const adminId=(await ok(page,'/api/console/administrators')).users[0].id;
  await ok(page,path+'/groups',{name:'Restored members'});
  const group=(await ok(page,path)).groups[0].id;
  const memberLink=(await ok(page,path+'/invite',{email:memberEmail,groups:[group]})).url;
  const pendingMember=(await ok(page,path+'/invite',{email:'pending-member@example.test',groups:[group]})).url;
  await ok(page,path+'/invite',{email:'expired-member@example.test'});
  const pendingAdmin=(await ok(page,'/api/console/administrators/invite',{
    email:'pending-admin@example.test',instance_admin:false,project_ids:[project.id],
  })).url;
  await ok(page,'/api/console/administrators/invite',{
    email:'expired-admin@example.test',instance_admin:false,project_ids:[project.id],
  });
  const acceptedAdmin=(await ok(page,'/api/console/administrators/invite',{
    email:'delegated-admin@example.test',instance_admin:false,project_ids:[project.id],
  })).url;
  const website=await ok(page,path+'/clients',{name:'Restore test website',redirect_uri:callback,login_uri:websiteLogin,trusted:true});
  const resource=await ok(page,path+'/mcp/resources',{name:'Restore sample resource',uri:resourceURI,
    scopes:[{scope:'sample.read',description:'Read synthetic sample'}]});
  const clientInput={resource:resource.id,redirect_uri:clientCallback,scopes:['sample.read'],allow_offline:true};
  const client=await ok(page,path+'/mcp/clients',{...clientInput,name:'Restore sample client'});
  const pendingClient=await ok(page,path+'/mcp/clients',{...clientInput,name:'Unredeemed sample client'});

  const member=await browser.newPage();
  const guest=await browser.newPage();
  member.setDefaultTimeout(12_000);
  guest.setDefaultTimeout(12_000);
  try {
    await guest.goto(acceptedAdmin);
    await guest.getByLabel('New password',{exact:true}).fill(password);
    await guest.getByLabel('Confirm password',{exact:true}).fill(password);
    await guest.getByRole('button',{name:'Accept administrator invitation',exact:true}).click();
    await expect(guest.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
    await member.goto(memberLink);
    await member.getByLabel('New password',{exact:true}).fill(password);
    await member.getByLabel('Confirm password',{exact:true}).fill(password);
    await member.getByRole('button',{name:'Accept invitation',exact:true}).click();
    await expect(member).toHaveURL(primary+'/account');
    const account=await ok(member,'/api/project/account');
    await enroll(member,'Member recovery device');
    await ok(page,path+'/grant',{client_id:website.id,user_id:account.id,allow:true});
    await ok(page,path+'/groups/'+group+'/grant',{client_id:website.id,allow:true});
    await ok(page,path+'/mcp/access',{resource:resource.id,scope:'sample.read',kind:'member',subject:account.id,allow:true});
    const memberRecovery=(await ok(page,path+'/recover',{user:account.id})).url;

    for(const [target,endpoint,link] of [
      [page,'/api/console/admin-invite',pendingAdmin],[page,'/api/console/recovery/preview',adminRecovery],
      [member,'/api/project/invite',pendingMember],[member,'/api/project/recover',memberRecovery],
    ]) await ok(target,endpoint,{token:token(link)});
    await ok(page,'/api/console/passkeys/assert/start',{email:administrator});
    const ceremony=await ok(member,'/api/project/passkeys/assert/start',{email:memberEmail});
    const assertion=await member.evaluate(async options=>{
      const publicKey=PublicKeyCredential.parseRequestOptionsFromJSON(options);
      return (await navigator.credentials.get({publicKey})).toJSON();
    },ceremony.publicKey);

    expect((await fixture('/fixture/config',{issuer:primary,client:website.id,secret:website.secret})).status).toBe(200);
    await member.goto(websiteLogin);
    await expect(member).toHaveURL(rp+'/');
    const relyingPartyAccount=await ok(member,rp+'/');
    const tokens=await (await fixtureFetch(rp+'/fixture/tokens?issuer='+encodeURIComponent(primary),{headers:fixtureHeaders})).json();
    const userinfo=()=>fixtureFetch(primary+'/oauth/userinfo',{headers:{authorization:'Bearer '+tokens.access}});
    expect((await userinfo()).status).toBe(200);
    const jwks=async()=> (await fixtureFetch(primary+'/oauth/jwks')).json();
    const publicKeys=await jwks();

    expect((await fixture('/fixture/mcp/config',{issuer:primary,uri:resourceURI,resourceID:resource.id,resourceSecret:resource.secret,
      owner:account.id,clientID:client.id,clientSecret:client.secret,token_auth_method:'client_secret_basic'})).status).toBe(204);
    const connect=async()=>{
      await member.goto(rp+'/mcp-client/connect?offline=1');
      await member.getByRole('checkbox',{name:/use the listed permissions after I leave/i}).check();
      await member.getByRole('button',{name:'Allow connection',exact:true}).click();
      await expect(member).toHaveURL(rp+'/mcp-client');
      await expect(member.locator('body')).toContainText('"offline":true');
    };
    const call=()=>api(member,rp+'/mcp-client/call');
    const refresh=()=>member.evaluate(async()=>{
      const response=await fetch('/mcp-client/refresh',{method:'POST'});
      return {status:response.status,body:await response.json()};
    });
    await connect();
    expect((await call()).status).toBe(200);
    expect((await refresh()).status).toBe(200);

    const siteAuthorization=authorize(website,callback,{scope:'openid profile',nonce:'restore-test-nonce'});
    const cookies=(await member.context().cookies(primary)).map(cookie=>cookie.name+'='+cookie.value).join('; ');
    const heldWebsite=await fixtureFetch(siteAuthorization,{headers:{cookie:cookies}});
    const code=new URL(heldWebsite.headers.get('location')).searchParams.get('code');
    expect(Boolean(code)).toBe(true);
    const mcpAuthorization=authorize(pendingClient,clientCallback,{scope:'sample.read',resource:resourceURI});
    const mcpCode=await interceptCode(member,clientCallback,async()=>{
      await member.goto(mcpAuthorization);
      await member.getByRole('button',{name:'Allow connection',exact:true}).click();
    });
    await guest.goto(siteAuthorization);
    await expect(guest).toHaveURL(new RegExp('^'+primary+'/login'));
    const pendingWebsite=new URL(guest.url()).search;
    expect((await api(guest,'/api/project/authorization'+pendingWebsite)).status).toBe(200);
    await guest.goto(mcpAuthorization);
    await expect(guest).toHaveURL(new RegExp('^'+primary+'/consent'));
    const pendingConsent=new URL(guest.url()).search;
    expect((await api(guest,'/api/project/mcp/consent'+pendingConsent)).status).toBe(200);

    // A previously issued bootstrap proof in an already claimed backup must
    // still be removed. Normal claim consumed the original fixture row.
    const claimProof=createHash('sha256').update(token(claim)).digest('hex');
    sql(source,`INSERT INTO bootstrap(digest,expires_at) VALUES (decode('${claimProof}','hex'),clock_timestamp()+interval '15 minutes')`);
    sql(source,`UPDATE invites SET expires_at=clock_timestamp()-interval '1 minute' WHERE email='expired-member@example.test';
      UPDATE console_invites SET expires_at=clock_timestamp()-interval '1 minute' WHERE email='expired-admin@example.test'`);
    const populated=counts(source,runtime);
    expect(populated.every(count=>count>0)).toBe(true);
    const persistent=snapshot(source);
    expect((await fixture('/fixture/stop-for-restore')).status).toBe(200);
    expect(await fetch('http://'+process.env.SIGNSTEAD_OPS_LISTEN+'/readyz').catch(()=>null)).toBeNull();
    backupAndRestore();
    expect(counts(destination,runtime)).toEqual(populated);
    expect(snapshot(destination)).toBe(persistent);

    const app=process.env.SIGNSTEAD_TEST_APP;
    writeFileSync(work+'/.env','DATABASE_URL='+source+'\n',{mode:0o600});
    for(const args of ['migrate --pg-env','serve --pg-env','migrate extra','recovery revoke-runtime extra']){
      const invalid=command(['bash','-ec','cd "$SIGNSTEAD_TEST_WORK"; exec "$SIGNSTEAD_TEST_APP" '+args],restoreEnv);
      expect(invalid.status).toBe(1);
      expect(invalid.err).toMatch(/--pg-env must appear once|Usage: signstead/);
    }
    const appliedEnv={...restoreEnv};
    delete appliedEnv.SIGNSTEAD_ADMIN_HOST;
    delete appliedEnv.SIGNSTEAD_KEK_FILE;
    for(const invalid of [{DATABASE_URL:source},{PGHOSTADDR:'127.0.0.1'},{PGPORT:'abc'},{PGDATABASE:'dbname=postgres'}]){
      const rejected=command([app,'--pg-env','recovery','revoke-runtime'],{...appliedEnv,...invalid});
      expect(rejected.status).toBe(1);
    }
    expect(counts(source,runtime)).toEqual(populated);
    expect(counts(destination,runtime)).toEqual(populated);
    const migrated=command([app,'--pg-env','migrate'],appliedEnv);
    expect(migrated.status,migrated.err).toBe(0);
    const revoke=()=>command([app,'--pg-env','recovery','revoke-runtime'],appliedEnv);
    // Force the final audit write to fail and verify that both TRUNCATE and
    // invitation updates roll back with it.
    sql(destination,"ALTER TABLE audit_events ADD CHECK (action<>'recovery.runtime_revoked')");
    expect(revoke().status).toBe(1);
    expect(counts(destination,runtime)).toEqual(populated);
    expect(sql(destination,"SELECT count(*) FROM invites WHERE revoked_at IS NOT NULL")).toBe('0');
    expect(sql(destination,"SELECT count(*) FROM console_invites WHERE revoked_at IS NOT NULL")).toBe('0');
    sql(destination,"ALTER TABLE audit_events DROP CONSTRAINT audit_events_action_check");
    const applied=revoke();
    expect(applied.status,applied.err).toBe(0);
    expect(JSON.parse(applied.out)).toEqual({changed:true,member_invites_revoked:1,administrator_invites_revoked:1});
    const retry=revoke();
    expect(retry.status,retry.err).toBe(0);
    expect(JSON.parse(retry.out)).toEqual({changed:false,member_invites_revoked:0,administrator_invites_revoked:0});
    expect(counts(destination,runtime)).toEqual(runtime.map(()=>0));
    expect(counts(source,runtime)).toEqual(populated);
    expect(snapshot(destination)).toBe(persistent);
    expect(sql(destination,`SELECT count(*) FROM invites WHERE email='expired-member@example.test' AND revoked_at IS NULL;
      SELECT count(*) FROM console_invites WHERE email='expired-admin@example.test' AND revoked_at IS NULL`)).toBe('1\n1');
    expect(sql(destination,"SELECT count(*) FROM audit_events WHERE action='recovery.runtime_revoked' AND target='instance' AND actor_id IS NULL AND project_id IS NULL")).toBe('1');

    expect((await fixture('/fixture/start-restored')).status).toBe(200);
    expect((await api(page,consolePath)).status).toBe(401);
    await member.goto(primary+'/login');
    expect((await api(member,'/api/project/account')).status).toBe(401);
    expect((await api(member,'/api/project/passkeys/assert/finish',{id:ceremony.id,credential:assertion})).body.error).toBe('passkey_invalid');
    expect((await api(guest,'/api/project/authorization'+pendingWebsite)).body.error).toBe('invalid_authorization');
    expect((await api(guest,'/api/project/mcp/consent'+pendingConsent)).status).toBe(400);
    expect((await userinfo()).status).toBe(401);
    expect(await jwks()).toEqual(publicKeys);
    for(const [credential,redirect,proof,fields] of [
      [website,callback,code,{}],[pendingClient,clientCallback,mcpCode,{resource:resourceURI}],
    ]){
      const response=await fixtureFetch(primary+'/oauth/token',{method:'POST',headers:{authorization:basic(credential)},
        body:new URLSearchParams({grant_type:'authorization_code',redirect_uri:redirect,code:proof,code_verifier:verifier,...fields})});
      expect(await response.json()).toEqual({error:'invalid_grant'});
    }
    for(const [target,endpoint,link] of [
      [page,'/api/console/admin-invite',pendingAdmin],[page,'/api/console/recovery/preview',adminRecovery],
      [member,'/api/project/invite',pendingMember],[member,'/api/project/recover',memberRecovery],
    ]) expect((await api(target,endpoint,{token:token(link)})).status).toBe(400);
    expect((await api(page,'/api/console/claim',{token:token(claim),email:administrator,password})).body.error).toBe('invalid_claim');
    const reclaim=command(['script','-qec','exec "$SIGNSTEAD_TEST_APP" bootstrap-token','/dev/null'],
      {...process.env,DATABASE_URL:destination});
    expect(reclaim.status).toBe(1);
    expect(reclaim.out.includes('#token=')).toBe(false);

    await member.goto(rp+'/');
    expect(await ok(member,rp+'/')).toEqual(relyingPartyAccount);
    expect((await call()).status).toBe(401);
    expect(await refresh()).toMatchObject({status:400,body:{error:'invalid_grant'}});

    await page.goto(admin+'/console');
    await page.getByLabel('Email',{exact:true}).fill(administrator);
    await page.getByLabel('Password',{exact:true}).fill(password);
    await page.getByRole('button',{name:'Sign in',exact:true}).click();
    await expect(page.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
    const recoveredAdmin=(await ok(page,'/api/console/administrators')).users.find(user=>user.email===administrator);
    expect(recoveredAdmin.id).toBe(adminId);
    expect((await ok(page,consolePath)).projects[0]).toEqual(project);

    await member.goto(primary+'/login');
    await member.getByRole('button',{name:'Use email with a passkey',exact:true}).click();
    await member.getByLabel('Passkey email').fill(memberEmail);
    await member.getByRole('button',{name:'Continue with passkey',exact:true}).click();
    await expect(member).toHaveURL(primary+'/account');
    expect((await ok(member,'/api/project/account')).id).toBe(account.id);
    await member.goto(websiteLogin);
    await expect(member).toHaveURL(rp+'/');
    expect(await ok(member,rp+'/')).toEqual(relyingPartyAccount);
    const freshTokens=await (await fixtureFetch(rp+'/fixture/tokens?issuer='+encodeURIComponent(primary),{headers:fixtureHeaders})).json();
    expect((await fixtureFetch(primary+'/oauth/userinfo',{headers:{authorization:'Bearer '+freshTokens.access}})).status).toBe(200);
    await connect();
    expect((await call()).status).toBe(200);
    expect((await refresh()).status).toBe(200);
    const reset=command(['script','-qec',
      'cd "$SIGNSTEAD_TEST_WORK" && exec "$SIGNSTEAD_TEST_APP" --pg-env recovery reset-console '+administrator,
      '/dev/null'],restoreEnv);
    expect(reset.status).toBe(0);
    expect(reset.out.startsWith(admin+'/console/recovery#token=')).toBe(true);
    expect((await api(page,consolePath)).status).toBe(401);
    expect((await api(page,'/api/console/recovery/preview',{token:token(reset.out)})).status).toBe(200);
    expect(counts(source,runtime)).toEqual(populated);
    expect(snapshot(source)).toBe(persistent);
  } finally {
    await member.context().close();
    await guest.context().close();
  }
});
