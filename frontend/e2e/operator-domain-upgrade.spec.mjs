import {ensureCardExpanded} from './console-ui.mjs';
import {apiRequest,checkedRequest,claimProjectInvitation,createWebsite,createResource,createMcpClient,openInstanceProject,projectAdminApi,projectNavigation} from './console-ui.mjs';
import {randomUUID} from 'node:crypto';
import {expect,test} from '@playwright/test';
import {readdirSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {clientCallback,resourceURI} from './mcp-fixture.mjs';
import {admin,external,externalAlternate,primary,secondary,rp,fixtureFetch} from './network.mjs';

const discovery='/.well-known/openid-configuration';
const probe='/.well-known/signstead-domain-verify';
const fixtureHeaders={'x-fixture-admin':process.env.SIGNSTEAD_TEST_FIXTURE_KEY};
const password='Synthetic migration account password';
const memberEmail='upgrade-member@example.test';

async function api(page,path,body,expectedError) {
  const {status,body:response}=await apiRequest(page,path,body);
  const result={status,body:response};
  if (expectedError) expect(result).toEqual({status:400,body:{error:expectedError}});
  else expect(result.status,path+' '+(result.body?.error??'')).toBeLessThan(300);
  return result.body;
}

function sql(statement) {
  const result=Bun.spawnSync([process.env.PG_BIN+'/psql',process.env.DATABASE_URL,'-XqAt','-v','ON_ERROR_STOP=1','-c',statement]);
  expect(result.exitCode,result.stderr.toString()).toBe(0);
  return result.stdout.toString().trim();
}

test('upgrading from legacy migrations preserves domain ownership, account sign-in and existing OAuth applications',async({page,browser})=>{
  test.setTimeout(220_000);
  page.setDefaultTimeout(15_000);
  await page.goto(admin+'/console/claim');
  await expect(page.getByRole('heading',{name:'Create your administrator account'})).toBeVisible();
  const token=new URLSearchParams(new URL(process.env.SIGNSTEAD_TEST_CLAIM).hash.slice(1)).get('token');
  await api(page,'/api/console/claim',{email:'upgrade-admin@example.test',password,token});
  const projects='/api/console/projects';
  const host=origin=>new URL(origin).hostname;
  const state=async path=>(await api(page,path)).project;
  const create=async (name,origin)=>projects+'/'+(await api(page,projects,{name,host:host(origin)})).id;
  const activate=async (path,origin)=>{
    const response=await fixtureFetch(origin+probe);
    expect(response.status).toBe(200);
    await api(page,path+'/activate',{probe:await response.text()});
  };
  const managed=await create('Managed predecessor',primary);
  await activate(managed,primary);
  await api(page,managed+'/domain/pause',{});
  const independent=await create('Independent predecessor',external);
  const {challenge}=await api(page,independent+'/domain/reserve',{
    host:host(external),revision:(await state(independent)).domain_revision,operation:'start',
  });
  expect((await fixtureFetch(rp+'/fixture/dns',{
    method:'POST',headers:fixtureHeaders,
    body:JSON.stringify({name:'_signstead.'+host(external),value:challenge}),
  })).status).toBe(200);
  await api(page,independent+'/domain/verify',{});
  await activate(independent,external);
  const draft=await create('Reserved predecessor draft',secondary);
  const expired=await create('Expired external predecessor draft',externalAlternate);
  const expiredHost=host(externalAlternate);
  await api(page,expired+'/domain/reserve',{
    host:expiredHost,revision:(await state(expired)).domain_revision,operation:'start',
  });
  await api(page,expired+'/domain/proposal',{name:'Renamed external predecessor draft',host:expiredHost});
  expect((await api(page,expired+'/audit?action=domain.accepted_for_txt_verification')).events).toHaveLength(1);
  expect((await api(page,expired+'/audit?action=domain.proposed')).events).toHaveLength(1);
  const explicitlyReleased=await create('Explicitly released external draft','https://released.independent.test');
  await api(page,explicitlyReleased+'/domain/reserve',{
    host:'released.independent.test',revision:(await state(explicitlyReleased)).domain_revision,operation:'start',
  });
  await api(page,explicitlyReleased+'/domain/release',{
    host:'released.independent.test',revision:(await state(explicitlyReleased)).domain_revision,
  });
  await api(page,explicitlyReleased+'/domain/proposal',{
    name:'Renamed after explicit release',host:'released.independent.test',
  });
  const member=await browser.newPage();
  try {
    const independentAdmin=await browser.newPage();
    await bootstrapAdmin(page,independentAdmin,independent,'independent-upgrade-admin@example.test');
    await member.goto((await api(independentAdmin,projectAdminApi+'/invite',{email:memberEmail})).url);
    await member.getByLabel('New password',{exact:true}).fill(password);
    await member.getByLabel('Confirm password',{exact:true}).fill(password);
    await member.getByRole('button',{name:'Accept invitation',exact:true}).click();
    await expect(member).toHaveURL(external+'/account');
    const identity=await api(member,'/api/project/account');
    const before=await Promise.all([managed,independent,draft].map(state));
    expect(before).toMatchObject([
      {state:'suspended',issuer:primary,domain_external:false},
      {state:'active',issuer:external,domain_external:true},
      {state:'draft',issuer:null,host:host(secondary),domain_live:true},
    ]);

    // Reconstruct an expired reservation after the 0021 cleanup cleared ownership.
    sql(`BEGIN;
      ALTER TABLE projects DROP COLUMN domain_operator_bound;
      DELETE FROM _sqlx_migrations WHERE version IN (22, 23);
      UPDATE projects SET host=NULL,domain_external=false,domain_expires_at=NULL,
        domain_txt_digest=NULL,domain_txt_envelope=NULL,domain_verified=false,probe='',domain_revision=gen_random_uuid()
        WHERE id='${expired.split('/').at(-1)}';
      COMMIT`);
    expect(sql('SELECT max(version) FROM _sqlx_migrations WHERE version<24')).toBe('21');
    expect((await fixtureFetch(rp+'/fixture/restart?keep-hosts=1',{method:'POST',headers:fixtureHeaders})).status).toBe(200);
    expect(sql('SELECT count(*) FROM _sqlx_migrations WHERE version IN (22,23) AND success')).toBe('2');
    expect(await Promise.all([managed,independent,draft].map(state))).toEqual(before);
    expect((await (await fixtureFetch(external+discovery)).json()).issuer).toBe(external);
    expect((await fixtureFetch(primary+discovery)).status).toBe(404);
    expect((await api(member,'/api/project/account')).id).toBe(identity.id);
    await member.goto(external+'/account');
    await member.getByRole('button',{name:'Sign out',exact:true}).click();
    await member.getByLabel('Email',{exact:true}).fill(memberEmail);
    await member.getByLabel('Password',{exact:true}).fill(password);
    await member.getByRole('button',{name:'Sign in',exact:true}).click();
    await expect(member).toHaveURL(external+'/account');
    expect((await api(member,'/api/project/account')).id).toBe(identity.id);

    await api(page,managed+'/domain/bind',{host:host(primary),revision:before[0].domain_revision});
    expect((await (await fixtureFetch(primary+discovery)).json()).issuer).toBe(primary);
    expect(await state(draft)).toEqual(before[2]);
    const restored=await state(expired);
    expect(restored).toMatchObject({
      state:'draft',name:'Renamed external predecessor draft',host:null,
      candidate_host:expiredHost,domain_external:true,domain_operator_bound:false,
    });
    expect(await state(explicitlyReleased)).toMatchObject({
      state:'draft',name:'Renamed after explicit release',host:null,
      candidate_host:'released.independent.test',domain_external:false,domain_operator_bound:false,
    });
    const confirmation={host:restored.candidate_host,revision:restored.domain_revision};
    await api(page,expired+'/domain/bind',confirmation,'domain_ownership_required');
    await api(page,expired+'/domain/release',confirmation);
    const released=await state(expired);
    expect(released).toMatchObject({host:null,domain_external:false});
    await api(page,expired+'/domain/bind',{host:released.candidate_host,revision:released.domain_revision});
    expect(await state(expired)).toMatchObject({state:'active',host:expiredHost,domain_operator_bound:true});
    await verifyApplicationsUpgrade(page,member,managed,browser);
  } finally {
    await member.context().close();
  }
});

async function bootstrapAdmin(operator,account,project,email) {
  const {url}=await checkedRequest(operator,project+'/admin-invites',{email,request_id:randomUUID()});
  await claimProjectInvitation(account,url,password,{admin:true});
}

async function verifyApplicationsUpgrade(operator,member,project,browser) {
  const account=await browser.newPage();
  const legacyAdminEmail='legacy-fixture-admin@example.test';
  await bootstrapAdmin(operator,account,project,legacyAdminEmail);
  const legacyAdmin=await api(account,'/api/project/account');
  const callback=rp+'/auth/callback';
  const launch=rp+'/auth/login';
  const scope='sample.read';
  const fixture=(path,body)=>fixtureFetch(rp+path,{
    method:'POST',headers:fixtureHeaders,body:body===undefined?undefined:JSON.stringify(body),
  });
  const credentials=await createWebsite(account,{
    name:'Legacy website',redirect_uri:callback,login_uri:launch,trusted:true,
  });
  const resource=await createResource(account,{
    name:'Legacy resource',uri:resourceURI,scopes:[{scope,description:'Read a synthetic sample'}],
  });
  const client=await createMcpClient(account,resource,{
    name:'Legacy MCP client',redirect_uri:clientCallback,scopes:[scope],allow_offline:true,
  });

  await member.goto((await api(account,projectAdminApi+'/invite',{email:memberEmail})).url);
  await member.getByLabel('New password',{exact:true}).fill(password);
  await member.getByLabel('Confirm password',{exact:true}).fill(password);
  await member.getByRole('button',{name:'Accept invitation',exact:true}).click();
  await expect(member).toHaveURL(primary+'/account');
  const {id:subject}=await api(member,'/api/project/account');
  await api(account,projectAdminApi+'/grant',{client_id:credentials.id,user_id:subject,allow:true});
  await api(account,projectAdminApi+'/mcp/access',{resource:resource.id,scope,kind:'member',subject,allow:true});
  expect((await fixture('/fixture/config',{issuer:primary,client:credentials.id,secret:credentials.secret})).status).toBe(200);
  expect((await fixture('/fixture/mcp/config',{
    issuer:primary,uri:resourceURI,owner:subject,clientID:client.id,clientSecret:client.secret,
    resourceID:resource.id,resourceSecret:resource.secret,token_auth_method:'client_secret_basic',
  })).status).toBe(204);

  async function loginToWebsite() {
    await member.goto(launch);
    await expect(member).toHaveURL(rp+'/');
    return api(member,rp+'/');
  }
  async function authorizeMcp() {
    await member.goto(rp+'/mcp-client/connect?offline=1');
    await member.getByRole('checkbox',{name:/use the listed permissions after I leave/i}).check();
    await member.getByRole('button',{name:'Allow connection',exact:true}).click();
    await expect(member).toHaveURL(rp+'/mcp-client');
  }
  async function callMcp() {
    const response=await api(member,rp+'/mcp-client/call');
    expect(response.result.structuredContent.sample_id).toBe('synthetic-1');
  }

  const rpAccount=await loginToWebsite();
  expect(rpAccount).toMatchObject({issuer:primary,subject});
  const saved=await fixtureFetch(rp+'/fixture/tokens?issuer='+encodeURIComponent(primary),{headers:fixtureHeaders});
  const {access}=await saved.json();
  const userinfo=()=>fixtureFetch(primary+'/oauth/userinfo',{headers:{authorization:'Bearer '+access}});
  expect((await userinfo()).status).toBe(200);
  await authorizeMcp();
  await callMcp();

  // Rebuild the public schema from the actual 0023 migration prefix and copy
  // durable fixture rows into it with their original column layouts.
  expect((await fixture('/fixture/stop-for-restore')).status).toBe(200);
  sql('ALTER SCHEMA public RENAME TO fixture_current; CREATE SCHEMA public');
  const directory=new URL('../../migrations/',import.meta.url);
  const migrationFiles=readdirSync(directory).filter(file=>/^\d{4}_.+\.sql$/.test(file)).sort();
  const legacyMigrations=migrationFiles.filter(file=>Number(file.slice(0,4))<=23);
  expect(legacyMigrations).toHaveLength(23);
  const migration=Bun.spawnSync([process.env.PG_BIN+'/psql',process.env.DATABASE_URL,'-Xq','-v','ON_ERROR_STOP=1',
    '--single-transaction',...legacyMigrations.flatMap(file=>['-f',fileURLToPath(new URL(file,directory))])]);
  expect(migration.exitCode,migration.stderr.toString()).toBe(0);
  const preserved=[
    'console_sessions','signing_keys','project_sessions',
    'website_grants','access_tokens','mcp_scopes','mcp_client_scopes','mcp_user_scopes',
    'mcp_grants','mcp_tokens','mcp_refresh_families','mcp_refresh_tokens',
  ];
  const copy=table=>{
    if (table==='mcp_refresh_families') {
      const columns='project_id, grant_id, expires_at';
      return `INSERT INTO ${table} (${columns}) SELECT ${columns} FROM fixture_current.${table};`;
    }
    return 'INSERT INTO '+table+' SELECT * FROM fixture_current.'+
      (table==='mcp_client_scopes'?'client_resource_scopes':table)+';';
  };
  sql(`BEGIN;
    CREATE TABLE _sqlx_migrations (LIKE fixture_current._sqlx_migrations INCLUDING ALL);
    INSERT INTO _sqlx_migrations SELECT * FROM fixture_current._sqlx_migrations WHERE version<=23;
    INSERT INTO console_users (id,email,password_hash,disabled_at,instance_admin)
      SELECT id,email,password_hash,disabled_at,true FROM fixture_current.console_users;
    INSERT INTO projects SELECT * FROM fixture_current.projects;
    INSERT INTO project_users (project_id,id,email,password_hash,disabled_at,display_name,username)
      SELECT project_id,id,email,password_hash,disabled_at,display_name,username FROM fixture_current.project_users;
    ${preserved.slice(0,3).map(copy).join('\n')}
    INSERT INTO clients (project_id,id,name,redirect_uri,login_uri,secret_digest,token_auth_method,allow_no_pkce,
      secret_revision,previous_secret_digest,previous_secret_expires_at)
      SELECT c.project_id,c.id,c.name,u.uri,c.launch_url,c.secret_digest,c.token_auth_method,c.allow_no_pkce,
        c.secret_revision,c.previous_secret_digest,c.previous_secret_expires_at
      FROM fixture_current.oauth_clients c
      JOIN fixture_current.client_redirect_uris u ON (u.project_id,u.client_id)=(c.project_id,c.id) WHERE c.oidc_enabled;
    INSERT INTO mcp_resources (project_id,id,name,uri,secret_digest,enabled,secret_revision,previous_secret_digest,previous_secret_expires_at)
      SELECT r.project_id,r.id,r.name,r.uri,r.secret_digest,r.enabled,r.secret_revision,r.previous_secret_digest,r.previous_secret_expires_at
      FROM fixture_current.api_resources r;
    INSERT INTO mcp_clients (project_id,id,resource_id,name,redirect_uri,secret_digest,enabled,allow_offline,
      secret_revision,previous_secret_digest,previous_secret_expires_at)
      SELECT c.project_id,c.id,a.resource_id,c.name,u.uri,c.secret_digest,c.enabled,a.allow_offline,
        c.secret_revision,c.previous_secret_digest,c.previous_secret_expires_at
      FROM fixture_current.oauth_clients c
      JOIN fixture_current.client_resource_access a ON (a.project_id,a.client_id)=(c.project_id,c.id)
      JOIN fixture_current.client_redirect_uris u ON (u.project_id,u.client_id)=(c.project_id,c.id) WHERE NOT c.oidc_enabled;
    ${preserved.slice(3).map(copy).join('\n')}
    COMMIT`);
  expect(sql('SELECT max(version) FROM _sqlx_migrations')).toBe('23');
  expect(sql("SELECT to_regclass('public.applications') IS NULL")).toBe('t');

  expect((await fixture('/fixture/restart?keep-hosts=1')).status).toBe(200);
  const versions=migrationFiles.map(file=>Number(file.slice(0,4)));
  expect(sql('SELECT version FROM _sqlx_migrations WHERE success ORDER BY version').split('\n').map(Number)).toEqual(versions);
  expect((await userinfo()).status).toBe(200);
  await member.goto(rp+'/mcp-client');
  await callMcp();
  expect(await loginToWebsite()).toEqual(rpAccount);
  await operator.goto(admin+'/console');
  await openInstanceProject(operator,'Managed predecessor');
  await expect(operator.getByText('No active project administrator',{exact:true})).toBeVisible();
  await expect(operator.getByRole('link',{name:'Open project admin',exact:true})).toHaveCount(0);
  await operator.getByRole('button',{name:'Issue first project admin invitation',exact:true}).click();
  const handoff=operator.getByRole('dialog',{name:'Invite project administrator'});
  await handoff.getByLabel('Administrator email',{exact:true}).fill(legacyAdminEmail);
  await handoff.getByRole('button',{name:'Generate invitation links',exact:true}).click();
  const delivery=operator.getByRole('dialog',{name:'Project administrator invitation'});
  const invite=await delivery.getByLabel('Invitation link',{exact:true}).inputValue();
  await delivery.getByRole('button',{name:'Done',exact:true}).click();
  await claimProjectInvitation(account,invite,password,{admin:true,existing:true});
  expect((await api(account,'/api/project/account')).id).toBe(legacyAdmin.id);
  expect((await userinfo()).status).toBe(200);
  await operator.getByRole('button',{name:'Refresh domain status',exact:true}).click();
  await expect(operator.getByText('No active project administrator',{exact:true})).toHaveCount(0);
  await expect(operator.getByRole('link',{name:'Open project admin',exact:true})).toHaveAttribute('href',primary+'/admin');
  const {applications}=await api(account,projectAdminApi+'/applications');
  expect(applications).toEqual(expect.arrayContaining([
    expect.objectContaining({oidc_enabled:true,name:'Legacy website',launch_url:launch,enabled:true,
      id:credentials.id,secret_retrievable:false,redirect_uris:[callback],consent_mode:'implicit'}),
    expect.objectContaining({oidc_enabled:false,id:client.id,secret_retrievable:false,redirect_uris:[clientCallback],
      resource_grants:[expect.objectContaining({resource_id:resource.id,scopes:[scope],allow_offline:true})]}),
  ]));
  const {resources}=await api(account,projectAdminApi+'/resources');
  expect(resources).toEqual(expect.arrayContaining([
    expect.objectContaining({name:'Legacy resource',enabled:true,id:resource.id,uri:resourceURI,secret_retrievable:false,
      sources:[expect.objectContaining({kind:'member',subject,scope})]}),
  ]));
  await projectNavigation(account).getByRole('button',{name:'Applications',exact:true}).click();
  const website=account.getByRole('region',{name:'Legacy website',exact:true});
  await ensureCardExpanded(website,'Legacy website');
  await expect(website.locator('.secret-legacy-note')).toContainText('Created before encrypted secret storage was enabled.');
  await expect(website.getByRole('button',{name:/^(Show|Copy secret)$/})).toHaveCount(0);
  await projectNavigation(account).getByRole('button',{name:'API Resources',exact:true}).click();
  await expect(account.getByRole('heading',{name:'Legacy resource',exact:true})).toBeVisible();
  expect((await userinfo()).status).toBe(200);
  await member.goto(rp+'/mcp-client');
  await callMcp();
  expect(await loginToWebsite()).toEqual(rpAccount);
  await authorizeMcp();
  await callMcp();
}
