import {checkedRequest as checked,createActiveProject,createResource,createWebsite,revealSecret,instanceProjects,projectAdminApi} from './console-ui.mjs';
import {test,expect} from '@playwright/test';
import {createHash,createPublicKey,randomBytes,randomUUID,verify} from 'node:crypto';
import {rmSync,writeFileSync} from 'node:fs';
import {primary,secondary,external,rp,fixtureFetch} from './network.mjs';

const email='key-owner@example.test';
const password='synthetic key project password';
const callback=rp+'/auth/callback';
const probe='/.well-known/signstead-domain-verify';

async function jwks(origin) {
  const response=await fixtureFetch(origin+'/oauth/jwks');
  expect(response.status).toBe(200);
  expect(response.headers.get('cache-control')).toBe('public, max-age=60, must-revalidate');
  expect(Number.isFinite(Date.parse(response.headers.get('date')))).toBe(true);
  return (await response.json()).keys;
}

function cli(args,expected,env=process.env) {
  const result=Bun.spawnSync([process.env.SIGNSTEAD_TEST_APP,'key',...args],{env});
  if(expected) {
    expect(result.exitCode).toBe(1);
    expect(result.stdout.toString()).toBe('');
    expect(result.stderr.toString()).toContain(expected);
    return;
  }
  expect(result.exitCode).toBe(0);
  return JSON.parse(result.stdout.toString());
}

async function concurrentRewrap(args,env) {
  const runs=Array.from({length:2},()=>Bun.spawn([process.env.SIGNSTEAD_TEST_APP,'key','rewrap',...args],{
    env,stdout:'pipe',stderr:'pipe',
  }));
  return Promise.all(runs.map(async run=>{
    const output=await new Response(run.stdout).text();
    expect(await run.exited).toBe(0);
    return JSON.parse(output);
  }));
}

function sql(statement) {
  const result=Bun.spawnSync([process.env.PG_BIN+'/psql',process.env.DATABASE_URL,
    '-XqAt','-v','ON_ERROR_STOP=1','-c',statement]);
  expect(result.exitCode).toBe(0);
  return result.stdout.toString().trim();
}

function signedBy(jwt,keys) {
  const [header,body,proof]=jwt.split('.');
  const data=JSON.parse(Buffer.from(header,'base64url').toString());
  expect(data.alg).toBe('RS256');
  const key=keys.find(item=>item.kid===data.kid);
  expect(key).toBeDefined();
  const valid=verify('RSA-SHA256',Buffer.from(header+'.'+body),createPublicKey({key,format:'jwk'}),Buffer.from(proof,'base64url'));
  expect(valid).toBe(true);
  return {kid:data.kid,claims:JSON.parse(Buffer.from(body,'base64url').toString())};
}

test('signing rotation, KEK rewrap and project isolation',async({page,browser})=>{
  test.setTimeout(180_000);
  await page.goto(process.env.SIGNSTEAD_TEST_CLAIM);
  await page.getByLabel('Administrator email',{exact:true}).fill(email);
  await page.getByLabel('Password',{exact:true}).fill(password);
  await page.getByLabel('Confirm password',{exact:true}).fill(password);
  await page.getByRole('button',{name:'Claim instance & create administrator'}).click();
  await expect(page.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
  const projectAdmin=await browser.newPage();
  await createActiveProject(page,'Rotation A',primary,{email:'keys-admin@example.test',password,administrator:projectAdmin});
  await createActiveProject(page,'Rotation B',secondary,{issueAdmin:false});
  const {projects}=await checked(page,instanceProjects);
  const project=projects.find(item=>item.issuer===primary).id;
  const other=projects.find(item=>item.issuer===secondary).id;
  const path=projectAdminApi+'/workspace';
  const invite=(await checked(projectAdmin,projectAdminApi+'/invite',{email})).url;
  const website=await createWebsite(projectAdmin,{name:'Rotation test RP',redirect_uri:callback,login_uri:rp+'/auth/login',trusted:true});
  const resource=await createResource(projectAdmin,{name:'Rotation test API',uri:rp+'/key-rotation-api',
    access_token_format:'opaque',scopes:[{scope:'sample.read',description:'Read sample data'}]});
  const member=await browser.newPage();
  try {
    await member.goto(invite);
    await member.getByLabel('New password',{exact:true}).fill(password);
    await member.getByLabel('Confirm password',{exact:true}).fill(password);
    await member.getByRole('button',{name:'Accept invitation',exact:true}).click();
    await expect(member).toHaveURL(primary+'/account');
    const account=await checked(member,'/api/project/account');
    await checked(projectAdmin,projectAdminApi+'/grant',{client_id:website.id,user_id:account.id,allow:true});
    const fixtureHeaders={'x-fixture-admin':process.env.SIGNSTEAD_TEST_FIXTURE_KEY};
    expect((await fixtureFetch(rp+'/fixture/config',{method:'POST',headers:fixtureHeaders,
      body:JSON.stringify({issuer:primary,client:website.id,secret:website.secret})})).status).toBe(200);
    const issue=async()=>{
      await member.goto(rp+'/auth/login');
      await expect(member).toHaveURL(rp+'/');
      const tokens=await (await fixtureFetch(rp+'/fixture/tokens?issuer='+encodeURIComponent(primary),{headers:fixtureHeaders})).json();
      return tokens.id;
    };
    const old=await issue();
    const cached=await jwks(primary);
    const unaffected=await jwks(secondary);
    expect(cached).toHaveLength(1);
    const oldKey=signedBy(old,cached);
    expect(oldKey.claims).toMatchObject({iss:primary,sub:account.id,aud:website.id});
    const next=randomUUID();
    const rotate=(step,kid,wanted)=>cli(['rotate',project,step,kid],wanted);
    const published=rotate('publish',next);
    expect(published.keys.find(key=>key.kid===next).state).toBe('next');
    expect(rotate('publish',next)).toEqual(published);
    rotate('publish',randomUUID(),'signing_key_already_pending');
    rotate('activate',next,'signing_key_cache_window');
    cli(['rotate',other,'activate',next],'not_found');

    const overlap=await jwks(primary);
    expect(overlap.map(key=>key.kid).sort()).toEqual([next,oldKey.kid].sort());
    const lastOld=signedBy(await issue(),overlap);
    expect(lastOld.kid).toBe(oldKey.kid);
    const activateAfter=Date.parse(published.keys.find(key=>key.kid===next).activate_after);
    await expect.poll(()=>Date.now(),{timeout:70_000,intervals:[500,1_000]}).toBeGreaterThanOrEqual(activateAfter+100);
    const promoted=rotate('activate',next);
    expect(rotate('activate',next)).toEqual(promoted);
    const retiring=promoted.keys.find(key=>key.kid===oldKey.kid);
    expect(retiring.state).toBe('retiring');
    expect(retiring.retire_after_unix).toBeGreaterThanOrEqual(lastOld.claims.exp+60);
    expect((await jwks(primary)).map(key=>key.kid).sort()).toEqual(overlap.map(key=>key.kid).sort());
    rotate('retire',oldKey.kid,'signing_key_retention_window');

    const fresh=await issue();
    expect(signedBy(fresh,overlap)).toMatchObject({kid:next,claims:{iss:primary,sub:account.id,aud:website.id}});
    expect(signedBy(old,await jwks(primary)).kid).toBe(oldKey.kid);
    expect(await jwks(secondary)).toEqual(unaffected);
    sql("UPDATE signing_keys SET retire_after=floor(extract(epoch FROM clock_timestamp()))::bigint-1 WHERE project_id='"+project+"' AND kid='"+oldKey.kid+"'");
    const retired=rotate('retire',oldKey.kid);
    expect(rotate('retire',oldKey.kid)).toEqual(retired);
    expect((await jwks(primary)).map(key=>key.kid)).toEqual([next]);
    expect(signedBy(old,cached).claims.sub).toBe(account.id);
    expect(await jwks(secondary)).toEqual(unaffected);
    const auditState=await checked(projectAdmin,projectAdminApi+'/audit');
    const audit=auditState.events.filter(event=>event.action.startsWith('signing_key.'));
    expect(audit.map(event=>event.action).sort()).toEqual(['signing_key.activated','signing_key.published','signing_key.retired']);
    expect(audit.every(event=>[oldKey.kid,next].includes(event.target))).toBe(true);
    await exerciseKek({page,projectAdmin,browserMember:member,project,path,account,website,resource,issue,otherKeys:unaffected,fixtureHeaders});

  } finally {
    await member.context().close();
  }
});


async function exerciseKek({page,projectAdmin,browserMember,project,path,account,website,resource,issue,otherKeys,fixtureHeaders}) {
  expect(cli(['kek-status'])).toMatchObject({version:1,revision:0,registered_versions:[1]});
  await browserMember.goto(primary+'/account/security');
  await browserMember.addInitScript(()=>{ PublicKeyCredential.isConditionalMediationAvailable=async()=>false; });
  const cdp=await browserMember.context().newCDPSession(browserMember);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',ctap2Version:'ctap2_1',transport:'internal',
    hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
  await browserMember.getByLabel('New passkey name').fill('Rotation test passkey');
  await browserMember.getByRole('button',{name:'Add passkey',exact:true}).click();
  await expect(browserMember.getByText('Rotation test passkey',{exact:true})).toBeVisible();
  const padding=async()=>{
    const options=await checked(browserMember,'/api/project/passkeys/assert/start',{email});
    return options.publicKey.allowCredentials;
  };
  const originalOptions=await padding();
  expect(originalOptions).toHaveLength(8);
  const pending=randomUUID();
  cli(['rotate',project,'publish',pending]);
  const published=await jwks(primary);
  expect(published.some(key=>key.kid===pending)).toBe(true);
  const host=new URL(external).hostname;
  const draft=await checked(page,'/api/console/projects',{name:'Pending external TXT',host});
  const draftPath='/api/console/projects/'+draft.id;
  const {project:claim}=await checked(page,draftPath);
  await checked(page,draftPath+'/domain/reserve',{host,revision:claim.domain_revision,operation:'start'});
  const disclosed=(await checked(page,draftPath)).domain_record;
  expect(disclosed.value).toMatch(/^signstead-v1=/);
  const keyDir=process.env.SIGNSTEAD_TEST_KEK_DIR;
  writeFileSync(keyDir+'/2.key',randomBytes(32),{mode:0o400,flag:'wx'});
  const env={...process.env,SIGNSTEAD_KEK_DIR:keyDir};

  // The signer is rewrapped before the deliberately damaged second envelope
  // is opened. PostgreSQL must roll that earlier write back as well.
  sql("CREATE TABLE rewrap_before AS SELECT project_id,kid,encrypted_key FROM signing_keys WHERE encrypted_key IS NOT NULL");
  sql("CREATE TABLE rewrap_txt_before AS SELECT id,domain_txt_envelope FROM projects WHERE id='"+draft.id+"'");
  sql("CREATE TABLE rewrap_policy_before AS SELECT * FROM kek_policy");
  sql("UPDATE projects SET domain_txt_envelope=decode('01','hex') WHERE id='"+draft.id+"'");
  cli(['rewrap','1','2'],'Usage',env);
  cli(['rewrap','1','2','0'],'kek_envelope_authentication_failed',env);
  expect(cli(['kek-status'])).toMatchObject({version:1,revision:0,registered_versions:[1],signing_envelopes:3,domain_txt_envelopes:1,oauth_client_secret_envelopes:1,api_resource_secret_envelopes:1});
  expect(sql("SELECT count(*) FROM signing_keys k JOIN rewrap_before b USING (project_id,kid) WHERE k.kek_version=1 AND k.encrypted_key=b.encrypted_key")).toBe('3');
  sql("UPDATE projects p SET domain_txt_envelope=b.domain_txt_envelope FROM rewrap_txt_before b WHERE p.id=b.id");
  expect(sql("SELECT (p.passkey_decoy_envelope=b.passkey_decoy_envelope)::int FROM kek_policy p JOIN rewrap_policy_before b USING(singleton)")).toBe('1');
  const ciphertexts=()=>sql(`SELECT version,revision,encode(passkey_decoy_envelope,'hex') FROM kek_policy;
    SELECT kek_version,encode(encrypted_key,'hex') FROM signing_keys WHERE encrypted_key IS NOT NULL ORDER BY project_id,kid;
    SELECT domain_txt_kek_version,encode(domain_txt_envelope,'hex') FROM projects WHERE domain_txt_envelope IS NOT NULL ORDER BY id;
    SELECT secret_kek_version,encode(secret_envelope,'hex') FROM oauth_clients WHERE secret_envelope IS NOT NULL ORDER BY id;
    SELECT secret_kek_version,encode(secret_envelope,'hex') FROM api_resources WHERE secret_envelope IS NOT NULL ORDER BY id`);
  const originalCiphertexts=ciphertexts();
  sql(`CREATE TABLE rewrap_resource_before AS SELECT id,secret_envelope FROM api_resources WHERE id='${resource.id}'`);
  sql(`UPDATE api_resources SET secret_envelope=decode('01','hex') WHERE id='${resource.id}'`);
  const damagedCiphertexts=ciphertexts();
  const auditCount=()=>sql("SELECT count(*) FROM audit_events WHERE action='kek.rewrapped'");
  const beforeDamaged=auditCount();
  cli(['rewrap','1','2','0'],'kek_envelope_authentication_failed',env);
  expect(ciphertexts()).toBe(damagedCiphertexts);
  expect(auditCount()).toBe(beforeDamaged);
  expect(cli(['kek-status'])).toMatchObject({version:1,revision:0,registered_versions:[1]});
  sql('UPDATE api_resources r SET secret_envelope=b.secret_envelope FROM rewrap_resource_before b WHERE r.id=b.id');
  expect(ciphertexts()).toBe(originalCiphertexts);
  const [retry,wrapped]=(await concurrentRewrap(['1','2','0'],env)).sort((a,b)=>Number(a.changed)-Number(b.changed));
  expect(wrapped).toEqual({version:2,revision:1,signing_envelopes:3,domain_txt_envelopes:1,oauth_client_secret_envelopes:1,api_resource_secret_envelopes:1,changed:true});
  expect(retry).toEqual({...wrapped,changed:false});
  expect(sql("SELECT (p.passkey_decoy_envelope<>b.passkey_decoy_envelope)::int FROM kek_policy p JOIN rewrap_policy_before b USING(singleton)")).toBe('1');
  expect(sql("SELECT count(*) FROM signing_keys k JOIN rewrap_before b USING (project_id,kid) WHERE k.kek_version=2 AND k.encrypted_key<>b.encrypted_key")).toBe('3');
  expect(sql("SELECT count(*) FROM projects p JOIN rewrap_txt_before b USING(id) WHERE p.domain_txt_kek_version=2 AND p.domain_txt_envelope<>b.domain_txt_envelope")).toBe('1');
  const ops='http://127.0.0.1:'+process.env.SIGNSTEAD_TEST_OPS_PORT;
  expect((await fetch(ops+'/readyz')).status).toBe(503);
  expect((await fixtureFetch(rp+'/fixture/restart-keyring',{method:'POST',headers:fixtureHeaders})).status).toBe(200);
  expect((await fetch(ops+'/readyz')).status).toBe(204);
  expect((await checked(page,draftPath)).domain_record).toEqual(disclosed);
  expect(await jwks(primary)).toEqual(published);
  expect(await jwks(secondary)).toEqual(otherKeys);
  expect(signedBy(await issue(),published).claims).toMatchObject({iss:primary,sub:account.id,aud:website.id});
  await browserMember.goto(primary+'/account');
  expect((await checked(browserMember,'/api/project/account')).id).toBe(account.id);
  const versioned={...env};
  delete versioned.SIGNSTEAD_KEK_FILE;
  expect(cli(['rewrap','1','2','0'],undefined,versioned)).toEqual({...wrapped,changed:false});
  expect(await padding()).toEqual(originalOptions);
  await browserMember.getByRole('button',{name:'Sign out',exact:true}).click();
  await browserMember.getByRole('button',{name:'Use email with a passkey',exact:true}).click();
  await browserMember.getByLabel('Passkey email').fill(email);
  await browserMember.getByRole('button',{name:'Continue with passkey',exact:true}).click();
  await expect(browserMember).toHaveURL(primary+'/account');

  const wrong=process.env.SIGNSTEAD_TEST_KEK_DIR+'/wrong-legacy';
  writeFileSync(wrong,randomBytes(32),{mode:0o400,flag:'wx'});
  cli(['rewrap','2','1','1'],'kek_version_key_mismatch',{...env,SIGNSTEAD_KEK_FILE:wrong});
  expect(cli(['kek-status'])).toMatchObject({version:2,revision:1,registered_versions:[1,2]});
  expect(cli(['rewrap','2','1','1'],undefined,env)).toEqual({...wrapped,version:1,revision:2});
  expect((await fixtureFetch(rp+'/fixture/restart?keep-hosts=1',{method:'POST',headers:fixtureHeaders})).status).toBe(200);
  const rolledBack=ciphertexts();
  cli(['rewrap','1','2','0'],'kek_revision_changed',env);
  expect(ciphertexts()===rolledBack).toBe(true);
  expect(sql("SELECT count(*) FROM audit_events WHERE action='kek.rewrapped'")).toBe('2');
  expect((await fetch(ops+'/readyz')).status).toBe(204);
  expect(await padding()).toEqual(originalOptions);
  expect(signedBy(await issue(),published).claims.sub).toBe(account.id);

  expect(cli(['rewrap','1','2','2'],undefined,env)).toEqual({...wrapped,revision:3});
  rmSync(keyDir+'/1.key',{force:true});
  expect((await fixtureFetch(rp+'/fixture/restart-keyring',{method:'POST',headers:fixtureHeaders})).status).toBe(200);
  await browserMember.goto(primary+'/account');
  expect(await padding()).toEqual(originalOptions);
  expect((await checked(page,draftPath)).domain_record).toEqual(disclosed);
  expect(signedBy(await issue(),published).claims.sub).toBe(account.id);
  expect(await revealSecret(projectAdmin,'website',website)).toBe(website.secret);
  expect(await revealSecret(projectAdmin,'mcp-resource',resource)).toBe(resource.secret);
  const status=await checked(projectAdmin,path);
  expect(status.project.issuer).toBe(primary);
  const events=sql("SELECT count(*) FROM audit_events WHERE action='kek.rewrapped' AND project_id IS NULL AND actor_id IS NULL");
  expect(events).toBe('3');
}
