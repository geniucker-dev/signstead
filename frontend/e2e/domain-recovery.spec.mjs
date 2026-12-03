import {test,expect} from '@playwright/test';
import {createHash} from 'node:crypto';
import {fixtureFetch,secondary,rp} from './network.mjs';
import {openInstanceProject} from './console-ui.mjs';

const base='/api/console/projects';
const probe='/.well-known/signstead-domain-verify';
const host=new URL(secondary).hostname;
const pg=process.env.PG_BIN;
const fixtureHeaders={'x-fixture-admin':process.env.SIGNSTEAD_TEST_FIXTURE_KEY};
const expire="clock_timestamp()+interval '1 hour'";
const oldTxt='signstead-v1=old-local-proof-value';
const oldDigest=createHash('sha256').update(oldTxt).digest('hex');
const rows=[
  ['waiting',host,'draft',true,false,expire,`decode('${oldDigest}','hex')`,'NULL',''],
  ['legacy','legacy.signstead.test','draft',true,false,expire,`decode('${oldDigest}','hex')`,'NULL',''],
  ['checked','checked.signstead.test','draft',true,true,expire,'NULL','NULL','old-probe'],
  ['reserved','reserved.signstead.test','draft',false,true,expire,'NULL','NULL','old-reserved-probe'],
  ['paused','paused.signstead.test','suspended',true,true,expire,'NULL','NULL','old-paused-probe'],
  ['idle','idle.signstead.test','suspended',true,true,'NULL','NULL','NULL',''],
  ['active','active.signstead.test','active',true,true,'NULL','NULL','NULL',''],
  ['retired','retired.signstead.test','retired',true,true,'NULL','NULL','NULL',''],
];
const command=(args)=>Bun.spawnSync(args);
function sql(statement) {
  const result=command([pg+'/psql',process.env.DATABASE_URL,'-XqAt','-v','ON_ERROR_STOP=1','-c',statement]);
  expect(result.exitCode,result.stderr.toString()).toBe(0);
  return result.stdout.toString().trim();
}
const fix=(path,body)=>fixtureFetch(rp+path,{method:'POST',headers:fixtureHeaders,
  body:body===undefined?undefined:JSON.stringify(body)});
async function request(page,path,body) {
  return page.evaluate(async ({path,body})=>{
    let options;
    if(body!==undefined){
      const {csrf}=await (await fetch('/api/console/csrf')).json();
      options={method:'POST',headers:{'content-type':'application/json','x-csrf-token':csrf},body:JSON.stringify(body)};
    }
    const res=await fetch(path,options);
    return {status:res.status,body:res.status===204?null:await res.json()};
  },{path,body});
}
const snapshot=()=>JSON.parse(sql(`SELECT jsonb_object_agg(name,to_jsonb(projects)) FROM projects`));

test('runtime recovery clears pending domain proofs and keeps domain ownership rules',async({page})=>{
  test.setTimeout(90_000);
  // A pre-envelope draft and each lifecycle shape, on a private migrated database.
  for(const [name,domain,state,external,verified,deadline,digest,envelope,value] of rows){
    const issuer=state==='draft'?'NULL':`'https://${domain}'`;
    sql(`INSERT INTO projects (id,name,state,host,candidate_host,issuer,activated_at,
      domain_external,domain_verified,domain_expires_at,domain_txt_digest,domain_txt_envelope,probe)
      VALUES(gen_random_uuid(),'${name}','${state}','${domain}','${domain}',${issuer},
      ${state==='draft'?'NULL':'clock_timestamp()'},${external},${verified},${deadline},${digest},${envelope},'${value}')`);
  }
  let original=snapshot();
  expect((await fix('/fixture/stop-for-restore')).status).toBe(200);
  const revoke=()=>command([process.env.SIGNSTEAD_TEST_APP,'recovery','revoke-runtime']);
  // Restore the proof storage shape before the envelope migration. Existing
  // deployments at that point have a digest without a deliverable TXT value.
  sql('ALTER TABLE projects DROP COLUMN domain_txt_envelope; DELETE FROM _sqlx_migrations WHERE version=6');
  sql("ALTER TABLE audit_events ADD CONSTRAINT deny_recovery CHECK (action <> 'recovery.runtime_revoked')");
  expect(revoke().exitCode).toBe(1);
  expect(sql('SELECT success FROM _sqlx_migrations WHERE version=6')).toBe('t');
  expect(snapshot()).toEqual(original);
  sql('ALTER TABLE audit_events DROP CONSTRAINT deny_recovery');
  sql("UPDATE projects SET domain_txt_envelope=decode('abcd','hex') WHERE name='waiting'");
  original=snapshot();
  const lock=async()=>{
    const name='signstead-domain-recovery-test';
    const blocker=Bun.spawn([pg+'/psql',process.env.DATABASE_URL,'-Xq','-v','ON_ERROR_STOP=1',
      '-c','BEGIN; LOCK TABLE projects IN ROW EXCLUSIVE MODE; SELECT pg_sleep(30)'],
      {env:{...process.env,PGAPPNAME:name},stdout:'ignore',stderr:'ignore'});
    try {
      await expect.poll(()=>sql(`SELECT count(*) FROM pg_stat_activity WHERE application_name='${name}' AND wait_event='PgSleep'`)).toBe('1');
      const denied=revoke();
      expect(denied.exitCode).toBe(1);
      expect(denied.stderr.toString()).toContain('runtime_revocation_lock_busy');
      expect(snapshot()).toEqual(original);
    } finally {
      sql(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name='${name}'`);
      await blocker.exited;
    }
  };
  await lock();
  // Remove bootstrap state so that the domain proofs alone trigger changed/audit.
  sql('DELETE FROM bootstrap');
  const applied=revoke();
  expect(applied.exitCode,applied.stderr.toString()).toBe(0);
  expect(JSON.parse(applied.stdout.toString())).toMatchObject({changed:true});
  const after=snapshot();
  expect(original.legacy.domain_txt_digest).not.toBeNull();
  expect(original.legacy.domain_txt_envelope).toBeNull();
  for(const name of ['waiting','legacy','checked','reserved','paused']){
    expect(after[name]).toMatchObject({
      id:original[name].id,candidate_host:original[name].candidate_host,issuer:original[name].issuer,
      state:original[name].state,activated_at:original[name].activated_at,domain_external:original[name].domain_external,
      host:name==='paused'?original[name].host:null,probe:'',domain_verified:false,
      domain_expires_at:null,domain_txt_digest:null,domain_txt_envelope:null,
    });
    expect(after[name].domain_revision).not.toBe(original[name].domain_revision);
  }
  for(const name of ['idle','active','retired']) expect(after[name]).toEqual(original[name]);
  const replay=revoke();
  expect(replay.exitCode).toBe(0);
  expect(JSON.parse(replay.stdout.toString())).toMatchObject({changed:false});
  expect(snapshot()).toEqual(after);
  expect(sql("SELECT count(*) FROM audit_events WHERE action='recovery.runtime_revoked'")).toBe('1');

  expect((await fix('/fixture/restart?keep-hosts=1')).status).toBe(200);
  // Acquire a new claim in this stopped/reopened synthetic instance.
  const claim=command(['script','-qec','exec "$SIGNSTEAD_TEST_APP" bootstrap-token','/dev/null']);
  expect(claim.exitCode).toBe(0);
  const url=claim.stdout.toString().trim().split(/\r?\n/).find(line=>line.startsWith('https://'));
  await page.goto(url);
  await page.getByLabel('Administrator email',{exact:true}).fill('domains-recovery@example.test');
  await page.getByLabel('Password',{exact:true}).fill('Synthetic recovery domain password');
  await page.getByLabel('Confirm password',{exact:true}).fill('Synthetic recovery domain password');
  await page.getByRole('button',{name:'Claim instance & create administrator'}).click();
  await expect(page.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();

  sql(`INSERT INTO api_resources (project_id,id,name,uri,revision,secret_revision,secret_digest)
       SELECT id,gen_random_uuid(),'Protected API for ' || name,'https://api.example.test/' || name,
              gen_random_uuid(),gen_random_uuid(),decode(repeat('00',32),'hex') FROM projects WHERE name IN ('paused','retired')`);
  for(const name of ['paused','retired']){
    await openInstanceProject(page,name);
    const notificationList=page.locator('.surface-inset')
      .filter({has:page.getByText('Applications and API resources to notify',{exact:true})});
    await expect(notificationList.getByText('Protected API for '+name,{exact:true})).toBeVisible();
  }

  const project=base+'/'+after.waiting.id;
  expect((await fixtureFetch(secondary+probe)).status).toBe(404);
  for(const [name,endpoint] of [['checked','activate'],['paused','domain/resume']]){
    const stale=await request(page,base+'/'+after[name].id+'/'+endpoint,{probe:original[name].probe});
    expect(stale).toEqual({status:400,body:{error:'domain_check_expired'}});
  }
  expect(snapshot()).toEqual(after);
  expect((await request(page,project+'/domain/proposal',{name:'waiting',host})).status).toBe(204);
  const refreshed=(await request(page,project)).body.project;
  const reserve=await request(page,project+'/domain/reserve',{host,revision:refreshed.domain_revision,operation:'start'});
  expect(reserve.status).toBe(200);
  expect(reserve.body.challenge).toBeTruthy();
  expect(reserve.body.challenge).not.toBe(oldTxt);
  const record='_signstead.'+host;
  await fix('/fixture/dns',{name:record,value:oldTxt});
  const pending=(await request(page,project)).body.project;
  expect((await request(page,project+'/domain/verify',{host,revision:pending.domain_revision})).status).toBe(400);
  await fix('/fixture/dns',{name:record,value:reserve.body.challenge});
  expect((await request(page,project+'/domain/verify',{host,revision:pending.domain_revision})).status).toBe(204);
  const verified=await fixtureFetch(secondary+probe);
  expect(verified.status).toBe(200);
  expect((await request(page,project+'/activate',{probe:await verified.text()})).status).toBe(204);
  expect((await (await fixtureFetch(secondary+'/.well-known/openid-configuration')).json()).issuer).toBe(secondary);
});
