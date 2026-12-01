import {expect,test} from '@playwright/test';
import {admin,external,externalAlternate,primary,secondary,rp,fixtureFetch} from './network.mjs';

const discovery='/.well-known/openid-configuration';
const probe='/.well-known/signstead-domain-verify';
const fixtureHeaders={'x-fixture-admin':process.env.SIGNSTEAD_TEST_FIXTURE_KEY};
const password='Synthetic migration account password';
const memberEmail='upgrade-member@example.test';

async function api(page,path,body,expectedError) {
  const result=await page.evaluate(async ({path,body})=>{
    const base=path.startsWith('/api/project/')?'/api/project':'/api/console';
    const options={};
    if(body!==undefined){
      const {csrf}=await navigator.locks.request('signstead-csrf',async()=>(await fetch(base+'/csrf')).json());
      Object.assign(options,{method:'POST',headers:{'content-type':'application/json','x-csrf-token':csrf},body:JSON.stringify(body)});
    }
    const response=await fetch(path,options);
    return {status:response.status,body:response.status===204?null:await response.json()};
  },{path,body});
  if (expectedError) expect(result).toEqual({status:400,body:{error:expectedError}});
  else expect(result.status,path+' '+(result.body?.error??'')).toBeLessThan(300);
  return result.body;
}

function sql(statement) {
  const result=Bun.spawnSync([process.env.PG_BIN+'/psql',process.env.DATABASE_URL,'-XqAt','-v','ON_ERROR_STOP=1','-c',statement]);
  expect(result.exitCode,result.stderr.toString()).toBe(0);
  return result.stdout.toString().trim();
}

test('0022 and 0023 preserve domain ownership, issuer and account sign-in',async({page,browser})=>{
  test.setTimeout(90_000);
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
    await member.goto((await api(page,independent+'/invite',{email:memberEmail})).url);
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
    expect(sql('SELECT max(version) FROM _sqlx_migrations')).toBe('21');
    expect((await fixtureFetch(rp+'/fixture/restart?keep-hosts=1',{method:'POST',headers:fixtureHeaders})).status).toBe(200);
    expect(sql('SELECT max(version) FROM _sqlx_migrations')).toBe('23');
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
  } finally {
    await member.context().close();
  }
});
