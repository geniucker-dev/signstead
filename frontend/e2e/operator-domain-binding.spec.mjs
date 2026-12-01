import {expect,test} from '@playwright/test';
import {randomUUID} from 'node:crypto';
import {admin,external,externalAlternate,primary,rp,fixtureFetch} from './network.mjs';

const operatorEmail='domain-operator@example.test';
const password='Synthetic operator binding password';
const discovery='/.well-known/openid-configuration';
const probe='/.well-known/signstead-domain-verify';
const host=origin=>new URL(origin).hostname;

function control(page,path,body) {
  return page.evaluate(async ({path,body})=>{
    const csrf=(await (await fetch('/api/console/csrf')).json()).csrf;
    const response=await fetch('/api/console'+path,body===undefined?{}:{
      method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},
      body:JSON.stringify(body)
    });
    return {status:response.status,body:response.status===204?null:await response.json()};
  },{path,body});
}

async function confirmation(page,path) {
  const {project}=(await control(page,path)).body;
  return {host:project.host??project.candidate_host,revision:project.domain_revision};
}

test('instance operators can bind their own login domains without proving independent ones',async({page,browser})=>{
  test.setTimeout(90_000);
  await page.goto(admin+'/console/claim');
  await expect(page.getByRole('heading',{name:'Create your administrator account'})).toBeVisible();
  const token=new URLSearchParams(new URL(process.env.SIGNSTEAD_TEST_CLAIM).hash.slice(1)).get('token');
  expect(await control(page,'/claim',{email:operatorEmail,password,token})).toEqual({status:204,body:null});

  const create={name:'Self-managed project',host:host(external).toUpperCase(),request_id:randomUUID()};
  const path='/projects/'+create.request_id;
  expect((await control(page,'/projects/bind',{...create,host:host(admin)})).body.error).toBe('invalid_host');
  expect(await control(page,'/projects/bind',{
    ...create,request_id:'00000000-0000-0000-0000-000000000000'
  })).toEqual({status:400,body:{error:'invalid_request'}});

  const otherOperator=await browser.newPage();
  try {
    await otherOperator.goto(admin+'/console');
    await otherOperator.getByLabel('Email',{exact:true}).fill(operatorEmail);
    await otherOperator.getByLabel('Password',{exact:true}).fill(password);
    await otherOperator.getByRole('button',{name:'Sign in',exact:true}).click();
    await expect(otherOperator.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
    const results=await Promise.all([
      control(page,'/projects/bind',create),control(otherOperator,'/projects/bind',create),
    ]);
    for(const result of results) expect(result).toEqual({status:200,body:{id:create.request_id}});
  } finally {
    await otherOperator.context().close();
  }
  for(const collision of [{...create,request_id:randomUUID()},{...create,name:'Different project'}]) {
    expect((await control(page,'/projects/bind',collision)).status).toBe(409);
  }
  expect((await control(page,'/projects')).body.projects).toHaveLength(1);
  expect((await control(page,path)).body.project).toMatchObject({
    state:'active',host:host(external),issuer:external,
    domain_operator_bound:true,domain_external:false,domain_verified:false,domain_live:false,
  });
  expect((await fixtureFetch(external+probe)).status).toBe(404);
  const metadata=await (await fixtureFetch(external+discovery)).json();
  expect(metadata.issuer).toBe(external);
  const signingKeys=await (await fixtureFetch(metadata.jwks_uri)).json();
  expect(signingKeys.keys).toHaveLength(1);

  const active=await confirmation(page,path);
  expect((await control(page,path+'/domain/pause',{})).status).toBe(204);
  expect((await fixtureFetch(external+discovery)).status).toBe(404);
  expect((await control(page,path+'/domain/bind',active)).status).toBe(409);
  expect((await control(page,'/projects/bind',create)).status).toBe(409);
  const paused=await confirmation(page,path);
  expect(await control(page,path+'/domain/recheck',{...paused,operation:'start'}))
    .toEqual({status:409,body:{error:'domain_check_changed'}});
  expect((await control(page,path+'/domain/bind',paused)).status).toBe(204);
  expect((await control(page,path+'/domain/bind',paused)).status).toBe(204);
  expect((await (await fixtureFetch(external+discovery)).json()).issuer).toBe(external);
  expect(await (await fixtureFetch(metadata.jwks_uri)).json()).toEqual(signingKeys);
  for(const action of ['domain.activated_by_instance_admin','domain.resumed_by_instance_admin']) {
    const {events}=(await control(page,path+'/audit?action='+action)).body;
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({action,target:create.request_id,result:'succeeded'});
  }

  const operatorFlags={domain_operator_bound:true,domain_external:false,domain_verified:false};
  expect((await control(page,path)).body.project).toMatchObject({state:'active',...operatorFlags});
  expect((await control(page,path+'/retire',{expected_state:'active'})).status).toBe(204);
  expect((await control(page,'/projects/bind',create)).status).toBe(409);
  expect((await control(page,path)).body.project).toMatchObject({state:'retired',...operatorFlags});

  const draft='/projects/'+(await control(page,'/projects',{name:'Install draft',host:host(primary)})).body.id;
  const proposed=await confirmation(page,draft);
  const link=(await control(page,'/administrators/invite',{
    email:'domain-delegate@example.test',instance_admin:false,project_ids:[draft.split('/').at(-1)]
  })).body.url;
  const delegate=await browser.newPage();
  try {
    await delegate.goto(link);
    await delegate.getByLabel('New password',{exact:true}).fill(password);
    await delegate.getByLabel('Confirm password',{exact:true}).fill(password);
    await delegate.getByRole('button',{name:'Accept administrator invitation'}).click();
    await expect(delegate.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
    expect((await control(delegate,draft+'/domain/bind',proposed)).status).toBe(403);
    expect((await control(delegate,'/projects/bind',create)).status).toBe(403);
    expect((await control(delegate,draft+'/domain/proposal',{name:'Updated installation draft',host:host(primary)})).status).toBe(204);
  } finally {
    await delegate.context().close();
  }
  expect((await control(page,draft+'/domain/bind',proposed)).status).toBe(409);
  expect((await control(page,draft+'/domain/bind',await confirmation(page,draft))).status).toBe(204);
  expect((await (await fixtureFetch(primary+discovery)).json()).issuer).toBe(primary);
  expect((await control(page,draft+'/retire',{expected_state:'active'})).status).toBe(204);
  expect((await control(page,draft+'/domain/bind',await confirmation(page,draft))).status).toBe(409);
  expect((await control(page,'/projects/bind',{...create,request_id:randomUUID(),host:host(primary)})).status).toBe(409);

  const distinct='/projects/'+(await control(page,'/projects',{
    name:'Independent owner',host:host(externalAlternate)
  })).body.id;
  const distinctHost=host(externalAlternate);
  const reservation=await control(page,distinct+'/domain/reserve',{
    ...await confirmation(page,distinct),operation:'start'
  });
  expect(reservation.status).toBe(200);
  expect((await control(page,distinct+'/domain/bind',await confirmation(page,distinct))).body.error).toBe('domain_ownership_required');
  expect((await fixtureFetch(rp+'/fixture/dns',{
    method:'POST',headers:{'x-fixture-admin':process.env.SIGNSTEAD_TEST_FIXTURE_KEY},
    body:JSON.stringify({name:'_signstead.'+distinctHost,value:reservation.body.challenge})
  })).status).toBe(200);
  expect((await control(page,distinct+'/domain/verify',{})).status).toBe(204);
  const check=await fixtureFetch(externalAlternate+probe);
  expect(check.status).toBe(200);
  expect((await control(page,distinct+'/activate',{probe:await check.text()})).status).toBe(204);
  expect((await control(page,distinct+'/domain/pause',{})).status).toBe(204);
  expect((await control(page,distinct+'/domain/bind',await confirmation(page,distinct))).body.error).toBe('domain_ownership_required');
  expect((await control(page,distinct)).body.project).toMatchObject({
    state:'suspended',issuer:externalAlternate,domain_external:true,domain_operator_bound:false,
  });

  const expiredHost='expired.independent.test';
  const expired='/projects/'+(await control(page,'/projects',{name:'Expiring external draft',host:expiredHost})).body.id;
  expect((await control(page,expired+'/domain/reserve',{
    ...await confirmation(page,expired),operation:'start',
  })).status).toBe(200);
  expect((await control(page,expired)).body.project).toMatchObject({host:expiredHost,domain_external:true});
  const expiration=Bun.spawnSync([process.env.PG_BIN+'/psql',process.env.DATABASE_URL,'-v','ON_ERROR_STOP=1',
    '-c',`UPDATE projects SET domain_expires_at=clock_timestamp()-interval '1 minute'
      WHERE id='${expired.split('/').at(-1)}'`]);
  expect(expiration.exitCode,expiration.stderr.toString()).toBe(0);
  const replacement=await control(page,'/projects',{name:'Reclaim expired host',host:expiredHost});
  expect(replacement.status).toBe(200);
  const reclaimed='/projects/'+replacement.body.id;
  expect((await control(page,reclaimed+'/domain/reserve',{
    ...await confirmation(page,reclaimed),operation:'start',
  })).status).toBe(200);
  expect((await control(page,reclaimed)).body.project.host).toBe(expiredHost);
  expect((await control(page,reclaimed+'/draft/cancel',{})).status).toBe(204);
  expect((await control(page,expired)).body.project).toMatchObject({
    state:'draft',host:null,candidate_host:expiredHost,domain_external:true,
  });
  const expiredConfirmation=await confirmation(page,expired);
  expect(await control(page,expired+'/domain/bind',expiredConfirmation))
    .toEqual({status:400,body:{error:'domain_ownership_required'}});
  expect((await control(page,expired+'/domain/release',expiredConfirmation)).status).toBe(204);
  expect((await control(page,expired)).body.project).toMatchObject({host:null,domain_external:false});
  expect((await control(page,expired+'/domain/bind',await confirmation(page,expired))).status).toBe(204);

  const age=Bun.spawnSync([process.env.PG_BIN+'/psql',process.env.DATABASE_URL,'-v','ON_ERROR_STOP=1',
    '-c',`UPDATE console_sessions SET authenticated_at=clock_timestamp()-interval '11 minutes'
      WHERE user_id=(SELECT id FROM console_users WHERE email='domain-operator@example.test')`]);
  expect(age.exitCode).toBe(0);
  expect((await control(page,path+'/domain/pause',{})).body.error).toBe('recent_login_required');
  expect((await control(page,path+'/domain/bind',active)).body.error).toBe('recent_login_required');
  expect((await control(page,'/projects/bind',create)).body.error).toBe('recent_login_required');

  await page.goto(admin+'/console');
  await page.getByRole('button',{name:'Expiring external draft'}).click();
  await page.getByRole('button',{name:/^Applications/}).click();
  await page.getByRole('button',{name:'Register application'}).first().click();
  const appDialog=page.getByRole('dialog',{name:'Register an application'});
  await appDialog.getByLabel('Website name').fill('Step-up Modal App');
  await appDialog.getByLabel('Exact HTTPS callback URL').fill('https://website.signstead.test/oidc/callback');
  await appDialog.getByLabel('Website login URL').fill('https://website.signstead.test/login');
  await appDialog.getByRole('checkbox').check();
  await appDialog.getByRole('button',{name:'Register website',exact:true}).click();
  await expect(appDialog.getByLabel('Current password')).toBeVisible();
  await expect(appDialog.getByLabel('Website name')).toHaveValue('Step-up Modal App');
  await appDialog.getByLabel('Current password').fill(password);
  await appDialog.getByRole('button',{name:'Confirm password',exact:true}).click();
  await expect(appDialog.getByText('Identity confirmed. Retry the change.')).toBeVisible();
  await appDialog.getByRole('button',{name:'Register website',exact:true}).click();
  await expect(page.getByRole('dialog',{name:'Client credentials'})).toBeVisible();
});
