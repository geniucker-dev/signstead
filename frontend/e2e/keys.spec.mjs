import {test,expect} from '@playwright/test';
import {createHash,createPublicKey,randomUUID,verify} from 'node:crypto';
import {primary,secondary,rp,fixtureFetch} from './network.mjs';

const email='key-owner@example.test';
const password='synthetic key project password';
const callback=rp+'/auth/callback';
const probe='/.well-known/signstead-domain-verify';

async function api(page,path,body) {
  return page.evaluate(async ({path,body})=>{
    if(body===undefined)return (await fetch(path)).json();
    const base=path.startsWith('/api/console')?'/api/console':'/api/project';
    const {csrf}=await (await fetch(base+'/csrf')).json();
    const response=await fetch(path,{method:'POST',headers:{'content-type':'application/json','x-csrf-token':csrf},
      body:JSON.stringify(body)});
    return {status:response.status,body:response.status===204?null:await response.json()};
  },{path,body});
}

async function checked(page,path,body) {
  const result=await api(page,path,body);
  expect(result.status).toBeLessThan(300);
  return result.body;
}

async function activate(page,name,origin) {
  await page.getByRole('button',{name:'Projects',exact:true}).click();
  await page.getByLabel('Project name').fill(name);
  await page.getByLabel('Reserved login host').selectOption(new URL(origin).hostname);
  await page.getByRole('button',{name:'Create project'}).click();
  await expect(page.locator('.page-heading')).toContainText(name);
  const response=await fixtureFetch(origin+probe);
  expect(response.status).toBe(200);
  await page.getByLabel('Probe response').fill(await response.text());
  await page.getByRole('button',{name:'Confirm and activate'}).click();
  await expect(page.getByRole('link',{name:'OIDC discovery',exact:true})).toBeVisible({timeout:30_000});
  const {projects}=await api(page,'/api/console/projects');
  return projects.find(project=>project.name===name).id;
}

async function jwks(origin) {
  const response=await fixtureFetch(origin+'/oauth/jwks');
  expect(response.status).toBe(200);
  expect(response.headers.get('cache-control')).toBe('public, max-age=60, must-revalidate');
  expect(Number.isFinite(Date.parse(response.headers.get('date')))).toBe(true);
  return (await response.json()).keys;
}

function cli(args,expected) {
  const result=Bun.spawnSync([process.env.SIGNSTEAD_TEST_APP,'key',...args]);
  if(expected) {
    expect(result.exitCode).toBe(1);
    expect(result.stdout.toString()).toBe('');
    expect(result.stderr.toString()).toContain(expected);
    return;
  }
  expect(result.exitCode).toBe(0);
  return JSON.parse(result.stdout.toString());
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

test('project signing keys overlap safely and leave the second project independent',async({page,browser})=>{
  test.setTimeout(180_000);
  await page.goto(process.env.SIGNSTEAD_TEST_CLAIM);
  await page.getByLabel('Email').fill(email);
  await page.getByLabel('Password').fill(password);
  await page.getByRole('button',{name:'Create administrator'}).click();
  await expect(page.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
  const project=await activate(page,'Rotation A',primary);
  const other=await activate(page,'Rotation B',secondary);
  const path='/api/console/projects/'+project;
  const invite=(await checked(page,path+'/invite',{email})).url;
  const website=await checked(page,path+'/clients',{name:'Rotation test RP',redirect_uri:callback,login_uri:rp+'/auth/login',trusted:true});
  const member=await browser.newPage();
  try {
    await member.goto(invite);
    await member.getByLabel('New password').fill(password);
    await member.getByRole('button',{name:'Accept invitation',exact:true}).click();
    await expect(member).toHaveURL(primary+'/account');
    const account=await api(member,'/api/project/account');
    await checked(page,path+'/grant',{client_id:website.id,user_id:account.id,allow:true});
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
    const auditState=await api(page,path);
    const audit=auditState.events.filter(event=>event.action.startsWith('signing_key.'));
    expect(audit.map(event=>event.action).sort()).toEqual(['signing_key.activated','signing_key.published','signing_key.retired']);
    expect(audit.every(event=>[oldKey.kid,next].includes(event.target))).toBe(true);
  } finally {
    await member.context().close();
  }
});
