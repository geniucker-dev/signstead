import {inviteMember,apiRequest as api,checkedRequest as ok,createActiveProject,projectAdminApi,createWebsite} from './console-ui.mjs';
import {test,expect} from '@playwright/test';
import {createHash,randomBytes} from 'node:crypto';
import {admin,primary,secondary,rp,fixtureFetch} from './network.mjs';

const email='profile@example.test';
const otherEmail='other-profile@example.test';
const password='synthetic profile password';
const projectApi='/api/project';
const fixtureHeaders={'x-fixture-admin':process.env.SIGNSTEAD_TEST_FIXTURE_KEY};

function sql(statement) {
  const result=Bun.spawnSync([process.env.PG_BIN+'/psql',process.env.DATABASE_URL,'-XqAt','-v','ON_ERROR_STOP=1','-c',statement]);
  expect(result.exitCode,result.stderr.toString()).toBe(0);
  return result.stdout.toString().trim();
}

async function signIn(page,origin,recipient,password) {
  await page.goto(origin+(origin===admin?'/console':'/login'));
  await page.getByLabel('Email',{exact:true}).fill(recipient);
  await page.getByLabel('Password',{exact:true}).fill(password);
  await page.getByRole('button',{name:'Sign in',exact:true}).click();
  if (origin===admin) await expect(page.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
  else await expect(page).toHaveURL(origin+'/account');
}

async function enroll(page,name,email,displayName) {
  await page.addInitScript(()=>{ PublicKeyCredential.isConditionalMediationAvailable=async()=>false; });
  const cdp=await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',ctap2Version:'ctap2_1',
    transport:'internal',hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
  await page.getByLabel('New passkey name').fill(name);
  const options=page.waitForResponse(response=>response.url().endsWith('/passkeys/register/start')&&response.ok());
  await page.getByRole('button',{name:'Add passkey',exact:true}).click();
  expect((await (await options).json()).publicKey.user).toMatchObject({name:email,displayName});
  await expect(page.getByText(name,{exact:true})).toBeVisible();
}

async function accept(operator,target,recipient) {
  const {url}=await inviteMember(operator,recipient);
  await target.goto(url);
  await target.getByLabel('New password',{exact:true}).fill(password);
  await target.getByLabel('Confirm password',{exact:true}).fill(password);
  await target.getByRole('button',{name:'Accept invitation',exact:true}).click();
  await expect(target).toHaveURL(new URL(url).origin+'/account');
  return ok(target,projectApi+'/account');
}

const update=(profile,id,fields)=>({account_id:id,revision:profile.revision,...fields});
const account=page=>ok(page,projectApi+'/account');
const getUserInfo=(token)=>fixtureFetch(primary+'/oauth/userinfo',{headers:{authorization:'Bearer '+token}});
async function claims(page,client,scope) {
  const verifier=randomBytes(32).toString('base64url');
  const redirect_uri=rp+'/auth/callback';
  const query=new URLSearchParams({client_id:client.id,redirect_uri,response_type:'code',scope,
    code_challenge:createHash('sha256').update(verifier).digest('base64url'),code_challenge_method:'S256'});
  const cookie=(await page.context().cookies(primary)).map(item=>item.name+'='+item.value).join('; ');
  const auth=await fixtureFetch(primary+'/oauth/authorize?'+query,{headers:{cookie}});
  const code=new URL(auth.headers.get('location')).searchParams.get('code');
  expect(Boolean(code)).toBe(true);
  const response=await fixtureFetch(primary+'/oauth/token',{method:'POST',
    headers:{authorization:'Basic '+Buffer.from(client.id+':'+client.secret).toString('base64')},
    body:new URLSearchParams({grant_type:'authorization_code',code,redirect_uri,code_verifier:verifier})});
  expect(response.status).toBe(200);
  return (await getUserInfo((await response.json()).access_token)).json();
}

test('project profiles preserve legacy identity and disclose only the requested claims',async({page,browser})=>{
  test.setTimeout(120_000);
  await page.goto(process.env.SIGNSTEAD_TEST_CLAIM);
  await page.getByLabel('Administrator email',{exact:true}).fill(email);
  await page.getByLabel('Password',{exact:true}).fill(password);
  await page.getByLabel('Confirm password',{exact:true}).fill(password);
  await page.getByRole('button',{name:'Claim instance & create administrator'}).click();
  await expect(page.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
  const projectAdmin=await browser.newPage();
  await createActiveProject(page,'Profile A',primary,{email:'primary-admin@example.test',password,administrator:projectAdmin});
  const secondaryAdmin=await browser.newPage();
  await createActiveProject(page,'Profile B',secondary,{email:'secondary-admin@example.test',password,administrator:secondaryAdmin});
  const member=await page.context().newPage();
  const separate=await page.context().newPage();
  const peerContext=await browser.newContext();
  const peer=await peerContext.newPage();
  const peerTab=await peerContext.newPage();
  try {
    const initial=await accept(projectAdmin,member,email);
    const secondProject=await accept(secondaryAdmin,separate,email);
    const peerInitial=await accept(projectAdmin,peer,otherEmail);
    expect(initial.profile).toMatchObject({display_name:null,username:null});
    await expect(member.getByLabel('Display name',{exact:true})).toHaveValue('');
    await expect(member.getByLabel('Username',{exact:true})).toHaveValue('');
    await member.goto(primary+'/account/security');
    await enroll(member,'Existing project passkey',email,email);
    const app=await createWebsite(projectAdmin,{name:'Local profile website',trusted:true,login_uri:rp+'/auth/login',redirect_uri:rp+'/auth/callback'});
    await ok(projectAdmin,projectAdminApi+'/grant',{client_id:app.id,user_id:initial.id,allow:true});
    expect((await fixtureFetch(rp+'/fixture/config',{method:'POST',headers:fixtureHeaders,
      body:JSON.stringify({issuer:primary,client:app.id,secret:app.secret})})).status).toBe(200);
    await member.goto(rp+'/auth/login');
    await expect(member).toHaveURL(rp+'/');
    const site=await ok(member,rp+'/');

    sql('ALTER TABLE project_users DROP COLUMN display_name,DROP COLUMN username,DROP COLUMN profile_revision; DELETE FROM _sqlx_migrations WHERE version=18');
    expect((await fixtureFetch(rp+'/fixture/restart?keep-hosts=1',{method:'POST',headers:fixtureHeaders})).status).toBe(200);
    await member.goto(primary+'/account');
    const legacy=await account(member);
    expect(legacy.profile).toMatchObject({display_name:null,username:null});
    expect(await claims(member,app,'openid profile')).toEqual({sub:initial.id});
    const oldDefault='member-'+initial.id;
    expect((await api(member,projectApi+'/profile',update(legacy.profile,initial.id,{
      display_name:oldDefault,username:oldDefault,
    }))).body.error).toBe('profile_username_reserved');
    const peerProfile=(await account(peer)).profile;
    expect((await api(peer,projectApi+'/profile',update(peerProfile,peerInitial.id,{
      display_name:'Peer',username:oldDefault.toUpperCase(),
    }))).body.error).toBe('profile_username_reserved');
    expect((await api(member,projectApi+'/profile',update(legacy.profile,initial.id,{
      display_name:'Member',username:'bad/name',
    }))).body.error).toBe('invalid_profile_username');

    const concurrent=await Promise.all([
      api(member,projectApi+'/profile',update(legacy.profile,initial.id,{display_name:'第一位成员',username:'Shared.Name'})),
      api(peer,projectApi+'/profile',update(peerProfile,peerInitial.id,{display_name:'Second member',username:'shared.name'})),
    ]);
    expect(concurrent.map(response=>response.status).sort()).toEqual([200,409]);
    expect(concurrent.find(response=>response.status===409).body.error).toBe('profile_username_taken');
    const current=await account(member);
    await member.reload();
    await member.getByLabel('Display name',{exact:true}).fill('更新后的显示名');
    await member.getByLabel('Username',{exact:true}).fill('Changed.Name');
    await member.getByRole('button',{name:'Save profile',exact:true}).click();
    await expect(member.getByRole('status').filter({hasText:'Profile saved.'})).toBeVisible();
    await expect(member.getByLabel('Username',{exact:true})).toHaveValue('changed.name');
    expect((await api(member,projectApi+'/profile',update(current.profile,initial.id,{
      display_name:'Stale',username:'stale-request',
    }))).body.error).toBe('profile_changed');

    const unrelated=await account(separate);
    await ok(separate,projectApi+'/profile',update(unrelated.profile,secondProject.id,{
      display_name:'Second project',username:'changed.name',
    }));
    expect((await account(separate)).id).toBe(secondProject.id);
    expect(await claims(member,app,'openid')).toEqual({sub:initial.id});
    expect(await claims(member,app,'openid email')).toEqual({sub:initial.id,email,email_verified:false});
    expect(await claims(member,app,'openid profile email')).toEqual({
      sub:initial.id,email,email_verified:false,name:'更新后的显示名',preferred_username:'changed.name',
    });
    await separate.goto(secondary+'/account/security');
    await enroll(separate,'Named project passkey',email,'Second project');

    await signIn(peer,primary,email,password);
    await expect(peer.getByLabel('Username',{exact:true})).toHaveValue('changed.name');
    await signIn(peerTab,primary,otherEmail,password);
    await peer.getByLabel('Display name',{exact:true}).fill('Stale tab edit');
    await peer.getByRole('button',{name:'Save profile',exact:true}).click();
    await expect(peer.getByRole('alert')).toContainText('The signed-in account changed');
    expect((await account(peerTab)).profile.display_name).not.toBe('Stale tab edit');

    await member.getByRole('button',{name:'Sign out',exact:true}).click();
    await member.getByRole('button',{name:'Sign in with a passkey',exact:true}).click();
    await expect(member).toHaveURL(primary+'/account');
    expect((await account(member)).id).toBe(initial.id);
    await member.goto(rp+'/auth/login');
    await expect(member).toHaveURL(rp+'/');
    expect(await ok(member,rp+'/')).toEqual(site);

    await member.goto(primary+'/account');
    const display=member.getByLabel('Display name',{exact:true});
    const username=member.getByLabel('Username',{exact:true});
    async function save() {
      await member.getByRole('button',{name:'Save profile',exact:true}).click();
      await expect(member.getByRole('status').filter({hasText:'Profile saved.'})).toBeVisible();
    }
    await display.fill('');
    await save();
    expect(await claims(member,app,'openid profile')).toEqual({sub:initial.id,preferred_username:'changed.name'});
    await display.fill(oldDefault);
    await username.fill('');
    await save();
    expect(await claims(member,app,'openid profile')).toEqual({sub:initial.id,name:oldDefault});
    const stored=await account(member);
    expect((await api(member,projectApi+'/profile',update(stored.profile,initial.id,{
      display_name:oldDefault,username:oldDefault,
    }))).body.error).toBe('profile_username_reserved');
    await display.fill('');
    await save();
    expect(await claims(member,app,'openid profile')).toEqual({sub:initial.id});
    expect((await fixtureFetch(admin+'/console')).status).toBe(200);
  } finally {
    await peerContext.close();
  }
});
