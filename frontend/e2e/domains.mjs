import {createDraft,openExternalCheck} from './console-ui.mjs';
import { expect } from '@playwright/test';
import {holdConsoleCall,observeCredential,simulatedFocus} from './console-races.mjs';
import { createHash, randomBytes } from 'node:crypto';
import { fixtureFetch, external, externalAlternate, rp, secondary } from './network.mjs';

const base='/api/console';
const probe='/.well-known/signstead-domain-verify';
const discovery='/.well-known/openid-configuration';
const host=new URL(external).hostname;
const otherHost=new URL(externalAlternate).hostname;
const headers={'x-fixture-admin':process.env.SIGNSTEAD_TEST_FIXTURE_KEY};

async function control(page, path, body) {
  return page.evaluate(async ({path,body}) => {
    const csrf=(await (await fetch('/api/console/csrf')).json()).csrf;
    const res=await fetch(path,body===undefined?{}:{
      method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify(body)
    });
    return {status:res.status,body:res.status===204?null:await res.json()};
  },{path:base+path,body});
}
async function reserve(page,path,host) {
  const state=(await control(page,path)).body.project;
  return control(page,path+'/domain/reserve',{host,revision:state.domain_revision,operation:'start'});
}
async function publish(name,value) {
  expect((await fixtureFetch(rp+'/fixture/dns',{
    method:'POST',headers,body:JSON.stringify({name,value}),
  })).status).toBe(200);
}

async function clientFields(page, name) {
  await page.locator('.page-header').getByRole('button',{name:'Register application',exact:true}).click();
  await page.getByLabel('Website name').fill(name);
  await page.getByLabel('Exact HTTPS callback URL').fill(rp+'/auth/callback');
  await page.getByLabel('Website login URL').fill(rp+'/auth/login?project=external');
  await page.getByRole('checkbox',{name:/Trust this first-party/}).check();
}

async function openClientDelivery(page, name, holdConsoleResponse) {
  await page.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Applications/}).click();
  const response=await holdConsoleResponse(page,'','GET',true);
  await clientFields(page,name);
  await page.getByRole('button',{name:'Register website',exact:true}).click();
  await expect(page.getByRole('dialog').getByLabel('Client secret')).toBeVisible();
  await response.seen;
  return response.release;
}

async function assertNoDeliveryKeepalive(page) {
  const cookie=(await page.context().cookies()).find(item=>item.name==='__Host-signstead-console');
  const digest=createHash('sha256').update(cookie.value).digest('hex');
  const pg=process.env.PG_BIN??Bun.spawnSync(['pg_config','--bindir']).stdout.toString().trim();
  const lastSeen=()=>{
    const read=Bun.spawnSync([pg+'/psql',process.env.DATABASE_URL,'-At','-v','ON_ERROR_STOP=1','-c',
      "SELECT last_seen FROM console_sessions WHERE digest=decode('"+digest+"','hex')"]);
    expect(read.exitCode).toBe(0);
    return read.stdout.toString().trim();
  };
  const previous=lastSeen();
  expect(previous).not.toBe('');
  await page.waitForResponse(response=>response.url().endsWith('/delivery-status')&&response.ok());
  expect(lastSeen()).toBe(previous);
}

async function expectUnlocked(page) {
  await expect(page.getByRole('dialog')).toHaveCount(0);
  await expect(page.getByRole('button',{name:/^Projects(?: |$)/})).toBeEnabled();
  await expect(page.getByRole('button',{name:'Sign out',exact:true})).toBeEnabled();
  await expect(page.getByRole('combobox',{name:'Switch project'})).toBeEnabled();
}

async function openOverview(page, name) {
  await page.getByRole('button',{name:/^Projects(?: |$)/}).click();
  await page.getByRole('button',{name,exact:true}).click();
  await expect(page.locator('.page-header')).toContainText(name);
}

async function checkDetailAuthentication(peer,path,value,email,password) {
  const other=await peer.context().newPage();
  async function signIn(tab) {
    await tab.getByLabel('Email').fill(email);
    await tab.getByLabel('Password',{exact:true}).fill(password);
    await tab.getByRole('button',{name:'Sign in',exact:true}).click();
    await expect(tab.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
  }
  try {
    await other.goto(new URL('/console',peer.url()).href);
    await other.getByRole('button',{name:'Sign out',exact:true}).click();
    const old=await holdConsoleCall(peer,base+path);
    await peer.getByRole('button',{name:'Refresh domain status'}).click();
    expect((await old.captured).status).toBe(401);
    await signIn(other);
    const refreshed=peer.waitForResponse(r=>new URL(r.url()).pathname===base+'/projects');
    await peer.getByRole('button',{name:/^Projects(?: |$)/}).click();
    expect((await refreshed).status()).toBe(200);
    await peer.getByRole('button',{name:'Independent project',exact:true}).click();
    await expect(peer.getByLabel('TXT record value')).toHaveValue(value);
    await old.release();
    await expect(peer.getByLabel('TXT record value')).toHaveValue(value);
    await expect(peer.getByRole('heading',{name:'Sign in to Signstead'})).toHaveCount(0);

    await other.getByRole('button',{name:'Sign out',exact:true}).click();
    await peer.getByRole('button',{name:'Refresh domain status'}).click();
    await expect(peer.getByRole('heading',{name:'Sign in to Signstead'})).toBeVisible();
    await expect(peer.getByLabel('TXT record value')).toHaveCount(0);
    await signIn(peer);
    await openOverview(peer,'Independent project');
  } finally { await other.close(); }
}

export async function exerciseDomains({page,browser,other,expectedSecond,password,ageRecords,register,invite,accept,signIn,tokenExchange,userinfo,holdConsoleResponse}) {
  await page.getByRole('button',{name:/^Projects(?: |$)/}).click();
  const consoleName=new URL(page.url()).hostname.toUpperCase();
  expect((await control(page,'/projects',{name:'Console host',host:consoleName})).body.error).toBe('invalid_host');
  await createDraft(page,'Independent project');
  await expect(page.locator('.page-header')).toContainText('Independent project');
  const listing=(await control(page,'/projects')).body;
  const project=listing.projects.find(item=>item.name==='Independent project').id;
  const path='/projects/'+project;
  expect(listing.projects.find(item=>item.id===project).host).toBeNull();

  await page.getByRole('button',{name:'Administrators',exact:true}).click();
  await page.getByLabel('Administrator email').fill('domain-proposer@example.test');
  await page.getByRole('checkbox',{name:'Independent project',exact:true}).check();
  await page.getByRole('button',{name:'Create administrator invitation'}).click();
  const dialog=page.getByRole('dialog');
  const link=await dialog.getByLabel('Administrator invitation link').inputValue();
  await dialog.getByRole('button',{name:'Done'}).click();
  const delegate=await browser.newPage();
  await delegate.goto(link);
  await expect(delegate.getByText('domain-proposer@example.test',{exact:true})).toBeVisible();
  await expect(delegate.getByText('Independent project',{exact:true})).toBeVisible();
  await delegate.getByLabel('New password',{exact:true}).fill(password);
  await delegate.getByLabel('Confirm password',{exact:true}).fill(password);
  await delegate.getByRole('button',{name:'Accept administrator invitation'}).click();
  await delegate.getByRole('button',{name:'Independent project',exact:true}).click();
  await delegate.getByLabel('Proposed login domain').fill(otherHost.toUpperCase());
  await delegate.getByRole('button',{name:'Save draft proposal'}).click();
  await expect(delegate.getByLabel('Proposed login domain')).toHaveValue(otherHost);
  expect((await control(delegate,path+'/domain/reserve',{host:otherHost})).status).toBe(403);
  await page.getByRole('button',{name:/^Projects(?: |$)/}).click();
  await page.getByRole('button',{name:'Independent project',exact:true}).click();
  await expect(page.getByLabel('Login domain',{exact:true})).toHaveValue(otherHost);
  await delegate.getByLabel('Proposed login domain').fill(host);
  await delegate.getByRole('button',{name:'Save draft proposal'}).click();
  await expect.poll(async ()=>(await control(delegate,path)).body.project.candidate_host).toBe(host);
  await openExternalCheck(page);
  await page.getByRole('button',{name:'Reserve domain for 24 hours'}).click();
  await expect(page.getByLabel('Login domain',{exact:true})).toHaveValue(host);
  await expect(page.locator('main > [role="alert"]').filter({hasText:'candidate host changed'})).toBeVisible();
  await expect(page.getByLabel('TXT record value')).toHaveCount(0);
  const legacyReservation=await control(page,path+'/domain/reserve',{});
  expect(legacyReservation).toMatchObject({status:400,body:{error:'domain_host_required'}});
  const proposal=(await control(page,path)).body.project;
  expect(proposal).toMatchObject({host:null,candidate_host:host,state:'draft',issuer:null});
  expect((await fixtureFetch(external+probe)).status).toBe(404);

  const peerEmail='domain-instance-peer@example.test';
  const peerLink=(await control(page,'/administrators/invite',{email:peerEmail,instance_admin:true})).body.url;
  const peer=await (await browser.newContext()).newPage();
  await peer.goto(peerLink);
  await peer.getByLabel('New password',{exact:true}).fill(password);
  await peer.getByLabel('Confirm password',{exact:true}).fill(password);
  await peer.getByRole('button',{name:'Accept administrator invitation'}).click();
  await expect(peer.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
  const peerID=(await control(page,'/administrators')).body.users.find(user=>user.email===peerEmail).id;
  const competitor=(await control(page,'/projects',{name:'Competing draft',host})).body.id;
  const rival='/projects/'+competitor;
  const race=await Promise.all([
    reserve(page,path,host),reserve(peer,rival,host),
  ]);
  expect(race.map(result=>result.status).sort()).toEqual([200,409]);
  const oldTxt=race.find(result=>result.status===200).body.challenge;
  expect((await fixtureFetch(external+probe)).status).toBe(404);
  const holder=race[0].status===200?project:competitor;
  ageRecords("UPDATE projects SET domain_expires_at=clock_timestamp()-interval '1 second' WHERE id='"+holder+"'");
  const expired=await control(page,(holder===project?path:rival)+'/domain/verify',{});
  expect(expired.body.error).toBe('domain_check_expired');
  const replacement=await reserve(peer,rival,host);
  expect(replacement.status).toBe(200);
  expect(replacement.body.challenge).not.toBe(oldTxt);
  await openOverview(peer,'Competing draft');
  const occupied=(await control(page,rival)).body.project;
  expect((await control(page,rival+'/domain/release',{host,revision:occupied.domain_revision})).status).toBe(204);
  expect((await control(page,rival+'/domain/proposal',{name:'Renamed draft',host:otherHost})).status).toBe(204);
  expect((await reserve(page,rival,otherHost)).status).toBe(200);
  const changed=(await control(page,rival)).body.project;
  await peer.getByRole('button',{name:'Release domain reservation'}).click();
  await expect(peer.locator('main > [role="alert"]').filter({hasText:'reservation or check changed'})).toBeVisible();
  expect((await control(page,rival)).body.project).toMatchObject({host:otherHost,domain_revision:changed.domain_revision});
  expect((await control(page,rival+'/domain/release',{host:otherHost,revision:changed.domain_revision})).status).toBe(204);
  const renamed=(await control(peer,rival)).body.project;
  expect(renamed).toMatchObject({name:'Renamed draft',candidate_host:otherHost,host:null});
  expect((await fixtureFetch(external+probe)).status).toBe(404);
  expect((await control(peer,rival+'/domain/proposal',{name:'Competing draft',host})).status).toBe(204);

  await page.getByRole('button',{name:/^Projects(?: |$)/}).click();
  await page.getByRole('button',{name:'Independent project',exact:true}).click();
  await openOverview(peer,'Independent project');
  await openExternalCheck(page);
  await openExternalCheck(peer);
  await expect(peer.getByRole('button',{name:'Reserve domain for 24 hours'})).toBeVisible();
  await page.getByRole('button',{name:'Reserve domain for 24 hours'}).click();
  const firstRecord=await page.getByLabel('TXT record value').inputValue();
  await peer.getByRole('button',{name:'Reserve domain for 24 hours'}).click();
  await expect(peer.locator('main > [role="alert"]').filter({hasText:'reservation or check changed'})).toBeVisible();
  await expect(peer.getByLabel('TXT record value')).toHaveValue(firstRecord);
  expect(firstRecord).not.toBe(oldTxt);
  await page.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Audit log/}).click();
  await page.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Overview/}).click();
  await expect(page.getByLabel('TXT record value')).toHaveValue(firstRecord);
  await delegate.getByRole('button',{name:'Refresh domain status'}).click();
  await expect(delegate.getByLabel('TXT record value')).toHaveValue(firstRecord);
  await expect(delegate.getByText('_signstead.'+host,{exact:true})).toBeVisible();
  await expect(delegate.getByText('TXT',{exact:true})).toBeVisible();
  await expect(delegate.getByText(/point the login host/)).toBeVisible();
  await expect(delegate.getByRole('button',{name:'Replace TXT challenge'})).toHaveCount(0);
  await delegate.getByRole('button',{name:'中文',exact:true}).click();
  await expect(delegate.getByLabel('TXT 记录值')).toHaveValue(firstRecord);
  await expect(delegate.getByText(/按实例入口配置 A、AAAA 或 CNAME 解析/)).toBeVisible();
  await delegate.getByRole('button',{name:'EN',exact:true}).click();
  await delegate.context().grantPermissions(['clipboard-read','clipboard-write'],{origin:new URL(delegate.url()).origin});
  await delegate.bringToFront();
  await delegate.getByRole('button',{name:'Copy',exact:true}).click();
  await expect(delegate.getByText('Copied',{exact:true})).toBeVisible();
  expect(await delegate.evaluate(()=>navigator.clipboard.readText())).toBe(firstRecord);
  await delegate.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Audit log/}).click();
  await page.getByRole('button',{name:'Replace TXT challenge'}).click();
  await expect(page.getByLabel('TXT record value')).not.toHaveValue(firstRecord);
  const replaced=await page.getByLabel('TXT record value').inputValue();
  await peer.getByRole('button',{name:'Replace TXT challenge'}).click();
  await expect(peer.getByLabel('TXT record value')).toHaveValue(replaced);
  await delegate.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Overview/}).click();
  await expect(delegate.getByLabel('TXT record value')).toHaveValue(replaced);
  await expect(delegate.getByText('Copied',{exact:true})).toHaveCount(0);
  const delayed=await holdConsoleResponse(delegate,'','GET');
  let latest;
  await delegate.getByRole('button',{name:'Refresh domain status'}).click();
  await delayed.seen;
  try {
    await expect(delegate.getByLabel('TXT record value')).toHaveCount(0);
    await page.getByRole('button',{name:'Replace TXT challenge'}).click();
    await expect(page.getByLabel('TXT record value')).not.toHaveValue(replaced);
    latest=await page.getByLabel('TXT record value').inputValue();
    // Chromium headless does not emit focus when bringing a tab forward.
    await delegate.bringToFront();
    await delegate.evaluate(()=>window.dispatchEvent(new FocusEvent('focus')));
    await expect(delegate.getByLabel('TXT record value')).toHaveValue(latest);
  } finally {
    await delayed.release();
  }
  await expect(delegate.getByLabel('TXT record value')).toHaveValue(latest);
  const dnsValue=await delegate.getByLabel('TXT record value').inputValue();
  await checkDetailAuthentication(peer,path,dnsValue,peerEmail,password);
  await delegate.bringToFront();
  await delegate.getByRole('button',{name:'Copy',exact:true}).click();
  await expect(delegate.getByText('Copied',{exact:true})).toBeVisible();
  expect(await delegate.evaluate(()=>navigator.clipboard.readText())).toBe(dnsValue);
  const losingScope=await holdConsoleResponse(delegate,'','GET');
  await delegate.getByRole('button',{name:'Refresh domain status'}).click();
  await losingScope.seen;
  try {
    const principal=(await control(page,'/administrators')).body.users.find(user=>user.email==='domain-proposer@example.test');
    expect((await control(page,'/administrators/'+principal.id+'/access',{operation:'remove_project',project_id:project})).status).toBe(204);
    await delegate.getByRole('button',{name:'Refresh domain status'}).click();
    await expect(delegate.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
  } finally {
    await losingScope.release();
  }
  await expect(delegate.getByLabel('TXT record value')).toHaveCount(0);
  expect((await fixtureFetch(external+probe)).status).toBe(404);
  expect((await control(page,path+'/activate',{probe:'unverified'})).body.error).toBe('domain_ownership_required');
  await publish('_signstead.'+host,firstRecord);
  await publish('_signstead.'+otherHost,dnsValue);
  await page.getByRole('button',{name:'Verify DNS TXT'}).click();
  await expect(page.getByRole('alert')).toContainText('expected TXT value');
  await publish('_signstead.'+host,dnsValue);
  await page.getByRole('button',{name:'Verify DNS TXT'}).click();
  await expect(page.getByRole('link',{name:'Open HTTPS probe'})).toBeVisible();
  expect((await fixtureFetch(external+discovery)).status).toBe(404);
  const response=await fixtureFetch(external+probe);
  expect(response.headers.get('cache-control')).toBe('no-store');
  const proof=await response.text();
  expect((await control(page,path+'/activate',{probe:'wrong-https-response'})).body.error).toBe('invalid_probe');
  expect((await fixtureFetch(externalAlternate+probe)).status).toBe(404);
  await peer.getByRole('button',{name:'Replace TXT challenge'}).click();
  await expect(peer.getByRole('link',{name:'Open HTTPS probe'})).toBeVisible();
  expect((await (await fixtureFetch(external+probe)).text())).toBe(proof);
  await peer.getByLabel('Confirm this change').check();
  await expect(peer.getByRole('button',{name:'Release draft',exact:true})).toBeVisible();
  await page.getByLabel('Probe response').fill(proof);
  await page.getByRole('button',{name:'Confirm and activate'}).click();
  await expect(page.getByRole('link',{name:'Open OIDC discovery'})).toBeVisible({timeout:30000});
  expect((await (await fixtureFetch(external+discovery)).json()).issuer).toBe(external);
  const publishedKey=(await (await fixtureFetch(external+'/oauth/jwks')).json()).keys[0].kid;
  expect((await fixtureFetch(external+probe)).status).toBe(404);

  const legacyRetire=await control(peer,path+'/retire',{});
  expect(legacyRetire).toMatchObject({status:400,body:{error:'retirement_confirmation_required'}});
  const emptyRetire=await peer.evaluate(async path=>{
    const {csrf}=await (await fetch('/api/console/csrf')).json();
    return (await fetch(path,{method:'POST',headers:{'X-CSRF-Token':csrf}})).status;
  },base+path+'/retire');
  expect(emptyRetire).toBe(415);
  await peer.getByRole('button',{name:'Release draft',exact:true}).click();
  await expect(peer.locator('main > [role="alert"]').filter({hasText:'project status changed'})).toBeVisible();
  await expect(peer.getByRole('link',{name:'Open OIDC discovery'})).toBeVisible();
  await expect(peer.getByLabel('Confirm this change')).not.toBeChecked();
  const active=(await control(page,path)).body;
  expect(active.project.state).toBe('active');
  expect(active.events.some(event=>event.action==='domain.retired')).toBe(false);
  await expect(delegate.getByRole('button',{name:'Independent project',exact:true})).toHaveCount(0);
  await expect(delegate.getByLabel('TXT record value')).toHaveCount(0);
  await delegate.context().close();

  const scratch=(await control(page,'/projects',{name:'Disappearing draft'})).body.id;
  await openOverview(peer,'Disappearing draft');
  await peer.getByLabel('Confirm this change').check();
  expect((await control(page,'/projects/'+scratch+'/draft/cancel',{})).status).toBe(204);
  await peer.getByRole('button',{name:'Release draft',exact:true}).click();
  await expect(peer.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
  await expect(peer.getByRole('button',{name:'Disappearing draft',exact:true})).toHaveCount(0);

  const delegatePeer=(await control(page,'/administrators/invite',{email:peerEmail,instance_admin:false,project_ids:[project]})).body.url;
  await peer.goto(delegatePeer);
  await peer.getByLabel('Current password',{exact:true}).fill(password);
  await peer.getByRole('button',{name:'Confirm password'}).click();
  await peer.getByRole('button',{name:'Accept administrator invitation'}).click();
  await peer.getByRole('button',{name:'Independent project',exact:true}).click();
  await expect(peer.getByRole('button',{name:'Permanently retire project'})).toBeVisible();
  expect((await control(page,'/administrators/'+peerID+'/access',{operation:'remove_instance'})).status).toBe(204);
  await peer.getByLabel('Confirm this change').check();
  await peer.getByRole('button',{name:'Permanently retire project'}).click();
  await expect(peer.getByRole('button',{name:'Permanently retire project'})).toHaveCount(0);
  await expect(peer.getByRole('button',{name:'Administrators',exact:true})).toHaveCount(0);
  await expect(peer.getByRole('link',{name:'Open OIDC discovery'})).toBeVisible();

  const member=await browser.newPage();
  await accept(member,await invite(page),password);
  const login=rp+'/auth/login?project=external';
  const client=await register(page,external,login,{name:'Independent website'});
  await page.getByRole('button',{name:'Assign website',exact:true}).click();
  await expect(page.getByRole('button',{name:'Remove access',exact:true})).toBeVisible();
  await member.goto(login);
  await expect(member).toHaveURL(rp+'/');
  expect(await member.evaluate(async () =>
    (await fetch('/note',{method:'POST',body:'retained independent project record'})).status)).toBe(200);
  await member.reload();
  const identity=JSON.parse(await member.locator('body').innerText());
  expect(identity).toMatchObject({issuer:external,note:'retained independent project record'});
  const oldTokens=(await (await fixtureFetch(rp+'/fixture/tokens?issuer='+encodeURIComponent(external),{headers})).json());
  expect((await userinfo(external,oldTokens.access)).status).toBe(200);
  const oldCookie=(await member.context().cookies(external)).find(cookie=>cookie.name==='__Host-signstead-project');
  const oldInvite=(await control(page,path+'/invite',{email:'pending-external@example.test'})).body.url;
  const verifier=randomBytes(32).toString('base64url');
  const request=new URLSearchParams({
    client_id:client.client,redirect_uri:rp+'/auth/callback',response_type:'code',
    scope:'openid',code_challenge_method:'S256',code_challenge:createHash('sha256').update(verifier).digest('base64url'),
  });
  const oldAuthorization=await fixtureFetch(external+'/oauth/authorize?'+request,{
    redirect:'manual',headers:{cookie:`${oldCookie.name}=${oldCookie.value}`},
  });
  const oldCode=new URL(oldAuthorization.headers.get('location')).searchParams.get('code');
  expect(oldCode).toBeTruthy();
  request.set('prompt','login');
  const pending=await fixtureFetch(external+'/oauth/authorize?'+request,{redirect:'manual'});
  const txn=new URL(pending.headers.get('location'),external).searchParams.get('transaction');
  const txnCookie=pending.headers.get('set-cookie').split(';')[0];
  expect(txn).toBeTruthy();

  expect((await fixtureFetch(rp+'/fixture/restart',{method:'POST',headers})).status).toBe(200);
  const issuing=await peer.context().newPage();
  await issuing.goto(new URL('/console',peer.url()).href);
  await openOverview(issuing,'Independent project');
  await issuing.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Applications/}).click();
  const latePost=await holdConsoleCall(issuing,base+path+'/clients','POST');
  const neverDelivered=await observeCredential(issuing,'Client secret');
  await clientFields(issuing,'Late pause delivery');
  await issuing.getByRole('button',{name:'Register website',exact:true}).click();
  expect((await latePost.captured).status).toBe(200);
  await expect(issuing.getByRole('button',{name:'Discard delivery'})).toBeVisible();
  const releasePause=await openClientDelivery(peer,'Concurrent pause delivery',holdConsoleResponse);
  try {
    await assertNoDeliveryKeepalive(peer);
    await page.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Overview/}).click();
    await page.getByRole('checkbox',{name:/Pause sign-in and revoke/}).check();
    await page.getByRole('button',{name:'Pause login domain'}).click();
    await expect(page.locator('.page-eyebrow').getByText('Paused',{exact:true})).toBeVisible();
  } finally {
    await releasePause();
  }
  await expectUnlocked(peer);
  await simulatedFocus(issuing);
  await expect(issuing.locator('.page-eyebrow').getByText('Paused',{exact:true})).toBeVisible();
  const registration=issuing.getByRole('dialog',{name:'Register an application',exact:true});
  await expect(issuing.getByRole('dialog')).toHaveCount(1);
  await expect(registration).toBeVisible();
  await latePost.release();
  await registration.getByRole('button',{name:'Cancel',exact:true}).click();
  await expectUnlocked(issuing);
  await neverDelivered();
  await expect(page.getByText('Websites to notify',{exact:true})).toBeVisible();
  expect((await fixtureFetch(external+discovery)).status).toBe(404);
  expect((await fixtureFetch(external+'/login')).status).toBe(404);
  expect((await fixtureFetch(external+probe)).status).toBe(404);
  expect((await fixtureFetch(secondary+discovery)).status).toBe(200);

  await page.getByRole('button',{name:'Start same-domain review'}).click();
  const resumeTxt=await page.getByLabel('TXT record value').inputValue();
  expect(resumeTxt).not.toBe(dnsValue);
  await page.getByRole('button',{name:'Verify DNS TXT'}).click();
  await expect(page.getByRole('alert')).toContainText('expected TXT value');
  await publish('_signstead.'+host,resumeTxt);
  await page.getByRole('button',{name:'Verify DNS TXT'}).click();
  await expect(page.getByRole('link',{name:'Open HTTPS probe'})).toBeVisible();
  const resumeResponse=await fixtureFetch(external+probe);
  expect(resumeResponse.status).toBe(200);
  const resumeProof=await resumeResponse.text();
  expect(resumeProof).not.toBe(proof);
  await page.getByLabel('Probe response').fill(resumeProof);
  await page.getByRole('button',{name:'Confirm and resume'}).click();
  await expect(page.getByRole('link',{name:'Open OIDC discovery'})).toBeVisible();
  await openOverview(issuing,'Independent project');
  await expect(issuing.getByRole('link',{name:'Open OIDC discovery'})).toBeVisible();
  await expectUnlocked(issuing);
  await neverDelivered();
  await issuing.close();
  expect((await (await fixtureFetch(external+'/oauth/jwks')).json()).keys[0].kid).toBe(publishedKey);
  expect((await userinfo(external,oldTokens.access)).status).toBe(401);
  expect((await tokenExchange(external,client,oldCode,verifier)).status).toBe(400);
  expect((await fixtureFetch(external+'/oauth/continue?transaction='+txn,{headers:{cookie:txnCookie}})).status).toBe(400);
  expect((await fixtureFetch(external+'/api/project/account',{headers:{cookie:`${oldCookie.name}=${oldCookie.value}`}})).status).toBe(401);
  const expiredMember=await browser.newPage();
  await expiredMember.goto(oldInvite);
  await expect(expiredMember.getByRole('alert')).toContainText('was used');
  await expiredMember.context().close();
  await member.goto(login);
  await signIn(member,external,password);
  await expect(member).toHaveURL(rp+'/');
  expect(JSON.parse(await member.locator('body').innerText())).toEqual(identity);
  await member.context().close();

  await openOverview(peer,'Independent project');
  const releaseRetire=await openClientDelivery(peer,'Concurrent retire delivery',holdConsoleResponse);
  try {
    await page.getByLabel('Confirm this change').check();
    await page.getByRole('button',{name:'Permanently retire project'}).click();
    await expect(page.locator('.page-eyebrow').getByText('Retired',{exact:true})).toBeVisible();
  } finally {
    await releaseRetire();
  }
  await expectUnlocked(peer);
  expect((await reserve(page,rival,host)).status).toBe(409);
  expect((await fixtureFetch(external+discovery)).status).toBe(404);
  expect((await fixtureFetch(secondary+discovery)).status).toBe(200);
  await peer.context().close();

  // Secondary was preconfigured when activated and is absent from the
  // restarted app's operator configuration. Restore it through TXT + HTTPS.
  await openOverview(page,'Second');
  await page.getByRole('checkbox',{name:/Pause sign-in and revoke/}).check();
  await page.getByRole('button',{name:'Pause login domain'}).click();
  await expect(page.locator('.page-eyebrow').getByText('Paused',{exact:true})).toBeVisible();
  const secondPath='/projects/'+(await control(page,'/projects')).body.projects.find(project=>project.name==='Second').id;
  const secondProject=(await control(page,secondPath)).body.project;
  const review=await control(page,secondPath+'/domain/recheck',{
    host:secondProject.host,revision:secondProject.domain_revision,operation:'start',
  });
  expect(review.status).toBe(200);
  expect((await fixtureFetch(secondary+probe)).status).toBe(404);
  await publish('_signstead.'+secondProject.host,review.body.challenge);
  expect((await control(page,secondPath+'/domain/verify',{})).status).toBe(204);
  const secondaryProof=await fixtureFetch(secondary+probe);
  expect(secondaryProof.status).toBe(200);
  expect((await control(page,secondPath+'/domain/resume',{probe:await secondaryProof.text()})).status).toBe(204);
  await page.getByRole('button',{name:'Refresh domain status',exact:true}).click();
  await expect(page.getByRole('link',{name:'Open OIDC discovery'})).toBeVisible();
  expect((await (await fixtureFetch(secondary+discovery)).json()).issuer).toBe(secondary);
  await other.goto(rp+'/auth/login?project=b');
  await signIn(other,secondary,password+' second');
  await expect(other).toHaveURL(rp+'/');
  expect(JSON.parse(await other.locator('body').innerText())).toEqual(expectedSecond);
}
