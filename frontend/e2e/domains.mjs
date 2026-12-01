import {chooseLanguage} from './console-ui.mjs';
import {apiRequest,checkedRequest,claimProjectInvitation,createDraft,loginProjectAdmin,openExternalCheck,projectAdminApi} from './console-ui.mjs';
import { expect } from '@playwright/test';
import {holdConsoleCall,observeCredential,simulatedFocus,simulatedVisibility} from './console-races.mjs';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { fixtureFetch, external, externalAlternate, rp, secondary } from './network.mjs';

const base='/api/console';
const probe='/.well-known/signstead-domain-verify';
const discovery='/.well-known/openid-configuration';
const host=new URL(external).hostname;
const otherHost=new URL(externalAlternate).hostname;
const headers={'x-fixture-admin':process.env.SIGNSTEAD_TEST_FIXTURE_KEY};

function control(page,path,body) {
  return apiRequest(page,base+path,body);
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
  await page.locator('.page-header, .empty-state').getByRole('button',{name:'Add application',exact:true}).click();
  await page.getByLabel('Application name').fill(name);
  await page.getByLabel('Redirect URI 1',{exact:true}).fill(rp+'/auth/callback');
  await page.getByLabel('Launch URL (optional)').fill(rp+'/auth/login?project=external');
}

async function openClientDelivery(page, name, holdConsoleResponse) {
  await page.getByRole('navigation',{name:'Project admin'}).getByRole('button',{name:/^Applications/}).click();
  const response=await holdConsoleResponse(page,'','GET',true);
  await clientFields(page,name);
  await page.getByRole('dialog',{name:'Add application',exact:true}).getByRole('button',{name:'Add application',exact:true}).click();
  await expect(page.getByRole('dialog').getByLabel('Client secret')).toBeVisible();
  await response.seen;
  return response.release;
}

async function openOverview(page, name) {
  await page.getByRole('button',{name:/^Projects(?: |$)/}).click();
  await page.getByRole('button',{name,exact:true}).click();
  await expect(page.locator('.page-header')).toContainText(name);
}

async function checkDetailAuthentication(peer,path,value,email,password) {
  const other=await peer.context().newPage();
  await simulatedVisibility(peer,true);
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
    const oldList=await holdConsoleCall(peer,base+'/projects');
    await peer.getByRole('button',{name:'Refresh domain status'}).click();
    expect((await old.captured).status).toBe(401);
    expect((await oldList.captured).status).toBe(401);
    await signIn(other);
    const refreshed=peer.waitForResponse(r=>new URL(r.url()).pathname===base+'/projects');
    await peer.getByRole('button',{name:/^Projects(?: |$)/}).click();
    expect((await refreshed).status()).toBe(200);
    await peer.getByRole('button',{name:'Independent project',exact:true}).click();
    await expect(peer.getByLabel('TXT record value')).toHaveValue(value);
    await Promise.all([old.release(),oldList.release()]);
    await expect(peer.getByLabel('TXT record value')).toHaveValue(value);
    await expect(peer.getByRole('heading',{name:'Sign in to Signstead'})).toHaveCount(0);

    await other.getByRole('button',{name:'Sign out',exact:true}).click();
    await peer.getByRole('button',{name:'Refresh domain status'}).click();
    await expect(peer.getByRole('heading',{name:'Sign in to Signstead'})).toBeVisible();
    await expect(peer.getByLabel('TXT record value')).toHaveCount(0);
    await signIn(peer);
    await openOverview(peer,'Independent project');
  } finally {
    await simulatedVisibility(peer,false);
    await other.close();
  }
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

  const observerEmail='domain-observer@example.test';
  const {url:observerInvite}=await checkedRequest(page,base+'/administrators/invite',{email:observerEmail});
  const observer=await browser.newPage();
  observer.setDefaultTimeout(12_000);
  await observer.goto(observerInvite);
  await observer.getByLabel('New password',{exact:true}).fill(password);
  await observer.getByLabel('Confirm password',{exact:true}).fill(password);
  await observer.getByRole('button',{name:'Accept administrator invitation'}).click();
  await openOverview(observer,'Independent project');
  await control(observer,path+'/domain/proposal',{name:'Independent project',host:otherHost});
  await openOverview(page,'Independent project');
  await expect(page.getByLabel('Login domain',{exact:true})).toHaveValue(otherHost);
  const staleProposal=(await control(page,path)).body.project;
  await control(observer,path+'/domain/proposal',{name:'Independent project',host});
  expect(await control(page,path+'/domain/reserve',{
    host:otherHost,revision:staleProposal.domain_revision,operation:'start',
  })).toMatchObject({status:409,body:{error:'domain_proposal_changed'}});
  await page.getByRole('button',{name:'Refresh domain status'}).click();
  await expect(page.getByLabel('Login domain',{exact:true})).toHaveValue(host);
  await expect(page.getByLabel('TXT record value')).toHaveCount(0);
  const legacyReservation=await control(page,path+'/domain/reserve',{});
  expect(legacyReservation).toMatchObject({status:400,body:{error:'domain_host_required'}});
  const proposal=(await control(page,path)).body.project;
  expect(proposal).toMatchObject({host:null,candidate_host:host,state:'draft',issuer:null});
  expect((await fixtureFetch(external+probe)).status).toBe(404);

  const peerEmail='domain-instance-peer@example.test';
  const peerLink=(await control(page,'/administrators/invite',{email:peerEmail})).body.url;
  const peer=await (await browser.newContext()).newPage();
  peer.setDefaultTimeout(12_000);
  await peer.goto(peerLink);
  await peer.getByLabel('New password',{exact:true}).fill(password);
  await peer.getByLabel('Confirm password',{exact:true}).fill(password);
  await peer.getByRole('button',{name:'Accept administrator invitation'}).click();
  await expect(peer.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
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
  await expect(peer.getByRole('alert').filter({hasText:'reservation or check changed'})).toBeVisible();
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
  await expect(peer.getByRole('alert').filter({hasText:'reservation or check changed'})).toBeVisible();
  await expect(peer.getByLabel('TXT record value')).toHaveValue(firstRecord);
  expect(firstRecord).not.toBe(oldTxt);
  await page.getByRole('tab',{name:'Audit log',exact:true}).click();
  await page.getByRole('tab',{name:'Infrastructure & handoff',exact:true}).click();
  await expect(page.getByLabel('TXT record value')).toHaveValue(firstRecord);
  await observer.getByRole('button',{name:'Refresh domain status'}).click();
  await expect(observer.getByLabel('TXT record value')).toHaveValue(firstRecord);
  await expect(observer.getByText('_signstead.'+host,{exact:true})).toBeVisible();
  await expect(observer.getByText('TXT',{exact:true})).toBeVisible();
  await expect(observer.getByText(/point the login host/)).toBeVisible();
  await chooseLanguage(observer,'简体中文');
  await expect(observer.getByLabel('TXT 记录值')).toHaveValue(firstRecord);
  await expect(observer.getByText(/按实例入口配置 A、AAAA 或 CNAME 解析/)).toBeVisible();
  await chooseLanguage(observer,'English');
  await observer.context().grantPermissions(['clipboard-read','clipboard-write'],{origin:new URL(observer.url()).origin});
  await observer.bringToFront();
  await observer.getByRole('button',{name:'Copy',exact:true}).click();
  await expect(observer.getByText('Copied',{exact:true})).toBeVisible();
  expect(await observer.evaluate(()=>navigator.clipboard.readText())).toBe(firstRecord);
  await observer.getByRole('tab',{name:'Audit log',exact:true}).click();
  await page.getByRole('button',{name:'Replace TXT challenge'}).click();
  await expect(page.getByLabel('TXT record value')).not.toHaveValue(firstRecord);
  const replaced=await page.getByLabel('TXT record value').inputValue();
  await peer.getByRole('button',{name:'Replace TXT challenge'}).click();
  await expect(peer.getByLabel('TXT record value')).toHaveValue(replaced);
  await observer.getByRole('tab',{name:'Infrastructure & handoff',exact:true}).click();
  await observer.getByRole('button',{name:'Refresh domain status'}).click();
  await expect(observer.getByLabel('TXT record value')).toHaveValue(replaced);
  await expect(observer.getByText('Copied',{exact:true})).toHaveCount(0);
  const delayed=await holdConsoleResponse(observer,'','GET');
  let latest;
  await observer.getByRole('button',{name:'Refresh domain status'}).click();
  await delayed.seen;
  try {
    await expect(observer.getByLabel('TXT record value')).toHaveValue(replaced);
    await page.getByRole('button',{name:'Replace TXT challenge'}).click();
    await expect(page.getByLabel('TXT record value')).not.toHaveValue(replaced);
    latest=await page.getByLabel('TXT record value').inputValue();
    // Chromium headless does not emit focus when bringing a tab forward.
    await observer.bringToFront();
    await observer.evaluate(()=>window.dispatchEvent(new FocusEvent('focus')));
    await expect(observer.getByLabel('TXT record value')).toHaveValue(latest);
  } finally {
    await delayed.release();
  }
  await expect(observer.getByLabel('TXT record value')).toHaveValue(latest);
  const dnsValue=await observer.getByLabel('TXT record value').inputValue();
  await checkDetailAuthentication(peer,path,dnsValue,peerEmail,password);
  await observer.bringToFront();
  await observer.getByRole('button',{name:'Copy',exact:true}).click();
  await expect(observer.getByText('Copied',{exact:true})).toBeVisible();
  expect(await observer.evaluate(()=>navigator.clipboard.readText())).toBe(dnsValue);
  const losingScope=await holdConsoleResponse(observer,'','GET');
  await observer.getByRole('button',{name:'Refresh domain status'}).click();
  await losingScope.seen;
  try {
    const principal=(await control(page,'/administrators')).body.users.find(user=>user.email===observerEmail);
    expect((await control(page,'/administrators/'+principal.id+'/access',{operation:'disable'})).status).toBe(204);
    await observer.getByRole('button',{name:'Refresh domain status'}).click();
    await expect(observer.getByRole('heading',{name:'Sign in to Signstead',exact:true})).toBeVisible();
  } finally {
    await losingScope.release();
  }
  await expect(observer.getByLabel('TXT record value')).toHaveCount(0);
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
  await page.getByRole('checkbox',{name:'Issue initial project admin invitation upon activation'}).uncheck();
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
  await expect(peer.getByRole('alert').filter({hasText:'project status changed'})).toBeVisible();
  await expect(peer.getByRole('link',{name:'Open OIDC discovery'})).toBeVisible();
  await expect(peer.getByLabel('Confirm this change')).not.toBeChecked();
  const active=(await control(page,path)).body;
  expect(active.project.state).toBe('active');
  expect((await control(page,path+'/audit?action=domain.retired')).body.events).toHaveLength(0);
  await expect(observer.getByRole('button',{name:'Independent project',exact:true})).toHaveCount(0);
  await expect(observer.getByLabel('TXT record value')).toHaveCount(0);
  await observer.context().close();

  const scratch=(await control(page,'/projects',{name:'Disappearing draft'})).body.id;
  await openOverview(peer,'Disappearing draft');
  await peer.getByLabel('Confirm this change').check();
  expect((await control(page,'/projects/'+scratch+'/draft/cancel',{})).status).toBe(204);
  await peer.getByRole('button',{name:'Release draft',exact:true}).click();
  await expect(peer.getByRole('alert')).toBeVisible();
  await peer.getByRole('button',{name:'Projects',exact:true}).click();
  await expect(peer.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
  await expect(peer.getByRole('button',{name:'Disappearing draft',exact:true})).toHaveCount(0);

  const projectAdmin=await browser.newPage();
  projectAdmin.setDefaultTimeout(12_000);
  const adminEmail='external-admin@example.test';
  await expect(page.getByText('No active project administrator',{exact:true})).toBeVisible();
  await page.getByRole('button',{name:'Issue first project admin invitation',exact:true}).click();
  const issue=page.getByRole('dialog',{name:'Invite project administrator',exact:true});
  await issue.getByLabel('Administrator email',{exact:true}).fill(adminEmail);
  await issue.getByRole('button',{name:'Generate invitation links',exact:true}).click();
  const handoff=page.getByRole('dialog',{name:'Project administrator invitation'});
  const firstAdminLink=await handoff.getByLabel('Invitation link',{exact:true}).inputValue();
  await handoff.getByRole('button',{name:'Done',exact:true}).click();
  await claimProjectInvitation(projectAdmin,firstAdminLink,password,{admin:true});
  await page.getByRole('button',{name:'Refresh domain status',exact:true}).click();
  await expect(page.getByText('No active project administrator',{exact:true})).toHaveCount(0);
  await expect(page.getByRole('link',{name:'Open project admin',exact:true})).toHaveAttribute('href',external+'/admin');
  expect(await projectAdmin.evaluate(async ()=>(await fetch('/api/console/projects')).status)).toBe(404);

  const member=await browser.newPage();
  await accept(member,await invite(projectAdmin),password);
  const login=rp+'/auth/login?project=external';
  const client=await register(projectAdmin,external,login,{name:'Independent website'});
  await projectAdmin.getByRole('combobox',{name:'Member',exact:true}).selectOption({label:'owner@example.test'});
  await projectAdmin.getByRole('button',{name:'Assign website',exact:true}).click();
  await expect(projectAdmin.getByRole('button',{name:'Remove access',exact:true})).toBeVisible();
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
  const oldInvite=(await apiRequest(projectAdmin,projectAdminApi+'/invite',{email:'pending-external@example.test'})).body.url;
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
  await projectAdmin.bringToFront();
  await projectAdmin.getByRole('navigation',{name:'Project admin'}).getByRole('button',{name:'Applications',exact:true}).click();
  const latePost=await holdConsoleCall(projectAdmin,projectAdminApi+'/applications','POST');
  const neverDelivered=await observeCredential(projectAdmin,'Client secret');
  await clientFields(projectAdmin,'Late pause delivery');
  await projectAdmin.getByRole('dialog',{name:'Add application',exact:true}).getByRole('button',{name:'Add application',exact:true}).click();
  expect((await latePost.captured).status).toBe(200);
  await expect(projectAdmin.getByRole('button',{name:'Discard delivery'})).toBeVisible();
  try {
    await page.getByRole('checkbox',{name:/Pause sign-in and revoke/}).check();
    await page.getByRole('button',{name:'Pause login domain'}).click();
    await expect(page.locator('.page-eyebrow').getByText('Paused',{exact:true})).toBeVisible();
  } finally {
    await latePost.release();
  }
  await expect(projectAdmin.getByLabel('Client secret')).toHaveCount(0);
  await neverDelivered();
  await expect(page.getByText('Applications and API resources to notify',{exact:true})).toBeVisible();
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

  await loginProjectAdmin(projectAdmin,external,adminEmail,password);
  const releaseRetire=await openClientDelivery(projectAdmin,'Concurrent retire delivery',holdConsoleResponse);
  try {
    await page.getByLabel('Confirm this change').check();
    await page.getByRole('button',{name:'Permanently retire project'}).click();
    await expect(page.locator('.page-eyebrow').getByText('Retired',{exact:true})).toBeVisible();
  } finally {
    await releaseRetire();
  }
  await simulatedFocus(projectAdmin);
  await expect(projectAdmin.getByLabel('Client secret')).toHaveCount(0);
  await projectAdmin.context().close();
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
