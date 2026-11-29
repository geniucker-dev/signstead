import { expect } from '@playwright/test';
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
async function publish(name,value) {
  expect((await fixtureFetch(rp+'/fixture/dns',{
    method:'POST',headers,body:JSON.stringify({name,value}),
  })).status).toBe(200);
}

export async function exerciseDomains({page,browser,email,password,ageRecords,register,invite,accept,signIn,tokenExchange,userinfo}) {
  await page.getByRole('button',{name:'Projects',exact:true}).click();
  const consoleName=new URL(page.url()).hostname.toUpperCase();
  expect((await control(page,'/projects',{name:'Console host',host:consoleName})).body.error).toBe('invalid_host');
  await page.getByLabel('Project name').fill('Independent project');
  await page.getByLabel('Reserved login host').selectOption('');
  await page.getByRole('button',{name:'Create project'}).click();
  await expect(page.locator('.page-heading')).toContainText('Independent project');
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
  await expect(delegate.getByText('domain-proposer@example.test · Independent project')).toBeVisible();
  await delegate.getByLabel('New password').fill(password);
  await delegate.getByRole('button',{name:'Accept administrator invitation'}).click();
  await delegate.getByRole('button',{name:'Independent project',exact:true}).click();
  await delegate.getByLabel('Proposed login host').fill(host.toUpperCase());
  await delegate.getByRole('button',{name:'Save draft proposal'}).click();
  await expect(delegate.getByLabel('Proposed login host')).toHaveValue(host);
  expect((await control(delegate,path+'/domain/reserve',{})).status).toBe(403);
  const proposal=(await control(page,path)).body.project;
  expect(proposal).toMatchObject({host:null,candidate_host:host,state:'draft',issuer:null});
  expect((await fixtureFetch(external+probe)).status).toBe(404);
  await delegate.context().close();

  const peer=await browser.newPage();
  await peer.goto(new URL('/console',page.url()).href);
  await peer.getByLabel('Email').fill(email);
  await peer.getByLabel('Password').fill('recovered private administrator password');
  await peer.getByRole('button',{name:'Sign in',exact:true}).click();
  await expect(peer.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
  const competitor=(await control(page,'/projects',{name:'Competing draft',host})).body.id;
  const rival='/projects/'+competitor;
  const race=await Promise.all([
    control(page,path+'/domain/reserve',{}),control(peer,rival+'/domain/reserve',{}),
  ]);
  expect(race.map(result=>result.status).sort()).toEqual([200,409]);
  const oldTxt=race.find(result=>result.status===200).body.challenge;
  expect((await fixtureFetch(external+probe)).status).toBe(404);
  const holder=race[0].status===200?project:competitor;
  ageRecords("UPDATE projects SET domain_expires_at=clock_timestamp()-interval '1 second' WHERE id='"+holder+"'");
  const expired=await control(page,(holder===project?path:rival)+'/domain/verify',{});
  expect(expired.body.error).toBe('domain_check_expired');
  const replacement=await control(peer,rival+'/domain/reserve',{});
  expect(replacement.status).toBe(200);
  expect(replacement.body.challenge).not.toBe(oldTxt);
  expect((await control(peer,rival+'/domain/release',{})).status).toBe(204);
  expect((await control(peer,rival+'/domain/proposal',{name:'Renamed draft',host:otherHost})).status).toBe(204);
  const renamed=(await control(peer,rival)).body.project;
  expect(renamed).toMatchObject({name:'Renamed draft',candidate_host:otherHost,host:null});
  expect((await fixtureFetch(external+probe)).status).toBe(404);
  expect((await control(peer,rival+'/domain/proposal',{name:'Competing draft',host})).status).toBe(204);

  await page.getByRole('button',{name:'Projects',exact:true}).click();
  await page.getByRole('button',{name:'Independent project',exact:true}).click();
  await page.getByRole('button',{name:'Reserve domain for 24 hours'}).click();
  const expected=await page.getByLabel('TXT record value').inputValue();
  expect(expected).not.toBe(oldTxt);
  await expect(page.getByText('_signstead.'+host,{exact:true})).toBeVisible();
  expect((await fixtureFetch(external+probe)).status).toBe(404);
  expect((await control(page,path+'/activate',{probe:'unverified'})).body.error).toBe('domain_ownership_required');
  await publish('_signstead.'+host,oldTxt);
  await publish('_signstead.'+otherHost,expected);
  await page.getByRole('button',{name:'Verify DNS TXT'}).click();
  await expect(page.getByRole('alert')).toContainText('expected TXT value');
  await publish('_signstead.'+host,expected);
  await page.getByRole('button',{name:'Verify DNS TXT'}).click();
  await expect(page.getByRole('link',{name:'Open HTTPS probe'})).toBeVisible();
  expect((await fixtureFetch(external+discovery)).status).toBe(404);
  const response=await fixtureFetch(external+probe);
  expect(response.headers.get('cache-control')).toBe('no-store');
  const proof=await response.text();
  expect((await control(page,path+'/activate',{probe:'wrong-https-response'})).body.error).toBe('invalid_probe');
  expect((await fixtureFetch(externalAlternate+probe)).status).toBe(404);
  await page.getByLabel('Probe response').fill(proof);
  await page.getByRole('button',{name:'Confirm and activate'}).click();
  await expect(page.getByRole('link',{name:'OIDC discovery'})).toBeVisible({timeout:30000});
  expect((await (await fixtureFetch(external+discovery)).json()).issuer).toBe(external);
  const publishedKey=(await (await fixtureFetch(external+'/oauth/jwks')).json()).keys[0].kid;
  expect((await fixtureFetch(external+probe)).status).toBe(404);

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

  await page.getByRole('button',{name:'Overview',exact:true}).click();
  await page.getByRole('checkbox',{name:/Pause sign-in/}).check();
  await page.getByRole('button',{name:'Pause login domain'}).click();
  await expect(page.getByText('Paused',{exact:true})).toBeVisible();
  await expect(page.getByRole('heading',{name:'Websites to notify'})).toBeVisible();
  expect((await fixtureFetch(external+discovery)).status).toBe(404);
  expect((await fixtureFetch(external+'/login')).status).toBe(404);
  expect((await fixtureFetch(external+probe)).status).toBe(404);
  expect((await fixtureFetch(secondary+discovery)).status).toBe(200);

  await page.getByRole('button',{name:'Start same-domain review'}).click();
  const resumeTxt=await page.getByLabel('TXT record value').inputValue();
  expect(resumeTxt).not.toBe(expected);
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
  await expect(page.getByRole('link',{name:'OIDC discovery'})).toBeVisible();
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

  await page.getByLabel('Confirm this change').check();
  await page.getByRole('button',{name:'Permanently retire project'}).click();
  await expect(page.getByText('Retired',{exact:true})).toBeVisible();
  expect((await control(peer,rival+'/domain/reserve',{})).status).toBe(409);
  expect((await fixtureFetch(external+discovery)).status).toBe(404);
  expect((await fixtureFetch(secondary+discovery)).status).toBe(200);
  await peer.context().close();
}
