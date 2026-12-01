import {createDraft,openExternalCheck} from './console-ui.mjs';
import {test,expect} from '@playwright/test';
import {admin,primary,fixtureFetch} from './network.mjs';

const email='context-owner@example.test';
const oldPassword='synthetic security context password';
const consoleApi='/api/console';
const projectApi='/api/project';

async function api(page,path,body) {
  return page.evaluate(async ({path,body})=>{
    let options;
    if(body!==undefined){
      const base=path.startsWith('/api/console')?'/api/console':'/api/project';
      const {csrf}=await navigator.locks.request('signstead-csrf',async()=> (await fetch(base+'/csrf')).json());
      options={method:'POST',headers:{'content-type':'application/json','x-csrf-token':csrf},body:JSON.stringify(body)};
    }
    const response=await fetch(path,options);
    return {status:response.status,body:response.status===204?null:await response.json()};
  },{path,body});
}

async function ok(page,path,body) {
  const result=await api(page,path,body);
  expect(result.status,path+' '+(result.body?.error??'')).toBeLessThan(300);
  return result.body;
}

function sql(statement) {
  const result=Bun.spawnSync([process.env.PG_BIN+'/psql',process.env.DATABASE_URL,'-XqAt','-v','ON_ERROR_STOP=1','-c',statement]);
  expect(result.exitCode,result.stderr.toString()).toBe(0);
  return result.stdout.toString().trim();
}

async function activate(page,name,origin) {
  await page.getByRole('button',{name:/^Projects(?: |$)/}).click();
  await createDraft(page,name,new URL(origin).hostname);
  await openExternalCheck(page);
  await expect(page.locator('.page-header')).toContainText(name);
  await page.getByLabel('Probe response').fill(await (await fixtureFetch(origin+'/.well-known/signstead-domain-verify')).text());
  await page.getByRole('button',{name:'Confirm and activate'}).click();
  await expect(page.getByRole('link',{name:'Open OIDC discovery',exact:true})).toBeVisible({timeout:30_000});
  return '/api/console/projects/'+(await ok(page,consoleApi+'/projects')).projects.find(project=>project.name===name).id;
}

async function signIn(page,origin,recipient,password) {
  await page.goto(origin+(origin===admin?'/console':'/login'));
  await page.getByLabel('Email',{exact:true}).fill(recipient);
  await page.getByLabel('Password',{exact:true}).fill(password);
  await page.getByRole('button',{name:'Sign in',exact:true}).click();
  if (origin===admin) await expect(page.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
  else await expect(page).toHaveURL(origin+'/account');
}

async function enroll(page,name) {
  const cdp=await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',ctap2Version:'ctap2_1',
    transport:'internal',hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
  await page.getByLabel('New passkey name').fill(name);
  await page.getByRole('button',{name:'Add passkey',exact:true}).click();
  await expect(page.getByText(name,{exact:true})).toBeVisible();
}

async function accept(operator,target,path,recipient) {
  const {url}=await ok(operator,path+'/invite',{email:recipient});
  await target.goto(url);
  await target.getByLabel('New password',{exact:true}).fill(oldPassword);
  await target.getByLabel('Confirm password',{exact:true}).fill(oldPassword);
  await target.getByRole('button',{name:'Accept invitation',exact:true}).click();
  await expect(target).toHaveURL(new URL(url).origin+'/account');
  return ok(target,projectApi+'/account');
}

const proof=snapshot=>({account_id:snapshot.account.id,current_session_id:snapshot.sessions.find(row=>row.current).id});

test('stale account security forms cannot modify a replacement session or its passkeys',async({page})=>{
  test.setTimeout(135_000);
  await page.goto(process.env.SIGNSTEAD_TEST_CLAIM);
  await page.getByLabel('Administrator email',{exact:true}).fill(email);
  await page.getByLabel('Password',{exact:true}).fill(oldPassword);
  await page.getByLabel('Confirm password',{exact:true}).fill(oldPassword);
  await page.getByRole('button',{name:'Claim instance & create administrator'}).click();
  await expect(page.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
  const project=await activate(page,'Security context',primary);
  const target=await page.context().newPage();
  const otherTab=await page.context().newPage();
  target.setDefaultTimeout(12_000);
  otherTab.setDefaultTimeout(12_000);
  await accept(page,target,project,email);

  for(const [origin,base,security,table] of [
    [primary,projectApi,'/account/security','project_sessions'],
    [admin,consoleApi,'/console/security','console_sessions'],
  ]){
    const pageUrl=origin+security;
    const keyName='Context test key';
    const context=async()=>proof(await ok(target,base+'/passkeys'));
    const swap=async()=>{
      if(origin===admin){
        await otherTab.goto(admin+'/console');
        await otherTab.getByRole('button',{name:'Sign out',exact:true}).click();
        await expect(otherTab.getByRole('heading',{name:'Sign in to Signstead',exact:true})).toBeVisible();
      }
      await signIn(otherTab,origin,email,oldPassword);
    };
    const state=async()=>(await ok(target,base+'/passkeys')).keys.map(key=>key.name);
    const alert=target.getByRole('alert').filter({hasText:'Your sign-in session changed.'});
    const rename=()=>target.getByRole('button',{name:'Rename passkey',exact:true}).click();
    const confirm=async()=>{
      await target.getByLabel('Current password',{exact:true}).fill(oldPassword);
      await target.getByRole('button',{name:'Confirm password',exact:true}).click();
    };

    await target.goto(pageUrl);
    if (origin===primary) {
      await enroll(target,keyName);
    } else {
      await target.getByLabel('New passkey name').fill(keyName);
      await target.getByRole('button',{name:'Add passkey',exact:true}).click();
      await expect(target.getByText(keyName,{exact:true})).toBeVisible();
    }
    const old=await context();
    sql(`UPDATE ${table} SET authenticated_at=clock_timestamp()-interval '11 minutes' WHERE id='${old.current_session_id}'`);
    await target.getByRole('button',{name:'Rename',exact:true}).click();
    await rename();
    await expect(target.getByRole('heading',{name:'Confirm your identity',exact:true})).toBeVisible();
    await swap();
    const replacement=proof(await ok(otherTab,base+'/passkeys'));
    expect(replacement.current_session_id).not.toBe(old.current_session_id);
    const timestamp=()=>sql(`SELECT authenticated_at::text FROM ${table} WHERE id='${replacement.current_session_id}'`);
    const before=timestamp();
    await confirm();
    await expect(alert).toBeVisible();
    expect(timestamp()).toBe(before);
    expect((await api(target,base+'/passkeys/register/start',old)).body.error).toBe('security_session_changed');
    expect((await api(target,base+'/passkeys/assert/start',{...old,reauthenticate:true})).body.error).toBe('security_session_changed');
    await confirm();
    await expect(target.getByText('Identity confirmed. Retry the change.',{exact:true})).toBeVisible();
    expect(timestamp()).not.toBe(before);

    await target.reload();
    await expect(target.getByText(keyName,{exact:true})).toBeVisible();
    await swap();
    await target.getByRole('button',{name:'Rename',exact:true}).click();
    await target.getByLabel('Passkey name',{exact:true}).fill('Stale rename');
    await rename();
    await expect(alert).toBeVisible();
    expect(await state()).toEqual([keyName]);

    await target.reload();
    await expect(target.getByText(keyName,{exact:true})).toBeVisible();
    await swap();
    await target.getByRole('button',{name:'Remove',exact:true}).click();
    await target.getByRole('checkbox',{name:'Confirm removal',exact:true}).check();
    await target.getByRole('button',{name:'Remove passkey',exact:true}).click();
    await expect(alert).toBeVisible();
    expect(await state()).toEqual([keyName]);

    await otherTab.goto(pageUrl);
    await otherTab.getByRole('button',{name:'Rename',exact:true}).click();
    await otherTab.getByLabel('Passkey name',{exact:true}).fill('Confirmed rename');
    await otherTab.getByRole('button',{name:'Rename passkey',exact:true}).click();
    await expect(otherTab.getByText('Confirmed rename',{exact:true})).toBeVisible();
    await otherTab.getByRole('button',{name:'Remove',exact:true}).click();
    await otherTab.getByRole('checkbox',{name:'Confirm removal',exact:true}).check();
    await otherTab.getByRole('button',{name:'Remove passkey',exact:true}).click();
    await expect(otherTab.getByText('No passkeys registered yet (up to 8 per host).')).toBeVisible();

    const current=proof(await ok(otherTab,base+'/passkeys'));
    const session=current.current_session_id;
    const event=origin===admin?'console.reauthenticated':'member.reauthenticated';
    const changes=()=>sql(`SELECT last_seen,authenticated_at FROM ${table} WHERE id='${session}'`);
    const audits=()=>sql(`SELECT count(*) FROM audit_events WHERE action='${event}' AND actor_id='${current.account_id}'`);
    const prior=changes();
    const auditCount=audits();
    expect((await api(otherTab,base+'/reauthenticate',{password:'wrong password'})).body.error).toBe('invalid_credentials');
    expect(changes()).toBe(prior);
    expect(audits()).toBe(auditCount);

    // The higher cost on this synthetic hash gives the other connection time
    // to take the authority lock after observing the read transaction close.
    const slow='$argon2id$v=19$m=32768,t=8,p=1$c2lnbnN0ZWFkLXRlc3Qtc2FsdA$rlypRemQsHyrxPG8BKvOyIAQ5IG5c75ZvYk+pePMSNE';
    const users=origin===admin?'console_users':'project_users';
    const account=`id='${current.account_id}'`;
    const hash=sql(`SELECT password_hash FROM ${users} WHERE ${account}`);
    sql(`UPDATE ${users} SET password_hash='${slow}' WHERE ${account}`);
    const started=sql('SELECT clock_timestamp()');
    const pending=api(otherTab,base+'/reauthenticate',{password:oldPassword});
    await expect.poll(()=>sql(`SELECT EXISTS(SELECT 1 FROM pg_stat_activity
        WHERE query='ROLLBACK' AND state='idle' AND query_start>'${started}')`)).toBe('t');
    const exclusive=origin===admin
      ? 'SELECT pg_advisory_xact_lock(732402178)'
      : `SELECT id FROM projects WHERE id=(SELECT project_id FROM project_sessions WHERE id='${session}') FOR UPDATE`;
    const mutate=origin===admin
      ? `UPDATE console_sessions SET expires_at=clock_timestamp()-interval '1 second' WHERE id='${session}'`
      : `UPDATE project_users SET password_hash='${hash}' WHERE ${account}`;
    sql(`BEGIN; SET LOCAL lock_timeout='500ms'; ${exclusive}; ${mutate}; COMMIT;`);
    expect(await pending).toEqual({status:409,body:{error:'security_session_changed'}});
    expect(changes()).toBe(prior);
    expect(audits()).toBe(auditCount);
  }
});
