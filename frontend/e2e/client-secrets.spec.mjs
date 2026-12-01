import {createDraft,openExternalCheck} from './console-ui.mjs';
import {test,expect} from '@playwright/test';
import {createHash} from 'node:crypto';
import {primary,secondary,rp,fixtureFetch} from './network.mjs';
import {resourceURI,clientCallback} from './mcp-fixture.mjs';

const email='rotation-owner@example.test';
const password='synthetic rotation password';
const consolePath='/api/console/projects';
const websiteCallback=rp+'/auth/callback';
const websiteLogin=rp+'/auth/login';
const names={website:'Local OIDC site', post:'Local POST site', client:'Local MCP client', resource:'Local MCP resource'};
const fixtureHeaders={'x-fixture-admin':process.env.SIGNSTEAD_TEST_FIXTURE_KEY};
const tables=['clients','mcp_clients','mcp_resources'];

async function api(page,path,body) {
  return page.evaluate(async ({path,body})=>{
    let options;
    if(body!==undefined){
      const {csrf}=await (await fetch('/api/console/csrf')).json();
      options={method:'POST',headers:{'content-type':'application/json','x-csrf-token':csrf},body:JSON.stringify(body)};
    }
    const response=await fetch(path,options);
    return {status:response.status,body:response.status===204?null:await response.json(),
      cache:response.headers.get('cache-control')};
  },{path,body});
}

async function ok(page,path,body) {
  const response=await api(page,path,body);
  expect(response.status).toBeLessThan(300);
  return response.body;
}

async function activate(page,name,origin) {
  await page.getByRole('button',{name:/^Projects(?: |$)/}).click();
  await createDraft(page,name,new URL(origin).hostname);
  await openExternalCheck(page);
  await expect(page.locator('.page-header')).toContainText(name);
  const probe=await fixtureFetch(origin+'/.well-known/signstead-domain-verify');
  await page.getByLabel('Probe response').fill(await probe.text());
  await page.getByRole('button',{name:'Confirm and activate'}).click();
  await expect(page.getByRole('link',{name:'Open OIDC discovery',exact:true})).toBeVisible({timeout:30_000});
  return (await ok(page,consolePath)).projects.find(project=>project.name===name).id;
}

function sql(statement) {
  const result=Bun.spawnSync([process.env.PG_BIN+'/psql',process.env.DATABASE_URL,
    '-XqAt','-v','ON_ERROR_STOP=1','-c',statement]);
  expect(result.exitCode).toBe(0);
  return result.stdout.toString().trim();
}

async function fixture(path,body={}) {
  return fixtureFetch(rp+path,{method:'POST',headers:fixtureHeaders,body:JSON.stringify(body)});
}

function request(kind,row,operation='rotate') {
  return {kind,id:row.id,revision:row.secret_revision,operation};
}

async function oauth(origin,endpoint,credential,fields,method='client_secret_basic') {
  const headers={};
  const body=new URLSearchParams(fields);
  if(method==='client_secret_basic'){
    headers.authorization='Basic '+Buffer.from(credential.id+':'+credential.secret).toString('base64');
  }else{
    body.set('client_id',credential.id);
    body.set('client_secret',credential.secret);
  }
  const response=await fixtureFetch(origin+'/oauth/'+endpoint,{method:'POST',headers,body});
  const data=await response.text();
  return [response.status,data?JSON.parse(data):null];
}

const unsupported=(origin,credential,method)=>oauth(origin,'token',credential,{grant_type:'test'},method);
const invalidClient=[401,{error:'invalid_client'}];
const validClient=[400,{error:'unsupported_grant_type'}];

test('rotates website and MCP secrets with scoped, one-time delivery',async({page,browser})=>{
  test.setTimeout(180_000);
  page.setDefaultTimeout(12_000);
  await page.goto(process.env.SIGNSTEAD_TEST_CLAIM);
  await page.getByLabel('Administrator email',{exact:true}).fill(email);
  await page.getByLabel('Password',{exact:true}).fill(password);
  await page.getByLabel('Confirm password',{exact:true}).fill(password);
  await page.getByRole('button',{name:'Claim instance & create administrator'}).click();
  await expect(page.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
  const other=await activate(page,'Rotation B',secondary);
  const project=await activate(page,'Rotation A',primary);
  const base=consolePath+'/'+project;
  const otherBase=consolePath+'/'+other;
  const websiteInput={redirect_uri:websiteCallback,login_uri:websiteLogin,trusted:true};
  const main=await ok(page,base+'/clients',{...websiteInput,name:names.website});
  const post=await ok(page,base+'/clients',{...websiteInput,name:names.post,token_auth_method:'client_secret_post'});
  const independent=await ok(page,otherBase+'/clients',{...websiteInput,name:'Independent site'});
  const resource=await ok(page,base+'/mcp/resources',{name:names.resource,uri:resourceURI,
    scopes:[{scope:'sample.read',description:'Read a synthetic sample'}]});
  const client=await ok(page,base+'/mcp/clients',{name:names.client,redirect_uri:clientCallback,resource:resource.id,
    scopes:['sample.read'],allow_offline:true});
  const invite=(await ok(page,base+'/invite',{email})).url;
  const member=await browser.newPage();
  try {
    await member.goto(invite);
    await member.getByLabel('New password',{exact:true}).fill(password);
    await member.getByLabel('Confirm password',{exact:true}).fill(password);
    await member.getByRole('button',{name:'Accept invitation',exact:true}).click();
    await expect(member).toHaveURL(primary+'/account');
    const {id:subject}=await ok(member,'/api/project/account');
    for(const website of [main,post]){
      await ok(page,base+'/grant',{client_id:website.id,user_id:subject,allow:true});
    }
    await ok(page,base+'/mcp/access',{resource:resource.id,scope:'sample.read',kind:'member',subject,allow:true});

    // Reconstruct the v14 schema with populated credential rows, then apply the
    // new SQLx migration at startup. Check the original digests and credentials.
    const snapshot=()=>tables.map(table=>sql(`SELECT id,encode(secret_digest,'hex') FROM ${table} ORDER BY id`));
    const before=snapshot();
    sql(tables.map(table=>`ALTER TABLE ${table} DROP COLUMN secret_revision,
      DROP COLUMN previous_secret_digest, DROP COLUMN previous_secret_expires_at`).join(';')+
      '; DELETE FROM _sqlx_migrations WHERE version=15');
    expect((await fixture('/fixture/restart?keep-hosts=1')).status).toBe(200);
    expect(sql('SELECT success FROM _sqlx_migrations WHERE version=15')).toBe('t');
    expect(snapshot()).toEqual(before);
    const details=()=>ok(page,base);
    const initial=await details();
    expect(initial.clients.find(row=>row.id===main.id)).toMatchObject({secret_revision:main.id,previous_secret_expires_at:null});
    const site=async(credential,method)=>{
      expect((await fixture('/fixture/config',{issuer:primary,client:credential.id,secret:credential.secret,method})).status).toBe(200);
      await member.goto(websiteLogin);
      await expect(member).toHaveURL(rp+'/');
      const account=await ok(member,rp+'/');
      expect(account).toMatchObject({issuer:primary,subject});
    };
    const setTool=async(clientCred,resourceCred,slot)=>{
      expect((await fixture('/fixture/mcp/config',{issuer:primary,uri:resourceURI,slot,owner:subject,
        clientID:clientCred.id,clientSecret:clientCred.secret,token_auth_method:'client_secret_basic',
        resourceID:resourceCred.id,resourceSecret:resourceCred.secret})).status).toBe(204);
    };
    const tool=async(slot)=>{
      await member.goto(rp+'/mcp-client/connect?offline=1'+(slot?'&client='+slot:''));
      const consent=member.getByRole('checkbox',{name:/use the listed permissions after I leave/i});
      await consent.check();
      await member.getByRole('button',{name:'Allow connection',exact:true}).click();
      await expect(member).toHaveURL(rp+'/mcp-client');
      await expect(member.locator('body')).toContainText('"offline":true');
      expect((await ok(member,rp+'/mcp-client/call')).result.structuredContent.sample_id).toBe('synthetic-1');
    };
    await site(main);
    await site(post,'client_secret_post');
    await setTool(client,resource);
    await tool();

    // The browser reuses the existing password confirmation and one-time dialog.
    await page.reload();
    await page.getByRole('button',{name:'Rotation A',exact:true}).click();
    await page.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Applications/}).click();
    const websiteRow=page.locator('section.card').filter({has:page.getByRole('heading',{name:names.website,exact:true})});
    const rotate=websiteRow.getByRole('button',{name:'Rotate secret',exact:true});
    await websiteRow.locator('summary').filter({hasText:'Rotate secret'}).click();
    await websiteRow.getByRole('checkbox',{name:/keep accepting the previous one/}).check();
    sql("UPDATE console_sessions SET authenticated_at=clock_timestamp()-interval '11 minutes'");
    await rotate.click();
    await page.getByLabel('Current password',{exact:true}).fill(password);
    await page.getByRole('button',{name:'Confirm password',exact:true}).click();
    await expect(page.getByText('Identity confirmed. Retry the change.',{exact:true})).toBeVisible();
    await expect(websiteRow.getByRole('checkbox',{name:/keep accepting the previous one/})).toBeChecked();
    await rotate.click();
    const dialog=page.getByRole('dialog');
    const secretField=dialog.getByLabel('Client secret',{exact:true});
    await expect(secretField).toBeVisible();
    const freshMain={id:main.id,secret:await secretField.inputValue()};
    const deadline=await dialog.locator('time').getAttribute('datetime');
    expect(Date.parse(deadline)-Date.now()).toBeGreaterThan(23.9*3600_000);
    await dialog.getByRole('button',{name:'Done',exact:true}).click();
    await expect(dialog).toHaveCount(0);
    await expect(websiteRow.locator('time')).toHaveAttribute('datetime',deadline);
    const previousMain=request('website',initial.clients.find(row=>row.id===main.id));
    expect((await api(page,base+'/secrets',previousMain)).status).toBe(409);
    expect((await api(page,otherBase+'/secrets',previousMain)).status).toBe(404);
    await site(main);
    await site(freshMain);

    const previousPost=request('website',initial.clients.find(row=>row.id===post.id));
    const races=await Promise.all([api(page,base+'/secrets',previousPost),api(page,base+'/secrets',previousPost)]);
    expect(races.map(item=>item.status).sort()).toEqual([200,409]);
    const postRotation=races.find(item=>item.status===200);
    expect(postRotation.cache).toBe('no-store');
    expect(races.find(item=>item.status===409).body).toEqual({error:'secret_rotation_changed'});
    const freshPost=postRotation.body;
    await site(freshPost,'client_secret_post');
    expect(await unsupported(primary,freshPost)).toEqual(invalidClient);
    expect(await unsupported(primary,post,'client_secret_post')).toEqual(validClient);

    await page.getByRole('button',{name:'MCP authorization',exact:true}).click();
    const resourcePanel=page.getByRole('region',{name:names.resource,exact:true});
    const clientRow=resourcePanel.locator('.surface-inset').filter({has:page.getByRole('heading',{name:names.client,exact:true})});
    const rotateFromConsole=async (panel,secretLabel,id)=>{
      await panel.locator(':scope > details > summary').filter({hasText:'Rotate secret'}).click();
      await panel.getByRole('checkbox',{name:/keep accepting the previous one/}).check();
      await panel.getByRole('button',{name:'Rotate secret',exact:true}).click();
      const input=dialog.getByLabel(secretLabel,{exact:true});
      await expect(input).toBeVisible();
      const secret=await input.inputValue();
      await dialog.getByRole('button',{name:'Done',exact:true}).click();
      return {id,secret};
    };
    const freshClient=await rotateFromConsole(clientRow,'MCP client secret',client.id);
    const freshResource=await rotateFromConsole(resourcePanel.locator(':scope > .card-body'),'Resource secret',resource.id);
    const introspect=(cred)=>oauth(primary,'introspect',cred,{token:'invalid'});
    const revoke=(cred)=>oauth(primary,'revoke',cred,{token:'invalid'});
    expect(await introspect(resource)).toEqual([200,{active:false}]);
    expect(await introspect(freshResource)).toEqual([200,{active:false}]);
    expect(await revoke(client)).toEqual([200,null]);
    expect(await revoke(freshClient)).toEqual([200,null]);
    expect(await unsupported(primary,freshClient,'client_secret_post')).toEqual(invalidClient);
    expect(await unsupported(secondary,freshClient)).toEqual(invalidClient);
    expect(await unsupported(secondary,independent)).toEqual(validClient);
    await setTool(client,freshResource,'previous');
    await tool('previous');
    await setTool(freshClient,resource);
    await tool();
    const refresh=()=>member.evaluate(async()=>{
      const response=await fetch('/mcp-client/refresh',{method:'POST'});
      return response.status;
    });
    expect(await refresh()).toBe(200);

    const active=await details();
    const replace=request('website',active.clients.find(row=>row.id===main.id),'replace_new');
    const replacement=await ok(page,base+'/secrets',replace);
    expect(replacement.previous_secret_expires_at).toBe(deadline);
    expect(await unsupported(primary,freshMain)).toEqual(invalidClient);
    expect(await unsupported(primary,main)).toEqual(validClient);
    await site(replacement);
    expect((await api(page,base+'/secrets',{...replace,operation:'revoke_previous'})).status).toBe(409);

    const clientRevoke=request('mcp-client',active.mcp.clients[0],'revoke_previous');
    await clientRow.getByRole('checkbox',{name:'Stop accepting the previous secret immediately.'}).check();
    await clientRow.getByRole('button',{name:'Revoke previous secret',exact:true}).click();
    await expect(clientRow.locator('summary').filter({hasText:'Rotate secret'})).toBeVisible();
    expect((await api(page,base+'/secrets',clientRevoke)).status).toBe(204);
    expect(await revoke(client)).toEqual(invalidClient);
    expect(await unsupported(primary,client)).toEqual(invalidClient);
    expect(await revoke(freshClient)).toEqual([200,null]);
    expect(await refresh()).toBe(200);

    for(const [table,row] of [['clients',main],['clients',post],['mcp_resources',resource]]){
      sql(`UPDATE ${table} SET previous_secret_expires_at=clock_timestamp()-interval '1 second' WHERE id='${row.id}'`);
    }
    expect(await unsupported(primary,main)).toEqual(invalidClient);
    expect(await unsupported(primary,post,'client_secret_post')).toEqual(invalidClient);
    expect(await introspect(resource)).toEqual(invalidClient);
    await site(replacement);
    await site(freshPost,'client_secret_post');
    await setTool(freshClient,freshResource);
    await tool();
    const state=await details();
    expect(state.mcp.resources[0].previous_secret_expires_at).toBeNull();
    expect(state.events.filter(event=>event.action.startsWith('secret.')).map(event=>event.action).sort())
      .toEqual(['secret.new_replaced','secret.previous_revoked',...Array(4).fill('secret.rotated')].sort());
    const visible=JSON.stringify(state);
    for(const cred of [main,post,client,resource,replacement,freshMain,freshPost,freshClient,freshResource]){
      expect(visible.includes(cred.secret)).toBe(false);
      expect(visible.includes(createHash('sha256').update(cred.secret).digest('hex'))).toBe(false);
    }

    const confirmedResource=await verifyRotationConfirmation({page,browser,project,other,base,main,client,resource,introspect});
    const latest=await details();

    // Keep the same session as a delegated administrator for only one project.
    sql(`INSERT INTO project_admins(project_id,user_id) SELECT '${project}',id FROM console_users ON CONFLICT DO NOTHING;
      UPDATE console_users SET instance_admin=false`);
    sql(`UPDATE mcp_resources SET previous_secret_expires_at=clock_timestamp()-interval '1 second' WHERE id='${resource.id}'`);
    const rotatedAgain=await ok(page,base+'/secrets',request('mcp-resource',latest.mcp.resources[0]));
    expect(await introspect(rotatedAgain)).toEqual([200,{active:false}]);
    expect(await introspect(confirmedResource)).toEqual([200,{active:false}]);
    expect(await introspect(resource)).toEqual(invalidClient);
    expect((await api(page,otherBase+'/secrets',request('website',{id:independent.id,secret_revision:independent.id}))).status).toBe(404);
    expect(await unsupported(secondary,independent)).toEqual(validClient);
  } finally {
    await member.context().close();
  }
});


async function verifyRotationConfirmation({page,browser,project,other,base,main,client,resource,introspect}) {
  const invite=await ok(page,'/api/console/administrators/invite',{
    email:'rotation-peer@example.test',instance_admin:false,project_ids:[project,other],
  });
  const peer=await browser.newPage();
  peer.setDefaultTimeout(12_000);
  const selectProject=async(current,id,name)=>{
    await current.getByRole('combobox',{name:'Switch project'}).selectOption(id);
    await expect(current.locator('.page-header')).toContainText(name);
  };
  const rotate='Rotate secret';
  const replace='Replace new secret';
  const showReplace='Lost the new secret?';
  const confirmRotate=/keep accepting the previous one/;
  const confirmReplace=/Invalidate the new secret just issued/;
  const conflict=peer.getByRole('alert').filter({hasText:'The rotation state changed.'});
  const targetRow=(current,kind)=>{
    if(kind==='website') return current.locator('section.card').filter({
      has:current.getByRole('heading',{name:names.website,exact:true}),
    }).locator(':scope > .card-body');
    const region=current.getByRole('region',{name:names.resource,exact:true});
    if(kind==='mcp-resource') return region.locator(':scope > .card-body');
    return region.locator('.surface-inset').filter({has:current.getByRole('heading',{name:names.client,exact:true})});
  };
  function controls(current,kind) {
    const root=targetRow(current,kind);
    const rotatePanel=root.locator(':scope > details').filter({has:current.locator('summary').filter({hasText:rotate})});
    const replacePanel=root.locator(':scope > .surface-inset > details').filter({hasText:showReplace});
    return {rotatePanel,replacePanel,deadline:root.locator(':scope > .surface-inset time')};
  }
  async function deliver(current,label,id) {
    const dialog=current.getByRole('dialog');
    const input=dialog.getByLabel(label,{exact:true});
    await expect(input).toBeVisible();
    const result={id,secret:await input.inputValue()};
    await dialog.getByRole('button',{name:'Done',exact:true}).click();
    return result;
  }
  const auditCount=async(kind,id)=>(await ok(page,base)).events.filter(event=>
    event.action.startsWith('secret.')&&event.target===kind+'/'+id).length;

  let confirmedResource;
  try {
    await peer.goto(invite.url);
    await peer.getByLabel('New password',{exact:true}).fill(password);
    await peer.getByLabel('Confirm password',{exact:true}).fill(password);
    await peer.getByRole('button',{name:'Accept administrator invitation',exact:true}).click();
    await expect(peer.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
    await page.reload();
    for(const current of [page,peer]){
      await current.getByRole('button',{name:'Rotation A',exact:true}).click();
      await expect(current.locator('.page-header')).toContainText('Rotation A');
    }

    for(const [kind,registration,label,authenticate,valid] of [
      ['website',main,'Client secret',credential=>unsupported(primary,credential),validClient],
      ['mcp-client',client,'MCP client secret',credential=>unsupported(primary,credential),validClient],
      ['mcp-resource',resource,'Resource secret',introspect,[200,{active:false}]],
    ]){
      const section=kind==='website'?/^Applications/:/^MCP authorization/;
      for(const current of [page,peer]) await current.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:section}).click();
      const a=controls(page,kind);
      const b=controls(peer,kind);
      const before=await auditCount(kind,registration.id);
      await b.rotatePanel.locator('summary').click();
      await a.rotatePanel.locator('summary').click();
      await b.rotatePanel.getByRole('checkbox',{name:confirmRotate}).check();
      await a.rotatePanel.getByRole('checkbox',{name:confirmRotate}).check();
      await a.rotatePanel.getByRole('button',{name:rotate,exact:true}).click();
      await deliver(page,label,registration.id);
      const deadline=await a.deadline.getAttribute('datetime');
      await b.rotatePanel.getByRole('button',{name:rotate,exact:true}).click();
      await expect(b.rotatePanel).toHaveCount(0);
      await expect(b.deadline).toHaveAttribute('datetime',deadline);
      await expect(conflict).toBeVisible();
      await expect(peer.getByRole('dialog')).toHaveCount(0);
      expect(await auditCount(kind,registration.id)).toBe(before+1);

      if(kind==='website'){
        await selectProject(peer,other,'Rotation B');
        await expect(conflict).toHaveCount(0);
        await selectProject(peer,project,'Rotation A');
        await peer.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:section}).click();
        await expect(conflict).toHaveCount(0);
      }
      for(const controls of [a,b]){
        await controls.replacePanel.getByText(showReplace,{exact:true}).click();
        await controls.replacePanel.getByRole('checkbox',{name:confirmReplace}).check();
      }
      await a.replacePanel.getByRole('button',{name:replace,exact:true}).click();
      const fromA=await deliver(page,label,registration.id);
      expect(await authenticate(fromA)).toEqual(valid);
      await b.replacePanel.getByRole('button',{name:replace,exact:true}).click();
      await expect(conflict).toBeVisible();
      await expect(b.deadline).toHaveAttribute('datetime',deadline);
      await expect(b.replacePanel).not.toHaveAttribute('open','');
      await b.replacePanel.getByText(showReplace,{exact:true}).click();
      const confirmation=b.replacePanel.getByRole('checkbox',{name:confirmReplace});
      await expect(confirmation).not.toBeChecked();
      await b.replacePanel.getByRole('button',{name:replace,exact:true}).click();
      await expect(peer.getByRole('dialog')).toHaveCount(0);
      expect(await auditCount(kind,registration.id)).toBe(before+2);
      expect(await authenticate(fromA)).toEqual(valid);

      await confirmation.check();
      await b.replacePanel.getByRole('button',{name:replace,exact:true}).click();
      const fromB=await deliver(peer,label,registration.id);
      await expect(conflict).toHaveCount(0);
      await expect(b.deadline).toHaveAttribute('datetime',deadline);
      expect(await auditCount(kind,registration.id)).toBe(before+3);
      expect(await authenticate(fromA)).toEqual(invalidClient);
      expect(await authenticate(fromB)).toEqual(valid);
      if(kind==='mcp-resource') confirmedResource=fromB;
    }
  } finally {
    await peer.context().close();
  }
  return confirmedResource;
}
