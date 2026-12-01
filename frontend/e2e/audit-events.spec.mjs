import {createDraft,openExternalCheck} from './console-ui.mjs';
import {test,expect} from '@playwright/test';
import {createHash,randomBytes} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {admin,primary,secondary,rp,fixtureFetch} from './network.mjs';
import {resourceURI,clientCallback} from './mcp-fixture.mjs';

const password='synthetic audit password';
const consoleApi='/api/console';
const projectApi='/api/project';
const fixtureHeaders={'x-fixture-admin':process.env.SIGNSTEAD_TEST_FIXTURE_KEY};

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

async function accept(operator,target,path,recipient) {
  const {url}=await ok(operator,path+'/invite',{email:recipient});
  await target.goto(url);
  await target.getByLabel('New password',{exact:true}).fill(password);
  await target.getByLabel('Confirm password',{exact:true}).fill(password);
  await target.getByRole('button',{name:'Accept invitation',exact:true}).click();
  await expect(target).toHaveURL(new URL(url).origin+'/account');
  return ok(target,projectApi+'/account');
}


test('audit history, correlation, redacted exports, pagination and delegated access',async({page,browser})=>{
  test.setTimeout(125_000);
  await page.goto(process.env.SIGNSTEAD_TEST_CLAIM);
  await page.getByLabel('Administrator email',{exact:true}).fill('audit-owner@example.test');
  await page.getByLabel('Password',{exact:true}).fill(password);
  await page.getByLabel('Confirm password',{exact:true}).fill(password);
  await page.getByRole('button',{name:'Claim instance & create administrator'}).click();
  await expect(page.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
  const first=await activate(page,'Audit A',primary);
  const second=await activate(page,'Audit B',secondary);
  const project=first.split('/').at(-1);
  const synthetics='https://sandbox.test/invite#token=synthetic_audit_secret';
  const legacyDraftName='5f968682-bc17-4332-bfcf-66868468fd71';
  const v19DraftId='571c9f16-ac5d-456a-86e3-9f142a12534b';

  // Start with v18-compatible audit rows, including a historical free-form target.
  sql(`DROP INDEX audit_events_scope_order;
    ALTER TABLE audit_events DROP COLUMN scope_change,DROP COLUMN result,DROP COLUMN correlation_id,DROP COLUMN project_ref;
    DELETE FROM _sqlx_migrations WHERE version IN (19,20);
    INSERT INTO audit_events (id,project_id,action,target,created_at)
    SELECT gen_random_uuid(),'${project}','legacy.'||kind,
      '${synthetics}','2025-01-02T23:59:59Z'
    FROM generate_series(1,55) CROSS JOIN (VALUES ('synthetic'),('alternate')) AS kinds(kind);
    INSERT INTO audit_events (id,action,target) VALUES (gen_random_uuid(),'domain.draft_released','${legacyDraftName}')`);
  expect((await fixtureFetch(rp+'/fixture/restart?keep-hosts=1',{method:'POST',headers:fixtureHeaders})).status).toBe(200);

  const legacy=await ok(page,first+'/audit?action=legacy.synthetic&result=unknown&from=2025-01-02&through=2025-01-02');
  expect(legacy.events).toHaveLength(50);
  expect(legacy.events.every(row=>row.result===null&&row.correlation_id===null&&row.target===null&&row.project_id===project)).toBe(true);
  const tail=await ok(page,first+'/audit?action=legacy.synthetic&before='+legacy.next);
  expect(tail.events).toHaveLength(5);
  expect(tail.next).toBeNull();
  expect(new Set([...legacy.events,...tail.events].map(row=>row.id)).size).toBe(55);
  expect((await ok(page,first+'/audit?action=legacy.synthetic&from=2025-01-03')).events).toEqual([]);
  expect((await api(page,first+'/audit?from=2025-02-30')).body.error).toBe('invalid_audit_filter');
  expect((await api(page,first+'/audit?from=2025-02-04&through=2025-02-03')).status).toBe(400);

  // Replay v20 with the release shape written by v19, alongside the v18 free-form row.
  sql(`ALTER TABLE audit_events DROP COLUMN scope_change;
    DELETE FROM _sqlx_migrations WHERE version=20;
    INSERT INTO audit_events (id,action,target,result,correlation_id)
    VALUES (gen_random_uuid(),'domain.draft_released','${v19DraftId}','succeeded',gen_random_uuid())`);
  expect((await fixtureFetch(rp+'/fixture/restart?keep-hosts=1',{method:'POST',headers:fixtureHeaders})).status).toBe(200);
  const draft=await ok(page,consoleApi+'/projects',{name:'Audit disposable draft'});
  await ok(page,consoleApi+'/projects/'+draft.id+'/draft/cancel',{});
  const released=await ok(page,consoleApi+'/audit?action=domain.draft_released');
  expect(released.events.map(({project_id,target,result})=>[project_id,target,result])).toEqual([
    [draft.id,draft.id,'succeeded'],[v19DraftId,v19DraftId,'succeeded'],[null,null,null],
  ]);
  expect(JSON.stringify(released)).not.toContain(legacyDraftName);

  const role=await ok(page,consoleApi+'/administrators/invite',{
    email:'audit-peer@example.test',instance_admin:false,project_ids:[project],
  });
  const instance=await ok(page,consoleApi+'/audit?action=console.invite_created&result=succeeded');
  const instanceAudit=consoleApi+'/audit';
  const projectAudit=first+'/audit';
  for(const endpoint of [instanceAudit,instanceAudit+'/export',projectAudit,projectAudit+'/export']) {
    for(const query of ['correlation=bad-id','before=bad-cursor','action=domain.&action=account.']) {
      expect(await api(page,endpoint+'?'+query)).toEqual({status:400,body:{error:'invalid_audit_filter'}});
    }
  }
  expect((await api(page,projectAudit+'/export?before='+legacy.next)).body.error).toBe('invalid_audit_filter');
  expect((await ok(page,instanceAudit+'/export?correlation='+instance.events[0].correlation_id)).events).toHaveLength(1);
  const scoped=await ok(page,first+'/audit?action=console.delegation_invited');
  expect(instance.events[0].correlation_id).toBe(scoped.events[0].correlation_id);
  expect(Boolean(scoped.events[0].correlation_id)).toBe(true);
  expect((await ok(page,first+'/audit?correlation='+scoped.events[0].correlation_id)).events).toHaveLength(1);
  expect((await ok(page,second+'/audit?correlation='+scoped.events[0].correlation_id)).events).toEqual([]);

  await ok(page,first+'/groups',{name:synthetics});
  const group=await ok(page,first+'/audit?action=group.created');
  expect(group.events[0].target).toMatch(/^[0-9a-f-]{36}$/);
  expect(Number(sql("SELECT count(*) FROM audit_events WHERE target LIKE '%synthetic_audit_secret%'"))).toBe(110);

  const member=await browser.newPage();
  const peer=await browser.newPage({acceptDownloads:true});
  try {
    const subject=await accept(page,member,first,'audit-member@example.test');
    const resource=await ok(page,first+'/mcp/resources',{name:'Audit local tool',uri:resourceURI,
      scopes:[{scope:'sample.read',description:'Read synthetic sample'},
        {scope:'sample.write',description:'Write synthetic sample'}]});
    const client=await ok(page,first+'/mcp/clients',{name:'Audit local client',resource:resource.id,
      scopes:['sample.read'],redirect_uri:clientCallback});
    await ok(page,first+'/mcp/access',{resource:resource.id,scope:'sample.read',kind:'member',subject:subject.id,allow:true});
    const verifier=randomBytes(32).toString('base64url');
    await member.goto(primary+'/oauth/authorize?'+new URLSearchParams({client_id:client.id,redirect_uri:clientCallback,
      response_type:'code',state:randomBytes(16).toString('base64url'),resource:resourceURI,scope:'sample.read',
      code_challenge:createHash('sha256').update(verifier).digest('base64url'),code_challenge_method:'S256'}));
    await member.getByRole('button',{name:'Deny connection',exact:true}).click();
    await expect(member).toHaveURL(url=>url.pathname==='/mcp-client/callback'&&url.searchParams.get('error')==='access_denied');
    const denied=await ok(page,first+'/audit?result=denied');
    expect(denied.events.map(event=>event.action)).toEqual(['mcp.consent_denied']);

    const groupId=group.events[0].target;
    await ok(page,first+'/mcp/access',{resource:resource.id,scope:'sample.write',kind:'member',subject:subject.id,allow:true});
    for(const allow of [true,false]) {
      await ok(page,first+'/mcp/access',{resource:resource.id,scope:'sample.write',kind:'group',subject:groupId,allow});
    }
    await ok(page,first+'/mcp/access',{resource:resource.id,scope:'sample.read',kind:'member',subject:subject.id,allow:false});
    await ok(page,first+'/groups/'+groupId+'/delete',{});
    const scopeEvents=await ok(page,first+'/audit?action=mcp.scope_');
    expect(scopeEvents.events.map(({action,scope_change:{resource:resourceId,kind,subject:subjectId,scope}})=>
      [action,resourceId,kind,subjectId,scope])).toEqual([
      ['mcp.scope_removed',resource.id,'member',subject.id,'sample.read'],
      ['mcp.scope_removed',resource.id,'group',groupId,'sample.write'],
      ['mcp.scope_assigned',resource.id,'group',groupId,'sample.write'],
      ['mcp.scope_assigned',resource.id,'member',subject.id,'sample.write'],
      ['mcp.scope_assigned',resource.id,'member',subject.id,'sample.read'],
    ]);
    const scopeExport=await ok(page,first+'/audit/export?action=mcp.scope_');
    expect(scopeExport.events).toHaveLength(5);
    expect(JSON.stringify(scopeExport)).not.toContain('sample.');
    expect(JSON.stringify(scopeExport)).not.toContain(resource.id);

    await peer.goto(admin+'/console');
    for(const endpoint of [instanceAudit,instanceAudit+'/export',projectAudit,projectAudit+'/export']) {
      expect(await api(peer,endpoint+'?correlation=bad-id')).toEqual(await api(peer,endpoint));
      expect((await api(peer,endpoint+'?before=bad-cursor')).status).toBe(401);
    }
    await peer.goto(role.url);
    await peer.getByLabel('New password',{exact:true}).fill(password);
    await peer.getByLabel('Confirm password',{exact:true}).fill(password);
    await peer.getByRole('button',{name:'Accept administrator invitation',exact:true}).click();
    await expect(peer.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
    await expect(peer.getByRole('link',{name:'Instance events',exact:true})).toHaveCount(0);
    for(const [scope,status] of [[instanceAudit,403],[second+'/audit',404]]) {
      for(const endpoint of [scope,scope+'/export']) {
        const existing=await api(peer,endpoint);
        expect(existing.status).toBe(status);
        expect(await api(peer,endpoint+'?correlation=bad-id&before=bad-cursor')).toEqual(existing);
      }
    }

    await peer.getByRole('button',{name:'Audit A',exact:true}).click();
    await peer.getByRole('navigation',{name:'Console navigation'}).getByRole('button',{name:/^Audit log/}).click();
    const prefix=peer.getByLabel('Action prefix',{exact:true});
    const filter=peer.getByRole('button',{name:'Filter events',exact:true});
    const older=peer.getByRole('button',{name:'Load older events',exact:true});
    const exportEvents=peer.getByRole('button',{name:'Export redacted JSON',exact:true});
    const synthetic=peer.getByText('legacy.synthetic',{exact:true});
    const alternate=peer.getByText('legacy.alternate',{exact:true});
    await prefix.fill('mcp.scope_');
    await filter.click();
    await expect(peer.getByText('sample.write',{exact:true})).toHaveCount(3);
    await expect(peer.getByText(/^Group ID:/)).toHaveCount(2);
    await expect(peer.getByText(/^Member ID:/)).toHaveCount(3);
    await prefix.fill('legacy.synthetic');
    await filter.click();
    await expect(synthetic).toHaveCount(50);

    const oldPageStarted=Promise.withResolvers(), oldPageRelease=Promise.withResolvers();
    const newFilterStarted=Promise.withResolvers(), newFilterRelease=Promise.withResolvers();
    const queries=[];
    const auditRoute=route=>{
      const {pathname,searchParams}=new URL(route.request().url());
      const action=searchParams.get('action'), before=searchParams.get('before');
      queries.push({pathname,action,before});
      if(action==='legacy.synthetic'&&before) {
        oldPageStarted.resolve();
        return oldPageRelease.promise.then(()=>route.continue());
      }
      if(action==='legacy.alternate'&&!before&&pathname.endsWith('/audit')) {
        newFilterStarted.resolve();
        return newFilterRelease.promise.then(()=>route.continue());
      }
      return route.continue();
    };
    await peer.route(url=>url.pathname.startsWith(first+'/audit'),auditRoute);
    await older.click();
    await oldPageStarted.promise;
    await prefix.fill('legacy.alternate');
    await filter.click();
    await newFilterStarted.promise;
    await expect(exportEvents).toBeDisabled();
    await expect(synthetic).toHaveCount(50);
    newFilterRelease.resolve();
    await expect(alternate).toHaveCount(50);
    await expect(older).toBeEnabled();

    const alternatePage=await ok(page,first+'/audit?action=legacy.alternate');
    await older.click();
    await expect(alternate).toHaveCount(55);
    expect(queries.at(-1)).toEqual({pathname:first+'/audit',action:'legacy.alternate',before:alternatePage.next});
    const staleResponse=peer.waitForResponse(response=>{
      const params=new URL(response.url()).searchParams;
      return params.get('action')==='legacy.synthetic'&&params.has('before');
    });
    oldPageRelease.resolve();
    expect(await (await staleResponse).finished()).toBeNull();
    await expect(synthetic).toHaveCount(0);
    await expect(alternate).toHaveCount(55);
    await expect(peer.getByText(synthetics,{exact:true})).toHaveCount(0);
    const downloaded=peer.waitForEvent('download');
    await exportEvents.click();
    const exportFile=await downloaded;
    expect(queries.at(-1)).toEqual({pathname:first+'/audit/export',action:'legacy.alternate',before:null});
    const data=readFileSync(await exportFile.path(),'utf8');
    expect(data.includes('synthetic_audit_secret')).toBe(false);
    const exported=JSON.parse(data).events;
    expect(exported).toHaveLength(55);
    expect(exported.every(event=>event.action==='legacy.alternate')).toBe(true);
    expect(Object.keys(exported[0]).sort()).toEqual(['action','at','correlation_id','id','project_id','result']);
    await peer.unrouteAll({behavior:'wait'});

    await page.getByRole('link',{name:'Instance events',exact:true}).click();
    await expect(page).toHaveURL(admin+'/console/events');
    await expect(page.getByRole('heading',{name:'Instance events',exact:true})).toBeVisible();
    await page.getByLabel('Correlation ID',{exact:true}).fill('bad-id');
    await page.getByRole('button',{name:'Filter events',exact:true}).click();
    await expect(page.getByRole('alert')).toContainText('correlation ID format (UUID)');
    await page.getByLabel('Correlation ID',{exact:true}).fill(instance.events[0].correlation_id);
    await page.getByRole('button',{name:'Filter events',exact:true}).click();
    await expect(page.getByRole('alert')).toHaveCount(0);
    await expect(page.getByText('console.invite_created',{exact:true})).toHaveCount(1);
    await expect(page.getByText('console.delegation_invited',{exact:true})).toHaveCount(0);
  } finally {
    await member.context().close();
    await peer.context().close();
  }
});
