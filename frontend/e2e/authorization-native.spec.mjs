import {chromium,expect,test} from '@playwright/test';
import {mkdtemp,readFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {admin,fixtureFetch,primary,rp} from './network.mjs';
import {clientCallback,resourceURI} from './mcp-fixture.mjs';

const focusDriver=process.env.SIGNSTEAD_X11_FOCUS_DRIVER;
const address='native-member@example.test';
const password='synthetic native member password';

async function focusWindow(page,title) {
  await page.evaluate(title=>{document.title=title;},title);
  await expect.poll(()=>Bun.spawnSync(['python3',focusDriver,title]).exitCode).toBe(0);
  await expect.poll(()=>page.evaluate(()=>document.hasFocus())).toBe(true);
}

async function consoleCall(page,path,body,status=200) {
  const result=await page.evaluate(async({path,body})=>{
    const csrf=(await (await fetch('/api/console/csrf')).json()).csrf;
    const response=await fetch('/api/console'+path,body===undefined ? {} : {
      method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify(body)
    });
    return {status:response.status,body:response.status===204 ? null : await response.json()};
  },{path,body});
  expect(result.status).toBe(status);
  return result.body;
}

test('native first focus refreshes an unfocused OIDC and MCP page',async()=>{
  test.skip(!focusDriver,'Requires headed Chromium and the private X11 focus driver');
  const profile=await mkdtemp(join(tmpdir(),'signstead-real-focus-'));
  const hostRules='MAP *.signstead.test 127.0.0.1:'+process.env.SIGNSTEAD_TEST_TLS_PORT+',MAP * ~NOTFOUND';
  const chrome=Bun.spawn([chromium.executablePath(),'--user-data-dir='+profile,'--remote-debugging-port=0',
    '--remote-debugging-address=127.0.0.1','--no-sandbox','--no-first-run','--no-default-browser-check',
    '--disable-background-networking','--disable-component-update','--disable-sync','--disable-popup-blocking',
    '--disable-backgrounding-occluded-windows',
    '--no-proxy-server','--window-size=680,800','--window-position=0,0','--host-resolver-rules='+hostRules,
    '--ignore-certificate-errors-spki-list='+process.env.SIGNSTEAD_TEST_SPKI,'about:blank'],
      {stdin:'ignore',stdout:'ignore',stderr:'ignore'});
  let browser;
  try {
    const debugPort=()=>readFile(join(profile,'DevToolsActivePort'),'utf8').then(text=>text.split('\n')[0],()=>undefined);
    await expect.poll(debugPort).toMatch(/^\d+$/);
    // Playwright normally enables focus emulation on new renderer sessions.
    browser=await chromium.connectOverCDP('http://127.0.0.1:'+(await debugPort()),{noDefaults:true});
    const [page]=browser.contexts()[0].pages();
    await verifyFirstFocus(page);
  } finally {
    await browser?.close();
    chrome.kill();
    await chrome.exited;
    await rm(profile,{recursive:true,force:true});
  }
});

async function verifyFirstFocus(page) {
  await page.goto(process.env.SIGNSTEAD_TEST_CLAIM);
  await page.getByLabel('Administrator email',{exact:true}).fill('authorization-operator@example.test');
  await page.getByLabel('Password',{exact:true}).fill('synthetic administrator password');
  await page.getByLabel('Confirm password',{exact:true}).fill('synthetic administrator password');
  await page.getByRole('button',{name:'Claim instance & create administrator'}).click();
  await expect(page.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();

  const {id}=await consoleCall(page,'/projects',{host:new URL(primary).host,name:'Authorization fixture'});
  const path='/projects/'+id;
  const proof=await (await fixtureFetch(primary+'/.well-known/signstead-domain-verify')).text();
  await consoleCall(page,path+'/activate',{probe:proof},204);
  const invite=await consoleCall(page,path+'/invite',{email:address});
  await page.goto(invite.url);
  await page.getByLabel('New password',{exact:true}).fill(password);
  await page.getByLabel('Confirm password',{exact:true}).fill(password);
  await page.getByRole('button',{name:'Accept invitation'}).click();
  await expect(page).toHaveURL(primary+'/account');
  const user=await page.evaluate(async()=>(await (await fetch('/api/project/account')).json()).id);
  await page.getByRole('button',{name:'Sign out',exact:true}).click();
  await expect(page).toHaveURL(primary+'/login');
  await page.goto(admin+'/console');
  const website=await consoleCall(page,path+'/clients',{name:'Native website',trusted:true,
    redirect_uri:rp+'/auth/callback',login_uri:rp+'/auth/login'});
  await consoleCall(page,path+'/grant',{client_id:website.id,user_id:user,allow:true},204);
  const scope='sample.read';
  const resource=await consoleCall(page,path+'/mcp/resources',{name:'Native fixture resource',uri:resourceURI,
    scopes:[{scope,description:'Read a synthetic sample'}]});
  const mcp=await consoleCall(page,path+'/mcp/clients',{name:'Native fixture MCP',redirect_uri:clientCallback,
    resource:resource.id,scopes:[scope]});
  await consoleCall(page,path+'/mcp/access',{resource:resource.id,scope,kind:'member',subject:user,allow:true},204);
  const config=async(path,value,status)=>{
    const result=await fixtureFetch(rp+path,{method:'POST',
      headers:{'x-fixture-admin':process.env.SIGNSTEAD_TEST_FIXTURE_KEY},body:JSON.stringify(value)});
    expect(result.status).toBe(status);
  };
  await config('/fixture/config',{issuer:primary,client:website.id,secret:website.secret},200);
  await config('/fixture/mcp/config',{issuer:primary,uri:resourceURI,resourceID:resource.id,
    resourceSecret:resource.secret,clientID:mcp.id,clientSecret:mcp.secret,token_auth_method:mcp.token_endpoint_auth_method,owner:user},204);

  const popup=page.waitForEvent('popup');
  await page.evaluate(()=>{window.open('/console','_blank','popup,width=560,height=620,left=680,top=60');});
  const other=await popup;
  await expect(other).toHaveURL(admin+'/console');
  for (const [kind,start,endpoint,button] of [
    ['OIDC','/auth/login','/api/project/authorization','Continue to website'],
    ['MCP','/mcp-client/connect','/api/project/mcp/consent','Allow connection'],
  ]) {
    await focusWindow(page,'Signstead Focus A');
    await focusWindow(other,'Signstead Focus B');
    let reads=0;
    const count=request=>{if(new URL(request.url()).pathname===endpoint && request.method()==='GET') reads++;};
    page.on('request',count);
    await page.goto(rp+start);
    await expect(page.getByText('Checking sign-in…',{exact:true})).toBeVisible();
    const mounted=await page.evaluate(()=>({hidden:document.hidden,focused:document.hasFocus()}));
    console.log(kind+' native initial window:',JSON.stringify(mounted));
    expect(mounted.focused).toBe(false);
    await page.evaluate(()=>{
      window.authorizationFocusEvents=[];
      for (const type of ['blur','focus']) window.addEventListener(type,event=>{
        window.authorizationFocusEvents.push({type,trusted:event.isTrusted,hidden:document.hidden});
      });
    });
    await other.goto(primary+'/login');
    await other.getByLabel('Email',{exact:true}).fill(address);
    await other.getByLabel('Password',{exact:true}).fill(password);
    await other.getByRole('button',{name:'Sign in',exact:true}).click();
    await expect(other).toHaveURL(primary+'/account');
    expect(reads).toBe(0);

    await focusWindow(page,'Signstead Focus A');
    await expect(page.getByText(address,{exact:true})).toBeVisible();
    expect(reads).toBe(1);
    const events=await page.evaluate(()=>window.authorizationFocusEvents);
    expect(events).toEqual([{type:'focus',trusted:true,hidden:false}]);
    console.log(kind+' native first-focus events:',JSON.stringify(events));
    await page.getByRole('button',{name:button,exact:true}).click();
    if (kind==='OIDC') {
      await expect(page).toHaveURL(rp+'/');
      await focusWindow(other,'Signstead Focus B');
      await other.getByRole('button',{name:'Sign out',exact:true}).click();
      await expect(other).toHaveURL(primary+'/login');
    } else {
      await expect(page).toHaveURL(rp+'/mcp-client');
      await expect(page.locator('body')).toContainText('"connected":true');
    }
    page.off('request',count);
  }
}
