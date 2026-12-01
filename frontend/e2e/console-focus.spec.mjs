import {createDraft,openExternalCheck,createActiveProject,projectNavigation} from './console-ui.mjs';
import {expect,test} from '@playwright/test';
import {admin,external,primary} from './network.mjs';

async function openProject(page,name) {
  await page.getByRole('button',{name:/^Projects(?: |$)/}).click();
  await page.getByRole('button',{name,exact:true}).click();
  await expect(page.locator('.page-header')).toContainText(name);
}

async function recordForeground(page) {
  await page.evaluate(()=>{
    const events=[];
    const record=event=>events.push({type:event.type,trusted:event.isTrusted,hidden:document.hidden});
    window.nativeForegroundEvents=events;
    window.addEventListener('blur',record);
    window.addEventListener('focus',record);
    document.addEventListener('visibilitychange',record);
  });
}

const focusDriver=process.env.SIGNSTEAD_X11_FOCUS_DRIVER;
async function focusWindow(page, title) {
  await page.evaluate(title=>{document.title=title;},title);
  await expect.poll(()=>Bun.spawnSync(['python3',focusDriver,title]).exitCode).toBe(0);
  await expect.poll(()=>page.evaluate(()=>document.hasFocus())).toBe(true);
}

test('native Chromium window switching rechecks delivery and the DNS overview',async({page,browser})=>{
  test.skip(!focusDriver,'Requires headed Chromium and the private X11 focus driver');
  await page.goto(process.env.SIGNSTEAD_TEST_CLAIM);
  await page.getByLabel('Administrator email',{exact:true}).fill('window-focus@example.test');
  await page.getByLabel('Password',{exact:true}).fill('synthetic native focus password');
  await page.getByLabel('Confirm password',{exact:true}).fill('synthetic native focus password');
  await page.getByRole('button',{name:'Claim instance & create administrator'}).click();
  const operator=page;
  page=await operator.context().newPage();
  await createActiveProject(operator,'Active fixture',primary,{
    password:'synthetic native focus password',administrator:page,
  });

  const other=await (await browser.newContext()).newPage();
  await other.goto(admin+'/console');
  await other.getByLabel('Email').fill('window-focus@example.test');
  await other.getByLabel('Password',{exact:true}).fill('synthetic native focus password');
  await other.getByRole('button',{name:'Sign in',exact:true}).click();
  await expect(other.getByRole('heading',{name:'Projects',exact:true})).toBeVisible();
  for (const tab of [operator,page,other]) {
    const cdp=await tab.context().newCDPSession(tab);
    await cdp.send('Emulation.setFocusEmulationEnabled',{enabled:false});
  }
  await focusWindow(page,'Signstead Focus A');
  await projectNavigation(page).getByRole('button',{name:/^Members & invites/}).click();
  await page.getByRole('button',{name:'Invite members',exact:true}).click();
  await page.getByLabel('Member email addresses',{exact:true}).fill('foreground-fixture@example.test');
  await page.getByRole('button',{name:'Generate invitation links'}).click();
  const credential=page.getByRole('dialog').getByLabel('Invitation link');
  await expect(credential).toBeVisible();
  const original=await credential.inputValue();
  await recordForeground(page);
  await focusWindow(other,'Signstead Focus B');
  await expect.poll(()=>page.evaluate(()=>document.hasFocus())).toBe(false);
  await expect(credential).toHaveCount(0);
  const recheck=page.waitForResponse(r=>r.url().endsWith('/delivery-status')&&r.ok());
  await focusWindow(page,'Signstead Focus A');
  await recheck;
  await expect(credential).toHaveValue(original);
  const deliveryEvents=await page.evaluate(()=>window.nativeForegroundEvents);
  expect(deliveryEvents).toEqual(expect.arrayContaining([
    expect.objectContaining({type:'blur',trusted:true}),
    expect.objectContaining({type:'focus',trusted:true}),
  ]));
  console.log('Delivery native events:',JSON.stringify(deliveryEvents));
  await page.getByRole('dialog').getByRole('button',{name:'Done'}).click();

  page=operator;
  await page.bringToFront();
  await page.getByRole('button',{name:/^Projects(?: |$)/}).click();
  await createDraft(page,'DNS fixture',new URL(external).host);
  await openExternalCheck(page);
  await page.getByRole('button',{name:'Reserve domain for 24 hours'}).click();
  const txt=page.getByLabel('TXT record value');
  await expect(txt).toBeVisible();
  const previous=await txt.inputValue();
  await focusWindow(page,'Signstead Focus A');
  await recordForeground(page);
  await focusWindow(other,'Signstead Focus B');
  await openProject(other,'DNS fixture');
  await other.getByRole('button',{name:'Replace TXT challenge'}).click();
  await expect(other.getByLabel('TXT record value')).not.toHaveValue(previous);
  await expect.poll(()=>page.evaluate(()=>document.hasFocus())).toBe(false);
  const replacement=await other.getByLabel('TXT record value').inputValue();
  await focusWindow(page,'Signstead Focus A');
  await expect(txt).toHaveValue(replacement);
  const dnsEvents=await page.evaluate(()=>window.nativeForegroundEvents);
  expect(dnsEvents.some(event=>event.type==='focus'&&event.trusted)).toBe(true);
  console.log('DNS native events:',JSON.stringify(dnsEvents));
});
