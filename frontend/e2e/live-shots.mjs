import {expect} from '@playwright/test';
import {mkdir} from 'node:fs/promises';
import {join} from 'node:path';

export function liveShots(directory) {
  const pageErrors=[];
  const consoleErrors=[];
  function observe(page) {
    page.on('pageerror',error=>pageErrors.push(error.message));
    page.on('console',message=>{
      if (message.type()!=='error') return;
      // Chromium separately reports expected HTTP denials as resource errors.
      if (!/^Failed to load resource: the server responded with a status of 4\d\d/.test(message.text())) {
        consoleErrors.push(message.text());
      }
    });
  }
  const shot=directory && (async (page,name,{sidebar=false,target}={})=>{
    await mkdir(directory,{recursive:true});
    const original=page.viewportSize();
    await page.bringToFront();
    for (const [layout,width,height] of [['desktop',1440,900],['mobile',390,844]]) {
      await page.setViewportSize({width,height});
      await page.evaluate(async()=>{
        await document.fonts.ready;
        window.scrollTo(0,0);
      });
      const dialog=page.getByRole('dialog').first();
      if (await dialog.isVisible()) await dialog.evaluate(element=>{element.scrollTop=0;});
      if (target) await target.scrollIntoViewIfNeeded();
      await page.screenshot({path:join(directory,`${name}-${layout}.png`),animations:'disabled'});
      if (sidebar && layout==='mobile') {
        const open=page.getByRole('button',{name:/Open navigation|打开导航/});
        await open.click();
        await page.screenshot({path:join(directory,`${name}-sidebar-mobile.png`),animations:'disabled'});
        await page.getByRole('button',{name:/Close navigation|关闭导航/}).click();
      }
    }
    if (original) await page.setViewportSize(original);
  });
  return {observe,shot,check() {
    expect(pageErrors,'pageerror').toEqual([]);
    expect(consoleErrors,'application console.error').toEqual([]);
  }};
}
