import {expect} from '@playwright/test';
import {fixtureFetch} from './network.mjs';

export async function holdConsoleCall(page,path,method='GET') {
  const captured=Promise.withResolvers();
  const gate=Promise.withResolvers();
  const sent=Promise.withResolvers();
  let holding=false;
  const match=url=>url.pathname===path;
  const handler=async route=>{
    const request=route.request();
    if (holding || request.method()!==method) return route.fallback();
    holding=true;
    try {
      const response=await fixtureFetch(request.url(),{
        method,headers:await request.allHeaders(),body:request.postData()??undefined
      });
      const body=await response.text();
      captured.resolve({status:response.status,body:body ? JSON.parse(body) : null});
      await gate.promise;
      await route.fulfill({status:response.status,contentType:'application/json',body});
      sent.resolve();
    } catch (error) {
      captured.reject(error);
      sent.reject(error);
    }
  };
  await page.route(match,handler);
  return {captured:captured.promise, async release() {
    gate.resolve();
    await sent.promise;
    await page.unroute(match,handler);
    await paint(page);
  }};
}

export async function paint(page) {
  await page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));
}

export async function observeCredential(page, label) {
  await page.evaluate(label=>{
    const selector='input[aria-label="'+label+'"]';
    const appearances=[];
    const observer=new MutationObserver(records=>{
      for (const record of records) for (const element of record.addedNodes) {
        if (element instanceof Element && (element.matches(selector) || element.querySelector(selector))) appearances.push(true);
      }
    });
    observer.observe(document.body,{childList:true,subtree:true});
    window.deliveryAppearances=appearances;
  },label);
  return async()=>expect(await page.evaluate(()=>window.deliveryAppearances)).toEqual([]);
}

export function simulatedFocus(page) {
  return page.evaluate(()=>window.dispatchEvent(new FocusEvent('focus')));
}

export async function hideUnfocusedWindow(page) {
  await page.evaluate(()=>Object.defineProperty(document,'hasFocus',{
    configurable:true, value:()=>false
  }));
  await simulatedVisibility(page,true);
}

export async function focusAndVerifyDelivery(page,statusPath,label,original,sawNoValue) {
  const current=await holdConsoleCall(page,statusPath);
  await page.evaluate(()=>{
    delete document.hasFocus;
    window.dispatchEvent(new FocusEvent('focus'));
  });
  expect((await current.captured).status).toBe(200);
  await sawNoValue();
  await current.release();
  await expect(page.getByRole('dialog').getByLabel(label)).toHaveValue(original);
}

export function simulatedVisibility(page, hidden) {
  return page.evaluate(hidden=>{
    if (hidden) Object.defineProperty(document,'hidden',{value:true,configurable:true});
    else delete document.hidden;
    document.dispatchEvent(new Event('visibilitychange'));
  },hidden);
}
