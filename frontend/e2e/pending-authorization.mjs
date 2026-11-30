import {expect} from '@playwright/test';
import {fixtureFetch} from './network.mjs';

const nativeFocus = process.env.SIGNSTEAD_TEST_NATIVE_FOCUS === '1';

export async function backgroundAuthorization(page, other) {
  await other.bringToFront();
  if (!nativeFocus) {
    // The cached headless shell keeps both pages visible. Model a window blur.
    expect(await page.evaluate(()=>document.hidden)).toBe(false);
    await page.evaluate(()=>window.dispatchEvent(new FocusEvent('blur')));
  }
}

export async function foregroundAuthorization(page) {
  await page.bringToFront();
  if (!nativeFocus) await page.evaluate(()=>window.dispatchEvent(new FocusEvent('focus')));
}

export async function holdAuthorizationRead(page, endpoint) {
  const captured = Promise.withResolvers();
  const gate = Promise.withResolvers();
  const sent = Promise.withResolvers();
  await page.route(url=>url.pathname===endpoint, async route=>{
    try {
      const response = await fixtureFetch(route.request().url(),{headers:await route.request().allHeaders()});
      const body = await response.json();
      captured.resolve(body);
      const replacement = await gate.promise;
      await route.fulfill(replacement ?? {status:response.status,json:body});
      sent.resolve();
    } catch (error) {
      captured.reject(error);
      sent.reject(error);
    }
  },{times:1});
  return {
    captured:captured.promise,
    async release(replacement) {
      gate.resolve(replacement);
      await sent.promise;
    },
  };
}

export async function mountWithoutFocus(page, pathname) {
  await page.addInitScript(pathname=>{
    if (location.pathname!==pathname || sessionStorage.getItem('fixture-unfocused')) return;
    sessionStorage.setItem('fixture-unfocused','1');
    Object.defineProperty(document,'hasFocus',{value:()=>false,configurable:true});
  },pathname);
}

export async function restoreVisibilityWithoutFocus(page) {
  await page.evaluate(async()=>{
    Object.defineProperty(document,'hasFocus',{value:()=>false,configurable:true});
    Object.defineProperty(document,'hidden',{value:true,configurable:true});
    document.dispatchEvent(new Event('visibilitychange'));
    delete document.hidden;
    document.dispatchEvent(new Event('visibilitychange'));
    await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));
  });
}

export async function firstAuthorizationFocus(page) {
  await page.bringToFront();
  await page.evaluate(()=>{
    delete document.hasFocus;
    window.dispatchEvent(new FocusEvent('focus'));
  });
}
