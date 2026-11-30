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
