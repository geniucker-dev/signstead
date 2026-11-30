import { readFileSync } from 'node:fs';
import { request } from 'node:https';

export const admin = 'https://admin.signstead.test';
export const primary = 'https://login-a.signstead.test';
export const secondary = 'https://login-b.signstead.test';
export const external = 'https://login.independent.test';
export const externalAlternate = 'https://signin.research.test';
export const rp = 'https://website.signstead.test';

const port = Number(process.env.SIGNSTEAD_TEST_TLS_PORT ?? '17443');
const fixtureOrigins = new Set([admin, primary, secondary, external, externalAlternate, rp]);
const ca = readFileSync(process.env.SIGNSTEAD_TEST_CERT);

export async function fixtureFetch(input, options = {}) {
  const url = new URL(input);
  if (!fixtureOrigins.has(url.origin) || url.username || url.password) {
    throw new Error('Unexpected fixture origin');
  }
  const headers = new Headers(options.headers);
  headers.set('Host', url.host);
  let body = options.body;
  if (body instanceof URLSearchParams) {
    if (!headers.has('content-type')) {
      headers.set('content-type', 'application/x-www-form-urlencoded;charset=UTF-8');
    }
    body = body.toString();
  }
  if (body != null) {
    headers.set('content-length', String(Buffer.byteLength(body)));
  }

  // The socket stays local while TLS and HTTP use the issuer's hostname.
  return new Promise((resolve, reject) => {
    const outgoing = request({
      hostname: '127.0.0.1',
      port,
      servername: url.hostname,
      ca,
      rejectUnauthorized: true,
      // The fixture can close idle connections while a slow CLI operation runs.
      agent: false,
      method: options.method ?? 'GET',
      path: url.pathname + url.search,
      headers: Object.fromEntries(headers),
      signal: options.signal,
    }, response => {
      const chunks = [];
      response.on('data', chunk => chunks.push(chunk));
      response.on('error', reject);
      response.on('end', () => {
        const status = response.statusCode;
        const responseHeaders = new Headers();
        for (let i = 0; i < response.rawHeaders.length; i += 2) {
          responseHeaders.append(response.rawHeaders[i], response.rawHeaders[i + 1]);
        }
        if (options.redirect === 'error' && status >= 300 && status < 400 && responseHeaders.has('location')) {
          reject(new Error('Unexpected fixture redirect'));
          return;
        }
        const hasBody = options.method !== 'HEAD' && ![204, 205, 304].includes(status);
        resolve(new Response(hasBody ? Buffer.concat(chunks) : null, {status, headers: responseHeaders}));
      });
    });
    outgoing.on('error', reject);
    outgoing.end(body);
  });
}
