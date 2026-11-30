import { mcpFixture } from './mcp-fixture.mjs';
import { createServer as createDnsServer } from 'node:net';
import { createServer } from 'node:https';
import { request as upstream } from 'node:http';
import { readFileSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import * as oidc from 'openid-client';
import { admin, primary, secondary, external, rp, fixtureFetch } from './network.mjs';

const ports = {
  admin: Number(process.env.SIGNSTEAD_TEST_ADMIN_PORT ?? '17880'),
  auth: Number(process.env.SIGNSTEAD_TEST_AUTH_PORT ?? '17881'),
  tls: Number(process.env.SIGNSTEAD_TEST_TLS_PORT ?? '17443')
};
const db = new DatabaseSync(process.env.SIGNSTEAD_TEST_RP_DB);
db.exec(`
  CREATE TABLE IF NOT EXISTS accounts (id TEXT PRIMARY KEY, issuer TEXT, subject TEXT, note TEXT, UNIQUE(issuer,subject));
  CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, account TEXT REFERENCES accounts(id));
`);
const configs = new Map();
const pending = new Map();
const txtRecords = new Map();
const redeem = new Map();
const cookie = (req, name) => req.headers.cookie?.split('; ').find(pair => pair.startsWith(name + '='))?.split('=')[1];
const setCookie = (res, name, token, maxAge) => res.setHeader('Set-Cookie', `${name}=${token}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${maxAge}`);
const send = (res, status, body) => { res.writeHead(status, {'Content-Type':'application/json'}); res.end(JSON.stringify(body)); };
const redirect = (res, location) => { res.writeHead(303, {Location:location}); res.end(); };
const sessionCookie = '__Host-test-rp';
const flowCookie = '__Host-test-flow';

const appPath=process.env.SIGNSTEAD_TEST_APP;
const readiness='http://'+process.env.SIGNSTEAD_OPS_LISTEN+'/readyz';
const startApp=(hosts,versioned=false,restored=false)=>{
  const env={...process.env,SIGNSTEAD_PROJECT_HOSTS:hosts};
  if(versioned){
    delete env.SIGNSTEAD_KEK_FILE;
    env.SIGNSTEAD_KEK_DIR=process.env.SIGNSTEAD_TEST_KEK_DIR;
  }
  if(restored){
    delete env.DATABASE_URL_FILE;
    delete env.SIGNSTEAD_KEK_DIR;
    delete env.DATABASE_URL;
    env.PGHOST=process.env.SIGNSTEAD_TEST_WORK+'/restored-socket';
    env.PGPORT='5432';
    env.PGUSER='signstead';
    env.PGDATABASE='signstead_restore';
    env.SIGNSTEAD_KEK_FILE=process.env.SIGNSTEAD_TEST_WORK+'/restored-kek';
  }
  return Bun.spawn(restored?[appPath,'--pg-env','serve']:[appPath,'serve'],{env,stdout:'inherit',stderr:'inherit'});
};
let backend=startApp(process.env.SIGNSTEAD_PROJECT_HOSTS);
let restarting=false;
let stopping=false;
let stoppedForRestore=false;
process.on('SIGTERM',async()=>{
  stopping=true;
  backend.kill();
  await backend.exited;
  process.exit(0);
});

async function restartBackend({keyring=false,keepHosts=false,restored=false}={}) {
  if (restarting || stopping || (restored && !stoppedForRestore)) return false;
  restarting=true;
  try {
    backend.kill();
    await backend.exited;
    if (stopping) return false;
    // This test profile keeps primary preconfigured, drops secondary and
    // adds the existing TXT-verified external host to the operator list.
    const hosts=keyring||keepHosts||restored?process.env.SIGNSTEAD_PROJECT_HOSTS:[primary,external].map(origin=>new URL(origin).hostname).join(',');
    backend=startApp(hosts,keyring,restored);
    stoppedForRestore=false;
    for (let attempt=0;attempt<100;attempt++) {
      const live=await fetch(readiness,{signal:AbortSignal.timeout(500)}).catch(()=>null);
      if (live?.ok) return true;
      await Bun.sleep(100);
    }
    return false;
  } finally {
    restarting=false;
  }
}

async function website(req, res) {
  res.setHeader('Cache-Control','no-store');
  res.setHeader('Referrer-Policy','no-referrer');
  const url = new URL(req.url, rp);
  if (await mcpFixture(req,res,url,{send,cookie,setCookie,redirect})) return;
  if (url.pathname === '/fixture/stop-for-restore' && req.method === 'POST') {
    if (req.headers['x-fixture-admin'] !== process.env.SIGNSTEAD_TEST_FIXTURE_KEY) return send(res,403,{});
    if (restarting || stopping || stoppedForRestore) return send(res,409,{});
    restarting=true;
    try {
      backend.kill();
      await backend.exited;
      stoppedForRestore=true;
      return send(res,200,{});
    } finally {
      restarting=false;
    }
  }
  if (url.pathname === '/fixture/start-restored' && req.method === 'POST') {
    if (req.headers['x-fixture-admin'] !== process.env.SIGNSTEAD_TEST_FIXTURE_KEY) return send(res,403,{});
    return send(res,await restartBackend({restored:true})?200:503,{});
  }
  if (url.pathname === '/fixture/restart-keyring' && req.method === 'POST') {
    if (req.headers['x-fixture-admin'] !== process.env.SIGNSTEAD_TEST_FIXTURE_KEY) return send(res,403,{});
    return send(res,await restartBackend({keyring:true})?200:503,{});
  }
  if (url.pathname === '/fixture/restart' && req.method === 'POST') {
    if (req.headers['x-fixture-admin'] !== process.env.SIGNSTEAD_TEST_FIXTURE_KEY) return send(res,403,{});
    return send(res,await restartBackend({keepHosts:url.searchParams.get('keep-hosts')==='1'})?200:503,{});
  }
  if (url.pathname === '/fixture/dns' && req.method === 'POST') {
    if (req.headers['x-fixture-admin'] !== process.env.SIGNSTEAD_TEST_FIXTURE_KEY) return send(res,403,{});
    let body = '';
    for await (const chunk of req) body += chunk;
    const { name, value } = JSON.parse(body);
    if (value === null) txtRecords.delete(name);
    else txtRecords.set(name,value);
    return send(res,200,{});
  }
  if (url.pathname === '/fixture/config' && req.method === 'POST') {
    if (req.headers['x-fixture-admin'] !== process.env.SIGNSTEAD_TEST_FIXTURE_KEY) return send(res,403,{});
    let body = '';
    for await (const chunk of req) body += chunk;
    const {issuer, client, secret, method = 'client_secret_basic'} = JSON.parse(body);
    if (![primary,secondary,external].includes(issuer)) return send(res,400,{});
    const auth = method === 'client_secret_post' ? oidc.ClientSecretPost(secret) : oidc.ClientSecretBasic(secret);
    const config = await oidc.discovery(new URL(issuer), client, secret, auth,
      { [oidc.customFetch]: fixtureFetch, execute: [oidc.enableNonRepudiationChecks] });
    configs.set(issuer, config);
    return send(res,200,{});
  }
  if (url.pathname === '/fixture/tokens') {
    if (req.headers['x-fixture-admin'] !== process.env.SIGNSTEAD_TEST_FIXTURE_KEY) return send(res,403,{});
    const tokens = redeem.get(url.searchParams.get('issuer'));
    return send(res,tokens ? 200 : 404,tokens ?? {});
  }
  if (url.pathname === '/auth/login') {
    const site = url.searchParams.get('project');
    const issuer = site === 'b' ? secondary : site === 'external' ? external : primary;
    const config = configs.get(issuer);
    if (!config) return send(res,503,{});
    const state = oidc.randomState();
    const nonce = oidc.randomNonce();
    const verifier = oidc.randomPKCECodeVerifier();
    const challenge = await oidc.calculatePKCECodeChallenge(verifier);
    const flow = randomUUID();
    pending.set(flow,{state,nonce,verifier,config,issuer});
    setCookie(res,flowCookie,flow,300);
    return redirect(res,oidc.buildAuthorizationUrl(config,{
      redirect_uri:rp + '/auth/callback', response_type:'code', scope:'openid profile',
      state, nonce, code_challenge:challenge, code_challenge_method:'S256'
    }).href);
  }
  if (url.pathname === '/auth/callback') {
    const flow = cookie(req,flowCookie);
    const transaction = pending.get(flow);
    pending.delete(flow);
    if (!transaction) return send(res,400,{error:'missing browser transaction'});
    const {state,nonce,verifier,config,issuer} = transaction;
    if (url.searchParams.get('iss') !== issuer || url.searchParams.get('state') !== state) {
      return send(res,400,{error:'invalid callback issuer or state'});
    }
    if (url.searchParams.has('error')) return send(res,403,{error:url.searchParams.get('error')});
    const result = await oidc.authorizationCodeGrant(config,url,{
      expectedState:state, expectedNonce:nonce, pkceCodeVerifier:verifier, idTokenExpected:true
    });
    const claims = result.claims();
    if (claims.iss !== issuer) return send(res,400,{error:'invalid issuer'});
    redeem.set(issuer,{access:result.access_token,id:result.id_token,code:url.searchParams.get('code'),verifier});
    db.prepare("INSERT INTO accounts (id,issuer,subject,note) VALUES (?,?,?,'') ON CONFLICT(issuer,subject) DO NOTHING")
      .run(randomUUID(),claims.iss,claims.sub);
    const account = db.prepare('SELECT id FROM accounts WHERE issuer=? AND subject=?').get(claims.iss,claims.sub);
    const id = randomUUID();
    db.prepare('INSERT INTO sessions VALUES (?,?)').run(id,account.id);
    setCookie(res,sessionCookie,id,3600);
    return redirect(res,'/');
  }
  const session = cookie(req, sessionCookie);
  const account = session && db.prepare('SELECT a.* FROM sessions s JOIN accounts a ON a.id=s.account WHERE s.id=?').get(session);
  if (url.pathname === '/auth/logout' && req.method === 'POST') {
    if (session) db.prepare('DELETE FROM sessions WHERE id=?').run(session);
    setCookie(res,sessionCookie,'',0);
    return send(res,200,{});
  }
  if (url.pathname === '/note' && req.method === 'POST' && account) {
    let note = '';
    for await (const chunk of req) note += chunk;
    db.prepare('UPDATE accounts SET note=? WHERE id=?').run(note,account.id);
    return send(res,200,{});
  }
  return send(res,account ? 200 : 401,account ?? {error:'signed_out'});
}

const server = createServer({
  cert: readFileSync(process.env.SIGNSTEAD_TEST_CERT),
  key: readFileSync(process.env.SIGNSTEAD_TEST_TLS_KEY)
},(req,res) => {
  const host = req.headers.host;
  if (host !== req.socket.servername) return send(res,421,{});
  if (host === new URL(rp).hostname) {
    return void website(req,res).catch(error => {
      console.error('OIDC fixture error:',error.name,error.code ?? '', error.cause?.code ?? '',error.message);
      if (!res.headersSent) send(res,502,{error:'OIDC callback rejected'});
    });
  }
  const target = host === new URL(admin).hostname ? ports.admin : ports.auth;
  const headers = {...req.headers};
  for (const key of Object.keys(headers)) {
    if (key === 'forwarded' || key.startsWith('x-forwarded-')) delete headers[key];
  }
  const forwarded = upstream({hostname:'127.0.0.1',port:target,path:req.url,method:req.method,headers}, response => {
    res.writeHead(response.statusCode,response.headers);
    response.pipe(res);
  });
  forwarded.on('error',() => send(res,502,{}));
  req.pipe(forwarded);
});
server.listen(ports.tls,'127.0.0.1');

// Private TCP recursive-resolver fixture. The production parser receives a
// normal DNS question echo and a compressed answer owner.
createDnsServer(socket => {
  let buffered = Buffer.alloc(0);
  socket.on('error',()=>socket.destroy());
  socket.on('data',chunk => {
    buffered = Buffer.concat([buffered,chunk]);
    if (buffered.length < 2) return;
    const size = buffered.readUInt16BE(0);
    if (buffered.length < size + 2) return;
    const query = buffered.subarray(2, size + 2);
    const labels = [];
    let pos = 12;
    while (pos < query.length && query[pos] !== 0) {
      const end = pos + query[pos] + 1;
      labels.push(query.subarray(pos+1,end).toString());
      pos = end;
    }
    const value = txtRecords.get(labels.join('.'));
    const header = Buffer.from(query.subarray(0,12));
    header.writeUInt16BE(0x8180,2);
    header.writeUInt16BE(value ? 1 : 0,6);
    const answer = value ? Buffer.concat([
      Buffer.from([0xc0,12,0,16,0,1,0,0,0,0,0,Buffer.byteLength(value)+1,Buffer.byteLength(value)]),
      Buffer.from(value),
    ]) : Buffer.alloc(0);
    const response = Buffer.concat([header,query.subarray(12,pos+5),answer]);
    const length = Buffer.alloc(2);
    length.writeUInt16BE(response.length);
    socket.end(Buffer.concat([length,response]));
  });
}).listen(Number(process.env.SIGNSTEAD_TEST_DNS_PORT ?? 17553),'127.0.0.1');
