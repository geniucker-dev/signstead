import { randomBytes, randomUUID, createHash } from 'node:crypto';
import { primary, secondary, rp, fixtureFetch } from './network.mjs';

export const resourceURI=rp+'/mcp';
export const rootResourceURI=rp;
export const otherResourceURI=rp+'/other-mcp';
export const clientCallback=rp+'/mcp-client/callback';
export const metadataPath='/.well-known/oauth-protected-resource';
const version='2025-11-25';

const read='sample.read';
const summary='sample.summary';
const tools=[
  {name:'read_sample',description:'Read one synthetic sample',inputSchema:{
    type:'object',properties:{sample_id:{type:'string'}},required:['sample_id'],additionalProperties:false},
    annotations:{readOnlyHint:true}},
  {name:'summarize_sample',description:'Summarize one synthetic sample',inputSchema:{
    type:'object',properties:{sample_id:{type:'string'}},required:['sample_id'],additionalProperties:false},
    annotations:{readOnlyHint:true}},
];
const authorities=new Map();
const clients=new Map();
const requests=new Map();
const sessions=new Map();
const sessionCookie='__Host-fixture-mcp';
const flowCookie='__Host-fixture-mcp-flow';
const basic=(id,secret)=>'Basic '+Buffer.from(id+':'+secret).toString('base64');
let introspectionAvailable=true;
let introspectionCase='normal';
let toolExecutions=0;
const cases={
  normal:claim=>claim,
  active_string:claim=>({...claim,active:'true'}),
  scope_array:claim=>({...claim,scope:[read]}),
  issuer_missing:claim=>({...claim,iss:undefined}),
  issuer_array:claim=>({...claim,iss:[claim.iss]}),
  subject_number:claim=>({...claim,sub:1}),
  client_boolean:claim=>({...claim,client_id:true}),
  expiry_string:claim=>({...claim,exp:String(claim.exp)}),
  expiry_fraction:claim=>({...claim,exp:claim.exp+0.5}),
  bad_audience:claim=>({...claim,aud:'not a URI'}),
  token_type_object:claim=>({...claim,token_type:{name:'Bearer'}}),
  inactive:()=>({active:false}),
  insufficient:claim=>({...claim,scope:summary}),
  array:()=>[true],
  null:()=>null,
  malformed_json:()=>JSON.parse('{'),
};
const uuid=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;
const scopeSyntax=/^[A-Za-z0-9.:_-]{1,64}( [A-Za-z0-9.:_-]{1,64})*$/;

function urlIsHttps(value,originOnly=false) {
  if(typeof value!=='string')return false;
  try {
    const url=new URL(value);
    return url.protocol==='https:'&&!url.username&&!url.password&&!url.hash&&(originOnly?url.origin:url.href)===value;
  } catch {
    return false;
  }
}

function parseClaim(body) {
  if(!body||typeof body!=='object'||Array.isArray(body))return null;
  if(body.active===false)return {active:false};
  if(body.active!==true||!urlIsHttps(body.iss,true)||(!urlIsHttps(body.aud)&&!urlIsHttps(body.aud,true))
    ||typeof body.sub!=='string'||!uuid.test(body.sub)
    ||typeof body.client_id!=='string'||!uuid.test(body.client_id)
    ||typeof body.token_type!=='string'||body.token_type.toLowerCase()!=='bearer'
    ||!Number.isSafeInteger(body.exp)||body.exp<=0
    ||typeof body.scope!=='string'||!scopeSyntax.test(body.scope))return null;
  return body;
}

function alternateResource(uri) {
  if(uri===rootResourceURI)return uri+'/';
  return uri===otherResourceURI?resourceURI:otherResourceURI;
}

function authHeader(config) {
  if(config.token_auth_method!=='client_secret_basic') throw new Error('Unsupported registered authentication method');
  return {authorization:basic(config.clientID,config.clientSecret)};
}

function bearerDiscovery(headers) {
  const challenge=headers.get('www-authenticate');
  if(!challenge?.startsWith('Bearer '))return null;
  const parameters=new Map();
  for(const [,key,value] of challenge.slice(7).matchAll(/([a-z_]+)="([^"]*)"/g)){
    if(parameters.has(key))return null;
    parameters.set(key,value);
  }
  const metadata=parameters.get('resource_metadata');
  const minimum=parameters.get('scope');
  if(![rp+metadataPath,rp+metadataPath+'/mcp',rp+metadataPath+'/other-mcp'].includes(metadata)||!scopeSyntax.test(minimum??'')){
    return null;
  }
  return {metadata,minimum};
}

async function readJson(req) {
  let data='';
  for await (const chunk of req) {
    data+=chunk;
    if (data.length>8192) throw new Error('Fixture body too large');
  }
  return JSON.parse(data);
}

async function attest(config,access) {
  if (!introspectionAvailable) return null;
  const result=await fixtureFetch(config.issuer+'/oauth/introspect',{
    method:'POST',headers:{authorization:basic(config.resourceID,config.resourceSecret)},
    body:new URLSearchParams({token:access,token_type_hint:'access_token'}),signal:AbortSignal.timeout(1500),
  });
  if (!result.ok) return null;
  const body=await result.json();
  return parseClaim(cases[introspectionCase](body));
}

export async function mcpFixture(req,res,url,{send,cookie,setCookie,redirect}) {
  const path=url.pathname;
  const respond=(status,data)=>{send(res,status,data);return true;};
  const command=req.headers['x-fixture-admin']===process.env.SIGNSTEAD_TEST_FIXTURE_KEY;
  if (path==='/fixture/mcp/config' && req.method==='POST') {
    if (!command) return respond(403,{});
    const config=await readJson(req);
    if (!(([resourceURI,rootResourceURI].includes(config.uri) && config.issuer===primary) ||
      (config.uri===otherResourceURI && config.issuer===secondary))) return respond(400,{});
    if (config.clientID) {
      if(config.token_auth_method!=='client_secret_basic')return respond(400,{});
      clients.set(config.slot??'default',config);
    }
    if (config.resourceID) authorities.set(config.uri,config);
    return respond(204,undefined);
  }
  if(path==='/fixture/mcp/introspection'){
    if(!command)return respond(403,{});
    if(req.method==='POST'){
      const input=await readJson(req);
      if(!Object.hasOwn(cases,input.case))return respond(400,{});
      introspectionCase=input.case;
    } else if(req.method!=='GET'){
      return respond(405,{});
    }
    return respond(200,{executions:toolExecutions});
  }
  if(path==='/fixture/mcp/online'&&req.method==='POST'){
    if(!command)return respond(403,{});
    const input=await readJson(req);
    introspectionAvailable=input.online===true;
    return respond(204,undefined);
  }
  if(path===metadataPath||path===metadataPath+'/mcp'||path===metadataPath+'/other-mcp'){
    const uri=rp+path.slice(metadataPath.length);
    const config=authorities.get(uri);
    if(!config)return respond(404,{});
    return respond(200,{resource:uri,authorization_servers:[config.issuer],scopes_supported:[read,summary],
      bearer_methods_supported:['header']});
  }
  const rootCall=path==='/'&&req.method==='POST'&&authorities.has(rootResourceURI);
  if(rootCall||path==='/mcp'||path==='/other-mcp'){
    const config=authorities.get(rootCall?rootResourceURI:rp+path);
    if(!config)return respond(404,{});
    if(req.method!=='POST'){
      res.setHeader('Allow','POST');
      return respond(405,{});
    }
    const call=await readJson(req);
    const operation=call.method==='tools/call'?(call.params?.name==='summarize_sample'?summary:read):null;
    const challenge=(status,error)=>{
      const reason=error?', error="'+error+'"':'';
      res.setHeader('WWW-Authenticate',`Bearer resource_metadata="${rp+metadataPath+(rootCall?'':path)}", scope="${operation??read}"${reason}`);
      return respond(status,{error:error??'authentication_required'});
    };
    const access=/^Bearer (\S+)$/i.exec(req.headers.authorization??'')?.[1];
    if(!access)return challenge(401);
    const claim=await attest(config,access).catch(()=>null);
    if(!claim)return respond(503,{error:'introspection_unavailable'});
    if(!claim.active||claim.iss!==config.issuer||claim.aud!==config.uri
      ||claim.exp<=Date.now()/1000) return challenge(401,'invalid_token');
    const granted=new Set(claim.scope.split(' '));
    if(operation&&!granted.has(operation))return challenge(403,'insufficient_scope');
    const result=value=>respond(200,{jsonrpc:'2.0',id:call.id,result:value});
    if(call.method==='initialize'){
      return result({protocolVersion:version,capabilities:{tools:{}},serverInfo:{name:'Synthetic sample resource',version:'1.0.0'}});
    }
    if(call.method==='notifications/initialized')return respond(202,undefined);
    if(call.method==='tools/list')return result({tools:tools.filter((_,i)=>granted.has(i===0?read:summary))});
    if(call.method!=='tools/call'||!tools.some(tool=>tool.name===call.params?.name)){
      return respond(200,{jsonrpc:'2.0',id:call.id,error:{code:-32601,message:'Unknown method or tool'}});
    }
    if(claim.sub!==config.owner||call.params?.arguments?.sample_id!=='synthetic-1'){
      return result({isError:true,content:[{type:'text',text:'Sample unavailable for this account'}]});
    }
    toolExecutions++;
    const sample=call.params.name==='read_sample'?{sample_id:'synthetic-1',probability:0.42}:{sample_id:'synthetic-1',summary:'Synthetic sample'};
    return result({content:[{type:'text',text:JSON.stringify(sample)}],structuredContent:sample});
  }
  if(path==='/mcp-client/connect'){
    const config=clients.get(url.searchParams.get('client')??'default');
    if(!config)return respond(503,{});
    const resourceURI=config.uri;
    const tool=url.searchParams.get('tool')==='summary'?'summarize_sample':'read_sample';
    const unauthorized=await fixtureFetch(resourceURI,{method:'POST',body:JSON.stringify({
      jsonrpc:'2.0',id:1,method:'tools/call',params:{name:tool}})});
    const challenge=bearerDiscovery(unauthorized.headers);
    if(unauthorized.status!==401||!challenge)return respond(502,{error:'expected_bearer_challenge'});
    const infoResponse=await fixtureFetch(challenge.metadata);
    if(!infoResponse.ok)return respond(502,{error:'resource_metadata_unavailable'});
    const resource=await infoResponse.json();
    const [issuer]=Array.isArray(resource.authorization_servers)?resource.authorization_servers:[];
    if(resource.resource!==resourceURI||issuer!==config.issuer||![primary,secondary].includes(issuer)
      ||resource.authorization_servers.length!==1||!Array.isArray(resource.scopes_supported)
      ||!challenge.minimum.split(' ').every(scope=>resource.scopes_supported.includes(scope))){
      return respond(502,{error:'unexpected_protected_resource_metadata'});
    }
    const scope=url.searchParams.get('scope')??challenge.minimum;
    if(![read,summary,read+' '+summary].includes(scope))return respond(400,{});
    const info=await (await fixtureFetch(new URL('/.well-known/oauth-authorization-server',issuer))).json();
    if(info.issuer!==issuer||info.authorization_endpoint!==issuer+'/oauth/authorize'||info.token_endpoint!==issuer+'/oauth/token'
      ||info.revocation_endpoint!==issuer+'/oauth/revoke'
      ||!info.token_endpoint_auth_methods_supported?.includes(config.token_auth_method)
      ||!info.code_challenge_methods_supported?.includes('S256')||!info.authorization_response_iss_parameter_supported) return respond(502,{});
    const state=randomBytes(32).toString('base64url');
    const verifier=randomBytes(32).toString('base64url');
    const id=randomUUID();
    const offline=url.searchParams.get('offline')==='1';
    requests.set(id,{state,verifier,scope,offline,config,metadata:info,expires:Date.now()+300000});
    setCookie(res,flowCookie,id,300);
    const authorize=new URL(info.authorization_endpoint);
    authorize.search=new URLSearchParams({client_id:config.clientID,redirect_uri:clientCallback,response_type:'code',
      resource:resourceURI,scope:offline?scope+' offline_access':scope,state,code_challenge_method:'S256',code_challenge:createHash('sha256').update(verifier).digest('base64url')}).toString();
    redirect(res,authorize.href);
    return true;
  }
  if(path==='/mcp-client/callback'){
    const id=cookie(req,flowCookie);
    const flow=requests.get(id);
    requests.delete(id);
    if(!flow||flow.expires<Date.now()||url.searchParams.get('state')!==flow.state||url.searchParams.get('iss')!==flow.metadata.issuer){
      return respond(400,{error:'invalid_callback'});
    }
    const error=url.searchParams.get('error');
    if(error)return respond(403,{error});
    const code=url.searchParams.get('code');
    if(!code)return respond(400,{error:'missing_code'});
    const {metadata,config,verifier,scope,offline}=flow;
    const resourceURI=config.uri;
    const exchangeCode=overrides=>fixtureFetch(metadata.token_endpoint,{
      method:'POST',headers:authHeader(config),
      body:new URLSearchParams({grant_type:'authorization_code',redirect_uri:clientCallback,code,
        code_verifier:verifier,resource:resourceURI,...overrides}),
    });
    const elsewhere=alternateResource(resourceURI);
    const wrongResource=await exchangeCode({resource:elsewhere});
    const wrongProof=await exchangeCode({code_verifier:'x'.repeat(43)});
    const wrongCallback=await exchangeCode({redirect_uri:clientCallback+'?different=1'});
    if((await wrongResource.json()).error!=='invalid_target'||(await wrongProof.json()).error!=='invalid_grant'
      ||(await wrongCallback.json()).error!=='invalid_grant') return respond(502,{error:'exchange_binding_check_failed'});
    const wrongMethod=await fixtureFetch(metadata.token_endpoint,{
      method:'POST',body:new URLSearchParams({grant_type:'authorization_code',redirect_uri:clientCallback,code,
        code_verifier:verifier,resource:resourceURI,client_id:config.clientID,client_secret:config.clientSecret}),
    });
    if(wrongMethod.status!==401||(await wrongMethod.json()).error!=='invalid_client'){
      return respond(502,{error:'registered_authentication_method_not_enforced'});
    }
    const exchange=await exchangeCode(offline?{client_id:config.clientID}:{});
    const result=await exchange.json();
    if(!exchange.ok||result.token_type!=='Bearer'||result.scope!==scope||!result.access_token||result.id_token||(!offline&&result.refresh_token)){
      return respond(502,{error:'exchange_failed'});
    }
    if((await (await exchangeCode({})).json()).error!=='invalid_grant'){
      return respond(502,{error:'authorization_code_was_not_consumed'});
    }
    const session=randomUUID();
    sessions.set(session,{access:result.access_token,refresh:result.refresh_token,config,metadata});
    setCookie(res,sessionCookie,session,3600);
    redirect(res,'/mcp-client');
    return true;
  }
  const session=sessions.get(cookie(req,sessionCookie));
  if(path==='/mcp-client')return respond(200,{connected:Boolean(session),offline:Boolean(session?.refresh)});
  if(path==='/mcp-client/refresh'&&req.method==='POST'){
    if(!session?.refresh)return respond(400,{error:'no_refresh_token'});
    const mode=url.searchParams.get('mode');
    const config=mode==='wrong-client'?clients.get('independent'):session.config;
    const using=mode==='previous'?session.previous:session.refresh;
    const exchange=async()=>{
      const fields={grant_type:'refresh_token',refresh_token:using,
        resource:mode==='wrong-resource'?alternateResource(session.config.uri):session.config.uri};
      if(mode==='matching-client-id') fields.client_id=config.clientID;
      if(mode==='different-client-id') fields.client_id=clients.get('independent').clientID;
      const narrowed=url.searchParams.get('scope');
      if(narrowed) fields.scope=narrowed;
      const response=await fixtureFetch(session.metadata.token_endpoint,{
        method:'POST',headers:authHeader(config),
        body:new URLSearchParams(fields),
      });
      const result=await response.json();
      if(response.ok){
        if(!result.refresh_token||result.refresh_token===using||!result.access_token||result.id_token){
          return {status:502,error:'invalid_rotation_response'};
        }
        session.previous=using;
        session.refresh=result.refresh_token;
        session.access=result.access_token;
      }
      return {status:response.status,error:result.error,scope:result.scope,expires_in:result.expires_in};
    };
    if(mode==='race')return respond(200,await Promise.all([exchange(),exchange()]));
    const outcome=await exchange();
    return respond(outcome.status,outcome);
  }
  if(path==='/mcp-client/revoke'&&req.method==='POST'){
    if(!session)return respond(401,{});
    const type=url.searchParams.get('type')==='refresh'?'refresh_token':'access_token';
    const result=await fixtureFetch(session.metadata.revocation_endpoint,{
      method:'POST',headers:authHeader(session.config),
      body:new URLSearchParams({token:type==='refresh_token'?session.refresh:session.access,token_type_hint:type}),
    });
    return respond(result.status,{});
  }
  if(path==='/mcp-client/userinfo'){
    const access=session?.access;
    return respond((await fixtureFetch((session?.metadata.issuer??primary)+'/oauth/userinfo',{headers:{authorization:'Bearer '+access}})).status,{});
  }
  if(path==='/mcp-client/call'){
    const access=session?.access;
    const headers={accept:'application/json, text/event-stream','content-type':'application/json'};
    if(access)headers.authorization='Bearer '+access;
    const current=session?.config.uri??resourceURI;
    const resource=url.searchParams.get('target')==='other'?(current===otherResourceURI?resourceURI:otherResourceURI):current;
    const name=url.searchParams.get('tool')==='summary'?'summarize_sample':'read_sample';
    const invoke=()=>fixtureFetch(resource,{method:'POST',headers,body:JSON.stringify({jsonrpc:'2.0',id:2,method:'tools/call',
      params:{name,arguments:{sample_id:url.searchParams.get('object')??'synthetic-1'}}})});
    if(url.searchParams.get('direct')==='1'){
      const result=await invoke();
      const authentication=result.headers.get('www-authenticate');
      if(authentication)res.setHeader('WWW-Authenticate',authentication);
      return respond(result.status,await result.json());
    }
    const initialize=await fixtureFetch(resource,{method:'POST',headers,
      body:JSON.stringify({jsonrpc:'2.0',id:1,method:'initialize',params:{protocolVersion:version,capabilities:{},
        clientInfo:{name:'Local MCP client',version:'1.0.0'}}})});
    if(!initialize.ok){
      const challenge=initialize.headers.get('www-authenticate');
      if(challenge)res.setHeader('WWW-Authenticate',challenge);
      return respond(initialize.status,await initialize.json());
    }
    const negotiated=(await initialize.json()).result.protocolVersion;
    if(negotiated!==version)return respond(502,{error:'unexpected_protocol_version'});
    headers['mcp-protocol-version']=negotiated;
    const notified=await fixtureFetch(resource,{method:'POST',headers,
      body:JSON.stringify({jsonrpc:'2.0',method:'notifications/initialized'})});
    if(notified.status!==202)return respond(502,{error:'initialize_notification_failed'});
    const result=await invoke();
    const authentication=result.headers.get('www-authenticate');
    if(authentication)res.setHeader('WWW-Authenticate',authentication);
    return respond(result.status,await result.json());
  }
  return false;
}
