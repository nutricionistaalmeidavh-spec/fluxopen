// GitHub App integration: no personal tokens or source contents stored.
const enc=new TextEncoder();
const hex=x=>Array.from(new Uint8Array(x),v=>v.toString(16).padStart(2,"0")).join("");
const b64=x=>btoa(String.fromCharCode(...new Uint8Array(x))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
const sec=()=>Math.floor(Date.now()/1000);
class ErrorHTTP extends Error{constructor(status,message){super(message);this.status=status;}}
const fail=(status,message)=>{throw new ErrorHTTP(status,message)};
const db=(env,q,...args)=>env.DB.prepare(q).bind(...args);
const json=(x,status=200)=>new Response(JSON.stringify(x),{status,headers:{"Content-Type":"application/json","Cache-Control":"no-store"}});
function ct(a,b){if(a.length!==b.length)return false;let v=0;for(let i=0;i<a.length;i++)v|=a.charCodeAt(i)^b.charCodeAt(i);return v===0;}
async function boundedBody(req,max=262144){
 if(Number(req.headers.get("content-length")||0)>max)fail(413,"Payload grande");
 const reader=req.body?.getReader();if(!reader)fail(400,"Payload ausente");
 const result=[];let n=0;while(true){const {value,done}=await reader.read();if(done)break;n+=value.byteLength;if(n>max){await reader.cancel();fail(413,"Payload grande");}result.push(value);}
 const data=new Uint8Array(n);let pos=0;for(const part of result){data.set(part,pos);pos+=part.byteLength;}return data;
}
async function jwt(env){
 if(!/^\d+$/.test(env.SAAS_GH_APP_ID||"")||!env.SAAS_GH_PRIVATE_KEY)fail(503,"GitHub App não configurado");
 const pem=env.SAAS_GH_PRIVATE_KEY.trim();
 if(!pem.startsWith("-----BEGIN PRIVATE KEY-----"))fail(503,"Configure a chave PKCS#8");
 const der=Uint8Array.from(atob(pem.replace(/-----BEGIN PRIVATE KEY-----|-----END PRIVATE KEY-----|\s/g,"")),x=>x.charCodeAt(0));
 const key=await crypto.subtle.importKey("pkcs8",der,{name:"RSASSA-PKCS1-v1_5",hash:"SHA-256"},false,["sign"]);
 const message=b64(enc.encode(JSON.stringify({alg:"RS256",typ:"JWT"})))+"."+b64(enc.encode(JSON.stringify({iat:sec()-60,exp:sec()+480,iss:env.SAAS_GH_APP_ID})));
 return message+"."+b64(await crypto.subtle.sign("RSASSA-PKCS1-v1_5",key,enc.encode(message)));
}
async function github(path,token,options={}){
 const r=await fetch("https://api.github.com"+path,{...options,redirect:"manual",headers:{"Authorization":"Bearer "+token,"Accept":"application/vnd.github+json","User-Agent":"FluxOpen-App","X-GitHub-Api-Version":"2022-11-28","Content-Type":"application/json"}});
 if(!r.ok)fail(502,"GitHub retornou HTTP "+r.status);return r.json();
}
export async function connectRepository(req,env,adminAuth){
 await adminAuth(req,env,true);
 if(req.headers.get("origin")!==new URL(req.url).origin)fail(403,"Origem inválida");
 let data;try{data=JSON.parse(new TextDecoder().decode(await boundedBody(req,8192)))}catch(e){if(e.status)throw e;fail(400,"JSON inválido")}
 if(!data||!Number.isSafeInteger(data.installationId)||data.installationId<1||!Number.isSafeInteger(data.repositoryId)||data.repositoryId<1||!/^[a-f0-9-]{36}$/.test(data.workspaceId||"")||!/^[a-f0-9-]{36}$/.test(data.projectId||""))fail(422,"Identificadores inválidos");
 if(!await db(env,"SELECT id FROM saas_projects WHERE workspace_id=? AND id=?",data.workspaceId,data.projectId).first())fail(404,"Projeto não encontrado");
 return json(await linkRepository(env,data),201);
}
async function linkRepository(env,data){
 const appToken=await jwt(env);
 // Request a token for this repository only. GitHub rejects repositories outside the installation.
 const issued=await github("/app/installations/"+data.installationId+"/access_tokens",appToken,{method:"POST",body:JSON.stringify({repository_ids:[data.repositoryId],permissions:{metadata:"read"}})});
 if(typeof issued.token!=="string")fail(502,"Token de instalação ausente");
 const repository=await github("/repositories/"+data.repositoryId,issued.token);
 if(repository.id!==data.repositoryId||typeof repository.full_name!=="string"||typeof repository.default_branch!=="string")fail(502,"Metadados incompatíveis");
 const result=await db(env,"INSERT INTO saas_github_connections(workspace_id,project_id,installation_id,repository_id,full_name,default_branch,connected) VALUES (?,?,?,?,?,?,?) ON CONFLICT DO NOTHING",data.workspaceId,data.projectId,data.installationId,data.repositoryId,repository.full_name,repository.default_branch,sec()).run();
 if(!result.meta.changes&&!await db(env,"SELECT 1 AS linked FROM saas_github_connections WHERE workspace_id=? AND project_id=? AND installation_id=? AND repository_id=?",data.workspaceId,data.projectId,data.installationId,data.repositoryId).first())fail(409,"Repositório indisponível para este projeto");
 return {repositoryId:repository.id,fullName:repository.full_name,defaultBranch:repository.default_branch};
}
/** One-hour access to read this repository only. GitHub answers 422 while the app has no permission to read code. */
export async function repositoryAccess(env,{installation_id,repository_id}){
 const r=await fetch("https://api.github.com/app/installations/"+installation_id+"/access_tokens",{method:"POST",redirect:"manual",headers:{Authorization:"Bearer "+await jwt(env),Accept:"application/vnd.github+json","User-Agent":"FluxOpen-App","X-GitHub-Api-Version":"2022-11-28","Content-Type":"application/json"},body:JSON.stringify({repository_ids:[repository_id],permissions:{contents:"read",metadata:"read"}})});
 if(r.status===404)fail(409,"A Blindora não está mais instalada neste repositório. Conecte o GitHub de novo");
 if([403,422].includes(r.status))fail(409,"Falta liberar a leitura do código. No GitHub, abra Settings, Applications, Blindora e aceite a nova permissão");
 if(!r.ok)fail(502,"O GitHub não respondeu como esperado. Tente de novo em alguns minutos");
 const {token}=await r.json();
 if(typeof token!=="string"||!token)fail(502,"Token de instalação ausente");
 const repository=await github("/repositories/"+repository_id,token);
 if(repository.id!==repository_id||typeof repository.full_name!=="string")fail(502,"Metadados incompatíveis");
 return {token,fullName:repository.full_name};
}
const nonce=()=>b64(crypto.getRandomValues(new Uint8Array(32)));
const validNonce=value=>typeof value==="string"&&/^[\w-]{43}$/.test(value);

export async function ownerGithub(env,user,data,action,projectId){
 const clientId=env.SAAS_GH_CLIENT_ID,clientSecret=env.SAAS_GH_CLIENT_SECRET;
 const callback=env.SAAS_GH_CALLBACK_URL;
 if(!clientId||!clientSecret||!env.SAAS_GH_PRIVATE_KEY||!callback)fail(503,"Conexão GitHub indisponível");
 const session=user.csrf;
 if(action==="start"){
  const state=nonce(),verifier=nonce();
  const challenge=b64(await crypto.subtle.digest("SHA-256",enc.encode(verifier)));
  await db(env,"DELETE FROM saas_github_oauth WHERE expires<=? OR session_id=?",sec(),session).run();
  await db(env,"INSERT INTO saas_github_oauth(state,session_id,workspace_id,project_id,verifier,expires) VALUES (?,?,?,?,?,?)",state,session,user.workspace_id,projectId,verifier,sec()+600).run();
  const authorize=new URL("https://github.com/login/oauth/authorize");
  authorize.search=new URLSearchParams({client_id:clientId,redirect_uri:callback,state,code_challenge:challenge,code_challenge_method:"S256"});
  return {url:authorize.href};
 }
 if(!validNonce(data.state))fail(422,"Autorização inválida");
 const flow=await db(env,"SELECT project_id,verifier,repositories FROM saas_github_oauth WHERE state=? AND session_id=? AND workspace_id=? AND expires>?",data.state,session,user.workspace_id,sec()).first();
 if(!flow)fail(403,"Autorização expirada ou pertencente a outra sessão");
 if(action==="finish"){
  if(!flow.verifier||typeof data.code!=="string"||data.code.length>256||!data.code)fail(422,"Código de autorização inválido");
  const claimed=await db(env,"UPDATE saas_github_oauth SET verifier=NULL WHERE state=? AND session_id=? AND verifier=?",data.state,session,flow.verifier).run();
  if(!claimed.meta.changes)fail(409,"Autorização já processada");
  const response=await fetch("https://github.com/login/oauth/access_token",{method:"POST",redirect:"manual",headers:{Accept:"application/json"},body:new URLSearchParams({client_id:clientId,client_secret:clientSecret,redirect_uri:callback,code:data.code,code_verifier:flow.verifier})});
  if(!response.ok)fail(502,"GitHub não concluiu a autorização");
  const {access_token:token}=await response.json();
  if(typeof token!=="string"||!token)fail(403,"GitHub não concedeu acesso");
  const repositories=[];
  let remaining=35;
  for(let page=1;page<=10&&remaining>0;page++){
   remaining--;
   const {installations}=await github("/user/installations?per_page=10&page="+page,token);
   for(const installation of installations){
    if(!Number.isSafeInteger(installation.id)||installation.app_id!==Number(env.SAAS_GH_APP_ID)||installation.suspended_at)continue;
    for(let repoPage=1;repoPage<=10&&remaining>0;repoPage++){
     remaining--;
     const result=await github("/user/installations/"+installation.id+"/repositories?per_page=100&page="+repoPage,token);
     for(const repo of result.repositories){
      if(Number.isSafeInteger(repo.id)&&typeof repo.full_name==="string")repositories.push({id:nonce(),installationId:installation.id,repositoryId:repo.id,name:repo.full_name});
     }
     if(result.repositories.length<100||repositories.length>=500)break;
    }
    if(repositories.length>=500||remaining===0)break;
   }
   if(installations.length<10||repositories.length>=500)break;
  }
  const choices=repositories.slice(0,500);
  await db(env,"UPDATE saas_github_oauth SET repositories=? WHERE state=? AND session_id=?",JSON.stringify(choices),data.state,session).run();
  const slug=env.SAAS_GH_APP_SLUG||"blindora";
  const installUrl=/^[a-z0-9-]+$/.test(slug)?"https://github.com/apps/"+slug+"/installations/new":null;
  return {projectId:flow.project_id,repositories:choices.map(({id,name})=>({id,name})),installUrl};
 }
 const selected=JSON.parse(flow.repositories||"[]").find(repo=>repo.id===data.choice);
 if(!selected||projectId!==flow.project_id)fail(422,"Repositório não autorizado para este projeto");
 const claimed=await db(env,"DELETE FROM saas_github_oauth WHERE state=? AND session_id=? AND expires>?",data.state,session,sec()).run();
 if(!claimed.meta.changes)fail(409,"Autorização já processada");
 return linkRepository(env,{...selected,workspaceId:user.workspace_id,projectId});
}
export async function githubWebhook(req,env){
 if(typeof env.SAAS_GH_WEBHOOK_SECRET!=="string"||env.SAAS_GH_WEBHOOK_SECRET.length<32)fail(503,"Webhook não configurado");
 const data=await boundedBody(req);
 const key=await crypto.subtle.importKey("raw",enc.encode(env.SAAS_GH_WEBHOOK_SECRET),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
 const expected="sha256="+hex(await crypto.subtle.sign("HMAC",key,data));
 if(!ct(expected,req.headers.get("x-hub-signature-256")||""))fail(403,"Assinatura inválida");
 const event=req.headers.get("x-github-event")||"",delivery=req.headers.get("x-github-delivery")||"";
 if(!/^[a-zA-Z0-9-]{1,80}$/.test(delivery))fail(422,"Entrega inválida");
 let payload;try{payload=JSON.parse(new TextDecoder().decode(data))}catch{fail(400,"JSON inválido")}
 const installation=payload?.installation?.id,repository=payload?.repository?.id;
 if(event==="installation"&&payload?.action==="deleted"&&Number.isSafeInteger(installation)){
  await db(env,"DELETE FROM saas_github_connections WHERE installation_id=?",installation).run();return json({ok:true});
 }
 if(event==="installation_repositories"&&Number.isSafeInteger(installation)){
  for(const item of Array.isArray(payload.repositories_removed)?payload.repositories_removed.slice(0,500):[]){
   if(Number.isSafeInteger(item.id))await db(env,"DELETE FROM saas_github_connections WHERE installation_id=? AND repository_id=?",installation,item.id).run();
  }
  return json({ok:true});
 }
 if(!["push","pull_request"].includes(event)||!Number.isSafeInteger(installation)||!Number.isSafeInteger(repository))return json({ignored:true});
 const connection=await db(env,"SELECT workspace_id,project_id FROM saas_github_connections WHERE installation_id=? AND repository_id=?",installation,repository).first();
 if(!connection)return json({ignored:true});
 const ref=String(event==="push"?payload.ref||"":payload.pull_request?.head?.ref||"").slice(0,200);
 const sha=String(event==="push"?payload.after||"":payload.pull_request?.head?.sha||"");
 if(!/^[a-f0-9]{40,64}$/.test(sha)||/[\x00-\x1f]/.test(ref))fail(422,"Evento inválido");
 await db(env,"INSERT INTO saas_github_events(workspace_id,project_id,delivery,repository_id,kind,ref,commit_sha,received) VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(workspace_id,project_id,delivery) DO NOTHING",connection.workspace_id,connection.project_id,delivery,repository,event,ref,sha,sec()).run();
 return json({ok:true});
}
