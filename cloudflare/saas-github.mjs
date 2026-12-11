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
 const r=await fetch("https://api.github.com"+path,{...options,redirect:"error",headers:{"Authorization":"Bearer "+token,"Accept":"application/vnd.github+json","User-Agent":"FluxOpen-App","X-GitHub-Api-Version":"2022-11-28","Content-Type":"application/json"}});
 if(!r.ok)fail(502,"GitHub retornou HTTP "+r.status);return r.json();
}
export async function connectRepository(req,env,adminAuth){
 await adminAuth(req,env,true);
 if(req.headers.get("origin")!==new URL(req.url).origin)fail(403,"Origem inválida");
 let data;try{data=JSON.parse(new TextDecoder().decode(await boundedBody(req,8192)))}catch(e){if(e.status)throw e;fail(400,"JSON inválido")}
 if(!data||!Number.isSafeInteger(data.installationId)||data.installationId<1||!Number.isSafeInteger(data.repositoryId)||data.repositoryId<1||!/^[a-f0-9-]{36}$/.test(data.workspaceId||"")||!/^[a-f0-9-]{36}$/.test(data.projectId||""))fail(422,"Identificadores inválidos");
 if(!await db(env,"SELECT id FROM saas_projects WHERE workspace_id=? AND id=?",data.workspaceId,data.projectId).first())fail(404,"Projeto não encontrado");
 const appToken=await jwt(env);
 // Request a token for this repository only. GitHub rejects repositories outside the installation.
 const issued=await github("/app/installations/"+data.installationId+"/access_tokens",appToken,{method:"POST",body:JSON.stringify({repository_ids:[data.repositoryId],permissions:{metadata:"read"}})});
 if(typeof issued.token!=="string")fail(502,"Token de instalação ausente");
 const repository=await github("/repositories/"+data.repositoryId,issued.token);
 if(repository.id!==data.repositoryId||typeof repository.full_name!=="string"||typeof repository.default_branch!=="string")fail(502,"Metadados incompatíveis");
 await db(env,"INSERT INTO saas_github_connections(workspace_id,project_id,installation_id,repository_id,full_name,default_branch,connected) VALUES (?,?,?,?,?,?,?)",data.workspaceId,data.projectId,data.installationId,data.repositoryId,repository.full_name,repository.default_branch,sec()).run();
 return json({repositoryId:repository.id,fullName:repository.full_name,defaultBranch:repository.default_branch},201);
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
