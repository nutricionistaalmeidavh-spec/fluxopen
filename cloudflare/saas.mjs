import {connectRepository,githubWebhook} from "./saas-github.mjs";
// Separate, opt-in SaaS workspace API. Never grants access to legacy scanner routes.
const enc=new TextEncoder();
const now=()=>Math.floor(Date.now()/1000);
const id=()=>crypto.randomUUID();
const hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,"0")).join("");
const random=()=>hex(crypto.getRandomValues(new Uint8Array(32)));
const digest=async s=>hex(await crypto.subtle.digest("SHA-256",enc.encode(s)));
const json=(x,status=200,headers={})=>new Response(JSON.stringify(x),{status,headers:{"Content-Type":"application/json","Cache-Control":"no-store","X-Content-Type-Options":"nosniff",...headers}});
class HttpError extends Error{constructor(status,message){super(message);this.status=status;}}
const fail=(s,m)=>{throw new HttpError(s,m)};
function equal(a,b){if(typeof a!=="string"||typeof b!=="string"||a.length!==b.length)return false;let n=0;for(let i=0;i<a.length;i++)n|=a.charCodeAt(i)^b.charCodeAt(i);return n===0;}
async function passwordHash(password,salt){
 const key=await crypto.subtle.importKey("raw",enc.encode(password),"PBKDF2",false,["deriveBits"]);
 return hex(await crypto.subtle.deriveBits({name:"PBKDF2",hash:"SHA-256",salt:enc.encode(salt),iterations:100000},key,256));
}
function emailOf(x){if(typeof x!=="string"||x.length>254||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(x))fail(422,"E-mail inválido");return x.toLowerCase();}
function bounded(x,n){if(typeof x!=="string"||!x.trim()||x.length>n||/[\x00-\x1f\x7f]/.test(x))fail(422,"Campo inválido");return x.trim();}
async function body(req){if(Number(req.headers.get("content-length")||0)>65536)fail(413,"Corpo muito grande");
 const reader=req.body?.getReader();if(!reader)fail(400,"JSON obrigatório");
 let length=0,parts=[];while(true){const {value,done}=await reader.read();if(done)break;length+=value.byteLength;if(length>65536){await reader.cancel();fail(413,"Corpo muito grande");}parts.push(value);}
 let bytes=new Uint8Array(length),offset=0;for(const p of parts){bytes.set(p,offset);offset+=p.byteLength;}
 try{const v=JSON.parse(new TextDecoder().decode(bytes));if(!v||Array.isArray(v)||typeof v!=="object")throw Error();return v;}catch{fail(400,"JSON inválido");}
}
function origin(req){if(req.headers.get("origin")!==new URL(req.url).origin)fail(403,"Origem inválida");}
const db=(env,q,...args)=>env.DB.prepare(q).bind(...args);
async function auth(req,env,write){
 const token=(req.headers.get("cookie")||"").split(";").map(x=>x.trim()).find(x=>x.startsWith("fluxopen_saas="))?.slice(14);
 if(!/^[a-f0-9]{64}$/.test(token||""))fail(401,"Faça login");
 const row=await db(env,"SELECT u.id,u.workspace_id,u.role,s.csrf FROM saas_sessions s JOIN saas_users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires>?",await digest(token),now()).first();
 if(!row)fail(401,"Sessão inválida");
 if(write){origin(req);if(!equal(row.csrf,req.headers.get("x-csrf-token")))fail(403,"CSRF inválido");if(row.role==="viewer")fail(403,"Somente leitura");}
 return row;
}
async function project(env,user,pid){
 const row=await db(env,"SELECT id,name,created FROM saas_projects WHERE workspace_id=? AND id=?",user.workspace_id,pid).first();
 if(!row)fail(404,"Projeto não encontrado");return row;
}
async function provision(req,env,adminAuth){
 // Only legacy administrator may provision a workspace; no public self-registration.
 await adminAuth(req,env,true);origin(req);
 const b=await body(req),email=emailOf(b.email),name=bounded(b.name,100),password=bounded(b.password,128);
 if(password.length<16)fail(422,"Senha mínima de 16 caracteres");
 if(await db(env,"SELECT id FROM saas_users WHERE email=?",email).first())fail(409,"Conta existente");
 const workspace=id(),uid=id(),salt=random(),hash=await passwordHash(password,salt);
 const statements=[db(env,"INSERT INTO saas_workspaces(id,name,created) VALUES (?,?,?)",workspace,name,now()),db(env,"INSERT INTO saas_users(id,workspace_id,email,salt,password_hash,role,created) VALUES (?,?,?,?,?,'owner',?)",uid,workspace,email,salt,hash,now())];
 if(typeof env.DB.batch==="function")await env.DB.batch(statements);else {for(const s of statements)await s.run();}
 return json({id:workspace},201);
}
async function login(req,env){
 origin(req);const b=await body(req),email=emailOf(b.email),password=bounded(b.password,128);
 const ip=await digest("ip:"+String(req.headers.get("cf-connecting-ip")||"unknown"));
 const bucket=await digest("account:"+email);
 for(const key of [ip,bucket]){
  await db(env,"INSERT INTO saas_login_failures(bucket,attempts,since) VALUES (?,1,?) ON CONFLICT(bucket) DO UPDATE SET attempts=CASE WHEN since<=? THEN 1 ELSE attempts+1 END,since=CASE WHEN since<=? THEN excluded.since ELSE since END",key,now(),now()-900,now()-900).run();
  const limit=await db(env,"SELECT attempts FROM saas_login_failures WHERE bucket=?",key).first();if(limit?.attempts>12)fail(429,"Limite de tentativas");
 }
 const u=await db(env,"SELECT id,salt,password_hash FROM saas_users WHERE email=?",email).first();
 const calculated=await passwordHash(password,u?.salt||"0".repeat(64));
 if(!u||!equal(calculated,u.password_hash))fail(401,"Credenciais inválidas");
 await db(env,"DELETE FROM saas_login_failures WHERE bucket=?",bucket).run();
 const token=random(),csrf=random();
 await db(env,"INSERT INTO saas_sessions(token_hash,user_id,csrf,expires) VALUES (?,?,?,?)",await digest(token),u.id,csrf,now()+43200).run();
 return json({csrf},200,{"Set-Cookie":"fluxopen_saas="+token+"; HttpOnly; Secure; SameSite=Strict; Path=/api/saas; Max-Age=43200"});
}
const tools=new Set(["opengrep","gitleaks","osv-scanner","trivy","zap","nuclei","testssl","nikto","sqlmap"]);
async function ingest(env,user,pid,b){
 if(!Array.isArray(b.findings)||b.findings.length>100)fail(422,"Envie até 100 achados");
 const rows=[];
 for(const f of b.findings){
  if(!f||!tools.has(f.tool)||!["info","low","medium","high","critical","warning"].includes(f.severity))fail(422,"Achado inválido");
  const rule=bounded(f.ruleId,120),location=bounded(f.location,300),title=bounded(f.title,180);
  // Accept only sanitized relative paths or sanitized web URLs. Never accept raw evidence/payload fields.
  if(/[?#]/.test(location)||/\b(?:token|secret|password)=/i.test(location)||location.includes(".."))fail(422,"Localização não sanitizada");
  if(/^https?:/i.test(location)){let u;try{u=new URL(location)}catch{fail(422,"URL inválida")}if(u.username||u.password)fail(422,"Credenciais proibidas");}
  else if(location.startsWith("/")||location.includes("\\")||location.includes(":"))fail(422,"Use caminho relativo");
  const key=await digest(JSON.stringify([f.tool,rule,location]));
  rows.push(db(env,"INSERT INTO saas_findings(workspace_id,project_id,id,tool,rule_id,location,severity,title,first_seen,last_seen) VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT(workspace_id,project_id,id) DO UPDATE SET last_seen=excluded.last_seen,occurrences=occurrences+1,severity=excluded.severity,title=excluded.title,status=CASE WHEN status='resolved_manual' THEN 'open' ELSE status END",user.workspace_id,pid,key,f.tool,rule,location,f.severity,title,now(),now()));
 }
 if(rows.length){if(typeof env.DB.batch==="function")await env.DB.batch(rows);else for(const row of rows)await row.run();}
 return json({accepted:rows.length});
}
export async function handleSaas(req,env,adminAuth){
 try{
  if(env.SAAS_ENABLED!=="1")fail(404,"Recurso indisponível");
  const path=new URL(req.url).pathname.slice("/api/saas/".length),method=req.method;
  if(path==="github/webhook"&&method==="POST")return await githubWebhook(req,env);
  if(path==="github/connect"&&method==="POST")return await connectRepository(req,env,adminAuth);
  if(path==="provision"&&method==="POST")return await provision(req,env,adminAuth);
  if(path==="login"&&method==="POST")return await login(req,env);
  const user=await auth(req,env,!["GET","HEAD"].includes(method));
  if(path==="session"&&method==="GET")return json({csrf:user.csrf,role:user.role,workspaceId:user.workspace_id});
  if(path==="logout"&&method==="POST"){
   const token=(req.headers.get("cookie")||"").split(";").map(x=>x.trim()).find(x=>x.startsWith("fluxopen_saas=")).slice(14);
   await db(env,"DELETE FROM saas_sessions WHERE token_hash=? AND user_id=?",await digest(token),user.id).run();
   return json({ok:true},200,{"Set-Cookie":"fluxopen_saas=; HttpOnly; Secure; SameSite=Strict; Path=/api/saas; Max-Age=0"});
  }
  if(path==="projects"){
   if(method==="GET")return json((await db(env,"SELECT id,name,created FROM saas_projects WHERE workspace_id=? ORDER BY created DESC LIMIT 500",user.workspace_id).all()).results);
   if(method==="POST"){const b=await body(req),name=bounded(b.name,120),pid=id();
    await db(env,"INSERT INTO saas_projects(workspace_id,id,name,created) VALUES (?,?,?,?)",user.workspace_id,pid,name,now()).run();return json({id:pid,name},201);}
  }
  const match=path.match(/^projects\/([a-f0-9-]{36})(?:\/(assets|findings|github)(?:\/([a-f0-9]{64}))?)?$/);
  if(!match)fail(404,"Rota não encontrada");
  const [,pid,section,fid]=match,p=await project(env,user,pid);
  if(!section&&method==="GET")return json(p);
  if(section==="github"&&!fid&&method==="GET"){
   const connections=(await db(env,"SELECT repository_id,full_name,default_branch,connected FROM saas_github_connections WHERE workspace_id=? AND project_id=? LIMIT 100",user.workspace_id,pid).all()).results;
   const events=(await db(env,"SELECT repository_id,kind,ref,commit_sha,received FROM saas_github_events WHERE workspace_id=? AND project_id=? ORDER BY received DESC LIMIT 100",user.workspace_id,pid).all()).results;
   return json({connections,events});
  }
  if(section==="assets"&&!fid){
   if(method==="GET")return json((await db(env,"SELECT id,kind,environment,locator,created FROM saas_assets WHERE workspace_id=? AND project_id=? LIMIT 500",user.workspace_id,pid).all()).results);
   if(method==="POST"){const b=await body(req),kind=b.kind,environment=b.environment;let locator=bounded(b.locator,300);
    if(!["development","staging","production"].includes(environment))fail(422,"Ambiente inválido");
    if(kind==="repository"){if(!/^[\w.-]+\/[\w.-]+$/.test(locator)||locator.includes(".."))fail(422,"Informe owner/repo");locator=locator.toLowerCase();}
    else if(kind==="web"){let u;try{u=new URL(locator)}catch{fail(422,"URL inválida")}if(!["https:","http:"].includes(u.protocol)||u.username||u.password||u.search||u.hash)fail(422,"URL inválida");locator=u.toString();}
    else fail(422,"Tipo inválido");
    // Inventory only: registration never authorizes a network scan or grants repository access.
    const aid=id();await db(env,"INSERT INTO saas_assets(workspace_id,project_id,id,kind,environment,locator,created) VALUES (?,?,?,?,?,?,?) ON CONFLICT(workspace_id,project_id,kind,environment,locator) DO NOTHING",user.workspace_id,pid,aid,kind,environment,locator,now()).run();
    const a=await db(env,"SELECT id,kind,environment,locator FROM saas_assets WHERE workspace_id=? AND project_id=? AND kind=? AND environment=? AND locator=?",user.workspace_id,pid,kind,environment,locator).first();return json(a,201);}
  }
  if(section==="findings"){
   if(!fid&&method==="GET")return json((await db(env,"SELECT id,tool,rule_id,location,severity,title,status,first_seen,last_seen,occurrences FROM saas_findings WHERE workspace_id=? AND project_id=? ORDER BY last_seen DESC LIMIT 500",user.workspace_id,pid).all()).results);
   if(!fid&&method==="POST")return await ingest(env,user,pid,await body(req));
   if(fid&&method==="PATCH"){
    const b=await body(req);if(!["open","reviewing","accepted_risk","resolved_manual"].includes(b.status))fail(422,"Status inválido");
    const existing=await db(env,"SELECT id FROM saas_findings WHERE workspace_id=? AND project_id=? AND id=?",user.workspace_id,pid,fid).first();if(!existing)fail(404,"Achado não encontrado");
    await db(env,"UPDATE saas_findings SET status=? WHERE workspace_id=? AND project_id=? AND id=?",b.status,user.workspace_id,pid,fid).run();return json({id:fid,status:b.status});
   }
  }
  fail(404,"Rota não encontrada");
 }catch(e){return e instanceof HttpError||Number.isInteger(e?.status)?json({detail:e.message},e.status):json({detail:"Erro interno"},500);}
}
