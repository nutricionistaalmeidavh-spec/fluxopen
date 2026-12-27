import {findProvider} from "./dns-provider.mjs";
import {emailSettings,verifyRequest,verifyConfirm,emailPreferences,recoveryRequest} from "./saas-mail.mjs";
import {incidentsView,incidentHistory,changeIncident,overview,planView,setPlan,listOrganizations,billingView,billingWrite} from "./saas-operations.mjs";
import {enrollAgent,agentEvents,securityView,revokeAgent} from "./saas-security.mjs";
import {checkupView,checkupSave,microsoftStart,microsoftFinish} from "./saas-checkup.mjs";
import {pageProof} from "./page-proof.mjs";
import {connectRepository,githubWebhook,ownerGithub} from "./saas-github.mjs";
import {listCode,startCode,unlinkCode} from "./saas-code.mjs";
import {startScan,listScans,scanReport,setSchedule,runSchedules} from "./saas-scans.mjs";
import {PLANS,entitlement,planUsage,billingEnabled,billingProvider,checkout,cancelSubscription,billingWebhook} from "./saas-plans.mjs";
import {signup,changePassword,removeMember,removeProject,exportData,removeOrganization} from "./saas-account.mjs";
import {assistant} from "./saas-ai.mjs";
import {executorUrl} from "./executor.mjs";
import {weakPassword} from "./password.mjs";
import {isSite} from "./site.mjs";
import {readDeclaration,saveDeclaration,accountBlocked,requestActive,adminTrust,decideActive,authorizationFile,setBlock,closeReport} from "./saas-trust.mjs";
import {termsPage,privacyPage} from "./legal.mjs";
export {termsPage,privacyPage};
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
const requireStrong=(password,email)=>{const why=weakPassword(password,email);if(why)fail(422,why)};
function equal(a,b){if(typeof a!=="string"||typeof b!=="string"||a.length!==b.length)return false;let n=0;for(let i=0;i<a.length;i++)n|=a.charCodeAt(i)^b.charCodeAt(i);return n===0;}
async function passwordHash(password,salt){
 const key=await crypto.subtle.importKey("raw",enc.encode(password),"PBKDF2",false,["deriveBits"]);
 return hex(await crypto.subtle.deriveBits({name:"PBKDF2",hash:"SHA-256",salt:enc.encode(salt),iterations:100000},key,256));
}
function emailOf(x){if(typeof x!=="string"||x.length>254||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(x))fail(422,"E-mail inválido");return x.toLowerCase();}
function bounded(x,n){if(typeof x!=="string"||!x.trim()||x.length>n||/[\x00-\x1f\x7f]/.test(x))fail(422,"Campo inválido");return x.trim();}
async function body(req,max=65536){if(Number(req.headers.get("content-length")||0)>max)fail(413,"Corpo muito grande");
 const reader=req.body?.getReader();if(!reader)fail(400,"JSON obrigatório");
 let length=0,parts=[];while(true){const {value,done}=await reader.read();if(done)break;length+=value.byteLength;if(length>max){await reader.cancel();fail(413,"Corpo muito grande");}parts.push(value);}
 let bytes=new Uint8Array(length),offset=0;for(const p of parts){bytes.set(p,offset);offset+=p.byteLength;}
 try{const v=JSON.parse(new TextDecoder().decode(bytes));if(!v||Array.isArray(v)||typeof v!=="object")throw Error();return v;}catch{fail(400,"JSON inválido");}
}
function origin(req){if(req.headers.get("origin")!==new URL(req.url).origin)fail(403,"Origem inválida");}
const db=(env,q,...args)=>env.DB.prepare(q).bind(...args);
const adminTenantId="00000000-0000-4000-8000-000000000001";
const adminProjectId="00000000-0000-4000-8000-000000000002";
async function auth(req,env,write){
 const token=(req.headers.get("cookie")||"").split(";").map(x=>x.trim()).find(x=>x.startsWith("fluxopen_saas="))?.slice(14);
 if(!/^[a-f0-9]{64}$/.test(token||""))fail(401,"Faça login");
 const row=await db(env,"SELECT u.id,u.workspace_id,u.role,s.csrf FROM saas_sessions s JOIN saas_users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires>?",await digest(token),now()).first();
 if(!row)fail(401,"Sessão inválida");
 if(write){origin(req);if(!equal(row.csrf,req.headers.get("x-csrf-token")))fail(403,"CSRF inválido");if(row.role==="viewer"&&!["/api/saas/logout","/api/saas/password","/api/saas/email/verify/request","/api/saas/email/verify/confirm","/api/saas/email/preferences"].includes(new URL(req.url).pathname))fail(403,"Somente leitura");}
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
 requireStrong(password,email);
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
 return openSession(env,u.id);
}
async function openSession(env,userId,status=200){
 const token=random(),csrf=random();
 await db(env,"INSERT INTO saas_sessions(token_hash,user_id,csrf,expires) VALUES (?,?,?,?)",await digest(token),userId,csrf,now()+43200).run();
 return json({csrf},status,{"Set-Cookie":"fluxopen_saas="+token+"; HttpOnly; Secure; SameSite=Strict; Path=/api/saas; Max-Age=43200"});
}
async function batch(env,statements){if(typeof env.DB.batch==="function")return env.DB.batch(statements);for(const s of statements)await s.run();}
async function authorization(env,user,pid,b){
 if(!/^[a-f0-9-]{36}$/.test(b.assetId||""))fail(422,"Ativo inválido");
 const asset=await db(env,"SELECT locator,kind FROM saas_assets WHERE workspace_id=? AND project_id=? AND id=?",user.workspace_id,pid,b.assetId).first();
 if(!asset||asset.kind!=="web")fail(404,"Ativo web não encontrado");
 const host=new URL(asset.locator).hostname;
 if(!/^[a-z0-9.-]+$/.test(host)||!host.includes(".")||/^[0-9.]+$/.test(host)||/\.(local|internal|localhost|test|invalid|example)$/.test(host))fail(422,"Domínio público obrigatório");
 const name="_blindora."+host;
 if(b.action==="challenge"){
  const declared=readDeclaration(b),reference=declared.reference,value="blindora="+random(),expires=now()+7*86400;
  await saveDeclaration(env,user,pid,b.assetId,declared).run();
  await db(env,"INSERT INTO saas_authorizations(workspace_id,project_id,asset_id,challenge,reference,expires) VALUES (?,?,?,?,?,?) ON CONFLICT(workspace_id,project_id,asset_id) DO UPDATE SET challenge=excluded.challenge,reference=excluded.reference,verified_at=0,expires=excluded.expires",user.workspace_id,pid,b.assetId,value,reference,expires).run();
  return json({name,value,expires});
 }
 // A hint for the steps on screen: when the lookup fails, the panel shows the general steps.
 if(b.action==="provider"){
  const lookup=typeof env.SAAS_RESOLVE_NS==="function"?env.SAAS_RESOLVE_NS:zone=>dnsAnswers(env,zone,"NS",2);
  try{return json(await findProvider(host,lookup))}catch{return json({zone:"",provider:""})}
 }
 if(b.action!=="verify")fail(422,"Ação inválida");
 const proof=await db(env,"SELECT challenge,expires FROM saas_authorizations WHERE workspace_id=? AND project_id=? AND asset_id=?",user.workspace_id,pid,b.assetId).first();
 if(!proof||proof.expires<=now())fail(422,"Desafio expirado");
 if(!await siteProof(env,host,proof.challenge))fail(422,"Ainda não achei o código, nem na página inicial nem no domínio. Confira se o site foi publicado e tente de novo em alguns minutos");
 const expires=now()+7*86400;
 const saved=await db(env,"UPDATE saas_authorizations SET verified_at=?,expires=? WHERE workspace_id=? AND project_id=? AND asset_id=? AND challenge=?",now(),expires,user.workspace_id,pid,b.assetId,proof.challenge).run();
 if(Number(saved.meta?.changes)!==1)fail(409,"Desafio alterado; tente novamente");
 return json({verified:true,validUntil:expires,note:"Prova de controle do site; não substitui autorização legal."});
}
// Operator-configured DNS resolver only; page-proof.mjs holds the single request to a customer-supplied host.
async function dnsAnswers(env,name,type,code){
 const resolver=new URL(env.SAAS_DNS_RESOLVER||"https://cloudflare-dns.com/dns-query");
 if(resolver.protocol!=="https:"||resolver.username||resolver.password)fail(503,"Resolvedor inválido");
 resolver.searchParams.set("name",name);resolver.searchParams.set("type",type);
 const res=await fetch(resolver,{headers:{Accept:"application/dns-json"},redirect:"manual",signal:AbortSignal.timeout(5000)});
 if(!res.ok)fail(502,"Falha na resolução DNS");
 const payload=await res.json();return (Array.isArray(payload.Answer)?payload.Answer:[]).filter(a=>a.type===code).map(a=>String(a.data));
}
async function dnsProof(env,host,challenge){
 const name="_blindora."+host;
 const values=typeof env.SAAS_RESOLVE_TXT==="function"?await env.SAAS_RESOLVE_TXT(name):(await dnsAnswers(env,name,"TXT",16)).map(x=>x.replace(/"\s*"/g,"").replace(/^"|"$/g,""));
 return Array.isArray(values)&&values.includes(challenge);
}
/** How the customer proves control right now: "dns", "etiqueta", "texto" or "". The page is read only without the record. */
async function siteProof(env,host,challenge){
 let failed=null;
 try{if(await dnsProof(env,host,challenge))return "dns"}catch(err){failed=err}
 const page=await pageProof(env,host,challenge);
 if(!page&&failed)throw failed;
 return page;
}
/** Before every managed audit, manual or scheduled: the same code must still be published now. */
async function ensureDomain(env,user,pid,asset){
 const proof=await db(env,"SELECT challenge,verified_at,expires FROM saas_authorizations WHERE workspace_id=? AND project_id=? AND asset_id=?",user.workspace_id,pid,asset.id).first();
 if(!proof?.verified_at)fail(403,"Confirme que o site é seu antes de auditar");
 const how=await siteProof(env,new URL(asset.locator).hostname,proof.challenge);
 if(!how)fail(403,"O código de confirmação não está mais no site nem no domínio. Coloque de novo para auditar este site");
 await db(env,"UPDATE saas_authorizations SET verified_at=?,expires=? WHERE workspace_id=? AND project_id=? AND asset_id=? AND challenge=?",now(),now()+7*86400,user.workspace_id,pid,asset.id,proof.challenge).run();
 return how;
}
/** Off until the app on GitHub is public and asks to read code. The owner keeps his own connection. */
const customerGithub=env=>env.SAAS_GH_CUSTOMERS==="1";
export const scheduledScans=(env,origin)=>runSchedules(env,{origin,ensureDomain});
export async function createReport(env,user,pid,b){
 const assetId=b.assetId||null,commit=b.commitSha||"";
 if(commit&&!/^[a-f0-9]{40,64}$/.test(commit))fail(422,"Commit inválido");
 if(assetId&&!await db(env,"SELECT id FROM saas_assets WHERE workspace_id=? AND project_id=? AND id=?",user.workspace_id,pid,assetId).first())fail(404,"Ativo não encontrado");
 if(!Array.isArray(b.modules)||b.modules.length>16)fail(422,"Módulos inválidos");
 const modules=b.modules.map(m=>{
  if(!m||!tools.has(m.tool)||!["completed","error","ok","warning","skipped","timeout","partial"].includes(m.status)||!Number.isSafeInteger(m.findings??0)||(m.findings??0)<0)fail(422,"Módulo inválido");
  return {tool:m.tool,status:m.status,findings:m.findings??0};
 });
 const event=commit?await db(env,"SELECT commit_sha FROM saas_github_events WHERE workspace_id=? AND project_id=? AND commit_sha=? LIMIT 1",user.workspace_id,pid,commit).first():null;
 const rid=id(),provenance=event?"github_event":"manual";
 await db(env,"INSERT INTO saas_reports(workspace_id,project_id,id,asset_id,commit_sha,modules,provenance,created,created_by) VALUES (?,?,?,?,?,?,?,?,?)",user.workspace_id,pid,rid,assetId,commit,JSON.stringify(modules),provenance,now(),user.id).run();
 return json({id:rid,provenance},201);
}
const tools=new Set(["opengrep","gitleaks","osv-scanner","trivy","zap","nuclei","testssl","nikto","sqlmap","subfinder","httpx","katana","ffuf","feroxbuster","email","subdominios","versoes","segredos","dados-abertos","wordpress","portas","contas","zap-ativo","blindora"]);
// Reports exported by Blindora Local 1.0.0 used Portuguese levels and Windows paths.
const legacyLevel={Alta:"high",Revisar:"medium"};
function compatible(f){return f?.tool==="Blindora"&&typeof f.location==="string"?{...f,tool:"blindora",severity:legacyLevel[f.severity]||f.severity,location:f.location.replace(/\\/g,"/")}:f}
const optional=(v,n)=>typeof v==="string"&&v.trim()?bounded(v,n):null;
export async function ingest(env,user,pid,b){
 if(!Array.isArray(b.findings)||b.findings.length>(b.reportId?40:100))fail(422,"Limite de achados excedido");
 const report=b.reportId?await db(env,"SELECT id,asset_id FROM saas_reports WHERE workspace_id=? AND project_id=? AND id=?",user.workspace_id,pid,b.reportId).first():null;
 if(b.reportId&&!report)fail(404,"Relatório não encontrado");
 const rows=[];
 for(const raw of b.findings){
  const f=compatible(raw);
  if(!f||!tools.has(f.tool)||!["info","low","medium","high","critical","warning"].includes(f.severity))fail(422,"Achado inválido");
  const rule=bounded(f.ruleId,120),location=bounded(f.location,300),title=bounded(f.title,180);
  // Accept only sanitized relative paths or sanitized web URLs. Never accept raw evidence/payload fields.
  if(/[?#]/.test(location)||/\b(?:token|secret|password)=/i.test(location)||location.includes(".."))fail(422,"Localização não sanitizada");
  if(/^https?:/i.test(location)){let u;try{u=new URL(location)}catch{fail(422,"URL inválida")}if(u.username||u.password)fail(422,"Credenciais proibidas");}
  else if(location.startsWith("/")||location.includes("\\")||location.includes(":"))fail(422,"Use caminho relativo");
  const pack=optional(f.package,120),installed=optional(f.installed,60),fixed=optional(f.fixed,120);
  if(f.line!==undefined&&f.line!==null&&(!Number.isSafeInteger(f.line)||f.line<1))fail(422,"Linha inválida");
  // The same advisory can affect two packages of one lockfile.
  const key=await digest(JSON.stringify([f.tool,rule,location,report?.asset_id||"",...(pack?[pack]:[])]));
  const args=[user.workspace_id,pid,key,f.tool,rule,location,f.severity,title,now(),now()];
  const update=" ON CONFLICT(workspace_id,project_id,id) DO UPDATE SET last_seen=excluded.last_seen,occurrences=occurrences+1,severity=excluded.severity,title=excluded.title,status=CASE WHEN status='resolved_manual' AND NOT(tool='gitleaks' AND excluded.title LIKE '%no histórico%') THEN 'open' ELSE status END";
  if(report){
   rows.push(db(env,"INSERT INTO saas_findings(workspace_id,project_id,id,tool,rule_id,location,severity,title,first_seen,last_seen) SELECT ?,?,?,?,?,?,?,?,?,? WHERE NOT EXISTS(SELECT 1 FROM saas_observations WHERE workspace_id=? AND project_id=? AND finding_id=? AND report_id=?)"+update,...args,user.workspace_id,pid,key,report.id));
   rows.push(db(env,"INSERT INTO saas_observations(workspace_id,project_id,finding_id,report_id,seen) VALUES (?,?,?,?,?) ON CONFLICT DO NOTHING",user.workspace_id,pid,key,report.id,now()));
  }else rows.push(db(env,"INSERT INTO saas_findings(workspace_id,project_id,id,tool,rule_id,location,severity,title,first_seen,last_seen) VALUES (?,?,?,?,?,?,?,?,?,?)"+update,...args));
  if(pack||installed||fixed||f.line)rows.push(db(env,"INSERT INTO saas_finding_details(workspace_id,project_id,finding_id,package,installed,fixed,line) VALUES(?,?,?,?,?,?,?) ON CONFLICT(workspace_id,project_id,finding_id) DO UPDATE SET package=excluded.package,installed=excluded.installed,fixed=excluded.fixed,line=excluded.line",user.workspace_id,pid,key,pack,installed,fixed,f.line||null));
 }
 if(rows.length)await batch(env,rows);
 return json({accepted:b.findings.length});
}
async function runnerUser(req,env){
 const match=(req.headers.get("authorization")||"").match(/^Bearer ([a-f0-9]{64})$/);
 if(!match)fail(401,"Credencial do runner inválida");
 const row=await db(env,"SELECT t.workspace_id,t.project_id,t.created_by AS id FROM saas_runner_tokens t JOIN saas_users u ON u.id=t.created_by AND u.workspace_id=t.workspace_id WHERE t.token_hash=? AND t.expires>? AND u.role='owner'",await digest(match[1]),now()).first();
 if(!row)fail(401,"Credencial do runner expirada ou revogada");return row;
}
export async function handleSaas(req,env,adminAuth){
 try{
  if(env.SAAS_ENABLED!=="1")fail(404,"Recurso indisponível");
  const path=new URL(req.url).pathname.slice("/api/saas/".length),method=req.method;
  if(path==="config"&&method==="GET")return json({signup:env.SAAS_SIGNUP==="1",github:customerGithub(env),audits:!!executorUrl(env),assistant:typeof env.AI?.run==="function",checkout:billingEnabled(env),payment:billingProvider(env),plans:Object.entries(PLANS).map(([id,p])=>({id,...p}))});
  if(path==="signup"&&method==="POST"){
   origin(req);const b=await body(req),email=emailOf(b.email);
   // The form asks only for e-mail and password; the account starts named after the e-mail.
   return openSession(env,await signup(env,req,{email,name:b.name===undefined?email.split("@")[0].slice(0,100):bounded(b.name,100),password:bounded(b.password,128),terms:b.terms}),201);
  }
  if(path==="subscription/webhook"&&method==="POST")return json(await billingWebhook(env,req,body));
  if(path==="security/events"&&method==="POST")return json(await agentEvents(req,env,body));
  if(path==="runner/report"&&method==="POST"){
   const user=await runnerUser(req,env),b=await body(req);
   if(!Array.isArray(b.modules)||b.modules.some(m=>!["opengrep","gitleaks","osv-scanner","trivy"].includes(m?.tool)))fail(422,"Runner restrito a análise de código");
   return await createReport(env,user,user.project_id,b);
  }
  if(path==="runner/findings"&&method==="POST"){
   const user=await runnerUser(req,env),b=await body(req);
   if(!b.reportId||!Array.isArray(b.findings)||b.findings.some(f=>!["opengrep","gitleaks","osv-scanner","trivy"].includes(f?.tool)))fail(422,"Relatório de código obrigatório");
   return await ingest(env,user,user.project_id,b);
  }
  if(path==="github/webhook"&&method==="POST")return await githubWebhook(req,env);
  if(path==="github/connect"&&method==="POST")return await connectRepository(req,env,adminAuth);
  const adminGithub=path.match(/^github\/admin\/(start|finish|select)$/);
  if(adminGithub&&method==="POST"){
   origin(req);
   const session=await adminAuth(req,env,true);
   if(!session?.csrf)fail(401,"Faça login no painel");
   if(env.SAAS_GH_CALLBACK_URL!==new URL("/saas",req.url).href)fail(503,"Configure a URL de autorização GitHub deste ambiente");
   const action=adminGithub[1],data=await body(req);
   if(action==="start"){
    await batch(env,[
     db(env,"INSERT INTO saas_workspaces(id,name,created) VALUES (?,?,?) ON CONFLICT(id) DO NOTHING",adminTenantId,"Blindora",now()),
     db(env,"INSERT INTO saas_projects(workspace_id,id,name,created) VALUES (?,?,?,?) ON CONFLICT(workspace_id,id) DO NOTHING",adminTenantId,adminProjectId,"GitHub",now())
    ]);
   }
   return json(await ownerGithub(env,{workspace_id:adminTenantId,csrf:"admin:"+session.csrf},data,action,adminProjectId));
  }
  if(path==="admin/billing"&&["GET","POST","PATCH"].includes(method)){
   await adminAuth(req,env,method!=="GET");
   if(method==="GET"){const w=new URL(req.url).searchParams.get("workspaceId");if(!/^[a-f0-9-]{36}$/.test(w||""))fail(422,"Organização inválida");return json(await billingView(env,w))}
   origin(req);return json(await billingWrite(env,await body(req),method),method==="POST"?201:200);
  }
  if(path==="recovery/request"&&method==="POST"){
   origin(req);const b=await body(req);return json(await recoveryRequest(env,req,emailOf(b.email)));
  }
  if(path==="admin/organizations"&&method==="GET"){
   await adminAuth(req,env,false);return json(await listOrganizations(env));
  }
  if(path==="admin/plan"&&method==="POST"){
   await adminAuth(req,env,true);origin(req);return json(await setPlan(env,await body(req)));
  }
  if(path==="admin/trust"&&method==="GET"){await adminAuth(req,env,false);return json(await adminTrust(env))}
  if(path==="admin/trust/file"&&method==="GET"){await adminAuth(req,env,false);return await authorizationFile(env,new URL(req.url).searchParams)}
  const trust={"admin/trust/active":decideActive,"admin/trust/block":setBlock,"admin/trust/report":closeReport}[path];
  if(trust&&method==="POST"){await adminAuth(req,env,true);origin(req);return json(await trust(env,await body(req)))}
  if(path==="admin/recovery"&&method==="POST"){
   await adminAuth(req,env,true);origin(req);
   const b=await body(req),email=emailOf(b.email);
   const u=await db(env,"SELECT id FROM saas_users WHERE email=?",email).first();if(!u)fail(404,"Conta não encontrada");
   const token=random(),expires=now()+1800;
   await db(env,"INSERT INTO saas_recovery_tokens(user_id,token_hash,expires) VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET token_hash=excluded.token_hash,expires=excluded.expires",u.id,await digest(token),expires).run();
   return json({token,expires},201);
  }
  if(path==="recovery"&&method==="POST"){
   origin(req);const b=await body(req),password=bounded(b.password,128);
   if(!(/^[a-f0-9]{64}$/).test(b.token||""))fail(422,"Código inválido ou expirado");
   requireStrong(password);
   const tokenHash=await digest(b.token);
   if(!await db(env,"SELECT user_id FROM saas_recovery_tokens WHERE token_hash=? AND expires>?",tokenHash,now()).first())fail(422,"Código inválido ou expirado");
   const salt=random(),hash=await passwordHash(password,salt);
   const result=await db(env,"UPDATE saas_users SET salt=?,password_hash=? WHERE id=(SELECT user_id FROM saas_recovery_tokens WHERE token_hash=? AND expires>?)",salt,hash,tokenHash,now()).run();
   if(Number(result.meta?.changes)!==1)fail(422,"Código inválido ou expirado");
   return json({ok:true});
  }
  if(path==="provision"&&method==="POST")return await provision(req,env,adminAuth);
  if(path==="login"&&method==="POST")return await login(req,env);
  const user=await auth(req,env,!["GET","HEAD"].includes(method));
  // A suspended customer can still leave, export and delete their data.
  if(!["session","logout","export","organization"].includes(path)&&await accountBlocked(env,user.workspace_id))fail(403,"Esta conta está suspensa. Fale com o atendimento");
  const githubFlow=path.match(/^github\/(start|finish|select)$/);
  if(githubFlow&&method==="POST"){
   if(!customerGithub(env))fail(404,"A conexão com o GitHub ainda não está disponível");
   if(user.role!=="owner")fail(403,"Apenas responsável");
   if(!isSite(env,new URL(req.url))&&env.SAAS_GH_CALLBACK_URL!==new URL("/saas",req.url).href)fail(503,"Configure a URL de autorização GitHub deste ambiente");
   const data=await body(req),action=githubFlow[1];
   if(action!=="finish"){
    if(!/^[a-f0-9-]{36}$/.test(data.projectId||""))fail(422,"Projeto inválido");
    await project(env,user,data.projectId);
   }
   return json(await ownerGithub(env,user,data,action,data.projectId));
  }
  if(path==="email/preferences"&&method==="GET")return json(await emailSettings(env,user));
  if(path==="email/preferences"&&method==="POST")return json(await emailPreferences(env,user,await body(req)));
  if(path==="email/verify/request"&&method==="POST")return json(await verifyRequest(env,user));
  if(path==="email/verify/confirm"&&method==="POST")return json(await verifyConfirm(env,user,await body(req)));
  if(path==="checkup"&&method==="GET")return json(await checkupView(env,user));
  if(path==="checkup"&&method==="POST")return json(await checkupSave(env,user,await body(req)));
  if(path==="checkup/microsoft/start"&&method==="POST")return json(await microsoftStart(env,user));
  if(path==="checkup/microsoft/finish"&&method==="POST")return json(await microsoftFinish(env,user,await body(req)));
  if(path==="billing"&&method==="GET")return json(await billingView(env,user.workspace_id));
  if(path==="overview"&&method==="GET")return json(await overview(env,user));
  if(path==="plan"&&method==="GET")return json({...await planView(env,user.workspace_id),limits:await entitlement(env,user.workspace_id),usage:await planUsage(env,user.workspace_id)});
  if(path==="subscription"&&method==="POST")return json(await checkout(env,user,await body(req),fetch,new URL(req.url).origin));
  if(path==="subscription"&&method==="DELETE")return json(await cancelSubscription(env,user));
  if(path==="password"&&method==="POST")return json(await changePassword(env,user,await body(req)));
  if(path==="export"&&method==="GET")return json(await exportData(env,user),200,{"Content-Disposition":'attachment; filename="blindora-dados.json"'});
  if(path==="organization"&&method==="DELETE")return json(await removeOrganization(env,user,await body(req),cancelSubscription),200,{"Set-Cookie":"fluxopen_saas=; HttpOnly; Secure; SameSite=Strict; Path=/api/saas; Max-Age=0"});
  if(path==="session"&&method==="GET")return json({csrf:user.csrf,role:user.role,workspaceId:user.workspace_id});
  if(path==="logout"&&method==="POST"){
   const token=(req.headers.get("cookie")||"").split(";").map(x=>x.trim()).find(x=>x.startsWith("fluxopen_saas=")).slice(14);
   await db(env,"DELETE FROM saas_sessions WHERE token_hash=? AND user_id=?",await digest(token),user.id).run();
   return json({ok:true},200,{"Set-Cookie":"fluxopen_saas=; HttpOnly; Secure; SameSite=Strict; Path=/api/saas; Max-Age=0"});
  }
  if(path==="members"){
   if(method==="GET")return json((await db(env,"SELECT id,email,role,created FROM saas_users WHERE workspace_id=? ORDER BY created LIMIT 100",user.workspace_id).all()).results);
   if(method==="DELETE")return json(await removeMember(env,user,(await body(req)).id));
   if(method==="POST"){if(user.role!=="owner")fail(403,"Apenas responsável");
    const b=await body(req),email=emailOf(b.email),password=bounded(b.password,128);
    if(!["member","viewer"].includes(b.role))fail(422,"Perfil inválido");requireStrong(password,email);
    if(await db(env,"SELECT id FROM saas_users WHERE email=?",email).first())fail(409,"Conta indisponível");
    const uid=id(),salt=random(),hash=await passwordHash(password,salt);
    await db(env,"INSERT INTO saas_users(id,workspace_id,email,salt,password_hash,role,created) VALUES (?,?,?,?,?,?,?)",uid,user.workspace_id,email,salt,hash,b.role,now()).run();return json({id:uid},201);
   }
  }
  if(path==="projects"){
   if(method==="GET")return json((await db(env,"SELECT id,name,created FROM saas_projects WHERE workspace_id=? ORDER BY created DESC LIMIT 500",user.workspace_id).all()).results);
   if(method==="POST"){const b=await body(req),name=bounded(b.name,120),pid=id();
    await db(env,"INSERT INTO saas_projects(workspace_id,id,name,created) VALUES (?,?,?,?)",user.workspace_id,pid,name,now()).run();return json({id:pid,name},201);}
  }
  const incident=path.match(/^projects\/([a-f0-9-]{36})\/incidents(?:\/([a-f0-9]{32}))?$/);
  if(incident){
   const [,pid,iid]=incident;await project(env,user,pid);
   if(method==="GET")return json(iid?await incidentHistory(env,user,pid,iid):await incidentsView(env,user,pid));
   if(method==="PATCH"&&!iid)return json(await changeIncident(env,user,pid,await body(req)));
   fail(404,"Rota não encontrada");
  }
  const scan=path.match(/^projects\/([a-f0-9-]{36})\/scans(?:\/([a-f0-9]{32})(\.html)?)?$/);
  if(scan){
   const [,pid,sid,html]=scan;await project(env,user,pid);
   if(!sid&&method==="GET")return json(await listScans(env,user,pid));
   if(!sid&&method==="POST")return json(await startScan(env,user,pid,await body(req),{origin:env.PUBLIC_ORIGIN||new URL(req.url).origin,ensureDomain}),201);
   if(sid&&method==="GET"){
    const r=await scanReport(env,user,pid,sid,html?"html":"json");
    if(!html)return json(r.report);
    return new Response(r.html,{headers:{"Content-Type":"text/html; charset=utf-8","Cache-Control":"no-store","X-Content-Type-Options":"nosniff","Content-Security-Policy":"default-src 'none'; style-src 'unsafe-inline'; font-src data:; sandbox","Content-Disposition":'attachment; filename="'+r.name+'"'}});
   }
  }
  const activeRequest=path.match(/^projects\/([a-f0-9-]{36})\/active-request$/);
  if(activeRequest&&method==="POST"){await project(env,user,activeRequest[1]);return json(await requestActive(env,user,activeRequest[1],await body(req,1500000),ensureDomain),201)}
  const extra=path.match(/^projects\/([a-f0-9-]{36})\/(schedule|assistant)$/);
  if(extra&&method==="POST"){
   const [,pid,what]=extra;await project(env,user,pid);
   return json(what==="schedule"?await setSchedule(env,user,pid,await body(req)):await assistant(env,user,pid,await body(req)));
  }
  const comparison=path.match(/^projects\/([a-f0-9-]{36})\/reports\/compare$/);
  if(comparison&&method==="GET"){
   const pid=comparison[1],url=new URL(req.url);await project(env,user,pid);
   const scope=[user.workspace_id,pid],before=url.searchParams.get("before"),after=url.searchParams.get("after");
   if(!/^[a-f0-9-]{36}$/.test(before||"")||!/^[a-f0-9-]{36}$/.test(after||"")||before===after)fail(422,"Selecione duas execuções distintas");
   const lookup=async rid=>db(env,"SELECT id,asset_id,modules,created FROM saas_reports WHERE workspace_id=? AND project_id=? AND id=?",...scope,rid).first();
   const a=await lookup(before),b=await lookup(after);
   if(!a||!b)fail(404,"Relatório não encontrado");
   if(!a.asset_id||a.asset_id!==b.asset_id||a.created>b.created)fail(422,"Compare execuções do mesmo ativo em ordem cronológica");
   const read=async rid=>(await db(env,"SELECT f.id,f.tool,f.rule_id,f.location FROM saas_observations o JOIN saas_findings f ON f.workspace_id=o.workspace_id AND f.project_id=o.project_id AND f.id=o.finding_id WHERE o.workspace_id=? AND o.project_id=? AND o.report_id=? ORDER BY f.id LIMIT 20001",...scope,rid).all()).results;
   const old=await read(before),current=await read(after);
   const oldIds=new Set(old.map(x=>x.id)),currentIds=new Set(current.map(x=>x.id));
   const coverage=JSON.parse(b.modules).filter(m=>["completed","ok"].includes(m.status)).map(m=>m.tool);
   const newFindings=current.filter(x=>!oldIds.has(x.id)),persisting=current.filter(x=>oldIds.has(x.id)),notObserved=old.filter(x=>!currentIds.has(x.id));
   return json({newCount:newFindings.length,persistingCount:persisting.length,notObservedCount:notObserved.length,notComparableCount:notObserved.filter(x=>!coverage.includes(x.tool)).length,newFindings:newFindings.slice(0,100),persisting:persisting.slice(0,100),notObserved:notObserved.slice(0,100),note:"Ausência não confirma correção; relatórios podem ter importação incompleta."});
  }
  const match=path.match(/^projects\/([a-f0-9-]{36})(?:\/(assets|findings|github|authorization|reports|runner|security)(?:\/([a-f0-9]{64}))?)?$/);
  if(!match)fail(404,"Rota não encontrada");
  const [,pid,section,fid]=match,p=await project(env,user,pid);
  if(!section&&method==="GET")return json(p);
  if(!section&&method==="DELETE")return json(await removeProject(env,user,p,await body(req)));
  if(section==="security"&&!fid){
   if(method==="GET")return json(await securityView(env,user,pid));
   if(method==="POST")return json(await enrollAgent(env,user,pid,await body(req)),201);
   if(method==="DELETE")return json(await revokeAgent(env,user,pid,await body(req)));
  }
  if(section==="runner"&&!fid&&["POST","DELETE"].includes(method)){
   if(user.role!=="owner")fail(403,"Apenas responsável");
   if(method==="DELETE"){await db(env,"DELETE FROM saas_runner_tokens WHERE workspace_id=? AND project_id=?",user.workspace_id,pid).run();return json({ok:true});}
   const token=random(),expires=now()+30*86400;
   await db(env,"INSERT INTO saas_runner_tokens(workspace_id,project_id,token_hash,created_by,expires) VALUES (?,?,?,?,?) ON CONFLICT(workspace_id,project_id) DO UPDATE SET token_hash=excluded.token_hash,created_by=excluded.created_by,expires=excluded.expires",user.workspace_id,pid,await digest(token),user.id,expires).run();
   return json({token,expires},201);
  }
  if(section==="authorization"&&!fid&&method==="POST")return await authorization(env,user,pid,await body(req));
  if(section==="reports"&&!fid){
   if(method==="POST")return await createReport(env,user,pid,await body(req));
   if(method==="GET"){const rows=(await db(env,"SELECT id,asset_id,commit_sha,modules,provenance,created FROM saas_reports WHERE workspace_id=? AND project_id=? ORDER BY created DESC LIMIT 100",user.workspace_id,pid).all()).results;return json(rows.map(r=>({...r,modules:JSON.parse(r.modules)})));}
  }
  if(section==="github"&&!fid&&method==="GET"){
   const connections=(await db(env,"SELECT repository_id,full_name,default_branch,connected FROM saas_github_connections WHERE workspace_id=? AND project_id=? LIMIT 100",user.workspace_id,pid).all()).results;
   const events=(await db(env,"SELECT repository_id,kind,ref,commit_sha,received FROM saas_github_events WHERE workspace_id=? AND project_id=? ORDER BY received DESC LIMIT 100",user.workspace_id,pid).all()).results;
   return json({connections,events,...(customerGithub(env)?{code:await listCode(env,user,pid)}:{})});
  }
  if(section==="github"&&!fid&&["POST","DELETE"].includes(method)){
   if(!customerGithub(env))fail(404,"A análise de código ainda não está disponível");
   const b=await body(req);
   return method==="POST"?json(await startCode(env,user,pid,b,env.PUBLIC_ORIGIN||new URL(req.url).origin),202):json(await unlinkCode(env,user,pid,b));
  }
  if(section==="assets"&&!fid){
   if(method==="GET")return json((await db(env,"SELECT a.id,a.kind,a.environment,a.locator,a.created,z.verified_at,z.expires AS proof_expires,CASE WHEN z.verified_at=0 AND z.expires>? THEN z.challenge END AS challenge,d.relation,d.active_status,d.decision_note FROM saas_assets a LEFT JOIN saas_site_declarations d ON d.workspace_id=a.workspace_id AND d.project_id=a.project_id AND d.asset_id=a.id LEFT JOIN saas_authorizations z ON z.workspace_id=a.workspace_id AND z.project_id=a.project_id AND z.asset_id=a.id WHERE a.workspace_id=? AND a.project_id=? LIMIT 500",now(),user.workspace_id,pid).all()).results);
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
   if(!fid&&method==="GET")return json((await db(env,"SELECT f.id,f.tool,f.rule_id,f.location,f.severity,f.title,f.status,f.first_seen,f.last_seen,f.occurrences,d.package,d.installed,d.fixed,d.line FROM saas_findings f LEFT JOIN saas_finding_details d ON d.workspace_id=f.workspace_id AND d.project_id=f.project_id AND d.finding_id=f.id WHERE f.workspace_id=? AND f.project_id=? ORDER BY (f.status IN ('accepted_risk','resolved_manual')),CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 WHEN 'warning' THEN 4 ELSE 5 END,f.last_seen DESC LIMIT 500",user.workspace_id,pid).all()).results);
   if(!fid&&method==="POST")return await ingest(env,user,pid,await body(req));
   if(fid&&method==="GET"){
    const item=await db(env,"SELECT f.*,d.package,d.installed,d.fixed,d.line FROM saas_findings f LEFT JOIN saas_finding_details d ON d.workspace_id=f.workspace_id AND d.project_id=f.project_id AND d.finding_id=f.id WHERE f.workspace_id=? AND f.project_id=? AND f.id=?",user.workspace_id,pid,fid).first();
    if(!item)fail(404,"Achado não encontrado");
    const observations=(await db(env,"SELECT report_id,seen FROM saas_observations WHERE workspace_id=? AND project_id=? AND finding_id=? ORDER BY seen DESC LIMIT 100",user.workspace_id,pid,fid).all()).results;
    const history=(await db(env,"SELECT actor_id,status,created FROM saas_finding_history WHERE workspace_id=? AND project_id=? AND finding_id=? ORDER BY created DESC LIMIT 100",user.workspace_id,pid,fid).all()).results;
    const assignment=await db(env,"SELECT user_id FROM saas_finding_assignments WHERE workspace_id=? AND project_id=? AND finding_id=?",user.workspace_id,pid,fid).first();
    return json({...item,observations,history,assignment});
   }
   if(fid&&method==="PATCH"){
    const b=await body(req);if(!["open","reviewing","accepted_risk","resolved_manual"].includes(b.status))fail(422,"Status inválido");
    const existing=await db(env,"SELECT id FROM saas_findings WHERE workspace_id=? AND project_id=? AND id=?",user.workspace_id,pid,fid).first();if(!existing)fail(404,"Achado não encontrado");
    const statements=[db(env,"UPDATE saas_findings SET status=? WHERE workspace_id=? AND project_id=? AND id=?",b.status,user.workspace_id,pid,fid),db(env,"INSERT INTO saas_finding_history(id,workspace_id,project_id,finding_id,actor_id,status,created) VALUES (?,?,?,?,?,?,?)",id(),user.workspace_id,pid,fid,user.id,b.status,now())];
    if(b.assigneeId!==undefined){
     if(b.assigneeId===null)statements.push(db(env,"DELETE FROM saas_finding_assignments WHERE workspace_id=? AND project_id=? AND finding_id=?",user.workspace_id,pid,fid));
     else {if(!await db(env,"SELECT id FROM saas_users WHERE workspace_id=? AND id=?",user.workspace_id,b.assigneeId).first())fail(422,"Responsável fora da organização");
      statements.push(db(env,"INSERT INTO saas_finding_assignments(workspace_id,project_id,finding_id,user_id) VALUES (?,?,?,?) ON CONFLICT(workspace_id,project_id,finding_id) DO UPDATE SET user_id=excluded.user_id",user.workspace_id,pid,fid,b.assigneeId));}
    }
    await batch(env,statements);return json({id:fid,status:b.status});
   }
  }
  fail(404,"Rota não encontrada");
 }catch(e){if(String(e?.message||"").includes("workspace quota"))return json({detail:"Limite de utilização atingido"},429);return e instanceof HttpError||Number.isInteger(e?.status)?json({detail:e.message},e.status):json({detail:"Erro interno"},500);}
}
