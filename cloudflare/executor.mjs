// Private executor (Modal). The panel signs orders with its own Ed25519 key; no secret is shared.
// The private key is stored encrypted with a key derived from an existing Worker secret.
import {q,now,fail,random,digest} from "./saas-core.mjs";
import {validateReport} from "./scope.mjs";
const enc=new TextEncoder(),dec=new TextDecoder();
const b64=u=>btoa(String.fromCharCode(...new Uint8Array(u))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
const unb64=s=>Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/")),c=>c.charCodeAt(0));
export const HOSTED_PASSIVE=["zap","testssl","httpx","katana","subfinder","email","subdominios","versoes","segredos","wordpress"];
export const HOSTED_ACTIVE=["nuclei","zap-ativo","dados-abertos","portas","ffuf"];
// Same word list as FFUF: kept only for the administrator's own choice.
// "contas" only runs with the two test accounts of the customer.
const HOSTED_EXTRA=["feroxbuster","contas"];
const TOKEN_TTL=5400;
export function executorUrl(env){
 if(!env.MODAL_EXECUTOR_URL)return null;
 let u;try{u=new URL(env.MODAL_EXECUTOR_URL)}catch{return null}
 return u.protocol==="https:"&&!u.username&&!u.password&&u.hostname.endsWith(".modal.run")?u.href:null;
}
async function wrapKey(env){
 const secret=env.SCAN_SIGNING_SECRET?.length>=32?env.SCAN_SIGNING_SECRET:env.ADMIN_PASSWORD;
 if(!secret||secret.length<12)fail(503,"Configure SCAN_SIGNING_SECRET ou ADMIN_PASSWORD");
 const base=await crypto.subtle.importKey("raw",enc.encode(secret),"PBKDF2",false,["deriveKey"]);
 return crypto.subtle.deriveKey({name:"PBKDF2",hash:"SHA-256",salt:enc.encode("blindora-executor-v1"),iterations:100000},base,{name:"AES-GCM",length:256},false,["encrypt","decrypt"]);
}
async function keys(env){
 const wrap=await wrapKey(env);
 for(let attempt=0;attempt<2;attempt++){
  const row=await q(env,"SELECT public_x,secret,iv FROM executor_keys WHERE id=1").first();
  if(row){
   try{
    const jwk=JSON.parse(dec.decode(await crypto.subtle.decrypt({name:"AES-GCM",iv:unb64(row.iv)},wrap,unb64(row.secret))));
    return {x:row.public_x,key:await crypto.subtle.importKey("jwk",jwk,{name:"Ed25519"},false,["sign"])};
   }catch{
    // The wrapping secret was rotated: start a new key pair.
    await q(env,"DELETE FROM executor_keys WHERE id=1 AND public_x=?",row.public_x).run();
   }
  }
  const pair=await crypto.subtle.generateKey({name:"Ed25519"},true,["sign","verify"]);
  const jwk=await crypto.subtle.exportKey("jwk",pair.privateKey),iv=crypto.getRandomValues(new Uint8Array(12));
  const secret=await crypto.subtle.encrypt({name:"AES-GCM",iv},wrap,enc.encode(JSON.stringify({kty:"OKP",crv:"Ed25519",x:jwk.x,d:jwk.d})));
  await q(env,"INSERT INTO executor_keys(id,public_x,secret,iv,created) VALUES(1,?,?,?,?) ON CONFLICT(id) DO NOTHING",jwk.x,b64(secret),b64(iv),now()).run();
 }
 const row=await q(env,"SELECT public_x FROM executor_keys WHERE id=1").first();
 if(!row)fail(503,"Chave do executor indisponível");
 return keys(env);
}
export async function publicKey(env){return {kty:"OKP",crv:"Ed25519",x:(await keys(env)).x};}
/** Sends one audit. The caller has already validated ownership, authorization and quota. */
export async function dispatchAudit(env,{id,url,tools=[],mode,origin,kind,owned,server,accounts,repository,access},fetcher=fetch){
 const target=executorUrl(env);
 if(!target)fail(503,"Executor de auditorias ainda não configurado");
 if(tools.some(t=>![...HOSTED_PASSIVE,...HOSTED_ACTIVE,...HOSTED_EXTRA].includes(t)))fail(422,"SQLmap e Nikto não rodam no executor privado. Desmarque esses módulos.");
 const token=random(),t=now();
 await q(env,"INSERT INTO executor_tokens(scan_id,token_hash,kind,expires) VALUES(?,?,?,?)",id,await digest(token),kind,t+TOKEN_TTL).run();
 try{
  const payload=b64(enc.encode(JSON.stringify({id,...(repository?{kind:"repository",repository,access}:{url,tools,mode}),origin,token,issued:t,expires:t+600,...(owned===true?{owned:true}:{}),...(server===true?{server:true}:{}),...(accounts?{accounts}:{})})));
  const signature=b64(await crypto.subtle.sign({name:"Ed25519"},(await keys(env)).key,enc.encode(payload)));
  const res=await fetcher(target,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({payload,signature}),redirect:"manual",signal:AbortSignal.timeout(45000)});
  if(!res.ok){
   let detail="";try{detail=String((await res.json()).detail||"").slice(0,150)}catch{}
   throw Error("HTTP "+res.status+(detail?" · "+detail:""));
  }
 }catch(e){
  await q(env,"DELETE FROM executor_tokens WHERE scan_id=?",id).run();
  fail(502,"O executor recusou a auditoria: "+String(e.message||e).slice(0,180));
 }
}
/** Single-use bearer per audit. finishCustomer stores customer audits. */
export async function executorCallback(req,env,finishCustomer){
 const token=req.headers.get("authorization")?.match(/^Bearer ([a-f0-9]{64})$/)?.[1];
 if(!token)fail(401,"Credencial inválida");
 const grant=await q(env,"SELECT scan_id,kind FROM executor_tokens WHERE token_hash=? AND expires>?",await digest(token),now()).first();
 if(!grant)fail(401,"Credencial inválida ou já utilizada");
 if(Number(req.headers.get("content-length")||0)>180000)fail(413,"Relatório muito grande");
 const buffer=await req.arrayBuffer();if(buffer.byteLength>180000)fail(413,"Relatório muito grande");
 let report;try{report=JSON.parse(dec.decode(buffer))}catch{fail(400,"Relatório inválido")}
 if(!report||report.id!==grant.scan_id)fail(422,"Identificador inválido");
 if(grant.kind==="saas")await finishCustomer(env,report);
 else{
  const row=await q(env,"SELECT url,tools,mode FROM scans WHERE id=?",report.id).first();
  if(!row)fail(404,"Auditoria não localizada");
  validateReport(report,row);
  const saved=await q(env,"UPDATE scans SET report=?,status=?,updated=?,error=NULL WHERE id=? AND status IN ('queued','running') AND report IS NULL",JSON.stringify(report),report.status,now(),report.id).run();
  if(Number(saved.meta?.changes)!==1)fail(409,"Auditoria já finalizada");
 }
 await q(env,"DELETE FROM executor_tokens WHERE scan_id=?",grant.scan_id).run();
 return {ok:true};
}
/** Cron: an audit whose executor never answered must not stay "running" forever. */
export async function expireAudits(env){
 const t=now(),message="O executor não devolveu o relatório a tempo. Dispare novamente.";
 const expired=(await q(env,"SELECT scan_id,kind FROM executor_tokens WHERE expires<=? LIMIT 20",t).all()).results;
 for(const e of expired){
  for(const table of e.kind==="saas"?["saas_scans","saas_code_scans"]:["scans"])await q(env,"UPDATE "+table+" SET status='failed',error=?,updated=? WHERE id=? AND status IN ('queued','running')",message,t,e.scan_id).run();
  await q(env,"DELETE FROM executor_tokens WHERE scan_id=?",e.scan_id).run();
 }
 return expired.length;
}
