// Who may audit a site: declaration by the customer, approval of active tests, abuse reports and blocks.
import {q,now,fail,batch,permit} from "./saas-core.mjs";
import {notifyDecision,notifyOwner} from "./saas-mail.mjs";
import {TERMS_VERSION} from "./legal.mjs";
import {entitlement} from "./saas-plans.mjs";
export const RELATIONS={owner:"Dono do site",employee:"Funcionário da empresa responsável",contractor:"Prestador de serviço contratado"};
export const STATEMENT="Declaro que sou o responsável por este site ou que tenho autorização do responsável para este teste, e que respondo por essa informação.";
export const DATA_STATEMENT="O banco de dados que o site usa (Supabase ou Firebase) é do responsável pelo site e pode ser consultado neste teste.";
export const SERVER_STATEMENT="O servidor deste site é usado só pela empresa responsável, e as portas dele podem ser testadas.";
export const ACCOUNTS_STATEMENT="As duas contas informadas foram criadas para este teste, em cadastros separados, e não são de clientes reais.";
const YEAR=365*86400,RECORD_YEARS=5,MAX_FILE=1024*1024;
const FILES={"application/pdf":[0x25,0x50,0x44,0x46],"image/png":[0x89,0x50,0x4e,0x47],"image/jpeg":[0xff,0xd8,0xff]};
const line=(v,min,max,message)=>{const s=typeof v==="string"?v.trim():"";if(s.length<min||s.length>max||/[\x00-\x1f\x7f]/.test(s))fail(422,message);return s};
const key=(user,pid,asset)=>[user.workspace_id,pid,asset];
const declaration=(env,w,pid,asset)=>q(env,"SELECT relation,responsible,reference,file_name,active_status,decision_note FROM saas_site_declarations WHERE workspace_id=? AND project_id=? AND asset_id=?",w,pid,asset).first();

/** Validated before a DNS challenge is issued. A new declaration always cancels an earlier approval. */
export function readDeclaration(b){
 if(!Object.hasOwn(RELATIONS,b.relation||""))fail(422,"Informe sua relação com o site");
 const responsible=line(b.responsible,3,120,"Informe o nome do responsável pelo site");
 const reference=b.relation==="owner"&&!String(b.reference||"").trim()?"Declarou ser o dono do site":line(b.reference,15,300,"Diga como o responsável autorizou o teste (mínimo de 15 caracteres)");
 return {relation:b.relation,responsible,reference};
}
export const saveDeclaration=(env,user,pid,asset,d)=>q(env,"INSERT INTO saas_site_declarations(workspace_id,project_id,asset_id,relation,responsible,reference,declared_by,updated) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(workspace_id,project_id,asset_id) DO UPDATE SET relation=excluded.relation,responsible=excluded.responsible,reference=excluded.reference,declared_by=excluded.declared_by,updated=excluded.updated,file_name=NULL,file_type=NULL,file_data=NULL,active_status='none',decision_note=NULL",...key(user,pid,asset),d.relation,d.responsible,d.reference,user.id,now());

export const hostOf=raw=>{
 let s=String(raw||"").trim().toLowerCase();
 try{s=new URL(/^[a-z]+:\/\//.test(s)?s:"https://"+s).hostname.replace(/\.$/,"")}catch{s=""}
 if(s.length>253||!/^[a-z0-9][a-z0-9.-]*\.[a-z0-9-]*[a-z][a-z0-9-]*$/.test(s)||s.includes(".."))fail(422,"Informe um endereço de site válido");
 return s;
};
export const accountBlocked=async(env,w)=>!!await q(env,"SELECT value FROM abuse_blocks WHERE kind='account' AND value=?",w).first();
export async function hostBlocked(env,host){
 // Blocking a domain also covers its subdomains.
 const parts=host.split("."),names=parts.slice(0,-1).map((_,i)=>parts.slice(i).join("."));
 return !!await q(env,"SELECT value FROM abuse_blocks WHERE kind='host' AND value IN ("+names.map(()=>"?").join(",")+") LIMIT 1",...names).first();
}
export const activeApproved=async(env,w,pid,asset)=>(await declaration(env,w,pid,asset))?.active_status==="approved";
/** Runs before every customer audit, manual or scheduled. Returns the declaration that supports it. */
export async function requireTrust(env,user,pid,asset,url,mode){
 if(await accountBlocked(env,user.workspace_id))fail(403,"Esta conta está suspensa. Fale com o atendimento");
 if(await hostBlocked(env,new URL(url).hostname))fail(403,"Este site está bloqueado para auditorias. Fale com o atendimento");
 const d=await declaration(env,user.workspace_id,pid,asset.id);
 if(!d)fail(403,"Declare sua relação com o site e verifique o domínio antes de auditar");
 if(mode==="active"&&d.active_status!=="approved")fail(403,d.active_status==="pending"?"O pedido de testes ativos deste site está em análise":d.active_status==="refused"?"O pedido de testes ativos deste site foi recusado"+(d.decision_note?": "+d.decision_note:""):"Testes ativos precisam de liberação para cada site. Faça o pedido em Autorização do site");
 return d;
}
/** Evidence of who asked for each audit. It outlives the account for legal defence; see the privacy policy. */
export async function recordAudit(env,user,d,{scan,url,mode,scheduled,owned,server,accounts}){
 const email=(await q(env,"SELECT email FROM saas_users WHERE id=?",user.id).first())?.email||"";
 await q(env,"INSERT INTO authorization_records(scan_id,account_id,email,host,url,mode,relation,responsible,reference,statement,terms_version,source,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",scan,user.workspace_id,email,new URL(url).hostname,url,mode,d.relation,d.responsible,d.reference,[STATEMENT,owned&&DATA_STATEMENT,server&&SERVER_STATEMENT,accounts&&ACCOUNTS_STATEMENT].filter(Boolean).join(" "),TERMS_VERSION,scheduled?"schedule":"manual",now()).run();
}
export async function purgeTrust(env){
 const t=now();
 await batch(env,[q(env,"DELETE FROM authorization_records WHERE created<?",t-RECORD_YEARS*YEAR),q(env,"DELETE FROM abuse_reports WHERE created<?",t-RECORD_YEARS*YEAR)]);
}
function readFile(f){
 if(!f)return null;
 const magic=FILES[f.type];if(!magic||typeof f.data!=="string"||!/^[A-Za-z0-9+/]+={0,2}$/.test(f.data))fail(422,"Envie a autorização em PDF, PNG ou JPG");
 if(f.data.length>Math.ceil(MAX_FILE/3)*4)fail(413,"O arquivo pode ter no máximo 1 MB");
 let head;try{head=atob(f.data.slice(0,8))}catch{fail(422,"Arquivo inválido")}
 if(magic.some((x,i)=>head.charCodeAt(i)!==x))fail(422,"O conteúdo do arquivo não corresponde ao tipo informado");
 return {name:line(f.name,1,120,"Nome de arquivo inválido").replace(/[^\p{L}\p{N}._ -]/gu,"_"),type:f.type,data:f.data};
}
export async function requestActive(env,user,pid,b,ensureDomain){
 const asset=await q(env,"SELECT id,locator,kind FROM saas_assets WHERE workspace_id=? AND project_id=? AND id=?",user.workspace_id,pid,String(b.assetId||"")).first();
 if(!asset||asset.kind!=="web")fail(404,"Site não encontrado");
 if(!(await entitlement(env,user.workspace_id)).active)fail(402,"Testes ativos fazem parte dos planos Pro e Agência");
 if(b.authorized!==true)fail(422,"Confirme a declaração de autorização");
 const d=await declaration(env,user.workspace_id,pid,asset.id);
 if(!d)fail(403,"Declare sua relação com o site e verifique o domínio primeiro");
 if(d.active_status==="approved")fail(409,"Os testes ativos deste site já estão liberados");
 const file=readFile(b.file);
 if(d.relation==="contractor"&&!file&&!d.file_name)fail(422,"Prestador precisa anexar a autorização por escrito do responsável");
 await ensureDomain(env,user,pid,asset);
 await q(env,"UPDATE saas_site_declarations SET active_status='pending',decision_note=NULL,requested=?,file_name=COALESCE(?,file_name),file_type=COALESCE(?,file_type),file_data=COALESCE(?,file_data) WHERE workspace_id=? AND project_id=? AND asset_id=?",now(),file?.name??null,file?.type??null,file?.data??null,...key(user,pid,asset.id)).run();
 await notifyOwner(env,"request",new URL(asset.locator).hostname);
 return {status:"pending"};
}
export async function adminTrust(env){
 const all=async(sql,...a)=>(await q(env,sql,...a).all()).results;
 const reports=await all("SELECT id,host,contact,message,created FROM abuse_reports WHERE status='open' ORDER BY created LIMIT 50");
 for(const r of reports)r.accounts=await all("SELECT account_id,MAX(email) AS email,COUNT(*) AS audits,MAX(created) AS last FROM authorization_records WHERE host=? OR host LIKE ? GROUP BY account_id ORDER BY last DESC LIMIT 10",r.host,"%."+r.host);
 return {
  requests:(await all("SELECT d.workspace_id,d.project_id,d.asset_id,d.relation,d.responsible,d.reference,d.file_name,d.requested,a.locator,w.name AS organization,u.email FROM saas_site_declarations d JOIN saas_assets a ON a.workspace_id=d.workspace_id AND a.project_id=d.project_id AND a.id=d.asset_id JOIN saas_workspaces w ON w.id=d.workspace_id LEFT JOIN saas_users u ON u.id=d.declared_by WHERE d.active_status='pending' ORDER BY d.requested LIMIT 50")).map(r=>({...r,relation:RELATIONS[r.relation]||r.relation})),
  reports,blocks:await all("SELECT kind,value,label,reason,created FROM abuse_blocks ORDER BY created DESC LIMIT 200")
 };
}
export async function decideActive(env,b){
 if(typeof b.approve!=="boolean")fail(422,"Decisão inválida");
 const note=b.approve?null:line(b.note,5,200,"Diga o motivo da recusa");
 const r=await q(env,"UPDATE saas_site_declarations SET active_status=?,decision_note=?,decided=? WHERE workspace_id=? AND project_id=? AND asset_id=? AND active_status='pending' AND requested=?",b.approve?"approved":"refused",note,now(),String(b.workspaceId||""),String(b.projectId||""),String(b.assetId||""),Number(b.requested)||0).run();
 // "requested" ties the decision to the request that was on screen.
 if(Number(r.meta?.changes)!==1)fail(409,"O pedido mudou. Atualize a lista e confira de novo");
 const d=await q(env,"SELECT d.declared_by,a.locator FROM saas_site_declarations d JOIN saas_assets a ON a.workspace_id=d.workspace_id AND a.project_id=d.project_id AND a.id=d.asset_id WHERE d.workspace_id=? AND d.project_id=? AND d.asset_id=?",b.workspaceId,b.projectId,b.assetId).first();
 if(d)await notifyDecision(env,{user:d.declared_by,host:new URL(d.locator).hostname,approved:b.approve,note});
 return {ok:true};
}
export async function authorizationFile(env,p){
 const f=await q(env,"SELECT file_name,file_type,file_data FROM saas_site_declarations WHERE workspace_id=? AND project_id=? AND asset_id=?",p.get("workspaceId")||"",p.get("projectId")||"",p.get("assetId")||"").first();
 if(!f?.file_data||!FILES[f.file_type])fail(404,"Arquivo não encontrado");
 return new Response(Uint8Array.from(atob(f.file_data),c=>c.charCodeAt(0)),{headers:{"Content-Type":f.file_type,"Cache-Control":"no-store","X-Content-Type-Options":"nosniff","Content-Security-Policy":"default-src 'none'; sandbox","Content-Disposition":"attachment; filename=\"autorizacao."+{"application/pdf":"pdf","image/png":"png","image/jpeg":"jpg"}[f.file_type]+"\"; filename*=UTF-8''"+encodeURIComponent(f.file_name)}});
}
export async function setBlock(env,b){
 const kind=b.kind==="host"?"host":b.kind==="account"?"account":fail(422,"Tipo inválido");
 const value=kind==="host"?hostOf(b.value):/^[a-f0-9-]{36}$/.test(b.value||"")?b.value:fail(422,"Conta inválida");
 if(b.remove===true){await q(env,"DELETE FROM abuse_blocks WHERE kind=? AND value=?",kind,value).run();return {ok:true}}
 const reason=line(b.reason,5,200,"Diga o motivo do bloqueio");
 const label=kind==="host"?value:(await q(env,"SELECT name FROM saas_workspaces WHERE id=?",value).first())?.name||"Conta excluída";
 await q(env,"INSERT INTO abuse_blocks(kind,value,label,reason,created) VALUES(?,?,?,?,?) ON CONFLICT(kind,value) DO UPDATE SET reason=excluded.reason",kind,value,label,reason,now()).run();
 return {ok:true};
}
export async function closeReport(env,b){
 const r=await q(env,"UPDATE abuse_reports SET status='closed' WHERE id=? AND status='open'",String(b.id||"")).run();
 if(Number(r.meta?.changes)!==1)fail(404,"Denúncia não encontrada");
 return {ok:true};
}
export async function fileReport(env,req){
 const raw=await req.text();if(raw.length>12000)fail(413,"Mensagem muito grande");
 const f=new URLSearchParams(raw);
 if(f.get("empresa"))return; // Honeypot: people never see this field.
 const host=hostOf(f.get("site")),contact=line(f.get("contato"),5,200,"Informe um e-mail ou telefone para retorno");
 const message=String(f.get("mensagem")||"").replace(/[\x00-\x1f\x7f]+/g," ").trim();
 if(message.length<15||message.length>2000)fail(422,"Conte o que aconteceu em pelo menos 15 caracteres");
 if(!await permit(env,"abuse:"+String(req.headers.get("cf-connecting-ip")||"unknown"),5))fail(429,"Muitas denúncias deste endereço. Tente em uma hora");
 await q(env,"INSERT INTO abuse_reports(id,host,contact,message,status,created) VALUES(?,?,?,?,'open',?)",crypto.randomUUID(),host,contact,message,now()).run();
 await notifyOwner(env,"report",host);
}
