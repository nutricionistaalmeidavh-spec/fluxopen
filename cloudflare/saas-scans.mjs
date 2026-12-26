// Customer web audits: domain proven by DNS, explicit confirmation, plan quota, private executor.
import {q,now,fail,random} from "./saas-core.mjs";
import {normalizeTarget,validateReport} from "./scope.mjs";
import {dispatchAudit,executorUrl,HOSTED_PASSIVE,HOSTED_ACTIVE} from "./executor.mjs";
import {entitlement,planUsage} from "./saas-plans.mjs";
import {requireTrust,recordAudit,activeApproved} from "./saas-trust.mjs";
import {buildFriendlyReport,renderFriendlyHtml,friendlyReportFilename} from "./friendly.mjs";
// Recurring audits repeat only the catalogued-flaw test, never injection or file guessing.
const SCHEDULED_KNOWN=[...HOSTED_PASSIVE,"nuclei"];
const severities=new Set(["info","low","medium","high","critical","warning"]);
async function webAsset(env,user,pid,assetId){
 if(!/^[a-f0-9-]{36}$/.test(assetId||""))fail(422,"Escolha o site");
 const asset=await q(env,"SELECT id,locator,kind FROM saas_assets WHERE workspace_id=? AND project_id=? AND id=?",user.workspace_id,pid,assetId).first();
 if(!asset||asset.kind!=="web")fail(404,"Site não encontrado");
 return asset;
}
export async function startScan(env,user,pid,b,{origin,ensureDomain,tools:chosen}){
 if(!executorUrl(env))fail(503,"Auditoria web ainda não disponível neste ambiente");
 const mode=b.mode==="active"?"active":b.mode==="passive"?"passive":fail(422,"Escolha o tipo de auditoria");
 if(b.authorized!==true)fail(422,"Confirme que você tem autorização para auditar este site");
 if(mode==="active"&&b.confirmActive!==true)fail(422,"Confirme a autorização específica para testes ativos");
 const w=user.workspace_id,asset=await webAsset(env,user,pid,b.assetId),url=normalizeTarget(asset.locator);
 const t=now(),running=await q(env,"SELECT COUNT(*) AS n,SUM(asset_id=?) AS same FROM saas_scans WHERE workspace_id=? AND status IN ('queued','running')",asset.id,w).first();
 if(Number(running.same))fail(409,"Já existe uma auditoria deste site em andamento");
 if(Number(running.n)>=2)fail(429,"Aguarde uma das auditorias em andamento terminar");
 const plan=await entitlement(env,w),used=await planUsage(env,w);
 if(mode==="active"&&!plan.active)fail(402,"Testes ativos fazem parte dos planos Pro e Agência");
 if(plan.scansPerWeek){
  const day=x=>new Date(x*1000).toLocaleDateString("pt-BR",{timeZone:"America/Sao_Paulo"});
  if(used.scansThisWeek>=plan.scansPerWeek)fail(402,"O plano grátis permite "+plan.scansPerWeek+" auditoria por semana. A próxima libera em "+day(used.nextFree)+". Para auditar antes, contrate o Pro ou o Agência");
  // Opening more accounts does not multiply the allowance of one site, and failures cannot be repeated forever.
  const host=new URL(url).hostname,site=(await q(env,"SELECT SUM(status<>'failed') AS n,COUNT(*) AS tries FROM saas_scans WHERE created>? AND status<>'rejected' AND (url LIKE ? OR url LIKE ? OR url LIKE ? OR url LIKE ?)",now()-7*86400,...["https://","http://"].flatMap(x=>[x+host+"/%",x+host+":%"])).first());
  if(Number(site.n)>=plan.scansPerWeek||Number(site.tries)>=3)fail(402,"Este site já foi auditado nesta semana. Aguarde ou contrate o Pro ou o Agência");
 }else if(used.scansThisMonth>=plan.scansPerMonth)fail(402,"Você já usou as "+plan.scansPerMonth+" auditorias deste mês no plano "+plan.name);
 if(used.domainsThisMonth>=plan.domains&&!await q(env,"SELECT id FROM saas_scans WHERE workspace_id=? AND asset_id=? AND created>=? LIMIT 1",w,asset.id,now()-31*86400).first())fail(402,"O plano "+plan.name+" permite auditar "+plan.domains+" site(s) por mês");
 const declared=await requireTrust(env,user,pid,asset,url,mode);
 await ensureDomain(env,user,pid,asset);
 // Protects the operator's executor budget regardless of the number of accounts.
 const cap=Number(env.SAAS_DAILY_SCAN_LIMIT||60);
 if(Number((await q(env,"SELECT COUNT(*) AS n FROM saas_scans WHERE created>=?",t-86400).first()).n)>=cap)fail(429,"Limite diário de auditorias do serviço atingido. Tente amanhã.");
 const id=random(16),tools=chosen||(mode==="active"?[...HOSTED_PASSIVE,...HOSTED_ACTIVE]:HOSTED_PASSIVE);
 await q(env,"INSERT INTO saas_scans(workspace_id,project_id,id,asset_id,url,tools,mode,status,created_by,created,updated) VALUES(?,?,?,?,?,?,?,'queued',?,?,?)",w,pid,id,asset.id,url,JSON.stringify(tools),mode,user.id,t,t).run();
 // No evidence, no audit: the record is saved before the executor is called.
 await recordAudit(env,user,declared,{scan:id,url,mode,scheduled:b.scheduled===true});
 try{await dispatchAudit(env,{id,url,tools,mode,origin,kind:"saas"})}
 catch(e){
  // Not charged against the monthly quota: the audit never ran.
  await q(env,"UPDATE saas_scans SET status='rejected',error=?,updated=? WHERE id=?",String(e.message).slice(0,300),now(),id).run();throw e;
 }
 await q(env,"UPDATE saas_scans SET status='running',updated=? WHERE id=? AND status='queued'",now(),id).run();
 return {id,status:"running"};
}
export async function listScans(env,user,pid){
 const rows=(await q(env,"SELECT id,asset_id,url,mode,status,error,created,updated,report_id FROM saas_scans WHERE workspace_id=? AND project_id=? ORDER BY created DESC,id LIMIT 50",user.workspace_id,pid).all()).results;
 const schedules=(await q(env,"SELECT s.asset_id,s.frequency,s.next_run,s.last_error,k.asset_id IS NOT NULL AS known FROM saas_scan_schedules s LEFT JOIN saas_schedule_known k USING(workspace_id,project_id,asset_id) WHERE s.workspace_id=? AND s.project_id=?",user.workspace_id,pid).all()).results;
 return {available:!!executorUrl(env),scans:rows,schedules};
}
export async function scanReport(env,user,pid,id,format){
 const row=await q(env,"SELECT report FROM saas_scans WHERE workspace_id=? AND project_id=? AND id=?",user.workspace_id,pid,id).first();
 if(!row?.report)fail(404,"Relatório ainda não disponível");
 const report=JSON.parse(row.report);report.friendly=buildFriendlyReport(report);
 if(format==="html")return {html:renderFriendlyHtml(report),name:friendlyReportFilename(report,"html")};
 return {report};
}
export function reportFindings(report,fallback){
 const clean=(v,n,other)=>String(v||"").replace(/[\x00-\x1f\x7f]+/g," ").trim().slice(0,n)||other;
 return report.findings.map(f=>{
  let location=fallback;
  try{const u=new URL(f.url);if(["http:","https:"].includes(u.protocol)&&!u.username&&!u.password){u.search="";u.hash="";const s=u.toString();if(s.length<=300&&!s.includes(".."))location=s}}catch{}
  const s=f.severity.toLowerCase();
  return {tool:f.tool,ruleId:clean(f.rule_id,120,f.tool),location,title:clean(f.title,180,"Alerta do "+f.tool),severity:severities.has(s)?s:s.startsWith("info")?"info":"warning"};
 }).filter(f=>!/\b(?:token|secret|password)=/i.test(f.location));
}
export async function finishScan(env,report,{ingest,createReport}){
 const row=await q(env,"SELECT * FROM saas_scans WHERE id=?",report.id).first();
 if(!row)fail(404,"Auditoria não localizada");
 validateReport(report,row);
 const saved=await q(env,"UPDATE saas_scans SET report=?,status=?,error=?,updated=? WHERE id=? AND status IN ('queued','running') AND report IS NULL",JSON.stringify(report),report.status,report.status==="failed"?String(report.error||"Nenhum módulo concluiu a análise").slice(0,300):null,now(),report.id).run();
 if(Number(saved.meta?.changes)!==1)fail(409,"Auditoria já finalizada");
 const user={id:row.created_by,workspace_id:row.workspace_id},counts={};
 const findings=reportFindings(report,row.url);
 for(const f of findings)counts[f.tool]=(counts[f.tool]||0)+1;
 const created=await (await createReport(env,user,row.project_id,{assetId:row.asset_id,modules:report.modules.map(m=>({tool:m.tool,status:m.status,findings:counts[m.tool]||0}))})).json();
 for(let i=0;i<findings.length;i+=40)await ingest(env,user,row.project_id,{reportId:created.id,findings:findings.slice(i,i+40)});
 await q(env,"UPDATE saas_scans SET report_id=? WHERE id=?",created.id,report.id).run();
}
export async function setSchedule(env,user,pid,b){
 const asset=await webAsset(env,user,pid,b.assetId);
 const forget=q(env,"DELETE FROM saas_schedule_known WHERE workspace_id=? AND project_id=? AND asset_id=?",user.workspace_id,pid,asset.id);
 if(b.frequency==="off"){await forget.run();await q(env,"DELETE FROM saas_scan_schedules WHERE workspace_id=? AND project_id=? AND asset_id=?",user.workspace_id,pid,asset.id).run();return {ok:true}}
 if(!["daily","weekly"].includes(b.frequency))fail(422,"Frequência inválida");
 if(b.authorized!==true)fail(422,"Confirme que você tem autorização para auditar este site");
 const plan=await entitlement(env,user.workspace_id);
 if(!plan.schedule||b.frequency==="daily"&&plan.schedule!=="daily")fail(402,b.frequency==="daily"?"O monitoramento diário faz parte do plano Agência":"O monitoramento automático faz parte dos planos Pro e Agência");
 const known=b.known===true;
 if(known&&!await activeApproved(env,user.workspace_id,pid,asset.id))fail(403,"Para procurar falhas conhecidas, peça antes a liberação dos testes ativos em Autorização do site");
 await q(env,"INSERT INTO saas_scan_schedules(workspace_id,project_id,asset_id,frequency,next_run,created_by) VALUES(?,?,?,?,?,?) ON CONFLICT(workspace_id,project_id,asset_id) DO UPDATE SET frequency=excluded.frequency,created_by=excluded.created_by,last_error=NULL",user.workspace_id,pid,asset.id,b.frequency,now(),user.id).run();
 if(known)await q(env,"INSERT INTO saas_schedule_known(workspace_id,project_id,asset_id,created) VALUES(?,?,?,?) ON CONFLICT DO NOTHING",user.workspace_id,pid,asset.id,now()).run();
 else await forget.run();
 return {ok:true};
}
/** Cron. Conservative unless the customer asked for known flaws on an approved site. Every audit passes through the same checks as manual ones. */
export async function runSchedules(env,deps){
 if(!executorUrl(env)||!deps.origin)return 0;
 const t=now(),due=(await q(env,"SELECT s.*,u.role,k.asset_id IS NOT NULL AS known FROM saas_scan_schedules s LEFT JOIN saas_schedule_known k USING(workspace_id,project_id,asset_id) JOIN saas_users u ON u.id=s.created_by AND u.workspace_id=s.workspace_id WHERE s.next_run<=? ORDER BY s.next_run LIMIT 3",t).all()).results;
 let sent=0;
 for(const s of due){
  const next=t+(s.frequency==="daily"?86400:7*86400);
  // Advance first: a failure never becomes a retry loop.
  const claim=await q(env,"UPDATE saas_scan_schedules SET next_run=? WHERE workspace_id=? AND project_id=? AND asset_id=? AND next_run=?",next,s.workspace_id,s.project_id,s.asset_id,s.next_run).run();
  if(Number(claim.meta?.changes)!==1)continue;
  let error=null;
  try{
   const plan=await entitlement(env,s.workspace_id);
   if(s.role==="viewer"||!plan.schedule||s.frequency==="daily"&&plan.schedule!=="daily")fail(402,"O plano atual não inclui este monitoramento");
   // Without a valid approval the site keeps its conservative audit, and the panel says what was left out.
   const known=!!s.known&&plan.active&&await activeApproved(env,s.workspace_id,s.project_id,s.asset_id);
   await startScan(env,{id:s.created_by,workspace_id:s.workspace_id,role:s.role},s.project_id,{assetId:s.asset_id,mode:known?"active":"passive",authorized:true,confirmActive:known,scheduled:true},{...deps,tools:known?SCHEDULED_KNOWN:HOSTED_PASSIVE});sent++;
   if(s.known&&!known)error="Falhas conhecidas não foram testadas: os testes ativos deste site não estão liberados";
  }catch(e){error=String(e.message||e).slice(0,200)}
  await q(env,"UPDATE saas_scan_schedules SET last_error=? WHERE workspace_id=? AND project_id=? AND asset_id=?",error,s.workspace_id,s.project_id,s.asset_id).run();
 }
 return sent;
}
