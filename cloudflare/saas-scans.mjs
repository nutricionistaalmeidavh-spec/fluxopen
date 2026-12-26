// Customer web audits: domain proven by DNS, explicit confirmation, plan quota, private executor.
import {q,now,fail,random} from "./saas-core.mjs";
import {normalizeTarget,validateReport} from "./scope.mjs";
import {dispatchAudit,executorUrl,HOSTED_PASSIVE,HOSTED_ACTIVE} from "./executor.mjs";
import {entitlement,planUsage,FREE_WINDOW} from "./saas-plans.mjs";
import {requireTrust,recordAudit,activeApproved} from "./saas-trust.mjs";
import {notifyNews} from "./saas-mail.mjs";
import {buildFriendlyReport,renderFriendlyHtml,friendlyReportFilename} from "./friendly.mjs";
// Recurring audits repeat only the catalogued-flaw test, never injection or file guessing.
const WEEK=7*86400,RETRY=600;
const SCHEDULED_KNOWN=[...HOSTED_PASSIVE,"nuclei"];
const severities=new Set(["info","low","medium","high","critical","warning"]);
async function webAsset(env,user,pid,assetId){
 if(!/^[a-f0-9-]{36}$/.test(assetId||""))fail(422,"Escolha o site");
 const asset=await q(env,"SELECT id,locator,kind FROM saas_assets WHERE workspace_id=? AND project_id=? AND id=?",user.workspace_id,pid,assetId).first();
 if(!asset||asset.kind!=="web")fail(404,"Site não encontrado");
 return asset;
}
/** Two accounts made for the test. They go inside the order to the executor and are never saved here. */
function testAccounts(list){
 if(list===undefined||list===null)return null;
 const ok=x=>x&&typeof x.email==="string"&&/^[^\s@]{1,64}@[^\s@]{1,180}$/.test(x.email)&&typeof x.password==="string"&&x.password.length>0&&x.password.length<=128;
 if(!Array.isArray(list)||list.length!==2||!list.every(ok)||list[0].email.toLowerCase()===list[1].email.toLowerCase())fail(422,"Informe e-mail e senha de duas contas de teste diferentes");
 return list.map(x=>({email:x.email,password:x.password}));
}
export async function startScan(env,user,pid,b,{origin,ensureDomain,tools:chosen,scheduled=false}){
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
 if(!plan.price){
  const day=x=>new Date(x*1000).toLocaleDateString("pt-BR",{timeZone:"America/Sao_Paulo"});
  if(used.freeUsed>=plan.quickPerMonth)fail(402,"O plano grátis permite "+plan.quickPerMonth+" auditoria por mês. A próxima libera em "+day(used.nextFree)+". Para auditar antes, contrate o Pro ou o Agência");
  // Opening more accounts does not multiply the allowance of one site, and failures cannot be repeated forever.
  const host=new URL(url).hostname,site=(await q(env,"SELECT SUM(status<>'failed') AS n,COUNT(*) AS tries FROM saas_scans WHERE created>? AND status<>'rejected' AND (url LIKE ? OR url LIKE ? OR url LIKE ? OR url LIKE ?)",now()-FREE_WINDOW,...["https://","http://"].flatMap(x=>[x+host+"/%",x+host+":%"])).first());
  if(Number(site.n)>=plan.quickPerMonth||Number(site.tries)>=3)fail(402,"Este site já foi auditado neste mês. Aguarde ou contrate o Pro ou o Agência");
 }else if(mode==="active"&&used.fullThisMonth>=plan.fullPerMonth)fail(402,"Você já usou as "+plan.fullPerMonth+" auditorias completas deste mês no plano "+plan.name);
 else if(mode==="passive"&&!scheduled&&used.quickThisMonth>=plan.quickPerMonth)fail(402,"Você já usou as "+plan.quickPerMonth+" auditorias rápidas deste mês no plano "+plan.name+". As automáticas continuam");
 if(used.domainsThisMonth>=plan.domains&&!await q(env,"SELECT id FROM saas_scans WHERE workspace_id=? AND asset_id=? AND created>=? LIMIT 1",w,asset.id,now()-31*86400).first())fail(402,"O plano "+plan.name+" permite auditar "+plan.domains+" site(s) por mês");
 const declared=await requireTrust(env,user,pid,asset,url,mode);
 const proof=await ensureDomain(env,user,pid,asset);
 // Some sites show on the home page what visitors write, so a text there never opens the way to attack tests.
 if(mode==="active"&&proof==="texto")fail(403,"O texto na página vale só para a auditoria rápida. Para a completa, use a etiqueta no código ou o registro no domínio");
 // Protects the operator's executor budget. Free accounts have their own ceiling, so they never block who pays.
 const cap=Number((plan.price?env.SAAS_DAILY_SCAN_LIMIT:env.SAAS_DAILY_FREE_LIMIT)||(plan.price?150:30));
 const paying="workspace_id IN (SELECT workspace_id FROM saas_commercial_plans WHERE plan<>'core' UNION SELECT workspace_id FROM saas_subscriptions WHERE plan<>'core' AND plan_until>?)";
 if(Number((await q(env,"SELECT COUNT(*) AS n FROM saas_scans WHERE created>=? AND status<>'rejected' AND "+(plan.price?"":"NOT ")+paying,t-86400,t).first()).n)>=cap)fail(429,"Limite diário de auditorias do serviço atingido. Tente amanhã.");
 // Supabase and Firebase answer at another company: only tested when the customer says the project is theirs.
 const owned=mode==="active"&&b.ownsData===true,server=mode==="active"&&b.ownsServer===true,accounts=mode==="active"?testAccounts(b.accounts):null;
 const id=random(16),tools=chosen||(mode==="active"?[...HOSTED_PASSIVE,...HOSTED_ACTIVE,...(accounts?["contas"]:[])]:HOSTED_PASSIVE);
 await q(env,"INSERT INTO saas_scans(workspace_id,project_id,id,asset_id,url,tools,mode,status,created_by,created,updated) VALUES(?,?,?,?,?,?,?,'queued',?,?,?)",w,pid,id,asset.id,url,JSON.stringify(tools),mode,user.id,t,t).run();
 // No evidence, no audit: the record is saved before the executor is called.
 await recordAudit(env,user,declared,{scan:id,url,mode,scheduled,owned,server,accounts:!!accounts});
 try{await dispatchAudit(env,{id,url,tools,mode,origin,kind:"saas",owned,server,accounts})}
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
 // Who started a manual audit is already looking at the panel.
 if(await q(env,"SELECT scan_id FROM authorization_records WHERE scan_id=? AND source='schedule'",report.id).first())
  await notifyNews(env,{workspace:row.workspace_id,project:row.project_id,report:created.id,host:new URL(row.url).hostname});
}
export async function setSchedule(env,user,pid,b){
 const asset=await webAsset(env,user,pid,b.assetId);
 const forget=q(env,"DELETE FROM saas_schedule_known WHERE workspace_id=? AND project_id=? AND asset_id=?",user.workspace_id,pid,asset.id);
 if(b.frequency==="off"){await forget.run();await q(env,"DELETE FROM saas_scan_schedules WHERE workspace_id=? AND project_id=? AND asset_id=?",user.workspace_id,pid,asset.id).run();return {ok:true}}
 if(!["daily","weekly"].includes(b.frequency))fail(422,"Frequência inválida");
 if(b.authorized!==true)fail(422,"Confirme que você tem autorização para auditar este site");
 const plan=await entitlement(env,user.workspace_id);
 if(!plan.schedule||b.frequency==="daily"&&plan.schedule!=="daily")fail(402,b.frequency==="daily"?"O monitoramento diário faz parte do plano Agência":"O monitoramento automático faz parte dos planos Pro e Agência");
 if(b.frequency==="daily"&&Number((await q(env,"SELECT COUNT(*) AS n FROM saas_scan_schedules WHERE workspace_id=? AND frequency='daily' AND NOT(project_id=? AND asset_id=?)",user.workspace_id,pid,asset.id).first()).n)>=plan.dailySites)fail(402,"O plano "+plan.name+" repete todo dia em até "+plan.dailySites+" sites. Escolha toda semana para este");
 const known=b.known===true;
 if(known&&!await activeApproved(env,user.workspace_id,pid,asset.id))fail(403,"Para procurar falhas conhecidas, peça antes a liberação dos testes ativos em Autorização do site");
 await q(env,"INSERT INTO saas_scan_schedules(workspace_id,project_id,asset_id,frequency,next_run,created_by) VALUES(?,?,?,?,?,?) ON CONFLICT(workspace_id,project_id,asset_id) DO UPDATE SET frequency=excluded.frequency,created_by=excluded.created_by,last_error=NULL",user.workspace_id,pid,asset.id,b.frequency,now(),user.id).run();
 if(known)await q(env,"INSERT INTO saas_schedule_known(workspace_id,project_id,asset_id,created) VALUES(?,?,?,?) ON CONFLICT DO NOTHING",user.workspace_id,pid,asset.id,now()).run();
 else await forget.run();
 return {ok:true};
}
/** Cron. Quick audits. When the customer asked for known flaws on an approved site, one run a week is a full one and
 * uses the monthly allowance of full audits. Every audit passes through the same checks as manual ones. */
export async function runSchedules(env,deps){
 if(!executorUrl(env)||!deps.origin)return 0;
 const t=now(),due=(await q(env,"SELECT s.*,s.rowid AS position,u.role,k.asset_id IS NOT NULL AS known FROM saas_scan_schedules s LEFT JOIN saas_schedule_known k USING(workspace_id,project_id,asset_id) JOIN saas_users u ON u.id=s.created_by AND u.workspace_id=s.workspace_id WHERE s.next_run<=? ORDER BY s.next_run LIMIT 3",t).all()).results;
 let sent=0;
 for(const s of due){
  const w=s.workspace_id,key=[w,s.project_id,s.asset_id],where=" WHERE workspace_id=? AND project_id=? AND asset_id=?";
  const next=t+(s.frequency==="daily"?86400:WEEK);
  // Advance first: two crons never start the same audit.
  const claim=await q(env,"UPDATE saas_scan_schedules SET next_run=?"+where+" AND next_run=?",next,...key,s.next_run).run();
  if(Number(claim.meta?.changes)!==1)continue;
  let error=null;
  try{
   const plan=await entitlement(env,w);
   if(s.role==="viewer"||!plan.schedule||s.frequency==="daily"&&plan.schedule!=="daily")fail(402,"O plano atual não inclui este monitoramento");
   // Schedules older than the daily limit: the first ones stay daily.
   if(s.frequency==="daily"&&Number((await q(env,"SELECT COUNT(*) AS n FROM saas_scan_schedules WHERE workspace_id=? AND frequency='daily' AND rowid<?",w,s.position).first()).n)>=plan.dailySites)
    await q(env,"UPDATE saas_scan_schedules SET frequency='weekly',next_run=?"+where,t+WEEK,...key).run();
   let known=false;
   if(s.known){
    const last=await q(env,"SELECT MAX(created) AS t FROM saas_scans"+where+" AND mode='active' AND status NOT IN ('rejected','failed')",...key).first();
    // Half a day of slack: the cron never runs at the exact same second.
    if(t-Number(last?.t||0)>=WEEK-43200){
     if(!await activeApproved(env,...key))error="Falhas conhecidas não foram testadas: os testes ativos deste site não estão liberados";
     else if((await planUsage(env,w)).fullThisMonth>=plan.fullPerMonth)error="Falhas conhecidas não foram testadas: as auditorias completas deste mês acabaram";
     else known=true;
    }
   }
   await startScan(env,{id:s.created_by,workspace_id:w,role:s.role},s.project_id,{assetId:s.asset_id,mode:known?"active":"passive",authorized:true,confirmActive:known},{...deps,scheduled:true,tools:known?SCHEDULED_KNOWN:HOSTED_PASSIVE});sent++;
  }catch(e){
   // Another audit is running or the daily ceiling was reached: wait a little instead of losing the turn.
   if([409,429].includes(e.status)){await q(env,"UPDATE saas_scan_schedules SET next_run=?"+where,t+RETRY,...key).run();continue}
   error=String(e.message||e).slice(0,200);
  }
  await q(env,"UPDATE saas_scan_schedules SET last_error=?"+where,error,...key).run();
 }
 return sent;
}
