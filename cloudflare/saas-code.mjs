// Analysis of the repository that the customer connected. The code goes from GitHub to a single-use container and is
// deleted there; this Worker only sees rule, file, line and package. The access to the code is never saved here.
import {q,now,fail,random} from "./saas-core.mjs";
import {dispatchAudit,executorUrl} from "./executor.mjs";
import {repositoryAccess} from "./saas-github.mjs";
import {entitlement,monthStart} from "./saas-plans.mjs";
import {TERMS_VERSION} from "./legal.mjs";
export const CODE_TOOLS=["gitleaks","osv-scanner","opengrep"];
export const CODE_STATEMENT="Declaro que tenho autorização do responsável por este repositório para que a Blindora copie o código, analise e apague a cópia em seguida.";
const RUNNING="status IN ('queued','running')";
export async function codeUsage(env,w){return Number((await q(env,"SELECT COUNT(*) AS n FROM saas_code_scans WHERE workspace_id=? AND created>=? AND status NOT IN ('rejected','failed')",w,monthStart()).first()).n)}
export async function listCode(env,user,pid){
 const plan=await entitlement(env,user.workspace_id);
 return {available:!!executorUrl(env),perMonth:plan.codePerMonth,used:await codeUsage(env,user.workspace_id),
  analyses:(await q(env,"SELECT id,repository_id,full_name,status,error,report_id,findings,created FROM saas_code_scans WHERE workspace_id=? AND project_id=? ORDER BY created DESC,id LIMIT 30",user.workspace_id,pid).all()).results};
}
export async function startCode(env,user,pid,b,origin){
 if(user.role==="viewer")fail(403,"Seu acesso é só de leitura");
 if(!executorUrl(env))fail(503,"A análise de código ainda não está disponível neste ambiente");
 if(!Number.isSafeInteger(b.repositoryId))fail(422,"Escolha o repositório");
 if(b.authorized!==true)fail(422,"Confirme que você tem autorização para analisar este repositório");
 const w=user.workspace_id,t=now(),link=await q(env,"SELECT installation_id,repository_id,full_name FROM saas_github_connections WHERE workspace_id=? AND project_id=? AND repository_id=?",w,pid,b.repositoryId).first();
 if(!link)fail(404,"Repositório não conectado a este projeto");
 const plan=await entitlement(env,w);
 if(!plan.codePerMonth)fail(402,"A análise de código faz parte dos planos Pro e Agência");
 if(await codeUsage(env,w)>=plan.codePerMonth)fail(402,"Você já usou as "+plan.codePerMonth+" análises de código deste mês no plano "+plan.name);
 // Failures are not charged, but they cost machine time, so they cannot be repeated forever.
 if(Number((await q(env,"SELECT COUNT(*) AS n FROM saas_code_scans WHERE workspace_id=? AND created>=? AND status='failed'",w,t-86400).first()).n)>=5)fail(429,"Várias análises falharam hoje. Tente amanhã ou fale com o atendimento");
 if(Number((await q(env,"SELECT COUNT(*) AS n FROM saas_code_scans WHERE created>=? AND status<>'rejected'",t-86400).first()).n)>=Number(env.SAAS_DAILY_CODE_LIMIT||60))fail(429,"Limite diário de análises de código do serviço atingido. Tente amanhã");
 const id=random(16);
 // One at a time for each account. A single statement, so that two clicks never start two.
 const claimed=await q(env,"INSERT INTO saas_code_scans(workspace_id,project_id,id,repository_id,full_name,status,created_by,created,updated) SELECT ?,?,?,?,?,'queued',?,?,? WHERE NOT EXISTS(SELECT 1 FROM saas_code_scans WHERE workspace_id=? AND "+RUNNING+")",w,pid,id,link.repository_id,link.full_name,user.id,t,t,w).run();
 if(Number(claimed.meta?.changes)!==1)fail(409,"Já existe uma análise de código em andamento. Aguarde ela terminar");
 try{
  const {token,fullName}=await repositoryAccess(env,link);
  const locator=fullName.toLowerCase();
  await q(env,"INSERT INTO saas_assets(workspace_id,project_id,id,kind,environment,locator,created) VALUES (?,?,?,'repository','production',?,?) ON CONFLICT(workspace_id,project_id,kind,environment,locator) DO NOTHING",w,pid,crypto.randomUUID(),locator,t).run();
  const asset=await q(env,"SELECT id FROM saas_assets WHERE workspace_id=? AND project_id=? AND kind='repository' AND environment='production' AND locator=?",w,pid,locator).first();
  await q(env,"UPDATE saas_code_scans SET asset_id=?,full_name=? WHERE id=?",asset.id,fullName,id).run();
  await q(env,"UPDATE saas_github_connections SET full_name=? WHERE installation_id=? AND repository_id=?",fullName,link.installation_id,link.repository_id).run();
  const email=(await q(env,"SELECT email FROM saas_users WHERE id=?",user.id).first())?.email||"";
  // No evidence, no analysis: the record is saved before the executor is called.
  await q(env,"INSERT INTO authorization_records(scan_id,account_id,email,host,url,mode,relation,responsible,reference,statement,terms_version,source,created) VALUES(?,?,?,'github.com',?,'code','github',?,'Repositório liberado pela conta do GitHub',?,?,'manual',?)",id,w,email,"https://github.com/"+fullName,email,CODE_STATEMENT,TERMS_VERSION,t).run();
  await dispatchAudit(env,{id,origin,kind:"saas",repository:fullName,access:token});
 }catch(e){
  await q(env,"UPDATE saas_code_scans SET status='rejected',error=?,updated=? WHERE id=?",String(e.message).slice(0,300),now(),id).run();throw e;
 }
 await q(env,"UPDATE saas_code_scans SET status='running',updated=? WHERE id=? AND status='queued'",now(),id).run();
 return {id,status:"running"};
}
/** Returns false when the id is not of a code analysis, so that the caller treats it as a site audit. */
export async function finishCode(env,report,{ingest,createReport}){
 const row=await q(env,"SELECT * FROM saas_code_scans WHERE id=?",report.id).first();
 if(!row)return false;
 const okModule=m=>m&&CODE_TOOLS.includes(m.tool)&&["completed","partial","skipped","error"].includes(m.status)&&Number.isSafeInteger(m.findings)&&m.findings>=0;
 if(!["completed","completed_with_errors","failed"].includes(report.status)||!Array.isArray(report.modules)||report.modules.length>3||!report.modules.every(okModule)||!Array.isArray(report.findings)||report.findings.length>120||report.findings.some(f=>!CODE_TOOLS.includes(f?.tool)))fail(422,"Relatório de código inválido");
 const error=report.error?String(report.error).replace(/[\x00-\x1f\x7f]+/g," ").slice(0,300):null;
 const saved=await q(env,"UPDATE saas_code_scans SET status=?,error=?,findings=?,updated=? WHERE id=? AND "+RUNNING,report.status,error,report.findings.length,now(),report.id).run();
 if(Number(saved.meta?.changes)!==1)fail(409,"Análise já finalizada");
 if(report.status==="failed")return true;
 const user={id:row.created_by,workspace_id:row.workspace_id};
 const created=await (await createReport(env,user,row.project_id,{assetId:row.asset_id,commitSha:/^[a-f0-9]{40,64}$/.test(report.commit)?report.commit:"",modules:report.modules})).json();
 for(let i=0;i<report.findings.length;i+=40)await ingest(env,user,row.project_id,{reportId:created.id,findings:report.findings.slice(i,i+40)});
 await q(env,"UPDATE saas_code_scans SET report_id=? WHERE id=?",created.id,report.id).run();
 return true;
}
/** The findings stay: they are the customer's history. Only the way to the code is removed. */
export async function unlinkCode(env,user,pid,b){
 if(user.role!=="owner")fail(403,"Apenas responsável");
 const done=await q(env,"DELETE FROM saas_github_connections WHERE workspace_id=? AND project_id=? AND repository_id=?",user.workspace_id,pid,Number(b.repositoryId)||0).run();
 if(!Number(done.meta?.changes))fail(404,"Repositório não conectado a este projeto");
 return {ok:true};
}
