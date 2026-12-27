// Self-service account: sign-up, password, team, export and deletion of the customer's own data.
import {welcome,notifySignup} from "./saas-mail.mjs";
import {q,now,fail,random,passwordHash,equal,batch,permit} from "./saas-core.mjs";
import {TERMS_VERSION} from "./legal.mjs";
import {weakPassword} from "./password.mjs";
const requireStrong=(password,email)=>{const why=weakPassword(password,email);if(why)fail(422,why)};
export async function signup(env,req,{email,name,password,terms}){
 if(env.SAAS_SIGNUP!=="1")fail(403,"O cadastro está fechado. Fale com o suporte.");
 if(terms!==true)fail(422,"Aceite os termos de uso e a política de privacidade");
 requireStrong(password,email);
 if(!await permit(env,"signup:"+String(req.headers.get("cf-connecting-ip")||"unknown"),5))fail(429,"Muitos cadastros deste endereço. Aguarde uma hora.");
 if(await q(env,"SELECT id FROM saas_users WHERE email=?",email).first())fail(409,"Não foi possível criar a conta com este e-mail. Se ela já existe, entre ou recupere o acesso.");
 const w=crypto.randomUUID(),u=crypto.randomUUID(),salt=random(),hash=await passwordHash(password,salt),t=now();
 await batch(env,[
  q(env,"INSERT INTO saas_workspaces(id,name,created) VALUES(?,?,?)",w,name,t),
  q(env,"INSERT INTO saas_users(id,workspace_id,email,salt,password_hash,role,created) VALUES(?,?,?,?,?,'owner',?)",u,w,email,salt,hash,t),
  q(env,"INSERT INTO saas_terms(user_id,version,accepted) VALUES(?,?,?)",u,TERMS_VERSION,t)
 ]);
 await welcome(env,{id:u,workspace_id:w});
 // The account already exists: a mail failure must not turn the sign-up into an error.
 try{await notifySignup(env,email)}catch{}
 return u;
}
async function confirmPassword(env,user,password){
 if(!await permit(env,"confirm:"+user.id,10,900))fail(429,"Muitas tentativas. Aguarde 15 minutos.");
 const row=await q(env,"SELECT salt,password_hash FROM saas_users WHERE id=?",user.id).first();
 if(typeof password!=="string"||password.length>128||!equal(await passwordHash(password,row.salt),row.password_hash))fail(403,"Senha atual incorreta");
}
export async function changePassword(env,user,b){
 requireStrong(b.password);
 await confirmPassword(env,user,b.current);
 const salt=random();
 // The schema trigger ends every session of this user.
 await q(env,"UPDATE saas_users SET salt=?,password_hash=? WHERE id=?",salt,await passwordHash(b.password,salt),user.id).run();
 return {ok:true};
}
const userRows=["saas_sessions","saas_recovery_tokens","saas_email_settings","saas_email_challenges","saas_terms"];
export async function removeMember(env,user,id){
 if(user.role!=="owner")fail(403,"Apenas responsável");
 if(id===user.id)fail(422,"Você não pode remover a si mesmo");
 const m=await q(env,"SELECT id,role FROM saas_users WHERE workspace_id=? AND id=?",user.workspace_id,id||"").first();
 if(!m)fail(404,"Pessoa não encontrada");
 await batch(env,[
  ...userRows.map(t=>q(env,"DELETE FROM "+t+" WHERE user_id=?",id)),
  q(env,"DELETE FROM saas_finding_assignments WHERE workspace_id=? AND user_id=?",user.workspace_id,id),
  q(env,"DELETE FROM saas_incident_reads WHERE workspace_id=? AND user_id=?",user.workspace_id,id),
  // Monitoring created by this person continues under the owner's responsibility.
  q(env,"UPDATE saas_scan_schedules SET created_by=? WHERE workspace_id=? AND created_by=?",user.id,user.workspace_id,id),
  q(env,"DELETE FROM saas_users WHERE workspace_id=? AND id=?",user.workspace_id,id)
 ]);
 return {ok:true};
}
// Children first: foreign keys are enforced.
const projectTables=["saas_schedule_known","saas_scan_schedules","saas_scans","saas_code_scans","saas_finding_details","saas_finding_history","saas_finding_assignments","saas_observations","saas_findings","saas_reports","saas_authorizations","saas_site_declarations","saas_incident_reads","saas_incident_history","saas_incidents","saas_security_events","saas_security_agents","saas_event_counters","saas_runner_tokens","saas_github_oauth","saas_github_events","saas_github_connections","saas_assets"];
export async function removeProject(env,user,project,b){
 if(user.role!=="owner")fail(403,"Apenas responsável");
 if(b.confirm!==project.name)fail(422,"Digite o nome do projeto para confirmar");
 const scope=[user.workspace_id,project.id];
 await batch(env,[
  q(env,"DELETE FROM executor_tokens WHERE scan_id IN (SELECT id FROM saas_scans WHERE workspace_id=?1 AND project_id=?2 UNION SELECT id FROM saas_code_scans WHERE workspace_id=?1 AND project_id=?2)",...scope),
  ...projectTables.map(t=>q(env,"DELETE FROM "+t+" WHERE workspace_id=? AND project_id=?",...scope)),
  q(env,"DELETE FROM saas_projects WHERE workspace_id=? AND id=?",...scope)
 ]);
 return {ok:true};
}
export async function exportData(env,user){
 if(user.role!=="owner")fail(403,"Apenas responsável");
 const w=user.workspace_id,all=async(sql)=>(await q(env,sql,w).all()).results;
 return {
  exported:new Date().toISOString(),
  organization:await q(env,"SELECT id,name,created FROM saas_workspaces WHERE id=?",w).first(),
  people:await all("SELECT id,email,role,created FROM saas_users WHERE workspace_id=?"),
  projects:await all("SELECT id,name,created FROM saas_projects WHERE workspace_id=?"),
  assets:await all("SELECT project_id,id,kind,environment,locator,created FROM saas_assets WHERE workspace_id=?"),
  authorizations:await all("SELECT project_id,asset_id,reference,verified_at,expires FROM saas_authorizations WHERE workspace_id=?"),
  declarations:await all("SELECT project_id,asset_id,relation,responsible,reference,file_name,active_status,requested,updated FROM saas_site_declarations WHERE workspace_id=?"),
  audits:await all("SELECT project_id,id,url,mode,status,created,updated FROM saas_scans WHERE workspace_id=? ORDER BY created DESC LIMIT 2000"),
  codeAnalyses:await all("SELECT project_id,id,full_name,status,created,updated FROM saas_code_scans WHERE workspace_id=? ORDER BY created DESC LIMIT 2000"),
  findings:await all("SELECT f.*,d.package,d.installed,d.fixed,d.line FROM saas_findings f LEFT JOIN saas_finding_details d ON d.workspace_id=f.workspace_id AND d.project_id=f.project_id AND d.finding_id=f.id WHERE f.workspace_id=? LIMIT 5000"),
  incidents:await all("SELECT project_id,id,source,kind,summary,severity,first_seen,last_seen,occurrences,status FROM saas_incidents WHERE workspace_id=? ORDER BY last_seen DESC LIMIT 5000"),
  checkups:await all("SELECT kind,data,updated FROM saas_checkups WHERE workspace_id=?"),
  billing:await all("SELECT amount_cents,due,description,status,created FROM saas_billing WHERE workspace_id=?"),
  note:"Achados e incidentes são limitados a 5.000 registros e auditorias a 2.000 neste arquivo."
 };
}
export async function removeOrganization(env,user,b,cancel){
 if(user.role!=="owner")fail(403,"Apenas responsável");
 const w=user.workspace_id,org=await q(env,"SELECT name FROM saas_workspaces WHERE id=?",w).first();
 // Accounts are named after the e-mail at sign-up, so the owner's own e-mail also confirms.
 const typed=String(b.confirm??"").trim(),mine=(await q(env,"SELECT email FROM saas_users WHERE id=?",user.id).first())?.email;
 if(!typed||(typed!==org.name&&typed.toLowerCase()!==mine))fail(422,"Digite o e-mail da conta para confirmar");
 await confirmPassword(env,user,b.password);
 // Never delete the account while a subscription could keep charging.
 await cancel(env,user);
 await batch(env,[
  q(env,"DELETE FROM executor_tokens WHERE scan_id IN (SELECT id FROM saas_scans WHERE workspace_id=?1 UNION SELECT id FROM saas_code_scans WHERE workspace_id=?1)",w),
  ...projectTables.map(t=>q(env,"DELETE FROM "+t+" WHERE workspace_id=?",w)),
  q(env,"DELETE FROM saas_projects WHERE workspace_id=?",w),
  ...userRows.map(t=>q(env,"DELETE FROM "+t+" WHERE user_id IN (SELECT id FROM saas_users WHERE workspace_id=?)",w)),
  ...["saas_checkups","saas_checkup_oauth","saas_users","saas_commercial_plans","saas_subscriptions","saas_billing","saas_ai_usage"].map(t=>q(env,"DELETE FROM "+t+" WHERE workspace_id=?",w)),
  q(env,"DELETE FROM saas_workspaces WHERE id=?",w)
 ]);
 return {ok:true};
}
