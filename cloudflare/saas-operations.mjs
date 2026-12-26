// Tenant-scoped security operations; no outbound network calls or automatic remediation.
const q=(env,sql,...args)=>env.DB.prepare(sql).bind(...args);
const fail=(status,message)=>{throw Object.assign(new Error(message),{status})};
const now=()=>Math.floor(Date.now()/1000);
const plans=new Set(["core","pro","agency"]);
const recommendations={
 suricata:"Verifique a assinatura, o sensor e os logs de rede locais. Restrinja conexões somente após confirmação.",
 wazuh:"Revise a regra e o contexto do dispositivo no Wazuh. Preserve evidências antes de agir.",
 osquery:"Compare o resultado da consulta com o inventário autorizado e revise alterações inesperadas.",
 clamav:"Confirme a detecção e atualize as assinaturas. Isole o arquivo por procedimento autorizado.",
 defender:"Revise o histórico de proteção do Defender e confirme a ação recomendada pelo mecanismo.",
 agent:"Revise os logs locais de autenticação, acessos autorizados e políticas de conta.",
 monitor:"Verifique disponibilidade, certificado TLS, logs do servidor e mudanças recentes."
};
export async function incidentsView(env,user,pid){
 const incidents=(await q(env,`SELECT i.*, COALESCE(r.seen_occurrences,0) AS seen_occurrences,
 (SELECT COUNT(*) FROM saas_incident_history h WHERE h.workspace_id=i.workspace_id AND h.project_id=i.project_id AND h.incident_id=i.id) AS history_count
 FROM saas_incidents i LEFT JOIN saas_incident_reads r ON r.workspace_id=i.workspace_id AND r.project_id=i.project_id AND r.incident_id=i.id AND r.user_id=?
 WHERE i.workspace_id=? AND i.project_id=? ORDER BY i.last_seen DESC,i.id LIMIT 200`,user.id,user.workspace_id,pid).all()).results;
 const unread=await q(env,`SELECT COUNT(*) AS n FROM saas_incidents i LEFT JOIN saas_incident_reads r
 ON r.workspace_id=i.workspace_id AND r.project_id=i.project_id AND r.incident_id=i.id AND r.user_id=?
 WHERE i.workspace_id=? AND i.project_id=? AND COALESCE(r.seen_occurrences,0)<i.occurrences`,user.id,user.workspace_id,pid).first();
 return {incidents:incidents.map(i=>({...i,unread:i.seen_occurrences<i.occurrences,recommendation:recommendations[i.source]||"Revise o evento na origem."})),unread:Number(unread.n)};
}
export async function incidentHistory(env,user,pid,id){
 if(!/^[a-f0-9]{32}$/.test(id||""))fail(422,"Incidente inválido");
 const incident=await q(env,"SELECT id FROM saas_incidents WHERE workspace_id=? AND project_id=? AND id=?",user.workspace_id,pid,id).first();
 if(!incident)fail(404,"Incidente não encontrado");
 return (await q(env,"SELECT status,actor_id,created FROM saas_incident_history WHERE workspace_id=? AND project_id=? AND incident_id=? ORDER BY created DESC,id LIMIT 100",user.workspace_id,pid,id).all()).results;
}
export async function changeIncident(env,user,pid,b){
 if(!/^[a-f0-9]{32}$/.test(b.id||""))fail(422,"Incidente inválido");
 const scope=[user.workspace_id,pid,b.id];
 const i=await q(env,"SELECT status,occurrences FROM saas_incidents WHERE workspace_id=? AND project_id=? AND id=?",...scope).first();
 if(!i)fail(404,"Incidente não encontrado");
 if(b.action==="read"){
  await q(env,"INSERT INTO saas_incident_reads(workspace_id,project_id,incident_id,user_id,seen_occurrences) VALUES(?,?,?,?,?) ON CONFLICT(workspace_id,project_id,incident_id,user_id) DO UPDATE SET seen_occurrences=max(seen_occurrences,excluded.seen_occurrences)",...scope,user.id,i.occurrences).run();
  return {ok:true};
 }
 if(!["open","reviewing","closed"].includes(b.status))fail(422,"Estado inválido");
 const update=q(env,"UPDATE saas_incidents SET status=? WHERE workspace_id=? AND project_id=? AND id=?",b.status,...scope);
 const history=q(env,"INSERT INTO saas_incident_history(id,workspace_id,project_id,incident_id,actor_id,status,created) VALUES(?,?,?,?,?,?,?)",crypto.randomUUID(),...scope,user.id,b.status,now());
 if(env.DB.batch)await env.DB.batch([update,history]);else{await update.run();await history.run()}
 return {ok:true,status:b.status};
}
export async function overview(env,user){
 const w=user.workspace_id,t=now();
 const count=async (sql,...args)=>Number((await q(env,sql,...args).first()).n);
 const [projects,assets,openIncidents,criticalIncidents,openFindings,agents,recentAgents,events24h,unread]=await Promise.all([
 count("SELECT COUNT(*) AS n FROM saas_projects WHERE workspace_id=?",w),
 count("SELECT COUNT(*) AS n FROM saas_assets WHERE workspace_id=?",w),
 count("SELECT COUNT(*) AS n FROM saas_incidents WHERE workspace_id=? AND status<>'closed'",w),
 count("SELECT COUNT(*) AS n FROM saas_incidents WHERE workspace_id=? AND severity='critical' AND status<>'closed'",w),
 count("SELECT COUNT(*) AS n FROM saas_findings WHERE workspace_id=? AND status IN ('open','reviewing')",w),
 count("SELECT COUNT(*) AS n FROM saas_security_agents WHERE workspace_id=? AND revoked=0 AND expires>?",w,t),
 count("SELECT COUNT(*) AS n FROM saas_security_agents WHERE workspace_id=? AND revoked=0 AND expires>? AND last_seen>=?",w,t,t-3600),
 count("SELECT COUNT(*) AS n FROM saas_security_events WHERE workspace_id=? AND received>=?",w,t-86400),
 count("SELECT COUNT(*) AS n FROM saas_incidents i LEFT JOIN saas_incident_reads r ON r.workspace_id=i.workspace_id AND r.project_id=i.project_id AND r.incident_id=i.id AND r.user_id=? WHERE i.workspace_id=? AND COALESCE(r.seen_occurrences,0)<i.occurrences",user.id,w)
 ]);
 const bySeverity=(await q(env,"SELECT severity,COUNT(*) AS count FROM saas_incidents WHERE workspace_id=? AND status<>'closed' GROUP BY severity",w).all()).results;
 return {projects,assets,openIncidents,criticalIncidents,openFindings,agents,recentAgents,events24h,unread,bySeverity,generated:t,note:"Coletores com envio na última hora não comprovam proteção ativa. Incidentes são sinais correlacionados, não ataques confirmados."};
}
export async function planView(env,w){
 const p=await q(env,"SELECT plan,updated FROM saas_commercial_plans WHERE workspace_id=?",w).first();
 return {plan:p?.plan||"core",updated:p?.updated||null,billingRequired:false,description:"Inventário, importação, incidentes e coletores são gratuitos. Os planos definem apenas auditorias web automáticas e uso do assistente."};
}
export async function setPlan(env,b){
 if(!plans.has(b.plan)||!(/^[a-f0-9-]{36}$/).test(b.workspaceId||""))fail(422,"Plano ou organização inválidos");
 if(!await q(env,"SELECT id FROM saas_workspaces WHERE id=?",b.workspaceId).first())fail(404,"Organização não encontrada");
 await q(env,"INSERT INTO saas_commercial_plans(workspace_id,plan,updated) VALUES(?,?,?) ON CONFLICT(workspace_id) DO UPDATE SET plan=excluded.plan,updated=excluded.updated",b.workspaceId,b.plan,now()).run();
 return planView(env,b.workspaceId);
}

export async function listOrganizations(env){
 const rows=(await q(env,`SELECT w.id,w.name,w.created,COALESCE(p.plan,'core') AS plan,
 (SELECT COUNT(*) FROM saas_users u WHERE u.workspace_id=w.id) AS members,
 (SELECT u.email FROM saas_users u WHERE u.workspace_id=w.id AND u.role='owner' ORDER BY u.created,u.id LIMIT 1) AS email,
 (SELECT COUNT(*) FROM saas_projects j WHERE j.workspace_id=w.id) AS projects,
 (SELECT json_group_array(json_object('id',j.id,'name',j.name)) FROM saas_projects j WHERE j.workspace_id=w.id) AS project_list
 FROM saas_workspaces w LEFT JOIN saas_commercial_plans p ON p.workspace_id=w.id
 ORDER BY w.created DESC,w.id LIMIT 1000`).all()).results;
 // The owner picks customers and projects by name, so the list carries what the selects need.
 return rows.map(row=>({...row,project_list:JSON.parse(row.project_list||"[]")}));
}

export async function billingView(env,w){
 return (await q(env,"SELECT id,amount_cents,due,description,payment_url,status,created,updated FROM saas_billing WHERE workspace_id=? ORDER BY created DESC,id LIMIT 100",w).all()).results;
}
export async function billingWrite(env,b,method){
 const w=b.workspaceId;
 if(!/^[a-f0-9-]{36}$/.test(w||""))fail(422,"Organização inválida");
 if(!await q(env,"SELECT id FROM saas_workspaces WHERE id=?",w).first())fail(404,"Organização não encontrada");
 if(method==="PATCH"){
  if(!/^[a-f0-9-]{36}$/.test(b.id||"")||!["pending","paid","cancelled"].includes(b.status))fail(422,"Cobrança inválida");
  const result=await q(env,"UPDATE saas_billing SET status=?,updated=? WHERE workspace_id=? AND id=?",b.status,now(),w,b.id).run();
  if(!Number(result.meta?.changes))fail(404,"Cobrança não encontrada");
  return {ok:true};
 }
 if(!Number.isSafeInteger(b.amountCents)||b.amountCents<1||b.amountCents>100000000||typeof b.description!=="string"||!b.description.trim()||b.description.length>200||/[\x00-\x1f]/.test(b.description))fail(422,"Dados inválidos");
 if(typeof b.due!=="string"||!/^\d{4}-\d{2}-\d{2}$/.test(b.due)||!Number.isFinite(Date.parse(b.due))||new Date(b.due).toISOString().slice(0,10)!==b.due)fail(422,"Vencimento inválido");
 let link=null;
 if(b.paymentUrl){
  let u;try{u=new URL(b.paymentUrl)}catch{fail(422,"Link inválido")}
  const allowed=String(env.SAAS_PAYMENT_ORIGINS||"").split(",").map(x=>x.trim());
  if(u.protocol!=="https:"||u.username||u.password||!allowed.includes(u.origin)||u.href.length>1000)fail(422,"Origem de pagamento não autorizada");
  link=u.href;
 }
 const id=crypto.randomUUID(),t=now();
 await q(env,"INSERT INTO saas_billing(workspace_id,id,amount_cents,due,description,payment_url,created,updated) VALUES(?,?,?,?,?,?,?,?)",w,id,b.amountCents,b.due,b.description.trim(),link,t,t).run();
 return {id};
}
