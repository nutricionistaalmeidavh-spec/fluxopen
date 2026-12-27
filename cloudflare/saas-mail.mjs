// Mail delivery: Cloudflare Email Service (EMAIL binding, same as the other ArtiSys systems) or, on self-hosted
// installs, an operator-owned relay. No client-provided destination URL.
import {siteOrigin} from "./site.mjs";
const q=(env,sql,...args)=>env.DB.prepare(sql).bind(...args);
const now=()=>Math.floor(Date.now()/1000);
const fail=(status,message)=>{throw Object.assign(new Error(message),{status})};
const random=()=>Array.from(crypto.getRandomValues(new Uint8Array(32)),x=>x.toString(16).padStart(2,"0")).join("");
const hash=async s=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(s))),x=>x.toString(16).padStart(2,"0")).join("");
const ADDRESS=/^[^\s@<>,;]+@[^\s@<>,;]+\.[^\s@<>,;]+$/;
const native=env=>typeof env.EMAIL?.send==="function"&&ADDRESS.test(env.EMAIL_FROM||"");
const esc=v=>String(v).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
/** Subject, paragraphs and one button. Never carries evidence, the name of a flaw or another customer's data. */
export function compose(env,m){
 const base=siteOrigin(env)||env.PUBLIC_ORIGIN||"",panel=base+"/saas",ignore="Se não foi você, ignore este e-mail.";
 const plural=(n,one,many)=>n===1?one:n+" "+many;
 const mail={
  verify:()=>["Confirme seu e-mail na Blindora",["Com o e-mail confirmado, você recupera a senha sozinho e recebe os avisos do seu site.","O link vale por 30 minutos. "+ignore],"Confirmar e-mail",panel+"#confirmar-email="+m.token],
  recovery:()=>["Crie uma nova senha na Blindora",["Recebemos um pedido para trocar a senha da sua conta.","O link vale por 30 minutos e só funciona uma vez. "+ignore],"Criar nova senha",panel+"#nova-senha="+m.token],
  digest:()=>["Blindora: "+plural(m.count,"1 aviso em aberto","avisos em aberto"),["Há "+plural(m.count,"1 aviso","avisos")+" de proteção contínua em aberto na sua conta. Um aviso não comprova um ataque."],"Ver avisos",panel+"#avisos"],
  news:()=>["Blindora: algo novo em "+m.host,["A auditoria automática encontrou "+plural(m.count,"1 ponto novo","pontos novos")+" em "+m.host+"."+(!m.high?"":m.count===1?" Ele pede atenção logo.":" "+plural(m.high,"1 deles pede","deles pedem")+" atenção logo."),"O painel explica o que pode acontecer, quem resolve e a mensagem pronta para enviar."],"Ver o que mudou",panel],
  decision:()=>m.approved?["Testes ativos liberados em "+m.host,["Você já pode fazer a auditoria completa de "+m.host+". Tenha um backup recente antes de começar."],"Fazer auditoria completa",panel+"#auditar"]
   :["Testes ativos não liberados em "+m.host,["Não liberamos os testes ativos de "+m.host+".","Motivo: "+m.note,"A auditoria rápida continua disponível."],"Ver o site",panel+"#sites"],
  signup:()=>["Novo cadastro na Blindora: "+m.email,["Uma conta gratuita foi criada com o e-mail "+m.email+".","A pessoa ainda pode não ter confirmado o e-mail."],"Ver clientes",(env.PUBLIC_ORIGIN||base)+"/saas#admin"],
  owner:()=>[(m.kind==="report"?"Denúncia recebida: ":"Pedido de testes ativos: ")+m.host,[m.kind==="report"?"Alguém denunciou uma auditoria em "+m.host+".":"Um cliente pediu a liberação dos testes ativos em "+m.host+".","Entre no painel do dono e abra Autorizações e denúncias."],"Abrir painel",(env.PUBLIC_ORIGIN||base)+"/saas#admin"]
 }[m.type];
 if(!mail)throw Error("Unknown message");
 const [subject,text,label,link]=mail();
 return {subject:subject.replace(/[\x00-\x1f\x7f]+/g," ").slice(0,150),
  text:text.join("\n\n")+"\n\n"+label+": "+link+"\n\nBlindora, da ArtiSys",
  html:`<!doctype html><html lang="pt-BR"><body style="margin:0;background:#e6ebf2;font-family:Arial,sans-serif;color:#1c2127"><div style="max-width:520px;margin:0 auto;padding:32px 16px"><p style="margin:0 0 16px;font-size:20px;font-weight:bold">Blindora</p><div style="background:#fff;border-radius:16px;padding:28px 24px"><h1 style="margin:0 0 16px;font-size:22px;line-height:1.3">${esc(subject)}</h1>${text.map(t=>`<p style="margin:0 0 16px;font-size:16px;line-height:1.5">${esc(t)}</p>`).join("")}<p style="margin:24px 0 0"><a href="${esc(link)}" style="display:inline-block;background:#1c2127;color:#fff;text-decoration:none;font-size:16px;font-weight:bold;padding:14px 22px;border-radius:12px">${esc(label)}</a></p></div><p style="margin:16px 0 0;font-size:13px;color:#4d5a68">Blindora, da ArtiSys</p></div></body></html>`};
}
export const mailEnabled=env=>typeof env.SAAS_MAIL_SEND==="function"||native(env)||!!(env.SAAS_MAIL_RELAY&&typeof env.SAAS_MAIL_SECRET==="string"&&env.SAAS_MAIL_SECRET.length>=32);
async function send(env,message){
 if(typeof env.SAAS_MAIL_SEND==="function")return env.SAAS_MAIL_SEND(message);
 if(!mailEnabled(env))throw Error("Mail disabled");
 if(native(env)){
  if(!ADDRESS.test(message.to||""))throw Error("Invalid recipient");
  try{
   const reply=ADDRESS.test(env.LEGAL_EMAIL||"")?{replyTo:env.LEGAL_EMAIL}:{};
   const sent=await env.EMAIL.send({to:message.to,from:{email:env.EMAIL_FROM,name:"Blindora"},...reply,...compose(env,message)});
   if(!sent?.messageId)throw Error("Mail not confirmed");
  }catch(e){
   // The code tells what to fix; recipient and content never go to the log.
   console.error("mail",message.type,e?.code||e?.name||"error");throw Error("Mail delivery rejected");
  }
  return;
 }
 const u=new URL(env.SAAS_MAIL_RELAY);
 if(u.username||u.password||u.hash||u.search||!(u.protocol==="https:"||(env.SAAS_LOCAL_RUNTIME==="1"&&u.protocol==="http:"&&u.hostname==="127.0.0.1")))throw Error("Invalid mail relay");
 const res=await fetch(u,{method:"POST",headers:{"content-type":"application/json",authorization:"Bearer "+env.SAAS_MAIL_SECRET},body:JSON.stringify(message),redirect:"manual",signal:AbortSignal.timeout(10000)});
 if(!res.ok)throw Error("Mail delivery rejected");
}
async function permit(env,key,max){
 const b=await hash("mail:"+key),t=now();
 await q(env,"INSERT INTO saas_mail_limits(bucket,since,attempts) VALUES(?,?,1) ON CONFLICT(bucket) DO UPDATE SET attempts=CASE WHEN since<=? THEN 1 ELSE attempts+1 END,since=CASE WHEN since<=? THEN excluded.since ELSE since END",b,t,t-3600,t-3600).run();
 return Number((await q(env,"SELECT attempts FROM saas_mail_limits WHERE bucket=?",b).first()).attempts)<=max;
}
export async function emailSettings(env,user){
 const row=await q(env,"SELECT verified_at,alerts FROM saas_email_settings WHERE user_id=?",user.id).first();
 return {enabled:mailEnabled(env),verified:!!row?.verified_at,alerts:!!row?.alerts};
}
export async function verifyRequest(env,user){
 if(!mailEnabled(env))fail(503,"Envio de e-mail não configurado");
 if(!await permit(env,"verify:"+user.id,3))fail(429,"Limite de solicitações");
 const u=await q(env,"SELECT email FROM saas_users WHERE id=? AND workspace_id=?",user.id,user.workspace_id).first();
 const token=random(),digest=await hash(token),expires=now()+1800;
 await q(env,"INSERT INTO saas_email_challenges(user_id,token_hash,expires) VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET token_hash=excluded.token_hash,expires=excluded.expires",user.id,digest,expires).run();
 try{await send(env,{type:"verify",to:u.email,token})}catch{await q(env,"DELETE FROM saas_email_challenges WHERE user_id=? AND token_hash=?",user.id,digest).run();fail(503,"Não foi possível enviar o código")}
 return {ok:true};
}
export async function verifyConfirm(env,user,b){
 if(!/^[a-f0-9]{64}$/.test(b.token||""))fail(422,"Código inválido");
 const digest=await hash(b.token),t=now();
 const result=await q(env,"INSERT INTO saas_email_settings(user_id,verified_at,alerts) SELECT user_id,?,1 FROM saas_email_challenges WHERE user_id=? AND token_hash=? AND expires>? ON CONFLICT(user_id) DO UPDATE SET verified_at=excluded.verified_at",t,user.id,digest,t).run();
 if(Number(result.meta?.changes)!==1)fail(422,"Código inválido ou expirado");
 await q(env,"DELETE FROM saas_email_challenges WHERE user_id=? AND token_hash=?",user.id,digest).run();
 return emailSettings(env,user);
}
export async function emailPreferences(env,user,b){
 if(typeof b.alerts!=="boolean")fail(422,"Preferência inválida");
 const result=await q(env,"UPDATE saas_email_settings SET alerts=? WHERE user_id=? AND verified_at>0",b.alerts?1:0,user.id).run();
 if(!Number(result.meta?.changes))fail(422,"Verifique seu e-mail primeiro");
 return emailSettings(env,user);
}
export async function recoveryRequest(env,req,email){
 const result={ok:true,message:"Se a conta estiver habilitada para recuperação por e-mail, enviaremos um link."};
 if(!mailEnabled(env))return result;
 if(!await permit(env,"recover-ip:"+String(req.headers.get("cf-connecting-ip")||"unknown"),20))return result;
 if(!await permit(env,"recover-account:"+email,3))return result;
 const u=await q(env,"SELECT u.id,u.email FROM saas_users u JOIN saas_email_settings s ON s.user_id=u.id WHERE u.email=? AND s.verified_at>0",email).first();
 if(!u)return result;
 const token=random(),digest=await hash(token),t=now();
 const inserted=await q(env,"INSERT INTO saas_recovery_tokens(user_id,token_hash,expires) VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET token_hash=excluded.token_hash,expires=excluded.expires WHERE saas_recovery_tokens.expires<=?",u.id,digest,t+1800,t).run();
 if(!Number(inserted.meta?.changes))return result;
 try{await send(env,{type:"recovery",to:u.email,token})}catch{await q(env,"DELETE FROM saas_recovery_tokens WHERE user_id=? AND token_hash=?",u.id,digest).run()}
 return result;
}
/** A notice must never undo or delay what caused it. */
const quietly=async(env,message)=>{try{await send(env,message);return 1}catch{return 0}};
export async function welcome(env,user){if(mailEnabled(env))try{await verifyRequest(env,user)}catch{}}
/** Automatic audit found something that no earlier audit had seen: tells who confirmed the e-mail and keeps notices on. */
export async function notifyNews(env,{workspace,project,report,host}){
 if(!mailEnabled(env))return 0;
 const n=await q(env,"SELECT COUNT(DISTINCT f.tool||' '||f.rule_id) AS n,COUNT(DISTINCT CASE WHEN f.severity IN ('high','critical') THEN f.tool||' '||f.rule_id END) AS high FROM saas_observations o JOIN saas_findings f ON f.workspace_id=o.workspace_id AND f.project_id=o.project_id AND f.id=o.finding_id WHERE o.workspace_id=? AND o.project_id=? AND o.report_id=? AND f.severity<>'info' AND f.status='open' AND NOT EXISTS(SELECT 1 FROM saas_observations p WHERE p.workspace_id=o.workspace_id AND p.project_id=o.project_id AND p.finding_id=o.finding_id AND p.report_id<>o.report_id)",workspace,project,report).first();
 if(!Number(n?.n))return 0;
 const people=(await q(env,"SELECT u.email FROM saas_users u JOIN saas_email_settings s ON s.user_id=u.id WHERE u.workspace_id=? AND s.verified_at>0 AND s.alerts=1 ORDER BY u.id LIMIT 10",workspace).all()).results;
 let sent=0;for(const p of people)sent+=await quietly(env,{type:"news",to:p.email,host,count:Number(n.n),high:Number(n.high)});
 return sent;
}
export async function notifyDecision(env,{user,host,approved,note}){
 if(!mailEnabled(env))return;
 const u=await q(env,"SELECT u.email FROM saas_users u JOIN saas_email_settings s ON s.user_id=u.id WHERE u.id=? AND s.verified_at>0",user).first();
 if(u)await quietly(env,{type:"decision",to:u.email,host,approved,note});
}
/** New account: own hourly limit, so a burst of sign-ups never silences complaints and active test requests. */
export async function notifySignup(env,email){
 if(mailEnabled(env)&&ADDRESS.test(env.LEGAL_EMAIL||"")&&await permit(env,"owner-signup",30))await quietly(env,{type:"signup",to:env.LEGAL_EMAIL,email});
}
export async function notifyOwner(env,kind,host){
 if(mailEnabled(env)&&ADDRESS.test(env.LEGAL_EMAIL||"")&&await permit(env,"owner",20))await quietly(env,{type:"owner",to:env.LEGAL_EMAIL,kind,host});
}
// Daily digest: no raw event, IP, incident summary or other confidential evidence leaves the workspace.
export async function deliverDigests(env){
 if(env.SAAS_ENABLED!=="1"||!mailEnabled(env))return {sent:0};
 const t=now(),cutoff=t-86400;
 const rows=(await q(env,"SELECT u.id,u.email,u.workspace_id,s.last_digest FROM saas_email_settings s JOIN saas_users u ON u.id=s.user_id WHERE s.alerts=1 AND s.verified_at>0 AND s.last_digest<=? ORDER BY s.last_digest,u.id LIMIT 20",cutoff).all()).results;
 let sent=0;
 for(const row of rows){
  const claimed=await q(env,"UPDATE saas_email_settings SET last_digest=? WHERE user_id=? AND alerts=1 AND verified_at>0 AND last_digest=?",t,row.id,row.last_digest).run();
  if(!Number(claimed.meta?.changes))continue;
  try{
   const count=await q(env,"SELECT COUNT(*) AS n FROM saas_incidents WHERE workspace_id=? AND status<>'closed'",row.workspace_id).first();
   if(Number(count.n)>0){await send(env,{type:"digest",to:row.email,count:Number(count.n)});sent++}
  }catch{await q(env,"UPDATE saas_email_settings SET last_digest=? WHERE user_id=? AND last_digest=?",row.last_digest,row.id,t).run()}
 }
 await q(env,"DELETE FROM saas_mail_limits WHERE since<?",t-86400).run();
 return {sent};
}
