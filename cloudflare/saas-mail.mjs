// Optional mail delivery through an operator-owned relay. No client-provided destination URL.
const q=(env,sql,...args)=>env.DB.prepare(sql).bind(...args);
const now=()=>Math.floor(Date.now()/1000);
const fail=(status,message)=>{throw Object.assign(new Error(message),{status})};
const random=()=>Array.from(crypto.getRandomValues(new Uint8Array(32)),x=>x.toString(16).padStart(2,"0")).join("");
const hash=async s=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(s))),x=>x.toString(16).padStart(2,"0")).join("");
export const mailEnabled=env=>typeof env.SAAS_MAIL_SEND==="function"||!!(env.SAAS_MAIL_RELAY&&typeof env.SAAS_MAIL_SECRET==="string"&&env.SAAS_MAIL_SECRET.length>=32);
async function send(env,message){
 if(typeof env.SAAS_MAIL_SEND==="function")return env.SAAS_MAIL_SEND(message);
 if(!mailEnabled(env))throw Error("Mail disabled");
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
 const result=await q(env,"INSERT INTO saas_email_settings(user_id,verified_at) SELECT user_id,? FROM saas_email_challenges WHERE user_id=? AND token_hash=? AND expires>? ON CONFLICT(user_id) DO UPDATE SET verified_at=excluded.verified_at",t,user.id,digest,t).run();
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
 const result={ok:true,message:"Se a conta estiver habilitada para recuperação por e-mail, enviaremos um código."};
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
