// Plans limit only the managed service (hosted audits and assistant). Import, inventory,
// incidents and collectors stay available in every plan. Billing is optional: in production it goes through the
// ArtiSys payments Worker (service binding PAYMENTS), which keeps the Asaas key; self-hosted
// installs may use their own ASAAS_API_KEY and ASAAS_WEBHOOK_TOKEN instead.
import {q,now,fail,batch,equal} from "./saas-core.mjs";
export const PLANS={
 core:{name:"Grátis",price:0,domains:1,scansPerMonth:3,active:false,schedule:null,aiPerDay:10},
 pro:{name:"Pro",price:39.90,domains:5,scansPerMonth:40,active:true,schedule:"weekly",aiPerDay:100},
 agency:{name:"Agência",price:119.90,domains:25,scansPerMonth:250,active:true,schedule:"daily",aiPerDay:400}
};
const order=["core","pro","agency"];
export async function entitlement(env,w){
 const manual=(await q(env,"SELECT plan FROM saas_commercial_plans WHERE workspace_id=?",w).first())?.plan||"core";
 const paid=await q(env,"SELECT plan,plan_until FROM saas_subscriptions WHERE workspace_id=?",w).first();
 const active=paid&&paid.plan_until>now()?paid.plan:"core";
 const id=order[Math.max(order.indexOf(manual),order.indexOf(active),0)];
 return {id,...PLANS[id],until:id!=="core"&&id===active?paid.plan_until:null};
}
export function monthStart(t=now()){const d=new Date(t*1000);return Math.floor(Date.UTC(d.getUTCFullYear(),d.getUTCMonth(),1)/1000);}
export async function planUsage(env,w){
 const s=await q(env,"SELECT COUNT(*) AS n,COUNT(DISTINCT asset_id) AS d FROM saas_scans WHERE workspace_id=? AND created>=? AND status<>'rejected'",w,monthStart()).first();
 const a=await q(env,"SELECT n FROM saas_ai_usage WHERE workspace_id=? AND day=?",w,new Date().toISOString().slice(0,10)).first();
 return {scansThisMonth:Number(s.n),domainsThisMonth:Number(s.d),aiToday:Number(a?.n||0)};
}
const gateway=env=>typeof env.PAYMENTS?.fetch==="function"?env.PAYMENTS:null;
export const billingEnabled=env=>!!gateway(env)||!!env.ASAAS_API_KEY&&!!env.ASAAS_WEBHOOK_TOKEN;
async function asaas(env,path,opts={},fetcher=fetch){
 const central=gateway(env);
 if(central){
  const r=await central.fetch("https://pagamentos.internal"+path,{method:opts.method||"GET",headers:{"Content-Type":"application/json"},body:opts.body,signal:AbortSignal.timeout(30000)});
  const data=await r.json().catch(()=>({}));
  if(!r.ok)fail(502,"Pagamento: "+String(data?.errors?.[0]?.description||"HTTP "+r.status).slice(0,200));
  return data;
 }
 const base=new URL(env.ASAAS_BASE_URL||"https://api-sandbox.asaas.com/v3");
 if(base.protocol!=="https:"||!base.hostname.endsWith("asaas.com"))fail(503,"ASAAS_BASE_URL inválida");
 const r=await fetcher(base.href.replace(/\/$/,"")+path,{...opts,headers:{"Content-Type":"application/json",access_token:env.ASAAS_API_KEY,"User-Agent":"Blindora"},signal:AbortSignal.timeout(20000)});
 const data=await r.json().catch(()=>({}));
 if(!r.ok)fail(502,"Asaas: "+String(data?.errors?.[0]?.description||"HTTP "+r.status).slice(0,200));
 return data;
}
export function validDocument(v){
 const d=typeof v==="string"?v.replace(/\D/g,""):"";
 if(/^(\d)\1+$/.test(d))return null;
 const check=(size,weights)=>{let s=0;for(let i=0;i<size;i++)s+=Number(d[i])*weights(i,size);const r=s%11;return r<2?0:11-r};
 if(d.length===11){const w=(i,n)=>n+1-i;return check(9,w)===Number(d[9])&&check(10,w)===Number(d[10])?d:null}
 if(d.length===14){const w=(i,n)=>{const p=n-i;return p>8?p-7:p+1};return check(12,w)===Number(d[12])&&check(13,w)===Number(d[13])?d:null}
 return null;
}
export async function checkout(env,user,b,fetcher=fetch){
 if(user.role!=="owner")fail(403,"Apenas responsável");
 if(!billingEnabled(env))fail(503,"Assinatura on-line ainda não configurada");
 const plan=PLANS[b.plan];if(!plan?.price)fail(422,"Plano inválido");
 const doc=validDocument(b.document);if(!doc)fail(422,"CPF ou CNPJ inválido");
 const w=user.workspace_id;
 // A payment made seconds ago must be credited before its subscription is replaced.
 await syncWorkspace(env,w,fetcher);
 const sub=await q(env,"SELECT customer_id,subscription_id FROM saas_subscriptions WHERE workspace_id=?",w).first();
 const info=await q(env,"SELECT w.name,u.email FROM saas_workspaces w JOIN saas_users u ON u.workspace_id=w.id WHERE w.id=? AND u.id=?",w,user.id).first();
 let customer=sub?.customer_id;
 if(!customer){
  // The document goes straight to the payment provider and is not stored by Blindora.
  customer=(await asaas(env,"/customers",{method:"POST",body:JSON.stringify({name:info.name,email:info.email,cpfCnpj:doc,externalReference:"blindora:"+w})},fetcher)).id;
  await q(env,"INSERT INTO saas_subscriptions(workspace_id,customer_id,updated) VALUES(?,?,?) ON CONFLICT(workspace_id) DO UPDATE SET customer_id=excluded.customer_id",w,customer,now()).run();
 }
 const created=await asaas(env,"/subscriptions",{method:"POST",body:JSON.stringify({customer,billingType:"UNDEFINED",value:plan.price,nextDueDate:new Date().toISOString().slice(0,10),cycle:"MONTHLY",description:"Blindora "+plan.name,externalReference:"blindora:"+w+":"+b.plan})},fetcher);
 await q(env,"UPDATE saas_subscriptions SET subscription_id=?,pending_plan=?,updated=? WHERE workspace_id=?",created.id,b.plan,now(),w).run();
 // The previous subscription is cancelled only after the new one exists; time already paid stays valid.
 if(sub?.subscription_id){try{await asaas(env,"/subscriptions/"+encodeURIComponent(sub.subscription_id),{method:"DELETE"},fetcher)}catch{console.error("Assinatura anterior não cancelada no Asaas")}}
 let invoiceUrl=null;
 try{const u=new URL((await asaas(env,"/subscriptions/"+encodeURIComponent(created.id)+"/payments",{},fetcher)).data?.[0]?.invoiceUrl);if(u.protocol==="https:"&&u.hostname.endsWith("asaas.com"))invoiceUrl=u.href}catch{}
 return {plan:b.plan,invoiceUrl};
}
export async function cancelSubscription(env,user,fetcher=fetch){
 if(user.role!=="owner")fail(403,"Apenas responsável");
 const sub=await q(env,"SELECT subscription_id FROM saas_subscriptions WHERE workspace_id=?",user.workspace_id).first();
 if(!sub?.subscription_id)return {ok:true};
 await syncWorkspace(env,user.workspace_id,fetcher);
 await asaas(env,"/subscriptions/"+encodeURIComponent(sub.subscription_id),{method:"DELETE"},fetcher);
 await q(env,"UPDATE saas_subscriptions SET subscription_id=NULL,pending_plan=NULL,updated=? WHERE workspace_id=?",now(),user.workspace_id).run();
 return {ok:true};
}
// Each payment id grants or revokes a single time, whether it arrives by webhook or by polling.
async function once(env,key,event,statement){
 if(await q(env,"SELECT id FROM saas_subscription_events WHERE id=?",key).first())return {ok:true,duplicate:true};
 await batch(env,[q(env,"INSERT INTO saas_subscription_events(id,event,created) VALUES(?,?,?)",key,event,now()),statement]);return {ok:true};
}
const grantKey=p=>"grant:"+String(p.id).slice(0,100);
async function grant(env,sub,payment,event){
 const t=now(),ref=String(payment.externalReference||"").split(":");
 const plan=ref[0]==="blindora"&&ref[1]===sub.workspace_id&&PLANS[ref[2]]?.price?ref[2]:sub.pending_plan||sub.plan;
 if(!PLANS[plan]?.price)return {ok:true,ignored:true};
 const from=Math.max(t,sub.plan===plan?Number(sub.plan_until):0);
 // Card payments go through CONFIRMED and later RECEIVED: one payment id grants a single period.
 return once(env,grantKey(payment),event,q(env,"UPDATE saas_subscriptions SET plan=?,plan_until=?,pending_plan=NULL,updated=? WHERE workspace_id=?",plan,from+32*86400,t,sub.workspace_id));
}
async function revoke(env,sub,payment,event){
 const t=now();
 return once(env,"revoke:"+String(payment.id).slice(0,100),event,q(env,"UPDATE saas_subscriptions SET plan_until=?,updated=? WHERE workspace_id=?",t,t,sub.workspace_id));
}
const PAID=["CONFIRMED","RECEIVED","RECEIVED_IN_CASH"],REVERSED=["REFUNDED","CHARGEBACK_REQUESTED"];
export async function syncWorkspace(env,w,fetcher=fetch){
 const read=()=>q(env,"SELECT * FROM saas_subscriptions WHERE workspace_id=?",w).first();
 const sub=await read();if(!sub?.subscription_id)return;
 const payments=(await asaas(env,"/subscriptions/"+encodeURIComponent(sub.subscription_id)+"/payments",{},fetcher)).data||[];
 // Oldest first, so that a renewal always extends the period before it.
 for(const p of payments.filter(p=>p?.id).sort((a,b)=>String(a.dueDate||"").localeCompare(String(b.dueDate||"")))){
  if(PAID.includes(p.status))await grant(env,await read(),p,"SYNC_"+p.status);
  else if(REVERSED.includes(p.status)&&await q(env,"SELECT id FROM saas_subscription_events WHERE id=?",grantKey(p)).first())await revoke(env,await read(),p,"SYNC_"+p.status);
 }
}
/** Runs every minute: fresh orders on every run, every other subscription once an hour. */
export async function syncSubscriptions(env,fetcher=fetch){
 if(!gateway(env))return;
 const t=now(),due=(await q(env,"SELECT workspace_id FROM saas_subscriptions WHERE subscription_id IS NOT NULL AND ((pending_plan IS NOT NULL AND updated>?) OR rowid%60=?) ORDER BY updated DESC LIMIT 40",t-7200,Math.floor(t/60)%60).all()).results;
 for(const {workspace_id} of due)try{await syncWorkspace(env,workspace_id,fetcher)}catch(e){console.error("Assinatura não conferida",String(e?.message).slice(0,120))}
}
export async function billingWebhook(env,req,readBody){
 if(!env.ASAAS_WEBHOOK_TOKEN||env.ASAAS_WEBHOOK_TOKEN.length<32||!equal(req.headers.get("asaas-access-token")||"",env.ASAAS_WEBHOOK_TOKEN))fail(401,"Token do webhook inválido");
 const ev=await readBody(req),payment=ev.payment||{},event=String(ev.event||"").slice(0,60),t=now();
 const subId=payment.subscription||ev.subscription?.id;
 if(!subId)return {ok:true,ignored:true};
 const sub=await q(env,"SELECT * FROM saas_subscriptions WHERE subscription_id=?",String(subId)).first();
 if(!sub)return {ok:true,ignored:true};
 if(["PAYMENT_CONFIRMED","PAYMENT_RECEIVED"].includes(event)&&payment.id)return grant(env,sub,payment,event);
 if(["PAYMENT_REFUNDED","PAYMENT_CHARGEBACK_REQUESTED"].includes(event)&&payment.id)return revoke(env,sub,payment,event);
 if(["SUBSCRIPTION_DELETED","SUBSCRIPTION_INACTIVATED"].includes(event))
  await q(env,"UPDATE saas_subscriptions SET subscription_id=NULL,pending_plan=NULL,updated=? WHERE workspace_id=? AND subscription_id=?",t,sub.workspace_id,String(subId)).run();
 return {ok:true};
}
