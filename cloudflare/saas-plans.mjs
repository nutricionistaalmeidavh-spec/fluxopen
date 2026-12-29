// Plans limit only the managed service (hosted audits and assistant). Import, inventory,
// incidents and collectors stay available in every plan. Billing is optional: MP_ACCESS_TOKEN sells one month at a
// time by Pix or card; self-hosted installs may use Asaas subscriptions instead.
import {q,now,fail,batch,equal} from "./saas-core.mjs";
// quick: observes only, up to 2 minutes. full: with active tests, up to 5 minutes. Quick audits started by the
// schedule are limited by sites and frequency, never by quickPerMonth.
export const PLANS={
 core:{name:"Grátis",price:0,domains:1,quickPerMonth:1,fullPerMonth:0,codePerMonth:0,checks:10,active:false,schedule:null,dailySites:0,aiPerDay:10},
 pro:{name:"Pro",price:39.90,domains:5,quickPerMonth:20,fullPerMonth:10,codePerMonth:10,checks:16,active:true,schedule:"weekly",dailySites:0,aiPerDay:100},
 agency:{name:"Agência",price:119.90,domains:25,quickPerMonth:100,fullPerMonth:50,codePerMonth:50,checks:16,active:true,schedule:"daily",dailySites:5,aiPerDay:400}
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
export const FREE_WINDOW=30*86400;
export async function planUsage(env,w){
 const s=await q(env,"SELECT SUM(s.mode='active') AS full,SUM(s.mode='passive' AND r.scan_id IS NULL) AS quick,COUNT(DISTINCT s.asset_id) AS d FROM saas_scans s LEFT JOIN authorization_records r ON r.scan_id=s.id AND r.source='schedule' WHERE s.workspace_id=? AND s.created>=? AND s.status<>'rejected'",w,monthStart()).first();
 // Free plan: 30 days since the last audit. One that failed to run does not use the allowance.
 const free=await q(env,"SELECT COUNT(*) AS n,MAX(created) AS last FROM saas_scans WHERE workspace_id=? AND created>? AND status NOT IN ('rejected','failed')",w,now()-FREE_WINDOW).first();
 const a=await q(env,"SELECT n FROM saas_ai_usage WHERE workspace_id=? AND day=?",w,new Date().toISOString().slice(0,10)).first();
 return {quickThisMonth:Number(s.quick||0),fullThisMonth:Number(s.full||0),freeUsed:Number(free.n),nextFree:free.last?Number(free.last)+FREE_WINDOW:null,domainsThisMonth:Number(s.d),aiToday:Number(a?.n||0)};
}
const mp=env=>!!env.MP_ACCESS_TOKEN;
export const billingProvider=env=>mp(env)?"mercadopago":env.ASAAS_API_KEY&&env.ASAAS_WEBHOOK_TOKEN?"asaas":null;
export const billingEnabled=env=>!!billingProvider(env);
export async function mercadoPago(env,path,opts={},fetcher=fetch){
 const r=await fetcher("https://api.mercadopago.com"+path,{...opts,headers:{"Content-Type":"application/json",Accept:"application/json",Authorization:`Bearer ${env.MP_ACCESS_TOKEN}`},redirect:"manual",signal:AbortSignal.timeout(20000)});
 const data=await r.json().catch(()=>({}));
 if(r.status===401||r.status===403){console.error("Mercado Pago recusou a credencial",r.status);fail(502,"O pagamento está indisponível agora. Fale com o suporte.")}
 if(!r.ok)fail(502,"Mercado Pago: "+String(data?.message||"HTTP "+r.status).slice(0,200));
 return data;
}
const planRef=(w,plan)=>"blindora:"+w+":"+plan;
/** One link pays one month. Nothing is charged automatically and no document is requested. */
async function mercadoPagoCheckout(env,user,id,origin,fetcher){
 const w=user.workspace_id,plan=PLANS[id];
 const info=await q(env,"SELECT email FROM saas_users WHERE id=? AND workspace_id=?",user.id,w).first();
 const back=origin+"/saas";
 const link=await mercadoPago(env,"/checkout/preferences",{method:"POST",body:JSON.stringify({
  items:[{id:"blindora-"+id,title:"Blindora "+plan.name+" - 1 mês",quantity:1,currency_id:"BRL",unit_price:plan.price}],
  payer:{email:info.email},external_reference:planRef(w,id),
  payment_methods:{excluded_payment_types:[{id:"ticket"}],installments:1},
  back_urls:{success:back,pending:back,failure:back},
  expires:true,expiration_date_to:new Date(Date.now()+2*86400e3).toISOString()
 })},fetcher);
 let invoiceUrl=null;
 try{const u=new URL(link.init_point);if(u.protocol==="https:"&&/(^|\.)mercadopago\.com(\.br)?$/.test(u.hostname))invoiceUrl=u.href}catch{}
 if(!invoiceUrl)fail(502,"O Mercado Pago não devolveu o link de pagamento");
 await q(env,"INSERT INTO saas_subscriptions(workspace_id,pending_plan,updated) VALUES(?,?,?) ON CONFLICT(workspace_id) DO UPDATE SET pending_plan=excluded.pending_plan,updated=excluded.updated",w,id,now()).run();
 return {plan:id,invoiceUrl};
}
const MP_REVERSED=["refunded","charged_back"];
async function syncMercadoPago(env,w,fetcher){
 const read=()=>q(env,"SELECT * FROM saas_subscriptions WHERE workspace_id=?",w).first();
 if(!await read())return;
 const found=[];
 for(const [id,plan] of Object.entries(PLANS))if(plan.price){
  const query=new URLSearchParams({sort:"date_created",criteria:"desc",external_reference:planRef(w,id)});
  // The answer is filtered again here: reference, currency, amount and live mode must all match.
  for(const p of (await mercadoPago(env,"/v1/payments/search?"+query,{},fetcher)).results||[])
   if(p?.id&&p.external_reference===planRef(w,id)&&p.currency_id==="BRL"&&Math.round(Number(p.transaction_amount)*100)===Math.round(plan.price*100)&&p.live_mode!==false)found.push(p);
 }
 for(const p of found.sort((a,b)=>String(a.date_created).localeCompare(String(b.date_created)))){
  const payment={id:"mp-"+p.id,externalReference:p.external_reference};
  if(p.status==="approved")await grant(env,await read(),payment,"MP_APPROVED");
  else if(MP_REVERSED.includes(p.status)&&await q(env,"SELECT id FROM saas_subscription_events WHERE id=?",grantKey(payment)).first())await revoke(env,await read(),payment,"MP_"+p.status.toUpperCase());
 }
}
async function asaas(env,path,opts={},fetcher=fetch){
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
export async function checkout(env,user,b,fetcher=fetch,origin=""){
 if(user.role!=="owner")fail(403,"Apenas responsável");
 if(!billingEnabled(env))fail(503,"Assinatura on-line ainda não configurada");
 const plan=PLANS[b.plan];if(!plan?.price)fail(422,"Plano inválido");
 if(mp(env))return mercadoPagoCheckout(env,user,b.plan,origin,fetcher);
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
 return once(env,"revoke:"+String(payment.id).slice(0,100),event,q(env,"UPDATE saas_subscriptions SET plan_until=?,updated=? WHERE workspace_id=?",Math.max(t,Number(sub.plan_until)-32*86400),t,sub.workspace_id));
}
const PAID=["CONFIRMED","RECEIVED","RECEIVED_IN_CASH"],REVERSED=["REFUNDED","CHARGEBACK_REQUESTED"];
export async function syncWorkspace(env,w,fetcher=fetch){
 const read=()=>q(env,"SELECT * FROM saas_subscriptions WHERE workspace_id=?",w).first();
 if(mp(env))return syncMercadoPago(env,w,fetcher);
 const sub=await read();if(!sub?.subscription_id)return;
 const payments=(await asaas(env,"/subscriptions/"+encodeURIComponent(sub.subscription_id)+"/payments",{},fetcher)).data||[];
 // Oldest first, so that a renewal always extends the period before it.
 for(const p of payments.filter(p=>p?.id).sort((a,b)=>String(a.dueDate||"").localeCompare(String(b.dueDate||"")))){
  if(PAID.includes(p.status))await grant(env,await read(),p,"SYNC_"+p.status);
  else if(REVERSED.includes(p.status)&&await q(env,"SELECT id FROM saas_subscription_events WHERE id=?",grantKey(p)).first())await revoke(env,await read(),p,"SYNC_"+p.status);
 }
}
/** Runs every minute: open orders on every run; active plans once an hour, to notice refunds. */
export async function syncSubscriptions(env,fetcher=fetch){
 if(!billingEnabled(env))return;
 const t=now(),due=(await q(env,"SELECT workspace_id FROM saas_subscriptions WHERE (pending_plan IS NOT NULL AND updated>?) OR ((subscription_id IS NOT NULL OR plan_until>?) AND rowid%60=?) ORDER BY updated DESC LIMIT 20",t-3*86400,t,Math.floor(t/60)%60).all()).results;
 for(const {workspace_id} of due)try{await syncWorkspace(env,workspace_id,fetcher)}catch(e){console.error("Pagamento não conferido",String(e?.message).slice(0,120))}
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
