// Porta interna de pagamentos: só existe por service binding da Cloudflare (entrypoint "pagamentos"),
// sem rota pública. A chave do Mercado Pago continua apenas neste Worker. Os outros sistemas da
// ArtiSys só criam links e consultam pagamentos com referência "artisys:"; os do Blindora ficam fora.
import {mercadoPago} from "./saas-plans.mjs";
const json=(value,status=200)=>new Response(JSON.stringify(value),{status,headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"}});
const REFERENCE=/^artisys:[a-z-]{2,30}:[A-Za-z0-9-]{8,64}$/;
const RETURN_HOST=/^(?:(?:[a-z0-9-]+\.)*artisys\.dev|(?:[a-z0-9-]+\.)*deboralactacao\.com|[a-z0-9-]+\.nutricionistaalmeidavh\.workers\.dev)$/;
const MAX_CENTS=500000,LINK_DAYS=2;
const PAYMENT_HOST=/(^|\.)mercadopago\.com(\.br)?$/;
const returnUrl=value=>{try{const u=new URL(value);return u.protocol==="https:"&&!u.username&&!u.password&&!u.port&&RETURN_HOST.test(u.hostname)?u.href:null}catch{return null}};

async function createLink(env,input,fetcher){
 const {reference,title,amountCents,email}=input,back=returnUrl(input.returnUrl),installments=Number(input.installments||1);
 if(!REFERENCE.test(String(reference||"")))return json({error:"invalid_reference"},422);
 if(!Number.isSafeInteger(amountCents)||amountCents<100||amountCents>MAX_CENTS)return json({error:"invalid_amount"},422);
 if(typeof title!=="string"||!title.trim()||!back)return json({error:"invalid_link"},422);
 if(!Number.isInteger(installments)||installments<1||installments>12)return json({error:"invalid_installments"},422);
 const link=await mercadoPago(env,"/checkout/preferences",{method:"POST",body:JSON.stringify({
  items:[{id:reference.split(":")[1],title:title.trim().slice(0,120),quantity:1,currency_id:"BRL",unit_price:amountCents/100}],
  payer:{email:String(email||"").slice(0,254)},external_reference:reference,
  // Sem boleto: a confirmação de Pix e cartão sai na hora.
  payment_methods:{excluded_payment_types:[{id:"ticket"}],installments},
  back_urls:{success:back,pending:back,failure:back},auto_return:"approved",
  expires:true,expiration_date_to:new Date(Date.now()+LINK_DAYS*86400e3).toISOString()
 })},fetcher);
 let url=null;
 try{const u=new URL(link.init_point);if(u.protocol==="https:"&&PAYMENT_HOST.test(u.hostname))url=u.href}catch{}
 return url&&link.id?json({id:String(link.id),url}):json({error:"link_not_returned"},502);
}
async function listPayments(env,reference,fetcher){
 if(!REFERENCE.test(String(reference||"")))return json({error:"invalid_reference"},422);
 const query=new URLSearchParams({sort:"date_created",criteria:"desc",external_reference:reference});
 const data=await mercadoPago(env,"/v1/payments/search?"+query,{},fetcher);
 if(!Array.isArray(data.results))return json({error:"payments_unavailable"},502);
 // A resposta é filtrada de novo aqui: referência, moeda e modo real precisam bater.
 return json({payments:data.results.filter(p=>p?.id&&p.external_reference===reference&&p.currency_id==="BRL"&&p.live_mode!==false)
  .map(p=>({id:String(p.id),status:String(p.status||""),amountCents:Math.round(Number(p.transaction_amount)*100),createdAt:p.date_created||null,approvedAt:p.date_approved||null}))});
}
const PROVIDER_ID=/^[A-Za-z0-9_-]{8,120}$/;
const EMAIL=/^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/;
const subscription=s=>({id:String(s.id),reference:s.external_reference,status:String(s.status||""),amountCents:Math.round(Number(s.auto_recurring?.transaction_amount)*100),nextChargeAt:s.next_payment_date||null});
/** Assinatura mensal no cartão: nasce pendente e o cliente autoriza na página do Mercado Pago. */
async function createSubscription(env,input,fetcher){
 const {reference,title,amountCents,email}=input,back=returnUrl(input.returnUrl);
 if(!REFERENCE.test(String(reference||"")))return json({error:"invalid_reference"},422);
 if(!Number.isSafeInteger(amountCents)||amountCents<100||amountCents>MAX_CENTS)return json({error:"invalid_amount"},422);
 if(typeof title!=="string"||!title.trim()||!back||!EMAIL.test(String(email||"")))return json({error:"invalid_link"},422);
 const created=await mercadoPago(env,"/preapproval",{method:"POST",body:JSON.stringify({
  reason:title.trim().slice(0,120),external_reference:reference,payer_email:email,back_url:back,status:"pending",
  auto_recurring:{frequency:1,frequency_type:"months",transaction_amount:amountCents/100,currency_id:"BRL"}
 })},fetcher);
 let url=null;
 try{const u=new URL(created.init_point);if(u.protocol==="https:"&&PAYMENT_HOST.test(u.hostname))url=u.href}catch{}
 return url&&created.id?json({id:String(created.id),url}):json({error:"link_not_returned"},502);
}
/** Lê a assinatura e recusa a que não for dos sistemas da ArtiSys. */
async function ownSubscription(env,id,fetcher){
 if(!PROVIDER_ID.test(String(id||"")))return null;
 const found=await mercadoPago(env,"/preapproval/"+encodeURIComponent(id),{},fetcher);
 return String(found.id)===id&&REFERENCE.test(String(found.external_reference||""))?found:null;
}
async function subscriptionCharges(env,own,fetcher){
 const data=await mercadoPago(env,"/authorized_payments/search?"+new URLSearchParams({preapproval_id:own.id}),{},fetcher);
 if(!Array.isArray(data.results))return json({error:"payments_unavailable"},502);
 // Fatura agendada ou recusada também vem na lista: quem usa olha o status do pagamento.
 return json({payments:data.results.filter(c=>c?.payment?.id&&String(c.preapproval_id)===String(own.id)&&(!c.currency_id||c.currency_id==="BRL"))
  .map(c=>({id:String(c.payment.id),status:String(c.payment.status||""),amountCents:Math.round(Number(c.transaction_amount)*100),createdAt:c.debit_date||c.date_created||null,approvedAt:null}))});
}
async function subscriptions(request,url,env,fetcher){
 const own=await ownSubscription(env,url.searchParams.get("id"),fetcher);
 if(!own)return json({error:"subscription_not_found"},404);
 if(request.method==="GET"&&url.pathname==="/subscriptions")return json(subscription(own));
 if(request.method==="GET"&&url.pathname==="/subscriptions/payments")return subscriptionCharges(env,own,fetcher);
 if(request.method==="POST"&&url.pathname==="/subscriptions/cancel"){
  if(own.status==="cancelled")return json(subscription(own));
  return json(subscription({...own,...await mercadoPago(env,"/preapproval/"+encodeURIComponent(own.id),{method:"PUT",body:JSON.stringify({status:"cancelled"})},fetcher)}));
 }
 return json({error:"not_found"},404);
}
async function closeLink(env,id,fetcher){
 if(!PROVIDER_ID.test(String(id||"")))return json({error:"link_not_found"},404);
 const path="/checkout/preferences/"+encodeURIComponent(id),found=await mercadoPago(env,path,{},fetcher);
 if(String(found.id)!==id||!REFERENCE.test(String(found.external_reference||"")))return json({error:"link_not_found"},404);
 await mercadoPago(env,path,{method:"PUT",body:JSON.stringify({expires:true,expiration_date_to:new Date().toISOString()})},fetcher);
 return json({closed:true});
}
export async function handlePayments(request,env,fetcher=fetch){
 if(!env.MP_ACCESS_TOKEN)return json({error:"not_configured"},503);
 const url=new URL(request.url);
 try{
  if(request.method==="POST"&&url.pathname==="/links/close")return await closeLink(env,url.searchParams.get("id"),fetcher);
  if(url.pathname.startsWith("/subscriptions")&&url.searchParams.has("id"))return await subscriptions(request,url,env,fetcher);
  if(request.method==="POST"&&["/links","/subscriptions"].includes(url.pathname)){
   const raw=await request.text();if(raw.length>4096)return json({error:"too_large"},413);
   let input;try{input=JSON.parse(raw)}catch{return json({error:"invalid_json"},400)}
   return input&&typeof input==="object"?await (url.pathname==="/links"?createLink:createSubscription)(env,input,fetcher):json({error:"invalid_json"},400);
  }
  if(request.method==="GET"&&url.pathname==="/payments")return await listPayments(env,url.searchParams.get("reference"),fetcher);
  return json({error:"not_found"},404);
 }catch(e){console.error("payments_gateway",String(e?.message).slice(0,160));return json({error:"provider_unavailable"},502)}
}
