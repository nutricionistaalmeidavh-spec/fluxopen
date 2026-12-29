// Porta interna de pagamentos: só existe por service binding da Cloudflare (entrypoint "pagamentos"),
// sem rota pública. A chave do Mercado Pago continua apenas neste Worker. Os outros sistemas da
// ArtiSys só criam links e consultam pagamentos com referência "artisys:"; os do Blindora ficam fora.
import {mercadoPago} from "./saas-plans.mjs";
const json=(value,status=200)=>new Response(JSON.stringify(value),{status,headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"}});
const REFERENCE=/^artisys:[a-z-]{2,30}:[A-Za-z0-9-]{8,64}$/;
const RETURN_HOST=/^(?:(?:[a-z0-9-]+\.)*artisys\.dev|[a-z0-9-]+\.nutricionistaalmeidavh\.workers\.dev)$/;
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
export async function handlePayments(request,env,fetcher=fetch){
 if(!env.MP_ACCESS_TOKEN)return json({error:"not_configured"},503);
 const url=new URL(request.url);
 try{
  if(request.method==="POST"&&url.pathname==="/links"){
   const raw=await request.text();if(raw.length>4096)return json({error:"too_large"},413);
   let input;try{input=JSON.parse(raw)}catch{return json({error:"invalid_json"},400)}
   return input&&typeof input==="object"?await createLink(env,input,fetcher):json({error:"invalid_json"},400);
  }
  if(request.method==="GET"&&url.pathname==="/payments")return await listPayments(env,url.searchParams.get("reference"),fetcher);
  return json({error:"not_found"},404);
 }catch(e){console.error("payments_gateway",String(e?.message).slice(0,160));return json({error:"provider_unavailable"},502)}
}
