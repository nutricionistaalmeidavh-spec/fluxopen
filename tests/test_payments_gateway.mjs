import test from "node:test";
import assert from "node:assert/strict";
import {handlePayments} from "../cloudflare/payments-gateway.mjs";
import worker,{pagamentos} from "../cloudflare/worker.mjs";
const env={MP_ACCESS_TOKEN:"chave-de-teste"},REF="artisys:pedido:3f0c1d2e-aaaa-bbbb-cccc-123456789012";
const call=(path,body)=>new Request("https://interno"+path,{method:body?"POST":"GET",body:body?JSON.stringify(body):undefined});
const order=(x={})=>({reference:REF,title:"PDV ArtiSys",amountCents:8990,email:"c@example.com",returnUrl:"https://pagamentos-artisys-central.nutricionistaalmeidavh.workers.dev/pedido?id=1",installments:12,...x});
const mp=answer=>{const seen=[];return {seen,f:async(url,o={})=>{seen.push({url:new URL(url),o});return answer(new URL(url))}}};

test("cria o link com valor, referência e retorno do pedido",async()=>{
 const {seen,f}=mp(()=>Response.json({id:"pref-1",init_point:"https://www.mercadopago.com.br/checkout/v1/redirect?pref_id=pref-1",segredo:"x"}));
 const r=await handlePayments(call("/links",order({split:"outro"})),env,f);
 assert.deepEqual(await r.json(),{id:"pref-1",url:"https://www.mercadopago.com.br/checkout/v1/redirect?pref_id=pref-1"});
 const sent=JSON.parse(seen[0].o.body);
 assert.equal(sent.items[0].unit_price,89.9);assert.equal(sent.external_reference,REF);assert.equal(sent.split,undefined);assert.equal(sent.payment_methods.installments,12);
});
test("recusa referência do Blindora, valor fora do limite e retorno para outro site",async()=>{
 const {seen,f}=mp(()=>Response.json({}));
 for(const bad of [{reference:"blindora:ws-12345678:pro"},{amountCents:0},{amountCents:89.9},{amountCents:900000},{returnUrl:"https://exemplo.com/"},{returnUrl:"https://artisys.dev.exemplo.com/"},{returnUrl:"http://artisys.dev/"},{installments:24},{title:""}])
  assert.equal((await handlePayments(call("/links",order(bad)),env,f)).status,422,JSON.stringify(bad));
 assert.equal((await handlePayments(call("/payments?reference=blindora:ws-12345678:pro"),env,f)).status,422);
 assert.equal(seen.length,0);
});
test("não devolve link de fora do Mercado Pago",async()=>{
 const {f}=mp(()=>Response.json({id:"p",init_point:"https://mercadopago.com.exemplo.com/x"}));
 assert.equal((await handlePayments(call("/links",order()),env,f)).status,502);
});
test("consulta devolve só o pagamento certo e sem dados do pagador",async()=>{
 const p=(id,x={})=>({id,status:"approved",currency_id:"BRL",transaction_amount:89.9,live_mode:true,external_reference:REF,payer:{email:"x"},...x});
 const {f}=mp(()=>Response.json({results:[p(1),p(2,{external_reference:"artisys:pedido:outro-pedido"}),p(3,{currency_id:"ARS"}),p(4,{live_mode:false})]}));
 const {payments}=await (await handlePayments(call("/payments?reference="+REF),env,f)).json();
 assert.deepEqual(payments,[{id:"1",status:"approved",amountCents:8990,createdAt:null,approvedAt:null}]);
});
test("sem chave, com falha do provedor ou por rota pública não há acesso",async()=>{
 assert.equal((await handlePayments(call("/links",order()),{})).status,503);
 const quiet=console.error;console.error=()=>{};
 assert.equal((await handlePayments(call("/payments?reference="+REF),env,async()=>new Response("{}",{status:500}))).status,502);
 console.error=quiet;
 assert.equal(typeof pagamentos.fetch,"function");
 const pub=await worker.fetch(new Request("https://blindora.artisys.dev/payments?reference="+REF),{...env,SAAS_ENABLED:"1",SITE_ORIGIN:"https://blindora.artisys.dev"},{waitUntil(){}});
 assert.notEqual(pub.status,200);
});
