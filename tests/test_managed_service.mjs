import test from "node:test";
import assert from "node:assert/strict";
import {createServer} from "node:http";
import worker from "../cloudflare/worker.mjs";
import {sqliteBinding} from "../ops/local_workspace.mjs";
import {validDocument} from "../cloudflare/saas-plans.mjs";
const O="https://painel.example.org",PASS="senha-longa-de-teste-1";
function fixture(extra={}){return {DB:sqliteBinding(":memory:"),SAAS_ENABLED:"1",SAAS_SIGNUP:"1",ADMIN_PASSWORD:"senha-admin-de-teste",MODAL_EXECUTOR_URL:"https://x--blindora-executor.modal.run",PUBLIC_ORIGIN:O,SAAS_RESOLVE_TXT:async()=>[],...extra}}
async function call(env,path,method="GET",body,s,headers={}){
 const r=await worker.fetch(new Request(O+path,{method,headers:{origin:O,"content-type":"application/json",...(s?{cookie:s.cookie,"x-csrf-token":s.csrf}:{}),...headers},body:body===undefined?undefined:JSON.stringify(body)}),env);
 const text=await r.text();let j=text;try{j=JSON.parse(text)}catch{}
 return {status:r.status,j,cookie:(r.headers.get("set-cookie")||"").split(";")[0],headers:r.headers};
}
const api=(env,p,...a)=>call(env,"/api/saas/"+p,...a);
async function account(env,email,name="Empresa"){
 const r=await api(env,"signup","POST",{email,name,password:PASS,terms:true});assert.equal(r.status,201,JSON.stringify(r.j));
 return {cookie:r.cookie,csrf:r.j.csrf,workspace:(await api(env,"session","GET",undefined,{cookie:r.cookie,csrf:r.j.csrf})).j.workspaceId};
}
async function site(env,s,{verify=true,url="https://loja.example.org/"}={}){
 url=url.replace("example.org","empresa-teste.com.br");
 const pid=(await api(env,"projects","POST",{name:"Loja"},s)).j.id,asset=(await api(env,`projects/${pid}/assets`,"POST",{kind:"web",environment:"production",locator:url},s)).j;
 if(verify){
  const c=await api(env,`projects/${pid}/authorization`,"POST",{assetId:asset.id,action:"challenge",reference:"Contrato assinado 2026"},s);
  env.SAAS_RESOLVE_TXT=async()=>[c.j.value];
  assert.equal((await api(env,`projects/${pid}/authorization`,"POST",{assetId:asset.id,action:"verify"},s)).status,200);
 }
 return {pid,asset};
}
/** Intercepts the executor call and checks the Ed25519 signature with the published key. */
function executor(t,env,status=200){
 const orders=[],original=globalThis.fetch;
 globalThis.fetch=async(url,options)=>{
  assert.equal(String(url),"https://x--blindora-executor.modal.run/");
  const {payload,signature}=JSON.parse(options.body),bytes=s=>Buffer.from(s,"base64url");
  const jwk=(await call(env,"/.well-known/blindora-executor.json")).j;assert.equal(jwk.d,undefined);
  const key=await crypto.subtle.importKey("jwk",jwk,{name:"Ed25519"},false,["verify"]);
  assert.equal(await crypto.subtle.verify({name:"Ed25519"},key,bytes(signature),Buffer.from(payload)),true);
  if(status===200)orders.push(JSON.parse(bytes(payload)));
  return new Response(JSON.stringify(status===200?{accepted:true}:{detail:"fora do ar"}),{status});
 };
 t.after(()=>{globalThis.fetch=original});return orders;
}
const report=(o,extra={})=>({id:o.id,url:o.url,mode:o.mode,status:"completed",modules:o.tools.map(tool=>({tool,status:"ok",excerpt:""})),findings:[{tool:"zap",rule_id:"10038",severity:"medium",title:"CSP Header Not Set",url:o.url+"a?token=x",description:"d"},{tool:"testssl",rule_id:"BREACH",severity:"informational",title:"BREACH",url:""}],...extra});
const deliver=(env,o,body=report(o),token=o.token)=>call(env,"/api/executor/callback","POST",body,null,{authorization:"Bearer "+token});

test("cadastro exige aceite, respeita chave desligada e limita por endereço",async()=>{
 const env=fixture();
 assert.equal((await api(env,"signup","POST",{email:"a@e.com",name:"A",password:PASS})).status,422);
 assert.equal((await api({...env,SAAS_SIGNUP:undefined},"signup","POST",{email:"a@e.com",name:"A",password:PASS,terms:true})).status,403);
 await account(env,"a@e.com");
 assert.equal((await api(env,"signup","POST",{email:"A@e.com",name:"A",password:PASS,terms:true})).status,409);
 for(let i=0;i<3;i++)await api(env,"signup","POST",{email:`b${i}@e.com`,name:"A",password:PASS,terms:true});
 assert.equal((await api(env,"signup","POST",{email:"z@e.com",name:"A",password:PASS,terms:true})).status,429);
 for(const p of ["/termos","/privacidade"])assert.equal((await call(env,p)).status,200);
});
test("auditoria exige domínio verificado, assina o pedido e grava o resultado uma única vez",async t=>{
 const env=fixture(),orders=executor(t,env),a=await account(env,"a@e.com"),b=await account(env,"b@e.com");
 const no=await site(env,a,{verify:false,url:"https://outro.example.org/"});
 assert.equal((await api(env,`projects/${no.pid}/scans`,"POST",{assetId:no.asset.id,mode:"passive",authorized:true},a)).status,403);
 const {pid,asset}=await site(env,a),start=(b,s=a)=>api(env,`projects/${pid}/scans`,"POST",{assetId:asset.id,mode:"passive",authorized:true,...b},s);
 assert.equal((await start({authorized:false})).status,422);
 assert.equal((await start({mode:"active",confirmActive:true})).status,402);
 assert.equal((await start({},b)).status,404);
 assert.equal((await start({})).status,201);
 assert.equal((await start({})).status,409);
 const o=orders[0];assert.equal(o.origin,O);assert.ok(!o.tools.includes("sqlmap")&&!o.tools.includes("nuclei"));
 assert.equal((await deliver(env,o,report(o),"0".repeat(64))).status,401);
 assert.equal((await deliver(env,o,report(o,{url:"https://evil.com/"}))).status,422);
 assert.equal((await deliver(env,o)).status,200);
 assert.equal((await deliver(env,o)).status,401);
 const f=(await api(env,`projects/${pid}/findings`,"GET",undefined,a)).j;
 assert.equal(f.length,2);assert.equal(f[0].severity,"medium");assert.ok(!JSON.stringify(f).includes("token="));
 const list=(await api(env,`projects/${pid}/scans`,"GET",undefined,a)).j;
 assert.equal(list.scans[0].status,"completed");assert.ok(!JSON.stringify(list).includes(o.token));
 assert.equal((await api(env,`projects/${pid}/scans/${o.id}`,"GET",undefined,b)).status,404);
 const html=await api(env,`projects/${pid}/scans/${o.id}.html`,"GET",undefined,a);
 assert.equal(html.status,200);assert.match(html.headers.get("content-security-policy"),/sandbox/);
});
test("cota do plano, executor fora do ar e prova de domínio vencida",async t=>{
 const env=fixture(),a=await account(env,"a@e.com"),{pid,asset}=await site(env,a);
 const start=()=>api(env,`projects/${pid}/scans`,"POST",{assetId:asset.id,mode:"passive",authorized:true},a);
 const down=globalThis.fetch;globalThis.fetch=async()=>new Response("{}",{status:500});
 assert.equal((await start()).status,502);globalThis.fetch=down;
 assert.equal((await api(env,"plan","GET",undefined,a)).j.usage.scansThisMonth,0);
 const orders=executor(t,env);
 for(let i=0;i<3;i++){assert.equal((await start()).status,201);assert.equal((await deliver(env,orders[i])).status,200)}
 assert.equal((await start()).status,402);
 await env.DB.prepare("INSERT INTO saas_commercial_plans VALUES(?,'pro',1)").bind(a.workspace).run();
 await env.DB.prepare("UPDATE saas_authorizations SET expires=1").bind().run();
 assert.equal((await start()).status,201);await deliver(env,orders[3]);
 await env.DB.prepare("UPDATE saas_authorizations SET expires=1").bind().run();env.SAAS_RESOLVE_TXT=async()=>[];
 assert.equal((await start()).status,403);
});
test("agendamento respeita plano, não acumula e auditoria sem resposta expira",async t=>{
 const env=fixture(),orders=executor(t,env),a=await account(env,"a@e.com"),{pid,asset}=await site(env,a);
 const set=f=>api(env,`projects/${pid}/schedule`,"POST",{assetId:asset.id,frequency:f,authorized:true},a);
 const cron=async()=>{const jobs=[];await worker.scheduled({},env,{waitUntil:p=>jobs.push(p)});await Promise.all(jobs)};
 assert.equal((await set("weekly")).status,402);
 await env.DB.prepare("INSERT INTO saas_commercial_plans VALUES(?,'pro',1)").bind(a.workspace).run();
 assert.equal((await set("daily")).status,402);assert.equal((await set("weekly")).status,200);
 await cron();await cron();assert.equal(orders.length,1);assert.equal(orders[0].mode,"passive");
 await env.DB.prepare("UPDATE executor_tokens SET expires=1").bind().run();await cron();
 assert.equal((await api(env,`projects/${pid}/scans`,"GET",undefined,a)).j.scans[0].status,"failed");
 assert.equal((await deliver(env,orders[0])).status,401);
});
test("painel administrativo usa o executor privado e recusa sqlmap",async t=>{
 const env=fixture(),orders=executor(t,env),l=await call(env,"/api/login","POST",{password:env.ADMIN_PASSWORD}),s={cookie:l.cookie,csrf:l.j.csrf};
 const target=(await call(env,"/api/targets","POST",{name:"Site",url:"https://empresa-teste.com.br/",permission:"Contrato assinado 2026",valid_until:"2099-01-01",confirmed:true},s)).j;
 const scan=(tools,mode="passive")=>call(env,"/api/scans","POST",{target_id:target.id,tools,mode,confirmed_active:true},s);
 assert.equal((await scan(["sqlmap"],"active")).status,422);
 const r=await scan(["zap","testssl"]);assert.equal(r.j.backend,"modal");
 assert.equal((await deliver(env,orders[0])).status,200);
 assert.equal((await call(env,"/api/scans/"+r.j.id,"GET",undefined,s)).j.status,"completed");
});
test("histórico cheio nunca bloqueia um evento crítico",async()=>{
 const env=fixture(),a=await account(env,"a@e.com"),{pid}=await site(env,a,{verify:false});
 const agent=(await api(env,`projects/${pid}/security`,"POST",{name:"s",source:"agent"},a)).j,now=Math.floor(Date.now()/1000);
 const id=(await env.DB.prepare("SELECT id FROM saas_security_agents").bind().first()).id;
 await env.DB.prepare("WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i<20000) INSERT INTO saas_security_events SELECT ?,?,?,'e'||i,'agent','heartbeat',CASE WHEN i=1 THEN 'critical' ELSE 'info' END,?,i,'ok','{}' FROM c").bind(a.workspace,pid,id,now).run();
 const r=await call(env,"/api/saas/security/events","POST",{events:[{id:"novo",source:"agent",kind:"security",severity:"critical",summary:"ataque",observed:now}]},null,{authorization:"Bearer "+agent.token});
 assert.equal(r.status,200);
 const n=async s=>(await env.DB.prepare("SELECT COUNT(*) n FROM saas_security_events"+s).bind().first()).n;
 assert.equal(await n(""),19001);assert.equal(await n(" WHERE severity='critical'"),2);
 assert.equal((await env.DB.prepare("SELECT n FROM saas_event_counters").bind().first()).n,19001);
});
test("achado traz pacote e correção; relatório do app Windows 1.0.0 é aceito",async()=>{
 const env=fixture(),a=await account(env,"a@e.com"),{pid}=await site(env,a,{verify:false}),path=`projects/${pid}/findings`;
 const dep=p=>({tool:"trivy",ruleId:"CVE-1",location:"package-lock.json",severity:"high",title:"x",package:p,installed:"1.0",fixed:"1.2"});
 assert.equal((await api(env,path,"POST",{findings:[dep("a"),dep("b")]},a)).j.accepted,2);
 assert.equal((await api(env,path,"POST",{findings:[{tool:"Blindora",severity:"Alta",location:"src\\config.js",title:"Credencial",ruleId:"literal-secret"}]},a)).status,200);
 const rows=(await api(env,path,"GET",undefined,a)).j;assert.equal(rows.length,3);
 assert.equal(rows.find(r=>r.package==="a").fixed,"1.2");assert.equal(rows.find(r=>r.tool==="blindora").location,"src/config.js");
});
test("senha, equipe, projeto, exportação e exclusão da organização",async t=>{
 const env=fixture(),orders=executor(t,env),a=await account(env,"a@e.com"),b=await account(env,"b@e.com"),{pid,asset}=await site(env,a);
 await api(env,`projects/${pid}/scans`,"POST",{assetId:asset.id,mode:"passive",authorized:true},a);await deliver(env,orders[0]);
 const m=(await api(env,"members","POST",{email:"m@e.com",password:PASS,role:"member"},a)).j;
 assert.equal((await api(env,"members","DELETE",{id:m.id},b)).status,404);
 assert.equal((await api(env,"members","DELETE",{id:m.id},a)).status,200);
 const dump=await api(env,"export","GET",undefined,a);assert.equal(dump.j.findings.length,2);assert.ok(!/password_hash|salt|token_hash/.test(JSON.stringify(dump.j)));
 assert.equal((await api(env,"password","POST",{current:"errada",password:PASS+"2"},a)).status,403);
 assert.equal((await api(env,"password","POST",{current:PASS,password:PASS+"2"},a)).status,200);
 assert.equal((await api(env,"session","GET",undefined,a)).status,401);
 const l=await api(env,"login","POST",{email:"a@e.com",password:PASS+"2"}),s={cookie:l.cookie,csrf:l.j.csrf};
 assert.equal((await api(env,"projects/"+pid,"DELETE",{confirm:"errado"},s)).status,422);
 assert.equal((await api(env,"projects/"+pid,"DELETE",{confirm:"Loja"},s)).status,200);
 await site(env,s);
 assert.equal((await api(env,"organization","DELETE",{confirm:"Empresa",password:PASS+"2"},s)).status,200);
 const tables=(await env.DB.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'saas_%'").bind().all()).results;
 for(const {name} of tables){const cols=(await env.DB.prepare(`SELECT name FROM pragma_table_info('${name}')`).bind().all()).results.map(c=>c.name);
  if(cols.includes("workspace_id"))assert.equal((await env.DB.prepare(`SELECT COUNT(*) n FROM ${name} WHERE workspace_id=?`).bind(a.workspace).first()).n,0,name)}
 assert.equal((await api(env,"session","GET",undefined,b)).status,200);
});
test("assinatura Asaas: um pagamento libera um período, estorno retira",async t=>{
 const env=fixture({ASAAS_API_KEY:"chave",ASAAS_WEBHOOK_TOKEN:"w".repeat(32)}),a=await account(env,"a@e.com"),calls=[],original=globalThis.fetch;
 globalThis.fetch=async(url,o={})=>{calls.push([o.method||"GET",new URL(url).pathname]);assert.equal(new URL(url).hostname,"api-sandbox.asaas.com");
  return Response.json(String(url).endsWith("/customers")?{id:"cus_1"}:String(url).endsWith("/payments")?{data:[{invoiceUrl:"https://sandbox.asaas.com/i/1"}]}:{id:"sub_1"})};
 t.after(()=>{globalThis.fetch=original});
 assert.equal((await api(env,"subscription","POST",{plan:"pro",document:"111.111.111-11"},a)).status,422);
 const c=await api(env,"subscription","POST",{plan:"pro",document:"529.982.247-25"},a);assert.equal(c.j.invoiceUrl,"https://sandbox.asaas.com/i/1");
 assert.equal((await api(env,"plan","GET",undefined,a)).j.limits.id,"core");
 const hook=(event,token="w".repeat(32),id="pay_1")=>call(env,"/api/saas/subscription/webhook","POST",{id:"evt"+Math.random(),event,payment:{id,subscription:"sub_1",externalReference:`blindora:${a.workspace}:pro`}},null,{"asaas-access-token":token});
 assert.equal((await hook("PAYMENT_CONFIRMED","x")).status,401);
 await hook("PAYMENT_CONFIRMED");const until=(await api(env,"plan","GET",undefined,a)).j.limits.until;
 assert.equal((await hook("PAYMENT_RECEIVED")).j.duplicate,true);
 assert.equal((await api(env,"plan","GET",undefined,a)).j.limits.until,until);
 await hook("PAYMENT_REFUNDED");assert.equal((await api(env,"plan","GET",undefined,a)).j.limits.id,"core");
 assert.ok(!JSON.stringify((await env.DB.prepare("SELECT * FROM saas_subscriptions").bind().all()).results).includes("52998224725"));
 assert.equal((await api(env,"subscription","DELETE",{},a)).status,200);assert.ok(calls.some(c=>c[0]==="DELETE"));
 assert.equal(validDocument("11.222.333/0001-81"),"11222333000181");assert.equal(validDocument("11.222.333/0001-82"),null);
});
test("Mercado Pago: libera um mês por pagamento, soma renovação e retira no estorno",async t=>{
 const FAKE="valor-falso",env=fixture({MP_ACCESS_TOKEN:FAKE}),a=await account(env,"a@e.com"),b=await account(env,"b@e.com"),paid=[],sent=[],original=globalThis.fetch;
 globalThis.fetch=async(url,o={})=>{const u=new URL(url);assert.equal(u.hostname,"api.mercadopago.com");assert.ok(o.headers.Authorization.endsWith(FAKE));
  if(u.pathname==="/checkout/preferences"){sent.push(JSON.parse(o.body));return Response.json({init_point:"https://www.mercadopago.com.br/checkout/v1/redirect?pref_id=1"})}
  assert.equal(u.pathname,"/v1/payments/search");return Response.json({results:paid.filter(p=>p.any||p.external_reference===u.searchParams.get("external_reference"))})};
 t.after(()=>{globalThis.fetch=original});
 const cron=async()=>{const jobs=[];await worker.scheduled({},env,{waitUntil:p=>jobs.push(p)});await Promise.all(jobs)};
 const plan=async s=>(await api(env,"plan","GET",undefined,s)).j.limits,{syncWorkspace}=await import("../cloudflare/saas-plans.mjs");
 const cfg=(await api(env,"config")).j;assert.equal(cfg.payment,"mercadopago");assert.ok(!JSON.stringify(cfg).includes(FAKE));
 const c=await api(env,"subscription","POST",{plan:"pro"},a);assert.equal(c.status,200,JSON.stringify(c.j));assert.match(c.j.invoiceUrl,/^https:\/\/www\.mercadopago\.com\.br\//);
 assert.equal(sent[0].items[0].unit_price,39.9);assert.equal(sent[0].back_urls.success,O+"/saas");
 assert.equal((await api(env,"subscription","POST",{plan:"core"},a)).status,422);
 await api(env,"subscription","POST",{plan:"pro"},b);
 const pay=(id,x={})=>({id,status:"approved",currency_id:"BRL",transaction_amount:39.9,live_mode:true,date_created:"2026-12-2"+id,external_reference:`blindora:${a.workspace}:pro`,...x});
 paid.push(pay(1,{status:"pending"}),pay(2,{transaction_amount:1}),pay(3,{live_mode:false}),pay(4,{currency_id:"ARS"}));
 await cron();assert.equal((await plan(a)).id,"core");
 paid.push(pay(5,{any:true}));await cron();const first=await plan(a);assert.equal(first.id,"pro");
 // A payment of company A never releases company B, even if the search ignores the filter.
 assert.equal((await plan(b)).id,"core");
 await syncWorkspace(env,a.workspace);assert.equal((await plan(a)).until,first.until);
 paid.push(pay(6));await syncWorkspace(env,a.workspace);assert.equal((await plan(a)).until,first.until+32*86400);
 paid.at(-1).status="refunded";await syncWorkspace(env,a.workspace);const left=await plan(a);
 assert.equal(left.id,"pro");assert.equal(left.until,first.until);
 paid.at(-2).status="charged_back";await syncWorkspace(env,a.workspace);assert.equal((await plan(a)).id,"core");
 globalThis.fetch=async()=>Response.json({message:"invalid "+FAKE},{status:401});
 const off=await api(env,"subscription","POST",{plan:"pro"},a);assert.equal(off.status,502);assert.ok(!JSON.stringify(off.j).includes(FAKE));
});
test("assistente só lê o projeto aberto, propõe auditoria sem executar e respeita a cota",async t=>{
 const env=fixture(),orders=executor(t,env),a=await account(env,"a@e.com"),b=await account(env,"b@e.com"),{pid,asset}=await site(env,a),other=await site(env,b);
 await api(env,`projects/${other.pid}/findings`,"POST",{findings:[{tool:"trivy",ruleId:"SEGREDO-B",location:"x",severity:"high",title:"do cliente B"}]},b);
 await api(env,`projects/${pid}/findings`,"POST",{findings:[{tool:"trivy",ruleId:"CVE-9",location:"package-lock.json",severity:"critical",title:"Falha A",package:"lodash",installed:"4.17.4",fixed:"4.17.21"}]},a);
 const ask=(s=a,p=pid,content="Por onde começo?")=>api(env,`projects/${p}/assistant`,"POST",{messages:[{role:"user",content}]},s);
 assert.equal((await ask()).status,503);
 const seen=[];let step=0;
 const tc=(name,args)=>({id:"c"+name,type:"function",function:{name,arguments:JSON.stringify(args)}});
 env.AI={run:async(_m,input)=>{seen.push(input);step++;
  if(step===1)return {choices:[{message:{content:null,tool_calls:[tc("listar_achados",{busca:"%",workspace_id:b.workspace}),tc("listar_achados",{busca:"lodash"}),tc("propor_auditoria",{ativo:asset.id,modo:"passive"}),tc("propor_auditoria",{ativo:other.asset.id,modo:"active"})]}}]};
  return {choices:[{message:{content:"<think>x</think>Atualize o lodash para 4.17.21."}}]}}};
 const r=await ask();assert.equal(r.status,200,JSON.stringify(r.j));
 assert.equal(r.j.reply,"Atualize o lodash para 4.17.21.");assert.deepEqual(r.j.proposals.map(p=>p.assetId),[asset.id]);assert.equal(orders.length,0);
 const sent=JSON.stringify(seen);assert.ok(sent.includes("4.17.21"));assert.ok(!sent.includes("SEGREDO-B"));
 assert.equal((await ask(b)).status,404);
 for(let i=0;i<9;i++)assert.equal((await ask()).status,200);
 assert.equal((await ask()).status,429);
 env.AI.run=async()=>{throw Error("fora")};assert.equal((await ask(b,other.pid)).status,502);
 assert.equal((await api(env,"plan","GET",undefined,b)).j.usage.aiToday,0);
});
test("nenhum fetch usa opção recusada pelo Cloudflare Workers",async()=>{
 const {readdirSync,readFileSync}=await import("node:fs"),dir=new URL("../cloudflare/",import.meta.url);
 for(const f of readdirSync(dir).filter(f=>f.endsWith(".mjs")))assert.ok(!/redirect:\s*["']error["']/.test(readFileSync(new URL(f,dir),"utf8")),f);
});
test("3 auditorias grátis no total, por conta e por site, e DNS conferido em toda auditoria",async t=>{
 const env=fixture(),orders=executor(t,env),a=await account(env,"a@e.com"),A=await site(env,a);
 const start=(s,x)=>api(env,`projects/${x.pid}/scans`,"POST",{assetId:x.asset.id,mode:"passive",authorized:true},s);
 const txt=env.SAAS_RESOLVE_TXT;env.SAAS_RESOLVE_TXT=async()=>[];
 assert.equal((await start(a,A)).status,403);env.SAAS_RESOLVE_TXT=txt;
 assert.equal((await start(a,A)).status,201);await env.DB.prepare("UPDATE saas_scans SET status='failed'").bind().run();
 for(let i=1;i<=3;i++){assert.equal((await start(a,A)).status,201);assert.equal((await deliver(env,orders[i])).status,200)}
 await env.DB.prepare("UPDATE saas_scans SET created=created-90*86400").bind().run();
 assert.equal((await start(a,A)).status,402);
 const b=await account(env,"b@e.com"),B=await site(env,b,{url:"https://loja.example.org/outra"});assert.equal((await start(b,B)).status,402);
 const c=await account(env,"c@e.com"),C=await site(env,c,{url:"https://outraloja.example.org/"});assert.equal((await start(c,C)).status,201);
 await env.DB.prepare("INSERT INTO saas_commercial_plans VALUES(?,'pro',1)").bind(b.workspace).run();
 env.SAAS_RESOLVE_TXT=async n=>(await env.DB.prepare("SELECT challenge FROM saas_authorizations").bind().all()).results.map(r=>r.challenge);
 assert.equal((await start(b,B)).status,201);
});
test("página de venda: preços do produto, dados da empresa e cadastro só quando aberto",async()=>{
 const env=fixture({LEGAL_NAME:"Empresa <b>",LEGAL_DOCUMENT:"CNPJ 00",LEGAL_EMAIL:"oi@e.com"}),on=await call(env,"/blindora");
 assert.equal(on.status,200);assert.match(on.j,/39,90/);assert.match(on.j,/119,90/);assert.ok(on.j.includes("Empresa &lt;b&gt;, CNPJ 00"));assert.ok(on.j.includes('href="/saas#criar-conta"'));assert.ok(!on.j.includes("undefined"));
 assert.ok(!on.headers.get("content-security-policy").includes("script-src"));
 const off=await call({...env,SAAS_SIGNUP:undefined},"/blindora");assert.ok(!off.j.includes("#criar-conta"));assert.ok(off.j.includes("wa.me"));
 assert.equal((await call(env,"/blindora/fonte.woff2")).headers.get("content-type"),"font/woff2");
 for(const p of ["/termos","/privacidade"])assert.ok((await call(env,p)).j.includes("CNPJ 00"));
 assert.equal((await call({...env,SAAS_ENABLED:"0"},"/blindora")).status,404);
});
