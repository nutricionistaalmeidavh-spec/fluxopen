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
  const c=await api(env,`projects/${pid}/authorization`,"POST",{assetId:asset.id,action:"challenge",relation:"employee",responsible:"Ana Responsável",reference:"Contrato assinado 2026"},s);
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
 assert.equal((await api(env,"plan","GET",undefined,a)).j.usage.quickThisMonth,0);
 const orders=executor(t,env);
 assert.equal((await start()).status,201);assert.equal((await deliver(env,orders[0])).status,200);
 assert.equal((await start()).status,402);
 await env.DB.prepare("INSERT INTO saas_commercial_plans VALUES(?,'pro',1)").bind(a.workspace).run();
 await env.DB.prepare("UPDATE saas_authorizations SET expires=1").bind().run();
 assert.equal((await start()).status,201);await deliver(env,orders[1]);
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
test("falhas conhecidas na auditoria automática exigem pedido e liberação",async t=>{
 const env=fixture(),orders=executor(t,env),a=await account(env,"a@e.com"),{pid,asset}=await site(env,a);
 await env.DB.prepare("INSERT INTO saas_commercial_plans VALUES(?,'pro',1)").bind(a.workspace).run();
 const set=(x={})=>api(env,`projects/${pid}/schedule`,"POST",{assetId:asset.id,frequency:"weekly",authorized:true,...x},a);
 const status=s=>env.DB.prepare("UPDATE saas_site_declarations SET active_status=?").bind(s).run();
 const cron=async()=>{await env.DB.prepare("UPDATE saas_scan_schedules SET next_run=1").bind().run();const jobs=[];await worker.scheduled({},env,{waitUntil:p=>jobs.push(p)});await Promise.all(jobs)};
 const row=async()=>(await api(env,`projects/${pid}/scans`,"GET",undefined,a)).j.schedules[0];
 assert.equal((await set({known:true})).status,403);
 await status("approved");
 // Approval alone never turns a recurring audit into an active one.
 assert.equal((await set()).status,200);await cron();assert.equal(orders[0].mode,"passive");await deliver(env,orders[0]);
 assert.equal((await set({known:true})).status,200);assert.equal((await row()).known,1);
 await cron();assert.equal(orders[1].mode,"active");assert.ok(orders[1].tools.includes("nuclei"));
 for(const x of ["zap-ativo","ffuf","feroxbuster"])assert.ok(!orders[1].tools.includes(x),x);
 assert.equal((await deliver(env,orders[1])).status,200);
 // The full one happens once a week; the others are quick and say nothing.
 await cron();assert.equal(orders[2].mode,"passive");assert.equal((await row()).last_error,null);await deliver(env,orders[2]);
 const older=()=>env.DB.prepare("UPDATE saas_scans SET created=created-7*86400").bind().run();
 await older();await status("none");await cron();assert.equal(orders[3].mode,"passive");assert.match((await row()).last_error,/^Falhas conhecidas/);
 await deliver(env,orders[3]);
 await set({frequency:"off"});assert.equal((await env.DB.prepare("SELECT COUNT(*) n FROM saas_schedule_known").bind().first()).n,0);
});
test("planos: automática fora da cota, cota de completas, limite diário de sites e teto separado",async t=>{
 const env=fixture(),orders=executor(t,env),a=await account(env,"a@e.com"),{pid,asset}=await site(env,a);
 const {PLANS}=await import("../cloudflare/saas-plans.mjs");
 const plan=p=>env.DB.prepare("INSERT INTO saas_commercial_plans VALUES(?,?,1) ON CONFLICT(workspace_id) DO UPDATE SET plan=excluded.plan").bind(a.workspace,p).run();
 const usage=async()=>(await api(env,"plan","GET",undefined,a)).j.usage;
 const start=(x={})=>api(env,`projects/${pid}/scans`,"POST",{assetId:asset.id,mode:"passive",authorized:true,confirmActive:true,...x},a);
 const cron=async()=>{await env.DB.prepare("UPDATE saas_scan_schedules SET next_run=1").bind().run();const jobs=[];await worker.scheduled({},env,{waitUntil:p=>jobs.push(p)});await Promise.all(jobs)};
 await plan("pro");await env.DB.prepare("UPDATE saas_site_declarations SET active_status='approved'").bind().run();
 await api(env,`projects/${pid}/schedule`,"POST",{assetId:asset.id,frequency:"weekly",authorized:true},a);
 await cron();await deliver(env,orders.at(-1));assert.equal((await usage()).quickThisMonth,0);
 // The customer cannot mark a manual audit as automatic to escape the quota.
 assert.equal((await start({scheduled:true})).status,201);await deliver(env,orders.at(-1));assert.equal((await usage()).quickThisMonth,1);
 const fill=async(mode,n)=>{for(let i=0;i<n;i++)await env.DB.prepare("INSERT INTO saas_scans(workspace_id,project_id,id,asset_id,url,tools,mode,status,created_by,created,updated) SELECT workspace_id,project_id,?,asset_id,url,tools,?,'completed',created_by,created,updated FROM saas_scans LIMIT 1").bind(mode+i,mode).run()};
 await fill("passive",PLANS.pro.quickPerMonth-1);assert.match((await start()).j.detail,/auditorias rápidas/);
 let n=orders.length;await cron();assert.equal(orders.length,n+1);await deliver(env,orders.at(-1));
 assert.equal((await start({mode:"active"})).status,201);assert.ok(!orders.at(-1).tools.includes("feroxbuster"));await deliver(env,orders.at(-1));
 await fill("active",PLANS.pro.fullPerMonth-1);assert.match((await start({mode:"active"})).j.detail,/auditorias completas/);
 // Agency: five sites a day, and the sixth has to be weekly.
 await plan("agency");
 const daily=async(i,frequency="daily")=>{const x=(await api(env,`projects/${pid}/assets`,"POST",{kind:"web",environment:"production",locator:`https://s${i}.empresa-teste.com.br/`},a)).j;return api(env,`projects/${pid}/schedule`,"POST",{assetId:x.id,frequency,authorized:true},a)};
 for(let i=0;i<PLANS.agency.dailySites;i++)assert.equal((await daily(i)).status,200);
 assert.match((await daily(9)).j.detail,/até 5 sites/);assert.equal((await daily(10,"weekly")).status,200);
 await env.DB.prepare("DELETE FROM saas_scan_schedules WHERE asset_id<>?").bind(asset.id).run();
 // The free ceiling never blocks who pays, and a refused turn is tried again soon.
 env.SAAS_DAILY_FREE_LIMIT="0";assert.equal((await start()).status,201);await deliver(env,orders.at(-1));
 env.SAAS_DAILY_SCAN_LIMIT="1";await cron();
 const next=(await env.DB.prepare("SELECT next_run,last_error FROM saas_scan_schedules").bind().first()),now=Date.now()/1000;
 assert.ok(next.next_run>now&&next.next_run<now+700);assert.equal(next.last_error,null);
 const b=await account(env,"b@e.com"),B=await site(env,b,{url:"https://gratis.example.org/"});
 const free=()=>api(env,`projects/${B.pid}/scans`,"POST",{assetId:B.asset.id,mode:"passive",authorized:true},b);
 assert.equal((await free()).status,429);env.SAAS_DAILY_FREE_LIMIT="1";assert.equal((await free()).status,201);
});
test("aviso por e-mail: só na automática, só o que é novo e só para quem confirmou",async t=>{
 const env=fixture({LEGAL_EMAIL:"dono@artisys.dev"}),orders=executor(t,env),sent=[];env.SAAS_MAIL_SEND=async m=>{sent.push(m)};
 const a=await account(env,"a@e.com"),{pid,asset}=await site(env,a);assert.equal(sent[0].type,"verify");
 await env.DB.prepare("INSERT INTO saas_commercial_plans VALUES(?,'pro',1)").bind(a.workspace).run();
 const cron=async()=>{await env.DB.prepare("UPDATE saas_scan_schedules SET next_run=1").bind().run();const jobs=[];await worker.scheduled({},env,{waitUntil:p=>jobs.push(p)});await Promise.all(jobs)};
 const news=()=>sent.filter(m=>m.type==="news");
 await api(env,`projects/${pid}/scans`,"POST",{assetId:asset.id,mode:"passive",authorized:true},a);await deliver(env,orders[0]);
 await api(env,`projects/${pid}/schedule`,"POST",{assetId:asset.id,frequency:"weekly",authorized:true},a);
 const extra=o=>report(o,{findings:[...report(o).findings,{tool:"testssl",rule_id:"cert_trust",severity:"high",title:"x",url:o.url,description:"d"}]});
 await cron();await deliver(env,orders[1],extra(orders[1]));assert.equal(news().length,0);
 assert.equal((await api(env,"email/verify/confirm","POST",{token:sent[0].token},a)).status,200);
 await cron();await deliver(env,orders[2],extra(orders[2]));assert.equal(news().length,0);
 const more=o=>{const r=extra(o);r.findings.push({tool:"testssl",rule_id:"ROBOT",severity:"high",title:"y",url:o.url,description:"d"});return r};
 await cron();await deliver(env,orders[3],more(orders[3]));
 assert.deepEqual(news(),[{type:"news",to:"a@e.com",host:"loja.empresa-teste.com.br",count:1,high:1}]);
 await api(env,`projects/${pid}/active-request`,"POST",{assetId:asset.id,authorized:true},a);
 assert.deepEqual(sent.at(-1),{type:"owner",to:"dono@artisys.dev",kind:"request",host:"loja.empresa-teste.com.br"});
});
test("auditoria ativa completa cabe no relatório e traz os achados novos em português",async t=>{
 const env=fixture(),orders=executor(t,env),a=await account(env,"a@e.com"),{pid,asset}=await site(env,a);
 await env.DB.prepare("INSERT INTO saas_commercial_plans VALUES(?,'pro',1)").bind(a.workspace).run();
 await env.DB.prepare("UPDATE saas_site_declarations SET active_status='approved'").bind().run();
 assert.equal((await api(env,`projects/${pid}/scans`,"POST",{assetId:asset.id,mode:"active",authorized:true,confirmActive:true},a)).status,201);
 const o=orders[0];assert.ok(o.tools.length>10&&o.tools.includes("zap-ativo"));
 const findings=[["email","dmarc-ausente","medium",""],["zap-ativo","40018","high",o.url+"item?id=1"],["subdominios","subdominio-abandonado","high","https://velho.loja.empresa-teste.com.br/"],["versoes","sem-suporte-php","medium",o.url]].map(([tool,rule_id,severity,url])=>({tool,rule_id,severity,url,title:"PHP 7.4 não recebe mais correções",description:"d"}));
 assert.equal((await deliver(env,o,report(o,{findings}))).status,200);
 assert.equal((await api(env,`projects/${pid}/findings`,"GET",undefined,a)).j.length,4);
 const html=(await api(env,`projects/${pid}/scans/${o.id}.html`,"GET",undefined,a)).j;
 for(const x of ["DMARC","SQL injection","Subdomínio aponta","PHP 7.4 não recebe"])assert.ok(html.includes(x),x);
 assert.ok(!html.includes("Alerta técnico para validação"));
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
const nextMonth=env=>env.DB.prepare("UPDATE saas_scans SET created=created-30*86400-1").bind().run();
test("1 auditoria grátis por mês, por conta e por site, e DNS conferido em toda auditoria",async t=>{
 const env=fixture(),orders=executor(t,env),a=await account(env,"a@e.com"),A=await site(env,a);
 const start=(s,x)=>api(env,`projects/${x.pid}/scans`,"POST",{assetId:x.asset.id,mode:"passive",authorized:true},s);
 const txt=env.SAAS_RESOLVE_TXT;env.SAAS_RESOLVE_TXT=async()=>[];
 assert.equal((await start(a,A)).status,403);env.SAAS_RESOLVE_TXT=txt;
 assert.equal((await start(a,A)).status,201);await env.DB.prepare("UPDATE saas_scans SET status='failed'").bind().run();
 assert.equal((await start(a,A)).status,201);assert.equal((await deliver(env,orders[1])).status,200);
 const no=await start(a,A);assert.equal(no.status,402);assert.match(no.j.detail,/próxima libera em \d\d\/\d\d\/\d{4}/);
 const b=await account(env,"b@e.com"),B=await site(env,b,{url:"https://loja.example.org/outra"});assert.equal((await start(b,B)).status,402);
 const c=await account(env,"c@e.com"),C=await site(env,c,{url:"https://outraloja.example.org/"});assert.equal((await start(c,C)).status,201);
 await nextMonth(env);env.SAAS_RESOLVE_TXT=async()=>(await env.DB.prepare("SELECT challenge FROM saas_authorizations").bind().all()).results.map(r=>r.challenge);
 assert.equal((await start(a,A)).status,201);
});
test("autorização: declaração registrada, testes ativos só com liberação e documento do prestador",async t=>{
 const env=fixture(),orders=executor(t,env),a=await account(env,"a@e.com"),b=await account(env,"b@e.com"),{pid,asset}=await site(env,a);
 await env.DB.prepare("INSERT INTO saas_commercial_plans VALUES(?,'pro',1)").bind(a.workspace).run();
 const challenge=x=>api(env,`projects/${pid}/authorization`,"POST",{assetId:asset.id,action:"challenge",responsible:"Ana Dona",...x},a);
 assert.equal((await challenge({relation:"curioso"})).status,422);assert.equal((await challenge({relation:"contractor"})).status,422);
 const c=await challenge({relation:"contractor",reference:"Contrato de 10/12/2026"});env.SAAS_RESOLVE_TXT=async()=>[c.j.value];
 await api(env,`projects/${pid}/authorization`,"POST",{assetId:asset.id,action:"verify"},a);
 const active=()=>api(env,`projects/${pid}/scans`,"POST",{assetId:asset.id,mode:"active",authorized:true,confirmActive:true},a);
 const ask=(file,s=a)=>api(env,`projects/${pid}/active-request`,"POST",{assetId:asset.id,authorized:true,file},s);
 assert.equal((await active()).status,403);assert.equal((await ask()).status,422);
 assert.equal((await ask({name:"a.pdf",type:"application/pdf",data:btoa("<html>")})).status,422);
 assert.equal((await ask({name:"a.html",type:"text/html",data:btoa("<html>")})).status,422);
 assert.equal((await ask({name:"a.pdf",type:"application/pdf",data:btoa("%PDF-"+"x".repeat(1100000))})).status,413);
 assert.equal((await ask({name:"a.pdf",type:"application/pdf",data:btoa("%PDF-1.7")},b)).status,404);
 assert.equal((await ask({name:"autorização.pdf",type:"application/pdf",data:btoa("%PDF-1.7 "+"x".repeat(300000))})).status,201);
 assert.match((await active()).j.detail,/em análise/);
 for(const [p,m,d] of [["admin/trust","GET"],["admin/trust/file","GET"],["admin/trust/active","POST",{}],["admin/trust/block","POST",{}],["admin/trust/report","POST",{}]])assert.equal((await api(env,p,m,d,a)).status,401,p);
 const l=await call(env,"/api/login","POST",{password:"senha-admin-de-teste"}),adm={cookie:l.cookie,csrf:l.j.csrf};assert.equal(l.status,200,JSON.stringify(l.j));
 const r=(await api(env,"admin/trust","GET",undefined,adm)).j.requests[0],ids={workspaceId:r.workspace_id,projectId:r.project_id,assetId:r.asset_id};
 assert.equal(r.responsible,"Ana Dona");assert.ok(!("file_data" in r));
 const file=await api(env,"admin/trust/file?"+new URLSearchParams(ids),"GET",undefined,adm);assert.equal(file.headers.get("content-type"),"application/pdf");assert.match(file.headers.get("content-disposition"),/^attachment/);
 assert.equal((await api(env,"admin/trust/active","POST",{...ids,requested:1,approve:true},adm)).status,409);
 assert.equal((await api(env,"admin/trust/active","POST",{...ids,requested:r.requested,approve:true},adm)).status,200);
 assert.equal((await active()).status,201);assert.equal(orders.length,1);
 const rec=(await env.DB.prepare("SELECT * FROM authorization_records").bind().all()).results;
 assert.equal(rec.length,1);assert.equal(rec[0].email,"a@e.com");assert.equal(rec[0].mode,"active");assert.equal(rec[0].relation,"contractor");assert.ok(rec[0].terms_version&&rec[0].statement);
 await deliver(env,orders[0]);
 // A new declaration cancels the approval and the attached file.
 const again=await challenge({relation:"owner"});env.SAAS_RESOLVE_TXT=async()=>[again.j.value];await api(env,`projects/${pid}/authorization`,"POST",{assetId:asset.id,action:"verify"},a);
 assert.equal((await active()).status,403);assert.equal((await env.DB.prepare("SELECT file_data FROM saas_site_declarations WHERE asset_id=?").bind(asset.id).first()).file_data,null);
});
test("denúncia e bloqueio de site e de conta",async t=>{
 const env=fixture(),orders=executor(t,env),a=await account(env,"a@e.com"),{pid,asset}=await site(env,a);
 const start=()=>api(env,`projects/${pid}/scans`,"POST",{assetId:asset.id,mode:"passive",authorized:true},a);
 assert.equal((await start()).status,201);await deliver(env,orders[0]);await nextMonth(env);
 const report=(x,o=O)=>worker.fetch(new Request(O+"/denuncia",{method:"POST",headers:{origin:o,"content-type":"application/x-www-form-urlencoded","cf-connecting-ip":"1.2.3.4"},body:new URLSearchParams({site:"https://empresa-teste.com.br/x",contato:"dono@site.com",mensagem:"Testaram meu site sem permissão <script>",...x})}),env);
 const form=await worker.fetch(new Request(O+"/denuncia"),env);assert.equal(form.status,200);assert.equal(form.headers.get("referrer-policy"),"same-origin");
 assert.equal((await report({},"https://mal.example")).status,403);
 const bad=await report({site:"nada","mensagem":'<script>alert(1)</script> texto longo'});assert.equal(bad.status,422);assert.ok(!(await bad.text()).includes("<script>alert"));
 assert.equal((await report({empresa:"robô"})).status,201);assert.equal((await report({})).status,201);
 const l=await call(env,"/api/login","POST",{password:"senha-admin-de-teste"}),adm={cookie:l.cookie,csrf:l.j.csrf},view=async()=>(await api(env,"admin/trust","GET",undefined,adm)).j;
 const d=await view();assert.equal(d.reports.length,1);assert.equal(d.reports[0].accounts[0].email,"a@e.com");
 const block=x=>api(env,"admin/trust/block","POST",{reason:"Denúncia confirmada",...x},adm);
 assert.equal((await block({kind:"host",value:"empresa-teste.com.br"})).status,200);assert.match((await start()).j.detail,/bloqueado/);
 await block({kind:"host",value:"empresa-teste.com.br",remove:true});
 assert.equal((await block({kind:"account",value:d.reports[0].accounts[0].account_id})).status,200);
 assert.equal((await start()).status,403);assert.equal((await api(env,"projects","GET",undefined,a)).status,403);assert.equal((await api(env,"export","GET",undefined,a)).status,200);
 await block({kind:"account",value:a.workspace,remove:true});assert.equal((await start()).status,201);
 assert.equal((await api(env,"admin/trust/report","POST",{id:d.reports[0].id},adm)).status,200);assert.equal((await view()).reports.length,0);
});
test("domínio próprio: venda na raiz, painel do dono fora e auditoria pelo endereço técnico",async t=>{
 const S="https://seguranca.empresa-teste.com.br",env=fixture({SITE_ORIGIN:S,SAAS_GH_CALLBACK_URL:O+"/saas"}),orders=executor(t,env);
 const at=(base,path,o={})=>worker.fetch(new Request(base+path,{redirect:"manual",...o}),env);
 const home=await at(S,"/"),html=await home.text();assert.equal(home.status,200);assert.ok(html.includes("Criar conta grátis")&&html.includes('rel="canonical" href="'+S+'/"'));
 assert.ok(html.includes("<small>1 auditoria grátis por mês, sem cartão.</small>"));assert.ok(!html.includes("${"),"a página não pode mostrar código do template");
 assert.ok(html.includes('href="/saas#plano-pro"')&&html.includes('href="/saas#plano-agency"'),"o plano escolhido segue até o cadastro");
 assert.ok(!(await (await at(O,"/")).text()).includes("Criar conta grátis"));
 for(const [p,m] of [["/","GET"],["/api/login","POST"],["/saas?x=1","GET"]]){const r=await at(S.replace("https:","http:"),p,{method:m});assert.equal(r.status,301);assert.equal(r.headers.get("location"),S+p)}
 assert.match(home.headers.get("strict-transport-security"),/max-age/);
 for(const [b,p,to] of [[O,"/blindora",S+"/"],[O,"/termos",S+"/termos"],[S,"/blindora",S+"/"]])assert.equal((await at(b,p)).headers.get("location"),to);
 for(const p of ["/api/session","/api/targets"])assert.equal((await at(S,p)).status,404,p);
 assert.equal((await at(S,"/api/login",{method:"POST",body:"{}"})).status,404);
 assert.ok(!(await (await at(S,"/saas")).text()).includes("Painel administrativo"));
 assert.equal((await at(S,"/denuncia",{method:"POST",headers:{origin:S,"content-type":"application/x-www-form-urlencoded"},body:"site=loja.com.br&contato=dono@e.com&mensagem=teste+sem+permissao"})).status,201);
 const go=async(path,method,body,s)=>{const r=await at(S,"/api/saas/"+path,{method,headers:{origin:S,"content-type":"application/json",...(s?{cookie:s.cookie,"x-csrf-token":s.csrf}:{})},body:body&&JSON.stringify(body)});return {status:r.status,j:await r.json(),cookie:(r.headers.get("set-cookie")||"").split(";")[0]}};
 const up=await go("signup","POST",{email:"c@e.com",password:PASS,terms:true});assert.equal(up.status,201);const s={cookie:up.cookie,csrf:up.j.csrf};
 const pid=(await go("projects","POST",{name:"P"},s)).j.id,asset=(await go(`projects/${pid}/assets`,"POST",{kind:"web",environment:"production",locator:"https://loja.empresa-teste.com.br/"},s)).j;
 const c=await go(`projects/${pid}/authorization`,"POST",{assetId:asset.id,action:"challenge",relation:"owner",responsible:"Ana Dona"},s);env.SAAS_RESOLVE_TXT=async()=>[c.j.value];
 await go(`projects/${pid}/authorization`,"POST",{assetId:asset.id,action:"verify"},s);
 assert.equal((await go(`projects/${pid}/scans`,"POST",{assetId:asset.id,mode:"passive",authorized:true},s)).status,201);assert.equal(orders[0].origin,O);
 // GitHub returns to the registered technical address, which sends only customers to their own domain.
 const state="a".repeat(64),w=(await env.DB.prepare("SELECT id FROM saas_workspaces").bind().first()).id;
 await env.DB.prepare("INSERT INTO saas_github_oauth(state,session_id,workspace_id,project_id,verifier,expires) VALUES(?,?,?,?,?,9999999999)").bind(state,"x",w,pid,"v").run();
 assert.equal((await at(O,`/saas?code=abc&state=${state}`)).headers.get("location"),S+`/saas?code=abc&state=${state}`);
 assert.equal((await at(O,`/saas?code=abc&state=${"b".repeat(64)}`)).status,200);assert.equal((await at(O,"/saas")).status,200);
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
test("painel: fonte própria liberada, guia igual ao relatório e nenhum id repetido",async()=>{
 const {SAAS_HTML}=await import("../cloudflare/saas-panel.mjs"),{guideData,PLATES}=await import("../cloudflare/panel-guide.mjs"),{KNOWLEDGE}=await import("../cloudflare/friendly.mjs");
 const {default:worker}=await import("../cloudflare/worker.mjs"),env=fixture();
 const page=await worker.fetch(new Request(O+"/saas"),env);assert.match(page.headers.get("content-security-policy"),/font-src 'self'/);
 const font=await worker.fetch(new Request(O+"/blindora/fonte.woff2"),env);assert.equal(font.status,200);assert.equal(font.headers.get("content-type"),"font/woff2");
 const guide=guideData();assert.deepEqual(Object.keys(guide).sort(),Object.keys(KNOWLEDGE).sort());for(const k of PLATES)assert.ok(guide[k].message.includes("{site}"));for(const k in guide)assert.equal(guide[k].priority,KNOWLEDGE[k].priority);
 const ids=[...SAAS_HTML.split("<script>")[0].matchAll(/ id="([^"]+)"/g)].map(m=>m[1]);assert.equal(new Set(ids).size,ids.length);
 assert.equal(SAAS_HTML.split('<a href="/">Painel administrativo</a>').length,2);
});
test("achados: todo alerta chega ao dono em português, sem sigla nem título da ferramenta",async()=>{
 const {guideData,SUBJECTS,subjectOf}=await import("../cloudflare/panel-guide.mjs");
 const say=(tool,rule_id,title)=>subjectOf({tool,rule_id,title},SUBJECTS).title;
 for(const [args,title] of [
  [["zap","10020","Missing Anti-clickjacking Header"],/dentro de outro/],[["zap","10011","Cookie Without Secure Flag"],/identificação do visitante/],
  [["zap","10021","X-Content-Type-Options Header Missing"],/instrução de proteção/],[["zap","10036","Server Leaks Version Information"],/detalhes de como foi feito/],
  [["zap","10055","CSP: Wildcard Directive"],/regra que limita/],[["zap","10003","Vulnerable JS Library"],/falha conhecida/],[["zap","10098","Cross-Domain Misconfiguration"],/Outros sites/],
  [["testssl","cert_expirationStatus","cert_expirationStatus"],/certificado/],[["testssl","SWEET32","SWEET32"],/conexão segura/],
  [["nuclei","CVE-2024-1234","WordPress plugin XSS"],/falha conhecida/],[["nuclei","git-config","Git Configuration - Detect"],/arquivo ou página interna/],[["nuclei","grafana-default-login","Grafana Default Login"],/senha de fábrica/],
  [["testssl","heartbleed","heartbleed"],/falha conhecida/],[["zap","10062","PII Disclosure"],/arquivo ou página interna/],[["nuclei","generic-tokens","Generic Tokens Leak"],/arquivo ou página interna/],[["nuclei","missing-x","Some Misconfiguration"],/ponto técnico/],[["gitleaks","aws-key","AWS key"],/senha ou chave/],[["outra","x","Something new"],/ponto técnico/]])assert.match(say(...args),title,args.join(" "));
 for(const t of [...SUBJECTS,...Object.values(guideData())]){assert.ok(t.title&&t.plain);assert.doesNotMatch(t.title+" "+t.plain,/\b(?:CSP|HSTS|TLS|SRI|CSRF|COEP|CORS|XSS|DNS|HTTPS?|header|cookie|cache|scanner)\b/i,t.title)}
});
test("one password rule: ten characters and nothing that is easy to guess",async()=>{
 const {weakPassword}=await import("../cloudflare/password.mjs");
 for(const p of ["curta","senha12345","Fl4mengo2026!","1234567890","qwertyuiop","brasilbrasil1","P@ssw0rd123","aaaaaaaaaa1"])assert.ok(weakPassword(p),p);
 assert.ok(weakPassword("ana.paula99","ana.paula@e.com"));assert.ok(weakPassword(undefined));assert.ok(weakPassword("x".repeat(129)));
 for(const p of ["cafe-azul-22","Trator!Verde8",PASS])assert.equal(weakPassword(p),"",p);
 const env=fixture(),bad="senha12345";
 assert.equal((await api(env,"signup","POST",{email:"p@e.com",name:"P",password:bad,terms:true})).status,422);
 const up=await api(env,"signup","POST",{email:"p@e.com",name:"P",password:"cafe-azul-22",terms:true});assert.equal(up.status,201);
 const s={cookie:up.cookie,csrf:up.j.csrf};
 assert.equal((await api(env,"members","POST",{email:"q@e.com",password:bad,role:"member"},s)).status,422);
 assert.equal((await api(env,"password","POST",{current:"cafe-azul-22",password:bad},s)).status,422);
});
test("the domain code is kept for a week and comes back with the site list",async t=>{
 const env=fixture(),s=await account(env,"a@e.com"),p=(await api(env,"projects","POST",{name:"P"},s)).j,a=(await api(env,"projects/"+p.id+"/assets","POST",{kind:"web",environment:"production",locator:"https://loja.empresa-teste.com.br/"},s)).j;
 const list=async()=>(await api(env,"projects/"+p.id+"/assets","GET",undefined,s)).j[0].challenge;
 assert.equal(await list(),null);
 const c=(await api(env,"projects/"+p.id+"/authorization","POST",{assetId:a.id,action:"challenge",relation:"owner",responsible:"Ana Lima"},s)).j;
 assert.equal(await list(),c.value);assert.ok(c.expires>Date.now()/1000+6*86400);
 await env.DB.prepare("UPDATE saas_authorizations SET expires=1").bind().run();assert.equal(await list(),null);
});

test("provedor do domínio: acha pela zona, é só uma dica e não libera auditoria",async()=>{
 const {findProvider,providerSteps}=await import("../cloudflare/dns-provider.mjs");
 const zones={"loja.com.br":["a.sec.dns.br."],"x.com":["NS01.domaincontrol.com"],"y.com":["ana.ns.cloudflare.com."],"z.com":["ns1.evil-dns-parking.com"]},look=async z=>zones[z]||[];
 assert.deepEqual(await findProvider("www.loja.com.br",look),{zone:"loja.com.br",provider:"registrobr"});
 assert.equal((await findProvider("x.com",look)).provider,"godaddy");assert.equal((await findProvider("app.y.com",look)).provider,"cloudflare");
 assert.deepEqual(await findProvider("z.com",look),{zone:"z.com",provider:""});assert.deepEqual(await findProvider("nada.com",look),{zone:"",provider:""});
 for(const p of Object.values(providerSteps()))assert.ok(p.name&&p.steps.length===4);
 const env={...fixture(),SAAS_RESOLVE_NS:look},s=await account(env,"a@e.com"),p=(await api(env,"projects","POST",{name:"P"},s)).j,a=(await api(env,"projects/"+p.id+"/assets","POST",{kind:"web",environment:"production",locator:"https://www.loja.com.br/"},s)).j;
 const ask=e=>api(e,"projects/"+p.id+"/authorization","POST",{assetId:a.id,action:"provider"},s);
 assert.deepEqual((await ask(env)).j,{zone:"loja.com.br",provider:"registrobr"});
 env.SAAS_RESOLVE_NS=async()=>{throw Error("fora")};assert.deepEqual((await ask(env)).j,{zone:"",provider:""});
 const row=(await api(env,"projects/"+p.id+"/assets","GET",undefined,s)).j[0];assert.ok(!row.verified_at&&!row.challenge);
});
test("dados abertos: o banco só é consultado com a confirmação, que fica no registro",async t=>{
 const {explain}=await import("../cloudflare/panel-guide.mjs"),{buildFriendlyReport}=await import("../cloudflare/friendly.mjs");
 const env=fixture(),orders=executor(t,env),a=await account(env,"a@e.com"),{pid,asset}=await site(env,a);
 const start=x=>api(env,`projects/${pid}/scans`,"POST",{assetId:asset.id,mode:"passive",authorized:true,confirmActive:true,...x},a);
 assert.equal((await start({ownsData:true})).status,201);
 assert.ok(orders[0].tools.includes("segredos")&&!orders[0].tools.includes("dados-abertos"));
 assert.equal(orders[0].owned,undefined,"a rápida nunca consulta banco");
 await deliver(env,orders[0]);
 await env.DB.prepare("INSERT INTO saas_commercial_plans VALUES(?,'pro',1)").bind(a.workspace).run();
 await env.DB.prepare("UPDATE saas_site_declarations SET active_status='approved'").bind().run();
 for(const ownsData of [true,"sim"]){
  const r=await start({mode:"active",ownsData});assert.equal(r.status,201,JSON.stringify(r.j));const o=orders.at(-1);
  assert.ok(o.tools.includes("dados-abertos"));assert.equal(o.owned,ownsData===true?true:undefined);
  const saved=await env.DB.prepare("SELECT statement FROM authorization_records WHERE scan_id=?").bind(o.id).first();
  assert.equal(saved.statement.includes("Supabase ou Firebase"),ownsData===true);await deliver(env,o);
 }
 const f=(tool,rule_id,severity,title)=>({tool,rule_id,severity,title,url:orders[0].url,description:""});
 const found=[f("segredos","chave-stripe","critical","Chave secreta no código do site: Stripe"),f("dados-abertos","supabase-tabela-clientes","high","Qualquer pessoa pode ver a tabela clientes (12 registros)"),
  f("dados-abertos","supabase-tabela-produtos","medium","Qualquer pessoa pode ver a tabela produtos (12 registros)"),f("dados-abertos","arquivo.env","critical","Arquivo de senhas aberto: .env")];
 const titles=found.map(x=>explain(x.tool+"_"+x.rule_id,x).title);
 assert.match(titles[0],/chave secreta/);assert.match(titles[1],/não entrou/);assert.match(titles[3],/arquivo com senhas/);
 const friendly=buildFriendlyReport({id:orders[0].id,url:orders[0].url,mode:"active",status:"completed",modules:[],findings:found}),text=JSON.stringify(friendly);
 assert.match(text,/Trocar a chave no serviço hoje/);assert.match(text,/Ligar o RLS/);assert.match(text,/catálogo de produtos/);assert.match(text,/Tirar o arquivo do ar/);
 assert.doesNotMatch(text,/Alerta técnico para validação/);
});
test("portas e contas de teste: só com confirmação, e a senha nunca é gravada",async t=>{
 const {explain}=await import("../cloudflare/panel-guide.mjs"),{buildFriendlyReport}=await import("../cloudflare/friendly.mjs");
 const env=fixture(),orders=executor(t,env),a=await account(env,"a@e.com"),{pid,asset}=await site(env,a);
 await env.DB.prepare("INSERT INTO saas_commercial_plans VALUES(?,'pro',1)").bind(a.workspace).run();
 await env.DB.prepare("UPDATE saas_site_declarations SET active_status='approved'").bind().run();
 const accounts=[{email:"um@e.com",password:"segredo-um"},{email:"dois@e.com",password:"segredo-dois"}];
 const start=x=>api(env,`projects/${pid}/scans`,"POST",{assetId:asset.id,mode:"active",authorized:true,confirmActive:true,...x},a);
 for(const bad of [[],[accounts[0]],[accounts[0],accounts[0]],"x",[accounts[0],{email:"dois@e.com"}]])assert.equal((await start({accounts:bad})).status,422);
 assert.equal((await start({mode:"passive",accounts,ownsServer:true})).status,201);let o=orders.at(-1);
 assert.deepEqual([o.accounts,o.server,o.tools.includes("contas"),o.tools.includes("wordpress")],[undefined,undefined,false,true]);await deliver(env,o);
 assert.equal((await start({})).status,201);o=orders.at(-1);assert.deepEqual([o.accounts,o.server,o.tools.includes("contas"),o.tools.includes("portas")],[undefined,undefined,false,true]);await deliver(env,o);
 assert.equal((await start({accounts,ownsServer:true})).status,201);o=orders.at(-1);assert.deepEqual([o.accounts,o.server,o.tools.length],[accounts,true,16]);
 const found=[["contas","registro-/api/pedidos","high"],["portas","porta-3306","high"],["portas","painel-phpmyadmin","high"],["wordpress","plugin-antigo-x","medium"],["wordpress","usuarios-publicos","low"]].map(([tool,rule_id,severity])=>({tool,rule_id,severity,url:o.url,title:"Título de "+tool,description:""}));
 assert.equal((await deliver(env,o,report(o,{findings:found}))).status,200);
 for(const f of found)assert.doesNotMatch(explain(f.tool+"_"+f.rule_id,f).title,/^A ferramenta/);
 assert.doesNotMatch(JSON.stringify(buildFriendlyReport({...report(o,{findings:found}),coverage:{}})),/Alerta técnico para validação/);
 const saved=JSON.stringify([(await env.DB.prepare("SELECT * FROM saas_scans").bind().all()).results,(await env.DB.prepare("SELECT * FROM authorization_records").bind().all()).results,(await env.DB.prepare("SELECT * FROM executor_tokens").bind().all()).results]);
 assert.ok(!saved.includes("segredo-")&&!saved.includes("um@e.com"));assert.match(saved,/contas informadas foram criadas para este teste/);
});
test("backup e acessos: respostas por conta, o que falta em ordem e leitura protegida",async()=>{
 const env=fixture(),a=await account(env,"a@e.com"),b=await account(env,"b@e.com"),{QUESTIONS}=await import("../cloudflare/saas-checkup.mjs");
 assert.equal((await api(env,"checkup","POST",{answers:{backup:"sim"}},a)).status,422);
 const answers=Object.fromEntries(QUESTIONS.map(x=>[x.id,x.good]));answers.teste="naosei";answers.compartilhada="sim";
 const r=await api(env,"checkup","POST",{answers},a);assert.equal(r.status,200);assert.deepEqual(r.j.missing.map(x=>[x.id,x.unsure]),[["teste",true],["compartilhada",false]]);assert.equal(r.j.good,8);
 assert.equal((await api(env,"checkup","GET",undefined,b)).j.updated,null);assert.equal(r.j.microsoft.available,false);
 assert.equal((await api(env,"checkup/microsoft/start","POST",{},a)).status,503);
 assert.equal((await api(env,"export","GET",undefined,a)).j.checkups.length,1);
 assert.equal((await api(env,"organization","DELETE",{confirm:"Empresa",password:PASS},a)).status,200);
 assert.equal((await env.DB.prepare("SELECT COUNT(*) AS n FROM saas_checkups").bind().first()).n,0);
});
test("Microsoft 365: entrada única da própria sessão, só leitura e sem guardar o acesso",async t=>{
 const env={...fixture(),MS_CLIENT_ID:"app",MS_CLIENT_SECRET:"segredo-ms",MS_CALLBACK_URL:"https://blindora.example/saas"},a=await account(env,"a@e.com"),b=await account(env,"b@e.com");
 const url=new URL((await api(env,"checkup/microsoft/start","POST",{},a)).j.url),state=url.searchParams.get("state");
 assert.equal(url.host,"login.microsoftonline.com");assert.doesNotMatch(url.searchParams.get("scope"),/Write|offline_access|Mail|Files/);
 const original=globalThis.fetch,seen=[];t.after(()=>{globalThis.fetch=original});let defaults=false,access=403;
 globalThis.fetch=async(u,o={})=>{
  u=String(u);seen.push((o.method||"GET")+" "+u);
  if(u.endsWith("/token")){assert.ok(o.body.get("code_verifier"));return Response.json({access_token:"token-ms"})}
  assert.equal(o.headers.Authorization,"Bearer token-ms");
  if(u.includes("SecurityDefaults"))return Response.json({isEnabled:defaults});
  if(u.includes("conditionalAccess"))return access===200?Response.json({value:[]}):new Response("{}",{status:access});
  if(u.includes("directoryRoles"))return Response.json({value:Array(6).fill({id:"x"})});
  return Response.json({allowInvitesFrom:"everyone",defaultUserRolePermissions:{permissionGrantPoliciesAssigned:["ManagePermissionGrantsForSelf.microsoft-user-default-legacy"]}});
 };
 const finish=(s,x=state)=>api(env,"checkup/microsoft/finish","POST",{state:x,code:"codigo"},s);
 assert.equal((await finish(b)).status,403);
 const r=await finish(a);assert.equal(r.status,200,JSON.stringify(r.j));
 assert.deepEqual(r.j.microsoft.items.map(x=>[x.id,x.state]),[["duas-etapas","confirmar"],["administradores","falta"],["aplicativos","falta"],["convidados","falta"]]);
 assert.equal((await finish(a)).status,403,"o código não vale duas vezes");
 assert.ok(seen.every(x=>x.startsWith("GET https://graph.microsoft.com/")||x.startsWith("POST https://login.microsoftonline.com/")));
 const saved=JSON.stringify((await env.DB.prepare("SELECT * FROM saas_checkups").bind().all()).results);assert.ok(!/token-ms|segredo-ms/.test(saved));
 access=200;const again=new URL((await api(env,"checkup/microsoft/start","POST",{},a)).j.url).searchParams.get("state");assert.equal((await finish(a,again)).j.microsoft.items[0].state,"falta");
});
test("confirmar sem DNS: etiqueta, texto só na rápida e nada fora do próprio endereço",async t=>{
 const {pageProof,FREE_HOST}=await import("../cloudflare/page-proof.mjs");
 assert.ok(FREE_HOST.test("meuapp.lovable.app")&&!FREE_HOST.test("lovable.app")&&!FREE_HOST.test("padaria.com.br"));
 const env=fixture(),orders=executor(t,env),a=await account(env,"a@e.com"),{pid,asset}=await site(env,a);env.SAAS_RESOLVE_TXT=async()=>[];
 const code=(await env.DB.prepare("SELECT challenge FROM saas_authorizations").bind().first()).challenge,host=new URL(asset.locator).hostname;let html="<html><head></head><body>oi</body></html>";env.SAAS_READ_PAGE=async h=>(assert.equal(h,host),html);
 const scan=x=>api(env,`projects/${pid}/scans`,"POST",{assetId:asset.id,mode:"passive",authorized:true,confirmActive:true,...x},a),verify=()=>api(env,`projects/${pid}/authorization`,"POST",{assetId:asset.id,action:"verify"},a);
 assert.equal((await verify()).status,422);assert.equal((await scan()).status,403);
 html=`<head><meta name="blindora" content="${code}"></head><body></body>`;assert.equal((await verify()).status,200);assert.equal((await scan()).status,201);await deliver(env,orders.at(-1));
 await env.DB.prepare("INSERT INTO saas_commercial_plans VALUES(?,'pro',1)").bind(a.workspace).run();await env.DB.prepare("UPDATE saas_site_declarations SET active_status='approved'").bind().run();
 assert.equal((await scan({mode:"active"})).status,201,"a etiqueta vale para a completa");await deliver(env,orders.at(-1));
 // A visitor can write the tag in a comment of the page: in the body it counts only as text.
 html=`<head></head><body><meta name="blindora" content="${code}"></body>`;assert.equal(await pageProof(env,host,code),"texto");
 const refused=await scan({mode:"active"});assert.equal(refused.status,403);assert.match(JSON.stringify(refused.j),/só para a auditoria rápida/);assert.equal((await scan()).status,201);
 delete env.SAAS_READ_PAGE;const original=globalThis.fetch;t.after(()=>{globalThis.fetch=original});const seen=[],tag=`<head><meta name="blindora" content="${code}"></head>`;
 const net=answers=>{seen.length=0;globalThis.fetch=async(u,o)=>{seen.push(String(u));assert.equal(o.redirect,"manual");return answers[String(u)]||new Response("",{status:404})}};
 const page=(body,type="text/html; charset=utf-8")=>new Response(body,{headers:{"content-type":type}}),go=to=>new Response(null,{status:301,headers:{location:to}});
 net({"https://a.com/":go("https://www.a.com/"),"https://www.a.com/":page(tag)});assert.equal(await pageProof(env,"a.com",code),"etiqueta");
 for(const to of ["https://outro.com/","http://a.com/","https://a.com:8443/","https://x@a.com/"]){net({"https://a.com/":go(to),[to]:page(tag)});assert.equal(await pageProof(env,"a.com",code),"",to);assert.equal(seen.length,1)}
 net({"https://a.com/":go("https://a.com/")});assert.equal(await pageProof(env,"a.com",code),"");assert.equal(seen.length,3);
 net({"https://a.com/":page(tag,"text/plain")});assert.equal(await pageProof(env,"a.com",code),"");
 net({"https://a.com/":page("x".repeat(1_200_000)+code)});assert.equal(await pageProof(env,"a.com",code),"","para em 1 MB");
});

test("cadastro só com e-mail e senha, e exclusão confirmada pelo e-mail",async()=>{
 const env=fixture(),up=await api(env,"signup","POST",{email:"Ana@e.com",password:PASS,terms:true});assert.equal(up.status,201,JSON.stringify(up.j));
 const s={cookie:up.cookie,csrf:up.j.csrf};
 assert.equal((await api(env,"organization","DELETE",{confirm:"",password:PASS},s)).status,422);
 assert.equal((await api(env,"organization","DELETE",{confirm:"outra@e.com",password:PASS},s)).status,422);
 assert.equal((await api(env,"organization","DELETE",{confirm:"ana@e.com",password:PASS},s)).status,200);
});
test("análise de código: desligada por padrão, só do repositório conectado, com cota e sem guardar o acesso",async t=>{
 const {generateKeyPairSync}=await import("node:crypto"),TOKEN="ghs_"+"z".repeat(40);
 const env=fixture({SAAS_GH_APP_ID:"77",SAAS_GH_PRIVATE_KEY:generateKeyPairSync("rsa",{modulusLength:2048,privateKeyEncoding:{type:"pkcs8",format:"pem"},publicKeyEncoding:{type:"spki",format:"pem"}}).privateKey});
 const orders=executor(t,env),toExecutor=globalThis.fetch;let refuse=0;
 globalThis.fetch=async(url,options)=>{
  const u=new URL(url);if(u.hostname!=="api.github.com")return toExecutor(url,options);
  if(u.pathname==="/app/installations/11/access_tokens"){if(refuse)return new Response("{}",{status:refuse});assert.deepEqual(JSON.parse(options.body),{repository_ids:[22],permissions:{contents:"read",metadata:"read"}});return Response.json({token:TOKEN})}
  assert.equal(u.pathname,"/repositories/22");return Response.json({id:22,full_name:"Empresa/Loja-Nova",default_branch:"main"});
 };
 const a=await account(env,"a@e.com"),b=await account(env,"b@e.com"),pid=(await api(env,"projects","POST",{name:"Loja"},a)).j.id,other=(await api(env,"projects","POST",{name:"Outra"},b)).j.id;
 await env.DB.prepare("INSERT INTO saas_github_connections VALUES(?,?,11,22,'empresa/loja','main',1)").bind(a.workspace,pid).run();
 const start=(x={},s=a,p=pid)=>api(env,`projects/${p}/github`,"POST",{repositoryId:22,authorized:true,...x},s),view=async()=>(await api(env,`projects/${pid}/github`,"GET",undefined,a)).j;
 assert.equal((await start()).status,404);assert.equal((await view()).code,undefined);
 assert.ok(!(await call(env,"/")).j.includes?.("análises do código"));
 env.SAAS_GH_CUSTOMERS="1";
 assert.equal((await start()).status,402);
 for(const w of [a.workspace,b.workspace])await env.DB.prepare("INSERT INTO saas_commercial_plans VALUES(?,'pro',1)").bind(w).run();
 assert.equal((await start({authorized:false})).status,422);assert.equal((await start({repositoryId:23})).status,404);
 assert.equal((await start({},b,other)).status,404);assert.equal((await start({},b)).status,404);
 refuse=422;const no=await start();assert.equal(no.status,409);assert.match(no.j.detail||no.j.error||JSON.stringify(no.j),/aceite a nova permissão/);refuse=0;
 assert.equal(orders.length,0);
 assert.equal((await start()).status,202);assert.equal((await start()).status,409);
 const o=orders[0];assert.deepEqual([o.kind,o.repository,o.access,o.url,o.tools],["repository","Empresa/Loja-Nova",TOKEN,undefined,undefined]);
 const tables=(await env.DB.prepare("SELECT name FROM sqlite_master WHERE type='table'").bind().all()).results;
 for(const {name} of tables)assert.ok(!JSON.stringify((await env.DB.prepare(`SELECT * FROM "${name}"`).bind().all()).results).includes(TOKEN),name);
 assert.equal((await env.DB.prepare("SELECT mode FROM authorization_records WHERE scan_id=?").bind(o.id).first()).mode,"code");
 const secret={tool:"gitleaks",ruleId:"aws-access-token",location:"config.js",severity:"high",title:"Possível credencial exposta",line:3},past={...secret,location:"velho.js",line:undefined,title:"Possível credencial no histórico: saiu da versão atual"};
 const full=(o,x={})=>({id:o.id,status:"completed",commit:"c".repeat(40),error:"",modules:[{tool:"gitleaks",status:"completed",findings:2},{tool:"osv-scanner",status:"skipped",findings:0},{tool:"opengrep",status:"partial",findings:0}],findings:[secret,past],...x});
 assert.equal((await deliver(env,o,full(o,{findings:[{...secret,tool:"zap"}]}))).status,422);
 assert.equal((await deliver(env,o,full(o))).status,200);assert.equal((await deliver(env,o,full(o))).status,401);
 const seen=await view();assert.deepEqual([seen.code.used,seen.code.perMonth,seen.code.analyses.find(x=>x.id===o.id).findings,seen.connections[0].full_name],[1,10,2,"Empresa/Loja-Nova"]);
 const found=async()=>(await api(env,`projects/${pid}/findings`,"GET",undefined,a)).j;
 assert.equal((await found()).length,2);await env.DB.prepare("UPDATE saas_findings SET status='resolved_manual'").bind().run();
 await start();await deliver(env,orders[1],full(orders[1]));
 assert.deepEqual((await found()).map(f=>[f.location,f.status]).sort(),[["config.js","open"],["velho.js","resolved_manual"]],"a senha trocada que só resta no histórico não volta para a lista");
 await start();await env.DB.prepare("UPDATE executor_tokens SET expires=1").bind().run();const jobs=[];await worker.scheduled({},env,{waitUntil:p=>jobs.push(p)});await Promise.all(jobs);
 const late=await view();assert.equal(late.code.analyses.find(x=>x.id===orders[2].id).status,"failed");assert.equal(late.code.used,2);
 await env.DB.prepare("UPDATE saas_code_scans SET status='completed'").bind().run();
 for(let i=0;i<9;i++)await env.DB.prepare("INSERT INTO saas_code_scans SELECT workspace_id,project_id,?,repository_id,asset_id,full_name,status,error,report_id,findings,created_by,created,updated FROM saas_code_scans WHERE id=?").bind("x"+i,o.id).run();
 assert.equal((await start()).status,402);
 assert.equal((await api(env,"export","GET",undefined,a)).status,200);
 assert.equal((await api(env,`projects/${pid}/github`,"DELETE",{repositoryId:22},b)).status,404);
 assert.equal((await api(env,`projects/${pid}/github`,"DELETE",{repositoryId:22},a)).status,200);assert.equal((await view()).connections.length,0);
 assert.equal((await api(env,`projects/${pid}`,"DELETE",{confirm:"Loja"},a)).status,200);
 assert.equal((await env.DB.prepare("SELECT COUNT(*) AS n FROM saas_code_scans").bind().first()).n,0);
});
