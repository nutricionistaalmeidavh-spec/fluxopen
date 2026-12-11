// End-to-end SaaS flows against a real SQLite database through a D1-compatible shim.
// No network: DNS-over-HTTPS, target headers, AI, Asaas and GitHub are stubbed.
import test from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import worker from "../cloudflare/worker.mjs";
import { ACCOUNT_HTML } from "../cloudflare/account.mjs";
import { diffFindings, parseTriage, passiveValidation, runDueSchedules, processScan, safeWebhook } from "../cloudflare/saas.mjs";

const SECRET="s".repeat(40);
function d1(){
  const db=new DatabaseSync(":memory:");
  db.exec(readFileSync(new URL("../cloudflare/schema.sql",import.meta.url),"utf8"));
  db.exec(readFileSync(new URL("../cloudflare/migrations/0002_saas.sql",import.meta.url),"utf8"));
  const statement=(sql,args=[])=>{
    const clean=args.map(v=>v===undefined?null:v);
    return {
      bind:(...a)=>statement(sql,a),
      async first(){return db.prepare(sql).get(...clean)??null},
      async all(){return {results:db.prepare(sql).all(...clean)}},
      async run(){const r=db.prepare(sql).run(...clean);return {meta:{changes:Number(r.changes),last_row_id:Number(r.lastInsertRowid)}}}
    };
  };
  return {db,DB:{prepare:sql=>statement(sql)}};
}
function makeEnv(extra={}){
  const {db,DB}=d1();
  return {db,env:{DB,ADMIN_PASSWORD:"admin-password-long",SCAN_SIGNING_SECRET:SECRET,GH_TOKEN:"gh",GH_REPO:"dono/fluxopen",...extra}};
}
// --- network stub --------------------------------------------------------
let net;
function stubNetwork(){
  net={txt:{},files:{},headers:{},github:[],hooks:[],asaas:[],ai:[]};
  globalThis.fetch=async(input,opts={})=>{
    const url=String(input);
    if(url.startsWith("https://cloudflare-dns.com/")){
      const name=new URL(url).searchParams.get("name");
      return Response.json({Answer:(net.txt[name]||[]).map(v=>({type:16,data:'"'+v+'"'}))});
    }
    if(url.startsWith("https://api.github.com/")){net.github.push({url,body:opts.body});return new Response(null,{status:204})}
    if(url.startsWith("https://hooks.example.org/")){net.hooks.push(JSON.parse(opts.body));return new Response("ok")}
    if(url.startsWith("https://api-sandbox.asaas.com/")){
      net.asaas.push({url,method:opts.method||"GET",body:opts.body&&JSON.parse(opts.body)});
      if(url.endsWith("/customers"))return Response.json({id:"cus_1"});
      if(url.endsWith("/subscriptions"))return Response.json({id:"sub_1"});
      if(url.includes("/payments"))return Response.json({data:[{invoiceUrl:"https://pay.example.org/i/1"}]});
      return Response.json({});
    }
    if(url.startsWith("https://ai.example.org/")){
      net.ai.push(JSON.parse(opts.body));
      return Response.json({choices:[{message:{content:JSON.stringify({resumo:"Dois avisos; um confirmado.",nota:72,itens:[{i:0,veredito:"provavel_real",confianca:"alta",explicacao:"Sem HSTS.",correcao:"Ative HSTS.",como_validar:"Veja os cabeçalhos."},{i:1,veredito:"provavel_falso_positivo",confianca:"media",explicacao:"x",correcao:"y"}]})}}]});
    }
    if(url.endsWith("/.well-known/fluxopen-verification.txt")){
      const body=net.files[new URL(url).origin];
      return new Response(body||"not found",{status:body?200:404});
    }
    const origin=new URL(url).origin;
    if(net.headers[origin])return new Response("<html>",{status:200,headers:net.headers[origin]});
    throw Error("Rede bloqueada no teste: "+url);
  };
}
// --- HTTP helpers ----------------------------------------------------------
class Client{
  constructor(env){this.env=env;this.cookie="";this.csrf=""}
  async call(path,method="GET",body,headers={}){
    const h={"Content-Type":"application/json","cf-connecting-ip":"203.0.113.9",...headers};
    if(this.cookie)h.cookie=this.cookie;
    if(method!=="GET"&&this.csrf)h["x-csrf-token"]=this.csrf;
    const waits=[];
    const res=await worker.fetch(new Request("https://fluxopen.example.org"+path,{method,headers:h,body:body===undefined?undefined:JSON.stringify(body)}),this.env,{waitUntil:p=>waits.push(p)});
    await Promise.all(waits);
    const set=res.headers.get("set-cookie");
    if(set&&set.includes("fluxopen_session=")){const m=/fluxopen_session=([^;]*)/.exec(set);this.cookie="fluxopen_session="+m[1]}
    const data=await res.json().catch(()=>null);
    if(data?.csrf)this.csrf=data.csrf;
    return {status:res.status,data};
  }
}
async function signup(env,email){
  const c=new Client(env);
  const r=await c.call("/api/signup","POST",{email,password:"senha-forte-123",name:"Cliente",accept_terms:true});
  assert.equal(r.status,201,JSON.stringify(r.data));
  return c;
}
const FUTURE=new Date(Date.now()+86400e3*200).toISOString().slice(0,10);
async function addTarget(c,url="https://www.cliente-a.com.br/"){
  const r=await c.call("/api/targets","POST",{name:"Site",url,permission:"Titular comprovou controle do domínio",valid_until:FUTURE,confirmed:true});
  assert.equal(r.status,200,JSON.stringify(r.data));
  return r.data;
}

test("cadastro cria conta isolada e o painel ganha o link de cadastro",async()=>{
  stubNetwork();const {env}=makeEnv();
  const a=await signup(env,"a@cliente.com.br");
  assert.equal((await a.call("/api/me")).data.plan.id,"free");
  assert.equal((await new Client(env).call("/api/signup","POST",{email:"b@x.com.br",password:"senha-forte-123"})).status,422,"termos obrigatórios");
  assert.equal((await new Client(env).call("/api/signup","POST",{email:"a@cliente.com.br",password:"senha-forte-123",accept_terms:true})).status,409);
  const login=new Client(env);
  assert.equal((await login.call("/api/login","POST",{email:"a@cliente.com.br",password:"errada-errada"})).status,401);
  const ok=await login.call("/api/login","POST",{email:"a@cliente.com.br",password:"senha-forte-123"});
  assert.equal(ok.data.role,"user");
  assert.equal((await login.call("/api/security")).status,403,"tela de passkey do admin é só do admin");
  const html=await (await worker.fetch(new Request("https://fluxopen.example.org/"),env)).text();
  assert.match(html,/Criar conta grátis/);assert.match(html,/href="\/conta"/);
});

test("cliente só vê e audita os próprios domínios, e só depois de verificar",async()=>{
  stubNetwork();const {env}=makeEnv();
  const a=await signup(env,"a@a.com.br"),b=await signup(env,"b@b.com.br");
  const t=await addTarget(a);
  assert.equal(t.verification.dns.name,"_fluxopen-challenge.www.cliente-a.com.br");
  assert.equal((await b.call("/api/targets")).data.length,0);
  assert.equal((await b.call("/api/targets/"+t.id+"/verification")).status,404);
  const blocked=await a.call("/api/scans","POST",{target_id:t.id,tools:["zap"],mode:"passive"});
  assert.equal(blocked.status,403);assert.match(blocked.data.detail,/não verificado/);
  assert.equal(net.github.length,0);
  assert.equal((await a.call("/api/targets/"+t.id+"/verification","POST",{})).data.verified,false);
  net.txt["_fluxopen-challenge.www.cliente-a.com.br"]=[t.verification.dns.value];
  const v=await a.call("/api/targets/"+t.id+"/verification","POST",{});
  assert.equal(v.data.verified,true);assert.equal(v.data.method,"dns");
  const scan=await a.call("/api/scans","POST",{target_id:t.id,tools:["zap"],mode:"passive"});
  assert.equal(scan.status,200,JSON.stringify(scan.data));
  assert.match(net.github[0].url,/repos\/dono\/fluxopen\/actions/);
  assert.equal((await b.call("/api/scans/"+scan.data.id)).status,404,"outro cliente não lê a auditoria");
  assert.equal((await b.call("/api/scans/"+scan.data.id+"/download?format=json")).status,404);
  assert.equal((await a.call("/api/scans")).data.length,1);
  assert.equal((await b.call("/api/scans")).data.length,0);
});

test("verificação por arquivo e cotas do plano grátis",async()=>{
  stubNetwork();const {env}=makeEnv();
  const a=await signup(env,"q@q.com.br");
  const t=await addTarget(a,"https://loja.cliente-q.com.br/");
  net.files["https://loja.cliente-q.com.br"]=t.verification.file.content+"\n";
  assert.equal((await a.call("/api/targets/"+t.id+"/verification","POST",{})).data.method,"file");
  const second=await a.call("/api/targets","POST",{name:"Outro",url:"https://outro.cliente-q.com.br/",permission:"Titular comprovou controle do domínio",valid_until:FUTURE,confirmed:true});
  assert.equal(second.status,402,"grátis permite 1 domínio");
  const active=await a.call("/api/scans","POST",{target_id:t.id,tools:["nuclei"],mode:"active",confirmed_active:true});
  assert.equal(active.status,402,"teste ativo é pago");
  for(let i=0;i<3;i++)assert.equal((await a.call("/api/scans","POST",{target_id:t.id,tools:["zap"],mode:"passive"})).status,200);
  assert.equal((await a.call("/api/scans","POST",{target_id:t.id,tools:["zap"],mode:"passive"})).status,402,"3 auditorias/mês no grátis");
  assert.equal((await a.call("/api/schedules","POST",{target_id:t.id,frequency:"weekly"})).status,402,"monitoramento é pago");
});

test("domínio reservado por outra conta sem verificação é liberado depois de 24 h",async()=>{
  stubNetwork();const {env,db}=makeEnv();
  const squat=await signup(env,"s@s.com.br"),real=await signup(env,"r@r.com.br");
  const t=await addTarget(squat,"https://empresa-real.com.br/");
  assert.equal((await real.call("/api/targets","POST",{name:"Meu",url:"https://empresa-real.com.br/",permission:"Titular comprovou controle do domínio",valid_until:FUTURE,confirmed:true})).status,409);
  db.prepare("UPDATE targets SET created=created-90000 WHERE id=?").run(t.id);
  const claimed=await real.call("/api/targets","POST",{name:"Meu",url:"https://empresa-real.com.br/",permission:"Titular comprovou controle do domínio",valid_until:FUTURE,confirmed:true});
  assert.equal(claimed.status,200);assert.notEqual(claimed.data.verification.token,t.verification.token);
  assert.equal((await squat.call("/api/targets")).data.length,0);
});

test("administrador mantém o fluxo antigo, sem verificação nem limites",async()=>{
  stubNetwork();const {env}=makeEnv();
  const admin=new Client(env);
  assert.equal((await admin.call("/api/login","POST",{password:"admin-password-long"})).data.role,"admin");
  const t=await addTarget(admin,"https://interno.cliente-exemplo.com.br/");
  const s=await admin.call("/api/scans","POST",{target_id:t.id,tools:["nuclei"],mode:"active",confirmed_active:true});
  assert.equal(s.status,200,JSON.stringify(s.data));
});

test("Asaas: checkout cria assinatura e webhook ativa o plano uma única vez",async()=>{
  stubNetwork();const {env}=makeEnv({ASAAS_API_KEY:"$aact_test",ASAAS_WEBHOOK_TOKEN:"w".repeat(32)});
  const a=await signup(env,"pay@p.com.br");
  assert.equal((await a.call("/api/billing/checkout","POST",{plan:"pro",cpf_cnpj:"123"})).status,422);
  const r=await a.call("/api/billing/checkout","POST",{plan:"pro",cpf_cnpj:"123.456.789-09"});
  assert.equal(r.data.invoiceUrl,"https://pay.example.org/i/1");
  const sub=net.asaas.find(x=>x.url.endsWith("/subscriptions"));
  assert.equal(sub.body.value,39.9);assert.equal(sub.body.cycle,"MONTHLY");
  const hook=body=>worker.fetch(new Request("https://fluxopen.example.org/api/billing/webhook",{method:"POST",headers:{"asaas-access-token":"w".repeat(32)},body:JSON.stringify(body)}),env);
  assert.equal((await worker.fetch(new Request("https://fluxopen.example.org/api/billing/webhook",{method:"POST",headers:{"asaas-access-token":"errado"},body:"{}"}),env)).status,401);
  const ev={id:"evt_1",event:"PAYMENT_CONFIRMED",payment:{id:"pay_1",subscription:"sub_1",externalReference:"fluxopen:1:pro"}};
  assert.equal((await (await hook(ev)).json()).activated,"pro");
  const me=(await a.call("/api/me")).data;
  assert.equal(me.plan.id,"pro");const until=me.plan_until;
  assert.equal((await (await hook(ev)).json()).duplicate,true);
  assert.equal((await a.call("/api/me")).data.plan_until,until,"evento repetido não estende o plano");
});

test("callback assinado gera diff, validação passiva, análise de IA e alerta, sem alterar o relatório",async()=>{
  stubNetwork();const {env,db}=makeEnv({AI_API_URL:"https://ai.example.org/v1/chat/completions",AI_API_KEY:"k"});
  const a=await signup(env,"ia@ia.com.br");
  db.prepare("UPDATE users SET plan='pro',plan_until=? WHERE email='ia@ia.com.br'").run(Math.floor(Date.now()/1000)+86400);
  assert.equal((await a.call("/api/me/alerts","PUT",{webhook:"http://127.0.0.1/x"})).status,422);
  assert.equal((await a.call("/api/me/alerts","PUT",{webhook:"https://hooks.example.org/fluxopen"})).status,200);
  const t=await addTarget(a,"https://ia.cliente-ia.com.br/");
  net.txt["_fluxopen-challenge.ia.cliente-ia.com.br"]=[t.verification.dns.value];
  net.headers["https://ia.cliente-ia.com.br"]={"x-content-type-options":"nosniff","x-frame-options":"DENY"};
  const hsts={tool:"zap",rule_id:"10035",severity:"low",title:"Strict-Transport-Security Header Not Set",url:"https://ia.cliente-ia.com.br/?token=1"};
  const xcto={tool:"zap",rule_id:"10021",severity:"low",title:"X-Content-Type-Options Header Missing",url:"https://ia.cliente-ia.com.br/"};
  async function runScan(findings){
    const s=await a.call("/api/scans","POST",{target_id:t.id,tools:["zap"],mode:"passive"});
    assert.equal(s.status,200,JSON.stringify(s.data));
    const report={id:s.data.id,url:"https://ia.cliente-ia.com.br/",mode:"passive",status:"completed",modules:[{tool:"zap",status:"ok",excerpt:""}],findings};
    const body=JSON.stringify(report);
    const key=await crypto.subtle.importKey("raw",new TextEncoder().encode(SECRET),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
    const sig=[...new Uint8Array(await crypto.subtle.sign("HMAC",key,new TextEncoder().encode(body)))].map(v=>v.toString(16).padStart(2,"0")).join("");
    const waits=[];
    const res=await worker.fetch(new Request("https://fluxopen.example.org/api/callback",{method:"POST",headers:{"X-FluxOpen-Signature":sig},body}),env,{waitUntil:p=>waits.push(p)});
    assert.equal(res.status,200);await Promise.all(waits);
    db.prepare("UPDATE scans SET started=started-? WHERE id=?").run(1000,s.data.id); // keep chronological order
    return {id:s.data.id,body};
  }
  const first=await runScan([xcto]);
  assert.equal(net.hooks.length,0,"primeira auditoria é só a referência");
  const second=await runScan([hsts,xcto]);
  const detail=(await a.call("/api/scans/"+second.id)).data;
  assert.equal(db.prepare("SELECT report FROM scans WHERE id=?").get(second.id).report,second.body,"relatório assinado intacto");
  const ins=detail.insights;
  assert.equal(ins.diff.added.length,1);assert.equal(ins.diff.unchanged,1);
  assert.deepEqual(ins.validation.results.map(r=>r.status),["confirmado","nao_reproduzido"]);
  assert.equal(ins.triage.nota,72);assert.equal(ins.triage.itens[0].veredito,"provavel_real");
  assert.doesNotMatch(JSON.stringify(net.ai.at(-1)),/token=1/,"parâmetros sensíveis não vão para a IA");
  assert.equal(net.hooks.length,1);assert.match(net.hooks[0].text,/1 achado\(s\) novo/);
  assert.ok(first.id);
});

test("agendamento roda pelo cron, respeita plano e só usa módulos conservadores",async()=>{
  stubNetwork();const {env,db}=makeEnv();
  const a=await signup(env,"cron@c.com.br");
  db.prepare("UPDATE users SET plan='pro',plan_until=? WHERE email='cron@c.com.br'").run(Math.floor(Date.now()/1000)+86400);
  const t=await addTarget(a,"https://cron.cliente-c.com.br/");
  net.txt["_fluxopen-challenge.cron.cliente-c.com.br"]=[t.verification.dns.value];
  await a.call("/api/targets/"+t.id+"/verification","POST",{});
  assert.equal((await a.call("/api/schedules","POST",{target_id:t.id,frequency:"daily"})).status,402,"Pro é semanal");
  assert.equal((await a.call("/api/schedules","POST",{target_id:t.id,frequency:"weekly",tools:["sqlmap"]})).status,422);
  assert.equal((await a.call("/api/schedules","POST",{target_id:t.id,frequency:"weekly"})).status,201);
  const queued=[];
  const now=Math.floor(Date.now()/1000)+600;
  const r=await runDueSchedules(env,async(viewer,target,tools,mode)=>queued.push({viewer,target,tools,mode}),now);
  assert.equal(r.queued,1);assert.equal(queued[0].mode,"passive");assert.equal(queued[0].viewer.userId,1);
  assert.equal((await runDueSchedules(env,async()=>queued.push(1),now)).queued,0,"não repete no mesmo período");
  db.prepare("UPDATE users SET plan_until=0").run();
  db.prepare("UPDATE schedules SET next_run=0").run();
  const expired=await runDueSchedules(env,async()=>queued.push(1),now);
  assert.equal(expired.queued,0);
  assert.match(db.prepare("SELECT last_error FROM schedules").get().last_error,/Plano/);
});

test("unidades: diff, parser da IA, webhook e validação passiva",async()=>{
  const f=(t,u)=>({tool:"zap",rule_id:"1",title:t,url:u});
  const d=diffFindings([f("A","https://x.com.br/?a=1"),f("B","https://x.com.br/b")],[f("A","https://x.com.br/?a=2"),f("C","https://x.com.br/")]);
  assert.equal(d.added.length,1);assert.equal(d.resolved.length,1);assert.equal(d.unchanged,1);
  assert.equal(diffFindings([f("A","u")],null).baseline,false);
  assert.equal(parseTriage("lixo"),null);
  assert.equal(parseTriage('```json\n{"resumo":"ok","nota":150,"itens":[{"i":0,"veredito":"hack"}]}\n```').itens[0].veredito,"inconclusivo");
  assert.equal(parseTriage('{"resumo":"ok","nota":150,"itens":[]}').nota,100);
  for(const bad of ["http://hooks.example.org/","https://10.0.0.1/","https://localhost/","https://a.b.com.br:8443/"])assert.throws(()=>safeWebhook(bad),{status:422},bad);
  assert.equal(safeWebhook(""),null);
  const v=await passiveValidation("https://x.com.br/",[{tool:"zap",rule_id:"10037",title:"x"}],async()=>new Response("",{headers:{"x-powered-by":"PHP/8"}}));
  assert.equal(v.results[0].status,"confirmado");
});

test("página Minha conta compila",()=>{
  const script=ACCOUNT_HTML.split("<script>",2)[1].split("</script>",1)[0];
  assert.doesNotThrow(()=>new vm.Script(script));
  assert.match(ACCOUNT_HTML,/_fluxopen-challenge|Como verificar/);
});
