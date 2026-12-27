import test from "node:test";
import assert from "node:assert/strict";
import {chromium} from "playwright";
import worker from "../cloudflare/worker.mjs";
import {sqliteBinding} from "../ops/local_workspace.mjs";
import {PANEL_HTML} from "../cloudflare/panel.mjs";
import {renderFriendlyHtml,buildFriendlyReport} from "../cloudflare/friendly.mjs";

const open=(page,view)=>page.evaluate(v=>{location.hash="#"+v},view);
const audit={
  id:"a".repeat(32),url:"https://example.org/?token=do-not-show",mode:"passive",
  started:1794161387,ended:1794161640,status:"completed_with_errors",
  modules:[{tool:"zap",status:"ok",excerpt:"WARN-NEW: Content Security Policy Header Not Set [10038] x 1"},
           {tool:"nuclei",status:"error",excerpt:"Tempo limite."}],
  findings:[{tool:"zap",rule_id:"10038",title:"CSP Header Not Set",severity:"medium",url:"https://example.org/?key=private"}]
};
test("FluxOpen: painel mobile exibe login e passkey sem overflow",async()=>{
  const browser=await chromium.launch({headless:true});
  try{
    const page=await browser.newPage({viewport:{width:375,height:812},deviceScaleFactor:1});
    await page.route("https://fluxopen.test/**",async route=>{
      const path=new URL(route.request().url()).pathname;
      if(path==="/")return route.fulfill({status:200,contentType:"text/html",body:PANEL_HTML});
      if(path==="/api/session")return route.fulfill({status:200,contentType:"application/json",body:'{"authenticated":false}'});
      return route.fulfill({status:404,contentType:"application/json",body:'{"error":"Not found"}'});
    });
    await page.goto("https://fluxopen.test/");
    await page.locator("#loginform").waitFor({state:"visible"});
    assert.equal(await page.locator("#passkeyLogin").isVisible(),true);
    assert.equal(await page.locator("#loginEmail").isVisible(),true);
    assert.equal(await page.locator("#password").isVisible(),true);
    const size=await page.evaluate(()=>({scroll:document.documentElement.scrollWidth,viewport:innerWidth}));
    assert.ok(size.scroll<=size.viewport+2,JSON.stringify(size));
  }finally{await browser.close()}
});
test("FluxOpen: HTML de relatorio mobile, navegacao e evidencias sem credenciais",async()=>{
  const browser=await chromium.launch({headless:true});
  try{
    const page=await browser.newPage({viewport:{width:375,height:812},deviceScaleFactor:1});
    await page.setContent(renderFriendlyHtml(audit));
    assert.equal(await page.locator("h1").first().innerText(),"Relatório de Segurança");
    assert.equal(await page.locator(".status-banner").isVisible(),true);
    const size=await page.evaluate(()=>({scroll:document.documentElement.scrollWidth,viewport:innerWidth}));
    assert.ok(size.scroll<=size.viewport+2,JSON.stringify(size));
    await page.locator('a[href="#technical"]').click();
    assert.equal(await page.evaluate(()=>location.hash),"#technical");
    await page.locator("details.tech-report summary").first().click();
    assert.equal(await page.locator("details.tech-report pre").first().isVisible(),true);
    const markup=await page.content();
    assert.ok(!markup.includes("do-not-show"));
    assert.ok(!markup.includes("key=private"));
    await page.emulateMedia({media:"print"});
    assert.equal(await page.locator(".technical").evaluate(el=>getComputedStyle(el).display),"none");
  }finally{await browser.close()}
});

test("FluxOpen Workspace: login, project, asset and finding import through real API",async()=>{
 const {sqliteBinding}=await import("../ops/local_workspace.mjs");
 const {default:worker}=await import("../cloudflare/worker.mjs");
 const DB=sqliteBinding(":memory:"),env={DB,SAAS_ENABLED:"1",ADMIN_PASSWORD:"test-admin-password-long"};
 const origin="https://fluxopen.test";
 const admin=await worker.fetch(new Request(origin+"/api/login",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({password:env.ADMIN_PASSWORD})}),env);
 assert.equal(admin.status,200);
 const csrf=(await admin.json()).csrf;
 const provision=await worker.fetch(new Request(origin+"/api/saas/provision",{method:"POST",headers:{"content-type":"application/json",origin,"cookie":admin.headers.get("set-cookie").split(";")[0],"x-csrf-token":csrf},body:JSON.stringify({name:"E2E Org",email:"demo@example.org",password:"test-workspace-password-long"})}),env);
 assert.equal(provision.status,201);
 const browser=await chromium.launch({headless:true});
 try{
  const page=await browser.newPage({viewport:{width:375,height:812}});
  const errors=[];page.on("pageerror",e=>errors.push(e.message));
  await page.route(origin+"/**",async route=>{
   const incoming=route.request(),headers=await incoming.allHeaders();
   const request=new Request(incoming.url(),{method:incoming.method(),headers,body:["GET","HEAD"].includes(incoming.method())?undefined:incoming.postDataBuffer()});
   const response=await worker.fetch(request,env);
   await route.fulfill({status:response.status,headers:Object.fromEntries(response.headers),body:Buffer.from(await response.arrayBuffer())});
  });
  await page.goto(origin+"/saas");
  await page.locator("#email").fill("demo@example.org");
  await page.locator("#password").fill("test-workspace-password-long");
  await page.locator("#loginForm button").click();
  await page.locator("#quickForm").waitFor({state:"visible"});
  await open(page,"projetos");
  await page.locator("#projectName").fill("Projeto real");
  await page.locator("#projectForm button").click();
  await page.getByRole("button",{name:"Abrir",exact:true}).click();
  await open(page,"sites");
  await page.locator("#locator").fill("https://example.org/");
  await page.locator("#assetForm button").click();
  await page.locator("#assets").getByText(/example.org/).waitFor();
  await open(page,"relatorios");
  await page.locator("#reportFile").setInputFiles({name:"report.json",mimeType:"application/json",buffer:Buffer.from(JSON.stringify({modules:[{tool:"trivy",status:"completed",findings:1}],batches:[{findings:[{tool:"trivy",ruleId:"CVE-test",location:"Dockerfile",severity:"high",title:"Dependency alert"}]}]}))});
  await page.locator("#importForm button").click();
  await open(page,"achados");await page.locator("#findings").getByText(/Dependency alert/).waitFor();
  await open(page,"inicio");await page.locator("#agora h2").getByText("Um programa do site tem uma falha conhecida").waitFor();
  await open(page,"coletores");
  await page.locator("#securityName").fill("Sensor E2E");
  await page.locator("#securitySource").selectOption("suricata");
  await page.locator("#securityForm button").click();
  await page.locator("#securitySecret").getByText(/BLINDORA_AGENT_TOKEN/).waitFor();
  const token=(await page.locator("#securitySecret").innerText()).split(" ")[0];
  const response=await worker.fetch(new Request(origin+"/api/saas/security/events",{method:"POST",headers:{authorization:"Bearer "+token,"content-type":"application/json"},body:JSON.stringify({events:[{id:"e2e-1",source:"suricata",kind:"alert",severity:"high",summary:"E2E security signal",observed:Math.floor(Date.now()/1000)}]})}),env);
  assert.equal(response.status,200);
  await open(page,"incidentes");await page.locator("#refreshIncidents").click();
  const incident=page.locator("#incidents li").filter({hasText:"E2E security signal"});
  await incident.waitFor();
  await incident.getByRole("button",{name:"Marcar como lido"}).click();
  await page.locator("#incidentUnread").getByText("0 notificações não lidas").waitFor();
  await incident.getByRole("button",{name:"Encerrar"}).click();
  await incident.getByRole("button",{name:"Reabrir"}).waitFor();
  await open(page,"geral");await page.locator("#overviewStats").getByText("Incidentes em aberto: 0").waitFor();
  assert.deepEqual(errors,[]);
  const size=await page.evaluate(()=>({scroll:document.documentElement.scrollWidth,viewport:innerWidth}));
  assert.ok(size.scroll<=size.viewport+2,JSON.stringify(size));
 }finally{await browser.close();DB.close()}
});

test("Blindora: cliente se cadastra, verifica o domínio, audita, lê o resultado e usa o assistente",async()=>{
 const {sqliteBinding}=await import("../ops/local_workspace.mjs");
 const {default:worker}=await import("../cloudflare/worker.mjs");
 const origin="https://blindora.test",orders=[],original=globalThis.fetch;
 const env={DB:sqliteBinding(":memory:"),SAAS_ENABLED:"1",SAAS_SIGNUP:"1",ADMIN_PASSWORD:"test-admin-password-long",MODAL_EXECUTOR_URL:"https://x.modal.run/",SAAS_RESOLVE_TXT:async()=>{const r=await env.DB.prepare("SELECT challenge FROM saas_authorizations").bind().first();return [r.challenge]},SAAS_RESOLVE_NS:async z=>z==="padaria-aurora.com.br"?["ns1.dns-parking.com."]:[]};
 env.AI={run:async(_m,i)=>i.messages.at(-1).role==="tool"?{choices:[{message:{content:"Comece pelo cabeçalho CSP."}}]}:{choices:[{message:{content:"",tool_calls:[{id:"1",type:"function",function:{name:"listar_achados",arguments:"{}"}}]}}]}};
 globalThis.fetch=async(u,o)=>{orders.push(JSON.parse(Buffer.from(JSON.parse(o.body).payload,"base64url")));return Response.json({accepted:true})};
 const browser=await chromium.launch({headless:true});
 try{
  const page=await browser.newPage({viewport:{width:390,height:844}}),errors=[];
  page.on("pageerror",e=>errors.push(e.message));page.on("dialog",d=>d.accept());
  await page.route(origin+"/**",async route=>{
   const q=route.request(),res=await worker.fetch(new Request(q.url(),{method:q.method(),headers:await q.allHeaders(),body:["GET","HEAD"].includes(q.method())?undefined:q.postDataBuffer()}),env);
   await route.fulfill({status:res.status,headers:Object.fromEntries(res.headers),body:Buffer.from(await res.arrayBuffer())});
  });
  await page.goto(origin+"/saas?site=padaria-aurora.com.br#plano-pro");
  await page.locator("#signupName").waitFor();
  await page.locator("#signupName").fill("Padaria Aurora");await page.locator("#signupEmail").fill("ana@example.org");
  assert.equal(await page.locator("#loginForm").isVisible(),false);if(process.env.SHOTS)await page.screenshot({path:process.env.SHOTS+"/cadastro.png"});
  await page.locator("#signupTerms").check();await page.locator("#signupPassword").fill("senha12345");await page.locator("#signupForm button").click();
  await page.locator("#message").getByText(/fácil de adivinhar/).waitFor();await page.locator("#signupPassword").fill("pao-de-queijo-7");
  await page.locator("#signupForm button").click();
  await page.locator("#quickSite").waitFor();
  await open(page,"plano");await page.locator("#usage").getByText(/Auditoria grátis: disponível/).waitFor();
  assert.match(await page.locator("#plans li.wanted").textContent(),/^Pro/);
  await open(page,"inicio");assert.equal(await page.locator("#quickSite").inputValue(),"padaria-aurora.com.br");assert.equal(new URL(page.url()).search,"");await page.locator("#quickForm button").click();
  await page.locator("#assets").getByText("Falta confirmar que é seu").waitFor();
  await open(page,"avisos");await page.locator("#precisa").getByText("Confirme que padaria-aurora.com.br é seu").waitFor();await open(page,"sites");
  await page.locator("#authAsset").selectOption({label:"https://padaria-aurora.com.br/"});assert.equal(await page.locator("#authDeclare").isVisible(),false);await page.getByRole("button",{name:"Eu mesmo"}).click();await page.locator("#authRelation").selectOption("employee");await page.locator("#authResponsible").fill("Ana Lima");await page.locator("#authReference").fill("Site próprio da empresa");
  await page.getByRole("button",{name:"Continuar",exact:true}).click();await page.locator("#challengeText").getByText(/_blindora.padaria-aurora.com.br/).waitFor();
  // The same code is there after closing and coming back.
  const code=await page.locator("#challengeText dd").nth(2).textContent();assert.equal(await page.locator("#authDeclare").isVisible(),false);
  await page.reload();await open(page,"inicio");await page.locator("#agora").getByText("Já colocou o código?").waitFor();if(process.env.SHOTS)await page.waitForTimeout(1500);if(process.env.SHOTS)await page.screenshot({path:process.env.SHOTS+"/codigo-inicio.png"});
  await open(page,"sites");await page.locator("#challengeText dd").nth(2).waitFor();assert.equal(await page.locator("#challengeText dd").nth(2).textContent(),code);
  if(process.env.SHOTS){await page.locator("#confirmar").evaluate(n=>n.scrollIntoView({behavior:"instant"}));await page.waitForTimeout(1500);await page.screenshot({path:process.env.SHOTS+"/codigo.png"});await page.setViewportSize({width:1280,height:820});await page.locator("#confirmar").evaluate(n=>n.scrollIntoView({behavior:"instant"}));await page.screenshot({path:process.env.SHOTS+"/codigo-d.png"});await page.setViewportSize({width:390,height:844})}
  // The steps follow the provider found by the server, and the other path only needs one message.
  await page.locator(".passos").getByText("Entre na Hostinger").waitFor();assert.equal(await page.locator("#authProvider").inputValue(),"hostinger");
  if(process.env.SHOTS)await page.locator("#authForm").screenshot({path:process.env.SHOTS+"/eu-mesmo.png"});
  await page.locator("#authProvider").selectOption("registrobr");await page.locator(".passos").getByText("Entre em registro.br").waitFor();
  // Without access to the DNS: the tag, the request for the AI tool and the plain text. A free address has no other choice.
  const raw=code.replace("Copiar valor","");await page.getByRole("button",{name:"No próprio site"}).click();const tag=page.locator("#challengeText .copia code");
  assert.match(await tag.nth(0).textContent(),/index\.html/);assert.equal(await tag.nth(1).textContent(),'<meta name="blindora" content="'+raw+'">');assert.equal(await page.locator("#challengeText .copia code").nth(2).textContent(),raw);
  await page.getByRole("button",{name:"Já publiquei, pode conferir"}).waitFor();assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  if(process.env.SHOTS){await page.waitForTimeout(400);await page.locator("#authForm").screenshot({path:process.env.SHOTS+"/no-site.png"})}
  assert.deepEqual(await page.evaluate(()=>{const a=state.assets.find(x=>x.id===$("authAsset").value),old=a.locator;a.locator="https://meuapp.lovable.app/";keep.set("prova-"+a.id,"dominio");showDomain();const r=[$("authHow").classList.contains("hide"),$("challengeText").textContent.includes("Lovable")];a.locator=old;showDomain();return r}),[true,true]);
  await page.getByRole("button",{name:"Outra pessoa"}).click();const ask=new URL(await page.locator("#challengeText").getByRole("link",{name:"Enviar pelo WhatsApp"}).getAttribute("href")).searchParams.get("text");
  assert.ok(ask.includes(code.replace("Copiar valor",""))&&ask.includes("Nome: _blindora\n"),ask);if(process.env.SHOTS)await page.locator("#authForm").screenshot({path:process.env.SHOTS+"/outra-pessoa.png"});
  await open(page,"inicio");await page.locator("#agora").getByText("Já avisaram que está pronto?").waitFor();await open(page,"sites");
  await page.getByRole("button",{name:"Já me avisaram, pode conferir"}).click();await page.locator("#challengeText").getByText("Site confirmado.").waitFor();
  await open(page,"auditar");await page.locator("#scanAsset").selectOption({label:"https://padaria-aurora.com.br/"});await page.locator("#scanAuthorized").check();
  await page.locator("#scanForm button").first().click();await page.locator("#message").getByText("Auditoria iniciada").waitFor();await page.locator("#agora").getByText("Conferindo placa por placa").waitFor();assert.equal(await page.locator("#bloco.auditando").count(),1);
  await open(page,"auditar");await page.locator("#scans").getByText("Em andamento").waitFor();
  // Company questions: every answer is required, and what is missing comes first, with the message ready to send.
  assert.equal(await page.locator("#extrasBox").isVisible(),false);await page.locator("#scanMode").selectOption("active");await page.locator("#extrasBox summary").click();await page.locator("#passwordTwo").waitFor();
  if(process.env.SHOTS)await page.locator("#scanForm").screenshot({path:process.env.SHOTS+"/completa.png"});await page.locator("#scanMode").selectOption("passive");
  // A full audit without the extras says so; with everything tested, or a quick one, nothing is suggested.
  const extras=(mode,modules)=>page.evaluate(([mode,modules])=>missingExtras({mode,modules}).length,[mode,modules]);
  const skipped=[{tool:"dados-abertos",excerpt:"mas faltou confirmar que o banco"},{tool:"portas",excerpt:"faltou confirmar que o servidor"}];
  assert.deepEqual([await extras("active",skipped),await extras("passive",skipped),await extras("active",[{tool:"dados-abertos",excerpt:"{}"},{tool:"portas",excerpt:"{}"},{tool:"contas",excerpt:"{}"}])],[3,0,0]);
  // GitHub stays out of the customer's way until the repository is really analysed.
  await open(page,"github");await page.getByRole("heading",{name:"Análise de código"}).waitFor();assert.equal(await page.getByRole("button",{name:"Conectar GitHub"}).count(),0);assert.equal(await page.locator("#githubArea").isVisible(),false);assert.equal(await page.locator("#runnerCreate").isVisible(),true);
  if(process.env.SHOTS)await page.screenshot({path:process.env.SHOTS+"/codigo-analise.png"});
  // With the analysis on: one tap to analyse, the result in plain words, and nothing that blows the phone width.
  await page.evaluate(async()=>{config.github=true;show("githubArea",true);show("linkCodigo",true);
   await loadCode({connections:[{repository_id:22,full_name:"padaria-aurora/sistema-de-pedidos"}],code:{available:true,perMonth:10,used:2,analyses:[
    {id:"a",full_name:"padaria-aurora/sistema-de-pedidos",status:"completed",findings:4,report_id:"r",created:1767000000},
    {id:"b",full_name:"padaria-aurora/sistema-de-pedidos",status:"completed_with_errors",findings:0,report_id:"r2",error:"Só a versão atual do código foi analisada: o histórico não coube no tempo",created:1766000000}]}})});
  await page.getByRole("button",{name:"Analisar agora"}).click();await page.getByText("apague a cópia em seguida").waitFor();if(process.env.SHOTS)await page.screenshot({path:process.env.SHOTS+"/codigo-confirma.png"});await page.keyboard.press("Escape");
  assert.match(await page.locator("#codeScans").innerText(),/4 alertas[\s\S]*nada encontrado/);assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  if(process.env.SHOTS)await page.screenshot({path:process.env.SHOTS+"/codigo-ligada.png",fullPage:true});
  const words=await page.evaluate(()=>[{tool:"gitleaks",rule_id:"aws",title:"Possível credencial no histórico: saiu"},{tool:"gitleaks",rule_id:"aws",title:"Possível credencial exposta"},{tool:"osv-scanner",rule_id:"GHSA-1",title:"x",package:"lodash"}].map(f=>helpFor(f).title));
  assert.match(words[0],/senha antiga/);assert.match(words[1],/senha ou chave escrita/);assert.match(words[2],/lodash/);
  // Two repositories: a clean analysis of one does not make the problems of the other look fixed.
  assert.deepEqual(await page.evaluate(()=>{const keep=state.reports,m=[{tool:"gitleaks",status:"completed"}],f={tool:"gitleaks",location:"a.js",last_seen:1};state.reports=[{created:5,asset_id:"x",modules:m}];const one=goneLater(f);state.reports.push({created:6,asset_id:"y",modules:m});const two=goneLater(f);state.reports=keep;return [one,two]}),[true,false]);
  await page.evaluate(()=>{config.github=false;show("githubArea",false);show("linkCodigo",false)});
  await open(page,"empresa");const picks=page.locator("#checkupForm select");await picks.first().waitFor();const total=await picks.count();assert.equal(total,10);
  if(process.env.SHOTS)await page.screenshot({path:process.env.SHOTS+"/empresa-vazia.png",fullPage:true});
  for(let i=0;i<total;i++)await picks.nth(i).selectOption(i===2?"naosei":i===6?"nao":"sim");
  await page.getByRole("button",{name:"Ver o que falta"}).click();await page.locator("#checkupResult").getByText("9 de 10 em ordem").waitFor();
  assert.equal(await page.locator("#checkupResult .recado").count(),1);assert.equal(await page.locator("#microsoftBox").isVisible(),false);
  assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  if(process.env.SHOTS)await page.screenshot({path:process.env.SHOTS+"/empresa.png",fullPage:true});
  await open(page,"auditar");
  const o=orders[0],done=await worker.fetch(new Request(origin+"/api/executor/callback",{method:"POST",headers:{authorization:"Bearer "+o.token},body:JSON.stringify({id:o.id,url:o.url,mode:o.mode,status:"completed",modules:o.tools.map(tool=>({tool,status:"ok",excerpt:""})),findings:[{tool:"zap",rule_id:"10038",severity:"medium",title:"Content Security Policy Header Not Set",url:o.url}]})}),env);
  assert.equal(done.status,200);
  await page.locator("#refreshScans").click();await page.locator("#scans").getByText("Concluída").waitFor();
  await page.getByRole("button",{name:"Ver resultado"}).click();await page.locator("#scans").getByText(/1 alerta/).waitFor();
  await open(page,"achados");await page.locator("#findings").getByText("Média").waitFor();
  // The block, the number and the first card come from the same finding, with the priority used by the report.
  await open(page,"inicio");await page.locator("#agora").getByText("O site não limita quais códigos podem rodar nele").waitFor();
  assert.equal(await page.locator("#numero").textContent(),"1");assert.equal(await page.locator(".placa.fora").count(),1);assert.equal(await page.locator(".placa.vazia").count(),0);
  await page.getByRole("link",{name:"Ver como corrigir"}).click();await page.locator("#problema").getByText("Corrija primeiro").waitFor();
  assert.equal(await page.locator("#problema .raw").isVisible(),false);assert.ok(!/CSP|Header|zap/i.test(await page.locator("#problema h1, #problema .risco").allInnerTexts().then(x=>x.join(" "))));
  assert.match(await page.getByRole("link",{name:"Enviar pelo WhatsApp"}).getAttribute("href"),/^https:\/\/wa\.me\/\?text=Ol%C3%A1.*padaria-aurora/);
  if(process.env.SHOTS){await page.waitForTimeout(900);await page.screenshot({path:process.env.SHOTS+"/problema.png",fullPage:true});await page.setViewportSize({width:1280,height:900});await page.waitForTimeout(500);await page.screenshot({path:process.env.SHOTS+"/problema-d.png"});await page.setViewportSize({width:390,height:844})}
  await page.getByRole("button",{name:"Já foi corrigido"}).click();await page.locator(".placa.espera").waitFor({state:"attached"});
  assert.equal(await page.locator(".placa.fora").count(),0);await page.locator("#agora").getByText("Você marcou as correções").waitFor();
  await open(page,"ajuda");await page.getByRole("button",{name:"Por onde eu começo?"}).click();await page.locator("#chat").getByText("Comece pelo cabeçalho CSP.").waitFor();
  if(process.env.SHOTS){
   for(const n of ["inicio","auditar","ajuda","achados","avisos","mais"]){await open(page,n);await page.waitForTimeout(700);await page.screenshot({path:process.env.SHOTS+"/"+n+".png"})}
   await open(page,"inicio");
   await page.setViewportSize({width:1280,height:800});await page.evaluate(()=>scrollTo({top:0,behavior:"instant"}));await page.screenshot({path:process.env.SHOTS+"/desktop.png"});await page.setViewportSize({width:390,height:844});
  }
  assert.deepEqual(errors,[]);
  const size=await page.evaluate(()=>({scroll:document.documentElement.scrollWidth,viewport:innerWidth}));
  assert.ok(size.scroll<=size.viewport+2,JSON.stringify(size));
 }finally{globalThis.fetch=original;await browser.close();env.DB.close()}
});

test("painel do dono: mesma base visual, escolha preservada e decisões dos clientes em destaque",async()=>{
  const browser=await chromium.launch({headless:true});
  try{
    const page=await browser.newPage({viewport:{width:390,height:844}}),errors=[];page.on("pageerror",e=>errors.push(e.message));
    const reply={"/api/session":{authenticated:true,csrf:"x",backend:"github"},"/api/targets":[{id:7,name:"Padaria",url:"https://example.org/",valid_until:"2027-01-25"}],"/api/scans":[],"/api/saas/admin/trust":{requests:[{}],reports:[{}],blocks:[]},["/api/scans/"+audit.id]:{...audit,id:audit.id,report:{modules:audit.modules},friendly:buildFriendlyReport(audit)}};
    reply["/api/scans"]=[{id:audit.id,url:audit.url,target_name:"Padaria",tools:["zap"],started:audit.started,status:audit.status}];
    await page.route("https://fluxopen.test/**",route=>{const path=new URL(route.request().url()).pathname;
      if(path==="/")return route.fulfill({status:200,contentType:"text/html",body:PANEL_HTML.replace('id="clientes" class="hide"','id="clientes" class=""')});
      return route.fulfill({status:reply[path]?200:404,contentType:"application/json",body:JSON.stringify(reply[path]||{detail:"?"})})});
    await page.goto("https://fluxopen.test/");
    await page.locator("#frase").getByText("decisões").waitFor();assert.equal(await page.locator("#numero").textContent(),"2");assert.equal(await page.locator("#backendbadge").textContent(),"GitHub Actions");
    await page.locator("#espera").getByText("1 pedido de teste ativo e 1 denúncia aberta").waitFor();
    // A refresh used to clear the chosen target and close opened evidence.
    await page.locator("#scanTarget").selectOption("7");await page.locator("#refresh").click();await page.waitForTimeout(200);assert.equal(await page.locator("#scanTarget").inputValue(),"7");
    await page.locator('[data-view="history"]').click();await page.locator("[data-scan]:visible").click();
    await page.getByText("Ver evidências e detalhes técnicos").first().click();await page.locator("#syncDetail").click();await page.waitForTimeout(200);assert.equal(await page.locator("#detailContent details[open]").count(),1);
    assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));assert.deepEqual(errors,[]);
  }finally{await browser.close()}
});

test("Clientes abre com a sessão de dono, sem pedir o login de cliente",async()=>{
  const env={DB:sqliteBinding(":memory:"),SAAS_ENABLED:"1",SAAS_SIGNUP:"1",ADMIN_PASSWORD:"test-admin-password-long"},origin="https://fluxopen.test";
  const login=await worker.fetch(new Request(origin+"/api/login",{method:"POST",headers:{"content-type":"application/json",origin},body:JSON.stringify({password:env.ADMIN_PASSWORD})}),env),[name,value]=login.headers.get("set-cookie").split(";")[0].split("=");
  const browser=await chromium.launch({headless:true});
  try{
    const open=async(path,owner)=>{const context=await browser.newContext({viewport:{width:390,height:844}}),page=await context.newPage();
      await page.route(origin+"/**",async route=>{const q=route.request(),r=await worker.fetch(new Request(q.url(),{method:q.method(),headers:await q.allHeaders(),body:["GET","HEAD"].includes(q.method())?undefined:q.postDataBuffer()}),env);await route.fulfill({status:r.status,headers:Object.fromEntries(r.headers),body:Buffer.from(await r.arrayBuffer())})});
      if(owner)await context.addCookies([{name,value,domain:"fluxopen.test",path:"/",secure:true}]);await page.goto(origin+path);return page};
    const page=await open("/saas#admin",true);
    await page.getByRole("heading",{name:"Clientes",exact:true}).waitFor();assert.equal(await page.locator("#login").isVisible(),false);
    await page.getByText("Criar conta para um cliente").click();await page.locator("#orgName").fill("Padaria");await page.locator("#orgEmail").fill("ana@example.org");await page.locator("#orgPassword").fill("uma-senha-bem-longa-1");await page.locator("#provisionForm button").click();
    await page.locator("#organizationList").getByText("Padaria").waitFor();await page.locator("#organizationList").getByRole("button",{name:"Plano e cobranças"}).click();
    assert.equal(await page.locator("#planWorkspace option:checked").textContent(),"Padaria · ana@example.org");
    assert.equal((await page.locator("#provision").innerText()).match(/[0-9a-f]{8}-[0-9a-f]{4}-/),null);
    await page.locator("#planChoice").selectOption("pro");await page.locator("#adminPlan button").click();await page.locator("#organizationList").getByText("Pro ·").waitFor();
    await page.locator("#billingDescription").fill("Implantação");await page.locator("#billingAmount").fill("450");await page.locator("#billingDue").fill("2027-01-10");await page.locator("#billingAdmin button").first().click();await page.locator("dialog").getByRole("button",{name:"Registrar"}).click();await page.locator("#adminBills").getByText("Implantação").waitFor();
    assert.equal(await page.locator("#adminPlan").isVisible(),true);
    assert.equal(await page.locator("#voltaDono").getAttribute("href"),"/");assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
    const expired=await open("/saas#admin",false);await expired.getByText("Sua sessão de dono terminou").waitFor();assert.equal(await expired.locator("#login").isVisible(),false);assert.equal(await expired.locator("#provision").isVisible(),false);
    const direct=await open("/saas",true);await direct.getByText("Você entrou como dono").click();await direct.getByRole("heading",{name:"Clientes",exact:true}).waitFor();assert.equal(await direct.locator("#login").isVisible(),false);
    // The owner may also use a customer account: the shortcut stays under "Mais".
    const both=await open("/saas",true);await both.locator("#linkDono").waitFor();await both.locator("#email").fill("ana@example.org");await both.locator("#password").fill("uma-senha-bem-longa-1");await both.locator("#loginForm button").click();await both.locator("#workspace").waitFor();
    await both.locator('#dock a[href="#mais"]').click();await both.locator("#linkAdmin").click();await both.locator("#organizationList").getByText("Padaria").waitFor();
    // Back from GitHub: the screen says that a step is missing and how to add a repository that is not listed.
    const asks=await both.evaluate(()=>[1,0].map(n=>{githubControls.replaceChildren();explainGithub(n,"https://github.com/apps/blindora/installations/new");const r=githubControls.textContent;githubControls.replaceChildren();return r}));
    assert.match(asks[0],/Falta um passo.*Liberar outro repositório/s);assert.match(asks[1],/Falta instalar.*Instalar a Blindora/s);
    const customer=await open("/saas",false);await customer.locator("#loginForm").waitFor();await customer.waitForTimeout(300);assert.equal(await customer.locator("#linkDono").isVisible(),false);
  }finally{await browser.close()}
});
