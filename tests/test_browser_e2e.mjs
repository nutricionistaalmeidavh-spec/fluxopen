import test from "node:test";
import assert from "node:assert/strict";
import {chromium} from "playwright";
import {PANEL_HTML} from "../cloudflare/panel.mjs";
import {renderFriendlyHtml} from "../cloudflare/friendly.mjs";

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
  await page.getByRole("button",{name:"Avançado"}).click();
  await page.locator("#projectForm").waitFor({state:"visible"});
  await page.locator("#projectName").fill("Projeto real");
  await page.locator("#projectForm button").click();
  await page.getByRole("button",{name:"Abrir",exact:true}).click();
  await page.locator("#detail").waitFor({state:"visible"});
  await page.locator("#locator").fill("https://example.org/");
  await page.locator("#assetForm button").click();
  await page.locator("#assets").getByText(/example.org/).waitFor();
  await page.locator("#reportFile").setInputFiles({name:"report.json",mimeType:"application/json",buffer:Buffer.from(JSON.stringify({modules:[{tool:"trivy",status:"completed",findings:1}],batches:[{findings:[{tool:"trivy",ruleId:"CVE-test",location:"Dockerfile",severity:"high",title:"Dependency alert"}]}]}))});
  await page.locator("#importForm button").click();
  await page.locator("#findings").getByText(/Dependency alert/).waitFor();
  await page.locator("#securityName").fill("Sensor E2E");
  await page.locator("#securitySource").selectOption("suricata");
  await page.locator("#securityForm button").click();
  await page.locator("#securitySecret").getByText(/BLINDORA_AGENT_TOKEN/).waitFor();
  const token=(await page.locator("#securitySecret").innerText()).split(" ")[0];
  const response=await worker.fetch(new Request(origin+"/api/saas/security/events",{method:"POST",headers:{authorization:"Bearer "+token,"content-type":"application/json"},body:JSON.stringify({events:[{id:"e2e-1",source:"suricata",kind:"alert",severity:"high",summary:"E2E security signal",observed:Math.floor(Date.now()/1000)}]})}),env);
  assert.equal(response.status,200);
  await page.locator("#refreshIncidents").click();
  const incident=page.locator("#incidents li").filter({hasText:"E2E security signal"});
  await incident.waitFor();
  await incident.getByRole("button",{name:"Marcar como lido"}).click();
  await page.locator("#incidentUnread").getByText("0 notificações não lidas").waitFor();
  await incident.getByRole("button",{name:"Encerrar"}).click();
  await incident.getByRole("button",{name:"Reabrir"}).waitFor();
  await page.locator("#overviewStats").getByText("Incidentes em aberto: 0").waitFor();
  assert.deepEqual(errors,[]);
  const size=await page.evaluate(()=>({scroll:document.documentElement.scrollWidth,viewport:innerWidth}));
  assert.ok(size.scroll<=size.viewport+2,JSON.stringify(size));
 }finally{await browser.close();DB.close()}
});

test("Blindora: cliente se cadastra, verifica o domínio, audita, lê o resultado e usa o assistente",async()=>{
 const {sqliteBinding}=await import("../ops/local_workspace.mjs");
 const {default:worker}=await import("../cloudflare/worker.mjs");
 const origin="https://blindora.test",orders=[],original=globalThis.fetch;
 const env={DB:sqliteBinding(":memory:"),SAAS_ENABLED:"1",SAAS_SIGNUP:"1",ADMIN_PASSWORD:"test-admin-password-long",MODAL_EXECUTOR_URL:"https://x.modal.run/",SAAS_RESOLVE_TXT:async()=>{const r=await env.DB.prepare("SELECT challenge FROM saas_authorizations").bind().first();return [r.challenge]}};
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
  await page.goto(origin+"/saas#plano-pro");
  await page.locator("#signupName").waitFor();
  await page.locator("#signupName").fill("Padaria Aurora");await page.locator("#signupEmail").fill("ana@example.org");
  await page.locator("#signupPassword").fill("uma-senha-bem-longa-1");await page.locator("#signupTerms").check();
  await page.locator("#signupForm button").click();
  await page.getByRole("heading",{name:"Qual site você quer auditar?"}).waitFor();await page.getByRole("button",{name:"Plano",exact:true}).click();
  await page.locator("#usage").getByText(/0 de 1 auditoria grátis/).waitFor();
  assert.match(await page.locator("#plans li.wanted").textContent(),/^Pro/);
  await page.getByRole("button",{name:"Avançado"}).click();
  await page.locator("#projectName").fill("Site da padaria");await page.locator("#projectForm button").click();
  await page.getByRole("button",{name:"Abrir",exact:true}).click();
  await page.locator("#locator").fill("https://padaria-aurora.com.br/");await page.locator("#assetForm button").click();
  await page.locator("#assets").getByText("Domínio não verificado").waitFor();
  await page.locator("#authAsset").selectOption({label:"https://padaria-aurora.com.br/"});await page.locator("#authRelation").selectOption("employee");await page.locator("#authResponsible").fill("Ana Lima");await page.locator("#authReference").fill("Site próprio da empresa");
  await page.getByRole("button",{name:"Gerar TXT"}).click();await page.locator("#challengeText").getByText(/_fluxopen-verification.padaria-aurora.com.br/).waitFor();
  await page.getByRole("button",{name:"Verificar TXT"}).click();await page.locator("#challengeText").getByText("Controle DNS verificado").waitFor();
  await page.locator("#scanAsset").selectOption({label:"https://padaria-aurora.com.br/"});await page.locator("#scanAuthorized").check();
  await page.locator("#scanForm button").first().click();await page.locator("#scans").getByText("Em andamento").waitFor();
  const o=orders[0],done=await worker.fetch(new Request(origin+"/api/executor/callback",{method:"POST",headers:{authorization:"Bearer "+o.token},body:JSON.stringify({id:o.id,url:o.url,mode:o.mode,status:"completed",modules:o.tools.map(tool=>({tool,status:"ok",excerpt:""})),findings:[{tool:"zap",rule_id:"10038",severity:"medium",title:"Content Security Policy Header Not Set",url:o.url}]})}),env);
  assert.equal(done.status,200);
  await page.locator("#refreshScans").click();await page.locator("#scans").getByText("Concluída").waitFor();
  await page.getByRole("button",{name:"Ver resultado"}).click();await page.locator("#scans").getByText(/1 alertas/).waitFor();
  await page.locator("#findings").getByText("Média").waitFor();
  await page.getByRole("button",{name:"Por onde eu começo?"}).click();await page.locator("#chat").getByText("Comece pelo cabeçalho CSP.").waitFor();
  if(process.env.SHOTS){
   await page.locator("#sections").scrollIntoViewIfNeeded();
   for(const [n,id] of [["auditoria","s-audits"],["assistente","s-assistant"],["achados","s-findings"]]){await page.evaluate(i=>document.getElementById(i).scrollIntoView({behavior:"instant"}),id);await page.waitForTimeout(150);await page.screenshot({path:process.env.SHOTS+"/"+n+".png"})}
   await page.setViewportSize({width:1280,height:800});await page.evaluate(()=>scrollTo({top:0,behavior:"instant"}));await page.screenshot({path:process.env.SHOTS+"/desktop.png"});await page.setViewportSize({width:390,height:844});
  }
  assert.deepEqual(errors,[]);
  const size=await page.evaluate(()=>({scroll:document.documentElement.scrollWidth,viewport:innerWidth}));
  assert.ok(size.scroll<=size.viewport+2,JSON.stringify(size));
 }finally{globalThis.fetch=original;await browser.close();env.DB.close()}
});

test("Blindora: entrada guiada leva do cadastro ao resultado, um passo por vez",async()=>{
 const {sqliteBinding}=await import("../ops/local_workspace.mjs");
 const {default:worker}=await import("../cloudflare/worker.mjs");
 const origin="https://blindora.test",orders=[],original=globalThis.fetch;let published=false;
 const env={DB:sqliteBinding(":memory:"),SAAS_ENABLED:"1",SAAS_SIGNUP:"1",ADMIN_PASSWORD:"test-admin-password-long",MODAL_EXECUTOR_URL:"https://x.modal.run/",AI:{run:async()=>({})},SAAS_RESOLVE_TXT:async()=>published?[(await env.DB.prepare("SELECT challenge FROM saas_authorizations").bind().first()).challenge]:[]};
 globalThis.fetch=async(u,o)=>{orders.push(JSON.parse(Buffer.from(JSON.parse(o.body).payload,"base64url")));return Response.json({accepted:true})};
 const browser=await chromium.launch({headless:true});
 try{
  const page=await browser.newPage({viewport:{width:390,height:844}}),errors=[];
  page.on("pageerror",e=>errors.push(e.message));page.on("dialog",d=>d.accept());
  await page.route(origin+"/**",async route=>{
   const q=route.request(),res=await worker.fetch(new Request(q.url(),{method:q.method(),headers:await q.allHeaders(),body:["GET","HEAD"].includes(q.method())?undefined:q.postDataBuffer()}),env);
   await route.fulfill({status:res.status,headers:Object.fromEntries(res.headers),body:Buffer.from(await res.arrayBuffer())});
  });
  const fits=async()=>{const z=await page.evaluate(()=>({scroll:document.documentElement.scrollWidth,viewport:innerWidth}));assert.ok(z.scroll<=z.viewport+2,JSON.stringify(z))};
  const shot=async n=>{await fits();if(!process.env.SHOTS)return;await page.evaluate(()=>scrollTo({top:0,behavior:"instant"}));await page.screenshot({path:process.env.SHOTS+"/g-m-"+n+".png"});await page.setViewportSize({width:1280,height:820});await page.screenshot({path:process.env.SHOTS+"/g-d-"+n+".png"});await page.setViewportSize({width:390,height:844})};
  const title=t=>page.locator("#start").getByRole("heading",{name:t}).waitFor();
  await page.goto(origin+"/saas#criar-conta");await page.locator("#signupName").waitFor();
  assert.equal(await page.locator("#loginForm").isVisible(),false);await shot("0-cadastro");
  await page.locator("#signupName").fill("Padaria Aurora");await page.locator("#signupEmail").fill("ana@example.org");await page.locator("#signupTerms").check();
  await page.locator("#signupPassword").fill("senha12345");await page.locator("#signupForm button").click();
  await page.locator("#message").getByText(/fácil de adivinhar/).waitFor();
  await page.locator("#signupPassword").fill("pao-de-queijo-7");await page.locator("#signupForm button").click();
  await title("Qual site você quer auditar?");await shot("1-site");
  await page.locator("#startUrl").fill("padaria aurora");await page.getByRole("button",{name:"Continuar"}).click();
  await page.locator("#message").getByText(/Confira o endereço/).waitFor();
  await page.locator("#startUrl").fill("www.padaria-aurora.com.br");await page.getByRole("button",{name:"Continuar"}).click();
  await title("Confirme que www.padaria-aurora.com.br é seu");await shot("2-dono");
  await page.locator("#startRelation").selectOption("owner");await page.locator("#startResponsible").fill("Ana Lima");await page.getByRole("button",{name:"Gerar meu código"}).click();
  await title("Adicione este registro no DNS");
  assert.equal(await page.locator(".dns code").nth(1).textContent(),"_fluxopen-verification.www");
  const code=await page.locator(".dns code").nth(2).textContent();await shot("3-dns");
  await page.getByRole("button",{name:"Já criei, verificar"}).click();await page.locator("#message").getByText(/ainda não apareceu/).waitFor();
  await page.reload();await title("Adicione este registro no DNS");
  assert.equal(await page.locator(".dns code").nth(2).textContent(),code,"o código continua o mesmo ao voltar");
  published=true;await page.getByRole("button",{name:"Já criei, verificar"}).click();
  await title("Tudo pronto para auditar www.padaria-aurora.com.br");await shot("4-auditar");
  await page.locator("#startAuthorized").check();await page.getByRole("button",{name:"Iniciar auditoria"}).first().click();
  await title("Auditando www.padaria-aurora.com.br");await shot("5-andamento");
  const o=orders[0],zap="WARN-NEW: Content Security Policy (CSP) Header Not Set [10038] x 1\n\thttps://www.padaria-aurora.com.br/ (200 OK)\nWARN-NEW: Strict-Transport-Security Header Not Set [10035] x 1\n\thttps://www.padaria-aurora.com.br/ (200 OK)\nWARN-NEW: Permissions Policy Header Not Set [10063] x 1\n\thttps://www.padaria-aurora.com.br/ (200 OK)\nWARN-NEW: Cross-Origin-Resource-Policy Missing [90004] x 1\n\thttps://www.padaria-aurora.com.br/ (200 OK)";
  const done=await worker.fetch(new Request(origin+"/api/executor/callback",{method:"POST",headers:{authorization:"Bearer "+o.token},body:JSON.stringify({id:o.id,url:o.url,mode:o.mode,status:"completed",modules:o.tools.map(tool=>({tool,status:"ok",excerpt:tool==="zap"?zap:""})),findings:[]})}),env);
  assert.equal(done.status,200,await done.clone().text());
  await page.reload();await title("4 pontos para corrigir em www.padaria-aurora.com.br");
  assert.equal(await page.locator(".top3 li").count(),3);assert.match(await page.locator(".top3 li").first().textContent(),/^Prioridade alta/);await shot("6-resultado");
  await page.getByRole("button",{name:"Ver planos"}).click();await page.locator("#plans").waitFor();await shot("7-plano");
  await page.getByRole("button",{name:"Conta",exact:true}).click();await page.locator("#memberForm").waitFor();
  await page.getByRole("button",{name:"Meus sites"}).click();await page.getByRole("button",{name:"Ver todos os detalhes"}).click();
  await page.locator("#s-findings").waitFor();assert.equal(await page.locator("#projectTitle").textContent(),"www.padaria-aurora.com.br");await fits();
  assert.deepEqual(errors,[]);
 }finally{globalThis.fetch=original;await browser.close();env.DB.close()}
});
