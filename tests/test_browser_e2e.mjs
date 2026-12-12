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
