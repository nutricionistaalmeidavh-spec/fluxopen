import test from "node:test";
import assert from "node:assert/strict";
import {DatabaseSync} from "node:sqlite";
import {readFileSync} from "node:fs";
import {createHash,generateKeyPairSync} from "node:crypto";
import {handleSaas} from "../cloudflare/saas.mjs";
function fixture(){
 const sql=new DatabaseSync(":memory:");
 sql.exec(readFileSync(new URL("../cloudflare/saas-schema.sql",import.meta.url),"utf8"));
 const DB={prepare(q){return {bind(...a){const s=sql.prepare(q);return {first:async()=>s.get(...a)||null,all:async()=>({results:s.all(...a)}),run:async()=>({meta:s.run(...a)})}}}}};
 return {DB,sql,SAAS_ENABLED:"1"};
}
async function req(env,path,method="GET",body,session){
 const headers={"content-type":"application/json","origin":"https://flux.example.org"};
 if(session){headers.cookie=session.cookie;headers["x-csrf-token"]=session.csrf;}
 return handleSaas(new Request("https://flux.example.org/api/saas/"+path,{method,headers,body:body===undefined?undefined:JSON.stringify(body)}),env,async()=>{});
}
async function account(env,email){
 const r=await req(env,"provision","POST",{email,name:"Workspace",password:"long-example-password-123"});
 assert.equal(r.status,201);
 const l=await req(env,"login","POST",{email,password:"long-example-password-123"});
 assert.equal(l.status,200);return {cookie:l.headers.get("set-cookie").split(";")[0],csrf:(await l.json()).csrf};
}
test("workspace projects are isolated and mutation requires CSRF",async()=>{
 const env=fixture(),a=await account(env,"a@example.org"),b=await account(env,"b@example.org");
 const made=await req(env,"projects","POST",{name:"Private A"},a);assert.equal(made.status,201);
 const p=await made.json();
 assert.equal((await req(env,"projects/"+p.id,"GET",undefined,b)).status,404);
 assert.equal((await (await req(env,"projects","GET",undefined,b)).json()).length,0);
 assert.equal((await req(env,"projects","POST",{name:"No CSRF"},{...a,csrf:"wrong"})).status,403);
});
test("repository metadata and findings remain tenant-scoped",async()=>{
 const env=fixture(),a=await account(env,"a@example.org"),b=await account(env,"b@example.org");
 const p=await (await req(env,"projects","POST",{name:"App"},a)).json();
 const f={tool:"osv-scanner",ruleId:"CVE-test",location:"package.json",severity:"high",title:"Dependency alert"};
 const path="projects/"+p.id+"/findings";
 assert.equal((await req(env,path,"POST",{findings:[f]},a)).status,200);
 assert.equal((await req(env,path,"POST",{findings:[f]},a)).status,200);
 const rows=await (await req(env,path,"GET",undefined,a)).json();
 assert.equal(rows.length,1);assert.equal(rows[0].occurrences,2);
 assert.equal((await req(env,path,"GET",undefined,b)).status,404);
});
test("feature disabled by default",async()=>{assert.equal((await req({},"projects")).status,404)});

test("existing administrator starts GitHub OAuth without creating a customer account",async()=>{
 const env=fixture(),customer=await account(env,"client@example.org");
 Object.assign(env,{SAAS_GH_APP_ID:"6167432",SAAS_GH_PRIVATE_KEY:"fixture",SAAS_GH_CLIENT_ID:"test-client",SAAS_GH_CLIENT_SECRET:"test-secret",SAAS_GH_CALLBACK_URL:"https://flux.example.org/saas",SAAS_GH_CUSTOMERS:"1"});
 const adminRequest=(action,data,csrf,requestOrigin="https://flux.example.org")=>{
  const request=new Request("https://flux.example.org/api/saas/github/admin/"+action,{method:"POST",headers:{"Content-Type":"application/json",Origin:requestOrigin},body:JSON.stringify(data)});
  return handleSaas(request,env,async(_request,_env,mutating)=>{
   assert.equal(mutating,true);
   if(!csrf)throw Object.assign(Error("Faça login"),{status:401});
   return {csrf};
  });
 };
 assert.equal((await adminRequest("start",{},null)).status,401);
 assert.equal((await adminRequest("start",{},"legacy-a","https://other.example.org")).status,403);
 const start=await adminRequest("start",{},"legacy-a");
 assert.equal(start.status,200);
 const state=new URL((await start.json()).url).searchParams.get("state");
 assert.equal((await adminRequest("finish",{state,code:"test"},"legacy-b")).status,403);
 assert.equal((await req(env,"github/finish","POST",{state,code:"test"},customer)).status,403);
 const project=env.sql.prepare("SELECT id FROM saas_projects").get();
 assert.equal((await req(env,"projects/"+project.id+"/github","GET",undefined,customer)).status,404);
 assert.equal((await adminRequest("start",{},"legacy-a")).status,200);
 assert.equal(env.sql.prepare("SELECT count(*) AS total FROM saas_projects").get().total,1);
 assert.equal(env.sql.prepare("SELECT count(*) AS total FROM saas_users").get().total,1);
});

test("GitHub OAuth binds one authorized repository to the initiating session and project",async t=>{
 const env=fixture(),a=await account(env,"a@example.org"),b=await account(env,"b@example.org");
 const {privateKey}=generateKeyPairSync("rsa",{modulusLength:2048,privateKeyEncoding:{type:"pkcs8",format:"pem"},publicKeyEncoding:{type:"spki",format:"pem"}});
 Object.assign(env,{SAAS_GH_APP_ID:"6167432",SAAS_GH_PRIVATE_KEY:privateKey,SAAS_GH_CLIENT_ID:"test-client",SAAS_GH_CLIENT_SECRET:"test-secret",SAAS_GH_CALLBACK_URL:"https://flux.example.org/saas"});
 assert.equal((await (await req(env,"config")).json()).github,false);assert.equal((await req(env,"github/start","POST",{projectId:"x"},a)).status,404,"desligado até existir a análise do repositório");env.SAAS_GH_CUSTOMERS="1";
 const project=await (await req(env,"projects","POST",{name:"Repository"},a)).json();
 const start=await req(env,"github/start","POST",{projectId:project.id},a);
 assert.equal(start.status,200);
 const authorization=new URL((await start.json()).url),state=authorization.searchParams.get("state");
 assert.equal(authorization.origin,"https://github.com");
 assert.equal((await req(env,"github/start","POST",{projectId:project.id},b)).status,404);
 assert.equal((await req(env,"github/finish","POST",{state,code:"test-code"},b)).status,403);
 t.mock.method(globalThis,"fetch",async(url,options)=>{
  const target=new URL(url);
  switch(target.pathname){
   case "/login/oauth/access_token":
    assert.equal(createHash("sha256").update(options.body.get("code_verifier")).digest("base64url"),authorization.searchParams.get("code_challenge"));
    return Response.json({access_token:"user-test-token"});
   case "/user/installations":
    assert.equal(options.headers.Authorization,"Bearer user-test-token");
    return Response.json({installations:[{id:11,app_id:6167432}]});
   case "/user/installations/11/repositories":
    return Response.json({repositories:[{id:22,full_name:"owner/repo"}]});
   case "/app/installations/11/access_tokens":
    assert.deepEqual(JSON.parse(options.body),{repository_ids:[22],permissions:{metadata:"read"}});
    return Response.json({token:"installation-test-token"});
   case "/repositories/22":
    return Response.json({id:22,full_name:"owner/repo",default_branch:"main"});
   default:
    throw Error("Unexpected GitHub endpoint");
  }
 });
 const finish=await req(env,"github/finish","POST",{state,code:"test-code"},a);
 assert.equal(finish.status,200);
 const result=await finish.json();
 assert.equal(result.projectId,project.id);
 assert.equal(result.repositories[0].name,"owner/repo");
 assert.equal((await req(env,"github/finish","POST",{state,code:"test-code"},a)).status,422);
 assert.equal((await req(env,"github/select","POST",{state,projectId:project.id,choice:"22"},a)).status,422);
 const selection={state,projectId:project.id,choice:result.repositories[0].id};
 assert.equal((await req(env,"github/select","POST",selection,a)).status,200);
 assert.equal((await req(env,"github/select","POST",selection,a)).status,403);
 assert.equal(env.sql.prepare("SELECT count(*) AS n FROM saas_github_connections WHERE repository_id=22 AND project_id=?").get(project.id).n,1);
});

test("signed GitHub delivery is scoped to verified repository and deduplicated",async()=>{
 const env=fixture();env.SAAS_GH_WEBHOOK_SECRET="test-secret-".repeat(4);
 const a=await account(env,"a@example.org"),b=await account(env,"b@example.org");
 const p=await (await req(env,"projects","POST",{name:"App"},a)).json();
 const who=await (await req(env,"session","GET",undefined,a)).json();
 env.sql.prepare("INSERT INTO saas_github_connections(workspace_id,project_id,installation_id,repository_id,full_name,default_branch,connected) VALUES (?,?,?,?,?,?,?)").run(who.workspaceId,p.id,111,222,"owner/repo","main",1);
 const payload=JSON.stringify({installation:{id:111},repository:{id:222},ref:"refs/heads/main",after:"a".repeat(40),secret:"not persisted"});
 const enc=new TextEncoder(),key=await crypto.subtle.importKey("raw",enc.encode(env.SAAS_GH_WEBHOOK_SECRET),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
 const sign=async raw=>"sha256="+Array.from(new Uint8Array(await crypto.subtle.sign("HMAC",key,enc.encode(raw))),x=>x.toString(16).padStart(2,"0")).join("");
 const signature=await sign(payload);
 const deliver=(s,raw=payload,event="push",id="delivery-1")=>handleSaas(new Request("https://flux.example.org/api/saas/github/webhook",{method:"POST",headers:{"x-hub-signature-256":s,"x-github-event":event,"x-github-delivery":id},body:raw}),env,async()=>{});
 assert.equal((await deliver("invalid")).status,403);
 assert.equal((await deliver(signature)).status,200);
 assert.equal((await deliver(signature)).status,200);
 const pull=JSON.stringify({installation:{id:111},repository:{id:222},pull_request:{head:{ref:"feature",sha:"b".repeat(40)}}});
 assert.equal((await deliver(await sign(pull),pull,"pull_request","delivery-2")).status,200);
 const other=JSON.stringify({...JSON.parse(pull),repository:{id:999}});
 assert.deepEqual(await (await deliver(await sign(other),other,"pull_request","delivery-3")).json(),{ignored:true});
 const result=await (await req(env,"projects/"+p.id+"/github","GET",undefined,a)).json();
 assert.deepEqual(result.events.map(event=>event.kind).sort(),["pull_request","push"]);assert.equal(result.connections.length,1);
 assert.ok(!JSON.stringify(result).includes("not persisted"));
 assert.equal((await req(env,"projects/"+p.id+"/github","GET",undefined,b)).status,404);
});

test("authorization requires an actual matching DNS proof and stays tenant scoped",async()=>{
 const env=fixture(),a=await account(env,"a@example.org"),b=await account(env,"b@example.org");
 const p=await (await req(env,"projects","POST",{name:"App"},a)).json();
 const asset=await (await req(env,"projects/"+p.id+"/assets","POST",{kind:"web",environment:"production",locator:"https://example.org/"},a)).json();
 const path="projects/"+p.id+"/authorization";
 const challenge=await (await req(env,path,"POST",{assetId:asset.id,action:"challenge",relation:"employee",responsible:"Site owner",reference:"Authorized by system owner"},a)).json();
 env.SAAS_RESOLVE_TXT=async()=>["wrong"];
 assert.equal((await req(env,path,"POST",{assetId:asset.id,action:"verify"},a)).status,422);
 env.SAAS_RESOLVE_TXT=async name=>{assert.equal(name,"_blindora.example.org");return [challenge.value]};
 assert.equal((await req(env,path,"POST",{assetId:asset.id,action:"verify"},a)).status,200);
 assert.equal((await req(env,path,"POST",{assetId:asset.id,action:"verify"},b)).status,404);
});
test("report observations are idempotent and distinguish user import from verified GitHub event",async()=>{
 const env=fixture(),a=await account(env,"a@example.org");
 const p=await (await req(env,"projects","POST",{name:"App"},a)).json();
 const path="projects/"+p.id;
 const report=await (await req(env,path+"/reports","POST",{commitSha:"a".repeat(40),modules:[{tool:"trivy",status:"completed",findings:1}]},a)).json();
 assert.equal(report.provenance,"manual");
 const finding={tool:"trivy",ruleId:"CVE-test",location:"Dockerfile",severity:"high",title:"Dependency alert"};
 for(let i=0;i<2;i++)assert.equal((await req(env,path+"/findings","POST",{reportId:report.id,findings:[finding]},a)).status,200);
 const rows=await (await req(env,path+"/findings","GET",undefined,a)).json();
 assert.equal(rows[0].occurrences,1);
 const detail=await (await req(env,path+"/findings/"+rows[0].id,"GET",undefined,a)).json();
 assert.equal(detail.observations.length,1);
});

test("runner credentials are project scoped, code only and revocable",async()=>{
 const env=fixture(),a=await account(env,"a@example.org"),b=await account(env,"b@example.org");
 const pa=await (await req(env,"projects","POST",{name:"A"},a)).json();
 const pb=await (await req(env,"projects","POST",{name:"B"},b)).json();
 const other=await (await req(env,"projects/"+pb.id+"/reports","POST",{modules:[]},b)).json();
 const created=await (await req(env,"projects/"+pa.id+"/runner","POST",{},a)).json();
 const upload=(path,body)=>handleSaas(new Request("https://flux.example.org/api/saas/runner/"+path,{method:"POST",headers:{"authorization":"Bearer "+created.token,"content-type":"application/json"},body:JSON.stringify(body)}),env,async()=>{});
 const report=await upload("report",{modules:[{tool:"trivy",status:"completed",findings:1}]});
 assert.equal(report.status,201);
 const rid=(await report.json()).id;
 const f={tool:"trivy",ruleId:"CVE-test",location:"Dockerfile",severity:"high",title:"Dependency alert"};
 assert.equal((await upload("findings",{reportId:other.id,findings:[f]})).status,404);
 assert.equal((await upload("findings",{reportId:rid,findings:[f]})).status,200);
 assert.equal((await upload("report",{modules:[{tool:"zap",status:"ok"}]})).status,422);
 assert.equal((await req(env,"projects/"+pa.id+"/runner","DELETE",{},a)).status,200);
 assert.equal((await upload("report",{modules:[]})).status,401);
});
test("viewer cannot mutate and can end session",async()=>{
 const env=fixture(),a=await account(env,"owner@example.org");
 assert.equal((await req(env,"members","POST",{email:"viewer@example.org",password:"long-example-password-123",role:"viewer"},a)).status,201);
 const l=await req(env,"login","POST",{email:"viewer@example.org",password:"long-example-password-123"});
 const v={cookie:l.headers.get("set-cookie").split(";")[0],csrf:(await l.json()).csrf};
 assert.equal((await req(env,"projects","POST",{name:"Not allowed"},v)).status,403);
 assert.equal((await req(env,"logout","POST",{},v)).status,200);
});

test("security agent enrollment, source scope, deduplication, tenant isolation and revocation",async()=>{
 const env=fixture(),a=await account(env,"security-a@example.org"),b=await account(env,"security-b@example.org");
 const p=await (await req(env,"projects","POST",{name:"Security"},a)).json();
 const path="projects/"+p.id+"/security";
 assert.equal((await req(env,path,"GET",undefined,b)).status,404);
 const enroll=await req(env,path,"POST",{name:"Sensor",source:"suricata"},a);
 assert.equal(enroll.status,201);const agent=await enroll.json();
 const event={id:"event-1",source:"suricata",kind:"alert",severity:"high",observed:Math.floor(Date.now()/1000),summary:"Signature 42"};
 const send=(e)=>handleSaas(new Request("https://flux.example.org/api/saas/security/events",{method:"POST",headers:{authorization:"Bearer "+agent.token,"content-type":"application/json"},body:JSON.stringify({events:[e]})}),env,async()=>{});
 assert.equal((await send({...event,source:"wazuh"})).status,422);
 assert.equal((await send(event)).status,200);
 assert.equal((await send(event)).status,200);
 const view=await (await req(env,path,"GET",undefined,a)).json();
 assert.equal(view.events.length,1);assert.equal(view.agents.length,1);assert.equal(view.agents[0].token_hash,undefined);
 assert.equal((await req(env,path,"DELETE",{id:agent.id},a)).status,200);
 assert.equal((await send(event)).status,401);
});

test("report comparison is tenant scoped and absence does not imply resolution",async()=>{
 const env=fixture(),a=await account(env,"compare-a@example.org"),b=await account(env,"compare-b@example.org");
 const p=await (await req(env,"projects","POST",{name:"Compare"},a)).json(),base="projects/"+p.id;
 const asset=await (await req(env,base+"/assets","POST",{kind:"repository",environment:"development",locator:"example/repo"},a)).json();
 const report=async()=> (await (await req(env,base+"/reports","POST",{assetId:asset.id,modules:[{tool:"gitleaks",status:"completed"}]},a)).json()).id;
 const before=await report(),after=await report();
 const item={tool:"gitleaks",ruleId:"secret-rule",location:"src/example.txt",severity:"high",title:"Example finding"};
 assert.equal((await req(env,base+"/findings","POST",{reportId:before,findings:[item]},a)).status,200);
 const path=base+"/reports/compare?before="+before+"&after="+after;
 assert.equal((await req(env,path,"GET",undefined,b)).status,404);
 const result=await (await req(env,path,"GET",undefined,a)).json();
 assert.equal(result.notObservedCount,1);assert.equal(result.newCount,0);
 assert.match(result.note,/não confirma/);
 const findings=await (await req(env,base+"/findings","GET",undefined,a)).json();
 assert.equal(findings[0].status,"open");
});

test("security operations correlates duplicate signals, isolates tenants and allows incident acknowledgement",async()=>{
 const env=fixture(),a=await account(env,"ops-a@example.org"),b=await account(env,"ops-b@example.org");
 const p=await (await req(env,"projects","POST",{name:"SOC"},a)).json(),base="projects/"+p.id;
 const agent=await (await req(env,base+"/security","POST",{name:"Sensor",source:"suricata"},a)).json();
 const event={id:"event-1",source:"suricata",kind:"alert",severity:"high",observed:Math.floor(Date.now()/1000),summary:"Signature 42"};
 const send=(e)=>handleSaas(new Request("https://flux.example.org/api/saas/security/events",{method:"POST",headers:{authorization:"Bearer "+agent.token,"content-type":"application/json"},body:JSON.stringify({events:[e]})}),env,async()=>{});
 assert.equal((await send(event)).status,200);assert.equal((await send(event)).status,200);
 assert.equal((await send({...event,id:"event-2"})).status,200);
 assert.equal((await req(env,base+"/incidents","GET",undefined,b)).status,404);
 const data=await (await req(env,base+"/incidents","GET",undefined,a)).json();
 assert.equal(data.incidents.length,1);assert.equal(data.incidents[0].occurrences,2);
 const inc=data.incidents[0];assert.equal(data.unread,1);assert.ok(inc.recommendation);
 assert.equal((await req(env,base+"/incidents","PATCH",{id:inc.id,action:"read"},a)).status,200);
 assert.equal((await (await req(env,base+"/incidents","GET",undefined,a)).json()).unread,0);
 assert.equal((await req(env,base+"/incidents","PATCH",{id:inc.id,status:"reviewing"},a)).status,200);
 assert.equal((await req(env,base+"/incidents","PATCH",{id:inc.id,status:"closed"},a)).status,200);
 await send({...event,id:"event-3"});
 const again=await (await req(env,base+"/incidents","GET",undefined,a)).json();
 assert.equal(again.unread,1);assert.equal(again.incidents[0].status,"open");assert.equal(again.incidents[0].occurrences,3);
 const dash=await (await req(env,"overview","GET",undefined,a)).json();
 assert.equal(dash.projects,1);assert.equal(dash.openIncidents,1);
});
test("owner recovery token is single use and revokes sessions",async()=>{
 const env=fixture(),a=await account(env,"recover@example.org");
 const reset=await req(env,"admin/recovery","POST",{email:"recover@example.org"});
 assert.equal(reset.status,201);const {token}=await reset.json();
 const data={token,password:"new-password-very-long-123"};
 assert.equal((await req(env,"recovery","POST",data)).status,200);
 assert.equal((await req(env,"recovery","POST",data)).status,422);
 assert.equal((await req(env,"session","GET",undefined,a)).status,401);
 assert.equal((await req(env,"login","POST",{email:"recover@example.org",password:data.password})).status,200);
});
test("commercial plan is descriptive and defaults to free core",async()=>{
 const env=fixture(),a=await account(env,"plan@example.org");
 const plan=await (await req(env,"plan","GET",undefined,a)).json();
 assert.equal(plan.plan,"core");assert.equal(plan.billingRequired,false);
 assert.equal((await req(env,"plan","POST",{plan:"pro"},a)).status,404);
 assert.equal((await req(env,"admin/plan","POST",{workspaceId:(await (await req(env,"session","GET",undefined,a)).json()).workspaceId,plan:"pro"})).status,200);
 assert.equal((await (await req(env,"plan","GET",undefined,a)).json()).plan,"pro");
});

test("workspace session alone cannot access administrator recovery or customer metadata",async()=>{
 const env=fixture(),a=await account(env,"restricted@example.org");
 const deny=async()=>{throw Object.assign(new Error("Faça login administrativo"),{status:401})};
 const headers={"content-type":"application/json","origin":"https://flux.example.org",cookie:a.cookie,"x-csrf-token":a.csrf};
 for(const [path,method,data] of [["admin/organizations","GET"],["admin/recovery","POST",{email:"restricted@example.org"}],["admin/plan","POST",{plan:"pro"}]]){
  const response=await handleSaas(new Request("https://flux.example.org/api/saas/"+path,{method,headers,body:data?JSON.stringify(data):undefined}),env,deny);
  assert.equal(response.status,401);
 }
});

test("email verification, opt-in and private self-service recovery",async()=>{
 const env=fixture(),a=await account(env,"mail@example.org"),sent=[];
 env.SAAS_MAIL_SEND=async message=>{sent.push(message)};
 assert.equal((await req(env,"recovery/request","POST",{email:"mail@example.org"})).status,200);
 assert.equal(sent.length,0);
 assert.equal((await req(env,"email/verify/request","POST",{},a)).status,200);
 assert.equal(sent.length,1);assert.equal(sent[0].to,"mail@example.org");
 assert.equal((await req(env,"email/verify/confirm","POST",{token:sent[0].token},a)).status,200);
 assert.equal((await req(env,"email/preferences","POST",{alerts:true},a)).status,200);
 assert.equal((await req(env,"recovery/request","POST",{email:"unknown@example.org"})).status,200);
 assert.equal((await req(env,"recovery/request","POST",{email:"mail@example.org"})).status,200);
 assert.equal(sent.length,2);
 assert.equal((await req(env,"recovery","POST",{token:sent[1].token,password:"another-long-password-123"})).status,200);
 assert.equal((await req(env,"session","GET",undefined,a)).status,401);
});
test("optional billing is administrator controlled and isolated",async()=>{
 const env=fixture(),a=await account(env,"billing-a@example.org"),b=await account(env,"billing-b@example.org");
 const w=(await (await req(env,"session","GET",undefined,a)).json()).workspaceId;
 assert.equal((await req(env,"admin/billing","POST",{workspaceId:w,amountCents:1000,due:"2027-01-01",description:"Suporte opcional"})).status,201);
 const own=await (await req(env,"billing","GET",undefined,a)).json();
 assert.equal(own.length,1);assert.equal(own[0].amount_cents,1000);
 assert.equal((await (await req(env,"billing","GET",undefined,b)).json()).length,0);
 assert.equal((await req(env,"billing","POST",{id:own[0].id,status:"paid"},a)).status,404);
 assert.equal((await req(env,"admin/billing","PATCH",{workspaceId:w,id:own[0].id,status:"paid"})).status,200);
 assert.equal((await (await req(env,"billing","GET",undefined,a)).json())[0].status,"paid");
});

test("native mail: signup confirmation, links, notices and no secret in the log",async t=>{
 const {compose,mailEnabled}=await import("../cloudflare/saas-mail.mjs"),sent=[],logs=[];
 const old=console.error;console.error=(...x)=>logs.push(x.join(" "));t.after(()=>{console.error=old});
 const env=fixture();Object.assign(env,{SAAS_SIGNUP:"1",SITE_ORIGIN:"https://blindora.example.org",EMAIL_FROM:"contato@example.org",LEGAL_EMAIL:"dono@example.org",EMAIL:{send:async m=>{sent.push(m);return {messageId:"1"}}}});
 const r=await req(env,"signup","POST",{name:"Ana",email:"ana@example.org",password:"cafe-azul-22",terms:true});assert.equal(r.status,201);
 assert.equal(sent.length,2);const m=sent[0];
 assert.equal(sent[1].to,"dono@example.org");assert.match(sent[1].subject,/^Novo cadastro na Blindora: ana@example\.org$/);assert.ok(sent[1].text.includes("/saas#admin")&&!/[a-f0-9]{64}/.test(sent[1].text));
 assert.deepEqual([m.to,m.from.email,m.replyTo],["ana@example.org","contato@example.org","dono@example.org"]);
 const token=/#confirmar-email=([a-f0-9]{64})/.exec(m.text)[1];assert.ok(m.html.includes(token)&&m.text.includes("https://blindora.example.org/saas#"));
 const a={cookie:r.headers.get("set-cookie").split(";")[0],csrf:(await r.json()).csrf};
 const p=await (await req(env,"email/verify/confirm","POST",{token},a)).json();assert.deepEqual([p.verified,p.alerts],[true,true]);
 assert.equal((await req(env,"recovery/request","POST",{email:"ana@example.org"})).status,200);assert.match(sent[2].text,/#nova-senha=[a-f0-9]{64}/);
 // A mail failure never stops the signup, and neither address nor token reaches the log.
 env.EMAIL.send=async()=>{throw Object.assign(Error("ana2@example.org"),{code:"E_RATE_LIMIT_EXCEEDED"})};
 assert.equal((await req(env,"signup","POST",{name:"B",email:"ana2@example.org",password:"cafe-azul-22",terms:true})).status,201);
 assert.deepEqual(logs,["mail verify E_RATE_LIMIT_EXCEEDED","mail signup E_RATE_LIMIT_EXCEEDED"]);
 const no=compose(env,{type:"decision",host:"a.com",approved:false,note:"<b>x</b>"});assert.ok(!no.html.includes("<b>x")&&no.text.includes("Motivo"));
 assert.equal(mailEnabled({EMAIL:{send(){}}}),false);
});
test("digest is opt-in, scoped and sends only counts once daily",async()=>{
 const {deliverDigests}=await import("../cloudflare/saas-mail.mjs");
 const env=fixture(),a=await account(env,"digest-a@example.org"),b=await account(env,"digest-b@example.org"),sent=[];
 env.SAAS_MAIL_SEND=async message=>sent.push(message);
 for(const user of [a,b]){
  await req(env,"email/verify/request","POST",{},user);
  assert.equal((await req(env,"email/verify/confirm","POST",{token:sent.at(-1).token},user)).status,200);
  await req(env,"email/preferences","POST",{alerts:true},user);
 }
 const p=await (await req(env,"projects","POST",{name:"SOC"},a)).json();
 const agent=await (await req(env,"projects/"+p.id+"/security","POST",{name:"Sensor",source:"suricata"},a)).json();
 const send=async events=>handleSaas(new Request("https://flux.example.org/api/saas/security/events",{method:"POST",headers:{authorization:"Bearer "+agent.token,"content-type":"application/json"},body:JSON.stringify({events})}),env,async()=>{});
 const stamp=Math.floor(Date.now()/1000);
 for(let i=0;i<25;i++){
  const events=Array.from({length:20},(_,j)=>({id:"load-"+(i*20+j),source:"suricata",kind:"alert",severity:"high",observed:stamp,summary:"Private test signal "+(j%5)}));
  assert.equal((await send(events)).status,200);
  assert.equal((await send(events)).status,200);
 }
 const view=await (await req(env,"projects/"+p.id+"/incidents","GET",undefined,a)).json();
 assert.equal(view.incidents.length,5);assert.equal(view.incidents.reduce((n,i)=>n+i.occurrences,0),500);
 assert.equal((await deliverDigests(env)).sent,1);assert.equal((await deliverDigests(env)).sent,0);
 assert.deepEqual(sent.filter(x=>x.type==="digest"),[{type:"digest",to:"digest-a@example.org",count:5}]);
 const other=await (await req(env,"overview","GET",undefined,b)).json();assert.equal(other.openIncidents,0);
});
