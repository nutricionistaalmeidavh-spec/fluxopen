import test from "node:test";
import assert from "node:assert/strict";
import {DatabaseSync} from "node:sqlite";
import {readFileSync} from "node:fs";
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

test("signed GitHub delivery is scoped to verified repository and deduplicated",async()=>{
 const env=fixture();env.SAAS_GH_WEBHOOK_SECRET="test-secret-".repeat(4);
 const a=await account(env,"a@example.org"),b=await account(env,"b@example.org");
 const p=await (await req(env,"projects","POST",{name:"App"},a)).json();
 const who=await (await req(env,"session","GET",undefined,a)).json();
 env.sql.prepare("INSERT INTO saas_github_connections(workspace_id,project_id,installation_id,repository_id,full_name,default_branch,connected) VALUES (?,?,?,?,?,?,?)").run(who.workspaceId,p.id,111,222,"owner/repo","main",1);
 const payload=JSON.stringify({installation:{id:111},repository:{id:222},ref:"refs/heads/main",after:"a".repeat(40),secret:"not persisted"});
 const enc=new TextEncoder(),key=await crypto.subtle.importKey("raw",enc.encode(env.SAAS_GH_WEBHOOK_SECRET),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
 const signature="sha256="+Array.from(new Uint8Array(await crypto.subtle.sign("HMAC",key,enc.encode(payload))),x=>x.toString(16).padStart(2,"0")).join("");
 const deliver=s=>handleSaas(new Request("https://flux.example.org/api/saas/github/webhook",{method:"POST",headers:{"x-hub-signature-256":s,"x-github-event":"push","x-github-delivery":"delivery-1"},body:payload}),env,async()=>{});
 assert.equal((await deliver("invalid")).status,403);
 assert.equal((await deliver(signature)).status,200);
 assert.equal((await deliver(signature)).status,200);
 const result=await (await req(env,"projects/"+p.id+"/github","GET",undefined,a)).json();
 assert.equal(result.events.length,1);assert.equal(result.connections.length,1);
 assert.ok(!JSON.stringify(result).includes("not persisted"));
 assert.equal((await req(env,"projects/"+p.id+"/github","GET",undefined,b)).status,404);
});

test("authorization requires an actual matching DNS proof and stays tenant scoped",async()=>{
 const env=fixture(),a=await account(env,"a@example.org"),b=await account(env,"b@example.org");
 const p=await (await req(env,"projects","POST",{name:"App"},a)).json();
 const asset=await (await req(env,"projects/"+p.id+"/assets","POST",{kind:"web",environment:"production",locator:"https://example.org/"},a)).json();
 const path="projects/"+p.id+"/authorization";
 const challenge=await (await req(env,path,"POST",{assetId:asset.id,action:"challenge",reference:"Authorized by system owner"},a)).json();
 env.SAAS_RESOLVE_TXT=async()=>["wrong"];
 assert.equal((await req(env,path,"POST",{assetId:asset.id,action:"verify"},a)).status,422);
 env.SAAS_RESOLVE_TXT=async name=>{assert.equal(name,"_fluxopen-verification.example.org");return [challenge.value]};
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
