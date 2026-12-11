import test from "node:test";
import assert from "node:assert/strict";
import {DatabaseSync} from "node:sqlite";
import {readFileSync} from "node:fs";
import {handleSaas} from "../cloudflare/saas.mjs";
function fixture(){
 const sql=new DatabaseSync(":memory:");
 sql.exec(readFileSync(new URL("../cloudflare/saas-schema.sql",import.meta.url),"utf8"));
 const DB={prepare(q){return {bind(...a){const s=sql.prepare(q);return {first:async()=>s.get(...a)||null,all:async()=>({results:s.all(...a)}),run:async()=>({meta:s.run(...a)})}}}}};
 return {DB,SAAS_ENABLED:"1"};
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
