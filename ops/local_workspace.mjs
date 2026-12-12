import {deliverDigests} from "../cloudflare/saas-mail.mjs";
// Node 24+ / SQLite self-hosted runtime for the Cloudflare-compatible workspace.
import {DatabaseSync} from "node:sqlite";
import {readFileSync} from "node:fs";
import {createServer} from "node:http";
import {resolve} from "node:path";
import {pathToFileURL} from "node:url";
import {resolveTxt} from "node:dns/promises";
import worker from "../cloudflare/worker.mjs";

export function sqliteBinding(filename){
 const db=new DatabaseSync(filename);
 db.exec("PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;");
 for(const schema of ["schema.sql","saas-schema.sql"])db.exec(readFileSync(new URL("../cloudflare/"+schema,import.meta.url),"utf8"));
 function prepare(sql){
  const build=(args=[])=>{
   const s=db.prepare(sql);
   const run=()=>{const result=s.run(...args);return {meta:{changes:Number(result.changes),last_row_id:Number(result.lastInsertRowid)}}};
   return {bind:(...a)=>build(a),first:async()=>s.get(...args)||null,all:async()=>({results:s.all(...args)}),run:async()=>run(),_run:run};
  };
  return build();
 }
 return {prepare,close:()=>db.close(),batch:async statements=>{
  db.exec("BEGIN IMMEDIATE");
  try{const results=statements.map(s=>s._run());db.exec("COMMIT");return results;}
  catch(e){db.exec("ROLLBACK");throw e;}
 }};
}
export function start(){
 const port=Number(process.env.PORT||8787);
 if(!Number.isInteger(port)||port<1||port>65535)throw Error("PORT inválida");
 const origin=new URL(process.env.PUBLIC_ORIGIN||"http://localhost:"+port);
 if(origin.pathname!=="/"||origin.search||origin.hash||origin.username||origin.password||!(origin.protocol==="https:"||(origin.protocol==="http:"&&origin.hostname==="localhost")))throw Error("PUBLIC_ORIGIN exige HTTPS ou localhost");
 if((process.env.ADMIN_PASSWORD||"").length<12)throw Error("Configure ADMIN_PASSWORD");
 const DB=sqliteBinding(resolve(process.env.FLUXOPEN_DB||"fluxopen-workspace.sqlite"));
 const env={...process.env,DB,SAAS_ENABLED:"1",SAAS_LOCAL_RUNTIME:"1",SAAS_RESOLVE_TXT:async name=>{
  try{return (await resolveTxt(name)).map(parts=>parts.join(""))}catch{return []}
 }};
 const server=createServer(async(req,res)=>{
  try{
   if(!req.url?.startsWith("/")||req.url.startsWith("//")){res.writeHead(400).end();return;}
   const url=new URL(req.url,origin);
   const chunks=[];let length=0;
   for await(const part of req){length+=part.length;if(length>262144){res.writeHead(413).end();return;}chunks.push(part);}
   const headers=new Headers();
   for(const [name,value] of Object.entries(req.headers)){if(value!==undefined&&name!=="cf-connecting-ip")headers.set(name,Array.isArray(value)?value.join(", "):value)}
   // Do not trust arbitrary forwarded IP headers; configure a local trusted proxy separately.
   headers.set("cf-connecting-ip",req.socket.remoteAddress||"local");
   const response=await worker.fetch(new Request(url,{method:req.method,headers,body:["GET","HEAD"].includes(req.method)?undefined:Buffer.concat(chunks)}),env);
   res.writeHead(response.status,Object.fromEntries(response.headers));res.end(Buffer.from(await response.arrayBuffer()));
  }catch{if(!res.headersSent)res.writeHead(500);res.end("Erro interno");}
 });
 const timer=setInterval(()=>deliverDigests(env).catch(()=>console.error("Falha na rotina de e-mail")),600000);timer.unref();server.on("close",()=>clearInterval(timer));
 server.listen(port,"127.0.0.1",()=>console.log("FluxOpen Workspace:",origin.origin+"/saas"));
 return server;
}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href)start();
