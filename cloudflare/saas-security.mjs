// Opt-in endpoint telemetry. Agents cannot read data or submit scanner jobs.
const sources=new Map([["agent",new Set(["inventory","heartbeat","security"])],["wazuh",new Set(["alert"])],["osquery",new Set(["inventory","security"])],["suricata",new Set(["alert"])],["clamav",new Set(["alert","health"])],["defender",new Set(["alert","health"])],["monitor",new Set(["http","tls"])]]);
const fail=(status,message)=>{throw Object.assign(new Error(message),{status})};
const now=()=>Math.floor(Date.now()/1000);
const q=(env,sql,...args)=>env.DB.prepare(sql).bind(...args);
const hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,"0")).join("");
const hash=async s=>hex(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(s)));
const token=()=>hex(crypto.getRandomValues(new Uint8Array(32)));
const str=(v,max)=>{if(typeof v!=="string"||!v.trim()||v.length>max||/[\x00-\x1f\x7f]/.test(v))fail(422,"Campo de telemetria inválido");return v.trim()};
export function normalizeEvent(b){
 if(!b||!sources.get(b.source)?.has(b.kind)||!["info","low","medium","high","critical"].includes(b.severity))fail(422,"Tipo de evento inválido");
 if(!Number.isSafeInteger(b.observed)||b.observed<0)fail(422,"Data inválida");
 const e={id:str(b.id,100),source:b.source,kind:b.kind,severity:b.severity,observed:b.observed,summary:str(b.summary,240)};
 for(const [key,min,max] of [["statusCode",100,599],["latencyMs",0,120000],["expiresAt",0,4102444800]]){
  if(b[key]!==undefined){if(b.source!=="monitor"||!Number.isSafeInteger(b[key])||b[key]<min||b[key]>max)fail(422,"Métrica inválida");e[key]=b[key]}
 }
 return e;
}
export async function enrollAgent(env,user,pid,b){
 if(user.role!=="owner")fail(403,"Apenas responsável");
 if(!sources.has(b.source))fail(422,"Fonte inválida");
 const name=str(b.name,100),id=crypto.randomUUID(),secret=token(),expires=now()+30*86400;
 await q(env,"INSERT INTO saas_security_agents(workspace_id,project_id,id,name,source,token_hash,expires,created) VALUES (?,?,?,?,?,?,?,?)",user.workspace_id,pid,id,name,b.source,await hash(secret),expires,now()).run();
 return {id,token:secret,expires};
}
export async function agentEvents(req,env,readBody){
 const secret=req.headers.get("authorization")?.match(/^Bearer ([a-f0-9]{64})$/)?.[1];
 if(!secret)fail(401,"Credencial inválida");
 const a=await q(env,"SELECT workspace_id,project_id,id,source FROM saas_security_agents WHERE token_hash=? AND expires>? AND revoked=0",await hash(secret),now()).first();
 if(!a)fail(401,"Credencial inválida ou expirada");
 const b=await readBody(req);
 if(!Array.isArray(b.events)||b.events.length<1||b.events.length>20)fail(422,"Envie de 1 a 20 eventos");
 const events=b.events.map(normalizeEvent),t=now();
 if(events.some(e=>e.source!==a.source||e.observed>t+300||e.observed<t-30*86400))fail(422,"Fonte ou data fora do escopo");
 for(const e of events){
  // Recheck credential validity in the insert itself, including concurrent revocation.
  await q(env,"INSERT INTO saas_security_events(workspace_id,project_id,agent_id,event_id,source,kind,severity,observed,received,summary,metrics) SELECT workspace_id,project_id,id,?,?,?,?,?,?,?,? FROM saas_security_agents WHERE workspace_id=? AND project_id=? AND id=? AND revoked=0 AND expires>? ON CONFLICT(workspace_id,project_id,agent_id,event_id) DO NOTHING",e.id,e.source,e.kind,e.severity,e.observed,t,e.summary,JSON.stringify({statusCode:e.statusCode,latencyMs:e.latencyMs,expiresAt:e.expiresAt}),a.workspace_id,a.project_id,a.id,t).run();
 }
 await q(env,"UPDATE saas_security_agents SET last_seen=? WHERE workspace_id=? AND project_id=? AND id=? AND revoked=0",t,a.workspace_id,a.project_id,a.id).run();
 return {received:events.length};
}
export async function securityView(env,user,pid){
 const scope=[user.workspace_id,pid];
 const agents=(await q(env,"SELECT id,name,source,expires,created,last_seen,revoked FROM saas_security_agents WHERE workspace_id=? AND project_id=? ORDER BY created DESC LIMIT 100",...scope).all()).results;
 const events=(await q(env,"SELECT agent_id,event_id,source,kind,severity,observed,received,summary,metrics FROM saas_security_events WHERE workspace_id=? AND project_id=? ORDER BY received DESC,event_id LIMIT 200",...scope).all()).results;
 return {agents,events:events.map(e=>({...e,metrics:JSON.parse(e.metrics)}))};
}
export async function revokeAgent(env,user,pid,b){
 if(user.role!=="owner")fail(403,"Apenas responsável");
 const id=str(b.id,36);
 await q(env,"UPDATE saas_security_agents SET revoked=1 WHERE workspace_id=? AND project_id=? AND id=?",user.workspace_id,pid,id).run();
 return {ok:true};
}
