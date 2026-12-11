/**
 * FluxOpen SaaS layer: client accounts, domain ownership, plans, Asaas billing,
 * AI triage, passive validation, recurring scans, diff and alerts.
 *
 * Invariants (docs/ENGINEERING_GUARDRAILS.md):
 *  - the signed report stored in scans.report is never rewritten; everything
 *    derived from it lives in scan_insights;
 *  - a client can only scan a host whose ownership was proven (DNS TXT or file);
 *  - recurring scans are passive only;
 *  - nothing paid is mandatory: AI and billing are optional bindings/secrets.
 */
export const PLANS = {
  free:     {name:"Grátis",   price:0,      targets:1,  scansPerMonth:3,   active:false, ai:false, schedule:null},
  pro:      {name:"Pro",      price:39.90,  targets:5,  scansPerMonth:40,  active:true,  ai:true,  schedule:"weekly"},
  business: {name:"Agência",  price:119.90, targets:25, scansPerMonth:250, active:true,  ai:true,  schedule:"daily"}
};
export const ADMIN_PLAN = {name:"Administrador",price:0,targets:Infinity,scansPerMonth:Infinity,active:true,ai:true,schedule:"daily"};
const PASSIVE_TOOLS = ["zap","subfinder","httpx","katana","testssl"];
const VERIFY_TTL = 30*86400;
const TAKEOVER_AFTER = 86400;
const enc = new TextEncoder();
const epoch = () => Math.floor(Date.now()/1000);
const hex = bytes => [...new Uint8Array(bytes)].map(b=>b.toString(16).padStart(2,"0")).join("");
const rand = n => { const a=new Uint8Array(n); crypto.getRandomValues(a); return a; };
const b64 = arr => btoa(String.fromCharCode(...new Uint8Array(arr)));

export class SaasError extends Error { constructor(status,message){super(message);this.status=status;} }
const fail = (status,message) => { throw new SaasError(status,message); };

/* ---------------------------------------------------------------- accounts */
export function validEmail(email){
  return typeof email==="string"&&email.length<=254&&email.trim()===email&&/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}
async function pbkdf2(password,salt,iterations){
  // Workers cap PBKDF2 at 100k iterations.
  const key=await crypto.subtle.importKey("raw",enc.encode(password),{name:"PBKDF2"},false,["deriveBits"]);
  return b64(await crypto.subtle.deriveBits({name:"PBKDF2",salt:enc.encode(salt),iterations,hash:"SHA-256"},key,256));
}
function constantEqual(a,b){
  if(typeof a!=="string"||typeof b!=="string"||a.length!==b.length)return false;
  let d=0;for(let i=0;i<a.length;i++)d|=a.charCodeAt(i)^b.charCodeAt(i);return d===0;
}
export async function createUser(env,{email,password,name}){
  if(!validEmail(email))fail(422,"Informe um e-mail válido");
  if(typeof password!=="string"||password.length<10||password.length>128)fail(422,"A senha precisa ter de 10 a 128 caracteres");
  const display=typeof name==="string"?name.trim().slice(0,80):"";
  const salt=hex(rand(16)),iterations=100000;
  const hash=await pbkdf2(password,salt,iterations);
  try{
    const r=await env.DB.prepare("INSERT INTO users(email,name,salt,password_hash,iterations,created,plan,plan_until) VALUES (?,?,?,?,?,?,'free',0)")
      .bind(email.toLowerCase(),display,salt,hash,iterations,epoch()).run();
    return {id:r.meta.last_row_id,email:email.toLowerCase()};
  }catch(e){
    if(String(e).includes("UNIQUE"))fail(409,"Este e-mail já tem conta. Use Entrar.");
    throw e;
  }
}
export async function checkUser(env,email,password){
  if(typeof email!=="string"||typeof password!=="string"||password.length>256)return null;
  const row=await env.DB.prepare("SELECT id,salt,password_hash,iterations FROM users WHERE email=?").bind(email.trim().toLowerCase()).first();
  if(!row){await pbkdf2(password,"timing-equalizer",100000);return null;}
  return constantEqual(await pbkdf2(password,row.salt,row.iterations),row.password_hash)?row.id:null;
}
export async function rateLimit(env,key,max,windowSeconds){
  const now=epoch(),k=hex(await crypto.subtle.digest("SHA-256",enc.encode(key)));
  const s=await env.DB.prepare("SELECT attempts,first_attempt FROM login_failures WHERE ip_hash=?").bind(k).first();
  const fresh=!s||now-s.first_attempt>=windowSeconds;
  if(!fresh&&s.attempts>=max)fail(429,"Muitas tentativas. Aguarde alguns minutos.");
  await env.DB.prepare("INSERT INTO login_failures(ip_hash,attempts,first_attempt) VALUES (?,?,?) ON CONFLICT(ip_hash) DO UPDATE SET attempts=excluded.attempts,first_attempt=excluded.first_attempt")
    .bind(k,fresh?1:s.attempts+1,fresh?now:s.first_attempt).run();
}

/* ------------------------------------------------------------------- plans */
export async function loadUser(env,id){
  return await env.DB.prepare("SELECT id,email,name,plan,plan_until,pending_plan,alert_webhook,asaas_subscription_id FROM users WHERE id=?").bind(id).first();
}
export function effectivePlanKey(user,now=epoch()){
  if(!user)return "free";
  return user.plan&&user.plan!=="free"&&PLANS[user.plan]&&Number(user.plan_until)>now?user.plan:"free";
}
export function planFor(viewer,user){
  if(viewer.role==="admin")return ADMIN_PLAN;
  return PLANS[effectivePlanKey(user)];
}
function monthStart(now=epoch()){const d=new Date(now*1000);return Math.floor(Date.UTC(d.getUTCFullYear(),d.getUTCMonth(),1)/1000);}
export async function usage(env,ownerId){
  const [t,s]=await Promise.all([
    env.DB.prepare("SELECT COUNT(*) AS n FROM targets WHERE owner_id=?").bind(ownerId).first(),
    env.DB.prepare("SELECT COUNT(*) AS n FROM scans WHERE owner_id=? AND started>=?").bind(ownerId,monthStart()).first()
  ]);
  return {targets:t?.n||0,scansThisMonth:s?.n||0};
}
export async function enforceScanQuota(env,viewer,mode){
  if(viewer.role==="admin")return;
  const user=await loadUser(env,viewer.userId);
  const plan=planFor(viewer,user);
  if(mode==="active"&&!plan.active)fail(402,"Testes ativos fazem parte dos planos pagos. Veja Minha conta → Plano.");
  const u=await usage(env,viewer.userId);
  if(u.scansThisMonth>=plan.scansPerMonth)fail(402,"Limite de "+plan.scansPerMonth+" auditorias do mês atingido no plano "+plan.name+".");
}
export async function enforceTargetQuota(env,viewer){
  if(viewer.role==="admin")return;
  const user=await loadUser(env,viewer.userId);
  const plan=planFor(viewer,user);
  const u=await usage(env,viewer.userId);
  if(u.targets>=plan.targets)fail(402,"Seu plano "+plan.name+" permite "+plan.targets+" domínio(s). Faça upgrade em Minha conta.");
}

/* ------------------------------------------------------- domain ownership */
export function verificationInstructions(target){
  const u=new URL(target.url);
  return {
    token:target.verify_token,
    dns:{type:"TXT",name:"_fluxopen-challenge."+u.hostname,value:"fluxopen-verify="+target.verify_token},
    file:{url:u.origin+"/.well-known/fluxopen-verification.txt",content:"fluxopen-verify="+target.verify_token},
    verified_at:target.verified_at||null,
    method:target.verify_method||null,
    expires_at:target.verified_at?target.verified_at+VERIFY_TTL:null
  };
}
export async function checkDnsTxt(host,token,fetcher=fetch){
  const name="_fluxopen-challenge."+host;
  const r=await fetcher("https://cloudflare-dns.com/dns-query?name="+encodeURIComponent(name)+"&type=TXT",{headers:{accept:"application/dns-json"}});
  if(!r.ok)return false;
  const data=await r.json();
  return (data.Answer||[]).some(a=>a&&a.type===16&&String(a.data||"").replace(/"\s*"/g,"").replace(/"/g,"").trim()==="fluxopen-verify="+token);
}
export async function checkFile(origin,token,fetcher=fetch){
  const r=await fetcher(origin+"/.well-known/fluxopen-verification.txt",{redirect:"manual",headers:{"User-Agent":"FluxOpen-Verification/1.0"}});
  if(r.status!==200)return false;
  const body=(await r.text()).slice(0,2000);
  return body.split(/\r?\n/).some(line=>line.trim()==="fluxopen-verify="+token);
}
export async function verifyTarget(env,target,fetcher=fetch){
  if(!target.verify_token)fail(422,"Alvo sem token de verificação");
  const u=new URL(target.url);
  let method=null;
  try{if(await checkDnsTxt(u.hostname,target.verify_token,fetcher))method="dns";}catch{}
  if(!method){try{if(await checkFile(u.origin,target.verify_token,fetcher))method="file";}catch{}}
  if(!method)return {verified:false};
  const now=epoch();
  await env.DB.prepare("UPDATE targets SET verified_at=?,verify_method=? WHERE id=?").bind(now,method,target.id).run();
  return {verified:true,method,verified_at:now};
}
/** Clients may only scan hosts they proved they control. Re-checks after 30 days. */
export async function ensureOwnership(env,viewer,target,fetcher=fetch){
  if(viewer.role==="admin"&&!target.owner_id)return;
  if(target.verified_at&&epoch()-target.verified_at<VERIFY_TTL)return;
  const r=await verifyTarget(env,target,fetcher);
  if(!r.verified)fail(403,"Domínio não verificado. Publique o registro TXT ou o arquivo de verificação em Minha conta → Domínios.");
}
export function newVerifyToken(){return hex(rand(16));}
/** Unverified squatting must not block the real owner forever. */
export async function claimConflictingTarget(env,url,ownerId){
  const row=await env.DB.prepare("SELECT id,owner_id,verified_at,created FROM targets WHERE url=?").bind(url).first();
  if(!row)return null;
  if(row.owner_id===ownerId)fail(409,"URL já cadastrada na sua conta");
  if(row.verified_at||epoch()-row.created<TAKEOVER_AFTER)fail(409,"Esta URL já está em verificação por outra conta. Tente novamente em 24 h.");
  const token=newVerifyToken();
  await env.DB.prepare("UPDATE targets SET owner_id=?,verify_token=?,verified_at=NULL,verify_method=NULL,created=? WHERE id=? AND verified_at IS NULL")
    .bind(ownerId,token,epoch(),row.id).run();
  return {id:row.id,token};
}

/* ------------------------------------------------- diff between scans */
function stripQuery(u){try{const x=new URL(u);return x.origin+x.pathname}catch{return String(u||"").split("?")[0]}}
export function fingerprint(f){return [f.tool,f.rule_id||"",String(f.title||"").toLowerCase().trim(),stripQuery(f.url)].join("|");}
export function diffFindings(current,previous){
  const prev=new Map((previous||[]).map(f=>[fingerprint(f),f]));
  const cur=new Map((current||[]).map(f=>[fingerprint(f),f]));
  const added=[],still=[],resolved=[];
  for(const [k,f] of cur)(prev.has(k)?still:added).push(f);
  for(const [k,f] of prev)if(!cur.has(k))resolved.push(f);
  return {baseline:previous!==null,added,unchanged:still.length,resolved};
}

/* ------------------------------------------- passive header validation */
const HEADER_RULES = [
  {match:f=>f.tool==="zap"&&f.rule_id==="10035"||/strict-transport-security/i.test(f.title), check:h=>!h.has("strict-transport-security"), label:"Cabeçalho HSTS ausente"},
  {match:f=>f.tool==="zap"&&["10038","10055"].includes(f.rule_id)||/content security policy/i.test(f.title), check:h=>!h.has("content-security-policy"), label:"CSP ausente"},
  {match:f=>f.tool==="zap"&&f.rule_id==="10020"||/anti-clickjacking|x-frame-options/i.test(f.title), check:h=>!h.has("x-frame-options")&&!/frame-ancestors/i.test(h.get("content-security-policy")||""), label:"Proteção contra clickjacking ausente"},
  {match:f=>f.tool==="zap"&&f.rule_id==="10021"||/x-content-type-options/i.test(f.title), check:h=>(h.get("x-content-type-options")||"").toLowerCase()!=="nosniff", label:"X-Content-Type-Options ausente"},
  {match:f=>f.tool==="zap"&&f.rule_id==="10037"||/x-powered-by/i.test(f.title), check:h=>h.has("x-powered-by"), label:"X-Powered-By expõe tecnologia"},
  {match:f=>f.tool==="zap"&&f.rule_id==="10036"||/server leaks version/i.test(f.title), check:h=>/\d/.test(h.get("server")||""), label:"Header Server expõe versão"}
];
/** One GET to the verified root URL; confirms or refutes header-type findings. No payloads. */
export async function passiveValidation(url,findings,fetcher=fetch){
  let headers;
  try{
    const r=await fetcher(url,{redirect:"manual",headers:{"User-Agent":"FluxOpen-Validation/1.0"}});
    headers=r.headers;
  }catch{return {checked:false,results:[]}}
  const results=[];
  findings.forEach((f,index)=>{
    const rule=HEADER_RULES.find(r=>r.match(f));
    if(rule)results.push({index,check:rule.label,status:rule.check(headers)?"confirmado":"nao_reproduzido"});
  });
  return {checked:true,results};
}

/* ----------------------------------------------------------- AI triage */
function redact(s){return String(s||"").replace(/([?&][^=&#]+=)[^&#\s]*/g,"$1***").slice(0,400);}
export function buildTriagePrompt(report,validation){
  const items=(report.findings||[]).slice(0,40).map((f,i)=>({i,tool:f.tool,rule:f.rule_id||"",severity:f.severity,title:redact(f.title),url:redact(f.url),detail:redact(f.description),occurrences:f.occurrences||1,
    validation:(validation?.results||[]).find(v=>v.index===i)?.status||null}));
  return [
    {role:"system",content:"Você é um analista de segurança de aplicações web que escreve para donos de pequenas empresas brasileiras. "+
      "Recebe achados de scanners automáticos (ZAP, Nuclei, testssl etc.). Para cada achado classifique: 'provavel_real', 'provavel_falso_positivo' ou 'inconclusivo'. "+
      "Se 'validation' for 'confirmado', o achado foi reproduzido: use 'provavel_real'. Se for 'nao_reproduzido', tenda a falso positivo. "+
      "Explique em português simples o risco e a correção. Passos de validação devem ser manuais e não destrutivos. "+
      "Responda SOMENTE com JSON: {\"resumo\":string,\"nota\":0-100,\"itens\":[{\"i\":number,\"veredito\":string,\"confianca\":\"baixa|media|alta\",\"explicacao\":string,\"correcao\":string,\"como_validar\":string}]}"},
    {role:"user",content:JSON.stringify({site:report.url,status:report.status,achados:items})}
  ];
}
export function parseTriage(text){
  if(typeof text!=="string")text=JSON.stringify(text||{});
  const start=text.indexOf("{"),end=text.lastIndexOf("}");
  if(start<0||end<=start)return null;
  let data;try{data=JSON.parse(text.slice(start,end+1));}catch{return null;}
  const verdicts=new Set(["provavel_real","provavel_falso_positivo","inconclusivo"]);
  const itens=(Array.isArray(data.itens)?data.itens:[]).filter(x=>x&&Number.isInteger(x.i)).slice(0,40).map(x=>({
    i:x.i,veredito:verdicts.has(x.veredito)?x.veredito:"inconclusivo",
    confianca:["baixa","media","alta"].includes(x.confianca)?x.confianca:"baixa",
    explicacao:String(x.explicacao||"").slice(0,800),correcao:String(x.correcao||"").slice(0,800),como_validar:String(x.como_validar||"").slice(0,500)
  }));
  const nota=Number(data.nota);
  return {resumo:String(data.resumo||"").slice(0,1500),nota:Number.isFinite(nota)?Math.max(0,Math.min(100,Math.round(nota))):null,itens};
}
/** Workers AI binding (free tier) or any OpenAI-compatible endpoint. Returns null when not configured. */
export async function runTriage(env,report,validation,fetcher=fetch){
  if(!(report.findings||[]).length)return {resumo:"Nenhum achado reportado pelos scanners nesta execução. Isso não garante ausência de falhas.",nota:null,itens:[],model:"none"};
  const messages=buildTriagePrompt(report,validation);
  if(env.AI_API_URL&&env.AI_API_KEY){
    const model=env.AI_MODEL||"gpt-4o-mini";
    const r=await fetcher(env.AI_API_URL,{method:"POST",headers:{"Content-Type":"application/json","Authorization":"Bearer "+env.AI_API_KEY},
      body:JSON.stringify({model,messages,temperature:0.1,response_format:{type:"json_object"}})});
    if(!r.ok)throw Error("IA retornou HTTP "+r.status);
    const data=await r.json();
    const parsed=parseTriage(data?.choices?.[0]?.message?.content);
    return parsed&&{...parsed,model};
  }
  if(env.AI&&typeof env.AI.run==="function"){
    const model=env.AI_MODEL||"@cf/meta/llama-3.3-70b-instruct-fp8-fast";
    const out=await env.AI.run(model,{messages,max_tokens:2500,temperature:0.1});
    const parsed=parseTriage(out?.response??out);
    return parsed&&{...parsed,model};
  }
  return null;
}

/* ------------------------------------------------------------ alerts */
export function safeWebhook(raw){
  if(raw===""||raw===null)return null;
  if(typeof raw!=="string"||raw.length>500)fail(422,"Webhook inválido");
  let u;try{u=new URL(raw)}catch{fail(422,"Webhook inválido")}
  if(u.protocol!=="https:"||u.username||u.password||(u.port&&u.port!=="443"))fail(422,"Use um webhook HTTPS na porta 443");
  const h=u.hostname.toLowerCase();
  if(/^[\d.]+$/.test(h)||h.includes(":")||!h.includes(".")||/(^|\.)(localhost|local|internal|test|invalid)$/.test(h))fail(422,"Webhook precisa ser um domínio público");
  return u.toString();
}
export async function sendAlert(webhook,payload,fetcher=fetch){
  if(!webhook)return false;
  const text=payload.text;
  // `text` works for Slack/Google Chat, `content` for Discord; extra fields for custom receivers.
  const r=await fetcher(webhook,{method:"POST",redirect:"manual",headers:{"Content-Type":"application/json","User-Agent":"FluxOpen-Alerts/1.0"},
    body:JSON.stringify({text,content:text.slice(0,1900),fluxopen:payload})});
  return r.ok;
}
function alertText(target,diff,triage){
  const sev=f=>String(f.severity||"").toLowerCase();
  const important=diff.added.filter(f=>["critical","high","medium"].includes(sev(f)));
  const lines=["FluxOpen: "+diff.added.length+" achado(s) novo(s) em "+target.url+(important.length?" ("+important.length+" de severidade média ou maior)":"")];
  for(const f of diff.added.slice(0,6))lines.push("• ["+(f.severity||"info")+"] "+String(f.title).slice(0,120));
  if(diff.resolved.length)lines.push(diff.resolved.length+" achado(s) anterior(es) não aparecem mais.");
  if(triage?.resumo)lines.push("Resumo: "+triage.resumo.slice(0,300));
  return lines.join("\n");
}

/* ------------------------------------------------- post-processing */
/** Runs after a signed callback is stored. Never touches scans.report. */
export async function processScan(env,scanId,fetcher=fetch){
  const scan=await env.DB.prepare("SELECT id,target_id,owner_id,url,report,started FROM scans WHERE id=?").bind(scanId).first();
  if(!scan||!scan.report)return null;
  const report=JSON.parse(scan.report);
  const prevRow=await env.DB.prepare("SELECT report FROM scans WHERE target_id=? AND id<>? AND report IS NOT NULL AND started<? ORDER BY started DESC LIMIT 1")
    .bind(scan.target_id,scan.id,scan.started).first();
  const diff=diffFindings(report.findings,prevRow?JSON.parse(prevRow.report).findings:null);
  const target=await env.DB.prepare("SELECT id,url,owner_id FROM targets WHERE id=?").bind(scan.target_id).first();
  const owner=scan.owner_id?await loadUser(env,scan.owner_id):null;
  const plan=owner?PLANS[effectivePlanKey(owner)]:ADMIN_PLAN;
  let validation={checked:false,results:[]},triage=null,aiError=null;
  try{validation=await passiveValidation(scan.url,report.findings||[],fetcher);}catch{}
  if(plan.ai){
    try{triage=await runTriage(env,report,validation,fetcher);}catch(e){aiError=String(e.message||e).slice(0,200);}
  }
  const insight={created:epoch(),diff:{baseline:diff.baseline,added:diff.added.map(fingerprint),resolved:diff.resolved.map(f=>({tool:f.tool,title:f.title,severity:f.severity})),unchanged:diff.unchanged},
    validation,triage,ai_error:aiError,ai_available:plan.ai};
  await env.DB.prepare("INSERT INTO scan_insights(scan_id,created,data) VALUES (?,?,?) ON CONFLICT(scan_id) DO UPDATE SET created=excluded.created,data=excluded.data")
    .bind(scan.id,insight.created,JSON.stringify(insight)).run();
  const webhook=owner?owner.alert_webhook:env.ADMIN_ALERT_WEBHOOK;
  if(webhook&&diff.baseline&&(diff.added.length||diff.resolved.length)&&target){
    try{await sendAlert(webhook,{scan_id:scan.id,url:target.url,new:diff.added.length,resolved:diff.resolved.length,text:alertText(target,diff,triage)},fetcher);}catch{}
  }
  return insight;
}

/* -------------------------------------------------------- schedules */
export function nextRun(frequency,from=epoch()){return from+(frequency==="daily"?86400:7*86400);}
export function allowedFrequency(plan,frequency){
  if(!["daily","weekly"].includes(frequency))return false;
  if(!plan.schedule)return false;
  return plan.schedule==="daily"||frequency==="weekly";
}
export function scheduleTools(tools){
  if(!Array.isArray(tools)||!tools.length)return PASSIVE_TOOLS.slice();
  if(tools.some(t=>!PASSIVE_TOOLS.includes(t))||new Set(tools).size!==tools.length)fail(422,"Agendamentos usam somente módulos conservadores");
  return tools;
}
/** Called by the cron trigger. queue(viewer,target,tools,mode) dispatches like a manual scan. */
export async function runDueSchedules(env,queue,now=epoch(),fetcher=fetch){
  const due=(await env.DB.prepare("SELECT s.id,s.owner_id,s.target_id,s.tools,s.frequency,t.url,t.valid_until,t.verify_token,t.verified_at,t.owner_id AS target_owner FROM schedules s JOIN targets t ON t.id=s.target_id WHERE s.active=1 AND s.next_run<=? ORDER BY s.next_run LIMIT 5").bind(now).all()).results||[];
  const summary={queued:0,skipped:0};
  for(const s of due){
    // Advance first so a failure never causes a tight retry loop.
    const moved=await env.DB.prepare("UPDATE schedules SET next_run=?,last_run=? WHERE id=? AND next_run<=?").bind(nextRun(s.frequency,now),now,s.id,now).run();
    if(moved.meta?.changes!==1){summary.skipped++;continue;}
    try{
      const viewer=s.owner_id?{role:"user",userId:s.owner_id}:{role:"admin",userId:null};
      if(s.owner_id!==s.target_owner)throw Error("Dono do agendamento diverge do alvo");
      const owner=s.owner_id?await loadUser(env,s.owner_id):null;
      if(!allowedFrequency(planFor(viewer,owner),s.frequency))throw Error("Plano atual não permite este agendamento");
      await ensureOwnership(env,viewer,{id:s.target_id,url:s.url,verify_token:s.verify_token,verified_at:s.verified_at,owner_id:s.target_owner},fetcher);
      await enforceScanQuota(env,viewer,"passive");
      await queue(viewer,{id:s.target_id,url:s.url,valid_until:s.valid_until},JSON.parse(s.tools),"passive");
      await env.DB.prepare("UPDATE schedules SET last_error=NULL WHERE id=?").bind(s.id).run();
      summary.queued++;
    }catch(e){
      await env.DB.prepare("UPDATE schedules SET last_error=? WHERE id=?").bind(String(e.message||e).slice(0,200),s.id).run();
      summary.skipped++;
    }
  }
  return summary;
}

/* ----------------------------------------------------- Asaas billing */
function asaasBase(env){return (env.ASAAS_BASE_URL||"https://api-sandbox.asaas.com/v3").replace(/\/$/,"");}
async function asaas(env,path,opts={},fetcher=fetch){
  if(!env.ASAAS_API_KEY)fail(503,"Cobrança ainda não configurada (ASAAS_API_KEY).");
  const r=await fetcher(asaasBase(env)+path,{...opts,headers:{"Content-Type":"application/json","access_token":env.ASAAS_API_KEY,"User-Agent":"FluxOpen",...(opts.headers||{})}});
  const data=await r.json().catch(()=>({}));
  if(!r.ok)fail(502,"Asaas: "+String(data?.errors?.[0]?.description||("HTTP "+r.status)).slice(0,200));
  return data;
}
export function validCpfCnpj(v){return typeof v==="string"&&/^(\d{11}|\d{14})$/.test(v.replace(/\D/g,""));}
export async function startCheckout(env,userId,planKey,cpfCnpj,fetcher=fetch){
  const plan=PLANS[planKey];
  if(!plan||!plan.price)fail(422,"Plano inválido");
  if(!validCpfCnpj(cpfCnpj||""))fail(422,"Informe CPF ou CNPJ (somente números) para emitir a cobrança");
  const user=await env.DB.prepare("SELECT id,email,name,asaas_customer_id,asaas_subscription_id FROM users WHERE id=?").bind(userId).first();
  if(!user)fail(404,"Conta não encontrada");
  let customer=user.asaas_customer_id;
  if(!customer){
    const c=await asaas(env,"/customers",{method:"POST",body:JSON.stringify({name:user.name||user.email,email:user.email,cpfCnpj:cpfCnpj.replace(/\D/g,""),externalReference:"fluxopen-user-"+user.id,notificationDisabled:false})},fetcher);
    customer=c.id;
    await env.DB.prepare("UPDATE users SET asaas_customer_id=? WHERE id=?").bind(customer,user.id).run();
  }
  if(user.asaas_subscription_id){
    // Plan change: cancel the old subscription; the paid period already granted stays valid.
    try{await asaas(env,"/subscriptions/"+user.asaas_subscription_id,{method:"DELETE"},fetcher);}catch{}
  }
  const sub=await asaas(env,"/subscriptions",{method:"POST",body:JSON.stringify({customer,billingType:"UNDEFINED",value:plan.price,
    nextDueDate:new Date().toISOString().slice(0,10),cycle:"MONTHLY",description:"FluxOpen "+plan.name,externalReference:"fluxopen:"+user.id+":"+planKey})},fetcher);
  await env.DB.prepare("UPDATE users SET asaas_subscription_id=?,pending_plan=? WHERE id=?").bind(sub.id,planKey,user.id).run();
  let invoiceUrl=null;
  try{const p=await asaas(env,"/subscriptions/"+sub.id+"/payments",{},fetcher);invoiceUrl=p?.data?.[0]?.invoiceUrl||null;}catch{}
  return {subscription:sub.id,invoiceUrl,plan:planKey};
}
export async function asaasWebhook(env,req){
  const supplied=req.headers.get("asaas-access-token")||"";
  if(!env.ASAAS_WEBHOOK_TOKEN||!constantEqual(supplied,env.ASAAS_WEBHOOK_TOKEN))fail(401,"Token do webhook inválido");
  const raw=await req.text();
  if(raw.length>50000)fail(413,"Evento muito grande");
  let ev;try{ev=JSON.parse(raw)}catch{fail(400,"JSON inválido")}
  const payment=ev?.payment||{};
  const eventId=String(ev?.id||(String(ev?.event)+":"+String(payment.id||""))).slice(0,120);
  const claim=await env.DB.prepare("INSERT OR IGNORE INTO billing_events(id,event,created) VALUES (?,?,?)").bind(eventId,String(ev?.event||"").slice(0,60),epoch()).run();
  if(claim.meta?.changes!==1)return {ok:true,duplicate:true};
  const subId=payment.subscription||ev?.subscription?.id;
  if(!subId)return {ok:true,ignored:true};
  const user=await env.DB.prepare("SELECT id,plan,plan_until,pending_plan FROM users WHERE asaas_subscription_id=?").bind(subId).first();
  if(!user)return {ok:true,ignored:true};
  if(["PAYMENT_CONFIRMED","PAYMENT_RECEIVED"].includes(ev.event)){
    const fromRef=/^fluxopen:\d+:(\w+)$/.exec(payment.externalReference||"")?.[1];
    const planKey=PLANS[fromRef]?.price?fromRef:(PLANS[user.pending_plan]?.price?user.pending_plan:user.plan);
    if(!PLANS[planKey]?.price)return {ok:true,ignored:true};
    const base=Math.max(epoch(),user.plan===planKey?Number(user.plan_until)||0:0);
    await env.DB.prepare("UPDATE users SET plan=?,plan_until=?,pending_plan=NULL WHERE id=?").bind(planKey,base+32*86400,user.id).run();
    return {ok:true,activated:planKey};
  }
  if(["SUBSCRIPTION_DELETED","SUBSCRIPTION_INACTIVATED"].includes(ev.event)){
    await env.DB.prepare("UPDATE users SET pending_plan=NULL,asaas_subscription_id=NULL WHERE id=? AND asaas_subscription_id=?").bind(user.id,subId).run();
  }
  return {ok:true};
}
