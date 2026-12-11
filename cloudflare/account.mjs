/** Client area: signup, domains + ownership proof, plan/billing, monitoring, alerts and AI analysis. */
export const ACCOUNT_HTML = String.raw`<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#0b111b">
<title>FluxOpen · Minha conta</title>
<style>
:root{font-family:Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;color-scheme:dark;--bg:#090e16;--panel:#111925;--line:#283549;--txt:#edf4fb;--muted:#9daec0;--brand:#50c3bc;--red:#ff8f96;--orange:#ffd18b;--green:#86e3b8}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 85% 0%,#12303a 0,transparent 32%),var(--bg);color:var(--txt);min-height:100vh}
button,input,select{font:inherit}a{color:var(--brand)}
.wrap{max-width:860px;margin:0 auto;padding:22px 16px 70px}
header{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:18px}
.brand{display:flex;align-items:center;gap:10px;font-weight:800;font-size:19px}.logo{width:34px;height:34px;display:grid;place-items:center;border:1px solid #387a78;border-radius:11px;background:#163538;color:#90fff0}
.card{background:var(--panel);border:1px solid var(--line);border-radius:17px;padding:18px;margin:14px 0}
h1{font-size:26px;margin:6px 0}h2{font-size:18px;margin:0 0 10px}p{line-height:1.55}.muted{color:var(--muted)}
label{display:block;font-size:13px;color:var(--muted);margin:10px 0 5px}
input,select{width:100%;padding:12px;border-radius:11px;border:1px solid var(--line);background:#0b121c;color:var(--txt)}
.btn{display:inline-block;border:0;border-radius:11px;padding:12px 16px;background:var(--brand);color:#04201e;font-weight:800;cursor:pointer;margin-top:12px}
.btn.ghost{background:transparent;border:1px solid var(--line);color:var(--txt)}.btn.small{padding:8px 11px;font-size:13px;margin-top:6px}
.row{display:flex;gap:10px;flex-wrap:wrap}.row>*{flex:1 1 200px}
.pill{display:inline-block;font-size:11px;font-weight:700;border-radius:99px;padding:5px 9px;border:1px solid var(--line)}
.ok{color:var(--green);border-color:#266358}.warn{color:var(--orange);border-color:#6b5426}.bad{color:var(--red);border-color:#6b2e33}
.plans{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:10px}
.plan{border:1px solid var(--line);border-radius:14px;padding:14px}.plan.current{border-color:var(--brand)}
.price{font-size:24px;font-weight:800}
code{background:#0b121c;border:1px solid var(--line);border-radius:7px;padding:2px 6px;word-break:break-all;font-size:12.5px}
.item{border-top:1px solid var(--line);padding:12px 0}.item:first-child{border-top:0}
.hidden{display:none}.msg{min-height:20px;font-size:14px}.msg.error{color:var(--red)}
.tabs{display:flex;gap:6px;overflow-x:auto;margin:10px 0}.tabs button{background:transparent;border:1px solid var(--line);color:var(--muted);padding:9px 12px;border-radius:99px;white-space:nowrap;cursor:pointer}.tabs button.on{color:var(--txt);border-color:var(--brand)}
.score{font-size:34px;font-weight:800}
</style>
</head>
<body>
<div class="wrap">
<header><div class="brand"><div class="logo">F</div>FluxOpen</div><div><a href="/" class="btn ghost small">Painel de auditorias</a> <button class="btn ghost small hidden" id="logout">Sair</button></div></header>

<section id="auth" class="hidden">
  <div class="card" id="cadastro">
    <h1>Segurança do seu site, sem complicação</h1>
    <p class="muted">Crie sua conta, comprove que o domínio é seu e rode auditorias automáticas com relatório em português.</p>
    <div class="tabs"><button class="on" data-auth="signup">Criar conta</button><button data-auth="login">Entrar</button></div>
    <form id="authForm">
      <div id="nameField"><label for="name">Nome ou empresa</label><input id="name" autocomplete="organization" maxlength="80"></div>
      <label for="email">E-mail</label><input id="email" type="email" required autocomplete="username">
      <label for="password">Senha (mínimo 10 caracteres)</label><input id="password" type="password" required minlength="10" autocomplete="new-password">
      <label id="termsField" style="display:flex;gap:8px;align-items:flex-start"><input type="checkbox" id="terms" style="width:auto;margin-top:4px"> Vou auditar somente domínios que eu controlo ou que tenho autorização por escrito para testar.</label>
      <button class="btn" type="submit" id="authSubmit">Criar conta grátis</button>
      <p class="msg" id="authMsg" role="alert"></p>
    </form>
  </div>
</section>

<section id="app" class="hidden">
  <div class="tabs" id="tabs">
    <button class="on" data-tab="dominios">Domínios</button><button data-tab="auditorias">Análises</button><button data-tab="monitor">Monitoramento</button><button data-tab="plano">Plano</button><button data-tab="alertas">Alertas</button>
  </div>

  <div data-pane="dominios">
    <div class="card"><h2>Seus domínios</h2><p class="muted">Antes de auditar, prove que o domínio é seu com um registro DNS ou um arquivo no site. A verificação vale por 30 dias e é renovada automaticamente se o registro continuar publicado.</p><div id="targets"></div></div>
    <div class="card"><h2>Adicionar domínio</h2>
      <form id="targetForm">
        <div class="row"><div><label for="tName">Nome</label><input id="tName" required maxlength="80" placeholder="Meu site"></div><div><label for="tUrl">URL</label><input id="tUrl" required placeholder="https://www.meusite.com.br/"></div></div>
        <label for="tValid">Autorização válida até</label><input id="tValid" type="date" required>
        <button class="btn" type="submit">Adicionar e ver instruções</button><p class="msg" id="targetMsg"></p>
      </form>
    </div>
  </div>

  <div data-pane="auditorias" class="hidden">
    <div class="card"><h2>Análise das auditorias</h2><p class="muted">Comparação com a auditoria anterior, confirmação automática de cabeçalhos e análise da IA (planos pagos). Para disparar uma auditoria, use o <a href="/">painel</a>.</p><div id="scans"></div></div>
    <div class="card hidden" id="insight"></div>
  </div>

  <div data-pane="monitor" class="hidden">
    <div class="card"><h2>Monitoramento contínuo</h2><p class="muted">Auditorias conservadoras automáticas. Você recebe alerta quando aparece algo novo ou quando um problema some.</p><div id="schedules"></div></div>
    <div class="card"><h2>Novo monitoramento</h2>
      <form id="scheduleForm"><div class="row"><div><label for="sTarget">Domínio verificado</label><select id="sTarget" required></select></div><div><label for="sFreq">Frequência</label><select id="sFreq"><option value="weekly">Semanal</option><option value="daily">Diária</option></select></div></div>
      <button class="btn" type="submit">Ativar</button><p class="msg" id="scheduleMsg"></p></form>
    </div>
  </div>

  <div data-pane="plano" class="hidden">
    <div class="card"><h2>Seu plano</h2><div id="planNow"></div></div>
    <div class="card"><h2>Planos</h2><div class="plans" id="plans"></div>
      <label for="cpf">CPF ou CNPJ (para emitir a cobrança)</label><input id="cpf" inputmode="numeric" maxlength="18" placeholder="Somente números">
      <p class="muted">Pagamento por Pix, boleto ou cartão. O plano é ativado assim que o pagamento é confirmado.</p><p class="msg" id="planMsg"></p>
    </div>
  </div>

  <div data-pane="alertas" class="hidden">
    <div class="card"><h2>Alertas</h2><p class="muted">Cole um webhook HTTPS (Discord, Slack, Google Chat ou o seu próprio sistema). Enviamos um aviso quando o monitoramento encontrar mudanças.</p>
      <form id="alertForm"><label for="hook">URL do webhook</label><input id="hook" type="url" placeholder="https://discord.com/api/webhooks/..."><button class="btn" type="submit">Salvar</button><p class="msg" id="alertMsg"></p></form>
    </div>
  </div>
</section>
</div>
<script>
(()=>{"use strict";
const $=id=>document.getElementById(id);
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
let csrf="",authMode="signup",me=null,targets=[];
async function api(url,method="GET",body){
  const o={method,credentials:"same-origin",headers:{Accept:"application/json"}};
  if(method!=="GET")o.headers["X-CSRF-Token"]=csrf;
  if(body!==undefined){o.headers["Content-Type"]="application/json";o.body=JSON.stringify(body)}
  const r=await fetch(url,o);let d={};try{d=await r.json()}catch{}
  if(!r.ok){if(r.status===401)show(false);throw Error(d.detail||"Erro "+r.status)}
  return d;
}
const msg=(id,t,err)=>{const e=$(id);e.textContent=t||"";e.className="msg"+(err?" error":"")};
const date=s=>s?new Date(s*1000).toLocaleDateString("pt-BR"):"—";
function show(logged){$("auth").classList.toggle("hidden",logged);$("app").classList.toggle("hidden",!logged);$("logout").classList.toggle("hidden",!logged)}
document.querySelectorAll("[data-auth]").forEach(b=>b.onclick=()=>{authMode=b.dataset.auth;document.querySelectorAll("[data-auth]").forEach(x=>x.classList.toggle("on",x===b));
  $("nameField").classList.toggle("hidden",authMode!=="signup");$("termsField").classList.toggle("hidden",authMode!=="signup");$("authSubmit").textContent=authMode==="signup"?"Criar conta grátis":"Entrar";
  $("password").autocomplete=authMode==="signup"?"new-password":"current-password"});
$("authForm").onsubmit=async e=>{e.preventDefault();msg("authMsg","");
  try{const r=authMode==="signup"?await api("/api/signup","POST",{name:$("name").value,email:$("email").value,password:$("password").value,accept_terms:$("terms").checked})
    :await api("/api/login","POST",{email:$("email").value,password:$("password").value});
    csrf=r.csrf;$("password").value="";await load()}catch(err){msg("authMsg",err.message,true)}};
$("logout").onclick=async()=>{try{await api("/api/logout","POST",{})}catch{}csrf="";show(false)};
document.querySelectorAll("[data-tab]").forEach(b=>b.onclick=()=>{document.querySelectorAll("[data-tab]").forEach(x=>x.classList.toggle("on",x===b));document.querySelectorAll("[data-pane]").forEach(p=>p.classList.toggle("hidden",p.dataset.pane!==b.dataset.tab))});
function verifyBlock(t,v){
  if(t.verified_at)return '<span class="pill ok">Verificado ('+esc(t.verify_method==="dns"?"DNS":"arquivo")+')</span>';
  if(!v)return '<span class="pill warn">Pendente</span> <button class="btn ghost small" data-show="'+t.id+'">Como verificar</button>';
  return '<span class="pill warn">Pendente</span><p><b>Opção 1 · DNS</b><br>Crie um registro <code>TXT</code> com nome <code>'+esc(v.dns.name)+'</code> e valor <code>'+esc(v.dns.value)+'</code>.</p>'+
    '<p><b>Opção 2 · Arquivo</b><br>Publique <code>'+esc(v.file.url)+'</code> contendo <code>'+esc(v.file.content)+'</code> (sem redirecionamento).</p>'+
    '<button class="btn small" data-check="'+t.id+'">Já publiquei, verificar</button>';
}
const instr={};
function renderTargets(){
  $("targets").innerHTML=targets.length?targets.map(t=>'<div class="item"><b>'+esc(t.name)+'</b><br><span class="muted">'+esc(t.url)+'</span><div>'+verifyBlock(t,instr[t.id])+'</div></div>').join(""):'<p class="muted">Nenhum domínio ainda.</p>';
  document.querySelectorAll("[data-show]").forEach(b=>b.onclick=async()=>{instr[b.dataset.show]=await api("/api/targets/"+b.dataset.show+"/verification");renderTargets()});
  document.querySelectorAll("[data-check]").forEach(b=>b.onclick=async()=>{b.disabled=true;try{const r=await api("/api/targets/"+b.dataset.check+"/verification","POST",{});
    if(!r.verified)alert("Ainda não encontramos o registro. O DNS pode levar alguns minutos para propagar.");await load()}catch(e){alert(e.message)}finally{b.disabled=false}});
  const ok=targets.filter(t=>t.verified_at);
  $("sTarget").innerHTML=ok.length?ok.map(t=>'<option value="'+t.id+'">'+esc(t.name)+' · '+esc(t.url)+'</option>').join(""):'<option value="">Verifique um domínio primeiro</option>';
}
$("targetForm").onsubmit=async e=>{e.preventDefault();msg("targetMsg","");
  try{const r=await api("/api/targets","POST",{name:$("tName").value,url:$("tUrl").value,valid_until:$("tValid").value,confirmed:true,
      permission:"Titular declarou controle do domínio; posse comprovada por verificação FluxOpen"});
    instr[r.id]=r.verification;e.target.reset();msg("targetMsg","Domínio adicionado. Siga as instruções de verificação acima.");await load()}catch(err){msg("targetMsg",err.message,true)}};
async function loadScans(){
  const list=await api("/api/scans");
  $("scans").innerHTML=list.length?list.slice(0,30).map(s=>'<div class="item"><b>'+esc(s.target_name)+'</b> <span class="pill">'+esc(s.status)+'</span><br><span class="muted">'+date(s.started)+' · '+esc(s.mode==="active"?"ativo":"conservador")+'</span><br>'+
    (["completed","completed_with_errors"].includes(s.status)?'<button class="btn ghost small" data-insight="'+s.id+'">Ver análise</button>':'')+'</div>').join(""):'<p class="muted">Nenhuma auditoria ainda.</p>';
  document.querySelectorAll("[data-insight]").forEach(b=>b.onclick=()=>openInsight(b.dataset.insight));
}
const VERD={provavel_real:["Provável falha real","bad"],provavel_falso_positivo:["Provável falso positivo","ok"],inconclusivo:["Inconclusivo","warn"]};
async function openInsight(id){
  const d=await api("/api/scans/"+id);const box=$("insight");box.classList.remove("hidden");
  const ins=d.insights,f=d.report?.findings||[];
  if(!ins){box.innerHTML='<h2>Análise</h2><p class="muted">A análise ainda está sendo gerada.</p><button class="btn small" id="regen">Gerar agora</button>';$("regen").onclick=async()=>{try{await api("/api/scans/"+id+"/insights","POST",{});openInsight(id)}catch(e){alert(e.message)}};box.scrollIntoView({behavior:"smooth"});return}
  const tri=ins.triage,val=new Map((ins.validation?.results||[]).map(v=>[v.index,v.status]));
  let h='<h2>Análise · '+esc(d.url)+'</h2>';
  h+=ins.diff?.baseline?'<p>Comparado à auditoria anterior: <b>'+ins.diff.added.length+'</b> novo(s), <b>'+ins.diff.resolved.length+'</b> resolvido(s), '+ins.diff.unchanged+' sem mudança.</p>':'<p class="muted">Primeira auditoria deste domínio: ela vira a referência para as próximas.</p>';
  if(tri){h+=(tri.nota!==null?'<div class="score">'+tri.nota+'<span class="muted" style="font-size:15px">/100</span></div>':'')+'<p>'+esc(tri.resumo)+'</p>'}
  else if(!ins.ai_available)h+='<p class="muted">A análise por IA (falso positivo, explicação e correção) faz parte dos planos pagos.</p>';
  else if(ins.ai_error)h+='<p class="muted">IA indisponível nesta execução: '+esc(ins.ai_error)+'</p>';
  h+=f.map((x,i)=>{const t=tri?.itens?.find(y=>y.i===i),v=val.get(i),vv=t&&VERD[t.veredito];
    return '<div class="item"><b>'+esc(x.title)+'</b> <span class="pill">'+esc(x.severity)+'</span> '+(vv?'<span class="pill '+vv[1]+'">'+vv[0]+'</span> ':'')+
      (v?'<span class="pill '+(v==="confirmado"?"bad":"ok")+'">'+(v==="confirmado"?"Confirmado no site":"Não reproduzido")+'</span>':'')+
      (t?'<p>'+esc(t.explicacao)+'</p><p><b>Como corrigir:</b> '+esc(t.correcao)+'</p>'+(t.como_validar?'<p class="muted"><b>Como validar:</b> '+esc(t.como_validar)+'</p>':''):'')+'</div>'}).join("");
  box.innerHTML=h;box.scrollIntoView({behavior:"smooth"});
}
async function loadSchedules(){
  const list=await api("/api/schedules");
  $("schedules").innerHTML=list.length?list.map(s=>'<div class="item"><b>'+esc(s.target_name)+'</b> · '+(s.frequency==="daily"?"diário":"semanal")+'<br><span class="muted">Próxima: '+date(s.next_run)+(s.last_error?' · <span style="color:var(--red)">'+esc(s.last_error)+'</span>':'')+'</span><br><button class="btn ghost small" data-del="'+s.id+'">Remover</button></div>').join(""):'<p class="muted">Nenhum monitoramento ativo.</p>';
  document.querySelectorAll("[data-del]").forEach(b=>b.onclick=async()=>{await api("/api/schedules/"+b.dataset.del,"DELETE");loadSchedules()});
}
$("scheduleForm").onsubmit=async e=>{e.preventDefault();msg("scheduleMsg","");try{await api("/api/schedules","POST",{target_id:Number($("sTarget").value),frequency:$("sFreq").value});msg("scheduleMsg","Monitoramento ativado.");loadSchedules()}catch(err){msg("scheduleMsg",err.message,true)}};
async function loadPlans(){
  const plans=await api("/api/plans");const cur=me.plan?.id;
  $("planNow").innerHTML=me.role==="admin"?'<p>Conta de administrador, sem limites.</p>':'<p><b>'+esc(me.plan.name)+'</b>'+(me.plan_until?' · válido até '+date(me.plan_until):'')+'</p><p class="muted">Uso do mês: '+me.usage.scansThisMonth+' de '+me.plan.scansPerMonth+' auditorias · '+me.usage.targets+' de '+me.plan.targets+' domínio(s)</p>'+(me.pending_plan?'<p class="pill warn">Aguardando pagamento do plano '+esc(me.pending_plan)+'</p>':'');
  $("plans").innerHTML=plans.map(p=>'<div class="plan'+(p.id===cur?" current":"")+'"><b>'+esc(p.name)+'</b><div class="price">'+(p.price?"R$ "+p.price.toFixed(2).replace(".",","):"Grátis")+(p.price?'<span class="muted" style="font-size:13px">/mês</span>':'')+'</div>'+
    '<p class="muted">'+p.targets+' domínio(s) · '+p.scansPerMonth+' auditorias/mês<br>'+(p.active?"Testes ativos":"Só conservador")+' · '+(p.ai?"Análise por IA":"Sem IA")+'<br>'+(p.schedule?("Monitoramento "+(p.schedule==="daily"?"diário":"semanal")):"Sem monitoramento")+'</p>'+
    (p.price&&me.role==="user"&&p.id!==cur?'<button class="btn small" data-buy="'+p.id+'">Assinar</button>':'')+'</div>').join("");
  document.querySelectorAll("[data-buy]").forEach(b=>b.onclick=async()=>{msg("planMsg","");b.disabled=true;try{const r=await api("/api/billing/checkout","POST",{plan:b.dataset.buy,cpf_cnpj:$("cpf").value});
    if(r.invoiceUrl){location.href=r.invoiceUrl}else msg("planMsg","Assinatura criada. A cobrança foi enviada para o seu e-mail.")}catch(e){msg("planMsg",e.message,true)}finally{b.disabled=false}});
}
$("alertForm").onsubmit=async e=>{e.preventDefault();msg("alertMsg","");try{await api("/api/me/alerts","PUT",{webhook:$("hook").value.trim()});msg("alertMsg","Alertas salvos.")}catch(err){msg("alertMsg",err.message,true)}};
async function load(){
  me=await api("/api/me");show(true);$("hook").value=me.alert_webhook||"";
  if(!$("tValid").value){const d=new Date();d.setFullYear(d.getFullYear()+1);$("tValid").value=d.toISOString().slice(0,10)}
  targets=await api("/api/targets");renderTargets();
  await Promise.all([loadScans(),loadSchedules(),loadPlans()]);
}
(async()=>{try{const s=await api("/api/session");if(!s.authenticated){show(false);if(location.hash!=="#entrar")return}else{csrf=s.csrf;await load()}}catch{show(false)}})();
})();
</script>
</body>
</html>`;
