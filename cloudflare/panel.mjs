// Owner panel (audits run by the owner). Same visual language as the customer panel: base in panel-style.mjs, only the
// parts that exist here are styled below. The script keeps the same API calls, ids and Face ID flow.
import {PANEL_CSS,BLOCK} from "./panel-style.mjs";
const OWNER_CSS=`.linha.grande.alta{padding-left:42px}#espera{margin:0 0 28px}.tag{white-space:nowrap}button.volta{gap:0}.detailtop h2{font-size:23px;letter-spacing:-.02em}
.hidden,.view:not(.active){display:none!important}
#hero #dock{grid-template-columns:1.15fr 1.15fr .9fr 1.1fr}#dock:has(#clientes.hide){grid-template-columns:repeat(3,1fr)!important}
#dock button{position:relative;min-height:50px;margin:0;padding:0 4px;border:0;background:none;color:#ced7e1;font-size:16px;font-weight:400}#dock button.active{color:#fff;font-weight:600}#dock button.active:after{content:"";position:absolute;bottom:4px;width:22px;height:3px;border-radius:2px;background:var(--sun)}
#esperaN{min-width:21px;margin-left:5px;padding:0 6px;border-radius:11px;background:var(--red);color:#fff;font-size:14px;font-weight:600;line-height:21px;text-align:center}#esperaN:empty{display:none}
#backendbadge{color:#ced7e1;font-size:16px}
#loginback:not(.hidden)~#application{display:none}body:has(#loginback:not(.hidden)) #dock,body:has(#loginback:not(.hidden)) #backendbadge{display:none}
#loginform .main,.security-dialog .main{width:100%;min-height:56px;margin:14px 0 0}#loginerror{color:var(--red);font-weight:600}
.auth-divider{display:flex;align-items:center;gap:12px;margin:22px 0 4px;color:var(--soft);font-size:16px}.auth-divider:before,.auth-divider:after{content:"";flex:1;height:1px;background:var(--line)}
.view.active{animation:sobe .6s var(--out)}
.topo{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:4px 14px;margin-top:36px}.topo h2,.topo h3{margin:0}.topo button{margin:0}
#view-dashboard>.topo{margin-top:56px}
.escolha{grid-template-columns:repeat(2,minmax(0,1fr))!important}.escolha button.on{border-color:var(--deep);background:var(--deep);color:#fff}
.nota{margin:14px 0 0;padding:16px 18px;border-radius:14px;background:var(--mist);color:var(--ink);font-size:16px}.nota ul{list-style:disc;margin:8px 0 0;padding-left:20px}.nota li{padding:4px 0;border:0}.nota.erro{background:var(--red-soft);color:var(--red)}
.toolgrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(158px,1fr));gap:10px;margin-top:14px}
.tool{position:relative;display:block;min-height:88px;margin:0;padding:14px 40px 14px 14px;border:2px solid #bcc9d7;border-radius:14px;background:#fff;color:var(--ink);text-align:left}.tool:hover{border-color:var(--brand);background:#fff}.tool .name{display:block;font-weight:700}.tool .hint{display:block;margin-top:3px;font-size:15px;font-weight:400;line-height:1.3;color:var(--soft)}
.tool .check{position:absolute;right:12px;top:12px;width:22px;height:22px;border:2px solid #a7b6c6;border-radius:50%;font-size:0}.tool.on{border-color:var(--deep);background:var(--deep);color:#fff}.tool.on .hint{color:#ced7e1}.tool.on .check{border-color:var(--sun);background:var(--sun)}.tool.on .check:after{content:"";position:absolute;left:6px;top:2px;width:6px;height:11px;border:solid #12161a;border-width:0 2.5px 2.5px 0;transform:rotate(45deg)}
.numeros{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;margin:18px 0}.numeros li{padding:14px 16px;border:0;border-radius:12px;background:var(--row);color:var(--soft);font-size:15.5px;line-height:1.3}.numeros b{display:block;color:var(--ink);font-size:30px;line-height:1.15;letter-spacing:-.03em}
.tablewrap{overflow-x:auto}.data-table{width:100%;border-collapse:collapse;font-size:16px;line-height:1.4}.data-table th{padding:12px 14px 10px 0;border-bottom:1px solid var(--line);color:var(--soft);font-size:15px;font-weight:600;text-align:left}.data-table td{padding:15px 14px 15px 0;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}.data-table tr:last-child td{border-bottom:0}.muted{color:var(--soft)}
.linkbtn{min-height:44px;margin:-10px 0;padding:4px 14px;white-space:nowrap}
.empty{margin-top:18px;padding:28px 22px;border-radius:18px;background:var(--mist);color:var(--soft)}.empty strong{display:block;margin-bottom:4px;color:var(--ink);font-size:20px}
.detailtop{display:flex;flex-wrap:wrap;align-items:flex-start;justify-content:space-between;gap:8px 16px}.detailtop .tag{margin:6px 0 0}
.panelactions{display:flex;flex-wrap:wrap;align-items:center;gap:0 8px}.panelactions small{flex:1 1 260px;margin-top:12px}
#detailContent .demo{margin-top:12px}#detailContent .demo .plain{padding:20px 20px 10px;border-radius:13px}#detailContent .demo h3{margin:0 0 6px;font-size:24px}#detailContent .demo p{margin:8px 0}#detailContent b{color:var(--ink)}.corrige{margin:14px 0;padding:14px 18px;border-radius:12px;background:var(--mist)}#detailContent .corrige p{margin:2px 0 0;color:var(--ink)}
.note{color:var(--soft);font-size:16px;overflow-wrap:anywhere}pre{margin:10px 0 14px;padding:16px;border-radius:12px;background:var(--night);color:#fff;font:14px/1.6 ui-monospace,Menlo,Consolas,monospace;max-height:380px;overflow:auto;white-space:pre-wrap;word-break:break-word}
.plano{margin:8px 0 0;padding-left:24px}.plano li{border:0;padding:8px 0}.modules>details{margin:0}
button.volta{border:0;padding:0;background:none}
#rodape .btn,#rodape .danger{margin-top:4px}
.security-cover{position:fixed;inset:0;z-index:10;display:grid;place-items:center;padding:16px;overflow:auto;background:#12161ab8}.security-dialog{width:min(520px,100%);padding:26px 24px;border-radius:22px;background:#fff;box-shadow:0 40px 70px -20px #05070a;animation:sobe .4s var(--out)}.message{font-weight:600;color:var(--ink)}
.toast{position:fixed;z-index:12;left:12px;right:12px;bottom:calc(84px + env(safe-area-inset-bottom));max-width:520px;margin:auto;padding:16px 18px;border-radius:16px;background:var(--night);color:#fff;font-weight:600;box-shadow:0 0 0 1px #566779,0 30px 50px -18px #05070a;animation:sobe .4s var(--out)}.toast.error{background:#7d1420;box-shadow:0 0 0 1px #c56a75,0 30px 50px -18px #05070a}
@media(max-width:620px){.data-table thead{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}.data-table,.data-table tbody{display:block}.data-table tr{display:flex;flex-wrap:wrap;align-items:center;gap:4px 12px;margin-top:8px;padding:14px 16px;border-radius:12px;background:var(--row)}.data-table td{padding:0;border:0}.data-table td:first-child{flex:1 1 100%}.data-table td:first-child:last-child{flex:auto}.data-table td:last-child{margin-left:auto}.linkbtn{margin:4px 0 0;background:#fff}}
@media(min-width:900px){.numeros{grid-template-columns:repeat(4,minmax(0,1fr))}.toast{left:auto;right:32px;bottom:32px}#folha>*{max-width:860px}form{max-width:none}#loginform{max-width:560px}#detailContent .demo .plain{padding:26px 30px 16px}}`;
export const PANEL_HTML=`<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#1c2127">
<title>Blindora · Painel do dono</title>
<style>${PANEL_CSS}
${OWNER_CSS}</style>
</head>
<body class="dentro dono" data-hero="sim">
<header id="hero"><div id="marca"><strong>Blindora</strong><span id="backendbadge">Conectando</span></div>
<div id="placar"><span id="numero"></span><h1 id="frase">Painel do dono</h1></div>
<div id="bloco" aria-hidden="true">${BLOCK}</div>
<nav id="dock" class="nav" aria-label="Navegação principal"><button type="button" data-view="dashboard" class="active" aria-current="page">Auditar</button><button type="button" data-view="history">Execuções</button><button type="button" data-view="targets">Alvos</button><a id="clientes" class="hide" href="/saas#admin">Clientes<span id="esperaN"></span></a></nav></header>
<main id="folha">
<section id="loginback">
  <form id="loginform">
    <h2>Entrar no painel do dono</h2>
    <p>Use a chave-senha salva no iPhone (Face ID) ou a sua senha.</p>
    <button type="button" class="botao main" id="passkeyLogin">Entrar com Face ID / chave-senha</button>
    <div class="auth-divider">ou entrar com senha</div>
    <label for="loginEmail">E-mail vinculado (opcional para senha antiga)</label>
    <input id="loginEmail" type="email" autocomplete="username webauthn" placeholder="seu@email.com">
    <label for="password">Senha</label>
    <input id="password" type="password" autocomplete="current-password" required placeholder="Sua senha">
    <button class="quiet" type="submit">Entrar no painel</button>
    <p id="loginerror" role="alert"></p>
  </form>
</section>
<div id="application">
  <section class="view active" id="view-dashboard">
    <a id="espera" class="linha grande alta hide" href="/saas#admin"><strong></strong><span>Autorizações e denúncias ficam em Clientes</span></a>
    <div class="intro"><div><h1>Nova auditoria</h1><p>Escolha o alvo e as ferramentas. Tudo entra no mesmo relatório.</p></div></div>
    <div id="newscan"><form id="scanform">
        <label for="scanTarget">Alvo autorizado</label><select id="scanTarget" required><option value="">Cadastre um alvo primeiro</option></select>
        <button class="btn secondary" type="button" id="goTarget">Cadastrar alvo</button>
        <h3>Perfil de execução</h3>
        <div class="escolha"><button type="button" class="mode on" data-mode="passive">Conservador</button><button type="button" class="mode" data-mode="active">Ativo controlado</button></div>
        <div class="nota" id="safeNotice"></div>
        <div class="topo"><h3>Ferramentas</h3><button type="button" class="btn secondary" id="selectAll">Selecionar os 10 módulos</button></div>
        <div class="toolgrid" id="tools"></div>
        <label class="hidden" id="activeConfirm"><input id="confirmActive" type="checkbox">Confirmo que a autorização cobre testes ativos com fuzzing, varredura de diretórios e sondagem de parâmetros neste domínio.</label>
        <button type="submit" id="startScan" class="hot">Iniciar auditoria</button>
        <p><small>Limites por scanner, tempos máximos e resultados registrados.</small></p>
    </form></div>
    <div class="topo"><h2>Últimas execuções</h2><button class="btn secondary" id="refresh">Atualizar</button></div>
    <ul class="numeros"><li><b id="s-targets">0</b>Alvos autorizados</li><li><b id="s-scans">0</b>Auditorias, das últimas 100</li><li><b id="s-running">0</b>Em andamento</li><li><b id="s-completed">0</b>Concluídas</li></ul>
    <div id="recent"></div>
  </section>
  <section class="view" id="view-targets">
    <h1>Alvos autorizados</h1><p>Um cadastro central para todas as ferramentas.</p>
    <div id="targetsTable"></div>
    <h3>Novo alvo</h3><p>Cadastre somente hosts que você tem permissão de auditar.</p>
    <form id="targetform">
      <label for="targetName">Nome / Cliente</label><input id="targetName" maxlength="80" minlength="2" placeholder="Ex.: Ambiente de homologação" required>
      <label for="targetUrl">URL exata do alvo</label><input id="targetUrl" type="url" placeholder="https://homologacao.seudominio.com" required>
      <label for="validUntil">Permissão válida até</label><input id="validUntil" type="date" required>
      <label for="permission">Referência da autorização / Escopo</label><textarea id="permission" rows="3" minlength="15" maxlength="500" required placeholder="Ex.: Contrato de pentest #123; todo o host autorizado, horários e contato."></textarea>
      <div class="nota">Por segurança, somente domínios públicos HTTP(S), sem IPs privados, login na URL ou portas arbitrárias. Descobertas de subdomínios não entram automaticamente no escopo de varredura.</div>
      <label><input id="confirmTarget" type="checkbox" required>Declaro possuir autorização explícita e vigente para testar este host, incluindo o escopo que registrei acima.</label>
      <button type="submit">Salvar alvo</button>
      <p><small>A autorização fica registrada na base do painel.</small></p>
    </form>
  </section>
  <section class="view" id="view-history">
    <h1>Execuções e relatórios</h1><p>Abra uma auditoria para consultar achados, status e evidências.</p>
    <button class="btn secondary" id="refreshHistory">Atualizar</button>
    <div id="historyTable"></div>
  </section>
  <section class="view" id="view-detail">
    <button class="volta" type="button" id="backHistory">Execuções</button>
    <h1>Relatório de auditoria</h1>
    <div id="detailContent"><div class="empty">Carregando relatório</div></div>
  </section>
  <footer id="rodape"><button class="btn secondary" id="securityManage" type="button">Segurança / Face ID</button><button class="btn secondary" id="connectGitHub" hidden type="button">Conectar GitHub</button><button class="danger" type="button" id="logout">Sair</button>
  <p>Blindora Security Lab. Núcleo gratuito e open source, com 10 módulos de segurança web. Somente alvos com autorização explícita.</p></footer>
</div>
</main>
<div class="security-cover hidden" id="securityCover" role="presentation">
  <section class="security-dialog" role="dialog" aria-modal="true" aria-labelledby="securityTitle">
    <h2 id="securityTitle">Segurança da conta</h2>
    <p id="identityStatus">Consultando conta</p>
    <button type="button" class="botao main" id="passkeyRegister">Criar chave-senha no iPhone (Face ID)</button>
    <p>A chave-senha é armazenada no dispositivo/iCloud. Depois de criada, você poderá entrar sem digitar a senha. Não é necessário nenhum serviço pago.</p>
    <div class="auth-divider">Senha de recuperação / alternativa</div>
    <form id="identityForm">
      <label for="identityEmail">E-mail de login</label><input type="email" id="identityEmail" autocomplete="email" required placeholder="seu@email.com">
      <label for="identityPassword">Nova senha (mínimo de 12 caracteres)</label><input type="password" id="identityPassword" autocomplete="new-password" required minlength="12" maxlength="128">
      <button type="submit" class="quiet">Salvar e-mail e senha</button>
    </form>
    <p>O e-mail identifica a conta para login, mas a recuperação por mensagem de e-mail ainda não está habilitada. A senha administrativa original continua disponível como alternativa.</p>
    <p class="message" id="identityFeedback" role="status"></p>
    <button type="button" class="btn secondary" id="securityClose">Fechar</button>
  </section>
</div>
<div id="toast" role="status" class="toast hidden"></div>
<script>
(() => {
"use strict";
const TOOLS=[
  ["zap","ZAP Baseline","Análise web passiva",false],
  ["nuclei","Nuclei","Templates de CVEs",true],
  ["subfinder","Subfinder","Subdomínios passivos",false],
  ["httpx","httpx","HTTP e tecnologia",false],
  ["katana","Katana","Crawling superficial",false],
  ["ffuf","FFUF","Fuzzing limitado",true],
  ["feroxbuster","Feroxbuster","Diretórios e arquivos",true],
  ["sqlmap","SQLmap","Parâmetros SQL",true],
  ["testssl","testssl.sh","TLS e HTTPS",false],
  ["nikto","Nikto","Servidor web",true]
];
let csrf="",targets=[],scans=[],mode="passive",selected=new Set(TOOLS.filter(t=>!t[3]).map(t=>t[0])),detailId=null;
const $=(id)=>document.getElementById(id);
const esc=(s)=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
function toast(message,error=false){const el=$("toast");el.textContent=message;el.className="toast"+(error?" error":"");clearTimeout(window._toastTimer);window._toastTimer=setTimeout(()=>el.classList.add("hidden"),4800)}
async function api(url,method="GET",body){
  const opts={method,credentials:"same-origin",headers:{"Accept":"application/json"}};
  if(method!=="GET")opts.headers["X-CSRF-Token"]=csrf;
  if(body!==undefined){opts.headers["Content-Type"]="application/json";opts.body=JSON.stringify(body)}
  let response;try{response=await fetch(url,opts)}catch(e){throw Error("Sem conexão com o painel. Confira a internet e tente de novo.")}
  let data;try{data=await response.json()}catch{throw Error("Algo deu errado do nosso lado. Tente de novo em alguns minutos.")}
  if(!response.ok){if(response.status===401){$("loginback").classList.remove("hidden");}throw Error(typeof data.detail==="string"?data.detail:JSON.stringify(data.detail||"Erro na requisição"))}
  return data;
}
function route(view){document.body.dataset.hero=view==="dashboard"?"sim":"nao";document.querySelectorAll(".view").forEach(v=>v.classList.toggle("active",v.id==="view-"+view));document.querySelectorAll(".nav button").forEach(b=>{const on=b.dataset.view===(view==="detail"?"history":view);b.classList.toggle("active",on);on?b.setAttribute("aria-current","page"):b.removeAttribute("aria-current")});window.scrollTo({top:0,behavior:"smooth"})}
document.querySelectorAll(".nav button").forEach(b=>b.onclick=()=>route(b.dataset.view));
$("goTarget").onclick=()=>route("targets");$("backHistory").onclick=()=>route("history");
$("loginform").addEventListener("submit",async e=>{e.preventDefault();$("loginerror").textContent="";try{if(passkeyAbort){passkeyAbort.abort();passkeyAbort=null}const r=await api("/api/login","POST",{email:$("loginEmail").value,password:$("password").value});csrf=r.csrf;$("password").value="";$("loginback").classList.add("hidden");await load()}catch(err){$("loginerror").textContent=err.message}});
$("connectGitHub").onclick=async()=>{
 const button=$("connectGitHub");
 button.disabled=true;
 try{
  const result=await api("/api/saas/github/admin/start","POST",{});
  const url=new URL(result.url);
  sessionStorage.setItem("blindora-admin-github-state",url.searchParams.get("state"));
  location.assign(url.href);
 }catch(err){toast(err.message,true);button.disabled=false}
};
const connectedGithub=sessionStorage.getItem("blindora-github-connected");
if(connectedGithub){
 sessionStorage.removeItem("blindora-github-connected");
 toast("GitHub conectado: "+connectedGithub);
}
$("logout").onclick=async()=>{try{await api("/api/logout","POST",{})}catch{}csrf="";$("loginback").classList.remove("hidden")};
function renderTools(){const grid=$("tools");grid.innerHTML=TOOLS.map(([id,name,desc,active])=>{const on=selected.has(id);return '<button type="button" class="tool '+(on?"on":"")+'" data-tool="'+id+'" aria-pressed="'+on+'"><span class="name">'+esc(name)+'</span><span class="hint">'+esc(desc)+'</span><span class="check">'+(on?"✓":"+")+'</span></button>'}).join("");
grid.querySelectorAll("button").forEach(b=>b.onclick=()=>{const id=b.dataset.tool;const active=TOOLS.find(t=>t[0]===id)[3];if(active&&mode==="passive"){toast("Ative o perfil controlado para usar "+id,true);return}selected.has(id)?selected.delete(id):selected.add(id);renderTools()});
$("safeNotice").textContent=mode==="passive"?"Perfil conservador: reconhecimento, coleta de endpoints, avaliação TLS e ZAP Baseline. Ainda gera tráfego; respeite os limites autorizados.":"Perfil ativo: FFUF, Feroxbuster, SQLmap, Nikto e Nuclei podem gerar requisições de teste. Use apenas com autorização específica e janela combinada.";
$("activeConfirm").classList.toggle("hidden",mode!=="active");
document.querySelectorAll("[data-mode]").forEach(b=>b.classList.toggle("on",b.dataset.mode===mode));
}
document.querySelectorAll("[data-mode]").forEach(b=>b.onclick=()=>{mode=b.dataset.mode;if(mode==="passive")selected=new Set([...selected].filter(s=>TOOLS.find(t=>t[0]===s)[3]===false));renderTools()});
$("selectAll").onclick=()=>{mode="active";selected=new Set(TOOLS.map(t=>t[0]));renderTools();toast("10 ferramentas selecionadas. Confirme a autorização para testes ativos.")};
const TONE={completed:"ok",completed_with_errors:"medium",warning:"medium",failed:"high",error:"high",ok:"ok"},MODULE={ok:"Conferido",warning:"Conferido, com avisos",error:"Não rodou",failed:"Não rodou",timeout:"Tempo esgotado",skipped:"Não se aplica"};
function status(s){const label={queued:"Na fila",running:"Executando",completed:"Concluída",completed_with_errors:"Com avisos",failed:"Falhou"};return '<span class="tag '+(TONE[s]||"info")+'">'+esc(label[s]||MODULE[s]||s)+'</span>'}
function shortDate(n){return new Date(n*1000).toLocaleString("pt-BR",{dateStyle:"short",timeStyle:"short"})}
function scanTable(rows){if(!rows.length)return '<div class="empty"><strong>Nenhuma execução ainda</strong>Cadastre um alvo e faça a primeira auditoria.</div>';return '<div class="tablewrap"><table class="data-table"><thead><tr><th>Alvo</th><th>Ferramentas</th><th>Início</th><th>Status</th><th>Relatório</th></tr></thead><tbody>'+rows.map(s=>'<tr><td><strong>'+esc(s.target_name||s.url)+'</strong><br><span class="muted">'+esc(s.url)+'</span></td><td>'+s.tools.length+(s.tools.length===1?' módulo':' módulos')+'</td><td>'+shortDate(s.started)+'</td><td>'+status(s.status)+'</td><td><button class="linkbtn" data-scan="'+esc(s.id)+'">Ver relatório</button></td></tr>').join("")+'</tbody></table></div>'}
function render(){ $("s-targets").textContent=targets.length;$("s-scans").textContent=scans.length;$("s-running").textContent=scans.filter(s=>["queued","running"].includes(s.status)).length;$("s-completed").textContent=scans.filter(s=>["completed","completed_with_errors"].includes(s.status)).length;
const chosen=$("scanTarget").value;$("scanTarget").innerHTML='<option value="">Selecione um alvo autorizado</option>'+targets.map(t=>'<option value="'+t.id+'">'+esc(t.name)+' ('+esc(t.url)+')'+'</option>').join("");
if(targets.some(t=>String(t.id)===chosen))$("scanTarget").value=chosen;
paintHero();$("recent").innerHTML=scanTable(scans.slice(0,6));$("historyTable").innerHTML=scanTable(scans);
$("targetsTable").innerHTML=targets.length?'<div class="tablewrap"><table class="data-table"><thead><tr><th>Nome</th><th>URL</th><th>Autorização até</th><th></th></tr></thead><tbody>'+targets.map(t=>'<tr><td>'+esc(t.name)+'</td><td>'+esc(t.url)+'</td><td>'+esc(t.valid_until.split("-").reverse().join("/"))+'</td><td><button class="linkbtn" data-target="'+t.id+'">Auditar</button></td></tr>').join("")+'</tbody></table></div>':'<div class="empty"><strong>Sem alvos cadastrados</strong>Registre o primeiro domínio autorizado para começar.</div>';
document.querySelectorAll("[data-scan]").forEach(b=>b.onclick=()=>openDetail(b.dataset.scan));
document.querySelectorAll("[data-target]").forEach(b=>b.onclick=()=>{route("dashboard");$("scanTarget").value=b.dataset.target;$("newscan").scrollIntoView({behavior:"smooth"})});
}
/** What the owner has to decide comes first; without it, how the audits are going. */
let waiting=null;
async function showBackend(){if($("backendbadge").textContent!=="Conectando")return;try{const s=await api("/api/session");if(s.authenticated)$("backendbadge").textContent=s.backend==="github"?"GitHub Actions":"Runner local"}catch{}}
async function loadWaiting(){
 if($("clientes").classList.contains("hide"))return;
 try{const r=await fetch("/api/saas/admin/trust",{credentials:"same-origin"});if(!r.ok)return;const d=await r.json();waiting={requests:(d.requests||[]).length,reports:(d.reports||[]).length}}catch{}
}
function headline(text,number){
 const box=$("frase");if(box.dataset.text===text)return;box.dataset.text=text;
 box.innerHTML=text.split(" ").map((w,i)=>'<span class="w"><span style="--i:'+i+(i&&number?";color:var(--sun)":"")+'">'+esc(w)+'</span></span>').join(" ");
}
function paintHero(){
 const running=scans.filter(s=>["queued","running"].includes(s.status)).length,n=waiting?waiting.requests+waiting.reports:0;
 $("bloco").classList.toggle("auditando",running>0);$("numero").textContent=n||running||"";$("esperaN").textContent=n||"";
 headline(n?(n===1?"decisão espera você":"decisões esperam você"):running?(running===1?"auditoria em andamento":"auditorias em andamento"):"Nada espera você agora",n||running);
 const row=$("espera");row.classList.toggle("hide",!n);
 if(n)row.querySelector("strong").textContent=[waiting.requests&&waiting.requests+(waiting.requests===1?" pedido de teste ativo":" pedidos de testes ativos"),waiting.reports&&waiting.reports+(waiting.reports===1?" denúncia aberta":" denúncias abertas")].filter(Boolean).join(" e ");
}
async function load(){try{const data=await Promise.all([api("/api/targets"),api("/api/scans"),loadWaiting(),showBackend()]);targets=data[0];scans=data[1];render()}catch(err){toast(err.message,true)}}
$("refresh").onclick=load;$("refreshHistory").onclick=load;
$("targetform").addEventListener("submit",async e=>{e.preventDefault();const data={name:$("targetName").value,url:$("targetUrl").value,permission:$("permission").value,valid_until:$("validUntil").value,confirmed:$("confirmTarget").checked};try{const saved=await api("/api/targets","POST",data);$("targetform").reset();defaultDate();await load();toast("Alvo autorizado cadastrado");route("dashboard");$("scanTarget").value=saved.id}catch(err){toast(err.message,true)}});
$("scanform").addEventListener("submit",async e=>{e.preventDefault();if(!selected.size){toast("Selecione ao menos uma ferramenta",true);return}if(mode==="active"&&!$("confirmActive").checked){toast("Confirme a autorização para testes ativos",true);return}const btn=$("startScan");btn.disabled=true;try{const result=await api("/api/scans","POST",{target_id:Number($("scanTarget").value),tools:[...selected],mode,confirmed_active:mode==="active"&&$("confirmActive").checked});toast("Auditoria iniciada");await load();await openDetail(result.id)}catch(err){toast(err.message,true)}finally{btn.disabled=false}});
let lastBody="";
async function openDetail(id){detailId=id;lastBody="";route("detail");$("detailContent").innerHTML='<div class="empty">Buscando o relatório</div>';await updateDetail()}
function priorityLabel(key){return ({alta:"Alta prioridade",media:"Média prioridade",baixa:"Baixa prioridade",revisar:"Precisa de revisão",informativo:"Informação"})[key]||"Revisar"}
function friendlyCard(item){
  let h='<article class="demo"><div class="plain"><p class="chamada '+esc(item.priority)+'">'+esc(priorityLabel(item.priority))+'</p><h3>'+esc(item.title)+'</h3>';
  h+='<p><b>O que identificamos:</b> '+esc(item.description)+'</p><p><b>Por que importa:</b> '+esc(item.impact)+'</p>';
  h+='<div class="corrige"><b>Como corrigir</b><p>'+esc(item.recommendation)+'</p></div>';
  if((item.urls||[]).length)h+='<details><summary>Onde foi observado ('+item.urls.length+')</summary><div class="note">'+item.urls.map(x=>'<div>'+esc(x)+'</div>').join("")+'</div></details>';
  h+='<details><summary>Ver evidências e detalhes técnicos</summary><div class="note">Fonte: '+esc(item.tool)+' · '+esc(item.source)+' · '+esc(item.occurrences)+(item.occurrences===1?' ocorrência':' ocorrências')+'</div><pre>'+esc((item.evidence||[]).join("\\n")||"Consulte a saída técnica da ferramenta.")+'</pre></details></div></article>';
  return h
}
async function updateDetail(){
  if(!detailId||!$("view-detail").classList.contains("active"))return;
  try{
    const data=await api("/api/scans/"+detailId);
    const report=data.report,summary=data.friendly;
    const modules=report?.modules||[];
    let body='<div class="detailtop"><div><h2>'+esc(data.url)+'</h2><p>'+esc(data.mode==="active"?"Modo ativo":"Modo conservador")+' · Execução '+esc(data.id.slice(0,12))+' · '+shortDate(data.started)+'</p></div>'+status(data.status)+'</div>';
    if(data.error)body+='<div class="nota erro">'+esc(data.error)+'</div>';
    if(!report)body+='<div class="empty"><strong>'+esc(["queued","running"].includes(data.status)?"Execução em andamento":"Relatório indisponível")+'</strong>O resultado aparece aqui quando a auditoria terminar. A tela se atualiza sozinha.</div>';
    else{
      if(summary){
        body+='<h3>Resumo executivo</h3><div class="recado"><h2>'+esc(summary.headline)+'</h2><p>'+esc(summary.assessment)+'</p></div>';
        body+='<ul class="numeros"><li><b>'+esc(summary.priorityCount)+'</b>Melhorias prioritárias</li><li><b>'+esc(summary.executedTools)+'/'+esc(summary.totalTools)+'</b>Ferramentas executadas</li><li><b>'+esc(summary.warningsZap??"–")+'</b>Alertas registrados pelo ZAP</li><li><b>'+esc((summary.items||[]).length)+'</b>Pontos explicados</li></ul>';
      }else body+='<div class="nota">Não foi possível interpretar automaticamente o relatório. Consulte os detalhes técnicos.</div>';
      body+='<div class="panelactions"><a class="botao main" href="/api/scans/'+esc(idSafe(data.id))+'/download?format=html">Pentest Diagnoses</a><a class="botao" href="/api/scans/'+esc(idSafe(data.id))+'/download?format=json">JSON técnico</a></div>';
      if(summary){
        body+='<h3>O que encontramos</h3><p>Explicações automáticas em português, sem IA paga.</p>';
        body+=(summary.items||[]).length?summary.items.map(friendlyCard).join(""):'<div class="empty"><strong>Sem resultados interpretáveis</strong>A ausência de alertas não comprova que o site esteja seguro.</div>';
        const tasks=(summary.items||[]).filter(x=>x.priority!=="informativo");
        body+='<h3>Plano de correção recomendado</h3>'+(tasks.length?'<ol class="plano">'+tasks.map(x=>'<li><strong>'+esc(x.title)+'</strong><span class="meta">'+esc(x.recommendation)+'</span></li>').join("")+'</ol>':'<p>Nenhuma correção automática proposta. Revise os detalhes técnicos.</p>');
        if((summary.discoveredEndpoints||[]).length)body+='<details><summary>Endpoints observados (inventário, não vulnerabilidades)</summary><ul>'+summary.discoveredEndpoints.map(x=>'<li>'+esc(x.url)+' · '+esc(x.tool)+(x.status?' · HTTP '+esc(x.status):'')+'</li>').join("")+'</ul></details>';
        if((summary.discoveredSubdomains||[]).length)body+='<details><summary>Subdomínios identificados (fora do escopo da auditoria)</summary><p>'+summary.discoveredSubdomains.map(esc).join(" · ")+'</p></details>';
        body+='<div class="nota"><strong>Limitações da análise</strong><ul>'+(summary.caveats||[]).map(x=>'<li>'+esc(x)+'</li>').join("")+'</ul></div>';
      }
      body+='<details><summary>Evidências técnicas por ferramenta ('+modules.length+(modules.length===1?' ferramenta':' ferramentas')+')</summary><div class="modules">'+modules.map(m=>'<details><summary>'+esc(m.tool)+' '+status(m.status)+'</summary><pre>'+esc(m.excerpt||"Sem saída textual.")+'</pre></details>').join("")+'</div></details>';
    }
    body+='<div class="panelactions"><small>A Blindora não confirma exploração nem garante ausência de vulnerabilidades sem validação complementar.</small><button class="btn secondary" id="syncDetail">Sincronizar</button></div>';
    // The page refreshes by itself: redraw only when something changed, so opened evidence stays open.
    if(body===lastBody)return;lastBody=body;
    $("detailContent").innerHTML=body;
    $("syncDetail").onclick=updateDetail;
  }catch(err){lastBody="";$("detailContent").innerHTML='<div class="empty">'+esc(err.message)+'</div>'}
}
function idSafe(id){return /^[a-f0-9]{32}$/.test(id)?id:""}
function defaultDate(){const day=new Date();day.setDate(day.getDate()+30);$("validUntil").value=day.toISOString().slice(0,10)}
async function init(){renderTools();defaultDate();try{const s=await api("/api/session");if(s.authenticated){csrf=s.csrf;$("loginback").classList.add("hidden");$("backendbadge").textContent=s.backend==="github"?"GitHub Actions":"Runner local";await load()}else{$("loginback").classList.remove("hidden")}}catch(err){$("loginerror").textContent=err.message}}
setInterval(()=>{if($("loginback").classList.contains("hidden")){if(detailId&&$("view-detail").classList.contains("active"))updateDetail();else load()}},12000);
// WebAuthn / passkey login and enrollment (ES256 only, UV required).
let passkeyAbort=null;
function b64raw(buf){const bytes=new Uint8Array(buf);let bin="";for(let i=0;i<bytes.length;i++)bin+=String.fromCharCode(bytes[i]);return btoa(bin).replace(/\\+/g,"-").replace(/\\//g,"_").replace(/=+$/,"")}
function raw64(value){const str=value.replace(/-/g,"+").replace(/_/g,"/");return Uint8Array.from(atob(str.padEnd(Math.ceil(str.length/4)*4,"=")),x=>x.charCodeAt(0))}
function credentialJson(cred){
  if(typeof cred.toJSON==="function")return cred.toJSON();
  const response=cred.response;
  return {id:cred.id,rawId:b64raw(cred.rawId),type:cred.type,response:response.attestationObject?
    {clientDataJSON:b64raw(response.clientDataJSON),attestationObject:b64raw(response.attestationObject)}:
    {clientDataJSON:b64raw(response.clientDataJSON),authenticatorData:b64raw(response.authenticatorData),
      signature:b64raw(response.signature),userHandle:response.userHandle?b64raw(response.userHandle):null}};
}
function loginOptions(raw){return {challenge:raw64(raw.challenge),rpId:raw.rpId,timeout:raw.timeout,userVerification:"required",allowCredentials:[]}}
function registerOptions(raw){return {challenge:raw64(raw.challenge),rp:raw.rp,
  user:{...raw.user,id:raw64(raw.user.id)},
  pubKeyCredParams:raw.pubKeyCredParams,
  timeout:raw.timeout,attestation:"none",
  authenticatorSelection:raw.authenticatorSelection,
  excludeCredentials:(raw.excludeCredentials||[]).map(x=>({...x,id:raw64(x.id)}))}}
async function applyPasskeyCredential(cred){
  const result=await api("/api/passkeys/authentication/verify","POST",credentialJson(cred));
  csrf=result.csrf;
  $("password").value="";
  $("loginback").classList.add("hidden");
  $("backendbadge").textContent="GitHub Actions";
  await load();
}
async function passkeySignIn(){
  $("loginerror").textContent="";
  if(!window.PublicKeyCredential||!navigator.credentials)throw Error("Este navegador não suporta chave-senha.");
  if(passkeyAbort){passkeyAbort.abort();passkeyAbort=null}
  const raw=await api("/api/passkeys/authentication/options","POST",{});
  const credential=await navigator.credentials.get({publicKey:loginOptions(raw)});
  if(!credential)throw Error("Nenhuma chave-senha selecionada");
  await applyPasskeyCredential(credential);
}
$("passkeyLogin").onclick=async()=>{
  $("passkeyLogin").disabled=true;
  try{await passkeySignIn()}catch(e){$("loginerror").textContent=e.message||"Falha no Face ID"}
  finally{$("passkeyLogin").disabled=false}
};
async function conditionalPasskeySignIn(){
  if(!window.PublicKeyCredential||!navigator.credentials||!PublicKeyCredential.isConditionalMediationAvailable)return;
  if(!await PublicKeyCredential.isConditionalMediationAvailable())return;
  if($("loginback").classList.contains("hidden"))return;
  try{
    const raw=await api("/api/passkeys/authentication/options","POST",{});
    passkeyAbort=new AbortController();
    const cred=await navigator.credentials.get({publicKey:loginOptions(raw),mediation:"conditional",signal:passkeyAbort.signal});
    if(cred)await applyPasskeyCredential(cred);
  }catch(e){if(e.name!=="AbortError"&&e.message&&!/Nenhuma chave-senha/.test(e.message))console.debug("Passkey conditional not available");}
}
$("securityManage").onclick=async()=>{
  $("identityFeedback").textContent="";
  $("securityCover").classList.remove("hidden");
  try{
    const account=await api("/api/security");
    $("identityEmail").value=account.email||"";
    $("identityStatus").textContent=(account.passkeys||0)+" chave(s)-senha cadastrada(s). "+
      (account.email?"E-mail de login vinculado: "+account.email:"E-mail de login ainda não configurado.");
  }catch(e){$("identityStatus").textContent=e.message}
};
$("securityClose").onclick=()=>$("securityCover").classList.add("hidden");
$("passkeyRegister").onclick=async()=>{
  $("identityFeedback").textContent="";
  if(!window.PublicKeyCredential||!navigator.credentials){$("identityFeedback").textContent="Navegador sem suporte a chave-senha.";return}
  if(passkeyAbort){passkeyAbort.abort();passkeyAbort=null}
  $("passkeyRegister").disabled=true;
  try{
    const data=await api("/api/passkeys/registration/options","POST",{});
    const cred=await navigator.credentials.create({publicKey:registerOptions(data)});
    if(!cred)throw Error("Criação cancelada");
    await api("/api/passkeys/registration/verify","POST",credentialJson(cred));
    $("identityFeedback").textContent="Chave-senha cadastrada. Na próxima entrada use Face ID.";
    const account=await api("/api/security");
    $("identityStatus").textContent=account.passkeys+" chave(s)-senha cadastrada(s).";
  }catch(e){$("identityFeedback").textContent=e.message||"Erro ao criar chave-senha"}
  finally{$("passkeyRegister").disabled=false}
};
$("identityForm").onsubmit=async(e)=>{
  e.preventDefault();$("identityFeedback").textContent="";
  try{
    await api("/api/security/password","POST",{email:$("identityEmail").value,password:$("identityPassword").value});
    $("identityPassword").value="";
    $("identityFeedback").textContent="E-mail e senha de login atualizados.";
    $("identityStatus").textContent="E-mail vinculado: "+$("identityEmail").value;
  }catch(error){$("identityFeedback").textContent=error.message}
};
init().then(()=>conditionalPasskeySignIn());
})();
</script>
</body></html>`;
