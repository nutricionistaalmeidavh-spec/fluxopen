export const SAAS_HTML = `<!doctype html><html lang="pt-BR"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Blindora · Projetos</title>
<style>*{box-sizing:border-box}body{margin:0;background:#0e1724;color:#e8eff7;font:15px system-ui}main{max-width:1050px;margin:auto;padding:24px}h1{font-size:28px}h2{font-size:19px}section{background:#172535;border:1px solid #2e4358;border-radius:14px;padding:20px;margin:16px 0}label{display:block;margin:10px 0 4px;color:#bdcbd9}input,select,button{font:inherit;border-radius:8px;padding:10px;border:1px solid #456076;background:#101b28;color:#fff;max-width:100%}input,select{width:100%}button{background:#16786f;cursor:pointer;margin:10px 5px 0 0}button:disabled{opacity:.5}a{color:#7ce3d4}small,p{color:#bdcbd9}ul{padding:0;list-style:none}li{padding:12px 0;border-bottom:1px solid #34495e;overflow-wrap:anywhere}li button{margin-left:10px}#message{min-height:24px;color:#ffd190}form{max-width:620px}.hide{display:none}header{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}main,section,form,header>div,details{min-width:0}p,small,summary,h1,h2,h3,h4{overflow-wrap:anywhere}button{white-space:normal;overflow-wrap:anywhere;max-width:calc(100% - 15px)}input,select{min-width:0}#securitySecret,#runnerSecret,#recoverySecret{word-break:break-all;user-select:all}@media(max-width:480px){main{padding:14px}section{padding:14px}li button{margin-left:0}}</style>
<main><header><div><h1>Blindora · Projetos</h1><p>Área de trabalho isolada · análise e inventário</p></div><a href="/">Painel administrativo</a></header><p id="message" role="status" aria-live="polite"></p>
<section id="login"><h2>Entrar</h2><form id="loginForm"><label for="email">E-mail</label><input id="email" type="email" autocomplete="username" required><label for="password">Senha</label><input id="password" type="password" autocomplete="current-password" required><button>Entrar</button></form><details><summary>Recuperar acesso</summary><p>Solicite um código ao seu e-mail previamente verificado ou ao administrador. O código expira em 30 minutos.</p><form id="requestRecovery"><label for="requestRecoveryEmail">E-mail cadastrado</label><input id="requestRecoveryEmail" type="email" required><button>Enviar código por e-mail</button></form><form id="recoveryForm"><label for="recoveryToken">Código de recuperação</label><input id="recoveryToken" type="password" required minlength="64" maxlength="64" autocomplete="off"><label for="recoveryPassword">Nova senha</label><input id="recoveryPassword" type="password" required minlength="16" autocomplete="new-password"><button>Redefinir senha</button></form></details></section>
<section id="provision" class="hide"><h2>Criar organização (administrador)</h2><form id="provisionForm"><label for="orgName">Organização</label><input id="orgName" required maxlength="100"><label for="orgEmail">E-mail do responsável</label><input id="orgEmail" type="email" required><label for="orgPassword">Senha inicial</label><input id="orgPassword" type="password" required minlength="16" autocomplete="new-password"><button>Criar organização</button></form><h3>Organizações cadastradas</h3><button id="refreshOrganizations">Atualizar organizações</button><ul id="organizationList"></ul><h3>Recuperação de conta</h3><form id="adminRecovery"><label for="recoveryEmail">E-mail verificado do usuário</label><input id="recoveryEmail" type="email" required><button>Emitir código temporário</button></form><p id="recoverySecret"></p><h3>Plano comercial opcional</h3><form id="adminPlan"><label for="planWorkspace">ID da organização</label><input id="planWorkspace" required><label for="planChoice">Plano</label><select id="planChoice"><option value="core">Core gratuito</option><option value="pro">Pro opcional</option><option value="agency">Agência opcional</option></select><button>Registrar plano</button></form><h3>Cobranças opcionais</h3><form id="billingAdmin"><label for="billingWorkspace">ID da organização</label><input id="billingWorkspace" required><label for="billingDescription">Descrição</label><input id="billingDescription" maxlength="200" required><label for="billingAmount">Valor em R$</label><input id="billingAmount" type="number" step="0.01" min="0.01" required><label for="billingDue">Vencimento</label><input id="billingDue" type="date" required><label for="billingLink">Link de pagamento externo (opcional)</label><input id="billingLink" type="url"><button>Registrar cobrança</button><button id="billingRefresh" type="button">Consultar cobranças</button></form><ul id="adminBills"></ul><h3>Vincular instalação GitHub App</h3><form id="connectForm"><label for="workspaceId">ID da organização</label><input id="workspaceId" required><label for="connectProjectId">ID do projeto</label><input id="connectProjectId" required><label for="installationId">ID da instalação</label><input id="installationId" type="number" min="1" required><label for="repositoryId">ID do repositório</label><input id="repositoryId" type="number" min="1" required><button>Vincular repositório autorizado</button></form></section>
<div id="workspace" class="hide"><button id="logout">Sair</button><section><h2>Visão executiva</h2><p id="planLabel"></p><button id="refreshOverview">Atualizar indicadores</button><ul id="overviewStats"></ul><p id="overviewNote"></p><details><summary>Primeiros passos</summary><ol><li>Crie um projeto e cadastre os ativos autorizados.</li><li>Verifique o domínio ou conecte um repositório autorizado.</li><li>Cadastre coletores e instale os motores escolhidos na sua infraestrutura.</li><li>Revise os incidentes e confirme cada sinal antes de responder.</li></ol></details></section><section><h2>Minha conta</h2><p id="emailState"></p><button id="verifyEmail">Enviar código de verificação</button><form id="verifyEmailForm"><label for="verifyEmailToken">Código enviado</label><input id="verifyEmailToken" type="password" minlength="64" maxlength="64" required><button>Verificar e-mail</button></form><label><input id="emailAlerts" type="checkbox" style="width:auto"> Receber resumo diário de incidentes por e-mail</label><button id="saveEmailAlerts">Salvar preferência</button></section><section><h2>Cobranças opcionais</h2><p>O núcleo gratuito não depende de pagamento. Confirmação manual pelo administrador.</p><ul id="myBills"></ul></section><section id="membersSection"><h2>Equipe</h2><form id="memberForm" class="hide"><label for="memberEmail">E-mail</label><input id="memberEmail" type="email" required><label for="memberPassword">Senha inicial</label><input id="memberPassword" type="password" minlength="16" required><label for="memberRole">Permissão</label><select id="memberRole"><option value="member">Colaborador</option><option value="viewer">Somente leitura</option></select><button>Adicionar usuário</button></form><ul id="members"></ul></section><section><h2>Projetos</h2><form id="projectForm"><label for="projectName">Nome do projeto</label><input id="projectName" required maxlength="120"><button>Criar projeto</button></form><ul id="projects"></ul></section>
<section id="detail" class="hide"><h2 id="projectTitle"></h2><h3>GitHub App</h3><ul id="connections"></ul><h4>Eventos recentes</h4><ul id="events"></ul><h3>Ativos</h3><form id="assetForm"><label for="kind">Tipo</label><select id="kind"><option value="web">Aplicação web</option><option value="repository">Repositório</option></select><label for="environment">Ambiente</label><select id="environment"><option value="production">Produção</option><option value="staging">Homologação</option><option value="development">Desenvolvimento</option></select><label for="locator">URL ou owner/repo</label><input id="locator" required maxlength="300"><button>Adicionar ativo</button></form><small>O cadastro é somente inventário: não autoriza acesso nem inicia testes.</small><ul id="assets"></ul>
<h3>Autorização de domínio</h3><form id="authForm"><label for="authAsset">Ativo web</label><select id="authAsset" required></select><label for="authReference">Referência de autorização</label><input id="authReference" maxlength="300" minlength="15"><button name="action" value="challenge">Gerar TXT</button><button name="action" value="verify">Verificar TXT</button></form><p id="challengeText"></p><div id="runnerSection" class="hide"><h3>Runner local / CI</h3><p>Credencial temporária exclusiva deste projeto. Ao gerar uma nova, a anterior será revogada.</p><button id="runnerCreate">Gerar credencial</button><button id="runnerRevoke">Revogar credencial</button><p id="runnerSecret"></p></div><h3>Proteção contínua</h3><p>Eventos recebidos de coletores autorizados. Ausência de eventos não indica proteção ativa.</p><div id="securityOwner" class="hide"><form id="securityForm"><label for="securityName">Nome do coletor</label><input id="securityName" maxlength="100" required><label for="securitySource">Integração</label><select id="securitySource"><option value="agent">Agente Windows/Linux</option><option value="monitor">Monitor HTTP/TLS</option><option value="wazuh">Wazuh</option><option value="osquery">osquery</option><option value="suricata">Suricata</option><option value="clamav">ClamAV</option><option value="defender">Microsoft Defender</option></select><button>Cadastrar coletor</button></form><p id="securitySecret"></p></div><h4>Coletores</h4><ul id="securityAgents"></ul><h4>Eventos recentes</h4><ul id="securityEvents"></ul><h3>Central de incidentes</h3><p id="incidentUnread" role="status"></p><button id="refreshIncidents">Atualizar incidentes</button><label for="incidentFilter">Estado</label><select id="incidentFilter"><option value="all">Todos</option><option value="open">Abertos</option><option value="reviewing">Em revisão</option><option value="closed">Encerrados</option><option value="unread">Não lidos</option></select><ul id="incidents"></ul><ul id="incidentHistory"></ul><h3>Execuções de análise</h3><ul id="reports"></ul><form id="compareReports"><label for="compareBefore">Relatório anterior</label><select id="compareBefore" required></select><label for="compareAfter">Relatório atual</label><select id="compareAfter" required></select><button>Comparar</button></form><p id="comparisonResult"></p><h3>Central de achados</h3><form id="importForm"><label for="reportAsset">Ativo relacionado (opcional)</label><select id="reportAsset"></select><label for="reportCommit">Commit (opcional)</label><input id="reportCommit" maxlength="64"><label for="reportFile">Importar relatório normalizado localmente</label><input id="reportFile" type="file" accept=".json,application/json" required><button>Importar</button></form><small>Importe o resultado do adaptador scanner/code_audit.py. Não envie código, tokens ou credenciais.</small><ul id="findings"></ul></section></div></main>
<script>
const $=x=>document.getElementById(x);let csrf="",adminCsrf="",pid="",role="",members=[],incidentData=[];
const oauthQuery=new URLSearchParams(location.search);
if(oauthQuery.has("state"))history.replaceState(null,"",location.pathname);
const githubControls=document.createElement("div"),githubChoices=document.createElement("ul");
$("connections").before(githubControls,githubChoices);
const show=(x,on)=>$(x).classList.toggle("hide",!on);
const msg=x=>{$("message").textContent=x};
async function api(path,method="GET",body,token=csrf){
 const res=await fetch("/api/saas/"+path,{method,headers:{"Content-Type":"application/json","X-CSRF-Token":token},body:body===undefined?undefined:JSON.stringify(body)});
 const data=await res.json();if(!res.ok)throw Error(data.detail||"Falha na solicitação");return data;
}
function run(fn){return async e=>{e?.preventDefault();try{msg("");await fn(e)}catch(err){msg(err.message||"Erro")}}}
function list(id,rows,render){const box=$(id);box.replaceChildren();for(const r of rows){const li=document.createElement("li");render(li,r);box.append(li)}if(!rows.length){const li=document.createElement("li");li.textContent="Nenhum registro.";box.append(li)}}
function button(label,fn){const b=document.createElement("button");b.type="button";b.textContent=label;b.onclick=run(fn);return b}
async function loadMembers(){members=await api("members");list("members",members,(li,m)=>{li.textContent=m.email+" · "+m.role});show("memberForm",role==="owner");}
async function projects(){list("projects",await api("projects"),(li,p)=>{li.textContent=p.name+" · "+p.id;li.append(button("Abrir",()=>openProject(p)))})}
async function openProject(p){pid=p.id;$("securitySecret").textContent="";show("securityOwner",role==="owner");$("runnerSecret").textContent="";show("runnerSection",role==="owner");$("projectTitle").textContent=p.name;show("detail",true);
 githubChoices.replaceChildren();
 githubControls.replaceChildren();
 if(role==="owner")githubControls.append(button("Conectar GitHub",async()=>{
  const {url}=await api("github/start","POST",{projectId:p.id});
  location.assign(url);
 }));
 await refresh()
}
async function finishGithub(){
 const state=oauthQuery.get("state"),code=oauthQuery.get("code");
 if(!state)return;
 if(!code)throw Error("A autorização no GitHub não foi concluída.");
 const result=await api("github/finish","POST",{state,code});
 const project=await api("projects/"+result.projectId);
 await openProject(project);
 if(!result.repositories.length){
  msg("Instale a Blindora nos repositórios desejados e depois selecione Conectar GitHub.");
  if(result.installUrl){
   const link=document.createElement("a");link.href=result.installUrl;link.target="_blank";link.rel="noopener noreferrer";link.textContent="Instalar ou configurar no GitHub";githubControls.append(link);
  }
  return;
 }
 listGithubChoices(result.repositories,state,project.id);
}
function listGithubChoices(repositories,state,projectId){
 for(const repo of repositories){
  const item=document.createElement("li");item.textContent=repo.name;
  item.append(button("Vincular",async()=>{
   if(pid!==projectId)return;
   const linked=await api("github/select","POST",{state,choice:repo.id,projectId});
   githubChoices.replaceChildren();
   msg("Repositório vinculado: "+linked.fullName);
   await refresh();
  }));
  githubChoices.append(item);
 }
}
async function finishAdminGithub(state){
 sessionStorage.removeItem("blindora-admin-github-state");
 show("login",false);
 const section=document.createElement("section");
 const heading=document.createElement("h2");
 heading.textContent="Conectar GitHub";
 section.append(heading,githubControls,githubChoices);
 document.querySelector("main").append(section);
 const back=document.createElement("a");
 back.href="/";back.textContent="Voltar ao painel";
 githubControls.append(back);
 const code=oauthQuery.get("code");
 if(!code)throw Error("A autorização no GitHub não foi concluída.");
 const sessionResponse=await fetch("/api/session",{cache:"no-store"});
 const session=await sessionResponse.json();
 if(!session.authenticated)throw Error("Entre novamente no painel e clique em Conectar GitHub.");
 const result=await api("github/admin/finish","POST",{state,code},session.csrf);
 if(!result.repositories.length){
  msg("Instale a Blindora nos repositórios desejados e tente de novo pelo painel.");
  if(result.installUrl){
   const install=document.createElement("a");
   install.href=result.installUrl;install.textContent="Instalar Blindora no GitHub";
   githubControls.prepend(install,document.createElement("br"));
  }
  return;
 }
 for(const repository of result.repositories){
  const item=document.createElement("li");
  item.textContent=repository.name;
  item.append(button("Conectar",async()=>{
   const linked=await api("github/admin/select","POST",{state,choice:repository.id},session.csrf);
   sessionStorage.setItem("blindora-github-connected",linked.fullName);
   location.replace("/");
  }));
  githubChoices.append(item);
 }
}
async function loadEmail(){const d=await api("email/preferences");$("emailState").textContent=d.verified?"E-mail verificado":d.enabled?"E-mail ainda não verificado":"Envio de e-mail não configurado";$("verifyEmail").disabled=!d.enabled;$("verifyEmailForm").querySelector("button").disabled=!d.enabled;$("emailAlerts").checked=d.alerts;$("saveEmailAlerts").disabled=!d.verified}
function billLabel(b){return b.description+" · "+(b.amount_cents/100).toLocaleString("pt-BR",{style:"currency",currency:"BRL"})+" · "+b.due+" · "+({pending:"Pendente",paid:"Pago",cancelled:"Cancelado"}[b.status]||b.status)}
async function loadBills(){list("myBills",await api("billing"),(li,b)=>{li.textContent=billLabel(b);if(b.status==="pending"&&b.payment_url){const link=document.createElement("a");link.href=b.payment_url;link.rel="noopener noreferrer";link.target="_blank";link.textContent=" Abrir pagamento externo";li.append(link)}})}
async function loadAdminBills(){const w=$("billingWorkspace").value;list("adminBills",await api("admin/billing?workspaceId="+encodeURIComponent(w),"GET",undefined,adminCsrf),(li,b)=>{li.textContent=billLabel(b);if(b.status==="pending")for(const [status,label] of [["paid","Confirmar pagamento"],["cancelled","Cancelar"]])li.append(button(label,async()=>{if(!confirm(label+"?"))return;await api("admin/billing","PATCH",{workspaceId:w,id:b.id,status},adminCsrf);await loadAdminBills()}))})}
async function loadOrganizations(){const rows=await api("admin/organizations","GET",undefined,adminCsrf);list("organizationList",rows,(li,w)=>{li.textContent=w.name+" · "+w.plan+" · "+w.members+" usuários · "+w.projects+" projetos";li.append(button("Selecionar",async()=>{$("workspaceId").value=w.id;$("planWorkspace").value=w.id;$("billingWorkspace").value=w.id;$("planChoice").value=w.plan}))})}
async function loadOverview(){const [d,plan]=await Promise.all([api("overview"),api("plan")]);$("planLabel").textContent="Plano: "+plan.plan+" · "+plan.description;list("overviewStats",[["Projetos",d.projects],["Ativos",d.assets],["Incidentes em aberto",d.openIncidents],["Críticos em aberto",d.criticalIncidents],["Achados em aberto",d.openFindings],["Coletores cadastrados ativos",d.agents],["Coletores com envio na última hora",d.recentAgents],["Eventos recebidos em 24h",d.events24h],["Notificações não lidas",d.unread],...d.bySeverity.map(s=>["Incidentes "+s.severity,s.count])],(li,r)=>{li.textContent=r[0]+": "+r[1]});$("overviewNote").textContent=d.note}
function renderIncidents(){const p=pid,filter=$("incidentFilter").value;list("incidents",incidentData.filter(i=>filter==="all"||(filter==="unread"?i.unread:i.status===filter)),(li,i)=>{li.textContent=(i.unread?"Novo · ":"")+i.severity+" · "+i.source+" · "+i.summary+" · "+i.occurrences+" ocorrência(s) · "+i.status;const recommendation=document.createElement("p");recommendation.textContent=i.recommendation;li.append(recommendation,button("Histórico",async()=>{const rows=await api("projects/"+p+"/incidents/"+i.id);if(pid===p)list("incidentHistory",rows,(node,row)=>{node.textContent=new Date(row.created*1000).toLocaleString("pt-BR")+" · "+row.status})}));if(role!=="viewer"){if(i.unread)li.append(button("Marcar como lido",async()=>{await api("projects/"+p+"/incidents","PATCH",{id:i.id,action:"read"});await loadIncidents();await loadOverview()}));for(const [status,label] of [["open","Reabrir"],["reviewing","Em revisão"],["closed","Encerrar"]])if(status!==i.status)li.append(button(label,async()=>{await api("projects/"+p+"/incidents","PATCH",{id:i.id,status});await loadIncidents();await loadOverview()}))}})}
async function loadIncidents(){const p=pid;if(!p)return;const d=await api("projects/"+p+"/incidents");if(p!==pid)return;incidentData=d.incidents;$("incidentUnread").textContent=d.unread+" notificações não lidas";$("incidentHistory").replaceChildren();renderIncidents()}
async function refresh(){
 const p=pid;if(!p)return;const [assets,findings,github,reports,security]=await Promise.all([api("projects/"+p+"/assets"),api("projects/"+p+"/findings"),api("projects/"+p+"/github"),api("projects/"+p+"/reports"),api("projects/"+p+"/security")]);if(p!==pid)return;
 await loadIncidents();if(p!==pid)return;
 list("connections",github.connections,(li,g)=>{li.textContent=g.full_name+" · "+g.default_branch});
 list("events",github.events,(li,g)=>{li.textContent=g.kind+" · "+g.ref+" · "+g.commit_sha.slice(0,12)});
 list("securityAgents",security.agents,(li,a)=>{li.textContent=a.name+" · "+a.source+" · "+(a.revoked?"Revogado":a.expires*1000<Date.now()?"Expirado":a.last_seen?"Último envio: "+new Date(a.last_seen*1000).toLocaleString("pt-BR"):"Aguardando primeiro envio");if(role==="owner"&&!a.revoked)li.append(button("Revogar",async()=>{if(!confirm("Revogar este coletor?"))return;await api("projects/"+p+"/security","DELETE",{id:a.id});await refresh()}))});
 list("securityEvents",security.events,(li,e)=>{li.textContent=new Date(e.observed*1000).toLocaleString("pt-BR")+" · "+e.source+" · "+e.severity+" · "+e.summary});
 for(const field of ["compareBefore","compareAfter"]){const select=$(field);select.replaceChildren(new Option("Selecione",""));for(const r of reports.filter(r=>r.asset_id))select.append(new Option(new Date(r.created*1000).toLocaleString("pt-BR")+" · "+(r.commit_sha||r.id).slice(0,12),r.id))}
 $("comparisonResult").textContent="";
 list("reports",reports,(li,r)=>{li.textContent=(r.commit_sha||"Sem commit")+" · "+r.provenance+" · "+r.modules.map(m=>m.tool+": "+m.status).join(", ")});
 for(const [field,items] of [["authAsset",assets.filter(a=>a.kind==="web")],["reportAsset",assets]]){const select=$(field);select.replaceChildren(new Option("Selecionar", ""));for(const a of items)select.append(new Option(a.locator,a.id));}
 list("assets",assets,(li,a)=>{li.textContent=a.kind+" · "+a.environment+" · "+a.locator});
 list("findings",findings,(li,f)=>{li.textContent=f.severity+" · "+f.title+" · "+f.location+" · "+f.status+" · "+f.occurrences+" ocorrência(s)";const s=document.createElement("select");s.setAttribute("aria-label","Estado do achado");for(const [v,t] of [["open","Aberto"],["reviewing","Em revisão"],["accepted_risk","Risco aceito"],["resolved_manual","Resolvido manualmente"]]){const o=document.createElement("option");o.value=v;o.textContent=t;s.append(o)}s.value=f.status;li.append(s,button("Detalhes",async()=>{const d=await api("projects/"+p+"/findings/"+f.id);msg("Observações: "+d.observations.length+" · Alterações: "+d.history.length+" · Responsável: "+(members.find(m=>m.id===d.assignment?.user_id)?.email||"Não atribuído"))}));if(role!=="viewer"){const assignee=document.createElement("select");assignee.setAttribute("aria-label","Responsável");assignee.append(new Option("Manter responsável",""),new Option("Sem responsável","none"));for(const m of members)assignee.append(new Option(m.email,m.id));li.append(assignee,button("Salvar",async()=>{const data={status:s.value};if(assignee.value)data.assigneeId=assignee.value==="none"?null:assignee.value;await api("projects/"+p+"/findings/"+f.id,"PATCH",data);await refresh()}))}});
}
async function enter(){const data=await api("session");csrf=data.csrf;role=data.role;show("login",false);show("workspace",true);for(const field of ["projectForm","assetForm","authForm","importForm"])show(field,role!=="viewer");await loadMembers();await projects();await Promise.all([loadOverview(),loadEmail(),loadBills()])}
$("requestRecovery").onsubmit=run(async()=>{const d=await api("recovery/request","POST",{email:$("requestRecoveryEmail").value});msg(d.message)});
$("verifyEmail").onclick=run(async()=>{await api("email/verify/request","POST",{});msg("Código solicitado. Confira o e-mail.")});
$("verifyEmailForm").onsubmit=run(async()=>{await api("email/verify/confirm","POST",{token:$("verifyEmailToken").value});$("verifyEmailToken").value="";await loadEmail()});
$("saveEmailAlerts").onclick=run(async()=>{await api("email/preferences","POST",{alerts:$("emailAlerts").checked});await loadEmail();msg("Preferência salva")});
$("billingRefresh").onclick=run(loadAdminBills);
$("billingAdmin").onsubmit=run(async()=>{if(!confirm("Registrar cobrança opcional? Nenhum valor será debitado automaticamente."))return;await api("admin/billing","POST",{workspaceId:$("billingWorkspace").value,amountCents:Math.round(Number($("billingAmount").value)*100),due:$("billingDue").value,description:$("billingDescription").value,paymentUrl:$("billingLink").value},adminCsrf);await loadAdminBills()});
$("refreshOrganizations").onclick=run(loadOrganizations);
$("refreshOverview").onclick=run(loadOverview);$("refreshIncidents").onclick=run(async()=>{await loadIncidents();await loadOverview()});$("incidentFilter").onchange=renderIncidents;
$("recoveryForm").onsubmit=run(async()=>{await api("recovery","POST",{token:$("recoveryToken").value,password:$("recoveryPassword").value});$("recoveryToken").value="";$("recoveryPassword").value="";msg("Senha redefinida. Entre novamente.")});
$("adminRecovery").onsubmit=run(async()=>{if(!confirm("Confirme a identidade do usuário antes de emitir o código."))return;const d=await api("admin/recovery","POST",{email:$("recoveryEmail").value},adminCsrf);$("recoverySecret").textContent=d.token+" — envie somente pelo canal verificado; expira em 30 minutos."});
$("adminPlan").onsubmit=run(async()=>{await api("admin/plan","POST",{workspaceId:$("planWorkspace").value,plan:$("planChoice").value},adminCsrf);msg("Plano registrado, sem cobrança automática.");await loadOrganizations()});
$("loginForm").onsubmit=run(async()=>{await api("login","POST",{email:$("email").value,password:$("password").value});$("password").value="";await enter()});
$("logout").onclick=run(async()=>{await api("logout","POST",{});location.reload()});
$("projectForm").onsubmit=run(async()=>{await api("projects","POST",{name:$("projectName").value});$("projectName").value="";await projects()});
$("assetForm").onsubmit=run(async()=>{await api("projects/"+pid+"/assets","POST",{kind:$("kind").value,environment:$("environment").value,locator:$("locator").value});$("locator").value="";await refresh()});
$("importForm").onsubmit=run(async()=>{const file=$("reportFile").files[0];if(!file||file.size>5*1024*1024)throw Error("Arquivo inválido ou superior a 5 MiB");const data=JSON.parse(await file.text());const batches=Array.isArray(data.batches)?data.batches:[data];const project=pid;const all=batches.flatMap(b=>Array.isArray(b.findings)?b.findings:[]);const report=await api("projects/"+project+"/reports","POST",{assetId:$("reportAsset").value||null,commitSha:$("reportCommit").value.trim(),modules:Array.isArray(data.modules)?data.modules:[]});let n=0;for(let i=0;i<all.length;i+=40){const r=await api("projects/"+project+"/findings","POST",{reportId:report.id,findings:all.slice(i,i+40)});n+=r.accepted}msg(n+" registros importados");$("reportFile").value="";await refresh()});
$("provisionForm").onsubmit=run(async()=>{const created=await api("provision","POST",{name:$("orgName").value,email:$("orgEmail").value,password:$("orgPassword").value},adminCsrf);$("orgPassword").value="";$("workspaceId").value=created.id;$("planWorkspace").value=created.id;$("billingWorkspace").value=created.id;msg("Organização criada: "+created.id);await loadOrganizations()});
$("compareReports").onsubmit=run(async()=>{const p=pid,b=$("compareBefore").value,a=$("compareAfter").value;const d=await api("projects/"+p+"/reports/compare?before="+encodeURIComponent(b)+"&after="+encodeURIComponent(a));if(pid===p)$("comparisonResult").textContent=d.newCount+" novos · "+d.persistingCount+" persistentes · "+d.notObservedCount+" não observados · "+d.notComparableCount+" sem cobertura comparável. "+d.note});
$("securityForm").onsubmit=run(async()=>{const p=pid;const result=await api("projects/"+p+"/security","POST",{name:$("securityName").value,source:$("securitySource").value});if(pid!==p)return;$("securitySecret").textContent=result.token+" — copie para BLINDORA_AGENT_TOKEN. Expira em 30 dias. Não será exibido novamente.";await refresh()});
$("runnerCreate").onclick=run(async()=>{if(!confirm("Gerar nova credencial e revogar a anterior?"))return;const data=await api("projects/"+pid+"/runner","POST",{});$("runnerSecret").textContent=data.token+" — copie para FLUXOPEN_RUNNER_TOKEN. Não será exibida novamente."});
$("runnerRevoke").onclick=run(async()=>{await api("projects/"+pid+"/runner","DELETE",{});$("runnerSecret").textContent="Credencial revogada."});
$("memberForm").onsubmit=run(async()=>{await api("members","POST",{email:$("memberEmail").value,password:$("memberPassword").value,role:$("memberRole").value});$("memberPassword").value="";await loadMembers()});
$("authForm").onsubmit=run(async e=>{const result=await api("projects/"+pid+"/authorization","POST",{assetId:$("authAsset").value,action:e.submitter.value,reference:$("authReference").value});$("challengeText").textContent=result.verified?"Controle DNS verificado.":result.name+" TXT "+result.value});
$("connectForm").onsubmit=run(async()=>{const result=await api("github/connect","POST",{workspaceId:$("workspaceId").value,projectId:$("connectProjectId").value,installationId:Number($("installationId").value),repositoryId:Number($("repositoryId").value)},adminCsrf);msg("Repositório vinculado: "+result.fullName)});
(async()=>{const state=oauthQuery.get("state");if(state&&state===sessionStorage.getItem("blindora-admin-github-state")){try{await finishAdminGithub(state)}catch(err){msg(err.message)}return}try{await enter();await finishGithub()}catch(err){if(state)msg(err.message)}try{const r=await fetch("/api/session");const d=await r.json();if(d.authenticated){adminCsrf=d.csrf;show("provision",true);await loadOrganizations()}}catch{}})();
</script></html>`;
