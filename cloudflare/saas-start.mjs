// Guided entry of the customer workspace: one site, one next step. Everything else stays in the other views.
export const START_CSS=`#menu{display:flex;gap:4px;overflow-x:auto;margin:20px 0 0;border-bottom:1px solid #a7b6c6}#menu button{margin:0;border:0;border-bottom:3px solid transparent;border-radius:0;background:none;color:var(--mute);white-space:nowrap;padding:10px 14px}#menu button[aria-current]{color:var(--ink);border-color:var(--ink)}#menu #logout{margin-left:auto}
#message:empty{min-height:0;margin:0}#haveAccount{margin-right:0}#addSite{border:0;background:none;padding:0;margin:26px 0 0;text-decoration:underline;text-underline-offset:4px}#message:not(:empty){position:sticky;top:8px;z-index:3;background:#fff;border:1px solid var(--line);border-radius:12px;padding:12px 16px}
#start{padding:clamp(20px,4vw,40px);border-radius:18px}#start h2{font-size:clamp(26px,4vw,36px);letter-spacing:-.03em;line-height:1.1;max-width:22ch}#start>div>p{font-size:17px;max-width:56ch;margin:0 0 8px}#start form{max-width:520px}#start .main,#start form>button:not([type=button]){min-height:52px;padding:12px 24px;font-size:17px;margin-top:18px}
.track3{display:flex;gap:8px;list-style:none;padding:0;margin:0 0 28px}.track3 li{flex:1;border:0;border-top:4px solid var(--line);padding:10px 0 0;color:var(--mute);font-weight:600;font-size:15px}.track3 li.done{border-color:var(--brand)}.track3 li.now{border-color:var(--dark);color:var(--ink)}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 24px}.chips button{margin:0}.chips button[aria-pressed=true]{background:var(--dark);border-color:var(--dark);color:#fff}
.dns{margin:18px 0 4px;border:1px solid var(--line);border-radius:12px;overflow:hidden}.dns div{display:grid;grid-template-columns:64px minmax(0,1fr) auto;gap:12px;align-items:center;padding:12px 16px;border-bottom:1px solid var(--line)}.dns div:last-child{border:0}.dns span{color:var(--mute);font-size:14px}.dns code{overflow-wrap:anywhere;font-size:14px}.dns button{margin:0;min-height:40px;padding:6px 14px}
.run{height:8px;border-radius:4px;background:var(--line);overflow:hidden;margin:20px 0;max-width:520px}.run i{display:block;height:100%;width:35%;background:var(--brand);border-radius:4px}@media(prefers-reduced-motion:no-preference){.run i{animation:run 2.2s cubic-bezier(.65,0,.35,1) infinite}}@keyframes run{from{transform:translateX(-100%)}to{transform:translateX(290%)}}
.top3{counter-reset:n;margin:20px 0}.top3 li{padding:18px 0}.top3 strong{display:block;font-size:19px;line-height:1.3;margin:6px 0 4px}.top3 p{margin:0;max-width:64ch}
.next{display:flex;flex-wrap:wrap;align-items:center;gap:10px;margin-top:20px}.next>*{margin:0!important}a.main{display:inline-flex;align-items:center;background:var(--dark);color:#fff;font-weight:600;text-decoration:none;border-radius:10px}.offer{margin-top:28px;padding:18px 20px;background:var(--bg);border-radius:14px}.offer p{color:var(--ink);margin:0 0 4px}
.novo #loginForm,.novo #login>h2,.novo #login>details:not(#signupBox){display:none}body:not(.novo) #haveAccount{display:none}
@media(max-width:600px){#menu{gap:0;justify-content:space-between}#menu button{padding:10px 6px;font-size:15px}.dns div{grid-template-columns:minmax(0,1fr) auto}.dns span{grid-column:1/-1;margin-bottom:-8px}.track3 li{font-size:14px}}`;
export const START_MENU=`<nav id="menu" aria-label="Menu"><button data-view="inicio" type="button">Meus sites</button><button data-view="plano" type="button">Plano</button><button data-view="conta" type="button">Conta</button><button data-view="avancado" type="button">Avançado</button><button id="logout" type="button">Sair</button></nav>`;
export const START_HTML=`<div data-panel="inicio"><section id="start" aria-live="polite"></section></div>`;
export const START_SCRIPT=String.raw`
const VIEWS=["inicio","plano","conta","avancado"];
let sites=[],current="",adding=false,again=false,startTimer=0,limits={};
function view(name){
 for(const v of VIEWS)for(const n of document.querySelectorAll('[data-panel="'+v+'"]'))n.classList.toggle("hide",v!==name);
 for(const b of document.querySelectorAll("#menu [data-view]"))b.dataset.view===name?b.setAttribute("aria-current","page"):b.removeAttribute("aria-current");
}
for(const b of document.querySelectorAll("#menu [data-view]"))b.onclick=run(async()=>{
 const v=b.dataset.view;view(v);
 if(v==="inicio")await loadSites();
 if(v==="avancado"){await projects();await loadOverview();if(pid)await refresh()}
 if(v==="plano")await loadPlan();
});
const hostOf=x=>new URL(x).hostname;
const field=(label,input,id)=>{const l=el("label",label);l.htmlFor=input.id=id;return [l,input]};
const input=(props)=>Object.assign(document.createElement("input"),props);
const main=(label,fn)=>{const b=button(label,fn);b.className="main";return b};
async function copy(text,b){try{await navigator.clipboard.writeText(text);const old=b.textContent;b.textContent="Copiado";setTimeout(()=>{b.textContent=old},1800)}catch{msg("Não foi possível copiar. Selecione o texto e copie.")}}
/** Most DNS panels complete the domain on their own, so the short name is what the person types. */
function shortName(host){
 const p=host.split("."),zone=p.length>2&&p.at(-1).length===2&&p.at(-2).length<=4?3:2;
 return ["_fluxopen-verification",...p.slice(0,Math.max(0,p.length-zone))].join(".");
}
async function loadSites(){
 clearTimeout(startTimer);
 sites=await api("sites");
 if(!sites.some(s=>s.id===current))current=sites[0]?.id||"";
 await renderStart();
}
function steps(n){const ul=el("ol",undefined,"track3");["Site","Domínio","Auditoria"].forEach((t,i)=>{const li=el("li",t,i+1<n?"done":i+1===n?"now":"");if(i+1===n)li.setAttribute("aria-current","step");ul.append(li)});return ul}
async function renderStart(){
 const box=$("start"),s=sites.find(x=>x.id===current),body=el("div"),readOnly=role==="viewer",key=current;
 if(sites.length>1&&!adding){
  const chips=el("div",undefined,"chips");
  for(const x of sites){const b=button(hostOf(x.locator),async()=>{current=x.id;again=false;await renderStart()});b.setAttribute("aria-pressed",x.id===current);chips.append(b)}
  body.append(chips);
 }
 if(!s||adding)stepSite(body,readOnly);
 else if(["queued","running"].includes(s.scan_status))stepRunning(body,s);
 else if(s.report_id&&!again)await stepResult(body,s,readOnly);
 else if(readOnly)body.append(el("h2",hostOf(s.locator)),el("p","Este site ainda não tem resultado. Quem pode iniciar é o responsável ou um colaborador da conta."));
 else if(s.verified_at)stepAudit(body,s);
 else if(s.challenge)stepDns(body,s);
 else stepOwner(body,s);
 if(s&&!adding&&!readOnly){const more=button("Adicionar outro site",async()=>{adding=true;await renderStart();$("startUrl").focus()});more.id="addSite";body.append(more)}
 if(key===current)box.replaceChildren(body);
}
function stepSite(body,readOnly){
 if(readOnly){body.append(el("h2","Nenhum site por aqui ainda"),el("p","O responsável pela conta precisa cadastrar o primeiro."));return}
 const f=el("form"),url=input({type:"text",inputMode:"url",autocomplete:"url",required:true,maxLength:300,placeholder:"seusite.com.br"});url.autocapitalize="none";url.spellcheck=false;
 f.append(...field("Endereço do site",url,"startUrl"),el("button","Continuar"));
 if(adding&&sites.length)f.append(button("Voltar",async()=>{adding=false;await renderStart()}));
 f.onsubmit=run(async()=>{
  const raw=url.value.trim();let u;
  try{u=new URL(/^https?:\/\//i.test(raw)?raw:"https://"+raw)}catch{throw Error("Confira o endereço. Exemplo: seusite.com.br")}
  if(!/^[a-z0-9.-]+\.[a-z0-9-]*[a-z][a-z0-9-]*$/.test(u.hostname))throw Error("Confira o endereço. Exemplo: seusite.com.br");
  const locator=u.origin+u.pathname,known=sites.find(x=>x.locator===locator);
  if(known)current=known.id;
  else{
   const p=await api("projects","POST",{name:u.hostname.slice(0,120)});
   current=(await api("projects/"+p.id+"/assets","POST",{kind:"web",environment:"production",locator})).id;
  }
  adding=false;again=false;await loadSites();
 });
 body.append(steps(1),el("h2","Qual site você quer auditar?"),el("p","Só o endereço. Nada para instalar."),f);
}
function stepOwner(body,s){
 const f=el("form"),rel=el("select"),name=input({type:"text",required:true,minLength:3,maxLength:120,autocomplete:"name"}),ref=input({type:"text",minLength:15,maxLength:300,placeholder:"Contrato assinado em 10/12/2026"}),refBox=el("div");
 rel.required=true;for(const [v,t] of [["","Selecionar"],["owner","Sou o dono"],["employee","Trabalho na empresa responsável"],["contractor","Sou prestador de serviço contratado"]])rel.append(new Option(t,v));
 refBox.append(...field("Como o responsável autorizou o teste",ref,"startReference"));refBox.className="hide";
 rel.onchange=()=>{const need=!!rel.value&&rel.value!=="owner";refBox.classList.toggle("hide",!need);ref.required=need};
 f.append(...field("Sua relação com o site",rel,"startRelation"),...field("Nome do responsável pelo site",name,"startResponsible"),refBox,el("button","Gerar meu código"));
 f.onsubmit=run(async()=>{await api("projects/"+s.project_id+"/authorization","POST",{assetId:s.id,action:"challenge",relation:rel.value,responsible:name.value,reference:ref.value});await loadSites()});
 body.append(steps(2),el("h2","Confirme que "+hostOf(s.locator)+" é seu"),el("p","Isso impede que outra pessoa audite o seu site."),f);
}
function stepDns(body,s){
 const host=hostOf(s.locator),full="_fluxopen-verification."+host,short=shortName(host),dns=el("div",undefined,"dns");
 for(const [k,v] of [["Tipo","TXT"],["Nome",short],["Valor",s.challenge]]){const d=el("div"),b=button("Copiar",()=>copy(v,b));b.setAttribute("aria-label","Copiar "+k.toLowerCase());d.append(el("span",k),el("code",v),b);dns.append(d)}
 const send=button("Copiar instruções para enviar",()=>copy("Preciso criar um registro no DNS de "+host+":\nTipo: TXT\nNome: "+short+" (nome completo: "+full+")\nValor: "+s.challenge+"\nServe só para confirmar o domínio na Blindora. Não muda nada no site.",send));
 const next=el("div",undefined,"next");
 next.append(main("Já criei, verificar",async()=>{
  try{await api("projects/"+s.project_id+"/authorization","POST",{assetId:s.id,action:"verify"})}
  catch(e){throw Error(/TXT não encontrado/.test(e.message)?"O código ainda não apareceu. Pode levar de alguns minutos a algumas horas. Você pode sair e voltar: ele fica guardado por 7 dias.":e.message)}
  msg("Domínio confirmado.");await loadSites();
 }),send);
 const help=el("details");help.append(el("summary","Onde eu faço isso?"),el("p","Entre no painel onde o domínio foi registrado ou onde o site está hospedado e procure por DNS ou Zona DNS. Adicione um registro novo com os três dados acima."),el("p","Se o painel pedir o nome completo, use "+full+"."),button("Trocar minha declaração",async()=>{s.challenge=null;await renderStart()}));
 body.append(steps(2),el("h2","Adicione este registro no DNS"),el("p","Não muda nada no seu site. Outra pessoa cuida do domínio? Envie as instruções para ela."),dns,next,help);
}
function stepAudit(body,s){
 const f=el("form"),ok=input({type:"checkbox",required:true}),l=el("label");l.append(ok,document.getElementById("statement").textContent);ok.id="startAuthorized";
 const go=el("button","Iniciar auditoria");go.disabled=!config.audits;f.append(l,go);
 if(again)f.append(button("Voltar ao resultado",async()=>{again=false;await renderStart()}));
 f.onsubmit=run(async()=>{go.disabled=true;try{await api("projects/"+s.project_id+"/scans","POST",{assetId:s.id,mode:"passive",authorized:ok.checked});again=false;await loadSites()}finally{go.disabled=!config.audits}});
 body.append(steps(3),el("h2","Tudo pronto para auditar "+hostOf(s.locator)),el("p",config.audits?"A auditoria só acessa e observa as páginas. Leva de 5 a 30 minutos.":"A auditoria ainda não está ligada neste ambiente."));
 if(s.scan_error&&["failed","rejected"].includes(s.scan_status))body.append(el("p","A última tentativa não terminou: "+s.scan_error));
 body.append(f);
}
function stepRunning(body,s){
 const bar=el("div",undefined,"run");bar.append(el("i"));
 body.append(steps(3),el("h2","Auditando "+hostOf(s.locator)),bar,el("p","Leva de 5 a 30 minutos. Pode fechar esta página e voltar depois."));
 clearTimeout(startTimer);startTimer=setTimeout(()=>{if(!$("start").closest("[data-panel]").classList.contains("hide"))loadSites().catch(()=>{})},20000);
}
async function stepResult(body,s,readOnly){
 const r=await api("projects/"+s.project_id+"/scans/"+s.scan_id),items=r.friendly?.items||[],n=items.length;
 body.append(el("h2",n?(n===1?"1 ponto para corrigir":n+" pontos para corrigir")+" em "+hostOf(s.locator):r.friendly?.headline||"Auditoria concluída"));
 body.append(el("p",when(s.scan_created)+". "+(n?r.friendly.headline+". Alertas automáticos precisam ser confirmados.":r.friendly?.assessment||"")));
 if(n){
  const ul=el("ul",undefined,"top3");
  for(const x of items.slice(0,3)){const li=el("li");li.append(el("span",{alta:"Prioridade alta",media:"Prioridade média",baixa:"Prioridade baixa"}[x.priority]||"Revisar","tag "+({alta:"high",media:"medium",baixa:"low"}[x.priority]||"")),el("strong",x.title),el("p",x.recommendation||""));ul.append(li)}
  body.append(ul);
 }
 const next=el("div",undefined,"next"),link=el("a",n>3?"Baixar os "+n+" pontos":"Baixar relatório","main");link.href="/api/saas/projects/"+s.project_id+"/scans/"+s.scan_id+".html";next.append(link);
 const open=async()=>{view("avancado");await openProject(await api("projects/"+s.project_id))};
 if(config.assistant&&!readOnly)next.append(button("Perguntar à IA",async()=>{await open();$("s-assistant").scrollIntoView();$("question").focus()}));
 if(!readOnly)next.append(button("Auditar de novo",async()=>{again=true;await renderStart()}));
 next.append(button("Ver todos os detalhes",open));body.append(next);
 if(readOnly)return;
 const offer=el("div",undefined,"offer");
 if(s.frequency)offer.append(el("p","Este site é auditado sozinho "+(s.frequency==="daily"?"todo dia":"toda semana")+"."));
 else if(limits.schedule)offer.append(el("p","Seu plano audita este site sozinho."),button("Repetir toda semana",async()=>{if(!confirm("Você confirma que tem autorização para auditorias recorrentes deste site?"))return;await api("projects/"+s.project_id+"/schedule","POST",{assetId:s.id,frequency:"weekly",authorized:true});msg("Pronto. A auditoria se repete toda semana.");await loadSites()}));
 else offer.append(el("p","Site muda, falha nova aparece. No Pro, a auditoria se repete sozinha toda semana."),button("Ver planos",async()=>{view("plano");await loadPlan()}));
 body.append(offer);
}
$("haveAccount").onclick=()=>{document.body.classList.remove("novo");$("signupBox").open=false;$("email").focus()};
`;
