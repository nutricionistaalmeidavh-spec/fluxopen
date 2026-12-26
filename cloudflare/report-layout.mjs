/**
 * Blindora standalone security report: the first page is for the owner of the site, the plan is for whoever fixes it and
 * the technical records stay collapsed. Same words, order and plates as the customer panel. Rules in DESIGN.md.
 * One file, no scripts, no remote fonts or stylesheets. The original signed report is not modified.
 */
import {explain,PLATES,ICONS,guideData} from "./panel-guide.mjs";
import {TOP,SIDE} from "./panel-style.mjs";
import {FONT_BASE64} from "./landing-font.mjs";
function redactEvidence(value){
  return String(value??"")
    .replace(/(^|\n)(\s*(?:authorization|cookie|set-cookie|x-api-key)\s*:\s*)[^\r\n]*/gi,"$1$2[OCULTO]")
    .replace(/(\bBearer\s+)[A-Za-z0-9._~+/-]+/gi,"$1[OCULTO]")
    .replace(/([?&][A-Za-z0-9_.-]{1,70}=)[^\s&#"'<>]*/g,"$1[OCULTO]")
    .replace(/(\b(?:password|passwd|token|access_token|api_key|apikey|secret|session|client_secret|jwt|authorization|code)\s*[=:]\s*)[^\s&,"'<>]+/gi,"$1[OCULTO]");
}
const htmlEscape=value=>redactEvidence(value).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const safeInt=value=>Number.isFinite(Number(value))?Math.max(0,Math.floor(Number(value))):0;
function hostFor(report){
  try{return new URL(report.url).hostname.toLowerCase()}catch{return "alvo-desconhecido"}
}
function timeParts(report) {
  const ts=Number(report.ended||report.started);
  const date=ts>0&&Number.isFinite(ts)?new Date(ts*1000):new Date(0);
  const parts=new Intl.DateTimeFormat("pt-BR",{timeZone:"America/Sao_Paulo",day:"2-digit",month:"2-digit",year:"numeric",hour:"2-digit",minute:"2-digit",hour12:false}).formatToParts(date);
  return Object.fromEntries(parts.map(p=>[p.type,p.value]));
}
export function friendlyReportFilename(report,format="html") {
  if(!["html","json"].includes(format))throw new Error("Formato inválido");
  const host=hostFor(report).replace(/[^a-z0-9.-]/g,"").slice(0,75).replace(/^\.+|\.+$/g,"")||"alvo";
  const p=timeParts(report);
  const prefix=format==="html"?"Blindora_Relatorio_Seguranca":"Blindora_Dados_Tecnicos";
  return prefix+"_"+host+"_"+p.day+"-"+p.month+"-"+p.year+"_"+p.hour+"-"+p.minute+"."+format;
}
function displayURL(raw){
  try {
    const u=new URL(String(raw));
    if(!["https:","http:"].includes(u.protocol))return htmlEscape(String(raw).slice(0,120));
    const path=u.origin+u.pathname;
    const shown=path.length>115?path.slice(0,112)+"…":path;
    return htmlEscape(shown)+(u.search?" <span class=\"redacted\">(parâmetros ocultos)</span>":"");
  }catch{return htmlEscape(String(raw).slice(0,100))}
}
const RANKS=["Corrija primeiro","Resolva quando puder","Resolva quando puder","Precisa de confirmação","Só para você saber"],WEIGHT=["alta","media","baixa","revisar","info"];
const PRIORITY={alta:0,media:1,baixa:2,revisar:3,informativo:4},BY_SEVERITY={critical:0,high:0,medium:1,low:2,warning:3,warn:3,info:4};
const TOOL={zap:"Páginas do site",testssl:"Conexão segura",httpx:"Resposta do servidor",katana:"Endereços das páginas",subfinder:"Endereços ligados ao site",nuclei:"Falhas conhecidas",ffuf:"Arquivos esquecidos",feroxbuster:"Pastas esquecidas",nikto:"Servidor",sqlmap:"Banco de dados"};
const STATUS={ok:"Conferido",warning:"Conferido, com avisos",error:"Não terminou",skipped:"Não se aplica"};
const DONE=["ok","warning","completed"];
const plural=(n,one,many)=>n+" "+(n===1?one:many);
/** Same order as the customer panel: the priority of the text, raised when the tool reported something high. */
function problems(friendly){
  const guide=guideData(),known=Object.keys(guide);
  const all=(friendly.items||[]).map(item=>{
    const own=Object.hasOwn(guide,item.id),bySeverity=BY_SEVERITY[item.severity]??3;
    const help=explain(item.id,{tool:item.tool,rule_id:item.ruleId||"",title:item.scannerTitle||""});
    return {item,own,help,title:help.title,rank:own?(bySeverity===0?0:PRIORITY[item.priority]??3):bySeverity,
      top:({critical:0,high:1})[item.severity]??2,at:own?known.indexOf(item.id):99};
  }).sort((a,b)=>a.rank-b.rank||a.top-b.top||a.at-b.at||a.title.localeCompare(b.title,"pt-BR")||a.item.id.localeCompare(b.item.id));
  const total={},n={};for(const x of all)total[x.title]=(total[x.title]||0)+1;
  for(const x of all){const t=x.title;if(total[t]>1){n[t]=(n[t]||0)+1;x.title=t+" ("+n[t]+" de "+total[t]+")"}}
  return all;
}
/** The block of plates, still: out of place when there is a problem, only the outline when it was not checked. */
function block(open,modules){
  const guide=guideData(),keys=[...new Set([...open.slice(0,6).map(x=>x.item.id),...PLATES])].slice(0,6),slots=[];
  [1,3,4,0,2,5].forEach((pos,i)=>{slots[pos]=keys[i]});
  const dir=[-1,1,-1,-1,1,1],checked=tool=>modules.some(m=>m.tool===tool&&DONE.includes(m.status));
  return '<svg class="bloco" viewBox="0 -8 280 392" aria-hidden="true">'+[5,4,3,2,1,0].map(i=>{
    const key=slots[i],x=open.find(p=>p.item.id===key),out=x?50:0;
    const cls=x?"fora "+WEIGHT[x.rank]:checked(guide[key]?.tool)?"":"vazia";
    return '<g class="placa '+cls+'" transform="translate('+out*dir[i]+' '+(i*40+out*.516).toFixed(1)+')"><path class="l" d="'+SIDE+'"/><path class="t" d="'+TOP+'"/><path class="i" transform="matrix(.63 -.325 .63 .325 14 70)" d="'+(ICONS[key]||ICONS.other)+'"/>'+(x?'<ellipse class="p" cx="140" cy="118" rx="12" ry="6.6"/>':"")+'</g>';
  }).join("")+'</svg>';
}
function messageFor(x,host){
  const g=x.help,f=x.item,where=f.urls?.[0]||"https://"+host+"/";
  if(x.own)return g.message.replace("{site}",host);
  const original=(f.scannerTitle||f.id)+(f.ruleId&&!String(f.scannerTitle).includes(f.ruleId)?" ["+f.ruleId+"]":"");
  return "Olá! A auditoria apontou: "+original+", em "+where.split(/[?#]/)[0]+". "+(g.ask||"Podem conferir?");
}
function evidence(item){
  const urls=(item.urls||[]).slice(0,8);
  return '<details class="evidence"><summary>Detalhes para o técnico</summary>'+
    '<div class="raw"><p>A ferramenta diz</p><code>'+htmlEscape(item.scannerTitle||item.id)+(item.ruleId?" ["+htmlEscape(item.ruleId)+"]":"")+'</code></div>'+
    '<p><b>'+htmlEscape(item.title)+'</b></p><p>'+htmlEscape(item.description)+" "+htmlEscape(item.impact)+'</p><p><b>Como corrigir:</b> '+htmlEscape(item.recommendation)+'</p>'+
    (urls.length?'<p><b>Onde foi observado</b></p><ul>'+urls.map(u=>'<li>'+displayURL(u)+'</li>').join("")+'</ul>':"")+
    '<p>'+htmlEscape(item.tool)+' · '+htmlEscape(item.source||"scanner")+' · '+plural(safeInt(item.occurrences),"ocorrência relatada","ocorrências relatadas")+'</p>'+
    ((item.evidence||[]).length?'<pre>'+item.evidence.map(htmlEscape).join("\n")+'</pre>':"")+'</details>';
}
function finding(x,host){
  const message=x.rank<4&&messageFor(x,host);
  return '<article class="achado '+WEIGHT[x.rank]+'"><h4>'+htmlEscape(x.title)+'</h4><p class="pode">'+htmlEscape(x.help.plain)+'</p>'+
    (message?'<div class="recado"><p class="quem">'+htmlEscape(x.help.who)+' resolve. Mande esta mensagem:</p><p class="texto">'+htmlEscape(message)+'</p></div>':"")+evidence(x.item)+'</article>';
}
/** Grouped by who solves it, so each part can be handed to one person. */
function plan(open){
  const people=[...new Set(open.map(x=>x.help.who))];
  return people.map(who=>'<section class="pessoa"><h3>'+htmlEscape(who)+'</h3><ul class="tarefas">'+open.filter(x=>x.help.who===who).map(x=>
    '<li><span class="caixa" aria-hidden="true"></span><div><strong>'+htmlEscape(x.title)+'</strong><p>'+htmlEscape(x.own?x.item.recommendation:x.help.ask||x.item.recommendation)+'</p><p class="nome">'+htmlEscape(x.item.scannerTitle||x.item.title)+'</p></div></li>').join("")+'</ul></section>').join("");
}
const CSS=`@font-face{font-family:Bricolage;src:url(data:font/woff2;base64,${FONT_BASE64}) format("woff2");font-weight:200 800}
:root{color-scheme:light;--ink:#171b20;--soft:#505c69;--line:#d0d8e1;--mist:#e6ebf1;--row:#f0f3f7;--deep:#1c2127;--night:#12161a;--brand:#3d5a78;--sun:#a9c7e8;--red:#a61b29;--amber:#8a4b00;--low:#56687b}
*,*:before,*:after{box-sizing:border-box}html{scroll-behavior:smooth}
body{margin:0;background:var(--deep);color:var(--ink);font:400 17px/1.55 Bricolage,system-ui,sans-serif;-webkit-text-size-adjust:100%;-webkit-print-color-adjust:exact;print-color-adjust:exact}
h1,h2,h3,h4{margin:0;font-weight:700;overflow-wrap:anywhere;text-wrap:balance}p{margin:8px 0;color:var(--soft);overflow-wrap:anywhere}a{color:var(--brand);text-underline-offset:3px}
h2{font-size:36px;line-height:1.08;letter-spacing:-.03em}h3{font-size:22px;line-height:1.2;letter-spacing:-.02em}h4{font-size:22px;line-height:1.18;letter-spacing:-.02em}
.dentro{width:min(980px,100%);margin:0 auto;padding-left:40px;padding-right:40px}
.hero{color:#fff}.hero .dentro{display:grid;grid-template-columns:minmax(0,1fr) 270px;gap:10px 40px;padding-top:30px;padding-bottom:64px}
.marca{grid-column:1/-1;display:flex;justify-content:space-between;align-items:baseline;gap:16px;margin-bottom:26px}.marca strong{font-size:25px;letter-spacing:-.02em}.marca span{color:#ced7e1;font-size:16px;text-align:right}
.hero h1{font-size:20px;line-height:1.3;color:var(--sun)}.site{margin:2px 0 0;color:#fff;font-size:20px}.placar{display:flex;align-items:flex-end;gap:18px;margin:36px 0 0}.numero{font-size:150px;font-weight:700;line-height:.78;letter-spacing:-.06em}.frase{margin:0;color:#fff;font-size:38px;font-weight:700;line-height:1.04;letter-spacing:-.03em}.frase em{font-style:normal;color:var(--sun)}
.bloco{width:270px;height:auto;overflow:visible;align-self:center}.placa .t{fill:#333e49;stroke:#7288a0;stroke-width:1.6}.placa .l{fill:#12161a;stroke:#3a4652;stroke-width:1.6}.placa .i{fill:none;stroke:#a9bdd2;stroke-width:5;stroke-linecap:round;stroke-linejoin:round}.placa .p{fill:#56687b;stroke:#fff;stroke-width:2.5}
.fora .t{fill:var(--sun);stroke:#d8e8f8}.fora .l{fill:#5d7a9a;stroke:#5d7a9a}.fora .i{stroke:#12161a}.fora.alta .p{fill:var(--red)}.fora.media .p{fill:#9a5300}.vazia .t{fill:none;stroke:#4a5866;stroke-dasharray:7 6}.vazia .l{display:none}.vazia .i{stroke:#566779}
.folha{position:relative;margin-top:-28px;padding:44px 0 60px;border-radius:28px 28px 0 0;background:#fff}
.toc{display:flex;flex-wrap:wrap;gap:4px 24px;margin-bottom:34px}.toc a{display:inline-flex;align-items:center;min-height:44px;font-weight:600;text-decoration:none}
.parte{padding-top:64px}.parte>p:first-of-type{max-width:640px}
.resumo{max-width:680px;margin:14px 0 0;font-size:20px;line-height:1.45;color:var(--ink)}
.status-banner{margin:26px 0 0;padding:18px 22px;border-radius:16px;background:var(--row)}.status-banner strong{font-size:18px}.status-banner p{margin:4px 0 0}.status-banner.incomplete{background:#fff1dc}.status-banner.incomplete strong{color:var(--amber)}.status-banner.incomplete p{color:#5c451f}
.contagem{display:flex;flex-wrap:wrap;gap:10px 34px;margin:30px 0 0;padding:0;list-style:none}.contagem li{display:flex;align-items:baseline;gap:9px;font-size:17px;color:var(--soft)}.contagem b{font-size:40px;line-height:1;letter-spacing:-.04em;color:var(--c)}
.alta{--c:var(--red)}.media{--c:var(--amber)}.baixa,.revisar,.info{--c:var(--low)}
.primeiros{margin:32px 0 0}.primeiros h3{margin-bottom:10px}.primeiros ol{margin:0;padding:0;list-style:none}.primeiros li{position:relative;display:flex;justify-content:space-between;align-items:center;gap:8px 20px;margin-top:8px;padding:15px 18px 15px 44px;border-radius:14px;background:var(--row)}.primeiros li:before{content:"";position:absolute;left:18px;top:50%;width:12px;height:12px;margin-top:-6px;border-radius:50%;background:var(--c)}.primeiros strong{font-size:18px;line-height:1.3}.primeiros span{flex:none;color:var(--soft);font-size:16px}
.grupo{margin:44px 0 0;color:var(--c);font-size:20px}
.achado{padding:26px 0;border-top:1px solid var(--line)}.grupo+.achado{margin-top:12px}.achado .pode{max-width:680px;margin:8px 0 0;font-size:18px;color:var(--ink)}
.recado{margin:16px 0 0;padding:16px;border-radius:16px;background:var(--mist)}.recado .quem{margin:0;color:var(--ink);font-weight:600}.recado .texto{margin:10px 0 0;padding:14px 16px;border-radius:11px;background:#fff;color:var(--ink);user-select:all}
summary{min-height:48px;padding:12px 0;font-weight:600;color:var(--brand);cursor:pointer}.evidence{margin-top:6px}.evidence b{color:var(--ink)}.evidence ul{margin:0;padding-left:20px;color:var(--soft);overflow-wrap:anywhere}.redacted{color:var(--low)}
.raw{margin:2px 0 14px;padding:14px 18px;border-radius:13px;background:var(--night)}.raw p{margin:0;color:#a3b1c0;font-size:15.5px}.raw code{color:#fff;font:15px/1.5 ui-monospace,Menlo,Consolas,monospace;overflow-wrap:anywhere}
pre{max-height:420px;overflow:auto;margin:10px 0;padding:14px 16px;border-radius:12px;background:var(--row);color:var(--soft);font:14px/1.5 ui-monospace,Menlo,Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere}
.pessoa{margin-top:32px}.tarefas{margin:10px 0 0;padding:0;list-style:none}.tarefas li{display:flex;gap:16px;padding:16px 0;border-top:1px solid var(--line)}.tarefas strong{font-size:18px;line-height:1.3}.tarefas p{margin:4px 0 0}.tarefas .nome{font-size:15px;color:var(--low)}.caixa{flex:none;width:24px;height:24px;margin-top:1px;border:2px solid #8596a8;border-radius:7px}
.notas{margin:14px 0 0;padding-left:20px;color:var(--soft)}.notas li{margin:8px 0}
.tech-report{border-top:1px solid var(--line)}.tech-report summary{display:flex;justify-content:space-between;gap:16px;min-height:56px;padding:15px 0;color:var(--ink);list-style:none}.tech-report summary::-webkit-details-marker{display:none}.tech-report summary span{flex:none;font-weight:400;color:var(--soft)}
.rodape{margin-top:56px;padding-top:18px;border-top:1px solid var(--line);font-size:15.5px;color:var(--soft);display:flex;flex-wrap:wrap;justify-content:space-between;gap:4px 24px}
@media (max-width: 680px){.dentro{padding-left:20px;padding-right:20px}.hero .dentro{grid-template-columns:minmax(0,1fr);padding-top:20px;padding-bottom:50px}.marca{margin-bottom:12px}.bloco{width:218px;margin:18px auto 0}.placar{margin-top:26px;gap:14px}.numero{font-size:112px}.frase{font-size:28px}.folha{padding-top:26px;border-radius:24px 24px 0 0}.toc{gap:0 20px;margin-bottom:18px}h2{font-size:30px}.resumo{font-size:18px}.parte{padding-top:52px}.primeiros li{display:block}.primeiros span{display:block;margin-top:2px}.contagem{display:grid;gap:12px}.contagem b{min-width:34px}.tech-report summary{display:block}.tech-report summary span{display:block}}
@page{size:A4;margin:14mm 0}@page:first{margin-top:0}
@media print{html{scroll-behavior:auto}body{background:#fff;font-size:11.5pt;line-height:1.45}.dentro{width:100%;padding-left:16mm;padding-right:16mm}.hero{background:var(--deep)}.hero .dentro{grid-template-columns:minmax(0,1fr) 190px;padding-top:12mm;padding-bottom:15mm}.bloco{width:190px;margin:0}.numero{font-size:100px}.frase{font-size:28px}.placar{margin-top:24px}.folha{padding:9mm 0 0}.toc,.evidence,.technical{display:none!important}h2{font-size:24pt}h4{font-size:14.5pt}.resumo,.achado .pode{font-size:12.5pt}.parte{padding-top:0;break-before:page}.parte.junto{break-before:auto;padding-top:12mm}.achado,.pessoa li,.primeiros li,.status-banner,.disclaimer{break-inside:avoid}h2,h3,h4,.grupo{break-after:avoid}.achado{padding:12px 0}.grupo{margin-top:20px}.grupo+.achado{margin-top:8px}.recado{margin-top:9px;padding:9px 10px}.recado .texto{margin-top:6px;padding:9px 12px}.rodape{margin-top:26px}}`;
export function renderProfessionalReport(report,friendly){
  const when=timeParts(report),dateLabel=when.day+"/"+when.month+"/"+when.year+" às "+when.hour+":"+when.minute,host=hostFor(report),active=report.mode==="active";
  const modules=Array.isArray(report.modules)?report.modules:[];
  const completed=modules.filter(m=>DONE.includes(m.status)).length,skipped=modules.filter(m=>m.status==="skipped").length,error=modules.filter(m=>m.status==="error").length;
  const failed=report.status==="failed"||!completed&&!(friendly.items||[]).length,incomplete=error>0||friendly.incomplete;
  const all=problems(friendly),open=all.filter(x=>x.rank<4),info=all.filter(x=>x.rank===4);
  const statusTitle=failed?"A auditoria não terminou":error?"Parte da auditoria não rodou":incomplete?"Auditoria concluída, com limites":"Auditoria concluída";
  const banner=failed?"Não dá para dizer como está o site com este resultado. Faça uma nova auditoria.":error?"O que não rodou não conta como aprovado. Os pontos abaixo vieram das conferências que terminaram.":incomplete?"Alguma conferência não se aplicava ou trouxe só parte do resultado. O que falta não conta como aprovado.":"Todas as conferências previstas rodaram.";
  const noun=open.every(x=>x.own)?["proteção","proteções"]:["ponto","pontos"];
  const score=open.length?'<div class="placar"><span class="numero">'+open.length+'</span><p class="frase">'+noun[open.length===1?0:1]+' <em>fora do lugar</em></p></div>':'<div class="placar"><p class="frase">'+(failed?"Auditoria <em>incompleta</em>":"Nenhum ponto <em>encontrado</em>")+'</p></div>';
  const first=open.filter(x=>x.rank===0).length;
  const summary=!open.length?(failed?"A conferência falhou antes de trazer um resultado.":"As conferências que rodaram não apontaram nada para corrigir. Nenhuma auditoria encontra tudo, então repita de tempos em tempos."):
    (first?(first===open.length?"Vale corrigir "+(first===1?"este ponto":"estes pontos")+" primeiro.":plural(first,"ponto merece","pontos merecem")+" atenção primeiro. O resto pode ser resolvido com calma."):"Nada aqui parece urgente. Resolva com calma, começando pelo primeiro da lista.")+" São alertas automáticos: eles não significam que alguém invadiu o site.";
  const count=(ranks,label,cls)=>{const n=open.filter(x=>ranks.includes(x.rank)).length;return n?'<li class="'+cls+'"><b>'+n+'</b>'+label+'</li>':""};
  const top=open.slice(0,3);
  let label="",list="";for(const x of all){if(RANKS[x.rank]!==label){label=RANKS[x.rank];list+='<h3 class="grupo '+WEIGHT[x.rank]+'">'+label+'</h3>'}list+=finding(x,host)}
  const names=(friendly.discoveredSubdomains||[]).slice(0,20),pages=(friendly.discoveredEndpoints||[]).slice(0,100);
  const tech=modules.map(m=>'<details class="tech-report"><summary>'+htmlEscape(TOOL[m.tool]?TOOL[m.tool]+" ("+m.tool+")":m.tool)+'<span>'+htmlEscape(STATUS[m.status]||m.status||"não informado")+'</span></summary><pre>'+htmlEscape(m.excerpt||"Sem saída textual disponível.")+'</pre></details>').join("");
  const found=(names.length?'<details class="tech-report"><summary>Endereços ligados ao site<span>'+names.length+'</span></summary><p>Foram encontrados, mas não auditados.</p><pre>'+names.map(htmlEscape).join("\n")+'</pre></details>':"")+(pages.length?'<details class="tech-report"><summary>Páginas encontradas<span>'+pages.length+'</span></summary><pre>'+pages.map(p=>htmlEscape(p.url+(p.status?"  "+p.status:""))).join("\n")+'</pre></details>':"");
  return '<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light"><title>Relatório de Segurança | '+htmlEscape(host)+' | Blindora</title><style>'+CSS+'</style></head><body>'+
    '<header class="hero"><div class="dentro"><div class="marca"><strong>Blindora</strong><span>'+dateLabel+'</span></div><div><h1>Relatório de Segurança</h1><p class="site">'+htmlEscape(host)+'</p>'+score+'</div>'+block(open,modules)+'</div></header>'+
    '<main class="folha"><div class="dentro">'+
    '<nav class="toc" aria-label="Partes do relatório"><a href="#overview">Visão geral</a>'+(all.length?'<a href="#findings">Prioridades</a>':"")+(open.length?'<a href="#action-plan">Plano de ação</a>':"")+'<a href="#technical">Detalhes técnicos</a></nav>'+
    '<section id="overview"><h2>Visão geral</h2><p class="resumo">'+summary+'</p>'+
      (open.length?'<ul class="contagem">'+count([0],"Corrija primeiro","alta")+count([1,2],"Resolva quando puder","media")+count([3],"Precisa de confirmação","revisar")+'</ul><div class="primeiros"><h3>Comece por aqui</h3><ol>'+top.map(x=>'<li class="'+WEIGHT[x.rank]+'"><strong>'+htmlEscape(x.title)+'</strong><span>'+htmlEscape(x.help.who)+' resolve</span></li>').join("")+'</ol></div>':"")+
      '<div class="status-banner '+(incomplete||failed?"incomplete":"")+'"><strong>'+statusTitle+'</strong><p>'+banner+'</p><p>'+(active?"Com testes ativos: além de observar, tentou falhas conhecidas de forma controlada.":"Só observou: não tentou invadir nem mudou nada no site.")+' Conferências: '+completed+' concluída'+(completed===1?"":"s")+(skipped?", "+skipped+" ignorada"+(skipped===1?"":"s"):"")+(error?", "+error+" com erro":"")+'.</p></div></section>'+
    (all.length?'<section class="parte" id="findings"><h2>Prioridades</h2><p>O que pode acontecer em cada ponto, quem resolve e a mensagem pronta para mandar.</p>'+list+'</section>':"")+
    (open.length?'<section class="parte" id="action-plan"><h2>Plano de ação</h2><p>Separado por quem resolve. Entregue a cada pessoa a parte dela.</p>'+plan(open)+'</section>':"")+
    '<section class="parte junto disclaimer"><h3>Sobre este resultado</h3><ul class="notas">'+(friendly.caveats||[]).map(x=>'<li>'+htmlEscape(x)+'</li>').join("")+'</ul></section>'+
    '<section class="parte technical" id="technical"><h2>Detalhes técnicos</h2><p>Registro original de cada ferramenta, para quem vai corrigir. Mostre só a pessoas autorizadas.</p>'+tech+found+'</section>'+
    '<footer class="rodape"><span>Blindora · blindora.artisys.dev</span><span>'+htmlEscape(host)+' · '+dateLabel+'</span></footer></div></main></body></html>';
}
