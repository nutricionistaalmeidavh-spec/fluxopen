import {renderProfessionalReport, friendlyReportFilename} from "./report-layout.mjs";
import {KNOWLEDGE} from "./knowledge.mjs";
export {friendlyReportFilename,KNOWLEDGE};
/**
 * FluxOpen report interpreter — no LLM, network, paid service or personal data.
 * Pure deterministic mapping of scanner evidence to Portuguese explanations.
 * Old D1 reports are interpreted at READ time, without modifying their signed originals.
 * Do not equate passive scanner warnings with confirmed exploitable vulnerabilities.
 */
const ORDER={alta:0,media:1,baixa:2,revisar:3,informativo:4};
const SEVERITY={critical:0,high:1,medium:2,low:3,warning:4,warn:4,info:5};
const canonicalSeverity=s=>String(s||"").toLowerCase();
const escapeHTML=v=>String(v??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const truncate=(v,n)=>String(v??"").slice(0,n);
function allowedURL(value,originHost){
  try{const u=new URL(value);return (u.protocol==="https:"||u.protocol==="http:")&&u.hostname===originHost?u.href:null;}catch{return null}
}
/** Checks with one entry per plugin, port or route: the title comes from the scanner, the text from the kind of problem. */
const EXTRA=[
 [/^wordpress_(?:wordpress|plugin-antigo)/,"Uma parte do WordPress está em uma versão antiga.","Falhas já corrigidas nas versões novas continuam abertas, e robôs procuram sites assim.","Fazer uma cópia do site, atualizar e conferir se tudo continua funcionando."],
 [/^wordpress_plugin/,"O site usa um plugin que saiu da loja do WordPress ou não é atualizado há muito tempo.","Se aparecer uma falha, pode não haver correção.","Trocar por um plugin mantido e apagar o antigo. Só desativar não basta."],
 [/^wordpress_usuarios/,"O WordPress informa os nomes de usuário a qualquer visitante.","Facilita a tentativa de adivinhar senhas.","Limitar a rota de usuários da API e exigir duas etapas de quem administra."],
 [/^wordpress_registro/,"O registro de erros do WordPress pode ser aberto por qualquer pessoa.","O arquivo mostra detalhes do servidor e às vezes dados de clientes.","Apagar o arquivo, desligar WP_DEBUG_LOG e bloquear o acesso a ele."],
 [/^portas_painel/,"Um painel de administração responde a qualquer pessoa na internet.","Quem descobrir a senha, ou uma falha do painel, controla os dados.","Remover o painel ou liberar só por VPN ou por endereços conhecidos."],
 [/^portas_porta/,"Um serviço interno aceita conexões de qualquer lugar da internet. O teste não tentou entrar.","Robôs testam senhas e falhas nessas portas o dia todo. É uma entrada comum de ransomware.","Fechar a porta no firewall e liberar só para quem precisa, de preferência por VPN."],
 [/^contas_/,"Uma conta de teste conseguiu ver registros que são da outra.","Um cliente pode ver dados de outro trocando um número ou abrindo a mesma lista.","Conferir no servidor, em cada consulta, se o registro pertence a quem está pedindo. Esconder na tela não basta."]
];
function extraFor(id,raw){
  const hit=EXTRA.find(x=>x[0].test(id));if(!hit)return null;
  const level=canonicalSeverity(raw?.severity);
  return {title:truncate(raw?.title,140),priority:["critical","high"].includes(level)?"alta":id.startsWith("contas_")?"revisar":level==="low"?"baixa":"media",description:hit[1],impact:hit[2],recommendation:hit[3]};
}
function kbFor(id,raw){
  const known=KNOWLEDGE[id];
  // One entry per product: the title keeps the product and version seen by the scanner.
  if(!known&&String(id).startsWith("versoes_sem-suporte-"))return {title:truncate(raw?.title,140),priority:"alta",
    description:"O próprio site mostra que usa uma versão que não recebe mais correções de segurança. Alguns servidores corrigem falhas sem mudar o número da versão.",
    impact:"Falhas descobertas depois do fim do suporte podem ficar abertas.",
    recommendation:"Confirmar a versão com quem cuida do servidor, fazer backup e atualizar para uma versão com suporte."};
  if(!known&&String(id).startsWith("segredos_"))return {title:truncate(raw?.title,140),priority:"alta",
    description:"O código que o site entrega a qualquer visitante contém uma chave que deveria ficar só no servidor.",
    impact:"Quem copiar essa chave pode usar o serviço em nome da empresa, com acesso a dados ou custo na sua conta.",
    recommendation:"Trocar a chave no serviço hoje, conferir o histórico de uso e passar a chamada para o servidor. Apagar a chave do código sem trocar não resolve, porque ela já foi pública."};
  const extra=known?null:extraFor(String(id),raw);
  if(extra)return extra;
  if(!known&&String(id).startsWith("dados-abertos_")){
    const sure=["critical","high"].includes(canonicalSeverity(raw?.severity)),supabase=String(id).includes("_supabase"),firebase=String(id).includes("_firebase"),file=String(id).includes("_arquivo");
    return {title:truncate(raw?.title,140),priority:sure?"alta":"revisar",
      description:file?"Um arquivo de configuração com senhas respondeu a quem não tem login.":"O sistema respondeu a uma consulta feita sem login. O teste olhou a quantidade ou o nome dos campos e não guardou nenhum dado.",
      impact:sure?"Qualquer pessoa pode copiar esses dados. Se houver dados pessoais, isso pode ser um incidente pela LGPD.":"Pode ser normal, como um catálogo de produtos. Só é problema se houver algo ali que não deveria ser público.",
      recommendation:supabase?"Ligar o RLS na tabela e criar políticas para que cada pessoa veja só o que é dela. Em arquivos, revisar as políticas do Storage.":firebase?"Revisar as regras de segurança do Firebase e exigir login e dono do registro antes de liberar a leitura.":file?"Tirar o arquivo do ar, bloquear arquivos que começam com ponto e trocar todas as senhas que estavam nele.":"Exigir login na rota e devolver só os registros e campos de quem está pedindo."};
  }
  return known||{
    title:"Alerta técnico para validação ("+truncate(raw?.title||id,85)+")",
    priority:"revisar",
    description:"Uma ferramenta sinalizou um resultado que exige validação técnica. Não foi possível verificar automaticamente seu impacto.",
    impact:"A existência do alerta não comprova que a vulnerabilidade seja explorável.",
    recommendation:"Verificar o resultado original e confirmar manualmente antes de atribuir uma prioridade de risco."
  };
}
export function buildFriendlyReport(report){
  const modules=Array.isArray(report?.modules)?report.modules:[];
  const findings=Array.isArray(report?.findings)?report.findings:[];
  let host="";
  try{host=new URL(report.url).hostname}catch{host="";} 
  const items=new Map();
  const register=(id,tool,raw={},options={})=>{
    const info=kbFor(id,raw);
    let item=items.get(id);
    if(!item){
      item={id,tool,title:info.title,priority:info.priority,description:info.description,
        impact:info.impact,recommendation:info.recommendation,occurrences:0,
        urls:[],evidence:[],source:"log",scannerTitle:truncate(raw.title||"",140),ruleId:truncate(raw.rule_id||id.replace(/^zap_/,""),120),severity:""};
      items.set(id,item);
    }
    // Highest severity seen: the report puts a high or critical alert first, like the customer panel.
    if((SEVERITY[canonicalSeverity(raw.severity)]??9)<(SEVERITY[item.severity]??9))item.severity=canonicalSeverity(raw.severity);
    const count=Number.isFinite(Number(options.count))?Math.max(1,Math.min(999,Number(options.count))):1;
    item.occurrences=Math.max(item.occurrences,count);
    if(options.source==="estruturado")item.source="estruturado";
    const pages=options.urls||[];
    for(const value of pages){
      const valid=allowedURL(value,host);
      if(valid&&!item.urls.includes(valid)&&item.urls.length<12)item.urls.push(valid);
    }
    const note=truncate(options.evidence||"",220).trim();
    if(note&&!item.evidence.includes(note)&&item.evidence.length<8)item.evidence.push(note);
    return item;
  };
  // Structured records from future scanner revisions take precedence over textual logs.
  for(const f of findings.slice(0,200)){
    if(!f||typeof f!=="object")continue;
    const tool=String(f.tool||"").toLowerCase();
    const rawId=String(f.rule_id||f.pluginid||"");
    const title=String(f.title||"");
    const desc=String(f.description||"");
    if(tool==="zap"){
      const match=rawId.match(/\d{5}/)||title.match(/\[(\d{5})\]/);
      const key=match?"zap_"+(match[1]||match[0]):"zap_unknown_"+title.slice(0,80);
      register(key,tool,f,{source:"estruturado",count:f.occurrences||1,urls:[f.url,...(Array.isArray(f.urls)?f.urls:[])],evidence:title});
    }else if(tool==="testssl"){
      const norm=rawId.toUpperCase().replace(/[^A-Z0-9_]/g,"");
      if(["TLS1","TLS1_1"].includes(norm)){
        if(/not offered|disabled|not supported/i.test(desc))continue;
        if(!/offered|supported|enabled/i.test(desc))continue;
        register("tls_legacy",tool,f,{source:"estruturado",urls:[f.url],evidence:norm.replace("TLS1_1","TLS 1.1").replace("TLS1","TLS 1.0")+": "+desc});
      }else if(["high","critical","medium","low","warn","warning"].includes(canonicalSeverity(f.severity))&&desc){
        register("testssl_"+(norm||title.slice(0,50)),tool,f,{source:"estruturado",urls:[f.url],evidence:title+": "+desc});
      }
    }else if(tool){
      register(tool+"_"+(rawId||title).slice(0,100),tool,f,{source:"estruturado",count:f.occurrences||1,urls:[f.url],evidence:title});
    }
  }
  let warningsZap=null,hasZapPartial=false;
  const knownSubdomains=new Set();
  const inventory=new Map();
  const auditedHost=host||"";
  for(const m of modules){
    const tool=String(m.tool||"");
    for(const item of Array.isArray(m.inventory)?m.inventory.slice(0,20):[]){
      if(item?.kind==="subdomain"&&typeof item.host==="string"&&item.host.endsWith("."+host)&&/^[a-z0-9.-]{1,253}$/.test(item.host)){knownSubdomains.add(item.host);continue;}
      if(item?.kind!=="endpoint"||typeof item.url!=="string")continue;
      try{const u=new URL(item.url);if(u.hostname!==host||!["http:","https:"].includes(u.protocol)||u.username||u.password)continue;u.search="";u.hash="";const url=u.toString().slice(0,300);if(inventory.size<100){const row={url,tool};if(Number.isInteger(item.status)&&item.status>=100&&item.status<=599)row.status=item.status;inventory.set(tool+" "+url,row);}}catch{}
    }
    const excerpt=String(m.excerpt||"").replace(/\\n/g,"\n");
    if(tool==="zap"){
      const matches=[...excerpt.matchAll(/^\s*WARN-NEW:\s*(.+?)\s+\[(\d{5})\]\s+x\s+(\d+)\s*$/gm)];
      const total=excerpt.match(/(?:^|\s)WARN-NEW:\s*(\d+)(?=\s|$)/m);
      if(total)warningsZap=Number(total[1]);
      if(Number.isInteger(m.zap_warnings))warningsZap=m.zap_warnings;
      if(/Automation plan failures|NoSuchFileException|failed to generate report/i.test(excerpt))hasZapPartial=true;
      for(let n=0;n<matches.length;n++){
        const one=matches[n],following=excerpt.slice(one.index+one[0].length,
          n+1<matches.length?matches[n+1].index:excerpt.length);
        const pages=[...following.matchAll(/https?:\/\/[^\s()<>]+/g)].slice(0,12).map(x=>x[0]);
        register("zap_"+one[2],"zap",{title:one[1]},{count:Number(one[3]),urls:pages,evidence:"ZAP: "+one[1]});
      }
      if(warningsZap===null&&matches.length)warningsZap=matches.length;
    }
    if(tool==="testssl"){
      const regex=/"id"\s*:\s*"(TLS1(?:_1)?)"\s*,\s*"severity"\s*:\s*"([^"]+)"\s*,\s*"finding"\s*:\s*"([^"]+)"/gi;
      for(const x of excerpt.matchAll(regex)){
        if(/not offered|disabled|not supported/i.test(x[3])||!/offered|supported|enabled/i.test(x[3]))continue;
        const version=x[1].toUpperCase()==="TLS1_1"?"TLS 1.1":"TLS 1.0";
        register("tls_legacy","testssl",{title:"TLS antigo"},{urls:[report.url],evidence:version+": "+x[3]});
      }
    }
    if(tool==="subfinder"){
      for(const line of excerpt.split(/\r?\n/)){
        const candidate=line.trim().toLowerCase();
        if(candidate!==auditedHost&&candidate.endsWith("."+auditedHost)&&/^[a-z0-9.-]{1,253}$/.test(candidate)&&knownSubdomains.size<20)knownSubdomains.add(candidate);
      }
    }
  }
  const list=[...items.values()].sort((a,b)=>(ORDER[a.priority]??9)-(ORDER[b.priority]??9)||a.title.localeCompare(b.title,"pt-BR")).slice(0,100);
  const failed=report.status==="failed"||modules.some(m=>m.status==="error");
  const incomplete=report.coverage?.truncated===true||hasZapPartial||failed||modules.length===0||modules.some(m=>m.status==="skipped")||report.status==="completed_with_errors";
  const caveats=[
    "A auditoria é automática. Ela não testa por completo o login, as permissões internas nem os pagamentos.",
    "Os alertas são indícios. Quem cuida do site precisa confirmar cada um antes de tratar como falha."
  ];
  if(report.coverage?.truncated===true)caveats.push("O resultado era grande e foi cortado. Um ponto que não aparece aqui pode continuar existindo.");
  if(hasZapPartial)caveats.push("As evidências da conferência das páginas (ZAP) são parciais: o resultado completo falhou e os avisos em texto foram recuperados.");
  if(knownSubdomains.size)caveats.push("Os outros endereços encontrados (subdomínios) não foram auditados.");
  if(modules.some(m=>m.status==="skipped"))caveats.push("Algumas conferências não se aplicavam a este site e não rodaram.");
  const cut=modules.filter(m=>m.partial===true).length;
  if(cut)caveats.push((cut===1?"Uma conferência parou":cut+" conferências pararam")+" no limite de tempo. Os testes mais importantes rodam primeiro, mas parte dos outros ficou de fora.");
  if(failed)caveats.push("Uma ou mais conferências não terminaram. Para elas, não há resultado.");
  const priorityCount=list.filter(x=>x.priority==="alta").length;
  return{
    version:1,
    headline:failed?"Auditoria incompleta: resultados inconclusivos":list.some(x=>x.priority==="alta"||x.priority==="media")?"Melhorias de segurança recomendadas":list.length?"Pontos para revisão técnica":"Nenhum alerta interpretável nesta análise",
    assessment:failed?
      "Não é possível emitir uma avaliação geral: uma etapa falhou.":
      list.length?
      "Foram encontradas configurações a revisar. Nenhum achado listado aqui, isoladamente, comprova invasão, vazamento ou uma vulnerabilidade explorada.":
      "Os scanners não geraram achados interpretáveis no relatório disponível. Isso não garante que o site esteja seguro.",
    executedTools:modules.filter(x=>["ok","warning"].includes(x.status)).length,
    skippedTools:modules.filter(x=>x.status==="skipped").length,
    totalTools:modules.length,
    warningsZap,
    priorityCount,
    criticalConfirmed:0,
    items:list,
    discoveredSubdomains:[...knownSubdomains].sort(),
    discoveredEndpoints:[...inventory.values()],
    caveats,
    incomplete,
    scopeHost:host,
    sourceFindings:findings.length,
    evidenceMode:hasZapPartial?"parcial":"estruturado-ou-log"
  };
}
export function renderFriendlyHtml(report){
  return renderProfessionalReport(report,buildFriendlyReport(report));
}
