import {renderProfessionalReport, friendlyReportFilename} from "./report-layout.mjs";
export {friendlyReportFilename};
/**
 * FluxOpen report interpreter — no LLM, network, paid service or personal data.
 * Pure deterministic mapping of scanner evidence to Portuguese explanations.
 * Old D1 reports are interpreted at READ time, without modifying their signed originals.
 * Do not equate passive scanner warnings with confirmed exploitable vulnerabilities.
 */
export const KNOWLEDGE={
  zap_10035:{title:"Proteção HTTPS pode ser reforçada (HSTS)",priority:"alta",
    description:"O navegador não recebe uma instrução para continuar utilizando conexões HTTPS nas próximas visitas.",
    impact:"Sem essa proteção adicional, uma tentativa de acesso por HTTP pode ficar menos protegida em algumas situações.",
    recommendation:"Configurar o cabeçalho Strict-Transport-Security (HSTS) gradualmente, confirmando HTTPS nos subdomínios antes de habilitar includeSubDomains."},
  zap_10038:{title:"Política de proteção contra scripts não configurada (CSP)",priority:"alta",
    description:"O site não envia regras explícitas que limitam as origens dos scripts e de outros conteúdos carregados pelo navegador.",
    impact:"Uma CSP adequada ajuda a reduzir o impacto de algumas falhas de injeção de conteúdo, mas não substitui a correção da causa.",
    recommendation:"Definir uma Content-Security-Policy (CSP), começar em modo Report-Only, testar recursos legítimos e então aplicar a política com bloqueio."},
  tls_legacy:{title:"Versões antigas de criptografia TLS oferecidas",priority:"alta",
    description:"A ferramenta observou que a conexão aceita pelo menos uma versão antiga de TLS (1.0 ou 1.1).",
    impact:"Conexões negociadas com versões antigas têm proteção inferior à recomendada atualmente.",
    recommendation:"Confirmar o resultado com outra ferramenta e configurar o TLS mínimo como 1.2 no provedor responsável pelo HTTPS, sem prejudicar clientes compatíveis."},
  zap_10063:{title:"Permissões do navegador sem restrição explícita",priority:"media",
    description:"O site não declara quais recursos do navegador podem ser utilizados, como câmera e localização.",
    impact:"Definir permissões restritas ajuda a reduzir a superfície de abuso em componentes incorporados.",
    recommendation:"Adicionar Permissions-Policy apenas com os recursos necessários e verificar possíveis integrações."},
  zap_90003:{title:"Integridade de alguns recursos externos não declarada",priority:"media",
    description:"O scanner encontrou referências a arquivos externos sem um atributo de integridade verificável.",
    impact:"Quando um arquivo externo é alterado, a ausência de verificação de integridade pode ampliar o impacto. Nem todos os recursos permitem SRI.",
    recommendation:"Examinar scripts e estilos externos; usar Subresource Integrity (SRI) quando aplicável ou hospedar recursos sob controle próprio."},
  zap_10202:{title:"Possível ausência de proteção contra solicitações indevidas (CSRF)",priority:"revisar",
    description:"O scanner não identificou uma proteção anti-CSRF na página sinalizada.",
    impact:"Só representa um problema se houver uma ação autenticada que modifica dados e não possua proteção equivalente.",
    recommendation:"Verificar se essa página contém formulários ou ações autenticadas que alteram dados; caso existam, validar proteção CSRF adequada."},
  zap_90004:{title:"Política de isolamento de recursos não definida",priority:"baixa",
    description:"O navegador não recebeu uma política Cross-Origin-Embedder-Policy (COEP).",
    impact:"A ausência da política pode ser aceitável; ela não é obrigatória para todos os sites.",
    recommendation:"Avaliar se o aplicativo precisa de isolamento de origem e testar integrações antes de habilitar COEP."},
  zap_10049:{title:"Comportamento de cache requer verificação",priority:"revisar",
    description:"O scanner observou páginas ou respostas não armazenáveis em cache.",
    impact:"O comportamento pode ser intencional, principalmente em respostas dinâmicas ou sensíveis.",
    recommendation:"Conferir as regras de cache; não é necessário alterar respostas que devem permanecer privadas ou sem cache."},
  zap_10109:{title:"Aplicação web moderna identificada",priority:"informativo",
    description:"O scanner reconheceu características de uma aplicação web moderna.",
    impact:"Trata-se de uma informação técnica, não de uma vulnerabilidade.",
    recommendation:"Nenhuma correção exigida por essa observação isolada."},
  "email_spf-ausente":{title:"Falta dizer quem pode enviar e-mail pela sua empresa (SPF)",priority:"alta",
    description:"O domínio não publica a lista de servidores autorizados a enviar e-mail em seu nome.",
    impact:"Fica mais fácil um golpista enviar boletos e cobranças que parecem vir da sua empresa.",
    recommendation:"Pedir ao provedor de e-mail o registro SPF e publicar no DNS. Se o domínio não envia e-mail, publicar v=spf1 -all."},
  "email_dmarc-ausente":{title:"Falta proteção contra e-mail falso em nome da empresa (DMARC)",priority:"alta",
    description:"O domínio não diz o que fazer com mensagens que falham na conferência do remetente.",
    impact:"Mensagens falsas com o nome da empresa têm mais chance de chegar a clientes e funcionários.",
    recommendation:"Publicar um registro TXT em _dmarc começando com p=none, conferir os relatórios e depois mudar para quarantine ou reject."},
  "email_dmarc-observa":{title:"A proteção contra e-mail falso só observa (DMARC p=none)",priority:"media",
    description:"O DMARC existe, mas pede apenas relatórios. Ele não manda bloquear mensagens falsas.",
    impact:"Um e-mail falso em nome da empresa ainda pode ser entregue.",
    recommendation:"Depois de confirmar nos relatórios que os e-mails verdadeiros passam, mudar para p=quarantine e então p=reject."},
  "email_spf-aberto":{title:"Qualquer servidor pode enviar e-mail pela sua empresa (SPF +all)",priority:"alta",
    description:"O registro SPF termina autorizando todos os servidores da internet.",
    impact:"A proteção deixa de existir na prática: uma mensagem falsa passa na conferência.",
    recommendation:"Trocar o final do registro por -all ou ~all depois de listar os serviços que enviam e-mail."},
  "email_spf-neutro":{title:"O SPF não recusa remetentes falsos",priority:"media",
    description:"O registro existe, mas não diz o que fazer com servidores fora da lista.",
    impact:"Os servidores de destino tendem a tratar uma mensagem falsa como se não houvesse regra.",
    recommendation:"Terminar o registro com ~all e, após conferir os envios legítimos, com -all."},
  "email_spf-duplicado":{title:"Há mais de um registro SPF",priority:"alta",
    description:"O domínio publica dois ou mais registros SPF. Só pode existir um.",
    impact:"A conferência dá erro, e até e-mails verdadeiros podem ir para o spam.",
    recommendation:"Juntar os serviços autorizados em um único registro e apagar os outros."},
  "email_dmarc-duplicado":{title:"Há mais de um registro DMARC",priority:"alta",
    description:"O domínio publica dois ou mais registros DMARC. Só pode existir um.",
    impact:"Os servidores de destino ignoram a proteção.",
    recommendation:"Manter um único registro em _dmarc e apagar os outros."},
  "email_spf-limite":{title:"O SPF passa do limite de consultas",priority:"media",
    description:"O registro exige mais de 10 consultas de DNS, o máximo permitido.",
    impact:"A conferência dá erro, e e-mails verdadeiros podem ser recusados.",
    recommendation:"Remover do registro os serviços que a empresa não usa mais."},
  "email_dominios-parecidos":{title:"Existem endereços parecidos com o seu",priority:"informativo",
    description:"Encontramos domínios parecidos que já têm dono e podem receber e-mail. Muitos pertencem a outras empresas.",
    impact:"Um endereço parecido pode ser usado para enganar clientes, mas a lista não indica fraude.",
    recommendation:"Conferir se algum copia a sua marca. Em caso de golpe, guardar provas e denunciar ao registrador."},
  "subdominios_subdominio-abandonado":{title:"Subdomínio aponta para um endereço que não existe mais",priority:"alta",
    description:"O DNS ainda direciona um subdomínio para um serviço que foi desligado.",
    impact:"Dependendo do serviço, outra pessoa pode recriar esse endereço e publicar uma página com o nome da empresa.",
    recommendation:"Apagar o registro no DNS se o serviço não é mais usado, ou apontar para o endereço correto."},
  "zap-ativo_40018":{title:"Possível acesso ao banco de dados pelo site (SQL injection)",priority:"alta",
    description:"Um campo ou endereço respondeu como se o texto enviado fosse parte de um comando do banco de dados.",
    impact:"Se confirmado, um invasor pode ler ou alterar dados de clientes.",
    recommendation:"Usar consultas parametrizadas no ponto indicado. Confirmar o alerta com o desenvolvedor antes de encerrar."},
  "zap-ativo_40012":{title:"O site aceita script enviado por um link (XSS)",priority:"alta",
    description:"Um texto enviado no endereço voltou na página sem tratamento.",
    impact:"Um link malicioso pode executar código no navegador de quem clicar e roubar a sessão.",
    recommendation:"Tratar a saída na página indicada, sem inserir texto do usuário como HTML, e definir uma CSP."}
};
const ORDER={alta:0,media:1,baixa:2,revisar:3,informativo:4};
const canonicalSeverity=s=>String(s||"").toLowerCase();
const escapeHTML=v=>String(v??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const truncate=(v,n)=>String(v??"").slice(0,n);
function allowedURL(value,originHost){
  try{const u=new URL(value);return (u.protocol==="https:"||u.protocol==="http:")&&u.hostname===originHost?u.href:null;}catch{return null}
}
function kbFor(id,raw){
  const known=KNOWLEDGE[id];
  // One entry per product: the title keeps the product and version seen by the scanner.
  if(!known&&String(id).startsWith("versoes_sem-suporte-"))return {title:truncate(raw?.title,140),priority:"alta",
    description:"O próprio site mostra que usa uma versão que não recebe mais correções de segurança. Alguns servidores corrigem falhas sem mudar o número da versão.",
    impact:"Falhas descobertas depois do fim do suporte podem ficar abertas.",
    recommendation:"Confirmar a versão com quem cuida do servidor, fazer backup e atualizar para uma versão com suporte."};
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
        urls:[],evidence:[],source:"log",scannerTitle:truncate(raw.title||"",140)};
      items.set(id,item);
    }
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
      }else if(["high","critical","medium"].includes(canonicalSeverity(f.severity))&&desc){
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
    "Auditoria automatizada conservadora: não testa integralmente autenticação, permissões internas, pagamentos ou invasões reais.",
    "Alertas de scanners são indícios que precisam ser confirmados; não equivalem a falhas exploráveis comprovadas."
  ];
  if(report.coverage?.truncated===true)caveats.push("O limite de transmissão reduziu os achados disponíveis. Ausência no relatório não demonstra correção.");
  if(hasZapPartial)caveats.push("As evidências do ZAP são parciais: houve erro na geração do relatório estruturado. Os avisos em texto foram recuperados.");
  if(knownSubdomains.size)caveats.push("Subdomínios identificados por reconhecimento não foram automaticamente incluídos no escopo da auditoria.");
  if(modules.some(m=>m.status==="skipped"))caveats.push("Ferramentas ignoradas não foram executadas; cobertura limitada ao escopo aplicável.");
  if(failed)caveats.push("Uma ou mais ferramentas não concluíram normalmente; o resultado é inconclusivo para essas verificações.");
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
