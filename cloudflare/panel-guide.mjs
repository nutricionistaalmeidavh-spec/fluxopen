// What the customer panel says about each finding, written for someone who does not work with systems.
// "title" and "plain" (what can happen) are for the owner; the technical explanation comes from KNOWLEDGE and stays in
// "Detalhes para o técnico". "tool" is the module that checks the protection: when it ran and raised no alert, the
// panel shows the plate in place. Rules in DESIGN.md.
import {KNOWLEDGE} from "./knowledge.mjs";
const HOST="Sua hospedagem",DEV="Quem fez o site",TEAM="Quem cuida do sistema";
const GUIDE={
 tls_legacy:{tool:"testssl",title:"O site aceita conexões antigas e menos seguras",plain:"Um aparelho muito antigo pode se conectar com uma proteção fraca, mais fácil de espionar em redes como a de um Wi-Fi público.",who:HOST,message:"Olá! O site {site} aceita TLS 1.0 ou 1.1. Podem deixar o mínimo em TLS 1.2 e me avisar quando estiver pronto?"},
 zap_10038:{tool:"zap",title:"O site não limita quais códigos podem rodar nele",plain:"Se alguém conseguir colocar um código estranho na página, o navegador não tem uma regra para barrar. Esse código poderia copiar o que o visitante digita.",who:DEV,message:"Olá! O site {site} está sem Content-Security-Policy. Podem começar em Report-Only, testar e depois ativar o bloqueio?"},
 zap_10035:{tool:"zap",title:"O site não exige sempre a conexão segura",plain:"Em uma rede como a de um Wi-Fi público, alguém pode tentar levar o visitante para uma versão sem proteção do site.",who:HOST,message:"Olá! Podem ativar o HSTS em {site}, aos poucos, conferindo antes se os subdomínios usam HTTPS?"},
 zap_10063:{tool:"zap",title:"O site não diz se pode usar câmera e localização",plain:"Um conteúdo de outra empresa dentro da página poderia pedir a câmera ou a localização do visitante. O navegador ainda pergunta antes de liberar.",who:DEV,message:"Olá! Podem adicionar o cabeçalho Permissions-Policy em {site}, liberando só o que o site usa?"},
 zap_90003:{tool:"zap",title:"O site usa arquivos de fora sem conferir",plain:"Parte do site vem de arquivos guardados em outros endereços. Se um deles for alterado, o seu site passa a usar a versão alterada sem perceber.",who:DEV,message:"Olá! O site {site} carrega arquivos externos sem o atributo integrity (SRI). Podem adicionar onde for possível ou hospedar esses arquivos no próprio site?"},
 zap_10202:{tool:"zap",title:"Um formulário pode aceitar envios falsos",plain:"Outro site poderia enviar o formulário no nome de um visitante que está com a conta aberta. Só importa se o formulário muda dados, e pode ser alarme falso.",who:DEV,message:"Olá! A auditoria não achou proteção anti-CSRF em {site}. Podem conferir se algum formulário com login altera dados sem essa proteção? Pode ser alarme falso."},
 zap_90004:{tool:"zap",title:"Falta uma proteção extra que nem todo site precisa",plain:"Para muitos sites, nada muda. Quem fez o site sabe dizer se ela faz diferença no seu caso.",who:DEV,message:"Olá! O site {site} não envia Cross-Origin-Embedder-Policy. Podem avaliar se ele precisa desse isolamento?"},
 zap_10049:{tool:"zap",title:"Vale conferir o que o navegador guarda do site",plain:"Uma página com dados pessoais guardada por engano pode ser vista por outra pessoa no mesmo computador. Pode já estar certo.",who:DEV,message:"Olá! Podem conferir se as regras de cache de {site} estão como deveriam? Pode já estar certo."},
 zap_10109:{tool:"zap",title:"Seu site usa tecnologia moderna",plain:"É só uma informação. Não precisa corrigir nada.",who:"",message:""}
};
/**
 * Findings without a text of their own, by subject. The first rule that matches wins: "tool" is a list of tools (empty
 * means any) and "match" is tested against "rule_id title". The last one takes everything, so no finding reaches the
 * owner only as the tool's English title. "ask" ends the ready message, which always carries the original finding.
 */
export const SUBJECTS=[
 {tool:["gitleaks"],match:"",title:"Há uma senha ou chave escrita no código",plain:"Quem tiver acesso ao código pode usar essa senha para entrar em um serviço seu. Apagar do código não basta: ela precisa ser trocada.",who:TEAM,ask:"Podem trocar essa credencial e tirar a antiga do código?"},
 {tool:["opengrep","blindora"],match:"",title:"Um trecho do código precisa de revisão",plain:"O jeito como esse trecho foi escrito pode abrir uma brecha. Só quem conhece o sistema consegue confirmar.",who:TEAM,ask:"Podem revisar esse trecho e corrigir se for o caso?"},
 {tool:["testssl"],match:"cert|chain|OCSP|CAA",title:"O certificado do site precisa de atenção",plain:"O certificado é o que mostra ao navegador que o site é mesmo seu. Com problema nele, o visitante pode ver um aviso de site não seguro.",who:HOST,ask:"Podem conferir o certificado?"},
 {tool:["testssl"],match:"heartbleed|\\bCCS|ticketbleed|ROBOT|DROWN|POODLE|FREAK|LOGJAM|SSLv[23]",title:"A conexão segura do site tem uma falha conhecida",plain:"Essa falha é pública. Se for confirmada, alguém poderia ler parte do que o visitante envia, como uma senha.",who:HOST,ask:"Podem confirmar com prioridade e atualizar a configuração de TLS?"},
 {tool:["testssl"],match:"",title:"A conexão segura do site pode ser melhorada",plain:"A conexão aceita uma opção mais fraca do que o recomendado hoje. Isso facilita espionar o que o visitante envia, em situações específicas.",who:HOST,ask:"Podem ajustar a configuração de TLS?"},
 {tool:["nuclei"],match:"\\b(?:tls|ssl)\\b",title:"A conexão segura do site pode ser melhorada",plain:"A conferência encontrou um ponto fora do recomendado na conexão segura. Sua hospedagem consegue avaliar e ajustar.",who:HOST,ask:"Podem conferir a configuração de TLS?"},
 {tool:["nuclei"],match:"default.?log|default.?cred|default.?pass|weak.?cred",title:"Um acesso pode estar com a senha de fábrica",plain:"Senhas de fábrica são públicas. Qualquer pessoa poderia entrar e mexer no sistema.",who:TEAM,ask:"Podem trocar a senha hoje e conferir se houve algum acesso estranho?"},
 {tool:["nuclei"],match:"takeover",title:"Um endereço do seu domínio pode ser tomado",plain:"Um endereço ligado ao seu site aponta para um serviço que pode não ser mais seu. Outra pessoa poderia publicar uma página ali com o seu nome.",who:HOST,ask:"Podem conferir esse registro no DNS e apagar se não for mais usado?"},
 {tool:[],match:"CVE-|10003|vulnerable.?js|outdated",title:"Um programa do site tem uma falha conhecida",plain:"A falha é pública, e existem robôs que procuram sites que ainda não atualizaram. Quase sempre a solução é atualizar.",who:DEV,ask:"Podem confirmar a versão e atualizar?"},
 {tool:["zap","nuclei"],match:"cookie|1001[01]\\b|10054|90033",title:"A identificação do visitante está pouco protegida",plain:"O site guarda no navegador um código que identifica o visitante. Sem todas as proteções, fica mais fácil alguém copiar esse código.",who:DEV,ask:"Podem conferir os atributos Secure, HttpOnly e SameSite desse cookie?"},
 {tool:["zap","nuclei"],match:"10020|clickjack|x-frame",title:"Seu site pode aparecer dentro de outro",plain:"Uma página falsa poderia mostrar o seu site por baixo e fazer o visitante clicar sem perceber.",who:DEV,ask:"Podem bloquear com frame-ancestors ou X-Frame-Options?"},
 {tool:["zap","nuclei"],match:"10055|CSP|content.?security.?policy",title:"A regra que limita códigos no site está frouxa",plain:"O site já tem uma regra sobre quais códigos podem rodar, mas ela deixa passar mais do que deveria.",who:DEV,ask:"Podem revisar a Content-Security-Policy?"},
 {tool:["zap","nuclei"],match:"10040|mixed.?content|1004[12]\\b",title:"Parte do site usa conexão sem proteção",plain:"Algum item da página ou formulário passa por uma conexão que pode ser lida ou alterada no caminho.",who:DEV,ask:"Podem mudar esse endereço para HTTPS?"},
 {tool:["zap","nuclei"],match:"10098|cors|cross.?domain.?mis",title:"Outros sites podem ler informações do seu",plain:"O site aceita pedidos vindos de qualquer endereço. Isso só preocupa se houver dados que não são públicos.",who:DEV,ask:"Podem limitar o CORS às origens necessárias?"},
 {tool:["zap","nuclei"],match:"10017",title:"O site usa códigos de outras empresas",plain:"É comum em mapas, chats e estatísticas. Se uma dessas empresas for invadida, o seu site pode ser afetado.",who:DEV,ask:"Podem confirmar se todos esses scripts são conhecidos e necessários?"},
 {tool:["zap","nuclei"],match:"sql.?inj|sqli|\\bxss|cross.?site.?script|injection|\\brce\\b|remote.?code|traversal|\\blfi\\b|\\bssrf",title:"Um campo do site pode aceitar comandos indevidos",plain:"Se for confirmado, alguém poderia usar esse campo para ver dados, mudar a página ou afetar o sistema.",who:DEV,ask:"Podem conferir com prioridade se isso se confirma e corrigir?"},
 {tool:["zap","nuclei"],match:"10023|90022|debug|stack.?trace|error.?(?:disclos|message)",title:"O site mostra mensagens de erro internas",plain:"Mensagens de erro detalhadas contam como o sistema funciona por dentro e ajudam quem quer atacar.",who:DEV,ask:"Podem trocar por uma mensagem simples e guardar o detalhe só no servidor?"},
 {tool:["zap"],match:"10027|10036|10037|10039|10061|10094|10096|private.?ip",title:"O site conta detalhes de como foi feito",plain:"Essas informações, sozinhas, não abrem uma brecha. Elas podem ajudar quem procura uma falha no sistema.",who:DEV,ask:"Podem conferir se dá para esconder essa informação?"},
 {tool:["nuclei","zap"],match:"\\.env|\\.git|backup|(?<!mis)config|exposed|exposure|listing|browsing|10033|leak|disclos|secret|token|api.?key|\\bdump|\\blogs?\\b",title:"Um arquivo ou página interna pode estar aberto a todos",plain:"Algo que deveria ser só da empresa pode estar ao alcance de qualquer pessoa. Se houver senha ou dado de cliente ali, é urgente.",who:DEV,ask:"Podem conferir se esse endereço deveria ser público e fechar o acesso?"},
 {tool:["zap","nuclei"],match:"10015|10050|cache",title:"Vale conferir o que o navegador guarda do site",plain:"Uma página com dados pessoais guardada por engano pode ser vista por outra pessoa no mesmo computador. Pode já estar certo.",who:DEV,ask:"Podem conferir as regras de cache?"},
 {tool:["zap","nuclei"],match:"header|10021|9000[4-9]\\b",title:"Falta uma instrução de proteção para o navegador",plain:"O site pode enviar ao navegador instruções que evitam alguns abusos. Uma delas está faltando ou incompleta.",who:DEV,ask:"Podem conferir esse cabeçalho e ajustar?"},
 {tool:["trivy","osv-scanner"],match:"",title:"Uma parte do sistema precisa de ajuste ou atualização",plain:"A conferência encontrou uma versão ou configuração que não é a recomendada. Quem cuida do sistema consegue dizer o que muda.",who:TEAM,ask:"Podem conferir e corrigir?"},
 {tool:[],match:"",title:"Um ponto técnico precisa ser conferido",plain:"A conferência automática apontou algo que só dá para avaliar conhecendo o sistema. Quem cuida dele consegue dizer se é importante.",who:TEAM,ask:"Podem conferir e me dizer se precisa de correção?"}
];
/** Written as plain source because the panel runs the same function in the browser. */
export function subjectOf(f,subjects){
 return subjects.find(s=>(!s.tool.length||s.tool.includes(f.tool))&&new RegExp(s.match,"i").test(f.rule_id+" "+f.title));
}
/** The six protections drawn as plates, top to bottom. */
export const PLATES=["zap_10063","tls_legacy","zap_90003","zap_10038","zap_10035","zap_10202"];
/** Line icons in a 200 x 200 box, drawn like the layers of the sales page. */
export const ICONS={
 zap_10063:"M46 68h26l12-18h32l12 18h26v76H46zM100 84a21 21 0 1 0 .1 0",
 tls_legacy:"M78 84V64a22 22 0 0 1 44 0v20M66 84h68v50H66zM100 102v14",
 zap_90003:"M62 44h50l26 26v86H62zM112 44v26h26M82 112l14 14 24-28",
 zap_10038:"M76 66l-34 34 34 34M124 66l34 34-34 34M111 56l-22 88",
 zap_10035:"M100 40l48 18v40c0 34-24 54-48 64-24-10-48-30-48-64V58zM80 100l14 14 28-28",
 zap_10202:"M44 54h112v28H44zM44 100h112v28H44zM44 148h50",
 other:"M100 42l54 28v60l-54 28-54-28V70zM46 70l54 28 54-28M100 98v60"
};
/** Text for the owner about one finding, used by the report: its own entry or its subject. */
export const explain=(key,f)=>GUIDE[key]||subjectOf(f,SUBJECTS);
export const guideData=()=>Object.fromEntries(Object.entries(GUIDE).map(([key,g])=>{
 const k=KNOWLEDGE[key];
 return [key,{...g,report:k.title,priority:k.priority,what:k.description,risk:k.impact,fix:k.recommendation}];
}));
