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
 zap_10109:{tool:"zap",title:"Seu site usa tecnologia moderna",plain:"É só uma informação. Não precisa corrigir nada.",who:"",message:""},
 "email_spf-ausente":{tool:"email",title:"Falta dizer quem pode enviar e-mail pela empresa",plain:"Um golpista consegue enviar com mais facilidade um boleto ou cobrança que parece vir da sua empresa.",who:HOST,message:"Olá! O domínio de {site} está sem registro SPF. Podem publicar no DNS com os serviços que usamos para enviar e-mail?"},
 "email_dmarc-ausente":{tool:"email",title:"Falta proteção contra e-mail falso",plain:"Mensagens falsas com o nome da sua empresa têm mais chance de chegar a clientes e funcionários.",who:HOST,message:"Olá! O domínio de {site} está sem DMARC. Podem publicar começando com p=none e depois, com os relatórios conferidos, subir para quarantine ou reject?"},
 "email_dmarc-observa":{tool:"email",title:"A proteção contra e-mail falso só observa",plain:"A proteção existe, mas ainda não manda barrar. Um e-mail falso com o nome da empresa pode ser entregue.",who:HOST,message:"Olá! O DMARC de {site} está em p=none. Podem conferir os relatórios e mudar para quarantine quando os e-mails verdadeiros estiverem passando?"},
 "email_spf-aberto":{tool:"email",title:"Qualquer um pode enviar e-mail pela empresa",plain:"A regra atual libera todo mundo. Uma mensagem falsa em nome da empresa passa na conferência.",who:HOST,message:"Olá! O SPF de {site} autoriza qualquer servidor. Podem listar só os serviços que usamos e terminar o registro com ~all ou -all?"},
 "email_spf-neutro":{tool:"email",title:"A regra de envio de e-mail está incompleta",plain:"A lista de quem pode enviar existe, mas não diz o que fazer com quem está fora dela.",who:HOST,message:"Olá! O SPF de {site} não recusa servidores fora da lista. Podem terminar o registro com ~all, depois de conferir os envios legítimos?"},
 "email_spf-duplicado":{tool:"email",title:"Há duas regras de envio de e-mail, e só pode haver uma",plain:"Só pode existir uma regra. Com duas, a conferência falha e até e-mails verdadeiros podem ir para o spam.",who:HOST,message:"Olá! O domínio de {site} tem mais de um registro SPF. Podem juntar tudo em um só?"},
 "email_dmarc-duplicado":{tool:"email",title:"Há duas proteções contra e-mail falso, e só pode haver uma",plain:"Só pode existir uma regra. Com duas, a proteção contra e-mail falso é ignorada.",who:HOST,message:"Olá! O domínio de {site} tem mais de um registro DMARC. Podem manter só um?"},
 "email_spf-limite":{tool:"email",title:"A regra de envio de e-mail está longa demais",plain:"Quem recebe seus e-mails pode desistir de conferir a regra e recusar mensagens verdadeiras.",who:HOST,message:"Olá! O SPF de {site} passa de 10 consultas de DNS. Podem tirar os serviços que não usamos mais?"},
 "subdominios_subdominio-abandonado":{tool:"subdominios",title:"Um endereço antigo do seu site ficou abandonado",plain:"Dependendo do serviço, outra pessoa pode recriar esse endereço e publicar uma página com o nome da sua empresa.",who:HOST,message:"Olá! Um subdomínio ligado a {site} aponta para um serviço que não existe mais. Podem apagar o registro no DNS ou corrigir o destino?"},
 "zap-ativo_40018":{tool:"zap-ativo",title:"O banco de dados pode estar exposto",plain:"Se for confirmado, alguém poderia ver ou alterar os dados dos seus clientes pelo próprio site.",who:DEV,message:"Olá! A auditoria indicou possível SQL injection em {site}. Podem confirmar no endereço do relatório e usar consultas parametrizadas?"},
 "zap-ativo_40012":{tool:"zap-ativo",title:"O site aceita script vindo de um link",plain:"Um link malicioso para o seu site poderia copiar o que o visitante digita ou entrar na conta dele.",who:DEV,message:"Olá! A auditoria indicou XSS refletido em {site}. Podem tratar a saída na página do relatório e me avisar quando estiver corrigido?"},
 "email_dominios-parecidos":{tool:"email",title:"Há endereços parecidos com o seu",plain:"Muitos são de outras empresas, sem má intenção. Vale olhar se algum copia a sua marca.",who:"",message:""}
};
/**
 * Findings without a text of their own, by subject. The first rule that matches wins: "tool" is a list of tools (empty
 * means any) and "match" is tested against "rule_id title". The last one takes everything, so no finding reaches the
 * owner only as the tool's English title. "ask" ends the ready message, which always carries the original finding.
 */
export const SUBJECTS=[
 {tool:["gitleaks"],match:"no histórico",title:"Uma senha antiga continua guardada no histórico do código",plain:"Ela já saiu da versão atual, mas o GitHub guarda todas as versões antigas. Quem tiver acesso ao código ainda consegue ler. Trocar a senha no serviço resolve.",who:TEAM,ask:"Podem confirmar que essa credencial já foi trocada no serviço dela?"},
 {tool:["gitleaks"],match:"",title:"Parece haver uma senha ou chave escrita no código",plain:"Se for de verdade, quem tiver acesso ao código pode usar essa senha para entrar em um serviço seu. Apagar do código não basta: ela precisa ser trocada.",who:TEAM,ask:"Podem trocar essa credencial e tirar a antiga do código?"},
 {tool:["opengrep","blindora"],match:"",title:"Um trecho do código precisa de revisão",plain:"O jeito como esse trecho foi escrito pode abrir uma brecha. Só quem conhece o sistema consegue confirmar.",who:TEAM,ask:"Podem revisar esse trecho e corrigir se for o caso?"},
 {tool:["testssl"],match:"cert|chain|OCSP|CAA",title:"O certificado do site precisa de atenção",plain:"O certificado é o que mostra ao navegador que o site é mesmo seu. Com problema nele, o visitante pode ver um aviso de site não seguro.",who:HOST,ask:"Podem conferir o certificado?"},
 {tool:["testssl"],match:"heartbleed|\\bCCS|ticketbleed|ROBOT|DROWN|POODLE|FREAK|LOGJAM|SSLv[23]",title:"A conexão segura do site tem uma falha conhecida",plain:"Essa falha é pública. Se for confirmada, alguém poderia ler parte do que o visitante envia, como uma senha.",who:HOST,ask:"Podem confirmar com prioridade e atualizar a configuração de TLS?"},
 {tool:["testssl"],match:"",title:"A conexão segura do site pode ser melhorada",plain:"A conexão aceita uma opção mais fraca do que o recomendado hoje. Isso facilita espionar o que o visitante envia, em situações específicas.",who:HOST,ask:"Podem ajustar a configuração de TLS?"},
 {tool:["nuclei"],match:"\\b(?:tls|ssl)\\b",title:"A conexão segura do site pode ser melhorada",plain:"A conferência encontrou um ponto fora do recomendado na conexão segura. Sua hospedagem consegue avaliar e ajustar.",who:HOST,ask:"Podem conferir a configuração de TLS?"},
 {tool:["nuclei"],match:"default.?log|default.?cred|default.?pass|weak.?cred",title:"Um acesso pode estar com a senha de fábrica",plain:"Senhas de fábrica são públicas. Qualquer pessoa poderia entrar e mexer no sistema.",who:TEAM,ask:"Podem trocar a senha hoje e conferir se houve algum acesso estranho?"},
 {tool:["nuclei"],match:"takeover",title:"Um endereço do seu domínio pode ser tomado",plain:"Um endereço ligado ao seu site aponta para um serviço que pode não ser mais seu. Outra pessoa poderia publicar uma página ali com o seu nome.",who:HOST,ask:"Podem conferir esse registro no DNS e apagar se não for mais usado?"},
 {tool:["wordpress"],match:"^registro",title:"O registro de erros do site está aberto a todos",plain:"Qualquer pessoa pode ler detalhes do servidor e, às vezes, dados de clientes.",who:DEV,ask:"Podem apagar esse arquivo e desligar o WP_DEBUG_LOG?"},
 {tool:["wordpress"],match:"^usuarios",title:"O site mostra os nomes de quem administra",plain:"Com o nome em mãos, falta só a senha para tentar entrar.",who:DEV,ask:"Podem limitar a lista de usuários da API do WordPress e ligar duas etapas para quem administra?"},
 {tool:["wordpress"],match:"^plugin-(?:removido|parado)",title:"O site usa um plugin abandonado",plain:"Se aparecer uma falha nele, pode não haver correção.",who:DEV,ask:"Podem trocar por um plugin mantido e apagar o antigo?"},
 {tool:["wordpress"],match:"",title:"O WordPress ou um plugin está desatualizado",plain:"Robôs procuram sites com versões antigas para invadir. Quase sempre a solução é atualizar.",who:DEV,ask:"Podem fazer uma cópia do site, atualizar e conferir se tudo funciona?"},
 {tool:["portas"],match:"^painel",title:"Um painel de administração está aberto na internet",plain:"Qualquer pessoa chega até a tela de entrada. Basta uma senha fraca para controlar seus dados.",who:HOST,ask:"Podem remover esse painel ou liberar só para endereços conhecidos?"},
 {tool:["portas"],match:"",title:"Um serviço interno está aberto na internet",plain:"Robôs tentam entrar por essas portas o dia todo. É uma entrada comum para sequestro de dados.",who:HOST,ask:"Podem fechar essa porta no firewall e liberar só para quem precisa?"},
 {tool:["contas"],match:"",title:"Um cliente pode ver dados de outro",plain:"No teste, uma conta conseguiu ver registros da outra. Se a lista não for compartilhada de propósito, é urgente.",who:DEV,ask:"Podem conferir no servidor se cada registro pertence a quem está pedindo?"},
 {tool:["segredos"],match:"",title:"Há uma chave secreta à mostra no site",plain:"Qualquer visitante consegue copiar essa chave e usar o serviço em nome da empresa. Apagar do site não basta: ela precisa ser trocada.",who:DEV,ask:"Podem trocar a chave hoje, conferir se houve uso estranho e passar essa chamada para o servidor?"},
 {tool:["dados-abertos"],match:"arquivo\\.",title:"Um arquivo com senhas está aberto a todos",plain:"Quem abrir esse endereço vê senhas do sistema. É urgente.",who:DEV,ask:"Podem tirar o arquivo do ar agora e trocar todas as senhas que estavam nele?"},
 {tool:["dados-abertos"],match:"",title:"Dados do sistema aparecem para quem não entrou",plain:"O sistema respondeu sem pedir login. Pode ser algo público, como um catálogo, ou dados de clientes. Vale conferir hoje.",who:DEV,ask:"Podem confirmar se isso deveria ser público e, se não, exigir login?"},
 {tool:["versoes"],match:"",title:"Um programa do site parou de receber correções",plain:"O próprio site mostra uma versão antiga. Falhas descobertas depois do fim do suporte podem ficar abertas.",who:HOST,ask:"Podem confirmar a versão, fazer backup e atualizar?"},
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
 // One per module, for findings without a drawing of their own.
 email:"M46 60h108v80H46zM46 64l54 44 54-44",
 segredos:"M74 78a22 22 0 1 0 .1 0M96 100h62v22M136 100v16",
 "dados-abertos":"M56 62c0-26 88-26 88 0v76c0 26-88 26-88 0zM56 62c0 26 88 26 88 0M56 100c0 26 88 26 88 0",
 wordpress:"M50 72h36c-10-30 38-30 28 0h36v34c30-10 30 38 0 28v28H50z",
 portas:"M62 156V44h76v112M44 156h112M120 98v8",
 contas:"M76 50a19 19 0 1 0 .1 0M44 146c0-52 64-52 64 0zM132 60a15 15 0 1 0 .1 0M118 104c22-12 42 8 42 42h-32",
 gitleaks:"M78 84a22 22 0 1 0 .1 0M94 92l52-40M128 66l14 18M114 76l10 14",
 opengrep:"M76 66l-34 34 34 34M124 66l34 34-34 34M111 56l-22 88",
 "osv-scanner":"M100 42l54 28v60l-54 28-54-28V70zM46 70l54 28 54-28M100 98v60",
 other:"M100 42l54 28v60l-54 28-54-28V70zM46 70l54 28 54-28M100 98v60"
};
/** Text for the owner about one finding, used by the report: its own entry or its subject. */
export const iconOf=(key,icons)=>icons[key]||icons[String(key).split("_")[0]]||icons.other;
export const explain=(key,f)=>GUIDE[key]||subjectOf(f,SUBJECTS);
export const guideData=()=>Object.fromEntries(Object.entries(GUIDE).map(([key,g])=>{
 const k=KNOWLEDGE[key];
 return [key,{...g,report:k.title,priority:k.priority,what:k.description,risk:k.impact,fix:k.recommendation}];
}));
