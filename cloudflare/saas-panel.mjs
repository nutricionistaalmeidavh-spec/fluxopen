import {STATEMENT,DATA_STATEMENT,SERVER_STATEMENT,ACCOUNTS_STATEMENT} from "./saas-trust.mjs";
import {CODE_STATEMENT} from "./saas-code.mjs";
import {FREE_HOST} from "./page-proof.mjs";
import {guideData,PLATES,ICONS,iconOf,SUBJECTS,subjectOf} from "./panel-guide.mjs";
import {providerSteps} from "./dns-provider.mjs";
import {PANEL_CSS,BLOCK} from "./panel-style.mjs";
const json=x=>JSON.stringify(x).replace(/</g,"\\u003c");
const reveal=(text,from=0)=>text.split(" ").map((w,i)=>`<span class="w"><span style="--i:${from+i}">${w}</span></span>`).join(" ");
export const SAAS_HTML = `<!doctype html><html lang="pt-BR"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><meta name="theme-color" content="#1c2127"><title>Blindora</title>
<style>${PANEL_CSS}</style>
<body data-tela="entrar" data-hero="sim">
<header id="hero"><div id="marca"><strong><a href="#inicio">Blindora</a></strong><div id="projeto"><span id="projectTitle"></span><select id="projectPick" class="hide" aria-label="Projeto aberto"></select></div></div>
<div id="placar"><span id="numero"></span><h1 id="frase">${reveal("Saiba o que corrigir no seu site")} <em>${reveal("antes que alguém se aproveite",7)}</em></h1></div>
<div id="bloco" aria-hidden="true">${BLOCK}</div>
<nav id="dock" class="hide" aria-label="Menu principal"><a href="#inicio">Início</a><a href="#avisos">Avisos <span id="avisosN"></span></a><a href="#auditar" class="auditar">Auditar</a><a href="#ajuda">Ajuda</a><a href="#mais">Mais</a></nav></header>
<main id="folha"><p id="message" role="status" aria-live="polite"></p>
<a id="linkDono" class="linha grande hide" href="#admin"><strong>Você entrou como dono</strong><span>Abrir Clientes, sem outro login</span></a>
<section id="login"><h2>Entrar</h2><form id="loginForm"><label for="email">E-mail</label><input id="email" type="email" autocomplete="username" required><label for="password">Senha</label><input id="password" type="password" autocomplete="current-password" required><button>Entrar</button></form><details><summary>Recuperar acesso</summary><p>Enviamos um link para o seu e-mail confirmado. Se ele não chegar, fale com o atendimento.</p><form id="requestRecovery"><label for="requestRecoveryEmail">E-mail cadastrado</label><input id="requestRecoveryEmail" type="email" required><button>Enviar link por e-mail</button></form><form id="recoveryForm"><label for="recoveryToken">Código de recuperação</label><input id="recoveryToken" type="password" required minlength="64" maxlength="64" autocomplete="off"><label for="recoveryPassword">Nova senha</label><input id="recoveryPassword" type="password" required minlength="10" autocomplete="new-password"><button>Redefinir senha</button></form></details><button id="haveAccount" type="button" class="quiet">Já tenho conta</button><details id="signupBox" class="hide"><summary>Criar conta grátis</summary><form id="signupForm"><label for="signupName">Nome da empresa ou pessoa</label><input id="signupName" required maxlength="100" autocomplete="organization"><label for="signupEmail">E-mail</label><input id="signupEmail" type="email" required autocomplete="email"><label for="signupPassword">Senha (mínimo de 10 caracteres)</label><input id="signupPassword" type="password" required minlength="10" maxlength="128" autocomplete="new-password"><label><input id="signupTerms" type="checkbox" required>Li e aceito os <a href="/termos" target="_blank" rel="noopener">termos de uso</a> e a <a href="/privacidade" target="_blank" rel="noopener">política de privacidade</a></label><button>Criar conta</button></form></details></section>
<section id="provision" class="hide"><a class="volta" id="voltaDono" href="/">Painel do dono</a><h1>Clientes</h1>
<h2>Esperando você</h2><h3>Pedidos de testes ativos</h3><ul id="trustRequests"></ul><h3>Denúncias abertas</h3><ul id="trustReports"></ul><button id="refreshTrust">Atualizar</button>
<h2 class="bloco2">Contas</h2><ul id="organizationList"></ul><button id="refreshOrganizations">Atualizar contas</button>
<details id="contaAdmin" class="bloco2"><summary>Plano e cobranças</summary><label for="planWorkspace">Cliente</label><select id="planWorkspace"></select><h3>Plano</h3><form id="adminPlan"><label for="planChoice">Plano</label><select id="planChoice"><option value="core">Grátis</option><option value="pro">Pro</option><option value="agency">Agência</option></select><button>Registrar plano</button></form><h3>Cobranças</h3><form id="billingAdmin"><label for="billingDescription">Descrição</label><input id="billingDescription" maxlength="200" required><label for="billingAmount">Valor em R$</label><input id="billingAmount" type="number" step="0.01" min="0.01" required><label for="billingDue">Vencimento</label><input id="billingDue" type="date" required><label for="billingLink">Link de pagamento externo (opcional)</label><input id="billingLink" type="url"><button>Registrar cobrança</button><button id="billingRefresh" type="button">Consultar cobranças</button></form><ul id="adminBills"></ul></details>
<details><summary>Criar conta para um cliente</summary><form id="provisionForm"><label for="orgName">Nome da empresa ou pessoa</label><input id="orgName" required maxlength="100"><label for="orgEmail">E-mail do responsável</label><input id="orgEmail" type="email" required><label for="orgPassword">Senha inicial</label><input id="orgPassword" type="password" required minlength="10" autocomplete="new-password"><button>Criar conta</button></form></details>
<details><summary>Recuperar o acesso de um cliente</summary><form id="adminRecovery"><label for="recoveryEmail">E-mail verificado do usuário</label><input id="recoveryEmail" type="email" required><button>Emitir código temporário</button></form><p id="recoverySecret"></p></details>
<details><summary>Sites e contas bloqueados</summary><form id="blockForm"><label for="blockHost">Bloquear um site e seus subdomínios</label><input id="blockHost" required maxlength="253" placeholder="exemplo.com.br"><button>Bloquear site</button></form><ul id="trustBlocks"></ul></details>
<details><summary>Vincular repositório do GitHub</summary><form id="connectForm"><p>O normal é o cliente conectar o GitHub na própria conta. Use isto só se ele não conseguir.</p><label for="workspaceId">Cliente</label><select id="workspaceId" required></select><label for="connectProjectId">Projeto</label><select id="connectProjectId" required></select><label for="installationId">Número da instalação no GitHub</label><input id="installationId" type="number" min="1" required><label for="repositoryId">Número do repositório no GitHub</label><input id="repositoryId" type="number" min="1" required><button>Vincular repositório autorizado</button></form></details></section>
<div id="workspace" class="hide"><section data-tela="inicio"><div id="avisoInicio"></div><div id="agora"></div><form id="quickForm" class="hide"><h2>Qual site você quer proteger?</h2><p>Só auditamos com autorização do responsável. Na próxima etapa você confirma que o site é seu.</p><label for="quickSite">Endereço do site</label><input id="quickSite" inputmode="url" autocapitalize="none" required maxlength="300" placeholder="minhaloja.com.br"><button>Continuar</button><p>É desenvolvedor? <a href="#sites">Adicione um repositório</a>.</p></form></section>
<section data-tela="problema"><a class="volta" href="#inicio">Início</a><div id="problema"></div></section>
<section data-tela="avisos"><h1>Avisos</h1><div id="precisa"></div><h2 style="margin-top:36px">O que já aconteceu</h2><div id="historico" style="margin:12px 0 40px"></div><h2 id="s-incidents">Incidentes</h2><p>Sinais enviados pelos seus coletores, em Mais, Área técnica.</p><p id="incidentUnread" role="status"></p><button id="refreshIncidents">Atualizar incidentes</button><label for="incidentFilter">Estado</label><select id="incidentFilter"><option value="all">Todos</option><option value="open">Abertos</option><option value="reviewing">Em revisão</option><option value="closed">Encerrados</option><option value="unread">Não lidos</option></select><ul id="incidents"></ul><ul id="incidentHistory"></ul></section>
<section data-tela="auditar"><h1>Auditar um site</h1><p class="soLeitura hide">Seu acesso é só de leitura. Você vê os resultados, mas não inicia auditorias.</p><p id="scanHelp">Confere um site seu que já foi confirmado. A rápida leva até 2 minutos e a completa, até 5. Você pode fechar a página.</p><form id="scanForm"><label for="scanAsset">Site</label><select id="scanAsset" required></select><label for="scanMode">Tipo</label><select id="scanMode"><option value="passive">Rápida: só observa</option><option value="active">Completa: com testes ativos (Pro e Agência)</option></select><p>A rápida confere HTTPS, cabeçalhos, e-mail falso, chaves secretas no código, WordPress, versões sem suporte e subdomínios abandonados. A completa também testa falhas conhecidas, dados abertos sem login, painéis e portas abertas, banco de dados e scripts maliciosos.</p><label><input id="scanAuthorized" type="checkbox" required>${STATEMENT}</label><label id="activeLabel" class="hide"><input id="scanActive" type="checkbox">Autorizo testes ativos, que geram mais acessos e podem afetar sistemas frágeis</label><details id="extrasBox" class="hide"><summary>Testes extras (opcional)</summary><p>Não sabe responder? Deixe como está. A auditoria funciona sem eles, e quem fez o site pode ajudar depois.</p><h3>Banco de dados</h3><p>Vê se as informações do site aparecem para quem não entrou. Vale para sites que usam Supabase ou Firebase.</p><label><input id="scanData" type="checkbox">${DATA_STATEMENT}</label><h3>Portas do servidor</h3><p>Vê se há alguma entrada aberta para a internet sem precisar. Se a hospedagem é dividida com outros sites, deixe desmarcado.</p><label><input id="scanServer" type="checkbox">${SERVER_STATEMENT}</label><h3>Um cliente vê dados de outro?</h3><p>Só para sites em que o cliente entra com senha. Crie duas contas só para este teste, como se fossem dois clientes diferentes, com alguns dados inventados em cada uma. A Blindora entra nas duas e compara. As senhas vão direto para o teste e não ficam salvas na sua conta. Apague as contas depois.</p><label for="accountOne">E-mail da primeira conta</label><input id="accountOne" type="email" autocomplete="off" maxlength="240"><label for="passwordOne">Senha da primeira conta</label><input id="passwordOne" type="password" autocomplete="new-password" maxlength="128"><label for="accountTwo">E-mail da segunda conta</label><input id="accountTwo" type="email" autocomplete="off" maxlength="240"><label for="passwordTwo">Senha da segunda conta</label><input id="passwordTwo" type="password" autocomplete="new-password" maxlength="128"><p><small>${ACCOUNTS_STATEMENT}</small></p></details><button>Iniciar auditoria</button><button id="refreshScans" type="button">Atualizar</button></form><a id="linkCodigo" class="linha grande hide" href="#github"><strong>Analisar o código do sistema</strong><span>Conecte o GitHub e procure senhas esquecidas e componentes com falha</span></a><h3>Auditorias</h3><ul id="scans"></ul><p>Quer repetir sem lembrar? <a href="#automatica">Ligue a auditoria automática</a>.</p></section>
<section data-tela="ajuda"><h1>O que você quer entender?</h1><p id="assistantHelp">Pergunte em português. Ele consulta os achados deste projeto, explica e sugere a correção. Confira antes de aplicar.</p><ul id="chat" aria-live="polite"></ul><div id="suggestions"></div><form id="assistantForm"><label for="question">Sua pergunta</label><textarea id="question" rows="2" maxlength="2000" required></textarea><button id="askButton">Perguntar</button><button id="clearChat" type="button">Nova conversa</button></form><small id="assistantLeft"></small></section>
<section data-tela="mais"><h1>Mais</h1><a class="linha grande" href="#sites"><strong>Sites</strong><span>Adicionar, confirmar que é seu e pedir testes ativos</span></a><a class="linha grande" href="#automatica"><strong>Auditoria automática</strong><span>Toda semana no Pro, todo dia no Agência</span></a><a class="linha grande" href="#empresa"><strong>Backup, acessos e vazamentos</strong><span>O que nenhuma auditoria consegue ver de fora</span></a><a class="linha grande" href="#projetos"><strong>Projetos</strong><span>Criar, trocar ou excluir</span></a><a class="linha grande" href="#plano"><strong>Plano e pagamentos</strong><span>Uso, troca de plano e cobranças</span></a><a class="linha grande" href="#equipe"><strong>Pessoas com acesso</strong><span>Convidar ou remover</span></a><a class="linha grande" href="#conta"><strong>Conta e dados</strong><span>E-mail, senha, resumo diário, baixar ou excluir</span></a><a class="linha grande" href="#tecnica"><strong>Área técnica</strong><span>Coletores, credenciais, achados e relatórios</span></a><a class="linha grande hide" href="#admin" id="linkAdmin"><strong>Clientes</strong><span>Contas, autorizações, denúncias e cobranças</span></a><button id="logout" class="danger">Sair da conta</button></section>
<section data-tela="sites"><a class="volta" href="#mais">Mais</a><h1>Sites</h1><ul id="assets"></ul><h3>Adicionar</h3><form id="assetForm"><label for="kind">Tipo</label><select id="kind"><option value="web">Site</option><option value="repository">Repositório (para relatórios que você importa)</option></select><label for="environment">Ambiente</label><select id="environment"><option value="production">Produção</option><option value="staging">Homologação</option><option value="development">Desenvolvimento</option></select><label for="locator">Endereço do site ou repositório (dono/nome)</label><input id="locator" required maxlength="300"><button>Adicionar</button></form><p><small>Adicionar não autoriza acesso nem inicia testes.</small></p><h3 id="confirmar">Confirmar que o site é seu</h3><p>Só auditamos com autorização do responsável. Esta etapa não muda nada no site.</p><form id="authForm"><label for="authAsset">Site</label><select id="authAsset" required></select><div id="authWho"><p class="pergunta" id="authWhoLabel">Quem cuida do seu site?</p><div class="escolha dupla" role="group" aria-labelledby="authWhoLabel"><button type="button" data-cuida="outra">Outra pessoa</button><button type="button" data-cuida="eu">Eu mesmo</button></div></div><div id="authHow" class="hide"><p class="pergunta" id="authHowLabel">Como você prefere confirmar?</p><div class="escolha dupla" role="group" aria-labelledby="authHowLabel"><button type="button" data-prova="pagina">No próprio site</button><button type="button" data-prova="dominio">No domínio (DNS)</button></div></div><div id="authDeclare"><label for="authRelation">O que você é do site?</label><select id="authRelation"><option value="">Selecionar</option><option value="owner">Sou o dono</option><option value="employee">Trabalho na empresa responsável</option><option value="contractor">Sou prestador de serviço contratado</option></select><label for="authResponsible">Nome do responsável pelo site</label><input id="authResponsible" maxlength="120" autocomplete="off"><div id="authReferenceBox"><label for="authReference">Como o responsável autorizou o teste (ex.: contrato assinado em 10/12/2026)</label><input id="authReference" maxlength="300"></div><button name="action" value="challenge">Continuar</button></div><div id="challengeText"></div><button id="authVerify" name="action" value="verify" class="hide">Já criei, pode conferir</button><button id="authRedo" type="button" class="quiet hide">Refazer a declaração</button></form><details id="activeBox"><summary>Pedir liberação de testes ativos</summary><p>Testes ativos enviam tentativas de ataque controladas e podem afetar sistemas frágeis. Por isso, cada site passa por uma análise antes do primeiro teste. Prestadores precisam anexar a autorização por escrito do responsável.</p><form id="activeForm"><label for="activeAsset">Site já confirmado</label><select id="activeAsset" required></select><label for="activeFile">Autorização por escrito em PDF, PNG ou JPG, até 1 MB (obrigatória para prestadores)</label><input id="activeFile" type="file" accept="application/pdf,image/png,image/jpeg"><label><input id="activeAuthorized" type="checkbox" required>${STATEMENT}</label><button>Pedir liberação</button></form></details></section>
<section data-tela="automatica"><a class="volta" href="#mais">Mais</a><h1>Auditoria automática</h1><p>A Blindora repete a auditoria sozinha e guarda cada resultado.</p><form id="scheduleForm"><label for="scheduleAsset">Site</label><select id="scheduleAsset" required></select><label for="scheduleFrequency">Frequência</label><select id="scheduleFrequency"><option value="weekly">Toda semana (Pro e Agência)</option><option value="daily">Todo dia (Agência, até 5 sites)</option><option value="off">Desligado</option></select><label><input id="scheduleAuthorized" type="checkbox">Tenho autorização para auditorias recorrentes deste site</label><label><input id="scheduleKnown" type="checkbox">Uma vez por semana, procurar também falhas conhecidas. São testes ativos: usam uma auditoria completa do mês, geram mais acessos e o site precisa estar liberado</label><button>Salvar monitoramento</button></form><ul id="schedules"></ul></section>
<section data-tela="empresa"><a class="volta" href="#mais">Mais</a><h1>Backup, acessos e vazamentos</h1><p>Uma auditoria olha o site de fora. Estas perguntas mostram se a empresa consegue se recuperar de um ataque. Leva uns 2 minutos.</p><div id="checkupResult"></div><form id="checkupForm"></form>
<details><summary>Como conferir se senhas vazaram, de graça</summary><ol><li>Abra o <a href="https://haveibeenpwned.com/DomainSearch" target="_blank" rel="noopener noreferrer">Have I Been Pwned</a> e entre com um e-mail da empresa.</li><li>Adicione o domínio da empresa e confirme que ele é seu.</li><li>Veja quais e-mails apareceram e troque as senhas deles em todos os lugares.</li><li>Deixe os avisos ligados: o serviço manda um e-mail quando houver um vazamento novo.</li></ol><p><small>O serviço é de outra empresa e está em inglês. A consulta é grátis para domínios com até 10 e-mails vazados.</small></p></details>
<div id="microsoftBox" class="hide"><h3>Microsoft 365</h3><p>Confere quatro configurações da conta da empresa: duas etapas, administradores, aplicativos e convidados. Um administrador entra na Microsoft e autoriza só a leitura. A Blindora não guarda o acesso e não lê e-mails nem arquivos.</p><button id="microsoftStart" type="button">Conferir o Microsoft 365</button><div id="microsoftResult"></div></div></section>
<section data-tela="projetos"><a class="volta" href="#mais">Mais</a><h1>Projetos</h1><ul id="projects"></ul><h3>Novo projeto</h3><form id="projectForm"><label for="projectName">Nome do projeto</label><input id="projectName" required maxlength="120"><button>Criar projeto</button></form><details id="projectDanger" class="hide"><summary>Excluir projeto</summary><form id="deleteProject"><label for="deleteProjectName">Digite o nome do projeto para apagar tudo que está nele</label><input id="deleteProjectName" required autocomplete="off"><button class="quiet danger">Excluir projeto</button></form></details></section>
<section data-tela="plano"><a class="volta" href="#mais">Mais</a><h1>Plano e pagamentos</h1><p id="usage"></p><ul id="plans" class="plans"></ul><form id="checkoutForm" class="hide"><label for="checkoutDocument">CPF ou CNPJ para a cobrança</label><input id="checkoutDocument" inputmode="numeric" required maxlength="18" autocomplete="off"><button id="checkoutButton">Continuar para o pagamento</button></form><p id="invoice"></p><button id="cancelPlan" class="danger hide" type="button">Cancelar assinatura</button><h3>Cobranças avulsas</h3><p>Combinadas com o atendimento, que confirma o pagamento. O plano grátis não depende delas.</p><ul id="myBills"></ul></section>
<section data-tela="equipe"><a class="volta" href="#mais">Mais</a><h1>Pessoas com acesso</h1><ul id="members"></ul><form id="memberForm" class="hide"><h3>Dar acesso a alguém</h3><label for="memberEmail">E-mail</label><input id="memberEmail" type="email" required><label for="memberPassword">Senha inicial</label><input id="memberPassword" type="password" minlength="10" required><label for="memberRole">Permissão</label><select id="memberRole"><option value="member">Colaborador</option><option value="viewer">Somente leitura</option></select><button>Adicionar usuário</button></form></section>
<section data-tela="conta"><a class="volta" href="#mais">Mais</a><h1>Conta e dados</h1><p id="emailState"></p><button id="verifyEmail">Enviar link de confirmação</button><label><input id="emailAlerts" type="checkbox"> Avisar por e-mail quando a auditoria automática achar algo novo ou houver avisos em aberto</label><button id="saveEmailAlerts">Salvar preferência</button><details><summary>Trocar senha</summary><form id="passwordForm"><label for="currentPassword">Senha atual</label><input id="currentPassword" type="password" required autocomplete="current-password"><label for="newPassword">Nova senha (mínimo de 10 caracteres)</label><input id="newPassword" type="password" required minlength="10" maxlength="128" autocomplete="new-password"><button>Trocar senha</button></form><small>Ao trocar, você sai de todos os aparelhos.</small></details><details id="dataBox" class="hide"><summary>Meus dados</summary><p>Baixe uma cópia ou exclua a organização inteira. A exclusão não pode ser desfeita.</p><button id="exportData" type="button">Baixar meus dados</button><form id="deleteOrganization"><label for="deleteName">Digite o nome da organização</label><input id="deleteName" required autocomplete="off"><label for="deletePassword">Senha atual</label><input id="deletePassword" type="password" required autocomplete="current-password"><button class="quiet danger">Excluir organização</button></form></details></section>
<section data-tela="tecnica"><a class="volta" href="#mais">Mais</a><h1>Área técnica</h1><a class="linha grande" href="#achados"><strong>Lista completa de achados</strong><span>Cada registro, com estado, responsável e histórico</span></a><a class="linha grande" href="#relatorios"><strong>Análises e comparação</strong><span>Importar relatório, ver execuções e comparar duas</span></a><a class="linha grande" href="#github"><strong>Análise de código</strong><span>Credencial para enviar resultados do seu próprio servidor ou CI</span></a><a class="linha grande" href="#coletores"><strong>Proteção contínua</strong><span>Coletores, credenciais e eventos</span></a><a class="linha grande" href="#geral"><strong>Visão geral</strong><span>Indicadores de toda a organização</span></a></section>
<section data-tela="achados"><a class="volta" href="#tecnica">Área técnica</a><h1>Lista completa de achados</h1><ul id="findings"></ul></section>
<section data-tela="relatorios"><a class="volta" href="#tecnica">Área técnica</a><h1>Análises e comparação</h1><h3>Importar relatório</h3><form id="importForm"><label for="reportAsset">Site ou repositório (opcional)</label><select id="reportAsset"></select><label for="reportCommit">Commit (opcional)</label><input id="reportCommit" maxlength="64"><label for="reportFile">Relatório em arquivo .json</label><input id="reportFile" type="file" accept=".json,application/json" required><button>Importar</button></form><small>Aceita o relatório do Blindora Local (Windows) e do analisador de código (scanner/local_code_runner.py). Não envie código, tokens ou credenciais.</small><h3>Execuções de análise</h3><ul id="reports"></ul><h3>Comparar duas análises</h3><form id="compareReports"><label for="compareBefore">Relatório anterior</label><select id="compareBefore" required></select><label for="compareAfter">Relatório atual</label><select id="compareAfter" required></select><button>Comparar</button></form><p id="comparisonResult"></p></section>
<section data-tela="github"><a class="volta" href="#tecnica">Área técnica</a><h1>Análise de código</h1><div id="githubArea" class="hide"><p>A Blindora copia o código, procura senhas esquecidas, componentes com falha conhecida e trechos perigosos, e apaga a cópia no fim. Costuma levar menos de 2 minutos. O valor das senhas nunca aparece aqui.</p><p id="codeLeft" class="meta"></p><ul id="connections"></ul><h3>Análises</h3><ul id="codeScans"></ul><details><summary>Envios de código recentes</summary><ul id="events"></ul></details></div><div id="runnerSection" class="hide"><h3>Runner local / CI</h3><p>Credencial temporária exclusiva deste projeto. Ao gerar uma nova, a anterior será revogada.</p><button id="runnerCreate">Gerar credencial</button><button id="runnerRevoke">Revogar credencial</button><p id="runnerSecret" class="segredo"></p></div></section>
<section data-tela="coletores"><a class="volta" href="#tecnica">Área técnica</a><h1>Proteção contínua</h1><p>Eventos recebidos de coletores autorizados. Ausência de eventos não indica proteção ativa.</p><div id="securityOwner" class="hide"><form id="securityForm"><label for="securityName">Nome do coletor</label><input id="securityName" maxlength="100" required><label for="securitySource">Integração</label><select id="securitySource"><option value="agent">Agente Windows/Linux</option><option value="monitor">Monitor HTTP/TLS</option><option value="wazuh">Wazuh</option><option value="osquery">osquery</option><option value="suricata">Suricata</option><option value="clamav">ClamAV</option><option value="defender">Microsoft Defender</option></select><button>Cadastrar coletor</button></form><p id="securitySecret" class="segredo"></p></div><h3>Coletores</h3><ul id="securityAgents"></ul><h3>Eventos recentes</h3><ul id="securityEvents"></ul></section>
<section data-tela="geral"><a class="volta" href="#tecnica">Área técnica</a><h1>Visão geral</h1><p id="planLabel"></p><ul id="overviewStats"></ul><p id="overviewNote"></p><button id="refreshOverview">Atualizar indicadores</button><details><summary>Primeiros passos</summary><ol><li>Adicione o site ou o repositório que você tem autorização para auditar.</li><li>Confirme que o site é seu para liberar a auditoria, ou conecte um repositório autorizado.</li><li>Se quiser acompanhar servidores, cadastre coletores e instale os motores escolhidos na sua infraestrutura.</li><li>Revise os incidentes e confirme cada sinal antes de responder.</li></ol></details></section>
<section data-tela="admin" id="telaAdmin"><a class="volta" href="#mais">Mais</a></section>
</div>
<footer id="rodape"><a href="/">Painel administrativo</a><a href="/termos">Termos de uso</a><a href="/privacidade">Privacidade</a><a href="/denuncia">Denunciar uso indevido</a></footer></main>
<script>
const $=x=>document.getElementById(x);let csrf="",adminCsrf="",pid="",role="",members=[],incidentData=[],state={projects:[],assets:[],findings:[],reports:[],scans:[],schedules:[],bills:[]};
const GUIDE=${json(guideData())},PLATES=${json(PLATES)},ICONS=${json(ICONS)},SUBJECTS=${json(SUBJECTS)},PROVIDERS=${json(providerSteps())};
${subjectOf}
const iconOf=${iconOf};
const oauthQuery=new URLSearchParams(location.search);
if(oauthQuery.has("state"))history.replaceState(null,"",location.pathname);
// Address typed on artisys.dev: only fills the field, the person still has to press Continuar. Kept in the tab until used.
const cameWith=(oauthQuery.get("site")||"").trim().slice(0,253);
try{if(cameWith){sessionStorage.setItem("blindora-site",cameWith);history.replaceState(null,"",location.pathname+location.hash)}$("quickSite").value=sessionStorage.getItem("blindora-site")||cameWith}catch{$("quickSite").value=cameWith}
const githubControls=document.createElement("div"),githubChoices=document.createElement("ul");
$("connections").before(githubControls,githubChoices);
const LEVEL={critical:"Crítica",high:"Alta",medium:"Média",low:"Baixa",info:"Informativa",warning:"A confirmar"},STATE={open:"Aberto",reviewing:"Em revisão",closed:"Encerrado",accepted_risk:"Risco aceito",resolved_manual:"Resolvido",queued:"Na fila",running:"Em andamento",completed:"Concluída",completed_with_errors:"Terminou, mas parte não rodou",failed:"Falhou",rejected:"Não começou",error:"não rodou",skipped:"não se aplica",timeout:"tempo esgotado",ok:"conferido",warning:"conferido, com avisos",partial:"conferido em parte"},ROLE={owner:"Responsável",member:"Colaborador",viewer:"Somente leitura"},PLAN={core:"Grátis",pro:"Pro",agency:"Agência"},KIND={web:"Site",repository:"Repositório"},ENV={production:"Produção",staging:"Homologação",development:"Desenvolvimento"};
// Plan chosen on the sales page: only highlighted, never charged on its own.
const mailLink=/^#(confirmar-email|nova-senha)=([a-f0-9]{64})$/.exec(location.hash);let mailToken="";
if(mailLink){history.replaceState(null,"",location.pathname);if(mailLink[1]==="confirmar-email"){mailToken=mailLink[2];try{sessionStorage.setItem("blindora-email",mailToken)}catch{}}}
const wantedPlan=(/^#plano-(pro|agency)$/.exec(location.hash)||[])[1]||"";
let config={plans:[]},chat=[],chosenPlan="",scanTimer=0,busy=false;
const el=(tag,text,cls)=>{const n=document.createElement(tag);if(text!==undefined)n.textContent=text;if(cls)n.className=cls;return n};
const level=x=>el("span",LEVEL[x]||x,"tag "+(LEVEL[x]?x:""));
const when=t=>new Date(t*1000).toLocaleString("pt-BR",{dateStyle:"short",timeStyle:"short"});
const show=(x,on)=>$(x).classList.toggle("hide",!on);
const TOOL={zap:"Páginas do site",testssl:"Conexão segura",httpx:"Resposta do servidor",katana:"Endereços das páginas",subfinder:"Endereços ligados ao site",nuclei:"Falhas conhecidas",email:"Proteção contra e-mail falso",subdominios:"Subdomínios abandonados",versoes:"Versões sem suporte",segredos:"Chaves secretas no código do site",wordpress:"WordPress e plugins",portas:"Portas e painéis abertos",contas:"Um cliente vê dados de outro","dados-abertos":"Dados abertos sem login","zap-ativo":"Banco de dados e scripts",ffuf:"Arquivos esquecidos",feroxbuster:"Pastas esquecidas","osv-scanner":"Dependências",trivy:"Dependências e configuração",gitleaks:"Senhas no código",opengrep:"Código",nikto:"Servidor",sqlmap:"Banco de dados",blindora:"Blindora Local"};
let msgTimer=0,msgAt=0;
/** One message at a time: what happened and, when there is one, the button that solves it. */
function msg(text,action,error){
 const box=$("message");clearTimeout(msgTimer);box.replaceChildren();box.classList.toggle("erro",!!error);if(!text)return;msgAt=Date.now();
 box.append(el("span",text));
 if(action){const a=el(action.href?"a":"button",action.label);if(action.href)a.href=action.href;a.onclick=()=>{msg("");action.run?.()};box.append(a)}
 const close=el("button","Fechar");close.type="button";close.onclick=()=>msg("");box.append(close);
 if(!error)msgTimer=setTimeout(()=>msg(""),9000);
}
// Server messages that need plainer words or a button. Anything else is shown as the server wrote it.
const again={label:"Entrar",run:()=>location.reload()},confirmSite={label:"Confirmar site",href:"#sites"},seePlans={label:"Ver planos",href:"#plano"},wrong="Algo deu errado do nosso lado. Tente de novo em alguns minutos.";
const SAY=[["Sessão inválida","Sua sessão expirou. Entre de novo para continuar.",again],["Faça login","Sua sessão expirou. Entre de novo para continuar.",again],["CSRF inválido","Sua sessão expirou. Entre de novo para continuar.",again],
 ["Credenciais inválidas","E-mail ou senha não conferem."],["Código inválido ou expirado","O link venceu ou já foi usado. Peça outro."],["Não foi possível enviar o código","O e-mail não saiu agora. Tente de novo em alguns minutos."],["Limite de solicitações","Você já pediu 3 links. Aguarde uma hora ou procure o último no seu e-mail."],["Verifique o domínio antes","Antes de auditar, confirme que o site é seu.",confirmSite],["Declare sua relação","Antes de auditar, confirme que o site é seu.",confirmSite],
 ["O registro TXT não está mais","O registro que confirma o seu site sumiu do domínio. Crie de novo para continuar.",{label:"Ver o registro",href:"#sites"}],["Registro TXT não encontrado","Ainda não encontramos o registro. Ele pode demorar algumas horas para aparecer. Confira se copiou o valor inteiro e tente mais tarde."],
 ["Já existe uma auditoria deste site","Este site já está sendo conferido.",{label:"Acompanhar",href:"#inicio"}],["Somente leitura","Seu acesso é só de leitura. Peça a mudança ao responsável pela conta."],["Apenas responsável","Só o responsável pela conta pode fazer isso."],
 ["O plano ","",seePlans],["Testes ativos fazem parte","",seePlans],["Você já usou as","",seePlans],["O monitoramento","",seePlans],["Este site já foi auditado","",seePlans],
 ["Erro interno",wrong],["JSON",wrong],["Origem inválida",wrong],["Failed to fetch","Sem conexão. Confira a internet e tente de novo."],["NetworkError","Sem conexão. Confira a internet e tente de novo."],["Load failed","Sem conexão. Confira a internet e tente de novo."]];
function fault(err){const raw=String(err?.message||err||""),s=SAY.find(x=>raw.startsWith(x[0]));msg(s?s[1]||raw:raw||wrong,s?.[2],true)}
/** In-page question. Resolves to false when the person gives up; with "input", to the typed text. */
function askUser(title,{text="",ok="Continuar",danger=false,input=""}={}){
 return new Promise(done=>{
  const d=el("dialog"),f=el("form"),go=el("button",ok,danger?"quiet danger":""),no=button("Voltar",()=>d.close());let answer=false,field;
  f.append(el("h2",title));if(text)f.append(el("p",text));
  if(input){const l=el("label",input);field=el("input");field.required=true;field.maxLength=300;l.append(field);f.append(l)}
  f.append(go,no);f.onsubmit=e=>{e.preventDefault();answer=field?field.value.trim():true;d.close()};
  d.onclose=()=>{d.remove();done(answer)};d.append(f);document.body.append(d);d.showModal();(field||go).focus();
 });
}
async function copy(text,b){const old=b.textContent;try{await navigator.clipboard.writeText(text);b.textContent="Copiado"}catch{b.textContent="Selecione o texto e copie"}setTimeout(()=>{b.textContent=old},2500)}
async function api(path,method="GET",body,token=csrf){
 const res=await fetch("/api/saas/"+path,{method,headers:{"Content-Type":"application/json","X-CSRF-Token":token},body:body===undefined?undefined:JSON.stringify(body)});
 let data;try{data=await res.json()}catch{throw Error(wrong)}if(!res.ok)throw Error(data.detail||wrong);return data;
}
function run(fn){return async e=>{e?.preventDefault();try{msg("");await fn(e)}catch(err){fault(err)}}}
const EMPTY={projects:"Você ainda não criou um projeto.",assets:"Você ainda não adicionou um site.",scans:"Nenhuma auditoria ainda.",schedules:"Nenhuma auditoria automática ligada.",findings:"Nenhum achado neste projeto.",incidents:"Nenhum incidente aqui.",connections:"Nenhum repositório conectado.",events:"Nenhum evento recebido.",securityAgents:"Nenhum coletor cadastrado.",securityEvents:"Nenhum evento recebido.",reports:"Nenhuma análise recebida.",myBills:"Nenhuma cobrança.",members:"Só você tem acesso."};
function list(id,rows,render){const box=$(id);box.replaceChildren();for(const r of rows){const li=document.createElement("li");render(li,r);box.append(li)}if(!rows.length){const li=document.createElement("li");li.textContent=EMPTY[id]||"Nada por aqui.";box.append(li)}}
function button(label,fn){const b=document.createElement("button");b.type="button";b.textContent=label;b.onclick=run(fn);return b}
async function loadMembers(){members=await api("members");list("members",members,(li,m)=>{li.append(el("strong",m.email),el("span",ROLE[m.role]||m.role,"meta"));if(role==="owner"&&m.role!=="owner")li.append(button("Remover",async()=>{if(!await askUser("Remover "+m.email+"?",{text:"A pessoa perde o acesso na hora.",ok:"Remover",danger:true}))return;await api("members","DELETE",{id:m.id});await loadMembers()}))});show("memberForm",role==="owner");}
async function projects(){
 state.projects=await api("projects");
 list("projects",state.projects,(li,p)=>{li.append(el("strong",p.name),el("span","ID: "+p.id,"meta"),button("Abrir",()=>openProject(p,"inicio")))});
 const pick=$("projectPick");pick.replaceChildren();for(const p of state.projects)pick.append(new Option(p.name,p.id));pick.value=pid;show("projectPick",state.projects.length>1);show("projectTitle",state.projects.length===1);
}
async function openProject(p,to){pid=p.id;if(to)location.hash="#"+to;keep.set("projeto",pid);slots=[];state={...state,assets:[],findings:[],reports:[],scans:[],schedules:[],loaded:false};$("projectPick").value=pid;$("compareReports").reset();$("securitySecret").textContent="";show("securityOwner",role==="owner");$("runnerSecret").textContent="";show("runnerSection",role==="owner");$("projectTitle").textContent=p.name;show("projectDanger",role==="owner");chat=[];renderChat();$("assistantLeft").textContent="";
 githubChoices.replaceChildren();
 githubControls.replaceChildren();
 show("githubArea",!!config.github);show("linkCodigo",!!config.github);clearTimeout(codeTimer);
 if(role==="owner"&&config.github)githubControls.append(button("Conectar GitHub",async()=>{
  const {url}=await api("github/start","POST",{projectId:p.id});
  location.assign(url);
 }));
 await refresh();
}
let codeTimer=0;
async function analyseCode(g){
 const p=pid;
 if(!await askUser("Analisar "+g.full_name+"?",{text:${JSON.stringify(CODE_STATEMENT)},ok:"Confirmo, analisar"}))return;
 await api("projects/"+p+"/github","POST",{repositoryId:g.repository_id,authorized:true});if(p!==pid)return;
 msg("Análise iniciada. Costuma levar menos de 2 minutos, e você pode fechar a página.");await loadCode();
}
async function loadCode(ready){
 const p=pid;if(!p||!config.github)return;clearTimeout(codeTimer);
 const d=ready||await api("projects/"+p+"/github");if(p!==pid)return;
 const c=d.code,busyNow=c.analyses.some(live),before=state.code||[];state.code=c.analyses;
 $("codeLeft").textContent=c.perMonth?"Neste mês: "+c.used+" de "+c.perMonth+" análises de código.":"";
 list("connections",d.connections,(li,g)=>{li.append(el("strong",g.full_name));
  if(!c.perMonth)li.append(el("span","A análise de código faz parte dos planos Pro e Agência.","meta"),act("#plano","Ver planos"));
  else if(role!=="viewer"){const b=button("Analisar agora",()=>analyseCode(g));b.disabled=busyNow||!c.available;li.append(b)}
  if(role==="owner")li.append(button("Desconectar",async()=>{if(!await askUser("Desconectar "+g.full_name+"?",{text:"Os resultados continuam aqui. Para tirar o acesso de vez, remova também a Blindora nas configurações do GitHub.",ok:"Desconectar",danger:true}))return;await api("projects/"+p+"/github","DELETE",{repositoryId:g.repository_id});await loadCode()}))});
 list("codeScans",c.analyses,(li,s)=>{
  li.append(el("span",STATE[s.status]||s.status,"tag "+({completed:"ok",failed:"high",rejected:"high",completed_with_errors:"medium"}[s.status]||"info")),el("strong",s.full_name),el("span",when(s.created)+(s.report_id?" · "+(s.findings?plural(s.findings,"alerta","alertas"):"nada encontrado"):""),"meta"));
  if(s.error)li.append(el("span",s.error,"meta"));
  if(s.report_id&&s.findings)li.append(act("#inicio","Ver o que corrigir"))});
 if(busyNow)codeTimer=setTimeout(async()=>{if(p!==pid)return;try{await loadCode()}catch{}},15000);
 const over=c.analyses.find(s=>!live(s)&&before.some(b=>b.id===s.id&&live(b)));
 if(over){await refresh();msg(over.status==="failed"?"A análise não terminou. "+(over.error||""):"Análise de código terminou.",{label:"Ver resultado",href:over.status==="failed"?"#github":"#inicio"},over.status==="failed")}
}
async function loadScans(){
 const p=pid;if(!p)return;clearTimeout(scanTimer);
 const d=await api("projects/"+p+"/scans");if(p!==pid)return;
 const before=new Set(state.scans.filter(live).map(s=>s.id));state.scans=d.scans;state.schedules=d.schedules;
 $("scanHelp").textContent=d.available?"Confere um site seu que já foi confirmado. A rápida leva até 2 minutos e a completa, até 5. Você pode fechar a página.":"A auditoria web ainda não está ligada neste ambiente. Você pode importar relatórios em Mais, Área técnica.";
 $("scanForm").querySelector("button").disabled=!d.available||role==="viewer";
 list("scans",d.scans,(li,s)=>{
  li.append(el("span",STATE[s.status]||s.status,"tag "+({completed:"ok",failed:"high",rejected:"high",completed_with_errors:"medium"}[s.status]||"info")),el("strong",s.url),el("span",when(s.created)+" · "+(s.mode==="active"?"Completa":"Rápida"),"meta"));
  if(s.error)li.append(el("span",s.error,"meta"));
  if(s.report_id)li.append(button("Ver resultado",async()=>{
   const old=li.querySelector(".result");if(old){old.remove();return}
   const r=await api("projects/"+p+"/scans/"+s.id),box=el("div",undefined,"result");
   box.append(el("p",(r.friendly?.headline||"Resultado da auditoria")+" · "+r.findings.length+(r.findings.length===1?" alerta":" alertas")));
   const ul=el("ul");for(const m of r.modules)ul.append(el("li",(TOOL[m.tool]||m.tool)+": "+(STATE[m.status]||m.status)+(TOOL[m.tool]?" ("+m.tool+")":"")));
   const link=el("a","Baixar relatório completo");link.href="/api/saas/projects/"+p+"/scans/"+s.id+".html";box.append(link);
   const extras=missingExtras(r);
   if(extras.length){const more=el("ul");for(const x of extras)more.append(el("li",x));box.append(el("strong","Faltou testar"),more);
    if(role!=="viewer")box.append(button("Incluir na próxima",()=>{$("scanAsset").value=s.asset_id;$("scanMode").value="active";$("scanMode").onchange();$("extrasBox").open=true;$("extrasBox").scrollIntoView({block:"start"})}))}
   box.append(ul);li.append(box);
  }));
 });
 list("schedules",d.schedules,(li,x)=>{const a=[...$("scanAsset").options].find(o=>o.value===x.asset_id);li.textContent=(a?a.textContent:"Site")+" · "+(x.frequency==="daily"?"todo dia":"toda semana")+(x.known?" · com falhas conhecidas":"")+" · próxima: "+when(x.next_run)+(x.last_error?" · "+x.last_error:"")});
 if(d.scans.some(s=>["queued","running"].includes(s.status)))scanTimer=setTimeout(async()=>{if(p!==pid)return;try{await loadScans()}catch{}},20000);
 const over=d.scans.find(s=>before.has(s.id)&&!live(s));
 if(over){await refresh();msg(over.status==="failed"?"A auditoria não terminou. "+(over.error||""):"Auditoria terminou.",{label:"Ver resultado",href:"#inicio"},over.status==="failed")}
 else paint();
}
function renderChat(){
 const box=$("chat");box.replaceChildren();
 for(const m of chat){const li=el("li",m.content,m.role==="user"?"me":"");for(const x of m.proposals||[])li.append(el("br"),button("Iniciar auditoria "+(x.mode==="active"?"completa":"rápida")+" em "+x.locator,async()=>{if(!await askUser("Auditar "+x.locator+"?",{text:"Você confirma que tem autorização do responsável por este site?",ok:"Confirmo, auditar"}))return;await api("projects/"+pid+"/scans","POST",{assetId:x.assetId,mode:x.mode,authorized:true,confirmActive:x.mode==="active"});msg("Auditoria iniciada.");await loadScans()}));box.append(li)}
 box.scrollTop=box.scrollHeight;
 const s=$("suggestions");s.replaceChildren();
 if(!chat.length&&config.assistant&&role!=="viewer"&&pid)for(const t of ["Por onde eu começo?","O que é mais grave hoje?","Resuma a situação para eu mandar ao meu cliente"])s.append(button(t,()=>ask(t)));
}
async function ask(text){
 if(busy||!pid)return;const p=pid;busy=true;$("askButton").disabled=true;
 const mine={role:"user",content:text};chat.push(mine,{role:"wait",content:"Consultando o projeto…"});renderChat();
 try{
  const past=chat.filter(m=>m.role!=="wait").slice(-9).map(m=>({role:m.role,content:m.content.slice(0,m.role==="user"?2000:4000)}));
  const r=await api("projects/"+p+"/assistant","POST",{messages:past});if(p!==pid)return;
  chat=chat.filter(m=>m.role!=="wait");chat.push({role:"assistant",content:r.reply,proposals:r.proposals});$("question").value="";
  $("assistantLeft").textContent=r.remaining+" perguntas restantes hoje";
 }catch(e){if(p===pid)chat=chat.filter(m=>m.role!=="wait"&&m!==mine);throw e}
 finally{busy=false;$("askButton").disabled=!config.assistant||role==="viewer";if(p===pid)renderChat()}
}
async function pay(plan,document){const r=await api("subscription","POST",document?{plan,document}:{plan});$("checkoutDocument").value="";show("checkoutForm",false);const box=$("invoice");box.replaceChildren("O plano é liberado sozinho até 2 minutos depois que o pagamento for confirmado. ");if(r.invoiceUrl){const a=el("a",config.payment==="mercadopago"?"Pagar com Pix ou cartão":"Abrir fatura");a.href=r.invoiceUrl;a.target="_blank";a.rel="noopener noreferrer";box.append(a)}else box.append("A fatura chega no seu e-mail.")}
async function loadPlan(){
 const d=await api("plan"),l=d.limits,u=d.usage;state.limits=l;
 $("planLabel").textContent="Plano: "+l.name;
 $("usage").textContent="Plano "+l.name+(l.until?" até "+new Date(l.until*1000).toLocaleDateString("pt-BR"):"")+(l.price?". Neste mês: "+u.quickThisMonth+" de "+l.quickPerMonth+" rápidas, "+u.fullThisMonth+" de "+l.fullPerMonth+" completas, ":". Auditoria grátis: "+(u.freeUsed>=l.quickPerMonth&&u.nextFree?"próxima em "+new Date(u.nextFree*1000).toLocaleDateString("pt-BR"):"disponível")+". Neste mês: ")+u.domainsThisMonth+" de "+l.domains+" site(s). Hoje: "+u.aiToday+" de "+l.aiPerDay+" perguntas ao assistente.";
 list("plans",config.plans,(li,p)=>{li.classList.toggle("wanted",p.id===wantedPlan);li.append(el("strong",p.name),el("span",p.price?p.price.toLocaleString("pt-BR",{style:"currency",currency:"BRL"})+" por mês":"Sem custo","meta"),el("span",p.domains+" site(s) · "+p.quickPerMonth+(p.quickPerMonth===1?" auditoria rápida":" auditorias rápidas")+" por mês","meta"),el("span",p.fullPerMonth?p.fullPerMonth+" auditorias completas por mês":"Sem testes ativos","meta"),...(config.github&&p.codePerMonth?[el("span",p.codePerMonth+" análises de código por mês","meta")]:[]),el("span",p.schedule==="daily"?"Automática todo dia em até "+p.dailySites+" sites e toda semana nos outros":p.schedule?"Automática toda semana, sem gastar as do mês":"Sem auditoria automática","meta"),el("span",p.aiPerDay+" perguntas ao assistente por dia","meta"));
  const monthly=config.payment==="mercadopago";
  if(p.id===l.id)li.append(el("span","Seu plano","tag ok"));
  if(p.price&&config.checkout&&role==="owner"&&(p.id!==l.id||monthly))li.append(button(!monthly?"Assinar "+p.name:p.id===l.id?"Pagar mais 1 mês":"Contratar "+p.name,()=>{if(monthly)return run(()=>pay(p.id))();chosenPlan=p.id;show("checkoutForm",true);$("checkoutDocument").focus()}))});
 show("cancelPlan",!!l.until&&role==="owner"&&config.payment==="asaas");
}
async function finishGithub(){
 const state=oauthQuery.get("state"),code=oauthQuery.get("code");
 if(!state)return;
 if(!code)throw Error("A autorização no GitHub não foi concluída.");
 const result=await api("github/finish","POST",{state,code});
 const project=await api("projects/"+result.projectId);
 await openProject(project,"github");
 explainGithub(result.repositories.length,result.installUrl);
 if(!result.repositories.length){
  return;
 }
 listGithubChoices(result.repositories,state,project.id);
}
/** GitHub only lists the repositories where Blindora is installed, so the way to add another is always there. */
function explainGithub(count,installUrl){
 const box=el("div",undefined,"recado");box.append(el("strong",count?"Falta um passo: escolha o repositório":"Falta instalar a Blindora no GitHub"),el("div",count?"O GitHub já autorizou. Toque em Conectar no repositório que você quer. Esta lista vale por 10 minutos.":"O GitHub autorizou, mas a Blindora ainda não está em nenhum repositório. Instale, escolha os repositórios e depois toque em Conectar GitHub de novo."));
 if(installUrl){const link=act(installUrl,count?"Não achou? Liberar outro repositório":"Instalar a Blindora no GitHub",count?"":"main");link.target="_blank";link.rel="noopener noreferrer";box.append(link);if(count)box.append(el("small","Depois de liberar, volte e toque em Conectar GitHub de novo."))}
 githubControls.append(box);
}
function listGithubChoices(repositories,state,projectId){
 for(const repo of repositories){
  const item=document.createElement("li");item.textContent=repo.name;
  item.append(button("Conectar",async()=>{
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
 $("rodape").before(section);
 const back=document.createElement("a");
 back.href="/";back.textContent="Voltar ao painel";
 githubControls.append(back);
 const code=oauthQuery.get("code");
 if(!code)throw Error("A autorização no GitHub não foi concluída.");
 const sessionResponse=await fetch("/api/session",{cache:"no-store"});
 const session=await sessionResponse.json();
 if(!session.authenticated)throw Error("Entre novamente no painel e clique em Conectar GitHub.");
 const result=await api("github/admin/finish","POST",{state,code},session.csrf);
 explainGithub(result.repositories.length,result.installUrl);
 if(!result.repositories.length){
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
async function loadEmail(){const d=state.email=await api("email/preferences");$("emailState").textContent=d.verified?"E-mail confirmado":d.enabled?"Falta confirmar seu e-mail. Sem isso, você não recupera a senha sozinho nem recebe avisos.":"O envio de e-mail não está ligado neste ambiente";show("verifyEmail",d.enabled&&!d.verified);$("emailAlerts").checked=d.alerts;$("saveEmailAlerts").disabled=!d.verified}
function billLabel(b){return b.description+" · "+(b.amount_cents/100).toLocaleString("pt-BR",{style:"currency",currency:"BRL"})+" · "+b.due.split("-").reverse().join("/")+" · "+({pending:"Pendente",paid:"Pago",cancelled:"Cancelado"}[b.status]||b.status)}
async function loadBills(){state.bills=await api("billing");list("myBills",state.bills,(li,b)=>{li.textContent=billLabel(b);if(b.status==="pending"&&b.payment_url){const link=document.createElement("a");link.href=b.payment_url;link.rel="noopener noreferrer";link.target="_blank";link.textContent=" Abrir pagamento externo";li.append(link)}})}
async function loadAdminBills(){const w=chosenCustomer();list("adminBills",await api("admin/billing?workspaceId="+encodeURIComponent(w),"GET",undefined,adminCsrf),(li,b)=>{li.append(el("span",billLabel(b),"meta"));if(b.status==="pending")for(const [status,label] of [["paid","Confirmar pagamento"],["cancelled","Cancelar"]])li.append(button(label,async()=>{if(!await askUser(label+"?",{ok:label}))return;await api("admin/billing","PATCH",{workspaceId:w,id:b.id,status},adminCsrf);await loadAdminBills()}))})}
let customers=[];
function chosenCustomer(){const id=$("planWorkspace").value;if(!id)throw Error("Escolha o cliente");return id}
function options(id,rows,empty){const n=$(id),old=n.value;n.replaceChildren(new Option(empty,""),...rows.map(([value,label])=>new Option(label,value)));n.value=rows.some(x=>x[0]===old)?old:""}
function customerProjects(){const w=customers.find(x=>x.id===$("workspaceId").value);options("connectProjectId",(w?w.project_list:[]).map(p=>[p.id,p.name]),w&&!w.project_list.length?"Este cliente ainda não tem projeto":"Escolha o projeto")}
async function pickCustomer(id){
 $("planWorkspace").value=$("workspaceId").value=id;customerProjects();$("adminBills").replaceChildren();
 const w=customers.find(x=>x.id===id);if(w){$("planChoice").value=w.plan;await loadAdminBills()}
}
async function loadOrganizations(){const rows=customers=await api("admin/organizations","GET",undefined,adminCsrf);list("organizationList",rows,(li,w)=>{li.append(el("strong",w.name),el("span",w.email||"sem responsável","meta"),el("span",(PLAN[w.plan]||w.plan)+" · "+plural(w.members,"usuário","usuários")+" · "+plural(w.projects,"projeto","projetos"),"meta"));li.append(button("Plano e cobranças",async()=>{$("contaAdmin").open=true;$("contaAdmin").scrollIntoView();await pickCustomer(w.id)}))});
 for(const id of ["planWorkspace","workspaceId"])options(id,rows.map(w=>[w.id,w.name+(w.email?" · "+w.email:"")]),"Escolha o cliente");customerProjects()}
$("planWorkspace").onchange=run(()=>pickCustomer($("planWorkspace").value));$("workspaceId").onchange=customerProjects;
async function loadOverview(){const [d,plan]=await Promise.all([api("overview"),api("plan")]);$("planLabel").textContent="Plano: "+(PLAN[plan.plan]||plan.plan)+" · "+plan.description;list("overviewStats",[["Projetos",d.projects],["Ativos",d.assets],["Incidentes em aberto",d.openIncidents],["Críticos em aberto",d.criticalIncidents],["Achados em aberto",d.openFindings],["Coletores cadastrados ativos",d.agents],["Coletores com envio na última hora",d.recentAgents],["Eventos recebidos em 24h",d.events24h],["Notificações não lidas",d.unread],...d.bySeverity.map(s=>["Incidentes de gravidade "+(LEVEL[s.severity]||s.severity).toLowerCase(),s.count])],(li,r)=>{li.textContent=r[0]+": "+r[1]});$("overviewNote").textContent=d.note;state.overview=d;paint()}
function renderIncidents(){const p=pid,filter=$("incidentFilter").value;list("incidents",incidentData.filter(i=>filter==="all"||(filter==="unread"?i.unread:i.status===filter)),(li,i)=>{if(i.unread)li.append(el("span","Novo","tag ok"));li.append(level(i.severity),el("strong",i.summary),el("span",i.source+" · "+i.occurrences+" ocorrência(s) · "+(STATE[i.status]||i.status),"meta"));const recommendation=document.createElement("p");recommendation.textContent=i.recommendation;li.append(recommendation,button("Histórico",async()=>{const rows=await api("projects/"+p+"/incidents/"+i.id);if(pid===p)list("incidentHistory",rows,(node,row)=>{node.textContent=new Date(row.created*1000).toLocaleString("pt-BR")+" · "+(STATE[row.status]||row.status)})}));if(role!=="viewer"){if(i.unread)li.append(button("Marcar como lido",async()=>{await api("projects/"+p+"/incidents","PATCH",{id:i.id,action:"read"});await loadIncidents();await loadOverview()}));for(const [status,label] of [["open","Reabrir"],["reviewing","Em revisão"],["closed","Encerrar"]])if(status!==i.status)li.append(button(label,async()=>{await api("projects/"+p+"/incidents","PATCH",{id:i.id,status});await loadIncidents();await loadOverview()}))}})}
async function loadIncidents(){const p=pid;if(!p)return;const d=await api("projects/"+p+"/incidents");if(p!==pid)return;incidentData=d.incidents;$("incidentUnread").textContent=plural(d.unread,"notificação não lida","notificações não lidas");$("incidentHistory").replaceChildren();renderIncidents();paint()}
function findingRow(li,f,p){li.append(level(f.severity),el("strong",helpFor(f).title),el("span",f.title,"meta"),el("span",(f.package?f.package+(f.installed?" "+f.installed:"")+" · ":"")+f.location+(f.line?", linha "+f.line:"")+" · "+f.rule_id+" · "+f.tool,"meta"));if(f.fixed)li.append(el("span","Correção disponível na versão "+f.fixed,"fix"));li.append(el("span",(STATE[f.status]||f.status)+" · "+f.occurrences+" ocorrência(s)","meta"));if(config.assistant&&role!=="viewer")li.append(button("Explicar com IA",async()=>{location.hash="#ajuda";await ask("Explique este achado e como corrigir: "+f.title.slice(0,150)+" (id "+f.id.slice(0,16)+")")}));const s=document.createElement("select");s.setAttribute("aria-label","Estado do achado");for(const [v,t] of [["open","Aberto"],["reviewing","Em revisão"],["accepted_risk","Risco aceito"],["resolved_manual","Resolvido manualmente"]]){const o=document.createElement("option");o.value=v;o.textContent=t;s.append(o)}s.value=f.status;li.append(s,button("Detalhes",async()=>{const d=await api("projects/"+p+"/findings/"+f.id);msg("Visto em "+d.observations.length+(d.observations.length===1?" análise":" análises")+" · Mudanças de estado: "+d.history.length+" · Responsável: "+(members.find(m=>m.id===d.assignment?.user_id)?.email||"Não atribuído"))}));if(role!=="viewer"){const assignee=document.createElement("select");assignee.setAttribute("aria-label","Responsável");assignee.append(new Option("Manter responsável",""),new Option("Sem responsável","none"));for(const m of members)assignee.append(new Option(m.email,m.id));li.append(assignee,button("Salvar",async()=>{const data={status:s.value};if(assignee.value)data.assigneeId=assignee.value==="none"?null:assignee.value;await api("projects/"+p+"/findings/"+f.id,"PATCH",data);await refresh()}))}}
async function refresh(){
 const p=pid;if(!p)return;const [assets,findings,github,reports,security]=await Promise.all([api("projects/"+p+"/assets"),api("projects/"+p+"/findings"),api("projects/"+p+"/github"),api("projects/"+p+"/reports"),api("projects/"+p+"/security")]);if(p!==pid)return;
 await loadIncidents();if(p!==pid)return;
 if(github.code)await loadCode(github);if(p!==pid)return;
 list("events",github.events,(li,g)=>{li.textContent=g.kind+" · "+g.ref+" · "+g.commit_sha.slice(0,12)});
 list("securityAgents",security.agents,(li,a)=>{li.append(el("strong",a.name),el("span",a.source+" · "+(a.revoked?"Revogado":a.expires*1000<Date.now()?"Expirado":a.last_seen?"Último envio: "+new Date(a.last_seen*1000).toLocaleString("pt-BR"):"Aguardando primeiro envio"),"meta"));if(role==="owner"&&!a.revoked)li.append(button("Revogar",async()=>{if(!await askUser("Revogar este coletor?",{text:"Ele para de enviar eventos na hora.",ok:"Revogar",danger:true}))return;await api("projects/"+p+"/security","DELETE",{id:a.id});await refresh()}))});
 list("securityEvents",security.events,(li,e)=>{li.textContent=new Date(e.observed*1000).toLocaleString("pt-BR")+" · "+e.source+" · "+(LEVEL[e.severity]||e.severity)+" · "+e.summary});
 for(const field of ["compareBefore","compareAfter"]){const select=$(field);select.replaceChildren(new Option("Selecione",""));for(const r of reports.filter(r=>r.asset_id))select.append(new Option(new Date(r.created*1000).toLocaleString("pt-BR")+" · "+(r.commit_sha||r.id).slice(0,12),r.id))}
  list("reports",reports,(li,r)=>{li.textContent=when(r.created)+" · "+(r.commit_sha?r.commit_sha.slice(0,12):"Sem commit")+" · "+(r.provenance==="github_event"?"GitHub":"Enviado")+" · "+r.modules.map(m=>m.tool+": "+(STATE[m.status]||m.status)).join(", ")});
 const chosen=Object.fromEntries(["authAsset","scanAsset","scheduleAsset","activeAsset","reportAsset"].map(x=>[x,$(x).value]));
 for(const [field,items] of [["authAsset",assets.filter(a=>a.kind==="web")],["scanAsset",assets.filter(a=>a.kind==="web")],["scheduleAsset",assets.filter(a=>a.kind==="web")],["activeAsset",assets.filter(a=>a.kind==="web"&&a.verified_at&&a.active_status!=="approved")],["reportAsset",assets]]){const select=$(field);select.replaceChildren(new Option("Selecionar", ""));for(const a of items)select.append(new Option(a.locator,a.id));const first=field==="authAsset"?items.find(a=>!a.verified_at):field==="reportAsset"?null:items.find(a=>a.verified_at);select.value=items.some(a=>a.id===chosen[field])?chosen[field]:first?.id||(field!=="reportAsset"&&items.length===1?items[0].id:"");}
 list("assets",assets,(li,a)=>{li.append(el("strong",a.locator),el("span",KIND[a.kind]+" · "+ENV[a.environment],"meta"));if(a.kind==="web")li.append(el("span",a.verified_at?"Site confirmado":"Falta confirmar que é seu","tag "+(a.verified_at?"ok":"medium")));if(a.kind==="web"&&!a.verified_at&&role!=="viewer")li.append(el("br"),button(a.challenge?"Ver meu código":"Confirmar que é meu",()=>{$("authAsset").value=a.id;showDomain();$("confirmar").scrollIntoView({behavior:"smooth"})}));const active={pending:["Testes ativos em análise","medium"],approved:["Testes ativos liberados","ok"],refused:["Testes ativos recusados"+(a.decision_note?": "+a.decision_note:""),"high"]}[a.active_status];if(active)li.append(el("span",active[0],"tag "+active[1]))});
 list("findings",findings,(li,f)=>findingRow(li,f,p));
 state={...state,assets,findings,reports,loaded:true};
 showDomain();
 await loadScans();
}
/* ---- Block of plates and screens ---- */
const keep={get:k=>{try{return localStorage.getItem("blindora-"+k)}catch{return null}},set:(k,v)=>{try{localStorage.setItem("blindora-"+k,v)}catch{}}};
const live=s=>["queued","running"].includes(s.status),day=t=>new Date(t*1000).toLocaleDateString("pt-BR"),hostOf=x=>{try{return new URL(x).hostname}catch{return ""}},plural=(n,one,many)=>n+" "+(n===1?one:many);
const RANK={critical:0,high:0,medium:1,low:2,warning:3,info:4},PRIORITY={alta:0,media:1,baixa:2,revisar:3,informativo:4},RANKS=["Corrija primeiro","Resolva quando puder","Resolva quando puder","Precisa de confirmação","Só para você saber"],DONE=["ok","warning","completed"];
let slots=[],focusKey="";
/** Same identity the report uses, so one problem seen on many pages is one plate. */
function keyOf(f){
 if(f.tool==="zap"){const m=(f.rule_id+" "+f.title).match(/[0-9]{5}/);if(m)return "zap_"+m[0]}
 if(f.tool==="testssl"&&["TLS1","TLS1_1"].includes(f.rule_id))return "tls_legacy";
 return f.tool+"_"+(f.package?"pacote_"+f.package:f.rule_id);
}
/** What to tell the owner about a finding: its own text, the component that needs an update, or the subject. */
function helpFor(f){
 const own=GUIDE[keyOf(f)];if(own)return own;
 if(f.package)return {title:"O componente "+f.package+" tem uma falha conhecida",plain:"A falha é pública, e existem robôs que procuram sistemas que ainda não atualizaram. Quase sempre a solução é atualizar.",who:"Quem cuida do sistema"};
 return subjectOf(f,SUBJECTS);
}
const assetOf=host=>state.assets.find(a=>a.kind==="web"&&hostOf(a.locator)===host);
/** A later analysis of the same place ran this tool and did not raise the finding again. */
function goneLater(f){const host=hostOf(f.location),asset=host&&assetOf(host);
 // A file name does not say which repository it came from, so with more than one nothing is given as fixed.
 if(!host&&new Set(state.reports.filter(r=>r.modules.some(m=>m.tool===f.tool)).map(r=>r.asset_id)).size>1)return false;
 return state.reports.some(r=>r.created>f.last_seen&&(!host||asset&&r.asset_id===asset.id)&&r.modules.some(m=>m.tool===f.tool&&DONE.includes(m.status)))}
function problems(){
 const groups=new Map();
 for(const f of state.findings){const key=keyOf(f),g=GUIDE[key];let x=groups.get(key);
  if(!x)groups.set(key,x={key,guide:g,help:helpFor(f),title:helpFor(f).title,rank:g?PRIORITY[g.priority]:RANK[f.severity]??3,items:[]});
  x.items.push(f);x.rank=Math.min(x.rank,RANK[f.severity]===0?0:g?x.rank:RANK[f.severity]??3)}
 for(const x of groups.values()){const has=s=>x.items.some(f=>f.status===s);x.status=has("open")?"open":has("reviewing")?"reviewing":has("accepted_risk")?"accepted_risk":"resolved_manual";x.gone=x.items.every(goneLater)}
 const known=Object.keys(GUIDE),top=x=>Math.min(...x.items.map(f=>({critical:0,high:1})[f.severity]??2)),at=x=>x.guide?known.indexOf(x.key):99;
 const all=[...groups.values()].sort((a,b)=>a.rank-b.rank||top(a)-top(b)||at(a)-at(b)||a.title.localeCompare(b.title,"pt-BR")||a.key.localeCompare(b.key));
 // Different alerts can share a subject: number them, so two lines never look like the same problem.
 const total={},n={};for(const x of all)total[x.title]=(total[x.title]||0)+1;
 for(const x of all){const t=x.title;if(total[t]>1){n[t]=(n[t]||0)+1;x.title=t+" ("+n[t]+" de "+total[t]+")"}}
 return all;
}
const isOpen=x=>x.rank<4&&["open","reviewing"].includes(x.status);
const checked=tool=>state.reports.some(r=>r.modules.some(m=>m.tool===tool&&DONE.includes(m.status)));
function plate(key,all){
 if(!document.body.classList.contains("dentro"))return "";
 const x=all.find(g=>g.key===key);
 if(x&&isOpen(x))return "fora";if(x?.status==="accepted_risk")return "aceita";if(x?.status==="resolved_manual"&&!x.gone)return "espera";
 return x||checked(GUIDE[key]?.tool)?"":"vazia";
}
function paintBlock(all){
 const open=all.filter(isOpen).map(x=>x.key),order=[1,3,4,0,2,5],dir=[-1,1,-1,-1,1,1];
 // Positions stay put while a problem changes state, so the plate slides instead of jumping.
 if(slots.length!==6||open.slice(0,6).some(k=>!slots.includes(k))){const keys=[...new Set([...open.slice(0,6),...PLATES])].slice(0,6);slots=[];order.forEach((pos,i)=>{slots[pos]=keys[i]})}
 const view=document.body.dataset.tela;
 document.querySelectorAll(".placa").forEach(n=>{const i=Number(n.dataset.i),key=slots[i],s=plate(key,all),me=view==="problema"&&key===focusKey,out=s==="fora"||s==="aceita"?me?74:58:0;
  n.className="placa "+s+(view==="problema"&&slots.includes(focusKey)&&!me?" apagada":me?" eu":"");n.style.setProperty("--x",out*dir[i]+"px");n.style.setProperty("--y",i*40+out*.516+"px");n.style.setProperty("--pin",["var(--red)","#9a5300"][all.find(g=>g.key===key)?.rank]||"#56687b");n.querySelector(".i").setAttribute("d",iconOf(key,ICONS))});
 $("bloco").classList.toggle("auditando",state.scans.some(live));
}
const WEIGHT=["alta","media","baixa","revisar","info"];
const line=(href,title,note,rank)=>{const a=el("a",undefined,"linha "+(WEIGHT[rank]||""));a.href=href;a.append(el("span",title),el("span",note));return a};
const wide=(href,title,note)=>{const a=el("a",undefined,"linha grande");a.href=href;a.append(el("strong",title),el("span",note));return a};
const act=(href,label,cls)=>{const a=el("a",label,"botao "+(cls||""));a.href=href;return a};
const problemHref=x=>"#problema/"+encodeURIComponent(x.key);
/** The words rise into place, as on the sales page, only when the sentence changes. */
function headline(text){
 const box=$("frase");if(box.dataset.text===text)return;box.dataset.text=text;box.replaceChildren();
 const cut=text.indexOf("fora do lugar"),parts=cut<0?[[text,box]]:[[text.slice(0,cut).trim(),box],[text.slice(cut),el("em")]];let i=0;
 for(const [words,to] of parts){if(to!==box)box.append(" ",to);words.split(" ").forEach((w,n)=>{const a=el("span",undefined,"w"),b=el("span",w);b.style.setProperty("--i",i++);a.append(b);if(n)to.append(" ");to.append(a)})}
}
function paintHome(all){
 const box=$("agora"),open=all.filter(isOpen),web=state.assets.filter(a=>a.kind==="web"),running=state.scans.find(live),last=state.scans.find(s=>s.report_id),seen=state.reports.length||state.findings.length,known=open.every(x=>x.guide);
 let number="",title="";box.replaceChildren();show("quickForm",false);
 const say=(top,head,text,rank)=>{if(top)box.append(el("p",top,"chamada "+(WEIGHT[rank]||"")));box.append(el("h2",head));if(text)box.append(el("p",text))};
 if(!state.ready){title="Abrindo o seu painel";box.append(el("p","Carregando"))}
 else if(!state.assets.length&&!seen){title="Seu site, placa por placa";if(role==="viewer")say("","Nenhum site por aqui ainda","Quando o responsável pela conta adicionar um site, ele aparece nesta tela.");else show("quickForm",true)}
 else{
  if(running){title="Auditoria em andamento";say("","Conferindo placa por placa",hostOf(running.url)+" · leva até "+(running.mode==="active"?5:2)+" minutos. Pode fechar esta tela: o resultado fica guardado aqui.");box.append(el("p",running.mode==="active"?"Esta auditoria faz testes ativos, com tentativas de ataque controladas.":"Esta auditoria só observa. Não tenta invadir nem muda nada no site."))}
  else if(!seen){title="Falta a primeira auditoria";const ready=web.some(a=>a.verified_at),code=web.some(a=>a.challenge);
   if(!web.length)say("","Nenhum site neste projeto","Você cadastrou só repositórios. Adicione um site ou importe um relatório em Área técnica.");
   else if(ready)say("","Seu site está pronto para ser conferido","A primeira auditoria mostra quais proteções faltam e como corrigir.");
   else if(code&&web.some(a=>a.challenge&&keep.get("cuida-"+a.id)==="outra"))say("","Já avisaram que está pronto?","Quando quem cuida do site criar o registro, confira aqui e a auditoria é liberada.");
   else if(code)say("","Já colocou o código?","Seu código está guardado. Assim que o registro aparecer, a auditoria é liberada.");
   else say("","Confirme que o site é seu","É uma etapa única, no lugar onde você comprou o domínio. Sem ela, ninguém audita o seu site.");
   if(role!=="viewer")box.append(act(ready?"#auditar":"#sites",!web.length?"Adicionar site":ready?"Fazer a primeira auditoria":code?"Ver meu código":"Confirmar site","hot"))}
  if(open.length&&(seen||running)){number=open.length;title=known?plural(open.length,"proteção fora do lugar","proteções fora do lugar").replace(/^[0-9]+ /,""):open.length===1?"ponto fora do lugar":"pontos fora do lugar";
   const first=open[0],rest=open.slice(1);if(running)box.append(el("h3","Da última auditoria"));
   say("Comece por esta",first.title,first.help.who+" resolve. A mensagem já está pronta.",first.rank);
   box.append(act(problemHref(first),"Ver como corrigir","hot"));
   let label="";for(const [i,x] of rest.entries()){
    if(i===12){const more=rest.slice(12);const b=button("Ver mais "+more.length,()=>{b.replaceWith(...more.map(y=>line(problemHref(y),y.title,RANKS[y.rank],y.rank)))});box.append(b);break}
    if(RANKS[x.rank]!==label){label=RANKS[x.rank];box.append(el("h3",label,"grupo"))}
    box.append(line(problemHref(x),x.title,x.gone?"Não apareceu na última auditoria":x.status==="reviewing"?"Resolvendo":"Não resolvido",x.rank))}
  }else if(seen&&!running){const wait=all.some(x=>x.rank<4&&x.status==="resolved_manual"&&!x.gone);number="";title=wait?"Falta confirmar":"Nenhuma placa fora do lugar";
   say("",wait?"Você marcou as correções":"O que conferimos está no lugar",wait?"Faça uma nova auditoria. Se algum problema continuar, ele volta para esta lista.":"Nenhuma auditoria encontra tudo. Repita de tempos em tempos.");if(role!=="viewer"&&web.length)box.append(act("#auditar","Auditar de novo","hot"))}
  if(last?.status==="completed_with_errors"&&!running)box.append(el("p","A última auditoria terminou, mas parte da conferência não rodou. O que falta não conta como aprovado."));
  const other=all.filter(x=>!isOpen(x));
  if(other.length){const d=el("details");d.append(el("summary","Corrigidos, aceitos e informações ("+other.length+")"),...other.map(x=>line(problemHref(x),x.title,x.rank===4?RANKS[4]:x.status==="accepted_risk"?"Risco aceito":x.gone?"Corrigido e confirmado":"Corrigido, falta confirmar")));box.append(d)}
  if(last){const p=el("p","Última auditoria: "+hostOf(last.url)+", "+when(last.updated)+". "),a=el("a","Baixar relatório completo");a.href="/api/saas/projects/"+pid+"/scans/"+last.id+".html";p.append(a);box.append(p)}
 }
 $("numero").textContent=number>999?"999+":number;$("numero").classList.toggle("longo",number>99);headline(title);
}
function paintProblem(all){
 const x=all.find(g=>g.key===focusKey),box=$("problema");box.replaceChildren();if(!state.loaded){box.append(el("p","Carregando"));return}
 if(!x){box.append(el("h1","Este problema não está mais na lista"),act("#inicio","Voltar ao início","main"));return}
 const g=x.guide,h=x.help,f=x.items[0],site=hostOf(f.location)||f.location,original=f.title+(f.title.includes(f.rule_id)?"":" ["+f.rule_id+"]");
 if(isOpen(x))box.append(el("p",RANKS[x.rank],"chamada "+WEIGHT[x.rank]));
 box.append(el("h1",x.title),el("p",site,"onde"));
 const risk=el("div",undefined,"risco");risk.append(el("h2",x.rank===4?"O que é":"O que pode acontecer"),el("p",h.plain));
 if(x.rank<4)risk.append(el("p","Este é um alerta automático. Ele não significa que alguém invadiu o site.","calma"));box.append(risk);
 const uniq=k=>[...new Set(x.items.map(i=>i[k]).filter(Boolean))],fixes=uniq("fixed"),rules=uniq("rule_id");
 const text=g?g.message.replace("{site}",site):f.package&&fixes.length?"Olá! Podem atualizar "+f.package+(f.installed?" da versão "+f.installed:"")+" para "+(fixes.length===1?fixes[0]:"uma versão que inclua estas correções: "+fixes.join("; "))+"? A versão atual tem falha conhecida ("+rules.slice(0,3).join(", ")+(rules.length>3?" e mais "+(rules.length-3):"")+")."
  :"Olá! A auditoria apontou: "+original+", em "+f.location+(f.line?", linha "+f.line:"")+". "+(h.ask||"Podem conferir?");
 if(text){const card=el("div",undefined,"recado"),send=act("https://wa.me/?text="+encodeURIComponent(text),"Enviar pelo WhatsApp","main"),b=button("Copiar mensagem",()=>copy(text,b));send.target="_blank";send.rel="noopener noreferrer";
  card.append(el("h2",h.who+" resolve"),el("p","A mensagem está pronta. É só escolher o contato.","dica"),el("p",text,"texto"),send,b);box.append(card)}
 if(x.rank<4){
  const notes={open:x.gone?"Não apareceu na última auditoria. Se foi corrigido, marque aqui.":"Quando avisarem que está pronto, marque aqui. A próxima auditoria confirma.",reviewing:"Marcado como em andamento. Quando ficar pronto, marque aqui.",resolved_manual:x.gone?"Corrigido. A última auditoria não encontrou mais.":"Marcado como corrigido. A próxima auditoria confirma e, se o problema continuar, ele volta para a lista.",accepted_risk:"Você decidiu deixar assim. Continua no relatório."},names=[["open","Não resolvi"],["reviewing","Resolvendo"],["resolved_manual","Corrigido"],["accepted_risk","Deixar assim"]];
  const reader=role==="viewer",note=el("p",reader&&isOpen(x)?names.find(n=>n[0]===x.status)[1].replace("Não resolvi","Ainda não resolvido")+". Quem pode mudar é o responsável pela conta.":notes[x.status]);note.setAttribute("role","status");
  box.append(el("h3",reader?"Situação":{open:"Já resolveu?",reviewing:"Já resolveu?",resolved_manual:"Corrigido",accepted_risk:"Deixado assim"}[x.status]),note);
  if(role!=="viewer"){
   if(isOpen(x)){const done=button("Já foi corrigido",()=>mark(x,"resolved_manual"));done.className="feito";box.append(done)}
   const more=el("details"),seg=el("div",undefined,"escolha");for(const [v,t] of names){const b=button(t,()=>mark(x,v));b.setAttribute("aria-pressed",String(v===x.status));seg.append(b)}
   more.append(el("summary",isOpen(x)?"Outras opções":"Mudar a situação"),seg);box.append(more);
  }
 }
 const d=el("details"),ul=el("ul");d.append(el("summary","Detalhes para o técnico ("+plural(x.items.length,"registro","registros")+")"));
 const raw=el("div",undefined,"raw");raw.append(el("p","A ferramenta diz"),el("code",original));d.append(raw);
 if(g)d.append(el("p","No relatório: "+g.report+"."),el("p",g.what+" "+g.risk),el("h4","Como corrigir"),el("p",g.fix));
 for(const item of x.items){const li=el("li");findingRow(li,item,pid);li.append(el("span","Visto pela primeira vez em "+when(item.first_seen)+", pela última em "+when(item.last_seen),"meta"));ul.append(li)}
 d.append(ul);box.append(d);
}
async function mark(x,status){
 const p=pid,todo=x.items.filter(f=>f.status!==status);if(!todo.length)return;
 if(todo.length>1&&!await askUser("Marcar "+todo.length+" registros?",{text:"Este problema apareceu em mais de um lugar. A mudança vale para todos.",ok:"Marcar todos"}))return;
 for(const f of todo)await api("projects/"+p+"/findings/"+f.id,"PATCH",{status});
 if(p!==pid)return;
 // Back to the top first, so the person sees the plate slide into place.
 if(status==="resolved_manual"&&document.body.dataset.tela==="problema"){location.hash="#inicio";await new Promise(r=>setTimeout(r,450));if(p!==pid)return}
 for(const f of todo)f.status=status;paint();await new Promise(r=>setTimeout(r,700));
 await Promise.all([refresh(),loadOverview()]);
}
/** Built from what is still pending: an item leaves the list when it is solved, not when it is read. */
function notices(){
 const need=[],past=[],o=state.overview,add=(title,text,href,label,ext)=>need.push({title,text,href,label,ext});
 for(const a of state.assets.filter(a=>a.kind==="web")){const h=hostOf(a.locator);
  if(!a.verified_at)add("Confirme que "+h+" é seu",a.challenge?"Seu código está guardado. Coloque no site ou no domínio e confira.":"Sem isso não dá para auditar este site.","#sites",a.challenge?"Ver meu código":"Confirmar site");
  if(a.active_status==="refused")add("Testes ativos recusados em "+h,a.decision_note||"Fale com o atendimento para entender o motivo.","#sites","Ver o site");
  const s=state.scans.find(s=>s.asset_id===a.id);
  if(s&&["failed","rejected"].includes(s.status))add("A auditoria de "+h+(s.status==="failed"?" não terminou":" não começou"),s.error||"Tente de novo em alguns minutos.","#auditar","Tentar de novo");
  const x=state.schedules.find(s=>s.asset_id===a.id);if(x?.last_error)add((x.last_error.startsWith("Falhas conhecidas")?"A auditoria automática de "+h+" rodou incompleta":"A auditoria automática de "+h+" não rodou"),x.last_error,"#automatica","Ver auditoria automática")}
 if(o?.criticalIncidents)add(plural(o.criticalIncidents,"incidente crítico em aberto","incidentes críticos em aberto"),"Um coletor enviou um sinal grave. Confira se é real antes de responder.","#incidentes","Ver incidentes");
 for(const b of state.bills.filter(b=>b.status==="pending"))add("Cobrança em aberto: "+b.description,(b.amount_cents/100).toLocaleString("pt-BR",{style:"currency",currency:"BRL"})+", vence em "+b.due.split("-").reverse().join("/"),b.payment_url||"#plano",b.payment_url?"Pagar":"Ver cobrança",!!b.payment_url);
 if(state.limits?.until&&state.limits.until*1000-Date.now()<5*864e5)add("Seu plano "+state.limits.name+" vence em "+day(state.limits.until),"Depois disso a conta volta ao plano grátis.","#plano","Renovar");
 if(state.email?.enabled&&!state.email.verified)add("Confirme o seu e-mail","É por ele que você recupera a senha e recebe avisos.","#conta","Confirmar e-mail");
 for(const s of state.scans.slice(0,15))past.push([s.report_id?"#inicio":"#auditar",live(s)?"Auditoria em andamento em "+hostOf(s.url):s.status==="completed"?"Auditoria de "+hostOf(s.url)+" terminou":"Auditoria de "+hostOf(s.url)+": "+(STATE[s.status]||s.status).toLowerCase(),when(s.updated||s.created)]);
 for(const a of state.assets.filter(a=>a.active_status==="pending"))past.unshift(["#sites","Testes ativos em análise em "+hostOf(a.locator),"Avisamos aqui quando houver resposta."]);
 return {need,past};
}
function paintNotices(){
 const {need,past}=notices(),box=$("precisa"),old=$("historico");box.replaceChildren();old.replaceChildren();
 need.forEach((n,i)=>{const a=act(n.href,n.label);if(n.ext){a.target="_blank";a.rel="noopener noreferrer"}
  if(!i){const c=el("div",undefined,"urgente");c.append(el("h2",n.title),el("p",n.text),a);box.append(c)}else{const r=wide(n.href,n.title,n.text);if(n.ext){r.target="_blank";r.rel="noopener noreferrer"}box.append(r)}});
 if(!need.length)box.append(el("p","Nada precisa de você agora."));
 for(const p of past)old.append(wide(...p));if(!past.length)old.append(el("p","As auditorias aparecem aqui."));
 $("avisosN").textContent=need.length||"";$("avisoInicio").replaceChildren(...(need.length?[line("#avisos",plural(need.length,"aviso precisa de você","avisos precisam de você"),"Ver")]:[]));
}
function paint(){const all=problems();paintBlock(all);paintHome(all);if(document.body.dataset.tela==="problema")paintProblem(all);paintNotices()}
const HERO={inicio:"sim",problema:"menor"},TAB={problema:"inicio",incidentes:"avisos"};
// The owner reaches the customers with the owner session alone: no customer account, no second login.
let ownerView=false;
async function ownerSession(){try{const d=await (await fetch("/api/session",{cache:"no-store"})).json();if(d.authenticated)adminCsrf=d.csrf}catch{}return !!adminCsrf}
async function openOwner(){
 ownerView=true;show("login",false);document.body.dataset.hero="nao";document.body.classList.add("adm");$("frase").textContent="Painel do dono";document.querySelector("#marca a").href="/";
 if(!await ownerSession()){const a=$("linkDono");a.href="/";a.querySelector("strong").textContent="Sua sessão de dono terminou";a.querySelector("span").textContent="Entrar no painel do dono";show("linkDono",true);return}
 show("provision",true);await Promise.all([loadOrganizations(),loadTrust()]);
}
function screen(){
 if(!document.body.classList.contains("dentro")){if((location.hash==="#admin")!==ownerView)location.reload();return}
 const [name,arg]=location.hash.slice(1).split("/"),id=name==="incidentes"?"avisos":name,ok=!!document.querySelector('[data-tela="'+(/^[a-z]+$/.test(id)?id:"")+'"]'),view=ok&&(id!=="problema"||arg)&&(id!=="admin"||adminCsrf)?id:"inicio",changed=document.body.dataset.tela!==view;
 try{focusKey=view==="problema"?decodeURIComponent(arg):""}catch{focusKey=""}
 document.body.dataset.tela=view;document.body.dataset.hero=HERO[view]||"nao";
 document.querySelectorAll("[data-tela]:not(body)").forEach(n=>n.classList.toggle("on",n.dataset.tela===view));
 const tab=TAB[view]||(["avisos","auditar","ajuda","inicio"].includes(view)?view:"mais");document.querySelectorAll("#dock a").forEach(a=>a.hash==="#"+tab?a.setAttribute("aria-current","page"):a.removeAttribute("aria-current"));
 paint();if(name==="incidentes")$("s-incidents").scrollIntoView();else if(changed||view==="problema")scrollTo(0,0);
}
addEventListener("hashchange",()=>{if(!$("message").classList.contains("erro")&&Date.now()-msgAt>600)msg("");screen()});
$("bloco").onclick=e=>{const n=e.target.closest(".placa");if(n)location.hash="#problema/"+encodeURIComponent(slots[Number(n.dataset.i)])};
$("projectPick").onchange=run(async()=>{const p=state.projects.find(x=>x.id===$("projectPick").value);if(p)await openProject(p,document.body.dataset.tela==="problema"?"inicio":"")});
$("quickForm").onsubmit=run(async()=>{
 let raw=$("quickSite").value.trim();if(!/^https?:/i.test(raw))raw="https://"+raw;
 let url;try{url=new URL(raw)}catch{throw Error("Confira o endereço do site. Exemplo: minhaloja.com.br")}
 let p=state.projects.find(x=>x.id===pid);
 if(!p){p=await api("projects","POST",{name:url.hostname});await projects();await openProject(p)}
 await api("projects/"+p.id+"/assets","POST",{kind:"web",environment:"production",locator:url.href});$("quickSite").value="";try{sessionStorage.removeItem("blindora-site")}catch{}
 await Promise.all([refresh(),loadOverview()]);location.hash="#sites";setTimeout(()=>$("confirmar").scrollIntoView({block:"start"}),60);
});
function showWanted(){if(wantedPlan&&config.checkout&&role==="owner"){location.hash="#plano";$("plans").before(el("p","Conta pronta. Para liberar o plano escolhido, toque em Contratar.","chamada"));setTimeout(()=>document.querySelector("#plans .wanted")?.scrollIntoView({block:"center"}),50)}}
async function enter(){const data=await api("session");csrf=data.csrf;role=data.role;show("login",false);show("workspace",true);show("dock",true);$("telaAdmin").append($("provision"));show("provision",true);show("linkDono",false);show("linkAdmin",!!adminCsrf);document.body.classList.add("dentro");if(wantedPlan||location.hash==="#criar-conta")history.replaceState(null,"",location.pathname);screen();for(const field of ["projectForm","assetForm","authForm","importForm","scanForm","scheduleForm","assistantForm","activeBox"])show(field,role!=="viewer");for(const n of document.querySelectorAll(".soLeitura"))n.classList.toggle("hide",role!=="viewer");await loadMembers();await projects();show("dataBox",role==="owner");$("askButton").disabled=!config.assistant;$("assistantHelp").textContent=config.assistant?$("assistantHelp").textContent:"O assistente ainda não está ligado neste ambiente.";
 const p=state.projects.find(x=>x.id===keep.get("projeto"))||state.projects.at(-1);if(p&&!oauthQuery.get("state"))await openProject(p);
 await Promise.all([loadOverview().then(loadPlan),loadEmail(),loadBills(),loadCheckup()]);state.ready=true;state.loaded=true;screen();await confirmEmail()}
$("requestRecovery").onsubmit=run(async()=>{const d=await api("recovery/request","POST",{email:$("requestRecoveryEmail").value});msg(d.message)});
$("verifyEmail").onclick=run(async()=>{await api("email/verify/request","POST",{});msg("Link enviado. Confira seu e-mail e o spam.")});
/** The link brings the code after "#", which the browser never sends to the server. It leaves the address bar at once. */
async function confirmEmail(){let t="";try{t=sessionStorage.getItem("blindora-email")||"";sessionStorage.removeItem("blindora-email")}catch{t=mailToken}mailToken="";if(!t)return;try{await api("email/verify/confirm","POST",{token:t});await loadEmail();paint();msg("E-mail confirmado.")}catch(err){fault(err)}}
$("saveEmailAlerts").onclick=run(async()=>{await api("email/preferences","POST",{alerts:$("emailAlerts").checked});await loadEmail();msg("Preferência salva")});
$("billingRefresh").onclick=run(loadAdminBills);
$("billingAdmin").onsubmit=run(async()=>{if(!await askUser("Registrar cobrança?",{text:"Nenhum valor será debitado automaticamente.",ok:"Registrar"}))return;await api("admin/billing","POST",{workspaceId:chosenCustomer(),amountCents:Math.round(Number($("billingAmount").value)*100),due:$("billingDue").value,description:$("billingDescription").value,paymentUrl:$("billingLink").value},adminCsrf);await loadAdminBills()});
$("refreshOrganizations").onclick=run(loadOrganizations);
$("refreshOverview").onclick=run(loadOverview);$("refreshIncidents").onclick=run(async()=>{await loadIncidents();await loadOverview()});$("incidentFilter").onchange=renderIncidents;
$("recoveryForm").onsubmit=run(async()=>{await api("recovery","POST",{token:$("recoveryToken").value,password:$("recoveryPassword").value});$("recoveryToken").value="";$("recoveryPassword").value="";msg("Senha redefinida. Entre novamente.")});
$("adminRecovery").onsubmit=run(async()=>{if(!await askUser("Emitir código de acesso?",{text:"Confirme a identidade do usuário antes de emitir.",ok:"Emitir código"}))return;const d=await api("admin/recovery","POST",{email:$("recoveryEmail").value},adminCsrf);$("recoverySecret").textContent=d.token+" — envie somente pelo canal verificado; expira em 30 minutos."});
$("adminPlan").onsubmit=run(async()=>{await api("admin/plan","POST",{workspaceId:chosenCustomer(),plan:$("planChoice").value},adminCsrf);msg("Plano registrado, sem cobrança automática.");await loadOrganizations()});
$("loginForm").onsubmit=run(async()=>{await api("login","POST",{email:$("email").value,password:$("password").value});$("password").value="";await enter()});
$("signupForm").onsubmit=run(async()=>{await api("signup","POST",{name:$("signupName").value,email:$("signupEmail").value,password:$("signupPassword").value,terms:$("signupTerms").checked});$("signupPassword").value="";await enter();showWanted()});
$("passwordForm").onsubmit=run(async()=>{await api("password","POST",{current:$("currentPassword").value,password:$("newPassword").value});await askUser("Senha trocada",{text:"Entre de novo com a senha nova.",ok:"Entrar"});location.reload()});
$("exportData").onclick=run(async()=>{const d=await api("export"),a=el("a");a.href=URL.createObjectURL(new Blob([JSON.stringify(d,null,2)],{type:"application/json"}));a.download="blindora-dados.json";a.click();setTimeout(()=>URL.revokeObjectURL(a.href),5000)});
$("deleteOrganization").onsubmit=run(async()=>{if(!await askUser("Excluir a organização?",{text:"Todos os dados são apagados. Isso não pode ser desfeito.",ok:"Excluir tudo",danger:true}))return;await api("organization","DELETE",{confirm:$("deleteName").value,password:$("deletePassword").value});await askUser("Organização excluída",{text:"Seus dados foram apagados.",ok:"Fechar"});location.reload()});
$("checkoutForm").onsubmit=run(()=>pay(chosenPlan,$("checkoutDocument").value));
$("cancelPlan").onclick=run(async()=>{if(!await askUser("Cancelar a renovação?",{text:"O acesso segue até o fim do período pago.",ok:"Cancelar renovação",danger:true}))return;await api("subscription","DELETE",{});msg("Renovação cancelada.");await loadPlan()});
$("authRelation").onchange=()=>show("authReferenceBox",$("authRelation").value!=="owner");
const fileData=f=>new Promise((ok,no)=>{const r=new FileReader();r.onload=()=>ok(String(r.result).split(",")[1]||"");r.onerror=()=>no(Error("Não foi possível ler o arquivo"));r.readAsDataURL(f)});
$("activeForm").onsubmit=run(async()=>{const f=$("activeFile").files[0];if(f&&f.size>1048576)throw Error("O arquivo pode ter no máximo 1 MB");await api("projects/"+pid+"/active-request","POST",{assetId:$("activeAsset").value,authorized:$("activeAuthorized").checked,file:f?{name:f.name,type:f.type,data:await fileData(f)}:undefined});$("activeForm").reset();await refresh();msg("Pedido enviado. A resposta aparece em Avisos.")});
async function loadTrust(){
 const d=await api("admin/trust","GET",undefined,adminCsrf),post=async(what,b)=>{await api("admin/trust/"+what,"POST",b,adminCsrf);await loadTrust()};
 const block=async(kind,value,label)=>{const reason=await askUser("Bloquear "+label+"?",{input:"Motivo do bloqueio",ok:"Bloquear",danger:true});if(reason)await post("block",{kind,value,reason})};
 list("trustRequests",d.requests,(li,r)=>{const id={workspaceId:r.workspace_id,projectId:r.project_id,assetId:r.asset_id};
  li.append(el("strong",r.locator),el("span",r.organization+" · "+(r.email||"usuário removido"),"meta"),el("span",r.relation+". Responsável: "+r.responsible+". "+r.reference,"meta"));
  if(r.file_name){const a=el("a","Baixar autorização: "+r.file_name);a.href="/api/saas/admin/trust/file?"+new URLSearchParams(id);li.append(a,el("br"))}
  li.append(button("Liberar testes ativos",async()=>{if(await askUser("Liberar testes ativos?",{text:r.locator,ok:"Liberar"}))await post("active",{...id,requested:r.requested,approve:true})}),button("Recusar",async()=>{const note=await askUser("Recusar o pedido?",{input:"Motivo da recusa (o cliente vai ler)",ok:"Recusar",danger:true});if(note)await post("active",{...id,requested:r.requested,approve:false,note})}))});
 list("trustReports",d.reports,(li,r)=>{li.append(el("strong",r.host),el("span",when(r.created)+" · contato: "+r.contact,"meta"),el("p",r.message));
  for(const a of r.accounts)li.append(el("span",a.email+" · "+a.audits+" auditoria(s), última em "+when(a.last),"meta"),button("Bloquear conta "+a.email,()=>block("account",a.account_id,a.email)),el("br"));
  if(!r.accounts.length)li.append(el("span","Nenhuma auditoria deste site foi feita pela Blindora.","meta"));
  li.append(button("Bloquear site",()=>block("host",r.host,r.host)),button("Encerrar denúncia",async()=>{if(await askUser("Encerrar esta denúncia?",{ok:"Encerrar"}))await post("report",{id:r.id})}))});
 list("trustBlocks",d.blocks,(li,b)=>{li.append(el("strong",b.label),el("span",(b.kind==="host"?"Site":"Conta")+" · "+b.reason+" · "+when(b.created),"meta"),button("Desbloquear",async()=>{if(await askUser("Desbloquear "+b.label+"?",{ok:"Desbloquear"}))await post("block",{kind:b.kind,value:b.value,remove:true})}))});
}
$("refreshTrust").onclick=run(loadTrust);
$("blockForm").onsubmit=run(async()=>{const reason=await askUser("Bloquear "+$("blockHost").value+"?",{input:"Motivo do bloqueio",ok:"Bloquear",danger:true});if(!reason)return;await api("admin/trust/block","POST",{kind:"host",value:$("blockHost").value,reason},adminCsrf);$("blockHost").value="";await loadTrust();msg("Site bloqueado.")});
const ACCOUNT_FIELDS=["accountOne","passwordOne","accountTwo","passwordTwo"];
const testAccounts=()=>{const v=ACCOUNT_FIELDS.map(x=>$(x).value);return $("scanMode").value==="active"&&v.some(Boolean)?[{email:v[0].trim(),password:v[1]},{email:v[2].trim(),password:v[3]}]:undefined};
/** Extras left out of a full audit, so that a hidden option never looks like a clean result. */
function missingExtras(r){
 if(r.mode!=="active")return [];
 const said=(tool,text)=>r.modules.some(m=>m.tool===tool&&String(m.excerpt||"").includes(text)),out=[];
 if(said("dados-abertos","faltou confirmar"))out.push("Banco de dados: o site usa Supabase ou Firebase, e essa parte não foi testada.");
 if(said("portas","faltou confirmar"))out.push("Portas do servidor: vale testar se o servidor é só da sua empresa.");
 if(!r.modules.some(m=>m.tool==="contas"))out.push("Um cliente vê dados de outro: vale testar se o site tem área com senha.");
 return out;
}
$("scanMode").onchange=()=>{const on=$("scanMode").value==="active";show("activeLabel",on);show("extrasBox",on);$("scanActive").required=on};
$("scanForm").onsubmit=run(async()=>{await api("projects/"+pid+"/scans","POST",{assetId:$("scanAsset").value,mode:$("scanMode").value,authorized:$("scanAuthorized").checked,confirmActive:$("scanActive").checked,ownsData:$("scanData").checked,ownsServer:$("scanServer").checked,accounts:testAccounts()});$("scanAuthorized").checked=$("scanActive").checked=$("scanData").checked=$("scanServer").checked=false;for(const x of ACCOUNT_FIELDS)$(x).value="";await loadScans();await loadPlan();location.hash="#inicio";msg("Auditoria iniciada. O resultado aparece aqui quando terminar.")});
$("refreshScans").onclick=run(async()=>{await refresh()});
$("scheduleForm").onsubmit=run(async()=>{await api("projects/"+pid+"/schedule","POST",{assetId:$("scheduleAsset").value,frequency:$("scheduleFrequency").value,authorized:$("scheduleAuthorized").checked,known:$("scheduleKnown").checked});$("scheduleAuthorized").checked=$("scheduleKnown").checked=false;msg("Monitoramento salvo.");await loadScans()});
$("assistantForm").onsubmit=run(async()=>{const t=$("question").value.trim();if(t)await ask(t)});
$("clearChat").onclick=()=>{chat=[];renderChat()};
function askCard(title,why,todo,unsure){const card=el("div",undefined,"recado"),text="Olá! "+todo,send=act("https://wa.me/?text="+encodeURIComponent(text),"Enviar pelo WhatsApp","main"),b=button("Copiar mensagem",()=>copy(text,b));send.target="_blank";send.rel="noopener noreferrer";card.append(el("strong",title),el("div",(unsure?"Você não tem certeza. ":"")+why),el("p",todo),send,b);return card}
function paintCheckup(d){
 const box=$("checkupResult"),form=$("checkupForm"),total=d.questions.length,canEdit=role!=="viewer";box.replaceChildren();form.replaceChildren();
 if(d.updated){box.append(el("h3",d.missing.length?d.good+" de "+total+" em ordem. Comece por aqui:":"Tudo em ordem nas "+total+" perguntas"),...d.missing.map(x=>askCard(x.title,x.why,x.todo,x.unsure)),el("p","Respondido em "+when(d.updated),"meta"))}
 let area="";for(const x of d.questions){if(x.area!==area){area=x.area;form.append(el("h3",area))}
  const label=el("label",x.ask),pick=el("select");label.htmlFor=pick.id="q-"+x.id;pick.required=true;pick.disabled=!canEdit;
  for(const [value,text] of [["","Selecionar"],["sim","Sim"],["nao","Não"],["naosei","Não sei"]]){const o=el("option",text);o.value=value;pick.append(o)}
  pick.value=d.answers[x.id]||"";form.append(label,pick)}
 if(canEdit)form.append(el("button",d.updated?"Atualizar respostas":"Ver o que falta"));
 const m=d.microsoft,out=$("microsoftResult");show("microsoftBox",m.available||m.items.length>0);show("microsoftStart",m.available&&role==="owner");out.replaceChildren();
 const good=m.items.filter(x=>x.state==="ok"),ul=el("ul");for(const x of good){const li=el("li");li.append(el("strong",x.title),el("span","Em ordem. "+x.why,"meta"));ul.append(li)}
 out.append(...m.items.filter(x=>x.state!=="ok").map(x=>askCard(x.title,x.why,x.todo,x.state==="confirmar")));if(good.length)out.append(ul);
 if(m.updated)out.append(el("p","Conferido em "+when(m.updated),"meta"));
}
async function loadCheckup(){paintCheckup(await api("checkup"))}
$("checkupForm").onsubmit=run(async()=>{const answers={};for(const s of $("checkupForm").querySelectorAll("select"))answers[s.id.slice(2)]=s.value;paintCheckup(await api("checkup","POST",{answers}));scrollTo(0,0);msg("Respostas salvas.")});
$("microsoftStart").onclick=run(async()=>{location.href=(await api("checkup/microsoft/start","POST",{})).url});
async function finishMicrosoft(){const s=oauthQuery.get("state");if(!s?.startsWith("ms-"))return;const p=state.projects.at(-1);if(p)await openProject(p);location.hash="#empresa";paintCheckup(await api("checkup/microsoft/finish","POST",{state:s,code:oauthQuery.get("code")||""}));msg("Microsoft 365 conferido.")}
$("deleteProject").onsubmit=run(async()=>{if(!await askUser("Excluir este projeto?",{text:"Tudo que está nele é apagado. Isso não pode ser desfeito.",ok:"Excluir projeto",danger:true}))return;await api("projects/"+pid,"DELETE",{confirm:$("deleteProjectName").value});$("deleteProjectName").value="";clearTimeout(scanTimer);pid="";state={...state,assets:[],findings:[],reports:[],scans:[],schedules:[]};slots=[];await projects();const next=state.projects.at(-1);if(next)await openProject(next);else $("projectTitle").textContent="";await loadOverview();location.hash="#projetos";msg("Projeto excluído.")});
$("logout").onclick=run(async()=>{await api("logout","POST",{});location.reload()});
$("projectForm").onsubmit=run(async()=>{await api("projects","POST",{name:$("projectName").value});$("projectName").value="";await projects();if(!pid)await openProject(state.projects[0]);await loadOverview();msg("Projeto criado.")});
$("assetForm").onsubmit=run(async()=>{await api("projects/"+pid+"/assets","POST",{kind:$("kind").value,environment:$("environment").value,locator:$("locator").value});$("locator").value="";await refresh();await loadOverview();msg("Adicionado.")});
$("importForm").onsubmit=run(async()=>{const file=$("reportFile").files[0];if(!file||file.size>5*1024*1024)throw Error("Arquivo inválido ou superior a 5 MiB");const data=JSON.parse(await file.text());const batches=Array.isArray(data.batches)?data.batches:[data];const project=pid;const all=batches.flatMap(b=>Array.isArray(b.findings)?b.findings:[]);const report=await api("projects/"+project+"/reports","POST",{assetId:$("reportAsset").value||null,commitSha:$("reportCommit").value.trim(),modules:Array.isArray(data.modules)?data.modules:[]});let n=0;for(let i=0;i<all.length;i+=40){const r=await api("projects/"+project+"/findings","POST",{reportId:report.id,findings:all.slice(i,i+40)});n+=r.accepted}$("reportFile").value="";await refresh();await loadOverview();msg(plural(n,"registro importado","registros importados"),{label:"Ver no início",href:"#inicio"})});
$("provisionForm").onsubmit=run(async()=>{const created=await api("provision","POST",{name:$("orgName").value,email:$("orgEmail").value,password:$("orgPassword").value},adminCsrf);$("orgPassword").value="";await loadOrganizations();$("provisionForm").reset();await pickCustomer(created.id);msg("Conta criada.")});
$("compareReports").onsubmit=run(async()=>{const p=pid,b=$("compareBefore").value,a=$("compareAfter").value;const d=await api("projects/"+p+"/reports/compare?before="+encodeURIComponent(b)+"&after="+encodeURIComponent(a));if(pid===p)$("comparisonResult").textContent=d.newCount+" novos · "+d.persistingCount+" persistentes · "+d.notObservedCount+" não observados · "+d.notComparableCount+" sem cobertura comparável. "+d.note});
$("securityForm").onsubmit=run(async()=>{const p=pid;const result=await api("projects/"+p+"/security","POST",{name:$("securityName").value,source:$("securitySource").value});if(pid!==p)return;$("securitySecret").textContent=result.token+" — copie para BLINDORA_AGENT_TOKEN. Expira em 30 dias. Não será exibido novamente.";await refresh()});
$("runnerCreate").onclick=run(async()=>{if(!await askUser("Gerar nova credencial?",{text:"A anterior deixa de funcionar.",ok:"Gerar credencial"}))return;const data=await api("projects/"+pid+"/runner","POST",{});$("runnerSecret").textContent=data.token+" — copie para FLUXOPEN_RUNNER_TOKEN. Não será exibida novamente."});
$("runnerRevoke").onclick=run(async()=>{await api("projects/"+pid+"/runner","DELETE",{});$("runnerSecret").textContent="Credencial revogada."});
$("memberForm").onsubmit=run(async()=>{await api("members","POST",{email:$("memberEmail").value,password:$("memberPassword").value,role:$("memberRole").value});$("memberPassword").value="";await loadMembers()});
$("haveAccount").onclick=()=>{document.body.classList.remove("novo");$("signupBox").open=false;$("email").focus()};
$("authForm").onsubmit=run(async e=>{const p=pid,result=await api("projects/"+p+"/authorization","POST",{assetId:$("authAsset").value,action:e.submitter.value,relation:$("authRelation").value,responsible:$("authResponsible").value,reference:$("authReference").value});if(p!==pid)return;
 const chosen=$("authAsset").value;await refresh();if(p!==pid)return;$("authAsset").value=chosen;showDomain();if(result.verified)msg("Site confirmado. Já pode auditar.")});
/** Most domain panels complete the domain on their own, so the short name is what the person types. */
function shortName(host,found){const p=host.split("."),zone=found?found.split(".").length:p.length>2&&p.at(-1).length===2&&p.at(-2).length<=4?3:2;return ["_blindora",...p.slice(0,Math.max(0,p.length-zone))].join(".")}
/** Free addresses have no DNS of their own, so the page is the only way there. */
const FREE_HOST=${FREE_HOST};
const copyBlock=(label,text)=>{const box=el("div",undefined,"copia"),b=button("Copiar "+label,()=>copy(text,b));b.className="quiet";box.append(el("code",text),el("br"),b);return box};
function pageSteps(a,who,host){
 const tag='<meta name="blindora" content="'+a.challenge+'">',ask='Adicione esta etiqueta dentro do <head> do arquivo index.html, sem mudar mais nada, e publique o site:\\n\\n'+tag,out=[];
 const rest=el("p","Deixe o código no site: ele é conferido de novo a cada auditoria. Ele fica guardado aqui por 7 dias.");
 const text=el("details");text.append(el("summary","Não consigo mexer no código"),el("p","Cole só o código abaixo em qualquer lugar da página inicial, como o rodapé, e publique. Vale para a auditoria rápida. A completa pede a etiqueta ou o domínio."),copyBlock("código",a.challenge));
 if(who==="outra"){
  const message="Olá! Preciso confirmar o site "+host+" na Blindora, que faz a auditoria de segurança. Pode colocar esta etiqueta dentro do <head> da página inicial e publicar?\\n\\n"+tag+"\\n\\nNão muda nada na aparência do site. Deixe a etiqueta lá, porque ela é conferida a cada auditoria. Me avise quando estiver pronto.";
  const card=el("div",undefined,"recado"),send=act("https://wa.me/?text="+encodeURIComponent(message),"Enviar pelo WhatsApp","main"),b=button("Copiar mensagem",()=>copy(message,b));send.target="_blank";send.rel="noopener noreferrer";
  card.append(el("h2","Mande para quem cuida do site"),el("p","O pedido está pronto. Quando a pessoa avisar que publicou, volte aqui e confira.","dica"),el("p",message,"texto"),send,b);return [card,rest,text];
 }
 out.push(el("h3","Fez o site com IA?"),el("p","Copie este pedido e cole na conversa com a ferramenta que criou o site, como Lovable, Bolt, v0 ou Cursor. Depois publique."),copyBlock("pedido",ask),
  el("h3","Mexe no código?"),el("p","Cole esta etiqueta dentro do <head> da página inicial e publique."),copyBlock("etiqueta",tag),rest,text);
 return out;
}
/** The code stays on the server, so it is the same when the person closes the page and comes back. */
function showDomain(redo){
 const pending=state.assets.filter(a=>a.kind==="web"&&!a.verified_at);
 if(!$("authAsset").value&&pending.length)$("authAsset").value=(pending.find(a=>a.challenge)||pending[0]).id;
 const a=state.assets.find(x=>x.id===$("authAsset").value),box=$("challengeText"),code=!redo&&a&&!a.verified_at&&a.challenge,done=!redo&&!!a?.verified_at,who=a?keep.get("cuida-"+a.id):null;box.replaceChildren();
 show("authWho",!!a&&!done);for(const b of document.querySelectorAll("#authWho [data-cuida]"))b.setAttribute("aria-pressed",String(b.dataset.cuida===who));
 show("authDeclare",!!a&&!code&&!done&&!!who);show("authVerify",!!code&&!!who);show("authRedo",!!code||done);
 const free=!!a&&FREE_HOST.test(hostOf(a.locator)),how=free?"pagina":a?keep.get("prova-"+a.id)||"dominio":"dominio";
 show("authHow",!!code&&!!who&&!free);for(const b of document.querySelectorAll("#authHow [data-prova]"))b.setAttribute("aria-pressed",String(b.dataset.prova===how));
 $("authVerify").textContent=who==="outra"?"Já me avisaram, pode conferir":how==="pagina"?"Já publiquei, pode conferir":"Já criei, pode conferir";
 if(done){box.append(el("p","Site confirmado. Já pode auditar."),act("#auditar","Fazer auditoria","main"));return}
 if(!code||!who)return;
 const host=hostOf(a.locator);if(how==="pagina"){box.append(...pageSteps(a,who,host));return}
 const dns=domainInfo(a),short=shortName(host,dns.zone),full="_blindora."+host,record=el("div",undefined,"copia"),dl=el("dl");
 for(const [k,v] of [["Tipo","TXT"],["Nome",short],["Valor",a.challenge]]){const d=el("dd",v);if(k!=="Tipo"){const c=button("Copiar "+k.toLowerCase(),()=>copy(v,c));c.className="quiet";d.append(el("br"),c)}dl.append(el("dt",k),d)}
 record.append(dl,el("small","Se pedirem o nome completo, use "+full));
 const rest=el("p","Depois de conferido, deixe o registro lá: ele é conferido de novo a cada auditoria. O código fica guardado por 7 dias.");
 if(who==="outra"){
  const text="Olá! Preciso confirmar o site "+host+" na Blindora, que faz a auditoria de segurança. Pode criar este registro no DNS do domínio?\\n\\nTipo: TXT\\nNome: "+short+"\\n(nome completo: "+full+")\\nValor: "+a.challenge+"\\n\\nNão muda nada no site. Deixe o registro lá, porque ele é conferido a cada auditoria. Me avise quando estiver pronto.";
  const card=el("div",undefined,"recado"),send=act("https://wa.me/?text="+encodeURIComponent(text),"Enviar pelo WhatsApp","main"),b=button("Copiar mensagem",()=>copy(text,b)),d=el("details");send.target="_blank";send.rel="noopener noreferrer";
  card.append(el("h2","Mande para quem cuida do site"),el("p","O pedido está pronto. Quando a pessoa avisar que criou, volte aqui e confira.","dica"),el("p",text,"texto"),send,b);
  d.append(el("summary","Ver só os dados do registro"),record);box.append(card,rest,d);return;
 }
 const chosen=dns.pick||dns.provider||"other",guide=PROVIDERS[chosen],steps=el("ol",undefined,"passos"),pick=document.createElement("select"),label=el("label","Onde o domínio é administrado");
 pick.id="authProvider";label.htmlFor=pick.id;for(const k in PROVIDERS)pick.append(new Option(PROVIDERS[k].name,k));pick.value=chosen;pick.onchange=()=>{dns.pick=pick.value;showDomain();$("authProvider").focus()};
 for(const s of guide.steps)steps.append(el("li",s));
 box.append(label,pick,...(dns.provider&&chosen===dns.provider?[el("p","Vimos que o seu domínio é administrado aqui.","meta")]:[]),steps,record,rest);
}
/** Asked once for each site; the general steps stay on screen until the answer comes. */
const domains={};
function domainInfo(a){
 if(domains[a.id])return domains[a.id];
 const info=domains[a.id]={zone:"",provider:""},p=pid;
 api("projects/"+p+"/authorization","POST",{assetId:a.id,action:"provider"}).then(r=>{info.zone=r.zone;info.provider=PROVIDERS[r.provider]?r.provider:"";if(p===pid&&$("authAsset").value===a.id&&info.zone)showDomain()}).catch(()=>{});
 return info;
}
for(const b of document.querySelectorAll("#authWho [data-cuida]"))b.onclick=()=>{const redo=!$("authDeclare").classList.contains("hide")&&!!state.assets.find(x=>x.id===$("authAsset").value)?.challenge;keep.set("cuida-"+$("authAsset").value,b.dataset.cuida);showDomain(redo)};
for(const b of document.querySelectorAll("#authHow [data-prova]"))b.onclick=()=>{keep.set("prova-"+$("authAsset").value,b.dataset.prova);showDomain()};
$("authAsset").onchange=()=>showDomain();$("authRedo").onclick=()=>showDomain(true);
$("connectForm").onsubmit=run(async()=>{const result=await api("github/connect","POST",{workspaceId:$("workspaceId").value,projectId:$("connectProjectId").value,installationId:Number($("installationId").value),repositoryId:Number($("repositoryId").value)},adminCsrf);msg("Repositório vinculado: "+result.fullName)});
(async()=>{if(location.hash==="#admin"&&$("rodape").textContent.startsWith("Painel")){try{await openOwner()}catch(err){fault(err)}return}try{config=await api("config");show("signupBox",config.signup);if(config.signup&&(wantedPlan||location.hash==="#criar-conta")){document.body.classList.add("novo");$("signupBox").open=true;$("signupName").focus()}}catch{}const state=oauthQuery.get("state");if(state&&state===sessionStorage.getItem("blindora-admin-github-state")){try{await finishAdminGithub(state)}catch(err){fault(err)}return}if(mailLink?.[1]==="nova-senha"){$("recoveryToken").value=mailLink[2];$("recoveryToken").closest("details").open=true;$("requestRecovery").classList.add("hide");$("recoveryToken").classList.add("hide");document.querySelector('label[for="recoveryToken"]').classList.add("hide");$("recoveryPassword").focus();return}
 try{await enter();showWanted();if(oauthQuery.get("state")?.startsWith("ms-"))await finishMicrosoft();else await finishGithub()}catch(err){if(mailToken&&!document.body.classList.contains("dentro"))msg("Entre na sua conta para confirmar o e-mail.");if(state||/suspensa/.test(err.message)||document.body.classList.contains("dentro"))fault(err)}try{if(await ownerSession()){await loadOrganizations();await loadTrust();if(document.body.classList.contains("dentro")){show("linkAdmin",true);screen()}else{show("linkDono",true);document.querySelector("#login h2").textContent="Entrar na conta de cliente"}}}catch{}})();
</script></body></html>`;
