# FluxOpen — hospedagem Cloudflare gratuita

Esta é a implementação alternativa do painel. O backend FastAPI em Docker e a versão self-hosted continuam disponíveis sem alteração.

## Arquitetura
- Cloudflare Workers: interface mobile-first, autenticação privada e API.
- Cloudflare D1: alvos, autorizações, execuções e relatórios.
- GitHub Actions: containers dos 10 scanners de segurança, separados do Worker.
- Retorno dos relatórios do GitHub Actions para o Worker com HMAC.

Nenhum serviço pago é necessário para o núcleo dentro das cotas gratuitas do Cloudflare e GitHub Actions.

## Recursos criados
- Worker: fluxopen-security
- URL: https://fluxopen-security.SEU-SUBDOMINIO.workers.dev (ou domínio próprio)
- Banco D1: fluxopen-security
- Workflow: .github/workflows/scan.yml

## Secrets de configuração
No Cloudflare Worker, configure como secret:
- ADMIN_PASSWORD: senha forte e exclusiva com pelo menos 12 caracteres.
- SCAN_SIGNING_SECRET: string aleatória de pelo menos 32 caracteres. Use o MESMO valor no secret GitHub Actions SCAN_SIGNING_SECRET.
- GH_TOKEN: token fine-grained GitHub restrito ao seu repositório do FluxOpen, com Actions Read and Write.
- GH_REPO (variável): `usuario/repositorio` onde está o workflow scan.yml. GH_REF opcional (padrão `main`).
- No GitHub, crie a variável de Actions FLUXOPEN_CALLBACK_URL = `https://SEU-WORKER/api/callback`.

Sem GH_TOKEN, é possível cadastrar alvos e consultar o painel, mas o disparo remoto retorna erro 503 de forma intencional. Nunca salve tokens no código Git ou na interface pública.

Antes de auditar clientes, mude a visibilidade do repositório para privado. Verifique limites de Actions para repositórios privados.

## Passos
1. Entre no endereço workers.dev pelo celular e faça login.
2. Cadastre o domínio com a referência e a validade da autorização.
3. Selecione o alvo e os 10 módulos ou apenas o conjunto necessário.
4. Dispare a auditoria. O workflow retorna relatório assinado e artefatos; exporte JSON ou HTML.

## Migração e reprodução
O código está em cloudflare/worker.mjs e cloudflare/panel.mjs. O Worker recebe o binding D1 chamado DB. O schema está em cloudflare/schema.sql. Para versões futuras, preserve os secrets e o binding na atualização.

## Garantias e limites
- URLs apenas HTTP(S) com domínios públicos, sem IPs privados e portas arbitrárias.
- HMAC assina cada execução e os resultados recebidos.
- Runner revalida DNS para rejeitar endereços internos antes de executar.
- Subfinder não adiciona subdomínios ao escopo.
- SQLmap só faz testes se houver parâmetros explícitos na URL.
- Ferramentas ativas exigem confirmação específica.
- O painel depende das franquias gratuitas do Cloudflare e GitHub Actions, não oferece garantia de custos ilimitados.

Teste sem executar scans: node --test tests/test_worker.mjs

## Verificação sem varreduras
Para testar o transporte Worker → Actions → callback → D1, a API autenticada
`POST /api/scans` aceita `verification_only: true`, além dos campos normais.
O workflow existente valida o manifesto HMAC e os argumentos dos módulos sem
resolver DNS, iniciar containers ou acessar o alvo. O relatório inclui
`verification_only: true`, com todos os módulos marcados como ignorados e uma
explicação explícita de teste. Isso valida a integração, não a detecção dos scanners.
Falhas no callback fazem o workflow falhar, evitando sucesso silencioso sem entrega.

## Login automático com Apple Face ID / chave-senha

O painel Cloudflare tem suporte a **passkeys (WebAuthn ES256)**, sem SaaS ou serviço pago.

Primeiro acesso seguro:
1. Faça uma única entrada com a senha de administrador atual (`ADMIN_PASSWORD` no Cloudflare). Caso não a conheça, substitua o secret `ADMIN_PASSWORD` nas configurações do Worker por uma nova senha de **no mínimo 12 caracteres**.
2. Abra **Segurança / Face ID** e toque em **Criar chave-senha no iPhone (Face ID)**.
3. Confirme o Face ID na tela do iOS. Na próxima visita, use **Entrar com Face ID** ou a sugestão automática de chave-senha do Safari.
4. Opcional: na mesma tela, cadastre um **e-mail e senha próprios** (mínimo 12 caracteres) para login alternativo.

A criação de passkeys exige uma sessão administrativa válida e proteção CSRF. Verificações server-side: challenge único e expirável, origem HTTPS exata, RP ID, presença e verificação do usuário (Face ID/PIN), algoritmo ES256, assinatura e contador do autenticador. Dados públicos ficam no D1; **nenhum dado biométrico ou chave privada chega ao servidor**.

**Limitação importante:** o e-mail cadastrado serve como identificador do login com senha, mas **não envia links de recuperação nem verifica posse da caixa postal**; recuperar acesso depende do secret administrativo no Cloudflare ou de uma passkey já cadastrada. A chave-senha é associada ao hostname em que o Worker está publicado. Se mudar para um domínio próprio, registre outra chave-senha. O Face ID depende do suporte do Safari/iOS e da configuração de chaves-senha do aparelho.

## Relatório amigável automático — sem custo de IA

O Worker carrega `cloudflare/friendly.mjs` e transforma resultados conhecidos dos scanners em **resumo executivo em português**, prioridades de correção, impacto provável, recomendações e evidências recolhíveis. A interpretação usa um catálogo aberto e determinístico versionado neste repositório: **nenhuma API de IA, cobrança por relatório ou processamento externo**.

- **Histórico:** os relatórios antigos continuam intactos no D1; a apresentação amigável é calculada ao consultar `/api/scans/{id}` ou baixar HTML/JSON, sem migrar/reescrever o relatório assinado.
- **Futuras execuções:** `scanner/runner.py` preserva o ID e a contagem de alertas ZAP via JSON ou, se o ZAP falhar ao gerar arquivo, via mensagens `WARN-NEW` do log; testssl.sh é analisado pelas seções de `scanResult` do JSON pretty.
- **Painel e exportação:** cartões explicativos mobile-first, plano de correção, ressalvas e evidências técnicas recolhíveis. O relatório HTML pode ser impresso em PDF pelo navegador.
- **Segurança da informação:** evidências ficam no D1 autenticado; a lógica do relatório não publica artefatos em GitHub público. Saídas HTML escapam conteúdo não confiável.
- **Precaução:** avisos de scanner não equivalem a falhas exploráveis confirmadas; ausência de achados não garante segurança. Descoberta de subdomínios não os adiciona automaticamente ao escopo.

Testes: `python3 -m unittest discover -s tests -v`, `node --test tests/test_friendly_report.mjs` e `node --test tests/test_panel_compile.mjs`.

## Modo SaaS (contas de clientes)

A partir da migração `migrations/0002_saas.sql`, o mesmo Worker atende clientes externos. O login antigo do administrador (senha, e-mail ou passkey) continua igual e sem limites.

### Ativar
1. Aplique a migração uma única vez: `wrangler d1 execute fluxopen-security --remote --file cloudflare/migrations/0002_saas.sql`. Ela só adiciona colunas e tabelas.
2. Variáveis do Worker: `GH_REPO` (obrigatória, `usuario/repositorio`) e `GH_REF` (opcional).
3. No GitHub, crie a variável de Actions `FLUXOPEN_CALLBACK_URL` com `https://SEU-WORKER/api/callback`.
4. Mantenha o Cron Trigger: ele recupera a fila e agora também roda os monitoramentos.
5. Para desligar o cadastro público, defina `USERS_ENABLED=false`.

### O que o cliente faz (página `/conta`)
- **Cadastro e login** por e-mail e senha.
- **Domínios:** cada cliente só vê os próprios alvos e auditorias. Antes de auditar, ele comprova a posse por registro `TXT _fluxopen-challenge.<host>` ou pelo arquivo `/.well-known/fluxopen-verification.txt`. A prova vale 30 dias e é rechecada automaticamente. Um domínio reservado por outra conta e nunca verificado é liberado após 24 h.
- **Análises:** depois de cada callback assinado o Worker calcula, sem tocar no relatório assinado:
  - comparação com a auditoria anterior (novos, resolvidos, sem mudança);
  - validação passiva: um único GET na URL verificada confirma ou não os achados de cabeçalho (HSTS, CSP, clickjacking, nosniff, X-Powered-By, versão do Server);
  - triagem por IA (planos pagos): falso positivo provável, explicação, correção e como validar, em português. Parâmetros de URL são mascarados antes do envio.
- **Monitoramento:** auditorias conservadoras semanais (Pro) ou diárias (Agência), só módulos passivos.
- **Alertas:** webhook HTTPS (Discord, Slack, Google Chat ou próprio) quando surgir ou sumir algum achado. Para o administrador, use a variável `ADMIN_ALERT_WEBHOOK`.

### IA (opcional)
- Gratuita: adicione o binding **Workers AI** com o nome `AI`. Modelo padrão `@cf/meta/llama-3.3-70b-instruct-fp8-fast` (troque com `AI_MODEL`).
- Ou qualquer API compatível com OpenAI: `AI_API_URL`, `AI_API_KEY` (secret) e `AI_MODEL`.
- Sem nenhum dos dois, o resto funciona e a tela avisa que a IA está indisponível.

### Planos e cobrança (Asaas)
Planos em `cloudflare/saas.mjs` (`PLANS`): Grátis (1 domínio, 3 auditorias/mês, só conservador), Pro R$ 39,90 (5 domínios, 40/mês, ativos, IA, semanal) e Agência R$ 119,90 (25 domínios, 250/mês, diário). Ajuste os valores ali.
- Secrets: `ASAAS_API_KEY` e `ASAAS_WEBHOOK_TOKEN`. Variável `ASAAS_BASE_URL`: o padrão é o sandbox `https://api-sandbox.asaas.com/v3`; em produção use `https://api.asaas.com/v3`.
- No Asaas, configure o webhook para `https://SEU-WORKER/api/billing/webhook` com o mesmo token. Eventos usados: `PAYMENT_CONFIRMED`, `PAYMENT_RECEIVED`, `SUBSCRIPTION_DELETED`, `SUBSCRIPTION_INACTIVATED`. Cada evento é processado uma única vez.
- O pagamento confirmado libera o plano por 32 dias e cada novo pagamento renova.

### Limites conhecidos
- Os scanners ainda rodam no GitHub Actions. Para vender em escala, mova a execução para workers próprios (VPS/containers): o modo `local` do README principal é o ponto de partida.
- O backend FastAPI self-hosted (`app/`) continua com um único administrador.
- Recuperação de senha por e-mail ainda não existe.
