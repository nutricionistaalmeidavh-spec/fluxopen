# FluxOpen Workspace — P0 a P5

## Escopo e implantação

A área Workspace é opt-in e separada do painel administrativo legado. O código é MIT; motores de terceiros e regras mantêm suas licenças. Nenhuma API paga, IA ou infraestrutura cloud é obrigatória. Não habilite cadastro público nem compartilhe o runner DAST administrativo.

### Self-hosted sem dependências npm
Requer Node 24+ e SQLite embutido. Configure ADMIN_PASSWORD (mínimo de 12 caracteres) no ambiente, sem escrever em Git, e execute:
```
node ops/local_workspace.mjs
```
Acesse http://localhost:8787, entre como administrador e abra /saas para criar a organização inicial. O banco padrão é fluxopen-workspace.sqlite; use FLUXOPEN_DB para escolher outro arquivo. O servidor escuta somente 127.0.0.1. Para acesso remoto, configure proxy HTTPS e PUBLIC_ORIGIN com a origem exata. Faça backup do banco e não exponha o arquivo.

### Cloudflare existente
Aplique cloudflare/saas-schema.sql como migração aditiva do D1, preserve cloudflare/schema.sql e secrets existentes, publique o Worker em ambiente de homologação, depois configure SAAS_ENABLED=1. O padrão é desligado. DNS TXT usa um resolvedor DoH HTTPS escolhido pelo administrador em SAAS_DNS_RESOLVER; no runtime local usa o resolvedor do sistema. Não há chamadas HTTP a URLs cadastradas na área multiusuário.

## P0 — Cobertura do scanner existente
Os dez motores permanecem disponíveis no painel legado. Descobertas HTTP, crawling e subdomínios são inventário, não vulnerabilidades. Nikto e SQLmap geram avisos não confirmados; não são provas de exploração. O relatório indica truncamento e a comparação histórica não confirma correção por ausência. Relatórios antigos e assinaturas permanecem intactos.

## P1/P2 — Organizações e projetos
Administrador provisiona a conta inicial; o responsável cria membros ou leitores. Sessões, projetos, ativos e achados são separados por workspace. Há limites no banco, CSRF, tokens com hash e controle de papéis. Cadastre web/repositório e ambiente. Para web, gere TXT e verifique a prova de controle do domínio; informe a autorização do proprietário. Isso não substitui autorização jurídica.

## P3 — GitHub App
Opcional: crie GitHub App com acesso restrito aos repositórios autorizados e permissão Metadata: read, além das permissões necessárias aos eventos Push e Pull request. Configure o webhook HTTPS /api/saas/github/webhook e os secrets SAAS_GH_APP_ID, SAAS_GH_PRIVATE_KEY (PKCS#8) e SAAS_GH_WEBHOOK_SECRET (mínimo 32 caracteres). Nunca exponha essas credenciais. Se a chave GitHub estiver em PKCS#1, converta localmente com openssl pkcs8 -topk8 -nocrypt, mantendo a chave protegida.

Para disponibilizar **Conectar GitHub** em homologação, configure `SAAS_GH_CLIENT_ID`, o secret `SAAS_GH_CLIENT_SECRET` e `SAAS_GH_CALLBACK_URL`. Use a mesma URL HTTPS do painel `/saas` na variável e no campo **Callback URL** da GitHub App. Se necessário, ajuste `SAAS_GH_APP_SLUG` para o identificador da App. Aplique `saas-schema.sql` no banco de homologação antes do teste. O responsável pelo workspace autoriza a App, seleciona um repositório acessível e vincula ao projeto. O token do usuário é usado na consulta ao GitHub e descartado.

Após instalar o App na conta do cliente com consentimento, o administrador informa IDs da organização, projeto, instalação e repositório. O servidor verifica a permissão via GitHub, obtém somente metadados e descarta o token temporário. Eventos HMAC válidos de push/PR são registrados de maneira idempotente no projeto associado. Um commit importado pode ser correlacionado a um evento; isso não prova a autenticidade da análise enviada. Não são armazenados arquivos privados, corpo integral dos webhooks ou tokens pessoais.

## P4 — Segurança de código
Instale explicitamente, na sua máquina ou runner isolado, os binários open source Opengrep, Gitleaks, OSV-Scanner v2 e Trivy. Revise a licença das regras e bancos de dados; nenhum download silencioso é feito pelo FluxOpen. Não execute analisadores em código não confiável fora de ambiente isolado. Opengrep requer um conjunto local de regras autorizado. Alguns motores consultam bases públicas ou atualizam bancos de vulnerabilidades conforme configuração própria.

Exemplo local:
```
python3 -m scanner.local_code_runner /caminho/repositorio --authorized --rules /caminho/regras --output reports/code.json
```
Crie a pasta reports antes ou escolha um caminho existente; o arquivo deve ser novo. O comando reporta falha de motor sem tratá-la como ausência de achados. Alternativamente, converta um JSON nativo usando python3 -m scanner.code_audit MOTOR ARQUIVO --output reports/normalizado.json. Importe pela tela do projeto. Os adaptadores não exportam trechos de código, payloads nem valores de segredos.

Para automação em CI sob controle do cliente, gere credencial temporária de runner no projeto. Guarde-a no secret FLUXOPEN_RUNNER_TOKEN (não em arquivo versionado). Execute o scanner local e envie explicitamente o resultado normalizado:
```
python3 -m scanner.upload_code_report reports/code.json --origin https://seu-fluxopen --asset ID_DO_ATIVO --commit SHA_DO_COMMIT --confirm-upload
```
O token permite somente enviar relatórios de código para o projeto, expira em 30 dias e pode ser revogado. Não concede acesso a repositórios, leitura de achados ou autorização de varredura web. Nenhum fonte bruto é enviado pelo uploader.

## P5 — Central
Achados normalizados persistem com identidade por ferramenta, regra, localização e ativo. A importação de um mesmo achado no mesmo relatório é idempotente. É possível atribuir responsáveis, registrar estados e consultar histórico/observações. A reaparição reabre achado marcado manualmente como resolvido. A ausência nunca confirma correção.

## Limites de lançamento
Esta entrega mantém scanners web na infraestrutura administrativa legada. A execução DAST gerenciada para clientes externos ainda exige um serviço isolado por execução com controle de saída de rede, autorização vigente e testes independentes. Não use GitHub Actions de repositório público como executor de auditorias comerciais. A área multiusuário não pode disparar esse executor.

GitHub App, DNS real, binários externos e implantação D1 precisam de configuração e validação no ambiente autorizado; os testes automatizados cobrem contratos e fixtures, não certificam segurança de produção. Não há cobrança ou SaaS pago obrigatório. A implantação comercial não é autorizada por este PR.
