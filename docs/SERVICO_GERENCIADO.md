# Blindora: serviço gerenciado (P20 a P22)

## Como funciona
1. O cliente cadastra o site e publica um código no DNS (TXT) ou na página inicial.
2. O painel confere domínio, autorização, plano e limite do dia e assina o pedido com uma chave Ed25519 própria.
3. O executor no Modal só aceita painéis da lista `BLINDORA_ORIGINS`, busca a chave **pública** em `/.well-known/blindora-executor.json`, confere a assinatura e roda os scanners em um container descartável.
4. O resultado volta para `/api/executor/callback` com uma credencial de uso único. Os alertas entram em Achados.

Não há senha compartilhada entre o painel e o Modal. A chave privada fica no D1, cifrada com `SCAN_SIGNING_SECRET` (ou `ADMIN_PASSWORD`, se o primeiro não existir). Trocar esse segredo gera outra chave automaticamente.

## Ligar em um ambiente
1. Faça backup do D1 e aplique `cloudflare/saas-schema.sql`. A migração é aditiva: a única remoção é o gatilho que recusava eventos ao atingir 20 mil.
2. Publique o executor: `modal deploy -m executor.modal_app --env Teste`.
3. O Worker é publicado pela própria Cloudflare (Workers Builds) a cada merge na `main`, em homologação e em produção: roda os testes, aplica a migração e publica. O workflow **Blindora · Publicar painel** é uma alternativa manual e precisa do secret `CLOUDFLARE_API_TOKEN`.
4. Confira `/health`: `executor_configured` e `assistant_configured` devem ser `true`.

| Variável | Para quê |
| --- | --- |
| `MODAL_EXECUTOR_URL` | Endereço do executor. Sem ela, o painel administrativo segue no GitHub Actions |
| `SITE_ORIGIN` | Endereço público dos clientes (página de venda na raiz e `/saas`). O painel do dono não abre nele |
| `PUBLIC_ORIGIN` | Endereço do painel, usado no monitoramento automático |
| `SAAS_SIGNUP` | `1` abre o cadastro público. Desligado por padrão |
| `SAAS_DAILY_SCAN_LIMIT` | Teto diário de auditorias dos clientes que pagam, somados (padrão 150) |
| `SAAS_DAILY_FREE_LIMIT` | Teto diário das contas grátis, somadas (padrão 30). Separado para não travar quem paga |
| `EMAIL` (binding `send_email`) e `EMAIL_FROM` | E-mails pela Cloudflare: confirmação, senha, algo novo na auditoria automática, resposta de testes ativos e avisos ao dono (`LEGAL_EMAIL`). Sem eles, vale o relay SMTP de `ops/mail_relay.py`, que só envia confirmação, senha e resumo |
| `AI` (binding) e `AI_MODEL` | Assistente no Workers AI. Padrão `@cf/zai-org/glm-4.7-flash` |
| `LEGAL_NAME`, `LEGAL_DOCUMENT`, `LEGAL_EMAIL` | Identificação nos termos e na política de privacidade |
| `MP_ACCESS_TOKEN` (secret) | Cobrança por Pix ou cartão no Mercado Pago, um mês por pagamento, sem renovação automática. O painel confere os pagamentos a cada minuto; não precisa de webhook. Tem prioridade sobre o Asaas |
| `ASAAS_API_KEY`, `ASAAS_WEBHOOK_TOKEN` (secrets), `ASAAS_BASE_URL` | Assinatura. O padrão é o ambiente de testes do Asaas; em produção use `https://api.asaas.com/v3` |

Webhook do Asaas: `https://SEU-PAINEL/api/saas/subscription/webhook`, com o mesmo token (mínimo de 32 caracteres).

## Planos
Definidos em `cloudflare/saas-plans.mjs`. Limitam somente auditorias gerenciadas e perguntas ao assistente. Inventário, importação, incidentes e coletores continuam em todos os planos. O plano marcado manualmente pelo administrador também vale.

## Assistente
Só lê o projeto aberto. O servidor define a organização e o projeto; o modelo não escolhe. Ele pode **propor** uma auditoria, mas quem inicia é a pessoa. A conversa não é gravada no banco. Textos de scanners são tratados como dados, nunca como instrução.

## Licenças dos motores
- **SQLmap** e **Nikto** não são oferecidos no executor: o SQLmap pede licença comercial para integração em produto fechado e o banco de dados do Nikto tem uso restrito. Seguem disponíveis só no painel administrativo com GitHub Actions ou Docker.
- As regras públicas do Opengrep usam Commons Clause e não podem ser vendidas. O padrão agora é `rules/blindora.yaml`, regras próprias em licença MIT.
- Isto não substitui a avaliação de um advogado. Os textos em `/termos` e `/privacidade` são uma primeira versão e também precisam dessa revisão.

## Limites conhecidos
- A verificação de DNS antes de cada scanner não impede redirecionamentos para outros endereços. O container do Modal não tem acesso a redes internas suas.
- Nuclei usa exposições, configurações incorretas, takeovers, CVEs de 2025 e 2026 e as CVEs mais antigas marcadas como exploradas em ataques reais (lista KEV), a 10 requisições por segundo, dentro do limite de tempo. Os testes são baixados a cada auditoria; a cópia da imagem só entra se o download falhar. Testes sem assinatura do projeto Nuclei não rodam.
- A auditoria conservadora não envia formulários nem abre links de sair, excluir ou cancelar.
- O Nuclei roda só no site cadastrado, não nos subdomínios encontrados.
- As credenciais dos coletores vencem em 30 dias e precisam ser renovadas.

## Verificações próprias

| Módulo | Tipo | O que faz | Limite |
| --- | --- | --- | --- |
| `email` | conservador | SPF, DMARC e domínios parecidos, só por DNS | Não confere DKIM |
| `subdominios` | conservador | Subdomínio que aponta para endereço extinto, só por DNS | Não detecta páginas abandonadas no GitHub Pages ou no S3 |
| `versoes` | conservador | Compara as versões que o site já mostra com as datas de endoflife.date. Envia só o nome do produto | Não vê versões escondidas |
| `segredos` | conservador | Lê o código que o site entrega a qualquer visitante e procura chaves de servidor (Supabase `service_role`, Mercado Pago, Stripe, IA, Cloudflare e outras). O valor nunca sai do container | Só arquivos do próprio endereço |
| `wordpress` | conservador | Versão do WordPress e dos plugins comparada com o serviço público do WordPress.org, plugins retirados da loja, usuários e registro de erros públicos | Só plugins que a página inicial usa. As falhas de cada plugin ficam com o Nuclei, na completa |
| `portas` | ativo | Sete painéis conhecidos e, com a confirmação de servidor próprio, 22 portas com uma conexão simples. Nenhum comando ou senha é enviado | Pula hospedagem compartilhada e redes de distribuição. Só o endereço do site |
| `contas` | ativo | Entra com duas contas de teste e verifica se uma vê registros da outra | Só roda quando o cliente informa as contas. Não aceita captcha, código ou conta Google. Só leitura |
| `dados-abertos` | ativo | Tabelas do Supabase, coleções e banco do Firebase, rotas de API do próprio endereço e arquivos `.env`/`.dev.vars` que respondem sem login. Supabase e Firebase só com a confirmação de que o projeto é do responsável. Só conta registros ou lê nomes de campos; nunca grava | Só o que aparece no código do site; não testa usuário com login |
| `zap-ativo` | ativo | SQL injection e XSS refletido em links e formulários GET, por até 3 minutos | Não envia formulários POST, não faz login e evita links de sair, excluir e cancelar |

## Tempo e cotas

| | Rápida (`passive`) | Completa (`active`) |
| --- | --- | --- |
| Checagens | 10 | 16 |
| Ferramentas param em | 105 s | 285 s |
| Grátis | 1 a cada 30 dias | não |
| Pro | 20 por mês | 10 por mês |
| Agência | 100 por mês | 50 por mês |

As checagens rodam ao mesmo tempo (`BUDGET` em `scanner/runner.py`). O que parar no limite fica marcado no relatório. O Nuclei testa primeiro as falhas exploradas em ataques reais (KEV) e usa o resto do tempo nas demais.

A automática é rápida e não desconta da cota: Pro toda semana; Agência todo dia em até 5 sites e toda semana nos outros. Se o cliente marcar falhas conhecidas e o site estiver liberado, uma vez por semana ela roda também o Nuclei e desconta uma completa. Sem liberação ou sem cota, a rápida continua e o painel avisa. Se já houver outra auditoria rodando ou o teto do dia for atingido, tenta de novo em 10 minutos.

**Ordem de publicação:** publique o executor no Modal **antes** da `main`. O executor novo aceita pedidos do painel antigo, mas o antigo recusa os módulos novos.

## Autorização, denúncias e bloqueios

- O cliente declara a relação com o site (dono, funcionário ou prestador), o responsável e a forma de autorização. Cada auditoria grava essa declaração em `authorization_records`, guardada por 5 anos mesmo depois da exclusão da conta.
- O código (registro TXT, etiqueta `<meta name="blindora">` ou texto na página inicial) é conferido antes de toda auditoria, manual ou automática.
- Testes ativos exigem liberação do administrador para cada site. Prestador precisa anexar a autorização (PDF, PNG ou JPG, até 1 MB). Uma declaração nova cancela a liberação.
- `/denuncia` recebe denúncias sem login. Em `/saas`, com o administrador conectado, a seção **Autorizações e denúncias** libera testes, bloqueia sites (com subdomínios) e suspende contas. O bloqueio impede novas auditorias, mas não interrompe a que já está rodando.
- As tabelas novas estão em `cloudflare/saas-schema.sql` e devem ser criadas no D1 **antes** de publicar.

## Backup, acessos, vazamentos e Microsoft 365

- **Questionário** (`saas-checkup.mjs`): dez perguntas em todos os planos. As respostas ficam em `saas_checkups`, entram na exportação e somem com a conta.
- **Senhas vazadas:** o próprio cliente confere o domínio dele, de graça, no Have I Been Pwned. Consultar domínios de clientes pela API exige o plano Pro deles, pago, por isso não é feito aqui.
- **Contas de teste (`contas`):** as senhas vão no pedido assinado ao executor e não são gravadas no D1. O Modal guarda as entradas das funções por um período curto; por isso o painel pede contas criadas só para o teste.
- **Microsoft 365:** só aparece quando `MS_CLIENT_ID`, `MS_CLIENT_SECRET` e `MS_CALLBACK_URL` existem. O administrador do cliente entra na Microsoft, o token vale só para aquela leitura e não é guardado.
  1. No Microsoft Entra, registre um aplicativo para "contas em qualquer diretório organizacional", com a URL de retorno `https://blindora.artisys.dev/saas` (tipo Web).
  2. Em permissões delegadas do Microsoft Graph, adicione `Policy.Read.All` e `RoleManagement.Read.Directory`.
  3. Crie um segredo e grave os três valores como segredos do Worker.

## Análise do repositório do cliente

Pronta e desligada (`SAAS_GH_CUSTOMERS` ausente): sem a chave, o cliente não vê nada de GitHub e as rotas respondem 404. O painel do dono continua com a conexão dele.

Como funciona:
1. O painel pede ao GitHub um acesso de leitura só daquele repositório, que vale no máximo uma hora, e assina o pedido ao Modal. O acesso não é gravado.
2. `run_repository` copia a versão atual e até 1.000 envios antigos da versão principal, devolve o acesso ao GitHub e roda Gitleaks (versão atual e histórico), OSV-Scanner e Opengrep com `rules/blindora.yaml`. Nada do repositório é instalado nem executado, e a máquina é descartada no fim.
3. O relatório traz regra, arquivo, linha e componente, no máximo 120 achados, os mais graves primeiro. Quando algo ficou de fora, o módulo volta como "conferido em parte" e nada é dado como corrigido.

Limites: Pro 10 por mês, Agência 50, uma por vez em cada conta, 60 por dia no serviço (`SAAS_DAILY_CODE_LIMIT`). Análise que falha não gasta a cota, mas cinco falhas em um dia param a conta até o dia seguinte. Os números ficam em `codePerMonth`, em `saas-plans.mjs`.

Para ligar, nesta ordem:
1. No aplicativo do GitHub, em Permissions, `Contents: Read-only`. Quem já instalou recebe um pedido para aceitar.
2. No aplicativo, em Advanced, "Make public". Enquanto for privado, só o dono consegue instalar.
3. Gravar `SAAS_GH_CUSTOMERS=1` no Worker. A página de venda e os planos passam a mostrar a análise.

## Pagamentos dos outros sistemas da ArtiSys

O Worker expõe o entrypoint interno `pagamentos` (`cloudflare/payments-gateway.mjs`), usado por service binding pela central `pagamentos-artisys-central`. Não há rota pública. Ele cria links e consulta pagamentos no Mercado Pago somente para referências `artisys:`, com valor de R$ 1 a R$ 5.000, e usa o mesmo `MP_ACCESS_TOKEN`: remover ou trocar essa chave afeta também a loja. A mesma porta cria, consulta e cancela assinaturas mensais no cartão (`/preapproval`), sempre com referência `artisys:`; a Débora Lactação usa esse caminho.
