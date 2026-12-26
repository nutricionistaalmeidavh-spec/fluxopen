# Blindora: serviço gerenciado (P20 a P22)

## Como funciona
1. O cliente cadastra o site e publica um registro TXT no DNS.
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
| `PUBLIC_ORIGIN` | Endereço do painel, usado no monitoramento automático |
| `SAAS_SIGNUP` | `1` abre o cadastro público. Desligado por padrão |
| `SAAS_DAILY_SCAN_LIMIT` | Teto diário de auditorias de todos os clientes (padrão 60), protege o custo do Modal |
| `AI` (binding) e `AI_MODEL` | Assistente no Workers AI. Padrão `@cf/zai-org/glm-4.7-flash` |
| `LEGAL_NAME`, `LEGAL_DOCUMENT`, `LEGAL_EMAIL` | Identificação nos termos e na política de privacidade |
| `ASAAS_API_KEY`, `ASAAS_WEBHOOK_TOKEN` (secrets), `ASAAS_BASE_URL` | Assinatura. O padrão é o ambiente de testes do Asaas; em produção use `https://api.asaas.com/v3` |

Em produção, a cobrança passa pela central de pagamentos da ArtiSys (service binding `PAYMENTS`), que guarda a chave do Asaas. O Blindora confere os pagamentos a cada minuto e não precisa de chave nem de webhook próprios. As variáveis acima valem para quem instala por conta própria.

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
- Nuclei usa exposições, configurações incorretas, takeovers e CVEs de 2025 e 2026, a 10 requisições por segundo, por até 15 minutos.
- As credenciais dos coletores vencem em 30 dias e precisam ser renovadas.
