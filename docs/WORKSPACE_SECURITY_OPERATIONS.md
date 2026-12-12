# Blindora — operações de segurança P14–P19

## Implantação
Reaplique cloudflare/saas-schema.sql após backup do banco. A migração é aditiva e o runtime local a aplica ao iniciar. Não apague dados existentes. Mantenha SAAS_ENABLED=1 apenas em ambiente autorizado. Nenhuma API paga, IA ou serviço comercial é obrigatório.

## P14 — incidentes
Eventos high/critical e eventos medium de segurança, alerta ou HTTP/TLS são agrupados por organização, projeto, coletor, fonte, tipo, resumo, severidade e dia UTC. Duplicatas de evento não incrementam ocorrências. Não correlacionamos dispositivos diferentes por IP ou identidade, pois os coletores atuais não enviam esses dados. A migração cria grupos de eventos anteriores, sem alterar estados existentes. Incidentes podem ser revisados, encerrados e reabertos; nova ocorrência reabre automaticamente. Alterações manuais ficam no histórico. Incidente não equivale a ataque confirmado.

## P15 — alertas
A caixa de notificações mostra grupos não lidos por usuário; nova ocorrência volta a marcar como não lido. As recomendações são procedimentos estáticos de revisão, não execução automática. Use o botão Atualizar incidentes. Entrega externa opcional por resumo diário de e-mail, apenas após verificação e adesão; não há WhatsApp/push/webhook. O resumo informa a quantidade de incidentes abertos, sem logs ou evidências.

## P16 — onboarding e acesso
O administrador autenticado lista e cria organizações, seleciona um cliente e emite código de recuperação. Confirme a identidade e envie o código somente ao canal previamente verificado do titular; não cole em chats públicos nem registre em logs. Código aleatório de uso único, validade de 30 minutos, armazenado apenas como hash. A troca de senha invalida todas as sessões do usuário. Com o relay opcional, o usuário verifica seu endereço cadastrado e pode solicitar recuperação automática. Resposta pública genérica, limitação por IP/conta e código de uso único. Não abre cadastro público. O workspace possui passos iniciais e cadastro de membros. 

## P17 — planos
Core gratuito por padrão, Pro e Agência são classificações comerciais opcionais administradas manualmente. Nenhum plano bloqueia o núcleo, altera limites técnicos ou cria cobrança. O administrador pode registrar cobranças opcionais em BRL, vencimento, descrição, link de checkout externo e estado manual. Nenhum plano ou cobrança suspende o Core. Não há preço definido sem decisão comercial; não há emissão fiscal, conciliação automática nem processamento de cartões.

## P18 — dashboard
Contagens de projetos, ativos, achados abertos, incidentes abertos/críticos, eventos recebidos em 24h, notificações não lidas e coletores que enviaram dados na última hora. São contagens de registros reais, não pontuação de segurança. Ausência de sinais não comprova segurança. Atualização manual.

## P19 — validação
CI existente e novos testes de contrato: correlação e deduplicação, isolamento, histórico, leitura, reabertura, recuperação de senha, invalidação de sessões, planos e autorização administrativa. Playwright usa a API e SQLite reais para cadastrar sensor, receber evento e encerrar incidente. Índices para consultas por workspace e status. Teste de ingestão de 500 eventos distintos e 500 reenvios, com cinco incidentes correlacionados e isolamento de organizações; não mede throughput em produção. Não constitui pentest independente, teste de carga de produção, homologação comercial ou certificação. Pendências P6–P13 permanecem documentadas.

## Rollback
Reverta o commit do aplicativo se necessário; mantenha as tabelas aditivas e o backup. Não restaure dados sem verificar alterações posteriores. A versão anterior não lê os incidentes, mas o trigger continuará registrando eventos enquanto estiver instalado. Para desativar a correlação, o operador pode remover somente o trigger saas_correlate_security_event, sem apagar dados; reative a migração antes de voltar à versão nova.

## E-mail opcional (P15/P16)
Sem SMTP configurado, notificações internas e recuperação administrativa permanecem disponíveis. Para e-mail, configure seu MTA self-hosted (por exemplo Postfix) ou SMTP já existente, explicitamente opcional. Configure SAAS_MAIL_SECRET (segredo aleatório de pelo menos 32 caracteres, nunca em Git), BLINDORA_SMTP_HOST, BLINDORA_SMTP_FROM, BLINDORA_SMTP_PORT, BLINDORA_SMTP_MODE (starttls, tls ou local somente em loopback) e, se necessário, BLINDORA_SMTP_USER/BLINDORA_SMTP_PASSWORD. Execute python3 ops/mail_relay.py; o relay escuta 127.0.0.1:8790. No runtime local configure SAAS_MAIL_RELAY=http://127.0.0.1:8790/mail e o mesmo SAAS_MAIL_SECRET. No Worker use origem HTTPS fixa do relay sob proxy autenticado, com limite de requisições e TLS; não exponha o SMTP sem controle. O cron existente precisa estar configurado para executar a rotina periódica; no local ela roda a cada dez minutos. A entrega depende do SMTP e DNS/SPF/DKIM/DMARC do operador. Não registre códigos em logs. Em caso de falha, a rotina de digest tenta novamente; não há garantia de entrega exatamente uma vez. Para testar sem enviar e-mail real, os testes injetam um transportador e validam conteúdo e isolamento.
 
## Cobrança opcional (P17)
Por padrão não há link de pagamento permitido. Configure SAAS_PAYMENT_ORIGINS com origens HTTPS exatas, separadas por vírgula, apenas se contratar ou operar um checkout externo. Não envie dados de cartão ao Blindora. O administrador registra o valor combinado e confirma o pagamento manualmente após verificar o recebimento. Não é nota fiscal; nenhum serviço de pagamento foi contratado ou ativado.
