# Blindora — operações de segurança P14–P19

## Implantação
Reaplique cloudflare/saas-schema.sql após backup do banco. A migração é aditiva e o runtime local a aplica ao iniciar. Não apague dados existentes. Mantenha SAAS_ENABLED=1 apenas em ambiente autorizado. Nenhuma API paga, IA ou serviço comercial é obrigatório.

## P14 — incidentes
Eventos high/critical e eventos medium de segurança, alerta ou HTTP/TLS são agrupados por organização, projeto, coletor, fonte, tipo, resumo, severidade e dia UTC. Duplicatas de evento não incrementam ocorrências. Não correlacionamos dispositivos diferentes por IP ou identidade, pois os coletores atuais não enviam esses dados. A migração cria grupos de eventos anteriores, sem alterar estados existentes. Incidentes podem ser revisados, encerrados e reabertos; nova ocorrência reabre automaticamente. Alterações manuais ficam no histórico. Incidente não equivale a ataque confirmado.

## P15 — alertas
A caixa de notificações mostra grupos não lidos por usuário; nova ocorrência volta a marcar como não lido. As recomendações são procedimentos estáticos de revisão, não execução automática. Use o botão Atualizar incidentes. Não há entrega externa por e-mail/WhatsApp, push ou webhook nesta rodada; nenhuma conta paga é necessária.

## P16 — onboarding e acesso
O administrador autenticado lista e cria organizações, seleciona um cliente e emite código de recuperação. Confirme a identidade e envie o código somente ao canal previamente verificado do titular; não cole em chats públicos nem registre em logs. Código aleatório de uso único, validade de 30 minutos, armazenado apenas como hash. A troca de senha invalida todas as sessões do usuário. O fluxo não envia e-mail automaticamente e não abre cadastro público. Não há verificação automática de propriedade do e-mail. O workspace possui passos iniciais e cadastro de membros. 

## P17 — planos
Core gratuito por padrão, Pro e Agência são classificações comerciais opcionais administradas manualmente. Nenhum plano bloqueia o núcleo, altera limites técnicos ou cria cobrança. Não existe integração com gateway ou faturamento nesta rodada. Não há preço definido sem decisão do responsável comercial.

## P18 — dashboard
Contagens de projetos, ativos, achados abertos, incidentes abertos/críticos, eventos recebidos em 24h, notificações não lidas e coletores que enviaram dados na última hora. São contagens de registros reais, não pontuação de segurança. Ausência de sinais não comprova segurança. Atualização manual.

## P19 — validação
CI existente e novos testes de contrato: correlação e deduplicação, isolamento, histórico, leitura, reabertura, recuperação de senha, invalidação de sessões, planos e autorização administrativa. Playwright usa a API e SQLite reais para cadastrar sensor, receber evento e encerrar incidente. Índices para consultas por workspace e status. Não constitui pentest independente, teste de carga de produção, homologação comercial ou certificação. Pendências P6–P13 permanecem documentadas.

## Rollback
Reverta o commit do aplicativo se necessário; mantenha as tabelas aditivas e o backup. Não restaure dados sem verificar alterações posteriores. A versão anterior não lê os incidentes, mas o trigger continuará registrando eventos enquanto estiver instalado. Para desativar a correlação, o operador pode remover somente o trigger saas_correlate_security_event, sem apagar dados; reative a migração antes de voltar à versão nova.
