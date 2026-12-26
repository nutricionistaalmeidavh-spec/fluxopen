# Interface dos painéis

Vale para o painel do cliente (`/saas`, em `cloudflare/saas-panel.mjs`) e para o painel do dono (`/`, em `cloudflare/panel.mjs`). Os dois usam `panel-style.mjs`; o do dono só acrescenta o que é dele. A página de venda e o relatório usam as mesmas cores, com estilo próprio.

No painel do dono, o número mostra decisões pendentes (pedidos de testes ativos e denúncias) ou auditorias em andamento, e as placas são só ilustração.

## Ideia
O site é um bloco blindado feito de placas. As placas são as mesmas camadas com ícone da página de venda. Cada proteção que falta é uma placa azul clara fora do lugar, com um ponto na cor da prioridade.

| Placa | Quando aparece |
| --- | --- |
| Azul clara, fora do lugar | Problema com estado Aberto ou Em revisão |
| Grafite, fora do lugar | Risco aceito |
| Azul acinzentada, encaixada | Marcada como corrigida, falta a próxima auditoria confirmar |
| Grafite, encaixada | A ferramenta rodou e não deu alerta, ou a correção foi confirmada |
| Só o contorno | Ainda não foi conferida |

O número, a lista do Início e as placas saem da mesma função, `problems()`. Achados iguais em vários lugares contam uma vez. A prioridade é a do relatório (`KNOWLEDGE`, em `knowledge.mjs`); achado alto ou crítico sobe para "Corrija primeiro". Nunca dizer que o site está seguro.

## Arquivos
- `panel-style.mjs`: cores, letras e componentes.
- `panel-guide.mjs`: o que o cliente lê em cada achado. `GUIDE` tem texto próprio; `SUBJECTS` explica os outros por assunto, e a última regra pega tudo.
- `landing-font.mjs`: Bricolage, a mesma letra da página de venda.

## Relatório baixado
`report-layout.mjs`. Um arquivo só, sem script, com a letra embutida. Usa as cores, as placas, os textos e a ordem do painel.
- **Primeira folha, para o dono:** quantos pontos, por onde começar, quem resolve e se a auditoria terminou.
- **Prioridades:** cada ponto com o que pode acontecer e a mensagem pronta. O técnico fica recolhido.
- **Plano de ação:** separado por quem resolve, com caixa para marcar no papel.
- **Impresso ou em PDF:** folha A4, sem os registros técnicos.

## Regras
- **Letra:** Bricolage, igual à página de venda. Título grande e justo, texto normal. Nada menor que 14 px.
- **Cor:** a mesma da página de venda. Grafite no bloco e no menu, branco na folha, cinza azulado (`--mist`, `--row`) nos quadros. Azul claro (`--sun`) destaca sobre o grafite; azul acinzentado (`--brand`) é a ação sobre o branco. Vermelho e âmbar só em alerta, sempre com texto junto.
- **Volume:** vem das placas e de sombra longa em folha, mensagem e destaque. Botão é liso, sem relevo nem degradê.
- **Movimento:** palavra sobe no título, linha entra em sequência, placa encaixa, auditoria varre. Respeita a opção de reduzir movimento.
- **Problema:** responde, nesta ordem, o que pode acontecer, quem resolve e o que fazer agora. Um botão principal (enviar a mensagem) e um para dizer que já foi corrigido. Outros estados, texto original da ferramenta, termo técnico e "Como corrigir" ficam recolhidos.
- **Texto de achado:** título sem sigla nem inglês, consequência em até três frases e sem afirmar invasão. A sigla só aparece na mensagem para o técnico e nos detalhes. Alerta novo entra em `SUBJECTS`.
- **Aviso:** diz o que aconteceu, o que muda para a pessoa e qual botão resolve. Mensagem técnica do servidor é traduzida em `SAY`.
- **Pergunta antes de apagar ou liberar:** `askUser()`, nunca `confirm()` ou `prompt()`.
- **Nada some:** função técnica fica em Mais, Área técnica.
- **Computador (900 px ou mais):** bloco e menu fixos à esquerda, conteúdo à direita.
- **Confirmar o site:** começa por "Quem cuida do seu site?". Outra pessoa: mensagem pronta para mandar. Eu mesmo: passos do provedor, achado pelos servidores do domínio (`dns-provider.mjs`) e trocável à mão. o código fica no servidor por 7 dias e volta igual (`showDomain`). Mostrar o nome curto, que é o que a maioria dos painéis de domínio pede, e o completo abaixo.
- **Senha:** regra única em `password.mjs`, mínimo de 10 caracteres e recusa das fáceis de adivinhar.

Clientes (`/saas#admin`) abre só com a sessão de dono, sem o login de cliente: primeiro o que espera decisão, depois as contas, e o que é raro fica recolhido.
