# Interface do painel do cliente

Vale para `/saas` (`cloudflare/saas-panel.mjs`). A página de venda, o relatório e o painel do dono usam as mesmas cores, com estilo próprio.

## Ideia
O site é um bloco blindado feito de placas. Cada proteção que falta é uma placa laranja fora do lugar.

| Placa | Quando aparece |
| --- | --- |
| Laranja, fora do lugar | Problema com estado Aberto ou Em revisão |
| Clara, fora do lugar | Risco aceito |
| Amarela, encaixada | Marcada como corrigida, falta a próxima auditoria confirmar |
| Clara, encaixada | A ferramenta rodou e não deu alerta, ou a correção foi confirmada |
| Transparente | Ainda não foi conferida |

O número, a lista do Início e as placas saem da mesma função, `problems()`. Achados iguais em vários lugares contam uma vez. A prioridade é a do relatório (`KNOWLEDGE`, em `friendly.mjs`); achado alto ou crítico sobe para "Corrija primeiro". Nunca dizer que o site está seguro.

## Arquivos
- `panel-style.mjs`: cores, letras e componentes.
- `panel-guide.mjs`: título, quem resolve e mensagem pronta de cada proteção.
- `panel-font.mjs`: Archivo (licença OFL), servida pelo próprio Worker.

## Regras
- **Letra:** Archivo. Número estreito e pesado, título largo, texto normal. Nada menor que 14 px.
- **Cor:** grafite para fundo e ação, cinza azulado nas superfícies e links, como na página de venda; laranja só para o que precisa da pessoa; situação sempre com texto junto.
- **Volume:** só em botão, placa e cartão de destaque. Lista é linha simples, sem cartão.
- **Movimento:** só quando mostra algo (placa encaixa, auditoria varre). Respeita a opção de reduzir movimento.
- **Aviso:** diz o que aconteceu, o que muda para a pessoa e qual botão resolve. Mensagem técnica do servidor é traduzida em `SAY`.
- **Pergunta antes de apagar ou liberar:** `askUser()`, nunca `confirm()` ou `prompt()`.
- **Nada some:** função técnica fica em Mais, Área técnica.
- **Computador (900 px ou mais):** bloco e menu fixos à esquerda, conteúdo à direita.
- **Confirmar o site:** o código fica no servidor por 7 dias e volta igual (`showDomain`). Mostrar o nome curto, que é o que a maioria dos painéis de domínio pede, e o completo abaixo.
- **Senha:** regra única em `password.mjs`, mínimo de 10 caracteres e recusa das fáceis de adivinhar.
