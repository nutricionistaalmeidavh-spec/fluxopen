# Blindora — integração de proteção (P9–P13)
 
Migração aditiva: reaplique cloudflare/saas-schema.sql. O modo local aplica a migração ao iniciar. Preserve o backup. A área continua opt-in (SAAS_ENABLED=1). Nenhuma dependência paga.
 
## Coletores
No projeto, um responsável cadastra cada fonte em Proteção contínua. Configure BLINDORA_ORIGIN (HTTPS, ou localhost no desenvolvimento) e BLINDORA_AGENT_TOKEN no ambiente do coletor. Não versione credenciais. Cada credencial é exclusiva da fonte e do projeto, expira em 30 dias e pode ser revogada. A tela mostra o último envio, não uma garantia de proteção. Limites: 100 coletores e 20 mil eventos por projeto; a rotação/retensão automatizada ainda não existe.
 
Python 3, biblioteca padrão; execute apenas em máquinas e arquivos autorizados. Exemplos:
 
```sh
python3 ops/security_collector.py agent --confirm-upload
python3 ops/security_collector.py monitor --url https://seu-dominio.example --authorized --confirm-upload
python3 ops/security_collector.py wazuh --file /var/ossec/logs/alerts/alerts.json --confirm-upload
python3 ops/security_collector.py osquery --file /var/log/osquery/osqueryd.results.log --confirm-upload
python3 ops/security_collector.py suricata --file /var/log/suricata/eve.json --confirm-upload
python3 ops/security_collector.py clamav --file /caminho/clamav-scan.log --confirm-upload
```
 
Use arquivos rotacionados ou lotes de até mil eventos. A entrada é JSON por linha, exceto ClamAV (linhas terminadas em FOUND). São exportados IDs de regras, severidades e resumos mínimos; não são exportados logs brutos, caminhos, IPs ou nomes de usuários. O horário original é preservado quando o JSON informa data com fuso ou timestamp Unix; caso contrário representa a coleta. Registros fora da janela de 30 dias são descartados com aviso. A deduplicação usa a identidade do registro por coletor. Integrações externas devem ser instaladas explicitamente pelo administrador.
 
Microsoft Defender: em Windows autorizado, pode usar diretamente python ops/security_collector.py defender --confirm-upload --interval 300. Alternativamente, em PowerShell autorizado, exporte os eventos operacionais para um arquivo JSONL:
 
```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational'; Id=1116,1117,1118,1119,5001,5007; StartTime=(Get-Date).AddHours(-24)} | ForEach-Object { @{Id=$_.Id; RecordId=$_.RecordId; TimeCreated=$_.TimeCreated.ToUniversalTime().ToString('o')} | ConvertTo-Json -Compress } | Set-Content -Encoding utf8 defender.jsonl
python ops/security_collector.py defender --file defender.jsonl --confirm-upload
```
 
Agende explicitamente com cron ou Agendador de Tarefas da máquina autorizada, ou inicie o coletor em primeiro plano com --interval 300. O processo repete a coleta e tenta reenviar o lote pendente com os mesmos IDs; não há spool persistente entre reinicializações. O monitor HTTP usa HEAD, não segue redirecionamentos, verifica TLS e reporta latência e validade do certificado; não é scanner de vulnerabilidades. O coletor não recebe comandos remotos. Não instala antivírus, não intercepta tráfego e não modifica políticas de segurança.
 
Exemplo de agente contínuo autorizado: python3 ops/security_collector.py agent --system-events --confirm-upload --interval 300. A leitura do journal ou Windows Security exige permissão local adequada; falhas são reportadas sem revelar o conteúdo dos logs.

## Estado e limites
P9: monitor HTTP/TLS local, sem agendamento central ou verificação contínua de CVE. P10: inventário básico, coleta nativa opcional de falhas SSH/sudo ou Windows Security e modo contínuo em primeiro plano, sem instalador de serviço. P11–P13: adaptadores de logs e painel; testes com instalações reais e provisionamento de motores pendentes. P6 inclui comparação histórica por ativo, sem IA/cobrança/cadastro público. P7 inclui executor de laboratório Docker, não execução gerenciada externa. P8 inclui template de CI privada, ainda não instalado no repositório de cliente. Não habilitar DAST comercial no executor legado. Não confundir alertas de origem externa com achados confirmados.

## P7 — auditoria privada de laboratório
O operador instala previamente Docker e uma imagem ZAP revisada e fixada por digest. Use somente uma VM de laboratório dedicada, sem dados sensíveis, sem outros serviços e com bloqueio de saída no firewall da VM. Crie uma bridge Docker interna e coloque exclusivamente o container web autorizado nessa rede. Não publique portas. Execute:
```
python3 ops/private_dast.py --network LAB --target ALVO --port 8080 --image IMAGEM_ZAP@sha256:DIGEST_REAL --output relatorio-local.json --authorized
```
A saída é local e pode conter informações do laboratório; não publique. O isolamento Docker não substitui firewall externo nem VM dedicada. O executor não tem conexão com o painel de clientes. Não habilitar execução externa.
 
## P8 — CI privada de código
Copie ops/templates/blindora-private-code.yml para .github/workflows/blindora.yml somente em repositório privado de colaboradores confiáveis. Configure um runner efêmero isolado com label blindora-ephemeral, um checkout confiável de Blindora fora do workspace analisado (BLINDORA_HOME), binários instalados, regras locais (BLINDORA_RULES), origem HTTPS (BLINDORA_ORIGIN), ativo de repositório (BLINDORA_ASSET) e secret FLUXOPEN_RUNNER_TOKEN. Não execute PRs não confiáveis ou de forks. O fluxo analisa push/PR, envia apenas o resultado normalizado e falha se algum motor falhar. Não instala dependências silenciosamente. Ainda exige homologação no runner do cliente.
