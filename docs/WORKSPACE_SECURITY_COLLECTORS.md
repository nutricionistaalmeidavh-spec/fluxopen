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
 
Use arquivos rotacionados ou lotes de até mil eventos. A entrada é JSON por linha, exceto ClamAV (linhas terminadas em FOUND). São exportados IDs de regras, severidades e resumos mínimos; não são exportados logs brutos, caminhos, IPs ou nomes de usuários. Os horários representam a coleta, não necessariamente a origem do evento. A deduplicação usa a identidade do registro por coletor. Integrações externas devem ser instaladas explicitamente pelo administrador.
 
Microsoft Defender: em PowerShell autorizado, exporte os eventos operacionais para um arquivo JSONL:
 
```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational'; Id=1116,1117,1118,1119,5001,5007; StartTime=(Get-Date).AddHours(-24)} | ForEach-Object { @{Id=$_.Id; RecordId=$_.RecordId; TimeCreated=$_.TimeCreated.ToUniversalTime().ToString('o')} | ConvertTo-Json -Compress } | Set-Content -Encoding utf8 defender.jsonl
python ops/security_collector.py defender --file defender.jsonl --confirm-upload
```
 
Agende explicitamente com cron ou Agendador de Tarefas da máquina autorizada. O monitor HTTP usa HEAD, não segue redirecionamentos, verifica TLS e reporta latência e validade do certificado; não é scanner de vulnerabilidades. O coletor não recebe comandos remotos. Não instala antivírus, não intercepta tráfego e não modifica políticas de segurança.
 
## Estado e limites
P9: monitor HTTP/TLS local, sem agendamento central ou verificação contínua de CVE. P10: inventário básico, não serviço residente. P11–P13: adaptadores de logs e painel; testes com instalações reais e provisionamento de motores pendentes. P6–P8 não são concluídos por esta entrega. Não habilitar DAST comercial no executor legado. Não confundir alertas de origem externa com achados confirmados.
