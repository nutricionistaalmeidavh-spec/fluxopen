# Blindora Local 1.1.0

Aplicativo independente para Windows 10/11 com .NET Framework 4.8. O instalador MSI é por usuário. Após a instalação, abra **Blindora Local** pelo menu Iniciar. Também é possível executar Blindora.exe diretamente. O aplicativo usa os recursos do Windows e não requer Docker, Node, Python, conta de serviço ou internet.

## Uso

Em **Analisar pasta**, selecione a pasta de um projeto local. A revisão procura marcadores de chaves privadas, possíveis credenciais literais em nomes de configuração comuns, arquivos de ambiente e algumas configurações de desenvolvimento. As regras são heurísticas e podem gerar falsos positivos ou deixar passar problemas. Uma análise sem alertas não comprova segurança.

A análise considera arquivos de texto suportados de até 1 MiB. Ignora links, itens offline, arquivos binários e diretórios como .git, node_modules, vendor, bin, obj, build e dist. A contagem de itens ignorados inclui pastas inteiras e não contabiliza extensões fora do escopo. O histórico em JSON fica em %LOCALAPPDATA%\Blindora\Historico e é preservado na desinstalação. A revisão local guarda os nomes relativos dos arquivos e as recomendações, sem copiar o conteúdo analisado.

**Importar JSON** aceita os relatórios normalizados da Blindora com findings ou batches, até 10 MiB. Importe apenas relatórios preparados para compartilhamento, pois os campos de texto importados são preservados no histórico. **Exportar relatório** salva em JSON, aceito pela área de Achados do painel (inclusive relatórios da versão 1.0.0). A versão desktop não executa os motores externos de análise, auditorias web ou sincronização com o painel hospedado.

## Compilação

Use Windows x64, o compilador C# do .NET Framework e o WiX 4.0.6. Na pasta desktop, execute no PowerShell:

```powershell
dotnet tool install wix --version 4.0.6 --tool-path .\tools --allow-roll-forward
.\build.ps1 -Wix .\tools\wix.exe
```

O diretório out recebe o executável e o MSI. Mantenha o arquivo LICENSE na pasta acima de desktop. Licença MIT.

Para testar a janela, a análise e a importação de relatórios após compilar, execute `powershell.exe -NoProfile -File .\test.ps1` na pasta desktop. Os exemplos ficam em out.
