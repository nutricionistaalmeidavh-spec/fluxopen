param([string]$PackageDirectory = "$PSScriptRoot\out")
$ErrorActionPreference='Stop'
Push-Location $PackageDirectory
try {
    $exe=(Resolve-Path .\Blindora.exe).Path
    [void][Reflection.Assembly]::LoadFrom($exe)
    $folder=Join-Path (Get-Location) ('test-'+[guid]::NewGuid())
    $source=New-Item -ItemType Directory -Path "$folder\example" -Force
    $ignored=New-Item -ItemType Directory -Path "$folder\example\node_modules"
    Set-Content -Path "$source\.env" -Value "DEBUG=true`nAPI_KEY=FAKE_DEMO_VALUE_123456" -Encoding UTF8
    Set-Content -Path "$ignored\ignored.env" -Value 'DEBUG=true'
    $report=[Blindora.Review]::Scan($source.FullName,[Threading.CancellationToken]::None)
    if($report.inspected -ne 1 -or $report.skipped -ne 1 -or $report.findings.Count -ne 3){throw "Unexpected review $($report.inspected) $($report.skipped) $($report.findings.Count)"}
    $code=New-Item -ItemType Directory -Path "$folder\code\src" -Force
    Set-Content -Path "$code\a.js" -Value "const x = 1;`nconst password = ""supersecreta123456"";" -Encoding UTF8
    Set-Content -Path "$code\b.js" -Value 'const cfg = { apiKey: "sk_demo_1234567890abcdef" };' -Encoding UTF8
    Set-Content -Path "$code\c.yml" -Value "DB_PASSWORD: abcdefghijkl1234" -Encoding UTF8
    Set-Content -Path "$code\d.properties" -Value "AWS_SECRET_ACCESS_KEY=abcdefghijklmnop1234" -Encoding UTF8
    Set-Content -Path "$code\ok.js" -Value "const password = process.env.DB_PASSWORD_VALUE;`nconst tokenUrl = ""https://example.com/token"";`nconst t = `"`${process.env.TOKEN}`";" -Encoding UTF8
    $found=[Blindora.Review]::Scan("$folder\code",[Threading.CancellationToken]::None).findings
    if($found.Count -ne 4){throw "Unexpected credential rules: $($found.Count)"}
    $first=$found | Where-Object {$_.location -eq 'src/a.js'}
    if($first.line -ne 2 -or $first.severity -ne 'high' -or $first.tool -ne 'blindora'){throw 'Report is not compatible with the panel'}
    $path=[Blindora.Review]::Save($report,"$folder\history")
    if([IO.File]::ReadAllText($path).Contains('FAKE_DEMO_VALUE')){throw 'Content leak'}
    $read=[Blindora.Review]::Import($path)
    if($read.findings.Count -ne 3){throw 'History import failed'}
    [IO.File]::WriteAllText("$folder\batch.json",'{"batches":[{"findings":[{"tool":"trivy","severity":"high","location":"package.json","title":"Example","ruleId":"test"}]}]}')
    if([Blindora.Review]::Import("$folder\batch.json").findings.Count -ne 1){throw 'Batch import failed'}
    $window=New-Object Blindora.Window
    $window.CreateControl()
    $window.Dispose()
    Write-Output 'PASS: window, file review, exclusions, redaction, history, JSON and normalized batch import.'
} finally {
    Pop-Location
}
