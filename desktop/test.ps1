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
