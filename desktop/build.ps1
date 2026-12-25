param([string]$OutputDirectory = "$PSScriptRoot\out", [string]$Wix = "wix")
$ErrorActionPreference = "Stop"
$compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$wixPath = (Get-Command $Wix).Source
$build = New-Item -ItemType Directory -Force -Path $OutputDirectory
Push-Location $build.FullName
try {
    Copy-Item -LiteralPath "$PSScriptRoot\..\LICENSE" -Destination LICENSE.txt
    & $compiler /nologo /optimize+ /target:winexe /out:Blindora.exe /reference:System.Web.Extensions.dll "$PSScriptRoot\Blindora.cs" "$PSScriptRoot\Review.cs"
    if ($LASTEXITCODE -ne 0) { throw 'Erro de compilação' }
    & $wixPath build "$PSScriptRoot\Blindora.wxs" -arch x86 -o Blindora-Local-1.1.0.msi
    if ($LASTEXITCODE -ne 0) { throw 'Erro ao gerar MSI' }
    Get-FileHash -Algorithm SHA256 -LiteralPath .\Blindora-Local-1.1.0.msi
} finally {
    Pop-Location
}
