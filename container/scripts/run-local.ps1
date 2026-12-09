param([string]$Go='go',[Parameter(Mandatory=$true)][string]$Core,[string]$Xray='',[switch]$HttpDev)
$ErrorActionPreference='Stop'
$projectRoot=Split-Path -Parent $PSScriptRoot
$dataDir=Join-Path $projectRoot 'local-data'
New-Item -ItemType Directory -Force -Path $dataDir | Out-Null
$env:AXVPN_DATA=$dataDir
$env:AXVPN_RUNTIME=Join-Path $dataDir 'run'
$env:AXVPN_CORE=(Resolve-Path -LiteralPath $Core).Path
$env:AXVPN_XRAY=if($Xray){(Resolve-Path -LiteralPath $Xray).Path}else{Join-Path (Split-Path $env:AXVPN_CORE) 'xray.exe'}
$env:AXVPN_PASSWORD_FILE=''
$env:AXVPN_LISTEN='127.0.0.1:7070'
$env:AXVPN_TLS=if($HttpDev){'0'}else{'1'}
$env:AXVPN_DEV_HTTP=if($HttpDev){'1'}else{'0'}
Write-Host $(if($HttpDev){'http://127.0.0.1:8080'}else{'https://127.0.0.1:7070'})
Write-Host 'Первый запуск: admin. Существующий пароль и выбранный выход сохраняются.'
& $Go -C $projectRoot run .
