param([string]$Go='go',[string]$Core='', [string]$Xray='', [switch]$Network)
$ErrorActionPreference='Stop'
$projectRoot=Split-Path -Parent $PSScriptRoot
$env:AXVPN_TEST_CORE=$Core
$env:AXVPN_TEST_XRAY=$Xray
$env:AXVPN_TEST_NETWORK=if($Network){'1'}else{'0'}
& $Go -C $projectRoot test -v ./...
if($LASTEXITCODE -ne 0){throw 'Tests failed'}
