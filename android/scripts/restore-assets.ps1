$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$assets=Join-Path $root 'app/src/main/assets'
$base='https://github.com/NightAngelngh/axvpn/releases/download/v0.3.2'
$manifest=Get-Content (Join-Path $assets 'images.json') -Raw | ConvertFrom-Json
New-Item -ItemType Directory -Force (Join-Path $assets 'images') | Out-Null
foreach($arch in @('armv5','arm64','amd64')) {
 $dest=Join-Path $assets ('images/'+$arch+'.tar.gz')
 Invoke-WebRequest ($base+'/axvpn-0.3.2-'+$arch+'.tar.gz') -OutFile $dest
 if((Get-FileHash $dest -Algorithm SHA256).Hash.ToLowerInvariant() -ne $manifest.$arch.gzipSHA256){throw "Image checksum mismatch: $arch"}
}
$source=Join-Path $assets 'axvpn-core-source.zip'
Invoke-WebRequest ($base+'/axvpn-source-0.3.2.zip') -OutFile $source
if((Get-FileHash $source -Algorithm SHA256).Hash.ToLowerInvariant() -ne 'd5967987a84c02213133cc659424ccf0241826446890b047d957fb0600ead3ac'){throw 'Source checksum mismatch'}
