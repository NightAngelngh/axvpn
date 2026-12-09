$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$assets=Join-Path $root 'app/src/main/assets'
$base='https://github.com/NightAngelngh/axvpn/releases/download/v0.3.1'
$manifest=Get-Content (Join-Path $assets 'images.json') -Raw | ConvertFrom-Json
New-Item -ItemType Directory -Force (Join-Path $assets 'images') | Out-Null
foreach($arch in @('armv5','arm64','amd64')) {
 $dest=Join-Path $assets ('images/'+$arch+'.tar.gz')
 Invoke-WebRequest ($base+'/axvpn-0.3.1-'+$arch+'.tar.gz') -OutFile $dest
 if((Get-FileHash $dest -Algorithm SHA256).Hash.ToLowerInvariant() -ne $manifest.$arch.gzipSHA256){throw "Image checksum mismatch: $arch"}
}
$source=Join-Path $assets 'axvpn-core-source.zip'
Invoke-WebRequest ($base+'/axvpn-source-0.3.1.zip') -OutFile $source
if((Get-FileHash $source -Algorithm SHA256).Hash.ToLowerInvariant() -ne 'ef5345cde8a02158104d44d9a30aca1478e070b7ed091481666fdcafde092224'){throw 'Source checksum mismatch'}
