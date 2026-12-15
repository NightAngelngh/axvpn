param(
  [string]$Go = 'go',
  [string]$Python = 'python',
  [ValidateSet('arm64','amd64','armv7','armv5')][string[]]$Architectures = @('arm64','amd64')
)
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$locks = Get-Content -LiteralPath (Join-Path $projectRoot 'versions.lock.json') -Raw | ConvertFrom-Json
if ((& $Go env GOVERSION).Trim() -ne $locks.go) { throw "Use pinned Go $($locks.go)" }
$env:CGO_ENABLED = '0'
$env:GOSUMDB = 'sum.golang.org'
$env:GONOSUMDB = ''
$env:GOPRIVATE = ''
$env:GOTOOLCHAIN = 'local'
$env:GOOS = (& $Go env GOHOSTOS).Trim()
$env:GOARCH = (& $Go env GOHOSTARCH).Trim()
$meta = (& $Go mod download -json "github.com/sagernet/sing-box@$($locks.singBox)") | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or $meta.Sum -ne $locks.singBoxModuleSum) { throw 'Core module checksum mismatch' }
if ((Get-FileHash -LiteralPath $meta.Zip -Algorithm SHA256).Hash.ToLower() -ne $locks.singBoxModuleZipSHA256) { throw 'Core source ZIP checksum mismatch' }
if ((Get-FileHash -LiteralPath (Join-Path $projectRoot 'vendor/ca-certificates.crt')).Hash.ToLower() -ne $locks.caSHA256) { throw 'CA checksum mismatch' }
$xrayMeta = (& $Go mod download -json "github.com/xtls/xray-core@$($locks.xrayModule)") | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or $xrayMeta.Sum -ne $locks.xrayModuleSum) { throw 'Xray module checksum mismatch' }
if ((Get-FileHash -LiteralPath $xrayMeta.Zip -Algorithm SHA256).Hash.ToLower() -ne $locks.xrayModuleZipSHA256) { throw 'Xray source ZIP checksum mismatch' }
& $Go -C $projectRoot test ./...
if ($LASTEXITCODE -ne 0) { throw 'Tests failed' }
& $Python (Join-Path $PSScriptRoot 'prepare-shell.py') @Architectures
if ($LASTEXITCODE -ne 0) { throw 'Static shell preparation failed' }
$hostOS = $env:GOOS
$hostArch = $env:GOARCH
foreach ($target in $Architectures) {
  $buildDir = Join-Path $projectRoot "build/$target"
  New-Item -ItemType Directory -Force -Path $buildDir | Out-Null
  $env:GOOS = 'linux'; $env:GOARCH = if($target -in @('armv7','armv5')){'arm'}else{$target}; $env:GOARM=if($target -eq 'armv5'){'5,softfloat'}else{'7'}
  & $Go -C $projectRoot build -trimpath -ldflags '-s -w -buildid=' -o (Join-Path $buildDir 'axvpn') .
  if ($LASTEXITCODE -ne 0) { throw 'Panel build failed' }
  # Minimal registries use official protocol code without modifying upstream.
  # Each nested module has a committed go.mod/go.sum and builds read-only.
  & $Go -C (Join-Path $projectRoot 'cores/sing-box') build -mod=readonly -trimpath -tags $locks.coreTags -ldflags '-s -w -buildid= -X github.com/sagernet/sing-box/constant.Version=1.14.8' -o (Join-Path $buildDir 'sing-box') .
  if ($LASTEXITCODE -ne 0) { throw 'Core build failed' }
  & $Go -C (Join-Path $projectRoot 'cores/xray') build -mod=readonly -trimpath -ldflags '-s -w -buildid=' -o (Join-Path $buildDir 'xray') .
  if ($LASTEXITCODE -ne 0) { throw 'Xray build failed' }
  $env:GOOS = $hostOS; $env:GOARCH = $hostArch
  $imagePath = Join-Path $projectRoot "dist/axvpn-0.4.0-$target.tar"
  & $Go run (Join-Path $PSScriptRoot 'image.go') $target $projectRoot $imagePath
  if ($LASTEXITCODE -ne 0) { throw 'Image build failed' }
}
Get-ChildItem -LiteralPath (Join-Path $projectRoot 'dist') -Filter '*.tar' | Get-FileHash -Algorithm SHA256
