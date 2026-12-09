param(
 [string]$Jdk='C:/Program Files/Android/Android Studio/jbr',
 [string]$Sdk=(Join-Path $env:USERPROFILE 'AppData/Local/Android/Sdk'),
 [string]$Work='',
 [string]$KeyStore='',
 [string]$KeyAlias='axvpn',
 [string]$StorePassword='android'
)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
if(-not $Work){$Work=Join-Path $root 'build'}
if(-not $KeyStore){$KeyStore=Join-Path $Work 'local-test-signing.jks'}
$lock=Get-Content -LiteralPath (Join-Path $root 'dependencies.lock.json') -Raw | ConvertFrom-Json
$bt=Join-Path $Sdk ('build-tools/'+$lock.buildTools)
$android=Join-Path $Sdk ('platforms/android-'+$lock.androidSdk+'/android.jar')
$java=Join-Path $Jdk 'bin/java.exe';$javac=Join-Path $Jdk 'bin/javac.exe';$jar=Join-Path $Jdk 'bin/jar.exe'
$jsch=Join-Path $root ('libs/jsch-'+$lock.jsch.version+'.jar')
if((Get-FileHash -LiteralPath $jsch).Hash.ToLowerInvariant() -ne $lock.jsch.sha256){throw 'JSch SHA256 mismatch'}
foreach($p in @('classes','gen','dex','compiled-res')){New-Item -ItemType Directory -Force -Path (Join-Path $Work $p)|Out-Null}
New-Item -ItemType Directory -Force -Path (Join-Path $Work 'tmp')|Out-Null
$env:TMP=Join-Path $Work 'tmp';$env:TEMP=$env:TMP
& (Join-Path $bt 'aapt2.exe') compile --dir (Join-Path $root 'app/src/main/res') -o (Join-Path $Work 'res.zip')
if($LASTEXITCODE){throw 'Resource compile failed'}
& (Join-Path $bt 'aapt2.exe') link -I $android --manifest (Join-Path $root 'app/src/main/AndroidManifest.xml') --java (Join-Path $Work 'gen') --min-sdk-version 26 --target-sdk-version 36 -A (Join-Path $root 'app/src/main/assets') -0 gz -0 zip -o (Join-Path $Work 'resources.apk') (Join-Path $Work 'res.zip')
if($LASTEXITCODE){throw 'Resource link failed'}
$sources=@(Get-ChildItem -LiteralPath (Join-Path $root 'app/src/main/java') -Recurse -Filter '*.java' | ForEach-Object FullName)+@(Get-ChildItem -LiteralPath (Join-Path $Work 'gen') -Recurse -Filter '*.java' | ForEach-Object FullName)
$argsFile=Join-Path $Work 'sources.args';$sources | ForEach-Object {'"'+$_.Replace('\','/')+'"'} | Set-Content -LiteralPath $argsFile -Encoding utf8
& $javac -encoding UTF-8 -source 8 -target 8 -classpath "$android;$jsch" -d (Join-Path $Work 'classes') "@$argsFile"
if($LASTEXITCODE){throw 'Java compilation failed'}
& $jar ("-J-Djava.io.tmpdir="+$env:TMP) cf (Join-Path $Work 'classes.jar') -C (Join-Path $Work 'classes') .
if($LASTEXITCODE){throw 'Class JAR failed'}
# D8 consumes the Java8 base classes; optional multi-release JVM classes are not
# Android implementations. Keep the unmodified upstream JAR and SHA in source.
Add-Type -AssemblyName System.IO.Compression.FileSystem
$baseJar=Join-Path $Work 'jsch-android-base.jar'
if(Test-Path -LiteralPath $baseJar){Remove-Item -LiteralPath $baseJar}
$sourceJar=[System.IO.Compression.ZipFile]::OpenRead($jsch)
$targetJar=[System.IO.Compression.ZipFile]::Open($baseJar,[System.IO.Compression.ZipArchiveMode]::Create)
try{foreach($entry in $sourceJar.Entries){if($entry.FullName.StartsWith('META-INF/versions/') -or $entry.FullName -match '^META-INF/.*\.(SF|RSA|DSA)$'){continue};$target=$targetJar.CreateEntry($entry.FullName);$from=$entry.Open();$to=$target.Open();try{$from.CopyTo($to)}finally{$from.Dispose();$to.Dispose()}}}finally{$sourceJar.Dispose();$targetJar.Dispose()}
& $java ("-Djava.io.tmpdir="+$env:TMP) -cp (Join-Path $bt 'lib/d8.jar') com.android.tools.r8.D8 --lib $android --min-api 26 --output (Join-Path $Work 'dex') (Join-Path $Work 'classes.jar') $baseJar
if($LASTEXITCODE){throw 'D8 failed'}
$raw=Join-Path $Work 'raw.apk';Copy-Item -LiteralPath (Join-Path $Work 'resources.apk') -Destination $raw -Force
$zip=[System.IO.Compression.ZipFile]::Open($raw,[System.IO.Compression.ZipArchiveMode]::Update)
try{foreach($dex in Get-ChildItem -LiteralPath (Join-Path $Work 'dex') -Filter '*.dex'){[System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip,$dex.FullName,$dex.Name)|Out-Null}}finally{$zip.Dispose()}
# Windows aapt2 can emit backslashes in nested asset names. Android and Java
# look up literal '/' paths; rebuild the ZIP with canonical entry names before
# alignment/signing. Python ZipInfo on Windows normalizes names and hid this.
$normalized=Join-Path $Work 'normalized.apk'
if(Test-Path -LiteralPath $normalized){Remove-Item -LiteralPath $normalized}
$fromZip=[System.IO.Compression.ZipFile]::OpenRead($raw)
$toZip=[System.IO.Compression.ZipFile]::Open($normalized,[System.IO.Compression.ZipArchiveMode]::Create)
$seen=[System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
try{foreach($entry in $fromZip.Entries){
 $name=$entry.FullName.Replace('\','/')
 if(-not $seen.Add($name)){throw "Duplicate normalized APK entry: $name"}
 $level=if($name -eq 'resources.arsc' -or $name.EndsWith('.gz') -or $name.EndsWith('.zip')){[System.IO.Compression.CompressionLevel]::NoCompression}else{[System.IO.Compression.CompressionLevel]::Optimal}
 $to=$toZip.CreateEntry($name,$level);$src=$entry.Open();$dst=$to.Open()
 try{$src.CopyTo($dst)}finally{$src.Dispose();$dst.Dispose()}
}}finally{$fromZip.Dispose();$toZip.Dispose()}
& (Join-Path $bt 'zipalign.exe') -f -p 4 $normalized (Join-Path $Work 'aligned.apk')
if($LASTEXITCODE){throw 'zipalign failed'}
if(-not(Test-Path -LiteralPath $KeyStore)){
 & (Join-Path $Jdk 'bin/keytool.exe') -genkeypair -keystore $KeyStore -storepass $StorePassword -keypass $StorePassword -alias $KeyAlias -dname 'CN=AxVPN Local Build' -keyalg RSA -keysize 3072 -validity 3650
 if($LASTEXITCODE){throw 'Local signing key creation failed'}
}
New-Item -ItemType Directory -Force -Path (Join-Path $root 'dist')|Out-Null
$apk=Join-Path $root 'dist/AxVPN-Master-0.1.6.apk'
& $java -jar (Join-Path $bt 'lib/apksigner.jar') sign --ks $KeyStore --ks-key-alias $KeyAlias --ks-pass ("pass:"+$StorePassword) --key-pass ("pass:"+$StorePassword) --out $apk (Join-Path $Work 'aligned.apk')
if($LASTEXITCODE){throw 'APK signing failed'}
& $java -jar (Join-Path $bt 'lib/apksigner.jar') verify --verbose $apk
if($LASTEXITCODE){throw 'APK signature verification failed'}
$sha=(Get-FileHash -LiteralPath $apk).Hash.ToLowerInvariant();Set-Content -LiteralPath ($apk+'.sha256') -Value ($sha+'  '+(Split-Path -Leaf $apk)) -Encoding ascii
Write-Output ('APK: '+$apk);Write-Output ('SHA256: '+$sha)
