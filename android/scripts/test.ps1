param(
 [string]$Jdk='C:/Program Files/Android/Android Studio/jbr',
 [string]$Sdk=(Join-Path $env:USERPROFILE 'AppData/Local/Android/Sdk'),
 [string]$Work='',
 [string]$JsonJar='',
 [string]$ImageTar='',
 [string]$Apk='',
 [switch]$SshFixture
)
$ErrorActionPreference='Stop';$root=Split-Path -Parent $PSScriptRoot
if(-not $Work){$Work=Join-Path $root 'build/tests'}
New-Item -ItemType Directory -Force -Path $Work,(Join-Path $Work 'classes'),(Join-Path $Work 'tmp')|Out-Null
$lock=Get-Content -LiteralPath (Join-Path $root 'dependencies.lock.json') -Raw|ConvertFrom-Json
if(-not $JsonJar){$JsonJar=Join-Path $Work ('json-'+$lock.testJson.version+'.jar');if(-not(Test-Path -LiteralPath $JsonJar)){Invoke-WebRequest -Uri $lock.testJson.url -OutFile $JsonJar}}
if((Get-FileHash -LiteralPath $JsonJar).Hash.ToLowerInvariant() -ne $lock.testJson.sha256){throw 'Test JSON dependency SHA256 mismatch'}
$android=Join-Path $Sdk 'platforms/android-36/android.jar';$jsch=Join-Path $root 'libs/jsch-2.28.9.jar'
$sourceFiles=@(Get-ChildItem -LiteralPath (Join-Path $root 'app/src/main/java') -Recurse -Filter '*.java' | ForEach-Object FullName)+@(Get-ChildItem -LiteralPath (Join-Path $root 'tests') -Filter '*.java'|ForEach-Object FullName)
$response=Join-Path $Work 'test-sources.args';$sourceFiles|ForEach-Object{'"'+$_.Replace('\','/')+'"'}|Set-Content -LiteralPath $response -Encoding utf8
& (Join-Path $Jdk 'bin/javac.exe') -encoding UTF-8 -source 8 -target 8 -classpath "$JsonJar;$android;$jsch" -d (Join-Path $Work 'classes') "@$response"
if($LASTEXITCODE){throw 'Test compilation failed'}
$cp=(Join-Path $Work 'classes')+";$JsonJar;$android;$jsch"
& (Join-Path $Jdk 'bin/java.exe') "-Djava.io.tmpdir=$Work/tmp" -ea -cp $cp com.axvpn.mobile.ModelTests $ImageTar (Join-Path $root 'app/src/main/assets') $Apk
if($LASTEXITCODE){throw 'Model tests failed'}
if($SshFixture){& (Join-Path $Jdk 'bin/java.exe') -ea -cp $cp com.axvpn.mobile.IntegrationTests;if($LASTEXITCODE){throw 'SSH integration fixture failed'}}
