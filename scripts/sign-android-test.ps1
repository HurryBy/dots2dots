param(
    [string]$JavaHome = $env:JAVA_HOME,
    [string]$AndroidHome = $env:ANDROID_HOME
)
$ErrorActionPreference = 'Stop'
$workspace = Split-Path -Parent $PSScriptRoot
$tools = Join-Path $workspace '.tools'
$output = Join-Path $workspace 'dist'
New-Item -ItemType Directory -Path $tools,$output -Force | Out-Null
$env:JAVA_HOME = $JavaHome
$env:PATH = "$JavaHome\bin;" + $env:PATH
$keytool = Join-Path $JavaHome 'bin/keytool.exe'
$buildTools = Join-Path $AndroidHome 'build-tools/35.0.0'
$keystore = Join-Path $tools 'android-local-test.jks'
$passwordFile = Join-Path $tools 'android-local-test-password.txt'
if (!(Test-Path -LiteralPath $keystore)) {
    $random = New-Object byte[] 32
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($random)
    $rng.Dispose()
    [IO.File]::WriteAllText($passwordFile, [Convert]::ToBase64String($random))
    & $keytool -genkeypair -keystore $keystore -storetype JKS -storepass:file $passwordFile -keypass:file $passwordFile -alias d2d-local-test -keyalg RSA -keysize 3072 -validity 3650 -dname 'CN=Dots2Dots Local Test Build, O=Dots2Dots Development, C=CN'
    if ($LASTEXITCODE -ne 0) { throw 'Could not create the local test signing key.' }
}
if (!(Test-Path -LiteralPath $passwordFile)) { throw 'The password for the existing local test key is missing.' }
$source = Join-Path $workspace 'apps/desktop/src-tauri/gen/android/app/build/outputs/apk/universal/release/app-universal-release-unsigned.apk'
$aligned = Join-Path $tools 'android-aligned.apk'
$androidConfig = Get-Content -LiteralPath (Join-Path $workspace 'apps/desktop/src-tauri/tauri.android.conf.json') -Raw | ConvertFrom-Json
$androidVersion = $androidConfig.version
if ($androidVersion -notmatch '^\d+\.\d+\.\d+$') { throw 'Android version must be numeric semver.' }
$signed = Join-Path $output "Dots2Dots-$androidVersion-android-arm64-test.apk"
& (Join-Path $buildTools 'zipalign.exe') -P 16 -f 4 $source $aligned
if ($LASTEXITCODE -ne 0) { throw 'APK alignment failed.' }
& (Join-Path $buildTools 'apksigner.bat') sign --ks $keystore --ks-key-alias d2d-local-test --ks-pass "file:$passwordFile" --v4-signing-enabled false --out $signed $aligned
if ($LASTEXITCODE -ne 0) { throw 'APK signing failed.' }
$verification = & (Join-Path $buildTools 'apksigner.bat') verify --verbose --print-certs $signed
if ($LASTEXITCODE -ne 0) { throw 'APK signature verification failed.' }
$verification | Set-Content -LiteralPath (Join-Path $workspace 'reports/android-signature.txt') -Encoding utf8
& (Join-Path $buildTools 'zipalign.exe') -c -P 16 4 $signed
if ($LASTEXITCODE -ne 0) { throw 'Signed APK alignment verification failed.' }
Write-Output "Verified local-test-signed APK: $signed"
Get-FileHash -LiteralPath $signed -Algorithm SHA256
