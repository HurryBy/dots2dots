param(
    [string]$JavaHome = $env:JAVA_HOME,
    [string]$AndroidHome = $env:ANDROID_HOME,
    [string]$NdkHome = $env:NDK_HOME,
    [string]$ProxyHost = '',
    [int]$ProxyPort = 7890,
    [switch]$UnixPipeWorkaround,
    [switch]$PrebuiltFrontend
)
$ErrorActionPreference = 'Stop'
$workspace = Split-Path -Parent $PSScriptRoot
if (!(Test-Path -LiteralPath (Join-Path $JavaHome 'bin/java.exe'))) { throw 'Set JAVA_HOME to JDK 17 or 21.' }
if (!(Test-Path -LiteralPath (Join-Path $AndroidHome 'platforms/android-35/android.jar'))) { throw 'Install Android SDK platform 35 first.' }
if (!$NdkHome) { $NdkHome = Join-Path $AndroidHome 'ndk/27.2.12479018' }
if (!(Test-Path -LiteralPath $NdkHome)) { throw 'Install NDK 27.2.12479018 first.' }
$env:JAVA_HOME = $JavaHome
$env:ANDROID_HOME = $AndroidHome
$env:NDK_HOME = $NdkHome
$env:PATH = "$env:USERPROFILE\.cargo\bin;$JavaHome\bin;" + $env:PATH
$env:CARGO_BUILD_JOBS = '8'
if ($UnixPipeWorkaround) {
    # Some Windows hosts cannot connect Java's AF_UNIX wakeup pipe. A directory
    # that does not exist makes Java select its supported TCP loopback fallback.
    $udsFallback = (Join-Path $workspace '.tools/unavailable-uds-directory').Replace('\','/')
    if (Test-Path -LiteralPath $udsFallback) { throw 'The AF_UNIX fallback directory must not exist.' }
    $env:JAVA_TOOL_OPTIONS = "$env:JAVA_TOOL_OPTIONS -Djdk.net.unixdomain.tmpdir=$udsFallback -Djava.net.preferIPv4Stack=true"
}
if ($ProxyHost) {
    if ($ProxyHost -notmatch '^[a-zA-Z0-9.-]+$' -or $ProxyPort -lt 1 -or $ProxyPort -gt 65535) { throw 'Invalid build proxy.' }
    $env:GRADLE_OPTS = "$env:GRADLE_OPTS -Dhttp.proxyHost=$ProxyHost -Dhttp.proxyPort=$ProxyPort -Dhttps.proxyHost=$ProxyHost -Dhttps.proxyPort=$ProxyPort -Dhttp.nonProxyHosts=127.0.0.1"
}
Push-Location (Join-Path $workspace 'apps/desktop')
try {
    $buildArgs = @('exec', 'tauri', 'android', 'build', '--', '--apk', '--target', 'aarch64', '--ci')
    if ($PrebuiltFrontend) { $buildArgs += @('--config', 'src-tauri/build-prebuilt.conf.json') }
    & npm @buildArgs
    if ($LASTEXITCODE -ne 0) { throw 'Android build failed.' }
} finally { Pop-Location }
