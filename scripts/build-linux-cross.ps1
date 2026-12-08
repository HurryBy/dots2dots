$ErrorActionPreference = 'Stop'
$workspace = Split-Path -Parent $PSScriptRoot
$sysroot = (Join-Path $workspace '.tools/linux-sysroot').Replace('\','/')
$pkgconf = Join-Path $workspace '.tools/pkgconf-build/pkgconf.exe'
if (!(Test-Path -LiteralPath $pkgconf)) { throw 'Build pkgconf with Meson first (see docs/BUILD.md).' }
$wrapper = Join-Path $workspace '.tools/pkg-config-cross.cmd'
[IO.File]::WriteAllText($wrapper, "@echo off`r`n`"$pkgconf`" --dont-define-prefix %*`r`n")
$env:PKG_CONFIG = $wrapper
$env:PKG_CONFIG_ALLOW_CROSS = '1'
$env:PKG_CONFIG_SYSROOT_DIR = $sysroot
$env:PKG_CONFIG_LIBDIR = "$sysroot/usr/lib/x86_64-linux-gnu/pkgconfig;$sysroot/usr/share/pkgconfig;$sysroot/usr/lib/pkgconfig"
$env:PKG_CONFIG_ALLOW_SYSTEM_LIBS = '1'
$env:PKG_CONFIG_ALLOW_SYSTEM_CFLAGS = '1'
$zigDir = python -c 'import ziglang,pathlib;print(pathlib.Path(ziglang.__file__).parent)'
$env:PATH = "$env:USERPROFILE\.cargo\bin;$zigDir;" + $env:PATH
$env:CARGO_BUILD_JOBS = '8'
$env:RUSTFLAGS = "-L native=$sysroot/usr/lib/x86_64-linux-gnu -L native=$sysroot/lib/x86_64-linux-gnu"
Push-Location $workspace
try {
    & $pkgconf --dont-define-prefix --modversion gtk+-3.0 webkit2gtk-4.1
    cargo zigbuild --release --target x86_64-unknown-linux-gnu.2.39 -p dots2dots-app -p d2d-cli --features dots2dots-app/custom-protocol
    if ($LASTEXITCODE -ne 0) { throw 'Linux cross-build failed' }
} finally { Pop-Location }
