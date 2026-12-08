param([switch]$Apply)
$ErrorActionPreference = 'Stop'
$workspace = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
$releaseDirectory = [IO.Path]::GetFullPath((Join-Path $workspace 'dist'))
if ($workspace -ne 'D:\develop\dots2dots' -or $releaseDirectory -ne 'D:\develop\dots2dots\dist') { throw 'Unexpected workspace' }
$entries = @(Get-ChildItem -LiteralPath $releaseDirectory | Where-Object {
    $_.Name -match '^(Dots2Dots[-_]0\.1\.[0-8][-_]|dots2dots_0\.1\.[0-8]_|artifact-manifest-0\.1\.[0-8]\.json$|SHA256SUMS-0\.1\.[0-8]\.txt$)'
})
$files = @()
$directories = @()
foreach ($entry in $entries) {
    $children = if ($entry.PSIsContainer) { @($entry) + @(Get-ChildItem -LiteralPath $entry.FullName -Recurse -Force) } else { @($entry) }
    foreach ($child in $children) {
        $absolute = [IO.Path]::GetFullPath($child.FullName)
        if (-not $absolute.StartsWith($releaseDirectory + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) { throw 'Path escaped release directory' }
        if (($child.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Linked release entry requires review' }
        if ($child.PSIsContainer) { $directories += $absolute } else { $files += $absolute }
    }
}
Write-Output "Matched $($entries.Count) old release entries, $($files.Count) files, $($directories.Count) directories."
if ($Apply) {
    # No recursive delete: remove verified individual files, then empty folders.
    foreach ($file in $files) { Remove-Item -LiteralPath $file -Force }
    foreach ($directory in ($directories | Sort-Object Length -Descending)) {
        if (@(Get-ChildItem -LiteralPath $directory -Force).Count -ne 0) { throw "Directory still contains files: $directory" }
        Remove-Item -LiteralPath $directory
    }
}
