param([string]$OutputDirectory = 'dist')

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Push-Location $root
try {
    $hostLine = (& rustc -vV | Where-Object { $_ -like 'host:*' })
    if ($LASTEXITCODE -ne 0 -or $hostLine -ne 'host: x86_64-pc-windows-msvc') {
        throw 'Packaging requires the x86_64-pc-windows-msvc Rust toolchain.'
    }
    $dirty = & git status --porcelain --untracked-files=normal
    if ($LASTEXITCODE -ne 0 -or $dirty) { throw 'Package from a clean source checkout.' }
    $commit = (& git rev-parse HEAD).Trim()
    if ($LASTEXITCODE -ne 0 -or $commit -notmatch '^[0-9a-f]{40}$') { throw 'Cannot identify source commit.' }
    $metadata = & cargo metadata --locked --no-deps --format-version 1 | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) { throw 'Cannot read workspace metadata.' }
    $version = @($metadata.packages | Where-Object { $_.name -eq 'miaovps-cli' })[0].version
    if ($version -notmatch '^\d+\.\d+\.\d+$') { throw 'Unexpected package version.' }

    $scratch = Join-Path ([IO.Path]::GetTempPath()) ('miaovps-package-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $scratch | Out-Null
    try {
        $archive = Join-Path $scratch 'wintun.zip'
        Invoke-WebRequest -Uri 'https://www.wintun.net/builds/wintun-0.14.1.zip' -OutFile $archive
        $expected = '07C256185D6EE3652E09FA55C0B673E2624B565E02C4B9091C79CA7D2F24EF51'
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $archive).Hash -ne $expected) { throw 'Wintun archive checksum mismatch.' }
        Expand-Archive -LiteralPath $archive -DestinationPath $scratch
        $dll = Join-Path $scratch 'wintun\bin\amd64\wintun.dll'
        if ((Get-AuthenticodeSignature -LiteralPath $dll).Status -ne 'Valid') { throw 'Wintun signature is invalid.' }

        & cargo build --release --locked -p miaovps-cli
        if ($LASTEXITCODE -ne 0) { throw 'Windows release build failed.' }
        $name = "miaovps-$version-x86_64-pc-windows-msvc"
        $bundle = Join-Path $scratch $name
        New-Item -ItemType Directory -Path $bundle | Out-Null
        Copy-Item -LiteralPath 'target\release\miaovps.exe', $dll, 'LICENSE' -Destination $bundle
        Copy-Item -LiteralPath (Join-Path $scratch 'wintun\LICENSE.txt') -Destination (Join-Path $bundle 'WINTUN-LICENSE.txt')
        Copy-Item -LiteralPath 'docs\windows-client.md' -Destination (Join-Path $bundle 'README.md')
        [IO.File]::WriteAllText((Join-Path $bundle 'SOURCE-COMMIT.txt'), "$commit`n")
        New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
        $output = Join-Path (Resolve-Path $OutputDirectory).Path "$name.zip"
        if (Test-Path -LiteralPath $output) { throw "Package already exists: $output" }
        Compress-Archive -LiteralPath $bundle -DestinationPath $output
        Write-Output "Package: $output"
        Write-Output "Source commit: $commit"
        Write-Output "SHA256: $((Get-FileHash -Algorithm SHA256 -LiteralPath $output).Hash)"
    } finally {
        if ((Split-Path -Parent $scratch) -ne [IO.Path]::GetTempPath().TrimEnd('\')) { throw 'Unsafe temporary path.' }
        Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction SilentlyContinue
    }
} finally {
    Pop-Location
}
