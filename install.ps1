& {
    $ErrorActionPreference = 'Stop'
    $cpu = $env:PROCESSOR_ARCHITEW6432
    if (!$cpu) { $cpu = $env:PROCESSOR_ARCHITECTURE }
    switch ($cpu) {
        'AMD64' { $arch = 'amd64' }
        'ARM64' { $arch = 'arm64' }
        default { throw "Unsupported CPU: $cpu" }
    }

    $dir = $env:SCONNECT_INSTALL_DIR
    if (!$dir) { $dir = Join-Path $env:LOCALAPPDATA 'sconnect\bin' }
    $target = Join-Path $dir 'sconnect.exe'
    $tmp = Join-Path $dir ([guid]::NewGuid().ToString())
    [IO.Directory]::CreateDirectory($tmp) | Out-Null
    try {
        $url = 'https://github.com/hazicy/sangfor-connect/releases/latest/download'
        $zip = Join-Path $tmp 'release.zip'
        Write-Host "Downloading sconnect for windows/$arch..."
        Invoke-WebRequest -UseBasicParsing "$url/sconnect-windows-$arch.zip" -OutFile $zip
        Expand-Archive -LiteralPath $zip -DestinationPath $tmp
        $exe = Join-Path $tmp 'sconnect.exe'
        if (!(Get-Item -LiteralPath $exe).Length) { throw 'Empty executable' }
        if ([IO.File]::Exists($target)) {
            try { [IO.File]::Replace($exe, $target, (Join-Path $tmp "previous.exe")) }
            catch { throw "Cannot replace $target. Stop sconnect and retry. $_" }
        } else {
            [IO.File]::Move($exe, $target)
        }
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force
    }

    Write-Host "Installed $target"
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (($userPath -split ';') -notcontains $dir) {
        [Environment]::SetEnvironmentVariable('Path', ((@($dir, $userPath) -ne '') -join ';'), 'User')
    }
    if (($env:Path -split ';') -notcontains $dir) { $env:Path = "$dir;$env:Path" }
}
