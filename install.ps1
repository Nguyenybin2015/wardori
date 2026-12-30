# Installs the wardori command and its pinned scanners on Windows:
#   irm https://raw.githubusercontent.com/Nguyenybin2015/wardori/main/install.ps1 | iex
# Optional environment variables:
#   WARDORI_VERSION  Release tag such as v0.6.0 (default: latest)
#   WARDORI_BIN      Install directory (default: $env:LOCALAPPDATA\wardori\bin)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail([string]$Message) {
  throw "wardori install: $Message"
}

function Test-WardoriVersion([string]$Version) {
  if ($Version -match '\.\.') {
    Fail "invalid WARDORI_VERSION: $Version"
  }
  if ($Version -notmatch '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$') {
    Fail "invalid WARDORI_VERSION: $Version"
  }
}

function Get-WardoriArch {
  $arch = $null
  try {
    $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
  } catch {
    $arch = $null
  }
  if (-not $arch) {
    if ($env:PROCESSOR_ARCHITEW6432) {
      $arch = $env:PROCESSOR_ARCHITEW6432
    } else {
      $arch = $env:PROCESSOR_ARCHITECTURE
    }
  }
  switch ($arch.ToUpperInvariant()) {
    'X64'   { return 'amd64' }
    'AMD64' { return 'amd64' }
    'ARM64' { return 'arm64' }
    default { Fail "no build for architecture $arch" }
  }
}

function Invoke-Download([string]$Url, [string]$OutFile) {
  if (-not $Url.StartsWith('https://', [System.StringComparison]::OrdinalIgnoreCase)) {
    Fail "refusing non-HTTPS URL: $Url"
  }
  $attempts = 3
  for ($i = 1; $i -le $attempts; $i++) {
    try {
      $params = @{
        Uri             = $Url
        OutFile         = $OutFile
        UseBasicParsing = $true
        ErrorAction     = 'Stop'
      }
      Invoke-WebRequest @params
      return
    } catch {
      if ($i -eq $attempts) {
        Fail "download failed for $Url : $($_.Exception.Message)"
      }
      Start-Sleep -Seconds $i
    }
  }
}

function Assert-NotReparsePoint([string]$Path) {
  if (Test-Path -LiteralPath $Path) {
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
      Fail "refusing to follow symlink or reparse point: $Path"
    }
  }
}

function Main {
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

  $repo = 'https://github.com/Nguyenybin2015/wardori'
  $arch = Get-WardoriArch

  if ($env:WARDORI_BIN) {
    $binDir = $env:WARDORI_BIN
  } elseif ($env:LOCALAPPDATA) {
    $binDir = Join-Path $env:LOCALAPPDATA 'wardori\bin'
  } else {
    $binDir = Join-Path $HOME '.local\bin'
  }

  if ($env:WARDORI_VERSION) {
    Test-WardoriVersion $env:WARDORI_VERSION
    $baseUrl = "$repo/releases/download/$($env:WARDORI_VERSION)"
  } else {
    $baseUrl = "$repo/releases/latest/download"
  }

  $archiveName = "wardori_windows_$arch.zip"
  $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("wardori-install-" + [System.Guid]::NewGuid().ToString('N'))
  $tmpBin = $null

  try {
    New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
    $zipPath = Join-Path $tmpDir $archiveName
    $checksumsPath = Join-Path $tmpDir 'checksums.txt'

    Write-Host "Downloading $baseUrl/$archiveName"
    Invoke-Download "$baseUrl/$archiveName" $zipPath
    Invoke-Download "$baseUrl/checksums.txt" $checksumsPath

    $expected = $null
    foreach ($line in Get-Content -LiteralPath $checksumsPath) {
      $parts = $line.Trim() -split '\s+'
      if ($parts.Count -ge 2) {
        $name = $parts[1].TrimStart('*')
        if ([System.IO.Path]::GetFileName($name) -eq $archiveName) {
          $expected = $parts[0].ToLowerInvariant()
          break
        }
      }
    }
    if (-not $expected -or $expected -notmatch '^[0-9a-f]{64}$') {
      Fail "checksum for $archiveName not found in checksums.txt"
    }

    $actual = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
      Fail "checksum of $archiveName does not match (expected $expected, got $actual)"
    }

    Assert-NotReparsePoint $binDir
    if (-not (Test-Path -LiteralPath $binDir)) {
      New-Item -ItemType Directory -Path $binDir -Force | Out-Null
    }
    $dest = Join-Path $binDir 'wardori.exe'
    Assert-NotReparsePoint $dest
    $tmpBin = Join-Path $binDir (".wardori." + [System.Guid]::NewGuid().ToString('N') + ".tmp")

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [System.IO.Compression.ZipFile]::OpenRead($zipPath)
    try {
      $entry = $null
      foreach ($e in $archive.Entries) {
        $norm = $e.FullName.Replace('\', '/')
        if ($norm.StartsWith('/') -or $norm.Contains('..')) {
          continue
        }
        if ([System.IO.Path]::GetFileName($norm) -ieq 'wardori.exe') {
          $entry = $e
          break
        }
      }
      if (-not $entry) {
        Fail "wardori.exe not found in $archiveName"
      }
      [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $tmpBin, $true)
    } finally {
      $archive.Dispose()
    }

    if (Test-Path -LiteralPath $dest) {
      try {
        Move-Item -LiteralPath $tmpBin -Destination $dest -Force
      } catch {
        $old = "$dest.old"
        if (Test-Path -LiteralPath $old) {
          Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue
        }
        Move-Item -LiteralPath $dest -Destination $old -Force
        try {
          Move-Item -LiteralPath $tmpBin -Destination $dest -Force
          Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue
        } catch {
          Move-Item -LiteralPath $old -Destination $dest -Force -ErrorAction SilentlyContinue
          throw
        }
      }
    } else {
      Move-Item -LiteralPath $tmpBin -Destination $dest -Force
    }
    $tmpBin = $null

    & $dest tools install
    if ($LASTEXITCODE -ne 0) {
      Fail "wardori tools install exited with code $LASTEXITCODE"
    }
    & $dest --version
    if ($LASTEXITCODE -ne 0) {
      Fail "wardori --version exited with code $LASTEXITCODE"
    }

    $pathEntries = ($env:Path -split ';') | ForEach-Object { $_.Trim().TrimEnd('\') }
    $normBin = $binDir.Trim().TrimEnd('\')
    if ($pathEntries -contains $normBin) {
      Write-Host 'Ready. Run: wardori scan .'
    } else {
      Write-Host "Installed to $binDir, which is not in PATH. Add it with:"
      Write-Host "  [Environment]::SetEnvironmentVariable('Path', [Environment]::GetEnvironmentVariable('Path', 'User') + ';$binDir', 'User')"
    }
  } finally {
    if ($tmpBin -and (Test-Path -LiteralPath $tmpBin)) {
      Remove-Item -LiteralPath $tmpBin -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $tmpDir) {
      Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
  }
}

# Called last, so that a download cut short runs nothing.
Main
