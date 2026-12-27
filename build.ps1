# Сборка FileShare Web на Windows 10/11.
# Нужны: Go 1.24+ и NSIS 3 (см. installer\README.txt или ниже), ffmpeg.exe в папке installer\.
# caddy.exe скачивается автоматически. Запуск: build.cmd  (или: powershell -ExecutionPolicy Bypass -File build.ps1)
# Версию Caddy можно задать: $env:CADDY_VERSION="2.11.4"; .\build.ps1

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Set-Location -LiteralPath $PSScriptRoot
$inst = Join-Path $PSScriptRoot 'installer'

function Fail($msg) { Write-Host "ОШИБКА: $msg" -ForegroundColor Red; exit 1 }

# --- Go ---
$go = Get-Command go -ErrorAction SilentlyContinue
if (-not $go -and (Test-Path 'C:\Program Files\Go\bin\go.exe')) { $go = Get-Item 'C:\Program Files\Go\bin\go.exe' }
if (-not $go) { Fail 'Go не найден. Установите: winget install GoLang.Go  (или https://go.dev/dl/), затем откройте новое окно.' }
$goExe = if ($go.Source) { $go.Source } else { $go.FullName }
Write-Host "Go: $(& $goExe version)"

# --- NSIS ---
$mk = Get-Command makensis -ErrorAction SilentlyContinue
$mkExe = if ($mk) { $mk.Source } else {
    @('C:\Program Files (x86)\NSIS\makensis.exe', 'C:\Program Files\NSIS\makensis.exe') | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $mkExe) { Fail 'NSIS не найден. Установите: winget install NSIS.NSIS  (или https://nsis.sourceforge.io/Download)' }

# --- зависимости и сборка fileshare.exe ---
if (-not (Test-Path 'go.sum')) {
    Write-Host 'Загрузка зависимостей (go mod tidy)...'
    & $goExe mod tidy
    if ($LASTEXITCODE -ne 0) { Fail 'go mod tidy завершился с ошибкой' }
}
Write-Host 'Сборка fileshare.exe...'
$env:GOOS = 'windows'; $env:GOARCH = 'amd64'; $env:CGO_ENABLED = '0'
& $goExe build -trimpath -ldflags '-s -w' -o (Join-Path $inst 'fileshare.exe') .
if ($LASTEXITCODE -ne 0) { Fail 'сборка Go завершилась с ошибкой' }

# --- ffmpeg ---
if (-not (Test-Path (Join-Path $inst 'ffmpeg.exe'))) {
    Fail 'Положите ffmpeg.exe (сборка FFmpeg для Windows x64 с libx264) в папку installer\'
}

# --- Caddy ---
$caddy = Join-Path $inst 'caddy.exe'
$caddyLic = Join-Path $inst 'CADDY-LICENSE.txt'
if (-not (Test-Path $caddy)) {
    $ver = $env:CADDY_VERSION
    if (-not $ver) {
        try {
            $rel = Invoke-RestMethod -UseBasicParsing 'https://api.github.com/repos/caddyserver/caddy/releases/latest'
            $ver = $rel.tag_name.TrimStart('v')
        } catch { $ver = '2.11.4' }
    }
    Write-Host "Скачиваю Caddy $ver для Windows x64..."
    $tmp = Join-Path $env:TEMP ("caddy_" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp | Out-Null
    $zip = Join-Path $tmp 'caddy.zip'
    Invoke-WebRequest -UseBasicParsing -OutFile $zip "https://github.com/caddyserver/caddy/releases/download/v$ver/caddy_${ver}_windows_amd64.zip"
    Expand-Archive -LiteralPath $zip -DestinationPath $tmp -Force
    Copy-Item (Join-Path $tmp 'caddy.exe') $caddy -Force
    Copy-Item (Join-Path $tmp 'LICENSE') $caddyLic -Force
    Remove-Item -Recurse -Force $tmp
}
if (-not (Test-Path $caddyLic)) { Fail 'Нет installer\CADDY-LICENSE.txt (файл LICENSE из архива Caddy)' }

# --- установщик ---
Write-Host 'Сборка установщика...'
Push-Location $inst
& $mkExe /V2 installer.nsi
$rc = $LASTEXITCODE
Pop-Location
if ($rc -ne 0) { Fail 'makensis завершился с ошибкой' }
$out = Get-ChildItem $inst -Filter 'FileShareWeb-Setup-*.exe' | Sort-Object LastWriteTime -Descending | Select-Object -First 1
Write-Host "Готово: $($out.FullName)" -ForegroundColor Green
