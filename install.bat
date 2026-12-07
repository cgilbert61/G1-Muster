@echo off
setlocal enabledelayedexpansion

echo ========================================================================
echo   G1 Muster — One-Click Windows Installer (G1163RT Security Labs)
echo ========================================================================

set "DATA_DIR=%USERPROFILE%\.g1-muster\data"
if not exist "%DATA_DIR%" mkdir "%DATA_DIR%"

for /f "delims=" %%T in ('powershell -NoProfile -Command "[guid]::NewGuid().ToString('N')"') do set "MUSTER_AUTH_TOKEN=%%T"
echo %MUSTER_AUTH_TOKEN% > "%DATA_DIR%\gui-token.txt"

echo [1/4] Pulling or building g1-muster:latest...
docker pull ghcr.io/cgilbert61/g1-muster:latest 2>nul
if errorlevel 1 (
    echo     Pull skipped/unavailable; building local FROM scratch image...
    docker build -t ghcr.io/cgilbert61/g1-muster:latest .
    if errorlevel 1 (
        echo [ERROR] Docker build failed. Ensure Docker Desktop is running.
        exit /b 1
    )
)

echo [2/4] Initializing dual-signed Ed25519 + ML-DSA-65 keys and seed KB...
if not exist "%DATA_DIR%\muster-keys.json" (
    docker run --rm -v "%DATA_DIR%:/data:rw" ghcr.io/cgilbert61/g1-muster:latest keygen --out /data/muster-keys.json --pub /data/muster-pub.json
)
if not exist "%DATA_DIR%\muster-kb.dsse.json" (
    docker run --rm -v "%DATA_DIR%:/data:rw" ghcr.io/cgilbert61/g1-muster:latest kb sign-seed --key /data/muster-keys.json --out /data/muster-kb.dsse.json
)

echo [3/4] Starting g1-muster-gui on http://127.0.0.1:8088 ...
docker rm -f g1-muster-gui >nul 2>&1
docker run -d --name g1-muster-gui --restart unless-stopped ^
  -p 127.0.0.1:8088:8080 ^
  -v "%DATA_DIR%:/data:ro" ^
  -v "%USERPROFILE%:/pc-home:ro" ^
  ghcr.io/cgilbert61/g1-muster:latest gui ^
    --listen 0.0.0.0:8080 ^
    --allow-remote ^
    --auth-token "%MUSTER_AUTH_TOKEN%" ^
    --key /data/muster-keys.json ^
    --kb /data/muster-kb.dsse.json ^
    --kb-pub /data/muster-pub.json

echo [4/4] Polling health endpoint...
for /l %%i in (1,1,15) do (
    powershell -NoProfile -Command "try { $r = Invoke-RestMethod -Uri 'http://127.0.0.1:8088/api/health' -Headers @{Authorization='Bearer %MUSTER_AUTH_TOKEN%'} -TimeoutSec 2; if ($r.status -eq 'ok') { exit 0 } else { exit 1 } } catch { exit 1 }"
    if not errorlevel 1 (
        echo.
        echo [READY] G1 Muster GUI is live at: http://127.0.0.1:8088
        echo [TOKEN] Bearer Token saved to:    %DATA_DIR%\gui-token.txt
        echo [TOKEN] Value:                    %MUSTER_AUTH_TOKEN%
        echo.
        echo TIP: To scan your Windows Certificate Store directly, run the native binary:
        echo      dist\muster.exe gui --listen 127.0.0.1:8089 --key "%DATA_DIR%\muster-keys.json" --kb "%DATA_DIR%\muster-kb.dsse.json" --kb-pub "%DATA_DIR%\muster-pub.json"
        exit /b 0
    )
    timeout /t 1 /nobreak >nul
)

echo [WARN] Container started but health check did not respond within 15s. Check: docker logs g1-muster-gui
exit /b 1
