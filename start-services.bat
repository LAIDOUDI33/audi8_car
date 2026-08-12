@echo off
REM ============================================================================
REM Enterprise Security Audit Platform - Windows Startup Script
REM ============================================================================
setlocal enabledelayedexpansion

set "SCRIPT_DIR=%~dp0"
set "SERVICES_DIR=%SCRIPT_DIR%mini-services"
set "LOG_DIR=%SCRIPT_DIR%logs"
set "PID_DIR=%SCRIPT_DIR%pids"

REM Create directories
if not exist "%LOG_DIR%" mkdir "%LOG_DIR%"
if not exist "%PID_DIR%" mkdir "%PID_DIR%"

echo.
echo ╔══════════════════════════════════════════════════════════════╗
echo ║     Enterprise Security Audit Platform - Service Starter      ║
echo ╚══════════════════════════════════════════════════════════════╝
echo.

REM Check if bun is installed
where bun >nul 2>&1
if %ERRORLEVEL% NEQ 0 (
    echo [ERROR] Bun is not installed!
    echo.
    echo Please install Bun first:
    echo   npm install -g bun
    echo.
    echo Or download from: https://bun.sh
    goto :eof
)

echo [OK] Bun runtime found
echo.

REM Parse arguments
set "ACTION=%~1"
if "%ACTION%"=="" set "ACTION=start"
if "%ACTION%"=="help" goto :usage
if "%ACTION%"=="list" goto :list_services
if "%ACTION%"=="start" goto :start_service
if "%ACTION%"=="stop" goto :stop_all
if "%ACTION%"=="status" goto :status

:usage
echo Usage: %~nx0 [service-name]
echo.
echo Available services:
echo   port-scanner        - TCP/UDP Port Scanner (3008)
echo   ssrf-scanner        - SSRF Vulnerability Scanner (3042)
echo   xss-scanner         - XSS Vulnerability Scanner (3010)
echo   sqli-scanner        - SQL Injection Scanner (3011)
echo   csrf-scanner        - CSRF Vulnerability Scanner (3012)
echo   xxe-scanner         - XXE Vulnerability Scanner (3014)
echo   cmdi-scanner         - Command Injection Scanner (3044)
echo   path-traversal-scanner - Path Traversal Scanner (3045)
echo   headers-scanner     - Security Headers Scanner (3026)
echo   tls-analyzer        - TLS/SSL Analyzer (3057)
echo   web-scanner         - Web Application Scanner (3025)
echo   directory-buster    - Directory Buster (3030)
echo   subdomain-scanner   - Subdomain Scanner (3060)
echo   dns-enumerator      - DNS Enumeration (3017)
echo   waf-detector        - WAF Detection (3053)
echo   brute-forcer         - Brute Force Tool (3050)
echo   hash-cracker         - Hash Cracker (3051)
echo   api-scanner         - API Security Scanner (3052)
echo   auth-scanner        - Authentication Scanner (3047)
echo   disclosure-scanner  - Info Disclosure Scanner (3048)
echo   exploit-verifier    - Exploit Verification (3011)
echo   attack-mapper       - Attack Path Mapper (3012)
echo   service-fingerprinter - Service Fingerprinting (3009)
echo   host-discovery      - Host Discovery (3059)
echo   tech-detector       - Technology Detection (3061)
echo   cloud-scanner       - Cloud Security Scanner (3055)
echo   compliance-checker  - Compliance Checker (3056)
echo   container-scanner   - Container Security (3054)
echo   db-scanner          - Database Scanner (3041)
echo   fuzzer              - Web Fuzzer (3031)
echo   post-exploit        - Post-Exploitation (3007)
echo   wireless-scanner    - Wireless Scanner (3058)
echo   ad-enumerator       - Active Directory Enum (3062)
echo.
echo Special commands:
echo   all                 - Start ALL services (33 total)
echo   list                - Show this list
goto :eof

:list_services
goto :usage

:start_service
set "SERVICE_NAME=%~2"

if "%SERVICE_NAME%"=="" (
    echo [ERROR] Please specify a service name
    echo Usage: %~nx0 start ^<service-name^>
    echo Run '%~nx0 list' to see available services
    goto :eof
)

if "%SERVICE_NAME%"=="all" goto :start_all

REM Start single service
set "SERVICE_DIR=%SERVICES_DIR%\%SERVICE_NAME%"

if not exist "%SERVICE_DIR%" (
    echo [ERROR] Service not found: %SERVICE_NAME%
    echo Available services: Run '%~nx0 list'
    goto :eof
)

if not exist "%SERVICE_DIR%\index.ts" (
    echo [ERROR] No index.ts found in: %SERVICE_DIR%
    goto :eof
)

echo [STARTING] %SERVICE_NAME%...
cd /d "%SERVICE_DIR%"
start "SECURITI-%SERVICE_NAME%" /min cmd /c "bun run index.ts > ..\..\logs\%SERVICE_NAME%.log 2>&1"

timeout /t 2 /nobreak >nul
echo [OK] %SERVICE_NAME% started (check logs\%SERVICE_NAME%.log for status)
goto :eof

:start_all
echo Starting ALL services...
echo This may take a moment...
echo.

set STARTED=0
set FAILED=0

for %%S in (
    port-scanner
    service-fingerprinter
    web-scanner
    exploit-verifier
    attack-mapper
    tls-analyzer
    dns-enumerator
    subdomain-scanner
    tech-detector
    waf-detector
    host-discovery
    directory-buster
    fuzzer
    sqli-scanner
    xss-scanner
    ssrf-scanner
    cmdi-scanner
    xxe-scanner
    path-traversal-scanner
    csrf-scanner
    headers-scanner
    auth-scanner
    disclosure-scanner
    brute-forcer
    hash-cracker
    post-exploit
    api-scanner
    container-scanner
    cloud-scanner
    compliance-checker
) do (
    call :launch_service %%S
    if !ERRORLEVEL!==0 (
        set /a FAILED+=1
    ) else (
        set /a STARTED+=1
    )
)

echo.
echo ========================================
echo   Started: %STARTED% | Failed: %FAILED%
echo ========================================
echo.
echo To check status, run: %~nx0 status
echo To view logs: type logs\<service-name>.log
goto :eof

:launch_service
set "SVC_DIR=%SERVICES_DIR%\%1"
if exist "%SVC_DIR%\index.ts" (
    cd /d "%SVC_DIR%" >nul 2>&1
    start "SECURITI-%1" /min cmd /c "bun run index.ts > ..\..\logs\%1.log 2>&1"
    echo [OK] Started: %1
    exit /b 0
) else (
    echo [SKIP] Not found: %1
    exit /b 1
)

:stop_all
echo Stopping all SECURITI services...
taskkill /fi "WINDOWTITLE eq SECURITI-*" /f >nul 2>&1
echo [DONE] Services stopped
goto :eof

:status
echo.
echo Checking service status...
echo.
echo Note: Run 'netstat -an | findstr "3008 3009 3010"' to check ports
echo.
goto :eof

endlocal
