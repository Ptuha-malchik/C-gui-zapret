@echo off
REM Quick rebuild + run (Debug). Kills any running instance first.
REM Usage:  build.bat           - Debug build and run
REM         build.bat release   - Release single-file publish (calls publish.ps1)

setlocal

if /I "%~1"=="release" (
    powershell -ExecutionPolicy Bypass -File "%~dp0publish.ps1"
    exit /b %ERRORLEVEL%
)

set "DOTNET=C:\Program Files\dotnet\dotnet.exe"
if not exist "%DOTNET%" set "DOTNET=dotnet"

echo [1/3] Killing any running zapret-advisor.exe...
taskkill /F /IM zapret-advisor.exe >nul 2>&1

echo [2/3] Building Debug...
"%DOTNET%" build "%~dp0ZapretAdvisor\ZapretAdvisor.csproj" -c Debug -nologo -v minimal
if errorlevel 1 (
    echo.
    echo BUILD FAILED.
    exit /b 1
)

echo [3/3] Launching...
start "" "%~dp0ZapretAdvisor\bin\Debug\net8.0-windows\zapret-advisor.exe"

endlocal
