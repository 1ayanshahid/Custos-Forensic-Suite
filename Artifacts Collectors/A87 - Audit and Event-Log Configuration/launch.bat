@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "CUSTOS_LAUNCHER_OUTPUT_PROMPT=1"
title A87 - Audit and Event-Log Configuration

set "A87_ARTIFACT_DIR=%~dp0"
set "A87_BATCH_PATH=%~f0"
set "A87_FORWARD_ARGS=%*"
for %%I in ("%~dp0..\..") do set "A87_PROJECT_ROOT=%%~fI"
if defined PROCESSOR_ARCHITEW6432 (
    set "A87_POWERSHELL=%WINDIR%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
) else (
    set "A87_POWERSHELL=%WINDIR%\System32\WindowsPowerShell\v1.0\powershell.exe"
)
if not exist "%A87_POWERSHELL%" set "A87_POWERSHELL=%WINDIR%\System32\WindowsPowerShell\v1.0\powershell.exe"
set "A87_HAS_OUTPUT="

:scan_arguments
if "%~1"=="" goto arguments_scanned
set "A87_SCAN_ARG=%~1"
if /I "%A87_SCAN_ARG%"=="--output-dir" set "A87_HAS_OUTPUT=1"
if /I "%A87_SCAN_ARG:~0,13%"=="--output-dir=" set "A87_HAS_OUTPUT=1"
shift
goto scan_arguments

:arguments_scanned
if not exist "%A87_POWERSHELL%" (
    echo Windows PowerShell was not found under "%WINDIR%".
    set "A87_EXIT_CODE=3"
    goto finish
)
"%A87_POWERSHELL%" -NoLogo -NoProfile -NonInteractive -Command "$p=[Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent();if($p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){exit 0};exit 10"
if errorlevel 10 if defined A87_ELEVATED_RELAUNCH goto elevation_failed
if errorlevel 10 goto not_elevated
if errorlevel 1 goto administrator_check_failed
goto collect

:not_elevated
echo Requesting administrator approval through Windows UAC...
set "A87_ELEVATED_RELAUNCH=1"
"%A87_POWERSHELL%" -NoLogo -NoProfile -NonInteractive -Command "$s=New-Object System.Diagnostics.ProcessStartInfo;$s.FileName=$env:A87_BATCH_PATH;$s.Arguments=$env:A87_FORWARD_ARGS;$s.UseShellExecute=$true;$s.Verb='runas';try{$x=[System.Diagnostics.Process]::Start($s);if($null -eq $x){Write-Error 'Could not start the elevated A87 launcher.';exit 3};$x.WaitForExit();exit $x.ExitCode}catch [System.ComponentModel.Win32Exception]{if($_.Exception.NativeErrorCode -eq 1223){Write-Output 'Administrator approval was cancelled; A87 did not run.';exit 4};Write-Error $_.Exception.Message;exit 3}catch{Write-Error $_.Exception.Message;exit 3}"
set "A87_EXIT_CODE=%ERRORLEVEL%"
goto report_result

:administrator_check_failed
echo Unable to check administrator status. PowerShell exited with code %ERRORLEVEL%.
set "A87_EXIT_CODE=3"
goto finish

:elevation_failed
echo The relaunched process did not receive an administrator token. A87 did not run.
set "A87_EXIT_CODE=3"
goto finish

:collect
set "A87_ELEVATED_RELAUNCH="
set "A87_IS_ADMIN=1"
set "A87_WAIT_FOR_RESULT=1"
set "A87_OUTPUT_DIR="
if not defined A87_HAS_OUTPUT set /p "A87_OUTPUT_DIR=Enter a custom save folder, or press Enter to save in the Audit and Event-Log Configuration_Output folder. "
if not defined A87_HAS_OUTPUT if not defined A87_OUTPUT_DIR set "A87_OUTPUT_DIR=%A87_ARTIFACT_DIR%Audit and Event-Log Configuration_Output"
if not defined A87_HAS_OUTPUT if "%A87_OUTPUT_DIR%"=="%A87_ARTIFACT_DIR%Audit and Event-Log Configuration_Output" (
    set "A87_DEFAULT_OUTPUT=%A87_OUTPUT_DIR%"
    powershell.exe -NoProfile -NonInteractive -Command "$ErrorActionPreference = 'Stop'; try { [IO.Directory]::CreateDirectory($env:A87_DEFAULT_OUTPUT) | Out-Null } catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }"
    if errorlevel 1 (
        echo Could not prepare the default output folder "%A87_OUTPUT_DIR%".
        set "A87_EXIT_CODE=3"
        goto finish
    )
)
set "A87_PYTHON=%A87_PROJECT_ROOT%\.venv\Scripts\python.exe"
set "A87_COLLECTOR=%A87_ARTIFACT_DIR%collector.py"
if not exist "%A87_PYTHON%" (
    echo Project Python interpreter was not found: "%A87_PYTHON%"
    echo Run setup_environment.bat from the project root to prepare the shared environment.
    set "A87_EXIT_CODE=3"
    goto finish
)
if not exist "%A87_COLLECTOR%" (
    echo A87 collector was not found: "%A87_COLLECTOR%"
    set "A87_EXIT_CODE=3"
    goto finish
)
"%A87_POWERSHELL%" -NoLogo -NoProfile -NonInteractive -Command "function Q([string]$v){if($v.EndsWith([string][char]92)){$v+=[char]92};return [char]34+$v+[char]34};$a=Q $env:A87_COLLECTOR;if(-not [string]::IsNullOrWhiteSpace($env:A87_FORWARD_ARGS)){$a+=' '+$env:A87_FORWARD_ARGS};if(-not [string]::IsNullOrWhiteSpace($env:A87_OUTPUT_DIR)){$a+=' --output-dir '+(Q $env:A87_OUTPUT_DIR)};$s=New-Object System.Diagnostics.ProcessStartInfo;$s.FileName=$env:A87_PYTHON;$s.Arguments=$a;$s.UseShellExecute=$false;try{$x=[System.Diagnostics.Process]::Start($s);if($null -eq $x){Write-Error 'Could not start the A87 collector.';exit 3};$x.WaitForExit();exit $x.ExitCode}catch{Write-Error $_.Exception.Message;exit 3}"
set "A87_EXIT_CODE=%ERRORLEVEL%"

:report_result
if "%A87_EXIT_CODE%"=="0" echo A87 collection completed successfully.
if "%A87_EXIT_CODE%"=="1" echo A87 collection is partial. Review per-provider and per-property coverage.
if "%A87_EXIT_CODE%"=="2" echo A87 collection failed. Review the errors above.
if "%A87_EXIT_CODE%"=="3" echo A87 is unavailable. Check Windows PowerShell and the existing project Python interpreter.
if "%A87_EXIT_CODE%"=="4" echo A87 collection was not started because UAC approval was cancelled.
goto finish

:finish
if not defined A87_EXIT_CODE set "A87_EXIT_CODE=3"
if not defined A87_IS_ADMIN goto exit_now
if defined A87_WAIT_FOR_RESULT (
    pause
    goto exit_now
)
:exit_now
exit /b %A87_EXIT_CODE%
