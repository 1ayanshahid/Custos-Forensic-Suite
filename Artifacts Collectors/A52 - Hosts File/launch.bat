@echo off
setlocal DisableDelayedExpansion
if defined CUSTOS_ELEVATED_LAUNCH (
    powershell.exe -NoProfile -Command "$identity = [Security.Principal.WindowsIdentity]::GetCurrent(); $principal = New-Object Security.Principal.WindowsPrincipal($identity); if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { exit 0 }; exit 1" >nul 2>&1
    if not errorlevel 1 goto :custos_preflight_done_20261105
)
set "CUSTOS_LAUNCHER=%~f0"
set "CUSTOS_ARGUMENTS=%*"
set "CUSTOS_ELEVATION_RESULT=%TEMP%\custos-elevation-%RANDOM%-%RANDOM%.txt"
if exist "%CUSTOS_ELEVATION_RESULT%" del /q "%CUSTOS_ELEVATION_RESULT%" >nul 2>&1
powershell.exe -NoProfile -Command "$ErrorActionPreference = 'Stop'; $identity = [Security.Principal.WindowsIdentity]::GetCurrent(); $principal = New-Object Security.Principal.WindowsPrincipal($identity); if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { exit 0 }; try { Write-Host 'Administrator approval is required. Requesting Windows UAC...'; $arguments = $env:CUSTOS_ARGUMENTS; $quote = [char]34; $command = '/d /s /c ' + $quote + 'set CUSTOS_ELEVATED_LAUNCH=1 & call ' + $quote + $env:CUSTOS_LAUNCHER + $quote; if (-not [string]::IsNullOrWhiteSpace($arguments)) { $command += ' ' + $arguments }; $command += $quote; $process = Start-Process -FilePath $env:ComSpec -ArgumentList $command -Verb RunAs -Wait -PassThru; [IO.File]::WriteAllText($env:CUSTOS_ELEVATION_RESULT, [string]$process.ExitCode); exit 0 } catch { Write-Error ('UAC approval was cancelled or elevation failed. No collection was started. ' + $_.Exception.Message); exit 1223 }"
if exist "%CUSTOS_ELEVATION_RESULT%" goto :custos_elevated_child_finished_20261105
if errorlevel 1 goto :custos_elevation_failed_20261105
goto :custos_preflight_done_20261105
:custos_elevated_child_finished_20261105
set "CUSTOS_CHILD_EXIT=2"
for /f "usebackq delims=" %%A in ("%CUSTOS_ELEVATION_RESULT%") do set "CUSTOS_CHILD_EXIT=%%A"
del /q "%CUSTOS_ELEVATION_RESULT%" >nul 2>&1
exit /b %CUSTOS_CHILD_EXIT%
:custos_elevation_failed_20261105
echo UAC approval was cancelled or failed. No collection was started.
if "%~1"=="" pause
exit /b 1223
:custos_preflight_done_20261105
set "CUSTOS_LAUNCHER_OUTPUT_PROMPT=1"
set "A52_PYTHON=%~dp0..\..\.venv\Scripts\python.exe"
set "A52_COLLECTOR=%~dp0collector.py"
set "A52_WORKING_DIRECTORY=%CD%"
set "A52_INTERACTIVE=0"
if "%~1"=="" set "A52_INTERACTIVE=1"

if not exist "%A52_PYTHON%" (
    echo A52 cannot start: the project Python interpreter was not found:
    echo "%A52_PYTHON%"
    echo Run setup_environment.bat from the project root to prepare the shared environment.
    goto :failed
)
if not exist "%A52_COLLECTOR%" (
    echo A52 cannot start: the collector was not found:
    echo "%A52_COLLECTOR%"
    goto :failed
)

powershell.exe -NoProfile -Command "$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent()); if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { exit 0 } else { exit 1 }" >nul 2>&1
if errorlevel 2 (
    echo A52 could not determine administrator status. No collection was started.
    goto :failed
)
if not errorlevel 1 goto :run

echo Requesting administrator approval through Windows UAC...
set "A52_ARGUMENTS_FILE=%TEMP%\A52-arguments-%RANDOM%-%RANDOM%.txt"
set "A52_LOG_FILE=%TEMP%\Hosts File-output-%RANDOM%-%RANDOM%.txt"
"%A52_PYTHON%" -c "import base64,json,sys; a=sys.argv[1:]; d={'arguments':a,'interactive':not any(x=='--output-dir' or x.startswith('--output-dir=') for x in a)}; print(base64.b64encode(json.dumps(d,ensure_ascii=False).encode('utf-8')).decode('ascii'))" %* > "%A52_ARGUMENTS_FILE%"
if errorlevel 1 goto :argument_encoding_failed

powershell.exe -NoProfile -Command "$ErrorActionPreference = 'Stop'; try { $argumentFile = $env:A52_ARGUMENTS_FILE; $encoded = [IO.File]::ReadAllText($argumentFile).Trim(); $argumentsJson = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($encoded)); $argumentData = ConvertFrom-Json -InputObject $argumentsJson; Remove-Item -LiteralPath $argumentFile -Force; $env:A52_ARGUMENTS_FILE = $null; $payloadData = @{ arguments = @($argumentData.arguments); interactive = [bool]$argumentData.interactive; log = $env:A52_LOG_FILE; python = $env:A52_PYTHON; collector = $env:A52_COLLECTOR; workingDirectory = $env:A52_WORKING_DIRECTORY }; $payload = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $payloadData -Compress))); $elevatedScript = '$ErrorActionPreference = ''Stop''; $logPath = $null; try { $data = ConvertFrom-Json -InputObject ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(''' + $payload + '''))); $logPath = $data.log; $pythonArgs = @($data.collector); if ($data.interactive) { $outputDirectory = (Read-Host ''Enter a custom output folder, or press Enter for the Hosts File_Output folder'').Trim().Trim(''\"''); if ([string]::IsNullOrWhiteSpace($outputDirectory)) { $outputDirectory = Join-Path (Split-Path -Parent $data.collector) ''Hosts File_Output''; [IO.Directory]::CreateDirectory($outputDirectory) | Out-Null } else { [IO.Directory]::CreateDirectory($outputDirectory) | Out-Null }; $pythonArgs += @(''--output-dir'', $outputDirectory) }; $pythonArgs += @($data.arguments); Set-Location -LiteralPath $data.workingDirectory; $output = & $data.python @pythonArgs 2>&1; $exitCode = $LASTEXITCODE; [IO.File]::WriteAllText($logPath, (($output | Out-String)), [Text.Encoding]::UTF8); exit $exitCode } catch { if ($logPath) { [IO.File]::WriteAllText($logPath, ($_ | Out-String), [Text.Encoding]::UTF8) }; exit 2 }'; $encodedCommand = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($elevatedScript)); $process = Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile', '-EncodedCommand', $encodedCommand) -Verb RunAs -PassThru -Wait; if (Test-Path -LiteralPath $payloadData.log) { [Console]::Write([IO.File]::ReadAllText($payloadData.log)) } else { Write-Host 'A52 could not retrieve output from the elevated collector.'; exit 2 }; exit $process.ExitCode } catch { $nativeCode = $_.Exception.NativeErrorCode; if ($_.Exception.HResult -eq -2147023673 -or $nativeCode -eq 1223) { Write-Host 'UAC approval was cancelled. No collection was started.' } else { Write-Host ('A52 could not start elevated collection: ' + $_.Exception.Message + '. No collection was started.') }; exit 2 }"
set "A52_EXIT=%ERRORLEVEL%"
if exist "%A52_ARGUMENTS_FILE%" del /q "%A52_ARGUMENTS_FILE%" >nul 2>&1
if exist "%A52_LOG_FILE%" del /q "%A52_LOG_FILE%" >nul 2>&1
goto :report_result

:argument_encoding_failed
if exist "%A52_ARGUMENTS_FILE%" del /q "%A52_ARGUMENTS_FILE%" >nul 2>&1
echo A52 could not safely prepare arguments for elevation.
goto :failed

:run
"%A52_PYTHON%" "%A52_COLLECTOR%" %*
set "A52_EXIT=%ERRORLEVEL%"

:report_result
if "%A52_EXIT%"=="0" echo A52 Hosts file acquisition completed successfully.
if "%A52_EXIT%"=="1" echo A52 completed with partial acquisition or parsing. Review hosts_metadata.json.
if "%A52_EXIT%"=="2" echo A52 acquisition failed or elevation was cancelled. Review the message above.
if not "%A52_EXIT%"=="0" if not "%A52_EXIT%"=="1" if not "%A52_EXIT%"=="2" echo A52 collector exited with code %A52_EXIT%.
if "%A52_INTERACTIVE%"=="1" pause
exit /b %A52_EXIT%

:failed
set "A52_EXIT=2"
if "%A52_INTERACTIVE%"=="1" pause
exit /b %A52_EXIT%
