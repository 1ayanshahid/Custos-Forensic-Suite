@echo off
setlocal EnableExtensions DisableDelayedExpansion
title Custos Forensic Suite

set "PROJECT_ROOT=%~dp0"
for %%I in ("%PROJECT_ROOT%.") do set "PROJECT_ROOT=%%~fI"
set "VENV_PYTHON=%PROJECT_ROOT%\.venv\Scripts\python.exe"

cd /d "%PROJECT_ROOT%" || goto failed

if not exist "%VENV_PYTHON%" (
    echo [FATAL] Prepared project Python is missing: "%VENV_PYTHON%"
    echo No setup or dependency installation was attempted.
    goto failed
)

"%VENV_PYTHON%" -c "import PySide6, psutil, yaml; from PySide6 import QtCharts; print('Required GUI imports succeeded.')"
if errorlevel 1 (
    echo [FATAL] A required GUI dependency is unavailable in the prepared environment.
    echo No setup or dependency installation was attempted.
    goto failed
)

echo Starting Custos Forensic Suite through the single-instance GUI launcher.
"%VENV_PYTHON%" -m GUI.launcher %*
set "APP_EXIT=%ERRORLEVEL%"
if not "%APP_EXIT%"=="0" (
    echo [ERROR] Custos Forensic Suite exited with code %APP_EXIT%.
    exit /b %APP_EXIT%
)
exit /b 0

:failed
echo [FATAL] The GUI was not started.
exit /b 1
