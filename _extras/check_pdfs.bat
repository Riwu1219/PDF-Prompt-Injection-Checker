@echo off
setlocal
set "HERE=%~dp0"
set "PY="

if exist "%HERE%..\PDF_Injection_Checker.exe" (
  start "" "%HERE%..\PDF_Injection_Checker.exe" %*
  exit /b 0
)

py -3 -c "import sys" >nul 2>nul && set "PY=py -3"
if not defined PY python -c "import sys" >nul 2>nul && set "PY=python"
if not defined PY if exist "%USERPROFILE%\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe" set "PY=%USERPROFILE%\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe"
if not defined PY if exist "%LOCALAPPDATA%\Programs\Python\Python314\python.exe" set "PY=%LOCALAPPDATA%\Programs\Python\Python314\python.exe"

if not defined PY (
  echo.
  echo  [X] The exe is missing and Python 3 was not found.
  echo  Install Python 3 from https://www.python.org/downloads/ and run this file again.
  echo.
  pause
  exit /b 1
)

%PY% "%HERE%scripts\main.py" %*
echo.
pause
