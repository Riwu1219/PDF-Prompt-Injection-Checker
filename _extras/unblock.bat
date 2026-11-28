@echo off
setlocal
echo Removing the downloaded-file mark from this folder...
powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-ChildItem -LiteralPath '%~dp0..' -Recurse -File -ErrorAction SilentlyContinue | Unblock-File"
if errorlevel 1 (
  echo.
  echo  [X] Could not remove the mark. Right-click PDF_Injection_Checker.exe,
  echo      choose Properties, tick Unblock, click OK.
  echo.
  pause
  exit /b 1
)
echo.
echo  Done. Now start PDF_Injection_Checker.exe again.
echo.
pause