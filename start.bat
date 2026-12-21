@echo off
setlocal
cd /d "%~dp0"

where py >nul 2>nul
if %errorlevel%==0 (
  py -3 scripts\serve.py %*
  goto :end
)

where python >nul 2>nul
if %errorlevel%==0 (
  python scripts\serve.py %*
  goto :end
)

echo Python 3 was not found on this computer.
echo Install Python 3 from https://www.python.org/downloads/ and run this file again.
echo (Any static web server pointed at this folder works too.)
pause

:end
endlocal
