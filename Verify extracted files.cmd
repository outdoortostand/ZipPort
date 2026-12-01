@echo off
setlocal DisableDelayedExpansion
python.exe -c "import sys; sys.exit(sys.version_info < (3, 11))" >nul 2>&1
if not errorlevel 1 goto python
py.exe -3 -c "import sys; sys.exit(sys.version_info < (3, 11))" >nul 2>&1
if not errorlevel 1 goto launcher
echo Python 3.11 or newer is required. See README.md.
set "result=2"
goto finish

:python
python.exe -X utf8 -B "%~dp0verify_extracted.py" --choose --retry
set "result=%errorlevel%"
goto finish

:launcher
py.exe -3 -X utf8 -B "%~dp0verify_extracted.py" --choose --retry
set "result=%errorlevel%"

:finish
echo(
pause
exit /b %result%
