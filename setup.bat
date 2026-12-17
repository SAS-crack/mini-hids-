@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>&1 || (echo Python launcher not found. Install Python 3.10+ and try again.& exit /b 1)
py -3 -m venv .venv
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
if not exist data mkdir data
if not exist logs mkdir logs
echo.
echo Setup complete. Edit config.json if desired, then run run.bat.
pause

