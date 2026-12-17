@echo off`r`nsetlocal`r`ncd /d "%~dp0"`r`nif not exist .venv\Scripts\python.exe (echo Run setup.bat first.& exit /b 1)`r`ncall .venv\Scripts\activate.bat`r`npython -m streamlit run dashboard.py
