@echo off
title Mini SOC - Log Monitoring Dashboard
cd /d "%~dp0"
if not exist venv (
    echo Creating virtual environment...
    py -m venv venv
)
call venv\Scripts\activate
python -m pip install --upgrade pip
pip install -r requirements.txt
echo.
echo Starting Mini SOC dashboard...
echo Open http://127.0.0.1:5000 in your browser.
python app.py
pause
