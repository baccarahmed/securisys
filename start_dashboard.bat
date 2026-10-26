@echo off
setlocal
cd /d "%~dp0"
chcp 65001 >nul
python -m streamlit run dashboard/app.py --server.headless true --server.port 8501
endlocal
