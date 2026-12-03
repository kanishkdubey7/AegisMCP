@echo off
start "AegisMCP Backend (127.0.0.1:8000)" cmd /k "cd /d C:\aegismcp\backend && uvicorn main:app --host 127.0.0.1 --port 8000"
start "AegisMCP Frontend (localhost:5173)" cmd /k "cd /d C:\aegismcp\frontend && npm run dev"
timeout /t 3 >nul
start http://localhost:5173