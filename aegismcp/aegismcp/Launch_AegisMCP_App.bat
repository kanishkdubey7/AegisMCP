@echo off
cd /d C:\aegismcp
where pythonw >nul 2>&1
if %errorlevel%==0 (
    start "" pythonw "C:\aegismcp\desktop_app.py"
) else (
    start "" python "C:\aegismcp\desktop_app.py"
)