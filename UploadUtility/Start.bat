@echo off
cd /d "%~dp0"
if not exist .env (
 echo Create .env from .env.example and enter your credentials first.
 pause
 exit /b 1
)
start "" http://localhost:8000
npm start
pause
