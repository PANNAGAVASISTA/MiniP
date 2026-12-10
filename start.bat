@echo off
REM CyberGuard AI - one-click local launcher (Windows)
REM First run installs dependencies; later runs start immediately.
cd /d "%~dp0"

if not exist backend\.venv (
  echo [setup] Creating Python virtual environment...
  python -m venv backend\.venv || goto :error
)
echo [setup] Checking backend dependencies...
backend\.venv\Scripts\python -m pip install -q -r backend\requirements.txt || goto :error

if not exist frontend\node_modules (
  echo [setup] Installing frontend dependencies...
  pushd frontend && call npm install && popd || goto :error
)

echo Starting FastAPI backend on http://127.0.0.1:8000 ...
start "CyberGuard API" cmd /k "cd /d %~dp0backend && .venv\Scripts\python -m uvicorn app.main:app --port 8000 --reload"

echo Starting React dev server on http://localhost:5173 ...
start "CyberGuard UI" cmd /k "cd /d %~dp0frontend && npm run dev"

timeout /t 4 >nul
start "" http://localhost:5173
exit /b 0

:error
echo Setup failed. See the messages above.
pause
exit /b 1
