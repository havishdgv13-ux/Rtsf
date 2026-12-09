@echo off
setlocal
set "JAVA_CMD=java"
where java >nul 2>&1
if errorlevel 1 (
    for /d %%D in ("C:\Program Files\Microsoft\jdk-21*") do set "JAVA_CMD=%%D\bin\java.exe"
)
if not exist "%~dp0out\com\rtsf\RtsfWebUi.class" (
    call "%~dp0build.bat"
    if errorlevel 1 exit /b 1
)
echo Starting RTSF Localhost UI at http://127.0.0.1:8080/
"%JAVA_CMD%" -cp "%~dp0out" com.rtsf.RtsfWebUi --work "%~dp0work" --ui-port 8080 --port 9000
