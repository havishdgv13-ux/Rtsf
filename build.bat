@echo off
setlocal
set "JAVAC_CMD=javac"
where javac >nul 2>&1
if errorlevel 1 (
    for /d %%D in ("C:\Program Files\Microsoft\jdk-21*") do set "JAVAC_CMD=%%D\bin\javac.exe"
)
if not exist out mkdir out
"%JAVAC_CMD%" -d out src\com\rtsf\*.java
if errorlevel 1 exit /b 1
echo Built rtsf-java into out\
