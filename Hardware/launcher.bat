@echo off
:: Operator-run VaxDrive collector launcher.
:: The executable receives the media root explicitly and returns its real status.

"%~dp0VaxAgent.exe" --scan "%~dp0"
set "VAXDRIVE_EXIT=%ERRORLEVEL%"

if not "%VAXDRIVE_EXIT%"=="0" pause
exit /b %VAXDRIVE_EXIT%
