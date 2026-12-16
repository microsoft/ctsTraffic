@echo off
rem TwoVm is opt-in; use -ExecutionTarget TwoVm -List to inspect all three flavors without lab contact.
setlocal
set "ERRORLEVEL="
set "STRESS_SCRIPT=%~dp0ctsTraffic_DuplexStress.ps1"
set "PATH=%SystemRoot%\System32"
set "PSModulePath=%SystemRoot%\System32\WindowsPowerShell\v1.0\Modules"
pushd "%SystemRoot%\System32" || exit /b 2
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -File "%STRESS_SCRIPT%" %*
set "STRESS_EXIT=%ERRORLEVEL%"
popd
exit /b %STRESS_EXIT%
