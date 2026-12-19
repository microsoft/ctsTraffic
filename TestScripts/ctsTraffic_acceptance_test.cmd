REM 
REM 
REM Copyright (c) Microsoft Corporation
REM All rights reserved.
REM 
REM Licensed under the Apache License, Version 2.0 (the ""License""); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
REM 
REM THIS CODE IS PROVIDED ON AN  *AS IS* BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS FOR A PARTICULAR PURPOSE, MERCHANTABLITY OR NON-INFRINGEMENT.
REM 
REM See the Apache Version 2.0 License for specific language governing permissions and limitations under the License.
REM 
REM

@echo off

if /i not "%~1" == "overnight" goto :baseline
setlocal
set "ERRORLEVEL="
set "PSModulePath=%SystemRoot%\System32\WindowsPowerShell\v1.0\Modules"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -File "%~dp0ctsTraffic_AcceptanceOvernight.ps1" %*
exit /b %ERRORLEVEL%

:baseline
setlocal
set "Role="
if /i "%~1" == "server" set "Role=server"
if /i "%~1" == "client" set "Role=client"
if not defined Role goto :usage
shift /1

set CONNECTIONS=100
if /i "%~1" == "debug" (
  set CONNECTIONS=1
  shift /1
)
if not "%~2" == "" goto :usage

set "TrafficExe=ctsTraffic.exe"
if defined CTS_ACCEPTANCE_EXE set "TrafficExe=%CTS_ACCEPTANCE_EXE%"
set "Engine=-PatternEngine:template"
set "Listen=-Listen:*"
if /i "%~1" == "compat" (
  set "Listen=-ListenCompat:*"
  if "%Role%" == "client" (
    set "TrafficExe=%~dp0..\Releases\2.0.4.0\x64\ctsTraffic.exe"
    set "Engine="
  )
) else if /i not "%~1" == "ack" (
  if not "%~1" == "" goto :usage
)
if /i "%Role%:%~1" == "client:compat" if not exist "%TrafficExe%" (
  echo Checked-in 2.0.4.0 client not found: "%TrafficExe%"
  exit /b 2
)

set VERY_LARGE_TRANSFER=10000000000
set NORMAL_TRANSFER=1000000
set SMALLER_TRANSFER=999999
set VERY_SMALL_TRANSFER=9999


CALL :TESTCASES push iocp ConnectEx
CALL :TESTCASES pull iocp ConnectEx
CALL :TESTCASES pushpull iocp ConnectEx
CALL :TESTCASES duplex iocp ConnectEx
CALL :TESTCASES duplex iocp Connect
CALL :TESTCASES duplex iocp ConnectByName

goto :eof

CALL :TESTCASES push rioiocp ConnectEx
CALL :TESTCASES pull rioiocp ConnectEx
CALL :TESTCASES pushpull rioiocp ConnectEx
CALL :TESTCASES duplex rioiocp ConnectEx
CALL :TESTCASES duplex rioiocp Connect
CALL :TESTCASES duplex rioiocp ConnectByName

goto :eof

:usage
echo Usage: %~nx0 server^|client [debug] [ack^|compat]
echo Set CTS_ACCEPTANCE_EXE to select the current executable; default is ctsTraffic.exe.
exit /b 2

:TESTCASES
set ServerOptions= %Listen% -buffer:101 -ServerExitLimit:%CONNECTIONS% -ConnectionFilename:server_connections.csv -ErrorFilename:server_errors.log -StatusFilename:server_status.csv -TcpInfoFilename:server_tcpinfo.csv
set ClientOptions= -target:localhost -buffer:100 -connections:%CONNECTIONS% -iterations:1 -ConnectionFilename:client_connections.log -ErrorFilename:client_errors.log -StatusFilename:client_status.log -TcpInfoFilename:client_tcpinfo.csv

REM **********************************************************************************************
REM Test : verify:data and a single pended send
REM **********************************************************************************************
Set ERRORLEVEL=
if '%Role%' == 'server' (
  cdb.exe -gG -snul -sins -y c:\ -srcpath c:\  -failinc  "%TrafficExe%" %Engine% %ServerOptions% -pattern:%1 -io:%2 -PrePostSends:1 -transfer:%NORMAL_TRANSFER%
)
if '%Role%' == 'client' (
   REM delay the client
   ping localhost -n 5 > nul
  cdb.exe -gG -snul -sins -y c:\ -srcpath c:\  -failinc  "%TrafficExe%" %Engine% %ClientOptions% -pattern:%1 -io:%2 -PrePostSends:1 -transfer:%NORMAL_TRANSFER% -conn:%3
)

IF ERRORLEVEL 1 (
  echo TEST FAILED: this test is expected to succeed : %ERRORLEVEL%
  PAUSE
) else (
  echo PASSED
)


REM **********************************************************************************************
REM Test : verify:data with ISB controlling sends
REM **********************************************************************************************
Set ERRORLEVEL=
if '%Role%' == 'server' (
  cdb.exe -gG -snul -sins -y c:\ -srcpath c:\  -failinc  "%TrafficExe%" %Engine% %ServerOptions% -pattern:%1 -io:%2 -PrePostSends:0 -transfer:%NORMAL_TRANSFER%
)
if '%Role%' == 'client' (
   REM delay the client
   ping localhost -n 5 > nul
   cdb.exe -gG -snul -sins -y c:\ -srcpath c:\  -failinc  "%TrafficExe%" %Engine% %ClientOptions% -pattern:%1 -io:%2 -PrePostSends:0 -transfer:%NORMAL_TRANSFER% -conn:%3
)

IF ERRORLEVEL 1 (
  echo TEST FAILED: this test is expected to succeed : %ERRORLEVEL%
  PAUSE
) else (
  echo PASSED
)


REM **********************************************************************************************
REM Test : verify:connection with multiple IO requests
REM **********************************************************************************************
Set ERRORLEVEL=
if '%Role%' == 'server' (
  cdb.exe -gG -snul -sins -y c:\ -srcpath c:\  -failinc  "%TrafficExe%" %Engine% %ServerOptions% -pattern:%1 -io:%2 -verify:connection -PrePostRecvs:3 -transfer:%NORMAL_TRANSFER%
)
if '%Role%' == 'client' (
   REM delay the client
   ping localhost -n 5 > nul
   cdb.exe -gG -snul -sins -y c:\ -srcpath c:\  -failinc  "%TrafficExe%" %Engine% %ClientOptions% -pattern:%1 -io:%2 -verify:connection -PrePostRecvs:3 -transfer:%NORMAL_TRANSFER% -conn:%3
)

IF ERRORLEVEL 1 (
  echo TEST FAILED: this test is expected to succeed : %ERRORLEVEL%
  PAUSE
) else (
  echo PASSED
)


REM **********************************************************************************************
REM Test : verify:data with randomized buffers
REM **********************************************************************************************
Set ERRORLEVEL=
if '%Role%' == 'server' (
  cdb.exe -gG -snul -sins -y c:\ -srcpath c:\  -failinc  "%TrafficExe%" %Engine% %Listen% -ServerExitLimit:%CONNECTIONS% -pattern:%1 -io:%2 -buffer:[32768,98304] -transfer:%NORMAL_TRANSFER%
)
if '%Role%' == 'client' (
   REM delay the client
   ping localhost -n 5 > nul
   cdb.exe -gG -snul -sins -y c:\ -srcpath c:\  -failinc  "%TrafficExe%" %Engine% -target:localhost -connections:%CONNECTIONS% -iterations:1 -pattern:%1 -io:%2 -Buffer:[32768,98304] -transfer:%NORMAL_TRANSFER% -conn:%3
)

IF ERRORLEVEL 1 (
  echo TEST FAILED: this test is expected to succeed : %ERRORLEVEL%
  PAUSE
) else (
  echo PASSED
)


REM **********************************************************************************************
REM Test : verify:data with rate-limited connections [10 x 100 byte sends per second]
REM        also testing highest verbosity level for all prints
REM **********************************************************************************************
Set ERRORLEVEL=
if '%Role%' == 'server' (
  cdb.exe -gG -snul -sins -y c:\ -srcpath c:\  -failinc  "%TrafficExe%" %Engine% %ServerOptions% -pattern:%1 -io:%2 -verify:data -ratelimit:10000 -transfer:%NORMAL_TRANSFER% -consoleverbosity:6
)
if '%Role%' == 'client' (
   REM delay the client
   ping localhost -n 5 > nul
   cdb.exe -gG -snul -sins -y c:\ -srcpath c:\  -failinc  "%TrafficExe%" %Engine% %ClientOptions% -pattern:%1 -io:%2 -verify:data -ratelimit:10000 -transfer:%NORMAL_TRANSFER% -consoleverbosity:6 -conn:%3
)

IF ERRORLEVEL 1 (
  echo TEST FAILED: this test is expected to succeed : %ERRORLEVEL%
  PAUSE
) else (
  echo PASSED
)


REM **********************************************************************************************
REM Test : verify:data with  connections terminated with a RST (rude)
REM **********************************************************************************************
Set ERRORLEVEL=
if '%Role%' == 'server' (
  cdb.exe -gG -snul -sins -y c:\ -srcpath c:\  -failinc  "%TrafficExe%" %Engine% %ServerOptions% -pattern:%1 -io:%2 -verify:data -transfer:%NORMAL_TRANSFER% -consoleverbosity:1
)
if '%Role%' == 'client' (
   REM delay the client
   ping localhost -n 5 > nul
   cdb.exe -gG -snul -sins -y c:\ -srcpath c:\  -failinc  "%TrafficExe%" %Engine% %ClientOptions% -pattern:%1 -io:%2 -verify:data -shutdown:rude -transfer:%NORMAL_TRANSFER% -consoleverbosity:1 -conn:%3
)

IF ERRORLEVEL 1 (
  echo TEST FAILED: this test is expected to succeed : %ERRORLEVEL%
  PAUSE
) else (
  echo PASSED
)


REM **********************************************************************************************
REM Test : verify:data with  connections terminated with a bursts
REM **********************************************************************************************
Set ERRORLEVEL=
if '%Role%' == 'server' (
  cdb.exe -gG -snul -sins -y c:\ -srcpath c:\  -failinc  "%TrafficExe%" %Engine% %ServerOptions% -pattern:%1 -io:%2 -verify:data -burstcount:2 -burstdelay:150 -transfer:%VERY_SMALL_TRANSFER% -consoleverbosity:1
)
if '%Role%' == 'client' (
   REM delay the client
   ping localhost -n 5 > nul
   cdb.exe -gG -snul -sins -y c:\ -srcpath c:\  -failinc  "%TrafficExe%" %Engine% %ClientOptions% -pattern:%1 -io:%2 -verify:data -burstcount:2 -burstdelay:150 -transfer:%VERY_SMALL_TRANSFER% -consoleverbosity:1 -conn:%3
)

IF ERRORLEVEL 1 (
  echo TEST FAILED: this test is expected to succeed : %ERRORLEVEL%
  PAUSE
) else (
  echo PASSED
)


REM **********************************************************************************************
REM Test : verify one extremely long transfer verifying data with msgwaitall
REM **********************************************************************************************
Set ERRORLEVEL=
if '%Role%' == 'server' (
  cdb.exe -gG -snul -sins -y c:\ -srcpath c:\  -failinc  "%TrafficExe%" %Engine% %Listen% -ServerExitLimit:1 -pattern:%1 -io:%2 -msgwaitall:on -transfer:%VERY_LARGE_TRANSFER%
)
if '%Role%' == 'client' (
   REM delay the client
   ping localhost -n 5 > nul
   cdb.exe -gG -snul -sins -y c:\ -srcpath c:\  -failinc  "%TrafficExe%" %Engine% -target:localhost -connections:1 -iterations:1 -pattern:%1 -msgwaitall:on -io:%2 -transfer:%VERY_LARGE_TRANSFER% -conn:%3
)

IF ERRORLEVEL 1 (
  echo TEST FAILED: this test is expected to succeed : %ERRORLEVEL%
  PAUSE
) else (
  echo PASSED
)


REM **********************************************************************************************
REM Test : verify one extremely long transfer verifying data without msgwaitall
REM **********************************************************************************************
Set ERRORLEVEL=
if '%Role%' == 'server' (
  cdb.exe -gG -snul -sins -y c:\ -srcpath c:\  -failinc  "%TrafficExe%" %Engine% %Listen% -ServerExitLimit:1 -pattern:%1 -io:%2 -verify:connection -msgwaitall:off -PrePostRecvs:3 -transfer:%VERY_LARGE_TRANSFER%
)
if '%Role%' == 'client' (
   REM delay the client
   ping localhost -n 5 > nul
   cdb.exe -gG -snul -sins -y c:\ -srcpath c:\  -failinc  "%TrafficExe%" %Engine% -target:localhost -connections:1 -iterations:1 -pattern:%1 -io:%2 -verify:connection -msgwaitall:off -PrePostRecvs:3 -transfer:%VERY_LARGE_TRANSFER% -conn:%3
)

IF ERRORLEVEL 1 (
  echo TEST FAILED: this test is expected to succeed : %ERRORLEVEL%
  PAUSE
) else (
  echo PASSED
)



REM **********************************************************************************************
REM Test : sender sending more bytes than receiver is expecting, slight buffer count delta
REM **********************************************************************************************
Set ERRORLEVEL=
Set EXPECTED_ERROR=
if '%Role%' == 'server' (

  if /i '%1' == 'push' (
    Set EXPECTED_ERROR=1
    cdb.exe -gG -snul -sins -y c:\ -srcpath c:\  -failinc  "%TrafficExe%" %Engine% %ServerOptions% -pattern:%1 -io:%2 -verify:data -transfer:%VERY_SMALL_TRANSFER%

  ) else if /i '%1' == 'pull' (
    Set EXPECTED_ERROR=2
    cdb.exe -gG -snul -sins -y c:\ -srcpath c:\  -failinc  "%TrafficExe%" %Engine% %ServerOptions% -pattern:%1 -io:%2 -verify:data -transfer:%NORMAL_TRANSFER%

  ) else if /i '%1' == 'pushpull' (
    Set EXPECTED_ERROR=2
    cdb.exe -gG -snul -sins -y c:\ -srcpath c:\  -failinc  "%TrafficExe%" %Engine% %ServerOptions% -pattern:%1 -io:%2 -verify:data -transfer:%VERY_SMALL_TRANSFER%

  ) else if /i '%1' == 'duplex' (
    Set EXPECTED_ERROR=2
    cdb.exe -gG -snul -sins -y c:\ -srcpath c:\  -failinc  "%TrafficExe%" %Engine% %ServerOptions% -pattern:%1 -io:%2 -verify:data -transfer:%VERY_SMALL_TRANSFER%
  )
)

if '%Role%' == 'client' (
  REM delay the client
  ping localhost -n 5 > nul

  if /i '%1' == 'push' (
    Set EXPECTED_ERROR=1
    cdb.exe -gG -snul -sins -y c:\ -srcpath c:\  -failinc  "%TrafficExe%" %Engine% %ClientOptions% -pattern:%1 -io:%2 -verify:data -transfer:%NORMAL_TRANSFER% -conn:%3

  ) else if /i '%1' == 'pull' (
    Set EXPECTED_ERROR=1
    cdb.exe -gG -snul -sins -y c:\ -srcpath c:\  -failinc  "%TrafficExe%" %Engine% %ClientOptions% -pattern:%1 -io:%2 -verify:data -transfer:%VERY_SMALL_TRANSFER% -conn:%3

  ) else if /i '%1' == 'pushpull' (
    Set EXPECTED_ERROR=1
    cdb.exe -gG -snul -sins -y c:\ -srcpath c:\  -failinc  "%TrafficExe%" %Engine% %ClientOptions% -pattern:%1 -io:%2 -verify:data -transfer:%NORMAL_TRANSFER% -conn:%3

  ) else if /i '%1' == 'duplex' (
    Set EXPECTED_ERROR=1
    cdb.exe -gG -snul -sins -y c:\ -srcpath c:\  -failinc  "%TrafficExe%" %Engine% %ClientOptions% -pattern:%1 -io:%2 -verify:data -transfer:%NORMAL_TRANSFER% -conn:%3
  )
)

if '%EXPECTED_ERROR%' == '0' (
  REM Expect this teset to succeed
  IF '%ERRORLEVEL%' NEQ '0' (
    echo TEST FAILED: this test is expected to PASS : %ERRORLEVEL%
    PAUSE
  ) else (
    echo PASSED -- all instances transferred successfully
  )
) else if '%EXPECTED_ERROR%' == '1' (
  IF '%ERRORLEVEL%' NEQ '%CONNECTIONS%' (
    echo TEST FAILED: this test is expected to FAIL : %ERRORLEVEL%
    PAUSE
  ) else (
    echo PASSED -- all instances failed to transfer
  )
) else if '%EXPECTED_ERROR%' == '2' (
  IF ERRORLEVEL 1 (
    echo PASSED -- all instances failed to transfer
  ) else (
    echo TEST FAILED: this test is expected to FAIL : %ERRORLEVEL%
    PAUSE
  )
)

:exit
