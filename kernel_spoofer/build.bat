@echo off
REM =============================================
REM  JB Kernel HWID Spoofer - build script
REM  cut by lil bro
REM =============================================
REM  GEREKSINIMLER:
REM  1. Visual Studio 2022 (Build Tools yeterli)
REM  2. Windows Driver Kit (WDK) 10 — ayni VS surumune uyumlu
REM     https://learn.microsoft.com/en-us/windows-hardware/drivers/download-the-wdk
REM  3. Bu script'i "x64 Native Tools Command Prompt for VS 2022" icinden calistir
REM
REM  WDK_VER: kurulu WDK surum numarasina gore degistir
REM =============================================

set WDK_VER=10.0.26100.0

set WDK_ROOT=C:\Program Files (x86)\Windows Kits\10
set WDK_INC=%WDK_ROOT%\Include\%WDK_VER%
set WDK_LIB=%WDK_ROOT%\Lib\%WDK_VER%

echo.
echo [*] JB Kernel Spoofer derleniyor...
echo [*] WDK: %WDK_VER%
echo.

cl.exe /kernel /GS- /Gy /W4 /WX- /O2 ^
  /D "NTDDI_VERSION=0x0A00000C" ^
  /D "_WIN64" /D "_AMD64_" ^
  /D "POOL_NV_OPTIN=1" ^
  /D "_KERNEL_MODE" ^
  /I "%WDK_INC%\km" ^
  /I "%WDK_INC%\km\crt" ^
  /I "%WDK_INC%\shared" ^
  /c driver.c

if errorlevel 1 (
    echo.
    echo [!] DERLEME HATASI
    echo [!] "x64 Native Tools Command Prompt" icinden calistirdigindan emin ol
    echo [!] WDK_VER degiskenini kontrol et: %WDK_VER%
    echo.
    pause
    exit /b 1
)

link.exe /DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry ^
  /OUT:jb_kernel_spoofer.sys ^
  driver.obj ^
  /LIBPATH:"%WDK_LIB%\km\x64" ^
  ntoskrnl.lib hal.lib

if errorlevel 1 (
    echo.
    echo [!] LINK HATASI
    pause
    exit /b 1
)

echo.
echo ============================================
echo  jb_kernel_spoofer.sys HAZIR
echo ============================================
echo.
echo  KULLANIM:
echo  1. kdmapper indir: github.com/TheCruZ/kdmapper
echo     (kdmapper'i ayri derle veya release'den al)
echo  2. CMD'yi admin olarak ac
echo  3. Calistir:
echo       kdmapper.exe jb_kernel_spoofer.sys
echo  4. "Driver loaded" yazisi cikarsa basarili
echo  5. Oyunu ac, spoof aktif
echo  6. Reboot yapinca spoof kalkar, tekrar yukle
echo.
echo  NOT: HVCI aciksa kdmapper calismaz.
echo       Kapat: Windows Security ^> Device Security
echo              ^> Core Isolation ^> Memory Integrity OFF
echo       Reboot, sonra tekrar dene.
echo.
pause
