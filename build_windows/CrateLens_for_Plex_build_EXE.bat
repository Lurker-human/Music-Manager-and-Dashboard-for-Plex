@echo off
echo Building CrateLens_for_Plex 2.0.0 as a folder - this takes 1-2 minutes ...
cd /d "%~dp0"
set ICO=
if exist "CrateLens_for_Plex.ico" set ICO=--icon "CrateLens_for_Plex.ico"
set VF=version_info_CrateLens_for_Plex.txt
> "%VF%" echo VSVersionInfo(
>> "%VF%" echo   ffi=FixedFileInfo(filevers=(2, 0, 0, 0), prodvers=(2, 0, 0, 0), mask=0x3f, flags=0x0, OS=0x40004, fileType=0x1, subtype=0x0, date=(0, 0)),
>> "%VF%" echo   kids=[
>> "%VF%" echo     StringFileInfo([StringTable('040904B0', [
>> "%VF%" echo       StringStruct('CompanyName', 'CrateLens for Plex'),
>> "%VF%" echo       StringStruct('FileDescription', 'CrateLens for Plex'),
>> "%VF%" echo       StringStruct('FileVersion', '2.0.0.0'),
>> "%VF%" echo       StringStruct('InternalName', 'CrateLens_for_Plex'),
>> "%VF%" echo       StringStruct('OriginalFilename', 'CrateLens_for_Plex.exe'),
>> "%VF%" echo       StringStruct('ProductName', 'CrateLens for Plex'),
>> "%VF%" echo       StringStruct('ProductVersion', '2.0.0.0'),
>> "%VF%" echo       StringStruct('LegalCopyright', 'MIT License')
>> "%VF%" echo     ])]),
>> "%VF%" echo     VarFileInfo([VarStruct('Translation', [1033, 1200])])
>> "%VF%" echo   ]
>> "%VF%" echo )
py -m pip install --quiet pyinstaller
if errorlevel 1 python -m pip install --quiet pyinstaller
py -m PyInstaller --onedir --windowed --noupx --clean %ICO% --version-file "%VF%" --name CrateLens_for_Plex cratelens_for_plex.py
if errorlevel 1 python -m PyInstaller --onedir --windowed --noupx --clean %ICO% --version-file "%VF%" --name CrateLens_for_Plex cratelens_for_plex.py
echo.
echo Compressing the folder and calculating the checksum ...
powershell -NoProfile -Command "Compress-Archive -Path 'dist\CrateLens_for_Plex' -DestinationPath 'dist\CrateLens_for_Plex_2.0.0.zip' -Force"
certutil -hashfile "dist\CrateLens_for_Plex_2.0.0.zip" SHA256
echo.
echo Done if there is no error message above: the program is in the folder "dist\CrateLens_for_Plex" (start CrateLens_for_Plex.exe inside it),
echo and as the ZIP file "dist\CrateLens_for_Plex_2.0.0.zip". The SHA-256 value is shown above and can be given to users.
echo Updating: copy the folder or ZIP over the existing installation; the data folder is kept.
pause
