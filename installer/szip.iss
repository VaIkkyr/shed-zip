#define AppName "S-Zip"
#ifndef AppVersion
#define AppVersion "0.2.2"
#endif
#define Release "..\native\target\release"
#define Clsid "{{7E3B1C2A-5D4F-4A8E-9B61-2C0F7D3A9E51}"

[Setup]
AppId={{B5E2D7A4-3C61-4F0B-9A8E-2D4C6F1B7E93}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher=VaIkkyr
AppPublisherURL=https://github.com/VaIkkyr/shed-zip
DefaultDirName={localappdata}\Programs\S-Zip
DisableDirPage=yes
DisableProgramGroupPage=yes
DisableReadyPage=yes
DisableWelcomePage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=out
OutputBaseFilename=S-Zip-Setup-{#AppVersion}
SetupIconFile=..\native\app\icons\icon.ico
UninstallDisplayIcon={app}\szip-app.exe
UninstallDisplayName={#AppName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ChangesAssociations=yes
CloseApplications=yes

[InstallDelete]
Type: files; Name: "{app}\szip_shell-*.dll"
Type: files; Name: "{app}\*.ps1"
Type: files; Name: "{app}\pwsh-path.txt"

[Files]
Source: "{#Release}\szip.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Release}\szip-app.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Release}\szip_shell.dll"; DestDir: "{app}"; DestName: "szip_shell-{#AppVersion}.dll"; Flags: ignoreversion uninsrestartdelete

[Icons]
Name: "{userprograms}\S-Zip"; Filename: "{app}\szip-app.exe"

[Registry]
Root: HKCU; Subkey: "Software\Classes\CLSID\{#Clsid}"; ValueType: string; ValueData: "S-Zip"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\CLSID\{#Clsid}\InprocServer32"; ValueType: string; ValueData: "{app}\szip_shell-{#AppVersion}.dll"
Root: HKCU; Subkey: "Software\Classes\CLSID\{#Clsid}\InprocServer32"; ValueType: string; ValueName: "ThreadingModel"; ValueData: "Apartment"
Root: HKCU; Subkey: "Software\Classes\*\shellex\ContextMenuHandlers\S-Zip"; ValueType: string; ValueData: "{#Clsid}"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\Directory\shellex\ContextMenuHandlers\S-Zip"; ValueType: string; ValueData: "{#Clsid}"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\.szip"; ValueType: string; ValueData: "S-Zip.Archive"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\.szip"; ValueType: string; ValueName: "Content Type"; ValueData: "application/x-7z-compressed"
Root: HKCU; Subkey: "Software\Classes\S-Zip.Archive"; ValueType: string; ValueData: "S-Zip archive"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\S-Zip.Archive\DefaultIcon"; ValueType: string; ValueData: """{app}\szip-app.exe"",0"
Root: HKCU; Subkey: "Software\Classes\S-Zip.Archive\shell\open\command"; ValueType: string; ValueData: """{app}\szip-app.exe"" ""%1"""

[Run]
Filename: "{app}\szip-app.exe"; Description: "Open S-Zip"; Flags: nowait postinstall skipifsilent
