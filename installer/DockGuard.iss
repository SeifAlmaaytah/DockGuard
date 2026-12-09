; DockGuard Inno Setup 6.7+ Deployment Script
; Build the PyInstaller bundle into ..\dist\DockGuard before compiling this script.

[Setup]
AppName=DockGuard
AppVerName=DockGuard 2.6.0 (Feature)
AppId={{7D3E5884-27D0-4E37-BD7E-37D2FA3B5A9C}
AppVersion=2.6.0
AppPublisher=DockGuard
DefaultDirName={localappdata}\Programs\DockGuard
DefaultGroupName=DockGuard
OutputBaseFilename=DockGuardSetup-2.6.0-deployment-suite
UninstallDisplayIcon={app}\DockGuard.exe
Compression=lzma2
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=lowest
DisableDirPage=auto
DisableProgramGroupPage=yes
ChangesAssociations=no
ShowLanguageDialog=yes
WizardStyle=modern light
WizardImageFile=..\static\brand\dockguard-wizard.bmp
WizardSmallImageFile=..\static\brand\dockguard-wizard-small.bmp

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:";
Name: "resetdata"; Description: "DANGER: PERMANENTLY ERASE existing company data, audit history, cards, users, inventory, and logs"; GroupDescription: "Danger zone - leave unchecked for normal updates. Enable only for a fresh installation or when you intentionally want to delete all local DockGuard data:"; Flags: unchecked

[Files]
Source: "..\dist\DockGuard\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "Stop DockGuard Server.cmd"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\DockGuard"; Filename: "{app}\DockGuard.exe"
Name: "{group}\Stop DockGuard Server"; Filename: "{app}\Stop DockGuard Server.cmd"; WorkingDir: "{app}"
Name: "{autodesktop}\DockGuard"; Filename: "{app}\DockGuard.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\DockGuard.exe"; Description: "Launch DockGuard"; Flags: postinstall skipifsilent nowait

[UninstallRun]
Filename: "{sys}\taskkill.exe"; Parameters: "/IM DockGuard.exe /F"; RunOnceId: "StopDockGuard"
Filename: "{sys}\taskkill.exe"; Parameters: "/IM RFIDGoodsGate.exe /F"; RunOnceId: "StopLegacyRFIDGoodsGate"

[InstallDelete]
Type: filesandordirs; Name: "{localappdata}\RFID Goods Gate"; Tasks: resetdata
Type: filesandordirs; Name: "{localappdata}\DockGuard"; Tasks: resetdata

[UninstallDelete]
Type: filesandordirs; Name: "{app}"
