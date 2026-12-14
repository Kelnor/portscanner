; Inno Setup Script (Optional alternative if Inno Setup 6 is installed)
[Setup]
AppName=CyberPort Scanner Enterprise
AppVersion=2.0.0
AppPublisher=CyberPort Security Team
DefaultDirName={localappdata}\CyberPortScanner
DefaultGroupName=CyberPort Scanner Enterprise
OutputDir=release\Client_Installer
OutputBaseFilename=CyberPortScanner_InnoSetup
SetupIconFile=app.ico
Compression=lzma2
SolidCompression=yes
PrivilegesRequired=lowest

[Languages]
Name: "korean"; MessagesFile: "compiler:Languages\Korean.isl"

[Tasks]
Name: "desktopicon"; Description: "바탕화면 바로가기 생성"; GroupDescription: "추가 작업:"

[Files]
Source: "dist\CyberPortScanner\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\CyberPort Scanner Enterprise"; Filename: "{app}\CyberPortScanner.exe"
Name: "{group}\CyberPort Scanner Enterprise 제거"; Filename: "{uninstallexe}"
Name: "{autodesktop}\CyberPort Scanner Enterprise"; Filename: "{app}\CyberPortScanner.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\CyberPortScanner.exe"; Description: "CyberPort Scanner 실행"; Flags: nowait postinstall skipifsilent
