; ARGUS Windows Setup Installer (Inno Setup 6)
; Build via: ISCC.exe /DMyAppVersion=1.0.0 installer\argus.iss

#ifndef MyAppVersion
  #define MyAppVersion "1.0.0"
#endif

#define MyAppName "ARGUS"
#define MyAppFullName "ARGUS — Network Forensics & Intelligence"
#define MyAppPublisher "ARGUS Project"
#define MyAppURL "https://github.com/indoctrinatedrecluse/Argus"
#define MyAppExeName "argus_ui.exe"
#define MyAppCliName "argus.exe"

[Setup]
AppId={{8F3B6D41-7C12-4A9E-B245-1E9A03C7D810}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={autopf}\{#MyAppName}
DisableDirPage=no
UsePreviousAppDir=yes
DirExistsWarning=no
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=no
AllowNoIcons=yes
LicenseFile=..\LICENSE
OutputDir=..\dist
OutputBaseFilename=argus-v{#MyAppVersion}-windows-x64-setup
SetupIconFile=..\assets\argus.ico
UninstallDisplayIcon={app}\{#MyAppExeName},0
UninstallDisplayName={#MyAppFullName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
ChangesEnvironment=yes
ChangesAssociations=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "startmenuicon"; Description: "Create a Start Menu shortcut"; GroupDescription: "Shortcuts:"
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "Shortcuts:"; Flags: unchecked
Name: "addtopath"; Description: "Add ARGUS CLI (argus.exe) to user PATH"; GroupDescription: "Developer options:"
Name: "assocpcap"; Description: "Associate .pcap and .pcapng files with ARGUS"; GroupDescription: "File associations:"; Flags: unchecked

[Files]
Source: "..\target\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\{#MyAppCliName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\assets\argus.ico"; DestDir: "{app}\assets"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\NOTICE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\CHANGELOG.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\fixtures\*.pcap"; DestDir: "{app}\fixtures"; Flags: ignoreversion
Source: "..\fixtures\*.pcapng"; DestDir: "{app}\fixtures"; Flags: ignoreversion
Source: "..\fixtures\README.md"; DestDir: "{app}\fixtures"; Flags: ignoreversion
Source: "..\examples\*.pcap"; DestDir: "{app}\examples"; Flags: ignoreversion
Source: "..\examples\*.pcapng"; DestDir: "{app}\examples"; Flags: ignoreversion
Source: "..\examples\README.md"; DestDir: "{app}\examples"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"; IconIndex: 0; Tasks: startmenuicon
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"; IconFilename: "{app}\assets\argus.ico"; Tasks: startmenuicon
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"; IconIndex: 0; Tasks: desktopicon

[Registry]
; Append {app} to user PATH when selected (uses Inno's clean NeedsAddPath check in [Code]).
Root: HKCU; Subkey: "Environment"; ValueType: expandsz; ValueName: "Path"; ValueData: "{olddata};{app}"; Tasks: addtopath; Check: NeedsAddPath('{app}')
; Optional per-user/auto file associations for .pcap and .pcapng captures.
Root: HKA; Subkey: "Software\Classes\.pcap\OpenWithProgids"; ValueType: string; ValueName: "ARGUS.Capture"; ValueData: ""; Flags: uninsdeletevalue; Tasks: assocpcap
Root: HKA; Subkey: "Software\Classes\.pcapng\OpenWithProgids"; ValueType: string; ValueName: "ARGUS.Capture"; ValueData: ""; Flags: uninsdeletevalue; Tasks: assocpcap
Root: HKA; Subkey: "Software\Classes\ARGUS.Capture"; ValueType: string; ValueName: ""; ValueData: "ARGUS Packet Capture"; Flags: uninsdeletekey; Tasks: assocpcap
Root: HKA; Subkey: "Software\Classes\ARGUS.Capture\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: "{app}\{#MyAppExeName},0"; Tasks: assocpcap
Root: HKA; Subkey: "Software\Classes\ARGUS.Capture\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"" ""%1"""; Tasks: assocpcap

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[Code]
function NeedsAddPath(Param: string): boolean;
var
  OrigPath: string;
begin
  if not RegQueryStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', OrigPath) then
  begin
    Result := True;
    exit;
  end;
  Result := Pos(';' + Uppercase(ExpandConstant(Param)) + ';', ';' + Uppercase(OrigPath) + ';') = 0;
end;
