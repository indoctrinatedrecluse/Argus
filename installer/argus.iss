; ARGUS Windows Setup Installer (Inno Setup 6)
; Build via: ISCC.exe /DMyAppVersion=0.3.0-poc installer\argus.iss

#ifndef MyAppVersion
  #define MyAppVersion "0.3.0-poc"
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
DefaultGroupName={#MyAppName}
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

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "addtopath"; Description: "Add ARGUS CLI (argus.exe) to user PATH"; GroupDescription: "Developer options:"

[Files]
Source: "..\target\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\{#MyAppCliName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\assets\argus.ico"; DestDir: "{app}\assets"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\NOTICE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\fixtures\mixed_protocols.pcap"; DestDir: "{app}\fixtures"; Flags: ignoreversion
Source: "..\fixtures\README.md"; DestDir: "{app}\fixtures"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"; IconIndex: 0
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"; IconFilename: "{app}\assets\argus.ico"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"; IconIndex: 0; Tasks: desktopicon

[Registry]
; Append {app} to user PATH when selected (uses Inno's clean NeedsAddPath check in [Code]).
Root: HKCU; Subkey: "Environment"; ValueType: expandsz; ValueName: "Path"; ValueData: "{olddata};{app}"; Tasks: addtopath; Check: NeedsAddPath('{app}')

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
