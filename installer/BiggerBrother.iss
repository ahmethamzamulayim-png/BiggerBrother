; BiggerBrother installer
;
; Build with:  installer\build.ps1
;
; Two things here matter more than the rest:
;   1. Uninstall runs biggerbrother-unblock.exe, so no firewall filter and no DNS
;      change can outlive the program. This is the safety requirement, not a nicety.
;   2. The WebView2 runtime is checked, because a clean Windows install does not
;      always have it and its absence otherwise looks like a broken application.

#define AppName        "BiggerBrother"
#define AppVersion     "1.0.0"
#define AppPublisher   "Ahmet Hamza Mulayim"
#define AppExe         "BiggerBrother.exe"
#define AppUrl         "https://github.com/ahmethamzamulayim-png/BiggerBrother"

[Setup]
AppId={{7B2F4C61-9A3D-4E58-B0C7-1F6E2A5D8C93}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
AppSupportURL={#AppUrl}
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
UninstallDisplayIcon={app}\{#AppExe}
OutputDir=..\dist
OutputBaseFilename=BiggerBrother-{#AppVersion}-setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
; Per-machine install: the collector needs Administrator for its ETW session anyway.
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64compatible
ArchitecturesAllowed=x64compatible
DisableProgramGroupPage=yes
LicenseFile=..\LICENSE

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Shortcuts:"
Name: "startup";     Description: "Start BiggerBrother when I sign in"; GroupDescription: "Startup:"; Flags: unchecked

[Files]
Source: "..\dist\app\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\README.md";  DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE";    DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#AppName}";           Filename: "{app}\{#AppExe}"
Name: "{group}\Uninstall {#AppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#AppName}";     Filename: "{app}\{#AppExe}"; Tasks: desktopicon
; commonstartup, not userstartup: this is a per-machine install, and a shortcut in
; the installing administrator's startup folder would not run for the person who
; actually signs in.
Name: "{commonstartup}\{#AppName}";   Filename: "{app}\{#AppExe}"; Tasks: startup

[Run]
Filename: "{app}\{#AppExe}"; Description: "Start {#AppName} now"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; Remove every firewall filter this program ever created, before its files go.
; Runs first and is allowed to fail — a missing tool must not block uninstall.
Filename: "{app}\recovery\biggerbrother-unblock.exe"; Flags: runhidden skipifdoesntexist; RunOnceId: "RemoveFilters"
; Put DNS back if the sinkhole changed it.
Filename: "{app}\engine\BiggerBrother.Collector.exe"; Parameters: "--restore-dns"; Flags: runhidden skipifdoesntexist; RunOnceId: "RestoreDns"

[Code]
const
  WebView2Key = 'SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';
  WebView2Url = 'https://developer.microsoft.com/microsoft-edge/webview2/';

function WebView2Installed: Boolean;
var
  Version: String;
begin
  Result :=
    RegQueryStringValue(HKLM, WebView2Key, 'pv', Version) or
    RegQueryStringValue(HKCU, WebView2Key, 'pv', Version) or
    DirExists(ExpandConstant('{commonpf32}\Microsoft\EdgeWebView\Application')) or
    DirExists(ExpandConstant('{commonpf}\Microsoft\EdgeWebView\Application'));
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ErrorCode: Integer;
begin
  if CurStep = ssPostInstall then
  begin
    if not WebView2Installed then
    begin
      if MsgBox(
        'The Microsoft Edge WebView2 Runtime was not found.' + #13#10#13#10 +
        'BiggerBrother uses it to show its dashboard in a window. It is a free ' +
        'Microsoft component, separate from the Edge browser.' + #13#10#13#10 +
        'Open the download page now?' + #13#10#13#10 +
        'Without it, BiggerBrother still captures traffic and the dashboard is ' +
        'available in any browser at http://127.0.0.1:7654',
        mbConfirmation, MB_YESNO) = IDYES then
      begin
        ShellExec('open', WebView2Url, '', '', SW_SHOW, ewNoWait, ErrorCode);
      end;
    end;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
  begin
    MsgBox(
      'BiggerBrother will now remove any firewall filters it created and restore ' +
      'your DNS settings.' + #13#10#13#10 +
      'Your captured data in ProgramData\BiggerBrother is NOT deleted — it is a ' +
      'record of your own browsing, so removing it is left to you.',
      mbInformation, MB_OK);
  end;
end;
