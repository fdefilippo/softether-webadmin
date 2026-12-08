; Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
; SPDX-License-Identifier: GPL-3.0-or-later

; Windows installer of softether-webadmin, for Inno Setup 6 and 7.
;
; Built by "make setup", from the top of the repository:
;   iscc /DAppVersion=<version> /DAppVersionNumeric=<x.y.z> /DSourceExe=<exe> /Odist packaging\windows\softether-webadmin.iss
; SourceDir is the top of the repository, so relative paths given to iscc
; (SourceExe, /O) are relative to it.
;
; Installs the service "softether-webadmin" (LocalSystem, automatic start,
; restarted when it fails), its Event Log source, and the configuration in
; %ProgramData%\softether-webadmin, which is created only if missing and
; closed to SYSTEM and Administrators on every install and upgrade (a data
; folder that Setup did not create, owned by someone else or writable by
; other accounts, is moved aside and replaced). Setup exits with code 10 if it
; could not set up the service. Upgrades run the same setup again.
; Uninstalling removes the program, the service and the Event Log source, and
; keeps %ProgramData%\softether-webadmin and SoftEther's adminip.txt.

#ifndef AppVersion
  #error Define AppVersion, for example iscc /DAppVersion=1.2.3
#endif
#ifndef AppVersionNumeric
  #error Define AppVersionNumeric, the numeric part of AppVersion, for example iscc /DAppVersionNumeric=1.2.3
#endif
#if AppVersionNumeric == ""
  #error AppVersionNumeric is empty: give the numeric part of AppVersion, or 0.0.0 if it has none
#endif
#ifndef SourceExe
  #define SourceExe "build\windows-amd64\softether-webadmin.exe"
#endif

#if VER < EncodeVer(6,4,0)
  #error Inno Setup 6.4 or later is required
#endif

#define AppName "softether-webadmin"

[Setup]
; Never change AppId: upgrades find the installed version through it.
AppId={{DDB45BF5-E326-434B-A147-EDB011096B3B}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher=Francesco Defilippo
AppPublisherURL=https://github.com/fdefilippo/softether-webadmin
AppSupportURL=https://github.com/fdefilippo/softether-webadmin/issues
VersionInfoVersion={#AppVersionNumeric}
VersionInfoProductTextVersion={#AppVersion}
VersionInfoDescription={#AppName} setup
SourceDir=..\..
OutputDir=dist
OutputBaseFilename={#AppName}-{#AppVersion}-setup
DefaultDirName={autopf}\{#AppName}
; The service runs as LocalSystem from this folder: it stays in Program
; Files, and the folder is closed to writing by non-administrators anyway
; (PrepareProgramDir), in case /DIR= puts it somewhere else.
DisableDirPage=yes
DisableProgramGroupPage=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
MinVersion=10.0
WizardStyle=modern
UninstallDisplayName={#AppName}
UninstallDisplayIcon={app}\softether-webadmin.exe
Compression=lzma2
SolidCompression=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "{#SourceExe}"; DestDir: "{app}"; DestName: "softether-webadmin.exe"; Flags: ignoreversion
; Template of a new configuration, written by the code below only if there is
; no configuration yet.
Source: "packaging\windows\config.toml"; Flags: dontcopy

[Dirs]
; Created, and closed, by the code below before the files are copied: listed
; here so that uninstalling removes it.
Name: "{app}"; Flags: uninsalwaysuninstall

[Registry]
; Event Log source of the service, with the message file of EventCreate.exe
; (event ID 1). Removed on uninstall.
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Services\EventLog\Application\softether-webadmin"; Flags: uninsdeletekey
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Services\EventLog\Application\softether-webadmin"; ValueType: expandsz; ValueName: "EventMessageFile"; ValueData: "%SystemRoot%\System32\EventCreate.exe"
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Services\EventLog\Application\softether-webadmin"; ValueType: dword; ValueName: "TypesSupported"; ValueData: "7"

[Run]
Filename: "{code:GetWebURL}"; Description: "Open the web interface"; Flags: postinstall shellexec nowait skipifsilent

[Code]
const
  ServiceName = 'softether-webadmin';
  ServiceKey = 'SYSTEM\CurrentControlSet\Services\softether-webadmin';
  // Services of SoftEther VPN Server: Developer Edition (5.x) and Stable
  // Edition (4.x), as GC_SVC_NAME_VPNSERVER in their src/GlobalConst.h.
  SoftEtherServiceDev = 'SEVPNSERVERDEV';
  SoftEtherServiceStable = 'SEVPNSERVER';
  ServicesKey = 'SYSTEM\CurrentControlSet\Services\';
  // Well-known SIDs for icacls: LocalSystem, BUILTIN\Administrators, BUILTIN\Users.
  SidSystem = '*S-1-5-18';
  SidAdmins = '*S-1-5-32-544';
  SidUsers = '*S-1-5-32-545';
  // Owners of a data folder that Setup trusts: LocalSystem, Administrators,
  // TrustedInstaller.
  OwnerSystem = 'S-1-5-18';
  OwnerAdmins = 'S-1-5-32-544';
  OwnerTrustedInstaller = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464';
  // FILE_ATTRIBUTE_REPARSE_POINT: junctions and symbolic links.
  AttrReparsePoint = $400;
  // Access rights that let an account change a folder or what is in it:
  // FILE_WRITE_DATA (create files), FILE_APPEND_DATA (create folders),
  // FILE_WRITE_EA, FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES, DELETE,
  // WRITE_DAC, WRITE_OWNER, MAXIMUM_ALLOWED, GENERIC_ALL, GENERIC_WRITE.
  WriteRights = $520D0156;
  // INHERIT_ONLY_ACE: an entry that applies only to what is created inside.
  AceInheritOnly = $08;
  // What FirstEntry returns for a folder it cannot list: not a path (no
  // file name contains ':'), and not empty, so the folder counts as not empty.
  Unlistable = ':cannot be listed';
  DefaultURL = 'https://127.0.0.1:9443/';
  // sc.exe exit code when the service does not exist.
  ErrorServiceDoesNotExist = 1060;
  // sc.exe exit code of "start" when the service is already running.
  ErrorServiceAlreadyRunning = 1056;
  // sc.exe exit code of "stop" when the service is not running.
  ErrorServiceNotActive = 1062;
  // Numeric states on the STATE line of "sc query" (SERVICE_STOPPED,
  // SERVICE_RUNNING); StateAbsent and StateUnknown are Setup's own.
  StateStopped = 1;
  StateRunning = 4;
  StateAbsent = 0;
  StateUnknown = -1;
  // How long Setup waits for the service to be running after "sc start".
  StartWaitSeconds = 15;
  // Exit code of a Setup that installed the files but could not set up the
  // service (Inno Setup's own exit codes are 0 to 8).
  ServiceErrorExitCode = 10;

var
  DataDir: String;        // %ProgramData%\softether-webadmin
  ConfigFile: String;     // DataDir\config.toml
  ConfigCreated: Boolean;
  SoftEtherDir: String;
  SoftEtherFound: Boolean;
  SoftEtherService: String; // SEVPNSERVERDEV or SEVPNSERVER, if one was found
  // The SoftEther service exists, but its folder could not be read from its
  // ImagePath.
  SoftEtherUnparsed: Boolean;
  SoftEtherImagePath: String; // as read from the registry, for the log
  AdminIPNote: String;
  ServiceStarted: Boolean;
  ServiceRunning: Boolean; // RUNNING within StartWaitSeconds of "sc start"
  ServiceError: String;   // why the service could not be set up, if it could not
  MovedAsideNote: String; // where an untrusted data folder was moved
  StoppedBySetup: Boolean;
  InstallDone: Boolean;

// ---------------------------------------------------------------- helpers

// RunTool runs a program of the System directory (sc.exe, icacls.exe) hidden,
// logs the command, its output and its exit code, and returns the exit code,
// or -1 if the program could not be started.
function RunTool(const Name, Params: String): Integer;
var
  Code: Integer;
begin
  Log(Format('Running %s %s', [Name, Params]));
  if ExecAndLogOutput(ExpandConstant('{sys}\') + Name, Params, '', SW_HIDE, ewWaitUntilTerminated, Code, nil) then
  begin
    Log(Format('%s exit code: %d', [Name, Code]));
    Result := Code;
  end else
  begin
    Log(Format('%s could not be started: %s', [Name, SysErrorMessage(Code)]));
    Result := -1;
  end;
end;

// PathExists reports whether Path exists as anything: file, folder, or link,
// even a link whose target is missing.
function PathExists(const Path: String): Boolean;
var
  R: TFindRec;
begin
  Result := FindFirst(Path, R);
  if Result then
    FindClose(R);
end;

// IsLink reports whether Path itself is a junction or a symbolic link.
function IsLink(const Path: String): Boolean;
var
  R: TFindRec;
begin
  Result := False;
  if FindFirst(Path, R) then
  try
    Result := (R.Attributes and AttrReparsePoint) <> 0;
  finally
    FindClose(R);
  end;
end;

// FindLinkBelow returns the first junction or symbolic link inside Dir, at
// any depth, or '' if there is none. It does not descend into links.
function FindLinkBelow(const Dir: String): String;
var
  R: TFindRec;
  P: String;
begin
  Result := '';
  if FindFirst(Dir + '\*', R) then
  try
    repeat
      if (R.Name <> '.') and (R.Name <> '..') then
      begin
        P := Dir + '\' + R.Name;
        if (R.Attributes and AttrReparsePoint) <> 0 then
          Result := P
        else if (R.Attributes and FILE_ATTRIBUTE_DIRECTORY) <> 0 then
          Result := FindLinkBelow(P);
      end;
    until (Result <> '') or not FindNext(R);
  finally
    FindClose(R);
  end;
end;

// FirstEntry returns the path of the first file or folder inside Dir, '' if
// Dir is empty, or Unlistable if Dir cannot be listed (even an empty folder
// lists "." and ".."), which callers treat as not empty.
function FirstEntry(const Dir: String): String;
var
  R: TFindRec;
begin
  Result := '';
  if not FindFirst(Dir + '\*', R) then
  begin
    Log(Format('Could not list %s', [Dir]));
    Result := Unlistable;
    Exit;
  end;
  try
    repeat
      if (R.Name <> '.') and (R.Name <> '..') then
        Result := Dir + '\' + R.Name;
    until (Result <> '') or not FindNext(R);
  finally
    FindClose(R);
  end;
end;

function LinkError(const Path: String): String;
begin
  Result := Format('%s is a junction or a symbolic link. Setup does not follow links there: remove it and run Setup again.', [Path]);
end;

// ---------------------------------------------------------------- service

// ServiceFailed records that the service could not be set up: Setup shows
// why, repeats it on the finish page and exits with ServiceErrorExitCode.
procedure ServiceFailed(const Msg: String);
begin
  Log('Error: ' + Msg);
  if ServiceError <> '' then
    ServiceError := ServiceError + #13#10;
  ServiceError := ServiceError + Msg;
  SuppressibleMsgBox(Msg, mbError, MB_OK, IDOK);
end;

// Sc runs sc.exe with Params and reports whether it succeeded; if not, it
// records the failure with ServiceFailed, saying it could not do What.
function Sc(const Params, What: String): Boolean;
var
  Code: Integer;
begin
  Code := RunTool('sc.exe', Params);
  Result := Code = 0;
  if not Result then
    ServiceFailed(Format('Could not %s (sc.exe exit code %d).', [What, Code]));
end;

// ParseState returns the number on the STATE line of "sc query", such as
// "        STATE              : 4  RUNNING", or StateUnknown if Line is not
// that line. The number does not depend on the language of Windows. The
// label may be translated (ETAT, STATUS, ...), the state name after the
// number is not: a line counts as the STATE line if its label is STATE or if
// a single digit 1 to 7 is followed by one of the state names.
function ParseState(const Line: String): Integer;
var
  Lbl, S, Name: String;
  P: Integer;
begin
  Result := StateUnknown;
  P := Pos(':', Line);
  if P = 0 then
    Exit;
  Lbl := Uppercase(Trim(Copy(Line, 1, P - 1)));
  S := Trim(Copy(Line, P + 1, Length(Line)));
  if (S = '') or (S[1] < '1') or (S[1] > '7') then
    Exit;
  if (Length(S) > 1) and (S[2] <> ' ') and (S[2] <> #9) then
    Exit;
  Name := Trim(Copy(S, 2, Length(S)));
  if (Lbl = 'STATE') or (Name = 'STOPPED') or (Name = 'START_PENDING') or (Name = 'STOP_PENDING')
    or (Name = 'RUNNING') or (Name = 'CONTINUE_PENDING') or (Name = 'PAUSE_PENDING') or (Name = 'PAUSED') then
    Result := Ord(S[1]) - Ord('0');
end;

// QueryStateOf returns the state of the service Name from "sc query":
// StateStopped, StateRunning or another SERVICE_* state number; StateAbsent
// if it does not exist; StateUnknown if sc.exe failed or printed no STATE
// line.
function QueryStateOf(const Name: String): Integer;
var
  Output: TExecOutput;
  Code, I: Integer;
begin
  Result := StateUnknown;
  if not ExecAndCaptureOutput(ExpandConstant('{sys}\sc.exe'), 'query ' + Name, '', SW_HIDE, ewWaitUntilTerminated, Code, Output) then
  begin
    Log('sc.exe query could not be started: ' + SysErrorMessage(Code));
    Exit;
  end;
  if Code = ErrorServiceDoesNotExist then
  begin
    Result := StateAbsent;
    Exit;
  end;
  if Code <> 0 then
  begin
    Log(Format('sc.exe query exit code: %d', [Code]));
    Exit;
  end;
  for I := 0 to GetArrayLength(Output.StdOut) - 1 do
    if ParseState(Output.StdOut[I]) <> StateUnknown then
    begin
      Result := ParseState(Output.StdOut[I]);
      Break;
    end;
  if Result = StateUnknown then
    Log('sc.exe query ' + Name + ' printed no STATE line');
end;

// QueryServiceState returns the state of the softether-webadmin service, as
// QueryStateOf.
function QueryServiceState: Integer;
begin
  Result := QueryStateOf(ServiceName);
end;

// ServiceStopped reports whether the service is stopped or does not exist.
function ServiceStopped: Boolean;
var
  State: Integer;
begin
  State := QueryServiceState;
  Result := (State = StateStopped) or (State = StateAbsent);
end;

// WaitServiceRunning waits up to StartWaitSeconds for the service to be
// running, and reports whether it is. "sc start" returns as soon as the
// service is START_PENDING. A service that stops on its way is not waited
// for.
function WaitServiceRunning: Boolean;
var
  I, State: Integer;
begin
  Result := False;
  State := StateUnknown;
  for I := 1 to StartWaitSeconds * 2 do
  begin
    State := QueryServiceState;
    if State = StateRunning then
    begin
      Result := True;
      Exit;
    end;
    if (State = StateStopped) or (State = StateAbsent) then
      Break;
    Sleep(500);
  end;
  Log(Format('The service is not running %d seconds after it was started (last state %d)', [StartWaitSeconds, State]));
end;

// StopService stops the service if it exists and is not stopped, waiting up
// to 30 seconds for it to be stopped. It reports whether the service is now
// stopped (or absent).
function StopService: Boolean;
var
  I, Code: Integer;
begin
  Result := True;
  if not RegKeyExists(HKLM, ServiceKey) or ServiceStopped then
    Exit;
  Code := RunTool('sc.exe', 'stop ' + ServiceName);
  if (Code <> 0) and (Code <> ErrorServiceNotActive) then
    Log(Format('sc.exe stop failed (exit code %d); waiting for the service to stop anyway', [Code]));
  for I := 1 to 60 do
  begin
    if ServiceStopped then
    begin
      StoppedBySetup := True;
      Exit;
    end;
    Sleep(500);
  end;
  Result := ServiceStopped;
  if Result then
    StoppedBySetup := True;
end;

// InstallService creates the service, or reconfigures it if it exists, and
// starts it. Every failure is recorded with ServiceFailed.
procedure InstallService;
var
  BinPath, Verb: String;
  Code: Integer;
begin
  // binPath is the quoted path of the program followed by " serve"; the
  // inner quotes are escaped for sc.exe's command line.
  BinPath := '"\"' + ExpandConstant('{app}\softether-webadmin.exe') + '\" serve"';
  if RegKeyExists(HKLM, ServiceKey) then
    Verb := 'config'
  else
    Verb := 'create';
  // obj= also on config: an existing service may have been moved to another
  // account; password= "" drops the password such an account had.
  if not Sc(Format('%s %s binPath= %s start= auto obj= LocalSystem password= "" DisplayName= "%s"', [Verb, ServiceName, BinPath, ServiceName]),
    Verb + ' the softether-webadmin service') then
    Exit;
  if not Sc(Format('description %s "Web administration interface for SoftEther VPN Server."', [ServiceName]),
    'set the description of the service') then
    Exit;
  if not Sc(Format('failure %s reset= 86400 actions= restart/60000/restart/60000/restart/60000', [ServiceName]),
    'set the recovery actions of the service (restart after 1 minute)') then
    Exit;
  // Also restart when the service stops itself with an error exit code, not
  // only when the process dies.
  if not Sc(Format('failureflag %s 1', [ServiceName]),
    'enable the recovery actions of the service for error exits') then
    Exit;
  Code := RunTool('sc.exe', 'start ' + ServiceName);
  ServiceStarted := (Code = 0) or (Code = ErrorServiceAlreadyRunning);
  if not ServiceStarted then
  begin
    ServiceFailed(Format('The softether-webadmin service did not start (sc.exe exit code %d): see Event Viewer, Windows Logs, Application, and the log file in %s\log.', [Code, DataDir]));
    Exit;
  end;
  // Not running yet is not a failure of Setup: the service may still be
  // starting, and if it stopped the reason is in the Event Log.
  ServiceRunning := WaitServiceRunning;
end;

// ---------------------------------------------------------------- SoftEther

// DetectSoftEther sets SoftEtherDir to the folder of the SoftEther VPN Server
// service from its ImagePath: SEVPNSERVERDEV (Developer Edition) or
// SEVPNSERVER (Stable Edition). If both exist, the one running is the one
// softether-webadmin talks to; if neither or both are running, the Developer
// Edition. Without either service SoftEtherDir is the default folder of the
// Stable Edition, as adminip_path in config.toml. If the service is there but
// its folder cannot be read from the ImagePath, it sets SoftEtherUnparsed, and
// no adminip.txt is created.
procedure DetectSoftEther;
var
  RawImagePath, DevImagePath, StableImagePath, ImagePath, Exe, Name: String;
  HasDev, HasStable: Boolean;
  P: Integer;
begin
  SoftEtherDir := ExpandConstant('{commonpf64}\SoftEther VPN Server');
  SoftEtherFound := False;
  SoftEtherUnparsed := False;
  SoftEtherService := '';
  HasDev := RegQueryStringValue(HKLM, ServicesKey + SoftEtherServiceDev, 'ImagePath', DevImagePath);
  HasStable := RegQueryStringValue(HKLM, ServicesKey + SoftEtherServiceStable, 'ImagePath', StableImagePath);
  if HasDev and HasStable then
  begin
    if (QueryStateOf(SoftEtherServiceStable) = StateRunning) and (QueryStateOf(SoftEtherServiceDev) <> StateRunning) then
      SoftEtherService := SoftEtherServiceStable
    else
      SoftEtherService := SoftEtherServiceDev;
    Log(Format('Both %s and %s exist; using %s', [SoftEtherServiceDev, SoftEtherServiceStable, SoftEtherService]));
  end
  else if HasDev then
    SoftEtherService := SoftEtherServiceDev
  else if HasStable then
    SoftEtherService := SoftEtherServiceStable
  else
  begin
    Log(Format('SoftEther VPN Server service (%s or %s) not found; assuming %s', [SoftEtherServiceDev, SoftEtherServiceStable, SoftEtherDir]));
    Exit;
  end;
  if SoftEtherService = SoftEtherServiceDev then
    RawImagePath := DevImagePath
  else
    RawImagePath := StableImagePath;
  SoftEtherImagePath := RawImagePath;
  Log(SoftEtherService + ' ImagePath: ' + RawImagePath);
  ImagePath := Trim(RawImagePath);
  Exe := '';
  if Copy(ImagePath, 1, 1) = '"' then
  begin
    // "C:\path\vpnserver.exe" arguments
    Delete(ImagePath, 1, 1);
    P := Pos('"', ImagePath);
    if P > 0 then
      Exe := Copy(ImagePath, 1, P - 1);
  end else
  begin
    // C:\path\vpnserver.exe arguments: up to the first .exe
    P := Pos('.exe', Lowercase(ImagePath));
    if P > 0 then
      Exe := Copy(ImagePath, 1, P + 3);
  end;
  if Copy(Exe, 1, 4) = '\??\' then
    Delete(Exe, 1, 4);
  // A leading %VARIABLE% (REG_EXPAND_SZ values are read unexpanded).
  if Copy(Exe, 1, 1) = '%' then
  begin
    Name := Copy(Exe, 2, Length(Exe));
    P := Pos('%', Name);
    if P > 1 then
      Exe := GetEnv(Copy(Name, 1, P - 1)) + Copy(Name, P + 1, Length(Name));
  end;
  if (Pos(':\', Exe) = 2) or (Copy(Exe, 1, 2) = '\\') then
  begin
    SoftEtherDir := ExtractFileDir(Exe);
    SoftEtherFound := True;
    Log('SoftEther VPN Server folder: ' + SoftEtherDir);
  end else
  begin
    SoftEtherUnparsed := True;
    Log('Could not read the folder of ' + SoftEtherService + ' from its ImagePath: ' + RawImagePath);
  end;
end;

// CreateAdminIP creates adminip.txt in the SoftEther folder, allowing remote
// administration from loopback only, if the folder exists and the file does
// not. An existing adminip.txt is never touched.
procedure CreateAdminIP;
var
  F: String;
  Lines: TArrayOfString;
begin
  F := SoftEtherDir + '\adminip.txt';
  if SoftEtherUnparsed then
    AdminIPNote := 'SoftEther VPN Server service found but its folder could not be determined; adminip.txt was not created. Until it exists, SoftEther accepts remote administration from any address: create it in the SoftEther VPN Server folder and set adminip_path in the configuration.'
  else if not DirExists(SoftEtherDir) then
    AdminIPNote := Format('%s does not exist, so adminip.txt was not created: until it exists, SoftEther accepts remote administration from any address. Create it, or use "Restrict to loopback" on the dashboard.', [SoftEtherDir])
  else if PathExists(F) then
    AdminIPNote := Format('Existing %s kept unchanged; the web interface warns if it is not loopback-only.', [F])
  else
  begin
    SetArrayLength(Lines, 4);
    Lines[0] := '# Created by the softether-webadmin package.';
    Lines[1] := '# SoftEther accepts remote administration only from the addresses listed here.';
    Lines[2] := '127.0.0.1/32';
    Lines[3] := '::1/128';
    if SaveStringsToFile(F, Lines, False) then
      AdminIPNote := Format('Created %s allowing remote administration from loopback only (127.0.0.1/32, ::1/128). Edit it to allow other addresses, e.g. for the SoftEther VPN Server Manager.', [F])
    else
      AdminIPNote := Format('Could not create %s: until it exists, SoftEther accepts remote administration from any address. Create it, or use "Restrict to loopback" on the dashboard.', [F]);
  end;
  if SoftEtherUnparsed then
    Log(AdminIPNote + ' ' + SoftEtherService + ' ImagePath: ' + SoftEtherImagePath)
  else
    Log(AdminIPNote);
end;

// ---------------------------------------------------------------- folders

// CloseAcl gives Path a protected DACL that grants full control to SYSTEM and
// Administrators, removing the inherited entries and any earlier entry of
// those two. On a folder the entries are inherited by files and folders; on a
// file inheritance means nothing, so it gets plain entries. /L: a link
// itself, never its target.
function CloseAcl(const Path: String; IsDir: Boolean): Boolean;
var
  Inherit: String;
begin
  if IsDir then
    Inherit := '(OI)(CI)'
  else
    Inherit := '';
  Result := RunTool('icacls.exe', Format('"%s" /inheritance:r /grant:r %s:%sF %s:%sF /L', [Path, SidSystem, Inherit, SidAdmins, Inherit])) = 0;
end;

// SetOwnerAdmins makes Administrators the owner of Dir and of everything
// below it. Call it only after FindLinkBelow found no link there.
function SetOwnerAdmins(const Dir: String): Boolean;
begin
  Result := RunTool('icacls.exe', Format('"%s" /setowner %s /T /C /L', [Dir, SidAdmins])) = 0;
end;

// TomlString quotes S as a TOML string: a literal string, where backslashes
// need no escaping, unless S contains a single quote.
function TomlString(S: String): String;
begin
  if Pos('''', S) = 0 then
    Result := '''' + S + ''''
  else
  begin
    StringChangeEx(S, '\', '\\', True);
    StringChangeEx(S, '"', '\"', True);
    Result := '"' + S + '"';
  end;
end;

// WriteConfig writes a new ConfigFile from the template, with adminip_path
// after its commented-out line when the SoftEther VPN Server service was found.
function WriteConfig: Boolean;
var
  Lines, NewLines: TArrayOfString;
  I, N: Integer;
  Inserted: Boolean;
  Setting: String;
begin
  Result := False;
  ExtractTemporaryFile('config.toml');
  if not LoadStringsFromFile(ExpandConstant('{tmp}\config.toml'), Lines) then
    Exit;
  if not SoftEtherFound then
    NewLines := Lines
  else
  begin
    Setting := 'adminip_path = ' + TomlString(SoftEtherDir + '\adminip.txt');
    SetArrayLength(NewLines, GetArrayLength(Lines) + 1);
    N := 0;
    Inserted := False;
    for I := 0 to GetArrayLength(Lines) - 1 do
    begin
      NewLines[N] := Lines[I];
      N := N + 1;
      if not Inserted and (Copy(Lines[I], 1, 13) = '#adminip_path') then
      begin
        NewLines[N] := Setting;
        N := N + 1;
        Inserted := True;
      end;
    end;
    if not Inserted then
      NewLines[N] := Setting;
    Log('New configuration with ' + Setting);
  end;
  Result := SaveStringsToUTF8FileWithoutBOM(ConfigFile, NewLines, False);
end;

// IsSid reports whether S has the form of a SID: S-1- followed by digits and
// dashes.
function IsSid(const S: String): Boolean;
var
  I: Integer;
begin
  Result := (Length(S) > 4) and (Copy(S, 1, 4) = 'S-1-');
  if Result then
    for I := 5 to Length(S) do
      if ((S[I] < '0') or (S[I] > '9')) and (S[I] <> '-') then
        Result := False;
end;

// ReadOwner returns the SID of the owner of the folder Path, read by Windows
// PowerShell through .NET (DirectorySecurity), or '' if it could not be read
// or parsed: PowerShell
// failed, or did not print exactly one SID. Started is false if PowerShell
// itself could not be run.
// Not Get-Acl: started from PowerShell 7, Setup inherits a PSModulePath with
// which Windows PowerShell cannot load Get-Acl's module.
function ReadOwner(const Path: String; var Started: Boolean): String;
var
  Output: TExecOutput;
  Code, I: Integer;
  P, S: String;
begin
  Result := '';
  P := Path;
  StringChangeEx(P, '''', '''''', True);
  Started := ExecAndCaptureOutput(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    Format('-NoProfile -NonInteractive -Command "[System.Security.AccessControl.DirectorySecurity]::new(''%s'',[System.Security.AccessControl.AccessControlSections]''Owner,Access'').GetOwner([System.Security.Principal.SecurityIdentifier]).Value"', [P]),
    '', SW_HIDE, ewWaitUntilTerminated, Code, Output);
  if not Started then
  begin
    Log('Windows PowerShell could not be started: ' + SysErrorMessage(Code));
    Exit;
  end;
  for I := 0 to GetArrayLength(Output.StdErr) - 1 do
    Log('PowerShell: ' + Output.StdErr[I]);
  if Code = 0 then
    for I := 0 to GetArrayLength(Output.StdOut) - 1 do
    begin
      S := Trim(Output.StdOut[I]);
      if S = '' then
        Continue;
      if (Result = '') and IsSid(S) then
        Result := S
      else
      begin
        // Anything else on standard output: not the expected answer.
        Result := '';
        Break;
      end;
    end;
  Log(Format('Owner of %s: "%s" (PowerShell exit code %d)', [Path, Result, Code]));
end;

// TrustedSid reports whether Sid is SYSTEM, Administrators or
// TrustedInstaller: the owners, and the only accounts with write access, of a
// data folder that Setup trusts.
function TrustedSid(const Sid: String): Boolean;
begin
  Result := (Sid = OwnerSystem) or (Sid = OwnerAdmins) or (Sid = OwnerTrustedInstaller);
end;

// NextField removes the first space-separated field from S and returns it.
function NextField(var S: String): String;
var
  P: Integer;
begin
  S := TrimLeft(S);
  P := Pos(' ', S);
  if P = 0 then
  begin
    Result := S;
    S := '';
  end else
  begin
    Result := Copy(S, 1, P - 1);
    S := TrimLeft(Copy(S, P + 1, Length(S)));
  end;
end;

// ParseCount returns S as a number, 0 to 2147483647, or -1 if S is anything
// else.
function ParseCount(const S: String): Integer;
var
  I: Integer;
begin
  Result := -1;
  if (S = '') or (Length(S) > 10) then
    Exit;
  for I := 1 to Length(S) do
    if (S[I] < '0') or (S[I] > '9') then
      Exit;
  if (Length(S) = 10) and (S > '2147483647') then
    Exit;
  Result := StrToIntDef(S, -1);
end;

// ParseDacl parses the DACL as FindOpenAce prints it: one line
// "ACE <type> <flags> <mask> <SID>" per entry, then "END <number of
// entries>"; "NULL" first if there is no DACL at all, which grants everything
// to everyone. It looks for an entry that lets an account other than SYSTEM,
// Administrators or TrustedInstaller change the folder or what is in it: an
// allow entry, not inherit-only, with any of WriteRights. Deny entries (types
// 1, 6, 10, 12) grant nothing; every other type counts as granting. It
// returns True if Lines is well formed, with Open set to '' or to a
// description of the first such entry; False, with Open '', if not.
function ParseDacl(const Lines: TArrayOfString; var Open: String): Boolean;
var
  I, Count, AceType, Flags, Mask: Integer;
  S, Line, Tag, Sid: String;
  NullDacl, Ended: Boolean;
begin
  Result := False;
  Open := '';
  Count := 0;
  NullDacl := False;
  Ended := False;
  for I := 0 to GetArrayLength(Lines) - 1 do
  begin
    Line := Trim(Lines[I]);
    if Line = '' then
      Continue;
    Log('  ' + Line);
    // Nothing may follow END.
    if Ended then
    begin
      Open := '';
      Exit;
    end;
    S := Line;
    Tag := NextField(S);
    if (Tag = 'NULL') and (S = '') and not NullDacl and (Count = 0) then
    begin
      NullDacl := True;
      Open := 'it has no DACL, which grants full control to everyone';
    end else if (Tag = 'ACE') and not NullDacl then
    begin
      AceType := ParseCount(NextField(S));
      Flags := ParseCount(NextField(S));
      Mask := ParseCount(NextField(S));
      Sid := NextField(S);
      if (S <> '') or (AceType < 0) or (AceType > 255) or (Flags < 0) or (Flags > 255) or (Mask < 0) or not IsSid(Sid) then
      begin
        Open := '';
        Exit;
      end;
      Count := Count + 1;
      if (Open = '') and (AceType <> 1) and (AceType <> 6) and (AceType <> 10) and (AceType <> 12)
        and ((Flags and AceInheritOnly) = 0) and ((Mask and WriteRights) <> 0) and not TrustedSid(Sid) then
        Open := Format('an entry of type %d gives %s the access mask %d', [AceType, Sid, Mask]);
    end else if (Tag = 'END') and (ParseCount(S) = Count) then
      Ended := True
    else
    begin
      Open := '';
      Exit;
    end;
  end;
  Result := Ended;
  if not Result then
    Open := '';
end;

// FindOpenAce reads the DACL of Path with Windows PowerShell, in the same
// fail-safe way as ReadOwner, and parses it with ParseDacl. It returns True
// if the DACL was read and parsed, with Open set as ParseDacl sets it; False
// if not (Started is false if PowerShell itself could not be run). The mask
// is printed without its top bit, GENERIC_READ, so that it fits a 32-bit
// signed integer.
function FindOpenAce(const Path: String; var Started: Boolean; var Open: String): Boolean;
var
  Output: TExecOutput;
  Code, I: Integer;
  P: String;
begin
  Result := False;
  Open := '';
  P := Path;
  StringChangeEx(P, '''', '''''', True);
  Started := ExecAndCaptureOutput(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    Format('-NoProfile -NonInteractive -Command "$ErrorActionPreference=''Stop''; $d=[System.Security.AccessControl.RawSecurityDescriptor]::new([System.Security.AccessControl.DirectorySecurity]::new(''%s'',[System.Security.AccessControl.AccessControlSections]''Owner,Access'').GetSecurityDescriptorBinaryForm(),0).DiscretionaryAcl; $n=0; if($null -eq $d){''NULL''}else{foreach($a in $d){$n++; ''ACE {0} {1} {2} {3}'' -f [int]$a.AceType,[int]$a.AceFlags,($a.AccessMask -band 0x7FFFFFFF),$a.SecurityIdentifier.Value}}; ''END ''+$n"', [P]),
    '', SW_HIDE, ewWaitUntilTerminated, Code, Output);
  if not Started then
  begin
    Log('Windows PowerShell could not be started: ' + SysErrorMessage(Code));
    Exit;
  end;
  for I := 0 to GetArrayLength(Output.StdErr) - 1 do
    Log('PowerShell: ' + Output.StdErr[I]);
  Log(Format('Access rights of %s (PowerShell exit code %d):', [Path, Code]));
  if Code = 0 then
    Result := ParseDacl(Output.StdOut, Open);
  if not Result then
    Log('Could not read or parse the access rights of ' + Path);
end;

// CloseNewDir creates Dir under Parent, a folder of Setup's own, with exactly
// the DACL of CloseAcl. A folder created where nothing is inheritable (as in
// Setup's temporary folder) gets the default DACL of Setup's token, explicit
// entries that CloseAcl keeps, among them one for the user running Setup. So
// Parent is closed first: its inheritable entries are then SYSTEM and
// Administrators only, and the new folder starts from those. The result is
// checked: no entry may let another account write.
function CloseNewDir(const Parent, Dir: String): Boolean;
var
  Started: Boolean;
  Open: String;
begin
  Result := ForceDirectories(Parent) and CloseAcl(Parent, True)
    and ForceDirectories(Dir) and CloseAcl(Dir, True)
    and FindOpenAce(Dir, Started, Open);
  if Result and (Open <> '') then
  begin
    Log(Format('%s is still open after closing it: %s', [Dir, Open]));
    Result := False;
  end;
end;

// SetExactDataDirAcl gives DataDir exactly the DACL of CloseAcl, dropping any
// other explicit entry, such as one that whoever created the folder added:
// icacls /grant:r replaces only the entries of the SIDs it names. The DACL
// is made by icacls on an empty folder of the same name, saved and restored
// onto DataDir in one step, so the folder is never open in between.
function SetExactDataDirAcl: Boolean;
var
  Template, AclFile: String;
begin
  Template := ExpandConstant('{tmp}\acl');
  AclFile := ExpandConstant('{tmp}\datadir.acl');
  // Called twice: start from no saved file.
  DeleteFile(AclFile);
  Result := CloseNewDir(Template, Template + '\softether-webadmin')
    and (RunTool('icacls.exe', Format('"%s\*" /save "%s"', [Template, AclFile])) = 0)
    and (RunTool('icacls.exe', Format('"%s" /restore "%s" /L', [ExtractFileDir(DataDir), AclFile])) = 0);
  RunTool('icacls.exe', Format('"%s"', [DataDir]));
end;

// CheckNoHardLink returns '' if F has a single name, or the error that stops
// Setup: icacls /setowner and /reset, and the inheritance that icacls
// propagates from the folder, act on the file, so on its other names too,
// which can be anywhere on the volume. fsutil lists the names, one per line,
// as paths without the drive ("\ProgramData\..."): only such lines count, and
// one of them must be F itself, or the output is not what Setup expects.
function CheckNoHardLink(const F: String): String;
var
  Output: TExecOutput;
  Code, I, Names: Integer;
  Line, Own: String;
  Found: Boolean;
begin
  Result := '';
  Log(Format('Running fsutil.exe hardlink list "%s"', [F]));
  if not ExecAndCaptureOutput(ExpandConstant('{sys}\fsutil.exe'), Format('hardlink list "%s"', [F]), '', SW_HIDE, ewWaitUntilTerminated, Code, Output) then
  begin
    Log('fsutil.exe could not be started: ' + SysErrorMessage(Code));
    Result := Format('Setup could not check whether %s has other names (hard links): fsutil.exe could not be started (see the setup log).', [F]);
    Exit;
  end;
  Own := Copy(F, 3, Length(F));
  Names := 0;
  Found := False;
  for I := 0 to GetArrayLength(Output.StdOut) - 1 do
  begin
    Line := Trim(Output.StdOut[I]);
    if Line = '' then
      Continue;
    Log('fsutil: ' + Output.StdOut[I]);
    if Copy(Line, 1, 1) = '\' then
    begin
      Names := Names + 1;
      if CompareText(Line, Own) = 0 then
        Found := True;
    end;
  end;
  for I := 0 to GetArrayLength(Output.StdErr) - 1 do
    Log('fsutil: ' + Output.StdErr[I]);
  Log(Format('fsutil.exe exit code: %d, %d names, own name %s listed: %d', [Code, Names, Own, Ord(Found)]));
  if (Code <> 0) or not Found then
    Result := Format('Setup could not check whether %s has other names (hard links): fsutil.exe exit code %d, and it must list the file itself (see the setup log).', [F, Code])
  else if Names > 1 then
    Result := Format('%s has %d names (hard links, listed in the setup log). Setup changes the owner and the access rights of this file, which would change them under its other names too. Remove the other names, then run Setup again.', [F, Names]);
end;

// MoveAside renames DataDir, which Setup does not trust for the reason in Why,
// to DataDir.untrusted-<date-time>, so that a new one can be created. A
// rename acts on the name itself and follows no link. Note, if not '', is the
// text for the finish page and the log, with %s for the new name. It returns
// '' or the error that stops Setup.
function MoveAside(const Why, Note: String): String;
var
  NewName: String;
begin
  Result := '';
  NewName := DataDir + '.untrusted-' + GetDateTimeString('yyyymmdd-hhnnss', #0, #0);
  if RenameFile(DataDir, NewName) then
  begin
    if Note <> '' then
      MovedAsideNote := Format(Note, [NewName])
    else
      MovedAsideNote := Format('%s %s, so Setup moved it to %s and created a new one. Check its content before reusing anything from it.', [DataDir, Why, NewName]);
    Log(MovedAsideNote);
  end else
    Result := Format('%s %s, and Setup could not move it aside. Rename or remove it, then run Setup again.', [DataDir, Why]);
end;

// CreateDataDir creates DataDir already closed: the folder is made and closed
// in Setup's temporary folder, then moved into place, which keeps its
// protected DACL and its owner. If that move fails, because the temporary
// folder is on another volume, DataDir is created in place, open until
// PrepareDataDir closes it: InPlace tells PrepareDataDir to empty it then.
function CreateDataDir(var InPlace: Boolean): String;
var
  Staging: String;
begin
  Result := '';
  InPlace := False;
  Staging := ExpandConstant('{tmp}\newroot\softether-webadmin');
  if CloseNewDir(ExtractFileDir(Staging), Staging) and SetOwnerAdmins(Staging)
    and RenameFile(Staging, DataDir) then
  begin
    Log('Created ' + DataDir + ', closed from the start');
    Exit;
  end;
  if PathExists(DataDir) then
  begin
    Result := Format('%s appeared while Setup was creating it: run Setup again.', [DataDir]);
    Exit;
  end;
  Log('Could not move a closed folder into place; creating ' + DataDir + ' in place');
  InPlace := True;
  if not CreateDir(DataDir) then
    Result := Format('Could not create %s.', [DataDir]);
end;

// PrepareDataDir makes sure DataDir is a folder Setup can trust, closed to
// SYSTEM and Administrators and owned by Administrators; writes the
// configuration if missing and closes it. It returns '' or the error that
// stops Setup.
//
// Order:
// 1. An existing DataDir that is a link, not a folder, or whose owner was read
//    and is not SYSTEM, Administrators or TrustedInstaller was made by
//    someone else; one whose DACL lets another account write in it may hold
//    files planted by someone else. Whatever it holds (a configuration, a
//    pinned fingerprint, a TLS key) cannot be trusted, so it is moved aside
//    and Setup goes on as for a new install. If the owner or the DACL cannot
//    be read, Setup stops.
// 2. A missing DataDir is created already closed (CreateDataDir).
// 3. Links anywhere below stop Setup, checked before the first change, so
//    that no icacls call (inheritance propagates to the children) reaches
//    through one, and again after closing. A config.toml with more than one
//    name (hard links) stops Setup too, before and after.
// 4. The folder is closed: no inherited entry, then the exact DACL, which
//    drops explicit entries of others on DataDir itself. From then on no
//    non-administrator can create anything in it.
// 5. The owner of everything below becomes Administrators. This comes after
//    closing so that nothing new, owned by its creator, can appear while
//    icacls walks the tree.
function PrepareDataDir: String;
var
  Link, Owner, Open, Left: String;
  InPlace, Started: Boolean;
begin
  Result := '';
  MovedAsideNote := '';
  if PathExists(DataDir) then
  begin
    if IsLink(DataDir) then
      Result := MoveAside('is a junction or a symbolic link', '')
    else if not DirExists(DataDir) then
      Result := MoveAside('is not a folder', '')
    else
    begin
      Owner := ReadOwner(DataDir, Started);
      // An owner that cannot be read is no proof of an untrusted folder
      // (PowerShell may be restricted): moving it aside would silently
      // replace a real configuration, so Setup stops instead.
      if not Started or (Owner = '') then
      begin
        Result := Format('Setup cannot determine the owner of %s (see the setup log). Check it or remove it, then run Setup again.', [DataDir]);
        Exit;
      end;
      if not TrustedSid(Owner) then
        Result := MoveAside(Format('is owned by %s, not by SYSTEM, Administrators or TrustedInstaller', [Owner]), '')
      else
      begin
        // A trusted owner is not enough: a folder made by hand inherits the
        // entries of ProgramData, which let Users create files in it. Read
        // fail-safe, as the owner.
        if not FindOpenAce(DataDir, Started, Open) then
        begin
          Result := Format('Setup cannot read the access rights of %s (see the setup log). Check them or remove the folder, then run Setup again.', [DataDir]);
          Exit;
        end;
        if Open <> '' then
        begin
          Log(Format('%s is writable by other accounts: %s', [DataDir, Open]));
          Result := MoveAside('is writable by accounts other than SYSTEM, Administrators and TrustedInstaller',
            'The existing data folder was writable by other accounts and was moved to %s; check its config.toml before copying it back.');
        end;
      end;
    end;
    if Result <> '' then
      Exit;
  end;

  InPlace := False;
  if not PathExists(DataDir) then
  begin
    Result := CreateDataDir(InPlace);
    if Result <> '' then
      Exit;
  end;
  if not DirExists(DataDir) or IsLink(DataDir) then
  begin
    Result := Format('%s is not a folder: remove it and run Setup again.', [DataDir]);
    Exit;
  end;

  Link := FindLinkBelow(DataDir);
  if Link <> '' then
  begin
    Result := LinkError(Link);
    Exit;
  end;
  if FileExists(ConfigFile) then
  begin
    Result := CheckNoHardLink(ConfigFile);
    if Result <> '' then
      Exit;
  end;
  // SetExactDataDirAcl right after CloseAcl: CloseAcl leaves explicit
  // entries of other accounts on DataDir, which could still let them create
  // something while the tree is scanned and its owner changed.
  if not CloseAcl(DataDir, True) or not SetExactDataDirAcl then
  begin
    Result := Format('Could not restrict access to %s to SYSTEM and Administrators (see the setup log).', [DataDir]);
    Exit;
  end;
  Link := FindLinkBelow(DataDir);
  if Link <> '' then
  begin
    Result := LinkError(Link);
    Exit;
  end;
  if not SetOwnerAdmins(DataDir) then
  begin
    Result := Format('Could not make Administrators the owner of %s and of its contents (see the setup log).', [DataDir]);
    Exit;
  end;
  // Again: until /setowner reached DataDir, an owner other than
  // Administrators kept its implicit WRITE_DAC on it. This drops whatever
  // it changed in that window.
  if not SetExactDataDirAcl then
  begin
    Result := Format('Could not restrict access to %s to SYSTEM and Administrators (see the setup log).', [DataDir]);
    Exit;
  end;
  if InPlace then
  begin
    // Created in place a moment ago: whatever appeared inside before it was
    // closed was put there by someone else. DelTree keeps nothing inside, but
    // does not say what it could not delete.
    DelTree(DataDir + '\*', False, True, True);
    Left := FirstEntry(DataDir);
    if Left = Unlistable then
    begin
      Result := Format('Could not check that %s, created by Setup, is empty: it cannot be listed. Remove it, then run Setup again.', [DataDir]);
      Exit;
    end;
    if Left <> '' then
    begin
      Result := Format('Could not remove %s, created by someone else while Setup was creating %s. Remove it, then run Setup again.', [Left, DataDir]);
      Exit;
    end;
  end;

  ConfigCreated := False;
  if DirExists(ConfigFile) then
  begin
    Result := Format('%s is a folder: remove it and run Setup again.', [ConfigFile]);
    Exit;
  end;
  if not FileExists(ConfigFile) then
  begin
    if not WriteConfig then
    begin
      Result := Format('Could not write %s.', [ConfigFile]);
      Exit;
    end;
    ConfigCreated := True;
  end;
  Result := CheckNoHardLink(ConfigFile);
  if Result <> '' then
    Exit;
  // A config.toml written just now has the default owner of Setup's token,
  // which is not always Administrators: set it, on upgrades too.
  if RunTool('icacls.exe', Format('"%s" /setowner %s /L', [ConfigFile, SidAdmins])) <> 0 then
  begin
    Result := Format('Could not make Administrators the owner of %s (see the setup log).', [ConfigFile]);
    Exit;
  end;
  // /reset drops explicit entries, the file then inherits the closed DACL of
  // DataDir; CloseAcl makes it protected.
  if (RunTool('icacls.exe', Format('"%s" /reset /L', [ConfigFile])) <> 0) or not CloseAcl(ConfigFile, False) then
  begin
    Result := Format('Could not restrict access to %s to SYSTEM and Administrators (see the setup log).', [ConfigFile]);
    Exit;
  end;
  RunTool('icacls.exe', Format('"%s"', [ConfigFile]));
end;

// PrepareProgramDir creates the program folder and closes it to writing by
// non-administrators before the program is copied: the service runs it as
// LocalSystem. Program Files already is; a folder chosen with /DIR= may not be.
// An existing folder that is not empty and holds no earlier installation is
// refused: closing it would change the access rights and the owner of
// whatever someone keeps there.
function PrepareProgramDir: String;
var
  App, Link: String;
begin
  Result := '';
  App := ExpandConstant('{app}');
  if IsLink(App) then
  begin
    Result := LinkError(App);
    Exit;
  end;
  // A folder that cannot be listed counts as not empty.
  if DirExists(App) and (FirstEntry(App) <> '') and not FileExists(App + '\unins000.dat')
    and not FileExists(App + '\softether-webadmin.exe') then
  begin
    Log(Format('%s is not empty (first entry: %s) and holds no earlier installation', [App, FirstEntry(App)]));
    Result := Format('%s already exists, is not empty and holds no earlier installation of softether-webadmin. Setup restricts the access rights of the folder it installs into, and of everything in it, to administrators: install into a new or empty folder.', [App]);
    Exit;
  end;
  if not ForceDirectories(App) or IsLink(App) then
  begin
    Result := Format('Could not create %s.', [App]);
    Exit;
  end;
  Link := FindLinkBelow(App);
  if Link <> '' then
  begin
    Result := LinkError(Link);
    Exit;
  end;
  if RunTool('icacls.exe', Format('"%s" /inheritance:r /grant:r %s:(OI)(CI)F %s:(OI)(CI)F %s:(OI)(CI)RX /L', [App, SidSystem, SidAdmins, SidUsers])) <> 0 then
  begin
    Result := Format('Could not restrict access to %s (see the setup log).', [App]);
    Exit;
  end;
  Link := FindLinkBelow(App);
  if Link <> '' then
  begin
    Result := LinkError(Link);
    Exit;
  end;
  if not SetOwnerAdmins(App) then
    Result := Format('Could not make Administrators the owner of %s and of its contents (see the setup log).', [App]);
end;

// ---------------------------------------------------------------- finish page

// ListenURL turns the listen address of the configuration into the URL of
// the web interface: an address on all interfaces becomes 127.0.0.1.
function ListenURL(Addr: String): String;
var
  Host, Port: String;
  I: Integer;
begin
  Result := DefaultURL;
  if Copy(Addr, 1, 1) = '[' then
  begin
    I := Pos(']:', Addr);
    if I = 0 then
      Exit;
    Host := Copy(Addr, 1, I);
    Port := Copy(Addr, I + 2, Length(Addr));
  end else
  begin
    I := Length(Addr);
    while (I > 0) and (Addr[I] <> ':') do
      I := I - 1;
    if I = 0 then
      Exit;
    Host := Copy(Addr, 1, I - 1);
    Port := Copy(Addr, I + 1, Length(Addr));
  end;
  if (Port = '') or (Length(Port) > 5) then
    Exit;
  for I := 1 to Length(Port) do
    if (Port[I] < '0') or (Port[I] > '9') then
      Exit;
  if (Host = '') or (Host = '0.0.0.0') or (Host = '[::]') then
    Host := '127.0.0.1';
  Result := 'https://' + Host + ':' + Port + '/';
end;

// GetWebURL returns the URL of the web interface from the listen setting of
// the configuration, or DefaultURL if it is absent or commented out.
function GetWebURL(Param: String): String;
var
  Lines: TArrayOfString;
  I, P: Integer;
  S, Q: String;
begin
  Result := DefaultURL;
  if not LoadStringsFromFile(ConfigFile, Lines) then
    Exit;
  for I := 0 to GetArrayLength(Lines) - 1 do
  begin
    S := Trim(Lines[I]);
    // listen is a top-level key: stop at the first table.
    if Copy(S, 1, 1) = '[' then
      Exit;
    if Copy(S, 1, 6) <> 'listen' then
      Continue;
    S := TrimLeft(Copy(S, 7, Length(S)));
    if Copy(S, 1, 1) <> '=' then
      Continue;
    S := TrimLeft(Copy(S, 2, Length(S)));
    Q := Copy(S, 1, 1);
    if (Q <> '"') and (Q <> '''') then
      Exit;
    S := Copy(S, 2, Length(S));
    P := Pos(Q, S);
    if P = 0 then
      Exit;
    Result := ListenURL(Copy(S, 1, P - 1));
    Exit;
  end;
end;

function FinishText: String;
begin
  if ServiceError <> '' then
    Result := 'softether-webadmin is installed, but Setup could not set up its service:' + #13#10 + ServiceError
  else if ServiceRunning then
    Result := 'softether-webadmin is installed and its service is running.'
  else
    Result := 'softether-webadmin is installed and its service was started but is not running yet; see Event Viewer, Windows Logs, Application, and the log file in ' + DataDir + '\log.';
  if MovedAsideNote <> '' then
    Result := Result + #13#10#13#10 + MovedAsideNote;
  // With SoftEtherUnparsed, AdminIPNote says it all.
  if SoftEtherFound then
    Result := Result + #13#10#13#10 + 'SoftEther VPN Server folder: ' + SoftEtherDir + '. ' + AdminIPNote
  else if SoftEtherUnparsed then
    Result := Result + #13#10#13#10 + AdminIPNote
  else
    Result := Result + #13#10#13#10 + 'The SoftEther VPN Server service was not found, so its default folder is assumed: ' + SoftEtherDir + '. If it is elsewhere, set adminip_path in the configuration. ' + AdminIPNote;
  if ConfigCreated then
    Result := Result + #13#10#13#10 + 'Configuration: ' + ConfigFile
  else
    Result := Result + #13#10#13#10 + 'Configuration (kept): ' + ConfigFile;
  Result := Result + #13#10#13#10 + 'First access: if the VPN Server administrator password is still empty, the web interface asks for a setup token. To read it, run from an elevated Command Prompt:'
    + #13#10 + '"' + ExpandConstant('{app}\softether-webadmin.exe') + '" setup-token';
end;

// ---------------------------------------------------------------- events

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  DataDir := ExpandConstant('{commonappdata}\softether-webadmin');
  ConfigFile := DataDir + '\config.toml';
  DetectSoftEther;
  if not StopService then
  begin
    Result := 'The softether-webadmin service did not stop within 30 seconds. Stop it in Services, then run Setup again.';
    Exit;
  end;
  Result := PrepareProgramDir;
  if Result = '' then
    Result := PrepareDataDir;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    InstallDone := True;
    CreateAdminIP;
    InstallService;
    Log(FinishText);
  end;
end;

procedure CurPageChanged(CurPageID: Integer);
var
  Delta: Integer;
begin
  if CurPageID = wpFinished then
  begin
    WizardForm.FinishedLabel.Caption := FinishText;
    Delta := WizardForm.AdjustLabelHeight(WizardForm.FinishedLabel);
    WizardForm.RunList.Top := WizardForm.RunList.Top + Delta;
  end;
end;

// Setup exits with ServiceErrorExitCode if it installed the files but could
// not set up the service.
function GetCustomSetupExitCode: Integer;
begin
  if ServiceError <> '' then
    Result := ServiceErrorExitCode
  else
    Result := 0;
end;

// If Setup stopped the service and did not get to install, start it again.
procedure DeinitializeSetup;
var
  Code: Integer;
  Msg: String;
begin
  if StoppedBySetup and not InstallDone then
  begin
    Code := RunTool('sc.exe', 'start ' + ServiceName);
    if (Code <> 0) and (Code <> ErrorServiceAlreadyRunning) then
    begin
      Msg := Format('Setup stopped the softether-webadmin service and could not start it again (sc.exe exit code %d). Start it in Services.', [Code]);
      Log('Error: ' + Msg);
      SuppressibleMsgBox(Msg, mbError, MB_OK, IDOK);
    end;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Code: Integer;
  Msg: String;
begin
  if (CurUninstallStep = usUninstall) and RegKeyExists(HKLM, ServiceKey) then
  begin
    if not StopService then
    begin
      Msg := 'The softether-webadmin service did not stop within 30 seconds; it is removed when it stops.';
      Log('Error: ' + Msg);
      SuppressibleMsgBox(Msg, mbError, MB_OK, IDOK);
    end;
    Code := RunTool('sc.exe', 'delete ' + ServiceName);
    if (Code <> 0) and (Code <> ErrorServiceDoesNotExist) then
    begin
      Msg := Format('Could not remove the softether-webadmin service (sc.exe exit code %d). Remove it from an elevated Command Prompt with: sc.exe delete softether-webadmin', [Code]);
      Log('Error: ' + Msg);
      SuppressibleMsgBox(Msg, mbError, MB_OK, IDOK);
    end;
  end;
end;
