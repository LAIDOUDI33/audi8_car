// ============================================================================
// C2 Framework Lite - MITRE ATT&CK Technique Mappings
// For Authorized Security Testing and Blue Team Training
// ============================================================================

import type { MitreMapping } from '../types.js';

/**
 * Comprehensive mapping of C2 framework capabilities to MITRE ATT&CK techniques
 */
export const TECHNIQUE_MAPPINGS: MitreMapping[] = [
  // ========== Payload Generation & Initial Access ==========
  {
    capability: 'powershell_payload',
    techniqueIds: ['T1059.001'],
    tacticName: 'Execution',
    tacticId: 'TA0002',
    description: 'PowerShell-based payload generation and execution'
  },
  {
    capability: 'office_macro',
    techniqueIds: ['T1137.002', 'T1027.002'],
    tacticName: 'Initial Access / Defense Evasion',
    tacticId: 'TA0001',
    description: 'Office macro payloads for initial access via malicious documents'
  },
  {
    capability: 'hta_html',
    techniqueIds: ['T1218.010', 'T1027.002'],
    tacticName: 'Execution / Defense Evasion',
    tacticId: 'TA0002',
    description: 'HTA/HTML application payloads'
  },
  {
    capability: 'dll_sideloading',
    techniqueIds: ['T1574.002'],
    tacticName: 'Persistence / Privilege Escalation',
    tacticId: 'TA0003',
    description: 'DLL side-loading payload generation'
  },
  {
    capability: 'lnk_execution',
    techniqueIds: ['T1569.002'],
    tacticName: 'Execution',
    tacticId: 'TA0002',
    description: 'Shortcut (.LNK) payload execution'
  },
  {
    capability: 'scriptlet_execution',
    techniqueIds: ['T1059.007'],
    tacticName: 'Execution',
    tacticId: 'TA0002',
    description: 'Scriptlet (.sct) execution via regsvr32'
  },

  // ========== Execution Techniques ==========
  {
    capability: 'command_shell',
    techniqueIds: ['T1059.003'],
    tacticName: 'Execution',
    tacticId: 'TA0002',
    description: 'Windows Command Shell execution'
  },
  {
    capability: 'powershell_execution',
    techniqueIds: ['T1059.001'],
    tacticName: 'Execution',
    tacticId: 'TA0002',
    description: 'PowerShell command execution'
  },
  {
    capability: 'wmi_execution',
    techniqueIds: ['T1047'],
    tacticName: 'Execution',
    tacticId: 'TA0002',
    description: 'Windows Management Instrumentation execution'
  },
  {
    capability: 'scheduled_task_exec',
    techniqueIds: ['T1053.005'],
    tacticName: 'Execution / Persistence',
    tacticId: 'TA0002',
    description: 'Scheduled Task execution'
  },
  {
    capability: 'service_execution',
    techniqueIds: ['T1569.002'],
    tacticName: 'Execution',
    tacticId: 'TA0002',
    description: 'Service execution for persistence'
  },
  {
    capability: 'cmstp_execution',
    techniqueIds: ['T1218.003'],
    tacticName: 'Execution',
    tacticId: 'TA0002',
    description: 'CMSTP utility execution'
  },
  {
    capability: 'installutil_execution',
    techniqueIds: ['T1218.004'],
    tacticName: 'Execution',
    tacticId: 'TA0002',
    description: 'InstallUtil execution for .NET assembly loading'
  },
  {
    capability: 'regsvr32_execution',
    techniqueIds: ['T1112', 'T1218.010'],
    tacticName: 'Execution',
    tacticId: 'TA0002',
    description: 'Regsvr32 script execution'
  },
  {
    capability: 'mshta_execution',
    techniqueIds: ['T1218.005'],
    tacticName: 'Execution',
    tacticId: 'TA0002',
    description: 'MSHTML Application execution'
  },
  {
    capability: 'cscript_wscript',
    techniqueIds: ['T1059.005', 'T1059.007'],
    tacticName: 'Execution',
    tacticId: 'TA0002',
    description: 'VBScript/JScript execution via Windows Script Host'
  },

  // ========== Persistence Mechanisms ==========
  {
    capability: 'registry_run_keys',
    techniqueIds: ['T1547.001'],
    tacticName: 'Persistence / Boot or Logon Initialization Scripts',
    tacticId: 'TA0003',
    description: 'Registry Run Keys for persistence'
  },
  {
    capability: 'scheduled_tasks',
    techniqueIds: ['T1053.005'],
    tacticName: 'Persistence / Scheduled Task/Job',
    tacticId: 'TA0003',
    description: 'Scheduled Tasks for persistence'
  },
  {
    capability: 'service_creation',
    techniqueIds: ['T1543.003'],
    tacticName: 'Persistence / Create or Modify System Process',
    tacticId: 'TA0003',
    description: 'Windows Service creation for persistence'
  },
  {
    capability: 'startup_folder',
    techniqueIds: ['T1547.001'],
    tacticName: 'Persistence / Boot or Logon Initialization Scripts',
    tacticId: 'TA0003',
    description: 'Startup folder persistence'
  },
  {
    capability: 'wmi_subscription',
    techniqueIds: ['T1546.003'],
    tacticName: 'Persistence / Event Triggered Execution',
    tacticId: 'TA0003',
    description: 'WMI Event Subscription for persistence'
  },
  {
    capability: 'bits_job',
    techniqueIds: ['T1197', 'S0190'],
    tacticName: 'Persistence',
    tacticId: 'TA0003',
    description: 'BITS Jobs for persistence'
  },
  {
    capability: 'logon_scripts',
    techniqueIds: ['T1037.001'],
    tacticName: 'Persistence / Logon Script',
    tacticId: 'TA0003',
    description: 'Logon Script persistence'
  },
  {
    capability: 'image_file_execution',
    techniqueIds: ['T1546.012'],
    tacticName: 'Persistence / Event Triggered Execution',
    tacticId: 'TA0003',
    description: 'Image File Execution Options debugging'
  },
  {
    capability: 'new_service',
    techniqueIds: ['T1543.003'],
    tacticName: 'Persistence / Create or Modify System Process',
    tacticId: 'TA0003',
    description: 'Create new service for persistence'
  },
  {
    capability: 'browser_extensions',
    techniqueIds: ['T1176.001'],
    tacticName: 'Persistence / Browser Extensions',
    tacticId: 'TA0003',
    description: 'Malicious browser extension installation'
  },

  // ========== Privilege Escalation ==========
  {
    capability: 'uac_bypass',
    techniqueIds: ['T1548.002'],
    tacticName: 'Privilege Escalation / Abuse Elevation Control Mechanism',
    tacticId: 'TA0004',
    description: 'UAC Bypass techniques'
  },
  {
    capability: 'bypass_uac_eventvwr',
    techniqueIds: ['T1548.002'],
    tacticName: 'Privilege Escalation',
    tacticId: 'TA0004',
    description: 'UAC Bypass via Event Viewer'
  },
  {
    capability: 'dll_hijacking',
    techniqueIds: ['T1574.001', 'T1574.002'],
    tacticName: 'Privilege Escalation / Hijack Execution Flow',
    tacticId: 'TA0004',
    description: 'DLL Search Order Hijacking'
  },
  {
    capability: 'named_pipe_impersonation',
    techniqueIds: ['T1134.002'],
    tacticName: 'Privilege Escalation / Create or Modify System Process',
    tacticId: 'TA0004',
    description: 'Named Pipe Impersonation (Potato family)'
  },
  {
    capability: 'token_impersonation',
    techniqueIds: ['T1134.001', 'T1134.003'],
    tacticName: 'Privilege Escalation / Abuse Elevation Mechanism',
    tacticId: 'TA0004',
    description: 'Token Impersonation/Theft'
  },
  {
    capability: 'always_install_elevated',
    techniqueIds: ['T1548.002'],
    tacticName: 'Privilege Escalation / Abuse Elevation Control Mechanism',
    tacticId: 'TA0004',
    description: 'Always Install Elevated MSI abuse'
  },
  {
    capability: 'service_permissions',
    techniqueIds: ['T1543.003'],
    tacticName: 'Privilege Escalation',
    tacticId: 'TA0004',
    description: 'Weak service permission exploitation'
  },
  {
    capability: 'kernel_exploit',
    techniqueIds: ['T1068'],
    tacticName: 'Privilege Escalation / Exploitation for Privilege Escalation',
    tacticId: 'TA0004',
    description: 'Kernel vulnerability exploitation'
  },
  {
    capability: 'sudo_caching_abuse',
    techniqueIds: ['T1548.003'],
    tacticName: 'Privilege Escalation / Abuse Elevation Control Mechanism',
    tacticId: 'TA0004',
    description: 'Sudo caching abuse on Linux'
  },
  {
    capability: 'path_interposition',
    techniqueIds: ['T1574.007', 'T1574.008', 'T1574.009'],
    tacticName: 'Privilege Escalation / Hijack Execution Flow',
    tacticId: 'TA0004',
    description: 'PATH/DLL search order hijacking'
  },

  // ========== Defense Evasion ==========
  {
    capability: 'string_obfuscation',
    techniqueIds: ['T1027'],
    tacticName: 'Defense Evasion / Obfuscated Files or Information',
    tacticId: 'TA0005',
    description: 'String and code obfuscation'
  },
  {
    capability: 'amsi_bypass',
    techniqueIds: ['T1562.001'],
    tacticName: 'Defense Evasion / Impair Defenses',
    tacticId: 'TA0005',
    description: 'AMSI bypass patterns (for detection testing)'
  },
  {
    capability: 'etw_bypass',
    techniqueIds: ['T1562.006'],
    tacticName: 'Defense Evasion / Impair Defenses',
    tacticId: 'TA0005',
    description: 'ETW logging impairment'
  },
  {
    capability: 'sleep_obfuscation',
    techniqueIds: ['T1497.003', 'T1027'],
    tacticName: 'Defense Evasion / Virtualization/Sandbox Evasion',
    tacticId: 'TA0005',
    description: 'Sleep/timer-based obfuscation'
  },
  {
    capability: 'process_hollowing',
    techniqueIds: ['T1055.012'],
    tacticName: 'Defense Evasion / Process Injection',
    tacticId: 'TA0005',
    description: 'Process Hollowing technique'
  },
  {
    capability: 'process_injection',
    techniqueIds: ['T1055'],
    tacticName: 'Defense Evasion / Process Injection',
    tacticId: 'TA0005',
    description: 'Various process injection methods'
  },
  {
    capability: 'dll_injection',
    techniqueIds: ['T1055.001'],
    tacticName: 'Defense Evasion / Process Injection',
    tacticId: 'TA0005',
    description: 'Dynamic-link library injection'
  },
  {
    capability: 'process_doppelganging',
    techniqueIds: ['T1055.013'],
    tacticName: 'Defense Evasion / Process Injection',
    tacticId: 'TA0005',
    description: 'Process Doppelgänging'
  },
  {
    capability: 'module_stomping',
    techniqueIds: ['T1055.004'],
    tacticName: 'Defense Evasion / Process Injection',
    tacticId: 'TA0005',
    description: 'Module Stomping technique'
  },
  {
    capability: 'syscall_unhooking',
    techniqueIds: ['T1562.001', 'T1562.008'],
    tacticName: 'Defense Evasion / Impair Defenses',
    tacticId: 'TA0005',
    description: 'Direct syscalls and unhooking'
  },
  {
    capability: 'anti_debugging',
    techniqueIds: ['T1497.003', 'T1497.001', 'T1497.002'],
    tacticName: 'Defense Evasion / Virtualization/Sandbox Evasion',
    tacticId: 'TA0005',
    description: 'Anti-debugging and anti-analysis techniques'
  },
  {
    capability: 'sandbox_evasion',
    techniqueIds: ['T1497', 'T1497.003'],
    tacticName: 'Defense Evasion / Virtualization/Sandbox Evasion',
    tacticId: 'TA0005',
    description: 'Sandbox and VM detection/evasion'
  },
  {
    capability: 'environment_keying',
    techniqueIds: ['T1497.003'],
    tacticName: 'Defense Evasion / Virtualization/Sandbox Evasion',
    tacticId: 'TA0005',
    description: 'Environment-based activation checks'
  },
  {
    capability: 'file_deletion',
    techniqueIds: ['T1070.004'],
    tacticName: 'Defense Evasion / Indicator Removal on Host',
    tacticId: 'TA0005',
    description: 'File deletion for artifact removal'
  },
  {
    capability: 'timestomp',
    techniqueIds: ['T1070.006'],
    tacticName: 'Defense Evasion / Indicator Removal on Host',
    tacticId: 'TA0005',
    description: 'Timestamp modification (timestomping)'
  },
  {
    capability: 'clear_logs',
    techniqueIds: ['T1070.001'],
    tacticName: 'Defense Evasion / Indicator Removal on Host',
    tacticId: 'TA0005',
    description: 'Clear system/event logs'
  },
  {
    capability: 'hide_artifacts',
    techniqueIds: ['T1564'],
    tacticName: 'Defense Evasion / Hide Artifacts',
    tacticId: 'TA0005',
    description: 'Hidden files, directories, and alternate data streams'
  },
  {
    capability: 'rootkit',
    techniqueIds: ['T1014', 'T1554'],
    tacticName: 'Defense Evasion / Rootkit',
    tacticId: 'TA0005',
    description: 'Rootkit deployment and use'
  },

  // ========== Credential Access ==========
  {
    capability: 'credential_dumping',
    techniqueIds: ['T1003'],
    tacticName: 'Credential Access / OS Credential Dumping',
    tacticId: 'TA0006',
    description: 'OS credential dumping from memory/registry'
  },
  {
    capability: 'sam_database',
    techniqueIds: ['T1003.002'],
    tacticName: 'Credential Access / OS Credential Dumping',
    tacticId: 'TA0006',
    description: 'SAM database extraction'
  },
  {
    capability: 'lsa_secrets',
    techniqueIds: ['T1003.004'],
    tacticName: 'Credential Access / OS Credential Dumping',
    tacticId: 'TA0006',
    description: 'LSA Secrets extraction'
  },
  {
    capability: 'ntdsutil',
    techniqueIds: ['T1003.003'],
    tacticName: 'Credential Access / OS Credential Dumping',
    tacticId: 'TA0006',
    description: 'NTDS.dit credential extraction'
  },
  {
    capability: 'dpapi_masterkeys',
    techniqueIds: ['T1552.001', 'T1003.007'],
    tacticName: 'Credential Access',
    tacticId: 'TA0006',
    description: 'DPAPI master key extraction'
  },
  {
    capability: 'kerberoasting',
    techniqueIds: ['T1558.003'],
    tacticName: 'Credential Access / Steal or Forge Kerberos Tickets',
    tacticId: 'TA0006',
    description: 'Kerberoasting attack'
  },
  {
    capability: 'as_rep_roasting',
    techniqueIds: ['T1558.004'],
    tacticName: 'Credential Access / Steal or Forge Kerberos Tickets',
    tacticId: 'TA0006',
    description: 'AS-REP Roasting attack'
  },
  {
    capability: 'pass_the_hash',
    techniqueIds: ['T1550.002'],
    tacticName: 'Credential Access / Use Alternate Authentication Material',
    tacticId: 'TA0006',
    description: 'Pass the Hash authentication'
  },
  {
    capability: 'pass_the_ticket',
    techniqueIds: ['T1550.001'],
    tacticName: 'Credential Access / Use Alternate Authentication Material',
    tacticId: 'TA0006',
    description: 'Pass the Ticket (Golden/Silver Ticket)'
  },
  {
    capability: 'browser_credentials',
    techniqueIds: ['T1555.005', 'T1555.003'],
    tacticName: 'Credential Access / Credentials from Password Stores',
    tacticId: 'TA0006',
    description: 'Browser credential extraction'
  },
  {
    capability: 'ssh_keys',
    techniqueIds: ['T1552.004'],
    tacticName: 'Credential Access / Unsecured Credentials',
    tacticId: 'TA0006',
    description: 'SSH private key discovery'
  },
  {
    capability: 'keepass_config',
    techniqueIds: ['T1555.005'],
    tacticName: 'Credential Access / Credentials from Password Stores',
    tacticId: 'TA0006',
    description: 'KeePass configuration discovery'
  },
  {
    capability: 'keylogger',
    techniqueIds: ['T1056.001'],
    tacticName: 'Credential Access / Input Capture',
    tacticId: 'TA0006',
    description: 'Keylogging for credential capture'
  },
  {
    capability: 'screen_capture',
    techniqueIds: ['T1113'],
    tacticName: 'Credential Access / Screen Capture',
    tacticId: 'TA0006',
    description: 'Screen capture for sensitive data'
  },
  {
    capability: 'clipboard_data',
    techniqueIds: ['T1115'],
    tacticName: 'Credential Access / Input Capture',
    tacticId: 'TA0006',
    description: 'Clipboard data capture'
  },

  // ========== Discovery ==========
  {
    capability: 'network_discovery',
    techniqueIds: ['T1046', 'T1018', 'T1049', 'T1016'],
    tacticName: 'Discovery / Network Service Discovery',
    tacticId: 'TA0007',
    description: 'Network service and connection discovery'
  },
  {
    capability: 'file_directory_discovery',
    techniqueIds: ['T1083'],
    tacticName: 'Discovery / File and Directory Discovery',
    tacticId: 'TA0007',
    description: 'File and directory enumeration'
  },
  {
    capability: 'system_information',
    techniqueIds: ['T1082', 'T1007', 'T1033', 'T1069'],
    tacticName: 'Discovery / System Information Discovery',
    tacticId: 'TA0007',
    description: 'System information gathering'
  },
  {
    capability: 'process_discovery',
    techniqueIds: ['T1057'],
    tacticName: 'Discovery / Process Discovery',
    tacticId: 'TA0007',
    description: 'Running process enumeration'
  },
  {
    capability: 'registry_discovery',
    techniqueIds: ['T1012'],
    tacticName: 'Discovery / Query Registry',
    tacticId: 'TA0007',
    description: 'Registry key enumeration'
  },
  {
    capability: 'security_software_discovery',
    techniqueIds: ['T1518.001'],
    tacticName: 'Discovery / Security Software Discovery',
    tacticId: 'TA0007',
    description: 'Security software detection'
  },
  {
    capability: 'domain_trust_discovery',
    techniqueIds: ['T1482', 'T1018', 'T1069.002'],
    tacticName: 'Discovery / Network Trust Context Discovery',
    tacticId: 'TA0007',
    description: 'Domain trust mapping'
  },
  {
    capability: 'account_discovery',
    techniqueIds: ['T1087'],
    tacticName: 'Discovery / Account Discovery',
    tacticId: 'TA0007',
    description: 'Local and domain account enumeration'
  },
  {
    capability: 'share_discovery',
    techniqueIds: ['T1135'],
    tacticName: 'Discovery / Network Share Enumeration',
    tacticId: 'TA0007',
    description: 'Network share discovery'
  },
  {
    capability: 'group_discovery',
    techniqueIds: ['T1069.002'],
    tacticName: 'Discovery / Permission Groups Discovery',
    tacticId: 'TA0007',
    description: 'Domain group enumeration'
  },

  // ========== Lateral Movement ==========
  {
    capability: 'psexec',
    techniqueIds: ['T1021.002'],
    tacticName: 'Lateral Movement / Remote Services',
    tacticId: 'TA0008',
    description: 'PSExec remote execution'
  },
  {
    capability: 'wmi_lateral',
    techniqueIds: ['T1047', 'T1021.005'],
    tacticName: 'Lateral Movement / Remote Services',
    tacticId: 'TA0008',
    description: 'WMI-based lateral movement'
  },
  {
    capability: 'smb_relay',
    techniqueIds: ['T1550.002', 'T1187'],
    tacticName: 'Lateral Movement / Remote Services',
    tacticId: 'TA0008',
    description: 'SMB relay attack'
  },
  {
    capability: 'rdp_hijacking',
    techniqueIds: ['T1563.002'],
    tacticName: 'Lateral Movement / Remote Service Session Hijacking',
    tacticId: 'TA0008',
    description: 'RDP session hijacking'
  },
  {
    capability: 'dcom_execution',
    techniqueIds: ['T1021.003'],
    tacticName: 'Lateral Movement / Remote Services',
    tacticId: 'TA0008',
    description: 'Distributed COM Object execution'
  },
  {
    capability: 'scheduled_task_lateral',
    techniqueIds: ['T1053.005'],
    tacticName: 'Lateral Movement / Scheduled Task/Job',
    tacticId: 'TA0008',
    description: 'Scheduled task creation on remote systems'
  },
  {
    capability: 'winrm_lateral',
    techniqueIds: ['T1021.006'],
    tacticName: 'Lateral Movement / Remote Services',
    tacticId: 'TA0008',
    description: 'WinRM remote execution'
  },
  {
    capability: 'ssh_lateral',
    techniqueIds: ['T1021.004'],
    tacticName: 'Lateral Movement / Remote Services',
    tacticId: 'TA0008',
    description: 'SSH session for lateral movement'
  },
  {
    capability: 'remote_file_copy',
    techniqueIds: ['T1105'],
    tacticName: 'Lateral Movement / Ingress Tool Transfer',
    tacticId: 'TA0008',
    description: 'Remote file copy for tool staging'
  },
  {
    capability: 'remotefx_hijack',
    techniqueIds: ['T1563.003'],
    tacticName: 'Lateral Movement / Remote Service Session Hijacking',
    tacticId: 'TA0008',
    description: 'RemoteFX/RDP hijacking'
  },

  // ========== Collection ==========
  {
    capability: 'screenshot_capture',
    techniqueIds: ['T1113'],
    tacticName: 'Collection / Screen Capture',
    tacticId: 'TA0009',
    description: 'Automated screenshot collection'
  },
  {
    capability: 'keylog_collection',
    techniqueIds: ['T1056.001'],
    tacticName: 'Collection / Input Capture',
    tacticId: 'TA0009',
    description: 'Keystroke logging and collection'
  },
  {
    capability: 'data_staging',
    techniqueIds: ['T1074.001', 'T1074.002'],
    tacticName: 'Collection / Data Staged',
    tacticId: 'TA0009',
    description: 'Data staging before exfiltration'
  },
  {
    capability: 'email_collection',
    techniqueIds: ['T1114.001', 'T1114.002'],
    tacticName: 'Collection / Email Collection',
    tacticId: 'TA0009',
    description: 'Email data collection'
  },
  {
    capability: 'audio_video_capture',
    techniqueIds: ['T1123', 'T1125'],
    tacticName: 'Collection / Audio/Video Capture',
    tacticId: 'TA0009',
    description: 'Audio/video recording from devices'
  },
  {
    capability: 'automated_collection',
    techniqueIds: ['T1119'],
    tacticName: 'Collection / Automated Collection',
    tacticId: 'TA0009',
    description: 'Automated data collection based on criteria'
  },

  // ========== Exfiltration ==========
  {
    capability: 'exfil_alternate_protocol',
    techniqueIds: ['T1048.003', 'T1048.002'],
    tacticName: 'Exfiltration Over Alternative Protocol',
    tacticId: 'TA0010',
    description: 'Data exfiltration over non-standard channels'
  },
  {
    capability: 'exfil_c2_channel',
    techniqueIds: ['T1041', 'T1048.002'],
    tacticName: 'Exfiltration Over C2 Channel',
    tacticId: 'TA0010',
    description: 'Data exfiltration over established C2 channel'
  },
  {
    capability: 'exfil_scheduled_transfer',
    techniqueIds: ['T1029', 'T1048.005'],
    tacticName: 'Exfiltration Over Encrypted Channel',
    tacticId: 'TA0010',
    description: 'Scheduled data transfer for exfiltration'
  },

  // ========== Command and Control ==========
  {
    capability: 'http_https_c2',
    techniqueIds: ['T1071.001'],
    tacticName: 'Command and Control / Application Layer Protocol',
    tacticId: 'TA0011',
    description: 'HTTP/HTTPS C2 communication'
  },
  {
    capability: 'dns_tunneling',
    techniqueIds: ['T1071.004'],
    tacticName: 'Command and Control / Application Layer Protocol',
    tacticId: 'TA0011',
    description: 'DNS tunneling for C2 communication'
  },
  {
    capability: 'smb_named_pipe',
    techniqueIds: ['T1090.003'],
    tacticName: 'Command and Control / Proxy',
    tacticId: 'TA0011',
    description: 'SMB named pipe communication'
  },
  {
    capability: 'websocket_c2',
    techniqueIds: ['T1071.001'],
    tacticName: 'Command and Control / Application Layer Protocol',
    tacticId: 'TA0011',
    description: 'WebSocket C2 channel'
  },
  {
    capability: 'tcp_c2',
    techniqueIds: ['T1090', 'T1090.001'],
    tacticName: 'Command and Control / Non-Application Layer Protocol',
    tacticId: 'TA0011',
    description: 'TCP-based C2 communication'
  },
  {
    capability: 'multi_hop_proxy',
    techniqueIds: ['T1090.003', 'T1090.002'],
    tacticName: 'Command and Control / Proxy',
    tacticId: 'TA0011',
    description: 'Multi-hop proxy chain for C2'
  },
  {
    capability: 'traffic_encoding',
    techniqueIds: ['T1008', 'T1132.001'],
    tacticName: 'Command and Control / Data Obfuscation',
    tacticId: 'TA0011',
    description: 'Data encoding for C2 traffic'
  },
  {
    capability: 'protocol_tunneling',
    techniqueIds: ['T1572'],
    tacticName: 'Command and Control / Protocol Tunneling',
    tacticId: 'TA0011',
    description: 'Protocol tunneling for C2 traffic'
  },
  {
    capability: 'malleable_c2',
    techniqueIds: ['T1008', 'T1071.001', 'T1132'],
    tacticName: 'Command and Control / Non-Standard Port',
    tacticId: 'TA0011',
    description: 'Malleable C2 profile usage'
  }
];

/**
 * Get MITRE mapping for a specific capability
 */
export function getMitreMapping(capability: string): MitreMapping | undefined {
  return TECHNIQUE_MAPPINGS.find(m => m.capability === capability);
}

/**
 * Get all MITRE mappings
 */
export function getAllMitreMappings(): MitreMapping[] {
  return [...TECHNIQUE_MAPPINGS];
}

/**
 * Get mappings by tactic ID
 */
export function getMappingsByTactic(tacticId: string): MitreMapping[] {
  return TECHNIQUE_MAPPINGS.filter(m => m.tacticId === tacticId);
}

/**
 * Get all unique technique IDs used
 */
export function getAllTechniqueIds(): string[] {
  const ids = new Set<string>();
  TECHNIQUE_MAPPINGS.forEach(m => m.techniqueIds.forEach(t => ids.add(t)));
  return Array.from(ids).sort();
}

/**
 * Get techniques by capability category
 */
export function getMappingsByCategory(category: string): MitreMapping[] {
  const categories: Record<string, string[]> = {
    payload: ['powershell_payload', 'office_macro', 'hta_html', 'dll_sideloading', 'lnk_execution', 'scriptlet_execution'],
    execution: ['command_shell', 'powershell_execution', 'wmi_execution', 'scheduled_task_exec', 'service_execution', 'cmstp_execution', 'installutil_execution', 'regsvr32_execution', 'mshta_execution', 'cscript_wscript'],
    persistence: ['registry_run_keys', 'scheduled_tasks', 'service_creation', 'startup_folder', 'wmi_subscription', 'bits_job', 'logon_scripts', 'image_file_execution', 'new_service', 'browser_extensions'],
    privesc: ['uac_bypass', 'bypass_uac_eventvwr', 'dll_hijacking', 'named_pipe_impersonation', 'token_impersonation', 'always_install_elevated', 'service_permissions', 'kernel_exploit', 'sudo_caching_abuse', 'path_interposition'],
    evasion: ['string_obfuscation', 'amsi_bypass', 'etw_bypass', 'sleep_obfuscation', 'process_hollowing', 'process_injection', 'dll_injection', 'process_doppelganging', 'module_stomping', 'syscall_unhooking', 'anti_debugging', 'sandbox_evasion', 'environment_keying', 'file_deletion', 'timestomp', 'clear_logs', 'hide_artifacts', 'rootkit'],
    credentials: ['credential_dumping', 'sam_database', 'lsa_secrets', 'ntdsutil', 'dpapi_masterkeys', 'kerberoasting', 'as_rep_roasting', 'pass_the_hash', 'pass_the_ticket', 'browser_credentials', 'ssh_keys', 'keepass_config', 'keylogger', 'screen_capture', 'clipboard_data'],
    discovery: ['network_discovery', 'file_directory_discovery', 'system_information', 'process_discovery', 'registry_discovery', 'security_software_discovery', 'domain_trust_discovery', 'account_discovery', 'share_discovery', 'group_discovery'],
    lateral: ['psexec', 'wmi_lateral', 'smb_relay', 'rdp_hijacking', 'dcom_execution', 'scheduled_task_lateral', 'winrm_lateral', 'ssh_lateral', 'remote_file_copy', 'remotefx_hijack'],
    collection: ['screenshot_capture', 'keylog_collection', 'data_staging', 'email_collection', 'audio_video_capture', 'automated_collection'],
    c2: ['http_https_c2', 'dns_tunneling', 'smb_named_pipe', 'websocket_c2', 'tcp_c2', 'multi_hop_proxy', 'traffic_encoding', 'protocol_tunneling', 'malleable_c2']
  };
  
  const capabilityList = categories[category.toLowerCase()] || [];
  return TECHNIQUE_MAPPINGS.filter(m => capabilityList.includes(m.capability));
}

/**
 * Generate ATT&CK navigator JSON format
 */
export function generateNavigatorJson(): object {
  const layers = [{
    name: 'C2 Framework Lite Capabilities',
    versions: { attack: '14', navigator: '4.9.2', layer: '4.5' },
    domain: 'enterprise-attack',
    description: 'MITRE ATT&CK coverage for C2 Framework Lite - Authorized Red Team Tool',
    filters: { platforms: ['Windows', 'Linux', 'macOS'] },
    sorting: 0,
    hideDisabled: false,
    techniques: TECHNIQUE_MAPPINGS.flatMap(mapping =>
      mapping.techniqueIds.map(techId => ({
        techniqueID: techId,
        tactic: mapping.tacticName,
        score: 1,
        color: '#66b1ff',
        comment: `C2 Capability: ${mapping.capability}`,
        enabled: true,
        metadata: [{ name: 'Capability', value: mapping.capability }]
      }))
    ),
    gradient: { colors: ['#ff6666', '#ffe766', '#66ff66'], minValue: 0, maxValue: 1 },
    legendItems: [
      { label: 'Supported', color: '#66b1ff' },
      { label: 'Not Supported', color: '#ffffff' }
    ],
    showTacticRowBackground: false,
    tacticRowBackground: '#dddddd',
    selectTechniquesAcrossTactics: true,
    selectSubtechniquesWithParent: false
  }];
  
  return layers[0];
}
