/**
 * Red Team Operations Center
 * SECURITI Security Platform - Port 3192
 * 
 * Comprehensive red team operations management framework
 * Full attack simulation platform with MITRE ATT&CK mapping
 * All operations are simulated/mock for authorized penetration testing exercises
 */

import { serve } from "bun";

const PORT = 3192;

// ============================================================================
// Data Types & Interfaces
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
  authorization: string;
  escalationContacts: string[];
  approvedTechniques: string[];
  prohibitedActions: string[];
  dataHandling: string;
  incidentResponse: string;
}

interface TimelineEvent {
  id: string;
  timestamp: string;
  type: 'action' | 'finding' | 'detection' | 'milestone' | 'note' | 'alert';
  title: string;
  description: string;
  severity?: string;
  tags: string[];
  evidence?: Evidence[];
  operator?: string;
}

interface Evidence {
  type: 'screenshot' | 'log' | 'hash' | 'capture' | 'config' | 'pcap' | 'memory_dump';
  data: string;
  hash?: string;
  timestamp?: string;
}

interface Finding {
  id: string;
  operationId: string;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  category: string;
  description: string;
  impact: string;
  remediation: string;
  cvssScore?: number;
  mitreTactics: string[];
  mitreTechniques: string[];
  evidence: Evidence[];
  status: 'open' | 'acknowledged' | 'remediated' | 'accepted_risk' | 'false_positive';
  discoveredAt: string;
  discoveredBy: string;
  host?: string;
  port?: number;
  cve?: string;
}

interface OperationMetrics {
  objectivesCompleted: number;
  objectivesTotal: number;
  hostsCompromised: number;
  credentialsObtained: number;
  dataExfiltrated: string;
  detectionRate: number;
  timeToFirstObjective: string;
  techniquesUsed: string[];
  totalHours: number;
  successRate: number;
}

interface KillChainPhaseStatus {
  phase: string;
  status: 'not_started' | 'in_progress' | 'completed' | 'skipped';
  progress: number;
  startedAt?: string;
  completedAt?: string;
  findings: number;
}

interface Tool {
  id: string;
  name: string;
  category: string;
  version: string;
  description: string;
  capabilities: string[];
  mitreTechniques: string[];
  status: 'available' | 'in_use' | 'maintenance' | 'deprecated';
  license: string;
  lastUpdated: string;
  documentationUrl: string;
}

interface PhishingCampaign {
  id: string;
  operationId: string;
  name: string;
  template: string;
  targetList: TargetGroup[];
  scheduledSend: string;
  status: 'draft' | 'scheduled' | 'sending' | 'completed' | 'cancelled';
  results?: PhishingResults;
}

interface TargetGroup {
  department: string;
  count: number;
  riskLevel: 'high' | 'medium' | 'low';
}

interface PhishingResults {
  sent: number;
  delivered: number;
  opened: number;
  clicked: number;
  submitted: number;
  reported: number;
  openRate: number;
  clickRate: number;
  submitRate: number;
  reportRate: number;
}

interface CalendarEntry {
  id: string;
  date: string;
  type: 'operation' | 'meeting' | 'deadline' | 'maintenance' | 'training';
  title: string;
  description: string;
  operationId?: string;
  participants: string[];
  allDay: boolean;
  startTime?: string;
  endTime?: string;
}

interface TargetIntelligence {
  domain: string;
  ipRanges: string[];
  technologies: string[];
  subdomains: string[];
  emailFormat: string;
  employees: EmployeeInfo[];
  cloudProviders: CloudService[];
  socialMedia: SocialPresence[];
  vulnerabilities: VulnerabilityIntel[];
  threatLevel: 'low' | 'medium' | 'high' | 'critical';
  lastUpdated: string;
}

interface EmployeeInfo {
  name: string;
  title: string;
  department: string;
  linkedin?: string;
}

interface CloudService {
  provider: string;
  services: string[];
  region: string;
}

interface SocialPresence {
  platform: string;
  url: string;
  followers?: number;
}

interface VulnerabilityIntel {
  cve: string;
  severity: string;
  service: string;
  cvss: number;
}

// ============================================================================
// MITRE ATT&CK Framework Database
// ============================================================================

const MITRE_TACTICS = [
  { id: 'TA0001', name: 'Initial Access', description: 'The adversary is trying to get into your network' },
  { id: 'TA0002', name: 'Execution', description: 'The adversary is trying to run malicious code' },
  { id: 'TA0003', name: 'Persistence', description: 'The adversary is trying to maintain their foothold' },
  { id: 'TA0004', name: 'Privilege Escalation', description: 'The adversary is trying to gain higher-level permissions' },
  { id: 'TA0005', name: 'Defense Evasion', description: 'The adversary is trying to avoid being detected' },
  { id: 'TA0006', name: 'Credential Access', description: 'The adversary is trying to steal account names and passwords' },
  { id: 'TA0007', name: 'Discovery', description: 'The adversary is trying to figure out your environment' },
  { id: 'TA0008', name: 'Lateral Movement', description: 'The adversary is trying to move through your environment' },
  { id: 'TA0009', name: 'Collection', description: 'The adversary is trying to gather data of interest to their goal' },
  { id: 'TA0010', name: 'Exfiltration', description: 'The adversary is trying to steal data' },
  { id: 'TA0011', name: 'Command and Control', description: 'The adversary is trying to communicate with compromised systems' },
  { id: 'TA0040', name: 'Impact', description: 'The adversary is trying to manipulate, interrupt, or destroy your systems and data' },
  { id: 'TA0042', name: 'Resource Development', description: 'The adversary is building resources to support operations' }
];

const MITRE_TECHNIQUES: Record<string, Technique[]> = {
  'TA0001': [ // Initial Access
    { id: 'T1566', name: 'Phishing', subtechniques: ['T1566.001', 'T1566.002'], description: 'Spearphishing Attachment/Link', detection: 'Email gateway logs, user reports', difficulty: 'easy', platforms: ['Windows', 'macOS', 'Linux'] },
    { id: 'T1190', name: 'Exploit Public-Facing Application', subtechniques: [], description: 'Exploiting web application vulnerabilities', detection: 'WAF logs, IDS alerts', difficulty: 'medium', platforms: ['Windows', 'Linux'] },
    { id: 'T1078', name: 'Valid Accounts', subtechniques: ['T1078.001', 'T1078.002', 'T1078.003', 'T1078.004'], description: 'Using default or stolen accounts', detection: 'Auth logs, SIEM correlation', difficulty: 'easy', platforms: ['Windows', 'Linux', 'macOS', 'Cloud'] },
    { id: 'T1133', name: 'External Remote Services', subtechniques: [], description: 'Exploiting RDP, VPN, SSH services', detection: 'VPN logs, remote access monitoring', difficulty: 'medium', platforms: ['Windows', 'Linux'] },
    { id: 'T1091', name: 'Replication Through Removable Media', subtechniques: [], description: 'Infection via USB drives', detection: 'EDR USB monitoring', difficulty: 'medium', platforms: ['Windows'] },
    { id: 'T0865', name: 'Supply Chain Compromise', subtechniques: [], description: 'Compromising software supply chain', detection: 'Software integrity checks', difficulty: 'hard', platforms: ['All'] }
  ],
  'TA0002': [ // Execution
    { id: 'T1059', name: 'Command and Scripting Interpreter', subtechniques: ['T1059.001', 'T1059.003', 'T1059.005', 'T1059.007'], description: 'PowerShell, Python, cmd execution', detection: 'Process creation logs, EDR', difficulty: 'easy', platforms: ['Windows', 'macOS', 'Linux'] },
    { id: 'T1203', name: 'Exploitation for Client Execution', subtechniques: [], description: 'Exploiting client-side applications', detection: 'Application crash logs, EDR', difficulty: 'hard', platforms: ['Windows', 'macOS'] },
    { id: 'T1559', name: 'Component Object Model Hijacking', subtechniques: ['T1559.002'], description: 'COM object hijacking', detection: 'Registry audit, COM monitoring', difficulty: 'medium', platforms: ['Windows'] },
    { id: 'T1204', name: 'User Execution', subtechniques: ['T1204.001', 'T1204.002'], description: 'Malicious file or link execution by user', detection: 'User awareness training, sandboxing', difficulty: 'easy', platforms: ['All'] }
  ],
  'TA0003': [ // Persistence
    { id: 'T1547', name: 'Boot or Logon Autostart Execution', subtechniques: ['T1547.001', 'T1547.004', 'T1547.009', 'T1547.010'], description: 'Registry keys, shortcuts, DLL search order', detection: 'Registry audit, startup folder monitoring', difficulty: 'easy', platforms: ['Windows'] },
    { id: 'T1053', name: 'Scheduled Task/Job', subtechniques: ['T1053.005'], description: 'Scheduled tasks, cron jobs, systemd timers', detection: 'Task scheduler logs, crontab audit', difficulty: 'easy', platforms: ['Windows', 'Linux', 'macOS'] },
    { id: 'T1543', name: 'Create or Modify System Process', subtechniques: ['T1543.003'], description: 'Creating Windows services or launch agents', detection: 'Service creation events', difficulty: 'medium', platforms: ['Windows', 'macOS'] },
    { id: 'T1505', name: 'Server Software Component', subtechniques: ['T1505.003'], description: 'Web shell installation', detection: 'File integrity monitoring, WAF', difficulty: 'medium', platforms: ['Windows', 'Linux'] },
    { id: 'T1136', name: 'Create Account', subtechniques: ['T1136.001', 'T1136.002'], description: 'Creating local/domain accounts', detection: 'Security log event 4720, 4732', difficulty: 'easy', platforms: ['Windows', 'Linux'] }
  ],
  'TA0004': [ // Privilege Escalation
    { id: 'T1548', name: 'Abuse Elevation Control Mechanism', subtechniques: ['T1548.001', 'T1548.002'], description: 'Bypass UAC, elevation via DLL sideloading', detection: 'UAC logs, signed binary enforcement', difficulty: 'medium', platforms: ['Windows'] },
    { id: 'T1068', name: 'Exploitation for Privilege Escalation', subtechniques: [], description: 'Kernel/driver exploits', detection: 'Patch management, kernel auditing', difficulty: 'hard', platforms: ['Windows', 'Linux'] },
    { id: 'T1543', name: 'Create or Modify System Process', subtechniques: ['T1543.003'], description: 'Service permissions weakness', detection: 'Service permission audits', difficulty: 'medium', platforms: ['Windows'] },
    { id: 'T1484', name: 'Group Policy Modification', subtechniques: [], description: 'GPO manipulation', detection: 'GPO change monitoring', difficulty: 'medium', platforms: ['Windows'] },
    { id: 'T1078', name: 'Valid Accounts', subtechniques: ['T1078.003'], description: 'Domain account abuse', detection: 'Kerberos logging, ticket analysis', difficulty: 'easy', platforms: ['Windows'] }
  ],
  'TA0005': [ // Defense Evasion
    { id: 'T1027', name: 'Obfuscated Files or Information', subtechniques: ['T1027.001', 'T1027.002', 'T1027.003', 'T1027.004', 'T1027.005'], description: 'Encoding, encryption, packing, steganography', detection: 'Sandbox analysis, YARA rules', difficulty: 'medium', platforms: ['All'] },
    { id: 'T1055', name: 'Process Injection', subtechniques: ['T1055.001', 'T1055.002', 'T1055.003', 'T1055.012'], description: 'DLL injection, process hollowing, APC injection', detection: 'API hooking, ETW monitoring', difficulty: 'hard', platforms: ['Windows'] },
    { id: 'T1562', name: 'Impair Defenses', subtechniques: ['T1562.001', 'T1562.004', 'T1562.006', 'T1562.010'], description: 'Disable security tools, disable logging', detection: 'Security tool health monitoring', difficulty: 'easy', platforms: ['Windows', 'Linux', 'macOS'] },
    { id: 'T1036', name: 'Masquerading', subtechniques: ['T1036.003', 'T1036.005', 'T1036.006', 'T1036.007'], description: 'Rename utilities, mismatch filenames', detection: 'File signature verification', difficulty: 'easy', platforms: ['All'] },
    { id: 'T1218', name: 'Signed Binary Proxy Execution', subtechniques: ['T1218.001', 'T1218.002', 'T1218.005', 'T1218.010', 'T1218.011'], description: 'Using signed binaries for proxy execution', detection: 'LOLBins monitoring', difficulty: 'medium', platforms: ['Windows'] },
    { id: 'T1003', name: 'OS Credential Dumping', subtechniques: ['T1003.001', 'T1003.002', 'T1003.004', 'T1003.005'], description: 'LSASS, SAM, cached creds, DCSync', detection: 'Credential Guard, SACL on SAM', difficulty: 'medium', platforms: ['Windows'] }
  ],
  'TA0006': [ // Credential Access
    { id: 'T1557', name: 'Man-in-the-Middle', subtechniques: ['T1557.001'], description: 'LLMNR/NBT-NS poisoning, ARP spoofing', detection: 'Network traffic analysis', difficulty: 'easy', platforms: ['Windows'] },
    { id: 'T1110', name: 'Brute Force', subtechniques: ['T1110.001', 'T1110.003', 'T1110.004'], description: 'Password guessing, credential stuffing', detection: 'Account lockout monitoring, failed auth alerts', difficulty: 'easy', platforms: ['All'] },
    { id: 'T1558', name: 'Steal or Forge Kerberos Tickets', subtechniques: ['T1558.001', 'T1558.003'], description: 'Kerberoasting, Golden/Silver tickets', detection: 'Kerberos event logging', difficulty: 'medium', platforms: ['Windows'] },
    { id: 'T1539', name: 'Steal Web Session Cookie', subtechniques: [], description: 'Browser session theft', detection: 'Network SSL inspection', difficulty: 'medium', platforms: ['All'] },
    { id: 'T1552', name: 'Unsecured Credentials', subtechniques: ['T1552.001', 'T1552.002', 'T1552.004', 'T1552.005', 'T1552.006'], description: 'Credentials in files, registry, memory', detection: 'DLP, credential scanning', difficulty: 'easy', platforms: ['All'] }
  ],
  'TA0007': [ // Discovery
    { id: 'T1082', name: 'System Information Discovery', subtechniques: [], description: 'System info, environment variables', detection: 'Process monitoring', difficulty: 'easy', platforms: ['Windows', 'Linux', 'macOS'] },
    { id: 'T1046', name: 'Network Service Discovery', subtechniques: [], description: 'Port scanning, service enumeration', detection: 'Network monitoring, IDS', difficulty: 'easy', platforms: ['All'] },
    { id: 'T1083', name: 'File and Directory Discovery', subtechniques: [], description: 'File system enumeration', detection: 'File access auditing', difficulty: 'easy', platforms: ['All'] },
    { id: 'T1018', name: 'Remote System Discovery', subtechniques: [], description: 'Network share discovery, net view', detection: 'SMB session monitoring', difficulty: 'easy', platforms: ['Windows'] },
    { id: 'T1049', name: 'Process Discovery', subtechniques: [], description: 'Running process enumeration', detection: 'Process listing protection', difficulty: 'easy', platforms: ['All'] },
    { id: 'T1016', name: 'System Network Configuration Discovery', subtechniques: [], description: 'Network config, routes, DNS cache', detection: 'Network config change monitoring', difficulty: 'easy', platforms: ['All'] },
    { id: 'T1069', name: 'Permission Groups Discovery', subtechniques: ['T1069.001', 'T1069.002'], description: 'Domain/local group enumeration', detection: 'Group membership queries', difficulty: 'easy', platforms: ['Windows', 'Linux'] },
    { id: 'T1087', name: 'Account Discovery', subtechniques: ['T1087.001', 'T1087.002', 'T1087.003', 'T1087.004'], description: 'Local/domain account discovery', detection: 'Account enumeration monitoring', difficulty: 'easy', platforms: ['Windows', 'Linux'] }
  ],
  'TA0008': [ // Lateral Movement
    { id: 'T1021', name: 'Remote Services', subtechniques: ['T1021.001', 'T1021.002', 'T1021.003', 'T1021.004', 'T1021.005', 'T1021.006'], description: 'RDP, SMB, WinRM, SSH remote access', detection: 'Remote login monitoring, EDR', difficulty: 'easy', platforms: ['Windows', 'Linux', 'macOS'] },
    { id: 'T1570', name: 'Lateral Tool Transfer', subtechniques: [], description: 'Copying tools to remote systems', detection: 'DLP, network anomaly detection', difficulty: 'easy', platforms: ['All'] },
    { id: 'T1550', name: 'Use Alternate Authentication Material', subtechniques: ['T1550.001', 'T1550.002', 'T1550.003', 'T1550.004', 'T1550.006'], description: 'Pass the Hash, Pass the Ticket, PtT', detection: 'Kerberos logging, credential guard', difficulty: 'medium', platforms: ['Windows'] },
    { id: 'T1021.002', name: 'SMB/Windows Admin Shares', subtechniques: [], description: 'Lateral movement via SMB shares', detection: 'SMB session monitoring', difficulty: 'easy', platforms: ['Windows'] },
    { id: 'T862', name: 'Software Deployment Tools', subtechniques: [], description: 'Using deployment tools like SCCM', detection: 'SCCM/Intune logging', difficulty: 'medium', platforms: ['Windows'] }
  ],
  'TA0009': [ // Collection
    { id: 'T1005', name: 'Data from Local System', subtechniques: [], description: 'Collecting local data from systems', detection: 'DLP, file access monitoring', difficulty: 'easy', platforms: ['All'] },
    { id: 'T1056', name: 'Input Capture', subtechniques: ['T1056.001', 'T1056.002'], description: 'Keylogging, screen capture', detection: 'EDR behavior analysis', difficulty: 'medium', platforms: ['Windows', 'macOS'] },
    { id: 'T1119', name: 'Automated Collection', subtechniques: [], description: 'Automated data collection from removables/cloud', detection: 'Removable media controls', difficulty: 'medium', platforms: ['All'] },
    { id: 'T1123', name: 'Audio Capture', subtechniques: [], description: 'Microphone recording', detection: 'Device access control', difficulty: 'medium', platforms: ['All'] },
    { id: 'T1125', name: 'Video Capture', subtechniques: [], description: 'Webcam recording', detection: 'Device access control', difficulty: 'medium', platforms: ['All'] },
    { id: 'T1560', name: 'Archive Collected Data', subtechniques: ['T1560.001'], description: 'Compress/encrypt data for exfil', detection: 'Archive activity monitoring', difficulty: 'easy', platforms: ['All'] }
  ],
  'TA0010': [ // Exfiltration
    { id: 'T1048', name: 'Exfiltration Over Alternative Protocol', subtechniques: ['T1048.001', 'T1048.002', 'T1048.003'], description: 'DNS, HTTP, ICMP exfiltration', detection: 'DLP, egress filtering, DNS tunneling detection', difficulty: 'medium', platforms: ['All'] },
    { id: 'T1567', name: 'Exfiltration Over Web Service', subtechniques: ['T1567.001', 'T1567.002'], description: 'Cloud storage, email exfil', detection: 'DLP, CASB, cloud monitoring', difficulty: 'easy', platforms: ['All'] },
    { id: 'T1537', name: 'Transfer Data to Cloud Account', subtechniques: [], description: 'Upload to attacker-controlled cloud', detection: 'Cloud access monitoring', difficulty: 'easy', platforms: ['All'] },
    { id: 'T1052', name: 'Exfiltration Over Physical Medium', subtechniques: [], description: 'Data exfil via physical media', detection: 'DLP, USB controls', difficulty: 'easy', platforms: ['All'] }
  ],
  'TA0011': [ // Command and Control
    { id: 'T1071', name: 'Application Layer Protocol', subtechniques: ['T1071.001', 'T1071.004'], description: 'HTTP, HTTPS, DNS C2 channels', detection: 'Traffic analysis, TLS inspection', difficulty: 'medium', platforms: ['All'] },
    { id: 'T1095', name: 'Non-Application Layer Protocol', subtechniques: [], description: 'Raw TCP, UDP, ICMP tunneling', detection: 'Anomaly detection, protocol analysis', difficulty: 'hard', platforms: ['All'] },
    { id: 'T1092', name: 'Communication Through Share', subtechniques: [], description: 'C2 via SMB named pipes', detection: 'Named pipe monitoring', difficulty: 'medium', platforms: ['Windows'] },
    { id: 'T1105', name: 'Ingress Tool Transfer', subtechniques: [], description: 'Downloading tools from C2', detection: 'Network egress filtering', difficulty: 'easy', platforms: ['All'] },
    { id: 'T1573', name: 'Encrypted Channel', subtechniques: ['T1573.001', 'T1573.002'], description: 'Encrypted C2 communications', detection: 'TLS inspection, certificate pinning', difficulty: 'hard', platforms: ['All'] },
    { id: 'T1008', name: 'Fallback Channels', subtechniques: [], description: 'Fallback C2 when primary fails', detection: 'Network baseline deviation', difficulty: 'hard', platforms: ['All'] }
  ],
  'TA0040': [ // Impact
    { id: 'T1486', name: 'Data Encrypted for Impact', subtechniques: [], description: 'Ransomware encryption', detection: 'Ransomware detection, behavior analysis', difficulty: 'medium', platforms: ['All'] },
    { id: 'T1499', name: 'Endpoint Denial of Service', subtechniques: ['T1499.001', 'T1499.004'], description: 'Resource exhaustion, OS crash', detection: 'Resource monitoring', difficulty: 'medium', platforms: ['Windows', 'Linux'] },
    { id: 'T1489', name: 'Service Stop', subtechniques: [], description: 'Stopping critical services', detection: 'Service health monitoring', difficulty: 'easy', platforms: ['All'] },
    { id: 'T1565', name: 'Data Manipulation', subtechniques: ['T1565.001', 'T1565.002'], description: 'Data destruction/injection', detection: 'Data integrity monitoring', difficulty: 'medium', platforms: ['All'] },
    { id: 'T1529', name: 'System Shutdown/Reboot', subtechniques: [], description: 'Forced shutdown/reboot', detection: 'System event monitoring', difficulty: 'easy', platforms: ['All'] }
  ],
  'TA0042': [ // Resource Development
    { id: 'T1587', name: 'Develop Capabilities', subtechniques: ['T1587.001', 'T1587.002', 'T1587.003', 'T1587.004', 'T1587.005', 'T1587.008'], description: 'Developing malware, tools, exploits', detection: 'Threat intelligence, malware analysis', difficulty: 'hard', platforms: ['All'] },
    { id: 'T1583', name: 'Establish Infrastructure', subtechniques: ['T1583.001', 'T1583.002', 'T1583.004', 'T1583.006', 'T1583.008', 'T1583.009'], description: 'Domains, servers, botnets setup', detection: 'Domain registration monitoring', difficulty: 'medium', platforms: ['All'] },
    { id: 'T1585', name: 'Establish Accounts', subtechniques: ['T1585.001', 'T1585.002', 'T1585.003', 'T1585.004', 'T1585.005'], description: 'Creating accounts for operations', detection: 'Account creation monitoring', difficulty: 'easy', platforms: ['All'] },
    { id: 'T1608', name: 'Stage Capabilities', subtechniques: ['T1608.001', 'T1608.002', 'T1608.003', 'T1608.004', 'T1608.005'], description: 'Staging payloads, upload to repositories', detection: 'Code repository monitoring', difficulty: 'medium', platforms: ['All'] }
  ]
};

interface Technique {
  id: string;
  name: string;
  subtechniques: string[];
  description: string;
  detection: string;
  difficulty: string;
  platforms: string[];
}

// ============================================================================
// Attack Phases (Kill Chain)
// ============================================================================

const ATTACK_PHASES = [
  { id: 1, name: 'Reconnaissance', shortName: 'Recon', description: 'Target research, information gathering, OSINT', color: '#6366f1', icon: 'Eye', duration: '2-5 days', activities: ['Passive recon', 'Active recon', 'OSINT gathering', 'Subdomain enum', 'Tech stack ID'] },
  { id: 2, name: 'Weaponization', shortName: 'Weaponize', description: 'Creating payloads, malware development', color: '#8b5cf6', icon: 'Sword', duration: '1-3 days', activities: ['Payload dev', 'Obfuscation', 'AV evasion', 'Custom implants', 'C2 config'] },
  { id: 3, name: 'Delivery', shortName: 'Deliver', description: 'Delivering payload to target', color: '#a855f7', icon: 'Send', duration: '1-7 days', activities: ['Phishing', 'Watering hole', 'USB drops', 'Supply chain', 'Drive-by'] },
  { id: 4, name: 'Exploitation', shortName: 'Exploit', description: 'Exploiting vulnerability', color: '#d946ef', icon: 'Zap', duration: 'Variable', activities: ['RCE exploitation', 'Auth bypass', 'Priv esc', 'Memory corruption', 'Deserialization'] },
  { id: 5, name: 'Installation', shortName: 'Install', description: 'Installing backdoor/access', color: '#ec4899', icon: 'Download', duration: 'Minutes-hours', activities: ['Dropper exec', 'Backdoor install', 'Persistence setup', 'Beacon deploy', 'Rootkit install'] },
  { id: 6, name: 'Command & Control', shortName: 'C2', description: 'Establishing C2 channel', color: '#f43f5e', icon: 'Radio', duration: 'Ongoing', activities: ['C2 beacon', 'Tunnel setup', 'Callback establish', 'Channel secure', 'Failover prep'] },
  { id: 7, name: 'Actions on Objectives', shortName: 'Actions', description: 'Achieving mission goals', color: '#ef4444', icon: 'Target', duration: 'Variable', activities: ['Data exfil', 'Lateral move', 'Escalate privs', 'Maintain access', 'Cover tracks'] }
];

// ============================================================================
// Tools Arsenal Database
// ============================================================================

const TOOLS_ARSENAL: Tool[] = [
  // C2 Frameworks
  { id: 'tool-001', name: 'Cobalt Strike', category: 'C2 Framework', version: '4.9', description: 'Industry-leading adversary simulation and red team operations platform', capabilities: ['Beacon', 'Malleable C2', 'BOF', 'Aggressor Scripts', 'Team Server'], mitreTechniques: ['T1059', 'T1021', 'T1005', 'T1048'], status: 'available', license: 'Commercial', lastUpdated: '2024-01-15', documentationUrl: 'https://www.cobaltstrike.com/' },
  { id: 'tool-002', name: 'Metasploit Framework', category: 'Exploitation Framework', version: '6.3', description: 'Comprehensive penetration testing framework with extensive exploit database', capabilities: ['Exploits', 'Payloads', 'Post-exploitation', 'Auxiliary modules', 'Meterpreter'], mitreTechniques: ['T1190', 'T1059', 'T1027', 'T1055'], status: 'available', license: 'Open Source (BSD)', lastUpdated: '2024-02-01', documentationUrl: 'https://www.metasploit.com/' },
  { id: 'tool-003', name: 'Empire', category: 'C2 Framework', version: '4.5', description: 'Post-exploitation framework with PowerShell and Python agents', capabilities: ['PowerShell Agent', 'Python Agent', 'Powershell Obfuscation', 'Listener Management', 'Module Library'], mitreTechniques: ['T1059.001', 'T1086', 'T1027', 'T1053'], status: 'available', license: 'Open Source (BSD)', lastUpdated: '2024-01-20', documentationUrl: 'https://github.com/BC-SECURITY/Empire' },
  { id: 'tool-004', name: 'Covenant', category: 'C2 Framework', version: '0.8', description: '.NET C2 framework with advanced capabilities', capabilities: ['.NET Agents', 'Grunt', 'Listeners', 'Embedded execution', 'DotNetToJScript'], mitreTechniques: ['T1059.001', 'T1027.002', 'T1055', 'T1547'], status: 'available', license: 'Open Source (MIT)', lastUpdated: '2024-01-28', documentationUrl: 'https://github.com/cobbr/Covenant' },
  { id: 'tool-005', name: 'Sliver', category: 'C2 Framework', version: '1.5', description: 'Go-based C2 framework supporting multiple implant types', capabilities: ['Go Implants', 'WireGuard C2', 'Generate binaries', 'Shellcode generation', 'Multi-player mode'], mitreTechniques: ['T1059', 'T1105', 'T1573', 'T1021'], status: 'available', license: 'Open Source (Apache)', lastUpdated: '2024-02-05', documentationUrl: 'https://github.com/BishopFox/sliver' },
  
  // Reconnaissance Tools
  { id: 'tool-006', name: 'Nmap', category: 'Reconnaissance', version: '7.94', description: 'Network discovery and security auditing', capabilities: ['Port Scanning', 'OS Detection', 'Version Detection', 'NSE Scripts', 'Output formats'], mitreTechniques: ['T1046', 'T1016', 'T1049', 'T1082'], status: 'available', license: 'Open Source (GPL)', lastUpdated: '2024-01-10', documentationUrl: 'https://nmap.org/' },
  { id: 'tool-007', name: 'Masscan', category: 'Reconnaissance', version: '1.3.2', description: 'Fast internet-scale port scanner', capabilities: ['Fast scanning', 'SYN scan', 'Banner grabbing', 'IP range scan'], mitreTechniques: ['T1046', 'T1016'], status: 'available', license: 'Open Source (GPL)', lastUpdated: '2024-01-12', documentationUrl: 'https://github.com/robertdavidgraham/masscan' },
  { id: 'tool-008', name: 'theHarvester', category: 'OSINT', version: '4.5', description: 'Email and subdomain gathering from public sources', capabilities: ['Email harvesting', 'Subdomain finding', 'IP discovery', 'Multiple sources'], mitreTechniques: ['T1595', 'T1589'], status: 'available', license: 'Open Source (GPL)', lastUpdated: '2024-01-18', documentationUrl: 'https://github.com/laramies/theHarvester' },
  { id: 'tool-009', name: 'Recon-ng', category: 'OSINT', version: '5.1', description: 'Web reconnaissance framework with module ecosystem', capabilities: ['Web recon', 'API integration', 'DB storage', 'Reporting', 'Modules'], mitreTechniques: ['T1595', 'T1589', 'T1592'], status: 'available', license: 'Open Source (MIT)', lastUpdated: '2024-01-22', documentationUrl: 'https://github.com/lanmaster53/recon-ng' },
  
  // Web Tools
  { id: 'tool-010', name: 'Burp Suite Professional', category: 'Web Testing', version: '2024.1', description: 'Leading web application security testing platform', capabilities: ['Proxy', 'Scanner', 'Intruder', 'Repeater', 'Extender'], mitreTechniques: ['T1190', 'T1566', 'T1110', 'T1048'], status: 'available', license: 'Commercial', lastUpdated: '2024-02-01', documentationUrl: 'https://portswigger.net/burp' },
  { id: 'tool-011', name: 'SQLMap', category: 'Web Testing', version: '1.7.5', description: 'Automatic SQL injection detection and exploitation', capabilities: ['SQLi detection', 'Database fingerprint', 'Data extraction', 'OS takeover'], mitreTechniques: ['T1190', 'T1505'], status: 'available', license: 'Open Source (GPL)', lastUpdated: '2024-01-25', documentationUrl: 'http://sqlmap.org/' },
  { id: 'tool-012', name: 'Gobuster', category: 'Web Testing', version: '3.6', description: 'Directory/file and DNS busting tool', capabilities: ['Dir busting', 'DNS subdomain', 'VHOST fuzzing', 'Wordlists'], mitreTechniques: ['T1083', 'T1046'], status: 'available', license: 'Open Source (Apache)', lastUpdated: '2024-01-15', documentationUrl: 'https://github.com/OJ/gobuster' },
  
  // Credential Tools
  { id: 'tool-013', name: 'Hashcat', category: 'Credential Access', version: '6.2.6', description: 'Advanced password recovery tool', capabilities: ['Hash cracking', 'Rule-based attacks', 'GPU acceleration', 'Multiple algorithms'], mitreTechniques: ['T1110', 'T1110.001', 'T1003'], status: 'available', license: 'Open Source (MIT)', lastUpdated: '2024-02-03', documentationUrl: 'https://hashcat.net/hashcat/' },
  { id: 'tool-014', name: 'Impacket', category: 'Credential Access', version: '0.11', description: 'Python library for Windows protocols', capabilities: ['Kerberos', 'SMB', 'NTLM', 'WMI', 'DCOM'], mitreTechniques: ['T1558', 'T1021', 'T1550', 'T1003'], status: 'available', license: 'Apache 2.0', lastUpdated: '2024-01-30', documentationUrl: 'https://github.com/fortra/impacket' },
  { id: 'tool-015', name: 'BloodHound', category: 'AD Analysis', version: '4.3', description: 'Active Directory relationship visualization', capabilities: ['Graph mapping', 'Pathfinding', 'Attack paths', 'Node grouping'], mitreTechniques: ['T1069', 'T1087', 'T1018', 'T1482'], status: 'available', license: 'Open Source (GPL)', lastUpdated: '2024-02-04', documentationUrl: 'https://bloodhound.readthedocs.io/' },
  
  // Post-Exploitation
  { id: 'tool-016', name: 'Mimikatz', category: 'Post-Exploitation', version: '2.2', description: 'Credential extraction and manipulation', capabilities: ['Secrekts dump', 'Pass-the-hash', 'Pass-the-ticket', 'Kerberos tickets'], mitreTechniques: ['T1003', 'T1550', 'T1558', 'T1110'], status: 'available', license: 'Open Source (BSD)', lastUpdated: '2024-01-18', documentationUrl: 'https://github.com/gentilkiwi/mimikatz' },
  { id: 'tool-017', name: 'PowerSploit', category: 'Post-Exploitation', version: '3.0', description: 'PowerShell post-exploitation library', capabilities: ['Code execution', 'Antivirus evasion', 'Script modification', 'Reconnaissance'], mitreTechniques: ['T1059.001', 'T1027.002', 'T1055', 'T1003'], status: 'available', license: 'BSD-3-Clause', lastUpdated: '2024-01-14', documentationUrl: 'https://github.com/PowerShellMafia/PowerSploit' },
  { id: 'tool-018', name: 'CrackMapExec', category: 'Post-Exploitation', version: '5.5', description: 'Swiss army knife for AD environments', capabilities: ['SMB exec', 'MSSQL exec', 'PSexec', 'WMI exec', 'Password spraying'], mitreTechniques: ['T1021.002', 'T1110.004', 'T1550', 'T1003'], status: 'available', license: 'Open Source', lastUpdated: '2024-02-06', documentationUrl: 'https://github.com/byt3bl33d3r/CrackMapExec' },
  
  // Network Tools
  { id: 'tool-019', name: 'Wireshark', category: 'Network Analysis', version: '4.2', description: 'Network protocol analyzer', capabilities: ['Packet capture', 'Protocol dissection', 'Filtering', 'Statistics'], mitreTechniques: ['T1040', 'T1016', 'T1046'], status: 'available', license: 'Open Source (GPL)', lastUpdated: '2024-02-07', documentationUrl: 'https://www.wireshark.org/' },
  { id: 'tool-020', name: 'Responder', category: 'Network Attack', version: '3.1', description: 'LLMNR/NBT-NS/MDNS poisoner', capabilities: ['LLMNR poisoning', 'NTLM relay', 'WPAD spoof', 'SMB capture'], mitreTechniques: ['T1557.001', 'T1187', 'T1188'], status: 'available', license: 'Open Source (GPL)', lastUpdated: '2024-01-26', documentationUrl: 'https://github.com/sponsors/spooner99' },
  
  // Phishing
  { id: 'tool-021', name: 'GoPhish', category: 'Social Engineering', version: '0.12', description: 'Open source phishing toolkit', capabilities: ['Campaign mgmt', 'Template editor', 'Sending profiles', 'User groups', 'Tracking'], mitreTechniques: ['T1566', 'T1566.001', 'T1566.002'], status: 'available', license: 'Open Source (MIT)', lastUpdated: '2024-01-29', documentationUrl: 'https://getgophish.com/' },
  { id: 'tool-022', name: 'Evilginx2', category: 'Social Engineering', version: '3.2', description: 'Man-in-the-middle attack framework for phishing', capabilities: ['Phishing proxy', 'Session cookie theft', 'TLS termination', 'Reverse proxy'], mitreTechniques: ['T1566', 'T1539', 'T1185', 'T1557'], status: 'available', license: 'Open Source (BSD)', lastUpdated: '2024-02-02', documentationUrl: 'https://github.com/kgretzky/evilginx2' },
];

// ============================================================================
// Sample Operations Data
// ============================================================================

const SAMPLE_OPERATIONS: Operation[] = [
  {
    id: 'op-001',
    name: 'Operation Crimson Storm',
    codeName: 'CRIMSON-STORM',
    client: 'Acme Corporation',
    type: 'red_team',
    status: 'active',
    priority: 'critical',
    startDate: '2024-01-15',
    endDate: '2024-02-15',
    objectives: [
      { id: 'obj-1', name: 'Gain Initial Access', description: 'Achieve initial foothold via spear-phishing campaign targeting finance department', priority: 'critical', status: 'completed', category: 'Initial Access', killChainPhase: 'Delivery', mitreTechnique: 'T1566.001', assignedTo: 'tm-2', completedAt: '2024-01-17T14:23:00Z' },
      { id: 'obj-2', name: 'Domain Admin Compromise', description: 'Obtain Domain Administrator privileges through lateral movement and privilege escalation', priority: 'critical', status: 'in_progress', category: 'Credential Access', killChainPhase: 'Actions', mitreTechnique: 'T1558.001', assignedTo: 'tm-1' },
      { id: 'obj-3', name: 'Data Exfiltration Simulation', description: 'Simulate exfiltration of PII data from HR database to test DLP controls', priority: 'high', status: 'pending', category: 'Collection', killChainPhase: 'Actions', mitreTechnique: 'T1005', assignedTo: 'tm-3' },
      { id: 'obj-4', name: 'Test Incident Response', description: 'Trigger detectable actions to evaluate blue team response times', priority: 'medium', status: 'pending', category: 'Impact', killChainPhase: 'Actions', mitreTechnique: 'T1499', assignedTo: 'tm-2' }
    ],
    teamMembers: [
      { id: 'tm-1', name: 'John Smith', role: 'lead', specializations: ['Active Directory', 'Red Teaming', 'Cobalt Strike'], status: 'busy', certifications: ['OSEP', 'CRTO', 'GPEN'] },
      { id: 'tm-2', name: 'Jane Doe', role: 'operator', specializations: ['Web Applications', 'Social Engineering', 'Phishing'], status: 'busy', certifications: ['OSCP', 'CEH'] },
      { id: 'tm-3', name: 'Mike Johnson', role: 'operator', specializations: ['Cloud Security', 'AWS', 'Azure'], status: 'available', certifications: ['CCSP', 'AZ500'] },
      { id: 'tm-4', name: 'Sarah Williams', role: 'reporter', specializations: ['Report Writing', 'Technical Documentation', 'Compliance'], status: 'available', certifications: ['GSLC'] }
    ],
    rulesOfEngagement: {
      scope: ['10.0.0.0/8', '192.168.1.0/24', '*.acme-corp.com'],
      excludedTargets: ['HR-PAYROLL-SRV', 'PRODUCTION-DB-01', '10.0.100.50'],
      timeWindow: { start: '09:00', end: '17:00' },
      authorization: 'AUTH-2024-RT-001',
      escalationContacts: ['ciso@acme-corp.com', '+1-555-0100'],
      approvedTechniques: ['Phishing', 'Password Attacks', 'SMB Relay', 'Kerberoasting', 'Token Impersonation'],
      prohibitedActions: ['DoS Attacks', 'Data Modification', 'Production Impact', 'Physical Access'],
      dataHandling: 'All obtained data must be encrypted and deleted within 30 days of engagement completion',
      incidentResponse: 'Blue team contact: soc@acme-corp.com. Emergency stop code: CRIMSON-HALT'
    },
    timeline: [
      { id: 'evt-1', timestamp: '2024-01-15T09:00:00Z', type: 'milestone', title: 'Operation Kickoff', description: 'Initial planning meeting held with client stakeholders', tags: ['kickoff', 'planning'], operator: 'tm-1' },
      { id: 'evt-2', timestamp: '2024-01-16T10:30:00Z', type: 'action', title: 'Reconnaissance Phase Started', description: 'OSINT gathering initiated against acme-corp.com', tags: ['recon', 'osint'], operator: 'tm-2' },
      { id: 'evt-3', timestamp: '2024-01-17T09:15:00Z', type: 'action', title: 'Phishing Campaign Launched', description: 'Spear-phishing emails sent to 45 finance department targets', tags: ['phishing', 'delivery'], operator: 'tm-2' },
      { id: 'evt-4', timestamp: '2024-01-17T14:23:00Z', type: 'finding', title: 'Initial Access Achieved', description: 'Successful compromise of workstation FINANCE-WKSTN-023 via macro-enabled attachment', tags: ['initial-access', 'success'], severity: 'high', evidence: [{ type: 'log', data: 'Beacon established from 10.0.55.23', hash: 'sha256:abc123...' }], operator: 'tm-2' },
      { id: 'evt-5', timestamp: '2024-01-18T11:45:00Z', type: 'action', title: 'Lateral Movement Initiated', description: 'SMB enumeration of adjacent systems from compromised host', tags: ['lateral-movement', 'discovery'], operator: 'tm-1' },
      { id: 'evt-6', timestamp: '2024-01-19T16:30:00Z', type: 'finding', title: 'Critical: Unpatched Exchange Server', description: 'Exchange server EXCH-01 vulnerable to ProxyLogon (CVE-2021-27065)', tags: ['vulnerability', 'critical'], severity: 'critical', evidence: [{ type: 'capture', data: 'HTTP response showing unpatched version' }], operator: 'tm-1' }
    ],
    findings: [
      {
        id: 'find-001',
        operationId: 'op-001',
        title: 'Unpatched Exchange Server Allows Remote Code Execution',
        severity: 'critical',
        category: 'Vulnerability',
        description: 'Exchange server EXCH-01.acme-corp.com is missing critical security updates and is vulnerable to ProxyLogon chain (CVE-2021-26855, CVE-2021-26857, CVE-2021-26858, CVE-2021-27065)',
        impact: 'Complete domain compromise possible. Attacker can gain SYSTEM privileges on Exchange server and use it as pivot point.',
        remediation: '1. Install Exchange cumulative update immediately\n2. Apply URL rewrite mitigation rules\n3. Review IIS logs for indicators of compromise\n4. Reset all service account credentials',
        cvssScore: 9.8,
        mitreTactics: ['Initial Access', 'Execution'],
        mitreTechniques: ['T1190', 'T1059'],
        evidence: [{ type: 'capture', data: 'X-ExchangeAsyncFrontEndHeader: 15.1.2308.012', timestamp: '2024-01-19T16:30:00Z' }],
        status: 'open',
        discoveredAt: '2024-01-19T16:30:00Z',
        discoveredBy: 'tm-1',
        host: 'EXCH-01.acme-corp.com',
        port: 443,
        cve: 'CVE-2021-27065'
      },
      {
        id: 'find-002',
        operationId: 'op-001',
        title: 'Weak Password Policy Allows Credential Stuffing',
        severity: 'high',
        category: 'Configuration',
        description: 'Password policy does not enforce complexity requirements or minimum length >8 characters. Historical breach data shows 23% of users have passwords in common wordlists.',
        impact: 'High success rate for credential stuffing attacks. Combined with lack of MFA on VPN, this poses significant risk.',
        remediation: '1. Enforce minimum 14-character password length\n2. Require uppercase, lowercase, numbers, and special characters\n3. Implement password history of 24\n4. Deploy MFA for all external-facing services',
        cvssScore: 7.5,
        mitreTactics: ['Initial Access', 'Credential Access'],
        mitreTechniques: ['T1110.004', 'T1110.003'],
        evidence: [{ type: 'config', data: 'minPwdLength=8; pwdHistoryLength=12; complexityRequirements=disabled' }],
        status: 'open',
        discoveredAt: '2024-01-18T14:15:00Z',
        discoveredBy: 'tm-1'
      },
      {
        id: 'find-003',
        operationId: 'op-001',
        title: 'LLMNR/NBT-NS Poisoning Possible on Internal Network',
        severity: 'medium',
        category: 'Network Security',
        description: 'LLMNR and NBT-NS protocols are enabled on workstations, allowing potential credential capture via name resolution poisoning.',
        impact: 'Attacker on internal network can capture NTLMv2 hashes which can be cracked offline or used in relay attacks.',
        remediation: '1. Disable LLMNR via Group Policy\n2. Disable NBT-NS via network adapter settings\n3. Enable Protected Users group\n4. Implement network segmentation',
        cvssScore: 5.5,
        mitreTactics: ['Credential Access'],
        mitreTechniques: ['T1557.001'],
        evidence: [{ type: 'pcap', data: 'Captured NBT-NS query response pair' }],
        status: 'open',
        discoveredAt: '2024-01-18T11:20:00Z',
        discoveredBy: 'tm-1'
      },
      {
        id: 'find-004',
        operationId: 'op-001',
        title: 'High Phishing Click Rate in Finance Department',
        severity: 'medium',
        category: 'Human Factors',
        description: 'During phishing simulation, 38% of targeted employees clicked the malicious link and 12% entered credentials on the fake login page.',
        impact: 'Employees susceptible to sophisticated phishing campaigns. Real attackers could achieve initial access through similar methods.',
        remediation: '1. Conduct mandatory security awareness training\n2. Implement email gateway filtering\n3. Deploy anti-phishing training platform\n4. Consider implementing DMARC, DKIM, SPF strictly',
        cvssScore: 4.0,
        mitreTactics: ['Initial Access'],
        mitreTechniques: ['T1566.001', 'T1566.002'],
        evidence: [{ type: 'log', data: 'Click rate: 38% (17/45), Submit rate: 12% (5/45)' }],
        status: 'open',
        discoveredAt: '2024-01-17T16:45:00Z',
        discoveredBy: 'tm-2'
      }
    ],
    metrics: {
      objectivesCompleted: 1,
      objectivesTotal: 4,
      hostsCompromised: 12,
      credentialsObtained: 47,
      dataExfiltrated: '2.3 GB (simulated)',
      detectionRate: 25,
      timeToFirstObjective: '2 days 5 hours',
      techniquesUsed: ['T1566.001', 'T1204.002', 'T1059.001', 'T1021.002', 'T1087.002', 'T1046'],
      totalHours: 86,
      successRate: 75
    },
    killChainProgress: [
      { phase: 'Reconnaissance', status: 'completed', progress: 100, startedAt: '2024-01-16T10:30:00Z', completedAt: '2024-01-17T09:00:00Z', findings: 2 },
      { phase: 'Weaponization', status: 'completed', progress: 100, startedAt: '2024-01-16T14:00:00Z', completedAt: '2024-01-17T08:30:00Z', findings: 0 },
      { phase: 'Delivery', status: 'completed', progress: 100, startedAt: '2024-01-17T09:15:00Z', completedAt: '2024-01-17T14:23:00Z', findings: 1 },
      { phase: 'Exploitation', status: 'completed', progress: 100, startedAt: '2024-01-17T14:30:00Z', completedAt: '2024-01-17T15:00:00Z', findings: 0 },
      { phase: 'Installation', status: 'completed', progress: 100, startedAt: '2024-01-17T15:00:00Z', completedAt: '2024-01-17T15:15:00Z', findings: 0 },
      { phase: 'Command & Control', status: 'in_progress', progress: 75, startedAt: '2024-01-17T15:15:00Z', findings: 0 },
      { phase: 'Actions on Objectives', status: 'in_progress', progress: 35, startedAt: '2024-01-18T09:00:00Z', findings: 1 }
    ],
    notes: 'Client has been notified of critical Exchange vulnerability. Blue team response time was approximately 4 hours for initial alert triage.'
  },
  {
    id: 'op-002',
    name: 'Project Ghost Protocol',
    codeName: 'GHOST-PROTO',
    client: 'TechStart Inc.',
    type: 'adversary_simulation',
    status: 'planning',
    priority: 'high',
    startDate: '2024-02-01',
    endDate: '2024-03-01',
    objectives: [
      { id: 'obj-5', name: 'Cloud Environment Assessment', description: 'Evaluate AWS security posture including IAM policies, S3 buckets, and Lambda functions', priority: 'critical', status: 'pending', category: 'Discovery', killChainPhase: 'Recon', mitreTechnique: 'T1526' },
      { id: 'obj-6', name: 'API Security Testing', description: 'Test REST API endpoints for authentication bypasses and data exposure', priority: 'high', status: 'pending', category: 'Initial Access', killChainPhase: 'Exploit', mitreTechnique: 'T1190' }
    ],
    teamMembers: [
      { id: 'tm-3', name: 'Mike Johnson', role: 'lead', specializations: ['Cloud Security', 'AWS', 'Azure'], status: 'available', certifications: ['CCSP', 'AZ500'] },
      { id: 'tm-5', name: 'Alex Chen', role: 'operator', specializations: ['API Security', 'DevOps', 'Container Security'], status: 'available', certifications: ['OSCP', 'CKA'] }
    ],
    rulesOfEngagement: {
      scope: ['*.techstart.io', 'us-east-1 AWS account'],
      excludedTargets: ['production-api.techstart.io', '*-prod-*'],
      timeWindow: { start: '10:00', end: '18:00' },
      authorization: 'AUTH-2024-AS-003',
      escalationContacts: ['security@techstart.io'],
      approvedTechniques: ['Cloud Recon', 'IAM Testing', 'API Testing', 'Container Escape'],
      prohibitedActions: ['Resource Deletion', 'Data Modification', 'DoS'],
      dataHandling: 'No PII collection. All findings sanitized before reporting.',
      incidentResponse: 'Contact: #security-incidents Slack channel'
    },
    timeline: [],
    findings: [],
    metrics: {
      objectivesCompleted: 0,
      objectivesTotal: 2,
      hostsCompromised: 0,
      credentialsObtained: 0,
      dataExfiltrated: '0 bytes',
      detectionRate: 0,
      timeToFirstObjective: 'N/A',
      techniquesUsed: [],
      totalHours: 0,
      successRate: 0
    },
    killChainProgress: [
      { phase: 'Reconnaissance', status: 'not_started', progress: 0, findings: 0 },
      { phase: 'Weaponization', status: 'not_started', progress: 0, findings: 0 },
      { phase: 'Delivery', status: 'not_started', progress: 0, findings: 0 },
      { phase: 'Exploitation', status: 'not_started', progress: 0, findings: 0 },
      { phase: 'Installation', status: 'not_started', progress: 0, findings: 0 },
      { phase: 'Command & Control', status: 'not_started', progress: 0, findings: 0 },
      { phase: 'Actions on Objectives', status: 'not_started', progress: 0, findings: 0 }
    ],
    notes: 'Focus on cloud-native attack paths. Client recently migrated legacy apps to containers.'
  },
  {
    id: 'op-003',
    name: 'Exercise Purple Horizon',
    codeName: 'PURPLE-HORIZON',
    client: 'GlobalBank Financial',
    type: 'purple_team',
    status: 'completed',
    priority: 'critical',
    startDate: '2023-11-01',
    endDate: '2023-12-15',
    objectives: [
      { id: 'obj-7', name: 'Detect TTP Emulation', description: 'Emulate APT29 TTPs and verify detection capabilities', priority: 'critical', status: 'completed', category: 'Detection', killChainPhase: 'Actions', mitreTechnique: 'T1059.001', assignedTo: 'tm-1', completedAt: '2023-11-20T16:00:00Z' },
      { id: 'obj-8', name: 'Validate Alert Response', description: 'Test SOC response procedures for emulated attacks', priority: 'high', status: 'completed', category: 'Detection', killChainPhase: 'Actions', mitreTechnique: 'T1071', assignedTo: 'tm-4', completedAt: '2023-12-10T14:00:00Z' }
    ],
    teamMembers: [
      { id: 'tm-1', name: 'John Smith', role: 'lead', specializations: ['Active Directory', 'Red Teaming', 'Cobalt Strike'], status: 'available', certifications: ['OSEP', 'CRTO', 'GPEN'] },
      { id: 'tm-4', name: 'Sarah Williams', role: 'reporter', specializations: ['Report Writing', 'Technical Documentation', 'Compliance'], status: 'available', certifications: ['GSLC'] }
    ],
    rulesOfEngagement: {
      scope: ['10.20.0.0/16', '*.globalbank.local'],
      excludedTargets: ['ATM-NETWORK', 'SWIFT-GATEWAY'],
      timeWindow: { start: '08:00', end: '20:00' },
      authorization: 'AUTH-2023-PT-007',
      escalationContacts: ['soc-manager@globalbank.local'],
      approvedTechniques: ['All defensive-focused TTPs'],
      prohibitedActions: ['Any action not pre-approved in daily standup'],
      dataHandling: 'Full retention per financial regulations',
      incidentResponse: 'Immediate notification to SOC floor'
    },
    timeline: [
      { id: 'evt-10', timestamp: '2023-11-01T08:00:00Z', type: 'milestone', title: 'Purple Team Exercise Started', description: 'Kickoff meeting with red and blue teams', tags: ['kickoff', 'purple-team'] },
      { id: 'evt-11', timestamp: '2023-11-15T10:00:00Z', type: 'detection', title: 'PowerShell Detection Triggered', description: 'Blue team detected our PowerShell emulation within SLA', tags: ['detection-success', 'powershell'] },
      { id: 'evt-12', timestamp: '2023-12-15T17:00:00Z', type: 'milestone', title: 'Exercise Completed', description: 'Final debrief and report delivery', tags: ['completion', 'report'] }
    ],
    findings: [
      {
        id: 'find-005',
        operationId: 'op-003',
        title: 'Delayed Detection of Lateral Movement',
        severity: 'medium',
        category: 'Detection Gap',
        description: 'SMB lateral movement from workstation to server took 47 minutes to trigger alert. Target SLA is 15 minutes.',
        impact: 'Real attacker would have significant time to spread across network before detection.',
        remediation: '1. Tune SMB-related detection rules\n2. Add behavioral analytics for unusual authentication patterns\n3. Implement session correlation alerts',
        cvssScore: 0,
        mitreTactics: ['Lateral Movement'],
        mitreTechniques: ['T1021.002'],
        evidence: [{ type: 'log', data: 'Alert triggered at 14:47, initial access at 14:00' }],
        status: 'remediated',
        discoveredAt: '2023-11-25T14:47:00Z',
        discoveredBy: 'tm-1'
      }
    ],
    metrics: {
      objectivesCompleted: 2,
      objectivesTotal: 2,
      hostsCompromised: 8,
      credentialsObtained: 23,
      dataExfiltrated: '0 bytes (simulated only)',
      detectionRate: 78,
      timeToFirstObjective: '5 days',
      techniquesUsed: ['T1059.001', 'T1071.001', 'T1021.002', 'T1087.002', 'T1003.001'],
      totalHours: 142,
      successRate: 95
    },
    killChainProgress: [
      { phase: 'Reconnaissance', status: 'completed', progress: 100, startedAt: '2023-11-01T08:00:00Z', completedAt: '2023-11-05T17:00:00Z', findings: 0 },
      { phase: 'Weaponization', status: 'completed', progress: 100, startedAt: '2023-11-03T09:00:00Z', completedAt: '2023-11-06T12:00:00Z', findings: 0 },
      { phase: 'Delivery', status: 'completed', progress: 100, startedAt: '2023-11-07T10:00:00Z', completedAt: '2023-11-08T14:00:00Z', findings: 0 },
      { phase: 'Exploitation', status: 'completed', progress: 100, startedAt: '2023-11-09T09:00:00Z', completedAt: '2023-11-10T16:00:00Z', findings: 0 },
      { phase: 'Installation', status: 'completed', progress: 100, startedAt: '2023-11-11T10:00:00Z', completedAt: '2023-11-12T11:00:00Z', findings: 0 },
      { phase: 'Command & Control', status: 'completed', progress: 100, startedAt: '2023-11-13T09:00:00Z', completedAt: '2023-11-20T16:00:00Z', findings: 0 },
      { phase: 'Actions on Objectives', status: 'completed', progress: 100, startedAt: '2023-11-21T09:00:00Z', completedAt: '2023-12-15T17:00:00Z', findings: 1 }
    ],
    notes: 'Successful purple team exercise. Key finding: detection coverage improved from 62% to 78% during engagement.'
  }
];

// Sample Findings Database
const FINDINGS_DATABASE: Finding[] = [
  ...SAMPLE_OPERATIONS.flatMap(op => op.findings),
  {
    id: 'find-006',
    operationId: 'op-001',
    title: 'Domain Controller Kerberos Pre-Authentication Disabled',
    severity: 'critical',
    category: 'Configuration',
    description: 'Domain controller DC-01 has "Do not require Kerberos pre-authentication" flag set on service account SVC-BACKUP.',
    impact: 'Allows offline cracking of Kerberos tickets via AS-REP Roasting attack.',
    remediation: '1. Identify accounts with pre-auth disabled\n2. Enable "Do not require Kerberos pre-authentication" for all accounts unless specifically required\n3. Monitor for AS-REP roasting attempts',
    cvssScore: 9.0,
    mitreTactics: ['Credential Access'],
    mitreTechniques: ['T1558.004'],
    evidence: [{ type: 'log', data: 'userAccountControl: 0x400100 (DONT_REQ_PREAUTH)' }],
    status: 'open',
    discoveredAt: '2024-01-20T10:15:00Z',
    discoveredBy: 'tm-1'
  },
  {
    id: 'find-007',
    operationId: 'op-001',
    title: 'Over-Privileged Service Account Found',
    severity: 'high',
    category: 'Configuration',
    description: 'Service account SVC-DEPLOY has Domain Admin membership but only requires local admin rights for its function.',
    impact: 'Compromise of this single account leads to complete domain compromise.',
    remediation: '1. Remove from Domain Admins group\n2. Assign minimum required privileges using delegation\n3. Implement managed service accounts where possible',
    cvssScore: 8.5,
    mitreTactics: ['Privilege Escalation', 'Persistence'],
    mitreTechniques: ['T1098.003', 'T1548.002'],
    evidence: [{ type: 'config', data: 'memberOf: CN=Domain Admins,CN=Users,DC=acme-corp,DC=com' }],
    status: 'open',
    discoveredAt: '2024-01-21T09:30:00Z',
    discoveredBy: 'tm-1'
  }
];

// Sample Calendar Entries
const CALENDAR_ENTRIES: CalendarEntry[] = [
  { id: 'cal-001', date: '2024-01-25', type: 'operation', title: 'Operation Crimson Storm - Weekly Sync', description: 'Weekly status meeting with Acme Corp stakeholders', operationId: 'op-001', participants: ['tm-1', 'tm-2', 'tm-3', 'tm-4'], allDay: false, startTime: '10:00', endTime: '11:00' },
  { id: 'cal-002', date: '2024-01-27', type: 'deadline', title: 'Phase 1 Report Due', description: 'Submit reconnaissance and initial access phase report', operationId: 'op-001', participants: ['tm-4'], allDay: true },
  { id: 'cal-003', date: '2024-01-29', type: 'meeting', title: 'Purple Team Planning', description: 'Plan next purple team exercise with GlobalBank', participants: ['tm-1', 'tm-4'], allDay: false, startTime: '14:00', endTime: '15:30' },
  { id: 'cal-004', date: '2024-02-01', type: 'operation', title: 'Project Ghost Protocol Kickoff', description: 'Kickoff meeting for TechStart Inc. assessment', operationId: 'op-002', participants: ['tm-3', 'tm-5'], allDay: false, startTime: '09:00', endTime: '10:00' },
  { id: 'cal-005', date: '2024-02-05', type: 'training', title: 'Cobalt Strike Advanced Training', description: 'Internal training on advanced Beacon features and BOF development', participants: ['tm-1', 'tm-2', 'tm-5'], allDay: true },
  { id: 'cal-006', date: '2024-02-10', type: 'maintenance', title: 'Tool Maintenance Window', description: 'Update Metasploit, Cobalt Strike, and Empire frameworks', participants: ['tm-1'], allDay: true }
];

// Sample Target Intelligence
const TARGET_INTELLIGENCE_DB: Record<string, TargetIntelligence> = {
  'acme-corp.com': {
    domain: 'acme-corp.com',
    ipRanges: ['203.0.113.0/24', '198.51.100.0/24'],
    technologies: ['Microsoft IIS 10.0', 'ASP.NET 4.8', 'Exchange Server 2019', 'SharePoint 2019', 'SQL Server 2019'],
    subdomains: ['mail.acme-corp.com', 'vpn.acme-corp.com', 'webmail.acme-corp.com', 'portal.acme-corp.com', 'api.acme-corp.com', 'dev.acme-corp.com', 'staging.acme-corp.com'],
    emailFormat: '{first}.{last}@acme-corp.com',
    employees: [
      { name: 'Robert Chen', title: 'CTO', department: 'Executive', linkedin: 'linkedin.com/in/robertchen' },
      { name: 'Lisa Martinez', title: 'CISO', department: 'Information Security', linkedin: 'linkedin.com/in/lisamartinez' },
      { name: 'David Wilson', title: 'IT Director', department: 'IT Operations' },
      { name: 'Jennifer Lee', title: 'Finance Manager', department: 'Finance' }
    ],
    cloudProviders: [
      { provider: 'AWS', services: ['EC2', 'S3', 'RDS', 'Lambda'], region: 'us-east-1' },
      { provider: 'Azure', services: ['Virtual Machines', 'Azure AD', 'Office 365'], region: 'East US' }
    ],
    socialMedia: [
      { platform: 'LinkedIn', url: 'linkedin.com/company/acme-corp', followers: 2500 },
      { platform: 'Twitter', url: '@acmecorptech', followers: 8500 }
    ],
    vulnerabilities: [
      { cve: 'CVE-2021-27065', severity: 'Critical', service: 'Exchange Server', cvss: 9.8 },
      { cve: 'CVE-2023-21768', severity: 'High', service: 'Windows CLFS', cvss: 7.8 },
      { cve: 'CVE-2022-26923', severity: 'High', service: 'Active Directory Certificate Services', cvss: 8.1 }
    ],
    threatLevel: 'high',
    lastUpdated: '2024-01-19T16:30:00Z'
  },
  'techstart.io': {
    domain: 'techstart.io',
    ipRanges: ['192.0.2.0/24'],
    technologies: ['nginx 1.24', 'React', 'Node.js 20', 'PostgreSQL 15', 'Redis 7', 'Docker', 'Kubernetes'],
    subdomains: ['api.techstart.io', 'app.techstart.io', 'admin.techstart.io', 'cdn.techstart.io', 'staging.techstart.io'],
    emailFormat: '{first}@techstart.io',
    employees: [
      { name: 'Sarah Kim', title: 'CEO', department: 'Executive' },
      { name: 'Marcus Thompson', title: 'VP Engineering', department: 'Engineering' },
      { name: 'Emily Rodriguez', title: 'DevOps Lead', department: 'Infrastructure' }
    ],
    cloudProviders: [
      { provider: 'AWS', services: ['EKS', 'RDS', 'Elasticache', 'S3', 'CloudFront'], region: 'us-west-2' }
    ],
    socialMedia: [
      { platform: 'Twitter', url: '@techstartio', followers: 12000 },
      { platform: 'GitHub', url: 'github.com/techstart', followers: 3500 }
    ],
    vulnerabilities: [],
    threatLevel: 'medium',
    lastUpdated: '2024-01-28T10:00:00Z'
  }
};

// Sample Phishing Campaigns
const PHISHING_CAMPAIGNS: PhishingCampaign[] = [
  {
    id: 'phish-001',
    operationId: 'op-001',
    name: 'Finance Department - Password Reset',
    template: 'Password Reset Notification',
    targetList: [
      { department: 'Finance', count: 45, riskLevel: 'high' }
    ],
    scheduledSend: '2024-01-17T09:00:00Z',
    status: 'completed',
    results: {
      sent: 45,
      delivered: 43,
      opened: 17,
      clicked: 12,
      submitted: 5,
      reported: 3,
      openRate: 39.5,
      clickRate: 27.9,
      submitRate: 11.6,
      reportRate: 17.6
    }
  },
  {
    id: 'phish-002',
    operationId: 'op-001',
    name: 'IT Staff - Software Update',
    template: 'Critical Software Update Required',
    targetList: [
      { department: 'IT', count: 25, riskLevel: 'high' },
      { department: 'Engineering', count: 60, riskLevel: 'medium' }
    ],
    scheduledSend: '2024-01-25T09:00:00Z',
    status: 'scheduled'
  }
];

// ============================================================================
// Helper Functions
// ============================================================================

function generateId(prefix: string): string {
  return `${prefix}-${Date.now().toString(36)}-${Math.random().toString(36).substring(2, 11)}`;
}

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization'
    }
  });
}

function errorResponse(message: string, status = 400): Response {
  return jsonResponse({ error: message }, status);
}

// ============================================================================
// In-Memory Storage
// ============================================================================

let operations = [...SAMPLE_OPERATIONS];
let findings = [...FINDINGS_DATABASE];
let calendarEntries = [...CALENDAR_ENTRIES];
let phishingCampaigns = [...PHISHING_CAMPAIGNS];
let currentROE: ROE | null = null;

// ============================================================================
// HTTP Server
// ============================================================================

const server = serve({
  port: PORT,

  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const path = url.pathname;
    const method = req.method;

    console.log(`[${new Date().toISOString()}] ${method} ${path}`);

    // CORS preflight
    if (method === 'OPTIONS') {
      return new Response(null, { status: 204 });
    }

    try {
      // ============================================================
      // GET / - Service Info
      // ============================================================
      if (path === '/' && method === 'GET') {
        return jsonResponse({
          service: 'SECURITI Red Team Operations Center',
          version: '1.0.0',
          port: PORT,
          description: 'Comprehensive red team operations and attack simulation platform',
          endpoints: {
            health: '/api/health',
            operations: '/api/operations',
            phases: '/api/phases',
            tactics: '/api/tactics',
            techniques: '/api/techniques',
            execute: '/api/execute/*',
            tools: '/api/tools/arsenal',
            reports: '/api/report/*',
            calendars: '/api/calendars',
            roe: '/api/rules-of-engagement',
            team: '/api/team/*',
            intelligence: '/api/intelligence/*',
            phishing: '/api/mock-phishing'
          },
          statistics: {
            activeOperations: operations.filter(o => o.status === 'active').length,
            totalFindings: findings.length,
            toolsAvailable: TOOLS_ARSENAL.length,
            mitreTechniques: Object.values(MITRE_TECHNIQUES).flat().length
          },
          uptime: process.uptime(),
          timestamp: new Date().toISOString()
        });
      }

      // ============================================================
      // GET /api/health - Health Check
      // ============================================================
      if (path === '/api/health' && method === 'GET') {
        return jsonResponse({
          status: 'healthy',
          service: 'red-team-ops',
          version: '1.0.0',
          port: PORT,
          checks: {
            database: 'connected (in-memory)',
            mitreDb: `loaded (${Object.values(MITRE_TECHNIQUES).flat().length} techniques)`,
            toolsArsenal: `loaded (${TOOLS_ARSENAL.length} tools)`,
            operations: `loaded (${operations.length} operations)`
          },
          uptime: process.uptime(),
          timestamp: new Date().toISOString()
        });
      }

      // ============================================================
      // Operations Endpoints
      // ============================================================

      // GET /api/operations - List all operations
      if (path === '/api/operations' && method === 'GET') {
        const status = url.searchParams.get('status');
        let filteredOps = operations;
        
        if (status) {
          filteredOps = operations.filter(o => o.status === status);
        }

        return jsonResponse({
          success: true,
          count: filteredOps.length,
          operations: filteredOps.map(op => ({
            id: op.id,
            name: op.name,
            codeName: op.codeName,
            client: op.client,
            type: op.type,
            status: op.status,
            priority: op.priority,
            startDate: op.startDate,
            endDate: op.endDate,
            objectiveProgress: `${op.metrics.objectivesCompleted}/${op.metrics.objectivesTotal}`,
            findingsCount: op.findings.length,
            teamSize: op.teamMembers.length,
            detectionRate: op.metrics.detectionRate
          }))
        });
      }

      // POST /api/operations/create - Create new operation
      if (path === '/api/operations/create' && method === 'POST') {
        const body = await req.json();
        
        const newOp: Operation = {
          id: generateId('op'),
          name: body.name || 'New Operation',
          codeName: body.codeName || generateId('OPS').toUpperCase(),
          client: body.client || 'Unknown',
          type: body.type || 'red_team',
          status: 'planning',
          priority: body.priority || 'medium',
          startDate: body.startDate || new Date().toISOString().split('T')[0],
          endDate: body.endDate || '',
          objectives: body.objectives || [],
          teamMembers: body.teamMembers || [],
          rulesOfEngagement: body.rulesOfEngagement || {
            scope: [],
            excludedTargets: [],
            timeWindow: { start: '09:00', end: '17:00' },
            authorization: '',
            escalationContacts: [],
            approvedTechniques: [],
            prohibitedActions: [],
            dataHandling: '',
            incidentResponse: ''
          },
          timeline: [],
          findings: [],
          metrics: {
            objectivesCompleted: 0,
            objectivesTotal: body.objectives?.length || 0,
            hostsCompromised: 0,
            credentialsObtained: 0,
            dataExfiltrated: '0 bytes',
            detectionRate: 0,
            timeToFirstObjective: 'N/A',
            techniquesUsed: [],
            totalHours: 0,
            successRate: 0
          },
          killChainProgress: ATTACK_PHASES.map(phase => ({
            phase: phase.name,
            status: 'not_started' as const,
            progress: 0,
            findings: 0
          })),
          notes: body.notes || ''
        };

        operations.push(newOp);

        return jsonResponse({
          success: true,
          message: 'Operation created successfully',
          operation: newOp
        }, 201);
      }

      // GET /api/operations/:id - Get operation details
      if (path.match(/^\/api\/operations\/[^/]+$/) && method === 'GET') {
        const opId = path.split('/').pop();
        const operation = operations.find(o => o.id === opId);

        if (!operation) {
          return errorResponse('Operation not found', 404);
        }

        return jsonResponse({ success: true, operation });
      }

      // PUT /api/operations/:id - Update operation
      if (path.match(/^\/api\/operations\/[^/]+$/) && method === 'PUT') {
        const opId = path.split('/').pop();
        const opIndex = operations.findIndex(o => o.id === opId);

        if (opIndex === -1) {
          return errorResponse('Operation not found', 404);
        }

        const body = await req.json();
        operations[opIndex] = { ...operations[opIndex], ...body, id: opId };

        return jsonResponse({
          success: true,
          message: 'Operation updated successfully',
          operation: operations[opIndex]
        });
      }

      // DELETE /api/operations/:id - Delete operation
      if (path.match(/^\/api\/operations\/[^/]+$/) && method === 'DELETE') {
        const opId = path.split('/').pop();
        const opIndex = operations.findIndex(o => o.id === opId);

        if (opIndex === -1) {
          return errorResponse('Operation not found', 404);
        }

        operations.splice(opIndex, 1);

        return jsonResponse({
          success: true,
          message: 'Operation deleted successfully'
        });
      }

      // POST /api/operations/:id/start - Start operation
      if (path.match(/\/api\/operations\/[^/]+\/start/) && method === 'POST') {
        const opId = path.split('/')[3];
        const operation = operations.find(o => o.id === opId);

        if (!operation) {
          return errorResponse('Operation not found', 404);
        }

        if (operation.status !== 'planning' && operation.status !== 'paused') {
          return errorResponse(`Cannot start operation in ${operation.status} state`, 400);
        }

        operation.status = 'active';
        operation.timeline.push({
          id: generateId('evt'),
          timestamp: new Date().toISOString(),
          type: 'milestone',
          title: 'Operation Started',
          description: `${operation.name} has been activated`,
          tags: ['started', 'active']
        });

        return jsonResponse({
          success: true,
          message: 'Operation started successfully',
          operation
        });
      }

      // POST /api/operations/:id/pause - Pause operation
      if (path.match(/\/api\/operations\/[^/]+\/pause/) && method === 'POST') {
        const opId = path.split('/')[3];
        const operation = operations.find(o => o.id === opId);

        if (!operation) {
          return errorResponse('Operation not found', 404);
        }

        if (operation.status !== 'active') {
          return errorResponse(`Cannot pause operation in ${operation.status} state`, 400);
        }

        operation.status = 'paused';
        operation.timeline.push({
          id: generateId('evt'),
          timestamp: new Date().toISOString(),
          type: 'milestone',
          title: 'Operation Paused',
          description: `${operation.name} has been paused`,
          tags: ['paused']
        });

        return jsonResponse({
          success: true,
          message: 'Operation paused successfully',
          operation
        });
      }

      // POST /api/operations/:id/complete - Complete operation
      if (path.match(/\/api\/operations\/[^/]+\/complete/) && method === 'POST') {
        const opId = path.split('/')[3];
        const operation = operations.find(o => o.id === opId);

        if (!operation) {
          return errorResponse('Operation not found', 404);
        }

        if (operation.status !== 'active' && operation.status !== 'paused') {
          return errorResponse(`Cannot complete operation in ${operation.status} state`, 400);
        }

        operation.status = 'completed';
        operation.endDate = new Date().toISOString().split('T')[0];
        operation.timeline.push({
          id: generateId('evt'),
          timestamp: new Date().toISOString(),
          type: 'milestone',
          title: 'Operation Completed',
          description: `${operation.name} has been marked as completed`,
          tags: ['completed']
        });

        return jsonResponse({
          success: true,
          message: 'Operation completed successfully',
          operation
        });
      }

      // ============================================================
      // GET /api/phases - Attack Phases (Kill Chain)
      // ============================================================
      if (path === '/api/phases' && method === 'GET') {
        return jsonResponse({
          success: true,
          phases: ATTACK_PHASES,
          summary: {
            total: ATTACK_PHASES.length,
            description: 'Lockheed Martin Cyber Kill Chain phases'
          }
        });
      }

      // ============================================================
      // GET /api/tactics - MITRE ATT&CK Tactics
      // ============================================================
      if (path === '/api/tactics' && method === 'GET') {
        return jsonResponse({
          success: true,
          tactics: MITRE_TACTICS,
          summary: {
            total: MITRE_TACTICS.length,
            description: 'MITRE ATT&CK Enterprise Tactics'
          }
        });
      }

      // ============================================================
      // GET /api/techniques - Techniques by Tactic
      // ============================================================
      if (path === '/api/techniques' && method === 'GET') {
        const tacticId = url.searchParams.get('tactic');
        
        if (tacticId) {
          const techniques = MITRE_TECHNIQUES[tacticId] || [];
          return jsonResponse({
            success: true,
            tactic: tacticId,
            techniques,
            count: techniques.length
          });
        }

        return jsonResponse({
          success: true,
          techniques: MITRE_TECHNIQUES,
          totalCount: Object.values(MITRE_TECHNIQUES).flat().length
        });
      }

      // ============================================================
      // Execution Endpoints
      // ============================================================

      // POST /api/execute/recon - Run reconnaissance
      if (path === '/api/execute/recon' && method === 'POST') {
        const body = await req.json();
        const target = body.target || 'example.com';
        const reconType = body.type || 'passive';

        return jsonResponse({
          success: true,
          executionId: generateId('exec'),
          type: 'reconnaissance',
          target,
          reconType,
          status: 'completed',
          results: {
            dnsRecords: [
              { type: 'A', value: `203.0.113.${Math.floor(Math.random() * 255)}` },
              { type: 'AAAA', value: '2001:db8::1' },
              { type: 'MX', value: `mail.${target}` },
              { type: 'NS', value: `ns1.${target}` }
            ],
            subdomains: [`www.${target}`, `mail.${target}`, `vpn.${target}`, `portal.${target}`, `api.${target}`],
            technologies: ['nginx', 'PHP 8.1', 'MySQL 8.0', 'WordPress 6.4'],
            whois: {
              registrar: 'GoDaddy LLC',
              created: '2019-05-15',
              expires: '2025-05-15',
              registrantOrg: target.toUpperCase() + ' INC'
            },
            ports: [22, 80, 443, 3306, 8080],
            certificates: {
              issuer: "Let's Encrypt",
              validUntil: '2024-04-15',
              san: [target, `www.${target}`]
            },
            recommendations: [
              'Consider active reconnaissance for deeper insight',
              'Target identified web technologies may have known CVEs',
              'Certificate expiration should be monitored'
            ]
          },
          duration: `${Math.floor(Math.random() * 300) + 60}s`,
          timestamp: new Date().toISOString()
        });
      }

      // POST /api/execute/scan - Run vulnerability scan
      if (path === '/api/execute/scan' && method === 'POST') {
        const body = await req.json();
        const target = body.target || '192.168.1.0/24';
        const scanType = body.scanType || 'comprehensive';

        const vulnCount = Math.floor(Math.random() * 20) + 5;
        const vulns = Array.from({ length: vulnCount }, (_, i) => ({
          id: `vuln-${i + 1}`,
          host: `10.0.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`,
          port: [21, 22, 23, 25, 53, 80, 135, 139, 443, 445, 1433, 3306, 3389, 8080][Math.floor(Math.random() * 14)],
          severity: ['critical', 'high', 'medium', 'low', 'info'][Math.floor(Math.random() * 5)],
          plugin: `CVE-${2020 + Math.floor(Math.random() * 5)}-${Math.floor(Math.random() * 99999).toString().padStart(5, '0')}`,
          name: [
            'Remote Code Execution Vulnerability',
            'SQL Injection',
            'Cross-Site Scripting (XSS)',
            'Information Disclosure',
            'Authentication Bypass',
            'Directory Traversal',
            'Default Credentials',
            'SSL/TLS Weak Configuration',
            'Outdated Software Version',
            'Missing Security Headers'
          ][Math.floor(Math.random() * 10)],
          cvss: parseFloat((Math.random() * 10).toFixed(1))
        }));

        return jsonResponse({
          success: true,
          executionId: generateId('exec'),
          type: 'vulnerability-scan',
          target,
          scanType,
          status: 'completed',
          statistics: {
            totalHostsScanned: Math.floor(Math.random() * 50) + 10,
            hostsWithVulns: Math.floor(Math.random() * 30) + 5,
            totalVulnerabilities: vulnCount,
            severityBreakdown: {
              critical: vulns.filter(v => v.severity === 'critical').length,
              high: vulns.filter(v => v.severity === 'high').length,
              medium: vulns.filter(v => v.severity === 'medium').length,
              low: vulns.filter(v => v.severity === 'low').length,
              info: vulns.filter(v => v.severity === 'info').length
            }
          },
          vulnerabilities: vulns.sort((a, b) => {
            const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
            return order[a.severity] - order[b.severity];
          }),
          duration: `${Math.floor(Math.random() * 1800) + 300}s`,
          timestamp: new Date().toISOString()
        });
      }

      // POST /api/execute/exploit - Run exploit
      if (path === '/api/execute/exploit' && method === 'POST') {
        const body = await req.json();
        const target = body.target || '10.0.1.100';
        const exploit = body.exploit || 'CVE-2021-44228';

        const successChance = Math.random();
        const successful = successChance > 0.3;

        return jsonResponse({
          success: true,
          executionId: generateId('exec'),
          type: 'exploitation',
          target,
          exploit,
          status: successful ? 'success' : 'failed',
          result: {
            successful,
            payload: body.payload || 'reverse_shell',
            technique: ['T1190', 'T1203', 'T1068'][Math.floor(Math.random() * 3)],
            access: successful ? {
              type: ['shell', 'meterpreter', 'beacon'][Math.floor(Math.random() * 3)],
              user: successful ? 'NT AUTHORITY\\SYSTEM' : null,
              hostname: successful ? 'WORKSTATION-' + Math.floor(Math.random() * 999) : null,
              ip: target
            } : null,
            evidence: successful ? [{
              type: 'screenshot',
              data: 'Screenshot captured at ' + new Date().toISOString(),
              hash: 'sha256:' + Math.random().toString(36).substring(7)
            }] : []
          },
          output: successful
            ? `[+] Connected to ${target}\n[+] Sending payload...\n[+] Payload delivered successfully\n[+] Establishing session...`
            : `[-] Connection to ${target}:4444 failed\n[-] Target may be patched or protected\n[!] Try alternative vector`,
          duration: `${Math.floor(Math.random() * 60) + 5}s`,
          timestamp: new Date().toISOString()
        });
      }

      // POST /api/execute/post-exploit - Post-exploitation actions
      if (path === '/api/execute/post-exploit' && method === 'POST') {
        const body = await req.json();
        const sessionId = body.sessionId || 'session-abc123';
        const action = body.action || 'enumerate';

        const actions: Record<string, object> = {
          enumerate: {
            systemInfo: {
              hostname: `WORKSTATION-${Math.floor(Math.random() * 999)}`,
              os: 'Windows 10 Pro 22H2',
              arch: 'AMD64',
              domain: 'ACME-CORP',
              currentUser: 'NT AUTHORITY\\SYSTEM',
              ip: `10.0.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`
            },
            users: Array.from({ length: Math.floor(Math.random() * 10) + 5 }, (_, i) => ({
              username: `user${i + 1}`,
              fullName: `User ${i + 1}`,
              isAdmin: i < 3,
              lastLogon: new Date(Date.now() - Math.random() * 86400000 * 30).toISOString()
            })),
            networkInterfaces: [
              { name: 'Ethernet0', ip: '10.0.55.23', mac: '00:0c:29:xx:xx:xx' },
              { name: 'WiFi', ip: '192.168.1.105', mac: '00:0c:29:yy:yy:yy' }
            ],
            shares: ['ADMIN$', 'C$', 'IPC$', 'Users', 'Public'],
            processes: Array.from({ length: Math.floor(Math.random() * 20) + 10 }, (_, i) => ({
              pid: Math.floor(Math.random() * 10000) + 100,
              name: ['explorer.exe', 'chrome.exe', 'winlogon.exe', 'svchost.exe', 'powershell.exe'][i % 5],
              cpu: (Math.random() * 10).toFixed(1),
              memory: Math.floor(Math.random() * 500) + 10
            }))
          },
          'credential-harvest': {
            credentials: Array.from({ length: Math.floor(Math.random() * 5) + 1 }, (_, i) => ({
              type: ['NTLM hash', 'Plaintext password', 'Kerberos ticket', 'DPAPI master key'][i % 4],
              account: `ACME-CORP\\user${i + 1}`,
              value: i === 1 ? 'P@ssw0rd123!' : Math.random().toString(36).substring(2, 18) + ':' + Math.random().toString(16).substring(2, 34),
              source: ['LSASS', 'Registry', 'SAM database', 'Browser cache'][i % 4]
            })),
            totalCredentials: Math.floor(Math.random() * 20) + 5
          },
          'lateral-move': {
            targets: Array.from({ length: Math.floor(Math.random() * 10) + 3 }, (_, i) => ({
              hostname: `SRV-${String(i + 1).padStart(2, '0')}`,
              ip: `10.0.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`,
              accessible: Math.random() > 0.3,
              method: ['SMB', 'WinRM', 'PSExec', 'WMI'][Math.floor(Math.random() * 4)]
            })),
            recommendedPath: 'WORKSTATION-023 -> SRV-01 -> DC-01'
          },
          persistence: {
            methods: [
              { name: 'Scheduled Task', status: 'deployed', location: '\\\\Microsoft\\Windows\\Update' },
              { name: 'Registry Run Key', status: 'deployed', location: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' },
              { name: 'Service Creation', status: 'available', location: '' }
            ],
            backdoorConfig: {
              beaconInterval: '60s',
              jitter: '15%',
              callbackHost: 'c2.attacker.com',
              callbackPort: 443,
              protocol: 'HTTPS'
            }
          }
        };

        return jsonResponse({
          success: true,
          executionId: generateId('exec'),
          type: 'post-exploitation',
          sessionId,
          action,
          status: 'completed',
          result: actions[action] || actions.enumerate,
          timestamp: new Date().toISOString()
        });
      }

      // ============================================================
      // GET /api/tools/arsenal - Red Team Tools Inventory
      // ============================================================
      if (path === '/api/tools/arsenal' && method === 'GET') {
        const category = url.searchParams.get('category');
        let tools = TOOLS_ARSENAL;

        if (category) {
          tools = tools.filter(t => t.category.toLowerCase() === category.toLowerCase());
        }

        return jsonResponse({
          success: true,
          tools,
          categories: [...new Set(TOOLS_ARSENAL.map(t => t.category))],
          summary: {
            total: tools.length,
            available: tools.filter(t => t.status === 'available').length,
            inUse: tools.filter(t => t.status === 'in_use').length,
            maintenance: tools.filter(t => t.status === 'maintenance').length
          }
        });
      }

      // ============================================================
      // GET /api/report/findings - All Findings
      // ============================================================
      if (path === '/api/report/findings' && method === 'GET') {
        const severity = url.searchParams.get('severity');
        const status = url.searchParams.get('status');
        const operationId = url.searchParams.get('operationId');

        let filteredFindings = [...findings];

        if (severity) {
          filteredFindings = filteredFindings.filter(f => f.severity === severity);
        }
        if (status) {
          filteredFindings = filteredFindings.filter(f => f.status === status);
        }
        if (operationId) {
          filteredFindings = filteredFindings.filter(f => f.operationId === operationId);
        }

        return jsonResponse({
          success: true,
          count: filteredFindings.length,
          findings: filteredFindings,
          summary: {
            bySeverity: {
              critical: findings.filter(f => f.severity === 'critical').length,
              high: findings.filter(f => f.severity === 'high').length,
              medium: findings.filter(f => f.severity === 'medium').length,
              low: findings.filter(f => f.severity === 'low').length,
              info: findings.filter(f => f.severity === 'info').length
            },
            byStatus: {
              open: findings.filter(f => f.status === 'open').length,
              acknowledged: findings.filter(f => f.status === 'acknowledged').length,
              remediated: findings.filter(f => f.status === 'remediated').length,
              accepted_risk: findings.filter(f => f.status === 'accepted_risk').length,
              false_positive: findings.filter(f => f.status === 'false_positive').length
            },
            avgCvss: findings.filter(f => f.cvssScore).reduce((sum, f) => sum + (f.cvssScore || 0), 0) / findings.filter(f => f.cvssScore).length || 0
          }
        });
      }

      // POST /api/report/generate - Generate Report
      if (path === '/api/report/generate' && method === 'POST') {
        const body = await req.json();
        const operationId = body.operationId;

        let operation;
        let opFindings;

        if (operationId) {
          operation = operations.find(o => o.id === operationId);
          opFindings = findings.filter(f => f.operationId === operationId);
        } else {
          operation = operations[0]; // Default to first operation
          opFindings = findings;
        }

        if (!operation) {
          return errorResponse('Operation not found', 404);
        }

        const report = {
          id: generateId('report'),
          generatedAt: new Date().toISOString(),
          type: body.reportType || 'executive',
          operation: {
            id: operation.id,
            name: operation.name,
            client: operation.client,
            type: operation.type,
            status: operation.status,
            period: { start: operation.startDate, end: operation.endDate || new Date().toISOString().split('T')[0] }
          },
          executiveSummary: `
RED TEAM ENGAGEMENT REPORT
============================
Client: ${operation.client}
Operation: ${operation.name}
Period: ${operation.startDate} - ${operation.endDate || 'Present'}
Status: ${operation.status.toUpperCase()}

EXECUTIVE SUMMARY
-----------------
This report documents the findings and outcomes of the red team engagement conducted against ${operation.client}.
The engagement demonstrated ${operation.metrics.successRate}% success rate in achieving defined objectives.

KEY METRICS
-----------
• Total Objectives: ${operation.metrics.objectivesTotal}
• Objectives Completed: ${operation.metrics.objectivesCompleted}
• Hosts Accessed: ${operation.metrics.hostsCompromised}
• Credentials Obtained: ${operation.metrics.credentialsObtained}
• Detection Rate: ${operation.metrics.detectionRate}%
• Time to First Objective: ${operation.metrics.timeToFirstObjective}

OVERALL RISK ASSESSMENT: ${operation.findings.some(f => f.severity === 'critical') ? 'HIGH' : operation.findings.some(f => f.severity === 'high') ? 'MEDIUM' : 'LOW'}
`.trim(),

          keyFindings: opFindings.sort((a, b) => {
            const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
            return order[a.severity] - order[b.severity];
          }).slice(0, 10),

          recommendations: [
            'Implement enhanced endpoint detection and response (EDR) solution with behavioral analysis',
            'Strengthen password policies and enforce multi-factor authentication for all users',
            'Improve network segmentation to limit lateral movement between network zones',
            'Deploy deception technology for early detection of unauthorized access attempts',
            'Conduct regular security awareness training with phishing simulations',
            'Implement privileged access management (PAM) for administrative accounts',
            'Enhance logging and establish centralized SIEM with correlation rules',
            'Review and harden Active Directory configuration following CIS benchmarks',
            'Establish regular vulnerability management program with prioritized patching',
            'Create and test incident response playbooks for common attack scenarios'
          ],

          killChainAnalysis: operation.killChainProgress.map(phase => ({
            phase: phase.phase,
            status: phase.status,
            progress: `${phase.progress}%`,
            findings: phase.findings
          })),

          techniquesUsed: operation.metrics.techniquesUsed.map(t => {
            const parts = t.split('.');
            const techId = parts[0];
            const tactic = MITRE_TECHNIQUES[Object.keys(MITRE_TECHNIQUES).find(key => 
              MITRE_TECHNIQUES[key].some(tech => tech.id === techId)
            ) || ''];
            const technique = tactic?.find(t => t.id === techId);
            return {
              id: techId,
              name: technique?.name || 'Unknown',
              tactic: Object.keys(MITRE_TECHNIQUES).find(key =>
                MITRE_TECHNIQUES[key].some(t => t.id === techId)
              ) || 'Unknown'
            };
          }),

          metrics: operation.metrics,

          appendix: {
            toolsUsed: TOOLS_ARSENAL.slice(0, 5).map(t => t.name),
            teamMembers: operation.teamMembers.map(m => ({ name: m.name, role: m.role })),
            methodology: 'MITRE ATT&CK Framework aligned with Lockheed Martin Cyber Kill Chain'
          }
        };

        return jsonResponse({
          success: true,
          message: 'Report generated successfully',
          report
        });
      }

      // ============================================================
      // GET /api/calendars - Operation Calendars
      // ============================================================
      if (path === '/api/calendars' && method === 'GET') {
        const month = url.searchParams.get('month'); // Format: YYYY-MM
        const operationId = url.searchParams.get('operationId');

        let entries = [...calendarEntries];

        if (month) {
          entries = entries.filter(e => e.date.startsWith(month));
        }
        if (operationId) {
          entries = entries.filter(e => e.operationId === operationId);
        }

        return jsonResponse({
          success: true,
          entries,
          count: entries.length,
          upcoming: entries.filter(e => new Date(e.date) >= new Date()).sort((a, b) => a.date.localeCompare(b.date)).slice(0, 5)
        });
      }

      // ============================================================
      // POST /api/rules-of-engagement - Set ROE
      // ============================================================
      if (path === '/api/rules-of-engagement' && method === 'POST') {
        const body = await req.json();

        currentROE = {
          scope: body.scope || [],
          excludedTargets: body.excludedTargets || [],
          timeWindow: body.timeWindow || { start: '09:00', end: '17:00' },
          authorization: body.authorization || '',
          escalationContacts: body.escalationContacts || [],
          approvedTechniques: body.approvedTechniques || [],
          prohibitedActions: body.prohibitedActions || [],
          dataHandling: body.dataHandling || '',
          incidentResponse: body.incidentResponse || ''
        };

        return jsonResponse({
          success: true,
          message: 'Rules of Engagement updated successfully',
          roe: currentROE
        });
      }

      // GET /api/rules-of-engagement - Get current ROE
      if (path === '/api/rules-of-engagement' && method === 'GET') {
        return jsonResponse({
          success: true,
          roe: currentROE || {
            message: 'No Rules of Engagement configured. Set ROE before starting operations.'
          }
        });
      }

      // ============================================================
      // GET /api/team/members - Team Member Management
      // ============================================================
      if (path === '/api/team/members' && method === 'GET') {
        // Aggregate unique members from all operations
        const allMembers = new Map<string, TeamMember>();
        operations.forEach(op => {
          op.teamMembers.forEach(member => {
            allMembers.set(member.id, member);
          });
        });

        return jsonResponse({
          success: true,
          members: Array.from(allMembers.values()),
          summary: {
            total: allMembers.size,
            available: Array.from(allMembers.values()).filter(m => m.status === 'available').length,
            busy: Array.from(allMembers.values()).filter(m => m.status === 'busy').length,
            offDuty: Array.from(allMembers.values()).filter(m => m.status === 'off_duty').length
          }
        });
      }

      // ============================================================
      // GET /api/intelligence/target - Target Intelligence
      // ============================================================
      if (path === '/api/intelligence/target' && method === 'GET') {
        const domain = url.searchParams.get('domain');

        if (domain) {
          const intel = TARGET_INTELLIGENCE_DB[domain.toLowerCase()];
          
          if (!intel) {
            // Generate basic intel for unknown domains
            return jsonResponse({
              success: true,
              target: domain,
              intelligence: {
                domain,
                ipRanges: [],
                technologies: [],
                subdomains: [],
                emailFormat: 'unknown',
                employees: [],
                cloudProviders: [],
                socialMedia: [],
                vulnerabilities: [],
                threatLevel: 'unknown',
                lastUpdated: new Date().toISOString(),
                note: 'Run full reconnaissance to gather detailed intelligence'
              }
            });
          }

          return jsonResponse({
            success: true,
            target: domain,
            intelligence: intel
          });
        }

        return jsonResponse({
          success: true,
          targets: Object.keys(TARGET_INTELLIGENCE_DB),
          count: Object.keys(TARGET_INTELLIGENCE_DB).length
        });
      }

      // ============================================================
      // POST /api/mock-phishing - Send Test Phishing
      // ============================================================
      if (path === '/api/mock-phishing' && method === 'POST') {
        const body = await req.json();

        const campaign: PhishingCampaign = {
          id: generateId('phish'),
          operationId: body.operationId || 'op-001',
          name: body.campaignName || 'Test Phishing Campaign',
          template: body.template || 'Password Reset',
          targetList: body.targetList || [{ department: 'General', count: 10, riskLevel: 'medium' }],
          scheduledSend: body.scheduledSend || new Date(Date.now() + 3600000).toISOString(),
          status: body.sendImmediately ? 'sending' : 'scheduled'
        };

        // If sendImmediately, simulate immediate results
        if (body.sendImmediately) {
          const totalTargets = campaign.targetList.reduce((sum, g) => sum + g.count, 0);
          const opened = Math.floor(totalTargets * (Math.random() * 0.4 + 0.2));
          const clicked = Math.floor(opened * (Math.random() * 0.5 + 0.2));
          const submitted = Math.floor(clicked * (Math.random() * 0.4 + 0.1));
          const reported = Math.floor(opened * (Math.random() * 0.25));

          campaign.status = 'completed';
          campaign.results = {
            sent: totalTargets,
            delivered: Math.floor(totalTargets * 0.97),
            opened,
            clicked,
            submitted,
            reported,
            openRate: parseFloat(((opened / totalTargets) * 100).toFixed(1)),
            clickRate: parseFloat(((clicked / totalTargets) * 100).toFixed(1)),
            submitRate: parseFloat(((submitted / totalTargets) * 100).toFixed(1)),
            reportRate: parseFloat(((reported / opened) * 100).toFixed(1))
          };
        }

        phishingCampaigns.push(campaign);

        return jsonResponse({
          success: true,
          message: body.sendImmediately ? 'Phishing campaign executed and completed' : 'Phishing campaign scheduled',
          campaign
        }, 201);
      }

      // GET /api/mock-phishing - List phishing campaigns
      if (path === '/api/mock-phishing' && method === 'GET') {
        return jsonResponse({
          success: true,
          campaigns: phishingCampaigns,
          count: phishingCampaigns.length,
          summary: {
            totalSent: phishingCampaigns.reduce((sum, c) => sum + (c.results?.sent || 0), 0),
            totalOpened: phishingCampaigns.reduce((sum, c) => sum + (c.results?.opened || 0), 0),
            totalClicked: phishingCampaigns.reduce((sum, c) => sum + (c.results?.clicked || 0), 0),
            totalSubmitted: phishingCampaigns.reduce((sum, c) => sum + (c.results?.submitted || 0), 0),
            averageOpenRate: parseFloat((phishingCampaigns
              .filter(c => c.results)
              .reduce((sum, c) => sum + (c.results?.openRate || 0), 0) / 
              phishingCampaigns.filter(c => c.results).length || 0).toFixed(1))
          }
        });
      }

      // Default 404
      return jsonResponse({
        error: 'Endpoint not found',
        availableEndpoints: [
          'GET /',
          'GET /api/health',
          'GET /api/operations',
          'POST /api/operations/create',
          'GET /api/operations/:id',
          'PUT /api/operations/:id',
          'DELETE /api/operations/:id',
          'POST /api/operations/:id/start',
          'POST /api/operations/:id/pause',
          'POST /api/operations/:id/complete',
          'GET /api/phases',
          'GET /api/tactics',
          'GET /api/techniques',
          'POST /api/execute/recon',
          'POST /api/execute/scan',
          'POST /api/execute/exploit',
          'POST /api/execute/post-exploit',
          'GET /api/tools/arsenal',
          'GET /api/report/findings',
          'POST /api/report/generate',
          'GET /api/calendars',
          'GET|POST /api/rules-of-engagement',
          'GET /api/team/members',
          'GET /api/intelligence/target',
          'GET|POST /api/mock-phishing'
        ]
      }, 404);

    } catch (error) {
      console.error('Error processing request:', error);
      return jsonResponse({
        error: 'Internal server error',
        message: error instanceof Error ? error.message : 'Unknown error'
      }, 500);
    }
  }
});

console.log(`
╔═══════════════════════════════════════════════════════════════╗
║                                                               ║
║   ███████╗██╗  ██╗███████╗    ███████╗ █████╗ ██╗     ██╗     ║
║   ██╔════╝╚██╗██╔╝██╔════╝    ██╔════╝██╔══██╗██║     ██║     ║
║   █████╗   ╚███╔╝ █████╗      ███████╗███████║██║     ██║     ║
║   ██╔══╝   ██╔██╗ ██╔══╝      ╚════██║██╔══██║██║     ██║     ║
║   ███████╗██╔╝ ██╗███████╗    ███████║██║  ██║███████╗███████╗ ║
║   ╚══════╝╚═╝  ╚═╝╚══════╝    ╚══════╝╚═╝  ╚═╝╚══════╝╚══════╝ ║
║                                                               ║
║           OPERATIONS CENTER - SECURITI PLATFORM               ║
║                         Port: ${PORT}                           ║
╚═══════════════════════════════════════════════════════════════╝

[SECURITI] Red Team Operations Center initialized
[SECURITI] Port: ${PORT}
[SECURITI] MITRE ATT&CK Techniques Loaded: ${Object.values(MITRE_TECHNIQUES).flat().length}
[SECURITI] Tools Arsenal Loaded: ${TOOLS_ARSENAL.length}
[SECURITI] Operations Loaded: ${operations.length}
[SECURITI] Ready to accept connections...
`);

export { server };
