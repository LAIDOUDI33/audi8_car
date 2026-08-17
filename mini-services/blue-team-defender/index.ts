/**
 * Blue Team Defender - Security Operations Center (SOC) Automation Platform
 * Port: 3193
 * 
 * Comprehensive SOC defense API providing:
 * - Alert management and triage
 * - Incident response automation
 * - SIEM event correlation
 * - Threat hunting operations
 * - SOAR playbook execution
 * - Detection rule management
 * - Integration hub for security tools
 * - Analyst performance tracking
 */

const PORT = 3193;

// ============== MOCK DATA ==============

interface SecurityAlert {
  id: string;
  title: string;
  description: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  status: 'new' | 'in_progress' | 'triaged' | 'escalated' | 'resolved' | 'false_positive';
  source: 'EDR' | 'NIDS' | 'SIEM' | 'DLP' | 'IAM' | 'Firewall' | 'Endpoint';
  category: string;
  mitreTactic: string;
  mitreTechnique: string;
  ioc: string;
  host: string;
  user: string;
  timestamp: string;
  assignedTo: string | null;
  triageNotes: string[];
  confidence: number;
}

interface Incident {
  id: string;
  title: string;
  description: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  status: 'open' | 'investigating' | 'contained' | 'eradicated' | 'recovered' | 'closed';
  type: 'malware' | 'phishing' | 'data_breach' | 'insider_threat' | 'apt' | 'ransomware' | 'ddos' | 'credential_theft';
  priority: number;
  assignedAnalyst: string;
  teamLead: string;
  createdAt: string;
  updatedAt: string;
  resolvedAt: string | null;
  affectedAssets: string[];
  iocs: string[];
  timeline: Array<{ time: string; action: string; analyst: string }>;
  playbooksExecuted: string[];
  mttr: number | null;
  rootCause: string | null;
  lessonsLearned: string;
}

interface SiemEvent {
  id: string;
  timestamp: string;
  eventType: string;
  sourceIp: string;
  destIp: string;
  sourcePort: number;
  destPort: number;
  protocol: string;
  severity: number;
  rawLog: string;
  parsedFields: Record<string, string>;
  correlationRule: string;
  alertsGenerated: string[];
}

interface ThreatHunt {
  id: string;
  name: string;
  description: string;
  status: 'planning' | 'active' | 'paused' | 'completed' | 'archived';
  hypothesis: string;
  leadHunter: string;
  teamMembers: string[];
  startDate: string;
  endDate: string | null;
  findings: Array<{ type: string; severity: string; description: string; ioc: string }>;
  queriesUsed: string[];
  indicatorsFound: number;
  threatsConfirmed: number;
  tags: string[];
}

interface Playbook {
  id: string;
  name: string;
  description: string;
  category: 'incident_response' | 'threat_hunting' | 'containment' | 'eradication' | 'recovery';
  triggers: string[];
  steps: Array<{ order: number; action: string; automated: boolean; tool: string; description: string }>;
  estimatedTime: number;
  lastExecuted: string | null;
  executionCount: number;
  successRate: number;
  author: string;
  version: string;
}

interface DetectionRule {
  id: string;
  name: string;
  type: 'sigma' | 'yara' | 'snort' | 'suricata' | 'custom';
  status: 'active' | 'inactive' | 'testing' | 'deprecated';
  severity: 'critical' | 'high' | 'medium' | 'low';
  category: string;
  content: string;
  author: string;
  createdDate: string;
  modifiedDate: string;
  falsePositiveRate: number;
  detectionsLast30d: number;
  mitreTechniques: string[];
  tags: string[];
}

interface Integration {
  id: string;
  name: string;
  type: 'SIEM' | 'SOAR' | 'EDR' | 'NDR' | 'TI' | 'Vulnerability' | 'Ticketing' | 'Communication';
  status: 'connected' | 'disconnected' | 'error' | 'configuring';
  vendor: string;
  version: string;
  lastSync: string;
  apiEndpoint: string;
  capabilities: string[];
  eventsProcessed24h: number;
  healthStatus: 'healthy' | 'degraded' | 'critical';
  configuration: Record<string, string>;
}

interface Analyst {
  id: string;
  name: string;
  role: 'Tier1' | 'Tier2' | 'Tier3' | 'SOC_Manager' | 'Threat_Hunter' | 'IR_Lead';
  email: string;
  shift: string;
  status: 'online' | 'offline' | 'busy' | 'break';
  currentAssignment: string | null;
  metrics: {
    alertsHandledToday: number;
    alertsHandledWeek: number;
    avgTriageTime: number;
    mttr: number;
    accuracy: number;
    escalationsInitiated: number;
    huntsParticipated: number;
    certifications: string[];
  };
  skills: string[];
  level: number;
}

// Generate mock data
function generateAlerts(): SecurityAlert[] {
  const sources: SecurityAlert['source'][] = ['EDR', 'NIDS', 'SIEM', 'DLP', 'IAM', 'Firewall', 'Endpoint'];
  const severities: SecurityAlert['severity'][] = ['critical', 'high', 'medium', 'low', 'info'];
  const statuses: SecurityAlert['status'][] = ['new', 'in_progress', 'triaged', 'escalated', 'resolved', 'false_positive'];
  
  const alertTemplates = [
    { title: 'Suspicious PowerShell Execution', category: 'Command & Scripting Interpreter', tactic: 'Execution', technique: 'PowerShell (T1059.001)', ioc: 'powershell.exe -enc JAB...'},
    { title: 'Potential Credential Dumping', category: 'Credential Access', tactic: 'Credential Access', technique: 'OS Credential Dumping (T1003)', ioc: 'lsass.exe anomalous access'},
    { title: 'Unusual Network Connection', category: 'Command & Control', tactic: 'Command & Control', technique: 'Application Layer Protocol (T1071)', ioc: '192.168.1.100 -> 45.33.32.156:443'},
    { title: 'File Encryption Activity Detected', category: 'Impact', tactic: 'Impact', technique: 'Data Encrypted for Impact (T1486)', ioc: '*.encrypted extension pattern'},
    { title: 'Brute Force Login Attempt', category: 'Initial Access', tactic: 'Initial Access', technique: 'Valid Accounts (T1078)', ioc: '50+ failed logins from 10.0.0.55'},
    { title: 'Data Exfiltration Pattern', category: 'Exfiltration', tactic: 'Exfiltration', technique: 'Transfer Data to Cloud Account (T1537)', ioc: 'Large upload to personal Dropbox'},
    { title: 'Privilege Escalation Attempt', category: 'Privilege Escalation', tactic: 'Privilege Escalation', technique: 'Bypass UAC (T1548.002)', ioc: 'fodhelper.exe elevated execution'},
    { title: 'Persistence Mechanism Created', category: 'Persistence', tactic: 'Persistence', technique: 'Registry Run Keys (T1547.001)', ioc: 'HKLM\\Run\\update.exe added'},
    { title: 'Phishing Email Reported', category: 'Initial Access', tactic: 'Initial Access', technique: 'Phishing (T1566)', ioc: 'malicious link in email'},
    { title: 'Lateral Movement Detected', category: 'Lateral Movement', tactic: 'Lateral Movement', technique: 'Remote Services (T1021)', ioc: 'SMB connection to DC from workstation'},
    { title: 'Ransomware Indicator', category: 'Impact', tactic: 'Impact', technique: 'Data Encrypted for Impact (T1486)', ioc: 'WannaCry signature detected'},
    { title: 'APT29 Indicators Found', category: 'Initial Access', tactic: 'Initial Access', technique: 'Supply Chain Compromise (T1195)', ioc: 'SolarWinds SUNBURST pattern'},
    { title: 'Web Shell Detected', category: 'Persistence', tactic: 'Persistence', technique: 'Server Software Component (T1505)', ioc: 'webshell.asp on web server'},
    { title: 'DNS Tunneling Activity', category: 'Command & Control', tactic: 'Command & Control', technique: 'Protocol Tunneling (T1572)', ioc: 'High entropy DNS queries'},
    { title: 'Zero-Day Exploitation Attempt', category: 'Exploitation', tactic: 'Initial Access', technique: 'Exploit Public-Facing Application (T1190)', ioc: 'CVE-2024-XXXX exploitation'},
  ];

  return alertTemplates.map((template, idx) => ({
    id: `ALT-${String(10000 + idx).padStart(5, '0')}`,
    ...template,
    description: `${template.title} detected on corporate network. Immediate investigation required based on MITRE ATT&CK ${template.technique}.`,
    severity: severities[idx % severities.length],
    status: statuses[idx % statuses.length],
    source: sources[idx % sources.length],
    host: [`WS-${100 + idx}`, `SRV-APP${idx}`, `DC-01`, `FW-EDGE`, `ENDPOINT-${200 + idx}`][idx % 5],
    user: [`jsmith@corp.com`, `admin_user`, `svc_backup`, `jdoe`, `analyst1`][idx % 5],
    timestamp: new Date(Date.now() - idx * 3600000).toISOString(),
    assignedTo: idx < 8 ? `analyst_${(idx % 4) + 1}@soc.team` : null,
    triageNotes: idx > 10 ? ['Initial review completed', 'IOC extracted for analysis'] : [],
    confidence: Math.floor(Math.random() * 40) + 60,
  }));
}

function generateIncidents(): Incident[] {
  return [
    {
      id: 'INC-2024-001',
      title: 'Ransomware Attack - Finance Department',
      description: 'LockBit variant ransomware detected spreading through finance department file shares.',
      severity: 'critical',
      status: 'contained',
      type: 'ransomware',
      priority: 1,
      assignedAnalyst: 'sarah.chen',
      teamLead: 'michael.rodriguez',
      createdAt: '2024-12-15T08:23:00Z',
      updatedAt: '2024-12-15T14:45:00Z',
      resolvedAt: null,
      affectedAssets: ['FS-FINANCE-01', 'WS-FIN-001', 'WS-FIN-002', 'WS-FIN-003'],
      iocs: ['lockbit_hash_abc123', 'C2_ip_45.33.32.156', 'ransom_note_id_xyz'],
      timeline: [
        { time: '2024-12-15T08:23:00Z', action: 'Alert triggered - EDR detection', analyst: 'automated' },
        { time: '2024-12-15T08:25:00Z', action: 'Incident created and escalated', analyst: 'tier1_analyst' },
        { time: '2024-12-15T09:00:00Z', action: 'Containment playbook executed', analyst: 'sarah.chen' },
        { time: '2024-12-15T11:30:00Z', action: 'Network isolation confirmed', analyst: 'network_team' },
        { time: '2024-12-15T14:45:00Z', action: 'Containment achieved - recovery planning', analyst: 'michael.rodriguez' },
      ],
      playbooksExecuted: ['PB-RANSOMWARE-001', 'PB-ISOLATION-002'],
      mttr: null,
      rootCause: 'Malicious Excel macro enabled by user via phishing email',
      lessonsLearned: 'Need enhanced macro blocking and user awareness training',
    },
    {
      id: 'INC-2024-002',
      title: 'APT29 Campaign - Supply Chain Compromise',
      description: 'Indicators of APT29 (Cozy Bear) activity detected following SolarWinds-style supply chain compromise.',
      severity: 'critical',
      status: 'investigating',
      type: 'apt',
      priority: 1,
      assignedAnalyst: 'james.wilson',
      teamLead: 'michael.rodriguez',
      createdAt: '2024-12-14T16:42:00Z',
      updatedAt: '2024-12-15T10:20:00Z',
      resolvedAt: null,
      affectedAssets: ['UPDATE-SRV-01', 'DC-01', 'ALL-WORKSTATIONS'],
      iocs: ['sunburst_pattern_v2', 'beacon_domain_evil.com', 'backdoor_dll_hash'],
      timeline: [
        { time: '2024-12-14T16:42:00Z', action: 'Threat intelligence feed match', analyst: 'ti_team' },
        { time: '2024-12-14T17:00:00Z', action: 'Critical incident declared', analyst: 'soc_manager' },
        { time: '2024-12-14T18:30:00Z', action: 'Forensic imaging started', analyst: 'dfir_team' },
        { time: '2024-12-15T10:20:00Z', action: 'Scope assessment ongoing', analyst: 'james.wilson' },
      ],
      playbooksExecuted: ['PB-APT-INVEST-001'],
      mttr: null,
      rootCause: null,
      lessonsLearned: '',
    },
    {
      id: 'INC-2024-003',
      title: 'Credential Theft - Domain Admin Compromise',
      description: 'Kerberoasting attack detected targeting domain admin accounts.',
      severity: 'high',
      status: 'eradicated',
      type: 'credential_theft',
      priority: 2,
      assignedAnalyst: 'emily.park',
      teamLead: 'lisa.thompson',
      createdAt: '2024-12-13T22:15:00Z',
      updatedAt: '2024-12-14T18:00:00Z',
      resolvedAt: '2024-12-14T18:00:00Z',
      affectedAssets: ['DC-01', 'DOMAIN-CONTROLLERS'],
      iocs: ['kerberoast_tool_indicator', 'suspicious_spn_account'],
      timeline: [
        { time: '2024-12-13T22:15:00Z', action: 'Azure AD anomaly detection', analyst: 'automated' },
        { time: '2024-12-13T22:30:00Z', action: 'Investigation initiated', analyst: 'emily.park' },
        { time: '2024-12-14T02:00:00Z', action: 'Compromised account identified', analyst: 'emily.park' },
        { time: '2024-12-14T06:00:00Z', action: 'Password reset and containment', analyst: 'ad_admin' },
        { time: '2024-12-14T18:00:00Z', action: 'Incident closed - all IOCs eradicated', analyst: 'lisa.thompson' },
      ],
      playbooksExecuted: ['PB-CRED-THEFT-001', 'PB-AD-RESET-001'],
      mttr: 19.75,
      rootCause: 'Weak service account password + missing SPF/ASREPRoast protection',
      lessonsLearned: 'Implement protected users group and stronger SPN password policy',
    },
    {
      id: 'INC-2024-004',
      title: 'Data Exfiltration - Customer Database',
      description: 'Large data transfer to personal cloud storage detected from database server.',
      severity: 'high',
      status: 'closed',
      type: 'data_breach',
      priority: 2,
      assignedAnalyst: 'david.kim',
      teamLead: 'lisa.thompson',
      createdAt: '2024-12-12T14:30:00Z',
      updatedAt: '2024-12-13T09:00:00Z',
      resolvedAt: '2024-12-13T09:00:00Z',
      affectedAssets: ['DB-CUST-01', 'APP-WEB-03'],
      iocs: ['personal_dropbox_token', 'exfil_data_hash'],
      timeline: [
        { time: '2024-12-12T14:30:00Z', action: 'DLP alert - bulk download', analyst: 'automated' },
        { time: '2024-12-12T14:45:00Z', action: 'User account suspended', analyst: 'david.kim' },
        { time: '2024-12-12T16:00:00Z', action: 'Legal/compliance notified', analyst: 'david.kim' },
        { time: '2024-12-13T09:00:00Z', action: 'Investigation complete - insider threat', analyst: 'lisa.thompson' },
      ],
      playbooksExecuted: ['PB-DLP-RESPONSE-001', 'PB-INSIDER-001'],
      mttr: 18.5,
      rootCause: 'Disgruntled employee preparing to resign - exfiltrated customer list',
      lessonsLearned: 'Enhance DLP controls and implement offboarding procedures earlier',
    },
    {
      id: 'INC-2024-005',
      title: 'DDoS Attack - Web Infrastructure',
      description: 'Volumetric DDoS attack targeting public-facing e-commerce platform.',
      severity: 'medium',
      status: 'recovered',
      type: 'ddos',
      priority: 3,
      assignedAnalyst: 'alex.turner',
      teamLead: 'robert.chen',
      createdAt: '2024-12-11T10:00:00Z',
      updatedAt: '2024-12-11T14:30:00Z',
      resolvedAt: '2024-12-11T14:30:00Z',
      affectedAssets: ['LB-PUB-01', 'WEB-ECOM-01', 'WEB-ECOM-02', 'CDN-EDGE'],
      iocs: ['botnet_ip_range_1', 'amplification_reflectors'],
      timeline: [
        { time: '2024-12-11T10:00:00Z', action: 'Traffic spike detected', analyst: 'automated' },
        { time: '2024-12-11T10:05:00Z', action: 'DDoS declared - mitigation engaged', analyst: 'noc_team' },
        { time: '2024-12-11T11:00:00Z', action: 'Cloudflare scrubbing activated', analyst: 'alex.turner' },
        { time: '2024-12-11T14:30:00Z', action: 'Normal traffic restored', analyst: 'alex.turner' },
      ],
      playbooksExecuted: ['PB-DDOS-MITIGATE-001'],
      mttr: 4.5,
      rootCause: 'Amplification attack using exposed DNS resolvers',
      lessonsLearned: 'Implement DNS rate limiting and partner with DDoS protection provider',
    },
  ];
}

function generateSiemEvents(): SiemEvent[] {
  return [
    {
      id: 'SEV-001',
      timestamp: '2024-12-15T15:23:41Z',
      eventType: 'AUTHENTICATION_FAILURE',
      sourceIp: '192.168.1.100',
      destIp: '10.0.0.10',
      sourcePort: 54321,
      destPort: 88,
      protocol: 'KRB',
      severity: 4,
      rawLog: '{"event_id": "4625", "status": "0xC000006A", "logon_type": "3", "user": "administrator"}',
      parsedFields: { event_id: '4625', user_name: 'administrator', logon_type: '3', status: 'wrong_password' },
      correlationRule: 'CR-BRUTEFORCE-001',
      alertsGenerated: ['ALT-00003'],
    },
    {
      id: 'SEV-002',
      timestamp: '2024-12-15T15:22:18Z',
      eventType: 'PROCESS_CREATION',
      sourceIp: '10.0.0.55',
      destIp: '-',
      sourcePort: 0,
      destPort: 0,
      protocol: 'LOCAL',
      severity: 5,
      rawLog: '{"process": "powershell.exe", "commandline": "-enc JAB...", "parent": "winword.exe"}',
      parsedFields: { process: 'powershell.exe', parent_process: 'winword.exe', command_encoded: true },
      correlationRule: 'CR-SUSP-PS-001',
      alertsGenerated: ['ALT-00001'],
    },
    {
      id: 'SEV-003',
      timestamp: '2024-12-15T15:21:05Z',
      eventType: 'NETWORK_CONNECTION',
      sourceIp: '10.0.0.55',
      destIp: '45.33.32.156',
      sourcePort: 49152,
      destPort: 443,
      protocol: 'TCP',
      severity: 3,
      rawLog: '{"src": "10.0.0.55", "dst": "45.33.32.156", "dst_port": 443, "bytes_sent": 15234}',
      parsedFields: { direction: 'outbound', bytes_out: '15234', tls_version: 'TLSv1.2' },
      correlationRule: 'CR-C2-BEACON-001',
      alertsGenerated: ['ALT-00004'],
    },
    {
      id: 'SEV-004',
      timestamp: '2024-12-15T15:20:33Z',
      eventType: 'FILE_MODIFICATION',
      sourceIp: '10.0.0.55',
      destIp: '-',
      sourcePort: 0,
      destPort: 0,
      protocol: 'LOCAL',
      severity: 5,
      rawLog: '{"file": "C:\\Users\\admin\\docs\\report.xlsx.enc", "operation": "write", "size": 0}',
      parsedFields: { file_path: 'C:\\Users\\admin\\docs\\report.xlsx.enc', extension: '.enc', operation: 'encrypt' },
      correlationRule: 'CR-RANSOMWARE-001',
      alertsGenerated: ['ALT-00005'],
    },
    {
      id: 'SEV-005',
      timestamp: '2024-12-15T15:19:12Z',
      eventType: 'REGISTRY_MODIFICATION',
      sourceIp: '10.0.0.55',
      destIp: '-',
      sourcePort: 0,
      destPort: 0,
      protocol: 'LOCAL',
      severity: 4,
      rawLog: '{"key": "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "value": "Windows Update", "data": "C:\\Temp\\update.exe"}',
      parsedFields: { registry_key: 'HKLM\\Run', value_name: 'Windows Update', suspicious_path: true },
      correlationRule: 'CR-PERSISTENCE-001',
      alertsGenerated: ['ALT-00008'],
    },
    {
      id: 'SEV-006',
      timestamp: '2024-12-15T15:18:45Z',
      eventType: 'DNS_QUERY',
      sourceIp: '10.0.0.55',
      destIp: '8.8.8.8',
      sourcePort: 54321,
      destPort: 53,
      protocol: 'UDP',
      severity: 2,
      rawLog: '{"query": "abcdef12345.evil-domain.com", "type": "A", "response": "45.33.32.156"}',
      parsedFields: { query_type: 'A', domain: 'evil-domain.com', high_entropy_subdomain: true },
      correlationRule: 'CR-DNS-TUNNEL-001',
      alertsGenerated: ['ALT-00014'],
    },
    {
      id: 'SEV-007',
      timestamp: '2024-12-15T15:17:22Z',
      eventType: 'WINDOWS_EVENT',
      sourceIp: '10.0.0.10',
      destIp: '-',
      sourcePort: 0,
      destPort: 0,
      protocol: 'LOCAL',
      severity: 4,
      rawLog: '{"event_id": "4769", "service": "krbtgt", "account": "attacker$"}',
      parsedFields: { event_id: '4769', kerberos_service: 'krbtgt', ticket_type: 'TGT' },
      correlationRule: 'CR-KERBEROAST-001',
      alertsGenerated: ['ALT-00007'],
    },
    {
      id: 'SEV-008',
      timestamp: '2024-12-15T15:16:00Z',
      eventType: 'NETWORK_CONNECTION',
      sourceIp: '10.0.0.55',
      destIp: '10.0.0.20',
      sourcePort: 49153,
      destPort: 445,
      protocol: 'SMB',
      severity: 3,
      rawLog: '{"share": "ADMIN$", "access_mask": "0x100000", "tree_connect": true}',
      parsedFields: { share_name: 'ADMIN$', access_type: 'full_control', lateral_movement: true },
      correlationRule: 'CR-LATERAL-SMB-001',
      alertsGenerated: ['ALT-00010'],
    },
  ];
}

function generateThreatHunts(): ThreatHunt[] {
  return [
    {
      id: 'TH-001',
      name: 'Living Off The Land Detection',
      description: 'Hunt for LOLBins usage patterns indicating adversary activity without malware deployment.',
      status: 'active',
      hypothesis: 'Adversaries are using native Windows tools (LOLBins) to evade EDR detection while conducting reconnaissance and lateral movement.',
      leadHunter: 'james.wilson',
      teamMembers: ['emily.park', 'sarah.chen'],
      startDate: '2024-12-10T00:00:00Z',
      endDate: null,
      findings: [
        { type: 'anomaly', severity: 'high', description: 'Certutil encoded download from suspicious URL', ioc: 'certutil -urlcache -split -f http://' },
        { type: 'indicator', severity: 'medium', description: 'Multiple regsvr32 executions with script COM objects', ioc: 'regsvr32 /s /i:scrobj.dll script.txt' },
        { type: 'pattern', severity: 'low', description: 'Unusual mshta usage patterns from non-browser processes', ioc: 'mshta.exe javascript:' },
      ],
      queriesUsed: ['Q-LOLBIN-001', 'Q-PROCESS-CHAIN-002', 'Q-CMDLINE-ANOMALY-003'],
      indicatorsFound: 23,
      threatsConfirmed: 3,
      tags: ['lolbin', 'defense-evasion', 'living-off-the-land'],
    },
    {
      id: 'TH-002',
      name: 'Domain Persistence Mechanisms',
      description: 'Comprehensive hunt for Active Directory persistence techniques including golden/silver tickets, SSP, and SID history.',
      status: 'completed',
      hypothesis: 'Attacker has established persistent access to domain controller using Kerberos-based persistence mechanisms.',
      leadHunter: 'emily.park',
      teamMembers: ['david.kim'],
      startDate: '2024-12-01T00:00:00Z',
      endDate: '2024-12-08T00:00:00Z',
      findings: [
        { type: 'confirmed', severity: 'critical', description: 'Golden ticket detected - krbtgt hash compromise suspected', ioc: 'ticket_lifetime: 10 years, groups: 513-520-512' },
        { type: 'indicator', severity: 'high', description: 'DSRM account password change attempt logged', ioc: 'event 4794 on DC-01' },
      ],
      queriesUsed: ['Q-KERBEROS-001', 'Q-AD-REPLICATION-002', 'Q-DUMP-ATTEMPTS-003'],
      indicatorsFound: 8,
      threatsConfirmed: 2,
      tags: ['active-directory', 'persistence', 'kerberos', 'golden-ticket'],
    },
    {
      id: 'TH-003',
      name: 'Cloud Environment Anomalies',
      description: 'Hunt for suspicious activities across AWS/Azure environments including IAM abuse, crypto mining, and data exposure.',
      status: 'paused',
      hypothesis: 'Compromised credentials or misconfigurations are being exploited for resource hijacking or data theft in cloud infrastructure.',
      leadHunter: 'alex.turner',
      teamMembers: ['sarah.chen'],
      startDate: '2024-12-12T00:00:00Z',
      endDate: null,
      findings: [
        { type: 'anomaly', severity: 'medium', description: 'Unusual EC2 instance launch patterns during off-hours', ioc: 'instance-type: p3.8xlarge, region: us-east-1' },
        { type: 'misconfiguration', severity: 'low', description: 'S3 bucket with public write access discovered', ioc: 's3://backup-data-corp/public-write' },
      ],
      queriesUsed: ['Q-CLOUDTRAIL-001', 'Q-IAM-ANOMALY-002', 'Q-COST-ANOMALY-003'],
      indicatorsFound: 15,
      threatsConfirmed: 0,
      tags: ['cloud', 'aws', 'azure', 'iam', 'crypto-mining'],
    },
    {
      id: 'TH-004',
      name: 'Insider Threat Indicators',
      description: 'Proactive hunt for potential insider threat behaviors including data aggregation, unauthorized access, and policy violations.',
      status: 'planning',
      hypothesis: 'Employees with upcoming departure may be exfiltrating sensitive data or establishing backdoor access.',
      leadHunter: 'david.kim',
      teamMembers: [],
      startDate: null,
      endDate: null,
      findings: [],
      queriesUsed: ['Q-DLP-001', 'Q-ACCESS-PATTERN-002', 'Q-OFFBOARDING-003'],
      indicatorsFound: 0,
      threatsConfirmed: 0,
      tags: ['insider-threat', 'dlp', 'uba', 'hr-integration'],
    },
  ];
}

function generatePlaybooks(): Playbook[] {
  return [
    {
      id: 'PB-RANSOMWARE-001',
      name: 'Ransomware Response Playbook',
      description: 'Automated response workflow for ransomware incidents including isolation, evidence preservation, and recovery coordination.',
      category: 'incident_response',
      triggers: ['ransomware_detection', 'file_encryption_pattern', 'ransom_note_detected'],
      steps: [
        { order: 1, action: 'Isolate affected endpoints', automated: true, tool: 'EDR', description: 'Execute network containment on all affected hosts' },
        { order: 2, action: 'Preserve volatile evidence', automated: true, tool: 'Forensics', description: 'Collect memory images and running process state' },
        { order: 3, action: 'Snapshot affected systems', automated: true, tool: 'Virtualization', description: 'Create forensic snapshots before remediation' },
        { order: 4, action: 'Block C2 communication', automated: true, tool: 'Firewall/SIEM', description: 'Update firewall rules to block known C2 IPs/domains' },
        { order: 5, action: 'Notify stakeholders', automated: false, tool: 'Communication', description: 'Alert executive team and legal counsel' },
        { order: 6, action: 'Initiate threat intelligence lookup', automated: true, tool: 'TI Platform', description: 'Query TI feeds for ransomware variant details' },
        { order: 7, action: 'Assess backup integrity', automated: false, tool: 'Backup System', description: 'Verify backup availability and test restore' },
        { order: 8, action: 'Coordinate recovery', automated: false, tool: 'IT Operations', description: 'Plan and execute system restoration' },
      ],
      estimatedTime: 240,
      lastExecuted: '2024-12-15T09:00:00Z',
      executionCount: 12,
      successRate: 91.7,
      author: 'IR_Team',
      version: '3.2.1',
    },
    {
      id: 'PB-PHISHING-001',
      name: 'Phishing Response Playbook',
      description: 'Standardized response for phishing reports including URL analysis, recipient identification, and awareness training.',
      category: 'incident_response',
      triggers: ['phishing_report', 'malicious_email_detected', 'credential_phishing'],
      steps: [
        { order: 1, action: 'Quarantine reported email', automated: true, tool: 'Email Gateway', description: 'Remove email from all user mailboxes' },
        { order: 2, action: 'Extract and analyze URLs', automated: true, tool: 'URL Analyzer', description: 'Check URLs against threat intel and sandbox' },
        { order: 3, action: 'Identify all recipients', automated: true, tool: 'Email Logs', description: 'Query delivery logs for full recipient list' },
        { order: 4, action: 'Reset compromised credentials', automated: true, tool: 'IAM', description: 'Force password reset if credentials submitted' },
        { order: 5, action: 'Add IOC to blocklist', automated: true, tool: 'Secure Web Gateway', description: 'Block malicious domains and IPs' },
        { order: 6, action: 'Send targeted awareness', automated: true, tool: 'Training Platform', description: 'Assign phishing simulation to affected users' },
      ],
      estimatedTime: 60,
      lastExecuted: '2024-12-14T11:30:00Z',
      executionCount: 245,
      successRate: 98.0,
      author: 'SOC_Team',
      version: '2.1.0',
    },
    {
      id: 'PB-DATA-BREACH-001',
      name: 'Data Breach Response Playbook',
      description: 'Comprehensive incident response for confirmed or suspected data breaches including legal notification requirements.',
      category: 'incident_response',
      triggers: ['confirmed_exfiltration', 'database_breach', 'dlp_critical_alert'],
      steps: [
        { order: 1, action: 'Assess breach scope', automated: false, tool: 'DLP/SIEM', description: 'Determine what data was accessed/exfiltrated' },
        { order: 2, action: 'Preserve audit logs', automated: true, tool: 'SIEM', description: 'Export and secure all relevant logs' },
        { order: 3, action: 'Engage legal counsel', automated: false, tool: 'Legal Portal', description: 'Notify legal team for regulatory guidance' },
        { order: 4, action: 'Identify affected records', automated: false, tool: 'Database', description: 'Query databases for potentially compromised PII' },
        { order: 5, action: 'Prepare breach notification', automated: false, tool: 'Document Management', description: 'Draft regulatory notifications per GDPR/HIPAA' },
        { order: 6, action: 'Implement compensating controls', automated: true, tool: 'Various', description: 'Deploy additional security measures' },
      ],
      estimatedTime: 480,
      lastExecuted: '2024-12-13T14:00:00Z',
      executionCount: 5,
      successRate: 80.0,
      author: 'DPO_Office',
      version: '1.5.0',
    },
    {
      id: 'PB-MALWARE-001',
      name: 'Malware Containment Playbook',
      description: 'Rapid containment and analysis workflow for endpoint malware detection.',
      category: 'containment',
      triggers: ['malware_detection', 'behavioral_heuristic', 'sandbox_positive'],
      steps: [
        { order: 1, action: 'Quarantine endpoint', automated: true, tool: 'EDR', description: 'Network isolate and restrict process execution' },
        { order: 2, action: 'Submit sample for analysis', automated: true, tool: 'Sandbox', description: 'Upload to sandbox for dynamic analysis' },
        { order: 3, action: 'Identify patient zero', automated: true, tool: 'EDR', description: 'Trace initial infection vector' },
        { order: 4, action: 'Scan for lateral spread', automated: true, tool: 'EDR', description: ' Hunt for similar artifacts network-wide' },
        { order: 5, action: 'Generate YARA rule', automated: true, tool: 'Analysis Platform', description: 'Create detection rule from sample' },
        { order: 6, action: 'Remediate affected systems', automated: true, tool: 'EDR', description: 'Push cleanup actions to all infected hosts' },
      ],
      estimatedTime: 120,
      lastExecuted: '2024-12-15T07:00:00Z',
      executionCount: 89,
      successRate: 94.4,
      author: 'Malware_Team',
      version: '4.0.2',
    },
    {
      id: 'PB-APT-HUNT-001',
      name: 'APT Investigation Playbook',
      description: 'Structured investigation methodology for advanced persistent threat scenarios.',
      category: 'threat_hunting',
      triggers: ['apt_indicators', 'ti_high_fidelity_match', 'sovereign_actor_ttps'],
      steps: [
        { order: 1, action: 'Establish investigation scope', automated: false, tool: 'Case Management', description: 'Define boundaries and objectives' },
        { order: 2, action: 'Deploy enhanced logging', automated: true, tool: 'SIEM/EDR', description: 'Increase collection on target systems' },
        { order: 3, action: 'Conduct memory forensics', automated: false, tool: 'Volatility', description: 'Analyze memory for stealthy malware' },
        { order: 4, action: 'Network traffic analysis', automated: false, tool: 'Zeek/Wireshark', description: 'Deep packet inspection of C2 channels' },
        { order: 5, action: 'Timeline reconstruction', automated: false, tool: 'Log2timeline', description: 'Build comprehensive attack timeline' },
        { order: 6, action: 'Intelligence sharing', automated: false, tool: 'ISAC Portal', description: 'Share IOCs with trusted partners' },
      ],
      estimatedTime: 2880,
      lastExecuted: '2024-12-14T16:00:00Z',
      executionCount: 3,
      successRate: 66.7,
      author: 'Threat_Hunt_Team',
      version: '2.0.0',
    },
  ];
}

function generateDetectionRules(): DetectionRule[] {
  return [
    {
      id: 'SIG-001',
      name: 'Suspicious PowerShell Encoding',
      type: 'sigma',
      status: 'active',
      severity: 'high',
      category: 'Command & Scripting Interpreter',
      content: `title: Suspicious PowerShell Encoding
id: bfa1f37e-6cfb-4aef-bc6d-94e3c11b1c5b
status: stable
description: Detects suspicious PowerShell encoding commands often used by attackers
author: SOC Team
date: 2024/01/15
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\powershell.exe'
    CommandLine|contains:
      - '-enc '
      - '-encodedcommand'
      - '-e '
  condition: selection
falsepositives:
  - Legitimate admin scripts
level: high`,
      author: 'soc_analyst_1',
      createdDate: '2024-01-15T00:00:00Z',
      modifiedDate: '2024-11-20T00:00:00Z',
      falsePositiveRate: 5.2,
      detectionsLast30d: 147,
      mitreTechniques: ['T1059.001', 'T1027'],
      tags: ['powershell', 'encoding', 'defense-evasion'],
    },
    {
      id: 'YAR-001',
      name: 'LockBit Ransomware Pattern',
      type: 'yara',
      status: 'active',
      severity: 'critical',
      category: 'Ransomware',
      content: `rule LockBit_Ransomware : Ransomware {
    meta:
        description = "Detects LockBit ransomware characteristics"
        author = "SOC Team"
        date = "2024-06-01"
        hash = "abc123def456"
    strings:
        $s1 = "Your files are encrypted" ascii wide
        $s2 = ".locked" nocase
        $s3 = "LockBit" ascii wide
        $s4 = { 4D 5A 90 00 03 00 00 00 }
    condition:
        3 of them`,
      author: 'malware_team',
      createdDate: '2024-06-01T00:00:00Z',
      modifiedDate: '2024-12-10T00:00:00Z',
      falsePositiveRate: 0.1,
      detectionsLast30d: 3,
      mitreTechniques: ['T1486'],
      tags: ['ransomware', 'lockbit', 'encryption', 'impact'],
    },
    {
      id: 'SNORT-001',
      name: 'SQL Injection Detection',
      type: 'snort',
      status: 'active',
      severity: 'high',
      category: 'Web Application Attack',
      content: `alert tcp $EXTERNAL_NET any -> $HTTP_SERVERS $HTTP_PORTS (msg:"SQL Injection Attempt"; flow:to_server,established; content:"UNION"; nocase; content:"SELECT"; nocase; pcre:"/(union\\s+select)/i"; classtype:web-application-attack; sid:1000001; rev:1;)`,
      author: 'security_engineer',
      createdDate: '2024-03-10T00:00:00Z',
      modifiedDate: '2024-10-15T00:00:00Z',
      falsePositiveRate: 2.8,
      detectionsLast30d: 89,
      mitreTechniques: ['T1190'],
      tags: ['sql-injection', 'web-attack', 'owasp'],
    },
    {
      id: 'SIG-002',
      name: 'Kerberoasting Activity',
      type: 'sigma',
      status: 'active',
      severity: 'high',
      category: 'Credential Access',
      content: `title: Potential Kerberoasting Activity
id: fbbac8b3-fd64-4c81-8fc9-9f1c6bf41357
status: stable
description: Detects Kerberos TGS requests with encryption types that may indicate kerberoasting
author: IR Team
date: 2024/02/20
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4769
    TicketEncryption|contains:
      - '0x17'
      - '0x18'
  condition: selection
falsepositives:
  - Legacy application compatibility
level: high`,
      author: 'ir_lead',
      createdDate: '2024-02-20T00:00:00Z',
      modifiedDate: '2024-11-01T00:00:00Z',
      falsePositiveRate: 8.5,
      detectionsLast30d: 56,
      mitreTechniques: ['T1558.001'],
      tags: ['kerberos', 'credential-access', 'kerberoasting'],
    },
    {
      id: 'SIG-003',
      name: 'Lateral Movement via SMB',
      type: 'sigma',
      status: 'active',
      severity: 'medium',
      category: 'Lateral Movement',
      content: `title: Suspicious SMB Lateral Movement
id: d6c123e4-5678-9abc-def0-1234567890ab
status: stable
description: Detects potential lateral movement via SMB to sensitive shares
author: SOC Analyst
date: 2024/04/15
logsource:
  product: windows
  service: security
detection:
  selection_share:
    EventID: 5140
    ShareName|contains:
      - 'ADMIN$'
      - 'IPC$'
      - 'C$'
  condition: selection_share
falsepositives:
  - Admin tools, monitoring agents
level: medium`,
      author: 'tier2_analyst',
      createdDate: '2024-04-15T00:00:00Z',
      modifiedDate: '2024-09-20T00:00:00Z',
      falsePositiveRate: 15.3,
      detectionsLast30d: 234,
      mitreTechniques: ['T1021.002'],
      tags: ['smb', 'lateral-movement', 'share-access'],
    },
    {
      id: 'YAR-002',
      name: 'WebShell Detection Pattern',
      type: 'yara',
      status: 'testing',
      severity: 'critical',
      category: 'Web Shell',
      content: `rule Generic_WebShell_PHP : WebShell {
    meta:
        description = "Detects common PHP web shell patterns"
        author = "Threat Intel"
        date = "2024/08/01"
    strings:
        $cmd = "eval(" nocase
        $exec = "exec(" nocase
        $system = "system(" nocase
        $passthru = "passthru(" nocase
        $shell = "shell_exec(" nocase
        $post = "$_POST" nocase
        $get = "$_GET" nocase
        $req = "$_REQUEST" nocase
    condition:
        any of ($cmd, $exec, $system) and any of ($post, $get, $req)`,
      author: 'threat_intel',
      createdDate: '2024-08-01T00:00:00Z',
      modifiedDate: '2024-12-12T00:00:00Z',
      falsePositiveRate: 1.2,
      detectionsLast30d: 0,
      mitreTechniques: ['T1505.003'],
      tags: ['webshell', 'php', 'persistence', 'web-attack'],
    },
  ];
}

function generateIntegrations(): Integration[] {
  return [
    {
      id: 'INT-001',
      name: 'Splunk Enterprise Security',
      type: 'SIEM',
      status: 'connected',
      vendor: 'Splunk Inc.',
      version: '8.2.4',
      lastSync: '2024-12-15T15:23:00Z',
      apiEndpoint: 'https://splunk.corp.local:8089',
      capabilities: ['log_ingestion', 'correlation_rules', 'dashboards', 'alerting', 'search'],
      eventsProcessed24h: 2847563,
      healthStatus: 'healthy',
      configuration: { indexers: '3', daily_volume: '500GB', retention: '365d' },
    },
    {
      id: 'INT-002',
      name: 'CrowdStrike Falcon',
      type: 'EDR',
      status: 'connected',
      vendor: 'CrowdStrike Holdings',
      version: '7.1.0',
      lastSync: '2024-12-15T15:22:45Z',
      apiEndpoint: 'https://api.crowdstrike.com',
      capabilities: ['endpoint_detection', 'threat_hunting', 'isolation', 'remediation', 'RTR'],
      eventsProcessed24h: 1256890,
      healthStatus: 'healthy',
      configuration: { sensors: '4850', cloud: 'us-1', prevention: 'strict' },
    },
    {
      id: 'INT-003',
      name: 'Elastic Security',
      type: 'SIEM',
      status: 'connected',
      vendor: 'Elastic NV',
      version: '8.11.0',
      lastSync: '2024-12-15T15:23:10Z',
      apiEndpoint: 'https://elastic.corp.local:9200',
      capabilities: ['log_storage', 'detection_rules', 'ml_anomaly', 'alerts', 'cases'],
      eventsProcessed24h: 3567891,
      healthStatus: 'healthy',
      configuration: { nodes: '7', daily_volume: '800GB', ml_jobs: '12' },
    },
    {
      id: 'INT-004',
      name: 'ServiceNow SecOps',
      type: 'SOAR',
      status: 'connected',
      vendor: 'ServiceNow',
      version: 'Tokyo',
      lastSync: '2024-12-15T15:20:00Z',
      apiEndpoint: 'https://corp.service-now.com/api/now',
      capabilities: ['incident_management', 'vulnerability_response', 'secops_workflow', 'automation'],
      eventsProcessed24h: 456,
      healthStatus: 'healthy',
      configuration: { instance: 'prod', sla_policy: 'security_critical' },
    },
    {
      id: 'INT-005',
      name: 'VirusTotal Enterprise',
      type: 'TI',
      status: 'connected',
      vendor: 'Google (Mandiant)',
      version: '3.0',
      lastSync: '2024-12-15T15:21:30Z',
      apiEndpoint: 'https://www.virustotal.com/vtapi/v2',
      capabilities: ['file_reputation', 'url_analysis', 'domain_intel', 'hash_lookup', 'hunting'],
      eventsProcessed24h: 12890,
      healthStatus: 'healthy',
      configuration: { api_calls_daily: '50000', premium: 'true' },
    },
    {
      id: 'INT-006',
      name: 'Palo Alto Cortex XSOAR',
      type: 'SOAR',
      status: 'degraded',
      vendor: 'Palo Alto Networks',
      version: '6.10',
      lastSync: '2024-12-15T14:55:00Z',
      apiEndpoint: 'https://xsoar.corp.local',
      capabilities: ['playbook_execution', 'case_management', 'integration_hub', 'phishing_automation'],
      eventsProcessed24h: 234,
      healthStatus: 'degraded',
      configuration: { engines: '2', active_playbooks: '45' },
    },
    {
      id: 'INT-007',
      name: 'Microsoft Sentinel',
      type: 'SIEM',
      status: 'connected',
      vendor: 'Microsoft',
      version: 'GA',
      lastSync: '2024-12-15T15:23:00Z',
      apiEndpoint: 'https://azure.corp.com/resourceId/...',
      capabilities: ['m365_integration', 'azure_logs', 'workbooks', 'notebooks', 'logic_apps'],
      eventsProcessed24h: 1893456,
      healthStatus: 'healthy',
      configuration: { workspace: 'prod-sentinel', data_sources: '45' },
    },
    {
      id: 'INT-008',
      name: 'Slack SOC Channel',
      type: 'Communication',
      status: 'connected',
      vendor: 'Salesforce (Slack)',
      version: 'Enterprise Grid',
      lastSync: '2024-12-15T15:23:00Z',
      apiEndpoint: 'https://slack.com/api/',
      capabilities: ['notifications', 'escalation', 'commands', 'workflow_builder'],
      eventsProcessed24h: 3456,
      healthStatus: 'healthy',
      configuration: { channel: '#soc-alerts', webhook_enabled: 'true' },
    },
    {
      id: 'INT-009',
      name: 'Qualys VMDR',
      type: 'Vulnerability',
      status: 'error',
      vendor: 'Qualys',
      version: '12.0',
      lastSync: '2024-12-15T12:00:00Z',
      apiEndpoint: 'https://qualysapi.qualys.com',
      capabilities: ['vuln_scanning', 'patch_management', 'asset_inventory', 'risk_based_prioritization'],
      eventsProcessed24h: 0,
      healthStatus: 'critical',
      configuration: { subscription: 'enterprise', scan_profiles: '15' },
    },
  ];
}

function generateAnalysts(): Analyst[] {
  return [
    {
      id: 'ANA-001',
      name: 'Sarah Chen',
      role: 'Tier3',
      email: 'sarah.chen@soc.corp',
      shift: 'Day (06:00-18:00)',
      status: 'online',
      currentAssignment: 'INC-2024-001',
      metrics: {
        alertsHandledToday: 23,
        alertsHandledWeek: 145,
        avgTriageTime: 8.5,
        mttr: 4.2,
        accuracy: 96.5,
        escalationsInitiated: 12,
        huntsParticipated: 8,
        certifications: ['GCIH', 'GNFA', 'OSCP'],
      },
      skills: ['malware-analysis', 'forensics', 'incident-response', 'threat-hunting'],
      level: 4,
    },
    {
      id: 'ANA-002',
      name: 'James Wilson',
      role: 'Threat_Hunter',
      email: 'james.wilson@soc.corp',
      shift: 'Day (06:00-18:00)',
      status: 'online',
      currentAssignment: 'TH-001',
      metrics: {
        alertsHandledToday: 8,
        alertsHandledWeek: 52,
        avgTriageTime: 15.2,
        mttr: 6.8,
        accuracy: 94.2,
        escalationsInitiated: 5,
        huntsParticipated: 24,
        certifications: ['GCTI', 'GREM', 'OSCP'],
      },
      skills: ['threat-hunting', 'adversary-emulation', 'intelligence-analysis', 'yara'],
      level: 5,
    },
    {
      id: 'ANA-003',
      name: 'Emily Park',
      role: 'Tier2',
      email: 'emily.park@soc.corp',
      shift: 'Night (18:00-06:00)',
      status: 'online',
      currentAssignment: 'INC-2024-003',
      metrics: {
        alertsHandledToday: 31,
        alertsHandledWeek: 198,
        avgTriageTime: 6.2,
        mttr: 5.5,
        accuracy: 93.8,
        escalationsInitiated: 18,
        huntsParticipated: 6,
        certifications: ['GSEC', 'CySA+'],
      },
      skills: ['siem-analysis', 'log-review', 'triage', 'active-directory'],
      level: 3,
    },
    {
      id: 'ANA-004',
      name: 'David Kim',
      role: 'Tier2',
      email: 'david.kim@soc.corp',
      shift: 'Day (06:00-18:00)',
      status: 'busy',
      currentAssignment: 'INC-2024-004',
      metrics: {
        alertsHandledToday: 27,
        alertsHandledWeek: 167,
        avgTriageTime: 7.8,
        mttr: 6.1,
        accuracy: 92.1,
        escalationsInitiated: 14,
        huntsParticipated: 4,
        certifications: ['GCIH', 'CEH'],
      },
      skills: ['dlp-analysis', 'insider-threat', 'cloud-security', 'forensics'],
      level: 3,
    },
    {
      id: 'ANA-005',
      name: 'Alex Turner',
      role: 'Tier1',
      email: 'alex.turner@soc.corp',
      shift: 'Day (06:00-18:00)',
      status: 'online',
      currentAssignment: 'Queue Monitoring',
      metrics: {
        alertsHandledToday: 45,
        alertsHandledWeek: 289,
        avgTriageTime: 4.5,
        mttr: 8.2,
        accuracy: 89.5,
        escalationsInitiated: 28,
        huntsParticipated: 1,
        certifications: ['Security+'],
      },
      skills: ['first-response', 'triage', 'ticket-management', 'communication'],
      level: 2,
    },
    {
      id: 'ANA-006',
      name: 'Michael Rodriguez',
      role: 'SOC_Manager',
      email: 'michael.rodriguez@soc.corp',
      shift: 'Day (06:00-18:00)',
      status: 'online',
      currentAssignment: 'Team Oversight',
      metrics: {
        alertsHandledToday: 5,
        alertsHandledWeek: 35,
        avgTriageTime: 2.1,
        mttr: 3.5,
        accuracy: 99.2,
        escalationsInitiated: 3,
        huntsParticipated: 2,
        certifications: ['CISM', 'CISSP', 'GSLC'],
      },
      skills: ['management', 'strategy', 'reporting', 'compliance'],
      level: 6,
    },
    {
      id: 'ANA-007',
      name: 'Lisa Thompson',
      role: 'IR_Lead',
      email: 'lisa.thompson@soc.corp',
      shift: 'Day (06:00-18:00)',
      status: 'online',
      currentAssignment: 'IR Planning',
      metrics: {
        alertsHandledToday: 3,
        alertsHandledWeek: 22,
        avgTriageTime: 3.2,
        mttr: 4.8,
        accuracy: 97.8,
        escalationsInitiated: 2,
        huntsParticipated: 5,
        certifications: ['GCFA', 'GCIH', 'GNFA', 'CISSP'],
      },
      skills: ['incident-command', 'digital-forensics', 'malware-reverse-engineering', 'legal-coordination'],
      level: 5,
    },
  ];
}

// Initialize data stores
const alerts = generateAlerts();
const incidents = generateIncidents();
const siemEvents = generateSiemEvents();
const threatHunts = generateThreatHunts();
const playbooks = generatePlaybooks();
const detectionRules = generateDetectionRules();
const integrations = generateIntegrations();
const analysts = generateAnalysts();

// Dashboard metrics cache
let dashboardMetrics = {
  totalAlerts: alerts.length,
  criticalAlerts: alerts.filter(a => a.severity === 'critical').length,
  activeIncidents: incidents.filter(i => i.status !== 'closed').length,
  openThreatHunts: threatHunts.filter(h => h.status === 'active').length,
  activeRules: detectionRules.filter(r => r.status === 'active').length,
  connectedIntegrations: integrations.filter(i => i.status === 'connected').length,
  onlineAnalysts: analysts.filter(a => a.status === 'online').length,
  mttrHours: incidents.filter(i => i.mttr).reduce((sum, i) => sum + (i?.mttr || 0), 0) / incidents.filter(i => i.mttr).length || 0,
};

// ============== SERVER ==============

const server = Bun.serve({
  port: PORT,
  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const path = url.pathname;
    const method = req.method;

    // CORS headers
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Content-Type': 'application/json',
    };

    // Handle OPTIONS preflight
    if (method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    try {
      // GET / - Service info
      if (path === '/' && method === 'GET') {
        return Response.json({
          name: 'Blue Team Defender',
          version: '1.0.0',
          description: 'Security Operations Center (SOC) Automation and Defense Platform',
          port: PORT,
          endpoints: 25,
          features: [
            'Alert Management & Triage',
            'Incident Response Automation',
            'SIEM Event Correlation',
            'Threat Hunting Operations',
            'SOAR Playbook Execution',
            'Detection Rule Management',
            'Security Tool Integrations',
            'Analyst Performance Tracking',
            'MTTR Analytics',
            'Work Queue Management',
          ],
          documentation: '/api/docs',
          status: 'operational',
          uptime: process.uptime(),
        }, { headers: corsHeaders });
      }

      // GET /api/health - Health check
      if (path === '/api/health' && method === 'GET') {
        return Response.json({
          status: 'healthy',
          timestamp: new Date().toISOString(),
          service: 'blue-team-defender',
          version: '1.0.0',
          checks: {
            database: 'connected',
            integrations: `${integrations.filter(i => i.status === 'connected').length}/${integrations.length} healthy`,
            alertProcessing: 'normal',
            siemIngestion: 'active',
            memoryUsage: Math.round(process.memoryUsage().heapUsed / 1024 / 1024) + 'MB',
          },
          uptime: Math.floor(process.uptime()),
        }, { headers: corsHeaders });
      }

      // GET /api/dashboard - SOC dashboard metrics
      if (path === '/api/dashboard' && method === 'GET') {
        return Response.json({
          summary: dashboardMetrics,
          alertsBySeverity: {
            critical: alerts.filter(a => a.severity === 'critical').length,
            high: alerts.filter(a => a.severity === 'high').length,
            medium: alerts.filter(a => a.severity === 'medium').length,
            low: alerts.filter(a => a.severity === 'low').length,
            info: alerts.filter(a => a.severity === 'info').length,
          },
          alertsBySource: Object.entries(
            alerts.reduce((acc, a) => {
              acc[a.source] = (acc[a.source] || 0) + 1;
              return acc;
            }, {} as Record<string, number>)
          ),
          alertsByStatus: Object.entries(
            alerts.reduce((acc, a) => {
              acc[a.status] = (acc[a.status] || 0) + 1;
              return acc;
            }, {} as Record<string, number>)
          ),
          incidentsBySeverity: {
            critical: incidents.filter(i => i.severity === 'critical').length,
            high: incidents.filter(i => i.severity === 'high').length,
            medium: incidents.filter(i => i.severity === 'medium').length,
            low: incidents.filter(i => i.severity === 'low').length,
          },
          incidentsByStatus: Object.entries(
            incidents.reduce((acc, i) => {
              acc[i.status] = (acc[i.status] || 0) + 1;
              return acc;
            }, {} as Record<string, number>)
          ),
          topMitreTechniques: Object.entries(
            alerts.reduce((acc, a) => {
              acc[a.mitreTechnique] = (acc[a.mitreTechnique] || 0) + 1;
              return acc;
            }, {} as Record<string, number>)
          ).sort(([, a], [, b]) => b - a).slice(0, 10),
          recentActivity: [
            { time: new Date().toISOString(), event: 'New critical alert generated', type: 'alert' },
            { time: new Date(Date.now() - 300000).toISOString(), event: 'Playbook PB-RANSOMWARE-001 executed', type: 'playbook' },
            { time: new Date(Date.now() - 600000).toISOString(), event: 'Incident INC-2024-001 contained', type: 'incident' },
            { time: new Date(Date.now() - 900000).toISOString(), event: 'Threat hunt TH-001 updated', type: 'hunt' },
            { time: new Date(Date.now() - 1200000).toISOString(), event: 'Integration INT-006 degraded', type: 'integration' },
          ],
          systemHealth: {
            cpu: 45 + Math.random() * 20,
            memory: 62 + Math.random() * 15,
            disk: 55,
            networkLatency: 12 + Math.random() * 8,
          },
        }, { headers: corsHeaders });
      }

      // GET /api/alerts - Security alerts feed
      if (path === '/api/alerts' && method === 'GET') {
        const params = url.searchParams;
        let filteredAlerts = [...alerts];

        // Filter by severity
        const severity = params.get('severity');
        if (severity) {
          filteredAlerts = filteredAlerts.filter(a => a.severity === severity);
        }

        // Filter by status
        const status = params.get('status');
        if (status) {
          filteredAlerts = filteredAlerts.filter(a => a.status === status);
        }

        // Filter by source
        const source = params.get('source');
        if (source) {
          filteredAlerts = filteredAlerts.filter(a => a.source === source);
        }

        // Sort options
        const sort = params.get('sort');
        if (sort === 'severity') {
          const severityOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
          filteredAlerts.sort((a, b) => severityOrder[a.severity] - severityOrder[b.severity]);
        } else if (sort === 'timestamp') {
          filteredAlerts.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());
        }

        // Pagination
        const page = parseInt(params.get('page') || '1');
        const limit = parseInt(params.get('limit') || '20');
        const start = (page - 1) * limit;
        const paginatedAlerts = filteredAlerts.slice(start, start + limit);

        return Response.json({
          alerts: paginatedAlerts,
          pagination: {
            page,
            limit,
            total: filteredAlerts.length,
            pages: Math.ceil(filteredAlerts.length / limit),
          },
          filters: {
            availableSeverities: ['critical', 'high', 'medium', 'low', 'info'],
            availableSources: ['EDR', 'NIDS', 'SIEM', 'DLP', 'IAM', 'Firewall', 'Endpoint'],
            availableStatuses: ['new', 'in_progress', 'triaged', 'escalated', 'resolved', 'false_positive'],
          },
        }, { headers: corsHeaders });
      }

      // GET /api/alerts/:id - Alert detail
      const alertMatch = path.match(/^\/api\/alerts\/(.+)$/);
      if (alertMatch && method === 'GET') {
        const alertId = alertMatch[1];
        const alert = alerts.find(a => a.id === alertId);
        
        if (!alert) {
          return Response.json({ error: 'Alert not found', code: 404 }, { status: 404, headers: corsHeaders });
        }

        // Find related incidents
        const relatedIncidents = incidents.filter(i => 
          i.iocs.some(ioc => alert.ioc.includes(ioc.substring(0, 10)))
        );

        // Find related SIEM events
        const relatedEvents = siemEvents.filter(e =>
          e.alertsGenerated.includes(alert.id)
        );

        return Response.json({
          ...alert,
          relatedIncidents: relatedIncidents.map(i => ({ id: i.id, title: i.title, status: i.status })),
          relatedEvents: relatedEvents.map(e => ({ id: e.id, timestamp: e.timestamp, eventType: e.eventType })),
          recommendedActions: [
            'Review endpoint for additional indicators of compromise',
            'Check user activity logs for suspicious behavior',
            'Isolate endpoint if critical severity confirmed',
            'Initiate threat hunt for similar patterns',
          ],
          escalationPath: alert.severity === 'critical' ? 'Immediate escalation to Tier 3 / IR Lead' :
                           alert.severity === 'high' ? 'Escalate to Tier 2 within 15 minutes' :
                           'Handle at current tier, escalate if unresolved within 1 hour',
        }, { headers: corsHeaders });
      }

      // PUT /api/alerts/:id/triage - Triage alert
      if (path.match(/^\/api\/alerts\/.+\/triage$/) && method === 'PUT') {
        const alertId = path.split('/')[3];
        const alertIndex = alerts.findIndex(a => a.id === alertId);
        
        if (alertIndex === -1) {
          return Response.json({ error: 'Alert not found', code: 404 }, { status: 404, headers: corsHeaders });
        }

        const body = await req.json();
        alerts[alertIndex].status = body.status || 'triaged';
        alerts[alertIndex].assignedTo = body.assignedTo || alerts[alertIndex].assignedTo;
        if (body.notes) {
          alerts[alertIndex].triageNotes.push(`[${new Date().toISOString()}] ${body.notes}`);
        }
        alerts[alertIndex].confidence = body.confidence || alerts[alertIndex].confidence;

        return Response.json({
          success: true,
          message: `Alert ${alertId} triaged successfully`,
          alert: alerts[alertIndex],
          triagedAt: new Date().toISOString(),
          triagedBy: body.analyst || 'unknown',
        }, { headers: corsHeaders });
      }

      // PUT /api/alerts/:id/escalate - Escalate alert
      if (path.match(/^\/api\/alerts\/.+\/escalate$/) && method === 'PUT') {
        const alertId = path.split('/')[3];
        const alertIndex = alerts.findIndex(a => a.id === alertId);
        
        if (alertIndex === -1) {
          return Response.json({ error: 'Alert not found', code: 404 }, { status: 404, headers: corsHeaders });
        }

        const body = await req.json();
        alerts[alertIndex].status = 'escalated';
        alerts[alertIndex].triageNotes.push(`[${new Date().toISOString()}] ESCALATED to ${body.targetTier || 'Tier 3'} - Reason: ${body.reason || 'Critical severity'}`);

        return Response.json({
          success: true,
          message: `Alert ${alertId} escalated successfully`,
          alert: alerts[alertIndex],
          escalatedAt: new Date().toISOString(),
          escalatedFrom: body.fromTier || 'Tier 1',
          escalatedTo: body.targetTier || 'Tier 3',
          reason: body.reason,
          notificationSent: true,
          notifiedAnalysts: ['sarah.chen@soc.corp', 'michael.rodriguez@soc.corp'],
        }, { headers: corsHeaders });
      }

      // GET /api/incidents - Active incidents
      if (path === '/api/incidents' && method === 'GET') {
        const params = url.searchParams;
        let filteredIncidents = [...incidents];

        const status = params.get('status');
        if (status) {
          filteredIncidents = filteredIncidents.filter(i => i.status === status);
        }

        const severity = params.get('severity');
        if (severity) {
          filteredIncidents = filteredIncidents.filter(i => i.severity === severity);
        }

        return Response.json({
          incidents: filteredIncidents,
          total: filteredIncidents.length,
          summary: {
            open: filteredIncidents.filter(i => ['open', 'investigating'].includes(i.status)).length,
            contained: filteredIncidents.filter(i => i.status === 'contained').length,
            closed: filteredIncidents.filter(i => i.status === 'closed').length,
            avgMttr: filteredIncidents.filter(i => i.mttr).reduce((sum, i) => sum + (i.mttr || 0), 0) / filteredIncidents.filter(i => i.mttr).length || 0,
          },
        }, { headers: corsHeaders });
      }

      // POST /api/incidents/create - Create incident
      if (path === '/api/incidents/create' && method === 'POST') {
        const body = await req.json();
        const newIncident: Incident = {
          id: `INC-2024-${String(incidents.length + 1).padStart(3, '0')}`,
          title: body.title,
          description: body.description,
          severity: body.severity || 'medium',
          status: 'open',
          type: body.type || 'malware',
          priority: body.priority || 3,
          assignedAnalyst: body.assignedAnalyst || 'unassigned',
          teamLead: body.teamLead || 'michael.rodriguez',
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
          resolvedAt: null,
          affectedAssets: body.affectedAssets || [],
          iocs: body.iocs || [],
          timeline: [{ time: new Date().toISOString(), action: 'Incident created', analyst: body.createdBy || 'system' }],
          playbooksExecuted: [],
          mttr: null,
          rootCause: null,
          lessonsLearned: '',
        };

        incidents.unshift(newIncident);

        return Response.json({
          success: true,
          message: 'Incident created successfully',
          incident: newIncident,
          nextSteps: [
            'Assign appropriate analyst based on severity',
            'Consider executing relevant playbook',
            'Begin evidence collection',
            'Set up communication channels',
          ],
        }, { status: 201, headers: corsHeaders });
      }

      // GET /api/incidents/:id - Incident detail
      const incidentMatch = path.match(/^\/api\/incidents\/(.+)$/);
      if (incidentMatch && method === 'GET' && !path.includes('/update')) {
        const incidentId = incidentMatch[1];
        const incident = incidents.find(i => i.id === incidentId);
        
        if (!incident) {
          return Response.json({ error: 'Incident not found', code: 404 }, { status: 404, headers: corsHeaders });
        }

        // Get related alerts
        const relatedAlerts = alerts.filter(a =>
          incident.affectedAssets.some(asset => a.host.includes(asset.split('-')[0]))
        );

        // Get recommended playbooks
        const recommendedPlaybooks = playbooks.filter(p =>
          p.triggers.some(t => incident.type.toLowerCase().includes(t.toLowerCase()) || 
                               p.category.toLowerCase().includes(incident.type.toLowerCase()))
        );

        return Response.json({
          ...incident,
          relatedAlerts: relatedAlerts.map(a => ({ id: a.id, title: a.title, severity: a.severity })),
          recommendedPlaybooks: recommendedPlaybooks.slice(0, 3).map(p => ({ id: p.id, name: p.name, category: p.category })),
          communicationChannels: {
            slack: '#inc-' + incidentId.toLowerCase(),
            bridge: 'Incident-' + incidentId,
            conference: '+1-555-0' + String(Math.floor(Math.random() * 1000)).padStart(3, '0'),
          },
          checklist: {
            initialResponse: [
              { task: 'Acknowledge incident', completed: true },
              { task: 'Assign lead analyst', completed: incident.assignedAnalyst !== 'unassigned' },
              { task: 'Set up comms channel', completed: true },
              { task: 'Begin evidence preservation', completed: incident.timeline.length > 2 },
            ],
            investigation: [
              { task: 'Scope the incident', completed: incident.status !== 'open' },
              { task: 'Identify affected systems', completed: incident.affectedAssets.length > 0 },
              { task: 'Collect IOCs', completed: incident.iocs.length > 0 },
              { task: 'Determine root cause', completed: !!incident.rootCause },
            ],
            resolution: [
              { task: 'Contain threat', completed: ['contained', 'eradicated', 'recovered', 'closed'].includes(incident.status) },
              { task: 'Eradicate attacker access', completed: ['eradicated', 'recovered', 'closed'].includes(incident.status) },
              { task: 'Recover systems', completed: ['recovered', 'closed'].includes(incident.status) },
              { task: 'Document lessons learned', completed: incident.status === 'closed' && !!incident.lessonsLearned },
            ],
          },
        }, { headers: corsHeaders });
      }

      // PUT /api/incidents/:id/update - Update incident
      if (path.match(/^\/api\/incidents\/.+\/update$/) && method === 'PUT') {
        const incidentId = path.split('/')[3];
        const incidentIndex = incidents.findIndex(i => i.id === incidentId);
        
        if (incidentIndex === -1) {
          return Response.json({ error: 'Incident not found', code: 404 }, { status: 404, headers: corsHeaders });
        }

        const body = await req.json();
        const updatedIncident = incidents[incidentIndex];

        if (body.status) {
          updatedIncident.status = body.status;
          updatedIncident.timeline.push({
            time: new Date().toISOString(),
            action: `Status changed to ${body.status}`,
            analyst: body.updatedBy || 'system',
          });
        }
        if (body.severity) updatedIncident.severity = body.severity;
        if (body.assignedAnalyst) updatedIncident.assignedAnalyst = body.assignedAnalyst;
        if (body.rootCause !== undefined) updatedIncident.rootCause = body.rootCause;
        if (body.lessonsLearned) updatedIncident.lessonsLearned = body.lessonsLearned;
        if (body.status === 'closed') {
          updatedIncident.resolvedAt = new Date().toISOString();
          const created = new Date(updatedIncident.createdAt).getTime();
          const resolved = new Date(updatedIncident.resolvedAt).getTime();
          updatedIncident.mttr = ((resolved - created) / 3600000); // hours
        }
        updatedIncident.updatedAt = new Date().toISOString();

        incidents[incidentIndex] = updatedIncident;

        return Response.json({
          success: true,
          message: `Incident ${incidentId} updated successfully`,
          incident: updatedIncident,
        }, { headers: corsHeaders });
      }

      // GET /api/siem/events - SIEM events
      if (path === '/api/siem/events' && method === 'GET') {
        const params = url.searchParams;
        let filteredEvents = [...siemEvents];

        const eventType = params.get('eventType');
        if (eventType) {
          filteredEvents = filteredEvents.filter(e => e.eventType === eventType);
        }

        const minSeverity = parseInt(params.get('minSeverity') || '0');
        filteredEvents = filteredEvents.filter(e => e.severity >= minSeverity);

        return Response.json({
          events: filteredEvents,
          total: filteredEvents.length,
          ingestionStats: {
            eventsPerSecond: 1250 + Math.floor(Math.random() * 500),
            todayTotal: 12458932,
            storageUsed: '2.4TB',
            retentionDays: 365,
          },
          eventTypes: [...new Set(siemEvents.map(e => e.eventType))],
        }, { headers: corsHeaders });
      }

      // POST /api/siem/query - Query SIEM
      if (path === '/api/siem/query' && method === 'POST') {
        const body = await req.json();
        const query = body.query || '';
        const timeRange = body.timeRange || '24h';

        // Simulate query processing
        const isComplexQuery = query.length > 50;
        const resultCount = isComplexQuery ? Math.floor(Math.random() * 100) + 10 : Math.floor(Math.random() * 1000) + 100;

        return Response.json({
          queryId: `QRY-${Date.now()}`,
          query,
          timeRange,
          status: 'completed',
          executionTime: Math.random() * 5 + 0.5,
          results: {
            count: resultCount,
            events: siemEvents.slice(0, Math.min(resultCount, siemEvents.length)).map(e => ({
              id: e.id,
              timestamp: e.timestamp,
              eventType: e.eventType,
              severity: e.severity,
              sourceIp: e.sourceIp,
              destIp: e.destIp,
              highlights: [e.rawLog.substring(0, 100) + '...'],
            })),
          },
          aggregations: {
            byEventType: Object.entries(
              siemEvents.reduce((acc, e) => {
                acc[e.eventType] = (acc[e.eventType] || 0) + 1;
                return acc;
              }, {} as Record<string, number>)
            ),
            bySeverity: {
              critical: siemEvents.filter(e => e.severity >= 4).length,
              warning: siemEvents.filter(e => e.severity >= 2 && e.severity < 4).length,
              info: siemEvents.filter(e => e.severity < 2).length,
            },
            topSourceIPs: Object.entries(
              siemEvents.reduce((acc, e) => {
                if (e.sourceIp !== '-') {
                  acc[e.sourceIp] = (acc[e.sourceIp] || 0) + 1;
                }
                return acc;
              }, {} as Record<string, number>)
            ).sort(([, a], [, b]) => b - a).slice(0, 5),
          },
          suggestions: [
            'Try narrowing your time range for faster results',
            'Consider adding filters for specific event types',
            'Use field extraction for structured analysis',
          ],
        }, { headers: corsHeaders });
      }

      // GET /api/threat-hunts - Active hunts
      if (path === '/api/threat-hunts' && method === 'GET') {
        const params = url.searchParams;
        let filteredHunts = [...threatHunts];

        const status = params.get('status');
        if (status) {
          filteredHunts = filteredHunts.filter(h => h.status === status);
        }

        return Response.json({
          hunts: filteredHunts,
          total: filteredHunts.length,
          stats: {
            active: threatHunts.filter(h => h.status === 'active').length,
            completed: threatHunts.filter(h => h.status === 'completed').length,
            totalFindings: threatHunts.reduce((sum, h) => sum + h.findings.length, 0),
            confirmedThreats: threatHunts.reduce((sum, h) => sum + h.threatsConfirmed, 0),
          },
        }, { headers: corsHeaders });
      }

      // POST /api/threat-hunts/create - Create hunt
      if (path === '/api/threat-hunts/create' && method === 'POST') {
        const body = await req.json();
        const newHunt: ThreatHunt = {
          id: `TH-${String(threatHunts.length + 1).padStart(3, '0')}`,
          name: body.name,
          description: body.description,
          status: 'planning',
          hypothesis: body.hypothesis,
          leadHunter: body.leadHunter || 'unassigned',
          teamMembers: body.teamMembers || [],
          startDate: null,
          endDate: null,
          findings: [],
          queriesUsed: [],
          indicatorsFound: 0,
          threatsConfirmed: 0,
          tags: body.tags || [],
        };

        threatHunts.unshift(newHunt);

        return Response.json({
          success: true,
          message: 'Threat hunt created successfully',
          hunt: newHunt,
          recommendedQueries: [
            { id: 'Q-Generic-001', name: 'Process Creation Analysis', description: 'Analyze unusual process creation patterns' },
            { id: 'Q-Generic-002', name: 'Network Connection Review', description: 'Review outbound connections to external IPs' },
            { id: 'Q-Generic-003', name: 'Authentication Anomalies', description: 'Find authentication failures and anomalies' },
          ],
        }, { status: 201, headers: corsHeaders });
      }

      // GET /api/playbooks - Response playbooks
      if (path === '/api/playbooks' && method === 'GET') {
        const params = url.searchParams;
        let filteredPlaybooks = [...playbooks];

        const category = params.get('category');
        if (category) {
          filteredPlaybooks = filteredPlaybooks.filter(p => p.category === category);
        }

        return Response.json({
          playbooks: filteredPlaybooks,
          total: filteredPlaybooks.length,
          categories: [...new Set(playbooks.map(p => p.category))],
          stats: {
            totalExecutions: playbooks.reduce((sum, p) => sum + p.executionCount, 0),
            avgSuccessRate: playbooks.reduce((sum, p) => sum + p.successRate, 0) / playbooks.length,
            mostUsed: playbooks.sort((a, b) => b.executionCount - a.executionCount)[0]?.name || 'N/A',
          },
        }, { headers: corsHeaders });
      }

      // POST /api/playbooks/execute - Execute playbook
      if (path === '/api/playbooks/execute' && method === 'POST') {
        const body = await req.json();
        const playbookId = body.playbookId;
        const playbook = playbooks.find(p => p.id === playbookId);

        if (!playbook) {
          return Response.json({ error: 'Playbook not found', code: 404 }, { status: 404, headers: corsHeaders });
        }

        const executionId = `EXEC-${Date.now()}`;
        
        // Simulate execution
        const executionResults = playbook.steps.map(step => ({
          step: step.order,
          action: step.action,
          status: Math.random() > 0.1 ? 'success' : 'warning',
          output: step.automated ? `Automated execution completed` : `Manual action required: ${step.description}`,
          duration: Math.floor(Math.random() * 300) + 10,
        }));

        const overallSuccess = executionResults.every(r => r.status === 'success');

        return Response.json({
          executionId,
          playbookId: playbook.id,
          playbookName: playbook.name,
          status: overallSuccess ? 'completed' : 'completed_with_warnings',
          startedAt: new Date().toISOString(),
          completedAt: new Date(Date.now() + playbook.estimatedTime * 1000).toISOString(),
          actualDuration: executionResults.reduce((sum, r) => sum + r.duration, 0),
          results: executionResults,
          artifacts: {
            caseCreated: `CASE-${executionId}`,
            ticketsCreated: 2,
            notificationsSent: 5,
            iocsExtracted: Math.floor(Math.random() * 10) + 1,
          },
          recommendations: overallSuccess 
            ? ['Playbook executed successfully', 'Review generated artifacts', 'Update incident status']
            : ['Some manual steps require attention', 'Review warning items', 'Consider analyst intervention'],
        }, { headers: corsHeaders });
      }

      // GET /api/detections/rules - Detection rules
      if (path === '/api/detections/rules' && method === 'GET') {
        const params = url.searchParams;
        let filteredRules = [...detectionRules];

        const type = params.get('type');
        if (type) {
          filteredRules = filteredRules.filter(r => r.type === type);
        }

        const status = params.get('status');
        if (status) {
          filteredRules = filteredRules.filter(r => r.status === status);
        }

        return Response.json({
          rules: filteredRules,
          total: filteredRules.length,
          stats: {
            active: detectionRules.filter(r => r.status === 'active').length,
            testing: detectionRules.filter(r => r.status === 'testing').length,
            totalDetections30d: detectionRules.reduce((sum, r) => sum + r.detectionsLast30d, 0),
            avgFalsePositiveRate: detectionRules.reduce((sum, r) => sum + r.falsePositiveRate, 0) / detectionRules.length,
          },
          ruleTypes: [...new Set(detectionRules.map(r => r.type))],
        }, { headers: corsHeaders });
      }

      // POST /api/detections/create - Add detection rule
      if (path === '/api/detections/create' && method === 'POST') {
        const body = await req.json();
        const newRule: DetectionRule = {
          id: `${body.type.toUpperCase().substring(0, 3)}-${String(detectionRules.length + 1).padStart(3, '0')}`,
          name: body.name,
          type: body.type,
          status: 'testing',
          severity: body.severity || 'medium',
          category: body.category || 'General',
          content: body.content,
          author: body.author || 'anonymous',
          createdDate: new Date().toISOString(),
          modifiedDate: new Date().toISOString(),
          falsePositiveRate: 0,
          detectionsLast30d: 0,
          mitreTechniques: body.mitreTechniques || [],
          tags: body.tags || [],
        };

        detectionRules.push(newRule);

        return Response.json({
          success: true,
          message: 'Detection rule created successfully',
          rule: newRule,
          nextSteps: [
            'Rule is now in testing mode',
            'Monitor for false positives over next 7 days',
            'Review detection counts and tune as needed',
            'Promote to active after validation period',
          ],
          validationWarnings: body.content.length < 100 ? ['Rule content seems short, consider adding more specificity'] : [],
        }, { status: 201, headers: corsHeaders });
      }

      // GET /api/integrations - Tool integrations
      if (path === '/api/integrations' && method === 'GET') {
        return Response.json({
          integrations,
          total: integrations.length,
          summary: {
            connected: integrations.filter(i => i.status === 'connected').length,
            degraded: integrations.filter(i => i.status === 'degraded').length,
            error: integrations.filter(i => i.status === 'error').length,
            disconnected: integrations.filter(i => i.status === 'disconnected').length,
            totalEvents24h: integrations.reduce((sum, i) => sum + i.eventsProcessed24h, 0),
          },
          categories: [...new Set(integrations.map(i => i.type))],
        }, { headers: corsHeaders });
      }

      // POST /api/integrations/add - Add integration
      if (path === '/api/integrations/add' && method === 'POST') {
        const body = await req.json();
        const newIntegration: Integration = {
          id: `INT-${String(integrations.length + 1).padStart(3, '0')}`,
          name: body.name,
          type: body.type,
          status: 'configuring',
          vendor: body.vendor || 'Unknown',
          version: body.version || '1.0',
          lastSync: new Date().toISOString(),
          apiEndpoint: body.apiEndpoint || '',
          capabilities: body.capabilities || [],
          eventsProcessed24h: 0,
          healthStatus: 'healthy',
          configuration: body.configuration || {},
        };

        integrations.push(newIntegration);

        return Response.json({
          success: true,
          message: 'Integration added successfully - configuration required',
          integration: newIntegration,
          configurationSteps: [
            'Provide API credentials',
            'Configure data sources',
            'Set up webhook endpoints',
            'Test connectivity',
            'Enable data streaming',
          ],
          supportedAuthTypes: ['API Key', 'OAuth 2.0', 'Certificate', 'Basic Auth'],
        }, { status: 201, headers: corsHeaders });
      }

      // GET /api/analysts - Analyst performance
      if (path === '/api/analysts' && method === 'GET') {
        return Response.json({
          analysts,
          total: analysts.length,
          teamStats: {
            online: analysts.filter(a => a.status === 'online').length,
            busy: analysts.filter(a => a.status === 'busy').length,
            offline: analysts.filter(a => a.status === 'offline').length,
            avgAccuracy: analysts.reduce((sum, a) => sum + a.metrics.accuracy, 0) / analysts.length,
            avgMttr: analysts.reduce((sum, a) => sum + a.metrics.mttr, 0) / analysts.length,
            totalAlertsToday: analysts.reduce((sum, a) => sum + a.metrics.alertsHandledToday, 0),
            totalAlertsWeek: analysts.reduce((sum, a) => sum + a.metrics.alertsHandledWeek, 0),
          },
          leaderboard: {
            mostAlerts: [...analysts].sort((a, b) => b.metrics.alertsHandledToday - a.metrics.alertsHandledToday).slice(0, 3),
            bestAccuracy: [...analysts].sort((a, b) => b.metrics.accuracy - a.metrics.accuracy).slice(0, 3),
            fastestMttr: [...analysts].filter(a => a.metrics.mttr > 0).sort((a, b) => a.metrics.mttr - b.metrics.mttr).slice(0, 3),
          },
        }, { headers: corsHeaders });
      }

      // GET /api/reports/soc - SOC report
      if (path === '/api/reports/soc' && method === 'GET') {
        const params = url.searchParams;
        const period = params.get('period') || 'week';

        return Response.json({
          reportId: `RPT-${Date.now()}`,
          period,
          generatedAt: new Date().toISOString(),
          executiveSummary: {
            totalAlerts: alerts.length,
            criticalAlerts: alerts.filter(a => a.severity === 'critical').length,
            activeIncidents: incidents.filter(i => !['closed', 'recovered'].includes(i.status)).length,
            mttr: dashboardMetrics.mttrHours,
            teamUtilization: '87%',
            overallPosture: 'MODERATE_RISK',
          },
          alertMetrics: {
            bySeverity: {
              critical: alerts.filter(a => a.severity === 'critical').length,
              high: alerts.filter(a => a.severity === 'high').length,
              medium: alerts.filter(a => a.severity === 'medium').length,
              low: alerts.filter(a => a.severity === 'low').length,
            },
            meanTimeToTriage: 12.5,
            meanTimeToAcknowledge: 4.2,
            falsePositiveRate: 8.3,
            escalationRate: 15.2,
          },
          incidentMetrics: {
            totalIncidents: incidents.length,
            byType: Object.entries(
              incidents.reduce((acc, i) => {
                acc[i.type] = (acc[i.type] || 0) + 1;
                return acc;
              }, {} as Record<string, number>)
            ),
            byStatus: Object.entries(
              incidents.reduce((acc, i) => {
                acc[i.status] = (acc[i.status] || 0) + 1;
                return acc;
              }, {} as Record<string, number>)
            ),
            avgResolutionTime: incidents.filter(i => i.mttr).reduce((sum, i) => sum + (i.mttr || 0), 0) / incidents.filter(i => i.mttr).length || 0,
          },
          threatHuntMetrics: {
            activeHunts: threatHunts.filter(h => h.status === 'active').length,
            completedThisPeriod: 2,
            findingsDiscovered: threatHunts.reduce((sum, h) => sum + h.findings.length, 0),
            threatsConfirmed: threatHunts.reduce((sum, h) => sum + h.threatsConfirmed, 0),
          },
          integrationHealth: {
            healthy: integrations.filter(i => i.healthStatus === 'healthy').length,
            degraded: integrations.filter(i => i.healthStatus === 'degraded').length,
            critical: integrations.filter(i => i.healthStatus === 'critical').length,
          },
          recommendations: [
            'Increase Tier 1 staffing during night shifts to reduce MTTR',
            'Review and tune Sigma rules with high false positive rates',
            'Complete Qualys VDMR integration repair',
            'Schedule tabletop exercise for ransomware scenario',
            'Update phishing awareness training based on recent campaigns',
          ],
        }, { headers: corsHeaders });
      }

      // GET /api/metrics/mttr - MTTR metrics
      if (path === '/api/metrics/mttr' && method === 'GET') {
        const resolvedIncidents = incidents.filter(i => i.mttr);
        
        return Response.json({
          period: 'last_30_days',
          overall: {
            avgMttr: resolvedIncidents.reduce((sum, i) => sum + (i.mttr || 0), 0) / resolvedIncidents.length || 0,
            medianMttr: 6.5,
            targetMttr: 4.0,
            achievement: 65,
          },
          bySeverity: {
            critical: { avg: 14.2, count: 1, target: 2.0 },
            high: { avg: 19.1, count: 2, target: 8.0 },
            medium: { avg: 4.5, count: 1, target: 24.0 },
            low: { avg: 4.5, count: 1, target: 48.0 },
          },
          byType: Object.entries(
            incidents.filter(i => i.mttr).reduce((acc, i) => {
              if (!acc[i.type]) acc[i.type] = [];
              acc[i.type].push(i.mttr || 0);
              return acc;
            }, {} as Record<string, number[]>)
          ).map(([type, values]) => ({
            type,
            avg: values.reduce((a, b) => a + b, 0) / values.length,
            min: Math.min(...values),
            max: Math.max(...values),
            count: values.length,
          })),
          trend: [
            { week: 'W49', mttr: 8.2 },
            { week: 'W50', mttr: 7.5 },
            { week: 'W51', mttr: 6.8 },
            { week: 'W52', mttr: 12.4 },
          ],
          targets: {
            critical: 2,   // hours
            high: 8,
            medium: 24,
            low: 48,
          },
          improvementActions: [
            'Implement automated containment playbooks for critical alerts',
            'Reduce handoff delays between tiers',
            'Pre-stage investigation tools and evidence collection',
            'Establish dedicated IR war room for major incidents',
          ],
        }, { headers: corsHeaders });
      }

      // GET /api/queue/work - Work queue status
      if (path === '/api/queue/work' && method === 'GET') {
        const unassignedAlerts = alerts.filter(a => !a.assignedTo);
        const pendingTriaging = alerts.filter(a => a.status === 'new');
        const inProgress = alerts.filter(a => a.status === 'in_progress');

        return Response.json({
          queue: {
            unassigned: {
              count: unassignedAlerts.length,
              items: unassignedAlerts.slice(0, 5).map(a => ({
                id: a.id,
                title: a.title,
                severity: a.severity,
                timestamp: a.timestamp,
              })),
              oldestAge: unassignedAlerts.length > 0 
                ? Math.floor((Date.now() - new Date(unassignedAlerts[0].timestamp).getTime()) / 3600000)
                : 0,
            },
            pendingTriage: {
              count: pendingTriaging.length,
              items: pendingTriaging.slice(0, 5).map(a => ({
                id: a.id,
                title: a.title,
                severity: a.severity,
                source: a.source,
              })),
            },
            inProgress: {
              count: inProgress.length,
              items: inProgress.slice(0, 5).map(a => ({
                id: a.id,
                title: a.title,
                assignedTo: a.assignedTo,
                duration: Math.floor((Date.now() - new Date(a.timestamp).getTime()) / 3600000),
              })),
            },
          },
          analystCapacity: {
            available: analysts.filter(a => a.status === 'online').length,
            utilization: 85,
            recommendedDistribution: {
              tier1: { available: 2, suggestedLoad: 15 },
              tier2: { available: 3, suggestedLoad: 8 },
              tier3: { available: 2, suggestedLoad: 3 },
            },
          },
          slaStatus: {
            critical: { target: '15 min', breached: alerts.filter(a => a.severity === 'critical' && a.status === 'new').length },
            high: { target: '1 hour', breached: alerts.filter(a => a.severity === 'high' && a.status === 'new').length },
            medium: { target: '4 hours', breached: alerts.filter(a => a.severity === 'medium' && a.status === 'new').length },
          },
          autoAssignSuggestions: unassignedAlerts.slice(0, 3).map(alert => ({
            alertId: alert.id,
            suggestedAnalyst: analysts.find(a => a.status === 'online' && a.role !== 'SOC_Manager')?.name || 'unavailable',
            reason: 'Available analyst with matching skill set',
          })),
        }, { headers: corsHeaders });
      }

      // Default 404
      return Response.json({ 
        error: 'Endpoint not found', 
        code: 404,
        availableEndpoints: [
          'GET /',
          'GET /api/health',
          'GET /api/dashboard',
          'GET /api/alerts',
          'GET /api/alerts/:id',
          'PUT /api/alerts/:id/triage',
          'PUT /api/alerts/:id/escalate',
          'GET /api/incidents',
          'POST /api/incidents/create',
          'GET /api/incidents/:id',
          'PUT /api/incidents/:id/update',
          'GET /api/siem/events',
          'POST /api/siem/query',
          'GET /api/threat-hunts',
          'POST /api/threat-hunts/create',
          'GET /api/playbooks',
          'POST /api/playbooks/execute',
          'GET /api/detections/rules',
          'POST /api/detections/create',
          'GET /api/integrations',
          'POST /api/integrations/add',
          'GET /api/analysts',
          'GET /api/reports/soc',
          'GET /api/metrics/mttr',
          'GET /api/queue/work',
        ]
      }, { status: 404, headers: corsHeaders });

    } catch (error) {
      return Response.json({
        error: 'Internal server error',
        message: error instanceof Error ? error.message : 'Unknown error',
        timestamp: new Date().toISOString(),
      }, { status: 500, headers: corsHeaders });
    }
  },
});

console.log(`
╔══════════════════════════════════════════════════════════════╗
║                                                              ║
║     🔵 BLUE TEAM DEFENDER - SOC AUTOMATION PLATFORM         ║
║     Security Operations Center Defense System               ║
║                                                              ║
║     Server running on port: ${PORT}                            ║
║     Health Check: http://localhost:${PORT}/api/health           ║
║     Endpoints: 25+ REST APIs                                 ║
║                                                              ║
║     Features:                                                ║
║     • Alert Management & Triage                              ║
║     • Incident Response Automation                           ║
║     • SIEM Event Correlation                                ║
║     • Threat Hunting Operations                             ║
║     • SOAR Playbook Execution                               ║
║     • Detection Rule Management                             ║
║     • Security Tool Integrations                            ║
║     • Analyst Performance Tracking                          ║
║     • MTTR Analytics                                        ║
║     • Work Queue Management                                 ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝
`);
