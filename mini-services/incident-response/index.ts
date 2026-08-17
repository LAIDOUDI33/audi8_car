/**
 * Incident Response Hub - Automated Incident Response Platform
 * Port: 3185
 * Features: Playbooks, Evidence Management, Workflow Automation
 */

import { serve } from "bun";

const PORT = 3185;

// ===== TYPES =====
interface Incident {
  id: string;
  title: string;
  description: string;
  type: IncidentType;
  severity: Severity;
  status: Status;
  priority: Priority;
  assignedTo: string | null;
  assigneeName?: string;
  source: string;
  phase: NISTPhase;
  createdAt: string;
  updatedAt: string;
  resolvedAt?: string;
  timeline: TimelineEvent[];
  comments: Comment[];
  evidence: string[];
  tasks: string[];
  tags: string[];
  iocCount: number;
  affectedAssets: number;
  businessImpact: 'low' | 'medium' | 'high' | 'critical';
}

type IncidentType = 'Malware' | 'Data Breach' | 'DDoS' | 'Insider Threat' | 'APT' | 'Phishing' | 'Ransomware' | 'Unauthorized Access';
type Severity = 'critical' | 'high' | 'medium' | 'low';
type Status = 'new' | 'triage' | 'investigation' | 'containment' | 'eradication' | 'recovery' | 'closed';
type Priority = 'P1' | 'P2' | 'P3' | 'P4';
type NISTPhase = 'preparation' | 'detection' | 'analysis' | 'containment' | 'eradication' | 'recovery' | 'lessons-learned';

interface TimelineEvent {
  id: string;
  timestamp: string;
  type: 'status_change' | 'action' | 'evidence' | 'comment' | 'assignment' | 'playbook_execution' | 'alert';
  description: string;
  author: string;
  metadata?: Record<string, unknown>;
}

interface Comment {
  id: string;
  author: string;
  content: string;
  timestamp: string;
  isInternal: boolean;
}

interface Evidence {
  id: string;
  incidentId: string;
  name: string;
  type: 'file' | 'screenshot' | 'log' | 'network_capture' | 'memory_dump' | 'disk_image' | 'metadata';
  description: string;
  hash: string;
  size: number;
  collectedBy: string;
  collectedAt: string;
  chainOfCustody: CustodyEntry[];
  status: 'preserved' | 'analyzing' | 'archived';
  location: string;
}

interface CustodyEntry {
  action: 'collected' | 'transferred' | 'analyzed' | 'archived';
  performedBy: string;
  timestamp: string;
  notes: string;
}

interface Task {
  id: string;
  incidentId: string;
  title: string;
  description: string;
  status: 'pending' | 'in_progress' | 'completed' | 'blocked';
  priority: Priority;
  assignedTo: string;
  assigneeName: string;
  dueDate: string;
  completedAt?: string;
  playbookStep?: number;
  dependencies: string[];
}

interface Playbook {
  id: string;
  name: string;
  description: string;
  category: string;
  version: string;
  steps: PlaybookStep[];
  estimatedDuration: number;
  autoExecute: boolean;
  lastUpdated: string;
}

interface PlaybookStep {
  stepNumber: number;
  title: string;
  description: string;
  type: 'manual' | 'automated' | 'conditional';
  actions: string[];
  expectedOutcome: string;
  durationMinutes: number;
  dependencies: number[];
}

interface Alert {
  id: string;
  source: string;
  title: string;
  description: string;
  severity: Severity;
  status: 'active' | 'acknowledged' | 'resolved' | 'false_positive';
  ruleName: string;
  rawLog: string;
  timestamp: string;
  incidentId?: string;
  iocs: IOC[];
}

interface IOC {
  type: 'ip' | 'domain' | 'hash' | 'url' | 'email';
  value: string;
  confidence: number;
}

// ===== MOCK DATA =====

let incidents: Incident[] = [
  {
    id: 'INC-2024-001',
    title: 'Ransomware Attack - Finance Department',
    description: 'LockBit variant detected on multiple workstations in finance department. Initial access via phishing email with malicious Excel macro.',
    type: 'Ransomware',
    severity: 'critical',
    status: 'containment',
    priority: 'P1',
    assignedTo: 'analyst01',
    assigneeName: 'Sarah Chen',
    source: 'EDR Alert',
    phase: 'containment',
    createdAt: '2024-12-15T08:23:00Z',
    updatedAt: '2024-12-15T14:45:00Z',
    timeline: [
      { id: 't1', timestamp: '2024-12-15T08:23:00Z', type: 'alert', description: 'EDR detected ransomware execution on FIN-WS-012', author: 'System', metadata: { alertId: 'ALT-001' } },
      { id: 't2', timestamp: '2024-12-15T08:25:00Z', type: 'status_change', description: 'Incident created and escalated to P1', author: 'Auto-Triage' },
      { id: 't3', timestamp: '2024-12-15T08:30:00Z', type: 'assignment', description: 'Assigned to Sarah Chen (Senior IR Analyst)', author: 'IR Manager' },
      { id: 't4', timestamp: '2024-12-15T09:15:00Z', type: 'action', description: 'Network isolation initiated for affected subnet 10.1.50.0/24', author: 'Sarah Chen' },
      { id: 't5', timestamp: '2024-12-15T10:30:00Z', type: 'playbook_execution', description: 'Ransomware Containment Playbook execution started', author: 'System' },
      { id: 't6', timestamp: '2024-12-15T11:00:00Z', type: 'evidence', description: 'Memory dump collected from FIN-WS-012', author: 'Forensics Team' },
      { id: 't7', timestamp: '2024-12-15T14:45:00Z', type: 'comment', description: 'Identified initial infection vector - malicious macro in invoice document', author: 'Sarah Chen' }
    ],
    comments: [
      { id: 'c1', author: 'Sarah Chen', content: 'Initial analysis shows LockBit 3.0 variant. Encryption in progress on 12 systems.', timestamp: '2024-12-15T09:00:00Z', isInternal: true },
      { id: 'c2', author: 'Mike Johnson', content: 'Backup verification complete. Last good backup from 2AM is intact.', timestamp: '2024-12-15T11:30:00Z', isInternal: false }
    ],
    evidence: ['EVD-001', 'EVD-002', 'EVD-003'],
    tasks: ['TSK-001', 'TSK-002', 'TSK-003', 'TSK-004'],
    tags: ['ransomware', 'lockbit', 'finance', 'critical'],
    iocCount: 47,
    affectedAssets: 12,
    businessImpact: 'critical'
  },
  {
    id: 'INC-2024-002',
    title: 'Data Exfiltration Attempt - Customer Database',
    description: 'Unusual data transfer patterns detected from database server DB-PROD-01. Potential insider threat or compromised credentials.',
    type: 'Insider Threat',
    severity: 'high',
    status: 'investigation',
    priority: 'P1',
    assignedTo: 'analyst02',
    assigneeName: 'Mike Johnson',
    source: 'DLP Alert',
    phase: 'analysis',
    createdAt: '2024-12-14T22:15:00Z',
    updatedAt: '2024-12-15T10:30:00Z',
    timeline: [
      { id: 't8', timestamp: '2024-12-14T22:15:00Z', type: 'alert', description: 'DLP policy violation: Large data transfer to personal cloud storage', author: 'System' },
      { id: 't9', timestamp: '2024-12-14T22:20:00Z', type: 'status_change', description: 'Incident created and assigned P1 priority', author: 'Auto-Triage' },
      { id: 't10', timestamp: '2024-12-14T23:00:00Z', type: 'assignment', description: 'Assigned to Mike Johnson', author: 'IR Manager' },
      { id: 't11', timestamp: '2024-12-15T02:30:00Z', type: 'action', description: 'User account temporarily suspended pending investigation', author: 'Mike Johnson' },
      { id: 't12', timestamp: '2024-12-15T10:30:00Z', type: 'comment', description: 'Interview scheduled with employee for tomorrow 9AM', author: 'Mike Johnson' }
    ],
    comments: [
      { id: 'c3', author: 'Mike Johnson', content: 'User account john.doe@company.com involved. 2.3GB of customer PII accessed in last 48 hours.', timestamp: '2024-12-14T23:15:00Z', isInternal: true }
    ],
    evidence: ['EVD-004', 'EVD-005'],
    tasks: ['TSK-005', 'TSK-006', 'TSK-007'],
    tags: ['insider-threat', 'dlp', 'data-exfil', 'pii'],
    iocCount: 23,
    affectedAssets: 1,
    businessImpact: 'high'
  },
  {
    id: 'INC-2024-003',
    title: 'DDoS Attack Against Public API',
    description: 'Sustained DDoS attack targeting public API endpoint. Volume approximately 45Gbps, primarily UDP amplification.',
    type: 'DDoS',
    severity: 'high',
    status: 'containment',
    priority: 'P1',
    assignedTo: 'analyst03',
    assigneeName: 'Alex Rivera',
    source: 'Network Monitoring',
    phase: 'containment',
    createdAt: '2024-12-15T06:00:00Z',
    updatedAt: '2024-12-15T12:00:00Z',
    timeline: [
      { id: 't13', timestamp: '2024-12-15T06:00:00Z', type: 'alert', description: 'DDoS detection triggered - traffic threshold exceeded', author: 'System' },
      { id: 't14', timestamp: '2024-12-15T06:05:00Z', type: 'action', description: 'Cloudflare mitigation activated', author: 'Auto-Response' },
      { id: 't15', timestamp: '2024-12-15T07:00:00Z', type: 'assignment', description: 'Assigned to Alex Rivera', author: 'NOC Manager' },
      { id: 't16', timestamp: '2024-12-15T12:00:00Z', type: 'comment', description: 'Attack volume decreasing. Origin server stable.', author: 'Alex Rivera' }
    ],
    comments: [],
    evidence: ['EVD-006'],
    tasks: ['TSK-008', 'TSK-009'],
    tags: ['ddos', 'api', 'udp-amplification', 'cloudflare'],
    iocCount: 156,
    affectedAssets: 3,
    businessImpact: 'medium'
  },
  {
    id: 'INC-2024-004',
    title: 'APT Activity Detected - Lateral Movement',
    description: 'Suspicious lateral movement activity consistent with APT29 TTPs. Multiple authentication anomalies detected.',
    type: 'APT',
    severity: 'critical',
    status: 'investigation',
    priority: 'P1',
    assignedTo: 'analyst01',
    assigneeName: 'Sarah Chen',
    source: 'SIEM Correlation',
    phase: 'analysis',
    createdAt: '2024-12-13T03:45:00Z',
    updatedAt: '2024-12-15T08:00:00Z',
    timeline: [
      { id: 't17', timestamp: '2024-12-13T03:45:00Z', type: 'alert', description: 'SIEM correlation rule fired: APT29 Indicators', author: 'System' },
      { id: 't18', timestamp: '2024-12-13T04:00:00Z', type: 'status_change', description: 'Incident escalated to IR team', author: 'SOC Tier 2' },
      { id: 't19', timestamp: '2024-12-13T06:00:00Z', type: 'assignment', description: 'Assigned to Sarah Chen - Lead IR Analyst', author: 'CISO' },
      { id: 't20', timestamp: '2024-12-14T10:00:00Z', type: 'action', description: 'Enhanced monitoring deployed across AD infrastructure', author: 'Sarah Chen' },
      { id: 't21', timestamp: '2024-12-15T08:00:00Z', type: 'evidence', description: 'Full packet capture enabled on core switches', author: 'Network Team' }
    ],
    comments: [
      { id: 'c4', author: 'Sarah Chen', content: 'High confidence this is a sophisticated actor. Recommend engaging threat intelligence team.', timestamp: '2024-12-13T10:00:00Z', isInternal: true },
      { id: 'c5', author: 'CISO', content: 'External IR firm notified. Engagement letter being prepared.', timestamp: '2024-12-14T09:00:00Z', isInternal: false }
    ],
    evidence: ['EVD-007', 'EVD-008', 'EVD-009', 'EVD-010'],
    tasks: ['TSK-010', 'TSK-011', 'TSK-012', 'TSK-013', 'TSK-014'],
    tags: ['apt', 'apt29', 'lateral-movement', 'critical', 'nation-state'],
    iocCount: 89,
    affectedAssets: 8,
    businessImpact: 'critical'
  },
  {
    id: 'INC-2024-005',
    title: 'Malware Infection - Emotet Variant',
    description: 'Emotet banking trojan detected on marketing department workstation. Spread via malicious Word document attachment.',
    type: 'Malware',
    severity: 'medium',
    status: 'eradication',
    priority: 'P2',
    assignedTo: 'analyst04',
    assigneeName: 'Emily Watson',
    source: 'AV Alert',
    phase: 'eradication',
    createdAt: '2024-12-14T16:30:00Z',
    updatedAt: '2024-12-15T11:00:00Z',
    timeline: [
      { id: 't22', timestamp: '2024-12-14T16:30:00Z', type: 'alert', description: 'Antivirus detected Emotet variant', author: 'System' },
      { id: 't23', timestamp: '2024-12-14T17:00:00Z', type: 'assignment', description: 'Assigned to Emily Watson', author: 'Auto-Assign' },
      { id: 't24', timestamp: '2024-12-15T09:00:00Z', type: 'action', description: 'Infected system isolated and reimaged', author: 'Emily Watson' },
      { id: 't25', timestamp: '2024-12-15T11:00:00Z', type: 'action', description: 'Email campaign identified and blocked at gateway', author: 'Email Security Team' }
    ],
    comments: [
      { id: 'c6', author: 'Emily Watson', content: 'Only one system infected. Quick containment successful.', timestamp: '2024-12-15T09:30:00Z', isInternal: false }
    ],
    evidence: ['EVD-011'],
    tasks: ['TSK-015', 'TSK-016'],
    tags: ['malware', 'emotet', 'banking-trojan'],
    iocCount: 12,
    affectedAssets: 1,
    businessImpact: 'low'
  },
  {
    id: 'INC-2024-006',
    title: 'Unauthorized VPN Access',
    description: 'Multiple failed VPN login attempts followed by successful authentication using legitimate but potentially compromised credentials.',
    type: 'Unauthorized Access',
    severity: 'high',
    status: 'triage',
    priority: 'P2',
    assignedTo: null,
    source: 'IAM Alerts',
    phase: 'detection',
    createdAt: '2024-12-15T13:00:00Z',
    updatedAt: '2024-12-15T13:00:00Z',
    timeline: [
      { id: 't26', timestamp: '2024-12-15T13:00:00Z', type: 'alert', description: 'Anomalous VPN login pattern detected', author: 'System' },
      { id: 't27', timestamp: '2024-12-15T13:05:00Z', type: 'status_change', description: 'Awaiting triage assignment', author: 'System' }
    ],
    comments: [],
    evidence: [],
    tasks: [],
    tags: ['vpn', 'unauthorized-access', 'credentials'],
    iocCount: 5,
    affectedAssets: 0,
    businessImpact: 'medium'
  },
  {
    id: 'INC-2024-007',
    title: 'Phishing Campaign - Executive Targeting',
    description: 'Sophisticated spear-phishing campaign targeting C-suite executives. Business email compromise indicators present.',
    type: 'Phishing',
    severity: 'high',
    status: 'investigation',
    priority: 'P2',
    assignedTo: 'analyst02',
    assigneeName: 'Mike Johnson',
    source: 'Email Gateway',
    phase: 'analysis',
    createdAt: '2024-12-14T09:00:00Z',
    updatedAt: '2024-12-15T07:30:00Z',
    timeline: [
      { id: 't28', timestamp: '2024-12-14T09:00:00Z', type: 'alert', description: 'BEC indicators detected in executive emails', author: 'Email Gateway' },
      { id: 't29', timestamp: '2024-12-14T09:30:00Z', type: 'assignment', description: 'Assigned to Mike Johnson', author: 'SOC Lead' },
      { id: 't30', timestamp: '2024-12-15T07:30:00Z', type: 'action', description: 'Additional email rules deployed for sender domain', author: 'Mike Johnson' }
    ],
    comments: [
      { id: 'c7', author: 'Mike Johnson', content: '15 executives targeted. 3 clicked link but did not enter credentials.', timestamp: '2024-12-14T14:00:00Z', isInternal: false }
    ],
    evidence: ['EVD-012', 'EVD-013'],
    tasks: ['TSK-017', 'TSK-018'],
    tags: ['phishing', 'bec', 'executive', 'spear-phishing'],
    iocCount: 28,
    affectedAssets: 3,
    businessImpact: 'medium'
  },
  {
    id: 'INC-2024-008',
    title: 'Data Breach - Customer Portal',
    description: 'Potential SQL injection vulnerability exploited in legacy customer portal. Database logs show unauthorized queries.',
    type: 'Data Breach',
    severity: 'critical',
    status: 'containment',
    priority: 'P1',
    assignedTo: 'analyst03',
    assigneeName: 'Alex Rivera',
    source: 'WAF Logs',
    phase: 'containment',
    createdAt: '2024-12-15T04:30:00Z',
    updatedAt: '2024-12-15T15:00:00Z',
    timeline: [
      { id: 't31', timestamp: '2024-12-15T04:30:00Z', type: 'alert', description: 'WAF blocked SQL injection attempts, some may have bypassed', author: 'System' },
      { id: 't32', timestamp: '2024-12-15T05:00:00Z', type: 'status_change', description: 'Critical incident declared', author: 'On-call Engineer' },
      { id: 't33', timestamp: '2024-12-15T05:30:00Z', type: 'assignment', description: 'Assigned to Alex Rivera', author: 'IR Manager' },
      { id: 't34', timestamp: '2024-12-15T06:00:00Z', type: 'action', description: 'Customer portal taken offline for forensic analysis', author: 'Alex Rivera' },
      { id: 't35', timestamp: '2024-12-15T15:00:00Z', type: 'evidence', description: 'Database audit logs exported for analysis', author: 'DBA Team' }
    ],
    comments: [
      { id: 'c8', author: 'Alex Rivera', content: 'Estimating 50,000 customer records potentially exposed. Legal team notified.', timestamp: '2024-12-15T10:00:00Z', isInternal: true }
    ],
    evidence: ['EVD-014', 'EVD-015', 'EVD-016'],
    tasks: ['TSK-019', 'TSK-020', 'TSK-021', 'TSK-022'],
    tags: ['data-breach', 'sql-injection', 'customer-data', 'gdpr'],
    iocCount: 34,
    affectedAssets: 50000,
    businessImpact: 'critical'
  }
];

let evidenceList: Evidence[] = [
  {
    id: 'EVD-001',
    incidentId: 'INC-2024-001',
    name: 'Memory Dump - FIN-WS-012',
    type: 'memory_dump',
    description: 'Full memory acquisition from primary infected workstation',
    hash: 'sha256:a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456',
    size: 16777216,
    collectedBy: 'Forensics Team',
    collectedAt: '2024-12-15T11:00:00Z',
    chainOfCustody: [
      { action: 'collected', performedBy: 'Forensics Team', timestamp: '2024-12-15T11:00:00Z', notes: 'Initial collection using FTK Imager' },
      { action: 'transferred', performedBy: 'Forensics Team', timestamp: '2024-12-15T11:30:00Z', notes: 'Transferred to evidence server' }
    ],
    status: 'analyzing',
    location: '/evidence/INC-2024-001/memory/FIN-WS-012.mem'
  },
  {
    id: 'EVD-002',
    incidentId: 'INC-2024-001',
    name: 'Ransomware Sample',
    type: 'file',
    description: 'Extracted ransomware executable for analysis',
    hash: 'sha256:b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef1234567',
    size: 2048576,
    collectedBy: 'Malware Analysis Team',
    collectedAt: '2024-12-15T09:30:00Z',
    chainOfCustody: [
      { action: 'collected', performedBy: 'Sarah Chen', timestamp: '2024-12-15T09:30:00Z', notes: 'Quarantined from infected system' },
      { action: 'transferred', performedBy: 'Sarah Chen', timestamp: '2024-12-15T10:00:00Z', notes: 'Sent to sandbox environment' }
    ],
    status: 'analyzing',
    location: '/evidence/INC-2024-001/malware/lockbit_sample.exe'
  },
  {
    id: 'EVD-003',
    incidentId: 'INC-2024-001',
    name: 'Network Capture - Attack Window',
    type: 'network_capture',
    description: 'PCAP of network traffic during initial compromise',
    hash: 'sha256:c3d4e5f6789012345678901234567890abcdef1234567890abcdef12345678',
    size: 524288000,
    collectedBy: 'Network Team',
    collectedAt: '2024-12-15T08:45:00Z',
    chainOfCustody: [
      { action: 'collected', performedBy: 'Network Team', timestamp: '2024-12-15T08:45:00Z', notes: 'SPAN port capture initiated' }
    ],
    status: 'preserved',
    location: '/evidence/INC-2024-001/network/attack_window.pcap'
  },
  {
    id: 'EVD-004',
    incidentId: 'INC-2024-002',
    name: 'DLP Alert Logs',
    type: 'log',
    description: 'Complete DLP alert logs for data transfer events',
    hash: 'sha256:d4e5f6789012345678901234567890abcdef1234567890abcdef123456789',
    size: 1048576,
    collectedBy: 'DLP System',
    collectedAt: '2024-12-14T22:20:00Z',
    chainOfCustody: [
      { action: 'collected', performedBy: 'DLP System', timestamp: '2024-12-14T22:20:00Z', notes: 'Automatic log export' }
    ],
    status: 'analyzing',
    location: '/evidence/INC-2024-002/logs/dlp_alerts.json'
  },
  {
    id: 'EVD-005',
    incidentId: 'INC-2024-002',
    name: 'User Activity Report',
    type: 'metadata',
    description: 'Complete user activity report for suspect account',
    hash: 'sha256:e5f6789012345678901234567890abcdef1234567890abcdef1234567890a',
    size: 2097152,
    collectedBy: 'IAM System',
    collectedAt: '2024-12-14T23:00:00Z',
    chainOfCustody: [
      { action: 'collected', performedBy: 'IAM System', timestamp: '2024-12-14T23:00:00Z', notes: 'Generated from SIEM correlation' }
    ],
    status: 'analyzing',
    location: '/evidence/INC-2024-002/reports/user_activity.pdf'
  },
  {
    id: 'EVD-006',
    incidentId: 'INC-2024-003',
    name: 'DDoS Traffic Sample',
    type: 'network_capture',
    description: 'Sample of attack traffic for analysis',
    hash: 'sha256:f6789012345678901234567890abcdef1234567890abcdef1234567890ab',
    size: 104857600,
    collectedBy: 'Network Operations',
    collectedAt: '2024-12-15T06:30:00Z',
    chainOfCustody: [
      { action: 'collected', performedBy: 'Network Operations', timestamp: '2024-12-15T06:30:00Z', notes: 'Edge router capture' }
    ],
    status: 'preserved',
    location: '/evidence/INC-2024-003/network/ddos_sample.pcap'
  },
  {
    id: 'EVD-007',
    incidentId: 'INC-2024-004',
    name: 'AD Audit Logs',
    type: 'log',
    description: 'Active Directory authentication logs showing anomalous activity',
    hash: 'sha256:789012345678901234567890abcdef1234567890abcdef1234567890abcde',
    size: 15728640,
    collectedBy: 'AD Team',
    collectedAt: '2024-12-13T05:00:00Z',
    chainOfCustody: [
      { action: 'collected', performedBy: 'AD Team', timestamp: '2024-12-13T05:00:00Z', notes: 'Exported from DC01' }
    ],
    status: 'analyzing',
    location: '/evidence/INC-2024-004/logs/ad_audit.csv'
  },
  {
    id: 'EVD-008',
    incidentId: 'INC-2024-004',
    name: 'PowerShell Script Artifact',
    type: 'file',
    description: 'Malicious PowerShell script recovered from workstation',
    hash: 'sha256:89012345678901234567890abcdef1234567890abcdef1234567890abcdef',
    size: 4096,
    collectedBy: 'Endpoint Forensics',
    collectedAt: '2024-12-13T12:00:00Z',
    chainOfCustody: [
      { action: 'collected', performedBy: 'Endpoint Forensics', timestamp: '2024-12-13T12:00:00Z', notes: 'Recovered from USRTEMP' }
    ],
    status: 'analyzing',
    location: '/evidence/INC-2024-004/artifacts/malicious.ps1'
  },
  {
    id: 'EVD-009',
    incidentId: 'INC-2024-004',
    name: 'Disk Image - Domain Controller',
    type: 'disk_image',
    description: 'Forensic image of secondary domain controller',
    hash: 'sha256:9012345678901234567890abcdef1234567890abcdef1234567890abcdef1',
    size: 107374182400,
    collectedBy: 'Forensics Team',
    collectedAt: '2024-12-14T02:00:00Z',
    chainOfCustody: [
      { action: 'collected', performedBy: 'Forensics Team', timestamp: '2024-12-14T02:00:00Z', notes: 'FTK Imager - physical capture' },
      { action: 'transferred', performedBy: 'Forensics Team', timestamp: '2024-12-14T06:00:00Z', notes: 'Verified hash match after transfer' }
    ],
    status: 'preserved',
    location: '/evidence/INC-2024-004/images/DC02.E01'
  },
  {
    id: 'EVD-010',
    incidentId: 'INC-2024-004',
    name: 'Full Packet Capture - Week',
    type: 'network_capture',
    description: 'Complete PCAP collection for investigation period',
    hash: 'sha256:012345678901234567890abcdef1234567890abcdef1234567890abcdef12',
    size: 536870912000,
    collectedBy: 'Network Team',
    collectedAt: '2024-12-14T08:00:00Z',
    chainOfCustody: [
      { action: 'collected', performedBy: 'Network Team', timestamp: '2024-12-14T08:00:00Z', notes: 'Core switch SPAN' }
    ],
    status: 'preserved',
    location: '/evidence/INC-2024-004/network/week_capture.pcap'
  },
  {
    id: 'EVD-011',
    incidentId: 'INC-2024-005',
    name: 'Malicious Document',
    type: 'file',
    description: 'Original phishing document containing Emotet dropper',
    hash: 'sha256:12345678901234567890abcdef1234567890abcdef1234567890abcdef123',
    size: 245760,
    collectedBy: 'Email Security',
    collectedAt: '2024-12-14T17:00:00Z',
    chainOfCustody: [
      { action: 'collected', performedBy: 'Email Security', timestamp: '2024-12-14T17:00:00Z', notes: 'Quarantined from user inbox' }
    ],
    status: 'analyzing',
    location: '/evidence/INC-2024-005/malware/invoice.docm'
  },
  {
    id: 'EVD-012',
    incidentId: 'INC-2024-007',
    name: 'Phishing Email Headers',
    type: 'metadata',
    description: 'Full headers of BEC phishing email',
    hash: 'sha256:2345678901234567890abcdef1234567890abcdef1234567890abcdef1234',
    size: 8192,
    collectedBy: 'Email Gateway',
    collectedAt: '2024-12-14T09:15:00Z',
    chainOfCustody: [
      { action: 'collected', performedBy: 'Email Gateway', timestamp: '2024-12-14T09:15:00Z', notes: 'Automatic preservation' }
    ],
    status: 'analyzing',
    location: '/evidence/INC-2024-007/email/bec_headers.eml'
  },
  {
    id: 'EVD-013',
    incidentId: 'INC-2024-007',
    name: 'Phishing Email Screenshot',
    type: 'screenshot',
    description: 'Screenshot of rendered phishing email',
    hash: 'sha256:345678901234567890abcdef1234567890abcdef1234567890abcdef12345',
    size: 256000,
    collectedBy: 'SOC Analyst',
    collectedAt: '2024-12-14T10:00:00Z',
    chainOfCustody: [
      { action: 'collected', performedBy: 'SOC Analyst', timestamp: '2024-12-14T10:00:00Z', notes: 'Captured for report' }
    ],
    status: 'preserved',
    location: '/evidence/INC-2024-007/screenshots/email_render.png'
  },
  {
    id: 'EVD-014',
    incidentId: 'INC-2024-008',
    name: 'Web Application Logs',
    type: 'log',
    description: 'IIS access logs showing SQL injection attempts',
    hash: 'sha256:45678901234567890abcdef1234567890abcdef1234567890abcdef123456',
    size: 52428800,
    collectedBy: 'Web Server Team',
    collectedAt: '2024-12-15T05:00:00Z',
    chainOfCustody: [
      { action: 'collected', performedBy: 'Web Server Team', timestamp: '2024-12-15T05:00:00Z', notes: 'Exported before taking offline' }
    ],
    status: 'analyzing',
    location: '/evidence/INC-2024-008/logs/iis_access.log'
  },
  {
    id: 'EVD-015',
    incidentId: 'INC-2024-008',
    name: 'Database Query Logs',
    type: 'log',
    description: 'SQL Server audit log showing unauthorized queries',
    hash: 'sha256:5678901234567890abcdef1234567890abcdef1234567890abcdef1234567',
    size: 33554432,
    collectedBy: 'DBA Team',
    collectedAt: '2024-12-15T14:00:00Z',
    chainOfCustody: [
      { action: 'collected', performedBy: 'DBA Team', timestamp: '2024-12-15T14:00:00Z', notes: 'Audit trail extraction' }
    ],
    status: 'analyzing',
    location: '/evidence/INC-2024-008/logs/sql_audit.log'
  },
  {
    id: 'EVD-016',
    incidentId: 'INC-2024-008',
    name: 'Affected Database Backup',
    type: 'disk_image',
    description: 'Forensic backup of compromised database',
    hash: 'sha256:678901234567890abcdef1234567890abcdef1234567890abcdef12345678',
    size: 21474836480,
    collectedBy: 'DBA Team',
    collectedAt: '2024-12-15T15:00:00Z',
    chainOfCustody: [
      { action: 'collected', performedBy: 'DBA Team', timestamp: '2024-12-15T15:00:00Z', notes: 'Native backup for forensics' }
    ],
    status: 'preserved',
    location: '/evidence/INC-2024-008/database/customer_db.bak'
  }
];

let taskList: Task[] = [
  // Ransomware Incident Tasks
  { id: 'TSK-001', incidentId: 'INC-2024-001', title: 'Isolate affected systems', description: 'Network isolation of all infected workstations', status: 'completed', priority: 'P1', assignedTo: 'analyst01', assigneeName: 'Sarah Chen', dueDate: '2024-12-15T10:00:00Z', completedAt: '2024-12-15T09:15:00Z', playbookStep: 1, dependencies: [] },
  { id: 'TSK-002', incidentId: 'INC-2024-001', title: 'Collect forensic images', description: 'Acquire disk images from all affected systems', status: 'in_progress', priority: 'P1', assignedTo: 'forensics01', assigneeName: 'Tom Wilson', dueDate: '2024-12-15T18:00:00Z', playbookStep: 2, dependencies: ['TSK-001'] },
  { id: 'TSK-003', incidentId: 'INC-2024-001', title: 'Identify patient zero', description: 'Trace initial infection vector and entry point', status: 'pending', priority: 'P1', assignedTo: 'analyst01', assigneeName: 'Sarah Chen', dueDate: '2024-12-16T10:00:00Z', playbookStep: 3, dependencies: ['TSK-002'] },
  { id: 'TSK-004', incidentId: 'INC-2024-001', title: 'Coordinate decryption efforts', description: 'Work with vendors on potential decryptor availability', status: 'pending', priority: 'P2', assignedTo: 'ir-manager', assigneeName: 'Lisa Park', dueDate: '2024-12-17T12:00:00Z', dependencies: [] },
  
  // Insider Threat Tasks
  { id: 'TSK-005', incidentId: 'INC-2024-002', title: 'Preserve user activity logs', description: 'Export all activity logs for subject account', status: 'completed', priority: 'P1', assignedTo: 'analyst02', assigneeName: 'Mike Johnson', dueDate: '2024-12-15T00:00:00Z', completedAt: '2024-12-14T23:30:00Z', dependencies: [] },
  { id: 'TSK-006', incidentId: 'INC-2024-002', title: 'Conduct interview', description: 'Formal interview with subject employee', status: 'pending', priority: 'P1', assignedTo: 'hr-security', assigneeName: 'James Lee', dueDate: '2024-12-16T10:00:00Z', dependencies: ['TSK-005'] },
  { id: 'TSK-007', incidentId: 'INC-2024-002', title: 'Legal review', description: 'Engage legal counsel for next steps', status: 'in_progress', priority: 'P2', assignedTo: 'legal', assigneeName: 'Jennifer Adams', dueDate: '2024-12-16T16:00:00Z', dependencies: [] },
  
  // DDoS Tasks
  { id: 'TSK-008', incidentId: 'INC-2024-003', title: 'Verify mitigation effectiveness', description: 'Confirm Cloudflare rules are blocking attack traffic', status: 'completed', priority: 'P1', assignedTo: 'analyst03', assigneeName: 'Alex Rivera', dueDate: '2024-12-15T08:00:00Z', completedAt: '2024-12-15T07:30:00Z', dependencies: [] },
  { id: 'TSK-009', incidentId: 'INC-2024-003', title: 'Post-incident analysis', description: 'Analyze attack vectors and improve defenses', status: 'pending', priority: 'P3', assignedTo: 'analyst03', assigneeName: 'Alex Rivera', dueDate: '2024-12-17T12:00:00Z', dependencies: ['TSK-008'] },
  
  // APT Tasks
  { id: 'TSK-010', incidentId: 'INC-2024-004', title: 'Scope compromise assessment', description: 'Identify all potentially compromised systems', status: 'in_progress', priority: 'P1', assignedTo: 'analyst01', assigneeName: 'Sarah Chen', dueDate: '2024-12-16T08:00:00Z', playbookStep: 1, dependencies: [] },
  { id: 'TSK-011', incidentId: 'INC-2024-004', title: 'Hunt for persistence mechanisms', description: 'Search for backdoors, scheduled tasks, services', status: 'pending', priority: 'P1', assignedTo: 'analyst01', assigneeName: 'Sarah Chen', dueDate: '2024-12-17T12:00:00Z', playbookStep: 2, dependencies: ['TSK-010'] },
  { id: 'TSK-012', incidentId: 'INC-2024-004', title: 'Credential audit', description: 'Force password reset for all privileged accounts', status: 'pending', priority: 'P1', assignedTo: 'iam-team', assigneeName: 'IAM Admin', dueDate: '2024-12-16T10:00:00Z', dependencies: [] },
  { id: 'TSK-013', incidentId: 'INC-2024-004', title: 'External IR coordination', description: 'Mandiant engagement management', status: 'in_progress', priority: 'P1', assignedTo: 'ciso', assigneeName: 'Robert Chang', dueDate: '2024-12-20T18:00:00Z', dependencies: [] },
  { id: 'TSK-014', incidentId: 'INC-2024-004', title: 'Executive briefings', description: 'Prepare and deliver status updates to leadership', status: 'pending', priority: 'P2', assignedTo: 'ciso', assigneeName: 'Robert Chang', dueDate: '2024-12-16T14:00:00Z', dependencies: ['TSK-010'] },
  
  // Malware Tasks
  { id: 'TSK-015', incidentId: 'INC-2024-005', title: 'Complete system reimage', description: 'Rebuild infected workstation from clean image', status: 'completed', priority: 'P2', assignedTo: 'helpdesk', assigneeName: 'IT Support', dueDate: '2024-12-15T12:00:00Z', completedAt: '2024-12-15T10:00:00Z', dependencies: [] },
  { id: 'TSK-016', incidentId: 'INC-2024-005', title: 'User security awareness training', description: 'Mandatory training for affected user', status: 'pending', priority: 'P3', assignedTo: 'awareness', assigneeName: 'Training Team', dueDate: '2024-12-20T12:00:00Z', dependencies: ['TSK-015'] },
  
  // Phishing Tasks
  { id: 'TSK-017', incidentId: 'INC-2024-007', title: 'Block sender domains', description: 'Add malicious domains to blocklist', status: 'completed', priority: 'P1', assignedTo: 'email-admin', assigneeName: 'Email Admin', dueDate: '2024-12-14T12:00:00Z', completedAt: '2024-12-14T10:00:00Z', dependencies: [] },
  { id: 'TSK-018', incidentId: 'INC-2024-007', title: 'Brief targeted executives', description: 'Security awareness briefing for targets', status: 'in_progress', priority: 'P2', assignedTo: 'analyst02', assigneeName: 'Mike Johnson', dueDate: '2024-12-16T12:00:00Z', dependencies: ['TSK-017'] },
  
  // Data Breach Tasks
  { id: 'TSK-019', incidentId: 'INC-2024-008', title: 'Assess data exposure scope', description: 'Determine exact records and fields affected', status: 'in_progress', priority: 'P1', assignedTo: 'analyst03', assigneeName: 'Alex Rivera', dueDate: '2024-12-16T08:00:00Z', playbookStep: 1, dependencies: [] },
  { id: 'TSK-020', incidentId: 'INC-2024-008', title: 'Patch vulnerable application', description: 'Apply emergency patch to customer portal', status: 'pending', priority: 'P1', assignedTo: 'devops', assigneeName: 'DevOps Team', dueDate: '2024-12-16T06:00:00Z', dependencies: [] },
  { id: 'TSK-021', incidentId: 'INC-2024-008', title: 'Regulatory notification preparation', description: 'Draft breach notification documents', status: 'pending', priority: 'P1', assignedTo: 'legal', assigneeName: 'Jennifer Adams', dueDate: '2024-12-17T12:00:00Z', dependencies: ['TSK-019'] },
  { id: 'TSK-022', incidentId: 'INC-2024-008', title: 'Customer communication plan', description: 'Prepare customer notification templates', status: 'pending', priority: 'P2', assignedTo: 'comms', assigneeName: 'PR Team', dueDate: '2024-12-18T12:00:00Z', dependencies: ['TSK-019'] }
];

const playbooks: Playbook[] = [
  {
    id: 'PB-001',
    name: 'Ransomware Response Playbook',
    description: 'Comprehensive response procedures for ransomware infections including containment, eradication, and recovery',
    category: 'Malware',
    version: '3.2.1',
    estimatedDuration: 72,
    autoExecute: true,
    lastUpdated: '2024-11-15T00:00:00Z',
    steps: [
      { stepNumber: 1, title: 'Initial Triage & Isolation', description: 'Assess scope and isolate affected systems', type: 'automated', actions: ['Identify infected systems via EDR alerts', 'Initiate network isolation', 'Disable shared drives access'], expectedOutcome: 'Containment of ransomware spread', durationMinutes: 30, dependencies: [] },
      { stepNumber: 2, title: 'Evidence Collection', description: 'Preserve forensic evidence from affected systems', type: 'manual', actions: ['Collect memory dumps', 'Acquire disk images', 'Preserve network logs', 'Document system state'], expectedOutcome: 'Complete evidence package for investigation', durationMinutes: 240, dependencies: [1] },
      { stepNumber: 3, title: 'Malware Analysis', description: 'Analyze ransomware sample to identify strain and capabilities', type: 'automated', actions: ['Submit sample to sandbox', 'Extract IOCs', 'Check decryptor availability', 'Identify C2 infrastructure'], expectedOutcome: 'Threat intelligence report with IOCs', durationMinutes: 120, dependencies: [2] },
      { stepNumber: 4, title: 'Eradication', description: 'Remove malware from all affected systems', type: 'manual', actions: ['Rebuild infected systems from clean images', 'Reset all credentials', 'Remove persistence mechanisms', 'Patch initial infection vector'], expectedOutcome: 'Environment free of malware', durationMinutes: 480, dependencies: [3] },
      { stepNumber: 5, title: 'Recovery', description: 'Restore systems from verified backups', type: 'manual', actions: ['Verify backup integrity', 'Restore critical systems first', 'Validate restored systems', 'Monitor for reinfection'], expectedOutcome: 'Full operational capability restored', durationMinutes: 360, dependencies: [4] },
      { stepNumber: 6, title: 'Post-Incident Review', description: 'Conduct lessons learned session', type: 'manual', actions: ['Document timeline and actions taken', 'Identify improvement areas', 'Update detection rules', 'Report to stakeholders'], expectedOutcome: 'Completed post-mortem report', durationMinutes: 120, dependencies: [5] }
    ]
  },
  {
    id: 'PB-002',
    name: 'Data Breach Response Playbook',
    description: 'Procedures for responding to confirmed or suspected data breaches including regulatory notifications',
    category: 'Data Breach',
    version: '2.8.0',
    estimatedDuration: 168,
    autoExecute: false,
    lastUpdated: '2024-10-20T00:00:00Z',
    steps: [
      { stepNumber: 1, title: 'Breach Confirmation', description: 'Verify breach scope and validate findings', type: 'manual', actions: ['Confirm unauthorized access occurred', 'Identify data types affected', 'Determine time window of exposure', 'Assess attacker access level'], expectedOutcome: 'Confirmed breach assessment', durationMinutes: 120, dependencies: [] },
      { stepNumber: 2, title: 'Containment', description: 'Stop ongoing data exfiltration', type: 'automated', actions: ['Block attacker IPs/domains', 'Disable compromised accounts', 'Isolate affected systems', 'Enable enhanced logging'], expectedOutcome: 'Active containment achieved', durationMinutes: 60, dependencies: [1] },
      { stepNumber: 3, title: 'Legal & Regulatory Assessment', description: 'Evaluate notification requirements', type: 'manual', actions: ['Engage legal counsel', 'Assess GDPR/HIPAA requirements', 'Calculate notification timelines', 'Prepare regulatory filings'], expectedOutcome: 'Regulatory compliance plan', durationMinutes: 240, dependencies: [2] },
      { stepNumber: 4, title: 'Customer Notification', description: 'Notify affected parties as required', type: 'manual', actions: ['Draft notification templates', 'Set up call center', 'Prepare FAQ documents', 'Coordinate PR response'], expectedOutcome: 'Notifications sent within compliance windows', durationMinutes: 480, dependencies: [3] },
      { stepNumber: 5, title: 'Remediation', description: 'Address root cause and prevent recurrence', type: 'manual', actions: ['Patch vulnerabilities', 'Implement additional controls', 'Update policies', 'Enhance monitoring'], expectedOutcome: 'Root cause addressed', durationMinutes: 720, dependencies: [2] }
    ]
  },
  {
    id: 'PB-003',
    name: 'DDoS Mitigation Playbook',
    description: 'Rapid response procedures for DDoS attacks including traffic analysis and mitigation activation',
    category: 'Network',
    version: '2.1.0',
    estimatedDuration: 24,
    autoExecute: true,
    lastUpdated: '2024-09-10T00:00:00Z',
    steps: [
      { stepNumber: 1, title: 'Attack Characterization', description: 'Identify attack type, volume, and vectors', type: 'automated', actions: ['Analyze traffic patterns', 'Identify attack vectors', 'Measure attack volume', 'Determine source distribution'], expectedOutcome: 'Attack profile documented', durationMinutes: 15, dependencies: [] },
      { stepNumber: 2, title: 'Activate Mitigation', description: 'Enable DDoS protection measures', type: 'automated', actions: ['Activate cloud scrubbing', 'Update WAF rules', 'Implement rate limiting', 'Contact ISP if needed'], expectedOutcome: 'Mitigation active, service recovering', durationMinutes: 30, dependencies: [1] },
      { stepNumber: 3, title: 'Monitor & Tune', description: 'Fine-tune mitigation rules based on effectiveness', type: 'manual', actions: ['Monitor legitimate traffic', 'Adjust filtering rules', 'Whitelist legitimate users', 'Coordinate with CDN provider'], expectedOutcome: 'Optimal balance between blocking and allowing', durationMinutes: 180, dependencies: [2] },
      { stepNumber: 4, title: 'Post-Attack Analysis', description: 'Document attack and improve defenses', type: 'manual', actions: ['Generate attack report', 'Update detection signatures', 'Review capacity planning', 'Test failover procedures'], expectedOutcome: 'Improved DDoS readiness', durationMinutes: 240, dependencies: [3] }
    ]
  },
  {
    id: 'PB-004',
    name: 'Insider Threat Investigation Playbook',
    description: 'Procedures for investigating suspected insider threats while maintaining legal compliance',
    category: 'Insider Threat',
    version: '1.9.0',
    estimatedDuration: 96,
    autoExecute: false,
    lastUpdated: '2024-08-05T00:00:00Z',
    steps: [
      { stepNumber: 1, title: 'Initial Assessment', description: 'Evaluate alert validity and determine investigation scope', type: 'manual', actions: ['Review triggering event', 'Assess data sensitivity', 'Determine legal considerations', 'Assign investigation lead'], expectedOutcome: 'Investigation plan approved', durationMinutes: 60, dependencies: [] },
      { stepNumber: 2, title: 'Evidence Preservation', description: 'Securely preserve all relevant evidence', type: 'automated', actions: ['Preserve email archives', 'Export activity logs', 'Capture file access records', 'Snapshot user permissions'], expectedOutcome: 'Evidence legally preserved', durationMinutes: 120, dependencies: [1] },
      { stepNumber: 3, title: 'Covert Investigation', description: 'Conduct investigation without alerting subject', type: 'manual', actions: ['Expand data collection', 'Interview colleagues discreetly', 'Correlate behavioral indicators', 'Build timeline of activities'], expectedOutcome: 'Comprehensive activity picture', durationMinutes: 960, dependencies: [2] },
      { stepNumber: 4, title: 'Resolution', description: 'Take appropriate action based on findings', type: 'manual', actions: ['Present findings to HR/Legal', 'Determine disciplinary action', 'Implement remediation', 'Document lessons learned'], expectedOutcome: 'Case resolved appropriately', durationMinutes: 240, dependencies: [3] }
    ]
  },
  {
    id: 'PB-005',
    name: 'APT Investigation Playbook',
    description: 'Advanced procedures for sophisticated threat actor investigations following MITRE ATT&CK framework',
    category: 'APT',
    version: '4.0.1',
    estimatedDuration: 720,
    autoExecute: false,
    lastUpdated: '2024-12-01T00:00:00Z',
    steps: [
      { stepNumber: 1, title: 'Threat Actor Attribution', description: 'Identify threat actor group and TTPs', type: 'manual', actions: ['Analyze initial access vector', 'Map observed TTPs to ATT&CK', 'Query threat intelligence feeds', 'Determine actor objectives'], expectedOutcome: 'Threat actor profile with high confidence', durationMinutes: 480, dependencies: [] },
      { stepNumber: 2, title: 'Full Scope Assessment', description: 'Map entire compromise scope', type: 'manual', actions: ['Deploy enhanced logging', 'Hunt for IOCs across environment', 'Analyze lateral movement paths', 'Identify data access patterns'], expectedOutcome: 'Complete compromise map', durationMinutes: 1440, dependencies: [1] },
      { stepNumber: 3, title: 'Intelligence Gathering', description: 'Deep-dive into adversary infrastructure', type: 'manual', actions: ['Analyze malware samples', 'Investigate C2 infrastructure', 'Track command history', 'Identify exfiltration channels'], expectedOutcome: 'Detailed intelligence package', durationMinutes: 960, dependencies: [2] },
      { stepNumber: 4, title: 'Containment Strategy', description: 'Plan and execute careful containment', type: 'manual', actions: ['Develop coordinated takedown plan', 'Prepare for possible defender reaction', 'Coordinate with law enforcement', 'Plan credential reset sequence'], expectedOutcome: 'Controlled containment without alerting actor', durationMinutes: 360, dependencies: [3] },
      { stepNumber: 5, title: 'Eradication & Recovery', description: 'Remove actor presence completely', type: 'manual', actions: ['Remove all persistence mechanisms', 'Rebuild compromised systems', 'Rotate all credentials', 'Close initial access vectors'], expectedOutcome: 'Environment secured', durationMinutes: 1440, dependencies: [4] }
    ]
  },
  {
    id: 'PB-006',
    name: 'Phishing Response Playbook',
    description: 'Rapid response to phishing campaigns including user notification and indicator extraction',
    category: 'Phishing',
    version: '2.5.0',
    estimatedDuration: 8,
    autoExecute: true,
    lastUpdated: '2024-11-01T00:00:00Z',
    steps: [
      { stepNumber: 1, title: 'Campaign Identification', description: 'Identify scope of phishing campaign', type: 'automated', actions: ['Extract email headers', 'Identify all recipients', 'Extract malicious URLs/attachments', 'Calculate click/open rates'], expectedOutcome: 'Campaign scope quantified', durationMinutes: 15, dependencies: [] },
      { stepNumber: 2, title: 'Indicator Blocking', description: 'Block malicious indicators organization-wide', type: 'automated', actions: ['Add URLs to blocklist', 'Block sender domains', 'Update AV signatures', 'Enable enhanced scanning'], expectedOutcome: 'Indicators blocked across all gateways', durationMinutes: 10, dependencies: [1] },
      { stepNumber: 3, title: 'User Notification', description: 'Alert potentially affected users', type: 'automated', actions: ['Send warning email to recipients', 'Provide indicators to watch for', 'Offer credential reset option', 'Link to training resources'], expectedOutcome: 'Users informed and protected', durationMinutes: 30, dependencies: [2] },
      { stepNumber: 4, title: 'Compromised Account Check', description: 'Identify and secure any compromised accounts', type: 'manual', actions: ['Review authentication logs', 'Check for credential reuse', 'Force password reset if needed', 'Enable MFA enforcement'], expectedOutcome: 'All compromised accounts secured', durationMinutes: 120, dependencies: [2] },
      { stepNumber: 5, title: 'Campaign Analysis', description: 'Analyze campaign for intelligence value', type: 'manual', actions: ['Extract TTPs for threat intel', 'Update phishing detection rules', 'Create user awareness material', 'Report to industry sharing groups'], expectedOutcome: 'Intelligence extracted and shared', durationMinutes: 180, dependencies: [4] }
    ]
  },
  {
    id: 'PB-007',
    name: 'Unauthorized Access Response Playbook',
    description: 'Response procedures for unauthorized access incidents including credential compromise',
    category: 'Access',
    version: '1.5.0',
    estimatedDuration: 24,
    autoExecute: true,
    lastUpdated: '2024-10-15T00:00:00Z',
    steps: [
      { stepNumber: 1, title: 'Access Validation', description: 'Verify unauthorized access and scope', type: 'automated', actions: ['Correlate auth logs', 'Identify abnormal access patterns', 'Verify user identity', 'Check MFA bypass attempts'], expectedOutcome: 'Confirmed unauthorized access', durationMinutes: 30, dependencies: [] },
      { stepNumber: 2, title: 'Account Securing', description: 'Immediately secure compromised accounts', type: 'automated', actions: ['Disable compromised accounts', 'Revoke active sessions', 'Reset credentials', 'Review privilege levels'], expectedOutcome: 'Attacker access terminated', durationMinutes: 15, dependencies: [1] },
      { stepNumber: 3, title: 'Access Review', description: 'Audit all access during compromise window', type: 'manual', actions: ['Review data accessed', 'Audit configuration changes', 'Check for new account creation', 'Review API key usage'], expectedOutcome: 'Complete access audit', durationMinutes: 240, dependencies: [2] },
      { stepNumber: 4, title: 'Root Cause Remediation', description: 'Address how unauthorized access was achieved', type: 'manual', actions: ['Patch vulnerability exploited', 'Update authentication policies', 'Enhance monitoring rules', 'Implement additional controls'], expectedOutcome: 'Root cause eliminated', durationMinutes: 180, dependencies: [3] }
    ]
  }
];

let alerts: Alert[] = [
  {
    id: 'ALT-001',
    source: 'CrowdStrike EDR',
    title: 'Ransomware Execution Detected',
    description: 'Malicious encryption process executed on FIN-WS-012',
    severity: 'critical',
    status: 'acknowledged',
    ruleName: 'Ransomware Behavior Detection',
    rawLog: '{"process": "encrypt.exe", "pid": 4521, "parent": "winword.exe", "command_line": "encrypt.exe /recursive C:\\Users\\", "hash": "a1b2c3..."}',
    timestamp: '2024-12-15T08:23:00Z',
    incidentId: 'INC-2024-001',
    iocs: [{ type: 'hash', value: 'a1b2c3d4e5f6...', confidence: 95 }]
  },
  {
    id: 'ALT-002',
    source: 'Symantec DLP',
    title: 'Large Data Transfer to Personal Storage',
    description: '2.3GB of sensitive data uploaded to personal cloud storage',
    severity: 'high',
    status: 'acknowledged',
    ruleName: 'Data Exfiltration - Bulk Transfer',
    rawLog: '{"user": "john.doe@company.com", "destination": "personal-cloud.storage.com", "data_classification": "PII", "size_mb": 2350}',
    timestamp: '2024-12-14T22:15:00Z',
    incidentId: 'INC-2024-002',
    iocs: [{ type: 'domain', value: 'personal-cloud.storage.com', confidence: 88 }]
  },
  {
    id: 'ALT-003',
    source: 'Cloudflare',
    title: 'DDoS Attack Detected',
    description: 'UDP amplification attack exceeding 45Gbps against API endpoint',
    severity: 'high',
    status: 'resolved',
    ruleName: 'Volumetric Attack Detection',
    rawLog: '{"attack_type": "UDP Amplification", "volume_gbps": 45, "target": "api.company.com", "source_count": 125000}',
    timestamp: '2024-12-15T06:00:00Z',
    incidentId: 'INC-2024-003',
    iocs: [{ type: 'ip', value: '203.0.113.0/24', confidence: 92 }]
  },
  {
    id: 'ALT-004',
    source: 'Splunk ES',
    title: 'APT29 Indicators Correlated',
    description: 'Multiple TTPs associated with APT29 detected in environment',
    severity: 'critical',
    status: 'active',
    ruleName: 'APT29 Behavior Profile',
    rawLog: '{"techniques": ["T1059.001", "T1021.002", "T1087"], "confidence_score": 87, "asset_count": 8}',
    timestamp: '2024-12-13T03:45:00Z',
    incidentId: 'INC-2024-004',
    iocs: [{ type: 'ip', value: '198.51.100.23', confidence: 94 }, { type: 'domain', value: 'evil-c2.ru', confidence: 91 }]
  },
  {
    id: 'ALT-005',
    source: 'Microsoft Defender AV',
    title: 'Emotet Trojan Detected',
    description: 'Banking trojan detected in email attachment',
    severity: 'medium',
    status: 'resolved',
    ruleName: 'Emotet Detection',
    rawLog: '{"file": "invoice.docm", "hash": "e5f6...", "detection_method": "Heuristic"}',
    timestamp: '2024-12-14T16:30:00Z',
    incidentId: 'INC-2024-005',
    iocs: [{ type: 'hash', value: 'e5f6g7h8...', confidence: 97 }]
  },
  {
    id: 'ALT-006',
    source: 'Okta',
    title: 'Anomalous VPN Login Pattern',
    description: 'Multiple failed VPN logins from unusual geographic location followed by success',
    severity: 'high',
    status: 'active',
    ruleName: 'Impossible Travel / Brute Force',
    rawLog: '{"user": "admin_user@company.com", "source_country": "RU", "failed_attempts": 47, "success_after": true}',
    timestamp: '2024-12-15T13:00:00Z',
    incidentId: 'INC-2024-006',
    iocs: [{ type: 'ip', value: '192.0.2.100', confidence: 85 }]
  },
  {
    id: 'ALT-007',
    source: 'Mimecast',
    title: 'BEC Email Detected',
    description: 'Business email compromise attempt targeting CFO',
    severity: 'high',
    status: 'active',
    ruleName: 'BEC - Executive Impersonation',
    rawLog: '{"sender": "ceo-fake@company-secure.com", "recipient": "cfo@company.com", "subject": "Urgent Wire Transfer Request"}',
    timestamp: '2024-12-14T09:00:00Z',
    incidentId: 'INC-2024-007',
    iocs: [{ type: 'domain', value: 'company-secure.com', confidence: 93 }, { type: 'email', value: 'ceo-fake@company-secure.com', confidence: 95 }]
  },
  {
    id: 'ALT-008',
    source: 'AWS WAF',
    title: 'SQL Injection Attempts Blocked',
    description: 'Multiple SQL injection attempts against customer portal, some may have bypassed',
    severity: 'critical',
    status: 'acknowledged',
    ruleName: 'SQL Injection - Generic',
    rawLog: '{"endpoint": "/api/customers/search", "payload": "1 OR 1=1; DROP TABLE--", "blocked": false, "count": 234}',
    timestamp: '2024-12-15T04:30:00Z',
    incidentId: 'INC-2024-008',
    iocs: [{ type: 'url', value: 'https://portal.company.com/api/customers/search?q=1%20OR%201%3D1', confidence: 99 }]
  },
  {
    id: 'ALT-009',
    source: 'CrowdStrike EDR',
    title: 'Suspicious PowerShell Execution',
    description: 'Encoded PowerShell command executed from Office macro',
    severity: 'medium',
    status: 'active',
    ruleName: 'Suspicious PowerShell - Encoded Command',
    rawLog: '{"process": "powershell.exe", "encoded_command": "SQBuAG...=", "parent": "WINWORD.EXE"}',
    timestamp: '2024-12-15T15:30:00Z',
    iocs: []
  },
  {
    id: 'ALT-010',
    source: 'Zeek/Brk',
    title: 'Large DNS Query Volume',
    description: 'Workstation generating excessive DNS queries - potential DGA',
    severity: 'medium',
    status: 'active',
    ruleName: 'DGA Detection - High Volume',
    rawLog: '{"workstation": "HR-WS-005", "queries_per_minute": 450, "unique_domains": 230}',
    timestamp: '2024-12-15T15:45:00Z',
    iocs: [{ type: 'domain', value: 'xqwrty12345.com', confidence: 72 }]
  }
];

// ===== UTILITY FUNCTIONS =====

function generateId(prefix: string): string {
  return `${prefix}-${Date.now().toString(36).toUpperCase()}`;
}

function getSeverityColor(severity: Severity): string {
  const colors: Record<Severity, string> = {
    critical: '#DC2626',
    high: '#EA580C',
    medium: '#D97706',
    low: '#65A30D'
  };
  return colors[severity];
}

function getStatusOrder(status: Status): number {
  const order: Record<Status, number> = {
    new: 0,
    triage: 1,
    investigation: 2,
    containment: 3,
    eradication: 4,
    recovery: 5,
    closed: 6
  };
  return order[status];
}

function getPhaseOrder(phase: NISTPhase): number {
  const order: Record<NISTPhase, number> = {
    preparation: 0,
    detection: 1,
    analysis: 2,
    containment: 3,
    eradication: 4,
    recovery: 5,
    'lessons-learned': 6
  };
  return order[phase];
}

// ===== REQUEST HANDLERS =====

function handleHealth() {
  return Response.json({
    status: 'healthy',
    service: 'incident-response-hub',
    version: '1.0.0',
    port: PORT,
    timestamp: new Date().toISOString(),
    uptime: process.uptime(),
    nistFramework: ['Preparation', 'Detection', 'Analysis', 'Containment', 'Eradication', 'Recovery', 'Lessons Learned']
  });
}

function handleServiceInfo() {
  return Response.json({
    name: 'SECURITI Incident Response Hub',
    version: '1.0.0',
    description: 'Automated incident response platform with playbooks, evidence management, and workflow automation',
    port: PORT,
    endpoints: {
      incidents: ['/api/incidents', '/api/incidents/:id', '/api/incidents/create', '/api/incidents/:id/status', '/api/incidents/:id/severity', '/api/incidents/:id/assign', '/api/incidents/:id/comment', '/api/incidents/:id/evidence'],
      evidence: ['/api/evidence', '/api/evidence/:id'],
      playbooks: ['/api/playbooks', '/api/playbooks/:id', '/api/playbooks/execute'],
      tasks: ['/api/tasks', '/api/tasks/:id'],
      timeline: ['/api/timeline/:incidentId'],
      reports: ['/api/report/post-mortem'],
      statistics: ['/api/statistics'],
      alerts: ['/api/alerts', '/api/integrate/siem']
    },
    frameworks: ['NIST SP 800-61', 'MITRE ATT&CK', 'SANS IR'],
    features: [
      'Automated Playbook Execution',
      'Evidence Chain of Custody',
      'Task Workflow Management',
      'Real-time Timeline Visualization',
      'SIEM Integration',
      'Post-Mortem Report Generation',
      'Analyst Workload Management'
    ]
  });
}

function handleGetIncidents(req: Request) {
  const url = new URL(req.url);
  
  let filtered = [...incidents];
  
  // Filter by status
  const status = url.searchParams.get('status');
  if (status) {
    filtered = filtered.filter(i => i.status === status);
  }
  
  // Filter by severity
  const severity = url.searchParams.get('severity');
  if (severity) {
    filtered = filtered.filter(i => i.severity === severity);
  }
  
  // Filter by type
  const type = url.searchParams.get('type');
  if (type) {
    filtered = filtered.filter(i => i.type === type);
  }
  
  // Filter by assignee
  const assignee = url.searchParams.get('assignedTo');
  if (assignee) {
    filtered = filtered.filter(i => i.assignedTo === assignee);
  }
  
  // Sort
  const sortBy = url.searchParams.get('sortBy') || 'createdAt';
  const sortOrder = url.searchParams.get('sortOrder') || 'desc';
  
  filtered.sort((a, b) => {
    let comparison = 0;
    switch (sortBy) {
      case 'severity':
        const severityOrder = { critical: 0, high: 1, medium: 2, low: 3 };
        comparison = severityOrder[a.severity] - severityOrder[b.severity];
        break;
      case 'priority':
        comparison = a.priority.localeCompare(b.priority);
        break;
      case 'status':
        comparison = getStatusOrder(a.status) - getStatusOrder(b.status);
        break;
      case 'updatedAt':
        comparison = new Date(a.updatedAt).getTime() - new Date(b.updatedAt).getTime();
        break;
      default:
        comparison = new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime();
    }
    return sortOrder === 'desc' ? -comparison : comparison;
  });
  
  return Response.json({
    total: filtered.length,
    incidents: filtered.map(i => ({
      ...i,
      evidenceCount: i.evidence.length,
      taskCount: i.tasks.length,
      commentCount: i.comments.length
    }))
  });
}

async function handleCreateIncident(req: Request) {
  const body = await req.json();
  
  const now = new Date().toISOString();
  const newIncident: Incident = {
    id: generateId('INC'),
    title: body.title || 'Untitled Incident',
    description: body.description || '',
    type: body.type || 'Malware',
    severity: body.severity || 'medium',
    status: 'new',
    priority: body.priority || 'P3',
    assignedTo: null,
    source: body.source || 'Manual',
    phase: 'detection',
    createdAt: now,
    updatedAt: now,
    timeline: [{
      id: generateId('T'),
      timestamp: now,
      type: 'status_change',
      description: 'Incident created',
      author: body.createdBy || 'System'
    }],
    comments: [],
    evidence: [],
    tasks: [],
    tags: body.tags || [],
    iocCount: 0,
    affectedAssets: 0,
    businessImpact: 'low'
  };
  
  incidents.unshift(newIncident);
  
  return Response.json({ success: true, incident: newIncident }, { status: 201 });
}

function handleGetIncident(id: string) {
  const incident = incidents.find(i => i.id === id);
  
  if (!incident) {
    return Response.json({ error: 'Incident not found' }, { status: 404 });
  }
  
  // Enrich with related data
  const incidentEvidence = evidenceList.filter(e => e.incidentId === id);
  const incidentTasks = taskList.filter(t => t.incidentId === id);
  const incidentAlerts = alerts.filter(a => a.incidentId === id);
  
  return Response.json({
    ...incident,
    evidence: incidentEvidence,
    tasks: incidentTasks,
    alerts: incidentAlerts,
    evidenceCount: incidentEvidence.length,
    taskCount: incidentTasks.length,
    commentCount: incident.comments.length
  });
}

async function handleUpdateIncident(id: string, req: Request) {
  const index = incidents.findIndex(i => i.id === id);
  
  if (index === -1) {
    return Response.json({ error: 'Incident not found' }, { status: 404 });
  }
  
  const body = await req.json();
  const now = new Date().toISOString();
  
  incidents[index] = {
    ...incidents[index],
    ...body,
    id, // Prevent ID changes
    updatedAt: now
  };
  
  return Response.json({ success: true, incident: incidents[index] });
}

async function handleUpdateStatus(id: string, req: Request) {
  const index = incidents.findIndex(i => i.id === id);
  
  if (index === -1) {
    return Response.json({ error: 'Incident not found' }, { status: 404 });
  }
  
  const body = await req.json();
  const newStatus = body.status;
  const now = new Date().toISOString();
  
  // Map status to NIST phase
  const statusToPhase: Record<Status, NISTPhase> = {
    new: 'detection',
    triage: 'analysis',
    investigation: 'analysis',
    containment: 'containment',
    eradication: 'eradication',
    recovery: 'recovery',
    closed: 'lessons-learned'
  };
  
  incidents[index].status = newStatus;
  incidents[index].phase = statusToPhase[newStatus] || incidents[index].phase;
  incidents[index].updatedAt = now;
  
  if (newStatus === 'closed') {
    incidents[index].resolvedAt = now;
  }
  
  // Add timeline entry
  incidents[index].timeline.push({
    id: generateId('T'),
    timestamp: now,
    type: 'status_change',
    description: `Status changed to ${newStatus}`,
    author: body.author || 'System'
  });
  
  return Response.json({ 
    success: true, 
    incident: incidents[index],
    message: `Status updated to ${newStatus}`
  });
}

async function handleUpdateSeverity(id: string, req: Request) {
  const index = incidents.findIndex(i => i.id === id);
  
  if (index === -1) {
    return Response.json({ error: 'Incident not found' }, { status: 404 });
  }
  
  const body = await req.json();
  const now = new Date().toISOString();
  
  incidents[index].severity = body.severity;
  incidents[index].updatedAt = now;
  
  // Auto-adjust priority based on severity
  const severityPriority: Record<Severity, Priority> = {
    critical: 'P1',
    high: 'P1',
    medium: 'P2',
    low: 'P3'
  };
  
  if (!body.keepPriority) {
    incidents[index].priority = severityPriority[body.severity];
  }
  
  // Add timeline entry
  incidents[index].timeline.push({
    id: generateId('T'),
    timestamp: now,
    type: 'status_change',
    description: `Severity changed to ${body.severity}`,
    author: body.author || 'System'
  });
  
  return Response.json({ 
    success: true, 
    incident: incidents[index],
    message: `Severity updated to ${body.severity}`
  });
}

function handleDeleteIncident(id: string) {
  const index = incidents.findIndex(i => i.id === id);
  
  if (index === -1) {
    return Response.json({ error: 'Incident not found' }, { status: 404 });
  }
  
  incidents.splice(index, 1);
  
  return Response.json({ success: true, message: 'Incident deleted' });
}

async function handleAssignIncident(id: string, req: Request) {
  const index = incidents.findIndex(i => i.id === id);
  
  if (index === -1) {
    return Response.json({ error: 'Incident not found' }, { status: 404 });
  }
  
  const body = await req.json();
  const now = new Date().toISOString();
  
  incidents[index].assignedTo = body.assignedTo;
  incidents[index].assigneeName = body.assigneeName;
  incidents[index].updatedAt = now;
  
  // Add timeline entry
  incidents[index].timeline.push({
    id: generateId('T'),
    timestamp: now,
    type: 'assignment',
    description: `Assigned to ${body.assigneeName || body.assignedTo}`,
    author: body.author || 'System'
  });
  
  return Response.json({ 
    success: true, 
    incident: incidents[index],
    message: `Incident assigned to ${body.assigneeName || body.assignedTo}`
  });
}

async function handleAddComment(id: string, req: Request) {
  const index = incidents.findIndex(i => i.id === id);
  
  if (index === -1) {
    return Response.json({ error: 'Incident not found' }, { status: 404 });
  }
  
  const body = await req.json();
  const now = new Date().toISOString();
  
  const newComment: Comment = {
    id: generateId('C'),
    author: body.author || 'Anonymous',
    content: body.content,
    timestamp: now,
    isInternal: body.isInternal ?? true
  };
  
  incidents[index].comments.push(newComment);
  incidents[index].updatedAt = now;
  
  // Add timeline entry
  incidents[index].timeline.push({
    id: generateId('T'),
    timestamp: now,
    type: 'comment',
    description: `Comment added by ${newComment.author}`,
    author: newComment.author
  });
  
  return Response.json({ success: true, comment: newComment });
}

async function handleAddEvidence(id: string, req: Request) {
  const index = incidents.findIndex(i => i.id === id);
  
  if (index === -1) {
    return Response.json({ error: 'Incident not found' }, { status: 404 });
  }
  
  const body = await req.json();
  const now = new Date().toISOString();
  
  const newEvidence: Evidence = {
    id: generateId('EVD'),
    incidentId: id,
    name: body.name,
    type: body.type,
    description: body.description || '',
    hash: body.hash || 'pending',
    size: body.size || 0,
    collectedBy: body.collectedBy || 'Unknown',
    collectedAt: now,
    chainOfCustody: [{
      action: 'collected',
      performedBy: body.collectedBy || 'Unknown',
      timestamp: now,
      notes: body.notes || 'Initial collection'
    }],
    status: 'preserved',
    location: body.location || ''
  };
  
  evidenceList.push(newEvidence);
  incidents[index].evidence.push(newEvidence.id);
  incidents[index].updatedAt = now;
  
  // Add timeline entry
  incidents[index].timeline.push({
    id: generateId('T'),
    timestamp: now,
    type: 'evidence',
    description: `Evidence collected: ${newEvidence.name}`,
    author: body.collectedBy || 'System'
  });
  
  return Response.json({ success: true, evidence: newEvidence }, { status: 201 });
}

function handleGetEvidence(req: Request) {
  // Simple filtering
  let filtered = [...evidenceList];
  
  return Response.json({
    total: filtered.length,
    evidence: filtered
  });
}

function handleGetEvidenceById(id: string) {
  const evidence = evidenceList.find(e => e.id === id);
  
  if (!evidence) {
    return Response.json({ error: 'Evidence not found' }, { status: 404 });
  }
  
  // Find related incident
  const incident = incidents.find(i => i.id === evidence.incidentId);
  
  return Response.json({
    ...evidence,
    incident: incident ? {
      id: incident.id,
      title: incident.title,
      status: incident.status,
      severity: incident.severity
    } : null
  });
}

function handleGetPlaybooks() {
  return Response.json({
    total: playbooks.length,
    playbooks: playbooks.map(p => ({
      id: p.id,
      name: p.name,
      description: p.description,
      category: p.category,
      version: p.version,
      stepCount: p.steps.length,
      estimatedDuration: p.estimatedDuration,
      autoExecute: p.autoExecute,
      lastUpdated: p.lastUpdated
    }))
  });
}

function handleGetPlaybookById(id: string) {
  const playbook = playbooks.find(p => p.id === id);
  
  if (!playbook) {
    return Response.json({ error: 'Playbook not found' }, { status: 404 });
  }
  
  return Response.json(playbook);
}

async function handleExecutePlaybook(req: Request) {
  const body = await req.json();
  const { playbookId, incidentId, executedBy } = body;
  
  const playbook = playbooks.find(p => p.id === playbookId);
  const incident = incidents.findIndex(i => i.id === incidentId);
  
  if (!playbook) {
    return Response.json({ error: 'Playbook not found' }, { status: 404 });
  }
  
  if (incident === -1) {
    return Response.json({ error: 'Incident not found' }, { status: 404 });
  }
  
  const now = new Date().toISOString();
  
  // Create tasks from playbook steps
  const newTasks: Task[] = playbook.steps.map(step => ({
    id: generateId('TSK'),
    incidentId,
    title: step.title,
    description: step.description,
    status: step.stepNumber === 1 ? 'in_progress' : 'pending',
    priority: 'P1',
    assignedTo: incidents[incident].assignedTo || 'unassigned',
    assigneeName: incidents[incident].assigneeName || 'Unassigned',
    dueDate: new Date(Date.now() + step.durationMinutes * 60000).toISOString(),
    playbookStep: step.stepNumber,
    dependencies: step.dependencies.map(d => `${incidentId}-STEP-${d}`)
  }));
  
  taskList.push(...newTasks);
  
  // Update incident with new task IDs
  incidents[incident].tasks.push(...newTasks.map(t => t.id));
  incidents[incident].updatedAt = now;
  
  // Add timeline entry
  incidents[incident].timeline.push({
    id: generateId('T'),
    timestamp: now,
    type: 'playbook_execution',
    description: `Playbook "${playbook.name}" execution started`,
    author: executedBy || 'System',
    metadata: { playbookId, stepCount: playbook.steps.length }
  });
  
  return Response.json({
    success: true,
    message: `Playbook "${playbook.name}" executed successfully`,
    execution: {
      playbookId,
      playbookName: playbook.name,
      incidentId,
      executedAt: now,
      executedBy: executedBy || 'System',
      tasksCreated: newTasks.length,
      estimatedTotalDuration: playbook.estimatedDuration,
      tasks: newTasks
    }
  }, { status: 201 });
}

function handleGetTasks() {
  const url = new URL((req as any).url || 'http://localhost');
  
  let filtered = [...taskList];
  
  // Filter by status
  const status = url.searchParams.get('status');
  if (status) {
    filtered = filtered.filter(t => t.status === status);
  }
  
  // Filter by incident
  const incidentId = url.searchParams.get('incidentId');
  if (incidentId) {
    filtered = filtered.filter(t => t.incidentId === incidentId);
  }
  
  // Filter by assignee
  const assignedTo = url.searchParams.get('assignedTo');
  if (assignedTo) {
    filtered = filtered.filter(t => t.assignedTo === assignedTo);
  }
  
  return Response.json({
    total: filtered.length,
    tasks: filtered
  });
}

async function handleUpdateTask(id: string, req: Request) {
  const index = taskList.findIndex(t => t.id === id);
  
  if (index === -1) {
    return Response.json({ error: 'Task not found' }, { status: 404 });
  }
  
  const body = await req.json();
  const now = new Date().toISOString();
  
  taskList[index] = {
    ...taskList[index],
    ...body,
    id // Prevent ID changes
  };
  
  if (body.status === 'completed') {
    taskList[index].completedAt = now;
  }
  
  // Update incident timestamp
  const incidentIndex = incidents.findIndex(i => i.id === taskList[index].incidentId);
  if (incidentIndex !== -1) {
    incidents[incidentIndex].updatedAt = now;
  }
  
  return Response.json({ success: true, task: taskList[index] });
}

function handleGetTimeline(incidentId: string) {
  const incident = incidents.find(i => i.id === incidentId);
  
  if (!incident) {
    return Response.json({ error: 'Incident not found' }, { status: 404 });
  }
  
  // Combine all timeline events
  const allEvents = [...incident.timeline].sort((a, b) =>
    new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()
  );
  
  return Response.json({
    incidentId,
    incidentTitle: incident.title,
    totalEvents: allEvents.length,
    timeline: allEvents,
    summary: {
      firstEvent: allEvents.length > 0 ? allEvents[allEvents.length - 1].timestamp : null,
      lastEvent: allEvents.length > 0 ? allEvents[0].timestamp : null,
      eventTypes: allEvents.reduce((acc, e) => {
        acc[e.type] = (acc[e.type] || 0) + 1;
        return acc;
      }, {} as Record<string, number>)
    }
  });
}

function handlePostMortem(incidentId?: string) {
  let targetIncidents = incidentId 
    ? incidents.filter(i => i.id === incidentId)
    : incidents.filter(i => i.status === 'closed' || i.status === 'recovery');
  
  if (targetIncidents.length === 0 && incidentId) {
    // If specific incident requested but not closed, still generate
    targetIncidents = incidents.filter(i => i.id === incidentId);
  }
  
  if (targetIncidents.length === 0) {
    return Response.json({ error: 'No incidents found for post-mortem' }, { status: 404 });
  }
  
  const reports = targetIncidents.map(incident => {
    const incidentEvidence = evidenceList.filter(e => e.incidentId === incident.id);
    const incidentTasks = taskList.filter(t => t.incidentId === incident.id);
    
    // Calculate metrics
    const detectionTime = incident.timeline.length > 0 
      ? Math.round((new Date(incident.timeline[0]?.timestamp || incident.createdAt).getTime() - 
          new Date(incident.createdAt).getTime()) / 60000)
      : 0;
    
    const totalTime = Math.round((new Date(incident.updatedAt).getTime() - 
      new Date(incident.createdAt).getTime()) / 3600000);
    
    const completedTasks = incidentTasks.filter(t => t.status === 'completed').length;
    
    return {
      incidentId: incident.id,
      title: incident.title,
      generatedAt: new Date().toISOString(),
      executiveSummary: {
        type: incident.type,
        severity: incident.severity,
        status: incident.status,
        businessImpact: incident.businessImpact,
        affectedAssets: incident.affectedAssets,
        iocCount: incident.iocCount
      },
      timeline: {
        detectedAt: incident.createdAt,
        lastUpdated: incident.updatedAt,
        resolvedAt: incident.resolvedAt,
        totalDurationHours: totalTime,
        currentPhase: incident.phase
      },
      responseMetrics: {
        detectionToTriageMinutes: detectionTime,
        totalTasks: incidentTasks.length,
        completedTasks,
        taskCompletionRate: incidentTasks.length > 0 ? Math.round((completedTasks / incidentTasks.length) * 100) : 0,
        evidenceItemsCollected: incidentEvidence.length,
        commentsCount: incident.comments.length,
        timelineEvents: incident.timeline.length
      },
      team: {
        assignedTo: incident.assigneeName || 'Unassigned',
        analystId: incident.assignedTo
      },
      lessonsLearned: [
        'Review detection capabilities for similar threats',
        'Update playbooks based on response outcomes',
        'Schedule training gaps identified during response',
        'Consider additional preventive controls'
      ],
      recommendations: [
        'Implement enhanced monitoring for initial attack vector',
        'Update firewall rules based on IOCs discovered',
        'Schedule tabletop exercise for similar scenarios',
        'Review and update incident response procedures'
      ],
      evidence: incidentEvidence.map(e => ({
        id: e.id,
        name: e.name,
        type: e.type,
        hash: e.hash,
        status: e.status
      })),
      tasks: incidentTasks.map(t => ({
        id: t.id,
        title: t.title,
        status: t.status,
        assignedTo: t.assigneeName
      }))
    };
  });
  
  return Response.json({
    reports,
    generatedAt: new Date().toISOString(),
    totalReports: reports.length
  });
}

function handleStatistics() {
  const now = new Date();
  const thirtyDaysAgo = new Date(now.getTime() - 30 * 24 * 60 * 60 * 1000);
  
  const recentIncidents = incidents.filter(i => 
    new Date(i.createdAt) >= thirtyDaysAgo
  );
  
  // Calculate KPIs
  const incidentsByType = recentIncidents.reduce((acc, i) => {
    acc[i.type] = (acc[i.type] || 0) + 1;
    return acc;
  }, {} as Record<string, number>);
  
  const incidentsBySeverity = recentIncidents.reduce((acc, i) => {
    acc[i.severity] = (acc[i.severity] || 0) + 1;
    return acc;
  }, {} as Record<string, number>);
  
  const incidentsByStatus = incidents.reduce((acc, i) => {
    acc[i.status] = (acc[i.status] || 0) + 1;
    return acc;
  }, {} as Record<string, number>);
  
  // MTTR calculation (simplified)
  const closedIncidents = incidents.filter(i => i.status === 'closed' && i.resolvedAt);
  const mttr = closedIncidents.length > 0
    ? Math.round(
        closedIncidents.reduce((sum, i) => 
          sum + (new Date(i.resolvedAt!).getTime() - new Date(i.createdAt).getTime()), 0
        ) / closedIncidents.length / 3600000
      )
    : null;
  
  // MTTD calculation (simplified)
  const mttd = recentIncidents.length > 0
    ? Math.round(
        recentIncidents.reduce((sum, i) => {
          const firstAction = i.timeline.find(t => t.type !== 'alert' && t.type !== 'status_change');
          return sum + (firstAction 
            ? new Date(firstAction.timestamp).getTime() - new Date(i.createdAt).getTime() 
            : 0);
        }, 0) / recentIncidents.length / 60000
      )
    : null;
  
  // Task completion stats
  const totalTasks = taskList.length;
  const completedTasks = taskList.filter(t => t.status === 'completed').length;
  
  // Evidence stats
  const totalEvidence = evidenceList.length;
  const preservedEvidence = evidenceList.filter(e => e.status === 'preserved').length;
  
  // SLA compliance (simplified)
  const p1Incidents = incidents.filter(i => i.priority === 'P1');
  const slaMet = p1Incidents.filter(i => {
    if (i.status !== 'closed') return null;
    const hours = (new Date(i.updatedAt).getTime() - new Date(i.createdAt).getTime()) / 3600000;
    return hours <= 24; // 24-hour SLA for P1
  }).filter(Boolean).length;
  
  return Response.json({
    generatedAt: now.toISOString(),
    period: {
      start: thirtyDaysAgo.toISOString(),
      end: now.toISOString(),
      days: 30
    },
    overview: {
      totalIncidents: incidents.length,
      openIncidents: incidents.filter(i => !['closed', 'recovery'].includes(i.status)).length,
      newThisMonth: recentIncidents.length,
      criticalOpen: incidents.filter(i => i.severity === 'critical' && i.status !== 'closed').length
    },
    kpis: {
      mttrHours: mttr,
      mttdMinutes: mttd,
      slaCompliancePercent: p1Incidents.length > 0 ? Math.round((slaMet / p1Incidents.length) * 100) : null,
      taskCompletionPercent: totalTasks > 0 ? Math.round((completedTasks / totalTasks) * 100) : null,
      evidencePreservedPercent: totalEvidence > 0 ? Math.round((preservedEvidence / totalEvidence) * 100) : null,
      averageIoCsPerIncident: incidents.length > 0 
        ? Math.round(incidents.reduce((sum, i) => sum + i.iocCount, 0) / incidents.length) 
        : 0
    },
    breakdowns: {
      byType: incidentsByType,
      bySeverity: incidentsBySeverity,
      byStatus: incidentsByStatus
    },
    evidence: {
      total: totalEvidence,
      preserved: preservedEvidence,
      analyzing: evidenceList.filter(e => e.status === 'analyzing').length,
      archived: evidenceList.filter(e => e.status === 'archived').length,
      totalSizeBytes: evidenceList.reduce((sum, e) => sum + e.size, 0)
    },
    tasks: {
      total: totalTasks,
      completed: completedTasks,
      inProgress: taskList.filter(t => t.status === 'in_progress').length,
      pending: taskList.filter(t => t.status === 'pending').length,
      blocked: taskList.filter(t => t.status === 'blocked').length
    },
    playbooks: {
      total: playbooks.length,
      automated: playbooks.filter(p => p.autoExecute).length,
      categories: [...new Set(playbooks.map(p => p.category))]
    },
    alerts: {
      total: alerts.length,
      active: alerts.filter(a => a.status === 'active').length,
      acknowledged: alerts.filter(a => a.status === 'acknowledged').length,
      resolved: alerts.filter(a => a.status === 'resolved').length,
      critical: alerts.filter(a => a.severity === 'critical').length
    },
    analystWorkload: (() => {
      const workload: Record<string, { name: string; open: number; critical: number }> = {};
      incidents.forEach(i => {
        if (i.assignedTo && i.status !== 'closed') {
          if (!workload[i.assignedTo]) {
            workload[i.assignedTo] = { name: i.assigneeName || i.assignedTo, open: 0, critical: 0 };
          }
          workload[i.assignedTo].open++;
          if (i.severity === 'critical' || i.severity === 'high') {
            workload[i.assignedTo].critical++;
          }
        }
      });
      return workload;
    })()
  });
}

function handleGetAlerts(req: Request) {
  const url = new URL(req.url || 'http://localhost');
  
  let filtered = [...alerts];
  
  // Filter by status
  const status = url.searchParams.get('status');
  if (status) {
    filtered = filtered.filter(a => a.status === status);
  }
  
  // Filter by severity
  const severity = url.searchParams.get('severity');
  if (severity) {
    filtered = filtered.filter(a => a.severity === severity);
  }
  
  // Sort by timestamp descending
  filtered.sort((a, b) => 
    new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()
  );
  
  return Response.json({
    total: filtered.length,
    alerts: filtered
  });
}

async function handleSiemIntegration(req: Request) {
  const body = await req.json();
  const { hours = 24, maxAlerts = 50 } = body;
  
  // Simulate pulling alerts from SIEM
  const cutoffTime = new Date(Date.now() - hours * 3600000);
  
  // Generate simulated SIEM alerts
  const siemAlerts = [];
  
  // Use existing alerts that match timeframe
  const existingAlerts = alerts
    .filter(a => new Date(a.timestamp) >= cutoffTime && a.status === 'active')
    .slice(0, maxAlerts);
  
  siemAlerts.push(...existingAlerts);
  
  // Generate some new simulated alerts if needed
  if (siemAlerts.length < maxAlerts) {
    const simulatedTypes = [
      { title: 'Brute Force Login Attempt', severity: 'medium' as Severity, ruleName: 'Multiple Failed Auth' },
      { title: 'Port Scan Detected', severity: 'low' as Severity, ruleName: 'Network Reconnaissance' },
      { title: 'Suspicious File Download', severity: 'high' as Severity, ruleName: 'Known Bad Hash' },
      { title: 'Privilege Escalation Attempt', severity: 'critical' as Severity, ruleName: 'Privilege Increase' },
      { title: 'Lateral Movement Detected', severity: 'high' as Severity, ruleName: 'Unusual Auth Hop' }
    ];
    
    for (let i = siemAlerts.length; i < maxAlerts; i++) {
      const template = simulatedTypes[i % simulatedTypes.length];
      siemAlerts.push({
        id: `SIEM-${Date.now()}-${i}`,
        source: 'SIEM Integration',
        title: template.title,
        description: `Alert pulled from SIEM - ${template.ruleName}`,
        severity: template.severity,
        status: 'active' as const,
        ruleName: template.ruleName,
        rawLog: JSON.stringify({ source: 'siem_pull', timestamp: new Date().toISOString() }),
        timestamp: new Date(cutoffTime.getTime() + Math.random() * hours * 3600000).toISOString(),
        iocs: []
      });
    }
  }
  
  // Add any new alerts to our store
  const newAlerts = siemAlerts.filter(a => !alerts.find(existing => existing.id === a.id));
  alerts.push(...newAlerts);
  
  return Response.json({
    success: true,
    message: `Pulled ${siemAlerts.length} alerts from SIEM`,
    parameters: { hours, maxAlerts },
    pulledAt: new Date().toISOString(),
    alerts: siemAlerts,
    summary: {
      total: siemAlerts.length,
      critical: siemAlerts.filter(a => a.severity === 'critical').length,
      high: siemAlerts.filter(a => a.severity === 'high').length,
      alreadyInIncidents: siemAlerts.filter(a => a.incidentId).length
    }
  });
}

// ===== ROUTER =====

const server = serve({
  port: PORT,
  async fetch(req: Request) {
    const url = new URL(req.url);
    const path = url.pathname;
    const method = req.method;
    
    try {
      // Root - Service info
      if (path === '/' && method === 'GET') {
        return handleServiceInfo();
      }
      
      // Health check
      if (path === '/api/health' && method === 'GET') {
        return handleHealth();
      }
      
      // Incident endpoints
      if (path === '/api/incidents' && method === 'GET') {
        return handleGetIncidents(req);
      }
      
      if (path === '/api/incidents/create' && method === 'POST') {
        return handleCreateIncident(req);
      }
      
      const incidentMatch = path.match(/^\/api\/incidents\/([^\/]+)$/);
      if (incidentMatch && method === 'GET') {
        return handleGetIncident(incidentMatch[1]);
      }
      
      if (incidentMatch && method === 'PUT') {
        return handleUpdateIncident(incidentMatch[1], req);
      }
      
      if (incidentMatch && method === 'DELETE') {
        return handleDeleteIncident(incidentMatch[1]);
      }
      
      const statusMatch = path.match(/^\/api\/incidents\/([^\/]+)\/status$/);
      if (statusMatch && method === 'PATCH') {
        return handleUpdateStatus(statusMatch[1], req);
      }
      
      const severityMatch = path.match(/^\/api\/incidents\/([^\/]+)\/severity$/);
      if (severityMatch && method === 'PATCH') {
        return handleUpdateSeverity(severityMatch[1], req);
      }
      
      const assignMatch = path.match(/^\/api\/incidents\/([^\/]+)\/assign$/);
      if (assignMatch && method === 'POST') {
        return handleAssignIncident(assignMatch[1], req);
      }
      
      const commentMatch = path.match(/^\/api\/incidents\/([^\/]+)\/comment$/);
      if (commentMatch && method === 'POST') {
        return handleAddComment(commentMatch[1], req);
      }
      
      const evidenceMatch = path.match(/^\/api\/incidents\/([^\/]+)\/evidence$/);
      if (evidenceMatch && method === 'POST') {
        return handleAddEvidence(evidenceMatch[1], req);
      }
      
      // Evidence endpoints
      if (path === '/api/evidence' && method === 'GET') {
        return handleGetEvidence(req);
      }
      
      const evidenceIdMatch = path.match(/^\/api\/evidence\/([^\/]+)$/);
      if (evidenceIdMatch && method === 'GET') {
        return handleGetEvidenceById(evidenceIdMatch[1]);
      }
      
      // Playbook endpoints
      if (path === '/api/playbooks' && method === 'GET') {
        return handleGetPlaybooks();
      }
      
      const playbookIdMatch = path.match(/^\/api\/playbooks\/([^\/]+)$/);
      if (playbookIdMatch && method === 'GET') {
        return handleGetPlaybookById(playbookIdMatch[1]);
      }
      
      if (path === '/api/playbooks/execute' && method === 'POST') {
        return handleExecutePlaybook(req);
      }
      
      // Task endpoints
      if (path === '/api/tasks' && method === 'GET') {
        return handleGetTasks();
      }
      
      const taskIdMatch = path.match(/^\/api\/tasks\/([^\/]+)$/);
      if (taskIdMatch && method === 'PUT') {
        return handleUpdateTask(taskIdMatch[1], req);
      }
      
      // Timeline endpoint
      const timelineMatch = path.match(/^\/api\/timeline\/([^\/]+)$/);
      if (timelineMatch && method === 'GET') {
        return handleGetTimeline(timelineMatch[1]);
      }
      
      // Post-mortem report
      if (path === '/api/report/post-mortem' && method === 'GET') {
        const incidentId = url.searchParams.get('incidentId') || undefined;
        return handlePostMortem(incidentId);
      }
      
      // Statistics
      if (path === '/api/statistics' && method === 'GET') {
        return handleStatistics();
      }
      
      // Alerts
      if (path === '/api/alerts' && method === 'GET') {
        return handleGetAlerts(req);
      }
      
      // SIEM Integration
      if (path === '/api/integrate/siem' && method === 'POST') {
        return handleSiemIntegration(req);
      }
      
      // 404
      return Response.json({ 
        error: 'Not Found', 
        path, 
        method,
        availableEndpoints: [
          'GET /',
          'GET /api/health',
          'GET /api/incidents',
          'POST /api/incidents/create',
          'GET /api/incidents/:id',
          'PUT /api/incidents/:id',
          'DELETE /api/incidents/:id',
          'PATCH /api/incidents/:id/status',
          'PATCH /api/incidents/:id/severity',
          'POST /api/incidents/:id/assign',
          'POST /api/incidents/:id/comment',
          'POST /api/incidents/:id/evidence',
          'GET /api/evidence',
          'GET /api/evidence/:id',
          'GET /api/playbooks',
          'GET /api/playbooks/:id',
          'POST /api/playbooks/execute',
          'GET /api/tasks',
          'PUT /api/tasks/:id',
          'GET /api/timeline/:incidentId',
          'GET /api/report/post-mortem',
          'GET /api/statistics',
          'GET /api/alerts',
          'POST /api/integrate/siem'
        ]
      }, { status: 404 });
      
    } catch (error) {
      console.error('Error handling request:', error);
      return Response.json({ 
        error: 'Internal Server Error',
        message: error instanceof Error ? error.message : 'Unknown error'
      }, { status: 500 });
    }
  }
});

console.log(`
╔══════════════════════════════════════════════════════════════╗
║                                                              ║
║   🔒 SECURITI Incident Response Hub                          ║
║   ─────────────────────────────────────                      ║
║   Automated Incident Response Platform                       ║
║   Port: ${PORT}                                                 ║
║   Framework: NIST SP 800-61 | MITRE ATT&CK                   ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝
`);

export { server };
