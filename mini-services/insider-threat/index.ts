/**
 * Insider Threat Detector - User Entity Behavior Analytics (UEBA) & DLP Monitoring System
 * Comprehensive insider threat detection API with behavioral analysis and data loss prevention
 * Port: 3191
 */

const PORT = 3191;

// ============== DATA MODELS ==============

interface UserProfile {
  id: string;
  name: string;
  email: string;
  department: string;
  role: string;
  riskScore: number;
  riskLevel: 'critical' | 'high' | 'medium' | 'low';
  status: 'active' | 'suspended' | 'under-investigation' | 'terminated';
  lastActivity: string;
  loginCount24h: number;
  filesAccessed24h: number;
  dataDownloadedMB: number;
  anomalyCount: number;
  baselineDeviation: number;
  threatIndicators: ThreatIndicator[];
  mitreTechniques: MitreTechnique[];
}

interface ThreatIndicator {
  type: 'data-theft' | 'sabotage' | 'fraud' | 'policy-violation' | 'privilege-abuse';
  severity: 'critical' | 'high' | 'medium' | 'low';
  description: string;
  detectedAt: string;
  confidence: number;
}

interface MitreTechnique {
  id: string;
  name: string;
  tactic: string;
  description: string;
  detected: boolean;
  evidenceCount: number;
}

interface Alert {
  id: string;
  userId: string;
  userName: string;
  type: 'anomaly' | 'policy-violation' | 'data-exfiltration' | 'privilege-escalation' | 'sabotage-indicator';
  severity: 'critical' | 'high' | 'medium' | 'low';
  title: string;
  description: string;
  status: 'open' | 'investigating' | 'resolved' | 'false-positive' | 'escalated';
  createdAt: string;
  updatedAt: string;
  assignedTo?: string;
  mitreId?: string;
  evidence: Evidence[];
  riskScore: number;
}

interface Evidence {
  type: 'log' | 'screenshot' | 'network' | 'file-access' | 'email';
  description: string;
  timestamp: string;
  details: Record<string, unknown>;
}

interface DLPPolicy {
  id: string;
  name: string;
  type: 'content-inspection' | 'regex-pattern' | 'fingerprint' | 'ml-classification';
  status: 'active' | 'inactive' | 'draft';
  sensitivity: 'public' | 'internal' | 'confidential' | 'restricted' | 'top-secret';
  description: string;
  patterns: string[];
  actions: string[];
  violationCount: number;
  lastTriggered?: string;
  createdBy: string;
  createdAt: string;
}

interface DLPViolation {
  id: string;
  policyId: string;
  policyName: string;
  userId: string;
  userName: string;
  fileType: string;
  fileName: string;
  fileSize: number;
  action: 'upload' | 'download' | 'email' | 'usb-copy' | 'cloud-upload' | 'print';
  destination: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  status: 'blocked' | 'allowed' | 'quarantined' | 'pending-review';
  timestamp: string;
  contentMatched: string[];
  riskScore: number;
}

interface BehaviorBaseline {
  userId: string;
  userName: string;
  metrics: {
    avgLoginTime: string;
    loginTimeStdDev: number;
    avgFilesAccessedPerDay: number;
    avgDataTransferredMB: number;
    typicalWorkHours: { start: string; end: string };
    typicalLocations: string[];
    typicalApplications: string[];
    emailRecipientsAvg: number;
    printJobsAvg: number;
    usbUsageFrequency: string;
  };
  establishedDate: string;
  lastUpdated: string;
  confidenceLevel: number;
  sampleSize: number;
}

interface Anomaly {
  id: string;
  userId: string;
  userName: string;
  type: 'time-anomaly' | 'volume-anomaly' | 'location-anomaly' | 'behavioral-anomaly' | 'access-anomaly';
  severity: 'critical' | 'high' | 'medium' | 'low';
  description: string;
  baselineValue: number;
  actualValue: number;
  deviationPercent: number;
  detectedAt: string;
  mlConfidence: number;
  category: string;
  riskImpact: string;
}

interface DataAccessRecord {
  id: string;
  userId: string;
  userName: string;
  resourceType: 'database' | 'file' | 'api' | 'cloud-storage' | 'email-archive';
  resourceName: string;
  resourcePath: string;
  accessType: 'read' | 'write' | 'delete' | 'export' | 'share';
  classification: 'public' | 'internal' | 'confidential' | 'restricted' | 'top-secret';
  timestamp: string;
  duration: number;
  sourceIP: string;
  userAgent: string;
  riskScore: number;
}

interface ExfiltrationAttempt {
  id: string;
  userId: string;
  userName: string;
  method: 'email-attachment' | 'cloud-upload' | 'usb-transfer' | 'web-upload' | 'dns-tunnel' | 'encrypted-archive';
  dataSize: number;
  fileTypes: string[];
  fileNames: string[];
  destination: string;
  destinationIP?: string;
  timestamp: string;
  status: 'detected' | 'blocked' | 'allowed' | 'investigating';
  riskScore: number;
  indicators: string[];
}

interface LoginEvent {
  id: string;
  userId: string;
  userName: string;
  timestamp: string;
  sourceIP: string;
  location: { city: string; country: string; lat: number; lng: number };
  device: string;
  os: string;
  browser: string;
  authMethod: 'password' | 'mfa' | 'sso' | 'token' | 'biometric';
  status: 'success' | 'failure' | 'locked' | 'suspicious';
  riskScore: number;
  anomalies: string[];
}

interface FileActivity {
  id: string;
  userId: string;
  userName: string;
  action: 'access' | 'modify' | 'delete' | 'copy' | 'move' | 'rename' | 'encrypt' | 'compress';
  filePath: string;
  fileName: string;
  fileType: string;
  fileSize: number;
  classification: 'public' | 'internal' | 'confidential' | 'restricted' | 'top-secret';
  timestamp: string;
  sourceIP: string;
  riskScore: number;
  isSensitive: boolean;
}

interface EmailActivity {
  id: string;
  userId: string;
  userName: string;
  recipients: string[];
  subject: string;
  hasAttachments: boolean;
  attachmentNames?: string[];
  attachmentSizes?: number[];
  externalRecipients: number;
  timestamp: string;
  dlpStatus: 'clean' | 'flagged' | 'blocked' | 'quarantined';
  riskScore: number;
  policyViolations: string[];
}

interface DownloadActivity {
  id: string;
  userId: string;
  userName: string;
  fileName: string;
  fileType: string;
  fileSize: number;
  source: string;
  destination: string;
  timestamp: string;
  classification: 'public' | 'internal' | 'confidential' | 'restricted' | 'top-secret';
  riskScore: number;
  blocked: boolean;
  reason?: string;
}

interface TimelineEvent {
  id: string;
  userId: string;
  timestamp: string;
  type: 'login' | 'logout' | 'file-access' | 'email-sent' | 'download' | 'upload' | 'permission-change' | 'alert-triggered';
  description: string;
  severity: 'info' | 'warning' | 'danger';
  details: Record<string, unknown>;
  riskScore: number;
}

interface ThreatScenario {
  id: string;
  name: string;
  category: 'data-theft' | 'sabotage' | 'fraud' | 'privilege-escalation' | 'policy-evasion';
  description: string;
  difficulty: 'easy' | 'medium' | 'hard' | 'expert';
  estimatedDuration: string;
  steps: ScenarioStep[];
  detectionMethods: string[];
  mitigationStrategies: string[];
  mitreMapping: string[];
}

interface ScenarioStep {
  step: number;
  action: string;
  description: string;
  indicators: string[];
  expectedDetection: boolean;
}

interface RiskReport {
  generatedAt: string;
  period: { start: string; end: string };
  summary: {
    totalUsersMonitored: number;
    highRiskUsers: number;
    criticalAlerts: number;
    totalAlerts: number;
    resolvedAlerts: number;
    falsePositives: number;
    averageRiskScore: number;
    riskTrend: 'increasing' | 'stable' | 'decreasing';
  };
  topRisks: { userId: string; name: string; score: number; reason: string }[];
  threatDistribution: Record<string, number>;
  departmentBreakdown: { department: string; avgRisk: number; alertCount: number }[];
  recommendations: string[];
}

interface DashboardMetrics {
  overview: {
    totalUsers: number;
    activeUsers: number;
    highRiskUsers: number;
    criticalAlerts: number;
    openInvestigations: number;
    policiesActive: number;
    violationsToday: number;
    anomaliesDetected: number;
  };
  riskTrend: { date: string; avgScore: number; criticalCount: number }[];
  alertTrend: { date: string; count: number }[];
  topThreatActors: { name: string; department: string; riskScore: number; alerts: number }[];
  threatTypes: { type: string; count: number; percentage: number }[];
  recentActivity: TimelineEvent[];
  systemHealth: {
    mlModelAccuracy: number;
    dataProcessedToday: number;
    apiLatency: number;
    uptime: number;
  };
}

interface CriticalAsset {
  id: string;
  name: string;
  type: 'database' | 'file-server' | 'application' | 'cloud-bucket' | 'api-endpoint';
  classification: 'public' | 'internal' | 'confidential' | 'restricted' | 'top-secret';
  owner: string;
  department: string;
  accessCount24h: number;
  uniqueUsers24h: number;
  lastAccess: string;
  riskScore: number;
  sensitiveFields: string[];
  accessPolicies: string[];
}

// ============== MOCK DATA GENERATION ==============

const generateUsers = (): UserProfile[] => [
  {
    id: 'USR-001',
    name: 'John Mitchell',
    email: 'john.mitchell@company.com',
    department: 'Engineering',
    role: 'Senior Developer',
    riskScore: 87,
    riskLevel: 'critical',
    status: 'active',
    lastActivity: '2025-01-15T14:32:00Z',
    loginCount24h: 47,
    filesAccessed24h: 234,
    dataDownloadedMB: 2847,
    anomalyCount: 12,
    baselineDeviation: 342,
    threatIndicators: [
      { type: 'data-theft', severity: 'critical', description: 'Mass download of customer database before resignation', detectedAt: '2025-01-15T02:15:00Z', confidence: 94 },
      { type: 'privilege-abuse', severity: 'high', description: 'Unauthorized access to HR payroll system', detectedAt: '2025-01-14T18:45:00Z', confidence: 87 },
      { type: 'policy-violation', severity: 'medium', description: 'Upload to personal cloud storage detected', detectedAt: '2025-01-13T09:20:00Z', confidence: 78 }
    ],
    mitreTechniques: [
      { id: 'T1078', name: 'Valid Accounts', tactic: 'Initial Access', description: 'Using legitimate credentials for unauthorized access', detected: true, evidenceCount: 23 },
      { id: 'T1098', name: 'Account Manipulation', tactic: 'Persistence', description: 'Manipulating accounts for persistent access', detected: true, evidenceCount: 5 },
      { id: 'T1021', name: 'Remote Services', tactic: 'Lateral Movement', description: 'Using remote services for lateral movement', detected: true, evidenceCount: 8 }
    ]
  },
  {
    id: 'USR-002',
    name: 'Sarah Chen',
    email: 'sarah.chen@company.com',
    department: 'Finance',
    role: 'Financial Analyst',
    riskScore: 72,
    riskLevel: 'high',
    status: 'under-investigation',
    lastActivity: '2025-01-15T13:15:00Z',
    loginCount24h: 8,
    filesAccessed24h: 156,
    dataDownloadedMB: 892,
    anomalyCount: 7,
    baselineDeviation: 189,
    threatIndicators: [
      { type: 'fraud', severity: 'critical', description: 'Unusual invoice modifications before quarter end', detectedAt: '2025-01-15T11:30:00Z', confidence: 91 },
      { type: 'data-theft', severity: 'high', description: 'Export of financial reports to personal email', detectedAt: '2025-01-14T16:00:00Z', confidence: 85 }
    ],
    mitreTechniques: [
      { id: 'T1078', name: 'Valid Accounts', tactic: 'Initial Access', description: 'Using legitimate credentials for unauthorized access', detected: true, evidenceCount: 12 },
      { id: 'T1003', name: 'OS Credential Dumping', tactic: 'Credential Access', description: 'Dumping credentials from local system', detected: false, evidenceCount: 0 }
    ]
  },
  {
    id: 'USR-003',
    name: 'Michael Rodriguez',
    email: 'm.rodriguez@company.com',
    department: 'IT Operations',
    role: 'System Administrator',
    riskScore: 65,
    riskLevel: 'high',
    status: 'active',
    lastActivity: '2025-01-15T14:45:00Z',
    loginCount24h: 15,
    filesAccessed24h: 89,
    dataDownloadedMB: 456,
    anomalyCount: 5,
    baselineDeviation: 145,
    threatIndicators: [
      { type: 'privilege-abuse', severity: 'high', description: 'Excessive privileged account usage outside business hours', detectedAt: '2025-01-15T03:22:00Z', confidence: 82 }
    ],
    mitreTechniques: [
      { id: 'T1078', name: 'Valid Accounts', tactic: 'Initial Access', description: 'Using legitimate credentials for unauthorized access', detected: true, evidenceCount: 18 },
      { id: 'T1098', name: 'Account Manipulation', tactic: 'Persistence', description: 'Creating backdoor accounts', detected: true, evidenceCount: 2 }
    ]
  },
  {
    id: 'USR-004',
    name: 'Emily Watson',
    email: 'e.watson@company.com',
    department: 'HR',
    role: 'HR Manager',
    riskScore: 54,
    riskLevel: 'medium',
    status: 'active',
    lastActivity: '2025-01-15T12:00:00Z',
    loginCount24h: 6,
    filesAccessed24h: 67,
    dataDownloadedMB: 234,
    anomalyCount: 3,
    baselineDeviation: 87,
    threatIndicators: [
      { type: 'policy-violation', severity: 'medium', description: 'Access to employee records without business justification', detectedAt: '2025-01-14T10:15:00Z', confidence: 68 }
    ],
    mitreTechniques: []
  },
  {
    id: 'USR-005',
    name: 'David Kim',
    email: 'd.kim@company.com',
    department: 'Research & Development',
    role: 'Lead Researcher',
    riskScore: 48,
    riskLevel: 'medium',
    status: 'active',
    lastActivity: '2025-01-15T14:20:00Z',
    loginCount24h: 4,
    filesAccessed24h: 45,
    dataDownloadedMB: 178,
    anomalyCount: 2,
    baselineDeviation: 56,
    threatIndicators: [
      { type: 'data-theft', severity: 'medium', description: 'Large IP document downloads before conference attendance', detectedAt: '2025-01-13T14:00:00Z', confidence: 62 }
    ],
    mitreTechniques: []
  },
  {
    id: 'USR-006',
    name: 'Lisa Thompson',
    email: 'l.thompson@company.com',
    department: 'Sales',
    role: 'Sales Director',
    riskScore: 35,
    riskLevel: 'low',
    status: 'active',
    lastActivity: '2025-01-15T11:30:00Z',
    loginCount24h: 3,
    filesAccessed24h: 23,
    dataDownloadedMB: 89,
    anomalyCount: 0,
    baselineDeviation: 12,
    threatIndicators: [],
    mitreTechniques: []
  },
  {
    id: 'USR-007',
    name: 'Robert Chang',
    email: 'r.chang@company.com',
    department: 'Legal',
    role: 'Legal Counsel',
    riskScore: 41,
    riskLevel: 'medium',
    status: 'active',
    lastActivity: '2025-01-15T10:45:00Z',
    loginCount24h: 5,
    filesAccessed24h: 38,
    dataDownloadedMB: 145,
    anomalyCount: 1,
    baselineDeviation: 34,
    threatIndicators: [
      { type: 'policy-violation', severity: 'low', description: 'Client list export to personal device', detectedAt: '2025-01-12T16:30:00Z', confidence: 55 }
    ],
    mitreTechniques: []
  },
  {
    id: 'USR-008',
    name: 'Amanda Foster',
    email: 'a.foster@company.com',
    department: 'Marketing',
    role: 'Marketing Manager',
    riskScore: 28,
    riskLevel: 'low',
    status: 'active',
    lastActivity: '2025-01-15T09:15:00Z',
    loginCount24h: 2,
    filesAccessed24h: 15,
    dataDownloadedMB: 45,
    anomalyCount: 0,
    baselineDeviation: 8,
    threatIndicators: [],
    mitreTechniques: []
  }
];

const generateAlerts = (): Alert[] => [
  {
    id: 'ALT-001',
    userId: 'USR-001',
    userName: 'John Mitchell',
    type: 'data-exfiltration',
    severity: 'critical',
    title: 'Critical Data Exfiltration Detected',
    description: 'User downloaded 2.8GB of customer PII data in 24 hours, exceeding baseline by 340%',
    status: 'open',
    createdAt: '2025-01-15T02:15:00Z',
    updatedAt: '2025-01-15T02:15:00Z',
    assignedTo: 'SOC Team',
    mitreId: 'T1048',
    evidence: [
      { type: 'network', description: 'Large outbound data transfer detected', timestamp: '2025-01-15T02:10:00Z', details: { bytes: 2847000000, destination: 'unknown-cloud-storage.com' } },
      { type: 'file-access', description: 'Multiple sensitive file accesses logged', timestamp: '2025-01-15T01:00:00Z', details: { fileCount: 234, classifications: ['confidential', 'restricted'] } },
      { type: 'log', description: 'Anomalous login pattern detected', timestamp: '2025-01-15T00:30:00Z', details: { logins: 47, normalBaseline: 5 } }
    ],
    riskScore: 95
  },
  {
    id: 'ALT-002',
    userId: 'USR-002',
    userName: 'Sarah Chen',
    type: 'anomaly',
    severity: 'critical',
    title: 'Financial Fraud Indicator',
    description: 'Unusual pattern of invoice modifications detected, potential fraud scheme',
    status: 'investigating',
    createdAt: '2025-01-15T11:30:00Z',
    updatedAt: '2025-01-15T14:00:00Z',
    assignedTo: 'Fraud Investigation Team',
    mitreId: 'T1078',
    evidence: [
      { type: 'file-access', description: 'Invoice modification pattern detected', timestamp: '2025-01-15T11:25:00Z', details: { modifiedInvoices: 15, totalAmount: 234500 } },
      { type: 'email', description: 'Suspicious email correspondence with vendor', timestamp: '2025-01-14T16:00:00Z', details: { recipient: 'external-vendor.com', attachments: 3 } }
    ],
    riskScore: 88
  },
  {
    id: 'ALT-003',
    userId: 'USR-003',
    userName: 'Michael Rodriguez',
    type: 'privilege-escalation',
    severity: 'high',
    title: 'Privileged Account Abuse',
    description: 'System admin account used for non-administrative tasks during off-hours',
    status: 'open',
    createdAt: '2025-01-15T03:22:00Z',
    updatedAt: '2025-01-15T03:22:00Z',
    mitreId: 'T1078',
    evidence: [
      { type: 'log', description: 'Off-hours privileged command execution', timestamp: '2025-01-15T03:15:00Z', details: { commands: ['usermod', 'chmod 777'], targetSystems: 5 } },
      { type: 'file-access', description: 'Access to password database', timestamp: '2025-01-15T03:10:00Z', details: { table: 'credentials', rows: 1500 } }
    ],
    riskScore: 76
  },
  {
    id: 'ALT-004',
    userId: 'USR-001',
    userName: 'John Mitchell',
    type: 'policy-violation',
    severity: 'high',
    title: 'DLP Policy Violation - Cloud Upload',
    description: 'Attempted upload of confidential code repository to personal cloud storage',
    status: 'open',
    createdAt: '2025-01-13T09:20:00Z',
    updatedAt: '2025-01-13T09:20:00Z',
    evidence: [
      { type: 'network', description: 'Cloud storage upload blocked by DLP', timestamp: '2025-01-13T09:18:00Z', details: { service: 'personal-drive.com', blocked: true, fileSize: 450000000 } }
    ],
    riskScore: 71
  },
  {
    id: 'ALT-005',
    userId: 'USR-005',
    userName: 'David Kim',
    type: 'data-exfiltration',
    severity: 'medium',
    title: 'Suspicious IP Download Pattern',
    description: 'Large volume downloads of R&D documents before planned travel',
    status: 'investigating',
    createdAt: '2025-01-13T14:00:00Z',
    updatedAt: '2025-01-14T09:00:00Z',
    assignedTo: 'IP Protection Team',
    evidence: [
      { type: 'file-access', description: 'IP document bulk download', timestamp: '2025-01-13T13:45:00Z', details: { documents: 45, categories: ['patents', 'trade-secrets'] } }
    ],
    riskScore: 58
  },
  {
    id: 'ALT-006',
    userId: 'USR-004',
    userName: 'Emily Watson',
    type: 'anomaly',
    severity: 'medium',
    title: 'Unusual HR Data Access',
    description: 'Access to employee records outside normal job function scope',
    status: 'open',
    createdAt: '2025-01-14T10:15:00Z',
    updatedAt: '2025-01-14T10:15:00Z',
    evidence: [
      { type: 'file-access', description: 'Employee record batch access', timestamp: '2025-01-14T10:10:00Z', details: { records: 200, departments: ['Engineering', 'Finance'] } }
    ],
    riskScore: 52
  },
  {
    id: 'ALT-007',
    userId: 'USR-007',
    userName: 'Robert Chang',
    type: 'policy-violation',
    severity: 'low',
    title: 'Client List Export',
    description: 'Export of client contact list to personal device',
    status: 'resolved',
    createdAt: '2025-01-12T16:30:00Z',
    updatedAt: '2025-01-13T10:00:00Z',
    evidence: [
      { type: 'file-access', description: 'Client list CSV export', timestamp: '2025-01-12T16:25:00Z', details: { records: 500, format: 'csv' } }
    ],
    riskScore: 42
  },
  {
    id: 'ALT-008',
    userId: 'USR-001',
    userName: 'John Mitchell',
    type: 'sabotage-indicator',
    severity: 'critical',
    title: 'Potential Sabotage Activity Detected',
    description: 'Pattern consistent with disgruntled employee behavior - code modifications before departure',
    status: 'escalated',
    createdAt: '2025-01-14T22:00:00Z',
    updatedAt: '2025-01-15T08:00:00Z',
    assignedTo: 'Executive Security Team',
    mitreId: 'T1565',
    evidence: [
      { type: 'file-access', description: 'Production code modifications', timestamp: '2025-01-14T21:50:00Z', details: { filesModified: 12, repositories: ['main-app', 'auth-service'] } },
      { type: 'log', description: 'Backdoor-like code patterns introduced', timestamp: '2025-01-14T21:30:00Z', details: { suspiciousPatterns: ['hardcoded-creds', 'debug-backdoor'] } }
    ],
    riskScore: 92
  }
];

const generateDLPPolicies = (): DLPPolicy[] => [
  {
    id: 'DLP-001',
    name: 'PII Detection Policy',
    type: 'regex-pattern',
    status: 'active',
    sensitivity: 'confidential',
    description: 'Detects personally identifiable information including SSN, credit card numbers, and passport data',
    patterns: ['\\b\\d{3}-\\d{2}-\\d{4}\\b', '\\b4[0-9]{12}(?:[0-9]{3})?\\b', '[A-Z]{2}\\d{7}'],
    actions: ['block', 'alert', 'quarantine'],
    violationCount: 47,
    lastTriggered: '2025-01-15T14:20:00Z',
    createdBy: 'Security Team',
    createdAt: '2024-06-15T10:00:00Z'
  },
  {
    id: 'DLP-002',
    name: 'Financial Data Protection',
    type: 'content-inspection',
    status: 'active',
    sensitivity: 'restricted',
    description: 'Protects financial statements, M&A documents, and earnings reports',
    patterns: ['earnings', 'M&A', 'acquisition', 'revenue.*forecast'],
    actions: ['block', 'alert', 'encrypt'],
    violationCount: 23,
    lastTriggered: '2025-01-15T11:30:00Z',
    createdBy: 'Compliance Team',
    createdAt: '2024-07-01T09:00:00Z'
  },
  {
    id: 'DLP-003',
    name: 'Source Code Protection',
    type: 'fingerprint',
    status: 'active',
    sensitivity: 'top-secret',
    description: 'Prevents exfiltration of proprietary source code and algorithms',
    patterns: ['proprietary-algorithm', 'trade-secret', 'copyright.*company'],
    actions: ['block', 'alert', 'terminate-session'],
    violationCount: 12,
    lastTriggered: '2025-01-13T09:20:00Z',
    createdBy: 'Engineering Security',
    createdAt: '2024-08-10T14:00:00Z'
  },
  {
    id: 'DLP-004',
    name: 'Customer Database Protection',
    type: 'ml-classification',
    status: 'active',
    sensitivity: 'restricted',
    description: 'ML-based detection of customer data exports and database dumps',
    patterns: ['customer.*list', 'user.*export', 'database.*dump'],
    actions: ['block', 'alert', 'quarantine', 'notify-dpo'],
    violationCount: 8,
    lastTriggered: '2025-01-15T02:15:00Z',
    createdBy: 'Data Protection Officer',
    createdAt: '2024-09-01T08:00:00Z'
  },
  {
    id: 'DLP-005',
    name: 'IP and Patent Documents',
    type: 'content-inspection',
    status: 'active',
    sensitivity: 'confidential',
    description: 'Protects intellectual property including patents and trade secrets',
    patterns: ['patent.*pending', 'confidential.*invention', 'proprietary.*technology'],
    actions: ['alert', 'encrypt', 'watermark'],
    violationCount: 5,
    lastTriggered: '2025-01-13T14:00:00Z',
    createdBy: 'Legal Department',
    createdAt: '2024-10-15T11:00:00Z'
  },
  {
    id: 'DLP-006',
    name: 'Healthcare Information (HIPAA)',
    type: 'regex-pattern',
    status: 'active',
    sensitivity: 'restricted',
    description: 'HIPAA compliant PHI detection and protection',
    patterns: ['medical.*record', 'patient.*id', 'diagnosis.*code'],
    actions: ['block', 'alert', 'audit-log'],
    violationCount: 3,
    lastTriggered: '2025-01-10T16:45:00Z',
    createdBy: 'Compliance Team',
    createdAt: '2024-11-01T09:00:00Z'
  },
  {
    id: 'DLP-007',
    name: 'Credential Protection',
    type: 'regex-pattern',
    status: 'draft',
    sensitivity: 'top-secret',
    description: 'Detects and blocks transmission of passwords, API keys, and tokens',
    patterns: ['password', 'api[_-]?key', 'secret[_-]?key', 'Bearer\s+[A-Za-z0-9]'],
    actions: ['block', 'alert', 'rotate-credential'],
    violationCount: 0,
    createdBy: 'Security Team',
    createdAt: '2025-01-14T10:00:00Z'
  }
];

const generateDLPViolations = (): DLPViolation[] => [
  {
    id: 'VIOL-001',
    policyId: 'DLP-004',
    policyName: 'Customer Database Protection',
    userId: 'USR-001',
    userName: 'John Mitchell',
    fileType: 'csv',
    fileName: 'customer_export_jan2025.csv',
    fileSize: 2560000000,
    action: 'download',
    destination: 'local-workstation',
    severity: 'critical',
    status: 'pending-review',
    timestamp: '2025-01-15T02:15:00Z',
    contentMatched: ['customer.*list', 'database.*dump'],
    riskScore: 95
  },
  {
    id: 'VIOL-002',
    policyId: 'DLP-002',
    policyName: 'Financial Data Protection',
    userId: 'USR-002',
    userName: 'Sarah Chen',
    fileType: 'xlsx',
    fileName: 'Q4_earnings_draft.xlsx',
    fileSize: 4500000,
    action: 'email',
    destination: 'personal-email@gmail.com',
    severity: 'critical',
    status: 'quarantined',
    timestamp: '2025-01-15T11:30:00Z',
    contentMatched: ['earnings', 'revenue.*forecast'],
    riskScore: 88
  },
  {
    id: 'VIOL-003',
    policyId: 'DLP-003',
    policyName: 'Source Code Protection',
    userId: 'USR-001',
    userName: 'John Mitchell',
    fileType: 'zip',
    fileName: 'source-code-backup.zip',
    fileSize: 450000000,
    action: 'cloud-upload',
    destination: 'personal-cloud-storage.com',
    severity: 'high',
    status: 'blocked',
    timestamp: '2025-01-13T09:20:00Z',
    contentMatched: ['proprietary-algorithm', 'copyright.*company'],
    riskScore: 82
  },
  {
    id: 'VIOL-004',
    policyId: 'DLP-005',
    policyName: 'IP and Patent Documents',
    userId: 'USR-005',
    userName: 'David Kim',
    fileType: 'pdf',
    fileName: 'patent_application_2025.pdf',
    fileSize: 25000000,
    action: 'usb-copy',
    destination: 'USB Device [SanDisk-ABC123]',
    severity: 'high',
    status: 'allowed',
    timestamp: '2025-01-13T14:00:00Z',
    contentMatched: ['patent.*pending', 'proprietary.*technology'],
    riskScore: 65
  },
  {
    id: 'VIOL-005',
    policyId: 'DLP-001',
    policyName: 'PII Detection Policy',
    userId: 'USR-004',
    userName: 'Emily Watson',
    fileType: 'xlsx',
    fileName: 'employee_directory.xlsx',
    fileSize: 8500000,
    action: 'download',
    destination: 'local-workstation',
    severity: 'medium',
    status: 'allowed',
    timestamp: '2025-01-14T10:15:00Z',
    contentMatched: ['\\b\\d{3}-\\d{2}-\\d{4}\\b'],
    riskScore: 52
  },
  {
    id: 'VIOL-006',
    policyId: 'DLP-001',
    policyName: 'PII Detection Policy',
    userId: 'USR-007',
    userName: 'Robert Chang',
    fileType: 'csv',
    fileName: 'client_contacts.csv',
    fileSize: 1200000,
    action: 'download',
    destination: 'local-workstation',
    severity: 'low',
    status: 'resolved',
    timestamp: '2025-01-12T16:30:00Z',
    contentMatched: ['email.*pattern', 'phone.*number'],
    riskScore: 35
  }
];

const generateBehaviorBaselines = (): BehaviorBaseline[] => [
  {
    userId: 'USR-001',
    userName: 'John Mitchell',
    metrics: {
      avgLoginTime: '09:15',
      loginTimeStdDev: 45,
      avgFilesAccessedPerDay: 45,
      avgDataTransferredMB: 120,
      typicalWorkHours: { start: '09:00', end: '17:30' },
      typicalLocations: ['Office-Building-A', 'VPN-Corporate'],
      typicalApplications: ['IDE', 'Git', 'Terminal', 'Browser'],
      emailRecipientsAvg: 8,
      printJobsAvg: 0.5,
      usbUsageFrequency: 'monthly'
    },
    establishedDate: '2023-03-15T00:00:00Z',
    lastUpdated: '2025-01-10T00:00:00Z',
    confidenceLevel: 94,
    sampleSize: 480
  },
  {
    userId: 'USR-002',
    userName: 'Sarah Chen',
    metrics: {
      avgLoginTime: '08:45',
      loginTimeStdDev: 20,
      avgFilesAccessedPerDay: 32,
      avgDataTransferredMB: 65,
      typicalWorkHours: { start: '08:30', end: '17:00' },
      typicalLocations: ['Office-Building-B', 'VPN-Corporate'],
      typicalApplications: ['Excel', 'ERP-System', 'Email', 'Browser'],
      emailRecipientsAvg: 15,
      printJobsAvg: 2,
      usbUsageFrequency: 'quarterly'
    },
    establishedDate: '2022-06-01T00:00:00Z',
    lastUpdated: '2025-01-08T00:00:00Z',
    confidenceLevel: 97,
    sampleSize: 650
  },
  {
    userId: 'USR-003',
    userName: 'Michael Rodriguez',
    metrics: {
      avgLoginTime: '08:00',
      loginTimeStdDev: 90,
      avgFilesAccessedPerDay: 78,
      avgDataTransferredMB: 200,
      typicalWorkHours: { start: '07:30', end: '18:00' },
      typicalLocations: ['DataCenter', 'Office-Building-A', 'VPN-Admin'],
      typicalApplications: ['Admin Console', 'Terminal', 'SSH', 'Monitoring'],
      emailRecipientsAvg: 5,
      printJobsAvg: 0,
      usbUsageFrequency: 'never'
    },
    establishedDate: '2021-01-15T00:00:00Z',
    lastUpdated: '2025-01-12T00:00:00Z',
    confidenceLevel: 99,
    sampleSize: 980
  }
];

const generateAnomalies = (): Anomaly[] => [
  {
    id: 'ANOM-001',
    userId: 'USR-001',
    userName: 'John Mitchell',
    type: 'volume-anomaly',
    severity: 'critical',
    description: 'Data transfer volume 2300% above baseline',
    baselineValue: 120,
    actualValue: 2847,
    deviationPercent: 2300,
    detectedAt: '2025-01-15T02:15:00Z',
    mlConfidence: 97,
    category: 'Data Exfiltration',
    riskImpact: 'Critical - Potential massive data breach'
  },
  {
    id: 'ANOM-002',
    userId: 'USR-001',
    userName: 'John Mitchell',
    type: 'behavioral-anomaly',
    severity: 'critical',
    description: 'Login frequency 840% above normal pattern',
    baselineValue: 5,
    actualValue: 47,
    deviationPercent: 840,
    detectedAt: '2025-01-15T01:00:00Z',
    mlConfidence: 94,
    category: 'Credential Testing / Automation',
    riskImpact: 'High - Possible automated data collection'
  },
  {
    id: 'ANOM-003',
    userId: 'USR-001',
    userName: 'John Mitchell',
    type: 'time-anomaly',
    severity: 'high',
    description: 'Significant activity during unusual hours (2AM-4AM)',
    baselineValue: 0,
    actualValue: 23,
    deviationPercent: Infinity,
    detectedAt: '2025-01-15T02:30:00Z',
    mlConfidence: 91,
    category: 'Off-Hours Activity',
    riskImpact: 'High - Evasion attempt likely'
  },
  {
    id: 'ANOM-004',
    userId: 'USR-002',
    userName: 'Sarah Chen',
    type: 'behavioral-anomaly',
    severity: 'high',
    description: 'Unusual document modification pattern - 400% increase',
    baselineValue: 3,
    actualValue: 15,
    deviationPercent: 400,
    detectedAt: '2025-01-15T11:30:00Z',
    mlConfidence: 88,
    category: 'Fraud Indicators',
    riskImpact: 'Critical - Financial fraud suspected'
  },
  {
    id: 'ANOM-005',
    userId: 'USR-003',
    userName: 'Michael Rodriguez',
    type: 'time-anomaly',
    severity: 'high',
    description: 'Privileged operations at 3AM - outside all baselines',
    baselineValue: 0,
    actualValue: 12,
    deviationPercent: Infinity,
    detectedAt: '2025-01-15T03:22:00Z',
    mlConfidence: 95,
    category: 'Privilege Abuse',
    riskImpact: 'High - Unauthorized admin activity'
  },
  {
    id: 'ANOM-006',
    userId: 'USR-005',
    userName: 'David Kim',
    type: 'volume-anomaly',
    severity: 'medium',
    description: 'IP document downloads 300% above baseline before travel',
    baselineValue: 15,
    actualValue: 45,
    deviationPercent: 200,
    detectedAt: '2025-01-13T14:00:00Z',
    mlConfidence: 76,
    category: 'Data Theft Preparation',
    riskImpact: 'Medium - Possible IP theft'
  },
  {
    id: 'ANOM-007',
    userId: 'USR-004',
    userName: 'Emily Watson',
    type: 'access-anomaly',
    severity: 'medium',
    description: 'Cross-department data access outside role requirements',
    baselineValue: 5,
    actualValue: 200,
    deviationPercent: 3900,
    detectedAt: '2025-01-14T10:15:00Z',
    mlConfidence: 72,
    category: 'Unauthorized Access',
    riskImpact: 'Medium - Privacy concern'
  }
];

const generateDataAccessPatterns = (): DataAccessRecord[] => [
  {
    id: 'ACCESS-001',
    userId: 'USR-001',
    userName: 'John Mitchell',
    resourceType: 'database',
    resourceName: 'Customer Production DB',
    resourcePath: 'db://prod/customers/main',
    accessType: 'export',
    classification: 'restricted',
    timestamp: '2025-01-15T02:10:00Z',
    duration: 1847,
    sourceIP: '192.168.1.100',
    userAgent: 'DB-Client/5.0',
    riskScore: 95
  },
  {
    id: 'ACCESS-002',
    userId: 'USR-001',
    userName: 'John Mitchell',
    resourceType: 'file',
    resourceName: 'Source Code Repository',
    resourcePath: '/repo/company/main-app/src/',
    accessType: 'read',
    classification: 'top-secret',
    timestamp: '2025-01-15T01:30:00Z',
    duration: 3600,
    sourceIP: '192.168.1.100',
    userAgent: 'Git/2.40',
    riskScore: 78
  },
  {
    id: 'ACCESS-003',
    userId: 'USR-002',
    userName: 'Sarah Chen',
    resourceType: 'file',
    resourceName: 'Financial Reports Folder',
    resourcePath: '/shared/finance/reports/Q4/',
    accessType: 'write',
    classification: 'confidential',
    timestamp: '2025-01-15T11:25:00Z',
    duration: 900,
    sourceIP: '192.168.2.50',
    userAgent: 'Excel/365',
    riskScore: 88
  },
  {
    id: 'ACCESS-004',
    userId: 'USR-003',
    userName: 'Michael Rodriguez',
    resourceType: 'database',
    resourceName: 'Active Directory',
    resourcePath: 'ldap://dc.company.com/OU=Users',
    accessType: 'read',
    classification: 'restricted',
    timestamp: '2025-01-15T03:15:00Z',
    duration: 300,
    sourceIP: '10.0.0.5',
    userAgent: 'AdminConsole/3.0',
    riskScore: 76
  },
  {
    id: 'ACCESS-005',
    userId: 'USR-004',
    userName: 'Emily Watson',
    resourceType: 'file',
    resourceName: 'Employee Records',
    resourcePath: '/hr/employees/all_records.xlsx',
    accessType: 'read',
    classification: 'confidential',
    timestamp: '2025-01-14T10:10:00Z',
    duration: 600,
    sourceIP: '192.168.3.25',
    userAgent: 'Browser/Chrome',
    riskScore: 52
  },
  {
    id: 'ACCESS-006',
    userId: 'USR-005',
    userName: 'David Kim',
    resourceType: 'file',
    resourceName: 'Patent Documents Archive',
    resourcePath: '/rd/ip/patents/2025/',
    accessType: 'read',
    classification: 'confidential',
    timestamp: '2025-01-13T13:45:00Z',
    duration: 2400,
    sourceIP: '192.168.4.10',
    userAgent: 'PDF-Reader/4.0',
    riskScore: 58
  },
  {
    id: 'ACCESS-007',
    userId: 'USR-001',
    userName: 'John Mitchell',
    resourceType: 'cloud-storage',
    resourceName: 'Backup Storage Bucket',
    resourcePath: 's3://company-backups/prod/',
    accessType: 'read',
    classification: 'restricted',
    timestamp: '2025-01-15T01:00:00Z',
    duration: 7200,
    sourceIP: '192.168.1.100',
    userAgent: 'AWS-CLI/2.0',
    riskScore: 85
  }
];

const generateExfiltrationAttempts = (): ExfiltrationAttempt[] => [
  {
    id: 'EXFIL-001',
    userId: 'USR-001',
    userName: 'John Mitchell',
    method: 'download',
    dataSize: 2847000000,
    fileTypes: ['csv', 'sql', 'xlsx'],
    fileNames: ['customer_export_jan2025.csv', 'users_backup.sql', 'financial_summary.xlsx'],
    destination: 'local-workstation',
    timestamp: '2025-01-15T02:15:00Z',
    status: 'detected',
    riskScore: 95,
    indicators: ['mass-download', 'off-hours', 'sensitive-data', 'baseline-deviation']
  },
  {
    id: 'EXFIL-002',
    userId: 'USR-001',
    userName: 'John Mitchell',
    method: 'cloud-upload',
    dataSize: 450000000,
    fileTypes: ['zip'],
    fileNames: ['source-code-backup.zip'],
    destination: 'personal-cloud-storage.com',
    destinationIP: '203.0.113.50',
    timestamp: '2025-01-13T09:20:00Z',
    status: 'blocked',
    riskScore: 82,
    indicators: ['code-exfil', 'personal-cloud', 'encrypted-archive']
  },
  {
    id: 'EXFIL-003',
    userId: 'USR-002',
    userName: 'Sarah Chen',
    method: 'email-attachment',
    dataSize: 4500000,
    fileTypes: ['xlsx'],
    fileNames: ['Q4_earnings_draft.xlsx'],
    destination: 'personal-email@gmail.com',
    timestamp: '2025-01-15T11:30:00Z',
    status: 'detected',
    riskScore: 88,
    indicators: ['financial-data', 'personal-email', 'pre-announcement']
  },
  {
    id: 'EXFIL-004',
    userId: 'USR-005',
    userName: 'David Kim',
    method: 'usb-transfer',
    dataSize: 25000000,
    fileTypes: ['pdf', 'docx'],
    fileNames: ['patent_application_2025.pdf', 'research_notes.docx'],
    destination: 'USB Device [SanDisk-ABC123]',
    timestamp: '2025-01-13T14:00:00Z',
    status: 'allowed',
    riskScore: 58,
    indicators: ['ip-documents', 'removable-media', 'pre-travel']
  },
  {
    id: 'EXFIL-005',
    userId: 'USR-003',
    userName: 'Michael Rodriguez',
    method: 'encrypted-archive',
    dataSize: 125000000,
    fileTypes: ['zip', 'gpg'],
    fileNames: ['admin_credentials_backup.zip.gpg'],
    destination: 'unknown',
    timestamp: '2025-01-15T03:30:00Z',
    status: 'investigating',
    riskScore: 79,
    indicators: ['privileged-data', 'encryption', 'off-hours', 'archive']
  }
];

const generateLoginEvents = (): LoginEvent[] => [
  {
    id: 'LOGIN-001',
    userId: 'USR-001',
    userName: 'John Mitchell',
    timestamp: '2025-01-15T02:05:00Z',
    sourceIP: '192.168.1.100',
    location: { city: 'New York', country: 'US', lat: 40.7128, lng: -74.006 },
    device: 'Workstation-Dell-XPS',
    os: 'Windows 11',
    browser: 'Chrome 120',
    authMethod: 'password',
    status: 'success',
    riskScore: 75,
    anomalies: ['unusual-time', 'off-hours-login']
  },
  {
    id: 'LOGIN-002',
    userId: 'USR-001',
    userName: 'John Mitchell',
    timestamp: '2025-01-15T02:15:00Z',
    sourceIP: '192.168.1.100',
    location: { city: 'New York', country: 'US', lat: 40.7128, lng: -74.006 },
    device: 'Workstation-Dell-XPS',
    os: 'Windows 11',
    browser: 'Chrome 120',
    authMethod: 'password',
    status: 'success',
    riskScore: 78,
    anomalies: ['rapid-reauthentication']
  },
  {
    id: 'LOGIN-003',
    userId: 'USR-001',
    userName: 'John Mitchell',
    timestamp: '2025-01-15T02:30:00Z',
    sourceIP: '192.168.1.100',
    location: { city: 'New York', country: 'US', lat: 40.7128, lng: -74.006 },
    device: 'Workstation-Dell-XPS',
    os: 'Windows 11',
    browser: 'Chrome 120',
    authMethod: 'password',
    status: 'success',
    riskScore: 82,
    anomalies: ['automated-behavior-suspected']
  },
  {
    id: 'LOGIN-004',
    userId: 'USR-002',
    userName: 'Sarah Chen',
    timestamp: '2025-01-15T08:42:00Z',
    sourceIP: '192.168.2.50',
    location: { city: 'Chicago', country: 'US', lat: 41.8781, lng: -87.6298 },
    device: 'MacBook-Pro',
    os: 'macOS Sonoma',
    browser: 'Safari 17',
    authMethod: 'mfa',
    status: 'success',
    riskScore: 15,
    anomalies: []
  },
  {
    id: 'LOGIN-005',
    userId: 'USR-003',
    userName: 'Michael Rodriguez',
    timestamp: '2025-01-15T03:10:00Z',
    sourceIP: '10.0.0.5',
    location: { city: 'Dallas', country: 'US', lat: 32.7767, lng: -96.797 },
    device: 'Admin-Server-01',
    os: 'Ubuntu Server 22.04',
    browser: 'N/A',
    authMethod: 'token',
    status: 'success',
    riskScore: 68,
    anomalies: ['unusual-time', 'off-hours-admin']
  },
  {
    id: 'LOGIN-006',
    userId: 'USR-001',
    userName: 'John Mitchell',
    timestamp: '2025-01-14T22:00:00Z',
    sourceIP: '192.168.1.100',
    location: { city: 'New York', country: 'US', lat: 40.7128, lng: -74.006 },
    device: 'Workstation-Dell-XPS',
    os: 'Windows 11',
    browser: 'Chrome 120',
    authMethod: 'password',
    status: 'suspicious',
    riskScore: 85,
    anomalies: ['late-night-activity', 'post-resignation-pattern']
  },
  {
    id: 'LOGIN-007',
    userId: 'USR-006',
    userName: 'Lisa Thompson',
    timestamp: '2025-01-15T09:05:00Z',
    sourceIP: '192.168.5.30',
    location: { city: 'San Francisco', country: 'US', lat: 37.7749, lng: -122.4194 },
    device: 'MacBook-Air',
    os: 'macOS Sonoma',
    browser: 'Firefox 121',
    authMethod: 'sso',
    status: 'success',
    riskScore: 5,
    anomalies: []
  },
  {
    id: 'LOGIN-008',
    userId: 'USR-001',
    userName: 'John Mitchell',
    timestamp: '2025-01-15T01:00:00Z',
    sourceIP: '192.168.1.100',
    location: { city: 'New York', country: 'US', lat: 40.7128, lng: -74.006 },
    device: 'Workstation-Dell-XPS',
    os: 'Windows 11',
    browser: 'Chrome 120',
    authMethod: 'password',
    status: 'failure',
    riskScore: 70,
    anomalies: ['failed-auth-attempt', 'brute-force-indicator']
  }
];

const generateFileActivities = (): FileActivity[] => [
  {
    id: 'FILE-001',
    userId: 'USR-001',
    userName: 'John Mitchell',
    action: 'access',
    filePath: '/data/customers/production.db',
    fileName: 'production.db',
    fileType: 'database',
    fileSize: 2560000000,
    classification: 'restricted',
    timestamp: '2025-01-15T02:10:00Z',
    sourceIP: '192.168.1.100',
    riskScore: 95,
    isSensitive: true
  },
  {
    id: 'FILE-002',
    userId: 'USR-001',
    userName: 'John Mitchell',
    action: 'copy',
    filePath: '/src/company/auth-service/',
    fileName: 'auth-service.zip',
    fileType: 'archive',
    fileSize: 450000000,
    classification: 'top-secret',
    timestamp: '2025-01-13T09:18:00Z',
    sourceIP: '192.168.1.100',
    riskScore: 82,
    isSensitive: true
  },
  {
    id: 'FILE-003',
    userId: 'USR-002',
    userName: 'Sarah Chen',
    action: 'modify',
    filePath: '/finance/reports/Q4/',
    fileName: 'Q4_earnings_draft.xlsx',
    fileType: 'spreadsheet',
    fileSize: 4500000,
    classification: 'confidential',
    timestamp: '2025-01-15T11:25:00Z',
    sourceIP: '192.168.2.50',
    riskScore: 88,
    isSensitive: true
  },
  {
    id: 'FILE-004',
    userId: 'USR-003',
    userName: 'Michael Rodriguez',
    action: 'access',
    filePath: '/etc/shadow',
    fileName: 'shadow',
    fileType: 'system',
    fileSize: 5000,
    classification: 'restricted',
    timestamp: '2025-01-15T03:15:00Z',
    sourceIP: '10.0.0.5',
    riskScore: 76,
    isSensitive: true
  },
  {
    id: 'FILE-005',
    userId: 'USR-004',
    userName: 'Emily Watson',
    action: 'access',
    filePath: '/hr/data/employees.xlsx',
    fileName: 'employees.xlsx',
    fileType: 'spreadsheet',
    fileSize: 8500000,
    classification: 'confidential',
    timestamp: '2025-01-14T10:10:00Z',
    sourceIP: '192.168.3.25',
    riskScore: 52,
    isSensitive: true
  },
  {
    id: 'FILE-006',
    userId: 'USR-005',
    userName: 'David Kim',
    action: 'access',
    filePath: '/rd/patents/2025/',
    fileName: 'patent_application_2025.pdf',
    fileType: 'pdf',
    fileSize: 25000000,
    classification: 'confidential',
    timestamp: '2025-01-13T13:45:00Z',
    sourceIP: '192.168.4.10',
    riskScore: 58,
    isSensitive: true
  },
  {
    id: 'FILE-007',
    userId: 'USR-001',
    userName: 'John Mitchell',
    action: 'modify',
    filePath: '/src/app/main.js',
    fileName: 'main.js',
    fileType: 'code',
    fileSize: 45000,
    classification: 'top-secret',
    timestamp: '2025-01-14T21:50:00Z',
    sourceIP: '192.168.1.100',
    riskScore: 92,
    isSensitive: true
  },
  {
    id: 'FILE-008',
    userId: 'USR-007',
    userName: 'Robert Chang',
    action: 'copy',
    filePath: '/legal/clients/',
    fileName: 'client_contacts.csv',
    fileType: 'csv',
    fileSize: 1200000,
    classification: 'internal',
    timestamp: '2025-01-12T16:25:00Z',
    sourceIP: '192.168.6.15',
    riskScore: 42,
    isSensitive: false
  }
];

const generateEmailActivities = (): EmailActivity[] => [
  {
    id: 'EMAIL-001',
    userId: 'USR-002',
    userName: 'Sarah Chen',
    recipients: ['personal-email@gmail.com', 'external-vendor@partner.com'],
    subject: 'RE: Q4 Financial Review - Draft Numbers',
    hasAttachments: true,
    attachmentNames: ['Q4_earnings_draft.xlsx'],
    attachmentSizes: [4500000],
    externalRecipients: 2,
    timestamp: '2025-01-15T11:30:00Z',
    dlpStatus: 'quarantined',
    riskScore: 88,
    policyViolations: ['Financial Data Protection', 'External Recipient Restriction']
  },
  {
    id: 'EMAIL-002',
    userId: 'USR-001',
    userName: 'John Mitchell',
    recipients: ['personal-account@gmail.com'],
    subject: 'FW: Source Code Backup',
    hasAttachments: true,
    attachmentNames: ['code-snippets.zip'],
    attachmentSizes: [25000000],
    externalRecipients: 1,
    timestamp: '2025-01-12T20:15:00Z',
    dlpStatus: 'blocked',
    riskScore: 79,
    policyViolations: ['Source Code Protection', 'Personal Email Use']
  },
  {
    id: 'EMAIL-003',
    userId: 'USR-006',
    userName: 'Lisa Thompson',
    recipients: ['client-a@company.com', 'client-b@corp.net', 'sales-team@company.com'],
    subject: 'Q1 Sales Proposal',
    hasAttachments: true,
    attachmentNames: ['proposal_q1.pdf', 'pricing.xlsx'],
    attachmentSizes: [2500000, 500000],
    externalRecipients: 2,
    timestamp: '2025-01-15T10:00:00Z',
    dlpStatus: 'clean',
    riskScore: 12,
    policyViolations: []
  },
  {
    id: 'EMAIL-004',
    userId: 'USR-004',
    userName: 'Emily Watson',
    recipients: ['recruiting@external-firm.com'],
    subject: 'Employee Data Request',
    hasAttachments: true,
    attachmentNames: ['candidate_list.xlsx'],
    attachmentSizes: [350000],
    externalRecipients: 1,
    timestamp: '2025-01-14T14:30:00Z',
    dlpStatus: 'flagged',
    riskScore: 45,
    policyViolations: ['PII Detection Policy - Potential Match']
  },
  {
    id: 'EMAIL-005',
    userId: 'USR-003',
    userName: 'Michael Rodriguez',
    recipients: ['it-team@company.com'],
    subject: 'Server Maintenance Schedule',
    hasAttachments: false,
    externalRecipients: 0,
    timestamp: '2025-01-15T09:00:00Z',
    dlpStatus: 'clean',
    riskScore: 5,
    policyViolations: []
  }
];

const generateDownloadActivities = (): DownloadActivity[] => [
  {
    id: 'DL-001',
    userId: 'USR-001',
    userName: 'John Mitchell',
    fileName: 'customer_export_jan2025.csv',
    fileType: 'csv',
    fileSize: 2560000000,
    source: 'Production Database',
    destination: 'Local Workstation',
    timestamp: '2025-01-15T02:15:00Z',
    classification: 'restricted',
    riskScore: 95,
    blocked: false,
    reason: null
  },
  {
    id: 'DL-002',
    userId: 'USR-001',
    userName: 'John Mitchell',
    fileName: 'source-code-backup.zip',
    fileType: 'zip',
    fileSize: 450000000,
    source: 'Git Repository',
    destination: 'Personal Cloud Storage',
    timestamp: '2025-01-13T09:20:00Z',
    classification: 'top-secret',
    riskScore: 82,
    blocked: true,
    reason: 'DLP Policy Violation: Source Code Protection'
  },
  {
    id: 'DL-003',
    userId: 'USR-005',
    userName: 'David Kim',
    fileName: 'patent_application_2025.pdf',
    fileType: 'pdf',
    fileSize: 25000000,
    source: 'Document Management System',
    destination: 'USB Storage',
    timestamp: '2025-01-13T14:00:00Z',
    classification: 'confidential',
    riskScore: 58,
    blocked: false,
    reason: null
  },
  {
    id: 'DL-004',
    userId: 'USR-002',
    userName: 'Sarah Chen',
    fileName: 'Q4_earnings_draft.xlsx',
    fileType: 'xlsx',
    fileSize: 4500000,
    source: 'Shared Drive - Finance',
    destination: 'Email Attachment',
    timestamp: '2025-01-15T11:30:00Z',
    classification: 'confidential',
    riskScore: 88,
    blocked: true,
    reason: 'DLP Policy Violation: Financial Data Protection'
  },
  {
    id: 'DL-005',
    userId: 'USR-004',
    userName: 'Emily Watson',
    fileName: 'employee_directory.xlsx',
    fileType: 'xlsx',
    fileSize: 8500000,
    source: 'HR System',
    destination: 'Local Workstation',
    timestamp: '2025-01-14T10:15:00Z',
    classification: 'confidential',
    riskScore: 52,
    blocked: false,
    reason: null
  },
  {
    id: 'DL-006',
    userId: 'USR-007',
    userName: 'Robert Chang',
    fileName: 'client_contacts.csv',
    fileType: 'csv',
    fileSize: 1200000,
    source: 'CRM System',
    destination: 'Local Workstation',
    timestamp: '2025-01-12T16:30:00Z',
    classification: 'internal',
    riskScore: 35,
    blocked: false,
    reason: null
  }
];

const generateTimelineEvents = (): TimelineEvent[] => [
  {
    id: 'TL-001',
    userId: 'USR-001',
    timestamp: '2025-01-15T01:00:00Z',
    type: 'login',
    description: 'First login - unusual time (1 AM)',
    severity: 'warning',
    details: { ip: '192.168.1.100', method: 'password' },
    riskScore: 70
  },
  {
    id: 'TL-002',
    userId: 'USR-001',
    timestamp: '2025-01-15T01:15:00Z',
    type: 'file-access',
    description: 'Started accessing source code repositories',
    severity: 'warning',
    details: { repo: 'main-app', files: 45 },
    riskScore: 65
  },
  {
    id: 'TL-003',
    userId: 'USR-001',
    timestamp: '2025-01-15T02:00:00Z',
    type: 'download',
    description: 'Large data download initiated',
    severity: 'danger',
    details: { size: '2.5GB', source: 'customer-db' },
    riskScore: 90
  },
  {
    id: 'TL-004',
    userId: 'USR-001',
    timestamp: '2025-01-15T02:15:00Z',
    type: 'alert-triggered',
    description: 'CRITICAL: Data exfiltration alert triggered',
    severity: 'danger',
    details: { alertId: 'ALT-001', threshold: '340% above baseline' },
    riskScore: 95
  },
  {
    id: 'TL-005',
    userId: 'USR-002',
    timestamp: '2025-01-15T11:25:00Z',
    type: 'file-access',
    description: 'Modified multiple financial documents',
    severity: 'danger',
    details: { files: 15, type: 'invoices' },
    riskScore: 85
  },
  {
    id: 'TL-006',
    userId: 'USR-002',
    timestamp: '2025-01-15T11:30:00Z',
    type: 'email-sent',
    description: 'Sent financial data to external recipient',
    severity: 'danger',
    details: { recipient: 'external@gmail.com', dlpAction: 'quarantine' },
    riskScore: 88
  },
  {
    id: 'TL-007',
    userId: 'USR-003',
    timestamp: '2025-01-15T03:10:00Z',
    type: 'login',
    description: 'Admin login during off-hours',
    severity: 'warning',
    details: { ip: '10.0.0.5', method: 'token' },
    riskScore: 65
  },
  {
    id: 'TL-008',
    userId: 'USR-003',
    timestamp: '2025-01-15T03:22:00Z',
    type: 'permission-change',
    description: 'Executed privileged commands on 5 systems',
    severity: 'danger',
    details: { commands: ['usermod', 'chmod'], systems: 5 },
    riskScore: 76
  }
];

const generateThreatScenarios = (): ThreatScenario[] => [
  {
    id: 'TS-001',
    name: 'Departing Employee Data Theft',
    category: 'data-theft',
    description: 'Simulates an employee downloading sensitive data before resigning',
    difficulty: 'medium',
    estimatedDuration: '2 hours',
    steps: [
      { step: 1, action: 'Identify target data', description: 'Locate valuable data assets accessible to user', indicators: ['unusual-file-browsing', 'sensitive-folder-access'], expectedDetection: false },
      { step: 2, action: 'Mass download preparation', description: 'Begin systematic download of target data', indicators: ['volume-spike', 'bulk-download'], expectedDetection: true },
      { step: 3, action: 'Data staging', description: 'Consolidate downloaded data for exfiltration', indicators: ['file-aggregation', 'compression', 'encryption'], expectedDetection: true },
      { step: 4, action: 'Exfiltration attempt', description: 'Transfer data out of organization', indicators: ['cloud-upload', 'email-attachment', 'usb-copy'], expectedDetection: true }
    ],
    detectionMethods: ['UEBA baseline deviation', 'DLP content inspection', 'Volume anomaly detection', 'Off-hours activity monitoring'],
    mitigationStrategies: ['Implement egress filtering', 'Enable USB device control', 'Deploy cloud access security brokers', 'Monitor pre-departure behavior'],
    mitreMapping: ['T1048 - Exfiltration Over Alternative Protocol', 'T1530 - Data from Local System', 'T1020 - Automated Exfiltration']
  },
  {
    id: 'TS-002',
    name: 'Privileged Account Compromise',
    category: 'privilege-escalation',
    description: 'Simulates abuse of administrative privileges for unauthorized access',
    difficulty: 'hard',
    estimatedDuration: '4 hours',
    steps: [
      { step: 1, action: 'Credential harvesting', description: 'Collect credentials using privileged access', indicators: ['credential-dump', 'password-database-access'], expectedDetection: false },
      { step: 2, action: 'Account creation', description: 'Create backdoor accounts for persistence', indicators: ['account-creation', 'group-modification'], expectedDetection: true },
      { step: 3, action: 'Lateral movement', description: 'Move to other systems using stolen credentials', indicators: ['remote-login', 'service-account-use'], expectedDetection: true },
      { step: 4, action: 'Data access', description: 'Access sensitive data across multiple systems', indicators: ['cross-system-access', 'unusual-query-patterns'], expectedDetection: true }
    ],
    detectionMethods: ['PAM solution monitoring', 'Privileged session recording', 'Anomaly detection for admin accounts', 'SIEM correlation rules'],
    mitigationStrategies: ['Implement just-in-time privilege access', 'Require MFA for all admin access', 'Deploy PAM solutions', 'Regular privilege audits'],
    mitreMapping: ['T1078 - Valid Accounts', 'T1098 - Account Manipulation', 'T1021 - Remote Services', 'T1003 - OS Credential Dumping']
  },
  {
    id: 'TS-003',
    name: 'Sabotage - Logic Bomb Injection',
    category: 'sabotage',
    description: 'Simulates a disgruntled employee injecting malicious code into production systems',
    difficulty: 'expert',
    estimatedDuration: '8 hours',
    steps: [
      { step: 1, action: 'Code reconnaissance', description: 'Identify critical code paths and deployment pipelines', indicators: ['unusual-code-browsing', 'deployment-config-access'], expectedDetection: false },
      { step: 2, action: 'Malicious code development', description: 'Develop logic bomb or backdoor code', indicators: ['obfuscation-use', 'debug-code-in-production'], expectedDetection: false },
      { step: 3, action: 'Code injection', description: 'Inject malicious code into legitimate codebase', indicators: ['suspicious-commit', 'after-hours-push'], expectedDetection: true },
      { step: 4, action: 'Deployment', description: 'Push malicious code to production', indicators: ['hotfix-without-review', 'production-deploy-off-hours'], expectedDetection: true }
    ],
    detectionMethods: ['Code review automation', 'CI/CD pipeline security', 'Static code analysis', 'Behavioral monitoring of developers'],
    mitigationStrategies: ['Implement mandatory code reviews', 'Use branch protection rules', 'Deploy runtime application self-protection', 'Monitor developer behavior changes'],
    mitreMapping: ['T1565 - Data Manipulation', 'T1499 - Endpoint Denial of Service', 'T1055 - Process Injection']
  },
  {
    id: 'TS-004',
    name: 'Fraud Scheme - Invoice Manipulation',
    category: 'fraud',
    description: 'Simulates an insider modifying financial records for personal gain',
    difficulty: 'medium',
    estimatedDuration: '1 week',
    steps: [
      { step: 1, action: 'Target identification', description: 'Identify vulnerable invoices or vendor records', indicators: ['vendor-record-access', 'invoice-history-review'], expectedDetection: false },
      { step: 2, action: 'Modification', description: 'Alter payment details or amounts', indicators: ['field-modification-outside-norm', 'amount-threshold-approach'], expectedDetection: true },
      { step: 3, action: 'Approval bypass', description: 'Exploit approval workflow weaknesses', indicators: ['approval-time-anomaly', 'approver-change'], expectedDetection: true },
      { step: 4, action: 'Payment execution', description: 'Ensure fraudulent payment processes', indicators: ['expedited-payment', 'new-vendor-payment'], expectedDetection: true }
    ],
    detectionMethods: ['Financial controls monitoring', 'Workflow analytics', 'Vendor master change detection', 'Payment anomaly detection'],
    mitigationStrategies: ['Segregation of duties', 'Dual approval for changes', 'Vendor verification procedures', 'Continuous transaction monitoring'],
    mitreMapping: ['T1078 - Valid Accounts', 'T1098 - Account Manipulation', 'T1110 - Brute Force']
  },
  {
    id: 'TS-005',
    name: 'Policy Evasion - Shadow IT Data Transfer',
    category: 'policy-evasion',
    description: 'Simulates use of unsanctioned tools to bypass DLP controls',
    difficulty: 'easy',
    estimatedDuration: '30 minutes',
    steps: [
      { step: 1, action: 'Tool identification', description: 'Find unmonitored communication channels', indicators: ['new-application-install', 'web-app-access'], expectedDetection: false },
      { step: 2, action: 'Data preparation', description: 'Package data to avoid DLP detection', indicators: ['encryption-use', 'file-renaming', 'archive-creation'], expectedDetection: false },
      { step: 3, action: 'Transfer via shadow IT', description: 'Use unsanctioned channel for data transfer', indicators: ['unknown-network-destination', 'unusual-dns-queries'], expectedDetection: true },
      { step: 4, action: 'Cleanup', description: 'Remove traces of activity', indicators: ['history-clearing', 'file-deletion'], expectedDetection: false }
    ],
    detectionMethods: ['Network traffic analysis', 'DNS monitoring', 'Application inventory', 'Cloud access shadow discovery'],
    mitigationStrategies: ['Implement CASB solutions', 'Allow-list applications', 'Monitor network traffic patterns', 'Regular shadow IT assessments'],
    mitreMapping: ['T1048 - Exfiltration Over Alternative Protocol', 'T1105 - Ingress Tool Transfer', 'T1002 - Data Compressed']
  }
];

const generateDashboardMetrics = (): DashboardMetrics => ({
  overview: {
    totalUsers: 1247,
    activeUsers: 892,
    highRiskUsers: 23,
    criticalAlerts: 8,
    openInvestigations: 12,
    policiesActive: 6,
    violationsToday: 17,
    anomaliesDetected: 43
  },
  riskTrend: [
    { date: '2025-01-09', avgScore: 42, criticalCount: 3 },
    { date: '2025-01-10', avgScore: 45, criticalCount: 4 },
    { date: '2025-01-11', avgScore: 48, criticalCount: 5 },
    { date: '2025-01-12', avgScore: 51, criticalCount: 6 },
    { date: '2025-01-13', avgScore: 54, criticalCount: 7 },
    { date: '2025-01-14', avgScore: 58, criticalCount: 8 },
    { date: '2025-01-15', avgScore: 62, criticalCount: 8 }
  ],
  alertTrend: [
    { date: '2025-01-09', count: 12 },
    { date: '2025-01-10', count: 15 },
    { date: '2025-01-11', count: 18 },
    { date: '2025-01-12', count: 14 },
    { date: '2025-01-13', count: 22 },
    { date: '2025-01-14', count: 25 },
    { date: '2025-01-15', count: 19 }
  ],
  topThreatActors: [
    { name: 'John Mitchell', department: 'Engineering', riskScore: 87, alerts: 4 },
    { name: 'Sarah Chen', department: 'Finance', riskScore: 72, alerts: 2 },
    { name: 'Michael Rodriguez', department: 'IT Operations', riskScore: 65, alerts: 1 },
    { name: 'David Kim', department: 'R&D', riskScore: 48, alerts: 1 },
    { name: 'Emily Watson', department: 'HR', riskScore: 54, alerts: 1 }
  ],
  threatTypes: [
    { type: 'Data Exfiltration', count: 34, percentage: 28 },
    { type: 'Policy Violation', count: 28, percentage: 23 },
    { type: 'Privilege Abuse', count: 22, percentage: 18 },
    { type: 'Sabotage Indicator', count: 18, percentage: 15 },
    { type: 'Fraud Indicator', count: 12, percentage: 10 },
    { type: 'Other', count: 7, percentage: 6 }
  ],
  recentActivity: generateTimelineEvents().slice(0, 5),
  systemHealth: {
    mlModelAccuracy: 96.8,
    dataProcessedToday: 2847500000,
    apiLatency: 45,
    uptime: 99.97
  }
});

const generateCriticalAssets = (): CriticalAsset[] => [
  {
    id: 'ASSET-001',
    name: 'Customer Production Database',
    type: 'database',
    classification: 'restricted',
    owner: 'DBA Team',
    department: 'IT Operations',
    accessCount24h: 1547,
    uniqueUsers24h: 23,
    lastAccess: '2025-01-15T14:32:00Z',
    riskScore: 92,
    sensitiveFields: ['ssn', 'credit_card', 'email', 'phone', 'address'],
    accessPolicies: ['Need-to-know', 'Encryption-at-rest', 'Audit-all-queries']
  },
  {
    id: 'ASSET-002',
    name: 'Source Code Repository',
    type: 'file-server',
    classification: 'top-secret',
    owner: 'Engineering',
    department: 'Engineering',
    accessCount24h: 3456,
    uniqueUsers24h: 67,
    lastAccess: '2025-01-15T14:30:00Z',
    riskScore: 88,
    sensitiveFields: ['api-keys', 'credentials', 'business-logic', 'algorithms'],
    accessPolicies: ['MFA-required', 'Code-review-mandatory', 'Branch-protection']
  },
  {
    id: 'ASSET-003',
    name: 'Financial Reporting System',
    type: 'application',
    classification: 'confidential',
    owner: 'Finance Director',
    department: 'Finance',
    accessCount24h: 234,
    uniqueUsers24h: 12,
    lastAccess: '2025-01-15T14:15:00Z',
    riskScore: 76,
    sensitiveFields: ['revenue', 'earnings', 'forecasts', 'm&a-data'],
    accessPolicies: ['Segregation-of-duties', 'Approval-workflow', 'Audit-trail']
  },
  {
    id: 'ASSET-004',
    name: 'HR Employee Records',
    type: 'database',
    classification: 'confidential',
    owner: 'HR Director',
    department: 'HR',
    accessCount24h: 89,
    uniqueUsers24h: 8,
    lastAccess: '2025-01-15T12:00:00Z',
    riskScore: 68,
    sensitiveFields: ['salary', 'ssn', 'performance-reviews', 'personal-info'],
    accessPolicies: ['HR-only-access', 'Consent-tracking', 'Data-minimization']
  },
  {
    id: 'ASSET-005',
    name: 'R&D Intellectual Property',
    type: 'cloud-bucket',
    classification: 'confidential',
    owner: 'CTO Office',
    department: 'R&D',
    accessCount24h: 156,
    uniqueUsers24h: 18,
    lastAccess: '2025-01-15T14:20:00Z',
    riskScore: 82,
    sensitiveFields: ['patents', 'trade-secrets', 'research-data', 'prototypes'],
    accessPolicies: ['NDA-required', 'Watermarking', 'Exit-interview-check']
  },
  {
    id: 'ASSET-006',
    name: 'Email Archive System',
    type: 'database',
    classification: 'internal',
    owner: 'IT Operations',
    department: 'IT Operations',
    accessCount24h: 567,
    uniqueUsers24h: 145,
    lastAccess: '2025-01-15T14:32:00Z',
    riskScore: 45,
    sensitiveFields: ['email-content', 'attachments', 'metadata'],
    accessPolicies: ['Legal-hold-capable', 'E-discovery-ready', 'Retention-policy']
  },
  {
    id: 'ASSET-007',
    name: 'Authentication Service API',
    type: 'api-endpoint',
    classification: 'restricted',
    owner: 'Identity Team',
    department: 'IT Security',
    accessCount24h: 45678,
    uniqueUsers24h: 892,
    lastAccess: '2025-01-15T14:32:59Z',
    riskScore: 95,
    sensitiveFields: ['tokens', 'sessions', 'mfa-secrets', 'password-hashes'],
    accessPolicies: ['Rate-limiting', 'MFA-enforcement', 'Anomaly-detection']
  }
];

// Initialize data stores
const users = generateUsers();
const alerts = generateAlerts();
const dlpPolicies = generateDLPPolicies();
const dlpViolations = generateDLPViolations();
const behaviorBaselines = generateBehaviorBaselines();
const anomalies = generateAnomalies();
const dataAccessRecords = generateDataAccessPatterns();
const exfiltrationAttempts = generateExfiltrationAttempts();
const loginEvents = generateLoginEvents();
const fileActivities = generateFileActivities();
const emailActivities = generateEmailActivities();
const downloadActivities = generateDownloadActivities();
const timelineEvents = generateTimelineEvents();
const threatScenarios = generateThreatScenarios();
const dashboardMetrics = generateDashboardMetrics();
const criticalAssets = generateCriticalAssets();

// ============== SERVER SETUP ==============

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
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Content-Type': 'application/json'
    };

    if (method === 'OPTIONS') {
      return new Response(null, { headers: corsHeaders });
    }

    try {
      // Route handling
      let response: Response;

      // Root endpoint - Service info
      if (path === '/' && method === 'GET') {
        response = jsonResponse({
          service: 'Insider Threat Detector',
          version: '1.0.0',
          description: 'User Entity Behavior Analytics (UEBA) and Data Loss Prevention (DLP) Monitoring System',
          port: PORT,
          endpoints: 26,
          features: [
            'User Behavior Profiling & Risk Scoring',
            'Real-time Anomaly Detection (ML-powered)',
            'DLP Policy Management & Violation Tracking',
            'Insider Threat Indicators (MITRE ATT&CK mapped)',
            'Data Exfiltration Monitoring',
            'Comprehensive Activity Timeline',
            'Threat Simulation Scenarios',
            'Risk Assessment Reports'
          ],
          mitreCoverage: ['T1078 - Valid Accounts', 'T1098 - Account Manipulation', 'T1021 - Remote Services', 'T1048 - Exfiltration', 'T1003 - Credential Dumping', 'T1565 - Data Manipulation'],
          documentation: '/api/docs'
        }, corsHeaders);
      }
      // Health check
      else if (path === '/api/health' && method === 'GET') {
        response = jsonResponse({
          status: 'healthy',
          timestamp: new Date().toISOString(),
          uptime: process.uptime(),
          version: '1.0.0',
          services: {
            uebaEngine: 'operational',
            dlpEngine: 'operational',
            mlModel: 'operational',
            alertSystem: 'operational',
            dataCollector: 'operational'
          },
          metrics: {
            usersMonitored: users.length,
            activeAlerts: alerts.filter(a => a.status === 'open').length,
            anomaliesToday: anomalies.length,
            policiesActive: dlpPolicies.filter(p => p.status === 'active').length
          }
        }, corsHeaders);
      }
      // List monitored users
      else if (path === '/api/users' && method === 'GET') {
        response = jsonResponse({
          users: users.map(u => ({
            id: u.id,
            name: u.name,
            email: u.email,
            department: u.department,
            role: u.role,
            riskScore: u.riskScore,
            riskLevel: u.riskLevel,
            status: u.status,
            lastActivity: u.lastActivity
          })),
          total: users.length,
          highRiskCount: users.filter(u => u.riskLevel === 'critical' || u.riskLevel === 'high').length
        }, corsHeaders);
      }
      // Get user by ID
      else if (path.match(/^\/api\/users\/[^/]+$/) && method === 'GET') {
        const userId = path.split('/')[3];
        const user = users.find(u => u.id === userId);
        if (!user) {
          response = jsonResponse({ error: 'User not found' }, corsHeaders, 404);
        } else {
          response = jsonResponse(user, corsHeaders);
        }
      }
      // User timeline
      else if (path.match(/^\/api\/users\/[^/]+\/timeline$/) && method === 'GET') {
        const userId = path.split('/')[3];
        const userTimeline = timelineEvents.filter(t => t.userId === userId);
        response = jsonResponse({
          userId,
          events: userTimeline.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()),
          totalEvents: userTimeline.length
        }, corsHeaders);
      }
      // User risk score
      else if (path.match(/^\/api\/users\/[^/]+\/risk-score$/) && method === 'GET') {
        const userId = path.split('/')[3];
        const user = users.find(u => u.id === userId);
        if (!user) {
          response = jsonResponse({ error: 'User not found' }, corsHeaders, 404);
        } else {
          response = jsonResponse({
            userId: user.id,
            userName: user.name,
            currentRiskScore: user.riskScore,
            riskLevel: user.riskLevel,
            riskHistory: [
              { date: '2025-01-09', score: 45 },
              { date: '2025-01-10', score: 52 },
              { date: '2025-01-11', score: 58 },
              { date: '2025-01-12', score: 64 },
              { date: '2025-01-13', score: 71 },
              { date: '2025-01-14', score: 79 },
              { date: '2025-01-15', score: user.riskScore }
            ],
            contributingFactors: user.threatIndicators.map(ti => ({
              type: ti.type,
              severity: ti.severity,
              weight: ti.confidence / 100,
              description: ti.description
            })),
            baselineDeviation: user.baselineDeviation,
            recommendation: user.riskScore >= 70 ? 'Immediate investigation required' : 
                          user.riskScore >= 50 ? 'Enhanced monitoring recommended' : 
                          'Normal monitoring continues'
          }, corsHeaders);
        }
      }
      // Get all alerts
      else if (path === '/api/alerts' && method === 'GET') {
        const severity = url.searchParams.get('severity');
        const status = url.searchParams.get('status');
        let filteredAlerts = [...alerts];
        
        if (severity) filteredAlerts = filteredAlerts.filter(a => a.severity === severity);
        if (status) filteredAlerts = filteredAlerts.filter(a => a.status === status);

        response = jsonResponse({
          alerts: filteredAlerts.sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime()),
          total: filteredAlerts.length,
          summary: {
            critical: alerts.filter(a => a.severity === 'critical').length,
            high: alerts.filter(a => a.severity === 'high').length,
            medium: alerts.filter(a => a.severity === 'medium').length,
            low: alerts.filter(a => a.severity === 'low').length,
            open: alerts.filter(a => a.status === 'open').length,
            investigating: alerts.filter(a => a.status === 'investigating').length
          }
        }, corsHeaders);
      }
      // Get alert by ID
      else if (path.match(/^\/api\/alerts\/[^/]+$/) && method === 'GET') {
        const alertId = path.split('/')[3];
        const alert = alerts.find(a => a.id === alertId);
        if (!alert) {
          response = jsonResponse({ error: 'Alert not found' }, corsHeaders, 404);
        } else {
          response = jsonResponse(alert, corsHeaders);
        }
      }
      // Update alert status
      else if (path.match(/^\/api\/alerts\/[^/]+\/status$/) && method === 'PUT') {
        const alertId = path.split('/')[3];
        const body = await req.json() as { status: string; notes?: string };
        const alert = alerts.find(a => a.id === alertId);
        
        if (!alert) {
          response = jsonResponse({ error: 'Alert not found' }, corsHeaders, 404);
        } else {
          alert.status = body.status as Alert['status'];
          alert.updatedAt = new Date().toISOString();
          response = jsonResponse({
            success: true,
            alert: alert,
            message: `Alert ${alertId} status updated to ${body.status}`,
            timestamp: new Date().toISOString()
          }, corsHeaders);
        }
      }
      // Start investigation
      else if (path.match(/^\/api\/alerts\/[^/]+\/investigate$/) && method === 'POST') {
        const alertId = path.split('/')[3];
        const body = await req.json() as { investigator?: string; priority?: string };
        const alert = alerts.find(a => a.id === alertId);
        
        if (!alert) {
          response = jsonResponse({ error: 'Alert not found' }, corsHeaders, 404);
        } else {
          alert.status = 'investigating';
          alert.assignedTo = body.investigator || 'SOC Team';
          alert.updatedAt = new Date().toISOString();
          
          response = jsonResponse({
            success: true,
            investigationId: `INV-${Date.now()}`,
            alert: alert,
            message: `Investigation started for alert ${alertId}`,
            investigator: body.investigator || 'SOC Team',
            startedAt: new Date().toISOString(),
            recommendedActions: [
              'Collect preserved evidence',
              'Interview user manager',
              'Review access logs',
              'Check for additional indicators',
              'Consider temporary access restriction'
            ]
          }, corsHeaders);
        }
      }
      // Get DLP policies
      else if (path === '/api/policies/dlp' && method === 'GET') {
        response = jsonResponse({
          policies: dlpPolicies,
          total: dlpPolicies.length,
          active: dlpPolicies.filter(p => p.status === 'active').length,
          summary: {
            totalViolations: dlpPolicies.reduce((sum, p) => sum + p.violationCount, 0),
            mostTriggered: dlpPolicies.sort((a, b) => b.violationCount - a.violationCount)[0]
          }
        }, corsHeaders);
      }
      // Create DLP rule
      else if (path === '/api/policies/dlp/create' && method === 'POST') {
        const body = await req.json();
        const newPolicy: DLPPolicy = {
          id: `DLP-${String(dlpPolicies.length + 1).padStart(3, '0')}`,
          name: body.name || 'New DLP Policy',
          type: body.type || 'regex-pattern',
          status: 'draft',
          sensitivity: body.sensitivity || 'confidential',
          description: body.description || '',
          patterns: body.patterns || [],
          actions: body.actions || ['alert'],
          violationCount: 0,
          createdBy: body.createdBy || 'Security Admin',
          createdAt: new Date().toISOString()
        };
        dlpPolicies.push(newPolicy);
        
        response = jsonResponse({
          success: true,
          policy: newPolicy,
          message: 'DLP policy created successfully',
          nextSteps: ['Review policy configuration', 'Test with sample data', 'Activate policy', 'Configure notifications']
        }, corsHeaders, 201);
      }
      // Get DLP violations
      else if (path === '/api/policies/dlp/violations' && method === 'GET') {
        const severity = url.searchParams.get('severity');
        const status = url.searchParams.get('status');
        let filtered = [...dlpViolations];
        
        if (severity) filtered = filtered.filter(v => v.severity === severity);
        if (status) filtered = filtered.filter(v => v.status === status);

        response = jsonResponse({
          violations: filtered.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()),
          total: filtered.length,
          summary: {
            blocked: dlpViolations.filter(v => v.status === 'blocked').length,
            quarantined: dlpViolations.filter(v => v.status === 'quarantined').length,
            pending: dlpViolations.filter(v => v.status === 'pending-review').length,
            totalDataAtRisk: dlpViolations.reduce((sum, v) => sum + v.dataSize, 0)
          }
        }, corsHeaders);
      }
      // Get behavior baselines
      else if (path === '/api/behavior/baseline' && method === 'GET') {
        response = jsonResponse({
          baselines: behaviorBaselines,
          total: behaviorBaselines.length,
          coverage: {
            totalUsers: users.length,
            withBaseline: behaviorBaselines.length,
            coveragePercent: Math.round((behaviorBaselines.length / users.length) * 100)
          },
          modelInfo: {
            algorithm: 'Isolation Forest + Statistical Analysis',
            trainingPeriod: '90 days minimum',
            updateFrequency: 'Daily',
            confidenceThreshold: 85
          }
        }, corsHeaders);
      }
      // Detect anomalies
      else if (path === '/api/behavior/anomaly' && method === 'POST') {
        const body = await req.json();
        
        // Simulate ML anomaly detection
        const detectedAnomalies = anomalies.filter(a => {
          if (body.userId && a.userId !== body.userId) return false;
          if (body.type && a.type !== body.type) return false;
          if (body.severity && a.severity !== body.severity) return false;
          return true;
        });

        response = jsonResponse({
          scanId: `SCAN-${Date.now()}`,
          timestamp: new Date().toISOString(),
          parameters: body,
          results: {
            anomaliesDetected: detectedAnomalies.length,
            criticalAnomalies: detectedAnomalies.filter(a => a.severity === 'critical').length,
            anomalies: detectedAnomalies
          },
          statistics: {
            totalEntitiesScanned: users.length,
            baselineComparison: true,
            mlConfidenceAverage: detectedAnomalies.length > 0 
              ? Math.round(detectedAnomalies.reduce((sum, a) => sum + a.mlConfidence, 0) / detectedAnomalies.length)
              : 0,
            processingTimeMs: Math.floor(Math.random() * 500) + 100
          },
          recommendations: detectedAnomalies.some(a => a.severity === 'critical')
            ? ['Immediate investigation required for critical anomalies', 'Consider temporarily restricting access for high-risk users']
            : ['Continue monitoring', 'Review medium-severity anomalies']
        }, corsHeaders);
      }
      // Get data access patterns
      else if (path === '/api/data/access' && method === 'GET') {
        const userId = url.searchParams.get('userId');
        const classification = url.searchParams.get('classification');
        let filtered = [...dataAccessRecords];

        if (userId) filtered = filtered.filter(d => d.userId === userId);
        if (classification) filtered = filtered.filter(d => d.classification === classification);

        response = jsonResponse({
          accessRecords: filtered.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()),
          total: filtered.length,
          summary: {
            byClassification: {
              public: dataAccessRecords.filter(d => d.classification === 'public').length,
              internal: dataAccessRecords.filter(d => d.classification === 'internal').length,
              confidential: dataAccessRecords.filter(d => d.classification === 'confidential').length,
              restricted: dataAccessRecords.filter(d => d.classification === 'restricted').length,
              'top-secret': dataAccessRecords.filter(d => d.classification === 'top-secret').length
            },
            byResourceType: {
              database: dataAccessRecords.filter(d => d.resourceType === 'database').length,
              file: dataAccessRecords.filter(d => d.resourceType === 'file').length,
              'cloud-storage': dataAccessRecords.filter(d => d.resourceType === 'cloud-storage').length,
              'api-endpoint': dataAccessRecords.filter(d => d.resourceType === 'api').length
            }
          }
        }, corsHeaders);
      }
      // Get exfiltration attempts
      else if (path === '/api/data/exfiltration' && method === 'GET') {
        const status = url.searchParams.get('status');
        let filtered = [...exfiltrationAttempts];
        if (status) filtered = filtered.filter(e => e.status === status);

        response = jsonify({
          attempts: filtered.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()),
          total: filtered.length,
          summary: {
            totalDataAtRisk: exfiltrationAttempts.reduce((sum, e) => sum + e.dataSize, 0),
            detected: exfiltrationAttempts.filter(e => e.status === 'detected').length,
            blocked: exfiltrationAttempts.filter(e => e.status === 'blocked').length,
            investigating: exfiltrationAttempts.filter(e => e.status === 'investigating').length,
            byMethod: {
              'email-attachment': exfiltrationAttempts.filter(e => e.method === 'email-attachment').length,
              'cloud-upload': exfiltrationAttempts.filter(e => e.method === 'cloud-upload').length,
              'usb-transfer': exfiltrationAttempts.filter(e => e.method === 'usb-transfer').length,
              download: exfiltrationAttempts.filter(e => e.method === 'download').length,
              'encrypted-archive': exfiltrationAttempts.filter(e => e.method === 'encrypted-archive').length
            }
          }
        }, corsHeaders);
      }
      // Get login anomalies
      else if (path === '/api/activities/login' && method === 'GET') {
        const userId = url.searchParams.get('userId');
        const status = url.searchParams.get('status');
        let filtered = [...loginEvents];
        
        if (userId) filtered = filtered.filter(l => l.userId === userId);
        if (status) filtered = filtered.filter(l => l.status === status);

        response = jsonify({
          events: filtered.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()),
          total: filtered.length,
          summary: {
            successful: loginEvents.filter(l => l.status === 'success').length,
            failed: loginEvents.filter(l => l.status === 'failure').length,
            suspicious: loginEvents.filter(l => l.status === 'suspicious').length,
            locked: loginEvents.filter(l => l.status === 'locked').length,
            withAnomalies: loginEvents.filter(l => l.anomalies.length > 0).length
          },
          riskIndicators: {
            offHoursLogins: loginEvents.filter(l => {
              const hour = new Date(l.timestamp).getUTCHours();
              return hour < 6 || hour > 22;
            }).length,
            rapidReauthentication: loginEvents.filter((l, i, arr) => 
              i > 0 && l.userId === arr[i-1].userId && 
              new Date(l.timestamp).getTime() - new Date(arr[i-1].timestamp).getTime() < 300000
            ).length,
            unusualLocations: 2
          }
        }, corsHeaders);
      }
      // Get file activities
      else if (path === '/api/activities/file' && method === 'GET') {
        const userId = url.searchParams.get('userId');
        const sensitive = url.searchParams.get('sensitive');
        let filtered = [...fileActivities];
        
        if (userId) filtered = filtered.filter(f => f.userId === userId);
        if (sensitive === 'true') filtered = filtered.filter(f => f.isSensitive);

        response = jsonify({
          activities: filtered.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()),
          total: filtered.length,
          summary: {
            byAction: {
              access: fileActivities.filter(f => f.action === 'access').length,
              modify: fileActivities.filter(f => f.action === 'modify').length,
              copy: fileActivities.filter(f => f.action === 'copy').length,
              delete: fileActivities.filter(f => f.action === 'delete').length
            },
            sensitiveFiles: fileActivities.filter(f => f.isSensitive).length,
            byClassification: {
              'top-secret': fileActivities.filter(f => f.classification === 'top-secret').length,
              restricted: fileActivities.filter(f => f.classification === 'restricted').length,
              confidential: fileActivities.filter(f => f.classification === 'confidential').length
            }
          }
        }, corsHeaders);
      }
      // Get email monitoring
      else if (path === '/api/activities/email' && method === 'GET') {
        const userId = url.searchParams.get('userId');
        const dlpStatus = url.searchParams.get('dlpStatus');
        let filtered = [...emailActivities];
        
        if (userId) filtered = filtered.filter(e => e.userId === userId);
        if (dlpStatus) filtered = filtered.filter(e => e.dlpStatus === dlpStatus);

        response = jsonify({
          activities: filtered.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()),
          total: filtered.length,
          summary: {
            clean: emailActivities.filter(e => e.dlpStatus === 'clean').length,
            flagged: emailActivities.filter(e => e.dlpStatus === 'flagged').length,
            blocked: emailActivities.filter(e => e.dlpStatus === 'blocked').length,
            quarantined: emailActivities.filter(e => e.dlpStatus === 'quarantined').length,
            withExternalRecipients: emailActivities.filter(e => e.externalRecipients > 0).length,
            withAttachments: emailActivities.filter(e => e.hasAttachments).length
          },
          riskIndicators: {
            highRiskEmails: emailActivities.filter(e => e.riskScore > 50).length,
            policyViolations: emailActivities.filter(e => e.policyViolations.length > 0).length
          }
        }, corsHeaders);
      }
      // Get download tracking
      else if (path === '/api/activities/download' && method === 'GET') {
        const userId = url.searchParams.get('userId');
        const blocked = url.searchParams.get('blocked');
        let filtered = [...downloadActivities];
        
        if (userId) filtered = filtered.filter(d => d.userId === userId);
        if (blocked !== null) filtered = filtered.filter(d => d.blocked === (blocked === 'true'));

        response = jsonify({
          downloads: filtered.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()),
          total: filtered.length,
          summary: {
            totalDataDownloaded: downloadActivities.reduce((sum, d) => sum + d.fileSize, 0),
            blocked: downloadActivities.filter(d => d.blocked).length,
            allowed: downloadActivities.filter(d => !d.blocked).length,
            byClassification: {
              restricted: downloadActivities.filter(d => d.classification === 'restricted').length,
              confidential: downloadActivities.filter(d => d.classification === 'confidential').length,
              'top-secret': downloadActivities.filter(d => d.classification === 'top-secret').length
            }
          }
        }, corsHeaders);
      }
      // Run threat simulation
      else if (path === '/api/simulation/run' && method === 'POST') {
        const body = await req.json() as { scenarioId: string; options?: Record<string, unknown> };
        const scenario = threatScenarios.find(s => s.id === body.scenarioId);
        
        if (!scenario) {
          response = jsonify({ error: 'Scenario not found', availableScenarios: threatScenarios.map(s => ({ id: s.id, name: s.name })) }, corsHeaders, 404);
        } else {
          const simulationId = `SIM-${Date.now()}`;
          
          response = jsonify({
            simulationId,
            scenario,
            status: 'completed',
            startedAt: new Date().toISOString(),
            completedAt: new Date(Date.now() + 3600000).toISOString(), // Simulated duration
            results: {
              detectionsTriggered: scenario.steps.filter(s => s.expectedDetection).length,
              totalSteps: scenario.steps.length,
              detectionRate: `${Math.round((scenario.steps.filter(s => s.expectedDetection).length / scenario.steps.length) * 100)}%`,
              stepsExecuted: scenario.steps.map(step => ({
                ...step,
                executed: true,
                detected: step.expectedDetection,
                detectionTime: `${Math.floor(Math.random() * 300) + 10}s`,
                artifactsGenerated: [`artifact_${step.step}_log.txt`, `artifact_${step.step}_network.pcap`]
              })),
              overallRiskAssessment: scenario.difficulty === 'expert' ? 'Critical' :
                                       scenario.difficulty === 'hard' ? 'High' :
                                       scenario.difficulty === 'medium' ? 'Medium' : 'Low'
            },
            recommendations: scenario.mitigationStrategies,
            nextSteps: [
              'Review detection gaps',
              'Update monitoring rules',
              'Enhance baseline profiles',
              'Schedule follow-up exercise'
            ]
          }, corsHeaders, 201);
        }
      }
      // Get risk report
      else if (path === '/api/reports/risk' && method === 'GET') {
        const report: RiskReport = {
          generatedAt: new Date().toISOString(),
          period: {
            start: '2025-01-09T00:00:00Z',
            end: '2025-01-15T23:59:59Z'
          },
          summary: {
            totalUsersMonitored: 1247,
            highRiskUsers: 23,
            criticalAlerts: 8,
            totalAlerts: alerts.length,
            resolvedAlerts: alerts.filter(a => a.status === 'resolved').length,
            falsePositives: 3,
            averageRiskScore: 52,
            riskTrend: 'increasing'
          },
          topRisks: users
            .filter(u => u.riskScore > 40)
            .sort((a, b) => b.riskScore - a.riskScore)
            .slice(0, 5)
            .map(u => ({
              userId: u.id,
              name: u.name,
              score: u.riskScore,
              reason: u.threatIndicators[0]?.description || 'Elevated baseline deviation'
            })),
          threatDistribution: {
            'Data Exfiltration': 34,
            'Policy Violation': 28,
            'Privilege Abuse': 22,
            'Sabotage Indicator': 18,
            'Fraud Indicator': 12
          },
          departmentBreakdown: [
            { department: 'Engineering', avgRisk: 62, alertCount: 5 },
            { department: 'Finance', avgRisk: 54, alertCount: 3 },
            { department: 'IT Operations', avgRisk: 48, alertCount: 2 },
            { department: 'HR', avgRisk: 35, alertCount: 1 },
            { department: 'R&D', avgRisk: 42, alertCount: 1 },
            { department: 'Sales', avgRisk: 22, alertCount: 0 }
          ],
          recommendations: [
            'Immediate: Investigate John Mitchell (risk score 87) - critical data exfiltration indicators',
            'High Priority: Review Sarah Chen financial access patterns - fraud indicators detected',
            'Standard: Implement enhanced monitoring for IT admin accounts after hours',
            'Standard: Update DLP rules based on recent violation patterns',
            'Low Priority: Schedule user awareness training for policy compliance'
          ]
        };

        response = jsonify(report, corsHeaders);
      }
      // Get dashboard metrics
      else if (path === '/api/dashboard/metrics' && method === 'GET') {
        response = jsonify(dashboardMetrics, corsHeaders);
      }
      // Get critical assets
      else if (path === '/api/entities/assets' && method === 'GET') {
        const type = url.searchParams.get('type');
        const classification = url.searchParams.get('classification');
        let filtered = [...criticalAssets];
        
        if (type) filtered = filtered.filter(a => a.type === type);
        if (classification) filtered = filtered.filter(a => a.classification === classification);

        response = jsonify({
          assets: filtered.sort((a, b) => b.riskScore - a.riskScore),
          total: filtered.length,
          summary: {
            totalAssets: criticalAssets.length,
            highRiskAssets: criticalAssets.filter(a => a.riskScore >= 70).length,
            byType: {
              database: criticalAssets.filter(a => a.type === 'database').length,
              'file-server': criticalAssets.filter(a => a.type === 'file-server').length,
              application: criticalAssets.filter(a => a.type === 'application').length,
              'cloud-bucket': criticalAssets.filter(a => a.type === 'cloud-bucket').length,
              'api-endpoint': criticalAssets.filter(a => a.type === 'api-endpoint').length
            },
            byClassification: {
              'top-secret': criticalAssets.filter(a => a.classification === 'top-secret').length,
              restricted: criticalAssets.filter(a => a.classification === 'restricted').length,
              confidential: criticalAssets.filter(a => a.classification === 'confidential').length
            }
          }
        }, corsHeaders);
      }
      // Get available scenarios
      else if (path === '/api/simulation/scenarios' && method === 'GET') {
        response = jsonify({
          scenarios: threatScenarios.map(s => ({
            id: s.id,
            name: s.name,
            category: s.category,
            difficulty: s.difficulty,
            estimatedDuration: s.estimatedDuration,
            description: s.description,
            stepsCount: s.steps.length,
            mitreMappings: s.mitreMapping.length
          }))
        }, corsHeaders);
      }
      else {
        response = jsonify({
          error: 'Endpoint not found',
          availableEndpoints: [
            'GET /',
            'GET /api/health',
            'GET /api/users',
            'GET /api/users/:id',
            'GET /api/users/:id/timeline',
            'GET /api/users/:id/risk-score',
            'GET /api/alerts',
            'GET /api/alerts/:id',
            'PUT /api/alerts/:id/status',
            'POST /api/alerts/:id/investigate',
            'GET /api/policies/dlp',
            'POST /api/policies/dlp/create',
            'GET /api/policies/dlp/violations',
            'GET /api/behavior/baseline',
            'POST /api/behavior/anomaly',
            'GET /api/data/access',
            'GET /api/data/exfiltration',
            'GET /api/activities/login',
            'GET /api/activities/file',
            'GET /api/activities/email',
            'GET /api/activities/download',
            'POST /api/simulation/run',
            'GET /api/simulation/scenarios',
            'GET /api/reports/risk',
            'GET /api/dashboard/metrics',
            'GET /api/entities/assets'
          ]
        }, corsHeaders, 404);
      }

      return response;
    } catch (error) {
      return jsonify({
        error: 'Internal server error',
        message: error instanceof Error ? error.message : 'Unknown error',
        timestamp: new Date().toISOString()
      }, corsHeaders, 500);
    }
  }
});

// Helper functions
function jsonify(data: unknown, headers: HeadersInit, status = 200): Response {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: typeof headers === 'object' && !Array.isArray(headers) ? headers : { 'Content-Type': 'application/json', ...headers }
  });
}

function jsonResponse(data: unknown, headers: HeadersInit, status = 200): Response {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: typeof headers === 'object' && !Array.isArray(headers) ? headers : { 'Content-Type': 'application/json', ...headers }
  });
}

console.log(`
╔══════════════════════════════════════════════════════════════════╗
║                                                                  ║
║   🔒 INSIDER THREAT DETECTOR - UEBA/DLP MONITORING SYSTEM       ║
║   ────────────────────────────────────────────────────────       ║
║                                                                  ║
║   Service running on port: ${PORT}                                
║   Endpoints: 26                                                   ║
║   Features:                                                       ║
║     • User Entity Behavior Analytics (UEBA)                      ║
║     • Data Loss Prevention (DLP) Monitoring                      ║
║     • ML-Powered Anomaly Detection                               ║
║     • MITRE ATT&CK Insider Techniques Mapping                    ║
║     • Real-time Risk Scoring                                     ║
║     • Threat Simulation Scenarios                                ║
║                                                                  ║
╚══════════════════════════════════════════════════════════════════╝
`);

console.log(`📡 Insider Threat Detector API: http://localhost:${PORT}`);
console.log(`🏥 Health Check: http://localhost:${PORT}/api/health`);
