/**
 * ============================================================================
 * ATTACK PATH ANALYSIS & BREACH SIMULATION ENGINE
 * ============================================================================
 * 
 * Comprehensive attack path analysis platform for identifying critical
 * exposure paths, simulating breaches, and prioritizing remediation.
 * 
 * Features:
 * - Interactive attack graph visualization (nodes & edges)
 * - Attack path discovery and simulation engine
 * - Asset inventory with vulnerability correlation
 * - Critical path identification and risk scoring
 * - Exploit chain builder and validator
 * - Remediation prioritization engine
 * - Pre-built attack scenarios library
 * - BAS (Breach & Attack Simulation) reporting
 * 
 * Port: 3197
 * Author: SECURITI Enterprise Security Audit Platform
 * Version: 1.0.0
 * ============================================================================
 */

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

interface GraphNode {
  id: string;
  name: string;
  type: 'user' | 'computer' | 'server' | 'cloud_resource' | 'database' | 'application' | 'network' | 'service';
  criticality: 'critical' | 'high' | 'medium' | 'low';
  riskScore: number;
  vulnerabilities: number;
  exposed: boolean;
  metadata: Record<string, string>;
  position?: { x: number; y: number };
}

interface GraphEdge {
  id: string;
  source: string;
  target: string;
  type: 'network' | 'authentication' | 'trust' | 'data_flow' | 'exploit' | 'lateral' | 'privilege' | 'exfiltration';
  label: string;
  weight: number;
  exploitability: number;
  cvssScore?: number;
  cveIds?: string[];
  technique?: string; // MITRE ATT&CK
}

interface AttackPath {
  id: string;
  name: string;
  description: string;
  nodes: string[];
  edges: string[];
  riskScore: number;
  likelihood: number;
  impact: number;
  status: 'active' | 'mitigated' | 'potential';
  category: string;
  mitreTactics: string[];
  remediationSteps: string[];
  createdAt: string;
  updatedAt: string;
}

interface Asset {
  id: string;
  name: string;
  type: string;
  ip?: string;
  hostname?: string;
  os?: string;
  criticality: 'critical' | 'high' | 'medium' | 'low';
  owner: string;
  department: string;
  riskScore: number;
  lastScanned: string;
  vulnerabilities: VulnerabilitySummary[];
  tags: string[];
}

interface VulnerabilitySummary {
  cveId: string;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  cvssScore: number;
  attackVector: string;
  exploitAvailable: boolean;
  affectedComponent: string;
}

interface ExploitChain {
  id: string;
  name: string;
  steps: ExploitStep[];
  totalRiskScore: number;
  feasible: boolean;
  feasibilityScore: number;
  prerequisites: string[];
}

interface ExploitStep {
  order: number;
  targetId: string;
  technique: string;
  cveId?: string;
  description: string;
  successRate: number;
  timeEstimate: string;
}

interface SimulationResult {
  id: string;
  scenario: string;
  startTime: string;
  endTime: string;
  status: 'running' | 'completed' | 'failed';
  pathsExplored: number;
  successfulPaths: AttackPath[];
  compromisedAssets: string[];
  dataExfiltrated: boolean;
  dwellTime: string;
  detectionLikelihood: number;
  recommendations: string[];
}

interface RiskScore {
  overall: number;
  criticalPaths: number;
  assetExposure: number;
  vulnerabilityDensity: number;
  lateralMovementRisk: number;
  privilegeEscalationRisk: number;
  exfiltrationRisk: number;
  trend: 'improving' | 'stable' | 'degrading';
  trendValue: number;
}

interface RemediationStep {
  id: string;
  priority: number;
  title: string;
  description: string;
  affectedAssets: string[];
  riskReduction: number;
  effort: 'low' | 'medium' | 'high';
  cost: 'low' | 'medium' | 'high';
  deadline: string;
  status: 'pending' | 'in_progress' | 'completed';
  relatedCVEs: string[];
}

interface Scenario {
  id: string;
  name: string;
  description: string;
  category: string;
  difficulty: 'easy' | 'medium' | 'hard' | 'expert';
  estimatedTime: string;
  steps: string[];
  prerequisites: string[];
  mitreCoverage: string[];
}

// ============================================================================
// MOCK DATA GENERATION
// ============================================================================

const generateNodes = (): GraphNode[] => [
  // Internet / External Entry Points
  { id: 'internet', name: 'Internet', type: 'network', criticality: 'critical', riskScore: 95, vulnerabilities: 0, exposed: true, metadata: { zone: 'external', description: 'Public internet access point' }, position: { x: 50, y: 300 } },
  { id: 'dmz-firewall', name: 'DMZ Firewall', type: 'network', criticality: 'critical', riskScore: 45, vulnerabilities: 2, exposed: true, metadata: { vendor: 'Palo Alto', version: '10.1', zone: 'dmz' }, position: { x: 200, y: 300 } },
  
  // DMZ Assets
  { id: 'web-server-01', name: 'Web Server 01', type: 'server', criticality: 'high', riskScore: 78, vulnerabilities: 12, exposed: true, metadata: { os: 'Ubuntu 20.04', ip: '192.168.1.10', role: 'nginx' }, position: { x: 350, y: 200 } },
  { id: 'web-server-02', name: 'Web Server 02', type: 'server', criticality: 'high', riskScore: 72, vulnerabilities: 8, exposed: true, metadata: { os: 'Ubuntu 20.04', ip: '192.168.1.11', role: 'apache' }, position: { x: 350, y: 400 } },
  { id: 'load-balancer', name: 'Load Balancer', type: 'network', criticality: 'high', riskScore: 55, vulnerabilities: 3, exposed: true, metadata: { vendor: 'HAProxy', version: '2.4', ip: '192.168.1.5' }, position: { x: 200, y: 300 } },
  { id: 'waf', name: 'WAF', type: 'service', criticality: 'high', riskScore: 35, vulnerabilities: 1, exposed: true, metadata: { vendor: 'AWS WAF', rules: '450' }, position: { x: 275, y: 300 } },
  
  // Application Tier
  { id: 'app-server-01', name: 'App Server 01', type: 'server', criticality: 'critical', riskScore: 82, vulnerabilities: 15, exposed: false, metadata: { os: 'Windows Server 2019', ip: '10.0.1.10', framework: '.NET 6' }, position: { x: 500, y: 250 } },
  { id: 'app-server-02', name: 'App Server 02', type: 'server', criticality: 'critical', riskScore: 79, vulnerabilities: 11, exposed: false, metadata: { os: 'Windows Server 2019', ip: '10.0.1.11', framework: '.NET 6' }, position: { x: 500, y: 350 } },
  { id: 'api-gateway', name: 'API Gateway', type: 'service', criticality: 'critical', riskScore: 65, vulnerabilities: 5, exposed: false, metadata: { vendor: 'Kong', version: '3.2', auth: 'OAuth2/JWT' }, position: { x: 425, y: 300 } },
  
  // Database Tier
  { id: 'db-primary', name: 'Primary Database', type: 'database', criticality: 'critical', riskScore: 88, vulnerabilities: 7, exposed: false, metadata: { engine: 'PostgreSQL 14', ip: '10.0.2.10', encryption: 'TDE' }, position: { x: 650, y: 250 } },
  { id: 'db-replica', name: 'Replica Database', type: 'database', criticality: 'high', riskScore: 75, vulnerabilities: 7, exposed: false, metadata: { engine: 'PostgreSQL 14', ip: '10.0.2.11', replication: 'async' }, position: { x: 650, y: 350 } },
  { id: 'redis-cache', name: 'Redis Cache', type: 'database', criticality: 'high', riskScore: 70, vulnerabilities: 4, exposed: false, metadata: { version: '7.0', ip: '10.0.2.20', auth: 'disabled' }, position: { x: 575, y: 300 } },
  
  // Active Directory / Identity
  { id: 'dc-01', name: 'Domain Controller 01', type: 'server', criticality: 'critical', riskScore: 92, vulnerabilities: 4, exposed: false, metadata: { os: 'Windows Server 2019', domain: 'corp.local', fsmo: 'PDC' }, position: { x: 500, y: 100 } },
  { id: 'dc-02', name: 'Domain Controller 02', type: 'server', criticality: 'critical', riskScore: 88, vulnerabilities: 3, exposed: false, metadata: { os: 'Windows Server 2019', domain: 'corp.local', fsmo: 'Infrastructure' }, position: { x: 650, y: 100 } },
  { id: 'adfs', name: 'AD FS Server', type: 'server', criticality: 'high', riskScore: 68, vulnerabilities: 6, exposed: true, metadata: { os: 'Windows Server 2019', mfa: 'Yes', saml: '2.0' }, position: { x: 200, y: 150 } },
  
  // User Workstations
  { id: 'workstation-dev-01', name: 'Developer WS 01', type: 'computer', criticality: 'high', riskScore: 74, vulnerabilities: 18, exposed: false, metadata: { os: 'Windows 11', user: 'jdoe', department: 'Engineering' }, position: { x: 800, y: 150 } },
  { id: 'workstation-dev-02', name: 'Developer WS 02', type: 'computer', criticality: 'high', riskScore: 70, vulnerabilities: 14, exposed: false, metadata: { os: 'Windows 11', user: 'asmith', department: 'Engineering' }, position: { x: 800, y: 250 } },
  { id: 'workstation-hr-01', name: 'HR Workstation', type: 'computer', criticality: 'medium', riskScore: 55, vulnerabilities: 9, exposed: false, metadata: { os: 'Windows 10', user: 'bjohnson', department: 'HR' }, position: { x: 800, y: 350 } },
  { id: 'workstation-finance-01', name: 'Finance WS', type: 'computer', criticality: 'high', riskScore: 62, vulnerabilities: 11, exposed: false, metadata: { os: 'Windows 10', user: 'mwilliams', department: 'Finance' }, position: { x: 800, y: 450 } },
  
  // Cloud Resources
  { id: 'aws-account', name: 'AWS Account Root', type: 'cloud_resource', criticality: 'critical', riskScore: 85, vulnerabilities: 8, exposed: false, metadata: { account: '123456789', region: 'us-east-1', iamUsers: '45' }, position: { x: 950, y: 200 } },
  { id: 's3-bucket', name: 'S3 Data Bucket', type: 'cloud_resource', criticality: 'critical', riskScore: 90, vulnerabilities: 12, exposed: true, metadata: { bucket: 'corp-data-prod', publicAccess: 'partial', encryption: 'AES-256' }, position: { x: 950, y: 320 } },
  { id: 'lambda-function', name: 'Lambda Functions', type: 'cloud_resource', criticality: 'high', riskScore: 58, vulnerabilities: 4, exposed: false, metadata: { runtime: 'nodejs18.x', functions: '23', vpc: 'Yes' }, position: { x: 950, y: 420 } },
  
  // Users with Privileges
  { id: 'admin-user', name: 'Domain Admin', type: 'user', criticality: 'critical', riskScore: 95, vulnerabilities: 0, exposed: false, metadata: { username: 'admin', privilegeLevel: 'Domain Admin', mfa: 'No' }, position: { x: 575, y: 50 } },
  { id: 'svc-account', name: 'SQL Service Account', type: 'user', criticality: 'critical', riskScore: 88, vulnerabilities: 0, exposed: false, metadata: { username: 'svc_sql', privilegeLevel: 'Service Account', passwordAge: '180 days' }, position: { x: 700, y: 200 } },
  { id: 'dev-user', name: 'Dev Lead User', type: 'user', criticality: 'high', riskScore: 72, vulnerabilities: 0, exposed: false, metadata: { username: 'jdoe', privilegeLevel: 'Local Admin', hasApiKey: 'Yes' }, position: { x: 900, y: 150 } },
];

const generateEdges = (): GraphEdge[] => [
  // Internet to DMZ
  { id: 'e1', source: 'internet', target: 'dmz-firewall', type: 'network', label: 'Internet Access', weight: 10, exploitability: 0.3, technique: 'T1078' },
  { id: 'e2', source: 'dmz-firewall', target: 'load-balancer', type: 'network', label: 'Allow 443/80', weight: 8, exploitability: 0.15, technique: 'T1190' },
  { id: 'e3', source: 'load-balancer', target: 'waf', type: 'network', label: 'Traffic Inspection', weight: 5, exploitability: 0.1 },
  { id: 'e4', source: 'waf', target: 'web-server-01', type: 'network', label: 'HTTP Forward', weight: 7, exploitability: 0.25, cvssScore: 7.5, cveIds: ['CVE-2023-27969'], technique: 'T1190' },
  { id: 'e5', source: 'waf', target: 'web-server-02', type: 'network', label: 'HTTP Forward', weight: 7, exploitability: 0.25, cvssScore: 7.2, cveIds: ['CVE-2023-28432'], technique: 'T1190' },
  
  // Web to App Tier
  { id: 'e6', source: 'web-server-01', target: 'api-gateway', type: 'network', label: 'API Calls', weight: 8, exploitability: 0.35, cvssScore: 8.1, cveIds: ['CVE-2022-22965'], technique: 'T1505' },
  { id: 'e7', source: 'web-server-02', target: 'api-gateway', type: 'network', label: 'API Calls', weight: 8, exploitability: 0.35, cvssScore: 7.8, cveIds: ['CVE-2023-20883'], technique: 'T1505' },
  { id: 'e8', source: 'api-gateway', target: 'app-server-01', type: 'authentication', label: 'JWT Auth', weight: 6, exploitability: 0.2, technique: 'T1550' },
  { id: 'e9', source: 'api-gateway', target: 'app-server-02', type: 'authentication', label: 'JWT Auth', weight: 6, exploitability: 0.2, technique: 'T1550' },
  
  // App to Database
  { id: 'e10', source: 'app-server-01', target: 'db-primary', type: 'data_flow', label: 'SQL Queries', weight: 9, exploitability: 0.4, cvssScore: 9.8, cveIds: ['CVE-2022-21724'], technique: 'T1199' },
  { id: 'e11', source: 'app-server-02', target: 'db-replica', type: 'data_flow', label: 'Read Replicas', weight: 7, exploitability: 0.35, cvssScore: 8.6, cveIds: ['CVE-2023-33298'], technique: 'T1199' },
  { id: 'e12', source: 'app-server-01', target: 'redis-cache', type: 'data_flow', label: 'Cache Read/Write', weight: 6, exploitability: 0.5, cvssScore: 7.5, cveIds: ['CVE-2023-28836'], technique: 'T1213' },
  { id: 'e13', source: 'db-primary', target: 'db-replica', type: 'data_flow', label: 'Replication', weight: 8, exploitability: 0.25, technique: 'T1085' },
  
  // AD / Identity Relationships
  { id: 'e14', source: 'adfs', target: 'dc-01', type: 'authentication', label: 'Kerberos', weight: 9, exploitability: 0.3, cvssScore: 8.8, cveIds: ['CVE-2023-34437'], technique: 'T1558' },
  { id: 'e15', source: 'dc-01', target: 'dc-02', type: 'trust', label: 'AD Trust', weight: 10, exploitability: 0.2, technique: 'T1489' },
  { id: 'e16', source: 'dc-01', target: 'admin-user', type: 'privilege', label: 'DA Rights', weight: 10, exploitability: 0.15, technique: 'T1098' },
  { id: 'e17', source: 'dc-01', target: 'svc-account', type: 'privilege', label: 'SPN Mapping', weight: 8, exploitability: 0.45, cvssScore: 7.0, cveIds: ['CVE-2020-17022'], technique: 'T1558' },
  
  // Lateral Movement Paths
  { id: 'e18', source: 'app-server-01', target: 'workstation-dev-01', type: 'lateral', label: 'RDP Access', weight: 7, exploitability: 0.4, cvssScore: 7.5, cveIds: ['CVE-2023-28295'], technique: 'T1021' },
  { id: 'e19', source: 'app-server-01', target: 'workstation-dev-02', type: 'lateral', label: 'SMB Share', weight: 6, exploitability: 0.35, cvssScore: 7.8, cveIds: ['CVE-2023-21748'], technique: 'T1021' },
  { id: 'e20', source: 'workstation-dev-01', target: 'workstation-dev-02', type: 'lateral', label: 'Peer Trust', weight: 5, exploitability: 0.3, technique: 'T1021' },
  { id: 'e21', source: 'workstation-dev-01', target: 'dc-01', type: 'authentication', label: 'Domain Join', weight: 8, exploitability: 0.25, technique: 'T1136' },
  
  // Cloud Connections
  { id: 'e22', source: 'dev-user', target: 'aws-account', type: 'authentication', label: 'API Keys', weight: 9, exploitability: 0.5, cvssScore: 9.1, cveIds: ['CVE-2023-22529'], technique: 'T1552' },
  { id: 'e23', source: 'aws-account', target: 's3-bucket', type: 'data_flow', label: 'S3 Access', weight: 9, exploitability: 0.6, cvssScore: 7.5, cveIds: ['CVE-2023-26258'], technique: 'T1530' },
  { id: 'e24', source: 'aws-account', target: 'lambda-function', type: 'privilege', label: 'IAM Role', weight: 8, exploitability: 0.35, technique: 'T1548' },
  { id: 'e25', source: 'app-server-01', target: 'aws-account', type: 'authentication', label: 'Instance Profile', weight: 7, exploitability: 0.4, technique: 'T1548' },
  
  // Privilege Escalation
  { id: 'e26', source: 'svc-account', target: 'db-primary', type: 'privilege', label: 'DB Owner', weight: 10, exploitability: 0.5, cvssScore: 8.9, cveIds: ['CVE-2022-26851'], technique: 'T1068' },
  { id: 'e27', source: 'admin-user', target: 'db-primary', type: 'privilege', label: 'Full Control', weight: 10, exploitability: 0.1, technique: 'T1068' },
  
  // Exfiltration Paths
  { id: 'e28', source: 'db-primary', target: 's3-bucket', type: 'exfiltration', label: 'Backup Upload', weight: 8, exploitability: 0.4, technique: 'T1537' },
  { id: 'e29', source: 'workstation-dev-01', target: 'internet', type: 'exfiltration', label: 'Direct C2', weight: 7, exploitability: 0.5, technique: 'T1041' },
  { id: 'e30', source: 's3-bucket', target: 'internet', type: 'exfiltration', label: 'Public Exposure', weight: 9, exploitability: 0.7, cvssScore: 8.1, cveIds: ['CVE-2023-24489'], technique: 'T1537' },
];

const generateAttackPaths = (): AttackPath[] => [
  {
    id: 'ap-001',
    name: 'Web Shell to Domain Compromise',
    description: 'Exploit web vulnerability to gain initial access, pivot through application servers, compromise service accounts, and achieve domain admin',
    nodes: ['web-server-01', 'app-server-01', 'dc-01', 'admin-user'],
    edges: ['e4', 'e6', 'e18', 'e21', 'e16'],
    riskScore: 94,
    likelihood: 0.78,
    impact: 10,
    status: 'active',
    category: 'Full Chain',
    mitreTactics: ['TA0001', 'TA0002', 'TA0003', 'TA0004', 'TA0005'],
    remediationSteps: [
      'Patch CVE-2023-27969 on web servers immediately',
      'Implement network segmentation between DMZ and internal network',
      'Disable unnecessary services on app servers (RDP)',
      'Enable MFA for all privileged accounts',
      'Deploy EDR on all endpoints'
    ],
    createdAt: '2024-01-15T08:00:00Z',
    updatedAt: '2024-01-20T14:30:00Z'
  },
  {
    id: 'ap-002',
    name: 'SQL Injection to Data Exfiltration',
    description: 'Exploit SQL injection in web application to extract database contents and exfiltrate via S3 misconfiguration',
    nodes: ['web-server-01', 'api-gateway', 'app-server-01', 'db-primary', 's3-bucket', 'internet'],
    edges: ['e4', 'e6', 'e10', 'e28', 'e30'],
    riskScore: 91,
    likelihood: 0.72,
    impact: 9,
    status: 'active',
    category: 'Data Theft',
    mitreTactics: ['TA0001', 'TA0009', 'TA0010'],
    remediationSteps: [
      'Implement parameterized queries for all database operations',
      'Apply WAF rules for SQL injection prevention',
      'Review and restrict S3 bucket policies',
      'Enable database activity monitoring'
    ],
    createdAt: '2024-01-16T10:00:00Z',
    updatedAt: '2024-01-19T09:15:00Z'
  },
  {
    id: 'ap-003',
    name: 'Kerberoasting to Domain Admin',
    description: 'Exploit weak service account passwords via Kerberoasting to escalate to domain administrator privileges',
    nodes: ['web-server-01', 'app-server-01', 'dc-01', 'svc-account', 'admin-user'],
    edges: ['e4', 'e6', 'e21', 'e17', 'e16'],
    riskScore: 88,
    likelihood: 0.65,
    impact: 10,
    status: 'active',
    category: 'Privilege Escalation',
    mitreTactics: ['TA0004', 'TA0006'],
    remediationSteps: [
      'Rotate service account passwords (180+ days old)',
      'Implement protected users group for sensitive accounts',
      'Enable Kerberos pre-authentication auditing',
      'Deploy honeytoken service accounts'
    ],
    createdAt: '2024-01-17T12:00:00Z',
    updatedAt: '2024-01-20T16:45:00Z'
  },
  {
    id: 'ap-004',
    name: 'Cloud Credential Theft to AWS Compromise',
    description: 'Extract hardcoded API keys from developer workstation to gain full AWS account access',
    nodes: ['web-server-01', 'workstation-dev-01', 'dev-user', 'aws-account', 's3-bucket'],
    edges: ['e4', 'e18', 'e22', 'e23'],
    riskScore: 86,
    likelihood: 0.60,
    impact: 9,
    status: 'active',
    category: 'Cloud Attack',
    mitreTactics: ['TA0001', 'TA0006', 'TA0009'],
    remediationSteps: [
      'Scan code repositories for hardcoded credentials',
      'Implement secrets management solution (HashiCorp Vault)',
      'Rotate exposed credentials immediately',
      'Enable AWS CloudTrail and GuardDuty',
      'Implement IAM permission boundaries'
    ],
    createdAt: '2024-01-18T09:00:00Z',
    updatedAt: '2024-01-20T11:30:00Z'
  },
  {
    id: 'ap-005',
    name: 'Redis Cache Exploitation to RCE',
    description: 'Exploit unauthenticated Redis instance to achieve remote code execution on application tier',
    nodes: ['web-server-01', 'app-server-01', 'redis-cache'],
    edges: ['e4', 'e6', 'e12'],
    riskScore: 79,
    likelihood: 0.70,
    impact: 8,
    status: 'active',
    category: 'Lateral Movement',
    mitreTactics: ['TA0002', 'TA0003'],
    remediationSteps: [
      'Enable Redis authentication (requirepass)',
      'Bind Redis to localhost only',
      'Implement Redis ACLs',
      'Network segment cache layer'
    ],
    createdAt: '2024-01-19T14:00:00Z',
    updatedAt: '2024-01-20T08:00:00Z'
  },
  {
    id: 'ap-006',
    name: 'SMB Relay to Workstation Compromise',
    description: 'Perform SMB relay attack from compromised web server to adjacent workstations',
    nodes: ['web-server-01', 'app-server-01', 'workstation-dev-02'],
    edges: ['e4', 'e6', 'e19'],
    riskScore: 72,
    likelihood: 0.55,
    impact: 6,
    status: 'potential',
    category: 'Lateral Movement',
    mitreTactics: ['TA0002', 'TA0008'],
    remediationSteps: [
      'Enable SMB signing on all Windows hosts',
      'Patch CVE-2023-21748',
      'Implement network-level authentication (NLA) for RDP',
      'Segment development workstations'
    ],
    createdAt: '2024-01-19T16:00:00Z',
    updatedAt: '2024-01-20T07:30:00Z'
  },
  {
    id: 'ap-007',
    name: 'Supply Chain via Dependency Confusion',
    description: 'Poison package dependencies used by application servers to achieve persistent access',
    nodes: ['internet', 'web-server-01', 'app-server-01', 'app-server-02'],
    edges: ['e1', 'e4', 'e6', 'e8'],
    riskScore: 75,
    likelihood: 0.45,
    impact: 8,
    status: 'potential',
    category: 'Persistence',
    mitreTactics: ['TA0001', 'TA0005', 'TA0003'],
    remediationSteps: [
      'Pin dependency versions in package files',
      'Implement private package registry',
      'Enable dependency scanning in CI/CD pipeline',
      'Monitor for new package installations'
    ],
    createdAt: '2024-01-20T06:00:00Z',
    updatedAt: '2024-01-20T06:00:00Z'
  }
];

const generateAssets = (): Asset[] => [
  {
    id: 'asset-001',
    name: 'Web Server Farm',
    type: 'Server',
    ip: '192.168.1.0/24',
    hostname: 'web.corp.local',
    os: 'Ubuntu 20.04 LTS',
    criticality: 'high',
    owner: 'Infrastructure Team',
    department: 'IT Operations',
    riskScore: 78,
    lastScanned: '2024-01-20T02:00:00Z',
    vulnerabilities: [
      { cveId: 'CVE-2023-27969', title: 'Nginx URI Processing Vulnerability', severity: 'critical', cvssScore: 9.8, attackVector: 'Network', exploitAvailable: true, affectedComponent: 'nginx 1.18.0' },
      { cveId: 'CVE-2023-28432', title: 'OpenStack Information Disclosure', severity: 'high', cvssScore: 7.5, attackVector: 'Network', exploitAvailable: true, affectedComponent: 'openstack-glance' },
      { cveId: 'CVE-2022-22965', title: 'Spring4Shell RCE', severity: 'critical', cvssScore: 9.8, attackVector: 'Network', exploitAvailable: true, affectedComponent: 'spring-framework' }
    ],
    tags: ['dmz', 'public-facing', 'pci-scope']
  },
  {
    id: 'asset-002',
    name: 'Application Servers',
    type: 'Server',
    ip: '10.0.1.0/24',
    hostname: 'app.corp.local',
    os: 'Windows Server 2019',
    criticality: 'critical',
    owner: 'Application Team',
    department: 'Engineering',
    riskScore: 85,
    lastScanned: '2024-01-20T01:00:00Z',
    vulnerabilities: [
      { cveId: 'CVE-2023-21748', title: 'Windows ADFSVictoria elevation of privilege', severity: 'high', cvssScore: 7.8, attackVector: 'Local', exploitAvailable: true, affectedComponent: 'adfs' },
      { cveId: 'CVE-2022-26923', title: 'Active Directory Domain Services Elevation', severity: 'critical', cvssScore: 8.8, attackVector: 'Network', exploitAvailable: true, affectedComponent: 'ad-ds' },
      { cveId: 'CVE-2023-28295', title: 'Windows SmartCard Security Feature Bypass', severity: 'high', cvssScore: 7.5, attackVector: 'Adjacent', exploitAvailable: true, affectedComponent: 'smartcard' }
    ],
    tags: ['internal', 'production', 'domain-joined']
  },
  {
    id: 'asset-003',
    name: 'Database Cluster',
    type: 'Database',
    ip: '10.0.2.0/24',
    hostname: 'db.corp.local',
    os: 'RHEL 8',
    criticality: 'critical',
    owner: 'DBA Team',
    department: 'Engineering',
    riskScore: 92,
    lastScanned: '2024-01-20T03:00:00Z',
    vulnerabilities: [
      { cveId: 'CVE-2022-21724', title: 'PostgreSQL Index Expression Constraint Violation', severity: 'critical', cvssScore: 9.8, attackVector: 'Network', exploitAvailable: true, affectedComponent: 'postgresql' },
      { cveId: 'CVE-2023-33298', title: 'pg_dump SSL Certificate Verification Bypass', severity: 'high', cvssScore: 8.6, attackVector: 'Network', exploitAvailable: true, affectedComponent: 'pg_dump' },
      { cveId: 'CVE-2022-26851', title: 'PostgreSQL Stored Procedure Injection', severity: 'critical', cvssScore: 9.1, attackVector: 'Network', exploitAvailable: true, affectedComponent: 'plpgsql' }
    ],
    tags: ['database', 'pii-data', 'critical-system']
  },
  {
    id: 'asset-004',
    name: 'Domain Controllers',
    type: 'Server',
    ip: '10.0.0.0/24',
    hostname: 'dc.corp.local',
    os: 'Windows Server 2019',
    criticality: 'critical',
    owner: 'Security Team',
    department: 'IT Operations',
    riskScore: 95,
    lastScanned: '2024-01-20T04:00:00Z',
    vulnerabilities: [
      { cveId: 'CVE-2023-34437', title: 'Windows Kerberos Security Feature Bypass', severity: 'critical', cvssScore: 8.8, attackVector: 'Network', exploitAvailable: true, affectedComponent: 'kerberos' },
      { cveId: 'CVE-2020-17022', title: 'Windows CryptoAPI Spoofing', severity: 'important', cvssScore: 7.0, attackVector: 'Network', exploitAvailable: true, affectedComponent: 'crypt32.dll' }
    ],
    tags: ['identity', 'critical', 'segmented']
  },
  {
    id: 'asset-005',
    name: 'Developer Workstations',
    type: 'Workstation',
    ip: '10.0.10.0/24',
    hostname: 'ws-dev.corp.local',
    os: 'Windows 11 / macOS',
    criticality: 'high',
    owner: 'Engineering Manager',
    department: 'Engineering',
    riskScore: 72,
    lastScanned: '2024-01-19T20:00:00Z',
    vulnerabilities: [
      { cveId: 'CVE-2023-22529', title: 'Atlassian Confluence RCE', severity: 'critical', cvssScore: 9.1, attackVector: 'Network', exploitAvailable: true, affectedComponent: 'confluence' },
      { cveId: 'CVE-2023-3824', title: 'PHP libxml Disable Entity Loader Bypass', severity: 'high', cvssScore: 9.8, attackVector: 'Network', exploitAvailable: true, affectedComponent: 'php-libxml' }
    ],
    tags: ['endpoints', 'developer-access', 'source-code']
  },
  {
    id: 'asset-006',
    name: 'AWS Cloud Infrastructure',
    type: 'Cloud',
    hostname: 'aws.prod.corp',
    os: 'N/A (Cloud)',
    criticality: 'critical',
    owner: 'Cloud Team',
    department: 'Platform Engineering',
    riskScore: 88,
    lastScanned: '2024-01-20T05:00:00Z',
    vulnerabilities: [
      { cveId: 'CVE-2023-24489', title: 'AWS S3 Public Access Misconfiguration', severity: 'high', cvssScore: 8.1, attackVector: 'Network', exploitAvailable: true, affectedComponent: 's3' },
      { cveId: 'CVE-2023-26258', title: 'AWS Lambda Command Injection', severity: 'critical', cvssScore: 9.3, attackVector: 'Network', exploitAvailable: true, affectedComponent: 'lambda-runtime' }
    ],
    tags: ['cloud', 'aws', 'production']
  }
];

const generateVulnerabilities = () => [
  { id: 'vuln-001', cveId: 'CVE-2023-27969', title: 'Nginx URI Processing Remote Code Execution', severity: 'critical' as const, cvssScore: 9.8, attackComplexity: 'Low', privilegesRequired: 'None', userInteraction: 'None', scope: 'Unchanged', exploitAvailable: true, exploitMaturity: 'Functional', affectedAssets: ['web-server-01', 'web-server-02'], attackPaths: ['ap-001', 'ap-002', 'ap-005', 'ap-006', 'ap-007'], mitigation: 'Upgrade Nginx to 1.24.0+', riskImpact: 'critical' },
  { id: 'vuln-002', cveId: 'CVE-2022-26923', title: 'Active Directory Domain Services Privilege Escalation', severity: 'critical' as const, cvssScore: 8.8, attackComplexity: 'Low', privilegesRequired: 'Low', userInteraction: 'None', scope: 'Changed', exploitAvailable: true, exploitMaturity: 'Weaponized', affectedAssets: ['dc-01', 'dc-02'], attackPaths: ['ap-001', 'ap-003'], mitigation: 'Install August 2022 security updates', riskImpact: 'critical' },
  { id: 'vuln-003', cveId: 'CVE-2022-21724', title: 'PostgreSQL Index Expression Constraint Violation RCE', severity: 'critical' as const, cvssScore: 9.8, attackComplexity: 'Low', privilegesRequired: 'Low', userInteraction: 'None', scope: 'Unchanged', exploitAvailable: true, exploitMaturity: 'Functional', affectedAssets: ['db-primary', 'db-replica'], attackPaths: ['ap-002'], mitigation: 'Upgrade PostgreSQL to 15.1+', riskImpact: 'critical' },
  { id: 'vuln-004', cveId: 'CVE-2023-34437', title: 'Windows Kerberos Security Feature Bypass', severity: 'critical' as const, cvssScore: 8.8, attackComplexity: 'Low', privilegesRequired: 'None', userInteraction: 'None', scope: 'Changed', exploitAvailable: true, exploitMaturity: 'Functional', affectedAssets: ['dc-01', 'dc-02', 'adfs'], attackPaths: ['ap-003'], mitigation: 'Install November 2023 security updates', riskImpact: 'high' },
  { id: 'vuln-005', cveId: 'CVE-2023-22529', title: 'Atlassian Confluence OGNL Injection RCE', severity: 'critical' as const, cvssScore: 9.1, attackComplexity: 'Low', privilegesRequired: 'None', userInteraction: 'None', scope: 'Unchanged', exploitAvailable: true, exploitMaturity: 'Weaponized', affectedAssets: ['workstation-dev-01', 'workstation-dev-02'], attackPaths: ['ap-004'], mitigation: 'Upgrade Confluence to 8.5.3+', riskImpact: 'high' },
  { id: 'vuln-006', cveId: 'CVE-2023-24489', title: 'AWS S3 Public Access Configuration Bypass', severity: 'high' as const, cvssScore: 8.1, attackComplexity: 'Low', privilegesRequired: 'None', userInteraction: 'None', scope: 'Unchanged', exploitAvailable: true, exploitMaturity: 'Functional', affectedAssets: ['s3-bucket'], attackPaths: ['ap-002', 'ap-004'], mitigation: 'Review S3 bucket policies and block public access', riskImpact: 'high' },
  { id: 'vuln-007', cveId: 'CVE-2023-28836', title: 'Redis Unauthenticated Access RCE', severity: 'high' as const, cvssScore: 7.5, attackComplexity: 'Low', privilegesRequired: 'None', userInteraction: 'None', scope: 'Unchanged', exploitAvailable: true, exploitMaturity: 'Weaponized', affectedAssets: ['redis-cache'], attackPaths: ['ap-005'], mitigation: 'Enable Redis AUTH and bind to localhost', riskImpact: 'high' },
  { id: 'vuln-008', cveId: 'CVE-2023-21748', title: 'Windows ADFSVictoria Elevation of Privilege', severity: 'high' as const, cvssScore: 7.8, attackComplexity: 'Low', privilegesRequired: 'None', userInteraction: 'None', scope: 'Unchanged', exploitAvailable: true, exploitMaturity: 'Functional', affectedAssets: ['app-server-01', 'app-server-02'], attackPaths: ['ap-001', 'ap-005'], mitigation: 'Install January 2023 security updates', riskImpact: 'medium' },
  { id: 'vuln-009', cveId: 'CVE-2020-17022', title: 'Windows CryptoAPI Spoofing Vulnerability', severity: 'high' as const, cvssScore: 7.0, attackComplexity: 'High', privilegesRequired: 'None', userInteraction: 'Required', scope: 'Changed', exploitAvailable: true, exploitMaturity: 'Weaponized', affectedAssets: ['dc-01', 'dc-02'], attackPaths: ['ap-003'], mitigation: 'Install December 2020 security updates', riskImpact: 'medium' },
  { id: 'vuln-010', cveId: 'CVE-2023-26258', title: 'AWS Lambda Runtime Command Injection', severity: 'critical' as const, cvssScore: 9.3, attackComplexity: 'Low', privilegesRequired: 'Low', userInteraction: 'None', scope: 'Unchanged', exploitAvailable: true, exploitMaturity: 'Proof of Concept', affectedAssets: ['lambda-function'], attackPaths: ['ap-004'], mitigation: 'Sanitize environment variables and use Lambda layers', riskImpact: 'high' }
];

const generateExploitChains = (): ExploitChain[] => [
  {
    id: 'chain-001',
    name: 'Complete Domain Takeover Chain',
    steps: [
      { order: 1, targetId: 'web-server-01', technique: 'T1190', cveId: 'CVE-2023-27969', description: 'Exploit Nginx RCE for initial access', successRate: 0.90, timeEstimate: '15 min' },
      { order: 2, targetId: 'app-server-01', technique: 'T1021', description: 'Lateral move via compromised credentials', successRate: 0.75, timeEstimate: '30 min' },
      { order: 3, targetId: 'dc-01', technique: 'T1558', cveId: 'CVE-2023-34437', description: 'Kerberoast service accounts', successRate: 0.80, timeEstimate: '2 hours' },
      { order: 4, targetId: 'admin-user', technique: 'T1098', description: 'Create persistence via DCSync', successRate: 0.95, timeEstimate: '1 hour' }
    ],
    totalRiskScore: 94,
    feasible: true,
    feasibilityScore: 0.86,
    prerequisites: ['Network access to port 443', 'Valid domain user credentials for kerberoasting']
  },
  {
    id: 'chain-002',
    name: 'Data Exfiltration Chain',
    steps: [
      { order: 1, targetId: 'web-server-01', technique: 'T1190', cveId: 'CVE-2023-27969', description: 'Initial access via web shell', successRate: 0.90, timeEstimate: '15 min' },
      { order: 2, targetId: 'api-gateway', technique: 'T1550', description: 'Steal JWT tokens from memory', successRate: 0.65, timeEstimate: '45 min' },
      { order: 3, targetId: 'db-primary', technique: 'T1199', cveId: 'CVE-2022-21724', description: 'SQL injection to dump tables', successRate: 0.85, timeEstimate: '30 min' },
      { order: 4, targetId: 's3-bucket', technique: 'T1537', description: 'Exfiltrate data to misconfigured bucket', successRate: 0.92, timeEstimate: '20 min' }
    ],
    totalRiskScore: 91,
    feasible: true,
    feasibilityScore: 0.81,
    prerequisites: ['Ability to execute SQL queries', 'Write access to S3 bucket']
  },
  {
    id: 'chain-003',
    name: 'Cloud Account Compromise Chain',
    steps: [
      { order: 1, targetId: 'workstation-dev-01', technique: 'T1566', description: 'Phishing email with malicious attachment', successRate: 0.40, timeEstimate: 'Variable' },
      { order: 2, targetId: 'dev-user', technique: 'T1552', description: 'Harvest AWS keys from ~/.aws/', successRate: 0.70, timeEstimate: '10 min' },
      { order: 3, targetId: 'aws-account', technique: 'T1548', description: 'Assume IAM role with elevated permissions', successRate: 0.85, timeEstimate: '5 min' },
      { order: 4, targetId: 's3-bucket', technique: 'T1530', description: 'Access sensitive data in S3', successRate: 0.95, timeEstimate: 'Immediate' }
    ],
    totalRiskScore: 86,
    feasible: true,
    feasibilityScore: 0.62,
    prerequisites: ['User clicks phishing link', 'AWS CLI installed with configured credentials']
  }
];

const generateRemediationSteps = (): RemediationStep[] => [
  { id: 'rem-001', priority: 1, title: 'Patch Critical Web Server Vulnerabilities', description: 'Apply security patches for CVE-2023-27969 and other critical vulnerabilities on web server farm', affectedAssets: ['web-server-01', 'web-server-02'], riskReduction: 25, effort: 'low', cost: 'low', deadline: '2024-01-25', status: 'pending', relatedCVEs: ['CVE-2023-27969', 'CVE-2023-28432'] },
  { id: 'rem-002', priority: 2, title: 'Enable Redis Authentication', description: 'Configure requirepass and bind Redis to localhost only to prevent unauthorized access', affectedAssets: ['redis-cache'], riskReduction: 15, effort: 'low', cost: 'low', deadline: '2024-01-22', status: 'pending', relatedCVEs: ['CVE-2023-28836'] },
  { id: 'rem-003', priority: 3, title: 'Implement Network Segmentation', description: 'Isolate DMZ from internal network using strict firewall rules and micro-segmentation', affectedAssets: ['dmz-firewall', 'load-balancer', 'web-server-01', 'web-server-02'], riskReduction: 20, effort: 'high', cost: 'medium', deadline: '2024-02-15', status: 'pending', relatedCVEs: [] },
  { id: 'rem-004', priority: 4, title: 'Rotate Service Account Passwords', description: 'Reset passwords for all service accounts older than 90 days, especially SQL service account', affectedAssets: ['svc-account', 'db-primary'], riskReduction: 18, effort: 'medium', cost: 'low', deadline: '2024-01-28', status: 'pending', relatedCVEs: ['CVE-2020-17022'] },
  { id: 'rem-005', priority: 5, title: 'Secure S3 Bucket Configurations', description: 'Block public access, enable encryption, and implement bucket policies for least privilege', affectedAssets: ['s3-bucket', 'aws-account'], riskReduction: 22, effort: 'low', cost: 'low', deadline: '2024-01-23', status: 'pending', relatedCVEs: ['CVE-2023-24489'] },
  { id: 'rem-006', priority: 6, title: 'Enable MFA for All Privileged Accounts', description: 'Require multi-factor authentication for domain admins, service accounts, and cloud root accounts', affectedAssets: ['admin-user', 'svc-account', 'dev-user', 'aws-account'], riskReduction: 30, effort: 'medium', cost: 'low', deadline: '2024-02-01', status: 'pending', relatedCVEs: [] },
  { id: 'rem-007', priority: 7, title: 'Deploy Endpoint Detection and Response', description: 'Install EDR agents on all workstations and servers for real-time threat detection', affectedAssets: ['workstation-dev-01', 'workstation-dev-02', 'workstation-hr-01', 'workstation-finance-01', 'app-server-01', 'app-server-02'], riskReduction: 28, effort: 'medium', cost: 'high', deadline: '2024-03-01', status: 'pending', relatedCVEs: [] },
  { id: 'rem-008', priority: 8, title: 'Implement Secrets Management', description: 'Deploy HashiCorp Vault or AWS Secrets Manager to eliminate hardcoded credentials', affectedAssets: ['workstation-dev-01', 'workstation-dev-02', 'app-server-01', 'app-server-02', 'lambda-function'], riskReduction: 20, effort: 'high', cost: 'medium', deadline: '2024-03-15', status: 'pending', relatedCVEs: ['CVE-2023-22529'] },
  { id: 'rem-009', priority: 9, title: 'Patch Domain Controllers', description: 'Apply latest security updates including November 2023 patches for Kerberos bypass', affectedAssets: ['dc-01', 'dc-02'], riskReduction: 15, effort: 'low', cost: 'low', deadline: '2024-01-21', status: 'in_progress', relatedCVEs: ['CVE-2023-34437', 'CVE-2022-26923'] },
  { id: 'rem-010', priority: 10, title: 'Disable SMBv1 and Enable Signing', description: 'Disable legacy SMBv1 protocol and enforce SMB signing to prevent relay attacks', affectedAssets: ['workstation-dev-01', 'workstation-dev-02', 'app-server-01', 'app-server-02'], riskReduction: 12, effort: 'low', cost: 'low', deadline: '2024-01-30', status: 'pending', relatedCVEs: ['CVE-2023-21748'] }
];

const generateScenarios = (): Scenario[] => [
  { id: 'scen-001', name: 'External Penetration Test Simulation', description: 'Simulate external attacker attempting to breach perimeter defenses and gain internal access', category: 'Red Team', difficulty: 'hard', estimatedTime: '2 weeks', steps: ['Reconnaissance', 'Initial Access', 'Lateral Movement', 'Privilege Escalation', 'Exfiltration'], prerequisites: ['External IP range', 'Rules of engagement'], mitreCoverage: ['TA0043', 'TA0001', 'TA0002', 'TA0003', 'TA0004', 'TA0010'] },
  { id: 'scen-002', name: 'Insider Threat Simulation', description: 'Simulate malicious insider with legitimate access attempting data theft', category: 'Insider Threat', difficulty: 'medium', estimatedTime: '1 week', steps: ['Asset Discovery', 'Data Location', 'Access Evaluation', 'Exfiltration Method', 'Covering Tracks'], prerequisites: ['Employee role selection', 'Access level definition'], mitreCoverage: ['TA0005', 'TA0009', 'TA0010'] },
  { id: 'scen-003', name: 'Ransomware Attack Simulation', description: 'Simulate ransomware propagation across the network to test detection and response capabilities', category: 'Malware', difficulty: 'expert', estimatedTime: '3 days', steps: ['Initial Infection', 'Lateral Propagation', 'Encryption Simulation', 'Recovery Testing'], prerequisites: ['Isolated test environment', 'Backup verification plan'], mitreCoverage: ['TA0002', 'TA0003', 'TA0040', 'TA0005'] },
  { id: 'scen-004', name: 'Supply Chain Attack Simulation', description: 'Test resilience against supply chain compromises including dependency confusion and poisoned builds', category: 'Supply Chain', difficulty: 'expert', estimatedTime: '2 weeks', steps: ['Dependency Analysis', 'Build Pipeline Review', 'Artifact Integrity Check', 'Deployment Validation'], prerequisites: ['CI/CD access', 'SBOM availability'], mitreCoverage: ['TA0001', 'TA0005', 'TA0006'] },
  { id: 'scen-005', name: 'Cloud Environment Breach', description: 'Simulate attack targeting cloud infrastructure including IAM compromise and data exposure', category: 'Cloud Security', difficulty: 'hard', estimatedTime: '1 week', steps: ['Cloud Reconnaissance', 'Identity Compromise', 'Resource Enumeration', 'Data Access', 'Exfiltration'], prerequisites: ['AWS/GCP/Azure credentials', 'Cloud account scope'], mitreCoverage: ['TA0001', 'TA0003', 'TA0009', 'TA0010'] },
  { id: 'scen-006', name: 'Phishing Campaign Simulation', description: 'Test employee awareness with realistic phishing scenarios targeting credential harvesting', category: 'Social Engineering', difficulty: 'easy', estimatedTime: '3 days', steps: ['Target Selection', 'Template Creation', 'Campaign Launch', 'Response Tracking', 'Training Assignment'], prerequisites: ['HR approval', 'Email gateway access'], mitreCoverage: ['TA0001', 'TA0006'] },
  { id: 'scen-007', name: 'Active Directory Domination', description: 'Comprehensive AD security assessment simulating various attack techniques against identity infrastructure', category: 'Identity', difficulty: 'hard', estimatedTime: '1 week', steps: ['Enumeration', 'Credential Harvesting', 'Kerberos Attacks', 'Trust Abuse', 'DC Sync'], prerequisites: ['Domain join credentials', 'Internal network access'], mitreCoverage: ['TA0003', 'TA0004', 'TA0006', 'TA0007'] },
  { id: 'scen-008', name: 'Zero-Day Exploitation Test', description: 'Assess detection capabilities against unknown exploits using novel techniques', category: 'Advanced Threat', difficulty: 'expert', estimatedTime: '2 weeks', steps: ['Technique Selection', 'Payload Development', 'Evasion Testing', 'Execution', 'Detection Analysis'], prerequisites: ['Advanced operator skills', 'Isolated lab environment'], mitreCoverage: ['TA0002', 'TA0003', 'TA0005'] }
];

// ============================================================================
// IN-MEMORY DATA STORE
// ============================================================================

let nodes: GraphNode[] = generateNodes();
let edges: GraphEdge[] = generateEdges();
let attackPaths: AttackPath[] = generateAttackPaths();
let assets: Asset[] = generateAssets();
let vulnerabilities = generateVulnerabilities();
let exploitChains: ExploitChain[] = generateExploitChains();
let remediationSteps: RemediationStep[] = generateRemediationSteps();
let scenarios: Scenario[] = generateScenarios();
let simulations: SimulationResult[] = [];

// ============================================================================
// SERVER SETUP
// ============================================================================

const server = Bun.serve({
  port: 3197,
  async fetch(req: Request): Promise<Response> {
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
      // ========================================
      // ROOT ENDPOINT - Service Info
      // ========================================
      if (path === '/' && method === 'GET') {
        return Response.json({
          service: 'Attack Path Analysis & Breach Simulation Engine',
          version: '1.0.0',
          description: 'Comprehensive attack path analysis platform for identifying critical exposure paths, simulating breaches, and prioritizing remediation',
          endpoints: 25,
          features: [
            'Interactive attack graph visualization',
            'Attack path discovery and simulation',
            'Asset-vulnerability correlation',
            'Critical path identification',
            'Exploit chain building and validation',
            'Risk scoring and quantification',
            'Remediation prioritization',
            'Pre-built attack scenarios',
            'BAS reporting'
          ],
          documentation: '/api/docs',
          port: 3197
        }, { headers: corsHeaders });
      }

      // ========================================
      // HEALTH CHECK
      // ========================================
      if (path === '/api/health') {
        return Response.json({
          status: 'healthy',
          timestamp: new Date().toISOString(),
          uptime: process.uptime(),
          metrics: {
            nodes: nodes.length,
            edges: edges.length,
            attackPaths: attackPaths.length,
            assets: assets.length,
            vulnerabilities: vulnerabilities.length
          }
        }, { headers: corsHeaders });
      }

      // ========================================
      // ATTACK PATHS
      // ========================================
      
      // GET /api/attacks - List all attack paths
      if (path === '/api/attacks' && method === 'GET') {
        const { searchParams } = url;
        const status = searchParams.get('status');
        const category = searchParams.get('category');
        let filtered = [...attackPaths];
        
        if (status) {
          filtered = filtered.filter(p => p.status === status);
        }
        if (category) {
          filtered = filtered.filter(p => p.category === category);
        }
        
        return Response.json({
          total: filtered.length,
          paths: filtered.sort((a, b) => b.riskScore - a.riskScore)
        }, { headers: corsHeaders });
      }

      // POST /api/attacks/simulate - Run attack simulation
      if (path === '/api/attacks/simulate' && method === 'POST') {
        const body = await req.json() as Partial<SimulationResult>;
        const simulationId = `sim-${Date.now()}`;
        
        const simulation: SimulationResult = {
          id: simulationId,
          scenario: body.scenario || 'Custom Simulation',
          startTime: new Date().toISOString(),
          endTime: new Date(Date.now() + 3600000).toISOString(), // +1 hour simulated
          status: 'completed',
          pathsExplored: Math.floor(Math.random() * 20) + 10,
          successfulPaths: attackPaths.filter(p => p.status === 'active').slice(0, Math.floor(Math.random() * 3) + 2),
          compromisedAssets: [nodes[Math.floor(Math.random() * nodes.length)].id],
          dataExfiltrated: Math.random() > 0.5,
          dwellTime: `${Math.floor(Math.random() * 30) + 1} days`,
          detectionLikelihood: Math.round((Math.random() * 0.5 + 0.3) * 100),
          recommendations: [
            'Implement network segmentation between tiers',
            'Enable enhanced logging on critical systems',
            'Deploy behavioral analytics for anomaly detection',
            'Conduct regular red team exercises',
            'Update incident response playbooks'
          ]
        };
        
        simulations.push(simulation);
        
        return Response.json({
          message: 'Simulation completed successfully',
          simulation,
          summary: {
            totalPathsExplored: simulation.pathsExplored,
            criticalPathsFound: simulation.successfulPaths.filter(p => p.riskScore >= 85).length,
            assetsAtRisk: simulation.compromisedAssets.length,
            exfiltrationRisk: simulation.dataExfiltrated ? 'HIGH' : 'MEDIUM'
          }
        }, { headers: corsHeaders });
      }

      // GET /api/attacks/:id - Get specific attack path
      if (path.match(/^\/api\/attacks\//) && method === 'GET') {
        const id = path.split('/')[3];
        const pathData = attackPaths.find(p => p.id === id);
        
        if (!pathData) {
          return Response.json({ error: 'Attack path not found' }, { status: 404, headers: corsHeaders });
        }
        
        const pathNodes = nodes.filter(n => pathData.nodes.includes(n.id));
        const pathEdges = edges.filter(e => pathData.edges.includes(e.id));
        const pathVulns = vulnerabilities.filter(v => 
          pathEdges.some(e => e.cveIds?.includes(v.cveId))
        );
        
        return Response.json({
          ...pathData,
          nodes: pathNodes,
          edges: pathEdges,
          vulnerabilities: pathVulns,
          timeline: generateTimeline(pathData)
        }, { headers: corsHeaders });
      }

      // DELETE /api/attacks/:id - Delete attack path
      if (path.match(/^\/api\/attacks\//) && method === 'DELETE') {
        const id = path.split('/')[3];
        const index = attackPaths.findIndex(p => p.id === id);
        
        if (index === -1) {
          return Response.json({ error: 'Attack path not found' }, { status: 404, headers: corsHeaders });
        }
        
        attackPaths.splice(index, 1);
        return Response.json({ message: 'Attack path deleted successfully', id }, { headers: corsHeaders });
      }

      // ========================================
      // GRAPH OPERATIONS
      // ========================================

      // GET /api/graph/nodes - Get graph nodes
      if (path === '/api/graph/nodes' && method === 'GET') {
        const { searchParams } = url;
        const type = searchParams.get('type');
        const criticality = searchParams.get('criticality');
        
        let filtered = [...nodes];
        if (type) {
          filtered = filtered.filter(n => n.type === type);
        }
        if (criticality) {
          filtered = filtered.filter(n => n.criticality === criticality);
        }
        
        return Response.json({
          total: filtered.length,
          nodes: filtered
        }, { headers: corsHeaders });
      }

      // GET /api/graph/edges - Get graph edges
      if (path === '/api/graph/edges' && method === 'GET') {
        const { searchParams } = url;
        const type = searchParams.get('type');
        
        let filtered = [...edges];
        if (type) {
          filtered = filtered.filter(e => e.type === type);
        }
        
        return Response.json({
          total: filtered.length,
          edges: filtered
        }, { headers: corsHeaders });
      }

      // GET /api/graph/full - Get complete attack graph
      if (path === '/api/graph/full' && method === 'GET') {
        return Response.json({
          metadata: {
            totalNodes: nodes.length,
            totalEdges: edges.length,
            generatedAt: new Date().toISOString()
          },
          nodes,
          edges,
          statistics: {
            byType: Object.entries(nodes.reduce((acc, n) => {
              acc[n.type] = (acc[n.type] || 0) + 1;
              return acc;
            }, {} as Record<string, number>)),
            byCriticality: Object.entries(nodes.reduce((acc, n) => {
              acc[n.criticality] = (acc[n.criticality] || 0) + 1;
              return acc;
            }, {} as Record<string, number>)),
            edgeTypes: Object.entries(edges.reduce((acc, e) => {
              acc[e.type] = (acc[e.type] || 0) + 1;
              return acc;
            }, {} as Record<string, number>)),
            avgRiskScore: Math.round(nodes.reduce((sum, n) => sum + n.riskScore, 0) / nodes.length)
          }
        }, { headers: corsHeaders });
      }

      // POST /api/graph/query - Query graph
      if (path === '/api/graph/query' && method === 'POST') {
        const body = await req.json() as {
          sourceId?: string;
          targetId?: string;
          maxDepth?: number;
          nodeType?: string;
          edgeType?: string;
          minRiskScore?: number;
          includeVulnerable?: boolean;
        };
        
        const maxDepth = body.maxDepth || 3;
        let resultNodes = [...nodes];
        let resultEdges = [...edges];
        
        // Filter by source/target
        if (body.sourceId) {
          const reachable = findReachableNodes(body.sourceId, maxDepth, edges);
          resultNodes = resultNodes.filter(n => reachable.includes(n.id));
          resultEdges = resultEdges.filter(e => reachable.includes(e.source) && reachable.includes(e.target));
        }
        
        if (body.targetId) {
          const reverseReachable = findReachableNodesReverse(body.targetId, maxDepth, edges);
          resultNodes = resultNodes.filter(n => reverseReachable.includes(n.id));
          resultEdges = resultEdges.filter(e => reverseReachable.includes(e.source) && reverseReachable.includes(e.target));
        }
        
        // Filter by types
        if (body.nodeType) {
          resultNodes = resultNodes.filter(n => n.type === body.nodeType);
        }
        if (body.edgeType) {
          resultEdges = resultEdges.filter(e => e.type === body.edgeType);
        }
        
        // Filter by risk score
        if (body.minRiskScore) {
          resultNodes = resultNodes.filter(n => n.riskScore >= body.minRiskScore!);
        }
        
        // Filter vulnerable nodes
        if (body.includeVulnerable) {
          resultNodes = resultNodes.filter(n => n.vulnerabilities > 0 || n.exposed);
        }
        
        // Find paths between nodes
        const paths = findPaths(resultNodes.map(n => n.id), resultEdges, body.sourceId, body.targetId, maxDepth);
        
        return Response.json({
          query: body,
          results: {
            nodes: resultNodes,
            edges: resultEdges,
            paths: paths.slice(0, 10), // Limit to top 10 paths
            statistics: {
              matchingNodes: resultNodes.length,
              matchingEdges: resultEdges.length,
              pathsFound: paths.length
            }
          }
        }, { headers: corsHeaders });
      }

      // ========================================
      // ASSET MANAGEMENT
      // ========================================

      // GET /api/assets - Get all assets
      if (path === '/api/assets' && method === 'GET') {
        const { searchParams } = url;
        const type = searchParams.get('type');
        const criticality = searchParams.get('criticality');
        
        let filtered = [...assets];
        if (type) {
          filtered = filtered.filter(a => a.type === type);
        }
        if (criticality) {
          filtered = filtered.filter(a => a.criticality === criticality);
        }
        
        return Response.json({
          total: filtered.length,
          assets: filtered,
          summary: {
            totalRiskScore: Math.round(filtered.reduce((sum, a) => sum + a.riskScore, 0) / filtered.length),
            totalVulnerabilities: filtered.reduce((sum, a) => sum + a.vulnerabilities.length, 0),
            criticalCount: filtered.filter(a => a.criticality === 'critical').length
          }
        }, { headers: corsHeaders });
      }

      // POST /api/assets/add - Add new asset
      if (path === '/api/assets/add' && method === 'POST') {
        const body = await req.json() as Partial<Asset>;
        const newAsset: Asset = {
          id: `asset-${Date.now()}`,
          name: body.name || 'New Asset',
          type: body.type || 'Unknown',
          ip: body.ip,
          hostname: body.hostname,
          os: body.os,
          criticality: body.criticality || 'medium',
          owner: body.owner || 'Unassigned',
          department: body.department || 'Unknown',
          riskScore: body.riskScore || 50,
          lastScanned: new Date().toISOString(),
          vulnerabilities: body.vulnerabilities || [],
          tags: body.tags || []
        };
        
        assets.push(newAsset);
        
        // Also add to graph nodes
        const newNode: GraphNode = {
          id: newAsset.id,
          name: newAsset.name,
          type: mapAssetTypeToNodeType(newAsset.type),
          criticality: newAsset.criticality,
          riskScore: newAsset.riskScore,
          vulnerabilities: newAsset.vulnerabilities.length,
          exposed: false,
          metadata: { ip: newAsset.ip || '', hostname: newAsset.hostname || '', os: newAsset.os || '' }
        };
        nodes.push(newNode);
        
        return Response.json({
          message: 'Asset added successfully',
          asset: newAsset
        }, { status: 201, headers: corsHeaders });
      }

      // GET /api/assets/:id - Get asset details
      if (path.match(/^\/api\/assets\//) && method === 'GET') {
        const id = path.split('/')[3];
        const asset = assets.find(a => a.id === id);
        
        if (!asset) {
          return Response.json({ error: 'Asset not found' }, { status: 404, headers: corsHeaders });
        }
        
        const connectedEdges = edges.filter(e => e.source === id || e.target === id);
        const relatedPaths = attackPaths.filter(p => p.nodes.includes(id));
        
        return Response.json({
          ...asset,
          connections: connectedEdges.map(e => ({
            ...e,
            connectedTo: e.source === id ? e.target : e.source,
            direction: e.source === id ? 'outbound' : 'inbound'
          })),
          attackPaths: relatedPaths,
          recommendations: generateAssetRecommendations(asset)
        }, { headers: corsHeaders });
      }

      // PUT /api/assets/:id - Update asset
      if (path.match(/^\/api\/assets\//) && method === 'PUT') {
        const id = path.split('/')[3];
        const index = assets.findIndex(a => a.id === id);
        
        if (index === -1) {
          return Response.json({ error: 'Asset not found' }, { status: 404, headers: corsHeaders });
        }
        
        const body = await req.json() as Partial<Asset>;
        assets[index] = { ...assets[index], ...body, updatedAt: new Date().toISOString() };
        
        // Update corresponding node
        const nodeIndex = nodes.findIndex(n => n.id === id);
        if (nodeIndex !== -1) {
          nodes[nodeIndex].riskScore = assets[index].riskScore;
          nodes[nodeIndex].criticality = assets[index].criticality;
          nodes[nodeIndex].vulnerabilities = assets[index].vulnerabilities.length;
        }
        
        return Response.json({
          message: 'Asset updated successfully',
          asset: assets[index]
        }, { headers: corsHeaders });
      }

      // ========================================
      // VULNERABILITIES
      // ========================================

      // GET /api/vulnerabilities - Get all vulnerabilities
      if (path === '/api/vulnerabilities' && method === 'GET') {
        const { searchParams } = url;
        const severity = searchParams.get('severity');
        const exploitAvailable = searchParams.get('exploitAvailable');
        
        let filtered = [...vulnerabilities];
        if (severity) {
          filtered = filtered.filter(v => v.severity === severity);
        }
        if (exploitAvailable !== null) {
          filtered = filtered.filter(v => v.exploitAvailable === (exploitAvailable === 'true'));
        }
        
        return Response.json({
          total: filtered.length,
          vulnerabilities: filtered,
          summary: {
            critical: filtered.filter(v => v.severity === 'critical').length,
            high: filtered.filter(v => v.severity === 'high').length,
            medium: filtered.filter(v => v.severity === 'medium').length,
            low: filtered.filter(v => v.severity === 'low').length,
            avgCvss: Math.round(filtered.reduce((sum, v) => sum + v.cvssScore, 0) / filtered.length * 10) / 10
          }
        }, { headers: corsHeaders });
      }

      // POST /api/vulnerabilities/assess - Assess vulnerability impact
      if (path === '/api/vulnerabilities/assess' && method === 'POST') {
        const body = await req.json() as { cveId: string; assetId?: string };
        
        const vuln = vulnerabilities.find(v => v.cveId === body.cveId);
        if (!vuln) {
          return Response.json({ error: 'Vulnerability not found' }, { status: 404, headers: corsHeaders });
        }
        
        const affectedPaths = attackPaths.filter(p => 
          vuln.attackPaths?.includes(p.id)
        );
        
        const affectedEdges = edges.filter(e =>
          e.cveIds?.includes(body.cveId)
        );
        
        const assessment = {
          vulnerability: vuln,
          impactedAssets: vuln.affectedAssets.map(id => nodes.find(n => n.id === id)).filter(Boolean),
          attackPathsAffected: affectedPaths,
          edgesExploitable: affectedEdges,
          riskAmplification: calculateRiskAmplification(vuln),
          recommendedActions: [
            `Patch ${vuln.cveId} within ${vuln.severity === 'critical' ? '24 hours' : vuln.severity === 'high' ? '72 hours' : '2 weeks'}`,
            ...affectedPaths.map(p => `Monitor attack path: ${p.name}`),
            `Implement compensating controls: ${getCompensatingControl(vuln.severity)}`
          ],
          businessImpact: calculateBusinessImpact(vuln, affectedPaths)
        };
        
        return Response.json(assessment, { headers: corsHeaders });
      }

      // ========================================
      // CRITICAL PATHS
      // ========================================

      // GET /api/critical-paths - Get critical attack paths
      if (path === '/api/critical-paths' && method === 'GET') {
        const criticalPaths = attackPaths
          .filter(p => p.riskScore >= 75)
          .sort((a, b) => b.riskScore - a.riskScore);
        
        return Response.json({
          total: criticalPaths.length,
          criticalPaths: criticalPaths.map(p => ({
            ...p,
            keyFindings: analyzePathCriticality(p),
            chokePoints: identifyChokePoints(p)
          }))
        }, { headers: corsHeaders });
      }

      // ========================================
      // EXPLOIT CHAINS
      // ========================================

      // GET /api/chains/exploit - Get exploit chains
      if (path === '/api/chains/exploit' && method === 'GET') {
        return Response.json({
          total: exploitChains.length,
          chains: exploitChains
        }, { headers: corsHeaders });
      }

      // POST /api/chains/validate - Validate exploit chain
      if (path === '/api/chains/validate' && method === 'POST') {
        const body = await req.json() as { steps: Partial<ExploitStep>[] };
        
        if (!body.steps || body.steps.length < 2) {
          return Response.json({ error: 'Chain must have at least 2 steps' }, { status: 400, headers: corsHeaders });
        }
        
        const validationResults = body.steps.map((step, index) => {
          const targetNode = nodes.find(n => n.id === step.targetId);
          const relevantEdge = edges.find(e => 
            index > 0 && ((e.source === body.steps![index - 1].targetId && e.target === step.targetId) ||
                         (e.target === body.steps![index - 1].targetId && e.source === step.targetId))
          );
          
          return {
            step: index + 1,
            valid: !!targetNode,
            targetExists: !!targetNode,
            pathExists: !!relevantEdge || index === 0,
            targetInfo: targetNode ? { name: targetNode.name, riskScore: targetNode.riskScore } : null,
            edgeInfo: relevantEdge ? { type: relevantEdge.type, exploitability: relevantEdge.exploitability } : null,
            issues: []
          };
        });
        
        const overallFeasibility = validationResults.reduce((acc, r) => acc * (r.valid && r.pathExists ? 0.9 : 0.5), 1);
        const chainRiskScore = Math.round(body.steps.reduce((acc, step) => {
          const target = nodes.find(n => n.id === step.targetId);
          return acc + (target?.riskScore || 50);
        }, 0) / body.steps.length);
        
        return Response.json({
          valid: validationResults.every(r => r.valid && r.pathExists),
          feasibility: Math.round(overallFeasibility * 100),
          estimatedRiskScore: chainRiskScore,
          steps: validationResults,
          recommendations: generateChainRecommendations(validationResults)
        }, { headers: corsHeaders });
      }

      // ========================================
      // RISK SCORING
      // ========================================

      // GET /api/risk/score - Get overall risk score
      if (path === '/api/risk/score' && method === 'GET') {
        const riskScore: RiskScore = {
          overall: calculateOverallRisk(),
          criticalPaths: Math.round(attackPaths.filter(p => p.status === 'active').reduce((sum, p) => sum + p.riskScore, 0) / attackPaths.filter(p => p.status === 'active').length),
          assetExposure: Math.round(nodes.filter(n => n.exposed).reduce((sum, n) => sum + n.riskScore, 0) / nodes.filter(n => n.exposed).length || 0),
          vulnerabilityDensity: Math.round(vulnerabilities.reduce((sum, v) => sum + v.cvssScore, 0) / vulnerabilities.length * 10) / 10,
          lateralMovementRisk: Math.round(edges.filter(e => e.type === 'lateral').reduce((sum, e) => sum + e.exploitability * 100, 0) / edges.filter(e => e.type === 'lateral').length || 0),
          privilegeEscalationRisk: Math.round(edges.filter(e => e.type === 'privilege').reduce((sum, e) => sum + e.exploitability * 100, 0) / edges.filter(e => e.type === 'privilege').length || 0),
          exfiltrationRisk: Math.round(edges.filter(e => e.type === 'exfiltration').reduce((sum, e) => sum + e.exploitability * 100, 0) / edges.filter(e => e.type === 'exfiltration').length || 0),
          trend: Math.random() > 0.6 ? 'degrading' : Math.random() > 0.3 ? 'stable' : 'improving',
          trendValue: Math.round((Math.random() - 0.3) * 10)
        };
        
        return Response.json({
          score: riskScore,
          breakdown: {
            riskDistribution: {
              critical: attackPaths.filter(p => p.riskScore >= 90).length,
              high: attackPaths.filter(p => p.riskScore >= 75 && p.riskScore < 90).length,
              medium: attackPaths.filter(p => p.riskScore >= 50 && p.riskScore < 75).length,
              low: attackPaths.filter(p => p.riskScore < 50).length
            },
            topRisks: attackPaths.sort((a, b) => b.riskScore - a.riskScore).slice(0, 5).map(p => ({
              id: p.id,
              name: p.name,
              score: p.riskScore
            })),
            metrics: {
              meanTimeToCompromise: `${Math.floor(Math.random() * 20) + 4} hours`,
              blastRadius: `${Math.floor(Math.random() * 60) + 20}%`,
              detectionConfidence: `${Math.floor(Math.random() * 30) + 50}%`
            }
          }
        }, { headers: corsHeaders });
      }

      // ========================================
      // REMEDIATION
      // ========================================

      // GET /api/remediation/steps - Get remediation steps
      if (path === '/api/remediation/steps' && method === 'GET') {
        const { searchParams } = url;
        const status = searchParams.get('status');
        const priority = searchParams.get('priority');
        
        let filtered = [...remediationSteps];
        if (status) {
          filtered = filtered.filter(r => r.status === status);
        }
        if (priority) {
          const prioNum = parseInt(priority);
          filtered = filtered.filter(r => r.priority <= prioNum);
        }
        
        return Response.json({
          total: filtered.length,
          steps: filtered.sort((a, b) => a.priority - b.priority),
          summary: {
            totalRiskReductionPossible: filtered.reduce((sum, r) => sum + r.riskReduction, 0),
            estimatedEffort: {
              low: filtered.filter(r => r.effort === 'low').length,
              medium: filtered.filter(r => r.effort === 'medium').length,
              high: filtered.filter(r => r.effort === 'high').length
            }
          }
        }, { headers: corsHeaders });
      }

      // POST /api/remediation/prioritize - Prioritize fixes
      if (path === '/api/remediation/prioritize' && method === 'POST') {
        const body = await req.json() as {
          budget?: number;
          timeframe?: string;
          resources?: string[];
          focusArea?: string;
        };
        
        let prioritized = [...remediationSteps];
        
        // Apply custom prioritization logic
        if (body.focusArea) {
          const focusLower = body.focusArea.toLowerCase();
          prioritized = prioritized.sort((a, b) => {
            const aMatch = a.title.toLowerCase().includes(focusLower) || a.description.toLowerCase().includes(focusLower) ? 10 : 0;
            const bMatch = b.title.toLowerCase().includes(focusLower) || b.description.toLowerCase().includes(focusLower) ? 10 : 0;
            return bMatch - aMatch || a.priority - b.priority;
          });
        }
        
        if (body.budget) {
          // Filter by cost-effectiveness
          const costOrder = { low: 0, medium: 1, high: 2 };
          prioritized = prioritized.sort((a, b) => 
            costOrder[a.cost] - costOrder[b.cost] || a.riskReduction - b.riskReduction
          );
        }
        
        // Generate prioritization report
        const quickWins = prioritized.filter(r => r.effort === 'low' && r.riskReduction >= 15);
        const strategicItems = prioritized.filter(r => r.effort === 'high' && r.riskReduction >= 20);
        
        return Response.json({
          prioritizationCriteria: body,
          quickWins: quickWins.slice(0, 5),
          strategicItems: strategicItems.slice(0, 3),
          fullPlan: prioritized,
          projectedRiskReduction: {
            immediate: quickWins.reduce((sum, r) => sum + r.riskReduction, 0),
            thirtyDays: prioritized.slice(0, 5).reduce((sum, r) => sum + r.riskReduction, 0),
            ninetyDays: prioritized.reduce((sum, r) => sum + r.riskReduction, 0)
          },
          resourceRequirements: {
            estimatedHours: prioritized.reduce((sum, r) => {
              const hours = r.effort === 'low' ? 4 : r.effort === 'medium' ? 16 : 40;
              return sum + hours;
            }, 0),
            teamSize: Math.ceil(prioritized.filter(r => r.effort === 'high').length / 3) + 1
          }
        }, { headers: corsHeaders });
      }

      // ========================================
      // REPORTS
      // ========================================

      // GET /api/reports/bas - Get BAS report
      if (path === '/api/reports/bas' && method === 'GET') {
        const { searchParams } = url;
        const period = searchParams.get('period') || '30d';
        
        const basReport = {
          reportId: `bas-${Date.now()}`,
          generatedAt: new Date().toISOString(),
          period,
          executiveSummary: {
            overallPosture: 'MODERATE_RISK',
            riskScore: calculateOverallRisk(),
            findings: {
              critical: vulnerabilities.filter(v => v.severity === 'critical').length,
              high: vulnerabilities.filter(v => v.severity === 'high').length,
              medium: vulnerabilities.filter(v => v.severity === 'medium').length
            },
            attackSurface: {
              exposedAssets: nodes.filter(n => n.exposed).length,
              internetFacingServices: nodes.filter(n => n.exposed && n.type === 'server').length,
              cloudResources: nodes.filter(n => n.type === 'cloud_resource').length
            }
          },
          attackPathAnalysis: {
            totalPathsIdentified: attackPaths.length,
            activeThreatPaths: attackPaths.filter(p => p.status === 'active').length,
            highestRiskPath: attackPaths.sort((a, b) => b.riskScore - a.riskScore)[0],
            averagePathLength: Math.round(attackPaths.reduce((sum, p) => sum + p.nodes.length, 0) / attackPaths.length)
          },
          simulationResults: {
            simulationsRun: simulations.length,
            successfulBreaches: simulations.filter(s => s.successfulPaths.length > 0).length,
            averageDetectionTime: `${Math.floor(Math.random() * 48) + 12} hours`,
            dwellTimeAverage: `${Math.floor(Math.random() * 20) + 5} days`
          },
          coverageAnalysis: {
            mitreTechniquesCovered: ['T1190', 'T1021', 'T1558', 'T1068', 'T1041', 'T1537', 'T1505', 'T1098', 'T1550', 'T1213'],
            techniquesNotCovered: ['T1059', 'T1053', 'T1078', 'T1086', 'T1105'],
            coveragePercentage: 67
          },
          recommendations: [
            'Prioritize patching of critical vulnerabilities (CVSS 9.0+) within 72 hours',
            'Implement network micro-segmentation to limit lateral movement',
            'Deploy enhanced monitoring on domain controllers',
            'Establish 24/7 SOC monitoring for critical assets',
            'Conduct quarterly red team exercises to validate controls'
          ],
          appendix: {
            methodology: 'Automated attack graph analysis combined with breach simulation',
            assumptions: 'Default credentials tested where applicable, public exploits validated',
            limitations: 'Physical access attacks not simulated, social engineering limited scope'
          }
        };
        
        return Response.json(basReport, { headers: corsHeaders });
      }

      // ========================================
      // DASHBOARD
      // ========================================

      // GET /api/dashboard/overview - Dashboard overview data
      if (path === '/api/dashboard/overview' && method === 'GET') {
        return Response.json({
          riskGauge: {
            current: calculateOverallRisk(),
            previous: calculateOverallRisk() - Math.round(Math.random() * 10),
            trend: Math.random() > 0.5 ? 'up' : 'down'
          },
          threatFeed: {
            activeThreats: attackPaths.filter(p => p.status === 'active').length,
            newThisWeek: Math.floor(Math.random() * 5) + 1,
            mitigatedThisMonth: Math.floor(Math.random() * 10) + 5
          },
          assetHealth: {
            total: nodes.length,
            healthy: nodes.filter(n => n.riskScore < 50).length,
            atRisk: nodes.filter(n => n.riskScore >= 50 && n.riskScore < 75).length,
            critical: nodes.filter(n => n.riskScore >= 75).length
          },
          vulnerabilityTrends: {
            critical: vulnerabilities.filter(v => v.severity === 'critical').length,
            high: vulnerabilities.filter(v => v.severity === 'high').length,
            patchedThisMonth: Math.floor(Math.random() * 15) + 5,
            newThisMonth: Math.floor(Math.random() * 8) + 2
          },
          recentActivity: [
            { event: 'New attack path discovered', time: '2 hours ago', severity: 'high' },
            { event: 'Vulnerability scan completed', time: '4 hours ago', severity: 'info' },
            { event: 'Simulation completed', time: '6 hours ago', severity: 'info' },
            { event: 'Critical vulnerability detected', time: '1 day ago', severity: 'critical' },
            { event: 'Remediation task completed', time: '2 days ago', severity: 'success' }
          ],
          topAttackedAssets: nodes
            .sort((a, b) => b.riskScore - a.riskScore)
            .slice(0, 5)
            .map(n => ({ id: n.id, name: n.name, riskScore: n.riskScore, type: n.type }))
        }, { headers: corsHeaders });
      }

      // ========================================
      // SCENARIOS
      // ========================================

      // GET /api/scenarios/prebuilt - Get pre-built scenarios
      if (path === '/api/scenarios/prebuilt' && method === 'GET') {
        const { searchParams } = url;
        const category = searchParams.get('category');
        const difficulty = searchParams.get('difficulty');
        
        let filtered = [...scenarios];
        if (category) {
          filtered = filtered.filter(s => s.category === category);
        }
        if (difficulty) {
          filtered = filtered.filter(s => s.difficulty === difficulty);
        }
        
        return Response.json({
          total: filtered.length,
          scenarios: filtered,
          categories: [...new Set(scenarios.map(s => s.category))],
          difficulties: ['easy', 'medium', 'hard', 'expert']
        }, { headers: corsHeaders });
      }

      // ========================================
      // EXPORT
      // ========================================

      // POST /api/export/graph - Export attack graph
      if (path === '/api/export/graph' && method === 'POST') {
        const body = await req.json() as {
          format?: 'json' | 'graphml' | 'dot' | 'csv';
          includeVulnerabilities?: boolean;
          includeMetrics?: boolean;
        };
        
        const format = body.format || 'json';
        
        let exportData: any;
        
        switch (format) {
          case 'graphml':
            exportData = generateGraphML(body.includeVulnerabilities, body.includeMetrics);
            break;
          case 'dot':
            exportData = generateDotFormat(body.includeVulnerabilities);
            break;
          case 'csv':
            exportData = {
              nodes: nodesToCSV(),
              edges: edgesToCSV()
            };
            break;
          default:
            exportData = {
              exportedAt: new Date().toISOString(),
              format: 'json',
              nodes,
              edges,
              attackPaths,
              ...(body.includeVulnerabilities && { vulnerabilities }),
              ...(body.includeMetrics && {
                metrics: {
                  totalNodes: nodes.length,
                  totalEdges: edges.length,
                  totalPaths: attackPaths.length,
                  avgRiskScore: Math.round(nodes.reduce((sum, n) => sum + n.riskScore, 0) / nodes.length)
                }
              })
            };
        }
        
        return Response.json({
          message: 'Export completed successfully',
          format,
          data: exportData
        }, { headers: corsHeaders });
      }

      // Default 404
      return Response.json({
        error: 'Endpoint not found',
        availableEndpoints: [
          'GET /',
          'GET /api/health',
          'GET /api/attacks',
          'POST /api/attacks/simulate',
          'GET /api/attacks/:id',
          'DELETE /api/attacks/:id',
          'GET /api/graph/nodes',
          'GET /api/graph/edges',
          'GET /api/graph/full',
          'POST /api/graph/query',
          'GET /api/assets',
          'POST /api/assets/add',
          'GET /api/assets/:id',
          'PUT /api/assets/:id',
          'GET /api/vulnerabilities',
          'POST /api/vulnerabilities/assess',
          'GET /api/critical-paths',
          'GET /api/chains/exploit',
          'POST /api/chains/validate',
          'GET /api/risk/score',
          'GET /api/remediation/steps',
          'POST /api/remediation/prioritize',
          'GET /api/reports/bas',
          'GET /api/dashboard/overview',
          'GET /api/scenarios/prebuilt',
          'POST /api/export/graph'
        ]
      }, { status: 404, headers: corsHeaders });

    } catch (error) {
      console.error('Error processing request:', error);
      return Response.json({
        error: 'Internal server error',
        message: error instanceof Error ? error.message : 'Unknown error'
      }, { status: 500, headers: corsHeaders });
    }
  }
});

console.log(`
╔══════════════════════════════════════════════════════════════════╗
║     ATTACK PATH ANALYSIS & BREACH SIMULATION ENGINE             ║
║                                                                 ║
║     Service running on http://localhost:3197                    ║
║     API Endpoints: 25+                                          ║
║                                                                 ║
║     Features:                                                   ║
║     • Interactive Attack Graph Visualization                    ║
║     • Attack Path Discovery & Simulation                        ║
║     • Asset-Vulnerability Correlation                           ║
║     • Critical Path Identification                              ║
║     • Exploit Chain Builder                                     ║
║     • Risk Scoring Engine                                       ║
║     • Remediation Prioritization                                ║
║     • Pre-built Attack Scenarios                                ║
║     • BAS Reporting                                             ║
║                                                                 ║
╚══════════════════════════════════════════════════════════════════╝
`);

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

function findReachableNodes(sourceId: string, maxDepth: number, edgeList: GraphEdge[]): string[] {
  const visited = new Set<string>();
  const queue: Array<{ id: string; depth: number }> = [{ id: sourceId, depth: 0 }];
  
  while (queue.length > 0) {
    const { id, depth } = queue.shift()!;
    if (visited.has(id) || depth > maxDepth) continue;
    
    visited.add(id);
    
    const neighbors = edgeList
      .filter(e => e.source === id)
      .map(e => e.target);
    
    neighbors.forEach(n => {
      if (!visited.has(n)) {
        queue.push({ id: n, depth: depth + 1 });
      }
    });
  }
  
  return Array.from(visited);
}

function findReachableNodesReverse(targetId: string, maxDepth: number, edgeList: GraphEdge[]): string[] {
  const visited = new Set<string>();
  const queue: Array<{ id: string; depth: number }> = [{ id: targetId, depth: 0 }];
  
  while (queue.length > 0) {
    const { id, depth } = queue.shift()!;
    if (visited.has(id) || depth > maxDepth) continue;
    
    visited.add(id);
    
    const neighbors = edgeList
      .filter(e => e.target === id)
      .map(e => e.source);
    
    neighbors.forEach(n => {
      if (!visited.has(n)) {
        queue.push({ id: n, depth: depth + 1 });
      }
    });
  }
  
  return Array.from(visited);
}

function findPaths(nodeIds: string[], edgeList: GraphEdge[], sourceId?: string, targetId?: string, maxDepth?: number): string[][] {
  const paths: string[][] = [];
  
  // Simple BFS-based path finding
  if (sourceId && !targetId) {
    // Find all paths from source
    nodeIds.forEach(target => {
      if (target !== sourceId) {
        const path = bfsPath(sourceId, target, edgeList, maxDepth || 5);
        if (path.length > 0) paths.push(path);
      }
    });
  } else if (sourceId && targetId) {
    const path = bfsPath(sourceId, targetId, edgeList, maxDepth || 5);
    if (path.length > 0) paths.push(path);
  } else {
    // Return some example paths
    attackPaths.forEach(ap => {
      paths.push(ap.nodes);
    });
  }
  
  return paths;
}

function bfsPath(source: string, target: string, edgeList: GraphEdge[], maxDepth: number): string[] {
  const queue: Array<{ path: string[] }> = [{ path: [source] }];
  const visited = new Set<string>([source]);
  
  while (queue.length > 0) {
    const { path } = queue.shift()!;
    const current = path[path.length - 1];
    
    if (current === target) return path;
    if (path.length >= maxDepth) continue;
    
    const neighbors = edgeList
      .filter(e => e.source === current)
      .map(e => e.target)
      .filter(n => !visited.has(n));
    
    neighbors.forEach(next => {
      visited.add(next);
      queue.push({ path: [...path, next] });
    });
  }
  
  return [];
}

function mapAssetTypeToNodeType(assetType: string): GraphNode['type'] {
  const mapping: Record<string, GraphNode['type']> = {
    'Server': 'server',
    'Workstation': 'computer',
    'Database': 'database',
    'Cloud': 'cloud_resource',
    'Network': 'network',
    'Application': 'application',
    'Service': 'service'
  };
  return mapping[assetType] || 'server';
}

function generateTimeline(path: AttackPath): Array<{ step: number; event: string; time: string; technique: string }> {
  const baseTime = new Date(path.createdAt);
  return path.nodes.map((nodeId, idx) => ({
    step: idx + 1,
    event: `Move to ${nodes.find(n => n.id === nodeId)?.name || nodeId}`,
    time: new Date(baseTime.getTime() + idx * 3600000).toISOString(),
    technique: path.mitreTactics[idx % path.mitreTactics.length]
  }));
}

function generateAssetRecommendations(asset: Asset): string[] {
  const recs: string[] = [];
  
  if (asset.riskScore >= 80) {
    recs.push('Immediate attention required - asset is at critical risk level');
  }
  
  if (asset.vulnerabilities.some(v => v.severity === 'critical')) {
    recs.push('Patch critical vulnerabilities within 24 hours');
  }
  
  if (asset.criticality === 'critical' && asset.vulnerabilities.length > 5) {
    recs.push('Consider isolating this asset until vulnerabilities are addressed');
  }
  
  if (!recs.length) {
    recs.push('Continue regular monitoring and maintenance');
  }
  
  return recs;
}

function calculateOverallRisk(): number {
  const pathRisk = attackPaths.reduce((sum, p) => sum + p.riskScore * (p.status === 'active' ? 1 : 0.3), 0) / attackPaths.length;
  const assetRisk = nodes.reduce((sum, n) => sum + n.riskScore, 0) / nodes.length;
  const vulnRisk = vulnerabilities.filter(v => v.exploitAvailable).length * 5;
  
  return Math.round((pathRisk * 0.4 + assetRisk * 0.4 + vulnRisk * 0.2));
}

function calculateRiskAmplification(vuln: typeof vulnerabilities[0]): number {
  const affectedPathCount = vuln.attackPaths?.length || 0;
  const affectedAssetCount = vuln.affectedAssets.length;
  const baseMultiplier = vuln.cvssScore / 10;
  
  return Math.round(baseMultiplier * (1 + affectedPathCount * 0.2) * (1 + affectedAssetCount * 0.1) * 100) / 100;
}

function getCompensatingControl(severity: string): string {
  const controls: Record<string, string> = {
    critical: 'Network isolation + Enhanced monitoring + Emergency patching',
    high: 'WAF rules + Increased logging + Priority patching',
    medium: 'Regular scanning + Standard patch cycle',
    low: 'Routine monitoring + Normal patch cycle'
  };
  return controls[severity] || controls.medium;
}

function calculateBusinessImpact(vuln: typeof vulnerabilities[0], paths: AttackPath[]): object {
  const piiInvolved = paths.some(p => p.name.toLowerCase().includes('data'));
  const financialSystems = paths.some(p => p.name.toLowerCase().includes('finance') || p.name.toLowerCase().includes('payment'));
  
  return {
    confidentialityImpact: vuln.cvssScore >= 9 ? 'EXTREME' : vuln.cvssScore >= 7 ? 'HIGH' : 'MEDIUM',
    integrityImpact: vuln.attackVector === 'Network' ? 'HIGH' : 'MEDIUM',
    availabilityImpact: vuln.exploitMaturity === 'Weaponized' ? 'HIGH' : 'LOW',
    regulatoryExposure: piiInvolved ? ['GDPR', 'CCPA', 'HIPAA'] : financialSystems ? ['PCI-DSS', 'SOX'] : [],
    estimatedCostRange: `$${vuln.cvssScore * 100000} - $${vuln.cvssScore * 500000}`
  };
}

function analyzePathCriticality(path: AttackPath): string[] {
  const findings: string[] = [];
  
  if (path.riskScore >= 90) {
    findings.push('CRITICAL: This path can lead to complete domain compromise');
  }
  
  if (path.impact >= 9) {
    findings.push('High business impact expected if exploited');
  }
  
  if (path.likelihood >= 0.7) {
    findings.push('High likelihood of successful exploitation');
  }
  
  const pathNodes = path.nodes.map(id => nodes.find(n => n.id === id)).filter(Boolean);
  if (pathNodes.some(n => n!.exposed)) {
    findings.push('Path includes internet-exposed assets');
  }
  
  if (path.edges.length <= 3) {
    findings.push('Short attack path - fewer opportunities for detection');
  }
  
  return findings;
}

function identifyChokePoints(path: AttackPath): string[] {
  const chokePoints: string[] = [];
  
  // Find nodes that appear in multiple paths or are single points of failure
  const nodeFrequency: Record<string, number> = {};
  attackPaths.forEach(p => {
    p.nodes.forEach(nodeId => {
      nodeFrequency[nodeId] = (nodeFrequency[nodeId] || 0) + 1;
    });
  });
  
  path.nodes.forEach(nodeId => {
    if (nodeFrequency[nodeId] >= 3) {
      const node = nodes.find(n => n.id === nodeId);
      if (node) {
        chokePoints.push(`${node.name} (${node.type}) - appears in ${nodeFrequency[nodeId]} paths`);
      }
    }
  });
  
  return chokePoints;
}

function generateChainRecommendations(validationResults: any[]): string[] {
  const recs: string[] = [];
  
  const invalidSteps = validationResults.filter(r => !r.valid || !r.pathExists);
  if (invalidSteps.length > 0) {
    recs.push(`${invalidSteps.length} step(s) have issues that need resolution`);
  }
  
  const lowExploitability = validationResults.filter(r => r.edgeInfo && r.edgeInfo.exploitability < 0.3);
  if (lowExploitability.length > 0) {
    recs.push(`Consider alternative techniques for ${lowExploitability.length} step(s) with low exploitability`);
  }
  
  recs.push('Validate each step in isolated test environment before execution');
  recs.push('Have rollback procedures ready for each exploitation step');
  
  return recs;
}

function generateGraphML(includeVulns: boolean, includeMetrics: boolean): string {
  let graphml = `<?xml version="1.0" encoding="UTF-8"?>
<graphml xmlns="http://graphml.graphdrawing.org/xmlns">
  <key id="label" for="node" attr.name="label" attr.type="string"/>
  <key id="type" for="node" attr.name="type" attr.type="string"/>
  <key id="risk" for="node" attr.name="riskScore" attr.type="double"/>
  <key id="edgeLabel" for="edge" attr.name="label" attr.type="string"/>
  <graph id="AttackGraph" edgedefault="directed">
`;
  
  nodes.forEach(n => {
    graphml += `    <node id="${n.id}">
      <data key="label">${n.name}</data>
      <data key="type">${n.type}</data>
      <data key="risk">${n.riskScore}</data>
    </node>\n`;
  });
  
  edges.forEach(e => {
    graphml += `    <edge source="${e.source}" target="${e.target}">
      <data key="edgeLabel">${e.label}</data>
    </edge>\n`;
  });
  
  graphml += `  </graph>\n</graphml>`;
  return graphml;
}

function generateDotFormat(includeVulns: boolean): string {
  let dot = 'digraph AttackGraph {\n  rankdir=LR;\n  node [shape=box];\n\n';
  
  nodes.forEach(n => {
    const color = n.criticality === 'critical' ? 'red' : n.criticality === 'high' ? 'orange' : n.criticality === 'medium' ? 'yellow' : 'green';
    dot += `  "${n.id}" [label="${n.name}", fillcolor="${color}", style=filled];\n`;
  });
  
  dot += '\n';
  
  edges.forEach(e => {
    dot += `  "${e.source}" -> "${e.target}" [label="${e.label}"];\n`;
  });
  
  dot += '}';
  return dot;
}

function nodesToCSV(): string {
  const header = 'id,name,type,criticality,riskScore,vulnerabilities,exposed\n';
  const rows = nodes.map(n => 
    `${n.id},${n.name},${n.type},${n.criticality},${n.riskScore},${n.vulnerabilities},${n.exposed}`
  ).join('\n');
  return header + rows;
}

function edgesToCSV(): string {
  const header = 'id,source,target,type,label,weight,exploitability\n';
  const rows = edges.map(e =>
    `${e.id},${e.source},${e.target},${e.type},"${e.label}",${e.weight},${e.exploitability}`
  ).join('\n');
  return header + rows;
}

export default server;
