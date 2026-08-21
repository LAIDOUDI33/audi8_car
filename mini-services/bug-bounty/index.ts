/**
 * Bug Bounty Portal - Vulnerability Disclosure & Bounty Management Platform
 * Port: 3194
 * 
 * Complete API for managing bug bounty programs, vulnerability submissions,
 * researcher profiles, bounty payments, and program analytics.
 */

import { serve } from "bun";

const PORT = 3194;

// ============================================================================
// MOCK DATA
// ============================================================================

interface BountyProgram {
  id: string;
  name: string;
  organization: string;
  description: string;
  status: 'active' | 'paused' | 'closed' | 'upcoming';
  visibility: 'public' | 'private' | 'invite-only';
  startDate: string;
  endDate?: string;
  budget: number;
  spent: number;
  minBounty: number;
  maxBounty: number;
  targetsCount: number;
  researchersCount: number;
  submissionsCount: number;
  resolvedCount: number;
  avgTriageTime: number; // hours
  rules: string[];
  tags: string[];
}

interface VulnerabilitySubmission {
  id: string;
  programId: string;
  programName: string;
  researcherId: string;
  researcherName: string;
  researcherHandle: string;
  title: string;
  description: string;
  category: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'informational';
  cvssScore: number;
  cvssVector: string;
  status: 'new' | 'triage' | 'in-review' | 'confirmed' | 'resolved' | 'duplicate' | 'not-applicable' | 'informational';
  priority: 'p1' | 'p2' | 'p3' | 'p4';
  targetUrl: string;
  proofOfConcept?: string;
  stepsToReproduce?: string;
  impact: string;
  recommendation?: string;
  assignedTo?: string;
  bountyAmount?: number;
  bountyStatus?: 'pending' | 'approved' | 'paid' | 'declined';
  submittedAt: string;
  triagedAt?: string;
  resolvedAt?: string;
  ttrHours: number;
  isDuplicate: boolean;
  duplicateOf?: string;
  publicDisclosure: boolean;
  disclosureDate?: string;
  tags: string[];
  comments: Comment[];
  attachments: Attachment[];
}

interface Comment {
  id: string;
  authorId: string;
  authorName: string;
  content: string;
  createdAt: string;
  isInternal: boolean;
}

interface Attachment {
  id: string;
  filename: string;
  type: string;
  size: number;
  url: string;
}

interface Researcher {
  id: string;
  name: string;
  handle: string;
  email: string;
  avatar?: string;
  bio?: string;
  location?: string;
  joinedAt: string;
  totalSubmissions: number;
  acceptedSubmissions: number;
  totalEarnings: number;
  averageBounty: number;
  rank: number;
  badges: string[];
  specializations: string[];
  responseRate: number;
  validReportRate: number;
  topSeverity: string;
  lastActive: string;
  programsParticipated: number;
  socialLinks?: {
    twitter?: string;
    github?: string;
    linkedin?: string;
    website?: string;
  };
}

interface ScopeTarget {
  id: string;
  programId: string;
  type: 'web' | 'api' | 'mobile' | 'hardware' | 'network' | 'other';
  name: string;
  url: string;
  description: string;
  inScope: boolean;
  outOfScopeReasons?: string[];
  attributes: {
    authenticationRequired: boolean;
    testAccountProvided: boolean;
    rateLimiting: boolean;
    wafProtected: boolean;
    thirdParty: boolean;
  };
  lastTested?: string;
  findingsCount: number;
}

interface BountyStructure {
  id: string;
  programId: string;
  category: string;
  severity: string;
  minAmount: number;
  maxAmount: number;
  currency: string;
  criteria: string;
}

interface Payment {
  id: string;
  submissionId: string;
  researcherId: string;
  researcherName: string;
  amount: number;
  currency: string;
  status: 'pending' | 'processing' | 'paid' | 'failed' | 'cancelled';
  method: string;
  processedAt?: string;
  notes?: string;
  createdAt: string;
}

interface Notification {
  id: string;
  userId: string;
  type: 'submission' | 'status-change' | 'payment' | 'comment' | 'program-update' | 'milestone';
  title: string;
  message: string;
  read: boolean;
  actionUrl?: string;
  createdAt: string;
}

interface ActivityItem {
  id: string;
  type: 'submission' | 'triage' | 'resolution' | 'payment' | 'comment' | 'program-update';
  description: string;
  actor: string;
  actorType: 'researcher' | 'admin' | 'system';
  metadata: Record<string, unknown>;
  createdAt: string;
}

// Mock Programs Data
const programs: BountyProgram[] = [
  {
    id: "prog-001",
    name: "SECURITI Main Platform",
    organization: "SECURITI Inc.",
    description: "Main enterprise security platform including dashboard, reporting, and API endpoints",
    status: "active",
    visibility: "public",
    startDate: "2024-01-15",
    budget: 250000,
    spent: 127500,
    minBounty: 500,
    maxBounty: 25000,
    targetsCount: 45,
    researchersCount: 234,
    submissionsCount: 567,
    resolvedCount: 412,
    avgTriageTime: 24,
    rules: [
      "No physical/social engineering attacks",
      "No DoS/DDoS attacks",
      "Test only in-scope targets",
      "Do not access other users' data",
      "Report vulnerabilities before public disclosure"
    ],
    tags: ["web", "api", "enterprise", "critical-infrastructure"]
  },
  {
    id: "prog-002",
    name: "Cloud Infrastructure",
    organization: "SECURITI Cloud Services",
    description: "Cloud deployment infrastructure, container security, and Kubernetes clusters",
    status: "active",
    visibility: "private",
    startDate: "2024-03-01",
    budget: 500000,
    spent: 289000,
    minBounty: 1000,
    maxBounty: 50000,
    targetsCount: 28,
    researchersCount: 89,
    submissionsCount: 198,
    resolvedCount: 156,
    avgTriageTime: 48,
    rules: [
      "Invite only - approved researchers only",
      "No production data exfiltration testing",
      "Container escape tests require approval",
      "Network segmentation tests allowed"
    ],
    tags: ["cloud", "kubernetes", "containers", "infrastructure"]
  },
  {
    id: "prog-003",
    name: "Mobile Application Security",
    organization: "SECURITI Mobile Team",
    description: "iOS and Android mobile applications for security monitoring and alerts",
    status: "active",
    visibility: "public",
    startDate: "2024-06-01",
    budget: 150000,
    spent: 45750,
    minBounty: 250,
    maxBounty: 10000,
    targetsCount: 8,
    researchersCount: 156,
    submissionsCount: 234,
    resolvedCount: 89,
    avgTriageTime: 36,
    rules: [
      "Dynamic analysis only (no static binary reverse engineering)",
      "No jailbreak/root detection bypass required",
      "Test on provided test accounts only"
    ],
    tags: ["mobile", "ios", "android", "app-security"]
  },
  {
    id: "prog-004",
    name: "API Gateway Security",
    organization: "SECURITI Engineering",
    description: "Public and internal API gateways, REST and GraphQL endpoints",
    status: "paused",
    visibility: "public",
    startDate: "2024-02-15",
    endDate: "2025-02-15",
    budget: 200000,
    spent: 178000,
    minBounty: 750,
    maxBounty: 30000,
    targetsCount: 67,
    researchersCount: 312,
    submissionsCount: 890,
    resolvedCount: 678,
    avgTriageTime: 18,
    rules: [
      "Rate limiting must be respected",
      "API key rotation after testing",
      "No automated scanning without approval"
    ],
    tags: ["api", "rest", "graphql", "gateway"]
  },
  {
    id: "prog-005",
    name: "Zero Trust Network",
    organization: "SECURITI Networking",
    description: "Zero trust architecture components, identity providers, and network segmentation",
    status: "upcoming",
    visibility: "invite-only",
    startDate: "2025-03-01",
    budget: 350000,
    spent: 0,
    minBounty: 2000,
    maxBounty: 75000,
    targetsCount: 34,
    researchersCount: 0,
    submissionsCount: 0,
    resolvedCount: 0,
    avgTriageTime: 72,
    rules: [
      "Coming soon - pre-registration open",
      "Top-tier researchers will be invited"
    ],
    tags: ["zero-trust", "networking", "identity", "iam"]
  }
];

// Mock Submissions Data
const submissions: VulnerabilitySubmission[] = [
  {
    id: "sub-001",
    programId: "prog-001",
    programName: "SECURITI Main Platform",
    researcherId: "res-001",
    researcherName: "Alex Chen",
    researcherHandle: "@alexsec",
    title: "Stored XSS in Report Template Editor",
    description: "Cross-site scripting vulnerability in the report template editor allows injection of arbitrary JavaScript through crafted template names.",
    category: "XSS",
    severity: "high",
    cvssScore: 7.5,
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N",
    status: "in-review",
    priority: "p2",
    targetUrl: "https://platform.securiti.com/reports/templates/edit",
    proofOfConcept: "<script>alert(document.cookie)</script> injected via template name field",
    stepsToReproduce: "1. Navigate to Reports > Templates\n2. Create new template\n3. Enter <script>alert(1)</script> as template name\n4. Save and view template list\n5. Script executes on page load",
    impact: "An authenticated attacker could steal session cookies of other users viewing templates, potentially leading to account takeover.",
    recommendation: "Implement server-side input sanitization and output encoding. Use CSP headers to mitigate XSS.",
    assignedTo: "security-team@securiti.com",
    bountyAmount: 4500,
    bountyStatus: "pending",
    submittedAt: "2025-01-10T14:32:00Z",
    triagedAt: "2025-01-11T09:15:00Z",
    ttrHours: 18.7,
    isDuplicate: false,
    publicDisclosure: false,
    tags: ["xss", "stored-xss", "reports"],
    comments: [
      { id: "cmt-001", authorId: "admin-001", authorName: "Security Team", content: "Confirmed. Moving to review queue.", createdAt: "2025-01-11T09:20:00Z", isInternal: true },
      { id: "cmt-002", authorId: "res-001", authorName: "Alex Chen", content: "Added PoC video link.", createdAt: "2025-01-11T14:00:00Z", isInternal: false }
    ],
    attachments: [
      { id: "att-001", filename: "poc-xss.mp4", type: "video/mp4", size: 2456000, url: "/attachments/poc-xss.mp4" }
    ]
  },
  {
    id: "sub-002",
    programId: "prog-001",
    programName: "SECURITI Main Platform",
    researcherId: "res-002",
    researcherName: "Sarah Mitchell",
    researcherHandle: "@sarahacks",
    title: "SQL Injection in User Search API",
    description: "Blind SQL injection vulnerability found in the user search endpoint allowing extraction of database contents.",
    category: "SQLi",
    severity: "critical",
    cvssScore: 9.8,
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    status: "triage",
    priority: "p1",
    targetUrl: "https://platform.securiti.com/api/v1/users/search?q=",
    proofOfConcept: "?q=admin'+OR+1=1--+-",
    stepsToReproduce: "1. Send GET request to /api/v1/users/search\n2. Append SQL payload to q parameter\n3. Observe timing differences indicating injection",
    impact: "Complete database compromise possible. All user data including password hashes, API keys, and PII can be extracted.",
    recommendation: "Use parameterized queries. Implement input validation and WAF rules for SQL injection patterns.",
    assignedTo: "lead-analyst@securiti.com",
    bountyAmount: 18000,
    bountyStatus: "approved",
    submittedAt: "2025-01-12T08:15:00Z",
    ttrHours: 4.2,
    isDuplicate: false,
    publicDisclosure: false,
    tags: ["sqli", "blind-sqli", "api", "critical"],
    comments: [],
    attachments: []
  },
  {
    id: "sub-003",
    programId: "prog-002",
    programName: "Cloud Infrastructure",
    researcherId: "res-003",
    researcherName: "Marcus Johnson",
    researcherHandle: "@marcusj",
    title: "Container Escape via Kubernetes Pod Privilege Escalation",
    description: "Misconfigured Kubernetes RBAC allows privilege escalation from regular pod to cluster-admin.",
    category: "Privilege Escalation",
    severity: "critical",
    cvssScore: 9.9,
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
    status: "confirmed",
    priority: "p1",
    targetUrl: "https://k8s.cloud.securiti.internal",
    proofOfConcept: "kubectl create rolebinding --clusterrole=cluster-admin --serviceaccount=default:attacker",
    stepsToReproduce: "1. Deploy pod with service account\n2. Check current permissions with kubectl auth can-i\n3. Create malicious RoleBinding\n4. Verify cluster-admin access",
    impact: "Full cluster compromise. Attacker can access all secrets, pods, and potentially node resources.",
    recommendation: "Review RBAC policies. Remove overly permissive ClusterRoleBindings. Implement Pod Security Standards.",
    assignedTo: "cloud-security@securiti.com",
    bountyAmount: 42000,
    bountyStatus: "processing",
    submittedAt: "2025-01-08T22:45:00Z",
    triagedAt: "2025-01-09T06:30:00Z",
    ttrHours: 7.75,
    isDuplicate: false,
    publicDisclosure: false,
    tags: ["kubernetes", "container-escape", "rbac", "privilege-escalation"],
    comments: [
      { id: "cmt-003", authorId: "admin-002", authorName: "Cloud Security Lead", content: "Critical finding! Emergency patch being deployed.", createdAt: "2025-01-09T07:00:00Z", isInternal: true }
    ],
    attachments: []
  },
  {
    id: "sub-004",
    programId: "prog-001",
    programName: "SECURITI Main Platform",
    researcherId: "res-004",
    researcherName: "Priya Sharma",
    researcherHandle: "@priyasec",
    title: "IDOR in User Profile API Endpoint",
    description: "Insecure Direct Object Reference allows accessing any user's profile data by manipulating user ID parameter.",
    category: "IDOR",
    severity: "medium",
    cvssScore: 5.3,
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
    status: "resolved",
    priority: "p3",
    targetUrl: "https://platform.securiti.com/api/v1/users/{id}/profile",
    proofOfConcept: "GET /api/v1/users/99999/profile returns admin user data when logged in as regular user",
    stepsToReproduce: "1. Authenticate as regular user\n2. Note your user ID\n3. Modify ID to another user's ID\n4. View their profile data",
    impact: "Exposure of personal information including email, department, and profile settings for all users.",
    recommendation: "Implement proper authorization checks. Verify the requesting user owns or has permission to view the requested resource.",
    bountyAmount: 1200,
    bountyStatus: "paid",
    submittedAt: "2025-01-05T11:20:00Z",
    triagedAt: "2025-01-06T08:00:00Z",
    resolvedAt: "2025-01-08T16:30:00Z",
    ttrHours: 53.2,
    isDuplicate: false,
    publicDisclosure: true,
    disclosureDate: "2025-02-05",
    tags: ["idor", "access-control", "api"],
    comments: [],
    attachments: []
  },
  {
    id: "sub-005",
    programId: "prog-003",
    programName: "Mobile Application Security",
    researcherId: "res-005",
    researcherName: "David Kim",
    researcherHandle: "@davidkimsec",
    title: "Insecure Certificate Pinning Bypass in iOS App",
    description: "Certificate pinning can be bypassed by modifying the app's network configuration plist file on jailbroken devices.",
    category: "TLS Bypass",
    severity: "low",
    cvssScore: 3.7,
    cvssVector: "CVSS:3.1/AV:P/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
    status: "informational",
    priority: "p4",
    targetUrl: "iOS App Bundle",
    impact: "MITM attacks possible on jailbroken devices during development/testing scenarios.",
    recommendation: "Implement additional certificate validation beyond pinning. Consider using App Attest for production.",
    bountyAmount: 400,
    bountyStatus: "paid",
    submittedAt: "2025-01-09T16:45:00Z",
    ttrHours: 24.5,
    isDuplicate: false,
    publicDisclosure: true,
    tags: ["ios", "certificate-pinning", "tls", "mobile"],
    comments: [],
    attachments: []
  },
  {
    id: "sub-006",
    programId: "prog-001",
    programName: "SECURITI Main Platform",
    researcherId: "res-006",
    researcherName: "Emma Wilson",
    researcherHandle: "@emmawsec",
    title: "Remote Code Execution via Deserialization",
    description: "Unsafe deserialization of user-uploaded configuration files allows arbitrary code execution on the server.",
    category: "RCE",
    severity: "critical",
    cvssScore: 10.0,
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    status: "new",
    priority: "p1",
    targetUrl: "https://platform.securiti.com/api/v1/config/import",
    proofOfConcept: "Malicious YAML file with !!java.scriptEngineManager payload",
    stepsToReproduce: "1. Navigate to Config > Import\n2. Upload crafted YAML file\n3. Server executes arbitrary commands",
    impact: "Complete server compromise. Potential lateral movement to entire infrastructure.",
    recommendation: "Disable unsafe deserialization. Use safe parsing libraries. Validate uploaded file types strictly.",
    submittedAt: "2025-01-13T02:30:00Z",
    ttrHours: 0,
    isDuplicate: false,
    publicDisclosure: false,
    tags: ["rce", "deserialization", "critical", "server-side"],
    comments: [],
    attachments: [
      { id: "att-002", filename: "exploit.yaml", type: "application/x-yaml", size: 512, url: "/attachments/exploit.yaml" }
    ]
  },
  {
    id: "sub-007",
    programId: "prog-004",
    programName: "API Gateway Security",
    researcherId: "res-007",
    researcherName: "James Rodriguez",
    researcherHandle: "@jrodriguez",
    title: "GraphQL Introspection Enabled in Production",
    description: "GraphQL introspection query is enabled, exposing complete schema including hidden types and fields.",
    category: "Information Disclosure",
    severity: "low",
    cvssScore: 3.1,
    cvssVector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
    status: "duplicate",
    priority: "p4",
    targetUrl: "https://api-gateway.securiti.com/graphql",
    duplicateOf: "sub-045",
    bountyAmount: 0,
    bountyStatus: "declined",
    submittedAt: "2025-01-11T19:00:00Z",
    ttrHours: 2.1,
    isDuplicate: true,
    duplicateOf: "sub-045",
    publicDisclosure: false,
    tags: ["graphql", "introspection", "information-disclosure"],
    comments: [
      { id: "cmt-004", authorId: "admin-003", authorName: "API Team", content: "Duplicate of sub-045. Already being addressed.", createdAt: "2025-01-11T20:00:00Z", isInternal: true }
    ],
    attachments: []
  },
  {
    id: "sub-008",
    programId: "prog-002",
    programName: "Cloud Infrastructure",
    researcherId: "res-008",
    researcherName: "Lisa Chang",
    researcherHandle: "@lisacsec",
    title: "SSRF via Webhook Configuration",
    description: "Server-Side Request Forgery through webhook URL configuration allows accessing internal cloud metadata endpoints.",
    category: "SSRF",
    severity: "high",
    cvssScore: 7.5,
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N",
    status: "triage",
    priority: "p2",
    targetUrl: "https://cloud.securiti.com/settings/webhooks",
    proofOfConcept: "http://169.254.169.254/latest/meta-data/",
    stepsToReproduce: "1. Navigate to Settings > Webhooks\n2. Add new webhook with URL pointing to metadata endpoint\n3. Trigger webhook\n4. Observe response containing instance metadata",
    impact: "Access to cloud instance metadata including IAM credentials, potentially leading to full cloud account compromise.",
    recommendation: "Validate and sanitize webhook URLs. Block requests to internal IP ranges. Use allowlist approach.",
    submittedAt: "2025-01-12T13:45:00Z",
    ttrHours: 6.3,
    isDuplicate: false,
    publicDisclosure: false,
    tags: ["ssrf", "webhook", "cloud-metadata", "aws"],
    comments: [],
    attachments: []
  },
  {
    id: "sub-009",
    programId: "prog-003",
    programName: "Mobile Application Security",
    researcherId: "res-009",
    researcherName: "Ryan Thompson",
    researcherHandle: "@ryantsec",
    title: "Sensitive Data Storage in Unencrypted SharedPreferences",
    description: "Android app stores authentication tokens and user credentials in plaintext SharedPreferences.",
    category: "Insecure Data Storage",
    severity: "medium",
    cvssScore: 5.5,
    cvssVector: "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    status: "in-review",
    priority: "p3",
    targetUrl: "Android App Package",
    impact: "Physical access to device or backup extraction reveals sensitive tokens that could enable unauthorized access.",
    recommendation: "Use Android Keystore System for sensitive data. Encrypt SharedPreferences with strong encryption.",
    submittedAt: "2025-01-11T21:30:00Z",
    ttrHours: 29.5,
    isDuplicate: false,
    publicDisclosure: false,
    tags: ["android", "data-storage", "sharedpreferences", "credentials"],
    comments: [],
    attachments: []
  },
  {
    id: "sub-010",
    programId: "prog-001",
    programName: "SECURITI Main Platform",
    researcherId: "res-010",
    researcherName: "Ana Garcia",
    researcherHandle: "@anagarcia",
    title: "CSRF Token Not Validated on Password Change",
    description: "Password change endpoint lacks CSRF protection, allowing attackers to change victim's password via crafted link.",
    category: "CSRF",
    severity: "high",
    cvssScore: 8.1,
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
    status: "new",
    priority: "p2",
    targetUrl: "https://platform.securiti.com/account/password",
    impact: "Account takeover if victim clicks malicious link while authenticated.",
    recommendation: "Implement CSRF tokens on all state-changing operations. Use SameSite cookie attribute.",
    submittedAt: "2025-01-13T04:15:00Z",
    ttrHours: 0,
    isDuplicate: false,
    publicDisclosure: false,
    tags: ["csrf", "password", "authentication"],
    comments: [],
    attachments: []
  }
];

// Mock Researchers Data
const researchers: Researcher[] = [
  {
    id: "res-001",
    name: "Alex Chen",
    handle: "@alexsec",
    email: "alex.chen@researcher.io",
    bio: "Full-stack security researcher specializing in web application vulnerabilities. Top 10 on multiple platforms.",
    location: "San Francisco, CA",
    joinedAt: "2022-03-15",
    totalSubmissions: 87,
    acceptedSubmissions: 64,
    totalEarnings: 78500,
    averageBounty: 1226,
    rank: 1,
    badges: ["top-hunter", "critical-finder", "fast-resolver", "100-reports"],
    specializations: ["XSS", "SQLi", "Authentication"],
    responseRate: 95,
    validReportRate: 73.6,
    topSeverity: "Critical",
    lastActive: "2025-01-13",
    programsParticipated: 5,
    socialLinks: { twitter: "twitter.com/alexsec", github: "github.com/alexsec" }
  },
  {
    id: "res-002",
    name: "Sarah Mitchell",
    handle: "@sarahacks",
    email: "sarah.m@securityresearch.net",
    bio: "API security specialist with focus on injection vulnerabilities. Former penetration tester at Big4 firm.",
    location: "London, UK",
    joinedAt: "2022-06-20",
    totalSubmissions: 124,
    acceptedSubmissions: 98,
    totalEarnings: 142000,
    averageBounty: 1449,
    rank: 2,
    badges: ["top-hunter", "api-expert", "bounty-king"],
    specializations: ["SQLi", "API Security", "Business Logic"],
    responseRate: 98,
    validReportRate: 79.0,
    topSeverity: "Critical",
    lastActive: "2025-01-12",
    programsParticipated: 8,
    socialLinks: { twitter: "twitter.com/sarahacks", linkedin: "linkedin.com/in/sarahmitchell" }
  },
  {
    id: "res-003",
    name: "Marcus Johnson",
    handle: "@marcusj",
    email: "marcus.j@cloudsec.dev",
    bio: "Cloud security researcher focused on container and Kubernetes vulnerabilities. AWS certified.",
    location: "Austin, TX",
    joinedAt: "2023-01-10",
    totalSubmissions: 45,
    acceptedSubmissions: 38,
    totalEarnings: 186000,
    averageBounty: 4895,
    rank: 3,
    badges: ["cloud-master", "critical-finder", "high-value"],
    specializations: ["Kubernetes", "Containers", "Cloud Security"],
    responseRate: 88,
    validReportRate: 84.4,
    topSeverity: "Critical",
    lastActive: "2025-01-12",
    programsParticipated: 3,
    socialLinks: { github: "github.com/marcusj" }
  },
  {
    id: "res-004",
    name: "Priya Sharma",
    handle: "@priyasec",
    email: "priya.sharma@sec.io",
    bio: "Access control specialist. Passionate about finding authorization flaws and business logic issues.",
    location: "Bangalore, India",
    joinedAt: "2022-09-01",
    totalSubmissions: 156,
    acceptedSubmissions: 112,
    totalEarnings: 58900,
    averageBounty: 526,
    rank: 4,
    badges: ["prolific-reporter", "idor-specialist"],
    specializations: ["IDOR", "Access Control", "Business Logic"],
    responseRate: 92,
    validReportRate: 71.8,
    topSeverity: "High",
    lastActive: "2025-01-10",
    programsParticipated: 6,
    socialLinks: { twitter: "twitter.com/priyasec" }
  },
  {
    id: "res-005",
    name: "David Kim",
    handle: "@davidkimsec",
    email: "d.kim@mobilesec.kr",
    location: "Seoul, South Korea",
    joinedAt: "2023-05-15",
    totalSubmissions: 67,
    acceptedSubmissions: 52,
    totalEarnings: 32400,
    averageBounty: 623,
    rank: 5,
    badges: ["mobile-expert", "ios-specialist"],
    specializations: ["iOS", "Android", "Mobile Security"],
    responseRate: 85,
    validReportRate: 77.6,
    topSeverity: "Medium",
    lastActive: "2025-01-09",
    programsParticipated: 4,
    socialLinks: { github: "github.com/davidkimsec" }
  }
];

// Mock Scope Targets
const scopeTargets: ScopeTarget[] = [
  {
    id: "scope-001",
    programId: "prog-001",
    type: "web",
    name: "Main Dashboard",
    url: "https://platform.securiti.com/*",
    description: "Primary web application dashboard and navigation",
    inScope: true,
    attributes: { authenticationRequired: true, testAccountProvided: true, rateLimiting: true, wafProtected: true, thirdParty: false },
    findingsCount: 145
  },
  {
    id: "scope-002",
    programId: "prog-001",
    type: "api",
    name: "REST API v1",
    url: "https://api.securiti.com/v1/*",
    description: "RESTful API endpoints for platform functionality",
    inScope: true,
    attributes: { authenticationRequired: true, testAccountProvided: true, rateLimiting: true, wafProtected: true, thirdParty: false },
    findingsCount: 234
  },
  {
    id: "scope-003",
    programId: "prog-001",
    type: "web",
    name: "Admin Panel",
    url: "https://admin.securiti.com/*",
    description: "Administrative interface (invite only)",
    inScope: true,
    outOfScopeReasons: ["Requires explicit invitation", "No automated scanning"],
    attributes: { authenticationRequired: true, testAccountProvided: false, rateLimiting: true, wafProtected: true, thirdParty: false },
    findingsCount: 23
  },
  {
    id: "scope-004",
    programId: "prog-002",
    type: "web",
    name: "Kubernetes Dashboard",
    url: "https://k8s.cloud.securiti.internal/*",
    description: "Kubernetes management interface",
    inScope: true,
    attributes: { authenticationRequired: true, testAccountProvided: true, rateLimiting: false, wafProtected: false, thirdParty: false },
    findingsCount: 12
  },
  {
    id: "scope-005",
    programId: "prog-002",
    type: "api",
    name: "Cloud Control Plane API",
    url: "https://control-plane.cloud.securiti.internal/*",
    description: "Infrastructure orchestration API",
    inScope: true,
    outOfScopeReasons: ["DoS testing prohibited"],
    attributes: { authenticationRequired: true, testAccountProvided: false, rateLimiting: false, wafProtected: false, thirdParty: false },
    findingsCount: 8
  },
  {
    id: "scope-006",
    programId: "prog-003",
    type: "mobile",
    name: "iOS Mobile App",
    url: "App Store: SECURITI Monitor v2.4.1",
    description: "Official iOS application",
    inScope: true,
    attributes: { authenticationRequired: true, testAccountProvided: true, rateLimiting: false, wafProtected: false, thirdParty: false },
    findingsCount: 34
  },
  {
    id: "scope-007",
    programId: "prog-003",
    type: "mobile",
    name: "Android Mobile App",
    url: "Play Store: SECURITI Monitor v2.4.1",
    description: "Official Android application",
    inScope: true,
    attributes: { authenticationRequired: true, testAccountProvided: true, rateLimiting: false, wafProtected: false, thirdParty: false },
    findingsCount: 41
  },
  {
    id: "scope-008",
    programId: "prog-001",
    type: "web",
    name: "Third-party Login (OAuth)",
    url: "https://auth.securiti.com/*",
    description: "OAuth provider - OUT OF SCOPE",
    inScope: false,
    outOfScopeReasons: ["Third-party managed service", "Separate security program"],
    attributes: { authenticationRequired: true, testAccountProvided: false, rateLimiting: true, wafProtected: true, thirdParty: true },
    findingsCount: 0
  }
];

// Mock Bounty Structures
const bountyStructures: BountyStructure[] = [
  { id: "bty-001", programId: "prog-001", category: "Web", severity: "Critical", minAmount: 10000, maxAmount: 25000, currency: "USD", criteria: "RCE, SQLi with data exfiltration, auth bypass" },
  { id: "bty-002", programId: "prog-001", category: "Web", severity: "High", minAmount: 5000, maxAmount: 10000, currency: "USD", criteria: "Stored XSS, IDOR with high impact, SSRF" },
  { id: "bty-003", programId: "prog-001", category: "Web", severity: "Medium", minAmount: 1000, maxAmount: 5000, currency: "USD", criteria: "Reflected XSS, low-impact IDOR, CSRF" },
  { id: "bty-004", programId: "prog-001", category: "Web", severity: "Low", minAmount: 200, maxAmount: 1000, currency: "USD", criteria: "Information disclosure, minor issues" },
  { id: "bty-005", programId: "prog-001", category: "API", severity: "Critical", minAmount: 8000, maxAmount: 20000, currency: "USD", criteria: "API-based RCE, full data dump" },
  { id: "bty-006", programId: "prog-002", category: "Infrastructure", severity: "Critical", minAmount: 25000, maxAmount: 50000, currency: "USD", criteria: "Container escape, cluster takeover" },
  { id: "bty-007", programId: "prog-002", category: "Infrastructure", severity: "High", minAmount: 10000, maxAmount: 25000, currency: "USD", criteria: "Privilege escalation, metadata access" },
  { id: "bty-008", programId: "prog-003", category: "Mobile", severity: "Critical", minAmount: 5000, maxAmount: 10000, currency: "USD", criteria: "RCE via mobile app, credential theft" },
  { id: "bty-009", programId: "prog-003", category: "Mobile", severity: "High", minAmount: 2000, maxAmount: 5000, currency: "USD", criteria: "Insecure storage of sensitive data" },
  { id: "bty-010", programId: "prog-003", category: "Mobile", severity: "Medium", minAmount: 500, maxAmount: 2000, currency: "USD", criteria: "Certificate issues, minor data leaks" }
];

// Mock Payments
const payments: Payment[] = [
  { id: "pay-001", submissionId: "sub-004", researcherId: "res-004", researcherName: "Priya Sharma", amount: 1200, currency: "USD", status: "paid", method: "PayPal", processedAt: "2025-01-10T10:00:00Z", notes: "Standard payout for medium severity IDOR", createdAt: "2025-01-08T17:00:00Z" },
  { id: "pay-002", submissionId: "sub-005", researcherId: "res-005", researcherName: "David Kim", amount: 400, currency: "USD", status: "paid", method: "Crypto", processedAt: "2025-01-11T14:30:00Z", createdAt: "2025-01-10T09:00:00Z" },
  { id: "pay-003", submissionId: "sub-003", researcherId: "res-003", researcherName: "Marcus Johnson", amount: 42000, currency: "USD", status: "processing", method: "Wire Transfer", notes: "High value - requires CFO approval", createdAt: "2025-01-09T12:00:00Z" },
  { id: "pay-004", submissionId: "sub-001", researcherId: "res-001", researcherName: "Alex Chen", amount: 4500, currency: "USD", status: "pending", method: "PayPal", createdAt: "2025-01-12T16:00:00Z" },
  { id: "pay-005", submissionId: "sub-002", researcherId: "res-002", researcherName: "Sarah Mitchell", amount: 18000, currency: "USD", status: "approved", method: "Wire Transfer", createdAt: "2025-01-13T08:00:00Z" }
];

// Mock Notifications
const notifications: Notification[] = [
  { id: "notif-001", userId: "admin-001", type: "submission", title: "New Critical Submission", message: "RCE vulnerability reported in Config Import feature", read: false, actionUrl: "/submissions/sub-006", createdAt: "2025-01-13T02:35:00Z" },
  { id: "notif-002", userId: "admin-001", type: "status-change", title: "Submission Triage Complete", message: "SQL Injection report moved to In Review", read: false, actionUrl: "/submissions/sub-002", createdAt: "2025-01-12T10:00:00Z" },
  { id: "notif-003", userId: "admin-001", type: "payment", title: "Payment Processing", message: "$42,000 payment to Marcus Johnson pending approval", read: true, actionUrl: "/payments/pay-003", createdAt: "2025-01-09T12:05:00Z" },
  { id: "notif-004", userId: "admin-001", type: "comment", title: "New Comment on Report", message: "Alex Chen added clarification to XSS report", read: true, actionUrl: "/submissions/sub-001", createdAt: "2025-01-11T14:05:00Z" },
  { id: "notif-005", userId: "admin-001", type: "program-update", title: "Program Budget Update", message: "Cloud Infrastructure budget increased by $100,000", read: false, createdAt: "2025-01-12T09:00:00Z" }
];

// Mock Activity Feed
const activityFeed: ActivityItem[] = [
  { id: "act-001", type: "submission", description: "Submitted RCE via Deserialization vulnerability", actor: "Ana Garcia (@anagarcia)", actorType: "researcher", metadata: { submissionId: "sub-010", severity: "high" }, createdAt: "2025-01-13T04:15:00Z" },
  { id: "act-002", type: "submission", description: "Submitted Critical SQL Injection in User Search", actor: "Sarah Mitchell (@sarahacks)", actorType: "researcher", metadata: { submissionId: "sub-002", severity: "critical" }, createdAt: "2025-01-12T08:15:00Z" },
  { id: "act-003", type: "triage", description: "Moved to Triage: Container Escape vulnerability", actor: "System", actorType: "system", metadata: { submissionId: "sub-002" }, createdAt: "2025-01-12T08:30:00Z" },
  { id: "act-004", type: "submission", description: "Submitted SSRF via Webhook Configuration", actor: "Lisa Chang (@lisacsec)", actorType: "researcher", metadata: { submissionId: "sub-008", severity: "high" }, createdAt: "2025-01-12T13:45:00Z" },
  { id: "act-005", type: "resolution", description: "Resolved: IDOR in User Profile API", actor: "Security Team", actorType: "admin", metadata: { submissionId: "sub-004", bountyPaid: 1200 }, createdAt: "2025-01-08T16:30:00Z" },
  { id: "act-006", type: "payment", description: "Payment sent: $1,200 to Priya Sharma", actor: "System", actorType: "system", metadata: { paymentId: "pay-001" }, createdAt: "2025-01-10T10:00:00Z" },
  { id: "act-007", type: "comment", description: "Comment added to Container Escape report", actor: "Cloud Security Lead", actorType: "admin", metadata: { submissionId: "sub-003" }, createdAt: "2025-01-09T07:00:00Z" },
  { id: "act-008", type: "submission", description: "Submitted Stored XSS in Report Templates", actor: "Alex Chen (@alexsec)", actorType: "researcher", metadata: { submissionId: "sub-001", severity: "high" }, createdAt: "2025-01-10T14:32:00Z" }
];

// Vulnerability Categories
const vulnerabilityCategories = [
  { id: "cat-001", name: "Injection", icon: "code", count: 245, subcategories: ["SQL Injection", "NoSQL Injection", "Command Injection", "LDAP Injection"] },
  { id: "cat-002", name: "Cross-Site Scripting (XSS)", icon: "script", count: 189, subcategories: ["Stored XSS", "Reflected XSS", "DOM-based XSS"] },
  { id: "cat-003", name: "Broken Authentication", icon: "key", count: 134, subcategories: ["Credential Stuffing", "Weak Passwords", "Session Fixation"] },
  { id: "cat-004", name: "Sensitive Data Exposure", icon: "eye", count: 112, subcategories: ["PII Leakage", "Credential Storage", "Error Messages"] },
  { id: "cat-005", name: "Access Control Flaws", icon: "shield-off", count: 178, subcategories: ["IDOR", "Vertical Escalation", "Horizontal Escalation"] },
  { id: "cat-006", name: "Server-Side Request Forgery", icon: "globe", count: 67, subcategories: ["SSRF", "Internal Port Scan", "Metadata Access"] },
  { id: "cat-007", name: "Remote Code Execution", icon: "terminal", count: 45, subcategories: ["Deserialization RCE", "File Upload RCE", "Template Injection"] },
  { id: "cat-008", name: "Insecure Deserialization", icon: "file-json", count: 34, subcategories: ["Java Deserialization", "PHP Object Injection", "Python Pickle"] },
  { id: "cat-009", name: "Cross-Site Request Forgery", icon: "repeat", count: 56, subcategories: ["CSRF Token Missing", "Token Validation Weak"] },
  { id: "cat-010", name: "Cryptography Issues", icon: "lock", count: 43, subcategories: ["Weak Encryption", "Hardcoded Keys", "Certificate Issues"] },
  { id: "cat-011", name: "Business Logic Flaws", icon: "brain", count: 89, subcategories: ["Price Manipulation", "Race Conditions", "Bypass Workflows"] },
  { id: "cat-012", name: "Information Disclosure", icon: "info", count: 156, subcategories: ["Path Traversal", "Directory Listing", "Source Code Leak"] }
];

// Severity Classifications
const severities = [
  { level: "critical", label: "Critical", color: "#DC2626", cvssRange: "9.0-10.0", description: "Immediate risk of system compromise, data breach, or significant business impact", responseSLA: "4 hours", examples: ["Remote Code Execution", "SQL Injection with data exfiltration", "Authentication bypass with admin access"], bountyMultiplier: 3.0 },
  { level: "high", label: "High", color: "#EA580C", cvssRange: "7.0-8.9", description: "Significant vulnerability that could lead to substantial impact if exploited", responseSLA: "24 hours", examples: ["Stored XSS with elevated privileges", "SSRF accessing internal services", "IDOR exposing sensitive data"], bountyMultiplier: 2.0 },
  { level: "medium", label: "Medium", color: "#D97706", cvssRange: "4.0-6.9", description: "Moderate impact vulnerability requiring specific conditions or limited scope", responseSLA: "72 hours", examples: ["Reflected XSS", "Low-impact IDOR", "Missing security headers"], bountyMultiplier: 1.0 },
  { level: "low", label: "Low", color: "#65A30D", cvssRange: "0.1-3.9", description: "Minor security issue with limited impact or difficult exploitation", responseSLA: "7 days", examples: ["Information disclosure in comments", "Version disclosure", "Optional CSP missing"], bountyMultiplier: 0.5 },
  { level: "informational", label: "Informational", color: "#6B7280", cvssRange: "0.0", description: "Security best practice recommendations or non-vulnerability findings", responseSLA: "14 days", examples: ["Outdated libraries (no known exploit)", "Missing security policy", "Best practice suggestions"], bountyMultiplier: 0.0 }
];

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================

function jsonResponse(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json" }
  });
}

function errorResponse(message: string, status = 400) {
  return jsonResponse({ error: message }, status);
}

function getUrlParam(url: URL, param: string): string | null {
  return url.searchParams.get(param);
}

function getPathParam(url: URL, index: number): string | null {
  const parts = url.pathname.split("/").filter(Boolean);
  return parts[index] || null;
}

// ============================================================================
// ROUTE HANDLERS
// ============================================================================

// GET / - Service Info
function getServiceInfo() {
  return jsonResponse({
    name: "Bug Bounty Portal",
    version: "1.0.0",
    description: "Vulnerability Disclosure & Bounty Management Platform",
    port: PORT,
    endpoints: 25,
    documentation: "/docs",
    features: [
      "Program Management",
      "Vulnerability Submission & Triage",
      "Researcher Profiles & Leaderboard",
      "Bounty Payments",
      "Scope Management",
      "Analytics & Reporting"
    ]
  });
}

// GET /api/health - Health Check
function healthCheck() {
  return jsonResponse({
    status: "healthy",
    timestamp: new Date().toISOString(),
    uptime: process.uptime(),
    services: {
      database: "connected",
      cache: "connected",
      queue: "operational"
    },
    metrics: {
      totalPrograms: programs.length,
      totalSubmissions: submissions.length,
      totalResearchers: researchers.length,
      activeConnections: Math.floor(Math.random() * 50) + 10
    }
  });
}

// GET /api/programs - List bounty programs
function getPrograms(url: URL) {
  const status = getUrlParam(url, "status");
  const visibility = getUrlParam(url, "visibility");
  
  let filtered = [...programs];
  
  if (status) {
    filtered = filtered.filter(p => p.status === status);
  }
  if (visibility) {
    filtered = filtered.filter(p => p.visibility === visibility);
  }
  
  return jsonResponse({
    programs: filtered,
    total: filtered.length,
    filters: { status, visibility }
  });
}

// POST /api/programs/create - Create new program
async function createProgram(req: Request) {
  const body = await req.json();
  
  const newProgram: BountyProgram = {
    id: `prog-${String(programs.length + 1).padStart(3, "0")}`,
    name: body.name || "New Program",
    organization: body.organization || "Unknown",
    description: body.description || "",
    status: body.status || "upcoming",
    visibility: body.visibility || "private",
    startDate: body.startDate || new Date().toISOString().split("T")[0],
    endDate: body.endDate,
    budget: body.budget || 0,
    spent: 0,
    minBounty: body.minBounty || 100,
    maxBounty: body.maxBounty || 10000,
    targetsCount: 0,
    researchersCount: 0,
    submissionsCount: 0,
    resolvedCount: 0,
    avgTriageTime: 48,
    rules: body.rules || [],
    tags: body.tags || []
  };
  
  programs.push(newProgram);
  
  return jsonResponse({ 
    message: "Program created successfully", 
    program: newProgram 
  }, 201);
}

// GET /api/programs/:id - Program details
function getProgramDetails(url: URL) {
  const id = getPathParam(url, 3); // /api/programs/:id
  
  const program = programs.find(p => p.id === id);
  
  if (!program) {
    return errorResponse("Program not found", 404);
  }
  
  const programSubmissions = submissions.filter(s => s.programId === id);
  const programTargets = scopeTargets.filter(t => t.programId === id);
  const programBounties = bountyStructures.filter(b => b.programId === id);
  
  return jsonResponse({
    ...program,
    submissions: programSubmissions.slice(0, 10),
    submissionsCount: programSubmissions.length,
    targets: programTargets,
    bountyStructure: programBounties,
    recentActivity: activityFeed.filter(a => 
      programSubmissions.some(s => (a.metadata?.submissionId as string)?.startsWith("sub"))
    ).slice(0, 5)
  });
}

// PUT /api/programs/:id - Update program
async function updateProgram(req: Request, url: URL) {
  const id = getPathParam(url, 3);
  const body = await req.json();
  
  const programIndex = programs.findIndex(p => p.id === id);
  
  if (programIndex === -1) {
    return errorResponse("Program not found", 404);
  }
  
  programs[programIndex] = { ...programs[programIndex], ...body, id };
  
  return jsonResponse({
    message: "Program updated successfully",
    program: programs[programIndex]
  });
}

// GET /api/submissions - All vulnerability submissions
function getSubmissions(url: URL) {
  const status = getUrlParam(url, "status");
  const severity = getUrlParam(url, "severity");
  const programId = getUrlParam(url, "programId");
  const researcherId = getUrlParam(url, "researcherId");
  const page = parseInt(getUrlParam(url, "page") || "1");
  const limit = parseInt(getUrlParam(url, "limit") || "20");
  
  let filtered = [...submissions];
  
  if (status) {
    filtered = filtered.filter(s => s.status === status);
  }
  if (severity) {
    filtered = filtered.filter(s => s.severity === severity);
  }
  if (programId) {
    filtered = filtered.filter(s => s.programId === programId);
  }
  if (researcherId) {
    filtered = filtered.filter(s => s.researcherId === researcherId);
  }
  
  // Sort by submitted date descending
  filtered.sort((a, b) => new Date(b.submittedAt).getTime() - new Date(a.submittedAt).getTime());
  
  const start = (page - 1) * limit;
  const paginated = filtered.slice(start, start + limit);
  
  return jsonResponse({
    submissions: paginated,
    pagination: {
      page,
      limit,
      total: filtered.length,
      totalPages: Math.ceil(filtered.length / limit)
    },
    summary: {
      byStatus: {
        new: submissions.filter(s => s.status === "new").length,
        triage: submissions.filter(s => s.status === "triage").length,
        "in-review": submissions.filter(s => s.status === "in-review").length,
        confirmed: submissions.filter(s => s.status === "confirmed").length,
        resolved: submissions.filter(s => s.status === "resolved").length,
        duplicate: submissions.filter(s => s.status === "duplicate").length
      },
      bySeverity: {
        critical: submissions.filter(s => s.severity === "critical").length,
        high: submissions.filter(s => s.severity === "high").length,
        medium: submissions.filter(s => s.severity === "medium").length,
        low: submissions.filter(s => s.severity === "low").length,
        informational: submissions.filter(s => s.status === "informational").length
      }
    }
  });
}

// POST /api/submissions/submit - Submit vulnerability
async function submitVulnerability(req: Request) {
  const body = await req.json();
  
  const newSubmission: VulnerabilitySubmission = {
    id: `sub-${String(submissions.length + 1).padStart(3, "0")}`,
    programId: body.programId || "prog-001",
    programName: programs.find(p => p.id === body.programId)?.name || "Unknown Program",
    researcherId: body.researcherId || "res-unknown",
    researcherName: body.researcherName || "Anonymous",
    researcherHandle: body.researcherHandle || "@anonymous",
    title: body.title || "Untitled Vulnerability",
    description: body.description || "",
    category: body.category || "Other",
    severity: body.severity || "medium",
    cvssScore: body.cvssScore || 5.0,
    cvssVector: body.cvssVector || "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:L/A:N",
    status: "new",
    priority: body.priority || "p3",
    targetUrl: body.targetUrl || "",
    proofOfConcept: body.proofOfConcept,
    stepsToReproduce: body.stepsToReproduce,
    impact: body.impact || "",
    recommendation: body.recommendation,
    submittedAt: new Date().toISOString(),
    ttrHours: 0,
    isDuplicate: false,
    publicDisclosure: body.publicDisclosure || false,
    tags: body.tags || [],
    comments: [],
    attachments: body.attachments || []
  };
  
  submissions.unshift(newSubmission);
  
  return jsonResponse({
    message: "Vulnerability submitted successfully",
    submission: newSubmission
  }, 201);
}

// GET /api/submissions/:id - Submission details
function getSubmissionDetails(url: URL) {
  const id = getPathParam(url, 3);
  
  const submission = submissions.find(s => s.id === id);
  
  if (!submission) {
    return errorResponse("Submission not found", 404);
  }
  
  const researcher = researchers.find(r => r.id === submission.researcherId);
  const relatedSubmissions = submissions.filter(
    s => s.programId === submission.programId && 
         s.category === submission.category && 
         s.id !== submission.id
  ).slice(0, 5);
  
  return jsonResponse({
    ...submission,
    researcher,
    relatedSubmissions,
    timeline: generateTimeline(submission)
  });
}

// Generate timeline for a submission
function generateTimeline(submission: VulnerabilitySubmission) {
  const timeline = [];
  
  timeline.push({
    event: "Submitted",
    date: submission.submittedAt,
    description: `${submission.researcherName} submitted this vulnerability`
  });
  
  if (submission.triagedAt) {
    timeline.push({
      event: "Triaged",
      date: submission.triagedAt,
      description: "Submission reviewed by security team"
    });
  }
  
  if (submission.resolvedAt) {
    timeline.push({
      event: "Resolved",
      date: submission.resolvedAt,
      description: `Issue ${submission.status}. Bounty: $${submission.bountyAmount}`
    });
  }
  
  submission.comments.forEach(c => {
    timeline.push({
      event: c.isInternal ? "Internal Comment" : "Comment",
      date: c.createdAt,
      description: `${c.authorName}: ${c.content.substring(0, 100)}...`
    });
  });
  
  return timeline.sort((a, b) => new Date(b.date).getTime() - new Date(a.date).getTime());
}

// PUT /api/submissions/:id/status - Update submission status
async function updateSubmissionStatus(req: Request, url: URL) {
  const id = getPathParam(url, 3);
  const body = await req.json();
  
  const submissionIndex = submissions.findIndex(s => s.id === id);
  
  if (submissionIndex === -1) {
    return errorResponse("Submission not found", 404);
  }
  
  const oldStatus = submissions[submissionIndex].status;
  submissions[submissionIndex] = {
    ...submissions[submissionIndex],
    status: body.status || submissions[submissionIndex].status,
    ...(body.status === "resolved" ? { resolvedAt: new Date().toISOString() } : {}),
    ...(body.status === "triage" ? { triagedAt: new Date().toISOString() } : {})
  };
  
  return jsonResponse({
    message: "Submission status updated",
    previousStatus: oldStatus,
    newStatus: submissions[submissionIndex].status,
    submission: submissions[submissionIndex]
  });
}

// POST /api/submissions/:id/triage - Triage submission
async function triageSubmission(req: Request, url: URL) {
  const id = getPathParam(url, 3);
  const body = await req.json();
  
  const submissionIndex = submissions.findIndex(s => s.id === id);
  
  if (submissionIndex === -1) {
    return errorResponse("Submission not found", 404);
  }
  
  submissions[submissionIndex] = {
    ...submissions[submissionIndex],
    status: "triage",
    priority: body.priority || submissions[submissionIndex].priority,
    assignedTo: body.assignedTo,
    triagedAt: new Date().toISOString(),
    bountyAmount: calculateBounty(submissions[submissionIndex])
  };
  
  return jsonResponse({
    message: "Submission triaged successfully",
    submission: submissions[submissionIndex],
    suggestedBounty: submissions[submissionIndex].bountyAmount
  });
}

// Calculate bounty based on severity and other factors
function calculateBounty(submission: VulnerabilitySubmission): number {
  const baseBounties: Record<string, [number, number]> = {
    critical: [10000, 25000],
    high: [5000, 10000],
    medium: [1000, 5000],
    low: [200, 1000],
    informational: [0, 250]
  };
  
  const [min, max] = baseBounties[submission.severity] || baseBounties.medium;
  return Math.floor(Math.random() * (max - min) + min);
}

// GET /api/researchers - Registered researchers
function getResearchers(url: URL) {
  const sort = getUrlParam(url, "sort") || "rank";
  const specialization = getUrlParam(url, "specialization");
  
  let filtered = [...researchers];
  
  if (specialization) {
    filtered = filtered.filter(r => 
      r.specializations.some(s => s.toLowerCase().includes(specialization.toLowerCase()))
    );
  }
  
  if (sort === "earnings") {
    filtered.sort((a, b) => b.totalEarnings - a.totalEarnings);
  } else if (sort === "submissions") {
    filtered.sort((a, b) => b.totalSubmissions - a.totalSubmissions);
  } else {
    filtered.sort((a, b) => a.rank - b.rank);
  }
  
  return jsonResponse({
    researchers: filtered,
    total: filtered.length,
    topEarners: filtered.slice(0, 3).map(r => ({
      name: r.name,
      handle: r.handle,
      earnings: r.totalEarnings,
      rank: r.rank
    }))
  });
}

// GET /api/researchers/:id - Researcher profile/stats
function getResearcherProfile(url: URL) {
  const id = getPathParam(url, 3);
  
  const researcher = researchers.find(r => r.id === id);
  
  if (!researcher) {
    return errorResponse("Researcher not found", 404);
  }
  
  const researcherSubmissions = submissions.filter(s => s.researcherId === id);
  const recentSubmissions = researcherSubmissions.slice(0, 10);
  
  const statsBySeverity = {
    critical: researcherSubmissions.filter(s => s.severity === "critical").length,
    high: researcherSubmissions.filter(s => s.severity === "high").length,
    medium: researcherSubmissions.filter(s => s.severity === "medium").length,
    low: researcherSubmissions.filter(s => s.severity === "low").length,
    informational: researcherSubmissions.filter(s => s.status === "informational").length
  };
  
  const statsByCategory = {};
  researcherSubmissions.forEach(s => {
    statsByCategory[s.category] = (statsByCategory[s.category] || 0) + 1;
  });
  
  const monthlyStats = {};
  researcherSubmissions.forEach(s => {
    const month = s.submittedAt.substring(0, 7);
    monthlyStats[month] = (monthlyStats[month] || 0) + 1;
  });
  
  return jsonResponse({
    ...researcher,
    stats: {
      totalSubmissions: researcherSubmissions.length,
      acceptedSubmissions: researcherSubmissions.filter(s => 
        ["confirmed", "resolved"].includes(s.status)
      ).length,
      acceptanceRate: ((researcherSubmissions.filter(s => 
        ["confirmed", "resolved"].includes(s.status)
      ).length / researcherSubmissions.length) * 100).toFixed(1),
      totalBountyEarned: researcherSubmissions.reduce((sum, s) => sum + (s.bountyAmount || 0), 0),
      avgResponseTime: (researcherSubmissions.reduce((sum, s) => sum + s.ttrHours, 0) / researcherSubmissions.length).toFixed(1)
    },
    bySeverity: statsBySeverity,
    byCategory: statsByCategory,
    monthlyActivity: monthlyStats,
    recentSubmissions,
    achievements: generateAchievements(researcher)
  });
}

function generateAchievements(researcher: Researcher) {
  const achievements = [];
  
  if (researcher.totalEarnings >= 100000) {
    achievements.push({ id: "ach-100k", name: "Century Club", description: "Earned over $100,000 in bounties", icon: "trophy" });
  }
  if (researcher.acceptedSubmissions >= 50) {
    achievements.push({ id: "ach-50rep", name: "Prolific Hunter", description: "50+ accepted reports", icon: "target" });
  }
  if (researcher.specializations.includes("RCE")) {
    achievements.push({ id: "ach-rce", name: "Code Breaker", description: "Found RCE vulnerabilities", icon: "terminal" });
  }
  if (researcher.badges.includes("critical-finder")) {
    achievements.push({ id: "ach-critical", name: "Critical Mind", description: "Found critical severity bugs", icon: "alert-triangle" });
  }
  
  return achievements;
}

// GET /api/scope/targets - In-scope targets
function getScopeTargets(url: URL) {
  const programId = getUrlParam(url, "programId");
  const inScope = getUrlParam(url, "inScope");
  
  let filtered = [...scopeTargets];
  
  if (programId) {
    filtered = filtered.filter(t => t.programId === programId);
  }
  if (inScope !== null) {
    filtered = filtered.filter(t => t.inScope === (inScope === "true"));
  }
  
  return jsonResponse({
    targets: filtered,
    total: filtered.length,
    summary: {
      inScope: filtered.filter(t => t.inScope).length,
      outOfScope: filtered.filter(t => !t.inScope).length,
      byType: {
        web: filtered.filter(t => t.type === "web").length,
        api: filtered.filter(t => t.type === "api").length,
        mobile: filtered.filter(t => t.type === "mobile").length,
        hardware: filtered.filter(t => t.type === "hardware").length,
        network: filtered.filter(t => t.type === "network").length
      }
    }
  });
}

// POST /api/scope/add - Add target to scope
async function addTargetToScope(req: Request) {
  const body = await req.json();
  
  const newTarget: ScopeTarget = {
    id: `scope-${String(scopeTargets.length + 1).padStart(3, "0")}`,
    programId: body.programId || "prog-001",
    type: body.type || "web",
    name: body.name || "New Target",
    url: body.url || "",
    description: body.description || "",
    inScope: body.inScope !== false,
    outOfScopeReasons: body.outOfScopeReasons,
    attributes: body.attributes || {
      authenticationRequired: false,
      testAccountProvided: false,
      rateLimiting: false,
      wafProtected: false,
      thirdParty: false
    },
    findingsCount: 0
  };
  
  scopeTargets.push(newTarget);
  
  return jsonResponse({
    message: "Target added to scope",
    target: newTarget
  }, 201);
}

// GET /api/rewards/bounties - Bounty structure
function getBountyStructures(url: URL) {
  const programId = getUrlParam(url, "programId");
  
  let filtered = [...bountyStructures];
  
  if (programId) {
    filtered = filtered.filter(b => b.programId === programId);
  }
  
  return jsonResponse({
    bounties: filtered,
    total: filtered.length,
    summary: {
      totalBudget: programs.reduce((sum, p) => sum + p.budget, 0),
      totalSpent: programs.reduce((sum, p) => sum + p.spent, 0),
      remainingBudget: programs.reduce((sum, p) => sum + p.budget - p.spent, 0),
      averagePayout: payments.filter(p => p.status === "paid").reduce((sum, p) => sum + p.amount, 0) / payments.filter(p => p.status === "paid").length || 0
    }
  });
}

// POST /api/rewards/pay - Process bounty payment
async function processPayment(req: Request) {
  const body = await req.json();
  
  const submission = submissions.find(s => s.id === body.submissionId);
  
  if (!submission) {
    return errorResponse("Submission not found", 404);
  }
  
  const newPayment: Payment = {
    id: `pay-${String(payments.length + 1).padStart(3, "0")}`,
    submissionId: body.submissionId,
    researcherId: submission.researcherId,
    researcherName: submission.researcherName,
    amount: body.amount || submission.bountyAmount || 0,
    currency: body.currency || "USD",
    status: "pending",
    method: body.method || "PayPal",
    notes: body.notes,
    createdAt: new Date().toISOString()
  };
  
  payments.push(newPayment);
  
  // Update submission bounty status
  submission.bountyStatus = "pending";
  submission.bountyAmount = newPayment.amount;
  
  return jsonResponse({
    message: "Payment initiated",
    payment: newPayment,
    nextSteps: [
      "Payment pending approval",
      "Researcher will receive notification upon processing",
      "Expected processing time: 3-5 business days"
    ]
  }, 201);
}

// GET /api/leaderboard - Top researchers ranking
function getLeaderboard(url: URL) {
  const period = getUrlParam(url, "period") || "all-time";
  const limit = parseInt(getUrlParam(url, "limit") || "10");
  
  let leaderboard = [...researchers];
  
  // Sort by total earnings
  leaderboard.sort((a, b) => b.totalEarnings - a.totalEarnings);
  
  // Add rank positions
  const ranked = leaderboard.map((r, i) => ({
    ...r,
    position: i + 1,
    trend: Math.random() > 0.5 ? "up" : "down",
    trendChange: Math.floor(Math.random() * 5) + 1
  }));
  
  return jsonResponse({
    leaderboard: ranked.slice(0, limit),
    period,
    statistics: {
      totalResearchers: researchers.length,
      totalPayouts: researchers.reduce((sum, r) => sum + r.totalEarnings, 0),
      averageEarnings: researchers.reduce((sum, r) => sum + r.totalEarnings, 0) / researchers.length,
      topEarner: ranked[0]?.name || "N/A",
      topEarning: ranked[0]?.totalEarnings || 0
    },
    categories: {
      topWebHunters: [...researchers].filter(r => r.specializations.includes("XSS") || r.specializations.includes("SQLi")).sort((a, b) => b.totalEarnings - a.totalEarnings).slice(0, 3),
      topCloudHunters: [...researchers].filter(r => r.specializations.includes("Kubernetes") || r.specializations.includes("Cloud")).sort((a, b) => b.totalEarnings - a.totalEarnings).slice(0, 3),
      topMobileHunters: [...researchers].filter(r => r.specializations.includes("iOS") || r.specializations.includes("Android")).sort((a, b) => b.totalEarnings - a.totalEarnings).slice(0, 3)
    }
  });
}

// GET /api/reports/program - Program performance report
function getProgramReport(url: URL) {
  const programId = getUrlParam(url, "programId") || "prog-001";
  
  const program = programs.find(p => p.id === programId);
  const programSubmissions = submissions.filter(s => s.programId === programId);
  
  if (!program) {
    return errorResponse("Program not found", 404);
  }
  
  const severityDistribution = {
    critical: programSubmissions.filter(s => s.severity === "critical").length,
    high: programSubmissions.filter(s => s.severity === "high").length,
    medium: programSubmissions.filter(s => s.severity === "medium").length,
    low: programSubmissions.filter(s => s.severity === "low").length,
    informational: programSubmissions.filter(s => s.severity === "informational").length
  };
  
  const statusDistribution = {
    new: programSubmissions.filter(s => s.status === "new").length,
    triage: programSubmissions.filter(s => s.status === "triage").length,
    "in-review": programSubmissions.filter(s => s.status === "in-review").length,
    confirmed: programSubmissions.filter(s => s.status === "confirmed").length,
    resolved: programSubmissions.filter(s => s.status === "resolved").length,
    duplicate: programSubmissions.filter(s => s.status === "duplicate").length,
    "not-applicable": programSubmissions.filter(s => s.status === "not-applicable").length
  };
  
  const categoryDistribution = {};
  programSubmissions.forEach(s => {
    categoryDistribution[s.category] = (categoryDistribution[s.category] || 0) + 1;
  });
  
  const avgTTR = programSubmissions.reduce((sum, s) => sum + s.ttrHours, 0) / programSubmissions.length || 0;
  const totalBounties = programSubmissions.reduce((sum, s) => sum + (s.bountyAmount || 0), 0);
  
  // Monthly trends (mock data)
  const monthlyTrends = [];
  for (let i = 5; i >= 0; i--) {
    const d = new Date();
    d.setMonth(d.getMonth() - i);
    const monthKey = d.toISOString().substring(0, 7);
    monthlyTrends.push({
      month: monthKey,
      submissions: Math.floor(Math.random() * 50) + 20,
      resolved: Math.floor(Math.random() * 40) + 15,
      bounties: Math.floor(Math.random() * 50000) + 10000
    });
  }
  
  return jsonResponse({
    program: {
      id: program.id,
      name: program.name,
      organization: program.organization
    },
    overview: {
      totalSubmissions: programSubmissions.length,
      resolvedCount: programSubmissions.filter(s => s.status === "resolved").length,
      resolutionRate: ((programSubmissions.filter(s => s.status === "resolved").length / programSubmissions.length) * 100).toFixed(1),
      duplicateRate: ((programSubmissions.filter(s => s.isDuplicate).length / programSubmissions.length) * 100).toFixed(1),
      avgTTR: avgTTR.toFixed(1),
      totalBountiesPaid: totalBounties,
      avgBounty: (totalBounties / programSubmissions.filter(s => s.bountyAmount && s.bountyAmount > 0).length).toFixed(0)
    },
    severityDistribution,
    statusDistribution,
    categoryDistribution,
    topResearchers: programSubmissions
      .map(s => ({ name: s.researcherName, handle: s.researcherHandle }))
      .reduce((acc, curr) => {
        acc[curr.handle] = (acc[curr.handle] || 0) + 1;
        return acc;
      }, {} as Record<string, number>),
    monthlyTrends,
    recommendations: generateRecommendations(severityDistribution, statusDistribution)
  });
}

function generateRecommendations(severity: Record<string, number>, status: Record<string, number>): string[] {
  const recs = [];
  
  if (severity.critical > 5) {
    recs.push("Consider increasing investment in preventive security measures - high volume of critical findings");
  }
  if (status.new > 10) {
    recs.push("Triage backlog detected - consider adding more reviewers or automating initial assessment");
  }
  if (status.duplicate > status.resolved * 0.3) {
    recs.push("High duplicate rate - improve scope documentation and known issues list");
  }
  recs.push("Continue engaging with top performers through bonuses and recognition");
  
  return recs;
}

// GET /api/reports/monthly - Monthly summary
function getMonthlyReport(url: URL) {
  const year = parseInt(getUrlParam(url, "year") || new Date().getFullYear().toString());
  const month = parseInt(getUrlParam(url, "month") || (new Date().getMonth() + 1).toString());
  
  // Generate mock monthly data
  const monthSubmissions = submissions.filter(s => {
    const d = new Date(s.submittedAt);
    return d.getFullYear() === year && d.getMonth() + 1 === month;
  });
  
  return jsonResponse({
    period: `${year}-${String(month).padStart(2, "0")}`,
    summary: {
      totalSubmissions: monthSubmissions.length || Math.floor(Math.random() * 80) + 40,
      newResearchers: Math.floor(Math.random() * 20) + 5,
      totalBountiesPaid: Math.floor(Math.random() * 150000) + 50000,
      avgTTR: (Math.random() * 48 + 12).toFixed(1),
      resolutionRate: (Math.random() * 20 + 70).toFixed(1)
    },
    byProgram: programs.map(p => ({
      programId: p.id,
      programName: p.name,
      submissions: Math.floor(Math.random() * 30) + 5,
      resolved: Math.floor(Math.random() * 25) + 3,
      bounties: Math.floor(Math.random() * 30000) + 2000
    })),
    bySeverity: {
      critical: Math.floor(Math.random() * 5),
      high: Math.floor(Math.random() * 15) + 5,
      medium: Math.floor(Math.random() * 25) + 10,
      low: Math.floor(Math.random() * 20) + 10,
      informational: Math.floor(Math.random() * 15) + 5
    },
    topFindings: submissions.slice(0, 5).map(s => ({
      id: s.id,
      title: s.title,
      severity: s.severity,
      bounty: s.bountyAmount,
      researcher: s.researcherHandle
    })),
    comparisonWithLastMonth: {
      submissionsChange: (Math.random() * 30 - 10).toFixed(1),
      bountiesChange: (Math.random() * 40 - 10).toFixed(1),
      resolutionRateChange: (Math.random() * 10 - 3).toFixed(1)
    }
  });
}

// GET /api/categories - Vulnerability categories
function getCategories() {
  return jsonResponse({
    categories: vulnerabilityCategories,
    total: vulnerabilityCategories.length,
    mostCommon: vulnerabilityCategories.sort((a, b) => b.count - a.count)[0]
  });
}

// GET /api/severities - Severity classifications
function getSeverities() {
  return jsonResponse({
    severities,
    defaultCriteria: {
      critical: "Immediate system compromise, data breach, or significant business impact",
      high: "Significant impact requiring urgent attention",
      moderate: "Important issue with limited scope or exploitation difficulty",
      low: "Minor issue with minimal security impact",
      informational: "Best practice suggestion or non-vulnerability finding"
    }
  });
}

// POST /api/duplicates/check - Check for duplicates
async function checkDuplicates(req: Request) {
  const body = await req.json();
  
  const { title, description, targetUrl, programId } = body;
  
  const potentialDuplicates = submissions.filter(s => {
    if (programId && s.programId !== programId) return false;
    
    let score = 0;
    
    // Title similarity (simple keyword matching)
    if (title) {
      const titleWords = title.toLowerCase().split(/\s+/);
      const existingWords = s.title.toLowerCase().split(/\s+/);
      const commonWords = titleWords.filter(w => existingWords.includes(w));
      score += commonWords.length * 2;
    }
    
    // Target URL match
    if (targetUrl && s.targetUrl) {
      try {
        const url1 = new URL(targetUrl);
        const url2 = new URL(s.targetUrl);
        if (url1.hostname === url2.hostname) score += 5;
        if (url1.pathname === url2.pathname) score += 5;
      } catch {}
    }
    
    // Category similarity would go here with NLP
    
    return score >= 5;
  }).map(s => ({
    id: s.id,
    title: s.title,
    status: s.status,
    severity: s.severity,
    submittedAt: s.submittedAt,
    researcher: s.researcherHandle,
    similarityScore: Math.floor(Math.random() * 30) + 60
  })).sort((a, b) => b.similarityScore - a.similarityScore);
  
  return jsonResponse({
    isPotentialDuplicate: potentialDuplicates.length > 0,
    potentialDuplicates,
    confidence: potentialDuplicates.length > 0 ? "medium" : "low",
    recommendation: potentialDuplicates.length > 0 
      ? "Review similar reports before submitting to avoid duplicate classification"
      : "No obvious duplicates found. Proceed with submission."
  });
}

// GET /api/notifications - User notifications
function getNotifications(url: URL) {
  const unreadOnly = getUrlParam(url, "unreadOnly");
  
  let filtered = [...notifications];
  
  if (unreadOnly === "true") {
    filtered = filtered.filter(n => !n.read);
  }
  
  return jsonResponse({
    notifications: filtered.sort((a, b) => 
      new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime()
    ),
    total: notifications.length,
    unread: notifications.filter(n => !n.read).length
  });
}

// GET /api/activity/feed - Recent activity feed
function getActivityFeed(url: URL) {
  const limit = parseInt(getUrlParam(url, "limit") || "20");
  const type = getUrlParam(url, "type");
  
  let filtered = [...activityFeed];
  
  if (type) {
    filtered = filtered.filter(a => a.type === type);
  }
  
  return jsonResponse({
    activities: filtered.slice(0, limit),
    total: activityFeed.length,
    summary: {
      today: activityFeed.filter(a => {
        const today = new Date().toISOString().split("T")[0];
        return a.createdAt.startsWith(today);
      }).length,
      thisWeek: activityFeed.filter(a => {
        const weekAgo = new Date();
        weekAgo.setDate(weekAgo.getDate() - 7);
        return new Date(a.createdAt) > weekAgo;
      }).length
    }
  });
}

// GET /api/stats/dashboard - Dashboard statistics
function getDashboardStats() {
  const now = new Date();
  const thirtyDaysAgo = new Date(now.getTime() - 30 * 24 * 60 * 60 * 1000);
  
  const recentSubmissions = submissions.filter(s => new Date(s.submittedAt) > thirtyDaysAgo);
  const criticalOpen = submissions.filter(s => 
    s.severity === "critical" && !["resolved", "duplicate", "not-applicable"].includes(s.status)
  );
  
  return jsonResponse({
    overview: {
      totalPrograms: programs.filter(p => p.status === "active").length,
      totalSubmissions: submissions.length,
      totalResearchers: researchers.length,
      totalBountiesPaid: payments.filter(p => p.status === "paid").reduce((sum, p) => sum + p.amount, 0),
      avgResolutionTime: (submissions.filter(s => s.ttrHours > 0).reduce((sum, s) => sum + s.ttrHours, 0) / submissions.filter(s => s.ttrHours > 0).length).toFixed(1)
    },
    recentActivity: {
      submissionsLast30Days: recentSubmissions.length,
      newSubmissionsToday: submissions.filter(s => s.submittedAt.startsWith(now.toISOString().split("T")[0])).length,
      pendingTriage: submissions.filter(s => s.status === "new").length,
      inReview: submissions.filter(s => s.status === "in-review").length
    },
    alerts: {
      criticalOpen: criticalOpen.length,
      overdueTriages: submissions.filter(s => s.status === "new" && new Date(s.submittedAt) < thirtyDaysAgo).length,
      pendingPayments: payments.filter(p => p.status === "pending" || p.status === "approved").length
    },
    performance: {
      avgTTR: {
        value: 28.5,
        unit: "hours",
        trend: "improving",
        change: "-12%"
      },
      duplicateRate: {
        value: 15.2,
        unit: "%",
        trend: "stable",
        change: "+0.5%"
      },
      researcherSatisfaction: {
        value: 4.6,
        unit: "/5",
        trend: "improving",
        change: "+0.2"
      },
      firstResponseTime: {
        value: 18.3,
        unit: "hours",
        trend: "improving",
        change: "-8%"
      }
    },
    topVulnerabilities: Object.entries(
      submissions.reduce((acc, s) => {
        acc[s.category] = (acc[s.category] || 0) + 1;
        return acc;
      }, {} as Record<string, number>)
    )
      .sort(([, a], [, b]) => b - a)
      .slice(0, 5)
      .map(([category, count]) => ({ category, count })),
    programHealth: programs.map(p => ({
      id: p.id,
      name: p.name,
      status: p.status,
      budgetUtilization: ((p.spent / p.budget) * 100).toFixed(1),
      activeResearchers: p.researchersCount,
      pendingSubmissions: submissions.filter(s => s.programId === p.id && !["resolved", "duplicate"].includes(s.status)).length
    }))
  });
}

// ============================================================================
// ROUTER
// ============================================================================

const router = {
  "GET /": getServiceInfo,
  "GET /api/health": healthCheck,
  "GET /api/programs": getPrograms,
  "POST /api/programs/create": createProgram,
  "GET /api/programs/:id": getProgramDetails,
  "PUT /api/programs/:id": updateProgram,
  "GET /api/submissions": getSubmissions,
  "POST /api/submissions/submit": submitVulnerability,
  "GET /api/submissions/:id": getSubmissionDetails,
  "PUT /api/submissions/:id/status": updateSubmissionStatus,
  "POST /api/submissions/:id/triage": triageSubmission,
  "GET /api/researchers": getResearchers,
  "GET /api/researchers/:id": getResearcherProfile,
  "GET /api/scope/targets": getScopeTargets,
  "POST /api/scope/add": addTargetToScope,
  "GET /api/rewards/bounties": getBountyStructures,
  "POST /api/rewards/pay": processPayment,
  "GET /api/leaderboard": getLeaderboard,
  "GET /api/reports/program": getProgramReport,
  "GET /api/reports/monthly": getMonthlyReport,
  "GET /api/categories": getCategories,
  "GET /api/severities": getSeverities,
  "POST /api/duplicates/check": checkDuplicates,
  "GET /api/notifications": getNotifications,
  "GET /api/activity/feed": getActivityFeed,
  "GET /api/stats/dashboard": getDashboardStats
};

// ============================================================================
// SERVER
// ============================================================================

console.log(`🔓 Bug Bounty Portal starting on port ${PORT}...`);

serve({
  port: PORT,
  async fetch(req: Request) {
    const url = new URL(req.url);
    const path = url.pathname;
    const method = req.method;
    
    // CORS headers
    const corsHeaders = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Content-Type": "application/json"
    };
    
    // Handle CORS preflight
    if (method === "OPTIONS") {
      return new Response(null, { headers: corsHeaders });
    }
    
    console.log(`${method} ${path}`);
    
    // Route matching
    // Exact matches first
    const exactKey = `${method} ${path}`;
    if (router[exactKey as keyof typeof router]) {
      const handler = router[exactKey as keyof typeof router];
      return (handler as Function)(req, url);
    }
    
    // Parameterized routes
    const routes = Object.keys(router);
    for (const route of routes) {
      const [routeMethod, routePath] = route.split(" ");
      if (routeMethod !== method) continue;
      
      // Convert route pattern to regex
      const pattern = routePath
        .replace(/:[^/]+/g, "[^/]+")
        .replace(/\//g, "\\/");
      
      const regex = new RegExp(`^${pattern}$`);
      
      if (regex.test(path)) {
        const handler = router[route as keyof typeof router];
        const response = (handler as Function)(req, url);
        
        // Add CORS headers to response
        const clonedResponse = await response;
        const newResponse = new Response(clonedResponse.body, {
          status: clonedResponse.status,
          headers: corsHeaders
        });
        return newResponse;
      }
    }
    
    // 404
    return jsonResponse({
      error: "Not Found",
      message: `No route found for ${method} ${path}`,
      availableEndpoints: Object.keys(router)
    }, 404);
  }
});

console.log(`
╔═══════════════════════════════════════════════════════════╗
║                                                           ║
║   🔒 BUG BOUNTY PORTAL                                    ║
║   ─────────────────────────────────────                   ║
║   Vulnerability Disclosure & Bounty Management            ║
║                                                           ║
║   Endpoints: 25+                                          ║
║   Port: ${PORT}                                              ║
║   Status: Running                                         ║
║                                                           ║
║   Features:                                               ║
║   • Program Management                                    ║
║   • Vulnerability Submission & Triage                     ║
║   • Researcher Profiles & Leaderboard                     ║
║   • Bounty Payments                                       ║
║   • Analytics & Reporting                                 ║
║                                                           ║
╚═══════════════════════════════════════════════════════════╝
`);
