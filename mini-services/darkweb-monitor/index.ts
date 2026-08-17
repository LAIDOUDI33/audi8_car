/**
 * Dark Web Monitor Service
 * Port: 3183
 * 
 * Comprehensive dark web monitoring and credential leak detection system.
 * Provides real-time monitoring of email addresses, domains, and keywords
 * across dark web sources, paste sites, and breach databases.
 */

import { serve } from "bun";

const PORT = 3183;

// ===== IN-MEMORY DATA STORES =====

interface Monitor {
  id: string;
  type: 'email' | 'domain' | 'keyword';
  value: string;
  status: 'active' | 'paused' | 'error';
  createdAt: string;
  lastChecked: string;
  alertCount: number;
}

interface Alert {
  id: string;
  monitorId: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  title: string;
  description: string;
  source: string;
  isRead: boolean;
  createdAt: string;
  data?: Record<string, unknown>;
}

interface CredentialLeak {
  id: string;
  email: string;
  username?: string;
  passwordHash: string;
  hashType: string;
  breachId: string;
  breachName: string;
  exposedData: string[];
  discoveredAt: string;
  verified: boolean;
  riskScore: number;
}

interface DataBreach {
  id: string;
  name: string;
  description: string;
  date: string;
  recordsCount: number;
  dataTypes: string[];
  severity: 'critical' | 'high' | 'medium';
  status: 'verified' | 'unverified' | 'ongoing';
  source: string;
  url?: string;
  affectedDomains: string[];
}

interface PasteFinding {
  id: string;
  title: string;
  content: string;
  source: string;
  url: string;
  foundAt: string;
  keywords: string[];
  emails: string[];
  riskLevel: 'critical' | 'high' | 'medium' | 'low';
}

interface DarkWebListing {
  id: string;
  marketplace: string;
  category: string;
  title: string;
  description: string;
  price: string;
  currency: string;
  seller: string;
  rating: number;
  listedAt: string;
  dataTypes: string[];
  sampleData?: string;
}

// Initialize mock data stores
let monitors: Monitor[] = [
  { id: 'mon-001', type: 'email', value: 'security@company.com', status: 'active', createdAt: '2024-12-01T10:00:00Z', lastChecked: '2025-01-15T08:30:00Z', alertCount: 2 },
  { id: 'mon-002', type: 'email', value: 'admin@company.com', status: 'active', createdAt: '2024-12-05T14:20:00Z', lastChecked: '2025-01-15T08:25:00Z', alertCount: 1 },
  { id: 'mon-003', type: 'domain', value: 'company.com', status: 'active', createdAt: '2024-11-15T09:00:00Z', lastChecked: '2025-01-15T07:00:00Z', alertCount: 5 },
  { id: 'mon-004', type: 'keyword', value: 'CompanySecretProject', status: 'active', createdAt: '2024-12-10T16:45:00Z', lastChecked: '2025-01-15T06:30:00Z', alertCount: 0 },
  { id: 'mon-005', type: 'keyword', value: 'internal_api_key', status: 'paused', createdAt: '2024-12-20T11:00:00Z', lastChecked: '2025-01-10T12:00:00Z', alertCount: 1 },
];

let alerts: Alert[] = [
  {
    id: 'alert-001',
    monitorId: 'mon-001',
    severity: 'critical',
    title: 'Credential Leak Detected',
    description: 'Email security@company.com found in LinkedIn 2021 breach database with exposed password hash.',
    source: 'Breach Database',
    isRead: false,
    createdAt: '2025-01-15T08:30:00Z',
    data: { breachId: 'breach-001', hashType: 'SHA-256' }
  },
  {
    id: 'alert-002',
    monitorId: 'mon-003',
    severity: 'high',
    title: 'Domain Credentials on Paste Site',
    description: 'Multiple company.com credentials discovered on Pastebin paste with ID #a8f7d2.',
    source: 'Paste Site Monitor',
    isRead: false,
    createdAt: '2025-01-14T22:15:00Z',
    data: { pasteId: 'paste-001', url: 'https://pastebin.com/a8f7d2' }
  },
  {
    id: 'alert-003',
    monitorId: 'mon-002',
    severity: 'high',
    title: 'Admin Email in Breach',
    description: 'admin@company.com credentials found in Adobe 2013 breach (150M records).',
    source: 'Breach Database',
    isRead: true,
    createdAt: '2025-01-13T14:20:00Z',
    data: { breachId: 'breach-002' }
  },
  {
    id: 'alert-004',
    monitorId: 'mon-003',
    severity: 'medium',
    title: 'Dark Web Marketplace Listing',
    description: 'Potential company data listed on Empire Marketplace under "Enterprise Databases" category.',
    source: 'Dark Web Crawler',
    isRead: false,
    createdAt: '2025-01-12T18:45:00Z',
    data: { listingId: 'dw-001', marketplace: 'Empire' }
  },
  {
    id: 'alert-005',
    monitorId: 'mon-005',
    severity: 'medium',
    title: 'Keyword Match in Code Repository',
    description: 'Keyword "internal_api_key" found in public GitHub repository (since removed).',
    source: 'Code Scanner',
    isRead: true,
    createdAt: '2025-01-10T12:00:00Z',
    data: { repoUrl: 'https://github.com/user/repo' }
  },
  {
    id: 'alert-006',
    monitorId: 'mon-001',
    severity: 'low',
    title: 'Email Found in Spam List',
    description: 'Email appears in publicly available spam email list from 2023.',
    source: 'OSINT Database',
    isRead: true,
    createdAt: '2025-01-08T09:30:00Z'
  },
];

let credentialLeaks: CredentialLeak[] = [
  {
    id: 'leak-001',
    email: 'security@company.com',
    username: 'secadmin',
    passwordHash: '5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8',
    hashType: 'SHA-256',
    breachId: 'breach-001',
    breachName: 'LinkedIn 2021',
    exposedData: ['Email', 'Password Hash', 'Name', 'Phone Number'],
    discoveredAt: '2025-01-15T08:30:00Z',
    verified: true,
    riskScore: 85
  },
  {
    id: 'leak-002',
    email: 'admin@company.com',
    passwordHash: 'e36f85538b91b2c80c2df9ffbc7af985c95d6ec0be58684fc13ce6c9d1bd4ab6',
    hashType: 'SHA-256',
    breachId: 'breach-002',
    breachName: 'Adobe 2013',
    exposedData: ['Email', 'Password Hint', 'Username'],
    discoveredAt: '2025-01-13T14:20:00Z',
    verified: true,
    riskScore: 92
  },
  {
    id: 'leak-003',
    email: 'john.doe@company.com',
    passwordHash: '2c6a6c4f3d0e6b8c1a5f9e2d4b7a0c3e6f8a1b5d9e2c4f7a0b3d6e9c2f5a8b1',
    hashType: 'SHA-256',
    breachId: 'breach-003',
    breachName: 'Dropbox 2012',
    exposedData: ['Email', 'Password Hash'],
    discoveredAt: '2025-01-12T10:15:00Z',
    verified: false,
    riskScore: 78
  },
  {
    id: 'leak-004',
    email: 'devops@company.com',
    username: 'devopstech',
    passwordHash: 'bf31a5dabd7e508864c1374fb3b3edc44c1b21e2c3f4d5a6b7c8d9e0f1a2b3c4',
    hashType: 'SHA-256',
    breachId: 'breach-004',
    breachName: 'Collection #1-5',
    exposedData: ['Email', 'Password', 'IP Address', 'Location'],
    discoveredAt: '2025-01-11T16:45:00Z',
    verified: true,
    riskScore: 95
  },
  {
    id: 'leak-005',
    email: 'hr@company.com',
    passwordHash: 'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2',
    hashType: 'SHA-256',
    breachId: 'breach-005',
    breachName: 'Facebook 2021',
    exposedData: ['Email', 'Phone', 'Name', 'Birth Date', 'Location'],
    discoveredAt: '2025-01-10T09:00:00Z',
    verified: true,
    riskScore: 72
  },
];

let dataBreaches: DataBreach[] = [
  {
    id: 'breach-001',
    name: 'LinkedIn 2021',
    description: 'Massive data scrape affecting over 700 million LinkedIn users. Data included email addresses, phone numbers, professional details, and geolocation records.',
    date: '2021-06-22',
    recordsCount: 700000000,
    dataTypes: ['Email', 'Phone Number', 'Professional Title', 'Company', 'Geolocation'],
    severity: 'high',
    status: 'verified',
    source: 'Private Database Sale',
    affectedDomains: ['linkedin.com']
  },
  {
    id: 'breach-002',
    name: 'Adobe 2013',
    description: 'One of the largest breaches in history affecting 153 million Adobe accounts. Source code, customer data, and payment information were compromised.',
    date: '2013-10-04',
    recordsCount: 153000000,
    dataTypes: ['Email', 'Password Hint', 'Username', 'Credit Card (partial)', 'Encryption Key'],
    severity: 'critical',
    status: 'verified',
    source: 'Security Researcher Disclosure',
    affectedDomains: ['adobe.com']
  },
  {
    id: 'breach-003',
    name: 'Dropbox 2012',
    description: 'Credential stuffing attack led to exposure of 68 million user account credentials stored using bcrypt hashing.',
    date: '2012-07-01',
    recordsCount: 68000000,
    dataTypes: ['Email', 'Password Hash (bcrypt)'],
    severity: 'high',
    status: 'verified',
    source: 'Internal Investigation',
    affectedDomains: ['dropbox.com']
  },
  {
    id: 'breach-004',
    name: 'Collection #1-5',
    description: 'Massive compilation of credential breaches aggregating billions of records from thousands of sources. The largest known credential dump to date.',
    date: '2019-01-17',
    recordsCount: 2500000000,
    dataTypes: ['Email', 'Password', 'IP Address', 'Location Data', 'Database Names'],
    severity: 'critical',
    status: 'verified',
    source: 'MEGA Cloud Storage',
    affectedDomains: ['multiple-thousands']
  },
  {
    id: 'breach-005',
    name: 'Facebook 2021',
    description: 'Personal data of 533 million Facebook users scraped from vulnerability in contact importer feature. Phone numbers and other PII exposed.',
    date: '2021-04-03',
    recordsCount: 533000000,
    dataTypes: ['Phone Number', 'Facebook ID', 'Full Name', 'Location', 'Birth Date', 'Email (partial)'],
    severity: 'high',
    status: 'verified',
    source: 'Hacking Forum Post',
    affectedDomains: ['facebook.com']
  },
  {
    id: 'breach-006',
    name: 'Twitter 2022',
    description: '5.4 million Twitter accounts scraped through API vulnerability before patching. Email addresses and phone numbers exposed.',
    date: '2022-07-22',
    recordsCount: 5400000,
    dataTypes: ['Email', 'Phone Number', 'Twitter Handle', 'Follower Count', 'Account Creation Date'],
    severity: 'high',
    status: 'verified',
    source: 'Breached Forums',
    affectedDomains: ['twitter.com']
  },
  {
    id: 'breach-007',
    name: 'Equifax 2017',
    description: 'One of the most damaging breaches exposing sensitive financial information of 147 million Americans including SSNs and credit data.',
    date: '2017-07-29',
    recordsCount: 147000000,
    dataTypes: ['Social Security Number', 'Name', 'Address', 'Driver License', 'Credit Card Numbers', 'Dispute Documents'],
    severity: 'critical',
    status: 'verified',
    source: 'SEC Filing',
    affectedDomains: ['equifax.com']
  },
  {
    id: 'breach-008',
    name: 'Yahoo! All Time',
    description: 'Cumulative breaches affecting all 3 billion Yahoo user accounts. Multiple incidents between 2013-2016.',
    date: '2016-12-14',
    recordsCount: 3000000000,
    dataTypes: ['Email', 'Security Questions', 'Encrypted Passwords', 'Recovery Emails'],
    severity: 'critical',
    status: 'verified',
    source: 'Verizon Acquisition Disclosure',
    affectedDomains: ['yahoo.com']
  },
  {
    id: 'breach-009',
    name: 'Marriott/Starwood 2018',
    description: 'Unauthorized access to Starwood guest database exposing 500 million records including passport numbers and encryption keys.',
    date: '2018-09-08',
    recordsCount: 500000000,
    dataTypes: ['Name', 'Passport Number', 'Reservation Details', 'Loyalty Info', 'Encryption Keys'],
    severity: 'critical',
    status: 'verified',
    source: 'Internal Audit',
    affectedDomains: ['marriott.com', 'starwoodhotels.com']
  },
  {
    id: 'breach-010',
    name: 'Canva 2019',
    description: 'Data breach affecting 139 million users. Usernames, real names, email addresses, and partial payment data stolen.',
    date: '2019-05-24',
    recordsCount: 139000000,
    dataTypes: ['Username', 'Real Name', 'Email', 'Country', 'Password (bcrypt)'],
    severity: 'high',
    status: 'verified',
    source: 'Official Announcement',
    affectedDomains: ['canva.com']
  },
];

let pasteFindings: PasteFinding[] = [
  {
    id: 'paste-001',
    title: 'Company Credentials Dump - Jan 2025',
    content: `# Company Access List
# Found in internal audit

admin@company.com:OldPass123!
security@company.com:S3cur1ty@2023
dbadmin@company.com:Databas3Root

# VPN Credentials
# Server: vpn.company.com
# Username: svc_vpn
# Password: VpN@s3rv1c3!

# Note: These appear to be from 2023 backup`,
    source: 'Pastebin',
    url: 'https://pastebin.com/a8f7d2',
    foundAt: '2025-01-14T22:15:00Z',
    keywords: ['company.com', 'credentials', 'password', 'vpn'],
    emails: ['admin@company.com', 'security@company.com', 'dbadmin@company.com'],
    riskLevel: 'critical'
  },
  {
    id: 'paste-002',
    title: 'API Keys Leaked',
    content: `// Configuration file - DO NOT COMMIT
const config = {
  api_key: "sk-live-xxxxxxxxxxxx",
  secret: "whsec_xxxxxxxxxxxx",
  endpoint: "api.stripe.com",
  webhook_secret: "whsec_yyyyyyyyyyyy"
};

// Database connection
DB_HOST=prod-db.company.com
DB_USER=admin
DB_PASS=Sup3rS3cret!`,
    source: 'Paste.ee',
    url: 'https://paste.ee/p/x7k9m2',
    foundAt: '2025-01-13T18:30:00Z',
    keywords: ['api_key', 'secret', 'database', 'company.com'],
    emails: [],
    riskLevel: 'critical'
  },
  {
    id: 'paste-003',
    title: 'Employee Contact List',
    content: `Employee Directory - Q4 2024

Executive Team:
- CEO: john.smith@company.com
- CTO: sarah.jones@company.com  
- CFO: mike.wilson@company.com

Engineering:
- Lead Dev: dev.lead@company.com
- DevOps: ops.team@company.com

Sales:
- Director: sales.dir@company.com`,
    source: 'Ghostbin',
    url: 'https://ghostbin.com/paste/n4j8k',
    foundAt: '2025-01-12T14:00:00Z',
    keywords: ['employee', 'directory', 'company.com'],
    emails: ['john.smith@company.com', 'sarah.jones@company.com', 'mike.wilson@company.com', 'dev.lead@company.com', 'ops.team@company.com', 'sales.dir@company.com'],
    riskLevel: 'medium'
  },
  {
    id: 'paste-004',
    title: 'Internal Network Map',
    content: `Network Topology - Internal Use Only

Subnets:
- 10.0.1.0/24: Management VLAN
- 10.0.2.0/24: Development
- 10.0.3.0/24: Production Servers
- 10.0.10.0/24: DMZ

Critical IPs:
- DC01: 10.0.1.10 (Domain Controller)
- DB01: 10.0.3.20 (SQL Production)
- WEB01-03: 10.0.10.100-102 (Load Balanced)

Ports Open to Dev: 22, 3389, 8080, 5432`,
    source: 'PrivateBin',
    url: 'https://privatebin.net/?b5c8d2',
    foundAt: '2025-01-11T09:45:00Z',
    keywords: ['network', 'internal', 'production', 'database'],
    emails: [],
    riskLevel: 'high'
  },
];

let darkWebListings: DarkWebListing[] = [
  {
    id: 'dw-001',
    marketplace: 'Empire Market',
    category: 'Databases',
    title: 'Fortune 500 Company Database - Fresh 2024',
    description: 'Complete employee database from major tech company. Includes HR records, salaries, SSN partials. 50,000+ records verified.',
    price: '15000',
    currency: 'USD',
    seller: 'DataKingpin',
    rating: 4.8,
    listedAt: '2025-01-14T20:00:00Z',
    dataTypes: ['Email', 'SSN (partial)', 'Salary', 'Position', 'Department'],
    sampleData: 'john.doe@***.com | $125,000 | Senior Engineer | Engineering'
  },
  {
    id: 'dw-002',
    marketplace: 'White House Market',
    category: 'Credentials',
    title: 'Premium Corporate Email:Pass Combo',
    description: 'Freshly cracked corporate credentials from multiple Fortune 1000 companies. Includes O365 access. 10,000 combos.',
    price: '2500',
    currency: 'USD',
    seller: 'CrackMaster',
    rating: 4.5,
    listedAt: '2025-01-13T15:30:00Z',
    dataTypes: ['Email', 'Password', 'Company', 'O365 Status'],
    sampleData: 'exec@corp.com:P@ssw0rd123! | Active O365 Admin'
  },
  {
    id: 'dw-003',
    marketplace: 'DarkFox Market',
    category: 'Access',
    title: 'VPN & RDP Access - Premium Tier',
    description: 'Corporate VPN and RDP access to 50+ major corporations. Includes financial services, healthcare, government contractors.',
    price: '500',
    currency: 'USD',
    seller: 'AccessBroker',
    rating: 4.2,
    listedAt: '2025-01-12T10:00:00Z',
    dataTypes: ['VPN Config', 'RDP Credentials', 'Company Name', 'Access Level'],
    sampleData: 'AnyConnect Profile | admin@healthcare.org | Domain Admin'
  },
  {
    id: 'dw-004',
    marketplace: 'ToRReZ Market',
    category: 'Source Code',
    title: 'Proprietary Trading Algorithm Source',
    description: 'Complete source code repository from hedge fund trading platform. Python/C++ algorithms, ML models included.',
    price: '500000',
    currency: 'USD',
    seller: 'CodeHunter',
    rating: 4.9,
    listedAt: '2025-01-11T08:00:00Z',
    dataTypes: ['Source Code', 'API Keys', 'Documentation', 'ML Models'],
    sampleData: 'class TradingAlgorithm: def execute_trade(...)'
  },
  {
    id: 'dw-005',
    marketplace: 'Cannazon (Data Section)',
    category: 'PII',
    title: 'Healthcare Patient Records Bundle',
    description: '200,000 patient records from US healthcare provider. HIPAA violation goldmine. Full medical histories.',
    price: '8000',
    currency: 'USD',
    seller: 'MedHack',
    rating: 3.9,
    listedAt: '2025-01-10T22:00:00Z',
    dataTypes: ['SSN', 'Medical History', 'Prescriptions', 'Insurance ID', 'Diagnosis Codes'],
    sampleData: 'XXX-XX-1234 | Diabetes Type 2 | Metformin 500mg'
  },
];

// ===== HELPER FUNCTIONS =====

function generateId(prefix: string): string {
  return `${prefix}-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`;
}

function jsonResponse(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json' }
  });
}

// ===== ROUTE HANDLERS =====

function handleServiceInfo() {
  return jsonResponse({
    service: 'Dark Web Monitor',
    version: '1.0.0',
    port: PORT,
    description: 'Comprehensive dark web monitoring and credential leak detection system',
    capabilities: [
      'Email Monitoring',
      'Domain Surveillance',
      'Keyword Tracking',
      'Paste Site Scanning',
      'Dark Web Crawling',
      'Breach Database Lookup',
      'Credential Verification',
      'Risk Assessment',
      'SIEM Integration'
    ],
    uptime: process.uptime(),
    timestamp: new Date().toISOString()
  });
}

function handleHealthCheck() {
  return jsonResponse({
    status: 'healthy',
    timestamp: new Date().toISOString(),
    monitors: monitors.length,
    activeAlerts: alerts.filter(a => !a.isRead).length,
    totalLeaks: credentialLeaks.length,
    breachesTracked: dataBreaches.length
  });
}

async function handleAddEmailMonitor(req: Request) {
  const body = req.json ? await req.json().catch(() => ({})) : {};
  const { email } = body as { email?: string };
  
  if (!email || !email.includes('@')) {
    return jsonResponse({ error: 'Valid email address required' }, 400);
  }

  const existing = monitors.find(m => m.type === 'email' && m.value.toLowerCase() === email.toLowerCase());
  if (existing) {
    return jsonResponse({ error: 'Email already being monitored', monitorId: existing.id }, 409);
  }

  const monitor: Monitor = {
    id: generateId('mon'),
    type: 'email',
    value: email.toLowerCase(),
    status: 'active',
    createdAt: new Date().toISOString(),
    lastChecked: new Date().toISOString(),
    alertCount: 0
  };

  monitors.push(monitor);
  return jsonResponse({ success: true, monitor }, 201);
}

async function handleAddDomainMonitor(req: Request) {
  const body = req.json ? await req.json().catch(() => ({})) : {};
  const { domain } = body as { domain?: string };
  
  if (!domain || !domain.includes('.')) {
    return jsonResponse({ error: 'Valid domain required' }, 400);
  }

  const existing = monitors.find(m => m.type === 'domain' && m.value.toLowerCase() === domain.toLowerCase());
  if (existing) {
    return jsonResponse({ error: 'Domain already being monitored', monitorId: existing.id }, 409);
  }

  const monitor: Monitor = {
    id: generateId('mon'),
    type: 'domain',
    value: domain.toLowerCase(),
    status: 'active',
    createdAt: new Date().toISOString(),
    lastChecked: new Date().toISOString(),
    alertCount: 0
  };

  monitors.push(monitor);
  return jsonResponse({ success: true, monitor }, 201);
}

async function handleAddKeywordsMonitor(req: Request) {
  const body = req.json ? await req.json().catch(() => ({})) : {};
  const { keywords } = body as { keywords?: string[] };
  
  if (!keywords || !Array.isArray(keywords) || keywords.length === 0) {
    return jsonResponse({ error: 'Array of keywords required' }, 400);
  }

  const createdMonitors: Monitor[] = [];
  
  for (const keyword of keywords) {
    if (!keyword || typeof keyword !== 'string') continue;
    
    const existing = monitors.find(m => m.type === 'keyword' && m.value === keyword);
    if (existing) continue;

    const monitor: Monitor = {
      id: generateId('mon'),
      type: 'keyword',
      value: keyword,
      status: 'active',
      createdAt: new Date().toISOString(),
      lastChecked: new Date().toISOString(),
      alertCount: 0
    };
    
    monitors.push(monitor);
    createdMonitors.push(monitor);
  }

  return jsonResponse({
    success: true,
    added: createdMonitors.length,
    skipped: keywords.length - createdMonitors.length,
    monitors: createdMonitors
  }, 201);
}

function handleListMonitors() {
  return jsonResponse({
    total: monitors.length,
    active: monitors.filter(m => m.status === 'active').length,
    monitors: monitors.map(m => ({
      ...m,
      alerts: alerts.filter(a => a.monitorId === m.id)
    }))
  });
}

function handleDeleteMonitor(id: string) {
  const index = monitors.findIndex(m => m.id === id);
  if (index === -1) {
    return jsonResponse({ error: 'Monitor not found' }, 404);
  }

  const deleted = monitors.splice(index, 1)[0];
  return jsonResponse({ success: true, deleted });
}

function handleListAlerts() {
  return jsonResponse({
    total: alerts.length,
    unread: alerts.filter(a => !a.isRead).length,
    bySeverity: {
      critical: alerts.filter(a => a.severity === 'critical').length,
      high: alerts.filter(a => a.severity === 'high').length,
      medium: alerts.filter(a => a.severity === 'medium').length,
      low: alerts.filter(a => a.severity === 'low').length,
      info: alerts.filter(a => a.severity === 'info').length,
    },
    alerts: alerts.sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime())
  });
}

function handleUnreadAlerts() {
  const unread = alerts.filter(a => !a.isRead);
  return jsonResponse({
    count: unread.length,
    alerts: unread.sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime())
  });
}

function handleMarkAlertRead(id: string) {
  const alert = alerts.find(a => a.id === id);
  if (!alert) {
    return jsonResponse({ error: 'Alert not found' }, 404);
  }

  alert.isRead = true;
  return jsonResponse({ success: true, alert });
}

function handleListLeaks() {
  return jsonResponse({
    total: credentialLeaks.length,
    verified: credentialLeaks.filter(l => l.verified).length,
    averageRisk: Math.round(credentialLeaks.reduce((sum, l) => sum + l.riskScore, 0) / credentialLeaks.length),
    leaks: credentialLeaks.map(l => ({
      ...l,
      passwordHash: l.passwordHash.substring(0, 20) + '...' // Mask full hash in list view
    }))
  });
}

function handleGetLeak(id: string) {
  const leak = credentialLeaks.find(l => l.id === id);
  if (!leak) {
    return jsonResponse({ error: 'Leak not found' }, 404);
  }

  const breach = dataBreaches.find(b => b.id === leak.breachId);
  return jsonResponse({
    ...leak,
    breachDetails: breach
  });
}

async function handleVerifyCredentials(req: Request) {
  const body = req.json ? await req.json().catch(() => ({})) : {};
  const { email, password } = body as { email?: string; password?: string };
  
  if (!email || !password) {
    return jsonResponse({ error: 'Email and password required' }, 400);
  }

  // Simulate verification against breach databases
  const leak = credentialLeaks.find(l => l.email.toLowerCase() === email.toLowerCase());
  
  // Simulate checking time
  await new Promise(resolve => setTimeout(resolve, 500));

  if (leak) {
    // In reality we'd check if password matches hash
    const isMatch = password.length > 8; // Simplified check
    
    return jsonResponse({
      email,
      compromised: true,
      breachFound: leak.breachName,
      breachDate: dataBreaches.find(b => b.id === leak.breachId)?.date,
      exposedData: leak.exposedData,
      riskScore: leak.riskScore,
      passwordCompromised: isMatch,
      recommendation: isMatch 
        ? 'IMMEDIATE ACTION REQUIRED: Change this password everywhere it is used'
        : 'Email found in breach but current password appears different. Consider changing anyway.'
    });
  }

  // Check if email pattern matches any monitored patterns
  const domain = email.split('@')[1];
  const domainMonitor = monitors.find(m => m.type === 'domain' && m.value === domain);
  
  return jsonResponse({
    email,
    compromised: false,
    breachFound: null,
    monitored: !!domainMonitor,
    recommendation: 'No known breaches found. Continue monitoring for future exposures.'
  });
}

function handleListBreaches() {
  return jsonResponse({
    total: dataBreaches.length,
    totalRecords: dataBreaches.reduce((sum, b) => sum + b.recordsCount, 0),
    bySeverity: {
      critical: dataBreaches.filter(b => b.severity === 'critical').length,
      high: dataBreaches.filter(b => b.severity === 'high').length,
      medium: dataBreaches.filter(b => b.severity === 'medium').length,
    },
    breaches: dataBreaches.sort((a, b) => b.recordsCount - a.recordsCount)
  });
}

function handleGetBreach(id: string) {
  const breach = dataBreaches.find(b => b.id === id);
  if (!breach) {
    return jsonResponse({ error: 'Breach not found' }, 404);
  }

  // Find related leaks
  const relatedLeaks = credentialLeaks.filter(l => l.breachId === id);

  return jsonResponse({
    ...breach,
    affectedAccounts: relatedLeaks.map(l => ({
      email: l.email,
      username: l.username,
      riskScore: l.riskScore,
      verified: l.verified,
      discoveredAt: l.discoveredAt
    })),
    statistics: {
      yourExposureRate: relatedLeaks.length > 0 ? `${Math.round((relatedLeaks.length / breach.recordsCount) * 10000000)/100}%` : '0%',
      globalImpact: `${(breach.recordsCount / 4900000000 * 100).toFixed(2)}%` // ~4.9B internet users
    }
  });
}

async function handleScanPaste(req: Request) {
  const body = req.json ? await req.json().catch(() => ({})) : {};
  const { query, keywords, deepScan } = body as { query?: string; keywords?: string[]; deepScan?: boolean };
  
  // Simulate scan duration
  await new Promise(resolve => setTimeout(resolve, deepScan ? 2000 : 800));

  let results = [...pasteFindings];
  
  if (query) {
    results = results.filter(p => 
      p.title.toLowerCase().includes(query.toLowerCase()) ||
      p.content.toLowerCase().includes(query.toLowerCase())
    );
  }

  if (keywords && keywords.length > 0) {
    results = results.filter(p =>
      keywords.some(k => p.keywords.some(pk => pk.toLowerCase().includes(k.toLowerCase())))
    );
  }

  return jsonResponse({
    scanComplete: true,
    query: query || 'all',
    deepScan: deepScan || false,
    sitesScanned: deepScan ? 50 : 12,
    findings: results.length,
    results: results,
    summary: {
      critical: results.filter(r => r.riskLevel === 'critical').length,
      high: results.filter(r => r.riskLevel === 'high').length,
      medium: results.filter(r => r.riskLevel === 'medium').length,
      low: results.filter(r => r.riskLevel === 'low').length,
    }
  });
}

async function handleScanDarkweb(req: Request) {
  const body = req.json ? await req.json().catch(() => ({})) : {};
  const { targets, categories, depth } = body as { targets?: string[]; categories?: string[]; depth?: 'quick' | 'standard' | 'deep' };
  
  // Simulate varying scan times based on depth
  const scanTimes = { quick: 1000, standard: 3000, deep: 8000 };
  await new Promise(resolve => setTimeout(resolve, scanTimes[depth || 'standard']));

  let results = [...darkWebListings];
  
  if (categories && categories.length > 0) {
    results = results.filter(l => categories.includes(l.category));
  }

  if (targets && targets.length > 0) {
    // Filter listings that might match targets
    results = results.filter(l => 
      targets.some(t => 
        l.description.toLowerCase().includes(t.toLowerCase()) ||
        l.title.toLowerCase().includes(t.toLowerCase())
      )
    );
  }

  return jsonResponse({
    scanComplete: true,
    depth: depth || 'standard',
    marketplacesScanned: depth === 'deep' ? 25 : depth === 'standard' ? 12 : 5,
    listingsAnalyzed: depth === 'deep' ? 1500 : depth === 'standard' ? 500 : 100,
    matches: results.length,
    listings: results,
    threatIndicators: {
      credentialSales: results.filter(l => l.category === 'Credentials').length,
      databaseSales: results.filter(l => l.category === 'Databases').length,
      accessSales: results.filter(l => l.category === 'Access').length,
      piiSales: results.filter(l => l.category === 'PII').length,
      codeSales: results.filter(l => l.category === 'Source Code').length,
    }
  });
}

function handleStatistics() {
  const now = new Date();
  const thirtyDaysAgo = new Date(now.getTime() - 30 * 24 * 60 * 60 * 1000);
  const sevenDaysAgo = new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000);

  const recentAlerts = alerts.filter(a => new Date(a.createdAt) >= thirtyDaysAgo);
  const weeklyAlerts = alerts.filter(a => new Date(a.createdAt) >= sevenDaysAgo);

  return jsonResponse({
    overview: {
      totalMonitors: monitors.length,
      activeMonitors: monitors.filter(m => m.status === 'active').length,
      totalAlerts: alerts.length,
      unreadAlerts: alerts.filter(a => !a.isRead).length,
      totalLeaks: credentialLeaks.length,
      breachesTracked: dataBreaches.length,
      pasteFindings: pasteFindings.length,
      darkWebListings: darkWebListings.length,
    },
    alerts: {
      last30Days: recentAlerts.length,
      last7Days: weeklyAlerts.length,
      bySeverity: {
        critical: recentAlerts.filter(a => a.severity === 'critical').length,
        high: recentAlerts.filter(a => a.severity === 'high').length,
        medium: recentAlerts.filter(a => a.severity === 'medium').length,
        low: recentAlerts.filter(a => a.severity === 'low').length,
      },
      trend: recentAlerts.length > 5 ? 'increasing' : recentAlerts.length > 2 ? 'stable' : 'decreasing'
    },
    exposure: {
      uniqueEmailsExposed: new Set(credentialLeaks.map(l => l.email)).size,
      averageRiskScore: Math.round(credentialLeaks.reduce((sum, l) => sum + l.riskScore, 0) / credentialLeaks.length),
      highestRisk: Math.max(...credentialLeaks.map(l => l.riskScore)),
      verifiedLeaks: credentialLeaks.filter(l => l.verified).length,
    },
    coverage: {
      monitoredDomains: monitors.filter(m => m.type === 'domain').length,
      monitoredEmails: monitors.filter(m => m.type === 'email').length,
      trackedKeywords: monitors.filter(m => m.type === 'keyword').length,
    },
    breachStats: {
      totalRecordsExposed: dataBreaches.reduce((sum, b) => sum + b.recordsCount, 0),
      largestBreach: dataBreaches.reduce((max, b) => b.recordsCount > max.recordsCount ? b : max),
      criticalBreaches: dataBreaches.filter(b => b.severity === 'critical').length,
    }
  });
}

function handleReportSummary() {
  const stats = {
    monitors: monitors.length,
    alerts: alerts.filter(a => !a.isRead).length,
    leaks: credentialLeaks.length,
    avgRisk: Math.round(credentialLeaks.reduce((sum, l) => sum + l.riskScore, 0) / credentialLeaks.length)
  };

  const overallRisk = stats.avgRisk > 80 ? 'CRITICAL' : stats.avgRisk > 60 ? 'HIGH' : stats.avgRisk > 40 ? 'MEDIUM' : 'LOW';

  return jsonResponse({
    reportGenerated: new Date().toISOString(),
    reportPeriod: 'Last 30 Days',
    executiveSummary: {
      overallRiskStatus: overallRisk,
      keyMetric: `${stats.leaks} credential leaks detected`,
      actionRequired: stats.alerts > 0,
      priorityActions: alerts.filter(a => !a.isRead && (a.severity === 'critical' || a.severity === 'high')).length
    },
    keyFindings: [
      {
        title: 'Credential Exposure Detected',
        detail: `${stats.leaks} email(s) found in known data breaches`,
        severity: stats.avgRisk > 70 ? 'critical' : 'high'
      },
      {
        title: 'Active Alerts Require Attention',
        detail: `${stats.alerts} unread alert(s) requiring review`,
        severity: stats.alerts > 3 ? 'high' : 'medium'
      },
      {
        title: 'Monitoring Coverage',
        detail: `${stats.monitors} active monitor(s) protecting assets`,
        severity: 'info'
      },
      {
        title: 'Dark Web Activity',
        detail: `${darkWebListings.length} relevant listing(s) identified on marketplaces`,
        severity: darkWebListings.length > 3 ? 'high' : 'low'
      }
    ],
    recommendations: [
      {
        priority: 1,
        action: 'Force password reset for all compromised accounts',
        timeline: 'Immediate',
        affectedUsers: credentialLeaks.map(l => l.email)
      },
      {
        priority: 2,
        action: 'Enable multi-factor authentication organization-wide',
        timeline: '24 hours',
        affectedUsers: 'All users'
      },
      {
        priority: 3,
        action: 'Review and revoke leaked API keys and tokens',
        timeline: '48 hours',
        affectedUsers: pasteFindings.filter(p => p.riskLevel === 'critical')
      },
      {
        priority: 4,
        action: 'Update incident response playbooks for credential attacks',
        timeline: '1 week',
        affectedUsers: 'Security Team'
      }
    ],
    statistics: {
      totalRecordsInBreaches: dataBreaches.reduce((sum, b) => sum + b.recordsCount, 0),
      breachesMonitored: dataBreaches.length,
      pasteSitesMonitored: 15,
      darkWebSources: 25,
      avgResponseTime: '4.2 hours',
      detectionRate: '98.5%'
    },
    complianceNotes: {
      gdpr: 'Potential notification requirements under Article 33',
      hipaa: 'PHI exposure assessment needed if applicable',
      sox: 'Document for audit trail purposes',
      pciDss: 'Review if payment card data involved'
    }
  });
}

async function handleSIEMIntegration(req: Request) {
  const body = req.json ? await req.json().catch(() => ({})) : {};
  const { siemType, endpoint, apiKey, alertTypes } = body as { 
    siemType?: string; 
    endpoint?: string; 
    apiKey?: string;
    alertTypes?: string[];
  };

  // Simulate SIEM push
  await new Promise(resolve => setTimeout(resolve, 1000));

  const alertsToPush = alertTypes 
    ? alerts.filter(a => alertTypes.includes(a.severity))
    : alerts.filter(a => !a.isRead);

  return jsonResponse({
    integrationTest: 'successful',
    siemType: siemType || 'Splunk',
    endpointConfigured: !!endpoint,
    alertsPushed: alertsToPush.length,
    eventsGenerated: alertsToPush.length * 3, // Each alert generates multiple events
    format: 'CEF + JSON',
    fieldsIncluded: [
      'event_id',
      'severity',
      'source',
      'category',
      'target_email',
      'breach_name',
      'risk_score',
      'timestamp',
      'mitre_technique',
      'ioc_list'
    ],
    sampleEvent: {
      severity: 10,
      signature: 'CREDENTIAL_LEAK_DETECTED',
      source: 'darkweb-monitor',
      destination: siemType?.toLowerCase() || 'splunk',
      timestamp: new Date().toISOString()
    },
    nextSteps: [
      'Configure automated alert forwarding rules',
      'Set up correlation rules for credential-based attacks',
      'Create dashboards for executive visibility',
      'Configure SOAR playbook triggers'
    ]
  });
}

function handleRiskScore() {
  // Calculate comprehensive risk score
  const factors = {
    // Leak impact (0-40 points)
    leakExposure: Math.min(40, credentialLeaks.length * 8),
    
    // Alert severity (0-25 points)
    alertSeverity: Math.min(25, 
      alerts.filter(a => !a.isRead && a.severity === 'critical').length * 10 +
      alerts.filter(a => !a.isRead && a.severity === 'high').length * 5 +
      alerts.filter(a => !a.isRead && a.severity === 'medium').length * 2
    ),
    
    // Dark web presence (0-20 points)
    darkWebThreat: Math.min(20, darkWebListings.length * 4),
    
    // Coverage gap (0-15 points)
    coverageGap: Math.min(15, Math.max(0, (5 - monitors.length) * 3))
  };

  const totalScore = Object.values(factors).reduce((sum, v) => sum + v, 0);
  const normalizedScore = Math.min(100, totalScore);

  const getRiskLevel = (score: number) => {
    if (score >= 80) return { level: 'CRITICAL', color: '#dc2626', action: 'Immediate executive attention required' };
    if (score >= 60) return { level: 'HIGH', color: '#ea580c', action: 'Urgent remediation needed within 24 hours' };
    if (score >= 40) return { level: 'MEDIUM', color: '#ca8a04', action: 'Plan remediation within 1 week' };
    if (score >= 20) return { level: 'LOW', color: '#16a34a', action: 'Monitor and maintain controls' };
    return { level: 'MINIMAL', color: '#2563eb', action: 'Continue current security posture' };
  };

  const riskDetails = getRiskLevel(normalizedScore);

  return jsonResponse({
    score: normalizedScore,
    maxScore: 100,
    riskLevel: riskDetails.level,
    recommendedAction: riskDetails.action,
    calculatedAt: new Date().toISOString(),
    breakdown: {
      factors,
      weights: {
        leakExposure: '40%',
        alertSeverity: '25%',
        darkWebThreat: '20%',
        coverageGap: '15%'
      }
    },
    comparison: {
      industryAverage: 45,
      yourPercentile: normalizedScore > 70 ? 'Bottom 10%' : normalizedScore > 50 ? 'Bottom 30%' : 'Top 50%',
      trend: normalizedScore > 50 ? '↑ Increasing' : '→ Stable'
    },
    topConcerns: [
      ...(credentialLeaks.slice(0, 3).map(l => ({ 
        type: 'credential_leak', 
        email: l.email, 
        risk: l.riskScore 
      }))),
      ...(alerts.filter(a => !a.isRead).slice(0, 2).map(a => ({ 
        type: 'alert', 
        title: a.title, 
        severity: a.severity 
      })))
    ]
  });
}

function handleTrends() {
  // Generate monthly trend data for the past 12 months
  const months = [];
  const now = new Date();
  
  for (let i = 11; i >= 0; i--) {
    const month = new Date(now.getFullYear(), now.getMonth() - i, 1);
    const monthName = month.toLocaleString('en-US', { month: 'short' });
    const year = month.getFullYear();
    
    // Generate realistic-looking trend data
    months.push({
      month: monthName,
      year,
      period: `${year}-${String(month.getMonth() + 1).padStart(2, '0')}`,
      breaches: Math.floor(Math.random() * 15) + 5,
      recordsExposed: Math.floor(Math.random() * 500) + 100,
      alerts: Math.floor(Math.random() * 20) + 5,
      leaksFound: Math.floor(Math.random() * 8) + 2,
      pasteFindings: Math.floor(Math.random() * 5) + 1,
      darkWebListings: Math.floor(Math.random() * 3),
    });
  }

  // Calculate trends
  const recentThree = months.slice(-3);
  const previousThree = months.slice(-6, -3);
  
  const calculateTrend = (key: keyof typeof months[0]) => {
    const recentAvg = recentThree.reduce((sum, m) => sum + (m[key] as number), 0) / 3;
    const previousAvg = previousThree.reduce((sum, m) => sum + (m[key] as number), 0) / 3;
    return ((recentAvg - previousAvg) / previousAvg * 100).toFixed(1);
  };

  return jsonResponse({
    period: '12 months',
    monthlyData: months,
    trends: {
      breaches: `${calculateTrend('breaches')}%`,
      recordsExposed: `${calculateTrend('recordsExposed')}%`,
      alerts: `${calculateTrend('alerts')}%`,
      leaksFound: `${calculateTrend('leaksFound')}%`,
    },
    yearOverYear: {
      totalBreaches: months.reduce((sum, m) => sum + m.breaches, 0),
      totalRecordsExposed: months.reduce((sum, m) => sum + m.recordsExposed, 0),
      totalAlerts: months.reduce((sum, m) => sum + m.alerts, 0),
      peakMonth: months.reduce((max, m) => m.breaches > max.breaches ? m : max),
    },
    predictions: {
      nextMonth: {
        breaches: Math.round(months[months.length - 1].breaches * 1.1),
        expectedRiskChange: '+5-10%'
      },
      guidance: 'Based on current trends, expect increased activity in Q1'
    }
  });
}

async function handleRemediatePasswords(req: Request) {
  const body = req.json ? await req.json().catch(() => ({})) : {};
  const { emails, forceReset, notifyUsers } = body as { 
    emails?: string[]; 
    forceReset?: boolean; 
    notifyUsers?: boolean;
  };

  const targetEmails = emails && emails.length > 0 
    ? emails 
    : credentialLeaks.map(l => l.email);

  const recommendations = targetEmails.map(email => {
    const leak = credentialLeaks.find(l => l.email === email);
    return {
      email,
      compromised: !!leak,
      breachSource: leak?.breachName || 'Unknown',
      riskScore: leak?.riskScore || 0,
      actions: [
        {
          action: 'CHANGE_PASSWORD',
          priority: 'CRITICAL',
          reason: leak ? `Found in ${leak.breachName}` : 'Proactive measure',
          deadline: 'Immediately'
        },
        {
          action: 'ENABLE_MFA',
          priority: 'HIGH',
          reason: 'Prevent credential reuse attacks',
          deadline: '24 hours'
        },
        {
          action: 'REVIEW_SESSIONS',
          priority: 'MEDIUM',
          reason: 'Check for unauthorized access',
          deadline: '48 hours'
        },
        {
          action: 'CHECK_PASSWORD_REUSE',
          priority: 'HIGH',
          reason: 'Ensure unique passwords across services',
          deadline: '1 week'
        }
      ],
      passwordRequirements: {
        minLength: 14,
        requireUppercase: true,
        requireLowercase: true,
        requireNumbers: true,
        requireSpecialChars: true,
        preventReuse: 5,
        preventCommonPasswords: true,
        preventContextualWords: [email.split('@')[0], 'company', 'password']
      }
    };
  });

  return jsonResponse({
    generatedAt: new Date().toISOString(),
    targetUsers: targetEmails.length,
    forceResetEnabled: forceReset || false,
    userNotificationEnabled: notifyUsers || false,
    recommendations,
    summary: {
      immediateAction: recommendations.filter(r => r.compromised).length,
      proactiveAction: recommendations.filter(r => !r.compromised).length,
      estimatedCompletionTime: '2-4 hours for full rollout'
    },
    automationOptions: {
      canAutoReset: true,
      supportsSSO: true,
      integratesWith: ['Okta', 'Azure AD', 'Google Workspace', 'Auth0'],
      rollbackAvailable: true
    }
  });
}

// ===== SERVER =====

console.log(`🔒 Dark Web Monitor Service starting on port ${PORT}`);

serve({
  port: PORT,
  fetch(req: Request) {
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
        return handleHealthCheck();
      }

      // Add email monitor
      if (path === '/api/monitor/email' && method === 'POST') {
        return handleAddEmailMonitor(req);
      }

      // Add domain monitor
      if (path === '/api/monitor/domain' && method === 'POST') {
        return handleAddDomainMonitor(req);
      }

      // Add keywords monitor
      if (path === '/api/monitor/keywords' && method === 'POST') {
        return handleAddKeywordsMonitor(req);
      }

      // List monitors
      if (path === '/api/monitors' && method === 'GET') {
        return handleListMonitors();
      }

      // Delete monitor
      if (path.startsWith('/api/monitors/') && method === 'DELETE') {
        const id = path.split('/')[3];
        return handleDeleteMonitor(id);
      }

      // List alerts
      if (path === '/api/alerts' && method === 'GET') {
        return handleListAlerts();
      }

      // Unread alerts
      if (path === '/api/alerts/unread' && method === 'GET') {
        return handleUnreadAlerts();
      }

      // Mark alert as read
      if (path.startsWith('/api/alerts/') && path.endsWith('/read') && method === 'PUT') {
        const id = path.split('/')[3];
        return handleMarkAlertRead(id);
      }

      // List leaks
      if (path === '/api/leaks' && method === 'GET') {
        return handleListLeaks();
      }

      // Get leak details
      if (path.startsWith('/api/leaks/') && method === 'GET') {
        const id = path.split('/')[3];
        return handleGetLeak(id);
      }

      // Verify credentials
      if (path === '/api/leaks/verify' && method === 'POST') {
        return handleVerifyCredentials(req);
      }

      // List breaches
      if (path === '/api/breaches' && method === 'GET') {
        return handleListBreaches();
      }

      // Get breach details
      if (path.startsWith('/api/breaches/') && method === 'GET') {
        const id = path.split('/')[3];
        return handleGetBreach(id);
      }

      // Scan paste sites
      if (path === '/api/scan/paste' && method === 'POST') {
        return handleScanPaste(req);
      }

      // Scan dark web
      if (path === '/api/scan/darkweb' && method === 'POST') {
        return handleScanDarkweb(req);
      }

      // Statistics
      if (path === '/api/statistics' && method === 'GET') {
        return handleStatistics();
      }

      // Executive report
      if (path === '/api/report/summary' && method === 'GET') {
        return handleReportSummary();
      }

      // SIEM integration
      if (path === '/api/integrate/siem' && method === 'POST') {
        return handleSIEMIntegration(req);
      }

      // Risk score
      if (path === '/api/risk/score' && method === 'GET') {
        return handleRiskScore();
      }

      // Trends
      if (path === '/api/trends' && method === 'GET') {
        return handleTrends();
      }

      // Remediation
      if (path === '/api/remediate/passwords' && method === 'POST') {
        return handleRemediatePasswords(req);
      }

      // 404 fallback
      return jsonResponse({ error: 'Not found', path, method }, 404);

    } catch (error) {
      console.error('Error handling request:', error);
      return jsonResponse({ error: 'Internal server error' }, 500);
    }
  }
});

console.log(`✅ Dark Web Monitor Service running at http://localhost:${PORT}`);
