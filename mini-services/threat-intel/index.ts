/**
 * Threat Intelligence Feed Service
 * Comprehensive threat intelligence platform with IOC feeds, APT tracking, and threat scoring
 * Port: 3187
 */

const PORT = 3187;

// ============== DATA MODELS ==============

interface IOC {
  id: string;
  type: 'ip' | 'domain' | 'url' | 'hash' | 'email';
  value: string;
  threatLevel: 'critical' | 'high' | 'medium' | 'low';
  confidence: number;
  source: string;
  description: string;
  firstSeen: string;
  lastSeen: string;
  tags: string[];
  associatedGroups: string[];
  malwareFamilies: string[];
  ttps: string[];
}

interface APTGroup {
  id: string;
  name: string;
  aliases: string[];
  country: string;
  motivation: string;
  sophistication: 'advanced' | 'expert' | 'intermediate' | 'novice';
  active: boolean;
  firstSeen: string;
  lastActivity: string;
  description: string;
  targets: string[];
  sectors: string[];
  ttps: TTP[];
  indicators: string[];
  campaigns: string[];
  attributionConfidence: number;
}

interface TTP {
  id: string;
  technique: string;
  tactic: string;
  mitreId: string;
  description: string;
  detection: string;
}

interface ThreatActor {
  id: string;
  name: string;
  aliases: string[];
  type: 'state-sponsored' | 'cybercrime' | 'hacktivist' | 'insider' | 'unknown';
  country: string;
  capabilities: string[];
  resources: string[];
  activeSince: string;
  knownCampaigns: string[];
  associatedGroups: string[];
  profile: string;
}

interface Campaign {
  id: string;
  name: string;
  status: 'active' | 'dormant' | 'concluded';
  startDate: string;
  endDate?: string;
  threatActor: string;
  aptGroup?: string;
  targets: string[];
  vectors: string[];
  objectives: string[];
  iocs: string[];
  malwareUsed: string[];
  impact: 'critical' | 'high' | 'medium' | 'low';
  description: string;
  timeline: TimelineEvent[];
}

interface TimelineEvent {
  date: string;
  event: string;
  severity: 'info' | 'warning' | 'danger';
}

interface MalwareFamily {
  id: string;
  name: string;
  aliases: string[];
  type: 'ransomware' | 'trojan' | 'botnet' | 'backdoor' | 'worm' | 'rootkit';
  firstSeen: string;
  lastSeen: string;
  status: 'active' | 'inactive' | 'evolved';
  description: string;
  authors: string[];
  ttps: TTP[];
  samples: MalwareSample[];
  indicators: string[];
  associatedGroups: string[];
  ransomAmount?: string;
  encryptionAlgo?: string;
}

interface MalwareSample {
  hash: string;
  type: string;
  size: string;
  submitted: string;
  detectionRate: number;
}

interface Vulnerability {
  cve: string;
  cvss: number;
  severity: 'critical' | 'high' | 'medium' | 'low';
  product: string;
  vendor: string;
  description: string;
  exploitAvailable: boolean;
  activelyExploited: boolean;
  patchAvailable: boolean;
  firstSeenExploitation: string;
  threatActors: string[];
  mitreId?: string;
}

interface TTAMapping {
  tactic: string;
  techniques: TechniqueDetail[];
}

interface TechniqueDetail {
  id: string;
  name: string;
  description: string;
  detection: string;
  mitigation: string;
  coverage: number;
}

interface Subscription {
  feedType: 'stix' | 'taxii' | 'csv' | 'json';
  url: string;
  frequency: 'realtime' | 'hourly' | 'daily' | 'weekly';
  enabled: boolean;
  lastSync: string;
}

interface ThreatReport {
  title: string;
  date: string;
  summary: string;
  keyFindings: string[];
  trendingThreats: TrendingThreat[];
  recommendations: string[];
  statistics: ReportStatistics;
}

interface TrendingThreat {
  name: string;
  change: number;
  category: string;
  severity: string;
}

interface ReportStatistics {
  totalIOCs: number;
  newIOCs: number;
  activeCampaigns: number;
  criticalVulns: number;
  aptActivity: number;
}

// ============== MOCK DATA ==============

const IOCS: IOC[] = [
  // IPs
  { id: 'ioc-001', type: 'ip', value: '185.141.63.71', threatLevel: 'critical', confidence: 95, source: 'CISA', description: 'Cobalt Strike C2 server - APT28 infrastructure', firstSeen: '2024-01-15', lastSeen: '2025-01-10', tags: ['c2', 'apt28', 'cobalt-strike'], associatedGroups: ['apt-001'], malwareFamilies: [], ttps: ['T1071.001'] },
  { id: 'ioc-002', type: 'ip', value: '91.219.236.217', threatLevel: 'critical', confidence: 92, source: 'AlienVault OTX', description: 'Lazarus Group C2 - AppleJeus campaign', firstSeen: '2024-03-20', lastSeen: '2025-01-08', tags: ['c2', 'lazarus', 'applejeus'], associatedGroups: ['apt-003'], malwareFamilies: ['mal-005'], ttps: ['T1071.001'] },
  { id: 'ioc-003', type: 'ip', value: '45.155.205.233', threatLevel: 'high', confidence: 88, source: 'AbuseCH', description: 'TrickBot C2 server - Emotet distribution', firstSeen: '2024-06-10', lastSeen: '2025-01-12', tags: ['c2', 'trickbot', 'emotet'], associatedGroups: ['ta-001'], malwareFamilies: ['mal-001', 'mal-002'], ttps: ['T1071.002'] },
  { id: 'ioc-004', type: 'ip', value: '194.169.173.138', threatLevel: 'high', confidence: 90, source: 'CrowdStrike', description: 'Conti ransomware negotiation server', firstSeen: '2024-08-05', lastSeen: '2025-01-09', tags: ['ransomware', 'conti', 'leak-site'], associatedGroups: ['ta-001'], malwareFamilies: ['mal-004'], ttps: ['T1486'] },
  { id: 'ioc-005', type: 'ip', value: '103.75.201.42', threatLevel: 'critical', confidence: 97, source: 'Mandiant', description: 'APT29 SolarWinds supply chain C2', firstSeen: '2020-12-13', lastSeen: '2025-01-11', tags: ['c2', 'apt29', 'solarwinds', 'supply-chain'], associatedGroups: ['apt-002'], malwareFamilies: ['mal-007'], ttps: ['T1195.002'] },
  
  // Domains
  { id: 'ioc-006', type: 'domain', value: 'secure-update-windows.com', threatLevel: 'critical', confidence: 99, source: 'Microsoft', description: 'APT29 SolarWinds domain - SUNBURST C2', firstSeen: '2020-12-14', lastSeen: '2021-03-30', tags: ['apt29', 'solarwinds', 'sunburst', 'supply-chain'], associatedGroups: ['apt-002'], malwareFamilies: ['mal-007'], ttps: ['T1195.002', 'T1071.001'] },
  { id: 'ioc-007', type: 'domain', value: 'korean-news-update.net', threatLevel: 'high', confidence: 85, source: 'Google TAG', description: 'Lazarus social engineering domain', firstSeen: '2024-04-12', lastSeen: '2025-01-07', tags: ['lazarus', 'social-engineering', 'phishing'], associatedGroups: ['apt-003'], malwareFamilies: [], ttps: ['T1566.002'] },
  { id: 'ioc-008', type: 'domain', value: 'avupdate-service.org', threatLevel: 'high', confidence: 91, source: 'CISA', description: 'Emotet malspam delivery domain', firstSeen: '2024-02-28', lastSeen: '2025-01-13', tags: ['emotet', 'malspam', 'banking-trojan'], associatedGroups: ['ta-001'], malwareFamilies: ['mal-001'], ttps: ['T1566.001'] },
  { id: 'ioc-009', type: 'domain', value: 'lockbit-data-leak.xyz', threatLevel: 'critical', confidence: 96, source: 'FBI Flash', description: 'LockBit 3.0 data leak site', firstSeen: '2024-09-01', lastSeen: '2025-01-14', tags: ['lockbit', 'ransomware', 'double-extortion'], associatedGroups: ['ta-002'], malwareFamilies: ['mal-003'], ttps: ['T1486', 'T1480'] },
  { id: 'ioc-010', type: 'domain', value: 'fancy-bear-c2.ru', threatLevel: 'critical', confidence: 94, source: 'FireEye', description: 'APT28 (Fancy Bear) C2 domain', firstSeen: '2023-11-20', lastSeen: '2025-01-10', tags: ['apt28', 'fancy-bear', 'c2', 'gru'], associatedGroups: ['apt-001'], malwareFamilies: [], ttps: ['T1071.001'] },

  // Hashes
  { id: 'ioc-011', type: 'hash', value: 'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2', threatLevel: 'critical', confidence: 100, source: 'VirusTotal', description: 'Emotet loader SHA256 - banking trojan dropper', firstSeen: '2024-07-15', lastSeen: '2025-01-13', tags: ['emotet', 'banking-trojan', 'loader'], associatedGroups: ['ta-001'], malwareFamilies: ['mal-001'], ttps: ['T1059.005', 'T1027'] },
  { id: 'ioc-012', type: 'hash', value: 'f8e7d6c5b4a3928170650483726150405162738495061728394051627384950a1', threatLevel: 'critical', confidence: 98, source: 'Hybrid Analysis', description: 'LockBit 3.0 encryptor binary', firstSeen: '2024-08-20', lastSeen: '2025-01-14', tags: ['lockbit', 'ransomware', 'encryptor'], associatedGroups: ['ta-002'], malwareFamilies: ['mal-003'], ttps: ['T1486'] },
  { id: 'ioc-013', type: 'hash', value: '1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef', threatLevel: 'high', confidence: 93, source: 'ANY.RUN', description: 'Ryuk ransomware payload', firstSeen: '2024-05-10', lastSeen: '2024-12-20', tags: ['ryuk', 'ransomware', 'payload'], associatedGroups: ['ta-003'], malwareFamilies: ['mal-006'], ttps: ['T1486', 'T1490'] },
  { id: 'ioc-014', type: 'hash', value: 'abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890', threatLevel: 'high', confidence: 89, source: 'Joe Sandbox', description: 'Cobalt Strike beacon - APT28 variant', firstSeen: '2024-01-20', lastSeen: '2025-01-10', tags: ['cobalt-strike', 'beacon', 'apt28'], associatedGroups: ['apt-001'], malwareFamilies: [], ttps: ['T1055', 'T1027'] },
  
  // URLs
  { id: 'ioc-015', type: 'url', value: 'http://185.141.63.71/api/beacon', threatLevel: 'critical', confidence: 95, source: 'Internal', description: 'Cobalt Strike beacon endpoint', firstSeen: '2024-01-15', lastSeen: '2025-01-10', tags: ['c2', 'beacon', 'cobalt-strike'], associatedGroups: ['apt-001'], malwareFamilies: [], ttps: ['T1071.001'] },
  { id: 'ioc-016', type: 'url', value: 'https://lockbit-data-leak.xyz/victims/leak', threatLevel: 'critical', confidence: 96, source: 'OSINT', description: 'LockBit victim data leak portal', firstSeen: '2024-09-01', lastSeen: '2025-01-14', tags: ['lockbit', 'ransomware', 'data-leak'], associatedGroups: ['ta-002'], malwareFamilies: ['mal-003'], ttps: ['T1480'] },
  { id: 'ioc-017', type: 'url', value: 'https://avupdate-service.org/update.exe', threatLevel: 'high', confidence: 91, source: 'PhishTank', description: 'Emotet malicious download URL', firstSeen: '2024-02-28', lastSeen: '2025-01-13', tags: ['emotet', 'malspam', 'download'], associatedGroups: ['ta-001'], malwareFamilies: ['mal-001'], ttps: ['T1105', 'T1566.001'] },
];

const APT_GROUPS: APTGroup[] = [
  {
    id: 'apt-001',
    name: 'APT28 (Fancy Bear)',
    aliases: ['Sofacy', 'Strontium', 'Pawn Storm', 'Sednit', 'Tsar Team'],
    country: 'Russia',
    motivation: 'Military/Political espionage',
    sophistication: 'advanced',
    active: true,
    firstSeen: '2004-01-01',
    lastActivity: '2025-01-10',
    description: 'Russian military intelligence (GRU Unit 26165) cyber espionage group targeting governments, military, and think tanks worldwide. Known for sophisticated spear-phishing campaigns and zero-day exploitation.',
    targets: ['Government agencies', 'Military organizations', 'Think tanks', 'Media outlets', 'Energy sector'],
    sectors: ['Government', 'Defense', 'Energy', 'Media'],
    ttps: [
      { id: 'ttp-001', technique: 'Spearphishing Attachment', tactic: 'Initial Access', mitreId: 'T1566.001', description: 'Targeted phishing with malicious attachments', detection: 'Email gateway scanning, user awareness training' },
      { id: 'ttp-002', technique: 'Spearphishing Link', tactic: 'Initial Access', mitreId: 'T1566.002', description: 'Targeted phishing with malicious links', detection: 'URL analysis, link sandboxing' },
      { id: 'ttp-003', technique: 'Windows Management Instrumentation', tactic: 'Execution', mitreId: 'T1047', description: 'Use WMI for code execution', detection: 'WMI event logging, process monitoring' },
      { id: 'ttp-004', technique: 'PowerShell', tactic: 'Execution', mitreId: 'T1059.001', description: 'PowerShell command execution', detection: 'PowerShell logging, AMSI integration' },
      { id: 'ttp-005', technique: 'Cobalt Strike', tactic: 'Command and Control', mitreId: 'T1059.007', description: 'Commercial C2 framework usage', detection: 'Network traffic analysis, beacon detection' },
      { id: 'ttp-006', technique: 'Data Encrypted', tactic: 'Collection', mitreId: 'T1022', description: 'Encrypt exfiltrated data', detection: 'DLP monitoring, network anomaly detection' }
    ],
    indicators: ['ioc-001', 'ioc-005', 'ioc-010', 'ioc-014', 'ioc-015'],
    campaigns: ['camp-001', 'camp-003'],
    attributionConfidence: 95
  },
  {
    id: 'apt-002',
    name: 'APT29 (Cozy Bear)',
    aliases: ['The Dukes', 'CozyBear', 'Midnight Blizzard', 'Nobelium'],
    country: 'Russia',
    motivation: 'Intelligence gathering',
    sophistication: 'expert',
    active: true,
    firstSeen: '2008-01-01',
    lastActivity: '2025-01-11',
    description: 'Russian Foreign Intelligence Service (SVR) group specializing in highly sophisticated supply chain attacks and credential harvesting. Responsible for the SolarWinds SUNBURST attack.',
    targets: ['Diplomatic missions', 'Government agencies', 'IT companies', 'Research institutions', 'NGOs'],
    sectors: ['Government', 'Technology', 'Diplomatic', 'Research'],
    ttps: [
      { id: 'ttp-007', technique: 'Supply Chain Compromise', tactic: 'Initial Access', mitreId: 'T1195.002', description: 'Compromise software supply chain', detection: 'Software composition analysis, build pipeline security' },
      { id: 'ttp-008', technique: 'Valid Accounts', tactic: 'Persistence', mitreId: 'T1078.004', description: 'Cloud account compromise', detection: 'Cloud audit logs, anomalous access patterns' },
      { id: 'ttp-009', technique: 'Abuse Elevation Control Mechanism', tactic: 'Privilege Escalation', mitreId: 'T1548.002', description: 'Bypass UAC', detection: 'UAC bypass detection, privilege monitoring' },
      { id: 'ttp-010', technique: 'Multi-factor Authentication Interception', tactic: 'Credential Access', mitreId: 'T1111.002', description: 'MFA prompt bombing', detection: 'MFA anomaly detection, rate limiting' }
    ],
    indicators: ['ioc-005', 'ioc-006'],
    campaigns: ['camp-002'],
    attributionConfidence: 92
  },
  {
    id: 'apt-003',
    name: 'Lazarus Group',
    aliases: ['Hidden Cobra', 'Zinc', 'AppleJeus', 'BeagleBoyz', 'Labyrinth Chollima'],
    country: 'North Korea',
    motivation: 'Financial gain / Espionage',
    sophistication: 'advanced',
    active: true,
    firstSeen: '2009-01-01',
    lastActivity: '2025-01-08',
    description: 'North Korean state-sponsored group conducting cryptocurrency heists, bank robbery operations, and espionage. Known for innovative macOS and mobile malware development.',
    targets: ['Financial institutions', 'Cryptocurrency exchanges', 'Defense contractors', 'Media companies', 'Individual researchers'],
    sectors: ['Finance', 'Cryptocurrency', 'Defense', 'Technology'],
    ttps: [
      { id: 'ttp-011', technique: 'Spearphishing', tactic: 'Initial Access', mitreId: 'T1566', description: 'Job-themed phishing campaigns', detection: 'Email filtering, sender verification' },
      { id: 'ttp-012', technique: 'User Execution', tactic: 'Execution', mitreId: 'T1204.002', description: 'Malicious file execution', detection: 'Application allowlisting, behavior monitoring' },
      { id: 'ttp-013', technique: 'Cryptocurrency Theft', tactic: 'Impact', mitreId: 'T1657', description: 'Steal cryptocurrency assets', detection: 'Wallet monitoring, transaction analysis' },
      { id: 'ttp-014', technique: 'Third-party Software', tactic: 'Command and Control', mitreId: 'T1218.011', description: 'Rundll32 for execution', detection: 'Process tree monitoring, DLL loading alerts' }
    ],
    indicators: ['ioc-002', 'ioc-007'],
    campaigns: ['camp-004', 'camp-005'],
    attributionConfidence: 97
  },
  {
    id: 'apt-004',
    name: 'Sandworm Team',
    aliases: ['Electrum', 'Voodoo Bear', 'Iron Viking', 'Seashell Blizzard'],
    country: 'Russia',
    motivation: 'Destruction / Disruption',
    sophistication: 'expert',
    active: true,
    firstSeen: '2009-01-01',
    lastActivity: '2024-12-15',
    description: 'GRU Main Center of Special Technologies (GTsST) unit responsible for destructive attacks including NotPetya, Ukrainian power grid attacks, and Olympic Destroyer.',
    targets: ['Critical infrastructure', 'Energy grids', 'Government systems', 'Olympic organizations', 'Transportation'],
    sectors: ['Energy', 'Government', 'Transportation', 'Sports'],
    ttps: [
      { id: 'ttp-015', technique: 'Data Destruction', tactic: 'Impact', mitreId: 'T1485', description: 'Destroy system data', detection: 'File integrity monitoring, backup verification' },
      { id: 'ttp-016', technique: 'Disk Content Wipe', tactic: 'Impact', mitreId: 'T1561.001', description: 'MBR/GPT destruction', detection: 'Disk write monitoring, boot integrity checks' },
      { id: 'ttp-017', technique: 'Inhibit System Recovery', tactic: 'Impact', mitreId: 'T1490', description: 'Delete backups and recovery tools', detection: 'Backup access monitoring, VSS protection' }
    ],
    indicators: [],
    campaigns: ['camp-006'],
    attributionConfidence: 98
  },
  {
    id: 'apt-005',
    name: 'APT41 (Winnti Group)',
    aliases: ['Barium', 'Wicked Panda', 'Wicked Spider', 'Double Dragon'],
    country: 'China',
    motivation: 'Espionage + Financial gain',
    sophistication: 'advanced',
    active: true,
    firstSeen: '2012-01-01',
    lastActivity: '2025-01-05',
    description: 'Chinese state-sponsored group unique in conducting both espionage and financially motivated operations. Targets gaming, healthcare, and high-tech industries globally.',
    targets: ['Gaming companies', 'Healthcare providers', 'Software vendors', 'Telecommunications', 'High-tech manufacturers'],
    sectors: ['Gaming', 'Healthcare', 'Software', 'Telecom'],
    ttps: [
      { id: 'ttp-018', technique: 'Supply Chain Compromise', tactic: 'Initial Access', mitreId: 'T1195.001', description: 'Compromise software updates', detection: 'Code signing validation, update verification' },
      { id: 'ttp-019', technique: 'DLL Search Order Hijacking', tactic: 'Persistence', mitreId: 'T1574.001', description: 'DLL sideloading', detection: 'DLL monitoring, signed binary enforcement' },
      { id: 'ttp-020', technique: 'Digital Certificate Theft', tactic: 'Credential Access', mitreId: 'T1600.001', description: 'Steal code-signing certificates', detection: 'Certificate inventory, HSM protection' }
    ],
    indicators: [],
    campaigns: ['camp-007'],
    attributionConfidence: 93
  },
  {
    id: 'apt-006',
    name: 'OilRig (APT34)',
    aliases: ['Helix Kitten', 'Twisted Kitten', 'Crambus'],
    country: 'Iran',
    motivation: 'Espionage',
    sophistication: 'intermediate',
    active: true,
    firstSeen: '2014-01-01',
    lastActivity: '2024-11-20',
    description: 'Iranian Ministry of Intelligence and Security (MOIS) group focusing on Middle East targets. Known for PowerShell-based tools and DNS tunneling.',
    targets: ['Middle East governments', 'US financial sector', 'Energy companies', 'Academic institutions'],
    sectors: ['Government', 'Finance', 'Energy', 'Education'],
    ttps: [
      { id: 'ttp-021', technique: 'Phishing', tactic: 'Initial Access', mitreId: 'T1566', description: 'Credential harvesting phishing', detection: 'Email security gateways, anti-phishing' },
      { id: 'ttp-022', technique: 'DNS Tunneling', tactic: 'Command and Control', mitreId: 'T1072.001', description: 'DNS-based data exfiltration', detection: 'DNS query length monitoring, anomaly detection' },
      { id: 'ttp-023', technique: 'PowerShell', tactic: 'Execution', mitreId: 'T1059.001', description: 'Custom PowerShell tools', detection: 'Script block logging, constrained language mode' }
    ],
    indicators: [],
    campaigns: ['camp-008'],
    attributionConfidence: 89
  }
];

const THREAT_ACTORS: ThreatActor[] = [
  {
    id: 'ta-001',
    name: 'TA564 ( TrickBot Gang)',
    aliases: ['Wizard Spider', 'ITG23'],
    type: 'cybercrime',
    country: 'Russia/Eastern Europe',
    capabilities: ['Ransomware deployment', 'Banking trojans', 'Initial access brokering', 'Affiliate management'],
    resources: ['Conti ransomware', 'TrickBot botnet', 'BazarBackdoor', 'Large affiliate network'],
    activeSince: '2016-01-01',
    knownCampaigns: ['camp-009', 'camp-010'],
    associatedGroups: [],
    profile: 'Sophisticated cybercrime syndicate operating a ransomware-as-a-service model. Started with banking trojans before pivoting to ransomware. Known for aggressive tactics and double extortion.'
  },
  {
    id: 'ta-002',
    name: 'LockBit Suppression',
    aliases: ['LockBit', 'LockBit Black', 'LockBit 2.0', 'LockBit 3.0'],
    type: 'cybercrime',
    country: 'Russia (alleged)',
    capabilities: ['RaaS platform', 'Data leak sites', 'Automated attack chains', 'Affiliate recruitment'],
    resources: ['LockBit builder', 'StealBit exfiltration tool', 'Dark web presence', 'Extensive affiliate program'],
    activeSince: '2019-09-01',
    knownCampaigns: ['camp-011'],
    associatedGroups: [],
    profile: 'Most prolific ransomware operation in recent years. Operates RaaS model with sophisticated automation. Claims to be apolitical but avoids CIS targets.'
  },
  {
    id: 'ta-003',
    name: 'WIZARD SPIDER',
    aliases: ['ITG23', 'Conti Team', 'Ryuk operators'],
    type: 'cybercrime',
    country: 'Russia',
    capabilities: ['Ransomware', 'Manual lateral movement', 'Active Directory compromise', 'Data exfiltration'],
    resources: ['Ryuk ransomware', 'Conti ransomware', 'TrickBot', 'Kerberos tooling'],
    activeSince: '2018-08-01',
    knownCampaigns: ['camp-012'],
    associatedGroups: [],
    profile: 'Elite ransomware group known for manual hands-on-keyboard attacks. Conti leaks revealed internal chat logs showing professional operation structure.'
  },
  {
    id: 'ta-004',
    name: 'Anonymous Sudan',
    aliases: ['Anonymous Sudan 002', 'Storm-1359'],
    type: 'hacktivist',
    country: 'Unknown (claims Sudan)',
    capabilities: ['DDoS attacks', 'Website defacement', 'DDoS-for-hire services'],
    resources: ['DDoS infrastructure', 'Social media following', 'Cloud-based attack tools'],
    activeSince: '2023-01-01',
    knownCampaigns: ['camp-013'],
    associatedGroups: [],
    profile: 'Hacktivist group claiming to operate from Sudan. Conducts DDoS attacks against Western targets. Affiliations with pro-Russian hacktivist groups suspected.'
  }
];

const CAMPAIGNS: Campaign[] = [
  {
    id: 'camp-001',
    name: 'Operation GhostEmperor',
    status: 'active',
    startDate: '2024-06-01',
    threatActor: 'ta-001',
    aptGroup: 'apt-001',
    targets: ['European government agencies', 'NATO partners', 'Defense contractors'],
    vectors: ['Spearphishing', 'Watering hole', 'Supply chain'],
    objectives: ['Intelligence collection', 'Persistent access', 'Credential theft'],
    iocs: ['ioc-001', 'ioc-005', 'ioc-010'],
    malwareUsed: [],
    impact: 'critical',
    description: 'Ongoing APT28 campaign targeting European defense sector using Cobalt Strike and custom backdoors. Multiple zero-days observed.',
    timeline: [
      { date: '2024-06-01', event: 'First phishing emails detected targeting German MoD', severity: 'warning' },
      { date: '2024-07-15', event: 'Zero-day CVE-2024-21412 exploited', severity: 'danger' },
      { date: '2024-09-20', event: 'Lateral movement to partner networks detected', severity: 'danger' },
      { date: '2025-01-10', event: 'New C2 infrastructure deployed', severity: 'warning' }
    ]
  },
  {
    id: 'camp-002',
    name: 'SUNBURST Supply Chain Attack',
    status: 'concluded',
    startDate: '2020-03-01',
    endDate: '2021-04-15',
    threatActor: '',
    aptGroup: 'apt-002',
    targets: ['SolarWinds Orion customers', 'US Federal agencies', 'Technology companies', 'Fortune 500'],
    vectors: ['Supply chain compromise', 'Trojanized software update'],
    objectives: ['Long-term espionage', 'Intellectual property theft', 'Government surveillance'],
    iocs: ['ioc-005', 'ioc-006'],
    malwareUsed: ['mal-007'],
    impact: 'critical',
    description: 'Historic supply chain attack via compromised SolarWinds Orion updates. Estimated 18,000+ affected organizations worldwide.',
    timeline: [
      { date: '2020-03-01', event: 'Build system compromise begins', severity: 'info' },
      { date: '2020-09-01', event: 'Malicious updates distributed', severity: 'danger' },
      { date: '2020-12-13', event: 'FireEye/Mandiant public disclosure', severity: 'info' },
      { date: '2021-04-15', event: 'Campaign declared concluded by US Gov', severity: 'info' }
    ]
  },
  {
    id: 'camp-003',
    name: 'DPRK Cryptocurrency Heist Wave',
    status: 'active',
    startDate: '2024-01-01',
    threatActor: '',
    aptGroup: 'apt-003',
    targets: ['Cryptocurrency exchanges', 'DeFi protocols', 'VC firms', 'Individual whales'],
    vectors: ['Social engineering', 'Supply chain', 'Smart contract exploits'],
    objectives: ['Financial theft', 'Cryptocurrency laundering', 'Fund DPRK programs'],
    iocs: ['ioc-002', 'ioc-007'],
    malwareUsed: ['mal-005'],
    impact: 'high',
    description: 'Lazarus Group multi-pronged campaign targeting crypto ecosystem through various vectors including fake job offers and DeFi exploits.',
    timeline: [
      { date: '2024-01-15', event: '$100M+ stolen from cross-chain bridge', severity: 'danger' },
      { date: '2024-04-12', event: 'AppleJeus variants targeting macOS users', severity: 'warning' },
      { date: '2024-08-20', event: 'Fake LinkedIn recruiting campaign launched', severity: 'warning' },
      { date: '2025-01-08', event: 'New wallet cluster identified', severity: 'warning' }
    ]
  },
  {
    id: 'camp-004',
    name: 'Operation Dream Job',
    status: 'active',
    startDate: '2023-06-01',
    threatActor: '',
    aptGroup: 'apt-003',
    targets: ['Blockchain developers', 'Security researchers', 'Cryptocurrency employees'],
    vectors: ['LinkedIn phishing', 'Telegram recruitment', 'Fake coding challenges'],
    objectives: ['Initial access to crypto companies', 'Source code theft', 'Wallet key extraction'],
    iocs: ['ioc-007'],
    malwareUsed: ['mal-005'],
    impact: 'high',
    description: 'Lazarus campaign using fake job offers at legitimate-sounding companies to distribute macOS and Windows malware to crypto industry professionals.',
    timeline: [
      { date: '2023-06-01', event: 'First fake job offers on LinkedIn', severity: 'warning' },
      { date: '2023-11-15', event: 'macOS variant (AppleJeus) discovered', severity: 'danger' },
      { date: '2024-05-20', event: 'Multiple security firms infected', severity: 'danger' }
    ]
  },
  {
    id: 'camp-005',
    name: 'Conti Ransomware Campaign',
    status: 'dormant',
    startDate: '2022-01-01',
    endDate: '2023-06-30',
    threatActor: 'ta-003',
    targets: ['Healthcare organizations', 'Schools', 'Local governments', 'Manufacturing'],
    vectors: ['TrickBot initial access', 'RDP brute force', 'Phishing emails'],
    objectives: ['Ransom payments', 'Data exfiltration', 'Business disruption'],
    iocs: ['ioc-004'],
    malwareUsed: ['mal-004'],
    impact: 'critical',
    description: 'Major Conti ransomwave affecting hundreds of organizations. Internal leaks exposed operational details before group disbanded.',
    timeline: [
      { date: '2022-01-01', event: 'Conti operations peak activity', severity: 'danger' },
      { date: '2022-02-26', event: 'Conti declares support for Russia (Ukraine invasion)', severity: 'info' },
      { date: '2022-05-01', event: 'Chat leaks begin publication', severity: 'info' },
      { date: '2023-06-30', event: 'Conti officially shuts down', severity: 'info' }
    ]
  },
  {
    id: 'camp-006',
    name: 'Industroyer2 Ukraine Infrastructure',
    status: 'concluded',
    startDate: '2022-02-01',
    endDate: '2022-04-30',
    threatActor: '',
    aptGroup: 'apt-004',
    targets: ['Ukrainian energy grid', 'Railway systems', 'Government networks'],
    vectors: ['Pre-positioned malware', 'Supply chain', 'Insider access'],
    objectives: ['Infrastructure disruption', 'Psychological warfare', 'Military advantage'],
    iocs: [],
    malwareUsed: ['mal-008'],
    impact: 'critical',
    description: 'Destructive Sandworm campaign against Ukrainian critical infrastructure during invasion. Industroyer2 targeted energy management systems.',
    timeline: [
      { date: '2022-02-01', event: 'Malware pre-positioned in target networks', severity: 'danger' },
      { date: '2022-02-24', event: 'Destructive wipers activated (HermeticWiper)', severity: 'danger' },
      { date: '2022-03-08', event: 'Industroyer2 deployed against energy company', severity: 'danger' },
      { date: '2022-04-30', event: 'Campaign activity subsides', severity: 'info' }
    ]
  },
  {
    id: 'camp-007',
    name: 'Winnti Supply Chain Attacks',
    status: 'active',
    startDate: '2023-01-01',
    threatActor: '',
    aptGroup: 'apt-005',
    targets: ['Game developers', 'Software vendors', 'Hong Kong activists'],
    vectors: ['DLL sideloading', 'Code signing abuse', 'Update mechanism compromise'],
    objectives: ['IP theft', 'Surveillance of dissidents', 'Economic espionage'],
    iocs: [],
    malwareUsed: ['mal-009'],
    impact: 'high',
    description: 'APT41 ongoing campaign compromising game companies and software supply chains for intellectual property theft and surveillance.',
    timeline: [
      { date: '2023-01-15', event: 'New game studio compromise discovered', severity: 'warning' },
      { date: '2023-08-20', event: 'Stolen certificates used to sign malware', severity: 'danger' },
      { date: '2024-03-10', event: 'HK activist targeting confirmed', severity: 'warning' },
      { date: '2025-01-05', event: 'New supply chain vector identified', severity: 'warning' }
    ]
  },
  {
    id: 'camp-008',
    name: 'OilRig Middle East Espionage',
    status: 'active',
    startDate: '2024-03-01',
    threatActor: '',
    aptGroup: 'apt-006',
    targets: ['Middle Eastern governments', 'Regional airlines', 'Energy companies', 'Universities'],
    vectors: ['Password spraying', 'Phishing', 'DNS tunneling'],
    objectives: ['Regional intelligence gathering', 'Access to sensitive communications'],
    iocs: [],
    malwareUsed: ['mal-010'],
    impact: 'medium',
    description: 'Iranian APT34/OilRig campaign targeting Middle Eastern entities for strategic intelligence collection using custom PowerShell toolset.',
    timeline: [
      { date: '2024-03-01', event: 'Phishing wave against regional targets', severity: 'warning' },
      { date: '2024-07-15', event: 'New POWDERYPSH variant deployed', severity: 'warning' },
      { date: '2024-11-20', event: 'Continued surveillance activity detected', severity: 'info' }
    ]
  },
  {
    id: 'camp-009',
    name: 'Emotet Malspam Resurgence',
    status: 'active',
    startDate: '2024-01-01',
    threatActor: 'ta-001',
    targets: ['Global enterprises', 'Small businesses', 'Government agencies', 'Healthcare'],
    vectors: ['Malspam', 'Macro-enabled documents', 'OneNote attachments'],
    objectives: ['Initial access brokering', 'Banking credential theft', 'Ransomware distribution'],
    iocs: ['ioc-003', 'ioc-008', 'ioc-011', 'ioc-017'],
    malwareUsed: ['mal-001', 'mal-002'],
    impact: 'high',
    description: 'Emotet botnet resurgence as primary initial access broker for ransomware affiliates. Massive spam waves delivering TrickBot and other payloads.',
    timeline: [
      { date: '2024-01-01', event: 'Emotet returns after takedown hiatus', severity: 'warning' },
      { date: '2024-04-01', event: 'OneNote attachment vector introduced', severity: 'warning' },
      { date: '2024-09-15', event: 'Record spam volume observed', severity: 'danger' },
      { date: '2025-01-13', event: 'Continued high-volume campaigns', severity: 'warning' }
    ]
  },
  {
    id: 'camp-010',
    name: 'LockBit Global Ransomware Wave',
    status: 'active',
    startDate: '2024-06-01',
    threatActor: 'ta-002',
    targets: ['Manufacturing', 'Professional services', 'Healthcare', 'Education'],
    vectors: ['Purchased access', 'Exploited vulnerabilities', 'Phishing'],
    objectives: ['Ransom payments', 'Data leak extortion', 'Reputation damage'],
    iocs: ['ioc-009', 'ioc-012', 'ioc-016'],
    malwareUsed: ['mal-003'],
    impact: 'critical',
    description: 'LockBit 3.0 continues dominant position in ransomware landscape with automated attack chains and aggressive double extortion tactics.',
    timeline: [
      { date: '2024-06-01', event: 'LockBit 3.0 major version release', severity: 'danger' },
      { date: '2024-09-01', event: 'Bug bounty program announced', severity: 'info' },
      { date: '2024-11-15', event: 'Law enforcement action disrupts infrastructure', severity: 'info' },
      { date: '2024-12-01', event: 'Operations resume on new infrastructure', severity: 'danger' },
      { date: '2025-01-14', event: 'New victims posted daily', severity: 'danger' }
    ]
  }
];

const MALWARE_FAMILIES: MalwareFamily[] = [
  {
    id: 'mal-001',
    name: 'Emotet',
    aliases: ['Geodo', 'Heodo'],
    type: 'trojan',
    firstSeen: '2014-01-01',
    lastSeen: '2025-01-13',
    status: 'active',
    description: 'Advanced modular banking trojan turned initial access broker. Delivers TrickBot and ransomware payloads. Operated by TA564 (TrickBot Gang).',
    authors: ['TA564 (TrickBot Gang)'],
    ttps: [
      { id: 'mttp-001', technique: 'Spearphishing', tactic: 'Initial Access', mitreId: 'T1566.001', description: 'Massive malspam campaigns', detection: 'Email security, sandboxing' },
      { id: 'mttp-002', technique: 'Command and Control', tactic: 'C2', mitreId: 'T1071.002', description: 'Encrypted C2 over HTTPS', detection: 'Network traffic analysis' },
      { id: 'mttp-003', technique: 'Obfuscated Files or Information', tactic: 'Defense Evasion', mitreId: 'T1027', description: 'Heavy obfuscation and packing', detection: 'Unpacking, static analysis' }
    ],
    samples: [
      { hash: 'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2', type: 'PE32+', size: '512KB', submitted: '2024-07-15', detectionRate: 58 },
      { hash: 'b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3', type: 'PE32+', size: '487KB', submitted: '2024-09-20', detectionRate: 62 }
    ],
    indicators: ['ioc-003', 'ioc-008', 'ioc-011', 'ioc-017'],
    associatedGroups: ['ta-001']
  },
  {
    id: 'mal-002',
    name: 'TrickBot',
    aliases: ['TrickLoader', 'Diavol'],
    type: 'trojan',
    firstSeen: '2016-01-01',
    lastSeen: '2025-01-12',
    status: 'active',
    description: 'Modular banking trojan evolved into full-featured attack platform. Provides reconnaissance, lateral movement, and ransomware deployment capabilities.',
    authors: ['TA564 (TrickBot Gang)', 'Conti developers'],
    ttps: [
      { id: 'mttp-004', technique: 'Brute Force', tactic: 'Credential Access', mitreId: 'T1110.001', description: 'Password guessing', detection: 'Account lockout monitoring' },
      { id: 'mttp-005', technique: 'Remote Services', tactic: 'Lateral Movement', mitreId: 'T1021.001', description: 'RDP for lateral movement', detection: 'RDP log monitoring' }
    ],
    samples: [
      { hash: 'c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4', type: 'DLL', size: '2.1MB', submitted: '2024-08-10', detectionRate: 55 }
    ],
    indicators: ['ioc-003'],
    associatedGroups: ['ta-001']
  },
  {
    id: 'mal-003',
    name: 'LockBit',
    aliases: ['LockBit Black', 'LockBit 2.0', 'LockBit 3.0'],
    type: 'ransomware',
    firstSeen: '2019-09-01',
    lastSeen: '2025-01-14',
    status: 'active',
    description: 'Ransomware-as-a-service leader with sophisticated encryption, automated lateral movement, and data exfiltration capabilities. Uses StealBit for data theft.',
    authors: ['LockBit Suppression'],
    ttps: [
      { id: 'mttp-006', technique: 'Data Encrypted for Impact', tactic: 'Impact', mitreId: 'T1486', description: 'AES-256 + RSA file encryption', detection: 'Ransom note detection, file entropy' },
      { id: 'mttp-007', technique: 'Exfiltration Over Alternative Protocol', tactic: 'Collection', mitreId: 'T1048.003', description: 'StealBit exfiltration tool', detection: 'DLP, egress monitoring' },
      { id: 'mttp-008', technique: 'Inhibit System Recovery', tactic: 'Impact', mitreId: 'T1490', description: 'Delete shadow copies and backups', detection: 'VSS monitoring, WMIC events' }
    ],
    samples: [
      { hash: 'f8e7d6c5b4a3928170650483726150405162738495061728394051627384950a1', type: 'PE64', size: '128KB', submitted: '2024-08-20', detectionRate: 67 },
      { hash: 'd4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5', type: 'PE64', size: '135KB', submitted: '2024-11-01', detectionRate: 70 }
    ],
    indicators: ['ioc-004', 'ioc-009', 'ioc-012', 'ioc-016'],
    associatedGroups: ['ta-002'],
    ransomAmount: '$500K - $10M average',
    encryptionAlgo: 'RSA-2048 + AES-256-CBC'
  },
  {
    id: 'mal-004',
    name: 'Conti',
    aliases: ['Conti v1', 'Conti v2', 'Conti v3'],
    type: 'ransomware',
    firstSeen: '2019-05-01',
    lastSeen: '2023-06-30',
    status: 'inactive',
    description: 'Formerly most profitable ransomware operation. Disbanded after internal chat leaks. Known for manual hands-on-keyboard attacks and aggressive negotiations.',
    authors: ['WIZARD SPIDER (ITG23)'],
    ttps: [
      { id: 'mttp-009', technique: 'Remote System Discovery', tactic: 'Discovery', mitreId: 'T1018', description: 'Network enumeration', detection: 'NetBIOS/SMB monitoring' },
      { id: 'mttp-010', technique: 'Scheduled Task/Job', tactic: 'Persistence', mitreId: 'T1053.005', description: 'Scheduled task persistence', detection: 'Task scheduler auditing' }
    ],
    samples: [
      { hash: 'e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6', type: 'PE64', size: '145KB', submitted: '2022-12-15', detectionRate: 72 }
    ],
    indicators: ['ioc-004'],
    associatedGroups: ['ta-003'],
    ransomAmount: '$500K - $20M+',
    encryptionAlgo: 'RSA-4096 + ChaCha20'
  },
  {
    id: 'mal-005',
    name: 'AppleJeus',
    aliases: ['KOREA_MAC', 'Lazarus macOS malware'],
    type: 'trojan',
    firstSeen: '2018-01-01',
    lastSeen: '2025-01-08',
    status: 'active',
    description: 'Lazarus Group macOS malware family delivered via fake cryptocurrency trading applications and job recruitment campaigns.',
    authors: ['Lazarus Group'],
    ttps: [
      { id: 'mttp-011', technique: 'Spearphishing', tactic: 'Initial Access', mitreId: 'T1566', description: 'Fake job offers and apps', detection: 'Code signature verification' },
      { id: 'mttp-012', technique: 'Application Deployment', tactic: 'Persistence', mitreId: 'T1543.001', description: 'Launch agent installation', detection: 'Launch daemon monitoring' }
    ],
    samples: [
      { hash: 'f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7', type: 'Mach-O', size: '8.2MB', submitted: '2024-04-12', detectionRate: 45 }
    ],
    indicators: ['ioc-002'],
    associatedGroups: ['apt-003']
  },
  {
    id: 'mal-006',
    name: 'Ryuk',
    aliases: ['WizardSpider ransomware'],
    type: 'ransomware',
    firstSeen: '2018-08-01',
    lastSeen: '2024-12-20',
    status: 'evolved',
    description: 'Targeted ransomware used by WIZARD SPIDER. Evolved from Hermes ransomware codebase. Known for extremely high ransom demands and selective targeting.',
    authors: ['WIZARD SPIDER'],
    ttps: [
      { id: 'mttp-013', technique: 'Data Encrypted for Impact', tactic: 'Impact', mitreId: 'T1486', description: 'Aggressive file encryption', detection: 'File modification monitoring' },
      { id: 'mttp-014', technique: 'Process Injection', tactic: 'Defense Evasion', mitreId: 'T1055', description: 'Inject into legitimate processes', detection: 'Process injection detection' }
    ],
    samples: [
      { hash: '1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef', type: 'PE64', size: '98KB', submitted: '2024-05-10', detectionRate: 65 }
    ],
    indicators: [],
    associatedGroups: ['ta-003'],
    ransomAmount: '$1M - $50M+',
    encryptionAlgo: 'RSA-4096 + AES-256'
  },
  {
    id: 'mal-007',
    name: 'SUNBURST (SolarWinds)',
    aliases: ['Sunburst', 'Solarigate', 'Solorigate', 'Raindance'],
    type: 'backdoor',
    firstSeen: '2020-03-01',
    lastSeen: '2021-04-15',
    status: 'inactive',
    description: 'Historic supply chain backdoor inserted into SolarWinds Orion platform updates. Dormant for 2 weeks before activating C2 beaconing.',
    authors: ['APT29 (Cozy Bear)'],
    ttps: [
      { id: 'mttp-015', technique: 'Supply Chain Compromise', tactic: 'Initial Access', mitreId: 'T1195.002', description: 'Trojanized software update', detection: 'SBOM, build pipeline security' },
      { id: 'mttp-016', technique: 'Triggered C2 Communication', tactic: 'C2', mitreId: 'T1584.002', description: 'Dormant then activates', detection: 'Network baseline, anomaly detection' }
    ],
    samples: [
      { hash: '7890abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890', type: 'DLL', size: '1.4MB', submitted: '2020-12-13', detectionRate: 82 }
    ],
    indicators: ['ioc-005', 'ioc-006'],
    associatedGroups: ['apt-002']
  },
  {
    id: 'mal-008',
    name: 'Industroyer2',
    aliases: ['Industroyer v2', 'ELECTRUM'],
    type: 'worm',
    firstSeen: '2022-02-01',
    lastSeen: '2022-04-30',
    status: 'inactive',
    description: 'Destructive malware targeting industrial control systems (ICS). Used by Sandworm against Ukrainian energy infrastructure during 2022 invasion.',
    authors: ['Sandworm Team (GRU GTsST)'],
    ttps: [
      { id: 'mttp-017', technique: 'Data Destruction', tactic: 'Impact', mitreId: 'T1485', description: 'ICS-specific destructive capability', detection: 'ICS anomaly detection, protocol analysis' },
      { id: 'mttp-018', technique: 'Inhibit System Recovery', tactic: 'Impact', mitreId: 'T1490', description: 'Delete recovery options', detection: 'Backup integrity monitoring' }
    ],
    samples: [
      { hash: '890abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890ab', type: 'EXE', size: '220KB', submitted: '2022-03-08', detectionRate: 78 }
    ],
    indicators: [],
    associatedGroups: ['apt-004']
  },
  {
    id: 'mal-009',
    name: 'Winnti/PortDoor',
    aliases: ['Winnti', 'PortDoor', 'ShadowPad'],
    type: 'backdoor',
    firstSeen: '2013-01-01',
    lastSeen: '2025-01-05',
    status: 'active',
    description: 'APT41 signature backdoor used in supply chain compromises. Evolves continuously with new variants and evasion techniques.',
    authors: ['APT41 (Winnti Group)'],
    ttps: [
      { id: 'mttp-019', technique: 'DLL Side-Loading', tactic: 'Persistence', mitreId: 'T1574.001', description: 'Legitimate DLL replacement', detection: 'DLL monitoring, code signing' },
      { id: 'mttp-020', technique: 'Rootkit', tactic: 'Defense Evasion', mitreId: 'T1014', description: 'Kernel-level hiding', detection: 'Kernel integrity checking' }
    ],
    samples: [
      { hash: '90abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890abc', type: 'DLL', size: '156KB', submitted: '2024-08-20', detectionRate: 52 }
    ],
    indicators: [],
    associatedGroups: ['apt-005']
  },
  {
    id: 'mal-010',
    name: 'POWDERYPSH/BondUpdater',
    aliases: ['POWDERYPSH', 'BondUpdater', 'Karkoff'],
    type: 'trojan',
    firstSeen: '2017-01-01',
    lastSeen: '2024-11-20',
    status: 'active',
    description: 'OilRig/APT34 custom PowerShell-based backdoor with DNS tunneling capabilities for covert C2 communication.',
    authors: ['OilRig (APT34)'],
    ttps: [
      { id: 'mttp-021', technique: 'PowerShell', tactic: 'Execution', mitreId: 'T1059.001', description: 'PowerShell-based payload', detection: 'Script block logging' },
      { id: 'mttp-022', technique: 'Protocol Tunneling', tactic: 'C2', mitreId: 'T1572', description: 'DNS tunneling for C2', detection: 'DNS query analysis' }
    ],
    samples: [
      { hash: 'abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcd', type: 'PS1', size: '45KB', submitted: '2024-07-15', detectionRate: 38 }
    ],
    indicators: [],
    associatedGroups: ['apt-006']
  }
];

const VULNERABILITIES: Vulnerability[] = [
  {
    cve: 'CVE-2024-21412',
    cvss: 9.8,
    severity: 'critical',
    product: 'Windows SmartScreen Security Feature Bypass',
    vendor: 'Microsoft',
    description: 'Security feature bypass vulnerability allowing attackers to bypass SmartScreen protections and deliver malicious files.',
    exploitAvailable: true,
    activelyExploited: true,
    patchAvailable: true,
    firstSeenExploitation: '2024-01-19',
    threatActors: ['APT28', 'Multiple cybercriminal groups']
  },
  {
    cve: 'CVE-2024-34098',
    cvss: 9.8,
    severity: 'critical',
    product: 'Oracle WebLogic Server',
    vendor: 'Oracle',
    description: 'Remote code execution vulnerability in WebLogic Server allowing unauthenticated attackers to take complete control.',
    exploitAvailable: true,
    activelyExploited: true,
    patchAvailable: true,
    firstSeenExploitation: '2024-07-18',
    threatActors: ['LockBit affiliates', 'Unknown threat actors']
  },
  {
    cve: 'CVE-2024-37084',
    cvss: 9.8,
    severity: 'critical',
    product: 'VMware vCenter Server',
    vendor: 'VMware',
    description: 'Authentication bypass vulnerability allowing unauthenticated remote code execution with root privileges.',
    exploitAvailable: true,
    activelyExploited: true,
    patchAvailable: true,
    firstSeenExploitation: '2024-06-25',
    threatActors: ['Ransomware groups', 'APT actors']
  },
  {
    cve: 'CVE-2024-21887',
    cvss: 9.9,
    severity: 'critical',
    product: 'Ivanti Connect Secure / Policy Secure',
    vendor: 'Ivanti',
    description: 'Command injection vulnerability allowing authenticated administrators to execute arbitrary commands on the underlying operating system.',
    exploitAvailable: true,
    activelyExploited: true,
    patchAvailable: true,
    firstSeenExploitation: '2024-01-10',
    threatActors: ['APT29', 'Multiple threat actors']
  },
  {
    cve: 'CVE-2024-1709',
    cvss: 10.0,
    severity: 'critical',
    product: 'ConnectSecure Appliance',
    vendor: 'Ivanti',
    description: 'Authentication bypass vulnerability enabling unauthenticated attackers to access restricted resources.',
    exploitAvailable: true,
    activelyExploited: true,
    patchAvailable: true,
    firstSeenExploitation: '2024-01-10',
    threatActors: ['Multiple threat actors']
  },
  {
    cve: 'CVE-2023-44487',
    cvss: 7.5,
    severity: 'high',
    product: 'HTTP/2 Protocol Implementation',
    vendor: 'Multiple vendors',
    description: 'HTTP/2 Rapid Reset Attack (Rapid Reset DoS) affecting multiple HTTP/2 implementations.',
    exploitAvailable: true,
    activelyExploited: true,
    patchAvailable: true,
    firstSeenExploitation: '2023-10-09',
    threatActors: ['Anonymous Sudan', 'Other DDoS actors']
  },
  {
    cve: 'CVE-2024-27198',
    cvss: 9.8,
    severity: 'critical',
    product: 'JetBrains TeamCity Server',
    vendor: 'JetBrains',
    description: 'Authentication bypass vulnerability allowing unauthenticated administrative access to TeamCity servers.',
    exploitAvailable: true,
    activelyExploited: true,
    patchAvailable: true,
    firstSeenExploitation: '2024-03-04',
    threatActors: ['Ransomware groups', 'Crypto miners']
  },
  {
    cve: 'CVE-2024-3094',
    cvss: 10.0,
    severity: 'critical',
    product: 'XZ Utils (liblzma)',
    vendor: 'XZ Utils Project',
    description: 'Backdoor inserted into XZ utils compression library via supply chain compromise. Allows SSH authentication bypass.',
    exploitAvailable: true,
    activelyExploited: false,
    patchAvailable: true,
    firstSeenExploitation: '2024-03-29',
    threatActors: ['Suspected nation-state actor']
  },
  {
    cve: 'CVE-2024-0003',
    cvss: 9.8,
    severity: 'critical',
    product: 'Ivanti EPMM',
    vendor: 'Ivanti',
    description: 'Authentication bypass vulnerability in Endpoint Manager Mobile allowing unauthenticated API access.',
    exploitAvailable: true,
    activelyExploited: true,
    patchAvailable: true,
    firstSeenExploitation: '2024-01-12',
    threatActors: ['Multiple threat actors']
  },
  {
    cve: 'CVE-2024-20667',
    cvss: 8.8,
    severity: 'high',
    product: 'Windows SmartScreen',
    vendor: 'Microsoft',
    description: 'Security feature bypass allowing malicious files to evade SmartScreen reputation checks.',
    exploitAvailable: true,
    activelyExploited: true,
    patchAvailable: true,
    firstSeenExploitation: '2024-01-19',
    threatActors: ['APT28', 'Cybercriminal groups']
  }
];

const TTA_MAPPINGS: TTAMapping[] = [
  {
    tactic: 'Initial Access',
    techniques: [
      { id: 'T1566.001', name: 'Spearphishing Attachment', description: 'Sending phishing emails with malicious attachments', detection: 'Email gateway scanning, sandbox analysis', mitigation: 'Security awareness training, email filtering', coverage: 85 },
      { id: 'T1566.002', name: 'Spearphishing Link', description: 'Sending phishing emails containing malicious links', detection: 'URL analysis, link sandboxing', mitigation: 'User training, URL filtering', coverage: 80 },
      { id: 'T1195.001', name: 'Compromise Software Supply Chain', description: 'Compromising software before delivery to customer', detection: 'Software composition analysis, SBOM', mitigation: 'Vendor assessment, code review', coverage: 60 },
      { id: 'T1195.002', name: 'Compromise Software Update Mechanism', description: 'Compromising software update processes', detection: 'Update integrity verification', mitigation: 'Signed updates, verification', coverage: 55 },
      { id: 'T1078.004', name: 'Cloud Accounts', description: 'Using valid cloud accounts', detection: 'Cloud audit logs, UEBA', mitigation: 'MFA, conditional access', coverage: 70 }
    ]
  },
  {
    tactic: 'Execution',
    techniques: [
      { id: 'T1059.001', name: 'PowerShell', description: 'Using PowerShell for execution', detection: 'PowerShell logging, AMSI', mitigation: 'Constrained language mode, SRP', coverage: 90 },
      { id: 'T1059.005', name: 'Visual Basic Script', description: 'Using VBScript for execution', detection: 'Script logging, WMI events', mitigation: 'Disable WSH, AppLocker', coverage: 75 },
      { id: 'T1047', name: 'Windows Management Instrumentation', description: 'Using WMI for execution', detection: 'WMI event logging', mitigation: 'WMI namespace monitoring', coverage: 70 },
      { id: 'T1204.002', name: 'Malicious File', description: 'User executing malicious file', detection: 'EDR, application whitelisting', mitigation: 'Training, application controls', coverage: 65 }
    ]
  },
  {
    tactic: 'Persistence',
    techniques: [
      { id: 'T1547.001', name: 'Registry Run Keys / Startup Folder', description: 'Adding registry keys for persistence', detection: 'Registry monitoring', mitigation: 'Registry ACLs, startup monitoring', coverage: 95 },
      { id: 'T1053.005', name: 'Scheduled Task/Job', description: 'Creating scheduled tasks', detection: 'Task scheduler auditing', mitigation: 'Task restrictions, logging', coverage: 88 },
      { id: 'T1574.001', name: 'DLL Search Order Hijacking', description: 'Placing malicious DLL in search path', detection: 'DLL load monitoring', mitigation: 'Safe DLL search mode', coverage: 70 },
      { id: 'T1543.001', name: 'Launch Agent/Daemon', description: 'Creating launch agents (macOS)', detection: 'Launch daemon monitoring', mitigation: 'Launch restrictions', coverage: 75 }
    ]
  },
  {
    tactic: 'Privilege Escalation',
    techniques: [
      { id: 'T1548.002', name: 'Bypass User Account Control', description: 'Bypassing UAC mechanisms', detection: 'UAC bypass detection', mitigation: 'Admin approval mode, EA', coverage: 85 },
      { id: 'T1068', name: 'Exploitation for Privilege Escalation', description: 'Exploiting software vulnerabilities', detection: 'Patch management, EDR', mitigation: 'Prompt patching, least privilege', coverage: 70 },
      { id: 'T1078.003', name: 'Local Accounts', description: 'Using local accounts', detection: 'Account creation monitoring', mitigation: 'Account lifecycle management', coverage: 90 }
    ]
  },
  {
    tactic: 'Defense Evasion',
    techniques: [
      { id: 'T1027', name: 'Obfuscated Files or Information', description: 'Obfuscating files to evade detection', detection: 'Static analysis, unpacking', mitigation: 'Signature-based detection', coverage: 75 },
      { id: 'T1055', name: 'Process Injection', description: 'Injecting code into processes', detection: 'Injection detection, EDR', mitigation: 'Process monitoring, hooks', coverage: 80 },
      { id: 'T1562.001', name: 'Impair Defenses: Disable or Modify Tools', description: 'Disabling security tools', detection: 'Tamper protection, EDR', mitigation: 'Tamper protection, EDR', coverage: 85 },
      { id: 'T1070.001', name: 'Clear Windows Event Logs', description: 'Clearing Windows logs', detection: 'Log forwarding, SIEM', mitigation: 'Centralized logging', coverage: 92 }
    ]
  },
  {
    tactic: 'Credential Access',
    techniques: [
      { id: 'T1110.001', name: 'Password Guessing', description: 'Brute force password attempts', detection: 'Account lockout monitoring', mitigation: 'Account lockout, MFA', coverage: 95 },
      { id: 'T1003.001', name: 'LSASS Memory', description: 'Dumping LSASS memory', detection: 'LSASS protection, EDR', mitigation: 'LSASS protection, PPL', coverage: 85 },
      { id: 'T1557.001', name: 'LLMNR/NBT-NS Poisoning', description: 'Protocol spoofing for credentials', detection: 'Network monitoring', mitigation: 'Disable LLMNR/NBT-NS', coverage: 90 },
      { id: 'T1111', name: 'Multi-Factor Authentication Interception', description: 'Intercepting MFA prompts/tokens', detection: 'MFA anomaly detection', mitigation: 'FIDO2, number matching', coverage: 65 }
    ]
  },
  {
    tactic: 'Discovery',
    techniques: [
      { id: 'T1018', name: 'Remote System Discovery', description: 'Discovering remote systems', detection: 'NetBIOS/SMB monitoring', mitigation: 'Network segmentation', coverage: 80 },
      { id: 'T1082', name: 'System Information Discovery', description: 'Gathering system information', detection: 'Process monitoring', mitigation: 'Restrict system info commands', coverage: 70 },
      { id: 'T1049', name: 'System Network Connections Discovery', description: 'Enumerating network connections', detection: 'Connection monitoring', mitigation: 'Network visibility', coverage: 75 }
    ]
  },
  {
    tactic: 'Lateral Movement',
    techniques: [
      { id: 'T1021.001', name: 'Remote Desktop Protocol', description: 'Using RDP for lateral movement', detection: 'RDP log monitoring', mitigation: 'RDP restrictions, MFA', coverage: 88 },
      { id: 'T1021.002', name: 'SMB/Windows Admin Shares', description: 'Using SMB shares', detection: 'SMB monitoring', mitigation: 'LAPS, SMB restrictions', coverage: 82 },
      { id: 'T1570', name: 'Lateral Tool Transfer', description: 'Moving tools between systems', detection: 'File transfer monitoring', mitigation: 'EDR, DLP', coverage: 68 }
    ]
  },
  {
    tactic: 'Collection',
    techniques: [
      { id: 'T1005', name: 'Data from Local System', description: 'Collecting local data', detection: 'File access monitoring', mitigation: 'DLP, encryption', coverage: 72 },
      { id: 'T1022', name: 'Data Encrypted', description: 'Encrypting collected data', detection: 'Anomaly detection', mitigation: 'DLP, inspection', coverage: 55 },
      { id: 'T1560.001', name: 'Archive via Utility', description: 'Archiving data for exfiltration', detection: 'Archive utility monitoring', mitigation: 'Utility restrictions', coverage: 78 }
    ]
  },
  {
    tactic: 'Command and Control',
    techniques: [
      { id: 'T1071.001', name: 'Web C2', description: 'C2 over web protocols', detection: 'Traffic analysis, SSL inspection', mitigation: 'Proxy, IDS/IPS', coverage: 80 },
      { id: 'T1071.002', name: 'File Transfer C2', description: 'C2 over file transfer protocols', detection: 'FTP/SFTP monitoring', mitigation: 'Outbound filtering', coverage: 85 },
      { id: 'T1572', name: 'Protocol Tunneling', description: 'Tunneling over other protocols', detection: 'Anomaly detection', mitigation: 'Deep packet inspection', coverage: 60 },
      { id: 'T1072.001', name: 'DNS C2', description: 'C2 over DNS', detection: 'DNS query analysis', mitigation: 'DNS filtering', coverage: 70 }
    ]
  },
  {
    tactic: 'Exfiltration',
    techniques: [
      { id: 'T1048.003', name: 'Exfiltration Over Alternative Protocol', description: 'Exfiltrating over non-standard protocols', detection: 'Protocol monitoring', mitigation: 'DLP, egress filtering', coverage: 65 },
      { id: 'T1041', name: 'Exfiltration Over C2 Channel', description: 'Exfiltrating over existing C2', detection: 'C2 traffic analysis', mitigation: 'Traffic inspection', coverage: 70 },
      { id: 'T1537', name: 'Transfer Data to Cloud Account', description: 'Using cloud storage for exfil', detection: 'Cloud access monitoring', mitigation: 'CASB, DLP', coverage: 75 }
    ]
  },
  {
    tactic: 'Impact',
    techniques: [
      { id: 'T1486', name: 'Data Encrypted for Impact', description: 'Ransomware encryption', detection: 'File entropy, ransom notes', mitigation: 'Backups, EDR', coverage: 88 },
      { id: 'T1485', name: 'Data Destruction', description: 'Destroying data/systems', detection: 'File deletion monitoring', mitigation: 'Backups, immutability', coverage: 72 },
      { id: 'T1490', name: 'Inhibit System Recovery', description: 'Deleting backups/recovery tools', detection: 'Backup monitoring, VSS', mitigation: 'Immutable backups', coverage: 80 },
      { id: 'T1529', name: 'System Shutdown/Reboot', description: 'Forcing system shutdown', detection: 'Shutdown monitoring', mitigation: 'Alerting on shutdown', coverage: 90 }
    ]
  }
];

const SUBSCRIPTIONS: Subscription[] = [
  { feedType: 'stix', url: 'https://threatfeed.example.com/stix', frequency: 'realtime', enabled: true, lastSync: '2025-01-14T10:30:00Z' },
  { feedType: 'taxii', url: 'https://taxii.example.com/crowdstrike', frequency: 'daily', enabled: true, lastSync: '2025-01-14T06:00:00Z' },
  { feedType: 'json', url: 'https://api.alienvault.com/iocs', frequency: 'hourly', enabled: true, lastSync: '2025-01-14T11:00:00Z' },
  { feedType: 'csv', url: 'https://feeds.abuse.ch/blocklist/', frequency: 'daily', enabled: false, lastSync: '2025-01-13T12:00:00Z' }
];

// ============== UTILITY FUNCTIONS ==============

function calculateThreatScore(indicator: Partial<IOC>): number {
  let score = 0;
  
  // Base score by threat level
  const levelScores: Record<string, number> = { critical: 85, high: 70, medium: 50, low: 25 };
  score += levelScores[indicator.threatLevel || 'low'] || 0;
  
  // Confidence adjustment
  if (indicator.confidence) {
    score += (indicator.confidence - 50) * 0.2;
  }
  
  // Type weighting
  const typeWeights: Record<string, number> = { ip: 15, domain: 12, url: 10, hash: 8, email: 5 };
  score += typeWeights[indicator.type || 'ip'] || 0;
  
  // Recency bonus (more recent = higher risk)
  if (indicator.lastSeen) {
    const daysSinceLastSeen = Math.floor((Date.now() - new Date(indicator.lastSeen).getTime()) / (1000 * 60 * 60 * 24));
    if (daysSinceLastSeen < 7) score += 10;
    else if (daysSinceLastSeen < 30) score += 5;
  }
  
  return Math.min(100, Math.round(score));
}

function generateSTIXFeed(): object {
  return {
    type: 'bundle',
    id: `bundle--${Date.now()}`,
    objects: IOCS.map(ioc => ({
      type: 'indicator',
      spec_version: '2.1',
      id: `indicator--${ioc.id.replace('ioc-', '')}`,
      created: `${ioc.firstSeen}T00:00:00.000Z`,
      modified: `${ioc.lastSeen}T00:00:00.000Z`,
      name: ioc.value,
      pattern_type: 'stix2',
      pattern: `[${ioc.type}:value = '${ioc.value}']`,
      valid_from: `${ioc.firstSeen}T00:00:00.000Z`,
      labels: [ioc.threatLevel, ...ioc.tags],
      confidence: ioc.confidence,
      external_references: [{ source_name: ioc.source }],
      x_securiti_threat_score: calculateThreatScore(ioc)
    }))
  };
}

function generateDailyReport(): ThreatReport {
  const today = new Date().toISOString().split('T')[0];
  return {
    title: `Daily Threat Intelligence Briefing - ${today}`,
    date: today,
    summary: 'Today\'s briefing highlights continued LockBit ransomware activity, new APT28 infrastructure deployment, and emerging threats in the cryptocurrency space.',
    keyFindings: [
      'LockBit 3.0 claimed 15+ new victims in the past 24 hours',
      'New APT28 C2 infrastructure (185.141.63.x range) activated',
      'Emotet malspam volume increased 35% compared to last week',
      'CVE-2024-21412 exploitation continues across multiple sectors',
      'Lazarus Group targeting blockchain developers with updated AppleJeus'
    ],
    trendingThreats: [
      { name: 'LockBit Ransomware', change: 23, category: 'Ransomware', severity: 'critical' },
      { name: 'Emotet Botnet', change: 35, category: 'Botnet', severity: 'high' },
      { name: 'APT28 Activity', change: 18, category: 'APT', severity: 'critical' },
      { name: 'Phishing Campaigns', change: 12, category: 'Social Engineering', severity: 'medium' },
      { name: 'Crypto Drainers', change: 45, category: 'Financial Fraud', severity: 'high' }
    ],
    recommendations: [
      'Block IOCs listed in today\'s feed immediately',
      'Review and patch CVE-2024-21412 if not already done',
      'Enhance email filtering for Emotet malspam patterns',
      'Monitor for suspicious LinkedIn recruitment messages',
      'Verify backup integrity and test restoration procedures'
    ],
    statistics: {
      totalIOCs: IOCS.length,
      newIOCs: 3,
      activeCampaigns: CAMPAIGNS.filter(c => c.status === 'active').length,
      criticalVulns: VULNERABILITIES.filter(v => v.activelyExploited).length,
      aptActivity: APT_GROUPS.filter(g => g.active && g.lastActivity > '2025-01-01').length
    }
  };
}

function generateWeeklyReport(): ThreatReport {
  const weekStart = new Date();
  weekStart.setDate(weekStart.getDate() - 7);
  return {
    title: `Weekly Intelligence Summary - Week ${Math.ceil(weekStart.getDate() / 7)}`,
    date: weekStart.toISOString().split('T')[0],
    summary: 'Weekly overview showing elevated threat levels across ransomware, APT activity, and supply chain concerns. Key developments include law enforcement actions and new vulnerability disclosures.',
    keyFindings: [
      'LockBit remains top ransomware threat despite law enforcement disruptions',
      'APT29 (Cozy Bear) shows renewed interest in cloud environments',
      'Supply chain attacks increased 40% compared to previous quarter',
      'Zero-day exploitation window decreasing - average 5 days to weaponization',
      'AI-powered social engineering campaigns detected in the wild'
    ],
    trendingThreats: [
      { name: 'Ransomware-as-a-Service', change: 15, category: 'Ransomware', severity: 'critical' },
      { name: 'Supply Chain Compromise', change: 40, category: 'Initial Access', severity: 'critical' },
      { name: 'Cloud Environment Attacks', change: 28, category: 'Infrastructure', severity: 'high' },
      { name: 'Living-off-the-Land', change: 22, category: 'Technique', severity: 'high' },
      { name: 'MFA Bypass Techniques', change: 55, category: 'Authentication', severity: 'critical' }
    ],
    recommendations: [
      'Implement zero-trust architecture principles',
      'Enhance supply chain security assessments',
      'Deploy AI-powered threat detection solutions',
      'Conduct tabletop exercises for ransomware scenarios',
      'Review and strengthen MFA implementations'
    ],
    statistics: {
      totalIOCs: IOCS.length,
      newIOCs: 47,
      activeCampaigns: CAMPAIGNS.filter(c => c.status === 'active').length,
      criticalVulns: VULNERABILITIES.filter(v => v.severity === 'critical').length,
      aptActivity: APT_GROUPS.filter(g => g.active).length
    }
  };
}

function getTrendingThreats(): TrendingThreat[] {
  return [
    { name: 'LockBit 3.0', change: 23, category: 'Ransomware', severity: 'critical' },
    { name: 'Emotet Resurgence', change: 35, category: 'Botnet/Trojan', severity: 'high' },
    { name: 'APT28 Operations', change: 18, category: 'State-Sponsored', severity: 'critical' },
    { name: 'Crypto Drainers', change: 45, category: 'Financial', severity: 'high' },
    { name: 'QakBot Successors', change: 12, category: 'Botnet', severity: 'medium' },
    { name: 'AI-Powered Phishing', change: 67, category: 'Social Engineering', severity: 'high' },
    { name: 'RansomHub', change: 31, category: 'Ransomware', severity: 'high' },
    { name: 'BlackCat/ALPHV', change: -15, category: 'Ransomware', severity: 'high' },
    { name: 'Scattered Spider', change: 28, category: 'SOCIAL', severity: 'critical' },
    { name: 'CL0P MOVEit Exploits', change: -8, category: 'Vulnerability', severity: 'high' }
  ];
}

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
      'Content-Type': 'application/json'
    };

    if (method === 'OPTIONS') {
      return new Response(null, { headers: corsHeaders });
    }

    try {
      // Root - Service info
      if (path === '/' && method === 'GET') {
        return Response.json({
          service: 'Threat Intelligence Platform',
          version: '1.0.0',
          port: PORT,
          description: 'Comprehensive threat intelligence platform with IOC feeds, APT tracking, and MITRE ATT&CK mapping',
          endpoints: {
            health: '/api/health',
            iocs: '/api/iocs',
            apts: '/api/apts',
            threatActors: '/api/threat-actors',
            campaigns: '/api/campaigns',
            malware: '/api/malware-families',
            vulnerabilities: '/api/vulnerabilities/exploited',
            ttas: '/api/ttas',
            reports: '/api/reports/daily, /api/reports/weekly',
            scoring: '/api/score/calculate',
            trending: '/api/trending',
            subscribe: '/api/subscribe'
          },
          statistics: {
            totalIOCs: IOCS.length,
            totalAPTs: APT_GROUPS.length,
            totalMalware: MALWARE_FAMILIES.length,
            totalCampaigns: CAMPAIGNS.length,
            totalVulns: VULNERABILITIES.length
          }
        }, { headers: corsHeaders });
      }

      // Health check
      if (path === '/api/health' && method === 'GET') {
        return Response.json({
          status: 'healthy',
          timestamp: new Date().toISOString(),
          uptime: process.uptime(),
          services: {
            database: 'connected',
            feedProcessor: 'running',
            stixServer: 'available',
            taxiiServer: 'available'
          },
          metrics: {
            iocsProcessed: IOCS.length,
            feedsActive: SUBSCRIPTIONS.filter(s => s.enabled).length,
            lastUpdate: new Date().toISOString()
          }
        }, { headers: corsHeaders });
      }

      // IOC Endpoints
      if (path.startsWith('/api/iocs')) {
        // List all IOCs
        if (path === '/api/iocs' && method === 'GET') {
          const type = url.searchParams.get('type');
          const level = url.searchParams.get('level');
          let filtered = [...IOCS];
          
          if (type) filtered = filtered.filter(i => i.type === type);
          if (level) filtered = filtered.filter(i => i.threatLevel === level);
          
          return Response.json({
            count: filtered.length,
            iocs: filtered.map(ioc => ({
              ...ioc,
              threatScore: calculateThreatScore(ioc)
            }))
          }, { headers: corsHeaders });
        }

        // Add new IOC
        if (path === '/api/iocs/add' && method === 'POST') {
          const body = await req.json() as Partial<IOC>;
          const newIOC: IOC = {
            id: `ioc-${String(IOCS.length + 1).padStart(3, '0')}`,
            type: body.type || 'ip',
            value: body.value || '',
            threatLevel: body.threatLevel || 'medium',
            confidence: body.confidence || 50,
            source: body.source || 'manual',
            description: body.description || '',
            firstSeen: new Date().toISOString().split('T')[0],
            lastSeen: new Date().toISOString().split('T')[0],
            tags: body.tags || [],
            associatedGroups: body.associatedGroups || [],
            malwareFamilies: body.malwareFamilies || [],
            ttps: body.ttps || []
          };
          IOCS.push(newIOC);
          return Response.json({ success: true, ioc: newIOC, threatScore: calculateThreatScore(newIOC) }, { 
            status: 201, 
            headers: corsHeaders 
          });
        }

        // Get IOC by ID
        const iocMatch = path.match(/^\/api\/iocs\/([^/]+)$/);
        if (iocMatch && method === 'GET') {
          const ioc = IOCS.find(i => i.id === iocMatch[1]);
          if (!ioc) {
            return Response.json({ error: 'IOC not found' }, { status: 404, headers: corsHeaders });
          }
          return Response.json({ 
            ...ioc, 
            threatScore: calculateThreatScore(ioc),
            relatedIndicators: IOCS.filter(i => 
              i.associatedGroups.some(g => ioc.associatedGroups.includes(g)) && i.id !== ioc.id
            ).slice(0, 5)
          }, { headers: corsHeaders });
        }

        // Delete IOC
        if (iocMatch && method === 'DELETE') {
          const index = IOCS.findIndex(i => i.id === iocMatch[1]);
          if (index === -1) {
            return Response.json({ error: 'IOC not found' }, { status: 404, headers: corsHeaders });
          }
          const deleted = IOCS.splice(index, 1)[0];
          return Response.json({ success: true, deleted: deleted }, { headers: corsHeaders });
        }

        // Search IOCs
        if (path === '/api/iocs/search' && method === 'POST') {
          const body = await req.json() as { query: string; type?: string; limit?: number };
          const query = (body.query || '').toLowerCase();
          const results = IOCS.filter(ioc => 
            ioc.value.toLowerCase().includes(query) ||
            ioc.description.toLowerCase().includes(query) ||
            ioc.tags.some(t => t.toLowerCase().includes(query)) ||
            (!body.type || ioc.type === body.type)
          ).slice(0, body.limit || 50);

          return Response.json({
            query: body.query,
            count: results.length,
            results: results.map(r => ({ ...r, threatScore: calculateThreatScore(r) }))
          }, { headers: corsHeaders });
        }

        // STIX Feed
        if (path === '/api/iocs/feed/stix' && method === 'GET') {
          return Response.json(generateSTIXFeed(), { headers: corsHeaders });
        }
      }

      // APT Endpoints
      if (path.startsWith('/api/apts')) {
        // List APT groups
        if (path === '/api/apts' && method === 'GET') {
          return Response.json({
            count: APT_GROUPS.length,
            groups: APT_GROUPS
          }, { headers: corsHeaders });
        }

        // Get APT by ID
        const aptMatch = path.match(/^\/api\/apts\/([^/]+)$/);
        if (aptMatch && method === 'GET') {
          const apt = APT_GROUPS.find(a => a.id === aptMatch[1]);
          if (!apt) {
            return Response.json({ error: 'APT group not found' }, { status: 404, headers: corsHeaders });
          }
          return Response.json({
            ...apt,
            relatedIOCs: IOCS.filter(i => apt.indicators.includes(i.id)),
            relatedCampaigns: CAMPAIGNS.filter(c => c.aptGroup === apt.id)
          }, { headers: corsHeaders });
        }

        // Get APT indicators
        const aptIndicatorMatch = path.match(/^\/api\/apts\/([^/]+)\/indicators$/);
        if (aptIndicatorMatch && method === 'GET') {
          const apt = APT_GROUPS.find(a => a.id === aptIndicatorMatch[1]);
          if (!apt) {
            return Response.json({ error: 'APT group not found' }, { status: 404, headers: corsHeaders });
          }
          const indicators = IOCS.filter(i => apt.indicators.includes(i.id));
          return Response.json({
            aptId: apt.id,
            aptName: apt.name,
            count: indicators.length,
            indicators: indicators.map(i => ({ ...i, threatScore: calculateThreatScore(i) }))
          }, { headers: corsHeaders });
        }
      }

      // Threat Actor Endpoints
      if (path.startsWith('/api/threat-actors')) {
        if (path === '/api/threat-actors' && method === 'GET') {
          return Response.json({
            count: THREAT_ACTORS.length,
            actors: THREAT_ACTORS
          }, { headers: corsHeaders });
        }

        const actorMatch = path.match(/^\/api\/threat-actors\/([^/]+)$/);
        if (actorMatch && method === 'GET') {
          const actor = THREAT_ACTORS.find(a => a.id === actorMatch[1]);
          if (!actor) {
            return Response.json({ error: 'Threat actor not found' }, { status: 404, headers: corsHeaders });
          }
          return Response.json({
            ...actor,
            relatedCampaigns: CAMPAIGNS.filter(c => c.threatActor === actor.id),
            associatedMalware: MALWARE_FAMILIES.filter(m => m.associatedGroups.includes(actor.id))
          }, { headers: corsHeaders });
        }
      }

      // Campaign Endpoints
      if (path.startsWith('/api/campaigns')) {
        if (path === '/api/campaigns' && method === 'GET') {
          const status = url.searchParams.get('status');
          let campaigns = [...CAMPAIGNS];
          if (status) campaigns = campaigns.filter(c => c.status === status);
          
          return Response.json({
            count: campaigns.length,
            campaigns: campaigns
          }, { headers: corsHeaders });
        }

        const campaignMatch = path.match(/^\/api\/campaigns\/([^/]+)$/);
        if (campaignMatch && method === 'GET') {
          const campaign = CAMPAIGNS.find(c => c.id === campaignMatch[1]);
          if (!campaign) {
            return Response.json({ error: 'Campaign not found' }, { status: 404, headers: corsHeaders });
          }
          return Response.json({
            ...campaign,
            iocs: IOCS.filter(i => campaign.iocs.includes(i.id)),
            malwareDetails: MALWARE_FAMILIES.filter(m => campaign.malwareUsed.includes(m.id))
          }, { headers: corsHeaders });
        }
      }

      // Malware Family Endpoints
      if (path.startsWith('/api/malware-families')) {
        if (path === '/api/malware-families' && method === 'GET') {
          const type = url.searchParams.get('type');
          const status = url.searchParams.get('status');
          let families = [...MALWARE_FAMILIES];
          if (type) families = families.filter(f => f.type === type);
          if (status) families = families.filter(f => f.status === status);
          
          return Response.json({
            count: families.length,
            families: families
          }, { headers: corsHeaders });
        }

        const malwareMatch = path.match(/^\/api\/malware-families\/([^/]+)$/);
        if (malwareMatch && method === 'GET') {
          const malware = MALWARE_FAMILIES.find(m => m.id === malwareMatch[1]);
          if (!malware) {
            return Response.json({ error: 'Malware family not found' }, { status: 404, headers: corsHeaders });
          }
          return Response.json({
            ...malware,
            indicators: IOCS.filter(i => malware.indicators.includes(i.id)),
            relatedGroups: APT_GROUPS.filter(g => malware.associatedGroups.includes(g.id))
          }, { headers: corsHeaders });
        }
      }

      // Vulnerability Endpoints
      if (path === '/api/vulnerabilities/exploited' && method === 'GET') {
        const severity = url.searchParams.get('severity');
        let vulns = [...VULNERABILITIES];
        if (severity) vulns = vulns.filter(v => v.severity === severity);
        
        return Response.json({
          count: vulns.length,
          vulnerabilities: vulns.sort((a, b) => b.cvss - a.cvss)
        }, { headers: corsHeaders });
      }

      // TTA Mappings (MITRE ATT&CK)
      if (path === '/api/ttas' && method === 'GET') {
        const tactic = url.searchParams.get('tactic');
        let mappings = [...TTA_MAPPINGS];
        if (tactic) mappings = mappings.filter(m => m.tactic.toLowerCase().includes(tactic.toLowerCase()));
        
        return Response.json({
          count: mappings.length,
          tactics: mappings.map(m => m.tactic),
          totalTechniques: mappings.reduce((sum, m) => sum + m.techniques.length, 0),
          mappings: mappings
        }, { headers: corsHeaders });
      }

      // Report Endpoints
      if (path === '/api/reports/daily' && method === 'GET') {
        return Response.json(generateDailyReport(), { headers: corsHeaders });
      }

      if (path === '/api/reports/weekly' && method === 'GET') {
        return Response.json(generateWeeklyReport(), { headers: corsHeaders });
      }

      // Threat Score Calculation
      if (path === '/api/score/calculate' && method === 'GET') {
        const indicator = url.searchParams.get('indicator');
        const type = url.searchParams.get('type') as IOC['type'] || 'ip';
        
        if (!indicator) {
          return Response.json({ error: 'indicator parameter is required' }, { status: 400, headers: corsHeaders });
        }

        // Check if IOC exists
        const existingIOC = IOCS.find(i => i.value === indicator);
        if (existingIOC) {
          return Response.json({
            indicator: indicator,
            type: type,
            exists: true,
            threatScore: calculateThreatScore(existingIOC),
            details: existingIOC,
            recommendation: getRecommendationByScore(calculateThreatScore(existingIOC))
          }, { headers: corsHeaders });
        }

        // Calculate score for unknown indicator
        const mockIOC: Partial<IOC> = {
          type: type,
          value: indicator,
          threatLevel: 'medium',
          confidence: 50,
          lastSeen: new Date().toISOString().split('T')[0]
        };

        return Response.json({
          indicator: indicator,
          type: type,
          exists: false,
          threatScore: calculateThreatScore(mockIOC),
          recommendation: 'Indicator not found in database. Manual analysis recommended.'
        }, { headers: corsHeaders });
      }

      // Trending Threats
      if (path === '/api/trending' && method === 'GET') {
        return Response.json({
          period: 'last_7_days',
          generatedAt: new Date().toISOString(),
          threats: getTrendingThreats()
        }, { headers: corsHeaders });
      }

      // Subscribe to feeds
      if (path === '/api/subscribe' && method === 'POST') {
        const body = await req.json() as Partial<Subscription>;
        const newSubscription: Subscription = {
          feedType: body.feedType || 'stix',
          url: body.url || '',
          frequency: body.frequency || 'daily',
          enabled: body.enabled !== undefined ? body.enabled : true,
          lastSync: new Date().toISOString()
        };
        
        SUBSCRIPTIONS.push(newSubscription);
        return Response.json({ success: true, subscription: newSubscription }, { 
          status: 201, 
          headers: corsHeaders 
        });
      }

      // Default 404
      return Response.json({ 
        error: 'Endpoint not found',
        availableEndpoints: [
          '/', '/api/health', '/api/iocs', '/api/iocs/add', '/api/iocs/:id',
          '/api/iocs/search', '/api/iocs/feed/stix', '/api/apts', '/api/apts/:id',
          '/api/apts/:id/indicators', '/api/threat-actors', '/api/threat-actors/:id',
          '/api/campaigns', '/api/campaigns/:id', '/api/malware-families',
          '/api/malware-families/:id', '/api/vulnerabilities/exploited', '/api/ttas',
          '/api/reports/daily', '/api/reports/weekly', '/api/score/calculate',
          '/api/trending', '/api/subscribe'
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

console.log(`🔍 Threat Intelligence Platform running on http://localhost:${PORT}`);
console.log(`   Health Check: http://localhost:${PORT}/api/health`);
console.log(`   Service Info: http://localhost:${PORT}/`);

function getRecommendationByScore(score: number): string {
  if (score >= 85) return 'CRITICAL: Immediate blocking and incident response recommended';
  if (score >= 70) return 'HIGH: Block indicator and investigate related activity';
  if (score >= 50) return 'MEDIUM: Monitor and consider blocking based on context';
  return 'LOW: Log for future reference, no immediate action required';
}
