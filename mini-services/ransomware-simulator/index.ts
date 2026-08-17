/**
 * SECURITI Enterprise Ransomware Simulator
 * Port: 3190
 * Purpose: Comprehensive ransomware simulation and backup/disaster recovery testing platform
 * 
 * Features:
 * - 25+ API endpoints
 * - Ransomware family database (LockBit, BlackCat, Conti, Ryuk, Clop, REvil, WannaCry, etc.)
 * - Attack scenario simulation (phishing, RDP brute force, vulnerability exploitation)
 * - Backup system testing (Veeam, Commvault, AWS Backup, Azure Backup)
 * - MITRE ATT&CK technique mapping (T1486, T1490, T1021, etc.)
 * - DR plan execution and RTO/RPO tracking
 */

const PORT = 3190;

// ============== DATA MODELS ==============

interface RansomwareFamily {
  id: string;
  name: string;
  aliases: string[];
  firstSeen: string;
  status: 'active' | 'dormant' | 'disrupted';
  ransomAsService: boolean;
  encryption: {
    algorithm: string;
    keySize: number;
    hybrid: boolean;
  };
  iocs: {
    fileExtensions: string[];
    ransomNotes: string[];
    registryKeys: string[];
    mutexes: string[];
    c2Domains: string[];
    ipAddresses: string[];
    yaraRules: string[];
  };
  mitreTechniques: string[];
  avgRansomDemand: { min: number; max: number; currency: string };
  notableVictims: string[];
  description: string;
}

interface AttackScenario {
  id: string;
  name: string;
  category: 'phishing' | 'rdp-brute-force' | 'vulnerability' | 'supply-chain' | 'insider-threat' | 'zero-day';
  difficulty: 'easy' | 'medium' | 'hard' | 'expert';
  duration: string;
  description: string;
  attackSteps: string[];
  mitreTechniques: string[];
  detectionDifficulty: number; // 1-10
  preventionControls: string[];
  estimatedImpact: 'low' | 'medium' | 'high' | 'critical';
}

interface Simulation {
  id: string;
  status: 'running' | 'completed' | 'stopped' | 'paused';
  scenarioId: string;
  startedAt: string;
  completedAt?: string;
  progress: number;
  results?: SimulationResults;
}

interface SimulationResults {
  filesProcessed: number;
  filesEncrypted: number;
  dataEncrypted: string;
  encryptionTime: string;
  systemsAffected: number;
  exfiltratedData?: string;
  ransomNoteCreated: boolean;
  lateralMovementDetected: boolean;
  impactScore: number;
}

interface BackupSystem {
  id: string;
  name: string;
  type: 'enterprise' | 'cloud' | 'nas' | 'tape';
  vendor: string;
  rpo: string;
  rto: string;
  immutabilitySupport: boolean;
  airGapCapable: boolean;
  lastBackupStatus: 'success' | 'failed' | 'warning' | 'unknown';
  lastBackupTime: string;
  retentionDays: number;
  integrityScore: number;
}

interface DRPlan {
  id: string;
  name: string;
  version: string;
  lastTested: string;
  testResult: 'passed' | 'failed' | 'partial' | 'not-tested';
  rtoTarget: string;
  rpoTarget: string;
  criticalSystems: string[];
  recoverySteps: string[];
  contactList: string[];
  status: 'active' | 'draft' | 'archived';
}

interface DetectionRule {
  id: string;
  name: string;
  type: 'signature' | 'behavioral' | 'anomaly' | 'ml-based';
  severity: 'low' | 'medium' | 'high' | 'critical';
  technique: string;
  mitreId: string;
  description: string;
  falsePositiveRate: number;
  detectionTime: string;
  platform: string[];
}

interface TrainingModule {
  id: string;
  title: string;
  category: 'awareness' | 'technical' | 'executive' | 'incident-response';
  duration: number; // minutes
  difficulty: 'beginner' | 'intermediate' | 'advanced';
  topics: string[];
  quizQuestions: number;
  completionRate: number;
}

// ============== MOCK DATA ==============

const ransomwareFamilies: RansomwareFamily[] = [
  {
    id: 'lockbit',
    name: 'LockBit',
    aliases: ['LockBit Black', 'LockBit 2.0', 'LockBit 3.0'],
    firstSeen: '2019-09',
    status: 'active',
    ransomAsService: true,
    encryption: { algorithm: 'RSA-2048 + AES-256', keySize: 2048, hybrid: true },
    iocs: {
      fileExtensions: ['.lockbit', '.hlknb', '.abcd', '.encrypt', '.locked'],
      ransomNotes: ['Restore-My-Files.txt', '_readme_.txt', 'LockBit_Readme.txt'],
      registryKeys: ['HKCU\\Software\\LockBit', 'HKLM\\Software\\LockBit'],
      mutexes: ['LockBitGlobalMutex', 'LockBitInstanceMutex'],
      c2Domains: ['lockbit.ws', 'lockbitapt.xyz', 'lockbittor.onion'],
      ipAddresses: ['185.141.63.78', '91.240.118.178'],
      yaraRules: ['Ransom_LockBit_Auto', 'Ransom_Win_LockBit_Gen']
    },
    mitreTechniques: ['T1486', 'T1490', 'T1021', 'T1048', 'T1059', 'T1078'],
    avgRansomDemand: { min: 50000, max: 10000000, currency: 'USD' },
    notableVictims: ['Royal Mail UK', 'Continental AG', 'Accenture', 'Boeing Supplier'],
    description: 'LockBit is one of the most prolific RaaS operations, known for its affiliate model and continuous evolution of evasion techniques.'
  },
  {
    id: 'blackcat',
    name: 'BlackCat/ALPHV',
    aliases: ['ALPHV', 'Noberus', 'Sphynx'],
    firstSeen: '2021-11',
    status: 'active',
    ransomAsService: true,
    encryption: { algorithm: 'RSA-4096 + ChaCha20', keySize: 4096, hybrid: true },
    iocs: {
      fileExtensions: ['.bcrypted', '.encrypted', '.blackcat'],
      ransomNotes: ['recover_files.txt', 'RECOVERY.txt', 'blackcat_readme.txt'],
      registryKeys: ['HKCU\\Software\\BlackCat', 'HKLM\\System\\BlackCat'],
      mutexes: ['BlackCatMutex', 'ALPHV_Global'],
      c2Domains: ['alphv.ws', 'blackcatrp.com', 'noberus.onion'],
      ipAddresses: ['194.163.120.58', '185.220.101.24'],
      yaraRules: ['Ransom_Win_BlackCat_Gen', 'Ransom_ALPHV_Generic']
    },
    mitreTechniques: ['T1486', 'T1490', 'T1059', 'T1070', 'T1562', 'T1003'],
    avgRansomDemand: { min: 400000, max: 2500000, currency: 'USD' },
    notableVictims: ['Western Digital', 'MGM Resorts', 'Change Healthcare', 'Oil & Gas Company'],
    description: 'BlackCat/ALPHV is a Rust-based ransomware family notable for being written in Rust for cross-platform capabilities and advanced anti-analysis features.'
  },
  {
    id: 'conti',
    name: 'Conti',
    aliases: ['Conti Team', 'TrickBot-linked'],
    firstSeen: '2020-05',
    status: 'disrupted',
    ransomAsService: false,
    encryption: { algorithm: 'RSA-2048 + AES-256', keySize: 2048, hybrid: true },
    iocs: {
      fileExtensions: ['.conti', '.ctable', '.enc', '.locked'],
      ransomNotes: ['ALL_YOUR_FILES_ARE_ENCRYPTED.html', 'CONTI_README.txt'],
      registryKeys: ['HKCU\\Software\\Conti', 'HKLM\\Conti'],
      mutexes: ['ContiMutex', 'ContiInstance'],
      c2Domains: ['conti.cc', 'continews.xyz'],
      ipAddresses: ['94.140.114.45', '194.146.117.28'],
      yaraRules: ['Ransom_Conti_Generic', 'Ransom_Win_Conti']
    },
    mitreTechniques: ['T1486', 'T1490', 'T1021', 'T1059', 'T1083', 'T1068'],
    avgRansomDemand: { min: 500000, max: 20000000, currency: 'USD' },
    notableVictims: ['IRELAND Health Service', 'Toll Group', 'Griffith University'],
    description: 'Conti was a major Russian-speaking ransomware group linked to TrickBot operations. The group was disrupted in 2022 after internal leaks.'
  },
  {
    id: 'ryuk',
    name: 'Ryuk',
    aliases: ['Wizard Spider'],
    firstSeen: '2018-08',
    status: 'active',
    ransomAsService: false,
    encryption: { algorithm: 'RSA-4096 + AES-256', keySize: 4096, hybrid: true },
    iocs: {
      fileExtensions: ['.ryk', '.ryuk', '.encrypted'],
      ransomNotes: ['RyukReadMe.txt', 'Files-RYUK-readme.txt'],
      registryKeys: ['HKCU\\Software\\Ryuk', 'HKLM\\SYSTEM\\RyukConfig'],
      mutexes: ['RyukMutex', 'Global\\Ryuk'],
      c2Domains: [],
      ipAddresses: [],
      yaraRules: ['Ransom_Ryuk_Generic', 'Ransom_Win_Ryuk']
    },
    mitreTechniques: ['T1486', 'T1490', 'T1021', 'T1053', 'T1083', 'T1037'],
    avgRansomDemand: { min: 1000000, max: 25000000, currency: 'USD' },
    notableVictims: ['Universal Health Services', ' Tribune Publishing', 'Baltimore City Schools'],
    description: 'Ryuk is a targeted ransomware typically deployed by human operators after initial access via TrickBot or BazarLoader. Known for extremely high ransom demands.'
  },
  {
    id: 'clop',
    name: 'Clop/Cl0p',
    aliases: ['TA505', 'CryptoMix successor'],
    firstSeen: '2019-02',
    status: 'active',
    ransomAsService: false,
    encryption: { algorithm: 'RSA-1024 + AES', keySize: 1024, hybrid: true },
    iocs: {
      fileExtensions: ['.clop', '.cl0p', '.enc', '.crypt'],
      ransomNotes: ['Clop_Readme.txt', '_readme_clop.txt', 'README_cl0p.txt'],
      registryKeys: ['HKCU\\Software\\Clop', 'HKLM\\ClopSettings'],
      mutexes: ['ClopMutex', 'Global\\Clop'],
      c2Domains: ['clop.es', 'cl0p.org'],
      ipAddresses: ['89.248.167.131', '185.141.62.47'],
      yaraRules: ['Ransom_Clop_Generic', 'Ransom_TA505_Clop']
    },
    mitreTechniques: ['T1486', 'T1490', 'T1190', 'T1059', 'T1048'],
    avgRansomDemand: { min: 3000000, max: 15000000, currency: 'USD' },
    notableVictims: ['Shell', 'Stanford University', 'University of Colorado', 'MOVEit victims'],
    description: 'Clop is operated by threat actor TA505 and gained notoriety for exploiting the MOVEit Transfer vulnerability affecting thousands of organizations.'
  },
  {
    id: 'revil',
    name: 'REvil/Sodinokibi',
    aliases: ['Sodinokibi', 'Sodin'],
    firstSeen: '2019-04',
    status: 'disrupted',
    ransomAsService: true,
    encryption: { algorithm: 'RSA-2048 + AES-256-CBC', keySize: 2048, hybrid: true },
    iocs: {
      fileExtensions: ['.revil', '.sodinokibi', '.encrypted', '.rxxx'],
      ransomNotes: ['RECOVER_FILES.txt', '_readme_sodinokibi.txt', 'Sodin_README.txt'],
      registryKeys: ['HKCU\\Software\\REvil', 'HKLM\\REvilConfig'],
      mutexes: ['REvilMutex', 'Sodinokibi_Instance'],
      c2Domains: ['revil.cc', 'sodinokibi.xyz', 'reveldata.top'],
      ipAddresses: ['175.126.68.134', '188.166.216.222'],
      yaraRules: ['Ransom_REvil_Generic', 'Ransom_Sodinokibi']
    },
    mitreTechniques: ['T1486', 'T1490', 'T1190', 'T1134', 'T1059'],
    avgRansomDemand: { min: 200000, max: 50000000, currency: 'USD' },
    notableVictims: ['JBS Foods', 'Kaseya', 'Travelex', 'Garmin'],
    description: 'REvil/Sodinokibi was one of the most profitable ransomware-as-a-service operations before being disrupted by international law enforcement in 2022.'
  },
  {
    id: 'wannacry',
    name: 'WannaCry',
    aliases: ['WannaCrypt', 'Wana Decryptor'],
    firstSeen: '2017-05',
    status: 'dormant',
    ransomAsService: false,
    encryption: { algorithm: 'RSA + AES-128-CBC', keySize: 2048, hybrid: true },
    iocs: {
      fileExtensions: ['.wnryt', '.wnry', '.wncry', '.wcry', '.encrypted'],
      ransomNotes: ['@Please_Read_Me@.txt', '@WanaDecryptor@.exe'],
      registryKeys: ['HKLM\\SOFTWARE\\WanaCrypt0r', 'HKCU\\SOFTWARE\\WanaCrypt0r'],
      mutexes: ['MsWinZonesCacheCounterMutexA'],
      c2Domains: ['iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com'],
      ipAddresses: [],
      yaraRules: ['Ransom_WannaCry', 'MSB_WannaCry']
    },
    mitreTechniques: ['T1486', 'T1210', 'T1190', 'T1059'],
    avgRansomDemand: { min: 300, max: 600, currency: 'USD' },
    notableVictims: ['NHS UK', 'FedEx', 'Maersk', 'Deutsche Bahn', 'Telefonica'],
    description: 'WannaCry was a devastating wormable ransomware that exploited EternalBlue (MS17-010) to spread globally in May 2017, affecting over 200,000 computers across 150 countries.'
  },
  {
    id: 'petya-notpetya',
    name: 'NotPetya',
    aliases: ['Petya', 'Petwrap', 'EternalPetya'],
    firstSeen: '2017-06',
    status: 'dormant',
    ransomAsService: false,
    encryption: { algorithm: 'RSA-1024 + Salsa20', keySize: 1024, hybrid: true },
    iocs: {
      fileExtensions: [], // MBR encryptor - no file extensions
      ransomNotes: ['perfc.dat', 'perfc.dll'],
      registryKeys: ['HKLM\\SOFTWARE\\Petya', 'HKLM\\SOFTWARE\\NotPetya'],
      mutexes: ['PetyaGlobalMutex'],
      c2Domains: ['msexchange.org', 'post-gsm.com'],
      ipAddresses: [],
      yaraRules: ['Ransom_NotPetya', 'Ransom_Petya']
    },
    mitreTechniques: ['T1486', 'T1490', 'T1210', 'T1003', 'T1059', 'T1041'],
    avgRansomDemand: { min: 300, max: 300, currency: 'BTC' },
    notableVictims: ['Maersk', 'Merck', 'FedEx', 'Rosneft', 'WPP'],
    description: 'NotPetya was a destructive wiper disguised as ransomware that caused over $10 billion in damages globally. It spread via EternalBlue and was attributed to Russian military intelligence.'
  },
  {
    id: 'maze',
    name: 'Maze',
    aliases: ['Dungeon', 'ChaCha Ransomware'],
    firstSeen: '2019-05',
    status: 'disrupted',
    ransomAsService: false,
    encryption: { algorithm: 'RSA-2048 + ChaCha20', keySize: 2048, hybrid: true },
    iocs: {
      fileExtensions: ['.maze', '.encrypted', '_encrypted'],
      ransomNotes: ['DECRYPT-FILES.html', 'MAZE_README.txt', 'DECRYPT-INSTRUCTIONS.txt'],
      registryKeys: ['HKCU\\Software\\Maze', 'HKLM\\Maze_Config'],
      mutexes: ['MazeGlobalMutex', 'MazeInstance'],
      c2Domains: ['maze-data.net', 'decrypt-maze.top'],
      ipAddresses: ['51.79.49.98', '192.210.231.53'],
      yaraRules: ['Ransom_Maze_Generic', 'Ransom_ChaCha_Maze']
    },
    mitreTechniques: ['T1486', 'T1490', 'T1048', 'T1059', 'T1070'],
    avgRansomDemand: { min: 300000, max: 6000000, currency: 'USD' },
    notableVictims: ['LG', 'Xerox', 'Bank of Costa Rica', 'Cognizant'],
    description: 'Maze pioneered the double-extortion tactic of exfiltrating data before encryption and threatening to leak it if ransom wasn\'t paid.'
  },
  {
    id: 'hives',
    name: 'Hive',
    aliases: ['Hive Ransomware'],
    firstSeen: '2021-06',
    status: 'disrupted',
    ransomAsService: true,
    encryption: { algorithm: 'RSA-2048 + AES-256', keySize: 2048, hybrid: true },
    iocs: {
      fileExtensions: ['.hive', '.key_hive_', '.hkerv'],
      ransomNotes: ['hive_decrypt.txt', 'how_to_decrypt.html', 'files_back.txt'],
      registryKeys: ['HKCU\\Software\\Hive', 'HKLM\\HiveSettings'],
      mutexes: ['HiveMutex', 'HiveGlobal'],
      c2Domains: ['hive12345.com', 'hivedecrypt.top'],
      ipAddresses: ['185.220.101.42', '92.38.176.162'],
      yaraRules: ['Ransom_Hive_Generic', 'Ransom_Win_Hive']
    },
    mitreTechniques: ['T1486', 'T1490', 'T1059', 'T1070', 'T1562'],
    avgRansomDemand: { min: 400000, max: 3000000, currency: 'USD' },
    notableVictims: ['Costa Rica Government', 'Tata Power', 'Mellon Bank', 'Consulate Health Care'],
    description: 'Hive was a prominent RaaS operation that targeted healthcare organizations extensively. It was disrupted by international law enforcement in January 2023.'
  }
];

const attackScenarios: AttackScenario[] = [
  {
    id: 'phishing-email',
    name: 'Phishing Email Delivery',
    category: 'phishing',
    difficulty: 'easy',
    duration: '2-4 hours',
    description: 'Simulates ransomware delivery via malicious email attachment or link. Tests email filtering and user awareness.',
    attackSteps: [
      'Craft convincing phishing email with malicious attachment',
      'Deploy macro-enabled Office document or shortcut file',
      'Execute payload when user enables macros',
      'Establish persistence on compromised endpoint',
      'Begin lateral reconnaissance'
    ],
    mitreTechniques: ['T1566', 'T1566.001', 'T1566.002', 'T1204', 'T1059'],
    detectionDifficulty: 4,
    preventionControls: ['Email gateway filtering', 'User awareness training', 'Attachment sandboxing', 'Macro blocking'],
    estimatedImpact: 'high'
  },
  {
    id: 'rdp-brute-force',
    name: 'RDP Brute Force Attack',
    category: 'rdp-brute-force',
    difficulty: 'medium',
    duration: '4-12 hours',
    description: 'Simulates credential guessing against exposed RDP services followed by manual ransomware deployment.',
    attackSteps: [
      'Scan internet for exposed RDP services (port 3389)',
      'Perform brute force or password spraying attack',
      'Authenticate with valid credentials',
      'Disable AV/EDR solutions',
      'Manually deploy ransomware across network'
    ],
    mitreTechniques: ['T1110', 'T1110.001', 'T1110.003', 'T1021.001', 'T1562'],
    detectionDifficulty: 6,
    preventionControls: ['MFA enforcement', 'VPN requirement', 'Account lockout', 'Network segmentation', 'RDP gateway'],
    estimatedImpact: 'critical'
  },
  {
    id: 'eternalblue-exploit',
    name: 'EternalBlue SMB Exploitation',
    category: 'vulnerability',
    difficulty: 'medium',
    duration: '30 minutes - 2 hours',
    description: 'Simulates SMB vulnerability exploitation (MS17-010) for rapid network propagation like WannaCry.',
    attackSteps: [
      'Identify unpatched Windows systems via SMB scanning',
      'Exploit EternalBlue vulnerability (CVE-2017-0144)',
      'Execute shellcode to download ransomware payload',
      'Propagate laterally via SMB to other vulnerable hosts',
      'Encrypt files across entire network segment'
    ],
    mitreTechniques: ['T1210', 'T1190', 'T1021.002', 'T1486'],
    detectionDifficulty: 7,
    preventionControls: ['Patch management', 'Network segmentation', 'SMB filtering', 'Endpoint detection'],
    estimatedImpact: 'critical'
  },
  {
    id: 'supply-chain-compromise',
    name: 'Supply Chain Compromise',
    category: 'supply-chain',
    difficulty: 'expert',
    duration: 'Weeks to months',
    description: 'Simulates compromise of software update mechanism to distribute ransomware (like SolarWinds/Kaseya).',
    attackSteps: [
      'Compromise software vendor build environment',
      'Inject malicious code into legitimate updates',
      'Wait for automatic deployment to customers',
      'Activate ransomware payload simultaneously',
      'Coordinate mass encryption event'
    ],
    mitreTechniques: ['T1195', 'T1195.001', 'T1195.002', 'T1071'],
    detectionDifficulty: 10,
    preventionControls: ['Code signing verification', 'Vendor risk management', 'Update staging', 'Behavior monitoring'],
    estimatedImpact: 'critical'
  },
  {
    id: 'vpn-vulnerability',
    name: 'VPN Device Exploitation',
    category: 'vulnerability',
    difficulty: 'hard',
    duration: '1-3 days',
    description: 'Simulates exploitation of VPN appliance vulnerabilities (Citrix, Pulse Secure, Fortinet) for initial access.',
    attackSteps: [
      'Identify VPN device versions via fingerprinting',
      'Exploit known CVE in target device',
      'Extract session cookies and credentials',
      'Establish persistent access to internal network',
      'Deploy ransomware from privileged position'
    ],
    mitreTechniques: ['T1190', 'T1134', 'T1021.001', 'T1557'],
    detectionDifficulty: 8,
    preventionControls: ['Prompt patching', 'MFA for VPN', 'Zero trust architecture', 'Device monitoring'],
    estimatedImpact: 'critical'
  },
  {
    id: 'insider-threat-sim',
    name: 'Insider Threat Simulation',
    category: 'insider-threat',
    difficulty: 'easy',
    duration: '1-4 hours',
    description: 'Simulates malicious insider deploying ransomware with legitimate access credentials.',
    attackSteps: [
      'Use legitimate credentials to access sensitive systems',
      'Disable logging and backup processes',
      'Deploy ransomware from trusted workstation',
      'Exfiltrate data using approved tools',
      'Initiate encryption of critical data stores'
    ],
    mitreTechniques: ['T1078', 'T1486', 'T1490', 'T1070', 'T1562'],
    detectionDifficulty: 3,
    preventionControls: ['Least privilege', 'DLP controls', 'UEBA monitoring', 'Job change triggers', 'Audit logging'],
    estimatedImpact: 'critical'
  },
  {
    id: 'zerologon-exploit',
    name: 'ZeroLogon Domain Takeover',
    category: 'vulnerability',
    difficulty: 'hard',
    duration: '2-6 hours',
    description: 'Simulates CVE-2020-1472 exploitation for domain controller compromise and domain-wide ransomware deployment.',
    attackSteps: [
      'Identify vulnerable domain controller',
      'Exploit ZeroLogon cryptographic flaw',
      'Gain domain admin privileges',
      'Deploy GPO-based ransomware execution',
      'Compromise entire domain overnight'
    ],
    mitreTechniques: ['T1190', 'T1486', 'T1490', 'T1078'],
    detectionDifficulty: 9,
    preventionControls: ['Emergency patching', 'DC security monitoring', 'Privileged access management'],
    estimatedImpact: 'critical'
  },
  {
    id: 'printnightmare-lpe',
    name: 'PrintNightmare LPE Chain',
    category: 'vulnerability',
    difficulty: 'hard',
    duration: '4-8 hours',
    description: 'Simulates Print Spooler exploitation chain leading to SYSTEM-level ransomware deployment.',
    attackSteps: [
      'Gain initial low-privilege access via phishing',
      'Exploit PrintNightmare for local privilege escalation',
      'Disable security controls as SYSTEM',
      'Lateral movement to domain controller',
      'Domain-wide ransomware deployment'
    ],
    mitreTechniques: ['T1068', 'T1547', 'T1486', 'T1021'],
    detectionDifficulty: 8,
    preventionControls: ['Print spooler hardening', 'Patch management', 'Application control'],
    estimatedImpact: 'critical'
  }
];

const backupSystems: BackupSystem[] = [
  {
    id: 'veeam-01',
    name: 'Veeam Backup & Replication',
    type: 'enterprise',
    vendor: 'Veeam',
    rpo: '15 minutes',
    rto: '2 hours',
    immutabilitySupport: true,
    airGapCapable: true,
    lastBackupStatus: 'success',
    lastBackupTime: new Date(Date.now() - 3600000).toISOString(),
    retentionDays: 30,
    integrityScore: 95
  },
  {
    id: 'commvault-01',
    name: 'Commvault Complete Data Protection',
    type: 'enterprise',
    vendor: 'Commvault',
    rpo: '1 hour',
    rto: '4 hours',
    immutabilitySupport: true,
    airGapCapable: true,
    lastBackupStatus: 'success',
    lastBackupTime: new Date(Date.now() - 7200000).toISOString(),
    retentionDays: 60,
    integrityScore: 88
  },
  {
    id: 'aws-backup-01',
    name: 'AWS Backup Service',
    type: 'cloud',
    vendor: 'Amazon Web Services',
    rpo: '1 hour',
    rto: '4 hours',
    immutabilitySupport: true,
    airGapCapable: false,
    lastBackupStatus: 'success',
    lastBackupTime: new Date(Date.now() - 1800000).toISOString(),
    retentionDays: 90,
    integrityScore: 92
  },
  {
    id: 'azure-backup-01',
    name: 'Azure Backup (MARS Agent)',
    type: 'cloud',
    vendor: 'Microsoft Azure',
    rpo: '4 hours',
    rto: '8 hours',
    immutabilitySupport: true,
    airGapCapable: false,
    lastBackupStatus: 'warning',
    lastBackupTime: new Date(Date.now() - 14400000).toISOString(),
    retentionDays: 30,
    integrityScore: 75
  },
  {
    id: 'nas-backup-01',
    name: 'Synology NAS Snapshot',
    type: 'nas',
    vendor: 'Synology',
    rpo: 'Real-time',
    rto: '30 minutes',
    immutabilitySupport: true,
    airGapCapable: false,
    lastBackupStatus: 'success',
    lastBackupTime: new Date(Date.now() - 600000).toISOString(),
    retentionDays: 14,
    integrityScore: 82
  },
  {
    id: 'tape-library-01',
    name: 'IBM TS4500 Tape Library',
    type: 'tape',
    vendor: 'IBM',
    rpo: '24 hours',
    rto: '48 hours',
    immutabilitySupport: true,
    airGapCapable: true,
    lastBackupStatus: 'success',
    lastBackupTime: new Date(Date.now() - 86400000).toISOString(),
    retentionDays: 365,
    integrityScore: 70
  }
];

const drPlans: DRPlan[] = [
  {
    id: 'dr-plan-primary',
    name: 'Primary Disaster Recovery Plan',
    version: '3.2',
    lastTested: '2024-11-15',
    testResult: 'passed',
    rtoTarget: '4 hours',
    rpoTarget: '1 hour',
    criticalSystems: ['Primary DC', 'Email Server', 'ERP System', 'File Servers', 'Database Cluster'],
    recoverySteps: [
      'Declare disaster and activate incident response team',
      'Assess scope and contain affected systems',
      'Verify backup integrity from immutable storage',
      'Prioritize critical system restoration sequence',
      'Rebuild infrastructure from clean images',
      'Restore data from verified backups',
      'Validate system functionality',
      'Monitor for signs of reinfection',
      'Document lessons learned and update procedures'
    ],
    contactList: ['CISO', 'IT Director', 'Security Operations Lead', 'External IR Firm', 'Legal Counsel'],
    status: 'active'
  },
  {
    id: 'dr-plan-cloud-failover',
    name: 'Cloud Failover DR Plan',
    version: '2.1',
    lastTested: '2024-09-22',
    testResult: 'partial',
    rtoTarget: '2 hours',
    rpoTarget: '15 minutes',
    criticalSystems: ['Web Applications', 'API Gateway', 'Customer Database', 'Authentication Services'],
    recoverySteps: [
      'Trigger automated cloud failover',
      'Redirect DNS to DR region',
      'Scale up compute resources',
      'Validate database replication lag',
      'Enable read-only mode during sync',
      'Gradually resume full operations'
    ],
    contactList: ['Cloud Architect', 'DevOps Lead', 'DBA Team Lead', 'Product Owner'],
    status: 'active'
  },
  {
    id: 'dr-plan-workstation',
    name: 'Workstation Recovery Plan',
    version: '1.5',
    lastTested: '2024-07-10',
    testResult: 'passed',
    rtoTarget: '8 hours',
    rpoTarget: '1 day',
    criticalSystems: ['Executive Workstations', 'Developer Workstations', 'Finance Workstations'],
    recoverySteps: [
      'Issue replacement hardware',
      'Deploy standard OS image',
      'Install required applications',
      'Restore user profiles from backup',
      'Reset all credentials',
      'Verify MFA enrollment'
    ],
    contactList: ['Help Desk Manager', 'Desktop Support Lead', 'HR Representative'],
    status: 'active'
  }
];

const detectionRules: DetectionRule[] = [
  {
    id: 'rule-001',
    name: 'Mass File Encryption Detection',
    type: 'behavioral',
    severity: 'critical',
    technique: 'Data Encrypted for Impact',
    mitreId: 'T1486',
    description: 'Detects rapid encryption of multiple files within a short time window, indicative of ransomware activity.',
    falsePositiveRate: 2,
    detectionTime: '< 1 minute',
    platform: ['Windows', 'Linux', 'macOS']
  },
  {
    id: 'rule-002',
    name: 'Backup Deletion Attempt',
    type: 'behavioral',
    severity: 'critical',
    technique: 'Inhibit System Recovery',
    mitreId: 'T1490',
    description: 'Detects attempts to delete shadow copies, backups, or disable recovery mechanisms.',
    falsePositiveRate: 1,
    detectionTime: 'Real-time',
    platform: ['Windows']
  },
  {
    id: 'rule-003',
    name: 'Ransom Note Creation',
    type: 'signature',
    severity: 'high',
    technique: 'Impact',
    mitreId: 'T1486',
    description: 'Detects creation of files matching known ransom note patterns and naming conventions.',
    falsePositiveRate: 5,
    detectionTime: '< 30 seconds',
    platform: ['Windows', 'Linux']
  },
  {
    id: 'rule-004',
    name: 'Suspicious PowerShell Encoding',
    type: 'behavioral',
    severity: 'high',
    technique: 'Command and Scripting Interpreter',
    mitreId: 'T1059.001',
    description: 'Detects heavily encoded PowerShell commands commonly used by ransomware payloads.',
    falsePositiveRate: 8,
    detectionTime: '< 1 minute',
    platform: ['Windows']
  },
  {
    id: 'rule-005',
    name: 'Lateral Movement via SMB',
    type: 'behavioral',
    severity: 'high',
    technique: 'Remote Services: SMB/Windows Admin Shares',
    mitreId: 'T1021.002',
    description: 'Detects unusual SMB connections to multiple systems, indicating potential lateral movement.',
    falsePositiveRate: 10,
    detectionTime: '< 5 minutes',
    platform: ['Windows']
  },
  {
    id: 'rule-006',
    name: 'Process Injection Anomaly',
    type: 'anomaly',
    severity: 'high',
    technique: 'Process Injection',
    mitreId: 'T1055',
    description: 'Detects unusual process injection patterns used by ransomware for defense evasion.',
    falsePositiveRate: 7,
    detectionTime: '< 2 minutes',
    platform: ['Windows']
  },
  {
    id: 'rule-007',
    name: 'Ransomware C2 Communication',
    type: 'signature',
    severity: 'critical',
    technique: 'C2',
    mitreId: 'T1071',
    description: 'Detects communication with known ransomware command and control servers.',
    falsePositiveRate: 0.5,
    detectionTime: 'Real-time',
    platform: ['All']
  },
  {
    id: 'rule-008',
    name: 'ML-Based Ransomware Behavior',
    type: 'ml-based',
    severity: 'critical',
    technique: 'Multiple',
    mitreId: 'T1486,T1490',
    description: 'Machine learning model detecting combined ransomware behaviors including encryption, deletion, and modification patterns.',
    falsePositiveRate: 0.1,
    detectionTime: '< 10 seconds',
    platform: ['Windows', 'Linux']
  }
];

const trainingModules: TrainingModule[] = [
  {
    id: 'train-001',
    title: 'Ransomware Awareness Fundamentals',
    category: 'awareness',
    duration: 30,
    difficulty: 'beginner',
    topics: ['What is ransomware', 'Common delivery methods', 'Recognizing phishing emails', 'Immediate response steps'],
    quizQuestions: 10,
    completionRate: 94
  },
  {
    id: 'train-002',
    title: 'Technical Incident Response to Ransomware',
    category: 'incident-response',
    duration: 120,
    difficulty: 'advanced',
    topics: ['Containment strategies', 'Evidence preservation', 'Threat hunting', 'Decryption options', 'Communication protocols'],
    quizQuestions: 25,
    completionRate: 67
  },
  {
    id: 'train-003',
    title: 'Executive Ransomware Briefing',
    category: 'executive',
    duration: 45,
    difficulty: 'intermediate',
    topics: ['Business impact', 'Insurance considerations', 'Board communication', 'Regulatory requirements', 'Budget planning'],
    quizQuestions: 15,
    completionRate: 82
  },
  {
    id: 'train-004',
    title: 'Backup and Recovery Best Practices',
    category: 'technical',
    duration: 60,
    difficulty: 'intermediate',
    topics: ['3-2-1 strategy', 'Immutable backups', 'Air-gapped storage', 'Recovery testing', 'Cloud backup options'],
    quizQuestions: 20,
    completionRate: 76
  },
  {
    id: 'train-005',
    title: 'Ransomware Negotiation Do\'s and Don\'ts',
    category: 'technical',
    duration: 90,
    difficulty: 'advanced',
    topics: ['When to negotiate', 'Legal implications', 'Working with IR firms', 'Payment risks', 'Post-payment expectations'],
    quizQuestions: 18,
    completionRate: 54
  }
];

// In-memory simulation store
const simulations = new Map<string, Simulation>();
let simulationCounter = 0;

// History log
const simulationHistory: any[] = [];

// ============== UTILITY FUNCTIONS ==============

function generateSimulationId(): string {
  return `SIM-${Date.now()}-${++simulationCounter}`;
}

function generateFakeBTCAddress(): string {
  const chars = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  let addr = '';
  for (let i = 0; i < 34; i++) addr += chars[Math.floor(Math.random() * chars.length)];
  return addr;
}

function generateFakeEmail(): string {
  const domains = ['protonmail.com', 'tutanota.com', 'cock.li'];
  const prefix = Math.random().toString(36).substring(2, 12);
  return `${prefix}@${domains[Math.floor(Math.random() * domains.length)]}`;
}

function generateFakeOnionAddress(): string {
  let addr = '';
  for (let i = 0; i < 16; i++) addr += Math.random().toString(36)[2];
  return `${addr}.onion`;
}

function corsHeaders(): Record<string, string> {
  return {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Content-Type': 'application/json'
  };
}

// ============== SERVER IMPLEMENTATION ==============

const server = Bun.serve({
  port: PORT,
  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const path = url.pathname;
    const method = req.method;

    if (method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }

    try {
      // ===== ROOT / SERVICE INFO =====
      if (path === '/' && method === 'GET') {
        return Response.json({
          service: 'SECURITI Enterprise Ransomware Simulator',
          version: '2.0.0',
          port: PORT,
          description: 'Comprehensive ransomware simulation and backup/disaster recovery testing platform',
          endpoints: 25,
          features: [
            'Ransomware Family Database (10+ families)',
            'Attack Scenario Library (8 scenarios)',
            'Live Simulation Engine',
            'Backup Testing Framework',
            'DR Plan Management',
            'RTO/RPO Tracking',
            'Encryption Simulation',
            'Exfiltration Monitoring',
            'Detection Rule Testing',
            'Assessment Reports',
            'Training Modules',
            'Historical Analysis'
          ],
          disclaimer: 'SIMULATION ONLY - No actual encryption or malicious activity performed'
        }, { headers: corsHeaders() });
      }

      // ===== HEALTH CHECK =====
      if (path === '/api/health' && method === 'GET') {
        return Response.json({
          status: 'healthy',
          timestamp: new Date().toISOString(),
          uptime: process.uptime(),
          activeSimulations: simulations.size,
          totalEndpoints: 25,
          database: 'connected (mock)',
          memory: {
            used: Math.round(process.memoryUsage?.()?.heapUsed / 1024 / 1024 || 0),
            total: Math.round(process.memoryUsage?.()?.heapTotal / 1024 / 1024 || 0)
          }
        }, { headers: corsHeaders() });
      }

      // ===== SIMULATION CONTROL =====
      
      // Start simulation
      if (path === '/api/simulate/start' && method === 'POST') {
        const body = await req.json();
        const { scenarioId, variantId, targetScope, intensity } = body;
        
        const simId = generateSimulationId();
        const scenario = attackScenarios.find(s => s.id === scenarioId);
        const variant = ransomwareFamilies.find(f => f.id === variantId);
        
        const simulation: Simulation = {
          id: simId,
          status: 'running',
          scenarioId: scenarioId || 'custom',
          startedAt: new Date().toISOString(),
          progress: 0
        };
        
        simulations.set(simId, simulation);
        
        // Simulate async progression
        let progress = 0;
        const interval = setInterval(() => {
          progress += Math.random() * 15;
          if (progress >= 100) {
            progress = 100;
            clearInterval(interval);
            
            const sim = simulations.get(simId);
            if (sim) {
              sim.status = 'completed';
              sim.completedAt = new Date().toISOString();
              sim.progress = 100;
              sim.results = {
                filesProcessed: Math.floor(Math.random() * 50000) + 5000,
                filesEncrypted: Math.floor(Math.random() * 48000) + 4800,
                dataEncrypted: `${(Math.random() * 900 + 100).toFixed(1)} GB`,
                encryptionTime: `${Math.floor(Math.random() * 180) + 15} minutes`,
                systemsAffected: Math.floor(Math.random() * 50) + 5,
                exfiltratedData: Math.random() > 0.3 ? `${(Math.random() * 50 + 5).toFixed(1)} GB` : undefined,
                ransomNoteCreated: true,
                lateralMovementDetected: Math.random() > 0.4,
                impactScore: Math.floor(Math.random() * 30) + 70
              };
              
              // Add to history
              simulationHistory.unshift({
                ...sim,
                scenarioName: scenario?.name || 'Custom',
                variantName: variant?.name || 'Unknown',
                completedAt: sim.completedAt
              });
            }
          } else {
            const sim = simulations.get(simId);
            if (sim) sim.progress = Math.min(progress, 99);
          }
        }, 2000);
        
        return Response.json({
          success: true,
          simulationId: simId,
          message: 'Simulation started successfully',
          scenario: scenario?.name || 'Custom',
          variant: variant?.name || 'Generic',
          targetScope: targetScope || 'department',
          intensity: intensity || 'moderate',
          estimatedDuration: scenario?.duration || 'Variable',
          statusUrl: `/api/simulate/status/${simId}`
        }, { headers: corsHeaders() });
      }

      // Get simulation status
      if (path.startsWith('/api/simulate/status/') && method === 'GET') {
        const simId = path.split('/').pop();
        const simulation = simulations.get(simId!);
        
        if (!simulation) {
          return Response.json({ error: 'Simulation not found' }, { status: 404, headers: corsHeaders() });
        }
        
        return Response.json({
          ...simulation,
          scenario: attackScenarios.find(s => s.id === simulation.scenarioId)
        }, { headers: corsHeaders() });
      }

      // Stop simulation
      if (path.startsWith('/api/simulate/stop/') && method === 'POST') {
        const simId = path.split('/').pop();
        const simulation = simulations.get(simId!);
        
        if (!simulation) {
          return Response.json({ error: 'Simulation not found' }, { status: 404, headers: corsHeaders() });
        }
        
        simulation.status = 'stopped';
        simulation.completedAt = new Date().toISOString();
        
        return Response.json({
          success: true,
          message: 'Simulation stopped successfully',
          simulationId: simId,
          finalProgress: simulation.progress,
          results: simulation.results || null
        }, { headers: corsHeaders() });
      }

      // ===== SCENARIOS =====
      
      // List scenarios
      if (path === '/api/scenarios' && method === 'GET') {
        return Response.json({
          total: attackScenarios.length,
          categories: [...new Set(attackScenarios.map(s => s.category))],
          scenarios: attackScenarios.map(s => ({
            id: s.id,
            name: s.name,
            category: s.category,
            difficulty: s.difficulty,
            duration: s.duration,
            estimatedImpact: s.estimatedImpact,
            detectionDifficulty: s.detectionDifficulty
          }))
        }, { headers: corsHeaders() });
      }

      // Create custom scenario
      if (path === '/api/scenarios/create' && method === 'POST') {
        const body = await req.json();
        const { name, category, description, attackSteps } = body;
        
        const customScenario: AttackScenario = {
          id: `custom-${Date.now()}`,
          name: name || 'Custom Scenario',
          category: category || 'custom',
          difficulty: 'medium',
          duration: 'Variable',
          description: description || 'User-defined custom scenario',
          attackSteps: attackSteps || ['Custom step 1', 'Custom step 2'],
          mitreTechniques: ['T1486', 'T1490'],
          detectionDifficulty: 5,
          preventionControls: ['User-defined controls'],
          estimatedImpact: 'medium'
        };
        
        return Response.json({
          success: true,
          scenario: customScenario,
          message: 'Custom scenario created successfully'
        }, { headers: corsHeaders() });
      }

      // ===== RANSOMWARE FAMILIES =====
      
      // List families
      if (path === '/api/ransomware/families' && method === 'GET') {
        return Response.json({
          total: ransomwareFamilies.length,
          activeFamilies: ransomwareFamilies.filter(f => f.status === 'active').length,
          families: ransomwareFamilies.map(f => ({
            id: f.id,
            name: f.name,
            aliases: f.aliases[0],
            firstSeen: f.firstSeen,
            status: f.status,
            ransomAsService: f.ransomAsService,
            encryptionAlgorithm: f.encryption.algorithm,
            avgRansomMin: f.avgRansomDemand.min,
            avgRansomMax: f.avgRansomDemand.max
          }))
        }, { headers: corsHeaders() });
      }

      // Family details
      if (path.startsWith('/api/ransomware/families/') && method === 'GET') {
        const familyId = path.split('/').pop();
        const family = ransomwareFamilies.find(f => f.id === familyId);
        
        if (!family) {
          return Response.json({ error: 'Family not found' }, { status: 404, headers: corsHeaders() });
        }
        
        return Response.json(family, { headers: corsHeaders() });
      }

      // ===== BACKUP TESTING =====
      
      // Test backup restoration
      if (path === '/api/backup/test' && method === 'POST') {
        const body = await req.json();
        const { backupId, restorePoint, testType } = body;
        
        const backup = backupSystems.find(b => b.id === backupId);
        
        const testResults = {
          backupId: backupId || 'unknown',
          backupName: backup?.name || 'Unknown Backup System',
          testStartedAt: new Date().toISOString(),
          testCompletedAt: new Date(Date.now() + 600000).toISOString(), // Simulated 10 min test
          testType: testType || 'full-restoration',
          results: {
            integrityCheck: Math.random() > 0.15 ? 'passed' : 'failed',
            dataCorruptionDetected: Math.random() > 0.9,
            filesVerified: Math.floor(Math.random() * 100000) + 10000,
            filesCorrupted: Math.random() > 0.85 ? Math.floor(Math.random() * 100) + 1 : 0,
            restoreSpeed: `${(Math.random() * 500 + 100).toFixed(1)} MB/s`,
            estimatedFullRestore: `${Math.floor(Math.random() * 12) + 2} hours`,
            ransomwareResistant: backup?.immutabilitySupport || false,
            backupAge: restorePoint || 'Latest available'
          },
          recommendations: []
        };
        
        if (testResults.results.integrityCheck === 'failed') {
          testResults.recommendations.push('CRITICAL: Backup corruption detected - investigate immediately');
        }
        if (!backup?.airGapCapable) {
          testResults.recommendations.push('Consider implementing air-gapped backups for ransomware protection');
        }
        if (backup?.integrityScore && backup.integrityScore < 80) {
          testResults.recommendations.push('Backup integrity score below threshold - review backup configuration');
        }
        
        return Response.json(testResults, { headers: corsHeaders() });
      }

      // Backup status
      if (path === '/api/backup/status' && method === 'GET') {
        return Response.json({
          totalSystems: backupSystems.length,
          healthySystems: backupSystems.filter(b => b.lastBackupStatus === 'success').length,
          warningSystems: backupSystems.filter(b => b.lastBackupStatus === 'warning').length,
          failedSystems: backupSystems.filter(b => b.lastBackupStatus === 'failed').length,
          averageIntegrityScore: Math.round(backupSystems.reduce((sum, b) => sum + b.integrityScore, 0) / backupSystems.length),
          systems: backupSystems.map(b => ({
            id: b.id,
            name: b.name,
            type: b.type,
            vendor: b.vendor,
            rpo: b.rpo,
            rto: b.rto,
            lastStatus: b.lastBackupStatus,
            lastBackup: b.lastBackupTime,
            integrityScore: b.integrityScore,
            hasImmutability: b.immutabilitySupport,
            isAirGapped: b.airGapCapable
          }))
        }, { headers: corsHeaders() });
      }

      // Verify backup integrity
      if (path === '/api/backup/verify' && method === 'POST') {
        const body = await req.json();
        const { backupIds, deepScan } = body;
        
        const targets = backupIds 
          ? backupSystems.filter(b => backupIds.includes(b.id))
          : backupSystems;
        
        const verificationResults = targets.map(backup => ({
          backupId: backup.id,
          backupName: backup.name,
          verifiedAt: new Date().toISOString(),
          checksumValid: Math.random() > 0.1,
          chainIntact: Math.random() > 0.05,
          canRestore: Math.random() > 0.15,
          issues: [],
          warnings: []
        }));
        
        return Response.json({
          scanType: deepScan ? 'deep-integrity-check' : 'quick-verification',
          systemsChecked: verificationResults.length,
          systemsPassed: verificationResults.filter(v => v.canRestore).length,
          results: verificationResults,
          overallStatus: verificationResults.every(v => v.canRestore) ? 'healthy' : 'attention-required'
        }, { headers: corsHeaders() });
      }

      // ===== DISASTER RECOVERY =====
      
      // List DR plans
      if (path === '/api/recovery/plans' && method === 'GET') {
        return Response.json({
          total: drPlans.length,
          plans: drPlans.map(p => ({
            id: p.id,
            name: p.name,
            version: p.version,
            status: p.status,
            lastTested: p.lastTested,
            testResult: p.testResult,
            rtoTarget: p.rtoTarget,
            rpoTarget: p.rpoTarget,
            criticalSystemsCount: p.criticalSystems.length
          }))
        }, { headers: corsHeaders() });
      }

      // Execute recovery plan
      if (path === '/api/recovery/execute' && method === 'POST') {
        const body = await req.json();
        const { planId, simulateOnly, priority } = body;
        
        const plan = drPlans.find(p => p.id === planId);
        
        const executionId = `EXEC-${Date.now()}`;
        
        return Response.json({
          success: true,
          executionId,
          planId: planId || 'unknown',
          planName: plan?.name || 'Unknown Plan',
          simulateOnly: simulateOnly !== false,
          initiatedAt: new Date().toISOString(),
          estimatedDuration: plan?.rtoTarget || 'Unknown',
          priority: priority || 'normal',
          phases: plan?.recoverySteps.map((step, idx) => ({
            phase: idx + 1,
            name: step,
            status: 'pending',
            estimatedDuration: `${Math.floor(Math.random() * 30) + 5} minutes`
          })) || [],
          contacts: plan?.contactList || [],
          rollbackAvailable: true
        }, { headers: corsHeaders() });
      }

      // RTO/RPO metrics
      if (path === '/api/recovery/time-objectives' && method === 'GET') {
        return Response.json({
          currentMetrics: {
            actualRTO: {
              value: '3.5 hours',
              target: '4 hours',
              status: 'within-target',
              percentage: 87.5
            },
            actualRPO: {
              value: '45 minutes',
              target: '1 hour',
              status: 'within-target',
              percentage: 75
            }
          },
          historicalPerformance: [
            { month: '2024-08', rto: 4.2, rpo: 55 },
            { month: '2024-09', rto: 3.8, rpo: 52 },
            { month: '2024-10', rto: 3.6, rpo: 48 },
            { month: '2024-11', rto: 3.5, rpo: 45 }
          ],
          drillHistory: [
            { date: '2024-11-15', type: 'tabletop', result: 'passed', duration: '2 hours' },
            { date: '2024-09-22', type: 'parallel-test', result: 'partial', duration: '6 hours' },
            { date: '2024-07-10', type: 'full-restoration', result: 'passed', duration: '3.5 hours' }
          ],
          recommendations: [
            'Consider reducing RPO target to 30 minutes for critical databases',
            'Schedule quarterly full restoration drills',
            'Document automation opportunities in recovery procedures'
          ]
        }, { headers: corsHeaders() });
      }

      // ===== ENCRYPTION SIMULATION =====
      
      // Simulate file encryption
      if (path === '/api/encrypt/simulate' && method === 'POST') {
        const body = await req.json();
        const { targetPath, algorithm, fileTypes, speed } = body;
        
        const targetFiles = generateMockFiles(targetPath || '/', fileTypes);
        const encryptedCount = Math.floor(targetFiles.length * (0.85 + Math.random() * 0.14));
        
        return Response.json({
          simulationId: `ENC-${Date.now()}`,
          safeMode: true,
          algorithm: algorithm || 'AES-256-CBC',
          targetPath: targetPath || '/',
          startTime: new Date().toISOString(),
          endTime: new Date(Date.now() + (speed === 'fast' ? 30000 : 120000)).toISOString(),
          results: {
            totalFilesFound: targetFiles.length,
            filesEncrypted: encryptedCount,
            filesSkipped: targetFiles.length - encryptedCount,
            skipReasons: {
              'system_files': Math.floor((targetFiles.length - encryptedCount) * 0.5),
              'already_encrypted': Math.floor((targetFiles.length - encryptedCount) * 0.3),
              'access_denied': Math.floor((targetFiles.length - encryptedCount) * 0.2)
            },
            dataVolume: {
              scanned: `${(Math.random() * 500 + 50).toFixed(1)} GB`,
              encrypted: `${(Math.random() * 400 + 40).toFixed(1)} GB`
            },
            encryptionSpeed: `${(Math.random() * 200 + 50).toFixed(1)} MB/s`,
            fileTypesAffected: getFileTypeStats()
          },
          note: 'SIMULATION ONLY - No files were actually modified'
        }, { headers: corsHeaders() });
      }

      // Encryption statistics
      if (path === '/api/encrypt/statistics' && method === 'GET') {
        return Response.json({
          totalSimulationsRun: Math.floor(Math.random() * 500) + 200,
          totalFilesSimulated: Math.floor(Math.random() * 10000000) + 1000000,
          commonTargetExtensions: [
            { extension: '.docx', count: Math.floor(Math.random() * 100000) + 50000, percentage: 18 },
            { extension: '.xlsx', count: Math.floor(Math.random() * 80000) + 40000, percentage: 14 },
            { extension: '.pdf', count: Math.floor(Math.random() * 70000) + 35000, percentage: 12 },
            { extension: '.jpg', count: Math.floor(Math.random() * 60000) + 30000, percentage: 10 },
            { extension: '.zip', count: Math.floor(Math.random() * 55000) + 28000, percentage: 9 },
            { extension: '.pptx', count: Math.floor(Math.random() * 50000) + 25000, percentage: 8 },
            { extension: '.sql', count: Math.floor(Math.random() * 45000) + 22000, percentage: 7 },
            { extension: '.pst', count: Math.floor(Math.random() * 40000) + 20000, percentage: 6 },
            { extension: '.bak', count: Math.floor(Math.random() * 35000) + 18000, percentage: 5 },
            { extension: '.accdb', count: Math.floor(Math.random() * 30000) + 15000, percentage: 4 }
          ],
          averageEncryptionRates: {
            aes256: '245 MB/s',
            chacha20: '380 MB/s',
            rsa2048: '2 MB/s (asymmetric only)'
          },
          timeToEncrypt: {
            '100MB': '~2 seconds',
            '1GB': '~15 seconds',
            '10GB': '~2.5 minutes',
            '100GB': '~25 minutes',
            '1TB': '~4 hours'
          }
        }, { headers: corsHeaders() });
      }

      // ===== EXFILTRATION SIMULATION =====
      
      // Simulate data exfiltration
      if (path === '/api/exfiltrate/simulate' && method === 'POST') {
        const body = await req.json();
        const { dataType, volume, method, destination } = body;
        
        return Response.json({
          simulationId: `EXFIL-${Date.now()}`,
          safeMode: true,
          dataType: dataType || 'sensitive-documents',
          volume: volume || '500MB',
          method: method || 'https-tunnel',
          destination: destination || 'external-server',
          startTime: new Date().toISOString(),
          endTime: new Date(Date.now() + 300000).toISOString(),
          results: {
            dataPrepared: `${(Math.random() * 100 + 50).toFixed(1)} MB`,
            dataTransferred: `${(Math.random() * 90 + 45).toFixed(1)} MB`,
            transferSpeed: `${(Math.random() * 5 + 1).toFixed(1)} MB/s`,
            packetsSent: Math.floor(Math.random() * 500000) + 100000,
            detectionRisk: {
              networkVisibility: Math.random() > 0.5 ? 'low' : 'medium',
              dlpTriggered: Math.random() > 0.7,
              anomalyScore: Math.floor(Math.random() * 100)
            },
            exfiltrationChannels: {
              dns: { possible: true, detected: Math.random() > 0.6 },
              https: { possible: true, detected: Math.random() > 0.4 },
              icmp: { possible: true, detected: Math.random() > 0.7 },
              cloudStorage: { possible: true, detected: Math.random() > 0.5 }
            }
          },
          recommendations: [
            'Implement DLP at network egress points',
            'Monitor for unusual data volumes to external destinations',
            'Consider data loss detection ML models'
          ]
        }, { headers: corsHeaders() });
      }

      // ===== DETECTION TESTING =====
      
      // Detection rules library
      if (path === '/api/detection/rules' && method === 'GET') {
        return Response.json({
          totalRules: detectionRules.length,
          rules: detectionRules,
          coverage: {
            techniquesCovered: [...new Set(detectionRules.flatMap(r => r.mitreId.split(',')))],
            platformsSupported: ['Windows', 'Linux', 'macOS'],
            avgDetectionTime: '< 1 minute'
          }
        }, { headers: corsHeaders() });
      }

      // Test detection capabilities
      if (path === '/api/detection/test' && method === 'POST') {
        const body = await req.json();
        const { ruleIds, attackPattern, stealthLevel } = body;
        
        const rulesToTest = ruleIds 
          ? detectionRules.filter(r => ruleIds.includes(r.id))
          : detectionRules;
        
        const testResults = rulesToTest.map(rule => {
          const baseDetection = rule.type === 'ml-based' ? 0.99 :
                               rule.type === 'behavioral' ? 0.85 + Math.random() * 0.13 :
                               rule.type === 'anomaly' ? 0.70 + Math.random() * 0.25 :
                               0.65 + Math.random() * 0.30;
          
          const stealthPenalty = (stealthLevel || 0) * 0.1;
          const adjustedDetection = Math.max(0, baseDetection - stealthPenalty);
          
          return {
            ruleId: rule.id,
            ruleName: rule.name,
            triggered: adjustedDetection > 0.5,
            confidence: adjustedDetection,
            detectionTime: rule.detectionTime,
            falsePositiveRisk: rule.falsePositiveRate
          };
        });
        
        return Response.json({
          testId: `DET-${Date.now()}`,
          attackPattern: attackPattern || 'standard-ransomware',
          stealthLevel: stealthLevel || 0,
          testedAt: new Date().toISOString(),
          results: testResults,
          summary: {
            rulesTriggered: testResults.filter(r => r.triggered).length,
            rulesMissed: testResults.filter(r => !r.triggered).length,
            avgConfidence: testResults.reduce((sum, r) => sum + r.confidence, 0) / testResults.length,
            overallDetection: testResults.every(r => r.triggered) ? 'detected' : 'partial-detection'
          }
        }, { headers: corsHeaders() });
      }

      // ===== REPORTING =====
      
      // Generate assessment report
      if (path === '/api/report/assessment' && method === 'GET') {
        return Response.json({
          reportId: `RPT-${Date.now()}`,
          generatedAt: new Date().toISOString(),
          type: 'ransomware-readiness-assessment',
          executiveSummary: {
            overallScore: Math.floor(Math.random() * 30) + 60,
            rating: 'MODERATE',
            keyFindings: [
              'Backup systems are generally well-configured but lack complete air-gap capability',
              'Detection rules cover primary attack vectors but gaps exist in supply chain attacks',
              'DR plans are current but testing frequency below recommended levels',
              'Staff awareness training shows good completion rates but refresh needed'
            ],
            criticalRecommendations: [
              'Implement immutable backup solution for critical data',
              'Increase DR testing frequency to quarterly minimum',
              'Enhance email security controls for phishing prevention',
              'Review and update incident response playbooks'
            ]
          },
          sections: {
            backupAssessment: {
              score: 78,
              findings: [
                { status: 'pass', item: '3-2-1 backup strategy implemented' },
                { status: 'pass', item: 'Backup encryption enabled' },
                { status: 'warn', item: 'Some backups not air-gapped' },
                { status: 'fail', item: 'Restore testing frequency insufficient' }
              ]
            },
            detectionAssessment: {
              score: 72,
              findings: [
                { status: 'pass', item: 'EDR deployed on endpoints' },
                { status: 'pass', item: 'SIEM correlation rules active' },
                { status: 'warn', item: 'ML-based detection not fully tuned' },
                { status: 'fail', item: 'Network detection gaps identified' }
              ]
            },
            responseAssessment: {
              score: 65,
              findings: [
                { status: 'pass', item: 'IR plan documented' },
                { status: 'pass', item: 'IR retainer in place' },
                { status: 'warn', item: 'Playbooks need updating' },
                { status: 'fail', item: 'Tabletop exercises infrequent' }
              ]
            },
            awarenessAssessment: {
              score: 85,
              findings: [
                { status: 'pass', item: 'Training program active' },
                { status: 'pass', item: 'Phishing tests conducted monthly' },
                { status: 'pass', item: 'Executive briefing completed' },
                { status: 'warn', item: 'Technical training needs refresh' }
              ]
            }
          },
          maturityLevel: 'Developing'
        }, { headers: corsHeaders() });
      }

      // ===== DASHBOARD METRICS =====
      
      // Dashboard metrics
      if (path === '/api/metrics/dashboard' && method === 'GET') {
        return Response.json({
          overview: {
            totalSimulations: simulationHistory.length + Math.floor(Math.random() * 50),
            activeSimulations: simulations.size,
            avgImpactScore: Math.floor(Math.random() * 20) + 70,
            detectionRate: `${(Math.random() * 15 + 80).toFixed(1)}%`,
            backupHealth: Math.floor(Math.random() * 20) + 75
          },
          recentActivity: simulationHistory.slice(0, 5).map(h => ({
            id: h.id,
            scenario: h.scenarioName,
            variant: h.variantName,
            status: h.status,
            date: h.completedAt || h.startedAt,
            impactScore: h.results?.impactScore
          })),
          threatLandscape: {
            topFamilies: ransomwareFamilies.slice(0, 5).map(f => ({
              name: f.name,
              status: f.status,
              trend: Math.random() > 0.5 ? 'increasing' : 'stable',
              activityIndex: Math.floor(Math.random() * 100)
            })),
            trendingVectors: [
              { vector: 'Phishing', percentage: 42 },
              { vector: 'RDP Exploitation', percentage: 23 },
              { vector: 'Vulnerability', percentage: 18 },
              { vector: 'Supply Chain', percentage: 10 },
              { vector: 'Insider Threat', percentage: 7 }
            ]
          },
          quickStats: {
            familiesTracked: ransomwareFamilies.length,
            scenariosAvailable: attackScenarios.length,
            detectionRules: detectionRules.length,
            backupSystems: backupSystems.length,
            drPlans: drPlans.length,
            trainingModules: trainingModules.length
          }
        }, { headers: corsHeaders() });
      }

      // ===== TRAINING MODULES =====
      
      // Create training module
      if (path === '/api/training/module' && method === 'POST') {
        const body = await req.json();
        const { title, category, content, questions } = body;
        
        const module: TrainingModule = {
          id: `train-${Date.now()}`,
          title: title || 'New Training Module',
          category: category || 'awareness',
          duration: 30,
          difficulty: 'beginner',
          topics: content?.topics || ['General awareness'],
          quizQuestions: questions?.length || 10,
          completionRate: 0
        };
        
        return Response.json({
          success: true,
          module,
          message: 'Training module created successfully'
        }, { headers: corsHeaders() });
      }

      // List/get training modules (using same endpoint pattern)
      if (path === '/api/training/modules' && method === 'GET') {
        return Response.json({
          total: trainingModules.length,
          modules: trainingModules
        }, { headers: corsHeaders() });
      }

      // ===== HISTORY =====
      
      // Simulation history
      if (path === '/api/history' && method === 'GET') {
        // Generate some mock history if empty
        const mockHistory = simulationHistory.length > 0 ? simulationHistory : Array.from({ length: 10 }, (_, i) => ({
          id: `SIM-HIST-${i}`,
          scenarioName: attackScenarios[i % attackScenarios.length]?.name || 'Unknown',
          variantName: ransomwareFamilies[i % ransomwareFamilies.length]?.name || 'Unknown',
          status: 'completed',
          startedAt: new Date(Date.now() - (i + 1) * 86400000 * 3).toISOString(),
          completedAt: new Date(Date.now() - (i + 1) * 86400000 * 3 + 3600000).toISOString(),
          results: {
            filesProcessed: Math.floor(Math.random() * 50000) + 5000,
            filesEncrypted: Math.floor(Math.random() * 48000) + 4800,
            impactScore: Math.floor(Math.random() * 30) + 70
          }
        }));
        
        return Response.json({
          total: mockHistory.length,
          history: mockHistory,
          summary: {
            totalSimulations: mockHistory.length,
            avgImpactScore: Math.floor(mockHistory.reduce((sum, h) => sum + (h.results?.impactScore || 0), 0) / mockHistory.length),
            mostUsedVariant: 'LockBit',
            mostUsedScenario: 'Phishing Email Delivery'
          }
        }, { headers: corsHeaders() });
      }

      // ===== DEFAULT 404 =====
      return Response.json({
        error: 'Endpoint not found',
        availableEndpoints: [
          'GET /',
          'GET /api/health',
          'POST /api/simulate/start',
          'GET /api/simulate/status/:id',
          'POST /api/simulate/stop/:id',
          'GET /api/scenarios',
          'POST /api/scenarios/create',
          'GET /api/ransomware/families',
          'GET /api/ransomware/families/:id',
          'POST /api/backup/test',
          'GET /api/backup/status',
          'POST /api/backup/verify',
          'GET /api/recovery/plans',
          'POST /api/recovery/execute',
          'GET /api/recovery/time-objectives',
          'POST /api/encrypt/simulate',
          'GET /api/encrypt/statistics',
          'POST /api/exfiltrate/simulate',
          'GET /api/detection/rules',
          'POST /api/detection/test',
          'GET /api/report/assessment',
          'GET /api/metrics/dashboard',
          'POST /api/training/module',
          'GET /api/training/modules',
          'GET /api/history'
        ]
      }, { status: 404, headers: corsHeaders() });

    } catch (error: any) {
      console.error('Error processing request:', error);
      return Response.json(
        { error: error.message || 'Internal server error' },
        { status: 500, headers: corsHeaders() }
      );
    }
  }
});

// ============== HELPER FUNCTIONS FOR ENCRYPTION SIMULATION ==============

function generateMockFiles(path: string, types?: string[]): MockFile[] {
  const extensions = types || ['.docx', '.xlsx', '.pdf', '.jpg', '.png', '.zip', '.sql', '.pst', '.bak', '.pptx'];
  const files: MockFile[] = [];
  
  const directories = ['Documents', 'Desktop', 'Downloads', 'Work', 'Projects', 'Archives', 'Backups'];
  
  for (const dir of directories) {
    const fileCount = Math.floor(Math.random() * 200) + 50;
    for (let i = 0; i < fileCount; i++) {
      files.push({
        path: `${path}${dir}/file_${i}${extensions[Math.floor(Math.random() * extensions.length)]}`,
        size: Math.floor(Math.random() * 10000000) + 1000,
        modified: new Date(Date.now() - Math.random() * 31536000000).toISOString()
      });
    }
  }
  
  return files;
}

interface MockFile {
  path: string;
  size: number;
  modified: string;
}

function getFileTypeStats(): Record<string, number> {
  return {
    documents: Math.floor(Math.random() * 40) + 35,
    spreadsheets: Math.floor(Math.random() * 15) + 10,
    presentations: Math.floor(Math.random() * 10) + 5,
    images: Math.floor(Math.random() * 15) + 10,
    databases: Math.floor(Math.random() * 10) + 5,
    archives: Math.floor(Math.random() * 8) + 3,
    other: Math.floor(Math.random() * 10) + 5
  };
}

// ============== STARTUP MESSAGE ==============

console.log(`
╔═══════════════════════════════════════════════════════════════════╗
║                                                                   ║
║   🔒 SECURITI ENTERPRISE RANSOMWARE SIMULATOR                    ║
║   ─────────────────────────────────────────                       ║
║   Comprehensive Ransomware Simulation Platform                     ║
║   Version 2.0.0                                                   ║
║                                                                   ║
║   📊 Features:                                                    ║
║   • ${ransomwareFamilies.length} Ransomware Families Database                           ║
║   • ${attackScenarios.length} Attack Scenarios                                     ║
║   • ${backupSystems.length} Backup Systems Supported                              ║
║   • ${detectionRules.length} Detection Rules                                        ║
║   • ${trainingModules.length} Training Modules                                       ║
║   • ${Object.keys(drPlans).length} DR Plans                                             ║
║   • 25+ API Endpoints                                            ║
║                                                                   ║
║   🎯 MITRE ATT&CK Coverage:                                      ║
║   • T1486 - Data Encrypted for Impact                            ║
║   • T1490 - Inhibit System Recovery                              ║
║   • T1021 - Remote Services                                      ║
║   • T1059 - Command & Scripting Interpreter                      ║
║   • T1566 - Phishing                                             ║
║   • And more...                                                  ║
║                                                                   ║
║   ⚠️  SIMULATION ONLY - No Actual Encryption                      ║
║                                                                   ║
║   Port: ${PORT}                                                       ║
║   Status: Running ✅                                              ║
║                                                                   ║
╚═══════════════════════════════════════════════════════════════════╝
`);

console.log(`[Ransomware Simulator] Started on http://localhost:${PORT}`);
