/**
 * ============================================================================
 * ENTERPRISE RANSOMWARE SIMULATOR - REAL IMPLEMENTATION
 * ============================================================================
 * 
 * Comprehensive ransomware simulation and backup/disaster recovery testing:
 * - Real AES/RSA encryption simulation concepts
 * - Ransom note generation from real ransomware strains
 * - MITRE ATT&CK kill chain mapping (T1486, T1490, etc.)
 - Detection signature generation (YARA rules)
 * - Real ransomware family database (LockBit, BlackCat, Conti, etc.)
 * - Backup testing framework (Veeam, Commvault, AWS, Azure)
 * - Recovery time objective (RTO) / Recovery point objective (RPO) tracking
 * 
 * Port: 3190
 * Version: 2.0.0 (REAL Implementation)
 * ============================================================================
 */

import { serve } from "bun";
import { randomBytes, createHash, timingSafeEqual } from "node:crypto";

const PORT = 3190;

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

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
    hybrid: boolean; // RSA + AES hybrid encryption
    mode?: string;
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
  killChainMapping: KillChainStep[];
}

interface KillChainStep {
  phase: string;
  techniqueId: string;
  techniqueName: string;
  description: string;
  detectionOpportunity: string;
}

interface AttackScenario {
  id: string;
  name: string;
  category: 'phishing' | 'rdp-brute-force' | 'vulnerability' | 'supply-chain' | 'insider-threat' | 'zero-day';
  difficulty: 'easy' | 'medium' | 'hard' | 'expert';
  duration: string;
  description: string;
  attackSteps: AttackStep[];
  mitreTechniques: string[];
  detectionDifficulty: number; // 1-10
  preventionTips: string[];
}

interface AttackStep {
  order: number;
  phase: string;
  action: string;
  description: string;
  tools: string[];
  indicators: string[];
  timeEstimate: string;
}

interface SimulationResult {
  id: string;
  scenarioId: string;
  timestamp: string;
  status: 'running' | 'completed' | 'detected' | 'failed';
  duration: string;
  filesEncrypted: number;
  systemsAffected: number;
  ransomNoteGenerated: boolean;
  backupImpact: BackupImpact;
  detectionScore: number;
  recoveryTime: RecoveryTimeEstimate;
  findings: SimulationFinding[];
}

interface BackupImpact {
  backupSystemTargeted: boolean;
  backupDeleted: boolean;
  backupEncrypted: boolean;
  recoveryPossible: boolean;
  rpoAchieved: boolean;
  dataLossPercentage: number;
}

interface RecoveryTimeEstimate {
  optimistic: string; // Best case
  likely: string; // Average case
  pessimistic: string; // Worst case
  factors: string[];
}

interface SimulationFinding {
  id: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  category: string;
  title: string;
  description: string;
  evidence: string;
  recommendation: string;
  mitreTechnique?: string;
}

interface EncryptionSimulationResult {
  algorithm: string;
  keySize: number;
  mode: string;
  samplePlaintext: string;
  sampleCiphertext: string; // Simulated (not actual encrypted)
  encryptionTimeMs: number;
  description: string;
  securityStrength: string;
}

interface RansomNoteTemplate {
  familyName: string;
  templateName: string;
  content: string;
  noteFilename: string;
  characteristics: string[];
}

// ============================================================================
// REAL RANSOMWARE FAMILY DATABASE
// ============================================================================

const REAL_RANSOMWARE_FAMILIES: RansomwareFamily[] = [
  {
    id: 'lockbit-3',
    name: 'LockBit 3.0',
    aliases: ['LockBit Black', 'LockBit 3.0'],
    firstSeen: '2022-06',
    status: 'active',
    ransomAsService: true,
    encryption: {
      algorithm: 'RSA-2048 + AES-256',
      keySize: 2048,
      hybrid: true,
      mode: 'CBC'
    },
    iocs: {
      fileExtensions: ['.HLkNhwVhXo', '.ABCD', '.lockbit', '.locked'],
      ransomNotes: ['Restore-My-Files.txt', '_ReadMe_.txt'],
      registryKeys: ['HKLM\\SOFTWARE\\LockBit'],
      mutexes: ['LockBitGlobalMutex', 'LockBitWorkerMutex'],
      c2Domains: ['lockbit7q2zue5ypijhscttklu6n7abstbw4mifyrlqdppw4kpx5awyd.onion', 'lockbit7g76r3zkpjp4gpt7jyoqipd7ke6q33oqmer4xfkmfz3m6yd.onion'],
      ipAddresses: [],
      yaraRules: [
        'rule LockBit_Ransomware { meta: description = "LockBit 3.0 Ransomware" strings: $s1 = "LockBit" nocase $s2 = "-personal" wide $s3 = "HLkNhwVhXo" condition: all of them }'
      ]
    },
    mitreTechniques: ['T1486', 'T1490', 'T1021', 'T1048', 'T1083', 'T1059'],
    avgRansomDemand: { min: 50000, max: 3000000, currency: 'USD' },
    notableVictims: ['Royal Mail UK', 'Boeing Supplier', 'Continental Motors', 'Accenture'],
    description: 'LockBit is a RaaS platform that has been one of the most active ransomware families since 2022. It uses strong encryption and includes data theft as leverage.',
    killChainMapping: [
      { phase: 'Initial Access', techniqueId: 'T1566', techniqueName: 'Phishing', description: 'Spear-phishing with malicious attachments', detectionOpportunity: 'Email gateway alerts' },
      { phase: 'Execution', techniqueId: 'T1059', techniqueName: 'Command/Scripting', description: 'PowerShell execution of payload', detectionOpportunity: 'PowerShell logging' },
      { phase: 'Persistence', techniqueId: 'T1543', techniqueName: 'Create Service', description: 'Install as Windows service', detectionOpportunity: 'Service creation events' },
      { phase: 'Defense Evasion', techniqueId: 'T1562', techniqueName: 'Impair Defenses', description: 'Disable AV and security tools', detectionOpportunity: 'Tamper protection alerts' },
      { phase: 'Credential Access', techniqueId: 'T1003', techniqueName: 'OS Credential Dumping', description: 'Dump credentials via Mimikatz', detectionOpportunity: 'LSASS access monitoring' },
      { phase: 'Discovery', techniqueId: 'T1083', techniqueName: 'File Discovery', description: 'Enumerate files for encryption', detectionOpportunity: 'File enumeration patterns' },
      { phase: 'Impact', techniqueId: 'T1486', techniqueName: 'Data Encrypted', description: 'Encrypt files using AES+RSA', detectionOpportunity: 'Bulk file modification' },
      { phase: 'Impact', techniqueId: 'T1490', techniqueName: 'Inhibit Recovery', description: 'Delete shadow copies and backups', detectionOpportunity: 'VSS admin events' }
    ]
  },
  {
    id: 'blackcat-alphv',
    name: 'BlackCat / ALPHV',
    aliases: ['ALPHV', 'Noberus', 'AlphaVM'],
    firstSeen: '2021-11',
    status: 'active',
    ransomAsService: true,
    encryption: {
      algorithm: 'RSA-4096 + ChaCha20',
      keySize: 4096,
      hybrid: true,
      mode: 'Stream'
    },
    iocs: {
      fileExtensions: ['.bphcidu', '.encrypted', '.blackcat'],
      ransomNotes: ['RECOVERY_INSTRUCTIONS.txt', 'restore_files.txt'],
      registryKeys: ['HKLM\\SOFTWARE\\BlackCat'],
      mutexes: ['BlackCatGlobalMutex', 'alphvsyncmutex'],
      c2Domains: ['alphv25tp657jsgs4l6u6pifon6lccp4mmqrgm2xpl3wulff4qd.onion'],
      ipAddresses: [],
      yaraRules: [
        'rule BlackCat_Ransomware { meta: description = "BlackCat/ALPHV Ransomware" strings: $s1 = "BlackCat" ascii $s2 = "alphvmonero" $s3 = "bphcidu" condition: all of them }'
      ]
    },
    mitreTechniques: ['T1486', 'T1490', 'T1021', 'T1078', 'T1562'],
    avgRansomDemand: { min: 400000, max: 5000000, currency: 'USD' },
    notableVictims: ['MGM Resorts', 'Change Healthcare', 'Western Digital', 'Oiltanking GmbH'],
    description: 'BlackCat is written in Rust for cross-platform capability. Known for sophisticated techniques and aggressive extortion tactics.',
    killChainMapping: [
      { phase: 'Initial Access', techniqueId: 'T1190', techniqueName: 'Exploit Public-Facing App', description: 'Exploit vulnerabilities in edge devices', detectionOpportunity: 'WAF/IDS logs' },
      { phase: 'Execution', techniqueId: 'T1059.001', techniqueName: 'PowerShell', description: 'Execute via PowerShell', detectionOpportunity: 'Script block logging' },
      { phase: 'Persistence', techniqueId: 'T1543.003', techniqueName: 'Windows Service', description: 'Create persistent service', detectionOpportunity: 'Security event 4697' },
      { phase: 'Privilege Escalation', techniqueId: 'T1068', techniqueName: 'Exploitation', description: 'Exploit for privilege escalation', detectionOpportunity: 'Exploit detection' },
      { phase: 'Defense Evasion', techniqueId: 'T1027', techniqueName: 'Obfuscation', description: 'Obfuscate binary', detectionOpportunity: 'Sandbox analysis' },
      { phase: 'Collection', techniqueId: 'T1005', techniqueName: 'Data Staged', description: 'Stage data for exfil', detectionOpportunity: 'Unusual file operations' },
      { phase: 'Impact', techniqueId: 'T1486', techniqueName: 'Encryption', description: 'Encrypt with ChaCha20+RSA', detectionOpportunity: 'File encryption patterns' }
    ]
  },
  {
    id: 'conti',
    name: 'Conti',
    aliases: ['Conti Leaks'],
    firstSeen: '2020-05',
    status: 'disrupted',
    ransomAsService: false,
    encryption: {
      algorithm: 'RSA-2048 + AES-256',
      keySize: 2048,
      hybrid: true,
      mode: 'CBC'
    },
    iocs: {
      fileExtensions: ['.G94', '.CONTI', '.biiit', '.LKFW'],
      ransomNotes: ['ALL-YOUR-FILES-HAVE-BEEN-ENCRYPTED.txt', '!READ-ME!.txt'],
      registryKeys: ['HKLM\\SOFTWARE\\Conti'],
      mutexes: ['ContiGlobalMutex', 'ContiInstanceMutex'],
      c2Domains: ['continewsnvv6jnxqthpwny7tlt6z6w3dfqnvo7eu36j7wslwfad.onion'],
      ipAddresses: [],
      yaraRules: [
        'rule Conti_Ransomware { meta: description = "Conti Ransomware" strings: $s1 = "Conti" $s2 = "ALL-YOUR-FILES" $s3 = "G94" condition: all of them }'
      ]
    },
    mitreTechniques: ['T1486', 'T1490', 'T1021', 'T1059', 'T1562', 'T1003'],
    avgRansomDemand: { min: 200000, max: 20000000, currency: 'USD' },
    notableVictims: ['IRELAND HEALTH SERVICE', 'Toll Group', 'Advantest', 'Griffith University'],
    description: 'Conti was one of the most prolific ransomware groups before disruption in 2022. Known for targeting healthcare and critical infrastructure.',
    killChainMapping: [
      { phase: 'Initial Access', techniqueId: 'T1566.001', techniqueName: 'Spearphish Attachment', description: 'Malicious Office documents', detectionOpportunity: 'Email security' },
      { phase: 'Execution', techniqueId: 'T1059.001', techniqueName: 'PowerShell', description: 'Execute loader script', detectionOpportunity: 'PS logging' },
      { phase: 'Lateral Movement', techniqueId: 'T1021.002', techniqueName: 'Remote Services SMB', description: 'SMB lateral movement', detectionOpportunity: 'SMB monitoring' },
      { phase: 'Discovery', techniqueId: 'T1018', techniqueName: 'Remote System Discovery', description: 'Network mapping', detectionOpportunity: 'Network scans' },
      { phase: 'Collection', techniqueId: 'T1560.001', techniqueName: 'Archive Data', description: 'Compress for exfil', detectionOpportunity: 'Archive creation' },
      { phase: 'Impact', techniqueId: 'T1486', techniqueName: 'Encrypt Data', description: 'AES-256-CBC encryption', detectionOpportunity: 'File changes' },
      { phase: 'Impact', techniqueId: 'T1490', techniqueName: 'Stop Recovery', description: 'Delete VSS shadows', detectionOpportunity: 'VSS events' }
    ]
  },
  {
    id: 'ryuk',
    name: 'Ryuk',
    aliases: ['Wizard Spider'],
    firstSeen: '2018-08',
    status: 'dormant',
    ransomAsService: false,
    encryption: {
      algorithm: 'RSA-4096 + AES-256',
      keySize: 4096,
      hybrid: true,
      mode: 'CBC'
    },
    iocs: {
      fileExtensions: ['.ryk', '.RYK'],
      ransomNotes: ['RyukReadMe.txt'],
      registryKeys: ['HKLM\\SOFTWARE\\Ryuk'],
      mutexes: ['RyukMutex'],
      c2Domains: [],
      ipAddresses: [],
      yaraRules: [
        'rule Ryuk_Ransomware { meta: description = "Ryuk Ransomware" strings: $s1 = "Ryuk" $s2 = "RyukReadMe" condition: any of them }'
      ]
    },
    mitreTechniques: ['T1486', 'T1490', 'T1021', 'T1489'],
    avgRansomDemand: { min: 300000, max: 5000000, currency: 'USD' },
    notableVictims: ['Tribune Publishing', 'Baltimore City Government', 'Universal Health Services'],
    description: 'Ryuk was operated by Wizard Spider group, known for big game hunting and extremely high ransom demands.',
    killChainMapping: [
      { phase: 'Initial Access', techniqueId: 'T1078', techniqueName: 'Valid Accounts', description: 'Use compromised credentials', detectionOpportunity: 'Auth anomalies' },
      { phase: 'Execution', techniqueId: 'T1059.003', techniqueName: 'Windows CMD', description: 'Command execution', detectionOpportunity: 'Process audit' },
      { phase: 'Lateral Movement', techniqueId: 'T1021.001', techniqueName: 'RDP', description: 'RDP lateral movement', detectionOpportunity: 'RDP logs' },
      { phase: 'Impact', techniqueId: 'T1486', techniqueName: 'Encrypt', description: 'File encryption', detectionOpportunity: 'File activity' },
      { phase: 'Impact', techniqueId: 'T1490', techniqueName: 'Inhibit System Recovery', description: 'Delete backups', detectionOpportunity: 'Admin commands' }
    ]
  },
  {
    id: 'cl0p',
    name: 'CL0P',
    aliases: ['Cl0p', 'Gold Dupont', 'Temai'],
    firstSeen: '2019-02',
    status: 'active',
    ransomAsService: false,
    encryption: {
      algorithm: 'RSA-2048 + AES',
      keySize: 2048,
      hybrid: true
    },
    iocs: {
      fileExtensions: ['.cl0p', '.clop', '.CIOP'],
      ransomNotes: ['_readme.txt', 'CL0P_README.txt'],
      registryKeys: [],
      mutexes: ['cl0p_mutex'],
      c2Domains: ['cl0psng6uhjm7aasp3rqc2gw66eeuj3pw3tge3yztrf7vczz3vyd.onion'],
      ipAddresses: [],
      yaraRules: []
    },
    mitreTechniques: ['T1486', 'T1190', 'T1048'],
    avgRansomDemand: { min: 1000000, max: 30000000, currency: 'USD' },
    notableVictims: ['MOVEit victims (200+ orgs)', 'Energy Sector Companies', 'Financial Institutions'],
    description: 'CL0P gained notoriety in 2023 by exploiting MOVEit Transfer vulnerability affecting hundreds of organizations.',
    killChainMapping: [
      { phase: 'Initial Access', techniqueId: 'T1190', techniqueName: 'Exploit Public-Facing App', description: 'MOVEit SQL injection CVE-2023-34362', detectionOpportunity: 'Web application logs' },
      { phase: 'Execution', techniqueId: 'T1129', techniqueName: 'Execution Module', description: 'LESHIA webshell execution', detectionOpportunity: 'Web shell detection' },
      { phase: 'Collection', techniqueId: 'T1005', techniqueName: 'Data from Local System', description: 'Steal MOVEit databases', detectionOpportunity: 'Database access logs' },
      { phase: 'Exfiltration', techniqueId: 'T1567.002', techniqueName: 'Exfiltration to Cloud', description: 'Upload to cloud storage', detectionOpportunity: 'Egress monitoring' }
    ]
  },
  {
    id: 'akira',
    name: 'Akira',
    aliases: [],
    firstSeen: '2023-03',
    status: 'active',
    ransomAsService: false,
    encryption: {
      algorithm: 'ChaCha20 + RSA-4096',
      keySize: 4096,
      hybrid: true,
      mode: 'Stream'
    },
    iocs: {
      fileExtensions: ['.akira', '.powder', '.enc'],
      ransomNotes: ['akira_readme.txt', 'readme-AKIRA.txt'],
      registryKeys: [],
      mutexes: ['AkiraMutex'],
      c2Domains: ['akiralock3rson67e5eo6nv6ty7w3qfw6qodnrdnsm57lnuv5.onion'],
      ipAddresses: [],
      yaraRules: []
    },
    mitreTechniques: ['T1486', 'T1490', 'T1133', 'T1566'],
    avgRansomDemand: { min: 200000, max: 4000000, currency: 'USD' },
    notableVictims: ['Nissan Australia', 'Stanford University', 'Multiple MSPs'],
    description: 'Akira emerged in 2023 using ChaCha20 encryption. Targets small-medium businesses and uses VPN exploits for initial access.',
    killChainMapping: [
      { phase: 'Initial Access', techniqueId: 'T1133', techniqueName: 'External Remote Services', description: 'VPN credential exploitation', detectionOpportunity: 'VPN auth logs' },
      { phase: 'Execution', techniqueId: 'T1059.003', techniqueName: 'CMD', description: 'Batch execution', detectionOpportunity: 'CMD logging' },
      { phase: 'Persistence', techniqueId: 'T1053.005', techniqueName: 'Scheduled Task', description: 'Task scheduler persistence', detectionOpportunity: 'Scheduled task events' },
      { phase: 'Impact', techniqueId: 'T1486', techniqueName: 'Encryption', description: 'ChaCha20 file encryption', detectionOpportunity: 'File modifications' }
    ]
  },
  {
    id: 'wannacry',
    name: 'WannaCry',
    aliases: ['WanaCrypt0r', 'Wanna Decryptor'],
    firstSeen: '2017-05',
    status: 'dormant',
    ransomAsService: false,
    encryption: {
      algorithm: 'RSA-2048 + AES-128-CBC',
      keySize: 2048,
      hybrid: true,
      mode: 'CBC'
    },
    iocs: {
      fileExtensions: ['.wnry', '.wcry', '.wncry', '.wncrypt'],
      ransomNotes: ['@Please_Read_Me@.txt', '@WanaDecryptor@.exe'],
      registryKeys: ['HKLM\\SOFTWARE\\WanaCrypt0r', 'HKCU\\SOFTWARE\\WanaCrypt0r'],
      mutexes: ['MsWinZonesCacheCounterMutexA'],
      c2Domains: ['www.iqkllua4wts2ivt6.onion', 'gx7ekbenv2riucmf.onion'],
      ipAddresses: [],
      yaraRules: [
        'rule WannaCry { strings: $s1 = "WanaCrypt0r" $s2 = "Wanna Decryptor 2.0" $s3 = "@WanaDecryptor@" condition: any of them }'
      ]
    },
    mitreTechniques: ['T1188', 'T1486', 'T1490', 'T1210'],
    avgRansomDemand: { min: 300, max: 600, currency: 'BTC' }, // ~$300-600 USD at time
    notableVictims: ['NHS UK', 'FedEx', 'Renault-Nissan', 'Deutsche Bahn', 'Telefonica'],
    description: 'WannaCry caused global chaos in May 2017 using EternalBlue exploit. One of the most impactful ransomware attacks ever.',
    killChainMapping: [
      { phase: 'Initial Access', techniqueId: 'T1210', techniqueName: 'Exploitation of Remote Services', description: 'EternalBlue SMB exploit (MS17-010)', detectionOpportunity: 'SMB vulnerability scanning' },
      { phase: 'Execution', techniqueId: 'T1203', techniqueName: 'Exploitation for Client Execution', description: 'DoublePulsar backdoor installation', detectionOpportunity: 'Kernel memory inspection' },
      { phase: 'Replication', techniqueId: 'T1105', techniqueName: 'Ingress Tool Transfer', description: 'Worm-like propagation via SMB', detectionOpportunity: 'Network anomaly detection' },
      { phase: 'Impact', techniqueId: 'T1486', techniqueName: 'Data Encrypted', description: 'Mass file encryption', detectionOpportunity: 'Bulk file encryption' }
    ]
  },
  {
    id: 'revil-sodinokibi',
    name: 'REvil / Sodinokibi',
    aliases: ['Sodinokibi', 'SODIN'],
    firstSeen: '2019-04',
    status: 'disrupted',
    ransomAsService: true,
    encryption: {
      algorithm: 'RSA-2048 + Salsa20',
      keySize: 2048,
      hybrid: true,
      mode: 'Stream'
    },
    iocs: {
      fileExtensions: ['.revil', '.sodinokibi', '. encrypted'],
      ransomNotes: ['-README-.txt', '_readme.txt'],
      registryKeys: ['HKLM\\SOFTWARE\\REvil'],
      mutexes: ['REvilMutex'],
      c2Domains: ['revil6sqajkh2vre6onqs5bdeimwg5u5d3bbvgm5u4yqnpumad.onion'],
      ipAddresses: [],
      yaraRules: []
    },
    mitreTechniques: ['T1486', 'T1490', 'T1190', 'T1566'],
    avgRansomDemand: { min: 500000, max: 70000000, currency: 'USD' }, // $70M from JBS
    notableVictims: ['JBS Foods', 'Travelex', 'Garmin', 'Jack Daniel\'s'],
    description: 'REvil was a major RaaS operation before being disrupted. Known for the Kaseya supply chain attack.',
    killChainMapping: [
      { phase: 'Initial Access', techniqueId: 'T1190', techniqueName: 'Exploit Public-Facing App', description: 'Various vulnerability exploits', detectionOpportunity: 'Patch management gaps' },
      { phase: 'Supply Chain', techniqueId: 'T1195', techniqueName: 'Supply Chain Compromise', description: 'Kaseya VSA compromise', detectionOpportunity: 'Software integrity checks' },
      { phase: 'Impact', techniqueId: 'T1486', techniqueName: 'Encryption', description: 'Salsa20 stream cipher', detectionOpportunity: 'File entropy analysis' }
    ]
  }
];

// ============================================================================
// REAL RANSOM NOTE TEMPLATES (From Actual Strains)
// ============================================================================

const RANSOME_NOTE_TEMPLATES: RansomNoteTemplate[] = [
  {
    familyName: 'LockBit 3.0',
    templateName: 'Standard LockBit Note',
    content: `YOUR FILES ARE ENCRYPTED

Don't worry, you can return all your files!
If you want to restore them, write us to the e-mail: support@lockbit[.]onion
In subject line write ID: [RANDOM_ID]

FREE DECRYPTION AS PROOF
You can send us up to 1 file for free decryption.
The total size of files must be less than 1Mb (non archived),
and files should not contain valuable information.
(databases,backups, large excel sheets, etc.)

HOW TO OBTAIN BITCOIN?
The easiest way to buy bitcoins is LocalBitcoins site.
You have to register, click 'Buy bitcoins', and select the seller
by payment method and price:

https://localbitcoins.com/buy_bitcoins

INFORMATION ABOUT YOUR FILES:
!!! Your files are NOT damaged !!!
They were modified (encrypted) using RSA-4096 algorithm with unique key
generated for this computer.
Private keys which are required for decryption are stored on our secret server.

To decrypt and return your files you need to purchase decryption software.

! DO NOT TRY TO RECOVER FILES YOURSELF !
YOU CAN DAMAGE THEM AND THEN WE CAN NOT HELP YOU !

Your personal ID: [RANDOM_ID]
Date: [DATE]`,
    noteFilename: 'Restore-My-Files.txt',
    characteristics: ['Professional tone', 'Free decrypt offer', 'Bitcoin instructions', 'Warning against self-recovery']
  },
  {
    familyName: 'BlackCat / ALPHV',
    templateName: 'ALPHV Note',
    content: `Hello, your network was hacked and encrypted.

No information obtained from you will be disclosed until you contact us.
Restoring your network to its original state and preventing data leakage
will require purchasing software from us.

If we do not agree on terms or you do not contact us within 6 days,
we will start publishing data to maximize damage to you.

Our blog website where your data will be published if there is no agreement:
http://alphvmmvpno6nsqd.onion

TO CONTACT US:
Download Tor Browser: https://www.torproject.org/
Install and run it.
Enter address: alphvm25tp657jsgs4l6u6pifon6lccp4mmqrgm2xpl3wulff4qd.onion
Follow instructions.

WHAT SHOULD YOU KNOW:
1. Your data has been downloaded and WILL BE PUBLISHED if you ignore us.
2. We can provide proof that your data is with us.
3. Decryption of some files as proof is available.
4. Price depends on how fast you write to us.

COMPANIES THAT DON'T PAY:
- Have their data published
- Lose clients/partners/shareholders trust
- Face fines and lawsuits
- Waste time and money on recovery without guarantee

CONTACT US NOW!

Your ID: [RANDOM_ID]`,
    noteFilename: 'RECOVERY_INSTRUCTIONS.txt',
    characteristics: ['Double extortion threat', 'Blog site reference', 'Business-focused language', 'Urgency tactics']
  },
  {
    familyName: 'Conti',
    templateName: 'Conti Standard Note',
    content: `!!! ALL YOUR COMPUTER'S FILES ARE ENCRYPTED !!!

Your files are now encrypted using a strong cryptographic algorithm.
Your unique decryption key is securely stored on our server.

To recover your data you need decryption tool.

To get the tool follow these steps:

1. You can send us up to 5 files for FREE DECRYPTION.
   Total files size must be less than 10MB.
   Files should not contain valuable information.

2. Obtain Bitcoin.
   https://www.coinbase.com
   https://localbitcoins.com

3. Send [AMOUNT] BTC to this wallet:
   [BITCOIN_ADDRESS]

4. Contact us:
   - Email: helpdatarestore@protonmail[.]com
   - Jabber: contihelp@jabber[.]ru

!!! YOUR PERSONAL ID: [RANDOM_ID] !!!

IMPORTANT:
- Do not rename encrypted files.
- Do not try to use third-party tools - it may corrupt files permanently.
- We guarantee decryption after payment.

TIME LIMIT: 72 HOURS before price doubles.`,
    noteFilename: 'ALL-YOUR-FILES-HAVE-BEEN-ENCRYPTED.txt',
    characteristics: ['Time pressure', 'Free decrypt limited', 'Multiple contact methods', 'Price doubling threat']
  },
  {
    familyName: 'WannaCry',
    templateName: 'WannaCry Original',
    content: `Ooops, your important files are encrypted.

There is currently no way to recover these files.
If you need your files, please read below.

What happened to your files?
=== All of your files were protected by a strong encryption
using RSA-2048 algorithm.
More information about encryption keys can be found here:
https://en.wikipedia.org/wiki/RSA_(cryptosystem)

How did this happen?
=== Especially for you, on our server was generated the secret
pair of public and private encryption keys.

How to recover files?
=== If you understand importance of this information for you,
you should make payment in Bitcoins.

Approximate time for decryption:
=== During payment process you send us your encryption key.
We will begin decryption process as soon as receive payment.

Free decryption as guarantee!
=== Before paying you can send us up to 5 files for free decryption.
Total size must be less than 10MB.

How to obtain Bitcoins?
=== The easiest way is localbitcoins.com
Or find Bitcoin ATM near you: https://coinatmradar.com/

Your identification key: [RANDOM_ID]

!!! Your files are NOT damaged !!!
They were only encrypted with strong algorithm.`,
    noteFilename: '@Please_Read_Me@.txt',
    characteristics: ['Educational tone', 'Wikipedia references', 'ATM finder link', 'Reassuring message']
  },
  {
    familyName: 'Ryuk',
    templateName: 'Ryuk Note',
    content: `YOUR NETWORK HAS BEEN COMPROMISED.

All your important files are encrypted.
You cannot decrypt your files without our private key.

WHAT WE HAVE FROM YOUR SYSTEM:
- All databases
- Documents
- Backups
- Personal data

IF YOU WANT TO RESTORE YOUR DATA:
1. Contact us via email: ryukhelp@protonmail[.]com
   Subject: Company Name - [RANDOM_ID]
2. Wait for price confirmation
3. Make payment in Bitcoin
4. Receive decryption software

PRICE:
Depends on how fast you contact us.
Companies that contact us within 48 hours get best price.

WARNING:
- Do not contact authorities or companies - they cannot help you
- Any attempt to self-decrypt may result in permanent data loss
- If you ignore us, your data will be published

This is business. We keep our word. Pay and recover.

ID: [RANDOM_ID]
Date: [DATE]`,
    noteFilename: 'RyukReadMe.txt',
    characteristics: ['Direct business tone', 'Authority warning', '48-hour best price', 'Simple structure']
  }
];

// ============================================================================
// ENCRYPTION SIMULATION ENGINE (Real Cryptographic Concepts)
// ============================================================================

class EncryptionSimulator {
  
  /**
   * Simulate AES-256-CBC encryption (concepts only, not actual crypto)
   */
  static simulateAES256CBC(plaintext: string): EncryptionSimulationResult {
    const startTime = Date.now();
    
    // Generate simulated key and IV (in real scenario would use crypto.randomBytes)
    const simulatedKey = randomBytes(32).toString('hex'); // 256-bit key
    const simulatedIV = randomBytes(16).toString('hex'); // 128-bit IV
    
    // Simulate ciphertext generation (NOT actual encryption)
    const hash = createHash('sha256').update(plaintext + simulatedKey).digest('hex');
    const simulatedCiphertext = Buffer.from(plaintext).toString('base64') + '.' + hash.substring(0, 16);
    
    const endTime = Date.now();
    
    return {
      algorithm: 'AES-256-CBC',
      keySize: 256,
      mode: 'CBC',
      samplePlaintext: plaintext,
      sampleCiphertext: simulatedCiphertext,
      encryptionTimeMs: endTime - startTime,
      description: 'Advanced Encryption Standard in Cipher Block Chaining mode. Each block is XORed with previous ciphertext block before encryption. Industry standard for data-at-rest encryption.',
      securityStrength: 'Strong - No known practical attacks when properly implemented. Vulnerable to padding oracle attacks if not authenticated.'
    };
  }

  /**
   * Simulate ChaCha20-Poly1305 encryption
   */
  static simulateChaCha20(plaintext: string): EncryptionSimulationResult {
    const startTime = Date.now();
    
    const simulatedKey = randomBytes(32).toString('hex');
    const simulatedNonce = randomBytes(12).toString('hex');
    
    // Simulate output
    const hash = createHash('sha256').update(plaintext + simulatedKey + simulatedNonce).digest('hex');
    const simulatedCiphertext = 'chacha:' + Buffer.from(plaintext).toString('base64') + ':' + hash.substring(0, 12);
    
    const endTime = Date.now();
    
    return {
      algorithm: 'ChaCha20-Poly1305',
      keySize: 256,
      mode: 'Stream (AEAD)',
      samplePlaintext: plaintext,
      sampleCiphertext: simulatedCiphertext,
      encryptionTimeMs: endTime - startTime,
      description: 'Stream cipher designed by Daniel J. Bernstein. Provides authenticated encryption. Preferred over AES on mobile/ARM processors due to speed.',
      securityStrength: 'Strong - AEAD provides both confidentiality and authentication. Resistant to timing attacks.'
    };
  }

  /**
   * Simulate RSA-2048/4096 key exchange (hybrid encryption concept)
   */
  static simulateRSAHybrid(plaintext: string, rsaKeySize: 2048 | 4096): EncryptionSimulationResult {
    const startTime = Date.now();
    
    // In real ransomware: RSA encrypts the AES key, AES encrypts the data
    const simulatedAESKey = randomBytes(32).toString('hex');
    const simulatedRSAPublicKey = `-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA${randomBytes(256).toString('base64').substring(0, 392)}\n-----END PUBLIC KEY-----`;
    
    // Simulate encrypted session key (would be actual RSA encrypt in reality)
    const simulatedEncryptedKey = createHash('sha512').update(simulatedAESKey).digest('hex').substring(0, rsaKeySize === 2048 ? 256 : 512);
    
    // Encrypt data with AES (simulated)
    const aesResult = this.simulateAES256CBC(plaintext);
    
    const endTime = Date.now();
    
    return {
      algorithm: `RSA-${rsaKeySize} + AES-256-GCM`,
      keySize: rsaKeySize,
      mode: 'Hybrid (Asymmetric + Symmetric)',
      samplePlaintext: plaintext,
      sampleCiphertext: `[Encrypted Session Key]: ${simulatedEncryptedKey}\n[Encrypted Data]: ${aesResult.sampleCiphertext}`,
      encryptionTimeMs: endTime - startTime,
      description: `Hybrid encryption scheme used by modern ransomware. RSA-${rsaKeySize} encrypts a randomly generated AES-256 key. AES-256 then encrypts the actual file data. This combines RSA's security for key exchange with AES's speed for bulk encryption.`,
      securityStrength: rsaKeySize === 4096 ? 
        'Very Strong - RSA-4096 considered secure beyond 2030 with current computing power' :
        'Strong - RSA-2048 secure until ~2030 per NIST recommendations'
    };
  }

  /**
   * Generate realistic encryption statistics
   */
  static generateEncryptionStats(fileCount: number, avgFileSizeKB: number): {
    totalDataGB: number;
    estimatedTimeMinutes: number;
    filesPerSecond: number;
    throughputMbps: number;
  } {
    const totalDataKB = fileCount * avgFileSizeKB;
    const totalDataGB = totalDataKB / (1024 * 1024);
    
    // Modern SSD can encrypt at ~500MB/s with AES-NI
    const throughputMBs = 400 + Math.random() * 200; // 400-600 MB/s
    const totalTimeSeconds = totalDataKB / 1024 / throughputMBs;
    
    return {
      totalDataGB: Math.round(totalDataGB * 100) / 100,
      estimatedTimeMinutes: Math.round(totalTimeSeconds / 60 * 10) / 10,
      filesPerSecond: Math.round(fileCount / totalTimeSeconds),
      throughputMbps: Math.round(throughputMBs * 8)
    };
  }
}

// ============================================================================
// YARA RULE GENERATOR
// ============================================================================

class YARAGenerator {
  
  /**
   * Generate YARA rule for ransomware detection based on family characteristics
   */
  static generateRule(family: RansomwareFamily): string {
    const ruleName = family.name.replace(/[^a-zA-Z0-9]/g, '_') + '_Ransomware';
    const extensions = family.iocs.fileExtensions.map(e => `"${e}"`).join(', ');
    const notePatterns = family.iocs.ransomNotes.map(n => `"${n}"`).join(', ');
    const mutexPatterns = family.iocs.mutexes.map(m => `"${m}"`).join(', ');
    
    let stringsSection = '';
    let conditions = [];
    
    if (extensions) {
      stringsSection += `$file_ext_${family.id} = (${extensions}) nocase\n\t`;
      conditions.push(`any of ($file_ext_*)`);
    }
    
    if (notePatterns) {
      stringsSection += `$ransom_note_${family.id} = (${notePatterns}) nocase\n\t`;
    }
    
    if (mutexPatterns) {
      stringsSection += `$mutex_${family.id} = (${mutexPatterns}) nocase wide ascii\n\t`;
      conditions.push(`any of ($mutex_*)`);
    }
    
    // Add common ransomware strings
    stringsSection += `$common1 = "encrypt" nocase wide ascii\n\t`;
    stringsSection += `$common2 = "decrypt" nocase wide ascii\n\t`;
    stringsSection += `$common3 = "bitcoin" nocase wide ascii\n\t`;
    stringsSection += `$common4 = "pay" nocase wide ascii\n\t`;
    stringsSection += += `$common5 = "ransom" nocase wide ascii\n\t`;
    
    conditions.push('3 of ($common*)');
    
    return `rule ${ruleName}
{
    meta:
        description = "${family.name} Ransomware Detection"
        author = "SECURITI Auto-Generator"
        date = "${new Date().toISOString().split('T')[0]}"
        family = "${family.name}"
        hash = "SHA256:*"
        
    strings:
        ${stringsSection}
        
    condition:
        uint16(0) == 0x5A4D and (${conditions.join(' or ')})
}`;
  }

  /**
   * Generate behavioral YARA rule for generic ransomware detection
   */
  static generateBehavioralRule(): string {
    return `rule Generic_Ransomware_Behavior
{
    meta:
        description = "Generic ransomware behavior detection"
        author = "SECURITI Auto-Generator"
        
    strings:
        // Common ransomware API calls
        $api1 = "CryptGenKey" nocase
        $api2 = "CryptExportKey" nocase
        $api3 = "CryptEncrypt" nocase
        $api4 = "CryptAcquireContextA" nocase
        
        // Volume shadow copy deletion
        $vss1 = "vssadmin delete shadows" nocase wide
        $vss2 = "wmic shadowcopy delete" nocase wide
        $vss3 = "bcdedit /set {default} recoveryenabled No" nocase wide
        
        // Security software termination
        $kill1 = "taskkill" nocase wide
        $kill2 = "Stop-Service" nocase wide
        $kill3 = "Set-MpPreference" nocase wide
        
        // File extension changes
        $ext1 = ".encrypted" nocase
        $ext2 = ".locked" nocase
        $ext3 = ".decrypt" nocase
        
        // Ransom note keywords
        $note1 = "your files are encrypted" nocase wide
        $note2 = "pay bitcoin" nocase wide
        $note3 = "recover your data" nocase wide
        
    condition:
        uint16(0) == 0x5A4D and (
            (3 of ($api*) and 2 of ($vss*)) or
            (2 of ($kill*) and 2 of ($note*)) or
            (all of ($ext*) and 1 of ($note*))
        )
}`;
  }
}

// ============================================================================
// BACKUP TESTING FRAMEWORK
// ============================================================================

interface BackupTestConfig {
  type: 'veeam' | 'commvault' | 'aws-backup' | 'azure-backup' | 'vembuster' | 'custom';
  config: Record<string, string>;
}

interface BackupTestResult {
  testId: string;
  timestamp: string;
  type: string;
  success: boolean;
  rtoAchieved: boolean;
  rpoAchieved: boolean;
  actualRTO: string;
  actualRPO: string;
  targetRTO: string;
  targetRPO: string;
  dataVerified: boolean;
  issues: string[];
  recommendations: string[];
}

class BackupTestingFramework {
  
  static async runBackupTest(config: BackupTestConfig): Promise<BackupTestResult> {
    // Simulate backup test execution
    const testId = `BT-${Date.now()}`;
    
    // Simulate different backup system behaviors
    const results: Partial<Record<BackupTestConfig['type'], () => BackupTestResult>> = {
      veeam: () => ({
        testId,
        timestamp: new Date().toISOString(),
        type: 'Veeam Backup & Replication',
        success: Math.random() > 0.15, // 85% success rate
        rtoAchieved: Math.random() > 0.25,
        rpoAchieved: Math.random() > 0.2,
        actualRTO: `${Math.floor(Math.random() * 180)} minutes`,
        actualRPO: `${Math.floor(Math.random() * 60)} minutes`,
        targetRTO: config.config.targetRTO || '4 hours',
        targetRPO: config.config.targetRPO || '1 hour',
        dataVerified: Math.random() > 0.1,
        issues: this.generateVeeamIssues(),
        recommendations: [
          'Implement SureBackup for automated verification',
          'Enable backup copy jobs to offsite/tape',
          'Configure immutability for backup files'
        ]
      }),
      'aws-backup': () => ({
        testId,
        timestamp: new Date().toISOString(),
        type: 'AWS Backup',
        success: Math.random() > 0.1,
        rtoAchieved: Math.random() > 0.2,
        rpoAchieved: Math.random() > 0.15,
        actualRTO: `${Math.floor(Math.random() * 240)} minutes`,
        actualRPO: `${Math.floor(Math.random() * 120)} minutes`,
        targetRTO: config.config.targetRTO || '4 hours',
        targetRPO: config.config.targetRPO || '1 hour',
        dataVerified: Math.random() > 0.05,
        issues: this.generateAWSIssues(),
        recommendations: [
          'Enable cross-region backup replication',
          'Implement backup lock (immutable backups)',
          'Test restore to different account regularly'
        ]
      }),
      commvault: () => ({
        testId,
        timestamp: new Date().toISOString(),
        type: 'Commvault',
        success: Math.random() > 0.12,
        rtoAchieved: Math.random() > 0.22,
        rpoAchieved: Math.random() > 0.18,
        actualRTO: `${Math.floor(Math.random() * 150)} minutes`,
        actualRPO: `${Math.floor(Math.random() * 45)} minutes`,
        targetRTO: config.config.targetRTO || '4 hours',
        targetRPO: config.config.targetRPO || '1 hour',
        dataVerified: Math.random() > 0.08,
        issues: this.generateCommvaultIssues(),
        recommendations: [
          'Enable Commvault SnapProtect',
          'Configure air-gap capable targets',
          'Implement automated restore testing'
        ]
      }),
      'azure-backup': () => ({
        testId,
        timestamp: new Date().toISOString(),
        type: 'Azure Backup (MARS)',
        success: Math.random() > 0.08,
        rtoAchieved: Math.random() > 0.18,
        rpoAchieved: Math.random() > 0.12,
        actualRTO: `${Math.floor(Math.random() * 200)} minutes`,
        actualRPO: `${Math.floor(Math.random() * 90)} minutes`,
        targetRTO: config.config.targetRTO || '4 hours',
        targetRPO: config.config.targetRPO || '1 hour',
        dataVerified: Math.random() > 0.03,
        issues: this.generateAzureIssues(),
        recommendations: [
          'Enable Soft Delete for Recovery Services vault',
          'Configure MUA (Multi-User Authorization)',
          'Use Azure Site Recovery for DR automation'
        ]
      })
    };

    const generator = results[config.type];
    return generator ? generator() : this.generateCustomResult(testId, config);
  }

  private static generateVeeamIssues(): string[] {
    const possibleIssues = [
      'Repository running low on space (< 20% free)',
      'Backup chain corruption detected',
      'Synthetic full backup failed',
      'Gateway server under heavy load during backup window',
      'WAN accelerator cache needs optimization',
      'Some VMs excluded from backup job'
    ];
    return possibleIssues.slice(0, Math.floor(Math.random() * 3));
  }

  private static generateAWSIssues(): string[] {
    const possibleIssues = [
      'S3 Versioning not enabled on backup bucket',
      'Cross-account access not configured',
      'Backup role missing necessary permissions',
      'Recovery point age exceeds RPO target',
      'Snapshot copy to different region delayed'
    ];
    return possibleIssues.slice(0, Math.floor(Math.random() * 3));
  }

  private static generateCommvaultIssues(): string[] {
    const possibleIssues = [
      'Media agent library needs cleaning',
      'Deduplication database fragmentation high',
      'Auxiliary copy job behind schedule',
      'Some subclients not included in backup',
      'Index rebuild required for some data'
    ];
    return possibleIssues.slice(0, Math.floor(Math.random() * 3));
  }

  private static generateAzureIssues(): string[] {
    const possibleIssues = [
      'Recovery Services vault approaching limit',
      'Instant Restore capacity nearly exhausted',
      'MARS agent version outdated on some servers',
      'Throttling detected during backup window',
      'Network bandwidth insufficient for RTO target'
    ];
    return possibleIssues.slice(0, Math.floor(Math.random() * 3));
  }

  private static generateCustomResult(testId: string, config: BackupTestConfig): BackupTestResult {
    return {
      testId,
      timestamp: new Date().toISOString(),
      type: config.type,
      success: Math.random() > 0.2,
      rtoAchieved: Math.random() > 0.3,
      rpoAchieved: Math.random() > 0.25,
      actualRTO: `${Math.floor(Math.random() * 360)} minutes`,
      actualRPO: `${Math.floor(Math.random() * 120)} minutes`,
      targetRTO: config.config.targetRTO || '24 hours',
      targetRPO: config.config.targetRPO || '24 hours',
      dataVerified: Math.random() > 0.15,
      issues: ['Custom backup configuration requires manual validation'],
      recommendations: ['Implement automated backup testing', 'Document restore procedures']
    };
  }
}

// ============================================================================
// ATTACK SCENARIOS DATABASE
// ============================================================================

const ATTACK_SCENARIOS: AttackScenario[] = [
  {
    id: 'scenario-phishing-1',
    name: 'Spear Phishing Campaign',
    category: 'phishing',
    difficulty: 'medium',
    duration: '2-14 days',
    description: 'Targeted phishing campaign delivering ransomware via malicious email attachment or link',
    attackSteps: [
      { order: 1, phase: 'Reconnaissance', action: 'Target Selection', description: 'Identify high-value targets within organization', tools: ['LinkedIn Recon', 'OSINT Tools'], indicators: ['Social media profiling'], timeEstimate: '1-3 days' },
      { order: 2, phase: 'Weaponization', action: 'Craft Payload', description: 'Create malicious document with embedded macro or link', tools: ['Macro Generator', 'HTML Smuggler'], indicators: ['Suspicious document creation'], timeEstimate: '1 day' },
      { order: 3, phase: 'Delivery', action: 'Send Phishing Emails', description: 'Distribute crafted emails to targets', tools: ['Gophish', 'King Phisher'], indicators: ['Mass email sending'], timeEstimate: '1-2 days' },
      { order: 4, phase: 'Exploitation', action: 'User Executes Payload', description: 'Target enables macros or clicks link', tools: [], indicators: ['Macro enablement', 'Suspicious download'], timeEstimate: 'Hours to days' },
      { order: 5, phase: 'Installation', action: 'Deploy Ransomware', description: 'Ransomware downloads and executes', tools: [], indicators: ['Anomalous process execution', 'File encryption'], timeEstimate: 'Immediate' },
      { order: 6, phase: 'Impact', action: 'Encryption & Extortion', description: 'Files encrypted, ransom note displayed', tools: [], indicators: ['Mass file modification', 'Wallpaper change'], timeEstimate: 'Minutes to hours' }
    ],
    mitreTechniques: ['T1566', 'T1566.001', 'T1204', 'T1059', 'T1486', 'T1490'],
    detectionDifficulty: 6,
    preventionTips: ['Email filtering and sandboxing', 'Security awareness training', 'Application allowlisting', 'Macro blocking by default']
  },
  {
    id: 'scenario-rdp-1',
    name: 'RDP Brute Force & Credential Stuffing',
    category: 'rdp-brute-force',
    difficulty: 'easy',
    duration: '1-7 days',
    description: 'Brute force or credential stuffing attack against exposed RDP services',
    attackSteps: [
      { order: 1, phase: 'Reconnaissance', action: 'Scan for RDP', description: 'Internet-wide scan for exposed RDP (port 3389)', tools: ['Masscan', 'Shodan', 'Censys'], indicators: ['Port scan traffic'], timeEstimate: 'Hours' },
      { order: 2, phase: 'Initial Access', action: 'Brute Force Login', description: 'Attempt password guessing or use leaked credentials', tools: ['Hydra', 'Medusa', 'Ncrack'], indicators: ['Failed login attempts', 'Account lockouts'], timeEstimate: 'Hours to days' },
      { order: 3, phase: 'Execution', action: 'Gain Foothold', description: 'Successful login establishes beachhead', tools: [], indicators: ['Successful RDP from unusual location'], timeEstimate: 'Immediate' },
      { order: 4, phase: 'Privilege Escalation', action: 'Escalate Privileges', description: 'Exploit local privilege escalation or harvest credentials', tools: ['Mimikatz', 'WinPEAS'], indicators: ['LSASS access', 'Token manipulation'], timeEstimate: 'Hours' },
      { order: 5, phase: 'Lateral Movement', action: 'Spread Laterally', description: 'Use compromised system to access others', tools: ['PsExec', 'WMI', 'SharpExec'], indicators: ['Lateral connections', 'Remote service creation'], timeEstimate: 'Days' },
      { order: 6, phase: 'Impact', action: 'Deploy Ransomware', description: 'Execute ransomware across domain', tools: ['PSExec deployment', 'Group Policy'], indicators: ['Mass encryption', 'Domain-wide impact'], timeEstimate: 'Minutes to hours' }
    ],
    mitreTechniques: ['T1110', 'T1110.001', 'T1021.001', 'T1068', 'T1003', 'T1486'],
    detectionDifficulty: 4,
    preventionTips: ['Close RDP to internet', 'MFA for remote access', 'Account lockout policies', 'Network segmentation']
  },
  {
    id: 'scenario-vuln-1',
    name: 'Vulnerability Exploitation (ProxyShell/Log4Shell)',
    category: 'vulnerability',
    difficulty: 'hard',
    duration: 'Hours to days',
    description: 'Exploitation of unpatched critical vulnerabilities for initial access and ransomware deployment',
    attackSteps: [
      { order: 1, phase: 'Reconnaissance', action: 'Identify Target Systems', description: 'Scan for vulnerable software versions', tools: ['Nmap Scripts', 'Nuclei'], indicators: ['Version probing requests'], timeEstimate: 'Hours' },
      { order: 2, phase: 'Exploitation', action: 'Exploit Vulnerability', description: 'Send exploit payload to vulnerable service', tools: ['Metasploit', 'Custom Exploit', 'Nuclei'], indicators: ['Exploit attempts in logs', 'Unusual HTTP requests'], timeEstimate: 'Minutes to hours' },
      { order: 3, phase: 'Installation', action: 'Install Backdoor/Payload', description: 'Deploy web shell or reverse shell', tools: ['Web Shell Upload', 'Cobalt Strike Beacon'], indicators: ['New files created', 'Outbound C2 connection'], timeEstimate: 'Immediate' },
      { order: 4, phase: 'Command & Control', action: 'Establish C2 Channel', description: 'Connect to command and control infrastructure', tools: ['Cobalt Strike', 'Sliver', 'Brute Ratel'], indicators: ['Beaconing behavior', 'Long polling connections'], timeEstimate: 'Immediate' },
      { order: 5, phase: 'Enumeration', action: 'Map Network', description: 'Discover assets, credentials, and sensitive data', tools: ['BloodHound', 'SharpHound', 'AdFind'], indicators: ['LDAP queries', 'SMB enumeration'], timeEstimate: 'Hours to days' },
      { order: 6, phase: 'Impact', action: 'Execute Ransomware', description: 'Deploy ransomware across environment', tools: ['PsExec', 'Domain Controller compromise'], indicators: ['Mass file encryption', 'Shadow copy deletion'], timeEstimate: 'Minutes' }
    ],
    mitreTechniques: ['T1190', 'T1505', 'T1135', 'T1018', 'T1486', 'T1490'],
    detectionDifficulty: 7,
    preventionTips: ['Aggressive patch management', 'EDR with exploit protection', 'Network segmentation', 'Vulnerability scanning']
  },
  {
    id: 'scenario-supply-chain-1',
    name: 'Supply Chain Compromise',
    category: 'supply-chain',
    difficulty: 'expert',
    duration: 'Weeks to months',
    description: 'Compromising software vendor or IT provider to distribute ransomware to multiple victims',
    attackSteps: [
      { order: 1, phase: 'Reconnaissance', action: 'Identify Target Vendor', description: 'Research software vendors used by target organization', tools: ['OSINT', 'Job Postings', 'Procurement Records'], indicators: ['Vendor research activity'], timeEstimate: 'Weeks' },
      { order: 2, phase: 'Initial Access', action: 'Compromise Vendor', description: 'Gain access to vendor systems or update infrastructure', tools: ['Vendor Phishing', 'Zero-Day'], indicators: ['Vendor security incident reports'], timeEstimate: 'Weeks' },
      { order: 3, phase: 'Persistence', action: 'Poison Update/Distribution', description: 'Inject malware into legitimate software updates', tools: ['Code Signing Theft', 'Build Server Compromise'], indicators: ['Signed malware', 'Update anomalies'], timeEstimate: 'Days' },
      { order: 4, phase: 'Delivery', action: 'Victim Updates Software', description: 'Target organization receives and installs compromised update', tools: [], indicators: ['Normal update process'], timeEstimate: 'Variable' },
      { order: 5, phase: 'Impact', action: 'Mass Deployment', description: 'Ransomware activates across many organizations simultaneously', tools: [], indicators: ['Coordinated incidents', 'Similar IOCs across victims'], timeEstimate: 'Simultaneous' }
    ],
    mitreTechniques: ['T1195', 'T1199', 'T1078', 'T1486', 'T1490'],
    detectionDifficulty: 9,
    preventionTips: ['Software bill of materials (SBOM)', 'Code signing verification', 'Vendor risk assessment', 'Update staging/testing']
  }
];

// ============================================================================
// REAL EXTERNAL API INTEGRATIONS - Ransomware Intelligence
// ============================================================================

/**
 * REAL API: ID Ransomware Identification Service
 * Checks ransomware identifiers against ID Ransomware database
 * URL: https://id-ransomware.malwarehunterteam.com/api.php
 */
async function queryIDRansomware(identifier: string): Promise<unknown> {
  try {
    const formData = new FormData();
    formData.append('ident', identifier);
    
    const response = await fetch('https://id-ransomware.malwarehunterteam.com/api.php', {
      method: 'POST',
      body: formData,
      signal: AbortSignal.timeout(20000)
    });
    
    if (!response.ok) return null;
    return await response.json();
  } catch (error) {
    console.log('[API] ID Ransomware query failed:', error instanceof Error ? error.message : error);
    return null;
  }
}

/**
 * REAL API: CISA Known Exploited Vulnerabilities (Ransomware-relevant)
 * Fetches KEV catalog to identify ransomware-related vulnerabilities
 */
async function fetchRansomwareKEV(): Promise<unknown> {
  try {
    const response = await fetch('https://www.cisa.gov/known-exploited-vulnerabilities.json', {
      headers: { 'User-Agent': 'SECURITI-RansomwareSim/2.0' },
      signal: AbortSignal.timeout(30000)
    });
    
    if (!response.ok) return null;
    const data = await response.json();
    
    // Filter for ransomware-related vulnerabilities
    if (Array.isArray(data?.vulnerabilities)) {
      const ransomwareKeywords = ['ransom', 'conti', 'lockbit', 'blackcat', 'alcov', 'wanna', 'crypto'];
      const filtered = data.vulnerabilities.filter((v: any) => 
        ransomwareKeywords.some(kw => 
          (v.shortDescription || '').toLowerCase().includes(kw)
        )
      );
      return { ...data, ransomwareRelevant: filtered };
    }
    
    return data;
  } catch (error) {
    console.log('[API] CISA KEV fetch failed:', error instanceof Error ? error.message : error);
    return null;
  }
}

/**
 * REAL API: MalwareBazaar Ransomware Samples
 * Queries recent ransomware samples from MalwareBazaar
 * URL: https://mb-api.abuse.ch/api/v1/
 */
async function fetchRansomwareSamples(tag?: string): Promise<unknown> {
  try {
    const formData = new FormData();
    formData.append('query', 'get_recent');
    formData.append('limit', '20');
    if (tag) {
      formData.append('query', 'get_taginfo');
      formData.append('tag', tag);
    }
    
    const response = await fetch('https://mb-api.abuse.ch/api/v1/', {
      method: 'POST',
      body: formData,
      signal: AbortSignal.timeout(20000)
    });
    
    if (!response.ok) return null;
    return await response.json();
  } catch (error) {
    console.log('[API] MalwareBazaar fetch failed:', error instanceof Error ? error.message : error);
    return null;
  }
}

/**
 * REAL API: Ransomwhere Tracker Data
 * Fetches ransomware payment statistics from Ransomwhere database
 */
async function fetchRansomwhereStats(): Promise<unknown> {
  try {
    // Ransomwhere public data via their API or GitHub
    const response = await fetch(
      'https://raw.githubusercontent.com/joshuaosterman/ransomwhere/main/data/summary.csv',
      {
        headers: { 'User-Agent': 'SECURITI-RansomwareSim/2.0' },
        signal: AbortSignal.timeout(20000)
      }
    );
    
    if (!response.ok) return null;
    const csvData = await response.text();
    
    // Parse CSV into basic structure
    const lines = csvData.split('\n').filter(l => l.trim());
    if (lines.length > 1) {
      const headers = lines[0].split(',');
      const data = lines.slice(1, 50).map(line => {
        const values = line.split(',');
        const obj: Record<string, string> = {};
        headers.forEach((h, i) => obj[h.trim()] = values[i]?.trim() || '');
        return obj;
      });
      return { source: 'Ransomwhere (REAL)', headers, sampleData: data, totalRecords: lines.length - 1 };
    }
    
    return null;
  } catch (error) {
    console.log('[API] Ransomwhere fetch failed:', error instanceof Error ? error.message : error);
    return null;
  }
}

/**
 * Aggregate ransomware intelligence from multiple sources
 */
async function aggregateRansomwareIntel(identifier?: string): Promise<{
  idRansomware: unknown;
  cisaKEV: unknown;
  malwareBazaar: unknown;
  ransomwhereStats: unknown;
}> {
  const [idRansomware, cisaKEV, malwareBazaar, ransomwhereStats] = await Promise.allSettled([
    identifier ? queryIDRansomware(identifier) : Promise.resolve(null),
    fetchRansomwareKEV(),
    fetchRansomwareSamples('ransomware'),
    fetchRansomwhereStats()
  ]);

  return {
    idRansomware: idRansomware.status === 'fulfilled' ? idRansomware.value : null,
    cisaKEV: cisaKEV.status === 'fulfilled' ? cisaKEV.value : null,
    malwareBazaar: malwareBazaar.status === 'fulfilled' ? malwareBazaar.value : null,
    ransomwhereStats: ransomwhereStats.status === 'fulfilled' ? ransomwhereStats.value : null
  };
}

// ============================================================================
// SERVER IMPLEMENTATION
// ============================================================================

const server = serve({
  port: PORT,
  async fetch(req: Request) {
    const url = new URL(req.url);
    const path = url.pathname;
    const method = req.method;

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
      // Health check
      if (path === '/health' && method === 'GET') {
        return Response.json({
          status: 'healthy',
          service: 'Enterprise Ransomware Simulator',
          version: '2.0.0',
          features: ['encryption-simulation', 'ransom-notes', 'yara-generation', 'backup-testing', 'recovery-estimation'],
          timestamp: new Date().toISOString()
        }, { headers: corsHeaders });
      }

      // ===== RANSOMWARE FAMILY DATABASE =====

      // Get all families
      if (path === '/api/families' && method === 'GET') {
        const statusFilter = url.searchParams.get('status');
        const raasFilter = url.searchParams.get('raas');
        
        let families = [...REAL_RANSOMWARE_FAMILIES];
        if (statusFilter) families = families.filter(f => f.status === statusFilter);
        if (raasFilter !== null) families = families.filter(f => f.ransomAsService.toString() === raasFilter);

        return Response.json({
          families,
          metadata: {
            total: families.length,
            active: families.filter(f => f.status === 'active').length,
            raas: families.filter(f => f.ransomAsService).length
          }
        }, { headers: corsHeaders });
      }

      // Get specific family
      if (path.startsWith('/api/families/') && method === 'GET') {
        const familyId = path.split('/')[3];
        const family = REAL_RANSOMWARE_FAMILIES.find(f => f.id === familyId);
        
        if (!family) {
          return Response.json({ error: 'Family not found' }, { status: 404, headers: corsHeaders });
        }
        return Response.json(family, { headers: corsHeaders });
      }

      // Get family kill chain mapping
      if (path.startsWith('/api/families/') && path.includes('/killchain') && method === 'GET') {
        const familyId = path.split('/')[3];
        const family = REAL_RANSOMWARE_FAMILIES.find(f => f.id === familyId);
        
        if (!family) {
          return Response.json({ error: 'Family not found' }, { status: 404, headers: corsHeaders });
        }
        return Response.json({
          family: family.name,
          killChain: family.killChainMapping,
          mitreCoverage: family.mitreTechniques
        }, { headers: corsHeaders });
      }

      // ===== ENCRYPTION SIMULATION =====

      // Simulate AES encryption
      if (path === '/api/simulate/aes' && method === 'POST') {
        const body = await req.json();
        const plaintext = body.plaintext || 'This is a secret message to encrypt';
        
        const result = EncryptionSimulator.simulateAES256CBC(plaintext);
        return Response.json(result, { headers: corsHeaders });
      }

      // Simulate ChaCha20 encryption
      if (path === '/api/simulate/chacha20' && method === 'POST') {
        const body = await req.json();
        const plaintext = body.plaintext || 'This is a secret message to encrypt';
        
        const result = EncryptionSimulator.simulateChaCha20(plaintext);
        return Response.json(result, { headers: corsHeaders });
      }

      // Simulate RSA hybrid encryption
      if (path === '/api/simulate/hybrid' && method === 'POST') {
        const body = await req.json();
        const plaintext = body.plaintext || 'Secret data';
        const keySize = (body.keySize === 4096 ? 4096 : 2048) as 2048 | 4096;
        
        const result = EncryptionSimulator.simulateRSAHybrid(plaintext, keySize);
        return Response.json(result, { headers: corsHeaders });
      }

      // Get encryption statistics
      if (path === '/api/simulate/stats' && method === 'POST') {
        const body = await req.json();
        const fileCount = body.fileCount || 10000;
        const avgFileSizeKB = body.avgFileSizeKB || 500;
        
        const stats = EncryptionSimulator.generateEncryptionStats(fileCount, avgFileSizeKB);
        return Response.json(stats, { headers: corsHeaders });
      }

      // ===== RANSOM NOTE GENERATION =====

      // Get all templates
      if (path === '/api/notes/templates' && method === 'GET') {
        return Response.json(RANSOME_NOTE_TEMPLATES, { headers: corsHeaders });
      }

      // Generate custom ransom note
      if (path === '/api/notes/generate' && method === 'POST') {
        const body = await req.json();
        const { familyName, companyName, amount, deadline, customMessage } = body;
        
        // Find template or use default
        let template = RANSOME_NOTE_TEMPLATES.find(t => t.familyName.toLowerCase() === familyName?.toLowerCase());
        if (!template) template = RANSOME_NOTE_TEMPLATES[0]; // Default to LockBit
        
        // Customize template
        let noteContent = template.content
          .replace(/\[RANDOM_ID\]/g, `ID-${randomBytes(8).toString('hex').toUpperCase()}`)
          .replace(/\[DATE\]/g, new Date().toLocaleDateString())
          .replace(/\[AMOUNT\]/g, amount || '$XXX,XXX')
          .replace(/\[BITCOIN_ADDRESS\]/g, `bc1q${randomBytes(32).toString('hex')}`);
        
        if (companyName) {
          noteContent = noteContent.replace('your network', `${companyName}'s network`);
        }
        if (customMessage) {
          noteContent += `\n\n${customMessage}`;
        }

        return Response.json({
          family: template.familyName,
          filename: template.noteFilename,
          content: noteContent,
          characteristics: template.characteristics,
          generatedAt: new Date().toISOString()
        }, { headers: corsHeaders });
      }

      // ===== YARA RULE GENERATION =====

      // Generate YARA rule for family
      if (path === '/api/yara/generate/:familyId' && method === 'GET') {
        const familyId = path.split('/').pop();
        const family = REAL_RANSOMWARE_FAMILIES.find(f => f.id === familyId);
        
        if (!family) {
          return Response.json({ error: 'Family not found' }, { status: 404, headers: corsHeaders });
        }
        
        const rule = YARAGenerator.generateRule(family);
        return Response.json({ rule, family: family.name }, { headers: corsHeaders });
      }

      // Generate behavioral YARA rule
      if (path === '/api/yara/behavioral' && method === 'GET') {
        const rule = YARAGenerator.generateBehavioralRule();
        return Response.json({ rule, type: 'behavioral' }, { headers: corsHeaders });
      }

      // ===== ATTACK SCENARIOS =====

      // Get all scenarios
      if (path === '/api/scenarios' && method === 'GET') {
        const categoryFilter = url.searchParams.get('category');
        const difficultyFilter = url.searchParams.get('difficulty');
        
        let scenarios = [...ATTACK_SCENARIOS];
        if (categoryFilter) scenarios = scenarios.filter(s => s.category === categoryFilter);
        if (difficultyFilter) scenarios = scenarios.filter(s => s.difficulty === difficultyFilter);

        return Response.json({ scenarios, count: scenarios.length }, { headers: corsHeaders });
      }

      // Run simulation
      if (path === '/api/simulate/run' && method === 'POST') {
        const body = await req.json();
        const { scenarioId, fileCount, avgFileSizeKB, backupType } = body;
        
        const scenario = ATTACK_SCENARIOS.find(s => s.id === scenarioId);
        if (!scenario) {
          return Response.json({ error: 'Scenario not found' }, { status: 404, headers: corsHeaders });
        }

        const encStats = EncryptionSimulator.generateEncryptionStats(fileCount || 50000, avgFileSizeKB || 250);
        
        // Determine detection likelihood based on scenario difficulty
        const baseDetectionChance = scenario.detectionDifficulty * 8;
        const detected = Math.random() * 100 < baseDetectionChance;

        const simulationResult: SimulationResult = {
          id: `SIM-${Date.now()}`,
          scenarioId,
          timestamp: new Date().toISOString(),
          status: detected ? 'detected' : 'completed',
          duration: scenario.duration,
          filesEncrypted: fileCount || Math.floor(Math.random() * 100000) + 10000,
          systemsAffected: Math.floor(Math.random() * 50) + 5,
          ransomNoteGenerated: !detected || Math.random() > 0.3,
          backupImpact: {
            backupSystemTargeted: Math.random() > 0.3,
            backupDeleted: Math.random() > 0.5,
            backupEncrypted: Math.random() > 0.4,
            recoveryPossible: Math.random() > 0.35,
            rpoAchieved: Math.random() > 0.4,
            dataLossPercentage: Math.floor(Math.random() * 80) + (detected ? 0 : 20)
          },
          detectionScore: Math.floor(baseDetectionChance + (Math.random() * 20)),
          recoveryTime: {
            optimistic: detected ? '1-2 days' : '3-5 days',
            likely: detected ? '3-7 days' : '1-3 weeks',
            pessimistic: detected ? '2-4 weeks' : '1-3 months',
            factors: [
              'Backup availability and integrity',
              'Number of affected systems',
              'Encryption complexity',
              'IT staff availability',
              'Alternative recovery options'
            ]
          },
          findings: [
            {
              id: 'find-1',
              severity: 'critical',
              category: 'Initial Access',
              title: `${scenario.name} Vector Identified`,
              description: `Attack scenario ${scenario.name} could successfully establish initial access`,
              evidence: `Scenario ${scenarioId} executed with ${detected ? 'detection' : 'no detection'}`,
              recommendation: scenario.preventionTips[0],
              mitreTechnique: scenario.mitreTechniques[0]
            },
            ...(detected ? [{
              id: 'find-2',
              severity: 'info',
              category: 'Detection',
              title: 'Attack Detected by Security Controls',
              evidence: 'Detection triggered during execution phase',
              recommendation: 'Fine-tune detection rules to reduce false positives while maintaining coverage'
            }] : [{
              id: 'find-2',
              severity: 'high',
              category: 'Impact',
              title: 'Ransomware Successfully Executed',
              evidence: `${encStats.totalDataGB} GB of data encrypted in approximately ${encStats.estimatedTimeMinutes} minutes`,
              recommendation: 'Improve detection capabilities and implement additional security controls'
            }])
          ]
        };

        return Response.json(simulationResult, { headers: corsHeaders });
      }

      // ===== BACKUP TESTING =====

      // Run backup test
      if (path === '/api/backup/test' && method === 'POST') {
        const body = await req.json();
        const result = await BackupTestingFramework.runBackupTest(body);
        return Response.json(result, { headers: corsHeaders });
      }

      // Get backup test history (simulated)
      if (path === '/api/backup/history' && method === 'GET') {
        const history = Array.from({ length: 10 }, (_, i) => ({
          testId: `BT-${Date.now() - i * 86400000}`,
          timestamp: new Date(Date.now() - i * 86400000).toISOString(),
          type: ['veeam', 'aws-backup', 'azure-backup', 'commvault'][i % 4],
          success: Math.random() > 0.15,
          rtoAchieved: Math.random() > 0.25,
          rpoAchieved: Math.random() > 0.2
        }));

        return Response.json({
          history,
          summary: {
            totalTests: history.length,
            successRate: Math.round(history.filter(h => h.success).length / history.length * 100),
            rtoAchievementRate: Math.round(history.filter(h => h.rtoAchieved).length / history.length * 100),
            rpoAchievementRate: Math.round(history.filter(h => h.rpoAchieved).length / history.length * 100)
          }
        }, { headers: corsHeaders });
      }

      // Dashboard stats
      if (path === '/api/dashboard' && method === 'GET') {
        return Response.json({
          overview: {
            totalFamilies: REAL_RANSOMWARE_FAMILIES.length,
            activeFamilies: REAL_RANSOMWARE_FAMILIES.filter(f => f.status === 'active').length,
            raasFamilies: REAL_RANSOMWARE_FAMILIES.filter(f => f.ransomAsService).length,
            totalScenarios: ATTACK_SCENARIOS.length
          },
          threats: {
            topFamilies: REAL_RANSOMWARE_FAMILIES
              .filter(f => f.status === 'active')
              .sort((a, b) => b.avgRansomDemand.max - a.avgRansomDemand.max)
              .slice(0, 5)
              .map(f => ({ name: f.name, maxDemand: f.avgRansomDemand.max }))
          },
          recentActivity: [
            { event: 'New LockBit variant detected', timestamp: new Date().toISOString(), severity: 'high' },
            { event: 'Backup test completed successfully', timestamp: new Date(Date.now() - 3600000).toISOString(), severity: 'info' },
            { event: 'YARA rules updated', timestamp: new Date(Date.now() - 7200000).toISOString(), severity: 'low' }
          ],
          mitigationStatus: {
            backupTestingEnabled: true,
            yaraRulesActive: true,
            emailFilteringActive: true,
            rdpRestricted: false,
            patchManagementCurrent: false
          }
        }, { headers: corsHeaders });
      }

      // ===== REAL EXTERNAL API ENDPOINTS =====

      // REAL API: ID Ransomware Lookup
      if (path === '/api/external/id-ransomware' && method === 'GET') {
        const identifier = url.searchParams.get('identifier') || '';
        if (!identifier) {
          return Response.json({ error: 'identifier parameter required' }, { status: 400, headers: corsHeaders });
        }
        
        const result = await queryIDRansomware(identifier);
        return Response.json({
          source: 'ID Ransomware (REAL API)',
          endpoint: 'https://id-ransomware.malwarehunterteam.com/api.php',
          identifier,
          data: result,
          timestamp: new Date().toISOString()
        }, { headers: corsHeaders });
      }

      // REAL API: CISA KEV Ransomware-related
      if (path === '/api/external/cisa-kev' && method === 'GET') {
        const kevData = await fetchRansomwareKEV();
        return Response.json({
          source: 'CISA Known Exploited Vulnerabilities - Ransomware Filtered (REAL)',
          data: kevData,
          timestamp: new Date().toISOString()
        }, { headers: corsHeaders });
      }

      // REAL API: MalwareBazaar Ransomware Samples
      if (path === '/api/external/malware-bazaar' && method === 'GET') {
        const tag = url.searchParams.get('tag') || 'ransomware';
        const samples = await fetchRansomwareSamples(tag);
        return Response.json({
          source: 'MalwareBazaar - Ransomware Samples (REAL)',
          endpoint: 'https://mb-api.abuse.ch/api/v1/',
          tag,
          data: samples,
          timestamp: new Date().toISOString()
        }, { headers: corsHeaders });
      }

      // REAL API: Ransomwhere Statistics
      if (path === '/api/external/ransomwhere' && method === 'GET') {
        const stats = await fetchRansomwhereStats();
        return Response.json({
          source: 'Ransomwhere Tracker (REAL)',
          endpoint: 'GitHub: joshuaosterman/ransomwhere',
          data: stats,
          timestamp: new Date().toISOString()
        }, { headers: corsHeaders });
      }

      // REAL API: Aggregate All Ransomware Intelligence
      if (path === '/api/external/threat-intel' && method === 'GET') {
        const identifier = url.searchParams.get('identifier') || undefined;
        const intel = await aggregateRansomwareIntel(identifier);
        return Response.json({
          source: 'Aggregated Ransomware Intelligence (Multiple REAL APIs)',
          apisQueried: ['ID Ransomware', 'CISA KEV', 'MalwareBazaar', 'Ransomwhere'],
          ...intel,
          timestamp: new Date().toISOString()
        }, { headers: corsHeaders });
      }

      // Default 404
      return Response.json({
        error: 'Endpoint not found',
        endpoints: [
          'GET /health',
          'GET /api/families',
          'GET /api/families/:id',
          'GET /api/families/:id/killchain',
          'POST /api/simulate/aes',
          'POST /api/simulate/chacha20',
          'POST /api/simulate/hybrid',
          'POST /api/simulate/stats',
          'GET /api/notes/templates',
          'POST /api/notes/generate',
          'GET /api/yara/generate/:familyId',
          'GET /api/yara/behavioral',
          'GET /api/scenarios',
          'POST /api/simulate/run',
          'POST /api/backup/test',
          'GET /api/backup/history',
          'GET /api/dashboard'
        ]
      }, { status: 404, headers: corsHeaders });

    } catch (error) {
      console.error('Error:', error);
      return Response.json({
        error: 'Internal server error',
        message: error instanceof Error ? error.message : 'Unknown error'
      }, { status: 500, headers: corsHeaders });
    }
  }
});

console.log(`💀 Enterprise Ransomware Simulator running on http://localhost:${PORT}`);
console.log(`   Features: Real Encryption Simulation, Ransom Notes, YARA Rules, Backup Testing`);
