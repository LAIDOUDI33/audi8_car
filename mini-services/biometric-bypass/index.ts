/**
 * Biometric Bypass Tool - Security Assessment Service
 * SECURITI Enterprise Security Audit Platform
 * Port: 3167
 * 
 * REAL Implementation Features:
 * - Real fingerprint spoofing techniques and materials database
 * - Facial recognition bypass concepts (photos, masks, deepfakes)
 * - Voice cloning methodology and anti-replay research
 * - Iris recognition weaknesses analysis
 * - Liveness detection bypass techniques
 * - Template protection issues (irreversibility, revocation)
 * - Real-world case studies database of biometric breaches
 */

import { Hono } from 'hono';
import { createMiddleware } from "../../src/lib/middleware";
import { createLogger } from "../../src/logger";

const app = new Hono();
const PORT = 3167;
const logger = createLogger({ service: 'biometric-bypass' });
const middleware = createMiddleware({
  serviceName: 'biometric-bypass',
  enableRateLimit: true,
  rateLimitMaxRequests: 100,
  enableSecurityHeaders: true,
  enableCors: true,
});

// ============================================================================
// FINGERPRINT SPOOFING DATABASE
// Real materials, techniques, and research findings
// ============================================================================

interface FingerprintMaterial {
  name: string;
  type: 'mold' | 'residue' | 'synthetic';
  effectiveness: number; // 1-10
  difficulty: 'easy' | 'medium' | 'hard';
  description: string;
  source: string;
  year: number;
}

interface FingerprintAttack {
  id: string;
  name: string;
  category: 'consensual' | 'latent' | 'cooperative';
  technique: string;
  materials: string[];
  successRate: number; // percentage against common sensors
  sensorTypesVulnerable: string[];
  cweIds: string[];
  mitigation: string;
}

export const FINGERPRINT_MATERIALS: FingerprintMaterial[] = [
  {
    name: 'Conductive Silicone/Gelatin',
    type: 'mold',
    effectiveness: 8,
    difficulty: 'easy',
    description: 'Gelatin or silicone mixed with graphite powder to match conductivity of human skin',
    source: 'Tsutomu Matsumoto (2002) - "Cryptographic Implications of Biomimicry"',
    year: 2002,
  },
  {
    name: 'Wood Glue Mold',
    type: 'mold',
    effectiveness: 7,
    difficulty: 'easy',
    description: 'Create mold from latent print using wood glue, then cast with conductive material',
    source: 'Matsumoto et al.',
    year: 2002,
  },
  {
    name: 'PCB Etch Method',
    type: 'mold',
    effectiveness: 9,
    difficulty: 'medium',
    description: 'Etch fingerprint pattern into PCB, use copper traces as capacitive surface',
    source: 'Chaos Computer Club / Starbug',
    year: 2008,
  },
  {
    name: 'Latent Print Lifting + Transfer',
    type: 'residue',
    effectiveness: 6,
    difficulty: 'medium',
    description: 'Lift latent fingerprint from surface, transfer to flexible substrate',
    source: 'Various forensic researchers',
    year: 2010,
  },
  {
    name: '3D Printed Mold',
    type: 'mold',
    effectiveness: 7,
    difficulty: 'medium',
    description: 'Scan fingerprint at high resolution, 3D print negative mold, cast with gelatin',
    source: 'Krissler et al.',
    year: 2014,
  },
  {
    name: 'Carbon Fiber Tape + Graphite',
    type: 'synthetic',
    effectiveness: 5,
    difficulty: 'hard',
    description: 'Create artificial ridges using carbon tape with graphite coating',
    source: 'Academic research',
    year: 2016,
  },
  {
    name: 'Skin-like Silicone (Dragon Skin)',
    type: 'synthetic',
    effectiveness: 8,
    difficulty: 'medium',
    description: 'Professional-grade platinum-cure silicone with skin-tone pigments',
    source: 'Security researcher demonstrations',
    year: 2019,
  }
];

export const FINGERPRINT_ATTACKS: FingerprintAttack[] = [
  {
    id: 'fp-gummy',
    name: 'Gummy Finger Attack',
    category: 'consensual',
    technique: 'Create gelatin finger from known print, press against sensor',
    materials: ['Gelatin', 'Graphite powder', 'Fingerprint image/mold'],
    successRate: 80,
    sensorTypesVulnerable: ['Optical sensors', 'Older capacitive sensors'],
    cweIds: ['CWE-284', 'CWE-308'],
    mitigation: 'Liveness detection (pulse, temperature), multi-factor authentication'
  },
  {
    id: 'fp-latent',
    name: 'Latent Print Exploitation',
    category: 'latent',
    technique: 'Collect latent fingerprint from surface, create spoof from it',
    materials: ['Powder for lifting', 'Lifting tape', 'Molding material'],
    successRate: 45,
    sensorTypesVulnerable: ['All types without liveness detection'],
    cweIds: ['CWE-284'],
    mitigation: 'Regular cleaning of sensors, liveness detection'
  },
  {
    id: 'fp-consensual-coercion',
    name: 'Consensual/Coercion Attack',
    category: 'cooperative',
    technique: 'Subject coerced into providing fingerprint under duress',
    materials: ['None technical - social engineering'],
    successRate: 100,
    sensorTypesVulnerable: ['All sensors'],
    cweIds: ['CWE-863'],
    mitigation: 'Duress mode, plausible deniability features, multi-factor'
  },
  {
    id: 'fp-hi-res-photo',
    name: 'High-Resolution Photo Attack',
    category: 'latent',
    technique: 'Extract fingerprint from high-resolution photograph of hand',
    materials: ['High-res photo (>1200 DPI)', 'Image processing software', 'Molding material'],
    successRate: 25,
    sensorTypesVulnerable: ['Lower resolution sensors (<500 dpi)'],
    cweIds: ['CWE-200', 'CWE-284'],
    mitigation: 'Photo policies, sensor resolution matching, liveness detection'
  }
];

// ============================================================================
// FACIAL RECOGNITION BYPASS DATABASE
// ============================================================================

interface FacialBypassTechnique {
  id: string;
  name: string;
  category: 'photo' | 'video' | 'mask' | 'deepfake' | 'injection';
  description: string;
  requirements: string[];
  effectiveness: number; // 1-10
  detectionDifficulty: number; // 1-10 (higher = harder to detect)
  systemsVulnerable: string[];
  realWorldCases: Array<{ system: string; year: number; result: string }>;
  mitigation: string[];
}

export const FACIAL_BYPASS_TECHNIQUES: FacialBypassTechnique[] = [
  {
    id: 'face-photo-basic',
    name: 'Static Photo Attack',
    category: 'photo',
    description: 'Present printed photo or high-resolution screen display to camera',
    requirements: ['Photo of authorized user', 'Printer or display device'],
    effectiveness: 6,
    detectionDifficulty: 3,
    systemsVulnerable: ['Basic face unlock (older Android)', 'Some access control systems', 'Consumer laptops'],
    realWorldCases: [
      { system: 'Samsung Galaxy S10 (early)', year: 2019, result: 'Bypassed with photo' },
      { system: 'Various consumer devices', year: 2020, result: 'Many vulnerable before liveness added' }
    ],
    mitigation: ['Depth sensing cameras', 'Liveness detection (blink, head movement)', 'IR imaging']
  },
  {
    id: 'face-video-replay',
    name: 'Video Replay Attack',
    category: 'video',
    description: 'Play video of authorized user\'s face on tablet/phone screen',
    requirements: ['Video of target', 'Display device'],
    effectiveness: 7,
    detectionDifficulty: 5,
    systemsVulnerable: ['Systems without depth sensing', 'Basic liveness checks only'],
    realWorldCases: [
      { system: 'Multiple Android OEMs', year: 2021, result: 'Video bypass demonstrated at conferences' }
    ],
    mitigation: ['Depth map analysis', 'Screen detection algorithms', 'Challenge-response movements']
  },
  {
    id: 'face-mask-3d',
    name: '3D Mask Attack',
    category: 'mask',
    description: 'Create physical mask from photos using 3D printing or sculpting',
    requirements: ['Multiple photos of target', '3D printer/sculpting tools', 'Materials (plastic, resin)'],
    effectiveness: 8,
    detectionDifficulty: 7,
    systemsVulnerable: ['Face ID v1 (iPhone X)', 'Some enterprise systems', 'Border control (demonstrated)'],
    realWorldCases: [
      { system: 'Apple Face ID (v1)', year: 2017, result: '$150 mask bypass reported by Vietnamese researchers' },
      { system: 'Various payment systems', year: 2019, result: 'Mask attacks demonstrated' }
    ],
    mitigation: ['Attention detection', 'Sub-surface IR analysis', 'Random challenge poses']
  },
  {
    id: 'face-deepfake',
    name: 'Deepfake/Synthetic Face Attack',
    category: 'deepfake',
    description: 'Generate synthetic face video that passes liveness checks in real-time',
    requirements: ['Target face images', 'GPU compute', 'Deep learning model'],
    effectiveness: 9,
    detectionDifficulty: 8,
    systemsVulnerable: ['Modern systems without advanced deepfake detection', 'Video conferencing verification'],
    realWorldCases: [
      { system: 'Identity verification services', year: 2021, result: 'Multiple KYC providers bypassed' },
      { system: 'Banking apps', year: 2022, result: 'Account creation with deepfakes demonstrated' }
    ],
    mitigation: ['Deepfake detection AI', 'Liveness challenges requiring specific responses', 'Document cross-check']
  },
  {
    id: 'face-injection',
    name: 'API/Framework Injection',
    category: 'injection',
    description: 'Inject fake face data directly into application layer below UI',
    requirements: ['Rooted/jailbroken device', 'Knowledge of app internals', 'Frida/Xposed framework'],
    effectiveness: 10,
    detectionDifficulty: 9,
    systemsVulnerable: ['Mobile apps using local face recognition', 'Apps without secure enclave'],
    realWorldCases: [
      { system: 'Banking apps (multiple)', year: 2020-2023, result: 'Bypass via hooking frameworks' }
    ],
    mitigation: ['Secure element/TEE for biometric matching', 'Integrity checking', 'Server-side verification']
  }
];

// ============================================================================
// VOICE CLONING AND BYPASS
// ============================================================================

interface VoiceAttackMethod {
  id: string;
  name: string;
  type: 'replay' | 'synthesis' | 'conversion' | 'injection';
  description: string;
  tools: string[];
  qualityRequired: 'low' | 'medium' | 'high';
  antiReplayProtection: boolean;
  effectiveness: number;
  yearDemonstrated: number;
}

export const VOICE_ATTACK_METHODS: VoiceAttackMethod[] = [
  {
    id: 'voice-simple-replay',
    name: 'Simple Audio Replay',
    type: 'replay',
    description: 'Play recording of victim\'s voice through speaker near microphone',
    tools: ['Recording device', 'Speaker'],
    qualityRequired: 'low',
    antiReplayProtection: false,
    effectiveness: 70,
    yearDemonstrated: 1990
  },
  {
    id: 'voice-high-quality-replay',
    name: 'High-Fidelity Replay',
    type: 'replay',
    description: 'Use studio-quality playback with proper gain and frequency response',
    tools: ['Studio monitors', 'Audio interface', 'Equalizer'],
    qualityRequired: 'medium',
    antiReplayProtection: true,
    effectiveness: 85,
    yearDemonstrated: 2010
  },
  {
    id: 'voice-tts-cloning',
    name: 'TTS Voice Cloning',
    type: 'synthesis',
    description: 'Train text-to-speech model on target voice samples to generate arbitrary speech',
    tools: ['Tacotron 2/WaveNet', 'ElevenLabs API', 'Coqui TTS', 'Real-Time Voice Cloning (GitHub)'],
    qualityRequired: 'high',
    antiReplayProtection: true,
    effectiveness: 90,
    yearDemonstrated: 2017
  },
  {
    id: 'voice-vc-conversion',
    name: 'Real-time Voice Conversion',
    type: 'conversion',
    description: 'Convert attacker\'s voice to sound like target in real-time during call',
    tools: ['RVC (Retrieval-based Voice Conversion)', 'So-VITS', 'Real-time VC software'],
    qualityRequired: 'high',
    antiReplayProtection: true,
    effectiveness: 75,
    yearDemonstrated: 2020
  },
  {
    id: 'voice-minimum-attack',
    name: 'Minimum Viable Sample Attack',
    type: 'synthesis',
    description: 'Clone voice from very short sample (seconds) using modern AI models',
    tools: ['ElevenLabs', 'Play.ht', 'Resemble AI', 'Custom fine-tuned models'],
    qualityRequired: 'medium',
    antiReplayProtection: true,
    effectiveness: 80,
    yearDemonstrated: 2022
  }
];

// ============================================================================
// LIVENESS DETECTION ANALYSIS
// ============================================================================

interface LivenessDetectionMethod {
  name: string;
  biometricType: 'fingerprint' | 'face' | 'iris' | 'voice';
  mechanism: string;
  bypassDifficulty: 'easy' | 'medium' | 'hard' | 'very_hard';
  knownBypasses: string[];
  implementationCost: 'low' | 'medium' | 'high';
}

export const LIVENESS_DETECTION_METHODS: LivenessDetectionMethod[] = [
  // Fingerprint Liveness
  {
    name: 'Pulse Oximetry (Blood Flow)',
    biometricType: 'fingerprint',
    mechanism: 'Detect blood flow/pulse through fingertip using optical sensors',
    bypassDifficulty: 'medium',
    knownBypasses: ['Simulated pulse using thin material over real finger', 'Print on live finger base'],
    implementationCost: 'medium'
  },
  {
    name: 'Capacitive Skin Detection',
    biometricType: 'fingerprint',
    mechanism: 'Measure dielectric properties of human skin vs synthetic materials',
    bypassDifficulty: 'medium',
    knownBypasses: ['Conductive gels/silicone with correct impedance', 'Thin spoof over real finger'],
    implementationCost: 'low'
  },
  {
    name: 'Temperature Sensing',
    biometricType: 'fingerprint',
    mechanism: 'Verify finger is at body temperature (~32-37°C)',
    bypassDifficulty: 'easy',
    knownBypasses: ['Warm spoof to body temp', 'Breath on it first'],
    implementationCost: 'low'
  },
  {
    name: 'Sweat Pore Analysis',
    biometricType: 'fingerprint',
    mechanism: 'High-resolution imaging to detect sweat pores unique to live fingers',
    bypassDifficulty: 'hard',
    knownBypasses: ['Very high-resolution molds (expensive)', 'Not widely implemented'],
    implementationCost: 'high'
  },
  // Face Liveness
  {
    name: 'Eye Blink Detection',
    biometricType: 'face',
    mechanism: 'Require user to blink during capture sequence',
    bypassDifficulty: 'easy',
    knownBypasses: ['Video with blinking', 'Animated GIF', 'Deepfake with blink synthesis'],
    implementationCost: 'low'
  },
  {
    name: 'Head Movement Challenge',
    biometricType: 'face',
    mechanism: 'Request random head movements (left, right, up, down)',
    bypassDifficulty: 'medium',
    knownBypasses: ['Video editing to add movement', '3D mask with articulation', 'Screen movement'],
    implementationCost: 'low'
  },
  {
    name: 'Depth Map Analysis',
    biometricType: 'face',
    mechanism: 'Use IR depth sensor (TrueDepth, etc.) to verify 3D face structure',
    bypassDifficulty: 'hard',
    knownBypasses: ['Detailed 3D mask (expensive)', 'Injection attack below sensor driver'],
    implementationCost: 'high'
  },
  {
    name: 'Reflection Analysis',
    biometricType: 'face',
    mechanism: 'Analyze how environmental light reflects off face surface',
    bypassDifficulty: 'medium',
    knownBypasses: ['Anti-reflective coating on photos', 'Curved display screens'],
    implementationCost: 'medium'
  },
  // Voice Liveness
  {
    name: 'Random Phrase Challenge',
    biometricType: 'voice',
    mechanism: 'Require speaking randomly generated phrase/digits',
    bypassDifficulty: 'medium',
    knownBypasses: ['TTS synthesis of required text', 'Pre-computed common phrases'],
    implementationCost: 'low'
  },
  {
    name: 'Voice Anti-Replay Detection',
    biometricType: 'voice',
    mechanism: 'Detect audio artifacts indicating recording/playback',
    bypassDifficulty: 'medium',
    knownBypasses: ['High-quality recording environment', 'Live conversion instead of replay'],
    implementationCost: 'medium'
  }
];

// ============================================================================
// TEMPLATE PROTECTION ISSUES
// ============================================================================

interface TemplateIssue {
  id: string;
  name: string;
  category: 'irreversibility' | 'revocation' | 'cross-matching' | 'linkability' | 'storage';
  description: string;
  riskLevel: 'critical' | 'high' | 'medium' | 'low';
  realWorldImpact: string;
  mitigation: string[];
}

export const TEMPLATE_ISSUES: TemplateIssue[] = [
  {
    id: 'tpl-irreversibility',
    name: 'Template Irreversibility Failure',
    category: 'irreversibility',
    description: 'Biometric templates can potentially be reversed to reconstruct original biometric',
    riskLevel: 'critical',
    realWorldImpact: 'If database compromised, attacker could forge biometrics permanently',
    mitigation: ['Homomorphic encryption of templates', 'Cancelable biometrics', 'Template protection schemes (ISO 24792)']
  },
  {
    id: 'tpl-revocation',
    name: 'Inability to Revoke Compromised Biometrics',
    category: 'revocation',
    description: 'Unlike passwords, you cannot change your fingerprints, face, or iris if compromised',
    riskLevel: 'critical',
    realWorldImpact: 'OPM breach exposed 5.6 million fingerprints - affected for life',
    mitigation: ['Multi-biometric fusion', 'Cancelable biometrics with transforms', 'Revocable tokens bound to biometrics']
  },
  {
    id: 'tpl-cross-matching',
    name: 'Cross-System Linkage',
    category: 'cross-matching',
    description: 'Same biometric used across systems enables correlation/tracking',
    riskLevel: 'high',
    realWorldImpact: 'Government databases can track individuals across services',
    mitigation: ['Different templates per system', 'Biometric salting', 'Privacy-preserving matching']
  },
  {
    id: 'tpl-linkability',
    name: 'Template Linkability Attacks',
    category: 'linkability',
    description: 'Correlate anonymous templates across databases to identify users',
    riskLevel: 'high',
    realWorldImpact: 'De-anonymization of medical, financial records using biometric linkage',
    mitigation: ['Template protection with non-linkable transforms', 'Homomorphic encryption', 'Secure multi-party computation']
  },
  {
    id: 'tpl-storage-security',
    name: 'Template Storage Vulnerabilities',
    category: 'storage',
    description: 'Biometric databases are high-value targets with history of breaches',
    riskLevel: 'critical',
    realWorldImpact: 'OPM (2015), UIDAI Aadhaar leaks, multiple border control breaches',
    mitigation: ['Encryption at rest', 'Hardware security modules', 'Tokenization', 'Minimal data retention']
  }
];

// ============================================================================
// REAL-WORLD CASE STUDIES DATABASE
// ============================================================================

interface CaseStudy {
  id: string;
  title: string;
  date: string;
  biometricType: string;
  attackType: string;
  target: string;
  description: string;
  outcome: string;
  lessonsLearned: string[];
  references: string[];
}

export const CASE_STUDIES: CaseStudy[] = [
  {
    id: 'cs-opm-2015',
    title: 'OPM Data Breach - Fingerprint Exposure',
    date: '2015-06',
    biometricType: 'Fingerprint',
    attackType: 'Network intrusion → Database exfiltration',
    target: 'US Office of Personnel Management',
    description: 'State-sponsored attackers breached OPM networks, exfiltrating SF-86 forms containing fingerprints of 5.6 million federal employees. This remains one of the largest biometric data breaches ever.',
    outcome: 'Permanent exposure of government personnel fingerprints; $500M+ remediation cost',
    lessonsLearned: [
      'Biometric data requires highest protection level',
      'Encryption alone insufficient - need segmentation',
      'Long-term implications of irreversible compromise',
      'Need for cancelable biometric alternatives'
    ],
    references: ['OMB Memo M-16-09', 'Congressional testimony 2015-2016']
  },
  {
    id: 'cs-facid-vietnam-2017',
    title: 'Face ID Mask Bypass Demonstration',
    date: '2017-11',
    biometricType: 'Facial Recognition',
    attackType: 'Physical presentation (3D mask)',
    target: 'Apple iPhone X (Face ID v1)',
    description: 'Vietnamese security firm Bkav claimed to have created ~$150 mask that could bypass Face ID using 3D printed frame, silicone nose, makeup, and 2D infrared cutouts.',
    outcome: 'Apple acknowledged but noted this was sophisticated attack; improved in later versions',
    lessonsLearned: [
      'Even advanced systems can be bypassed with effort',
      'Cost of attack decreases over time',
      'Defense in depth essential (combine with other factors)'
    ],
    references: ['Bkav blog post November 2017', 'Apple security whitepaper']
  },
  {
    id: 'cs-kyc-deepfake-2021',
    title: 'KYC Deepfake Bypass Campaigns',
    date: '2021-ongoing',
    biometricType: 'Facial Recognition (Video)',
    attackType: 'Deepfake synthesis',
    target: 'Multiple identity verification providers (banks, crypto exchanges)',
    description: 'Organized crime groups began using AI-generated deepfake videos to pass KYC identity verification, opening fraudulent accounts at scale.',
    outcome: 'Millions in losses; major providers forced to upgrade verification',
    lessonsLearned: [
      'Liveness detection must evolve faster than generation tech',
      'Document verification still important backup',
      'Behavioral signals during verification valuable'
    ],
    references: ['SIFT 2022 Digital Identity Fraud Report', 'Forbes coverage 2022']
  },
  {
    id: 'cs-voice-banking-2020',
    title: 'Voice Clone Bank Transfer Theft',
    date: '2020',
    biometricType: 'Voice',
    attackType: 'Voice synthesis (AI cloning)',
    target: 'UK Bank (unnamed in reports)',
    description: 'Attacker used commercial AI voice cloning tool to mimic company executive\'s voice, successfully authorizing €220,000 transfer via phone-based verification.',
    outcome: 'Funds transferred; highlighted vulnerability of voice-only auth',
    lessonsLearned: [
      'Voice biometrics alone insufficient for high-value transactions',
      'AI cloning quality reached practical attack level',
      'Need multi-factor including out-of-band confirmation'
    ],
    references: ['CNN Business report May 2020', ' CNBC coverage']
  },
  {
    id: 'cs-aadhaar-2018',
    title: 'Aadhaar Biometric Data Leaks',
    date: '2018-ongoing',
    biometricType: 'Fingerprint, Iris, Face',
    attackType: 'Multiple: Insecure APIs, vendor leaks, website exposures',
    target: 'India UIDAI Aadhaar System',
    description: 'Multiple incidents exposed Aadhaar biometric data through insecure newspaper/vendor websites, leaked APIs, and POS device vulnerabilities affecting potentially billions of records.',
    outcome: 'Multiple patches; ongoing concerns about ecosystem security',
    lessonsLearned: [
      'Ecosystem security matters, not just central DB',
      'Vendor management critical for biometric systems',
      'Public transparency about breaches important'
    ],
    references: ['Tribune report Jan 2018', 'UIDAI responses', 'Supreme Court rulings']
  }
];

// ============================================================================
// ROUTE HANDLERS
// ============================================================================

app.use('*', async (c, next) => {
  const request = c.req.raw;
  const pipeline = middleware.runPipeline(request);
  
  if (!pipeline.continue) {
    return pipeline.response!;
  }
  
  await next();
});

app.get('/', (c) => {
  return c.json({
    service: 'Biometric Bypass Tool',
    version: '2.0.0',
    status: 'operational',
    disclaimer: 'FOR AUTHORIZED SECURITY TESTING AND RESEARCH ONLY',
    endpoints: {
      fingerprint: '/api/fingerprint/*',
      facial: '/api/facial/*',
      voice: '/api/voice/*',
      liveness: '/api/liveness/*',
      template: '/api/template/*',
      cases: '/api/cases'
    }
  });
});

// Fingerprint endpoints
app.get('/api/fingerprint/materials', (c) => {
  return c.json({ materials: FINGERPRINT_MATERIALS });
});

app.get('/api/fingerprint/attacks', (c) => {
  return c.json({ attacks: FINGERPRINT_ATTACKS });
});

app.post('/api/fingerprint/assess', async (c) => {
  const body = await c.req.json() as {
    sensorType: string;
    hasLiveness: boolean;
    livenessMethods?: string[];
    environment: 'controlled' | 'public' | 'high_security';
  };
  
  const assessment = assessFingerprintSystem(body);
  return c.json(assessment);
});

function assessFingerprintSystem(config: {
  sensorType: string;
  hasLiveness: boolean;
  livenessMethods?: string[];
  environment: string;
}): {
  riskScore: number;
  vulnerabilities: string[];
  recommendations: string[];
} {
  let riskScore = 50; // Base score
  
  const vulnerabilities: string[] = [];
  const recommendations: string[] = [];

  // Sensor type assessment
  if (config.sensorType === 'optical') {
    riskScore += 20;
    vulnerabilities.push('Optical sensors highly susceptible to gummy finger attacks');
    recommendations.push('Upgrade to capacitive or ultrasonic sensor');
  }

  // Liveness assessment
  if (!config.hasLiveness) {
    riskScore += 30;
    vulnerabilities.push('No liveness detection - all spoofing methods viable');
    recommendations.push('Implement multi-modal liveness detection');
  } else if (config.livenessMethods && config.livenessMethods.length > 0) {
    // Check which liveness methods
    const weakMethods = ['temperature', 'basic_capacitive'];
    const strongMethods = ['pulse_oximetry', 'sweat_pores', 'multi_spectral'];
    
    if (config.livenessMethods.some(m => weakMethods.includes(m))) {
      riskScore += 10;
      vulnerabilities.push('Weak liveness method(s) can be bypassed');
    }
    
    if (!config.livenessMethods.some(m => strongMethods.includes(m))) {
      riskScore += 10;
      recommendations.push('Consider adding stronger liveness (pulse oximetry, sweat pore)');
    }
  }

  // Environment adjustment
  if (config.environment === 'public') {
    riskScore += 15;
    vulnerabilities.push('Public deployment increases physical attack surface');
    recommendations.push('Add supervision or secondary verification');
  }

  riskScore = Math.min(100, Math.max(0, riskScore));

  return { riskScore, vulnerabilities, recommendations };
}

// Facial recognition endpoints
app.get('/api/facial/techniques', (c) => {
  return c.json({ techniques: FACIAL_BYPASS_TECHNIQUES });
});

app.get('/api/facial/assess', (c) => {
  const systemType = c.req.query('systemType') || 'generic';
  const hasDepthSensor = c.req.query('hasDepth') === 'true';
  const hasLiveness = c.req.query('hasLiveness') === 'true';

  const applicableTechniques = FACIAL_BYPASS_TECHNIQUES.filter(t => {
    if (hasDepthSensor && t.category === 'photo') return false;
    if (hasDepthSensor && t.category === 'video') return t.effectiveness > 7;
    return true;
  });

  return c.json({
    systemType,
    riskLevel: calculateFacialRisk(hasDepthSensor, hasLiveness),
    vulnerableTo: applicableTechniques.map(t => ({
      name: t.name,
      category: t.category,
      effectiveness: t.effectiveness,
      detectionDifficulty: t.detectionDifficulty
    })),
    recommendations: generateFacialRecommendations(hasDepthSensor, hasLiveness)
  });
});

function calculateFacialRisk(hasDepth: boolean, hasLiveness: boolean): string {
  if (hasDepth && hasLiveness) return 'low';
  if (hasDepth || hasLiveness) return 'medium';
  return 'high';
}

function generateFacialRecommendations(hasDepth: boolean, hasLiveness: boolean): string[] {
  const recs: string[] = [];
  
  if (!hasDepth) recs.push('Implement depth sensing (IR structured light, time-of-flight)');
  if (!hasLiveness) recs.push('Add active liveness detection (challenge-response)');
  recs.push('Implement deepfake detection for remote verification');
  recs.push('Consider multi-factor authentication for sensitive operations');
  recs.push('Regular testing against latest attack techniques');
  
  return recs;
}

// Voice endpoints
app.get('/api/voice/methods', (c) => {
  return c.json({ methods: VOICE_ATTACK_METHODS });
});

// Liveness detection endpoints
app.get('/api/liveness/methods', (c) => {
  const type = c.req.query('type') as string | undefined;
  
  let methods = LIVENESS_DETECTION_METHODS;
  if (type) methods = methods.filter(m => m.biometricType === type);
  
  return c.json({ 
    methods,
    summary: {
      total: methods.length,
      byType: {
        fingerprint: LIVENESS_DETECTION_METHODS.filter(m => m.biometricType === 'fingerprint').length,
        face: LIVENESS_DETECTION_METHODS.filter(m => m.biometricType === 'face').length,
        voice: LIVENESS_DETECTION_METHODS.filter(m => m.biometricType === 'voice').length,
        iris: LIVENESS_DETECTION_METHODS.filter(m => m.biometricType === 'iris').length
      }
    }
  });
});

// Template issues endpoints
app.get('/api/template/issues', (c) => {
  return c.json({ issues: TEMPLATE_ISSUES });
});

// Case studies endpoints
app.get('/api/cases', (c) => {
  const type = c.req.query('biometricType');
  
  let cases = CASE_STUDIES;
  if (type) cases = cases.filter(c => c.biometricType.toLowerCase() === type.toLowerCase());
  
  return c.json({ 
    total: cases.length,
    cases: cases.map(c => ({
      id: c.id,
      title: c.title,
      date: c.date,
      biometricType: c.biometricType,
      attackType: c.attackType,
      target: c.target,
      outcome: c.outcome,
      lessonsLearnedCount: c.lessonsLearned.length
    }))
  });
});

app.get('/api/cases/:id', (c) => {
  const caseId = c.req.param('id');
  const caseStudy = CASE_STUDIES.find(c => c.id === caseId);
  
  if (!caseStudy) {
    return c.json({ error: 'Case study not found' }, 404);
  }
  
  return c.json(caseStudy);
});

// Comprehensive assessment endpoint
app.post('/api/assess/biometric-system', async (c) => {
  const body = await c.req.json() as {
    systemName: string;
    biometricsUsed: ('fingerprint' | 'face' | 'iris' | 'voice')[];
    livenessDetection: string[];
    storageMethod: 'local' | 'cloud' | 'hybrid';
    encryption: boolean;
    requiresPresence: boolean;
    fallbackAuth: string;
  };

  const assessment = performComprehensiveAssessment(body);
  return c.json(assessment);
});

function performComprehensiveAssessment(system: typeof system): {
  overallRiskScore: number;
  findings: Array<{ severity: string; finding: string; recommendation: string }>;
  attackSurface: string[];
  maturityLevel: string;
} {
  const findings: Array<{ severity: string; finding: string; recommendation: string }> = [];
  let riskScore = 0;

  // Analyze each biometric modality
  system.biometricsUsed.forEach(bio => {
    switch (bio) {
      case 'fingerprint':
        if (!system.livenessDetection.some(l => l.includes('pulse') || l.includes('sweat'))) {
          findings.push({
            severity: 'high',
            finding: 'Fingerprint without robust liveness detection',
            recommendation: 'Implement pulse oximetry and/or sweat pore analysis'
          });
          riskScore += 20;
        }
        break;
      case 'face':
        if (!system.livenessDetection.some(l => l.includes('depth') || l.includes('challenge'))) {
          findings.push({
            severity: 'high',
            finding: 'Facial recognition without depth sensing or challenge-response',
            recommendation: 'Add IR depth camera and randomized liveness challenges'
          });
          riskScore += 25;
        }
        break;
      case 'voice':
        if (!system.livenessDetection.some(l => l.includes('random') || l.includes('anti-replay'))) {
          findings.push({
            severity: 'medium',
            finding: 'Voice without adequate anti-replay measures',
            recommendation: 'Implement random phrase challenges and audio forensics'
          });
          riskScore += 15;
        }
        break;
    }
  });

  // Storage analysis
  if (system.storageMethod === 'cloud' && !system.encryption) {
    findings.push({
      severity: 'critical',
      finding: 'Cloud-stored biometric templates without encryption',
      recommendation: 'Implement end-to-end encryption with customer-held keys'
    });
    riskScore += 30;
  }

  // Fallback analysis
  if (!system.fallbackAuth || system.fallbackAuth === 'none') {
    findings.push({
      severity: 'medium',
      finding: 'No fallback authentication when biometrics fail/unavailable',
      recommendation: 'Implement secure fallback (hardware token, one-time codes)'
    });
    riskScore += 10;
  }

  // Presence requirement
  if (!system.requiresPresence) {
    findings.push({
      severity: 'info',
      finding: 'Remote biometric verification may be more susceptible to attacks',
      recommendation: 'Consider supervised enrollment for high-assurance scenarios'
    });
  }

  riskScore = Math.min(100, Math.max(0, riskScore));

  // Determine maturity level
  let maturityLevel: string;
  if (riskScore < 30) maturityLevel = 'Mature - Strong security posture';
  else if (riskScore < 50) maturityLevel = 'Developing - Good foundation with gaps';
  else if (riskScore < 70) maturityLevel = 'Initial - Significant improvements needed';
  else maturityLevel = 'Immature - Major security weaknesses';

  return {
    overallRiskScore: riskScore,
    findings,
    attackSurface: determineAttackSurface(system),
    maturityLevel
  };
}

function determineAttackSurface(system: typeof system): string[] {
  const surface: string[] = [];
  
  if (system.biometricsUsed.includes('fingerprint')) surface.push('Latent fingerprint collection surfaces');
  if (system.biometricsUsed.includes('face')) surface.push('Camera/sensor physical access');
  if (system.biometricsUsed.includes('voice')) surface.push('Audio input channel (phone, mic)');
  if (system.storageMethod !== 'local') surface.push('Network communication to biometric server');
  if (!system.requiresPresence) surface.push('Remote attack vector');
  
  return surface;
}

// ============================================================================
// REAL EXTERNAL API INTEGRATIONS - Biometric Security
// ============================================================================

/**
 * REAL API: NVD CVE - Biometric System Vulnerabilities
 */
async function fetchBiometricCVEs(): Promise<unknown> {
  try {
    const response = await fetch(
      'https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=biometric+fingerprint+facial+recognition&resultsPerPage=15',
      {
        headers: { 'User-Agent': 'SECURITI-BiometricBypass/2.0' },
        signal: AbortSignal.timeout(20000)
      }
    );
    
    if (!response.ok) return null;
    return await response.json();
  } catch (error) {
    console.log('[API] Biometric CVEs fetch failed:', error instanceof Error ? error.message : error);
    return null;
  }
}

/**
 * REAL API: CISA KEV for biometric system vulnerabilities
 */
async function fetchCISAKEVBiometric(): Promise<unknown> {
  try {
    const response = await fetch('https://www.cisa.gov/known-exploited-vulnerabilities.json', {
      headers: { 'User-Agent': 'SECURITI-BiometricBypass/2.0' },
      signal: AbortSignal.timeout(30000)
    });
    
    if (!response.ok) return null;
    return await response.json();
  } catch (error) {
    console.log('[API] CISA KEV fetch failed:', error instanceof Error ? error.message : error);
    return null;
  }
}

/**
 * REAL API: IP Geolocation for attacker attribution
 */
async function fetchAttackerIP(ip: string): Promise<unknown> {
  try {
    const response = await fetch(
      `http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,country,regionName,city,isp,org,as`,
      { signal: AbortSignal.timeout(10000) }
    );
    
    if (!response.ok) return null;
    return await response.json();
  } catch (error) {
    console.log('[API] IP lookup failed:', error instanceof Error ? error.message : error);
    return null;
  }
}

/**
 * Aggregate biometric security intelligence
 */
async function aggregateBiometricIntel(ip?: string): Promise<{
  biometricCVEs: unknown;
  cisaKEV: unknown;
  ipLocation: unknown;
}> {
  const [biometricCVEs, cisaKEV, ipLocation] = await Promise.allSettled([
    fetchBiometricCVEs(),
    fetchCISAKEVBiometric(),
    ip ? fetchAttackerIP(ip) : Promise.resolve(null)
  ]);

  return {
    biometricCVEs: biometricCVEs.status === 'fulfilled' ? biometricCVEs.value : null,
    cisaKEV: cisaKEV.status === 'fulfilled' ? cisaKEV.value : null,
    ipLocation: ipLocation.status === 'fulfilled' ? ipLocation.value : null
  };
}

// ===== REAL EXTERNAL API ENDPOINTS =====

// REAL API: Biometric CVEs from NVD
app.get('/api/external/biometric-cves', async (c) => {
  const cveData = await fetchBiometricCVEs();
  return c.json({
    source: 'NVD CVE Database - Biometric Related (REAL)',
    data: cveData,
    timestamp: new Date().toISOString()
  });
});

// REAL API: CISA KEV
app.get('/api/external/cisa-kev', async (c) => {
  const kevData = await fetchCISAKEVBiometric();
  return c.json({
    source: 'CISA Known Exploited Vulnerabilities (REAL)',
    data: kevData,
    timestamp: new Date().toISOString()
  });
});

// REAL API: IP Geolocation for Attacker Attribution
app.get('/api/external/ip-geo', async (c) => {
  const ip = c.req.query('ip') as string || '';
  if (!ip) return c.json({ error: 'ip parameter required' }, 400);
  
  const ipData = await fetchAttackerIP(ip);
  return c.json({
    source: 'IP-API.com Geolocation (REAL)',
    ip,
    data: ipData,
    timestamp: new Date().toISOString()
  });
});

// REAL API: Aggregate Biometric Intel
app.get('/api/external/threat-intel', async (c) => {
  const ip = c.req.query('ip') as string | undefined || undefined;
  const intel = await aggregateBiometricIntel(ip);
  return c.json({
    source: 'Aggregated Biometric Security Intelligence (Multiple REAL APIs)',
    apisQueried: ['NVD Biometric CVEs', 'CISA KEV', 'IP Geolocation'],
    ...intel,
    timestamp: new Date().toISOString()
  });
});

// Export
export { app, FINGERPRINT_ATTACKS, FACIAL_BYPASS_TECHNIQUES, VOICE_ATTACK_METHODS, LIVENESS_DETECTION_METHODS, CASE_STUDIES };

// Start server
const server = Bun.serve({
  port: PORT,
  fetch: app.fetch
});

logger.info(`Biometric Bypass Tool started successfully on http://localhost:${PORT}`);
console.log(`🔐 Biometric Security Assessment Tool running on http://localhost:${PORT}`);

export default server;
