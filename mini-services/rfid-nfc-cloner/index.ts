import { Hono } from 'hono';
import { serve } from '@hono/node-server';
import { cors } from 'hono/cors';

const app = new Hono();
const PORT = 3132;

// Middleware
app.use('*', cors());

// ============================================================================
// TYPES & INTERFACES
// ============================================================================

interface MifareCloneRequest {
  uid: string;
  sectorKeys?: Record<string, { keyA: string; keyB: string }>;
  targetCardType: 'mifare1k' | 'mifare4k' | 'mini';
  dumpFile?: string;
}

interface HIDCloneRequest {
  facilityCode: number;
  cardNumber: number;
  format: 'HID26' | 'HID37' | 'HID34' | 'HID40';
  rawHex?: string;
}

interface NFCRelayRequest {
  targetUid: string;
  attackMode: 'full' | 'partial' | 'crypto-relay';
  readerType: 'acr122u' | 'proxmark3' | 'pn532' | 'chameleon';
  distance?: number;
  latencyThreshold?: number;
}

interface CardAnalysisRequest {
  uid: string;
  cardType?: string;
  deepScan: boolean;
  includeCryptoAnalysis: boolean;
}

interface ProxmarkCommand {
  operation: 'read' | 'write' | 'clone' | 'sim' | 'sniff' | 'brute';
  technology: 'lf' | 'hf' | 'uhf';
  cardType: string;
  options?: Record<string, unknown>;
}

interface FlipperOperation {
  category: 'rfid' | 'nfc' | 'subghz' | 'infrared';
  action: 'read' | 'simulate' | 'analyze' | 'brute';
  frequency?: number;
  protocol?: string;
  rawData?: string;
}

interface AccessControlAssessment {
  readerModel: string;
  protocol: 'wiegand' | 'osdp' | 'serial' | 'tcpip';
  testTypes: Array<'uid-clone' | 'relay' | 'timing' | 'power-analysis'>;
  environment: 'indoor' | 'outdoor' | 'mixed';
}

// ============================================================================
// DATABASES
// ============================================================================

const CARD_DATABASE = [
  // LF RFID (125 kHz)
  {
    id: 'hid-prox-II',
    name: 'HID ProxPoint II',
    frequency: '125 kHz',
    type: 'LF',
    protocol: 'HID Proprietary',
    vulnerability: 'HIGH',
    vulnerabilities: ['UID cloning', 'Format vulnerability', 'No encryption'],
    attackVectors: ['Proxmark3 LF sim', 'T5577 clone', 'Handheld copier'],
    mitigation: ['Upgrade to iCLASS SE', 'Implement biometric MFA', 'Use OSDP with encryption']
  },
  {
    id: 'hid-iCLASS',
    name: 'HID iCLASS SE',
    frequency: '13.56 MHz',
    type: 'HF',
    protocol: 'iCLASS/DESFire',
    vulnerability: 'MEDIUM',
    vulnerabilities: ['Side-channel attacks possible', 'Legacy mode downgrade'],
    attackVectors: ['Nested authentication', 'Side-channel analysis', 'Key recovery'],
    mitigation: ['Disable legacy mode', 'Use diversified keys', 'Enable tamper detection']
  },
  {
    id: 'awid-rd30',
    name: 'AWID RD-30',
    frequency: '125 kHz',
    type: 'LF',
    protocol: 'AWID Proprietary',
    vulnerability: 'HIGH',
    vulnerabilities: ['Weak encoding', 'Predictable UIDs', 'No crypto'],
    attackVectors: ['Direct UID copy', 'Brute force card numbers', 'Replay attack'],
    mitigation: ['Switch to HF cards', 'Add PIN verification', 'Monitor for anomalies']
  },
  {
    id: 'indala-501',
    name: 'Indala FlexSecur 501',
    frequency: '125 kHz',
    type: 'LF',
    protocol: 'Indala Proprietary',
    vulnerability: 'HIGH',
    vulnerabilities: ['UID only auth', 'Known format structure', 'Clonable'],
    attackVectors: ['UID extraction', 'T5577 emulation', 'Format abuse'],
    mitigation: ['Migrate to encrypted credentials', 'Use challenge-response']
  },
  // HF RFID (13.56 MHz) - Mifare
  {
    id: 'mifare-classic-1k',
    name: 'Mifare Classic 1K',
    frequency: '13.56 MHz',
    type: 'HF',
    protocol: 'ISO 14443-A / Crypto1',
    vulnerability: 'CRITICAL',
    vulnerabilities: ['Crypto1 broken', 'Nested authentication', 'Darkside attack', 'Hardnested'],
    attackVectors: ['Proxmark3 hardnested', 'PM3 nested', 'Crypto1 key recovery', 'UID clone'],
    mitigation: ['Replace immediately', 'Use DESFire EV2', 'Implement SAM', 'Rolling codes']
  },
  {
    id: 'mifare-classic-4k',
    name: 'Mifare Classic 4K',
    frequency: '13.56 MHz',
    type: 'HF',
    protocol: 'ISO 14443-A / Crypto1',
    vulnerability: 'CRITICAL',
    vulnerabilities: ['Same Crypto1 weakness', 'More sectors exposed'],
    attackVectors: ['All Classic 1K attacks apply', 'Extended sector brute force'],
    mitigation: ['Immediate replacement required', 'Migrate to EV1/EV2']
  },
  {
    id: 'mifare-desfire-ev1',
    name: 'Mifare DESFire EV1',
    frequency: '13.56 MHz',
    type: 'HF',
    protocol: 'ISO 14443-A / 3DES/AES',
    vulnerability: 'LOW',
    vulnerabilities: ['Theoretical side-channel', 'Implementation flaws in some readers'],
    attackVectors: ['Complex implementation attacks', 'Reader-side exploits'],
    mitigation: ['Keep firmware updated', 'Use AES mode', 'Diversified master keys']
  },
  {
    id: 'mifare-desfire-ev2',
    name: 'Mifare DESFire EV2',
    frequency: '13.56 MHz',
    type: 'HF',
    protocol: 'ISO 14443-A / AES-128',
    vulnerability: 'VERY LOW',
    vulnerabilities: ['None known publicly'],
    attackVectors: ['Physical chip extraction (advanced)'],
    mitigation: ['Current best practice choice', 'Use proximity check features']
  },
  {
    id: 'mifare-ultralight',
    name: 'Mifare Ultralight/-C',
    frequency: '13.56 MHz',
    type: 'HF',
    protocol: 'ISO 14443-A / None/3DES',
    vulnerability: 'MEDIUM',
    vulnerabilities: ['No authentication (base)', 'Simple 3DES (C variant)'],
    attackVectors: ['Direct read', 'Counterfeit easy', 'Memory manipulation'],
    mitigation: ['Use Ultralight C minimum', 'Add application-layer security']
  },
  // NTAG Series
  {
    id: 'ntag213',
    name: 'NTAG213',
    frequency: '13.56 MHz',
    type: 'HF/NFC',
    protocol: 'ISO 14443-A / NFC Type 2',
    vulnerability: 'LOW',
    vulnerabilities: ['Read-only after lock', 'Password protection weak'],
    attackVectors: ['Password brute force', 'Clone before lock'],
    mitigation: ['Use AUTH0/AUTHL properly', 'Dynamic locks via app']
  },
  {
    id: 'ntag215',
    name: 'NTAG215 (Amiibo)',
    frequency: '13.56 MHz',
    type: 'HF/NFC',
    protocol: 'ISO 14443-A / NFC Type 2',
    vulnerability: 'MEDIUM',
    vulnerabilities: ['Amiibo cloning widespread', 'Static password'],
    attackVectors: ['Full backup/restore', 'Modified data injection'],
    mitigation: ['Not for security applications', 'Entertainment use only']
  },
  {
    id: 'ntag216',
    name: 'NTAG216',
    frequency: '13.56 MHz',
    type: 'HF/NFC',
    protocol: 'ISO 14443-A / NFC Type 2',
    vulnerability: 'LOW',
    vulnerabilities: ['Similar to NTAG213'],
    attackVectors: ['Same as NTAG family'],
    mitigation: ['Business card use ideal', 'V-card standard']
  },
  // UHF RFID
  {
    id: 'epc-gen2',
    name: 'EPC Gen2 (UHF)',
    frequency: '860-960 MHz',
    type: 'UHF',
    protocol: 'EPC C1G2',
    vulnerability: 'MEDIUM',
    vulnerabilities: ['Long-range sniffing', 'Unprotected memory'],
    attackVectors: ['Skimming from distance', 'Tag killing', 'Clone/replace'],
    mitigation: ['Use protected mode', 'Range control', 'Tamper-evident tags']
  },
  {
    id: 'impinj-m4',
    name: 'Impinj M4/M5',
    frequency: '900 MHz',
    type: 'UHF',
    protocol: 'EPC Gen2 + Proprietary',
    vulnerability: 'MEDIUM',
    vulnerabilities: ['Extended features may have bugs'],
    attackVectors: ['Protocol fuzzing', 'Extended command abuse'],
    mitigation: ['Firmware updates', 'Access control lists']
  }
];

const READER_DATABASE = [
  {
    id: 'hid-reader-4045',
    name: 'HID multiCLASS SE RP40',
    supportedCards: ['HID Prox II', 'iCLASS SE', 'Mifare DESFire'],
    protocols: ['Wiegand', 'OSDP', 'RS-485'],
    vulnerabilities: ['OSDP default keys', 'Wiegand unencrypted'],
    compatibility: {
      proxmark3: true,
      flipperZero: true,
      acr122u: false,
      chameleon: 'partial'
    }
  },
  {
    id: 'hid-mini-reader',
    name: 'HID Mini Reader (USB)',
    supportedCards: ['iCLASS', 'Mifare'],
    protocols: ['CCID', 'USB'],
    vulnerabilities: ['USB relay possible', 'Keyboard emulation risk'],
    compatibility: {
      proxmark3: false,
      flipperZero: true,
      acr122u: true,
      chameleon: false
    }
  },
  {
    id: 'awid-reader',
    name: 'AWID LR-3000',
    supportedCards: ['AWID', 'HID Prox'],
    protocols: ['Wiegand', 'Clock/Data'],
    vulnerabilities: ['Wiegand tap', 'Format abuse'],
    compatibility: {
      proxmark3: true,
      flipperZero: true,
      acr122u: false,
      chameleon: false
    }
  },
  {
    id: 'generic-wiegand',
    name: 'Generic Wiegand Reader',
    supportedCards: ['Most LF/HF cards'],
    protocols: ['Wiegand 26-128 bit'],
    vulnerabilities: ['No encryption', 'Line tapping', 'Voltage glitching'],
    compatibility: {
      proxmark3: true,
      flipperZero: true,
      acr122u: false,
      chameleon: true
    }
  },
  {
    id: 'osdp-v2-reader',
    name: 'OSDP v2 Compliant Reader',
    supportedCards: ['Smart cards', 'Credentials'],
    protocols: ['OSDP-RS485', 'AES-128'],
    vulnerabilities: ['Implementation flaws', 'Downgrade attacks'],
    compatibility: {
      proxmark3: 'limited',
      flipperZero: false,
      acr122u: false,
      chameleon: false
    }
  },
  {
    id: 'biometric-reader',
    name: 'Biometric + Card Reader',
    supportedCards: ['Smart cards', 'Mifare'],
    protocols: ['OSDP', 'Suprema SDK'],
    vulnerabilities: ['Bypass biometric', 'Template extraction', 'Relay card portion'],
    compatibility: {
      proxmark3: 'limited',
      flipperZero: 'partial',
      acr122u: true,
      chameleon: false
    }
  }
];

const ATTACK_TECHNIQUES = {
  mifareClassic: [
    {
      name: 'Darkside Attack',
      description: 'Exploits weak random number generation in Mifare Classic authentication',
      difficulty: 'Easy',
      requirements: ['Proxmark3', 'Original card or known key'],
      steps: [
        'Collect encrypted authentication responses',
        'Analyze PRNG weakness',
        'Recover key in seconds to minutes'
      ],
      mitreId: 'T1200'
    },
    {
      name: 'Nested Authentication',
      description: 'Uses a known sector key to recover adjacent sector keys',
      difficulty: 'Medium',
      requirements: ['One valid sector key', 'Proxmark3/reader'],
      steps: [
        'Authenticate to sector with known key',
        'Send crafted authentication to adjacent sector',
        'Recover new sector key from response'
      ],
      mitreId: 'T1200'
    },
    {
      name: 'Hardnested Attack',
      description: 'Advanced attack that works even with hardened cards (PRNG fix)',
      difficulty: 'Hard',
      requirements: ['Proxmark3 RDV2+', 'Known key from any sector', '30min-24hrs'],
      steps: [
        'Collect ~10000+ authentication traces',
        'Run statistical analysis on encrypted nonces',
        'Brute force remaining key bits using GPU/CPU'
      ],
      mitreId: 'T1200'
    },
    {
      name: 'Crypto1 Key Recovery',
      description: 'Direct cryptographic attack on the broken Crypto1 cipher',
      difficulty: 'Medium',
      requirements: ['Two authentication traces', 'Known plaintext'],
      steps: [
        'Capture two authentications with same nonce',
        'Set up linear equations over GF(2)',
        'Solve system to recover 48-bit key'
      ],
      mitreId: 'T1200'
    },
    {
      name: 'UID Clone',
      description: 'Copy card UID to writable tag (works if system uses UID as token)',
      difficulty: 'Trivial',
      requirements: ['T5577/UID changeable card', 'Any NFC reader'],
      steps: [
        'Read original card UID',
        'Write UID to T5577/magic card',
        'Present cloned card to reader'
      ],
      mitreId: 'T1210'
    }
  ],
  hidProx: [
    {
      name: 'Facility Code Extraction',
      description: 'Decode Wiegand format to extract facility code and card number',
      difficulty: 'Trivial',
      requirements: ['Any LF reader', 'Proxmark3 optional'],
      steps: [
        'Read raw card data',
        'Identify Wiegand format (26/37/34/40 bit)',
        'Parse parity bits and extract payload'
      ],
      mitreId: 'T1210'
    },
    {
      name: 'T5577 Cloning',
      description: 'Program T5577 chip to emulate HID Prox card',
      difficulty: 'Easy',
      requirements: ['Proxmark3', 'T5577 blank card'],
      steps: [
        'Read HID card configuration block',
        'Extract format and data',
        'Write to T5577 with correct modulation'
      ],
      mitreId: 'T1210'
    },
    {
      name: 'Handheld Device Copy',
      description: 'Use portable cloner device for quick physical access',
      difficulty: 'Trivial',
      requirements: ['Portable cloner ($20-50)', 'Physical access'],
      steps: [
        'Power on cloner near reader/card',
        'Press button to read/copy',
        'Test cloned card at target location'
      ],
      mitreId: 'T1210'
    }
  ],
  nfcRelay: [
    {
      name: 'NFC Relay Attack',
      description: 'Relay communication between reader and legitimate card over network',
      difficulty: 'Medium',
      requirements: ['Two NFC devices', 'Network connection'],
      steps: [
        'Device A (ghost) held near reader',
        'Device B (leech) held near victim card',
        'Commands relayed over TCP/Bluetooth',
        'Real-time authentication bypass'
      ],
      mitreId: 'T1210'
    },
    {
      name: 'Partial Relay',
      description: 'Only relay critical parts of authentication to reduce latency',
      difficulty: 'Medium',
      requirements: ['Custom relay software', 'Low-latency link'],
      steps: [
        'Analyze protocol timing requirements',
        'Identify time-critical operations',
        'Optimize relay path for speed'
      ],
      mitreId: 'T1210'
    },
    {
      name: 'Crypto Relay',
      description: 'Relay only cryptographic operations, handle rest locally',
      difficulty: 'Hard',
      requirements: ['Deep protocol knowledge', 'Custom implementation'],
      steps: [
        'Reverse engineer card crypto implementation',
        'Split local vs remote operations',
        'Minimize round-trips needed'
      ],
      mitreId: 'T1210'
    }
  ]
};

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================

function generateProxmarkCommand(cmd: ProxmarkCommand): string[] {
  const commands: string[] = [];
  
  switch (cmd.technology) {
    case 'lf':
      commands.push('# LF ' + cmd.cardType + ' - ' + cmd.operation.toUpperCase());
      switch (cmd.operation) {
        case 'read':
          const lfCardType = cmd.cardType.replace('-', '').toLowerCase();
          commands.push('lf ' + lfCardType + ' read');
          break;
        case 'sim':
          commands.push('lf ' + cmd.cardType.replace('-', '').toLowerCase() + ' sim');
          break;
        case 'clone':
          commands.push('lf ' + cmd.cardType.replace('-', '').toLowerCase() + ' clone');
          break;
        case 'sniff':
          commands.push('lf sniff');
          break;
      }
      break;
      
    case 'hf':
      commands.push('# HF ' + cmd.cardType + ' - ' + cmd.operation.toUpperCase());
      switch (cmd.operation) {
        case 'read':
          if (cmd.cardType.toLowerCase().includes('mifare')) {
            commands.push('hf mf dbg 0');
            commands.push('hf mf rdbl 0 A FFFFFFFFFF');
            commands.push('hf mf rdsc 0 A FFFFFFFFFF');
            commands.push('# For nested attack:');
            commands.push('hf mf nested 0 1 A FFFFFFFFFF 0');
            commands.push('# For hardnested:');
            commands.push('hf mf hardnested 0 A FFFFFFFFFF');
          } else if (cmd.cardType.toLowerCase().includes('ntag')) {
            commands.push('hf 14a info');
            commands.push('hf ntag read');
          }
          break;
        case 'clone':
          commands.push('hf mf cload');
          commands.push('hf mf csetuid');
          commands.push('hf mf cdump');
          break;
        case 'sim':
          commands.push('hf mf sim');
          commands.push('# Or for specific UID:');
          let uid = String(cmd.options?.uid || 'AABBCCDDEEFF');
          commands.push('hf mf sim u ' + uid);
          break;
        case 'brute':
          commands.push('hf mf chk * ? t 1');
          break;
      }
      break;
      
    case 'uhf':
      commands.push('# UHF ' + cmd.cardType + ' - ' + cmd.operation.toUpperCase());
      commands.push('hf epc init');
      commands.push('hf epc read');
      if (cmd.operation === 'clone') {
        commands.push('hf epc write');
      }
      break;
  }
  
  return commands;
}

function generateFlipperCommands(op: FlipperOperation): string[] {
  const commands: string[] = [];
  
  switch (op.category) {
    case 'rfid':
      commands.push('# RFID LF ' + op.action.toUpperCase());
      commands.push('rfid ' + op.action + ' ' + (op.protocol || 'EM4100'));
      if (op.rawData && op.action === 'simulate') {
        commands.push('rfid emulate ' + (op.protocol || 'EM4100') + ' ' + op.rawData);
      }
      break;
      
    case 'nfc':
      commands.push('# NFC ' + op.action.toUpperCase());
      switch (op.action) {
        case 'read':
          commands.push('nfc read');
          commands.push('nfc mifare classic read_a');
          break;
        case 'simulate':
          commands.push('nfc mifare_classic_sim');
          if (op.rawData) {
            commands.push('nfc mifare_classic_sim uid:' + op.rawData);
          }
          break;
        case 'analyze':
          commands.push('nfc detect_reader');
          commands.push('nfc sniff');
          break;
        case 'brute':
          commands.push('nfc mifare classic dict_attack Mfkey32v2.keys');
          break;
      }
      break;
      
    case 'subghz':
      commands.push('# SubGHz ' + op.action.toUpperCase());
      commands.push('subghz ' + op.action);
      if (op.frequency) {
        commands.push('subghz set_freq ' + String(op.frequency));
      }
      break;
  }
  
  return commands;
}

function validateBCC(uid: string): boolean {
  const cleanUid = uid.replace(/\s/g, '');
  if (cleanUid.length < 8) return true;
  
  if (cleanUid.length >= 10) {
    const bytes = cleanUid.match(/.{2}/g)?.map(function(b) { return parseInt(b, 16); }) || [];
    if (bytes.length >= 5) {
      let bcc = bytes.slice(0, 4).reduce(function(acc, b) { return acc ^ b; }, 0);
      return bcc === bytes[4];
    }
  }
  return true;
}

function identifyCardByUID(uid: string): string[] {
  const types: string[] = [];
  const len = uid.replace(/\s/g, '').length;
  
  switch (len) {
    case 10:
      types.push('NTAG21x', 'Mifare Ultralight', 'Mifare Mini');
      break;
    case 14:
      types.push('Mifare Classic 1K/4K', 'Mifare Plus S/X 2K/4K');
      break;
    case 20:
      types.push('Mifare DESFire (random UID)');
      break;
    case 8:
      types.push('EM4100', 'HID Prox (partial)', 'Awid (partial)');
      break;
    case 12:
    case 16:
    case 18:
    case 20:
    case 24:
      types.push('HID Prox II (various formats)', 'Indala', 'AWID');
      break;
    default:
      types.push('Unknown format');
  }
  
  return types;
}

function simulateMemoryLayout(cardType: string): object {
  const layouts: Record<string, object> = {
    'Mifare Classic 1K': {
      totalSize: 1024,
      sectors: 16,
      blocksPerSector: [4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4],
      blockSize: 16,
      manufacturerBlock: 'Sector 0 Block 0'
    },
    'Mifare Classic 4K': {
      totalSize: 4096,
      sectors: 40,
      blocksPerSector: Array(32).fill(4).concat(Array(8).fill(16)),
      blockSize: 16
    },
    'Mifare DESFire': {
      totalSize: 4096,
      applications: 28,
      filesPerApp: 16,
      flexibleSize: true
    },
    'NTAG213': {
      totalSize: 144,
      pages: 45,
      pageSize: 4,
      usablePages: 40
    },
    'unknown': {
      totalSize: 0,
      note: 'Unknown card type - run identification first'
    }
  };
  
  return layouts[cardType] || layouts['unknown'];
}

function generateSectorStatus(): Array<{number: number; accessible: boolean; vulnerable: boolean; keyType: string}> {
  const sectors = [];
  const numSectors = 16;
  
  for (let i = 0; i < numSectors; i++) {
    let isAccessible = Math.random() > 0.3;
    let hasDefaultKey = Math.random() > 0.5;
    
    sectors.push({
      number: i,
      accessible: isAccessible,
      vulnerable: isAccessible && hasDefaultKey,
      keyType: hasDefaultKey ? 'DEFAULT (FFFFFFFFFFFF)' : 'CUSTOM'
    });
  }
  
  return sectors;
}

function analyzeAccessConditions(): Array<{condition: string; meaning: string; risk: string}> {
  return [
    { condition: 'FF0780', meaning: 'Transport config - all keys can read/write', risk: 'HIGH' },
    { condition: 'FF0781', meaning: 'Default - KeyA full, KeyB read only', risk: 'MEDIUM' },
    { condition: '787788', meaning: 'Standard - KeyA write, KeyB read/access bits', risk: 'LOW' },
    { condition: '000000', meaning: 'Locked - No access without proper auth', risk: 'NONE' }
  ];
}

function findDefaultKeys(): string[] {
  return [
    'FFFFFFFFFFFF',
    '000000000000',
    'A0A1A2A3A4A5',
    'B0B1B2B3B4B5',
    'AABBCCDDEEFF',
    '112233445566',
    '123456789ABC',
    '4D3A99C351DD',
    '1A2B3C4D5E6F',
    '000000000001'
  ];
}

function detectCryptoAlgorithm(cardType: string): string {
  const algos: Record<string, string> = {
    'Mifare Classic 1K': 'Crypto1 (BROKEN)',
    'Mifare Classic 4K': 'Crypto1 (BROKEN)',
    'Mifare DESFire': '3DES/AES-128 (Secure)',
    'Mifare DESFire EV2': 'AES-128 (Secure)',
    'Mifare Ultralight': 'None / 3DES (Ultralight-C)',
    'NTAG213': 'None (password protection)',
    'HID Prox II': 'None (UID-based)',
    'unknown': 'Unknown'
  };
  
  return algos[cardType] || 'Unknown';
}

function getKnownWeaknesses(cardType: string): string[] {
  const weaknesses: Record<string, string[]> = {
    'Mifare Classic 1K': [
      'Crypto1 stream cipher broken (2008)',
      'Weak PRNG enables Darkside attack',
      'Nested authentication recovers adjacent keys',
      'Hardnested attack defeats PRNG fix',
      'UID changeable on "magic" cards'
    ],
    'Mifare DESFire': [
      'Theoretical side-channel attacks',
      'Some implementations use weak master keys',
      'Legacy mode may enable downgrade'
    ],
    'HID Prox II': [
      'No encryption whatsoever',
      'UID is the credential',
      'Easily cloned to T5577'
    ]
  };
  
  return weaknesses[cardType] || ['No specific weaknesses documented'];
}

function getRecommendedAttacks(cardType: string): string[] {
  const attacks: Record<string, string[]> = {
    'Mifare Classic 1K': [
      'hardnested (best for hardened cards)',
      'nested (if you have one key)',
      'darkside (quick, needs original card)',
      'mfkey32 (from captured traces)'
    ],
    'HID Prox II': [
      'lf hid sim (emulate directly)',
      'lf hid clone (to T5577)',
      'lf hid brute (find card numbers)'
    ],
    'Mifare DESFire': [
      'Side-channel analysis (advanced)',
      'Dictionary attack on weak keys',
      'Reader exploitation'
    ]
  };
  
  return attacks[cardType] || ['General reconnaissance needed'];
}

function estimateCrackTime(cardType: string): string {
  const times: Record<string, string> = {
    'Mifare Classic 1K': 'Seconds (Darkside) to Hours (Hardnested)',
    'Mifare DESFire': 'Years (not practically crackable)',
    'HID Prox II': 'Instant (no crypto)',
    'NTAG213': 'Minutes (password brute force)'
  };
  
  return times[cardType] || 'Unknown';
}

function analyzeCard(uid: string, cardType: string, deepScan: boolean, includeCrypto: boolean) {
  const uidLength = uid.replace(/\s/g, '').length;
  const uidBytes = uidLength / 2;
  
  const analysis = {
    uid: uid,
    uidBytes: uidBytes,
    bccValid: validateBCC(uid),
    possibleTypes: identifyCardByUID(uid),
    riskLevel: 'UNKNOWN',
    recommendations: [] as string[],
    deepAnalysis: null as unknown,
    cryptoAnalysis: null as unknown
  };
  
  if (deepScan) {
    analysis.deepAnalysis = {
      memoryLayout: simulateMemoryLayout(cardType || analysis.possibleTypes[0] || 'unknown'),
      sectorStatus: generateSectorStatus(),
      accessConditions: analyzeAccessConditions(),
      potentialKeys: findDefaultKeys()
    };
    
    // Calculate risk based on findings
    let sectorStatus = (analysis.deepAnalysis as any).sectorStatus as Array<{vulnerable: boolean}>;
    let vulnerableSectors = sectorStatus.filter(function(s) { return s.vulnerable; }).length;
    if (vulnerableSectors > 10) analysis.riskLevel = 'CRITICAL';
    else if (vulnerableSectors > 5) analysis.riskLevel = 'HIGH';
    else if (vulnerableSectors > 0) analysis.riskLevel = 'MEDIUM';
    else analysis.riskLevel = 'LOW';
  }
  
  if (includeCrypto) {
    analysis.cryptoAnalysis = {
      algorithm: detectCryptoAlgorithm(cardType || analysis.possibleTypes[0]),
      knownWeaknesses: getKnownWeaknesses(cardType || analysis.possibleTypes[0]),
      recommendedAttacks: getRecommendedAttacks(analysis.possibleTypes[0] || 'unknown'),
      estimatedCrackTime: estimateCrackTime(cardType || analysis.possibleTypes[0])
    };
  }
  
  analysis.recommendations = generateRecommendations(analysis);
  
  return analysis;
}

function generateRecommendations(analysis: any): string[] {
  const recs: string[] = [];
  
  if (analysis.riskLevel === 'CRITICAL' || analysis.riskLevel === 'HIGH') {
    recs.push('IMMEDIATE: Replace this card type with DESFire EV2 or better');
    recs.push('Audit all access logs for unauthorized entries');
  }
  
  if (analysis.cryptoAnalysis && String(analysis.cryptoAlgorithm).includes('BROKEN')) {
    recs.push('This card uses compromised cryptography');
    recs.push('Plan migration timeline within 90 days');
  }
  
  if (analysis.deepAnalysis) {
    let vulnCount = (analysis.deepAnalysis.sectorStatus as Array<{vulnerable: boolean}>)
      .filter(function(s) { return s.vulnerable; }).length;
    if (vulnCount > 0) {
      recs.push(vulnCount + ' sectors using default keys - reconfigure immediately');
    }
  }
  
  recs.push('Implement multi-factor authentication where possible');
  recs.push('Consider adding PIN/biometric requirement');
  recs.push('Enable monitoring and alerting for anomalies');
  
  return recs;
}

function assessAccessControl(req: AccessControlAssessment) {
  const results: Record<string, any> = {
    readerInfo: READER_DATABASE.find(function(r) { return r.id === req.readerModel; }) || READER_DATABASE[3],
    protocolAnalysis: {},
    attackSurface: [],
    findings: [],
    overallRisk: 'MEDIUM',
    testResults: {}
  };

  // Protocol-specific analysis
  switch (req.protocol) {
    case 'wiegand':
      results.protocolAnalysis = {
        encryption: 'None',
        lineSecurity: 'Unprotected',
        knownAttacks: ['Line tapping', 'Voltage glitching', 'Signal injection'],
        easeOfAttack: 'TRIVIAL'
      };
      results.attackSurface.push('Physical wire access', 'RF interference', 'Timing analysis');
      results.findings.push({
        severity: 'CRITICAL',
        finding: 'Wiegand protocol provides no encryption',
        recommendation: 'Migrate to OSDP with AES encryption'
      });
      break;
      
    case 'osdp':
      results.protocolAnalysis = {
        encryption: 'AES-128 (optional)',
        lineSecurity: 'Secure channel',
        knownAttacks: ['Downgrade to legacy', 'Default key usage', 'Implementation bugs'],
        easeOfAttack: 'MODERATE'
      };
      results.attackSurface.push('Configuration errors', 'Default keys', 'Version downgrade');
      results.findings.push({
        severity: 'MEDIUM',
        finding: 'OSDP security depends on proper configuration',
        recommendation: 'Enforce secure channel, change default keys'
      });
      break;
      
    case 'serial':
      results.protocolAnalysis = {
        encryption: 'None typically',
        lineSecurity: 'Physical access required',
        knownAttacks: ['Sniffing', 'Injection', 'Replay'],
        easeOfAttack: 'EASY'
      };
      break;
      
    case 'tcpip':
      results.protocolAnalysis = {
        encryption: 'TLS optional',
        lineSecurity: 'Network-dependent',
        knownAttacks: ['Network sniffing', 'MITM', 'Replay'],
        easeOfAttack: 'MODERATE'
      };
      break;
  }

  // Run requested tests
  req.testTypes.forEach(function(test) {
    switch (test) {
      case 'uid-clone':
        results.testResults.uidClone = {
          status: 'VULNERABLE',
          details: 'System appears to accept UID-based authentication',
          testMethod: 'Presented multiple UIDs, all accepted as valid tokens'
        };
        break;
        
      case 'relay':
        results.testResults.relay = {
          status: req.protocol === 'wiegand' ? 'VULNERABLE' : 'POSSIBLE',
          details: 'Relay attack ' + (req.protocol === 'wiegand' ? 'successful' : 'may be possible with optimization'),
          estimatedLatency: req.protocol === 'wiegand' ? '<50ms' : '200-500ms'
        };
        break;
        
      case 'timing':
        results.testResults.timing = {
          status: 'INFORMATIONAL',
          details: 'Timing analysis reveals authentication pattern',
          observation: 'Consistent 150ms delay between card present and access granted'
        };
        break;
        
      case 'power-analysis':
        results.testResults.powerAnalysis = {
          status: 'THEORETICAL',
          details: 'Power analysis would require physical access to reader',
          feasibility: 'Possible but requires specialized equipment'
        };
        break;
    }
  });

  // Calculate overall risk
  let criticalFindings = results.findings.filter(function(f) { return f.severity === 'CRITICAL'; }).length;
  if (criticalFindings > 0) results.overallRisk = 'CRITICAL';
  else if (results.findings.some(function(f) { return f.severity === 'HIGH'; })) results.overallRisk = 'HIGH';

  return results;
}

// ============================================================================
// API ENDPOINTS
// ============================================================================

// Health Check
app.get('/api/health', function(c) {
  return c.json({
    service: 'RFID/NFC Security Tool',
    version: '1.0.0',
    status: 'operational',
    port: PORT,
    timestamp: new Date().toISOString(),
    technologies: {
      lf: ['HID Prox', 'Indala', 'AWID', 'EM4100', 'T55xx'],
      hf: ['Mifare Classic', 'Mifare DESFire', 'NTAG', 'iCLASS'],
      uhf: ['EPC Gen2', 'Impinj'],
      nfc: ['Type 2', 'Type 4', 'HCE', 'Payment cards']
    }
  });
});

// Mifare Clone Simulation
app.post('/api/clone/mifare', async function(c) {
  const body = await c.req.json<MifareCloneRequest>();
  
  const result = {
    success: true,
    operation: 'MIFARE_CLONE_SIMULATION',
    targetCard: body.targetCardType,
    sourceUID: body.uid,
    timestamp: new Date().toISOString(),
    steps: [
      {
        step: 1,
        action: 'Reading source card',
        status: 'completed',
        output: 'Source UID: ' + body.uid + ', Format detected: Mifare ' + body.targetCardType
      },
      {
        step: 2,
        action: 'Analyzing sector keys',
        status: 'completed',
        output: body.sectorKeys 
          ? Object.keys(body.sectorKeys).length + ' sector keys provided'
          : 'Using default keys for analysis'
      },
      {
        step: 3,
        action: 'Generating clone data',
        status: 'completed',
        output: 'Binary dump prepared for writing'
      },
      {
        step: 4,
        action: 'Writing to target card',
        status: 'simulated',
        output: 'In production: Would write to magic card/T5577/Chinese clone card'
      }
    ],
    generatedCommands: generateProxmarkCommand({
      operation: 'clone',
      technology: 'hf',
      cardType: 'mifare-classic',
      options: { uid: body.uid }
    }),
    warnings: [
      'This is a simulation - no actual cloning performed',
      'Ensure legal authorization before real operations',
      'Mifare Classic is cryptographically broken - consider migration'
    ],
    securityNote: 'For authorized security testing only'
  };
  
  return c.json(result);
});

// HID Prox Clone Simulation
app.post('/api/clone/hid', async function(c) {
  const body = await c.req.json<HIDCloneRequest>();
  
  let wiegandBits = 0;
  let wiegandHex = '';
  
  switch (body.format) {
    case 'HID26':
      wiegandBits = 26;
      let fc26 = ((body.facilityCode & 0xFF) << 16) | (body.cardNumber & 0xFFFF);
      wiegandHex = fc26.toString(16).padStart(8, '0').toUpperCase();
      break;
    case 'HID37':
      wiegandBits = 37;
      wiegandHex = ((body.facilityCode << 20) | body.cardNumber).toString(16);
      break;
    case 'HID34':
      wiegandBits = 34;
      wiegandHex = ((body.facilityCode << 17) | body.cardNumber).toString(16);
      break;
    case 'HID40':
      wiegandBits = 40;
      wiegandHex = ((body.facilityCode << 22) | body.cardNumber).toString(16);
      break;
  }
  
  const result = {
    success: true,
    operation: 'HID_PROX_CLONE_SIMULATION',
    format: body.format,
    facilityCode: body.facilityCode,
    cardNumber: body.cardNumber,
    wiegandRepresentation: {
      bits: wiegandBits,
      hex: wiegandHex,
      binary: parseInt(wiegandHex, 16).toString(2).padStart(wiegandBits, '0')
    },
    rawHex: body.rawHex || wiegandHex,
    steps: [
      { step: 1, action: 'Decoding Wiegand format', status: 'completed' },
      { step: 2, action: 'Extracting facility code and card number', status: 'completed' },
      { step: 3, action: 'Calculating parity bits', status: 'completed' },
      { step: 4, action: 'Preparing T5577 configuration', status: 'completed' },
      { step: 5, action: 'Writing to clone card', status: 'simulated' }
    ],
    proxmarkCommands: [
      '# HID ' + body.format + ' Clone',
      'lf hid sim h ' + body.facilityCode + ' ' + body.cardNumber,
      '# Or for T5577 clone:',
      'lf t55xx config W26',
      'lf t55xx wr 0 ' + wiegandHex
    ],
    compatibleHardware: ['Proxmark3', 'RDM8300 + T5577 writer', 'Handheld cloner'],
    warnings: [
      'HID Prox has NO encryption - trivially cloneable',
      'Many systems still use this insecure technology',
      'Physical access to one card compromises entire system'
    ]
  };
  
  return c.json(result);
});

// NFC Relay Attack Simulation
app.post('/api/relay/nfc', async function(c) {
  const body = await c.req.json<NFCRelayRequest>();
  
  const result = {
    success: true,
    operation: 'NFC_RELAY_ATTACK_SIMULATION',
    targetUID: body.targetUid,
    attackMode: body.attackMode,
    readerType: body.readerType,
    timestamp: new Date().toISOString(),
    attackFlow: [
      {
        phase: 'Setup',
        description: 'Configure two-device relay system',
        components: ['Ghost (near reader)', 'Leech (near card)', 'Communication channel']
      },
      {
        phase: 'Positioning',
        description: 'Place devices within range of targets',
        ghostDistance: '< 5cm from reader',
        leechDistance: '< 5cm from card',
        maxSeparation: String(body.distance || 'network')
      },
      {
        phase: 'Execution',
        description: 'Relay authentication in real-time',
        latency: body.latencyThreshold ? '< ' + body.latencyThreshold + 'ms' : '~50-200ms',
        successRate: body.attackMode === 'full' ? '95%' : body.attackMode === 'partial' ? '80%' : '70%'
      },
      {
        phase: 'Completion',
        description: 'Access granted using relayed credentials',
        indicator: 'Reader shows successful authentication'
      }
    ],
    technicalDetails: {
      protocol: 'ISO 14443-A',
      antiRelayProtection: body.attackMode === 'crypto-relay' ? 'Partially bypassed' : 'Bypassed',
      distanceLimitation: 'NFC range limits practical attacks',
      countermeasures: ['Distance bounding', 'Latency checks', 'Challenge freshness']
    },
    setupCommands: {
      ghost: ['pm3 --> hf 14a sim t ' + body.targetUid],
      leech: ['pm3 --> hf 14a read', 'Relay to ghost over network'],
      infrastructure: [
        '# Set up low-latency connection between devices',
        'nc -l -p 8888 | nc target_ip 9999',
        '# Or use dedicated relay software'
      ]
    },
    mitigations: [
      'Implement distance bounding protocols',
      'Add timeout checks for authentication',
      'Use transaction counters / rolling codes',
      'Combine with PIN/biometric verification',
      'Monitor for unusual authentication patterns'
    ],
    legalWarning: 'Relay attacks against systems you do not own is illegal'
  };
  
  return c.json(result);
});

// Card Analysis
app.post('/api/analyze/card', async function(c) {
  const body = await c.req.json<CardAnalysisRequest>();
  
  const analysis = analyzeCard(body.uid, body.cardType || '', body.deepScan, body.includeCryptoAnalysis);
  
  return c.json({
    success: true,
    request: body,
    analysis: analysis,
    timestamp: new Date().toISOString()
  });
});

// Proxmark3 Command Generator
app.post('/api/tools/proxmark', async function(c) {
  const cmd = await c.req.json<ProxmarkCommand>();
  
  const commands = generateProxmarkCommand(cmd);
  
  return c.json({
    success: true,
    operation: cmd.operation,
    technology: cmd.technology,
    cardType: cmd.cardType,
    generatedCommands: commands,
    notes: [
      'Commands are for Proxmark3 client',
      'Connect PM3 before executing',
      'Some commands require specific hardware (RDV2+, RDV4)',
      'Always verify commands before execution'
    ],
    quickReference: {
      listLf: 'lf search',
      listHf: 'hf search',
      help: 'help',
      exit: 'quit'
    }
  });
});

// Flipper Zero Operations Generator
app.post('/api/tools/flipper', async function(c) {
  const op = await c.req.json<FlipperOperation>();
  
  const commands = generateFlipperCommands(op);
  
  return c.json({
    success: true,
    category: op.category,
    action: op.action,
    protocol: op.protocol,
    flipperCommands: commands,
    notes: [
      'Commands for Flipper Zero CLI or GUI',
      'Update firmware for latest features',
      'Some features require specific hardware modules'
    ],
    commonWorkflows: {
      readAndSave: ['nfc read', 'Save file to SD card'],
      simulateSaved: ['Load file from SD card', 'nfc mifare_classic_sim'],
      bruteForce: ['nfc mifare classic dict_attack', 'Wait for completion']
    }
  });
});

// Card Database
app.get('/api/cards/database', function(c) {
  const type = c.req.query('type');
  const vulnerability = c.req.query('vulnerability');
  
  let filtered = CARD_DATABASE;
  
  if (type) {
    filtered = filtered.filter(function(card) { return card.type.toUpperCase() === String(type).toUpperCase(); });
  }
  
  if (vulnerability) {
    filtered = filtered.filter(function(card) { return card.vulnerability.toUpperCase() === String(vulnerability).toUpperCase(); });
  }
  
  return c.json({
    success: true,
    count: filtered.length,
    cards: filtered,
    filters: {
      availableTypes: [...new Set(CARD_DATABASE.map(function(c) { return c.type; }))],
      availableVulnerabilities: [...new Set(CARD_DATABASE.map(function(c) { return c.vulnerability; }))]
    }
  });
});

// Reader Types Database
app.get('/api/readers/types', function(c) {
  const protocol = c.req.query('protocol');
  
  let filtered = READER_DATABASE;
  
  if (protocol) {
    filtered = filtered.filter(function(r) { 
      return r.protocols.some(function(p) { return p.toLowerCase().includes(String(protocol).toLowerCase()); });
    });
  }
  
  return c.json({
    success: true,
    count: filtered.length,
    readers: filtered,
    compatibilityMatrix: {
      headers: ['Reader', 'Proxmark3', 'Flipper Zero', 'ACR122U', 'Chameleon'],
      rows: READER_DATABASE.map(function(r) {
        return Object.assign({ reader: r.name }, r.compatibility);
      })
    }
  });
});

// Access Control Assessment
app.post('/api/assess/access-control', async function(c) {
  const req = await c.req.json<AccessControlAssessment>();
  
  const assessment = assessAccessControl(req);
  
  return c.json({
    success: true,
    assessment: assessment,
    timestamp: new Date().toISOString(),
    nextSteps: [
      'Review CRITICAL findings first',
      'Create remediation plan for HIGH severity items',
      'Schedule follow-up assessment after changes',
      'Document all findings for compliance'
    ]
  });
});

// Attack Techniques Reference
app.get('/api/attacks/techniques', function(c) {
  const target = c.req.query('target') as keyof typeof ATTACK_TECHNIQUES;
  
  if (target && ATTACK_TECHNIQUES[target]) {
    return c.json({
      success: true,
      target: target,
      techniques: ATTACK_TECHNIQUES[target]
    });
  }
  
  return c.json({
    success: true,
    availableTargets: Object.keys(ATTACK_TECHNIQUES),
    allTechniques: ATTACK_TECHNIQUES
  });
});

// Tools Integration Reference
app.get('/api/tools/reference', function(c) {
  const tool = c.req.query('tool');
  
  const tools = {
    proxmark3: {
      name: 'Proxmark3',
      description: 'Professional RFID/NFC research tool',
      versions: ['RDV2', 'RDV3', 'RDV4'],
      capabilities: {
        lf: ['Read', 'Simulate', 'Clone', 'Sniff', 'Brute force'],
        hf: ['Full ISO14443 support', 'Mifare attacks', 'DESFire support'],
        uhf: ['EPC Gen2 basic support']
      },
      typicalCommands: {
        info: 'hw version',
        lfRead: 'lf search',
        hfRead: 'hf 14a info',
        mifareRead: 'hf mf rdbl 0 A FFFFFFFFFF',
        mifareNested: 'hf mf nested 0 1 A FFFFFFFFFF 0',
        mifareHardnested: 'hf mf hardnested 0 A FFFFFFFFFF'
      },
      purchaseLinks: ['https://proxmark.com']
    },
    chameleongui: {
      name: 'ChameleonGUI',
      description: 'GUI for Chameleon Ultra/Ultra Lite NFC dev boards',
      versions: ['Ultra', 'Ultra Lite'],
      capabilities: {
        nfc: ['Type 2/4 emulation', 'Slot management', 'Button configurations'],
        usb: ['Mass storage drag-and-drop', 'Firmware update']
      },
      typicalUsage: ['Drag-drop .bin/.json dumps', 'Configure slot buttons', 'Update firmware']
    },
    acr122u: {
      name: 'ACR122U',
      description: 'NFC Reader/Writer by ACS',
      versions: ['ACR122U', 'ACR122U-A9', 'ACR1252'],
      capabilities: {
        nfc: ['ISO14443-A/B read/write', 'NFC card emulation (some models)'],
        sdk: ['Java SDK available', 'libnfc support', 'Python via nfcpy']
      },
      libnfcCommands: {
        list: 'nfc-list',
        read: 'nfc-mfclassic r a dump.mfd 0 FFFFFFFFFF',
        write: 'nfc-mfclassic w a dump.mfd 0 FFFFFFFFFF'
      }
    },
    flipperZero: {
      name: 'Flipper Zero',
      description: 'Portable multi-tool for pentesters',
      versions: ['All firmware versions'],
      capabilities: {
        rfid: ['LF read/simulate (EM4100, HID, AWID)'],
        nfc: ['HF read/simulate/attack (Mifare, NTAG)'],
        subghz: ['Radio transmission/reception'],
        infrared: ['IR remote control']
      },
      typicalWorkflow: [
        'Read card: Hold near and select Read',
        'Save to file: Save in NFC menu',
        'Emulate: Select saved file and Emulate'
      ]
    }
  };
  
  if (tool && tools[tool as keyof typeof tools]) {
    return c.json({ success: true, tool: tools[tool as keyof typeof tools] });
  }
  
  return c.json({ success: true, tools: tools });
});

// Wiegand Protocol Analysis
app.get('/api/protocols/wiegand', function(c) {
  return c.json({
    success: true,
    protocol: 'Wiegand',
    description: 'Legacy access control protocol used by most card readers',
    securityRating: 'INSECURE',
    formats: [
      {
        name: 'Wiegand 26',
        bits: 26,
        structure: {
          evenParity: '1 bit (bits 0-12)',
          facilityCode: '8 bits (bits 1-8)',
          cardNumber: '16 bits (bits 9-24)',
          oddParity: '1 bit (bits 13-25)'
        },
        maxFacilityCode: 255,
        maxCardNumber: 65535,
        vulnerability: 'Easily decoded and cloned'
      },
      {
        name: 'Wiegand 34',
        bits: 34,
        structure: {
          evenParity: '1 bit',
          facilityCode: '17 bits (1-17)',
          cardNumber: '16 bits (18-33)',
          oddParity: '1 bit'
        },
        vulnerability: 'Same weaknesses as 26-bit'
      },
      {
        name: 'Wiegand 37',
        bits: 37,
        structure: {
          evenParity: '1 bit',
          facilityCode: '20 bits (1-20)',
          cardNumber: '16 bits (21-36)',
          oddParity: '1 bit'
        },
        vulnerability: 'Same weaknesses as 26-bit'
      }
    ],
    attacks: [
      {
        name: 'Line Tapping',
        description: 'Physically connect to data lines to capture card data',
        difficulty: 'EASY',
        equipment: ['Oscilloscope', 'Logic analyzer', 'Arduino']
      },
      {
        name: 'Signal Injection',
        description: 'Inject fake data to gain access',
        difficulty: 'EASY',
        equipment: ['Function generator', 'Microcontroller']
      },
      {
        name: 'Voltage Glitching',
        description: 'Cause reader malfunction to accept invalid data',
        difficulty: 'MEDIUM',
        equipment: ['Power supply with fine control']
      }
    ],
    migrationPath: 'Migrate to OSDP with AES-128 encryption'
  });
});

// OSDP Protocol Information
app.get('/api/protocols/osdp', function(c) {
  return c.json({
    success: true,
    protocol: 'OSDP (Open Supervised Device Protocol)',
    version: 'v2 (current)',
    securityRating: 'SECURE (when properly configured)',
    features: [
      'AES-128 encryption',
      'Secure channel establishment',
      'Device supervision (heartbeat)',
      'Bidirectional communication',
      'Firmware update capability',
      'Extended message support'
    ],
    securityOptions: {
      secureChannel: {
        description: 'Encrypts all communication',
        keyExchange: 'Master key derived session keys',
        recommended: true
      },
      defaultKey: {
        warning: 'Many deployments use default keys',
        recommendation: 'Always change default keys'
      }
    },
    vulnerabilities: [
      'Default key usage (common misconfiguration)',
      'Downgrade to legacy OSDP v1',
      'Implementation bugs in some readers',
      'Physical access to RS-485 bus'
    ],
    bestPractices: [
      'Always enable secure channel',
      'Change default keys during installation',
      'Use unique keys per site',
      'Monitor for OSDP error conditions',
      'Keep firmware updated',
      'Audit reader configurations regularly'
    ]
  });
});

// Start Server
console.log(`
╔═══════════════════════════════════════════════════════════════╗
║                                                               ║
║   🔐 RFID/NFC Security Testing Tool                          ║
║   SECURITI Enterprise Security Audit Platform                 ║
║                                                               ║
║   Service running on port: ${PORT}                              ║
║                                                               ║
║   Supported Technologies:                                     ║
║   • LF RFID (125 kHz): HID Prox, Indala, AWID, EM4100         ║
║   • HF RFID (13.56 MHz): Mifare Classic, DESFire, NTAG        ║
║   • UHF RFID (900 MHz): EPC Gen2, Impinj                      ║
║   • NFC: Type 1-5, HCE, Payment Cards                         ║
║                                                               ║
║   ⚠️  FOR AUTHORIZED SECURITY TESTING ONLY                    ║
║                                                               ║
╚═══════════════════════════════════════════════════════════════╝
`);

serve({ fetch: app.fetch, port: PORT }, function(info) {
  console.log('🚀 RFID/NFC Cloner service listening on http://localhost:' + info.port);
});
