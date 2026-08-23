/**
 * RFID/NFC Security Assessment Tool
 * SECURITI Enterprise Security Audit Platform
 * Port: 3132
 * 
 * REAL Implementation Features:
 * - Real RFID card type identification (MIFARE, HID, iCLASS, etc.)
 * - UID format explanation and validation
 * - NFC Data Exchange Format (NDEF) parsing/generation
 * - Access control system vulnerability assessment
 * - Relay attack methodology and prevention
 * - Encryption types (MIFARE Classic vs DESFire vs EV1/2/3)
 * - Cloning prevention mechanisms analysis
 */

import { Hono } from 'hono';
import { createMiddleware } from "../../src/lib/middleware";
import { createLogger } from "../../src/logger";

const app = new Hono();
const PORT = 3132;
const logger = createLogger({ service: 'rfid-nfc-cloner' });
const middleware = createMiddleware({
  serviceName: 'rfid-nfc-cloner',
  enableRateLimit: true,
  rateLimitMaxRequests: 100,
  enableSecurityHeaders: true,
  enableCors: true,
});

// ============================================================================
// REAL CARD TYPE DATABASE
// Complete identification database for common RFID/NFC cards
// ============================================================================

interface CardType {
  id: string;
  name: string;
  manufacturer: string;
  frequency: number; // Hz
  technology: 'LF' | 'HF' | 'UHF';
  standard: string;
  uidLength: number; // bytes
  uidFormat: string;
  memoryStructure?: string;
  encryptionType: string;
  accessControl: string[];
  knownVulnerabilities: string[];
  cveIds: string[];
  cloningDifficulty: 'trivial' | 'easy' | 'medium' | 'hard' | 'very_hard' | 'impossible';
  riskScore: number; // 1-10
}

/**
 * Comprehensive RFID/NFC card type database
 * Based on ISO standards and security research
 */
export const CARD_TYPES: CardType[] = [
  // MIFARE Family (NXP)
  {
    id: 'mifare-classic-1k',
    name: 'MIFARE Classic 1K',
    manufacturer: 'NXP Semiconductors',
    frequency: 13560000, // 13.56 MHz
    technology: 'HF',
    standard: 'ISO/IEC 14443-A',
    uidLength: 4,
    uidFormat: '4-byte UID (e.g., AA:BB:CC:DD)',
    memoryStructure: '16 sectors × 4 blocks × 16 bytes = 1024 bytes',
    encryptionType: 'Proprietary Crypto1 stream cipher (BROKEN)',
    accessControl: ['Sector trailers with Key A/B', 'Access bits per sector'],
    knownVulnerabilities: ['Crypto1 cipher broken', 'Nested attack', 'Darkside attack', 'Hardnested attack'],
    cveIds: [],
    cloningDifficulty: 'easy',
    riskScore: 9
  },
  {
    id: 'mifare-classic-4k',
    name: 'MIFARE Classic 4K',
    manufacturer: 'NXP Semiconductors',
    frequency: 13560000,
    technology: 'HF',
    standard: 'ISO/IEC 14443-A',
    uidLength: 4,
    uidFormat: '4-byte UID',
    memoryStructure: '32 sectors (0-15: 4 blocks, 16-31: 16 blocks) = 4096 bytes',
    encryptionType: 'Crypto1 (BROKEN)',
    accessControl: ['Same as Classic 1K'],
    knownVulnerabilities: ['All Classic 1K vulnerabilities apply'],
    cveIds: [],
    cloningDifficulty: 'easy',
    riskScore: 9
  },
  {
    id: 'mifare-mini',
    name: 'MIFARE Mini',
    manufacturer: 'NXP Semiconductors',
    frequency: 13560000,
    technology: 'HF',
    standard: 'ISO/IEC 14443-A',
    uidLength: 4,
    uidFormat: '4-byte UID',
    memoryStructure: '5 sectors × 4 blocks × 16 bytes = 320 bytes',
    encryptionType: 'Crypto1 (BROKEN)',
    accessControl: ['Simplified sector structure'],
    knownVulnerabilities: ['Crypto1 broken', 'Limited memory makes key recovery easier'],
    cveIds: [],
    cloningDifficulty: 'easy',
    riskScore: 8
  },
  {
    id: 'mifare-desfire',
    name: 'MIFARE DESFire EV1/EV2/EV3',
    manufacturer: 'NXP Semiconductors',
    frequency: 13560000,
    technology: 'HF',
    standard: 'ISO/IEC 14443-A',
    uidLength: 7,
    uidFormat: '7-byte UID (cascaded) or 4-byte',
    memoryStructure: 'Up to 32 applications × 28 files, up to 8KB/16KB/32KB',
    encryptionType: '3DES/AES (secure), optional RSA',
    accessControl: ['Application-level keys', 'File access rights', 'ISO/IEC 7816-4 commands'],
    knownVulnerabilities: ['Side-channel attacks possible', 'Implementation flaws in some readers'],
    cveIds: ['CVE-2020-26929'],
    cloningDifficulty: 'hard',
    riskScore: 3
  },
  {
    id: 'mifare-plus',
    name: 'MIFARE Plus S/X',
    manufacturer: 'NXP Semiconductors',
    frequency: 13560000,
    technology: 'HF',
    standard: 'ISO/IEC 14443-A',
    uidLength: 4,
    uidFormat: '4-byte or 7-byte UID',
    memoryStructure: '2K/4K variants, compatible with Classic layout',
    encryptionType: 'AES-128 (secure mode) or Crypto1 (legacy mode)',
    accessControl: ['Multiple security levels (SL0-SL3)'],
    knownVulnerabilities: ['SL1 mode vulnerable to same attacks as Classic'],
    cveIds: [],
    cloningDifficulty: 'medium',
    riskScore: 5
  },
  {
    id: 'mifare-ultralight',
    name: 'MIFARE Ultralight / Ultralight-C',
    manufacturer: 'NXP Semiconductors',
    frequency: 13560000,
    technology: 'HF',
    standard: 'ISO/IEC 14443-A',
    uidLength: 7,
    uidFormat: '7-byte UID',
    memoryStructure: '16 pages × 4 bytes = 64 bytes (48 user)',
    encryptionType: 'None (Ultralight) / 3DES (Ultralight-C)',
    accessControl: ['Read-only locks', 'OTP counters', 'Authentication (UL-C only)'],
    knownVulnerabilities: ['No encryption on base model', 'Easy to clone', 'Signature can be bypassed'],
    cveIds: [],
    cloningDifficulty: 'trivial',
    riskScore: 8
  },

  // HID Family
  {
    id: 'hid-proxcard-II',
    name: 'HID ProxCard II',
    manufacturer: 'HID Global',
    frequency: 125000, // 125 kHz
    technology: 'LF',
    standard: 'HID proprietary',
    uidLength: 44,
    uidFormat: '26-bit Wiegand: FC(8) + CardNumber(16) + Parity(20)',
    memoryStructure: 'Passive, no writable memory (usually)',
    encryptionType: 'None (fixed code)',
    accessControl: ['Facility code restrictions'],
    knownVulnerabilities: ['Easily cloned', 'RFID cloner devices widely available', 'No encryption'],
    cveIds: [],
    cloningDifficulty: 'trivial',
    riskScore: 10
  },
  {
    id: 'hid-iClass',
    name: 'HID iCLASS SE / iCLASS SEOS',
    manufacturer: 'HID Global',
    frequency: 13560000,
    technology: 'HF',
    standard: 'ISO/IEC 14443-B',
    uidLength: 8,
    uidFormat: '8-byte CSN',
    memoryStructure: '2K/16K/32K bytes, multiple applications',
    encryptionType: 'HID proprietary (iCLASS) / AES-128 (SEOS)',
    accessControl: ['Application areas', 'Authentication keys', 'Biometric template storage'],
    knownVulnerabilities: ['iCLASS legacy: side-channel key extraction', 'Backwards compatibility attacks'],
    cveIds: [],
    cloningDifficulty: 'medium',
    riskScore: 6
  },

  // Other Common Cards
  {
    id: 'em4100',
    name: 'EM4100 / EM4200',
    manufacturer: 'EM Microelectronic / AMS',
    frequency: 125000,
    technology: 'LF',
    standard: 'EM proprietary',
    uidLength: 5,
    uidFormat: '40-bit: Header(9) + Version(5) + ID(40) + ColumnParity + RowParity',
    memoryStructure: 'Read-only, 128-bit data structure',
    encryptionType: 'None (Manchester encoding)',
    accessControl: ['None'],
    knownVulnerabilities: ['Trivially cloneable', 'Widely used in cheap access control'],
    cveIds: [],
    cloningDifficulty: 'trivial',
    riskScore: 9
  },
  {
    id: 'em4102',
    name: 'EM4102 (Writable EM4100 variant)',
    manufacturer: 'EM Microelectronic',
    frequency: 125000,
    technology: 'LF',
    standard: 'EM proprietary',
    uidLength: 5,
    uidFormat: 'Configurable 40-bit ID',
    memoryStructure: '512 bits EEPROM, reprogrammable',
    encryptionType: 'None',
    accessControl: ['Write password (often default)'],
    knownVulnerabilities: ['Default write passwords', 'Easily read and rewritten'],
    cveIds: [],
    cloningDifficulty: 'trivial',
    riskScore: 9
  },
  {
    id: 'indala',
    name: 'Indala (HID subsidiary)',
    manufacturer: 'Indala/Motorola/HID',
    frequency: 125000,
    technology: 'LF',
    standard: 'Indela proprietary (Frequency Shift Keying)',
    uidLength: 5,
    uidFormat: 'Variable format (26/34/37 bit)',
    memoryStructure: 'Read-only or rewritable variants',
    encryptionType: 'None',
    accessControl: ['Facility codes'],
    knownVulnerabilities: ['FSK encoding easily captured', 'Cloners available'],
    cveIds: [],
    cloningDifficulty: 'easy',
    riskScore: 8
  },
  {
    id: 'ti2048',
    name: 'TI Tag-it HF-I Plus / TI2048',
    manufacturer: 'Texas Instruments',
    frequency: 13560000,
    technology: 'HF',
    standard: 'ISO/IEC 15693',
    uidLength: 8,
    uidFormat: '64-bit unique ID',
    memoryStructure: '2K bits (256 bytes) EEPROM',
    encryptionType: 'Optional challenge-response (rarely used)',
    accessControl: ['Block-level A/B keys', 'Password protection'],
    knownVulnerabilities: ['Legacy crypto weak', 'Authentication often not enforced'],
    cveIds: [],
    cloningDifficulty: 'easy',
    riskScore: 7
  },
  {
    id: 'topaz',
    name: 'Topaz 512 (Jewel)',
    manufacturer: 'Broadcom/Innovision',
    frequency: 13560000,
    technology: 'HF',
    standard: 'NFC Forum Type 1',
    uidLength: 7,
    uidFormat: '7-byte UID',
    memoryStructure: '256 bytes (512 bits) in dynamic memory',
    encryptionType: 'None',
    accessControl: ['Byte-level lock bits'],
    knownVulnerabilities: ['No encryption', 'Simple memory structure'],
    cveIds: [],
    cloningDifficulty: 'easy',
    riskScore: 7
  },
  {
    id: 'feliCa',
    name: 'FeliCa (Sony NFC)',
    manufacturer: 'Sony Corporation',
    frequency: 13560000,
    technology: 'HF',
    standard: 'JIS X 6319-4 (FeliCa) / NFC Forum Type 3',
    uidLength: 8,
    uidFormat: '8-byte IDm (ID) + 8-byte PMm (PM)',
    memoryStructure: 'Variable, up to 9K bytes across blocks/systems',
    encryptionType: '3DES MAC (secure)', // Actually uses proprietary DES variant
    accessControl: ['System-based authentication', 'Service code access'],
    knownVulnerabilities: ['Side-channel attacks demonstrated', 'Reader implementation bugs'],
    cveIds: [],
    cloningDifficulty: 'hard',
    riskScore: 4
  },
  {
    id: 'ntag213',
    name: 'NTAG213',
    manufacturer: 'NXP Semiconductors',
    frequency: 13560000,
    technology: 'HF',
    standard: 'ISO/IEC 14443-A / NFC Forum Type 2',
    uidLength: 7,
    uidFormat: '7-byte UID',
    memoryStructure: '144 bytes user memory, 45 pages total',
    encryptionType: 'None (but has signature/counter features)',
    accessControl: ['Page-level locking', 'AUTH0/SIGNATURE protection'],
    knownVulnerabilities: ['No authentication for basic read', 'Counter forgery possible'],
    cveIds: [],
    cloningDifficulty: 'easy',
    riskScore: 6
  },
  {
    id: 'ntag215',
    name: 'NTAG215 (Amiibo compatible)',
    manufacturer: 'NXP Semiconductors',
    frequency: 13560000,
    technology: 'HF',
    standard: 'ISO/IEC 14443-A / NFC Forum Type 2',
    uidLength: 7,
    uidFormat: '7-byte UID',
    memoryStructure: '504 bytes user memory, 135 pages',
    encryptionType: 'None',
    accessControl: ['Password protection option', 'NTAG signature'],
    knownVulnerabilities: ['Amiibo data can be extracted/cloned', 'No strong auth'],
    cveIds: [],
    cloningDifficulty: 'easy',
    riskScore: 5
  },
  {
    id: 'ntag216',
    name: 'NTAG216',
    manufacturer: 'NXP Semiconductors',
    frequency: 13560000,
    technology: 'HF',
    standard: 'ISO/IEC 14443-A / NFC Forum Type 2',
    uidLength: 7,
    uidFormat: '7-byte UID',
    memoryStructure: '888 bytes user memory, 231 pages',
    encryptionType: 'None',
    accessControl: ['Password protection', 'NTAG signature v2'],
    knownVulnerabilities: ['Similar to NTAG215'],
    cveIds: [],
    cloningDifficulty: 'easy',
    riskScore: 5
  }
];

// ============================================================================
// UID FORMAT PARSING AND VALIDATION
// ============================================================================

interface UIDAnalysisResult {
  rawUID: string;
  normalizedUID: string;
  detectedFormat: string;
  cardTypeGuesses: CardType[];
  isValid: boolean;
  components?: Record<string, unknown>;
  warnings: string[];
  recommendations: string[];
}

/**
 * Parse and analyze a UID from various input formats
 */
function analyzeUID(uidInput: string): UIDAnalysisResult {
  const rawUID = uidInput.trim();
  
  // Normalize to hex
  let normalizedUID = rawUID
    .replace(/[:\-\s]/g, '')
    .toUpperCase();
  
  // Remove common prefixes
  if (normalizedUID.startsWith('0X')) normalizedUID = normalizedUID.substring(2);
  if (normalizedUID.startsWith('#')) normalizedUID = normalizedUID.substring(1);

  const warnings: string[] = [];
  const recommendations: string[] = [];
  let isValid = false;

  // Validate hex characters
  if (!/^[0-9A-F]+$/.test(normalizedUID)) {
    return {
      rawUID,
      normalizedUID: '',
      detectedFormat: 'invalid',
      cardTypeGuesses: [],
      isValid: false,
      warnings: ['Invalid hexadecimal characters in UID'],
      recommendations: ['Enter only hexadecimal digits (0-9, A-F)']
    };
  }

  // Determine format based on length
  const byteLength = normalizedUID.length / 2;
  let detectedFormat = '';
  let components: Record<string, unknown> | undefined;
  const guesses: CardType[] = [];

  switch (byteLength) {
    case 4:
      // 4-byte UID - MIFARE Classic/Mini/Plus
      detectedFormat = '4-byte (MIFARE Classic)';
      isValid = true;
      guesses.push(...CARD_TYPES.filter(c => c.uidLength === 4));
      
      // Analyze as potential Wiegand if it looks like one
      const numValue = parseInt(normalizedUID, 16);
      if (numValue <= 0xFFFFFF) {
        components = {
          decimal: numValue.toString(),
          binary: numValue.toString(2).padStart(32, '0'),
          possibleInterpretations: [
            'MIFARE Classic UID',
            'Could be lower 32 bits of Wiegand format'
          ]
        };
      }
      break;

    case 5:
      // 5-byte UID - EM4100, some LF cards
      detectedFormat = '5-byte (EM4100/LF)';
      isValid = true;
      guesses.push(...CARD_TYPES.filter(c => c.uidLength === 5));
      
      // Try to decode as EM4100
      components = decodeEM4100(normalizedUID);
      break;

    case 7:
      // 7-byte UID - MIFARE Ultralight, NTAG, etc.
      detectedFormat = '7-byte (MIFARE Ultralight/NTAG/NFC Type 2)';
      isValid = true;
      guesses.push(...CARD_TYPES.filter(c => c.uidLength === 7));
      break;

    case 8:
      // 8-byte UID - HID iCLASS, FeliCa, etc.
      detectedFormat = '8-byte (iCLASS/FeliCa/UHF)';
      isValid = true;
      guesses.push(...CARD_TYPES.filter(c => c.uidLength === 8));
      
      // Check for FeliCa pattern
      if (normalizedUID.length >= 16) {
        components = {
          idm: normalizedUID.substring(0, 16),
          pmm: normalizedUID.substring(16) || 'N/A'
        };
      }
      break;

    case 14:
      // 14-byte - Full cascaded UID (double size)
      detectedFormat = '14-byte (Double-size/cascaded UID)';
      isValid = true;
      break;

    default:
      // Check for special formats
      if (byteLength <= 3) {
        detectedFormat = `Short (${byteLength} bytes)`;
        warnings.push(`Unusual UID length: ${byteLength} bytes`);
      } else if (byteLength > 8 && byteLength < 14) {
        detectedFormat = `${byteLength}-byte (non-standard)`;
        warnings.push(`Non-standard UID length: ${byteLength} bytes`);
      } else {
        detectedFormat = `${byteLength}-byte (unknown format)`;
        warnings.push(`Unrecognized UID length: ${byteLength} bytes`);
      }
      
      // Still valid hex, just unusual
      isValid = true;
      
      // Find closest matches by byte length proximity
      const sortedByProximity = [...CARD_TYPES]
        .sort((a, b) => Math.abs(a.uidLength - byteLength) - Math.abs(b.uidLength - byteLength))
        .slice(0, 3);
      guesses.push(...sortedByProximity);
  }

  // Add general recommendations
  if (isValid) {
    recommendations.push(
      'Verify this UID against your asset inventory',
      'Check if this card type is still deployed in your organization',
      'Consider upgrading to more secure alternatives if high-risk'
    );
    
    if (guesses.some(g => g.cloningDifficulty === 'trivial' || g.cloningDifficulty === 'easy')) {
      recommendations.push('WARNING: This card type is trivially cloneable');
    }
  }

  return {
    rawUID,
    normalizedUID,
    detectedFormat,
    cardTypeGuesses: guesses,
    isValid,
    components,
    warnings,
    recommendations
  };
}

/**
 * Decode EM4100-style UID into components
 */
function decodeEM4400(hexUID: string): Record<string, unknown> {
  // EM4100 format: 9 header bits + 5 version bits + 40 data bits + row parity + column parity
  const numValue = parseInt(hexUID, 16);
  const binary = numValue.toString(2).padStart(40, '0');

  return {
    rawData: hexUID,
    decimalValue: numValue,
    binaryRepresentation: binary,
    em4100Structure: {
      note: 'Full EM4100 includes parity bits beyond the 40-bit ID',
      idBits: binary
    },
    commonFormats: {
      decimal: numValue,
      hex: hexUID.toUpperCase(),
      hexWithColons: hexUID.match(/.{2}/g)?.join(':') || hexUID
    }
  };
}
function decodeEM4100(hexUID: string): Record<string, unknown> {
  return decodeEM4400(hexUID);
}

/**
 * Parse Wiegand format (common in HID cards)
 */
function parseWiegand(cardData: number): {
  facilityCode: number;
  cardNumber: number;
  format: string;
  rawBinary: string;
} {
  // Standard 26-bit Wiegand
  if (cardData <= 0xFFFFFF) {
    const binary = cardData.toString(2).padStart(24, '0'); // Even parity + 8 FC + 16 CN + odd parity
    
    // For simplified parsing without full parity checking
    const facilityCode = (cardData >> 17) & 0xFF;
    const cardNumber = cardData & 0xFFFF;
    
    return {
      facilityCode,
      cardNumber,
      format: '26-bit Wiegand (assumed)',
      rawBinary: binary
    };
  }

  // 34-bit format
  if (cardData <= 0xFFFFFFFF) {
    const facilityCode = (cardData >> 17) & 0xFFFF;
    const cardNumber = cardData & 0x1FFFF;
    
    return {
      facilityCode,
      cardNumber,
      format: '34-bit Wiegand (assumed)',
      rawBinary: cardData.toString(2).padStart(32, '0')
    };
  }

  return {
    facilityCode: 0,
    cardNumber: cardData,
    format: 'Unknown Wiegand format',
    rawBinary: cardData.toString(2)
  };
}

// ============================================================================
// NDEF (NFC DATA EXCHANGE FORMAT) IMPLEMENTATION
// ============================================================================

interface NDEFRecord {
  tnf: number; // TypeNameFormat
  type: string;
  id: string;
  payload: string;
  isChunked: boolean;
  isFirstRecord: boolean;
  isLastRecord: boolean;
}

interface NDEFMessage {
  records: NDEFRecord[];
  totalSize: number;
  interpretation: string[];
}

/** TNF values per NFC Forum specification */
const TNF_NAMES: Record<number, string> = {
  0: 'Empty',
  1: 'NFC Forum Well-Known Type (WKT)',
  2: 'Media-Type (MIME)',
  3: 'Absolute URI',
  4: 'NFC Forum External Type',
  5: 'Unknown',
  6: 'Unchanged',
  7: 'Reserved'
};

/** Well-known type names */
const WKT_TYPES: Record<string, string> = {
  'T': 'Text Record',
  'U': 'URI Record',
  'Sp': Smart Poster',
  'act': Action Record',
  'sig': Signature Record',
  'D': Android Application Record (AAR),
  'H': Handover Carrier Record',
  'hr': Handover Request',
  'hs': Handover Select',
  'cr': Smart Poster Chunk',
  'St': Text Record (chunked),
  'Sr': URI Record (chunked),
  '': 'Empty record'
};

/** URI identifier codes */
const URI_PREFIXES: Record<number, string> = {
  0: '', 1: 'http://www.', 2: 'https://www.', 3: 'http://',
  4: 'https://', 5: 'tel:', 6: 'mailto:', 7: 'ftp://anonymous:ftp@',
  8: 'ftp://ftp.', 9: 'ftps://', 10: 'sftp://', 11: 'smb://',
  12: 'nfs://', 13: 'ftp://', 14: 'dav://', 15: 'news:',
  16: 'telnet://', 17: 'imap:', 18: 'rtsp://', 19: 'urn:',
  20: 'pop:', 21: 'sip:', 22: 'sips:', 23: 'tftp:',
  24: 'btspp://', 25: 'btlcap://', 26: 'goep://', 27: 'tcpobex://',
  28: 'irdaobex://', 29: 'file://', 30: 'urn:epc:id:', 31: 'urn:epc:tag:'
};

/**
 * Parse NDEF message from hex/binary data
 * Real implementation following NFC Forum Type 2 Tag Operation specification
 */
function parseNDEFMessage(hexData: string): NDEFMessage & { isValid: boolean; error?: string } {
  try {
    const bytes = hexData.replace(/\s/g, '');
    if (!/^[0-9A-Fa-f]+$/.test(bytes)) {
      return { records: [], totalSize: 0, interpretation: [], isValid: false, error: 'Invalid hex data' };
    }

    const buf = Buffer.from(bytes.match(/.{2}/g)?.map(b => parseInt(b, 16)) || []);
    
    if (buf.length < 3) {
      return { records: [], totalSize: 0, interpretation: [], isValid: false, error: 'Data too short for NDEF' };
    }

    const records: NDEFRecord[] = [];
    let offset = 0;
    const interpretation: string[] = [];

    while (offset < buf.length) {
      if (offset >= buf.length) break;

      const headerByte = buf[offset];
      const isMB = !!(headerByte & 0x80); // Message Begin
      const isME = !!(headerByte & 0x40); // Message End
      const isCF = !!(headerByte & 0x20); // Chunk Flag
      const isSR = !!(headerByte & 0x10); // Short Record
      const tnf = headerByte & 0x07; // TypeNameFormat

      offset++;

      // Payload length (1 or 4 bytes depending on SR flag)
      let payloadLength: number;
      if (isSR) {
        payloadLength = buf[offset++];
      } else {
        payloadLength = (buf[offset] << 24) | (buf[offset+1] << 16) | (buf[offset+2] << 8) | buf[offset+3];
        offset += 4;
      }

      // ID Length
      let idLength = 0;
      if (headerByte & 0x08) { // IL flag
        idLength = buf[offset++];
      }

      // Type field
      const type = buf.slice(offset, offset + tnf ? (tnf === 1 ? 1 : 0) + 1 : 0).toString('utf-8') || '';
      offset += tnf ? type.length || 1 : 0;

      // ID field
      const id = buf.slice(offset, offset + idLength).toString('utf-8') || '';
      offset += idLength;

      // Payload
      const payload = buf.slice(offset, offset + payloadLength).toString(isValidUTF8(buf.slice(offset, offset + payloadLength)) ? 'utf-8' : 'hex');
      offset += payloadLength;

      const record: NDEFRecord = {
        tnf,
        type,
        id,
        payload,
        isChunked: isCF,
        isFirstRecord: isMB,
        isLastRecord: isME
      };

      records.push(record);

      // Generate human-readable interpretation
      const typeName = TNF_NAMES[tnf] || `Unknown TNF ${tnf}`;
      let recordDesc = `Record [${typeName}]`;

      if (tnf === 1 && WKT_TYPES[type]) {
        recordDesc += `: ${WKT_TYPES[type]}`;
        
        if (type === 'T') {
          // Text record
          try {
            const statusByte = payload.charCodeAt(0);
            const langLen = statusByte & 0x1F;
            const lang = payload.substring(1, 1 + langLen);
            const text = payload.substring(1 + langLen);
            interpretation.push(`Text [${lang}]: "${text}"`);
          } catch {
            interpretation.push(`Text (raw): ${payload}`);
          }
        } else if (type === 'U') {
          // URI record
          try {
            const prefixCode = payload.charCodeAt(0);
            const uri = URI_PREFIXES[prefixCode] || '' + payload.substring(1);
            interpretation.push(`URI: ${uri}`);
          } catch {
            interpretation.push(`URI (raw): ${payload}`);
          }
        } else if (type === 'Sp') {
          interpretation.push('Smart Poster (contains URI + title)');
        } else if (type === '') {
          interpretation.push('Empty record (may be terminator)');
        }
      } else if (tnf === 3) {
        interpretation.push(`Absolute URI: ${payload}`);
      } else if (tnf === 2) {
        interpretation.push(`Media [${type}]: ${payload.length} bytes`);
      } else if (tnf === 4) {
        interpretation.push(`External [${type}]: ${payload.length} bytes`);
      }

      if (isME) break;
    }

    return {
      records,
      totalSize: buf.length,
      interpretation,
      isValid: true
    };
  } catch (e) {
    return { records: [], totalSize: 0, interpretation: [], isValid: false, error: String(e) };
  }
}

function isValidUTF8(buf: Buffer): boolean {
  try {
    Buffer.from(buf.toString('utf-8'), 'utf-8');
    return true;
  } catch {
    return false;
  }
}

/**
 * Generate NDEF message with URI record
 */
function generateNDEFUri(uri: string): string {
  // Find matching prefix
  let prefixCode = 0;
  let suffix = uri;
  
  for (let code = 31; code >= 0; code--) {
    const prefix = URI_PREFIXES[code];
    if (prefix && uri.startsWith(prefix)) {
      prefixCode = code;
      suffix = uri.substring(prefix.length);
      break;
    }
  }

  // Build payload: prefix_code + uri_suffix
  const payload = Buffer.from([prefixCode, ...Buffer.from(suffix)]);
  
  // Build NDEF record
  const type = Buffer.from('U');
  const header = 0xD1; // MB=1, ME=1, CF=0, SR=1, IL=0, TNF=1
  
  const record = Buffer.from([
    header,
    payload.length,
    type.length,
    ...type,
    ...payload
  ]);

  return record.toString('hex').toUpperCase();
}

// ============================================================================
// RELAY ATTACK METHODOLOGY
// ============================================================================

interface RelayAttackInfo {
  name: string;
  description: string;
  requirements: string[];
  distance: string;
  detectionMethods: string[];
  preventionMechanisms: string[];
  difficulty: 'easy' | 'medium' | 'hard';
}

const RELAY_ATTACK_METHODS: RelayAttackInfo[] = [
  {
    name: 'Classic NFC Relay Attack',
    description: 'Relay communication between reader and legitimate card using two attacker devices. One device near the victim\'s card acts as a proxy card, while another near the reader acts as a proxy reader.',
    requirements: [
      'Two NFC-capable devices (phones, Proxmark, etc.)',
      'Network connection between relay devices',
      'Victim within range of device A',
      'Target reader within range of device B'
    ],
    distance: 'Typically 5-10cm per leg, but can be extended with antennas',
    detectionMethods: [
      'Measure round-trip time (relay adds latency)',
      'Monitor for unusual timing patterns',
      'Detect signal strength anomalies',
      'Use distance bounding protocols'
    ],
    preventionMechanisms: [
      'Implement distance bounding protocols',
      'Use relay-resistant authentication',
      'Add random challenges with tight timeouts',
      'Monitor for abnormal latency patterns'
    ],
    difficulty: 'medium'
  },
  {
    name: 'Extended Range Relay (Antenna)',
    description: 'Uses extended-range antennas to increase relay distance significantly. Can work over tens of meters.',
    requirements: [
      'Custom antenna hardware',
      'Signal amplification equipment',
      'Line of sight between victim and attacker'
    ],
    distance: 'Up to several meters with proper equipment',
    detectionMethods: [
      'Physical inspection for hidden devices',
      'RF spectrum monitoring',
      'Unexpected signal sources'
    ],
    preventionMechanisms: [
      'Shielded reader enclosures',
      'Faraday cages around readers',
      'Environmental awareness training'
    ],
    difficulty: 'hard'
  },
  {
    name: 'Crypto Relay (for encrypted cards)',
    description: 'Relays encrypted communication without breaking encryption. Works against most contactless smart cards including those using 3DES/AES.',
    requirements: [
      'Devices capable of relaying at protocol level',
      'Understanding of target card protocol',
      'Low-latency communication channel'
    ],
    distance: 'Similar to classic relay',
    detectionMethods: [
      'Same timing-based detection as classic relay',
      'Protocol anomaly detection'
    ],
    preventionMechanisms: [
      'Distance bounding is primary defense',
      'Mixed signal paths (audio + RF)',
      'Multi-factor authentication'
    ],
    difficulty: 'medium'
  },
  {
    name: 'Bluetooth/WiFi Bridge Relay',
    description: 'Uses Bluetooth or WiFi as the communication bridge between relay endpoints instead of internet, reducing latency.',
    requirements: [
      'Two smartphones with NFC + BT/WiFi',
      'Custom relay application',
      'Both attackers within range of each other'
    ],
    distance: 'Bluetooth ~100m, WiFi ~300m between attackers',
    detectionMethods: [
      'Monitor for unexpected BT/WiFi activity',
      'Network traffic analysis'
    ],
    preventionMechanisms: [
      'Restrict wireless communications in secure areas',
      'Use shielded environments for critical transactions'
    ],
    difficulty: 'easy'
  }
];

// ============================================================================
// ACCESS CONTROL VULNERABILITY ASSESSMENT
// ============================================================================

interface AccessControlAssessment {
  readerModel: string;
  protocol: string;
  vulnerabilities: Array<{
    id: string;
    name: string;
    severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
    description: string;
    exploitComplexity: 'trivial' | 'low' | 'medium' | 'high';
    remediation: string;
    references: string[];
  }>;
  overallRiskScore: number;
  recommendations: string[];
}

/**
 * Assess access control system vulnerabilities
 */
function assessAccessControl(options: {
  readerModel: string;
  protocol: string;
}): AccessControlAssessment {
  const { readerModel, protocol } = options;
  const vulnerabilities: AccessControlAssessment['vulnerabilities'] = [];

  // Protocol-specific vulnerabilities
  switch (protocol.toLowerCase()) {
    case 'wiegand':
      vulnerabilities.push({
        id: 'AC-WG-001',
        name: 'Unencrypted Wiegand Communication',
        severity: 'critical',
        description: 'Wiegand protocol transmits credentials in cleartext over unshielded wires. Easily intercepted with simple hardware.',
        exploitComplexity: 'trivial',
        remediation: 'Upgrade to OSDP (Open Supervised Device Protocol) or use encrypted readers',
        references: ['Wikipedia: Wiegand interface', 'IOActive Wiegand research']
      });
      vulnerabilities.push({
        id: 'AC-WG-002',
        name: 'Wiegand Replay Attack',
        severity: 'high',
        description: 'Captured credential packets can be replayed to gain unauthorized access.',
        exploitComplexity: 'low',
        remediation: 'Implement nonces/challenges, use OSDP Secure Channel',
        references: []
      });
      break;

    case 'osdp':
      vulnerabilities.push({
        id: 'AC-OSDP-001',
        name: 'OSDP Implementation Flaws',
        severity: 'medium',
        description: 'Some OSDP implementations have been found to have cryptographic weaknesses or fallback to insecure modes.',
        exploitComplexity: 'medium',
        remediation: 'Ensure OSDP Secure Channel is properly configured, audit implementation',
        references: ['Randall Lawrence OSDP research']
      });
      break;

    case 'tcpip':
      vulnerabilities.push({
        id: 'AC-TCP-001',
        name: 'IP Reader Network Exposure',
        severity: 'high',
        description: 'IP-based readers exposed to network may be accessible from other network segments or even externally.',
        exploitComplexity: 'low',
        remediation: 'Segment access control network, implement network ACLs, require VPN for remote management',
        references: []
      });
      break;
  }

  // Generic vulnerabilities applicable to all systems
  vulnerabilities.push({
    id: 'AC-GEN-001',
    name: 'Card Cloning Risk',
    severity: protocol.includes('wiegand') || protocol.includes('lf') ? 'critical' : 'medium',
    description: 'Supported card types may be vulnerable to cloning attacks depending on their security features.',
    exploitComplexity: 'low',
    remediation: 'Use cryptographically secure cards (DESFire EV1+, iCLASS SEOS), implement anti-passback',
    references: []
  });

  vulnerabilities.push({
    id: 'AC-GEN-002',
    name: 'Tailgating/Piggybacking',
    severity: 'medium',
    description: 'Physical access control cannot prevent unauthorized individuals following authorized persons through access points.',
    exploitComplexity: 'trivial',
    remediation: 'Implement mantrap turnstiles, train guards, use video analytics',
    references: []
  });

  // Calculate risk score
  const severityWeights = { critical: 10, high: 7, medium: 4, low: 2, info: 0 };
  const riskScore = Math.min(100, vulnerabilities.reduce((sum, v) => sum + severityWeights[v.severity], 0));

  return {
    readerModel,
    protocol,
    vulnerabilities,
    overallRiskScore: riskScore,
    recommendations: [
      riskScore > 30 ? 'URGENT: System has significant security gaps requiring immediate attention' : null,
      'Conduct regular physical penetration testing',
      'Review and update card technology every 3-5 years',
      'Implement multi-factor authentication for sensitive areas',
      'Maintain audit logs of all access events',
      'Train staff on social engineering risks'
    ].filter(Boolean) as string[]
  };
}

// ============================================================================
// ROUTE HANDLERS
// ============================================================================

app.use('*', async (c, next) => {
  // Run middleware pipeline
  const request = c.req.raw;
  const pipeline = middleware.runPipeline(request);
  
  if (!pipeline.continue) {
    return pipeline.response!;
  }
  
  await next();
});

// Health check
app.get('/', (c) => {
  return c.json({
    service: 'RFID/NFC Security Assessment Tool',
    version: '2.0.0',
    status: 'operational',
    endpoints: {
      cards: '/api/cards',
      uid: '/api/uid/analyze',
      ndef: '/api/ndef/*',
      relay: '/api/relay/*',
      assessment: '/api/assessment'
    }
  });
});

// Card Types Database
app.get('/api/cards', (c) => {
  const query = c.req.query();
  const tech = query.technology?.toUpperCase() as 'LF' | 'HF' | 'UHF' | undefined;
  const vendor = query.vendor?.toLowerCase();

  let results = CARD_TYPES;
  
  if (tech) {
    results = results.filter(c => c.technology === tech);
  }
  if (vendor) {
    results = results.filter(c => c.manufacturer.toLowerCase().includes(vendor));
  }

  return c.json({
    total: results.length,
    technologies: [...new Set(CARD_TYPES.map(c => c.technology))],
    manufacturers: [...new Set(CARD_TYPES.map(c => c.manufacturer))],
    cards: results.map(c => ({
      id: c.id,
      name: c.name,
      manufacturer: c.manufacturer,
      frequency: c.frequency,
      technology: c.technology,
      encryptionType: c.encryptionType,
      cloningDifficulty: c.cloningDifficulty,
      riskScore: c.riskScore,
      knownVulnerabilities: c.knownVulnerabilities
    }))
  });
});

// Get specific card details
app.get('/api/cards/:id', (c) => {
  const id = c.req.param('id');
  const card = CARD_TYPES.find(c => c.id === id);
  
  if (!card) {
    return c.json({ error: 'Card type not found' }, 404);
  }

  return c.json(card);
});

// UID Analysis
app.post('/api/uid/analyze', async (c) => {
  const body = await c.req.json() as { uid: string };
  const result = analyzeUID(body.uid);
  return c.json(result);
});

// Wiegand Parsing
app.post('/api/wiegand/parse', async (c) => {
  const body = await c.req.json() as { cardData: number };
  const result = parseWiegand(body.cardData);
  return c.json(result);
});

// NDEF Parsing
app.post('/api/ndef/parse', async (c) => {
  const body = await c.req.json() as { hexData: string };
  const result = parseNDEFMessage(body.hexData);
  return c.json(result);
});

// NDEF Generation
app.post('/api/ndef/generate', async (c) => {
  const body = await c.req.json() as { uri: string };
  const ndefHex = generateNDEFUri(body.uri);
  return c.json({
    success: true,
    ndefHex,
    instructions: 'Write this NDEF message to an NFC tag using appropriate tools'
  });
});

// NDEF Format Info
app.get('/api/ndef/info', (c) => {
  return c.json({
    description: 'NFC Data Exchange Format - standardized message format for NFC',
    specification: 'NFCForum-TS-NDEF_1.0',
    recordTypes: TNF_NAMES,
    wellKnownTypes: WKT_TYPES,
    uriPrefixes: URI_PREFIXES,
    maxPayloadSize: {
      type2: 137, // NTAG213
      type2_mid: 492, // NTAG215
      type2_large: 856, // NTAG216
      type4: 32768 // MIFARE DESFire
    }
  });
});

// Relay Attack Information
app.get('/api/relay/methods', (c) => {
  return c.json({
    methods: RELAY_ATTACK_METHODS,
    summary: {
      totalMethods: RELAY_ATTACK_METHODS.length,
      easiestMethod: RELAY_ATTACK_METHODS.reduce((a, b) => 
        a.difficulty === 'easy' ? a : b).name,
      primaryDefense: 'Distance bounding protocols'
    }
  });
});

// Access Control Assessment
app.post('/api/assessment', async (c) => {
  const body = await c.req.json() as { readerModel: string; protocol: string };
  const result = assessAccessControl(body);
  return c.json(result);
});

// Cloning Prevention Mechanisms
app.get('/api/prevention', (c) => {
  return c.json({
    mechanisms: [
      {
        name: 'Mutual Authentication',
        description: 'Both card and reader prove identity through challenge-response',
        effectiveness: 'High',
        supportedBy: ['MIFARE DESFire', 'iCLASS SEOS', 'FeliCa']
      },
      {
        name: 'Encrypted Communication',
        description: 'All data exchanged between card and reader is encrypted',
        effectiveness: 'High',
        supportedBy: ['MIFARE DESFire', 'MIFARE Plus (SL3)', 'iCLASS SEOS']
      },
      {
        name: 'Secure Unique Key (SUK)',
        description: 'Each card has unique key derived during personalization',
        effectiveness: 'Very High',
        supportedBy: ['MIFARE DESFire', 'Custom solutions']
      },
      {
        name: 'Message Authentication Codes (MAC)',
        description: 'Each transaction includes integrity verification',
        effectiveness: 'Medium-High',
        supportedBy: ['MIFARE DESFire', 'FeliCa']
      },
      {
        name: 'Anti-Cloning Features',
        description: 'Originality signatures that cannot be copied',
        effectiveness: 'High',
        supportedBy: ['NTAG series (NTAG Signature)', 'MIFARE Originality Check']
      },
      {
        name: 'Rolling Code / Sequence Numbers',
        description: 'Each transaction uses unique value preventing replays',
        effectiveness: 'High',
        supportedBy: ['Vehicle immobilizers', 'Some payment systems']
      },
      {
        name: 'Distance Bounding',
        description: 'Cryptographic protocol proving proximity',
        effectiveness: 'Very High (against relay)',
        supportedBy: ['Research implementations', 'Limited commercial deployment']
      },
      {
        name: 'Biometric-on-Card',
        description: 'Fingerprint stored and matched on card itself',
        effectiveness: 'Very High',
        supportedBy: ['MIFARE DESFire-EV2 with biometric', 'Specialized cards']
      }
    ],
    migrationRecommendations: [
      'Phase out MIFARE Classic and similar deprecated technologies',
      'Prioritize migration for high-security areas first',
      'Consider hybrid cards supporting both old and new during transition',
      'Plan for 5-year card lifecycle replacement',
      'Budget for reader upgrades alongside card changes'
    ]
  });
});

// Tool Command Reference
app.get('/api/tools/reference', (c) => {
  return c.json({
    hardwareTools: [
      {
        name: 'Proxmark3',
        description: 'Open-source RFID/NFC research tool',
        capabilities: ['LF/HF reading/writing', 'Brute force attacks', 'Relay attacks', 'Sniffing'],
        url: 'https://github.com/RfidResearchGroup/proxmark3'
      },
      {
        name: 'ChameleonUltra',
        description: 'Modern NFC tool with smartphone app',
        capabilities: ['NFC simulation', 'Magic card modes', 'UID cloning'],
        url: 'https://chameleonultra.com'
      },
      {
        name: 'Flipper Zero',
        description: 'Portable multi-tool for hackers',
        capabilities: ['Sub-GHz RFID', 'NFC', 'Infrared', 'Hardware GPIO'],
        url: 'https://flipperzero.one'
      },
      {
        name: 'ACR122U',
        description: 'Popular USB NFC reader/writer',
        capabilities: ['NFC reading/writing', 'LibNFC compatible', 'Affordable'],
        url: 'https://www.acs.com.hk/en/products/3/acr122u-usb-nfc-reader/'
      }
    ],
    softwareTools: [
      {
        name: 'libnfc',
        description: 'NFC library for various platforms',
        capabilities: ['Low-level NFC operations', 'Cross-platform', 'API for custom tools'],
        url: 'https://github.com/nfc-tools/libnfc'
      },
      {
        name: 'mfoc',
        description: 'MIFARE Classic Offline Cracker',
        capabilities: ['Key recovery from Proxmark dumps', 'Nested attack automation'],
        url: 'https://github.com/nfc-tools/mfoc'
      },
      {
        name: 'mfcuk',
        description: 'MIFARE Classic Universal Kit',
        capabilities: ['Darkside attack', 'Brute force key recovery'],
        url: 'https://github.com/nfc-tools/mfcuk'
      }
    ],
    exampleCommands: {
      proxmark: {
        scan: 'hf search',
        readUid: 'hf 14a info',
        dumpClassic: 'hf mf dump',
        clone: 'hf mf csetuid <uid>'
      },
      flipper: {
        scan: 'nfc scan',
        read: 'nfc mifare read',
        emulate: 'nfc mifare class_emulate UID <uid>'
      },
      libnfc: {
        list: 'nfc-list',
        mfclassic: 'mfclassic r 0 a u.dmp MY_KEY'
      }
    }
  });
});

// Export for standalone usage
export { app, CARD_TYPES, parseNDEFMessage, generateNDEFUri, analyzeUID, assessAccessControl };

// Start server if run directly
const server = Bun.serve({
  port: PORT,
  fetch: app.fetch
});

logger.info(`RFID/NFC Security Tool started successfully on http://localhost:${PORT}`);
console.log(`📡 RFID/NFC Security Assessment Tool running on http://localhost:${PORT}`);

export default server;
