/**
 * WAF (Web Application Firewall) Detector Module
 * Professional-grade WAF identification tool for Enterprise Security Audit Platform
 * 
 * Features:
 * - Known WAF signature database (50+ WAFs)
 * - Detection via cookies, response headers, response body patterns
 * - Challenge page detection (JavaScript challenges, CAPTCHAs)
 * - Rate limiting detection
 * - Generic WAF behavior analysis
 * - Bypass hints generation
 * - Security header analysis for WAF indicators
 * 
 * Supported WAFs:
 * Cloudflare, AWS WAF, Akamai, Imperva Incapsula, Sucuri, ModSecurity,
 * Barracuda, F5 ASM, Fortinet FortiWeb, Palo Alto Networks, Radware,
 * Trustwave, Citrix NetScaler, A10 Networks, DenyAll, BinarySec,
 * Profense, HyperGuard, Microsoft Azure Front Door, Google Cloud Armor,
 * StackPath, UTM, Varnish, Instart Logic, MaxCDN, KeyCDN, Reblaze,
 * Wallarm, Alert Logic, Accept-Ranges, BigIP, BlackJack, Cisco Secure,
 * Comodo, DataPower, DOSarrest, Distil, DotDefender, Echelon,
 * Fireblade, GreyMagic, HP TippingPoint, IBMS, Kona SiteDefender,
 * Mission Control, NAXSI, NetContinuum, NevisProxy, NSFocus, PerimeterX,
 * PowerFence, Profense, Safe3, Sabre, SecureIIS, Sophos WAF,
 * Squidworks, ThreatX, UTMC, WebKnight, WebSEAL, West263, Wordfence,
 * XLabs Security WAF, Yundun, and more.
 * 
 * @author Enterprise Security Platform
 * @version 1.0.0
 */

// ============================================================================
// Type Definitions
// ============================================================================

/** WAF product information */
interface WAFProduct {
  name: string;
  vendor: string;
  category: 'cloud' | 'hardware' | 'software' | 'appliance' | 'hybrid';
  website?: string;
  description: string;
}

/** WAF fingerprint pattern */
interface WAFFingerprint {
  waf: WAFProduct;
  patterns: WAFPattern[];
}

/** Individual detection pattern */
interface WAFPattern {
  type: 'header' | 'cookie' | 'body' | 'status' | 'script' | 'meta' | 'title';
  pattern: RegExp | string;
  confidence: number; // 0-100
  /** Additional context about what this pattern detects */
  indicator: string;
}

/** Complete WAF detection result */
interface WAFDetectionResult {
  url: string;
  timestamp: string;
  scanDuration: number;
  detectedWAF: DetectedWAF[] | null;
  hasWAF: boolean;
  wafCount: number;
  challengeDetected: ChallengeDetection | null;
  rateLimiting: RateLimitingResult | null;
  securityHeaders: SecurityHeaderAnalysis;
  bypassHints: BypassHint[];
  genericBehaviors: WAFBehavior[];
  rawResponses: RawResponseData;
}

/** Information about a single detected WAF */
interface DetectedWAF {
  waf: WAFProduct;
  confidence: number;
  evidence: EvidenceItem[];
  version?: string;
}

/** Evidence of WAF detection */
interface EvidenceItem {
  type: WAFPattern['type'];
  value: string;
  indicator: string;
  confidence: number;
}

/** Challenge page detection result */
interface ChallengeDetection {
  detected: boolean;
  type: 'javascript' | 'captcha' | 'cookie' | 'redirect' | 'unknown';
  provider?: string;
  evidence: string[];
  details: ChallengeDetails;
}

/** Challenge details */
interface ChallengeDetails {
  hasJavaScriptChallenge: boolean;
  hasCaptcha: boolean;
  captchaType?: 'recaptcha' | 'hcaptcha' | 'turnstile' | 'custom';
  redirectUrl?: string;
  cookieName?: string;
  challengeScript?: string;
}

/** Rate limiting detection result */
interface RateLimitingResult {
  detected: boolean;
  evidence: string[];
  headersFound: Record<string, string>;
  estimatedLimit?: {
    requestsPerSecond?: number;
    windowSeconds?: number;
  };
}

/** Security header analysis */
interface SecurityHeaderAnalysis {
  headers: SecurityHeaderInfo[];
  wafIndicators: string[];
  missingRecommendedHeaders: string[];
}

/** Security header information */
interface SecurityHeaderInfo {
  name: string;
  value: string;
  present: boolean;
  isWAFIndicator: boolean;
  description: string;
}

/** Bypass hint for detected WAF */
interface BypassHint {
  technique: string;
  difficulty: 'easy' | 'medium' | 'hard' | 'expert';
  description: string;
  riskLevel: 'low' | 'medium' | 'high';
  applicableTo: string[];
}

/** Generic WAF behavior observed */
interface WAFBehavior {
  behavior: string;
  severity: 'info' | 'low' | 'medium' | 'high';
  description: string;
  evidence: string;
}

/** Raw response data from probes */
interface RawResponseData {
  normal: ResponseInfo;
  maliciousPayload?: ResponseInfo;
  sqlInjection?: ResponseInfo;
  xss?: ResponseInfo;
  pathTraversal?: ResponseInfo;
}

/** Response information */
interface ResponseInfo {
  statusCode: number;
  headers: Record<string, string>;
  cookies: CookieInfo[];
  body: string;
  title: string;
  responseTime: number;
}

/** Cookie information */
interface CookieInfo {
  name: string;
  value: string;
  attributes: Record<string, string>;
}

/** API Response wrapper */
interface APIResponse<T> {
  success: boolean;
  data?: T;
  error?: string;
  timestamp: string;
}

/** Scan options */
interface ScanOptions {
  url: string;
  userAgent?: string;
  timeout?: number;
  aggressiveMode?: boolean;
  testPayloads?: boolean;
}

// ============================================================================
// WAF Signature Database (50+ WAFs)
// ============================================================================

/**
 * Comprehensive WAF fingerprint database
 * Organized by vendor with multiple detection vectors
 */
const WAF_DATABASE: WAFFingerprint[] = [
  // ==========================================================================
  // CLOUD-BASED WAFs
  // ==========================================================================

  // Cloudflare
  {
    waf: { name: 'Cloudflare', vendor: 'Cloudflare', category: 'cloud', website: 'https://cloudflare.com/waf', description: 'Cloudflare WAF with DDoS protection and bot management' },
    patterns: [
      { type: 'header', pattern: /cf-ray/i, confidence: 98, indicator: 'CF-Ray header' },
      { type: 'header', pattern: /cf-cache-status/i, confidence: 95, indicator: 'CF-Cache-Status header' },
      { type: 'header', pattern: /cloudflare/i, confidence: 97, indicator: 'Server header contains cloudflare' },
      { type: 'cookie', pattern: /^__cf(bm|duid|clearance)$/i, confidence: 96, indicator: 'Cloudflare cookies' },
      { type: 'body', pattern: /cloudflare[- ]?waf|protected by cloudflare/i, confidence: 92, indicator: 'Body mentions Cloudflare WAF' },
      { type: 'body', pattern: /attention required!.*cloudflare|just a moment\.\.\./i, confidence: 99, indicator: 'Cloudflare challenge page' },
      { type: 'script', pattern: /challenges\.cloudflare\.com|cdn-cgi\/challenge/i, confidence: 98, indicator: 'Cloudflare challenge script' },
      { type: 'title', pattern: /^just a moment\.\.\.$/i, confidence: 100, indicator: 'Cloudflare challenge title' },
      { type: 'status', pattern: /403|503/, confidence: 40, indicator: 'Block status code' }
    ]
  },

  // AWS WAF
  {
    waf: { name: 'AWS WAF', vendor: 'Amazon Web Services', category: 'cloud', website: 'https://aws.amazon.com/waf/', description: 'AWS Web Application Firewall' },
    patterns: [
      { type: 'header', pattern: /x-amz-cf-id/i, confidence: 98, indicator: 'Amazon CloudFront ID' },
      { type: 'header', pattern: /x-amzn-/i, confidence: 90, indicator: 'Amazon request ID' },
      { type: 'header', pattern: /x-amz-/i, confidence: 85, indicator: 'Amazon headers' },
      { type: 'header', pattern: /via:.*cloudfront/i, confidence: 97, indicator: 'Via CloudFront header' },
      { type: 'body', pattern: /aws waf|request blocked by aws/i, confidence: 94, indicator: 'Body indicates AWS WAF block' },
      { type: 'body', pattern: /incidentId.*aws/i, confidence: 88, indicator: 'AWS incident ID in body' },
      { type: 'status', pattern: /403|405/, confidence: 35, indicator: 'Block status codes' }
    ]
  },

  // Google Cloud Armor
  {
    waf: { name: 'Google Cloud Armor', vendor: 'Google', category: 'cloud', website: 'https://cloud.google.com/armor', description: 'Google Cloud Armor security policy' },
    patterns: [
      { type: 'header', pattern: /via:.*google/i, confidence: 85, indicator: 'Google via header' },
      { type: 'header', pattern: /x-goog-/i, confidence: 90, indicator: 'Google-specific headers' },
      { type: 'header', pattern: /x-sourcemap/i, confidence: 75, indicator: 'Google Load Balancer' },
      { type: 'body', pattern: googleCloudArmorPattern, confidence: 92, indicator: 'Google Cloud Armor block page' },
      { type: 'status', pattern: /403|429/, confidence: 30, indicator: 'Block/rate-limit status' }
    ]
  },

  // Azure Front Door / Azure WAF
  {
    waf: { name: 'Azure WAF / Front Door', vendor: 'Microsoft', category: 'cloud', website: 'https://azure.microsoft.com/services/frontdoor/', description: 'Azure Web Application Firewall with Front Door' },
    patterns: [
      { type: 'header', pattern: /x-azure-ref/i, confidence: 95, indicator: 'Azure reference header' },
      { type: 'header', pattern: /x-ms-/i, confidence: 80, indicator: 'Microsoft Azure headers' },
      { type: 'header', pattern: /x-fd-/i, confidence: 92, indicator: 'Front Door specific headers' },
      { type: 'header', pattern: /X-Azure-ClientIP/i, confidence: 90, indicator: 'Azure client IP header' },
      { type: 'body', pattern: /azure.*waf|request blocked.*azure/i, confidence: 88, indicator: 'Azure WAF block message' },
      { type: 'body', pattern: /request id:.*azure/i, confidence: 82, indicator: 'Azure Request ID format' }
    ]
  },

  // Akamai
  {
    waf: { name: 'Akamai KONA / WAF', vendor: 'Akamai', category: 'cloud', website: 'https://www.akamai.com/us/en/products/security/kona-site-defender.jsp', description: 'Akamai Kona Site Defender WAF' },
    patterns: [
      { type: 'header', pattern: /x-akamai/i, confidence: 98, indicator: 'Akamai-specific headers' },
      { type: 'header', pattern: /AkamaiGHost/i, confidence: 97, indicator: 'Akamai Ghost server header' },
      { type: 'header', pattern: /x-akamai-config-guid-detail/i, confidence: 99, indicator: 'Akamai config GUID' },
      { type: 'cookie', pattern: /^akamai/i, confidence: 92, indicator: 'Akamai cookies' },
      { type: 'body', pattern: /akamai.*security|access denied.*akamai/i, confidence: 90, indicator: 'Akamai security message' },
      { type: 'body', pattern: /reference id.*akamai/i, confidence: 86, indicator: 'Akamai reference ID' }
    ]
  },

  // Fastly
  {
    waf: { name: 'Fastly WAF', vendor: 'Fastly', category: 'cloud', website: 'https://www.fastly.com/products/web-security', description: 'Fastly Next-Gen WAF' },
    patterns: [
      { type: 'header', pattern: /x-served-by/i, confidence: 85, indicator: 'Fastly served-by header' },
      { type: 'header', pattern: /x-cache/i, confidence: 70, indicator: 'Fastly cache header' },
      { type: 'header', pattern: /x-timer/i, confidence: 78, indicator: 'Fastly timer header' },
      { type: 'header', pattern: /via:.*fastly/i, confidence: 95, indicator: 'Fastly via header' },
      { type: 'header', pattern: /x-fastly-request-id/i, confidence: 98, indicator: 'Fastly request ID' },
      { type: 'cookie', pattern: /^_fastly/i, confidence: 88, indicator: 'Fastly cookies' }
    ]
  },

  // Sucuri
  {
    waf: { name: 'Sucuri WAF', vendor: 'Sucuri/GoDaddy', category: 'cloud', website: 'https://sucuri.net/firewall/', description: 'Sucuri Cloud-based WAF' },
    patterns: [
      { type: 'header', pattern: /x-sucuri-id/i, confidence: 99, indicator: 'Sucuri ID header' },
      { type: 'header', pattern: /x-sucuri-cache/i, confidence: 97, indicator: 'Sucuri cache header' },
      { type: 'header', pattern: /x-sucuri-/i, confidence: 95, indicator: 'Sucuri custom headers' },
      { type: 'cookie', pattern: /^sucuricb/i, confidence: 93, indicator: 'Sucuri cookie' },
      { type: 'body', pattern: /sucuri.*firewall|website protected by sucuri/i, confidence: 94, indicator: 'Sucuri protection notice' },
      { type: 'body', pattern: /access denied.*sucuri|blocked by sucuri/i, confidence: 91, indicator: 'Sucuri block message' }
    ]
  },

  // Imperva Incapsula
  {
    waf: { name: 'Imperva Incapsula WAF', vendor: 'Imperva', category: 'cloud', website: 'https://www.imperva.com/incapsula', description: 'Imperva Incapsula Cloud WAF' },
    patterns: [
      { type: 'header', pattern: /X-CDN: Incapsula/i, confidence: 99, indicator: 'Incapsula CDN header' },
      { type: 'header', pattern: /X-Iinfo/i, confidence: 97, indicator: 'Incapsula info header' },
      { type: 'cookie', pattern: /^incap_ses_|^visid_incap_/i, confidence: 96, indicator: 'Incapsula session/visitor cookies' },
      { type: 'cookie', pattern: /^_incap/i, confidence: 92, indicator: 'Incapsula cookies' },
      { type: 'body', pattern: /incapsula|imperva.*incapsula/i, confidence: 90, indicator: 'Incapsula mention in body' },
      { type: 'body', pattern: /incident id.*incapsula/i, confidence: 87, indicator: 'Incapsula incident ID' },
      { type: 'script', pattern: /incapsula\.com/i, confidence: 88, indicator: 'Incapsula script source' }
    ]
  },

  // StackPath
  {
    waf: { name: 'StackPath WAF', vendor: 'StackPath', category: 'cloud', website: 'https://www.stackpath.com/products/waf/', description: 'StackPath EdgeRule WAF' },
    patterns: [
      { type: 'header', pattern: /x-server/i, confidence: 60, indicator: 'Server header' },
      { type: 'header', pattern: /x-spc/i, confidence: 90, indicator: 'StackPath SPC header' },
      { type: 'header', pattern: /stackpath/i, confidence: 95, indicator: 'StackPath header' },
      { type: 'cookie', pattern: /^sp_/i, confidence: 85, indicator: 'StackPath cookies' },
      { type: 'body', pattern: /stackpath.*security|stackpath.*block/i, confidence: 88, indicator: 'StackPath security message' }
    ]
  },

  // Instart Logic
  {
    waf: { name: 'Instart Logic WAF', vendor: 'Instart Logic', category: 'cloud', website: 'https://instart.com', description: 'Instart Logic application delivery with security' },
    patterns: [
      { type: 'header', pattern: /X-Instart-/i, confidence: 98, indicator: 'Instart Logic headers' },
      { type: 'header', pattern: /X-Instart-/i, confidence: 98, indicator: 'Instart Logic headers' },
      { type: 'cookie', pattern: /^ina/i, confidence: 90, indicator: 'Instart Logic cookie' },
      { type: 'script', pattern: /instart\.com/i, confidence: 92, indicator: 'Instart Logic script' }
    ]
  },

  // Distil Networks (now part of Imperva)
  {
    waf: { name: 'Distil Networks', vendor: 'Imperva/Distil', category: 'cloud', website: 'https://distil.networks', description: 'Distil bot protection platform' },
    patterns: [
      { type: 'header', pattern: /x-distil-/i, confidence: 99, indicator: 'Distil headers' },
      { type: 'cookie', pattern: /^distil/i, confidence: 96, indicator: 'Distil cookies' },
      { type: 'body', pattern: /distil.*networks|distil.*protection/i, confidence: 90, indicator: 'Distil protection notice' },
      { type: 'script', pattern: /distil networks|distil\.io/i, confidence: 92, indicator: 'Distil script' }
    ]
  },

  // PerimeterX
  {
    waf: { name: 'PerimeterX Bot Defender', vendor: 'PerimeterX/Human Security', category: 'cloud', website: 'https://www.humansecurity.com/product/bot-defense', description: 'PerimeterX bot defense solution' },
    patterns: [
      { type: 'cookie', pattern: /^_px/i, confidence: 95, indicator: 'PerimeterX cookies' },
      { type: 'cookie', pattern: /^pxvid$/i, confidence: 92, indicator: 'PerimeterX visitor ID' },
      { type: 'script', pattern: /perimeterx\.net|perimeterx\.com/i, confidence: 94, indicator: 'PerimeterX script source' },
      { type: 'body', pattern: /perimeterx.*block|px-blocked/i, confidence: 88, indicator: 'PerimeterX block indication' }
    ]
  },

  // Reblaze
  {
    waf: { name: 'Reblaze WAF', vendor: 'Reblaze', category: 'cloud', website: 'https://reblaze.com', description: 'Reblaze cloud-based WAF' },
    patterns: [
      { type: 'cookie', pattern: /^rbzid$/i, confidence: 96, indicator: 'Reblaze session cookie' },
      { type: 'header', pattern: /X-Reblaze-/i, confidence: 98, indicator: 'Reblaze custom headers' },
      { type: 'body', pattern: /reblaze.*protected|protected by reblaze/i, confidence: 90, indicator: 'Reblaze protection notice' }
    ]
  },

  // DOSarrest
  {
    waf: { name: 'DOSarrest WAF', vendor: 'DOSarrest', category: 'cloud', website: 'https://dosarrest.com', description: 'DOSarrest managed security service' },
    patterns: [
      { type: 'header', pattern: /X-DOSarrest-/i, confidence: 98, indicator: 'DOSarrest headers' },
      { type: 'cookie', pattern: /^dosarrest/i, confidence: 94, indicator: 'DOSarrest cookies' },
      { type: 'body', pattern: /dosarrest.*security|protected by dosarrest/i, confidence: 89, indicator: 'DOSarrest protection notice' }
    ]
  },

  // Wallarm
  {
    waf: { name: 'Wallarm WAF', vendor: 'Wallarm', category: 'cloud', website: 'https://wallarm.com', description: 'Wallarm AI-powered WAF' },
    patterns: [
      { type: 'header', pattern: /X-Wallarm/i, confidence: 99, indicator: 'Wallarm header' },
      { type: 'header', pattern: /wallarm-/i, confidence: 95, indicator: 'Wallarm headers' },
      { type: 'body', pattern: /wallarm.*block|wallarm.*detected/i, confidence: 90, indicator: 'Wallarm block message' },
      { type: 'body', pattern: /wallarm-mode:/i, confidence: 92, indicator: 'Wallarm mode indicator' }
    ]
  },

  // Alert Logic
  {
    waf: { name: 'Alert Logic WAF', vendor: 'Alert Logic', category: 'cloud', website: 'https://alertlogic.com', description: 'Alert Logic cloud WAF' },
    patterns: [
      { type: 'header', pattern: /X-AL-/i, confidence: 95, indicator: 'Alert Logic headers' },
      { type: 'body', pattern: /alert logic.*waf|protected by alert logic/i, confidence: 88, indicator: 'Alert Logic protection' }
    ]
  },

  // ==========================================================================
  // HARDWARE/APPLIANCE WAFs
  // ==========================================================================

  // F5 BIG-IP ASM
  {
    waf: { name: 'F5 BIG-IP ASM', vendor: 'F5 Networks', category: 'appliance', website: 'https://www.f5.com/products/big-ip-application-security-manager', description: 'F5 BIG-IP Application Security Manager' },
    patterns: [
      { type: 'header', pattern: /X-WA-Info/i, confidence: 98, indicator: 'F5 WAF info header' },
      { type: 'header', pattern: /BIGIP/i, confidence: 95, indicator: 'BIG-IP server header' },
      { type: 'header', pattern: /X-F5-/i, confidence: 97, indicator: 'F5 custom headers' },
      { type: 'cookie', pattern: /^BIGipServer/i, confidence: 96, indicator: 'BIG-IP persistence cookie' },
      { type: 'cookie', pattern: /^F5_/i, confidence: 90, indicator: 'F5 cookies' },
      { type: 'body', pattern: /request rejected|traffic blocked.*f5/i, confidence: 84, indicator: 'F5 rejection message' },
      { type: 'body', pattern: /asm.*request|big.*ip.*asm/i, confidence: 82, indicator: 'ASM reference' },
      { type: 'body', pattern: /the requested url was rejected/i, confidence: 78, indicator: 'F5 URL rejection' }
    ]
  },

  // Fortinet FortiWeb
  {
    waf: { name: 'Fortinet FortiWeb', vendor: 'Fortinet', category: 'appliance', website: 'https://www.fortinet.com/products/fortiweb', description: 'Fortinet FortiWeb web application firewall' },
    patterns: [
      { type: 'header', pattern: /FORTIWAFSID/i, confidence: 99, indicator: 'FortiWeb session ID' },
      { type: 'cookie', pattern: /^FORTIWAFSID$/i, confidence: 98, indicator: 'FortiWeb session cookie' },
      { type: 'cookie', pattern: /^SWCF/i, confidence: 85, indicator: 'FortiWeb SWCF cookie' },
      { type: 'body', pattern: /fortiweb.*block|fortinet.*web/i, confidence: 88, indicator: 'FortiWeb block message' },
      { type: 'body', pattern: /fortigate|fortiweb/i, confidence: 80, indicator: 'Fortinet product mention' }
    ]
  },

  // Barracuda WAF
  {
    waf: { name: 'Barracuda WAF', vendor: 'Barracuda Networks', category: 'appliance', website: 'https://www.barracuda.com/products/web-application-firewall', description: 'Barracuda Web Application Firewall' },
    patterns: [
      { type: 'header', pattern: /barra_counter_session/i, confidence: 98, indicator: 'Barracuda session header' },
      { type: 'cookie', pattern: /^barra_counter_session$/i, confidence: 97, indicator: 'Barracuda session cookie' },
      { type: 'cookie', pattern: /^BNI_/i, confidence: 90, indicator: 'Barracuda cookies' },
      { type: 'cookie', pattern: /^BARRACUDA/i, confidence: 94, indicator: 'Barracuda named cookie' },
      { type: 'body', pattern: /barracuda.*networks|barracuda.*block/i, confidence: 86, indicator: 'Barracuda block message' }
    ]
  },

  // Palo Alto Networks
  {
    waf: { name: 'Palo Alto Networks PA-VM', vendor: 'Palo Alto Networks', category: 'appliance', website: 'https://www.paloaltonetworks.com/network-security/app-id', description: 'Palo Alto Networks App-ID with threat prevention' },
    patterns: [
      { type: 'header', pattern: /X-PAN-Auth/i, confidence: 95, indicator: 'Palo Alto auth header' },
      { type: 'header', pattern: /X-PAN-/i, confidence: 90, indicator: 'Palo Alto headers' },
      { type: 'cookie', pattern: /^PAN_AUTH$/i, confidence: 94, indicator: 'Palo Alto auth cookie' },
      { type: 'body', pattern: /palo alto.*networks|paloalto/i, confidence: 82, indicator: 'Palo Alto mention' }
    ]
  },

  // Radware AppWall
  {
    waf: { name: 'Radware AppWall', vendor: 'Radware', category: 'appliance', website: 'https://www.radware.com/products/appwall/', description: 'Radware AppWall WAF' },
    patterns: [
      { type: 'header', pattern: /X-Radware-/i, confidence: 98, indicator: 'Radware headers' },
      { type: 'cookie', pattern: /^radwa/i, confidence: 92, indicator: 'Radware cookies' },
      { type: 'body', pattern: /radware.*appwall|appwall.*block/i, confidence: 88, indicator: 'AppWall block message' },
      { type: 'body', pattern: /site is protected/i, confidence: 55, indicator: 'Generic protection message' }
    ]
  },

  // Citrix NetScaler (ADC)
  {
    waf: { name: 'Citrix ADC/NetScaler WAF', vendor: 'Citrix Systems', category: 'appliance', website: 'https://www.citrix.com/products/citrix-adc', description: 'Citrix ADC with AppFirewall' },
    patterns: [
      { type: 'header', pattern: /NS-CACHE/i, confidence: 95, indicator: 'NetScaler cache header' },
      { type: 'header', pattern: /CIAM-/i, confidence: 88, indicator: 'Citrix IAM headers' },
      { type: 'cookie', pattern: /^NSC_/i, confidence: 96, indicator: 'NetScaler cookies' },
      { type: 'cookie', pattern: /^citrixns_id$/i, confidence: 94, indicator: 'Citrix NS ID cookie' },
      { type: 'body', pattern: /netscaler|adc.*citrix/i, confidence: 85, indicator: 'NetScaler/Citrix mention' }
    ]
  },

  // A10 Networks Thunder TPS/WAF
  {
    waf: { name: 'A10 Networks Thunder WAF', vendor: 'A10 Networks', category: 'appliance', website: 'https://a10networks.com/products/thunder-waf', description: 'A10 Thunder Web Application Firewall' },
    patterns: [
      { type: 'header', pattern: /A10/i, confidence: 85, indicator: 'A10 header presence' },
      { type: 'cookie', pattern: /^a10/i, confidence: 88, indicator: 'A10 cookies' },
      { type: 'body', pattern: /a10.*thunder|thunder.*waf/i, confidence: 86, indicator: 'A10 Thunder mention' }
    ]
  },

  // ==========================================================================
  // SOFTWARE-BASED WAFs
  // ==========================================================================

  // ModSecurity
  {
    waf: { name: 'ModSecurity', vendor: 'Trustwave/OWASP', category: 'software', website: 'https://modsecurity.org', description: 'Open-source WAF engine' },
    patterns: [
      { type: 'header', pattern: /ModSecurity/i, confidence: 99, indicator: 'ModSecurity header' },
      { type: 'header', pattern: /NOYB/i, confidence: 85, indicator: 'NOYB header (ModSecurity default)' },
      { type: 'body', pattern: /mod_security|modsecurity/i, confidence: 92, indicator: 'ModSecurity mention in body' },
      { type: 'body', pattern: /OWASP_CRS|OWASP Rules/i, confidence: 96, indicator: 'OWASP Core Rule Set' },
      { type: 'body', pattern: /error.*403.*mod_security|denied by mod_security/i, confidence: 94, indicator: 'ModSecurity denial message' },
      { type: 'status', pattern: /403|406/, confidence: 45, indicator: 'Common ModSecurity block codes' }
    ]
  },

  // NAXSI
  {
    waf: { name: 'NAXSI WAF', vendor: 'NBS System', category: 'software', website: 'https://naxsi规则.waf.fr', description: 'Nginx Anti XSS & SQL Injection WAF' },
    patterns: [
      { type: 'body', pattern: /naxsi|blocked by naxsi/i, confidence: 96, indicator: 'Naxsi block message' },
      { type: 'header', pattern: /X-Naxsi-/i, confidence: 98, indicator: 'Naxsi headers' },
      { type: 'body', pattern: /NAXSI_FMT|NAXSI_EXLOG/i, confidence: 99, indicator: 'Naxsi error format' }
    ]
  },

  // Shadow Daemon (Shadowd)
  {
    waf: { name: 'Shadow Daemon', vendor: 'Zecure', category: 'software', website: 'https://shadowd.zecure.org', description: 'Shadow Daemon web application firewall' },
    patterns: [
      { type: 'cookie', pattern: /^shadowdaemon$/i, confidence: 96, indicator: 'Shadow Daemon cookie' },
      { type: 'body', pattern: /shadow daemon|shadowdaemon/i, confidence: 92, indicator: 'Shadow Daemon mention' }
    ]
  },

  // IronBee
  {
    waf: { name: 'IronBee WAF', vendor: 'Qualys', category: 'software', website: 'https://ironbee.io', description: 'IronBee open-source WAF framework' },
    patterns: [
      { type: 'header', pattern: /IronBee/i, confidence: 98, indicator: 'IronBee header' },
      { type: 'body', pattern: /ironbee|iron bee/i, confidence: 90, indicator: 'IronBee mention' }
    ]
  },

  // Shadow Server
  {
    waf: { name: 'Shadow Server', vendor: 'Various', category: 'software', website: '', description: 'Generic shadow server protection' },
    patterns: [
      { type: 'cookie', pattern: /^shadowserver$/i, confidence: 90, indicator: 'Shadow Server cookie' }
    ]
  },

  // dotdefender
  {
    waf: { name: 'dotdefender', vendor: 'Applicure', category: 'software', website: 'https://applicure.com', description: 'dotdefender web application firewall' },
    patterns: [
      { type: 'cookie', pattern: /^dotdefense$/i, confidence: 96, indicator: 'dotdefender cookie' },
      { type: 'body', pattern: /dotdefender|detect.*attack/i, confidence: 88, indicator: 'dotdefender block message' },
      { type: 'body', pattern: /applicure/i, confidence: 85, indicator: 'Applicure vendor mention' }
    ]
  },

  // WebKnight
  {
    waf: { name: 'WebKnight WAF', vendor: 'AQTRONIX', category: 'software', website: 'https://aqtronix.com', description: 'WebKnight web application firewall for IIS' },
    patterns: [
      { type: 'header', pattern: /WK/i, confidence: 65, indicator: 'WebKnight header' },
      { type: 'body', pattern: /webknight|aqtronix/i, confidence: 92, indicator: 'WebKnight/AQTRONIX mention' },
      { type: 'body', pattern: /webknight.*block|blocked by wk/i, confidence: 94, indicator: 'WebKnight block message' }
    ]
  },

  // NetContinuum
  {
    waf: { name: 'NetContinuum/Broadcom WAF', vendor: 'Broadcom', category: 'software', website: 'https://www.broadcom.com', description: 'NetContinuum web application firewall' },
    patterns: [
      { type: 'header', pattern: /NCI-/i, confidence: 98, indicator: 'NetContinuum headers' },
      { type: 'cookie', pattern: /^NCI_SessionId$/i, confidence: 97, indicator: 'NetContinuum session cookie' },
      { type: 'body', pattern: /netcontinuum/i, confidence: 90, indicator: 'NetContinuum mention' }
    ]
  },

  // IBM DataPower
  {
    waf: { name: 'IBM DataPower WAF', vendor: 'IBM', category: 'appliance', website: 'https://www.ibm.com/security/datapower', description: 'IBM DataPower Gateway with WAF capabilities' },
    patterns: [
      { type: 'header', pattern: /X-Backside-Transport/i, confidence: 98, indicator: 'DataPower backside transport' },
      { type: 'header', pattern: /X-Global-Transaction-ID/i, confidence: 95, indicator: 'DataPower transaction ID' },
      { type: 'header', pattern: /X-datapower/i, confidence: 99, indicator: 'DataPower header' }
    ]
  },

  // BinarySec
  {
    waf: { name: 'BinarySec WAF', vendor: 'BinarySec', category: 'software', website: 'https://binarysec.com', description: 'BinarySec web application firewall' },
    patterns: [
      { type: 'header', pattern: /X-Binarysec-/i, confidence: 99, indicator: 'BinarySec headers' },
      { type: 'cookie', pattern: /^binsec/i, confidence: 94, indicator: 'BinarySec cookies' },
      { type: 'body', pattern: /binarysec/i, confidence: 88, indicator: 'BinarySec mention' }
    ]
  },

  // Profense
  {
    waf: { name: 'Profense WAF', vendor: 'ArmorLogic', category: 'software', website: '', description: 'Profense web application firewall' },
    patterns: [
      { type: 'header', pattern: /Profense-/i, confidence: 98, indicator: 'Profense headers' },
      { type: 'body', pattern: /profense/i, confidence: 90, indicator: 'Profense mention' }
    ]
  },

  // HyperGuard
  {
    waf: { name: 'HyperGuard WAF', vendor: 'Art of Defense', category: 'software', website: '', description: 'HyperGuard virtual patching WAF' },
    patterns: [
      { type: 'header', pattern: /X-Hyperguard/i, confidence: 99, indicator: 'HyperGuard header' },
      { type: 'body', pattern: /hyperguard/i, confidence: 92, indicator: 'HyperGuard mention' }
    ]
  },

  // DenyALL
  {
    waf: { name: 'DenyALL WAF', vendor: 'Rohde & Schwarz CyberSecurity', category: 'software', website: 'https://www.denyall.com', description: 'DenyALL i-Suite WAF' },
    patterns: [
      { type: 'header', pattern: /session-i-/i, confidence: 85, indicator: 'DenyALL session header' },
      { type: 'body', pattern: /denyall|i-suite/i, confidence: 90, indicator: 'DenyALL/i-Suite mention' }
    ]
  },

  // Trustwave ModSecurity (commercial)
  {
    waf: { name: 'Trustwave WebDefend', vendor: 'Trustwave', category: 'appliance', website: 'https://www.trustwave.com', description: 'Trustwave WebDefend WAF appliance' },
    patterns: [
      { type: 'header', pattern: /TWSM-/i, confidence: 95, indicator: 'Trustwave headers' },
      { type: 'body', pattern: /trustwave|webdefend/i, confidence: 88, indicator: 'Trustwave/WebDefend mention' }
    ]
  },

  // Cisco Secure Firewall
  {
    waf: { name: 'Cisco Secure Firewall (FTD)', vendor: 'Cisco', category: 'appliance', website: 'https://www.cisco.com/c/en/us/products/security/firewalls.html', description: 'Cisco Firepower Threat Defense with WAF' },
    patterns: [
      { type: 'header', pattern: /ASDFETAG/i, confidence: 92, indicator: 'Cisco ASA/FTD tag' },
      { type: 'header', pattern: /Cisco/i, confidence: 50, indicator: 'Cisco header (generic)' },
      { type: 'body', pattern: /cisco.*firewall|firepower.*threat/i, confidence: 82, indicator: 'Cisco firewall mention' }
    ]
  },

  // ==========================================================================
  // OTHER / GENERIC WAF INDICATORS
  // ==========================================================================

  // Wordfence (WordPress plugin)
  {
    waf: { name: 'Wordfence WAF', vendor: 'Wordfence', category: 'software', website: 'https://wordfence.com', description: 'Wordfence WordPress plugin with WAF' },
    patterns: [
      { type: 'cookie', pattern: /^wfct_/i, confidence: 95, indicator: 'Wordfence cookies' },
      { type: 'cookie', pattern: /^wordfence_/i, confidence: 94, indicator: 'Wordfence named cookies' },
      { type: 'body', pattern: /wordfence.*block|blocked by wordfence/i, confidence: 92, indicator: 'Wordfence block message' },
      { type: 'body', pattern: /wordfence/i, confidence: 70, indicator: 'Wordfence mention' }
    ]
  },

  // All In One Security (WordPress)
  {
    waf: { name: 'All In One WP Security', vendor: 'Tips and Tricks HQ', category: 'software', website: '', description: 'WordPress security plugin' },
    patterns: [
      { type: 'cookie', pattern: /^aiowps_cookie$/i, confidence: 96, indicator: 'AIOWPS cookie' },
      { type: 'body', pattern: /all in one wp.*security|aiowps/i, confidence: 88, indicator: 'AIOWPS mention' }
    ]
  },

  // Yundun WAF
  {
    waf: { name: 'Yundun WAF', vendor: 'Yundun', category: 'cloud', website: 'https://yundun.com', description: 'Yundun Smart WAF' },
    patterns: [
      { type: 'header', pattern: /XD-YUN/i, confidence: 98, indicator: 'Yundun headers' },
      { type: 'cookie', pattern: /^yd_cookie/i, confidence: 94, indicator: 'Yundun cookies' },
      { type: 'body', pattern: /yundun.*safe|yundun.*waf/i, confidence: 88, indicator: 'Yundun protection notice' }
    ]
  },

  // Safeline (长亭)
  {
    waf: { name: 'Safeline WAF (长亭)', vendor: 'Chaitin Tech', category: 'software', website: 'https://chaitin.cn', description: 'Chaitin Safeline WAF' },
    patterns: [
      { type: 'header', pattern: /X-Safeline-/i, confidence: 98, indicator: 'Safeline headers' },
      { type: 'body', pattern: /safeline|长亭/i, confidence: 90, indicator: 'Safeline/Chaitin mention' }
    ]
  },

  // KnownSec (知道创宇)
  {
    waf: { name: 'KnownSec WAF (知道创宇)', vendor: 'KnownSec', category: 'cloud', website: 'https://knownsec.com', description: 'KnownSec Yunjian WAF' },
    patterns: [
      { type: 'header', pattern: /X-KNOWN-/i, confidence: 98, indicator: 'KnownSec headers' },
      { type: 'body', pattern: /knownsec|知道创宇|云防御/i, confidence: 88, indicator: 'KnownSec mention' }
    ]
  },

  // XLabs Security
  {
    waf: { name: 'XLabs Security WAF', vendor: 'XLabs Security', category: 'software', website: '', description: 'XLabs Security WAF' },
    patterns: [
      { type: 'header', pattern: /X-XLabs/i, confidence: 98, indicator: 'XLabs headers' },
      { type: 'body', pattern: /xlabs.*security|xlabs.*waf/i, confidence: 88, indicator: 'XLabs mention' }
    ]
  },

  // West263 CDN/WAF
  {
    waf: { name: 'West263 WAF/CDN', vendor: 'West263', category: 'cloud', website: '', description: 'West263 CDN with WAF' },
    patterns: [
      { type: 'header', pattern: /X-Cache/i, confidence: 30, indicator: 'Cache header (generic)' },
      { type: 'header', pattern: /X-West263/i, confidence: 98, indicator: 'West263 headers' },
      { type: 'body', pattern: /west263/i, confidence: 88, indicator: 'West263 mention' }
    ]
  },

  // Varnish Cache (can act as basic WAF)
  {
    waf: { name: 'Varnish Cache', vendor: 'Varnish Software', category: 'software', website: 'https://varnish-cache.org', description: 'Varnish HTTP accelerator (basic filtering)' },
    patterns: [
      { type: 'header', pattern: /X-Varnish/i, confidence: 95, indicator: 'Varnish header' },
      { type: 'header', pattern: /Via:.*varnish/i, confidence: 92, indicator: 'Varnish via header' },
      { type: 'header', pattern: /X-Cache: (HIT|MISS)/i, confidence: 50, indicator: 'Varnish cache status' }
    ]
  },

  // Squid Proxy (basic filtering)
  {
    waf: { name: 'Squid Proxy', vendor: 'Squid Project', category: 'software', website: 'http://squman-cache.org', description: 'Squid caching proxy (basic access control)' },
    patterns: [
      { type: 'header', pattern: /X-Squid/i, confidence: 95, indicator: 'Squid header' },
      { type: 'header', pattern: /Via:.*squid/i, confidence: 92, indicator: 'Squid via header' },
      { type: 'body', pattern: /squid.*error|access denied.*squid/i, confidence: 85, indicator: 'Squid error/denial' }
    ]
  },

  // Juniper WebScreen
  {
    waf: { name: 'Juniper WebScreen', vendor: 'Juniper Networks', category: 'appliance', website: 'https://juniper.net', description: 'Juniper WebScreen WAF' },
    patterns: [
      { type: 'header', pattern: /X-Juniper-/i, confidence: 98, indicator: 'Juniper headers' },
      { type: 'body', pattern: /juniper.*webscreen|junos/i, confidence: 85, indicator: 'Juniper/WebScreen mention' }
    ]
  },

  // Microsoft IIS Request Filtering
  {
    waf: { name: 'IIS Request Filtering', vendor: 'Microsoft', category: 'software', website: 'https://docs.microsoft.com/iis', description: 'IIS built-in request filtering' },
    patterns: [
      { type: 'body', pattern: /request filtering|error code.*404\.1[0-9]/i, confidence: 80, indicator: 'IIS request filtering error' },
      { type: 'header', pattern: /Microsoft-IIS/i, confidence: 25, indicator: 'IIS server (not definitive)' },
      { type: 'status', pattern: /404|413|500/, confidence: 20, indicator: 'Common IIS filter responses' }
    ]
  },

  // Generic WAF detection
  {
    waf: { name: 'Generic WAF Protection', vendor: 'Unknown', category: 'other', description: 'Generic WAF-like behavior detected' },
    patterns: [
      { type: 'body', pattern: /request blocked|access forbidden|you don't have permission/i, confidence: 40, indicator: 'Generic block message' },
      { type: 'body', pattern: /security alert|malicious request|attack detected/i, confidence: 50, indicator: 'Security alert message' },
      { type: 'body', pattern: /this request has been blocked|your ip has been blocked/i, confidence: 55, indicator: 'IP block message' },
      { type: 'status', pattern: /403|406/, confidence: 15, indicator: 'Forbidden status (common WAF response)' }
    ]
  }
];

// ============================================================================
// Bypass Hints Database
// ============================================================================

const BYPASS_HINTS: BypassHint[] = [
  {
    technique: 'User-Agent Spoofing',
    difficulty: 'easy',
    description: 'Change User-Agent to a common browser or search engine bot to bypass basic filters',
    riskLevel: 'low',
    applicableTo: ['Cloudflare', 'AWS WAF', 'Generic WAF Protection']
  },
  {
    technique: 'IP Rotation',
    difficulty: 'easy',
    description: 'Use different IP addresses or proxy services to avoid rate limiting and IP blocks',
    riskLevel: 'low',
    applicableTo: ['Cloudflare', 'AWS WAF', 'Google Cloud Armor']
  },
  {
    technique: 'Encoding Bypass',
    difficulty: 'medium',
    description: 'Use URL encoding, double encoding, or Unicode encoding to evade pattern matching',
    riskLevel: 'medium',
    applicableTo: ['ModSecurity', 'NAXSI', 'Generic WAF Protection', 'Wordfence WAF']
  },
  {
    technique: 'Parameter Pollution',
    difficulty: 'medium',
    description: 'Send duplicate parameters with different values to confuse WAF parsing',
    riskLevel: 'medium',
    applicableTo: ['ModSecurity', 'F5 BIG-IP ASM', 'Barracuda WAF']
  },
  {
    technique: 'HTTP Method Tampering',
    difficulty: 'medium',
    description: 'Use alternative HTTP methods (PUT, DELETE, OPTIONS) that may not be filtered',
    riskLevel: 'medium',
    applicableTo: ['ModSecurity', 'NAXSI', 'IIS Request Filtering']
  },
  {
    technique: 'Case Variation',
    difficulty: 'easy',
    description: 'Mix case in keywords (e.g., ScRiPt instead of script) to bypass case-sensitive rules',
    riskLevel: 'low',
    applicableTo: ['ModSecurity', 'NAXSI', 'Generic WAF Protection']
  },
  {
    technique: 'Null Byte Injection',
    difficulty: 'medium',
    description: 'Insert null bytes (%00) to terminate strings early and bypass filters',
    riskLevel: 'medium',
    applicableTo: ['ModSecurity', 'IIS Request Filtering', 'Generic WAF Protection']
  },
  {
    technique: 'Chunked Transfer Encoding',
    difficulty: 'hard',
    description: 'Use chunked transfer encoding to obscure payload content',
    riskLevel: 'high',
    applicableTo: ['ModSecurity', 'F5 BIG-IP ASM', 'Barracuda WAF']
  },
  {
    technique: 'JSON Parameter Padding',
    difficulty: 'medium',
    description: 'Add extra whitespace or padding characters in JSON payloads',
    riskLevel: 'medium',
    applicableTo: ['AWS WAF', 'Cloudflare', 'Google Cloud Armor']
  },
  {
    technique: 'Header Manipulation',
    difficulty: 'medium',
    description: 'Modify X-Forwarded-For, Origin, Referer headers to appear as legitimate traffic',
    riskLevel: 'medium',
    applicableTo: ['Cloudflare', 'Akamai', 'Fastly', 'AWS WAF']
  },
  {
    technique: 'TLS Fingerprinting Bypass',
    difficulty: 'hard',
    description: 'Use TLS client libraries that mimic browser fingerprints',
    riskLevel: 'high',
    applicableTo: ['Cloudflare', 'Akamai', 'PerimeterX', 'Distil Networks']
  },
  {
    technique: 'JavaScript Challenge Solving',
    difficulty: 'hard',
    description: 'Automate JavaScript challenge solving using headless browsers',
    riskLevel: 'high',
    applicableTo: ['Cloudflare', 'PerimeterX', 'Distil Networks', 'Instart Logic']
  },
  {
    technique: 'Cookie Token Extraction',
    difficulty: 'hard',
    description: 'Extract and reuse valid session/verification cookies',
    riskLevel: 'high',
    applicableTo: ['Cloudflare', 'PerimeterX', 'Sucuri WAF', 'Imperva Incapsula']
  },
  {
    technique: 'Origin Header Spoofing',
    difficulty: 'easy',
    description: 'Set Origin header to match target domain for CSRF bypass attempts',
    riskLevel: 'low',
    applicableTo: ['Generic WAF Protection', 'ModSecurity']
  },
  {
    technique: 'Comment Injection',
    difficulty: 'medium',
    description: 'Insert HTML/SQL comments within keywords to break pattern matching',
    riskLevel: 'medium',
    applicableTo: ['ModSecurity', 'NAXSI', 'Wordfence WAF']
  },
  {
    technique: 'Alternative Representations',
    difficulty: 'hard',
    description: 'Use hex, octal, or decimal representations of characters',
    riskLevel: 'high',
    applicableTo: ['ModSecurity', 'F5 BIG-IP ASM', 'Barracuda WAF']
  },
  {
    technique: 'Protocol Smuggling',
    difficulty: 'expert',
    description: 'Smuggle requests through HTTP/2 downgrade or protocol confusion',
    riskLevel: 'high',
    applicableTo: ['Cloudflare', 'Akamai', 'F5 BIG-IP ASM']
  },
  {
    technique: 'Desync Attack',
    difficulty: 'expert',
    description: 'Exploit differences in request parsing between WAF and backend',
    riskLevel: 'high',
    applicableTo: ['F5 BIG-IP ASM', 'Citrix ADC', 'Nginx-based WAFs']
  },
  {
    technique: 'Regex DoS',
    difficulty: 'expert',
    description: 'Send payloads designed to cause catastrophic backtracking in WAF regex rules',
    riskLevel: 'high',
    applicableTo: ['ModSecurity', 'NAXSI', 'Generic WAF Protection']
  },
  {
    technique: 'Time-based Evasion',
    difficulty: 'hard',
    description: 'Space out requests to stay under rate limits while maintaining access',
    riskLevel: 'medium',
    applicableTo: ['Cloudflare', 'AWS WAF', 'Google Cloud Armor', 'Rate Limiting']
  }
];

// ============================================================================
// Utility Functions
// ============================================================================

/**
 * Extracts title from HTML content
 */
function extractTitle(html: string): string {
  const match = html.match(/<title[^>]*>(.*?)<\/title>/is);
  return match ? match[1].trim() : '';
}

/**
 * Parses cookies from Set-Cookie headers
 */
function parseCookies(headers: Record<string, string>): CookieInfo[] {
  const cookies: CookieInfo[] = [];
  
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === 'set-cookie') {
      const parts = value.split(';');
      if (parts.length === 0) continue;

      const [nameValue, ...attributes] = parts;
      const eqIndex = nameValue.indexOf('=');
      
      if (eqIndex > 0) {
        const name = nameValue.substring(0, eqIndex).trim();
        const cookieValue = nameValue.substring(eqIndex + 1).trim();
        
        const attrMap: Record<string, string> = {};
        for (const attr of attributes) {
          const attrParts = attr.trim().split('=');
          attrMap[attrParts[0].trim().toLowerCase()] = attrParts.length > 1 ? attrParts[1].trim() : '';
        }

        cookies.push({ name, value: cookieValue, attributes: attrMap });
      }
    }
  }

  return cookies;
}

/**
 * Normalizes headers to lowercase keys
 */
function normalizeHeaders(headers: Headers): Record<string, string> {
  const normalized: Record<string, string> = {};
  headers.forEach((value, key) => {
    normalized[key.toLowerCase()] = value;
  });
  return normalized;
}

/**
 * Creates a delay promise
 */
function delay(ms: number): Promise<void> {
  return new Promise(resolve => setTimeout(resolve, ms));
}

/**
 * Google Cloud Armor specific pattern matcher
 */
function googleCloudArmorPattern(text: string): RegExpMatchArray | null {
  return text.match(/google.*cloud armor|cloud armor.*block|google.*security policy/i);
}

// ============================================================================
// WAF Detection Engine
// ============================================================================

/**
 * Matches a single WAF fingerprint against response data
 */
function matchWAFFingerprint(
  fingerprint: WAFFingerprint,
  response: ResponseInfo
): DetectedWAF | null {
  const evidence: EvidenceItem[] = [];
  let maxConfidence = 0;
  let version: string | undefined;

  // Build searchable content
  const headerString = JSON.stringify(response.headers).toLowerCase();
  const cookieNames = response.cookies.map(c => c.name).join(' ').toLowerCase();
  const bodyLower = response.body.toLowerCase();
  const titleLower = response.title.toLowerCase();

  for (const pattern of fingerprint.patterns) {
    let testContent = '';
    
    switch (pattern.type) {
      case 'header':
        testContent = headerString;
        break;
      case 'cookie':
        testContent = cookieNames;
        break;
      case 'body':
        testContent = bodyLower;
        break;
      case 'title':
        testContent = titleLower;
        break;
      case 'status':
        testContent = response.statusCode.toString();
        break;
      default:
        continue;
    }

    const regex = typeof pattern.pattern === 'string' ? new RegExp(pattern.pattern, 'i') : pattern.pattern;
    
    if (regex.test(testContent)) {
      const match = regex.exec(testContent);
      
      evidence.push({
        type: pattern.type,
        value: match ? match[0] : pattern.pattern.toString(),
        indicator: pattern.indicator,
        confidence: pattern.confidence
      });

      if (pattern.confidence > maxConfidence) {
        maxConfidence = pattern.confidence;
      }
    }
  }

  // Require minimum confidence threshold
  if (evidence.length === 0 || maxConfidence < 40) {
    return null;
  }

  return {
    waf: fingerprint.waf,
    confidence: Math.min(maxConfidence, 100),
    evidence,
    version
  };
}

/**
 * Detects challenge pages (CAPTCHA, JavaScript challenges)
 */
function detectChallenge(response: ResponseInfo): ChallengeDetection {
  const evidence: string[] = [];
  const details: ChallengeDetails = {
    hasJavaScriptChallenge: false,
    hasCaptcha: false,
    challengeScript: undefined
  };

  // Check for Cloudflare challenge
  if (response.body.includes('Just a moment...') || 
      response.body.includes('Checking your browser') ||
      response.body.includes('challenges.cloudflare.com')) {
    evidence.push('Cloudflare JavaScript challenge detected');
    details.hasJavaScriptChallenge = true;
    details.challengeScript = 'challenges.cloudflare.com';
    return {
      detected: true,
      type: 'javascript',
      provider: 'Cloudflare',
      evidence,
      details
    };
  }

  // Check for reCAPTCHA
  if (response.body.includes('recaptcha') || response.body.includes('g-recaptcha')) {
    evidence.push('Google reCAPTCHA detected');
    details.hasCaptcha = true;
    details.captchaType = 'recaptcha';
  }

  // Check for hCaptcha
  if (response.body.includes('hcaptcha') || response.body.includes('h-captcha')) {
    evidence.push('hCaptcha detected');
    details.hasCaptcha = true;
    details.captchaType = 'hcaptcha';
  }

  // Check for Cloudflare Turnstile
  if (response.body.includes('cf-turnstile') || response.body.includes('challenges.cloudflare.com/turnstile')) {
    evidence.push('Cloudflare Turnstile detected');
    details.hasCaptcha = true;
    details.captchaType = 'turnstile';
  }

  // Check for generic JavaScript challenge
  if (response.body.includes('enable javascript') ||
      response.body.includes('enable JavaScript') ||
      response.body.includes('javascript is disabled') ||
      response.title.toLowerCase() === 'please wait...' ||
      response.title.toLowerCase() === 'verifying...') {
    evidence.push('Generic JavaScript challenge detected');
    details.hasJavaScriptChallenge = true;
  }

  // Check for cookie-based challenge
  const challengeCookies = response.cookies.filter(c =>
    c.name.startsWith('__cf') ||
    c.name.startsWith('_px') ||
    c.name.startsWith('_incap') ||
    c.name.startsWith('FORTIWAFSID')
  );

  if (challengeCookies.length > 0 && response.statusCode === 403) {
    evidence.push(`Cookie-based challenge (${challengeCookies.map(c => c.name).join(', ')})`);
    details.cookieName = challengeCookies[0].name;
  }

  // Determine challenge type
  if (!details.hasJavaScriptChallenge && !details.hasCaptcha && evidence.length > 0) {
    return {
      detected: true,
      type: 'cookie',
      evidence,
      details
    };
  }

  if (details.hasCaptcha) {
    return {
      detected: true,
      type: 'captcha',
      provider: details.captchaType,
      evidence,
      details
    };
  }

  if (details.hasJavaScriptChallenge) {
    return {
      detected: true,
      type: 'javascript',
      evidence,
      details
    };
  }

  return {
    detected: false,
    type: 'unknown',
    evidence: [],
    details
  };
}

/**
 * Detects rate limiting based on headers and response timing
 */
function detectRateLimiting(
  normalResponse: ResponseInfo,
  headers: Record<string, string>
): RateLimitingResult {
  const evidence: string[] = [];
  const headersFound: Record<string, string> = {};

  // Common rate limiting headers
  const rateLimitHeaders = [
    'x-ratelimit-limit',
    'x-ratelimit-remaining',
    'x-ratelimit-reset',
    'x-rate-limit-limit',
    'x-rate-limit-remaining',
    'x-rate-limit-reset',
    'retry-after',
    'x-retry-after',
    'x-ratelimit-key',
    'x-rate-limit-exceeded'
  ];

  for (const header of rateLimitHeaders) {
    if (headers[header]) {
      headersFound[header] = headers[header];
      evidence.push(`Rate limit header found: ${header}: ${headers[header]}`);
    }
  }

  // Check for 429 Too Many Requests
  if (normalResponse.statusCode === 429) {
    evidence.push('HTTP 429 Too Many Requests status');
  }

  // Check for Retry-After header
  if (headers['retry-after'] || headers['x-retry-after']) {
    const retryAfter = headers['retry-after'] || headers['x-retry-after'];
    evidence.push(`Retry-After header: ${retryAfter}`);
  }

  // Estimate rate limit if possible
  let estimatedLimit;
  if (headersFound['x-ratelimit-limit']) {
    const limit = parseInt(headersFound['x-ratelimit-limit'], 10);
    if (!isNaN(limit)) {
      estimatedLimit = {};
      // Try to determine time window
      if (headersFound['x-ratelimit-reset']) {
        const reset = parseInt(headersFound['x-ratelimit-reset'], 10);
        if (!isNaN(reset)) {
          estimatedLimit.requestsPerSecond = limit;
          estimatedLimit.windowSeconds = reset;
        }
      }
    }
  }

  return {
    detected: evidence.length > 0,
    evidence,
    headersFound,
    estimatedLimit
  };
}

/**
 * Analyzes security headers for WAF indicators
 */
function analyzeSecurityHeaders(headers: Record<string, string>): SecurityHeaderAnalysis {
  const headerInfos: SecurityHeaderInfo[] = [];
  const wafIndicators: string[] = [];
  const missingHeaders: string[] = [];

  // Known security headers
  const knownHeaders: { name: string; isWAFIndicator: boolean; description: string }[] = [
    { name: 'strict-transport-security', isWAFIndicator: false, description: 'HSTS - Forces HTTPS connections' },
    { name: 'content-security-policy', isWAFIndicator: false, description: 'CSP - Controls resource loading' },
    { name: 'x-content-type-options', isWAFIndicator: false, description: 'Prevents MIME sniffing' },
    { name: 'x-frame-options', isWAFIndicator: false, description: 'Prevents clickjacking' },
    { name: 'x-xss-protection', isWAFIndicator: false, description: 'XSS filter (legacy)' },
    { name: 'referrer-policy', isWAFIndicator: false, description: 'Controls referrer info' },
    { name: 'permissions-policy', isWAFIndicator: false, description: 'Controls browser features' },
    { name: 'cross-origin-opener-policy', isWAFIndicator: false, description: 'Cross-origin isolation' },
    { name: 'cross-origin-resource-policy', isWAFIndicator: false, description: 'Cross-origin resource control' },
    { name: 'cache-control', isWAFIndicator: false, description: 'Caching directives' },
    // WAF-related headers
    { name: 'x-cdn', isWAFIndicator: true, description: 'CDN identifier' },
    { name: 'x-cache', isWAFIndicator: true, description: 'Cache status (often CDN/WAF)' },
    { name: 'x-request-id', isWAFIndicator: true, description: 'Request tracking (common in WAFs)' },
    { name: 'server', isWAFIndicator: true, description: 'Server software (may reveal WAF)' },
    { name: 'x-powered-by', isWAFIndicator: true, description: 'Technology disclosure' }
  ];

  for (const headerInfo of knownHeaders) {
    const value = Object.entries(headers).find(
      ([k]) => k.toLowerCase() === headerInfo.name
    )?.[1];

    if (value) {
      headerInfos.push({
        name: headerInfo.name,
        value,
        present: true,
        isWAFIndicator: headerInfo.isWAFIndicator,
        description: headerInfo.description
      });

      if (headerInfo.isWAFIndicator) {
        wafIndicators.push(`${headerInfo.name}: ${value}`);
      }
    } else {
      headerInfos.push({
        name: headerInfo.name,
        value: '',
        present: false,
        isWAFIndicator: headerInfo.isWAFIndicator,
        description: headerInfo.description
      });

      // Only flag important missing headers
      if (['strict-transport-security', 'content-security-policy', 'x-frame-options'].includes(headerInfo.name)) {
        missingHeaders.push(headerInfo.name);
      }
    }
  }

  return {
    headers: headerInfos,
    wafIndicators,
    missingRecommendedHeaders: missingHeaders
  };
}

/**
 * Generates relevant bypass hints for detected WAFs
 */
function generateBypassHints(detectedWAFs: DetectedWAF[]): BypassHint[] {
  const wafNames = detectedWAFs.map(d => d.waf.name);
  
  return BYPASS_HINTS.filter(hint =>
    hint.applicableTo.some(waf => 
      wafNames.some(name => name.toLowerCase().includes(waf.toLowerCase()) || 
                         waf.toLowerCase().includes(name.toLowerCase()))
    )
  ).sort((a, b) => {
    const difficultyOrder = { easy: 0, medium: 1, hard: 2, expert: 3 };
    return difficultyOrder[a.difficulty] - difficultyOrder[b.difficulty];
  });
}

/**
 * Analyzes generic WAF behaviors from response comparison
 */
function analyzeGenericBehaviors(
  normalResponse: ResponseInfo,
  attackResponse?: ResponseInfo
): WAFBehavior[] {
  const behaviors: WAFBehavior[] = [];

  if (!attackResponse) return behaviors;

  // Status code change on attack
  if (normalResponse.statusCode !== attackResponse.statusCode) {
    if ([403, 406, 429, 503].includes(attackResponse.statusCode)) {
      behaviors.push({
        behavior: 'Request blocking on suspicious input',
        severity: 'high',
        description: 'WAF returns different status code when attack payload is sent',
        evidence: `Normal: ${normalResponse.statusCode}, Attack: ${attackResponse.statusCode}`
      });
    }
  }

  // Response size difference (may indicate blocking)
  const sizeDiff = Math.abs(normalResponse.body.length - attackResponse.body.length);
  if (sizeDiff > normalResponse.body.length * 0.5) {
    behaviors.push({
      behavior: 'Response modification on attack',
      severity: 'medium',
      description: 'Response size changes significantly with attack payload',
      evidence: `Normal: ${normalResponse.body.length} bytes, Attack: ${attackResponse.body.length} bytes`
    });
  }

  // Body content change
  if (normalResponse.body !== attackResponse.body &&
      attackResponse.body.length > 0) {
    const blockedPatterns = [
      /blocked|denied|forbidden|rejected/i,
      /waf|firewall|security/i,
      /malicious|attack|suspicious/i,
      /captcha|challenge|verify/i
    ];

    for (const pattern of blockedPatterns) {
      if (pattern.test(attackResponse.body) && !pattern.test(normalResponse.body)) {
        behaviors.push({
          behavior: 'Security message injection',
          severity: 'high',
          description: 'Attack response contains security/blocking messages',
          evidence: `Pattern matched: ${pattern.source}`
        });
        break;
      }
    }
  }

  // Timing analysis (WAF may add latency)
  const timingDiff = attackResponse.responseTime - normalResponse.responseTime;
  if (timingDiff > 200) {
    behaviors.push({
      behavior: 'Increased latency on attack',
      severity: 'low',
      description: 'Attack requests take longer to process (possible inspection)',
      evidence: `Additional ${timingDiff}ms latency`
    });
  }

  return behaviors;
}

// ============================================================================
// Main Detection Function
// ============================================================================

/**
 * Performs comprehensive WAF detection on target URL
 */
async function detectWAF(options: ScanOptions): Promise<WAFDetectionResult> {
  const startTime = Date.now();
  const {
    url,
    userAgent = 'Mozilla/5.0 (compatible; SecurityScanner/1.0)',
    timeout = 15000,
    aggressiveMode = false,
    testPayloads = false
  } = options;

  console.log(`[${new Date().toISOString()}] Starting WAF detection for: ${url}`);

  try {
    // Make initial request
    const normalStartTime = Date.now();
    const normalResponse = await fetch(url, {
      method: 'GET',
      redirect: 'follow',
      signal: AbortSignal.timeout(timeout),
      headers: {
        'User-Agent': userAgent,
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.9'
      }
    });
    const normalResponseTime = Date.now() - normalStartTime;

    const normalHeaders = normalizeHeaders(normalResponse.headers);
    const normalBody = await normalResponse.text();

    const normalResponseInfo: ResponseInfo = {
      statusCode: normalResponse.status,
      headers: normalHeaders,
      cookies: parseCookies(normalHeaders),
      body: normalBody,
      title: extractTitle(normalBody),
      responseTime: normalResponseTime
    };

    // Run WAF fingerprint matching
    const detectedWAFs: DetectedWAF[] = [];
    for (const fingerprint of WAF_DATABASE) {
      const result = matchWAFFingerprint(fingerprint, normalResponseInfo);
      if (result) {
        detectedWAFs.push(result);
      }
    }

    // Sort by confidence
    detectedWAFs.sort((a, b) => b.confidence - a.confidence);

    // Filter low-confidence results (keep only those >= 50% unless it's the only one)
    let finalWAFs = detectedWAFs.filter(w => w.confidence >= 50);
    if (finalWAFs.length === 0 && detectedWAFs.length > 0) {
      finalWAFs = [detectedWAFs[0]]; // Keep best match even if below threshold
    }

    // Remove "Generic WAF" if we have more specific detections
    if (finalWAFs.length > 1) {
      finalWAFs = finalWAFs.filter(w => w.waf.name !== 'Generic WAF Protection');
    }

    // Detect challenges
    const challengeResult = detectChallenge(normalResponseInfo);

    // Detect rate limiting
    const rateLimitResult = detectRateLimiting(normalResponseInfo, normalHeaders);

    // Analyze security headers
    const securityHeaders = analyzeSecurityHeaders(normalHeaders);

    // Generate bypass hints
    const bypassHints = generateBypassHints(finalWAFs);

    // Analyze generic behaviors (if aggressive mode or payloads enabled)
    let genericBehaviors: WAFBehavior[] = [];
    let attackResponse: ResponseInfo | undefined;

    if (aggressiveMode || testPayloads) {
      // Send a simple attack payload
      try {
        const attackStartTime = Date.now();
        const attackResp = await fetch(url, {
          method: 'POST',
          redirect: 'manual',
          signal: AbortSignal.timeout(timeout),
          headers: {
            'User-Agent': userAgent,
            'Content-Type': 'application/x-www-form-urlencoded',
            'Accept': 'text/html,application/xhtml+xml'
          },
          body: 'q=<script>alert("xss")</script>&id=1 OR 1=1&path=../../../etc/passwd'
        });
        
        const attackHeaders = normalizeHeaders(attackResp.headers);
        const attackBody = await attackResp.text();
        
        attackResponse = {
          statusCode: attackResp.status,
          headers: attackHeaders,
          cookies: parseCookies(attackHeaders),
          body: attackBody,
          title: extractTitle(attackBody),
          responseTime: Date.now() - attackStartTime
        };

        genericBehaviors = analyzeGenericBehaviors(normalResponseInfo, attackResponse);
      } catch {
        // Attack request failed, skip behavior analysis
      }
    }

    const duration = Date.now() - startTime;
    console.log(`[${new Date().toISOString()}] WAF detection completed in ${duration}ms`);

    return {
      url,
      timestamp: new Date().toISOString(),
      scanDuration: duration,
      detectedWAF: finalWAFs.length > 0 ? finalWAFs : null,
      hasWAF: finalWAFs.length > 0,
      wafCount: finalWAFs.length,
      challengeDetected: challengeResult.detected ? challengeResult : null,
      rateLimiting: rateLimitResult.detected ? rateLimitResult : null,
      securityHeaders,
      bypassHints,
      genericBehaviors,
      rawResponses: {
        normal: normalResponseInfo,
        maliciousPayload: attackResponse
      }
    };

  } catch (error) {
    console.error('Error during WAF detection:', error);
    throw new Error(`Failed to detect WAF: ${error instanceof Error ? error.message : 'Unknown error'}`);
  }
}

// ============================================================================
// HTTP Server
// ============================================================================

function createServer(port: number) {
  const server = Bun.serve({
    port,
    async fetch(request: Request): Promise<Response> {
      const url = new URL(request.url);
      const path = url.pathname;
      
      const corsHeaders = {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type',
        'Content-Type': 'application/json'
      };

      if (request.method === 'OPTIONS') {
        return new Response(null, { status: 204, headers: corsHeaders });
      }

      try {
        // Health check
        if (path === '/health' || path === '/') {
          return Response.json({
            success: true,
            data: {
              service: 'WAF Detector',
              version: '1.0.0',
              status: 'healthy',
              uptime: process.uptime(),
              wafDatabaseSize: WAF_DATABASE.length,
              endpoints: [
                'POST /api/detect - Full WAF detection',
                'POST /api/quick - Quick header-only detection',
                'GET /api/wafs - List all supported WAFs',
                'GET /api/bypass-hints - Get bypass techniques database'
              ]
            },
            timestamp: new Date().toISOString()
          } as APIResponse<any>, { headers: corsHeaders });
        }

        const getBody = async (): Promise<Record<string, any>> => {
          try {
            return await request.json();
          } catch {
            return {};
          }
        };

        // Full detection endpoint
        if (path === '/api/detect' && request.method === 'POST') {
          const body = await getBody();
          const { url, userAgent, timeout, aggressiveMode, testPayloads } = body;

          if (!url) {
            return Response.json({
              success: false,
              error: 'Missing required parameter: url',
              timestamp: new Date().toISOString()
            } as APIResponse<null>, { status: 400, headers: corsHeaders });
          }

          try {
            new URL(url);
          } catch {
            return Response.json({
              success: false,
              error: `Invalid URL format: ${url}`,
              timestamp: new Date().toISOString()
            } as APIResponse<null>, { status: 400, headers: corsHeaders });
          }

          const result = await detectWAF({
            url,
            userAgent,
            timeout: timeout || 15000,
            aggressiveMode: aggressiveMode || false,
            testPayloads: testPayloads || false
          });

          return Response.json({
            success: true,
            data: result,
            timestamp: new Date().toISOString()
          } as APIResponse<WAFDetectionResult>, { headers: corsHeaders });
        }

        // Quick detection (headers only)
        if (path === '/api/quick' && request.method === 'POST') {
          const body = await getBody();
          const { url, timeout = 5000 } = body;

          if (!url) {
            return Response.json({
              success: false,
              error: 'Missing required parameter: url',
              timestamp: new Date().toISOString()
            } as APIResponse<null>, { status: 400, headers: corsHeaders });
          }

          try {
            const startTime = Date.now();
            const response = await fetch(url, {
              method: 'HEAD',
              redirect: 'follow',
              signal: AbortSignal.timeout(timeout),
              headers: { 'User-Agent': 'Mozilla/5.0 (compatible; SecurityScanner/1.0)' }
            });

            const headers = normalizeHeaders(response.headers);
            
            // Quick header-based matching
            const quickResults: DetectedWAF[] = [];
            for (const fp of WAF_DATABASE) {
              const headerPatterns = fp.patterns.filter(p => p.type === 'header');
              
              for (const pattern of headerPatterns) {
                const headerStr = JSON.stringify(headers).toLowerCase();
                const regex = typeof pattern.pattern === 'string' ? new RegExp(pattern.pattern, 'i') : pattern.pattern;
                
                if (regex.test(headerStr)) {
                  quickResults.push({
                    waf: fp.waf,
                    confidence: pattern.confidence,
                    evidence: [{
                      type: 'header',
                      value: regex.source,
                      indicator: pattern.indicator,
                      confidence: pattern.confidence
                    }]
                  });
                  break;
                }
              }
            }

            quickResults.sort((a, b) => b.confidence - a.confidence);

            return Response.json({
              success: true,
              data: {
                url: response.url || url,
                timestamp: new Date().toISOString(),
                scanDuration: Date.now() - startTime,
                detectedWAF: quickResults.slice(0, 5),
                hasWAF: quickResults.length > 0,
                wafCount: quickResults.length,
                responseInfo: {
                  statusCode: response.status,
                  headers
                }
              },
              timestamp: new Date().toISOString()
            } as APIResponse<any>, { headers: corsHeaders });

          } catch (error) {
            return Response.json({
              success: false,
              error: `Failed to fetch URL: ${error instanceof Error ? error.message : 'Unknown error'}`,
              timestamp: new Date().toISOString()
            } as APIResponse<null>, { status: 500, headers: corsHeaders });
          }
        }

        // List all WAFs
        if (path === '/api/wafs' && request.method === 'GET') {
          const { searchParams } = url;
          const categoryFilter = searchParams.get('category');

          let wafs = WAF_DATABASE;
          if (categoryFilter) {
            wafs = wafs.filter(fp => fp.waf.category === categoryFilter);
          }

          return Response.json({
            success: true,
            data: {
              total: wafs.length,
              wafs: wafs.map(fp => ({
                name: fp.waf.name,
                vendor: fp.waf.vendor,
                category: fp.waf.category,
                website: fp.waf.website,
                description: fp.waf.description,
                patternCount: fp.patterns.length
              }))
            },
            timestamp: new Date().toISOString()
          } as APIResponse<any>, { headers: corsHeaders });
        }

        // List bypass hints
        if (path === '/api/bypass-hints' && request.method === 'GET') {
          const { searchParams } = url;
          const wafFilter = searchParams.get('waf');
          
          let hints = BYPASS_HINTS;
          if (wafFilter) {
            hints = hints.filter(h => h.applicableTo.some(a => 
              a.toLowerCase().includes(wafFilter!.toLowerCase())
            ));
          }

          return Response.json({
            success: true,
            data: {
              total: hints.length,
              hints
            },
            timestamp: new Date().toISOString()
          } as APIResponse<any>, { headers: corsHeaders });
        }

        // 404
        return Response.json({
          success: false,
          error: `Endpoint not found: ${request.method} ${path}`,
          timestamp: new Date().toISOString()
        } as APIResponse<null>, { status: 404, headers: corsHeaders });

      } catch (error) {
        console.error('Error handling request:', error);
        return Response.json({
          success: false,
          error: error instanceof Error ? error.message : 'Internal server error',
          timestamp: new Date().toISOString()
        } as APIResponse<null>, { status: 500, headers: corsHeaders });
      }
    }
  });

  console.log(`🛡️  WAF Detector Service running on http://localhost:${port}`);
  console.log(`   Health check: http://localhost:${port}/health`);
  
  return server;
}

// ============================================================================
// CLI Support
// ============================================================================

async function runCLI() {
  const args = process.argv.slice(2);
  
  if (args.length === 0 || args.includes('--help')) {
    console.log(`
╔═══════════════════════════════════════════════════════════════╗
║           WAF (Web Application Firewall) Detector             ║
║                   Enterprise Edition                          ║
║                                                               ║
║  Usage: bun index.ts <url> [options]                          ║
║                                                               ║
║  Options:                                                     ║
║    --json          Output in JSON format                      ║
║    --quick         Quick header-only detection                ║
║    --aggressive    Send test payloads for behavior analysis   ║
║    --timeout <ms>  Request timeout in milliseconds            ║
║    --port <port>   Run as API server on specified port        ║
║    --help          Show this help message                     ║
║                                                               ║
║  Examples:                                                    ║
║    bun index.ts https://example.com                           ║
║    bun index.ts https://example.com --aggressive              ║
║    bun index.ts https://example.com --json                    ║
║    bun index.ts --server 3023                                ║
╚═══════════════════════════════════════════════════════════════╝
    `);
    process.exit(0);
  }

  const portIndex = args.indexOf('--port') !== -1 ? args.indexOf('--port') + 1 : 
                    args.indexOf('--server') !== -1 ? args.indexOf('--server') + 1 : -1;
  
  if (portIndex !== -1 && args[portIndex]) {
    const port = parseInt(args[portIndex], 10);
    createServer(port);
    return;
  }

  const target = args.find(a => !a.startsWith('--'));
  if (!target) {
    console.error('Error: No URL specified');
    process.exit(1);
  }

  const outputJson = args.includes('--json');
  const aggressiveMode = args.includes('--aggressive');
  const timeoutIdx = args.indexOf('--timeout');
  const timeout = timeoutIdx !== -1 ? parseInt(args[timeoutIdx + 1], 10) : undefined;

  try {
    const result = await detectWAF({
      url: target,
      timeout: timeout || 15000,
      aggressiveMode,
      testPayloads: aggressiveMode
    });

    if (outputJson) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      printReport(result);
    }
  } catch (error) {
    console.error('Error:', error instanceof Error ? error.message : error);
    process.exit(1);
  }
}

function printReport(result: WAFDetectionResult): void {
  console.log('\n' + '='.repeat(70));
  console.log(`  WAF DETECTION REPORT: ${result.url}`);
  console.log('='.repeat(70));
  console.log(`  Timestamp:     ${result.timestamp}`);
  console.log(`  Scan Duration: ${result.scanDuration}ms`);
  console.log(`  WAF Detected:  ${result.hasWAF ? 'YES' : 'NO'}`);
  console.log(`  WAF Count:     ${result.wafCount}`);
  console.log('='.repeat(70));

  // Detected WAFs
  if (result.detectedWAF && result.detectedWAF.length > 0) {
    console.log('\n🛡️  DETECTED WAF(s):');
    for (const waf of result.detectedWAF) {
      console.log(`\n   📌 ${waf.waf.name}`);
      console.log(`      Vendor:    ${waf.waf.vendor}`);
      console.log(`      Category:  ${waf.waf.category}`);
      console.log(`      Confidence: ${waf.confidence}%`);
      if (waf.waf.website) {
        console.log(`      Website:   ${waf.waf.website}`);
      }
      console.log(`      Description: ${waf.waf.description}`);
      
      console.log('\n      Evidence:');
      for (const ev of waf.evidence) {
        console.log(`         • [${ev.type.toUpperCase()}] ${ev.indicator} (${ev.confidence}% confidence)`);
        console.log(`           Value: ${ev.value.substring(0, 80)}${ev.value.length > 80 ? '...' : ''}`);
      }
    }
  } else {
    console.log('\n✅ No WAF detected');
  }

  // Challenge detection
  if (result.challengeDetected?.detected) {
    const ch = result.challengeDetected;
    console.log('\n⚠️  CHALLENGE DETECTION:');
    console.log(`   Type: ${ch.type}${ch.provider ? ` (${ch.provider})` : ''}`);
    console.log(`   Evidence:`);
    for (const ev of ch.evidence) {
      console.log(`     • ${ev}`);
    }
  }

  // Rate limiting
  if (result.rateLimiting?.detected) {
    const rl = result.rateLimiting;
    console.log('\n⏱️  RATE LIMITING DETECTED:');
    console.log(`   Evidence:`);
    for (const ev of rl.evidence) {
      console.log(`     • ${ev}`);
    }
    if (rl.headersFound) {
      console.log('   Headers:');
      for (const [k, v] of Object.entries(rl.headersFound)) {
        console.log(`     • ${k}: ${v}`);
      }
    }
  }

  // Security headers
  console.log('\n🔒 SECURITY HEADERS:');
  const present = result.securityHeaders.headers.filter(h => h.present);
  const missing = result.securityHeaders.headers.filter(h => !h.present);
  
  console.log(`   Present (${present.length}):`);
  for (const h of present.slice(0, 8)) {
    console.log(`     ✅ ${h.name}: ${h.value.substring(0, 50)}${h.value.length > 50 ? '...' : ''}`);
  }
  
  if (missing.length > 0) {
    console.log(`\n   Missing Recommended (${missing.length}):`);
    for (const h of missing) {
      console.log(`     ❌ ${h.name} - ${h.description}`);
    }
  }

  // Bypass hints
  if (result.bypassHints.length > 0) {
    console.log('\n💡 POTENTIAL BYPASS TECHNIQUES:');
    for (const hint of result.bypassHints.slice(0, 8)) {
      console.log(`   [${hint.difficulty.toUpperCase()}] ${hint.technique}`);
      console.log(`       ${hint.description}`);
      console.log(`       Risk Level: ${hint.riskLevel.toUpperCase()}`);
    }
  }

  // Generic behaviors
  if (result.genericBehaviors.length > 0) {
    console.log('\n🔍 WAF BEHAVIOR ANALYSIS:');
    for (const behavior of result.genericBehaviors) {
      console.log(`   [${behavior.severity.toUpperCase()}] ${behavior.behavior}`);
      console.log(`       ${behavior.description}`);
      console.log(`       Evidence: ${behavior.evidence}`);
    }
  }

  console.log('\n' + '='.repeat(70));
  console.log('  END OF REPORT');
  console.log('='.repeat(70) + '\n');
}

// ============================================================================
// Entry Point
// ============================================================================

const isMainModule = import.meta.path === Bun.main;

if (isMainModule) {
  const args = process.argv.slice(2);
  const hasPortFlag = args.includes('--port') || args.includes('--server');
  
  if (hasPortFlag) {
    const portIndex = args.indexOf('--port') !== -1 ? args.indexOf('--port') + 1 : 
                      args.indexOf('--server') !== -1 ? args.indexOf('--server') + 1 : -1;
    const port = portIndex !== -1 ? parseInt(args[portIndex], 10) || 3023 : 3023;
    createServer(port);
  } else if (args.length > 0) {
    runCLI();
  } else {
    createServer(3023);
  }
}

export {
  detectWAF,
  WAF_DATABASE,
  BYPASS_HINTS
};

export type {
  WAFDetectionResult,
  DetectedWAF,
  WAFProduct,
  WAFFingerprint,
  ChallengeDetection,
  RateLimitingResult,
  SecurityHeaderAnalysis,
  BypassHint,
  WAFBehavior,
  ScanOptions,
  APIResponse
};
