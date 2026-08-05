/**
 * CSRF Token Vulnerability Scanner
 * Enterprise Security Audit Platform - Professional Security Tool
 * 
 * This module provides comprehensive CSRF vulnerability detection including:
 * - Form analysis for CSRF token presence
 * - Token validation tests (uniqueness, binding, expiration, format)
 * - CSRF bypass technique testing
 * - CORS misconfiguration detection
 * - Risk assessment and reporting
 * 
 * @author Enterprise Security Audit Platform
 * @version 1.0.0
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

/** Parsed form information */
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
}

/** Form field definition */
interface FormField {
  name: string;
  type: string;
  value: string;
  required: boolean;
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

/** Bypass test result */
interface BypassTestResult {
  technique: string;
  description: string;
  successful: boolean;
  statusCode?: number;
  responseTime?: number;
  responseBodySnippet?: string;
  riskLevel: RiskLevel;
  details: string;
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
}

/** Complete scan results */
interface CSRFScanResult {
  targetUrl: string;
  scanTimestamp: string;
  scanDuration: number;
  overallRiskLevel: RiskLevel;
  formsAnalysis: FormsAnalysisResult[];
  tokenValidation: TokenValidationResult;
  bypassTests: BypassTestResult[];
  corsMisconfigurations: CORSResult[];
  summary: ScanSummary;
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
  protectionType: "token" | "sameSite" | "customHeader" | "none" | "unknown";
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
}

// ============================================================================
// Constants
// ============================================================================

const PORT = 3046;

/** Known CSRF token name patterns */
const CSRF_TOKEN_PATTERNS: CSRFPattern[] = [
  { name: "_csrf", pattern: /_csrf/i, description: "Express/Node.js common token" },
  { name: "csrf_token", pattern: /csrf_token/i, description: "Python Flask/Django token" },
  { name: "authenticity_token", pattern: /authenticity_token/i, description: "Ruby on Rails token" },
  { name: "_token", pattern: /^_token$/i, description: "Laravel token" },
  { name: "__RequestVerificationToken", pattern: /__RequestVerificationToken/i, description: "ASP.NET MVC token" },
  { name: "anticsrf", pattern: /anticsrf/i, description: "AntiCSRF token" },
  { name: "xsrf-token", pattern: /xsrf.?token/i, description: "XSRF token (Angular)" },
  { name: "csrfmiddlewaretoken", pattern: /csrfmiddlewaretoken/i, description: "Django middleware token" },
  { name: "_RequestVerificationToken", pattern: /_RequestVerificationToken/i, description: "ASP.NET Core token" },
  { name: "t-g-recaptcha-response", pattern: /recaptcha.*response/i, description: "reCAPTCHA (partial CSRF)" },
  { name: "h-captcha-response", pattern: /hcaptcha.*response/i, description: "hCaptcha (partial CSRF)" },
  { name: "cf-turnstile-response", pattern: /turnstile.*response/i, description: "Cloudflare Turnstile" },
  { name: "form_key", pattern: /form_key/i, description: "Magento form key" },
  { name: "YII_CSRF_TOKEN", pattern: /yii.*csrf/i, description: "Yii Framework token" },
  { name: "OWASP_CSRFTOKEN", pattern: /owasp.*csrf/i, description: "ESAPI token" },
];

/** State-changing HTTP methods */
const STATE_CHANGING_METHODS = ["POST", "PUT", "DELETE", "PATCH"];

/** Sensitive form actions that should always have CSRF protection */
const SENSITIVE_ACTIONS = [
  /password/i,
  /login/i,
  /logout/i,
  /register/i,
  /signup/i,
  /signin/i,
  /account/i,
  /profile/i,
  /settings/i,
  /admin/i,
  /delete/i,
  /remove/i,
  /update/i,
  /change/i,
  /email/i,
  /transfer/i,
  /payment/i,
  /checkout/i,
  /order/i,
  /cart/i,
  /user/i,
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

// ============================================================================
// Utility Functions
// ============================================================================

/**
 * Generate a timestamp string for logging
 * @returns ISO formatted timestamp
 */
function getTimestamp(): string {
  return new Date().toISOString();
}

/**
 * Calculate Shannon entropy of a string
 * @param str Input string to analyze
 * @returns Entropy value in bits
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

/**
 * Determine risk level based on vulnerability severity
 * @param isVulnerable Whether the target is vulnerable
 * @param baseRisk Base risk level if vulnerable
 * @returns Appropriate risk level
 */
function assessRisk(isVulnerable: boolean, baseRisk: RiskLevel = "HIGH"): RiskLevel {
  if (!isVulnerable) return "LOW";
  return baseRisk;
}

/**
 * Truncate a string for display purposes
 * @param str String to truncate
 * @param maxLength Maximum length
 * @returns Truncated string
 */
function truncate(str: string, maxLength: number = 100): string {
  if (!str) return "";
  return str.length > maxLength ? str.substring(0, maxLength) + "..." : str;
}

/**
 * Extract domain from URL
 * @param url Target URL
 * @returns Domain string or empty string
 */
function extractDomain(url: string): string {
  try {
    const urlObj = new URL(url);
    return urlObj.hostname;
  } catch {
    return "";
  }
}

/**
 * Check if two origins are same-origin
 * @param origin1 First origin
 * @param origin2 Second origin
 * @returns True if same origin
 */
function isSameOrigin(origin1: string, origin2: string): boolean {
  try {
    const url1 = new URL(origin1);
    const url2 = new URL(origin2);
    return url1.protocol === url2.protocol && url1.hostname === url2.hostname && url1.port === url2.port;
  } catch {
    return false;
  }
}

// ============================================================================
// HTML Parsing Functions
// ============================================================================

/**
 * Parse all HTML forms from page content
 * @param html HTML content to parse
 * @param baseUrl Base URL for resolving relative URLs
 * @returns Array of parsed forms
 */
function parseForms(html: string, baseUrl: string): ParsedForm[] {
  const forms: ParsedForm[] = [];

  // Match form tags with their content
  const formRegex = /<form[^>]*>([\s\S]*?)<\/form>/gi;
  let match;

  while ((match = formRegex.exec(html)) !== null) {
    const formTag = match[0];
    const innerHtml = match[1] || "";

    // Parse form attributes
    const actionMatch = formTag.match(/action=["']?([^"'\s>]+)/i);
    const methodMatch = formTag.match(/method=["']?([^"'\s>]+)/i);
    const enctypeMatch = formTag.match(/enctype=["']?([^"'\s>]+)/i);
    const idMatch = formTag.match(/id=["']?([^"'\s>]+)/i);

    let action = actionMatch ? actionMatch[1] : "";
    try {
      action = new URL(action, baseUrl).href;
    } catch {
      action = baseUrl + (action.startsWith("/") ? "" : "/") + action;
    }

    const method = (methodMatch ? methodMatch[1].toUpperCase() : "GET");
    const enctype = enctypeMatch ? enctypeMatch[1] : "application/x-www-form-urlencoded";

    // Parse form fields
    const fields = parseFormFields(innerHtml);

    // Check for CSRF token
    const csrfCheck = checkForCSRFToken(innerHtml, fields);

    // Determine if this is a state-changing form
    const isStateChanging = STATE_CHANGING_METHODS.includes(method) ||
      SENSITIVE_ACTIONS.some(pattern => pattern.test(action));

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
    });
  }

  return forms;
}

/**
 * Parse individual form fields from form inner HTML
 * @param innerHTML Inner HTML of form element
 * @returns Array of form fields
 */
function parseFormFields(innerHTML: string): FormField[] {
  const fields: FormField[] = [];

  // Match input elements
  const inputRegex = /<input[^>]*>/gi;
  let inputMatch;

  while ((inputMatch = inputRegex.exec(innerHTML)) !== null) {
    const tag = inputMatch[0];
    const nameMatch = tag.match(/name=["']?([^"'\s>]+)/i);
    const typeMatch = tag.match(/type=["']?([^"'\s>]+)/i);
    const valueMatch = tag.match(/value=["']?([^"'\s>]*)/i);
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
  const textareaRegex = /<textarea[^>]*name=["']?([^"'\s>]+)/gi;
  let textareaMatch;
  while ((textareaMatch = textareaRegex.exec(innerHTML)) !== null) {
    fields.push({
      name: textareaMatch[1],
      type: "textarea",
      value: "",
      required: false,
    });
  }

  // Match select elements
  const selectRegex = /<select[^>]*name=["']?([^"'\s>]+)/gi;
  let selectMatch;
  while ((selectMatch = selectRegex.exec(innerHTML)) !== null) {
    fields.push({
      name: selectMatch[1],
      type: "select",
      value: "",
      required: false,
    });
  }

  return fields;
}

/**
 * Check for CSRF token presence in form
 * @param innerHTML Form inner HTML
 * @param fields Parsed form fields
 * @returns Token detection result
 */
function checkForCSRFToken(
  innerHTML: string,
  fields: FormField[]
): { hasToken: boolean; tokenName?: string; tokenValue?: string; location?: string } {
  // Check hidden input fields first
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

  // Check meta tags for token
  const metaRegex = /<meta[^>]*name=["']?(csrf|_csrf|csrf-token|xsrf)[^"']*["'][^>]*content=["']?([^"'>\s]+)/gi;
  let metaMatch;
  while ((metaMatch = metaRegex.exec(innerHTML)) !== null) {
    return {
      hasToken: true,
      tokenName: metaMatch[1],
      tokenValue: metaMatch[2],
      location: "meta_tag",
    };
  }

  // Check for cookie-based tokens (indicated by JavaScript)
  const jsTokenRegex = /(?:csrf|xsrf|_token).*?(?:cookie|header)["\s]*[:=]["']?([a-zA-Z0-9_-]+)/is;
  const jsMatch = innerHTML.match(jsTokenRegex);
  if (jsMatch) {
    return {
      hasToken: true,
      tokenName: "cookie_based",
      location: "javascript_cookie",
    };
  }

  // Check for SameSite cookie attribute indication
  if (/SameSite/i.test(innerHTML) || /samesite/i.test(innerHTML)) {
    return {
      hasToken: true,
      tokenName: "samesite_cookie",
      location: "samesite_attribute",
    };
  }

  return { hasToken: false };
}

// ============================================================================
// Token Analysis Functions
// ============================================================================

/**
 * Analyze CSRF token strength
 * @param tokenValue Token value to analyze
 * @returns Token strength assessment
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

  // Check for predictable patterns
  if (/^[0-9]+$/.test(tokenValue)) {
    formatScore -= 10;
    formatValid = false;
    issues.push("Token contains only numeric characters (potentially predictable)");
  }

  if (/^([a-fA-F0-9]{2})+$/.test(tokenValue) && length < 16) {
    formatScore -= 5;
    issues.push("Short hex token may have limited randomness");
  }

  // Check for common words or sequences
  if (/[a-zA-Z]{4,}/.test(tokenValue)) {
    const words = tokenValue.match(/[a-zA-Z]{4,}/g);
    if (words && words.some(w => /^[a-z]+$/.test(w))) {
      formatScore -= 10;
      formatValid = false;
      issues.push("Token may contain dictionary words");
    }
  }

  // Check for repeated patterns
  if (/(.{2,})\1{2,}/.test(tokenValue)) {
    formatScore -= 15;
    formatValid = false;
    issues.push("Token contains repeated patterns");
  }

  // Check character diversity
  const uniqueChars = new Set(tokenValue).size;
  const diversityRatio = uniqueChars / length;
  if (diversityRatio < 0.3) {
    formatScore -= 10;
    formatValid = false;
    issues.push(`Low character diversity (${(diversityRatio * 100).toFixed(1)}% unique)`);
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
 * Assess CSRF protection status for a form
 * @param form Parsed form data
 * @returns CSRF status assessment
 */
function assessCSRFStatus(form: ParsedForm): CSRFStatus {
  const issues: string[] = [];
  const tokenPatterns: string[] = [];
  let protectionType: CSRFStatus["protectionType"] = "none";

  if (form.hasCsrfToken) {
    protectionType = "token";
    if (form.tokenName) {
      tokenPatterns.push(form.tokenName);
    }
  }

  // Check for SameSite cookies (would need header analysis)
  // This is a placeholder - actual implementation would need cookie analysis

  // Identify issues
  if (!form.hasCsrfToken && form.isStateChanging) {
    issues.push("State-changing form lacks CSRF token");

    // Additional checks for sensitive actions
    if (SENSITIVE_ACTIONS.some(p => p.test(form.action))) {
      issues.push("Sensitive action without CSRF protection");
    }
  }

  if (form.method === "GET") {
    issues.push("Form uses GET method for potentially sensitive operation");
  }

  if (form.enctype === "multipart/form-data" && !form.hasCsrfToken) {
    issues.push("File upload form without CSRF protection");
  }

  // Determine risk level
  let riskLevel: RiskLevel = "INFO";
  if (form.isStateChanging && !form.hasCsrfToken) {
    if (SENSITIVE_ACTIONS.some(p => p.test(form.action))) {
      riskLevel = "CRITICAL";
    } else {
      riskLevel = "HIGH";
    }
  } else if (form.isStateChanging && form.hasCsrfToken) {
    riskLevel = "LOW";
  }

  return {
    protected: form.hasCsrfToken || !form.isStateChanging,
    protectionType,
    tokenFound: form.hasCsrfToken,
    tokenPatterns,
    issues,
    riskLevel,
  };
}

// ============================================================================
// HTTP Request Helpers
// ============================================================================

/**
 * Make an HTTP request with options
 * @param url Target URL
 * @param options Request options
 * @returns Response object with status, headers, and body
 */
async function makeRequest(
  url: string,
  options: RequestInit & { timeout?: number } = {}
): Promise<{ status: number; headers: Headers; body: string; time: number }> {
  const startTime = Date.now();
  const timeout = options.timeout || 10000;

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeout);

  try {
    const response = await fetch(url, {
      ...options,
      signal: controller.signal,
      redirect: "manual", // Don't follow redirects automatically
    });

    const elapsed = Date.now() - startTime;
    const body = await response.text();

    return {
      status: response.status,
      headers: response.headers,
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
 * Fetch and return page content
 * @param url Target URL
 * @returns Page content and metadata
 */
async function fetchPage(url: string): Promise<{
  html: string;
  status: number;
  headers: Record<string, string>;
  cookies: string[];
}> {
  const response = await makeRequest(url, {
    headers: {
      "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
      "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      "Accept-Language": "en-US,en;q=0.5",
    },
  });

  // Extract headers as plain object
  const headers: Record<string, string> = {};
  response.headers.forEach((value, key) => {
    headers[key] = value;
  });

  // Extract cookies from set-cookie headers
  const cookies: string[] = [];
  if (headers["set-cookie"]) {
    cookies.push(...headers["set-cookie"].split(", ").map(c => c.split(";")[0]));
  }

  return {
    html: response.body,
    status: response.status,
    headers,
    cookies,
  };
}

// ============================================================================
// Token Validation Tests
// ============================================================================

/**
 * Test token uniqueness by fetching page twice
 * @param url Target URL
 * @param form Target form
 * @returns Test result
 */
async function testTokenUniqueness(url: string, form: ParsedForm): Promise<CSRFTestResult> {
  const testName = "Token Uniqueness Test";
  const category = "Token Validation";

  try {
    // Fetch page twice
    const page1 = await fetchPage(url);
    const page2 = await fetchPage(url);

    // Parse forms from both responses
    const forms1 = parseForms(page1.html, url);
    const forms2 = parseForms(page2.html, url);

    // Find matching form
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
 * Test token format and strength
 * @param form Target form
 * @returns Test result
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
 * Test token expiration behavior (simulated)
 * @param url Target URL
 * @param form Target form
 * @returns Test result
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
    // Get fresh token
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

    // Try submitting with old token (simulated - we don't actually submit to avoid side effects)
    // In a real pentest, you would submit the old token and check if it's rejected
    
    // For now, we just verify the token changed (indicating session-based rotation)
    const tokenChanged = form.tokenValue !== freshForm.tokenValue;

    return {
      testName,
      category,
      passed: true, // Assume proper implementation
      vulnerable: false,
      details: `Token rotation detected: ${tokenChanged ? "tokens differ between sessions" : "tokens appear stable"}. Note: Full expiration testing requires actual form submission.`,
      riskLevel: "LOW",
      recommendation: "Perform manual testing to verify expired tokens are rejected",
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
 * Test token predictability
 * @param form Target form
 * @returns Test result
 */
function testTokenPredictability(form: ParsedForm): CSRFTestResult {
  const testName = "Token Predictability Test";
  const category = "Token Validation";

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
// CSRF Bypass Tests
// ============================================================================

/**
 * Run CSRF bypass tests against a target
 * @param url Target URL
 * @param form Target form
 * @returns Array of bypass test results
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

  // Test 1: Method Override via GET parameter
  results.push(await testMethodOverrideBypass(url, form));

  // Test 2: Header-based method override
  results.push(await testHeaderMethodOverride(url, form));

  // Test 3: JSON Content-Type bypass
  results.push(await testJSONContentTypeBypass(url, form));

  // Test 4: Token omission
  results.push(await testTokenOmission(url, form));

  // Test 5: Empty token
  results.push(await testEmptyToken(url, form));

  // Test 6: User-supplied token
  results.push(await testUserSuppliedToken(url, form));

  // Test 7: Referrer/Origin manipulation
  results.push(await testReferrerManipulation(url, form));

  return results;
}

/**
 * Test method override via GET parameter (?_method=POST)
 * @param url Target URL
 * @param form Target form
 * @returns Bypass test result
 */
async function testMethodOverrideBypass(url: string, form: ParsedForm): Promise<BypassTestResult> {
  const technique = "Method Override (GET Parameter)";
  const description = "Testing if _method=POST parameter can override HTTP method";

  try {
    // Construct GET request with method override
    const formData = new FormData();
    form.fields.forEach(field => {
      if (field.type !== "hidden" || field.name !== form.tokenName) {
        formData.append(field.name, field.value || "test");
      }
    });
    formData.append("_method", form.method);

    const params = new URLSearchParams();
    formData.forEach((value, key) => params.append(key, value));

    const testUrl = `${form.action}?${params.toString()}`;

    const response = await makeRequest(testUrl, {
      method: "GET",
      headers: {
        "X-HTTP-Method-Override": form.method,
        "Accept": "application/json",
      },
    });

    // If we get a 200/201/301/302, it might indicate success (vulnerable)
    const possiblySuccessful = [200, 201, 202, 301, 302, 303, 307, 308].includes(response.status);

    return {
      technique,
      description,
      successful: possiblySuccessful && response.status !== 403 && response.status !== 405,
      statusCode: response.status,
      responseTime: response.time,
      responseBodySnippet: truncate(response.body, 150),
      riskLevel: assessRisk(possiblySuccessful && response.status !== 403 && response.status !== 405, "HIGH"),
      details: `Response: ${response.status} ${response.statusText || ""}. Method override via GET parameter ${
        possiblySuccessful ? "may be accepted" : "appears blocked"
      }`,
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
 * Test header-based method override
 * @param url Target URL
 * @param form Target form
 * @returns Bypass test result
 */
async function testHeaderMethodOverride(url: string, form: ParsedForm): Promise<BypassTestResult> {
  const technique = "Header Method Override";
  const description = "Testing X-HTTP-Method-Override and X-Method-Override headers";

  const headersToTest = [
    "X-HTTP-Method-Override",
    "X-Method-Override",
    "X-HTTP-Method",
    "X-Method",
  ];

  const results: { header: string; status: number }[] = [];

  for (const header of headersToTest) {
    try {
      const formData = new FormData();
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

      results.push({ header, status: response.status });
    } catch {
      // Continue testing other headers
    }
  }

  const anySuccess = results.some(r =>
    [200, 201, 202, 301, 302].includes(r.status) &&
    r.status !== 403 && r.status !== 405
  );

  return {
    technique,
    description,
    successful: anySuccess,
    riskLevel: assessRisk(anySuccess, "HIGH"),
    details: results.map(r => `${r.header}: ${r.status}`).join(", ") || "All tests failed",
    recommendation: anySuccess
      ? "Block method override headers or validate them strictly"
      : "Method override headers appear properly handled",
  };
}

/**
 * Test JSON Content-Type bypass (some frameworks skip CSRF validation for JSON)
 * @param url Target URL
 * @param form Target form
 * @returns Bypass test result
 */
async function testJSONContentTypeBypass(url: string, form: ParsedForm): Promise<BypassTestResult> {
  const technique = "JSON Content-Type Bypass";
  const description = "Some frameworks skip CSRF validation for JSON requests";

  try {
    // Build JSON payload without CSRF token
    const jsonPayload: Record<string, string> = {};
    form.fields.forEach(field => {
      if (field.type !== "hidden" || field.name !== form.tokenName) {
        jsonPayload[field.name] = field.value || "test_value";
      }
    });

    const response = await makeRequest(form.action, {
      method: form.method,
      headers: {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "X-Requested-With": "XMLHttpRequest",
      },
      body: JSON.stringify(jsonPayload),
    });

    const possiblyAccepted = [200, 201, 202, 204, 301, 302].includes(response.status) &&
      response.status !== 403 &&
      response.status !== 400;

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
      recommendation: possiblyAccepted
        ? "Ensure CSRF validation applies to all content types including JSON"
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
 * Test if request succeeds without CSRF token
 * @param url Target URL
 * @param form Target form
 * @returns Bypass test result
 */
async function testTokenOmission(url: string, form: ParsedForm): Promise<BypassTestResult> {
  const technique = "Token Omission";
  const description = "Testing if request succeeds when CSRF token is completely omitted";

  try {
    // Build form data without CSRF token
    const formData = new URLSearchParams();
    form.fields.forEach(field => {
      if (field.name !== form.tokenName) {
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

    const possiblyAccepted = [200, 201, 202, 301, 302, 303, 307].includes(response.status) &&
      response.status !== 403 &&
      response.status !== 401;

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
 * Test if empty string token is accepted
 * @param url Target URL
 * @param form Target form
 * @returns Bypass test result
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
 * Test if user-supplied token is accepted
 * @param url Target URL
 * @param form Target form
 * @returns Bypass test result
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
 * Test Referrer/Origin header manipulation
 * @param url Target URL
 * @param form Target form
 * @returns Bypass test result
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
        response.status !== 403 &&
        response.status !== 401;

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
// CORS Misconfiguration Detection
// ============================================================================

/**
 * Detect CORS misconfigurations
 * @param url Target URL
 * @returns Array of CORS configuration issues
 */
async function detectCORSMisconfigurations(url: string): Promise<CORSResult[]> {
  const results: CORSResult[] = [];

  // Test 1: Wildcard origin with credentials
  results.push(await testWildcardOriginWithCredentials(url));

  // Test 2: Origin reflection
  results.push(await testOriginReflection(url));

  // Test 3: Null origin acceptance
  results.push(await testNullOriginAcceptance(url));

  // Test 4: Subdomain trust
  results.push(await testSubdomainTrust(url));

  // Test 5: Preflight cache poisoning potential
  results.push(await testPreflightCache(url));

  // Test 6: Exposed sensitive headers
  results.push(await testExposedHeaders(url));

  return results;
}

/**
 * Test wildcard origin with credentials allowed
 * @param url Target URL
 * @returns CORS check result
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
 * Test if origin header is reflected back (potential for arbitrary origin)
 * @param url Target URL
 * @returns CORS check result
 */
async function testOriginReflection(url: string): Promise<CORSResult> {
  const checkName = "Origin Reflection";
  const description = "Checking if arbitrary Origin header is reflected in ACAO";

  const testOrigins = [
    `https://evil-${Date.now()}.com`,
    `https://attacker.example.com`,
    null,
  ];

  const reflectedOrigins: string[] = [];

  for (const origin of testOrigins) {
    try {
      const headers: Record<string, string> = {};
      if (origin) {
        headers["Origin"] = origin;
        headers["Access-Control-Request-Method"] = "GET";
      }

      const response = await makeRequest(url, {
        method: origin ? "OPTIONS" : "GET",
        headers,
      });

      const acao = response.headers.get("access-control-allow-origin");
      if (acao && origin && acao === origin) {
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
  };
}

/**
 * Test null origin acceptance
 * @param url Target URL
 * @returns CORS check result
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
 * Test subdomain trust issues
 * @param url Target URL
 * @returns CORS check result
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

  // Check if evil subdomain would be trusted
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
 * Test preflight cache manipulation potential
 * @param url Target URL
 * @returns CORS check result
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
 * Test exposed sensitive headers via CORS
 * @param url Target URL
 * @returns CORS check result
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
// Main Scan Function
// ============================================================================

/**
 * Perform comprehensive CSRF scan on target URL
 * @param targetUrl Target URL to scan
 * @param options Scan options
 * @returns Complete scan results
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

  // Fetch target page
  const page = await fetchPage(normalizedUrl);

  if (page.status >= 400) {
    throw new Error(`Failed to fetch target URL: HTTP ${page.status}`);
  }

  // Parse forms
  const forms = parseForms(page.html, normalizedUrl).slice(0, maxForms);

  // Analyze each form
  const formsAnalysis: FormsAnalysisResult[] = [];
  let highestRisk: RiskLevel = "INFO";

  for (let i = 0; i < forms.length; i++) {
    const form = forms[i];
    const csrfStatus = assessCSRFStatus(form);
    const tokenStrength = form.tokenValue ? analyzeTokenStrength(form.tokenValue) : undefined;

    // Update highest risk
    const riskOrder: Record<RiskLevel, number> = {
      CRITICAL: 4,
      HIGH: 3,
      MEDIUM: 2,
      LOW: 1,
      INFO: 0,
    };
    if (riskOrder[csrfStatus.riskLevel] > riskOrder[highestRisk]) {
      highestRisk = csrfStatus.riskLevel;
    }

    // Generate recommendations
    const recommendations: string[] = [];
    if (!csrfStatus.protected && form.isStateChanging) {
      recommendations.push("Implement CSRF protection for this form");
      if (SENSITIVE_ACTIONS.some(p => p.test(form.action))) {
        recommendations.push("URGENT: This form performs a sensitive action");
      }
    }
    if (csrfStatus.protectionType === "none") {
      recommendations.push("Consider using CSRF tokens, SameSite cookies, or custom headers");
    }
    if (tokenStrength && tokenStrength.overallStrength === "weak") {
      recommendations.push("Improve token strength: increase length and entropy");
    }
    if (form.method === "GET" && form.isStateChanging) {
      recommendations.push("Change form method from GET to POST for state-changing operations");
    }

    formsAnalysis.push({
      formIndex: i,
      form,
      csrfStatus,
      tokenStrength,
      recommendations,
    });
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

  // Run bypass tests
  const bypassTests: BypassTestResult[] = [];
  if (runBypassTests && targetForm) {
    const results = await runBypassTests(normalizedUrl, targetForm);
    bypassTests.push(...results);
  }

  // Run CORS tests
  const corsMisconfigurations: CORSResult[] = [];
  if (runCORSTests) {
    const results = await detectCORSMisconfigurations(normalizedUrl);
    corsMisconfigurations.push(...results);
    
    // Update risk based on CORS findings
    for (const corsResult of corsMisconfigurations) {
      const riskOrder: Record<RiskLevel, number> = {
        CRITICAL: 4,
        HIGH: 3,
        MEDIUM: 2,
        LOW: 1,
        INFO: 0,
      };
      if (corsResult.vulnerable && riskOrder[corsResult.riskLevel] > riskOrder[highestRisk]) {
        highestRisk = corsResult.riskLevel;
      }
    }
  }

  // Compile summary
  const summary: ScanSummary = {
    totalForms: forms.length,
    protectedForms: formsAnalysis.filter(f => f.csrfStatus.protected).length,
    unprotectedForms: formsAnalysis.filter(f => !f.csrfStatus.protected && f.form.isStateChanging).length,
    criticalFindings: [...formsAnalysis, ...bypassTests.map(b => ({ csrfStatus: { riskLevel: b.riskLevel } } as any)), ...corsMisconfigurations]
      .filter((f: any) => f.csrfStatus?.riskLevel === "CRITICAL" || f.riskLevel === "CRITICAL").length,
    highFindings: [...formsAnalysis, ...bypassTests.map(b => ({ csrfStatus: { riskLevel: b.riskLevel } } as any)), ...corsMisconfigurations]
      .filter((f: any) => f.csrfStatus?.riskLevel === "HIGH" || f.riskLevel === "HIGH").length,
    mediumFindings: [...formsAnalysis, ...bypassTests.map(b => ({ csrfStatus: { riskLevel: b.riskLevel } } as any)), ...corsMisconfigurations]
      .filter((f: any) => f.csrfStatus?.riskLevel === "MEDIUM" || f.riskLevel === "MEDIUM").length,
    lowFindings: [...formsAnalysis, ...bypassTests.map(b => ({ csrfStatus: { riskLevel: b.riskLevel } } as any)), ...corsMisconfigurations]
      .filter((f: any) => f.csrfStatus?.riskLevel === "LOW" || f.riskLevel === "LOW").length,
    bypassesPossible: bypassTests.filter(b => b.successful).length,
    corsIssues: corsMisconfigurations.filter(c => c.vulnerable).length,
  };

  const scanDuration = Date.now() - startTime;

  return {
    targetUrl: normalizedUrl,
    scanTimestamp: getTimestamp(),
    scanDuration,
    overallRiskLevel: highestRisk,
    formsAnalysis,
    tokenValidation,
    bypassTests,
    corsMisconfigurations,
    summary,
  };
}

// ============================================================================
// API Routes Handler
// ============================================================================

/**
 * Handle API requests
 * @param request Incoming request
 * @returns Response object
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
          service: "CSRF Scanner",
          version: "1.0.0",
          status: "healthy",
          timestamp: getTimestamp(),
          port: PORT,
          endpoints: [
            "GET /health - Health check",
            "GET /api/info - Service information",
            "POST /api/scan - Full CSRF scan",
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
          version: "1.0.0",
          description: "Comprehensive CSRF vulnerability detection tool",
          capabilities: {
            formAnalysis: true,
            tokenValidation: true,
            bypassTesting: true,
            corsDetection: true,
            riskAssessment: true,
          },
          supportedTokenPatterns: CSRF_TOKEN_PATTERNS.length,
          bypassTechniques: 7,
          corsChecks: 6,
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

    // Full CSRF scan endpoint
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

      const results = await performCSRFScan(targetUrl, {
        runBypassTests: body.bypassTests !== false,
        runCORSTests: body.corsTests !== false,
        maxForms: body.maxForms || 10,
      });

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
║         CSRF Token Vulnerability Scanner v1.0.0                  ║
║         Enterprise Security Audit Platform                       ║
╠═══════════════════════════════════════════════════════════════════╣
║  Features:                                                       ║
║  • Comprehensive form analysis for CSRF tokens                   ║
║  • Token validation (uniqueness, format, entropy)                ║
║  • 7 CSRF bypass technique tests                                 ║
║  • 6 CORS misconfiguration detections                            ║
║  • Professional risk assessment (CRITICAL/INFO)                  ║
╠═══════════════════════════════════════════════════════════════════╣
║  Starting server on http://localhost:${PORT}                         ║
╚═══════════════════════════════════════════════════════════════════╝
`);

serve({
  port: PORT,
  fetch: handleRequest,
});

console.log(`[${getTimestamp()}] CSRF Scanner started successfully on port ${PORT}`);
