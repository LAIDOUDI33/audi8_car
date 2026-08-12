/**
 * PRODUCTION-READY HTTP Security Headers Scanner
 * Enterprise Security Audit Platform - Professional Security Tool
 * 
 * This module provides COMPREHENSIVE REAL HTTP security header analysis including:
 * - REAL HTTP header fetching from target URLs
 * - Strict-Transport-Security (HSTS) analysis with max-age validation
 * - Content-Security-Policy (CSP) parsing and directive analysis
 * - X-Frame-Options validation against clickjacking
 * - X-Content-Type-Options (nosniff) checking
 * - X-XSS-Protection (legacy but still relevant)
 * - Referrer-Policy validation
 * - Permissions-Policy / Feature-Policy parsing
 * - Cross-Origin policies (COOP, CORP, COEP)
 * - Cache-Control analysis for sensitive pages
 * - Clear-Site-Data support detection
 * - Information disclosure detection (Server, X-Powered-By, etc.)
 * - Weighted scoring system (0-100) with letter grades A+-F
 * - Remediation recommendations with references
 * 
 * @module headers-scanner
 * @version 2.0.0 (Production-Ready)
 * @port 3047
 */

import { serve } from "bun";

// ============================================================================
// Types & Interfaces
// ============================================================================

/** Header analysis status */
type HeaderStatus = 'pass' | 'warn' | 'fail' | 'info';

/** Risk levels */
type RiskLevel = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

/** Individual security header analysis result with FULL details */
interface HeaderAnalysisResult {
  name: string;
  present: boolean;
  value?: string;
  status: HeaderStatus;
  score: number; // 0-10 for this header
  maxScore: number;
  issues: string[];
  recommendations: string[];
  details?: Record<string, unknown>;
  evidence?: { // NEW: Real evidence from headers
    currentValue?: string;
    expectedValue?: string;
    whyItMatters: string;
    owaspReference?: string;
    cweId?: string;
  };
}

/** CSP Directive Analysis */
interface CSPDirectiveResult {
  name: string;
  value: string;
  hasUnsafeInline: boolean;
  hasUnsafeEval: boolean;
  hasDataUrls: boolean;
  hasWildcards: boolean;
  isMissing: boolean;
  severity: RiskLevel;
}

/** Full CSP Analysis Result */
interface CSPAnalysisResult {
  present: boolean;
  isReportOnly: boolean;
  rawValue?: string;
  directives: Map<string, CSPDirectiveResult>;
  missingDirectives: string[];
  dangerousDirectives: string[];
  overallScore: number;
  issues: string[]; // NEW
}

/** HSTS Analysis Result */
interface HSTSAnalysisResult {
  present: boolean;
  maxAge?: number;
  maxAgeValid: boolean;
  includeSubDomains: boolean;
  preload: boolean;
  recommendedMaxAge: number;
  score: number;
  issues: string[]; // NEW
}

/** Complete security headers scan results with ENHANCED data */
interface SecurityHeadersScanResult {
  timestamp: string;
  target: string;
  finalUrl?: string; // NEW: URL after redirects
  scanDuration: number;
  overallScore: number; // 0-100
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  summary: {
    totalHeadersChecked: number;
    headersPresent: number;
    headersMissing: number;
    criticalIssues: number;
    warnings: number; // Renamed from warnings to be clearer
    passes: number;
    infoCount: number; // NEW
  };
  headers: {
    'strict-transport-security': HeaderAnalysisResult;
    'content-security-policy': HeaderAnalysisResult;
    'x-frame-options': HeaderAnalysisResult;
    'x-content-type-options': HeaderAnalysisResult;
    'x-xss-protection': HeaderAnalysisResult;
    'referrer-policy': HeaderAnalysisResult;
    'permissions-policy': HeaderAnalysisResult;
    'cross-origin-opener-policy': HeaderAnalysisResult;
    'cross-origin-resource-policy': HeaderAnalysisResult;
    'cross-origin-embedder-policy': HeaderAnalysisResult;
    'cache-control': HeaderAnalysisResult;
    'clear-site-data': HeaderAnalysisResult;
  };
  informationDisclosure: {
    serverHeader: { present: boolean; value?: string; issues: string[]; riskLevel: RiskLevel };
    poweredByHeader: { present: boolean; value?: string; issues: string[]; riskLevel: RiskLevel };
    versionDisclosure: { present: boolean; headers: Array<{ name: string; value: string }> };
    debugHeaders: Array<{ name: string; value: string; issue: string; riskLevel: RiskLevel }>;
    otherInfoHeaders: Array<{ name: string; value: string }>;
  };
  cspDetails?: CSPAnalysisResult;
  hstsDetails?: HSTSAnalysisResult;
  rawHeaders?: Array<{ name: string; value: string }>; // NEW: All response headers
  recommendations: string[]; // Enhanced
  remediationGuide: Array<{
    category: string;
    priority: RiskLevel;
    finding: string;
    recommendation: string;
    reference?: string;
    cweId?: string;
  }>;
}

// ============================================================================
// Constants & Configuration - PRODUCTION READY
// ============================================================================

/** Recommended minimum HSTS max-age in seconds (1 year = 31536000) */
const RECOMMENDED_HSTS_MAX_AGE = 31536000;

/** Security headers configuration with weights and metadata */
const HEADER_CONFIG: Record<string, {
  weight: number;
  maxScore: number;
  critical: boolean;
  name: string;
  description: string;
  recommendedValue: string;
  cweId?: string;
  owaspCategory?: string;
}> = {
  'strict-transport-security': {
    weight: 15,
    maxScore: 10,
    critical: true,
    name: 'Strict-Transport-Security',
    description: 'Enforces HTTPS connections and prevents protocol downgrade attacks',
    recommendedValue: 'max-age=31536000; includeSubDomains; preload',
    cweId: 'CWE-319',
    owaspCategory: 'A02:2021 - Cryptographic Failures',
  },
  'content-security-policy': {
    weight: 20,
    maxScore: 10,
    critical: true,
    name: 'Content-Security-Policy',
    description: 'Prevents XSS, data injection, and other code injection attacks',
    recommendedValue: "default-src 'self'; script-src 'self'; object-src 'none'",
    cweId: 'CWE-79',
    owaspCategory: 'A03:2021 - Injection',
  },
  'x-frame-options': {
    weight: 10,
    maxScore: 10,
    critical: false,
    name: 'X-Frame-Options',
    description: 'Protects against clickjacking attacks',
    recommendedValue: 'DENY',
    cweId: 'CWE-1021',
    owaspCategory: 'A04:2021 - Insecure Design',
  },
  'x-content-type-options': {
    weight: 8,
    maxScore: 10,
    critical: false,
    name: 'X-Content-Type-Options',
    description: 'Prevents MIME-type sniffing',
    recommendedValue: 'nosniff',
    cweId: 'CWE-16',
    owaspCategory: 'A04:2021 - Insecure Design',
  },
  'x-xss-protection': {
    weight: 5,
    maxScore: 10,
    critical: false,
    name: 'X-XSS-Protection',
    description: 'Legacy XSS filter (enabled as defense-in-depth)',
    recommendedValue: '1; mode=block',
    cweId: 'CWE-79',
  },
  'referrer-policy': {
    weight: 7,
    maxScore: 10,
    critical: false,
    name: 'Referrer-Policy',
    description: 'Controls how much referrer information is shared',
    recommendedValue: 'strict-origin-when-cross-origin',
    cweId: 'CWE-200',
    owaspCategory: 'A01:2021 - Broken Access Control',
  },
  'permissions-policy': {
    weight: 8,
    maxScore: 10,
    critical: false,
    name: 'Permissions-Policy',
    description: 'Controls browser features access (camera, mic, etc.)',
    recommendedValue: 'camera=(), microphone=(), geolocation=()',
    cweId: 'CWE-276',
  },
  'cross-origin-opener-policy': {
    weight: 7,
    maxScore: 10,
    critical: false,
    name: 'Cross-Origin-Opener-Policy',
    description: 'Isolates browsing context for cross-origin windows',
    recommendedValue: 'same-origin',
    cweId: 'CWE-942',
  },
  'cross-origin-resource-policy': {
    weight: 5,
    maxScore: 10,
    critical: false,
    name: 'Cross-Origin-Resource-Policy',
    description: 'Protects resources from being loaded cross-origin',
    recommendedValue: 'same-origin',
    cweId: 'CWE-942',
  },
  'cross-origin-embedder-policy': {
    weight: 5,
    maxScore: 10,
    critical: false,
    name: 'Cross-Origin-Embedder-Policy',
    description: 'Prevents documents from loading cross-origin resources without CORP',
    recommendedValue: 'require-corp',
    cweId: 'CWE-942',
  },
  'cache-control': {
    weight: 5,
    maxScore: 10,
    critical: false,
    name: 'Cache-Control',
    description: 'Controls caching behavior for sensitive content',
    recommendedValue: 'no-store, no-cache, must-revalidate, max-age=0',
    cweId: 'CWE-524',
    owaspCategory: 'A01:2021 - Broken Access Control',
  },
  'clear-site-data': {
    weight: 5,
    maxScore: 10,
    critical: false,
    name: 'Clear-Site-Data',
    description: 'Clears browsing data (cookies, storage) on logout',
    recommendedValue: '"cookies", "storage", "cache"',
    cweId: 'CWE-316',
  },
};

/** Information disclosure headers that should NOT be present */
const INFO_DISCLOSURE_HEADERS: Array<{
  name: string;
  riskLevel: RiskLevel;
  description: string;
  cweId?: string;
}> = [
  { name: 'server', riskLevel: 'LOW', description: 'Reveals server software', cweId: 'CWE-200' },
  { name: 'x-powered-by', riskLevel: 'LOW', description: 'Reveals technology stack' },
  { name: 'x-aspnet-version', riskLevel: 'MEDIUM', description: 'Reveals ASP.NET version', cweId: 'CWE-200' },
  { name: 'x-runtime', riskLevel: 'LOW', description: 'Reveals application runtime' },
  { name: 'x-version', riskLevel: 'MEDIUM', description: 'Reveals version info', cweId: 'CWE-200' },
  { name: 'x-debug-token', riskLevel: 'HIGH', description: 'Debug token exposure!', cweId: 'CWE-209' },
  { name: 'x-debug-token-link', riskLevel: 'HIGH', description: 'Debug link exposure!', cweId: 'CWE-209' },
  { name: 'x-drupal-cache', riskLevel: 'LOW', description: 'Drupal cache info' },
  { name: 'x-generator', riskLevel: 'LOW', description: 'CMS generator info' },
  { name: 'x-middleton', riskLevel: 'MEDIUM', description: 'Framework info' },
  { name: 'x-orchestrator-url', riskLevel: 'HIGH', description: 'Internal URL leak!' },
  { name: 'x-ua-compatible', riskLevel: 'INFO', description: 'Browser compatibility hint' },
];

/** Dangerous CSP patterns */
const DANGEROUS_CSP_PATTERNS = [
  { pattern: /unsafe-inline/i, name: 'unsafe-inline', severity: 'HIGH' as RiskLevel, description: 'Allows inline scripts/styles (XSS risk)' },
  { pattern: /unsafe-eval/i, name: 'unsafe-eval', severity: 'CRITICAL' as RiskLevel, description: 'Allows eval() and code construction (severe XSS risk)' },
  { pattern: /data:\s*['"]?script/i, name: 'data: script URIs', severity: 'HIGH' as RiskLevel, description: 'Allows data: URI scripts' },
  { pattern: /^\*\s*;/m, name: 'wildcard (*) source', severity: 'HIGH' as RiskLevel, description: 'Allows any origin for this directive' },
];

/** Required CSP directives for good security */
const REQUIRED_CSP_DIRECTIVES = ['default-src', 'script-src', 'style-src'];

/** Recommended additional CSP directives */
const RECOMMENDED_CSP_DIRECTIVES = ['img-src', 'connect-src', 'font-src', 'object-src', 'base-uri', 'form-action'];

/** Valid referrer policy values */
const VALID_REFERRER_POLICIES = [
  'no-referrer',
  'no-referrer-when-downgrade',
  'origin',
  'origin-when-cross-origin',
  'same-origin',
  'strict-origin',
  'strict-origin-when-cross-origin',
  'unsafe-url',
];

/** Valid X-Frame-Options values */
const VALID_X_FRAME_OPTIONS = ['DENY', 'SAMEORIGIN', 'ALLOW-FROM'];

/** Permissions Policy features commonly restricted */
const COMMON_PERMISSION_FEATURES = [
  'camera', 'microphone', 'geolocation', 'fullscreen', 'payment',
  'usb', 'magnetometer', 'gyroscope', 'accelerometer',
  'ambient-light-sensor', 'autoplay', 'encrypted-media',
  'speaker-selection', 'interest-cohort', 'clipboard-read',
  'clipboard-write', 'display-capture', 'gamepad',
];

// ============================================================================
// Security Headers Scanner Engine - PRODUCTION READY
// ============================================================================

class HeadersScanner {
  private scanStartTime: number = 0;

  /**
   * Perform complete security headers scan - PRODUCTION READY
   * Makes REAL HTTP request and analyzes all response headers
   */
  async scan(targetUrl: string, options: {
    followRedirects?: boolean;
    timeout?: number;
    checkCSP?: boolean;
    checkHSTS?: boolean;
  } = {}): Promise<SecurityHeadersScanResult> {
    
    this.scanStartTime = Date.now();
    
    const normalizedUrl = this.normalizeUrl(targetUrl);
    
    // Fetch target - REAL HTTP request
    const { response, finalUrl } = await this.fetchTarget(normalizedUrl, options);
    
    // Extract ALL headers into map
    const headers = this.extractHeaders(response);
    
    // Store raw headers for reference
    const rawHeaders: Array<{ name: string; value: string }> = [];
    headers.forEach((value, key) => {
      rawHeaders.push({ name: key, value });
    });

    // Initialize results structure
    const results: SecurityHeadersScanResult = {
      timestamp: new Date().toISOString(),
      target: normalizedUrl,
      finalUrl,
      scanDuration: 0,
      overallScore: 0,
      grade: 'F',
      summary: {
        totalHeadersChecked: Object.keys(HEADER_CONFIG).length,
        headersPresent: 0,
        headersMissing: 0,
        criticalIssues: 0,
        warnings: 0,
        passes: 0,
        infoCount: 0,
      },
      headers: {} as any,
      informationDisclosure: {
        serverHeader: { present: false, issues: [], riskLevel: 'INFO' },
        poweredByHeader: { present: false, issues: [], riskLevel: 'INFO' },
        versionDisclosure: { present: false, headers: [] },
        debugHeaders: [],
        otherInfoHeaders: [],
      },
      recommendations: [],
      remediationGuide: [],
      rawHeaders,
    };

    // Analyze each security header with REAL data
    console.log(`[${new Date().toISOString()}] Analyzing ${Object.keys(HEADER_CONFIG).length} security headers...`);
    
    results.headers['strict-transport-security'] = this.analyzeHSTS(headers);
    results.headers['content-security-policy'] = this.analyzeCSP(headers, results);
    results.headers['x-frame-options'] = this.analyzeXFrameOptions(headers);
    results.headers['x-content-type-options'] = this.analyzeXContentTypeOptions(headers);
    results.headers['x-xss-protection'] = this.analyzeXXSSProtection(headers);
    results.headers['referrer-policy'] = this.analyzeReferrerPolicy(headers);
    results.headers['permissions-policy'] = this.analyzePermissionsPolicy(headers);
    results.headers['cross-origin-opener-policy'] = this.analyzeCOOP(headers);
    results.headers['cross-origin-resource-policy'] = this.analyzeCORP(headers);
    results.headers['cross-origin-embedder-policy'] = this.analyzeCOEP(headers);
    results.headers['cache-control'] = this.analyzeCacheControl(headers);
    results.headers['clear-site-data'] = this.analyzeClearSiteData(headers);

    // Analyze information disclosure headers
    this.analyzeInformationDisclosure(headers, results);

    // Calculate overall score and grade
    this.calculateOverallScore(results);

    // Generate recommendations
    this.generateRecommendations(results);

    results.scanDuration = Date.now() - this.scanStartTime;

    return results;
  }

  /**
   * Normalize URL
   */
  private normalizeUrl(url: string): string {
    let normalized = url.trim();
    
    if (!normalized.startsWith('http://') && !normalized.startsWith('https://')) {
      normalized = 'https://' + normalized;
    }
    
    return normalized;
  }

  /**
   * Fetch target URL - REAL HTTP request with full response capture
   */
  private async fetchTarget(
    url: string, 
    options: { followRedirects?: boolean; timeout?: number }
  ): Promise<{ response: Response; finalUrl: string }> {
    const timeout = options.timeout || 15000;
    
    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), timeout);

      const response = await fetch(url, {
        method: 'GET',
        redirect: options.followRedirects !== false ? 'follow' : 'manual',
        signal: controller.signal,
        headers: {
          'User-Agent': 'SecurityScanner/2.0 (Security Audit Tool)',
          'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
          'Accept-Language': 'en-US,en;q=0.5',
          'Accept-Encoding': 'gzip, deflate, br',
          'Cache-Control': 'no-cache, no-store, must-revalidate',
        }
      });

      clearTimeout(timeoutId);
      
      // Get final URL after redirects
      const finalUrl = response.url || url;

      return { response, finalUrl };
    } catch (error: any) {
      throw new Error(`Failed to fetch target: ${error.message}`);
    }
  }

  /**
   * Extract all headers into normalized map
   */
  private extractHeaders(response: Response): Map<string, string> {
    const headers = new Map<string, string>();
    
    response.headers.forEach((value, key) => {
      headers.set(key.toLowerCase(), value);
    });
    
    return headers;
  }

  // ==========================================================================
  // HSTS Analysis - REAL Implementation
  // ==========================================================================

  /**
   * Analyze Strict-Transport-Security header
   * Checks presence, max-age, includeSubDomains, and preload flags
   */
  private analyzeHSTS(headers: Map<string, string>): HeaderAnalysisResult {
    const config = HEADER_CONFIG['strict-transport-security'];
    const result: HeaderAnalysisResult = {
      name: config.name,
      present: false,
      status: 'fail',
      score: 0,
      maxScore: config.maxScore,
      issues: [],
      recommendations: [],
      evidence: {
        expectedValue: config.recommendedValue,
        whyItMatters: config.description,
        owaspReference: config.owaspCategory,
        cweId: config.cweId,
      },
    };

    const hstsValue = headers.get('strict-transport-security');
    
    if (!hstsValue) {
      result.status = 'fail';
      result.issues.push('HSTS header is missing');
      result.recommendations.push('Add Strict-Transport-Security header to enforce HTTPS');
      result.recommendations.push(`Recommended: ${config.recommendedValue}`);
      result.evidence!.currentValue = '(not set)';
      
      return result;
    }

    result.present = true;
    result.value = hstsValue;
    result.evidence!.currentValue = hstsValue;

    const details: HSTSAnalysisResult = {
      present: true,
      includeSubDomains: false,
      preload: false,
      maxAgeValid: false,
      recommendedMaxAge: RECOMMENDED_HSTS_MAX_AGE,
      score: 0,
      issues: [],
    };

    // Parse max-age
    const maxAgeMatch = hstsValue.match(/max-age=(\d+)/i);
    if (maxAgeMatch) {
      details.maxAge = parseInt(maxAgeMatch[1], 10);
      details.maxAgeValid = details.maxAge >= RECOMMENDED_HSTS_MAX_AGE;
      
      if (details.maxAge < RECOMMENDED_HSTS_MAX_AGE) {
        result.issues.push(`max-age is ${details.maxAge}s (${this.formatSeconds(details.maxAge)}) - recommended: ${RECOMMENDED_HSTS_MAX_AGE}s (1 year)`);
        result.recommendations.push(`Increase max-age to at least ${RECOMMENDED_HSTS_MAX_AGE} seconds (1 year)`);
        details.issues.push(`Short max-age: ${details.maxAge}s`);
      }
    } else {
      result.issues.push('max-age directive is missing or invalid');
      result.recommendations.push('Add valid max-age directive');
      details.issues.push('Missing max-age directive');
    }

    // Check includeSubDomains
    if (/includeSubDomains/i.test(hstsValue)) {
      details.includeSubDomains = true;
    } else {
      result.issues.push('includeSubDomains flag not set (subdomains unprotected)');
      result.recommendations.push('Add includeSubDomains to protect all subdomains');
      details.issues.push('Missing includeSubDomains');
    }

    // Check preload
    if (/preload/i.test(hstsValue)) {
      details.preload = true;
    } else {
      result.issues.push('preload flag not set (optional but recommended)');
      result.recommendations.push('Consider adding preload and submitting to hstspreload.org');
    }

    // Calculate score (0-10)
    let score = 3; // Base for having HSTS
    
    if (details.maxAgeValid) score += 4;
    else if (details.maxAge && details.maxAge >= 15768000) score += 2.5; // 6 months
    else if (details.maxAge && details.maxAge > 0) score += 1;
    
    if (details.includeSubDomains) score += 2;
    if (details.preload) score += 1;

    result.score = Math.min(score, 10);
    details.score = result.score;
    result.details = details as any;
    result.status = result.score >= 8 ? 'pass' : result.score >= 5 ? 'warn' : 'fail';

    return result;
  }

  // ==========================================================================
  // Content Security Policy Analysis - REAL Implementation
  // ==========================================================================

  /**
   * Analyze Content-Security-Policy header
   * Full CSP parsing with dangerous directive detection
   */
  private analyzeCSP(
    headers: Map<string, string>, 
    results: SecurityHeadersScanResult
  ): HeaderAnalysisResult {
    const config = HEADER_CONFIG['content-security-policy'];
    const result: HeaderAnalysisResult = {
      name: config.name,
      present: false,
      status: 'fail',
      score: 0,
      maxScore: config.maxScore,
      issues: [],
      recommendations: [],
      evidence: {
        expectedValue: config.recommendedValue,
        whyItMatters: config.description,
        owaspReference: config.owaspCategory,
        cweId: config.cweId,
      },
    };

    // Check both CSP and CSP-Report-Only
    const cspValue = headers.get('content-security-policy') || 
                      headers.get('content-security-policy-report-only');
    const isReportOnly = !!headers.get('content-security-policy-report-only');

    if (!cspValue) {
      result.status = 'fail';
      result.issues.push('CSP header is missing');
      result.recommendations.push('Add Content-Security-Policy header to prevent XSS attacks');
      result.recommendations.push(`Start with: ${config.recommendedValue}`);
      result.evidence!.currentValue = '(not set)';
      
      return result;
    }

    result.present = true;
    result.value = cspValue;
    result.evidence!.currentValue = cspValue;

    // Parse CSP into structured format
    const cspDetails: CSPAnalysisResult = {
      present: true,
      isReportOnly,
      rawValue: cspValue,
      directives: new Map(),
      missingDirectives: [],
      dangerousDirectives: [],
      overallScore: 0,
      issues: [],
    };

    // Parse directives
    const directives = cspValue.split(';').map(d => d.trim()).filter(Boolean);
    
    for (const directive of directives) {
      const [name, ...valueParts] = directive.split(/\s+/);
      const value = valueParts.join(' ');
      
      // Analyze directive for issues
      const dirResult: CSPDirectiveResult = {
        name,
        value,
        hasUnsafeInline: /unsafe-inline/i.test(value),
        hasUnsafeEval: /unsafe-eval/i.test(value),
        hasDataUrls: /data:/i.test(value),
        hasWildcards: /^\*$/.test(value.trim()) || /\*\..*/i.test(value),
        isMissing: false,
        severity: 'low' as RiskLevel,
      };

      // Determine severity
      if (dirResult.hasUnsafeEval) {
        dirResult.severity = 'CRITICAL';
        cspDetails.dangerousDirectives.push(`${name}: unsafe-eval`);
      }
      if (dirResult.hasUnsafeInline && dirResult.severity !== 'CRITICAL') {
        dirResult.severity = 'HIGH';
        cspDetails.dangerousDirectives.push(`${name}: unsafe-inline`);
      }
      if ((dirResult.hasWildcards || dirResult.hasDataUrls) && dirResult.severity === 'low') {
        dirResult.severity = 'MEDIUM';
        cspDetails.dangerousDirectives.push(`${name}: ${dirResult.hasWildcards ? 'wildcard' : 'data: URIs'}`);
      }

      cspDetails.directives.set(name, dirResult);
    }

    // Check for missing required directives
    for (const reqDir of REQUIRED_CSP_DIRECTIVES) {
      if (!cspDetails.directives.has(reqDir)) {
        cspDetails.missingDirectives.push(reqDir);
        result.issues.push(`Missing required directive: ${reqDir}`);
        cspDetails.issues.push(`Missing: ${reqDir}`);
      }
    }

    // Check for missing recommended directives
    for (const recDir of RECOMMENDED_CSP_DIRECTIVES) {
      if (!cspDetails.directives.has(recDir)) {
        cspDetails.missingDirectives.push(recDir);
      }
    }

    // Report dangerous patterns found
    if (cspDetails.dangerousDirectives.length > 0) {
      result.issues.push(`${cspDetails.dangerousDirectives.length} dangerous directive(s) found: ${cspDetails.dangerousDirectives.join(', ')}`);
      
      const criticalCount = cspDetails.dangerousDirectives.filter(d => d.includes('unsafe-eval')).length;
      if (criticalCount > 0) {
        result.recommendations.push('CRITICAL: Remove unsafe-eval from CSP - allows arbitrary code execution!');
      }
      result.recommendations.push('Remove unsafe-inline - use nonces or hashes instead');
    }

    // Note about report-only mode
    if (isReportOnly) {
      result.issues.push('Using report-only mode (good for testing, but add enforced CSP too)');
      result.recommendations.push('Consider adding enforced CSP alongside report-only for production');
    }

    // Calculate CSP score
    let cspScore = 3; // Base for having CSP
    
    if (cspDetails.missingDirectives.length === 0) cspScore += 3;
    else if (!REQUIRED_CSP_DIRECTIVES.some(d => cspDetails.missingDirectives.includes(d))) cspScore += 2;
    
    if (cspDetails.dangerousDirectives.length === 0) cspScore += 3;
    else if (cspDetails.dangerousDirectives.filter(d => d.includes('eval')).length === 0) cspScore += 1;
    
    if (!isReportOnly) cspScore += 1;

    result.score = Math.min(cspScore, 10);
    cspDetails.overallScore = result.score;
    result.details = cspDetails as any;
    result.status = result.score >= 8 ? 'pass' : result.score >= 5 ? 'warn' : 'fail';

    // Store full CSP details
    results.cspDetails = cspDetails;

    return result;
  }

  // ==========================================================================
  // X-Frame-Options Analysis
  // ==========================================================================

  /**
   * Analyze X-Frame-Options header
   */
  private analyzeXFrameOptions(headers: Map<string, string>): HeaderAnalysisResult {
    const config = HEADER_CONFIG['x-frame-options'];
    const result: HeaderAnalysisResult = {
      name: config.name,
      present: false,
      status: 'fail',
      score: 0,
      maxScore: config.maxScore,
      issues: [],
      recommendations: [],
      evidence: {
        expectedValue: config.recommendedValue,
        whyItMatters: config.description,
        cweId: config.cweId,
      },
    };

    const xfoValue = headers.get('x-frame-options');
    
    if (!xfoValue) {
      // Check if CSP frame-ancestors is set (modern alternative)
      const cspValue = headers.get('content-security-policy');
      if (cspValue && /frame-ancestors/i.test(cspValue)) {
        result.present = true;
        result.value = 'Handled by CSP frame-ancestors';
        result.evidence!.currentValue = '(via CSP)';
        result.status = 'pass';
        result.score = 9;
        result.issues.push('X-Frame-Options not set, but CSP frame-ancestors provides equivalent protection');
        result.recommendations.push('Good: Using CSP frame-ancestors instead of X-Frame-Options');
        
        return result;
      }

      result.status = 'fail';
      result.issues.push('X-Frame-Options header is missing (clickjacking risk)');
      result.recommendations.push(`Add: ${config.recommendedValue}`);
      result.evidence!.currentValue = '(not set)';
      
      return result;
    }

    result.present = true;
    result.value = xfoValue;
    result.evidence!.currentValue = xfoValue;

    const upperValue = xfoValue.toUpperCase();
    
    if (upperValue === 'DENY') {
      result.score = 10;
      result.status = 'pass';
    } else if (upperValue === 'SAMEORIGIN') {
      result.score = 9;
      result.status = 'pass';
      result.issues.push('SAMEORIGIN allows framing from same origin (usually acceptable)');
    } else if (upperValue.startsWith('ALLOW-FROM')) {
      result.score = 6;
      result.status = 'warn';
      result.issues.push('ALLOW-FROM is deprecated in most browsers');
      result.recommendations.push('Migrate to CSP frame-ancestors directive');
    } else {
      result.score = 3;
      result.status = 'warn';
      result.issues.push(`Unusual value: ${xfoValue}`);
      result.recommendations.push('Use DENY or SAMEORIGIN');
    }

    return result;
  }

  // ==========================================================================
  // X-Content-Type-Options Analysis
  // ==========================================================================

  /**
   * Analyze X-Content-Type-Options header
   */
  private analyzeXContentTypeOptions(headers: Map<string, string>): HeaderAnalysisResult {
    const config = HEADER_CONFIG['x-content-type-options'];
    const result: HeaderAnalysisResult = {
      name: config.name,
      present: false,
      status: 'fail',
      score: 0,
      maxScore: config.maxScore,
      issues: [],
      recommendations: [],
      evidence: {
        expectedValue: config.recommendedValue,
        whyItMatters: config.description,
        cweId: config.cweId,
      },
    };

    const xctoValue = headers.get('x-content-type-options');
    
    if (!xctoValue) {
      result.status = 'fail';
      result.issues.push('X-Content-Type-Options header is missing (MIME sniffing possible)');
      result.recommendations.push(`Add: ${config.recommendedValue}`);
      result.evidence!.currentValue = '(not set)';
      
      return result;
    }

    result.present = true;
    result.value = xctoValue;
    result.evidence!.currentValue = xctoValue;

    if (xctoValue.toLowerCase() === 'nosniff') {
      result.score = 10;
      result.status = 'pass';
    } else {
      result.score = 4;
      result.status = 'warn';
      result.issues.push(`Unexpected value: ${xctoValue}. Expected "nosniff"`);
      result.recommendations.push('Set value to "nosniff"');
    }

    return result;
  }

  // ==========================================================================
  // X-XSS-Protection Analysis
  // ==========================================================================

  /**
   * Analyze X-XSS-Protection header (legacy but still useful)
   */
  private analyzeXXSSProtection(headers: Map<string, string>): HeaderAnalysisResult {
    const config = HEADER_CONFIG['x-xss-protection'];
    const result: HeaderAnalysisResult = {
      name: config.name,
      present: false,
      status: 'info',
      score: 7, // Default good score since modern browsers don't need it
      maxScore: config.maxScore,
      issues: [],
      recommendations: [],
      evidence: {
        expectedValue: config.recommendedValue,
        whyItMatters: `${config.description} (legacy - primarily useful for older browsers)`,
        cweId: config.cweId,
      },
    };

    const xxssValue = headers.get('x-xss-protection');
    
    if (!xxssValue) {
      result.status = 'info';
      result.score = 7;
      result.issues.push('X-XSS-Protection not set (acceptable if using strong CSP)');
      result.recommendations.push('Optional: Add for legacy browser protection');
      result.evidence!.currentValue = '(not set)';
      
      return result;
    }

    result.present = true;
    result.value = xxssValue;
    result.evidence!.currentValue = xxssValue;

    if (xxssValue === '1' || xxssValue.toLowerCase() === '1; mode=block') {
      result.score = 10;
      result.status = 'pass';
    } else if (xxssValue === '0') {
      result.score = 0;
      result.status = 'fail';
      result.issues.push('X-XSS-Protection explicitly disabled!');
      result.recommendations.push('Enable XSS filter or remove header entirely');
    } else {
      result.score = 8;
      result.status = 'pass';
    }

    return result;
  }

  // ==========================================================================
  // Referrer-Policy Analysis
  // ==========================================================================

  /**
   * Analyze Referrer-Policy header
   */
  private analyzeReferrerPolicy(headers: Map<string, string>): HeaderAnalysisResult {
    const config = HEADER_CONFIG['referrer-policy'];
    const result: HeaderAnalysisResult = {
      name: config.name,
      present: false,
      status: 'fail',
      score: 0,
      maxScore: config.maxScore,
      issues: [],
      recommendations: [],
      evidence: {
        expectedValue: config.recommendedValue,
        whyItMatters: config.description,
        cweId: config.cweId,
      },
    };

    const referrerValue = headers.get('referrer-policy');
    
    if (!referrerValue) {
      result.status = 'warn';
      result.score = 3;
      result.issues.push('Referrer-Policy not set (browser default is unsafe-url)');
      result.recommendations.push(`Add: ${config.recommendedValue}`);
      result.evidence!.currentValue = '(not set - defaults to unsafe-url)';
      
      return result;
    }

    result.present = true;
    result.value = referrerValue;
    result.evidence!.currentValue = referrerValue;

    // Score based on policy strictness
    const policyScores: Record<string, { score: number; status: HeaderStatus }> = {
      'no-referrer': { score: 10, status: 'pass' },
      'strict-origin': { score: 9, status: 'pass' },
      'strict-origin-when-cross-origin': { score: 10, status: 'pass' },
      'origin': { score: 7, status: 'warn' },
      'origin-when-cross-origin': { score: 7, status: 'warn' },
      'same-origin': { score: 9, status: 'pass' },
      'no-referrer-when-downgrade': { score: 6, status: 'warn' },
      'unsafe-url': { score: 0, status: 'fail' },
    };

    const policy = referrerValue.split(',')[0].trim(); // Take first policy if multiple
    const scored = policyScores[policy];
    
    if (scored) {
      result.score = scored.score;
      result.status = scored.status;
      
      if (policy === 'unsafe-url') {
        result.issues.push('Policy is unsafe-url - full URL sent with all requests!');
        result.recommendations.push('Use strict-origin-when-cross-origin or stricter');
      }
    } else {
      result.score = 5;
      result.status = 'warn';
      result.issues.push(`Unrecognized policy: ${referrerValue}`);
    }

    return result;
  }

  // ==========================================================================
  // Permissions-Policy Analysis
  // ==========================================================================

  /**
   * Analyze Permissions-Policy header
   */
  private analyzePermissionsPolicy(headers: Map<string, string>): HeaderAnalysisResult {
    const config = HEADER_CONFIG['permissions-policy'];
    const result: HeaderAnalysisResult = {
      name: config.name,
      present: false,
      status: 'info',
      score: 5, // Not critical
      maxScore: config.maxScore,
      issues: [],
      recommendations: [],
      evidence: {
        expectedValue: config.recommendedValue,
        whyItMatters: config.description,
        cweId: config.cweId,
      },
    };

    // Check both names (old and new)
    const ppValue = headers.get('permissions-policy') || headers.get('feature-policy');
    
    if (!ppValue) {
      result.status = 'info';
      result.issues.push('Permissions-Policy not set (sensitive features may be accessible)');
      result.recommendations.push('Consider restricting camera, microphone, geolocation etc.');
      result.evidence!.currentValue = '(not set)';
      
      return result;
    }

    result.present = true;
    result.value = ppValue;
    result.evidence!.currentValue = ppValue;

    // Check if sensitive features are restricted
    const sensitiveFeatures = ['camera', 'microphone', 'geolocation'];
    const restrictedFeatures: string[] = [];
    
    for (const feature of sensitiveFeatures) {
      if (new RegExp(`^${feature}\\s*=\\s*\\(`).test(ppValue) ||
          new RegExp(`\\b${feature}\\s*=\\s*\\(\\)`).test(ppValue)) {
        restrictedFeatures.push(feature);
      }
    }

    if (restrictedFeatures.length === sensitiveFeatures.length) {
      result.score = 10;
      result.status = 'pass';
    } else if (restrictedFeatures.length > 0) {
      result.score = 7;
      result.status = 'warn';
      result.issues.push(`Some sensitive features unrestricted: ${
        sensitiveFeatures.filter(f => !restrictedFeatures.includes(f)).join(', ')
      }`);
    } else {
      result.score = 5;
      result.status = 'warn';
      result.issues.push('No sensitive features appear to be restricted');
      result.recommendations.push('Restrict camera, microphone, geolocation at minimum');
    }

    return result;
  }

  // ==========================================================================
  // Cross-Origin Opener Policy (COOP)
  // ==========================================================================

  private analyzeCOOP(headers: Map<string, string>): HeaderAnalysisResult {
    const config = HEADER_CONFIG['cross-origin-opener-policy'];
    const result: HeaderAnalysisResult = {
      name: config.name,
      present: false,
      status: 'info',
      score: 5,
      maxScore: config.maxScore,
      issues: [],
      recommendations: [],
      evidence: {
        expectedValue: config.recommendedValue,
        whyItMatters: config.description,
        cweId: config.cweId,
      },
    };

    const coopValue = headers.get('cross-origin-opener-policy');
    
    if (!coopValue) {
      result.evidence!.currentValue = '(not set)';
      return result;
    }

    result.present = true;
    result.value = coopValue;
    result.evidence!.currentValue = coopValue;

    if (coopValue === 'same-origin') {
      result.score = 10;
      result.status = 'pass';
    } else if (coopValue === 'same-origin-allow-popups') {
      result.score = 8;
      result.status = 'pass';
    } else {
      result.score = 6;
      result.status = 'warn';
    }

    return result;
  }

  // ==========================================================================
  // Cross-Origin Resource Policy (CORP)
  // ==========================================================================

  private analyzeCORP(headers: Map<string, string>): HeaderAnalysisResult {
    const config = HEADER_CONFIG['cross-origin-resource-policy'];
    const result: HeaderAnalysisResult = {
      name: config.name,
      present: false,
      status: 'info',
      score: 5,
      maxScore: config.maxScore,
      issues: [],
      recommendations: [],
      evidence: {
        expectedValue: config.recommendedValue,
        whyItMatters: config.description,
        cweId: config.cweId,
      },
    };

    const corpValue = headers.get('cross-origin-resource-policy');
    
    if (!corpValue) {
      result.evidence!.currentValue = '(not set)';
      return result;
    }

    result.present = true;
    result.value = corpValue;
    result.evidence!.currentValue = corpValue;

    if (corpValue === 'same-origin') {
      result.score = 10;
      result.status = 'pass';
    } else if (corpValue === 'same-site') {
      result.score = 8;
      result.status = 'pass';
    } else if (corpValue === 'cross-origin') {
      result.score = 5;
      result.status = 'warn';
    } else {
      result.score = 6;
      result.status = 'warn';
    }

    return result;
  }

  // ==========================================================================
  // Cross-Origin Embedder Policy (COEP)
  // ==========================================================================

  private analyzeCOEP(headers: Map<string, string>): HeaderAnalysisResult {
    const config = HEADER_CONFIG['cross-origin-embedder-policy'];
    const result: HeaderAnalysisResult = {
      name: config.name,
      present: false,
      status: 'info',
      score: 5,
      maxScore: config.maxScore,
      issues: [],
      recommendations: [],
      evidence: {
        expectedValue: config.recommendedValue,
        whyItMatters: config.description,
        caspId: config.cweId,
      },
    };

    const coepValue = headers.get('cross-origin-embedder-policy');
    
    if (!coepValue) {
      result.evidence!.currentValue = '(not set)';
      return result;
    }

    result.present = true;
    result.value = coepValue;
    result.evidence!.currentValue = coepValue;

    if (coepValue === 'require-corp') {
      result.score = 10;
      result.status = 'pass';
    } else if (coepValue === 'unsafe-none') {
      result.score = 4;
      result.status = 'warn';
    } else {
      result.score = 7;
      result.status = 'pass';
    }

    return result;
  }

  // ==========================================================================
  // Cache-Control Analysis
  // ==========================================================================

  /**
   * Analyze Cache-Control header for sensitive content
   */
  private analyzeCacheControl(headers: Map<string, string>): HeaderAnalysisResult {
    const config = HEADER_CONFIG['cache-control'];
    const result: HeaderAnalysisResult = {
      name: config.name,
      present: false,
      status: 'warn',
      score: 5,
      maxScore: config.maxScore,
      issues: [],
      recommendations: [],
      evidence: {
        expectedValue: config.recommendedValue,
        whyItMatters: config.description,
        cweId: config.cweId,
      },
    };

    const cacheValue = headers.get('cache-control');
    
    if (!cacheValue) {
      result.status = 'warn';
      result.issues.push('Cache-Control not set (content may be cached)');
      result.recommendations.push('Set appropriate Cache-Control for sensitive pages');
      result.evidence!.currentValue = '(not set)';
      
      return result;
    }

    result.present = true;
    result.value = cacheValue;
    result.evidence!.currentValue = cacheValue;

    const lowerCache = cacheValue.toLowerCase();
    
    // Check for no-cache/no-store directives
    const hasNoStore = /no-store/.test(lowerCache);
    const hasNoCache = /no-cache/.test(lowerCache);
    const hasMustRevalidate = /must-revalidate/.test(lowerCache);
    const hasPrivate = /private/.test(lowerCache);
    const hasMaxAgeZero = /max-age\s*=\s*0/.test(lowerCache);

    if (hasNoStore) {
      result.score = 10;
      result.status = 'pass';
    } else if (hasNoCache && hasMustRevalidate) {
      result.score = 9;
      result.status = 'pass';
    } else if (hasPrivate || hasMaxAgeZero) {
      result.score = 7;
      result.status = 'warn';
      result.issues.push('Consider using no-store for highly sensitive content');
    } else {
      result.score = 4;
      result.status = 'warn';
      result.issues.push('Cache-Control may allow caching of sensitive content');
      result.recommendations.push('For sensitive pages use: no-store, no-cache, must-revalidate');
    }

    return result;
  }

  // ==========================================================================
  // Clear-Site-Data Analysis
  // ==========================================================================

  private analyzeClearSiteData(headers: Map<string, string>): HeaderAnalysisResult {
    const config = HEADER_CONFIG['clear-site-data'];
    const result: HeaderAnalysisResult = {
      name: config.name,
      present: false,
      status: 'info',
      score: 5,
      maxScore: config.maxScore,
      issues: [],
      recommendations: [],
      evidence: {
        expectedValue: config.recommendedValue,
        whyItMatters: config.description,
        cweId: config.cweId,
      },
    };

    const csdValue = headers.get('clear-site-data');
    
    if (!csdValue) {
      result.evidence!.currentValue = '(not set)';
      result.issues.push('Clear-Site-Data not set (consider adding for logout pages)');
      return result;
    }

    result.present = true;
    result.value = csdValue;
    result.evidence!.currentValue = csdValue;

    // Check what's being cleared
    const clearsCookies = /"cookies"/i.test(csdValue);
    const clearsStorage = /"storage"/i.test(csdValue);
    const clearsCache = /"cache"/i.test(csdValue);

    if (clearsCookies && clearsStorage && clearsCache) {
      result.score = 10;
      result.status = 'pass';
    } else if (clearsCookies) {
      result.score = 8;
      result.status = 'pass';
    } else {
      result.score = 6;
      result.status = 'warn';
    }

    return result;
  }

  // ==========================================================================
  // Information Disclosure Detection
  // ==========================================================================

  /**
   * Analyze headers for information disclosure
   */
  private analyzeInformationDisclosure(headers: Map<string, string>, results: SecurityHeadersScanResult): void {
    
    for (const headerConfig of INFO_DISCLOSURE_HEADERS) {
      const value = headers.get(headerConfig.name);
      
      if (value) {
        if (headerConfig.name === 'server') {
          results.informationDisclosure.serverHeader = {
            present: true,
            value,
            issues: [`Server header reveals: ${value}`],
            riskLevel: headerConfig.riskLevel,
          };
        } else if (headerConfig.name === 'x-powered-by') {
          results.informationDisclosure.poweredByHeader = {
            present: true,
            value,
            issues: [`X-Powered-By reveals: ${value}`],
            riskLevel: headerConfig.riskLevel,
          };
        } else if (headerConfig.riskLevel === 'HIGH' || headerConfig.riskLevel === 'CRITICAL') {
          results.informationDisclosure.debugHeaders.push({
            name: headerConfig.name,
            value,
            issue: headerConfig.description,
            riskLevel: headerConfig.riskLevel,
          });
        } else {
          results.informationDisclosure.otherInfoHeaders.push({
            name: headerConfig.name,
            value,
          });

          // Version disclosure tracking
          if (/version|v\d+/i.test(headerConfig.name) || /\d+\.\d+/.test(value)) {
            results.informationDisclosure.versionDisclosure.present = true;
            results.informationDisclosure.versionDisclosure.headers.push({
              name: headerConfig.name,
              value,
            });
          }
        }
      }
    }
  }

  // ==========================================================================
  // Scoring and Recommendations
  // ==========================================================================

  /**
   * Calculate overall security score (0-100) and grade
   */
  private calculateOverallScore(results: SecurityHeadersScanResult): void {
    let totalWeightedScore = 0;
    let totalWeight = 0;
    
    let headersPresent = 0;
    let headersMissing = 0;
    let criticalIssues = 0;
    let warnings = 0;
    let passes = 0;
    let infoCount = 0;

    // Calculate weighted score from each header
    for (const [key, header] of Object.entries(results.headers)) {
      const config = HEADER_CONFIG[key as keyof typeof HEADER_CONFIG];
      if (!config) continue;

      totalWeightedScore += (header.score / header.maxScore) * config.weight;
      totalWeight += config.weight;

      if (header.present) headersPresent++;
      else headersMissing++;

      switch (header.status) {
        case 'pass': passes++; break;
        case 'warn': warnings++; break;
        case 'fail':
          if (config.critical) criticalIssues++;
          else warnings++;
          break;
        case 'info': infoCount++; break;
      }
    }

    // Calculate base score
    let score = totalWeight > 0 ? Math.round((totalWeightedScore / totalWeight) * 100) : 0;

    // Penalties for information disclosure
    const debugHeaderPenalty = results.informationDisclosure.debugHeaders.length * 5;
    score = Math.max(0, score - debugHeaderPenalty);

    // Ensure within bounds
    score = Math.max(0, Math.min(100, score));

    // Determine grade
    let grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
    if (score >= 95 && criticalIssues === 0) grade = 'A+';
    else if (score >= 85) grade = 'A';
    else if (score >= 70) grade = 'B';
    else if (score >= 55) grade = 'C';
    else if (score >= 40) grade = 'D';
    else grade = 'F';

    results.overallScore = score;
    results.grade = grade;
    results.summary.headersPresent = headersPresent;
    results.summary.headersMissing = headersMissing;
    results.summary.criticalIssues = criticalIssues;
    results.summary.warnings = warnings;
    results.summary.passes = passes;
    results.summary.infoCount = infoCount;
  }

  /**
   * Generate actionable recommendations
   */
  private generateRecommendations(results: SecurityHeadersScanResult): void {
    const recs: string[] = [];
    const guide: typeof results.remediationGuide = [];

    // Critical issues first
    for (const [key, header] of Object.entries(results.headers)) {
      const config = HEADER_CONFIG[key as keyof typeof HEADER_CONFIG];
      if (!config) continue;

      if (header.status === 'fail' && config.critical) {
        recs.push(`CRITICAL: ${config.name} is missing! ${config.description}`);
        guide.push({
          category: config.name,
          priority: 'CRITICAL',
          finding: `Header not configured`,
          recommendation: `Add header: ${config.name}: ${config.recommendedValue}`,
          reference: `https://owasp.org/www-project-web-security-testing-guide/`,
          cweId: config.cweId,
        });
      }
    }

    // CSP-specific recommendations
    if (results.cspDetails?.dangerousDirectives?.length > 0) {
      recs.push(`CRITICAL: CSP contains dangerous directives: ${results.cspDetails.dangerousDirectives.join(', ')}`);
    }

    // Warning-level issues
    for (const [key, header] of Object.entries(results.headers)) {
      if (header.status === 'warn' && header.issues.length > 0) {
        recs.push(`WARNING: ${header.issues[0]}`);
      }
    }

    // Information disclosure
    if (results.informationDisclosure.debugHeaders.length > 0) {
      recs.push(`HIGH: Debug/development headers exposed: ${results.informationDisclosure.debugHeaders.map(h => h.name).join(', ')}`);
    }

    if (results.informationDisclosure.serverHeader.present) {
      recs.push(`LOW: Server header exposes technology: ${results.informationDisclosure.serverHeader.value}`);
    }

    // Overall assessment
    if (results.overallScore >= 90) {
      recs.push('Excellent! Your security headers are well configured.');
    } else if (results.overallScore >= 70) {
      recs.push('Good foundation, but there are improvements to make.');
    } else if (results.overallScore >= 50) {
      recs.push('Several security headers need attention. Prioritize critical items.');
    } else {
      recs.push('Significant security header gaps detected. Immediate action recommended.');
    }

    results.recommendations = recs;
    results.remediationGuide = guide;
  }

  // ==========================================================================
  // Utility Methods
  // ==========================================================================

  /**
   * Format seconds into human-readable duration
   */
  private formatSeconds(seconds: number): string {
    if (seconds < 60) return `${seconds}s`;
    if (seconds < 3600) return `${Math.round(seconds / 60)}min`;
    if (seconds < 86400) return `${Math.round(seconds / 3600)}h`;
    return `${Math.round(seconds / 86400)}d`;
  }
}

// ============================================================================
// API Routes Handler
// ============================================================================

async function handleRequest(request: Request): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;

  const corsHeaders = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Content-Type": "application/json",
  };

  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: corsHeaders });
  }

  try {
    // Health check
    if (path === "/health" || path === "/") {
      return Response.json({
        success: true,
        data: {
          service: "Security Headers Scanner (Production-Ready v2.0)",
          version: "2.0.0",
          status: "healthy",
          timestamp: new Date().toISOString(),
          port: 3047,
          capabilities: {
            realHttpAnalysis: true,
            hstsAnalysis: true,
            cspParsing: true,
            informationDisclosureDetection: true,
            scoringSystem: true,
            gradingSystem: true,
            remediationGuide: true,
            rawHeaderCapture: true,
          },
          headersChecked: Object.keys(HEADER_CONFIG).length,
          endpoints: [
            "GET /health - Health check",
            "GET /api/info - Service information",
            "POST /api/scan - Full headers scan",
            "POST /api/quick-scan - Quick scan (summary only)",
            "GET /api/headers/:url - Scan specific URL",
          ],
        },
      }, { headers: corsHeaders });
    }

    // Service info
    if (path === "/api/info") {
      return Response.json({
        success: true,
        data: {
          service: "HTTP Security Headers Scanner",
          version: "2.0.0",
          description: "PRODUCTION-READY security header analysis tool with real HTTP scanning",
          headersAnalyzed: Object.keys(HEADER_CONFIG).length,
          infoDisclosuresChecked: INFO_DISCLOSURE_HEADERS.length,
          features: [
            "Real HTTP header fetching and analysis",
            "HSTS validation with max-age checking",
            "Full CSP parsing with directive analysis",
            "Information disclosure detection",
            "Weighted scoring system (0-100)",
            "Letter grades (A+ through F)",
            "Remediation guide with CWE references",
            "Raw header capture for forensics",
          ],
        },
      }, { headers: corsHeaders });
    }

    // Full scan endpoint
    if (path === "/api/scan" && request.method === "POST") {
      const body = await request.json().catch(() => ({}));
      const targetUrl = body.url || body.target;

      if (!targetUrl) {
        return Response.json({
          success: false,
          error: "Missing required parameter: url"
        }, { status: 400, headers: corsHeaders });
      }

      console.log(`[${new Date().toISOString()}] Starting headers scan for: ${targetUrl}`);

      const scanner = new HeadersScanner();
      const results = await scanner.scan(targetUrl, {
        followRedirects: body.followRedirects !== false,
        timeout: body.timeout || 15000,
      });

      console.log(`[${new Date().toISOString()}] Headers scan completed: Score=${results.overallScore}, Grade=${results.grade}`);

      return Response.json({ success: true, data: results }, { headers: corsHeaders });
    }

    // Quick scan (summary only)
    if (path === "/api/quick-scan" && request.method === "POST") {
      const body = await request.json().catch(() => ({}));
      const targetUrl = body.url || body.target;

      if (!targetUrl) {
        return Response.json({
          success: false,
          error: "Missing required parameter: url"
        }, { status: 400, headers: corsHeaders });
      }

      const scanner = new HeadersScanner();
      const fullResults = await scanner.scan(targetUrl);

      // Return only summary
      return Response.json({
        success: true,
        data: {
          target: fullResults.target,
          finalUrl: fullResults.finalUrl,
          timestamp: fullResults.timestamp,
          scanDuration: fullResults.scanDuration,
          overallScore: fullResults.overallScore,
          grade: fullResults.grade,
          summary: fullResults.summary,
          recommendations: fullResults.recommendations.slice(0, 5), // Top 5
          criticalFindings: Object.entries(fullResults.headers)
            .filter(([_, h]) => h.status === 'fail' && HEADER_CONFIG[_ as keyof typeof HEADER_CONFIG]?.critical)
            .map(([name, h]) => ({ header: name, issues: h.issues })),
        },
      }, { headers: corsHeaders });
    }

    // GET endpoint for simple scans
    if (path.startsWith("/api/headers/") && request.method === "GET") {
      const targetUrl = decodeURIComponent(path.substring("/api/headers/".length));
      
      if (!targetUrl) {
        return Response.json({
          success: false,
          error: "Missing URL parameter"
        }, { status: 400, headers: corsHeaders });
      }

      const scanner = new HeadersScanner();
      const results = await scanner.scan(targetUrl);

      return Response.json({ success: true, data: results }, { headers: corsHeaders });
    }

    // 404
    return Response.json({
      success: false,
      error: "Endpoint not found",
      availableEndpoints: [
        "GET /health",
        "GET /api/info",
        "POST /api/scan",
        "POST /api/quick-scan",
        "GET /api/headers/:url",
      ],
    }, { status: 404, headers: corsHeaders });

  } catch (error: any) {
    console.error('Error handling request:', error);
    return Response.json({
      success: false,
      error: error.message || "Internal server error"
    }, { status: 500, headers: corsHeaders });
  }
}

// ============================================================================
// Start Server
// ============================================================================

console.log(`
╔═══════════════════════════════════════════════════════════════════╗
║     HTTP Security Headers Scanner v2.0.0 (PRODUCTION)             ║
║     Enterprise Security Audit Platform                           ║
╠═══════════════════════════════════════════════════════════════════╣
║  PRODUCTION FEATURES:                                            ║
║  ✓ Real HTTP header fetching                                     ║
║  ✓ HSTS analysis with max-age validation                        ║
║  ✓ Full CSP parsing with directive analysis                     ║
║  ✓ 12 security headers analyzed                                  ║
║  ✓ Information disclosure detection                              ║
║  ✓ Weighted scoring system (0-100)                               ║
║  ✓ Letter grades (A+ through F)                                 ║
║  ✓ Remediation guide with CWE references                        ║
║  ✓ Raw header capture for forensics                             ║
╠═══════════════════════════════════════════════════════════════════╣
║  Starting server on http://localhost:3047                            ║
╚═══════════════════════════════════════════════════════════════════╝
`);

serve({
  port: 3047,
  fetch: handleRequest,
});

console.log(`[${new Date().toISOString()}] Headers Scanner (Production-Ready v2.0) started successfully on port 3047`);
