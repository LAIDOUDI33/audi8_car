/**
 * HTTP Security Headers Scanner
 * Enterprise Security Audit Platform - Security Tool
 * 
 * This module provides comprehensive HTTP security header analysis including:
 * - Strict-Transport-Security (HSTS) analysis
 * - Content-Security-Policy (CSP) parsing and validation
 * - X-Frame-Options validation
 * - X-Content-Type-Options checking
 * - X-XSS-Protection analysis
 * - Referrer-Policy validation
 * - Permissions-Policy parsing
 * - Cross-Origin policies (COOP, CORP, COEP)
 * - Cache-Control analysis for sensitive pages
 * - Information disclosure detection
 * 
 * Features a weighted scoring system (0-100) with remediation recommendations.
 * 
 * @module headers-scanner
 * @version 1.0.0
 * @port 3047
 */

import { serve } from "bun";

// ============================================================================
// Types & Interfaces
// ============================================================================

/**
 * Individual security header analysis result
 */
interface HeaderAnalysisResult {
  name: string;
  present: boolean;
  value?: string;
  status: 'pass' | 'warn' | 'fail' | 'info';
  score: number; // 0-10 for this header
  maxScore: number;
  issues: string[];
  recommendations: string[];
  details?: Record<string, unknown>;
}

/**
 * CSP Directive Analysis
 */
interface CSPDirectiveResult {
  name: string;
  value: string;
  hasUnsafeInline: boolean;
  hasUnsafeEval: boolean;
  hasDataUrls: boolean;
  hasWildcards: boolean;
  isMissing: boolean;
  severity: 'critical' | 'high' | 'medium' | 'low';
}

/**
 * Full CSP Analysis Result
 */
interface CSPAnalysisResult {
  present: boolean;
  isReportOnly: boolean;
  rawValue?: string;
  directives: Map<string, CSPDirectiveResult>;
  missingDirectives: string[];
  dangerousDirectives: string[];
  overallScore: number;
}

/**
 * HSTS Analysis Result
 */
interface HSTSAnalysisResult {
  present: boolean;
  maxAge?: number;
  maxAgeValid: boolean;
  includeSubDomains: boolean;
  preload: boolean;
  recommendedMaxAge: number; // 31536000 = 1 year in seconds
  score: number;
}

/**
 * Permissions Policy Feature Result
 */
interface PermissionFeatureResult {
  feature: string;
  allowed: boolean | string[] | null;
  sources?: string[];
}

/**
 * Complete security headers scan results
 */
interface SecurityHeadersScanResult {
  timestamp: string;
  target: string;
  scanDuration: number;
  overallScore: number; // 0-100
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  summary: {
    totalHeadersChecked: number;
    headersPresent: number;
    headersMissing: number;
    criticalIssues: number;
    warnings: number;
    passes: number;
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
    serverHeader: { present: boolean; value?: string; issues: string[] };
    poweredByHeader: { present: boolean; value?: string; issues: string[] };
    versionDisclosure: { present: boolean; headers: Array<{ name: string; value: string }> };
    debugHeaders: Array<{ name: string; value: string; issue: string }>;
    otherInfoHeaders: Array<{ name: string; value: string }>;
  };
  cspDetails?: CSPAnalysisResult;
  hstsDetails?: HSTSAnalysisResult;
  recommendations: string[];
  remediationGuide: Array<{
    category: string;
    priority: 'critical' | 'high' | 'medium' | 'low';
    finding: string;
    recommendation: string;
    reference?: string;
  }>;
}

// ============================================================================
// Constants & Configuration
// ============================================================================

/** Recommended minimum HSTS max-age in seconds (1 year) */
const RECOMMENDED_HSTS_MAX_AGE = 31536000;

/** Security headers to analyze with their weights for scoring */
const HEADER_WEIGHTS: Record<string, { weight: number; maxScore: number; critical: boolean }> = {
  'strict-transport-security': { weight: 15, maxScore: 10, critical: true },
  'content-security-policy': { weight: 20, maxScore: 10, critical: true },
  'x-frame-options': { weight: 10, maxScore: 10, critical: false },
  'x-content-type-options': { weight: 8, maxScore: 10, critical: false },
  'x-xss-protection': { weight: 5, maxScore: 10, critical: false },
  'referrer-policy': { weight: 7, maxScore: 10, critical: false },
  'permissions-policy': { weight: 8, maxScore: 10, critical: false },
  'cross-origin-opener-policy': { weight: 7, maxScore: 10, critical: false },
  'cross-origin-resource-policy': { weight: 5, maxScore: 10, critical: false },
  'cross-origin-embedder-policy': { weight: 5, maxScore: 10, critical: false },
  'cache-control': { weight: 5, maxScore: 10, critical: false },
  'clear-site-data': { weight: 5, maxScore: 10, critical: false }
};

/** Information disclosure headers that should not be present */
const INFO_DISCLOSURE_HEADERS = [
  'server',
  'x-powered-by',
  'x-aspnet-version',
  'x-runtime',
  'x-version',
  'x-debug-token',
  'x-debug-token-link',
  'x-drupal-cache',
  'x-generator',
  'x-middleton',
  'x-orchestrator-url',
  'x-ua-compatible'
];

/** Dangerous CSP patterns */
const DANGEROUS_CSP_PATTERNS = [
  { pattern: /unsafe-inline/i, name: 'unsafe-inline', severity: 'high', description: 'Allows inline scripts/styles' },
  { pattern: /unsafe-eval/i, name: 'unsafe-eval', severity: 'critical', description: 'Allows eval() and similar functions' },
  { pattern: /data:/i, name: 'data: URIs', severity: 'medium', description: 'Allows data: URI scheme' },
  { pattern: /\*/i, name: 'wildcard (*)', severity: 'high', description: 'Allows any source' }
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
  'unsafe-url'
];

/** Valid X-Frame-Options values */
const VALID_X_FRAME_OPTIONS = ['DENY', 'SAMEORIGIN', 'ALLOW-FROM'];

/** Permissions Policy features that are commonly restricted */
const COMMON_PERMISSION_FEATURES = [
  'camera', 'microphone', 'geolocation', 'fullscreen', 'payment',
  'usb', 'magnetometer', 'gyroscope', 'accelerometer',
  'ambient-light-sensor', 'autoplay', 'encrypted-media',
  'speaker-selection', 'interest-cohort', 'clipboard-read',
  'clipboard-write', 'display-capture', 'gamepad'
];

// ============================================================================
// Security Headers Scanner Engine
// ============================================================================

/**
 * Main security headers scanner class
 * Provides comprehensive HTTP security header analysis with scoring
 */
class HeadersScanner {
  private scanStartTime: number = 0;

  /**
   * Perform complete security headers scan on target URL
   * 
   * @param targetUrl - The target URL to scan
   * @param options - Optional configuration
   * @returns Complete security headers scan results
   */
  async scan(targetUrl: string, options: {
    followRedirects?: boolean;
    timeout?: number;
    checkCSP?: boolean;
    checkHSTS?: boolean;
  } = {}): Promise<SecurityHeadersScanResult> {
    
    this.scanStartTime = Date.now();
    
    // Normalize URL
    const normalizedUrl = this.normalizeUrl(targetUrl);
    
    // Fetch target and get response headers
    const response = await this.fetchTarget(normalizedUrl, options);
    
    // Extract all headers
    const headers = this.extractHeaders(response);
    
    // Initialize results
    const results: SecurityHeadersScanResult = {
      timestamp: new Date().toISOString(),
      target: normalizedUrl,
      scanDuration: 0,
      overallScore: 0,
      grade: 'F',
      summary: {
        totalHeadersChecked: Object.keys(HEADER_WEIGHTS).length,
        headersPresent: 0,
        headersMissing: 0,
        criticalIssues: 0,
        warnings: 0,
        passes: 0
      },
      headers: {} as any,
      informationDisclosure: {
        serverHeader: { present: false, issues: [] },
        poweredByHeader: { present: false, issues: [] },
        versionDisclosure: { present: false, headers: [] },
        debugHeaders: [],
        otherInfoHeaders: []
      },
      recommendations: [],
      remediationGuide: []
    };

    // Analyze each security header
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
   * Normalize URL by ensuring protocol and trailing slash handling
   */
  private normalizeUrl(url: string): string {
    let normalized = url.trim();
    
    // Add protocol if missing
    if (!normalized.startsWith('http://') && !normalized.startsWith('https://')) {
      normalized = 'https://' + normalized;
    }
    
    return normalized;
  }

  /**
   * Fetch target URL and return response
   */
  private async fetchTarget(
    url: string, 
    options: { followRedirects?: boolean; timeout?: number }
  ): Promise<Response> {
    const timeout = options.timeout || 15000;
    
    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), timeout);

      const response = await fetch(url, {
        method: 'GET',
        redirect: options.followRedirects !== false ? 'follow' : 'manual',
        signal: controller.signal,
        headers: {
          'User-Agent': 'SecurityScanner/1.0 (Security Audit)',
          'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
          'Accept-Language': 'en-US,en;q=0.5',
          'Cache-Control': 'no-cache'
        }
      });

      clearTimeout(timeoutId);
      return response;
    } catch (error: any) {
      throw new Error(`Failed to fetch target: ${error.message}`);
    }
  }

  /**
   * Extract all headers from response into a normalized map
   */
  private extractHeaders(response: Response): Map<string, string> {
    const headers = new Map<string, string>();
    
    response.headers.forEach((value, key) => {
      headers.set(key.toLowerCase(), value);
    });
    
    return headers;
  }

  // ==========================================================================
  // HSTS Analysis
  // ==========================================================================

  /**
   * Analyze Strict-Transport-Security header
   * Checks for presence, max-age value, includeSubDomains, and preload flags
   */
  private analyzeHSTS(headers: Map<string, string>): HeaderAnalysisResult {
    const result: HeaderAnalysisResult = {
      name: 'Strict-Transport-Security',
      present: false,
      status: 'fail',
      score: 0,
      maxScore: 10,
      issues: [],
      recommendations: []
    };

    const hstsValue = headers.get('strict-transport-security');
    
    if (!hstsValue) {
      result.status = 'fail';
      result.issues.push('HSTS header is missing');
      result.recommendations.push('Add Strict-Transport-Security header to enforce HTTPS');
      result.recommendations.push('Use: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload');
      
      return result;
    }

    result.present = true;
    result.value = hstsValue;

    // Parse HSTS directive
    const details: HSTSAnalysisResult = {
      present: true,
      includeSubDomains: false,
      preload: false,
      maxAgeValid: false,
      recommendedMaxAge: RECOMMENDED_HSTS_MAX_AGE,
      score: 0
    };

    // Parse max-age
    const maxAgeMatch = hstsValue.match(/max-age=(\d+)/i);
    if (maxAgeMatch) {
      details.maxAge = parseInt(maxAgeMatch[1], 10);
      details.maxAgeValid = details.maxAge >= RECOMMENDED_HSTS_MAX_AGE;
      
      if (details.maxAge < RECOMMENDED_HSTS_MAX_AGE) {
        result.issues.push(`max-age is ${details.maxAge} seconds (recommended: ${RECOMMENDED_HSTS_MAX_AGE} = 1 year)`);
        result.recommendations.push(`Increase max-age to at least ${RECOMMENDED_HSTS_MAX_AGE} seconds`);
      }
    } else {
      result.issues.push('max-age directive is missing or invalid');
      result.recommendations.push('Add valid max-age directive');
    }

    // Check includeSubDomains
    if (/includeSubDomains/i.test(hstsValue)) {
      details.includeSubDomains = true;
    } else {
      result.issues.push('includeSubDomains flag is not set');
      result.recommendations.push('Add includeSubDomains to protect all subdomains');
    }

    // Check preload
    if (/preload/i.test(hstsValue)) {
      details.preload = true;
    } else {
      result.issues.push('preload flag is not set (optional but recommended for browser preloading)');
      result.recommendations.push('Consider adding preload flag and submitting to https://hstspreload.org/');
    }

    // Calculate score
    let score = 4; // Base score for having HSTS
    
    if (details.maxAgeValid) score += 3;
    else if (details.maxAge && details.maxAge >= 15768000) score += 2; // 6 months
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
  // Content Security Policy Analysis
  // ==========================================================================

  /**
   * Analyze Content-Security-Policy header
   * Full CSP parsing with dangerous directive detection
   */
  private analyzeCSP(
    headers: Map<string, string>, 
    results: SecurityHeadersScanResult
  ): HeaderAnalysisResult {
    const result: HeaderAnalysisResult = {
      name: 'Content-Security-Policy',
      present: false,
      status: 'fail',
      score: 0,
      maxScore: 10,
      issues: [],
      recommendations: []
    };

    // Check for both CSP and CSP-Report-Only
    const cspValue = headers.get('content-security-policy') || 
                      headers.get('content-security-policy-report-only');
    const isReportOnly = !!headers.get('content-security-policy-report-only');

    if (!cspValue) {
      result.status = 'fail';
      result.issues.push('CSP header is missing');
      result.recommendations.push('Add Content-Security-Policy header to prevent XSS and injection attacks');
      result.recommendations.push('Start with: Content-Security-Policy: default-src \'self\'');
      
      return result;
    }

    result.present = true;
    result.value = cspValue;

    // Parse CSP
    const cspAnalysis: CSPAnalysisResult = {
      present: true,
      isReportOnly,
      rawValue: cspValue,
      directives: new Map(),
      missingDirectives: [],
      dangerousDirectives: [],
      overallScore: 0
    };

    // Split into directives
    const directiveStrings = cspValue.split(';').map(d => d.trim()).filter(d => d);

    for (const dirStr of directiveStrings) {
      const [name, ...valueParts] = dirStr.split(/\s+/);
      const value = valueParts.join(' ');

      if (!name) continue;

      const directiveResult: CSPDirectiveResult = {
        name,
        value: value || '',
        hasUnsafeInline: /unsafe-inline/i.test(value),
        hasUnsafeEval: /unsafe-eval/i.test(value),
        hasDataUrls: /data:/i.test(value),
        hasWildcards: /\*/.test(value) && !/^data:/.test(value),
        isMissing: false,
        severity: 'low'
      };

      // Determine severity based on dangerous patterns
      if (directiveResult.hasUnsafeEval) {
        directiveResult.severity = 'critical';
        cspAnalysis.dangerousDirectives.push(`${name}: unsafe-eval`);
        result.issues.push(`Critical: ${name} contains 'unsafe-eval' - allows arbitrary code execution`);
      }
      if (directiveResult.hasUnsafeInline) {
        directiveResult.severity = this.getMaxSeverity(directiveResult.severity, 'high');
        cspAnalysis.dangerousDirectives.push(`${name}: unsafe-inline`);
        result.issues.push(`High: ${name} contains 'unsafe-inline' - weakens XSS protection`);
      }
      if (directiveResult.hasDataUrls && name === 'script-src') {
        directiveResult.severity = this.getMaxSeverity(directiveResult.severity, 'high');
        cspAnalysis.dangerousDirectives.push(`${name}: data: URLs`);
        result.issues.push(`High: ${name} allows data: URLs - potential XSS vector`);
      }
      if (directiveResult.hasWildcards && name === 'default-src') {
        directiveResult.severity = this.getMaxSeverity(directiveResult.severity, 'medium');
        cspAnalysis.dangerousDirectives.push(`${name}: wildcard source`);
        result.issues.push(`Medium: ${name} uses wildcard (*) - overly permissive`);
      }

      cspAnalysis.directives.set(name.toLowerCase(), directiveResult);
    }

    // Check for missing required directives
    for (const required of REQUIRED_CSP_DIRECTIVES) {
      if (!cspAnalysis.directives.has(required)) {
        cspAnalysis.missingDirectives.push(required);
        result.issues.push(`Missing required directive: ${required}`);
      }
    }

    // Check for missing recommended directives
    for (const recommended of RECOMMENDED_CSP_DIRECTIVES) {
      if (!cspAnalysis.directives.has(recommended)) {
        // Only add to missing if not already in list
        if (!cspAnalysis.missingDirectives.includes(recommended)) {
          result.recommendations.push(`Consider adding ${recommended} directive for defense-in-depth`);
        }
      }
    }

    if (isReportOnly) {
      result.issues.push('CSP is in report-only mode - policies are not enforced');
      result.recommendations.push('Switch to enforcing mode after testing');
    }

    // Calculate CSP score
    let score = 2; // Base for having CSP

    // Has required directives
    const hasRequiredDirectives = REQUIRED_CSP_DIRECTIVES.every(d => cspAnalysis.directives.has(d));
    if (hasRequiredDirectives) score += 3;

    // No dangerous patterns
    if (cspAnalysis.dangerousDirectives.length === 0) score += 3;

    // Enforcing mode
    if (!isReportOnly) score += 1;

    // Has additional recommended directives
    const hasRecommendedCount = RECOMMENDED_CSP_DIRECTIVES.filter(d => cspAnalysis.directives.has(d)).length;
    score += Math.min(hasRecommendedCount, 1); // Up to 1 point

    result.score = Math.min(score, 10);
    cspAnalysis.overallScore = result.score;

    result.details = { ...cspAnalysis, directives: Object.fromEntries(cspAnalysis.directives) } as any;
    result.status = result.score >= 8 ? 'pass' : result.score >= 5 ? 'warn' : 'fail';

    results.cspDetails = cspAnalysis;

    return result;
  }

  // ==========================================================================
  // X-Frame-Options Analysis
  // ==========================================================================

  /**
   * Analyze X-Frame-Options header
   * Validates DENY, SAMEORIGIN, and deprecated ALLOW-FROM
   */
  private analyzeXFrameOptions(headers: Map<string, string>): HeaderAnalysisResult {
    const result: HeaderAnalysisResult = {
      name: 'X-Frame-Options',
      present: false,
      status: 'fail',
      score: 0,
      maxScore: 10,
      issues: [],
      recommendations: []
    };

    const xfoValue = headers.get('x-frame-options');

    if (!xfoValue) {
      result.status = 'fail';
      result.issues.push('X-Frame-Options header is missing');
      result.recommendations.push('Add X-Frame-Options header to prevent clickjacking attacks');
      result.recommendations.push('Use: X-Frame-Options: DENY (or SAMEORIGIN if framing is needed)');
      
      return result;
    }

    result.present = true;
    result.value = xfoValue;

    const upperValue = xfoValue.toUpperCase().trim();

    if (upperValue === 'DENY') {
      result.score = 10;
      result.status = 'pass';
      result.recommendations.push('X-Frame-Options is set to DENY - optimal protection against clickjacking');
    } else if (upperValue === 'SAMEORIGIN') {
      result.score = 9;
      result.status = 'pass';
      result.recommendations.push('X-Frame-Options is set to SAMEORIGIN - good protection');
      result.issues.push('Consider using DENY for maximum protection unless same-origin framing is needed');
    } else if (upperValue.startsWith('ALLOW-FROM')) {
      result.score = 5;
      result.status = 'warn';
      result.issues.push('ALLOW-FROM is deprecated and not supported in modern browsers');
      result.recommendations.push('Replace ALLOW-FROM with CSP frame-ancestors directive');
    } else {
      result.score = 2;
      result.status = 'fail';
      result.issues.push(`Invalid X-Frame-Options value: ${xfoValue}`);
      result.recommendations.push('Use DENY or SAMEORIGIN');
    }

    return result;
  }

  // ==========================================================================
  // X-Content-Type-Options Analysis
  // ==========================================================================

  /**
   * Analyze X-Content-Type-Options header
   * Should be set to 'nosniff'
   */
  private analyzeXContentTypeOptions(headers: Map<string, string>): HeaderAnalysisResult {
    const result: HeaderAnalysisResult = {
      name: 'X-Content-Type-Options',
      present: false,
      status: 'fail',
      score: 0,
      maxScore: 10,
      issues: [],
      recommendations: []
    };

    const xctoValue = headers.get('x-content-type-options');

    if (!xctoValue) {
      result.status = 'fail';
      result.issues.push('X-Content-Type-Options header is missing');
      result.recommendations.push('Add X-Content-Type-Options: nosniff to prevent MIME sniffing');
      
      return result;
    }

    result.present = true;
    result.value = xctoValue;

    if (xctoValue.toLowerCase().trim() === 'nosniff') {
      result.score = 10;
      result.status = 'pass';
    } else {
      result.score = 3;
      result.status = 'warn';
      result.issues.push(`Unexpected X-Content-Type-Options value: ${xctoValue}`);
      result.recommendations.push('Set value to "nosniff"');
    }

    return result;
  }

  // ==========================================================================
  // X-XSS-Protection Analysis
  // ==========================================================================

  /**
   * Analyze X-XSS-Protection header
   * Note: This header is deprecated in favor of CSP
   */
  private analyzeXXSSProtection(headers: Map<string, string>): HeaderAnalysisResult {
    const result: HeaderAnalysisResult = {
      name: 'X-XSS-Protection',
      present: false,
      status: 'info',
      score: 0,
      maxScore: 10,
      issues: [],
      recommendations: []
    };

    const xxssValue = headers.get('x-xss-protection');

    if (!xxssValue) {
      // Not having this header is actually OK if CSP is properly configured
      result.status = 'info';
      result.score = 7; // Good score since it's deprecated
      result.issues.push('X-XSS-Protection header is not set (deprecated)');
      result.recommendations.push('X-XSS-Protection is deprecated; rely on Content-Security-Policy instead');
      
      return result;
    }

    result.present = true;
    result.value = xxssValue;

    const trimmedValue = xxssValue.trim();

    if (trimmedValue === '0') {
      // Explicitly disabled
      result.score = 8;
      result.status = 'pass';
      result.issues.push('X-XSS-Protection is explicitly disabled (deprecated anyway)');
      result.recommendations.push('Good: XSS filter disabled (use CSP instead)');
    } else if (trimmedValue === '1' || trimmedValue.toLowerCase() === '1; mode=block') {
      result.score = 7;
      result.status = 'warn';
      result.issues.push('X-XSS-Protection is enabled but this header is deprecated');
      result.issues.push('Can introduce XSS vulnerabilities in some older browsers');
      result.recommendations.push('Consider setting to "0" and relying on CSP');
    } else {
      result.score = 5;
      result.status = 'warn';
      result.issues.push(`Unusual X-XSS-Protection value: ${xxssValue}`);
      result.recommendations.push('Use "0" to disable (recommended) or remove entirely');
    }

    return result;
  }

  // ==========================================================================
  // Referrer-Policy Analysis
  // ==========================================================================

  /**
   * Analyze Referrer-Policy header
   * Validates policy value for privacy implications
   */
  private analyzeReferrerPolicy(headers: Map<string, string>): HeaderAnalysisResult {
    const result: HeaderAnalysisResult = {
      name: 'Referrer-Policy',
      present: false,
      status: 'fail',
      score: 0,
      maxScore: 10,
      issues: [],
      recommendations: []
    };

    const referrerValue = headers.get('referrer-policy');

    if (!referrerValue) {
      result.status = 'fail';
      result.issues.push('Referrer-Policy header is missing');
      result.recommendations.push('Add Referrer-Policy header to control referrer information leakage');
      result.recommendations.push('Recommended: Referrer-Policy: strict-origin-when-cross-origin');
      
      return result;
    }

    result.present = true;
    result.value = referrerValue;

    // Can have multiple policies (first matching wins)
    const policies = referrerValue.split(',').map(p => p.trim().toLowerCase());
    
    // Score based on strictest policy found
    const policyScores: Record<string, { score: number; status: 'pass' | 'warn' | 'fail' }> = {
      'no-referrer': { score: 10, status: 'pass' },
      'same-origin': { score: 10, status: 'pass' },
      'strict-origin': { score: 9, status: 'pass' },
      'strict-origin-when-cross-origin': { score: 9, status: 'pass' },
      'origin': { score: 7, status: 'warn' },
      'origin-when-cross-origin': { score: 6, status: 'warn' },
      'no-referrer-when-downgrade': { score: 5, status: 'warn' },
      'unsafe-url': { score: 2, status: 'fail' }
    };

    let bestScore = 0;
    let bestStatus: 'pass' | 'warn' | 'fail' = 'fail';

    for (const policy of policies) {
      const scoring = policyScores[policy];
      if (scoring && scoring.score > bestScore) {
        bestScore = scoring.score;
        bestStatus = scoring.status;
      }
    }

    // Check for invalid policies
    const invalidPolicies = policies.filter(p => !policyScores[p]);
    if (invalidPolicies.length > 0) {
      result.issues.push(`Unknown policy values: ${invalidPolicies.join(', ')}`);
    }

    if (policies.includes('unsafe-url')) {
      result.issues.push('Contains "unsafe-url" - full URL sent as referrer (privacy risk)');
      result.recommendations.push('Avoid "unsafe-url" - use stricter policy');
    }

    result.score = bestScore || 3;
    result.status = bestStatus;

    if (result.issues.length === 0) {
      result.recommendations.push(`Referrer-Policy is set to: ${referrerValue}`);
    }

    return result;
  }

  // ==========================================================================
  // Permissions-Policy Analysis
  // ==========================================================================

  /**
   * Analyze Permissions-Policy (formerly Feature-Policy) header
   * Parses browser feature permissions
   */
  private analyzePermissionsPolicy(headers: Map<string, string>): HeaderAnalysisResult {
    const result: HeaderAnalysisResult = {
      name: 'Permissions-Policy',
      present: false,
      status: 'info',
      score: 0,
      maxScore: 10,
      issues: [],
      recommendations: []
    };

    // Check both old and new header names
    const ppValue = headers.get('permissions-policy') || 
                     headers.get('feature-policy');

    if (!ppValue) {
      result.status = 'info';
      result.score = 5; // Not critical
      result.issues.push('Permissions-Policy header is not set');
      result.recommendations.push('Consider adding Permissions-Policy to control browser features');
      result.recommendations.push('Example: Permissions-Policy: camera=(), microphone=(), geolocation=()');
      
      return result;
    }

    result.present = true;
    result.value = ppValue;

    // Parse permissions
    const features: PermissionFeatureResult[] = [];
    const directives = ppValue.split(',').map(d => d.trim());

    for (const directive of directives) {
      const [feature, ...sources] = directive.split(/\s*=\s*/);
      if (!feature) continue;

      const allowed = sources.length > 0 
        ? (sources[0] === '*' ? true : sources[0] === '()' ? false : sources)
        : null;

      features.push({
        feature: feature.trim(),
        allowed,
        sources: sources.map(s => s.trim().replace(/[()]/g, ''))
      });

      // Check for overly permissive features
      const sensitiveFeatures = ['camera', 'microphone', 'geolocation', 'payment', 'usb'];
      if (sensitiveFeatures.includes(feature.trim().toLowerCase()) && allowed === true) {
        result.issues.push(`Sensitive feature "${feature}" is allowed for all origins`);
      }
    }

    result.details = { features } as any;

    // Score based on coverage of sensitive features
    const restrictedSensitive = features.filter(f => 
      COMMON_PERMISSION_FEATURES.includes(f.feature.toLowerCase()) && f.allowed === false
    ).length;

    result.score = Math.min(5 + restrictedSensitive, 10);
    result.status = result.score >= 7 ? 'pass' : result.score >= 4 ? 'warn' : 'info';

    if (result.issues.length === 0) {
      result.recommendations.push(`Permissions-Policy controls ${features.length} feature(s)`);
    }

    return result;
  }

  // ==========================================================================
  // Cross-Origin Policy Analysis (COOP, CORP, COEP)
  // ==========================================================================

  /**
   * Analyze Cross-Origin-Opener-Policy header
   */
  private analyzeCOOP(headers: Map<string, string>): HeaderAnalysisResult {
    return this.analyzeCrossOriginHeader(
      headers,
      'cross-origin-opener-policy',
      ['same-origin', 'same-origin-allow-popups', 'unsafe-none'],
      'same-origin'
    );
  }

  /**
   * Analyze Cross-Origin-Resource-Policy header
   */
  private analyzeCORP(headers: Map<string, string>): HeaderAnalysisResult {
    return this.analyzeCrossOriginHeader(
      headers,
      'cross-origin-resource-policy',
      ['same-origin', 'same-site', 'cross-origin'],
      'same-origin'
    );
  }

  /**
   * Analyze Cross-Origin-Embedder-Policy header
   */
  private analyzeCOEP(headers: Map<string, string>): HeaderAnalysisResult {
    return this.analyzeCrossOriginHeader(
      headers,
      'cross-origin-embedder-policy',
      ['require-corp', 'unsafe-none'],
      'require-corp'
    );
  }

  /**
   * Generic cross-origin header analyzer
   */
  private analyzeCrossOriginHeader(
    headers: Map<string, string>,
    headerName: string,
    validValues: string[],
    recommendedValue: string
  ): HeaderAnalysisResult {
    const result: HeaderAnalysisResult = {
      name: headerName.split('-').map(s => s.charAt(0).toUpperCase() + s.slice(1)).join('-'),
      present: false,
      status: 'info',
      score: 0,
      maxScore: 10,
      issues: [],
      recommendations: []
    };

    const value = headers.get(headerName);

    if (!value) {
      result.status = 'info';
      result.score = 5; // These are newer headers, not having them is OK
      result.issues.push(`${result.name} header is not set`);
      result.recommendations.push(`Consider adding ${headerName}: ${recommendedValue} for origin isolation`);
      
      return result;
    }

    result.present = true;
    result.value = value;

    const lowerValue = value.toLowerCase().trim();

    if (lowerValue === recommendedValue) {
      result.score = 10;
      result.status = 'pass';
    } else if (validValues.includes(lowerValue)) {
      result.score = 7;
      result.status = 'warn';
      result.issues.push(`${result.name} is set to "${value}" (not optimal)`);
      result.recommendations.push(`Consider using ${recommendedValue} for stronger isolation`);
    } else if (lowerValue === 'unsafe-none') {
      result.score = 4;
      result.status = 'warn';
      result.issues.push(`${result.name} is set to "unsafe-none" - no isolation`);
      result.recommendations.push(`Use ${recommendedValue} for better security`);
    } else {
      result.score = 2;
      result.status = 'fail';
      result.issues.push(`Invalid ${result.name} value: ${value}`);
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
    const result: HeaderAnalysisResult = {
      name: 'Cache-Control',
      present: false,
      status: 'info',
      score: 0,
      maxScore: 10,
      issues: [],
      recommendations: []
    };

    const ccValue = headers.get('cache-control');
    const pragmaValue = headers.get('pragma');
    const expiresValue = headers.get('expires');

    if (!ccValue) {
      // Check for Pragma: no-cache fallback
      if (pragmaValue?.toLowerCase().includes('no-cache')) {
        result.present = true;
        result.value = `Pragma: ${pragmaValue}`;
        result.score = 7;
        result.status = 'warn';
        result.issues.push('Using Pragma: no-cache instead of Cache-Control (legacy)');
        result.recommendations.push('Use Cache-Control header instead of Pragma');
      } else {
        result.status = 'info';
        result.score = 5;
        result.issues.push('No cache control headers found');
        result.recommendations.push('Add Cache-Control headers appropriate for your content type');
      }
      
      return result;
    }

    result.present = true;
    result.value = ccValue;

    const lowerValue = ccValue.toLowerCase();
    const directives = lowerValue.split(',').map(d => d.trim());

    // Check for no-store (most secure for sensitive data)
    const hasNoStore = directives.includes('no-store');
    const hasNoCache = directives.includes('no-cache');
    const hasPrivate = directives.includes('private');
    const mustRevalidate = directives.includes('must-revalidate');
    
    // Check max-age
    const maxAgeMatch = ccValue.match(/max-age=(\d+)/i);
    const maxAge = maxAgeMatch ? parseInt(maxAgeMatch[1], 10) : null;

    // Scoring
    if (hasNoStore) {
      result.score = 10;
      result.status = 'pass';
      result.recommendations.push('Cache-Control includes no-store - sensitive content won\'t be cached');
    } else if (hasNoCache && hasPrivate) {
      result.score = 8;
      result.status = 'pass';
      result.recommendations.push('Add no-store for maximum protection of sensitive content');
    } else if (hasNoCache || hasPrivate) {
      result.score = 6;
      result.status = 'warn';
      result.issues.push('Partial cache control - consider adding no-store for sensitive pages');
    } else if (maxAge !== null && maxAge <= 0) {
      result.score = 7;
      result.status = 'pass';
    } else if (maxAge !== null && maxAge <= 3600) {
      result.score = 6;
      result.status = 'warn';
      result.issues.push(`Short caching period (${maxAge}s) - verify this is appropriate`);
    } else if (maxAge !== null && maxAge > 3600) {
      result.score = 5;
      result.status = 'warn';
      result.issues.push(`Long caching period (${maxAge}s) - may not be suitable for dynamic content`);
    } else {
      result.score = 4;
      result.status = 'warn';
      result.issues.push('Cache-Control present but lacks security-oriented directives');
    }

    result.details = {
      directives,
      hasNoStore,
      hasNoCache,
      hasPrivate,
      mustRevalidate,
      maxAge,
      alsoHasPragma: !!pragmaValue,
      expires: expiresValue
    };

    return result;
  }

  // ==========================================================================
  // Clear-Site-Data Analysis
  // ==========================================================================

  /**
   * Analyze Clear-Site-Data header
   */
  private analyzeClearSiteData(headers: Map<string, string>): HeaderAnalysisResult {
    const result: HeaderAnalysisResult = {
      name: 'Clear-Site-Data',
      present: false,
      status: 'info',
      score: 0,
      maxScore: 10,
      issues: [],
      recommendations: []
    };

    const csdValue = headers.get('clear-site-data');

    if (!csdValue) {
      result.status = 'info';
      result.score = 7; // Optional header
      result.issues.push('Clear-Site-Data header is not set (optional)');
      result.recommendations.push('Consider using Clear-Site-Data on logout pages to clear cached data');
      
      return result;
    }

    result.present = true;
    result.value = csdValue;

    // Parse directives
    const directives = csdValue.match(/"[^"]+"/g)?.map(d => d.replace(/"/g, '')) || [];
    
    const hasCache = directives.includes('cache');
    const hasCookies = directives.includes('cookies');
    const hasStorage = directives.includes('storage');
    const hasExecutionContexts = directives.includes('executionContexts');

    result.score = 9;
    result.status = 'pass';
    result.details = { directives, hasCache, hasCookies, hasStorage, hasExecutionContexts };
    result.recommendations.push('Clear-Site-Data header present - helps clear user data on logout');

    return result;
  }

  // ==========================================================================
  // Information Disclosure Analysis
  // ==========================================================================

  /**
   * Analyze headers for information disclosure
   */
  private analyzeInformationDisclosure(
    headers: Map<string, string>, 
    results: SecurityHeadersScanResult
  ): void {
    const infoDisc = results.informationDisclosure;

    // Check Server header
    const serverValue = headers.get('server');
    if (serverValue) {
      infoDisc.serverHeader.present = true;
      infoDisc.serverHeader.value = serverValue;
      
      // Look for version numbers
      const versionPattern = /[\d]+\.[\d]+[\w.]*/;
      if (versionPattern.test(serverValue)) {
        infoDisc.serverHeader.issues.push(`Server header discloses version: ${serverValue}`);
        infoDisc.versionDisclosure.present = true;
        infoDisc.versionDisclosure.headers.push({ name: 'Server', value: serverValue });
      } else {
        infoDisc.serverHeader.issues.push('Server header reveals server software type');
      }
    }

    // Check X-Powered-By header
    const poweredByValue = headers.get('x-powered-by');
    if (poweredByValue) {
      infoDisc.poweredByHeader.present = true;
      infoDisc.poweredByHeader.value = poweredByValue;
      infoDisc.poweredByHeader.issues.push(`X-Powered-By reveals technology: ${poweredByValue}`);
      
      // Check for version
      if (/[\d]+\.[\d]/.test(poweredByValue)) {
        infoDisc.versionDisclosure.present = true;
        infoDisc.versionDisclosure.headers.push({ name: 'X-Powered-By', value: poweredByValue });
      }
    }

    // Check other information disclosure headers
    for (const headerName of INFO_DISCLOSURE_HEADERS) {
      if (headerName === 'server' || headerName === 'x-powered-by') continue; // Already checked
      
      const value = headers.get(headerName);
      if (value) {
        // Categorize header
        if (headerName.includes('debug') || headerName.includes('token')) {
          infoDisc.debugHeaders.push({
            name: headerName,
            value,
            issue: `${headerName} header exposes debug information`
          });
        } else if (/version|runtime|generator|drupal|middleton|orchestrator/i.test(headerName)) {
          infoDisc.versionDisclosure.present = true;
          infoDisc.versionDisclosure.headers.push({ name: headerName, value });
        } else {
          infoDisc.otherInfoHeaders.push({ name: headerName, value });
        }
      }
    }

    // Also check for non-standard tech-revealing headers
    const additionalTechHeaders = [
      'x-aspnetmvc-version',
      'x-php-version',
      'x-served-by',
      'x-varnish',
      'via',
      'x-turbo-request-id',
      'x-request-id',
      'x-backend-server'
    ];

    for (const headerName of additionalTechHeaders) {
      const value = headers.get(headerName);
      if (value) {
        infoDisc.otherInfoHeaders.push({ name: headerName, value });
      }
    }
  }

  // ==========================================================================
  // Score Calculation & Recommendations
  // ==========================================================================

  /**
   * Calculate overall security score and grade
   */
  private calculateOverallScore(results: SecurityHeadersScanResult): void {
    let totalWeightedScore = 0;
    let totalWeight = 0;

    const headerResults = results.headers as any;

    for (const [headerName, config] of Object.entries(HEADER_WEIGHTS)) {
      const headerResult = headerResults[headerName] as HeaderAnalysisResult;
      if (headerResult) {
        // Weighted score calculation
        const normalizedScore = (headerResult.score / config.maxScore) * config.weight;
        totalWeightedScore += normalizedScore;
        totalWeight += config.weight;

        // Update summary counts
        if (headerResult.present) {
          results.summary.headersPresent++;
          
          switch (headerResult.status) {
            case 'pass':
              results.summary.passes++;
              break;
            case 'warn':
              results.summary.warnings++;
              break;
            case 'fail':
              if (config.critical) {
                results.summary.criticalIssues++;
              } else {
                results.summary.warnings++;
              }
              break;
          }
        } else {
          results.summary.headersMissing++;
          if (config.critical) {
            results.summary.criticalIssues++;
          } else {
            results.summary.warnings++;
          }
        }
      }
    }

    // Calculate final score (0-100)
    results.overallScore = totalWeight > 0 
      ? Math.round((totalWeightedScore / totalWeight) * 100)
      : 0;

    // Determine grade
    results.grade = this.calculateGrade(results.overallScore);
  }

  /**
   * Convert numeric score to letter grade
   */
  private calculateGrade(score: number): 'A+' | 'A' | 'B' | 'C' | 'D' | 'F' {
    if (score >= 95) return 'A+';
    if (score >= 85) return 'A';
    if (score >= 70) return 'B';
    if (score >= 50) return 'C';
    if (score >= 30) return 'D';
    return 'F';
  }

  /**
   * Generate comprehensive recommendations based on findings
   */
  private generateRecommendations(results: SecurityHeadersScanResult): void {
    const recommendations: string[] = [];
    const remediationGuide = results.remediationGuide;

    const headerResults = results.headers as any;

    // Critical headers missing
    if (!headerResults['strict-transport-security'].present) {
      recommendations.push('CRITICAL: Add Strict-Transport-Security (HSTS) header');
      remediationGuide.push({
        category: 'Encryption',
        priority: 'critical',
        finding: 'HSTS header missing',
        recommendation: 'Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload',
        reference: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security'
      });
    }

    if (!headerResults['content-security-policy'].present) {
      recommendations.push('CRITICAL: Add Content-Security-Policy (CSP) header');
      remediationGuide.push({
        category: 'Injection Prevention',
        priority: 'critical',
        finding: 'CSP header missing',
        recommendation: 'Start with: Content-Security-Policy: default-src \'self\'',
        reference: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy'
      });
    }

    // High priority items
    if (!headerResults['x-content-type-options'].present) {
      recommendations.push('HIGH: Add X-Content-Type-Options: nosniff');
      remediationGuide.push({
        category: 'MIME Handling',
        priority: 'high',
        finding: 'X-Content-Type-Options missing',
        recommendation: 'Add: X-Content-Type-Options: nosniff',
        reference: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options'
      });
    }

    if (!headerResults['x-frame-options'].present) {
      recommendations.push('HIGH: Add X-Frame-Options header to prevent clickjacking');
      remediationGuide.push({
        category: 'Clickjacking',
        priority: 'high',
        finding: 'X-Frame-Options missing',
        recommendation: 'Add: X-Frame-Options: DENY',
        reference: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options'
      });
    }

    // Medium priority items
    if (!headerResults['referrer-policy'].present) {
      recommendations.push('MEDIUM: Add Referrer-Policy header for privacy');
      remediationGuide.push({
        category: 'Privacy',
        priority: 'medium',
        finding: 'Referrer-Policy missing',
        recommendation: 'Add: Referrer-Policy: strict-origin-when-cross-origin',
        reference: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy'
      });
    }

    if (!headerResults['permissions-policy'].present) {
      recommendations.push('MEDIUM: Add Permissions-Policy to control browser features');
    }

    // Information disclosure
    if (results.informationDisclosure.serverHeader.present) {
      recommendations.push('MEDIUM: Remove or sanitize Server header to hide technology details');
      remediationGuide.push({
        category: 'Information Disclosure',
        priority: 'medium',
        finding: 'Server header reveals technology/version',
        recommendation: 'Configure web server to remove or genericize Server header',
        reference: 'https://cheatsheetseries.owasp.org/cheat_headers/Information_Section.html'
      });
    }

    if (results.informationDisclosure.poweredByHeader.present) {
      recommendations.push('MEDIUM: Remove X-Powered-By header');
    }

    if (results.informationDisclosure.debugHeaders.length > 0) {
      recommendations.push('HIGH: Remove debug headers from production');
      for (const debug of results.informationDisclosure.debugHeaders) {
        remediationGuide.push({
          category: 'Debug Information',
          priority: 'high',
          finding: `${debug.name} header exposes debug info`,
          recommendation: `Remove ${debug.name} header in production configuration`
        });
      }
    }

    // CSP-specific recommendations
    if (results.cspDetails?.dangerousDirectives?.length > 0) {
      recommendations.push('HIGH: Fix dangerous CSP directives:');
      results.cspDetails.dangerousDirectives.forEach((d: string) => {
        recommendations.push(`  - Remove ${d}`);
      });
    }

    // General recommendations
    if (results.overallScore < 70) {
      recommendations.push('GENERAL: Overall security posture needs improvement');
      recommendations.push('Consider implementing a security headers middleware/library');
    }

    if (results.overallScore >= 90) {
      recommendations.push('GOOD: Your security headers configuration is strong!');
      recommendations.push('Continue monitoring and updating as standards evolve');
    }

    results.recommendations = recommendations;
  }

  // ==========================================================================
  // Utility Methods
  // ==========================================================================

  /**
   * Get maximum severity between two severities
   */
  private getMaxSeverity(
    current: string, 
    newSeverity: string
  ): 'critical' | 'high' | 'medium' | 'low' {
    const levels = ['low', 'medium', 'high', 'critical'];
    const currentIndex = levels.indexOf(current);
    const newIndex = levels.indexOf(newSeverity);
    return (newIndex > currentIndex ? levels[newIndex] : levels[currentIndex]) as any;
  }
}

// ============================================================================
// API Server Setup
// ============================================================================

/**
 * Initialize and start the Security Headers Scanner API server
 */
const scanner = new HeadersScanner();

const server = serve({
  port: 3047,
  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    
    // CORS headers
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Content-Type': 'application/json'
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
            service: 'headers-scanner',
            version: '1.0.0',
            status: 'healthy',
            uptime: process.uptime(),
            timestamp: new Date().toISOString()
          }
        }, { headers: corsHeaders });
      }

      // Get supported headers list
      if (url.pathname === '/api/headers' && req.method === 'GET') {
        return Response.json({
          success: true,
          data: {
            headers: Object.keys(HEADER_WEIGHTS).map(name => ({
              name,
              ...HEADER_WEIGHTS[name]
            })),
            totalHeaders: Object.keys(HEADER_WEIGHTS).length
          }
        }, { headers: corsHeaders });
      }

      // Run security headers scan
      if (url.pathname === '/api/scan' && req.method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const { target, options } = body;

        if (!target) {
          return Response.json({
            success: false,
            error: 'Target URL is required'
          }, { status: 400, headers: corsHeaders });
        }

        // Validate URL format
        try {
          new URL(target.startsWith('http') ? target : `https://${target}`);
        } catch {
          return Response.json({
            success: false,
            error: 'Invalid target URL format'
          }, { status: 400, headers: corsHeaders });
        }

        console.log(`[${new Date().toISOString()}] Starting headers scan for: ${target}`);
        
        const results = await scanner.scan(target, options);
        
        console.log(`[${new Date().toISOString()}] Headers scan completed for: ${target} (Score: ${results.overallScore}/${results.grade})`);
        
        return Response.json({
          success: true,
          data: results
        }, { headers: corsHeaders });
      }

      // Quick scan (summary only)
      if (url.pathname === '/api/quick-scan' && req.method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const { target } = body;

        if (!target) {
          return Response.json({
            success: false,
            error: 'Target URL is required'
          }, { status: 400, headers: corsHeaders });
        }

        const results = await scanner.scan(target);
        
        // Return only summary information
        return Response.json({
          success: true,
          data: {
            target: results.target,
            timestamp: results.timestamp,
            overallScore: results.overallScore,
            grade: results.grade,
            summary: results.summary,
            recommendations: results.recommendations.slice(0, 5), // Top 5 recommendations
            headersPresent: Object.entries(results.headers)
              .filter(([_, v]) => (v as HeaderAnalysisResult).present)
              .map(([k, v]) => ({
                name: k,
                value: (v as HeaderAnalysisResult).value,
                status: (v as HeaderAnalysisResult).status,
                score: (v as HeaderAnalysisResult).score
              })),
            headersMissing: Object.entries(results.headers)
              .filter(([_, v]) => !(v as HeaderAnalysisResult).present)
              .map(([k]) => k)
          }
        }, { headers: corsHeaders });
      }

      // Batch scan multiple targets
      if (url.pathname === '/api/batch-scan' && req.method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const { targets } = body;

        if (!Array.isArray(targets) || targets.length === 0) {
          return Response.json({
            success: false,
            error: 'Targets array is required'
          }, { status: 400, headers: corsHeaders });
        }

        if (targets.length > 10) {
          return Response.json({
            success: false,
            error: 'Maximum 10 targets per batch scan'
          }, { status: 400, headers: corsHeaders });
        }

        console.log(`[${new Date().toISOString()}] Starting batch scan for ${targets.length} targets`);

        const batchResults = await Promise.all(
          targets.map(async (target: string) => {
            try {
              const result = await scanner.scan(target);
              return {
                target,
                success: true,
                score: result.overallScore,
                grade: result.grade,
                summary: result.summary
              };
            } catch (error: any) {
              return {
                target,
                success: false,
                error: error.message
              };
            }
          })
        );

        console.log(`[${new Date().toISOString()}] Batch scan completed`);

        return Response.json({
          success: true,
          data: {
            scanned: batchResults.length,
            results: batchResults,
            averageScore: Math.round(
              batchResults
                .filter(r => r.success)
                .reduce((sum, r) => sum + (r as any).score, 0) /
              (batchResults.filter(r => r.success).length || 1)
            )
          }
        }, { headers: corsHeaders });
      }

      // Get CSP analysis specifically
      if (url.pathname === '/api/analyze/csp' && req.method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const { target } = body;

        if (!target) {
          return Response.json({
            success: false,
            error: 'Target URL is required'
          }, { status: 400, headers: corsHeaders });
        }

        const results = await scanner.scan(target);
        
        return Response.json({
          success: true,
          data: {
            csp: results.headers['content-security-policy'],
            details: results.cspDetails
          }
        }, { headers: corsHeaders });
      }

      // Compare two targets
      if (url.pathname === '/api/compare' && req.method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const { target1, target2 } = body;

        if (!target1 || !target2) {
          return Response.json({
            success: false,
            error: 'Two target URLs are required (target1, target2)'
          }, { status: 400, headers: corsHeaders });
        }

        const [results1, results2] = await Promise.all([
          scanner.scan(target1),
          scanner.scan(target2)
        ]);

        // Generate comparison
        const comparison = {
          target1: { url: target1, score: results1.overallScore, grade: results1.grade },
          target2: { url: target2, score: results2.overallScore, grade: results2.grade },
          differences: [] as string[],
          sharedIssues: [] as string[]
        };

        // Find differences
        const headers1 = results1.headers as any;
        const headers2 = results2.headers as any;

        for (const [headerName, config] of Object.entries(HEADER_WEIGHTS)) {
          const h1 = headers1[headerName] as HeaderAnalysisResult;
          const h2 = headers2[headerName] as HeaderAnalysisResult;
          
          if (h1.present !== h2.present) {
            comparison.differences.push(
              `${headerName}: ${h1.present ? 'PRESENT' : 'MISSING'} vs ${h2.present ? 'PRESENT' : 'MISSING'}`
            );
          } else if (h1.score !== h2.score) {
            comparison.differences.push(
              `${headerName}: score ${h1.score} vs ${h2.score}`
            );
          }

          if (h1.status === 'fail' && h2.status === 'fail') {
            comparison.sharedIssues.push(headerName);
          }
        }

        return Response.json({
          success: true,
          data: comparison
        }, { headers: corsHeaders });
      }

      // 404 for unknown routes
      return Response.json({
        success: false,
        error: 'Endpoint not found',
        availableEndpoints: [
          'GET /health',
          'GET /api/headers',
          'POST /api/scan - Full security headers scan',
          'POST /api/quick-scan - Summary-only scan',
          'POST /api/batch-scan - Scan up to 10 targets',
          'POST /api/analyze/csp - CSP detailed analysis',
          'POST /api/compare - Compare two targets'
        ]
      }, { status: 404, headers: corsHeaders });

    } catch (error: any) {
      console.error('Server error:', error);
      return Response.json({
        success: false,
        error: error.message || 'Internal server error'
      }, { status: 500, headers: corsHeaders });
    }
  }
});

console.log('[Headers Scanner] Service started on port 3047');
console.log('[Headers Scanner] Endpoints:');
console.log('  GET  /health             - Health check');
console.log('  GET  /api/headers         - List analyzed headers');
console.log('  POST /api/scan            - Full security headers scan');
console.log('  POST /api/quick-scan      - Summary-only quick scan');
console.log('  POST /api/batch-scan      - Batch scan (up to 10 targets)');
console.log('  POST /api/analyze/csp     - Detailed CSP analysis');
console.log('  POST /api/compare         - Compare two targets');
