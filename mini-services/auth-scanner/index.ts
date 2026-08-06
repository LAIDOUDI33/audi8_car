/**
 * Authentication & Session Security Scanner
 * Enterprise Security Audit Platform - Security Tool
 * 
 * This module provides comprehensive authentication and session security testing capabilities including:
 * - Default credential testing (100+ credential pairs)
 * - Username enumeration detection
 * - Account lockout policy detection
 * - Password complexity analysis
 * - MFA implementation check
 * - Session cookie security analysis
 * - JWT configuration analysis
 * - Password reset flaw detection
 * - Remember-me functionality security
 * - Logout/cleanup verification
 * 
 * @module auth-scanner
 * @version 1.0.0
 * @port 3048
 */

import { serve } from "bun";

// ============================================================================
// Types & Interfaces
// ============================================================================

/**
 * Represents a default credential pair for testing
 */
interface CredentialPair {
  username: string;
  password: string;
  description?: string;
  category?: string;
}

/**
 * Result of a default credential test
 */
interface CredentialTestResult {
  credential: CredentialPair;
  tested: boolean;
  success: boolean;
  responseCode?: number;
  responseTime?: number;
  error?: string;
  evidence?: string;
}

/**
 * Session cookie analysis result
 */
interface CookieAnalysisResult {
  name: string;
  value?: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite: 'Strict' | 'Lax' | 'None' | 'Not Set';
  domain?: string;
  path?: string;
  maxAge?: number | null;
  expires?: Date | null;
  issues: string[];
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
}

/**
 * JWT configuration analysis result
 */
interface JwtAnalysisResult {
  algorithm: string;
  hasNoneAlgorithm: boolean;
  expiryTime: number | null;
  issuer?: string;
  audience?: string;
  secretStrength: 'strong' | 'weak' | 'unknown';
  issues: string[];
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
}

/**
 * Username enumeration detection result
 */
interface UsernameEnumerationResult {
  detected: boolean;
  method: 'timing' | 'error_message' | 'response_code' | 'content_length' | null;
  confidence: number;
  details: string[];
  evidence?: Record<string, unknown>;
}

/**
 * Account lockout policy detection result
 */
interface LockoutPolicyResult {
  detected: boolean;
  lockoutThreshold?: number;
  lockoutDuration?: number;
  permanentLockout?: boolean;
  evidence: string[];
}

/**
 * Password reset analysis result
 */
interface PasswordResetResult {
  tokenPredictionRisk: 'high' | 'medium' | 'low' | 'unknown';
  hostHeaderInjection: boolean;
  emailEnumeration: boolean;
  issues: string[];
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
}

/**
 * Complete authentication scan results
 */
interface AuthScanResults {
  timestamp: string;
  target: string;
  scanDuration: number;
  summary: {
    totalIssues: number;
    criticalIssues: number;
    highIssues: number;
    mediumIssues: number;
    lowIssues: number;
    infoIssues: number;
    securityScore: number;
  };
  defaultCredentials: {
    tested: number;
    vulnerable: CredentialTestResult[];
    results: CredentialTestResult[];
  };
  usernameEnumeration: UsernameEnumerationResult;
  accountLockout: LockoutPolicyResult;
  mfaStatus: {
    implemented: boolean;
    method?: string;
    enforced: boolean;
    issues: string[];
  };
  sessionCookies: CookieAnalysisResult[];
  jwtConfig: JwtAnalysisResult | null;
  passwordReset: PasswordResetResult;
  rememberMe: {
    present: boolean;
    secure: boolean;
    issues: string[];
  };
  logoutVerification: {
    sessionInvalidated: boolean;
    cookiesCleared: boolean;
    redirectLocation?: string;
    issues: string[];
  };
  recommendations: string[];
}

// ============================================================================
// Default Credentials Database (100+ pairs)
// ============================================================================

/**
 * Comprehensive list of default credentials organized by category
 * Covers common services, devices, and applications
 */
const DEFAULT_CREDENTIALS: CredentialPair[] = [
  // === Most Common / Top Tier ===
  { username: 'admin', password: 'admin', category: 'common', description: 'Most common default' },
  { username: 'admin', password: 'password', category: 'common', description: 'Simple password' },
  { username: 'admin', password: '123456', category: 'common', description: 'Numeric password' },
  { username: 'admin', password: 'admin123', category: 'common', description: 'Admin with numbers' },
  { username: 'admin', password: 'letmein', category: 'common', description: 'Phrase password' },
  { username: 'admin', password: 'welcome', category: 'common', description: 'Welcome password' },
  { username: 'admin', password: 'welcome1', category: 'common', description: 'Welcome variant' },
  { username: 'root', password: 'root', category: 'common', description: 'Root default' },
  { username: 'root', password: 'toor', category: 'common', description: 'Root reversed' },
  { username: 'root', password: 'password', category: 'common', description: 'Root simple' },
  
  // === Administrator Variants ===
  { username: 'administrator', password: 'administrator', category: 'admin', description: 'Full admin name' },
  { username: 'administrator', password: 'password', category: 'admin', description: 'Admin simple pass' },
  { username: 'administrator', password: 'admin', category: 'admin', description: 'Admin short pass' },
  { username: 'administrator', password: '123456', category: 'admin', description: 'Admin numeric' },
  { username: 'admin', password: '', category: 'admin', description: 'Empty password' },
  { username: 'Administrator', password: 'Admin', category: 'admin', description: 'Case variant' },
  
  // === Test/Guest Accounts ===
  { username: 'test', password: 'test', category: 'test', description: 'Test account' },
  { username: 'test', password: 'test123', category: 'test', description: 'Test numeric' },
  { username: 'test', password: 'password', category: 'test', description: 'Test common' },
  { username: 'guest', password: 'guest', category: 'guest', description: 'Guest account' },
  { username: 'guest', password: 'password', category: 'guest', description: 'Guest common' },
  { username: 'user', password: 'user', category: 'guest', description: 'User account' },
  { username: 'user', password: 'password', category: 'guest', description: 'User common' },
  { username: 'demo', password: 'demo', category: 'test', description: 'Demo account' },
  { username: 'demo', password: 'password', category: 'test', description: 'Demo common' },
  
  // === WordPress Defaults ===
  { username: 'admin', password: 'wp_admin', category: 'wordpress', description: 'WordPress admin' },
  { username: 'admin', password: 'wordpress', category: 'wordpress', description: 'WordPress named' },
  { username: 'wpadmin', password: 'wpadmin', category: 'wordpress', description: 'WP admin user' },
  { username: 'wordpress', password: 'wordpress', category: 'wordpress', description: 'WordPress full' },
  { username: 'admin', password: 'Passw0rd!', category: 'wordpress', description: 'Complex WP pass' },
  { username: 'editor', password: 'editor', category: 'wordpress', description: 'WP editor role' },
  
  // === Joomla Defaults ===
  { username: 'admin', password: 'joomla', category: 'joomla', description: 'Joomla admin' },
  { username: 'admin', password: 'secret', category: 'joomla', description: 'Joomla secret' },
  { username: 'administrator', password: 'joomla', category: 'joomla', description: 'Joomla full admin' },
  
  // === Drupal Defaults ===
  { username: 'admin', password: 'drupal', category: 'drupal', description: 'Drupal admin' },
  { username: 'admin', password: 'drupal123', category: 'drupal', description: 'Drupal numeric' },
  { username: 'root', password: 'drupal', category: 'drupal', description: 'Drupal root' },
  
  // === Tomcat / Java Application Servers ===
  { username: 'admin', password: 'tomcat', category: 'tomcat', description: 'Tomcat admin' },
  { username: 'tomcat', password: 'tomcat', category: 'tomcat', description: 'Tomcat user' },
  { username: 'admin', password: 's3cr3t', category: 'tomcat', description: 'Tomcat secret' },
  { username: 'admin', password: 'admin', category: 'tomcat', description: 'Tomcat default' },
  { username: 'manager', password: 'manager', category: 'tomcat', description: 'Tomcat manager' },
  { username: 'role1', password: 'role1', category: 'tomcat', description: 'Tomcat role1' },
  { username: 'both', password: 'tomcat', category: 'tomcat', description: 'Tomcat both' },
  { username: 'jmxadmin', password: 'jmxadmin', category: 'tomcat', description: 'JMX admin' },
  { username: 'jmx', password: 'jmx', category: 'tomcat', description: 'JMX user' },
  
  // === Router / Network Device Defaults ===
  { username: 'admin', password: 'admin', category: 'router', description: 'Generic router' },
  { username: 'admin', password: 'password', category: 'router', description: 'Router common' },
  { username: 'admin', password: '1234', category: 'router', description: 'Router PIN' },
  { username: 'admin', password: '12345', category: 'router', description: 'Router 5-digit' },
  { username: 'admin', password: '123456789', category: 'router', description: 'Router long' },
  { username: 'admin', password: 'pass', category: 'router', description: 'Router short' },
  { username: 'admin', password: 'admin1234', category: 'router', description: 'Router admin num' },
  { username: 'root', password: 'admin', category: 'router', description: 'Router root admin' },
  { username: 'support', password: 'support', category: 'router', description: 'Support account' },
  { username: 'supervisor', password: 'supervisor', category: 'router', description: 'Supervisor acct' },
  { username: 'superuser', password: 'superuser', category: 'router', description: 'Superuser' },
  { username: 'sysadmin', password: 'sysadmin', category: 'router', description: 'Sysadmin' },
  
  // Cisco Specific
  { username: 'cisco', password: 'cisco', category: 'cisco', description: 'Cisco default' },
  { username: 'cisco', password: 'Cisco', category: 'cisco', description: 'Cisco case' },
  { username: 'cisco', password: 'cisco123', category: 'cisco', description: 'Cisco numeric' },
  { username: 'admin', password: 'cisco', category: 'cisco', description: 'Cisco admin' },
  { username: 'enable', password: '', category: 'cisco', description: 'Cisco enable' },
  
  // HP/Aruba/Procurve
  { username: 'admin', password: 'hp', category: 'network', description: 'HP default' },
  { username: 'admin', password: 'hpinvent', category: 'network', description: 'HP invent' },
  { username: 'admin', password: 'admin123', category: 'network', description: 'HP admin' },
  
  // Ubiquiti
  { username: 'ubnt', password: 'ubnt', category: 'ubiquiti', description: 'Ubiquiti default' },
  
  // Mikrotik
  { username: 'admin', password: '', category: 'mikrotik', description: 'MikroTik empty' },
  
  // === Database Defaults ===
  { username: 'root', password: '', category: 'database', description: 'MySQL empty root' },
  { username: 'root', password: 'mysql', category: 'database', description: 'MySQL root' },
  { username: 'root', password: 'rootpass', category: 'database', description: 'MySQL rootpass' },
  { username: 'root', password: 'password123', category: 'database', description: 'MySQL complex' },
  { username: 'postgres', password: 'postgres', category: 'database', description: 'PostgreSQL' },
  { username: 'postgres', password: 'password', category: 'database', description: 'PostgreSQL common' },
  { username: 'postgres', password: 'postgres123', category: 'database', description: 'PostgreSQL numeric' },
  { username: 'sa', password: '', category: 'database', description: 'SQL Server SA empty' },
  { username: 'sa', password: 'sa', category: 'database', description: 'SQL Server SA' },
  { username: 'sa', password: 'password', category: 'database', description: 'SQL Server common' },
  { username: 'admin', password: 'admin', category: 'database', description: 'MongoDB' },
  { username: 'admin', password: 'mongo', category: 'database', description: 'MongoDB alt' },
  { username: 'redis', password: 'redis', category: 'database', description: 'Redis' },
  { username: 'oracle', password: 'oracle', category: 'database', description: 'Oracle' },
  { username: 'system', password: 'manager', category: 'database', description: 'Oracle system' },
  { username: 'sys', password: 'change_on_install', category: 'database', description: 'Oracle sys' },
  { username: 'dba', password: 'sql', category: 'database', description: 'Oracle DBA' },
  
  // === FTP / SSH Defaults ===
  { username: 'ftp', password: 'ftp', category: 'ftp', description: 'FTP default' },
  { username: 'anonymous', password: '', category: 'ftp', description: 'Anonymous FTP' },
  { username: 'anonymous', password: 'anonymous', category: 'ftp', description: 'Anonymous email' },
  { username: 'admin', password: 'ftp', category: 'ftp', description: 'FTP admin' },
  { username: 'ssh', password: 'ssh', category: 'ssh', description: 'SSH default' },
  
  // === Email Server Defaults ===
  { username: 'admin', password: 'mail', category: 'email', description: 'Mail admin' },
  { username: 'postmaster', password: 'postmaster', category: 'email', description: 'Postmaster' },
  { username: 'webmaster', password: 'webmaster', category: 'email', description: 'Webmaster' },
  { username: 'admin', password: 'exim', category: 'email', description: 'Exim admin' },
  { username: 'admin', password: 'sendmail', category: 'email', description: 'Sendmail admin' },
  
  // === CCTV / IoT Defaults ===
  { username: 'admin', password: 'admin', category: 'iot', description: 'IoT generic' },
  { username: 'admin', password: '9999', category: 'iot', description: 'CCTV numeric' },
  { username: 'admin', password: '8888', category: 'iot', description: 'CCTV lucky' },
  { username: 'service', password: 'service', category: 'iot', description: 'Service account' },
  { username: 'view', password: 'view', category: 'iot', description: 'View only' },
  { username: 'operator', password: 'operator', category: 'iot', description: 'Operator' },
  
  // === Common Service Accounts ===
  { username: 'backup', password: 'backup', category: 'service', description: 'Backup service' },
  { username: 'monitor', password: 'monitor', category: 'service', description: 'Monitor service' },
  { username: 'deploy', password: 'deploy', category: 'service', description: 'Deploy service' },
  { username: 'api', password: 'api', category: 'service', description: 'API service' },
  { username: 'service', password: 'service', category: 'service', description: 'Generic service' },
  { username: 'nagios', password: 'nagios', category: 'service', description: 'Nagios monitoring' },
  { username: 'zabbix', password: 'zabbix', category: 'service', description: 'Zabbix monitoring' },
  { username: 'grafana', password: 'admin', category: 'service', description: 'Grafana default' },
  { username: 'admin', password: 'prometheus', category: 'service', description: 'Prometheus admin' },
  
  // === Additional Common Credentials ===
  { username: 'admin', password: 'changeme', category: 'common', description: 'Change me prompt' },
  { username: 'admin', password: 'default', category: 'common', description: 'Default literal' },
  { username: 'admin', password: 'passw0rd', category: 'common', description: 'Leet speak' },
  { username: 'admin', password: 'P@ssw0rd', category: 'common', description: 'Complex leet' },
  { username: 'admin', password: 'p@ssword', category: 'common', description: 'Partial leet' },
  { username: 'admin', password: 'qwerty', category: 'common', description: 'Keyboard pattern' },
  { username: 'admin', password: 'abc123', category: 'common', description: 'Sequential' },
  { username: 'admin', password: '111111', category: 'common', description: 'Repeated' },
  { username: 'admin', password: 'master', category: 'common', description: 'Master password' },
  { username: 'admin', password: 'login', category: 'common', description: 'Login password' },
  { username: 'admin', password: 'access', category: 'common', description: 'Access password' },
  { username: 'admin', password: 'private', category: 'common', description: 'Private password' },
];

// ============================================================================
// HTTP Client Utility
// ============================================================================

/**
 * Custom HTTP client for making requests to target systems
 * Handles cookies, headers, redirects, and timing
 */
class AuthHttpClient {
  private timeout: number;
  private maxRedirects: number;
  private cookieJar: Map<string, string>;

  constructor(timeout: number = 10000, maxRedirects: number = 5) {
    this.timeout = timeout;
    this.maxRedirects = maxRedirects;
    this.cookieJar = new Map();
  }

  /**
   * Parse Set-Cookie header value into structured object
   */
  parseSetCookie(setCookieHeader: string): CookieAnalysisResult | null {
    if (!setCookieHeader) return null;

    try {
      const parts = setCookieHeader.split(';').map(p => p.trim());
      const [nameValue, ...attributes] = parts;
      const [name, ...valueParts] = nameValue.split('=');
      
      const cookie: CookieAnalysisResult = {
        name: name?.trim() || '',
        value: valueParts.join('='),
        secure: false,
        httpOnly: false,
        sameSite: 'Not Set',
        issues: [],
        severity: 'info'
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
        } else if (lowerAttr.startsWith('max-age=')) {
          const maxAge = parseInt(attr.split('=')[1] || '0', 10);
          cookie.maxAge = isNaN(maxAge) ? undefined : maxAge;
        } else if (lowerAttr.startsWith('expires=')) {
          const expiresStr = attr.split('=')[1];
          if (expiresStr) {
            const expiresDate = new Date(expiresStr);
            cookie.expires = isNaN(expiresDate.getTime()) ? undefined : expiresDate;
          }
        }
      }

      // Analyze for security issues
      this.analyzeCookieSecurity(cookie);
      
      return cookie;
    } catch (error) {
      return null;
    }
  }

  /**
   * Analyze cookie for security issues
   */
  private analyzeCookieSecurity(cookie: CookieAnalysisResult): void {
    // Check Secure flag
    if (!cookie.secure && !cookie.name.toLowerCase().includes('session')) {
      cookie.issues.push('Missing Secure flag - cookie transmitted over unencrypted connections');
      cookie.severity = this.getHigherSeverity(cookie.severity, 'medium');
    }

    // Check HttpOnly flag
    if (!cookie.httpOnly) {
      cookie.issues.push('Missing HttpOnly flag - cookie accessible via JavaScript (XSS risk)');
      cookie.severity = this.getHigherSeverity(cookie.severity, 'high');
    }

    // Check SameSite attribute
    if (cookie.sameSite === 'Not Set') {
      cookie.issues.push('Missing SameSite attribute - vulnerable to CSRF attacks');
      cookie.severity = this.getHigherSeverity(cookie.severity, 'medium');
    } else if (cookie.sameSite === 'None' && !cookie.secure) {
      cookie.issues.push('SameSite=None without Secure flag - browser will reject this cookie');
      cookie.severity = this.getHigherSeverity(cookie.severity, 'high');
    }

    // Check for session-related cookies without proper security
    const sessionPatterns = ['session', 'sessid', 'phpsessid', 'jsessionid', 'aspsessionid', 'token'];
    const isSessionCookie = sessionPatterns.some(p => cookie.name.toLowerCase().includes(p));
    
    if (isSessionCookie) {
      if (!cookie.secure) {
        cookie.issues.push('Session cookie missing Secure flag - session hijacking risk over HTTP');
        cookie.severity = this.getHigherSeverity(cookie.severity, 'critical');
      }
      if (!cookie.httpOnly) {
        cookie.issues.push('Session cookie missing HttpOnly flag - session theft via XSS');
        cookie.severity = this.getHigherSeverity(cookie.severity, 'critical');
      }
      if (cookie.sameSite === 'Not Set') {
        cookie.issues.push('Session cookie missing SameSite - CSRF vulnerability');
        cookie.severity = this.getHigherSeverity(cookie.severity, 'high');
      }
    }

    // Check domain scope
    if (cookie.domain && cookie.domain.startsWith('.')) {
      cookie.issues.push(`Wildcard domain (${cookie.domain}) - cookie shared across subdomains`);
      cookie.severity = this.getHigherSeverity(cookie.severity, 'medium');
    }
  }

  /**
   * Get higher severity between two severity levels
   */
  private getHigherSeverity(current: string, newSeverity: string): 'critical' | 'high' | 'medium' | 'low' | 'info' {
    const levels = ['info', 'low', 'medium', 'high', 'critical'];
    const currentIndex = levels.indexOf(current);
    const newIndex = levels.indexOf(newSeverity);
    return (newIndex > currentIndex ? levels[newIndex] : levels[currentIndex]) as any;
  }

  /**
   * Make an HTTP request with timing information
   */
  async makeRequest(
    url: string,
    options: {
      method?: string;
      headers?: Record<string, string>;
      body?: string;
      followRedirects?: boolean;
      validateCert?: boolean;
    } = {}
  ): Promise<{
    status: number;
    statusText: string;
    headers: Record<string, string>;
    body: string;
    responseTime: number;
    cookies: CookieAnalysisResult[];
    redirectUrl?: string;
  }> {
    const startTime = Date.now();
    
    try {
      const response = await fetch(url, {
        method: options.method || 'GET',
        headers: options.headers || {},
        body: options.body,
        redirect: options.followRedirects !== false ? 'follow' : 'manual',
        signal: AbortSignal.timeout(this.timeout),
      });

      const responseTime = Date.now() - startTime;
      const headers: Record<string, string> = {};
      response.headers.forEach((value, key) => {
        headers[key.toLowerCase()] = value;
      });

      // Parse cookies from response
      const cookies: CookieAnalysisResult[] = [];
      const setCookies = response.headers.getSetCookie?.() || [];
      for (const setCookie of setCookies) {
        const parsed = this.parseSetCookie(setCookie);
        if (parsed) {
          cookies.push(parsed);
        }
      }

      // Also handle raw set-cookie header fallback
      if (cookies.length === 0 && headers['set-cookie']) {
        const rawCookies = Array.isArray(headers['set-cookie']) 
          ? headers['set-cookie'] 
          : [headers['set-cookie']];
        for (const raw of rawCookies) {
          const parsed = this.parseSetCookie(raw as string);
          if (parsed) {
            cookies.push(parsed);
          }
        }
      }

      const body = await response.text();

      return {
        status: response.status,
        statusText: response.statusText,
        headers,
        body,
        responseTime,
        cookies,
        redirectUrl: headers['location']
      };
    } catch (error: any) {
      const responseTime = Date.now() - startTime;
      throw {
        error: error.message || 'Request failed',
        responseTime,
        status: 0,
        statusText: 'Error',
        headers: {},
        body: '',
        cookies: []
      };
    }
  }
}

// ============================================================================
// Authentication Scanner Engine
// ============================================================================

/**
 * Main authentication and session security scanner class
 * Provides comprehensive security testing for authentication mechanisms
 */
class AuthScanner {
  private httpClient: AuthHttpClient;
  private results: Partial<AuthScanResults> = {};
  private scanStartTime: number = 0;

  constructor() {
    this.httpClient = new AuthHttpClient(15000, 5);
  }

  /**
   * Run complete authentication security scan on target URL
   * 
   * @param targetUrl - The target application's login or base URL
   * @param options - Optional configuration for the scan
   * @returns Complete authentication security scan results
   */
  async scan(targetUrl: string, options: {
    testDefaultCredentials?: boolean;
    testUsernameEnum?: boolean;
    testLockout?: boolean;
    testMFA?: boolean;
    testCookies?: boolean;
    testJWT?: boolean;
    testPasswordReset?: boolean;
    testRememberMe?: boolean;
    testLogout?: boolean;
    customCredentials?: CredentialPair[];
    concurrency?: number;
  } = {}): Promise<AuthScanResults> {
    
    this.scanStartTime = Date.now();
    
    // Normalize target URL
    const normalizedUrl = targetUrl.replace(/\/$/, '');
    
    // Initialize results structure
    this.results = {
      timestamp: new Date().toISOString(),
      target: normalizedUrl,
      summary: {
        totalIssues: 0,
        criticalIssues: 0,
        highIssues: 0,
        mediumIssues: 0,
        lowIssues: 0,
        infoIssues: 0,
        securityScore: 100
      },
      recommendations: []
    };

    try {
      // Run all enabled checks in parallel where possible
      const checks: Promise<void>[] = [];

      if (options.testDefaultCredentials !== false) {
        checks.push(this.runDefaultCredentialTest(normalizedUrl, options));
      }

      if (options.testUsernameEnum !== false) {
        checks.push(this.detectUsernameEnumeration(normalizedUrl));
      }

      if (options.testLockout !== false) {
        checks.push(this.detectLockoutPolicy(normalizedUrl));
      }

      if (options.testMFA !== false) {
        checks.push(this.checkMFASupport(normalizedUrl));
      }

      if (options.testCookies !== false) {
        checks.push(this.analyzeSessionCookies(normalizedUrl));
      }

      if (options.testJWT !== false) {
        checks.push(this.analyzeJWTConfiguration(normalizedUrl));
      }

      if (options.testPasswordReset !== false) {
        checks.push(this.analyzePasswordReset(normalizedUrl));
      }

      if (options.testRememberMe !== false) {
        checks.push(this.analyzeRememberMe(normalizedUrl));
      }

      if (options.testLogout !== false) {
        checks.push(this.verifyLogout(normalizedUrl));
      }

      await Promise.all(checks);

      // Calculate final scores and generate recommendations
      this.calculateScores();
      this.generateRecommendations();

      this.results.scanDuration = Date.now() - this.scanStartTime;

    } catch (error: any) {
      console.error('Scan error:', error.message);
      this.results.summary!.securityScore = Math.min(
        this.results.summary!.securityScore || 100, 
        50
      );
    }

    return this.results as AuthScanResults;
  }

  /**
   * Test default credentials against target
   * Tests top 100+ default credential pairs
   */
  private async runDefaultCredentialTest(
    targetUrl: string, 
    options: any
  ): Promise<void> {
    const credentials = options.customCredentials?.length 
      ? [...DEFAULT_CREDENTIALS, ...options.customCredentials]
      : DEFAULT_CREDENTIALS;

    const results: CredentialTestResult[] = [];
    const vulnerable: CredentialTestResult[] = [];
    const concurrency = options.concurrency || 5;

    // Process credentials in batches
    for (let i = 0; i < credentials.length; i += concurrency) {
      const batch = credentials.slice(i, i + concurrency);
      const batchPromises = batch.map(async (cred) => {
        return await this.testSingleCredential(targetUrl, cred);
      });
      
      const batchResults = await Promise.all(batchPromises);
      results.push(...batchResults);

      // Check for successful authentications
      for (const result of batchResults) {
        if (result.success) {
          vulnerable.push(result);
        }
      }
    }

    this.results.defaultCredentials = {
      tested: results.length,
      vulnerable,
      results
    };

    // Update issue counts based on findings
    if (vulnerable.length > 0) {
      this.results.summary!.totalIssues += vulnerable.length;
      this.results.summary!.criticalIssues += vulnerable.length;
      this.results.summary!.securityScore = Math.max(
        0, 
        (this.results.summary!.securityScore || 100) - (vulnerable.length * 20)
      );
    }
  }

  /**
   * Test a single credential pair against the target
   */
  private async testSingleCredential(
    targetUrl: string, 
    credential: CredentialPair
  ): Promise<CredentialTestResult> {
    const result: CredentialTestResult = {
      credential,
      tested: true,
      success: false
    };

    try {
      // Try common login endpoints
      const loginEndpoints = [
        `${targetUrl}/login`,
        `${targetUrl}/signin`,
        `${targetUrl}/auth/login`,
        `${targetUrl}/api/auth/login`,
        `${targetUrl}/wp-login.php`,
        `${targetUrl}/admin/login`,
        `${targetUrl}/administrator`,
        `${targetUrl}/j_spring_security_check`,
        `${targetUrl}/user/login`,
        `${targetUrl}/accounts/login`
      ];

      let foundEndpoint = false;
      
      for (const endpoint of loginEndpoints) {
        try {
          // Try POST request first (form-based auth)
          const postResponse = await this.httpClient.makeRequest(endpoint, {
            method: 'POST',
            headers: {
              'Content-Type': 'application/x-www-form-urlencoded',
              'Accept': 'application/json, text/html, */*'
            },
            body: `username=${encodeURIComponent(credential.username)}&password=${encodeURIComponent(credential.password)}&login=Login`
          });

          result.responseCode = postResponse.status;
          result.responseTime = postResponse.responseTime;

          // Check for successful authentication indicators
          const isSuccess = this.isAuthenticationSuccessful(postResponse, endpoint);
          
          if (isSuccess) {
            result.success = true;
            result.evidence = `Successful auth at ${endpoint} (status: ${postResponse.status})`;
            foundEndpoint = true;
            break;
          }

          // If we get a valid response (not 404), consider this endpoint exists
          if (postResponse.status !== 404 && postResponse.status !== 405) {
            foundEndpoint = true;
            
            // For non-200 responses, it's likely invalid creds but valid endpoint
            break;
          }
        } catch (endpointError) {
          // Continue to next endpoint
          continue;
        }
      }

      if (!foundEndpoint) {
        result.error = 'No valid login endpoint found';
      }

    } catch (error: any) {
      result.error = error.message || 'Unknown error during credential test';
    }

    return result;
  }

  /**
   * Determine if authentication was successful based on response
   */
  private isAuthenticationSuccessful(response: any, endpoint: string): boolean {
    // Success indicators:
    // 1. Redirect after POST (common in form-based auth)
    if (response.redirectUrl && response.status >= 300 && response.status < 400) {
      // Check redirect doesn't go back to login
      const loginPatterns = ['/login', '/signin', '/auth', '/error'];
      const isLoginRedirect = loginPatterns.some(p => 
        response.redirectUrl.toLowerCase().includes(p)
      );
      if (!isLoginRedirect) {
        return true;
      }
    }

    // 2. Status 200 with no error messages in body
    if (response.status === 200) {
      const errorPatterns = [
        'invalid', 'incorrect', 'wrong', 'failed', 'error', 'denied',
        'not found', 'unauthorized', 'forbidden', 'invalid credentials'
      ];
      const bodyLower = response.body?.toLowerCase() || '';
      const hasError = errorPatterns.some(p => bodyLower.includes(p));
      
      // If body contains user dashboard indicators
      const successPatterns = [
        'dashboard', 'welcome', 'logout', 'profile', 'settings',
        'my account', 'sign out'
      ];
      const hasSuccessIndicator = successPatterns.some(p => bodyLower.includes(p));
      
      if (hasSuccessIndicator || (!hasError && response.body?.length > 100)) {
        return true;
      }
    }

    // 3. JSON response with success flag
    try {
      if (response.headers['content-type']?.includes('json')) {
        const jsonBody = JSON.parse(response.body || '{}');
        if (jsonBody.success === true || jsonBody.authenticated === true || jsonBody.token) {
          return true;
        }
      }
    } catch {
      // Not JSON, continue
    }

    return false;
  }

  /**
   * Detect username enumeration vulnerabilities
   * Uses timing analysis, error message comparison, and response differences
   */
  private async detectUsernameEnumeration(targetUrl: string): Promise<void> {
    const result: UsernameEnumerationResult = {
      detected: false,
      method: null,
      confidence: 0,
      details: []
    };

    try {
      const loginUrl = await this.findLoginEndpoint(targetUrl);
      if (!loginUrl) {
        result.details.push('Could not find login endpoint for testing');
        this.results.usernameEnumeration = result;
        return;
      }

      // Test usernames that likely don't exist vs potentially existent ones
      const testUsernames = [
        { username: `nonexistent_${Date.now()}@example.com`, exists: false },
        { username: 'admin', exists: true },  // Very common
        { username: 'administrator', exists: true },
        { username: 'root', exists: true },
        { username: `fake_user_${Math.random().toString(36).substring(7)}`, exists: false }
      ];

      const responses: Array<{
        username: string;
        expectedExists: boolean;
        status: number;
        body: string;
        responseTime: number;
        headers: Record<string, string>;
      }> = [];

      // Make requests for each test username
      for (const testUser of testUsernames) {
        try {
          const response = await this.httpClient.makeRequest(loginUrl, {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: `username=${encodeURIComponent(testUser.username)}&password=WrongPassword123!&login=Login`
          });

          responses.push({
            username: testUser.username,
            expectedExists: testUser.exists,
            status: response.status,
            body: response.body.substring(0, 2000),
            responseTime: response.responseTime,
            headers: response.headers
          });
        } catch (err) {
          // Skip failed requests
        }
      }

      // Analyze responses for enumeration patterns
      
      // 1. Error message analysis
      const existentResponses = responses.filter(r => r.expectedExists);
      const nonexistentResponses = responses.filter(r => !r.expectedExists);

      if (existentResponses.length > 0 && nonexistentResponses.length > 0) {
        const existentBodies = existentResponses.map(r => r.body.toLowerCase());
        const nonexistentBodies = nonexistentResponses.map(r => r.body.toLowerCase());

        // Look for different error messages
        const existentErrors = this.extractErrorMessages(existentBodies);
        const nonexistentErrors = this.extractErrorMessages(nonexistentBodies);

        if (existentErrors.length > 0 && nonexistentErrors.length > 0) {
          const uniqueExistent = [...new Set(existentErrors)];
          const uniqueNonexistent = [...new Set(nonexistentErrors)];

          // If different error messages for existing vs non-existing users
          if (uniqueExistent.some(e => !uniqueNonexistent.includes(e))) {
            result.detected = true;
            result.method = 'error_message';
            result.confidence = 85;
            result.details.push('Different error messages for existing vs non-existing usernames');
            result.details.push(`Existing users see: ${uniqueExistent.join(', ')}`);
            result.details.push(`Non-existing users see: ${uniqueNonexistent.join(', ')}`);
            result.evidence = {
              existentMessages: uniqueExistent,
              nonexistentMessages: uniqueNonexistent
            };
          }
        }

        // 2. Response code analysis
        const existentCodes = [...new Set(existentResponses.map(r => r.status))];
        const nonexistentCodes = [...new Set(nonexistentResponses.map(r => r.status))];

        if (existentCodes.some(c => !nonexistentCodes.includes(c))) {
          result.detected = true;
          if (result.method === null) result.method = 'response_code';
          result.confidence = Math.max(result.confidence, 70);
          result.details.push('Different HTTP status codes for existing vs non-existing usernames');
        }

        // 3. Content length analysis
        const existentLengths = existentResponses.map(r => r.body.length);
        const nonexistentLengths = nonexistentResponses.map(r => r.body.length);
        
        const avgExistentLength = existentLengths.reduce((a, b) => a + b, 0) / existentLengths.length;
        const avgNonexistentLength = nonexistentLengths.reduce((a, b) => a + b, 0) / nonexistentLengths.length;

        if (Math.abs(avgExistentLength - avgNonexistentLength) > 50) {
          result.detected = true;
          if (result.method === null) result.method = 'content_length';
          result.confidence = Math.max(result.confidence, 60);
          result.details.push('Different response content lengths suggest username enumeration possible');
        }

        // 4. Timing analysis (more subtle)
        const existentTimings = existentResponses.map(r => r.responseTime);
        const nonexistentTimings = nonexistentResponses.map(r => r.responseTime);

        const avgExistentTiming = existentTimings.reduce((a, b) => a + b, 0) / existentTimings.length;
        const avgNonexistentTiming = nonexistentTimings.reduce((a, b) => a + b, 0) / nonexistentTimings.length;

        // Significant timing difference (>100ms) could indicate enumeration
        if (Math.abs(avgExistentTiming - avgNonexistentTiming) > 100) {
          result.detected = true;
          if (result.method === null) result.method = 'timing';
          result.confidence = Math.max(result.confidence, 50);
          result.details.push('Timing differences detected between existing and non-existing usernames');
          result.details.push(`Average timing for existing: ${avgExistentTiming.toFixed(0)}ms`);
          result.details.push(`Average timing for non-existing: ${avgNonexistentTiming.toFixed(0)}ms`);
        }
      }

    } catch (error: any) {
      result.details.push(`Enumeration detection error: ${error.message}`);
    }

    this.results.usernameEnumeration = result;

    // Update score if enumeration detected
    if (result.detected) {
      this.results.summary!.totalIssues++;
      this.results.summary!.highIssues++;
      this.results.summary!.securityScore = Math.max(0, (this.results.summary!.securityScore || 100) - 15);
    }
  }

  /**
   * Extract error messages from response bodies
   */
  private extractErrorMessages(bodies: string[]): string[] {
    const messages: string[] = [];
    const errorPatterns = [
      /(?:username|user|account)\s+(?:does not exist|not found|invalid|incorrect)/gi,
      /(?:password|pass)\s+(?:incorrect|invalid|wrong)/gi,
      /(?:invalid|incorrect)\s+(?:credentials|login|authentication)/gi,
      /(?:no\s+)?(?:user|account)\s+(?:found|exists)/gi,
      /(?:user|account)\s+(?:disabled|locked|banned)/gi
    ];

    for (const body of bodies) {
      for (const pattern of errorPatterns) {
        const matches = body.match(pattern);
        if (matches) {
          messages.push(...matches);
        }
      }
    }

    return messages;
  }

  /**
   * Detect account lockout policy by attempting multiple failed logins
   */
  private async detectLockoutPolicy(targetUrl: string): Promise<void> {
    const result: LockoutPolicyResult = {
      detected: false,
      evidence: []
    };

    try {
      const loginUrl = await this.findLoginEndpoint(targetUrl);
      if (!loginUrl) {
        result.evidence.push('Could not find login endpoint for lockout testing');
        this.results.accountLockout = result;
        return;
      }

      const testUsername = `lockout_test_${Date.now()}`;
      const attempts = 10;
      const responses: number[] = [];

      // Make multiple failed login attempts
      for (let i = 0; i < attempts; i++) {
        try {
          const response = await this.httpClient.makeRequest(loginUrl, {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: `username=${encodeURIComponent(testUsername)}&password=WrongPassword${i}!&login=Login`
          });
          responses.push(response.status);

          // Check for lockout indication
          const bodyLower = response.body?.toLowerCase() || '';
          if (
            bodyLower.includes('lock') ||
            bodyLower.includes('temporary') ||
            bodyLower.includes('try again later') ||
            bodyLower.includes('too many') ||
            bodyLower.includes('blocked') ||
            bodyLower.includes('disabled')
          ) {
            result.detected = true;
            result.lockoutThreshold = i + 1;
            result.evidence.push(`Account locked after ${i + 1} failed attempts`);
            
            // Try to determine lockout duration
            const durationMatch = response.body?.match(/(\d+)\s*(minute|hour|second)/i);
            if (durationMatch) {
              const value = parseInt(durationMatch[1]);
              const unit = durationMatch[2].toLowerCase();
              if (unit === 'minute') result.lockoutDuration = value * 60;
              else if (unit === 'hour') result.lockoutDuration = value * 3600;
              else result.lockoutDuration = value;
            }
            break;
          }

          // Small delay between attempts
          await new Promise(resolve => setTimeout(resolve, 500));
        } catch (err) {
          // Continue trying
        }
      }

      // If no lockout detected after many attempts
      if (!result.detected) {
        result.evidence.push(`No lockout detected after ${attempts} failed attempts`);
        result.evidence.push('Account may be vulnerable to brute force attacks');
      }

    } catch (error: any) {
      result.evidence.push(`Lockout detection error: ${error.message}`);
    }

    this.results.accountLockout = result;

    // Update score if no lockout policy
    if (!result.detected) {
      this.results.summary!.totalIssues++;
      this.results.summary!.highIssues++;
      this.results.summary!.securityScore = Math.max(0, (this.results.summary!.securityScore || 100) - 15);
    }
  }

  /**
   * Check for MFA (Multi-Factor Authentication) support
   */
  private async checkMFASupport(targetUrl: string): Promise<void> {
    const mfaStatus = {
      implemented: false,
      method: undefined as string | undefined,
      enforced: false,
      issues: [] as string[]
    };

    try {
      // Check various MFA-related endpoints and indicators
      const mfaIndicators = [
        { url: `${targetUrl}/mfa`, label: 'MFA setup page' },
        { url: `${targetUrl}/2fa`, label: '2FA setup page' },
        { url: `${targetUrl}/auth/mfa`, label: 'Auth MFA page' },
        { url: `${targetUrl}/auth/2fa`, label: 'Auth 2FA page' },
        { url: `${targetUrl}/settings/security`, label: 'Security settings' },
        { url: `${targetUrl}/account/security`, label: 'Account security' },
        { url: `${targetUrl}/verify`, label: 'Verification page' }
      ];

      for (const indicator of mfaIndicators) {
        try {
          const response = await this.httpClient.makeRequest(indicator.url);
          
          if (response.status !== 404 && response.status !== 405) {
            const bodyLower = response.body?.toLowerCase() || '';
            
            // Look for MFA-related content
            const mfaKeywords = [
              'two-factor', '2fa', 'mfa', 'multi-factor', 'totp',
              'authenticator', 'verification code', 'sms code',
              'google authenticator', 'authy', 'duo security',
              'yubikey', 'hardware token', 'fido', 'webauthn'
            ];

            const foundKeywords = mfaKeywords.filter(kw => bodyLower.includes(kw));
            
            if (foundKeywords.length > 0) {
              mfaStatus.implemented = true;
              
              // Determine MFA method
              if (bodyLower.includes('totp') || bodyLower.includes('authenticator')) {
                mfaStatus.method = 'TOTP (Time-based OTP)';
              } else if (bodyLower.includes('sms') || bodyLower.includes('phone')) {
                mfaStatus.method = 'SMS-based';
              } else if (bodyLower.includes('email')) {
                mfaStatus.method = 'Email-based';
              } else if (bodyLower.includes('yubikey') || bodyLower.includes('fido') || bodyLower.includes('webauthn')) {
                mfaStatus.method = 'Hardware Token / WebAuthn';
              } else {
                mfaStatus.method = 'Multiple methods available';
              }

              // Check if MFA is enforced (required vs optional)
              if (bodyLower.includes('required') || bodyLower.includes('mandatory') || bodyLower.includes('enforced')) {
                mfaStatus.enforced = true;
              }
              
              break;
            }
          }
        } catch (err) {
          // Continue checking other endpoints
        }
      }

      // Check login page for MFA prompts
      const loginUrl = await this.findLoginEndpoint(targetUrl);
      if (loginUrl) {
        try {
          const loginResponse = await this.httpClient.makeRequest(loginUrl);
          const loginBody = loginResponse.body?.toLowerCase() || '';
          
          if (loginBody.includes('2fa') || loginBody.includes('mfa') || loginBody.includes('verification')) {
            if (!mfaStatus.implemented) {
              mfaStatus.implemented = true;
              mfaStatus.method = 'Detected at login flow';
            }
          }
        } catch (err) {
          // Ignore errors
        }
      }

      // Generate issues if MFA not implemented
      if (!mfaStatus.implemented) {
        mfaStatus.issues.push('Multi-factor authentication (MFA) is not implemented');
        mfaStatus.issues.push('Accounts are protected only by single factor (password)');
        mfaStatus.issues.push('Implement MFA to protect against credential theft and phishing');
        
        this.results.summary!.totalIssues++;
        this.results.summary!.highIssues++;
        this.results.summary!.securityScore = Math.max(0, (this.results.summary!.securityScore || 100) - 20);
      } else if (!mfaStatus.enforced) {
        mfaStatus.issues.push('MFA is available but not enforced for all users');
        mfaStatus.issues.push('Consider enforcing MFA for enhanced security');
        
        this.results.summary!.totalIssues++;
        this.results.summary!.mediumIssues++;
        this.results.summary!.securityScore = Math.max(0, (this.results.summary!.securityScore || 100) - 5);
      }

    } catch (error: any) {
      mfaStatus.issues.push(`MFA detection error: ${error.message}`);
    }

    this.results.mfaStatus = mfaStatus;
  }

  /**
   * Analyze session cookies for security attributes
   */
  private async analyzeSessionCookies(targetUrl: string): Promise<void> {
    const cookies: CookieAnalysisResult[] = [];

    try {
      // Request the main page to get initial cookies
      const mainResponse = await this.httpClient.makeRequest(targetUrl);
      cookies.push(...mainResponse.cookies);

      // Try login page
      const loginUrl = await this.findLoginEndpoint(targetUrl);
      if (loginUrl) {
        const loginResponse = await this.httpClient.makeRequest(loginUrl);
        cookies.push(...loginResponse.cookies);
      }

      // Try other common pages that might set cookies
      const additionalPages = [
        `${targetUrl}/dashboard`,
        `${targetUrl}/profile`,
        `${targetUrl}/api/session`,
        `${targetUrl}/health`
      ];

      for (const page of additionalPages) {
        try {
          const response = await this.httpClient.makeRequest(page);
          cookies.push(...response.cookies);
        } catch (err) {
          // Skip unavailable pages
        }
      }

      // Remove duplicate cookies by name
      const uniqueCookies = cookies.filter((cookie, index, self) =>
        index === self.findIndex(c => c.name === cookie.name)
      );

      this.results.sessionCookies = uniqueCookies;

      // Count issues from cookies
      for (const cookie of uniqueCookies) {
        switch (cookie.severity) {
          case 'critical':
            this.results.summary!.criticalIssues++;
            this.results.summary!.totalIssues++;
            this.results.summary!.securityScore = Math.max(0, (this.results.summary!.securityScore || 100) - 10);
            break;
          case 'high':
            this.results.summary!.highIssues++;
            this.results.summary!.totalIssues++;
            this.results.summary!.securityScore = Math.max(0, (this.results.summary!.securityScore || 100) - 7);
            break;
          case 'medium':
            this.results.summary!.mediumIssues++;
            this.results.summary!.totalIssues++;
            this.results.summary!.securityScore = Math.max(0, (this.results.summary!.securityScore || 100) - 4);
            break;
          case 'low':
            this.results.summary!.lowIssues++;
            this.results.summary!.totalIssues++;
            break;
        }
      }

    } catch (error: any) {
      console.error('Cookie analysis error:', error.message);
      this.results.sessionCookies = cookies;
    }
  }

  /**
   * Analyze JWT (JSON Web Token) configuration if tokens are found
   */
  private async analyzeJWTConfiguration(targetUrl: string): Promise<void> {
    const result: JwtAnalysisResult = {
      algorithm: 'none',
      hasNoneAlgorithm: false,
      expiryTime: null,
      secretStrength: 'unknown',
      issues: [],
      severity: 'info'
    };

    try {
      // Look for JWT tokens in responses
      const jwtPattern = /eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g;
      
      // Check multiple endpoints for JWT tokens
      const endpointsToCheck = [
        targetUrl,
        `${targetUrl}/api/auth/token`,
        `${targetUrl}/api/user`,
        `${targetUrl}/auth/callback`
      ];

      let foundToken: string | null = null;

      for (const endpoint of endpointsToCheck) {
        try {
          const response = await this.httpClient.makeRequest(endpoint);
          const matches = response.body?.match(jwtPattern);
          
          if (matches && matches.length > 0) {
            foundToken = matches[0];
            break;
          }

          // Also check Authorization header requirements
          const wwwAuth = response.headers['www-authenticate'] || '';
          if (wwwAuth.toLowerCase().includes('bearer')) {
            // Bearer token auth likely uses JWT
            result.issues.push('Bearer token authentication detected - verify JWT implementation');
            result.severity = 'info';
          }
        } catch (err) {
          // Skip
        }
      }

      if (foundToken) {
        try {
          // Decode JWT payload (without verification)
          const parts = foundToken.split('.');
          if (parts.length === 3) {
            // Decode header
            const header = JSON.parse(atob(parts[0]));
            result.algorithm = header.alg || 'unknown';

            // Decode payload
            const payload = JSON.parse(atob(parts[1]));

            // Check for expiry
            if (payload.exp) {
              const expTime = payload.exp * 1000;
              const now = Date.now();
              result.expiryTime = expTime - now;
              
              if (result.expiryTime <= 0) {
                result.issues.push('JWT token has expired');
                result.severity = 'medium';
              } else if (result.expiryTime < 3600000) { // Less than 1 hour
                result.issues.push('JWT token expires in less than 1 hour - may be too short');
                result.severity = 'low';
              } else if (result.expiryTime > 30 * 24 * 3600000) { // More than 30 days
                result.issues.push('JWT token expiry time exceeds 30 days - may be too long');
                result.severity = 'medium';
              }
            } else {
              result.issues.push('JWT token has no expiration (exp claim)');
              result.severity = 'critical';
            }

            // Check for audience
            if (payload.aud) {
              result.audience = Array.isArray(payload.aud) ? payload.aud.join(', ') : payload.aud;
            } else {
              result.issues.push('JWT token missing audience (aud) claim');
              result.severity = this.getHigherJwtSeverity(result.severity, 'medium');
            }

            // Check for issuer
            if (payload.iss) {
              result.issuer = payload.iss;
            } else {
              result.issues.push('JWT token missing issuer (iss) claim');
              result.severity = this.getHigherJwtSeverity(result.severity, 'low');
            }

            // Check for dangerous algorithms
            if (result.algorithm === 'none' || result.algorithm === 'NONE') {
              result.hasNoneAlgorithm = true;
              result.issues.push('JWT accepts "none" algorithm - critical vulnerability!');
              result.severity = 'critical';
            } else if (result.algorithm === 'HS256' || result.algorithm === 'HS384' || result.algorithm === 'HS512') {
              result.secretStrength = 'unknown'; // Cannot determine remotely
              result.issues.push('HMAC-based algorithm used - ensure strong secret key');
              result.severity = this.getHigherJwtSeverity(result.severity, 'info');
            } else if (result.algorithm.startsWith('RS') || result.algorithm.startsWith('ES')) {
              result.secretStrength = 'strong';
              result.issues.push('Asymmetric algorithm used - good practice');
              result.severity = 'info';
            }

            // Check for sensitive data in payload
            const sensitiveFields = ['password', 'secret', 'apikey', 'token', 'credit'];
            for (const field of sensitiveFields) {
              if (field in payload) {
                result.issues.push(`Sensitive field "${field}" found in JWT payload`);
                result.severity = this.getHigherJwtSeverity(result.severity, 'high');
              }
            }
          }
        } catch (decodeError) {
          result.issues.push('Failed to decode JWT token');
          result.severity = 'medium';
        }
      } else {
        // No JWT found - this is informational
        result.issues.push('No JWT tokens detected in responses');
        result.severity = 'info';
      }

    } catch (error: any) {
      result.issues.push(`JWT analysis error: ${error.message}`);
    }

    this.results.jwtConfig = result;

    // Update score based on JWT issues
    if (result.severity === 'critical') {
      this.results.summary!.criticalIssues++;
      this.results.summary!.totalIssues++;
      this.results.summary!.securityScore = Math.max(0, (this.results.summary!.securityScore || 100) - 25);
    } else if (result.severity === 'high') {
      this.results.summary!.highIssues++;
      this.results.summary!.totalIssues++;
      this.results.summary!.securityScore = Math.max(0, (this.results.summary!.securityScore || 100) - 10);
    }
  }

  /**
   * Get higher severity for JWT analysis
   */
  private getHigherJwtSeverity(current: string, newSeverity: string): 'critical' | 'high' | 'medium' | 'low' | 'info' {
    const levels = ['info', 'low', 'medium', 'high', 'critical'];
    const currentIndex = levels.indexOf(current);
    const newIndex = levels.indexOf(newSeverity);
    return (newIndex > currentIndex ? levels[newIndex] : levels[currentIndex]) as any;
  }

  /**
   * Analyze password reset functionality for security flaws
   */
  private async analyzePasswordReset(targetUrl: string): Promise<void> {
    const result: PasswordResetResult = {
      tokenPredictionRisk: 'unknown',
      hostHeaderInjection: false,
      emailEnumeration: false,
      issues: [],
      severity: 'info'
    };

    try {
      // Find password reset endpoint
      const resetEndpoints = [
        `${targetUrl}/forgot-password`,
        `${targetUrl}/reset-password`,
        `${targetUrl}/password/reset`,
        `${targetUrl}/auth/forgot`,
        `${targetUrl}/auth/reset`,
        `${targetUrl}/recover`,
        `${targetUrl}/account/recover`
      ];

      let resetUrl: string | null = null;

      for (const endpoint of resetEndpoints) {
        try {
          const response = await this.httpClient.makeRequest(endpoint);
          if (response.status !== 404 && response.status !== 405) {
            resetUrl = endpoint;
            break;
          }
        } catch (err) {
          // Skip
        }
      }

      if (!resetUrl) {
        result.issues.push('No password reset endpoint found');
        result.severity = 'info';
        this.results.passwordReset = result;
        return;
      }

      // Test for email enumeration through reset functionality
      const testEmails = [
        `nonexistent_${Date.now()}@example.com`,
        'admin@example.com',
        'test@example.com'
      ];

      const resetResponses: Array<{ email: string; status: number; body: string }> = [];

      for (const email of testEmails) {
        try {
          const response = await this.httpClient.makeRequest(resetUrl!, {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: `email=${encodeURIComponent(email)}&submit=Submit`
          });
          resetResponses.push({ email, status: response.status, body: response.body?.substring(0, 500) || '' });
        } catch (err) {
          // Skip
        }
      }

      // Analyze responses for email enumeration
      if (resetResponses.length >= 2) {
        const bodies = resetResponses.map(r => r.body.toLowerCase());
        const statuses = [...new Set(resetResponses.map(r => r.status))];
        
        // Different messages for different emails
        const messages = bodies.map(b => {
          const match = b.match(/[a-z][^<>]{10,100}/gi);
          return match ? match[0] : '';
        }).filter(m => m);

        const uniqueMessages = [...new Set(messages)];
        
        if (uniqueMessages.length > 1) {
          result.emailEnumeration = true;
          result.issues.push('Email enumeration possible through password reset');
          result.issues.push('Different responses for different email addresses');
          result.severity = 'high';
        }

        // Different status codes
        if (statuses.length > 1) {
          result.emailEnumeration = true;
          result.issues.push('Different HTTP status codes indicate email existence');
          result.severity = this.getHigherResetSeverity(result.severity, 'high');
        }
      }

      // Test for Host header injection
      try {
        const injectedResponse = await this.httpClient.makeRequest(resetUrl!, {
          method: 'POST',
          headers: { 
            'Content-Type': 'application/x-www-form-urlencoded',
            'Host': 'attacker.com'
          },
          body: `email=victim@example.com&submit=Submit`
        });

        const bodyLower = injectedResponse.body?.toLowerCase() || '';
        if (bodyLower.includes('attacker.com') || bodyLower.includes('link sent') || bodyLower.includes('email sent')) {
          result.hostHeaderInjection = true;
          result.issues.push('Possible Host header injection in password reset');
          result.issues.push('Password reset links may be poisoned');
          result.severity = this.getHigherResetSeverity(result.severity, 'critical');
        }
      } catch (err) {
        // Skip
      }

      // Check for token prediction risks (based on response analysis)
      const resetPageResponse = await this.httpClient.makeRequest(resetUrl!);
      const resetBody = resetPageResponse.body?.toLowerCase() || '';

      if (resetBody.includes('token') || resetBody.includes('code')) {
        // Look for hints about token format
        if (resetBody.includes('numeric') || resetBody.includes('digits')) {
          result.tokenPredictionRisk = 'high';
          result.issues.push('Reset token appears to be numeric - may be predictable');
          result.severity = this.getHigherResetSeverity(result.severity, 'high');
        } else if (resetBody.includes('6 digit') || resetBody.includes('4 digit')) {
          result.tokenPredictionRisk = 'high';
          result.issues.push('Short numeric code used for reset - brute forceable');
          result.severity = this.getHigherResetSeverity(result.severity, 'high');
        } else {
          result.tokenPredictionRisk = 'low';
          result.issues.push('Reset token format appears secure');
        }
      }

      // General recommendations
      if (result.issues.length === 0) {
        result.issues.push('Password reset implementation appears secure');
        result.severity = 'info';
      }

    } catch (error: any) {
      result.issues.push(`Password reset analysis error: ${error.message}`);
    }

    this.results.passwordReset = result;

    // Update score
    if (result.severity === 'critical') {
      this.results.summary!.criticalIssues++;
      this.results.summary!.totalIssues++;
      this.results.summary!.securityScore = Math.max(0, (this.results.summary!.securityScore || 100) - 20);
    } else if (result.severity === 'high') {
      this.results.summary!.highIssues++;
      this.results.summary!.totalIssues++;
      this.results.summary!.securityScore = Math.max(0, (this.results.summary!.securityScore || 100) - 12);
    }
  }

  /**
   * Get higher severity for password reset analysis
   */
  private getHigherResetSeverity(current: string, newSeverity: string): 'critical' | 'high' | 'medium' | 'low' | 'info' {
    const levels = ['info', 'low', 'medium', 'high', 'critical'];
    const currentIndex = levels.indexOf(current);
    const newIndex = levels.indexOf(newSeverity);
    return (newIndex > currentIndex ? levels[newIndex] : levels[currentIndex]) as any;
  }

  /**
   * Analyze remember-me functionality for security
   */
  private async analyzeRememberMe(targetUrl: string): Promise<void> {
    const rememberMe = {
      present: false,
      secure: false,
      issues: [] as string[]
    };

    try {
      const loginUrl = await this.findLoginEndpoint(targetUrl);
      if (!loginUrl) {
        rememberMe.issues.push('Could not find login endpoint to test remember-me');
        this.results.rememberMe = rememberMe;
        return;
      }

      // Get login page and look for remember-me checkbox
      const loginPageResponse = await this.httpClient.makeRequest(loginUrl);
      const loginBody = loginPageResponse.body?.toLowerCase() || '';

      if (
        loginBody.includes('remember') ||
        loginBody.includes('remember-me') ||
        loginBody.includes('remember_me') ||
        loginBody.includes('keep me') ||
        loginBody.includes('stay signed') ||
        loginBody.includes('keep logged')
      ) {
        rememberMe.present = true;

        // Try submitting with remember-me enabled
        try {
          const rememberMeResponse = await this.httpClient.makeRequest(loginUrl, {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: 'username=test&password=test&remember-me=on&remember=1&login=Login'
          });

          // Check if persistent cookie was set
          const rememberCookie = rememberMeResponse.cookies.find(c =>
            c.name.toLowerCase().includes('remember') ||
            c.name.toLowerCase().includes('persistent') ||
            c.name.toLowerCase().includes('auto_login')
          );

          if (rememberCookie) {
            if (rememberCookie.secure && rememberCookie.httpOnly) {
              rememberMe.secure = true;
              rememberMe.issues.push('Remember-me cookie has Secure and HttpOnly flags');
            } else {
              rememberMe.secure = false;
              if (!rememberCookie.secure) {
                rememberMe.issues.push('Remember-me cookie missing Secure flag');
              }
              if (!rememberCookie.httpOnly) {
                rememberMe.issues.push('Remember-me cookie missing HttpOnly flag');
              }
            }

            // Check cookie lifetime
            if (rememberCookie.maxAge && rememberCookie.maxAge > 30 * 24 * 60 * 60) {
              rememberMe.issues.push('Remember-me cookie lifetime exceeds 30 days');
            }
          } else {
            rememberMe.issues.push('Remember-me feature present but no persistent cookie detected');
          }
        } catch (err) {
          rememberMe.issues.push('Could not test remember-me submission');
        }
      } else {
        rememberMe.issues.push('No remember-me functionality detected');
      }

    } catch (error: any) {
      rememberMe.issues.push(`Remember-me analysis error: ${error.message}`);
    }

    this.results.rememberMe = rememberMe;

    // Update score if insecure remember-me
    if (rememberMe.present && !rememberMe.secure) {
      this.results.summary!.mediumIssues++;
      this.results.summary!.totalIssues++;
      this.results.summary!.securityScore = Math.max(0, (this.results.summary!.securityScore || 100) - 5);
    }
  }

  /**
   * Verify logout functionality properly invalidates sessions
   */
  private async verifyLogout(targetUrl: string): Promise<void> {
    const logoutVerification = {
      sessionInvalidated: false,
      cookiesCleared: false,
      redirectLocation: undefined as string | undefined,
      issues: [] as string[]
    };

    try {
      // Find logout endpoint
      const logoutEndpoints = [
        `${targetUrl}/logout`,
        `${targetUrl}/signout`,
        `${targetUrl}/auth/logout`,
        `${targetUrl}/auth/signout`,
        `${targetUrl}/api/auth/logout`,
        `${targetUrl}/user/logout`,
        `${targetUrl}/account/logout`
      ];

      let logoutUrl: string | null = null;

      for (const endpoint of logoutEndpoints) {
        try {
          const response = await this.httpClient.makeRequest(endpoint);
          if (response.status !== 404 && response.status !== 405) {
            logoutUrl = endpoint;
            break;
          }
        } catch (err) {
          // Skip
        }
      }

      if (!logoutUrl) {
        // Try to find logout link in main page
        const mainResponse = await this.httpClient.makeRequest(targetUrl);
        const logoutLinkMatch = mainResponse.body?.match(/href=["']([^"']*(?:logout|signout)[^"']*)["']/i);
        if (logoutLinkMatch) {
          const relativePath = logoutLinkMatch[1];
          logoutUrl = relativePath.startsWith('http') ? relativePath : `${targetUrl}${relativePath.startsWith('/') ? '' : '/'}${relativePath}`;
        }
      }

      if (!logoutUrl) {
        logoutVerification.issues.push('No logout endpoint found');
        this.results.logoutVerification = logoutVerification;
        return;
      }

      // Perform logout
      const logoutResponse = await this.httpClient.makeRequest(logoutUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' }
      });

      // Check for session clearing cookies
      const clearedCookies = logoutResponse.cookies.filter(c => 
        c.maxAge === 0 || 
        c.maxAge === -1 ||
        (c.expires && c.expires.getTime() < Date.now())
      );

      if (clearedCookies.length > 0) {
        logoutVerification.cookiesCleared = true;
      }

      // Check for redirect after logout
      if (logoutResponse.redirectUrl || (logoutResponse.status >= 300 && logoutResponse.status < 400)) {
        logoutVerification.redirectLocation = logoutResponse.redirectUrl || logoutResponse.headers['location'];
        logoutVerification.sessionInvalidated = true;
      }

      // Verify session is actually invalidated by checking authenticated endpoint
      if (logoutResponse.status !== 404) {
        try {
          const afterLogoutCheck = await this.httpClient.makeRequest(`${targetUrl}/dashboard` || `${targetUrl}/account` || targetUrl);
          if (afterLogoutCheck.status === 401 || afterLogoutCheck.status === 403 || afterLogoutCheck.status === 302) {
            logoutVerification.sessionInvalidated = true;
          }
        } catch (err) {
          // Assume invalidated if can't access
          logoutVerification.sessionInvalidated = true;
        }
      }

      // Generate issues
      if (!logoutVerification.sessionInvalidated) {
        logoutVerification.issues.push('Session may not be properly invalidated on logout');
        this.results.summary!.highIssues++;
        this.results.summary!.totalIssues++;
        this.results.summary!.securityScore = Math.max(0, (this.results.summary!.securityScore || 100) - 10);
      }

      if (!logoutVerification.cookiesCleared) {
        logoutVerification.issues.push('Session cookies not cleared on logout');
        this.results.summary!.mediumIssues++;
        this.results.summary!.totalIssues++;
        this.results.summary!.securityScore = Math.max(0, (this.results.summary!.securityScore || 100) - 5);
      }

      if (logoutVerification.issues.length === 0) {
        logoutVerification.issues.push('Logout functionality appears to work correctly');
      }

    } catch (error: any) {
      logoutVerification.issues.push(`Logout verification error: ${error.message}`);
    }

    this.results.logoutVerification = logoutVerification;
  }

  /**
   * Find the login endpoint for a target
   */
  private async findLoginEndpoint(targetUrl: string): Promise<string | null> {
    const loginEndpoints = [
      `${targetUrl}/login`,
      `${targetUrl}/signin`,
      `${targetUrl}/auth/login`,
      `${targetUrl}/auth/signin`,
      `${targetUrl}/user/login`,
      `${targetUrl}/account/login`,
      `${targetUrl}/sessions/new`,
      `${targetUrl}/wp-login.php`,
      `${targetUrl}/admin`,
      `${targetUrl}/administrator`,
      `${targetUrl}/panel`,
      `${targetUrl}/console`
    ];

    for (const endpoint of loginEndpoints) {
      try {
        const response = await this.httpClient.makeRequest(endpoint);
        if (response.status !== 404 && response.status !== 405) {
          const bodyLower = response.body?.toLowerCase() || '';
          if (
            bodyLower.includes('password') ||
            bodyLower.includes('login') ||
            bodyLower.includes('signin') ||
            bodyLower.includes('sign in') ||
            bodyLower.includes('log in') ||
            bodyLower.includes('authenticate') ||
            bodyLower.includes('credential')
          ) {
            return endpoint;
          }
        }
      } catch (err) {
        // Skip
      }
    }

    return null;
  }

  /**
   * Calculate final security score and update summary
   */
  private calculateScores(): void {
    const summary = this.results.summary!;
    
    // Base score starts at 100, deductions already applied
    // Ensure minimum score of 0
    summary.securityScore = Math.max(0, summary.securityScore);
    
    // Recalculate totals
    summary.totalIssues = summary.criticalIssues + summary.highIssues + 
                          summary.mediumIssues + summary.lowIssues + summary.infoIssues;
  }

  /**
   * Generate remediation recommendations based on findings
   */
  private generateRecommendations(): void {
    const recommendations: string[] = [];

    // Default credentials
    if ((this.results.defaultCredentials?.vulnerable?.length || 0) > 0) {
      recommendations.push('CRITICAL: Change all default credentials immediately');
      recommendations.push('Implement mandatory password change on first login');
      recommendations.push('Use a password manager to generate unique, strong passwords');
    }

    // Username enumeration
    if (this.results.usernameEnumeration?.detected) {
      recommendations.push('HIGH: Implement generic error messages for authentication failures');
      recommendations.push('Use consistent response times for both valid and invalid usernames');
      recommendations.push('Return identical error messages regardless of which field is wrong');
    }

    // Account lockout
    if (!this.results.accountLockout?.detected) {
      recommendations.push('HIGH: Implement account lockout policy after failed attempts');
      recommendations.push('Recommended: Lock account after 5-10 failed attempts');
      recommendations.push('Consider progressive delays instead of hard lockouts');
    }

    // MFA
    if (!this.results.mfaStatus?.implemented) {
      recommendations.push('CRITICAL: Implement multi-factor authentication (MFA)');
      recommendations.push('Consider TOTP, WebAuthn, or hardware security keys');
      recommendations.push('Enforce MFA for all users, especially privileged accounts');
    }

    // Session cookies
    const criticalCookies = this.results.sessionCookies?.filter(c => c.severity === 'critical') || [];
    if (criticalCookies.length > 0) {
      recommendations.push('CRITICAL: Fix session cookie security attributes:');
      criticalCookies.forEach(cookie => {
        recommendations.push(`  - Set Secure, HttpOnly, and SameSite flags on ${cookie.name}`);
      });
    }

    // JWT issues
    if (this.results.jwtConfig?.severity === 'critical') {
      recommendations.push('CRITICAL: Fix JWT configuration issues immediately');
      this.results.jwtConfig?.issues.forEach(issue => {
        recommendations.push(`  - ${issue}`);
      });
    }

    // Password reset
    if (this.results.passwordReset?.severity === 'critical' || this.results.passwordReset?.severity === 'high') {
      recommendations.push('HIGH: Review password reset functionality security');
      recommendations.push('Use cryptographically secure random tokens');
      recommendations.push('Return consistent messages regardless of email existence');
      recommendations.push('Implement rate limiting on reset requests');
    }

    // Remember-me
    if (this.results.rememberMe?.present && !this.results.rememberMe?.secure) {
      recommendations.push('MEDIUM: Secure remember-me functionality');
      recommendations.push('Use encrypted, HttpOnly, Secure cookies for persistence');
      recommendations.push('Limit remember-me session duration');
    }

    // Logout
    if (!this.results.logoutVerification?.sessionInvalidated) {
      recommendations.push('HIGH: Ensure logout completely invalidates sessions');
      recommendations.push('Clear all session data server-side on logout');
      recommendations.push('Expire session cookies properly');
    }

    // Add general recommendations
    recommendations.push('GENERAL: Regularly audit authentication mechanisms');
    recommendations.push('GENERAL: Implement logging and monitoring for auth events');
    recommendations.push('GENERAL: Consider using established auth libraries/frameworks');

    this.results.recommendations = recommendations;
  }
}

// ============================================================================
// API Server Setup
// ============================================================================

/**
 * Initialize and start the Auth Scanner API server
 */
const scanner = new AuthScanner();

const server = serve({
  port: 3048,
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
            service: 'auth-scanner',
            version: '1.0.0',
            status: 'healthy',
            uptime: process.uptime(),
            timestamp: new Date().toISOString()
          }
        }, { headers: corsHeaders });
      }

      // Get available default credentials
      if (url.pathname === '/api/credentials' && req.method === 'GET') {
        return Response.json({
          success: true,
          data: {
            count: DEFAULT_CREDENTIALS.length,
            categories: [...new Set(DEFAULT_CREDENTIALS.map(c => c.category))],
            credentials: DEFAULT_CREDENTIALS.map(c => ({
              username: c.username,
              password: '[REDACTED]',
              description: c.description,
              category: c.category
            }))
          }
        }, { headers: corsHeaders });
      }

      // Run authentication scan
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
          new URL(target);
        } catch {
          return Response.json({
            success: false,
            error: 'Invalid target URL format'
          }, { status: 400, headers: corsHeaders });
        }

        console.log(`[${new Date().toISOString()}] Starting auth scan for: ${target}`);
        
        const results = await scanner.scan(target, options);
        
        console.log(`[${new Date().toISOString()}] Auth scan completed for: ${target}`);
        
        return Response.json({
          success: true,
          data: results
        }, { headers: corsHeaders });
      }

      // Quick credential check (single credential test)
      if (url.pathname === '/api/check-credential' && req.method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const { target, username, password } = body;

        if (!target || !username || password === undefined) {
          return Response.json({
            success: false,
            error: 'Target, username, and password are required'
          }, { status: 400, headers: corsHeaders });
        }

        const result = await scanner.testSingleCredential(target, { username, password });
        
        return Response.json({
          success: true,
          data: result
        }, { headers: corsHeaders });
      }

      // Session cookie analysis only
      if (url.pathname === '/api/analyze-cookies' && req.method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const { target } = body;

        if (!target) {
          return Response.json({
            success: false,
            error: 'Target URL is required'
          }, { status: 400, headers: corsHeaders });
        }

        await scanner.analyzeSessionCookies(target);
        
        return Response.json({
          success: true,
          data: {
            cookies: scanner['results'].sessionCookies,
            timestamp: new Date().toISOString()
          }
        }, { headers: corsHeaders });
      }

      // JWT analysis only
      if (url.pathname === '/api/analyze-jwt' && req.method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const { target, token } = body;

        if (token) {
          // Analyze provided token directly
          // Decode and analyze JWT
          try {
            const parts = token.split('.');
            const result: JwtAnalysisResult = {
              algorithm: 'none',
              hasNoneAlgorithm: false,
              expiryTime: null,
              secretStrength: 'unknown',
              issues: [],
              severity: 'info'
            };

            if (parts.length === 3) {
              const header = JSON.parse(atob(parts[0]));
              const payload = JSON.parse(atob(parts[1]));
              
              result.algorithm = header.alg || 'unknown';
              
              if (result.algorithm === 'none') {
                result.hasNoneAlgorithm = true;
                result.issues.push('JWT accepts "none" algorithm');
                result.severity = 'critical';
              }

              if (payload.exp) {
                result.expiryTime = payload.exp * 1000 - Date.now();
                if (result.expiryTime < 0) {
                  result.issues.push('Token has expired');
                  result.severity = 'medium';
                }
              } else {
                result.issues.push('No expiration set');
                result.severity = 'high';
              }

              result.issuer = payload.iss;
              result.audience = payload.aud;
            }

            return Response.json({
              success: true,
              data: result
            }, { headers: corsHeaders });
          } catch (e) {
            return Response.json({
              success: false,
              error: 'Invalid JWT token format'
            }, { status: 400, headers: corsHeaders });
          }
        }

        if (!target) {
          return Response.json({
            success: false,
            error: 'Target URL or JWT token is required'
          }, { status: 400, headers: corsHeaders });
        }

        await scanner.analyzeJWTConfiguration(target);
        
        return Response.json({
          success: true,
          data: scanner['results'].jwtConfig
        }, { headers: corsHeaders });
      }

      // 404 for unknown routes
      return Response.json({
        success: false,
        error: 'Endpoint not found',
        availableEndpoints: [
          'GET /health',
          'GET /api/credentials',
          'POST /api/scan',
          'POST /api/check-credential',
          'POST /api/analyze-cookies',
          'POST /api/analyze-jwt'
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

console.log('[Auth Scanner] Service started on port 3048');
console.log('[Auth Scanner] Endpoints:');
console.log('  GET  /health             - Health check');
console.log('  GET  /api/credentials     - List default credentials');
console.log('  POST /api/scan            - Full authentication scan');
console.log('  POST /api/check-credential - Single credential test');
console.log('  POST /api/analyze-cookies - Cookie security analysis');
console.log('  POST /api/analyze-jwt     - JWT configuration analysis');
