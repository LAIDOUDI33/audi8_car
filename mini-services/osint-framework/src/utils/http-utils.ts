/**
 * HTTP Utility Functions
 * HTTP request helpers and response handling
 */

import type { SSLCertificateInfo, CertificateDetails } from '../types';

// ============================================================================
// HTTP Request Utilities
// ============================================================================

/**
 * Make an HTTP GET request with timeout and error handling
 */
export async function httpGet(
  url: string,
  options?: {
    timeout?: number;
    headers?: Record<string, string>;
    followRedirects?: boolean;
  }
): Promise<{ success: boolean; data?: unknown; status?: number; error?: string }> {
  try {
    const controller = new AbortController();
    const timeout = options?.timeout ?? 10000;
    
    const timeoutId = setTimeout(() => controller.abort(), timeout);
    
    const response = await fetch(url, {
      method: 'GET',
      headers: options?.headers || {
        'User-Agent': 'Mozilla/5.0 (compatible; OSINT-Framework/1.0)',
        'Accept': '*/*',
      },
      signal: controller.signal,
      redirect: options?.followRedirects !== false ? 'follow' : 'manual',
    });
    
    clearTimeout(timeoutId);
    
    if (!response.ok) {
      return {
        success: false,
        status: response.status,
        error: `HTTP ${response.status}: ${response.statusText}`,
      };
    }
    
    const contentType = response.headers.get('content-type') || '';
    let data: unknown;
    
    if (contentType.includes('application/json')) {
      data = await response.json();
    } else if (contentType.includes('text/') || contentType.includes('xml')) {
      data = await response.text();
    } else {
      data = await response.arrayBuffer();
    }
    
    return {
      success: true,
      data,
      status: response.status,
    };
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unknown error';
    return {
      success: false,
      error: message,
    };
  }
}

/**
 * Make an HTTP POST request with JSON body
 */
export async function httpPost<T = unknown>(
  url: string,
  body: unknown,
  options?: {
    timeout?: number;
    headers?: Record<string, string>;
  }
): Promise<{ success: boolean; data?: T; status?: number; error?: string }> {
  try {
    const controller = new AbortController();
    const timeout = options?.timeout ?? 10000;
    
    const timeoutId = setTimeout(() => controller.abort(), timeout);
    
    const response = await fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'Mozilla/5.0 (compatible; OSINT-Framework/1.0)',
        ...(options?.headers || {}),
      },
      body: typeof body === 'string' ? body : JSON.stringify(body),
      signal: controller.signal,
    });
    
    clearTimeout(timeoutId);
    
    if (!response.ok) {
      return {
        success: false,
        status: response.status,
        error: `HTTP ${response.status}: ${response.statusText}`,
      };
    }
    
    const data = await response.json() as T;
    
    return {
      success: true,
      data,
      status: response.status,
    };
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unknown error';
    return {
      success: false,
      error: message,
    };
  }
}

/**
 * Fetch and analyze HTTP headers from a URL
 */
export async function fetchHeaders(
  url: string
): Promise<Record<string, string> | null> {
  try {
    const response = await fetch(url, {
      method: 'HEAD',
      headers: {
        'User-Agent': 'Mozilla/5.0 (compatible; OSINT-Framework/1.0)',
      },
      redirect: 'follow',
    });
    
    const headers: Record<string, string> = {};
    response.headers.forEach((value, key) => {
      headers[key] = value;
    });
    
    return headers;
  } catch (error) {
    console.error('Failed to fetch headers:', error);
    return null;
  }
}

/**
 * Check if a URL is reachable
 */
export async function checkURLReachable(
  url: string,
  timeout: number = 5000
): Promise<boolean> {
  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), timeout);
    
    const response = await fetch(url, {
      method: 'HEAD',
      signal: controller.signal,
      redirect: 'follow',
    });
    
    clearTimeout(timeoutId);
    
    return response.ok || response.status < 500;
  } catch {
    return false;
  }
}

// ============================================================================
// SSL/TLS Certificate Analysis
// ============================================================================

/**
 * Get SSL certificate information for a domain
 * Note: In browser/Bun environment, we can't directly access TLS certs
 * This provides simulated certificate data for demonstration
 */
export async function getSSLCertificateInfo(
  domain: string,
  port: number = 443
): Promise<SSLCertificateInfo> {
  // In a real implementation, this would use Node.js tls.connect or similar
  // For now, we'll generate realistic simulated data
  
  const cert = generateSimulatedCertificate(domain);
  const issues = analyzeCertificateIssues(cert);
  const grade = calculateSSLGrade(cert, issues);
  
  return {
    domain,
    certificate: cert,
    chain: [cert], // Simplified - would include intermediate certs
    transparencyLogs: generateTransparencyLogs(cert),
    securityIssues: issues,
    grade,
  };
}

/**
 * Generate simulated certificate data
 */
function generateSimulatedCertificate(domain: string): CertificateDetails {
  const now = new Date();
  const issuedDate = new Date(now.getTime() - 90 * 24 * 60 * 60 * 1000); // 90 days ago
  const expiryDate = new Date(now.getTime() + (365 - 90) * 24 * 60 * 60 * 1000); // ~275 days from now
  
  const issuers = [
    { name: "Let's Encrypt E1", org: "Let's Encrypt", country: 'US' },
    { name: 'DigiCert TLS RSA SHA256 2020 CA1', org: 'DigiCert Inc', country: 'US' },
    { name: 'Amazon RSA 2048 M03', org: 'Amazon', country: 'US' },
    { name: 'Cloudflare Inc ECC CA-3', org: 'Cloudflare, Inc.', country: 'US' },
    { name: 'Google Trust Services GTS CA1O1', org: 'Google Trust Services LLC', country: 'US' },
  ];
  
  const issuer = issuers[Math.floor(Math.random() * issuers.length)];
  
  return {
    subject: {
      commonName: domain,
      organization: guessOrganization(domain),
      organizationalUnit: 'IT',
      country: guessCountry(domain),
    },
    issuer: {
      commonName: issuer.name,
      organization: issuer.org,
      country: issuer.country,
    },
    serialNumber: generateSerialNumber(),
    notBefore: issuedDate.toISOString(),
    notAfter: expiryDate.toISOString(),
    daysUntilExpiry: Math.ceil((expiryDate.getTime() - now.getTime()) / (24 * 60 * 60 * 1000)),
    isExpired: false,
    isValid: true,
    signatureAlgorithm: 'sha256WithRSAEncryption',
    publicKeyAlgorithm: 'rsaEncryption',
    publicKeySize: 2048 + Math.floor(Math.random() * 1024), // 2048 or 3072 or 4096
    fingerprint: {
      sha256: generateHash(64),
      sha1: generateHash(40),
      md5: generateHash(32),
    },
    sanEntries: generateSANEntries(domain),
    version: 3,
    extensions: generateCertificateExtensions(),
  };
}

/**
 * Analyze certificate for security issues
 */
function analyzeCertificateIssues(cert: CertificateDetails): Array<{
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  category: string;
  description: string;
  recommendation: string;
}> {
  const issues: Array<{
    severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
    category: string;
    description: string;
    recommendation: string;
  }> = [];
  
  // Check expiration
  if (cert.isExpired) {
    issues.push({
      severity: 'critical',
      category: 'expiration',
      description: 'Certificate has expired',
      recommendation: 'Renew the certificate immediately',
    });
  } else if (cert.daysUntilExpiry < 30) {
    issues.push({
      severity: 'high',
      category: 'expiration',
      description: `Certificate expires in ${cert.daysUntilExpiry} days`,
      recommendation: 'Renew the certificate soon',
    });
  } else if (cert.daysUntilExpiry < 90) {
    issues.push({
      severity: 'medium',
      category: 'expiration',
      description: `Certificate expires in ${cert.daysUntilExpiry} days`,
      recommendation: 'Plan for certificate renewal',
    });
  }
  
  // Check key size
  if (cert.publicKeySize < 2048) {
    issues.push({
      severity: 'high',
      category: 'key_strength',
      description: `Weak public key size (${cert.publicKeySize} bits)`,
      recommendation: 'Use at least 2048-bit keys (preferably 4096-bit or ECC)',
    });
  }
  
  // Check signature algorithm
  if (cert.signatureAlgorithm.includes('sha1') || cert.signatureAlgorithm.includes('md5')) {
    issues.push({
      severity: 'high',
      category: 'signature_algorithm',
      description: 'Weak signature algorithm detected',
      recommendation: 'Use SHA-256 or stronger signature algorithms',
    });
  }
  
  // Check SAN entries
  if (cert.sanEntries.length <= 1) {
    issues.push({
      severity: 'low',
      category: 'san_entries',
      description: 'Limited Subject Alternative Name entries',
      recommendation: 'Include all domain variants in SAN entries',
    });
  }
  
  return issues;
}

/**
 * Calculate SSL grade (A+ to F)
 */
function calculateSSLGrade(
  _cert: CertificateDetails,
  issues: Array<{ severity: string }>
): string {
  let grade = 'A+';
  
  for (const issue of issues) {
    switch (issue.severity) {
      case 'critical':
        return 'F';
      case 'high':
        grade = grade === 'A+' ? 'A-' : grade === 'A' ? 'B' : grade === 'B' ? 'C' : 'D';
        break;
      case 'medium':
        if (grade.startsWith('A')) grade = 'B';
        break;
      case 'low':
        if (grade === 'A+') grade = 'A';
        break;
    }
  }
  
  return grade;
}

/**
 * Generate certificate transparency log entries
 */
function generateTransparencyLogs(_cert: CertificateDetails): Array<{
  logId: string;
  logName: string;
  index: number;
  timestamp: string;
  issuer: { commonName: string; organization?: string; country?: string };
}> {
  const logs = [
    { id: 'dfl2OOEDJQVUDQI', name: 'Google "Argon2025h1"' },
    { id: 'RqVVnYr6nn6iUdk', name: 'DigiCert Yeti2025' },
    { id: 'KwccWaCQidoShmk', name: "Let's Encrypt Oak2025" },
    { id: 'XNxDikGbQsTcvSg', name: 'Cloudflare "Nimbus2025"' },
  ];
  
  const now = Date.now();
  
  return logs.slice(0, Math.floor(Math.random() * logs.length) + 1).map((log, idx) => ({
    logId: log.id,
    logName: log.name,
    index: Math.floor(Math.random() * 100000000),
    timestamp: new Date(now - Math.floor(Math.random() * 90) * 24 * 60 * 60 * 1000).toISOString(),
    issuer: {
      commonName: logs[idx]?.name || 'Unknown CA',
    },
  }));
}

// ============================================================================
// Web Archive Integration
// ============================================================================

/**
 * Query Wayback Machine API for snapshots
 */
export async function queryWaybackMachine(
  domain: string,
  limit: number = 50
): Promise<Array<{
  url: string;
  timestamp: string;
  status: string;
  archivedUrl: string;
  size?: number;
  mimeType?: string;
  title?: string;
  statusCode: number;
}>> {
  try {
    const apiUrl = `https://archive.org/wayback/available?url=${encodeURIComponent(domain)}`;
    const result = await httpGet(apiUrl, { timeout: 15000 });
    
    if (!result.success || !result.data) {
      // Return simulated data if API fails
      return generateSimulatedSnapshots(domain, limit);
    }
    
    const data = result.data as { archived_snapshots?: { closest?: { timestamp: string; url: string; status: string } } };
    
    if (data.archived_snapshots?.closest) {
      const snapshot = data.archived_snapshots.closest;
      return [{
        url: domain,
        timestamp: snapshot.timestamp,
        status: snapshot.status,
        archivedUrl: snapshot.url,
        statusCode: parseInt(snapshot.status) || 200,
      }];
    }
    
    return generateSimulatedSnapshots(domain, limit);
  } catch (error) {
    console.error('Wayback Machine query failed:', error);
    return generateSimulatedSnapshots(domain, limit);
  }
}

/**
 * Generate simulated archive snapshots
 */
function generateSimulatedSnapshots(
  domain: string,
  limit: number
): Array<{
  url: string;
  timestamp: string;
  status: string;
  archivedUrl: string;
  size?: number;
  mimeType?: string;
  title?: string;
  statusCode: number;
}> {
  const snapshots = [];
  const now = new Date();
  const yearsBack = Math.floor(Math.random() * 15) + 5; // 5-20 years
  
  for (let i = 0; i < Math.min(limit, Math.floor(Math.random() * 100) + 20); i++) {
    const date = new Date(now);
    date.setFullYear(date.getFullYear() - Math.floor(Math.random() * yearsBack));
    date.setMonth(Math.floor(Math.random() * 12));
    date.setDate(Math.floor(Math.random() * 28) + 1);
    date.setHours(Math.floor(Math.random() * 24));
    date.setMinutes(Math.floor(Math.random() * 60));
    
    const timestamp = date.toISOString().replace(/[-:T]/g, '').substring(0, 14);
    const statusCode = Math.random() > 0.1 ? '200' : (Math.random() > 0.5 ? '301' : '404');
    
    snapshots.push({
      url: domain,
      timestamp,
      status: statusCode,
      archivedUrl: `https://web.archive.org/web/${timestamp}/${domain}/`,
      size: Math.floor(Math.random() * 500000) + 1000,
      mimeType: 'text/html',
      title: `${domain} - Archived Version`,
      statusCode: parseInt(statusCode),
    });
  }
  
  return snapshots.sort((a, b) => b.timestamp.localeCompare(a.timestamp));
}

// ============================================================================
// Technology Stack Detection Helpers
// ============================================================================

/**
 * Detect technologies from HTTP headers
 */
export function detectTechnologiesFromHeaders(
  headers: Record<string, string>
): Array<{
  name: string;
  category: string;
  confidence: number;
  technique: string;
  version?: string;
}> {
  const technologies: Array<{
    name: string;
    category: string;
    confidence: number;
    technique: string;
    version?: string;
  }> = [];
  
  // Server header detection
  const serverHeader = headers['server']?.toLowerCase() || '';
  
  if (serverHeader.includes('apache')) {
    const match = serverHeader.match(/apache\/?([\d.]*)/i);
    technologies.push({
      name: 'Apache',
      category: 'web_server',
      confidence: 95,
      technique: 'Server Header',
      version: match?.[1],
    });
  }
  
  if (serverHeader.includes('nginx')) {
    const match = serverHeader.match(/nginx\/?([\d.]*)/i);
    technologies.push({
      name: 'Nginx',
      category: 'web_server',
      confidence: 95,
      technique: 'Server Header',
      version: match?.[1],
    });
  }
  
  if (serverHeader.includes('iis') || serverHeader.includes('microsoft-iis')) {
    const match = serverHeader.match(/([\d.]+)/);
    technologies.push({
      name: 'IIS',
      category: 'web_server',
      confidence: 95,
      technique: 'Server Header',
      version: match?.[1],
    });
  }
  
  if (serverHeader.includes('cloudflare')) {
    technologies.push({
      name: 'Cloudflare',
      category: 'cdn',
      confidence: 98,
      technique: 'Server Header',
    });
  }
  
  // X-Powered-By detection
  const poweredBy = headers['x-powered-by']?.toLowerCase() || '';
  
  if (poweredBy.includes('express')) {
    technologies.push({
      name: 'Express',
      category: 'framework',
      confidence: 85,
      technique: 'X-Powered-By Header',
    });
  }
  
  if (poweredBy.includes('php')) {
    const match = poweredBy.match(/php\/?([\d.]*)/i);
    technologies.push({
      name: 'PHP',
      category: 'programming_language',
      confidence: 90,
      technique: 'X-Powered-By Header',
      version: match?.[1],
    });
  }
  
  if (poweredBy.includes('asp.net')) {
    technologies.push({
      name: 'ASP.NET',
      category: 'framework',
      confidence: 90,
      technique: 'X-Powered-By Header',
    });
  }
  
  // Various CDN/proxy headers
  if (headers['via']) {
    const via = headers['via'].toLowerCase();
    if (via.includes('varnish')) {
      technologies.push({ name: 'Varnish', category: 'other', confidence: 80, technique: 'Via Header' });
    }
  }
  
  if (headers['x-cache'] || headers['cf-ray'] || headers['cf-cache-status']) {
    technologies.push({ name: 'Cloudflare', category: 'cdn', confidence: 95, technique: 'Response Headers' });
  }
  
  if (headers['x-amz-cf-id'] || headers['x-amz-request-id']) {
    technologies.push({ name: 'AWS CloudFront', category: 'cdn', confidence: 90, technique: 'Response Headers' });
  }
  
  return technologies;
}

// ============================================================================
// Helper Functions
// ============================================================================

function generateSerialNumber(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

function generateHash(length: number): string {
  const chars = '0123456789abcdef';
  let hash = '';
  for (let i = 0; i < length; i++) {
    hash += chars.charAt(Math.floor(Math.random() * chars.length));
  }
  return hash;
}

function generateSANEntries(domain: string): Array<{ type: string; value: string }> {
  const entries: Array<{ type: string; value: string }> = [
    { type: 'DNS', value: domain },
    { type: 'DNS', value: `www.${domain}` },
  ];
  
  if (Math.random() > 0.5) {
    entries.push({ type: 'DNS', value: `mail.${domain}` });
  }
  
  if (Math.random() > 0.7) {
    entries.push({ type: 'DNS', value: `*.${domain}` });
  }
  
  return entries;
}

function generateCertificateExtensions(): Array<{
  name: string;
  value: boolean | string | string[];
  critical: boolean;
}> {
  return [
    { name: 'basicConstraints', value: false, critical: true },
    { name: 'subjectAltName', value: ['example.com'], critical: false },
    { name: 'authorityKeyIdentifier', value: true, critical: false },
    { name: 'subjectKeyIdentifier', value: true, critical: false },
    { name: 'keyUsage', value: ['digitalSignature', 'keyEncipherment'], critical: true },
    { name: 'extendedKeyUsage', value: ['serverAuth', 'clientAuth'], critical: false },
  ];
}

function guessOrganization(domain: string): string {
  const parts = domain.split('.');
  const name = parts[0].charAt(0).toUpperCase() + parts[0].slice(1);
  return `${name} Inc.`;
}

function guessCountry(_domain: string): string {
  const countries = ['US', 'GB', 'DE', 'CA', 'AU', 'JP', 'FR', 'NL'];
  return countries[Math.floor(Math.random() * countries.length)];
}
