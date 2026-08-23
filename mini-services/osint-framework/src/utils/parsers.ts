/**
 * Data Parsing Utilities
 * Functions for parsing and normalizing various data formats
 */

import type {
  EmailPattern,
  Finding,
  ConfidenceLevel,
  RiskLevel,
  ThreatLevel,
  EntityType,
  PatternType,
  PIICategory,
} from '../types';

// ============================================================================
// Email Parsing & Validation
// ============================================================================

/**
 * Validate email format according to RFC 5322
 */
export function validateEmailFormat(email: string): {
  isValid: boolean;
  localPart: string;
  domain: string;
  errors: string[];
} {
  const errors: string[] = [];
  
  // Basic format check
  const emailRegex = /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;
  
  if (!emailRegex.test(email)) {
    errors.push('Invalid email format');
    return { isValid: false, localPart: '', domain: '', errors };
  }
  
  // Split email into parts
  const atIndex = email.lastIndexOf('@');
  const localPart = email.substring(0, atIndex);
  const domain = email.substring(atIndex + 1);
  
  // Validate local part
  if (localPart.length < 1) {
    errors.push('Local part is empty');
  } else if (localPart.length > 64) {
    errors.push('Local part exceeds 64 characters');
  }
  
  // Validate domain
  if (domain.length < 1) {
    errors.push('Domain is empty');
  } else if (domain.length > 253) {
    errors.push('Domain exceeds 253 characters');
  } else if (!domain.includes('.')) {
    errors.push('Domain must have at least one dot');
  }
  
  // Check for invalid characters in sequence
  if (localPart.includes('..') || localPart.includes('.@') || localPart.includes('@.')) {
    errors.push('Invalid character sequence in email');
  }
  
  // Check for trailing/leading dots
  if (localPart.startsWith('.') || localPart.endsWith('.')) {
    errors.push('Local part cannot start or end with dot');
  }
  
  return {
    isValid: errors.length === 0,
    localPart,
    domain,
    errors,
  };
}

/**
 * Extract domain from email address
 */
export function extractDomain(email: string): string | null {
  const validation = validateEmailFormat(email);
  return validation.isValid ? validation.domain : null;
}

/**
 * Check if email is role-based (generic company role)
 */
export function isRoleBasedEmail(email: string): boolean {
  const roles = [
    'admin', 'administrator', 'info', 'contact', 'support', 'sales',
    'marketing', 'hr', 'jobs', 'careers', 'press', 'media', 'news',
    'webmaster', 'postmaster', 'hostmaster', 'abuse', 'noc', 'security',
    'legal', 'finance', 'billing', 'accounts', 'help', 'office',
    'team', 'hello', 'inquiries', 'enquiries', 'feedback', 'noreply',
    'no-reply', 'mailer-daemon', 'root', 'sysadmin', 'it', 'tech'
  ];
  
  const validation = validateEmailFormat(email);
  if (!validation.isValid) return false;
  
  const localPart = validation.localPart.toLowerCase();
  return roles.some(role => localPart === role || localPart.startsWith(role + '.') || localPart.startsWith(role + '_'));
}

/**
 * Check if email is from disposable email provider
 */
export function isDisposableEmail(email: string): boolean {
  const disposableDomains = [
    'guerrillamail.com', 'throwaway.email', 'tempmail.org', '10minutemail.com',
    'mailinator.com', 'temp-mail.org', 'fakeinbox.com', 'dispostable.com',
    'meltmail.com', 'getairmail.com', 'spambox.us', 'junkmail.com',
    'trashmail.com', 'tempail.com', 'mailnesia.com', 'incognitomail.com',
    'mytrashmail.com', 'temporaryemail.net', 'emailtemp.com', 'quickmail.com',
    'sharklasers.com', 'grr.la', 'guerrillamailblock.com', 'pokemail.net',
    'spam4.me', 'chammy.info', 'gotmail.com', 'sendfree.io', 'mailslite.com'
  ];
  
  const domain = extractDomain(email)?.toLowerCase();
  if (!domain) return false;
  
  return disposableDomains.some(d => 
    domain === d || domain.endsWith('.' + d)
  );
}

/**
 * Generate email addresses based on naming patterns
 */
export function generateEmailAddresses(
  firstName: string,
  lastName: string,
  domain: string,
  patterns: EmailPattern[]
): Array<{ email: string; pattern: EmailPattern }> {
  const first = firstName.toLowerCase().replace(/[^a-z]/g, '');
  const last = lastName.toLowerCase().replace(/[^a-z]/g, '');
  const fl = first.charAt(0);
  const ll = last.charAt(0);
  
  const patternGenerators: Record<EmailPattern, () => string> = {
    'first.last': () => `${first}.${last}`,
    'firstlast': () => `${first}${last}`,
    'flast': () => `${fl}${last}`,
    'firstl': () => `${first}${ll}`,
    'first.last1': () => `${first}.${last}1`,
    'f.last': () => `${fl}.${last}`,
    'last.first': () => `${last}.${first}`,
    'lastf': () => `${last}${fl}`,
    '_firstlast_': () => `_${first}${last}_`,
    'first_': () => `${first}_`,
    '-firstlast-': () => `-${first}${last}-`,
  };
  
  return patterns.map(pattern => ({
    email: `${patternGenerators[pattern]()}@${domain}`,
    pattern,
  }));
}

// ============================================================================
// Domain/URL Parsing
// ============================================================================

/**
 * Normalize domain name (lowercase, remove trailing dot, etc.)
 */
export function normalizeDomain(domain: string): string {
  return domain
    .toLowerCase()
    .trim()
    .replace(/^https?:\/\//, '')
    .replace(/^www\./, '')
    .replace(/\/.*$/, '')
    .replace(/\.$/, '');
}

/**
 * Extract root domain from subdomain
 */
export function extractRootDomain(domain: string): string {
  const normalized = normalizeDomain(domain);
  const parts = normalized.split('.');
  
  if (parts.length <= 2) return normalized;
  
  // Handle known TLDs with second-level domains like co.uk, com.au
  const knownSLDs = ['co', 'com', 'org', 'net', 'gov', 'edu', 'ac', 'go', 'ne', 'or'];
  if (parts.length >= 3 && knownSLDs.includes(parts[parts.length - 2])) {
    return parts.slice(-3).join('.');
  }
  
  return parts.slice(-2).join('.');
}

/**
 * Check if IP address is valid
 */
export function isValidIP(ip: string): boolean {
  // IPv4
  const ipv4Regex = /^(\d{1,3}\.){3}\d{1,3}$/;
  if (ipv4Regex.test(ip)) {
    const octets = ip.split('.').map(Number);
    return octets.every(o => o >= 0 && o <= 255);
  }
  
  // IPv6 (simplified check)
  const ipv6Regex = /^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$/;
  return ipv6Regex.test(ip);
}

/**
 * Check if IP is private/reserved
 */
export function isPrivateIP(ip: string): boolean {
  if (!isValidIP(ip)) return false;
  
  const privateRanges = [
    /^10\./,
    /^172\.(1[6-9]|2\d|3[01])\./,
    /^192\.168\./,
    /^127\./,
    /^169\.254\./,
    /^::1$/,
    /^fc00:/i,
    /^fe80:/i,
    /^fd/i,
  ];
  
  return privateRanges.some(range => range.test(ip));
}

/**
 * Check if IP is reserved/special
 */
export function isReservedIP(ip: string): boolean {
  const reservedRanges = [
    /^0\./,
    /^22[4-9]\./,
    /^23[0-9]\./,
    /^255\./,
    /^255\.255\.255\.255$/,
    /^::$/,
    /^ff/i,
  ];
  
  return reservedRanges.some(range => range.test(ip));
}

// ============================================================================
// CIDR/IP Network Operations
// ============================================================================

/**
 * Convert IP to integer
 */
export function ipToInteger(ip: string): number {
  if (ip.includes(':')) {
    // IPv6 - simplified conversion using first 32 bits
    const parts = ip.split(':').filter(p => p);
    let result = 0n;
    for (const part of parts) {
      result = (result << 16n) + BigInt(parseInt(part || '0', 16));
    }
    return Number(result >> 96n); // Return lower 32 bits for compatibility
  }
  
  // IPv4
  return ip.split('.').reduce((acc, octet) => (acc << 8) + parseInt(octet), 0) >>> 0;
}

/**
 * Convert integer to IP address
 */
export function integerToIP(int: number): string {
  return [
    (int >>> 24) & 255,
    (int >>> 16) & 255,
    (int >>> 8) & 255,
    int & 255,
  ].join('.');
}

/**
 * Expand CIDR notation to network details
 */
export function expandCIDR(cidr: string): {
  networkAddress: string;
  broadcastAddress: string;
  netmask: string;
  wildcardMask: string;
  totalHosts: number;
  usableHosts: number;
  hostRange: { start: string; end: string };
  prefixLength: number;
  ipClass: string;
} {
  const [ipStr, prefixStr] = cidr.split('/');
  const prefixLength = parseInt(prefixStr) || 32;
  const ipInt = ipToInteger(ipStr);
  
  // Calculate mask
  const mask = prefixLength === 0 ? 0 : (~0 << (32 - prefixLength));
  
  // Calculate network and broadcast
  const networkAddress = (ipInt & mask) >>> 0;
  const broadcastAddress = (networkAddress | ~mask) >>> 0;
  
  // Total hosts (minus network and broadcast for usable)
  const totalHosts = Math.pow(2, 32 - prefixLength);
  const usableHosts = prefixLength <= 30 ? totalHosts - 2 : (prefixLength === 31 ? 2 : 1);
  
  // Determine IP class
  const firstOctet = (ipInt >>> 24) & 255;
  let ipClass = 'Unknown';
  if (firstOctet < 128) ipClass = 'A';
  else if (firstOctet < 192) ipClass = 'B';
  else if (firstOctat < 224) ipClass = 'C';
  else if (firstOctet < 240) ipClass = 'D (Multicast)';
  else ipClass = 'E (Reserved)';
  
  return {
    networkAddress: integerToIP(networkAddress),
    broadcastAddress: integerToIP(broadcastAddress),
    netmask: integerToIP(mask >>> 0),
    wildcardMask: integerToIP((~mask) >>> 0),
    totalHosts,
    usableHosts,
    hostRange: {
      start: integerToIP(networkAddress + 1),
      end: integerToIP(broadcastAddress - 1),
    },
    prefixLength,
    ipClass,
  };
}

/**
 * Generate list of IPs in CIDR range (with optional limit)
 */
export function generateIPRange(cidr: string, maxHosts: number = 254): string[] {
  const expanded = expandCIDR(cidr);
  const ips: string[] = [];
  
  const startInt = ipToInteger(expanded.hostRange.start);
  const endInt = ipToInteger(expanded.hostRange.end);
  const actualEnd = Math.min(endInt, startInt + maxHosts - 1);
  
  for (let i = startInt; i <= actualEnd; i++) {
    ips.push(integerToIP(i));
  }
  
  return ips;
}

// ============================================================================
// Text Analysis & Entity Extraction
// ============================================================================

/**
 * Extract entities from text content
 */
export function extractEntities(text: string): Array<{
  type: EntityType;
  value: string;
  confidence: number;
  context: string;
  position: { start: number; end: number };
}> {
  const entities: Array<{
    type: EntityType;
    value: string;
    confidence: number;
    context: string;
    position: { start: number; end: number };
  }> = [];
  
  // Email patterns
  const emailRegex = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;
  let match;
  while ((match = emailRegex.exec(text)) !== null) {
    entities.push({
      type: 'email',
      value: match[0],
      confidence: 95,
      context: getContext(text, match.index, 50),
      position: { start: match.index, end: match.index + match[0].length },
    });
  }
  
  // Phone patterns (US format primarily)
  const phoneRegex = /(?:\+?1[-.\s]?)?\(?[2-9]\d{2}\)?[-.\s]?\d{3}[-.\s]?\d{4}/g;
  while ((match = phoneRegex.exec(text)) !== null) {
    entities.push({
      type: 'phone',
      value: match[0],
      confidence: 80,
      context: getContext(text, match.index, 50),
      position: { start: match.index, end: match.index + match[0].length },
    });
  }
  
  // URL patterns
  const urlRegex = /https?:\/\/[^\s<>"{}|\\^`\[\]]+/gi;
  while ((match = urlRegex.exec(text)) !== null) {
    entities.push({
      type: 'url',
      value: match[0],
      confidence: 95,
      context: getContext(text, match.index, 50),
      position: { start: match.index, end: match.index + match[0].length },
    });
  }
  
  // IP address patterns
  const ipRegex = /\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/g;
  while ((match = ipRegex.exec(text)) !== null) {
    if (isValidIP(match[0])) {
      entities.push({
        type: 'ip_address',
        value: match[0],
        confidence: 90,
        context: getContext(text, match.index, 50),
        position: { start: match.index, end: match.index + match[0].length },
      });
    }
  }
  
  // Hash patterns (MD5, SHA1, SHA256)
  const md5Regex = /\b[a-f0-9]{32}\b/gi;
  while ((match = md5Regex.exec(text)) !== null) {
    entities.push({
      type: 'hash',
      value: match[0],
      confidence: 70,
      context: getContext(text, match.index, 50),
      position: { start: match.index, end: match.index + match[0].length },
    });
  }
  
  const sha256Regex = /\b[a-f0-9]{64}\b/gi;
  while ((match = sha256Regex.exec(text)) !== null) {
    entities.push({
      type: 'hash',
      value: match[0],
      confidence: 85,
      context: getContext(text, match.index, 50),
      position: { start: match.index, end: match.index + match[0].length },
    });
  }
  
  // Credit card pattern (basic Luhn-check would be better)
  const ccRegex = /\b(?:\d{4}[-\s]?){3}\d{4}\b/g;
  while ((match = ccRegex.exec(text)) !== null) {
    entities.push({
      type: 'credit_card',
      value: match[0],
      confidence: 60,
      context: getContext(text, match.index, 50),
      position: { start: match.index, end: match.index + match[0].length },
    });
  }
  
  // SSN pattern
  const ssnRegex = /\b\d{3}-\d{2}-\d{4}\b/g;
  while ((match = ssnRegex.exec(text)) !== null) {
    entities.push({
      type: 'ssn',
      value: match[0],
      confidence: 75,
      context: getContext(text, match.index, 50),
      position: { start: match.index, end: match.index + match[0].length },
    });
  }
  
  return entities.sort((a, b) => a.position.start - b.position.start);
}

/**
 * Detect sensitive patterns in text (API keys, passwords, etc.)
 */
export function detectSensitivePatterns(text: string): Array<{
  pattern: string;
  type: PatternType;
  value: string;
  riskLevel: RiskLevel;
  position: { start: number; end: number };
  context?: string;
}> {
  const patterns: Array<{
    regex: RegExp;
    type: PatternType;
    riskLevel: RiskLevel;
    pattern: string;
  }> = [
    // AWS Access Key ID
    { regex: /AKIA[0-9A-Z]{16}/g, type: 'aws_key', riskLevel: 'critical', pattern: 'AWS Access Key ID' },
    // AWS Secret Key (partial - these are 40 chars base64)
    { regex: /[A-Za-z0-9/+=]{40}/g, type: 'aws_key', riskLevel: 'critical', pattern: 'AWS Secret Key (possible)' },
    // GitHub Personal Access Token
    { regex: /ghp_[a-zA-Z0-9]{36}/g, type: 'github_token', riskLevel: 'critical', pattern: 'GitHub PAT' },
    // GitHub OAuth Token
    { regex: /gho_[a-zA-Z0-9]{36}/g, type: 'github_token', riskLevel: 'critical', pattern: 'GitHub OAuth Token' },
    // Generic API keys
    { regex: /api[_-]?key\s*[:=]\s*["']?[a-zA-Z0-9_-]{20,}/gi, type: 'api_key', riskLevel: 'high', pattern: 'Generic API Key' },
    // JWT tokens
    { regex: /eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*/g, type: 'jwt', riskLevel: 'high', pattern: 'JWT Token' },
    // Private keys (RSA/EC)
    { regex: /-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----/g, type: 'private_key', riskLevel: 'critical', pattern: 'Private Key' },
    // Password assignments
    { regex: /(?:password|passwd|pwd)\s*[:=]\s*["'][^"']+["']/gi, type: 'password', riskLevel: 'high', pattern: 'Password Assignment' },
    // Database URLs
    { regex: /(mongodb|mysql|postgres|redis|postgresql):\/\/[^\s"']+/gi, type: 'database_url', riskLevel: 'critical', pattern: 'Database Connection URL' },
    // Slack tokens
    { regex: /xox[baprs]-[a-zA-Z0-9-]+/g, type: 'token', riskLevel: 'high', pattern: 'Slack Token' },
    // Stripe keys
    { regex: /sk_(?:live|test)_[a-zA-Z0-9]{24,}/g, type: 'secret', riskLevel: 'critical', pattern: 'Stripe Secret Key' },
  ];
  
  const results: Array<{
    pattern: string;
    type: PatternType;
    value: string;
    riskLevel: RiskLevel;
    position: { start: number; end: number };
    context?: string;
  }> = [];
  
  for (const { regex, type, riskLevel, pattern } of patterns) {
    let match;
    while ((match = regex.exec(text)) !== null) {
      results.push({
        pattern,
        type,
        value: match[0],
        riskLevel,
        position: { start: match.index, end: match.index + match[0].length },
        context: getContext(text, match.index, 100),
      });
    }
  }
  
  return results;
}

/**
 * Detect PII (Personally Identifiable Information) in text
 */
export function detectPII(text: string): Array<{
  type: PIICategory;
  value: string;
  maskedValue: string;
  riskLevel: RiskLevel;
  position: { start: number; end: number };
  context?: string;
}> {
  const piiPatterns: Array<{
    regex: RegExp;
    type: PIICategory;
    riskLevel: RiskLevel;
    maskFn: (value: string) => string;
  }> = [
    // SSN
    {
      regex: /\b\d{3}-\d{2}-\d{4}\b/g,
      type: 'ssn',
      riskLevel: 'critical',
      maskFn: (v) => v.replace(/\d(?=-{2}\d{4})/g, '*'),
    },
    // Credit card numbers (basic)
    {
      regex: /\b(?:\d{4}[-\s]?){3}\d{4}\b/g,
      type: 'credit_card',
      riskLevel: 'critical',
      maskFn: (v) => v.replace(/\d(?=\d{4})/g, '*'),
    },
    // Email addresses
    {
      regex: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g,
      type: 'email',
      riskLevel: 'medium',
      maskFn: (v) => v.replace(/(?<=.{2}).(?=[^@]*@)/g, '*'),
    },
    // Phone numbers (US)
    {
      regex: /(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}/g,
      type: 'phone',
      riskLevel: 'medium',
      maskFn: (v) => v.replace(/\d(?=\d{4})/g, '*'),
    },
    // Address patterns (basic US)
    {
      regex: /\d+\s+[A-Za-z]+(?:\s+[A-Za-z]+)*\s+(?:Street|St|Avenue|Ave|Boulevard|Blvd|Road|Rd|Drive|Dr|Lane|Ln|Court|Ct|Way)\s*,\s*[A-Za-z]+\s*[A-Z]{2}\s*\d{5}/gi,
      type: 'address',
      riskLevel: 'medium',
      maskFn: (v) => v.replace(/\d+(?=\s)/g, '***'),
    },
  ];
  
  const results: Array<{
    type: PIICategory;
    value: string;
    maskedValue: string;
    riskLevel: RiskLevel;
    position: { start: number; end: number };
    context?: string;
  }> = [];
  
  for (const { regex, type, riskLevel, maskFn } of piiPatterns) {
    let match;
    while ((match = regex.exec(text)) !== null) {
      results.push({
        type,
        value: match[0],
        maskedValue: maskFn(match[0]),
        riskLevel,
        position: { start: match.index, end: match.index + match[0].length },
        context: getContext(text, match.index, 100),
      });
    }
  }
  
  return results;
}

// ============================================================================
// Sentiment Analysis (Basic)
// ============================================================================

/**
 * Analyze sentiment of text (simple keyword-based approach)
 */
export function analyzeSentiment(text: string): {
  sentiment: 'positive' | 'negative' | 'neutral' | 'mixed';
  scores: { positive: number; negative: number; neutral: number };
  keywords: { word: string; sentiment: string }[];
} {
  const positiveWords = [
    'good', 'great', 'excellent', 'awesome', 'amazing', 'wonderful', 'fantastic',
    'love', 'happy', 'joy', 'beautiful', 'perfect', 'best', 'brilliant',
    'superb', 'outstanding', 'remarkable', 'exceptional', 'terrific', 'pleased',
    'thanks', 'thank you', 'appreciate', 'grateful', 'glad', 'excited'
  ];
  
  const negativeWords = [
    'bad', 'terrible', 'awful', 'horrible', 'worst', 'hate', 'angry', 'sad',
    'disappointed', 'frustrating', 'annoying', 'poor', 'fail', 'failure',
    'broken', 'useless', 'stupid', 'pathetic', 'disgusting', 'outraged',
    'wrong', 'error', 'bug', 'issue', 'problem', 'complaint', 'refund'
  ];
  
  const words = text.toLowerCase().split(/\W+/).filter(w => w.length > 2);
  
  let positiveCount = 0;
  let negativeCount = 0;
  const foundKeywords: { word: string; sentiment: string }[] = [];
  
  for (const word of words) {
    if (positiveWords.includes(word)) {
      positiveCount++;
      foundKeywords.push({ word, sentiment: 'positive' });
    }
    if (negativeWords.includes(word)) {
      negativeCount++;
      foundKeywords.push({ word, sentiment: 'negative' });
    }
  }
  
  const total = positiveCount + negativeCount;
  const neutralCount = Math.max(0, words.length - total * 2);
  
  let sentiment: 'positive' | 'negative' | 'neutral' | 'mixed';
  if (total === 0) {
    sentiment = 'neutral';
  } else if (positiveCount > negativeCount * 1.5) {
    sentiment = 'positive';
  } else if (negativeCount > positiveCount * 1.5) {
    sentiment = 'negative';
  } else {
    sentiment = 'mixed';
  }
  
  return {
    sentiment,
    scores: {
      positive: positiveCount,
      negative: negativeCount,
      neutral: neutralCount,
    },
    keywords: foundKeywords.slice(0, 20),
  };
}

// ============================================================================
// Finding Generation
// ============================================================================

/**
 * Generate a standardized finding object
 */
export function generateFinding(params: {
  type: Finding['type'];
  source: string;
  confidence: ConfidenceLevel;
  data: Record<string, unknown>;
  riskIndicator?: boolean;
  sensitive?: boolean;
}): Finding {
  const timestamp = new Date().toISOString();
  const randomSuffix = Math.floor(Math.random() * 1000).toString().padStart(3, '0');
  
  const typePrefixes: Record<Finding['type'], string> = {
    dns_record: 'DNS',
    social_profile: 'SOC',
    breach: 'BRH',
    leak: 'LEK',
    metadata: 'META',
    ip_intelligence: 'IP',
    asn_info: 'ASN',
    certificate: 'CRT',
    subdomain: 'SUB',
    technology: 'TECH',
    archive_snapshot: 'ARC',
    whois_record: 'WHO',
    email_validation: 'EML',
    username_match: 'USR',
    network_service: 'NET',
    document_analysis: 'DOC',
  };
  
  return {
    id: `OSINT-${typePrefixes[params.type] || 'GEN'}-${timestamp.replace(/[-:T]/g, '').substring(0, 12)}${randomSuffix}`,
    type: params.type,
    source: params.source,
    confidence: params.confidence,
    data: params.data,
    riskIndicator: params.riskIndicator ?? false,
    sensitive: params.sensitive ?? false,
    timestamp,
  };
}

/**
 * Calculate overall risk score from findings
 */
export function calculateRiskScore(findings: Finding[]): number {
  if (findings.length === 0) return 0;
  
  let totalRisk = 0;
  let weightedCount = 0;
  
  for (const finding of findings) {
    if (finding.riskIndicator) {
      const confidenceMultiplier = 
        finding.confidence === 'high' ? 1.0 :
        finding.confidence === 'medium' ? 0.7 :
        0.4;
      
      totalRisk += 10 * confidenceMultiplier;
      weightedCount++;
    }
  }
  
  // Base score on findings that indicate risk
  const riskFindings = findings.filter(f => f.riskIndicator).length;
  const totalFindings = findings.length;
  
  // Combine metrics
  const riskRatio = totalFindings > 0 ? riskFindings / totalFindings : 0;
  const avgRisk = weightedCount > 0 ? totalRisk / weightedCount : 0;
  
  // Final score (0-10)
  return Math.min(10, Math.round((avgRisk * 0.7 + riskRatio * 10 * 0.3) * 10) / 10);
}

/**
 * Generate summary from findings
 */
export function generateSummary(target: string, findings: Finding[]): string {
  const categories = [...new Set(findings.map(f => f.type))];
  const riskIndicators = findings.filter(f => f.riskIndicator).length;
  const highConfidence = findings.filter(f => f.confidence === 'high').length;
  
  const parts: string[] = [];
  
  parts.push(`Found ${findings.length} findings across ${categories.length} categories`);
  
  if (riskIndicators > 0) {
    parts.push(`${riskIndicators} potential risk indicators identified`);
  }
  
  if (highConfidence > 0) {
    parts.push(`${highConfidence} high-confidence results`);
  }
  
  return `OSINT reconnaissance of "${target}" completed: ${parts.join(', ')}.`;
}

// ============================================================================
// Helper Functions
// ============================================================================

/** Get surrounding context for a position in text */
function getContext(text: string, position: number, length: number): string {
  const start = Math.max(0, position - length);
  const end = Math.min(text.length, position + length);
  return text.substring(start, end);
}

/**
 * Format bytes to human-readable string
 */
export function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 B';
  
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

/**
 * Generate random ID
 */
export function generateId(prefix: string = ''): string {
  const timestamp = Date.now().toString(36);
  const random = Math.random().toString(36).substring(2, 8);
  return prefix ? `${prefix}_${timestamp}${random}` : `${timestamp}${random}`;
}

/**
 * Delay execution (for rate limiting)
 */
export function delay(ms: number): Promise<void> {
  return new Promise(resolve => setTimeout(resolve, ms));
}

/**
 * Retry a function with exponential backoff
 */
export async function retryWithBackoff<T>(
  fn: () => Promise<T>,
  maxRetries: number = 3,
  baseDelay: number = 1000
): Promise<T> {
  let lastError: Error | undefined;
  
  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    try {
      return await fn();
    } catch (error) {
      lastError = error instanceof Error ? error : new Error(String(error));
      
      if (attempt < maxRetries) {
        const delay = baseDelay * Math.pow(2, attempt);
        await delay(delay);
      }
    }
  }
  
  throw lastError;
}
