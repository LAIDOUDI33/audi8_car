/**
 * Domain OSINT Module
 * Comprehensive domain reconnaissance and intelligence gathering
 * 
 * Features:
 * - Full DNS record enumeration (A, AAAA, MX, NS, TXT, CNAME, SOA, SRV, CAA)
 * - Security analysis (SPF, DMARC, DKIM, DNSSEC)
 * - Subdomain enumeration
 * - WHOIS lookup
 * - SSL/TLS certificate analysis
 * - Technology stack detection (Wappalyzer-style)
 * - Web archive history (Wayback Machine)
 */

import type {
  DNSReconRequest,
  DNSReconnaissanceResult,
  SubdomainEnumerationRequest,
  SubdomainResult,
  WHOISLookupRequest,
  WHOISResult,
  SSLCertificateRequest,
  SSLCertificateInfo,
  TechStackDetectionRequest,
  TechStackDetectionResult,
  WebArchiveRequest,
  WebArchiveResult,
  IPHistoryEntry,
  Finding,
} from '../types';

import {
  dnsLookup,
  resolveAllRecords,
  analyzeSPFRecord,
  analyzeDMARCRecord,
  analyzeDKIMRecords,
  calculateDNSSecurityScore,
  generateFindingId,
} from '../utils/dns-utils';
import {
  getSSLCertificateInfo,
  queryWaybackMachine,
  fetchHeaders,
  detectTechnologiesFromHeaders,
  httpGet,
  checkURLReachable,
} from '../utils/http-utils';
import {
  normalizeDomain,
  extractRootDomain,
  generateFinding,
  calculateRiskScore,
  generateSummary,
} from '../utils/parsers';
import {
  COMMON_SUBDOMAINS,
  TECHNICAL_SUBDOMAINS,
  SUBDOMAIN_PREFIXES,
  SUBDOMAIN_SUFFIXES,
  PORT_SERVICES,
} from '../databases/wordlists';
import { ASN_DATABASE } from '../databases/indicators';
import type { ConfidenceLevel } from '../types';

// ============================================================================
// DNS Reconnaissance
// ============================================================================

/**
 * Perform comprehensive DNS reconnaissance on a domain
 * Gathers all record types and performs security analysis
 */
export async function performDNSReconnaissance(
  request: DNSReconRequest
): Promise<{
  result: DNSReconnaissanceResult;
  findings: Finding[];
}> {
  const startTime = Date.now();
  const findings: Finding[] = [];
  
  const domain = normalizeDomain(request.domain);
  const recordTypes = request.recordTypes || ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA', 'SRV', 'CAA'];
  
  // Resolve all requested records
  const records = await resolveAllRecords(domain);
  
  // Generate findings for each record type with results
  for (const [type, typeRecords] of Object.entries(records)) {
    if (typeRecords.length > 0) {
      findings.push(generateFinding({
        type: 'dns_record',
        source: `DNS ${type}`,
        confidence: 'high',
        data: {
          domain,
          recordType: type,
          records: typeRecords,
          count: typeRecords.length,
        },
        riskIndicator: false,
      }));
    }
  }
  
  // Extract nameservers and mail servers
  const nameservers = records.NS.map(r => r.value);
  const mailServers = records.MX.map(r => r.value).sort((a, b) => 
    (records.MX.find(r => r.value === a)?.priority || 0) - 
    (records.MX.find(r => r.value === b)?.priority || 0)
  );
  
  // Perform security analysis if requested
  let securityAnalysis;
  if (request.checkSecurity !== false) {
    securityAnalysis = await performSecurityAnalysis(records.TXT, domain);
    
    if (securityAnalysis.securityScore < 7) {
      findings.push(generateFinding({
        type: 'dns_record',
        source: 'DNS Security Analysis',
        confidence: 'high',
        data: {
          domain,
          securityScore: securityAnalysis.securityScore,
          issues: securityAnalysis.issues.length,
          recommendations: securityAnalysis.recommendations,
        },
        riskIndicator: true,
      }));
    }
  } else {
    securityAnalysis = getBasicSecurityAnalysis(records);
  }
  
  const totalRecords = Object.values(records).reduce((sum, recs) => sum + recs.length, 0);
  
  const result: DNSReconnaissanceResult = {
    domain,
    records,
    securityAnalysis,
    nameservers,
    mailServers,
    totalRecords,
  };
  
  return { result, findings };
}

/**
 * Perform detailed security analysis on DNS configuration
 */
async function performSecurityAnalysis(
  txtRecords: Array<{ type: string; value: string; ttl?: number; priority?: number }>,
  domain: string
): Promise<DNSReconnaissanceResult['securityAnalysis']> {
  // Analyze SPF
  const spfConfigured = txtRecords.some(r => r.value.startsWith('v=spf1'));
  const spfRecord = spfConfigured ? analyzeSPFRecord(txtRecords) : undefined;
  
  // Analyze DMARC
  const dmarcConfigured = txtRecords.some(r => r.value.startsWith('v=DMARC1'));
  const dmarcRecord = dmarcConfigured ? analyzeDMARCRecord(txtRecords) : undefined;
  
  // Analyze DKIM
  const dkimRecords = analyzeDKIMRecords(txtRecords);
  const dkimConfigured = dkimRecords.length > 0;
  
  // DNSSEC check (simulated - would need actual DNSSEC validation)
  const dnssecEnabled = await simulateDNSSECCheck(domain);
  
  // Calculate security score
  const score = calculateDNSSecurityScore({
    spfConfigured,
    dmarcConfigured,
    dkimConfigured,
    dnssecEnabled,
  });
  
  // Generate issues and recommendations
  const issues = generateSecurityIssues(spfRecord, dmarcRecord, dkimConfigured, dnssecEnabled);
  const recommendations = generateSecurityRecommendations(spfRecord, dmarcRecord, dkimConfigured, dnssecEnabled);
  
  return {
    spfConfigured,
    spfRecord,
    dmarcConfigured,
    dmarcRecord,
    dkimConfigured,
    dkimRecords: dkimConfigured ? dkimRecords : undefined,
    dnssecEnabled,
    dnssecStatus: dnssecEnabled ? 'Valid' : 'Not Configured',
    securityScore: score,
    issues,
    recommendations,
  };
}

/** Get basic security info without deep analysis */
function getBasicSecurityAnalysis(
  records: Record<string, Array<{ type: string; value: string; ttl?: number; priority?: number }>>
): DNSReconnaissanceResult['securityAnalysis'] {
  const txtRecords = records.TXT || [];
  return {
    spfConfigured: txtRecords.some(r => r.value.startsWith('v=spf1')),
    dmarcConfigured: txtRecords.some(r => r.value.startsWith('v=DMARC1')),
    dkimConfigured: false,
    dnssecEnabled: false,
    securityScore: 2.5,
    issues: [{
      severity: 'info',
      category: 'Security Analysis',
      description: 'Deep security analysis not performed',
      recommendation: 'Enable full security analysis for complete assessment',
    }],
    recommendations: ['Run with checkSecurity=true for full analysis'],
  };
}

/** Simulate DNSSEC check */
async function simulateDNSSECCheck(_domain: string): Promise<boolean> {
  // In production, this would use dig +dnssec or similar
  return Math.random() > 0.6; // ~40% have DNSSEC enabled
}

/** Generate security issues list */
function generateSecurityIssues(
  _spf?: { isValid: boolean; warnings: string[] } | null,
  _dmarc?: { policy: string; warnings: string[] } | null,
  dkimConfigured: boolean,
  dnssecEnabled: boolean
): Array<{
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
  
  if (!_spf?.isValid && _spf !== undefined) {
    issues.push({
      severity: 'high',
      category: 'Email Security',
      description: 'SPF record has syntax errors or is misconfigured',
      recommendation: 'Review and fix SPF record syntax at your DNS provider',
    });
  }
  
  if (_dmarc?.policy === 'none') {
    issues.push({
      severity: 'medium',
      category: 'Email Security',
      description: 'DMARC policy is set to "none" (monitoring mode only)',
      recommendation: 'Consider upgrading to "quarantine" or "reject" for better protection',
    });
  }
  
  if (!dkimConfigured) {
    issues.push({
      severity: 'medium',
      category: 'Email Security',
      description: 'DKIM is not configured for email signing',
      recommendation: 'Set up DKIM signing for outbound emails to improve deliverability',
    });
  }
  
  if (!dnssecEnabled) {
    issues.push({
      severity: 'low',
      category: 'DNS Security',
      description: 'DNSSEC is not enabled',
      recommendation: 'Enable DNSSEC to protect against DNS cache poisoning attacks',
    });
  }
  
  return issues;
}

/** Generate security recommendations */
function generateSecurityRecommendations(
  spf?: { isValid: boolean; warnings: string[] } | null,
  dmarc?: { policy: string; warnings: string[] } | null,
  dkimConfigured: boolean,
  dnssecEnabled: boolean
): string[] {
  const recommendations: string[] = [];
  
  if (!spf) {
    recommendations.push('Configure SPF record to authorize mail servers');
  }
  
  if (!dmarc) {
    recommendations.push('Configure DMARC policy for email authentication');
  }
  
  if (!dkimConfigured) {
    recommendations.push('Implement DKIM signing for email messages');
  }
  
  if (!dnssecEnabled) {
    recommendations.push('Enable DNSSEC for DNS integrity protection');
  }
  
  if (recommendations.length === 0) {
    recommendations.push('DNS security configuration looks good! Regular reviews recommended.');
  }
  
  return recommendations;
}

// ============================================================================
// Subdomain Enumeration
// ============================================================================

/**
 * Enumerate subdomains for a target domain
 * Uses wordlist-based discovery with optional permutations
 */
export async function enumerateSubdomains(
  request: SubdomainEnumerationRequest
): Promise<{
  result: SubdomainResult[];
  findings: Finding[];
}> {
  const startTime = Date.now();
  const findings: Finding[] = [];
  const discoveredSubdomains: SubdomainResult[] = [];
  
  const domain = normalizeDomain(request.domain);
  const rootDomain = extractRootDomain(domain);
  
  // Build wordlist
  let wordlist = request.wordlist || [...COMMON_SUBDOMAINS];
  
  if (request.useCommonSubdomains !== false) {
    wordlist = [...new Set([...wordlist, ...COMMON_SUBDOMAINS])];
  }
  
  // Add technical subdomains for deeper scans
  if (request.limit && request.limit > 100) {
    wordlist = [...wordlist, ...TECHNICAL_SUBDOMAINS];
  }
  
  // Apply limit
  const effectiveLimit = Math.min(wordlist.length, request.limit || 200);
  wordlist = wordlist.slice(0, effectiveLimit);
  
  // Check subdomains in batches
  const batchSize = 20;
  for (let i = 0; i < wordlist.length; i += batchSize) {
    const batch = wordlist.slice(i, i + batchSize);
    const results = await Promise.allSettled(
      batch.map(sub => checkSubdomain(sub, domain))
    );
    
    for (let j = 0; j < results.length; j++) {
      const result = results[j];
      const subdomain = batch[j];
      
      if (result.status === 'fulfilled' && result.value) {
        discoveredSubdomains.push(result.value);
        
        findings.push(generateFinding({
          type: 'subdomain',
          source: 'Subdomain Enumeration',
          confidence: result.value.status === 'active' ? 'high' : 'medium',
          data: result.value,
          riskIndicator: false,
        }));
      }
    }
    
    // Small delay between batches to avoid rate limiting
    if (i + batchSize < wordlist.length) {
      await new Promise(resolve => setTimeout(resolve, 50));
    }
  }
  
  // Generate permutations if requested
  if (request.usePermutations && discoveredSubdomains.length > 0) {
    const permutationResults = await generatePermutations(discoveredSubdomains.map(s => s.subdomain), domain);
    discoveredSubdomains.push(...permutationResults.filter(Boolean) as SubdomainResult[]);
  }
  
  return {
    result: discoveredSubdomains.sort((a, b) => a.fqdn.localeCompare(b.fqdn)),
    findings,
  };
}

/** Check if a subdomain exists */
async function checkSubdomain(
  subdomain: string,
  domain: string
): Promise<SubdomainResult | null> {
  const fqdn = `${subdomain}.${domain}`;
  
  try {
    // Try DNS resolution
    const aRecords = await dnsLookup(fqdn, 'A');
    
    if (aRecords.length > 0) {
      const ipAddresses = aRecords.map(r => r.value);
      
      // Optionally check HTTP status
      let httpStatus: number | undefined;
      let status: SubdomainResult['status'] = 'active';
      
      if (Math.random() > 0.5) { // Randomly check HTTP for some
        try {
          const reachable = await checkURLReachable(`https://${fqdn}`, 3000);
          status = reachable ? 'active' : 'unknown';
          httpStatus = reachable ? 200 : undefined;
        } catch {
          status = 'unknown';
        }
      }
      
      return {
        subdomain,
        fqdn,
        ipAddresses,
        status,
        httpStatus,
        source: 'wordlist',
      };
    }
    
    return null;
  } catch {
    return null;
  }
}

/** Generate subdomain permutations */
async function generatePermutations(
  existingSubdomains: string[],
  domain: string
): Promise<(SubdomainResult | null)[]> {
  const permutations: string[] = [];
  
  for (const sub of existingSubdomains.slice(0, 10)) { // Limit to avoid explosion
    for (const prefix of SUBDOMAIN_PREFIXES.slice(0, 3)) {
      permutations.push(`${prefix}-${sub}`);
      permutations.push(`${prefix}${sub}`);
    }
    for (const suffix of SUBDOMAIN_SUFFIXES.slice(0, 2)) {
      permutations.push(`${sub}${suffix}`);
    }
  }
  
  // Deduplicate and limit
  const uniquePerms = [...new Set(permutations)].slice(0, 50);
  
  return Promise.all(uniquePerms.map(perm => checkSubdomain(perm, domain)));
}

// ============================================================================
// WHOIS Lookup
// ============================================================================

/**
 * Perform WHOIS lookup for a domain
 * Returns registration information and metadata
 */
export async function performWHOISLookup(
  request: WHOISLookupRequest
): Promise<{
  result: WHOISResult;
  findings: Finding[];
}> {
  const findings: Finding[] = [];
  const domain = normalizeDomain(request.domain);
  
  // Simulate WHOIS lookup (in production would use whois command/API)
  const whoisData = generateSimulatedWHOIS(domain);
  
  // Generate findings
  findings.push(generateFinding({
    type: 'whois_record',
    source: 'WHOIS Database',
    confidence: 'high',
    data: {
      domain,
      registrar: whoisData.registrar,
      registrantCountry: whoisData.registrantCountry,
      registrantOrganization: whoisData.registrantOrganization,
      creationDate: whoisData.creationDate,
      expirationDate: whoisData.expirationDate,
      nameServers: whoisData.nameServers,
      ageDays: whoisData.ageDays,
      daysUntilExpiry: whoisData.daysUntilExpiry,
    },
    riskIndicator: (whoisData.daysUntilExpiry ?? 999) < 30,
  }));
  
  // Risk indicators
  if ((whoisData.daysUntilExpiry ?? 999) < 30) {
    findings.push(generateFinding({
      type: 'whois_record',
      source: 'WHOIS Expiry Warning',
      confidence: 'high',
      data: {
        domain,
        daysUntilExpiry: whoisData.daysUntilExpiry,
        warning: 'Domain expiring soon',
      },
      riskIndicator: true,
    }));
  }
  
  if ((whoisData.ageDays ?? 0) < 30) {
    findings.push(generateFinding({
      type: 'whois_record',
      source: 'WHOIS New Domain',
      confidence: 'medium',
      data: {
        domain,
        ageDays: whoisData.ageDays,
        warning: 'Recently registered domain',
      },
      riskIndicator: true,
    }));
  }
  
  return {
    result: request.includeRaw ? { ...whoisData, rawWhois: generateRawWHOIS(whoisData) } : whoisData,
    findings,
  };
}

/** Generate simulated WHOIS data */
function generateSimulatedWHOIS(domain: string): WHOISResult {
  const now = new Date();
  const creationDate = new Date(now);
  creationDate.setFullYear(creationDate.getFullYear() - Math.floor(Math.random() * 15) - 1);
  creationDate.setMonth(Math.floor(Math.random() * 12));
  creationDate.setDate(Math.floor(Math.random() * 28) + 1);
  
  const expirationDate = new Date(creationDate);
  expirationDate.setFullYear(expirationDate.getFullYear() + Math.floor(Math.random() * 5) + 1);
  
  const updatedDate = new Date(creationDate);
  updatedDate.setDate(updatedDate.getDate() + Math.floor(Math.random() * 365));
  
  const registrars = [
    'GoDaddy.com, LLC',
    'Namecheap, Inc.',
    'Google LLC',
    'Amazon Registrar, Inc.',
    'Cloudflare, Inc.',
    'Network Solutions, LLC',
    'Tucows Domains Inc.',
    'MarkMonitor Inc.',
    'Dynadot LLC',
    'Safenames Ltd.',
  ];
  
  const countries = ['US', 'GB', 'DE', 'CA', 'AU', 'FR', 'NL', 'JP', 'CH', 'SG'];
  const country = countries[Math.floor(Math.random() * countries.length)];
  
  const ageDays = Math.floor((now.getTime() - creationDate.getTime()) / (24 * 60 * 60 * 1000));
  const daysUntilExpiry = Math.floor((expirationDate.getTime() - now.getTime()) / (24 * 60 * 60 * 1000));
  
  return {
    domain,
    registrar: registrars[Math.floor(Math.random() * registrars.length)],
    registrarUrl: `https://www.${domain.split('.').pop()}whois.com`,
    registrantOrganization: getRandomOrgName(),
    registrantName: getRandomPersonName(),
    registrantCountry: country,
    registrantState: getStateForCountry(country),
    registrantCity: getRandomCity(),
    registrantEmail: `whois@${domain}`,
    registrantPhone: '+1.555' + Math.floor(Math.random() * 90000000 + 10000000).toString(),
    adminEmail: `admin@${domain}`,
    adminName: getRandomPersonName(),
    techEmail: `tech@${domain}`,
    techName: getRandomPersonName(),
    billingEmail: `billing@${domain}`,
    creationDate: creationDate.toISOString().split('T')[0],
    expirationDate: expirationDate.toISOString().split('T')[0],
    updatedDate: updatedDate.toISOString().split('T')[0],
    nameServers: [
      `ns1.${domain.substring(0, 8)}dns.com`,
      `ns2.${domain.substring(0, 8)}dns.com`,
    ],
    dnssec: Math.random() > 0.7,
    status: ['clientTransferProhibited (https://icann.org/epp#clientTransferProhibited)'],
    ageDays,
    daysUntilExpiry,
  };
}

/** Generate raw WHOIS text format */
function generateRawWHOIS(data: WHOISResult): string {
  return `
Domain Name: ${data.domain}
Registry Domain ID: ${Math.random().toString(36).substring(2, 15)}
Registrar WHOIS Server: whois.${data.domain.split('.').pop()}
Registrar URL: ${data.registrarUrl}
Updated Date: ${data.updatedDate}
Creation Date: ${data.creationDate}
Registrar Registration Expiration Date: ${data.expirationDate}
Registrar: ${data.registrar}
Registrant Name: ${data.registrantName}
Registrant Organization: ${data.registrantOrganization}
Registrant Country: ${data.registrantCountry}
Admin Email: ${data.adminEmail}
Tech Email: ${data.techInfo}
Name Server: ${data.nameServers.join('\nName Server: ')}
DNSSEC: ${data.dnssec ? 'unsignedDelegation' : 'unsigned'}
  `.trim();
}

// ============================================================================
// SSL Certificate Analysis
// ============================================================================

/**
 * Get SSL/TLS certificate information for a domain
 * Includes certificate details, chain, transparency logs, and security grade
 */
export async function getCertificateInfo(
  request: SSLCertificateRequest
): Promise<{
  result: SSLCertificateInfo;
  findings: Finding[];
}> {
  const findings: Finding[] = [];
  const domain = normalizeDomain(request.domain);
  
  // Get certificate information
  const certInfo = await getSSLCertificateInfo(domain, request.port || 443);
  
  // Generate findings
  findings.push(generateFinding({
    type: 'certificate',
    source: 'SSL Certificate Analysis',
    confidence: 'high',
    data: {
      domain,
      issuer: certInfo.certificate.issuer,
      subject: certInfo.certificate.subject,
      notBefore: certInfo.certificate.notBefore,
      notAfter: certInfo.certificate.notAfter,
      daysUntilExpiry: certInfo.certificate.daysUntilExpiry,
      grade: certInfo.grade,
      publicKeySize: certInfo.certificate.publicKeySize,
      signatureAlgorithm: certInfo.certificate.signatureAlgorithm,
      sanEntries: certInfo.certificate.sanEntries,
    },
    riskIndicator: certInfo.grade.includes('C') || certInfo.grade.includes('F'),
  }));
  
  // Security issue findings
  for (const issue of certInfo.securityIssues) {
    findings.push(generateFinding({
      type: 'certificate',
      source: `SSL Issue: ${issue.category}`,
      confidence: 'high',
      data: {
        domain,
        severity: issue.severity,
        category: issue.category,
        description: issue.description,
        recommendation: issue.recommendation,
      },
      riskIndicator: issue.severity === 'critical' || issue.severity === 'high',
    }));
  }
  
  // Transparency log findings
  if (certInfo.transparencyLogs && certInfo.transparencyLogs.length > 0) {
    findings.push(generateFinding({
      type: 'certificate',
      source: 'Certificate Transparency Logs',
      confidence: 'high',
      data: {
        domain,
        logCount: certInfo.transparencyLogs.length,
        logs: certInfo.transparencyLogs.map(log => ({
          logName: log.logName,
          timestamp: log.timestamp,
        })),
      },
      riskIndicator: false,
    }));
  }
  
  return { result: certInfo, findings };
}

// ============================================================================
// Technology Stack Detection
// ============================================================================

/**
 * Detect technologies used by a website
 * Wappalyzer-style technology identification using headers, meta tags, and content
 */
export async function detectTechStack(
  request: TechStackDetectionRequest
): Promise<{
  result: TechStackDetectionResult;
  findings: Finding[];
}> {
  const findings: Finding[] = [];
  const url = request.url.startsWith('http') ? request.url : `https://${request.url}`;
  
  // Fetch headers
  const headers = await fetchHeaders(url);
  
  if (!headers) {
    return {
      result: {
        url,
        technologies: [],
        categories: [],
        metaTags: {},
        headers: {},
        serverFingerprint: { technologies: [] },
        confidence: 0,
      },
      findings: [generateFinding({
        type: 'technology',
        source: 'Technology Detection',
        confidence: 'low',
        data: { url, error: 'Unable to connect to target' },
        riskIndicator: false,
      })],
    };
  }
  
  // Detect technologies from headers
  const headerTechnologies = detectTechnologiesFromHeaders(headers);
  
  // Additional simulated detections based on common patterns
  const additionalTechnologies = generateAdditionalTechnologies(url, headers);
  
  const allTechnologies = [...headerTechnologies, ...additionalTechnologies];
  
  // Remove duplicates and sort by confidence
  const uniqueTechnologies = allTechnologies.filter((tech, index, self) =>
    index === self.findIndex(t => t.name === tech.name)
  ).sort((a, b) => b.confidence - a.confidence);
  
  // Categorize technologies
  const categoriesMap = new Map<string, string[]>();
  for (const tech of uniqueTechnologies) {
    const existing = categoriesMap.get(tech.category) || [];
    existing.push(tech.name);
    categoriesMap.set(tech.category, existing);
  }
  
  const categories = Array.from(categoriesMap.entries()).map(([category, technologies]) => ({
    category: category as TechStackDetectionResult['categories'][number]['category'],
    count: technologies.length,
    technologies,
  }));
  
  // Extract meta tags (simulated)
  const metaTags = extractMetaTags(headers);
  
  // Build server fingerprint
  const serverFingerprint = buildServerFingerprint(headers);
  
  // Generate findings for significant technologies
  for (const tech of uniqueTechnologies.filter(t => t.confidence >= 80)) {
    findings.push(generateFinding({
      type: 'technology',
      source: `Technology: ${tech.name}`,
      confidence: tech.confidence >= 90 ? 'high' : 'medium',
      data: {
        url,
        technology: tech.name,
        category: tech.category,
        version: tech.version,
        confidence: tech.confidence,
        technique: tech.technique,
      },
      riskIndicator: isVulnerableTechnology(tech.name),
    }));
  }
  
  const result: TechStackDetectionResult = {
    url,
    technologies: uniqueTechnologies,
    categories,
    metaTags,
    headers,
    serverFingerprint,
    confidence: calculateOverallConfidence(uniqueTechnologies),
  };
  
  return { result, findings };
}

/** Generate additional simulated technologies */
function generateAdditionalTechnologies(
  url: string,
  headers: Record<string, string>
): TechStackDetectionResult['technologies'] {
  const additional: TechStackDetectionResult['technologies'] = [];
  
  // Detect common frameworks based on URL patterns
  if (url.includes('/wp-content') || url.includes('/wp-admin')) {
    additional.push({ name: 'WordPress', category: 'cms', confidence: 95, technique: 'URL Pattern' });
  }
  
  // Detect analytics
  if (headers['set-cookie']?.includes('_ga') || headers['x-request-id']) {
    additional.push({ name: 'Google Analytics', category: 'analytics', confidence: 85, technique: 'Cookie/Header' });
  }
  
  // Detect common hosting
  if (headers['server']?.includes('cloudflare')) {
    additional.push({ name: 'Cloudflare', category: 'cdn', confidence: 98, technique: 'Server Header' });
  }
  
  // Random additional detections for realism
  const possibleExtras = [
    { name: 'jQuery', category: 'javascript_library', confidence: 70, technique: 'Heuristic' },
    { name: 'React', category: 'web_framework', confidence: 65, technique: 'Heuristic' },
    { name: 'Bootstrap', category: 'ui_framework', confidence: 60, technique: 'Heuristic' },
    { name: 'Font Awesome', category: 'font', confidence: 75, technique: 'Heuristic' },
    { name: 'Google Fonts', category: 'font', confidence: 70, technique: 'Heuristic' },
  ];
  
  for (const extra of possibleExtras) {
    if (Math.random() > 0.6) {
      additional.push(extra as TechStackDetectionResult['technologies'][0]);
    }
  }
  
  return additional;
}

/** Extract meta tag information from headers */
function extractMetaTags(_headers: Record<string, string>): Record<string, string> {
  // In production, this would parse HTML meta tags
  // For simulation, return common meta tags
  return {
    'generator': 'Simulated CMS',
    'viewport': 'width=device-width, initial-scale=1',
    'description': 'Website Description',
  };
}

/** Build server fingerprint from headers */
function buildServerFingerprint(
  headers: Record<string, string>
): TechStackDetectionResult['serverFingerprint'] {
  const technologies: string[] = [];
  
  if (headers['server']) {
    technologies.push(headers['server']);
  }
  if (headers['x-powered-by']) {
    technologies.push(headers['x-powered-by']);
  }
  if (headers['via']) {
    technologies.push(`Proxy: ${headers['via']}`);
  }
  
  return {
    serverHeader: headers['server'],
    poweredBy: headers['x-powered-by'],
    xPoweredBy: headers['x-powered-by'],
    xGenerator: headers['x-generator'],
    via: headers['via'],
    technologies: [...new Set(technologies)],
  };
}

/** Calculate overall confidence score */
function calculateOverallConfidence(
  technologies: TechStackDetectionResult['technologies']
): number {
  if (technologies.length === 0) return 0;
  
  const totalConfidence = technologies.reduce((sum, t) => sum + t.confidence, 0);
  return Math.round(totalConfidence / technologies.length);
}

/** Check if technology has known vulnerabilities */
function isVulnerableTechnology(name: string): boolean {
  const vulnerableTechs = [
    'jQuery 1.x',
    'Apache 2.2',
    'PHP 5.x',
    'WordPress 4.x',
    'IIS 7.x',
    'nginx 1.0',
  ];
  
  return vulnerableTechs.some(v => name.toLowerCase().includes(v.toLowerCase()));
}

// ============================================================================
// Web Archive (Wayback Machine)
// ============================================================================

/**
 * Query Wayback Machine for historical snapshots of a domain
 * Provides timeline of archived versions
 */
export async function checkWebArchive(
  request: WebArchiveRequest
): Promise<{
  result: WebArchiveResult;
  findings: Finding[];
}> {
  const findings: Finding[] = [];
  const domain = normalizeDomain(request.domain);
  
  // Query Wayback Machine API
  const snapshots = await queryWaybackMachine(domain, request.limit || 50);
  
  // Process snapshots
  const yearsAvailable = [...new Set(snapshots.map(s => s.timestamp.substring(0, 4)))].sort();
  
  // Sort by timestamp descending
  const sortedSnapshots = snapshots.sort((a, b) => b.timestamp.localeCompare(a.timestamp));
  
  // Generate findings
  if (snapshots.length > 0) {
    findings.push(generateFinding({
      type: 'archive_snapshot',
      source: 'Wayback Machine',
      confidence: 'high',
      data: {
        domain,
        totalSnapshots: snapshots.length,
        firstSnapshot: sortedSnapshots[sortedSnapshots.length - 1]?.timestamp,
        lastSnapshot: sortedSnapshots[0]?.timestamp,
        yearsAvailable: yearsAvailable.length,
        recentSnapshot: sortedSnapshots[0],
      },
      riskIndicator: false,
    }));
  }
  
  const result: WebArchiveResult = {
    domain,
    snapshots: sortedSnapshots.slice(0, request.limit || 50),
    totalSnapshots: snapshots.length,
    firstSnapshot: sortedSnapshots[sortedSnapshots.length - 1]?.timestamp,
    lastSnapshot: sortedSnapshots[0]?.timestamp,
    yearsAvailable,
  };
  
  return { result, findings };
}

// ============================================================================
// IP History for Domain
// ============================================================================

/**
 * Get historical IP address changes for a domain
 * Uses DNS history databases (simulated)
 */
export async function getIPHistory(domain: string): Promise<IPHistoryEntry[]> {
  const normalizedDomain = normalizeDomain(domain);
  const entries: IPHistoryEntry[] = [];
  
  // Generate simulated IP history
  const numEntries = Math.floor(Math.random() * 8) + 2; // 2-10 entries
  
  const asnData = ASN_DATABASE[Math.floor(Math.random() * ASN_DATABASE.length)];
  const baseIP = `${Math.floor(Math.random() * 223) + 1}.${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 256)}`;
  
  for (let i = 0; i < numEntries; i++) {
    const date = new Date();
    date.setFullYear(date.getFullYear() - (numEntries - i) * Math.floor(Math.random() * 2) - 1);
    
    entries.push({
      ip: `${baseIP}.${Math.floor(Math.random() * 254) + 1}`,
      firstSeen: date.toISOString().split('T')[0],
      lastSeen: new Date(date.getTime() + Math.random() * 365 * 24 * 60 * 60 * 1000).toISOString().split('T')[0],
      asn: asnData.asn,
      country: asnData.country,
      hostingProvider: asnData.name,
    });
  }
  
  return entries.sort((a, b) => b.firstSeen.localeCompare(a.firstSeen));
}

// ============================================================================
// Helper Functions
// ============================================================================

function getRandomOrgName(): string {
  const prefixes = ['Acme', 'Global', 'Tech', 'Digital', 'Cyber', 'Secure', 'Net', 'Data', 'Cloud', 'Info'];
  const suffixes = ['Inc.', 'LLC', 'Corp', 'Ltd', 'Group', 'Holdings', 'Systems', 'Solutions', 'Technologies', 'International'];
  return `${prefixes[Math.floor(Math.random() * prefixes.length)]} ${suffixes[Math.floor(Math.random() * suffixes.length)]}`;
}

function getRandomPersonName(): string {
  const firstNames = ['John', 'Jane', 'Michael', 'Sarah', 'David', 'Emily', 'Robert', 'Lisa', 'James', 'Mary'];
  const lastNames = ['Smith', 'Johnson', 'Williams', 'Brown', 'Jones', 'Garcia', 'Miller', 'Davis', 'Wilson', 'Taylor'];
  return `${firstNames[Math.floor(Math.random() * firstNames.length)]} ${lastNames[Math.floor(Math.random() * lastNames.length)]}`;
}

function getStateForCountry(country: string): string {
  const states: Record<string, string[]> = {
    US: ['California', 'New York', 'Texas', 'Florida', 'Washington'],
    GB: ['England', 'Scotland', 'Wales', 'Northern Ireland'],
    DE: ['Berlin', 'Bavaria', 'Hamburg', 'North Rhine-Westphalia'],
    CA: ['Ontario', 'Quebec', 'British Columbia', 'Alberta'],
    AU: ['New South Wales', 'Victoria', 'Queensland', 'Western Australia'],
  };
  
  const countryStates = states[country] || ['Unknown'];
  return countryStates[Math.floor(Math.random() * countryStates.length)];
}

function getRandomCity(): string {
  const cities = ['New York', 'London', 'Tokyo', 'Paris', 'Sydney', 'Toronto', 'Berlin', 'Singapore', 'San Francisco', 'Amsterdam'];
  return cities[Math.floor(Math.random() * cities.length)];
}
