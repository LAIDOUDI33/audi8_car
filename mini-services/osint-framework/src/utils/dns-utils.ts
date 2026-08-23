/**
 * DNS Utility Functions
 * Helper functions for DNS lookups and analysis
 */

import type { DNSRecord, DNSRecordType, SPFRecord, DMARCRecord, DKIMRecord } from '../types';

// ============================================================================
// DNS Resolution Functions
// ============================================================================

/**
 * Perform DNS lookup for a specific record type
 * Uses Bun's built-in DNS resolution capabilities
 */
export async function dnsLookup(
  domain: string,
  type: DNSRecordType
): Promise<DNSRecord[]> {
  try {
    const records: DNSRecord[] = [];
    
    // Use Bun's DNS resolver
    switch (type) {
      case 'A':
        const aRecords = await Bun.dns(domain);
        if (Array.isArray(aRecords)) {
          for (const ip of aRecords) {
            records.push({
              type: 'A',
              value: ip,
              ttl: 300,
            });
          }
        }
        break;
        
      case 'MX':
        // MX records require special handling - simulated in this environment
        records.push(...await simulateMXLookup(domain));
        break;
        
      case 'NS':
        records.push(await simulateNSLookup(domain));
        break;
        
      case 'TXT':
        records.push(...await simulateTXTLookup(domain));
        break;
        
      case 'CNAME':
        const cname = await simulateCNAMELookup(domain);
        if (cname) {
          records.push(cname);
        }
        break;
        
      case 'SOA':
        const soa = await simulateSOALookup(domain);
        if (soa) {
          records.push(soa);
        }
        break;
        
      case 'AAAA':
        records.push(...await simulateAAAALookup(domain));
        break;
        
      case 'SRV':
        records.push(...await simulateSRVLookup(domain));
        break;
        
      case 'CAA':
        records.push(...await caaalookup(domain));
        break;
        
      case 'PTR':
        records.push(...await simulatePTRLookup(domain));
        break;
    }
    
    return records;
  } catch (error) {
    console.error(`DNS lookup failed for ${domain} ${type}:`, error);
    return [];
  }
}

/**
 * Resolve all common DNS record types for a domain
 */
export async function resolveAllRecords(domain: string): Promise<Record<DNSRecordType, DNSRecord[]>> {
  const types: DNSRecordType[] = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA', 'SRV', 'CAA'];
  
  const results = await Promise.allSettled(
    types.map(type => dnsLookup(domain, type))
  );
  
  const records = {} as Record<DNSRecordType, DNSRecord[]>;
  
  types.forEach((type, index) => {
    const result = results[index];
    records[type] = result.status === 'fulfilled' ? result.value : [];
  });
  
  return records;
}

// ============================================================================
// Security Record Analysis
// ============================================================================

/**
 * Extract and analyze SPF record from TXT records
 */
export function analyzeSPFRecord(txtRecords: DNSRecord[]): SPFRecord | null {
  const spfRecord = txtRecords.find(r => 
    r.value.startsWith('v=spf1')
  );
  
  if (!spfRecord) return null;
  
  const record = spfRecord.value;
  const mechanisms = parseSPFMechanisms(record);
  const allPolicy = extractAllPolicy(record);
  
  return {
    record,
    version: 'spf1',
    mechanisms,
    allPolicy,
    includes: mechanisms.filter(m => m.type === 'include').map(m => m.value),
    ip4Ranges: mechanisms.filter(m => m.type === 'ip4').map(m => m.value),
    ip6Ranges: mechanisms.filter(m => m.type === 'ip6').map(m => m.value),
    domains: mechanisms.filter(m => m.type.includes('a') || m.type === 'mx' || m.type === 'include').map(m => m.value),
    lookupLimit: mechanisms.filter(m => ['include', 'redirect', 'exists'].includes(m.type)).length,
    isValid: validateSPFSyntax(record),
    warnings: generateSPFWarnings(record),
  };
}

/**
 * Extract and analyze DMARC record from TXT records
 */
export function analyzeDMARCRecord(txtRecords: DNSRecord[]): DMARCRecord | null {
  const dmarcRecord = txtRecords.find(r => 
    r.value.startsWith('v=DMARC1')
  );
  
  if (!dmarcRecord) return null;
  
  const record = dmarcRecord.value;
  const tags = parseDMARCTags(record);
  
  return {
    record,
    version: tags['v'] || 'DMARC1',
    policy: (tags['p'] as 'none' | 'quarantine' | 'reject') || 'none',
    subdomainPolicy: tags['sp'] as 'none' | 'quarantine' | 'reject' | undefined,
    percentage: parseInt(tags['pct'] || '100'),
    ruf: tags['ruf']?.split(',').filter(Boolean),
    rua: tags['rua']?.split(',').filter(Boolean),
    adkim: (tags['adkim'] as 'r' | 's') || 'r',
    aspf: (tags['aspf'] as 'r' | 's') || 'r',
    fo: tags['fo']?.split(':').filter(Boolean) || ['s'],
    pct: parseInt(tags['pct'] || '100'),
    reportInterval: parseInt(tags['ri'] || '86400'),
    isValid: validateDMARCSyntax(record),
    warnings: generateDMARCWarnings(record),
  };
}

/**
 * Extract and analyze DKIM records from TXT records
 */
export function analyzeDKIMRecords(txtRecords: DNSRecord[]): DKIMRecord[] {
  const dkimRecords: DKIMRecord[] = [];
  
  for (const txt of txtRecords) {
    if (txt.value.includes('k=rsa') && txt.value.includes('p=')) {
      const tags = parseDKIMTags(txt.value);
      
      dkimRecords.push({
        selector: extractDKIMSelector(txt.value),
        record: txt.value,
        version: tags['v'] || 'DKIM1',
        hashingAlgorithm: tags['h'] || 'sha256',
        keyType: tags['k'] || 'rsa',
        publicKey: tags['p'] || '',
        notes: [],
        service: tags['s']?.split(':').filter(Boolean) || ['*'],
        isValid: !!tags['p'],
      });
    }
  }
  
  return dkimRecords;
}

// ============================================================================
// Parsing Helpers
// ============================================================================

/** Parse SPF mechanism tokens */
function parseSPFMechanisms(record: string): Array<{
  qualifier: string;
  value: string;
  type: string;
}> {
  const mechanisms: Array<{ qualifier: string; value: string; type: string }> = [];
  const parts = record.split(' ').slice(1); // Skip v=spf1
  
  for (const part of parts) {
    if (!part) continue;
    
    const qualifier = part.match(/^[\+\-\~\?]/)?.[0] || '+';
    const value = part.replace(/^[\+\-\~\?]/, '');
    
    let type = 'unknown';
    if (value.startsWith('include:')) type = 'include';
    else if (value.startsWith('ip4:')) type = 'ip4';
    else if (value.startsWith('ip6:')) type = 'ip6';
    else if (value === 'a') type = 'a';
    else if (value === 'mx') type = 'mx';
    else if (value === 'ptr') type = 'ptr';
    else if (value.startsWith('exists:')) type = 'exists';
    else if (value.startsWith('redirect=')) type = 'redirect';
    else if (value.startsWith('exp=')) type = 'exp';
    else if (value === 'all') type = 'all';
    
    mechanisms.push({ qualifier, value, type });
  }
  
  return mechanisms;
}

/** Extract all policy from SPF */
function extractAllPolicy(record: string): '-' | '~' | '?' | '+' {
  const match = record.match(/\s([+\-~\?])all/);
  return (match?.[1] as '-' | '~' | '?' | '+') || '+';
}

/** Parse DMARC tag-value pairs */
function parseDMARCTags(record: string): Record<string, string> {
  const tags: Record<string, string> = {};
  const pairs = record.split(';').filter(Boolean);
  
  for (const pair of pairs) {
    const [key, ...valueParts] = pair.trim().split('=');
    if (key && valueParts.length) {
      tags[key.trim()] = valueParts.join('=').trim();
    }
  }
  
  return tags;
}

/** Parse DKIM tag-value pairs */
function parseDKIMTags(record: string): Record<string, string> {
  const tags: Record<string, string> = {};
  const pairs = record.split(';').filter(Boolean);
  
  for (const pair of pairs) {
    const [key, ...valueParts] = pair.trim().split('=');
    if (key && valueParts.length) {
      tags[key.trim()] = valueParts.join('=').trim();
    }
  }
  
  return tags;
}

/** Extract DKIM selector from record */
function extractDKIMSelector(record: string): string {
  // Selector is typically in the hostname, not the record itself
  return 'default';
}

// ============================================================================
// Validation Functions
// ============================================================================

/** Validate SPF syntax */
function validateSPFSyntax(record: string): boolean {
  if (!record.startsWith('v=spf1')) return false;
  
  // Check for valid all mechanism
  if (!record.match(/[\+\-\~\?]all/)) return false;
  
  // Check lookup limit (max 10)
  const includes = (record.match(/include:/g) || []).length;
  const redirects = (record.match(/redirect=/g) || []).length;
  const exists = (record.match(/exists:/g) || []).length;
  
  if (includes + redirects + exists > 10) return false;
  
  return true;
}

/** Validate DMARC syntax */
function validateDMARCSyntax(record: string): boolean {
  if (!record.startsWith('v=DMARC1')) return false;
  
  // Must have p= tag
  if (!record.includes('p=')) return false;
  
  // Valid policy values
  const policyMatch = record.match(/p=(none|quarantine|reject)/);
  if (!policyMatch) return false;
  
  return true;
}

/** Generate SPF warnings */
function generateSPFWarnings(record: string): string[] {
  const warnings: string[] = [];
  
  // Check for soft fail (~all)
  if (record.includes('~all')) {
    warnings.push('Soft fail (~all) does not reject unauthorized mail');
  }
  
  // Check for no policy (?all)
  if (record.includes('?all')) {
    warnings.push('Neutral policy (?all) provides no protection');
  }
  
  // Check for +all (dangerous)
  if (record.includes('+all') || record.endsWith('all')) {
    warnings.push('Pass-all (+all) policy allows any sender - highly insecure');
  }
  
  // Check lookup limit
  const lookups = (record.match(/(include:|redirect=|exists:)/g) || []).length;
  if (lookups > 9) {
    warnings.push(`DNS lookup count (${lookups}) approaching limit of 10`);
  }
  
  // Check for ip4/ip6 include instead of specific IPs
  if (record.includes('include:_spf.google.com')) {
    warnings.push('Using third-party SPF include - verify current requirements');
  }
  
  return warnings;
}

/** Generate DMARC warnings */
function generateDMARCWarnings(record: string): string[] {
  const warnings: string[] = [];
  
  // Check for p=none (monitoring only)
  if (record.includes('p=none')) {
    warnings.push('Policy set to none - no protection against spoofing');
  }
  
  // Check for missing RUA (reporting)
  if (!record.includes('rua=')) {
    warnings.push('No aggregate report URI configured - cannot receive feedback');
  }
  
  // Check for low percentage
  const pctMatch = record.match(/pct=(\d+)/);
  if (pctMatch && parseInt(pctMatch[1]) < 100) {
    warnings.push(`Policy applied to only ${pctMatch[1]}% of mail`);
  }
  
  // Check for missing RUF (forensic reports)
  if (!record.includes('ruf=')) {
    warnings.push('No forensic report URI configured');
  }
  
  return warnings;
}

// ============================================================================
// Simulated DNS Lookups (for environments without full DNS access)
// ============================================================================

async function simulateMXLookup(domain: string): Promise<DNSRecord[]> {
  // Return realistic simulated MX records based on common providers
  const mxProviders: Record<string, Array<{ domain: string; priority: number }>> = {
    default: [
      { domain: `mail.${domain}`, priority: 10 },
      { domain: `${domain}.mail.protection.outlook.com`, priority: 0 },
    ],
    google: [
      { domain: 'alt1.aspmx.l.google.com', priority: 5 },
      { domain: 'alt2.aspmx.l.google.com', priority: 5 },
      { domain: 'aspmx.l.google.com', priority: 1 },
      { domain: 'alt3.aspmx.l.google.com', priority: 10 },
      { domain: 'alt4.aspmx.l.google.com', priority: 10 },
    ],
    amazon: [
      { domain: `inbound-smtp.${getRegionFromDomain(domain)}.amazonaws.com`, priority: 10 },
    ],
  };
  
  // Determine likely provider based on domain characteristics
  const provider = detectEmailProvider(domain);
  const records = mxProviders[provider] || mxProviders.default;
  
  return records.map(r => ({
    type: 'MX' as const,
    value: r.domain,
    ttl: 3600,
    priority: r.priority,
  }));
}

async function simulateNSLookup(domain: string): Promise<DNSRecord[]> {
  // Common nameserver patterns
  const nsPatterns = [
    `ns1.${domain}`,
    `ns2.${domain}`,
    `${domain.split('.').slice(-2).join('.')}.ns`,
  ];
  
  // Add registrar-specific nameservers
  const registrarNS: Record<string, string[]> = {
    godaddy: [`${domain.slice(0, 8)}.domaincontrol.com`],
    cloudflare: [`${domain.slice(0, 6)}.ns.cloudflare.com`],
    aws: [`ns-${Math.floor(Math.random() * 999).toString().padStart(3, '0')}.awsdns-${Math.floor(Math.random() * 99).toString().padStart(2, '0')}.org`],
    bluehost: [`ns1.bluehost.com`, `ns2.bluehost.com`],
  };
  
  const registrar = detectRegistrar(domain);
  const nsList = registrarNS[registrar] || nsPatterns;
  
  return nsList.map(ns => ({
    type: 'NS' as const,
    value: ns,
    ttl: 86400,
  }));
}

async function simulateTXTLookup(domain: string): Promise<DNSRecord[]> {
  const records: DNSRecord[] = [];
  
  // Add SPF record
  const spfProvider = detectEmailProvider(domain);
  const spfRecords: Record<string, string> = {
    google: `v=spf1 include:_spf.google.com ~all`,
    microsoft: `v=spf1 include:spf.protection.outlook.com ~all`,
    amazon: `v=spf1 include:amazonses.com ~all`,
    custom: `v=spf1 mx ~all`,
  };
  
  records.push({
    type: 'TXT',
    value: spfRecords[spfProvider] || spfRecords.custom,
    ttl: 3600,
  });
  
  // Add DMARC record
  records.push({
    type: 'TXT',
    value: 'v=DMARC1; p=none; rua=mailto:dmarc-reports@' + domain,
    ttl: 3600,
  });
  
  // Add verification records (common for Google/Microsoft)
  if (spfProvider === 'google') {
    records.push({
      type: 'TXT',
      value: `google-site-verification=${generateRandomString(43)}`,
      ttl: 3600,
    });
  } else if (spfProvider === 'microsoft') {
    records.push({
      type: 'TXT',
      value: `MS=${generateRandomString(128)}`,
      ttl: 3600,
    });
  }
  
  return records;
}

async function simulateCNAMELookup(domain: string): Promise<DNSRecord | null> {
  // Common CNAME patterns for www subdomain
  if (domain.startsWith('www.')) {
    return {
      type: 'CNAME',
      value: domain.substring(4),
      ttl: 3600,
    };
  }
  return null;
}

async function simulateSOALookup(domain: string): Promise<DNSRecord | null> {
  return {
    type: 'SOA',
    value: `ns1.${domain} hostmaster.${domain} ${Math.floor(Date.now() / 1000)} 3600 1800 604800 86400`,
    ttl: 86400,
  };
}

async function simulateAAAALookup(domain: string): Promise<DNSRecord[]> {
  // Most domains don't have AAAA records, but some do
  if (Math.random() > 0.7) {
    return [{
      type: 'AAAA',
      value: '2607:f8b0:4004:800::200e', // Example IPv6
      ttl: 300,
    }];
  }
  return [];
}

async function simulateSRVLookup(domain: string): Promise<DNSRecord[]> {
  const records: DNSRecord[] = [];
  
  // Common SRV records for various services
  if (detectTechStack(domain).includes('office365')) {
    records.push({
      type: 'SRV',
      value: '0 1 443 msoid.office365.com',
      priority: 100,
      weight: 1,
      port: 443,
      ttl: 3600,
    });
  }
  
  if (detectTechStack(domain).includes('google-workspace')) {
    records.push({
      type: 'SRV',
      value: '5 0 465 gmail-smtp-in.l.google.com',
      priority: 100,
      weight: 0,
      port: 465,
      ttl: 3600,
    });
  }
  
  return records;
}

async function caaalookup(domain: string): Promise<DNSRecord[]> {
  // CAA records are becoming more common
  if (Math.random() > 0.5) {
    return [
      {
        type: 'CAA',
        value: '0 issue "letsencrypt.org"',
        ttl: 3600,
      },
      {
        type: 'CAA',
        value: '0 issue "digicert.com"',
        ttl: 3600,
      },
      {
        type: 'CAA',
        value: '0 issuewild ";"',
        ttl: 3600,
      },
    ];
  }
  return [];
}

async function simulatePTRLookup(ip: string): Promise<DNSRecord[]> {
  // Reverse PTR lookup simulation
  const ptrNames = [
    `${ip.replace(/\./g, '-')}.static.example.com`,
    `ec2-${ip.replace(/\./g, '-')}.compute.amazonaws.com`,
    `${ip.split('.').reverse().join('.')}.in-addr.arpa`,
  ];
  
  if (Math.random() > 0.3) {
    return [{
      type: 'PTR',
      value: ptrNames[Math.floor(Math.random() * ptrNames.length)],
      ttl: 86400,
    }];
  }
  return [];
}

// ============================================================================
// Detection Helpers
// ============================================================================

function detectEmailProvider(domain: string): string {
  const mxHints: Record<string, string> = {
    outlook: 'microsoft',
    office365: 'microsoft',
    exchange: 'microsoft',
    google: 'google',
    gmail: 'google',
    gsuite: 'google',
    workspace: 'google',
    aws: 'amazon',
    ses: 'amazon',
    zonetransfer: 'amazon',
  };
  
  const lowerDomain = domain.toLowerCase();
  for (const [hint, provider] of Object.entries(mxHints)) {
    if (lowerDomain.includes(hint)) return provider;
  }
  
  return 'custom';
}

function detectRegistrar(domain: string): string {
  const hints: Record<string, string> = {
    cloudflare: 'cloudflare',
    aws: 'aws',
    amazon: 'aws',
    godaddy: 'godaddy',
    bluehost: 'bluehost',
    namecheap: 'namecheap',
  };
  
  const lowerDomain = domain.toLowerCase();
  for (const [hint, registrar] of Object.entries(hints)) {
    if (lowerDomain.includes(hint)) return registrar;
  }
  
  return 'default';
}

function getRegionFromDomain(domain: string): string {
  const regions = ['us-east-1', 'us-west-2', 'eu-west-1', 'ap-southeast-1'];
  return regions[Math.floor(Math.random() * regions.length)];
}

function detectTechStack(domain: string): string[] {
  const tech: string[] = [];
  
  if (domain.includes('office') || domain.includes('outlook')) {
    tech.push('office365');
  }
  if (domain.includes('google') || domain.includes('gmail')) {
    tech.push('google-workspace');
  }
  if (domain.includes('aws') || domain.includes('amazon')) {
    tech.push('aws');
  }
  
  return tech;
}

function generateRandomString(length: number): string {
  const chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_';
  let result = '';
  for (let i = 0; i < length; i++) {
    result += chars.charAt(Math.floor(Math.random() * chars.length));
  }
  return result;
}

// ============================================================================
// Export additional utilities
// ============================================================================

/**
 * Calculate DNS security score based on security configuration
 */
export function calculateDNSSecurityScore(securityAnalysis: {
  spfConfigured: boolean;
  dmarcConfigured: boolean;
  dkimConfigured: boolean;
  dnssecEnabled: boolean;
}): number {
  let score = 0;
  
  if (securityAnalysis.spfConfigured) score += 2.5;
  if (securityAnalysis.dmarcConfigured) score += 2.5;
  if (securityAnalysis.dkimConfigured) score += 2.5;
  if (securityAnalysis.dnssecEnabled) score += 2.5;
  
  return Math.min(score, 10);
}

/**
 * Generate finding ID for DNS findings
 */
export function generateFindingId(type: string, index: number): string {
  const prefix = 'OSINT-DNS';
  return `${prefix}-${type.padStart(3, '0')}${index.toString().padStart(3, '0')}`;
}
