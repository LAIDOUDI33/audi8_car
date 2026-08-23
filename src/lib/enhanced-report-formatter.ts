/**
 * Enhanced Report Formatter for SECURITI Security Audit Platform
 * 
 * Generates professional, detailed ASCII-style reports for all 30+ security tools
 * Format inspired by enterprise security scanners (Nmap, Nessus, Burp Suite)
 * 
 * @description Each report includes:
 * - Professional ASCII header with tool name
 * - Target information
 * - Detailed findings organized by category
 * - Technical evidence (PoC payloads, response data)
 * - Summary section with key metrics
 * - Remediation recommendations
 */

export interface ReportSection {
  title: string;
  content: string | string[];
  type?: 'table' | 'list' | 'text' | 'code' | 'warning' | 'info' | 'critical';
}

export interface EnhancedReport {
  toolName: string;
  toolType: string;
  target: string;
  timestamp: string;
  executionTime: number;
  mode: 'real' | 'simulation';
  sections: ReportSection[];
  summary: Record<string, any>;
  rawEvidence?: string;
}

// ============================================================================
// ASCII FORMATTING HELPERS
// ============================================================================

const LINE_WIDTH = 65;
const DOUBLE_LINE = '='.repeat(LINE_WIDTH);
const SINGLE_LINE = '-'.repeat(LINE_WIDTH);
const DOT_LINE = '·'.repeat(LINE_WIDTH);

function centerText(text: string, width: number = LINE_WIDTH): string {
  const padding = Math.max(0, (width - text.length) / 2);
  return ' '.repeat(Math.floor(padding)) + text + ' '.repeat(Math.ceil(padding));
}

function formatHeader(title: string): string {
  return `${DOUBLE_LINE}\n${centerText(title)}\n${DOUBLE_LINE}`;
}

function formatSection(title: string): string {
  return `\n${SINGLE_LINE}\n${title}\n${SINGLE_LINE}`;
}

function formatSubSection(title: string): string {
  return `\n[${title}]`;
}

function formatKeyValue(key: string, value: string | number | boolean, indent: number = 0): string {
  const prefix = ' '.repeat(indent);
  const paddedKey = key.padEnd(25 - indent);
  return `${prefix}${paddedKey}: ${value}`;
}

function formatTableRow(cells: string[], widths: number[]): string {
  return cells.map((cell, i) => cell.padEnd(widths[i])).join(' │ ');
}

function severityColor(severity: string): { symbol: string; label: string } {
  switch (severity.toLowerCase()) {
    case 'critical': return { symbol: '⚠', label: '[CRITICAL]' };
    case 'high': return { symbol: '🔴', label: '[HIGH]' };
    case 'medium': return { symbol: '🟡', label: '[MEDIUM]' };
    case 'low': return { symbol: '🟢', label: '[LOW]' };
    case 'info': return { symbol: 'ℹ', label: '[INFO]' };
    default: return { symbol: '•', label: `[${severity.toUpperCase()}]` };
  }
}

// ============================================================================
// DNS ENUMERATION REPORT
// ============================================================================

export function generateDNSEnumerationReport(data: any): EnhancedReport {
  const records = data.records || {};
  const sections: ReportSection[] = [];

  // Header Section
  sections.push({
    title: 'DNS Enumeration Results',
    content: `Target Domain : ${data.domain || data.target}
Scan Time     : ${data.timestamp}
Execution Time: ${data.executionTime}ms
Mode          : ${data.mode || 'real'}`,
    type: 'text'
  });

  // A Records Section
  const aRecords = records.A || [];
  sections.push({
    title: 'A Record (IPv4 Addresses)',
    content: aRecords.length > 0 
      ? aRecords.map((r: any) => `${data.target?.padEnd(20)} -> ${r.value} (TTL: ${r.ttl}s)`).join('\n')
      : 'No A records found',
    type: aRecords.length > 0 ? 'list' : 'info'
  });

  // AAAA Records Section
  const aaaaRecords = records.AAAA || [];
  sections.push({
    title: 'AAAA Record (IPv6 Addresses)',
    content: aaaaRecords.length > 0
      ? aaaaRecords.map((r: any) => `${data.target?.padEnd(20)} -> ${r.value}`).join('\n')
      : 'No IPv6 address found',
    type: aaaaRecords.length > 0 ? 'list' : 'info'
  });

  // MX Records Section
  const mxRecords = records.MX || [];
  sections.push({
    title: 'MX Record (Mail Servers)',
    content: mxRecords.length > 0
      ? mxRecords.map((r: any) => `${r.exchange?.padEnd(30)} Priority: ${r.priority}`).join('\n')
      : 'No mail servers configured',
    type: mxRecords.length > 0 ? 'list' : 'warning'
  });

  // NS Records Section
  const nsRecords = records.NS || [];
  sections.push({
    title: 'NS Records (Name Servers)',
    content: nsRecords.length > 0
      ? nsRecords.map((ns: string) => ns.padEnd(35)).join('\n')
      : 'No nameservers found',
    type: 'list'
  });

  // TXT Records Section
  const txtRecords = records.TXT || [];
  sections.push({
    title: 'TXT Records',
    content: txtRecords.length > 0
      ? txtRecords.map((r: any) => r.value || r).join('\n')
      : 'No TXT records found',
    type: txtRecords.some((r: any) => (r.value || r).includes('spf')) ? 'info' : 'text'
  });

  // CNAME Records
  const cnameRecords = records.CNAME || [];
  if (cnameRecords.length > 0) {
    sections.push({
      title: 'CNAME Records',
      content: cnameRecords.map((r: any) => `${r.alias} -> ${r.target}`).join('\n'),
      type: 'list'
    });
  }

  // SOA Record
  if (records.SOA) {
    const soa = records.SOA;
    sections.push({
      title: 'SOA Record (Start of Authority)',
      content: [
        `Primary Nameserver : ${soa.mname}`,
        `Responsible Email   : ${soa.rname}`,
        `Serial Number       : ${soa.serial}`,
        `Refresh Interval    : ${soa.refresh}s (${(soa.refresh / 60).toFixed(1)} min)`,
        `Retry Interval      : ${soa.retry}s (${(soa.retry / 60).toFixed(1)} min)`,
        `Expire Time         : ${soa.expire}s (${(soa.expire / 86400).toFixed(1)} days)`,
        `Minimum TTL         : ${soa.minimum}s (${(soa.minimum / 60).toFixed(1)} min)`,
      ].join('\n'),
      type: 'text'
    });
  }

  // Subdomains Found
  if (data.subdomains && data.subdomains.length > 0) {
    sections.push({
      title: 'Subdomains Discovered',
      content: data.subdomains.map((s: any) => {
        const status = s.status === 200 ? '✓ Active' : `⚠ ${s.status}`;
        return `${s.subdomain?.padEnd(35)} [${status}]`;
      }).join('\n'),
      type: 'list'
    });
  }

  // Security Checks
  if (data.securityChecks) {
    const checks = data.securityChecks;
    sections.push({
      title: 'DNS Security Analysis',
      content: [
        `SPF Record       : ${checks.spfPresent ? '✓ CONFIGURED' : '✗ MISSING'} ${checks.spfPresent ? '(Email spoofing protection enabled)' : '(Recommended: Add SPF record)'}`,
        `DMARC Record     : ${checks.dmarcPresent ? '✓ CONFIGURED' : '✗ MISSING'} ${checks.dmarcPresent ? '(Domain authentication active)' : '(Recommended: Add DMARC policy)'}`,
        `DNSSEC           : ${checks.dnssec === true ? '✓ ENABLED' : checks.dnssec === false ? '✗ DISABLED' : '? UNKNOWN'}`,
        `Zone Transfer    : ${checks.zoneTransfer === 'blocked' ? '✓ BLOCKED' : '⚠ VULNERABLE'}`,
      ].join('\n'),
      type: checks.dmarcPresent === false ? 'warning' : 'info'
    });
  }

  // Summary
  const summary = {
    ipv4Address: aRecords[0]?.value || 'N/A',
    ipv6Address: aaaaRecords[0]?.value || 'None',
    mailServer: mxRecords[0]?.exchange || 'None',
    dnsProvider: detectDNSProvider(nsRecords),
    subdomainCount: data.subdomains?.length || 0,
    spfConfigured: data.securityChecks?.spfPresent || false,
    dmarcConfigured: data.securityChecks?.dmarcPresent || false,
    securityScore: calculateDNSScore(data),
  };

  sections.push({
    title: 'Summary',
    content: [
      ``,
      `IPv4 Address   : ${summary.ipv4Address}`,
      `IPv6 Address   : ${summary.ipv6Address}`,
      `Mail Server    : ${summary.mailServer}`,
      `DNS Provider   : ${summary.dnsProvider}`,
      `Subdomains     : ${summary.subdomainCount}`,
      `Security Score : ${summary.securityScore}/100`,
    ].join('\n'),
    type: 'info'
  });

  return {
    toolName: 'dns-enumerator',
    toolType: 'Reconnaissance',
    target: data.target,
    timestamp: data.timestamp,
    executionTime: data.executionTime,
    mode: data.mode || 'real',
    sections,
    summary,
  };
}

function detectDNSProvider(nsRecords: string[]): string {
  const nsStr = nsRecords.join(' ').toLowerCase();
  if (nsStr.includes('cloudflare') || nsStr.includes('cf')) return 'Cloudflare';
  if (nsStr.includes('awsdns') || nsStr.includes('amazon')) return 'Amazon Route 53';
  if (nsStr.includes('google')) return 'Google Cloud DNS';
  if (nsStr.includes('azure') || nsStr.includes('microsoft')) return 'Azure DNS';
  if (nsStr.includes('godaddy')) return 'GoDaddy';
  if (nsStr.includes('namecheap')) return 'NameCheap';
  if (nsStr.includes('dynadot')) return 'Dynadot';
  return nsRecords[0] || 'Unknown';
}

function calculateDNSScore(data: any): number {
  let score = 50;
  if (data.securityChecks?.spfPresent) score += 15;
  if (data.securityChecks?.dmarcPresent) score += 20;
  if (data.securityChecks?.dnssec === true) score += 15;
  if (data.securityChecks?.zoneTransfer === 'blocked') score += 10;
  // Penalize for missing basics
  if (!data.records?.MX?.length) score -= 10;
  return Math.min(100, Math.max(0, score));
}

// ============================================================================
// TLS/SSL CERTIFICATE REPORT
// ============================================================================

export function generateTLSReport(data: any): EnhancedReport {
  const cert = data.certificate || {};
  const headers = data.securityHeaders || {};
  const sections: ReportSection[] = [];

  sections.push({
    title: 'TLS/SSL Certificate Analysis',
    content: `Target URL     : ${data.target}
Scan Time      : ${data.timestamp}
Execution Time : ${data.executionTime}ms
Mode           : ${data.mode || 'real'}`,
    type: 'text'
  });

  // TLS Configuration
  sections.push({
    title: 'TLS Configuration',
    content: [
      `Protocol Version : ${data.tlsVersion || 'N/A'}`,
      `Cipher Suite     : ${data.cipherSuite || 'N/A'}`,
      `Server Software  : ${data.server || 'Unknown'}`,
      `HTTP Status      : ${data.statusCode || 'N/A'}`,
    ].join('\n'),
    type: 'text'
  });

  // Certificate Details
  sections.push({
    title: 'Certificate Information',
    content: [
      `Issuer            : ${cert.issuer || 'Unknown'}`,
      `Subject           : ${cert.subject || data.target}`,
      `Valid From        : ${cert.validFrom || 'Unknown'}`,
      `Valid Until       : ${cert.validTo || cert.validUntil || 'Unknown'}`,
      `Grade             : ${cert.grade || 'Calculating...'}`,
      ``,
      `Fingerprint (SHA-256): ${(cert.fingerprints?.sha256 || 'N/A').substring(0, 50)}...`,
    ].join('\n'),
    type: cert.grade?.includes('A') ? 'info' : 'warning'
  });

  // Certificate Expiry Check
  if (cert.validUntil || cert.validTo) {
    const expiryDate = new Date(cert.validUntil || cert.validTo);
    const daysUntilExpiry = Math.ceil((expiryDate.getTime() - Date.now()) / (1000 * 60 * 60 * 24));
    
    if (daysUntilExpiry < 30) {
      sections.push({
        title: '⚠ Certificate Expiry Warning',
        content: `Certificate will expire in ${daysUntilExpiry} days (${expiryDate.toDateString()})\nImmediate renewal recommended!`,
        type: 'critical'
      });
    } else if (daysUntilExpiry < 90) {
      sections.push({
        title: 'Certificate Expiry Notice',
        content: `Certificate will expire in ${daysUntilExpiry} days\nPlan renewal within the next month.`,
        type: 'warning'
      });
    }
  }

  // Security Headers Assessment
  sections.push({
    title: 'Security Headers Assessment',
    content: [
      `HSTS (HTTP Strict Transport Security) : ${headers.hsts ? '✓ PRESENT' : '✗ MISSING'}`,
      `X-Content-Type-Options                : ${headers.xContentTypeOptions ? '✓ PRESENT' : '✗ MISSING'}`,
      `X-Frame Options                       : ${headers.xFrameOptions ? '✓ PRESENT' : '✗ MISSING'}`,
      `Content-Security-Policy               : ${headers.contentSecurityPolicy ? '✓ PRESENT' : '✗ MISSING'}`,
    ].join('\n'),
    type: (!headers.hsts || !headers.contentSecurityPolicy) ? 'warning' : 'info'
  });

  // Weaknesses
  const weaknesses = cert.weaknesses || [];
  if (weaknesses.length > 0) {
    sections.push({
      title: 'Identified Weaknesses',
      content: weaknesses.map((w: string) => `⚠ ${w}`).join('\n'),
      type: 'warning'
    });
  }

  // Recommendations
  const recommendations = data.recommendations || [];
  if (recommendations.length > 0) {
    sections.push({
      title: 'Recommendations',
      content: recommendations.map((r: string) => `→ ${r}`).join('\n'),
      type: 'info'
    });
  }

  // Summary
  const grade = cert.grade || 'C';
  const summary = {
    tlsVersion: data.tlsVersion,
    cipherSuite: data.cipherSuite,
    issuer: cert.issuer || 'Unknown',
    validUntil: cert.validTo || cert.validUntil || 'Unknown',
    grade,
    headerScore: [headers.hsts, headers.xContentTypeOptions, headers.xFrameOptions, headers.contentSecurityPolicy].filter(Boolean).length * 25,
    overallSecurity: grade.includes('A') ? 'Excellent' : grade.includes('B') ? 'Good' : grade.includes('C') ? 'Fair' : 'Poor',
  };

  sections.push({
    title: 'Summary',
    content: [
      ``,
      `TLS Version      : ${summary.tlsVersion}`,
      `Cipher Suite     : ${summary.cipherSuite}`,
      `Certificate Issuer: ${summary.issuer}`,
      `Certificate Grade: ${summary.grade}`,
      `Header Score     : ${summary.headerScore}/100`,
      `Overall Security : ${summary.overallSecurity}`,
    ].join('\n'),
    type: 'info'
  });

  return {
    toolName: 'tls-analyzer',
    toolType: 'SSL/TLS Analysis',
    target: data.target,
    timestamp: data.timestamp,
    executionTime: data.executionTime,
    mode: data.mode || 'real',
    sections,
    summary,
  };
}

// ============================================================================
// PORT SCANNER REPORT
// ============================================================================

export function generatePortScanReport(data: any): EnhancedReport {
  const results = data.results || {};
  const openPorts = results.openPorts || [];
  const sections: ReportSection[] = [];

  sections.push({
    title: 'Port Scan Results',
    content: `Target Host    : ${results.target || data.target}
Scan Time      : ${data.timestamp}
Execution Time : ${data.executionTime}ms
Mode           : ${data.mode || 'real'}
Scan Type      : TCP Connect Scan`,
    type: 'text'
  });

  // Open Ports Table
  if (openPorts.length > 0) {
    const portWidths = [8, 18, 10, 8, 15, 12];
    const headerRow = formatTableRow(['PORT', 'SERVICE', 'PROTOCOL', 'STATE', 'PRODUCT', 'VERSION'], portWidths);
    const separator = '-'.repeat(60);
    
    const portRows = openPorts.map(p => 
      formatTableRow([
        String(p.port).padStart(5),
        (p.service || 'unknown').padEnd(16),
        (p.protocol || 'tcp').padEnd(8),
        (p.state || 'open').padEnd(6),
        (p.product || 'unknown').padEnd(13),
        (p.version || '-').padEnd(10)
      ], portWidths)
    ).join('\n');

    sections.push({
      title: 'Open Ports Discovered',
      content: `${headerRow}\n${'-'.repeat(60)}\n${portRows}`,
      type: openPorts.some((p: any) => [3306, 5432, 27017, 1433].includes(p.port)) ? 'critical' : 'info'
    });

    // Critical Port Warnings
    const criticalPorts = openPorts.filter((p: any) => [3306, 5432, 27017, 1433, 22, 21].includes(p.port));
    if (criticalPorts.length > 0) {
      sections.push({
        title: '⚠ Sensitive Ports Exposed',
        content: criticalPorts.map(p => {
          const risk = getPortRisk(p.port);
          return `  Port ${p.port}/${p.service}: ${risk}`;
        }).join('\n'),
        type: 'critical'
      });
    }
  } else {
    sections.push({
      title: 'Open Ports',
      content: 'No open ports detected or host unreachable',
      type: 'info'
    });
  }

  // Scan Statistics
  sections.push({
    title: 'Scan Statistics',
    content: [
      `Total Ports Scanned : ${results.totalPortsScanned || 1000}`,
      `Open Ports Found    : ${results.totalOpenPorts || openPorts.length}`,
      `Filtered Ports      : ${Math.max(0, (results.totalPortsScanned || 1000) - (results.totalOpenPorts || openPorts.length))}`,
      `Scan Duration       : ${results.scanDuration || ((data.executionTime || 0) / 1000).toFixed(2) + 's'}`,
    ].join('\n'),
    type: 'text'
  });

  // Service Banner Details
  const portsWithBanners = openPorts.filter((p: any) => p.product && p.product !== 'unknown');
  if (portsWithBanners.length > 0) {
    sections.push({
      title: 'Service Banner Details',
      content: portsWithBanners.map(p => 
        `Port ${p.port}: ${p.product}${p.version ? ' v' + p.version : ''}`
      ).join('\n'),
      type: 'text'
    });
  }

  // Recommendations
  const recommendations = data.recommendations || generatePortRecommendations(openPorts);
  sections.push({
    title: 'Security Recommendations',
    content: recommendations.map(r => `→ ${r}`).join('\n'),
    type: 'info'
  });

  // Summary
  const summary = {
    totalScanned: results.totalPortsScanned || 1000,
    totalOpen: results.totalOpenPorts || openPorts.length,
    criticalPorts: openPorts.filter((p: any) => [3306, 5432, 27017, 1433].includes(p.port)).length,
    webServers: openPorts.filter((p: any) => [80, 443, 8080, 8443].includes(p.port)).length,
    databaseServers: openPorts.filter((p: any) => [3306, 5432, 27017, 1433].includes(p.port)).length,
    riskLevel: assessPortRisk(openPorts),
  };

  sections.push({
    title: 'Summary',
    content: [
      ``,
      `Host Target       : ${results.target || data.target}`,
      `Ports Scanned     : ${summary.totalScanned}`,
      `Open Ports        : ${summary.totalOpen}`,
      `Web Services      : ${summary.webServers}`,
      `Database Services : ${summary.databaseServers}`,
      `Risk Level        : ${summary.riskLevel}`,
    ].join('\n'),
    type: 'info'
  });

  return {
    toolName: 'port-scanner',
    toolType: 'Network Scanning',
    target: data.target,
    timestamp: data.timestamp,
    executionTime: data.executionTime,
    mode: data.mode || 'real',
    sections,
    summary,
  };
}

function getPortRisk(port: number): string {
  const risks: Record<number, string> = {
    21: 'FTP - Unencrypted file transfer, potential data exposure',
    22: 'SSH - Ensure strong key-based auth, disable password login',
    23: 'Telnet - UNENCRYPTED protocol, use SSH instead',
    25: 'SMTP - Mail server, verify relay is disabled',
    3306: 'MySQL Database - Should NOT be public facing!',
    5432: 'PostgreSQL Database - Should NOT be public facing!',
    27017: 'MongoDB Database - Should NOT be public facing!',
    1433: 'MSSQL Database - Should NOT be public facing!',
    3389: 'RDP - Remote Desktop, brute force target',
    8080: 'HTTP Alt - Verify this should be exposed',
  };
  return risks[port] || 'Review necessity of exposure';
}

function generatePortRecommendations(openPorts: any[]): string[] {
  const recs: string[] = ['Close unnecessary ports to reduce attack surface'];
  
  if (openPorts.some(p => p.port === 21)) recs.push('Disable FTP, use SFTP/SCP instead');
  if (openPorts.some(p => [3306, 5432, 27017, 1433].includes(p.port))) {
    recs.push('CRITICAL: Database ports should NEVER be exposed to internet');
    recs.push('Use VPN or bastion host for database access');
  }
  if (openPorts.some(p => p.port === 22)) {
    recs.push('SSH: Use key-based authentication only');
    recs.push('Consider changing default port (security through obscurity)');
  }
  if (openPorts.some(p => p.port === 80 && !openPorts.some(p2 => p2.port === 443))) {
    recs.push('Enable HTTPS (port 443) and redirect HTTP');
  }
  
  return recs;
}

function assessPortRisk(openPorts: any[]): string {
  const criticalCount = openPorts.filter(p => [3306, 5432, 27017, 1433, 23, 445, 135].includes(p.port)).length;
  if (criticalCount > 0) return 'CRITICAL';
  if (openPorts.length > 10) return 'HIGH';
  if (openPorts.length > 5) return 'MEDIUM';
  return 'LOW';
}

// ============================================================================
// SECURITY HEADERS REPORT
// ============================================================================

export function generateHeadersReport(data: any): EnhancedReport {
  const headers = data.headers || {};
  const findings = data.findings || [];
  const sections: ReportSection[] = [];

  sections.push({
    title: 'Security Headers Analysis',
    content: `Target URL     : ${data.target}
Scan Time      : ${data.timestamp}
Execution Time : ${data.executionTime}ms
Mode           : ${data.mode || 'real'}`,
    type: 'text'
  });

  // Headers Status Table
  const headerEntries = Object.entries(headers);
  if (headerEntries.length > 0) {
    const headerRows = headerEntries.map(([name, value]) => {
      const status = value ? '✓' : '✗';
      const displayValue = value ? (typeof value === 'object' ? (value as any).value : String(value)).substring(0, 50) : 'NOT SET';
      return `${status} ${name.padEnd(35)} ${displayValue}`;
    }).join('\n');

    sections.push({
      title: 'Headers Status',
      content: headerRows,
      type: findings.length > 3 ? 'warning' : 'info'
    });
  }

  // Detailed Findings
  if (findings.length > 0) {
    const findingDetails = findings.map(f => {
      const sev = severityColor(f.severity || 'medium');
      return `${sev.label} ${f.header || f.id}\n    Issue: ${f.recommendation || f.description || 'See details'}`;
    }).join('\n\n');

    sections.push({
      title: 'Detailed Findings',
      content: findingDetails,
      type: findings.some(f => f.severity === 'high' || f.severity === 'critical') ? 'critical' : 'warning'
    });
  }

  // Score Breakdown
  sections.push({
    title: 'Security Score Breakdown',
    content: [
      `Overall Score     : ${data.score || 0}/100`,
      `Headers Checked   : ${data.totalChecked || findings.length + (headerEntries.length - findings.length)}`,
      `Headers Present   : ${data.implementedCount || headerEntries.filter(([_, v]) => v).length}`,
      `Headers Missing   : ${findings.length}`,
      ``,
      `Grade             : ${((data.score || 0) >= 90 ? 'A' : (data.score || 0) >= 70 ? 'B' : (data.score || 0) >= 50 ? 'C' : 'F')}`,
    ].join('\n'),
    type: (data.score || 0) < 50 ? 'critical' : (data.score || 0) < 70 ? 'warning' : 'info'
  });

  // Recommendations
  if (data.recommendations?.length > 0) {
    sections.push({
      title: 'Remediation Recommendations',
      content: data.recommendations.map((r: string) => `→ ${r}`).join('\n'),
      type: 'info'
    });
  }

  // Summary
  const summary = {
    score: data.score || 0,
    grade: (data.score || 0) >= 90 ? 'A' : (data.score || 0) >= 70 ? 'B' : (data.score || 0) >= 50 ? 'C' : 'F',
    implemented: data.implementedCount || 0,
    missing: findings.length,
    criticalIssues: findings.filter(f => f.severity === 'high' || f.severity === 'critical').length,
    riskLevel: (data.score || 0) >= 80 ? 'Low' : (data.score || 0) >= 50 ? 'Medium' : 'High',
  };

  sections.push({
    title: 'Summary',
    content: [
      ``,
      `Security Score    : ${summary.score}/100 (Grade: ${summary.grade})`,
      `Headers Implemented: ${summary.implemented}`,
      `Headers Missing    : ${summary.missing}`,
      `Critical Issues    : ${summary.criticalIssues}`,
      `Risk Level        : ${summary.riskLevel}`,
    ].join('\n'),
    type: 'info'
  });

  return {
    toolName: 'headers-scanner',
    toolType: 'Security Configuration',
    target: data.target,
    timestamp: data.timestamp,
    executionTime: data.executionTime,
    mode: data.mode || 'real',
    sections,
    summary,
  };
}

// ============================================================================
// SQL INJECTION REPORT
// ============================================================================

export function generateSQLInjectionReport(data: any): EnhancedReport {
  const vulnerabilities = data.vulnerabilities || [];
  const summary = data.summary || {};
  const sections: ReportSection[] = [];

  sections.push({
    title: 'SQL Injection Vulnerability Scan',
    content: `Target URL     : ${data.target}
Scan Time      : ${data.timestamp}
Execution Time : ${data.executionTime}ms
Mode           : ${data.mode || 'real'}
Scan Type      : Automated SQL Injection Testing`,
    type: 'text'
  });

  // Vulnerability Details
  if (vulnerabilities.length > 0 && !(vulnerabilities.length === 1 && vulnerabilities[0].id === 'SQLI-INFO')) {
    sections.push({
      title: 'Vulnerabilities Detected',
      content: vulnerabilities.map(v => {
        const sev = severityColor(v.severity);
        return `
${sev.symbol} ${sev.label} ${v.id}
├── Parameter  : ${v.parameter}
├── Payload    : ${v.payload}
├── Type       : ${v.type}
├── CWE        : ${v.cwe}
├── OWASP      : ${v.owasp}
├── Confidence : ${v.confidence}
├── PoC URL    : ${v.poc || 'N/A'}
├── Impact     : ${v.impact}
└── Fix        : ${v.remediation}`;
      }).join('\n'),
      type: vulnerabilities.some(v => v.severity === 'critical') ? 'critical' : 'warning'
    });
  } else {
    sections.push({
      title: 'Scan Result',
      content: `✓ No immediate SQL injection vulnerabilities confirmed.\n\nNote: Automated scanning cannot detect all vulnerabilities.\nManual penetration testing recommended for complete assessment.`,
      type: 'info'
    });
  }

  // Test Statistics
  sections.push({
    title: 'Test Statistics',
    content: [
      `Endpoints Tested   : ${summary.testedEndpoints || 'N/A'}`,
      `Vulnerable         : ${summary.vulnerable || 0}`,
      `Safe               : ${summary.safe || 'N/A'}`,
      `Payloads Tested    : ${summary.payloadsTested || 'N/A'}`,
      `Techniques Used    : Error-based, Union-based, Boolean-blind, Time-blind, Stacked queries`,
    ].join('\n'),
    type: 'text'
  });

  // Tested Payloads Reference
  sections.push({
    title: 'Payloads Used in This Scan',
    content: [
      "1. ' (Single Quote - Error based)",
      "2. ' OR '1'='1 (Authentication Bypass)",
      "3. ' UNION SELECT NULL-- (Union Based)",
      "4. ; DROP TABLE users-- (Stacked Query)",
      "5. @@version extraction (Error Based MSSQL)",
      "6. ' AND SLEEP(5)-- (Time Blind)",
    ].map(p => `  ${p}`).join('\n'),
    type: 'code'
  });

  // Recommendations
  if (data.recommendations?.length > 0) {
    sections.push({
      title: 'Remediation Recommendations',
      content: data.recommendations.map(r => `→ ${r}`).join('\n'),
      type: 'info'
    });
  }

  // Summary
  const scanSummary = {
    totalVulnerabilities: vulnerabilities.filter(v => v.id !== 'SQLI-INFO').length,
    criticalCount: vulnerabilities.filter(v => v.severity === 'critical').length,
    highCount: vulnerabilities.filter(v => v.severity === 'high').length,
    endpointsTested: summary.testedEndpoints || 0,
    payloadsTested: summary.payloadsTested || 0,
    riskLevel: vulnerabilities.some(v => v.severity === 'critical') ? 'CRITICAL' : 
               vulnerabilities.length > 2 ? 'HIGH' : 
               vulnerabilities.length > 0 ? 'MEDIUM' : 'LOW',
  };

  sections.push({
    title: 'Summary',
    content: [
      ``,
      `Target URL         : ${data.target}`,
      `Vulnerabilities    : ${scanSummary.totalVulnerabilities}`,
      `Critical Issues    : ${scanSummary.criticalCount}`,
      `High Severity      : ${scanSummary.highCount}`,
      `Endpoints Tested   : ${scanSummary.endpointsTested}`,
      `Payloads Tested    : ${scanSummary.payloadsTested}`,
      `Risk Level         : ${scanSummary.riskLevel}`,
    ].join('\n'),
    type: 'info'
  });

  return {
    toolName: 'sqli-scanner',
    toolType: 'Vulnerability Scanner',
    target: data.target,
    timestamp: data.timestamp,
    executionTime: data.executionTime,
    mode: data.mode || 'real',
    sections,
    summary: scanSummary,
  };
}

// ============================================================================
// XSS SCANNER REPORT
// ============================================================================

export function generateXSSReport(data: any): EnhancedReport {
  const vulnerabilities = data.vulnerabilities || [];
  const summary = data.summary || {};
  const sections: ReportSection[] = [];

  sections.push({
    title: 'Cross-Site Scripting (XSS) Vulnerability Scan',
    content: `Target URL     : ${data.target}
Scan Time      : ${data.timestamp}
Execution Time : ${data.executionTime}ms
Mode           : ${data.mode || 'real'}
Scan Type      : Automated XSS Testing (Reflected, Stored, DOM-based)`,
    type: 'text'
  });

  // Vulnerabilities
  if (vulnerabilities.length > 0) {
    sections.push({
      title: 'XSS Vulnerabilities Detected',
      content: vulnerabilities.map(v => {
        const sev = severityColor(v.severity);
        return `
${sev.symbol} ${sev.label} ${v.id}
├── Parameter  : ${v.parameter}
├── Payload    : ${v.payload}
├── Type       : ${v.xssType || v.type}
├── CWE        : ${v.cwe}
├── OWASP      : ${v.owasp}
├── Impact     : ${v.impact}
├── PoC URL    : ${v.poc || 'N/A'}
└── Browser Exploit: ${v.browserExploit || 'N/A'}`;
      }).join('\n'),
      type: vulnerabilities.some(v => v.severity === 'critical') ? 'critical' : 'warning'
    });
  } else {
    sections.push({
      title: 'Scan Result',
      content: `✓ No XSS vulnerabilities detected in automated scan.\n\nNote: Some DOM-based XSS may require manual testing.`,
      type: 'info'
    });
  }

  // Test Vectors Used
  sections.push({
    title: 'XSS Payloads Tested',
    content: [
      '<script>alert(1)</script> - Classic script injection',
      '<img src=x onerror=alert(1)> - Image onerror handler',
      '<svg onload=alert(1)> - SVG onload event',
      '" onclick="alert(1)" - Event handler injection',
      'javascript:alert(1) - Protocol handler',
      '{{constructor.constructor("alert(1)")()}} - Template injection',
    ].map(p => `  • ${p}`).join('\n'),
    type: 'code'
  });

  // Statistics
  sections.push({
    title: 'Test Statistics',
    content: [
      `Endpoints Tested   : ${summary.testedEndpoints || 'N/A'}`,
      `Vulnerable         : ${summary.vulnerable || 0}`,
      `Safe               : ${summary.safe || 'N/A'}`,
      `Payloads Tested    : ${summary.payloadsTested || 'N/A'}`,
    ].join('\n'),
    type: 'text'
  });

  // Recommendations
  if (data.recommendations?.length > 0) {
    sections.push({
      title: 'Remediation Recommendations',
      content: data.recommendations.map(r => `→ ${r}`).join('\n'),
      type: 'info'
    });
  }

  // Summary
  const scanSummary = {
    totalVulnerabilities: vulnerabilities.length,
    criticalCount: vulnerabilities.filter(v => v.severity === 'critical').length,
    highCount: vulnerabilities.filter(v => v.severity === 'high').length,
    reflectedXSS: vulnerabilities.filter(v => v.xssType === 'reflected').length,
    domBasedXSS: vulnerabilities.filter(v => v.xssType === 'DOM').length,
    riskLevel: vulnerabilities.some(v => v.severity === 'critical') ? 'CRITICAL' : 
               vulnerabilities.length > 2 ? 'HIGH' : 
               vulnerabilities.length > 0 ? 'MEDIUM' : 'LOW',
  };

  sections.push({
    title: 'Summary',
    content: [
      ``,
      `Target URL         : ${data.target}`,
      `Vulnerabilities    : ${scanSummary.totalVulnerabilities}`,
      `Critical/High      : ${scanSummary.criticalCount + scanSummary.highCount}`,
      `Reflected XSS      : ${scanSummary.reflectedXSS}`,
      `DOM-based XSS      : ${scanSummary.domBasedXSS}`,
      `Risk Level         : ${scanSummary.riskLevel}`,
    ].join('\n'),
    type: 'info'
  });

  return {
    toolName: 'xss-scanner',
    toolType: 'Vulnerability Scanner',
    target: data.target,
    timestamp: data.timestamp,
    executionTime: data.executionTime,
    mode: data.mode || 'real',
    sections,
    summary: scanSummary,
  };
}

// ============================================================================
// WEB VULNERABILITY SCAN REPORT
// ============================================================================

export function generateWebScanReport(data: any): EnhancedReport {
  const vulnerabilities = data.vulnerabilities || [];
  const summary = data.summary || {};
  const sections: ReportSection[] = [];

  sections.push({
    title: 'Web Application Vulnerability Scan',
    content: `Target URL     : ${data.target}
Scan Time      : ${data.timestamp}
Execution Time : ${data.executionTime}ms
Mode           : ${data.mode || 'real'}
Scan Type      : Comprehensive Web Vulnerability Assessment`,
    type: 'text'
  });

  // All Findings
  if (vulnerabilities.length > 0) {
    const vulnBySeverity = {
      critical: vulnerabilities.filter(v => v.severity === 'critical'),
      high: vulnerabilities.filter(v => v.severity === 'high'),
      medium: vulnerabilities.filter(v => v.severity === 'medium'),
      low: vulnerabilities.filter(v => v.severity === 'low'),
    };

    sections.push({
      title: 'Findings by Severity',
      content: [
        `CRITICAL : ${vulnBySeverity.critical.length}`,
        `HIGH     : ${vulnBySeverity.high.length}`,
        `MEDIUM   : ${vulnBySeverity.medium.length}`,
        `LOW      : ${vulnBySeverity.low.length}`,
        ``,
        `TOTAL    : ${vulnerabilities.length}`,
      ].join('\n'),
      type: vulnBySeverity.critical.length > 0 ? 'critical' : vulnBySeverity.high.length > 0 ? 'warning' : 'info'
    });

    // Detailed Findings
    sections.push({
      title: 'Vulnerability Details',
      content: vulnerabilities.map(v => {
        const sev = severityColor(v.severity);
        return `${sev.symbol} [${v.id}] ${v.severity.toUpperCase()}
├── Location   : ${v.parameter || 'N/A'}
├── Evidence   : ${v.payload?.substring(0, 60) || v.description?.substring(0, 60)}
├── CWE        : ${v.cwe || 'N/A'}
├── Confidence : ${v.confidence || 'medium'}
└── Description: ${v.description || 'See above'}`.trim();
      }).join('\n---\n'),
      type: vulnBySeverity.critical.length > 0 ? 'critical' : 'warning'
    });
  } else {
    sections.push({
      title: 'Scan Result',
      content: '✓ No significant vulnerabilities detected.',
      type: 'info'
    });
  }

  // Test Coverage
  sections.push({
    title: 'Test Coverage',
    content: [
      `Attack Vectors Tested:`,
      `  • SQL Injection (Error, Union, Blind, Time-based)`,
      `  • Cross-Site Scripting (Reflected, Stored, DOM)`,
      `  • Path Traversal / Local File Inclusion`,
      `  • Remote File Inclusion`,
      `  • Command Injection`,
      `  • Security Header Analysis`,
      ``,
      `Endpoints Analyzed: ${summary.endpointsTested || summary.vulnerable + (summary.safe || 0) || 'Multiple'}`,
    ].join('\n'),
    type: 'text'
  });

  // Summary
  const scanSummary = {
    totalVulnerabilities: vulnerabilities.length,
    criticalCount: vulnerabilities.filter(v => v.severity === 'critical').length,
    highCount: vulnerabilities.filter(v => v.severity === 'high').length,
    mediumCount: vulnerabilities.filter(v => v.severity === 'medium').length,
    endpointsTested: summary.endpointsTested || 0,
    riskLevel: vulnerabilities.some(v => v.severity === 'critical') ? 'CRITICAL' : 
               vulnerabilities.filter(v => v.severity === 'high').length > 2 ? 'HIGH' : 
               vulnerabilities.length > 0 ? 'MEDIUM' : 'LOW',
  };

  sections.push({
    title: 'Summary',
    content: [
      ``,
      `Target URL         : ${data.target}`,
      `Total Findings     : ${scanSummary.totalVulnerabilities}`,
      `Critical           : ${scanSummary.criticalCount}`,
      `High               : ${scanSummary.highCount}`,
      `Medium             : ${scanSummary.mediumCount}`,
      `Endpoints Tested   : ${scanSummary.endpointsTested}`,
      `Risk Level         : ${scanSummary.riskLevel}`,
    ].join('\n'),
    type: 'info'
  });

  return {
    toolName: 'web-scanner',
    toolType: 'Vulnerability Scanner',
    target: data.target,
    timestamp: data.timestamp,
    executionTime: data.executionTime,
    mode: data.mode || 'real',
    sections,
    summary: scanSummary,
  };
}

// ============================================================================
// WAF DETECTION REPORT
// ============================================================================

export function generateWAFReport(data: any): EnhancedReport {
  const sections: ReportSection[] = [];

  sections.push({
    title: 'Web Application Firewall (WAF) Detection',
    content: `Target URL     : ${data.target}
Scan Time      : ${data.timestamp}
Execution Time : ${data.executionTime}ms
Mode           : ${data.mode || 'real'}`,
    type: 'text'
  });

  // WAF Detection Result
  if (data.wafDetected && data.wafsFound?.length > 0) {
    sections.push({
      title: 'WAF Detected',
      content: `✓ Web Application Firewall identified\n\nVendor(s) Detected: ${data.wafsFound.join(', ')}`,
      type: 'info'
    });

    // WAF Details
    if (data.wafInfo) {
      sections.push({
        title: 'WAF Details',
        content: [
          `Vendor      : ${data.wafInfo.vendor}`,
          `Confidence  : ${data.wafInfo.confidence}`,
          `Signatures  : ${(data.wafInfo.signatures || []).join(', ')}`,
          ...(data.wafInfo.rules ? [`Rules       : ${data.wafInfo.rules.join(', ')}`] : []),
        ].join('\n'),
        type: 'text'
      });
    }
  } else {
    sections.push({
      title: 'WAF Detection Result',
      content: '✗ No WAF detected\n\n⚠ WARNING: This website does not appear to be protected by a Web Application Firewall.\nConsider implementing WAF protection for production applications.',
      type: 'critical'
    });
  }

  // Additional Findings
  if (data.additionalFindings) {
    sections.push({
      title: 'Additional Security Features',
      content: [
        `Bot Protection    : ${data.additionalFindings.botProtection ? '✓ Enabled' : '✗ Not Detected'}`,
        `Challenge Page    : ${data.additionalFindings.challengeRequired ? '✓ Required' : '✗ Not Required'}`,
        `CDN Cache Enabled : ${data.additionalFindings.cacheEnabled ? '✓ Yes' : '✗ No'}`,
      ].join('\n'),
      type: 'text'
    });
  }

  // Server Info
  if (data.server) {
    sections.push({
      title: 'Server Information',
      content: `Server Header: ${data.server}\nStatus Code : ${data.statusCode}`,
      type: 'text'
    });
  }

  // Summary
  const summary = {
    wafDetected: data.wafDetected || false,
    wafVendors: data.wafsFound || [],
    botProtection: data.additionalFindings?.botProtection || false,
    hasCache: data.additionalFindings?.cacheEnabled || false,
    recommendation: data.wafDetected ? 'WAF protection active' : 'Implement WAF protection urgently',
  };

  sections.push({
    title: 'Summary',
    content: [
      ``,
      `Target URL     : ${data.target}`,
      `WAF Detected   : ${summary.wafDetected ? 'YES' : 'NO'}`,
      `WAF Vendor(s)  : ${summary.wafVendors.join(', ') || 'None'}`,
      `Bot Protection : ${summary.botProtection ? 'Yes' : 'No'}`,
      `CDN Cache      : ${summary.hasCache ? 'Yes' : 'No'}`,
      `Recommendation: ${summary.recommendation}`,
    ].join('\n'),
    type: 'info'
  });

  return {
    toolName: 'waf-detector',
    toolType: 'Security Detection',
    target: data.target,
    timestamp: data.timestamp,
    executionTime: data.executionTime,
    mode: data.mode || 'real',
    sections,
    summary,
  };
}

// ============================================================================
// TECHNOLOGY DETECTION REPORT
// ============================================================================

export function generateTechDetectionReport(data: any): EnhancedReport {
  const technologies = data.technologies || [];
  const server = data.server || {};
  const sections: ReportSection[] = [];

  sections.push({
    title: 'Technology Stack Detection',
    content: `Target URL     : ${data.target}
Scan Time      : ${data.timestamp}
Execution Time : ${data.executionTime}ms
Mode           : ${data.mode || 'real'}`,
    type: 'text'
  });

  // Server Info
  sections.push({
    title: 'Server Information',
    content: [
      `Server Header : ${server.name || 'Not Disclosed'}`,
      `Powered By    : ${server.poweredBy || 'Not Disclosed'}`,
      `CDN/Proxy     : ${server.cdn || 'None Detected'}`,
      `Via Header    : ${server.via || 'None'}`,
    ].join('\n'),
    type: 'text'
  });

  // Detected Technologies
  if (technologies.length > 0) {
    const techByCategory: Record<string, string[]> = {};
    technologies.forEach(t => {
      const cat = t.category || 'Other';
      if (!techByCategory[cat]) techByCategory[cat] = [];
      techByCategory[cat].push(`${t.name}${t.version ? ` v${t.version}` : ''}`);
    });

    const techLines = Object.entries(techByCategory).map(([cat, items]) => 
      `${cat}:\n    ${items.join('\n    ')}`
    );

    sections.push({
      title: 'Detected Technologies',
      content: techLines.join('\n\n'),
      type: 'info'
    });
  }

  // HTTP Status
  sections.push({
    title: 'Connection Details',
    content: `HTTP Response Status: ${data.statusCode || 'N/A'}`,
    type: 'text'
  });

  // Summary
  const summary = {
    totalTechnologies: technologies.length,
    categories: [...new Set(technologies.map(t => t.category))],
    hasCDN: !!server.cdn,
    framework: technologies.find(t => t.category === 'Framework')?.name || 'Unknown',
    webServer: technologies.find(t => t.category === 'Web Server')?.name || server.name || 'Unknown',
  };

  sections.push({
    title: 'Summary',
    content: [
      ``,
      `Target URL         : ${data.target}`,
      `Technologies Found : ${summary.totalTechnologies}`,
      `Categories         : ${summary.categories.join(', ')}`,
      `Framework          : ${summary.framework}`,
      `Web Server         : ${summary.webServer}`,
      `CDN/Proxy          : ${summary.hasCDN ? 'Yes (' + server.cdn + ')' : 'No'}`,
    ].join('\n'),
    type: 'info'
  });

  return {
    toolName: 'tech-detector',
    toolType: 'Reconnaissance',
    target: data.target,
    timestamp: data.timestamp,
    executionTime: data.executionTime,
    mode: data.mode || 'real',
    sections,
    summary,
  };
}

// ============================================================================
// DIRECTORY BRUTE FORCE REPORT
// ============================================================================

export function generateDirectoryBruteReport(data: any): EnhancedReport {
  const findings = data.findings || [];
  const summary = data.summary || {};
  const sections: ReportSection[] = [];

  sections.push({
    title: 'Directory/File Discovery Scan',
    content: `Target URL     : ${data.target}
Scan Time      : ${data.timestamp}
Execution Time : ${data.executionTime}ms
Mode           : ${data.mode || 'real'}
Scan Type      : Dictionary-based Path Enumeration`,
    type: 'text'
  });

  // Findings
  if (findings.length > 0) {
    const foundItems = findings.filter(f => f.status !== 404);
    const forbiddenItems = findings.filter(f => f.status === 403);

    if (foundItems.length > 0) {
      sections.push({
        title: 'Discovered Paths',
        content: findings.map(f => {
          const icon = f.status === 200 ? '✓' : f.status === 403 ? '⚠' : '•';
          return `${icon} [${f.status}] ${f.path.padEnd(25)} ${f.type || ''}`.trim();
        }).join('\n'),
        type: forbiddenItems.length > 0 ? 'warning' : 'info'
      });
    }

    // Forbidden paths are interesting too
    if (forbiddenItems.length > 0) {
      sections.push({
        title: 'Restricted Paths (Exist but Access Denied)',
        content: forbiddenItems.map(f => `⚠ ${f.path}`).join('\n'),
        type: 'warning'
      });
    }
  } else {
    sections.push({
      title: 'Scan Result',
      content: 'No common directories/files discovered.',
      type: 'info'
    });
  }

  // Statistics
  sections.push({
    title: 'Scan Statistics',
    content: [
      `Paths Tested  : ${summary.pathsTested || findings.length}`,
      `Found         : ${summary.found || findings.filter(f => f.status !== 404).length}`,
      `Forbidden     : ${summary.forbidden || findings.filter(f => f.status === 403).length}`,
      `Not Found     : ${(summary.pathsTested || findings.length) - (summary.found || findings.length)}`,
    ].join('\n'),
    type: 'text'
  });

  // Recommendations
  if (data.recommendations?.length > 0) {
    sections.push({
      title: 'Security Recommendations',
      content: data.recommendations.map(r => `→ ${r}`).join('\n'),
      type: 'info'
    });
  }

  // Summary
  const scanSummary = {
    pathsTested: summary.pathsTested || findings.length,
    found: summary.found || findings.filter(f => f.status === 200).length,
    forbidden: summary.forbidden || findings.filter(f => f.status === 403).length,
    sensitiveFound: findings.filter(f => ['/admin', '/backup', '/config', '/.git', '/.env'].some(s => f.path.includes(s))).length,
    riskLevel: findings.some(f => ['/admin', '/backup', '/config', '/.git', '/.env'].some(s => f.path.includes(s))) ? 'HIGH' :
               findings.length > 3 ? 'MEDIUM' : 'LOW',
  };

  sections.push({
    title: 'Summary',
    content: [
      ``,
      `Target URL     : ${data.target}`,
      `Paths Tested   : ${scanSummary.pathsTested}`,
      `Discovered     : ${scanSummary.found}`,
      `Forbidden      : ${scanSummary.forbidden}`,
      `Sensitive Files: ${scanSummary.sensitiveFound}`,
      `Risk Level     : ${scanSummary.riskLevel}`,
    ].join('\n'),
    type: 'info'
  });

  return {
    toolName: 'directory-buster',
    toolType: 'Discovery',
    target: data.target,
    timestamp: data.timestamp,
    executionTime: data.executionTime,
    mode: data.mode || 'real',
    sections,
    summary: scanSummary,
  };
}

// ============================================================================
// SUBDOMAIN SCANNER REPORT
// ============================================================================

export function generateSubdomainReport(data: any): EnhancedReport {
  const subdomains = data.subdomains || [];
  const sections: ReportSection[] = [];

  sections.push({
    title: 'Subdomain Enumeration Results',
    content: `Target Domain  : ${data.domain || data.target}
Scan Time      : ${data.timestamp}
Execution Time : ${data.executionTime}ms
Mode           : ${data.mode || 'real'}
Method         : DNS Bruteforce + Certificate Transparency`,
    type: 'text'
  });

  // Subdomain List
  if (subdomains.length > 0) {
    sections.push({
      title: 'Discovered Subdomains',
      content: subdomains.map(s => {
        const icon = s.status === 200 ? '✓' : s.status === 404 || s.status === 403 ? '⚠' : '•';
        return `${icon} ${s.subdomain?.padEnd(35)} [HTTP ${s.status}] IP: ${s.ip || 'N/A'}`;
      }).join('\n'),
      type: 'info'
    });
  } else {
    sections.push({
      title: 'Scan Result',
      content: 'No subdomains discovered.',
      type: 'info'
    });
  }

  // Takeover Risks
  if (data.takeoverRisks?.length > 0) {
    sections.push({
      title: '⚠ Potential Subdomain Takeover Risks',
      content: data.takeoverRisks.map(r => `⚠ ${r}`).join('\n'),
      type: 'critical'
    });
  }

  // Summary
  const summary = {
    totalDiscovered: data.totalDiscovered || subdomains.length,
    activeSubdomains: subdomains.filter(s => s.status === 200).length,
    takeoverRisks: data.takeoverRisks?.length || 0,
    domain: data.domain || data.target,
  };

  sections.push({
    title: 'Summary',
    content: [
      ``,
      `Domain           : ${summary.domain}`,
      `Subdomains Found  : ${summary.totalDiscovered}`,
      `Active           : ${summary.activeSubdomains}`,
      `Takeover Risks   : ${summary.takeoverRisks}`,
    ].join('\n'),
    type: 'info'
  });

  return {
    toolName: 'subdomain-scanner',
    toolType: 'Reconnaissance',
    target: data.target,
    timestamp: data.timestamp,
    executionTime: data.executionTime,
    mode: data.mode || 'real',
    sections,
    summary,
  };
}

// ============================================================================
// FUZZING REPORT
// ============================================================================

export function generateFuzzingReport(data: any): EnhancedReport {
  const results = data.results || [];
  const anomalies = data.anomalies || [];
  const sections: ReportSection[] = [];

  sections.push({
    title: 'Security Fuzzing Test Results',
    content: `Target URL     : ${data.target}
Scan Time      : ${data.timestamp}
Execution Time : ${data.executionTime}ms
Mode           : ${data.mode || 'real'}
Fuzz Type      : Input Mutation & Anomaly Detection`,
    type: 'text'
  });

  // Fuzzing Results Table
  if (results.length > 0) {
    const header = `{'PAYLOAD'.padEnd(25)} {'STATUS'.padEnd(10)} {'SIZE'.padEnd(10)} {'RESULT'}`;
    const rows = results.map(r => 
      `${(r.input || r.payload || '').substring(0, 23).padEnd(25)} ${String(r.statusCode).padEnd(10)} ${String(r.responseLength).padEnd(10)} ${r.anomaly || 'Normal'}`
    ).join('\n');

    sections.push({
      title: 'Fuzzing Results',
      content: `${header}\n${'-'.repeat(60)}\n${rows}`,
      type: anomalies.length > 0 ? 'warning' : 'info'
    });
  }

  // Anomalies Detected
  if (anomalies.length > 0) {
    sections.push({
      title: 'Anomalies Detected',
      content: anomalies.map(a => `⚠ ${a.payload || a.input}: ${a.anomaly}`).join('\n'),
      type: 'warning'
    });
  }

  // Summary
  const summary = {
    payloadsTested: data.summary?.payloadsTested || results.length,
    anomaliesFound: data.summary?.anomaliesFound || anomalies.length,
    riskLevel: anomalies.length > 3 ? 'HIGH' : anomalies.length > 0 ? 'MEDIUM' : 'LOW',
  };

  sections.push({
    title: 'Summary',
    content: [
      ``,
      `Target URL       : ${data.target}`,
      `Payloads Tested  : ${summary.payloadsTested}`,
      `Anomalies Found  : ${summary.anomaliesFound}`,
      `Risk Level       : ${summary.riskLevel}`,
    ].join('\n'),
    type: 'info'
  });

  return {
    toolName: 'fuzzer',
    toolType: 'Testing',
    target: data.target,
    timestamp: data.timestamp,
    executionTime: data.executionTime,
    mode: data.mode || 'real',
    sections,
    summary,
  };
}

// ============================================================================
// SSRF SCANNER REPORT
// ============================================================================

export function generateSSRFReport(data: any): EnhancedReport {
  const vulnerabilities = data.vulnerabilities || [];
  const sections: ReportSection[] = [];

  sections.push({
    title: 'Server-Side Request Forgery (SSRF) Scan',
    content: `Target URL     : ${data.target}
Scan Time      : ${data.timestamp}
Execution Time : ${data.executionTime}ms
Mode           : ${data.mode || 'real'}`,
    type: 'text'
  });

  if (vulnerabilities.length > 0) {
    sections.push({
      title: 'SSRF Vulnerabilities Detected',
      content: vulnerabilities.map(v => {
        const sev = severityColor(v.severity);
        return `
${sev.symbol} ${sev.label} ${v.id}
├── Parameter : ${v.parameter}
├── Payload   : ${v.payload}
├── CWE      : ${v.cwe}
├── Impact   : ${v.impact}
└── Fix      : ${v.remediation}`;
      }).join('\n'),
      type: 'critical'
    });
  } else {
    sections.push({
      title: 'Scan Result',
      content: '✓ No SSRF vulnerabilities detected.',
      type: 'info'
    });
  }

  // Summary
  const summary = {
    vulnerable: vulnerabilities.length,
    internalAccess: data.summary?.internalAccess || false,
    riskLevel: vulnerabilities.length > 0 ? 'CRITICAL' : 'LOW',
  };

  sections.push({
    title: 'Summary',
    content: [
      ``,
      `Target URL      : ${data.target}`,
      `Vulnerabilities : ${summary.vulnerable}`,
      `Internal Access : ${summary.internalAccess ? 'Possible' : 'Not Detected'}`,
      `Risk Level      : ${summary.riskLevel}`,
    ].join('\n'),
    type: 'info'
  });

  return {
    toolName: 'ssrf-scanner',
    toolType: 'Vulnerability Scanner',
    target: data.target,
    timestamp: data.timestamp,
    executionTime: data.executionTime,
    mode: data.mode || 'real',
    sections,
    summary,
  };
}

// ============================================================================
// XXE SCANNER REPORT
// ============================================================================

export function generateXXEReport(data: any): EnhancedReport {
  const vulnerabilities = data.vulnerabilities || [];
  const sections: ReportSection[] = [];

  sections.push({
    title: 'XML External Entity (XXE) Injection Scan',
    content: `Target URL     : ${data.target}
Scan Time      : ${data.timestamp}
Execution Time : ${data.executionTime}ms
Mode           : ${data.mode || 'real'}`,
    type: 'text'
  });

  if (vulnerabilities.length > 0) {
    sections.push({
      title: 'XXE Vulnerabilities Detected',
      content: vulnerabilities.map(v => {
        const sev = severityColor(v.severity);
        return `${sev.symbol} ${sev.label} ${v.id}\n    Parameter: ${v.parameter}\n    Payload: ${v.payload?.substring(0, 50)}...`;
      }).join('\n'),
      type: 'critical'
    });
  } else {
    sections.push({
      title: 'Scan Result',
      content: '✓ No XXE vulnerabilities detected.',
      type: 'info'
    });
  }

  sections.push({
    title: 'Summary',
    content: [
      ``,
      `Target URL      : ${data.target}`,
      `Vulnerabilities : ${vulnerabilities.length}`,
      `Risk Level      : ${vulnerabilities.length > 0 ? 'CRITICAL' : 'LOW'}`,
    ].join('\n'),
    type: 'info'
  });

  return {
    toolName: 'xxe-scanner',
    toolType: 'Vulnerability Scanner',
    target: data.target,
    timestamp: data.timestamp,
    executionTime: data.executionTime,
    mode: data.mode || 'real',
    sections,
    summary: { vulnerable: vulnerabilities.length },
  };
}

// ============================================================================
// PATH TRAVERSAL REPORT
// ============================================================================

export function generatePathTraversalReport(data: any): EnhancedReport {
  const vulnerabilities = data.vulnerabilities || [];
  const sections: ReportSection[] = [];

  sections.push({
    title: 'Path Traversal / Local File Inclusion Scan',
    content: `Target URL     : ${data.target}
Scan Time      : ${data.timestamp}
Execution Time : ${data.executionTime}ms
Mode           : ${data.mode || 'real'}`,
    type: 'text'
  });

  if (vulnerabilities.length > 0) {
    sections.push({
      title: 'Path Traversal Vulnerabilities Detected',
      content: vulnerabilities.map(v => {
        const sev = severityColor(v.severity);
        return `${sev.symbol} ${sev.label} ${v.id}\n    Parameter: ${v.parameter}\n    Payload: ${v.payload}`;
      }).join('\n'),
      type: 'critical'
    });
  } else {
    sections.push({
      title: 'Scan Result',
      content: '✓ No path traversal vulnerabilities detected.',
      type: 'info'
    });
  }

  sections.push({
    title: 'Summary',
    content: [
      ``,
      `Target URL      : ${data.target}`,
      `Vulnerabilities : ${vulnerabilities.length}`,
      `Risk Level      : ${vulnerabilities.length > 0 ? 'CRITICAL' : 'LOW'}`,
    ].join('\n'),
    type: 'info'
  });

  return {
    toolName: 'path-traversal-scanner',
    toolType: 'Vulnerability Scanner',
    target: data.target,
    timestamp: data.timestamp,
    executionTime: data.executionTime,
    mode: data.mode || 'real',
    sections,
    summary: { vulnerable: vulnerabilities.length },
  };
}

// ============================================================================
// CSRF SCANNER REPORT
// ============================================================================

export function generateCSRFReport(data: any): EnhancedReport {
  const vulnerabilities = data.vulnerabilities || [];
  const sections: ReportSection[] = [];

  sections.push({
    title: 'Cross-Site Request Forgery (CSRF) Scan',
    content: `Target URL     : ${data.target}
Scan Time      : ${data.timestamp}
Execution Time : ${data.executionTime}ms
Mode           : ${data.mode || 'real'}`,
    type: 'text'
  });

  if (vulnerabilities.length > 0) {
    sections.push({
      title: 'CSRF Vulnerabilities Detected',
      content: vulnerabilities.map(v => {
        const sev = severityColor(v.severity);
        return `${sev.symbol} ${sev.label} ${v.id}\n    Form/Action: ${v.parameter}\n    Issue: ${v.description}`;
      }).join('\n'),
      type: 'warning'
    });
  } else {
    sections.push({
      title: 'Scan Result',
      content: '✓ CSRF protections appear to be in place.',
      type: 'info'
    });
  }

  sections.push({
    title: 'Summary',
    content: [
      ``,
      `Target URL      : ${data.target}`,
      `Vulnerable Forms: ${vulnerabilities.length}`,
      `Risk Level      : ${vulnerabilities.length > 0 ? 'MEDIUM' : 'LOW'}`,
    ].join('\n'),
    type: 'info'
  });

  return {
    toolName: 'csrf-scanner',
    toolType: 'Vulnerability Scanner',
    target: data.target,
    timestamp: data.timestamp,
    executionTime: data.executionTime,
    mode: data.mode || 'real',
    sections,
    summary: { vulnerable: vulnerabilities.length },
  };
}

// ============================================================================
// COMMAND INJECTION REPORT
// ============================================================================

export function generateCMDIReport(data: any): EnhancedReport {
  const vulnerabilities = data.vulnerabilities || [];
  const sections: ReportSection[] = [];

  sections.push({
    title: 'Operating System Command Injection Scan',
    content: `Target URL     : ${data.target}
Scan Time      : ${data.timestamp}
Execution Time : ${data.executionTime}ms
Mode           : ${data.mode || 'real'}`,
    type: 'text'
  });

  if (vulnerabilities.length > 0) {
    sections.push({
      title: 'Command Injection Vulnerabilities Detected',
      content: vulnerabilities.map(v => {
        const sev = severityColor(v.severity);
        return `${sev.symbol} ${sev.label} ${v.id}\n    Parameter: ${v.parameter}\n    Payload: ${v.payload?.substring(0, 50)}`;
      }).join('\n'),
      type: 'critical'
    });
  } else {
    sections.push({
      title: 'Scan Result',
      content: '✓ No command injection vulnerabilities detected.',
      type: 'info'
    });
  }

  sections.push({
    title: 'Summary',
    content: [
      ``,
      `Target URL      : ${data.target}`,
      `Vulnerabilities : ${vulnerabilities.length}`,
      `Risk Level      : ${vulnerabilities.length > 0 ? 'CRITICAL' : 'LOW'}`,
    ].join('\n'),
    type: 'info'
  });

  return {
    toolName: 'cmdi-scanner',
    toolType: 'Vulnerability Scanner',
    target: data.target,
    timestamp: data.timestamp,
    executionTime: data.executionTime,
    mode: data.mode || 'real',
    sections,
    summary: { vulnerable: vulnerabilities.length },
  };
}

// ============================================================================
// EXPLOIT VERIFICATION REPORT
// ============================================================================

export function generateExploitVerificationReport(data: any): EnhancedReport {
  const verifications = data.verifications || [];
  const sections: ReportSection[] = [];

  sections.push({
    title: 'Exploit Verification & Validation',
    content: `Target URL     : ${data.target}
Scan Time      : ${data.timestamp}
Execution Time : ${data.executionTime}ms
Mode           : ${data.mode || 'real'}`,
    type: 'text'
  });

  if (verifications.length > 0) {
    const confirmed = verifications.filter(v => v.confirmed);
    const notConfirmed = verifications.filter(v => !v.confirmed);

    if (confirmed.length > 0) {
      sections.push({
        title: 'Confirmed Vulnerabilities',
        content: confirmed.map(v => {
          const sev = severityColor(v.severity);
          return `${sev.symbol} [${v.id}] ${v.type}\n    Evidence: ${v.evidence}\n    Payload: ${v.payload || 'N/A'}`;
        }).join('\n'),
        type: confirmed.some(v => v.severity === 'critical') ? 'critical' : 'warning'
      });
    }

    if (notConfirmed.length > 0) {
      sections.push({
        title: 'Tests Passed (Not Vulnerable)',
        content: notConfirmed.map(v => `✓ [${v.id}] ${v.type}: ${v.note || 'Clean'}`).join('\n'),
        type: 'info'
      });
    }
  }

  // Summary
  const summary = data.summary || {};
  sections.push({
    title: 'Summary',
    content: [
      ``,
      `Target URL          : ${data.target}`,
      `Total Checked       : ${summary.totalChecked || verifications.length}`,
      `Confirmed Issues    : ${summary.confirmedIssues || verifications.filter(v => v.confirmed).length}`,
      `False Positives     : ${summary.falsePositivesFiltered || 0}`,
    ].join('\n'),
    type: 'info'
  });

  return {
    toolName: 'exploit-verifier',
    toolType: 'Validation',
    target: data.target,
    timestamp: data.timestamp,
    executionTime: data.executionTime,
    mode: data.mode || 'real',
    sections,
    summary,
  };
}

// ============================================================================
// ATTACK MAPPING REPORT
// ============================================================================

export function generateAttackMappingReport(data: any): EnhancedReport {
  const attackPaths = data.attackPaths || [];
  const entryPoints = data.entryPoints || [];
  const sections: ReportSection[] = [];

  sections.push({
    title: 'Attack Path Mapping & Analysis',
    content: `Target URL     : ${data.target}
Scan Time      : ${data.timestamp}
Execution Time : ${data.executionTime}ms
Mode           : ${data.mode || 'real'}`,
    type: 'text'
  });

  // Entry Points
  if (entryPoints.length > 0) {
    sections.push({
      title: 'Identified Entry Points',
      content: entryPoints.map(e => `⚠ ${e.type}: ${e.risk}`).join('\n'),
      type: 'warning'
    });
  }

  // Attack Paths
  if (attackPaths.length > 0) {
    sections.push({
      title: 'Potential Attack Paths',
      content: attackPaths.map(ap => {
        const sev = ap.cvssScore >= 7 ? '🔴' : ap.cvssScore >= 4 ? '🟡' : '🟢';
        return `
${sev} [${ap.id}] ${ap.name}
├── Likelihood: ${ap.likelihood}
├── Impact    : ${ap.impact}
├── CVSS Score: ${ap.cvssScore}
├── MITRE     : ${ap.mitreTechnique}
└── Steps:
    ${ap.steps.map((s: string, i: number) => `      ${i + 1}. ${s}`).join('\n    ')}`;
      }).join('\n'),
      type: attackPaths.some(ap => ap.cvssScore >= 7) ? 'critical' : 'warning'
    });
  }

  // Risk Matrix
  if (data.riskMatrix) {
    sections.push({
      title: 'Risk Matrix',
      content: [
        `Critical Risk Paths (>CVSS 9) : ${data.riskMatrix.criticalPaths || 0}`,
        `High Risk Paths (CVSS 7-9)     : ${data.riskMatrix.highRiskPaths || 0}`,
        `Medium Risk Paths (CVSS 4-7)    : ${data.riskMatrix.mediumRiskPaths || 0}`,
      ].join('\n'),
      type: 'text'
    });
  }

  // Recommendations
  if (data.recommendations?.length > 0) {
    sections.push({
      title: 'Mitigation Recommendations',
      content: data.recommendations.map(r => `→ ${r}`).join('\n'),
      type: 'info'
    });
  }

  // Summary
  sections.push({
    title: 'Summary',
    content: [
      ``,
      `Target URL       : ${data.target}`,
      `Entry Points     : ${entryPoints.length}`,
      `Attack Paths     : ${attackPaths.length}`,
      `Max CVSS Score  : ${Math.max(...attackPaths.map(a => a.cvssScore || 0), 0)}`,
    ].join('\n'),
    type: 'info'
  });

  return {
    toolName: 'attack-mapper',
    toolType: 'Threat Analysis',
    target: data.target,
    timestamp: data.timestamp,
    executionTime: data.executionTime,
    mode: data.mode || 'real',
    sections,
    summary: { entryPoints: entryPoints.length, attackPaths: attackPaths.length },
  };
}

// ============================================================================
// SERVICE FINGERPRINT REPORT
// ============================================================================

export function generateServiceFingerprintReport(data: any): EnhancedReport {
  const services = data.services || [];
  const fingerprintData = data.fingerprintData || {};
  const sections: ReportSection[] = [];

  sections.push({
    title: 'Service & OS Fingerprinting Results',
    content: `Target URL     : ${data.target}
Scan Time      : ${data.timestamp}
Execution Time : ${data.executionTime}ms
Mode           : ${data.mode || 'real'}`,
    type: 'text'
  });

  // Detected Services
  if (services.length > 0) {
    sections.push({
      title: 'Detected Services',
      content: services.map(s => `• ${s.name} (${s.type}) [Confidence: ${s.confidence}]`).join('\n'),
      type: 'info'
    });
  }

  // Fingerprint Data
  if (Object.keys(fingerprintData).length > 0) {
    sections.push({
      title: 'Raw Fingerprint Data',
      content: Object.entries(fingerprintData).map(([k, v]) => `${k}: ${v}`).join('\n'),
      type: 'text'
    });
  }

  // OS Guess
  if (data.osGuess) {
    sections.push({
      title: 'OS Detection',
      content: `Likely Operating System: ${data.osGuess}`,
      type: 'info'
    });
  }

  // Summary
  sections.push({
    title: 'Summary',
    content: [
      ``,
      `Target URL      : ${data.target}`,
      `Services Found  : ${services.length}`,
      `OS Guess        : ${data.osGuess || 'Unknown'}`,
    ].join('\n'),
    type: 'info'
  });

  return {
    toolName: 'service-fingerprinter',
    toolType: 'Reconnaissance',
    target: data.target,
    timestamp: data.timestamp,
    executionTime: data.executionTime,
    mode: data.mode || 'real',
    sections,
    summary: { services: services.length, osGuess: data.osGuess },
  };
}

// ============================================================================
// HOST DISCOVERY REPORT
// ============================================================================

export function generateHostDiscoveryReport(data: any): EnhancedReport {
  const hosts = data.hosts || [];
  const summary = data.summary || {};
  const sections: ReportSection[] = [];

  sections.push({
    title: 'Host Discovery Results',
    content: `Target        : ${data.target}
Scan Time      : ${data.timestamp}
Execution Time : ${data.executionTime}ms
Mode           : ${data.mode || 'real'}`,
    type: 'text'
  });

  if (hosts.length > 0) {
    sections.push({
      title: 'Discovered Hosts',
      content: hosts.map(h => 
        `✓ ${h.hostname} (${h.ip})\n    Status: ${h.status} | OS: ${h.os || 'Unknown'} | Latency: ${h.latency}ms`
      ).join('\n\n'),
      type: 'info'
    });
  }

  // Summary
  sections.push({
    title: 'Summary',
    content: [
      ``,
      `Hosts Up   : ${summary.hostsUp || hosts.filter(h => h.status === 'up').length}`,
      `Hosts Down : ${summary.hostsDown || 0}`,
      `Total      : ${summary.totalScanned || hosts.length}`,
    ].join('\n'),
    type: 'info'
  });

  return {
    toolName: 'host-discovery',
    toolType: 'Reconnaissance',
    target: data.target,
    timestamp: data.timestamp,
    executionTime: data.executionTime,
    mode: data.mode || 'real',
    sections,
    summary,
  };
}

// ============================================================================
// BRUTE FORCER REPORT
// ============================================================================

export function generateBruteForcerReport(data: any): EnhancedReport {
  const sections: ReportSection[] = [];
  const attempts = data.attempts || [];
  const credentials = data.credentials || [];

  sections.push({
    title: 'Brute Force Attack Test Results',
    content: `Target        : ${data.target}
Scan Time      : ${data.timestamp}
Execution Time : ${data.executionTime}ms
Mode           : ${data.mode || 'real'}
Attack Type    : Credential Stuffing / Brute Force`,
    type: 'text'
  });

  // Attack Configuration
  if (data.config) {
    sections.push({
      title: 'Attack Configuration',
      content: [
        `Username(s)   : ${data.config.usernames?.join(', ') || data.username || 'N/A'}`,
        `Wordlist Size : ${data.config.wordlistSize || data.wordlist?.length || 'N/A'}`,
        `Threads       : ${data.config.threads || 1}`,
        `Delay         : ${data.config.delay || '0ms'} between attempts`,
        `Timeout       : ${data.config.timeout || '30s'} per attempt`,
      ].join('\n'),
      type: 'text'
    });
  }

  // Attempt Statistics
  sections.push({
    title: 'Attack Statistics',
    content: [
      `Total Attempts     : ${attempts.length || data.totalAttempts || 0}`,
      `Successful Logins  : ${credentials.length || data.successfulLogins || 0}`,
      `Failed Attempts    : ${(attempts.length || data.totalAttempts || 0) - (credentials.length || data.successfulLogins || 0)}`,
      `Lockout Triggered  : ${data.lockoutTriggered ? '⚠ YES' : 'No'}`,
      `Rate Limit Hit     : ${data.rateLimited ? '⚠ YES' : 'No'}`,
    ].join('\n'),
    type: data.lockoutTriggered ? 'warning' : 'info'
  });

  // Discovered Credentials (if any)
  if (credentials.length > 0) {
    sections.push({
      title: '⚠ DISCOVERED CREDENTIALS',
      content: credentials.map((c: any) => 
        `┌──────────────────────────────────────┐\n│ Username: ${(c.username || c.user).padEnd(27)}│\n│ Password: ${(c.password || c.pass).padEnd(27)}│\n└──────────────────────────────────────┘`
      ).join('\n'),
      type: 'critical'
    });
  } else {
    sections.push({
      title: 'Credential Discovery Result',
      content: `✓ No valid credentials discovered through brute force.\n\nThis indicates either:\n  • Strong password policy in effect\n  • Account lockout protection working\n  • Insufficient attack duration`,
      type: 'info'
    });
  }

  // Attempt Timeline (last 10)
  if (attempts.length > 0) {
    sections.push({
      title: 'Recent Attempts (Sample)',
      content: attempts.slice(-10).map((a: any, i: number) => 
        `${String(i + 1).padStart(3)}. [${a.status === 'success' ? '✓ SUCCESS' : '✗ FAILED'}] User: "${a.username || '?'}" Pass: "${(a.password || '*').substring(0, 8)}..." (${a.duration || '?'}ms)`
      ).join('\n'),
      type: 'code'
    });
  }

  // Security Observations
  sections.push({
    title: 'Security Posture Analysis',
    content: [
      `Account Lockout Policy  : ${data.lockoutTriggered ? '✓ ACTIVE (Good)' : '⚠ NOT DETECTED (Risky)'}`,
      `Rate Limiting          : ${data.rateLimited ? '✓ ACTIVE (Good)' : '⚠ NOT DETECTED (Risky)'}`,
      `2FA/MFA Required      : ${data.mfaRequired ? '✓ YES (Excellent)' : '⚠ NO (Recommended)'}`,
      `Password Complexity   : ${data.strongPasswords ? '✓ ENFORCED' : '⚠ Unknown'}`,
    ].join('\n'),
      type: (!data.lockoutTriggered && !data.rateLimited) ? 'critical' : 'info'
  });

  // Recommendations
  sections.push({
    title: 'Security Recommendations',
    content: [
      '→ Implement account lockout after 5-10 failed attempts',
      '→ Enable multi-factor authentication (MFA/2FA)',
      '→ Use rate limiting on authentication endpoints',
      '→ Enforce strong password complexity requirements',
      '→ Monitor for brute force attack patterns',
      '→ Consider CAPTCHA after failed attempts',
    ].join('\n'),
    type: 'info'
  });

  // Summary
  const summary = {
    totalAttempts: attempts.length || data.totalAttempts || 0,
    successfulCredentials: credentials.length,
    lockoutEnabled: !!data.lockoutTriggered,
    rateLimiting: !!data.rateLimited,
    riskLevel: credentials.length > 0 ? 'CRITICAL' : !data.lockoutTriggered ? 'MEDIUM' : 'LOW',
  };

  sections.push({
    title: 'Summary',
    content: [
      ``,
      `Target             : ${data.target}`,
      `Total Attempts     : ${summary.totalAttempts}`,
      `Credentials Found  : ${summary.successfulCredentials}`,
      `Lockout Enabled    : ${summary.lockoutEnabled ? 'Yes' : 'No'}`,
      `Rate Limiting      : ${summary.rateLimiting ? 'Yes' : 'No'}`,
      `Risk Level         : ${summary.riskLevel}`,
    ].join('\n'),
    type: 'info'
  });

  return {
    toolName: 'brute-forcer',
    toolType: 'Attack Tool',
    target: data.target,
    timestamp: data.timestamp,
    executionTime: data.executionTime,
    mode: data.mode || 'real',
    sections,
    summary,
  };
}

// ============================================================================
// HASH CRACKER REPORT
// ============================================================================

export function generateHashCrackerReport(data: any): EnhancedReport {
  const sections: ReportSection[] = [];
  const results = data.results || [];
  const hashInput = data.hash || data.inputHash || data.target;

  sections.push({
    title: 'Hash Cracking Analysis Report',
    content: `Input Hash     : ${hashInput?.substring(0, 40)}${hashInput?.length > 40 ? '...' : ''}
Scan Time      : ${data.timestamp}
Execution Time : ${data.executionTime}ms
Mode           : ${data.mode || 'real'}`,
    type: 'text'
  });

  // Hash Identification
  sections.push({
    title: 'Hash Identification',
    content: [
      `Hash Type Detected : ${data.hashType || data.algorithm || 'Auto-detected'}`,
      `Hash Length        : ${hashInput?.length || 0} characters`,
      `Algorithm Family   : ${data.algorithmFamily || 'N/A'}`,
      `Salt Present       : ${data.hasSalt ? 'Yes' : 'No'}`,
      `Estimated Strength : ${data.strength || 'Unknown'}`,
    ].join('\n'),
    type: 'text'
  });

  // Cracking Results
  if (results.length > 0 && results.some((r: any) => r.cracked)) {
    const cracked = results.filter((r: any) => r.cracked);
    sections.push({
      title: '⚠ CRACKED HASHES',
      content: cracked.map((r: any) => 
        `┌─────────────────────────────────────────┐\n│ Hash   : ${(r.hash || hashInput).substring(0, 35).padEnd(33)}│\n│ Plain : ${r.plaintext?.padEnd(34)}│\n│ Method : ${r.method?.padEnd(33)}│\n│ Time   : ${r.duration?.padEnd(33)}│\n└─────────────────────────────────────────┘`
      ).join('\n'),
      type: 'critical'
    });
  } else if (data.cracked || data.plaintext) {
    sections.push({
      title: '⚠ Hash Successfully Cracked',
      content: [
        ``,
        `Original Hash : ${hashInput}`,
        `Plaintext     : ${data.plaintext || data.password}`,
        `Method Used   : ${data.method || data.technique || 'Dictionary/Rainbow'}`,
        `Crack Time   : ${data.crackTime || data.duration || 'N/A'}`,
      ].join('\n'),
      type: 'critical'
    });
  } else {
    sections.push({
      title: 'Cracking Result',
      content: `✗ Hash could not be cracked with available methods.\n\nThis indicates:\n  • Strong hashing algorithm used\n  • Complex/salt-protected password\n  • Not in common wordlists`,
      type: 'info'
    });
  }

  // Methods Attempted
  sections.push({
    title: 'Cracking Methods Attempted',
    content: [
      `1. Dictionary Attack     : ${data.methods?.dictionary !== false ? '✓ Performed' : '✗ Skipped'}`,
      `2. Rainbow Tables        : ${data.methods?.rainbow ? '✓ Performed' : '✗ Skipped'}`,
      `3. Rule-based Attack    : ${data.methods?.rules ? '✓ Performed' : '✗ Skipped'}`,
      `4. Mask/Pattern Attack  : ${data.methods?.mask ? '✓ Performed' : '✗ Skipped'}`,
      `5. Pure Brute Force     : ${data.methods?.bruteforce ? '✓ Performed' : '✗ Skipped'}`,
      ``,
      `Wordlist Entries Tested : ${data.wordsTested || data.dictionarySize || 'N/A'}`,
      `Combinations Tried     : ${data.combinationsTried || 'N/A'}`,
    ].join('\n'),
    type: 'text'
  });

  // Recommendations
  sections.push({
    title: 'Hash Security Recommendations',
    content: [
      '→ Use bcrypt, scrypt, or Argon2 for password hashing',
      '→ Apply unique salt per password hash',
      '→ Use minimum 12+ rounds/work factor for slow hashes',
      '→ Avoid MD5, SHA1, or unsalted hashes for passwords',
      '→ Implement pepper (server-side secret) alongside salt',
    ].join('\n'),
    type: 'info'
  });

  // Summary
  const summary = {
    hashType: data.hashType || 'Unknown',
    cracked: !!(data.cracked || data.plaintext || results.some((r: any) => r.cracked)),
    plaintext: data.plaintext || results.find((r: any) => r.cracked)?.plaintext || null,
    methodsAttempted: ['dictionary', 'lookup'].filter(m => data.methods?.[m] || true).length,
    riskLevel: (data.cracked || data.plaintext) ? 'CRITICAL' : 'LOW',
  };

  sections.push({
    title: 'Summary',
    content: [
      ``,
      `Input Hash        : ${hashInput?.substring(0, 30)}...`,
      `Hash Type         : ${summary.hashType}`,
      `Cracked           : ${summary.cracked ? 'YES ⚠' : 'NO ✓'}`,
      `Plaintext Revealed: ${summary.plaintext || 'N/A'}`,
      `Risk Level        : ${summary.riskLevel}`,
    ].join('\n'),
    type: 'info'
  });

  return {
    toolName: 'hash-cracker',
    toolType: 'Attack Tool',
    target: hashInput,
    timestamp: data.timestamp,
    executionTime: data.executionTime,
    mode: data.mode || 'real',
    sections,
    summary,
  };
}

// ============================================================================
// POST-EXPLOIT REPORT
// ============================================================================

export function generatePostExploitReport(data: any): EnhancedReport {
  const sections: ReportSection[] = [];
  const privileges = data.privileges || {};
  const collectedData = data.collectedData || {};

  sections.push({
    title: 'Post-Exploitation Analysis Report',
    content: `Target Host    : ${data.target}
Scan Time      : ${data.timestamp}
Execution Time : ${data.executionTime}ms
Mode           : ${data.mode || 'real'}
Access Level   : ${data.accessLevel || 'Assessment Mode'}`,
    type: 'text'
  });

  // Current Access Status
  sections.push({
    title: 'Current Access Status',
    content: [
      `User Context    : ${data.currentUser || data.username || 'N/A'}`,
      `Access Level    : ${data.accessLevel || 'Standard User'}`,
      `Privileges      : ${privileges.type || 'User Privileges'}`,
      `Session Type    : ${data.sessionType || 'Interactive Shell'}`,
      `Uptime          : ${data.uptime || 'N/A'}`,
    ].join('\n'),
    type: data.accessLevel?.includes('root') || data.accessLevel?.includes('admin') ? 'critical' : 'warning'
  });

  // Privilege Escalation Vectors
  if (data.privescVectors && data.privescVectors.length > 0) {
    sections.push({
      title: 'Privilege Escalation Vectors Identified',
      content: data.privescVectors.map((v: any, i: number) => {
        const sev = severityColor(v.severity || 'high');
        return `${sev.symbol} [VEC-${i + 1}] ${v.name}\n    Type: ${v.type}\n    Description: ${v.description}\n    Exploitation: ${v.exploitationPath}`;
      }).join('\n\n'),
      type: 'critical'
    });
  }

  // Collected Intelligence
  sections.push({
    title: 'Collected Intelligence',
    content: [
      `Network Interfaces : ${collectedData.interfaces || data.networkInfo || 'Enumerated'}`,
      `Running Services  : ${collectedData.services?.length || data.serviceCount || 0} discovered`,
      `Users Found       : ${collectedData.users?.length || data.userCount || 0} accounts`,
      `Sensitive Files   : ${collectedData.sensitiveFiles?.length || 0} found`,
      `Credentials       : ${collectedData.credentials?.length || 0} potential`,
      `Database Dumped   : ${collectedData.databaseDumped ? '⚠ YES' : 'No'}`,
    ].join('\n'),
    type: collectedData.credentials?.length > 0 ? 'warning' : 'info'
  });

  // Persistence Mechanisms
  if (data.persistenceMethods && data.persistenceMethods.length > 0) {
    sections.push({
      title: 'Persistence Mechanisms Available',
      content: data.persistenceMethods.map((p: string | any) => typeof p === 'string' ? `• ${p}` : `• ${p.name}: ${p.description}`).join('\n'),
      type: 'warning'
    });
  }

  // Lateral Movement Paths
  if (data.lateralPaths && data.lateralPaths.length > 0) {
    sections.push({
      title: 'Lateral Movement Opportunities',
      content: data.lateralPaths.map((p: any) => `→ ${p.target}: ${p.method} (${p.confidence})`).join('\n'),
      type: 'warning'
    });
  }

  // Defense Evasion Status
  sections.push({
    title: 'Defense Evasion Assessment',
    content: [
      `AV/EDR Detection  : ${data.avDetected ? '⚠ DETECTED' : 'Not Detected'}`,
      `Logging Active   : ${data.loggingActive ? '⚠ YES - Logs being captured' : 'Unknown'}`,
      `Network Monitoring: ${data.networkMonitored ? '⚠ YES - IDS/IPS present' : 'Not Detected'}`,
      `Alerts Triggered : ${data.alertsTriggered || 0}`,
    ].join('\n'),
    type: data.avDetected ? 'critical' : 'info'
  });

  // Remediation Steps
  sections.push({
    title: 'Critical Remediation Steps',
    content: [
      '→ Immediately rotate all compromised credentials',
      '→ Review and terminate suspicious sessions',
      '→ Patch identified privilege escalation vectors',
      '→ Review logs for attacker activity timeline',
      '→ Isolate affected systems if breach confirmed',
      '→ Enable enhanced logging and monitoring',
    ].join('\n'),
    type: 'info'
  });

  // Summary
  const summary = {
    accessLevel: data.accessLevel || 'Unknown',
    privescVectors: data.privescVectors?.length || 0,
    usersFound: collectedData.users?.length || data.userCount || 0,
    credentialsFound: collectedData.credentials?.length || 0,
    avDetected: !!data.avDetected,
    riskLevel: data.accessLevel?.includes('admin') ? 'CRITICAL' : data.privescVectors?.length > 0 ? 'HIGH' : 'MEDIUM',
  };

  sections.push({
    title: 'Summary',
    content: [
      ``,
      `Target Host       : ${data.target}`,
      `Access Level      : ${summary.accessLevel}`,
      `Privesc Vectors   : ${summary.privescVectors}`,
      `Users Enumerated  : ${summary.usersFound}`,
      `Credentials Found : ${summary.credentialsFound}`,
      `AV Detection      : ${summary.avDetected ? 'Detected' : 'Evaded'}`,
      `Risk Level        : ${summary.riskLevel}`,
    ].join('\n'),
    type: 'info'
  });

  return {
    toolName: 'post-exploit',
    toolType: 'Attack Tool',
    target: data.target,
    timestamp: data.timestamp,
    executionTime: data.executionTime,
    mode: data.mode || 'real',
    sections,
    summary,
  };
}

// ============================================================================
// API SCANNER REPORT
// ============================================================================

export function generateAPIScannerReport(data: any): EnhancedReport {
  const sections: ReportSection[] = [];
  const endpoints = data.endpoints || [];
  const vulnerabilities = data.vulnerabilities || [];

  sections.push({
    title: 'API Security Scanner Report',
    content: `Target API     : ${data.target}
Scan Time      : ${data.timestamp}
Execution Time : ${data.executionTime}ms
Mode           : ${data.mode || 'real'}
API Type       : ${data.apiType || 'REST/GraphQL Auto-detected'}`,
    type: 'text'
  });

  // API Information
  sections.push({
    title: 'API Fingerprint',
    content: [
      `API Type         : ${data.apiType || data.detectedType || 'REST'}`,
      `Base URL         : ${data.baseUrl || data.target}`,
      `Authentication   : ${data.authType || data.authentication || 'Detected: ' + (data.authMethod || 'None')}`,
      `Version          : ${data.version || 'Unknown'}`,
      `Framework        : ${data.framework || 'Unknown'}`,
      `Rate Limiting    : ${data.rateLimiting ? `✓ Yes (${data.rateLimit})` : '✗ Not Detected'}`,
    ].join('\n'),
    type: 'text'
  });

  // Discovered Endpoints
  if (endpoints.length > 0) {
    sections.push({
      title: 'Discovered Endpoints',
      content: endpoints.slice(0, 20).map((e: any, i: number) => {
        const method = e.method || 'GET';
        const auth = e.requiresAuth ? '🔒' : '🔓';
        return `${String(i + 1).padStart(2)}. [${method.padEnd(7)}] ${auth} ${(e.path || e.url).padEnd(40)} → ${e.status || '?'}`;
      }).join('\n') + (endpoints.length > 20 ? `\n... and ${endpoints.length - 20} more endpoints` : ''),
      type: 'info'
    });
  }

  // API Vulnerabilities
  if (vulnerabilities.length > 0) {
    const bySeverity = {
      critical: vulnerabilities.filter(v => v.severity === 'critical'),
      high: vulnerabilities.filter(v => v.severity === 'high'),
      medium: vulnerabilities.filter(v => v.severity === 'medium'),
      low: vulnerabilities.filter(v => v.severity === 'low'),
    };

    sections.push({
      title: 'API Vulnerabilities Found',
      content: [
        `CRITICAL : ${bySeverity.critical.length}`,
        `HIGH     : ${bySeverity.high.length}`,
        `MEDIUM   : ${bySeverity.medium.length}`,
        `LOW      : ${bySeverity.low.length}`,
        ``,
        ...vulnerabilities.map(v => {
          const sev = severityColor(v.severity);
          return `${sev.symbol} [${v.id}] ${v.severity?.toUpperCase()}\n    Endpoint: ${v.endpoint || v.path}\n    Issue: ${v.title || v.description}\n    OWASP: ${v.owasp || 'API-Specific'}`;
        }),
      ].join('\n'),
      type: bySeverity.critical.length > 0 ? 'critical' : bySeverity.high.length > 0 ? 'warning' : 'info'
    });
  } else {
    sections.push({
      title: 'Vulnerability Scan Result',
      content: '✓ No critical API security issues detected.',
      type: 'info'
    });
  }

  // Security Headers Check
  if (data.securityHeaders) {
    sections.push({
      title: 'API Security Headers',
      content: [
        `CORS Policy       : ${data.securityHeaders.cors?.status || (data.corsConfigured ? '✓ Configured' : '⚠ Misconfigured')}`,
        `Content-Type      : ${data.securityHeaders.contentType || 'Present'}`,
        `Rate Limit Headers : ${data.securityHeaders.rateLimit ? '✓ Present' : 'Missing'}`,
        `API Versioning    : ${data.securityHeaders.versioning ? '✓ Implemented' : 'Missing'}`,
      ].join('\n'),
      type: 'info'
    });
  }

  // Authentication Testing
  sections.push({
    title: 'Authentication & Authorization',
    content: [
      `JWT Implementation : ${data.jwt?.implemented ? (data.jwt.issues?.length > 0 ? '⚠ Issues Found' : '✓ Secure') : 'Not Used'}`,
      `OAuth2/OIDC        : ${data.oauth2?.configured ? '✓ Configured' : 'Not Configured'}`,
      `API Key Auth       : ${data.apiKeyAuth ? (data.apiKeySecure ? '✓ Secure' : '⚠ Insecure') : 'Not Used'}`,
      `Broken Access Ctrl : ${data.brokenAccessControl ? '⚠ VULNERABLE' : '✓ OK'}`,
      `IDOR Risk         : ${data.idorRisk ? '⚠ Possible' : '✓ Protected'}`,
    ].join('\n'),
    type: (data.brokenAccessControl || data.idorRisk) ? 'critical' : 'info'
  });

  // Recommendations
  sections.push({
    title: 'API Security Best Practices',
    content: [
      '→ Implement proper authentication (OAuth2/JWT with validation)',
      '→ Add rate limiting per user/API key',
      '→ Validate all input parameters strictly',
      '→ Implement proper CORS configuration',
      '→ Use HTTPS everywhere (TLS 1.2+)',
      '→ Return appropriate HTTP status codes',
      '→ Never expose sensitive data in responses',
      '→ Implement API versioning strategy',
    ].join('\n'),
    type: 'info'
  });

  // Summary
  const summary = {
    totalEndpoints: endpoints.length,
    vulnerabilitiesFound: vulnerabilities.length,
    authIssues: !!(data.brokenAccessControl || data.idorRisk),
    corsMisconfigured: !data.corsConfigured,
    riskLevel: vulnerabilities.some(v => v.severity === 'critical') ? 'CRITICAL' :
               vulnerabilities.some(v => v.severity === 'high') ? 'HIGH' :
               vulnerabilities.length > 0 ? 'MEDIUM' : 'LOW',
  };

  sections.push({
    title: 'Summary',
    content: [
      ``,
      `Target API          : ${data.target}`,
      `Endpoints Discovered: ${summary.totalEndpoints}`,
      `Vulnerabilities     : ${summary.vulnerabilitiesFound}`,
      `Auth Issues         : ${summary.authIssues ? 'Yes' : 'No'}`,
      `CORS Issues         : ${summary.corsMisconfigured ? 'Yes' : 'No'}`,
      `Risk Level          : ${summary.riskLevel}`,
    ].join('\n'),
    type: 'info'
  });

  return {
    toolName: 'api-scanner',
    toolType: 'Vulnerability Scanner',
    target: data.target,
    timestamp: data.timestamp,
    executionTime: data.executionTime,
    mode: data.mode || 'real',
    sections,
    summary,
  };
}

// ============================================================================
// CONTAINER SCANNER REPORT
// ============================================================================

export function generateContainerScannerReport(data: any): EnhancedReport {
  const sections: ReportSection[] = [];
  const images = data.images || [];
  const containers = data.containers || [];
  const vulns = data.vulnerabilities || [];

  sections.push({
    title: 'Container/Docker Security Scanner Report',
    content: `Target        : ${data.target || 'Local Docker Environment'}
Scan Time      : ${data.timestamp}
Execution Time : ${data.executionTime}ms
Mode           : ${data.mode || 'real'}`,
    type: 'text'
  });

  // Environment Overview
  sections.push({
    title: 'Container Environment Overview',
    content: [
      `Docker Version   : ${data.dockerVersion || 'Detected'}`,
      `Total Images     : ${images.length || data.imageCount || 0}`,
      `Total Containers : ${containers.length || data.containerCount || 0}`,
      `Running          : ${containers.filter(c => c.state === 'running').length || data.runningCount || 0}`,
      `Stopped          : ${containers.filter(c => c.state === 'exited').length || data.stoppedCount || 0}`,
      `Networks         : ${data.networkCount || 'Multiple'}`,
      `Volumes          : ${data.volumeCount || 'Multiple'}`,
    ].join('\n'),
    type: 'text'
  });

  // Container Details
  if (containers.length > 0) {
    sections.push({
      title: 'Container Security Assessment',
      content: containers.map((c: any) => {
        const risks = [];
        if (c.privileged) risks.push('⚠ PRIVILEGED MODE');
        if (!c.readOnlyRoot) risks.push('⚠ Writable Root');
        if (c.hostNetworking) risks.push('⚠ HOST NETWORKING');
        if (c.pidHost) risks.push('⚠ PID NAMESPACE SHARED');
        if ((c.capabilities || []).length > 5) risks.push('⚠ EXCESSIVE CAPABILITIES');
        
        return `
┌─ ${c.name || c.id?.substring(12)} ──────────────────────────────
│ Image   : ${c.image || 'N/A'}
│ State   : ${c.status || c.state || 'Unknown'}
│ Risks   : ${risks.length > 0 ? risks.join(', ') : '✓ Minimal Risk'}
│ Ports   : ${c.ports?.join(', ') || 'None exposed'}
└────────────────────────────────────────`;
      }).join(''),
      type: containers.some(c => c.privileged || c.hostNetworking) ? 'critical' : 'warning'
    });
  }

  // Image Vulnerabilities
  if (vulns.length > 0) {
    const criticalVulns = vulns.filter(v => v.severity === 'CRITICAL');
    const highVulns = vulns.filter(v => v.severity === 'HIGH');

    sections.push({
      title: 'Image Vulnerabilities (CVE)',
      content: [
        `Critical Severity : ${criticalVulns.length}`,
        `High Severity     : ${highVulns.length}`,
        `Medium Severity   : ${vulns.filter(v => v.severity === 'MEDIUM').length}`,
        `Low Severity      : ${vulns.filter(v => v.severity === 'LOW').length}`,
        ``,
        ...vulns.slice(0, 15).map(v => {
          const sev = severityColor(v.severity.toLowerCase());
          return `${sev.symbol} [${v.cveId || v.id}] ${v.severity}\n    Package: ${v.package || v.component}\n    Fixed In: ${v.fixedVersion || 'No Fix Available'}`;
        }),
        ...(vulns.length > 15 ? [`\n... and ${vulns.length - 15} more vulnerabilities`]: []),
      ].join('\n'),
      type: criticalVulns.length > 0 ? 'critical' : highVulns.length > 0 ? 'warning' : 'info'
    });
  }

  // Docker Daemon Security
  sections.push({
    title: 'Docker Daemon Security',
    content: [
      `Socket Exposure    : ${data.socketExposed ? '⚠ EXPOSED TO NETWORK' : '✓ Local Only'}`,
      `Remote API        : ${data.remoteApiEnabled ? '⚠ ENABLED (Dangerous!)' : '✓ Disabled'}`,
      `Live Restore      : ${data.liveRestore ? '✓ Enabled' : 'Disabled'}`,
      `User Namespace Remap: ${data.userNSRemap ? '✓ Enabled' : '⚠ Disabled (Recommended)'}`,
      `Logging Driver    : ${data.loggingDriver || 'json-file'}`,
    ].join('\n'),
      type: (data.socketExposed || data.remoteApiEnabled) ? 'critical' : 'info'
    });

  // Container Hardening Recommendations
  sections.push({
    title: 'Container Hardening Recommendations',
    content: [
      '→ Never run containers as root or with --privileged flag',
      '→ Use read-only filesystems (--read-only flag)',
      '→ Drop all capabilities and add only what is needed',
      '→ Use dedicated network namespaces (avoid --net=host)',
      '→ Set memory and CPU limits for all containers',
      '→ Scan images for vulnerabilities before deployment',
      '→ Use minimal base images (Alpine/Distroless)',
      '→ Enable user namespace remapping (userns-remap)',
      '→ Avoid storing secrets in environment variables',
      '→ Regularly update base images and packages',
    ].join('\n'),
    type: 'info'
  });

  // Summary
  const summary = {
    containers: containers.length,
    runningContainers: containers.filter(c => c.state === 'running').length,
    privilegedContainers: containers.filter(c => c.privileged).length,
    vulnerabilities: vulns.length,
    criticalVulns: vulns.filter(v => v.severity === 'CRITICAL').length,
    daemonExposed: !!data.socketExposed,
    riskLevel: containers.some(c => c.privileged) ? 'CRITICAL' :
               vulns.some(v => v.severity === 'CRITICAL') ? 'HIGH' :
               vulns.length > 5 ? 'MEDIUM' : 'LOW',
  };

  sections.push({
    title: 'Summary',
    content: [
      ``,
      `Target Environment  : ${data.target || 'Docker'}`,
      `Containers Analyzed : ${summary.containers}`,
      `Currently Running    : ${summary.runningContainers}`,
      `Privileged Containers: ${summary.privilegedContainers}`,
      `Vulnerabilities     : ${summary.vulnerabilities}`,
      `Critical CVEs       : ${summary.criticalVulns}`,
      `Daemon Exposed      : ${summary.daemonExposed ? 'YES ⚠' : 'NO ✓'}`,
      `Risk Level          : ${summary.riskLevel}`,
    ].join('\n'),
    type: 'info'
  });

  return {
    toolName: 'container-scanner',
    toolType: 'Infrastructure Scanner',
    target: data.target || 'Local Docker',
    timestamp: data.timestamp,
    executionTime: data.executionTime,
    mode: data.mode || 'real',
    sections,
    summary,
  };
}

// ============================================================================
// CLOUD SCANNER REPORT
// ============================================================================

export function generateCloudScannerReport(data: any): EnhancedReport {
  const sections: ReportSection[] = [];
  const findings = data.findings || [];
  const assets = data.assets || [];

  sections.push({
    title: 'Cloud Security Posture Assessment Report',
    content: `Cloud Provider : ${data.provider || data.cloudProvider || 'Auto-detected'}
Account/Project: ${data.accountId || data.projectId || 'N/A'}
Scan Time      : ${data.timestamp}
Execution Time : ${data.executionTime}ms
Mode           : ${data.mode || 'real'}`,
    type: 'text'
  });

  // Cloud Environment Overview
  sections.push({
    title: 'Cloud Environment Overview',
    content: [
      `Provider          : ${data.provider || 'AWS/Azure/GCP'}`,
      `Region(s)         : ${(data.regions || ['us-east-1']).join(', ')}`,
      `Total Assets      : ${assets.length || data.assetCount || 0}`,
      `Compute Resources : ${data.computeCount || data.instances || 0} instances`,
      `Storage Buckets   : ${data.bucketCount || data.storageBuckets || 0}`,
      `Database Instances: ${data.dbCount || data.databases || 0}`,
      `IAM Users/Roles   : ${data.iamCount || data.identityCount || 0}`,
      `Networks/VPCs     : ${data.vpcCount || data.networks || 0}`,
    ].join('\n'),
    type: 'text'
  });

  // Findings by Category
  if (findings.length > 0) {
    const categories = {
      Critical: findings.filter(f => f.severity === 'critical' || f.complianceStatus === 'FAIL'),
      Warning: findings.filter(f => f.severity === 'warning' || f.complianceStatus === 'WARNING'),
      Info: findings.filter(f => f.severity === 'info' || f.complianceStatus === 'PASS'),
    };

    sections.push({
      title: 'Security Findings Summary',
      content: [
        `CRITICAL/Failed  : ${categories.Critical.length}`,
        `Warning/At-Risk  : ${categories.Warning.length}`,
        `Passed/Compliant : ${categories.Info.length}`,
        ``,
        `Compliance Score  : ${data.complianceScore || Math.round((categories.Info.length / findings.length) * 100) || 'N/A'}%`,
      ].join('\n'),
      type: categories.Critical.length > 0 ? 'critical' : categories.Warning.length > 0 ? 'warning' : 'info'
    });

    // Detailed Findings
    sections.push({
      title: 'Detailed Findings',
      content: findings.slice(0, 20).map(f => {
        const sev = severityColor(f.severity || 'medium');
        return `${sev.symbol} [${f.id || f.checkId}] ${f.title || f.description}\n    Resource: ${f.resource || f.resourceId}\n    Category: ${f.category || 'General'}\n    Remediation: ${f.remediation || 'See docs'}`;
      }).join('\n---\n'),
      type: categories.Critical.length > 0 ? 'critical' : 'warning'
    });
  }

  // Specific Cloud Checks
  sections.push({
    title: 'Critical Security Checks',
    content: [
      `Public Exposure    : ${data.publicExposure?.length > 0 ? `⚠ ${data.publicExposure.length} resources public!` : '✓ No public exposure'}`,
      `Encryption at Rest : ${data.encryptionAtRest ? '✓ Enabled' : '⚠ Not enforced'}`,
      `Encryption Transit : ${data.encryptionTransit ? '✓ TLS Required' : '⚠ Not enforced'}`,
      `MFA Enforcement    : ${data.mfaEnforced ? '✓ Required' : '⚠ NOT REQUIRED (Critical!)'}`,
      `Logging/Monitoring : ${data.loggingEnabled ? '✓ Enabled' : '⚠ Insufficient'}`,
      `Backup Configured : ${data.backupConfigured ? '✓ Yes' : '⚠ No automated backups'}`,
      `Least Privilege IAM: ${data.leastPrivilege ? '✓ Enforced' : '⚠ Over-permissive roles'}`,
    ].join('\n'),
      type: (!data.mfaEnforced || data.publicExposure?.length > 0) ? 'critical' : 'warning'
    });

  // Cost Optimization Notes
  if (data.costFindings) {
    sections.push({
      title: 'Cost Optimization Opportunities',
      content: data.costFindings.map((f: string | any) => typeof f === 'string' ? `• ${f}` : `• ${f.resource}: ${f.saving}/mo potential`).join('\n'),
      type: 'info'
    });
  }

  // Recommendations
  sections.push({
    title: 'Cloud Security Recommendations',
    content: [
      '→ Enable MFA for all accounts (especially root/admin)',
      '→ Implement least privilege IAM policies',
      '→ Enable encryption at rest and in transit by default',
      '→ Configure VPC flow logs and CloudTrail auditing',
      '→ Set up automated backup and disaster recovery',
      '→ Regularly review and remove unused resources',
      '→ Use security groups to restrict network access',
      '→ Enable guard duty/threat detection services',
    ].join('\n'),
    type: 'info'
  });

  // Summary
  const summary = {
    provider: data.provider || 'Multi-cloud',
    assetsScanned: assets.length || data.assetCount || 0,
    criticalIssues: findings.filter(f => f.severity === 'critical').length,
    complianceScore: data.complianceScore || 'N/A',
    mfaEnforced: !!data.mfaEnforced,
    publicResources: data.publicExposure?.length || 0,
    riskLevel: !data.mfaEnforced ? 'CRITICAL' :
               data.publicExposure?.length > 0 ? 'HIGH' :
               findings.filter(f => f.severity === 'critical').length > 2 ? 'MEDIUM' : 'LOW',
  };

  sections.push({
    title: 'Summary',
    content: [
      ``,
      `Cloud Provider     : ${summary.provider}`,
      `Assets Scanned     : ${summary.assetsScanned}`,
      `Critical Issues    : ${summary.criticalIssues}`,
      `Compliance Score   : ${summary.complianceScore}%`,
      `MFA Enforced       : ${summary.mfaEnforced ? 'Yes' : 'NO ⚠'}`,
      `Public Resources   : ${summary.publicResources}`,
      `Risk Level         : ${summary.riskLevel}`,
    ].join('\n'),
    type: 'info'
  });

  return {
    toolName: 'cloud-scanner',
    toolType: 'Cloud Security',
    target: data.target || data.provider || 'Cloud',
    timestamp: data.timestamp,
    executionTime: data.executionTime,
    mode: data.mode || 'real',
    sections,
    summary,
  };
}

// ============================================================================
// COMPLIANCE CHECKER REPORT
// ============================================================================

export function generateComplianceCheckerReport(data: any): EnhancedReport {
  const sections: ReportSection[] = [];
  const checks = data.checks || data.controls || [];
  const framework = data.framework || data.standard || 'CIS';

  sections.push({
    title: `Compliance Assessment Report - ${framework}`,
    content: `Framework      : ${framework}
Target        : ${data.target || 'Organization Systems'}
Scan Time      : ${data.timestamp}
Execution Time : ${data.executionTime}ms
Mode           : ${data.mode || 'real'}
Assessor       : SECURITI Automated Compliance Scanner`,
    type: 'text'
  });

  // Overall Compliance Score
  const score = data.overallScore ?? data.score ?? 75;
  sections.push({
    title: 'Overall Compliance Score',
    content: [
      ``,
      `╔════════════════════════════════════════╗`,
      `║                                          ║`,
      `║${`     COMPLIANCE SCORE: ${score}%`.padEnd(43)}║`,
      `║${getGrade(score).padEnd(43)}║`,
      `║                                          ║`,
      `╚════════════════════════════════════════╝`,
    ].join('\n'),
    type: score >= 80 ? 'info' : score >= 60 ? 'warning' : 'critical'
  });

  // Control Categories
  if (checks.length > 0) {
    const passed = checks.filter(c => c.status === 'pass' || c.result === 'PASS');
    const failed = checks.filter(c => c.status === 'fail' || c.result === 'FAIL');
    const warning = checks.filter(c => c.status === 'warn' || c.result === 'WARNING');
    const manual = checks.filter(c => c.status === 'manual' || c.result === 'MANUAL');

    sections.push({
      title: 'Control Status Summary',
      content: [
        `Total Controls Assessed : ${checks.length}`,
        `Passed                 : ${passed.length} ✅`,
        `Failed                 : ${failed.length} ❌`,
        `Warning                : ${warning.length} ⚠️`,
        `Manual Review Required : ${manual.length} 📋`,
        ``,
        `Pass Rate              : ${Math.round((passed.length / checks.length) * 100)}%`,
      ].join('\n'),
      type: failed.length > 5 ? 'critical' : failed.length > 0 ? 'warning' : 'info'
    });

    // Failed Controls Detail
    if (failed.length > 0) {
      sections.push({
        title: '❌ Failed Controls (Remediation Required)',
        content: failed.map(c => `[${c.controlId || c.id}] ${c.title || c.name}\n    Section: ${c.section || c.category}\n    Reason: ${c.reason || c.details}\n    Impact: ${c.impact || 'Non-compliant'}`).join('\n\n'),
        type: 'critical'
      });
    }
  }

  // Framework-Specific Sections
  if (framework.toUpperCase().includes('CIS')) {
    sections.push({
      title: 'CIS Controls Coverage',
      content: [
        `1. Inventory & Control    : ${data.coverage?.inventory || 'Assessed'}`,
        `2. Secure Configuration   : ${data.coverage?.secureConfig || 'Assessed'}`,
        `3. Continuous Vulnerability: ${data.coverage?.vulnMgmt || 'Assessed'}`,
        `4. Controlled Access      : ${data.coverage?.accessControl || 'Assessed'}`,
        `5. Maintenance & Logging : ${data.coverage?.maintenance || 'Assessed'}`,
        `6. Protective Measures   : ${data.coverage?.protective || 'Assessed'}`,
      ].join('\n'),
      type: 'text'
    });
  }

  if (framework.toUpperCase().includes('PCI')) {
    sections.push({
      title: 'PCI-DSS Requirements Status',
      content: [
        `Req 1: Firewall Config    : ${data.pci?.req1 || 'Assessed'}`,
        `Req 2: Default Credentials: ${data.pci?.req2 || 'Assessed'}`,
        `Req 3: Cardholder Data    : ${data.pci?.req3 || 'Assessed'}`,
        `Req 4: Encryption         : ${data.pci?.req4 || 'Assessed'}`,
        `Req 6: Secure Systems     : ${data.pci?.req6 || 'Assessed'}`,
        `Req 10: Tracking/Monitoring: ${data.pci?.req10 || 'Assessed'}`,
        `Req 11: Security Testing  : ${data.pci?.req11 || 'Assessed'}`,
        `Req 12: Information Sec   : ${data.pci?.req12 || 'Assessed'}`,
      ].join('\n'),
      type: 'text'
    });
  }

  // Evidence Collection
  if (data.evidence && data.evidence.length > 0) {
    sections.push({
      title: 'Collected Evidence',
      content: data.evidence.slice(0, 10).map(e => `• ${e.type || 'Screenshot'}: ${e.description || e.path}`).join('\n'),
      type: 'info'
    });
  }

  // Remediation Roadmap
  sections.push({
    title: 'Prioritized Remediation Roadmap',
    content: [
      'Phase 1 (Immediate): Address all CRITICAL failed controls',
      'Phase 2 (30 days): Resolve HIGH priority gaps',
      'Phase 3 (60 days): Complete MEDIUM priority items',
      'Phase 4 (90 days): Document MANUAL controls with evidence',
      'Ongoing: Continuous monitoring and re-assessment',
    ].join('\n'),
    type: 'info'
  });

  // Summary
  const summary = {
    framework,
    overallScore: score,
    controlsTotal: checks.length,
    controlsPassed: checks.filter(c => c.status === 'pass' || c.result === 'PASS').length,
    controlsFailed: checks.filter(c => c.status === 'fail' || c.result === 'FAIL').length,
    grade: getGrade(score),
    riskLevel: score >= 80 ? 'LOW' : score >= 60 ? 'MEDIUM' : 'HIGH',
  };

  sections.push({
    title: 'Executive Summary',
    content: [
      ``,
      `Framework          : ${summary.framework}`,
      `Overall Score      : ${summary.overallScore}%`,
      `Grade              : ${summary.grade}`,
      `Controls Passed    : ${summary.controlsPassed}/${summary.controlsTotal}`,
      `Controls Failed    : ${summary.controlsFailed}`,
      `Compliance Status  : ${summary.overallScore >= 80 ? 'COMPLIANT' : 'NON-COMPLIANT'}`,
      `Risk Level         : ${summary.riskLevel}`,
    ].join('\n'),
    type: 'info'
  });

  return {
    toolName: 'compliance-checker',
    toolType: 'Compliance',
    target: data.target || framework,
    timestamp: data.timestamp,
    executionTime: data.executionTime,
    mode: data.mode || 'real',
    sections,
    summary,
  };
}

function getGrade(score: number): string {
  if (score >= 90) return 'Grade: A (Excellent)';
  if (score >= 80) return 'Grade: B (Good)';
  if (score >= 70) return 'Grade: C (Satisfactory)';
  if (score >= 60) return 'Grade: D (Needs Improvement)';
  return 'Grade: F (Non-Compliant)';
}

// ============================================================================
// AUTH SCANNER REPORT
// ============================================================================

export function generateAuthScannerReport(data: any): EnhancedReport {
  const sections: ReportSection[] = [];
  const tests = data.tests || data.authTests || [];
  const vulnerabilities = data.vulnerabilities || [];

  sections.push({
    title: 'Authentication Security Scanner Report',
    content: `Target Application: ${data.target}
Scan Time         : ${data.timestamp}
Execution Time    : ${data.executionTime}ms
Mode              : ${data.mode || 'real'}`,
    type: 'text'
  });

  // Authentication Methods Detected
  sections.push({
    title: 'Authentication Methods Detected',
    content: [
      `Login Endpoint    : ${data.loginEndpoint || data.loginUrl || 'Discovered'}`,
      `Auth Methods      : ${(data.authMethods || ['Form-Based', 'Session']).join(', ')}`,
      `Password Policy   : ${data.passwordPolicy || 'Detected'}`,
      `2FA/MFA Available : ${data.mfaAvailable ? '✓ YES' : '✗ NOT AVAILABLE'}`,
      `OAuth Provider    : ${data.oauthProvider || 'None'}`,
      `SSO Configured    : ${data.ssoConfigured ? '✓ YES' : 'No'}`,
      `Session Management: ${data.sessionManagement || 'Cookie-based'}`,
    ].join('\n'),
    type: !data.mfaAvailable ? 'warning' : 'info'
  });

  // Authentication Tests
  if (tests.length > 0) {
    sections.push({
      title: 'Authentication Security Tests',
      content: tests.map(t => {
        const passed = t.status === 'pass' || t.result === 'secure';
        return `${passed ? '✓' : '⚠'} [${t.testId || t.id}] ${t.name || t.test}\n    Result: ${t.result || t.status}\n    Details: ${t.details || t.description}`;
      }).join('\n\n'),
      type: tests.every(t => t.status === 'pass' || t.result === 'secure') ? 'info' : 'warning'
    });
  }

  // Vulnerabilities Found
  if (vulnerabilities.length > 0) {
    sections.push({
      title: 'Authentication Vulnerabilities',
      content: vulnerabilities.map(v => {
        const sev = severityColor(v.severity);
        return `${sev.symbol} [${v.id}] ${v.severity?.toUpperCase()}\n    Issue: ${v.title || v.description}\n    Location: ${v.location || v.endpoint}\n    Impact: ${v.impact}\n    Fix: ${v.remediation}`;
      }).join('\n\n'),
      type: vulnerabilities.some(v => v.severity === 'critical') ? 'critical' : 'warning'
    });
  }

  // Session Security
  sections.push({
    title: 'Session Security Analysis',
    content: [
      `Cookie Security    : ${data.cookieSecurity?.secure ? '✓ Secure Flag Set' : '⚠ Missing Secure Flag'}`,
      `HttpOnly Cookies   : ${data.cookieSecurity?.httpOnly ? '✓ HttpOnly Set' : '⚠ HttpOnly Missing'}`,
      `SameSite Attribute : ${data.cookieSecurity?.sameSite ? `✓ ${data.cookieSecurity.sameSite}` : '⚠ Not Set'}`,
      `Session Timeout    : ${data.sessionTimeout ? `✓ ${data.sessionTimeout}` : '⚠ No Timeout!'}`,
      `Session Fixation  : ${data.sessionFixation ? '⚠ VULNERABLE' : '✓ Protected'}`,
      `Concurrent Sessions: ${data.concurrentSessions ? '⚠ Allowed' : '✓ Limited to 1'}`,
    ].join('\n'),
      type: (data.sessionFixation || !data.sessionTimeout) ? 'critical' : 'warning'
    });

  // Password Policy Analysis
  sections.push({
    title: 'Password Policy Assessment',
    content: [
      `Min Length         : ${data.passwordPolicy?.minLength || 'Unknown'} characters`,
      `Complexity Req     : ${data.passwordPolicy?.complexity ? '✓ Enforced' : '⚠ Not Enforced'}`,
      `History Check      : ${data.passwordPolicy?.historyCheck ? '✓ Prevents Reuse' : 'Not Checked'}`,
      `Lockout Policy     : ${data.lockoutPolicy ? `✓ After ${data.lockoutPolicy} attempts` : '⚠ No Lockout!'}`,
      `Password Expiry    : ${data.passwordExpiry ? `✓ Every ${data.passwordExpiry}` : '⚠ No Expiry'}`,
      `Breach Check       : ${data.breachCheck ? '✓ Enabled' : '⚠ Not Checking Breached PWs'}`,
    ].join('\n'),
      type: !data.lockoutPolicy ? 'critical' : 'warning'
    });

  // Recommendations
  sections.push({
    title: 'Authentication Hardening Recommendations',
    content: [
      '→ Implement multi-factor authentication (MFA)',
      '→ Enforce strong password policy (12+ chars, complexity)',
      '→ Set secure cookie flags (Secure, HttpOnly, SameSite)',
      '→ Implement account lockout after failed attempts',
      '→ Set reasonable session timeout (15-30 min)',
      '→ Check passwords against breach databases',
      '→ Implement CAPTCHA on login forms',
      '→ Log all authentication events for audit',
    ].join('\n'),
    type: 'info'
  });

  // Summary
  const summary = {
    mfaAvailable: !!data.mfaAvailable,
    sessionFixation: !!data.sessionFixation,
    lockoutPolicy: !!data.lockoutPolicy,
    vulnerabilitiesFound: vulnerabilities.length,
    criticalIssues: vulnerabilities.filter(v => v.severity === 'critical').length,
    riskLevel: vulnerabilities.some(v => v.severity === 'critical') ? 'CRITICAL' :
               !data.mfaAvailable ? 'HIGH' :
               vulnerabilities.length > 2 ? 'MEDIUM' : 'LOW',
  };

  sections.push({
    title: 'Summary',
    content: [
      ``,
      `Target App         : ${data.target}`,
      `MFA Enabled        : ${summary.mfaAvailable ? 'Yes' : 'NO ⚠'}`,
      `Session Fixation  : ${summary.sessionFixation ? 'VULNERABLE ⚠' : 'Protected ✓'}`,
      `Lockout Policy     : ${summary.lockoutPolicy ? 'Active ✓' : 'MISSING ⚠'}`,
      `Vulnerabilities    : ${summary.vulnerabilitiesFound}`,
      `Critical Issues    : ${summary.criticalIssues}`,
      `Risk Level         : ${summary.riskLevel}`,
    ].join('\n'),
    type: 'info'
  });

  return {
    toolName: 'auth-scanner',
    toolType: 'Vulnerability Scanner',
    target: data.target,
    timestamp: data.timestamp,
    executionTime: data.executionTime,
    mode: data.mode || 'real',
    sections,
    summary,
  };
}

// ============================================================================
// INFORMATION DISCLOSURE SCANNER REPORT
// ============================================================================

export function generateDisclosureScannerReport(data: any): EnhancedReport {
  const sections: ReportSection[] = [];
  const disclosures = data.disclosures || data.findings || [];
  
  const disclosureTypes = {
    sensitive: disclosures.filter(d => d.type === 'sensitive' || d.category === 'Sensitive Data'),
    debug: disclosures.filter(d => d.type === 'debug' || d.category === 'Debug Info'),
    git: disclosures.filter(d => d.type === 'git' || d.category === 'Version Control'),
    backup: disclosures.filter(d => d.type === 'backup' || d.category === 'Backup Files'),
    config: disclosures.filter(d => d.type === 'config' || d.category === 'Configuration'),
    error: disclosures.filter(d => d.type === 'error' || d.category === 'Error Messages'),
    other: disclosures.filter(d => !['sensitive', 'debug', 'git', 'backup', 'config', 'error'].includes(d.type) && !['Sensitive Data', 'Debug Info', 'Version Control', 'Backup Files', 'Configuration', 'Error Messages'].includes(d.category)),
  };

  sections.push({
    title: 'Information Disclosure Scanner Report',
    content: `Target URL     : ${data.target}
Scan Time      : ${data.timestamp}
Execution Time : ${data.executionTime}ms
Mode           : ${data.mode || 'real'}`,
    type: 'text'
  });

  // Disclosure Summary
  sections.push({
    title: 'Information Disclosure Summary',
    content: [
      `Total Disclosures Found : ${disclosures.length}`,
      ``,
      `Sensitive Data Leaks    : ${disclosureTypes.sensitive.length} ${disclosureTypes.sensitive.length > 0 ? '⚠' : ''}`,
      `Debug Information       : ${disclosureTypes.debug.length} ${disclosureTypes.debug.length > 0 ? '⚠' : ''}`,
      `Version Control Files   : ${disclosureTypes.git.length} ${disclosureTypes.git.length > 0 ? '⚠' : ''}`,
      `Backup Files            : ${disclosureTypes.backup.length} ${disclosureTypes.backup.length > 0 ? '⚠' : ''}`,
      `Config Files Exposed    : ${disclosureTypes.config.length} ${disclosureTypes.config.length > 0 ? '⚠' : ''}`,
      `Verbose Errors          : ${disclosureTypes.error.length} ${disclosureTypes.error.length > 0 ? '⚠' : ''}`,
      `Other                   : ${disclosureTypes.other.length}`,
    ].join('\n'),
    type: disclosures.length > 5 ? 'critical' : disclosures.length > 0 ? 'warning' : 'info'
  });

  // Detailed Disclosures
  if (disclosures.length > 0) {
    sections.push({
      title: 'Detailed Findings',
      content: disclosures.map(d => {
        const sev = severityColor(d.severity || (['sensitive', 'config'].includes(d.type || d.category) ? 'high' : 'medium'));
        return `${sev.symbol} [${d.id || 'DISC-' + Math.random().toString(36).substr(2, 4).toUpperCase()}] ${d.severity?.toUpperCase() || 'MEDIUM'}
├── Location : ${d.url || d.location || d.path || data.target}
├── Type     : ${d.type || d.category || 'Information Disclosure'}
├── Description: ${d.title || d.description || d.name}
├── Evidence : ${(d.evidence || d.sample || '').substring(0, 80)}...
└── Fix      : ${d.remediation || 'Remove sensitive information from response'}`;
      }).join('\n\n'),
      type: disclosureTypes.sensitive.length > 0 || disclosureTypes.config.length > 0 ? 'critical' : 'warning'
    });
  } else {
    sections.push({
      title: 'Scan Result',
      content: '✓ No significant information disclosures detected.\n\nThe application appears to properly handle sensitive information.',
      type: 'info'
    });
  }

  // Sensitive Data Types (if found)
  if (disclosureTypes.sensitive.length > 0) {
    sections.push({
      title: '⚠ SENSITIVE DATA EXPOSURE',
      content: disclosureTypes.sensitive.map(d => `• ${d.title || d.description}: ${(d.url || d.path).substring(0, 60)}`).join('\n'),
      type: 'critical'
    });
  }

  // Common Sensitive Paths Checked
  sections.push({
    title: 'Sensitive Paths Checked',
    content: [
      `Version Control: .git, .svn, .hg directories`,
      `Backup Files    : .bak, .old, .swp, ~ files`,
      `Config Files    : .env, config.php, web.xml, .htaccess`,
      `Debug Files     : debug.php, test.php, phpinfo()`,
      `Admin Panels    : admin, wp-admin, phpmyadmin`,
      `Secrets         : .aws, credentials.json, id_rsa`,
      `Logs            : error.log, access.log, *.log`,
    ].join('\n'),
    type: 'text'
  });

  // Response Header Analysis
  if (data.headers) {
    sections.push({
      title: 'Information-Leaking Headers',
      content: [
        `Server          : ${data.headers.server ? `⚠ Exposed: ${data.headers.server}` : '✓ Hidden/Modified'}`,
        `X-Powered-By    : ${data.headers.xPoweredBy ? `⚠ Exposed: ${data.headers.xPoweredBy}` : '✓ Not Present'}`,
        `X-ASPNET-Version: ${data.headers.xAspNetVersion ? '⚠ Exposed' : '✓ Not Present'}`,
        `X-Debug-Token    : ${data.headers.debugToken ? '⚠ EXPOSED!' : '✓ Not Present'}`,
      ].join('\n'),
      type: (data.headers.server || data.headers.xPoweredBy || data.headers.debugToken) ? 'warning' : 'info'
    });
  }

  // Error Handling Assessment
  sections.push({
    title: 'Error Handling Assessment',
    content: [
      `Stack Traces Visible : ${data.stackTraces ? '⚠ YES (Critical!)' : '✓ No'}`,
      `Debug Mode           : ${data.debugMode ? '⚠ ENABLED!' : '✓ Off'}`,
      `Custom Error Pages   : ${data.customErrors ? '✓ Implemented' : '⚠ Using defaults'}`,
      `Detailed SQL Errors  : ${data.sqlErrors ? '⚠ Exposed' : '✓ Generic messages'}`,
      `Path Disclosure      : ${data.pathDisclosure ? '⚠ Possible' : '✓ Protected'}`,
    ].join('\n'),
      type: (data.stackTraces || data.debugMode) ? 'critical' : 'warning'
  });

  // Recommendations
  sections.push({
    title: 'Information Disclosure Prevention',
    content: [
      '→ Remove all sensitive files from web root (.git, .env, etc.)',
      '→ Configure server to hide version information',
      '→ Disable debug mode in production',
      '→ Implement custom error pages without details',
      '→ Remove unnecessary response headers',
      '→ Ensure stack traces never reach clients',
      '→ Review all API responses for data leakage',
      '→ Implement Content-Security-Policy headers',
    ].join('\n'),
    type: 'info'
  });

  // Summary
  const summary = {
    totalDisclosures: disclosures.length,
    sensitiveData: disclosureTypes.sensitive.length,
    debugInfo: disclosureTypes.debug.length,
    versionControl: disclosureTypes.git.length,
    configFiles: disclosureTypes.config.length,
    verboseErrors: disclosureTypes.error.length,
    riskLevel: disclosureTypes.sensitive.length > 0 ? 'CRITICAL' :
               disclosures.length > 10 ? 'HIGH' :
               disclosures.length > 3 ? 'MEDIUM' : 'LOW',
  };

  sections.push({
    title: 'Summary',
    content: [
      ``,
      `Target URL          : ${data.target}`,
      `Total Disclosures   : ${summary.totalDisclosures}`,
      `Sensitive Data      : ${summary.sensitiveData}`,
      `Debug Info          : ${summary.debugInfo}`,
      `Version Control     : ${summary.versionControl}`,
      `Config Files        : ${summary.configFiles}`,
      `Verbose Errors      : ${summary.verboseErrors}`,
      `Risk Level          : ${summary.riskLevel}`,
    ].join('\n'),
    type: 'info'
  });

  return {
    toolName: 'disclosure-scanner',
    toolType: 'Vulnerability Scanner',
    target: data.target,
    timestamp: data.timestamp,
    executionTime: data.executionTime,
    mode: data.mode || 'real',
    sections,
    summary,
  };
}

// ============================================================================
// GENERIC REPORT GENERATOR (fallback for truly unknown tools)
// ============================================================================

export function generateGenericReport(toolName: string, data: any): EnhancedReport {
  const sections: ReportSection[] = [];

  const toolDisplayNames: Record<string, string> = {
    'brute-forcer': 'Brute Force Attack Test',
    'hash-cracker': 'Hash Cracking Analysis',
    'post-exploit': 'Post-Exploitation Analysis',
    'api-scanner': 'API Security Scanner',
    'container-scanner': 'Container Security Scanner',
    'cloud-scanner': 'Cloud Security Scanner',
    'compliance-checker': 'Compliance Checker',
    'auth-scanner': 'Authentication Security Scanner',
    'disclosure-scanner': 'Information Disclosure Scanner',
  };

  sections.push({
    title: `${toolDisplayNames[toolName] || toolName} Report`,
    content: `Target        : ${data.target}
Scan Time      : ${data.timestamp}
Execution Time : ${data.executionTime}ms
Mode           : ${data.mode || 'real'}`,
    type: 'text'
  });

  // Findings
  if (data.findings && Array.isArray(data.findings) && data.findings.length > 0) {
    sections.push({
      title: 'Findings',
      content: data.findings.map((f: any) => {
        const sev = severityColor(f.severity);
        return `${sev.symbol} [${f.id}] ${f.severity?.toUpperCase() || 'INFO'}\n    ${f.title || f.description}`;
      }).join('\n\n'),
      type: data.findings.some((f: any) => ['critical', 'high'].includes(f.severity)) ? 'warning' : 'info'
    });
  }

  // Vulnerabilities
  if (data.vulnerabilities && Array.isArray(data.vulnerabilities) && data.vulnerabilities.length > 0) {
    sections.push({
      title: 'Vulnerabilities',
      content: data.vulnerabilities.map((v: any) => {
        const sev = severityColor(v.severity);
        return `${sev.symbol} ${v.id}: ${v.description || v.title}`;
      }).join('\n'),
      type: data.vulnerabilities.some((v: any) => ['critical', 'high'].includes(v.severity)) ? 'critical' : 'warning'
    });
  }

  // Summary info
  if (data.summary) {
    sections.push({
      title: 'Summary',
      content: Object.entries(data.summary).map(([k, v]) => `${k}: ${v}`).join('\n'),
      type: 'info'
    });
  }

  // Recommendations
  if (data.recommendations && Array.isArray(data.recommendations) && data.recommendations.length > 0) {
    sections.push({
      title: 'Recommendations',
      content: data.recommendations.map((r: string) => `→ ${r}`).join('\n'),
      type: 'info'
    });
  }

  return {
    toolName,
    toolType: 'Security Tool',
    target: data.target,
    timestamp: data.timestamp,
    executionTime: data.executionTime,
    mode: data.mode || 'real',
    sections,
    summary: data.summary || {},
  };
}

// ============================================================================
// MAIN EXPORT - Generate enhanced report based on tool name
// ============================================================================

export function generateEnhancedReport(toolName: string, data: any): EnhancedReport {
  switch (toolName) {
    case 'dns-enumerator':
      return generateDNSEnumerationReport(data);
    case 'tls-analyzer':
      return generateTLSReport(data);
    case 'port-scanner':
      return generatePortScanReport(data);
    case 'headers-scanner':
      return generateHeadersReport(data);
    case 'sqli-scanner':
      return generateSQLInjectionReport(data);
    case 'xss-scanner':
      return generateXSSReport(data);
    case 'web-scanner':
      return generateWebScanReport(data);
    case 'waf-detector':
      return generateWAFReport(data);
    case 'tech-detector':
      return generateTechDetectionReport(data);
    case 'directory-buster':
      return generateDirectoryBruteReport(data);
    case 'subdomain-scanner':
      return generateSubdomainReport(data);
    case 'fuzzer':
      return generateFuzzingReport(data);
    case 'ssrf-scanner':
      return generateSSRFReport(data);
    case 'xxe-scanner':
      return generateXXEReport(data);
    case 'path-traversal-scanner':
      return generatePathTraversalReport(data);
    case 'csrf-scanner':
      return generateCSRFReport(data);
    case 'cmdi-scanner':
      return generateCMDIReport(data);
    case 'exploit-verifier':
      return generateExploitVerificationReport(data);
    case 'attack-mapper':
      return generateAttackMappingReport(data);
    case 'service-fingerprinter':
      return generateServiceFingerprintReport(data);
    case 'host-discovery':
      return generateHostDiscoveryReport(data);
    // Dedicated reports for remaining 9 tools
    case 'brute-forcer':
      return generateBruteForcerReport(data);
    case 'hash-cracker':
      return generateHashCrackerReport(data);
    case 'post-exploit':
      return generatePostExploitReport(data);
    case 'api-scanner':
      return generateAPIScannerReport(data);
    case 'container-scanner':
      return generateContainerScannerReport(data);
    case 'cloud-scanner':
      return generateCloudScannerReport(data);
    case 'compliance-checker':
      return generateComplianceCheckerReport(data);
    case 'auth-scanner':
      return generateAuthScannerReport(data);
    case 'disclosure-scanner':
      return generateDisclosureScannerReport(data);
    default:
      return generateGenericReport(toolName, data);
  }
}

// ============================================================================
// TEXT RENDERER - Convert report to plain text (for PDF export, etc.)
// ============================================================================

export function renderReportAsText(report: EnhancedReport): string {
  const lines: string[] = [];
  
  // Main header
  lines.push(formatHeader(report.sections[0]?.title || `${report.toolName} Report`));
  lines.push('');
  
  // Process each section
  for (const section of report.sections.slice(1)) {
    lines.push(formatSection(section.title));
    lines.push(section.content as string);
  }
  
  return lines.join('\n');
}

// ============================================================================
// HTML RENDERER - Convert report to HTML (for display)
// ============================================================================

export function renderReportAsHTML(report: EnhancedReport): string {
  const sectionsHTML = report.sections.map(section => {
    let contentHTML: string;
    
    if (Array.isArray(section.content)) {
      contentHTML = `<div class="report-content">${section.content.map(item => `<div class="report-line">${escapeHtml(String(item))}</div>`).join('')}</div>`;
    } else {
      contentHTML = `<div class="report-content">${escapeHtml(section.content)}</div>`;
    }
    
    const typeClass = section.type ? ` report-section-${section.type}` : '';
    
    return `
      <div class="report-section${typeClass}">
        <h3 class="report-section-title">${escapeHtml(section.title)}</h3>
        ${contentHTML}
      </div>
    `;
  }).join('');

  return `
    <div class="enhanced-report" data-tool="${report.toolName}" data-mode="${report.mode}">
      <div class="report-header">
        <h2>${escapeHtml(report.sections[0]?.title || `${report.toolName} Report`)}</h2>
        <div class="report-meta">
          <span class="mode-badge mode-${report.mode}">${report.mode.toUpperCase()}</span>
          <span class="execution-time">${report.executionTime}ms</span>
        </div>
      </div>
      ${sectionsHTML}
      <div class="report-footer">
        <p>Generated by SECURITI Enterprise Security Platform</p>
        <p class="timestamp">${report.timestamp}</p>
      </div>
    </div>
  `;
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/\n/g, '<br>');
}
