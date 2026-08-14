/**
 * MITRE ATT&CK Vulnerability-to-Technique Mapping API Route
 * 
 * Maps vulnerabilities to MITRE ATT&CK techniques based on:
 * - Vulnerability type and category
 - CVE classification
 - Attack vector analysis
 - Known exploit patterns
 * 
 * @route POST /api/mitre/map
 * @version 1.0.0
 */

import { NextRequest, NextResponse } from 'next/server';

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

type CoverageStatus = 'detected' | 'partial' | 'gap' | 'na';

interface Technique {
  id: string;
  name: string;
  description: string;
  tactic: string;
  tacticId: string;
  platforms: string[];
  dataSources: string[];
  detection: string;
  mitigation: string;
  coverage: CoverageStatus;
}

interface Vulnerability {
  id: string;
  name: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  category: string;
  cwe?: string;
  cvss?: number;
}

interface MappingResult {
  vulnId: string;
  vulnName: string;
  severity: string;
  mappedTechniques: Technique[];
  confidence: number;
  evidence: EvidenceItem[];
  recommendations: string[];
}

interface EvidenceItem {
  type: 'pattern' | 'cwe' | 'vector' | 'historical';
  description: string;
  weight: number;
}

// ============================================================================
// TECHNIQUE DATABASE (Subset for mapping)
// ============================================================================

const TECHNIQUE_DATABASE: Record<string, Technique[]> = {
  // Web Application Exploitation techniques
  'web-app': [
    { id: 'T1190', name: 'Exploit Public-Facing Application', description: 'Exploiting a vulnerability in an internet-facing application to gain initial access', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['Windows', 'Linux', 'macOS', 'Network'], dataSources: ['Web application logs', 'Netflow', 'WAF logs'], detection: 'WAF, IDS/IPS alerts, application logging', mitigation: 'Patch management, WAF deployment, input validation', coverage: 'detected' },
    { id: 'T1203', name: 'Exploitation for Client Execution', description: 'Exploiting a software vulnerability to execute code on a client system', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process crash logs', 'Antivirus logs'], detection: 'Exploit protection, EDR behavioral detection', mitigation: 'Patch applications, application sandboxing, ASLR/DEP', coverage: 'gap' },
    { id: 'T1068', name: 'Exploitation for Privilege Escalation', description: 'Exploiting a software vulnerability to gain elevated permissions', tactic: 'Privilege Escalation', tacticId: 'TA0004', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process crash logs', 'Exploit protection logs'], detection: 'Exploit protection, privilege escalation alerts', mitigation: 'Patch OS and software, run as non-administrator', coverage: 'gap' },
    { id: 'T1505', name: 'Server Software Component', description: 'Modifying or exploiting server software components for persistence or access', tactic: 'Persistence', tacticId: 'TA0003', platforms: ['Windows', 'Linux'], dataSources: ['File logs', 'Web logs', 'Configuration logs'], detection: 'Web content integrity monitoring, configuration change detection', mitigation: 'Server hardening, component updates, configuration management', coverage: 'partial' },
  ],
  
  // SQL Injection specific
  'sqli': [
    { id: 'T1190', name: 'Exploit Public-Facing Application', description: 'SQL injection through web application vulnerability', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['Windows', 'Linux', 'macOS', 'Network'], dataSources: ['Web application logs', 'Database logs', 'WAF logs'], detection: 'WAF SQL injection rules, database query monitoring', mitigation: 'Parameterized queries, stored procedures, input validation', coverage: 'detected' },
    { id: 'T1005', name: 'Data from Local System', description: 'Exfiltrating data from databases via SQL injection', tactic: 'Collection', tacticId: 'TA0009', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Database query logs', 'Data access logs'], detection: 'Unusual database queries, large result sets', mitigation: 'DLP, database activity monitoring, least privilege DB accounts', coverage: 'detected' },
  ],
  
  // Authentication bypass techniques
  'auth': [
    { id: 'T1078', name: 'Valid Accounts', description: 'Using stolen or default credentials obtained via auth bypass', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['Windows', 'Linux', 'macOS', 'Network', 'SaaS', 'IaaS'], dataSources: ['Authentication logs', 'Account usage logs'], detection: 'Impossible travel detection, anomaly detection, failed login patterns', mitigation: 'MFA, password policies, account lockout, credential hygiene', coverage: 'detected' },
    { id: 'T1110', name: 'Brute Force', description: 'Brute forcing authentication after bypassing rate limits', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows', 'Linux', 'macOS', 'Network', 'SaaS', 'IaaS'], dataSources: ['Authentication logs', 'Account lockout logs'], detection: 'Brute force detection, failed login tracking, pattern analysis', mitigation: 'Account lockout, rate limiting, MFA, CAPTCHA', coverage: 'detected' },
    { id: 'T1557', name: 'Adversary-in-the-Middle', description: 'Intercepting authentication tokens via MitM attacks', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows', 'Linux', 'macOS', 'Network'], dataSources: ['Network traffic', 'Certificate logs', 'LLMNR/NBT-NS logs'], detection: 'LLMNR/NBT-NS monitoring, certificate anomaly detection', mitigation: 'Disable LLMNR/NBT-NS, certificate pinning, HTTPS enforcement', coverage: 'detected' },
    { id: 'T1133', name: 'External Remote Services', description: 'Exploiting VPN/remote access authentication vulnerabilities', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Authentication logs', 'VPN logs', 'RDP logs'], detection: 'Failed login monitoring, geo-location analysis, unusual connection times', mitigation: 'MFA for remote access, conditional access policies, VPN hardening', coverage: 'detected' },
  ],
  
  // Privilege escalation techniques
  'priv-esc': [
    { id: 'T1068', name: 'Exploitation for Privilege Escalation', description: 'Exploiting kernel or OS vulnerability for privilege escalation', tactic: 'Privilege Escalation', tacticId: 'TA0004', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process crash logs', 'Exploit protection logs', 'Kernel logs'], detection: 'Exploit protection, kernel integrity checking, suspicious process creation', mitigation: 'Patch OS promptly, run as standard user, kernel protection mechanisms', coverage: 'gap' },
    { id: 'T1548', name: 'Abuse Elevation Control Mechanism', description: 'Bypassing UAC or sudo controls using vulnerability', tactic: 'Privilege Escalation', tacticId: 'TA0004', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'UAC logs', 'Sudo logs'], detection: 'UAC bypass detection, sudo abuse monitoring, elevation prompt anomalies', mitigation: 'Always prompt for UAC, restrict sudoers, audit elevation events', coverage: 'detected' },
    { id: 'T1134', name: 'Access Token Manipulation', description: 'Manipulating access tokens via vulnerability to escalate privileges', tactic: 'Privilege Escalation', tacticId: 'TA0004', platforms: ['Windows'], dataSources: ['Process logs', 'Token logs', 'Authentication logs'], detection: 'Token manipulation detection, privileged process creation alerts', mitigation: 'Token protection, PPL processes, token auditing', coverage: 'partial' },
    { id: 'T1574', name: 'Hijack Execution Flow', description: 'DLL hijacking or search order hijacking for privilege escalation', tactic: 'Privilege Escalation', tacticId: 'TA0004', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Process logs', 'DLL load logs'], detection: 'DLL hijacking detection, unsafe DLL loading alerts, path interception', mitigation: 'Safe DLL search mode, known DLLs list, secure path configuration', coverage: 'partial' },
  ],
  
  // Client-side execution techniques
  'client-exec': [
    { id: 'T1204', name: 'User Execution', description: 'Tricking user into opening malicious file that exploits client vulnerability', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'File logs', 'Antivirus logs'], detection: 'Application execution logs, behavior monitoring, file reputation', mitigation: 'User training, application allowlisting, sandboxing', coverage: 'detected' },
    { id: 'T1203', name: 'Exploitation for Client Execution', description: 'Exploiting client-side vulnerability when visiting website or opening file', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process crash logs', 'Browser logs', 'Antivirus logs'], detection: 'Exploit protection, browser exploitation detection, EDR behavioral analysis', mitigation: 'Patch browsers and readers, use ad blockers, enable sandboxing', coverage: 'gap' },
    { id: 'T1189', name: 'Drive-by Compromise', description: 'Exploiting vulnerability when user visits compromised website', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Web proxy logs', 'Process crash logs', 'DNS logs'], detection: 'Browser exploitation detection, EDR alerts, malicious site blocking', mitigation: 'Patch browsers, use ad blockers, web filtering, browser isolation', coverage: 'gap' },
  ],
  
  // Code execution techniques
  'exec': [
    { id: 'T1059', name: 'Command and Scripting Interpreter', description: 'Executing commands via scripting interpreter after deserialization', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'Command logs', 'Script execution logs'], detection: 'Process command-line logging, script block logging, anomalous script execution', mitigation: 'Application allowlisting, constrained language environments, AMSI', coverage: 'detected' },
    { id: 'T1059.001', name: 'PowerShell', description: 'Executing PowerShell code via deserialization payload', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows'], dataSources: ['PowerShell logs', 'Script block logs', 'Event logs'], detection: 'PowerShell logging, module loading events, suspicious command lines', mitigation: 'Constrained language mode, AMSI enabled, JEA for delegation', coverage: 'detected' },
    { id: 'T1203', name: 'Exploitation for Client Execution', description: 'Code execution via deserialization vulnerability', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process crash logs', 'Application logs'], detection: 'Deserialization detection, exception monitoring, sandboxing', mitigation: 'Input validation, avoid deserializing untrusted data, use safe alternatives', coverage: 'gap' },
    { id: 'T1140', name: 'Deobfuscate/Decode Files or Information', description: 'Decoding obfuscated payloads delivered via vulnerable application', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'Memory dumps'], detection: 'Decode routine detection, memory scanning, behavioral analysis', mitigation: 'Behavioral analysis, memory scanning, code signing requirements', coverage: 'partial' },
  ],
  
  // Cloud-specific techniques
  'cloud': [
    { id: 'T1078.004', name: 'Cloud Accounts', description: 'Using compromised cloud credentials for lateral movement', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['SaaS', 'IaaS'], dataSources: ['Cloud audit logs', 'Authentication logs', 'IAM logs'], detection: 'Cloud access patterns, anomalous sign-ins, impossible travel in cloud', mitigation: 'Cloud MFA, conditional access, privileged identity management, just-in-time access', coverage: 'partial' },
    { id: 'T1526', name: 'Cloud Service Discovery', description: 'Enumerating cloud resources and services after gaining access', tactic: 'Discovery', tacticId: 'TA0007', platforms: ['SaaS', 'IaaS'], dataSources: ['Cloud API logs', 'Audit logs'], detection: 'Unusual API calls, resource enumeration patterns, discovery tool usage', mitigation: 'API call monitoring, least privilege, cloud security posture management', coverage: 'partial' },
    { id: 'T1538', name: 'Cloud Service Dashboard', description: 'Accessing cloud management console after SSRF-based compromise', tactic: 'Discovery', tacticId: 'TA0007', platforms: ['SaaS', 'IaaS'], dataSources: ['Console access logs', 'Session logs'], detection: 'Console access alerts, session anomaly detection', mitigation: 'Conditional access, console access restrictions, break-glass procedures', coverage: 'partial' },
    { id: 'T1530', name: 'Data from Cloud Storage Object', description: 'Exfiltrating data from cloud storage via SSRF', tactic: 'Collection', tacticId: 'TA0009', platforms: ['SaaS', 'IaaS'], dataSources: ['Storage API logs', 'Access logs', 'Data access logs'], detection: 'Unusual storage access patterns, bulk download alerts, data exfil signatures', mitigation: 'Cloud DLP, CASB, access controls, data classification', coverage: 'partial' },
  ],
  
  // XXE specific
  'xxe': [
    { id: 'T1190', name: 'Exploit Public-Facing Application', description: 'XXE injection through XML parser vulnerability', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['Windows', 'Linux', 'macOS', 'Network'], dataSources: ['Web application logs', 'WAF logs', 'XML processing logs'], detection: 'XXE pattern detection in WAF, XML parsing errors, file access attempts', mitigation: 'Disable DTDs, disable external entities, use safe XML parsers, input validation', coverage: 'detected' },
    { id: 'T1005', name: 'Data from Local System', description: 'Reading local files via XXE payload', tactic: 'Collection', tacticId: 'TA0009', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File access logs', 'Application error logs'], detection: 'Unusual file read requests, XML parser errors with file paths', mitigation: 'JVM sandboxing, file system permissions, disable external entities', coverage: 'detected' },
    { id: 'T1048.003', name: 'Exfiltration Over Unencrypted Non-C2 Protocol', description: 'Exfiltrating data via XXE out-of-band technique', tactic: 'Exfiltration', tacticId: 'TA0011', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['DNS logs', 'HTTP outbound logs', 'Netflow'], detection: 'Outbound DNS queries with encoded data, HTTP callbacks to attacker infrastructure', mitigation: 'DNS logging, egress filtering, disable external entities in XML', coverage: 'detected' },
  ],
};

// CWE to ATT&CK mapping for more precise matching
const CWE_TO_ATTACK_MAP: Record<string, { techniqueIds: string[]; confidence: number }> = {
  'CWE-79': { techniqueIds: ['T1190', 'T1203', 'T1505'], confidence: 0.9 }, // XSS
  'CWE-89': { techniqueIds: ['T1190', 'T1005'], confidence: 0.95 }, // SQL Injection
  'CWE-20': { techniqueIds: ['T1190', 'T1203'], confidence: 0.85 }, // Input Validation
  'CWE-78': { techniqueIds: ['T1059', 'T1059.001', 'T1059.003'], confidence: 0.9 }, // OS Command Injection
  'CWE-94': { techniqueIds: ['T1059', 'T1203'], confidence: 0.88 }, // Code Injection
  'CWE-502': { techniqueIds: ['T1059', 'T1203', 'T1140'], confidence: 0.92 }, // Deserialization
  'CWE-26': { techniqueIds: ['T1082', 'T1592', 'T1083'], confidence: 0.7 }, // Hardcoded Password
  'CWE-287': { techniqueIds: ['T1078', 'T1110', 'T1133', 'T1557'], confidence: 0.93 }, // Improper Authentication
  'CWE-862': { techniqueIds: ['T1078', 'T1068'], confidence: 0.88 }, // Missing Authorization
  'CWE-434': { techniqueIds: ['T1190', 'T1105'], confidence: 0.86 }, // Unrestricted Upload
  'CWE-22': { techniqueIds: ['T1005', 'T1083'], confidence: 0.84 }, // Path Traversal
  'CWE-611': { techniqueIds: ['T1190', 'T1005', 'T1048.003'], confidence: 0.91 }, // XXE
  'CWE-352': { techniqueIds: ['T1190', 'T1566'], confidence: 0.82 }, // CSRF
  'CWE-200': { techniqueIds: ['T1082', 'T1592', 'T1083'], confidence: 0.75 }, // Information Exposure
  'CWE-250': { techniqueIds: ['T1068', 'T1548', 'T1134'], confidence: 0.87 }, // Execution with Elevated Privileges
  'CWE-269': { techniqueIds: ['T1068', 'T1078'], confidence: 0.89 }, // Improper Privilege Management
  'CWE-29': { techniqueIds: ['T1110', 'T1110.003', 'T1110.004'], confidence: 0.75 }, // Array Index Out of Bounds
  'CWE-400': { techniqueIds: ['T1499', 'T1498'], confidence: 0.83 }, // Resource Exhaustion
  'CWE-502': { techniqueIds: ['T1059', 'T1203', 'T1140'], confidence: 0.92 }, // Deserialization of Untrusted Data
  'CWE-611': { techniqueIds: ['T1190', 'T1005', 'T1048.003'], confidence: 0.91 }, // Improper Restriction of XML External Entity
  'CWE-77': { techniqueIds: ['T1059', 'T1059.003', 'T1059.004'], confidence: 0.89 }, // Command Injection
  'CWE-90': { techniqueIds: ['T1190', 'T1005'], confidence: 0.87 }, // Improper Neutralization
  'CWE-94': { techniqueIds: ['T1059', 'T1203'], confidence: 0.88 }, // Code Injection
  'CWE-95': { techniqueIds: ['T1059', 'T1059.001'], confidence: 0.86 }, // eval injection
};

// Severity weights for confidence calculation
const SEVERITY_WEIGHTS: Record<string, number> = {
  critical: 1.0,
  high: 0.9,
  medium: 0.75,
  low: 0.6,
  info: 0.4,
};

// ============================================================================
// MAPPING LOGIC
// ============================================================================

function mapVulnerabilityToTechniques(vuln: Vulnerability): MappingResult {
  const mappedTechniques: Technique[] = [];
  const evidence: EvidenceItem[] = [];
  let totalConfidence = 0;
  let weightSum = 0;

  // 1. Map by category
  if (vuln.category && TECHNIQUE_DATABASE[vuln.category]) {
    const categoryTechniques = TECHNIQUE_DATABASE[vuln.category];
    
    evidence.push({
      type: 'category',
      description: `Vulnerability category "${vuln.category}" maps to ${categoryTechniques.length} potential techniques`,
      weight: 0.7,
    });

    categoryTechniques.forEach(tech => {
      if (!mappedTechniques.find(t => t.id === tech.id)) {
        mappedTechniques.push(tech);
        totalConfidence += 0.7 * SEVERITY_WEIGHTS[vuln.severity];
        weightSum += 0.7;
      }
    });
  }

  // 2. Map by CWE if provided
  if (vuln.cwe && CWE_TO_ATTACK_MAP[vuln.cwe]) {
    const cweMapping = CWE_TO_ATTACK_MAP[vuln.cwe];
    
    evidence.push({
      type: 'cwe',
      description: `CWE ${vuln.cwe} has known mappings to ATT&CK techniques with base confidence ${(cweMapping.confidence * 100).toFixed(0)}%`,
      weight: cweMapping.confidence,
    });

    cweMapping.techniqueIds.forEach(techId => {
      // Find the full technique object
      const allTechniques = Object.values(TECHNIQUE_DATABASE).flat();
      const existingTech = mappedTechniques.find(t => t.id === techId);
      
      if (!existingTech) {
        const techFromDb = allTechniques.find(t => t.id === techId);
        if (techFromDb) {
          mappedTechniques.push(techFromDb);
          totalConfidence += cweMapping.confidence * SEVERITY_WEIGHTS[vuln.severity];
          weightSum += cweMapping.confidence;
        }
      }
    });
  }

  // 3. Apply severity-based adjustments
  if (vuln.severity === 'critical' || vuln.severity === 'high') {
    evidence.push({
      type: 'pattern',
      description: `High severity (${vuln.severity}) suggests potential for multiple attack phases`,
      weight: 0.15,
    });
    
    // Add additional techniques for high-severity vulns
    const additionalTechs = [
      { id: 'T1021.002', name: 'SMB/Windows Admin Shares', description: 'Lateral movement via SMB shares after initial compromise', tactic: 'Lateral Movement', tacticId: 'TA0008', platforms: ['Windows'], dataSources: ['Network traffic', 'Authentication logs'], detection: 'Admin share access alerts, SMB monitoring', mitigation: 'Disable admin shares, LAPS, network segmentation', coverage: 'detected' },
      { id: 'T1027.002', name: 'Software Packing', description: 'Obfuscating malware/payloads to evade detection', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Unpacking logs'], detection: 'Unpacking sandbox, packer signatures', mitigation: 'Packed binary blocking, emulation, sandbox detonation', coverage: 'partial' },
    ];

    additionalTechs.forEach(tech => {
      if (!mappedTechniques.find(t => t.id === tech.id)) {
        mappedTechniques.push(tech);
        totalConfidence += 0.3 * SEVERITY_WEIGHTS[vuln.severity];
        weightSum += 0.3;
      }
    });
  }

  // 4. Generate recommendations based on mapped techniques
  const recommendations = generateRecommendations(mappedTechniques, vuln);

  // Calculate final confidence score
  const finalConfidence = weightSum > 0 ? Math.min(totalConfidence / weightSum, 1) : 0.3;

  return {
    vulnId: vuln.id,
    vulnName: vuln.name,
    severity: vuln.severity,
    mappedTechniques,
    confidence: finalConfidence,
    evidence,
    recommendations,
  };
}

function generateRecommendations(techniques: Technique[], vuln: Vulnerability): string[] {
  const recommendations: Set<string> = new Set();
  
  // Base recommendation based on vulnerability
  switch (vuln.severity) {
    case 'critical':
      recommendations.add('Patch this vulnerability immediately within 24-72 hours');
      recommendations.add('Implement compensating controls until patching is complete');
      recommendations.add('Monitor for exploitation indicators related to this CVE');
      break;
    case 'high':
      recommendations.add('Prioritize patching within 1 week');
      recommendations.add('Review and update detection rules for associated attack patterns');
      break;
    case 'medium':
      recommendations.add('Include in regular patching cycle');
      break;
    default:
      recommendations.add('Schedule remediation during next maintenance window');
  }

  // Recommendations based on mapped tactics
  const uniqueTactics = [...new Set(techniques.map(t => t.tactic))];
  
  if (uniqueTactics.includes('Initial Access')) {
    recommendations.add('Review perimeter defenses and implement network segmentation');
    recommendations.add('Enable enhanced logging on internet-facing systems');
  }
  
  if (uniqueTactics.includes('Privilege Escalation')) {
    recommendations.add('Implement principle of least privilege across environment');
    recommendations.add('Deploy privilege access management (PAM) solution');
  }
  
  if (uniqueTactics.includes('Credential Access')) {
    recommendations.add('Enforce multi-factor authentication for all accounts');
    recommendations.add('Implement credential protection features (LSA, Credential Guard)');
  }
  
  if (uniqueTactics.includes('Lateral Movement')) {
    recommendations.add('Segment networks to limit lateral movement paths');
    recommendations.add('Implement LAPS for local administrator passwords');
  }
  
  if (uniqueTactics.includes('Defense Evasion')) {
    recommendations.add('Enable tamper protection on endpoint security solutions');
    recommendations.add('Implement application control/allowlisting');
  }
  
  if (uniqueTactics.includes('Collection') || uniqueTactics.includes('Exfiltration')) {
    recommendations.add('Deploy Data Loss Prevention (DLP) solution');
    recommendations.add('Implement egress filtering and monitoring');
  }

  return Array.from(recommendations).slice(0, 10); // Limit to top 10 recommendations
}

// ============================================================================
// HANDLER
// ============================================================================

export async function POST(request: NextRequest) {
  try {
    // Parse request body
    const body = await request.json();
    const { vulnerabilities, options } = body as { 
      vulnerabilities: Vulnerability[]; 
      options?: { includeEvidence?: boolean; maxTechniques?: number };
    };

    // Validate input
    if (!vulnerabilities || !Array.isArray(vulnerabilities) || vulnerabilities.length === 0) {
      return NextResponse.json(
        { error: 'Invalid request: vulnerabilities array is required' },
        { status: 400 }
      );
    }

    // Process each vulnerability
    const mappings: MappingResult[] = [];
    const maxTechniques = options?.maxTechniques || 10;

    for (const vuln of vulnerabilities) {
      // Validate vulnerability structure
      if (!vuln.id || !vuln.name) {
        continue;
      }

      const mapping = mapVulnerabilityToTechniques({
        id: vuln.id,
        name: vuln.name,
        severity: vuln.severity || 'medium',
        category: vuln.category || 'general',
        cwe: vuln.cwe,
        cvss: vuln.cvss,
      });

      // Limit techniques if specified
      if (mapping.mappedTechniques.length > maxTechniques) {
        mapping.mappedTechniques = mapping.mappedTechniques.slice(0, maxTechniques);
      }

      // Optionally remove evidence to reduce response size
      if (options?.includeEvidence === false) {
        mapping.evidence = [];
      }

      mappings.push(mapping);
    }

    // Calculate summary statistics
    const summary = {
      totalVulnerabilities: mappings.length,
      totalMappings: mappings.reduce((sum, m) => sum + m.mappedTechniques.length, 0),
      averageConfidence: mappings.length > 0 
        ? mappings.reduce((sum, m) => sum + m.confidence, 0) / mappings.length 
        : 0,
      techniquesByTactic: mappings.flatMap(m => m.mappedTechniques).reduce((acc, tech) => {
        acc[tech.tactic] = (acc[tech.tactic] || 0) + 1;
        return acc;
      }, {} as Record<string, number>),
      criticalGaps: mappings.filter(m => 
        m.mappedTechniques.some(t => t.coverage === 'gap')
      ).length,
    };

    return NextResponse.json({
      success: true,
      timestamp: new Date().toISOString(),
      summary,
      mappings,
    });

  } catch (error) {
    console.error('Error mapping vulnerabilities to ATT&CK:', error);
    
    return NextResponse.json(
      { 
        error: 'Internal server error',
        message: error instanceof Error ? error.message : 'Unknown error'
      },
      { status: 500 }
    );
  }
}
