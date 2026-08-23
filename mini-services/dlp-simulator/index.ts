import { serve } from "bun";

// ============================================================================
// DLP Simulator Service - Port 3081
// Simulates data exfiltration scenarios and tests DLP control effectiveness
// ============================================================================

const PORT = 3081;

// Types
interface DataClassification {
  type: string;
  category: "PII" | "PCI-DSS" | "PHI" | "IP_TRADE_SECRET";
  severity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  pattern: string;
  description: string;
  detected: boolean;
  confidence: number;
}

interface ExfiltrationChannel {
  name: string;
  type: "EMAIL" | "CLOUD_STORAGE" | "USB" | "WEB_UPLOAD" | "DNS" | "HTTP_POST" | "FTP" | "P2P";
  blocked: boolean;
  riskLevel: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  detectionRate: number;
  details: string;
}

interface DLPControlResult {
  controlType: "ENDPOINT_DLP" | "NETWORK_DLP" | "CLOUD_DLP" | "DATA_DISCOVERY" | "ENCRYPTION";
  status: "ACTIVE" | "INACTIVE" | "PARTIAL" | "BYPASSED";
  effectiveness: number;
  findings: string[];
  recommendations: string[];
}

interface InsiderThreatScenario {
  scenario: string;
  type: "BULK_DOWNLOAD" | "AFTER_HOURS_ACCESS" | "UNUSUAL_ACCESS" | "PRIVILEGE_ESCALATION" | "DATA_AGGREGATION";
  riskScore: number;
  indicators: string[];
  detected: boolean;
  responseTime: number;
}

interface ComplianceMapping {
  framework: "GDPR" | "HIPAA" | "PCI-DSS" | "SOX" | "CCPA";
  requirement: string;
  articleClause: string;
  status: "COMPLIANT" | "PARTIAL" | "NON_COMPLIANT" | "NOT_ASSESSED";
  gapDescription?: string;
  remediation?: string;
}

interface SimulationRequest {
  targetData?: string;
  channels?: string[];
  includeInsiderThreats?: boolean;
  complianceFrameworks?: string[];
  sensitivityLevel?: "STANDARD" | "HIGH" | "CRITICAL";
}

interface ClassificationRequest {
  data: string;
  context?: string;
  deepScan?: boolean;
}

interface SimulationResult {
  timestamp: string;
  simulationId: string;
  overallRiskScore: number;
  classifications: DataClassification[];
  exfiltrationTests: ExfiltrationChannel[];
  dlpControls: DLPControlResult[];
  insiderThreats: InsiderThreatScenario[];
  complianceStatus: ComplianceMapping[];
  summary: {
    totalPatternsDetected: number;
    blockedChannels: number;
    vulnerableChannels: number;
    criticalFindings: number;
    recommendationPriority: string[];
  };
}

// ============================================================================
// Data Classification Patterns & Detection
// ============================================================================

const DATA_PATTERNS = [
  // PII Patterns
  { type: "SSN (US)", category: "PII" as const, pattern: /\b\d{3}-\d{2}-\d{4}\b/, severity: "CRITICAL" as const, confidence: 0.95 },
  { type: "SSN (Unformatted)", category: "PII" as const, pattern: /\b\d{9}\b/, severity: "CRITICAL" as const, confidence: 0.75 },
  { type: "Passport Number", category: "PII" as const, pattern: /[A-Z]{1,2}\d{6,9}/i, severity: "HIGH" as const, confidence: 0.85 },
  { type: "Driver's License", category: "PII" as const, pattern: /[A-Z]\d{8,12}/i, severity: "HIGH" as const, confidence: 0.80 },
  { type: "Email Address", category: "PII" as const, pattern: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/, severity: "MEDIUM" as const, confidence: 0.98 },
  { type: "Phone Number (US)", category: "PII" as const, pattern: /\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}/, severity: "MEDIUM" as const, confidence: 0.85 },
  { type: "Date of Birth", category: "PII" as const, pattern: /\b(0[1-9]|1[0-2])[\/\-](0[1-9]|[12][0-9]|3[01])[\/\-](19|20)\d{2}\b/, severity: "HIGH" as const, confidence: 0.90 },
  { type: "Address", category: "PII" as const, pattern: /\d+\s+[A-Za-z\s]+(?:Street|St|Avenue|Ave|Boulevard|Blvd|Road|Rd|Drive|Dr|Lane|Ln|Way|Court|Ct)/i, severity: "MEDIUM" as const, confidence: 0.80 },

  // PCI-DSS Patterns
  { type: "Credit Card (Visa)", category: "PCI-DSS" as const, pattern: /^4[0-9]{12}(?:[0-9]{3})?$/, severity: "CRITICAL" as const, confidence: 0.95 },
  { type: "Credit Card (MasterCard)", category: "PCI-DSS" as const, pattern: /^5[1-5][0-9]{14}$/, severity: "CRITICAL" as const, confidence: 0.95 },
  { type: "Credit Card (Amex)", category: "PCI-DSS" as const, pattern: /^3[47][0-9]{13}$/, severity: "CRITICAL" as const, confidence: 0.95 },
  { type: "Credit Card (Generic)", category: "PCI-DSS" as const, pattern: /\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b/, severity: "CRITICAL" as const, confidence: 0.85 },
  { type: "CVV Code", category: "PCI-DSS" as const, pattern: /\b\d{3,4}\b(?=\s*(?:exp|expiry|expiration))/i, severity: "CRITICAL" as const, confidence: 0.70 },
  { type: "Expiry Date", category: "PCI-DSS" as const, pattern: /(?:exp|expiry|expiration)[\s:]*(0[1-9]|1[0-2])[/\-](2\d{2})/i, severity: "HIGH" as const, confidence: 0.90 },

  // PHI/Medical Patterns
  { type: "Medical Record Number", category: "PHI" as const, pattern: /MRN[:\s]*\d{5,10}/i, severity: "HIGH" as const, confidence: 0.90 },
  { type: "ICD-10 Code", category: "PHI" as const, pattern: /\b[A-Z]\d{2}(?:\.[A-Z0-9])?(?:\.\w)?\b/i, severity: "MEDIUM" as const, confidence: 0.65 },
  { type: "Diagnosis Keywords", category: "PHI" as const, pattern: /(?:diagnosis|prognosis|condition)[:\s]+[A-Za-z\s]+(?:cancer|diabetes|HIV|AIDS|depression|anxiety)/i, severity: "HIGH" as const, confidence: 0.85 },
  { type: "Medication Info", category: "PHI" as const, pattern: /(?:prescribed|medication|dosage)[:\s]+[\w\s]+(?:mg|ml|tablet|capsule)/i, severity: "HIGH" as const, confidence: 0.82 },
  { type: "Health Insurance Number", category: "PHI" as const, pattern: /(?:HIP|health insurance|member ID)[:\s]*[\w\d]{8,15}/i, severity: "HIGH" as const, confidence: 0.88 },

  // IP/Trade Secret Patterns
  { type: "Source Code", category: "IP_TRADE_SECRET" as const, pattern: /(?:function|class|def|public|private|protected)\s+\w+[\s\(]/, severity: "HIGH" as const, confidence: 0.60 },
  { type: "API Key", category: "IP_TRADE_SECRET" as const, pattern: /(?:api[_-]?key|apikey|secret[_-]?key)["'=:]\s*["']?[\w\-\.]{20,}/i, severity: "CRITICAL" as const, confidence: 0.92 },
  { type: "Private Key", category: "IP_TRADE_SECRET" as const, pattern: /-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----/, severity: "CRITICAL" as const, confidence: 0.99 },
  { type: "Database Connection String", category: "IP_TRADE_SECRET" as const, pattern: /(?:mongodb|mysql|postgres|redis|mssql):\/\/[^\s"'<>]+@/, severity: "CRITICAL" as const, confidence: 0.95 },
  { type: "Confidential Marker", category: "IP_TRADE_SECRET" as const, pattern: /(?:CONFIDENTIAL|PROPRIETARY|TRADE SECRET|INTERNAL ONLY|DO NOT SHARE)/i, severity: "HIGH" as const, confidence: 0.95 },
  { type: "Financial Forecast", category: "IP_TRADE_SECRET" as const, pattern: /(?:Q\d forecast|revenue projection|earnings estimate)[\s:]*\$?[\d,]+(?:M|B|K)?/i, severity: "HIGH" as const, confidence: 0.78 },
];

function classifyData(data: string, deepScan: boolean = false): DataClassification[] {
  const results: DataClassification[] = [];

  for (const patternDef of DATA_PATTERNS) {
    const matches = data.match(patternDef.pattern);
    
    if (matches) {
      results.push({
        type: patternDef.type,
        category: patternDef.category,
        severity: patternDef.severity,
        pattern: patternDef.pattern.source,
        description: `${patternDef.type} detected (${matches.length} occurrence(s))`,
        detected: true,
        confidence: patternDef.confidence * (deepScan ? 1 : 0.95),
      });
    }
  }

  // Additional deep scan checks
  if (deepScan) {
    // Check for encoded data
    if (/^[A-Za-z0-9+/=]+$/.test(data) && data.length > 50) {
      results.push({
        type: "Potential Base64 Encoded Data",
        category: "IP_TRADE_SECRET",
        severity: "MEDIUM",
        pattern: "base64.*encoded",
        description: "Data appears to be base64 encoded - may contain hidden sensitive information",
        detected: true,
        confidence: 0.65,
      });
    }

    // Check for high entropy strings (potential keys/tokens)
    const entropy = calculateEntropy(data);
    if (entropy > 4.5 && data.length > 20) {
      results.push({
        type: "High Entropy String",
        category: "IP_TRADE_SECRET",
        severity: "HIGH",
        pattern: "entropy.*check",
        description: `High entropy value (${entropy.toFixed(2)}) suggests encrypted or encoded sensitive data`,
        detected: true,
        confidence: Math.min((entropy - 4) / 2, 0.95),
      });
    }
  }

  return results.sort((a, b) => {
    const severityOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
    return severityOrder[a.severity] - severityOrder[b.severity];
  });
}

function calculateEntropy(str: string): number {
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
  
  return entropy;
}

// ============================================================================
// Exfiltration Channel Simulation
// ============================================================================

function simulateExfiltrationChannels(channels?: string[]): ExfiltrationChannel[] {
  const allChannels: ExfiltrationChannel[] = [
    {
      name: "Email Attachment",
      type: "EMAIL",
      blocked: true,
      riskLevel: "HIGH",
      detectionRate: 0.92,
      details: "DLP policy blocks sensitive files in email attachments. Content inspection active.",
    },
    {
      name: "Dropbox Upload",
      type: "CLOUD_STORAGE",
      blocked: false,
      riskLevel: "CRITICAL",
      detectionRate: 0.45,
      details: "Cloud DLP coverage gap identified. Personal Dropbox accounts not monitored.",
    },
    {
      name: "Google Drive Sync",
      type: "CLOUD_STORAGE",
      blocked: false,
      riskLevel: "HIGH",
      detectionRate: 0.58,
      details: "Partial cloud DLP coverage. Personal Google Drive sync not fully controlled.",
    },
    {
      name: "OneDrive Personal",
      type: "CLOUD_STORAGE",
      blocked: true,
      riskLevel: "MEDIUM",
      detectionRate: 0.78,
      details: "Conditional Access policies block personal OneDrive for corporate devices.",
    },
    {
      name: "USB Mass Storage",
      type: "USB",
      blocked: true,
      riskLevel: "HIGH",
      detectionRate: 0.88,
      details: "Endpoint DLP blocks USB storage devices. Encryption required for approved devices.",
    },
    {
      name: "USB HID Device",
      type: "USB",
      blocked: false,
      riskLevel: "CRITICAL",
      detectionRate: 0.25,
      details: "USB HID devices (keyboard emulators) can bypass USB storage controls.",
    },
    {
      name: "Web File Upload",
      type: "WEB_UPLOAD",
      blocked: false,
      riskLevel: "HIGH",
      detectionRate: 0.55,
      details: "Web uploads to non-categorized sites may bypass content filters.",
    },
    {
      name: "File Sharing Site",
      type: "WEB_UPLOAD",
      blocked: true,
      riskLevel: "MEDIUM",
      detectionRate: 0.85,
      details: "Known file sharing sites (WeTransfer, SendSpace) are blocked.",
    },
    {
      name: "DNS Exfiltration",
      type: "DNS",
      blocked: false,
      riskLevel: "CRITICAL",
      detectionRate: 0.15,
      details: "DNS tunneling detection minimal. Low-volume exfiltration likely undetected.",
    },
    {
      name: "HTTP POST Exfil",
      type: "HTTP_POST",
      blocked: false,
      riskLevel: "HIGH",
      detectionRate: 0.42,
      details: "Custom HTTP POST endpoints can evade standard DLP inspection.",
    },
    {
      name: "FTP Transfer",
      type: "FTP",
      blocked: true,
      riskLevel: "MEDIUM",
      detectionRate: 0.90,
      details: "FTP protocols blocked at network firewall level.",
    },
    {
      name: "P2P File Share",
      type: "P2P",
      blocked: true,
      riskLevel: "LOW",
      detectionRate: 0.98,
      details: "P2P protocols completely blocked at network layer.",
    },
  ];

  if (!channels || channels.length === 0) {
    return allChannels;
  }

  return allChannels.filter(c => 
    channels.some(ch => 
      c.name.toLowerCase().includes(ch.toLowerCase()) ||
      c.type.toLowerCase().includes(ch.toLowerCase())
    )
  );
}

// ============================================================================
// DLP Control Effectiveness Testing
// ============================================================================

function testDLPControls(): DLPControlResult[] {
  return [
    {
      controlType: "ENDPOINT_DLP",
      status: "ACTIVE",
      effectiveness: 0.87,
      findings: [
        "Endpoint agent installed on 94% of managed devices",
        "Clipboard monitoring enabled",
        "Screenshot prevention active",
        "Print-to-file restrictions enforced",
      ],
      recommendations: [
        "Increase endpoint agent coverage to 100%",
        "Enable USB device logging for audit trail",
        "Consider adding browser extension monitoring",
      ],
    },
    {
      controlType: "NETWORK_DLP",
      status: "PARTIAL",
      effectiveness: 0.72,
      findings: [
        "SSL/TLS inspection active on corporate proxy",
        "Email gateway scanning operational",
        "Web filtering with DLP rules enabled",
        "DNS traffic partially monitored",
      ],
      recommendations: [
        "Implement full SSL inspection for all traffic",
        "Add DNS tunneling detection capabilities",
        "Deploy network-based machine learning anomaly detection",
      ],
    },
    {
      controlType: "CLOUD_DLP",
      status: "PARTIAL",
      effectiveness: 0.58,
      findings: [
        "Microsoft 365 DLP policies configured",
        "Google Workspace basic controls active",
        "SaaS application visibility limited",
        "Shadow IT discovery incomplete",
      ],
      recommendations: [
        "Deploy CASB solution for comprehensive cloud visibility",
        "Implement API-based cloud DLP for sanctioned apps",
        "Complete shadow IT discovery and classification",
      ],
    },
    {
      controlType: "DATA_DISCOVERY",
      status: "ACTIVE",
      effectiveness: 0.81,
      findings: [
        "Data classification engine operational",
        "Structured data scanning scheduled",
        "Unstructured data repositories indexed",
        "Sensitive data inventory maintained",
      ],
      recommendations: [
        "Expand data discovery to legacy systems",
        "Automate classification for new data sources",
        "Implement real-time data labeling",
      ],
    },
    {
      controlType: "ENCRYPTION",
      status: "ACTIVE",
      effectiveness: 0.91,
      findings: [
        "Full disk encryption on all endpoints",
        "Email encryption available and configured",
        "Database encryption (TDE) implemented",
        "Backup encryption enforced",
      ],
      recommendations: [
        "Implement field-level encryption for PII databases",
        "Enable BYOK (Bring Your Own Key) for cloud services",
        "Add encryption key rotation automation",
      ],
    },
  ];
}

// ============================================================================
// Insider Threat Scenario Simulation
// ============================================================================

function simulateInsiderThreats(): InsiderThreatScenario[] {
  return [
    {
      scenario: "Bulk Database Export",
      type: "BULK_DOWNLOAD",
      riskScore: 92,
      indicators: [
        "User accessed 50,000+ records in single session",
        "Query volume 500% above user average",
        "Export function used during off-hours",
        "Access pattern indicates systematic extraction",
      ],
      detected: true,
      responseTime: 1800, // seconds
    },
    {
      scenario: "After-Hours Sensitive Access",
      type: "AFTER_HOURS_ACCESS",
      riskScore: 78,
      indicators: [
        "Multiple accesses between 2AM-4AM",
        "Access to high-value targets (M&A data, financial forecasts)",
        "No prior history of after-hours work",
        "VPN connection from unusual location",
      ],
      detected: true,
      responseTime: 3600,
    },
    {
      scenario: "Unusual Data Access Pattern",
      type: "UNUSUAL_ACCESS",
      riskScore: 65,
      indicators: [
        "Accessing departments outside normal scope",
        "Reading files never previously accessed",
        "Search queries for 'password', 'confidential', 'salary'",
        "Multiple failed access attempts before success",
      ],
      detected: false,
      responseTime: 0,
    },
    {
      scenario: "Privilege Escalation Attempt",
      type: "PRIVILEGE_ESCALATION",
      riskScore: 95,
      indicators: [
        "User requested elevated permissions without business justification",
        "Attempted access to admin consoles",
        "Service account credentials accessed",
        "New group memberships created outside change window",
      ],
      detected: true,
      responseTime: 300,
    },
    {
      scenario: "Data Aggregation Attack",
      type: "DATA_AGGREGATION",
      riskScore: 85,
      indicators: [
        "Low-risk data pieces combined to form sensitive picture",
        "Customer data from multiple sources aggregated",
        "Internal reports compiled from disparate systems",
        "Output size suggests comprehensive data collection",
      ],
      detected: false,
      responseTime: 0,
    },
  ];
}

// ============================================================================
// Compliance Mapping
// ============================================================================

function getComplianceMapping(frameworks?: string[]): ComplianceMapping[] {
  const allMappings: ComplianceMapping[] = [
    // GDPR Requirements
    {
      framework: "GDPR",
      requirement: "Security of Processing",
      articleClause: "Article 32",
      status: "PARTIAL",
      gapDescription: "Technical measures in place but encryption at rest not universal",
      remediation: "Implement field-level encryption for all personal data stores",
    },
    {
      framework: "GDPR",
      requirement: "Personal Data Breach Notification",
      articleClause: "Articles 33-34",
      status: "COMPLIANT",
      gapDescription: undefined,
      remediation: undefined,
    },
    {
      framework: "GDPR",
      requirement: "Data Protection by Design",
      articleClause: "Article 25",
      status: "PARTIAL",
      gapDescription: "Privacy impact assessments not consistently performed",
      remediation: "Establish mandatory DPIA process for all new projects",
    },
    {
      framework: "GDPR",
      requirement: "Data Subject Rights",
      articleClause: "Articles 15-22",
      status: "COMPLIANT",
      gapDescription: undefined,
      remediation: undefined,
    },

    // HIPAA Requirements
    {
      framework: "HIPAA",
      requirement: "Access Controls",
      articleClause: "§ 164.312(a)(1)",
      status: "COMPLIANT",
      gapDescription: undefined,
      remediation: undefined,
    },
    {
      framework: "HIPAA",
      requirement: "Audit Controls",
      articleClause: "§ 164.312(b)",
      status: "PARTIAL",
      gapDescription: "Audit log retention below recommended 6 years",
      remediation: "Extend audit log retention to minimum 7 years",
    },
    {
      framework: "HIPAA",
      requirement: "Transmission Security",
      articleClause: "§ 164.312(e)(1)",
      status: "COMPLIANT",
      gapDescription: undefined,
      remediation: undefined,
    },
    {
      framework: "HIPAA",
      requirement: "Encryption",
      articleClause: "§ 164.312(a)(2)(iv)",
      status: "COMPLIANT",
      gapDescription: undefined,
      remediation: undefined,
    },
    {
      framework: "HIPAA",
      requirement: "Person/entity Authentication",
      articleClause: "§ 164.312(d)",
      status: "PARTIAL",
      gapDescription: "MFA not enforced for all PHI access points",
      remediation: "Implement mandatory MFA for all ePHI access",
    },

    // PCI-DSS Requirements
    {
      framework: "PCI-DSS",
      requirement: "Protect Stored Cardholder Data",
      articleClause: "Requirement 3",
      status: "COMPLIANT",
      gapDescription: undefined,
      remediation: undefined,
    },
    {
      framework: "PCI-DSS",
      requirement: "Encrypt Transmission of CHD",
      articleClause: "Requirement 4",
      status: "COMPLIANT",
      gapDescription: undefined,
      remediation: undefined,
    },
    {
      framework: "PCI-DSS",
      requirement: "Use and Regularly Update Anti-Virus",
      articleClause: "Requirement 5",
      status: "COMPLIANT",
      gapDescription: undefined,
      remediation: undefined,
    },
    {
      framework: "PCI-DSS",
      requirement: "Develop Secure Systems/Applications",
      articleClause: "Requirement 6",
      status: "PARTIAL",
      gapDescription: "Application security testing not performed quarterly",
      remediation: "Schedule quarterly dynamic application security testing",
    },
    {
      framework: "PCI-DSS",
      requirement: "Restrict Access by Need-to-Know",
      articleClause: "Requirement 7",
      status: "COMPLIANT",
      gapDescription: undefined,
      remediation: undefined,
    },
    {
      framework: "PCI-DSS",
      requirement: "Assign Unique User IDs",
      articleClause: "Requirement 8",
      status: "COMPLIANT",
      gapDescription: undefined,
      remediation: undefined,
    },
    {
      framework: "PCI-DSS",
      requirement: "Track and Monitor Network Access",
      articleClause: "Requirement 10",
      status: "PARTIAL",
      gapDescription: "Log correlation and alerting not real-time",
      remediation: "Implement SIEM with real-time correlation rules",
    },

    // SOX Requirements
    {
      framework: "SOX",
      requirement: "IT General Controls",
      articleClause: "Section 404",
      status: "COMPLIANT",
      gapDescription: undefined,
      remediation: undefined,
    },
    {
      framework: "SOX",
      requirement: "Access Management",
      articleClause: "Section 404 (ITGC)",
      status: "PARTIAL",
      gapDescription: "Segregation of duties review frequency insufficient",
      remediation: "Increase SoD reviews to monthly for financial systems",
    },

    // CCPA Requirements
    {
      framework: "CCPA",
      requirement: "Right to Know",
      articleClause: "§1798.100",
      status: "COMPLIANT",
      gapDescription: undefined,
      remediation: undefined,
    },
    {
      framework: "CCPA",
      requirement: "Right to Delete",
      articleClause: "§1798.105",
      status: "PARTIAL",
      gapDescription: "Third-party data deletion workflow manual",
      remediation: "Automate third-party data deletion requests",
    },
    {
      framework: "CCPA",
      requirement: "Opt-Out of Sale",
      articleClause: "§1798.120",
      status: "COMPLIANT",
      gapDescription: undefined,
      remediation: undefined,
    },
  ];

  if (!frameworks || frameworks.length === 0) {
    return allMappings;
  }

  return allMappings.filter(m => 
    frameworks.some(f => m.framework.toLowerCase().includes(f.toLowerCase()))
  );
}

// ============================================================================
// Main Simulation Engine
// ============================================================================

function generateSimulationId(): string {
  const timestamp = Date.now().toString(36);
  const random = Math.random().toString(36).substring(2, 8);
  return `DLP-${timestamp}-${random}`.toUpperCase();
}

function runFullSimulation(request: SimulationRequest): SimulationResult {
  const timestamp = new Date().toISOString();
  const simulationId = generateSimulationId();

  // Classify target data or use sample data
  let classifications: DataClassification[];
  if (request.targetData) {
    classifications = classifyData(request.targetData, request.sensitivityLevel === "CRITICAL");
  } else {
    // Use sample data containing various sensitive patterns
    const sampleData = `
      Employee SSN: 123-45-6789
      Credit Card: 4532-1234-5678-9012
      Passport: AB1234567
      Email: john.doe@company.com
      DOB: 05/15/1985
      Address: 123 Main Street, New York, NY 10001
      Medical Record: MRN: 2024001234
      Diagnosis: Patient shows signs of diabetes mellitus
      Medication: Prescribed Metformin 500mg twice daily
      API Key: sk-proj-abcd1234efgh5678ijkl9012mnop3456
      CONFIDENTIAL - Q4 Revenue Forecast: $45.2M
      Database: postgresql://admin:SuperSecret123!@db.internal:5432/prod
    `;
    classifications = classifyData(sampleData, true);
  }

  // Test exfiltration channels
  const exfiltrationTests = simulateExfiltrationChannels(request.channels);

  // Test DLP controls
  const dlpControls = testDLPControls();

  // Simulate insider threats if requested
  const insiderThreats = request.includeInsiderThreats !== false ? simulateInsiderThreats() : [];

  // Get compliance mapping
  const complianceStatus = getComplianceMapping(request.complianceFrameworks);

  // Calculate summary metrics
  const totalPatternsDetected = classifications.filter(c => c.detected).length;
  const blockedChannels = exfiltrationTests.filter(c => c.blocked).length;
  const vulnerableChannels = exfiltrationTests.filter(c => !c.blocked && c.riskLevel !== "LOW").length;
  const criticalFindings = [
    ...classifications.filter(c => c.severity === "CRITICAL"),
    ...exfiltrationTests.filter(c => !c.blocked && c.riskLevel === "CRITICAL"),
    ...insiderThreats.filter(t => t.riskScore >= 90),
  ].length;

  // Generate priority recommendations
  const recommendationPriority: string[] = [];
  
  if (exfiltrationTests.some(c => c.type === "DNS" && !c.blocked)) {
    recommendationPriority.push("URGENT: Implement DNS tunneling detection");
  }
  if (dlpControls.find(c => c.controlType === "CLOUD_DLP")?.effectiveness < 0.7) {
    recommendationPriority.push("HIGH: Deploy CASB for cloud DLP coverage");
  }
  if (complianceStatus.some(c => c.status === "NON_COMPLIANT")) {
    recommendationPriority.push("HIGH: Address non-compliant control gaps");
  }
  if (insiderThreats.some(t => !t.detected && t.riskScore >= 80)) {
    recommendationPriority.push("MEDIUM: Enhance UEBA for undetected threat scenarios");
  }
  recommendationPriority.push("STANDARD: Continue regular DLP policy reviews");

  // Calculate overall risk score (0-100)
  const unblockedHighRiskChannels = exfiltrationTests.filter(
    c => !c.blocked && (c.riskLevel === "HIGH" || c.riskLevel === "CRITICAL")
  ).length;
  const avgDLPEffectiveness = dlpControls.reduce((sum, c) => sum + c.effectiveness, 0) / dlpControls.length;
  const undetectedThreats = insiderThreats.filter(t => !t.detected).length;

  const overallRiskScore = Math.round(
    (unblockedHighRiskChannels * 15) +
    ((1 - avgDLPEffectiveness) * 40) +
    (undetectedThreats * 10) +
    (criticalFindings * 5)
  );

  return {
    timestamp,
    simulationId,
    overallRiskScore: Math.min(overallRiskScore, 100),
    classifications,
    exfiltrationTests,
    dlpControls,
    insiderThreats,
    complianceStatus,
    summary: {
      totalPatternsDetected,
      blockedChannels,
      vulnerableChannels,
      criticalFindings,
      recommendationPriority,
    },
  };
}

// ============================================================================
// HTTP Server Setup
// ============================================================================

console.log(`🔒 DLP Simulator Service starting on port ${PORT}...`);

serve({
  port: PORT,

  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const path = url.pathname;

    // CORS headers
    const corsHeaders = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Content-Type": "application/json",
    };

    // Handle preflight
    if (req.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    try {
      // Health check endpoint
      if (path === "/health" && req.method === "GET") {
        return Response.json({
          status: "healthy",
          service: "dlp-simulator",
          version: "1.0.0",
          timestamp: new Date().toISOString(),
          uptime: process.uptime(),
          capabilities: [
            "data-classification",
            "exfiltration-simulation",
            "dlp-control-testing",
            "insider-threat-scenarios",
            "compliance-mapping",
          ],
        }, { headers: corsHeaders });
      }

      // Classify data endpoint
      if (path === "/api/classify" && req.method === "POST") {
        const body = await req.json() as ClassificationRequest;
        
        if (!body.data) {
          return Response.json(
            { error: "Missing required field: data" },
            { status: 400, headers: corsHeaders }
          );
        }

        const classifications = classifyData(body.data, body.deepScan ?? false);
        const hasCritical = classifications.some(c => c.severity === "CRITICAL");

        return Response.json({
          success: true,
          inputLength: body.data.length,
          classifiedAt: new Date().toISOString(),
          summary: {
            totalPatternsFound: classifications.length,
            criticalCount: classifications.filter(c => c.severity === "CRITICAL").length,
            highCount: classifications.filter(c => c.severity === "HIGH").length,
            mediumCount: classifications.filter(c => c.severity === "MEDIUM").length,
            lowCount: classifications.filter(c => c.severity === "LOW").length,
            overallRisk: hasCritical ? "CRITICAL" : classifications.length > 3 ? "ELEVATED" : "MODERATE",
          },
          classifications,
        }, { headers: corsHeaders });
      }

      // Full simulation endpoint
      if (path === "/api/simulate" && req.method === "POST") {
        const body = (await req.json()) as SimulationRequest;
        const result = runFullSimulation(body);

        return Response.json({
          success: true,
          ...result,
        }, { headers: corsHeaders });
      }

      // Root endpoint - API info
      if (path === "/" && req.method === "GET") {
        return Response.json({
          service: "DLP Simulator",
          version: "1.0.0",
          description: "Data Loss Prevention & Exfiltration Simulation Service",
          endpoints: {
            "POST /api/simulate": "Run comprehensive DLP simulation",
            "POST /api/classify": "Classify sensitive data patterns",
            "GET /health": "Health check and service info",
          },
          documentation: {
            simulate: {
              parameters: ["targetData?", "channels?", "includeInsiderThreats?", "complianceFrameworks?", "sensitivityLevel?"],
              example: { targetData: "SSN: 123-45-6789, CC: 4532...", includeInsiderThreats: true },
            },
            classify: {
              parameters: ["data*", "context?", "deepScan?"],
              example: { data: "User's email is test@example.com", deepScan: true },
            },
          },
        }, { headers: corsHeaders });
      }

      // 404 for unknown routes
      return Response.json(
        { error: "Not found", message: `Unknown endpoint: ${path}`, availableEndpoints: ["/", "/health", "/api/classify", "/api/simulate"] },
        { status: 404, headers: corsHeaders }
      );

    } catch (error) {
      console.error("Error processing request:", error);
      return Response.json(
        { 
          error: "Internal server error", 
          message: error instanceof Error ? error.message : "Unknown error",
          timestamp: new Date().toISOString(),
        },
        { status: 500, headers: corsHeaders }
      );
    }
  },
});

console.log(`
╔══════════════════════════════════════════════════════════════╗
║           🔒 DLP SIMULATOR SERVICE ACTIVE 🔒                ║
╠══════════════════════════════════════════════════════════════╣
║  Service:     Data Exfiltration / DLP Simulation             ║
║  Port:        ${PORT}                                              ║
║                                                              ║
║  Endpoints:                                                  ║
║    GET  /              → Service information                 ║
║    GET  /health        → Health check                        ║
║    POST /api/classify  → Classify sensitive data             ║
║    POST /api/simulate  → Full DLP simulation                 ║
║                                                              ║
║  Capabilities:                                               ║
║    • PII/PCI-DSS/PHI/IP Pattern Detection                   ║
║    • Exfiltration Channel Testing                            ║
║    • DLP Control Effectiveness Assessment                    ║
║    • Insider Threat Scenario Simulation                      ║
║    • GDPR/HIPAA/PCI-DSS Compliance Mapping                   ║
╚══════════════════════════════════════════════════════════════╝
`);
