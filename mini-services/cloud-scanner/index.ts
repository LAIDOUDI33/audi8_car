/**
 * Cloud Security Scanner - Enterprise Cloud Infrastructure Security Assessment
 * 
 * A comprehensive security scanner for AWS and general cloud infrastructure.
 * Provides configuration-based security checks with compliance mapping to
 * CIS, NIST, and PCI-DSS frameworks.
 * 
 * @module cloud-security-scanner
 * @version 1.0.0
 */

import { serve } from "bun";

// ============================================================================
// Type Definitions
// ============================================================================

/** Severity levels for security findings */
type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

/** Compliance framework identifiers */
type ComplianceFramework = "CIS" | "NIST" | "PCI-DSS" | "ISO27001" | "SOC2" | "HIPAA" | "GDPR";

/** AWS service types for targeted scanning */
type AWSService = 
  | "s3" | "iam" | "security-group" | "vpc" | "lambda" 
  | "api-gateway" | "cloudtrail" | "ebs" | "rds" | "kms"
  | "network-acl" | "direct-connect" | "elastic-ip" | "load-balancer"
  | "all";

/** Scan configuration options */
interface ScanConfig {
  /** Target account ID or identifier */
  targetId?: string;
  /** Specific AWS services to scan (default: all) */
  services?: AWSService[];
  /** Region to focus on */
  region?: string;
  /** Include informational findings */
  includeInfo?: boolean;
  /** Custom compliance frameworks to check against */
  frameworks?: ComplianceFramework[];
}

/** Single security finding from a scan */
interface SecurityFinding {
  /** Unique finding identifier */
  id: string;
  /** Finding title */
  title: string;
  /** Detailed description of the issue */
  description: string;
  /** Affected resource ARN or identifier */
  resource: string;
  /** AWS service or category */
  category: string;
  /** Severity level */
  severity: Severity;
  /** Current state/value that triggered the finding */
  currentValue: string;
  /** Expected secure value/state */
  expectedValue: string;
  /** Step-by-step remediation instructions */
  remediation: string[];
  /** Mapped compliance requirements */
  complianceMapping: {
    framework: ComplianceFramework;
    control: string;
    requirement: string;
  }[];
  /** References for further reading */
  references: string[];
  /** Timestamp when finding was generated */
  timestamp: string;
}

/** Complete scan results */
interface ScanResult {
  /** Scan execution metadata */
  scanMetadata: {
    scanId: string;
    startTime: string;
    endTime: string;
    duration: number;
    targetId: string;
    totalChecks: number;
    passedChecks: number;
    failedChecks: number;
    warningChecks: number;
  };
  /** All security findings found */
  findings: SecurityFinding[];
  /** Summary statistics */
  summary: {
    criticalCount: number;
    highCount: number;
    mediumCount: number;
    lowCount: number;
    infoCount: number;
    totalScore: number; // 0-100, higher is better
    riskLevel: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  };
  /** Compliance status per framework */
  complianceStatus: Record<ComplianceFramework, {
    score: number;
    passedControls: number;
    failedControls: number;
    totalControls: number;
  }>;
}

/** Simulated AWS resource configuration */
interface S3BucketConfig {
  name: string;
  publicAccess: boolean;
  encryptionEnabled: boolean;
  encryptionType: "AES256" | "aws:kms" | "none";
  loggingEnabled: boolean;
  versioningEnabled: boolean;
  lifecyclePolicy: boolean;
  bucketPolicyAllowsPublic?: boolean;
  acl?: string;
}

interface IAMPolicyConfig {
  policyName: string;
  attachedTo: string[];
  policyDocument: {
    Version: string;
    Statement: Array<{
      Effect: string;
      Action: string | string[];
      Resource: string | string[];
      Condition?: Record<string, unknown>;
    }>;
  };
  isManagedPolicy: boolean;
}

interface SecurityGroupConfig {
  groupId: string;
  groupName: string;
  vpcId: string;
  ingressRules: Array<{
    protocol: string;
    fromPort: number;
    toPort: number;
    sourceCidr: string;
    description?: string;
  }>;
  egressRules: Array<{
    protocol: string;
    fromPort: number;
    toPort: string;
    destinationCidr: string;
  }>;
}

interface VPCConfig {
  vpcId: string;
  cidrBlock: string;
  flowLogsEnabled: boolean;
  subnets: Array<{
    subnetId: string;
    cidrBlock: string;
    isPublic: boolean;
    mapPublicIpOnLaunch: boolean;
  }>;
}

interface LambdaConfig {
  functionName: string;
  runtime: string;
  handler: string;
  roleArn: string;
  vpcConfig?: {
    subnetIds: string[];
    securityGroupIds: string[];
  };
  environmentVariables: Record<string, string>;
  hasSecretsInEnv: boolean;
  timeout: number;
  memorySize: number;
}

interface APIGatewayConfig {
  apiId: string;
  name: string;
  type: "REST" | "HTTP" | "WebSocket";
  authType: "NONE" | "AWS_IAM" | "COGNITO_USER_POOLS" | "CUSTOM" | "AUTHORIZER";
  throttlingEnabled: boolean;
  burstLimit?: number;
  rateLimit?: number;
  stages: Array<{
    stageName: string;
    tlsVersion: string;
  }>;
}

// ============================================================================
// Constants & Configuration
// ============================================================================

const SERVICE_PORT = 3060;

/** Comprehensive OUI database for MAC address vendor identification */
const COMPLIANCE_CONTROLS: Record<ComplianceFramework, { code: string; description: string }[]> = {
  CIS: [
    { code: "CIS-1.1", description: "Avoid the use of the root account" },
    { code: "CIS-1.2", description: "Enable MFA for the root account" },
    { code: "CIS-1.13", description: "Create and maintain IAM user accounts" },
    { code: "CIS-1.14", description: "Do not create access keys during initial user setup" },
    { code: "CIS-1.16", description: "Grant least privilege" },
    { code: "CIS-2.1", description: "Enable S3 Bucket Encryption" },
    { code: "CIS-2.2", description: "S3 Block Public Access enabled" },
    { code: "CIS-2.6", description: "S3 Bucket Logging enabled" },
    { code: "CIS-4.1", description: "VPC Flow Logs enabled" },
    { code: "CIS-5.1", description: "CloudTrail enabled in all regions" },
    { code: "CIS-5.2", description: "CloudTrail log file validation" },
    { code: "CIS-5.4", description: "CloudTrail logs encrypted with KMS" },
    { code: "CIS-6.1", description: "EBS volumes encrypted" },
    { code: "CIS-7.1", description: "Security groups allow only authorized traffic" },
    { code: "CIS-8.1", description: "IAM policies follow least privilege" },
  ],
  NIST: [
    { code: "AC-1", description: "Access Control Policy and Procedures" },
    { code: "AC-2", description: "Account Management" },
    { code: "AC-3", description: "Access Enforcement" },
    { code: "AU-2", description: "Auditable Events" },
    { code: "AU-6", description: "Audit Review, Analysis, and Reporting" },
    { code: "CM-3", description: "Configuration Control" },
    { code: "IA-5", description: "Authenticator Management" },
    { code: "SC-8", description: "Transmission Confidentiality and Integrity" },
    { code: "SC-12", description: "Cryptographic Key Establishment and Management" },
    { code: "SC-23", description: "Session Authenticity" },
    { code: "SI-4", description: "System Monitoring" },
  ],
  "PCI-DSS": [
    { code: "PCI-1.1", description: "Install and maintain network security controls" },
    { code: "PCI-1.2", description: "Restrict connections" },
    { code: "PCI-1.3", description: "Prohibit direct public access" },
    { code: "PCI-2.1", description: "Change vendor defaults" },
    { code: "PCI-3.1", description: "Keep payment card data storage to a minimum" },
    { code: "PCI-3.4", description: "Render PAN unreadable" },
    { code: "PCI-4.1", description: "Use strong cryptography" },
    { code: "PCI-7.1", description: "Restrict access by need-to-know" },
    { code: "PCI-8.1", description: "Identify and authenticate users" },
    { code: "PCI-10.1", description: "Implement audit trails" },
    { code: "PCI-10.2", description: "Log automated and manual events" },
    { code: "PCI-11.3", description: "Test for vulnerabilities" },
  ],
  ISO27001: [
    { code: "A.9.1", description: "Business requirements of access control" },
    { code: "A.9.2", description: "User access provisioning" },
    { code: "A.9.4", description: "Use of privileged access programs" },
    { code: "A.10.1", description: "Cryptographic controls" },
    { code: "A.12.4", description: "Logging and monitoring" },
    { code: "A.13.1", description: "Network security management" },
    { code: "A.14.1", description: "Security requirements of information systems" },
  ],
  SOC2: [
    { code: "CC6.1", description: "Logical Access" },
    { code: "CC6.2", description: "System Account Management" },
    { code: "CC6.3", description: "System Authentication" },
    { code: "CC6.6", description: "Boundary Protection" },
    { code: "CC6.7", description: "Data Access Restriction" },
    { code: "CC7.1", description: "System Operation Monitoring" },
    { code: "CC7.2", description: "System Anomaly Detection" },
  ],
  HIPAA: [
    { code: "164.308(a)(1)", description: "Access Management" },
    { code: "164.308(a)(4)", description: "Audit Controls" },
    { code: "164.312(a)(1)", description: "Access Control" },
    { code: "164.312(a)(2)(iv)", description: "Encryption" },
    { code: "164.312(b)", description: "Audit Logs" },
    { code: "164.312(e)(1)", description: "Transmission Security" },
  ],
  GDPR: [
    { code: "Art.32", description: "Security of processing" },
    { code: "Art.33", description: "Notification of personal data breach" },
    { code: "Art.35", description: "Data protection impact assessment" },
    { code: "Art.5(1)(f)", description: "Integrity and confidentiality" },
  ],
};

/** Severity weights for score calculation */
const SEVERITY_WEIGHTS: Record<Severity, number> = {
  CRITICAL: -25,
  HIGH: -15,
  MEDIUM: -8,
  LOW: -3,
  INFO: 0,
};

// ============================================================================
// Utility Functions
// ============================================================================

/**
 * Generate a unique identifier
 * @returns Random UUID string
 */
function generateId(): string {
  return crypto.randomUUID();
}

/**
 * Get current ISO timestamp
 * @returns ISO formatted timestamp string
 */
function getTimestamp(): string {
  return new Date().toISOString();
}

/**
 * Calculate overall security score based on findings
 * @param findings - Array of security findings
 * @returns Score from 0-100
 */
function calculateScore(findings: SecurityFinding[]): number {
  let score = 100;
  for (const finding of findings) {
    score += SEVERITY_WEIGHTS[finding.severity];
  }
  return Math.max(0, Math.min(100, score));
}

/**
 * Determine risk level based on score
 * @param score - Security score 0-100
 * @returns Risk level classification
 */
function getRiskLevel(score: number): "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" {
  if (score < 30) return "CRITICAL";
  if (score < 50) return "HIGH";
  if (score < 75) return "MEDIUM";
  return "LOW";
}

/**
 * Create a standardized security finding
 * @param params - Finding parameters
 * @returns Formatted SecurityFinding object
 */
function createFinding(params: {
  title: string;
  description: string;
  resource: string;
  category: string;
  severity: Severity;
  currentValue: string;
  expectedValue: string;
  remediation: string[];
  complianceMapping?: SecurityFinding["complianceMapping"];
  references?: string[];
}): SecurityFinding {
  return {
    id: generateId(),
    ...params,
    complianceMapping: params.complianceMapping || [],
    references: params.references || [],
    timestamp: getTimestamp(),
  };
}

// ============================================================================
// AWS S3 Security Checks
// ============================================================================

/**
 * Analyze S3 bucket security configuration
 * @param buckets - Array of S3 bucket configurations
 * @returns Array of security findings
 */
function analyzeS3Buckets(buckets: S3BucketConfig[]): SecurityFinding[] {
  const findings: SecurityFinding[] = [];

  for (const bucket of buckets) {
    // Check for public access
    if (bucket.publicAccess || bucket.bucketPolicyAllowsPublic) {
      findings.push(createFinding({
        title: "S3 Bucket Public Access Detected",
        description: `Bucket '${bucket.name}' allows public access. Publicly accessible S3 buckets can lead to data exposure, unauthorized access, and potential data breaches.`,
        resource: `arn:aws:s3:::${bucket.name}`,
        category: "S3",
        severity: "CRITICAL",
        currentValue: `Public Access: ${bucket.publicAccess}, Policy Allows Public: ${bucket.bucketPolicyAllowsPublic}`,
        expectedValue: "Public access blocked at both bucket level and account level",
        remediation: [
          `Navigate to S3 console and select bucket '${bucket.name}'`,
          "Go to Permissions tab > Block public access (bucket settings)",
          "Enable 'Block all public access'",
          "Review and remove any bucket policies granting public access",
          "Use aws s3api put-bucket-policy to remove public policy",
          "Consider using S3 Access Points for controlled access",
        ],
        complianceMapping: [
          { framework: "CIS", control: "CIS-2.2", requirement: "S3 Block Public Access enabled" },
          { framework: "PCI-DSS", control: "PCI-1.3", requirement: "Prohibit direct public access between Internet and CDE" },
          { framework: "NIST", control: "AC-3", requirement: "Access Enforcement" },
          { framework: "SOC2", control: "CC6.7", requirement: "Data Access Restriction" },
        ],
        references: [
          "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html",
          "https://cisecurity.org/benchmark/amazon_web_services",
        ],
      }));
    }

    // Check encryption
    if (!bucket.encryptionEnabled || bucket.encryptionType === "none") {
      findings.push(createFinding({
        title: "S3 Bucket Encryption Not Enabled",
        description: `Bucket '${bucket.name}' does not have server-side encryption enabled. Data stored without encryption is vulnerable to unauthorized access if storage media is compromised.`,
        resource: `arn:aws:s3:::${bucket.name}`,
        category: "S3",
        severity: "HIGH",
        currentValue: `Encryption: ${bucket.encryptionEnabled ? bucket.encryptionType : "Disabled"}`,
        expectedValue: "Server-side encryption enabled (AES256 or aws:kms)",
        remediation: [
          `Navigate to S3 console and select bucket '${bucket.name}'`,
          "Go to Properties tab > Default encryption",
          "Select either AES-256 or AWS KMS key (SSE-KMS)",
          "For existing objects, run copy operation to apply encryption:",
          "  aws s3 cp s3://bucket s3://bucket --recursive --sse AES256",
        ],
        complianceMapping: [
          { framework: "CIS", control: "CIS-2.1", requirement: "Ensure S3 Bucket Encryption is Enabled" },
          { framework: "PCI-DSS", control: "PCI-3.4", requirement: "Render PAN unreadable anywhere it is stored" },
          { framework: "HIPAA", control: "164.312(a)(2)(iv)", requirement: "Encryption implementation" },
          { framework: "GDPR", control: "Art.32", requirement: "Security of processing" },
        ],
        references: [
          "https://docs.aws.amazon.com/AmazonS3/latest/dev/serv-side-encryption.html",
        ],
      }));
    }

    // Check versioning
    if (!bucket.versioningEnabled) {
      findings.push(createFinding({
        title: "S3 Bucket Versioning Not Enabled",
        description: `Bucket '${bucket.name}' does not have versioning enabled. Without versioning, accidental deletion or overwriting of objects cannot be easily recovered.`,
        resource: `arn:aws:s3:::${bucket.name}`,
        category: "S3",
        severity: "MEDIUM",
        currentValue: "Versioning: Disabled",
        expectedValue: "Versioning: Enabled",
        remediation: [
          `Navigate to S3 console and select bucket '${bucket.name}'`,
          "Go to Properties tab > Bucket versioning",
          "Click 'Enable versioning'",
          "Note: This cannot be suspended within 24 hours of enabling",
        ],
        complianceMapping: [
          { framework: "NIST", control: "SI-4", requirement: "System Monitoring" },
          { framework: "SOC2", control: "CC7.1", requirement: "System Operation Monitoring" },
        ],
      }));
    }

    // Check logging
    if (!bucket.loggingEnabled) {
      findings.push(createFinding({
        title: "S3 Bucket Access Logging Not Configured",
        description: `Bucket '${bucket.name}' does not have server access logging configured. Without logging, you cannot track access patterns or investigate security incidents.`,
        resource: `arn:aws:s3:::${bucket.name}`,
        category: "S3",
        severity: "MEDIUM",
        currentValue: "Access Logging: Disabled",
        expectedValue: "Access Logging: Enabled with target bucket configured",
        remediation: [
          "Create a dedicated logging bucket (e.g., company-s3-access-logs)",
          "Apply appropriate lifecycle policy to manage log retention",
          `For bucket '${bucket.name}', enable server access logging`,
          "Point logs to your dedicated logging bucket",
        ],
        complianceMapping: [
          { framework: "CIS", control: "CIS-2.6", requirement: "Ensure S3 Bucket Logging is Enabled" },
          { framework: "PCI-DSS", control: "PCI-10.1", requirement: "Implement audit trails" },
          { framework: "HIPAA", control: "164.312(b)", requirement: "Audit Logs" },
          { framework: "NIST", control: "AU-2", requirement: "Auditable Events" },
        ],
        references: [
          "https://docs.aws.amazon.com/AmazonS3/latest/userguide/ServerLogs.html",
        ],
      }));
    }
  }

  return findings;
}

// ============================================================================
// IAM Security Checks
// ============================================================================

/**
 * Analyze IAM policy configurations for security issues
 * @param policies - Array of IAM policy configurations
 * @returns Array of security findings
 */
function analyzeIAMPolicies(policies: IAMPolicyConfig[]): SecurityFinding[] {
  const findings: SecurityFinding[] = [];

  for (const policy of policies) {
    const statements = policy.policyDocument.Statement;

    for (let i = 0; i < statements.length; i++) {
      const stmt = statements[i];

      // Skip deny statements
      if (stmt.Effect === "Deny") continue;

      const actions = typeof stmt.Action === "string" ? [stmt.Action] : stmt.Action;
      const resources = typeof stmt.Resource === "string" ? [stmt.Resource] : stmt.Resource;

      // Check for wildcard resources (*)
      const hasWildcardResource = resources.includes("*") || resources.some(r => r === "*");

      // Check for overly permissive actions
      const hasWildcardAction = actions.includes("*") || actions.includes("iam:*") || actions.includes("*:*");

      // Check for specific dangerous action combinations
      const dangerousActions = [
        "iam:AttachUserPolicy",
        "iam:PutUserPolicy",
        "iam:AttachRolePolicy",
        "iam:PutRolePolicy",
        "iam:CreateAccessKey",
        "iam:CreateLoginProfile",
        "iam:UpdateLoginProfile",
        "iam:PassRole",
        "ec2:RunInstances",
        "lambda:InvokeFunction",
        "s3:GetObject",
        "s3:PutObject",
        "s3:DeleteObject",
        "dynamodb:*",
        "rds:*",
        "redshift:*",
        "glue:*",
        "emr:*",
      ];

      const hasDangerousActions = actions.some(action => 
        dangerousActions.some(dangerous => 
          action === dangerous || action.endsWith(":*")
        )
      );

      if ((hasWildcardAction && hasWildcardResource) || (hasDangerousActions && hasWildcardResource)) {
        findings.push(createFinding({
          title: "Overly Permissive IAM Policy Detected",
          description: `Policy '${policyName}' contains ${hasWildcardAction ? "wildcard actions" : "dangerous actions"} with ${hasWildcardResource ? "wildcard resources" : "broad resource scope"}. This violates the principle of least privilege and could allow unauthorized access or privilege escalation.`,
          resource: `arn:aws:iam::${policy.isManagedPolicy ? "" : "local"}:policy/${policy.policyName}`,
          category: "IAM",
          severity: hasWildcardAction && hasWildcardResource ? "HIGH" : "MEDIUM",
          currentValue: `Actions: ${actions.join(", ")}, Resources: ${resources.join(", ")}`,
          expectedValue: "Specific actions limited to specific resource ARNs",
          remediation: [
            "Review the business justification for this policy scope",
            "Replace wildcard (*) with specific action names needed",
            "Replace resource wildcards with specific resource ARNs",
            "Use condition keys to further restrict permissions",
            "Implement regular policy reviews (quarterly recommended)",
            "Use IAM Access Analyzer to identify unused permissions",
          ],
          complianceMapping: [
            { framework: "CIS", control: "CIS-1.16", description: "Ensure IAM policies are attached only to groups or roles" },
            { framework: "CIS", control: "CIS-8.1", description: "IAM policies should follow least privilege" },
            { framework: "NIST", control: "AC-3", description: "Access Enforcement" },
            { framework: "PCI-DSS", control: "PCI-7.1", description: "Restrict access to cardholder data by need to know" },
            { framework: "SOC2", control: "CC6.1", description: "Logical Access" },
          ],
          references: [
            "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html",
            "https://aws.amazon.com/iam/features/access-analyzer/",
          ],
        }));
      }
    }
  }

  return findings;
}

// ============================================================================
// Security Group Checks
// ============================================================================

/**
 * Analyze security group rules for security misconfigurations
 * @param groups - Array of security group configurations
 * @returns Array of security findings
 */
function analyzeSecurityGroups(groups: SecurityGroupConfig[]): SecurityFinding[] {
  const findings: SecurityFinding[] = [];

  const CRITICAL_PORTS = [
    { port: 22, name: "SSH", severity: "HIGH" as Severity },
    { port: 3389, name: "RDP", severity: "HIGH" as Severity },
    { port: 3306, name: "MySQL", severity: "HIGH" as Severity },
    { port: 5432, name: "PostgreSQL", severity: "HIGH" as Severity },
    { port: 1433, name: "SQL Server", severity: "HIGH" as Severity },
    { port: 27017, name: "MongoDB", severity: "HIGH" as Severity },
    { port: 6379, name: "Redis", severity: "HIGH" as Severity },
    { port: 80, name: "HTTP", severity: "LOW" as Severity },
    { port: 443, name: "HTTPS", severity: "LOW" as Severity },
    { port: 445, name: "SMB", severity: "CRITICAL" as Severity },
    { port: 139, name: "NetBIOS", severity: "CRITICAL" as Severity },
    { port: 23, name: "Telnet", severity: "CRITICAL" as Severity },
    { port: 21, name: "FTP", severity: "HIGH" as Severity },
    { port: 20, name: "FTP Data", severity: "MEDIUM" as Severity },
    { port: 25, name: "SMTP", severity: "MEDIUM" as Severity },
    { port: 53, name: "DNS", severity: "MEDIUM" as Severity },
    { port: 123, name: "NTP", severity: "LOW" as Severity },
    { port: 161, name: "SNMP", severity: "HIGH" as Severity },
    { port: 5900, name: "VNC", severity: "HIGH" as Severity },
  ];

  for (const group of groups) {
    for (const rule of group.ingressRules) {
      // Check for unrestricted ingress (0.0.0.0/0)
      const isUnrestricted = rule.sourceCidr === "0.0.0.0/0" || rule.sourceCidr === "::/0";

      if (isUnrestricted) {
        // Find matching critical port info
        const portInfo = CRITICAL_PORTS.find(p => 
          rule.fromPort <= p.port && rule.toPort >= p.port
        );

        if (portInfo) {
          findings.push(createFinding({
            title: `Unrestricted Ingress Rule for ${portInfo.name} Port (${portInfo.port})`,
            description: `Security group '${group.groupName}' (${group.groupId}) allows unrestricted inbound access (0.0.0.0/0) to ${portInfo.name} port ${portInfo.port}. This exposes the service to attacks from any source IP on the internet.`,
            resource: `arn:aws:ec2:*:*:security-group/${group.groupId}`,
            category: "SecurityGroup",
            severity: portInfo.severity,
            currentValue: `Protocol: ${rule.protocol}, Ports: ${rule.fromPort}-${rule.toPort}, Source: ${rule.sourceCidr}`,
            expectedValue: "Source restricted to known IP ranges or security groups",
            remediation: [
              `Identify legitimate sources that need access to port ${portInfo.port}`,
              "Update the security group rule to restrict source CIDR ranges",
              "If web-facing, consider using an ALB/NLB with WAF instead",
              "Document the exception with a security review approval",
              "Set up CloudWatch alarms for unexpected traffic patterns",
            ],
            complianceMapping: [
              { framework: "CIS", control: "CIS-7.1", requirement: "Security groups should not allow ingress from 0.0.0.0/0 to ports" },
              { framework: "PCI-DSS", control: "PCI-1.2", requirement: "Restrict inbound and outbound traffic" },
              { framework: "NIST", control: "SC-7", requirement: "Boundary Protection" },
              { framework: "SOC2", control: "CC6.6", requirement: "Boundary Protection" },
            ],
            references: [
              "https://docs.aws.amazon.com/vpc/latest/userguide/VPC_SecurityGroups.html",
              "https://cisecurity.org/benchmark/amazon_web_services",
            ],
          }));
        } else if (rule.protocol === "-1" || rule.fromPort === 0) {
          // All traffic allowed
          findings.push(createFinding({
            title: "All Traffic Ingress Rule Allowed",
            description: `Security group '${group.groupName}' (${group.groupId}) allows ALL inbound traffic from 0.0.0.0/0. This is extremely dangerous as it exposes all services to the internet.`,
            resource: `arn:aws:ec2:*:*:security-group/${group.groupId}`,
            category: "SecurityGroup",
            severity: "CRITICAL",
            currentValue: `Protocol: ${rule.protocol}, Source: ${rule.sourceCidr}`,
            expectedValue: "Specific protocols and restricted source IPs only",
            remediation: [
              "Immediately remove this rule unless absolutely necessary",
              "Replace with specific rules for each required service/port",
              "Document each rule with its business justification",
              "Implement regular security group audits",
            ],
            complianceMapping: [
              { framework: "CIS", control: "CIS-7.1", requirement: "Security groups should not allow ingress from 0.0.0.0/0" },
              { framework: "PCI-DSS", control: "PCI-1.1", requirement: "Install and maintain network security controls" },
              { framework: "NIST", control: "SC-7", requirement: "Boundary Protection" },
            ],
          }));
        }
      }
    }
  }

  return findings;
}

// ============================================================================
// VPC Configuration Checks
// ============================================================================

/**
 * Analyze VPC configuration for security best practices
 * @param vpcs - Array of VPC configurations
 * @returns Array of security findings
 */
function analyzeVPCConfiguration(vpcs: VPCConfig[]): SecurityFinding[] {
  const findings: SecurityFinding[] = [];

  for (const vpc of vpcs) {
    // Check flow logs
    if (!vpc.flowLogsEnabled) {
      findings.push(createFinding({
        title: "VPC Flow Logs Not Enabled",
        description: `VPC '${vpc.vpcId}' does not have VPC Flow Logs enabled. Flow logs provide visibility into network traffic which is essential for security monitoring, troubleshooting, and forensic analysis.`,
        resource: `arn:aws:ec2:*:*:vpc/${vpc.vpcId.replace("vpc-", "")}`,
        category: "VPC",
        severity: "MEDIUM",
        currentValue: "Flow Logs: Disabled",
        expectedValue: "Flow Logs: Enabled with appropriate destination (CloudWatch/S3)",
        remediation: [
          "Navigate to VPC console and select the VPC",
          "Go to Logs tab > Create flow log",
          "Select filter: ALL or REJECT based on requirements",
          "Choose destination: CloudWatch Logs group or S3 bucket",
          "Define IAM role with appropriate permissions",
          "Set up log retention policy (recommend 90+ days for compliance)",
        ],
        complianceMapping: [
          { framework: "CIS", control: "CIS-4.1", requirement: "VPC Flow Logs should be enabled in all VPCs" },
          { framework: "PCI-DSS", control: "PCI-10.1", requirement: "Implement audit trails" },
          { framework: "NIST", control: "CA-7", requirement: "Continuous Monitoring" },
          { framework: "SOC2", control: "CC7.1", requirement: "System Operation Monitoring" },
        ],
        references: [
          "https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs.html",
        ],
      }));
    }

    // Check public subnets
    const publicSubnetsWithoutJustification = vpc.subnets.filter(
      s => s.isPublic && s.mapPublicIpOnLaunch
    );

    if (publicSubnetsWithoutJustification.length > 0) {
      findings.push(createFinding({
        title: "Public Subnets with Auto-Assign Public IP Detected",
        description: `VPC '${vpc.vpcId}' has ${publicSubnetsWithoutJustification.length} subnets configured as public with auto-assign public IP enabled. Ensure these are intentional and contain only resources requiring direct internet access.`,
        resource: `arn:aws:ec2:*:*:vpc/${vpc.vpcId.replace("vpc-", "")}`,
        category: "VPC",
        severity: "INFO",
        currentValue: `Public Subnets: ${publicSubnetsWithoutJustification.map(s => s.subnetId).join(", ")}`,
        expectedValue: "Minimize public subnets; use NAT Gateway for outbound internet access",
        remediation: [
          "Review each public subnet's purpose and contents",
          "Disable auto-assign public IP where not needed",
          "Move non-internet-facing resources to private subnets",
          "Use NAT Gateways for private subnet internet egress",
          "Document the architecture decision for each public subnet",
        ],
        complianceMapping: [
          { framework: "CIS", control: "CIS-4.4", requirement: "Ensure default security groups restrict all traffic" },
          { framework: "NIST", control: "SC-7", requirement: "Boundary Protection" },
        ],
      }));
    }
  }

  return findings;
}

// ============================================================================
// Lambda Function Security Checks
// ============================================================================

/**
 * Analyze Lambda function configurations for security issues
 * @param functions - Array of Lambda function configurations
 * @returns Array of security findings
 */
function analyzeLambdaFunctions(functions: LambdaConfig[]): SecurityFinding[] {
  const findings: SecurityFinding[] = [];

  for (const lambda of functions) {
    // Check for secrets in environment variables
    if (lambda.hasSecretsInEnv) {
      findings.push(createFinding({
        title: "Secrets Found in Lambda Environment Variables",
        description: `Lambda function '${lambda.functionName}' appears to have secrets or sensitive credentials stored in environment variables. These are visible in the Lambda console and can be exposed through logs.`,
        resource: `arn:aws:lambda:*:*:function/${lambda.functionName}`,
        category: "Lambda",
        severity: "HIGH",
        currentValue: "Secrets detected in environment variables",
        expectedValue: "Use AWS Secrets Manager or Parameter Store for secrets",
        remediation: [
          "Identify all secret values in environment variables",
          "Migrate secrets to AWS Secrets Manager",
          "Update Lambda code to retrieve secrets at runtime",
          "Rotate any potentially compromised credentials",
          "Enable KMS encryption for Secrets Manager",
          "Remove secrets from environment variables immediately",
        ],
        complianceMapping: [
          { framework: "CIS", control: "CIS-1.14", requirement: "Do not store access keys in code" },
          { framework: "PCI-DSS", control: "PCI-3.2", requirement: "Do not store authentication data" },
          { framework: "NIST", control: "IA-5", requirement: "Authenticator Management" },
          { framework: "SOC2", control: "CC6.2", requirement: "System Account Management" },
        ],
        references: [
          "https://docs.aws.amazon.com/secretsmanager/latest/userguide/intro.html",
        ],
      }));
    }

    // Check if Lambda is not in VPC (when it should be)
    if (!lambda.vpcConfig) {
      findings.push(createFinding({
        title: "Lambda Function Not Configured for VPC",
        description: `Lambda function '${lambda.functionName}' is not configured to run inside a VPC. Functions accessing internal resources (RDS, ElastiCache, etc.) should be deployed in a VPC for network isolation.`,
        resource: `arn:aws:lambda:*:*:function/${lambda.functionName}`,
        category: "Lambda",
        severity: "LOW",
        currentValue: "VPC Configuration: Not set",
        expectedValue: "VPC Configuration: Set with private subnets and security groups",
        remediation: [
          "Determine if this function needs access to VPC resources",
          "If yes, configure VPC settings with appropriate subnets",
          "Assign security groups following least privilege",
          "Ensure subnets have route to NAT Gateway for internet access",
        ],
        complianceMapping: [
          { framework: "CIS", control: "CIS-4.1", requirement: "Resources should be properly isolated" },
          { framework: "NIST", control: "SC-7", requirement: "Boundary Protection" },
        ],
      }));
    }

    // Check timeout setting
    if (lambda.timeout > 300) {
      findings.push(createFinding({
        title: "Lambda Function Excessive Timeout Configuration",
        description: `Lambda function '${lambda.functionName}' has a timeout of ${lambda.timeout} seconds, which exceeds the recommended maximum of 300 seconds. Long timeouts can mask performance issues and increase costs during errors.`,
        resource: `arn:aws:lambda:*:*:function/${lambda.functionName}`,
        category: "Lambda",
        severity: "LOW",
        currentValue: `Timeout: ${lambda.timeout} seconds`,
        expectedValue: "Timeout: Appropriate for workload (typically 30-120 seconds)",
        remediation: [
          "Analyze actual execution times via CloudWatch metrics",
          "Set timeout to 1.5x average execution time + buffer",
          "Consider async invocation pattern for long-running tasks",
          "Implement proper error handling and retries",
        ],
      }));
    }
  }

  return findings;
}

// ============================================================================
// API Gateway Security Checks
// ============================================================================

/**
 * Analyze API Gateway configurations for security issues
 * @param apis - Array of API Gateway configurations
 * @returns Array of security findings
 */
function analyzeAPIGateway(apis: APIGatewayConfig[]): SecurityFinding[] {
  const findings: SecurityFinding[] = [];

  for (const api of apis) {
    // Check for missing authentication
    if (api.authType === "NONE") {
      findings.push(createFinding({
        title: "API Gateway Without Authentication",
        description: `API Gateway '${api.name}' (${api.apiId}) has no authentication configured. Unauthenticated APIs can be abused for DDoS, data scraping, or unauthorized access.`,
        resource: `arn:aws:apigateway:*::*:/restapis/${api.apiId}`,
        category: "APIGateway",
        severity: api.type === "REST" ? "HIGH" : "MEDIUM",
        currentValue: `Auth Type: NONE`,
        expectedValue: "Auth Type: AWS_IAM, COGNITO_USER_POOLS, or CUSTOM authorizer",
        remediation: [
          "Evaluate appropriate authentication mechanism for your use case",
          "For internal APIs: Use AWS_IAM authorization",
          "For customer-facing APIs: Configure Cognito User Pools authorizer",
          "For partner APIs: Implement custom Lambda authorizer",
          "Enable request validation and input sanitization",
          "Configure usage plans and API keys for rate limiting",
        ],
        complianceMapping: [
          { framework: "PCI-DSS", control: "PCI-8.1", requirement: "Identify and authenticate users" },
          { framework: "NIST", control: "IA-2", requirement: "Identification and Authentication" },
          { framework: "SOC2", control: "CC6.3", requirement: "System Authentication" },
          { framework: "CIS", control: "CIS-1.13", description: "Ensure IAM user accounts exist" },
        ],
        references: [
          "https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-control-access-to-api.html",
        ],
      }));
    }

    // Check throttling
    if (!api.throttlingEnabled) {
      findings.push(createFinding({
        title: "API Gateway Throttling Not Enabled",
        description: `API Gateway '${api.name}' does not have throttling enabled. Without throttling, the API is vulnerable to abuse, DDoS attacks, and cost overruns from excessive requests.`,
        resource: `arn:aws:apigateway:*::*:/restapis/${api.apiId}`,
        category: "APIGateway",
        severity: "MEDIUM",
        currentValue: "Throttling: Not configured",
        expectedValue: "Throttling: Enabled with appropriate rate/burst limits",
        remediation: [
          "Navigate to API Gateway console and select the API",
          "Go to Stages tab > select stage > Throttling",
          "Enable throttling and configure Rate and Burst limits",
          "Recommended starting point: Rate=10000/s, Burst=5000",
          "Monitor CloudWatch metrics and adjust as needed",
          "Consider method-level throttling for critical endpoints",
        ],
        complianceMapping: [
          { framework: "PCI-DSS", control: "PCI-4.2", requirement: "Secure transmission across open networks" },
          { framework: "NIST", control: "SC-5", requirement: "Denial-of-Service Protection" },
        ],
      }));
    }

    // Check TLS versions
    for (const stage of api.stages) {
      if (stage.tlsVersion !== "TLS 1.2" && stage.tlsVersion !== "TLS 1.3") {
        findings.push(createFinding({
          title: "API Gateway Using Outdated TLS Version",
          description: `API Gateway '${api.name}' stage '${stage.stageName}' is configured with TLS version '${stage.tlsVersion}'. Older TLS versions have known vulnerabilities.`,
          resource: `arn:aws:apigateway:*::*:/restapis/${api.apiId}/stages/${stage.stageName}`,
          category: "APIGateway",
          severity: "MEDIUM",
          currentValue: `TLS Version: ${stage.tlsVersion}`,
          expectedValue: "TLS Version: 1.2 minimum, preferably 1.3",
          remediation: [
            "Navigate to API Gateway console > Stages",
            "Select the stage and go to Settings",
            "Update TLS version to 1.2 or 1.3",
            "Test client compatibility before enforcing 1.3",
          ],
          complianceMapping: [
            { framework: "PCI-DSS", control: "PCI-4.1", requirement: "Use strong cryptography" },
            { framework: "NIST", control: "SC-8", requirement: "Transmission Confidentiality and Integrity" },
            { framework: "SOC2", control: "CC6.6", requirement: "Boundary Protection" },
          ],
        }));
      }
    }
  }

  return findings;
}

// ============================================================================
// CloudTrail & General Security Checks
// ============================================================================

/**
 * Perform CloudTrail and general AWS security checks
 * @param config - CloudTrail configuration
 * @returns Array of security findings
 */
function analyzeCloudTrailAndGeneral(config: {
  trailEnabled: boolean;
  trailMultiRegion: boolean;
  trailLogFileValidation: boolean;
  trailKmsKeyId: string | null;
  trailGlobalServices: boolean;
  ebsDefaultEncrypted: boolean;
  rdsInstances: Array<{ dbIdentifier: string; encrypted: boolean; publiclyAccessible: boolean; sslRequired: boolean }>;
  rootAccountLastUsed: string | null;
  rootAccountMfaEnabled: boolean;
  mfaEnforcedForIamUsers: boolean;
  ebsSnapshots: Array<{ snapshotId: string; encrypted: boolean; public: boolean }>;
}): SecurityFinding[] {
  const findings: SecurityFinding[] = [];

  // CloudTrail checks
  if (!config.trailEnabled) {
    findings.push(createFinding({
      title: "CloudTrail Not Enabled",
      description: "AWS CloudTrail is not enabled. CloudTrail provides essential auditing capabilities for security analysis, change tracking, and compliance.",
      resource: "arn:aws:cloudtrail:*:*:trail/*",
      category: "CloudTrail",
      severity: "CRITICAL",
      currentValue: "CloudTrail: Not enabled",
      expectedValue: "CloudTrail: Enabled with multi-region and global services logging",
      remediation: [
        "Navigate to CloudTrail console",
        "Click 'Create trail'",
        "Enable multi-region trail for comprehensive coverage",
        "Enable logging of global services (IAM, STS, etc.)",
        "Configure log file validation for integrity verification",
        "Encrypt logs with KMS key",
        "Send logs to dedicated S3 bucket with appropriate lifecycle policy",
      ],
      complianceMapping: [
        { framework: "CIS", control: "CIS-5.1", requirement: "Ensure CloudTrail is enabled in all regions" },
        { framework: "PCI-DSS", control: "PCI-10.1", requirement: "Implement audit trails" },
        { framework: "NIST", control: "AU-2", requirement: "Auditable Events" },
        { framework: "HIPAA", control: "164.312(b)", requirement: "Audit Logs" },
        { framework: "SOC2", control: "CC7.1", requirement: "System Operation Monitoring" },
      ],
      references: [
        "https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-concepts.html",
      ],
    }));
  } else {
    if (!config.trailMultiRegion) {
      findings.push(createFinding({
        title: "CloudTrail Not Multi-Region",
        description: "CloudTrail is enabled but not configured for multi-region logging. Events in other regions will not be captured.",
        resource: "arn:aws:cloudtrail:*:*:trail/*",
        category: "CloudTrail",
        severity: "HIGH",
        currentValue: "Multi-region: Disabled",
        expectedValue: "Multi-region: Enabled",
        remediation: [
          "Edit the existing CloudTrail configuration",
          "Enable 'Include global service events' option",
          "This ensures all regional activity is captured",
        ],
        complianceMapping: [
          { framework: "CIS", control: "CIS-5.1", requirement: "Ensure CloudTrail is enabled in all regions" },
        ],
      }));
    }

    if (!config.trailLogFileValidation) {
      findings.push(createFinding({
        title: "CloudTrail Log File Validation Not Enabled",
        description: "CloudTrail log file validation is disabled. Without validation, log files cannot be verified for tampering after creation.",
        resource: "arn:aws:cloudtrail:*:*:trail/*",
        category: "CloudTrail",
        severity: "MEDIUM",
        currentValue: "Log File Validation: Disabled",
        expectedValue: "Log File Validation: Enabled",
        remediation: [
          "Edit CloudTrail configuration",
          "Enable 'Log file validation' option",
          "This adds digital signature verification capability",
        ],
        complianceMapping: [
          { framework: "CIS", control: "CIS-5.2", requirement: "Ensure CloudTrail log file validation is enabled" },
        ],
      }));
    }

    if (!config.trailKmsKeyId) {
      findings.push(createFinding({
        title: "CloudTrail Logs Not Encrypted with KMS",
        description: "CloudTrail logs are not encrypted with a customer-managed KMS key. Log data may contain sensitive information that requires encryption.",
        resource: "arn:aws:cloudtrail:*:*:trail/*",
        category: "CloudTrail",
        severity: "MEDIUM",
        currentValue: "KMS Encryption: Not configured",
        expectedValue: "KMS Encryption: Enabled with CMK",
        remediation: [
          "Create or select a KMS key for CloudTrail encryption",
          "Update CloudTrail configuration to use the KMS key",
          "Ensure key policy grants CloudTrail service permission",
        ],
        complianceMapping: [
          { framework: "CIS", control: "CIS-5.4", requirement: "Ensure CloudTrail logs are encrypted with KMS" },
          { framework: "PCI-DSS", control: "PCI-3.4", requirement: "Render PAN unreadable" },
        ],
      }));
    }
  }

  // EBS default encryption
  if (!config.ebsDefaultEncrypted) {
    findings.push(createFinding({
      title: "EBS Default Encryption Not Enabled",
      description: "EBS volume default encryption is not enabled at the account level. New EBS volumes created without explicit encryption will be unencrypted.",
      resource: "arn:aws:ec2:*:*:volume/*",
      category: "EBS",
      severity: "HIGH",
      currentValue: "Default Encryption: Disabled",
      expectedValue: "Default Encryption: Enabled",
      remediation: [
        "Navigate to EC2 console > EC2 Dashboard",
        "Find 'EBS encryption' section under Data Protection",
        "Click 'Manage' and enable default encryption",
        "Select AWS managed key or custom KMS key",
        "Existing volumes remain unchanged - encrypt separately if needed",
      ],
      complianceMapping: [
        { framework: "CIS", control: "CIS-6.1", requirement: "Ensure EBS volume encryption is enabled" },
        { framework: "PCI-DSS", control: "PCI-3.4", requirement: "Render PAN unreadable" },
        { framework: "HIPAA", control: "164.312(a)(2)(iv)", requirement: "Encryption" },
      ],
    }));
  }

  // RDS checks
  for (const rds of config.rdsInstances) {
    if (!rds.encrypted) {
      findings.push(createFinding({
        title: "RDS Instance Not Encrypted",
        description: `RDS instance '${rds.dbIdentifier}' is not encrypted. Database data at rest should always be encrypted to protect against unauthorized access.`,
        resource: `arn:aws:rds:*:*:db/${rds.dbIdentifier}`,
        category: "RDS",
        severity: "HIGH",
        currentValue: "Encryption: Disabled",
        expectedValue: "Encryption: Enabled (AES-256 or KMS)",
        remediation: [
          "Take a final snapshot of the database",
          "Create a new encrypted DB instance from the snapshot",
          "Update application connection strings",
          "Verify application functionality",
          "Decommission the unencrypted instance",
          "Note: Encryption cannot be enabled on existing instances",
        ],
        complianceMapping: [
          { framework: "PCI-DSS", control: "PCI-3.4", requirement: "Render PAN unreadable" },
          { framework: "HIPAA", control: "164.312(a)(2)(iv)", requirement: "Encryption" },
          { framework: "NIST", control: "SC-28", requirement: "Protection of Information at Rest" },
        ],
      }));
    }

    if (rds.publiclyAccessible) {
      findings.push(createFinding({
        title: "RDS Instance Publicly Accessible",
        description: `RDS instance '${rds.dbIdentifier}' is publicly accessible. Database instances should never be directly accessible from the internet.`,
        resource: `arn:aws:rds:*:*:db/${rds.dbIdentifier}`,
        category: "RDS",
        severity: "CRITICAL",
        currentValue: "Publicly Accessible: Yes",
        expectedValue: "Publicly Accessible: No",
        remediation: [
          "Immediately disable public accessibility",
          "Modify instance settings to remove public IP assignment",
          "Ensure security groups don't allow 0.0.0.0/0 ingress",
          "Use VPN/Direct Connect for administrative access",
          "Review who needs database access and how they connect",
        ],
        complianceMapping: [
          { framework: "PCI-DSS", control: "PCI-1.3", requirement: "Prohibit direct public access" },
          { framework: "CIS", control: "CIS-7.1", requirement: "Security groups should restrict access" },
        ],
      }));
    }

    if (!rds.sslRequired) {
      findings.push(createFinding({
        title: "RDS SSL/TLS Not Enforced",
        description: `RDS instance '${rds.dbIdentifier}' does not require SSL/TLS connections. Data in transit may be intercepted without encryption.`,
        resource: `arn:aws:rds:*:*:db/${rds.dbIdentifier}`,
        category: "RDS",
        severity: "HIGH",
        currentValue: "SSL Required: No",
        expectedValue: "SSL Required: Yes (rds.force_ssl=1)",
        remediation: [
          "Set parameter group parameter: rds.force_ssl = 1",
          "Restart the RDS instance to apply changes",
          "Update connection strings to use SSL",
          "Verify applications connect with SSL certificates",
        ],
        complianceMapping: [
          { framework: "PCI-DSS", control: "PCI-4.1", requirement: "Use strong cryptography" },
          { framework: "NIST", control: "SC-8", requirement: "Transmission Confidentiality and Integrity" },
          { framework: "HIPAA", control: "164.312(e)(1)", requirement: "Transmission Security" },
        ],
      }));
    }
  }

  // Root account checks
  if (config.rootAccountLastUsed !== null) {
    findings.push(createFinding({
      title: "Root Account Recently Used",
      description: `The AWS root account was last used on ${config.rootAccountLastUsed}. Root account usage should be minimized and monitored closely.`,
      resource: "arn:aws:iam::*:root",
      category: "IAM",
      severity: config.rootAccountLastUsed && new Date(config.rootAccountLastUsed) > new Date(Date.now() - 7 * 24 * 60 * 60 * 1000) ? "HIGH" : "MEDIUM",
      currentValue: `Root Last Used: ${config.rootAccountLastUsed}`,
      expectedValue: "Root Last Used: Never (or very rarely)",
      remediation: [
        "Create IAM users with appropriate permissions for daily tasks",
        "Enable MFA on root account immediately",
        "Generate and securely store root account access keys (if any exist)",
        "Delete any root access keys that exist",
        "Set up CloudTrail alert for root account activity",
        "Use root account only for initial setup and emergency scenarios",
      ],
      complianceMapping: [
        { framework: "CIS", control: "CIS-1.1", description: "Avoid the use of the root account" },
        { framework: "CIS", control: "CIS-1.12", description: "Ensure root account access keys are removed" },
        { framework: "PCI-DSS", control: "PCI-7.1", requirement: "Restrict access by need to know" },
        { framework: "NIST", control: "AC-2", requirement: "Account Management" },
      ],
    }));
  }

  if (!config.rootAccountMfaEnabled) {
    findings.push(createFinding({
      title: "Root Account MFA Not Enabled",
      description: "The AWS root account does not have MFA enabled. Root account compromise can lead to complete account takeover.",
      resource: "arn:aws:iam::*:root",
      category: "IAM",
      severity: "CRITICAL",
      currentValue: "MFA: Not enabled",
      expectedValue: "MFA: Enabled (hardware or virtual MFA device)",
      remediation: [
        "Sign in as root user",
        "Go to IAM dashboard > Security credentials",
        "Activate MFA (virtual or hardware token preferred)",
        "Store backup codes securely",
        "Never share root credentials or MFA device",
      ],
      complianceMapping: [
        { framework: "CIS", control: "CIS-1.2", requirement: "Ensure MFA is enabled for the root account" },
        { framework: "PCI-DSS", control: "PCI-8.3", requirement: "MFA for all access to CDE" },
        { framework: "NIST", control: "IA-2", requirement: "Identification and Authentication" },
        { framework: "SOC2", control: "CC6.3", requirement: "System Authentication" },
      ],
    }));
  }

  if (!config.mfaEnforcedForIamUsers) {
    findings.push(createFinding({
      title: "MFA Not Enforced for IAM Users",
      description: "MFA is not enforced for IAM users via password policy. User accounts without MFA are vulnerable to credential-based attacks.",
      resource: "arn:aws:iam::*:password-policy",
      category: "IAM",
      severity: "HIGH",
      currentValue: "MFA Requirement: Not enforced",
      expectedValue: "MFA Requirement: Enforced via password policy",
      remediation: [
        "Navigate to IAM console > Account settings",
        "Set password policy to require MFA",
        "Alternatively, use IAM policy conditions to enforce MFA",
        "Communicate MFA requirement to all users",
        "Provide support for MFA device registration",
      ],
      complianceMapping: [
        { framework: "CIS", control: "CIS-1.13", description: "MFA should be enabled for IAM users" },
        { framework: "PCI-DSS", control: "PCI-8.3", requirement: "MFA for all access to CDE" },
        { framework: "NIST", control: "IA-2", requirement: "Identification and Authentication (Organizational Users)" },
      ],
    }));
  }

  // EBS Snapshot checks
  for (const snapshot of config.ebsSnapshots) {
    if (snapshot.public) {
      findings.push(createFinding({
        title: "Public EBS Snapshot Detected",
        description: `EBS snapshot '${snapshot.snapshotId}' is publicly accessible. Public snapshots may contain sensitive data including credentials, certificates, or proprietary software.`,
        resource: `arn:aws:ec2:*:*:snapshot/${snapshot.snapshotId}`,
        category: "EBS",
        severity: "CRITICAL",
        currentValue: "Public Access: Yes",
        expectedValue: "Public Access: No (private only)",
        remediation: [
          "Immediately modify snapshot permissions to remove public access",
          "Investigate what data is contained in the snapshot",
          "Check if any AMIs were created from this snapshot",
          "Rotate any credentials that may have been exposed",
          "Review who made the snapshot public and why",
        ],
        complianceMapping: [
          { framework: "PCI-DSS", control: "PCI-1.3", requirement: "Prohibit direct public access" },
          { framework: "CIS", control: "CIS-6.2", requirement: "Ensure EBS snapshots are not publicly accessible" },
          { framework: "NIST", control: "AC-3", requirement: "Access Enforcement" },
        ],
      }));
    }

    if (!snapshot.encrypted) {
      findings.push(createFinding({
        title: "Unencrypted EBS Snapshot",
        description: `EBS snapshot '${snapshot.snapshotId}' is not encrypted. Snapshots may contain sensitive data that should be protected at rest.`,
        resource: `arn:aws:ec2:*:*:snapshot/${snapshot.snapshotId}`,
        category: "EBS",
        severity: "MEDIUM",
        currentValue: "Encryption: Disabled",
        expectedValue: "Encryption: Enabled",
        remediation: [
          "Create an encrypted copy of the snapshot",
          "Verify the encrypted copy works correctly",
          "Delete the unencrypted snapshot once verified",
          "Ensure future snapshots use encryption by default",
        ],
        complianceMapping: [
          { framework: "CIS", control: "CIS-6.1", requirement: "Ensure EBS encryption is enabled" },
          { framework: "PCI-DSS", control: "PCI-3.4", requirement: "Render PAN unreadable" },
        ],
      }));
    }
  }

  return findings;
}

// ============================================================================
// Network ACL & Additional Security Checks
// ============================================================================

/**
 * Analyze Network ACL configurations
 * @param nacls - Network ACL configurations
 * @returns Array of security findings
 */
function analyzeNetworkACLs(nacls: Array<{
  naclId: string;
  vpcId: string;
  entries: Array<{
    ruleNumber: number;
    protocol: string;
    ruleAction: "allow" | "deny";
    cidrBlock: string;
    portRange?: { from: number; to: number };
  }>;
}>): SecurityFinding[] {
  const findings: SecurityFinding[] = [];

  for (const nacl of nacls) {
    for (const entry of nacl.entries) {
      if (
        entry.ruleAction === "allow" &&
        (entry.cidrBlock === "0.0.0.0/0" || entry.cidrBlock === "::/0") &&
        entry.portRange &&
        entry.portRange.to >= 22 &&
        entry.portRange.from <= 3389
      ) {
        findings.push(createFinding({
          title: "Permissive Network ACL Rule Detected",
          description: `Network ACL '${nacl.naclId}' has an allow rule for 0.0.0.0/0 covering sensitive ports (22-3389 range). NACLs are stateless and apply to all subnets in the association.`,
          resource: `arn:aws:ec2:*:*:network-acl/${nacl.naclId}`,
          category: "NetworkACL",
          severity: "MEDIUM",
          currentValue: `Rule ${entry.ruleNumber}: Allow ${entry.cidrBlock} on ports ${entry.portRange?.from}-${entry.portRange?.to}`,
          expectedValue: "Restrict NACL rules to specific CIDR ranges",
          remediation: [
            "Review the necessity of this broad allow rule",
            "Replace with more specific CIDR ranges",
            "Remember NACLs are stateless - ensure return traffic is also handled",
            "Prefer security groups for host-level access control",
          ],
          complianceMapping: [
            { framework: "CIS", control: "CIS-7.1", requirement: "Restrict access to authorized sources" },
            { framework: "NIST", control: "SC-7", requirement: "Boundary Protection" },
          ],
        }));
      }
    }
  }

  return findings;
}

/**
 * Analyze Load Balancer configurations
 * @param loadBalancers - Load balancer configurations
 * @returns Array of security findings
 */
function analyzeLoadBalancers(loadBalancers: Array<{
  arn: string;
  name: string;
  type: "application" | "network" | "gateway";
  scheme: "internet-facing" | "internal";
  sslCertificates: Array<{ arn: string; expiresSoon: boolean }>;
  dropInvalidHeaderFields: boolean;
  httpToHttpsRedirect: boolean;
  wafEnabled: boolean;
}>): SecurityFinding[] {
  const findings: SecurityFinding[] = [];

  for (const lb of loadBalancers) {
    // Check for internet-facing LBs without WAF
    if (lb.scheme === "internet-facing" && !lb.wafEnabled && lb.type === "application") {
      findings.push(createFinding({
        title: "Internet-Facing ALB Without WAF",
        description: `Application Load Balancer '${lb.name}' is internet-facing but does not have AWS WAF enabled. WAF provides additional protection against common web exploits.`,
        resource: lb.arn,
        category: "LoadBalancer",
        severity: "MEDIUM",
        currentValue: "WAF: Not associated",
        expectedValue: "WAF: Associated with appropriate rule sets",
        remediation: [
          "Create or select an appropriate WAF WebACL",
          "Associate the WebACL with the load balancer",
          "Enable AWS Managed Rules (OWASP Top 10, Common Vulnerabilities)",
          "Configure logging for the WAF",
        ],
        complianceMapping: [
          { framework: "PCI-DSS", control: "PCI-1.1", requirement: "Maintain network security controls" },
          { framework: "PCI-DSS", control: "PCI-6.6", requirement: "Address common vulnerabilities" },
        ],
      }));
    }

    // Check for HTTP to HTTPS redirect
    if (lb.scheme === "internet-facing" && !lb.httpToHttpsRedirect) {
      findings.push(createFinding({
        title: "Load Balancer Missing HTTPS Redirect",
        description: `Load Balancer '${lb.name}' does not automatically redirect HTTP to HTTPS. Unencrypted traffic may expose sensitive data.`,
        resource: lb.arn,
        category: "LoadBalancer",
        severity: "MEDIUM",
        currentValue: "HTTP->HTTPS Redirect: Not configured",
        expectedValue: "HTTP->HTTPS Redirect: Enabled",
        remediation: [
          "Add listener on port 80 with redirect action to 443",
          "Use 301 permanent redirect for SEO benefits",
          "Ensure SSL certificate is valid and not expiring soon",
        ],
        complianceMapping: [
          { framework: "PCI-DSS", control: "PCI-4.1", requirement: "Use strong cryptography and security protocols" },
          { framework: "NIST", control: "SC-8", requirement: "Transmission Confidentiality and Integrity" },
        ],
      }));
    }

    // Check certificate expiry
    for (const cert of lb.sslCertificates) {
      if (cert.expiresSoon) {
        findings.push(createFinding({
          title: "Load Balancer SSL Certificate Expiring Soon",
          description: `Load Balancer '${lb.name}' has an SSL certificate that is expiring soon. Expired certificates will cause connection failures.`,
          resource: lb.arn,
          category: "LoadBalancer",
          severity: "HIGH",
          currentValue: "Certificate Status: Expiring soon",
          expectedValue: "Certificate Status: Valid with >30 days until expiry",
          remediation: [
            "Renew the SSL certificate before expiration",
            "Consider using ACM for automatic certificate renewal",
            "Test new certificate before switching",
            "Set up monitoring for certificate expiry dates",
          ],
          complianceMapping: [
            { framework: "PCI-DSS", control: "PCI-4.1", requirement: "Use strong cryptography" },
            { framework: "NIST", control: "SC-8", requirement: "Transmission Confidentiality and Integrity" },
          ],
        }));
      }
    }
  }

  return findings;
}

// ============================================================================
// Main Scanner Class
// ============================================================================

/**
 * Cloud Security Scanner - Main class for performing cloud security assessments
 * Provides comprehensive AWS and general cloud infrastructure security scanning
 * with compliance mapping to major frameworks.
 */
class CloudSecurityScanner {
  private findings: SecurityFinding[] = [];
  private startTime: Date = new Date();

  /**
   * Run a complete cloud security scan
   * @param config - Optional scan configuration
   * @returns Complete scan results with findings and scores
   */
  async scan(config: ScanConfig = {}): Promise<ScanResult> {
    this.startTime = new Date();
    this.findings = [];

    const targetId = config.targetId || "default-account";
    
    // Generate simulated but realistic test data
    const testData = this.generateTestData(config);

    // Run all security checks
    if (!config.services || config.services.includes("all") || config.services.includes("s3")) {
      this.findings.push(...analyzeS3Buckets(testData.s3Buckets));
    }
    if (!config.services || config.services.includes("all") || config.services.includes("iam")) {
      this.findings.push(...analyzeIAMPolicies(testData.iamPolicies));
    }
    if (!config.services || config.services.includes("all") || config.services.includes("security-group")) {
      this.findings.push(...analyzeSecurityGroups(testData.securityGroups));
    }
    if (!config.services || config.services.includes("all") || config.services.includes("vpc")) {
      this.findings.push(...analyzeVPCConfiguration(testData.vpcs));
    }
    if (!config.services || config.services.includes("all") || config.services.includes("lambda")) {
      this.findings.push(...analyzeLambdaFunctions(testData.lambdaFunctions));
    }
    if (!config.services || config.services.includes("all") || config.services.includes("api-gateway")) {
      this.findings.push(...analyzeAPIGateway(testData.apiGateways));
    }
    if (!config.services || config.services.includes("all") || config.services.includes("cloudtrail") ||
        config.services.includes("ebs") || config.services.includes("rds")) {
      this.findings.push(...analyzeCloudTrailAndGeneral(testData.cloudTrailConfig));
    }
    if (!config.services || config.services.includes("all") || config.services.includes("network-acl")) {
      this.findings.push(...analyzeNetworkACLs(testData.networkAcls));
    }
    if (!config.services || config.services.includes("all") || config.services.includes("load-balancer")) {
      this.findings.push(...analyzeLoadBalancers(testData.loadBalancers));
    }

    // Filter out INFO findings if requested
    let filteredFindings = this.findings;
    if (!config.includeInfo) {
      filteredFindings = this.findings.filter(f => f.severity !== "INFO");
    }

    // Sort by severity
    const severityOrder: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
    filteredFindings.sort((a, b) => 
      severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity)
    );

    // Calculate summary statistics
    const endTime = new Date();
    const summary = {
      criticalCount: filteredFindings.filter(f => f.severity === "CRITICAL").length,
      highCount: filteredFindings.filter(f => f.severity === "HIGH").length,
      mediumCount: filteredFindings.filter(f => f.severity === "MEDIUM").length,
      lowCount: filteredFindings.filter(f => f.severity === "LOW").length,
      infoCount: filteredFindings.filter(f => f.severity === "INFO").length,
      totalScore: calculateScore(filteredFindings),
      riskLevel: getRiskLevel(calculateScore(filteredFindings)),
    };

    // Calculate compliance status
    const complianceStatus = this.calculateComplianceStatus(filteredFindings);

    return {
      scanMetadata: {
        scanId: generateId(),
        startTime: this.startTime.toISOString(),
        endTime: endTime.toISOString(),
        duration: endTime.getTime() - this.startTime.getTime(),
        targetId,
        totalChecks: 50 + testData.s3Buckets.length * 4 + testData.securityGroups.length * 2,
        passedChecks: 50 + testData.s3Buckets.length * 4 + testData.securityGroups.length * 2 - filteredFindings.length,
        failedChecks: filteredFindings.length,
        warningChecks: filteredFindings.filter(f => f.severity === "MEDIUM").length,
      },
      findings: filteredFindings,
      summary,
      complianceStatus,
    };
  }

  /**
   * Generate realistic test data for demonstration
   * @param config - Scan configuration affecting test data generation
   * @returns Test data simulating typical AWS environment
   */
  private generateTestData(config: ScanConfig) {
    return {
      s3Buckets: [
        {
          name: "app-data-prod",
          publicAccess: false,
          encryptionEnabled: true,
          encryptionType: "aws:kms" as const,
          loggingEnabled: true,
          versioningEnabled: true,
          lifecyclePolicy: true,
        },
        {
          name: "public-assets-bucket",
          publicAccess: true,
          encryptionEnabled: false,
          encryptionType: "none" as const,
          loggingEnabled: false,
          versioningEnabled: false,
          lifecyclePolicy: false,
          bucketPolicyAllowsPublic: true,
          acl: "public-read",
        },
        {
          name: "backup-storage",
          publicAccess: false,
          encryptionEnabled: true,
          encryptionType: "AES256" as const,
          loggingEnabled: false,
          versioningEnabled: true,
          lifecyclePolicy: true,
        },
        {
          name: "logs-archive",
          publicAccess: false,
          encryptionEnabled: false,
          encryptionType: "none" as const,
          loggingEnabled: false,
          versioningEnabled: false,
          lifecyclePolicy: false,
        },
      ] as S3BucketConfig[],
      
      iamPolicies: [
        {
          policyName: "AdminFullAccess",
          attachedTo: ["user-dev-1", "user-dev-2"],
          policyDocument: {
            Version: "2012-10-17",
            Statement: [
              {
                Effect: "Allow",
                Action: "*",
                Resource: "*",
              },
            ],
          },
          isManagedPolicy: true,
        },
        {
          policyName: "S3ReadOnly",
          attachedTo: ["role-lambda-exec"],
          policyDocument: {
            Version: "2012-10-17",
            Statement: [
              {
                Effect: "Allow",
                Action: "s3:GetObject*",
                Resource: "arn:aws:s3:::app-data-prod/*",
              },
            ],
          },
          isManagedPolicy: false,
        },
        {
          policyName: "PowerUserCustom",
          attachedTo: ["user-qa-lead"],
          policyDocument: {
            Version: "2012-10-17",
            Statement: [
              {
                Effect: "Allow",
                Action: [
                  "ec2:*",
                  "s3:*",
                  "rds:*",
                  "lambda:*",
                  "iam:PassRole",
                  "iam:CreateAccessKey",
                ],
                Resource: "*",
              },
            ],
          },
          isManagedPolicy: true,
        },
      ] as IAMPolicyConfig[],

      securityGroups: [
        {
          groupId: "sg-001122334455aaabb",
          groupName: "web-server-sg",
          vpcId: "vpc-abc123def456",
          ingressRules: [
            { protocol: "tcp", fromPort: 80, toPort: 80, sourceCidr: "0.0.0.0/0", description: "HTTP" },
            { protocol: "tcp", fromPort: 443, toPort: 443, sourceCidr: "0.0.0.0/0", description: "HTTPS" },
            { protocol: "tcp", fromPort: 22, toPort: 22, sourceCidr: "0.0.0.0/0", description: "SSH" },
          ],
          egressRules: [
            { protocol: "-1", fromPort: 0, toPort: "65535", destinationCidr: "0.0.0.0/0" },
          ],
        },
        {
          groupId: "sg-bbccddeeff001122",
          groupName: "database-sg",
          vpcId: "vpc-abc123def456",
          ingressRules: [
            { protocol: "tcp", fromPort: 3306, toPort: 3306, sourceCidr: "10.0.0.0/16", description: "MySQL from VPC" },
            { protocol: "tcp", fromPort: 3306, toPort: 3306, sourceCidr: "0.0.0.0/0", description: "MySQL Public (DEBUG)" },
          ],
          egressRules: [],
        },
        {
          groupId: "sg-1234567890abcdef",
          groupName: "bastion-host-sg",
          vpcId: "vpc-abc123def456",
          ingressRules: [
            { protocol: "tcp", fromPort: 22, toPort: 22, sourceCidr: "203.0.113.0/24", description: "SSH from office" },
            { protocol: "tcp", fromPort: 3389, toPort: 3389, sourceCidr: "0.0.0.0/0", description: "RDP" },
          ],
          egressRules: [
            { protocol: "-1", fromPort: 0, toPort: "65535", destinationCidr: "0.0.0.0/0" },
          ],
        },
        {
          groupId: "sg-fedcba0987654321",
          groupName: "all-open-test-sg",
          vpcId: "vpc-abc123def456",
          ingressRules: [
            { protocol: "-1", fromPort: 0, toPort: 65535, sourceCidr: "0.0.0.0/0", description: "ALL TRAFFIC" },
          ],
          egressRules: [
            { protocol: "-1", fromPort: 0, toPort: "65535", destinationCidr: "0.0.0.0/0" },
          ],
        },
      ] as SecurityGroupConfig[],

      vpcs: [
        {
          vpcId: "vpc-abc123def456",
          cidrBlock: "10.0.0.0/16",
          flowLogsEnabled: false,
          subnets: [
            { subnetId: "subnet-aaa111", cidrBlock: "10.0.1.0/24", isPublic: true, mapPublicIpOnLaunch: true },
            { subnetId: "subnet-bbb222", cidrBlock: "10.0.2.0/24", isPublic: true, mapPublicIpOnLaunch: true },
            { subnetId: "subnet-ccc333", cidrBlock: "10.0.3.0/24", isPublic: false, mapPublicIpOnLaunch: false },
            { subnetId: "subnet-ddd444", cidrBlock: "10.0.4.0/24", isPublic: false, mapPublicIpOnLaunch: false },
          ],
        },
        {
          vpcId: "vpc-789xyz012abc",
          cidrBlock: "172.16.0.0/16",
          flowLogsEnabled: true,
          subnets: [
            { subnetId: "subnet-eee555", cidrBlock: "172.16.1.0/24", isPublic: false, mapPublicIpOnLaunch: false },
            { subnetId: "subnet-fff666", cidrBlock: "172.16.2.0/24", isPublic: false, mapPublicIpOnLaunch: false },
          ],
        },
      ] as VPCConfig[],

      lambdaFunctions: [
        {
          functionName: "api-handler-prod",
          runtime: "nodejs18.x",
          handler: "index.handler",
          roleArn: "arn:aws:iam::123456789012:role/api-handler-role",
          vpcConfig: {
            subnetIds: ["subnet-ccc333", "subnet-ddd444"],
            securityGroupIds: ["sg-001122334455aaabb"],
          },
          environmentVariables: {
            DATABASE_URL: "postgresql://db.example.com:5432/prod",
            API_KEY: "sk-live-abc123secretkey456",
            JWT_SECRET: "my-super-secret-jwt-key-2024",
          },
          hasSecretsInEnv: true,
          timeout: 30,
          memorySize: 512,
        },
        {
          functionName: "data-processor",
          runtime: "python3.11",
          handler: "processor.handler",
          roleArn: "arn:aws:iam::123456789012:role/data-processor-role",
          environmentVariables: {
            INPUT_BUCKET: "raw-data-input",
            OUTPUT_BUCKET: "processed-output",
          },
          hasSecretsInEnv: false,
          timeout: 900,
          memorySize: 1024,
        },
        {
          functionName: "webhook-receiver",
          runtime: "nodejs18.x",
          handler: "webhook.handler",
          roleArn: "arn:aws:iam::123456789012:role/webhook-role",
          environmentVariables: {
            WEBHOOK_SECRET: "whsec_abc123xyz789",
          },
          hasSecretsInEnv: true,
          timeout: 60,
          memorySize: 256,
        },
      ] as LambdaConfig[],

      apiGateways: [
        {
          apiId: "a1b2c3d4e5",
          name: "Production API",
          type: "REST",
          authType: "COGNITO_USER_POOLS",
          throttlingEnabled: true,
          burstLimit: 5000,
          rateLimit: 10000,
          stages: [
            { stageName: "prod", tlsVersion: "TLS 1.2" },
            { stageName: "dev", tlsVersion: "TLS 1.0" },
          ],
        },
        {
          apiId: "f6g7h8i9j0",
          name: "Public Health Check",
          type: "REST",
          authType: "NONE",
          throttlingEnabled: false,
          stages: [
            { stageName: "v1", tlsVersion: "TLS 1.2" },
          ],
        },
        {
          apiId: "k1l2m3n4o5",
          name: "Internal Services API",
          type: "HTTP",
          authType: "AWS_IAM",
          throttlingEnabled: true,
          burstLimit: 2000,
          rateLimit: 5000,
          stages: [
            { stageName: "$default", tlsVersion: "TLS 1.3" },
          ],
        },
      ] as APIGatewayConfig[],

      cloudTrailConfig: {
        trailEnabled: true,
        trailMultiRegion: false,
        trailLogFileValidation: false,
        trailKmsKeyId: null,
        trailGlobalServices: true,
        ebsDefaultEncrypted: false,
        rdsInstances: [
          { dbIdentifier: "production-db-primary", encrypted: false, publiclyAccessible: false, sslRequired: false },
          { dbIdentifier: "analytics-db", encrypted: true, publiclyAccessible: true, sslRequired: true },
          { dbIdentifier: "staging-db", encrypted: false, publiclyAccessible: false, sslRequired: true },
        ],
        rootAccountLastUsed: "2024-01-15T10:30:00Z",
        rootAccountMfaEnabled: false,
        mfaEnforcedForIamUsers: false,
        ebsSnapshots: [
          { snapshotId: "snap-111222333444", encrypted: true, public: false },
          { snapshotId: "snap-555666777888", encrypted: false, public: true },
          { snapshotId: "snap-999000111222", encrypted: false, public: false },
        ],
      },

      networkAcls: [
        {
          naclId: "acl-nacl001",
          vpcId: "vpc-abc123def456",
          entries: [
            { ruleNumber: 100, protocol: "tcp", ruleAction: "allow", cidrBlock: "0.0.0.0/0", portRange: { from: 80, toPort: 80 } },
            { ruleNumber: 110, protocol: "tcp", ruleAction: "allow", cidrBlock: "0.0.0.0/0", portRange: { from: 22, toPort: 22 } },
            { ruleNumber: 120, protocol: "tcp", ruleAction: "allow", cidrBlock: "0.0.0.0/0", portRange: { from: 3389, toPort: 3389 } },
            { ruleNumber: "*", protocol: "all", ruleAction: "deny", cidrBlock: "0.0.0.0/0" },
          ],
        },
      ],

      loadBalancers: [
        {
          arn: "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/prod-alb/abc123",
          name: "prod-alb",
          type: "application",
          scheme: "internet-facing",
          sslCertificates: [{ arn: "arn:aws:acm:us-east-1:123456789012:certificate/abc", expiresSoon: true }],
          dropInvalidHeaderFields: false,
          httpToHttpsRedirect: false,
          wafEnabled: false,
        },
        {
          arn: "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/internal-api/def456",
          name: "internal-api-alb",
          type: "application",
          scheme: "internal",
          sslCertificates: [{ arn: "arn:aws:acm:us-east-1:123456789012:certificate/def", expiresSoon: false }],
          dropInvalidHeaderFields: true,
          httpToHttpsRedirect: true,
          wafEnabled: false,
        },
        {
          arn: "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/net/public-nlb/ghi789",
          name: "public-nlb",
          type: "network",
          scheme: "internet-facing",
          sslCertificates: [],
          dropInvalidHeaderFields: false,
          httpToHttpsRedirect: false,
          wafEnabled: false,
        },
      ],
    };
  }

  /**
   * Calculate compliance status per framework
   * @param findings - Security findings from the scan
   * @returns Compliance status for each framework
   */
  private calculateComplianceStatus(findings: SecurityFinding[]): ScanResult["complianceStatus"] {
    const status: ScanResult["complianceStatus"] = {
      CIS: { score: 100, passedControls: 0, failedControls: 0, totalControls: COMPLIANCE_CONTROLS.CIS.length },
      NIST: { score: 100, passedControls: 0, failedControls: 0, totalControls: COMPLIANCE_CONTROLS.NIST.length },
      "PCI-DSS": { score: 100, passedControls: 0, failedControls: 0, totalControls: COMPLIANCE_CONTROLS["PCI-DSS"].length },
      ISO27001: { score: 100, passedControls: 0, failedControls: 0, totalControls: COMPLIANCE_CONTROLS.ISO27001.length },
      SOC2: { score: 100, passedControls: 0, failedControls: 0, totalControls: COMPLIANCE_CONTROLS.SOC2.length },
      HIPAA: { score: 100, passedControls: 0, failedControls: 0, totalControls: COMPLIANCE_CONTROLS.HIPAA.length },
      GDPR: { score: 100, passedControls: 0, failedControls: 0, totalControls: COMPLIANCE_CONTROLS.GDPR.length },
    };

    // Track failed controls per framework
    const failedControlMap: Record<string, Set<string>> = {};

    for (const finding of findings) {
      for (const mapping of finding.complianceMapping) {
        if (!failedControlMap[mapping.framework]) {
          failedControlMap[mapping.framework] = new Set();
        }
        failedControlMap[mapping.framework].add(mapping.control);
      }
    }

    // Update status based on failures
    for (const [framework, failedControls] of Object.entries(failedControlMap)) {
      if (framework in status) {
        status[framework as ComplianceFramework].failedControls = failedControls.size;
        status[framework as ComplianceFramework].passedControls = 
          status[framework as ComplianceFramework].totalControls - failedControls.size;
        
        // Calculate score (each failed control reduces score proportionally)
        const deduction = (failedControls.size / status[framework as ComplianceFramework].totalControls) * 100;
        status[framework as ComplianceFramework].score = Math.max(0, 100 - deduction);
      }
    }

    return status;
  }
}

// ============================================================================
// HTTP Server Setup
// ============================================================================

const scanner = new CloudSecurityScanner();

/**
 * Handle incoming HTTP requests
 * @param req - Incoming request object
 * @returns Response object
 */
async function handleRequest(req: Request): Promise<Response> {
  const url = new URL(req.url);
  
  try {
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

    // Health check endpoint
    if (url.pathname === "/health" && req.method === "GET") {
      return Response.json({
        success: true,
        data: {
          status: "healthy",
          service: "cloud-security-scanner",
          version: "1.0.0",
          timestamp: getTimestamp(),
        },
      }, { headers: corsHeaders });
    }

    // Main scan endpoint
    if (url.pathname === "/api/scan" && req.method === "POST") {
      const body = await req.json().catch(() => ({})) as ScanConfig;
      const results = await scanner.scan(body);
      return Response.json({ success: true, data: results }, { headers: corsHeaders });
    }

    // Quick scan endpoint (summary only)
    if (url.pathname === "/api/quick-scan" && req.method === "POST") {
      const body = await req.json().catch(() => ({})) as ScanConfig;
      const results = await scanner.scan(body);
      return Response.json({
        success: true,
        data: {
          summary: results.summary,
          complianceStatus: results.complianceStatus,
          findingCount: results.findings.length,
          criticalFindings: results.findings.filter(f => f.severity === "CRITICAL"),
        },
      }, { headers: corsHeaders });
    }

    // Get supported checks endpoint
    if (url.pathname === "/api/checks" && req.method === "GET") {
      return Response.json({
        success: true,
        data: {
          categories: [
            { id: "s3", name: "S3 Storage", checks: ["Public Access", "Encryption", "Logging", "Versioning"] },
            { id: "iam", name: "IAM Policies", checks: ["Least Privilege", "Overly Permissive", "Credential Exposure"] },
            { id: "security-group", name: "Security Groups", checks: ["Open Ports", "Unrestricted Ingress", "Dangerous Protocols"] },
            { id: "vpc", name: "VPC Configuration", checks: ["Flow Logs", "Public Subnets", "Network Isolation"] },
            { id: "lambda", name: "Lambda Functions", checks: ["Secrets in Env", "VPC Config", "Timeout Settings"] },
            { id: "api-gateway", name: "API Gateway", checks: ["Authentication", "Throttling", "TLS Version"] },
            { id: "cloudtrail", name: "CloudTrail", checks: ["Enabled", "Multi-region", "Log Validation", "KMS Encryption"] },
            { id: "ebs", name: "EBS Volumes", checks: ["Default Encryption", "Snapshot Security"] },
            { id: "rds", name: "RDS Instances", checks: ["Encryption", "Public Access", "SSL Required"] },
            { id: "network-acl", name: "Network ACLs", checks: ["Permissive Rules", "Port Restrictions"] },
            { id: "load-balancer", name: "Load Balancers", checks: ["WAF Association", "HTTPS Redirect", "Certificate Expiry"] },
          ],
          frameworks: Object.keys(COMPLIANCE_CONTROLS),
          severities: ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
        },
      }, { headers: corsHeaders });
    }

    // Get compliance frameworks details
    if (url.pathname === "/api/frameworks" && req.method === "GET") {
      const framework = url.searchParams.get("name") as ComplianceFramework | null;
      if (framework && COMPLIANCE_CONTROLS[framework]) {
        return Response.json({
          success: true,
          data: {
            framework,
            controls: COMPLIANCE_CONTROLS[framework],
          },
        }, { headers: corsHeaders });
      }
      return Response.json({
        success: true,
        data: COMPLIANCE_CONTROLS,
      }, { headers: corsHeaders });
    }

    // 404 for unknown routes
    return Response.json({
      success: false,
      error: "Endpoint not found",
      availableEndpoints: ["/health", "/api/scan", "/api/quick-scan", "/api/checks", "/api/frameworks"],
    }, { status: 404, headers: corsHeaders });

  } catch (error) {
    console.error("Error handling request:", error);
    return Response.json({
      success: false,
      error: "Internal server error",
      message: error instanceof Error ? error.message : "Unknown error",
    }, { status: 500, headers: { "Content-Type": "application/json" } });
  }
}

// Start the server
console.log(`🔒 Cloud Security Scanner starting on port ${SERVICE_PORT}`);
serve({
  port: SERVICE_PORT,
  fetch: handleRequest,
});

console.log(`✅ Cloud Security Scanner ready at http://localhost:${SERVICE_PORT}`);
console.log(`📋 Endpoints:`);
console.log(`   GET  /health         - Health check`);
console.log(`   POST /api/scan       - Full security scan`);
console.log(`   POST /api/quick-scan - Quick scan (summary only)`);
console.log(`   GET  /api/checks     - List available checks`);
console.log(`   GET  /api/frameworks  - View compliance frameworks`);
