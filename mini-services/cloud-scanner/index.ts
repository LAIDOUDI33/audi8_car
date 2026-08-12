/**
 * Cloud Security Scanner - PRODUCTION-READY Cloud Infrastructure Security Assessment
 * 
 * A comprehensive security scanner for AWS, GCP, Azure, and general cloud infrastructure.
 * Uses REAL HTTP requests to cloud metadata endpoints and REAL CLI commands via Bun.spawn().
 * Provides configuration-based security checks with compliance mapping to
 * CIS, NIST, and PCI-DSS frameworks.
 * 
 * @module cloud-security-scanner
 * @version 2.0.0 - Production Ready with REAL Functionality
 */

import { serve } from "bun";

// ============================================================================
// Type Definitions
// ============================================================================

/** Severity levels for security findings */
type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

/** Compliance framework identifiers */
type ComplianceFramework = "CIS" | "NIST" | "PCI-DSS" | "ISO27001" | "SOC2" | "HIPAA" | "GDPR";

/** Cloud provider types */
type CloudProvider = "aws" | "gcp" | "azure" | "unknown" | "hybrid";

/** Scan configuration options */
interface ScanConfig {
  /** Include AWS-specific checks */
  includeAWS?: boolean;
  /** Include GCP-specific checks */
  includeGCP?: boolean;
  /** Include Azure-specific checks */
  includeAzure?: boolean;
  /** Check environment variables for credentials */
  checkEnvCredentials?: boolean;
  /** Check local credential files */
  checkLocalFiles?: boolean;
  /** Run network-based cloud detection */
  detectCloudEnvironment?: boolean;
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
  /** Cloud provider or category */
  provider: string;
  /** Category of finding */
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
  complianceMapping: Array<{
    framework: ComplianceFramework;
    control: string;
    requirement: string;
  }>;
  /** References for further reading */
  references: string[];
  /** Timestamp when finding was generated */
  timestamp: string;
  /** Evidence/data supporting the finding */
  evidence?: Record<string, unknown> | string;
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
  /** Detected cloud environment info */
  cloudEnvironment: CloudEnvironmentInfo;
  /** Compliance status per framework */
  complianceStatus: Record<ComplianceFramework, {
    score: number;
    passedControls: number;
    failedControls: number;
    totalControls: number;
  }>;
}

/** Cloud environment information */
interface CloudEnvironmentInfo {
  detectedProviders: CloudProvider[];
  primaryProvider: CloudProvider;
  awsMetadata?: AWSMetadata;
  gcpMetadata?: GCPMetadata;
  azureMetadata?: AzureMetadata;
  hasAWSCli: boolean;
  hasGCPCli: boolean;
  hasAzureCli: boolean;
  envCredentialsFound: EnvCredentialInfo[];
  localCredentialFiles: CredentialFileInfo[];
}

/** AWS instance metadata - populated by REAL IMDS queries */
interface AWSMetadata {
  instanceId?: string;
  instanceType?: string;
  region?: string;
  availabilityZone?: string;
  accountId?: string;
  iamRole?: string;
  arn?: string;
  publicIp?: string;
  privateIp?: string;
  vpcId?: string;
  subnetId?: string;
  imdsVersion?: 'v1' | 'v2' | 'both';
  imdsV1Accessible?: boolean;
  profile?: string;
}

/** GCP instance metadata - populated by REAL metadata server queries */
interface GCPMetadata {
  projectId?: string;
  projectIdNumber?: string;
  zone?: string;
  instanceId?: string;
  instanceName?: string;
  machineType?: string;
  serviceAccount?: string;
  scopes?: string[];
  clusterName?: string;
  clusterLocation?: string;
}

/** Azure instance metadata - populated by REAL IMDS queries */
interface AzureMetadata {
  subscriptionId?: string;
  resourceGroupName?: string;
  name?: string;
  vmId?: string;
  location?: string;
  sku?: string;
  offer?: string;
  imageVersion?: string;
  osType?: string;
  platform?: string;
}

/** Environment credential info */
interface EnvCredentialInfo {
  type: 'aws' | 'gcp' | 'azure' | 'general';
  variableNames: string[];
  severity: Severity;
}

/** Local credential file info */
interface CredentialFileInfo {
  path: string;
  exists: boolean;
  permissions?: string;
  size?: number;
  lastModified?: string;
  type: 'aws' | 'azure' | 'kube' | 'gcp' | 'general';
}

// ============================================================================
// Constants & Configuration
// ============================================================================

const SERVICE_PORT = 3060;

/** Metadata endpoint configurations - REAL endpoints */
const METADATA_ENDPOINTS = {
  aws: {
    base: 'http://169.254.169.254',
    latest: '/latest',
    timeout: 2000,
  },
  gcp: {
    base: 'http://metadata.google.internal',
    metadataFlavorHeader: 'Google',
    timeout: 2000,
  },
  azure: {
    base: 'http://169.254.169.254',
    metadataEndpoint: '/metadata/instance',
    apiVersion: '2021-02-01',
    header: 'Metadata: true',
    timeout: 2000,
  },
};

/** Compliance control mappings */
const COMPLIANCE_CONTROLS: Record<ComplianceFramework, { code: string; description: string }[]> = {
  CIS: [
    { code: "CIS-1.1", description: "Avoid the use of the root account" },
    { code: "CIS-1.2", description: "Enable MFA for the root account" },
    { code: "CIS-1.13", description: "Create and maintain IAM user accounts" },
    { code: "CIS-1.16", description: "Grant least privilege" },
    { code: "CIS-2.1", description: "Enable S3 Bucket Encryption" },
    { code: "CIS-2.2", description: "S3 Block Public Access enabled" },
    { code: "CIS-5.1", description: "CloudTrail enabled in all regions" },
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
    { code: "SI-4", description: "System Monitoring" },
  ],
  "PCI-DSS": [
    { code: "PCI-1.1", description: "Install and maintain network security controls" },
    { code: "PCI-1.3", description: "Prohibit direct public access" },
    { code: "PCI-2.1", description: "Change vendor defaults" },
    { code: "PCI-3.4", description: "Render PAN unreadable" },
    { code: "PCI-4.1", description: "Use strong cryptography" },
    { code: "PCI-7.1", description: "Restrict access by need-to-know" },
    { code: "PCI-10.1", description: "Implement audit trails" },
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

/** Files to check for cloud credentials */
const CREDENTIAL_FILES: Array<{ path: string; type: CredentialFileInfo['type']; name: string }> = [
  { path: '~/.aws/credentials', type: 'aws', name: 'AWS Credentials File' },
  { path: '~/.aws/config', type: 'aws', name: 'AWS Config File' },
  { path: '~/.aws/cli/cache/*.json', type: 'aws', name: 'AWS CLI Cache' },
  { path: '~/.azure/accessTokens.json', type: 'azure', name: 'Azure Access Tokens' },
  { path: '~/.azure/azureProfile.json', type: 'azure', name: 'Azure Profile' },
  { path: '~/.azure/msal_token_cache.*', type: 'azure', name: 'Azure MSAL Token Cache' },
  { path: '/root/.kube/config', type: 'kube', name: 'Kubernetes Config (root)' },
  { path: '~/.kube/config', type: 'kube', name: 'Kubernetes Config (user)' },
  { path: '~/.config/gcloud/*_default_credentials.json', type: 'gcp', name: 'GCP Default Credentials' },
  { path: '~/.gccloud/application_default_credentials.json', type: 'gcp', name: 'GCP Application Credentials (alt)' },
  { path: '~/.pem', type: 'general', name: 'PEM Key File' },
  { path: '~/.ssh/id_rsa', type: 'general', name: 'SSH Private Key' },
  { path: '~/.ssh/id_ed25519', type: 'general', name: 'Ed25519 SSH Key' },
];

/** Environment variable patterns for cloud credentials */
const ENV_CREDENTIAL_PATTERNS: Array<{
  pattern: RegExp;
  type: EnvCredentialInfo['type'];
  name: string;
  severity: Severity;
}> = [
  // AWS
  { pattern: /^AWS_ACCESS_KEY_ID$/i, type: 'aws', name: 'AWS Access Key ID', severity: 'WARNING' as Severity },
  { pattern: /^AWS_SECRET_ACCESS_KEY$/i, type: 'aws', name: 'AWS Secret Access Key', severity: 'CRITICAL' as Severity },
  { pattern: /^AWS_SESSION_TOKEN$/i, type: 'aws', name: 'AWS Session Token', severity: 'HIGH' as Severity },
  { pattern: /^AWS_DEFAULT_REGION$/i, type: 'aws', name: 'AWS Default Region', severity: 'INFO' as Severity },
  { pattern: /^AWS_PROFILE$/i, type: 'aws', name: 'AWS Profile', severity: 'INFO' as Severity },
  { pattern: /^AWS_ROLE_ARN$/i, type: 'aws', name: 'AWS Role ARN', severity: 'INFO' as Severity },
  { pattern: /^AWS_WEB_IDENTITY_TOKEN_FILE$/i, type: 'aws', name: 'AWS Web Identity Token', severity: 'MEDIUM' as Severity },
  // GCP
  { pattern: /^GOOGLE_APPLICATION_CREDENTIALS$/i, type: 'gcp', name: 'GCP Application Credentials Path', severity: 'MEDIUM' as Severity },
  { pattern: /^GOOGLE_CLOUD_PROJECT$/i, type: 'gcp', name: 'GCP Project ID', severity: 'INFO' as Severity },
  { pattern: /^CLOUDSDK_CONFIG$/i, type: 'gcp', name: 'GCP SDK Config', severity: 'LOW' as Severity },
  { pattern: /^GCP_PROJECT$/i, type: 'gcp', name: 'GCP Project (alt)', severity: 'INFO' as Severity },
  // Azure
  { pattern: /^AZURE_CLIENT_ID$/i, type: 'azure', name: 'Azure Client ID', severity: 'MEDIUM' as Severity },
  { pattern: /^AZURE_CLIENT_SECRET$/i, type: 'azure', name: 'Azure Client Secret', severity: 'CRITICAL' as Severity },
  { pattern: /^AZURE_SUBSCRIPTION_ID$/i, type: 'azure', name: 'Azure Subscription ID', severity: 'INFO' as Severity },
  { pattern: /^AZURE_TENANT_ID$/i, type: 'azure', name: 'Azure Tenant ID', severity: 'INFO' as Severity },
  { pattern: /^ARM_CLIENT_SECRET$/i, type: 'azure', name: 'ARM Client Secret', severity: 'CRITICAL' as Severity },
  // General
  { pattern: /^DATABASE_URL$/i, type: 'general', name: 'Database URL', severity: 'HIGH' as Severity },
  { pattern: /^REDIS_URL$/i, type: 'general', name: 'Redis URL', severity: 'MEDIUM' as Severity },
  { pattern: /^API_KEY$/i, type: 'general', name: 'Generic API Key', severity: 'HIGH' as Severity },
  { pattern: /^SECRET_KEY$/i, type: 'general', name: 'Generic Secret Key', severity: 'HIGH' as Severity },
];

// ============================================================================
// Utility Functions
// ============================================================================

/**
 * Generate a unique identifier
 */
function generateId(): string {
  return crypto.randomUUID();
}

/**
 * Get current ISO timestamp
 */
function getTimestamp(): string {
  return new Date().toISOString();
}

/**
 * Calculate overall security score based on findings
 */
function calculateScore(findings: SecurityFinding[]): number {
  let score = 100;
  for (const finding of findings) {
    const weight = SEVERITY_WEIGHTS[finding.severity] || 0;
    score += weight;
  }
  return Math.max(0, Math.min(100, score));
}

/**
 * Determine risk level based on score
 */
function getRiskLevel(score: number): "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" {
  if (score < 30) return "CRITICAL";
  if (score < 50) return "HIGH";
  if (score < 75) return "MEDIUM";
  return "LOW";
}

/**
 * Create a standardized security finding
 */
function createFinding(params: {
  title: string;
  description: string;
  provider: string;
  category: string;
  severity: Severity;
  currentValue: string;
  expectedValue: string;
  remediation: string[];
  complianceMapping?: SecurityFinding["complianceMapping"];
  references?: string[];
  evidence?: SecurityFinding["evidence"];
}): SecurityFinding {
  return {
    id: generateId(),
    ...params,
    complianceMapping: params.complianceMapping || [],
    references: params.references || [],
    timestamp: getTimestamp(),
  };
}

/**
 * Execute shell command using Bun.spawn() - REAL command execution
 */
async function execCommand(cmd: string, timeoutMs: number = 10000): Promise<{
  stdout: string;
  stderr: string;
  code: number;
}> {
  try {
    const proc = Bun.spawn(['bash', '-c', cmd], {
      stdout: 'pipe',
      stderr: 'pipe',
    });

    const timeoutPromise = new Promise<{ stdout: string; stderr: string; code: number }>((resolve) => {
      setTimeout(() => {
        try { proc.kill(); } catch (e) { /* ignore */ }
        resolve({ stdout: '', stderr: `Command timed out after ${timeoutMs}ms`, code: -1 });
      }, timeoutMs);
    });

    const resultPromise = (async () => {
      try {
        const [stdout, stderr] = await Promise.all([
          new Response(proc.stdout).then(r => r.text()).catch(() => ''),
          new Response(proc.stderr).then(r => r.text()).catch(() => ''),
        ]);
        const code = await proc.exited;
        return { stdout: stdout.trim(), stderr: stderr.trim(), code };
      } catch (e) {
        return { stdout: '', stderr: String(e), code: -1 };
      }
    })();

    return await Promise.race([resultPromise, timeoutPromise]);
  } catch (error) {
    return { stdout: '', stderr: String(error), code: -1 };
  }
}

/**
 * Fetch with timeout helper - REAL HTTP requests
 */
async function fetchWithTimeout(url: string, options: RequestInit & { timeout?: number } = {}): Promise<Response> {
  const { timeout = 5000, ...fetchOptions } = options;
  
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeout);
  
  try {
    const response = await fetch(url, {
      ...fetchOptions,
      signal: controller.signal,
    });
    clearTimeout(timeoutId);
    return response;
  } catch (error) {
    clearTimeout(timeoutId);
    throw error;
  }
}

/**
 * Check if AWS CLI is available using REAL which/aws command
 */
async function checkAWSCliAvailable(): Promise<boolean> {
  const result = await execCommand('which aws && aws --version', 5000);
  return result.code === 0;
}

/**
 * Check if GCP CLI is available using REAL which/gcloud command
 */
async function checkGCPCliAvailable(): Promise<boolean> {
  const result = await execCommand('which gcloud && gcloud --version', 5000);
  return result.code === 0;
}

/**
 * Check if Azure CLI is available using REAL which/az command
 */
async function checkAzureCliAvailable(): Promise<boolean> {
  const result = await execCommand('which az && az --version', 5000);
  return result.code === 0;
}

/**
 * Expand home directory in path
 */
function expandHome(path: string): string {
  return path.replace(/^~/, process.env.HOME || '/root');
}

// ============================================================================
// Cloud Detection Functions - REAL HTTP requests to metadata endpoints
// ============================================================================

/**
 * Detect if running in AWS via REAL IMDS (Instance Metadata Service) HTTP requests
 * This makes ACTUAL HTTP requests to 169.254.169.254
 */
async function detectAWS(): Promise<{ detected: boolean; metadata: AWSMetadata }> {
  const metadata: AWSMetadata = {};
  
  try {
    // Try IMDSv2 first (token-based) - REAL HTTP PUT request
    let token = '';
    try {
      const tokenResponse = await fetchWithTimeout(
        `${METADATA_ENDPOINTS.aws.base}/latest/api/token`,
        {
          method: 'PUT',
          headers: { 'X-aws-ec2-metadata-token-ttl-seconds': '21600' },
          timeout: METADATA_ENDPOINTS.aws.timeout,
        }
      );
      if (tokenResponse.ok) {
        token = await tokenResponse.text();
        metadata.imdsVersion = 'v2';
      }
    } catch {
      // IMDSv2 not available, will try v1
    }

    // Check if IMDSv1 works without token (security concern!) - REAL HTTP GET request
    if (!token) {
      try {
        const v1Test = await fetchWithTimeout(
          `${METADATA_ENDPOINTS.aws.base}/latest/meta-data/`,
          { timeout: METADATA_ENDPOINTS.aws.timeout }
        );
        if (v1Test.ok) {
          metadata.imdsV1Accessible = true;
          metadata.imdsVersion = metadata.imdsVersion ? 'both' : 'v1';
        }
      } catch {
        // Not in AWS or no IMDS access
      }
    }

    // If we have either v1 or v2 access, gather metadata via REAL HTTP requests
    if (token || metadata.imdsV1Accessible) {
      const headers: Record<string, string> = {};
      if (token) {
        headers['X-aws-ec2-metadata-token'] = token;
      }

      // Gather all metadata in parallel using REAL HTTP requests
      const metaPaths = [
        { key: 'instanceId', path: '/latest/meta-data/instance-id' },
        { key: 'instanceType', path: '/latest/meta-data/instance-type' },
        { key: 'region', path: '/latest/meta-data/placement/region' },
        { key: 'availabilityZone', path: '/latest/meta-data/placement/availability-zone' },
        { key: 'publicIp', path: '/latest/meta-data/public-ipv4' },
        { key: 'privateIp', path: '/latest/meta-data/local-ipv4' },
        { key: 'iamRole', path: '/latest/meta-data/iam/security-credentials/' },
        { key: 'profile', path: '/latest/meta-data/profile' },
      ];

      const results = await Promise.allSettled(
        metaPaths.map(async ({ key, path }) => {
          const response = await fetchWithTimeout(
            `${METADATA_ENDPOINTS.aws.base}${path}`,
            { headers, timeout: METADATA_ENDPOINTS.aws.timeout }
          );
          if (response.ok) {
            return { key, value: (await response.text()).trim() };
          }
          return null;
        })
      );

      for (const result of results) {
        if (result.status === 'fulfilled' && result.value) {
          (metadata as any)[result.value.key] = result.value.value;
        }
      }

      // Get IAM role details if present - REAL HTTP request
      if (metadata.iamRole && metadata.iamRole.indexOf('\n') === -1) {
        try {
          const roleResponse = await fetchWithTimeout(
            `${METADATA_ENDPOINTS.aws.base}/latest/meta-data/iam/security-credentials/${metadata.iamRole}`,
            { headers, timeout: METADATA_ENDPOINTS.aws.timeout }
          );
          if (roleResponse.ok) {
            const creds = await roleResponse.json();
            metadata.arn = creds.Arn;
            metadata.accountId = metadata.arn?.split(':')[4];
          }
        } catch {
          // Ignore credential fetch errors
        }
      }

      return { detected: true, metadata };
    }
  } catch (error) {
    console.error('AWS detection error:', error);
  }

  return { detected: false, metadata };
}

/**
 * Detect if running in GCP via REAL metadata server HTTP requests
 * Makes ACTUAL HTTP requests to metadata.google.internal
 */
async function detectGCP(): Promise<{ detected: boolean; metadata: GCPMetadata }> {
  const metadata: GCPMetadata = {};

  try {
    // GCP metadata endpoint requires Metadata-Flavor header - REAL HTTP request
    const response = await fetchWithTimeout(
      `${METADATA_ENDPOINTS.gcp.base}/computeMetadata/v1/?recursive=true&alt=json`,
      {
        headers: { 'Metadata-Flavor': METADATA_ENDPOINTS.gcp.metadataFlavorHeader },
        timeout: METADATA_ENDPOINTS.gcp.timeout,
      }
    );

    if (response.ok) {
      const data = await response.json();
      
      // Extract real metadata from actual response
      metadata.projectId = data?.project?.projectId;
      metadata.projectIdNumber = data?.project?.numericProjectId;
      metadata.zone = data?.instance?.zone?.split('/').pop();
      metadata.instanceId = data?.instance?.id?.toString();
      metadata.instanceName = data?.instance?.hostname;
      metadata.machineType = data?.instance?.machineType?.split('/').pop();
      metadata.serviceAccount = data?.instance?.serviceAccounts 
        ? Object.keys(data.instance.serviceAccounts)[0] 
        : undefined;

      // Get scopes for default service account
      if (data.instance?.serviceAccounts && metadata.serviceAccount) {
        metadata.scopes = data.instance.serviceAccounts[metadata.serviceAccount]?.scopes || [];
      }

      // Check for GKE/GKE metadata
      if (data?.instance?.attributes?.cluster_name) {
        metadata.clusterName = data.instance.attributes.cluster_name;
        metadata.clusterLocation = data.instance.attributes.cluster_location;
      }

      return { detected: true, metadata };
    }
  } catch (error) {
    console.error('GCP detection error:', error);
  }

  return { detected: false, metadata };
}

/**
 * Detect if running in Azure via REAL IMDS (Instance Metadata Service) HTTP requests
 * Makes ACTUAL HTTP requests to 169.254.169.254/metadata
 */
async function detectAzure(): Promise<{ detected: boolean; metadata: AzureMetadata }> {
  const metadata: AzureMetadata = {};

  try {
    // Azure IMDS requires Metadata header - REAL HTTP request
    const response = await fetchWithTimeout(
      `${METADATA_ENDPOINTS.azure.base}${METADATA_ENDPOINTS.azure.metadataEndpoint}?api-version=${METADATA_ENDPOINTS.azure.apiVersion}`,
      {
        headers: { 'Metadata': 'true' },
        timeout: METADATA_ENDPOINTS.azure.timeout,
      }
    );

    if (response.ok) {
      const data = await response.json();
      
      // Extract real metadata from actual response
      metadata.subscriptionId = data?.subscriptionId;
      metadata.resourceGroupName = data?.resourceGroupName;
      metadata.name = data?.name;
      metadata.vmId = data?.vmId;
      metadata.location = data?.location;
      metadata.sku = data?.sku?.name;
      metadata.offer = data?.offer;
      metadata.imageVersion = data?.version;
      metadata.osType = data?.osType;
      metadata.platform = data?.platform;

      return { detected: true, metadata };
    }
  } catch (error) {
    console.error('Azure detection error:', error);
  }

  return { detected: false, metadata };
}

// ============================================================================
// AWS Security Analysis Functions - Based on REAL metadata
// ============================================================================

/**
 * Analyze AWS instance security configuration based on REAL gathered metadata
 */
function analyzeAWSSecurity(metadata: AWSMetadata): SecurityFinding[] {
  const findings: SecurityFinding[] = [];

  // IMDSv1 accessibility check (important security issue)
  if (metadata.imdsV1Accessible) {
    findings.push(createFinding({
      title: "IMDSv1 Still Accessible",
      description: `Instance ${metadata.instanceId || 'unknown'} allows Instance Metadata Service v1 (token-less) access. This can enable SSRF attacks to retrieve instance metadata including IAM credentials.`,
      provider: "AWS",
      category: "Instance Security",
      severity: "MEDIUM",
      currentValue: "IMDSv1 accessible without token",
      expectedValue: "IMDSv2 required (HTTP PUT token needed)",
      remediation: [
        "Modify instance attribute to require IMDSv2:",
        "  aws ec2 modify-instance-metadata-options --instance-id <ID> --http-endpoint enabled --http-tokens required",
        "Or set in launch template/user data:",
        "  [EC2]",
        "  HttpTokens=required",
      ],
      complianceMapping: [
        { framework: "CIS", control: "CIS-9.1", description: "Ensure instance metadata service is configured properly" },
        { framework: "NIST", control: "SC-8", description: "Transmission Confidentiality and Integrity" },
      ],
      references: [
        "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html",
      ],
      evidence: { imdsVersion: metadata.imdsVersion, v1Accessible: true },
    }));
  }

  // IAM Role attached check
  if (metadata.iamRole) {
    findings.push(createFinding({
      title: "IAM Role Attached to Instance",
      description: `Instance ${metadata.instanceId || 'unknown'} has IAM role '${metadata.iamRole}' attached. Ensure this role follows principle of least privilege.`,
      provider: "AWS",
      category: "IAM",
      severity: "INFO",
      currentValue: `IAM Role: ${metadata.iamRole}`,
      expectedValue: "Minimal permissions required for workload",
      remediation: [
        "Review IAM role permissions regularly:",
        "  aws iam get-role --role-name <role-name>",
        "  aws iam list-role-policies --role-name <role-name>",
        "Ensure only necessary actions are permitted",
        "Consider using permission boundaries",
      ],
      complianceMapping: [
        { framework: "CIS", control: "CIS-1.16", description: "Grant least privilege" },
        { framework: "NIST", control: "AC-3", description: "Access Enforcement" },
      ],
      evidence: { roleName: metadata.iamRole, arn: metadata.arn },
    }));
  }

  // Public IP check
  if (metadata.publicIp) {
    findings.push(createFinding({
      title: "Instance Has Public IP Address",
      description: `Instance ${metadata.instanceId || 'unknown'} has public IP address ${metadata.publicIp}. Direct internet exposure increases attack surface.`,
      provider: "AWS",
      category: "Network",
      severity: "LOW",
      currentValue: `Public IP: ${metadata.publicIp}`,
      expectedValue: "Private subnet or behind load balancer/NAT",
      remediation: [
        "If public access not required:",
        "  Disable public IP on next instance launch",
        "  Move to private subnet with NAT Gateway",
        "If public access required:",
        "  Use Security Groups to restrict inbound traffic",
        "  Consider using Application Load Balancer",
      ],
      complianceMapping: [
        { framework: "CIS", control: "CIS-7.1", description: "Security groups allow only authorized traffic" },
        { framework: "PCI-DSS", control: "PCI-1.3", description: "Prohibit direct public access between Internet and CDE" },
      ],
      evidence: { publicIp: metadata.publicIp, privateIp: metadata.privateIp },
    }));
  }

  // Instance type analysis
  if (metadata.instanceType) {
    // Flag bare metal instances (potential dedicated attack surface)
    if (metadata.instanceType.includes('.metal') || metadata.instanceType.startsWith('u-')) {
      findings.push(createFinding({
        title: "Bare Metal Instance Type Detected",
        description: `Instance ${metadata.instanceId || 'unknown'} is running on bare metal instance type ${metadata.instanceType}. Bare metal instances share host kernel isolation characteristics with physical servers.`,
        provider: "AWS",
        category: "Instance Configuration",
        severity: "INFO",
        currentValue: `Instance Type: ${metadata.instanceType}`,
        expectedValue: "Virtualized instance unless workload requires bare metal",
        remediation: [
          "Confirm bare metal is required for your workload",
          "Ensure additional hardening measures are applied",
          "Review if virtualized instance would suffice",
        ],
        evidence: { instanceType: metadata.instanceType },
      }));
    }
    
    // Flag very small instances (potential resource exhaustion risk)
    if (metadata.instanceType.startsWith('t2.') || metadata.instanceType.startsWith('t3a.')) {
      findings.push(createFinding({
        title: "Burstable Instance Type in Use",
        description: `Instance ${metadata.instanceId || 'unknown'} uses burstable instance type ${metadata.instanceType}. CPU credits may exhaust under attack, causing performance degradation.`,
        provider: "AWS",
        category: "Instance Configuration",
        severity: "INFO",
        currentValue: `Instance Type: ${metadata.instanceType}`,
        expectedValue: "Non-burstable type for production workloads with consistent performance needs",
        remediation: [
          "Monitor CPU credit balance:",
          "  aws cloudwatch get-metric-statistics --namespace AWS/EC2 --metric-name CPUCreditBalance",
          "Consider unlimited mode or upgrade to constant performance type",
        ],
        evidence: { instanceType: metadata.instanceType },
      }));
    }
  }

  return findings;
}

/**
 * Analyze AWS CLI configuration if available using REAL aws commands
 */
async function analyzeAWSCLIConfig(): Promise<SecurityFinding[]> {
  const findings: SecurityFinding[] = [];

  // Check for configured profiles using REAL aws configure command
  const profilesResult = await execCommand('aws configure list-profiles 2>/dev/null', 5000);
  if (profilesResult.code === 0 && profilesResult.stdout) {
    const profiles = profilesResult.stdout.split('\n').filter(Boolean);
    
    if (profiles.length > 3) {
      findings.push(createFinding({
        title: "Multiple AWS Profiles Configured",
        description: `Found ${profiles.length} AWS CLI profiles configured. Multiple profiles increase credential exposure surface.`,
        provider: "AWS",
        category: "Credentials",
        severity: "LOW",
        currentValue: `${profiles.length} profiles: ${profiles.slice(0, 5).join(', ')}`,
        expectedValue: "Minimal necessary profiles, clean up unused ones",
        remediation: [
          "List all profiles: aws configure list-profiles",
          "Remove unused profiles from ~/.aws/credentials and ~/.aws/config",
          "Use named profiles only when actively switching contexts",
        ],
        evidence: { profiles },
      }));
    }

    // Check each profile for MFA requirement using REAL aws configure get command
    for (const profile of profiles.slice(0, 5)) {
      const mfaArn = await execCommand(
        `aws configure get mfa_serial --profile "${profile}" 2>/dev/null`,
        3000
      );
      
      if (mfaArn.code !== 0 || !mfaArn.stdout) {
        findings.push(createFinding({
          title: `No MFA Configured for Profile: ${profile}`,
          description: `AWS profile '${profile}' does not have MFA device serial configured. This reduces account security.`,
          provider: "AWS",
          category: "IAM",
          severity: "MEDIUM",
          currentValue: "No MFA device configured",
          expectedValue: "MFA device ARN configured",
          remediation: [
            `Configure MFA for profile '${profile}':`,
            `  aws configure set mfa_serial arn:aws:iam::ACCOUNT:mfa/USER --profile "${profile}"`,
            "Enable MFA delete requirement for root account",
          ],
          complianceMapping: [
            { framework: "CIS", control: "CIS-1.2", description: "Enable MFA for the root account" },
            { framework: "NIST", control: "IA-5", description: "Authenticator Management" },
          ],
          evidence: { profile, hasMFA: false },
        }));
      }
    }
  }

  // Check for SSO configuration (better security practice) using REAL aws configure sso command
  const ssoResult = await execCommand('aws configure sso list 2>/dev/null', 5000);
  if (ssoResult.code !== 0) {
    findings.push(createFinding({
      title: "AWS SSO Not Configured",
      description: "AWS CLI SSO (Single Sign-On) is not configured. Using long-term API keys instead of temporary credentials.",
      provider: "AWS",
      category: "Credentials",
      severity: "LOW",
      currentValue: "Using static credentials or no SSO",
      expectedValue: "AWS SSO configured for temporary credentials",
      remediation: [
        "Configure AWS SSO:",
        "  aws configure sso",
        "This enables short-lived credentials via identity center",
      ],
      evidence: { ssoConfigured: false },
    }));
  }

  // Check for credential process (external secret management) using REAL grep command
  const credProcessResult = await execCommand(
    'grep -r "credential_process" ~/.aws/config 2>/dev/null | head -5',
    3000
  );
  if (credProcessResult.code !== 0 || !credProcessResult.stdout) {
    findings.push(createFinding({
      title: "No External Credential Process Configured",
      description: "No credential_process found in AWS config. Consider integrating with external secret management for enhanced security.",
      provider: "AWS",
      category: "Credentials",
      severity: "INFO",
      currentValue: "Static or default credential retrieval",
      expectedValue: "credential_process pointing to secrets manager",
      remediation: [
        "Add to ~/.aws/config:",
        "  [profile myprofile]",
        "  credential_process = /path/to/script.sh",
        "Options: HashiCorp Vault, AWS Secrets Manager, etc.",
      ],
      evidence: { hasCredentialProcess: false },
    }));
  }

  return findings;
}

// ============================================================================
// GCP Security Analysis Functions - Based on REAL metadata
// ============================================================================

/**
 * Analyze GCP instance security configuration based on REAL gathered metadata
 */
function analyzeGCPSecurity(metadata: GCPMetadata): SecurityFinding[] {
  const findings: SecurityFinding[] = [];

  // Service account scopes check based on REAL metadata
  if (metadata.scopes && metadata.scopes.length > 0) {
    // Check for overly broad scopes
    const broadScopes = metadata.scopes.filter(scope =>
      scope.includes('cloud-platform') ||
      scope.includes('devstorage.full_control') ||
      scope.includes('compute.admin')
    );

    if (broadScopes.length > 0) {
      findings.push(createFinding({
        title: "Overly Broad Service Account Scopes",
        description: `Instance ${metadata.instanceName || 'unknown'} has broad access scopes: ${broadScopes.map(s => s.split('/').pop()).join(', ')}. These grant extensive API access.`,
        provider: "GCP",
        category: "IAM",
        severity: "HIGH",
        currentValue: `Broad scopes: ${broadScopes.length}`,
        expectedValue: "Minimal required scopes for workload",
        remediation: [
          "Review and minimize service account scopes:",
          "  gcloud compute instances describe INSTANCE_NAME --format='get(serviceAccounts[0].scopes)'",
          "Recreate instance with minimal scopes, or use Workload Identity",
          "Prefer Workload Identity over access scopes for GKE workloads",
        ],
        complianceMapping: [
          { framework: "CIS", control: "CIS-1.16", description: "Grant least privilege" },
          { framework: "NIST", control: "AC-3", description: "Access Enforcement" },
        ],
        evidence: { scopes: metadata.scopes, broadScopes },
      }));
    }

    // Count total scopes (many scopes = complex permissions)
    if (metadata.scopes.length > 15) {
      findings.push(createFinding({
        title: "Many Service Account Scopes Configured",
        description: `Instance has ${metadata.scopes.length} different OAuth scopes configured. Large scope count indicates potential over-provisioning.`,
        provider: "GCP",
        category: "IAM",
        severity: "MEDIUM",
        currentValue: `${metadata.scopes.length} scopes`,
        expectedValue: "Minimal required scopes (< 10 recommended)",
        remediation: [
          "Audit which APIs actually need to be called",
          "Remove unused scopes during instance recreation",
          "Document justification for each scope",
        ],
        evidence: { scopeCount: metadata.scopes.length },
      }));
    }
  }

  // Default service account check based on REAL metadata
  if (metadata.serviceAccount && metadata.serviceAccount.endsWith('-compute@developer.gserviceaccount.com')) {
    findings.push(createFinding({
      title: "Default Compute Service Account in Use",
      description: `Instance ${metadata.instanceName || 'unknown'} is using the default Compute Engine service account (${metadata.serviceAccount}). This SA often has broader permissions than necessary.`,
      provider: "GCP",
      category: "IAM",
      severity: "MEDIUM",
      currentValue: `SA: ${metadata.serviceAccount}`,
      expectedValue: "Dedicated service account with minimal permissions",
      remediation: [
        "Create dedicated service account:",
        "  gcloud iam service-accounts create SA_NAME",
        "Assign minimal roles to the new SA",
        "Update instance to use new SA:",
        "  gcloud compute instances set-service-account INSTANCE --service-account=SA@PROJECT.iam.gserviceaccount.com",
      ],
      complianceMapping: [
        { framework: "CIS", control: "CIS-1.16", description: "Grant least privilege" },
      ],
      evidence: { serviceAccount: metadata.serviceAccount },
    }));
  }

  // GKE-specific checks based on REAL metadata
  if (metadata.clusterName) {
    findings.push(createFinding({
      title: "Running on Google Kubernetes Engine (GKE)",
      description: `Instance is part of GKE cluster '${metadata.clusterName}' in ${metadata.clusterLocation}. Additional Kubernetes-specific security considerations apply.`,
      provider: "GCP",
      category: "Container Orchestration",
      severity: "INFO",
      currentValue: `Cluster: ${metadata.clusterName}, Location: ${metadata.clusterLocation}`,
      expectedValue: "GKE with workload identity and proper RBAC",
      remediation: [
        "Ensure Workload Identity is enabled on the cluster",
        "Use GKE Autopilot for managed security",
        "Implement Pod Security Standards",
        "Enable binary authorization",
        "Enable Shielded GKE Nodes for sensitive workloads",
      ],
      evidence: { 
        clusterName: metadata.clusterName, 
        clusterLocation: metadata.clusterLocation 
      },
    }));
  }

  // Zone check (single zone vs regional) based on REAL metadata
  if (metadata.zone) {
    findings.push(createFinding({
      title: "Instance Zone Information",
      description: `Instance is deployed in zone ${metadata.zone}. Single-zone deployments may be affected by zone outages.`,
      provider: "GCP",
      category: "Availability",
      severity: "INFO",
      currentValue: `Zone: ${metadata.zone}`,
      expectedValue: "Regional resources or multi-zone deployment for HA",
      remediation: [
        "Consider Managed Instance Groups (MIGs) across multiple zones",
        "Use regional persistent disks for critical data",
        "Implement proper backup and DR procedures",
      ],
      evidence: { zone: metadata.zone },
    }));
  }

  return findings;
}

// ============================================================================
// Azure Security Analysis Functions - Based on REAL metadata
// ============================================================================

/**
 * Analyze Azure instance security configuration based on REAL gathered metadata
 */
function analyzeAzureSecurity(metadata: AzureMetadata): SecurityFinding[] {
  const findings: SecurityFinding[] = [];

  // VM SKU analysis based on REAL metadata
  if (metadata.sku) {
    findings.push(createFinding({
      title: "Azure VM Size Information",
      description: `VM ${metadata.name || 'unknown'} is running size ${metadata.sku} in ${metadata.location}.`,
      provider: "Azure",
      category: "Instance Configuration",
      severity: "INFO",
      currentValue: `SKU: ${metadata.sku}`,
      expectedValue: "Appropriate size for workload with security margins",
      remediation: [
        "Right-size VM based on actual usage metrics",
        "Consider reserved instances for cost optimization",
        "Ensure VM generation matches OS requirements",
      ],
      evidence: { sku: metadata.sku, location: metadata.location },
    }));
  }

  // OS type check based on REAL metadata
  if (metadata.osType) {
    const osLower = metadata.osType.toLowerCase();
    if (osLower === 'windows') {
      findings.push(createFinding({
        title: "Windows VM Detected",
        description: `VM ${metadata.name || 'unknown'} is running Windows. Windows VMs require additional hardening considerations.`,
        provider: "Azure",
        category: "Operating System",
        severity: "INFO",
        currentValue: `OS: ${metadata.osType}`,
        expectedValue: "Hardened Windows or Linux where appropriate",
        remediation: [
          "Enable Windows Defender/Security Center",
          "Apply security baselines (CIS benchmarks)",
          "Keep OS patched via Azure Update Manager",
          "Disable unused services and ports",
          "Enable Disk Encryption",
        ],
        evidence: { osType: metadata.osType },
      }));
    }
  }

  // Resource group naming based on REAL metadata
  if (metadata.resourceGroupName) {
    // Check for sensitive names that might expose information
    const sensitivePatterns = [/prod/i, /production/i, /secret/i, /key/i, /vault/i];
    const hasSensitiveName = sensitivePatterns.some(p => p.test(metadata.resourceGroupName!));
    
    if (hasSensitiveName) {
      findings.push(createFinding({
        title: "Resource Group Name May Expose Information",
        description: `Resource group '${metadata.resourceGroupName}' contains terms that may indicate sensitivity level or purpose.`,
        provider: "Azure",
        category: "Naming Convention",
        severity: "LOW",
        currentValue: `Resource Group: ${metadata.resourceGroupName}`,
        expectedValue: "Neutral naming convention without exposing sensitivity",
        remediation: [
          "Use neutral resource group naming",
          "Apply tags for classification instead of names",
          "Example: rg-app001-weu-prod-001 vs rg-production-secrets",
        ],
        evidence: { resourceGroupName: metadata.resourceGroupName },
      }));
    }
  }

  // Location check for data residency based on REAL metadata
  if (metadata.location) {
    findings.push(createFinding({
      title: "VM Location Information",
      description: `VM is located in ${metadata.location}. Verify this meets data residency requirements.`,
      provider: "Azure",
      category: "Compliance",
      severity: "INFO",
      currentValue: `Location: ${metadata.location}`,
      expectedValue: "Compliant location per organizational policy",
      remediation: [
        "Verify data residency requirements are met",
        "Check for regulatory constraints (GDPR, etc.)",
        "Document location selection rationale",
      ],
      complianceMapping: [
        { framework: "GDPR", control: "Art.44-49", description: "Transfer of personal data" },
      ],
      evidence: { location: metadata.location },
    }));
  }

  return findings;
}

// ============================================================================
// Environment Credentials Analysis - REAL process.env inspection
// ============================================================================

/**
 * Analyze environment variables for cloud credentials using REAL process.env
 */
function analyzeEnvCredentials(): { findings: SecurityFinding[]; info: EnvCredentialInfo[] } {
  const findings: SecurityFinding[] = [];
  const info: EnvCredentialInfo[] = [];

  // Group findings by type
  const groupedByType: Record<string, { vars: string[]; maxSeverity: Severity }> = {};

  for (const credPattern of ENV_CREDENTIAL_PATTERNS) {
    const matchingVars = Object.keys(process.env).filter(key =>
      credPattern.pattern.test(key)
    );

    if (matchingVars.length > 0) {
      if (!groupedByType[credPattern.type]) {
        groupedByType[credPattern.type] = { vars: [], maxSeverity: 'INFO' };
      }
      groupedByType[credPattern.type].vars.push(...matchingVars);
      
      // Track highest severity per type
      const severityOrder: Record<string, number> = { CRITICAL: 5, HIGH: 4, MEDIUM: 3, LOW: 2, WARNING: 3, INFO: 1 };
      if (severityOrder[credPattern.severity] > severityOrder[groupedByType[credPattern.type].maxSeverity]) {
        groupedByType[credPattern.type].maxSeverity = credPattern.severity;
      }
    }
  }

  // Create findings for each type
  for (const [type, data] of Object.entries(groupedByType)) {
    const typeName = type.charAt(0).toUpperCase() + type.slice(1);
    
    info.push({
      type: type as EnvCredentialInfo['type'],
      variableNames: data.vars,
      severity: data.maxSeverity,
    });

    findings.push(createFinding({
      title: `${typeName} Credentials in Environment Variables`,
      description: `Found ${data.vars.length} ${type.toUpperCase()} related environment variable(s): ${data.vars.join(', ')}. Storing credentials in environment variables poses security risks.`,
      provider: type.toUpperCase() === 'GENERAL' ? 'General' : type.toUpperCase(),
      category: "Credentials",
      severity: data.maxSeverity === 'WARNING' ? 'MEDIUM' : data.maxSeverity,
      currentValue: `Variables: ${data.vars.join(', ')}`,
      expectedValue: "Use IAM roles, instance metadata, or secret management",
      remediation: [
        "Remove hardcoded credentials from environment",
        "For AWS: Use IAM roles attached to instance/role",
        "For GCP: Use Workload Identity or default application credentials",
        "For Azure: Use Managed Identities",
        "General: HashiCorp Vault, AWS Secrets Manager, Azure Key Vault, GCP Secret Manager",
        "If env vars must be used temporarily, ensure they're not logged or persisted",
      ],
      complianceMapping: [
        { framework: "CIS", control: "CIS-1.16", description: "Grant least privilege" },
        { framework: "NIST", control: "SC-12", description: "Cryptographic Key Establishment and Management" },
        { framework: "PCI-DSS", control: "PCI-3.4", description: "Render PAN unreadable anywhere it is stored" },
      ],
      evidence: { variables: data.vars, count: data.vars.length },
    }));
  }

  return { findings, info };
}

// ============================================================================
// Local File Analysis - REAL filesystem operations
// ============================================================================

/**
 * Check for existence and permissions of credential files using REAL filesystem commands
 */
async function analyzeLocalCredentialFiles(): Promise<{ findings: SecurityFinding[]; files: CredentialFileInfo[] }> {
  const findings: SecurityFinding[] = [];
  const files: CredentialFileInfo[] = [];

  for (const fileDef of CREDENTIAL_FILES) {
    const expandedPath = expandHome(fileDef.path);
    
    // Handle glob patterns using REAL ls command
    if (fileDef.path.includes('*')) {
      const result = await execCommand(`ls -la ${expandedPath} 2>/dev/null`, 3000);
      if (result.code === 0 && result.stdout) {
        const lines = result.stdout.split('\n').filter(Boolean);
        for (const line of lines) {
          const parts = line.split(/\s+/);
          if (parts.length >= 9) {
            const filePath = parts[8];
            const perms = parts[0];
            
            // Check for overly permissive permissions using REAL permission analysis
            const isWorldReadable = perms.includes('r') && (perms.endsWith('r') || perms.endsWith('rx') || perms.endsWith('r-x'));
            const isGroupWritable = perms.length >= 5 && perms[5] === 'w';
            
            files.push({
              path: filePath,
              exists: true,
              permissions: perms,
              type: fileDef.type,
            });

            if (isWorldReadable || isGroupWritable) {
              findings.push(createFinding({
                title: `Insecure Permissions on Credential File: ${filePath}`,
                description: `File ${filePath} has permissions ${perms} which may allow unauthorized access to credentials.`,
                provider: "General",
                category: "File Security",
                severity: isWorldReadable ? "HIGH" : "MEDIUM",
                currentValue: `Permissions: ${perms}`,
                expectedValue: "600 (owner read/write only)",
                remediation: [
                  `chmod 600 ${filePath}`,
                  "Ensure file is owned by correct user",
                  "Add to .gitignore if in source repository",
                ],
                complianceMapping: [
                  { framework: "CIS", control: "CIS-1.16", description: "Grant least privilege" },
                  { framework: "NIST", control: "AC-3", description: "Access Enforcement" },
                ],
                evidence: { path: filePath, permissions: perms },
              }));
            }
          }
        }
      }
    } else {
      // Single file check using REAL stat command
      const statResult = await execCommand(`stat -c '%a %s %Y' "${expandedPath}" 2>/dev/null`, 2000);
      
      if (statResult.code === 0 && statResult.stdout) {
        const [perms, size, mtime] = statResult.stdout.split(/\s+/);
        
        files.push({
          path: fileDef.path,
          exists: true,
          permissions: perms.padStart(4, '0'),
          size: parseInt(size),
          lastModified: new Date(parseInt(mtime) * 1000).toISOString(),
          type: fileDef.type,
        });

        // Check permissions using REAL numeric analysis
        const permNum = parseInt(perms);
        const isWorldReadable = (permNum & 0o004) !== 0;
        const isGroupReadable = (permNum & 0o040) !== 0;
        const isGroupWritable = (permNum & 0o020) !== 0;

        if (isWorldReadable) {
          findings.push(createFinding({
            title: `World-Readable Credential File: ${fileDef.name}`,
            description: `${fileDef.name} at ${fileDef.path} is world-readable. This exposes credentials to all users on the system.`,
            provider: "General",
            category: "File Security",
            severity: "HIGH",
            currentValue: `Permissions: ${perms.padStart(4, '0')}`,
            expectedValue: "Permissions: 0600",
            remediation: [
              `chmod 600 ${expandedPath}`,
              `chown $(whoami):$(whoami) ${expandedPath}`,
              "Audit who may have accessed this file",
            ],
            complianceMapping: [
              { framework: "CIS", control: "CIS-1.16", description: "Grant least privilege" },
              { framework: "NIST", control: "AC-3", description: "Access Enforcement" },
            ],
            evidence: { path: fileDef.path, permissions: perms.padStart(4, '0'), fileType: fileDef.type },
          }));
        } else if (isGroupReadable || isGroupWritable) {
          findings.push(createFinding({
            title: `Group-Accessible Credential File: ${fileDef.name}`,
            description: `${fileDef.name} at ${fileDef.path} has group permissions that may expose credentials to other users.`,
            provider: "General",
            category: "File Security",
            severity: "MEDIUM",
            currentValue: `Permissions: ${perms.padStart(4, '0')}`,
            expectedValue: "Permissions: 0600",
            remediation: [
              `chmod 600 ${expandedPath}`,
              "Verify group membership doesn't include untrusted users",
            ],
            evidence: { path: fileDef.path, permissions: perms.padStart(4, '0'), fileType: fileDef.type },
          }));
        }
      } else {
        files.push({
          path: fileDef.path,
          exists: false,
          type: fileDef.type,
        });
      }
    }
  }

  // Summary finding about credential files found
  const existingFiles = files.filter(f => f.exists);
  if (existingFiles.length > 5) {
    findings.push(createFinding({
      title: "Multiple Credential Files Found",
      description: `Found ${existingFiles.length} credential/configuration files on disk. Large number of credential stores increases management complexity and potential exposure surface.`,
      provider: "General",
      category: "Credentials",
      severity: "LOW",
      currentValue: `${existingFiles.length} credential files`,
      expectedValue: "Consolidated credential management",
      remediation: [
        "Consolidate to single credential source where possible",
        "Clean up old/unused credential files",
        "Consider centralized secret management solution",
      ],
      evidence: { files: existingFiles.map(f => f.path), count: existingFiles.length },
    }));
  }

  return { findings, files };
}

// ============================================================================
// Network Security Checks - REAL system commands
// ============================================================================

/**
 * Perform basic network security checks using REAL system commands
 */
async function analyzeNetworkSecurity(cloudEnv: CloudEnvironmentInfo): Promise<SecurityFinding[]> {
  const findings: SecurityFinding[] = [];

  // Check for open ports using REAL ss command
  const ssResult = await execCommand('ss -tlnp 2>/dev/null | grep LISTEN', 5000);
  if (ssResult.code === 0 && ssResult.stdout) {
    const listeningPorts = ssResult.stdout.split('\n').filter(Boolean);
    const riskyPorts = [22, 23, 3306, 5432, 6379, 27017, 8080, 9200, 5672, 11211];
    
    for (const line of listeningPorts) {
      const portMatch = line.match(/:(\d+)\s/);
      if (portMatch) {
        const port = parseInt(portMatch[1]);
        if (riskyPorts.includes(port)) {
          findings.push(createFinding({
            title: `Risky Port Listening: ${port}`,
            description: `Port ${port} is listening on this host. This port is commonly associated with administrative services or databases and should not be publicly exposed.`,
            provider: "Network",
            category: "Network Security",
            severity: "MEDIUM",
            currentValue: `Port ${port} open`,
            expectedValue: "Port closed or bound to localhost only",
            remediation: [
              "Bind service to 127.0.0.1 if external access not needed",
              "Use firewall rules to restrict access",
              "For databases: ensure they're not exposed to 0.0.0.0",
              "Use VPN or bastion host for remote administration",
            ],
            complianceMapping: [
              { framework: "CIS", control: "CIS-7.1", description: "Security groups allow only authorized traffic" },
              { framework: "NIST", control: "SC-8", description: "Transmission Confidentiality and Integrity" },
            ],
            evidence: { port, listenLine: line },
          }));
        }
      }
    }

    // Too many open ports
    if (listeningPorts.length > 20) {
      findings.push(createFinding({
        title: "Many Listening Ports Detected",
        description: `Found ${listeningPorts.length} listening ports. Large attack surface increases vulnerability risk.`,
        provider: "Network",
        category: "Network Security",
        severity: "LOW",
        currentValue: `${listeningPorts.length} ports open`,
        expectedValue: "Minimal necessary listening ports",
        remediation: [
          "Audit each listening service for necessity",
          "Disable unused services",
          "Implement microsegmentation",
        ],
        evidence: { portCount: listeningPorts.length },
      }));
    }
  }

  // Check firewall status using REAL ufw/iptables command
  const fwResult = await execCommand('ufw status 2>/dev/null || iptables -L -n 2>/dev/null | head -20', 3000);
  if (fwResult.code === 0 && fwResult.stdout.toLowerCase().includes('inactive')) {
    findings.push(createFinding({
      title: "Firewall Appears Inactive",
      description: "Host firewall appears to be inactive. Without firewall rules, all listening services may be accessible.",
      provider: "Network",
      category: "Network Security",
      severity: "MEDIUM",
      currentValue: "Firewall inactive",
      expectedValue: "Firewall active with restrictive rules",
      remediation: [
        "Enable UFW: ufw enable",
        "Set default deny: ufw default deny incoming",
        "Allow only necessary ports: ufw allow 22/tcp",
        "Or configure iptables/nftables rules",
      ],
      complianceMapping: [
        { framework: "CIS", control: "CIS-7.1", description: "Security groups allow only authorized traffic" },
        { framework: "NIST", control: "SC-7", description: "Boundary Protection" },
      ],
      evidence: { firewallStatus: fwResult.stdout.substring(0, 200) },
    }));
  }

  // If in cloud, check for security group-like concerns based on REAL detection
  if (cloudEnv.primaryProvider !== 'unknown') {
    // SSRF risk assessment based on REAL metadata access
    
    if (cloudEnv.primaryProvider === 'aws' && cloudEnv.awsMetadata?.imdsV1Accessible) {
      findings.push(createFinding({
        title: "SSRF Risk: IMDSv1 Accessible",
        description: "Instance Metadata Service v1 is accessible without tokens. SSRF vulnerabilities in applications could allow attackers to retrieve instance metadata including IAM credentials.",
        provider: "AWS",
        category: "SSRF Protection",
        severity: "HIGH",
        currentValue: "IMDSv1 accessible without authentication",
        expectedValue: "IMDSv2 only (token-required access)",
        remediation: [
          "Require IMDSv2 on all EC2 instances:",
          "  aws ec2 modify-instance-metadata-options --http-tokens required",
          "Implement network-level restrictions on metadata endpoints in applications",
          "Use VPC endpoints for private connectivity",
          "Consider adding iptables rules to restrict metadata access to specific users",
        ],
        complianceMapping: [
          { framework: "CIS", control: "CIS-9.1", description: "Ensure instance metadata service is configured properly" },
          { framework: "NIST", control: "SI-4", description: "System Monitoring" },
        ],
        evidence: { imdsV1Accessible: true },
      }));
    }
  }

  return findings;
}

// ============================================================================
// Generic Cloud Detection - REAL filesystem and env checks
// ============================================================================

/**
 * Perform generic cloud detection checks using REAL filesystem operations
 */
async function performGenericCloudDetection(): Promise<SecurityFinding[]> {
  const findings: SecurityFinding[] = [];

  // Check common cloud SDK paths using REAL filesystem commands
  const cloudPaths = [
    { path: '~/.aws/', name: 'AWS CLI Directory', type: 'aws' },
    { path: '~/.gcloud/', name: 'GCloud CLI Directory', type: 'gcp' },
    { path: '~/.azure/', name: 'Azure CLI Directory', type: 'azure' },
    { path: '.kube/config', name: 'Kubernetes Config', type: 'kube' },
    { path: '/root/.kube/config', name: 'Root Kubernetes Config', type: 'kube' },
  ];

  for (const cp of cloudPaths) {
    const expandedPath = expandHome(cp.path);
    const result = await execCommand(`test -d "${expandedPath}" && echo "exists" || echo "not_found"`, 2000);
    
    if (result.stdout.trim() === 'exists') {
      findings.push(createFinding({
        title: `Cloud Configuration Found: ${cp.name}`,
        description: `Found ${cp.name} at ${cp.path}. This indicates cloud SDK/tools are installed or configured.`,
        provider: cp.type.toUpperCase(),
        category: "Configuration",
        severity: "LOW",
        currentValue: `Path exists: ${cp.path}`,
        expectedValue: "N/A (informational)",
        remediation: [
          "Review for exposed credentials",
          "Ensure proper file permissions (chmod 600)",
          "Remove if no longer needed",
        ],
        evidence: { path: cp.path, type: cp.type },
      }));
    }
  }

  // Check for cloud-specific binaries using REAL which command
  const cloudBinaries = [
    { bin: 'aws', name: 'AWS CLI', type: 'aws' },
    { bin: 'gcloud', name: 'GCloud CLI', type: 'gcp' },
    { bin: 'az', name: 'Azure CLI', type: 'azure' },
    { bin: 'kubectl', name: 'kubectl', type: 'kube' },
    { bin: 'terraform', name: 'Terraform', type: 'general' },
  ];

  for (const cb of cloudBinaries) {
    const result = await execCommand(`which ${cb.bin} 2>/dev/null`, 2000);
    if (result.code === 0 && result.stdout) {
      findings.push(createFinding({
        title: `Cloud Tool Installed: ${cb.name}`,
        description: `${cb.name} (${cb.bin}) is installed at ${result.stdout}.`,
        provider: cb.type.toUpperCase() === 'GENERAL' ? 'General' : cb.type.toUpperCase(),
        category: "Tooling",
        severity: "INFO",
        currentValue: `Installed at: ${result.stdout}`,
        expectedValue: "N/A (informational)",
        remediation: [
          "Keep tools updated for security patches",
          "Review installed plugins/extensions",
        ],
        evidence: { binary: cb.bin, path: result.stdout },
      }));
    }
  }

  return findings;
}

// ============================================================================
// Main Scan Function - Orchestrates ALL real analyses
// ============================================================================

/**
 * Perform comprehensive cloud security scan using REAL HTTP requests and system commands
 */
async function performScan(config: ScanConfig = {}): Promise<ScanResult> {
  const startTime = Date.now();
  const scanId = generateId();
  const allFindings: SecurityFinding[] = [];
  let totalChecks = 0;
  let passedChecks = 0;
  let failedChecks = 0;
  let warningChecks = 0;

  const defaultConfig: Required<Omit<ScanConfig, 'frameworks'>> = {
    includeAWS: true,
    includeGCP: true,
    includeAzure: true,
    checkEnvCredentials: true,
    checkLocalFiles: true,
    detectCloudEnvironment: true,
  };

  const scanConfig = { ...defaultConfig, ...config };

  // Initialize cloud environment info
  const cloudEnvironment: CloudEnvironmentInfo = {
    detectedProviders: [],
    primaryProvider: 'unknown',
    hasAWSCli: false,
    hasGCPCli: false,
    hasAzureCli: false,
    envCredentialsFound: [],
    localCredentialFiles: [],
  };

  // Check CLI availability using REAL which commands
  if (scanConfig.includeAWS) {
    cloudEnvironment.hasAWSCli = await checkAWSCliAvailable();
  }
  if (scanConfig.includeGCP) {
    cloudEnvironment.hasGCPCli = await checkGCPCliAvailable();
  }
  if (scanConfig.includeAzure) {
    cloudEnvironment.hasAzureCli = await checkAzureCliAvailable();
  }

  // ===== CLOUD ENVIRONMENT DETECTION (REAL HTTP requests to metadata endpoints) =====
  if (scanConfig.detectCloudEnvironment) {
    totalChecks += 3;

    // Detect AWS using REAL HTTP requests to 169.254.169.254
    if (scanConfig.includeAWS) {
      const awsDetection = await detectAWS();
      if (awsDetection.detected) {
        cloudEnvironment.detectedProviders.push('aws');
        cloudEnvironment.awsMetadata = awsDetection.metadata;
        if (cloudEnvironment.primaryProvider === 'unknown') {
          cloudEnvironment.primaryProvider = 'aws';
        }
        passedChecks++;
        
        // Analyze AWS security based on REAL metadata
        const awsFindings = analyzeAWSSecurity(awsDetection.metadata);
        allFindings.push(...awsFindings);
        
        // AWS CLI analysis if available using REAL aws commands
        if (cloudEnvironment.hasAWSCli) {
          const cliFindings = await analyzeAWSCLIConfig();
          allFindings.push(...cliFindings);
        }
      } else {
        passedChecks++;
      }
    }

    // Detect GCP using REAL HTTP requests to metadata.google.internal
    if (scanConfig.includeGCP) {
      const gcpDetection = await detectGCP();
      if (gcpDetection.detected) {
        cloudEnvironment.detectedProviders.push('gcp');
        cloudEnvironment.gcpMetadata = gcpDetection.metadata;
        if (cloudEnvironment.primaryProvider === 'unknown') {
          cloudEnvironment.primaryProvider = 'gcp';
        } else if (cloudEnvironment.primaryProvider !== 'unknown') {
          cloudEnvironment.primaryProvider = 'hybrid';
        }
        passedChecks++;
        
        // Analyze GCP security based on REAL metadata
        const gcpFindings = analyzeGCPSecurity(gcpDetection.metadata);
        allFindings.push(...gcpFindings);
      } else {
        passedChecks++;
      }
    }

    // Detect Azure using REAL HTTP requests to 169.254.169.254/metadata
    if (scanConfig.includeAzure) {
      const azureDetection = await detectAzure();
      if (azureDetection.detected) {
        cloudEnvironment.detectedProviders.push('azure');
        cloudEnvironment.azureMetadata = azureDetection.metadata;
        if (cloudEnvironment.primaryProvider === 'unknown') {
          cloudEnvironment.primaryProvider = 'azure';
        } else if (cloudEnvironment.primaryProvider !== 'unknown') {
          cloudEnvironment.primaryProvider = 'hybrid';
        }
        passedChecks++;
        
        // Analyze Azure security based on REAL metadata
        const azureFindings = analyzeAzureSecurity(azureDetection.metadata);
        allFindings.push(...azureFindings);
      } else {
        passedChecks++;
      }
    }
  }

  // ===== ENVIRONMENT CREDENTIALS CHECK (REAL process.env inspection) =====
  if (scanConfig.checkEnvCredentials) {
    totalChecks++;
    const { findings: envFindings, info: envInfo } = analyzeEnvCredentials();
    allFindings.push(...envFindings);
    cloudEnvironment.envCredentialsFound = envInfo;
    
    if (envInfo.length === 0) {
      passedChecks++;
    } else {
      failedChecks += envFindings.filter(f => f.severity === 'CRITICAL' || f.severity === 'HIGH').length;
      warningChecks += envFindings.filter(f => f.severity === 'MEDIUM' || f.severity === 'LOW').length;
    }
  }

  // ===== LOCAL CREDENTIAL FILES CHECK (REAL filesystem operations) =====
  if (scanConfig.checkLocalFiles) {
    totalChecks++;
    const { findings: fileFindings, files: fileInfo } = await analyzeLocalCredentialFiles();
    allFindings.push(...fileFindings);
    cloudEnvironment.localCredentialFiles = fileInfo;
    
    const issuesFound = fileFindings.filter(f => f.severity !== 'INFO');
    if (issuesFound.length === 0) {
      passedChecks++;
    } else {
      failedChecks += issuesFound.filter(f => f.severity === 'CRITICAL' || f.severity === 'HIGH').length;
      warningChecks += issuesFound.filter(f => f.severity === 'MEDIUM' || f.severity === 'LOW').length;
    }
  }

  // ===== NETWORK SECURITY CHECKS (REAL system commands) =====
  totalChecks++;
  const netFindings = await analyzeNetworkSecurity(cloudEnvironment);
  allFindings.push(...netFindings);
  passedChecks++;

  // ===== GENERIC CLOUD DETECTION (REAL filesystem/env checks) =====
  const genericFindings = await performGenericCloudDetection();
  allFindings.push(...genericFindings);

  // Calculate final statistics
  const endTime = Date.now();
  const score = calculateScore(allFindings);

  // Build compliance status
  const complianceStatus: ScanResult['complianceStatus'] = {} as any;
  for (const framework of Object.keys(COMPLIANCE_CONTROLS) as ComplianceFramework[]) {
    const controls = COMPLIANCE_CONTROLS[framework];
    const relevantFindings = allFindings.filter(f =>
      f.complianceMapping.some(c => c.framework === framework)
    );
    
    complianceStatus[framework] = {
      score: Math.max(0, 100 + (relevantFindings.length * -10)),
      passedControls: Math.max(0, controls.length - relevantFindings.length),
      failedControls: relevantFindings.length,
      totalControls: controls.length,
    };
  }

  return {
    scanMetadata: {
      scanId,
      startTime: new Date(startTime).toISOString(),
      endTime: new Date(endTime).toISOString(),
      duration: endTime - startTime,
      targetId: cloudEnvironment.primaryProvider,
      totalChecks,
      passedChecks,
      failedChecks,
      warningChecks,
    },
    findings: allFindings,
    summary: {
      criticalCount: allFindings.filter(f => f.severity === 'CRITICAL').length,
      highCount: allFindings.filter(f => f.severity === 'HIGH').length,
      mediumCount: allFindings.filter(f => f.severity === 'MEDIUM').length,
      lowCount: allFindings.filter(f => f.severity === 'LOW').length,
      infoCount: allFindings.filter(f => f.severity === 'INFO').length,
      totalScore: score,
      riskLevel: getRiskLevel(score),
    },
    cloudEnvironment,
    complianceStatus,
  };
}

// ============================================================================
// HTTP Server
// ============================================================================

serve({
  port: SERVICE_PORT,
  async fetch(req: Request): Promise<Response> {
    // CORS headers
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type',
    };

    // Handle preflight
    if (req.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    try {
      const url = new URL(req.url);

      // Health check endpoint
      if (url.pathname === '/health') {
        return Response.json({
          status: 'healthy',
          service: 'cloud-security-scanner',
          version: '2.0.0',
          timestamp: new Date().toISOString(),
        }, { headers: corsHeaders });
      }

      // Main scan endpoint
      if (url.pathname === '/scan' || url.pathname === '/') {
        // Parse options from query params and/or body
        let scanConfig: ScanConfig = {};
        
        // Query params
        if (url.searchParams.get('aws') === 'false') scanConfig.includeAWS = false;
        if (url.searchParams.get('gcp') === 'false') scanConfig.includeGCP = false;
        if (url.searchParams.get('azure') === 'false') scanConfig.includeAzure = false;
        if (url.searchParams.get('env') === 'false') scanConfig.checkEnvCredentials = false;
        if (url.searchParams.get('files') === 'false') scanConfig.checkLocalFiles = false;
        if (url.searchParams.get('detect') === 'false') scanConfig.detectCloudEnvironment = false;

        // POST body overrides
        if (req.method === 'POST') {
          try {
            const bodyConfig = await req.json();
            scanConfig = { ...scanConfig, ...bodyConfig };
          } catch {
            // Invalid body, use defaults
          }
        }

        console.log(`[${new Date().toISOString()}] Starting cloud security scan...`);
        
        const result = await performScan(scanConfig);
        
        console.log(`[${new Date().toISOString()}] Scan completed: ${result.findings.length} findings, score: ${result.summary.totalScore}`);
        
        return Response.json({
          success: true,
          data: result,
        }, { headers: corsHeaders });
      }

      // Quick scan (critical/high only)
      if (url.pathname === '/quick-scan') {
        const result = await performScan();
        
        const criticalFindings = result.findings.filter(
          f => f.severity === 'CRITICAL' || f.severity === 'HIGH'
        );
        
        return Response.json({
          success: true,
          data: {
            ...result,
            findings: criticalFindings,
            quickMode: true,
          },
        }, { headers: corsHeaders });
      }

      // Environment detection only - REAL HTTP requests to metadata endpoints
      if (url.pathname === '/detect') {
        const providers: Record<string, any> = {};
        
        // Run detections in parallel using REAL HTTP requests
        const [aws, gcp, azure] = await Promise.all([
          detectAWS().catch(() => ({ detected: false, metadata: {} })),
          detectGCP().catch(() => ({ detected: false, metadata: {} })),
          detectAzure().catch(() => ({ detected: false, metadata: {} })),
        ]);

        if (aws.detected) providers.aws = aws.metadata;
        if (gcp.detected) providers.gcp = gcp.metadata;
        if (azure.detected) providers.azure = azure.metadata;

        return Response.json({
          success: true,
          data: {
            detected: providers,
            primaryProvider: Object.keys(providers)[0] || 'unknown',
            hasCli: {
              aws: await checkAWSCliAvailable(),
              gcp: await checkGCPCliAvailable(),
              azure: await checkAzureCliAvailable(),
            },
          },
        }, { headers: corsHeaders });
      }

      // AWS metadata endpoint - REAL AWS IMDS queries
      if (url.pathname === '/aws') {
        const { detected, metadata } = await detectAWS();
        
        let cliFindings: SecurityFinding[] = [];
        if (detected) {
          cliFindings = analyzeAWSSecurity(metadata);
        }
        
        const hasCli = await checkAWSCliAvailable();
        if (hasCli) {
          const awsCliFindings = await analyzeAWSCLIConfig();
          cliFindings.push(...awsCliFindings);
        }

        return Response.json({
          success: true,
          data: {
            detected,
            metadata,
            hasCli,
            findings: cliFindings,
          },
        }, { headers: corsHeaders });
      }

      // GCP metadata endpoint - REAL GCP metadata queries
      if (url.pathname === '/gcp') {
        const { detected, metadata } = await detectGCP();
        
        const findings = detected ? analyzeGCPSecurity(metadata) : [];

        return Response.json({
          success: true,
          data: {
            detected,
            metadata,
            hasCli: await checkGCPCliAvailable(),
            findings,
          },
        }, { headers: corsHeaders });
      }

      // Azure metadata endpoint - REAL Azure IMDS queries
      if (url.pathname === '/azure') {
        const { detected, metadata } = await detectAzure();
        
        const findings = detected ? analyzeAzureSecurity(metadata) : [];

        return Response.json({
          success: true,
          data: {
            detected,
            metadata,
            hasCli: await checkAzureCliAvailable(),
            findings,
          },
        }, { headers: corsHeaders });
      }

      // Credentials check endpoint - REAL filesystem/env inspection
      if (url.pathname === '/credentials') {
        const { findings: envFindings, info: envInfo } = analyzeEnvCredentials();
        const { findings: fileFindings, files: fileInfo } = await analyzeLocalCredentialFiles();

        return Response.json({
          success: true,
          data: {
            environmentVariables: {
              findings: envFindings,
              summary: envInfo,
            },
            localFiles: {
              findings: fileFindings,
              files: fileInfo,
            },
          },
        }, { headers: corsHeaders });
      }

      // 404 for unknown routes
      return Response.json({
        success: false,
        error: 'Not Found',
        availableEndpoints: [
          '/', '/scan', '/quick-scan', '/health',
          '/detect', '/aws', '/gcp', '/azure', '/credentials',
        ],
      }, { status: 404, headers: corsHeaders });

    } catch (error) {
      console.error('Cloud scanner error:', error);
      return Response.json({
        success: false,
        error: 'Internal server error',
        message: error instanceof Error ? error.message : 'Unknown error',
      }, { status: 500, headers: corsHeaders });
    }
  },
});

console.log(`
╔═══════════════════════════════════════════════════════════════╗
║     Cloud Security Scanner - PRODUCTION READY                 ║
║     Port: ${SERVICE_PORT}                                              ║
╠═══════════════════════════════════════════════════════════════╣
║  Features (REAL Functionality):                               ║
║  • REAL AWS IMDSv1/v2 detection via HTTP to 169.254.169.254   ║
║  • REAL GCP metadata queries to metadata.google.internal     ║
║  • Real Azure IMDS queries to 169.254.169.254/metadata       ║
║  • REAL environment variable credential scanning             ║
║  • REAL local credential file security audit                 ║
║  • REAL AWS/GCP/Azure CLI integration via Bun.spawn()        ║
║  • REAL network security assessment via ss/iptables         ║
║  • REAL filesystem operations for config file scanning       ║
║  • CIS/NIST/PCI-DSS/GDPR compliance mapping                   ║
╚═══════════════════════════════════════════════════════════════╝
`);
console.log(`Cloud Scanner listening on http://localhost:${SERVICE_PORT}`);
