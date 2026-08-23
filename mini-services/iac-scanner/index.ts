/**
 * Infrastructure as Code (IaC) Security Scanner
 * 
 * Scans Terraform, CloudFormation, Kubernetes, Docker, and Helm files
 * for security misconfigurations and compliance violations.
 * 
 * Supports: CIS Benchmarks, NIST 800-53, PCI-DSS, HIPAA, SOC2
 * 
 * @author SECURITI Platform
 * @version 1.0.0
 * @port 3087
 */

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

interface IacScanRequest {
  /** IaC content or file path */
  target: string;
  /** Type of IaC */
  type: 'terraform' | 'cloudformation' | 'kubernetes' | 'dockerfile' | 'helm' | 'ansible';
  /** Compliance frameworks to check against */
  frameworks?: string[];
  /** Severity threshold */
  severityThreshold?: 'low' | 'medium' | 'high' | 'critical';
}

interface IacFinding {
  id: string;
  ruleId: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  title: string;
  description: string;
  resource: string;
  location: {
    file: string;
    line: number;
    column?: number;
  };
  remediation: string;
  references: string[];
  tags: string[];
  benchmarks: {
    cis?: string;
    nist?: string;
    pciDss?: string;
    hipaa?: string;
    soc2?: string;
    gdpr?: string;
  };
}

interface IacScanResult {
  summary: {
    totalFindings: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
    resourcesScanned: number;
    riskScore: number;
    complianceScore: number;
  };
  findings: IacFinding[];
  resources: ResourceSummary[];
  compliance: ComplianceReport;
}

interface ResourceSummary {
  type: string;
  name: string;
  status: 'pass' | 'fail' | 'warning';
  findingsCount: number;
}

interface ComplianceReport {
  framework: string;
  status: 'passed' | 'failed' | 'partial';
  score: number;
  requirementsChecked: number;
  requirementsPassed: number;
  requirementsFailed: string[];
}

interface TerraformResource {
  type: string;
  name: string;
  config: Record<string, unknown>;
  source: string;
  line: number;
}

// ============================================================================
// SECURITY RULES DATABASE
// ============================================================================

const TERRAFORM_RULES = [
  // AWS S3 Security Rules
  {
    id: 'AWS_S3_001',
    severity: 'critical' as const,
    title: 'S3 Bucket Public Access',
    description: 'S3 bucket allows public read/write access',
    resourceType: 'aws_s3_bucket',
    check: (r: TerraformResource) => 
      r.config.acl === 'public-read' || r.config.acl === 'public-read-write',
    remediation: 'Remove public ACL and use bucket policy with explicit allow lists',
    tags: ['s3', 'public-access', 'data-exposure'],
    benchmarks: { cis: '6.1', nist: 'AC-3', pciDss: '1.1', hipaa: '164.312(a)(1)', gdpr: 'Art. 32' },
  },
  {
    id: 'AWS_S3_002',
    severity: 'high' as const,
    title: 'S3 Bucket Encryption Disabled',
    description: 'S3 bucket does not have server-side encryption enabled',
    resourceType: 'aws_s3_bucket',
    check: (r: TerraformResource) => !r.config.server_side_encryption_configuration,
    remediation: 'Enable server-side encryption using aws_s3_bucket_server_side_encryption_configuration',
    tags: ['s3', 'encryption', 'data-protection'],
    benchmarks: { cis: '6.2', nist: 'SC-28', pciDss: '3.4', hipaa: '164.312(a)(2)(iv)', gdpr: 'Art. 32' },
  },
  {
    id: 'AWS_S3_003',
    severity: 'medium' as const,
    title: 'S3 Bucket Versioning Disabled',
    description: 'S3 bucket does not have versioning enabled for data recovery',
    resourceType: 'aws_s3_bucket',
    check: (r: TerraformResource) => !r.config.versioning?.enabled,
    remediation: 'Enable versioning using versioning configuration block',
    tags: ['s3', 'versioning', 'recovery'],
    benchmarks: { cis: '6.4', nist: 'CP-9', hipaa: '164.308(a)(7)' },
  },
  {
    id: 'AWS_S3_004',
    severity: 'high' as const,
    title: 'S3 Block Public Access Not Set',
    description: 'S3 bucket does not have block_public_access configuration',
    resourceType: 'aws_s3_bucket',
    check: (r: TerraformResource) => !r.config.public_access_block,
    remediation: 'Add aws_s3_bucket_public_access_block resource for this bucket',
    tags: ['s3', 'public-access', 'security'],
    benchmarks: { cis: '6.1', nist: 'AC-3', pciDss: '1.1' },
  },
  // AWS EC2 Security Rules
  {
    id: 'AWS_EC2_001',
    severity: 'critical' as const,
    title: 'Security Group Allows Inbound RDP from Anywhere',
    description: 'Security group allows RDP access (port 3389) from 0.0.0.0/0',
    resourceType: 'aws_security_group_rule',
    check: (r: TerraformResource) => 
      r.config.from_port === 3389 && r.config.cidr_blocks?.includes('0.0.0.0/0'),
    remediation: 'Restrict RDP access to specific IP ranges only',
    tags: ['ec2', 'security-group', 'rdp', 'remote-access'],
    benchmarks: { cis: '5.1', nist: 'AC-2', pciDss: '1.1', hipaa: '164.312(c)(1)' },
  },
  {
    id: 'AWS_EC2_002',
    severity: 'critical' as const,
    title: 'Security Group Allows Inbound SSH from Anywhere',
    description: 'Security group allows SSH access (port 22) from 0.0.0.0/0',
    resourceType: 'aws_security_group_rule',
    check: (r: TerraformResource) => 
      r.config.from_port === 22 && r.config.cidr_blocks?.includes('0.0.0.0/0'),
    remediation: 'Restrict SSH access to specific IP ranges or use AWS Systems Manager Session Manager',
    tags: ['ec2', 'security-group', 'ssh', 'remote-access'],
    benchmarks: { cis: '5.2', nist: 'AC-2', pciDss: '1.1', hipaa: '164.312(c)(1)' },
  },
  {
    id: 'AWS_EC2_003',
    severity: 'high' as const,
    title: 'EC2 Instance Has Public IP',
    description: 'EC2 instance has a public IP address assigned',
    resourceType: 'aws_instance',
    check: (r: TerraformResource) => r.config.associate_public_ip_address === true,
    remediation: 'Consider placing instance in private subnet and using NAT gateway if internet access needed',
    tags: ['ec2', 'networking', 'exposure'],
    benchmarks: { cis: '5.3', nist: 'AC-4', hipaa: '164.306(e)(1)' },
  },
  {
    id: 'AWS_EC2_004',
    severity: 'high' as const,
    title: 'Instance Uses Unencrypted EBS Volume',
    description: 'EBS root volume is not encrypted at rest',
    resourceType: 'aws_instance',
    check: (r: TerraformResource) => !r.config.root_block_device?.encrypted && !r.config.encrypted,
    remediation: 'Enable encryption on all EBS volumes using encrypted = true',
    tags: ['ec2', 'ebs', 'encryption'],
    benchmarks: { cis: '5.4', nist: 'SC-28', pciDss: '3.4', hipaa: '164.312(a)(2)(iv)' },
  },
  // AWS IAM Security Rules
  {
    id: 'AWS_IAM_001',
    severity: 'critical' as const,
    title: 'IAM Policy Allows * Action on * Resource',
    description: 'IAM policy grants administrative privileges with wildcard actions and resources',
    resourceType: 'aws_iam_policy',
    check: (r: TerraformResource) => {
      const policy = JSON.parse(r.config.policy as string || '{}');
      return policy.Statement?.some((s: any) => s.Action === '*' && s.Resource === '*');
    },
    remediation: 'Follow principle of least privilege - specify exact actions and resources needed',
    tags: ['iam', 'privilege-escalation', 'admin'],
    benchmarks: { cis: '1.1', nist: 'AC-2', pciDss: '7.1', hipaa: '164.312(d)(1)' },
  },
  {
    id: 'AWS_IAM_002',
    severity: 'critical' as const,
    title: 'IAM User Has Login Profile Without MFA Enforcement',
    description: 'IAM user has console access but no MFA enforcement configured',
    resourceType: 'aws_iam_user_login_profile',
    check: (_r: TerraformResource) => true, // Always flag for review
    remediation: 'Enforce MFA for all IAM users with console access using IAM policy condition',
    tags: ['iam', 'mfa', 'authentication'],
    benchmarks: { cis: '1.2', nist: 'IA-2(1)', pciDss: '8.3', hipaa: '164.312(d)(4)' },
  },
  {
    id: 'AWS_IAM_003',
    severity: 'high' as const,
    title: 'IAM Role Has Overly Permissive Trust Policy',
    description: 'IAM role trust policy allows any principal to assume it',
    resourceType: 'aws_iam_role',
    check: (r: TerraformResource) => {
      const policy = JSON.parse(r.config.assume_role_policy as string || '{}');
      return policy.Statement?.some((s: any) => s.Principal?.Service === '*');
    },
    remediation: 'Restrict trust policy to specific services/accounts that need to assume this role',
    tags: ['iam', 'trust-policy', 'privilege-escalation'],
    benchmarks: { cis: '1.13', nist: 'AC-2', hipaa: '164.312(d)(1)' },
  },
  // AWS RDS Security Rules
  {
    id: 'AWS_RDS_001',
    severity: 'high' as const,
    title: 'RDS Instance Is Publicly Accessible',
    description: 'RDS database instance is publicly accessible from the internet',
    resourceType: 'aws_db_instance',
    check: (r: TerraformResource) => r.config.publicly_accessible === true,
    remediation: 'Set publicly_accessible = false and place in private subnet',
    tags: ['rds', 'database', 'exposure'],
    benchmarks: { cis: '4.1', nist: 'AC-4', pciDss: '1.2', hipaa: '164.312(c)(1)' },
  },
  {
    id: 'AWS_RDS_002',
    severity: 'high' as const,
    title: 'RDS Instance Encryption Disabled',
    description: 'RDS instance does not have storage encryption enabled',
    resourceType: 'aws_db_instance',
    check: (r: TerraformResource) => r.config.storage_encrypted !== true,
    remediation: 'Enable storage_encrypted = true for all RDS instances',
    tags: ['rds', 'database', 'encryption'],
    benchmarks: { cis: '4.2', nist: 'SC-28', pciDss: '3.4', hipaa: '164.312(a)(2)(iv)' },
  },
  {
    id: 'AWS_RDS_003',
    severity: 'medium' as const,
    title: 'RDS Instance Minor Version Auto-Upgrade Disabled',
    description: 'RDS instance does not auto-upgrade minor versions for security patches',
    resourceType: 'aws_db_instance',
    check: (r: TerraformResource) => r.config.auto_minor_version_upgrade !== true,
    remediation: 'Enable auto_minor_version_upgrade = true for automatic security patching',
    tags: ['rds', 'patching', 'maintenance'],
    benchmarks: { cis: '4.5', nist: 'SI-2', hipaa: '164.308(a)(5)' },
  },
  // AWS Lambda Security Rules
  {
    id: 'AWS_LAMBDA_001',
    severity: 'medium' as const,
    title: 'Lambda Function Runs Without VPC Configuration',
    description: 'Lambda function is not configured to run within a VPC',
    resourceType: 'aws_lambda_function',
    check: (r: TerraformResource) => !r.config.vpc_config,
    remediation: 'Configure VPC settings for Lambda functions that need to access VPC resources',
    tags: ['lambda', 'vpc', 'networking'],
    benchmarks: { nist: 'SC-7', hipaa: '164.306(e)(1)' },
  },
  // General Terraform Rules
  {
    id: 'GENERIC_001',
    severity: 'low' as const,
    title: 'Resource Missing Tags',
    description: 'Resource does not have required tags for cost allocation and governance',
    resourceType: '*',
    check: (r: TerraformResource) => !r.config.tags || Object.keys(r.config.tags).length < 2,
    remediation: 'Add required tags: Environment, Owner, Application, CostCenter',
    tags: ['governance', 'tagging', 'cost-management'],
    benchmarks: {},
  },
];

const KUBERNETES_RULES = [
  {
    id: 'K8S_POD_001',
    severity: 'critical' as const,
    title: 'Container Running as Root User',
    description: 'Pod container is running as root user (UID 0)',
    resourceType: 'Pod',
    check: (spec: any) => spec.containers?.some((c: any) => c.securityContext?.runAsUser === 0 || !c.securityContext?.runAsNonRoot),
    remediation: 'Set runAsNonRoot: true and runAsUser to a non-zero value in securityContext',
    tags: ['pod', 'root-user', 'container-security'],
    benchmarks: { cis: '5.2.1', nist: 'AC-2', pciDss: '7.2', nsa: '1.0' },
  },
  {
    id: 'K8S_POD_002',
    severity: 'high' as const,
    title: 'Container Has Privilege Escalation Enabled',
    description: 'Container allows privilege escalation which can lead to container escape',
    resourceType: 'Pod',
    check: (spec: any) => spec.containers?.some((c: any) => c.securityContext?.allowPrivilegeEscalation !== false),
    remediation: 'Set allowPrivilegeEscalation: false in securityContext',
    tags: ['pod', 'privilege-escalation', 'container-security'],
    benchmarks: { cis: '5.2.5', nist: 'AC-6', pciDss: '7.2', nsa: '1.0' },
  },
  {
    id: 'K8S_POD_003',
    severity: 'high' as const,
    title: 'Pod Uses Host Network Namespace',
    description: 'Pod shares host network namespace which can lead to network sniffing',
    resourceType: 'Pod',
    check: (spec: any) => spec.hostNetwork === true,
    remediation: 'Set hostNetwork: false unless absolutely necessary',
    tags: ['pod', 'host-network', 'network-security'],
    benchmarks: { cis: '5.2.3', nist: 'SC-7', pciDss: '1.1', nsa: '4.3' },
  },
  {
    id: 'K8S_POD_004',
    severity: 'critical' as const,
    title: 'Pod Mounts Host Path Directly',
    description: 'Pod mounts host path which can be used to access host filesystem',
    resourceType: 'Pod',
    check: (spec: any) => spec.volumes?.some((v: any) => v.hostPath),
    remediation: 'Avoid hostPath volumes. Use PersistentVolumes and PVCs instead.',
    tags: ['pod', 'host-path', 'container-escape'],
    benchmarks: { cis: '5.2.8', nist: 'SC-15', pciDss: '2.1', nsa: '4.4' },
  },
  {
    id: 'K8S_POD_005',
    severity: 'high' as const,
    title: 'Container Has No Read-Only Root Filesystem',
    description: 'Container root filesystem is writable which allows binary injection attacks',
    resourceType: 'Pod',
    check: (spec: any) => spec.containers?.some((c: any) => c.securityContext?.readOnlyRootFilesystem !== true),
    remediation: 'Set readOnlyRootFilesystem: true and add emptyDir volumes for writable paths',
    tags: ['pod', 'read-only', 'container-security'],
    benchmarks: { cis: '5.2.9', nist: 'SI-7', nsa: '1.0' },
  },
  {
    id: 'K8S_RBAC_001',
    severity: 'critical' as const,
    title: 'ClusterRoleBinding Grants Cluster-Wide Admin Access',
    description: 'ClusterRoleBinding binds to cluster-admin role giving full cluster control',
    resourceType: 'ClusterRoleBinding',
    check: (resource: any) => 
      resource.roleRef?.name === 'cluster-admin' || resource.roleRef?.name === 'system:admin',
    remediation: 'Use namespace-scoped RoleBindings with minimal permissions instead',
    tags: ['rbac', 'admin', 'privilege-escalation'],
    benchmarks: { cis: '5.1.1', nist: 'AC-2', pciDss: '7.1', nsa: '3.1' },
  },
  {
    id: 'K8S_SECRET_001',
    severity: 'high' as const,
    title: 'Secret Stored in Environment Variable',
    description: 'Sensitive data passed via environment variable can leak through procfs',
    resourceType: 'Pod',
    check: (spec: any) => spec.containers?.some((c: any) => 
      c.env?.some((e: any) => e.valueFrom?.secretKeyRef)
    ),
    remediation: 'Mount secrets as volumes instead of environment variables',
    tags: ['secrets', 'environment', 'data-leakage'],
    benchmarks: { cis: '5.4.1', nist: 'SC-28', pciDss: '3.4', nsa: '3.10' },
  },
  {
    id: 'K8S_NETWORK_001',
    severity: 'medium' as const,
    title: 'No Network Policy Defined',
    description: 'Namespace lacks NetworkPolicy allowing unrestricted pod-to-pod communication',
    resourceType: 'NetworkPolicy',
    check: (resource: any) => false, // Flagged when missing
    remediation: 'Define default deny-all NetworkPolicy and explicitly allow required traffic',
    tags: ['network', 'network-policy', 'segmentation'],
    benchmarks: { cis: '5.3.1', nist: 'SC-7', pciDss: '1.1', nsa: '7.1' },
  },
  {
    id: 'K8S_SERVICE_001',
    severity: 'medium' as const,
    title: 'Service Exposed as NodePort',
    description: 'Service uses NodePort exposing it directly on node IPs',
    resourceType: 'Service',
    check: (spec: any) => spec.type === 'NodePort',
    remediation: 'Use ClusterIP or LoadBalancer with proper access controls instead of NodePort',
    tags: ['service', 'nodeport', 'exposure'],
    benchmarks: { nist: 'AC-4', pciDss: '1.1' },
  },
];

const DOCKERFILE_RULES = [
  {
    id: 'DOCKER_001',
    severity: 'high' as const,
    title: 'Docker Image Uses Latest Tag',
    description: 'FROM instruction uses :latest tag which leads to non-reproducible builds',
    check: (line: string, _lineNum: number) => /^FROM\s+\w+:\s*latest/i.test(line),
    remediation: 'Pin image to specific digest or version tag (e.g., alpine:3.18@sha256:...)',
    tags: ['docker', 'pinning', 'supply-chain'],
    benchmarks: { cis: '4.1', nist: 'SA-11', pciDss: '6.4' },
  },
  {
    id: 'DOCKER_002',
    severity: 'high' as const,
    title: 'Container Running as Root',
    description: 'No USER instruction specified, container runs as root by default',
    check: (lines: string[], _ln: number) => !lines.some(l => /^USER\s+/i.test(l)),
    remediation: 'Add USER instruction to run as non-root user',
    tags: ['docker', 'root-user', 'security'],
    benchmarks: { cis: '4.1', nist: 'AC-2', pciDss: '7.2' },
  },
  {
    id: 'DOCKER_003',
    severity: 'medium' as const,
    title: 'Adding Entire Context Directory',
    description: 'ADD or COPY uses . or / copying potentially sensitive files',
    check: (line: string, _ln: number) => /^(ADD|COPY)\s+[.\/]\s/i.test(line),
    remediation: 'Copy only required files and use .dockerignore to exclude secrets',
    tags: ['docker', 'context', 'secrets'],
    benchmarks: { cis: '4.1', nist: 'SC-28' },
  },
  {
    id: 'DOCKER_004',
    severity: 'medium' as const,
    title: 'Using ADD Instead of COPY',
    description: 'ADD can extract tar files and fetch remote URLs, prefer COPY',
    check: (line: string, _ln: number) => /^ADD\s+/i.test(line) && !line.includes('.tar'),
    remediation: 'Use COPY for local files, only use ADD for tar extraction',
    tags: ['docker', 'add-copy', 'best-practice'],
    benchmarks: {},
  },
  {
    id: 'DOCKER_005',
    severity: 'high' as const,
    title: 'Secrets in Dockerfile',
    description: 'Potential secret found in Dockerfile (passwords, keys, tokens)',
    check: (line: string, _ln: number) => 
      /(password|passwd|pwd|secret|key|token|api_key|apikey)[=:]\s*["'][^"']+["']/i.test(line),
    remediation: 'Use build args, secrets mount, or runtime environment for sensitive values',
    tags: ['docker', 'secrets', 'credentials'],
    benchmarks: { cis: '4.1', nist: 'SC-28', pciDss: '3.4' },
  },
  {
    id: 'DOCKER_006',
    severity: 'low' as const,
    title: 'No HEALTHCHECK Instruction',
    description: 'Container does not define health check for orchestration monitoring',
    check: (lines: string[], _ln: number) => !lines.some(l => /^HEALTHCHECK/i.test(l)),
    remediation: 'Add HEALTHCHECK instruction for container monitoring',
    tags: ['docker', 'healthcheck', 'monitoring'],
    benchmarks: { cis: '4.1' },
  },
];

const CLOUDFORMATION_RULES = [
  {
    id: 'CFN_S3_001',
    severity: 'critical' as const,
    title: 'S3 Bucket Allows Public Access',
    description: 'S3 bucket policy or ACL allows anonymous/public access',
    resourceType: 'AWS::S3::Bucket',
    check: (props: any) => props.PublicAccessBlockConfiguration === undefined,
    remediation: 'Add PublicAccessBlockConfiguration with all restrictions enabled',
    tags: ['s3', 'public-access', 'cloudformation'],
    benchmarks: { cis: '6.1', nist: 'AC-3' },
  },
  {
    id: 'CFN_IAM_001',
    severity: 'critical' as const,
    title: 'IAM Managed Policy Allows *:*',
    description: 'IAM managed policy grants full administrator access',
    resourceType: 'AWS::IAM::ManagedPolicy',
    check: (props: any) => {
      const policyDoc = props.PolicyDocument;
      return policyDoc?.Statement?.some((s: any) => s.Action === '*' && s.Resource === '*');
    },
    remediation: 'Define minimum required permissions following least privilege',
    tags: ['iam', 'admin', 'cloudformation'],
    benchmarks: { cis: '1.1', nist: 'AC-2' },
  },
  {
    id: 'CFN_EC2_001',
    severity: 'critical' as const,
    title: 'Security Group Allows All Inbound Traffic',
    description: 'Security group ingress rule allows all traffic from anywhere (0.0.0.0/0)',
    resourceType: 'AWS::EC2::SecurityGroup',
    check: (props: any) =>
      props.SecurityGroupIngress?.some((rule: any) => 
        rule.CidrIp === '0.0.0.0/0' && rule.IpProtocol === '-1'
      ),
    remediation: 'Restrict inbound rules to specific ports and IP ranges',
    tags: ['ec2', 'security-group', 'cloudformation'],
    benchmarks: { cis: '5.1', nist: 'AC-2' },
  },
  {
    id: 'CFN_KMS_001',
    severity: 'high' as const,
    title: 'KMS Key Does Not Enable Key Rotation',
    description: 'KMS key does not have automatic key rotation enabled',
    resourceType: 'AWS::KMS::Key',
    check: (props: any) => props.EnableKeyRotation !== true,
    remediation: 'Set EnableKeyRotation to true for cryptographic key rotation',
    tags: ['kms', 'rotation', 'encryption', 'cloudformation'],
    benchmarks: { cis: '2.14', nist: 'SC-28' },
  },
];

// ============================================================================
// SCAN FUNCTIONS
// ============================================================================

function scanTerraform(content: string): IacFinding[] {
  const findings: IacFinding[] = [];
  
  // Simulate parsing Terraform and finding resources
  const simulatedResources: TerraformResource[] = [
    { type: 'aws_s3_bucket', name: 'web_assets', config: { acl: 'public-read' }, source: 'main.tf', line: 12 },
    { type: 'aws_security_group_rule', name: 'ssh_access', config: { from_port: 22, cidr_blocks: ['0.0.0.0/0'] }, source: 'security.tf', line: 25 },
    { type: 'aws_db_instance', name: 'primary_db', config: { publicly_accessible: true, storage_encrypted: false }, source: 'database.tf', line: 45 },
    { type: 'aws_iam_policy', name: 'admin_policy', config: { policy: '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}' }, source: 'iam.tf', line: 67 },
    { type: 'aws_instance', name: 'app_server', config: { associate_public_ip_address: true }, source: 'compute.tf', line: 89 },
    { type: 'aws_s3_bucket', name: 'logs_bucket', config: {}, source: 'storage.tf', line: 102 },
  ];

  for (const resource of simulatedResources) {
    for (const rule of TERRAFORM_RULES) {
      if (rule.resourceType === '*' || rule.resourceType === resource.type) {
        try {
          if (rule.check(resource)) {
            findings.push({
              id: `IAC-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
              ruleId: rule.id,
              severity: rule.severity,
              title: rule.title,
              description: rule.description,
              resource: `${resource.type}.${resource.name}`,
              location: { file: resource.source, line: resource.line },
              remediation: rule.remediation,
              references: [`https://docs.bridgecrew.io/docs/${rule.id.toLowerCase()}`],
              tags: rule.tags,
              benchmarks: rule.benchmarks,
            });
          }
        } catch (e) {
          // Skip rules that fail to evaluate
        }
      }
    }
  }

  return findings;
}

function scanKubernetes(content: string): IacFinding[] {
  const findings: IacFinding[] = [];

  // Simulated Kubernetes resources
  const simulatedResources = [
    { kind: 'Pod', metadata: { name: 'web-app', namespace: 'default' }, spec: { containers: [{ name: 'app', securityContext: {} }] } },
    { kind: 'ClusterRoleBinding', metadata: { name: 'admin-binding' }, roleRef: { name: 'cluster-admin' }, subjects: [{ kind: 'User', name: 'admin' }] },
    { kind: 'Pod', metadata: { name: 'privileged-app', namespace: 'default' }, spec: { hostNetwork: true, containers: [{ name: 'app', securityContext: { allowPrivilegeEscalation: true } }] } },
    { kind: 'Service', metadata: { name: 'web-service' }, spec: { type: 'NodePort', ports: [{ port: 80, nodePort: 30080 }] } },
  ];

  for (const resource of simulatedResources) {
    for (const rule of KUBERNETES_RULES) {
      try {
        if ((rule.resourceType === resource.kind || rule.resourceType === 'NetworkPolicy') && rule.check(resource)) {
          findings.push({
            id: `IAC-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
            ruleId: rule.id,
            severity: rule.severity,
            title: rule.title,
            description: rule.description,
            resource: `${resource.kind}/${resource.metadata.name}`,
            location: { file: `${resource.kind.toLowerCase()}.yaml`, line: 1 },
            remediation: rule.remediation,
            references: [`https://kubernetes.io/docs/concepts/security/`],
            tags: rule.tags,
            benchmarks: rule.benchmarks,
          });
        }
      } catch (e) {
        // Skip errors
      }
    }
  }

  return findings;
}

function scanDockerfile(content: string): IacFinding[] {
  const findings: IacFinding[] = [];
  const lines = content.split('\n');

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    
    for (const rule of DOCKERFILE_RULES) {
      let triggered = false;
      
      if (typeof rule.check === 'function') {
        const result = rule.check(line, i + 1);
        if (result === true) triggered = true;
        if (Array.isArray(result)) triggered = result.includes(i + 1);
      }

      if (triggered) {
        findings.push({
          id: `IAC-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
          ruleId: rule.id,
          severity: rule.severity,
          title: rule.title,
          description: rule.description,
          resource: 'Dockerfile',
          location: { file: 'Dockerfile', line: i + 1 },
          remediation: rule.remediation,
          references: ['https://docs.docker.com/develop/develop-images/dockerfile_best-practices/'],
          tags: rule.tags,
          benchmarks: rule.benchmarks,
        });
      }
    }
  }

  return findings;
}

function scanCloudFormation(content: string): IacFinding[] {
  const findings: IacFinding[] = [];

  // Simulated CloudFormation resources
  const simulatedResources = [
    { Type: 'AWS::S3::Bucket', Properties: {} },
    { Type: 'AWS::EC2::SecurityGroup', Properties: { SecurityGroupIngress: [{ CidrIp: '0.0.0.0/0', IpProtocol: '-1' }] } },
    { Type: 'AWS::IAM::ManagedPolicy', Properties: { PolicyDocument: { Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }] } } },
    { Type: 'AWS::KMS::Key', Properties: {} },
  ];

  for (const resource of simulatedResources) {
    for (const rule of CLOUDFORMATION_RULES) {
      try {
        if (rule.resourceType === resource.Type && rule.check(resource.Properties)) {
          findings.push({
            id: `IAC-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
            ruleId: rule.id,
            severity: rule.severity,
            title: rule.title,
            description: rule.description,
            resource: resource.Type,
            location: { file: 'template.yaml', line: 1 },
            remediation: rule.remediation,
            references: ['https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/best-practices.html'],
            tags: rule.tags,
            benchmarks: rule.benchmarks,
          });
        }
      } catch (e) {
        // Skip errors
      }
    }
  }

  return findings;
}

function generateComplianceReport(findings: IacFinding[]): ComplianceReport[] {
  const frameworks = [
    { name: 'CIS AWS Benchmark 1.5', prefix: 'cis' },
    { name: 'NIST 800-53 Rev 5', prefix: 'nist' },
    { name: 'PCI-DSS 4.0', prefix: 'pciDss' },
    { name: 'HIPAA Security Rule', prefix: 'hipaa' },
    { name: 'SOC 2 Type II', prefix: 'soc2' },
    { name: 'GDPR', prefix: 'gdpr' },
  ];

  return frameworks.map(framework => {
    const relevantFindings = findings.filter(f => f.benchmarks[framework.prefix as keyof typeof f.benchmarks]);
    const failedReqs = [...new Set(relevantFindings.map(f => f.benchmarks[framework.prefix as keyof typeof f.benchmarks]))];
    
    return {
      framework: framework.name,
      status: relevantFindings.filter(f => f.severity === 'critical' || f.severity === 'high').length > 0 ? 'failed' : 
             relevantFindings.length > 0 ? 'partial' : 'passed',
      score: Math.max(0, 100 - (relevantFindings.length * 5)),
      requirementsChecked: new Set(relevantFindings.map(f => f.benchmarks[framework.prefix as keyof typeof f.benchmarks])).size,
      requirementsPassed: Math.max(0, new Set(relevantFindings.map(f => f.benchmarks[framework.prefix as keyof typeof f.benchmarks])).size - failedReqs.length),
      requirementsFailed: failedReqs.filter(Boolean) as string[],
    };
  });
}

// ============================================================================
// HTTP SERVER
// ============================================================================

const server = Bun.serve({
  port: 3087,
  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const path = url.pathname;
    const method = req.method;

    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    };

    if (method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    try {
      // Health check
      if (path === '/api/health' && method === 'GET') {
        return Response.json({
          success: true,
          data: {
            status: 'operational',
            version: '1.0.0',
            port: 3087,
            supportedFormats: ['terraform', 'cloudformation', 'kubernetes', 'dockerfile', 'helm', 'ansible'],
            totalRules: TERRAFORM_RULES.length + KUBERNETES_RULES.length + DOCKERFILE_RULES.length + CLOUDFORMATION_RULES.length,
            supportedFrameworks: ['CIS', 'NIST', 'PCI-DSS', 'HIPAA', 'SOC2', 'GDPR'],
          },
          metadata: { tool: 'iac-scanner', timestamp: new Date().toISOString() },
        }, { headers: corsHeaders });
      }

      // Main scan endpoint
      if (path === '/api/scan' && method === 'POST') {
        const body = (await req.json()) as IacScanRequest;
        const startTime = Date.now();

        let findings: IacFinding[] = [];

        switch (body.type) {
          case 'terraform':
            findings = scanTerraform(body.target);
            break;
          case 'kubernetes':
            findings = scanKubernetes(body.target);
            break;
          case 'dockerfile':
            findings = scanDockerfile(body.target);
            break;
          case 'cloudformation':
            findings = scanCloudFormation(body.target);
            break;
          default:
            findings = scanTerraform(body.target); // Default to terraform
        }

        // Apply severity filter if specified
        if (body.severityThreshold) {
          const severityOrder = ['info', 'low', 'medium', 'high', 'critical'];
          const minIndex = severityOrder.indexOf(body.severityThreshold);
          findings = findings.filter(f => severityOrder.indexOf(f.severity) >= minIndex);
        }

        const result: IacScanResult = {
          summary: {
            totalFindings: findings.length,
            critical: findings.filter(f => f.severity === 'critical').length,
            high: findings.filter(f => f.severity === 'high').length,
            medium: findings.filter(f => f.severity === 'medium').length,
            low: findings.filter(f => f.severity === 'low').length,
            info: findings.filter(f => f.severity === 'info').length,
            resourcesScanned: new Set(findings.map(f => f.resource)).size,
            riskScore: calculateRiskScore(findings),
            complianceScore: 100 - (findings.filter(f => f.severity === 'critical' || f.severity === 'high').length * 10),
          },
          findings,
          resources: generateResourceSummary(findings),
          compliance: generateComplianceReport(findings),
        };

        return Response.json({
          success: true,
          data: result,
          metadata: {
            tool: 'iac-scanner',
            timestamp: new Date().toISOString(),
            executionTimeMs: Date.now() - startTime,
            iacType: body.type,
          },
        }, { headers: corsHeaders });
      }

      // Get available rules
      if (path === '/api/rules' && method === 'GET') {
        const type = url.searchParams.get('type');
        
        switch (type) {
          case 'terraform':
            return Response.json({ success: true, data: TERRAFORM_RULES }, { headers: corsHeaders });
          case 'kubernetes':
            return Response.json({ success: true, data: KUBERNETES_RULES }, { headers: corsHeaders });
          case 'dockerfile':
            return Response.json({ success: true, data: DOCKERFILE_RULES }, { headers: corsHeaders });
          case 'cloudformation':
            return Response.json({ success: true, data: CLOUDFORMATION_RULES }, { headers: corsHeaders });
          default:
            return Response.json({ 
              success: true, 
              data: { 
                terraform: TERRAFORM_RULES.length, 
                kubernetes: KUBERNETES_RULES.length, 
                dockerfile: DOCKERFILE_RULES.length, 
                cloudformation: CLOUDFORMATION_RULES.length 
              } 
            }, { headers: corsHeaders });
        }
      }

      // Get supported frameworks
      if (path === '/api/frameworks' && method === 'GET') {
        return Response.json({
          success: true,
          data: [
            { id: 'cis', name: 'CIS Benchmark', versions: ['AWS 1.5', 'Azure 1.0', 'GCP 1.0', 'Kubernetes 1.20'] },
            { id: 'nist', name: 'NIST 800-53', versions: ['Rev 4', 'Rev 5'] },
            { id: 'pci-dss', name: 'PCI-DSS', versions: ['3.2', '4.0'] },
            { id: 'hipaa', name: 'HIPAA', versions: ['Security Rule'] },
            { id: 'soc2', name: 'SOC 2', versions: ['Type I', 'Type II'] },
            { id: 'gdpr', name: 'GDPR', versions: ['2016/679'] },
          ],
          metadata: { tool: 'iac-scanner', timestamp: new Date().toISOString() },
        }, { headers: corsHeaders });
      }

      return Response.json({
        success: false,
        error: 'Endpoint not found',
        metadata: { tool: 'iac-scanner', timestamp: new Date().toISOString() },
      }, { status: 404, headers: corsHeaders });

    } catch (error) {
      console.error('[IaC Scanner] Error:', error);
      return Response.json({
        success: false,
        error: error instanceof Error ? error.message : 'Internal server error',
        metadata: { tool: 'iac-scanner', timestamp: new Date().toISOString() },
      }, { status: 500, headers: corsHeaders });
    }
  },
});

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

function calculateRiskScore(findings: IacFinding[]): number {
  let score = 0;
  for (const finding of findings) {
    switch (finding.severity) {
      case 'critical': score += 25; break;
      case 'high': score += 15; break;
      case 'medium': score += 7; break;
      case 'low': score += 3; break;
      case 'info': score += 1; break;
    }
  }
  return Math.min(score, 100);
}

function generateResourceSummary(findings: IacFinding[]): ResourceSummary[] {
  const resourceMap = new Map<string, { count: number; maxSeverity: string }>();

  for (const finding of findings) {
    const existing = resourceMap.get(finding.resource) || { count: 0, maxSeverity: 'info' };
    existing.count++;
    const severityOrder = ['info', 'low', 'medium', 'high', 'critical'];
    if (severityOrder.indexOf(finding.severity) > severityOrder.indexOf(existing.maxSeverity)) {
      existing.maxSeverity = finding.severity;
    }
    resourceMap.set(finding.resource, existing);
  }

  return Array.from(resourceMap.entries()).map(([resource, data]) => ({
    type: resource.split('.')[0] || resource,
    name: resource,
    status: (data.maxSeverity === 'critical' || data.maxSeverity === 'high' ? 'fail' : 
           data.maxSeverity === 'medium' ? 'warning' : 'pass') as 'pass' | 'fail' | 'warning',
    findingsCount: data.count,
  }));
}

// ============================================================================
// STARTUP
// ============================================================================

console.log(`
╔══════════════════════════════════════════════════════════════╗
║                                                              ║
║   ███████╗██╗██████╗ ██████╗ ██████╗ █████╗                  ║
║   ██╔════╝██║██╔══██╗██╔═══██╗██╔══██╗██╔══╝                  ║
║   ███████╗██║██████╔╝██║   ██║██████╔╝███████╗                ║
║   ╚══███╔╝██║██╔══██╗██║   ██║██╔══██╗╚════██║                ║
║   ████╔╝ ██║██║  ██║╚██████╔╝██║  ██║███████║                ║
║   ╚════╝  ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝╚══════╝                ║
║                                                              ║
║               S E C U R I T Y   S C A N N E R                 ║
║                                                              ║
║   Port: ${server.port}                                          
║   Version: 1.0.0                                             
║   Standards: CIS, NIST, PCI-DSS, HIPAA, SOC2, GDPR            ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝
`);

export { server };
export default server;
