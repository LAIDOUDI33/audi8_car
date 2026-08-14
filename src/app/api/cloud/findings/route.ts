/**
 * Cloud Security Findings API Route
 * 
 * GET /api/cloud/findings - List cloud security findings
 * Query params: provider, severity, category, status, search, page, limit
 */

import { NextRequest, NextResponse } from 'next/server';

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

type CloudProvider = 'aws' | 'azure' | 'gcp';

type AssetType = 
  | 'ec2' | 'instance' | 'vm'
  | 's3' | 'storage' | 'blob' | 'bucket'
  | 'rds' | 'database' | 'sql'
  | 'lambda' | 'function'
  | 'vpc' | 'network' | 'vnet'
  | 'iam' | 'role' | 'user' | 'service-account'
  | 'load-balancer' | 'lb'
  | 'eks' | 'aks' | 'gke' | 'kubernetes'
  | 'cloudfront' | 'cdn'
  | 'key-vault' | 'kms' | 'secrets-manager'
  | 'security-group' | 'nsg' | 'firewall'
  | 'compute' | 'storage-bucket'
  | 'other';

type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

type ComplianceFramework = 
  | 'cis-aws' | 'cis-azure' | 'cis-gcp'
  | 'hipaa' | 'pci-dss' | 'soc2' | 'iso27001' | 'gdpr'
  | 'well-architected' | 'azure-benchmark' | 'gcp-scc'
  | 'nist-csf' | 'nist-800-53';

interface CloudFinding {
  id: string;
  title: string;
  description: string;
  provider: CloudProvider;
  severity: Severity;
  category: string;
  assetId: string;
  assetName: string;
  assetType: AssetType;
  region: string;
  status: 'open' | 'acknowledged' | 'resolved' | 'suppressed' | 'false-positive';
  cisBenchmark?: string;
  remediation: string;
  complianceFrameworks: ComplianceFramework[];
  firstDetected: string;
  lastDetected: string;
  riskScore: number;
  affectedResources: number;
}

// ============================================================================
// MOCK DATA
// ============================================================================

function generateMockFindings(): CloudFinding[] {
  return [
    // AWS Findings
    { id: 'f-aws-001', title: 'Public S3 Bucket Detected', description: 'S3 bucket "app-data-bucket" has public read access enabled via bucket policy and ACL settings.', provider: 'aws', severity: 'critical', category: 'Storage Exposure', assetId: 'aws-s3-2', assetName: 'app-data-bucket', assetType: 's3', region: 'us-west-2', status: 'open', cisBenchmark: 'CIS AWS 2.1.1', remediation: 'Remove public access through S3 Public Access settings and update bucket policy to restrict access to specific principals.', complianceFrameworks: ['cis-aws', 'hipaa', 'pci-dss'], firstDetected: '2025-01-10T08:00:00Z', lastDetected: '2025-01-15T09:15:00Z', riskScore: 95, affectedResources: 1 },
    { id: 'f-aws-002', title: 'IAM Role with Overly Permissive Policy', description: 'Role "admin-user-role" has AdministratorAccess-like permissions attached to multiple services.', provider: 'aws', severity: 'critical', category: 'IAM Misconfiguration', assetId: 'aws-iam-6', assetName: 'admin-user-role', assetType: 'iam', region: 'global', status: 'open', cisBenchmark: 'CIS AWS 1.16', remediation: 'Apply least privilege principle by restricting IAM policies to only required actions and resources.', complianceFrameworks: ['cis-aws', 'hipaa', 'pci-dss', 'soc2'], firstDetected: '2025-01-08T06:00:00Z', lastDetected: '2025-01-15T11:30:00Z', riskScore: 92, affectedResources: 1 },
    { id: 'f-aws-003', title: 'RDS Instance Missing Encryption at Rest', description: 'RDS instance does not have encryption at rest enabled for data volumes.', provider: 'aws', severity: 'high', category: 'Data Protection', assetId: 'aws-rds-3', assetName: 'prod-postgres-db', assetType: 'rds', region: 'us-east-1', status: 'acknowledged', cisBenchmark: 'CIS AWS 4.1', remediation: 'Enable encryption at rest for RDS instance. Note this requires snapshot restoration for existing instances.', complianceFrameworks: ['cis-aws', 'hipaa', 'pci-dss', 'gdpr'], firstDetected: '2025-01-12T10:00:00Z', lastDetected: '2025-01-15T11:00:00Z', riskScore: 78, affectedResources: 1 },
    { id: 'f-aws-004', title: 'Security Group Allows SSH/RDP from Internet', description: 'Security group associated with EC2 instance allows inbound SSH (port 22) from 0.0.0.0/0.', provider: 'aws', severity: 'high', category: 'Network Security', assetId: 'aws-ec2-1', assetName: 'prod-web-server-01', assetType: 'ec2', region: 'us-east-1', status: 'open', cisBenchmark: 'CIS AWS 5.2', remediation: 'Restrict security group ingress rules to specific IP ranges or use AWS Systems Manager Session Manager.', complianceFrameworks: ['cis-aws', 'pci-dss'], firstDetected: '2025-01-11T14:00:00Z', lastDetected: '2025-01-15T10:30:00Z', riskScore: 75, affectedResources: 2 },
    { id: 'f-aws-005', title: 'Lambda Function Without VPC Configuration', description: 'Lambda function is not configured to run within a VPC, potentially exposing it to direct internet access.', provider: 'aws', severity: 'medium', category: 'Network Isolation', assetId: 'aws-lambda-4', assetName: 'api-lambda-function', assetType: 'lambda', region: 'eu-west-1', status: 'open', cisBenchmark: 'CIS AWS 4.3', remediation: 'Configure Lambda function to use VPC with appropriate security groups and no outbound internet access if not required.', complianceFrameworks: ['cis-aws'], firstDetected: '2025-01-13T09:00:00Z', lastDetected: '2025-01-15T08:45:00Z', riskScore: 58, affectedResources: 1 },
    { id: 'f-aws-006', title: 'EKS Cluster Public Endpoint Enabled', description: 'EKS cluster has public endpoint enabled without proper IP restrictions.', provider: 'aws', severity: 'high', category: 'Network Security', assetId: 'aws-eks-7', assetName: 'prod-eks-cluster', assetType: 'eks', region: 'us-east-1', status: 'open', cisBenchmark: 'CIS AWS 8.1', remediation: 'Disable public endpoint or restrict access using authorized networks for EKS API server.', complianceFrameworks: ['cis-aws'], firstDetected: '2025-01-09T11:00:00Z', lastDetected: '2025-01-15T10:45:00Z', riskScore: 72, affectedResources: 1 },
    { id: 'f-aws-007', title: 'CloudFront Distribution Missing Security Headers', description: 'CDN distribution does not have recommended security headers configured (HSTS, X-Content-Type-Options, etc.).', provider: 'aws', severity: 'low', category: 'Security Headers', assetId: 'aws-cloudfront-8', assetName: 'web-cdn-dist', assetType: 'cloudfront', region: 'global', status: 'open', remediation: 'Configure security headers through Lambda@Edge or CloudFront Functions.', complianceFrameworks: [], firstDetected: '2025-01-14T07:00:00Z', lastDetected: '2025-01-15T09:30:00Z', riskScore: 32, affectedResources: 1 },
    
    // Azure Findings
    { id: 'f-az-001', title: 'Storage Account Allows Blob Public Access', description: 'Storage account "data-storage-acct" has AllowBlobPublicAccess set to true.', provider: 'azure', severity: 'critical', category: 'Storage Exposure', assetId: 'azure-storage-2', assetName: 'data-storage-acct', assetType: 'storage', region: 'eastus', status: 'open', cisBenchmark: 'CIS Azure 2.1.1', remediation: 'Set AllowBlobPublicAccess to false on storage account configuration.', complianceFrameworks: ['cis-azure', 'hipaa', 'pci-dss'], firstDetected: '2025-01-09T07:00:00Z', lastDetected: '2025-01-15T09:40:00Z', riskScore: 94, affectedResources: 1 },
    { id: 'f-az-002', title: 'Key Vault Soft Delete Not Enabled', description: 'Key Vault does not have soft delete protection enabled, making recovery of deleted secrets impossible.', provider: 'azure', severity: 'high', category: 'Secret Management', assetId: 'azure-key-vault-4', assetName: 'main-keyvault', assetType: 'key-vault', region: 'eastus', status: 'resolved', cisBenchmark: 'CIS Azure 3.1', remediation: 'Enable soft delete and purge protection on Key Vault properties.', complianceFrameworks: ['cis-azure', 'hipaa', 'pci-dss'], firstDetected: '2025-01-07T11:00:00Z', lastDetected: '2025-01-14T16:00:00Z', riskScore: 72, affectedResources: 1 },
    { id: 'f-az-003', title: 'NSG Rule Allows All Inbound Traffic', description: 'Network Security Group contains rule allowing all traffic (0.0.0.0/0) on port 3389 (RDP).', provider: 'azure', severity: 'high', category: 'Network Security', assetId: 'azure-nsg-8', assetName: 'nsg-prod-web', assetType: 'nsg', region: 'eastus', status: 'open', cisBenchmark: 'CIS Azure 6.1', remediation: 'Restrict NSG rules to specific source IP ranges or use Azure Bastion for remote access.', complianceFrameworks: ['cis-azure', 'pci-dss'], firstDetected: '2025-01-10T13:00:00Z', lastDetected: '2025-01-15T10:00:00Z', riskScore: 76, affectedResources: 1 },
    { id: 'f-az-004', title: 'SQL Database Auditing Disabled', description: 'Azure SQL database does not have auditing enabled for tracking data access and modifications.', provider: 'azure', severity: 'medium', category: 'Audit Logging', assetId: 'azure-database-3', assetName: 'prod-sql-db-01', assetType: 'database', region: 'eastus', status: 'acknowledged', cisBenchmark: 'CIS Azure 4.2', remediation: 'Enable SQL auditing and configure retention period according to compliance requirements.', complianceFrameworks: ['cis-azure', 'hipaa', 'pci-dss', 'soc2'], firstDetected: '2025-01-12T15:00:00Z', lastDetected: '2025-01-15T11:05:00Z', riskScore: 62, affectedResources: 1 },
    { id: 'f-az-005', title: 'VM Disk Encryption Not Enabled', description: 'Virtual Machine does not have Azure Disk Encryption (ADE) enabled for OS and data disks.', provider: 'azure', severity: 'high', category: 'Data Protection', assetId: 'azure-vm-1', assetName: 'prod-vm-web-01', assetType: 'vm', region: 'eastus', status: 'open', cisBenchmark: 'CIS Azure 2.2.1', remediation: 'Enable Azure Disk Encryption using Key Vault integration.', complianceFrameworks: ['cis-azure', 'hipaa', 'gdpr'], firstDetected: '2025-01-11T09:00:00Z', lastDetected: '2025-01-15T10:25:00Z', riskScore: 74, affectedResources: 1 },
    { id: 'f-az-006', title: 'AKS Cluster Azure Policy Not Enforced', description: 'AKS cluster does not have Azure Policy add-on enabled for policy enforcement.', provider: 'azure', severity: 'medium', category: 'Policy Enforcement', assetId: 'azure-aks-7', assetName: 'prod-aks-cluster', assetType: 'aks', region: 'eastus', status: 'open', cisBenchmark: 'CIS Azure 9.2', remediation: 'Enable Azure Policy add-on on AKS cluster and assign relevant policy definitions.', complianceFrameworks: ['cis-azure', 'well-architected'], firstDetected: '2025-01-10T16:00:00Z', lastDetected: '2025-01-15T10:35:00Z', riskScore: 55, affectedResources: 1 },
    { id: 'f-az-007', title: 'App Gateway WAF Mode Disabled', description: 'Application Gateway has WAF disabled or running in Detection mode only.', provider: 'azure', severity: 'medium', category: 'Web Application Firewall', assetId: 'azure-lb-9', assetName: 'app-gateway-01', assetType: 'load-balancer', region: 'eastus', status: 'open', remediation: 'Enable WAF in Prevention mode with OWASP CRS ruleset.', complianceFrameworks: ['pci-dss'], firstDetected: '2025-01-13T10:00:00Z', lastDetected: '2025-01-15T09:50:00Z', riskScore: 48, affectedResources: 1 },

    // GCP Findings
    { id: 'f-gcp-001', title: 'Cloud Storage Bucket Public Access', description: 'GCS bucket "data-storage-bucket" has allUsers or allAuthenticatedUsers permission granting read access.', provider: 'gcp', severity: 'critical', category: 'Storage Exposure', assetId: 'gcp-storage-2', assetName: 'data-storage-bucket', assetType: 'storage', region: 'us-central1', status: 'open', cisBenchmark: 'CIS GCP 3.1', remediation: 'Remove public access by updating IAM bindings and uniform bucket-level access settings.', complianceFrameworks: ['cis-gcp', 'hipaa', 'pci-dss'], firstDetected: '2025-01-08T08:00:00Z', lastDetected: '2025-01-15T09:35:00Z', riskScore: 96, affectedResources: 1 },
    { id: 'f-gcp-002', title: 'Service Account Key Expiration Not Set', description: 'Service Account user-managed key is older than 90 days without rotation policy.', provider: 'gcp', severity: 'critical', category: 'Credential Management', assetId: 'gcp-service-account-6', assetName: 'admin-sa-account', assetType: 'service-account', region: 'global', status: 'open', cisBenchmark: 'CIS GCP 1.4', remediation: 'Rotate service account key immediately and implement automated key rotation using external secret management.', complianceFrameworks: ['cis-gcp', 'hipaa', 'pci-dss', 'soc2'], firstDetected: '2025-01-06T10:00:00Z', lastDetected: '2025-01-15T11:25:00Z', riskScore: 98, affectedResources: 1 },
    { id: 'f-gcp-003', title: 'Firewall Rule Allows All Traffic', description: 'VPC firewall rule allows ingress from 0.0.0.0/0 on all ports to all instances.', provider: 'gcp', severity: 'high', category: 'Network Security', assetId: 'gcp-firewall-9', assetName: 'cloud-firewall-rule', assetType: 'firewall', region: 'global', status: 'open', cisBenchmark: 'CIS GCP 5.1', remediation: 'Restrict firewall rules to specific source ranges and required ports only.', complianceFrameworks: ['cis-gcp', 'pci-dss'], firstDetected: '2025-01-10T12:00:00Z', lastDetected: '2025-01-15T09:58:00Z', riskScore: 79, affectedResources: 3 },
    { id: 'f-gcp-004', title: 'Cloud SQL Instance No SSL Enforcement', description: 'Cloud SQL instance does not require SSL/TLS connections for database clients.', provider: 'gcp', severity: 'high', category: 'Data Protection', assetId: 'gcp-database-3', assetName: 'prod-cloudsql-01', assetType: 'database', region: 'us-central1', status: 'acknowledged', cisBenchmark: 'CIS GCP 6.1', remediation: 'Enable requireSSL flag on Cloud SQL instance configuration.', complianceFrameworks: ['cis-gcp', 'hipaa', 'pci-dss'], firstDetected: '2025-01-11T14:00:00Z', lastDetected: '2025-01-15T11:10:00Z', riskScore: 73, affectedResources: 1 },
    { id: 'f-gcp-005', title: 'Compute Instance Serial Port Enabled', description: 'Compute Engine instance has serial port output enabled, potentially exposing sensitive boot logs.', provider: 'gcp', severity: 'low', category: 'Information Disclosure', assetId: 'gcp-compute-1', assetName: 'prod-vm-instance-01', assetType: 'compute', region: 'us-central1', status: 'open', cisBenchmark: 'CIS GCP 4.1', remediation: 'Disable serial port output on compute instance metadata.', complianceFrameworks: ['cis-gcp'], firstDetected: '2025-01-13T11:00:00Z', lastDetected: '2025-01-15T10:20:00Z', riskScore: 35, affectedResources: 1 },
    { id: 'f-gcp-006', title: 'GKE Cluster Legacy Authorization Enabled', description: 'GKE cluster uses legacy authorization mode instead of RBAC-only.', provider: 'gcp', severity: 'high', category: 'Access Control', assetId: 'gcp-gke-7', assetName: 'prod-gke-cluster', assetType: 'gke', region: 'us-central1', status: 'open', cisBenchmark: 'CIS GCP 7.4', remediation: 'Migrate to RBAC-only authorization and disable legacy authorization modes.', complianceFrameworks: ['cis-gcp', 'nist-csf'], firstDetected: '2025-01-09T15:00:00Z', lastDetected: '2025-01-15T10:42:00Z', riskScore: 68, affectedResources: 1 },
    { id: 'f-gcp-007', title: 'Project-Level IAM Has Service Account User Role', description: 'Project-level IAM includes users with serviceAccountUser role, allowing impersonation of service accounts.', provider: 'gcp', severity: 'medium', category: 'IAM Misconfiguration', assetId: 'gcp-project-001', assetName: 'securiti-prod-gcp', assetType: 'other', region: 'global', status: 'open', cisBenchmark: 'CIS GCP 1.5', remediation: 'Review and restrict serviceAccountUser role assignments at project level.', complianceFrameworks: ['cis-gcp'], firstDetected: '2025-01-12T09:00:00Z', lastDetected: '2025-01-15T11:25:00Z', riskScore: 52, affectedResources: 2 }
  ];
}

// ============================================================================
// API HANDLER
// ============================================================================

export async function GET(request: NextRequest) {
  try {
    const searchParams = request.nextUrl.searchParams;

    // Parse query parameters
    const provider = searchParams.get('provider') as CloudProvider | null;
    const severity = searchParams.get('severity') as Severity | null;
    const category = searchParams.get('category');
    const status = searchParams.get('status');
    const search = searchParams.get('search');
    const page = parseInt(searchParams.get('page') || '1');
    const limit = parseInt(searchParams.get('limit') || '20');
    const sortBy = searchParams.get('sortBy') || 'riskScore';
    const sortOrder = searchParams.get('sortOrder') || 'desc';
    const cisOnly = searchParams.get('cisOnly') === 'true';

    // Generate mock findings
    let findings = generateMockFindings();

    // Apply filters
    if (provider && (provider as string) !== 'all') {
      findings = findings.filter(f => f.provider === provider);
    }

    if (severity && (severity as string) !== 'all') {
      findings = findings.filter(f => f.severity === severity);
    }

    if (category && category !== 'all') {
      findings = findings.filter(f => f.category.toLowerCase().includes(category.toLowerCase()));
    }

    if (status && status !== 'all') {
      findings = findings.filter(f => f.status === status);
    }

    if (search) {
      const searchLower = search.toLowerCase();
      findings = findings.filter(f =>
        f.title.toLowerCase().includes(searchLower) ||
        f.description.toLowerCase().includes(searchLower) ||
        f.assetName.toLowerCase().includes(searchLower) ||
        f.category.toLowerCase().includes(searchLower)
      );
    }

    // Filter CIS benchmark findings only
    if (cisOnly) {
      findings = findings.filter(f => f.cisBenchmark);
    }

    // Sort
    findings.sort((a, b) => {
      let comparison = 0;

      switch (sortBy) {
        case 'riskScore':
          comparison = a.riskScore - b.riskScore;
          break;
        case 'severity':
          const severityOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
          comparison = severityOrder[a.severity] - severityOrder[b.severity];
          break;
        case 'title':
          comparison = a.title.localeCompare(b.title);
          break;
        case 'lastDetected':
          comparison = new Date(b.lastDetected).getTime() - new Date(a.lastDetected).getTime();
          break;
        case 'firstDetected':
          comparison = new Date(a.firstDetected).getTime() - new Date(b.firstDetected).getTime();
          break;
        default:
          comparison = a.riskScore - b.riskScore;
      }

      return sortOrder === 'asc' ? -comparison : comparison;
    });

    // Pagination
    const total = findings.length;
    const startIndex = (page - 1) * limit;
    const paginatedFindings = findings.slice(startIndex, startIndex + limit);

    // Calculate summary statistics
    const summary = {
      total,
      bySeverity: {
        critical: findings.filter(f => f.severity === 'critical').length,
        high: findings.filter(f => f.severity === 'high').length,
        medium: findings.filter(f => f.severity === 'medium').length,
        low: findings.filter(f => f.severity === 'low').length,
        info: findings.filter(f => f.severity === 'info').length
      },
      byStatus: {
        open: findings.filter(f => f.status === 'open').length,
        acknowledged: findings.filter(f => f.status === 'acknowledged').length,
        resolved: findings.filter(f => f.status === 'resolved').length,
        suppressed: findings.filter(f => f.status === 'suppressed').length,
        falsePositive: findings.filter(f => f.status === 'false-positive').length
      },
      byProvider: {
        aws: findings.filter(f => f.provider === 'aws').length,
        azure: findings.filter(f => f.provider === 'azure').length,
        gcp: findings.filter(f => f.provider === 'gcp').length
      },
      byCategory: findings.reduce<Record<string, number>>((acc, finding) => {
        acc[finding.category] = (acc[finding.category] || 0) + 1;
        return acc;
      }, {}),
      avgRiskScore: Math.round(findings.reduce((sum, f) => sum + f.riskScore, 0) / findings.length),
      totalAffectedResources: findings.reduce((sum, f) => sum + f.affectedResources, 0),
      cisMappedCount: findings.filter(f => f.cisBenchmark).length
    };

    return NextResponse.json({
      success: true,
      data: paginatedFindings,
      pagination: {
        page,
        limit,
        total,
        totalPages: Math.ceil(total / limit)
      },
      summary,
      filters: {
        provider,
        severity,
        category,
        status,
        search,
        cisOnly
      }
    });
  } catch (error) {
    console.error('Error fetching cloud findings:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to fetch cloud findings' },
      { status: 500 }
    );
  }
}
