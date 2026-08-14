/**
 * Cloud Assets API Route
 * 
 * GET /api/cloud/assets - List discovered cloud assets
 * Query params: provider, type, region, search, page, limit
 */

import { NextRequest, NextResponse } from 'next/server';

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

type CloudProvider = 'aws' | 'azure' | 'gcp' | 'all';

type AssetType = 
  | 'ec2' | 'instance' | 'vm' | 'compute'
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
  | 'api-gateway' | 'api-management'
  | 'sqs' | 'queue' | 'pubsub'
  | 'sns' | 'topic' | 'notification'
  | 'dynamodb' | 'cosmosdb' | 'firestore'
  | 'elasticache' | 'redis' | 'cache'
  | 'route53' | 'dns'
  | 'waf' | 'shield'
  | 'guardduty' | 'security-center'
  | 'config' | 'policy'
  | 'cloudtrail' | 'monitor'
  | 'other'
  | 'all';

interface CloudAsset {
  id: string;
  name: string;
  provider: CloudProvider;
  type: AssetType;
  region: string;
  accountId: string;
  status: 'active' | 'inactive' | 'error' | 'pending';
  tags: Record<string, string>;
  cost?: number;
  lastScanned: string;
  complianceScore: number;
  riskLevel: 'critical' | 'high' | 'medium' | 'low' | 'info';
  findingsCount: number;
  encryptionStatus: 'encrypted' | 'unencrypted' | 'partial' | 'unknown';
  publicAccess: boolean;
  metadata: Record<string, unknown>;
}

// ============================================================================
// MOCK DATA
// ============================================================================

function generateMockAssets(): CloudAsset[] {
  return [
    // AWS Assets
    { id: 'aws-ec2-1', name: 'prod-web-server-01', provider: 'aws', type: 'ec2', region: 'us-east-1', accountId: '123456789012', status: 'active', tags: { Environment: 'Production', Team: 'Web' }, cost: 245.80, lastScanned: '2025-01-15T10:30:00Z', complianceScore: 85, riskLevel: 'medium', findingsCount: 3, encryptionStatus: 'encrypted', publicAccess: false, metadata: { instanceType: 't3.large', amiId: 'ami-0abc123def456' } },
    { id: 'aws-s3-2', name: 'app-data-bucket', provider: 'aws', type: 's3', region: 'us-west-2', accountId: '123456789012', status: 'active', tags: { Environment: 'Production', DataClassification: 'Confidential' }, cost: 89.50, lastScanned: '2025-01-15T09:15:00Z', complianceScore: 62, riskLevel: 'high', findingsCount: 5, encryptionStatus: 'unencrypted', publicAccess: true, metadata: { sizeGB: 500, objects: 125000 } },
    { id: 'aws-rds-3', name: 'prod-postgres-db', provider: 'aws', type: 'rds', region: 'us-east-1', accountId: '123456789012', status: 'active', tags: { Environment: 'Production', Tier: 'Database' }, cost: 890.00, lastScanned: '2025-01-15T11:00:00Z', complianceScore: 92, riskLevel: 'low', findingsCount: 1, encryptionStatus: 'encrypted', publicAccess: false, metadata: { engine: 'postgresql', version: '14.7', instanceClass: 'db.r5.2xlarge' } },
    { id: 'aws-lambda-4', name: 'api-lambda-function', provider: 'aws', type: 'lambda', region: 'eu-west-1', accountId: '123456789012', status: 'active', tags: { Environment: 'Production', Service: 'API' }, cost: 34.20, lastScanned: '2025-01-15T08:45:00Z', complianceScore: 78, riskLevel: 'medium', findingsCount: 2, encryptionStatus: 'unknown', publicAccess: false, metadata: { runtime: 'nodejs18.x', memoryMB: 512, timeoutSec: 30 } },
    { id: 'aws-vpc-5', name: 'main-vpc', provider: 'aws', type: 'vpc', region: 'us-east-1', accountId: '123456789012', status: 'active', tags: { Environment: 'Production', ManagedBy: 'Terraform' }, cost: 0, lastScanned: '2025-01-15T10:00:00Z', complianceScore: 95, riskLevel: 'low', findingsCount: 0, encryptionStatus: 'unknown', publicAccess: false, metadata: { cidrBlock: '10.0.0.0/16', subnets: 6 } },
    { id: 'aws-iam-6', name: 'admin-user-role', provider: 'aws', type: 'iam', region: 'global', accountId: '123456789012', status: 'active', tags: { Environment: 'Production', PrivilegeLevel: 'Elevated' }, cost: 0, lastScanned: '2025-01-15T11:30:00Z', complianceScore: 55, riskLevel: 'critical', findingsCount: 8, encryptionStatus: 'unknown', publicAccess: false, metadata: { policiesAttached: 5, lastUsedDays: 90 } },
    { id: 'aws-eks-7', name: 'prod-eks-cluster', provider: 'aws', type: 'eks', region: 'us-east-1', accountId: '123456789012', status: 'active', tags: { Environment: 'Production', Orchestrator: 'Kubernetes' }, cost: 1450.00, lastScanned: '2025-01-15T10:45:00Z', complianceScore: 72, riskLevel: 'medium', findingsCount: 4, encryptionStatus: 'encrypted', publicAccess: false, metadata: { version: '1.27', nodeGroups: 3, nodes: 12 } },
    { id: 'aws-cloudfront-8', name: 'web-cdn-dist', provider: 'aws', type: 'cloudfront', region: 'global', accountId: '123456789012', status: 'active', tags: { Environment: 'Production', Type: 'CDN' }, cost: 156.70, lastScanned: '2025-01-15T09:30:00Z', complianceScore: 88, riskLevel: 'low', findingsCount: 1, encryptionStatus: 'encrypted', publicAccess: true, metadata: { sslProtocol: 'TLSv1.2_2021', origins: 2 } },
    { id: 'aws-elasticache-9', name: 'cache-cluster-01', provider: 'aws', type: 'elasticache', region: 'us-east-1', accountId: '123456789012', status: 'active', tags: { Environment: 'Production', Type: 'Redis' }, cost: 320.00, lastScanned: '2025-01-15T10:15:00Z', complianceScore: 82, riskLevel: 'medium', findingsCount: 2, encryptionStatus: 'encrypted', publicAccess: false, metadata: { engine: 'redis', version: '7.0', nodeType: 'cache.r6g.large' } },
    { id: 'aws-lb-10', name: 'alb-prod-web', provider: 'aws', type: 'load-balancer', region: 'us-east-1', accountId: '123456789012', status: 'active', tags: { Environment: 'Production', Type: 'Application' }, cost: 78.50, lastScanned: '2025-01-15T10:20:00Z', complianceScore: 90, riskLevel: 'low', findingsCount: 1, encryptionStatus: 'encrypted', publicAccess: true, metadata: { scheme: 'internet-facing', targets: 4 } },
    
    // Azure Assets
    { id: 'azure-vm-1', name: 'prod-vm-web-01', provider: 'azure', type: 'vm', region: 'eastus', accountId: 'azure-sub-001', status: 'active', tags: { Environment: 'Production', Team: 'Web' }, cost: 312.40, lastScanned: '2025-01-15T10:25:00Z', complianceScore: 81, riskLevel: 'medium', findingsCount: 3, encryptionStatus: 'encrypted', publicAccess: false, metadata: { vmSize: 'Standard_D4s_v3', os: 'Ubuntu 22.04 LTS' } },
    { id: 'azure-storage-2', name: 'data-storage-acct', provider: 'azure', type: 'storage', region: 'eastus', accountId: 'azure-sub-001', status: 'active', tags: { Environment: 'Production', DataTier: 'Hot' }, cost: 234.60, lastScanned: '2025-01-15T09:40:00Z', complianceScore: 68, riskLevel: 'high', findingsCount: 4, encryptionStatus: 'encrypted', publicAccess: false, metadata: { replication: 'GRS', accessTier: 'Hot', capacityTB: 5 } },
    { id: 'azure-database-3', name: 'prod-sql-db-01', provider: 'azure', type: 'database', region: 'eastus', accountId: 'azure-sub-001', status: 'active', tags: { Environment: 'Production', Tier: 'Business Critical' }, cost: 1245.00, lastScanned: '2025-01-15T11:05:00Z', complianceScore: 94, riskLevel: 'low', findingsCount: 1, encryptionStatus: 'encrypted', publicAccess: false, metadata: { edition: 'Business Critical', computeGen: 'Gen5', vCores: 8 } },
    { id: 'azure-key-vault-4', name: 'main-keyvault', provider: 'azure', type: 'key-vault', region: 'eastus', accountId: 'azure-sub-001', status: 'active', tags: { Environment: 'Production', Classification: 'Secrets' }, cost: 0, lastScanned: '2025-01-15T10:50:00Z', complianceScore: 88, riskLevel: 'low', findingsCount: 2, encryptionStatus: 'encrypted', publicAccess: false, metadata: { secretsCount: 24, softDelete: true, purgeProtection: true } },
    { id: 'azure-vnet-5', name: 'corp-vnet-01', provider: 'azure', type: 'vnet', region: 'eastus', accountId: 'azure-sub-001', status: 'active', tags: { Environment: 'Production', ManagedBy: 'Bicep' }, cost: 0, lastScanned: '2025-01-15T10:10:00Z', complianceScore: 92, riskLevel: 'low', findingsCount: 1, encryptionStatus: 'unknown', publicAccess: false, metadata: { addressSpace: '10.1.0.0/16', subnets: 8 } },
    { id: 'azure-function-6', name: 'api-func-app', provider: 'azure', type: 'function', region: 'eastus', accountId: 'azure-sub-001', status: 'active', tags: { Environment: 'Production', Runtime: 'Node.js' }, cost: 28.90, lastScanned: '2025-01-15T08:55:00Z', complianceScore: 76, riskLevel: 'medium', findingsCount: 2, encryptionStatus: 'unknown', publicAccess: false, metadata: { runtime: 'node', version: '18', plan: 'Consumption' } },
    { id: 'azure-aks-7', name: 'prod-aks-cluster', provider: 'azure', type: 'aks', region: 'eastus', accountId: 'azure-sub-001', status: 'active', tags: { Environment: 'Production', Orchestrator: 'Kubernetes' }, cost: 1680.00, lastScanned: '2025-01-15T10:35:00Z', complianceScore: 74, riskLevel: 'medium', findingsCount: 3, encryptionStatus: 'encrypted', publicAccess: false, metadata: { version: '1.27', nodePoolCount: 3, nodes: 9 } },
    { id: 'azure-nsg-8', name: 'nsg-prod-web', provider: 'azure', type: 'nsg', region: 'eastus', accountId: 'azure-sub-001', status: 'active', tags: { Environment: 'Production', Type: 'Security' }, cost: 0, lastScanned: '2025-01-15T10:00:00Z', complianceScore: 86, riskLevel: 'medium', findingsCount: 2, encryptionStatus: 'unknown', publicAccess: false, metadata: { rulesCount: 24, associatedSubnets: 4 } },
    { id: 'azure-lb-9', name: 'app-gateway-01', provider: 'azure', type: 'load-balancer', region: 'eastus', accountId: 'azure-sub-001', status: 'active', tags: { Environment: 'Production', Type: 'Application Gateway' }, cost: 198.50, lastScanned: '2025-01-15T09:50:00Z', complianceScore: 89, riskLevel: 'low', findingsCount: 1, encryptionStatus: 'encrypted', publicAccess: true, metadata: { tier: 'Standard_v2', instances: 2, wafEnabled: true } },
    { id: 'azure-cosmosdb-10', name: 'cosmosdb-prod', provider: 'azure', type: 'cosmosdb', region: 'eastus', accountId: 'azure-sub-001', status: 'active', tags: { Environment: 'Production', Api: 'MongoDB' }, cost: 567.80, lastScanned: '2025-01-15T10:40:00Z', complianceScore: 91, riskLevel: 'low', findingsCount: 1, encryptionStatus: 'encrypted', publicAccess: false, metadata: { api: 'MongoDB', consistency: 'Session', ru: 10000 } },

    // GCP Assets
    { id: 'gcp-compute-1', name: 'prod-vm-instance-01', provider: 'gcp', type: 'compute', region: 'us-central1', accountId: 'gcp-project-001', status: 'active', tags: { environment: 'production', team: 'backend' }, cost: 278.90, lastScanned: '2025-01-15T10:20:00Z', complianceScore: 83, riskLevel: 'medium', findingsCount: 2, encryptionStatus: 'encrypted', publicAccess: false, metadata: { machineType: 'e2-standard-4', image: 'ubuntu-2204-jammy' } },
    { id: 'gcp-storage-2', name: 'data-storage-bucket', provider: 'gcp', type: 'storage', region: 'us-central1', accountId: 'gcp-project-001', status: 'active', tags: { environment: 'production', classification: 'pii' }, cost: 112.30, lastScanned: '2025-01-15T09:35:00Z', complianceScore: 58, riskLevel: 'high', findingsCount: 6, encryptionStatus: 'encrypted', publicAccess: true, metadata: { storageClass: 'STANDARD', location: 'US', sizeGB: 250 } },
    { id: 'gcp-database-3', name: 'prod-cloudsql-01', provider: 'gcp', type: 'database', region: 'us-central1', accountId: 'gcp-project-001', status: 'active', tags: { environment: 'production', tier: 'production' }, cost: 978.50, lastScanned: '2025-01-15T11:10:00Z', complianceScore: 93, riskLevel: 'low', findingsCount: 1, encryptionStatus: 'encrypted', publicAccess: false, metadata: { databaseVersion: 'POSTGRES_14', tier: 'db-custom-4-16384', haEnabled: true } },
    { id: 'gcp-function-4', name: 'api-cloud-function', provider: 'gcp', type: 'function', region: 'us-central1', accountId: 'gcp-project-001', status: 'active', tags: { environment: 'production', service: 'api' }, cost: 22.40, lastScanned: '2025-01-15T08:50:00Z', complianceScore: 79, riskLevel: 'medium', findingsCount: 2, encryptionStatus: 'unknown', publicAccess: false, metadata: { runtime: 'nodejs18', entryPoint: 'handler', memoryMB: 256 } },
    { id: 'gcp-vpc-5', name: 'default-vpc-network', provider: 'gcp', type: 'vpc', region: 'global', accountId: 'gcp-project-001', status: 'active', tags: { environment: 'production', managedby: 'terraform' }, cost: 0, lastScanned: '2025-01-15T10:05:00Z', complianceScore: 94, riskLevel: 'low', findingsCount: 0, encryptionStatus: 'unknown', publicAccess: false, metadata: { autoCreateSubnetworks: false, subnetCount: 4 } },
    { id: 'gcp-service-account-6', name: 'admin-sa-account', provider: 'gcp', type: 'service-account', region: 'global', accountId: 'gcp-project-001', status: 'active', tags: { environment: 'production', privilege: 'elevated' }, cost: 0, lastScanned: '2025-01-15T11:25:00Z', complianceScore: 52, riskLevel: 'critical', findingsCount: 9, encryptionStatus: 'unknown', publicAccess: false, metadata: { rolesAssigned: 4, keyAgeDays: 180 } },
    { id: 'gcp-gke-7', name: 'prod-gke-cluster', provider: 'gcp', type: 'gke', region: 'us-central1', accountId: 'gcp-project-001', status: 'active', tags: { environment: 'production', orchestrator: 'kubernetes' }, cost: 1320.00, lastScanned: '2025-01-15T10:42:00Z', complianceScore: 71, riskLevel: 'medium', findingsCount: 4, encryptionStatus: 'encrypted', publicAccess: false, metadata: { version: '1.27', nodePools: 2, nodes: 8 } },
    { id: 'gcp-kms-8', name: 'cloud-kms-keyring', provider: 'gcp', type: 'kms', region: 'us-central1', accountId: 'gcp-project-001', status: 'active', tags: { environment: 'production', classification: 'crypto' }, cost: 0, lastScanned: '2025-01-15T10:48:00Z', complianceScore: 96, riskLevel: 'low', findingsCount: 0, encryptionStatus: 'encrypted', publicAccess: false, metadata: { keysCount: 12, rotationPeriod: '90d', protectionLevel: 'HSM' } },
    { id: 'gcp-firewall-9', name: 'cloud-firewall-rule', provider: 'gcp', type: 'firewall', region: 'global', accountId: 'gcp-project-001', status: 'active', tags: { environment: 'production', type: 'security' }, cost: 0, lastScanned: '2025-01-15T09:58:00Z', complianceScore: 84, riskLevel: 'medium', findingsCount: 2, encryptionStatus: 'unknown', publicAccess: false, metadata: { rulesCount: 32, direction: 'INGRESS', logEnabled: true } },
    { id: 'gcp-lb-10', name: 'cloud-loadbalancer', provider: 'gcp', type: 'load-balancer', region: 'global', accountId: 'gcp-project-001', status: 'active', tags: { environment: 'production', type: 'external' }, cost: 189.30, lastScanned: '2025-01-15T09:45:00Z', complianceScore: 87, riskLevel: 'low', findingsCount: 1, encryptionStatus: 'encrypted', publicAccess: true, metadata: { loadBalancingScheme: 'EXTERNAL_MANAGED', backendServices: 3 } }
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
    const type = searchParams.get('type') as AssetType | null;
    const region = searchParams.get('region');
    const search = searchParams.get('search');
    const page = parseInt(searchParams.get('page') || '1');
    const limit = parseInt(searchParams.get('limit') || '20');
    const sortBy = searchParams.get('sortBy') || 'name';
    const sortOrder = searchParams.get('sortOrder') || 'asc';

    // Generate mock assets
    let assets = generateMockAssets();

    // Apply filters
    if (provider && provider !== 'all') {
      assets = assets.filter(a => a.provider === provider);
    }

    if (type && type !== 'all') {
      assets = assets.filter(a => a.type === type);
    }

    if (region) {
      assets = assets.filter(a => a.region.toLowerCase().includes(region.toLowerCase()));
    }

    if (search) {
      const searchLower = search.toLowerCase();
      assets = assets.filter(a => 
        a.name.toLowerCase().includes(searchLower) ||
        a.type.toLowerCase().includes(searchLower) ||
        a.region.toLowerCase().includes(searchLower) ||
        Object.values(a.tags).some(tag => tag.toLowerCase().includes(searchLower))
      );
    }

    // Sort
    assets.sort((a, b) => {
      let comparison = 0;
      
      switch (sortBy) {
        case 'name':
          comparison = a.name.localeCompare(b.name);
          break;
        case 'compliance':
          comparison = a.complianceScore - b.complianceScore;
          break;
        case 'risk':
          const riskOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
          comparison = riskOrder[a.riskLevel] - riskOrder[b.riskLevel];
          break;
        case 'cost':
          comparison = (a.cost || 0) - (b.cost || 0);
          break;
        case 'lastScanned':
          comparison = new Date(a.lastScanned).getTime() - new Date(b.lastScanned).getTime();
          break;
        default:
          comparison = a.name.localeCompare(b.name);
      }

      return sortOrder === 'desc' ? -comparison : comparison;
    });

    // Pagination
    const total = assets.length;
    const startIndex = (page - 1) * limit;
    const paginatedAssets = assets.slice(startIndex, startIndex + limit);

    // Calculate summary statistics
    const summary = {
      total,
      byProvider: {
        aws: assets.filter(a => a.provider === 'aws').length,
        azure: assets.filter(a => a.provider === 'azure').length,
        gcp: assets.filter(a => a.provider === 'gcp').length
      },
      byRiskLevel: {
        critical: assets.filter(a => a.riskLevel === 'critical').length,
        high: assets.filter(a => a.riskLevel === 'high').length,
        medium: assets.filter(a => a.riskLevel === 'medium').length,
        low: assets.filter(a => a.riskLevel === 'low').length
      },
      avgCompliance: Math.round(assets.reduce((sum, a) => sum + a.complianceScore, 0) / assets.length),
      totalCost: assets.reduce((sum, a) => sum + (a.cost || 0), 0),
      encryptedCount: assets.filter(a => a.encryptionStatus === 'encrypted').length,
      unencryptedCount: assets.filter(a => a.encryptionStatus === 'unencrypted').length,
      publicAccessCount: assets.filter(a => a.publicAccess).length
    };

    return NextResponse.json({
      success: true,
      data: paginatedAssets,
      pagination: {
        page,
        limit,
        total,
        totalPages: Math.ceil(total / limit)
      },
      summary,
      filters: {
        provider,
        type,
        region,
        search
      }
    });
  } catch (error) {
    console.error('Error fetching cloud assets:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to fetch cloud assets' },
      { status: 500 }
    );
  }
}
