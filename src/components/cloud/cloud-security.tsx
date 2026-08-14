'use client';

/**
 * Cloud Security Posture Management System - Phase 3 Feature 23
 * 
 * Multi-cloud security dashboard supporting AWS, Azure, and GCP
 * Features:
 * - Multi-Cloud Support (AWS IAM/S3/EC2/VPC/Lambda/RDS, Azure AD/Storage/VMs/KeyVault, GCP IAM/Storage/Compute/VPC/KMS)
 * - Cloud Asset Discovery & Inventory
 * - Security Configuration Checks (CIS Benchmarks)
 * - Compliance Mapping (HIPAA, PCI, Well-Architected Framework, Azure Security Benchmark, GCP SCC)
 */

import React, { useState, useEffect, useMemo, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Input } from '@/components/ui/input';
import { Progress } from '@/components/ui/progress';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Separator } from '@/components/ui/separator';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from '@/components/ui/dialog';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';

// Icons
import {
  Cloud,
  CloudCog,
  Server,
  Database,
  Lock,
  Globe,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  AlertTriangle,
  AlertCircle,
  CheckCircle2,
  XCircle,
  Clock,
  Search,
  Filter,
  Settings,
  RefreshCw,
  Download,
  Eye,
  EyeOff,
  Activity,
  Network,
  KeyRound,
  HardDrive,
  Wifi,
  Cpu,
  Container,
  FileText,
  ChevronDown,
  ChevronRight,
  ArrowUpRight,
  ArrowDownRight,
  Minus,
  Zap,
  Layers,
  Plug,
  Unplug,
  CheckSquare,
  Square,
  TrendingUp,
  TrendingDown,
  BarChart3,
  PieChart,
  Radio,
  Satellite,
  Router,
  Building2,
  Users,
  Key,
  Fingerprint,
  Bug,
  Code,
  Terminal,
  Monitor,
  ExternalLink,
  MoreVertical,
  Info,
  Loader2,
  AlertOctagon,
  Ban,
  Crown,
  Flame,
  Target,
  Crosshair,
  ScanLine,
  ClipboardCheck,
  Scale,
  Package,
  Box,
  Warehouse,
  CloudLightning,
  CloudRain,
  CloudSnow,
  CloudFog,
  CloudSun,
  CloudDrizzle,
  CloudMoon,
  CloudOff,
  CloudCheck,
  CloudAlert,
  CloudUpload,
  CloudDownload,
  Cloudy,
  Sun,
  Moon,
  Star,
  MapPin,
  Tag,
  Calendar,
  Clock4,
  Timer,
  History,
  GitBranch,
  Link2,
  Unlink,
  Power,
  PowerOff,
  ToggleLeft,
  ToggleRight,
  ListChecks,
  ClipboardList,
  FileSearch,
  SearchCheck,
  ShieldQuestion,
  LockKeyholeOpen,
  KeySquare,
  BadgeCheck,
  BadgeAlert,
  BadgeHelp,
  BadgeX,
  CircleDot,
  CircleDashed,
  CircleCheckBig,
  CircleXBig,
  TriangleAlert,
  Hexagon,
  Pentagon,
  Octagon,
  Diamond,
  Sparkles,
  Rocket,
  Ship,
  Plane,
  Car,
  Bike,
  TrainFront,
  Bus,
  Anchor,
  Sailboat,
  Mountain,
  TreePine,
  Waves,
  Compass,
  Navigation,
  Radar,
  Telescope,
  Binoculars,
  Scan,
  ScanEye,
  ScanFace,
  ScanBarcode,
  ScanText,
  ScanHeart,
  ScanLine as ScanIcon,
  ScanSearch,
  ScanUser,
  ScanKeyboard,
  ScanScreen,
  ScanQrCode,
  ScanGesture,
  ScanSmile,
  ScanSparkles,
  ScanStar,
  ScanTablet,
  ScanTerminal,
  ScanText as ScanTextIcon,
  ScanUser as ScanUserIcon,
  ScanBarcode as ScanBarcodeIcon,
  ScanFace as ScanFaceIcon,
  ScanEye as ScanEyeIcon,
  ScanLine as ScanLineIcon,
  ScanSearch as ScanSearchIcon,
  ScanHeart as ScanHeartIcon,
  ScanSparkles as ScanSparklesIcon,
  ScanStar as ScanStarIcon,
  ScanTablet as ScanTabletIcon,
  ScanTerminal as ScanTerminalIcon,
  ScanQrCode as ScanQrCodeIcon,
  ScanGesture as ScanGestureIcon,
  ScanSmile as ScanSmileIcon,
  ScanKeyboard as ScanKeyboardIcon,
  ScanScreen as ScanScreenIcon,
} from 'lucide-react';

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

export type CloudProvider = 'aws' | 'azure' | 'gcp' | 'all';

export type AssetType = 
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
  | 'other';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type ComplianceFramework = 
  | 'cis-aws' | 'cis-azure' | 'cis-gcp'
  | 'hipaa' | 'pci-dss' | 'soc2' | 'iso27001' | 'gdpr'
  | 'well-architected' | 'azure-benchmark' | 'gcp-scc'
  | 'nist-csf' | 'nist-800-53';

export interface CloudAsset {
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
  riskLevel: Severity;
  findingsCount: number;
  encryptionStatus: 'encrypted' | 'unencrypted' | 'partial' | 'unknown';
  publicAccess: boolean;
  metadata: Record<string, unknown>;
}

export interface CloudFinding {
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

export interface CloudConnector {
  id: string;
  name: string;
  provider: CloudProvider;
  status: 'connected' | 'disconnected' | 'error' | 'connecting';
  accountId: string;
  accountName: string;
  regions: string[];
  lastSync: string;
  assetCount: number;
  findingCount: number;
  featuresEnabled: string[];
  credentialsConfigured: boolean;
  autoDiscovery: boolean;
  scanSchedule: string;
}

export interface CISBenchmarkResult {
  provider: CloudProvider;
  benchmark: string;
  version: string;
  totalControls: number;
  passedControls: number;
  failedControls: number;
  manualControls: number;
  score: number;
  grade: string;
  categories: CISCategory[];
  lastAssessed: string;
}

export interface CISCategory {
  name: string;
  description: string;
  controls: number;
  passed: number;
  failed: number;
  score: number;
}

export interface DriftDetection {
  id: string;
  resourceType: string;
  resourceName: string;
  provider: CloudProvider;
  region: string;
  detectedAt: string;
  driftType: 'configuration' | 'compliance' | 'security' | 'drifted';
  expectedState: string;
  actualState: string;
  severity: Severity;
  status: 'new' | 'acknowledged' | 'remediating' | 'resolved';
}

// ============================================================================
// PROVIDER CONFIGURATIONS
// ============================================================================

const PROVIDER_CONFIG = {
  aws: {
    name: 'Amazon Web Services',
    shortName: 'AWS',
    color: '#FF9900',
    bgColor: '#FFF8E7',
    borderColor: '#FFB84D',
    textColor: '#7A4A00',
    icon: Cloud,
    services: ['IAM', 'S3', 'EC2', 'VPC', 'Lambda', 'RDS', 'EKS', 'CloudFront', 'Route53', 'WAF'],
    regions: ['us-east-1', 'us-west-2', 'eu-west-1', 'ap-southeast-1', 'ap-northeast-1', 'ca-central-1', 'sa-east-1', 'eu-central-1'],
    benchmarks: ['CIS Amazon Web Services Foundations Benchmark v3.0.0']
  },
  azure: {
    name: 'Microsoft Azure',
    shortName: 'Azure',
    color: '#0078D4',
    bgColor: '#E6F2FF',
    borderColor: '#4DA6FF',
    textColor: '#004080',
    icon: CloudRain,
    services: ['Azure AD', 'Storage Accounts', 'Virtual Machines', 'Key Vault', 'VNet', 'Functions', 'SQL DB', 'AKS', 'App Gateway', 'Firewall'],
    regions: ['eastus', 'westus2', 'westeurope', 'southeastasia', 'eastasia', 'canadacentral', 'brazilsouth', 'northeurope'],
    benchmarks: ['CIS Microsoft Azure Foundations Benchmark v2.0.0', 'Microsoft Cloud Security Benchmark v1.0']
  },
  gcp: {
    name: 'Google Cloud Platform',
    shortName: 'GCP',
    color: '#4285F4',
    bgColor: '#EBF0FE',
    borderColor: '#8AB4F8',
    textColor: '#1A56DB',
    icon: CloudSun,
    services: ['Cloud IAM', 'Cloud Storage', 'Compute Engine', 'VPC', 'Cloud Functions', 'Cloud SQL', 'GKE', 'Cloud CDN', 'Cloud DNS', 'Cloud Armor'],
    regions: ['us-central1', 'us-east1', 'europe-west1', 'asia-southeast1', 'asia-northeast1', 'australia-southeast1', 'me-west1', 'northamerica-northeast1'],
    benchmarks: ['CIS Google Cloud Platform Foundations Benchmark v2.0.0', 'GCP Security Command Center']
  }
};

const SEVERITY_CONFIG: Record<Severity, { label: string; color: string; bg: string; icon: React.ElementType }> = {
  critical: { label: 'Critical', color: '#DC2626', bg: '#FEE2E2', icon: AlertOctagon },
  high: { label: 'High', color: '#EA580C', bg: '#FFF7ED', icon: AlertTriangle },
  medium: { label: 'Medium', color: '#D97706', bg: '#FEF3C7', icon: AlertCircle },
  low: { label: 'Low', color: '#059669', bg: '#ECFDF5', icon: Info },
  info: { label: 'Info', color: '#6366F1', bg: '#EEF2FF', icon: CheckCircle2 }
};

const ASSET_TYPE_ICONS: Partial<Record<AssetType, React.ElementType>> = {
  ec2: Server, instance: Server, vm: Server,
  s3: HardDrive, storage: HardDrive, blob: HardDrive, bucket: HardDrive,
  rds: Database, database: Database, sql: Database,
  lambda: Zap, function: Zap,
  vpc: Network, network: Network, vnet: Network,
  iam: Users, role: Users, user: Users, 'service-account': Users,
  'load-balancer': Scale, lb: Scale,
  eks: Container, aks: Container, gke: Container, kubernetes: Container,
  cloudfront: Globe, cdn: Globe,
  'key-vault': Key, kms: Key, 'secrets-manager': Key,
  'security-group': Shield, nsg: Shield, firewall: Shield,
  'api-gateway': Route, 'api-management': Route,
  sqs: Inbox, queue: Inbox, pubsub: Inbox,
  sns: Bell, topic: Bell, notification: Bell,
  dynamodb: Database, cosmosdb: Database, firestore: Database,
  elasticache: Database, redis: Database, cache: Database,
  route53: Navigation, dns: Navigation,
  waf: ShieldAlert, shield: ShieldAlert,
  guardduty: Eye, 'security-center': Eye,
  config: FileText, policy: FileText,
  cloudtrail: History, monitor: Activity,
};

// ============================================================================
// MOCK DATA GENERATORS
// ============================================================================

function generateMockAssets(): CloudAsset[] {
  const providers: CloudProvider[] = ['aws', 'azure', 'gcp'];
  const assets: CloudAsset[] = [];
  
  // AWS Assets
  const awsAssets: Omit<CloudAsset, 'id'>[] = [
    { name: 'prod-web-server-01', provider: 'aws', type: 'ec2', region: 'us-east-1', accountId: '123456789012', status: 'active', tags: { Environment: 'Production', Team: 'Web' }, cost: 245.80, lastScanned: '2025-01-15T10:30:00Z', complianceScore: 85, riskLevel: 'medium', findingsCount: 3, encryptionStatus: 'encrypted', publicAccess: false, metadata: { instanceType: 't3.large', amiId: 'ami-0abc123def456' } },
    { name: 'app-data-bucket', provider: 'aws', type: 's3', region: 'us-west-2', accountId: '123456789012', status: 'active', tags: { Environment: 'Production', DataClassification: 'Confidential' }, cost: 89.50, lastScanned: '2025-01-15T09:15:00Z', complianceScore: 62, riskLevel: 'high', findingsCount: 5, encryptionStatus: 'unencrypted', publicAccess: true, metadata: { sizeGB: 500, objects: 125000 } },
    { name: 'prod-postgres-db', provider: 'aws', type: 'rds', region: 'us-east-1', accountId: '123456789012', status: 'active', tags: { Environment: 'Production', Tier: 'Database' }, cost: 890.00, lastScanned: '2025-01-15T11:00:00Z', complianceScore: 92, riskLevel: 'low', findingsCount: 1, encryptionStatus: 'encrypted', publicAccess: false, metadata: { engine: 'postgresql', version: '14.7', instanceClass: 'db.r5.2xlarge' } },
    { name: 'api-lambda-function', provider: 'aws', type: 'lambda', region: 'eu-west-1', accountId: '123456789012', status: 'active', tags: { Environment: 'Production', Service: 'API' }, cost: 34.20, lastScanned: '2025-01-15T08:45:00Z', complianceScore: 78, riskLevel: 'medium', findingsCount: 2, encryptionStatus: 'unknown', publicAccess: false, metadata: { runtime: 'nodejs18.x', memoryMB: 512, timeoutSec: 30 } },
    { name: 'main-vpc', provider: 'aws', type: 'vpc', region: 'us-east-1', accountId: '123456789012', status: 'active', tags: { Environment: 'Production', ManagedBy: 'Terraform' }, cost: 0, lastScanned: '2025-01-15T10:00:00Z', complianceScore: 95, riskLevel: 'low', findingsCount: 0, encryptionStatus: 'unknown', publicAccess: false, metadata: { cidrBlock: '10.0.0.0/16', subnets: 6 } },
    { name: 'admin-user-role', provider: 'aws', type: 'iam', region: 'global', accountId: '123456789012', status: 'active', tags: { Environment: 'Production', PrivilegeLevel: 'Elevated' }, cost: 0, lastScanned: '2025-01-15T11:30:00Z', complianceScore: 55, riskLevel: 'critical', findingsCount: 8, encryptionStatus: 'unknown', publicAccess: false, metadata: { policiesAttached: 5, lastUsedDays: 90 } },
    { name: 'prod-eks-cluster', provider: 'aws', type: 'eks', region: 'us-east-1', accountId: '123456789012', status: 'active', tags: { Environment: 'Production', Orchestrator: 'Kubernetes' }, cost: 1450.00, lastScanned: '2025-01-15T10:45:00Z', complianceScore: 72, riskLevel: 'medium', findingsCount: 4, encryptionStatus: 'encrypted', publicAccess: false, metadata: { version: '1.27', nodeGroups: 3, nodes: 12 } },
    { name: 'web-cdn-dist', provider: 'aws', type: 'cloudfront', region: 'global', accountId: '123456789012', status: 'active', tags: { Environment: 'Production', Type: 'CDN' }, cost: 156.70, lastScanned: '2025-01-15T09:30:00Z', complianceScore: 88, riskLevel: 'low', findingsCount: 1, encryptionStatus: 'encrypted', publicAccess: true, metadata: { sslProtocol: 'TLSv1.2_2021', origins: 2 } },
    { name: 'cache-cluster-01', provider: 'aws', type: 'elasticache', region: 'us-east-1', accountId: '123456789012', status: 'active', tags: { Environment: 'Production', Type: 'Redis' }, cost: 320.00, lastScanned: '2025-01-15T10:15:00Z', complianceScore: 82, riskLevel: 'medium', findingsCount: 2, encryptionStatus: 'encrypted', publicAccess: false, metadata: { engine: 'redis', version: '7.0', nodeType: 'cache.r6g.large' } },
    { name: 'alb-prod-web', provider: 'aws', type: 'load-balancer', region: 'us-east-1', accountId: '123456789012', status: 'active', tags: { Environment: 'Production', Type: 'Application' }, cost: 78.50, lastScanned: '2025-01-15T10:20:00Z', complianceScore: 90, riskLevel: 'low', findingsCount: 1, encryptionStatus: 'encrypted', publicAccess: true, metadata: { scheme: 'internet-facing', targets: 4 } },
  ];

  // Azure Assets
  const azureAssets: Omit<CloudAsset, 'id'>[] = [
    { name: 'prod-vm-web-01', provider: 'azure', type: 'vm', region: 'eastus', accountId: 'azure-sub-001', status: 'active', tags: { Environment: 'Production', Team: 'Web' }, cost: 312.40, lastScanned: '2025-01-15T10:25:00Z', complianceScore: 81, riskLevel: 'medium', findingsCount: 3, encryptionStatus: 'encrypted', publicAccess: false, metadata: { vmSize: 'Standard_D4s_v3', os: 'Ubuntu 22.04 LTS' } },
    { name: 'data-storage-acct', provider: 'azure', type: 'storage', region: 'eastus', accountId: 'azure-sub-001', status: 'active', tags: { Environment: 'Production', DataTier: 'Hot' }, cost: 234.60, lastScanned: '2025-01-15T09:40:00Z', complianceScore: 68, riskLevel: 'high', findingsCount: 4, encryptionStatus: 'encrypted', publicAccess: false, metadata: { replication: 'GRS', accessTier: 'Hot', capacityTB: 5 } },
    { name: 'prod-sql-db-01', provider: 'azure', type: 'database', region: 'eastus', accountId: 'azure-sub-001', status: 'active', tags: { Environment: 'Production', Tier: 'Business Critical' }, cost: 1245.00, lastScanned: '2025-01-15T11:05:00Z', complianceScore: 94, riskLevel: 'low', findingsCount: 1, encryptionStatus: 'encrypted', publicAccess: false, metadata: { edition: 'Business Critical', computeGen: 'Gen5', vCores: 8 } },
    { name: 'main-keyvault', provider: 'azure', type: 'key-vault', region: 'eastus', accountId: 'azure-sub-001', status: 'active', tags: { Environment: 'Production', Classification: 'Secrets' }, cost: 0, lastScanned: '2025-01-15T10:50:00Z', complianceScore: 88, riskLevel: 'low', findingsCount: 2, encryptionStatus: 'encrypted', publicAccess: false, metadata: { secretsCount: 24, softDelete: true, purgeProtection: true } },
    { name: 'corp-vnet-01', provider: 'azure', type: 'vnet', region: 'eastus', accountId: 'azure-sub-001', status: 'active', tags: { Environment: 'Production', ManagedBy: 'Bicep' }, cost: 0, lastScanned: '2025-01-15T10:10:00Z', complianceScore: 92, riskLevel: 'low', findingsCount: 1, encryptionStatus: 'unknown', publicAccess: false, metadata: { addressSpace: '10.1.0.0/16', subnets: 8 } },
    { name: 'api-func-app', provider: 'azure', type: 'function', region: 'eastus', accountId: 'azure-sub-001', status: 'active', tags: { Environment: 'Production', Runtime: 'Node.js' }, cost: 28.90, lastScanned: '2025-01-15T08:55:00Z', complianceScore: 76, riskLevel: 'medium', findingsCount: 2, encryptionStatus: 'unknown', publicAccess: false, metadata: { runtime: 'node', version: '18', plan: 'Consumption' } },
    { name: 'prod-aks-cluster', provider: 'azure', type: 'aks', region: 'eastus', accountId: 'azure-sub-001', status: 'active', tags: { Environment: 'Production', Orchestrator: 'Kubernetes' }, cost: 1680.00, lastScanned: '2025-01-15T10:35:00Z', complianceScore: 74, riskLevel: 'medium', findingsCount: 3, encryptionStatus: 'encrypted', publicAccess: false, metadata: { version: '1.27', nodePoolCount: 3, nodes: 9 } },
    { name: 'nsg-prod-web', provider: 'azure', type: 'nsg', region: 'eastus', accountId: 'azure-sub-001', status: 'active', tags: { Environment: 'Production', Type: 'Security' }, cost: 0, lastScanned: '2025-01-15T10:00:00Z', complianceScore: 86, riskLevel: 'medium', findingsCount: 2, encryptionStatus: 'unknown', publicAccess: false, metadata: { rulesCount: 24, associatedSubnets: 4 } },
    { name: 'app-gateway-01', provider: 'azure', type: 'load-balancer', region: 'eastus', accountId: 'azure-sub-001', status: 'active', tags: { Environment: 'Production', Type: 'Application Gateway' }, cost: 198.50, lastScanned: '2025-01-15T09:50:00Z', complianceScore: 89, riskLevel: 'low', findingsCount: 1, encryptionStatus: 'encrypted', publicAccess: true, metadata: { tier: 'Standard_v2', instances: 2, wafEnabled: true } },
    { name: 'cosmosdb-prod', provider: 'azure', type: 'cosmosdb', region: 'eastus', accountId: 'azure-sub-001', status: 'active', tags: { Environment: 'Production', Api: 'MongoDB' }, cost: 567.80, lastScanned: '2025-01-15T10:40:00Z', complianceScore: 91, riskLevel: 'low', findingsCount: 1, encryptionStatus: 'encrypted', publicAccess: false, metadata: { api: 'MongoDB', consistency: 'Session', ru: 10000 } },
  ];

  // GCP Assets
  const gcpAssets: Omit<CloudAsset, 'id'>[] = [
    { name: 'prod-vm-instance-01', provider: 'gcp', type: 'compute', region: 'us-central1', accountId: 'gcp-project-001', status: 'active', tags: { environment: 'production', team: 'backend' }, cost: 278.90, lastScanned: '2025-01-15T10:20:00Z', complianceScore: 83, riskLevel: 'medium', findingsCount: 2, encryptionStatus: 'encrypted', publicAccess: false, metadata: { machineType: 'e2-standard-4', image: 'ubuntu-2204-jammy' } },
    { name: 'data-storage-bucket', provider: 'gcp', type: 'storage', region: 'us-central1', accountId: 'gcp-project-001', status: 'active', tags: { environment: 'production', classification: 'pii' }, cost: 112.30, lastScanned: '2025-01-15T09:35:00Z', complianceScore: 58, riskLevel: 'high', findingsCount: 6, encryptionStatus: 'encrypted', publicAccess: true, metadata: { storageClass: 'STANDARD', location: 'US', sizeGB: 250 } },
    { name: 'prod-cloudsql-01', provider: 'gcp', type: 'database', region: 'us-central1', accountId: 'gcp-project-001', status: 'active', tags: { environment: 'production', tier: 'production' }, cost: 978.50, lastScanned: '2025-01-15T11:10:00Z', complianceScore: 93, riskLevel: 'low', findingsCount: 1, encryptionStatus: 'encrypted', publicAccess: false, metadata: { databaseVersion: 'POSTGRES_14', tier: 'db-custom-4-16384', haEnabled: true } },
    { name: 'api-cloud-function', provider: 'gcp', type: 'function', region: 'us-central1', accountId: 'gcp-project-001', status: 'active', tags: { environment: 'production', service: 'api' }, cost: 22.40, lastScanned: '2025-01-15T08:50:00Z', complianceScore: 79, riskLevel: 'medium', findingsCount: 2, encryptionStatus: 'unknown', publicAccess: false, metadata: { runtime: 'nodejs18', entryPoint: 'handler', memoryMB: 256 } },
    { name: 'default-vpc-network', provider: 'gcp', type: 'vpc', region: 'global', accountId: 'gcp-project-001', status: 'active', tags: { environment: 'production', managedby: 'terraform' }, cost: 0, lastScanned: '2025-01-15T10:05:00Z', complianceScore: 94, riskLevel: 'low', findingsCount: 0, encryptionStatus: 'unknown', publicAccess: false, metadata: { autoCreateSubnetworks: false, subnetCount: 4 } },
    { name: 'admin-sa-account', provider: 'gcp', type: 'service-account', region: 'global', accountId: 'gcp-project-001', status: 'active', tags: { environment: 'production', privilege: 'elevated' }, cost: 0, lastScanned: '2025-01-15T11:25:00Z', complianceScore: 52, riskLevel: 'critical', findingsCount: 9, encryptionStatus: 'unknown', publicAccess: false, metadata: { rolesAssigned: 4, keyAgeDays: 180 } },
    { name: 'prod-gke-cluster', provider: 'gcp', type: 'gke', region: 'us-central1', accountId: 'gcp-project-001', status: 'active', tags: { environment: 'production', orchestrator: 'kubernetes' }, cost: 1320.00, lastScanned: '2025-01-15T10:42:00Z', complianceScore: 71, riskLevel: 'medium', findingsCount: 4, encryptionStatus: 'encrypted', publicAccess: false, metadata: { version: '1.27', nodePools: 2, nodes: 8 } },
    { name: 'cloud-kms-keyring', provider: 'gcp', type: 'kms', region: 'us-central1', accountId: 'gcp-project-001', status: 'active', tags: { environment: 'production', classification: 'crypto' }, cost: 0, lastScanned: '2025-01-15T10:48:00Z', complianceScore: 96, riskLevel: 'low', findingsCount: 0, encryptionStatus: 'encrypted', publicAccess: false, metadata: { keysCount: 12, rotationPeriod: '90d', protectionLevel: 'HSM' } },
    { name: 'cloud-firewall-rule', provider: 'gcp', type: 'firewall', region: 'global', accountId: 'gcp-project-001', status: 'active', tags: { environment: 'production', type: 'security' }, cost: 0, lastScanned: '2025-01-15T09:58:00Z', complianceScore: 84, riskLevel: 'medium', findingsCount: 2, encryptionStatus: 'unknown', publicAccess: false, metadata: { rulesCount: 32, direction: 'INGRESS', logEnabled: true } },
    { name: 'cloud-loadbalancer', provider: 'gcp', type: 'load-balancer', region: 'global', accountId: 'gcp-project-001', status: 'active', tags: { environment: 'production', type: 'external' }, cost: 189.30, lastScanned: '2025-01-15T09:45:00Z', complianceScore: 87, riskLevel: 'low', findingsCount: 1, encryptionStatus: 'encrypted', publicAccess: true, metadata: { loadBalancingScheme: 'EXTERNAL_MANAGED', backendServices: 3 } },
  ];

  [...awsAssets, ...azureAssets, ...gcpAssets].forEach((asset, index) => {
    assets.push({ ...asset, id: `${asset.provider}-${asset.type}-${index + 1}` });
  });

  return assets;
}

function generateMockFindings(): CloudFinding[] {
  return [
    // AWS Findings
    { id: 'f-aws-001', title: 'Public S3 Bucket Detected', description: 'S3 bucket "app-data-bucket" has public read access enabled via bucket policy and ACL settings.', provider: 'aws', severity: 'critical', category: 'Storage Exposure', assetId: 'aws-s3-2', assetName: 'app-data-bucket', assetType: 's3', region: 'us-west-2', status: 'open', cisBenchmark: 'CIS AWS 2.1.1', remediation: 'Remove public access through S3 Public Access settings and update bucket policy to restrict access to specific principals.', complianceFrameworks: ['cis-aws', 'hipaa', 'pci-dss'], firstDetected: '2025-01-10T08:00:00Z', lastDetected: '2025-01-15T09:15:00Z', riskScore: 95, affectedResources: 1 },
    { id: 'f-aws-002', title: 'IAM Role with Overly Permissive Policy', description: 'Role "admin-user-role" has AdministratorAccess-like permissions attached to multiple services.', provider: 'aws', severity: 'critical', category: 'IAM Misconfiguration', assetId: 'aws-iam-6', assetName: 'admin-user-role', assetType: 'iam', region: 'global', status: 'open', cisBenchmark: 'CIS AWS 1.16', remediation: 'Apply least privilege principle by restricting IAM policies to only required actions and resources.', complianceFrameworks: ['cis-aws', 'hipaa', 'pci-dss', 'soc2'], firstDetected: '2025-01-08T06:00:00Z', lastDetected: '2025-01-15T11:30:00Z', riskScore: 92, affectedResources: 1 },
    { id: 'f-aws-003', title: 'RDS Instance Missing Encryption at Rest', description: 'RDS instance does not have encryption at rest enabled for data volumes.', provider: 'aws', severity: 'high', category: 'Data Protection', assetId: 'aws-rds-3', assetName: 'prod-postgres-db', assetType: 'rds', region: 'us-east-1', status: 'acknowledged', cisBenchmark: 'CIS AWS 4.1', remediation: 'Enable encryption at rest for RDS instance. Note this requires snapshot restoration for existing instances.', complianceFrameworks: ['cis-aws', 'hipaa', 'pci-dss', 'gdpr'], firstDetected: '2025-01-12T10:00:00Z', lastDetected: '2025-01-15T11:00:00Z', riskScore: 78, affectedResources: 1 },
    { id: 'f-aws-004', title: 'Security Group Allows SSH/RDP from Internet', description: 'Security group associated with EC2 instance allows inbound SSH (port 22) from 0.0.0.0/0.', provider: 'aws', severity: 'high', category: 'Network Security', assetId: 'aws-ec2-1', assetName: 'prod-web-server-01', assetType: 'ec2', region: 'us-east-1', status: 'open', cisBenchmark: 'CIS AWS 5.2', remediation: 'Restrict security group ingress rules to specific IP ranges or use AWS Systems Manager Session Manager.', complianceFrameworks: ['cis-aws', 'pci-dss'], firstDetected: '2025-01-11T14:00:00Z', lastDetected: '2025-01-15T10:30:00Z', riskScore: 75, affectedResources: 2 },
    { id: 'f-aws-005', title: 'Lambda Function Without VPC Configuration', description: 'Lambda function is not configured to run within a VPC, potentially exposing it to direct internet access.', provider: 'aws', severity: 'medium', category: 'Network Isolation', assetId: 'aws-lambda-4', assetName: 'api-lambda-function', assetType: 'lambda', region: 'eu-west-1', status: 'open', cisBenchmark: 'CIS AWS 4.3', remediation: 'Configure Lambda function to use VPC with appropriate security groups and no outbound internet access if not required.', complianceFrameworks: ['cis-aws'], firstDetected: '2025-01-13T09:00:00Z', lastDetected: '2025-01-15T08:45:00Z', riskScore: 58, affectedResources: 1 },
    
    // Azure Findings
    { id: 'f-az-001', title: 'Storage Account Allows Blob Public Access', description: 'Storage account "data-storage-acct" has AllowBlobPublicAccess set to true.', provider: 'azure', severity: 'critical', category: 'Storage Exposure', assetId: 'azure-storage-2', assetName: 'data-storage-acct', assetType: 'storage', region: 'eastus', status: 'open', cisBenchmark: 'CIS Azure 2.1.1', remediation: 'Set AllowBlobPublicAccess to false on storage account configuration.', complianceFrameworks: ['cis-azure', 'hipaa', 'pci-dss'], firstDetected: '2025-01-09T07:00:00Z', lastDetected: '2025-01-15T09:40:00Z', riskScore: 94, affectedResources: 1 },
    { id: 'f-az-002', title: 'Key Vault Soft Delete Not Enabled', description: 'Key Vault does not have soft delete protection enabled, making recovery of deleted secrets impossible.', provider: 'azure', severity: 'high', category: 'Secret Management', assetId: 'azure-key-vault-4', assetName: 'main-keyvault', assetType: 'key-vault', region: 'eastus', status: 'resolved', cisBenchmark: 'CIS Azure 3.1', remediation: 'Enable soft delete and purge protection on Key Vault properties.', complianceFrameworks: ['cis-azure', 'hipaa', 'pci-dss'], firstDetected: '2025-01-07T11:00:00Z', lastDetected: '2025-01-14T16:00:00Z', riskScore: 72, affectedResources: 1 },
    { id: 'f-az-003', title: 'NSG Rule Allows All Inbound Traffic', description: 'Network Security Group contains rule allowing all traffic (0.0.0.0/0) on port 3389 (RDP).', provider: 'azure', severity: 'high', category: 'Network Security', assetId: 'azure-nsg-8', assetName: 'nsg-prod-web', assetType: 'nsg', region: 'eastus', status: 'open', cisBenchmark: 'CIS Azure 6.1', remediation: 'Restrict NSG rules to specific source IP ranges or use Azure Bastion for remote access.', complianceFrameworks: ['cis-azure', 'pci-dss'], firstDetected: '2025-01-10T13:00:00Z', lastDetected: '2025-01-15T10:00:00Z', riskScore: 76, affectedResources: 1 },
    { id: 'f-az-004', title: 'SQL Database Auditing Disabled', description: 'Azure SQL database does not have auditing enabled for tracking data access and modifications.', provider: 'azure', severity: 'medium', category: 'Audit Logging', assetId: 'azure-database-3', assetName: 'prod-sql-db-01', assetType: 'database', region: 'eastus', status: 'acknowledged', cisBenchmark: 'CIS Azure 4.2', remediation: 'Enable SQL auditing and configure retention period according to compliance requirements.', complianceFrameworks: ['cis-azure', 'hipaa', 'pci-dss', 'soc2'], firstDetected: '2025-01-12T15:00:00Z', lastDetected: '2025-01-15T11:05:00Z', riskScore: 62, affectedResources: 1 },
    { id: 'f-az-005', title: 'VM Disk Encryption Not Enabled', description: 'Virtual Machine does not have Azure Disk Encryption (ADE) enabled for OS and data disks.', provider: 'azure', severity: 'high', category: 'Data Protection', assetId: 'azure-vm-1', assetName: 'prod-vm-web-01', assetType: 'vm', region: 'eastus', status: 'open', cisBenchmark: 'CIS Azure 2.2.1', remediation: 'Enable Azure Disk Encryption using Key Vault integration.', complianceFrameworks: ['cis-azure', 'hipaa', 'gdpr'], firstDetected: '2025-01-11T09:00:00Z', lastDetected: '2025-01-15T10:25:00Z', riskScore: 74, affectedResources: 1 },

    // GCP Findings
    { id: 'f-gcp-001', title: 'Cloud Storage Bucket Public Access', description: 'GCS bucket "data-storage-bucket" has allUsers or allAuthenticatedUsers permission granting read access.', provider: 'gcp', severity: 'critical', category: 'Storage Exposure', assetId: 'gcp-storage-2', assetName: 'data-storage-bucket', assetType: 'storage', region: 'us-central1', status: 'open', cisBenchmark: 'CIS GCP 3.1', remediation: 'Remove public access by updating IAM bindings and uniform bucket-level access settings.', complianceFrameworks: ['cis-gcp', 'hipaa', 'pci-dss'], firstDetected: '2025-01-08T08:00:00Z', lastDetected: '2025-01-15T09:35:00Z', riskScore: 96, affectedResources: 1 },
    { id: 'f-gcp-002', title: 'Service Account Key Expiration Not Set', description: 'Service Account user-managed key is older than 90 days without rotation policy.', provider: 'gcp', severity: 'critical', category: 'Credential Management', assetId: 'gcp-service-account-6', assetName: 'admin-sa-account', assetType: 'service-account', region: 'global', status: 'open', cisBenchmark: 'CIS GCP 1.4', remediation: 'Rotate service account key immediately and implement automated key rotation using external secret management.', complianceFrameworks: ['cis-gcp', 'hipaa', 'pci-dss', 'soc2'], firstDetected: '2025-01-06T10:00:00Z', lastDetected: '2025-01-15T11:25:00Z', riskScore: 98, affectedResources: 1 },
    { id: 'f-gcp-003', title: 'Firewall Rule Allows All Traffic', description: 'VPC firewall rule allows ingress from 0.0.0.0/0 on all ports to all instances.', provider: 'gcp', severity: 'high', category: 'Network Security', assetId: 'gcp-firewall-9', assetName: 'cloud-firewall-rule', assetType: 'firewall', region: 'global', status: 'open', cisBenchmark: 'CIS GCP 5.1', remediation: 'Restrict firewall rules to specific source ranges and required ports only.', complianceFrameworks: ['cis-gcp', 'pci-dss'], firstDetected: '2025-01-10T12:00:00Z', lastDetected: '2025-01-15T09:58:00Z', riskScore: 79, affectedResources: 3 },
    { id: 'f-gcp-004', title: 'Cloud SQL Instance No SSL Enforcement', description: 'Cloud SQL instance does not require SSL/TLS connections for database clients.', provider: 'gcp', severity: 'high', category: 'Data Protection', assetId: 'gcp-database-3', assetName: 'prod-cloudsql-01', assetType: 'database', region: 'us-central1', status: 'acknowledged', cisBenchmark: 'CIS GCP 6.1', remediation: 'Enable requireSSL flag on Cloud SQL instance configuration.', complianceFrameworks: ['cis-gcp', 'hipaa', 'pci-dss'], firstDetected: '2025-01-11T14:00:00Z', lastDetected: '2025-01-15T11:10:00Z', riskScore: 73, affectedResources: 1 },
    { id: 'f-gcp-005', title: 'Compute Instance Serial Port Enabled', description: 'Compute Engine instance has serial port output enabled, potentially exposing sensitive boot logs.', provider: 'gcp', severity: 'low', category: 'Information Disclosure', assetId: 'gcp-compute-1', assetName: 'prod-vm-instance-01', assetType: 'compute', region: 'us-central1', status: 'open', cisBenchmark: 'CIS GCP 4.1', remediation: 'Disable serial port output on compute instance metadata.', complianceFrameworks: ['cis-gcp'], firstDetected: '2025-01-13T11:00:00Z', lastDetected: '2025-01-15T10:20:00Z', riskScore: 35, affectedResources: 1 },
  ];
}

function generateMockConnectors(): CloudConnector[] {
  return [
    {
      id: 'conn-aws-001',
      name: 'Production AWS Account',
      provider: 'aws',
      status: 'connected',
      accountId: '123456789012',
      accountName: 'securiti-prod',
      regions: ['us-east-1', 'us-west-2', 'eu-west-1'],
      lastSync: '2025-01-15T11:30:00Z',
      assetCount: 10,
      findingCount: 19,
      featuresEnabled: ['asset-discovery', 'config-compliance', 'iam-analysis', 'network-scanning'],
      credentialsConfigured: true,
      autoDiscovery: true,
      scanSchedule: '0 */6 * * *'
    },
    {
      id: 'conn-az-001',
      name: 'Enterprise Azure Subscription',
      provider: 'azure',
      status: 'connected',
      accountId: 'azure-sub-001',
      accountName: 'Enterprise-Prod',
      regions: ['eastus', 'westus2', 'westeurope'],
      lastSync: '2025-01-15T11:25:00Z',
      assetCount: 10,
      findingCount: 13,
      featuresEnabled: ['asset-discovery', 'config-compliance', 'security-center-integration'],
      credentialsConfigured: true,
      autoDiscovery: true,
      scanSchedule: '0 */4 * * *'
    },
    {
      id: 'conn-gcp-001',
      name: 'GCP Production Project',
      provider: 'gcp',
      status: 'connected',
      accountId: 'gcp-project-001',
      accountName: 'securiti-prod-gcp',
      regions: ['us-central1', 'us-east1', 'europe-west1'],
      lastSync: '2025-01-15T11:20:00Z',
      assetCount: 10,
      findingCount: 17,
      featuresEnabled: ['asset-discovery', 'config-compliance', 'scc-integration', 'iam-analysis'],
      credentialsConfigured: true,
      autoDiscovery: true,
      scanSchedule: '0 */6 * * *'
    },
    {
      id: 'conn-aws-002',
      name: 'Staging AWS Account',
      provider: 'aws',
      status: 'disconnected',
      accountId: '210987654321',
      accountName: 'securiti-staging',
      regions: ['us-east-1'],
      lastSync: '2025-01-10T08:00:00Z',
      assetCount: 0,
      findingCount: 0,
      featuresEnabled: [],
      credentialsConfigured: false,
      autoDiscovery: false,
      scanSchedule: ''
    }
  ];
}

function generateMockCISResults(): CISBenchmarkResult[] {
  return [
    {
      provider: 'aws',
      benchmark: 'CIS Amazon Web Services Foundations Benchmark',
      version: '3.0.0',
      totalControls: 98,
      passedControls: 72,
      failedControls: 18,
      manualControls: 8,
      score: 73,
      grade: 'C+',
      categories: [
        { name: 'Identity and Access Management', description: 'IAM configuration best practices', controls: 20, passed: 16, failed: 3, score: 80 },
        { name: 'Logging and Monitoring', description: 'CloudTrail and CloudWatch configuration', controls: 15, passed: 12, failed: 2, score: 80 },
        { name: 'Networking', description: 'VPC and security group configuration', controls: 18, passed: 13, failed: 4, score: 72 },
        { name: 'Storage', description: 'S3 and EBS security configuration', controls: 12, passed: 8, failed: 4, score: 67 },
        { name: 'Database Services', description: 'RDS and DynamoDB security', controls: 15, passed: 11, failed: 3, score: 73 },
        { name: 'Compute Services', description: 'EC2 and Lambda security', controls: 18, passed: 12, failed: 2, score: 67 }
      ],
      lastAssessed: '2025-01-15T11:30:00Z'
    },
    {
      provider: 'azure',
      benchmark: 'CIS Microsoft Azure Foundations Benchmark',
      version: '2.0.0',
      totalControls: 85,
      passedControls: 65,
      failedControls: 14,
      manualControls: 6,
      score: 76,
      grade: 'B-',
      categories: [
        { name: 'Identity and Access Management', description: 'Azure AD and RBAC configuration', controls: 18, passed: 15, failed: 2, score: 83 },
        { name: 'Storage Accounts', description: 'Storage security and access control', controls: 14, passed: 10, failed: 3, score: 71 },
        { name: 'Network Security', description: 'NSG and VNet configuration', controls: 16, passed: 12, failed: 3, score: 75 },
        { name: 'Database Services', description: 'SQL and Cosmos DB security', controls: 12, passed: 10, failed: 1, score: 83 },
        { name: 'Logging and Monitoring', description: 'Monitor and Log Analytics', controls: 13, passed: 9, failed: 3, score: 69 },
        { name: 'Other Services', description: 'Key Vault, Functions, etc.', controls: 12, passed: 9, failed: 2, score: 75 }
      ],
      lastAssessed: '2025-01-15T11:25:00Z'
    },
    {
      provider: 'gcp',
      benchmark: 'CIS Google Cloud Platform Foundations Benchmark',
      version: '2.0.0',
      totalControls: 72,
      passedControls: 52,
      failedControls: 15,
      manualControls: 5,
      score: 72,
      grade: 'C+',
      categories: [
        { name: 'Identity and Access Management', description: 'Cloud IAM and SA configuration', controls: 16, passed: 11, failed: 4, score: 69 },
        { name: 'Project and Organization', description: 'Project-level security settings', controls: 10, passed: 8, failed: 1, score: 80 },
        { name: 'Virtual Networks', description: 'VPC and firewall configuration', controls: 14, passed: 10, failed: 3, score: 71 },
        { name: 'Compute Engine', description: 'VM and instance security', controls: 12, passed: 8, failed: 3, score: 67 },
        { name: 'Storage and Databases', description: 'GCS and Cloud SQL security', controls: 12, passed: 9, failed: 3, score: 75 },
        { name: 'Logging and Monitoring', description: 'Cloud Logging and Monitoring', controls: 8, passed: 6, failed: 1, score: 75 }
      ],
      lastAssessed: '2025-01-15T11:20:00Z'
    }
  ];
}

function generateMockDrift(): DriftDetection[] {
  return [
    {
      id: 'drift-001',
      resourceType: 'AWS::S3::BucketPolicy',
      resourceName: 'app-data-bucket',
      provider: 'aws',
      region: 'us-west-2',
      detectedAt: '2025-01-15T02:15:00Z',
      driftType: 'configuration',
      expectedState: '{"Effect":"Deny","Principal":"*","Action":"s3:*","Condition":{"StringNotEquals":{"aws:PrincipalArn":"arn:aws:iam::123456789012:role/Admin"}}}',
      actualState: '{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*"}',
      severity: 'critical',
      status: 'new'
    },
    {
      id: 'drift-002',
      resourceType: 'AWS::IAM::ManagedPolicy',
      resourceName: 'admin-user-role',
      provider: 'aws',
      region: 'global',
      detectedAt: '2025-01-14T18:30:00Z',
      driftType: 'security',
      expectedState: '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:ListBucket"],"Resource":"arn:aws:s3:::restricted/*"}]}',
      actualState: '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}',
      severity: 'critical',
      status: 'new'
    },
    {
      id: 'drift-003',
      resourceType: 'Azure::Storage::StorageAccount',
      resourceName: 'data-storage-acct',
      provider: 'azure',
      region: 'eastus',
      detectedAt: '2025-01-15T04:45:00Z',
      driftType: 'configuration',
      expectedState: '{"allowBlobPublicAccess":false,"minimumTlsVersion":"TLS1_2"}',
      actualState: '{"allowBlobPublicAccess":true,"minimumTlsVersion":"TLS1_0"}',
      severity: 'high',
      status: 'acknowledged'
    },
    {
      id: 'drift-004',
      resourceType: 'GCP::Storage::Bucket',
      resourceName: 'data-storage-bucket',
      provider: 'gcp',
      region: 'us-central1',
      detectedAt: '2025-01-15T03:20:00Z',
      driftType: 'compliance',
      expectedState: '{"uniformBucketLevelAccess":{"enabled":true},"publicAccessPrevention":"enforced"}',
      actualState: '{"uniformBucketLevelAccess":{"enabled":false},"publicAccessPrevention":"inherited"}',
      severity: 'critical',
      status: 'new'
    },
    {
      id: 'drift-005',
      resourceType: 'AWS::EC2::SecurityGroupIngress',
      resourceName: 'prod-web-server-01-sg',
      provider: 'aws',
      region: 'us-east-1',
      detectedAt: '2025-01-14T22:10:00Z',
      driftType: 'drifted',
      expectedState: '{"IpProtocol":"tcp","FromPort":22,"ToPort":22,"IpRanges":[{"CidrIp":"10.0.0.0/8"}]}',
      actualState: '{"IpProtocol":"tcp","FromPort":22,"ToPort":22,"IpRanges":[{"CidrIp":"0.0.0.0/0"}]}',
      severity: 'high',
      status: 'new'
    }
  ];
}

// ============================================================================
// HELPER COMPONENTS
// ============================================================================

interface ProviderBadgeProps {
  provider: CloudProvider;
  showName?: boolean;
  size?: 'sm' | 'md' | 'lg';
}

function ProviderBadge({ provider, showName = true, size = 'sm' }: ProviderBadgeProps) {
  const config = PROVIDER_CONFIG[provider];
  const IconComponent = config.icon;
  
  const sizeClasses = {
    sm: 'text-xs px-1.5 py-0.5 gap-1',
    md: 'text-sm px-2 py-1 gap-1.5',
    lg: 'text-base px-3 py-1.5 gap-2'
  };
  
  const iconSizes = {
    sm: 'h-3 w-3',
    md: 'h-4 w-4',
    lg: 'h-5 w-5'
  };

  if (provider === 'all') {
    return (
      <Badge variant="outline" className={`${sizeClasses[size]} border-gray-300`}>
        <Cloud className={iconSizes[size]} />
        {showName && <span>All Clouds</span>}
      </Badge>
    );
  }

  return (
    <Badge 
      className={`${sizeClasses[size]}`}
      style={{ 
        backgroundColor: config.bgColor, 
        color: config.textColor,
        border: `1px solid ${config.borderColor}`
      }}
    >
      <IconComponent className={iconSizes[size]} style={{ color: config.color }} />
      {showName && <span>{config.shortName}</span>}
    </Badge>
  );
}

interface SeverityBadgeProps {
  severity: Severity;
  showLabel?: boolean;
}

function SeverityBadge({ severity, showLabel = true }: SeverityBadgeProps) {
  const config = SEVERITY_CONFIG[severity];
  const IconComponent = config.icon;

  return (
    <Badge 
      variant="outline" 
      className="gap-1"
      style={{ 
        backgroundColor: config.bg, 
        color: config.color,
        borderColor: config.color
      }}
    >
      <IconComponent className="h-3 w-3" />
      {showLabel && <span>{config.label}</span>}
    </Badge>
  );
}

interface StatusBadgeProps {
  status: string;
}

function StatusBadge({ status }: StatusBadgeProps) {
  const statusConfig: Record<string, { color: string; bg: string; icon: React.ElementType; label: string }> = {
    active: { color: '#059669', bg: '#ECFDF5', icon: CheckCircle2, label: 'Active' },
    inactive: { color: '#6B7280', bg: '#F3F4F6', icon: XCircle, label: 'Inactive' },
    error: { color: '#DC2626', bg: '#FEE2E2', icon: XCircle, label: 'Error' },
    pending: { color: '#D97706', bg: '#FEF3C7', icon: Clock, label: 'Pending' },
    connected: { color: '#059669', bg: '#ECFDF5', icon: Plug, label: 'Connected' },
    disconnected: { color: '#6B7280', bg: '#F3F4F6', icon: Unplug, label: 'Disconnected' },
    connecting: { color: '#D97706', bg: '#FEF3C7', icon: Loader2, label: 'Connecting' },
    open: { color: '#DC2626', bg: '#FEE2E2', icon: AlertCircle, label: 'Open' },
    acknowledged: { color: '#D97706', bg: '#FEF3C7', icon: AlertTriangle, label: 'Acknowledged' },
    resolved: { color: '#059669', bg: '#ECFDF5', icon: CheckCircle2, label: 'Resolved' },
    suppressed: { color: '#6B7280', bg: '#F3F4F6', icon: Ban, label: 'Suppressed' },
    'false-positive': { color: '#6366F1', bg: '#EEF2FF', icon: Info, label: 'False Positive' },
    new: { color: '#DC2626', bg: '#FEE2E2', icon: Sparkles, label: 'New' },
    remediating: { color: '#D97706', bg: '#FEF3C7', icon: Loader2, label: 'Remediating' }
  };

  const config = statusConfig[status] || { color: '#6B7280', bg: '#F3F4F6', icon: Info, label: status };
  const IconComponent = config.icon;

  return (
    <Badge 
      variant="outline" 
      className="gap-1 capitalize"
      style={{ backgroundColor: config.bg, color: config.color, borderColor: config.color }}
    >
      <IconComponent className="h-3 w-3" />
      <span>{config.label}</span>
    </Badge>
  );
}

interface ScoreIndicatorProps {
  score: number;
  size?: 'sm' | 'md' | 'lg';
  showGrade?: boolean;
}

function ScoreIndicator({ score, size = 'md', showGrade = true }: ScoreIndicatorProps) {
  let grade = 'F';
  let color = '#DC2626';
  
  if (score >= 95) { grade = 'A+'; color = '#059669'; }
  else if (score >= 90) { grade = 'A'; color: '#059669'; }
  else if (score >= 85) { grade = 'A-'; color: '#059669'; }
  else if (score >= 80) { grade: 'B+'; color: '#0891B2'; }
  else if (score >= 75) { grade = 'B'; color: '#0891B2'; }
  else if (score >= 70) { grade = 'B-'; color: '#D97706'; }
  else if (score >= 65) { grade = 'C+'; color: '#D97706'; }
  else if (score >= 60) { grade = 'C'; color: '#EA580C'; }
  else if (score >= 55) { grade = 'C-'; color: '#EA580C'; }
  else if (score >= 50) { grade = 'D'; color: '#DC2626'; }

  const sizes = {
    sm: { circle: 'w-8 h-8 text-xs', text: 'text-sm' },
    md: { circle: 'w-12 h-12 text-lg', text: 'text-xl' },
    lg: { circle: 'w-16 h-16 text-2xl', text: 'text-3xl' }
  };

  return (
    <div className="flex items-center gap-2">
      <div 
        className={`rounded-full flex items-center justify-center font-bold ${sizes[size].circle}`}
        style={{ backgroundColor: `${color}20`, color }}
      >
        {score}
      </div>
      {showGrade && (
        <div className="flex flex-col">
          <span className={`font-bold ${sizes[size].text}`} style={{ color }}>{grade}</span>
          <span className="text-xs text-muted-foreground">Score</span>
        </div>
      )}
    </div>
  );
}

// ============================================================================
// MAIN COMPONENT
// ============================================================================

export function CloudSecurity() {
  // State
  const [activeTab, setActiveTab] = useState('overview');
  const [selectedProvider, setSelectedProvider] = useState<CloudProvider>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [typeFilter, setTypeFilter] = useState<string>('all');
  const [isLoading, setIsLoading] = useState(false);
  const [assets, setAssets] = useState<CloudAsset[]>([]);
  const [findings, setFindings] = useState<CloudFinding[]>([]);
  const [connectors, setConnectors] = useState<CloudConnector[]>([]);
  const [cisResults, setCisResults] = useState<CISBenchmarkResult[]>([]);
  const [driftItems, setDriftItems] = useState<DriftDetection[]>([]);
  const [selectedAsset, setSelectedAsset] = useState<CloudAsset | null>(null);
  const [selectedFinding, setSelectedFinding] = useState<CloudFinding | null>(null);
  const [showConnectDialog, setShowConnectDialog] = useState(false);

  // Load mock data
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- Simulating async data loading
    setIsLoading(true);
    setTimeout(() => {
      setAssets(generateMockAssets());
      setFindings(generateMockFindings());
      setConnectors(generateMockConnectors());
      setCisResults(generateMockCISResults());
      setDriftItems(generateMockDrift());
      setIsLoading(false);
    }, 800);
  }, []);

  // Filtered data
  const filteredAssets = useMemo(() => {
    return assets.filter(asset => {
      const matchesProvider = selectedProvider === 'all' || asset.provider === selectedProvider;
      const matchesSearch = searchQuery === '' || 
        asset.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
        asset.type.toLowerCase().includes(searchQuery.toLowerCase()) ||
        asset.region.toLowerCase().includes(searchQuery.toLowerCase());
      const matchesType = typeFilter === 'all' || asset.type === typeFilter;
      return matchesProvider && matchesSearch && matchesType;
    });
  }, [assets, selectedProvider, searchQuery, typeFilter]);

  const filteredFindings = useMemo(() => {
    return findings.filter(finding => {
      const matchesProvider = selectedProvider === 'all' || finding.provider === selectedProvider;
      const matchesSearch = searchQuery === '' ||
        finding.title.toLowerCase().includes(searchQuery.toLowerCase()) ||
        finding.description.toLowerCase().includes(searchQuery.toLowerCase()) ||
        finding.assetName.toLowerCase().includes(searchQuery.toLowerCase());
      const matchesSeverity = severityFilter === 'all' || finding.severity === severityFilter;
      return matchesProvider && matchesSearch && matchesSeverity;
    });
  }, [findings, selectedProvider, searchQuery, severityFilter]);

  // Summary statistics
  const summaryStats = useMemo(() => {
    const totalAssets = assets.length;
    const totalFindings = findings.filter(f => f.status === 'open').length;
    const criticalFindings = findings.filter(f => f.severity === 'critical' && f.status === 'open').length;
    const highFindings = findings.filter(f => f.severity === 'high' && f.status === 'open').length;
    const avgCompliance = Math.round(assets.reduce((sum, a) => sum + a.complianceScore, 0) / totalAssets);
    
    const providerStats = {
      aws: assets.filter(a => a.provider === 'aws'),
      azure: assets.filter(a => a.provider === 'azure'),
      gcp: assets.filter(a => a.provider === 'gcp')
    };

    return {
      totalAssets,
      totalFindings,
      criticalFindings,
      highFindings,
      avgCompliance,
      connectedProviders: connectors.filter(c => c.status === 'connected').length,
      totalProviders: connectors.length,
      providerStats
    };
  }, [assets, findings, connectors]);

  // Handle refresh
  const handleRefresh = useCallback(() => {
    setIsLoading(true);
    setTimeout(() => {
      setAssets(generateMockAssets());
      setFindings(generateMockFindings());
      setConnectors(generateMockConnectors());
      setCisResults(generateMockCISResults());
      setDriftItems(generateMockDrift());
      setIsLoading(false);
    }, 600);
  }, []);

  // Get asset type icon
  const getAssetIcon = (type: AssetType) => {
    return ASSET_TYPE_ICONS[type] || Server;
  };

  // Format date
  const formatDate = (dateStr: string) => {
    try {
      const date = new Date(dateStr);
      return date.toLocaleDateString('en-US', { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
    } catch {
      return dateStr;
    }
  };

  // Format currency
  const formatCurrency = (amount: number) => {
    return new Intl.NumberFormat('en-US', { style: 'currency', currency: 'USD', minimumFractionDigits: 2 }).format(amount);
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-4">
        <div>
          <h2 className="text-2xl font-bold flex items-center gap-2">
            <CloudCog className="h-7 w-7 text-primary" />
            Cloud Security Posture Management
          </h2>
          <p className="text-muted-foreground mt-1">
            Multi-cloud security monitoring across AWS, Azure, and GCP
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" onClick={handleRefresh} disabled={isLoading}>
            <RefreshCw className={`h-4 w-4 mr-2 ${isLoading ? 'animate-spin' : ''}`} />
            Sync
          </Button>
          <Dialog open={showConnectDialog} onOpenChange={setShowConnectDialog}>
            <DialogTrigger asChild>
              <Button size="sm">
                <Plug className="h-4 w-4 mr-2" />
                Connect Cloud
              </Button>
            </DialogTrigger>
            <DialogContent className="max-w-md">
              <DialogHeader>
                <DialogTitle>Connect Cloud Provider</DialogTitle>
                <DialogDescription>
                  Add a new cloud account to monitor security posture
                </DialogDescription>
              </DialogHeader>
              <div className="space-y-4 py-4">
                <div className="grid grid-cols-3 gap-3">
                  {(['aws', 'azure', 'gcp'] as CloudProvider[]).map(provider => (
                    <button
                      key={provider}
                      className="flex flex-col items-center p-4 rounded-lg border-2 hover:border-primary transition-colors"
                      style={{ 
                        borderColor: PROVIDER_CONFIG[provider].borderColor,
                        backgroundColor: PROVIDER_CONFIG[provider].bgColor
                      }}
                    >
                      {React.createElement(PROVIDER_CONFIG[provider].icon, { 
                        className: 'h-8 w-8 mb-2',
                        style: { color: PROVIDER_CONFIG[provider].color }
                      })}
                      <span className="font-medium text-sm" style={{ color: PROVIDER_CONFIG[provider].color }}>
                        {PROVIDER_CONFIG[provider].shortName}
                      </span>
                    </button>
                  ))}
                </div>
                <div className="bg-muted/50 rounded-lg p-3 text-sm text-muted-foreground">
                  <Info className="h-4 w-4 inline mr-2" />
                  Connection requires valid credentials and appropriate IAM permissions.
                </div>
              </div>
              <DialogFooter>
                <Button variant="outline" onClick={() => setShowConnectDialog(false)}>
                  Cancel
                </Button>
                <Button onClick={() => setShowConnectDialog(false)}>
                  Continue Setup
                </Button>
              </DialogFooter>
            </DialogContent>
          </Dialog>
        </div>
      </div>

      {/* Summary Cards */}
      <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-6 gap-4">
        <Card className="p-4">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-blue-100 text-blue-600">
              <Server className="h-5 w-5" />
            </div>
            <div>
              <p className="text-2xl font-bold">{summaryStats.totalAssets}</p>
              <p className="text-xs text-muted-foreground">Total Assets</p>
            </div>
          </div>
        </Card>
        <Card className="p-4">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-red-100 text-red-600">
              <ShieldAlert className="h-5 w-5" />
            </div>
            <div>
              <p className="text-2xl font-bold">{summaryStats.totalFindings}</p>
              <p className="text-xs text-muted-foreground">Open Findings</p>
            </div>
          </div>
        </Card>
        <Card className="p-4">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-red-200 text-red-700">
              <AlertOctagon className="h-5 w-5" />
            </div>
            <div>
              <p className="text-2xl font-bold">{summaryStats.criticalFindings}</p>
              <p className="text-xs text-muted-foreground">Critical</p>
            </div>
          </div>
        </Card>
        <Card className="p-4">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-orange-100 text-orange-600">
              <AlertTriangle className="h-5 w-5" />
            </div>
            <div>
              <p className="text-2xl font-bold">{summaryStats.highFindings}</p>
              <p className="text-xs text-muted-foreground">High</p>
            </div>
          </div>
        </Card>
        <Card className="p-4">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-green-100 text-green-600">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <p className="text-2xl font-bold">{summaryStats.avgCompliance}%</p>
              <p className="text-xs text-muted-foreground">Avg Compliance</p>
            </div>
          </div>
        </Card>
        <Card className="p-4">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-purple-100 text-purple-600">
              <Cloud className="h-5 w-5" />
            </div>
            <div>
              <p className="text-2xl font-bold">{summaryStats.connectedProviders}/{summaryStats.totalProviders}</p>
              <p className="text-xs text-muted-foreground">Connected</p>
            </div>
          </div>
        </Card>
      </div>

      {/* Main Content Tabs */}
      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList className="grid w-full grid-cols-5 lg:w-auto lg:inline-grid">
          <TabsTrigger value="overview">Overview</TabsTrigger>
          <TabsTrigger value="assets">Assets</TabsTrigger>
          <TabsTrigger value="findings">Findings</TabsTrigger>
          <TabsTrigger value="compliance">Compliance</TabsTrigger>
          <TabsTrigger value="drift">Drift Detection</TabsTrigger>
        </TabsList>

        {/* Overview Tab */}
        <TabsContent value="overview" className="space-y-6 mt-6">
          {/* Provider Status Cards */}
          <div className="grid md:grid-cols-3 gap-6">
            {(Object.keys(PROVIDER_CONFIG) as CloudProvider[]).map(provider => {
              const config = PROVIDER_CONFIG[provider];
              const connector = connectors.find(c => c.provider === provider);
              const providerAssets = summaryStats.providerStats[provider];
              const providerFindings = findings.filter(f => f.provider === provider && f.status === 'open');
              const criticalCount = providerFindings.filter(f => f.severity === 'critical').length;
              
              return (
                <Card key={provider} className="overflow-hidden">
                  <CardHeader 
                    className="pb-3"
                    style={{ backgroundColor: config.bgColor, borderBottom: `2px solid ${config.borderColor}` }}
                  >
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-2">
                        {React.createElement(config.icon, { 
                          className: 'h-6 w-6',
                          style: { color: config.color }
                        })}
                        <CardTitle className="text-lg" style={{ color: config.textColor }}>
                          {config.name}
                        </CardTitle>
                      </div>
                      <StatusBadge status={connector?.status || 'disconnected'} />
                    </div>
                  </CardHeader>
                  <CardContent className="pt-4 space-y-4">
                    <div className="grid grid-cols-2 gap-4">
                      <div className="text-center p-3 bg-muted/50 rounded-lg">
                        <p className="text-2xl font-bold">{providerAssets.length}</p>
                        <p className="text-xs text-muted-foreground">Assets</p>
                      </div>
                      <div className="text-center p-3 bg-muted/50 rounded-lg">
                        <p className="text-2xl font-bold text-red-600">{providerFindings.length}</p>
                        <p className="text-xs text-muted-foreground">Findings</p>
                      </div>
                    </div>
                    
                    {connector?.lastSync && (
                      <div className="flex items-center justify-between text-sm">
                        <span className="text-muted-foreground">Last Sync:</span>
                        <span>{formatDate(connector.lastSync)}</span>
                      </div>
                    )}
                    
                    {criticalCount > 0 && (
                      <div className="flex items-center gap-2 p-2 bg-red-50 dark:bg-red-950/20 rounded-lg text-red-700 dark:text-red-400 text-sm">
                        <AlertOctagon className="h-4 w-4" />
                        <span>{criticalCount} critical issue{criticalCount > 1 ? 's' : ''} need attention</span>
                      </div>
                    )}
                    
                    <div className="flex gap-2">
                      <Button 
                        variant="outline" 
                        size="sm" 
                        className="flex-1"
                        onClick={() => { setSelectedProvider(provider); setActiveTab('assets'); }}
                      >
                        View Assets
                      </Button>
                      <Button 
                        size="sm" 
                        className="flex-1"
                        style={{ backgroundColor: config.color }}
                        onClick={() => { setSelectedProvider(provider); setActiveTab('findings'); }}
                      >
                        View Findings
                      </Button>
                    </div>
                  </CardContent>
                </Card>
              );
            })}
          </div>

          {/* Recent Findings Preview */}
          <Card>
            <CardHeader>
              <div className="flex items-center justify-between">
                <CardTitle className="flex items-center gap-2">
                  <AlertTriangle className="h-5 w-5 text-orange-500" />
                  Recent Critical & High Findings
                </CardTitle>
                <Button 
                  variant="ghost" 
                  size="sm"
                  onClick={() => setActiveTab('findings')}
                >
                  View All
                  <ArrowUpRight className="h-4 w-4 ml-1" />
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              <ScrollArea className="max-h-[400px]">
                <div className="space-y-3">
                  {findings
                    .filter(f => (f.severity === 'critical' || f.severity === 'high') && f.status === 'open')
                    .slice(0, 5)
                    .map(finding => (
                      <div 
                        key={finding.id}
                        className="flex items-start gap-4 p-3 rounded-lg border hover:bg-muted/50 cursor-pointer transition-colors"
                        onClick={() => setSelectedFinding(finding)}
                      >
                        <SeverityBadge severity={finding.severity} showLabel={false} />
                        <div className="flex-1 min-w-0">
                          <p className="font-medium truncate">{finding.title}</p>
                          <div className="flex items-center gap-2 mt-1">
                            <ProviderBadge provider={finding.provider} size="sm" />
                            <span className="text-xs text-muted-foreground">{finding.assetName}</span>
                          </div>
                        </div>
                        <div className="text-right text-sm">
                          <span className="text-muted-foreground">{formatDate(finding.lastDetected)}</span>
                        </div>
                      </div>
                    ))}
                </div>
              </ScrollArea>
            </CardContent>
          </Card>

          {/* CIS Scores Comparison */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <ClipboardCheck className="h-5 w-5 text-green-500" />
                CIS Benchmark Scores
              </CardTitle>
              <CardDescription>Compliance scores across cloud providers</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="grid md:grid-cols-3 gap-6">
                {cisResults.map(result => {
                  const config = PROVIDER_CONFIG[result.provider];
                  return (
                    <div key={result.provider} className="text-center space-y-4">
                      <div className="flex justify-center">
                        <ScoreIndicator score={result.score} size="lg" />
                      </div>
                      
                      <div className="flex items-center justify-center gap-2 mb-2">
                        {React.createElement(config.icon, { 
                          className: 'h-5 w-5',
                          style: { color: config.color }
                        })}
                        <span className="font-medium">{config.shortName}</span>
                      </div>
                      
                      <Progress value={result.score} className="h-2" />
                      
                      <div className="grid grid-cols-3 gap-2 text-sm mt-4">
                        <div className="p-2 bg-green-50 dark:bg-green-950/20 rounded">
                          <p className="font-bold text-green-600">{result.passedControls}</p>
                          <p className="text-xs text-muted-foreground">Passed</p>
                        </div>
                        <div className="p-2 bg-red-50 dark:bg-red-950/20 rounded">
                          <p className="font-bold text-red-600">{result.failedControls}</p>
                          <p className="text-xs text-muted-foreground">Failed</p>
                        </div>
                        <div className="p-2 bg-gray-50 dark:bg-gray-900 rounded">
                          <p className="font-bold text-gray-600">{result.manualControls}</p>
                          <p className="text-xs text-muted-foreground">Manual</p>
                        </div>
                      </div>
                      
                      <p className="text-xs text-muted-foreground">{result.benchmark}</p>
                    </div>
                  );
                })}
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Assets Tab */}
        <TabsContent value="assets" className="space-y-6 mt-6">
          {/* Filters */}
          <Card>
            <CardContent className="pt-6">
              <div className="flex flex-col md:flex-row gap-4">
                <div className="relative flex-1">
                  <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                  <Input
                    placeholder="Search assets by name, type, or region..."
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    className="pl-10"
                  />
                </div>
                <Select value={selectedProvider} onValueChange={(v) => setSelectedProvider(v as CloudProvider)}>
                  <SelectTrigger className="w-full md:w-[160px]">
                    <SelectValue placeholder="Provider" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All Providers</SelectItem>
                    <SelectItem value="aws">AWS</SelectItem>
                    <SelectItem value="azure">Azure</SelectItem>
                    <SelectItem value="gcp">GCP</SelectItem>
                  </SelectContent>
                </Select>
                <Select value={typeFilter} onValueChange={setTypeFilter}>
                  <SelectTrigger className="w-full md:w-[160px]">
                    <SelectValue placeholder="Asset Type" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All Types</SelectItem>
                    <SelectItem value="ec2">EC2 / VM</SelectItem>
                    <SelectItem value="s3">Storage / Bucket</SelectItem>
                    <SelectItem value="rds">Database</SelectItem>
                    <SelectItem value="lambda">Function</SelectItem>
                    <SelectItem value="vpc">Network / VPC</SelectItem>
                    <SelectItem value="iam">IAM / Identity</SelectItem>
                    <SelectItem value="kubernetes">Kubernetes</SelectItem>
                    <SelectItem value="load-balancer">Load Balancer</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </CardContent>
          </Card>

          {/* Assets Table */}
          <Card>
            <CardHeader>
              <div className="flex items-center justify-between">
                <CardTitle>Cloud Asset Inventory ({filteredAssets.length})</CardTitle>
                <Button variant="outline" size="sm">
                  <Download className="h-4 w-4 mr-2" />
                  Export CSV
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              {isLoading ? (
                <div className="flex items-center justify-center py-12">
                  <Loader2 className="h-8 w-8 animate-spin text-primary" />
                </div>
              ) : (
                <ScrollArea className="max-h-[500px]">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Asset Name</TableHead>
                        <TableHead>Type</TableHead>
                        <TableHead>Provider</TableHead>
                        <TableHead>Region</TableHead>
                        <TableHead>Status</TableHead>
                        <TableHead>Risk</TableHead>
                        <TableHead>Compliance</TableHead>
                        <TableHead>Encryption</TableHead>
                        <TableHead>Cost/Mo</TableHead>
                        <TableHead></TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {filteredAssets.map(asset => {
                        const IconComponent = getAssetIcon(asset.type);
                        return (
                          <TableRow key={asset.id} className="cursor-pointer hover:bg-muted/50" onClick={() => setSelectedAsset(asset)}>
                            <TableCell>
                              <div className="flex items-center gap-2">
                                <IconComponent className="h-4 w-4 text-muted-foreground" />
                                <span className="font-medium">{asset.name}</span>
                              </div>
                            </TableCell>
                            <TableCell>
                              <Badge variant="outline" className="capitalize text-xs">
                                {asset.type.replace(/-/g, ' ')}
                              </Badge>
                            </TableCell>
                            <TableCell>
                              <ProviderBadge provider={asset.provider} size="sm" />
                            </TableCell>
                            <TableCell className="text-sm">{asset.region}</TableCell>
                            <TableCell><StatusBadge status={asset.status} /></TableCell>
                            <TableCell><SeverityBadge severity={asset.riskLevel} showLabel={false} /></TableCell>
                            <TableCell>
                              <div className="flex items-center gap-2">
                                <Progress value={asset.complianceScore} className="h-2 w-16" />
                                <span className="text-sm w-10">{asset.complianceScore}%</span>
                              </div>
                            </TableCell>
                            <TableCell>
                              <Badge 
                                variant="outline"
                                className={
                                  asset.encryptionStatus === 'encrypted' ? 'border-green-500 text-green-600' :
                                  asset.encryptionStatus === 'unencrypted' ? 'border-red-500 text-red-600' :
                                  'border-gray-400 text-gray-600'
                                }
                              >
                                {asset.encryptionStatus === 'encrypted' ? <Lock className="h-3 w-3 mr-1" /> :
                                 asset.encryptionStatus === 'unencrypted' ? <LockKeyholeOpen className="h-3 w-3 mr-1" /> :
                                 <ShieldQuestion className="h-3 w-3 mr-1" />}
                                {asset.encryptionStatus}
                              </Badge>
                            </TableCell>
                            <TableCell className="text-sm">
                              {asset.cost > 0 ? formatCurrency(asset.cost) : '-'}
                            </TableCell>
                            <TableCell>
                              <DropdownMenu>
                                <DropdownMenuTrigger asChild>
                                  <Button variant="ghost" size="icon" className="h-8 w-8">
                                    <MoreVertical className="h-4 w-4" />
                                  </Button>
                                </DropdownMenuTrigger>
                                <DropdownMenuContent align="end">
                                  <DropdownMenuItem onClick={(e) => e.stopPropagation()}>
                                    <Eye className="h-4 w-4 mr-2" />
                                    View Details
                                  </DropdownMenuItem>
                                  <DropdownMenuItem onClick={(e) => e.stopPropagation()}>
                                    <ScanSearch className="h-4 w-4 mr-2" />
                                    Run Assessment
                                  </DropdownMenuItem>
                                  <DropdownMenuSeparator />
                                  <DropdownMenuItem onClick={(e) => e.stopPropagation()}>
                                    <Download className="h-4 w-4 mr-2" />
                                    Export Report
                                  </DropdownMenuItem>
                                </DropdownMenuContent>
                              </DropdownMenu>
                            </TableCell>
                          </TableRow>
                        );
                      })}
                    </TableBody>
                  </Table>
                </ScrollArea>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* Findings Tab */}
        <TabsContent value="findings" className="space-y-6 mt-6">
          {/* Filters */}
          <Card>
            <CardContent className="pt-6">
              <div className="flex flex-col md:flex-row gap-4">
                <div className="relative flex-1">
                  <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                  <Input
                    placeholder="Search findings..."
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    className="pl-10"
                  />
                </div>
                <Select value={selectedProvider} onValueChange={(v) => setSelectedProvider(v as CloudProvider)}>
                  <SelectTrigger className="w-full md:w-[160px]">
                    <SelectValue placeholder="Provider" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All Providers</SelectItem>
                    <SelectItem value="aws">AWS</SelectItem>
                    <SelectItem value="azure">Azure</SelectItem>
                    <SelectItem value="gcp">GCP</SelectItem>
                  </SelectContent>
                </Select>
                <Select value={severityFilter} onValueChange={setSeverityFilter}>
                  <SelectTrigger className="w-full md:w-[140px]">
                    <SelectValue placeholder="Severity" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All Severities</SelectItem>
                    <SelectItem value="critical">Critical</SelectItem>
                    <SelectItem value="high">High</SelectItem>
                    <SelectItem value="medium">Medium</SelectItem>
                    <SelectItem value="low">Low</SelectItem>
                    <SelectItem value="info">Info</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </CardContent>
          </Card>

          {/* Findings Table */}
          <Card>
            <CardHeader>
              <div className="flex items-center justify-between">
                <CardTitle>Security Findings ({filteredFindings.length})</CardTitle>
                <div className="flex items-center gap-2">
                  <Button variant="outline" size="sm">
                    <Download className="h-4 w-4 mr-2" />
                    Export
                  </Button>
                </div>
              </div>
            </CardHeader>
            <CardContent>
              {isLoading ? (
                <div className="flex items-center justify-center py-12">
                  <Loader2 className="h-8 w-8 animate-spin text-primary" />
                </div>
              ) : (
                <ScrollArea className="max-h-[500px]">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Finding</TableHead>
                        <TableHead>Severity</TableHead>
                        <TableHead>Provider</TableHead>
                        <TableHead>Asset</TableHead>
                        <TableHead>Status</TableHead>
                        <TableHead>CIS Reference</TableHead>
                        <TableHead>Risk Score</TableHead>
                        <TableHead>Last Detected</TableHead>
                        <TableHead></TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {filteredFindings.map(finding => (
                        <TableRow 
                          key={finding.id} 
                          className="cursor-pointer hover:bg-muted/50"
                          onClick={() => setSelectedFinding(finding)}
                        >
                          <TableCell>
                            <div className="max-w-[280px]">
                              <p className="font-medium truncate">{finding.title}</p>
                              <p className="text-xs text-muted-foreground truncate">{finding.category}</p>
                            </div>
                          </TableCell>
                          <TableCell><SeverityBadge severity={finding.severity} showLabel={false} /></TableCell>
                          <TableCell><ProviderBadge provider={finding.provider} size="sm" /></TableCell>
                          <TableCell>
                            <div className="max-w-[150px]">
                              <p className="text-sm truncate">{finding.assetName}</p>
                              <p className="text-xs text-muted-foreground capitalize">{finding.assetType.replace(/-/g, ' ')}</p>
                            </div>
                          </TableCell>
                          <TableCell><StatusBadge status={finding.status} /></TableCell>
                          <TableCell>
                            <code className="text-xs bg-muted px-1.5 py-0.5 rounded">
                              {finding.cisBenchmark?.split(' ')[0]}
                            </code>
                          </TableCell>
                          <TableCell>
                            <div className="flex items-center gap-2">
                              <Progress 
                                value={finding.riskScore} 
                                className="h-2 w-12"
                              />
                              <span className="text-sm font-medium">{finding.riskScore}</span>
                            </div>
                          </TableCell>
                          <TableCell className="text-sm whitespace-nowrap">
                            {formatDate(finding.lastDetected)}
                          </TableCell>
                          <TableCell>
                            <DropdownMenu>
                              <DropdownMenuTrigger asChild>
                                <Button variant="ghost" size="icon" className="h-8 w-8" onClick={(e) => e.stopPropagation()}>
                                  <MoreVertical className="h-4 w-4" />
                                </Button>
                              </DropdownMenuTrigger>
                              <DropdownMenuContent align="end">
                                <DropdownMenuItem>
                                  <Eye className="h-4 w-4 mr-2" />
                                  View Details
                                </DropdownMenuItem>
                                <DropdownMenuItem>
                                  <ClipboardCheck className="h-4 w-4 mr-2" />
                                  Acknowledge
                                </DropdownMenuItem>
                                <DropdownMenuItem>
                                  <Ban className="h-4 w-4 mr-2" />
                                  Suppress
                                </DropdownMenuItem>
                                <DropdownMenuSeparator />
                                <DropdownMenuItem>
                                  <ExternalLink className="h-4 w-4 mr-2" />
                                  Open in Console
                                </DropdownMenuItem>
                              </DropdownMenuContent>
                            </DropdownMenu>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </ScrollArea>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* Compliance Tab */}
        <TabsContent value="compliance" className="space-y-6 mt-6">
          {/* CIS Benchmark Details */}
          <div className="grid lg:grid-cols-2 gap-6">
            {cisResults.map(result => {
              const config = PROVIDER_CONFIG[result.provider];
              return (
                <Card key={result.provider}>
                  <CardHeader 
                    style={{ backgroundColor: config.bgColor, borderTopLeftRadius: 'var(--radius)', borderTopRightRadius: 'var(--radius)' }}
                  >
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-3">
                        {React.createElement(config.icon, { 
                          className: 'h-6 w-6',
                          style: { color: config.color }
                        })}
                        <div>
                          <CardTitle className="text-lg" style={{ color: config.textColor }}>
                            {config.name}
                          </CardTitle>
                          <CardDescription className="text-xs">
                            {result.benchmark} v{result.version}
                          </CardDescription>
                        </div>
                      </div>
                      <ScoreIndicator score={result.score} size="sm" />
                    </div>
                  </CardHeader>
                  <CardContent className="pt-4 space-y-4">
                    <Progress value={result.score} className="h-3" />
                    
                    <div className="space-y-3">
                      {result.categories.map((category, idx) => (
                        <div key={idx} className="space-y-1.5">
                          <div className="flex items-center justify-between text-sm">
                            <span className="font-medium">{category.name}</span>
                            <span className="text-muted-foreground">{category.passed}/{category.controls}</span>
                          </div>
                          <Progress value={category.score} className="h-1.5" />
                        </div>
                      ))}
                    </div>
                    
                    <Separator />
                    
                    <div className="flex items-center justify-between text-sm text-muted-foreground">
                      <span>Last assessed: {formatDate(result.lastAssessed)}</span>
                      <Button variant="outline" size="sm">
                        <RefreshCw className="h-3 w-3 mr-1" />
                        Re-assess
                      </Button>
                    </div>
                  </CardContent>
                </Card>
              );
            })}
          </div>

          {/* Compliance Frameworks */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Scale className="h-5 w-5 text-purple-500" />
                Compliance Framework Coverage
              </CardTitle>
              <CardDescription>Mapping of findings to industry compliance standards</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="grid md:grid-cols-2 lg:grid-cols-4 gap-4">
                {[
                  { framework: 'HIPAA', icon: Heart, color: '#EF4444', count: findings.filter(f => f.complianceFrameworks.includes('hipaa')).length },
                  { framework: 'PCI-DSS', icon: CreditCard, color: '#3B82F6', count: findings.filter(f => f.complianceFrameworks.includes('pci-dss')).length },
                  { framework: 'SOC 2', icon: ShieldCheck, color: '#10B981', count: findings.filter(f => f.complianceFrameworks.includes('soc2')).length },
                  { framework: 'GDPR', icon: Globe, color: '#8B5CF6', count: findings.filter(f => f.complianceFrameworks.includes('gdpr')).length },
                  { framework: 'NIST CSF', icon: BarChart3, color: '#F59E0B', count: findings.filter(f => f.complianceFrameworks.includes('nist-csf')).length },
                  { framework: 'ISO 27001', icon: FileText, color: '#6366F1', count: findings.filter(f => f.complianceFrameworks.includes('iso27001')).length },
                  { framework: 'Well-Architected', icon: Building2, color: '#FF9900', count: findings.filter(f => f.complianceFrameworks.includes('well-architected')).length },
                  { framework: 'Azure Benchmark', icon: CloudRain, color: '#0078D4', count: findings.filter(f => f.complianceFrameworks.includes('azure-benchmark')).length },
                ].map(({ framework, icon: IconComp, color, count }) => (
                  <div key={framework} className="p-4 rounded-lg border hover:bg-muted/50 transition-colors">
                    <div className="flex items-center gap-3 mb-2">
                      <div className="p-2 rounded-lg" style={{ backgroundColor: `${color}20` }}>
                        <IconComp className="h-5 w-5" style={{ color }} />
                      </div>
                      <span className="font-medium text-sm">{framework}</span>
                    </div>
                    <p className="text-2xl font-bold ml-11" style={{ color }}>{count}</p>
                    <p className="text-xs text-muted-foreground ml-11">related findings</p>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Drift Detection Tab */}
        <TabsContent value="drift" className="space-y-6 mt-6">
          <Card>
            <CardHeader>
              <div className="flex items-center justify-between">
                <div>
                  <CardTitle className="flex items-center gap-2">
                    <GitBranch className="h-5 w-5 text-orange-500" />
                    Configuration Drift Detection
                  </CardTitle>
                  <CardDescription>
                    Detect deviations between desired infrastructure state and actual configuration
                  </CardDescription>
                </div>
                <Button variant="outline" size="sm">
                  <ScanLine className="h-4 w-4 mr-2" />
                  Scan for Drift
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              <ScrollArea className="max-h-[500px]">
                <div className="space-y-4">
                  {driftItems.map(drift => {
                    const config = PROVIDER_CONFIG[drift.provider];
                    return (
                      <div 
                        key={drift.id}
                        className="p-4 rounded-lg border space-y-3"
                        style={{ borderLeftWidth: '4px', borderLeftColor: SEVERITY_CONFIG[drift.severity].color }}
                      >
                        <div className="flex items-start justify-between">
                          <div className="flex items-start gap-3">
                            <SeverityBadge severity={drift.severity} showLabel={false} />
                            <div>
                              <p className="font-medium">{drift.resourceName}</p>
                              <div className="flex items-center gap-2 mt-1">
                                <code className="text-xs bg-muted px-1.5 py-0.5 rounded">{drift.resourceType}</code>
                                <ProviderBadge provider={drift.provider} size="sm" />
                                <span className="text-xs text-muted-foreground">{drift.region}</span>
                              </div>
                            </div>
                          </div>
                          <div className="flex items-center gap-2">
                            <StatusBadge status={drift.status} />
                            <Badge variant="outline" className="capitalize text-xs">
                              {drift.driftType}
                            </Badge>
                          </div>
                        </div>
                        
                        <div className="grid md:grid-cols-2 gap-3 mt-3">
                          <div className="p-3 bg-green-50 dark:bg-green-950/20 rounded-lg">
                            <p className="text-xs font-medium text-green-700 dark:text-green-400 mb-1 flex items-center gap-1">
                              <CheckCircle2 className="h-3 w-3" /> Expected State
                            </p>
                            <pre className="text-xs text-green-800 dark:text-green-300 overflow-x-auto whitespace-pre-wrap break-all max-h-20">
                              {JSON.stringify(JSON.parse(drift.expectedState), null, 2)}
                            </pre>
                          </div>
                          <div className="p-3 bg-red-50 dark:bg-red-950/20 rounded-lg">
                            <p className="text-xs font-medium text-red-700 dark:text-red-400 mb-1 flex items-center gap-1">
                              <XCircle className="h-3 w-3" /> Actual State
                            </p>
                            <pre className="text-xs text-red-800 dark:text-red-300 overflow-x-auto whitespace-pre-wrap break-all max-h-20">
                              {JSON.stringify(JSON.parse(drift.actualState), null, 2)}
                            </pre>
                          </div>
                        </div>
                        
                        <div className="flex items-center justify-between pt-2 border-t">
                          <span className="text-xs text-muted-foreground">
                            Detected: {formatDate(drift.detectedAt)}
                          </span>
                          <div className="flex gap-2">
                            <Button variant="outline" size="sm" className="text-xs h-7">
                              Acknowledge
                            </Button>
                            <Button size="sm" className="text-xs h-7">
                              Remediate
                            </Button>
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </ScrollArea>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      {/* Asset Detail Dialog */}
      <Dialog open={!!selectedAsset} onOpenChange={() => setSelectedAsset(null)}>
        <DialogContent className="max-w-2xl max-h-[80vh] overflow-y-auto">
          <DialogHeader>
            {selectedAsset && (
              <>
                <DialogTitle className="flex items-center gap-2">
                  {React.createElement(getAssetIcon(selectedAsset.type), { className: 'h-5 w-5' })}
                  {selectedAsset.name}
                </DialogTitle>
                <DialogDescription>
                  <div className="flex items-center gap-2 mt-2">
                    <ProviderBadge provider={selectedAsset.provider} />
                    <Badge variant="outline" className="capitalize">{selectedAsset.type.replace(/-/g, ' ')}</Badge>
                    <StatusBadge status={selectedAsset.status} />
                  </div>
                </DialogDescription>
              </>
            )}
          </DialogHeader>
          
          {selectedAsset && (
            <div className="space-y-4">
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                <div className="p-3 bg-muted/50 rounded-lg text-center">
                  <p className="text-2xl font-bold">{selectedAsset.complianceScore}%</p>
                  <p className="text-xs text-muted-foreground">Compliance</p>
                </div>
                <div className="p-3 bg-muted/50 rounded-lg text-center">
                  <p className="text-2xl font-bold">{selectedAsset.findingsCount}</p>
                  <p className="text-xs text-muted-foreground">Findings</p>
                </div>
                <div className="p-3 bg-muted/50 rounded-lg text-center">
                  <p className="text-2xl font-bold capitalize">{selectedAsset.encryptionStatus}</p>
                  <p className="text-xs text-muted-foreground">Encryption</p>
                </div>
                <div className="p-3 bg-muted/50 rounded-lg text-center">
                  <p className="text-2xl font-bold">{selectedAsset.cost > 0 ? formatCurrency(selectedAsset.cost) : '-'}</p>
                  <p className="text-xs text-muted-foreground">Monthly Cost</p>
                </div>
              </div>
              
              <Separator />
              
              <div className="grid grid-cols-2 gap-4 text-sm">
                <div>
                  <p className="text-muted-foreground">Region</p>
                  <p className="font-medium">{selectedAsset.region}</p>
                </div>
                <div>
                  <p className="text-muted-foreground">Account ID</p>
                  <p className="font-mono text-xs">{selectedAsset.accountId}</p>
                </div>
                <div>
                  <p className="text-muted-foreground">Last Scanned</p>
                  <p className="font-medium">{formatDate(selectedAsset.lastScanned)}</p>
                </div>
                <div>
                  <p className="text-muted-foreground">Risk Level</p>
                  <SeverityBadge severity={selectedAsset.riskLevel} />
                </div>
              </div>
              
              {Object.keys(selectedAsset.tags).length > 0 && (
                <>
                  <Separator />
                  <div>
                    <p className="text-sm text-muted-foreground mb-2">Tags</p>
                    <div className="flex flex-wrap gap-2">
                      {Object.entries(selectedAsset.tags).map(([key, value]) => (
                        <Badge key={key} variant="secondary" className="text-xs">
                          {key}: {value}
                        </Badge>
                      ))}
                    </div>
                  </div>
                </>
              )}
              
              {Object.keys(selectedAsset.metadata).length > 0 && (
                <>
                  <Separator />
                  <div>
                    <p className="text-sm text-muted-foreground mb-2">Metadata</p>
                    <pre className="text-xs bg-muted p-3 rounded-lg overflow-x-auto">
                      {JSON.stringify(selectedAsset.metadata, null, 2)}
                    </pre>
                  </div>
                </>
              )}
            </div>
          )}
          
          <DialogFooter>
            <Button variant="outline" onClick={() => setSelectedAsset(null)}>
              Close
            </Button>
            <Button>
              <ScanSearch className="h-4 w-4 mr-2" />
              Run Assessment
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Finding Detail Dialog */}
      <Dialog open={!!selectedFinding} onOpenChange={() => setSelectedFinding(null)}>
        <DialogContent className="max-w-2xl max-h-[80vh] overflow-y-auto">
          <DialogHeader>
            {selectedFinding && (
              <>
                <DialogTitle className="flex items-center gap-2">
                  <SeverityBadge severity={selectedFinding.severity} showLabel={false} />
                  {selectedFinding.title}
                </DialogTitle>
                <DialogDescription>
                  <div className="flex items-center gap-2 mt-2">
                    <ProviderBadge provider={selectedFinding.provider} />
                    <Badge variant="outline">{selectedFinding.category}</Badge>
                    <StatusBadge status={selectedFinding.status} />
                  </div>
                </DialogDescription>
              </>
            )}
          </DialogHeader>
          
          {selectedFinding && (
            <div className="space-y-4">
              <div className="p-4 bg-muted/50 rounded-lg">
                <p className="text-sm">{selectedFinding.description}</p>
              </div>
              
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                <div className="p-3 bg-muted/50 rounded-lg text-center">
                  <p className="text-2xl font-bold" style={{ color: SEVERITY_CONFIG[selectedFinding.severity].color }}>
                    {selectedFinding.riskScore}
                  </p>
                  <p className="text-xs text-muted-foreground">Risk Score</p>
                </div>
                <div className="p-3 bg-muted/50 rounded-lg text-center">
                  <p className="text-2xl font-bold">{selectedFinding.affectedResources}</p>
                  <p className="text-xs text-muted-foreground">Affected Resources</p>
                </div>
                <div className="p-3 bg-muted/50 rounded-lg text-center">
                  <p className="text-xs font-mono">{selectedFinding.cisBenchmark}</p>
                  <p className="text-xs text-muted-foreground">CIS Reference</p>
                </div>
                <div className="p-3 bg-muted/50 rounded-lg text-center">
                  <p className="text-xs">{formatDate(selectedFinding.firstDetected)}</p>
                  <p className="text-xs text-muted-foreground">First Detected</p>
                </div>
              </div>
              
              <Separator />
              
              <div>
                <p className="text-sm font-medium mb-2 flex items-center gap-1">
                  <Target className="h-4 w-4" /> Affected Asset
                </p>
                <div className="p-3 border rounded-lg flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    {React.createElement(getAssetIcon(selectedFinding.assetType), { className: 'h-4 w-4 text-muted-foreground' })}
                    <span className="font-medium">{selectedFinding.assetName}</span>
                    <Badge variant="outline" className="capitalize text-xs">{selectedFinding.assetType.replace(/-/g, ' ')}</Badge>
                  </div>
                  <span className="text-sm text-muted-foreground">{selectedFinding.region}</span>
                </div>
              </div>
              
              <div>
                <p className="text-sm font-medium mb-2 flex items-center gap-1">
                  <ClipboardCheck className="h-4 w-4" /> Remediation Steps
                </p>
                <div className="p-4 bg-green-50 dark:bg-green-950/20 rounded-lg border border-green-200 dark:border-green-900">
                  <p className="text-sm text-green-800 dark:text-green-200">{selectedFinding.remediation}</p>
                </div>
              </div>
              
              <div>
                <p className="text-sm font-medium mb-2 flex items-center gap-1">
                  <Scale className="h-4 w-4" /> Compliance Frameworks
                </p>
                <div className="flex flex-wrap gap-2">
                  {selectedFinding.complianceFrameworks.map(framework => (
                    <Badge key={framework} variant="secondary" className="capitalize">
                      {framework.replace(/-/g, ' ')}
                    </Badge>
                  ))}
                </div>
              </div>
            </div>
          )}
          
          <DialogFooter className="flex-col sm:flex-row gap-2">
            <Button variant="outline" onClick={() => setSelectedFinding(null)}>
              Close
            </Button>
            <Button variant="outline">
              <Ban className="h-4 w-4 mr-2" />
              Suppress Finding
            </Button>
            <Button>
              <ClipboardCheck className="h-4 w-4 mr-2" />
              Acknowledge
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

// Additional icons that might be needed
function Heart(props: React.SVGProps<SVGSVGElement>) {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}>
      <path d="M19 14c1.49-1.46 3-3.21 3-5.5A5.5 5.5 0 0 0 16.5 3c-1.76 0-3 .5-4.5 2-1.5-1.5-2.74-2-4.5-2A5.5 5.5 0 0 0 2 8.5c0 2.3 1.5 4.05 3 5.5l7 7Z"/>
    </svg>
  );
}

function CreditCard(props: React.SVGProps<SVGSVGElement>) {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}>
      <rect width="20" height="14" x="2" y="5" rx="2"/>
      <line x1="2" x2="22" y1="10" y2="10"/>
    </svg>
  );
}

function Inbox(props: React.SVGProps<SVGSVGElement>) {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}>
      <polyline points="22 12 16 12 14 15 10 15 8 12 2 12"/>
      <path d="M5.45 5.02 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.98A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.02z"/>
    </svg>
  );
}

function Bell(props: React.SVGProps<SVGSVGElement>) {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}>
      <path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/>
      <path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/>
    </svg>
  );
}

// Default export
export default CloudSecurity;
