// SBOM Types and Interfaces for Supply Chain Security Dashboard
// Supports CycloneDX and SPDX formats

export type SbomFormat = 'cyclonedx' | 'spdx' | 'both';

export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low' | 'info' | 'unknown';

export type LicenseType = 
  | 'mit' 
  | 'apache-2.0' 
  | 'bsd-3-clause' 
  | 'gpl-3.0' 
  | 'lgpl-3.0' 
  | 'isc' 
  | 'proprietary'
  | 'unknown';

export type ComplianceStatus = 'compliant' | 'non-compliant' | 'partial' | 'pending-review';

export interface CveInfo {
  id: string;
  cweId: string;
  severity: SeverityLevel;
  cvssScore: number;
  cvssVector: string;
  epssScore: number;
  epssPercentile: number;
  publishedDate: string;
  modifiedDate: string;
  description: string;
  references: string[];
  patchesAvailable: boolean;
  exploitMaturity: 'high' | 'functional' | 'proof-of-concept' | 'unproven';
  vendorAdvisory?: string;
}

export interface SbomComponent {
  id: string;
  name: string;
  version: string;
  purl: string;
  cpe?: string;
  supplier?: string;
  author?: string;
  description?: string;
  license: LicenseType;
  hashSha256?: string;
  hashMd5?: string;
  copyright?: string;
  isDirectDependency: boolean;
  vulnerabilities: CveInfo[];
  riskScore: number;
  lastUpdated: string;
  downloadUrl?: string;
  fileSize?: number;
}

export interface DependencyNode {
  componentId: string;
  name: string;
  version: string;
  children: DependencyNode[];
  depth: number;
  vulnerabilityCount: number;
  maxSeverity: SeverityLevel;
}

export interface SbomMetadata {
  format: SbomFormat;
  schemaVersion: string;
  timestamp: string;
  componentName: string;
  componentVersion: string;
  toolName: string;
  toolVersion: string;
  authors: string[];
  totalComponents: number;
  directDependencies: number;
  transitiveDependencies: number;
  totalVulnerabilities: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
}

export interface RiskItem {
  id: string;
  componentId: string;
  componentName: string;
  riskType: 'vulnerability' | 'license' | 'supply-chain' | 'outdated' | 'unmaintained';
  severity: SeverityLevel;
  score: number;
  description: string;
  remediation: string;
  epssScore: number;
  epssPercentile?: number;
  timeToFix?: string;
  businessImpact: 'critical' | 'high' | 'medium' | 'low';
}

export interface ComplianceCheck {
  id: string;
  framework: 'nist-ssdf' | 'nist-sp800-161' | 'iso-28000' | 'custom';
  category: string;
  requirement: string;
  status: ComplianceStatus;
  evidence?: string;
  lastChecked: string;
  notes?: string;
}

export interface LicenseAudit {
  componentName: string;
  version: string;
  license: LicenseType;
  spdxId: string;
  isOsiApproved: boolean;
  fsfLibre: boolean;
  copyleft: boolean;
  patentGrant: boolean;
  liabilityDisclaimer: boolean;
  compatibilityIssues: string[];
  riskLevel: SeverityLevel;
}

export interface RemediationAction {
  id: string;
  priority: number;
  componentId: string;
  componentName: string;
  currentVersion: string;
  recommendedVersion: string;
  actionType: 'upgrade' | 'replace' | 'remove' | 'patch' | 'config-change';
  effort: 'easy' | 'medium' | 'hard';
  estimatedTime: string;
  breakingChanges: boolean;
  description: string;
  references: string[];
}

export interface EpssData {
  cveId: string;
  epss: number;
  percentile: number;
  date: string;
  modelVersion: string;
}

export interface SupplyChainRisk {
  id: string;
  componentId: string;
  componentName: string;
  riskCategory: 'typosquatting' | 'compromise' | 'abandonment' | 'dependency-confusion' | 'unverified-author';
  score: number;
  indicators: string[];
  mitigation: string;
}

// Chart data types
export interface SeverityDistribution {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export interface VulnerabilityTrend {
  date: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface ComponentRiskMatrix {
  component: string;
  criticality: number;
  exposure: number;
  vulnerabilities: number;
  epss: number;
}

// Filter and search types
export interface SbomFilters {
  severity: SeverityLevel[];
  license: LicenseType[];
  directOnly: boolean;
  vulnerableOnly: boolean;
  searchQuery: string;
  sortBy: 'name' | 'version' | 'risk-score' | 'vulnerabilities' | 'severity';
  sortOrder: 'asc' | 'desc';
}

// Tab types for dashboard
export type DashboardTab = 'overview' | 'components' | 'dependencies' | 'risks' | 'compliance';

// Export types
export interface ExportOptions {
  format: 'json' | 'csv' | 'pdf' | 'xml';
  includeVulnerabilities: boolean;
  includeDependencies: boolean;
  includeCompliance: boolean;
}
