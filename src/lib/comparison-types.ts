/**
 * Comparative Reports - Type Definitions
 * 
 * Defines all types and interfaces for before/after comparison reports
 * used to track security posture changes over time.
 */

// ============================================================================
// CORE COMPARISON TYPES
// ============================================================================

/**
 * Scan summary information for comparison context
 */
export interface ScanSummary {
  id: string;
  name: string;
  status: string;
  scanType: string;
  startedAt: Date | string;
  completedAt?: Date | string | null;
  totalVulnerabilities: number;
  riskScore: number;
  severityBreakdown: SeverityCounts;
}

/**
 * Vulnerability counts by severity level
 */
export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

/**
 * Main comparison report structure
 */
export interface ComparisonReport {
  id: string;
  baselineScan: ScanSummary;
  comparisonScan: ScanSummary;
  generatedAt: Date | string;
  
  executiveSummary: ExecutiveSummary;
  vulnerabilityChanges: VulnerabilityChanges;
  assetChanges: AssetChange[];
  categoryBreakdown: CategoryComparison[];
  remediationProgress: RemediationItem[];
  complianceImpact?: ComplianceImpact;
}

/**
 * Executive summary metrics for quick overview
 */
export interface ExecutiveSummary {
  riskScoreDelta: number;        // Change in overall risk score (negative = improvement)
  vulnerabilityCountDelta: number; // Change in total vuln count (negative = improvement)
  remediationRate: number;        // Percentage of baseline vulns that were fixed (0-100)
  timeframeDays: number;          // Days between scans
  overallStatus: 'improved' | 'worsened' | 'unchanged';
  newVulnCount: number;
  resolvedVulnCount: number;
  recurringVulnCount: number;
}

/**
 * Categorized vulnerability changes between scans
 */
export interface VulnerabilityChanges {
  new: VulnerabilityChange[];       // Vulnerabilities only in comparison scan
  resolved: VulnerabilityChange[];  // Vulnerabilities in baseline but not in comparison
  recurring: VulnerabilityChange[]; // Previously fixed but reappeared
  unchanged: VulnerabilityChange[]; // Present in both scans with same status
  regressed: VulnerabilityChange[]; // Worsened in severity or status
}

/**
 * Individual vulnerability change record
 */
export interface VulnerabilityChange {
  id: string;
  title: string;
  severity: string;
  category: string;
  cvssScore?: number;
  location?: string;
  assetId?: string;
  assetName?: string;
  description?: string;
  changeType: 'new' | 'resolved' | 'recurring' | 'unchanged' | 'regressed';
  previousSeverity?: string;  // For regressed/changed items
  discoveredAt?: Date | string;
  resolvedAt?: Date | string;
}

/**
 * Asset-level risk change tracking
 */
export interface AssetChange {
  assetId: string;
  assetName: string;
  ipAddress?: string;
  hostname?: string;
  beforeScore: number;
  afterScore: number;
  scoreDelta: number;           // Negative = improved
  status: 'improved' | 'worsened' | 'unchanged' | 'new';
  beforeVulnCount: number;
  afterVulnCount: number;
  vulnDelta: number;
  servicesAffected: number;
}

/**
 * Category-level comparison data
 */
export interface CategoryComparison {
  category: string;
  displayName: string;
  beforeCount: number;
  afterCount: number;
  countDelta: number;
  changePercent: number;
  severityBefore: SeverityCounts;
  severityAfter: SeverityCounts;
  owaspCategory?: string;      // OWASP mapping if applicable
}

/**
 * Remediation progress item
 */
export interface RemediationItem {
  vulnerabilityId: string;
  title: string;
  severity: string;
  category: string;
  assetName: string;
  resolvedAt?: Date | string;
  daysToResolve?: number;
  verified: boolean;
}

/**
 * Compliance impact assessment
 */
export interface ComplianceImpact {
  owaspTop10Coverage: OwaspCoverageChange[];
  controlEffectivenessDelta: number;
  overallComplianceScoreBefore: number;
  overallComplianceScoreAfter: number;
}

/**
 * OWASP Top 10 coverage change per category
 */
export interface OwaspCoverageChange {
  category: string;
  categoryId: string;          // e.g., A01, A02, etc.
  beforeVulns: number;
  afterVulns: number;
  delta: number;
  status: 'improved' | 'worsened' | 'unchanged' | 'new_risk';
}

// ============================================================================
// API REQUEST/RESPONSE TYPES
// ============================================================================

/**
 * Request body for generating a comparison report
 */
export interface GenerateComparisonRequest {
  baselineScanId: string;
  comparisonScanId: string;
  dateRange?: {
    startDate: string;
    endDate: string;
  };
  options?: {
    includeRecurringAnalysis: boolean;
    includeComplianceImpact: boolean;
    minSeverityFilter?: string;
  };
}

/**
 * Response from comparison report generation API
 */
export interface GenerateComparisonResponse {
  success: boolean;
  data?: ComparisonReport;
  error?: string;
  message?: string;
}

/**
 * Comparison history entry (for listing previous comparisons)
 */
export interface ComparisonHistoryEntry {
  id: string;
  baselineScanId: string;
  baselineScanName: string;
  comparisonScanId: string;
  comparisonScanName: string;
  generatedAt: Date | string;
  riskScoreDelta: number;
  remediationRate: number;
  overallStatus: string;
}

/**
 * Response from comparison history API
 */
export interface ComparisonHistoryResponse {
  success: boolean;
  data: ComparisonHistoryEntry[];
  pagination?: {
    total: number;
    limit: number;
    offset: number;
  };
}

// ============================================================================
// EXPORT FORMAT TYPES
// ============================================================================

/**
 * Export format options for comparison reports
 */
export type ComparisonExportFormat = 'pdf' | 'csv' | 'html' | 'json';

/**
 * Export request for comparison report
 */
export interface ComparisonExportRequest {
  comparisonReportId: string;
  format: ComparisonExportFormat;
  options?: {
    includeExecutiveSummary: boolean;
    includeDetailedFindings: boolean;
    includeAssetChanges: boolean;
    includeRemediationList: boolean;
    includeCharts: boolean;
  };
}

// ============================================================================
// HELPER TYPES FOR UI COMPONENTS
// ============================================================================

/**
 * Delta display configuration
 */
export interface DeltaDisplay {
  value: number;
  formatted: string;           // e.g., "-16" or "+5"
  isPositive: boolean;         // true if value > 0 (context-dependent)
  colorClass: string;          // Tailwind class for coloring
  icon: 'up' | 'down' | 'minus';  // Arrow direction indicator
}

/**
 * Status badge configuration
 */
export interface StatusBadgeConfig {
  label: string;
  variant: 'default' | 'success' | 'warning' | 'destructive' | 'outline';
  colorClass: string;
  icon?: string;
}

/**
 * Chart data point for trend visualization
 */
export interface TrendDataPoint {
  label: string;
  value: number;
  previousValue?: number;
}

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================

/**
 * Calculate delta display configuration based on value
 * For risk scores: negative is good (improvement)
 * For vulnerability counts: negative is good (reduction)
 */
export function getDeltaDisplay(
  value: number,
  lowerIsBetter: boolean = true
): DeltaDisplay {
  const isImprovement = lowerIsBetter ? value < 0 : value > 0;
  
  return {
    value,
    formatted: value >= 0 ? `+${value}` : `${value}`,
    isPositive: value >= 0,
    colorClass: isImprovement 
      ? 'text-emerald-600 dark:text-emerald-400'
      : value === 0 
        ? 'text-muted-foreground'
        : 'text-red-600 dark:text-red-400',
    icon: value > 0 ? 'up' : value < 0 ? 'down' : 'minus',
  };
}

/**
 * Get status badge config based on change analysis
 */
export function getStatusBadgeConfig(
  status: 'improved' | 'worsened' | 'unchanged' | 'new'
): StatusBadgeConfig {
  const configs: Record<string, StatusBadgeConfig> = {
    improved: {
      label: 'Improved',
      variant: 'success',
      colorClass: 'bg-emerald-100 text-emerald-800 border-emerald-300',
      icon: '✓',
    },
    worsened: {
      label: 'Worsened',
      variant: 'destructive',
      colorClass: 'bg-red-100 text-red-800 border-red-300',
      icon: '✗',
    },
    unchanged: {
      label: 'Unchanged',
      variant: 'outline',
      colorClass: 'bg-gray-100 text-gray-800 border-gray-300',
      icon: '−',
    },
    new: {
      label: 'New',
      variant: 'default',
      colorClass: 'bg-blue-100 text-blue-800 border-blue-300',
      icon: 'N',
    },
  };
  
  return configs[status] || configs.unchanged;
}

/**
 * Format category name for display
 */
export function formatCategoryName(category: string): string {
  return category
    .split('_')
    .map(word => word.charAt(0).toUpperCase() + word.slice(1).toLowerCase())
    .join(' ');
}

/**
 * Get severity color class
 */
export function getSeverityColor(severity: string): string {
  const colors: Record<string, string> = {
    CRITICAL: 'bg-red-500 text-white',
    HIGH: 'bg-orange-500 text-white',
    MEDIUM: 'bg-yellow-500 text-black',
    LOW: 'bg-blue-500 text-white',
    INFO: 'bg-gray-400 text-white',
  };
  return colors[severity] || 'bg-gray-400 text-white';
}
