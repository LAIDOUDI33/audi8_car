'use client';

/**
 * Comparative Reports Component - Before/After Security Comparison
 * 
 * Provides comprehensive comparison reports for tracking security posture over time.
 * Features:
 * - Baseline and comparison scan selection
 * - Executive summary with delta metrics
 * - Vulnerability trend visualization
 * - Asset risk change tracking
 * - Category shift analysis
 * - Remediation progress monitoring
 * - Compliance impact assessment
 * - Export capabilities (PDF, CSV, HTML)
 */

import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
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
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import {
  ArrowUp,
  ArrowDown,
  Minus,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  TrendingUp,
  TrendingDown,
  MinusCircle,
  FileText,
  Download,
  BarChart3,
  Shield,
  Calendar,
  Clock,
  Target,
  AlertCircle,
  ChevronUp,
  ChevronDown,
  RefreshCw,
  Table,
  PieChart,
  Activity,
  Zap,
  Eye,
  FileSpreadsheet,
  Printer,
  Share2,
  History,
  Filter,
  ChevronRight,
  Loader2,
  ArrowRightLeft,
  GitCompare,
  CheckSquare,
  Square,
  ExternalLink,
  Info,
  Server,
} from 'lucide-react';

// Import types
import {
  ComparisonReport,
  ScanSummary,
  ExecutiveSummary,
  VulnerabilityChange,
  AssetChange,
  CategoryComparison,
  RemediationItem,
  getDeltaDisplay,
  getStatusBadgeConfig,
  formatCategoryName,
  getSeverityColor,
} from '@/lib/comparison-types';

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

interface ComparativeReportsProps {
  availableScans?: ScanSummary[];
  onExport?: (format: string) => void;
  className?: string;
}

interface ScanOption {
  id: string;
  name: string;
  status: string;
  scanType: string;
  createdAt: string;
  totalVulns: number;
  riskScore: number;
}

// ============================================================================
// DELTA BADGE COMPONENT
// ============================================================================

interface DeltaBadgeProps {
  value: number;
  showIcon?: boolean;
  inverseColor?: boolean; // If true, positive values are green (good)
  size?: 'sm' | 'md' | 'lg';
  label?: string;
}

export function DeltaBadge({ 
  value, 
  showIcon = true, 
  inverseColor = false,
  size = 'md',
  label 
}: DeltaBadgeProps) {
  const delta = getDeltaDisplay(value, !inverseColor);
  
  const sizeClasses = {
    sm: 'text-xs px-1.5 py-0.5',
    md: 'text-sm px-2 py-1',
    lg: 'text-base px-3 py-1.5',
  };

  const iconSize = {
    sm: 'h-3 w-3',
    md: 'h-4 w-4',
    lg: 'h-5 w-5',
  };

  return (
    <span className={`inline-flex items-center gap-1 font-mono font-semibold rounded-md ${sizeClasses[size]} ${delta.colorClass}`}>
      {showIcon && (
        delta.icon === 'up' ? (
          <ArrowUp className={iconSize[size]} />
        ) : delta.icon === 'down' ? (
          <ArrowDown className={iconSize[size]} />
        ) : (
          <Minus className={iconSize[size]} />
        )
      )}
      <span>{delta.formatted}</span>
      {label && <span className="text-muted-foreground ml-1">{label}</span>}
    </span>
  );
}

// ============================================================================
// STATUS INDICATOR COMPONENT
// ============================================================================

interface StatusIndicatorProps {
  status: 'improved' | 'worsened' | 'unchanged' | 'new';
  showLabel?: boolean;
  compact?: boolean;
}

export function StatusIndicator({ status, showLabel = true, compact = false }: StatusIndicatorProps) {
  const config = getStatusBadgeConfig(status);
  
  if (compact) {
    return (
      <span className={`inline-flex items-center justify-center w-6 h-6 rounded-full text-xs font-bold ${config.colorClass}`}>
        {config.icon}
      </span>
    );
  }

  return (
    <Badge variant="outline" className={`${config.colorClass} border`}>
      <span className="mr-1">{config.icon}</span>
      {showLabel && config.label}
    </Badge>
  );
}

// ============================================================================
// MINI SPARKLINE COMPONENT (SVG-based simple trend line)
// ============================================================================

interface SparklineProps {
  data: number[];
  width?: number;
  height?: number;
  color?: string;
  showArea?: boolean;
}

export function Sparkline({ 
  data, 
  width = 80, 
  height = 30, 
  color = 'currentColor', 
  showArea = true 
}: SparklineProps) {
  if (!data || data.length < 2) {
    return (
      <svg width={width} height={height} className="opacity-30">
        <line x1="0" y1={height/2} x2={width} y2={height/2} stroke="currentColor" strokeWidth="1" strokeDasharray="2,2" />
      </svg>
    );
  }

  const max = Math.max(...data);
  const min = Math.min(...data);
  const range = max - min || 1;

  const points = data.map((value, index) => ({
    x: (index / (data.length - 1)) * width,
    y: height - ((value - min) / range) * (height * 0.8) - height * 0.1,
  }));

  const pathD = points.map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x} ${p.y}`).join(' ');
  const areaD = `${pathD} L ${width} ${height} L 0 ${height} Z`;

  // Determine color based on trend
  const trendColor = data[data.length - 1] <= data[0] ? '#10b981' : '#ef4444';

  return (
    <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`}>
      {showArea && (
        <path d={areaD} fill={trendColor} fillOpacity="0.15" />
      )}
      <path 
        d={pathD} 
        fill="none" 
        stroke={trendColor} 
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      {/* End point dot */}
      <circle 
        cx={points[points.length - 1].x} 
        cy={points[points.length - 1].y} 
        r="3" 
        fill={trendColor}
      />
    </svg>
  );
}

// ============================================================================
// BEFORE/AFTER COMPARISON CARD COMPONENT
// ============================================================================

interface ComparisonCardProps {
  beforeValue: number | string;
  afterValue: number | string;
  label: string;
  format?: 'number' | 'percent' | 'score';
  inverseGood?: boolean;
  subtitle?: string;
}

export function ComparisonCard({
  beforeValue,
  afterValue,
  label,
  format = 'number',
  inverseGood = false,
  subtitle,
}: ComparisonCardProps) {
  const beforeNum = typeof beforeValue === 'number' ? beforeValue : parseFloat(beforeValue as string) || 0;
  const afterNum = typeof afterValue === 'number' ? afterValue : parseFloat(afterValue as string) || 0;
  const delta = afterNum - beforeNum;

  const formatValue = (val: number | string) => {
    const num = typeof val === 'number' ? val : parseFloat(val as string);
    if (format === 'percent') return `${num}%`;
    if (format === 'score') return num.toString();
    return num.toString();
  };

  return (
    <Card className="overflow-hidden">
      <CardContent className="p-4">
        <div className="flex items-center justify-between mb-3">
          <span className="text-sm font-medium text-muted-foreground">{label}</span>
          <DeltaBadge value={delta} inverseColor={inverseGood} size="sm" />
        </div>
        
        <div className="grid grid-cols-2 gap-4">
          {/* Before */}
          <div className="text-center p-2 rounded-lg bg-red-500/5 border border-red-500/10">
            <div className="text-xs text-red-600 dark:text-red-400 mb-1">Before</div>
            <div className="text-xl font-bold text-red-700 dark:text-red-300">
              {formatValue(beforeValue)}
            </div>
          </div>
          
          {/* After */}
          <div className="text-center p-2 rounded-lg bg-emerald-500/5 border border-emerald-500/10">
            <div className="text-xs text-emerald-600 dark:text-emerald-400 mb-1">After</div>
            <div className="text-xl font-bold text-emerald-700 dark:text-emerald-300">
              {formatValue(afterValue)}
            </div>
          </div>
        </div>

        {subtitle && (
          <p className="text-xs text-muted-foreground mt-2 text-center">{subtitle}</p>
        )}
      </CardContent>
    </Card>
  );
}

// ============================================================================
// MAIN COMPARATIVE REPORTS COMPONENT
// ============================================================================

export function ComparativeReports({ 
  availableScans, 
  onExport,
  className = '' 
}: ComparativeReportsProps) {
  // State management
  const [scans, setScans] = useState<ScanOption[]>([]);
  const [baselineScanId, setBaselineScanId] = useState<string>('');
  const [comparisonScanId, setComparisonScanId] = useState<string>('');
  const [isGenerating, setIsGenerating] = useState(false);
  const [comparisonReport, setComparisonReport] = useState<ComparisonReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<'overview' | 'vulnerabilities' | 'assets' | 'remediation'>('overview');
  const [showHistoryDialog, setShowHistoryDialog] = useState(false);

  // Fetch available scans on mount
  useEffect(() => {
    fetchAvailableScans();
  }, []);

  const fetchAvailableScans = useCallback(async () => {
    try {
      const response = await fetch('/api/reports/comparison');
      const result = await response.json();
      
      if (result.success && result.data) {
        setScans(result.data.map((scan: any) => ({
          id: scan.id,
          name: scan.name,
          status: scan.status,
          scanType: scan.scanType,
          createdAt: scan.createdAt,
          totalVulns: scan.totalVulnerabilities || 0,
          riskScore: scan.riskScore || 0,
        })));
      }
    } catch (err) {
      console.error('Failed to fetch scans:', err);
    }
  }, []);

  // Generate comparison report
  const handleGenerateComparison = async () => {
    if (!baselineScanId || !comparisonScanId) {
      setError('Please select both baseline and comparison scans');
      return;
    }

    setIsGenerating(true);
    setError(null);

    try {
      const response = await fetch('/api/reports/comparison', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          baselineScanId,
          comparisonScanId,
          options: {
            includeComplianceImpact: true,
            includeRecurringAnalysis: true,
          },
        }),
      });

      const result = await response.json();

      if (result.success && result.data) {
        setComparisonReport(result.data);
      } else {
        setError(result.error || 'Failed to generate comparison report');
      }
    } catch (err) {
      setError('Network error occurred while generating comparison');
      console.error(err);
    } finally {
      setIsGenerating(false);
    }
  };

  // Export handlers
  const handleExportPDF = () => {
    if (!comparisonReport) return;
    window.print();
  };

  const handleExportCSV = () => {
    if (!comparisonReport) return;
    
    // Generate CSV content
    const rows = [
      ['Metric', 'Before', 'After', 'Delta'],
      ['Risk Score', comparisonReport.baselineScan.riskScore, comparisonReport.comparisonScan.riskScore, comparisonReport.executiveSummary.riskScoreDelta],
      ['Total Vulnerabilities', comparisonReport.baselineScan.totalVulnerabilities, comparisonReport.comparisonScan.totalVulnerabilities, comparisonReport.executiveSummary.vulnerabilityCountDelta],
      ['Remediation Rate', '-', `${comparisonReport.executiveSummary.remediationRate}%`, '-'],
      [],
      ['Asset Changes'],
      ...comparisonReport.assetChanges.map(a => [
        a.assetName,
        a.beforeScore,
        a.afterScore,
        a.scoreDelta,
        a.status,
      ]),
    ];

    const csvContent = rows.map(row => row.join(',')).join('\n');
    const blob = new Blob([csvContent], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `comparison-report-${new Date().toISOString().split('T')[0]}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  // Get selected scan info
  const baselineScan = scans.find(s => s.id === baselineScanId);
  const comparisonScan = scans.find(s => s.id === comparisonScanId);

  return (
    <div className={`space-y-6 ${className}`}>
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold tracking-tight flex items-center gap-3">
            <GitCompare className="h-7 w-7 text-primary" />
            Comparative Reports
          </h2>
          <p className="text-sm text-muted-foreground mt-1">
            Compare security scans to track vulnerability trends and remediation progress
          </p>
        </div>
        <div className="flex gap-2">
          <Button
            variant="outline"
            size="sm"
            onClick={() => setShowHistoryDialog(true)}
            className="gap-2"
          >
            <History className="h-4 w-4" />
            History
          </Button>
        </div>
      </div>

      {/* ======================================== */}
      {/* SCAN SELECTION INTERFACE               */}
      {/* ======================================== */}
      <Card className="border-primary/20 bg-gradient-to-r from-primary/5 via-purple-500/5 to-primary/5">
        <CardHeader className="pb-4">
          <CardTitle className="text-base font-semibold flex items-center gap-2">
            <ArrowRightLeft className="h-5 w-5 text-primary" />
            Select Scans for Comparison
          </CardTitle>
          <CardDescription>
            Choose a baseline (earlier) scan and a comparison (later) scan to analyze changes
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="grid md:grid-cols-2 gap-6">
            {/* Baseline Scan Selector */}
            <div className="space-y-2">
              <Label htmlFor="baseline-scan" className="flex items-center gap-2">
                <div className="w-3 h-3 rounded-full bg-red-500" />
                Baseline Scan (Before)
              </Label>
              <Select value={baselineScanId} onValueChange={setBaselineScanId}>
                <SelectTrigger id="baseline-scan" className="bg-background">
                  <SelectValue placeholder="Select earlier scan..." />
                </SelectTrigger>
                <SelectContent>
                  {scans.map((scan) => (
                    <SelectItem key={scan.id} value={scan.id} disabled={scan.id === comparisonScanId}>
                      <div className="flex items-center gap-2">
                        <span className="truncate max-w-[200px]">{scan.name}</span>
                        <Badge variant="outline" className="text-[10px] ml-auto">
                          Risk: {scan.riskScore}
                        </Badge>
                      </div>
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              
              {baselineScan && (
                <div className="mt-2 p-3 rounded-lg bg-red-50 dark:bg-red-950/20 border border-red-200 dark:border-red-800">
                  <div className="flex justify-between text-sm">
                    <span className="font-medium">{baselineScan.name}</span>
                    <span className="text-muted-foreground">
                      {new Date(baselineScan.createdAt).toLocaleDateString()}
                    </span>
                  </div>
                  <div className="flex gap-4 mt-2 text-xs text-muted-foreground">
                    <span>{baselineScan.totalVulns} vulnerabilities</span>
                    <span>Risk Score: {baselineScan.riskScore}</span>
                  </div>
                </div>
              )}
            </div>

            {/* Comparison Scan Selector */}
            <div className="space-y-2">
              <Label htmlFor="comparison-scan" className="flex items-center gap-2">
                <div className="w-3 h-3 rounded-full bg-emerald-500" />
                Comparison Scan (After)
              </Label>
              <Select value={comparisonScanId} onValueChange={setComparisonScanId}>
                <SelectTrigger id="comparison-scan" className="bg-background">
                  <SelectValue placeholder="Select later scan..." />
                </SelectTrigger>
                <SelectContent>
                  {scans.map((scan) => (
                    <SelectItem key={scan.id} value={scan.id} disabled={scan.id === baselineScanId}>
                      <div className="flex items-center gap-2">
                        <span className="truncate max-w-[200px]">{scan.name}</span>
                        <Badge variant="outline" className="text-[10px] ml-auto">
                          Risk: {scan.riskScore}
                        </Badge>
                      </div>
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              
              {comparisonScan && (
                <div className="mt-2 p-3 rounded-lg bg-emerald-50 dark:bg-emerald-950/20 border border-emerald-200 dark:border-emerald-800">
                  <div className="flex justify-between text-sm">
                    <span className="font-medium">{comparisonScan.name}</span>
                    <span className="text-muted-foreground">
                      {new Date(comparisonScan.createdAt).toLocaleDateString()}
                    </span>
                  </div>
                  <div className="flex gap-4 mt-2 text-xs text-muted-foreground">
                    <span>{comparisonScan.totalVulns} vulnerabilities</span>
                    <span>Risk Score: {comparisonScan.riskScore}</span>
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* Error Display */}
          {error && (
            <div className="mt-4 p-3 rounded-lg bg-red-50 dark:bg-red-950/20 border border-red-200 dark:border-red-800 flex items-start gap-2">
              <AlertCircle className="h-5 w-5 text-red-500 shrink-0 mt-0.5" />
              <span className="text-sm text-red-700 dark:text-red-300">{error}</span>
            </div>
          )}

          {/* Generate Button */}
          <div className="mt-6 flex justify-center">
            <Button
              onClick={handleGenerateComparison}
              disabled={!baselineScanId || !comparisonScanId || isGenerating}
              size="lg"
              className="gap-3 bg-gradient-to-r from-primary to-purple-600 hover:from-primary/90 hover:to-purple-600/90 px-8"
            >
              {isGenerating ? (
                <>
                  <Loader2 className="h-5 w-5 animate-spin" />
                  Generating Comparison...
                </>
              ) : (
                <>
                  <BarChart3 className="h-5 w-5" />
                  Generate Comparison Report
                </>
              )}
            </Button>
          </div>
        </CardContent>
      </Card>

      {/* ======================================== */}
      {/* COMPARISON DASHBOARD                   */}
      {/* ======================================== */}
      {comparisonReport && (
        <div className="space-y-6 print:space-y-4">
          {/* Tab Navigation */}
          <Tabs value={activeTab} onValueChange={(v) => setActiveTab(v as any)} className="w-full">
            <TabsList className="grid w-full grid-cols-4 lg:w-auto lg:inline-grid">
              <TabsTrigger value="overview" className="gap-2">
                <Eye className="h-4 w-4" />
                <span className="hidden sm:inline">Overview</span>
              </TabsTrigger>
              <TabsTrigger value="vulnerabilities" className="gap-2">
                <AlertTriangle className="h-4 w-4" />
                <span className="hidden sm:inline">Vulnerabilities</span>
              </TabsTrigger>
              <TabsTrigger value="assets" className="gap-2">
                <Server className="h-4 w-4" />
                <span className="hidden sm:inline">Assets</span>
              </TabsTrigger>
              <TabsTrigger value="remediation" className="gap-2">
                <CheckCircle2 className="h-4 w-4" />
                <span className="hidden sm:inline">Remediation</span>
              </TabsTrigger>
            </TabsList>

            {/* ===== OVERVIEW TAB ===== */}
            <TabsContent value="overview" className="space-y-6 mt-6">
              {/* Executive Summary Card */}
              <ExecutiveSummaryCard summary={comparisonReport.executiveSummary} />

              {/* Quick Metrics Grid */}
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
                <ComparisonCard
                  beforeValue={comparisonReport.baselineScan.riskScore}
                  afterValue={comparisonReport.comparisonScan.riskScore}
                  label="Overall Risk Score"
                  format="score"
                  subtitle="Lower is better"
                />
                <ComparisonCard
                  beforeValue={comparisonReport.baselineScan.totalVulnerabilities}
                  afterValue={comparisonReport.comparisonScan.totalVulnerabilities}
                  label="Total Vulnerabilities"
                  subtitle="Fewer is better"
                />
                <ComparisonCard
                  beforeValue={100 - comparisonReport.executiveSummary.remediationRate}
                  afterValue={comparisonReport.executiveSummary.remediationRate}
                  label="Remediation Rate"
                  format="percent"
                  inverseGood
                  subtitle="% of issues resolved"
                />
                <Card className="overflow-hidden">
                  <CardContent className="p-4">
                    <div className="text-sm font-medium text-muted-foreground mb-2">Time Period</div>
                    <div className="flex items-center gap-2">
                      <Clock className="h-5 w-5 text-blue-500" />
                      <span className="text-xl font-bold">
                        {comparisonReport.executiveSummary.timeframeDays} days
                      </span>
                    </div>
                    <div className="text-xs text-muted-foreground mt-1">
                      Between scans
                    </div>
                  </CardContent>
                </Card>
              </div>

              {/* Vulnerability Trend Chart */}
              <VulnerabilityTrendChart 
                newCount={comparisonReport.executiveSummary.newVulnCount}
                resolvedCount={comparisonReport.executiveSummary.resolvedVulnCount}
                recurringCount={comparisonReport.executiveSummary.recurringVulnCount}
                unchangedCount={comparisonReport.vulnerabilityChanges.unchanged.length}
                severityBefore={comparisonReport.baselineScan.severityBreakdown}
                severityAfter={comparisonReport.comparisonScan.severityBreakdown}
              />

              {/* Category Shift Overview */}
              <CategoryShiftOverview categories={comparisonReport.categoryBreakdown.slice(0, 6)} />

              {/* Compliance Impact (if available) */}
              {comparisonReport.complianceImpact && (
                <ComplianceImpactSection impact={comparisonReport.complianceImpact} />
              )}
            </TabsContent>

            {/* ===== VULNERABILITIES TAB ===== */}
            <TabsContent value="vulnerabilities" className="space-y-6 mt-6">
              {/* Change Summary Cards */}
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                <ChangeSummaryCard
                  title="New Findings"
                  count={comparisonReport.vulnerabilityChanges.new.length}
                  type="danger"
                  icon={<Zap className="h-5 w-5" />}
                />
                <ChangeSummaryCard
                  title="Resolved"
                  count={comparisonReport.vulnerabilityChanges.resolved.length}
                  type="success"
                  icon={<CheckCircle2 className="h-5 w-5" />}
                />
                <ChangeSummaryCard
                  title="Unchanged"
                  count={comparisonReport.vulnerabilityChanges.unchanged.length}
                  type="neutral"
                  icon={<MinusCircle className="h-5 w-5" />}
                />
                <ChangeSummaryCard
                  title="Regressed"
                  count={comparisonReport.vulnerabilityChanges.regressed.length}
                  type="warning"
                  icon={<AlertTriangle className="h-5 w-5" />}
                />
              </div>

              {/* Detailed Vulnerability Lists */}
              <VulnerabilityChangeList
                title="New Vulnerabilities Requiring Attention"
                changes={comparisonReport.vulnerabilityChanges.new}
                type="new"
              />
              <VulnerabilityChangeList
                title="Resolved Vulnerabilities"
                changes={comparisonReport.vulnerabilityChanges.resolved}
                type="resolved"
              />
              {comparisonReport.vulnerabilityChanges.regressed.length > 0 && (
                <VulnerabilityChangeList
                  title="Regressed Vulnerabilities (Worsened)"
                  changes={comparisonReport.vulnerabilityChanges.regressed}
                  type="regressed"
                />
              )}

              {/* Full Category Breakdown */}
              <FullCategoryBreakdown categories={comparisonReport.categoryBreakdown} />
            </TabsContent>

            {/* ===== ASSETS TAB ===== */}
            <TabsContent value="assets" className="space-y-6 mt-6">
              <AssetRiskTable assets={comparisonReport.assetChanges} />
            </TabsContent>

            {/* ===== REMEDIATION TAB ===== */}
            <TabsContent value="remediation" className="space-y-6 mt-6">
              <RemediationProgressSection
                remediationItems={comparisonReport.remediationProgress}
                newFindings={comparisonReport.vulnerabilityChanges.new}
                recurringFindings={comparisonReport.vulnerabilityChanges.recurring}
                overallRate={comparisonReport.executiveSummary.remediationRate}
              />
            </TabsContent>
          </Tabs>

          {/* Export Options */}
          <Card className="border-dashed">
            <CardHeader className="pb-4">
              <CardTitle className="text-base font-semibold flex items-center gap-2">
                <Download className="h-5 w-5 text-primary" />
                Export Comparison Report
              </CardTitle>
              <CardDescription>
                Download this comparison in various formats for sharing or archiving
              </CardDescription>
            </CardHeader>
            <CardContent>
              <div className="flex flex-wrap gap-3">
                <Button
                  variant="outline"
                  onClick={handleExportPDF}
                  className="gap-2"
                >
                  <Printer className="h-4 w-4" />
                  Print / PDF
                </Button>
                <Button
                  variant="outline"
                  onClick={handleExportCSV}
                  className="gap-2"
                >
                  <FileSpreadsheet className="h-4 w-4" />
                  Export CSV
                </Button>
                <Button
                  variant="outline"
                  onClick={() => {
                    const dataStr = JSON.stringify(comparisonReport, null, 2);
                    const blob = new Blob([dataStr], { type: 'application/json' });
                    const url = URL.createObjectURL(blob);
                    const a = document.createElement('a');
                    a.href = url;
                    a.download = `comparison-report-${Date.now()}.json`;
                    a.click();
                  }}
                  className="gap-2"
                >
                  <FileText className="h-4 w-4" />
                  Export JSON
                </Button>
              </div>
            </CardContent>
          </Card>
        </div>
      )}

      {/* History Dialog */}
      <Dialog open={showHistoryDialog} onOpenChange={setShowHistoryDialog}>
        <DialogContent className="max-w-3xl max-h-[80vh] overflow-hidden">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <History className="h-5 w-5" />
              Comparison History
            </DialogTitle>
            <DialogDescription>
              View previously generated comparison reports
            </DialogDescription>
          </DialogHeader>
          <ComparisonHistoryList onSelect={(baselineId, compId) => {
            setBaselineScanId(baselineId);
            setComparisonScanId(compId);
            setShowHistoryDialog(false);
          }} />
        </DialogContent>
      </Dialog>
    </div>
  );
}

// ============================================================================
// SUB-COMPONENTS
// ============================================================================

// Executive Summary Card
function ExecutiveSummaryCard({ summary }: { summary: ExecutiveSummary }) {
  return (
    <Card className="overflow-hidden border-2 border-primary/20">
      <div className={`p-6 ${
        summary.overallStatus === 'improved' ? 'bg-gradient-to-r from-emerald-500/10 to-teal-500/10' :
        summary.overallStatus === 'worsened' ? 'bg-gradient-to-r from-red-500/10 to-orange-500/10' :
        'bg-gradient-to-r from-gray-500/10 to-slate-500/10'
      }`}>
        <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
          <div>
            <div className="flex items-center gap-3 mb-2">
              {summary.overallStatus === 'improved' && <TrendingUp className="h-8 w-8 text-emerald-500" />}
              {summary.overallStatus === 'worsened' && <TrendingDown className="h-8 w-8 text-red-500" />}
              {summary.overallStatus === 'unchanged' && <MinusCircle className="h-8 w-8 text-gray-500" />}
              <h3 className="text-xl font-bold capitalize">
                Security Posture {summary.overallStatus}
              </h3>
              <StatusIndicator status={summary.overallStatus} />
            </div>
            <p className="text-muted-foreground">
              {summary.timeframeDays}-day comparison period •{' '}
              {summary.remediationRate}% remediation rate
            </p>
          </div>
          
          <div className="flex gap-4">
            <div className="text-center p-4 rounded-xl bg-white/50 dark:bg-black/20">
              <DeltaBadge value={summary.riskScoreDelta} size="lg" inverseColor />
              <div className="text-xs text-muted-foreground mt-1">Risk Score</div>
            </div>
            <div className="text-center p-4 rounded-xl bg-white/50 dark:bg-black/20">
              <DeltaBadge value={summary.vulnerabilityCountDelta} size="lg" />
              <div className="text-xs text-muted-foreground mt-1">Vulnerabilities</div>
            </div>
          </div>
        </div>
      </div>
      
      <CardContent className="pt-4">
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-center">
          <div>
            <div className="text-2xl font-bold text-red-500">{summary.newVulnCount}</div>
            <div className="text-xs text-muted-foreground">New Vulns</div>
          </div>
          <div>
            <div className="text-2xl font-bold text-emerald-500">{summary.resolvedVulnCount}</div>
            <div className="text-xs text-muted-foreground">Resolved</div>
          </div>
          <div>
            <div className="text-2xl font-bold text-orange-500">{summary.recurringVulnCount}</div>
            <div className="text-xs text-muted-foreground">Recurring</div>
          </div>
          <div>
            <div className="text-2xl font-bold text-blue-500">{summary.remediationRate}%</div>
            <div className="text-xs text-muted-foreground">Fix Rate</div>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

// Vulnerability Trend Chart (CSS/SVG based)
function VulnerabilityTrendChart({
  newCount,
  resolvedCount,
  recurringCount,
  unchangedCount,
  severityBefore,
  severityAfter,
}: {
  newCount: number;
  resolvedCount: number;
  recurringCount: number;
  unchangedCount: number;
  severityBefore: { critical: number; high: number; medium: number; low: number; info: number };
  severityAfter: { critical: number; high: number; medium: number; low: number; info: number };
}) {
  const trendData = [
    { label: 'New', value: newCount, color: 'bg-red-500' },
    { label: 'Resolved', value: resolvedCount, color: 'bg-emerald-500' },
    { label: 'Recurring', value: recurringCount, color: 'bg-orange-500' },
    { label: 'Unchanged', value: unchangedCount, color: 'bg-gray-400' },
  ];

  const maxValue = Math.max(...trendData.map(d => d.value), 1);

  const severityLabels = ['Critical', 'High', 'Medium', 'Low', 'Info'];
  const severityKeys = ['critical', 'high', 'medium', 'low', 'info'] as const;

  return (
    <div className="grid md:grid-cols-2 gap-6">
      {/* Change Summary Bars */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-base font-semibold">Vulnerability Changes</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          {trendData.map(item => (
            <div key={item.label} className="space-y-1">
              <div className="flex justify-between text-sm">
                <span>{item.label}</span>
                <span className="font-semibold">{item.value}</span>
              </div>
              <div className="h-6 bg-muted rounded-full overflow-hidden">
                <div
                  className={`h-full ${item.color} transition-all duration-500 rounded-full`}
                  style={{ width: `${(item.value / maxValue) * 100}%` }}
                />
              </div>
            </div>
          ))}
        </CardContent>
      </Card>

      {/* Severity Comparison (Side-by-side bars) */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-base font-semibold">Severity Breakdown Comparison</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          {severityKeys.map(key => {
            const beforeVal = severityBefore[key];
            const afterVal = severityAfter[key];
            const maxVal = Math.max(beforeVal, afterVal, 1);

            return (
              <div key={key} className="space-y-1">
                <div className="flex justify-between text-xs">
                  <span className="capitalize font-medium">{key}</span>
                  <span className="font-mono">
                    <span className="text-red-500">{beforeVal}</span>
                    {' → '}
                    <span className="text-emerald-500">{afterVal}</span>
                  </span>
                </div>
                <div className="flex gap-1 h-5">
                  <div className="flex-1 bg-muted rounded-l overflow-hidden">
                    <div
                      className="h-full bg-red-400/70 rounded-l"
                      style={{ width: `${(beforeVal / maxVal) * 100}%` }}
                    />
                  </div>
                  <div className="flex-1 bg-muted rounded-r overflow-hidden">
                    <div
                      className="h-full bg-emerald-400/70 rounded-r"
                      style={{ width: `${(afterVal / maxVal) * 100}%` }}
                    />
                  </div>
                </div>
              </div>
            );
          })}
          
          <div className="flex gap-4 text-xs text-muted-foreground pt-2 border-t">
            <div className="flex items-center gap-1">
              <div className="w-3 h-3 bg-red-400/70 rounded" /> Before
            </div>
            <div className="flex items-center gap-1">
              <div className="w-3 h-3 bg-emerald-400/70 rounded" /> After
            </div>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}

// Category Shift Overview
function CategoryShiftOverview({ categories }: { categories: CategoryComparison[] }) {
  return (
    <Card>
      <CardHeader className="pb-3">
        <CardTitle className="text-base font-semibold flex items-center gap-2">
          <PieChart className="h-5 w-5" />
          Top Category Shifts
        </CardTitle>
      </CardHeader>
      <CardContent>
        <div className="rounded-lg border overflow-hidden">
          <table className="w-full text-sm">
            <thead className="bg-muted/50">
              <tr>
                <th className="text-left p-3 font-semibold">Category</th>
                <th className="text-right p-3 font-semibold">Before</th>
                <th className="text-right p-3 font-semibold">After</th>
                <th className="text-right p-3 font-semibold">Δ</th>
                <th className="text-right p-3 font-semibold">Change</th>
                <th className="text-center p-3 font-semibold">Status</th>
              </tr>
            </thead>
            <tbody>
              {categories.map(cat => (
                <tr key={cat.category} className="border-t hover:bg-accent/20">
                  <td className="p-3 font-medium">
                    <span>{cat.displayName}</span>
                    {cat.owaspCategory && (
                      <Badge variant="outline" className="ml-2 text-[10px]">
                        {cat.owaspCategory.split(':')[0]}
                      </Badge>
                    )}
                  </td>
                  <td className="p-3 text-right font-mono text-red-600">{cat.beforeCount}</td>
                  <td className="p-3 text-right font-mono text-emerald-600">{cat.afterCount}</td>
                  <td className="p-3 text-right">
                    <DeltaBadge value={cat.countDelta} size="sm" />
                  </td>
                  <td className="p-3 text-right font-mono text-muted-foreground">
                    {cat.changePercent > 0 ? '+' : ''}{cat.changePercent}%
                  </td>
                  <td className="p-3 text-center">
                    <StatusIndicator 
                      status={
                        cat.countDelta < 0 ? 'improved' :
                        cat.countDelta > 0 ? 'worsened' : 'unchanged'
                      } 
                      compact 
                    />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </CardContent>
    </Card>
  );
}

// Compliance Impact Section
function ComplianceImpactSection({ impact }: { impact: NonNullable<ComparisonReport['complianceImpact']> }) {
  return (
    <Card>
      <CardHeader className="pb-3">
        <CardTitle className="text-base font-semibold flex items-center gap-2">
          <Shield className="h-5 w-5" />
          OWASP Top 10 Coverage Impact
        </CardTitle>
        <CardDescription>
          How your security controls have changed across OWASP categories
        </CardDescription>
      </CardHeader>
      <CardContent>
        <div className="grid md:grid-cols-2 gap-6">
          {/* Overall Scores */}
          <div className="grid grid-cols-2 gap-4">
            <div className="p-4 rounded-lg bg-red-50 dark:bg-red-950/20 border border-red-200 dark:border-red-800 text-center">
              <div className="text-2xl font-bold text-red-600">
                {impact.overallComplianceScoreBefore}
              </div>
              <div className="text-xs text-muted-foreground">Baseline Score</div>
            </div>
            <div className="p-4 rounded-lg bg-emerald-50 dark:bg-emerald-950/20 border border-emerald-200 dark:border-emerald-800 text-center">
              <div className="text-2xl font-bold text-emerald-600">
                {impact.overallComplianceScoreAfter}
              </div>
              <div className="text-xs text-muted-foreground">Current Score</div>
            </div>
          </div>

          {/* Control Effectiveness */}
          <div className="flex items-center justify-center">
            <div className="text-center">
              <div className="text-sm text-muted-foreground mb-2">Control Effectiveness Delta</div>
              <DeltaBadge 
                value={impact.controlEffectivenessDelta} 
                size="lg" 
                inverseColor 
              />
            </div>
          </div>
        </div>

        {/* OWASP Categories Detail */}
        <div className="mt-6 space-y-2">
          {impact.owaspTop10Coverage.map(owasp => (
            <div key={owasp.categoryId} className="flex items-center gap-4 p-3 rounded-lg bg-muted/30">
              <Badge variant="outline" className="shrink-0 w-12 justify-center">
                {owasp.categoryId}
              </Badge>
              <span className="flex-1 text-sm font-medium">{owasp.category}</span>
              <span className="text-sm font-mono text-red-500 w-12 text-right">{owasp.beforeVulns}</span>
              <ChevronRight className="h-4 w-4 text-muted-foreground" />
              <span className="text-sm font-mono text-emerald-500 w-12 text-right">{owasp.afterVulns}</span>
              <StatusIndicator 
                status={
                  owasp.status === 'improved' ? 'improved' :
                  owasp.status === 'new_risk' ? 'new' :
                  owasp.status === 'worsened' ? 'worsened' : 'unchanged'
                } 
                compact 
              />
            </div>
          ))}
        </div>
      </CardContent>
    </Card>
  );
}

// Change Summary Card
function ChangeSummaryCard({ 
  title, 
  count, 
  type, 
  icon 
}: { 
  title: string; 
  count: number; 
  type: 'success' | 'danger' | 'neutral' | 'warning';
  icon: React.ReactNode;
}) {
  const colors = {
    success: 'bg-emerald-500/10 border-emerald-500/20 text-emerald-600',
    danger: 'bg-red-500/10 border-red-500/20 text-red-600',
    neutral: 'bg-gray-500/10 border-gray-500/20 text-gray-600',
    warning: 'bg-orange-500/10 border-orange-500/20 text-orange-600',
  };

  return (
    <Card className={`${colors[type]}`}>
      <CardContent className="p-4 text-center">
        <div className="flex justify-center mb-2">{icon}</div>
        <div className="text-3xl font-bold">{count}</div>
        <div className="text-sm opacity-80">{title}</div>
      </CardContent>
    </Card>
  );
}

// Vulnerability Change List
function VulnerabilityChangeList({ 
  title, 
  changes, 
  type 
}: { 
  title: string; 
  changes: VulnerabilityChange[]; 
  type: 'new' | 'resolved' | 'regressed';
}) {
  if (changes.length === 0) return null;

  const borderColor = type === 'new' ? 'border-red-200 dark:border-red-800' :
                     type === 'resolved' ? 'border-emerald-200 dark:border-emerald-800' :
                     'border-orange-200 dark:border-orange-800';

  return (
    <Card className={`border ${borderColor}`}>
      <CardHeader className="pb-3">
        <CardTitle className="text-base font-semibold flex items-center gap-2">
          {type === 'new' && <Zap className="h-5 w-5 text-red-500" />}
          {type === 'resolved' && <CheckCircle2 className="h-5 w-5 text-emerald-500" />}
          {type === 'regressed' && <AlertTriangle className="h-5 w-5 text-orange-500" />}
          {title}
          <Badge variant="outline" className="ml-auto">{changes.length}</Badge>
        </CardTitle>
      </CardHeader>
      <CardContent>
        <ScrollArea className="max-h-96">
          <div className="rounded-lg border overflow-hidden">
            <table className="w-full text-sm">
              <thead className="bg-muted/50 sticky top-0">
                <tr>
                  <th className="text-left p-3 font-semibold">Severity</th>
                  <th className="text-left p-3 font-semibold">Title</th>
                  <th className="text-left p-3 font-semibold hidden sm:table-cell">Category</th>
                  <th className="text-left p-3 font-semibold hidden md:table-cell">Location</th>
                  <th className="text-left p-3 font-semibold">Asset</th>
                </tr>
              </thead>
              <tbody>
                {changes.slice(0, 20).map(vuln => (
                  <tr key={vuln.id} className="border-t hover:bg-accent/20">
                    <td className="p-3">
                      <Badge className={`text-[10px] ${getSeverityColor(vuln.severity)}`}>
                        {vuln.severity}
                      </Badge>
                      {vuln.previousSeverity && (
                        <span className="text-xs text-muted-foreground ml-1">
                          (was {vuln.previousSeverity})
                        </span>
                      )}
                    </td>
                    <td className="p-3 font-medium max-w-[200px] truncate">{vuln.title}</td>
                    <td className="p-3 text-muted-foreground text-xs hidden sm:table-cell">
                      {formatCategoryName(vuln.category)}
                    </td>
                    <td className="p-3 font-mono text-xs max-w-[150px] truncate hidden md:table-cell">
                      {vuln.location || '-'}
                    </td>
                    <td className="p-3 text-xs">{vuln.assetName || '-'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {changes.length > 20 && (
              <div className="p-3 text-center text-xs text-muted-foreground bg-muted/30">
                Showing 20 of {changes.length} vulnerabilities
              </div>
            )}
          </div>
        </ScrollArea>
      </CardContent>
    </Card>
  );
}

// Full Category Breakdown
function FullCategoryBreakdown({ categories }: { categories: CategoryComparison[] }) {
  return (
    <Card>
      <CardHeader className="pb-3">
        <CardTitle className="text-base font-semibold">Complete Category Analysis</CardTitle>
      </CardHeader>
      <CardContent>
        <div className="grid gap-3">
          {categories.map(cat => (
            <div key={cat.category} className="p-4 rounded-lg border bg-card">
              <div className="flex items-center justify-between mb-3">
                <div className="flex items-center gap-2">
                  <span className="font-medium">{cat.displayName}</span>
                  {cat.owaspCategory && (
                    <Badge variant="outline" className="text-[10px]">
                      {cat.owaspCategory}
                    </Badge>
                  )}
                </div>
                <div className="flex items-center gap-3">
                  <StatusIndicator 
                    status={
                      cat.countDelta < 0 ? 'improved' :
                      cat.countDelta > 0 ? 'worsened' : 'unchanged'
                    } 
                  />
                  <DeltaBadge value={cat.countDelta} size="sm" />
                </div>
              </div>
              
              {/* Severity breakdown bars */}
              <div className="grid grid-cols-5 gap-2 text-xs">
                {(['critical', 'high', 'medium', 'low', 'info'] as const).map(sev => {
                  const before = cat.severityBefore[sev];
                  const after = cat.severityAfter[sev];
                  const max = Math.max(before, after, 1);
                  
                  return (
                    <div key={sev} className="space-y-1">
                      <div className="capitalize text-muted-foreground">{sev}</div>
                      <div className="space-y-0.5">
                        <div className="h-2 bg-muted rounded overflow-hidden">
                          <div
                            className="h-full bg-red-400/60 rounded"
                            style={{ width: `${(before / max) * 100}%` }}
                          />
                        </div>
                        <div className="h-2 bg-muted rounded overflow-hidden">
                          <div
                            className="h-full bg-emerald-400/60 rounded"
                            style={{ width: `${(after / max) * 100}%` }}
                          />
                        </div>
                      </div>
                      <div className="flex justify-between font-mono">
                        <span className="text-red-500">{before}</span>
                        <span className="text-emerald-500">{after}</span>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          ))}
        </div>
      </CardContent>
    </Card>
  );
}

// Asset Risk Table
function AssetRiskTable({ assets }: { assets: AssetChange[] }) {
  return (
    <Card>
      <CardHeader className="pb-3">
        <CardTitle className="text-base font-semibold flex items-center gap-2">
          <Server className="h-5 w-5" />
          Asset Risk Changes
        </CardTitle>
        <CardDescription>
          How individual asset risk scores have changed between scans
        </CardDescription>
      </CardHeader>
      <CardContent>
        <div className="rounded-lg border overflow-hidden">
          <table className="w-full text-sm">
            <thead className="bg-muted/50">
              <tr>
                <th className="text-left p-3 font-semibold">Asset</th>
                <th className="text-right p-3 font-semibold">Before</th>
                <th className="text-right p-3 font-semibold">After</th>
                <th className="text-right p-3 font-semibold">Δ Score</th>
                <th className="text-right p-3 font-semibold hidden sm:table-cell">Δ Vulns</th>
                <th className="text-center p-3 font-semibold">Status</th>
              </tr>
            </thead>
            <tbody>
              {assets.map(asset => (
                <tr key={asset.assetId} className="border-t hover:bg-accent/20">
                  <td className="p-3">
                    <div className="font-medium font-mono text-xs">{asset.assetName}</div>
                    {asset.servicesAffected > 0 && (
                      <div className="text-xs text-muted-foreground">
                        {asset.servicesAffected} services
                      </div>
                    )}
                  </td>
                  <td className="p-3 text-right">
                    <span className="font-mono text-red-600">{asset.beforeScore}</span>
                  </td>
                  <td className="p-3 text-right">
                    <span className="font-mono text-emerald-600">{asset.afterScore}</span>
                  </td>
                  <td className="p-3 text-right">
                    <DeltaBadge value={asset.scoreDelta} size="sm" />
                  </td>
                  <td className="p-3 text-right hidden sm:table-cell">
                    <span className={`font-mono ${asset.vulnDelta <= 0 ? 'text-emerald-600' : 'text-red-600'}`}>
                      {asset.vulnDelta > 0 ? '+' : ''}{asset.vulnDelta}
                    </span>
                  </td>
                  <td className="p-3 text-center">
                    <StatusIndicator status={asset.status} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          
          {assets.length === 0 && (
            <div className="p-8 text-center text-muted-foreground">
              No asset data available for comparison
            </div>
          )}
        </div>
      </CardContent>
    </Card>
  );
}

// Remediation Progress Section
function RemediationProgressSection({
  remediationItems,
  newFindings,
  recurringFindings,
  overallRate,
}: {
  remediationItems: RemediationItem[];
  newFindings: VulnerabilityChange[];
  recurringFindings: VulnerabilityChange[];
  overallRate: number;
}) {
  return (
    <div className="space-y-6">
      {/* Overall Progress */}
      <Card className="overflow-hidden">
        <div className="p-6 bg-gradient-to-r from-emerald-500/10 to-teal-500/10">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-lg font-semibold flex items-center gap-2">
                <CheckCircle2 className="h-6 w-6 text-emerald-500" />
                Overall Remediation Progress
              </h3>
              <p className="text-sm text-muted-foreground mt-1">
                Track how effectively vulnerabilities are being addressed
              </p>
            </div>
            <div className="text-center">
              <div className="text-4xl font-bold text-emerald-600">{overallRate}%</div>
              <div className="text-xs text-muted-foreground">Success Rate</div>
            </div>
          </div>
          <Progress value={overallRate} className="mt-4 h-3" />
        </div>
      </Card>

      <div className="grid md:grid-cols-2 gap-6">
        {/* Fixed Vulnerabilities List */}
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-base font-semibold flex items-center gap-2">
              <CheckSquare className="h-5 w-5 text-emerald-500" />
              Fixed Vulnerabilities
              <Badge variant="outline" className="ml-auto">{remediationItems.length}</Badge>
            </CardTitle>
          </CardHeader>
          <CardContent>
            {remediationItems.length > 0 ? (
              <ScrollArea className="max-h-80">
                <div className="space-y-2">
                  {remediationItems.slice(0, 15).map(item => (
                    <div key={item.vulnerabilityId} className="p-3 rounded-lg bg-emerald-50 dark:bg-emerald-950/20 border border-emerald-200 dark:border-emerald-800">
                      <div className="flex items-start justify-between gap-2">
                        <div>
                          <div className="font-medium text-sm">{item.title}</div>
                          <div className="text-xs text-muted-foreground mt-1">{item.assetName}</div>
                        </div>
                        <Badge className={`text-[10px] ${getSeverityColor(item.severity)}`}>
                          {item.severity}
                        </Badge>
                      </div>
                      {item.daysToResolve !== undefined && (
                        <div className="text-xs text-emerald-600 mt-2">
                          Resolved in {item.daysToResolve} days
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </ScrollArea>
            ) : (
              <div className="text-center py-8 text-muted-foreground">
                <CheckCircle2 className="h-12 w-12 mx-auto mb-3 opacity-30" />
                <p>No fixed vulnerabilities recorded</p>
              </div>
            )}
          </CardContent>
        </Card>

        {/* New & Recurring Alerts */}
        <div className="space-y-6">
          {/* New Findings */}
          <Card className="border-red-200 dark:border-red-800">
            <CardHeader className="pb-3">
              <CardTitle className="text-base font-semibold flex items-center gap-2 text-red-600">
                <AlertCircle className="h-5 w-5" />
                New Findings Requiring Attention
                <Badge variant="destructive" className="ml-auto">{newFindings.length}</Badge>
              </CardTitle>
            </CardHeader>
            <CardContent>
              {newFindings.length > 0 ? (
                <ScrollArea className="max-h-48">
                  <div className="space-y-2">
                    {newFindings.slice(0, 5).map(vuln => (
                      <div key={vuln.id} className="p-2 rounded bg-red-50 dark:bg-red-950/20 text-sm">
                        <div className="font-medium truncate">{vuln.title}</div>
                        <div className="flex gap-2 mt-1">
                          <Badge className={`text-[10px] ${getSeverityColor(vuln.severity)}`}>
                            {vuln.severity}
                          </Badge>
                          <span className="text-xs text-muted-foreground">{vuln.assetName}</span>
                        </div>
                      </div>
                    ))}
                  </div>
                </ScrollArea>
              ) : (
                <p className="text-sm text-muted-foreground text-center py-4">No new findings</p>
              )}
            </CardContent>
          </Card>

          {/* Regression Alerts */}
          {recurringFindings.length > 0 && (
            <Card className="border-orange-200 dark:border-orange-800">
              <CardHeader className="pb-3">
                <CardTitle className="text-base font-semibold flex items-center gap-2 text-orange-600">
                  <RefreshCw className="h-5 w-5" />
                  Regression Alerts
                  <Badge variant="outline" className="ml-auto bg-orange-100 text-orange-800 border-orange-300">
                    {recurringFindings.length}
                  </Badge>
                </CardTitle>
              </CardHeader>
              <CardContent>
                <ScrollArea className="max-h-40">
                  <div className="space-y-2">
                    {recurringFindings.slice(0, 3).map(vuln => (
                      <div key={vuln.id} className="p-2 rounded bg-orange-50 dark:bg-orange-950/20 text-sm flex items-center gap-2">
                        <AlertTriangle className="h-4 w-4 text-orange-500 shrink-0" />
                        <span className="truncate">{vuln.title}</span>
                      </div>
                    ))}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>
          )}
        </div>
      </div>
    </div>
  );
}

// Comparison History List (for dialog)
function ComparisonHistoryList({ 
  onSelect 
}: { 
  onSelect: (baselineId: string, compId: string) => void 
}) {
  const [history, setHistory] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetch('/api/reports/comparison/history')
      .then(res => res.json())
      .then(data => {
        if (data.success) setHistory(data.data);
      })
      .finally(() => setLoading(false));
  }, []);

  if (loading) {
    return (
      <div className="flex items-center justify-center py-8">
        <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" />
      </div>
    );
  }

  if (history.length === 0) {
    return (
      <div className="text-center py-8 text-muted-foreground">
        <History className="h-12 w-12 mx-auto mb-3 opacity-30" />
        <p>No comparison history available</p>
        <p className="text-sm">Generate your first comparison to see it here</p>
      </div>
    );
  }

  return (
    <ScrollArea className="max-h-[60vh]">
      <div className="space-y-2">
        {history.map((item: any) => (
          <button
            key={item.id}
            onClick={() => onSelect(item.baselineScanId, item.comparisonScanId)}
            className="w-full p-4 rounded-lg border text-left hover:bg-accent/20 transition-colors"
          >
            <div className="flex items-center justify-between">
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-2 text-sm">
                  <span className="font-medium truncate">{item.baselineScanName}</span>
                  <ArrowRightLeft className="h-4 w-4 text-muted-foreground shrink-0" />
                  <span className="font-medium truncate">{item.comparisonScanName}</span>
                </div>
                <div className="text-xs text-muted-foreground mt-1">
                  {new Date(item.generatedAt).toLocaleDateString()}
                </div>
              </div>
              <div className="flex items-center gap-3 ml-4">
                <StatusIndicator status={item.overallStatus} compact />
                <DeltaBadge value={item.riskScoreDelta} size="sm" />
              </div>
            </div>
          </button>
        ))}
      </div>
    </ScrollArea>
  );
}

// ============================================================================
// PRINT STYLES (injected via style tag)
// ============================================================================

export function ComparativeReportsPrintStyles() {
  return (
    <style jsx global>{`
      @media print {
        .no-print { display: none !important; }
        body { background: white !important; }
        .print-break { page-break-before: always; }
      }
    `}</style>
  );
}

export default ComparativeReports;
