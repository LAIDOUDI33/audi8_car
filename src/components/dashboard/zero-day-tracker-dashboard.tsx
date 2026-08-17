'use client';

import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { Badge } from '@/components/ui/badge';
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Progress } from '@/components/ui/progress';
import { Separator } from '@/components/ui/separator';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import {
  Bug,
  ShieldAlert,
  Search,
  Clock,
  AlertTriangle,
  TrendingUp,
  Download,
  Filter,
  Database,
  Activity,
  Bell,
  ExternalLink,
  CheckCircle,
  XCircle,
  BarChart3,
  Eye,
  FileText,
  Zap,
  Lock,
  Server,
  Globe,
  Calendar,
  Target,
  AlertCircle,
  ChevronRight,
  RefreshCw,
  Radio,
  WifiOff,
  Info,
  ArrowUpRight,
  ArrowDownRight,
  Minus,
  Package,
  Building2,
  Code,
  ShieldCheck,
  Warning,
  Crosshair,
  Timer,
  FileWarning,
  Radar,
  Network,
  Key,
  UserX,
  Terminal
} from 'lucide-react';

// Types
interface CVE {
  id: string;
  title: string;
  description: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  cvssScore: number;
  cvssVector: string;
  cweId: string;
  cweName: string;
  vendor: string;
  product: string;
  version: string;
  publishedDate: string;
  modifiedDate: string;
  status: 'ACTIVE' | 'PATCHED' | 'UNDER_INVESTIGATION' | 'EXPLOITED';
  isZeroDay: boolean;
  isExploited: boolean;
  isCisaKev: boolean;
  exploitAvailable: boolean;
  patchAvailable: boolean;
  patchUrl?: string;
  references: string[];
  affectedProducts: string[];
}

interface Statistics {
  overview: {
    totalCVEs: number;
    criticalCVEs: number;
    zeroDays: number;
    exploited: number;
    cisaKEV: number;
    exploitsAvailable: number;
    patchesAvailable: number;
  };
  severityDistribution: Record<string, number>;
  statusDistribution: Record<string, number>;
  topVendors: Array<{ name: string; cveCount: number; criticalCount: number; riskScore: number }>;
  topCWEs: Array<{ id: string; name: string; cveCount: number; top25Rank?: number }>;
  monthlyTrend: Array<{ month: string; count: number; critical: number }>;
  averageCVSS: string;
  mostDangerousCVE: CVE;
}

interface ExposureReport {
  executiveSummary: {
    overallRiskScore: number;
    riskLevel: string;
    totalAssetsScanned: number;
    assetsWithVulnerabilities: number;
    criticalVulnerabilitiesFound: number;
    remediationPriority: string;
  };
  exposureBreakdown: {
    exposedToZeroDays: { count: number; percentage: number };
    exposedToKnownExploits: { count: number; percentage: number };
    cisaKEVExposure: { count: number; percentage: number };
  };
  recommendations: Array<{ priority: number; action: string; deadline: string }>;
}

// API Helper
const fetchFromAPI = async (endpoint: string) => {
  try {
    const response = await fetch(`/api?XTransformPort=3188${endpoint}`);
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    return await response.json();
  } catch (error) {
    console.error('API Error:', error);
    return null;
  }
};

// Severity Color Helpers
const getSeverityColor = (severity: string) => {
  switch (severity) {
    case 'CRITICAL': return 'bg-red-500 text-white';
    case 'HIGH': return 'bg-orange-500 text-white';
    case 'MEDIUM': return 'bg-yellow-500 text-black';
    case 'LOW': return 'bg-green-500 text-white';
    default: return 'bg-gray-500 text-white';
  }
};

const getCVSSColor = (score: number) => {
  if (score >= 9.0) return 'text-red-600 font-bold';
  if (score >= 7.0) return 'text-orange-600 font-bold';
  if (score >= 4.0) return 'text-yellow-600 font-semibold';
  return 'text-green-600';
};

const getStatusIcon = (status: string) => {
  switch (status) {
    case 'EXPLOITED': return <AlertTriangle className="h-4 w-4 text-red-500" />;
    case 'ACTIVE': return <Radio className="h-4 w-4 text-green-500" />;
    case 'PATCHED': return <CheckCircle className="h-4 w-4 text-blue-500" />;
    default: return <Clock className="h-4 w-4 text-yellow-500" />;
  }
};

// Main Component
export default function ZeroDayTrackerDashboard() {
  const [activeTab, setActiveTab] = useState('overview');
  const [cves, setCVEs] = useState<CVE[]>([]);
  const [statistics, setStatistics] = useState<Statistics | null>(null);
  const [exposureReport, setExposureReport] = useState<ExposureReport | null>(null);
  const [selectedCVE, setSelectedCVE] = useState<CVE | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState('all');
  const [vendorFilter, setVendorFilter] = useState('all');
  const [loading, setLoading] = useState(true);
  const [detailOpen, setDetailOpen] = useState(false);

  // Fetch initial data
  useEffect(() => {
    loadData();
  }, []);

  const loadData = async () => {
    setLoading(true);
    const [cveData, statsData, exposureData] = await Promise.all([
      fetchFromAPI('/api/cves?limit=50'),
      fetchFromAPI('/api/statistics'),
      fetchFromAPI('/api/report/exposure')
    ]);
    
    if (cveData?.cves) setCVEs(cveData.cves);
    if (statsData) setStatistics(statsData);
    if (exposureData) setExposureReport(exposureData);
    setLoading(false);
  };

  // Filtered CVEs
  const filteredCVEs = cves.filter(cve => {
    const matchesSearch = searchQuery === '' || 
      cve.id.toLowerCase().includes(searchQuery.toLowerCase()) ||
      cve.title.toLowerCase().includes(searchQuery.toLowerCase()) ||
      cve.vendor.toLowerCase().includes(searchQuery.toLowerCase()) ||
      cve.product.toLowerCase().includes(searchQuery.toLowerCase());
    
    const matchesSeverity = severityFilter === 'all' || cve.severity === severityFilter.toUpperCase();
    const matchesVendor = vendorFilter === 'all' || cve.vendor === vendorFilter;
    
    return matchesSearch && matchesSeverity && matchesVendor;
  });

  const openCVEDetail = (cve: CVE) => {
    setSelectedCVE(cve);
    setDetailOpen(true);
  };

  // Loading State
  if (loading) {
    return (
      <div className="flex items-center justify-center min-h-[400px]">
        <div className="text-center space-y-4">
          <RefreshCw className="h-12 w-12 animate-spin mx-auto text-primary" />
          <p className="text-lg font-medium">Loading Zero-Day Tracker...</p>
          <p className="text-sm text-muted-foreground">Fetching vulnerability intelligence</p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6 p-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-red-100 dark:bg-red-900/30 rounded-lg">
            <ShieldAlert className="h-6 w-6 text-red-600 dark:text-red-400" />
          </div>
          <div>
            <h1 className="text-2xl font-bold tracking-tight">Zero-Day Tracker</h1>
            <p className="text-muted-foreground">Real-time CVE monitoring & vulnerability intelligence</p>
          </div>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" size="sm" onClick={loadData}>
            <RefreshCw className="h-4 w-4 mr-2" />
            Refresh
          </Button>
          <Button size="sm" variant="outline">
            <Download className="h-4 w-4 mr-2" />
            Export Report
          </Button>
        </div>
      </div>

      {/* Quick Stats */}
      {statistics && (
        <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-7 gap-4">
          <Card className="border-l-4 border-l-red-500">
            <CardContent className="pt-4 pb-2 px-4">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-xs text-muted-foreground uppercase tracking-wide">Critical</p>
                  <p className="text-2xl font-bold text-red-600">{statistics.overview.criticalCVEs}</p>
                </div>
                <AlertTriangle className="h-8 w-8 text-red-200" />
              </div>
            </CardContent>
          </Card>
          
          <Card className="border-l-4 border-l-purple-500">
            <CardContent className="pt-4 pb-2 px-4">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-xs text-muted-foreground uppercase tracking-wide">Zero-Days</p>
                  <p className="text-2xl font-bold text-purple-600">{statistics.overview.zeroDays}</p>
                </div>
                <Zap className="h-8 w-8 text-purple-200" />
              </div>
            </CardContent>
          </Card>
          
          <Card className="border-l-4 border-l-orange-500">
            <CardContent className="pt-4 pb-2 px-4">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-xs text-muted-foreground uppercase tracking-wide">Exploited</p>
                  <p className="text-2xl font-bold text-orange-600">{statistics.overview.exploited}</p>
                </div>
                <Crosshair className="h-8 w-8 text-orange-200" />
              </div>
            </CardContent>
          </Card>
          
          <Card className="border-l-4 border-l-blue-500">
            <CardContent className="pt-4 pb-2 px-4">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-xs text-muted-foreground uppercase tracking-wide">CISA KEV</p>
                  <p className="text-2xl font-bold text-blue-600">{statistics.overview.cisaKEV}</p>
                </div>
                <ShieldCheck className="h-8 w-8 text-blue-200" />
              </div>
            </CardContent>
          </Card>
          
          <Card className="border-l-4 border-l-yellow-500">
            <CardContent className="pt-4 pb-2 px-4">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-xs text-muted-foreground uppercase tracking-wide">Exploits</p>
                  <p className="text-2xl font-bold text-yellow-600">{statistics.overview.exploitsAvailable}</p>
                </div>
                <Terminal className="h-8 w-8 text-yellow-200" />
              </div>
            </CardContent>
          </Card>
          
          <Card className="border-l-4 border-l-green-500">
            <CardContent className="pt-4 pb-2 px-4">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-xs text-muted-foreground uppercase tracking-wide">Patched</p>
                  <p className="text-2xl font-bold text-green-600">{statistics.overview.patchesAvailable}</p>
                </div>
                <CheckCircle className="h-8 w-8 text-green-200" />
              </div>
            </CardContent>
          </Card>
          
          <Card className="border-l-4 border-l-gray-500">
            <CardContent className="pt-4 pb-2 px-4">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-xs text-muted-foreground uppercase tracking-wide">Avg CVSS</p>
                  <p className="text-2xl font-bold">{statistics.averageCVSS}</p>
                </div>
                <BarChart3 className="h-8 w-8 text-gray-200" />
              </div>
            </CardContent>
          </Card>
        </div>
      )}

      {/* Main Tabs */}
      <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-4">
        <TabsList className="grid grid-cols-5 lg:grid-cols-10 h-auto flex-wrap">
          <TabsTrigger value="overview" className="text-xs sm:text-sm">
            <Eye className="h-4 w-4 mr-1 hidden sm:block" /> Overview
          </TabsTrigger>
          <TabsTrigger value="browser" className="text-xs sm:text-sm">
            <Database className="h-4 w-4 mr-1 hidden sm:block" /> CVE Browser
          </TabsTrigger>
          <TabsTrigger value="zerodays" className="text-xs sm:text-sm">
            <Zap className="h-4 w-4 mr-1 hidden sm:block" /> Zero-Days
          </TabsTrigger>
          <TabsTrigger value="critical" className="text-xs sm:text-sm">
            <AlertTriangle className="h-4 w-4 mr-1 hidden sm:block" /> Critical
          </TabsTrigger>
          <TabsTrigger value="exploits" className="text-xs sm:text-sm">
            <Bug className="h-4 w-4 mr-1 hidden sm:block" /> Exploits
          </TabsTrigger>
          <TabsTrigger value="patches" className="text-xs sm:text-sm">
            <Lock className="h-4 w-4 mr-1 hidden sm:block" /> Patches
          </TabsTrigger>
          <TabsTrigger value="vendors" className="text-xs sm:text-sm">
            <Building2 className="h-4 w-4 mr-1 hidden sm:block" /> Vendors
          </TabsTrigger>
          <TabsTrigger value="cwes" className="text-xs sm:text-sm">
            <Code className="h-4 w-4 mr-1 hidden sm:block" /> CWEs
          </TabsTrigger>
          <TabsTrigger value="timeline" className="text-xs sm:text-sm">
            <Clock className="h-4 w-4 mr-1 hidden sm:block" /> Timeline
          </TabsTrigger>
          <TabsTrigger value="alerts" className="text-xs sm:text-sm">
            <Bell className="h-4 w-4 mr-1 hidden sm:block" /> Alerts
          </TabsTrigger>
        </TabsList>

        {/* Overview Tab */}
        <TabsContent value="overview" className="space-y-4">
          <div className="grid lg:grid-cols-2 gap-6">
            {/* Severity Distribution */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <BarChart3 className="h-5 w-5" />
                  Severity Distribution
                </CardTitle>
                <CardDescription>Current vulnerability landscape by severity level</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                {statistics?.severityDistribution && Object.entries(statistics.severityDistribution).map(([severity, count]) => (
                  <div key={severity} className="space-y-2">
                    <div className="flex justify-between text-sm">
                      <span className="font-medium">{severity}</span>
                      <span>{count} vulnerabilities</span>
                    </div>
                    <Progress 
                      value={(count / statistics!.overview.totalCVEs) * 100} 
                      className={`h-2 ${
                        severity === 'CRITICAL' ? '[&>div]:bg-red-500' :
                        severity === 'HIGH' ? '[&>div]:bg-orange-500' :
                        severity === 'MEDIUM' ? '[&>div]:bg-yellow-500' : '[&>div]:bg-green-500'
                      }`}
                    />
                  </div>
                ))}
              </CardContent>
            </Card>

            {/* Status Distribution */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Activity className="h-5 w-5" />
                  Status Overview
                </CardTitle>
                <CardDescription>Vulnerability status breakdown</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-2 gap-4">
                  {statistics?.statusDistribution && Object.entries(statistics.statusDistribution).map(([status, count]) => (
                    <div key={status} className="flex items-center gap-3 p-3 bg-muted rounded-lg">
                      {getStatusIcon(status)}
                      <div>
                        <p className="font-medium text-sm">{status.replace('_', ' ')}</p>
                        <p className="text-2xl font-bold">{count}</p>
                      </div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>

            {/* Top Vendors */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Building2 className="h-5 w-5" />
                  Riskiest Vendors
                </CardTitle>
                <CardDescription>Vendors by vulnerability count and risk score</CardDescription>
              </CardHeader>
              <CardContent>
                <ScrollArea className="max-h-[300px]">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Vendor</TableHead>
                        <TableHead className="text-right">CVEs</TableHead>
                        <TableHead className="text-right">Critical</TableHead>
                        <TableHead className="text-right">Risk Score</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {statistics?.topVendors.map((vendor) => (
                        <TableRow key={vendor.name}>
                          <TableCell className="font-medium">{vendor.name}</TableCell>
                          <TableCell className="text-right">{vendor.cveCount}</TableCell>
                          <TableCell className="text-right">
                            <Badge variant="destructive">{vendor.criticalCount}</Badge>
                          </TableCell>
                          <TableCell className="text-right">
                            <span className={vendor.riskScore > 80 ? 'text-red-600 font-bold' : vendor.riskScore > 60 ? 'text-orange-600' : 'text-green-600'}>
                              {vendor.riskScore}
                            </span>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </ScrollArea>
              </CardContent>
            </Card>

            {/* Monthly Trend */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <TrendingUp className="h-5 w-5" />
                  Monthly Trend
                </CardTitle>
                <CardDescription>CVE disclosure trends over the past year</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-3">
                  {statistics?.monthlyTrend.map((month) => (
                    <div key={month.month} className="flex items-center gap-3">
                      <span className="w-10 text-sm font-medium">{month.month}</span>
                      <div className="flex-1 flex items-center gap-2">
                        <Progress value={(month.count / 90) * 100} className="h-3 flex-1 [&>div]:bg-blue-500" />
                        <span className="w-16 text-sm text-right">{month.count}</span>
                        <Badge variant="outline" className="text-xs text-red-600 border-red-300">
                          {month.critical} crit
                        </Badge>
                      </div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>

            {/* Most Dangerous CVE */}
            {statistics?.mostDangerousCVE && (
              <Card className="border-red-200 dark:border-red-900">
                <CardHeader>
                  <CardTitle className="flex items-center gap-2 text-red-600">
                    <Target className="h-5 w-5" />
                    Most Dangerous CVE
                  </CardTitle>
                  <CardDescription>Highest CVSS scored vulnerability in database</CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="space-y-3">
                    <div className="flex items-start justify-between">
                      <div>
                        <h4 className="font-mono font-bold text-lg">{statistics.mostDangerousCVE.id}</h4>
                        <p className="text-sm mt-1">{statistics.mostDangerousCVE.title}</p>
                      </div>
                      <Badge className={getSeverityColor(statistics.mostDangerousCVE.severity)}>
                        {statistics.mostDangerousCVE.severity}
                      </Badge>
                    </div>
                    <Separator />
                    <div className="grid grid-cols-2 gap-4 text-sm">
                      <div><span className="text-muted-foreground">CVSS Score:</span> <span className={getCVSSColor(statistics.mostDangerousCVE.cvssScore)}>{statistics.mostDangerousCVE.cvssScore}</span></div>
                      <div><span className="text-muted-foreground">Vendor:</span> {statistics.mostDangerousCVE.vendor}</div>
                      <div><span className="text-muted-foreground">Product:</span> {statistics.mostDangerousCVE.product}</div>
                      <div><span className="text-muted-foreground">Status:</span> <Badge variant="outline">{statistics.mostDangerousCVE.status}</Badge></div>
                    </div>
                    <Button className="w-full mt-2" onClick={() => openCVEDetail(statistics.mostDangerousCVE)}>
                      View Full Details <ChevronRight className="ml-2 h-4 w-4" />
                    </Button>
                  </div>
                </CardContent>
              </Card>
            )}

            {/* Exposure Summary */}
            {exposureReport && (
              <Card className="lg:col-span-2">
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Radar className="h-5 w-5" />
                    Exposure Assessment Summary
                  </CardTitle>
                  <CardDescription>Organizational exposure to known threats</CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="grid md:grid-cols-4 gap-4 mb-6">
                    <div className="text-center p-4 bg-red-50 dark:bg-red-950/30 rounded-lg">
                      <p className="text-3xl font-bold text-red-600">{exposureReport.executiveSummary.overallRiskScore}</p>
                      <p className="text-sm text-muted-foreground">Risk Score</p>
                      <Badge className="mt-1 bg-red-600">{exposureReport.executiveSummary.riskLevel}</Badge>
                    </div>
                    <div className="text-center p-4 bg-orange-50 dark:bg-orange-950/30 rounded-lg">
                      <p className="text-3xl font-bold text-orange-600">{exposureReport.exposureBreakdown.exposedToZeroDays.count}</p>
                      <p className="text-sm text-muted-foreground">Zero-Day Exposures</p>
                      <p className="text-xs text-orange-600">{exposureReport.exposureBreakdown.exposedToZeroDays.percentage}% of assets</p>
                    </div>
                    <div className="text-center p-4 bg-yellow-50 dark:bg-yellow-950/30 rounded-lg">
                      <p className="text-3xl font-bold text-yellow-600">{exposureReport.exposureBreakdown.exposedToKnownExploits.count}</p>
                      <p className="text-sm text-muted-foreground">Known Exploit Exposures</p>
                      <p className="text-xs text-yellow-600">{exposureReport.exposureBreakdown.exposedToKnownExploits.percentage}% of assets</p>
                    </div>
                    <div className="text-center p-4 bg-blue-50 dark:bg-blue-950/30 rounded-lg">
                      <p className="text-3xl font-bold text-blue-600">{exposureReport.exposureBreakdown.cisaKEVExposure.count}</p>
                      <p className="text-sm text-muted-foreground">CISA KEV Exposures</p>
                      <p className="text-xs text-blue-600">{exposureReport.exposureBreakdown.cisaKEVExposure.percentage}% of assets</p>
                    </div>
                  </div>
                  
                  <div className="space-y-2">
                    <h4 className="font-semibold flex items-center gap-2">
                      <FileText className="h-4 w-4" />
                      Priority Recommendations
                    </h4>
                    {exposureReport.recommendations.slice(0, 3).map((rec) => (
                      <div key={rec.priority} className="flex items-start gap-3 p-3 bg-muted rounded-lg">
                        <Badge variant={rec.priority <= 2 ? "destructive" : "secondary"} className="mt-0.5">
                          P{rec.priority}
                        </Badge>
                        <div className="flex-1">
                          <p className="text-sm">{rec.action}</p>
                          <p className="text-xs text-muted-foreground mt-1">Deadline: {rec.deadline}</p>
                        </div>
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>
            )}
          </div>
        </TabsContent>

        {/* CVE Browser Tab */}
        <TabsContent value="browser" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Database className="h-5 w-5" />
                CVE Browser
              </CardTitle>
              <CardDescription>Search and filter through all tracked vulnerabilities</CardDescription>
            </CardHeader>
            <CardContent>
              {/* Filters */}
              <div className="flex flex-col md:flex-row gap-4 mb-6">
                <div className="relative flex-1">
                  <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                  <Input
                    placeholder="Search by CVE ID, title, vendor, product..."
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    className="pl-10"
                  />
                </div>
                <Select value={severityFilter} onValueChange={setSeverityFilter}>
                  <SelectTrigger className="w-[150px]">
                    <Filter className="h-4 w-4 mr-2" />
                    <SelectValue placeholder="Severity" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All Severities</SelectItem>
                    <SelectItem value="CRITICAL">Critical</SelectItem>
                    <SelectItem value="HIGH">High</SelectItem>
                    <SelectItem value="MEDIUM">Medium</SelectItem>
                    <SelectItem value="LOW">Low</SelectItem>
                  </SelectContent>
                </Select>
                <Select value={vendorFilter} onValueChange={setVendorFilter}>
                  <SelectTrigger className="w-[180px]">
                    <Building2 className="h-4 w-4 mr-2" />
                    <SelectValue placeholder="Vendor" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All Vendors</SelectItem>
                    <SelectItem value="Microsoft">Microsoft</SelectItem>
                    <SelectItem value="Apache">Apache</SelectItem>
                    <SelectItem value="Oracle">Oracle</SelectItem>
                    <SelectItem value="Cisco">Cisco</SelectItem>
                    <SelectItem value="Adobe">Adobe</SelectItem>
                    <SelectItem value="VMware">VMware</SelectItem>
                    <SelectItem value="Fortinet">Fortinet</SelectItem>
                    <SelectItem value="Citrix">Citrix</SelectItem>
                    <SelectItem value="Atlassian">Atlassian</SelectItem>
                  </SelectContent>
                </Select>
              </div>

              {/* Results Count */}
              <div className="flex items-center justify-between mb-4">
                <p className="text-sm text-muted-foreground">
                  Showing {filteredCVEs.length} of {cves.length} CVEs
                </p>
              </div>

              {/* CVE Table */}
              <ScrollArea className="max-h-[500px] rounded-md border">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>CVE ID</TableHead>
                      <TableHead>Title</TableHead>
                      <TableHead>Severity</TableHead>
                      <TableHead className="hidden md:table-cell">CVSS</TableHead>
                      <TableHead className="hidden lg:table-cell">Vendor</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead className="hidden xl:table-cell">Zero-Day</TableHead>
                      <TableHead className="hidden xl:table-cell">Exploit</TableHead>
                      <TableHead>Action</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {filteredCVEs.map((cve) => (
                      <TableRow key={cve.id} className="cursor-pointer hover:bg-muted/50" onClick={() => openCVEDetail(cve)}>
                        <TableCell className="font-mono font-medium">{cve.id}</TableCell>
                        <TableCell className="max-w-[250px] truncate" title={cve.title}>{cve.title}</TableCell>
                        <TableCell>
                          <Badge className={getSeverityColor(cve.severity)} variant="secondary">
                            {cve.severity}
                          </Badge>
                        </TableCell>
                        <TableCell className="hidden md:table-cell">
                          <span className={getCVSSColor(cve.cvssScore)}>{cve.cvssScore.toFixed(1)}</span>
                        </TableCell>
                        <TableCell className="hidden lg:table-cell">{cve.vendor}</TableCell>
                        <TableCell>
                          <div className="flex items-center gap-1">
                            {getStatusIcon(cve.status)}
                            <span className="text-xs">{cve.status}</span>
                          </div>
                        </TableCell>
                        <TableCell className="hidden xl:table-cell">
                          {cve.isZeroDay ? <Zap className="h-4 w-4 text-purple-500" /> : <Minus className="h-4 w-4 text-muted-foreground" />}
                        </TableCell>
                        <TableCell className="hidden xl:table-cell">
                          {cve.exploitAvailable ? <Terminal className="h-4 w-4 text-yellow-500" /> : <XCircle className="h-4 w-4 text-muted-foreground" />}
                        </TableCell>
                        <TableCell>
                          <Button variant="ghost" size="sm">
                            <Eye className="h-4 w-4" />
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </ScrollArea>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Zero-Days Tab */}
        <TabsContent value="zerodays" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-purple-600">
                <Zap className="h-5 w-5" />
                Active Zero-Day Vulnerabilities
              </CardTitle>
              <CardDescription>
                Vulnerabilities being actively exploited before official patches are available
              </CardDescription>
            </CardHeader>
            <CardContent>
              <div className="grid gap-4">
                {cves.filter(c => c.isZeroDay).map((cve) => (
                  <div key={cve.id} className="border border-purple-200 dark:border-purple-800 rounded-lg p-4 hover:bg-purple-50/50 dark:hover:bg-purple-950/20 transition-colors cursor-pointer" onClick={() => openCVEDetail(cve)}>
                    <div className="flex items-start justify-between">
                      <div className="flex-1">
                        <div className="flex items-center gap-2 mb-2">
                          <span className="font-mono font-bold text-purple-700 dark:text-purple-400">{cve.id}</span>
                          <Badge className="bg-purple-600 text-white">ZERO-DAY</Badge>
                          <Badge className={getSeverityColor(cve.severity)}>{cve.severity}</Badge>
                          {cve.isExploited && <Badge variant="destructive"><Crosshair className="h-3 w-3 mr-1" />ACTIVELY EXPLOITED</Badge>}
                        </div>
                        <h3 className="font-semibold mb-1">{cve.title}</h3>
                        <p className="text-sm text-muted-foreground line-clamp-2">{cve.description}</p>
                        <div className="flex items-center gap-4 mt-3 text-xs text-muted-foreground">
                          <span className="flex items-center gap-1"><Building2 className="h-3 w-3" />{cve.vendor}</span>
                          <span className="flex items-center gap-1"><Package className="h-3 w-3" />{cve.product}</span>
                          <span className="flex items-center gap-1"><Calendar className="h-3 w-3" />{cve.publishedDate}</span>
                          <span className={getCVSSColor(cve.cvssScore)}>CVSS: {cve.cvssScore}</span>
                        </div>
                      </div>
                      <ChevronRight className="h-5 w-5 text-muted-foreground ml-4" />
                    </div>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Critical Tab */}
        <TabsContent value="critical" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-red-600">
                <AlertTriangle className="h-5 w-5" />
                Critical Vulnerabilities Requiring Immediate Attention
              </CardTitle>
              <CardDescription>All CVEs rated CRITICAL severity - prioritize remediation</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="grid md:grid-cols-2 gap-4">
                {cves.filter(c => c.severity === 'CRITICAL').sort((a, b) => b.cvssScore - a.cvssScore).map((cve) => (
                  <div key={cve.id} className="border border-red-200 dark:border-red-900 rounded-lg p-4 hover:bg-red-50/30 dark:hover:bg-red-950/20 transition-colors cursor-pointer" onClick={() => openCVEDetail(cve)}>
                    <div className="flex items-center justify-between mb-2">
                      <span className="font-mono font-bold text-red-700 dark:text-red-400">{cve.id}</span>
                      <div className="flex items-center gap-1">
                        <span className={`text-xl font-bold ${getCVSSColor(cve.cvssScore)}`}>{cve.cvssScore.toFixed(1)}</span>
                      </div>
                    </div>
                    <h3 className="font-medium text-sm mb-2 line-clamp-2">{cve.title}</h3>
                    <div className="flex flex-wrap gap-1">
                      <Badge variant="outline" className="text-xs">{cve.vendor}/{cve.product}</Badge>
                      {cve.isCisaKev && <Badge variant="destructive" className="text-xs">CISA KEV</Badge>}
                      {cve.exploitAvailable && <Badge className="bg-yellow-500 text-black text-xs">EXPLOIT</Badge>}
                      {!cve.patchAvailable && <Badge variant="outline" className="text-xs text-red-600">NO PATCH</Badge>}
                    </div>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Exploits Tab */}
        <TabsContent value="exploits" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Bug className="h-5 w-5" />
                Publicly Available Exploits
              </CardTitle>
              <CardDescription>Known exploits that can be used to target these vulnerabilities</CardDescription>
            </CardHeader>
            <CardContent>
              <ScrollArea className="max-h-[500px]">
                <div className="space-y-3">
                  {cves.filter(c => c.exploitAvailable).map((cve) => (
                    <div key={cve.id} className="flex items-center gap-4 p-4 border rounded-lg hover:bg-muted/50 cursor-pointer" onClick={() => openCVEDetail(cve)}>
                      <div className="p-2 bg-yellow-100 dark:bg-yellow-900/30 rounded-lg">
                        <Terminal className="h-5 w-5 text-yellow-600" />
                      </div>
                      <div className="flex-1 min-w-0">
                        <div className="flex items-center gap-2">
                          <span className="font-mono font-bold">{cve.id}</span>
                          <Badge className={getSeverityColor(cve.severity)}>{cve.severity}</Badge>
                          {cve.isExploited && <Badge variant="destructive" className="text-xs">In Wild</Badge>}
                        </div>
                        <p className="text-sm truncate">{cve.title}</p>
                      </div>
                      <div className="text-right hidden sm:block">
                        <p className="text-sm font-medium">{cve.vendor}</p>
                        <p className="text-xs text-muted-foreground">{cve.product}</p>
                      </div>
                      <ExternalLink className="h-4 w-4 text-muted-foreground" />
                    </div>
                  ))}
                </div>
              </ScrollArea>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Patches Tab */}
        <TabsContent value="patches" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Lock className="h-5 w-5" />
                Patch Management
              </CardTitle>
              <CardDescription>Track available patches and update status</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="space-y-3">
                {cves.filter(c => c.patchAvailable).map((cve) => (
                  <div key={cve.id} className="flex items-center gap-4 p-4 border rounded-lg">
                    <div className="p-2 bg-green-100 dark:bg-green-900/30 rounded-lg">
                      <CheckCircle className="h-5 w-5 text-green-600" />
                    </div>
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="font-mono font-bold">{cve.id}</span>
                        <Badge className={getSeverityColor(cve.severity)}>{cve.severity}</Badge>
                      </div>
                      <p className="text-sm truncate">{cve.title}</p>
                      <p className="text-xs text-muted-foreground mt-1">Patch available since {cve.modifiedDate}</p>
                    </div>
                    <div className="flex gap-2">
                      <Button variant="outline" size="sm" asChild>
                        <a href={cve.patchUrl} target="_blank" rel="noopener noreferrer">
                          Download <ExternalLink className="ml-1 h-3 w-3" />
                        </a>
                      </Button>
                    </div>
                  </div>
                ))}
                
                {/* Unpatchable CVEs */}
                <Separator className="my-4" />
                <h3 className="font-semibold text-red-600 flex items-center gap-2">
                  <XCircle className="h-4 w-4" />
                  No Patch Available
                </h3>
                {cves.filter(c => !cve.patchAvailable).map((cve) => (
                  <div key={cve.id} className="flex items-center gap-4 p-4 border border-red-200 dark:border-red-900 rounded-lg bg-red-50/30 dark:bg-red-950/20">
                    <div className="p-2 bg-red-100 dark:bg-red-900/30 rounded-lg">
                      <XCircle className="h-5 w-5 text-red-600" />
                    </div>
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="font-mono font-bold">{cve.id}</span>
                        <Badge className={getSeverityColor(cve.severity)}>{cve.severity}</Badge>
                      </div>
                      <p className="text-sm truncate">{cve.title}</p>
                      <p className="text-xs text-red-600 mt-1">No official patch available - apply mitigations</p>
                    </div>
                    <WifiOff className="h-5 w-5 text-red-400" />
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Vendors Tab */}
        <TabsContent value="vendors" className="space-y-4">
          <div className="grid lg:grid-cols-3 gap-6">
            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Building2 className="h-5 w-5" />
                  Vendor Vulnerability Analysis
                </CardTitle>
              </CardHeader>
              <CardContent>
                <ScrollArea className="max-h-[450px]">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Vendor</TableHead>
                        <TableHead className="text-right">Total CVEs</TableHead>
                        <TableHead className="text-right">Critical</TableHead>
                        <TableHead className="text-right">High</TableHead>
                        <TableHead className="text-right">Risk</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {statistics?.topVendors.map((vendor) => (
                        <TableRow key={vendor.name} className="cursor-pointer hover:bg-muted/50">
                          <TableCell className="font-medium">{vendor.name}</TableCell>
                          <TableCell className="text-right">{vendor.cveCount}</TableCell>
                          <TableCell className="text-right">
                            <Badge variant="destructive">{vendor.criticalCount}</Badge>
                          </TableCell>
                          <TableCell className="text-right">{Math.round(vendor.cveCount * 0.28)}</TableCell>
                          <TableCell className="text-right">
                            <div className="flex items-center justify-end gap-2">
                              <Progress value={vendor.riskScore} className="w-16 h-2" />
                              <span className={`text-sm font-medium ${vendor.riskScore > 80 ? 'text-red-600' : vendor.riskScore > 60 ? 'text-orange-600' : 'text-green-600'}`}>
                                {vendor.riskScore}
                              </span>
                            </div>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </ScrollArea>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>Vendor Details</CardTitle>
                <CardDescription>Select a vendor to view details</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  {['Microsoft', 'Apache', 'Oracle'].map((vendor) => (
                    <div key={vendor} className="p-3 border rounded-lg hover:bg-muted/50 cursor-pointer">
                      <h4 className="font-medium">{vendor}</h4>
                      <div className="mt-2 space-y-1 text-sm text-muted-foreground">
                        <p>Top Products: Windows, Exchange, Office</p>
                        <p>Last Vuln: August 2024</p>
                        <p>Trend: <ArrowUpRight className="inline h-3 w-3 text-red-500" /></p>
                      </div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* CWEs Tab */}
        <TabsContent value="cwes" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Code className="h-5 w-5" />
                Common Weakness Enumeration Analysis
              </CardTitle>
              <CardDescription>CWE Top 25 and most dangerous weakness patterns</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="grid md:grid-cols-2 gap-4">
                {statistics?.topCWEs.filter(c => c.top25Rank).sort((a, b) => (a.top25Rank || 99) - (b.top25Rank || 99)).map((cwe) => (
                  <div key={cwe.id} className="border rounded-lg p-4 hover:bg-muted/50">
                    <div className="flex items-center justify-between mb-2">
                      <span className="font-mono font-bold">{cwe.id}</span>
                      <Badge variant="outline">#{cwe.top25Rank} Top 25</Badge>
                    </div>
                    <h4 className="font-medium text-sm mb-2">{cwe.name}</h4>
                    <div className="flex items-center justify-between text-sm">
                      <span className="text-muted-foreground">{cwe.cveCount} associated CVEs</span>
                      <Button variant="ghost" size="sm">View Details</Button>
                    </div>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Timeline Tab */}
        <TabsContent value="timeline" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Clock className="h-5 w-5" />
                Vulnerability Disclosure Timeline
              </CardTitle>
              <CardDescription>Historical view of major vulnerability disclosures and exploitations</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="relative">
                <div className="absolute left-4 top-0 bottom-0 w-0.5 bg-border"></div>
                <div className="space-y-6 pl-10 relative">
                  {[
                    { date: '2024-01', event: 'Ivanti EPMM Campaign', type: 'EXPLOITATION', desc: 'Nation-state actors targeting government deployments' },
                    { date: '2023-12', event: 'Confluence RCE Active', type: 'EXPLOITATION', desc: 'Active exploitation of template injection observed' },
                    { date: '2023-10', event: 'Citrix Bleed Disclosed', type: 'DISCLOSURE', desc: 'Citrix ADC session token disclosure revealed' },
                    { date: '2023-05', event: 'MOVEit Breach Begins', type: 'EXPLOITATION', desc: 'Cl0p gang exploiting SQL injection globally' },
                    { date: '2022-05', event: 'Follina Disclosed', type: 'DISCLOSURE', desc: 'MSDT RCE vulnerability documented' },
                    { date: '2021-12', event: 'Log4Shell Disclosed', type: 'DISCLOSURE', desc: 'Critical Log4j RCE - global impact' },
                    { date: '2021-03', event: 'ProxyLogon Active', type: 'EXPLOITATION', desc: 'HAFNIUM exploiting Exchange servers' },
                    { date: '2020-08', event: 'Zerologon Published', type: 'DISCLOSURE', desc: 'Netlogon crypto flaw disclosed' },
                    { date: '2017-05', event: 'WannaCry Outbreak', type: 'EXPLOITATION', desc: 'EternalBlue used in global ransomware attack' },
                  ].map((item, idx) => (
                    <div key={idx} className="relative">
                      <div className={`absolute -left-10 w-8 h-8 rounded-full flex items-center justify-center ${
                        item.type === 'EXPLOITATION' ? 'bg-red-500' : 'bg-blue-500'
                      }`}>
                        {item.type === 'EXPLOITATION' ? <Crosshair className="h-4 w-4 text-white" /> : <Info className="h-4 w-4 text-white" />}
                      </div>
                      <div className="p-4 border rounded-lg hover:bg-muted/50">
                        <div className="flex items-center gap-2 mb-1">
                          <span className="font-mono text-sm text-muted-foreground">{item.date}</span>
                          <Badge variant={item.type === 'EXPLOITATION' ? 'destructive' : 'secondary'} className="text-xs">
                            {item.type}
                          </Badge>
                        </div>
                        <h4 className="font-medium">{item.event}</h4>
                        <p className="text-sm text-muted-foreground">{item.desc}</p>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Alerts Tab */}
        <TabsContent value="alerts" className="space-y-4">
          <div className="grid lg:grid-cols-2 gap-6">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Bell className="h-5 w-5" />
                  Alert Rules
                </CardTitle>
                <CardDescription>Configure notifications for new vulnerabilities</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  {[
                    { name: 'Critical CVEs - All Vendors', enabled: true, channels: ['email', 'slack'], lastTriggered: '2024-08-15' },
                    { name: 'Microsoft Zero-Day Alerts', enabled: true, channels: ['email', 'webhook'], lastTriggered: '2024-07-20' },
                    { name: 'CISA KEV Updates', enabled: true, channels: ['email', 'slack', 'teams'], lastTriggered: '2024-08-10' },
                    { name: 'Apache Foundation CVEs', enabled: false, channels: ['email'] },
                  ].map((alert, idx) => (
                    <div key={idx} className="flex items-center justify-between p-4 border rounded-lg">
                      <div className="flex items-center gap-3">
                        <Switch checked={alert.enabled} />
                        <div>
                          <h4 className="font-medium">{alert.name}</h4>
                          <div className="flex gap-1 mt-1">
                            {alert.channels.map((ch) => (
                              <Badge key={ch} variant="outline" className="text-xs">{ch}</Badge>
                            ))}
                            {alert.lastTriggered && (
                              <span className="text-xs text-muted-foreground">Last: {alert.lastTriggered}</span>
                            )}
                          </div>
                        </div>
                      </div>
                      <Button variant="ghost" size="sm">Edit</Button>
                    </div>
                  ))}
                </div>
                <Button className="w-full mt-4">
                  <Plus className="mr-2 h-4 w-4" />
                  Create New Alert Rule
                </Button>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>Quick Configure</CardTitle>
                <CardDescription>Create a custom alert rule</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div>
                  <label className="text-sm font-medium">Rule Name</label>
                  <Input placeholder="My Custom Alert" className="mt-1" />
                </div>
                <div>
                  <label className="text-sm font-medium">Minimum Severity</label>
                  <Select defaultValue="CRITICAL">
                    <SelectTrigger className="mt-1">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="CRITICAL">Critical Only</SelectItem>
                      <SelectItem value="HIGH">High and Above</SelectItem>
                      <SelectItem value="MEDIUM">Medium and Above</SelectItem>
                      <SelectItem value="ALL">All Severities</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div>
                  <label className="text-sm font-medium">Notification Channels</label>
                  <div className="flex gap-2 mt-2">
                    {['Email', 'Slack', 'Teams', 'Webhook'].map((ch) => (
                      <Badge key={ch} variant="outline" className="cursor-pointer hover:bg-primary hover:text-primary-foreground">
                        {ch}
                      </Badge>
                    ))}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <Switch id="zeroDayOnly" />
                  <label htmlFor="zeroDayOnly" className="text-sm">Zero-days only</label>
                </div>
                <div className="flex items-center gap-2">
                  <Switch id="exploitedOnly" />
                  <label htmlFor="exploitedOnly" className="text-sm">Exploited in wild only</label>
                </div>
                <Button className="w-full">Create Alert Rule</Button>
              </CardContent>
            </Card>
          </div>
        </TabsContent>
      </Tabs>

      {/* CVE Detail Dialog */}
      <Dialog open={detailOpen} onOpenChange={setDetailOpen}>
        <DialogContent className="max-w-4xl max-h-[85vh] overflow-hidden">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-3">
              <ShieldAlert className="h-6 w-6 text-red-500" />
              {selectedCVE?.id}
            </DialogTitle>
            <DialogDescription>{selectedCVE?.title}</DialogDescription>
          </DialogHeader>
          
          {selectedCVE && (
            <ScrollArea className="max-h-[60vh] pr-4">
              <div className="space-y-6">
                {/* Quick Stats */}
                <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                  <div className="text-center p-3 bg-muted rounded-lg">
                    <Badge className={getSeverityColor(selectedCVE.severity)}>{selectedCVE.severity}</Badge>
                    <p className="text-xs text-muted-foreground mt-1">Severity</p>
                  </div>
                  <div className="text-center p-3 bg-muted rounded-lg">
                    <span className={`text-xl font-bold ${getCVSSColor(selectedCVE.cvssScore)}`}>{selectedCVE.cvssScore}</span>
                    <p className="text-xs text-muted-foreground">CVSS Score</p>
                  </div>
                  <div className="text-center p-3 bg-muted rounded-lg">
                    <span className="font-mono text-sm">{selectedCVE.cweId}</span>
                    <p className="text-xs text-muted-foreground">CWE</p>
                  </div>
                  <div className="text-center p-3 bg-muted rounded-lg">
                    <Badge variant={selectedCVE.status === 'PATCHED' ? 'default' : 'destructive'}>
                      {selectedCVE.status}
                    </Badge>
                    <p className="text-xs text-muted-foreground">Status</p>
                  </div>
                </div>

                {/* Description */}
                <div>
                  <h4 className="font-semibold mb-2 flex items-center gap-2">
                    <FileText className="h-4 w-4" /> Description
                  </h4>
                  <p className="text-sm text-muted-foreground leading-relaxed">{selectedCVE.description}</p>
                </div>

                {/* CVSS Vector */}
                <div>
                  <h4 className="font-semibold mb-2">CVSS v3.1 Vector</h4>
                  <code className="block p-3 bg-muted rounded-md text-sm break-all">{selectedCVE.cvssVector}</code>
                </div>

                {/* Indicators */}
                <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                  <div className={`flex items-center gap-2 p-2 rounded-lg ${selectedCVE.isZeroDay ? 'bg-purple-100 dark:bg-purple-900/30' : 'bg-muted'}`}>
                    <Zap className={`h-4 w-4 ${selectedCVE.isZeroDay ? 'text-purple-600' : 'text-muted-foreground'}`} />
                    <span className="text-sm font-medium">Zero-Day</span>
                  </div>
                  <div className={`flex items-center gap-2 p-2 rounded-lg ${selectedCVE.isExploited ? 'bg-red-100 dark:bg-red-900/30' : 'bg-muted'}`}>
                    <Crosshair className={`h-4 w-4 ${selectedCVE.isExploited ? 'text-red-600' : 'text-muted-foreground'}`} />
                    <span className="text-sm font-medium">Exploited</span>
                  </div>
                  <div className={`flex items-center gap-2 p-2 rounded-lg ${selectedCVE.isCisaKev ? 'bg-blue-100 dark:bg-blue-900/30' : 'bg-muted'}`}>
                    <ShieldCheck className={`h-4 w-4 ${selectedCVE.isCisaKev ? 'text-blue-600' : 'text-muted-foreground'}`} />
                    <span className="text-sm font-medium">CISA KEV</span>
                  </div>
                  <div className={`flex items-center gap-2 p-2 rounded-lg ${selectedCVE.exploitAvailable ? 'bg-yellow-100 dark:bg-yellow-900/30' : 'bg-muted'}`}>
                    <Terminal className={`h-4 w-4 ${selectedCVE.exploitAvailable ? 'text-yellow-600' : 'text-muted-foreground'}`} />
                    <span className="text-sm font-medium">Has Exploit</span>
                  </div>
                </div>

                {/* Product Info */}
                <div className="grid md:grid-cols-2 gap-4">
                  <div>
                    <h4 className="font-semibold mb-2">Affected Product</h4>
                    <div className="space-y-1 text-sm">
                      <p><span className="text-muted-foreground">Vendor:</span> {selectedCVE.vendor}</p>
                      <p><span className="text-muted-foreground">Product:</span> {selectedCVE.product}</p>
                      <p><span className="text-muted-foreground">Version:</span> {selectedCVE.version}</p>
                    </div>
                  </div>
                  <div>
                    <h4 className="font-semibold mb-2">Dates</h4>
                    <div className="space-y-1 text-sm">
                      <p><span className="text-muted-foreground">Published:</span> {selectedCVE.publishedDate}</p>
                      <p><span className="text-muted-foreground">Modified:</span> {selectedCVE.modifiedDate}</p>
                    </div>
                  </div>
                </div>

                {/* Affected Products List */}
                <div>
                  <h4 className="font-semibold mb-2">Affected Products</h4>
                  <div className="flex flex-wrap gap-2">
                    {selectedCVE.affectedProducts.map((product) => (
                      <Badge key={product} variant="outline">{product}</Badge>
                    ))}
                  </div>
                </div>

                {/* References */}
                <div>
                  <h4 className="font-semibold mb-2 flex items-center gap-2">
                    <ExternalLink className="h-4 w-4" /> References
                  </h4>
                  <div className="space-y-2">
                    {selectedCVE.references.map((ref, idx) => (
                      <a key={idx} href={ref} target="_blank" rel="noopener noreferrer" className="flex items-center gap-2 text-sm text-blue-600 hover:underline block">
                        <ExternalLink className="h-3 w-3" />
                        <span className="truncate max-w-md">{ref}</span>
                      </a>
                    ))}
                  </div>
                </div>

                {/* Actions */}
                <div className="flex gap-2 pt-4 border-t">
                  {selectedCVE.patchAvailable && selectedCVE.patchUrl && (
                    <Button asChild>
                      <a href={selectedCVE.patchUrl} target="_blank" rel="noopener noreferrer">
                        <Download className="mr-2 h-4 w-4" />
                        Download Patch
                      </a>
                    </Button>
                  )}
                  <Button variant="outline">
                    <FileText className="mr-2 h-4 w-4" />
                    Export Report
                  </Button>
                  <Button variant="outline">
                    <Bell className="mr-2 h-4 w-4" />
                    Set Alert
                  </Button>
                </div>
              </div>
            </ScrollArea>
          )}
        </DialogContent>
      </Dialog>
    </div>
  );
}

// Plus icon for button
function Plus({ className }: { className?: string }) {
  return (
    <svg className={className} xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M5 12h14" /><path d="M12 5v14" />
    </svg>
  );
}
