'use client';

/**
 * Enterprise Security Audit Platform - Main Dashboard
 * A comprehensive security auditing interface built with Next.js, Tailwind CSS, and shadcn/ui
 */

import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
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

// Icons
import {
  Shield,
  ShieldAlert,
  ShieldCheck,
  Radar,
  Target,
  Bug,
  Server,
  Globe,
  FileText,
  AlertTriangle,
  AlertCircle,
  CheckCircle2,
  XCircle,
  Clock,
  Play,
  Square,
  RefreshCw,
  Plus,
  Search,
  Network,
  Lock,
  Unlock,
  Eye,
  EyeOff,
  Download,
  BarChart3,
  Activity,
  Zap,
  Crosshair,
  Terminal,
  Database,
  Webhook,
  Route,
  Layers,
} from 'lucide-react';

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

interface DashboardData {
  overview: {
    totalScans: number;
    runningScans: number;
    completedScans: number;
    totalAssets: number;
    totalServices: number;
    totalVulns: number;
    riskScore: number;
  };
  severityBreakdown: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  recentScans: ScanItem[];
  criticalVulns: VulnerabilityItem[];
  assetsByType: Record<string, number>;
  recentVulns: VulnerabilityItem[];
}

interface ScanItem {
  id: string;
  name: string;
  status: string;
  scanType: string;
  progress: number;
  totalVulns: number;
  startedAt: string;
  completedAt: string | null;
  createdAt: string;
  _count: { targets: number };
}

interface VulnerabilityItem {
  id: string;
  title: string;
  severity: string;
  category: string;
  cvssScore?: number;
  asset: { ipAddress?: string; hostname?: string };
  discoveredAt: string;
  verificationStatus: string;
}

// ============================================================================
// UTILITY COMPONENTS
// ============================================================================

function SeverityBadge({ severity }: { severity: string }) {
  const config = {
    CRITICAL: { variant: 'destructive' as const, icon: AlertCircle, label: 'Critical' },
    HIGH: { variant: 'destructive' as const, icon: AlertTriangle, label: 'High' },
    MEDIUM: { variant: 'secondary' as const, icon: ShieldAlert, label: 'Medium' },
    LOW: { variant: 'outline' as const, icon: Shield, label: 'Low' },
    INFO: { variant: 'outline' as const, icon: Eye, label: 'Info' },
  };

  const cfg = config[severity as keyof typeof config] || config.INFO;
  const Icon = cfg.icon;

  return (
    <Badge variant={cfg.variant} className="gap-1">
      <Icon className="h-3 w-3" />
      {cfg.label}
    </Badge>
  );
}

function StatusBadge({ status }: { status: string }) {
  const config: Record<string, { color: string; icon: React.ElementType; label: string }> = {
    QUEUED: { color: 'bg-gray-500', icon: Clock, label: 'Queued' },
    RUNNING: { color: 'bg-blue-500 animate-pulse', icon: Activity, label: 'Running' },
    COMPLETED: { color: 'bg-green-500', icon: CheckCircle2, label: 'Completed' },
    CANCELLED: { color: 'bg-yellow-500', icon: XCircle, label: 'Cancelled' },
    FAILED: { color: 'bg-red-500', icon: XCircle, label: 'Failed' },
    PARTIAL: { color: 'bg-orange-500', icon: AlertTriangle, label: 'Partial' },
  };

  const cfg = config[status] || { color: 'bg-gray-400', icon: Clock, label: status };
  const Icon = cfg.icon;

  return (
    <div className="flex items-center gap-1.5">
      <div className={`w-2 h-2 rounded-full ${cfg.color}`} />
      <span className="text-sm">{cfg.label}</span>
    </div>
  );
}

function RiskGauge({ score }: { score: number }) {
  const getColor = (s: number) => {
    if (s >= 70) return 'text-red-500';
    if (s >= 50) return 'text-orange-500';
    if (s >= 30) return 'text-yellow-500';
    return 'text-green-500';
  };

  const getLabel = (s: number) => {
    if (s >= 70) return 'Critical Risk';
    if (s >= 50) return 'High Risk';
    if (s >= 30) return 'Medium Risk';
    return 'Low Risk';
  };

  return (
    <div className="flex flex-col items-center gap-2">
      <div className={`relative w-32 h-16 ${getColor(score)}`}>
        <svg viewBox="0 0 120 60" className="w-full h-full">
          <path
            d="M10 55 A 50 50 0 0 1 110 55"
            fill="none"
            stroke="currentColor"
            strokeWidth="8"
            strokeLinecap="round"
            opacity="0.2"
          />
          <path
            d="M10 55 A 50 50 0 0 1 110 55"
            fill="none"
            stroke="currentColor"
            strokeWidth="8"
            strokeLinecap="round"
            strokeDasharray={`${(score / 100) * 157} 157`}
          />
        </svg>
        <div className="absolute inset-0 flex items-end justify-center pb-1">
          <span className="text-2xl font-bold">{score}</span>
        </div>
      </div>
      <span className={`text-sm font-medium ${getColor(score)}`}>{getLabel(score)}</span>
    </div>
  );
}

// ============================================================================
// MAIN DASHBOARD COMPONENT
// ============================================================================

export default function SecurityAuditDashboard() {
  const [dashboardData, setDashboardData] = useState<DashboardData | null>(null);
  const [loading, setLoading] = useState(true);
  const [activeTab, setActiveTab] = useState('overview');
  
  // Scan form state
  const [scanName, setScanName] = useState('');
  const [scanTargets, setScanTargets] = useState('');
  const [scanType, setScanType] = useState('COMPREHENSIVE');
  const [isCreatingScan, setIsCreatingScan] = useState(false);

  // Fetch dashboard data
  const fetchDashboardData = useCallback(async () => {
    try {
      const response = await fetch('/api/dashboard');
      const result = await response.json();
      
      if (result.success) {
        setDashboardData(result.data);
      }
    } catch (error) {
      console.error('Failed to fetch dashboard data:', error);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchDashboardData();
    
    // Auto-refresh every 30 seconds for running scans
    const interval = setInterval(fetchDashboardData, 30000);
    return () => clearInterval(interval);
  }, [fetchDashboardData]);

  // Create new scan
  const handleCreateScan = async () => {
    if (!scanName.trim() || !scanTargets.trim()) return;

    setIsCreatingScan(true);
    try {
      const targets = scanTargets.split('\n').filter(t => t.trim());
      
      const response = await fetch('/api/scans', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: scanName,
          targets,
          scanType,
          config: {
            quickScan: false,
            enableSqli: true,
            enableXss: true,
            enableSsrf: true,
            enablePathTraversal: true,
          },
        }),
      });

      const result = await response.json();
      
      if (result.success) {
        // Execute the scan immediately
        await fetch(`/api/scans/${result.data.id}`, { method: 'POST' });
        
        // Reset form and refresh data
        setScanName('');
        setScanTargets('');
        await fetchDashboardData();
        
        setActiveTab('scans');
      } else {
        alert(`Error: ${result.error}`);
      }
    } catch (error) {
      console.error('Failed to create scan:', error);
      alert('Failed to create scan');
    } finally {
      setIsCreatingScan(false);
    }
  };

  // Execute a scan
  const handleExecuteScan = async (scanId: string) => {
    try {
      await fetch(`/api/scans/${scanId}`, { method: 'POST' });
      await fetchDashboardData();
    } catch (error) {
      console.error('Failed to execute scan:', error);
    }
  };

  if (loading) {
    return (
      <div className="min-h-screen bg-background flex items-center justify-center">
        <div className="flex flex-col items-center gap-4">
          <Shield className="h-12 w-12 text-primary animate-pulse" />
          <p className="text-muted-foreground">Loading Security Dashboard...</p>
        </div>
      </div>
    );
  }

  const data = dashboardData;

  return (
    <div className="min-h-screen bg-background flex flex-col">
      {/* Header */}
      <header className="border-b bg-card sticky top-0 z-50">
        <div className="container mx-auto px-4 py-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className="p-2 bg-primary/10 rounded-lg">
                <ShieldAlert className="h-6 w-6 text-primary" />
              </div>
              <div>
                <h1 className="text-xl font-bold">Enterprise Security Audit Platform</h1>
                <p className="text-xs text-muted-foreground">100% Self-Contained Native Scanning</p>
              </div>
            </div>
            
            <div className="flex items-center gap-4">
              {data?.runningScans ? (
                <Badge variant="secondary" className="gap-1 animate-pulse">
                  <Activity className="h-3 w-3" />
                  {data.runningScans} Scan{data.runningScans !== 1 ? 's' : ''} Running
                </Badge>
              ) : null}
              
              <Button variant="outline" size="sm" onClick={fetchDashboardData}>
                <RefreshCw className="h-4 w-4 mr-1" />
                Refresh
              </Button>
            </div>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="flex-1 container mx-auto px-4 py-6">
        <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-6">
          <TabsList className="grid grid-cols-5 lg:w-auto lg:inline-grid">
            <TabsTrigger value="overview" className="gap-2">
              <BarChart3 className="h-4 w-4" />
              Overview
            </TabsTrigger>
            <TabsTrigger value="scans" className="gap-2">
              <Radar className="h-4 w-4" />
              Scans
            </TabsTrigger>
            <TabsTrigger value="vulnerabilities" className="gap-2">
              <Bug className="h-4 w-4" />
              Vulns
            </TabsTrigger>
            <TabsTrigger value="assets" className="gap-2">
              <Server className="h-4 w-4" />
              Assets
            </TabsTrigger>
            <TabsTrigger value="reports" className="gap-2">
              <FileText className="h-4 w-4" />
              Reports
            </TabsTrigger>
          </TabsList>

          {/* ===== OVERVIEW TAB ===== */}
          <TabsContent value="overview" className="space-y-6">
            {/* Key Metrics Row */}
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
              <Card>
                <CardHeader className="pb-2">
                  <CardDescription>Total Scans</CardDescription>
                  <CardTitle className="text-3xl">{data?.overview.totalScans || 0}</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="flex items-center text-sm text-green-600">
                    <CheckCircle2 className="h-4 w-4 mr-1" />
                    {data?.overview.completedScans || 0} completed
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardHeader className="pb-2">
                  <CardDescription>Discovered Assets</CardDescription>
                  <CardTitle className="text-3xl">{data?.overview.totalAssets || 0}</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="flex items-center text-sm text-muted-foreground">
                    <Server className="h-4 w-4 mr-1" />
                    {data?.overview.totalServices || 0} services
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardHeader className="pb-2">
                  <CardDescription>Vulnerabilities Found</CardDescription>
                  <CardTitle className="text-3xl text-destructive">{data?.overview.totalVulns || 0}</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="flex items-center text-sm text-red-600">
                    <AlertTriangle className="h-4 w-4 mr-1" />
                    {(data?.severityBreakdown.critical || 0) + (data?.severityBreakdown.high || 0)} high priority
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardHeader className="pb-2">
                  <CardDescription>Risk Score</CardDescription>
                  <RiskGauge score={data?.overview.riskScore || 0} />
                </CardHeader>
              </Card>
            </div>

            {/* Severity Breakdown & Recent Activity */}
            <div className="grid md:grid-cols-2 gap-6">
              {/* Severity Chart */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <ShieldAlert className="h-5 w-5" />
                    Vulnerability Distribution
                  </CardTitle>
                  <CardDescription>By severity level</CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="space-y-4">
                    {[
                      { severity: 'CRITICAL', count: data?.severityBreakdown.critical || 0, color: 'bg-red-500', max: Math.max(data?.severityBreakdown.critical || 1, 1) },
                      { severity: 'HIGH', count: data?.severityBreakdown.high || 0, color: 'bg-orange-500', max: Math.max(data?.severityBreakdown.high || 1, 1) },
                      { severity: 'MEDIUM', count: data?.severityBreakdown.medium || 0, color: 'bg-yellow-500', max: Math.max(data?.severityBreakdown.medium || 1, 1) },
                      { severity: 'LOW', count: data?.severityBreakdown.low || 0, color: 'bg-green-500', max: Math.max(data?.severityBreakdown.low || 1, 1) },
                      { severity: 'INFO', count: data?.severityBreakdown.info || 0, color: 'bg-blue-500', max: Math.max(data?.severityBreakdown.info || 1, 1) },
                    ].map((item) => (
                      <div key={item.severity} className="space-y-1">
                        <div className="flex justify-between text-sm">
                          <span>{item.severity}</span>
                          <span className="font-medium">{item.count}</span>
                        </div>
                        <div className="h-2 bg-secondary rounded-full overflow-hidden">
                          <div
                            className={`h-full ${item.color} transition-all duration-500`}
                            style={{ width: `${(item.count / Math.max(...Object.values(data?.severityBreakdown || {}), 1)) * 100}%` }}
                          />
                        </div>
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>

              {/* Critical Vulnerabilities */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <AlertCircle className="h-5 w-5 text-destructive" />
                    Critical Findings
                  </CardTitle>
                  <CardDescription>Requires immediate attention</CardDescription>
                </CardHeader>
                <CardContent>
                  <ScrollArea className="h-[280px] pr-4">
                    {(data?.criticalVulns || []).length === 0 ? (
                      <div className="flex flex-col items-center justify-center py-8 text-muted-foreground">
                        <ShieldCheck className="h-12 w-12 mb-2 text-green-500" />
                        <p>No critical vulnerabilities found</p>
                      </div>
                    ) : (
                      <div className="space-y-3">
                        {(data?.criticalVulns || []).map((vuln) => (
                          <div key={vuln.id} className="p-3 border rounded-lg space-y-2 hover:bg-accent/50 transition-colors">
                            <div className="flex items-start justify-between gap-2">
                              <p className="font-medium text-sm line-clamp-2">{vuln.title}</p>
                              <SeverityBadge severity={vuln.severity} />
                            </div>
                            <div className="flex items-center gap-4 text-xs text-muted-foreground">
                              <span className="flex items-center gap-1">
                                <Target className="h-3 w-3" />
                                {vuln.asset.ipAddress || vuln.asset.hostname}
                              </span>
                              <span className="flex items-center gap-1">
                                <Zap className="h-3 w-3" />
                                CVSS: {vuln.cvssScore || 'N/A'}
                              </span>
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </ScrollArea>
                </CardContent>
              </Card>
            </div>

            {/* Recent Scans */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Clock className="h-5 w-5" />
                  Recent Scans
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead>
                      <tr className="border-b">
                        <th className="text-left p-2">Name</th>
                        <th className="text-left p-2">Type</th>
                        <th className="text-left p-2">Status</th>
                        <th className="text-left p-2">Progress</th>
                        <th className="text-left p-2">Vulns</th>
                        <th className="text-left p-2">Created</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(data?.recentScans || []).map((scan) => (
                        <tr key={scan.id} className="border-b last:border-0 hover:bg-accent/30">
                          <td className="p-2 font-medium">{scan.name}</td>
                          <td className="p-2">
                            <Badge variant="outline">{scan.scanType}</Badge>
                          </td>
                          <td className="p-2">
                            <StatusBadge status={scan.status} />
                          </td>
                          <td className="p-2">
                            {scan.status === 'RUNNING' && (
                              <div className="flex items-center gap-2 w-24">
                                <Progress value={scan.progress} className="h-2" />
                                <span className="text-xs">{scan.progress}%</span>
                              </div>
                            )}
                          </td>
                          <td className="p-2 font-medium">{scan.totalVulns}</td>
                          <td className="p-2 text-muted-foreground text-xs">
                            {new Date(scan.createdAt).toLocaleDateString()}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          {/* ===== SCANS TAB ===== */}
          <TabsContent value="scans" className="space-y-6">
            {/* New Scan Form */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Plus className="h-5 w-5" />
                  New Security Scan
                </CardTitle>
                <CardDescription>Configure and launch a new security audit scan</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid md:grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <label className="text-sm font-medium">Scan Name *</label>
                    <Input
                      placeholder="e.g., Production Web Server Audit"
                      value={scanName}
                      onChange={(e) => setScanName(e.target.value)}
                    />
                  </div>
                  
                  <div className="space-y-2">
                    <label className="text-sm font-medium">Scan Type</label>
                    <Select value={scanType} onValueChange={setScanType}>
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="COMPREHENSIVE">Comprehensive (Full Audit)</SelectItem>
                        <SelectItem value="PORT_SCAN">Port Scan Only</SelectItem>
                        <SelectItem value="WEB_SCAN">Web Application Scan</SelectItem>
                        <SelectItem value="SERVICE_DETECT">Service Detection</SelectItem>
                        <SelectItem value="STEALTH">Stealth Scan</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>

                <div className="space-y-2">
                  <label className="text-sm font-medium">Targets (one per line) *</label>
                  <Textarea
                    placeholder={"192.168.1.1\nexample.com\nhttps://target.com\n10.0.0.0/24"}
                    rows={4}
                    value={scanTargets}
                    onChange={(e) => setScanTargets(e.target.value)}
                    className="font-mono text-sm"
                  />
                  <p className="text-xs text-muted-foreground">
                    Enter IP addresses, hostnames, URLs, or CIDR ranges (one per line)
                  </p>
                </div>

                <div className="flex justify-end">
                  <Button 
                    onClick={handleCreateScan} 
                    disabled={!scanName.trim() || !scanTargets.trim() || isCreatingScan}
                    className="gap-2"
                  >
                    {isCreatingScan ? (
                      <>
                        <RefreshCw className="h-4 w-4 animate-spin" />
                        Creating...
                      </>
                    ) : (
                      <>
                        <Play className="h-4 w-4" />
                        Create & Start Scan
                      </>
                    )}
                  </Button>
                </div>
              </CardContent>
            </Card>

            {/* Engine Capabilities Info */}
            <div className="grid md:grid-cols-3 gap-4">
              <Card className="border-dashed">
                <CardContent className="pt-6">
                  <div className="flex flex-col items-center text-center space-y-2">
                    <div className="p-3 rounded-full bg-blue-100 dark:bg-blue-900/30">
                      <Network className="h-6 w-6 text-blue-600 dark:text-blue-400" />
                    </div>
                    <h3 className="font-semibold">Native Port Scanner</h3>
                    <p className="text-xs text-muted-foreground">
                      Async TCP/UDP socket scanning with configurable concurrency. No external tools required.
                    </p>
                  </div>
                </CardContent>
              </Card>

              <Card className="border-dashed">
                <CardContent className="pt-6">
                  <div className="flex flex-col items-center text-center space-y-2">
                    <div className="p-3 rounded-full bg-purple-100 dark:bg-purple-900/30">
                      <Webhook className="h-6 w-6 text-purple-600 dark:text-purple-400" />
                    </div>
                    <h3 className="font-semibold">Web Vuln Scanner</h3>
                    <p className="text-xs text-muted-foreground">
                      SQLi, XSS, SSRF, Path Traversal detection with custom payload injection engine.
                    </p>
                  </div>
                </CardContent>
              </Card>

              <Card className="border-dashed">
                <CardContent className="pt-6">
                  <div className="flex flex-col items-center text-center space-y-2">
                    <div className="p-3 rounded-full bg-orange-100 dark:bg-orange-900/30">
                      <Route className="h-6 w-6 text-orange-600 dark:text-orange-400" />
                    </div>
                    <h3 className="font-semibold">Attack Path Mapper</h3>
                    <p className="text-xs text-muted-foreground">
                      Graph-based correlation of findings to identify attack chains and risk paths.
                    </p>
                  </div>
                </CardContent>
              </Card>
            </div>
          </TabsContent>

          {/* ===== VULNERABILITIES TAB ===== */}
          <TabsContent value="vulnerabilities" className="space-y-6">
            <Card>
              <CardHeader>
                <div className="flex items-center justify-between">
                  <div>
                    <CardTitle className="flex items-center gap-2">
                      <Bug className="h-5 w-5" />
                      All Vulnerabilities
                    </CardTitle>
                    <CardDescription>{data?.overview.totalVulns || 0} findings across all scans</CardDescription>
                  </div>
                  <div className="flex items-center gap-2">
                    <Input placeholder="Search vulnerabilities..." className="w-64" />
                    <Button variant="outline" size="icon">
                      <Search className="h-4 w-4" />
                    </Button>
                  </div>
                </div>
              </CardHeader>
              <CardContent>
                <ScrollArea className="h-[500px]">
                  <table className="w-full text-sm">
                    <thead className="sticky top-0 bg-card">
                      <tr className="border-b">
                        <th className="text-left p-3">Severity</th>
                        <th className="text-left p-3">Title</th>
                        <th className="text-left p-3">Category</th>
                        <th className="text-left p-3">Asset</th>
                        <th className="text-left p-3">CVSS</th>
                        <th className="text-left p-3">Status</th>
                        <th className="text-left p-3">Discovered</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(data?.recentVulns || []).map((vuln) => (
                        <tr key={vuln.id} className="border-b last:border-0 hover:bg-accent/30 cursor-pointer">
                          <td className="p-3">
                            <SeverityBadge severity={vuln.severity} />
                          </td>
                          <td className="p-3 font-medium max-w-[300px] truncate">{vuln.title}</td>
                          <td className="p-3">
                            <Badge variant="outline" className="text-xs">
                              {vuln.category.replace(/_/g, ' ')}
                            </Badge>
                          </td>
                          <td className="p-3 text-muted-foreground">
                            {vuln.asset.ipAddress || vuln.asset.hostname || '-'}
                          </td>
                          <td className="p-3">
                            {vuln.cvssScore ? (
                              <span className={`font-mono font-bold ${
                                vuln.cvssScore >= 9 ? 'text-red-600' :
                                vuln.cvssScore >= 7 ? 'text-orange-600' :
                                vuln.cvssScore >= 4 ? 'text-yellow-600' : 'text-green-600'
                              }`}>
                                {vuln.cvssScore}
                              </span>
                            ) : '-'}
                          </td>
                          <td className="p-3">
                            <Badge variant={vuln.verificationStatus === 'VERIFIED_TRUE_POSITIVE' ? 'default' : 'secondary'}>
                              {vuln.verificationStatus.replace(/_/g, ' ')}
                            </Badge>
                          </td>
                          <td className="p-3 text-xs text-muted-foreground">
                            {new Date(vuln.discoveredAt).toLocaleDateString()}
                          </td>
                        </tr>
                      ))}
                      
                      {(!data?.recentVulns || data.recentVulns.length === 0) && (
                        <tr>
                          <td colSpan={7} className="p-8 text-center text-muted-foreground">
                            <ShieldCheck className="h-12 w-12 mx-auto mb-2 text-green-500" />
                            <p>No vulnerabilities discovered yet</p>
                            <p className="text-sm">Run a scan to find potential security issues</p>
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </ScrollArea>
              </CardContent>
            </Card>
          </TabsContent>

          {/* ===== ASSETS TAB ===== */}
          <TabsContent value="assets" className="space-y-6">
            <div className="grid md:grid-cols-4 gap-4">
              {Object.entries(data?.assetsByType || {}).map(([type, count]) => (
                <Card key={type}>
                  <CardContent className="pt-6">
                    <div className="flex items-center justify-between">
                      <div>
                        <p className="text-sm text-muted-foreground capitalize">{type.replace('_', ' ')}</p>
                        <p className="text-2xl font-bold">{count}</p>
                      </div>
                      <div className="p-3 rounded-full bg-primary/10">
                        {type === 'host' && <Server className="h-5 w-5 text-primary" />}
                        {type === 'url' && <Globe className="h-5 w-5 text-primary" />}
                        {type === 'subdomain' && <Layers className="h-5 w-5 text-primary" />}
                        {type === 'network_range' && <Network className="h-5 w-5 text-primary" />}
                      </div>
                    </div>
                  </CardContent>
                </Card>
              ))}
            </div>

            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Database className="h-5 w-5" />
                  Asset Inventory
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="text-center py-12 text-muted-foreground">
                  <Server className="h-12 w-12 mx-auto mb-3 opacity-50" />
                  <p>Run a scan to populate the asset inventory</p>
                  <p className="text-sm mt-1">Discovered assets will appear here automatically</p>
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          {/* ===== REPORTS TAB ===== */}
          <TabsContent value="reports" className="space-y-6">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <FileText className="h-5 w-5" />
                  Security Reports
                </CardTitle>
                <CardDescription>Generate comprehensive audit reports</CardDescription>
              </CardHeader>
              <CardContent className="space-y-6">
                <div className="grid md:grid-cols-2 gap-6">
                  <div className="p-6 border rounded-lg space-y-4">
                    <div className="flex items-center gap-3">
                      <div className="p-2 bg-primary/10 rounded-lg">
                        <FileText className="h-5 w-5 text-primary" />
                      </div>
                      <div>
                        <h3 className="font-semibold">Executive Summary Report</h3>
                        <p className="text-sm text-muted-foreground">High-level overview for stakeholders</p>
                      </div>
                    </div>
                    <ul className="text-sm space-y-1 text-muted-foreground ml-9">
                      <li>• Risk assessment summary</li>
                      <li>• Key findings by severity</li>
                      <li>• Remediation priorities</li>
                      <li>• Compliance mapping</li>
                    </ul>
                    <Button className="w-full" variant="outline">
                      <Download className="h-4 w-4 mr-2" />
                      Generate Report
                    </Button>
                  </div>

                  <div className="p-6 border rounded-lg space-y-4">
                    <div className="flex items-center gap-3">
                      <div className="p-2 bg-primary/10 rounded-lg">
                        <Terminal className="h-5 w-5 text-primary" />
                      </div>
                      <div>
                        <h3 className="font-semibold">Technical Details Report</h3>
                        <p className="text-sm text-muted-foreground">Full findings for security teams</p>
                      </div>
                    </div>
                    <ul className="text-sm space-y-1 text-muted-foreground ml-9">
                      <li>• Complete vulnerability details</li>
                      <li>• Proof-of-concept evidence</li>
                      <li>• Attack path analysis</li>
                      <li>• Raw request/response data</li>
                    </ul>
                    <Button className="w-full" variant="outline">
                      <Download className="h-4 w-4 mr-2" />
                      Generate Report
                    </Button>
                  </div>
                </div>

                <Separator />

                <div className="text-center py-8 text-muted-foreground">
                  <FileText className="h-12 w-12 mx-auto mb-3 opacity-50" />
                  <p>No reports generated yet</p>
                  <p className="text-sm mt-1">Complete a scan to generate reports</p>
                </div>
              </CardContent>
            </Card>
          </TabsContent>
        </Tabs>
      </main>

      {/* Footer */}
      <footer className="border-t bg-card mt-auto">
        <div className="container mx-auto px-4 py-4">
          <div className="flex flex-col md:flex-row items-center justify-between gap-4 text-sm text-muted-foreground">
            <div className="flex items-center gap-2">
              <Shield className="h-4 w-4" />
              <span>Enterprise Security Audit Platform v1.0</span>
            </div>
            <div className="flex items-center gap-4">
              <span>100% Native Engines • No External Dependencies</span>
              <Separator orientation="vertical" className="h-4" />
              <span>Built with Next.js, TypeScript & shadcn/ui</span>
            </div>
          </div>
        </div>
      </footer>
    </div>
  );
}
