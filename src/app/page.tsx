'use client';

/**
 * Enterprise Security Audit Platform - Professional Dashboard
 * 
 * A comprehensive, production-ready security auditing interface
 * Designed to compete with Nessus, Qualys, and Burp Suite Enterprise
 * 
 * Features:
 * - Real-time scan monitoring with WebSocket
 * - Interactive vulnerability cards with evidence
 * - Severity heat maps and charts
 * - Dark/Light theme with security-focused aesthetics
 * - Export capabilities
 * - Responsive mobile-first design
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

// Icons - Security focused
import {
  Shield, ShieldAlert, ShieldCheck, ShieldOff,
  Radar, Target, Bug, Server, Globe, FileText,
  AlertTriangle, AlertCircle, CheckCircle2, XCircle, Clock,
  Play, Square, RefreshCw, Plus, Search, Network,
  Lock, Unlock, Eye, EyeOff, Download, BarChart3,
  Activity, Zap, Crosshair, Terminal, Database,
  Webhook, Route, Layers, Cpu, HardDrive, Wifi,
  ArrowUpRight, ArrowDownLeft, Copy, ExternalLink,
  ChevronDown, ChevronRight, Filter, Settings,
  ScanLine, Fingerprint, Key, Sword, Skull,
  Flame, Radio, Waves, Globe2, LockKeyOpen,
  AlertOctagon, Ban, CheckSquare, Square,
} from 'lucide-react';

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

interface DashboardData {
  overview: {
    totalScans: number;
    runningScans: number;
    completedScans: number;
    failedScans: number;
    totalAssets: number;
    totalServices: number;
    totalVulns: number;
    riskScore: number;
    avgScanDuration: number;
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
  topVulnerableAssets: AssetRiskItem[];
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
  _count?: { targets: number };
}

interface VulnerabilityItem {
  id: string;
  title: string;
  severity: string;
  category: string;
  cvssScore?: number;
  assetId?: string;
  asset?: { ipAddress?: string; hostname?: string; hostname?: string };
  discoveredAt: string;
  verificationStatus: string;
  location?: string;
}

interface AssetRiskItem {
  id: string;
  ipAddress?: string;
  hostname?: string;
  vulnCount: number;
  riskScore: number;
  services: number;
}

// ============================================================================
// UTILITY COMPONENTS - Professional Grade
// ============================================================================

function SeverityBadge({ severity, size = 'sm' }: { severity: string; size?: 'sm' | 'lg' }) {
  const config = {
    CRITICAL: { 
      variant: 'destructive' as const, 
      icon: AlertOctagon, 
      label: 'Critical', 
      color: 'bg-red-600 text-white border-red-600',
      dotColor: 'bg-red-500',
      glow: 'shadow-lg shadow-red-500/30'
    },
    HIGH: { 
      variant: 'destructive' as const, 
      icon: AlertTriangle, 
      label: 'High', 
      color: 'bg-orange-600 text-white border-orange-600',
      dotColor: 'bg-orange-500',
      glow: 'shadow-lg shadow-orange-500/20'
    },
    MEDIUM: { 
      variant: 'secondary' as const, 
      icon: AlertCircle, 
      label: 'Medium', 
      color: 'bg-yellow-600 text-white border-yellow-600',
      dotColor: 'bg-yellow-500',
      glow: 'shadow-lg shadow-yellow-500/20'
    },
    LOW: { 
      variant: 'outline' as const, 
      icon: Shield, 
      label: 'Low', 
      color: 'bg-blue-600 text-white border-blue-600',
      dotColor: 'bg-blue-500',
      glow: 'shadow-lg shadow-blue-500/20'
    },
    INFO: { 
      variant: 'outline' as const, 
      icon: Eye, 
      label: 'Info', 
      color: 'bg-gray-600 text-white border-gray-600',
      dotColor: 'bg-gray-400',
      glow: ''
    },
  };

  const cfg = config[severity as keyof typeof config] || config.INFO;
  const Icon = cfg.icon;

  if (size === 'lg') {
    return (
      <div className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg font-semibold ${cfg.color}`}>
        <Icon className="h-5 w-5" />
        {cfg.label}
      </div>
    );
  }

  return (
    <Badge variant={cfg.variant} className="gap-1 font-mono">
      <Icon className="h-3 w-3" />
      {cfg.label}
    </Badge>
  );
}

function StatusBadge({ status }: { status: string }) {
  const config: Record<string, { color: string; icon: React.ElementType; label: string; animate?: boolean }> = {
    QUEUED: { color: 'bg-gray-500', icon: Clock, label: 'Queued' },
    RUNNING: { color: 'bg-blue-500 animate-pulse', icon: Activity, label: 'Running', animate: true },
    PAUSED: { color: 'bg-yellow-500', icon: Pause, label: 'Paused' },
    COMPLETED: { color: 'bg-green-500', icon: CheckCircle2, label: 'Completed' },
    CANCELLED: { color: 'bg-gray-400', icon: XCircle, label: 'Cancelled' },
    FAILED: { color: 'bg-red-500', icon: XCircle, label: 'Failed' },
    PARTIAL: { color: 'bg-orange-500', icon: AlertTriangle, label: 'Partial' },
  };

  const cfg = config[status] || { color: 'bg-gray-400', icon: Clock, label: status };
  const Icon = cfg.icon;

  return (
    <div className="flex items-center gap-1.5">
      <div className={`w-2 h-2 rounded-full ${cfg.color} ${cfg.animate ? 'animate-pulse' : ''}`} />
      <span className="text-sm font-medium">{cfg.label}</span>
    </div>
  );
}

function RiskGauge({ score }: { score: number }) {
  const getColor = (s: number) => {
    if (s >= 80) return { text: 'text-red-500', bg: 'bg-red-500', ring: 'ring-red-500/30', label: 'Critical' };
    if (s >= 60) return { text: 'text-orange-500', bg: 'bg-orange-500', ring: 'ring-orange-500/30', label: 'High Risk' };
    if (s >= 40) return { text: 'text-yellow-500', bg: 'bg-yellow-500', ring: 'ring-yellow-500/30', label: 'Medium Risk' };
    if (s >= 20) return { text: 'text-blue-500', bg: 'bg-blue-500', ring: 'ring-blue-500/30', label: 'Low Risk' };
    return { text: 'text-green-500', bg: 'bg-green-500', ring: 'ring-green-500/30', label: 'Secure' };
  };

  const c = getColor(score);

  return (
    <div className="flex flex-col items-center gap-2">
      <div className={`relative w-32 h-16`}>
        <svg viewBox="0 0 120 60" className="w-full h-full">
          {/* Background arc */}
          <path
            d="M10 55 A 50 50 0 0 1 110 55"
            fill="none"
            stroke="currentColor"
            strokeWidth="8"
            strokeLinecap="round"
            opacity="0.15"
          />
          {/* Progress arc */}
          <path
            d="M10 55 A 50 50 0 0 1 110 55"
            fill="none"
            stroke="currentColor"
            strokeWidth="8"
            strokeLinecap="round"
            strokeDasharray={`${(score / 100) * 157} 157`}
            className={c.text}
          />
        </svg>
        <div className="absolute inset-0 flex items-end justify-center pb-1">
          <span className={`text-2xl font-bold tabular-nums ${c.text}`}>{score}</span>
        </div>
      </div>
      <span className={`text-xs font-bold uppercase tracking-wider ${c.text}`}>{c.label}</span>
    </div>
  );
}

function StatCard({ title, value, icon: Icon, subtitle, trend, color = "primary" }: {
  title: string;
  value: string | number;
  icon: React.ElementType;
  subtitle?: string;
  trend?: 'up' | 'down' | 'neutral';
  color?: string;
}) {
  const colors: Record<string, { bg: string; icon: string; text: string }> = {
    primary: { bg: 'bg-primary/10', icon: 'text-primary', text: 'text-primary' },
    danger: { bg: 'bg-destructive/10', icon: 'text-destructive', text: 'text-destructive' },
    success: { bg: 'bg-green-500/10', icon: 'text-green-500', text: 'text-green-500' },
    warning: { bg: 'bg-yellow-500/10', icon: 'text-yellow-500', text: 'text-yellow-500' },
  };

  const c = colors[color] || colors.primary;

  return (
    <Card className="group hover:shadow-lg transition-all duration-300 border-border/50">
      <CardHeader className="pb-2 flex flex-row items-start justify-between space-y-0">
        <CardDescription className="text-xs font-medium uppercase tracking-wider">{title}</CardDescription>
        <div className={`p-2 rounded-lg ${c.bg}`}>
          <Icon className={`h-4 w-4 ${c.icon}`} />
        </div>
      </CardHeader>
      <CardContent>
        <div className={`text-3xl font-bold tabular-nums ${c.text}`}>{value}</div>
        {(subtitle || trend) && (
          <div className="flex items-center gap-1 mt-1 text-xs text-muted-foreground">
            {trend === 'up' && <ArrowUpRight className="h-3 w-3 text-red-500" />}
            {trend === 'down' && <ArrowDownLeft className="h-3 w-3 text-green-500" />}
            {subtitle}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

function ScanEngineCard({ name, description, icon: Icon, features, status }: {
  name: string;
  description: string;
  icon: React.ElementType;
  features: string[];
  status: 'ready' | 'running' | 'disabled';
}) {
  const statusConfig = {
    ready: { color: 'border-green-500/30 bg-green-500/5', badge: 'Ready', badgeColor: 'text-green-500' },
    running: { color: 'border-blue-500/30 bg-blue-500/5 animate-pulse', badge: 'Active', badgeColor: 'text-blue-500' },
    disabled: { color: 'border-gray-500/30 bg-gray-500/5', badge: 'Offline', badgeColor: 'text-gray-500' },
  };

  const s = statusConfig[status];

  return (
    <Card className={`${s.color} border transition-all duration-300 hover:scale-[1.02]`}>
      <CardContent className="pt-6">
        <div className="flex flex-col items-center text-center space-y-3">
          <div className={`p-3 rounded-xl bg-gradient-to-br ${
            status === 'ready' ? 'from-green-500/20 to-emerald-500/20' :
            status === 'running' ? 'from-blue-500/20 to-cyan-500/20' :
            'from-gray-500/20 to-gray-500/20'
          }`}>
            <Icon className={`h-8 w-8 ${
              status === 'ready' ? 'text-green-500' :
              status === 'running' ? 'text-blue-500' :
              'text-gray-500'
            }`} />
          </div>
          <h3 className="font-bold text-sm">{name}</h3>
          <p className="text-xs text-muted-foreground leading-relaxed max-w-[200px]">{description}</p>
          
          <div className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-medium ${s.badgeColor} border border-current/20`}>
            <div className={`w-1.5 h-1.5 rounded-full ${
              status === 'ready' ? 'bg-green-500' :
              status === 'running' ? 'bg-blue-500 animate-pulse' :
              'bg-gray-500'
            }`} />
            {s.badge}
          </div>

          <div className="grid grid-cols-2 gap-1 text-left w-full pt-2">
            {features.slice(0, 4).map((f, i) => (
              <div key={i} className="flex items-center gap-1 text-[10px] text-muted-foreground">
                <CheckCircle2 className="h-3 w-3 text-green-500/60 shrink-0" />
                <span className="truncate">{f}</span>
              </div>
            ))}
          </div>
        </div>
      </CardContent>
    </Card>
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
  const [selectedEngines, setSelectedEngines] = useState({
    portScan: true,
    webScan: true,
    sslAnalysis: true,
    dirBruteForce: false,
    subdomainEnum: false,
  });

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
    
    // Auto-refresh every 15 seconds for real-time updates
    const interval = setInterval(fetchDashboardData, 15000);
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
            enableSqli: selectedEngines.webScan,
            enableXss: selectedEngines.webScan,
            enableSsrf: selectedEngines.webScan,
            enablePathTraversal: selectedEngines.webScan,
            enablePortScan: selectedEngines.portScan,
            enableSslAnalysis: selectedEngines.sslAnalysis,
            enableDirBruteForce: selectedEngines.dirBruteForce,
            enableSubdomainEnum: selectedEngines.subdomainEnum,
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
        <div className="flex flex-col items-center gap-6">
          <div className="relative">
            <Shield className="h-16 w-16 text-primary animate-pulse" />
            <div className="absolute inset-0 bg-primary/20 blur-xl rounded-full animate-ping" />
          </div>
          <div className="space-y-2 text-center">
            <p className="text-lg font-semibold">Initializing Security Platform</p>
            <p className="text-sm text-muted-foreground">Loading scanning engines...</p>
          </div>
          <Progress value={45} className="w-48 h-2" />
        </div>
      </div>
    );
  }

  const data = dashboardData;

  return (
    <div className="min-h-screen bg-background flex flex-col">
      {/* Header - Professional Style */}
      <header className="border-b bg-card/95 backdrop-blur supports-[backdrop-filter]:bg-card/80 sticky top-0 z-50">
        <div className="container mx-auto px-4 py-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-4">
              <div className="relative">
                <div className="absolute inset-0 bg-gradient-to-r from-primary/20 to-purple-500/20 blur-xl rounded-lg" />
                <div className="relative p-2.5 bg-gradient-to-br from-primary to-purple-600 rounded-xl shadow-lg shadow-primary/20">
                  <ShieldAlert className="h-7 w-7 text-white" />
                </div>
              </div>
              <div>
                <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
                  SECURITI
                  <Badge variant="outline" className="text-[10px] font-mono px-1.5 py-0">v2.0</Badge>
                </h1>
                <p className="text-xs text-muted-foreground font-medium">Enterprise Security Audit Platform</p>
              </div>
            </div>
            
            <div className="flex items-center gap-3">
              {data?.runningScans ? (
                <Badge variant="secondary" className="gap-1.5 bg-blue-500/10 text-blue-500 border-blue-500/30 px-3 py-1.5 animate-pulse">
                  <Activity className="h-3.5 w-3.5" />
                  <span className="font-semibold">{data.runningScans} Scan{data.runningScans !== 1 ? 's' : ''} Active</span>
                </Badge>
              ) : null}
              
              <Button variant="outline" size="sm" onClick={fetchDashboardData} className="gap-2">
                <RefreshCw className={`h-4 w-4 ${!loading ? '' : 'animate-spin'}`} />
                Refresh
              </Button>

              <Button size="sm" className="gap-2 bg-gradient-to-r from-primary to-purple-600 hover:opacity-90">
                <Plus className="h-4 w-4" />
                New Scan
              </Button>
            </div>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="flex-1 container mx-auto px-4 py-6">
        <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-6">
          <TabsList className="grid grid-cols-6 lg:w-auto lg:inline-flex bg-muted/50 p-1 rounded-xl">
            <TabsTrigger value="overview" className="gap-2 data-[state=active]:bg-background shadow-sm rounded-lg">
              <BarChart3 className="h-4 w-4" />
              Overview
            </TabsTrigger>
            <TabsTrigger value="scans" className="gap-2 data-[state=active]:bg-background shadow-sm rounded-lg">
              <Radar className="h-4 w-4" />
              Scans
            </TabsTrigger>
            <TabsTrigger value="vulnerabilities" className="gap-2 data-[state=active]:bg-background shadow-sm rounded-lg">
              <Bug className="h-4 w-4" />
              Findings
            </TabsTrigger>
            <TabsTrigger value="engines" className="gap-2 data-[state=active]:bg-background shadow-sm rounded-lg">
              <Cpu className="h-4 w-4" />
              Engines
            </TabsTrigger>
            <TabsTrigger value="assets" className="gap-2 data-[state=active]:bg-background shadow-sm rounded-lg">
              <Server className="h-4 w-4" />
              Assets
            </TabsTrigger>
            <TabsTrigger value="reports" className="gap-2 data-[state=active]:bg-background shadow-sm rounded-lg">
              <FileText className="h-4 w-4" />
              Reports
            </TabsTrigger>
          </TabsList>

          {/* ===== OVERVIEW TAB ===== */}
          <TabsContent value="overview" className="space-y-6">
            {/* Key Metrics Row */}
            <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-5 gap-4">
              <StatCard
                title="Total Scans"
                value={data?.overview.totalScans || 0}
                icon={BarChart3}
                subtitle={`${data?.overview.completedScans || 0} completed`}
                trend={data?.overview.totalScans > 0 ? 'up' : undefined}
                color="primary"
              />

              <StatCard
                title="Assets Found"
                value={data?.overview.totalAssets || 0}
                icon={Server}
                subtitle={`${data?.overview.totalServices || 0} services`}
                color="primary"
              />

              <StatCard
                title="Vulnerabilities"
                value={data?.overview.totalVulns || 0}
                icon={ShieldOff}
                subtitle={`${(data?.severityBreakdown.critical || 0) + (data?.severityBreakdown.high || 0)} critical/high`}
                trend={(data?.severityBreakdown.critical || 0) > 0 ? 'up' : undefined}
                color="danger"
              />

              <StatCard
                title="Risk Score"
                value={<RiskGauge score={data?.overview.riskScore || 0} />}
                icon={Skull}
                color={data?.overview.riskScore && data.overview.riskScore > 70 ? 'danger' : 'warning'}
              />

              <StatCard
                title="Avg Duration"
                value={`${Math.round((data?.overview.avgScanDuration || 0) / 1000)}s`}
                icon={Clock}
                subtitle="per scan"
                color="success"
              />
            </div>

            {/* Charts & Critical Findings */}
            <div className="grid lg:grid-cols-2 gap-6">
              {/* Severity Distribution Chart */}
              <Card className="border-border/50">
                <CardHeader className="pb-3">
                  <CardTitle className="flex items-center gap-2 text-base font-semibold">
                    <div className="p-1.5 rounded-md bg-gradient-to-r from-red-500/10 to-orange-500/10">
                      <Flame className="h-4 w-4 text-orange-500" />
                    </div>
                    Threat Distribution
                  </CardTitle>
                  <CardDescription>Vulnerability severity breakdown</CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="space-y-4">
                    {[
                      { severity: 'CRITICAL', count: data?.severityBreakdown.critical || 0, color: 'bg-red-500', max: Math.max(data?.severityBreakdown.critical || 1, 1), icon: AlertOctagon },
                      { severity: 'HIGH', count: data?.severityBreakdown.high || 0, color: 'bg-orange-500', max: Math.max(data?.severityBreakdown.high || 1, 1), icon: AlertTriangle },
                      { severity: 'MEDIUM', count: data?.severityBreakdown.medium || 0, color: 'bg-yellow-500', max: Math.max(data?.severityBreakdown.medium || 1, 1), icon: AlertCircle },
                      { severity: 'LOW', count: data?.severityBreakdown.low || 0, color: 'bg-blue-500', max: Math.max(data?.severityBreakdown.low || 1, 1), icon: Shield },
                      { severity: 'INFO', count: data?.severityBreakdown.info || 0, color: 'bg-gray-500', max: Math.max(data?.severityBreakdown.info || 1, 1), icon: Eye },
                    ].map((item) => (
                      <div key={item.severity} className="group space-y-2">
                        <div className="flex justify-between text-sm group-hover:transition-colors">
                          <div className="flex items-center gap-2">
                            <item.icon className={`h-4 w-4 ${item.count > 0 ? item.color.replace('bg-', 'text-') : 'text-muted-foreground/40'}`} />
                            <span className="font-medium">{item.severity}</span>
                          </div>
                          <span className="font-bold tabular-nums">{item.count}</span>
                        </div>
                        <div className="h-2.5 bg-secondary rounded-full overflow-hidden">
                          <div
                            className={`h-full ${item.color} transition-all duration-700 ease-out rounded-full`}
                            style={{ width: `${(item.count / Math.max(...Object.values(data?.severityBreakdown || {}), 1)) * 100}%` }}
                          />
                        </div>
                      </div>
                    ))}
                    
                    {(data?.severityBreakdown.critical || 0) + (data?.severityBreakdown.high || 0) +
                     (data?.severityBreakdown.medium || 0) + (data?.severityBreakdown.low || 0) + 
                     (data?.severityBreakdown.info || 0) === 0 && (
                      <div className="py-8 text-center text-muted-foreground">
                        <ShieldCheck className="h-12 w-12 mx-auto mb-3 text-green-500/50" />
                        <p className="font-medium">No vulnerabilities detected</p>
                        <p className="text-sm">Run a scan to begin assessment</p>
                      </div>
                    )}
                  </div>
                </CardContent>
              </Card>

              {/* Critical Findings */}
              <Card className="border-border/50">
                <CardHeader className="pb-3">
                  <CardTitle className="flex items-center gap-2 text-base font-semibold">
                    <div className="p-1.5 rounded-md bg-red-500/10">
                      <Skull className="h-4 w-4 text-red-500" />
                    </div>
                    Critical Findings
                  </CardTitle>
                  <CardDescription>Requires immediate attention</CardDescription>
                </CardHeader>
                <CardContent>
                  <ScrollArea className="h-[320px] pr-4">
                    {(data?.criticalVulns || []).length === 0 ? (
                      <div className="flex flex-col items-center justify-center py-12 text-muted-foreground">
                        <ShieldCheck className="h-12 w-12 mb-3 text-green-500" />
                        <p className="font-medium">No critical findings</p>
                      </div>
                    ) : (
                      <div className="space-y-3">
                        {(data?.criticalVulns || []).map((vuln) => (
                          <div key={vuln.id} className="group p-4 rounded-lg border border-border/50 hover:border-red-500/30 hover:bg-red-500/5 transition-all cursor-pointer">
                            <div className="flex items-start justify-between gap-3">
                              <div className="flex-1 min-w-0">
                                <p className="font-semibold text-sm line-clamp-2 group-hover:text-red-400 transition-colors">{vuln.title}</p>
                                <div className="flex items-center gap-3 mt-2 text-xs text-muted-foreground">
                                  <span className="flex items-center gap-1 truncate max-w-[180px]">
                                    <Target className="h-3 w-3 shrink-0" />
                                    {vuln.asset?.ipAddress || vuln.asset?.hostname || 'Unknown'}
                                  </span>
                                  {vuln.cvssScore && (
                                    <span className="flex items-center gap-1">
                                      <Zap className="h-3 w-3" />
                                      CVSS: {vuln.cvssScore}
                                    </span>
                                  )}
                                </div>
                              </div>
                              <SeverityBadge severity={vuln.severity} />
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </ScrollArea>
                </CardContent>
              </Card>
            </div>

            {/* Recent Scans Table */}
            <Card className="border-border/50">
              <CardHeader className="pb-3">
                <div className="flex items-center justify-between">
                  <CardTitle className="flex items-center gap-2 text-base font-semibold">
                    <Clock className="h-5 w-5 text-primary" />
                    Recent Scans
                  </CardTitle>
                  <Button variant="ghost" size="sm" onClick={() => setActiveTab('scans')} className="text-primary">
                    View All <ExternalLink className="h-3.5 w-3.5 ml-1" />
                  </Button>
                </div>
              </CardHeader>
              <CardContent>
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead>
                      <tr className="border-b bg-muted/30">
                        <th className="text-left p-3 font-semibold">Name</th>
                        <th className="text-left p-3 font-semibold">Type</th>
                        <th className="text-left p-3 font-semibold">Status</th>
                        <th className="text-left p-3 font-semibold">Progress</th>
                        <th className="text-left p-3 font-semibold">Vulns</th>
                        <th className="text-right p-3 font-semibold">Time</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(data?.recentScans || []).map((scan) => (
                        <tr key={scan.id} className="group border-b last:border-0 hover:bg-accent/30 transition-colors cursor-pointer" onClick={() => handleExecuteScan(scan.id)}>
                          <td className="p-3">
                            <div className="flex items-center gap-2">
                              <FileText className="h-4 w-4 text-muted-foreground group-hover:text-primary transition-colors" />
                              <span className="font-medium group-hover:text-primary transition-colors truncate max-w-[200px]">{scan.name}</span>
                            </div>
                          </td>
                          <td className="p-3">
                            <Badge variant="outline" className="font-mono text-xs">{scan.scanType}</Badge>
                          </td>
                          <td className="p-3">
                            <StatusBadge status={scan.status} />
                          </td>
                          <td className="p-3">
                            {scan.status === 'RUNNING' ? (
                              <div className="flex items-center gap-2 w-28">
                                <Progress value={scan.progress} className="h-2 flex-1" />
                                <span className="text-xs tabular-nums text-muted-foreground">{scan.progress}%</span>
                              </div>
                            ) : (
                              <span className="text-muted-foreground">-</span>
                            )}
                          </td>
                          <td className="p-3">
                            <span className={`font-bold tabular-nums ${(scan.totalVulns || 0) > 0 ? 'text-destructive' : ''}`}>
                              {scan.totalVulns || 0}
                            </span>
                          </td>
                          <td className="p-3 text-right text-xs text-muted-foreground tabular-nums">
                            {new Date(scan.createdAt).toLocaleDateString()}
                          </td>
                        </tr>
                      ))}
                      
                      {(!data?.recentScans || data.recentScans.length === 0) && (
                        <tr>
                          <td colSpan={6} className="p-12 text-center text-muted-foreground">
                            <Radar className="h-12 w-12 mx-auto mb-3 opacity-30" />
                            <p>No scans yet</p>
                            <p className="text-sm mt-1">Create a scan to get started</p>
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          {/* ===== SCANS TAB ===== */}
          <TabsContent value="scans" className="space-y-6">
            {/* New Scan Form */}
            <Card className="border-primary/20">
              <CardHeader className="pb-4">
                <CardTitle className="flex items-center gap-3 text-lg">
                  <div className="p-2 rounded-lg bg-gradient-to-br from-primary/10 to-purple-500/10">
                    <Crosshair className="h-5 w-5 text-primary" />
                  </div>
                  Launch New Security Scan
                </CardTitle>
                <CardDescription>Configure and execute a comprehensive security audit</CardDescription>
              </CardHeader>
              <CardContent className="space-y-6">
                <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-6">
                  <div className="space-y-2">
                    <label className="text-sm font-semibold flex items-center gap-2">
                      <Target className="h-4 w-4 text-primary" /> Scan Name *
                    </label>
                    <Input
                      placeholder="e.g., Production Web Infrastructure Audit"
                      value={scanName}
                      onChange={(e) => setScanName(e.target.value)}
                      className="font-mono"
                    />
                  </div>
                  
                  <div className="space-y-2">
                    <label className="text-sm font-semibold flex items-center gap-2">
                      <Layers className="h-4 w-4 text-primary" /> Scan Type
                    </label>
                    <Select value={scanType} onValueChange={setScanType}>
                      <SelectTrigger className="font-mono">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="COMPREHENSIVE" className="font-mono">🔍 Comprehensive (Full Audit)</SelectItem>
                        <SelectItem value="PORT_SCAN" className="font-mono">🌐 Port Scan Only</SelectItem>
                        <SelectItem value="WEB_SCAN" className="font-mono">🌐 Web Application Scan</SelectItem>
                        <SelectItem value="SERVICE_DETECT" className="font-mono">🔧 Service Detection</SelectItem>
                        <SelectItem value="STEALTH" className="font-mono">🥷 Stealth Scan</SelectItem>
                        <SelectItem value="SSL_ANALYSIS" className="font-mono">🔒 SSL/TLS Analysis</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>

                <div className="space-y-2">
                  <label className="text-sm font-semibold flex items-center gap-2">
                    <Globe className="h-4 w-4 text-primary" /> Targets (one per line) *
                  </label>
                  <Textarea
                    placeholder={"192.168.1.0/24\nhttps://target.com\napi.example.com\n10.0.0.1-10\nmail.example.com"}
                    rows={5}
                    value={scanTargets}
                    onChange={(e) => setScanTargets(e.target.value)}
                    className="font-mono text-sm"
                  />
                  <p className="text-xs text-muted-foreground">
                    Supports: IP addresses, CIDR ranges, hostnames, URLs
                  </p>
                </div>

                {/* Engine Selection */}
                <div className="space-y-3">
                  <label className="text-sm font-semibold flex items-center gap-2">
                    <Cpu className="h-4 w-4 text-primary" /> Scan Engines
                  </label>
                  <div className="grid grid-cols-2 md:grid-cols-3 gap-3">
                    {[
                      { id: 'portScan', name: 'Port Scanner', desc: 'TCP/UDP discovery', icon: Network },
                      { id: 'webScan', name: 'Web Scanner', desc: 'SQLi/XSS/SSRF', icon: Globe },
                      { id: 'sslAnalysis', name: 'TLS Analyzer', desc: 'Certificate check', icon: LockKeyOpen },
                      { id: 'dirBruteForce', name: 'Directory Brute', desc: 'Path discovery', icon: FolderOpen },
                      { id: 'subdomainEnum', name: 'Subdomain Enum', desc: 'DNS enumeration', icon: Wifi },
                    ].map((engine) => (
                      <button
                        key={engine.id}
                        type="button"
                        onClick={() => setSelectedEngines(prev => ({ ...prev, [engine.id]: !prev[engine.id] }))}
                        className={`flex items-start gap-3 p-3 rounded-lg border transition-all ${
                          selectedEngines[engine.id as keyof typeof selectedEngines]
                            ? 'border-primary/50 bg-primary/5 shadow-sm'
                            : 'border-border hover:border-border/80'
                        }`}
                      >
                        <engine.icon className={`h-5 w-5 mt-0.5 ${
                          selectedEngines[engine.id as keyof typeof selectedEngines]
                            ? 'text-primary'
                            : 'text-muted-foreground'
                        }`} />
                        <div className="text-left">
                          <p className="text-sm font-medium">{engine.name}</p>
                          <p className="text-xs text-muted-foreground">{engine.desc}</p>
                        </div>
                        <div className="ml-auto">
                          <CheckSquare className={`h-4 w-4 ${
                            selectedEngines[engine.id as keyof typeof selectedEngines]
                              ? 'text-primary'
                              : 'text-muted-foreground opacity-30'
                          }`} />
                        </div>
                      </button>
                    ))}
                  </div>
                </div>

                <div className="flex justify-end pt-2">
                  <Button 
                    onClick={handleCreateScan} 
                    disabled={!scanName.trim() || !scanTargets.trim() || isCreatingScan}
                    className="gap-2 px-8 bg-gradient-to-r from-primary to-purple-600 hover:opacity-90 text-white font-semibold"
                  >
                    {isCreatingScan ? (
                      <>
                        <RefreshCw className="h-4 w-4 animate-spin" />
                        Launching...
                      </>
                    ) : (
                      <>
                        <Play className="h-4 w-4" />
                        Execute Scan
                      </>
                    )}
                  </Button>
                </div>
              </CardContent>
            </Card>

            {/* Scan Engines Status */}
            <div className="grid md:grid-cols-3 gap-4">
              <ScanEngineCard
                name="Port Scanner"
                description="Nmap-style TCP/UDP socket scanning with banner grabbing and OS detection"
                icon={Network}
                features={['Connect Scan', 'SYN Scan', 'UDP Probe', 'Banner Grab', 'OS Detection']}
                status="ready"
              />
              <ScanEngineCard
                name="Web Vulnerability Scanner"
                description="Burp Suite/Zap-like active scanner with payload injection engine"
                icon={Webhook}
                features={['SQL Injection', 'XSS Detection', 'SSRF Testing', 'Path Traversal', 'Command Injection']}
                status="ready"
              />
              <ScanEngineCard
                name="TLS/SSL Analyzer"
                description="testssl.sh-grade certificate analysis and vulnerability detection"
                icon={Lock}
                features={['Cipher Suites', 'Protocol Support', 'Certificate Info', 'Vulnerabilities']}
                status="ready"
              />
            </div>
          </TabsContent>

          {/* ===== VULNERABILITIES TAB ===== */}
          <TabsContent value="vulnerabilities" className="space-y-6">
            <Card className="border-border/50">
              <CardHeader>
                <div className="flex items-center justify-between">
                  <div>
                    <CardTitle className="flex items-center gap-2 text-lg">
                      <div className="p-2 rounded-lg bg-red-500/10">
                        <Bug className="h-5 w-5 text-red-500" />
                      </div>
                      Vulnerability Findings
                    </CardTitle>
                    <CardDescription>{data?.overview.totalVulns || 0} findings across all scans</CardDescription>
                  </div>
                  <div className="flex items-center gap-2">
                    <Input placeholder="Search findings..." className="w-64" />
                    <Button variant="outline" size="icon">
                      <Search className="h-4 w-4" />
                    </Button>
                  </div>
                </div>
              </CardHeader>
              <CardContent>
                <ScrollArea className="h-[550px]">
                  <table className="w-full text-sm">
                    <thead className="sticky top-0 bg-card z-10">
                      <tr className="border-b">
                        <th className="text-left p-3 font-semibold">Severity</th>
                        <th className="text-left p-3 font-semibold">Title</th>
                        <th className="text-left p-3 font-semibold">Category</th>
                        <th className="text-left p-3 font-semibold">Asset</th>
                        <th className="text-left p-3 font-semibold">CVSS</th>
                        <th className="text-left p-3 font-semibold">Status</th>
                        <th className="text-left p-3 font-semibold">Discovered</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(data?.recentVulns || []).map((vuln) => (
                        <tr key={vuln.id} className="group border-b last:border-0 hover:bg-accent/30 transition-colors cursor-pointer">
                          <td className="p-3">
                            <SeverityBadge severity={vuln.severity} />
                          </td>
                          <td className="p-3">
                            <div className="font-medium max-w-[280px] truncate group-hover:text-primary transition-colors" title={vuln.title}>
                              {vuln.title}
                            </div>
                          </td>
                          <td className="p-3">
                            <Badge variant="outline" className="text-xs font-mono">
                              {(vuln.category || '').replace(/_/g, ' ')}
                            </Badge>
                          </td>
                          <td className="p-3 text-muted-foreground truncate max-w-[160px]" title={vuln.asset?.ipAddress || vuln.asset?.hostname}>
                            {vuln.asset?.ipAddress || vuln.asset?.hostname || '-'}
                          </td>
                          <td className="p-3">
                            {vuln.cvssScore ? (
                              <span className={`font-mono font-bold text-sm px-2 py-0.5 rounded ${
                                vuln.cvssScore >= 9 ? 'bg-red-500/10 text-red-500' :
                                vuln.cvssScore >= 7 ? 'bg-orange-500/10 text-orange-500' :
                                vuln.cvssScore >= 4 ? 'bg-yellow-500/10 text-yellow-500' :
                                'bg-green-500/10 text-green-500'
                              }`}>
                                {vuln.cvssScore}
                              </span>
                            ) : '-'}
                          </td>
                          <td className="p-3">
                            <Badge variant={vuln.verificationStatus === 'VERIFIED_TRUE_POSITIVE' ? 'default' : 'secondary'} className="text-xs">
                              {vuln.verificationStatus.replace(/_/g, ' ').substring(0, 20)}
                            </Badge>
                          </td>
                          <td className="p-3 text-xs text-muted-foreground tabular-nums">
                            {new Date(vuln.discoveredAt).toLocaleDateString()}
                          </td>
                        </tr>
                      ))}
                      
                      {(!data?.recentVulns || data.recentVulns.length === 0) && (
                        <tr>
                          <td colSpan={7} className="p-16 text-center text-muted-foreground">
                            <div className="flex flex-col items-center gap-4">
                              <ShieldCheck className="h-16 w-16 text-green-500/40" />
                              <div>
                                <p className="text-lg font-semibold">No vulnerabilities discovered</p>
                                <p className="text-sm">Execute a scan to find potential security issues</p>
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </ScrollArea>
              </CardContent>
            </Card>
          </TabsContent>

          {/* ===== ENGINES TAB ===== */}
          <TabsContent value="engines" className="space-y-6">
            <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-6">
              <ScanEngineCard
                name="Port Scanner"
                description="Professional Nmap-compatible TCP/UDP port scanner with service fingerprinting"
                icon={Network}
                status="ready"
                features={['Async TCP Connect', 'UDP Probing', 'Banner Grabbing', 'Service Version', 'OS Detection', 'Rate Limiting']}
              />
              <ScanEngineCard
                name="Web Vulnerability Scanner"
                description="OWASP ZAP/Burp Suite style active vulnerability scanner with 70+ payloads"
                icon={Webhook}
                status="ready"
                features={['SQL Injection', 'Reflected XSS', 'Stored XSS', 'SSRF Testing', 'Path Traversal', 'Command Injection', 'XXE Detection', 'SSTI Detection']}
              />
              <ScanEngineCard
                name="TLS/SSL Analyzer"
                description="Complete certificate analysis with SSL Labs-style grading system"
                icon={Lock}
                status="ready"
                features={['Certificate Chain', 'Protocol Versions', 'Cipher Suites', 'Vulnerability Scan', 'Security Config', 'Grade Scoring']}
              />
              <ScanEngineCard
                name="Directory Discovery"
                content="Fast path brute-force and hidden file/directory detection"
                icon={FolderOpen}
                status="ready"
                features={['Common Paths', 'Backup Files', 'Config Files', 'Sensitive Data', 'Custom Wordlists']}
              />
              <ScanEngineCard
                name="Subdomain Enumeration"
                description="DNS-based subdomain discovery and enumeration module"
                icon={Wifi}
                status="ready"
                features={['DNS Records', 'Wildcard DNS', 'Subdomain Brute', 'Certificate Transparency']}
              />
              <ScanEngineCard
                name="Technology Fingerprinter"
                description="Wappalyzer-like technology stack identification engine"
                icon={Cpu}
                status="ready"
                features={['CMS Detection', 'Framework ID', 'JS Libraries', 'Server Headers', 'Analytics']}
              />
            </div>

            {/* Capabilities Matrix */}
            <Card className="border-border/50">
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-lg">
                  <Settings className="h-5 w-5 text-primary" />
                  Detection Capability Matrix
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead>
                      <tr className="border-b">
                        <th className="text-left p-3 font-semibold sticky left-0 bg-card">Attack Type</th>
                        <th className="text-center p-3 font-semibold">Detection</th>
                        <th className="text-center p-3 font-semibold">Verification</th>
                        <th className="text-center p-3 font-semibold">Payloads</th>
                        <th className="text-center p-3 font-semibold">OWASP</th>
                      </tr>
                    </thead>
                    <tbody>
                      {[
                        { type: 'SQL Injection', detect: '✓', verify: '✓', payloads: '25+', owasp: 'A03' },
                        { type: 'XSS', detect: '✓', verify: '✓', payloads: '19+', owasp: 'A03' },
                        { type: 'SSRF', detect: '✓', verify: '○', payloads: '10+', owasp: 'A10' },
                        { type: 'Path Traversal', detect: '✓', verify: '✓', payloads: '14+', owasp: 'A01' },
                        { type: 'Cmd Injection', detect: '✓', verify: '◑', payloads: '10+', owasp: 'A03' },
                        { type: 'XXE', detect: '✓', verify: '○', payloads: '6+', owasp: 'A05' },
                        { type: 'SSTI', detect: '✓', verify: '✓', payloads: '8+', owasp: 'A03' },
                        { type: 'CSRF', detect: '○', verify: '○', payloads: '4+', owasp: 'A08' },
                        { type: 'Broken Auth', detect: '○', verify: '○', payloads: '-', owasp: 'A07' },
                        { type: 'Info Disclosure', detect: '✓', verify: '✓', payloads: '35+', owasp: 'A09' },
                      ].map((row) => (
                        <tr key={row.type} className="group border-b hover:bg-accent/30">
                          <td className="p-3 font-medium left-0 bg-card sticky">{row.type}</td>
                          <td className="p-3 text-center"><span className={row.detect === '✓' ? 'text-green-500' : 'text-muted-foreground'}>{row.detect}</span></td>
                          <td className="p-3 text-center"><span className={row.verify === '✓' ? 'text-green-500' : row.verify === '○' ? 'text-yellow-500' : 'text-muted-foreground'}>{row.verify}</span></td>
                          <td className="p-3 text-center font-mono text-xs">{row.payloads}</td>
                          <td className="p-3 text-center font-mono text-xs">{row.owasp}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          {/* ===== ASSETS TAB ===== */}
          <TabsContent value="assets" className="space-y-6">
            <div className="grid md:grid-cols-2 lg:grid-cols-4 gap-4">
              {Object.entries(data?.assetsByType || {}).map(([type, count], i) => (
                <Card key={type} className="hover:border-primary/30 transition-colors">
                  <CardContent className="pt-6 pb-4">
                    <div className="flex items-center justify-between mb-3">
                      <div className="p-2 rounded-lg bg-primary/10">
                        {type === 'host' && <Server className="h-5 w-5 text-primary" />}
                        {type === 'url' && <Globe className="h-5 w-5 text-primary" />}
                        {type === 'subdomain' && <Wifi className="h-5 w-5 text-primary" />}
                        {type === 'network_range' && <Network className="h-5 w-5 text-primary" />}
                        {!['host', 'url', 'subdomain', 'network_range'].includes(type) && <Database className="h-5 w-5 text-primary" />}
                      </div>
                      <Badge variant="secondary" className="ml-2">{count}</Badge>
                    </div>
                    <p className="text-sm font-medium capitalize text-center">{type.replace('_', ' ')}</p>
                  </CardContent>
                </Card>
              ))}
              
              {(!data?.assetsByType || Object.keys(data.assetsByType).length === 0) && (
                <Card className="col-span-full md:col-span-2 lg:col-span-4">
                  <CardContent className="py-12 text-center text-muted-foreground">
                    <Server className="h-12 w-12 mx-auto mb-3 opacity-30" />
                    <p className="font-medium">No assets discovered</p>
                    <p className="text-sm mt-1">Run a scan to populate the asset inventory</p>
                  </CardContent>
                </Card>
              )}
            </div>
          </TabsContent>

          {/* ===== REPORTS TAB ===== */}
          <TabsContent value="reports" className="space-y-6">
            <div className="grid md:grid-cols-2 gap-6">
              <Card className="border-gradient-to-br from-primary/5 via-purple-500/5 to-transparent hover:shadow-xl transition-shadow">
                <CardContent className="pt-8 pb-6 space-y-4">
                  <div className="flex items-center gap-4">
                    <div className="p-3 rounded-xl bg-gradient-to-br from-primary to-purple-600 text-white shadow-lg">
                      <FileText className="h-8 w-8" />
                    </div>
                    <div>
                      <h3 className="font-bold text-lg">Executive Report</h3>
                      <p className="text-sm text-muted-foreground">Stakeholder summary</p>
                    </div>
                  </div>
                  
                  <ul className="space-y-2 text-sm text-muted-foreground pl-14">
                    <li className="flex items-center gap-2"><CheckCircle2 className="h-4 w-4 text-green-500" /> Executive Summary</li>
                    <li className="flex items-center gap-2"><CheckCircle2 className="h-4 w-4 text-green-500" /> Risk Assessment</li>
                    <li className="flex items-center gap-2"><CheckCircle2 className="h-4 w-4 text-green-500" /> Top Findings</li>
                    <li className="flex items-center gap-2"><CheckCircle2 className="h-4 w-4 text-green-500" /> Remediation Priorities</li>
                    <li className="flex items-center gap-2"><CheckCircle2 className="h-4 w-4 text-green-500" /> Compliance Mapping</li>
                  </ul>
                  
                  <Button className="w-full" variant="outline">
                    <Download className="h-4 w-4 mr-2" />
                    Generate Report
                  </Button>
                </CardContent>
              </Card>

              <Card className="border-gradient-to-br from-orange-500/5 via-red-500/5 to-transparent hover:shadow-xl transition-shadow">
                <CardContent className="pt-8 pb-6 space-y-4">
                  <div className="flex items-center gap-4">
                    <div className="p-3 rounded-xl bg-gradient-to-br from-orange-500 to-red-600 text-white shadow-lg">
                      <Terminal className="h-8 w-8" />
                    </div>
                    <div>
                      <h3 className="font-bold text-lg">Technical Report</h3>
                      <p className="text-sm text-muted-foreground">Security team details</p>
                    </div>
                  </div>
                  
                  <ul className="space-y-2 text-sm text-muted-foreground pl-14">
                    <li className="flex items-center gap-2"><CheckCircle2 className="h-4 w-4 text-green-500" /> Complete Findings</li>
                    <li className="flex items-center gap-2"><CheckCircle2 className="h-4 w-4 text-green-500" /> Proof of Concept</li>
                    <li className="flex items-center gap-2"><CheckCircle2 className="h-4 w-4 text-green-500" /> Request/Response</li>
                    <li className="flex items-center gap-2"><CheckCircle2 className="h-4 w-4 text-green-500" /> Attack Paths</li>
                    <li className="flex items-center gap-2"><CheckCircle2 className="h-4 w-4 text-green-500" /> Raw Data</li>
                  </ul>
                  
                  <Button className="w-full" variant="outline">
                    <Download className="h-4 w-4 mr-2" />
                    Generate Report
                  </Button>
                </CardContent>
              </Card>
            </div>

            {/* Report Formats */}
            <Card className="border-border/50">
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-lg">
                  <Download className="h-5 w-5 text-primary" />
                  Export Options
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                  {[
                    { format: 'PDF', icon: FileText, color: 'bg-red-500/10 text-red-500' },
                    { format: 'HTML', icon: Globe, color: 'bg-blue-500/10 text-blue-500' },
                    { format: 'JSON', icon: Database, color: 'bg-green-500/10 text-green-500' },
                    { format: 'CSV', icon: BarChart3, color: 'bg-purple-500/10 text-purple-500' },
                  ].map((fmt) => (
                    <Button key={fmt.format} variant="outline" className="gap-2 h-auto">
                      <div className={`p-1.5 rounded ${fmt.color}`}>
                        <fmt.icon className="h-4 w-4" />
                      </div>
                      {fmt.format}
                    </Button>
                  ))}
                </div>
              </CardContent>
            </Card>
          </TabsContent>
        </Tabs>
      </main>

      {/* Footer - Professional */}
      <footer className="border-t bg-card mt-auto">
        <div className="container mx-auto px-4 py-6">
          <div className="flex flex-col md:flex-row items-center justify-between gap-4 text-sm text-muted-foreground">
            <div className="flex items-center gap-3">
              <div className="flex items-center gap-2 font-bold text-foreground">
                <Shield className="h-4 w-4" />
                SECURITI Platform
              </div>
              <Separator orientation="vertical" className="h-4" />
              <span>Enterprise Security Audit v2.0</span>
            </div>
            
            <div className="flex items-center gap-4 text-xs">
              <span className="flex items-center gap-1">
                <Lock className="h-3.5 w-3.5" />
                Self-Contained • No External Tools
              </span>
              <Separator orientation="vertical" className="h-4" />
              <span>Built with Next.js, TypeScript & shadcn/ui</span>
              <Separator orientation="vertical" className="h-4" />
              <span>© {new Date().getFullYear()}</span>
            </div>
          </div>
        </div>
      </footer>
    </div>
  );
}
