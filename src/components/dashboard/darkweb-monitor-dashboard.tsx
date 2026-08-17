'use client';

import React, { useState, useEffect, useCallback } from 'react';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { Badge } from '@/components/ui/badge';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Input } from '@/components/ui/input';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from '@/components/ui/dialog';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Progress } from '@/components/ui/progress';
import { Separator } from '@/components/ui/separator';
import { Switch } from '@/components/ui/switch';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Eye,
  AlertTriangle,
  Shield,
  Search,
  Globe,
  Lock,
  Unlock,
  Bell,
  Clock,
  BarChart3,
  Database,
  FileWarning,
  CheckCircle,
  XCircle,
  RefreshCw,
  Settings,
  Download,
  TrendingUp,
  TrendingDown,
  Plus,
  Trash2,
  ExternalLink,
  Activity,
  Key,
  UserCheck,
  Zap,
  Radio,
  Server,
  FileText,
  Target,
  ShieldAlert,
  ShieldCheck,
  Info,
  AlertOctagon,
  ChevronRight,
  Loader2,
} from 'lucide-react';

// Types
interface Monitor {
  id: string;
  type: 'email' | 'domain' | 'keyword';
  value: string;
  status: 'active' | 'paused' | 'error';
  createdAt: string;
  lastChecked: string;
  alertCount: number;
}

interface AlertItem {
  id: string;
  monitorId: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  title: string;
  description: string;
  source: string;
  isRead: boolean;
  createdAt: string;
  data?: Record<string, unknown>;
}

interface CredentialLeak {
  id: string;
  email: string;
  username?: string;
  passwordHash: string;
  hashType: string;
  breachId: string;
  breachName: string;
  exposedData: string[];
  discoveredAt: string;
  verified: boolean;
  riskScore: number;
}

interface DataBreach {
  id: string;
  name: string;
  description: string;
  date: string;
  recordsCount: number;
  dataTypes: string[];
  severity: 'critical' | 'high' | 'medium';
  status: 'verified' | 'unverified' | 'ongoing';
  source: string;
  affectedDomains: string[];
}

interface PasteFinding {
  id: string;
  title: string;
  content: string;
  source: string;
  url: string;
  foundAt: string;
  keywords: string[];
  emails: string[];
  riskLevel: 'critical' | 'high' | 'medium' | 'low';
}

interface DarkWebListing {
  id: string;
  marketplace: string;
  category: string;
  title: string;
  description: string;
  price: string;
  currency: string;
  seller: string;
  rating: number;
  listedAt: string;
  dataTypes: string[];
  sampleData?: string;
}

interface RiskScore {
  score: number;
  maxScore: number;
  riskLevel: string;
  recommendedAction: string;
  breakdown: {
    factors: {
      leakExposure: number;
      alertSeverity: number;
      darkWebThreat: number;
      coverageGap: number;
    };
    weights: Record<string, string>;
  };
  comparison: {
    industryAverage: number;
    yourPercentile: string;
    trend: string;
  };
}

interface TrendData {
  month: string;
  year: number;
  period: string;
  breaches: number;
  recordsExposed: number;
  alerts: number;
  leaksFound: number;
  pasteFindings: number;
  darkWebListings: number;
}

const API_BASE = '/api?XTransformPort=3183';

export default function DarkWebMonitorDashboard() {
  // State
  const [monitors, setMonitors] = useState<Monitor[]>([]);
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [leaks, setLeaks] = useState<CredentialLeak[]>([]);
  const [breaches, setBreaches] = useState<DataBreach[]>([]);
  const [pasteFindings, setPasteFindings] = useState<PasteFinding[]>([]);
  const [darkWebListings, setDarkWebListings] = useState<DarkWebListing[]>([]);
  const [riskScore, setRiskScore] = useState<RiskScore | null>(null);
  const [trends, setTrends] = useState<TrendData[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedLeak, setSelectedLeak] = useState<CredentialLeak | null>(null);
  const [selectedBreach, setSelectedBreach] = useState<DataBreach | null>(null);
  
  // Form states
  const [newEmail, setNewEmail] = useState('');
  const [newDomain, setNewDomain] = useState('');
  const [newKeywords, setNewKeywords] = useState('');
  const [checkEmail, setCheckEmail] = useState('');
  const [checkPassword, setCheckPassword] = useState('');
  const [verifyResult, setVerifyResult] = useState<any>(null);
  const [verifying, setVerifying] = useState(false);
  
  // UI states
  const [activeTab, setActiveTab] = useState('overview');
  const [searchQuery, setSearchQuery] = useState('');

  // Fetch functions
  const fetchMonitors = useCallback(async () => {
    try {
      const res = await fetch(`${API_BASE}/api/monitors`);
      if (res.ok) {
        const data = await res.json();
        setMonitors(data.monitors || []);
      }
    } catch (error) {
      console.error('Failed to fetch monitors:', error);
    }
  }, []);

  const fetchAlerts = useCallback(async () => {
    try {
      const res = await fetch(`${API_BASE}/api/alerts`);
      if (res.ok) {
        const data = await res.json();
        setAlerts(data.alerts || []);
      }
    } catch (error) {
      console.error('Failed to fetch alerts:', error);
    }
  }, []);

  const fetchLeaks = useCallback(async () => {
    try {
      const res = await fetch(`${API_BASE}/api/leaks`);
      if (res.ok) {
        const data = await res.json();
        setLeaks(data.leaks || []);
      }
    } catch (error) {
      console.error('Failed to fetch leaks:', error);
    }
  }, []);

  const fetchBreaches = useCallback(async () => {
    try {
      const res = await fetch(`${API_BASE}/api/breaches`);
      if (res.ok) {
        const data = await res.json();
        setBreaches(data.breaches || []);
      }
    } catch (error) {
      console.error('Failed to fetch breaches:', error);
    }
  }, []);

  const fetchPasteFindings = useCallback(async () => {
    try {
      const res = await fetch(`${API_BASE}/api/scan/paste`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ deepScan: false })
      });
      if (res.ok) {
        const data = await res.json();
        setPasteFindings(data.results || []);
      }
    } catch (error) {
      console.error('Failed to fetch paste findings:', error);
    }
  }, []);

  const fetchDarkWebListings = useCallback(async () => {
    try {
      const res = await fetch(`${API_BASE}/api/scan/darkweb`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ depth: 'standard' })
      });
      if (res.ok) {
        const data = await res.json();
        setDarkWebListings(data.listings || []);
      }
    } catch (error) {
      console.error('Failed to fetch dark web listings:', error);
    }
  }, []);

  const fetchRiskScore = useCallback(async () => {
    try {
      const res = await fetch(`${API_BASE}/api/risk/score`);
      if (res.ok) {
        const data = await res.json();
        setRiskScore(data);
      }
    } catch (error) {
      console.error('Failed to fetch risk score:', error);
    }
  }, []);

  const fetchTrends = useCallback(async () => {
    try {
      const res = await fetch(`${API_BASE}/api/trends`);
      if (res.ok) {
        const data = await res.json();
        setTrends(data.monthlyData || []);
      }
    } catch (error) {
      console.error('Failed to fetch trends:', error);
    }
  }, []);

  // Load all data
  const loadAllData = useCallback(() => {
    setLoading(true);
    Promise.all([
      fetchMonitors(),
      fetchAlerts(),
      fetchLeaks(),
      fetchBreaches(),
      fetchPasteFindings(),
      fetchDarkWebListings(),
      fetchRiskScore(),
      fetchTrends()
    ]).finally(() => setLoading(false));
  }, [fetchMonitors, fetchAlerts, fetchLeaks, fetchBreaches, fetchPasteFindings, fetchDarkWebListings, fetchRiskScore, fetchTrends]);

  useEffect(() => {
    loadAllData();
  }, [loadAllData]);

  // Action handlers
  const handleAddEmail = async () => {
    if (!newEmail.includes('@')) return;
    try {
      const res = await fetch(`${API_BASE}/api/monitor/email`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: newEmail })
      });
      if (res.ok) {
        setNewEmail('');
        fetchMonitors();
      }
    } catch (error) {
      console.error('Failed to add email monitor:', error);
    }
  };

  const handleAddDomain = async () => {
    if (!newDomain.includes('.')) return;
    try {
      const res = await fetch(`${API_BASE}/api/monitor/domain`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ domain: newDomain })
      });
      if (res.ok) {
        setNewDomain('');
        fetchMonitors();
      }
    } catch (error) {
      console.error('Failed to add domain monitor:', error);
    }
  };

  const handleAddKeywords = async () => {
    const keywords = newKeywords.split(',').map(k => k.trim()).filter(k => k);
    if (keywords.length === 0) return;
    try {
      const res = await fetch(`${API_BASE}/api/monitor/keywords`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ keywords })
      });
      if (res.ok) {
        setNewKeywords('');
        fetchMonitors();
      }
    } catch (error) {
      console.error('Failed to add keyword monitors:', error);
    }
  };

  const handleDeleteMonitor = async (id: string) => {
    try {
      const res = await fetch(`${API_BASE}/api/monitors/${id}`, { method: 'DELETE' });
      if (res.ok) {
        fetchMonitors();
      }
    } catch (error) {
      console.error('Failed to delete monitor:', error);
    }
  };

  const handleMarkAlertRead = async (id: string) => {
    try {
      const res = await fetch(`${API_BASE}/api/alerts/${id}/read`, { method: 'PUT' });
      if (res.ok) {
        fetchAlerts();
      }
    } catch (error) {
      console.error('Failed to mark alert as read:', error);
    }
  };

  const handleVerifyCredentials = async () => {
    if (!checkEmail || !checkPassword) return;
    setVerifying(true);
    setVerifyResult(null);
    try {
      const res = await fetch(`${API_BASE}/api/leaks/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: checkEmail, password: checkPassword })
      });
      if (res.ok) {
        const data = await res.json();
        setVerifyResult(data);
      }
    } catch (error) {
      console.error('Verification failed:', error);
    } finally {
      setVerifying(false);
    }
  };

  // Helper functions
  const getSeverityColor = (severity: string) => {
    switch (severity) {
      case 'critical': return 'bg-red-500 text-white';
      case 'high': return 'bg-orange-500 text-white';
      case 'medium': return 'bg-yellow-500 text-black';
      case 'low': return 'bg-blue-500 text-white';
      case 'info': return 'bg-gray-500 text-white';
      default: return 'bg-gray-400 text-white';
    }
  };

  const getRiskLevelColor = (level: string) => {
    switch (level?.toUpperCase()) {
      case 'CRITICAL': return 'text-red-600 bg-red-50 border-red-200';
      case 'HIGH': return 'text-orange-600 bg-orange-50 border-orange-200';
      case 'MEDIUM': return 'text-yellow-600 bg-yellow-50 border-yellow-200';
      case 'LOW': return 'text-green-600 bg-green-50 border-green-200';
      default: return 'text-blue-600 bg-blue-50 border-blue-200';
    }
  };

  const formatNumber = (num: number) => {
    if (num >= 1000000000) return `${(num / 1000000000).toFixed(1)}B`;
    if (num >= 1000000) return `${(num / 1000000).toFixed(1)}M`;
    if (num >= 1000) return `${(num / 1000).toFixed(1)}K`;
    return num.toString();
  };

  const formatDate = (dateStr: string) => {
    return new Date(dateStr).toLocaleString();
  };

  const unreadAlerts = alerts.filter(a => !a.isRead).length;
  const criticalAlerts = alerts.filter(a => !a.isRead && a.severity === 'critical').length;

  if (loading && monitors.length === 0) {
    return (
      <div className="flex items-center justify-center min-h-[400px]">
        <Loader2 className="h-8 w-8 animate-spin text-primary" />
        <span className="ml-2">Loading Dark Web Monitor...</span>
      </div>
    );
  }

  return (
    <div className="space-y-6 p-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        <div>
          <h1 className="text-3xl font-bold flex items-center gap-2">
            <Shield className="h-8 w-8 text-primary" />
            Dark Web Monitor
          </h1>
          <p className="text-muted-foreground mt-1">
            Credential leak detection and threat intelligence platform
          </p>
        </div>
        <div className="flex items-center gap-3">
          <Button variant="outline" onClick={loadAllData}>
            <RefreshCw className={`h-4 w-4 mr-2 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </Button>
          <Button variant="outline">
            <Download className="h-4 w-4 mr-2" />
            Export Report
          </Button>
        </div>
      </div>

      {/* Critical Alerts Banner */}
      {(criticalAlerts > 0) && (
        <Alert variant="destructive">
          <AlertOctagon className="h-4 w-4" />
          <AlertTitle>Critical Security Alert{criticalAlerts > 1 ? 's' : ''}</AlertTitle>
          <AlertDescription>
            You have {criticalAlerts} critical alert{criticalAlerts > 1 ? 's' : ''} requiring immediate attention.
            {unreadAlerts > criticalAlerts && ` ${unreadAlerts - criticalAlerts} additional unread alert${unreadAlerts - criticalAlerts > 1 ? 's' : ''}.`}
          </AlertDescription>
        </Alert>
      )}

      {/* Overview Stats Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Active Monitors</CardTitle>
            <Eye className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{monitors.filter(m => m.status === 'active').length}</div>
            <p className="text-xs text-muted-foreground">
              {monitors.length} total configured
            </p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Unread Alerts</CardTitle>
            <Bell className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold text-orange-600">{unreadAlerts}</div>
            <p className="text-xs text-muted-foreground">
              {alerts.length} total alerts
            </p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Credential Leaks</CardTitle>
            <Unlock className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold text-red-600">{leaks.length}</div>
            <p className="text-xs text-muted-foreground">
              {leaks.filter(l => l.verified).length} verified
            </p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Risk Score</CardTitle>
            <AlertTriangle className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className={`text-2xl font-bold ${
              riskScore?.score >= 80 ? 'text-red-600' :
              riskScore?.score >= 60 ? 'text-orange-600' :
              riskScore?.score >= 40 ? 'text-yellow-600' : 'text-green-600'
            }`}>
              {riskScore?.score || '--'}
            </div>
            <p className="text-xs text-muted-foreground">
              {riskScore?.riskLevel || 'Calculating...'}
            </p>
          </CardContent>
        </Card>
      </div>

      {/* Main Tabs */}
      <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-4">
        <TabsList className="grid grid-cols-5 lg:grid-cols-10 auto-cols-fr">
          <TabsTrigger value="overview">Overview</TabsTrigger>
          <TabsTrigger value="monitors">Monitors</TabsTrigger>
          <TabsTrigger value="alerts">Alerts</TabsTrigger>
          <TabsTrigger value="leaks">Leaks</TabsTrigger>
          <TabsTrigger value="breaches">Breaches</TabsTrigger>
          <TabsTrigger value="scanner">Scanner</TabsTrigger>
          <TabsTrigger value="darkweb">Dark Web</TabsTrigger>
          <TabsTrigger value="checker">Checker</TabsTrigger>
          <TabsTrigger value="trends">Trends</TabsTrigger>
          <TabsTrigger value="report">Report</TabsTrigger>
        </TabsList>

        {/* Overview Tab */}
        <TabsContent value="overview" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Risk Score Card */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <ShieldAlert className="h-5 w-5" />
                  Exposure Risk Assessment
                </CardTitle>
                <CardDescription>Overall risk based on current threat landscape</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                {riskScore && (
                  <>
                    <div className="flex items-center gap-4">
                      <div className="relative h-24 w-24">
                        <svg className="h-24 w-24 transform -rotate-90">
                          <circle
                            cx="48"
                            cy="48"
                            r="40"
                            stroke="currentColor"
                            strokeWidth="8"
                            fill="none"
                            className="text-muted"
                          />
                          <circle
                            cx="48"
                            cy="48"
                            r="40"
                            stroke="currentColor"
                            strokeWidth="8"
                            fill="none"
                            strokeDasharray={`${(riskScore.score / 100) * 251.2} 251.2`}
                            className={
                              riskScore.score >= 80 ? 'text-red-500' :
                              riskScore.score >= 60 ? 'text-orange-500' :
                              riskScore.score >= 40 ? 'text-yellow-500' : 'text-green-500'
                            }
                          />
                        </svg>
                        <div className="absolute inset-0 flex items-center justify-center">
                          <span className="text-xl font-bold">{riskScore.score}</span>
                        </div>
                      </div>
                      <div className="flex-1">
                        <Badge 
                          variant="outline" 
                          className={`${getRiskLevelColor(riskScore.riskLevel)} text-sm px-3 py-1`}
                        >
                          {riskScore.riskLevel}
                        </Badge>
                        <p className="text-sm text-muted-foreground mt-2">
                          {riskScore.recommendedAction}
                        </p>
                      </div>
                    </div>

                    <Separator />

                    <div className="space-y-2">
                      <h4 className="text-sm font-medium">Risk Factors</h4>
                      <div className="space-y-2">
                        <div className="flex items-center justify-between text-sm">
                          <span>Credential Exposure</span>
                          <span>{riskScore.breakdown.factors.leakExposure}/40</span>
                        </div>
                        <Progress value={(riskScore.breakdown.factors.leakExposure / 40) * 100} />
                        
                        <div className="flex items-center justify-between text-sm">
                          <span>Alert Severity</span>
                          <span>{riskScore.breakdown.factors.alertSeverity}/25</span>
                        </div>
                        <Progress value={(riskScore.breakdown.factors.alertSeverity / 25) * 100} />
                        
                        <div className="flex items-center justify-between text-sm">
                          <span>Dark Web Threats</span>
                          <span>{riskScore.breakdown.factors.darkWebThreat}/20</span>
                        </div>
                        <Progress value={(riskScore.breakdown.factors.darkWebThreat / 20) * 100} />
                        
                        <div className="flex items-center justify-between text-sm">
                          <span>Coverage Gap</span>
                          <span>{riskScore.breakdown.factors.coverageGap}/15</span>
                        </div>
                        <Progress value={(riskScore.breakdown.factors.coverageGap / 15) * 100} />
                      </div>
                    </div>

                    <Separator />

                    <div className="flex items-center justify-between text-sm">
                      <span className="text-muted-foreground">Industry Average</span>
                      <span className="font-medium">{riskScore.comparison.industryAverage}</span>
                    </div>
                    <div className="flex items-center justify-between text-sm">
                      <span className="text-muted-foreground">Your Percentile</span>
                      <span className={`font-medium flex items-center gap-1`}>
                        {riskScore.comparison.trend.includes('↑') ? (
                          <TrendingUp className="h-4 w-4 text-red-500" />
                        ) : (
                          <TrendingDown className="h-4 w-4 text-green-500" />
                        )}
                        {riskScore.comparison.yourPercentile}
                      </span>
                    </div>
                  </>
                )}
              </CardContent>
            </Card>

            {/* Recent Alerts Feed */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Bell className="h-5 w-5" />
                  Recent Alerts
                </CardTitle>
                <CardDescription>Latest security notifications</CardDescription>
              </CardHeader>
              <CardContent>
                <ScrollArea className="h-[350px] pr-4">
                  <div className="space-y-3">
                    {alerts.slice(0, 10).map((alert) => (
                      <div
                        key={alert.id}
                        className={`p-3 rounded-lg border cursor-pointer transition-colors hover:bg-muted/50 ${
                          alert.isRead ? 'opacity-70' : ''
                        }`}
                        onClick={() => handleMarkAlertRead(alert.id)}
                      >
                        <div className="flex items-start justify-between gap-2">
                          <div className="flex items-start gap-2">
                            <Badge className={getSeverityColor(alert.severity)}>
                              {alert.severity.toUpperCase()}
                            </Badge>
                            <div>
                              <p className="font-medium text-sm">{alert.title}</p>
                              <p className="text-xs text-muted-foreground mt-1 line-clamp-2">
                                {alert.description}
                              </p>
                            </div>
                          </div>
                          {!alert.isRead && (
                            <div className="h-2 w-2 rounded-full bg-blue-500 mt-2 shrink-0" />
                          )}
                        </div>
                        <div className="flex items-center gap-2 mt-2 text-xs text-muted-foreground">
                          <Clock className="h-3 w-3" />
                          {formatDate(alert.createdAt)}
                          <span>•</span>
                          <span>{alert.source}</span>
                        </div>
                      </div>
                    ))}
                    {alerts.length === 0 && (
                      <p className="text-center text-muted-foreground py-8">
                        No alerts at this time
                      </p>
                    )}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>
          </div>

          {/* Quick Stats Row */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-medium flex items-center gap-2">
                  <Database className="h-4 w-4" />
                  Breach Database
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="text-lg font-bold">{breaches.length}</div>
                <p className="text-xs text-muted-foreground">
                  {formatNumber(breaches.reduce((sum, b) => sum + b.recordsCount, 0))} total records
                </p>
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-medium flex items-center gap-2">
                  <FileWarning className="h-4 w-4" />
                  Paste Findings
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="text-lg font-bold">{pasteFindings.length}</div>
                <p className="text-xs text-muted-foreground">
                  {pasteFindings.filter(p => p.riskLevel === 'critical').length} critical findings
                </p>
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-medium flex items-center gap-2">
                  <Globe className="h-4 w-4" />
                  Dark Web Listings
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="text-lg font-bold">{darkWebListings.length}</div>
                <p className="text-xs text-muted-foreground">
                  Across monitored marketplaces
                </p>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* Monitors Tab */}
        <TabsContent value="monitors" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {/* Add Monitor Forms */}
            <Card>
              <CardHeader>
                <CardTitle>Add New Monitor</CardTitle>
                <CardDescription>Configure new monitoring targets</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2">
                  <label className="text-sm font-medium">Email Monitor</label>
                  <div className="flex gap-2">
                    <Input
                      placeholder="email@domain.com"
                      value={newEmail}
                      onChange={(e) => setNewEmail(e.target.value)}
                      onKeyDown={(e) => e.key === 'Enter' && handleAddEmail()}
                    />
                    <Button size="sm" onClick={handleAddEmail}>
                      <Plus className="h-4 w-4" />
                    </Button>
                  </div>
                </div>

                <Separator />

                <div className="space-y-2">
                  <label className="text-sm font-medium">Domain Monitor</label>
                  <div className="flex gap-2">
                    <Input
                      placeholder="example.com"
                      value={newDomain}
                      onChange={(e) => setNewDomain(e.target.value)}
                      onKeyDown={(e) => e.key === 'Enter' && handleAddDomain()}
                    />
                    <Button size="sm" onClick={handleAddDomain}>
                      <Plus className="h-4 w-4" />
                    </Button>
                  </div>
                </div>

                <Separator />

                <div className="space-y-2">
                  <label className="text-sm font-medium">Keyword Monitors</label>
                  <Input
                    placeholder="keyword1, keyword2, keyword3"
                    value={newKeywords}
                    onChange={(e) => setNewKeywords(e.target.value)}
                    onKeyDown={(e) => e.key === 'Enter' && handleAddKeywords()}
                  />
                  <Button size="sm" className="w-full" onClick={handleAddKeywords}>
                    Add Keywords
                  </Button>
                </div>
              </CardContent>
            </Card>

            {/* Active Monitors List */}
            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle>Active Monitors ({monitors.length})</CardTitle>
                <CardDescription>All configured monitoring targets</CardDescription>
              </CardHeader>
              <CardContent>
                <ScrollArea className="h-[400px]">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Type</TableHead>
                        <TableHead>Value</TableHead>
                        <TableHead>Status</TableHead>
                        <TableHead>Alerts</TableHead>
                        <TableHead>Last Check</TableHead>
                        <TableHead></TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {monitors.map((monitor) => (
                        <TableRow key={monitor.id}>
                          <TableCell>
                            <Badge variant="outline">
                              {monitor.type === 'email' ? (
                                <><UserCheck className="h-3 w-3 mr-1" /> Email</>
                              ) : monitor.type === 'domain' ? (
                                <><Globe className="h-3 w-3 mr-1" /> Domain</>
                              ) : (
                                <><Search className="h-3 w-3 mr-1" /> Keyword</>
                              )}
                            </Badge>
                          </TableCell>
                          <TableCell className="font-mono text-sm">{monitor.value}</TableCell>
                          <TableCell>
                            <Badge
                              variant={
                                monitor.status === 'active' ? 'default' :
                                monitor.status === 'paused' ? 'secondary' : 'destructive'
                              }
                            >
                              {monitor.status}
                            </Badge>
                          </TableCell>
                          <TableCell>
                            {monitor.alertCount > 0 ? (
                              <Badge variant="destructive">{monitor.alertCount}</Badge>
                            ) : (
                              <span className="text-muted-foreground">0</span>
                            )}
                          </TableCell>
                          <TableCell className="text-xs text-muted-foreground">
                            {formatDate(monitor.lastChecked)}
                          </TableCell>
                          <TableCell>
                            <Button
                              variant="ghost"
                              size="icon"
                              onClick={() => handleDeleteMonitor(monitor.id)}
                            >
                              <Trash2 className="h-4 w-4 text-destructive" />
                            </Button>
                          </TableCell>
                        </TableRow>
                      ))}
                      {monitors.length === 0 && (
                        <TableRow>
                          <TableCell colSpan={6} className="text-center text-muted-foreground py-8">
                            No monitors configured yet
                          </TableCell>
                        </TableRow>
                      )}
                    </TableBody>
                  </Table>
                </ScrollArea>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* Alerts Tab */}
        <TabsContent value="alerts" className="space-y-4">
          <Card>
            <CardHeader>
              <div className="flex items-center justify-between">
                <div>
                  <CardTitle>Alert Feed</CardTitle>
                  <CardDescription>
                    {unreadAlerts} unread of {alerts.length} total alerts
                  </CardDescription>
                </div>
                <div className="flex items-center gap-2">
                  <Input
                    placeholder="Search alerts..."
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    className="w-[250px]"
                  />
                  <Select defaultValue="all">
                    <SelectTrigger className="w-[130px]">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All Severity</SelectItem>
                      <SelectItem value="critical">Critical</SelectItem>
                      <SelectItem value="high">High</SelectItem>
                      <SelectItem value="medium">Medium</SelectItem>
                      <SelectItem value="low">Low</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>
            </CardHeader>
            <CardContent>
              <ScrollArea className="h-[500px]">
                <div className="space-y-3">
                  {alerts
                    .filter(a =>
                      !searchQuery ||
                      a.title.toLowerCase().includes(searchQuery.toLowerCase()) ||
                      a.description.toLowerCase().includes(searchQuery.toLowerCase())
                    )
                    .map((alert) => (
                      <div
                        key={alert.id}
                        className={`p-4 rounded-lg border transition-all ${
                          alert.isRead ? 'bg-muted/30' : 'bg-background shadow-sm'
                        }`}
                      >
                        <div className="flex items-start justify-between">
                          <div className="flex items-start gap-3">
                            <div className={`mt-1 p-2 rounded-full ${
                              alert.severity === 'critical' ? 'bg-red-100' :
                              alert.severity === 'high' ? 'bg-orange-100' :
                              alert.severity === 'medium' ? 'bg-yellow-100' : 'bg-blue-100'
                            }`}>
                              {alert.severity === 'critical' || alert.severity === 'high' ? (
                                <AlertTriangle className={`h-4 w-4 ${
                                  alert.severity === 'critical' ? 'text-red-600' : 'text-orange-600'
                                }`} />
                              ) : (
                                <Info className="h-4 w-4 text-blue-600" />
                              )}
                            </div>
                            <div className="flex-1">
                              <div className="flex items-center gap-2">
                                <Badge className={getSeverityColor(alert.severity)}>
                                  {alert.severity.toUpperCase()}
                                </Badge>
                                {!alert.isRead && (
                                  <Badge variant="outline" className="text-blue-600 border-blue-300">
                                    NEW
                                  </Badge>
                                )}
                              </div>
                              <h4 className="font-semibold mt-2">{alert.title}</h4>
                              <p className="text-sm text-muted-foreground mt-1">
                                {alert.description}
                              </p>
                              <div className="flex items-center gap-4 mt-3 text-xs text-muted-foreground">
                                <span className="flex items-center gap-1">
                                  <Clock className="h-3 w-3" />
                                  {formatDate(alert.createdAt)}
                                </span>
                                <span className="flex items-center gap-1">
                                  <Radio className="h-3 w-3" />
                                  {alert.source}
                                </span>
                              </div>
                            </div>
                          </div>
                          {!alert.isRead && (
                            <Button
                              variant="ghost"
                              size="sm"
                              onClick={() => handleMarkAlertRead(alert.id)}
                            >
                              Mark Read
                            </Button>
                          )}
                        </div>
                      </div>
                  ))}
                  {alerts.length === 0 && (
                    <div className="text-center py-12 text-muted-foreground">
                      <Bell className="h-12 w-12 mx-auto mb-4 opacity-50" />
                      <p>No alerts to display</p>
                    </div>
                  )}
                </div>
              </ScrollArea>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Leaks Tab */}
        <TabsContent value="leaks" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Unlock className="h-5 w-5" />
                Discovered Credential Leaks
              </CardTitle>
              <CardDescription>Email addresses found in known data breaches</CardDescription>
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Email</TableHead>
                    <TableHead>Breach Source</TableHead>
                    <TableHead>Risk Score</TableHead>
                    <TableHead>Verified</TableHead>
                    <TableHead>Discovered</TableHead>
                    <TableHead></TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {leaks.map((leak) => (
                    <TableRow key={leak.id}>
                      <TableCell className="font-mono text-sm">{leak.email}</TableCell>
                      <TableCell>{leak.breachName}</TableCell>
                      <TableCell>
                        <div className="flex items-center gap-2">
                          <Progress value={leak.riskScore} className="w-16 h-2" />
                          <span className={`text-sm font-medium ${
                            leak.riskScore >= 80 ? 'text-red-600' :
                            leak.riskScore >= 60 ? 'text-orange-600' :
                            leak.riskScore >= 40 ? 'text-yellow-600' : 'text-green-600'
                          }`}>
                            {leak.riskScore}
                          </span>
                        </div>
                      </TableCell>
                      <TableCell>
                        {leak.verified ? (
                          <CheckCircle className="h-5 w-5 text-green-500" />
                        ) : (
                          <XCircle className="h-5 w-5 text-yellow-500" />
                        )}
                      </TableCell>
                      <TableCell className="text-sm text-muted-foreground">
                        {formatDate(leak.discoveredAt)}
                      </TableCell>
                      <TableCell>
                        <Dialog>
                          <DialogTrigger asChild>
                            <Button
                              variant="ghost"
                              size="sm"
                              onClick={() => setSelectedLeak(leak)}
                            >
                              Details <ChevronRight className="h-4 w-4 ml-1" />
                            </Button>
                          </DialogTrigger>
                          <DialogContent className="max-w-2xl">
                            <DialogHeader>
                              <DialogTitle>Leak Details</DialogTitle>
                              <DialogDescription>
                                Full information about credential exposure
                              </DialogDescription>
                            </DialogHeader>
                            {selectedLeak && selectedLeak.id === leak.id && (
                              <div className="space-y-4">
                                <div className="grid grid-cols-2 gap-4">
                                  <div>
                                    <label className="text-sm font-medium text-muted-foreground">Email</label>
                                    <p className="font-mono">{selectedLeak.email}</p>
                                  </div>
                                  <div>
                                    <label className="text-sm font-medium text-muted-foreground">Username</label>
                                    <p>{selectedLeak.username || 'N/A'}</p>
                                  </div>
                                  <div>
                                    <label className="text-sm font-medium text-muted-foreground">Breach</label>
                                    <p>{selectedLeak.breachName}</p>
                                  </div>
                                  <div>
                                    <label className="text-sm font-medium text-muted-foreground">Hash Type</label>
                                    <p>{selectedLeak.hashType}</p>
                                  </div>
                                </div>
                                
                                <Separator />
                                
                                <div>
                                  <label className="text-sm font-medium text-muted-foreground">Exposed Data Types</label>
                                  <div className="flex flex-wrap gap-2 mt-2">
                                    {selectedLeak.exposedData.map((data) => (
                                      <Badge key={data} variant="outline">{data}</Badge>
                                    ))}
                                  </div>
                                </div>

                                <div>
                                  <label className="text-sm font-medium text-muted-foreground">Password Hash</label>
                                  <div className="bg-muted p-3 rounded mt-1 font-mono text-xs break-all">
                                    {selectedLeak.passwordHash}
                                  </div>
                                </div>

                                <Alert>
                                  <ShieldAlert className="h-4 w-4" />
                                  <AlertTitle>Recommended Actions</AlertTitle>
                                  <AlertDescription>
                                    <ul className="list-disc list-inside mt-2 space-y-1">
                                      <li>Force password reset for this account immediately</li>
                                      <li>Enable multi-factor authentication</li>
                                      <li>Review account activity logs</li>
                                      <li>Check for password reuse across services</li>
                                    </ul>
                                  </AlertDescription>
                                </Alert>
                              </div>
                            )}
                          </DialogContent>
                        </Dialog>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Breaches Tab */}
        <TabsContent value="breaches" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Database className="h-5 w-5" />
                Known Data Breaches Database
              </CardTitle>
              <CardDescription>Major historical breaches with affected record counts</CardDescription>
            </CardHeader>
            <CardContent>
              <ScrollArea className="h-[550px]">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Breach Name</TableHead>
                      <TableHead>Date</TableHead>
                      <TableHead>Records</TableHead>
                      <TableHead>Severity</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Data Types</TableHead>
                      <TableHead></TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {breaches.map((breach) => (
                      <TableRow key={breach.id}>
                        <TableCell className="font-medium">{breach.name}</TableCell>
                        <TableCell className="text-sm">{breach.date}</TableCell>
                        <TableCell className="font-mono">{formatNumber(breach.recordsCount)}</TableCell>
                        <TableCell>
                          <Badge className={
                            breach.severity === 'critical' ? 'bg-red-500 text-white' :
                            breach.severity === 'high' ? 'bg-orange-500 text-white' :
                            'bg-yellow-500 text-black'
                          }>
                            {breach.severity.toUpperCase()}
                          </Badge>
                        </TableCell>
                        <TableCell>
                          <Badge variant="outline">{breach.status}</Badge>
                        </TableCell>
                        <TableCell>
                          <div className="flex flex-wrap gap-1 max-w-[200px]">
                            {breach.dataTypes.slice(0, 2).map((type) => (
                              <Badge key={type} variant="secondary" className="text-xs">
                                {type}
                              </Badge>
                            ))}
                            {breach.dataTypes.length > 2 && (
                              <Badge variant="secondary" className="text-xs">
                                +{breach.dataTypes.length - 2}
                              </Badge>
                            )}
                          </div>
                        </TableCell>
                        <TableCell>
                          <Dialog>
                            <DialogTrigger asChild>
                              <Button
                                variant="ghost"
                                size="sm"
                                onClick={() => setSelectedBreach(breach)}
                              >
                                View
                              </Button>
                            </DialogTrigger>
                            <DialogContent className="max-w-3xl max-h-[80vh] overflow-y-auto">
                              <DialogHeader>
                                <DialogTitle>{breach.name}</DialogTitle>
                                <DialogDescription>
                                  Detailed breach information and impact assessment
                                </DialogDescription>
                              </DialogHeader>
                              {selectedBreach && selectedBreach.id === breach.id && (
                                <div className="space-y-4">
                                  <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                                    <div className="p-3 bg-muted rounded-lg">
                                      <p className="text-xs text-muted-foreground">Records Exposed</p>
                                      <p className="text-xl font-bold">{formatNumber(selectedBreach.recordsCount)}</p>
                                    </div>
                                    <div className="p-3 bg-muted rounded-lg">
                                      <p className="text-xs text-muted-foreground">Date</p>
                                      <p className="text-sm font-medium">{selectedBreach.date}</p>
                                    </div>
                                    <div className="p-3 bg-muted rounded-lg">
                                      <p className="text-xs text-muted-foreground">Source</p>
                                      <p className="text-sm font-medium">{selectedBreach.source}</p>
                                    </div>
                                    <div className="p-3 bg-muted rounded-lg">
                                      <p className="text-xs text-muted-foreground">Status</p>
                                      <Badge variant="outline">{selectedBreach.status}</Badge>
                                    </div>
                                  </div>

                                  <div>
                                    <h4 className="font-medium mb-2">Description</h4>
                                    <p className="text-sm text-muted-foreground">{selectedBreach.description}</p>
                                  </div>

                                  <div>
                                    <h4 className="font-medium mb-2">Exposed Data Types</h4>
                                    <div className="flex flex-wrap gap-2">
                                      {selectedBreach.dataTypes.map((type) => (
                                        <Badge key={type} variant="outline">{type}</Badge>
                                      ))}
                                    </div>
                                  </div>

                                  <div>
                                    <h4 className="font-medium mb-2">Affected Domains</h4>
                                    <div className="flex flex-wrap gap-2">
                                      {selectedBreach.affectedDomains.map((domain) => (
                                        <Badge key={domain} variant="secondary">{domain}</Badge>
                                      ))}
                                    </div>
                                  </div>

                                  <Separator />

                                  <div>
                                    <h4 className="font-medium mb-2">Related Leaks in Your Organization</h4>
                                    {leaks.filter(l => l.breachId === selectedBreach.id).length > 0 ? (
                                      <Table>
                                        <TableHeader>
                                          <TableRow>
                                            <TableHead>Email</TableHead>
                                            <TableHead>Risk Score</TableHead>
                                            <TableHead>Verified</TableHead>
                                          </TableRow>
                                        </TableHeader>
                                        <TableBody>
                                          {leaks
                                            .filter(l => l.breachId === selectedBreach.id)
                                            .map(l => (
                                              <TableRow key={l.id}>
                                                <TableCell className="font-mono text-sm">{l.email}</TableCell>
                                                <TableCell>
                                                  <Badge variant={l.riskScore >= 80 ? 'destructive' : 'secondary'}>
                                                    {l.riskScore}
                                                  </Badge>
                                                </TableCell>
                                                <TableCell>
                                                  {l.verified ? (
                                                    <CheckCircle className="h-4 w-4 text-green-500" />
                                                  ) : (
                                                    <XCircle className="h-4 w-4 text-yellow-500" />
                                                  )}
                                                </TableCell>
                                              </TableRow>
                                            ))
                                          }
                                        </TableBody>
                                      </Table>
                                    ) : (
                                      <p className="text-sm text-muted-foreground">
                                        No organizational accounts found in this breach.
                                      </p>
                                    )}
                                  </div>
                                </div>
                              )}
                            </DialogContent>
                          </Dialog>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </ScrollArea>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Scanner Tab - Paste Sites */}
        <TabsContent value="scanner" className="space-y-4">
          <Card>
            <CardHeader>
              <div className="flex items-center justify-between">
                <div>
                  <CardTitle className="flex items-center gap-2">
                    <FileText className="h-5 w-5" />
                    Paste Site Scanner Results
                  </CardTitle>
                  <CardDescription>Monitoring public paste sites for leaked credentials and sensitive data</CardDescription>
                </div>
                <Button onClick={fetchPasteFindings}>
                  <RefreshCw className="h-4 w-4 mr-2" />
                  Scan Now
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              <div className="space-y-4">
                {/* Summary Cards */}
                <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                  <div className="p-4 bg-red-50 border border-red-200 rounded-lg">
                    <div className="flex items-center gap-2">
                      <AlertTriangle className="h-5 w-5 text-red-600" />
                      <span className="font-medium text-red-800">Critical</span>
                    </div>
                    <p className="text-2xl font-bold text-red-700 mt-1">
                      {pasteFindings.filter(p => p.riskLevel === 'critical').length}
                    </p>
                  </div>
                  <div className="p-4 bg-orange-50 border border-orange-200 rounded-lg">
                    <div className="flex items-center gap-2">
                      <AlertTriangle className="h-5 w-5 text-orange-600" />
                      <span className="font-medium text-orange-800">High</span>
                    </div>
                    <p className="text-2xl font-bold text-orange-700 mt-1">
                      {pasteFindings.filter(p => p.riskLevel === 'high').length}
                    </p>
                  </div>
                  <div className="p-4 bg-yellow-50 border border-yellow-200 rounded-lg">
                    <div className="flex items-center gap-2">
                      <AlertTriangle className="h-5 w-5 text-yellow-600" />
                      <span className="font-medium text-yellow-800">Medium</span>
                    </div>
                    <p className="text-2xl font-bold text-yellow-700 mt-1">
                      {pasteFindings.filter(p => p.riskLevel === 'medium').length}
                    </p>
                  </div>
                  <div className="p-4 bg-green-50 border border-green-200 rounded-lg">
                    <div className="flex items-center gap-2">
                      <CheckCircle className="h-5 w-5 text-green-600" />
                      <span className="font-medium text-green-800">Low</span>
                    </div>
                    <p className="text-2xl font-bold text-green-700 mt-1">
                      {pasteFindings.filter(p => p.riskLevel === 'low').length}
                    </p>
                  </div>
                </div>

                {/* Findings List */}
                <div className="space-y-4">
                  {pasteFindings.map((finding) => (
                    <Card key={finding.id} className={
                      finding.riskLevel === 'critical' ? 'border-red-300' :
                      finding.riskLevel === 'high' ? 'border-orange-300' :
                      finding.riskLevel === 'medium' ? 'border-yellow-300' : ''
                    }>
                      <CardHeader className="pb-3">
                        <div className="flex items-start justify-between">
                          <div className="flex items-center gap-2">
                            <Badge className={getSeverityColor(finding.riskLevel)}>
                              {finding.riskLevel.toUpperCase()}
                            </Badge>
                            <CardTitle className="text-base">{finding.title}</CardTitle>
                          </div>
                          <div className="flex items-center gap-2 text-xs text-muted-foreground">
                            <Globe className="h-3 w-3" />
                            {finding.source}
                          </div>
                        </div>
                      </CardHeader>
                      <CardContent className="pt-0">
                        <pre className="bg-muted p-3 rounded text-xs overflow-x-auto whitespace-pre-wrap mb-3 max-h-[150px] overflow-y-auto">
                          {finding.content}
                        </pre>
                        <div className="flex flex-wrap gap-2 mb-3">
                          {finding.keywords.map((keyword) => (
                            <Badge key={keyword} variant="secondary" className="text-xs">
                              {keyword}
                            </Badge>
                          ))}
                        </div>
                        {finding.emails.length > 0 && (
                          <div className="mb-3">
                            <p className="text-xs font-medium text-muted-foreground mb-1">Detected Emails:</p>
                            <div className="flex flex-wrap gap-1">
                              {finding.emails.map((email) => (
                                <code key={email} className="text-xs bg-background px-2 py-1 rounded border">
                                  {email}
                                </code>
                              ))}
                            </div>
                          </div>
                        )}
                        <div className="flex items-center justify-between text-xs text-muted-foreground">
                          <span className="flex items-center gap-1">
                            <Clock className="h-3 w-3" />
                            Found: {formatDate(finding.foundAt)}
                          </span>
                          <a href={finding.url} target="_blank" rel="noopener noreferrer" className="flex items-center gap-1 hover:text-primary">
                            View Source <ExternalLink className="h-3 w-3" />
                          </a>
                        </div>
                      </CardContent>
                    </Card>
                  ))}

                  {pasteFindings.length === 0 && (
                    <div className="text-center py-12 text-muted-foreground">
                      <FileText className="h-12 w-12 mx-auto mb-4 opacity-50" />
                      <p>No paste site findings at this time</p>
                    </div>
                  )}
                </div>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Dark Web Tab */}
        <TabsContent value="darkweb" className="space-y-4">
          <Card>
            <CardHeader>
              <div className="flex items-center justify-between">
                <div>
                  <CardTitle className="flex items-center gap-2">
                    <Globe className="h-5 w-5" />
                    Dark Web Marketplace Monitoring
                  </CardTitle>
                  <CardDescription>Listings relevant to your organization found on dark web markets</CardDescription>
                </div>
                <Button onClick={fetchDarkWebListings}>
                  <RefreshCw className="h-4 w-4 mr-2" />
                  Scan Markets
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                {darkWebListings.map((listing) => (
                  <Card key={listing.id} className="overflow-hidden">
                    <CardHeader className="pb-3">
                      <div className="flex items-center justify-between">
                        <Badge variant="outline">{listing.marketplace}</Badge>
                        <div className="flex items-center gap-1">
                          <StarFilled rating={listing.rating} />
                          <span className="text-sm">{listing.rating}</span>
                        </div>
                      </div>
                      <CardTitle className="text-base mt-2">{listing.title}</CardTitle>
                    </CardHeader>
                    <CardContent className="pt-0 space-y-3">
                      <p className="text-sm text-muted-foreground line-clamp-2">
                        {listing.description}
                      </p>
                      
                      <div className="flex items-baseline gap-1">
                        <span className="text-2xl font-bold text-red-600">${parseInt(listing.price).toLocaleString()}</span>
                        <span className="text-sm text-muted-foreground">{listing.currency}</span>
                      </div>

                      <div className="space-y-2">
                        <div className="flex items-center gap-2 text-sm">
                          <Tag className="h-4 w-4 text-muted-foreground" />
                          <span className="text-muted-foreground">Category:</span>
                          <Badge variant="secondary">{listing.category}</Badge>
                        </div>
                        <div className="flex items-center gap-2 text-sm">
                          <UserCheck className="h-4 w-4 text-muted-foreground" />
                          <span className="text-muted-foreground">Seller:</span>
                          <span className="font-mono">{listing.seller}</span>
                        </div>
                      </div>

                      <div>
                        <p className="text-xs text-muted-foreground mb-1">Data Types:</p>
                        <div className="flex flex-wrap gap-1">
                          {listing.dataTypes.map((type) => (
                            <Badge key={type} variant="outline" className="text-xs">
                              {type}
                            </Badge>
                          ))}
                        </div>
                      </div>

                      {listing.sampleData && (
                        <div className="bg-muted p-2 rounded text-xs font-mono">
                          {listing.sampleData}
                        </div>
                      )}

                      <Separator />

                      <div className="text-xs text-muted-foreground">
                        Listed: {formatDate(listing.listedAt)}
                      </div>
                    </CardContent>
                  </Card>
                ))}

                {darkWebListings.length === 0 && (
                  <div className="col-span-full text-center py-12 text-muted-foreground">
                    <Globe className="h-12 w-12 mx-auto mb-4 opacity-50" />
                    <p>No dark web listings detected for your organization</p>
                  </div>
                )}
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Credential Checker Tab */}
        <TabsContent value="checker" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Key className="h-5 w-5" />
                  Credential Verification
                </CardTitle>
                <CardDescription>
                  Check if an email/password combination has been compromised in known breaches
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2">
                  <label className="text-sm font-medium">Email Address</label>
                  <Input
                    type="email"
                    placeholder="user@company.com"
                    value={checkEmail}
                    onChange={(e) => setCheckEmail(e.target.value)}
                  />
                </div>
                
                <div className="space-y-2">
                  <label className="text-sm font-medium">Password</label>
                  <Input
                    type="password"
                    placeholder="Enter password to verify"
                    value={checkPassword}
                    onChange={(e) => setCheckPassword(e.target.value)}
                    onKeyDown={(e) => e.key === 'Enter' && handleVerifyCredentials()}
                  />
                </div>

                <Button 
                  className="w-full" 
                  onClick={handleVerifyCredentials}
                  disabled={!checkEmail || !checkPassword || verifying}
                >
                  {verifying ? (
                    <>
                      <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                      Verifying...
                    </>
                  ) : (
                    <>
                      <Search className="h-4 w-4 mr-2" />
                      Check Credentials
                    </>
                  )}
                </Button>

                {verifyResult && (
                  <div className={`p-4 rounded-lg border ${
                    verifyResult.compromised 
                      ? 'bg-red-50 border-red-200' 
                      : 'bg-green-50 border-green-200'
                  }`}>
                    <div className="flex items-center gap-2 mb-2">
                      {verifyResult.compromised ? (
                        <XCircle className="h-5 w-5 text-red-600" />
                      ) : (
                        <CheckCircle className="h-5 w-5 text-green-600" />
                      )}
                      <span className={`font-semibold ${
                        verifyResult.compromised ? 'text-red-800' : 'text-green-800'
                      }`}>
                        {verifyResult.compromised ? 'COMPROMISED' : 'NOT FOUND'}
                      </span>
                    </div>
                    
                    {verifyResult.breachFound && (
                      <div className="space-y-2 text-sm">
                        <p><strong>Breach:</strong> {verifyResult.breachFound}</p>
                        <p><strong>Breach Date:</strong> {verifyResult.breachDate}</p>
                        <p><strong>Password Compromised:</strong> {verifyResult.passwordCompromised ? 'Yes' : 'No'}</p>
                        <p><strong>Risk Score:</strong> {verifyResult.riskScore}/100</p>
                      </div>
                    )}
                    
                    <div className={`mt-3 p-2 rounded text-sm ${
                      verifyResult.compromised ? 'bg-red-100 text-red-800' : 'bg-green-100 text-green-800'
                    }`}>
                      <strong>Recommendation:</strong> {verifyResult.recommendation}
                    </div>
                  </div>
                )}
              </CardContent>
            </Card>

            {/* Remediation Panel */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Zap className="h-5 w-5" />
                  Remediation Panel
                </CardTitle>
                <CardDescription>
                  Recommended actions for compromised accounts
                </CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  {leaks.map((leak) => (
                    <div key={leak.id} className="p-4 border rounded-lg">
                      <div className="flex items-center justify-between mb-3">
                        <div className="flex items-center gap-2">
                          <Lock className="h-4 w-4 text-red-500" />
                          <span className="font-mono text-sm font-medium">{leak.email}</span>
                        </div>
                        <Badge variant={leak.riskScore >= 80 ? 'destructive' : 'secondary'}>
                          Risk: {leak.riskScore}
                        </Badge>
                      </div>
                      
                      <div className="space-y-2">
                        <div className="flex items-center gap-2 text-sm">
                          <CheckCircle className="h-4 w-4 text-green-500" />
                          <span>Force password reset</span>
                          <Badge variant="outline" className="text-xs">IMMEDIATE</Badge>
                        </div>
                        <div className="flex items-center gap-2 text-sm">
                          <Shield className="h-4 w-4 text-blue-500" />
                          <span>Enable MFA</span>
                          <Badge variant="outline" className="text-xs">24 HOURS</Badge>
                        </div>
                        <div className="flex items-center gap-2 text-sm">
                          <Activity className="h-4 w-4 text-orange-500" />
                          <span>Review sessions</span>
                          <Badge variant="outline" className="text-xs">48 HOURS</Badge>
                        </div>
                        <div className="flex items-center gap-2 text-sm">
                          <Key className="h-4 w-4 text-purple-500" />
                          <span>Check password reuse</span>
                          <Badge variant="outline" className="text-xs">1 WEEK</Badge>
                        </div>
                      </div>
                    </div>
                  ))}

                  {leaks.length === 0 && (
                    <div className="text-center py-8 text-muted-foreground">
                      <ShieldCheck className="h-12 w-12 mx-auto mb-4 opacity-50" />
                      <p>No remediation actions required</p>
                    </div>
                  )}
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* Trends Tab */}
        <TabsContent value="trends" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Trend Chart Visualization */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <BarChart3 className="h-5 w-5" />
                  Breach Trends Over Time
                </CardTitle>
                <CardDescription>Monthly statistics for the past year</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  <div className="h-[300px] flex items-end gap-2 pt-4">
                    {trends.map((trend, index) => (
                      <div key={index} className="flex-1 flex flex-col items-center group">
                        <div 
                          className="w-full bg-primary/80 hover:bg-primary transition-colors rounded-t relative"
                          style={{ height: `${Math.max(trend.breaches * 15, 4)}px` }}
                        >
                          <div className="absolute -top-8 left-1/2 -translate-x-1/2 opacity-0 group-hover:opacity-100 transition-opacity bg-popover shadow-md rounded px-2 py-1 text-xs whitespace-nowrap">
                            {trend.breaches} breaches
                          </div>
                        </div>
                        <span className="text-xs text-muted-foreground mt-2 rotate-45 origin-left translate-x-2">
                          {trend.month}
                        </span>
                      </div>
                    ))}
                  </div>
                  
                  <div className="flex items-center justify-center gap-6 text-sm">
                    <div className="flex items-center gap-2">
                      <div className="w-3 h-3 bg-primary rounded" />
                      <span>Breaches per Month</span>
                    </div>
                  </div>
                </div>
              </CardContent>
            </Card>

            {/* Statistics Table */}
            <Card>
              <CardHeader>
                <CardTitle>Trend Statistics</CardTitle>
                <CardDescription>Key metrics and trend analysis</CardDescription>
              </CardHeader>
              <CardContent>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Month</TableHead>
                      <TableHead>Breaches</TableHead>
                      <TableHead>Records (K)</TableHead>
                      <TableHead>Alerts</TableHead>
                      <TableHead>Leaks</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {trends.slice(-6).reverse().map((trend, index) => (
                      <TableRow key={index}>
                        <TableCell>{trend.month} {trend.year}</TableCell>
                        <TableCell>{trend.breaches}</TableCell>
                        <TableCell>{(trend.recordsExposed / 1000).toFixed(0)}K</TableCell>
                        <TableCell>{trend.alerts}</TableCell>
                        <TableCell>{trend.leaksFound}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
          </div>

          {/* Integration Status */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Server className="h-5 w-5" />
                SIEM/SOAR Integration Status
              </CardTitle>
              <CardDescription>Security tool integration health monitoring</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div className="p-4 border rounded-lg">
                  <div className="flex items-center justify-between mb-2">
                    <span className="font-medium">Splunk SIEM</span>
                    <Switch checked />
                  </div>
                  <div className="flex items-center gap-2 text-sm text-green-600">
                    <CheckCircle className="h-4 w-4" />
                    Connected • Last sync: 2m ago
                  </div>
                  <p className="text-xs text-muted-foreground mt-1">
                    Forwarding all critical/high alerts
                  </p>
                </div>

                <div className="p-4 border rounded-lg">
                  <div className="flex items-center justify-between mb-2">
                    <span className="font-medium">SOAR Platform</span>
                    <Switch checked />
                  </div>
                  <div className="flex items-center gap-2 text-sm text-green-600">
                    <CheckCircle className="h-4 w-4" />
                    Active • 3 playbooks ready
                  </div>
                  <p className="text-xs text-muted-foreground mt-1">
                    Auto-remediation enabled
                  </p>
                </div>

                <div className="p-4 border rounded-lg">
                  <div className="flex items-center justify-between mb-2">
                    <span className="font-medium">Ticketing System</span>
                    <Switch checked />
                  </div>
                  <div className="flex items-center gap-2 text-sm text-green-600">
                    <CheckCircle className="h-4 w-4" />
                    Synced • 12 tickets this week
                  </div>
                  <p className="text-xs text-muted-foreground mt-1">
                    Auto-ticket creation active
                  </p>
                </div>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Report Tab */}
        <TabsContent value="report" className="space-y-4">
          <Card>
            <CardHeader>
              <div className="flex items-center justify-between">
                <div>
                  <CardTitle className="flex items-center gap-2">
                    <FileText className="h-5 w-5" />
                    Executive Summary Report
                  </CardTitle>
                  <CardDescription>Management-ready summary of security posture</CardDescription>
                </div>
                <Button variant="outline">
                  <Download className="h-4 w-4 mr-2" />
                  Download PDF
                </Button>
              </div>
            </CardHeader>
            <CardContent className="space-y-6">
              {/* Executive Summary */}
              <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
                <div className="p-4 bg-gradient-to-br from-red-50 to-red-100 border border-red-200 rounded-lg">
                  <p className="text-sm text-red-700 font-medium">Overall Risk</p>
                  <p className="text-3xl font-bold text-red-800 mt-1">
                    {riskScore?.riskLevel || 'CALCULATING'}
                  </p>
                  <p className="text-xs text-red-600 mt-1">Score: {riskScore?.score || '--'}/100</p>
                </div>
                <div className="p-4 bg-gradient-to-br from-orange-50 to-orange-100 border border-orange-200 rounded-lg">
                  <p className="text-sm text-orange-700 font-medium">Credential Leaks</p>
                  <p className="text-3xl font-bold text-orange-800 mt-1">{leaks.length}</p>
                  <p className="text-xs text-orange-600 mt-1">Requiring action</p>
                </div>
                <div className="p-4 bg-gradient-to-br from-blue-50 to-blue-100 border border-blue-200 rounded-lg">
                  <p className="text-sm text-blue-700 font-medium">Active Monitors</p>
                  <p className="text-3xl font-bold text-blue-800 mt-1">{monitors.length}</p>
                  <p className="text-xs text-blue-600 mt-1">Protecting assets</p>
                </div>
                <div className="p-4 bg-gradient-to-br from-green-50 to-green-100 border border-green-200 rounded-lg">
                  <p className="text-sm text-green-700 font-medium">Detection Rate</p>
                  <p className="text-3xl font-bold text-green-800 mt-1">98.5%</p>
                  <p className="text-xs text-green-600 mt-1">Industry leading</p>
                </div>
              </div>

              <Separator />

              {/* Key Findings */}
              <div>
                <h3 className="text-lg font-semibold mb-4">Key Findings</h3>
                <div className="space-y-3">
                  <div className="flex items-start gap-3 p-4 bg-red-50 border border-red-200 rounded-lg">
                    <AlertTriangle className="h-5 w-5 text-red-600 mt-0.5" />
                    <div>
                      <p className="font-medium text-red-900">Credential Exposure Detected</p>
                      <p className="text-sm text-red-700 mt-1">
                        {leaks.length} email(s) found in known data breaches with average risk score of{' '}
                        {leaks.length > 0 
                          ? Math.round(leaks.reduce((sum, l) => sum + l.riskScore, 0) / leaks.length)
                          : 0}
                        /100
                      </p>
                    </div>
                  </div>

                  <div className="flex items-start gap-3 p-4 bg-orange-50 border border-orange-200 rounded-lg">
                    <Bell className="h-5 w-5 text-orange-600 mt-0.5" />
                    <div>
                      <p className="font-medium text-orange-900">Active Alerts Require Attention</p>
                      <p className="text-sm text-orange-700 mt-1">
                        {unreadAlerts} unread alert(s) requiring review, including {criticalAlerts} critical
                      </p>
                    </div>
                  </div>

                  <div className="flex items-start gap-3 p-4 bg-blue-50 border border-blue-200 rounded-lg">
                    <Eye className="h-5 w-5 text-blue-600 mt-0.5" />
                    <div>
                      <p className="font-medium text-blue-900">Monitoring Coverage</p>
                      <p className="text-sm text-blue-700 mt-1">
                        {monitors.length} active monitor(s) protecting organizational assets across{' '}
                        {monitors.filter(m => m.type === 'email').length} emails,{' '}
                        {monitors.filter(m => m.type === 'domain').length} domains, and{' '}
                        {monitors.filter(m => m.type === 'keyword').length} keywords
                      </p>
                    </div>
                  </div>

                  <div className="flex items-start gap-3 p-4 bg-purple-50 border border-purple-200 rounded-lg">
                    <Globe className="h-5 w-5 text-purple-600 mt-0.5" />
                    <div>
                      <p className="font-medium text-purple-900">Dark Web Activity</p>
                      <p className="text-sm text-purple-700 mt-1">
                        {darkWebListings.length} relevant listing(s) identified on monitored marketplaces
                      </p>
                    </div>
                  </div>
                </div>
              </div>

              <Separator />

              {/* Recommendations */}
              <div>
                <h3 className="text-lg font-semibold mb-4">Recommended Actions</h3>
                <div className="space-y-3">
                  <div className="flex items-center gap-4 p-4 border rounded-lg">
                    <div className="w-8 h-8 rounded-full bg-red-100 flex items-center justify-center text-red-700 font-bold">
                      1
                    </div>
                    <div className="flex-1">
                      <p className="font-medium">Force Password Reset for Compromised Accounts</p>
                      <p className="text-sm text-muted-foreground">Immediate action required for all detected leaks</p>
                    </div>
                    <Badge variant="destructive">IMMEDIATE</Badge>
                  </div>

                  <div className="flex items-center gap-4 p-4 border rounded-lg">
                    <div className="w-8 h-8 rounded-full bg-orange-100 flex items-center justify-center text-orange-700 font-bold">
                      2
                    </div>
                    <div className="flex-1">
                      <p className="font-medium">Enable Multi-Factor Authentication</p>
                      <p className="text-sm text-muted-foreground">Organization-wide MFA deployment within 24 hours</p>
                    </div>
                    <Badge className="bg-orange-500 text-white">24 HOURS</Badge>
                  </div>

                  <div className="flex items-center gap-4 p-4 border rounded-lg">
                    <div className="w-8 h-8 rounded-full bg-yellow-100 flex items-center justify-center text-yellow-700 font-bold">
                      3
                    </div>
                    <div className="flex-1">
                      <p className="font-medium">Review and Revoke Leaked API Keys</p>
                      <p className="text-sm text-muted-foreground">Rotate all credentials found in paste sites</p>
                    </div>
                    <Badge className="bg-yellow-500 text-black">48 HOURS</Badge>
                  </div>

                  <div className="flex items-center gap-4 p-4 border rounded-lg">
                    <div className="w-8 h-8 rounded-full bg-blue-100 flex items-center justify-center text-blue-700 font-bold">
                      4
                    </div>
                    <div className="flex-1">
                      <p className="font-medium">Update Incident Response Playbooks</p>
                      <p className="text-sm text-muted-foreground">Include credential-based attack scenarios</p>
                    </div>
                    <Badge variant="outline">1 WEEK</Badge>
                  </div>
                </div>
              </div>

              <Separator />

              {/* Compliance Notes */}
              <div>
                <h3 className="text-lg font-semibold mb-4">Compliance Considerations</h3>
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
                  <div className="p-4 border rounded-lg">
                    <h4 className="font-medium text-sm">GDPR</h4>
                    <p className="text-xs text-muted-foreground mt-1">
                      Potential notification requirements under Article 33 for personal data breaches
                    </p>
                  </div>
                  <div className="p-4 border rounded-lg">
                    <h4 className="font-medium text-sm">HIPAA</h4>
                    <p className="text-xs text-muted-foreground mt-1">
                      PHI exposure assessment needed if healthcare data involved
                    </p>
                  </div>
                  <div className="p-4 border rounded-lg">
                    <h4 className="font-medium text-sm">SOX</h4>
                    <p className="text-xs text-muted-foreground mt-1">
                      Document all incidents for audit trail purposes
                    </p>
                  </div>
                  <div className="p-4 border rounded-lg">
                    <h4 className="font-medium text-sm">PCI-DSS</h4>
                    <p className="text-xs text-muted-foreground mt-1">
                      Review if payment card data is involved in any breach
                    </p>
                  </div>
                </div>
              </div>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}

// Helper component for star ratings
function StarFilled({ rating }: { rating: number }) {
  return (
    <div className="flex items-center">
      {[...Array(5)].map((_, i) => (
        <svg
          key={i}
          className={`h-4 w-4 ${i < Math.floor(rating) ? 'fill-yellow-400 text-yellow-400' : 'fill-gray-200 text-gray-200'}`}
          viewBox="0 0 24 24"
        >
          <path d="M12 2l3.09 6.26L22 9.27l-5 4.87 1.18 6.88L12 17.77l-6.18 3.25L7 14.14 2 9.27l6.91-1.01L12 2z" />
        </svg>
      ))}
    </div>
  );
}
