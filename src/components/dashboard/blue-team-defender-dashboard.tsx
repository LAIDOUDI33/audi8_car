'use client';

import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Progress } from '@/components/ui/progress';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Separator } from '@/components/ui/separator';
import {
  Shield,
  ShieldAlert,
  ShieldCheck,
  Radar,
  Eye,
  Search,
  Clock,
  Users,
  Zap,
  Terminal,
  Database,
  Bell,
  AlertTriangle,
  CheckCircle,
  XCircle,
  Activity,
  Settings,
  BarChart3,
  Filter,
  Play,
  Pause,
  Plus,
  ArrowUpRight,
  ArrowDownRight,
  TrendingUp,
  AlertCircle,
  Lock,
  Globe,
  Cpu,
  HardDrive,
  Wifi,
  UserCheck,
  Target,
  FileText,
  Network,
  Bug,
  Sword,
  Crosshair,
  Radio,
  Key,
  Fingerprint,
  ScanLine,
  ChevronRight,
  RefreshCw,
  MoreHorizontal,
} from 'lucide-react';

// Types
interface DashboardMetrics {
  totalAlerts: number;
  criticalAlerts: number;
  activeIncidents: number;
  openThreatHunts: number;
  activeRules: number;
  connectedIntegrations: number;
  onlineAnalysts: number;
  mttrHours: number;
}

interface SecurityAlert {
  id: string;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  status: string;
  source: string;
  host: string;
  timestamp: string;
  assignedTo: string | null;
  mitreTechnique: string;
}

interface Incident {
  id: string;
  title: string;
  severity: string;
  status: string;
  type: string;
  assignedAnalyst: string;
  createdAt: string;
  mttr: number | null;
}

interface Analyst {
  id: string;
  name: string;
  role: string;
  status: string;
  metrics: {
    alertsHandledToday: number;
    accuracy: number;
    mttr: number;
  };
}

const PORT = 3193;

export default function BlueTeamDefenderDashboard() {
  const [activeTab, setActiveTab] = useState('command-center');
  const [metrics, setMetrics] = useState<DashboardMetrics | null>(null);
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [analysts, setAnalysts] = useState<Analyst[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedSeverity, setSelectedSeverity] = useState<string>('all');
  const [selectedStatus, setSelectedStatus] = useState<string>('all');

  // Fetch dashboard data
  const fetchDashboardData = useCallback(async () => {
    try {
      const response = await fetch(`/api/health?XTransformPort=${PORT}`);
      if (response.ok) {
        // Service is healthy, fetch data
        const [dashboardRes, alertsRes, incidentsRes, analystsRes] = await Promise.all([
          fetch(`/api/dashboard?XTransformPort=${PORT}`),
          fetch(`/api/alerts?XTransformPort=${PORT}&limit=10`),
          fetch(`/api/incidents?XTransformPort=${PORT}`),
          fetch(`/api/analysts?XTransformPort=${PORT}`),
        ]);

        if (dashboardRes.ok) {
          const dashData = await dashboardRes.json();
          setMetrics(dashData.summary);
        }
        if (alertsRes.ok) {
          const alertsData = await alertsRes.json();
          setAlerts(alertsData.alerts || []);
        }
        if (incidentsRes.ok) {
          const incidentsData = await incidentsRes.json();
          setIncidents(incidentsData.incidents || []);
        }
        if (analystsRes.ok) {
          const analystsData = await analystsRes.json();
          setAnalysts(analystsData.analysts || []);
        }
      }
    } catch (error) {
      console.error('Failed to fetch data:', error);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchDashboardData();
    const interval = setInterval(fetchDashboardData, 30000);
    return () => clearInterval(interval);
  }, [fetchDashboardData]);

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

  const getStatusColor = (status: string) => {
    switch (status) {
      case 'new': return 'bg-red-100 text-red-800 border-red-200';
      case 'in_progress': return 'bg-blue-100 text-blue-800 border-blue-200';
      case 'triaged': return 'bg-purple-100 text-purple-800 border-purple-200';
      case 'escalated': return 'bg-orange-100 text-orange-800 border-orange-200';
      case 'resolved': return 'bg-green-100 text-green-800 border-green-200';
      case 'open':
      case 'investigating': return 'bg-red-100 text-red-800 border-red-200';
      case 'contained':
      case 'eradicated': return 'bg-yellow-100 text-yellow-800 border-yellow-200';
      case 'recovered':
      case 'closed': return 'bg-green-100 text-green-800 border-green-200';
      default: return 'bg-gray-100 text-gray-800 border-gray-200';
    }
  };

  const getIncidentTypeIcon = (type: string) => {
    switch (type) {
      case 'ransomware': return <Lock className="h-4 w-4" />;
      case 'apt': return <Crosshair className="h-4 w-4" />;
      case 'phishing': return <Globe className="h-4 w-4" />;
      case 'data_breach': return <Database className="h-4 w-4" />;
      case 'credential_theft': return <Key className="h-4 w-4" />;
      case 'ddos': return <Wifi className="h-4 w-4" />;
      case 'malware': return <Bug className="h-4 w-4" />;
      case 'insider_threat': return <UserCheck className="h-4 w-4" />;
      default: return <AlertTriangle className="h-4 w-4" />;
    }
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center min-h-[400px]">
        <div className="text-center">
          <Shield className="h-12 w-12 text-blue-500 mx-auto mb-4 animate-pulse" />
          <p className="text-muted-foreground">Loading SOC Command Center...</p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-gradient-to-br from-blue-500 to-cyan-600 rounded-lg">
            <Shield className="h-6 w-6 text-white" />
          </div>
          <div>
            <h1 className="text-2xl font-bold">Blue Team Defender</h1>
            <p className="text-sm text-muted-foreground">Security Operations Center Automation Platform</p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <Badge variant="outline" className="gap-1 bg-green-50 text-green-700 border-green-200">
            <span className="w-2 h-2 bg-green-500 rounded-full animate-pulse" />
            System Online
          </Badge>
          <Button variant="outline" size="sm" onClick={fetchDashboardData}>
            <RefreshCw className="h-4 w-4 mr-1" />
            Refresh
          </Button>
        </div>
      </div>

      {/* Main Tabs */}
      <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-4">
        <TabsList className="grid grid-cols-6 lg:w-auto lg:flex-wrap">
          <TabsTrigger value="command-center" className="gap-1">
            <Radar className="h-4 w-4" />
            <span className="hidden sm:inline">Command</span>
          </TabsTrigger>
          <TabsTrigger value="alerts" className="gap-1">
            <Bell className="h-4 w-4" />
            <span className="hidden sm:inline">Alerts</span>
          </TabsTrigger>
          <TabsTrigger value="incidents" className="gap-1">
            <ShieldAlert className="h-4 w-4" />
            <span className="hidden sm:inline">Incidents</span>
          </TabsTrigger>
          <TabsTrigger value="siem" className="gap-1">
            <Terminal className="h-4 w-4" />
            <span className="hidden sm:inline">SIEM</span>
          </TabsTrigger>
          <TabsTrigger value="threat-hunts" className="gap-1">
            <Eye className="h-4 w-4" />
            <span className="hidden sm:inline">Hunting</span>
          </TabsTrigger>
          <TabsTrigger value="more" className="gap-1">
            <MoreHorizontal className="h-4 w-4" />
            <span className="hidden sm:inline">More</span>
          </TabsTrigger>
        </TabsList>

        {/* ==================== COMMAND CENTER TAB ==================== */}
        <TabsContent value="command-center" className="space-y-4">
          {/* KPI Cards */}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            <Card className="border-l-4 border-l-red-500">
              <CardContent className="pt-4 pb-4">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-xs text-muted-foreground uppercase tracking-wider">Critical Alerts</p>
                    <p className="text-2xl font-bold text-red-600">{metrics?.criticalAlerts || 0}</p>
                  </div>
                  <div className="p-2 bg-red-100 rounded-lg">
                    <AlertCircle className="h-5 w-5 text-red-600" />
                  </div>
                </div>
              </CardContent>
            </Card>

            <Card className="border-l-4 border-l-orange-500">
              <CardContent className="pt-4 pb-4">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-xs text-muted-foreground uppercase tracking-wider">Active Incidents</p>
                    <p className="text-2xl font-bold text-orange-600">{metrics?.activeIncidents || 0}</p>
                  </div>
                  <div className="p-2 bg-orange-100 rounded-lg">
                    <ShieldAlert className="h-5 w-5 text-orange-600" />
                  </div>
                </div>
              </CardContent>
            </Card>

            <Card className="border-l-4 border-l-green-500">
              <CardContent className="pt-4 pb-4">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-xs text-muted-foreground uppercase tracking-wider">Online Analysts</p>
                    <p className="text-2xl font-bold text-green-600">{metrics?.onlineAnalysts || 0}</p>
                  </div>
                  <div className="p-2 bg-green-100 rounded-lg">
                    <Users className="h-5 w-5 text-green-600" />
                  </div>
                </div>
              </CardContent>
            </Card>

            <Card className="border-l-4 border-l-blue-500">
              <CardContent className="pt-4 pb-4">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-xs text-muted-foreground uppercase tracking-wider">MTTR (hrs)</p>
                    <p className="text-2xl font-bold text-blue-600">{metrics?.mttrHours?.toFixed(1) || '0.0'}</p>
                  </div>
                  <div className="p-2 bg-blue-100 rounded-lg">
                    <Clock className="h-5 w-5 text-blue-600" />
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Main Content Grid */}
          <div className="grid lg:grid-cols-3 gap-4">
            {/* Recent Alerts */}
            <Card className="lg:col-span-2">
              <CardHeader className="pb-3">
                <div className="flex items-center justify-between">
                  <CardTitle className="text-base flex items-center gap-2">
                    <Bell className="h-4 w-4 text-red-500" />
                    Recent Alerts
                  </CardTitle>
                  <Button variant="ghost" size="sm" onClick={() => setActiveTab('alerts')}>
                    View All
                    <ChevronRight className="h-4 w-4 ml-1" />
                  </Button>
                </div>
              </CardHeader>
              <CardContent>
                <ScrollArea className="h-[300px]">
                  <div className="space-y-2">
                    {alerts.slice(0, 8).map((alert) => (
                      <div key={alert.id} className="flex items-start gap-3 p-3 rounded-lg hover:bg-muted/50 transition-colors">
                        <div className={`mt-0.5 px-2 py-0.5 rounded text-xs font-medium ${getSeverityColor(alert.severity)}`}>
                          {alert.severity.toUpperCase()}
                        </div>
                        <div className="flex-1 min-w-0">
                          <p className="font-medium text-sm truncate">{alert.title}</p>
                          <div className="flex items-center gap-2 mt-1 text-xs text-muted-foreground">
                            <span>{alert.source}</span>
                            <span>•</span>
                            <span>{alert.host}</span>
                            <span>•</span>
                            <span>{new Date(alert.timestamp).toLocaleTimeString()}</span>
                          </div>
                        </div>
                        <Badge variant="outline" className={`text-xs ${getStatusColor(alert.status)}`}>
                          {alert.status.replace('_', ' ')}
                        </Badge>
                      </div>
                    ))}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>

            {/* Active Incidents Sidebar */}
            <Card>
              <CardHeader className="pb-3">
                <div className="flex items-center justify-between">
                  <CardTitle className="text-base flex items-center gap-2">
                    <ShieldAlert className="h-4 w-4 text-orange-500" />
                    Active Incidents
                  </CardTitle>
                  <Button variant="ghost" size="sm" onClick={() => setActiveTab('incidents')}>
                    View All
                    <ChevronRight className="h-4 w-4 ml-1" />
                  </Button>
                </div>
              </CardHeader>
              <CardContent>
                <ScrollArea className="h-[300px]">
                  <div className="space-y-3">
                    {incidents.filter(i => !['closed', 'recovered'].includes(i.status)).map((incident) => (
                      <div key={incident.id} className="p-3 rounded-lg border space-y-2">
                        <div className="flex items-start justify-between">
                          <div className="flex items-center gap-2">
                            {getIncidentTypeIcon(incident.type)}
                            <span className="font-medium text-sm">{incident.id}</span>
                          </div>
                          <Badge className={`text-xs ${getSeverityColor(incident.severity)}`}>
                            {incident.severity}
                          </Badge>
                        </div>
                        <p className="text-sm line-clamp-2">{incident.title}</p>
                        <div className="flex items-center justify-between text-xs text-muted-foreground">
                          <span>{incident.assignedAnalyst}</span>
                          <Badge variant="outline" className={`text-xs ${getStatusColor(incident.status)}`}>
                            {incident.status}
                          </Badge>
                        </div>
                      </div>
                    ))}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>
          </div>

          {/* System Health & Analyst Status */}
          <div className="grid md:grid-cols-2 gap-4">
            {/* Integration Status */}
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base flex items-center gap-2">
                  <Network className="h-4 w-4 text-blue-500" />
                  Integrations Status
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-2 gap-3">
                  {[
                    { name: 'Splunk SIEM', status: 'healthy', icon: Database },
                    { name: 'CrowdStrike EDR', status: 'healthy', icon: Shield },
                    { name: 'Elastic Security', status: 'healthy', icon: Search },
                    { name: 'ServiceNow SOAR', status: 'healthy', icon: Zap },
                    { name: 'VirusTotal TI', status: 'healthy', icon: Eye },
                    { name: 'Cortex XSOAR', status: 'degraded', icon: Settings },
                    { name: 'Azure Sentinel', status: 'healthy', icon: CloudIcon },
                    { name: 'Qualys VMDR', status: 'error', icon: AlertTriangle },
                  ].map((integration) => (
                    <div key={integration.name} className="flex items-center gap-2 p-2 rounded-md bg-muted/30">
                      <integration.icon className={`h-4 w-4 ${
                        integration.status === 'healthy' ? 'text-green-500' :
                        integration.status === 'degraded' ? 'text-yellow-500' : 'text-red-500'
                      }`} />
                      <span className="text-xs font-medium truncate flex-1">{integration.name}</span>
                      <span className={`w-2 h-2 rounded-full ${
                        integration.status === 'healthy' ? 'bg-green-500' :
                        integration.status === 'degraded' ? 'bg-yellow-500' : 'bg-red-500'
                      }`} />
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>

            {/* Analyst Status */}
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base flex items-center gap-2">
                  <Users className="h-4 w-4 text-green-500" />
                  Analyst Status
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-3">
                  {analysts.slice(0, 5).map((analyst) => (
                    <div key={analyst.id} className="flex items-center gap-3 p-2 rounded-md hover:bg-muted/30 transition-colors">
                      <div className={`w-2 h-2 rounded-full ${
                        analyst.status === 'online' ? 'bg-green-500' :
                        analyst.status === 'busy' ? 'bg-yellow-500' : 'bg-gray-400'
                      }`} />
                      <div className="flex-1 min-w-0">
                        <p className="text-sm font-medium truncate">{analyst.name}</p>
                        <p className="text-xs text-muted-foreground">{analyst.role.replace('_', ' ')}</p>
                      </div>
                      <div className="text-right">
                        <p className="text-sm font-medium">{analyst.metrics.alertsHandledToday}</p>
                        <p className="text-xs text-muted-foreground">alerts today</p>
                      </div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* ==================== ALERTS TAB ==================== */}
        <TabsContent value="alerts" className="space-y-4">
          {/* Filters */}
          <Card>
            <CardContent className="py-4">
              <div className="flex flex-wrap items-center gap-3">
                <div className="flex items-center gap-2">
                  <Filter className="h-4 w-4 text-muted-foreground" />
                  <span className="text-sm font-medium">Filters:</span>
                </div>
                <select 
                  className="px-3 py-1.5 text-sm border rounded-md bg-background"
                  value={selectedSeverity}
                  onChange={(e) => setSelectedSeverity(e.target.value)}
                >
                  <option value="all">All Severities</option>
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                  <option value="info">Info</option>
                </select>
                <select 
                  className="px-3 py-1.5 text-sm border rounded-md bg-background"
                  value={selectedStatus}
                  onChange={(e) => setSelectedStatus(e.target.value)}
                >
                  <option value="all">All Statuses</option>
                  <option value="new">New</option>
                  <option value="in_progress">In Progress</option>
                  <option value="triaged">Triaged</option>
                  <option value="escalated">Escalated</option>
                  <option value="resolved">Resolved</option>
                </select>
                <div className="ml-auto text-sm text-muted-foreground">
                  Showing {alerts.length} alerts
                </div>
              </div>
            </CardContent>
          </Card>

          {/* Alert Queue */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Bell className="h-5 w-5 text-red-500" />
                Alert Triage Queue
              </CardTitle>
              <CardDescription>Prioritized alert handling for security operations</CardDescription>
            </CardHeader>
            <CardContent>
              <ScrollArea className="h-[450px]">
                <div className="space-y-2">
                  {alerts
                    .filter(a => selectedSeverity === 'all' || a.severity === selectedSeverity)
                    .filter(a => selectedStatus === 'all' || a.status === selectedStatus)
                    .map((alert) => (
                    <div key={alert.id} className="border rounded-lg p-4 hover:bg-muted/30 transition-colors">
                      <div className="flex items-start justify-between mb-2">
                        <div className="flex items-center gap-3">
                          <Badge className={`${getSeverityColor(alert.severity)}`}>
                            {alert.severity.toUpperCase()}
                          </Badge>
                          <span className="font-mono text-sm text-muted-foreground">{alert.id}</span>
                        </div>
                        <div className="flex items-center gap-2">
                          <Badge variant="outline" className={getStatusColor(alert.status)}>
                            {alert.status.replace('_', ' ')}
                          </Badge>
                          <Badge variant="outline">{alert.source}</Badge>
                        </div>
                      </div>
                      
                      <h3 className="font-semibold mb-1">{alert.title}</h3>
                      <p className="text-sm text-muted-foreground mb-3 line-clamp-2">
                        MITRE ATT&CK: {alert.mitreTechnique}
                      </p>
                      
                      <div className="flex items-center justify-between text-xs text-muted-foreground">
                        <div className="flex items-center gap-4">
                          <span className="flex items-center gap-1">
                            <Cpu className="h-3 w-3" />{alert.host}
                          </span>
                          <span className="flex items-center gap-1">
                            <Clock className="h-3 w-3" />{new Date(alert.timestamp).toLocaleString()}
                          </span>
                        </div>
                        {alert.assignedTo && (
                          <span className="flex items-center gap-1">
                            <UserCheck className="h-3 w-3" />{alert.assignedTo}
                          </span>
                        )}
                      </div>
                      
                      <div className="flex gap-2 mt-3 pt-3 border-t">
                        <Button size="sm" variant="default" className="text-xs h-7">
                          <CheckCircle className="h-3 w-3 mr-1" />Triage
                        </Button>
                        <Button size="sm" variant="outline" className="text-xs h-7">
                          <ArrowUpRight className="h-3 w-3 mr-1" />Escalate
                        </Button>
                        <Button size="sm" variant="ghost" className="text-xs h-7">
                          <Eye className="h-3 w-3 mr-1" />Details
                        </Button>
                      </div>
                    </div>
                  ))}
                </div>
              </ScrollArea>
            </CardContent>
          </Card>
        </TabsContent>

        {/* ==================== INCIDENTS TAB ==================== */}
        <TabsContent value="incidents" className="space-y-4">
          {/* Incident Stats */}
          <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
            <Card className="p-4">
              <div className="text-center">
                <p className="text-2xl font-bold text-red-600">{incidents.length}</p>
                <p className="text-xs text-muted-foreground">Total Incidents</p>
              </div>
            </Card>
            <Card className="p-4">
              <div className="text-center">
                <p className="text-2xl font-bold text-orange-600">
                  {incidents.filter(i => ['open', 'investigating'].includes(i.status)).length}
                </p>
                <p className="text-xs text-muted-foreground">Investigating</p>
              </div>
            </Card>
            <Card className="p-4">
              <div className="text-center">
                <p className="text-2xl font-bold text-yellow-600">
                  {incidents.filter(i => i.status === 'contained').length}
                </p>
                <p className="text-xs text-muted-foreground">Contained</p>
              </div>
            </Card>
            <Card className="p-4">
              <div className="text-center">
                <p className="text-2xl font-bold text-green-600">
                  {incidents.filter(i => i.status === 'closed').length}
                </p>
                <p className="text-xs text-muted-foreground">Closed</p>
              </div>
            </Card>
            <Card className="p-4">
              <div className="text-center">
                <p className="text-2xl font-bold text-blue-600">
                  {incidents.filter(i => i.mttr).reduce((sum, i) => sum + (i?.mttr || 0), 0) / Math.max(incidents.filter(i => i.mttr).length, 1)?.toFixed(1)}h
                </p>
                <p className="text-xs text-muted-foreground">Avg MTTR</p>
              </div>
            </Card>
          </div>

          {/* Incident List */}
          <Card>
            <CardHeader>
              <div className="flex items-center justify-between">
                <div>
                  <CardTitle className="flex items-center gap-2">
                    <ShieldAlert className="h-5 w-5 text-orange-500" />
                    Incident Manager
                  </CardTitle>
                  <CardDescription>Full incident lifecycle management</CardDescription>
                </div>
                <Button size="sm">
                  <Plus className="h-4 w-4 mr-1" />New Incident
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              <ScrollArea className="h-[400px]">
                <div className="space-y-4">
                  {incidents.map((incident) => (
                    <div key={incident.id} className="border rounded-lg overflow-hidden">
                      {/* Incident Header */}
                      <div className={`p-4 ${
                        incident.severity === 'critical' ? 'bg-red-50 dark:bg-red-950/20' :
                        incident.severity === 'high' ? 'bg-orange-50 dark:bg-orange-950/20' :
                        'bg-muted/30'
                      }`}>
                        <div className="flex items-start justify-between">
                          <div className="flex items-start gap-3">
                            <div className={`p-2 rounded-lg ${
                              incident.severity === 'critical' ? 'bg-red-100 text-red-600' :
                              incident.severity === 'high' ? 'bg-orange-100 text-orange-600' :
                              'bg-blue-100 text-blue-600'
                            }`}>
                              {getIncidentTypeIcon(incident.type)}
                            </div>
                            <div>
                              <div className="flex items-center gap-2">
                                <span className="font-mono text-sm font-semibold">{incident.id}</span>
                                <Badge className={`${getSeverityColor(incident.severity)}`}>
                                  {incident.severity}
                                </Badge>
                                <Badge variant="outline" className={getStatusColor(incident.status)}>
                                  {incident.status}
                                </Badge>
                              </div>
                              <h3 className="font-semibold mt-1">{incident.title}</h3>
                            </div>
                          </div>
                          <div className="text-right text-sm text-muted-foreground">
                            <p>Created: {new Date(incident.createdAt).toLocaleDateString()}</p>
                            {incident.mttr && <p>MTTR: {incident.mttr.toFixed(1)}h</p>}
                          </div>
                        </div>
                      </div>
                      
                      {/* Incident Details */}
                      <div className="p-4 space-y-3">
                        <p className="text-sm text-muted-foreground">{incident.description}</p>
                        
                        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm">
                          <div>
                            <p className="text-muted-foreground text-xs">Assigned To</p>
                            <p className="font-medium">{incident.assignedAnalyst}</p>
                          </div>
                          <div>
                            <p className="text-muted-foreground text-xs">Type</p>
                            <p className="font-medium capitalize">{incident.type.replace('_', ' ')}</p>
                          </div>
                          <div>
                            <p className="text-muted-foreground text-xs">Affected Assets</p>
                            <p className="font-medium">{Math.floor(Math.random() * 10) + 1} systems</p>
                          </div>
                          <div>
                            <p className="text-muted-foreground text-xs">IOCs</p>
                            <p className="font-medium">{Math.floor(Math.random() * 15) + 3} indicators</p>
                          </div>
                        </div>
                        
                        <Separator />
                        
                        <div className="flex gap-2">
                          <Button size="sm" variant="default">
                            <Eye className="h-3 w-3 mr-1" />View Details
                          </Button>
                          <Button size="sm" variant="outline">
                            <Play className="h-3 w-3 mr-1" />Run Playbook
                          </Button>
                          <Button size="sm" variant="outline">
                            <FileText className="h-3 w-3 mr-1" />Update
                          </Button>
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              </ScrollArea>
            </CardContent>
          </Card>
        </TabsContent>

        {/* ==================== SIEM TAB ==================== */}
        <TabsContent value="siem" className="space-y-4">
          <div className="grid lg:grid-cols-3 gap-4">
            {/* Query Interface */}
            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Terminal className="h-5 w-5 text-green-500" />
                  SIEM Event Viewer
                </CardTitle>
                <CardDescription>Log search and security event analysis</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                {/* Search Bar */}
                <div className="flex gap-2">
                  <div className="flex-1 relative">
                    <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                    <input
                      type="text"
                      placeholder="Enter search query... (e.g., event_type: AUTHENTICATION_FAILURE severity: >=4)"
                      className="w-full pl-10 pr-4 py-2 border rounded-md bg-muted/30 font-mono text-sm"
                    />
                  </div>
                  <Button>
                    <Search className="h-4 w-4 mr-1" />Search
                  </Button>
                </div>
                
                {/* Quick Filters */}
                <div className="flex flex-wrap gap-2">
                  {['AUTHENTICATION_FAILURE', 'PROCESS_CREATION', 'NETWORK_CONNECTION', 'FILE_MODIFICATION', 'DNS_QUERY'].map((type) => (
                    <Badge key={type} variant="outline" className="cursor-pointer hover:bg-primary hover:text-primary-foreground transition-colors">
                      {type}
                    </Badge>
                  ))}
                </div>

                {/* Results Table */}
                <div className="border rounded-lg overflow-hidden">
                  <div className="bg-muted/50 px-4 py-2 border-b font-mono text-xs text-muted-foreground">
                    Events • Last 24 hours • Showing recent events
                  </div>
                  <ScrollArea className="h-[300px]">
                    <table className="w-full text-sm">
                      <thead className="bg-muted/30 sticky top-0">
                        <tr>
                          <th className="text-left px-4 py-2 font-medium">Timestamp</th>
                          <th className="text-left px-4 py-2 font-medium">Event Type</th>
                          <th className="text-left px-4 py-2 font-medium">Source IP</th>
                          <th className="text-left px-4 py-2 font-medium">Dest IP</th>
                          <th className="text-left px-4 py-2 font-medium">Sev</th>
                        </tr>
                      </thead>
                      <tbody>
                        {[
                          { time: '15:23:41', type: 'AUTH_FAILURE', src: '192.168.1.100', dst: '10.0.0.10', sev: 4 },
                          { time: '15:22:18', type: 'PROCESS_CREATE', src: '10.0.0.55', dst: '-', sev: 5 },
                          { time: '15:21:05', type: 'NET_CONNECT', src: '10.0.0.55', dst: '45.33.32.156', sev: 3 },
                          { time: '15:20:33', type: 'FILE_MODIFY', src: '10.0.0.55', dst: '-', sev: 5 },
                          { time: '15:19:12', type: 'REG_CHANGE', src: '10.0.0.55', dst: '-', sev: 4 },
                          { time: '15:18:45', type: 'DNS_QUERY', src: '10.0.0.55', dst: '8.8.8.8', sev: 2 },
                          { time: '15:17:22', type: 'KERBEROS_EVT', src: '10.0.0.10', dst: '-', sev: 4 },
                          { time: '15:16:00', type: 'SMB_CONNECT', src: '10.0.0.55', dst: '10.0.0.20', sev: 3 },
                        ].map((event, idx) => (
                          <tr key={idx} className="border-b hover:bg-muted/30 transition-colors">
                            <td className="px-4 py-2 font-mono text-xs">{event.time}</td>
                            <td className="px-4 py-2">
                              <Badge variant="outline" className="text-xs">{event.type}</Badge>
                            </td>
                            <td className="px-4 py-2 font-mono text-xs">{event.src}</td>
                            <td className="px-4 py-2 font-mono text-xs">{event.dst}</td>
                            <td className="px-4 py-2">
                              <span className={`inline-flex items-center justify-center w-6 h-6 rounded-full text-xs font-bold text-white ${
                                event.sev >= 4 ? 'bg-red-500' : event.sev >= 3 ? 'bg-yellow-500' : 'bg-green-500'
                              }`}>
                                {event.sev}
                              </span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </ScrollArea>
                </div>
              </CardContent>
            </Card>

            {/* Event Statistics */}
            <Card>
              <CardHeader>
                <CardTitle className="text-base">Event Statistics</CardTitle>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-3">
                  <div>
                    <div className="flex justify-between text-sm mb-1">
                      <span>Critical (Sev 5)</span>
                      <span className="font-mono">234</span>
                    </div>
                    <Progress value={25} className="h-2" />
                  </div>
                  <div>
                    <div className="flex justify-between text-sm mb-1">
                      <span>High (Sev 4)</span>
                      <span className="font-mono">1,567</span>
                    </div>
                    <Progress value={60} className="h-2" />
                  </div>
                  <div>
                    <div className="flex justify-between text-sm mb-1">
                      <span>Medium (Sev 3)</span>
                      <span className="font-mono">12,456</span>
                    </div>
                    <Progress value={85} className="h-2" />
                  </div>
                  <div>
                    <div className="flex justify-between text-sm mb-1">
                      <span>Low (Sev 1-2)</span>
                      <span className="font-mono">89,234</span>
                    </div>
                    <Progress value={40} className="h-2" />
                  </div>
                </div>
                
                <Separator />
                
                <div className="space-y-2">
                  <h4 className="text-sm font-medium">Top Source IPs</h4>
                  {[
                    { ip: '10.0.0.55', count: 156, label: 'Under Investigation' },
                    { ip: '192.168.1.100', count: 89, label: '' },
                    { ip: '10.0.0.10', count: 67, label: '' },
                    { ip: '172.16.0.25', count: 45, label: '' },
                  ].map((item) => (
                    <div key={item.ip} className="flex items-center justify-between text-sm p-2 rounded bg-muted/30">
                      <div>
                        <span className="font-mono">{item.ip}</span>
                        {item.label && (
                          <Badge variant="destructive" className="ml-2 text-xs">{item.label}</Badge>
                        )}
                      </div>
                      <span className="font-mono text-muted-foreground">{item.count}</span>
                    </div>
                  ))}
                </div>
                
                <Separator />
                
                <div className="text-center p-4 bg-muted/30 rounded-lg">
                  <p className="text-2xl font-bold">12.4M</p>
                  <p className="text-xs text-muted-foreground">Events Ingested Today</p>
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* ==================== THREAT HUNTS TAB ==================== */}
        <TabsContent value="threat-hunts" className="space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-xl font-semibold flex items-center gap-2">
                <Eye className="h-6 w-6 text-purple-500" />
                Threat Hunt Operations
              </h2>
              <p className="text-muted-foreground">Proactive threat hunting workspace</p>
            </div>
            <Button>
              <Plus className="h-4 w-4 mr-1" />New Hunt
            </Button>
          </div>

          {/* Active Hunts */}
          <div className="grid md:grid-cols-2 gap-4">
            {[
              {
                id: 'TH-001',
                name: 'Living Off The Land Detection',
                status: 'active',
                hypothesis: 'Adversaries using LOLBins to evade EDR detection',
                leadHunter: 'James Wilson',
                teamMembers: ['Emily Park', 'Sarah Chen'],
                findings: 23,
                threatsConfirmed: 3,
                tags: ['lolbin', 'defense-evasion'],
              },
              {
                id: 'TH-002',
                name: 'Domain Persistence Mechanisms',
                status: 'completed',
                hypothesis: 'Kerberos-based persistence mechanisms in AD',
                leadHunter: 'Emily Park',
                teamMembers: ['David Kim'],
                findings: 8,
                threatsConfirmed: 2,
                tags: ['active-directory', 'kerberos'],
              },
              {
                id: 'TH-003',
                name: 'Cloud Environment Anomalies',
                status: 'paused',
                hypothesis: 'Compromised credentials or misconfigurations',
                leadHunter: 'Alex Turner',
                teamMembers: ['Sarah Chen'],
                findings: 15,
                threatsConfirmed: 0,
                tags: ['cloud', 'aws', 'azure'],
              },
              {
                id: 'TH-004',
                name: 'Insider Threat Indicators',
                status: 'planning',
                hypothesis: 'Employees exfiltrating data before departure',
                leadHunter: 'David Kim',
                teamMembers: [],
                findings: 0,
                threatsConfirmed: 0,
                tags: ['insider-threat', 'dlp'],
              },
            ].map((hunt) => (
              <Card key={hunt.id} className="overflow-hidden">
                <div className={`h-1 ${
                  hunt.status === 'active' ? 'bg-green-500' :
                  hunt.status === 'completed' ? 'bg-blue-500' :
                  hunt.status === 'paused' ? 'bg-yellow-500' : 'bg-gray-400'
                }`} />
                <CardHeader>
                  <div className="flex items-start justify-between">
                    <div>
                      <div className="flex items-center gap-2 mb-1">
                        <span className="font-mono text-sm text-muted-foreground">{hunt.id}</span>
                        <Badge variant={
                          hunt.status === 'active' ? 'default' :
                          hunt.status === 'completed' ? 'secondary' :
                          'outline'
                        }>
                          {hunt.status === 'active' ? <Play className="h-3 w-3 mr-1" /> :
                           hunt.status === 'paused' ? <Pause className="h-3 w-3 mr-1" /> :
                           <CheckCircle className="h-3 w-3 mr-1" />}
                          {hunt.status}
                        </Badge>
                      </div>
                      <CardTitle className="text-lg">{hunt.name}</CardTitle>
                    </div>
                    <Target className="h-8 w-8 text-muted-foreground" />
                  </div>
                  <CardDescription className="mt-2 italic">
                    &ldquo;{hunt.hypothesis}&rdquo;
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="grid grid-cols-3 gap-4 text-center">
                    <div className="p-2 bg-muted/30 rounded">
                      <p className="text-xl font-bold">{hunt.findings}</p>
                      <p className="text-xs text-muted-foreground">Findings</p>
                    </div>
                    <div className="p-2 bg-muted/30 rounded">
                      <p className="text-xl font-bold text-red-600">{hunt.threatsConfirmed}</p>
                      <p className="text-xs text-muted-foreground">Confirmed</p>
                    </div>
                    <div className="p-2 bg-muted/30 rounded">
                      <p className="text-xl font-bold">{hunt.teamMembers.length + 1}</p>
                      <p className="text-xs text-muted-foreground">Team Size</p>
                    </div>
                  </div>
                  
                  <div className="space-y-2">
                    <p className="text-sm"><span className="text-muted-foreground">Lead:</span> {hunt.leadHunter}</p>
                    {hunt.teamMembers.length > 0 && (
                      <p className="text-sm"><span className="text-muted-foreground">Team:</span> {hunt.teamMembers.join(', ')}</p>
                    )}
                  </div>
                  
                  <div className="flex flex-wrap gap-1">
                    {hunt.tags.map((tag) => (
                      <Badge key={tag} variant="outline" className="text-xs">{tag}</Badge>
                    ))}
                  </div>
                  
                  <div className="flex gap-2 pt-2">
                    <Button size="sm" variant="default" className="flex-1">
                      {hunt.status === 'active' ? <Pause className="h-3 w-3 mr-1" /> : <Play className="h-3 w-3 mr-1" />}
                      {hunt.status === 'active' ? 'Pause' : 'Resume'}
                    </Button>
                    <Button size="sm" variant="outline" className="flex-1">
                      <Eye className="h-3 w-3 mr-1" />View
                    </Button>
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>

        {/* ==================== MORE TABS (Playbooks, Detections, etc.) ==================== */}
        <TabsContent value="more" className="space-y-4">
          <Tabs defaultValue="playbooks" className="space-y-4">
            <TabsList className="grid grid-cols-4 w-full">
              <TabsTrigger value="playbooks">Playbooks</TabsTrigger>
              <TabsTrigger value="detections">Detections</TabsTrigger>
              <TabsTrigger value="mttr">MTTR</TabsTrigger>
              <TabsTrigger value="reports">Reports</TabsTrigger>
            </TabsList>

            {/* Playbooks Tab */}
            <TabsContent value="playbooks" className="space-y-4">
              <div className="flex items-center justify-between">
                <h3 className="text-lg font-semibold flex items-center gap-2">
                  <Zap className="h-5 w-5 text-yellow-500" />
                  Response Playbook Library
                </h3>
                <Button size="sm">
                  <Plus className="h-4 w-4 mr-1" />Create Playbook
                </Button>
              </div>
              
              <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-4">
                {[
                  { id: 'PB-RANSOMWARE-001', name: 'Ransomware Response', category: 'incident_response', executions: 12, successRate: 91.7, estTime: '4h' },
                  { id: 'PB-PHISHING-001', name: 'Phishing Response', category: 'incident_response', executions: 245, successRate: 98.0, estTime: '1h' },
                  { id: 'PB-DATA-BREACH-001', name: 'Data Breach Response', category: 'incident_response', executions: 5, successRate: 80.0, estTime: '8h' },
                  { id: 'PB-MALWARE-001', name: 'Malware Containment', category: 'containment', executions: 89, successRate: 94.4, estTime: '2h' },
                  { id: 'PB-APT-HUNT-001', name: 'APT Investigation', category: 'threat_hunting', executions: 3, successRate: 66.7, estTime: '48h' },
                ].map((pb) => (
                  <Card key={pb.id} className="hover:shadow-md transition-shadow">
                    <CardHeader className="pb-3">
                      <div className="flex items-start justify-between">
                        <Badge variant="outline" className="text-xs">{pb.category.replace('_', ' ')}</Badge>
                        <div className="flex items-center gap-1 text-green-600">
                          <CheckCircle className="h-4 w-4" />
                          <span className="text-sm font-medium">{pb.successRate}%</span>
                        </div>
                      </div>
                      <CardTitle className="text-base mt-2">{pb.name}</CardTitle>
                      <CardDescription className="font-mono text-xs">{pb.id}</CardDescription>
                    </CardHeader>
                    <CardContent>
                      <div className="flex items-center justify-between text-sm text-muted-foreground mb-3">
                        <span>Executed {pb.executions} times</span>
                        <span>Est. ~{pb.estTime}</span>
                      </div>
                      <Button size="sm" className="w-full">
                        <Play className="h-3 w-3 mr-1" />Execute Playbook
                      </Button>
                    </CardContent>
                  </Card>
                ))}
              </div>
            </TabsContent>

            {/* Detections Tab */}
            <TabsContent value="detections" className="space-y-4">
              <div className="flex items-center justify-between">
                <h3 className="text-lg font-semibold flex items-center gap-2">
                  <ScanLine className="h-5 w-5 text-indigo-500" />
                  Detection Rule Editor
                </h3>
                <Button size="sm">
                  <Plus className="h-4 w-4 mr-1" />Add Rule
                </Button>
              </div>
              
              <Card>
                <CardContent className="p-0">
                  <table className="w-full text-sm">
                    <thead className="bg-muted/50">
                      <tr>
                        <th className="text-left px-4 py-3 font-medium">Rule Name</th>
                        <th className="text-left px-4 py-3 font-medium">Type</th>
                        <th className="text-left px-4 py-3 font-medium">Status</th>
                        <th className="text-left px-4 py-3 font-medium">Severity</th>
                        <th className="text-left px-4 py-3 font-medium">Detections (30d)</th>
                        <th className="text-left px-4 py-3 font-medium">FP Rate</th>
                      </tr>
                    </thead>
                    <tbody>
                      {[
                        { name: 'Suspicious PowerShell Encoding', type: 'sigma', status: 'active', severity: 'high', detections: 147, fpRate: 5.2 },
                        { name: 'LockBit Ransomware Pattern', type: 'yara', status: 'active', severity: 'critical', detections: 3, fpRate: 0.1 },
                        { name: 'SQL Injection Detection', type: 'snort', status: 'active', severity: 'high', detections: 89, fpRate: 2.8 },
                        { name: 'Kerberoasting Activity', type: 'sigma', status: 'active', severity: 'high', detections: 56, fpRate: 8.5 },
                        { name: 'Lateral Movement via SMB', type: 'sigma', status: 'active', severity: 'medium', detections: 234, fpRate: 15.3 },
                        { name: 'WebShell Detection Pattern', type: 'yara', status: 'testing', severity: 'critical', detections: 0, fpRate: 1.2 },
                      ].map((rule, idx) => (
                        <tr key={idx} className="border-t hover:bg-muted/30 transition-colors">
                          <td className="px-4 py-3 font-medium">{rule.name}</td>
                          <td className="px-4 py-3">
                            <Badge variant="outline" className="capitalize">{rule.type}</Badge>
                          </td>
                          <td className="px-4 py-3">
                            <Badge variant={rule.status === 'active' ? 'default' : 'secondary'} className="capitalize">
                              {rule.status}
                            </Badge>
                          </td>
                          <td className="px-4 py-3">
                            <Badge className={`${getSeverityColor(rule.severity)}`}>{rule.severity}</Badge>
                          </td>
                          <td className="px-4 py-3 font-mono">{rule.detections}</td>
                          <td className="px-4 py-3 font-mono">{rule.fpRate}%</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </CardContent>
              </Card>
            </TabsContent>

            {/* MTTR Tab */}
            <TabsContent value="mttr" className="space-y-4">
              <h3 className="text-lg font-semibold flex items-center gap-2">
                <BarChart3 className="h-5 w-5 text-blue-500" />
                MTTR Analytics Dashboard
              </h3>
              
              <div className="grid md:grid-cols-2 lg:grid-cols-4 gap-4">
                <Card className="p-4">
                  <p className="text-sm text-muted-foreground">Average MTTR</p>
                  <p className="text-3xl font-bold text-blue-600">12.4h</p>
                  <div className="flex items-center gap-1 text-green-600 text-sm mt-1">
                    <ArrowDownRight className="h-4 w-4" /> 15% improvement
                  </div>
                </Card>
                <Card className="p-4">
                  <p className="text-sm text-muted-foreground">Target MTTR</p>
                  <p className="text-3xl font-bold">4.0h</p>
                  <p className="text-sm text-muted-foreground mt-1">Industry benchmark</p>
                </Card>
                <Card className="p-4">
                  <p className="text-sm text-muted-foreground">Achievement Rate</p>
                  <p className="text-3xl font-bold text-orange-600">65%</p>
                  <Progress value={65} className="mt-2" />
                </Card>
                <Card className="p-4">
                  <p className="text-sm text-muted-foreground">Median MTTR</p>
                  <p className="text-3xl font-bold">6.5h</p>
                  <p className="text-sm text-muted-foreground mt-1">More representative</p>
                </Card>
              </div>

              <div className="grid md:grid-cols-2 gap-4">
                <Card>
                  <CardHeader>
                    <CardTitle className="text-base">MTTR by Severity</CardTitle>
                  </CardHeader>
                  <CardContent className="space-y-4">
                    {[
                      { severity: 'Critical', avg: 14.2, target: 2, color: 'red' },
                      { severity: 'High', avg: 19.1, target: 8, color: 'orange' },
                      { severity: 'Medium', avg: 4.5, target: 24, color: 'yellow' },
                      { severity: 'Low', avg: 4.5, target: 48, color: 'blue' },
                    ].map((item) => (
                      <div key={item.severity} className="space-y-1">
                        <div className="flex justify-between text-sm">
                          <span className="font-medium">{item.severity}</span>
                          <span>Avg: {item.avg}h / Target: {item.target}h</span>
                        </div>
                        <div className="relative h-3 bg-muted rounded-full overflow-hidden">
                          <div 
                            className={`absolute left-0 top-0 h-full bg-${item.color}-500 rounded-full`}
                            style={{ width: `${Math.min((item.avg / item.target) * 100, 100)}%` }}
                          />
                          <div 
                            className="absolute top-0 h-0.5 bg-gray-800 dark:bg-white w-full"
                            style={{ left: `${(item.target / 20) * 100}%` }}
                          />
                        </div>
                      </div>
                    ))}
                  </CardContent>
                </Card>

                <Card>
                  <CardHeader>
                    <CardTitle className="text-base">Weekly Trend</CardTitle>
                  </CardHeader>
                  <CardContent>
                    <div className="space-y-3">
                      {[
                        { week: 'W49', mttr: 8.2 },
                        { week: 'W50', mttr: 7.5 },
                        { week: 'W51', mttr: 6.8 },
                        { week: 'W52', mttr: 12.4 },
                      ].map((item) => (
                        <div key={item.week} className="flex items-center gap-3">
                          <span className="w-12 text-sm font-medium">{item.week}</span>
                          <div className="flex-1 h-6 bg-muted rounded overflow-hidden">
                            <div 
                              className="h-full bg-blue-500 rounded flex items-center justify-end pr-2"
                              style={{ width: `${(item.mttr / 15) * 100}%` }}
                            >
                              <span className="text-xs text-white font-medium">{item.mttr}h</span>
                            </div>
                          </div>
                        </div>
                      ))}
                    </div>
                    
                    <Separator className="my-4" />
                    
                    <div className="space-y-2">
                      <h4 className="text-sm font-medium">Improvement Actions</h4>
                      {[
                        'Implement automated containment playbooks',
                        'Reduce handoff delays between tiers',
                        'Pre-stage investigation tools',
                        'Establish dedicated IR war room',
                      ].map((action, idx) => (
                        <div key={idx} className="flex items-start gap-2 text-sm">
                          <CheckCircle className="h-4 w-4 text-green-500 mt-0.5 shrink-0" />
                          <span>{action}</span>
                        </div>
                      ))}
                    </div>
                  </CardContent>
                </Card>
              </div>
            </TabsContent>

            {/* Reports Tab */}
            <TabsContent value="reports" className="space-y-4">
              <h3 className="text-lg font-semibold flex items-center gap-2">
                <FileText className="h-5 w-5 text-emerald-500" />
                SOC Performance Reports
              </h3>
              
              <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-4">
                {[
                  { title: 'Daily SOC Report', desc: '24-hour operations summary', icon: BarChart3, date: 'Today' },
                  { title: 'Weekly Metrics', desc: 'KPI and trend analysis', icon: TrendingUp, date: 'This Week' },
                  { title: 'Incident Summary', desc: 'All incidents this period', icon: ShieldAlert, date: 'Dec 2024' },
                  { title: 'Threat Hunt Report', desc: 'Hunt results and findings', icon: Eye, date: 'Q4 2024' },
                  { title: 'Analyst Performance', desc: 'Individual metrics review', icon: Users, date: 'Monthly' },
                  { title: 'Compliance Audit', desc: 'Regulatory compliance status', icon: ShieldCheck, date: 'Annual' },
                ].map((report, idx) => (
                  <Card key={idx} className="hover:shadow-md transition-shadow cursor-pointer">
                    <CardContent className="pt-6">
                      <div className="flex items-start gap-3">
                        <div className="p-2 bg-muted rounded-lg">
                          <report.icon className="h-5 w-5 text-muted-foreground" />
                        </div>
                        <div className="flex-1">
                          <h4 className="font-medium">{report.title}</h4>
                          <p className="text-sm text-muted-foreground">{report.desc}</p>
                          <p className="text-xs text-muted-foreground mt-2">{report.date}</p>
                        </div>
                      </div>
                    </CardContent>
                  </Card>
                ))}
              </div>
              
              {/* Executive Summary Preview */}
              <Card>
                <CardHeader>
                  <CardTitle className="text-base">Executive Summary Preview</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="grid md:grid-cols-4 gap-4">
                    <div className="text-center p-4 bg-red-50 dark:bg-red-950/20 rounded-lg">
                      <p className="text-3xl font-bold text-red-600">3</p>
                      <p className="text-sm text-muted-foreground">Critical Alerts</p>
                    </div>
                    <div className="text-center p-4 bg-orange-50 dark:bg-orange-950/20 rounded-lg">
                      <p className="text-3xl font-bold text-orange-600">4</p>
                      <p className="text-sm text-muted-foreground">Active Incidents</p>
                    </div>
                    <div className="text-center p-4 bg-blue-50 dark:bg-blue-950/20 rounded-lg">
                      <p className="text-3xl font-bold text-blue-600">12.4h</p>
                      <p className="text-sm text-muted-foreground">Avg MTTR</p>
                    </div>
                    <div className="text-center p-4 bg-green-50 dark:bg-green-950/20 rounded-lg">
                      <p className="text-3xl font-bold text-green-600">87%</p>
                      <p className="text-sm text-muted-foreground">Team Utilization</p>
                    </div>
                  </div>
                  
                  <Separator className="my-4" />
                  
                  <div>
                    <h4 className="font-medium mb-2">Key Recommendations</h4>
                    <ul className="space-y-2 text-sm">
                      {[
                        'Increase Tier 1 staffing during night shifts to reduce MTTR',
                        'Review and tune Sigma rules with high false positive rates',
                        'Complete Qualys VDMR integration repair',
                        'Schedule tabletop exercise for ransomware scenario',
                        'Update phishing awareness training based on recent campaigns',
                      ].map((rec, idx) => (
                        <li key={idx} className="flex items-start gap-2">
                          <ChevronRight className="h-4 w-4 text-muted-foreground mt-0.5" />
                          <span>{rec}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                </CardContent>
              </Card>
            </TabsContent>
          </Tabs>
        </TabsContent>
      </Tabs>

      {/* Footer Status Bar */}
      <Card className="bg-muted/30">
        <CardContent className="py-3">
          <div className="flex items-center justify-between text-sm text-muted-foreground">
            <div className="flex items-center gap-4">
              <span className="flex items-center gap-1">
                <Activity className="h-4 w-4 text-green-500" />
                Blue Team Defender v1.0.0
              </span>
              <span>•</span>
              <span>Port: {PORT}</span>
              <span>•</span>
              <span>25+ API Endpoints</span>
            </div>
            <div className="flex items-center gap-4">
              <span>Last updated: {new Date().toLocaleTimeString()}</span>
              <span className="flex items-center gap-1">
                <span className="w-2 h-2 bg-green-500 rounded-full animate-pulse" />
                Connected
              </span>
            </div>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}

// Cloud Icon component
function CloudIcon(props: React.SVGProps<SVGSVGElement>) {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}>
      <path d="M17.5 19H9a7 7 0 1 1 6.71-9h1.79a4.5 4.5 0 1 1 0 9Z"/>
    </svg>
  );
}
