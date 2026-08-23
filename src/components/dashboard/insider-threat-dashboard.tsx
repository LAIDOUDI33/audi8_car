'use client';

import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { 
  Users, UserCheck, UserX, AlertTriangle, Eye, Search, Shield, FileText, Mail, Download,
  Clock, TrendingUp, Activity, Lock, Ban, CheckCircle, TriangleAlert, ChevronDown, ChevronUp,
  AlertCircle, Database, Globe, Terminal, Target, Zap, BarChart3, Settings, RefreshCw
} from 'lucide-react';

// Types
interface UserProfile {
  id: string;
  name: string;
  email: string;
  department: string;
  role: string;
  riskScore: number;
  riskLevel: 'critical' | 'high' | 'medium' | 'low';
  status: 'active' | 'suspended' | 'under-investigation' | 'terminated';
  lastActivity: string;
}

interface Alert {
  id: string;
  userId: string;
  userName: string;
  type: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  title: string;
  description: string;
  status: string;
  createdAt: string;
  riskScore: number;
  mitreId?: string;
}

interface Anomaly {
  id: string;
  userId: string;
  userName: string;
  type: string;
  severity: string;
  description: string;
  deviationPercent: number;
  mlConfidence: number;
  category: string;
  detectedAt: string;
}

interface DLPPolicy {
  id: string;
  name: string;
  type: string;
  status: string;
  sensitivity: string;
  violationCount: number;
  lastTriggered?: string;
}

interface DLPViolation {
  id: string;
  policyName: string;
  userName: string;
  fileName: string;
  action: string;
  severity: string;
  status: string;
  timestamp: string;
  riskScore: number;
}

interface ExfiltrationAttempt {
  id: string;
  userName: string;
  method: string;
  dataSize: number;
  destination: string;
  status: string;
  riskScore: number;
  timestamp: string;
}

interface TimelineEvent {
  id: string;
  timestamp: string;
  type: string;
  description: string;
  severity: string;
  riskScore: number;
}

// API helper
const API_BASE = '';

const fetchData = async <T,>(endpoint: string): Promise<T> => {
  try {
    const response = await fetch(`${API_BASE}/api${endpoint}?XTransformPort=3191`);
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    return response.json();
  } catch (error) {
    console.error(`Error fetching ${endpoint}:`, error);
    throw error;
  }
};

// Utility functions
const formatBytes = (bytes: number): string => {
  if (bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(2))} ${sizes[i]}`;
};

const formatTime = (dateStr: string): string => {
  const date = new Date(dateStr);
  return date.toLocaleString();
};

const getRiskColor = (score: number): string => {
  if (score >= 80) return 'text-red-600 bg-red-50 border-red-200';
  if (score >= 60) return 'text-orange-600 bg-orange-50 border-orange-200';
  if (score >= 40) return 'text-yellow-600 bg-yellow-50 border-yellow-200';
  return 'text-green-600 bg-green-50 border-green-200';
};

const getSeverityColor = (severity: string): string => {
  switch (severity) {
    case 'critical': return 'bg-red-100 text-red-800 border-red-300';
    case 'high': return 'bg-orange-100 text-orange-800 border-orange-300';
    case 'medium': return 'bg-yellow-100 text-yellow-800 border-yellow-300';
    case 'low': return 'bg-blue-100 text-blue-800 border-blue-300';
    default: return 'bg-gray-100 text-gray-800 border-gray-300';
  }
};

const getStatusIcon = (status: string) => {
  switch (status) {
    case 'active':
    case 'resolved':
      return <CheckCircle className="h-4 w-4 text-green-500" />;
    case 'investigating':
    case 'under-investigation':
      return <Eye className="h-4 w-4 text-blue-500" />;
    case 'open':
      return <AlertTriangle className="h-4 w-4 text-orange-500" />;
    case 'blocked':
    case 'suspended':
    case 'terminated':
      return <Ban className="h-4 w-4 text-red-500" />;
    default:
      return <AlertCircle className="h-4 w-4 text-gray-500" />;
  }
};

// Main Component
export function InsiderThreatDashboard() {
  const [activeTab, setActiveTab] = useState('overview');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  
  // Data states
  const [users, setUsers] = useState<UserProfile[]>([]);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [anomalies, setAnomalies] = useState<Anomaly[]>([]);
  const [dlpPolicies, setDlpPolicies] = useState<DLPPolicy[]>([]);
  const [dlpViolations, setDlpViolations] = useState<DLPViolation[]>([]);
  const [exfiltrationAttempts, setExfiltrationAttempts] = useState<ExfiltrationAttempt[]>([]);
  const [timelineEvents, setTimelineEvents] = useState<TimelineEvent[]>([]);
  const [dashboardMetrics, setDashboardMetrics] = useState<any>(null);

  // Fetch all data
  const fetchAllData = useCallback(async () => {
    setLoading(true);
    setError(null);
    
    try {
      const [
        usersData,
        alertsData,
        anomaliesData,
        policiesData,
        violationsData,
        exfilData,
        timelineData,
        metricsData
      ] = await Promise.all([
        fetchData<any>('/users'),
        fetchData<any>('/alerts'),
        fetchData<any>('/behavior/anomaly'),
        fetchData<any>('/policies/dlp'),
        fetchData<any>('/policies/dlp/violations'),
        fetchData<any>('/data/exfiltration'),
        fetchData<any>('/users/USR-001/timeline'),
        fetchData<any>('/dashboard/metrics')
      ]);

      setUsers(usersData.users || []);
      setAlerts(alertsData.alerts || []);
      setAnomalies(anomaliesData.results?.anomalies || anomaliesData.anomalies || []);
      setDlpPolicies(policiesData.policies || []);
      setDlpViolations(violationsData.violations || []);
      setExfiltrationAttempts(exfilData.attempts || []);
      setTimelineEvents(timelineData.events || []);
      setDashboardMetrics(metricsData);
    } catch (err) {
      setError('Failed to load data. Please ensure the insider-threat service is running.');
      console.error(err);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchAllData();
  }, [fetchAllData]);

  // Loading state
  if (loading && users.length === 0) {
    return (
      <div className="flex items-center justify-center min-h-[400px]">
        <div className="text-center space-y-4">
          <RefreshCw className="h-8 w-8 animate-spin mx-auto text-primary" />
          <p className="text-muted-foreground">Loading Insider Threat Dashboard...</p>
        </div>
      </div>
    );
  }

  // Error state
  if (error && users.length === 0) {
    return (
      <div className="flex items-center justify-center min-h-[400px]">
        <Card className="max-w-md">
          <CardContent className="pt-6 text-center space-y-4">
            <AlertTriangle className="h-12 w-12 text-orange-500 mx-auto" />
            <div>
              <h3 className="font-semibold">Connection Error</h3>
              <p className="text-sm text-muted-foreground">{error}</p>
            </div>
            <Button onClick={fetchAllData} variant="outline" size="sm">
              <RefreshCw className="h-4 w-4 mr-2" />
              Retry Connection
            </Button>
          </CardContent>
        </Card>
      </div>
    );
  }

  return (
    <div className="space-y-6 p-4 md:p-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-3">
            <Shield className="h-8 w-8 text-primary" />
            <div>
              <h1 className="text-2xl md:text-3xl font-bold tracking-tight">
                Insider Threat Detector
              </h1>
              <p className="text-muted-foreground text-sm">
                UEBA & DLP Monitoring System • MITRE ATT&CK Coverage
              </p>
            </div>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <Badge variant="outline" className="gap-1">
            <Activity className="h-3 w-3" />
            Live Monitoring
          </Badge>
          <Button variant="outline" size="sm" onClick={fetchAllData}>
            <RefreshCw className={`h-4 w-4 mr-2 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </Button>
        </div>
      </div>

      {/* Quick Stats */}
      {dashboardMetrics && (
        <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-8 gap-4">
          <StatCard 
            icon={<Users className="h-4 w-4" />} 
            label="Monitored" 
            value={dashboardMetrics.overview.totalUsers?.toLocaleString()} 
            color="blue"
          />
          <StatCard 
            icon={<UserX className="h-4 w-4" />} 
            label="High Risk" 
            value={dashboardMetrics.overview.highRiskUsers} 
            color="red"
          />
          <StatCard 
            icon={<AlertTriangle className="h-4 w-4" />} 
            label="Critical" 
            value={dashboardMetrics.overview.criticalAlerts} 
            color="red"
          />
          <StatCard 
            icon={<Eye className="h-4 w-4" />} 
            label="Investigating" 
            value={dashboardMetrics.overview.openInvestigations} 
            color="orange"
          />
          <StatCard 
            icon={<Lock className="h-4 w-4" />} 
            label="DLP Policies" 
            value={dashboardMetrics.overview.policiesActive} 
            color="purple"
          />
          <StatCard 
            icon={<TriangleAlert className="h-4 w-4" />} 
            label="Violations" 
            value={dashboardMetrics.overview.violationsToday} 
            color="yellow"
          />
          <StatCard 
            icon={<Zap className="h-4 w-4" />} 
            label="Anomalies" 
            value={dashboardMetrics.overview.anomaliesDetected} 
            color="orange"
          />
          <StatCard 
            icon={<CheckCircle className="h-4 w-4" />} 
            label="Active Users" 
            value={dashboardMetrics.overview.activeUsers?.toLocaleString()} 
            color="green"
          />
        </div>
      )}

      {/* Main Content Tabs */}
      <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-6">
        <TabsList className="grid grid-cols-4 lg:grid-cols-7 w-full h-auto flex-wrap">
          <TabsTrigger value="overview" className="gap-1.5 text-xs sm:text-sm">
            <BarChart3 className="h-4 w-4" />
            <span className="hidden sm:inline">Overview</span>
          </TabsTrigger>
          <TabsTrigger value="users" className="gap-1.5 text-xs sm:text-sm">
            <Users className="h-4 w-4" />
            <span className="hidden sm:inline">Users</span>
          </TabsTrigger>
          <TabsTrigger value="alerts" className="gap-1.5 text-xs sm:text-sm">
            <AlertTriangle className="h-4 w-4" />
            <span className="hidden sm:inline">Alerts</span>
          </TabsTrigger>
          <TabsTrigger value="dlp" className="gap-1.5 text-xs sm:text-sm">
            <Shield className="h-4 w-4" />
            <span className="hidden sm:inline">DLP</span>
          </TabsTrigger>
          <TabsTrigger value="anomalies" className="gap-1.5 text-xs sm:text-sm">
            <Activity className="h-4 w-4" />
            <span className="hidden sm:inline">Anomalies</span>
          </TabsTrigger>
          <TabsTrigger value="exfil" className="gap-1.5 text-xs sm:text-sm">
            <Download className="h-4 w-4" />
            <span className="hidden sm:inline">Exfil</span>
          </TabsTrigger>
          <TabsTrigger value="timeline" className="gap-1.5 text-xs sm:text-sm">
            <Clock className="h-4 w-4" />
            <span className="hidden sm:inline">Timeline</span>
          </TabsTrigger>
        </TabsList>

        {/* Overview Tab */}
        <TabsContent value="overview" className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Risk Distribution */}
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-lg flex items-center gap-2">
                  <TrendingUp className="h-5 w-5 text-orange-500" />
                  Risk Overview
                </CardTitle>
                <CardDescription>User risk distribution and trends</CardDescription>
              </CardHeader>
              <CardContent>
                <RiskDistribution users={users} />
                {dashboardMetrics?.topThreatActors && (
                  <div className="mt-6 space-y-3">
                    <h4 className="text-sm font-medium text-muted-foreground">Top Threat Actors</h4>
                    {dashboardMetrics.topThreatActors.slice(0, 5).map((actor: any, idx: number) => (
                      <div key={idx} className="flex items-center justify-between p-2 rounded-md bg-muted/50">
                        <div className="flex items-center gap-3">
                          <span className="text-sm font-medium text-muted-foreground">#{idx + 1}</span>
                          <div>
                            <p className="text-sm font-medium">{actor.name}</p>
                            <p className="text-xs text-muted-foreground">{actor.department}</p>
                          </div>
                        </div>
                        <div className="text-right">
                          <Badge className={getRiskColor(actor.riskScore)}>
                            {actor.riskScore}
                          </Badge>
                          <p className="text-xs text-muted-foreground mt-1">{actor.alerts} alerts</p>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>

            {/* Recent Alerts */}
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-lg flex items-center gap-2">
                  <AlertTriangle className="h-5 w-5 text-red-500" />
                  Critical Alerts
                </CardTitle>
                <CardDescription>Most recent high-priority alerts</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-3 max-h-[350px] overflow-y-auto">
                  {alerts.slice(0, 6).map((alert) => (
                    <div key={alert.id} className="flex items-start gap-3 p-3 rounded-lg border bg-card hover:bg-muted/30 transition-colors">
                      <div className="mt-0.5">{getStatusIcon(alert.status)}</div>
                      <div className="flex-1 min-w-0">
                        <div className="flex items-center justify-between gap-2">
                          <p className="text-sm font-medium truncate">{alert.title}</p>
                          <Badge className={`${getSeverityColor(alert.severity)} text-xs`}>
                            {alert.severity}
                          </Badge>
                        </div>
                        <p className="text-xs text-muted-foreground mt-1 line-clamp-2">{alert.description}</p>
                        <div className="flex items-center gap-3 mt-2 text-xs text-muted-foreground">
                          <span>{alert.userName}</span>
                          {alert.mitreId && (
                            <Badge variant="outline" className="text-xs px-1.5 py-0">
                              {alert.mitreId}
                            </Badge>
                          )}
                          <span>{formatTime(alert.createdAt)}</span>
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>

            {/* Threat Types */}
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-lg flex items-center gap-2">
                  <Target className="h-5 w-5 text-purple-500" />
                  Threat Categories
                </CardTitle>
                <CardDescription>Distribution of detected threat types</CardDescription>
              </CardHeader>
              <CardContent>
                {dashboardMetrics?.threatTypes && (
                  <div className="space-y-3">
                    {dashboardMetrics.threatTypes.map((type: any, idx: number) => (
                      <div key={idx} className="space-y-1">
                        <div className="flex justify-between text-sm">
                          <span>{type.type}</span>
                          <span className="text-muted-foreground">{type.count} ({type.percentage}%)</span>
                        </div>
                        <div className="h-2 bg-muted rounded-full overflow-hidden">
                          <div 
                            className="h-full rounded-full transition-all duration-500"
                            style={{ 
                              width: `${type.percentage}%`,
                              backgroundColor: type.percentage > 20 ? '#ef4444' : type.percentage > 15 ? '#f97316' : '#eab308'
                            }}
                          />
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>

            {/* System Health */}
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-lg flex items-center gap-2">
                  <Activity className="h-5 w-5 text-green-500" />
                  System Health
                </CardTitle>
                <CardDescription>UEBA/DLP system performance metrics</CardDescription>
              </CardHeader>
              <CardContent>
                {dashboardMetrics?.systemHealth && (
                  <div className="grid grid-cols-2 gap-4">
                    <MetricItem 
                      label="ML Model Accuracy" 
                      value={`${dashboardMetrics.systemHealth.mlModelAccuracy}%`} 
                      status="good"
                    />
                    <MetricItem 
                      label="API Latency" 
                      value={`${dashboardMetrics.systemHealth.apiLatency}ms`} 
                      status="good"
                    />
                    <MetricItem 
                      label="Uptime" 
                      value={`${dashboardMetrics.systemHealth.uptime}%`} 
                      status="good"
                    />
                    <MetricItem 
                      label="Data Processed" 
                      value={formatBytes(dashboardMetrics.systemHealth.dataProcessedToday)} 
                      status="info"
                    />
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* Users Tab */}
        <TabsContent value="users" className="space-y-6">
          <UserBehaviorPanel users={users} />
        </TabsContent>

        {/* Alerts Tab */}
        <TabsContent value="alerts" className="space-y-6">
          <AlertManagementPanel alerts={alerts} />
        </TabsContent>

        {/* DLP Tab */}
        <TabsContent value="dlp" className="space-y-6">
          <DLPPolicyCenter 
            policies={dlpPolicies} 
            violations={dlpViolations} 
          />
        </TabsContent>

        {/* Anomalies Tab */}
        <TabsContent value="anomalies" className="space-y-6">
          <AnomalyDetectionPanel anomalies={anomalies} />
        </TabsContent>

        {/* Exfiltration Tab */}
        <TabsContent value="exfil" className="space-y-6">
          <ExfiltrationMonitor attempts={exfiltrationAttempts} />
        </TabsContent>

        {/* Timeline Tab */}
        <TabsContent value="timeline" className="space-y-6">
          <ActivityTimeline events={timelineEvents} />
        </TabsContent>
      </Tabs>
    </div>
  );
}

// Sub-components

function StatCard({ icon, label, value, color }: { icon: React.ReactNode; label: string; value: number | string; color: string }) {
  const colors: Record<string, string> = {
    blue: 'border-blue-200 bg-blue-50',
    red: 'border-red-200 bg-red-50',
    orange: 'border-orange-200 bg-orange-50',
    purple: 'border-purple-200 bg-purple-50',
    yellow: 'border-yellow-200 bg-yellow-50',
    green: 'border-green-200 bg-green-50'
  };

  return (
    <Card className={`border ${colors[color] || colors.blue}`}>
      <CardContent className="p-3 flex flex-col items-center text-center">
        <div className="text-muted-foreground mb-1">{icon}</div>
        <p className="text-xl font-bold">{value}</p>
        <p className="text-xs text-muted-foreground">{label}</p>
      </CardContent>
    </Card>
  );
}

function MetricItem({ label, value, status }: { label: string; value: string; status: 'good' | 'warning' | 'info' }) {
  const statusColors = {
    good: 'text-green-600',
    warning: 'text-yellow-600',
    info: 'text-blue-600'
  };

  return (
    <div className="p-3 rounded-lg bg-muted/50">
      <p className="text-xs text-muted-foreground">{label}</p>
      <p className={`text-lg font-semibold ${statusColors[status]}`}>{value}</p>
    </div>
  );
}

function RiskDistribution({ users }: { users: UserProfile[] }) {
  const distribution = {
    critical: users.filter(u => u.riskLevel === 'critical').length,
    high: users.filter(u => u.riskLevel === 'high').length,
    medium: users.filter(u => u.riskLevel === 'medium').length,
    low: users.filter(u => u.riskLevel === 'low').length
  };
  const total = users.length;

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-4 gap-2">
        {Object.entries(distribution).map(([level, count]) => (
          <div key={level} className={`p-3 rounded-lg text-center border ${
            level === 'critical' ? 'bg-red-50 border-red-200' :
            level === 'high' ? 'bg-orange-50 border-orange-200' :
            level === 'medium' ? 'bg-yellow-50 border-yellow-200' :
            'bg-green-50 border-green-200'
          }`}>
            <p className="text-2xl font-bold">{count}</p>
            <p className="text-xs capitalize text-muted-foreground">{level}</p>
          </div>
        ))}
      </div>
      
      {/* Visual bar */}
      <div className="h-4 bg-muted rounded-full overflow-hidden flex">
        {distribution.critical > 0 && (
          <div 
            className="bg-red-500 transition-all" 
            style={{ width: `${(distribution.critical / total) * 100}%` }}
            title={`Critical: ${distribution.critical}`}
          />
        )}
        {distribution.high > 0 && (
          <div 
            className="bg-orange-500 transition-all" 
            style={{ width: `${(distribution.high / total) * 100}%` }}
            title={`High: ${distribution.high}`}
          />
        )}
        {distribution.medium > 0 && (
          <div 
            className="bg-yellow-500 transition-all" 
            style={{ width: `${(distribution.medium / total) * 100}%` }}
            title={`Medium: ${distribution.medium}`}
          />
        )}
        {distribution.low > 0 && (
          <div 
            className="bg-green-500 transition-all" 
            style={{ width: `${(distribution.low / total) * 100}%` }}
            title={`Low: ${distribution.low}`}
          />
        )}
      </div>
    </div>
  );
}

function UserBehaviorPanel({ users }: { users: UserProfile[] }) {
  const [selectedUser, setSelectedUser] = useState<UserProfile | null>(null);
  const [searchTerm, setSearchTerm] = useState('');

  const filteredUsers = users.filter(u => 
    u.name.toLowerCase().includes(searchTerm.toLowerCase()) ||
    u.email.toLowerCase().includes(searchTerm.toLowerCase()) ||
    u.department.toLowerCase().includes(searchTerm.toLowerCase())
  );

  const sortedUsers = [...filteredUsers].sort((a, b) => b.riskScore - a.riskScore);

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
      {/* User List */}
      <Card className="lg:col-span-1">
        <CardHeader className="pb-3">
          <CardTitle className="text-lg flex items-center gap-2">
            <Users className="h-5 w-5" />
            Monitored Users
          </CardTitle>
          <div className="relative">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
            <Input 
              placeholder="Search users..." 
              className="pl-9"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
            />
          </div>
        </CardHeader>
        <CardContent>
          <div className="space-y-2 max-h-[500px] overflow-y-auto">
            {sortedUsers.map(user => (
              <div 
                key={user.id}
                className={`p-3 rounded-lg border cursor-pointer transition-colors ${
                  selectedUser?.id === user.id ? 'border-primary bg-primary/5' : 'hover:bg-muted/50'
                }`}
                onClick={() => setSelectedUser(user)}
              >
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-3">
                    {user.riskLevel === 'critical' || user.riskLevel === 'high' ? 
                      <UserX className="h-5 w-5 text-red-500" /> :
                      <UserCheck className="h-5 w-5 text-green-500" />
                    }
                    <div>
                      <p className="text-sm font-medium">{user.name}</p>
                      <p className="text-xs text-muted-foreground">{user.department}</p>
                    </div>
                  </div>
                  <Badge className={getRiskColor(user.riskScore)} variant="outline">
                    {user.riskScore}
                  </Badge>
                </div>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      {/* User Details */}
      <Card className="lg:col-span-2">
        <CardHeader className="pb-3">
          {selectedUser ? (
            <>
              <CardTitle className="text-lg flex items-center gap-2">
                {selectedUser.riskLevel === 'critical' ? 
                  <UserX className="h-5 w-5 text-red-500" /> :
                  <UserCheck className="h-5 w-5 text-blue-500" />
                }
                {selectedUser.name}
              </CardTitle>
              <CardDescription>{selectedUser.role} • {selectedUser.department}</CardDescription>
            </>
          ) : (
            <>
              <CardTitle className="text-lg">User Profile</CardTitle>
              <CardDescription>Select a user to view details</CardDescription>
            </>
          )}
        </CardHeader>
        <CardContent>
          {selectedUser ? (
            <div className="space-y-6">
              {/* Risk Score Display */}
              <div className="flex items-center justify-between p-4 rounded-lg bg-gradient-to-r from-red-50 to-orange-50 border">
                <div>
                  <p className="text-sm text-muted-foreground">Current Risk Score</p>
                  <p className="text-4xl font-bold text-red-600">{selectedUser.riskScore}</p>
                </div>
                <div className="text-right">
                  <Badge className={`${getSeverityColor(selectedUser.riskLevel)} text-base px-3 py-1`}>
                    {selectedUser.riskLevel.toUpperCase()}
                  </Badge>
                  <p className="text-xs text-muted-foreground mt-2 capitalize">{selectedUser.status.replace('-', ' ')}</p>
                </div>
              </div>

              {/* Quick Stats Grid */}
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                <MiniStat icon={<Clock className="h-4 w-4" />} label="Last Activity" value={formatTime(selectedUser.lastActivity)} />
                <MiniStat icon={<Terminal className="h-4 w-4" />} label="Logins (24h)" value={String(selectedUser.loginCount24h)} />
                <MiniStat icon={<FileText className="h-4 w-4" />} label="Files (24h)" value={String(selectedUser.filesAccessed24h)} />
                <MiniStat icon={<Download className="h-4 w-4" />} label="Downloaded" value={formatBytes(selectedUser.dataDownloadedMB * 1024 * 1024)} />
              </div>

              {/* Status Info */}
              <div className="grid grid-cols-2 gap-4">
                <div className="p-3 rounded-lg border bg-muted/30">
                  <p className="text-xs text-muted-foreground mb-1">Anomalies Detected</p>
                  <p className="text-2xl font-semibold text-orange-600">{selectedUser.anomalyCount}</p>
                </div>
                <div className="p-3 rounded-lg border bg-muted/30">
                  <p className="text-xs text-muted-foreground mb-1">Baseline Deviation</p>
                  <p className="text-2xl font-semibold text-red-600">{selectedUser.baselineDeviation}%</p>
                </div>
              </div>

              {/* Threat Indicators */}
              <div>
                <h4 className="text-sm font-medium mb-3 flex items-center gap-2">
                  <AlertTriangle className="h-4 w-4 text-orange-500" />
                  Threat Indicators
                </h4>
                <div className="space-y-2">
                  {(selectedUser as any).threatIndicators?.map((indicator: any, idx: number) => (
                    <div key={idx} className="p-3 rounded-lg border bg-card">
                      <div className="flex items-center justify-between mb-1">
                        <Badge className={`${getSeverityColor(indicator.severity)} text-xs`}>
                          {indicator.type.replace('-', ' ').toUpperCase()}
                        </Badge>
                        <span className="text-xs text-muted-foreground">
                          Confidence: {indicator.confidence}%
                        </span>
                      </div>
                      <p className="text-sm">{indicator.description}</p>
                      <p className="text-xs text-muted-foreground mt-1">
                        Detected: {formatTime(indicator.detectedAt)}
                      </p>
                    </div>
                  ))}
                </div>
              </div>

              {/* MITRE ATT&CK Techniques */}
              {(selectedUser as any).mitreTechniques?.length > 0 && (
                <div>
                  <h4 className="text-sm font-medium mb-3 flex items-center gap-2">
                    <Target className="h-4 w-4 text-purple-500" />
                    MITRE ATT&CK Techniques
                  </h4>
                  <div className="space-y-2">
                    {(selectedUser as any).mitreTechniques.map((tech: any, idx: number) => (
                      <div key={idx} className={`p-3 rounded-lg border ${tech.detected ? 'border-red-200 bg-red-50' : 'border-gray-200 bg-gray-50'}`}>
                        <div className="flex items-center gap-2 mb-1">
                          <Badge variant="outline" className="font-mono text-xs">
                            {tech.id}
                          </Badge>
                          <span className="text-sm font-medium">{tech.name}</span>
                          {tech.detected && (
                            <Badge className="bg-red-100 text-red-700 text-xs ml-auto">DETECTED</Badge>
                          )}
                        </div>
                        <p className="text-xs text-muted-foreground">{tech.description}</p>
                        <p className="text-xs text-muted-foreground mt-1">
                          Tactic: {tech.tactic} • Evidence: {tech.evidenceCount} items
                        </p>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          ) : (
            <div className="flex items-center justify-center h-64 text-muted-foreground">
              <div className="text-center">
                <Users className="h-12 w-12 mx-auto mb-3 opacity-50" />
                <p>Select a user to view their behavior profile</p>
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

function MiniStat({ icon, label, value }: { icon: React.ReactNode; label: string; value: string }) {
  return (
    <div className="p-3 rounded-lg border bg-muted/30">
      <div className="flex items-center gap-2 text-muted-foreground mb-1">
        {icon}
        <span className="text-xs">{label}</span>
      </div>
      <p className="text-sm font-medium truncate">{value}</p>
    </div>
  );
}

function AlertManagementPanel({ alerts }: { alerts: Alert[] }) {
  const [filterSeverity, setFilterSeverity] = useState<string>('all');
  const [filterStatus, setFilterStatus] = useState<string>('all');

  const filteredAlerts = alerts.filter(a => {
    if (filterSeverity !== 'all' && a.severity !== filterSeverity) return false;
    if (filterStatus !== 'all' && a.status !== filterStatus) return false;
    return true;
  });

  const handleUpdateStatus = async (alertId: string, newStatus: string) => {
    try {
      await fetch(`/api/alerts/${alertId}/status?XTransformPort=3191`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status: newStatus })
      });
    } catch (error) {
      console.error('Error updating alert:', error);
    }
  };

  const handleInvestigate = async (alertId: string) => {
    try {
      await fetch(`/api/alerts/${alertId}/investigate?XTransformPort=3191`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({})
      });
    } catch (error) {
      console.error('Error starting investigation:', error);
    }
  };

  return (
    <div className="space-y-6">
      {/* Filters */}
      <Card>
        <CardContent className="pt-6">
          <div className="flex flex-wrap gap-4">
            <div className="space-y-1">
              <label className="text-xs text-muted-foreground">Severity</label>
              <select 
                className="text-sm border rounded-md px-3 py-1.5 bg-background"
                value={filterSeverity}
                onChange={(e) => setFilterSeverity(e.target.value)}
              >
                <option value="all">All Severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </div>
            <div className="space-y-1">
              <label className="text-xs text-muted-foreground">Status</label>
              <select 
                className="text-sm border rounded-md px-3 py-1.5 bg-background"
                value={filterStatus}
                onChange={(e) => setFilterStatus(e.target.value)}
              >
                <option value="all">All Statuses</option>
                <option value="open">Open</option>
                <option value="investigating">Investigating</option>
                <option value="resolved">Resolved</option>
                <option value="escalated">Escalated</option>
              </select>
            </div>
            <div className="ml-auto flex items-end gap-2 text-sm text-muted-foreground">
              Showing {filteredAlerts.length} of {alerts.length} alerts
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Alert List */}
      <div className="space-y-4">
        {filteredAlerts.map(alert => (
          <Card key={alert.id} className={`border-l-4 ${
            alert.severity === 'critical' ? 'border-l-red-500' :
            alert.severity === 'high' ? 'border-l-orange-500' :
            alert.severity === 'medium' ? 'border-l-yellow-500' :
            'border-l-blue-500'
          }`}>
            <CardContent className="pt-4">
              <div className="flex flex-col md:flex-row md:items-start justify-between gap-4">
                <div className="flex-1 space-y-2">
                  <div className="flex items-center gap-3 flex-wrap">
                    {getStatusIcon(alert.status)}
                    <h3 className="font-semibold">{alert.title}</h3>
                    <Badge className={`${getSeverityColor(alert.severity)} text-xs`}>
                      {alert.severity}
                    </Badge>
                    <Badge variant="outline" className="text-xs">
                      {alert.type.replace('-', ' ')}
                    </Badge>
                    {alert.mitreId && (
                      <Badge variant="outline" className="font-mono text-xs">
                        {alert.mitreId}
                      </Badge>
                    )}
                  </div>
                  <p className="text-sm text-muted-foreground">{alert.description}</p>
                  <div className="flex items-center gap-4 text-xs text-muted-foreground">
                    <span className="flex items-center gap-1">
                      <Users className="h-3 w-3" /> {alert.userName}
                    </span>
                    <span className="flex items-center gap-1">
                      <Clock className="h-3 w-3" /> {formatTime(alert.createdAt)}
                    </span>
                    <span>Risk Score: <strong className={alert.riskScore > 70 ? 'text-red-600' : ''}>{alert.riskScore}</strong></span>
                  </div>
                </div>
                
                <div className="flex items-center gap-2 shrink-0">
                  {alert.status === 'open' && (
                    <>
                      <Button 
                        size="sm" 
                        variant="outline"
                        onClick={() => handleInvestigate(alert.id)}
                      >
                        <Eye className="h-3 w-3 mr-1" />
                        Investigate
                      </Button>
                      <select 
                        className="text-xs border rounded px-2 py-1 bg-background"
                        onChange={(e) => e.target.value && handleUpdateStatus(alert.id, e.target.value)}
                        defaultValue=""
                      >
                        <option value="" disabled>Update Status</option>
                        <option value="investigating">Investigating</option>
                        <option value="resolved">Resolved</option>
                        <option value="false-positive">False Positive</option>
                        <option value="escalated">Escalate</option>
                      </select>
                    </>
                  )}
                  {alert.status === 'investigating' && (
                    <select 
                      className="text-xs border rounded px-2 py-1 bg-background"
                      onChange={(e) => e.target.value && handleUpdateStatus(alert.id, e.target.value)}
                      defaultValue=""
                    >
                      <option value="" disabled>Update Status</option>
                      <option value="resolved">Resolve</option>
                      <option value="escalated">Escalate</option>
                    </select>
                  )}
                </div>
              </div>
            </CardContent>
          </Card>
        ))}
        
        {filteredAlerts.length === 0 && (
          <Card>
            <CardContent className="py-12 text-center text-muted-foreground">
              <AlertCircle className="h-12 w-12 mx-auto mb-3 opacity-50" />
              <p>No alerts match the current filters</p>
            </CardContent>
          </Card>
        )}
      </div>
    </div>
  );
}

function DLPPolicyCenter({ policies, violations }: { policies: DLPPolicy[]; violations: DLPViolation[] }) {
  const [showViolations, setShowViolations] = useState(false);

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
      {/* Policies */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-lg flex items-center gap-2">
            <Shield className="h-5 w-5 text-purple-500" />
            DLP Policies
          </CardTitle>
          <CardDescription>Data loss prevention rules and configurations</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="space-y-3 max-h-[500px] overflow-y-auto">
            {policies.map(policy => (
              <div key={policy.id} className="p-3 rounded-lg border bg-card">
                <div className="flex items-center justify-between mb-2">
                  <div className="flex items-center gap-2">
                    <Badge className={
                      policy.status === 'active' ? 'bg-green-100 text-green-800' :
                      policy.status === 'draft' ? 'bg-gray-100 text-gray-800' :
                      'bg-red-100 text-red-800'
                    }>
                      {policy.status}
                    </Badge>
                    <span className="font-medium text-sm">{policy.name}</span>
                  </div>
                  <Badge variant="outline" className="text-xs">
                    {policy.sensitivity}
                  </Badge>
                </div>
                <p className="text-xs text-muted-foreground mb-2 line-clamp-2">{policy.description}</p>
                <div className="flex items-center justify-between text-xs text-muted-foreground">
                  <span>Type: {policy.type.replace('-', ' ')}</span>
                  <span className="text-orange-600 font-medium">
                    {policy.violationCount} violations
                  </span>
                </div>
                {policy.lastTriggered && (
                  <p className="text-xs text-muted-foreground mt-1">
                    Last triggered: {formatTime(policy.lastTriggered)}
                  </p>
                )}
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      {/* Violations */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-lg flex items-center gap-2">
            <TriangleAlert className="h-5 w-5 text-orange-500" />
            Policy Violations
          </CardTitle>
          <CardDescription>Recent DLP policy violations detected</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="space-y-3 max-h-[500px] overflow-y-auto">
            {violations.map(violation => (
              <div key={violation.id} className={`p-3 rounded-lg border ${
                violation.status === 'blocked' ? 'border-red-200 bg-red-50' :
                violation.status === 'quarantined' ? 'border-orange-200 bg-orange-50' :
                'border-gray-200'
              }`}>
                <div className="flex items-center justify-between mb-2">
                  <div className="flex items-center gap-2">
                    {violation.status === 'blocked' ? 
                      <Ban className="h-4 w-4 text-red-500" /> :
                      <AlertCircle className="h-4 w-4 text-orange-500" />
                    }
                    <span className="font-medium text-sm truncate max-w-[150px]">{violation.fileName}</span>
                  </div>
                  <Badge className={`${getSeverityColor(violation.severity)} text-xs`}>
                    {violation.severity}
                  </Badge>
                </div>
                <p className="text-xs text-muted-foreground mb-2">
                  <span className="capitalize">{violation.action.replace('-', ' ')}</span> by {violation.userName}
                </p>
                <div className="flex items-center justify-between text-xs">
                  <span className="text-muted-foreground">
                    {formatBytes(violation.fileSize)} → {violation.destination}
                  </span>
                  <Badge variant="outline" className="text-xs capitalize">
                    {violation.status.replace('-', ' ')}
                  </Badge>
                </div>
                <div className="mt-2 pt-2 border-t">
                  <div className="flex items-center justify-between">
                    <span className="text-xs text-muted-foreground">Policy: {violation.policyName}</span>
                    <span className="text-xs font-medium text-red-600">Risk: {violation.riskScore}</span>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}

function AnomalyDetectionPanel({ anomalies }: { anomalies: Anomaly[] }) {
  return (
    <div className="space-y-6">
      {/* Summary Cards */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <Card>
          <CardContent className="pt-4 text-center">
            <p className="text-3xl font-bold text-red-600">{anomalies.filter(a => a.severity === 'critical').length}</p>
            <p className="text-xs text-muted-foreground">Critical</p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-4 text-center">
            <p className="text-3xl font-bold text-orange-600">{anomalies.filter(a => a.severity === 'high').length}</p>
            <p className="text-xs text-muted-foreground">High</p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-4 text-center">
            <p className="text-3xl font-bold text-yellow-600">{anomalies.filter(a => a.severity === 'medium').length}</p>
            <p className="text-xs text-muted-foreground">Medium</p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-4 text-center">
            <p className="text-3xl font-bold text-blue-600">{anomalies.length}</p>
            <p className="text-xs text-muted-foreground">Total Anomalies</p>
          </CardContent>
        </Card>
      </div>

      {/* Anomaly List */}
      <div className="space-y-4">
        {anomalies.map(anomaly => (
          <Card key={anomaly.id} className={`border-l-4 ${
            anomaly.severity === 'critical' ? 'border-l-red-500' :
            anomaly.severity === 'high' ? 'border-l-orange-500' :
            anomaly.severity === 'medium' ? 'border-l-yellow-500' :
            'border-l-blue-500'
          }`}>
            <CardContent className="pt-4">
              <div className="flex flex-col md:flex-row md:items-start justify-between gap-4">
                <div className="flex-1 space-y-3">
                  <div className="flex items-center gap-3 flex-wrap">
                    <Badge className={`${getSeverityColor(anomaly.severity)} text-xs`}>
                      {anomaly.severity}
                    </Badge>
                    <Badge variant="outline" className="text-xs">
                      {anomaly.category}
                    </Badge>
                    <Badge variant="outline" className="text-xs">
                      {anomaly.type.replace('-', ' ')}
                    </Badge>
                  </div>
                  
                  <h3 className="font-semibold">{anomaly.description}</h3>
                  
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm">
                    <div>
                      <p className="text-xs text-muted-foreground">Baseline Value</p>
                      <p className="font-medium">{anomaly.baselineValue}</p>
                    </div>
                    <div>
                      <p className="text-xs text-muted-foreground">Actual Value</p>
                      <p className="font-medium text-red-600">{anomaly.actualValue}</p>
                    </div>
                    <div>
                      <p className="text-xs text-muted-foreground">Deviation</p>
                      <p className="font-medium text-orange-600">
                        {isFinite(anomaly.deviationPercent) ? `${anomaly.deviationPercent}%` : '∞'}
                      </p>
                    </div>
                    <div>
                      <p className="text-xs text-muted-foreground">ML Confidence</p>
                      <p className="font-medium">{anomaly.mlConfidence}%</p>
                    </div>
                  </div>

                  <div className="p-3 rounded bg-muted/50">
                    <p className="text-xs text-muted-foreground"><strong>Risk Impact:</strong> {anomaly.riskImpact}</p>
                  </div>

                  <div className="flex items-center gap-4 text-xs text-muted-foreground">
                    <span className="flex items-center gap-1">
                      <Users className="h-3 w-3" /> {anomaly.userName}
                    </span>
                    <span className="flex items-center gap-1">
                      <Clock className="h-3 w-3" /> {formatTime(anomaly.detectedAt)}
                    </span>
                  </div>
                </div>
              </div>
            </CardContent>
          </Card>
        ))}
      </div>
    </div>
  );
}

function ExfiltrationMonitor({ attempts }: { attempts: ExfiltrationAttempt[] }) {
  const methodIcons: Record<string, React.ReactNode> = {
    'email-attachment': <Mail className="h-4 w-4" />,
    'cloud-upload': <Globe className="h-4 w-4" />,
    'usb-transfer': <Database className="h-4 w-4" />,
    'download': <Download className="h-4 w-4" />,
    'encrypted-archive': <Lock className="h-4 w-4" />,
    'web-upload': <Globe className="h-4 w-4" />
  };

  const totalDataAtRisk = attempts.reduce((sum, a) => sum + a.dataSize, 0);

  return (
    <div className="space-y-6">
      {/* Summary */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <Card>
          <CardContent className="pt-4 text-center">
            <Download className="h-6 w-6 mx-auto text-red-500 mb-2" />
            <p className="text-2xl font-bold">{attempts.length}</p>
            <p className="text-xs text-muted-foreground">Total Attempts</p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-4 text-center">
            <Ban className="h-6 w-6 mx-auto text-green-500 mb-2" />
            <p className="text-2xl font-bold">{attempts.filter(a => a.status === 'blocked').length}</p>
            <p className="text-xs text-muted-foreground">Blocked</p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-4 text-center">
            <Eye className="h-6 w-6 mx-auto text-orange-500 mb-2" />
            <p className="text-2xl font-bold">{attempts.filter(a => a.status === 'detected' || a.status === 'investigating').length}</p>
            <p className="text-xs text-muted-foreground">Under Review</p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-4 text-center">
            <AlertTriangle className="h-6 w-6 mx-auto text-red-500 mb-2" />
            <p className="text-2xl font-bold">{formatBytes(totalDataAtRisk)}</p>
            <p className="text-xs text-muted-foreground">Data at Risk</p>
          </CardContent>
        </Card>
      </div>

      {/* Attempts List */}
      <Card>
        <CardHeader>
          <CardTitle className="text-lg flex items-center gap-2">
            <Download className="h-5 w-5" />
            Exfiltration Attempts
          </CardTitle>
          <CardDescription>Potential data theft incidents requiring review</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="space-y-4">
            {attempts.map(attempt => (
              <div key={attempt.id} className={`p-4 rounded-lg border ${
                attempt.status === 'blocked' ? 'border-green-200 bg-green-50' :
                attempt.status === 'detected' ? 'border-red-200 bg-red-50' :
                'border-orange-200 bg-orange-50'
              }`}>
                <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
                  <div className="flex items-start gap-3">
                    <div className="mt-1 p-2 rounded bg-white">
                      {methodIcons[attempt.method] || <Download className="h-4 w-4" />}
                    </div>
                    <div>
                      <div className="flex items-center gap-2 mb-1">
                        <span className="font-medium">{attempt.userName}</span>
                        <Badge variant="outline" className="text-xs capitalize">
                          {attempt.method.replace('-', ' ')}
                        </Badge>
                        <Badge className={`${
                          attempt.status === 'blocked' ? 'bg-green-100 text-green-800' :
                          attempt.status === 'detected' ? 'bg-red-100 text-red-800' :
                          'bg-orange-100 text-orange-800'
                        } text-xs`}>
                          {attempt.status}
                        </Badge>
                      </div>
                      <p className="text-sm text-muted-foreground">
                        {formatBytes(attempt.dataSize)} → {attempt.destination}
                      </p>
                      <p className="text-xs text-muted-foreground mt-1">
                        {formatTime(attempt.timestamp)}
                      </p>
                    </div>
                  </div>
                  
                  <div className="text-right shrink-0">
                    <p className="text-2xl font-bold text-red-600">{attempt.riskScore}</p>
                    <p className="text-xs text-muted-foreground">Risk Score</p>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}

function ActivityTimeline({ events }: { events: TimelineEvent[] }) {
  const typeIcons: Record<string, React.ReactNode> = {
    'login': <Lock className="h-4 w-4" />,
    'logout': <Lock className="h-4 w-4" />,
    'file-access': <FileText className="h-4 w-4" />,
    'email-sent': <Mail className="h-4 w-4" />,
    'download': <Download className="h-4 w-4" />,
    'upload': <UploadIcon className="h-4 w-4" />,
    'permission-change': <Settings className="h-4 w-4" />,
    'alert-triggered': <AlertTriangle className="h-4 w-4" />
  };

  const typeColors: Record<string, string> = {
    'login': 'bg-blue-100 text-blue-700',
    'logout': 'bg-gray-100 text-gray-700',
    'file-access': 'bg-purple-100 text-purple-700',
    'email-sent': 'bg-cyan-100 text-cyan-700',
    'download': 'bg-orange-100 text-orange-700',
    'upload': 'bg-teal-100 text-teal-700',
    'permission-change': 'bg-indigo-100 text-indigo-700',
    'alert-triggered': 'bg-red-100 text-red-700'
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-lg flex items-center gap-2">
          <Clock className="h-5 w-5" />
          Activity Timeline
        </CardTitle>
        <CardDescription>Chronological view of user activities and events</CardDescription>
      </CardHeader>
      <CardContent>
        <div className="relative">
          {/* Timeline line */}
          <div className="absolute left-6 top-0 bottom-0 w-0.5 bg-border" />
          
          <div className="space-y-6">
            {events.map((event, idx) => (
              <div key={event.id} className="relative flex gap-4">
                {/* Timeline dot */}
                <div className={`relative z-10 w-12 h-12 rounded-full flex items-center justify-center border-2 border-background ${
                  event.severity === 'danger' ? 'bg-red-500' :
                  event.severity === 'warning' ? 'bg-yellow-500' :
                  'bg-blue-500'
                }`}>
                  <span className="text-white">
                    {typeIcons[event.type] || <Activity className="h-4 w-4" />}
                  </span>
                </div>
                
                {/* Event content */}
                <div className={`flex-1 p-4 rounded-lg border ${
                  event.severity === 'danger' ? 'border-red-200 bg-red-50' :
                  event.severity === 'warning' ? 'border-yellow-200 bg-yellow-50' :
                  'border-gray-200 bg-white'
                }`}>
                  <div className="flex items-center gap-2 flex-wrap mb-2">
                    <Badge className={`${typeColors[event.type] || 'bg-gray-100'} text-xs`}>
                      {event.type.replace('-', ' ')}
                    </Badge>
                    {event.severity !== 'info' && (
                      <Badge className={`${getSeverityColor(event.severity === 'danger' ? 'high' : event.severity)} text-xs`}>
                        {event.severity}
                      </Badge>
                    )}
                    <span className="text-xs text-muted-foreground ml-auto">
                      {formatTime(event.timestamp)}
                    </span>
                  </div>
                  <p className="text-sm font-medium">{event.description}</p>
                  {event.riskScore > 50 && (
                    <p className="text-xs text-red-600 mt-2">
                      Risk Score: {event.riskScore}
                    </p>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

// Custom Upload Icon component
function UploadIcon(props: React.SVGProps<SVGSVGElement>) {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}>
      <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
      <polyline points="17 8 12 3 7 8" />
      <line x1="12" y1="3" x2="12" y2="15" />
    </svg>
  );
}

export default InsiderThreatDashboard;
