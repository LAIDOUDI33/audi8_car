'use client';

import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Progress } from '@/components/ui/progress';
import { 
  ShieldAlert, Lock, Database, Clock, Play, Pause, Square, FileWarning,
  Upload, Download, AlertTriangle, CheckCircle, BarChart3, Settings,
  History, Target, Eye, Key, Activity, Server, HardDrive, FileText,
  Zap, Users, GraduationCap, TrendingUp, AlertCircle, Info, ChevronDown,
  ChevronRight, RefreshCw, ExternalLink, Terminal, Globe, Cpu, Wifi
} from 'lucide-react';

// Types
interface Simulation {
  id: string;
  status: 'running' | 'completed' | 'stopped' | 'paused';
  scenarioId: string;
  startedAt: string;
  progress: number;
  results?: SimulationResults;
}

interface SimulationResults {
  filesProcessed: number;
  filesEncrypted: number;
  dataEncrypted: string;
  encryptionTime: string;
  systemsAffected: number;
  exfiltratedData?: string;
  ransomNoteCreated: boolean;
  lateralMovementDetected: boolean;
  impactScore: number;
}

interface RansomwareFamily {
  id: string;
  name: string;
  aliases: string[];
  firstSeen: string;
  status: 'active' | 'dormant' | 'disrupted';
  ransomAsService: boolean;
  encryption: {
    algorithm: string;
    keySize: number;
    hybrid: boolean;
  };
  avgRansomDemand: { min: number; max: number; currency: string };
  notableVictims: string[];
  description: string;
}

interface AttackScenario {
  id: string;
  name: string;
  category: string;
  difficulty: string;
  duration: string;
  description: string;
  detectionDifficulty: number;
  estimatedImpact: string;
}

interface BackupSystem {
  id: string;
  name: string;
  type: string;
  vendor: string;
  rpo: string;
  rto: string;
  immutabilitySupport: boolean;
  airGapCapable: boolean;
  lastBackupStatus: string;
  lastBackupTime: string;
  integrityScore: number;
}

const PORT = 3190;

export default function RansomwareSimulatorDashboard() {
  const [activeTab, setActiveTab] = useState('overview');
  const [loading, setLoading] = useState(false);
  const [health, setHealth] = useState<any>(null);
  const [simulations, setSimulations] = useState<Simulation[]>([]);
  const [activeSimulation, setActiveSimulation] = useState<Simulation | null>(null);
  const [families, setFamilies] = useState<RansomwareFamily[]>([]);
  const [selectedFamily, setSelectedFamily] = useState<RansomwareFamily | null>(null);
  const [scenarios, setScenarios] = useState<AttackScenario[]>([]);
  const [backupSystems, setBackupSystems] = useState<BackupSystem[]>([]);
  const [backupStatus, setBackupStatus] = useState<any>(null);
  const [detectionRules, setDetectionRules] = useState<any[]>([]);
  const [dashboardMetrics, setDashboardMetrics] = useState<any>(null);
  const [assessmentReport, setAssessmentReport] = useState<any>(null);
  const [history, setHistory] = useState<any[]>([]);
  const [rtoMetrics, setRtoMetrics] = useState<any>(null);
  const [encryptStats, setEncryptStats] = useState<any>(null);

  // API helper
  const apiCall = useCallback(async (endpoint: string, options?: RequestInit) => {
    try {
      const response = await fetch(`/?XTransformPort=${PORT}${endpoint}`, {
        headers: { 'Content-Type': 'application/json', ...options?.headers },
        ...options
      });
      return await response.json();
    } catch (error) {
      console.error('API call failed:', error);
      return null;
    }
  }, []);

  // Load initial data
  useEffect(() => {
    loadDashboardData();
  }, []);

  const loadDashboardData = async () => {
    setLoading(true);
    const [healthRes, metricsRes, familiesRes, scenariosRes, backupRes, historyRes] = await Promise.all([
      apiCall('/api/health'),
      apiCall('/api/metrics/dashboard'),
      apiCall('/api/ransomware/families'),
      apiCall('/api/scenarios'),
      apiCall('/api/backup/status'),
      apiCall('/api/history')
    ]);
    
    if (healthRes) setHealth(healthRes);
    if (metricsRes) setDashboardMetrics(metricsRes);
    if (familiesRes?.families) setFamilies(familiesRes.families);
    if (scenariosRes?.scenarios) setScenarios(scenariosRes.scenarios);
    if (backupRes) setBackupStatus(backupRes);
    if (backupRes?.systems) setBackupSystems(backupRes.systems);
    if (historyRes?.history) setHistory(historyRes.history);
    setLoading(false);
  };

  // Start simulation
  const startSimulation = async (scenarioId: string, variantId: string) => {
    const result = await apiCall('/api/simulate/start', {
      method: 'POST',
      body: JSON.stringify({ scenarioId, variantId, targetScope: 'department', intensity: 'moderate' })
    });
    
    if (result?.simulationId) {
      const newSim: Simulation = {
        id: result.simulationId,
        status: 'running',
        scenarioId,
        startedAt: new Date().toISOString(),
        progress: 0
      };
      setSimulations(prev => [...prev, newSim]);
      setActiveSimulation(newSim);
      
      // Poll for updates
      pollSimulation(result.simulationId);
    }
  };

  // Poll simulation status
  const pollSimulation = async (simId: string) => {
    const poll = setInterval(async () => {
      const status = await apiCall(`/api/simulate/status/${simId}`);
      if (status) {
        setActiveSimulation(status);
        if (status.status === 'completed' || status.status === 'stopped') {
          clearInterval(poll);
          setSimulations(prev => prev.map(s => s.id === simId ? status : s));
        }
      }
    }, 2000);
    
    // Auto-stop polling after 5 minutes
    setTimeout(() => clearInterval(poll), 300000);
  };

  // Stop simulation
  const stopSimulation = async (simId: string) => {
    await apiCall(`/api/simulate/stop/${simId}`, { method: 'POST' });
    setSimulations(prev => prev.map(s => s.id === simId ? { ...s, status: 'stopped' as const } : s));
  };

  // Test backup
  const testBackup = async (backupId: string) => {
    return await apiCall('/api/backup/test', {
      method: 'POST',
      body: JSON.stringify({ backupId, restorePoint: 'latest', testType: 'full-restoration' })
    });
  };

  // Load family details
  const loadFamilyDetails = async (familyId: string) => {
    const family = await apiCall(`/api/ransomware/families/${familyId}`);
    if (family) setSelectedFamily(family);
  };

  // Run detection test
  const runDetectionTest = async () => {
    return await apiCall('/api/detection/test', {
      method: 'POST',
      body: JSON.stringify({ attackPattern: 'standard-ransomware', stealthLevel: 2 })
    });
  };

  // Get assessment report
  const loadAssessmentReport = async () => {
    const report = await apiCall('/api/report/assessment');
    if (report) setAssessmentReport(report);
  };

  // Get RTO/RPO metrics
  const loadRtoMetrics = async () => {
    const metrics = await apiCall('/api/recovery/time-objectives');
    if (metrics) setRtoMetrics(metrics);
  };

  // Get encryption stats
  const loadEncryptionStats = async () => {
    const stats = await apiCall('/api/encrypt/statistics');
    if (stats) setEncryptStats(stats);
  };

  // Simulate encryption
  const simulateEncryption = async () => {
    return await apiCall('/api/encrypt/simulate', {
      method: 'POST',
      body: JSON.stringify({ targetPath: '/home/user', algorithm: 'AES-256-CBC', speed: 'fast' })
    });
  };

  // Simulate exfiltration
  const simulateExfiltration = async () => {
    return await apiCall('/api/exfiltrate/simulate', {
      method: 'POST',
      body: JSON.stringify({ dataType: 'sensitive-documents', volume: '500MB', method: 'https-tunnel' })
    });
  };

  // Status badge component
  const StatusBadge = ({ status }: { status: string }) => {
    const variants: Record<string, { color: string; icon: React.ReactNode }> = {
      active: { color: 'bg-red-100 text-red-800 border-red-200', icon: <AlertTriangle className="w-3 h-3" /> },
      dormant: { color: 'bg-yellow-100 text-yellow-800 border-yellow-200', icon: <Clock className="w-3 h-3" /> },
      disrupted: { color: 'bg-green-100 text-green-800 border-green-200', icon: <CheckCircle className="w-3 h-3" /> },
      running: { color: 'bg-blue-100 text-blue-800 border-blue-200', icon: <Activity className="w-3 h-3" /> },
      completed: { color: 'bg-green-100 text-green-800 border-green-200', icon: <CheckCircle className="w-3 h-3" /> },
      stopped: { color: 'bg-gray-100 text-gray-800 border-gray-200', icon: <Square className="w-3 h-3" /> },
      success: { color: 'bg-green-100 text-green-800 border-green-200', icon: <CheckCircle className="w-3 h-3" /> },
      warning: { color: 'bg-yellow-100 text-yellow-800 border-yellow-200', icon: <AlertTriangle className="w-3 h-3" /> },
      failed: { color: 'bg-red-100 text-red-800 border-red-200', icon: <AlertCircle className="w-3 h-3" /> }
    };
    
    const v = variants[status] || variants.stopped;
    return (
      <Badge variant="outline" className={`${v.color} flex items-center gap-1`}>
        {v.icon}
        {status.toUpperCase()}
      </Badge>
    );
  };

  // Difficulty badge
  const DifficultyBadge = ({ level }: { level: string }) => {
    const colors: Record<string, string> = {
      easy: 'bg-green-100 text-green-800',
      medium: 'bg-yellow-100 text-yellow-800',
      hard: 'bg-orange-100 text-orange-800',
      expert: 'bg-red-100 text-red-800'
    };
    return <Badge className={colors[level] || colors.medium}>{level}</Badge>;
  };

  return (
    <div className="min-h-screen bg-background p-4 md:p-6">
      {/* Header */}
      <div className="mb-6">
        <div className="flex items-center gap-3 mb-2">
          <div className="p-2 bg-red-100 rounded-lg">
            <ShieldAlert className="w-8 h-8 text-red-600" />
          </div>
          <div>
            <h1 className="text-3xl font-bold">Ransomware Simulator</h1>
            <p className="text-muted-foreground">Enterprise Attack Simulation & Disaster Recovery Platform</p>
          </div>
        </div>
        
        {/* Quick Stats */}
        {dashboardMetrics && (
          <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-6 gap-4 mt-4">
            <Card className="p-4">
              <div className="flex items-center gap-2">
                <Target className="w-5 h-5 text-blue-500" />
                <div>
                  <p className="text-xs text-muted-foreground">Simulations</p>
                  <p className="text-xl font-bold">{dashboardMetrics.overview.totalSimulations}</p>
                </div>
              </div>
            </Card>
            <Card className="p-4">
              <div className="flex items-center gap-2">
                <Activity className="w-5 h-5 text-orange-500" />
                <div>
                  <p className="text-xs text-muted-foreground">Active</p>
                  <p className="text-xl font-bold">{dashboardMetrics.overview.activeSimulations}</p>
                </div>
              </div>
            </Card>
            <Card className="p-4">
              <div className="flex items-center gap-2">
                <ShieldAlert className="w-5 h-5 text-red-500" />
                <div>
                  <p className="text-xs text-muted-foreground">Families</p>
                  <p className="text-xl font-bold">{dashboardMetrics.quickStats.familiesTracked}</p>
                </div>
              </div>
            </Card>
            <Card className="p-4">
              <div className="flex items-center gap-2">
                <Database className="w-5 h-5 text-green-500" />
                <div>
                  <p className="text-xs text-muted-foreground">Backup Health</p>
                  <p className="text-xl font-bold">{dashboardMetrics.overview.backupHealth}%</p>
                </div>
              </div>
            </Card>
            <Card className="p-4">
              <div className="flex items-center gap-2">
                <Eye className="w-5 h-5 text-purple-500" />
                <div>
                  <p className="text-xs text-muted-foreground">Detection Rate</p>
                  <p className="text-xl font-bold">{dashboardMetrics.overview.detectionRate}</p>
                </div>
              </div>
            </Card>
            <Card className="p-4">
              <div className="flex items-center gap-2">
                <BarChart3 className="w-5 h-5 text-cyan-500" />
                <div>
                  <p className="text-xs text-muted-foreground">Avg Impact</p>
                  <p className="text-xl font-bold">{dashboardMetrics.overview.avgImpactScore}</p>
                </div>
              </div>
            </Card>
          </div>
        )}
      </div>

      {/* Main Content */}
      <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-4">
        <TabsList className="grid w-full grid-cols-4 lg:grid-cols-12 auto-rows-auto">
          <TabsTrigger value="overview" className="col-span-1"><ShieldAlert className="w-4 h-4 mr-1" />Overview</TabsTrigger>
          <TabsTrigger value="simulate" className="col-span-1"><Play className="w-4 h-4 mr-1" />Simulate</TabsTrigger>
          <TabsTrigger value="families" className="col-span-1"><Lock className="w-4 h-4 mr-1" />Families</TabsTrigger>
          <TabsTrigger value="scenarios" className="col-span-1"><Target className="w-4 h-4 mr-1" />Scenarios</TabsTrigger>
          <TabsTrigger value="backup" className="col-span-1"><HardDrive className="w-4 h-4 mr-1" />Backup</TabsTrigger>
          <TabsTrigger value="recovery" className="col-span-1"><Server className="w-4 h-4 mr-1" />DR Plans</TabsTrigger>
          <TabsTrigger value="encryption" className="col-span-1"><Key className="w-4 h-4 mr-1" />Encrypt</TabsTrigger>
          <TabsTrigger value="exfiltrate" className="col-span-1"><Upload className="w-4 h-4 mr-1" />Exfil</TabsTrigger>
          <TabsTrigger value="detection" className="col-span-1"><Eye className="w-4 h-4 mr-1" />Detect</TabsTrigger>
          <TabsTrigger value="reports" className="col-span-1"><FileText className="w-4 h-4 mr-1" />Reports</TabsTrigger>
          <TabsTrigger value="training" className="col-span-1"><GraduationCap className="w-4 h-4 mr-1" />Training</TabsTrigger>
          <TabsTrigger value="history" className="col-span-1"><History className="w-4 h-4 mr-1" />History</TabsTrigger>
        </TabsList>

        {/* OVERVIEW TAB */}
        <TabsContent value="overview" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Active Simulation */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Activity className="w-5 h-5" />
                  Active Simulation
                </CardTitle>
              </CardHeader>
              <CardContent>
                {activeSimulation ? (
                  <div className="space-y-4">
                    <div className="flex justify-between items-center">
                      <span className="font-mono text-sm">{activeSimulation.id}</span>
                      <StatusBadge status={activeSimulation.status} />
                    </div>
                    <Progress value={activeSimulation.progress} className="h-3" />
                    <p className="text-sm text-muted-foreground text-center">
                      {activeSimulation.progress}% Complete
                    </p>
                    {activeSimulation.results && (
                      <div className="mt-4 p-3 bg-muted rounded-lg space-y-2">
                        <p><strong>Files Processed:</strong> {activeSimulation.results.filesProcessed.toLocaleString()}</p>
                        <p><strong>Files Encrypted:</strong> {activeSimulation.results.filesEncrypted.toLocaleString()}</p>
                        <p><strong>Systems Affected:</strong> {activeSimulation.results.systemsAffected}</p>
                        <p><strong>Impact Score:</strong> {activeSimulation.results.impactScore}/100</p>
                      </div>
                    )}
                    {activeSimulation.status === 'running' && (
                      <Button 
                        variant="destructive" 
                        size="sm"
                        onClick={() => stopSimulation(activeSimulation.id)}
                        className="w-full"
                      >
                        <Square className="w-4 h-4 mr-2" />Stop Simulation
                      </Button>
                    )}
                  </div>
                ) : (
                  <div className="text-center py-8 text-muted-foreground">
                    <Play className="w-12 h-12 mx-auto mb-4 opacity-50" />
                    <p>No active simulations</p>
                    <Button 
                      className="mt-4" 
                      onClick={() => setActiveTab('simulate')}
                    >
                      Start New Simulation
                    </Button>
                  </div>
                )}
              </CardContent>
            </Card>

            {/* Threat Landscape */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Globe className="w-5 h-5" />
                  Threat Landscape
                </CardTitle>
              </CardHeader>
              <CardContent>
                {dashboardMetrics?.threatLandscape && (
                  <div className="space-y-4">
                    <div>
                      <h4 className="font-semibold mb-2">Top Ransomware Families</h4>
                      <div className="space-y-2">
                        {dashboardMetrics.threatLandscape.topFamilies.map((fam: any, idx: number) => (
                          <div key={idx} className="flex items-center justify-between p-2 bg-muted rounded">
                            <span className="font-medium">{fam.name}</span>
                            <div className="flex items-center gap-2">
                              <StatusBadge status={fam.status} />
                              <Badge variant="outline">{fam.activityIndex}</Badge>
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                    
                    <div>
                      <h4 className="font-semibold mb-2">Attack Vectors</h4>
                      <div className="space-y-2">
                        {dashboardMetrics.threatLandscape.trendingVectors.map((v: any, idx: number) => (
                          <div key={idx} className="flex items-center gap-2">
                            <span className="w-24 text-sm">{v.vector}</span>
                            <Progress value={v.percentage} className="flex-1 h-2" />
                            <span className="text-sm w-10 text-right">{v.percentage}%</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  </div>
                )}
              </CardContent>
            </Card>

            {/* Backup Status Summary */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Database className="w-5 h-5" />
                  Backup Systems Overview
                </CardTitle>
              </CardHeader>
              <CardContent>
                {backupStatus && (
                  <div className="space-y-4">
                    <div className="grid grid-cols-4 gap-2 text-center">
                      <div className="p-2 bg-blue-50 rounded">
                        <p className="text-2xl font-bold text-blue-600">{backupStatus.totalSystems}</p>
                        <p className="text-xs text-muted-foreground">Total</p>
                      </div>
                      <div className="p-2 bg-green-50 rounded">
                        <p className="text-2xl font-bold text-green-600">{backupStatus.healthySystems}</p>
                        <p className="text-xs text-muted-foreground">Healthy</p>
                      </div>
                      <div className="p-2 bg-yellow-50 rounded">
                        <p className="text-2xl font-bold text-yellow-600">{backupStatus.warningSystems}</p>
                        <p className="text-xs text-muted-foreground">Warning</p>
                      </div>
                      <div className="p-2 bg-red-50 rounded">
                        <p className="text-2xl font-bold text-red-600">{backupStatus.failedSystems}</p>
                        <p className="text-xs text-muted-foreground">Failed</p>
                      </div>
                    </div>
                    
                    <div className="space-y-2 max-h-48 overflow-y-auto">
                      {backupSystems.slice(0, 4).map(sys => (
                        <div key={sys.id} className="flex items-center justify-between p-2 border rounded">
                          <div>
                            <p className="font-medium text-sm">{sys.name}</p>
                            <p className="text-xs text-muted-foreground">{sys.vendor}</p>
                          </div>
                          <div className="text-right">
                            <StatusBadge status={sys.lastBackupStatus} />
                            <p className="text-xs mt-1">{sys.integrityScore}% integrity</p>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </CardContent>
            </Card>

            {/* Recent Activity */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Clock className="w-5 h-5" />
                  Recent Activity
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-2 max-h-64 overflow-y-auto">
                  {dashboardMetrics?.recentActivity?.map((activity: any, idx: number) => (
                    <div key={idx} className="flex items-center gap-3 p-2 hover:bg-muted rounded">
                      <FileWarning className={`w-4 h-4 ${activity.status === 'completed' ? 'text-green-500' : 'text-blue-500'}`} />
                      <div className="flex-1 min-w-0">
                        <p className="text-sm truncate">{activity.scenario || activity.variant}</p>
                        <p className="text-xs text-muted-foreground">{new Date(activity.date).toLocaleDateString()}</p>
                      </div>
                      {activity.impactScore && (
                        <Badge variant={activity.impactScore > 80 ? 'destructive' : 'secondary'}>
                          {activity.impactScore}
                        </Badge>
                      )}
                    </div>
                  ))}
                  {!dashboardMetrics?.recentActivity?.length && (
                    <p className="text-center text-muted-foreground py-4">No recent activity</p>
                  )}
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* SIMULATE TAB */}
        <TabsContent value="simulate" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Start New Simulation */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Zap className="w-5 h-5" />
                  Start New Simulation
                </CardTitle>
                <CardDescription>Configure and launch a ransomware attack simulation</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div>
                  <label className="text-sm font-medium mb-2 block">Select Attack Scenario</label>
                  <select 
                    id="scenario-select"
                    className="w-full p-2 border rounded-md bg-background"
                  >
                    <option value="">Choose a scenario...</option>
                    {scenarios.map(s => (
                      <option key={s.id} value={s.id}>{s.name} ({s.difficulty})</option>
                    ))}
                  </select>
                </div>
                
                <div>
                  <label className="text-sm font-medium mb-2 block">Select Ransomware Variant</label>
                  <select 
                    id="variant-select"
                    className="w-full p-2 border rounded-md bg-background"
                  >
                    <option value="">Choose a variant...</option>
                    {families.map(f => (
                      <option key={f.id} value={f.id}>{f.name} ({f.status})</option>
                    ))}
                  </select>
                </div>
                
                <div>
                  <label className="text-sm font-medium mb-2 block">Target Scope</label>
                  <select className="w-full p-2 border rounded-md bg-background">
                    <option value="workstation">Single Workstation</option>
                    <option value="department">Department</option>
                    <option value="segment">Network Segment</option>
                    <option value="enterprise">Full Enterprise</option>
                  </select>
                </div>
                
                <div>
                  <label className="text-sm font-medium mb-2 block">Intensity Level</label>
                  <select className="w-full p-2 border rounded-md bg-background">
                    <option value="low">Low - Basic Detection Testing</option>
                    <option value="moderate" selected>Moderate - Standard Assessment</option>
                    <option value="high">High - Stress Test Controls</option>
                    <option value="stealthy">Stealthy - Evasion Testing</option>
                  </select>
                </div>
                
                <Button 
                  className="w-full" 
                  size="lg"
                  onClick={() => {
                    const scenarioEl = document.getElementById('scenario-select') as HTMLSelectElement;
                    const variantEl = document.getElementById('variant-select') as HTMLSelectElement;
                    startSimulation(
                      scenarioEl?.value || 'phishing-email',
                      variantEl?.value || 'lockbit'
                    );
                  }}
                >
                  <Play className="w-5 h-5 mr-2" />
                  Launch Simulation
                </Button>
                
                <div className="p-3 bg-yellow-50 border border-yellow-200 rounded-lg">
                  <p className="text-sm text-yellow-800 flex items-start gap-2">
                    <Info className="w-4 h-4 mt-0.5 shrink-0" />
                    This is a SAFE simulation. No actual files will be encrypted or modified.
                  </p>
                </div>
              </CardContent>
            </Card>

            {/* Running Simulations */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Terminal className="w-5 h-5" />
                  Simulation Console
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-3 max-h-96 overflow-y-auto">
                  {simulations.length > 0 ? (
                    simulations.map(sim => (
                      <div key={sim.id} className="p-3 border rounded-lg">
                        <div className="flex justify-between items-start mb-2">
                          <code className="text-xs bg-muted px-2 py-1 rounded">{sim.id}</code>
                          <StatusBadge status={sim.status} />
                        </div>
                        <Progress value={sim.progress} className="h-2 mb-2" />
                        <div className="flex justify-between text-xs text-muted-foreground">
                          <span>Started: {new Date(sim.startedAt).toLocaleTimeString()}</span>
                          <span>{sim.progress}% complete</span>
                        </div>
                        {sim.status === 'running' && (
                          <Button 
                            size="sm" 
                            variant="outline" 
                            className="mt-2"
                            onClick={() => stopSimulation(sim.id)}
                          >
                            <Square className="w-3 h-3 mr-1" /> Stop
                          </Button>
                        )}
                      </div>
                    ))
                  ) : (
                    <div className="text-center py-8 text-muted-foreground">
                      <Terminal className="w-10 h-10 mx-auto mb-2 opacity-50" />
                      <p>No simulations running</p>
                    </div>
                  )}
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* FAMILIES TAB */}
        <TabsContent value="families" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            {/* Family List */}
            <Card className="lg:col-span-1">
              <CardHeader>
                <CardTitle>Ransomware Families</CardTitle>
                <CardDescription>{families.length} known families tracked</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-2 max-h-[600px] overflow-y-auto">
                  {families.map(family => (
                    <button
                      key={family.id}
                      onClick={() => loadFamilyDetails(family.id)}
                      className={`w-full text-left p-3 border rounded-lg transition-colors ${
                        selectedFamily?.id === family.id ? 'border-primary bg-primary/5' : 'hover:bg-muted'
                      }`}
                    >
                      <div className="flex justify-between items-start">
                        <div>
                          <p className="font-semibold">{family.name}</p>
                          <p className="text-xs text-muted-foreground">{family.firstSeen}</p>
                        </div>
                        <StatusBadge status={family.status} />
                      </div>
                      {family.ransomAsService && (
                        <Badge variant="secondary" className="mt-2 text-xs">RaaS</Badge>
                      )}
                    </button>
                  ))}
                </div>
              </CardContent>
            </Card>

            {/* Family Details */}
            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Lock className="w-5 h-5" />
                  {selectedFamily?.name || 'Select a Family'}
                </CardTitle>
              </CardHeader>
              <CardContent>
                {selectedFamily ? (
                  <div className="space-y-6">
                    {/* Description */}
                    <div>
                      <h4 className="font-semibold mb-2">Overview</h4>
                      <p className="text-sm text-muted-foreground">{selectedFamily.description}</p>
                    </div>

                    {/* Key Facts */}
                    <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                      <div className="p-3 bg-muted rounded-lg text-center">
                        <p className="text-2xl font-bold">${(selectedFamily.avgRansomDemand.min / 1000).toFixed(0)}K-${(selectedFamily.avgRansomDemand.max / 1000000).toFixed(1)}M</p>
                        <p className="text-xs text-muted-foreground">Avg Ransom</p>
                      </div>
                      <div className="p-3 bg-muted rounded-lg text-center">
                        <p className="text-2xl font-bold">{selectedFamily.encryption.keySize}</p>
                        <p className="text-xs text-muted-foreground">Key Size (bits)</p>
                      </div>
                      <div className="p-3 bg-muted rounded-lg text-center">
                        <p className="text-2xl font-bold">{selectedFamily.notableVictims.length}</p>
                        <p className="text-xs text-muted-foreground">Notable Victims</p>
                      </div>
                      <div className="p-3 bg-muted rounded-lg text-center">
                        <p className="text-2xl font-bold">{selectedFamily.aliases.length}</p>
                        <p className="text-xs text-muted-foreground">Aliases</p>
                      </div>
                    </div>

                    {/* Aliases */}
                    <div>
                      <h4 className="font-semibold mb-2">Also Known As</h4>
                      <div className="flex flex-wrap gap-2">
                        {selectedFamily.aliases.map(alias => (
                          <Badge key={alias} variant="outline">{alias}</Badge>
                        ))}
                      </div>
                    </div>

                    {/* Notable Victims */}
                    <div>
                      <h4 className="font-semibold mb-2">Notable Victims</h4>
                      <div className="flex flex-wrap gap-2">
                        {selectedFamily.notableVictims.map(victim => (
                          <Badge key={victim} variant="secondary">{victim}</Badge>
                        ))}
                      </div>
                    </div>

                    {/* Encryption Details */}
                    <div>
                      <h4 className="font-semibold mb-2">Encryption</h4>
                      <div className="p-3 bg-muted rounded-lg font-mono text-sm">
                        Algorithm: {selectedFamily.encryption.algorithm}<br/>
                        Hybrid: {selectedFamily.encryption.hybrid ? 'Yes' : 'No'}<br/>
                        Key Size: {selectedFamily.encryption.keySize} bits
                      </div>
                    </div>
                  </div>
                ) : (
                  <div className="text-center py-12 text-muted-foreground">
                    <Lock className="w-16 h-16 mx-auto mb-4 opacity-30" />
                    <p>Select a ransomware family to view details</p>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* SCENARIOS TAB */}
        <TabsContent value="scenarios" className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
            {scenarios.map(scenario => (
              <Card key={scenario.id} className="hover:shadow-lg transition-shadow">
                <CardHeader className="pb-3">
                  <div className="flex justify-between items-start">
                    <CardTitle className="text-lg">{scenario.name}</CardTitle>
                    <DifficultyBadge level={scenario.difficulty} />
                  </div>
                  <CardDescription>{scenario.description}</CardDescription>
                </CardHeader>
                <CardContent className="space-y-3">
                  <div className="flex items-center gap-4 text-sm">
                    <span className="flex items-center gap-1">
                      <Clock className="w-4 h-4" />{scenario.duration}
                    </span>
                    <Badge variant="outline">{scenario.category.replace('-', ' ')}</Badge>
                  </div>
                  
                  <div>
                    <p className="text-sm font-medium mb-1">Detection Difficulty</p>
                    <div className="flex items-center gap-2">
                      <Progress value={scenario.detectionDifficulty * 10} className="flex-1 h-2" />
                      <span className="text-sm">{scenario.detectionDifficulty}/10</span>
                    </div>
                  </div>
                  
                  <div>
                    <p className="text-sm font-medium mb-1">Estimated Impact</p>
                    <StatusBadge status={scenario.estimatedImpact} />
                  </div>
                  
                  <Button 
                    className="w-full" 
                    variant="outline"
                    onClick={() => startSimulation(scenario.id, 'lockbit')}
                  >
                    <Play className="w-4 h-4 mr-2" />Run Scenario
                  </Button>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>

        {/* BACKUP TAB */}
        <TabsContent value="backup" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Backup Systems List */}
            <Card>
              <CardHeader>
                <div className="flex justify-between items-center">
                  <CardTitle className="flex items-center gap-2">
                    <HardDrive className="w-5 h-5" />
                    Backup Systems
                  </CardTitle>
                  <Button size="sm" variant="outline" onClick={() => loadDashboardData()}>
                    <RefreshCw className="w-4 h-4" />
                  </Button>
                </div>
              </CardHeader>
              <CardContent>
                <div className="space-y-3 max-h-[500px] overflow-y-auto">
                  {backupSystems.map(system => (
                    <div key={system.id} className="p-4 border rounded-lg space-y-3">
                      <div className="flex justify-between items-start">
                        <div>
                          <p className="font-semibold">{system.name}</p>
                          <p className="text-sm text-muted-foreground">{system.vendor} • {system.type}</p>
                        </div>
                        <StatusBadge status={system.lastBackupStatus} />
                      </div>
                      
                      <div className="grid grid-cols-2 gap-2 text-sm">
                        <div className="p-2 bg-muted rounded">
                          <p className="text-xs text-muted-foreground">RPO</p>
                          <p className="font-medium">{system.rpo}</p>
                        </div>
                        <div className="p-2 bg-muted rounded">
                          <p className="text-xs text-muted-foreground">RTO</p>
                          <p className="font-medium">{system.rto}</p>
                        </div>
                      </div>
                      
                      <div className="flex items-center gap-4 text-sm">
                        <span className={`flex items-center gap-1 ${system.immutabilitySupport ? 'text-green-600' : 'text-red-600'}`}>
                          <CheckCircle className="w-4 h-4" />Immutability
                        </span>
                        <span className={`flex items-center gap-1 ${system.airGapCapable ? 'text-green-600' : 'text-red-600'}`}>
                          <Wifi className="w-4 h-4" />Air Gap
                        </span>
                      </div>
                      
                      <div>
                        <p className="text-xs text-muted-foreground mb-1">Integrity Score</p>
                        <Progress value={system.integrityScore} className="h-2" />
                      </div>
                      
                      <Button 
                        size="sm" 
                        variant="outline" 
                        className="w-full"
                        onClick={() => testBackup(system.id)}
                      >
                        <Play className="w-4 h-4 mr-2" />Test Restoration
                      </Button>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>

            {/* Backup Verification */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <CheckCircle className="w-5 h-5" />
                  Verify Backups
                </CardTitle>
                <CardDescription>Run integrity verification on backup systems</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="p-4 bg-muted rounded-lg">
                  <h4 className="font-semibold mb-2">Quick Verification Options</h4>
                  <div className="space-y-2">
                    <label className="flex items-center gap-2 p-2 bg-background rounded cursor-pointer">
                      <input type="checkbox" defaultChecked />
                      <span>Checksum Validation</span>
                    </label>
                    <label className="flex items-center gap-2 p-2 bg-background rounded cursor-pointer">
                      <input type="checkbox" />
                      <span>Deep Scan (Slower)</span>
                    </label>
                    <label className="flex items-center gap-2 p-2 bg-background rounded cursor-pointer">
                      <input type="checkbox" defaultChecked />
                      <span>Chain Integrity Check</span>
                    </label>
                  </div>
                </div>
                
                <Button 
                  className="w-full"
                  onClick={async () => {
                    const result = await apiCall('/api/backup/verify', {
                      method: 'POST',
                      body: JSON.stringify({ deepScan: false })
                    });
                    alert(JSON.stringify(result, null, 2));
                  }}
                >
                  <ShieldAlert className="w-4 h-4 mr-2" />Run Verification
                </Button>
                
                <div className="p-3 bg-blue-50 border border-blue-200 rounded-lg">
                  <p className="text-sm text-blue-800 flex items-start gap-2">
                    <Info className="w-4 h-4 mt-0.5 shrink-0" />
                    Regular verification ensures backups are recoverable when needed most.
                  </p>
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* RECOVERY TAB */}
        <TabsContent value="recovery" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* DR Plans */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Server className="w-5 h-5" />
                  Disaster Recovery Plans
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-3">
                  {[
                    { id: 'dr-plan-primary', name: 'Primary DR Plan', version: '3.2', result: 'passed', rto: '4 hours' },
                    { id: 'dr-plan-cloud', name: 'Cloud Failover Plan', version: '2.1', result: 'partial', rto: '2 hours' },
                    { id: 'dr-plan-workstation', name: 'Workstation Recovery', version: '1.5', result: 'passed', rto: '8 hours' }
                  ].map(plan => (
                    <div key={plan.id} className="p-4 border rounded-lg">
                      <div className="flex justify-between items-start mb-2">
                        <div>
                          <p className="font-semibold">{plan.name}</p>
                          <p className="text-sm text-muted-foreground">Version {plan.version}</p>
                        </div>
                        <StatusBadge status={plan.result} />
                      </div>
                      <div className="flex items-center gap-4 text-sm">
                        <span>RTO Target: {plan.rto}</span>
                      </div>
                      <Button 
                        size="sm" 
                        variant="outline" 
                        className="mt-3"
                        onClick={async () => {
                          const result = await apiCall('/api/recovery/execute', {
                            method: 'POST',
                            body: JSON.stringify({ planId: plan.id, simulateOnly: true })
                          });
                          alert(JSON.stringify(result, null, 2));
                        }}
                      >
                        <Play className="w-4 h-4 mr-2" />Execute (Simulated)
                      </Button>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>

            {/* RTO/RPO Metrics */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Clock className="w-5 h-5" />
                  RTO/RPO Metrics
                </CardTitle>
                <CardDescription>Recovery time and point objectives tracking</CardDescription>
              </CardHeader>
              <CardContent>
                <Button 
                  variant="outline" 
                  size="sm" 
                  className="mb-4"
                  onClick={loadRtoMetrics}
                >
                  <RefreshCw className="w-4 h-4 mr-2" />Load Metrics
                </Button>
                
                {rtoMetrics ? (
                  <div className="space-y-4">
                    <div className="grid grid-cols-2 gap-4">
                      <div className="p-4 bg-blue-50 rounded-lg">
                        <p className="text-sm text-blue-600 font-medium">Actual RTO</p>
                        <p className="text-3xl font-bold text-blue-700">{rtoMetrics.currentMetrics.actualRTO.value}</p>
                        <p className="text-xs text-blue-500">Target: {rtoMetrics.currentMetrics.actualRTO.target}</p>
                        <Progress value={rtoMetrics.currentMetrics.actualRTO.percentage} className="mt-2 h-2" />
                      </div>
                      <div className="p-4 bg-green-50 rounded-lg">
                        <p className="text-sm text-green-600 font-medium">Actual RPO</p>
                        <p className="text-3xl font-bold text-green-700">{rtoMetrics.currentMetrics.actualRPO.value}</p>
                        <p className="text-xs text-green-500">Target: {rtoMetrics.currentMetrics.actualRPO.target}</p>
                        <Progress value={rtoMetrics.currentMetrics.actualRPO.percentage} className="mt-2 h-2" />
                      </div>
                    </div>
                    
                    <div>
                      <h4 className="font-semibold mb-2">Recent Drills</h4>
                      <div className="space-y-2">
                        {rtoMetrics.drillHistory?.map((drill: any, idx: number) => (
                          <div key={idx} className="flex justify-between items-center p-2 bg-muted rounded text-sm">
                            <span>{drill.date}</span>
                            <div className="flex items-center gap-2">
                              <Badge variant="outline">{drill.type}</Badge>
                              <StatusBadge status={drill.result} />
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  </div>
                ) : (
                  <div className="text-center py-8 text-muted-foreground">
                    <Clock className="w-12 h-12 mx-auto mb-4 opacity-50" />
                    <p>Click load metrics to view RTO/RPO data</p>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* ENCRYPTION TAB */}
        <TabsContent value="encryption" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Key className="w-5 h-5" />
                  Encryption Simulator
                </CardTitle>
                <CardDescription>Safe simulation of file encryption behavior</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div>
                  <label className="text-sm font-medium mb-2 block">Target Path</label>
                  <input 
                    type="text" 
                    defaultValue="/home/user/documents"
                    className="w-full p-2 border rounded-md bg-background font-mono"
                  />
                </div>
                
                <div>
                  <label className="text-sm font-medium mb-2 block">Algorithm</label>
                  <select className="w-full p-2 border rounded-md bg-background">
                    <option>AES-256-CBC</option>
                    <option>ChaCha20</option>
                    <option>RSA-2048 + AES</option>
                    <option>Custom Hybrid</option>
                  </select>
                </div>
                
                <div>
                  <label className="text-sm font-medium mb-2 block">Speed</label>
                  <select className="w-full p-2 border rounded-md bg-background">
                    <option value="fast">Fast (Demo)</option>
                    <option value="normal">Normal</option>
                    <option value="slow">Slow (Realistic)</option>
                  </select>
                </div>
                
                <Button 
                  className="w-full"
                  onClick={async () => {
                    const result = await simulateEncryption();
                    alert(JSON.stringify(result, null, 2));
                  }}
                >
                  <Key className="w-4 h-4 mr-2" />Simulate Encryption
                </Button>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <BarChart3 className="w-5 h-5" />
                  Encryption Statistics
                </CardTitle>
              </CardHeader>
              <CardContent>
                <Button 
                  variant="outline" 
                  size="sm" 
                  className="mb-4"
                  onClick={loadEncryptionStats}
                >
                  <RefreshCw className="w-4 h-4 mr-2" />Load Statistics
                </Button>
                
                {encryptStats ? (
                  <div className="space-y-4">
                    <div className="grid grid-cols-2 gap-4">
                      <div className="p-3 bg-muted rounded text-center">
                        <p className="text-2xl font-bold">{(encryptStats.totalSimulationsRun).toLocaleString()}</p>
                        <p className="text-xs text-muted-foreground">Total Simulations</p>
                      </div>
                      <div className="p-3 bg-muted rounded text-center">
                        <p className="text-2xl font-bold">{(encryptStats.totalFilesSimulated / 1000000).toFixed(1)}M</p>
                        <p className="text-xs text-muted-foreground">Files Simulated</p>
                      </div>
                    </div>
                    
                    <div>
                      <h4 className="font-semibold mb-2">Common Target Extensions</h4>
                      <div className="space-y-2">
                        {encryptStats.commonTargetExtensions.slice(0, 6).map((ext: any, idx: number) => (
                          <div key={idx} className="flex items-center gap-2">
                            <span className="w-14 text-sm font-mono">{ext.extension}</span>
                            <Progress value={ext.percentage} className="flex-1 h-2" />
                            <span className="text-xs w-10">{ext.percentage}%</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  </div>
                ) : (
                  <div className="text-center py-8 text-muted-foreground">
                    <BarChart3 className="w-12 h-12 mx-auto mb-4 opacity-50" />
                    <p>Click load statistics to view data</p>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        <!-- EXFILTRATION TAB -->
        <TabsContent value="exfiltrate" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Upload className="w-5 h-5" />
                Data Exfiltration Simulator
              </CardTitle>
              <CardDescription>Simulate data theft scenarios used by ransomware groups for double-extortion</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
                <div>
                  <label className="text-sm font-medium mb-2 block">Data Type</label>
                  <select className="w-full p-2 border rounded-md bg-background">
                    <option>sensitive-documents</option>
                    <option>customer-data</option>
                    <option>financial-records</option>
                    <option>intellectual-property</option>
                    <option>credentials</option>
                  </select>
                </div>
                <div>
                  <label className="text-sm font-medium mb-2 block">Volume</label>
                  <select className="w-full p-2 border rounded-md bg-background">
                    <option>100MB</option>
                    <option selected>500MB</option>
                    <option>1GB</option>
                    <option>5GB+</option>
                  </select>
                </div>
                <div>
                  <label className="text-sm font-medium mb-2 block">Method</label>
                  <select className="w-full p-2 border rounded-md bg-background">
                    <option>https-tunnel</option>
                    <option>dns-exfil</option>
                <option>icmp-tunnel</option>
                    <option>cloud-storage</option>
                  </select>
                </div>
                <div className="flex items-end">
                  <Button 
                    className="w-full"
                    onClick={async () => {
                      const result = await simulateExfiltration();
                      alert(JSON.stringify(result, null, 2));
                    }}
                  >
                    <Upload className="w-4 h-4 mr-2" />Simulate
                  </Button>
                </div>
              </div>
              
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
                <Card className="p-4">
                  <Download className="w-8 h-8 text-blue-500 mx-auto mb-2" />
                  <h4 className="font-semibold text-center">HTTPS Tunnel</h4>
                  <p className="text-sm text-muted-foreground text-center">Encrypted traffic to external server</p>
                </Card>
                <Card className="p-4">
                  <Globe className="w-8 h-8 text-green-500 mx-auto mb-2" />
                  <h4 className="font-semibold text-center">DNS Exfil</h4>
                  <p className="text-sm text-muted-foreground text-center">Data encoded in DNS queries</p>
                </Card>
                <Card className="p-4">
                  <Wifi className="w-8 h-8 text-purple-500 mx-auto mb-2" />
                  <h4 className="font-semibold text-center">ICMP Tunnel</h4>
                  <p className="text-sm text-muted-foreground text-center">Hidden in ping packets</p>
                </Card>
                <Card className="p-4">
                  <Server className="w-8 h-8 text-orange-500 mx-auto mb-2" />
                  <h4 className="font-semibold text-center">Cloud Storage</h4>
                  <p className="text-sm text-muted-foreground text-center">Upload to legitimate services</p>
                </Card>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* DETECTION TAB */}
        <TabsContent value="detection" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Detection Rules */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Eye className="w-5 h-5" />
                  Detection Rules Library
                </CardTitle>
                <CardDescription>Security controls for detecting ransomware activity</CardDescription>
              </CardHeader>
              <CardContent>
                <Button 
                  variant="outline" 
                  size="sm" 
                  className="mb-4"
                  onClick={async () => {
                    const rules = await apiCall('/api/detection/rules');
                    if (rules?.rules) setDetectionRules(rules.rules);
                  }}
                >
                  <RefreshCw className="w-4 h-4 mr-2" />Load Rules
                </Button>
                
                <div className="space-y-2 max-h-[400px] overflow-y-auto">
                  {(detectionRules.length > 0 ? detectionRules : [
                    { id: 'rule-001', name: 'Mass File Encryption Detection', severity: 'critical', type: 'behavioral', mitreId: 'T1486' },
                    { id: 'rule-002', name: 'Backup Deletion Attempt', severity: 'critical', type: 'behavioral', mitreId: 'T1490' },
                    { id: 'rule-003', name: 'Ransom Note Creation', severity: 'high', type: 'signature', mitreId: 'T1486' },
                    { id: 'rule-004', name: 'Suspicious PowerShell Encoding', severity: 'high', type: 'behavioral', mitreId: 'T1059.001' },
                    { id: 'rule-005', name: 'ML-Based Ransomware Behavior', severity: 'critical', type: 'ml-based', mitreId: 'T1486,T1490' }
                  ]).map(rule => (
                    <div key={rule.id} className="p-3 border rounded-lg">
                      <div className="flex justify-between items-start">
                        <div>
                          <p className="font-medium text-sm">{rule.name}</p>
                          <p className="text-xs text-muted-foreground">{rule.mitreId} • {rule.type}</p>
                        </div>
                        <Badge variant={rule.severity === 'critical' ? 'destructive' : 'secondary'}>
                          {rule.severity}
                        </Badge>
                      </div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>

            {/* Detection Test */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Target className="w-5 h-5" />
                  Test Detection Capabilities
                </CardTitle>
                <CardDescription>Run simulated attacks against your detection rules</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div>
                  <label className="text-sm font-medium mb-2 block">Attack Pattern</label>
                  <select className="w-full p-2 border rounded-md bg-background">
                    <option>standard-ransomware</option>
                    <option>stealthy-encryption</option>
                    <option>living-off-land</option>
                    <option>memory-only</option>
                  </select>
                </div>
                
                <div>
                  <label className="text-sm font-medium mb-2 block">Stealth Level (0-5)</label>
                  <input 
                    type="range" 
                    min="0" 
                    max="5" 
                    defaultValue="2"
                    className="w-full"
                  />
                  <div className="flex justify-between text-xs text-muted-foreground">
                    <span>Obvious</span>
                    <span>Very Stealthy</span>
                  </div>
                </div>
                
                <Button 
                  className="w-full"
                  onClick={async () => {
                    const result = await runDetectionTest();
                    alert(JSON.stringify(result, null, 2));
                  }}
                >
                  <ShieldAlert className="w-4 h-4 mr-2" />Run Detection Test
                </Button>
                
                <div className="p-3 bg-muted rounded-lg">
                  <h4 className="font-semibold text-sm mb-2">Expected Coverage</h4>
                  <div className="space-y-1 text-sm">
                    <div className="flex justify-between">
                      <span>Behavioral Rules</span>
                      <span>85%+ detection</span>
                    </div>
                    <div className="flex justify-between">
                      <span>Signature Rules</span>
                      <span>70%+ detection</span>
                    </div>
                    <div className="flex justify-between">
                      <span>ML-Based Rules</span>
                      <span>95%+ detection</span>
                    </div>
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* REPORTS TAB */}
        <TabsContent value="reports" className="space-y-4">
          <Card>
            <CardHeader>
              <div className="flex justify-between items-center">
                <CardTitle className="flex items-center gap-2">
                  <FileText className="w-5 h-5" />
                  Readiness Assessment Report
                </CardTitle>
                <Button onClick={loadAssessmentReport}>
                  <RefreshCw className="w-4 h-4 mr-2" />Generate Report
                </Button>
              </div>
              <CardDescription>Comprehensive assessment of your ransomware readiness posture</CardDescription>
            </CardHeader>
            <CardContent>
              {assessmentReport ? (
                <div className="space-y-6">
                  {/* Executive Summary */}
                  <div className="p-4 bg-gradient-to-r from-blue-50 to-indigo-50 rounded-lg">
                    <div className="flex items-center justify-between mb-4">
                      <h3 className="text-xl font-bold">Executive Summary</h3>
                      <div className="text-right">
                        <p className="text-3xl font-bold">{assessmentReport.executiveSummary.overallScore}/100</p>
                        <Badge variant="outline" className="mt-1">{assessmentReport.executiveSummary.rating}</Badge>
                      </div>
                    </div>
                    
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      <div>
                        <h4 className="font-semibold mb-2 text-red-700">Critical Recommendations</h4>
                        <ul className="space-y-1">
                          {assessmentReport.executiveSummary.criticalRecommendations.map((rec: string, idx: number) => (
                            <li key={idx} className="flex items-start gap-2 text-sm">
                              <AlertTriangle className="w-4 h-4 text-red-500 mt-0.5 shrink-0" />
                              {rec}
                            </li>
                          ))}
                        </ul>
                      </div>
                      <div>
                        <h4 className="font-semibold mb-2 text-blue-700">Key Findings</h4>
                        <ul className="space-y-1">
                          {assessmentReport.executiveSummary.keyFindings.map((finding: string, idx: number) => (
                            <li key={idx} className="flex items-start gap-2 text-sm">
                              <Info className="w-4 h-4 text-blue-500 mt-0.5 shrink-0" />
                              {finding}
                            </li>
                          ))}
                        </ul>
                      </div>
                    </div>
                  </div>
                  
                  {/* Section Scores */}
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                    {Object.entries(assessmentReport.sections).map(([key, section]: [string, any]) => (
                      <div key={key} className="p-4 border rounded-lg text-center">
                        <p className="text-3xl font-bold">{section.score}/100</p>
                        <p className="text-sm font-medium capitalize">{key.replace('Assessment', '')}</p>
                        <div className="mt-2 space-y-1">
                          {section.findings.filter((f: any) => f.status !== 'pass').slice(0, 2).map((f: any, idx: number) => (
                            <p key={idx} className={`text-xs ${f.status === 'fail' ? 'text-red-600' : 'text-yellow-600'}`}>
                              {f.item.substring(0, 25)}...
                            </p>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              ) : (
                <div className="text-center py-12 text-muted-foreground">
                  <FileText className="w-16 h-16 mx-auto mb-4 opacity-30" />
                  <p>Click &quot;Generate Report&quot; to create an assessment</p>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* TRAINING TAB */}
        <TabsContent value="training" className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {[
              { id: 'train-001', title: 'Ransomware Awareness Fundamentals', category: 'awareness', duration: 30, difficulty: 'beginner', completionRate: 94 },
              { id: 'train-002', title: 'Technical Incident Response', category: 'incident-response', duration: 120, difficulty: 'advanced', completionRate: 67 },
              { id: 'train-003', title: 'Executive Ransomware Briefing', category: 'executive', duration: 45, difficulty: 'intermediate', completionRate: 82 },
              { id: 'train-004', title: 'Backup & Recovery Best Practices', category: 'technical', duration: 60, difficulty: 'intermediate', completionRate: 76 },
              { id: 'train-005', title: 'Negotiation Do\'s and Don\'ts', category: 'technical', duration: 90, difficulty: 'advanced', completionRate: 54 }
            ].map(module => (
              <Card key={module.id} className="hover:shadow-lg transition-shadow">
                <CardHeader className="pb-3">
                  <div className="flex justify-between items-start">
                    <GraduationCap className="w-8 h-8 text-primary" />
                    <Badge variant="outline">{module.category}</Badge>
                  </div>
                  <CardTitle className="text-base mt-2">{module.title}</CardTitle>
                </CardHeader>
                <CardContent className="space-y-3">
                  <div className="flex items-center gap-4 text-sm text-muted-foreground">
                    <span className="flex items-center gap-1">
                      <Clock className="w-4 h-4" />{module.duration}m
                    </span>
                    <DifficultyBadge level={module.difficulty} />
                  </div>
                  
                  <div>
                    <div className="flex justify-between text-sm mb-1">
                      <span>Completion Rate</span>
                      <span>{module.completionRate}%</span>
                    </div>
                    <Progress value={module.completionRate} className="h-2" />
                  </div>
                  
                  <Button className="w-full" variant="outline">
                    <Play className="w-4 h-4 mr-2" />Start Module
                  </Button>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>

        {/* HISTORY TAB */}
        <TabsContent value="history" className="space-y-4">
          <Card>
            <CardHeader>
              <div className="flex justify-between items-center">
                <CardTitle className="flex items-center gap-2">
                  <History className="w-5 h-5" />
                  Simulation History
                </CardTitle>
                <Button size="sm" variant="outline" onClick={loadDashboardData}>
                  <RefreshCw className="w-4 h-4" />
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="border-b">
                      <th className="text-left p-2">ID</th>
                      <th className="text-left p-2">Scenario</th>
                      <th className="text-left p-2">Variant</th>
                      <th className="text-left p-2">Date</th>
                      <th className="text-left p-2">Status</th>
                      <th className="text-left p-2">Impact</th>
                      <th className="text-left p-2">Files</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(history.length > 0 ? history : Array.from({ length: 8 }, (_, i) => ({
                      id: `SIM-HIST-${i}`,
                      scenarioName: ['Phishing Email', 'RDP Brute Force', 'EternalBlue', 'Supply Chain'][i % 4],
                      variantName: ['LockBit', 'BlackCat', 'Conti', 'Ryuk'][i % 4],
                      status: 'completed',
                      completedAt: new Date(Date.now() - (i + 1) * 86400000).toISOString(),
                      results: { impactScore: Math.floor(Math.random() * 30) + 70, filesEncrypted: Math.floor(Math.random() * 40000) + 5000 }
                    }))).map((entry: any, idx: number) => (
                      <tr key={idx} className="border-b hover:bg-muted/50">
                        <td className="p-2 font-mono text-xs">{entry.id.split('-').slice(-1)[0]}</td>
                        <td className="p-2">{entry.scenarioName}</td>
                        <td className="p-2">{entry.variantName}</td>
                        <td className="p-2 text-xs">{new Date(entry.completedAt || entry.startedAt).toLocaleDateString()}</td>
                        <td className="p-2"><StatusBadge status={entry.status} /></td>
                        <td className="p-2">
                          <Badge variant={entry.results?.impactScore > 80 ? 'destructive' : 'secondary'}>
                            {entry.results?.impactScore || '-'}
                          </Badge>
                        </td>
                        <td className="p-2 text-xs">{entry.results?.filesEncrypted?.toLocaleString() || '-'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}
