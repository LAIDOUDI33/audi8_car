'use client';

import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Progress } from '@/components/ui/progress';
import { Separator } from '@/components/ui/separator';
import { ScrollArea } from '@/components/ui/scroll-area';
import {
  GitBranch,
  Network,
  ShieldAlert,
  Lock,
  Server,
  Users,
  ArrowRight,
  Search,
  BarChart3,
  AlertTriangle,
  CheckCircle,
  Zap,
  Eye,
  Download,
  Settings,
  Target,
  Route,
  Puzzle,
  TreePine,
  Activity,
  TrendingUp,
  TrendingDown,
  Clock,
  FileText,
  Play,
  RefreshCw,
  ChevronRight,
  ChevronDown,
  Info
} from 'lucide-react';

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

interface GraphNode {
  id: string;
  name: string;
  type: string;
  criticality: string;
  riskScore: number;
  vulnerabilities: number;
  exposed: boolean;
  position?: { x: number; y: number };
}

interface GraphEdge {
  id: string;
  source: string;
  target: string;
  type: string;
  label: string;
  weight: number;
  exploitability: number;
  cvssScore?: number;
  cveIds?: string[];
}

interface AttackPath {
  id: string;
  name: string;
  description: string;
  nodes: string[];
  edges: string[];
  riskScore: number;
  likelihood: number;
  impact: number;
  status: string;
  category: string;
  mitreTactics: string[];
  remediationSteps: string[];
}

interface Asset {
  id: string;
  name: string;
  type: string;
  ip?: string;
  os?: string;
  criticality: string;
  owner: string;
  riskScore: number;
  vulnerabilities: any[];
}

interface Vulnerability {
  id: string;
  cveId: string;
  title: string;
  severity: string;
  cvssScore: number;
  exploitAvailable: boolean;
  affectedAssets: string[];
  attackPaths?: string[];
}

interface ExploitChain {
  id: string;
  name: string;
  steps: ExploitStep[];
  totalRiskScore: number;
  feasible: boolean;
  feasibilityScore: number;
}

interface ExploitStep {
  order: number;
  targetId: string;
  technique: string;
  cveId?: string;
  description: string;
  successRate: number;
  timeEstimate: string;
}

interface RemediationStep {
  id: string;
  priority: number;
  title: string;
  description: string;
  riskReduction: number;
  effort: string;
  cost: string;
  status: string;
  relatedCVEs: string[];
}

interface Scenario {
  id: string;
  name: string;
  description: string;
  category: string;
  difficulty: string;
  estimatedTime: string;
  mitreCoverage: string[];
}

interface DashboardData {
  riskGauge: { current: number; previous: number; trend: string };
  threatFeed: { activeThreats: number; newThisWeek: number; mitigatedThisMonth: number };
  assetHealth: { total: number; healthy: number; atRisk: number; critical: number };
  vulnerabilityTrends: { critical: number; high: number; patchedThisMonth: number; newThisMonth: number };
  recentActivity: Array<{ event: string; time: string; severity: string }>;
  topAttackedAssets: Array<{ id: string; name: string; riskScore: number; type: string }>;
}

// ============================================================================
// MAIN COMPONENT
// ============================================================================

export default function AttackPathAnalysisDashboard() {
  const [activeTab, setActiveTab] = useState('overview');
  const [loading, setLoading] = useState(true);
  const [dashboardData, setDashboardData] = useState<DashboardData | null>(null);
  const [nodes, setNodes] = useState<GraphNode[]>([]);
  const [edges, setEdges] = useState<GraphEdge[]>([]);
  const [attackPaths, setAttackPaths] = useState<AttackPath[]>([]);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [vulnerabilities, setVulnerabilities] = useState<Vulnerability[]>([]);
  const [exploitChains, setExploitChains] = useState<ExploitChain[]>([]);
  const [remediationSteps, setRemediationSteps] = useState<RemediationStep[]>([]);
  const [scenarios, setScenarios] = useState<Scenario[]>([]);
  const [selectedPath, setSelectedPath] = useState<AttackPath | null>(null);
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);
  const [simulationRunning, setSimulationRunning] = useState(false);
  const [simulationResult, setSimulationResult] = useState<any>(null);

  // API helper
  const apiCall = useCallback(async (endpoint: string) => {
    try {
      const response = await fetch(`/api/attack-path?XTransformPort=3197${endpoint}`);
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      return await response.json();
    } catch (error) {
      console.error(`API call failed for ${endpoint}:`, error);
      return null;
    }
  }, []);

  // Load dashboard data
  useEffect(() => {
    const loadInitialData = async () => {
      setLoading(true);
      
      // Load data in parallel
      const [
        dashData,
        graphData,
        pathsData,
        assetsData,
        vulnsData,
        chainsData,
        remedData,
        scenariosData
      ] = await Promise.all([
        apiCall('/api/dashboard/overview'),
        apiCall('/api/graph/full'),
        apiCall('/api/attacks'),
        apiCall('/api/assets'),
        apiCall('/api/vulnerabilities'),
        apiCall('/api/chains/exploit'),
        apiCall('/api/remediation/steps'),
        apiCall('/api/scenarios/prebuilt')
      ]);

      if (dashData) setDashboardData(dashData);
      if (graphData) {
        setNodes(graphData.nodes || []);
        setEdges(graphData.edges || []);
      }
      if (pathsData) setAttackPaths(pathsData.paths || []);
      if (assetsData) setAssets(assetsData.assets || []);
      if (vulnsData) setVulnerabilities(vulnsData.vulnerabilities || []);
      if (chainsData) setExploitChains(chainsData.chains || []);
      if (remedData) setRemediationSteps(remedData.steps || []);
      if (scenariosData) setScenarios(scenariosData.scenarios || []);
      
      setLoading(false);
    };

    loadInitialData();
  }, [apiCall]);

  // Run simulation
  const runSimulation = async () => {
    setSimulationRunning(true);
    setSimulationResult(null);
    
    const result = await apiCall('/api/attacks/simulate');
    
    if (result) {
      setSimulationResult(result.simulation);
    }
    setSimulationRunning(false);
  };

  // Get severity color
  const getSeverityColor = (severity: string) => {
    switch (severity.toLowerCase()) {
      case 'critical': return 'bg-red-500 text-white';
      case 'high': return 'bg-orange-500 text-white';
      case 'medium': return 'bg-yellow-500 text-black';
      case 'low': return 'bg-blue-500 text-white';
      default: return 'bg-gray-500 text-white';
    }
  };

  // Get risk score color
  const getRiskColor = (score: number) => {
    if (score >= 85) return 'text-red-500';
    if (score >= 70) return 'text-orange-500';
    if (score >= 50) return 'text-yellow-500';
    return 'text-green-500';
  };

  // Get status badge variant
  const getStatusBadge = (status: string) => {
    switch (status.toLowerCase()) {
      case 'active':
        return <Badge variant="destructive" className="gap-1"><AlertTriangle className="w-3 h-3" /> Active</Badge>;
      case 'mitigated':
        return <Badge variant="default" className="gap-1 bg-green-600"><CheckCircle className="w-3 h-3" /> Mitigated</Badge>;
      case 'potential':
        return <Badge variant="secondary" className="gap-1"><Eye className="w-3 h-3" /> Potential</Badge>;
      case 'completed':
        return <Badge variant="default" className="gap-1 bg-green-600"><CheckCircle className="w-3 h-3" /> Completed</Badge>;
      case 'in_progress':
        return <Badge className="gap-1 bg-blue-600 text-white"><RefreshCw className="w-3 h-3" /> In Progress</Badge>;
      case 'pending':
        return <Badge variant="outline" className="gap-1"><Clock className="w-3 h-3" /> Pending</Badge>;
      default:
        return <Badge>{status}</Badge>;
    }
  };

  // Render mini graph visualization
  const renderMiniGraph = (pathNodes: string[], pathEdges: string[] = []) => {
    const pathNodeSet = new Set(pathNodes);
    const pathEdgeSet = new Set(pathEdges);
    
    return (
      <div className="relative w-full h-64 bg-slate-900 rounded-lg overflow-hidden">
        <svg width="100%" height="100%" viewBox="0 0 1000 500">
          {/* Edges */}
          {edges.filter(e => pathEdgeSet.size === 0 || pathEdgeSet.has(e.id)).map(edge => {
            const source = nodes.find(n => n.id === edge.source);
            const target = nodes.find(n => n.id === edge.target);
            if (!source?.position || !target?.position) return null;
            
            const isHighlighted = pathEdgeSet.has(edge.id);
            return (
              <g key={edge.id}>
                <line
                  x1={source.position.x}
                  y1={source.position.y}
                  x2={target.position.x}
                  y2={target.position.y}
                  stroke={isHighlighted ? '#ef4444' : '#475569'}
                  strokeWidth={isHighlighted ? 2 : 1}
                  strokeDasharray={isHighlighted ? 'none' : '5,5'}
                />
                <text
                  x={(source.position.x + target.position.x) / 2}
                  y={(source.position.y + target.position.y) / 2 - 5}
                  fill={isHighlighted ? '#fca5a5' : '#94a3b8'}
                  fontSize="9"
                  textAnchor="middle"
                >
                  {edge.label.length > 15 ? edge.label.substring(0, 12) + '...' : edge.label}
                </text>
              </g>
            );
          })}
          
          {/* Nodes */}
          {(pathNodes.length > 0 ? nodes.filter(n => pathNodeSet.has(n.id)) : nodes).map(node => (
            <g key={node.id} onClick={() => setSelectedNode(node)} style={{ cursor: 'pointer' }}>
              <circle
                cx={node.position?.x || 0}
                cy={node.position?.y || 0}
                r={node.criticality === 'critical' ? 20 : node.criticality === 'high' ? 16 : 12}
                fill={
                  node.criticality === 'critical' ? '#dc2626' :
                  node.criticality === 'high' ? '#f97316' :
                  node.criticality === 'medium' ? '#eab308' : '#22c55e'
                }
                opacity={0.9}
              />
              <text
                x={node.position?.x || 0}
                y={(node.position?.y || 0) + (node.criticality === 'critical' ? 35 : 28)}
                fill="#e2e8f0"
                fontSize="10"
                textAnchor="middle"
              >
                {node.name.length > 12 ? node.name.substring(0, 10) + '...' : node.name}
              </text>
              {/* Risk score badge */}
              <rect
                x={(node.position?.x || 0) - 15}
                y={(node.position?.y || 0) - 8}
                width="30"
                height="16"
                rx="4"
                fill="#1e293b"
              />
              <text
                x={node.position?.x || 0}
                y={(node.position?.y || 0) + 3}
                fill="#fff"
                fontSize="9"
                textAnchor="middle"
                fontWeight="bold"
              >
                {node.riskScore}
              </text>
            </g>
          ))}
        </svg>
        
        {/* Legend */}
        <div className="absolute bottom-2 left-2 flex gap-3 text-xs">
          <span className="flex items-center gap-1"><span className="w-3 h-3 rounded-full bg-red-500"></span> Critical</span>
          <span className="flex items-center gap-1"><span className="w-3 h-3 rounded-full bg-orange-500"></span> High</span>
          <span className="flex items-center gap-1"><span className="w-3 h-3 rounded-full bg-yellow-500"></span> Medium</span>
          <span className="flex items-center gap-1"><span className="w-3 h-3 rounded-full bg-green-500"></span> Low</span>
        </div>
      </div>
    );
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center min-h-[400px]">
        <div className="flex flex-col items-center gap-4">
          <RefreshCw className="w-8 h-8 animate-spin text-primary" />
          <p className="text-muted-foreground">Loading Attack Path Analysis...</p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6 p-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        <div>
          <h1 className="text-3xl font-bold flex items-center gap-3">
            <ShieldAlert className="w-8 h-8 text-red-500" />
            Attack Path Analysis & Breach Simulation
          </h1>
          <p className="text-muted-foreground mt-1">
            Identify critical exposure paths, simulate breaches, and prioritize remediation
          </p>
        </div>
        <div className="flex gap-2">
          <Button onClick={() => window.location.reload()} variant="outline" size="sm">
            <RefreshCw className="w-4 h-4 mr-2" />
            Refresh
          </Button>
          <Button onClick={runSimulation} disabled={simulationRunning} size="sm">
            {simulationRunning ? (
              <>
                <RefreshCw className="w-4 h-4 mr-2 animate-spin" />
                Running...
              </>
            ) : (
              <>
                <Play className="w-4 h-4 mr-2" />
                Run Simulation
              </>
            )}
          </Button>
        </div>
      </div>

      {/* Main Tabs */}
      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList className="grid grid-cols-4 lg:grid-cols-8 w-full">
          <TabsTrigger value="overview" className="text-xs sm:text-sm">
            <BarChart3 className="w-4 h-4 mr-1 hidden sm:inline" />
            Overview
          </TabsTrigger>
          <TabsTrigger value="graph" className="text-xs sm:text-sm">
            <Network className="w-4 h-4 mr-1 hidden sm:inline" />
            Graph
          </TabsTrigger>
          <TabsTrigger value="paths" className="text-xs sm:text-sm">
            <Route className="w-4 h-4 mr-1 hidden sm:inline" />
            Paths
          </TabsTrigger>
          <TabsTrigger value="simulate" className="text-xs sm:text-sm">
            <Zap className="w-4 h-4 mr-1 hidden sm:inline" />
            Simulate
          </TabsTrigger>
          <TabsTrigger value="assets" className="text-xs sm:text-sm">
            <Server className="w-4 h-4 mr-1 hidden sm:inline" />
            Assets
          </TabsTrigger>
          <TabsTrigger value="vulnerabilities" className="text-xs sm:text-sm">
            <AlertTriangle className="w-4 h-4 mr-1 hidden sm:inline" />
            Vulns
          </TabsTrigger>
          <TabsTrigger value="remediate" className="text-xs sm:text-sm">
            <CheckCircle className="w-4 h-4 mr-1 hidden sm:inline" />
            Fix
          </TabsTrigger>
          <TabsTrigger value="reports" className="text-xs sm:text-sm">
            <FileText className="w-4 h-4 mr-1 hidden sm:inline" />
            Reports
          </TabsTrigger>
        </TabsList>

        {/* ======================================== */}
        {/* OVERVIEW TAB */}
        {/* ======================================== */}
        <TabsContent value="overview" className="space-y-6">
          {/* Key Metrics Row */}
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
            <Card>
              <CardHeader className="pb-2">
                <CardDescription>Overall Risk Score</CardDescription>
              </CardHeader>
              <CardContent>
                <div className={`text-4xl font-bold ${getRiskColor(dashboardData?.riskGauge.current || 0)}`}>
                  {dashboardData?.riskGauge.current || 0}
                </div>
                <div className="flex items-center gap-1 mt-2 text-sm">
                  {dashboardData?.riskGauge.trend === 'up' ? (
                    <TrendingUp className="w-4 h-4 text-red-500" />
                  ) : (
                    <TrendingDown className="w-4 h-4 text-green-500" />
                  )}
                  <span className={dashboardData?.riskGauge.trend === 'up' ? 'text-red-500' : 'text-green-500'}>
                    {Math.abs((dashboardData?.riskGauge.current || 0) - (dashboardData?.riskGauge.previous || 0))} points from last scan
                  </span>
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="pb-2">
                <CardDescription>Active Threat Paths</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="text-4xl font-bold text-red-500">
                  {dashboardData?.threatFeed.activeThreats || 0}
                </div>
                <div className="text-sm text-muted-foreground mt-2">
                  +{dashboardData?.threatFeed.newThisWeek || 0} this week
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="pb-2">
                <CardDescription>Critical Assets at Risk</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="text-4xl font-bold text-orange-500">
                  {dashboardData?.assetHealth.critical || 0}
                </div>
                <div className="text-sm text-muted-foreground mt-2">
                  of {dashboardData?.assetHealth.total || 0} total assets
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="pb-2">
                <CardDescription>Critical Vulnerabilities</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="text-4xl font-bold text-red-600">
                  {dashboardData?.vulnerabilityTrends.critical || 0}
                </div>
                <div className="text-sm text-muted-foreground mt-2">
                  {dashboardData?.vulnerabilityTrends.patchedThisMonth || 0} patched this month
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Recent Activity & Top Risks */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Activity className="w-5 h-5" />
                  Recent Activity
                </CardTitle>
              </CardHeader>
              <CardContent>
                <ScrollArea className="h-[300px]">
                  <div className="space-y-3">
                    {dashboardData?.recentActivity.map((activity, idx) => (
                      <div key={idx} className="flex items-start gap-3 p-2 rounded-lg hover:bg-muted">
                        <Badge 
                          variant={
                            activity.severity === 'critical' ? 'destructive' :
                            activity.severity === 'high' ? 'default' :
                            activity.severity === 'success' ? 'secondary' : 'outline'
                          }
                          className="mt-0.5 shrink-0"
                        >
                          {activity.severity === 'critical' && <AlertTriangle className="w-3 h-3" />}
                          {activity.severity === 'info' && <Info className="w-3 h-3" />}
                          {activity.severity === 'success' && <CheckCircle className="w-3 h-3" />}
                        </Badge>
                        <div className="min-w-0">
                          <p className="text-sm">{activity.event}</p>
                          <p className="text-xs text-muted-foreground">{activity.time}</p>
                        </div>
                      </div>
                    ))}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Target className="w-5 h-5" />
                  Top Attacked Assets
                </CardTitle>
              </CardHeader>
              <CardContent>
                <ScrollArea className="h-[300px]">
                  <div className="space-y-3">
                    {dashboardData?.topAttackedAssets.map((asset, idx) => (
                      <div key={asset.id} className="flex items-center gap-3 p-2 rounded-lg hover:bg-muted cursor-pointer"
                           onClick={() => { setActiveTab('assets'); }}>
                        <div className="w-8 h-8 rounded-full bg-red-100 dark:bg-red-900 flex items-center justify-center text-red-600 dark:text-red-300 font-bold shrink-0">
                          {idx + 1}
                        </div>
                        <div className="flex-1 min-w-0">
                          <p className="text-sm font-medium truncate">{asset.name}</p>
                          <p className="text-xs text-muted-foreground capitalize">{asset.type.replace('_', ' ')}</p>
                        </div>
                        <div className={`text-right ${getRiskColor(asset.riskScore)}`}>
                          <p className="font-bold">{asset.riskScore}</p>
                        </div>
                      </div>
                    ))}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>
          </div>

          {/* Mini Graph Preview */}
          <Card>
            <CardHeader>
              <div className="flex items-center justify-between">
                <CardTitle className="flex items-center gap-2">
                  <GitBranch className="w-5 h-5" />
                  Attack Graph Overview
                </CardTitle>
                <Button variant="outline" size="sm" onClick={() => setActiveTab('graph')}>
                  View Full Graph <ArrowRight className="w-4 h-4 ml-1" />
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              {renderMiniGraph([], [])}
            </CardContent>
          </Card>
        </TabsContent>

        {/* ======================================== */}
        {/* GRAPH TAB */}
        {/* ======================================== */}
        <TabsContent value="graph" className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-4 gap-6">
            {/* Graph Visualization */}
            <Card className="lg:col-span-3">
              <CardHeader>
                <div className="flex items-center justify-between flex-wrap gap-2">
                  <CardTitle className="flex items-center gap-2">
                    <Network className="w-5 h-5" />
                    Interactive Attack Graph
                  </CardTitle>
                  <div className="flex gap-2">
                    <Select defaultValue="all">
                      <SelectTrigger className="w-[140px] h-8 text-xs">
                        <SelectValue placeholder="Filter by type" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="all">All Types</SelectItem>
                        <SelectItem value="server">Servers</SelectItem>
                        <SelectItem value="computer">Computers</SelectItem>
                        <SelectItem value="user">Users</SelectItem>
                        <SelectItem value="cloud_resource">Cloud</SelectItem>
                        <SelectItem value="database">Databases</SelectItem>
                      </SelectContent>
                    </Select>
                    <Button variant="outline" size="sm" className="h-8">
                      <Download className="w-4 h-4 mr-1" />
                      Export
                    </Button>
                  </div>
                </div>
              </CardHeader>
              <CardContent>
                {renderMiniGraph([], [])}
                
                {selectedNode && (
                  <div className="mt-4 p-4 bg-muted rounded-lg">
                    <div className="flex items-center justify-between mb-2">
                      <h4 className="font-semibold flex items-center gap-2">
                        <Server className="w-4 h-4" />
                        {selectedNode.name}
                      </h4>
                      <Button variant="ghost" size="sm" onClick={() => setSelectedNode(null)}>
                        ✕
                      </Button>
                    </div>
                    <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm">
                      <div><span className="text-muted-foreground">Type:</span> <span className="capitalize">{selectedNode.type.replace('_', ' ')}</span></div>
                      <div><span className="text-muted-foreground">Criticality:</span> <Badge variant={selectedNode.criticality === 'critical' ? 'destructive' : 'secondary'}>{selectedNode.criticality}</Badge></div>
                      <div><span className="text-muted-foreground">Risk Score:</span> <span className={`font-bold ${getRiskColor(selectedNode.riskScore)}`}>{selectedNode.riskScore}</span></div>
                      <div><span className="text-muted-foreground">Vulns:</span> {selectedNode.vulnerabilities}</div>
                    </div>
                  </div>
                )}
              </CardContent>
            </Card>

            {/* Graph Stats Panel */}
            <div className="space-y-4">
              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="text-base">Graph Statistics</CardTitle>
                </CardHeader>
                <CardContent className="space-y-3">
                  <div className="flex justify-between text-sm">
                    <span>Total Nodes</span>
                    <Badge variant="secondary">{nodes.length}</Badge>
                  </div>
                  <div className="flex justify-between text-sm">
                    <span>Total Edges</span>
                    <Badge variant="secondary">{edges.length}</Badge>
                  </div>
                  <Separator />
                  <div className="text-sm space-y-2">
                    <p className="font-medium">By Type:</p>
                    {Object.entries(nodes.reduce((acc, n) => {
                      acc[n.type] = (acc[n.type] || 0) + 1;
                      return acc;
                    }, {} as Record<string, number>)).map(([type, count]) => (
                      <div key={type} className="flex justify-between">
                        <span className="capitalize text-muted-foreground">{type.replace('_', ' ')}</span>
                        <span>{count}</span>
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="text-base">Edge Types</CardTitle>
                </CardHeader>
                <CardContent className="space-y-2">
                  {Object.entries(edges.reduce((acc, e) => {
                    acc[e.type] = (acc[e.type] || 0) + 1;
                    return acc;
                  }, {} as Record<string, number>)).map(([type, count]) => (
                    <div key={type} className="flex items-center gap-2">
                      <Progress value={(count / edges.length) * 100} className="flex-1 h-2" />
                      <span className="text-xs text-muted-foreground w-24 truncate capitalize">{type.replace('_', ' ')}</span>
                      <Badge variant="outline" className="text-xs">{count}</Badge>
                    </div>
                  ))}
                </CardContent>
              </Card>

              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="text-base">Exposed Assets</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="space-y-2">
                    {nodes.filter(n => n.exposed).slice(0, 5).map(node => (
                      <div key={node.id} className="flex items-center gap-2 text-sm p-2 rounded bg-red-50 dark:bg-red-950">
                        <div className="w-2 h-2 rounded-full bg-red-500"></div>
                        <span className="truncate flex-1">{node.name}</span>
                        <span className={`font-mono text-xs ${getRiskColor(node.riskScore)}`}>{node.riskScore}</span>
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>
            </div>
          </div>
        </TabsContent>

        {/* ======================================== */}
        {/* PATHS TAB */}
        {/* ======================================== */}
        <TabsContent value="paths" className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {/* Path List */}
            <Card className="lg:col-span-1">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Route className="w-5 h-5" />
                  Attack Paths ({attackPaths.length})
                </CardTitle>
                <CardDescription>Click to view path details</CardDescription>
              </CardHeader>
              <CardContent>
                <ScrollArea className="h-[500px]">
                  <div className="space-y-2">
                    {[...attackPaths].sort((a, b) => b.riskScore - a.riskScore).map(path => (
                      <div
                        key={path.id}
                        className={`p-3 rounded-lg border cursor-pointer transition-colors ${
                          selectedPath?.id === path.id ? 'border-primary bg-primary/5' : 'hover:bg-muted'
                        }`}
                        onClick={() => setSelectedPath(path)}
                      >
                        <div className="flex items-start justify-between gap-2 mb-2">
                          <h4 className="font-medium text-sm line-clamp-2">{path.name}</h4>
                          {getStatusBadge(path.status)}
                        </div>
                        <div className="flex items-center gap-3 text-xs text-muted-foreground">
                          <span>Risk: <span className={`font-bold ${getRiskColor(path.riskScore)}`}>{path.riskScore}</span></span>
                          <span>Hops: {path.nodes.length}</span>
                          <span className="capitalize">{path.category}</span>
                        </div>
                        <Progress value={path.riskScore} className="h-1 mt-2" />
                      </div>
                    ))}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>

            {/* Path Details */}
            <Card className="lg:col-span-2">
              <CardHeader>
                {selectedPath ? (
                  <>
                    <div className="flex items-center justify-between">
                      <CardTitle className="flex items-center gap-2">
                        <GitBranch className="w-5 h-5" />
                        {selectedPath.name}
                      </CardTitle>
                      {getStatusBadge(selectedPath.status)}
                    </div>
                    <CardDescription>{selectedPath.description}</CardDescription>
                  </>
                ) : (
                  <>
                    <CardTitle>Select an Attack Path</CardTitle>
                    <CardDescription>Choose a path from the list to view details and visualization</CardDescription>
                  </>
                )}
              </CardHeader>
              <CardContent>
                {selectedPath ? (
                  <div className="space-y-6">
                    {/* Path Metrics */}
                    <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                      <div className="text-center p-3 rounded-lg bg-red-50 dark:bg-red-950">
                        <p className="text-2xl font-bold text-red-600">{selectedPath.riskScore}</p>
                        <p className="text-xs text-muted-foreground">Risk Score</p>
                      </div>
                      <div className="text-center p-3 rounded-lg bg-orange-50 dark:bg-orange-950">
                        <p className="text-2xl font-bold text-orange-600">{Math.round(selectedPath.likelihood * 100)}%</p>
                        <p className="text-xs text-muted-foreground">Likelihood</p>
                      </div>
                      <div className="text-center p-3 rounded-lg bg-purple-50 dark:bg-purple-950">
                        <p className="text-2xl font-bold text-purple-600">{selectedPath.impact}/10</p>
                        <p className="text-xs text-muted-foreground">Impact</p>
                      </div>
                      <div className="text-center p-3 rounded-lg bg-blue-50 dark:bg-blue-950">
                        <p className="text-2xl font-bold text-blue-600">{selectedPath.nodes.length}</p>
                        <p className="text-xs text-muted-foreground">Hops to Compromise</p>
                      </div>
                    </div>

                    {/* Path Visualization */}
                    <div>
                      <h4 className="font-semibold mb-3 flex items-center gap-2">
                        <Eye className="w-4 h-4" />
                        Path Visualization
                      </h4>
                      {renderMiniGraph(selectedPath.nodes, selectedPath.edges)}
                    </div>

                    {/* MITRE Tactics */}
                    <div>
                      <h4 className="font-semibold mb-2">MITRE ATT&CK Tactics</h4>
                      <div className="flex flex-wrap gap-2">
                        {selectedPath.mitreTactics.map(tactic => (
                          <Badge key={tactic} variant="outline" className="font-mono">{tactic}</Badge>
                        ))}
                      </div>
                    </div>

                    {/* Remediation Steps */}
                    <div>
                      <h4 className="font-semibold mb-2 flex items-center gap-2">
                        <CheckCircle className="w-4 h-4" />
                        Recommended Remediations
                      </h4>
                      <div className="space-y-2">
                        {selectedPath.remediationSteps.map((step, idx) => (
                          <div key={idx} className="flex items-start gap-2 p-2 rounded bg-muted text-sm">
                            <Badge variant="outline" className="shrink-0 mt-0.5">{idx + 1}</Badge>
                            <span>{step}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  </div>
                ) : (
                  <div className="flex items-center justify-center h-[400px] text-muted-foreground">
                    <div className="text-center">
                      <Route className="w-12 h-12 mx-auto mb-3 opacity-30" />
                      <p>Select an attack path to view details</p>
                    </div>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* ======================================== */}
        {/* SIMULATE TAB */}
        {/* ======================================== */}
        <TabsContent value="simulate" className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Simulation Controls */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Zap className="w-5 h-5" />
                  Breach Simulation Engine
                </CardTitle>
                <CardDescription>Run automated breach and attack simulations</CardDescription>
              </CardHeader>
              <CardContent className="space-y-6">
                <div className="space-y-4">
                  <div className="space-y-2">
                    <Label>Scenario Type</Label>
                    <Select defaultValue="full-chain">
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="full-chain">Full Attack Chain</SelectItem>
                        <SelectItem value="external">External Penetration</SelectItem>
                        <SelectItem value="insider">Insider Threat</SelectItem>
                        <SelectItem value="ransomware">Ransomware Propagation</SelectItem>
                        <SelectItem value="cloud">Cloud Environment</SelectItem>
                        <SelectItem value="supply-chain">Supply Chain Attack</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>

                  <div className="space-y-2">
                    <Label>Target Scope</Label>
                    <Select defaultValue="all">
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="all">All Infrastructure</SelectItem>
                        <SelectItem value="dmz">DMZ Only</SelectItem>
                        <SelectItem value="internal">Internal Network</SelectItem>
                        <SelectItem value="cloud">Cloud Resources</SelectItem>
                        <SelectItem value="ad">Active Directory</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>

                  <div className="space-y-2">
                    <Label>Aggression Level</Label>
                    <Select defaultValue="moderate">
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="passive">Passive (Recon Only)</SelectItem>
                        <SelectItem value="moderate">Moderate (Safe Exploits)</SelectItem>
                        <SelectItem value="aggressive">Aggressive (All Techniques)</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>

                  <Button onClick={runSimulation} disabled={simulationRunning} className="w-full" size="lg">
                    {simulationRunning ? (
                      <>
                        <RefreshCw className="w-4 h-4 mr-2 animate-spin" />
                        Simulation Running...
                      </>
                    ) : (
                      <>
                        <Play className="w-4 h-4 mr-2" />
                        Start Simulation
                      </>
                    )}
                  </Button>
                </div>

                {/* Pre-built Scenarios */}
                <Separator />
                <div>
                  <h4 className="font-semibold mb-3 flex items-center gap-2">
                    <Puzzle className="w-4 h-4" />
                    Pre-built Scenarios
                  </h4>
                  <div className="space-y-2">
                    {scenarios.slice(0, 4).map(scenario => (
                      <div key={scenario.id} className="p-3 rounded-lg border hover:bg-muted cursor-pointer transition-colors">
                        <div className="flex items-center justify-between mb-1">
                          <h5 className="font-medium text-sm">{scenario.name}</h5>
                          <Badge variant="outline" className="text-xs capitalize">{scenario.difficulty}</Badge>
                        </div>
                        <p className="text-xs text-muted-foreground line-clamp-2">{scenario.description}</p>
                        <div className="flex items-center gap-2 mt-2">
                          <Badge variant="secondary" className="text-xs">{scenario.category}</Badge>
                          <span className="text-xs text-muted-foreground">{scenario.estimatedTime}</span>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              </CardContent>
            </Card>

            {/* Simulation Results */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Activity className="w-5 h-5" />
                  Simulation Results
                </CardTitle>
              </CardHeader>
              <CardContent>
                {simulationResult ? (
                  <div className="space-y-6">
                    {/* Result Summary */}
                    <div className="grid grid-cols-2 gap-4">
                      <div className="text-center p-4 rounded-lg bg-muted">
                        <p className="text-3xl font-bold">{simulationResult.pathsExplored}</p>
                        <p className="text-sm text-muted-foreground">Paths Explored</p>
                      </div>
                      <div className="text-center p-4 rounded-lg bg-red-50 dark:bg-red-950">
                        <p className="text-3xl font-bold text-red-600">{simulationResult.successfulPaths?.length || 0}</p>
                        <p className="text-sm text-muted-foreground">Successful Breaches</p>
                      </div>
                      <div className="text-center p-4 rounded-lg bg-orange-50 dark:bg-orange-950">
                        <p className="text-3xl font-bold text-orange-600">{simulationResult.compromisedAssets?.length || 0}</p>
                        <p className="text-sm text-muted-foreground">Assets Compromised</p>
                      </div>
                      <div className="text-center p-4 rounded-lg bg-blue-50 dark:bg-blue-950">
                        <p className="text-3xl font-bold text-blue-600">{simulationResult.dwellTime}</p>
                        <p className="text-sm text-muted-foreground">Avg Dwell Time</p>
                      </div>
                    </div>

                    {/* Detection Likelihood */}
                    <div>
                      <div className="flex items-center justify-between mb-2">
                        <span className="text-sm font-medium">Detection Likelihood</span>
                        <span className="text-sm font-bold">{simulationResult.detectionLikelihood}%</span>
                      </div>
                      <Progress value={simulationResult.detectionLikelihood} className="h-3" />
                    </div>

                    {/* Data Exfiltration Risk */}
                    <div className={`p-4 rounded-lg ${simulationResult.dataExfiltrated ? 'bg-red-50 dark:bg-red-950 border border-red-200 dark:border-red-800' : 'bg-green-50 dark:bg-green-950 border border-green-200 dark:border-green-800'}`}>
                      <div className="flex items-center gap-2">
                        {simulationResult.dataExfiltrated ? (
                          <AlertTriangle className="w-5 h-5 text-red-600" />
                        ) : (
                          <CheckCircle className="w-5 h-5 text-green-600" />
                        )}
                        <span className="font-medium">
                          {simulationResult.dataExfiltrated ? 'Data Exfiltration Possible' : 'No Data Exfiltration Detected'}
                        </span>
                      </div>
                    </div>

                    {/* Recommendations */}
                    <div>
                      <h4 className="font-semibold mb-2">Recommendations</h4>
                      <div className="space-y-2">
                        {simulationResult.recommendations?.slice(0, 5).map((rec: string, idx: number) => (
                          <div key={idx} className="flex items-start gap-2 text-sm">
                            <ChevronRight className="w-4 h-4 mt-0.5 text-muted-foreground shrink-0" />
                            <span>{rec}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  </div>
                ) : (
                  <div className="flex items-center justify-center h-[400px] text-muted-foreground">
                    <div className="text-center">
                      <Play className="w-12 h-12 mx-auto mb-3 opacity-30" />
                      <p>Run a simulation to see results</p>
                    </div>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>

          {/* Exploit Chains Section */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Puzzle className="w-5 h-5" />
                Exploit Chain Library
              </CardTitle>
              <CardDescription>Pre-built exploit chains for common attack patterns</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                {exploitChains.map(chain => (
                  <Card key={chain.id} className="overflow-hidden">
                    <CardHeader className="pb-2">
                      <div className="flex items-center justify-between">
                        <CardTitle className="text-base">{chain.name}</CardTitle>
                        <Badge variant={chain.feasible ? 'destructive' : 'secondary'}>
                          {chain.feasibilityScore * 100}% Feasible
                        </Badge>
                      </div>
                    </CardHeader>
                    <CardContent className="space-y-3">
                      <div className="flex items-center gap-2 text-sm">
                        <span className="text-muted-foreground">Risk Score:</span>
                        <span className={`font-bold ${getRiskColor(chain.totalRiskScore)}`}>{chain.totalRiskScore}</span>
                      </div>
                      
                      <div className="space-y-2">
                        {chain.steps.map((step, idx) => (
                          <div key={idx} className="flex items-center gap-2 text-xs">
                            <div className="w-6 h-6 rounded-full bg-primary text-primary-foreground flex items-center justify-center text-xs font-bold">
                              {step.order}
                            </div>
                            <div className="flex-1 min-w-0">
                              <p className="truncate">{step.description}</p>
                              <p className="text-muted-foreground">{step.technique} • ~{step.timeEstimate}</p>
                            </div>
                            <span className={`${step.successRate > 0.7 ? 'text-green-600' : step.successRate > 0.4 ? 'text-yellow-600' : 'text-red-600'}`}>
                              {Math.round(step.successRate * 100)}%
                            </span>
                          </div>
                        ))}
                      </div>

                      <Button variant="outline" size="sm" className="w-full">
                        <Eye className="w-4 h-4 mr-1" />
                        Validate Chain
                      </Button>
                    </CardContent>
                  </Card>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* ======================================== */}
        {/* ASSETS TAB */}
        {/* ======================================== */}
        <TabsContent value="assets" className="space-y-6">
          {/* Asset Summary Cards */}
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center gap-3">
                  <div className="w-10 h-10 rounded-lg bg-blue-100 dark:bg-blue-900 flex items-center justify-center">
                    <Server className="w-5 h-5 text-blue-600" />
                  </div>
                  <div>
                    <p className="text-2xl font-bold">{assets.length}</p>
                    <p className="text-sm text-muted-foreground">Total Assets</p>
                  </div>
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center gap-3">
                  <div className="w-10 h-10 rounded-lg bg-red-100 dark:bg-red-900 flex items-center justify-center">
                    <AlertTriangle className="w-5 h-5 text-red-600" />
                  </div>
                  <div>
                    <p className="text-2xl font-bold">{assets.filter(a => a.criticality === 'critical').length}</p>
                    <p className="text-sm text-muted-foreground">Critical Assets</p>
                  </div>
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center gap-3">
                  <div className="w-10 h-10 rounded-lg bg-orange-100 dark:bg-orange-900 flex items-center justify-center">
                    <ShieldAlert className="w-5 h-5 text-orange-600" />
                  </div>
                  <div>
                    <p className="text-2xl font-bold">{assets.reduce((sum, a) => sum + a.vulnerabilities.length, 0)}</p>
                    <p className="text-sm text-muted-foreground">Total Vulns</p>
                  </div>
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center gap-3">
                  <div className="w-10 h-10 rounded-lg bg-purple-100 dark:bg-purple-900 flex items-center justify-center">
                    <BarChart3 className="w-5 h-5 text-purple-600" />
                  </div>
                  <div>
                    <p className="text-2xl font-bold">{Math.round(assets.reduce((sum, a) => sum + a.riskScore, 0) / assets.length)}</p>
                    <p className="text-sm text-muted-foreground">Avg Risk Score</p>
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Asset Table */}
          <Card>
            <CardHeader>
              <div className="flex items-center justify-between flex-wrap gap-2">
                <CardTitle className="flex items-center gap-2">
                  <Server className="w-5 h-5" />
                  Asset Inventory
                </CardTitle>
                <div className="flex gap-2">
                  <div className="relative">
                    <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 w-4 h-4 text-muted-foreground" />
                    <Input placeholder="Search assets..." className="pl-9 w-[200px]" />
                  </div>
                  <Select defaultValue="all">
                    <SelectTrigger className="w-[130px]">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All Types</SelectItem>
                      <SelectItem value="Server">Server</SelectItem>
                      <SelectItem value="Workstation">Workstation</SelectItem>
                      <SelectItem value="Database">Database</SelectItem>
                      <SelectItem value="Cloud">Cloud</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>
            </CardHeader>
            <CardContent>
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="border-b">
                      <th className="text-left py-3 px-2 font-medium">Asset Name</th>
                      <th className="text-left py-3 px-2 font-medium">Type</th>
                      <th className="text-left py-3 px-2 font-medium">IP / Hostname</th>
                      <th className="text-left py-3 px-2 font-medium">Criticality</th>
                      <th className="text-left py-3 px-2 font-medium">Owner</th>
                      <th className="text-left py-3 px-2 font-medium">Vulns</th>
                      <th className="text-left py-3 px-2 font-medium">Risk Score</th>
                    </tr>
                  </thead>
                  <tbody>
                    {assets.sort((a, b) => b.riskScore - a.riskScore).map(asset => (
                      <tr key={asset.id} className="border-b hover:bg-muted cursor-pointer">
                        <td className="py-3 px-2 font-medium">{asset.name}</td>
                        <td className="py-3 px-2">{asset.type}</td>
                        <td className="py-3 px-2 font-mono text-xs">{asset.ip || asset.hostname || '-'}</td>
                        <td className="py-3 px-2">
                          <Badge variant={asset.criticality === 'critical' ? 'destructive' : asset.criticality === 'high' ? 'default' : 'secondary'}>
                            {asset.criticality}
                          </Badge>
                        </td>
                        <td className="py-3 px-2">{asset.owner}</td>
                        <td className="py-3 px-2">
                          <Badge variant="outline" className={asset.vulnerabilities.some(v => v.severity === 'critical') ? 'border-red-500 text-red-500' : ''}>
                            {asset.vulnerabilities.length}
                          </Badge>
                        </td>
                        <td className="py-3 px-2">
                          <span className={`font-bold ${getRiskColor(asset.riskScore)}`}>{asset.riskScore}</span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* ======================================== */}
        {/* VULNERABILITIES TAB */}
        {/* ======================================== */}
        <TabsContent value="vulnerabilities" className="space-y-6">
          {/* Vuln Summary */}
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            <Card className="border-red-200 dark:border-red-800">
              <CardContent className="pt-6">
                <div className="flex items-center gap-3">
                  <div className="w-10 h-10 rounded-lg bg-red-500 flex items-center justify-center">
                    <AlertTriangle className="w-5 h-5 text-white" />
                  </div>
                  <div>
                    <p className="text-2xl font-bold text-red-600">{vulnerabilities.filter(v => v.severity === 'critical').length}</p>
                    <p className="text-sm text-muted-foreground">Critical</p>
                  </div>
                </div>
              </CardContent>
            </Card>
            <Card className="border-orange-200 dark:border-orange-800">
              <CardContent className="pt-6">
                <div className="flex items-center gap-3">
                  <div className="w-10 h-10 rounded-lg bg-orange-500 flex items-center justify-center">
                    <AlertTriangle className="w-5 h-5 text-white" />
                  </div>
                  <div>
                    <p className="text-2xl font-bold text-orange-600">{vulnerabilities.filter(v => v.severity === 'high').length}</p>
                    <p className="text-sm text-muted-foreground">High</p>
                  </div>
                </div>
              </CardContent>
            </Card>
            <Card className="border-blue-200 dark:border-blue-800">
              <CardContent className="pt-6">
                <div className="flex items-center gap-3">
                  <div className="w-10 h-10 rounded-lg bg-blue-500 flex items-center justify-center">
                    <ShieldAlert className="w-5 h-5 text-white" />
                  </div>
                  <div>
                    <p className="text-2xl font-bold text-blue-600">{vulnerabilities.filter(v => v.exploitAvailable).length}</p>
                    <p className="text-sm text-muted-foreground">With Exploits</p>
                  </div>
                </div>
              </CardContent>
            </Card>
            <Card className="border-purple-200 dark:border-purple-800">
              <CardContent className="pt-6">
                <div className="flex items-center gap-3">
                  <div className="w-10 h-10 rounded-lg bg-purple-500 flex items-center justify-center">
                    <BarChart3 className="w-5 h-5 text-white" />
                  </div>
                  <div>
                    <p className="text-2xl font-bold text-purple-600">
                      {Math.round(vulnerabilities.reduce((sum, v) => sum + v.cvssScore, 0) / vulnerabilities.length * 10) / 10}
                    </p>
                    <p className="text-sm text-muted-foreground">Avg CVSS</p>
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Vulnerability List */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <AlertTriangle className="w-5 h-5" />
                Vulnerability Inventory ({vulnerabilities.length})
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="space-y-3">
                {vulnerabilities.sort((a, b) => b.cvssScore - a.cvssScore).map(vuln => (
                  <div key={vuln.id} className="p-4 rounded-lg border hover:bg-muted transition-colors">
                    <div className="flex items-start justify-between gap-4 flex-wrap">
                      <div className="space-y-1">
                        <div className="flex items-center gap-2">
                          <Badge className={getSeverityColor(vuln.severity)}>{vuln.severity.toUpperCase()}</Badge>
                          <span className="font-mono font-bold">{vuln.cveId}</span>
                          {vuln.exploitAvailable && (
                            <Badge variant="destructive" className="gap-1 text-xs">
                              <Zap className="w-3 h-3" />
                              Exploit Available
                            </Badge>
                          )}
                        </div>
                        <p className="font-medium">{vuln.title}</p>
                      </div>
                      <div className="text-right space-y-1">
                        <p className={`text-2xl font-bold ${getRiskColor(Math.round(vuln.cvssScore))}`}>
                          {vuln.cvssScore}
                        </p>
                        <p className="text-xs text-muted-foreground">CVSS Score</p>
                      </div>
                    </div>
                    
                    <div className="flex flex-wrap gap-4 mt-3 text-sm text-muted-foreground">
                      <span>Affected Assets: {vuln.affectedAssets.length}</span>
                      <span>Attack Paths: {vuln.attackPaths?.length || 0}</span>
                      <span>Maturity: {vuln.exploitMaturity || 'Unknown'}</span>
                    </div>

                    {/* Affected Assets Preview */}
                    <div className="mt-3 flex flex-wrap gap-1">
                      {vuln.affectedAssets.slice(0, 5).map(assetId => {
                        const node = nodes.find(n => n.id === assetId);
                        return node ? (
                          <Badge key={assetId} variant="outline" className="text-xs">
                            {node.name}
                          </Badge>
                        ) : null;
                      })}
                      {vuln.affectedAssets.length > 5 && (
                        <Badge variant="outline" className="text-xs">
                          +{vuln.affectedAssets.length - 5} more
                        </Badge>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* ======================================== */}
        {/* REMEDIATION TAB */}
        {/* ======================================== */}
        <TabsContent value="remediate" className="space-y-6">
          {/* Remediation Summary */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center gap-3">
                  <div className="w-10 h-10 rounded-lg bg-green-100 dark:bg-green-900 flex items-center justify-center">
                    <CheckCircle className="w-5 h-5 text-green-600" />
                  </div>
                  <div>
                    <p className="text-2xl font-bold">{remediationSteps.filter(r => r.status === 'completed').length}</p>
                    <p className="text-sm text-muted-foreground">Completed</p>
                  </div>
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center gap-3">
                  <div className="w-10 h-10 rounded-lg bg-blue-100 dark:bg-blue-900 flex items-center justify-center">
                    <RefreshCw className="w-5 h-5 text-blue-600" />
                  </div>
                  <div>
                    <p className="text-2xl font-bold">{remediationSteps.filter(r => r.status === 'in_progress').length}</p>
                    <p className="text-sm text-muted-foreground">In Progress</p>
                  </div>
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center gap-3">
                  <div className="w-10 h-10 rounded-lg bg-yellow-100 dark:bg-yellow-900 flex items-center justify-center">
                    <Clock className="w-5 h-5 text-yellow-600" />
                  </div>
                  <div>
                    <p className="text-2xl font-bold">{remediationSteps.filter(r => r.status === 'pending').length}</p>
                    <p className="text-sm text-muted-foreground">Pending</p>
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Remediation Steps */}
          <Card>
            <CardHeader>
              <div className="flex items-center justify-between flex-wrap gap-2">
                <CardTitle className="flex items-center gap-2">
                  <CheckCircle className="w-5 h-5" />
                  Remediation Priority Queue
                </CardTitle>
                <Button variant="outline" size="sm">
                  <Settings className="w-4 h-4 mr-1" />
                  Prioritize by Budget
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              <div className="space-y-3">
                {remediationSteps.sort((a, b) => a.priority - b.priority).map(step => (
                  <div key={step.id} className="p-4 rounded-lg border hover:bg-muted transition-colors">
                    <div className="flex items-start gap-4">
                      <div className="w-8 h-8 rounded-full bg-primary text-primary-foreground flex items-center justify-center font-bold shrink-0">
                        {step.priority}
                      </div>
                      <div className="flex-1 min-w-0">
                        <div className="flex items-center gap-2 mb-1">
                          <h4 className="font-medium">{step.title}</h4>
                          {getStatusBadge(step.status)}
                        </div>
                        <p className="text-sm text-muted-foreground mb-2">{step.description}</p>
                        
                        <div className="flex flex-wrap gap-2 items-center">
                          <Badge variant="outline" className="text-xs">
                            Risk Reduction: -{step.riskReduction}%
                          </Badge>
                          <Badge variant="outline" className="text-xs capitalize">
                            Effort: {step.effort}
                          </Badge>
                          <Badge variant="outline" className="text-xs capitalize">
                            Cost: {step.cost}
                          </Badge>
                          <span className="text-xs text-muted-foreground">
                            Deadline: {new Date(step.deadline).toLocaleDateString()}
                          </span>
                        </div>

                        {step.relatedCVEs.length > 0 && (
                          <div className="flex flex-wrap gap-1 mt-2">
                            {step.relatedCVEs.map(cve => (
                              <Badge key={cve} variant="secondary" className="text-xs font-mono">{cve}</Badge>
                            ))}
                          </div>
                        )}
                      </div>
                      <div className="shrink-0">
                        <Progress value={step.riskReduction} className="w-20 h-2" />
                        <p className="text-xs text-center mt-1 text-muted-foreground">{step.riskReduction}%</p>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* ======================================== */}
        {/* REPORTS TAB */}
        {/* ======================================== */}
        <TabsContent value="reports" className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* BAS Report */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <FileText className="w-5 h-5" />
                  Breach & Attack Simulation Report
                </CardTitle>
                <CardDescription>Comprehensive BAS assessment report</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid grid-cols-2 gap-4">
                  <div className="p-4 rounded-lg bg-muted text-center">
                    <p className="text-3xl font-bold text-red-600">{attackPaths.filter(p => p.status === 'active').length}</p>
                    <p className="text-sm text-muted-foreground">Active Threat Paths</p>
                  </div>
                  <div className="p-4 rounded-lg bg-muted text-center">
                    <p className="text-3xl font-bold text-orange-600">{vulnerabilities.filter(v => v.severity === 'critical').length}</p>
                    <p className="text-sm text-muted-foreground">Critical Vulns</p>
                  </div>
                  <div className="p-4 rounded-lg bg-muted text-center">
                    <p className="text-3xl font-bold text-blue-600">{nodes.filter(n => n.exposed).length}</p>
                    <p className="text-sm text-muted-foreground">Exposed Assets</p>
                  </div>
                  <div className="p-4 rounded-lg bg-muted text-center">
                    <p className="text-3xl font-bold text-purple-600">{exploitChains.filter(c => c.feasible).length}</p>
                    <p className="text-sm text-muted-foreground">Feasible Chains</p>
                  </div>
                </div>

                <div className="space-y-2">
                  <h4 className="font-semibold">Key Findings</h4>
                  {[
                    `${vulnerabilities.filter(v => v.severity === 'critical').length} critical vulnerabilities require immediate patching`,
                    `Domain controllers have highest compromise risk (${nodes.find(n => n.id === 'dc-01')?.riskScore || 92})`,
                    `${nodes.filter(n => n.exposed).length} internet-facing assets increase attack surface`,
                    `Redis cache allows unauthenticated access`
                  ].map((finding, idx) => (
                    <div key={idx} className="flex items-start gap-2 text-sm p-2 rounded bg-muted">
                      <AlertTriangle className="w-4 h-4 text-orange-500 mt-0.5 shrink-0" />
                      <span>{finding}</span>
                    </div>
                  ))}
                </div>

                <Button className="w-full">
                  <Download className="w-4 h-4 mr-2" />
                  Generate Full BAS Report
                </Button>
              </CardContent>
            </Card>

            {/* Scenario Library */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <TreePine className="w-5 h-5" />
                  Scenario Library
                </CardTitle>
                <CardDescription>Pre-built attack simulation scenarios</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-3 max-h-[450px] overflow-y-auto">
                  {scenarios.map(scenario => (
                    <div key={scenario.id} className="p-4 rounded-lg border hover:bg-muted cursor-pointer transition-colors">
                      <div className="flex items-center justify-between mb-2">
                        <h4 className="font-medium">{scenario.name}</h4>
                        <div className="flex gap-1">
                          <Badge variant="outline" className="text-xs capitalize">{scenario.difficulty}</Badge>
                          <Badge variant="secondary" className="text-xs">{scenario.category}</Badge>
                        </div>
                      </div>
                      <p className="text-sm text-muted-foreground line-clamp-2 mb-2">{scenario.description}</p>
                      <div className="flex items-center justify-between text-xs text-muted-foreground">
                        <span className="flex items-center gap-1">
                          <Clock className="w-3 h-3" />
                          {scenario.estimatedTime}
                        </span>
                        <span>{scenario.mitreCoverage.length} MITRE techniques</span>
                      </div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Timeline Analysis */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Activity className="w-5 h-5" />
                Attack Path Timeline Analysis
              </CardTitle>
              <CardDescription>Visual timeline of potential attack progression</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="relative">
                {/* Timeline Header */}
                <div className="flex items-center gap-2 mb-6 overflow-x-auto pb-2">
                  <div className="text-sm font-medium min-w-[80px]">Phase</div>
                  {['Recon', 'Initial Access', 'Lateral', 'Priv Esc', 'Exfil'].map(phase => (
                    <div key={phase} className="text-xs text-center min-w-[120px] px-2 py-1 rounded bg-muted font-medium">
                      {phase}
                    </div>
                  ))}
                </div>

                {/* Timeline Rows for each critical path */}
                {attackPaths.filter(p => p.riskScore >= 80).slice(0, 3).map(path => (
                  <div key={path.id} className="flex items-center gap-2 mb-4">
                    <div className="text-sm min-w-[80px] truncate font-medium" title={path.name}>
                      {path.name.split(' ').slice(0, 2).join(' ')}...
                    </div>
                    <div className="flex-1 relative h-8 bg-muted rounded overflow-hidden">
                      {/* Progress bar showing attack phases */}
                      <div 
                        className="absolute inset-y-0 left-0 bg-gradient-to-r from-yellow-500 via-orange-500 to-red-500 rounded"
                        style={{ width: `${(path.nodes.length / 8) * 100}%` }}
                      ></div>
                      {/* Phase markers */}
                      {path.nodes.slice(0, 5).map((_, idx) => (
                        <div 
                          key={idx}
                          className="absolute top-1/2 transform -translate-y-1/2 w-3 h-3 rounded-full bg-white border-2 border-primary"
                          style={{ left: `${(idx / 5) * 100}%` }}
                        ></div>
                      ))}
                      {/* Risk label */}
                      <div className="absolute right-2 top-1/2 transform -translate-y-1/2 text-xs font-bold text-white drop-shadow">
                        {path.riskScore}
                      </div>
                    </div>
                  </div>
                ))}

                {/* Legend */}
                <div className="flex items-center gap-4 mt-4 text-xs text-muted-foreground">
                  <span className="flex items-center gap-1">
                    <div className="w-4 h-2 rounded bg-gradient-to-r from-yellow-500 via-orange-500 to-red-500"></div>
                    Attack Progression
                  </span>
                  <span className="flex items-center gap-1">
                    <div className="w-2 h-2 rounded-full bg-white border"></div>
                    Compromise Point
                  </span>
                </div>
              </div>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}
