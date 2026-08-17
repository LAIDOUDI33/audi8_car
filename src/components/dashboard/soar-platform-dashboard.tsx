'use client';

import React, { useState, useEffect, useCallback } from 'react';
import {
  Zap,
  Workflow,
  Puzzle,
  Play,
  Pause,
  Square,
  GitBranch,
  Link2,
  Settings,
  BarChart3,
  Clock,
  CheckCircle,
  AlertTriangle,
  Database,
  Cpu,
  RefreshCw,
  Eye,
  FileText,
  Layers,
  Shield,
  Activity,
  AlertCircle,
  ChevronDown,
  ChevronRight,
  Plus,
  Search,
  Filter,
  MoreVertical,
  ExternalLink,
  TrendingUp,
  TrendingDown,
  Target,
  Users,
  Lock,
  Unlock,
  Globe,
  Server,
  Mail,
  MessageSquare,
  Bug,
  Virus,
  Phishing,
  HardDrive,
  UserX,
  Skull,
  FileCheck,
  ArrowRight,
  X,
  Check,
  AlertOctagon,
  Timer,
  Radio,
  Webhook,
  Calendar,
  List,
  LayoutGrid,
  Terminal,
  Send,
  Power,
  PowerOff,
  Wrench,
  ClipboardList,
  History,
  Download,
  Upload,
  Edit3,
  Trash2,
  Copy,
  ThumbsUp,
  ThumbsDown,
  Star,
  Award,
  ZapOff,
  Brain,
  Network,
  ShieldAlert,
  ShieldCheck,
  Hourglass,
  Rocket,
  Gauge,
  PieChart,
  LineChart
} from 'lucide-react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Input } from '@/components/ui/input';
import { Progress } from '@/components/ui/progress';
import { Separator } from '@/components/ui/separator';
import { ScrollArea } from '@/components/ui/scroll-area';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from '@/components/ui/dialog';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';

// ============ TYPES ============

interface Playbook {
  id: string;
  name: string;
  description: string;
  category: string;
  severity: string;
  status: string;
  steps: number[];
  estimatedMTTR: number;
  lastExecuted?: string;
  executionCount: number;
  successRate: number;
  tags: string[];
}

interface CaseItem {
  id: string;
  title: string;
  description: string;
  status: string;
  priority: string;
  severity: string;
  playbookId?: string;
  assignee: string;
  iocCount: number;
  source: string;
  createdAt: string;
  updatedAt: string;
  mttr?: number;
}

interface Integration {
  id: string;
  name: string;
  type: string;
  status: string;
  version: string;
  endpoint: string;
  healthStatus: string;
  uptime: number;
  actionCount: number;
  lastSync: string;
}

interface Workflow {
  id: string;
  name: string;
  description: string;
  status: string;
  trigger: { type: string; config: Record<string, string> };
  executions: number;
  successRate: number;
  avgExecutionTime: number;
  steps: Array<{ id: number; name: string; type: string }>;
}

interface AutomationRule {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  trigger: { type: string };
  priority: number;
  executionCount: number;
  lastExecuted?: string;
}

interface PlaybookRun {
  id: string;
  playbookId: string;
  playbookName: string;
  caseId?: string;
  status: string;
  triggeredBy: string;
  startedAt: string;
  completedAt?: string;
  duration?: number;
  currentStep: number;
  totalSteps: number;
}

interface SOARMetrics {
  overview: Record<string, number>;
  performance: Record<string, string | number>;
  executionStats: Record<string, number | string>;
  breakdowns: Record<string, Record<string, number>>;
  trends: Record<string, number[]>;
  topPerformers: Record<string, string>;
}

// ============ CONSTANTS ============

const PORT = 3195;

const SEVERITY_COLORS: Record<string, string> = {
  critical: 'bg-red-500 text-white',
  high: 'bg-orange-500 text-white',
  medium: 'bg-yellow-500 text-black',
  low: 'bg-green-500 text-white'
};

const STATUS_COLORS: Record<string, string> = {
  active: 'bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200',
  draft: 'bg-gray-100 text-gray-800 dark:bg-gray-800 dark:text-gray-200',
  archived: 'bg-blue-100 text-blue-800 dark:bg-blue-900 dark:text-blue-200',
  testing: 'bg-purple-100 text-purple-800 dark:bg-purple-900 dark:text-purple-200',
  connected: 'bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200',
  disconnected: 'bg-gray-100 text-gray-800 dark:bg-gray-800 dark:text-gray-200',
  error: 'bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200',
  open: 'bg-blue-100 text-blue-800 dark:bg-blue-900 dark:text-blue-200',
  'in-progress': 'bg-yellow-100 text-yellow-800 dark:bg-yellow-900 dark:text-yellow-200',
  escalated: 'bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200',
  resolved: 'bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200',
  closed: 'bg-gray-100 text-gray-800 dark:bg-gray-800 dark:text-gray-200',
  running: 'bg-blue-100 text-blue-800 dark:bg-blue-900 dark:text-blue-200',
  completed: 'bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200',
  failed: 'bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200'
};

const CATEGORY_ICONS: Record<string, React.ReactNode> = {
  malware: <Virus className="h-4 w-4" />,
  phishing: <Phishing className="h-4 w-4" />,
  'data-breach': <HardDrive className="h-4 w-4" />,
  ddos: <Network className="h-4 w-4" />,
  'insider-threat': <UserX className="h-4 w-4" />,
  ransomware: <Skull className="h-4 w-4" />,
  apt: <ShieldAlert className="h-4 w-4" />,
  compliance: <FileCheck className="h-4 w-4" />
};

const INTEGRATION_TYPE_ICONS: Record<string, React.ReactNode> = {
  siem: <Database className="h-5 w-5" />,
  edr: <Shield className="h-5 w-5" />,
  ticketing: <ClipboardList className="h-5 w-5" />,
  cloud: <Globe className="h-5 w-5" />,
  'threat-intel': <Brain className="h-5 w-5" />,
  soar: <Zap className="h-5 w-5" />,
  iam: <Users className="h-5 w-5" />,
  vulnerability: <Bug className="h-5 w-5" />,
  email: <Mail className="h-5 w-5" />,
  communication: <MessageSquare className="h-5 w-5" />
};

// ============ MAIN COMPONENT ============

export default function SoarPlatformDashboard() {
  const [activeTab, setActiveTab] = useState('command-center');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  
  // Data states
  const [playbooks, setPlaybooks] = useState<Playbook[]>([]);
  const [cases, setCases] = useState<CaseItem[]>([]);
  const [integrations, setIntegrations] = useState<Integration[]>([]);
  const [workflows, setWorkflows] = useState<Workflow[]>([]);
  const [automations, setAutomations] = useState<AutomationRule[]>([]);
  const [runs, setRuns] = useState<PlaybookRun[]>([]);
  const [metrics, setMetrics] = useState<SOARMetrics | null>(null);
  
  // UI states
  const [selectedPlaybook, setSelectedPlaybook] = useState<Playbook | null>(null);
  const [selectedCase, setSelectedCase] = useState<CaseItem | null>(null);
  const [selectedIntegration, setSelectedIntegration] = useState<Integration | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [filterStatus, setFilterStatus] = useState('all');
  const [filterSeverity, setFilterSeverity] = useState('all');

  // Fetch data from API
  const fetchData = useCallback(async (endpoint: string) => {
    try {
      const response = await fetch(`/?XTransformPort=${PORT}${endpoint}`);
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      return await response.json();
    } catch (err) {
      console.error(`Error fetching ${endpoint}:`, err);
      return null;
    }
  }, []);

  useEffect(() => {
    const loadAllData = async () => {
      setLoading(true);
      try {
        const [
          playbooksRes,
          casesRes,
          integrationsRes,
          workflowsRes,
          automationsRes,
          metricsRes
        ] = await Promise.all([
          fetchData('/api/playbooks'),
          fetchData('/api/cases'),
          fetchData('/api/integrations'),
          fetchData('/api/workflows'),
          fetchData('/api/automations'),
          fetchData('/api/metrics/soar')
        ]);

        if (playbooksRes?.playbooks) setPlaybooks(playbooksRes.playbooks);
        if (casesRes?.cases) setCases(casesRes.cases);
        if (integrationsRes?.integrations) setIntegrations(integrationsRes.integrations);
        if (workflowsRes?.workflows) setWorkflows(workflowsRes.workflows);
        if (automationsRes?.automations) setAutomations(automationsRes.automations);
        if (metricsRes) setMetrics(metricsRes);

        // Load runs for first playbook
        if (playbooksRes?.playbooks?.[0]) {
          const runsRes = await fetchData(`/api/playbooks/${playbooksRes.playbooks[0].id}/runs`);
          if (runsRes?.runs) setRuns(runsRes.runs);
        }

        setError(null);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Failed to load data');
      } finally {
        setLoading(false);
      }
    };

    loadAllData();
  }, [fetchData]);

  const handleExecutePlaybook = async (playbookId: string) => {
    try {
      const response = await fetch(`/?XTransformPort=${PORT}/api/playbooks/${playbookId}/execute`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ triggeredBy: 'dashboard-user' })
      });
      const result = await response.json();
      if (result.run) {
        setRuns(prev => [result.run, ...prev]);
        alert(`Playbook execution started! Run ID: ${result.run.id}`);
      }
    } catch (err) {
      console.error('Error executing playbook:', err);
    }
  };

  const handleToggleAutomation = async (automationId: string, currentEnabled: boolean) => {
    // Simulate toggle - in real app would call API
    setAutomations(prev =>
      prev.map(a => a.id === automationId ? { ...a, enabled: !currentEnabled } : a)
    );
  };

  const handleTriggerWorkflow = async (workflowId: string) => {
    try {
      const response = await fetch(`/?XTransformPort=${PORT}/api/workflows/${workflowId}/trigger`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ triggeredBy: 'dashboard-user' })
      });
      const result = await response.json();
      alert(`Workflow triggered! Execution ID: ${result.executionId}`);
    } catch (err) {
      console.error('Error triggering workflow:', err);
    }
  };

  // Filter helpers
  const filteredPlaybooks = playbooks.filter(pb => {
    const matchesSearch = pb.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
      pb.description.toLowerCase().includes(searchQuery.toLowerCase());
    const matchesStatus = filterStatus === 'all' || pb.status === filterStatus;
    return matchesSearch && matchesStatus;
  });

  const filteredCases = cases.filter(c => {
    const matchesSearch = c.title.toLowerCase().includes(searchQuery.toLowerCase());
    const matchesSeverity = filterSeverity === 'all' || c.severity === filterSeverity;
    return matchesSearch && matchesSeverity;
  });

  if (loading) {
    return (
      <div className="flex items-center justify-center min-h-[400px]">
        <div className="text-center space-y-4">
          <RefreshCw className="h-12 w-12 animate-spin mx-auto text-primary" />
          <p className="text-lg font-medium">Loading SOAR Platform...</p>
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="flex items-center justify-center min-h-[400px]">
        <Card className="max-w-md border-destructive">
          <CardContent className="pt-6 text-center space-y-4">
            <AlertTriangle className="h-12 w-12 mx-auto text-destructive" />
            <h3 className="text-lg font-semibold">Connection Error</h3>
            <p className="text-muted-foreground">{error}</p>
            <Button onClick={() => window.location.reload()}>
              <RefreshCw className="mr-2 h-4 w-4" /> Retry
            </Button>
          </CardContent>
        </Card>
      </div>
    );
  }

  return (
    <div className="space-y-6 p-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-3">
            <div className="p-2 bg-primary/10 rounded-lg">
              <Zap className="h-6 w-6 text-primary" />
            </div>
            <div>
              <h1 className="text-3xl font-bold tracking-tight">SOAR Platform</h1>
              <p className="text-muted-foreground">
                Security Orchestration, Automation and Response
              </p>
            </div>
          </div>
        </div>
        <div className="flex items-center gap-3">
          <Badge variant="outline" className="gap-1 px-3 py-1">
            <span className={`w-2 h-2 rounded-full bg-green-500`} />
            System Healthy
          </Badge>
          <Button variant="outline" size="sm" onClick={() => window.location.reload()}>
            <RefreshCw className="mr-2 h-4 w-4" /> Refresh
          </Button>
        </div>
      </div>

      {/* Main Tabs */}
      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList className="grid grid-cols-4 lg:grid-cols-8 h-auto gap-2 flex-wrap">
          <TabsTrigger value="command-center" className="gap-2">
            <Activity className="h-4 w-4" />
            <span className="hidden sm:inline">Command</span>
          </TabsTrigger>
          <TabsTrigger value="playbooks" className="gap-2">
            <FileText className="h-4 w-4" />
            <span className="hidden sm:inline">Playbooks</span>
          </TabsTrigger>
          <TabsTrigger value="cases" className="gap-2">
            <ClipboardList className="h-4 w-4" />
            <span className="hidden sm:inline">Cases</span>
          </TabsTrigger>
          <TabsTrigger value="integrations" className="gap-2">
            <Puzzle className="h-4 w-4" />
            <span className="hidden sm:inline">Integrations</span>
          </TabsTrigger>
          <TabsTrigger value="automations" className="gap-2">
            <Settings className="h-4 w-4" />
            <span className="hidden sm:inline">Automate</span>
          </TabsTrigger>
          <TabsTrigger value="workflows" className="gap-2">
            <GitBranch className="h-4 w-4" />
            <span className="hidden sm:inline">Workflows</span>
          </TabsTrigger>
          <TabsTrigger value="monitor" className="gap-2">
            <Eye className="h-4 w-4" />
            <span className="hidden sm:inline">Monitor</span>
          </TabsTrigger>
          <TabsTrigger value="reports" className="gap-2">
            <BarChart3 className="h-4 w-4" />
            <span className="hidden sm:inline">Reports</span>
          </TabsTrigger>
        </TabsList>

        {/* ===== COMMAND CENTER TAB ===== */}
        <TabsContent value="command-center" className="space-y-6 mt-6">
          {/* KPI Cards */}
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
            <Card className="border-l-4 border-l-blue-500">
              <CardContent className="pt-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm font-medium text-muted-foreground">Active Cases</p>
                    <p className="text-3xl font-bold">{metrics?.overview.openCases || 0}</p>
                    <p className="text-xs text-muted-foreground mt-1">
                      {cases.filter(c => c.status === 'escalated').length} escalated
                    </p>
                  </div>
                  <div className="p-3 bg-blue-100 dark:bg-blue-900 rounded-full">
                    <AlertCircle className="h-6 w-6 text-blue-600 dark:text-blue-300" />
                  </div>
                </div>
              </CardContent>
            </Card>

            <Card className="border-l-4 border-l-green-500">
              <CardContent className="pt-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm font-medium text-muted-foreground">Avg MTTR</p>
                    <p className="text-3xl font-bold">{metrics?.performance.avgMttr || 0}<span className="text-lg font-normal"> min</span></p>
                    <p className="text-xs text-green-600 flex items-center gap-1 mt-1">
                      <TrendingDown className="h-3 w-3" /> {metrics?.performance.mttrTrend}
                    </p>
                  </div>
                  <div className="p-3 bg-green-100 dark:bg-green-900 rounded-full">
                    <Timer className="h-6 w-6 text-green-600 dark:text-green-300" />
                  </div>
                </div>
              </CardContent>
            </Card>

            <Card className="border-l-4 border-l-purple-500">
              <CardContent className="pt-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm font-medium text-muted-foreground">Automation Rate</p>
                    <p className="text-3xl font-bold">{metrics?.performance.automationEfficiency || 0}<span className="text-lg font-normal">%</span></p>
                    <Progress value={Number(metrics?.performance.automationEfficiency) || 0} className="mt-2 h-1" />
                  </div>
                  <div className="p-3 bg-purple-100 dark:bg-purple-900 rounded-full">
                    <Zap className="h-6 w-6 text-purple-600 dark:text-purple-300" />
                  </div>
                </div>
              </CardContent>
            </Card>

            <Card className="border-l-4 border-l-orange-500">
              <CardContent className="pt-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm font-medium text-muted-foreground">Active Integrations</p>
                    <p className="text-3xl font-bold">{metrics?.overview.connectedIntegrations || 0}<span className="text-lg font-normal">/{metrics?.overview.totalIntegrations || 0}</span></p>
                    <p className="text-xs text-muted-foreground mt-1">
                      All systems operational
                    </p>
                  </div>
                  <div className="p-3 bg-orange-100 dark:bg-orange-900 rounded-full">
                    <Link2 className="h-6 w-6 text-orange-600 dark:text-orange-300" />
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Quick Actions & Recent Activity */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {/* Quick Actions */}
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base flex items-center gap-2">
                  <Rocket className="h-5 w-5" /> Quick Actions
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-3">
                <Button variant="outline" className="w-full justify-start gap-2" onClick={() => setActiveTab('playbooks')}>
                  <Play className="h-4 w-4 text-green-500" /> Execute Playbook
                </Button>
                <Button variant="outline" className="w-full justify-start gap-2" onClick={() => setActiveTab('cases')}>
                  <Plus className="h-4 w-4 text-blue-500" /> Create New Case
                </Button>
                <Button variant="outline" className="w-full justify-start gap-2" onClick={() => setActiveTab('automations')}>
                  <Settings className="h-4 w-4 text-purple-500" /> Configure Automation
                </Button>
                <Button variant="outline" className="w-full justify-start gap-2" onClick={() => setActiveTab('monitor')}>
                  <Eye className="h-4 w-4 text-orange-500" /> View Executions
                </Button>
              </CardContent>
            </Card>

            {/* Active Playbook Runs */}
            <Card className="lg:col-span-2">
              <CardHeader className="pb-3">
                <CardTitle className="text-base flex items-center justify-between">
                  <span className="flex items-center gap-2">
                    <Activity className="h-5 w-5" /> Active Executions
                  </span>
                  <Button variant="ghost" size="sm" onClick={() => setActiveTab('monitor')}>
                    View All <ChevronRight className="h-4 w-4 ml-1" />
                  </Button>
                </CardTitle>
              </CardHeader>
              <CardContent>
                <ScrollArea className="h-[240px]">
                  <div className="space-y-3">
                    {runs.filter(r => r.status === 'running').map(run => (
                      <div key={run.id} className="flex items-center gap-4 p-3 bg-muted/50 rounded-lg">
                        <div className="relative">
                          <div className="w-10 h-10 rounded-full bg-blue-100 dark:bg-blue-900 flex items-center justify-center">
                            <Play className="h-5 w-5 text-blue-600 dark:text-blue-300" />
                          </div>
                          <span className="absolute -bottom-1 -right-1 w-4 h-4 bg-blue-500 rounded-full border-2 border-background animate-pulse" />
                        </div>
                        <div className="flex-1 min-w-0">
                          <p className="font-medium truncate">{run.playbookName}</p>
                          <p className="text-sm text-muted-foreground">
                            Step {run.currentStep} of {run.totalSteps}
                          </p>
                        </div>
                        <div className="text-right">
                          <Badge variant="secondary" className="bg-blue-100 text-blue-800 dark:bg-blue-900 dark:text-blue-200">
                            Running
                          </Badge>
                        </div>
                      </div>
                    ))}
                    {runs.filter(r => r.status === 'running').length === 0 && (
                      <div className="text-center py-8 text-muted-foreground">
                        <Pause className="h-8 w-8 mx-auto mb-2 opacity-50" />
                        <p>No active executions</p>
                      </div>
                    )}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>
          </div>

          {/* Recent Cases & Top Playbooks */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Recent Cases */}
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base flex items-center justify-between">
                  <span className="flex items-center gap-2">
                    <ClipboardList className="h-5 w-5" /> Recent Cases
                  </span>
                  <Button variant="ghost" size="sm" onClick={() => setActiveTab('cases')}>
                    View All <ChevronRight className="h-4 w-4 ml-1" />
                  </Button>
                </CardTitle>
              </CardHeader>
              <CardContent>
                <ScrollArea className="h-[280px]">
                  <div className="space-y-3">
                    {cases.slice(0, 5).map(caseItem => (
                      <div key={caseItem.id} 
                           className="flex items-center gap-3 p-3 hover:bg-muted/50 rounded-lg cursor-pointer transition-colors"
                           onClick={() => { setSelectedCase(caseItem); setActiveTab('cases'); }}>
                        <div className={`w-2 h-8 rounded-full ${SEVERITY_COLORS[caseItem.severity]?.split(' ')[0] || 'bg-gray-400'}`} />
                        <div className="flex-1 min-w-0">
                          <p className="font-medium truncate">{caseItem.title}</p>
                          <div className="flex items-center gap-2 mt-1">
                            <Badge variant="outline" className={STATUS_COLORS[caseItem.status]}>
                              {caseItem.status.replace('-', ' ')}
                            </Badge>
                            <span className="text-xs text-muted-foreground">{caseItem.iocCount} IOCs</span>
                          </div>
                        </div>
                        <Clock className="h-4 w-4 text-muted-foreground" />
                        <span className="text-xs text-muted-foreground whitespace-nowrap">
                          {new Date(caseItem.createdAt).toLocaleDateString()}
                        </span>
                      </div>
                    ))}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>

            {/* Top Playbooks by Usage */}
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base flex items-center justify-between">
                  <span className="flex items-center gap-2">
                    <FileText className="h-5 w-5" /> Top Playbooks
                  </span>
                  <Button variant="ghost" size="sm" onClick={() => setActiveTab('playbooks')}>
                    View All <ChevronRight className="h-4 w-4 ml-1" />
                  </Button>
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  {[...playbooks]
                    .sort((a, b) => b.executionCount - a.executionCount)
                    .slice(0, 5)
                    .map((pb, index) => (
                      <div key={pb.id} className="flex items-center gap-3">
                        <div className={`w-8 h-8 rounded-full flex items-center justify-center text-sm font-bold ${
                          index === 0 ? 'bg-yellow-100 text-yellow-700 dark:bg-yellow-900 dark:text-yellow-300' :
                          index === 1 ? 'bg-gray-100 text-gray-700 dark:bg-gray-800 dark:text-gray-300' :
                          index === 2 ? 'bg-orange-100 text-orange-700 dark:bg-orange-900 dark:text-orange-300' :
                          'bg-muted text-muted-foreground'
                        }`}>
                          {index + 1}
                        </div>
                        <div className="flex-1 min-w-0">
                          <p className="font-medium truncate">{pb.name}</p>
                          <div className="flex items-center gap-2 mt-1">
                            <Progress value={pb.successRate} className="h-1 flex-1" />
                            <span className="text-xs text-muted-foreground">{pb.successRate}%</span>
                          </div>
                        </div>
                        <div className="text-right">
                          <p className="text-sm font-semibold">{pb.executionCount}</p>
                          <p className="text-xs text-muted-foreground">runs</p>
                        </div>
                      </div>
                    ))}
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* ===== PLAYBOOKS TAB ===== */}
        <TabsContent value="playbooks" className="space-y-6 mt-6">
          {/* Search and Filters */}
          <div className="flex flex-col sm:flex-row gap-4">
            <div className="relative flex-1">
              <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 h-4 w-4 text-muted-foreground" />
              <Input
                placeholder="Search playbooks..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="pl-10"
              />
            </div>
            <Select value={filterStatus} onValueChange={setFilterStatus}>
              <SelectTrigger className="w-[160px]">
                <Filter className="h-4 w-4 mr-2" />
                <SelectValue placeholder="Status" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Statuses</SelectItem>
                <SelectItem value="active">Active</SelectItem>
                <SelectItem value="draft">Draft</SelectItem>
                <SelectItem value="testing">Testing</SelectItem>
                <SelectItem value="archived">Archived</SelectItem>
              </SelectContent>
            </Select>
          </div>

          {/* Playbook Grid */}
          <div className="grid grid-cols-1 lg:grid-cols-2 xl:grid-cols-3 gap-4">
            {filteredPlaybooks.map(playbook => (
              <Card key={playbook.id} className="hover:shadow-md transition-shadow cursor-pointer"
                    onClick={() => setSelectedPlaybook(playbook)}>
                <CardHeader className="pb-3">
                  <div className="flex items-start justify-between">
                    <div className="flex items-center gap-2">
                      <div className="p-2 bg-primary/10 rounded-lg">
                        {CATEGORY_ICONS[playbook.category] || <FileText className="h-4 w-4" />}
                      </div>
                      <div>
                        <CardTitle className="text-base">{playbook.name}</CardTitle>
                        <CardDescription className="mt-1 line-clamp-2">
                          {playbook.description}
                        </CardDescription>
                      </div>
                    </div>
                    <Badge className={SEVERITY_COLORS[playbook.severity]}>
                      {playbook.severity}
                    </Badge>
                  </div>
                </CardHeader>
                <CardContent>
                  <div className="space-y-3">
                    <div className="flex items-center gap-2 flex-wrap">
                      <Badge variant="outline" className={STATUS_COLORS[playbook.status]}>
                        {playbook.status}
                      </Badge>
                      <Badge variant="secondary">{playbook.category.replace('-', ' ')}</Badge>
                    </div>
                    
                    <div className="grid grid-cols-3 gap-2 text-sm">
                      <div className="text-center p-2 bg-muted/50 rounded">
                        <p className="font-semibold">{playbook.steps.length}</p>
                        <p className="text-xs text-muted-foreground">Steps</p>
                      </div>
                      <div className="text-center p-2 bg-muted/50 rounded">
                        <p className="font-semibold">{playbook.estimatedMTTR}m</p>
                        <p className="text-xs text-muted-foreground">Est. MTTR</p>
                      </div>
                      <div className="text-center p-2 bg-muted/50 rounded">
                        <p className="font-semibold">{playbook.successRate}%</p>
                        <p className="text-xs text-muted-foreground">Success</p>
                      </div>
                    </div>

                    <div className="flex items-center gap-2 pt-2">
                      <Button size="sm" className="flex-1" onClick={(e) => { e.stopPropagation(); handleExecutePlaybook(playbook.id); }}>
                        <Play className="h-4 w-4 mr-1" /> Execute
                      </Button>
                      <Button size="sm" variant="outline" onClick={(e) => { e.stopPropagation(); setSelectedPlaybook(playbook); }}>
                        <Eye className="h-4 w-4" />
                      </Button>
                    </div>
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>

          {/* Playbook Detail Modal */}
          {selectedPlaybook && (
            <Dialog open={!!selectedPlaybook} onOpenChange={() => setSelectedPlaybook(null)}>
              <DialogContent className="max-w-3xl max-h-[80vh] overflow-y-auto">
                <DialogHeader>
                  <DialogTitle className="flex items-center gap-3">
                    {CATEGORY_ICONS[selectedPlaybook.category]}
                    {selectedPlaybook.name}
                  </DialogTitle>
                  <DialogDescription>{selectedPlaybook.description}</DialogDescription>
                </DialogHeader>
                
                <div className="space-y-6 mt-4">
                  {/* Metadata */}
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                    <div className="p-3 bg-muted/50 rounded-lg text-center">
                      <p className="text-2xl font-bold">{selectedPlaybook.executionCount}</p>
                      <p className="text-sm text-muted-foreground">Total Runs</p>
                    </div>
                    <div className="p-3 bg-muted/50 rounded-lg text-center">
                      <p className="text-2xl font-bold">{selectedPlaybook.successRate}%</p>
                      <p className="text-sm text-muted-foreground">Success Rate</p>
                    </div>
                    <div className="p-3 bg-muted/50 rounded-lg text-center">
                      <p className="text-2xl font-bold">{selectedPlaybook.estimatedMTTR}m</p>
                      <p className="text-sm text-muted-foreground">Est. MTTR</p>
                    </div>
                    <div className="p-3 bg-muted/50 rounded-lg text-center">
                      <p className="text-2xl font-bold">{selectedPlaybook.steps.length}</p>
                      <p className="text-sm text-muted-foreground">Steps</p>
                    </div>
                  </div>

                  {/* Steps Visualization */}
                  <div>
                    <h4 className="font-semibold mb-3 flex items-center gap-2">
                      <Layers className="h-5 w-5" /> Playbook Steps
                    </h4>
                    <div className="space-y-2">
                      {selectedPlaybook.steps.map((step, idx) => (
                        <div key={step} className="flex items-center gap-3 p-3 bg-muted/30 rounded-lg">
                          <div className="w-8 h-8 rounded-full bg-primary/10 flex items-center justify-center text-sm font-bold">
                            {idx + 1}
                          </div>
                          <div className="flex-1">
                            <p className="font-medium">Step {idx + 1}</p>
                          </div>
                          <Badge variant="outline">Automated</Badge>
                          <ArrowRight className="h-4 w-4 text-muted-foreground" />
                        </div>
                      ))}
                    </div>
                  </div>

                  {/* Tags */}
                  <div className="flex flex-wrap gap-2">
                    {selectedPlaybook.tags.map(tag => (
                      <Badge key={tag} variant="secondary">{tag}</Badge>
                    ))}
                  </div>
                </div>

                <DialogFooter>
                  <Button variant="outline" onClick={() => setSelectedPlaybook(null)}>
                    Close
                  </Button>
                  <Button onClick={() => handleExecutePlaybook(selectedPlaybook.id)}>
                    <Play className="h-4 w-4 mr-2" /> Execute Playbook
                  </Button>
                </DialogFooter>
              </DialogContent>
            </Dialog>
          )}
        </TabsContent>

        {/* ===== CASES TAB ===== */}
        <TabsContent value="cases" className="space-y-6 mt-6">
          {/* Case Stats */}
          <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
            {[
              { label: 'Open', count: cases.filter(c => c.status === 'open').length, color: 'text-blue-500', icon: AlertCircle },
              { label: 'In Progress', count: cases.filter(c => c.status === 'in-progress').length, color: 'text-yellow-500', icon: Clock },
              { label: 'Escalated', count: cases.filter(c => c.status === 'escalated').length, color: 'text-red-500', icon: AlertTriangle },
              { label: 'Resolved', count: cases.filter(c => c.status === 'resolved').length, color: 'text-green-500', icon: CheckCircle },
              { label: 'Closed', count: cases.filter(c => c.status === 'closed').length, color: 'text-gray-500', icon: Square }
            ].map(stat => (
              <Card key={stat.label}>
                <CardContent className="pt-4 pb-4 text-center">
                  <stat.icon className={`h-5 w-5 mx-auto mb-1 ${stat.color}`} />
                  <p className="text-2xl font-bold">{stat.count}</p>
                  <p className="text-xs text-muted-foreground">{stat.label}</p>
                </CardContent>
              </Card>
            ))}
          </div>

          {/* Case Table */}
          <Card>
            <CardHeader className="pb-3">
              <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
                <CardTitle className="text-base flex items-center gap-2">
                  <ClipboardList className="h-5 w-5" /> Security Cases
                </CardTitle>
                <div className="flex items-center gap-2">
                  <div className="relative">
                    <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                    <Input placeholder="Search cases..." value={searchQuery} onChange={(e) => setSearchQuery(e.target.value)} className="pl-10 w-[200px]" />
                  </div>
                  <Select value={filterSeverity} onValueChange={setFilterSeverity}>
                    <SelectTrigger className="w-[130px]">
                      <SelectValue placeholder="Severity" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All Severity</SelectItem>
                      <SelectItem value="critical">Critical</SelectItem>
                      <SelectItem value="high">High</SelectItem>
                      <SelectItem value="medium">Medium</SelectItem>
                      <SelectItem value="low">Low</SelectItem>
                    </SelectContent>
                  </Select>
                  <Button size="sm">
                    <Plus className="h-4 w-4 mr-1" /> New Case
                  </Button>
                </div>
              </div>
            </CardHeader>
            <CardContent>
              <ScrollArea className="h-[450px]">
                <table className="w-full">
                  <thead>
                    <tr className="border-b">
                      <th className="text-left py-3 px-2 font-medium text-sm">Case</th>
                      <th className="text-left py-3 px-2 font-medium text-sm hidden md:table-cell">Status</th>
                      <th className="text-left py-3 px-2 font-medium text-sm hidden lg:table-cell">Priority</th>
                      <th className="text-left py-3 px-2 font-medium text-sm hidden lg:table-cell">Source</th>
                      <th className="text-left py-3 px-2 font-medium text-sm hidden xl:table-cell">IOCs</th>
                      <th className="text-left py-3 px-2 font-medium text-sm">Created</th>
                      <th className="text-right py-3 px-2 font-medium text-sm">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredCases.map(caseItem => (
                      <tr key={caseItem.id} className="border-b hover:bg-muted/30 transition-colors">
                        <td className="py-3 px-2">
                          <div className="flex items-center gap-2">
                            <div className={`w-1 h-10 rounded ${SEVERITY_COLORS[caseItem.severity]?.split(' ')[0] || 'bg-gray-400'}`} />
                            <div>
                              <p className="font-medium max-w-[250px] truncate">{caseItem.title}</p>
                              <p className="text-xs text-muted-foreground">{caseItem.assignee}</p>
                            </div>
                          </div>
                        </td>
                        <td className="py-3 px-2 hidden md:table-cell">
                          <Badge variant="outline" className={STATUS_COLORS[caseItem.status]}>
                            {caseItem.status.replace('-', ' ')}
                          </Badge>
                        </td>
                        <td className="py-3 px-2 hidden lg:table-cell">
                          <Badge className={SEVERITY_COLORS[caseItem.priority]}>
                            {caseItem.priority}
                          </Badge>
                        </td>
                        <td className="py-3 px-2 hidden lg:table-cell">
                          <span className="text-sm capitalize">{caseItem.source.replace('-', ' ')}</span>
                        </td>
                        <td className="py-3 px-2 hidden xl:table-cell">
                          <span className="text-sm font-mono">{caseItem.iocCount}</span>
                        </td>
                        <td className="py-3 px-2">
                          <span className="text-sm text-muted-foreground">
                            {new Date(caseItem.createdAt).toLocaleDateString()}
                          </span>
                        </td>
                        <td className="py-3 px-2 text-right">
                          <Button variant="ghost" size="sm" onClick={() => setSelectedCase(caseItem)}>
                            <Eye className="h-4 w-4" />
                          </Button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </ScrollArea>
            </CardContent>
          </Card>

          {/* Case Detail Panel */}
          {selectedCase && (
            <Dialog open={!!selectedCase} onOpenChange={() => setSelectedCase(null)}>
              <DialogContent className="max-w-4xl max-h-[85vh] overflow-y-auto">
                <DialogHeader>
                  <DialogTitle className="flex items-center gap-3">
                    <ShieldAlert className="h-6 w-6 text-destructive" />
                    {selectedCase.title}
                  </DialogTitle>
                  <DialogDescription>ID: {selectedCase.id}</DialogDescription>
                </DialogHeader>

                <div className="space-y-6 mt-4">
                  {/* Case Header Info */}
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                    <div className="p-3 bg-muted/50 rounded-lg">
                      <p className="text-sm text-muted-foreground">Status</p>
                      <Badge className={STATUS_COLORS[selectedCase.status]}>{selectedCase.status.replace('-', ' ')}</Badge>
                    </div>
                    <div className="p-3 bg-muted/50 rounded-lg">
                      <p className="text-sm text-muted-foreground">Priority</p>
                      <Badge className={SEVERITY_COLORS[selectedCase.priority]}>{selectedCase.priority}</Badge>
                    </div>
                    <div className="p-3 bg-muted/50 rounded-lg">
                      <p className="text-sm text-muted-foreground">Source</p>
                      <p className="font-medium capitalize">{selectedCase.source.replace('-', ' ')}</p>
                    </div>
                    <div className="p-3 bg-muted/50 rounded-lg">
                      <p className="text-sm text-muted-foreground">Assignee</p>
                      <p className="font-medium text-sm truncate">{selectedCase.assignee}</p>
                    </div>
                  </div>

                  {/* Description */}
                  <div>
                    <h4 className="font-semibold mb-2">Description</h4>
                    <p className="text-muted-foreground bg-muted/30 p-3 rounded-lg">{selectedCase.description}</p>
                  </div>

                  {/* Timeline */}
                  <div>
                    <h4 className="font-semibold mb-3 flex items-center gap-2">
                      <History className="h-5 w-5" /> Case Timeline
                    </h4>
                    <div className="relative pl-6 border-l-2 border-muted space-y-4">
                      {['Case Created', 'Initial Assessment', 'Evidence Collection', 'Analysis In Progress'].map((event, idx) => (
                        <div key={idx} className="relative">
                          <div className="absolute -left-[25px] w-4 h-4 rounded-full bg-primary border-4 border-background" />
                          <div className="p-3 bg-muted/30 rounded-lg">
                            <p className="font-medium">{event}</p>
                            <p className="text-sm text-muted-foreground">
                              {new Date(Date.now() - (3 - idx) * 3600000).toLocaleString()}
                            </p>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>

                  {/* MTTR if resolved */}
                  {selectedCase.mttr && (
                    <div className="p-4 bg-green-50 dark:bg-green-950 rounded-lg">
                      <div className="flex items-center gap-2 text-green-700 dark:text-green-300">
                        <Timer className="h-5 w-5" />
                        <span className="font-semibold">Mean Time to Resolve: {selectedCase.mttr} minutes</span>
                      </div>
                    </div>
                  )}
                </div>

                <DialogFooter className="gap-2">
                  <Button variant="outline" onClick={() => setSelectedCase(null)}>Close</Button>
                  <Button variant="default">Update Case</Button>
                  <Button variant="destructive">Close Case</Button>
                </DialogFooter>
              </DialogContent>
            </Dialog>
          )}
        </TabsContent>

        {/* ===== INTEGRATIONS TAB ===== */}
        <TabsContent value="integrations" className="space-y-6 mt-6">
          {/* Integration Overview */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <Card className="border-green-200 dark:border-green-800">
              <CardContent className="pt-6">
                <div className="flex items-center gap-3">
                  <div className="p-2 bg-green-100 dark:bg-green-900 rounded-full">
                    <CheckCircle className="h-5 w-5 text-green-600 dark:text-green-300" />
                  </div>
                  <div>
                    <p className="text-2xl font-bold">{integrations.filter(i => i.status === 'connected').length}</p>
                    <p className="text-sm text-muted-foreground">Connected</p>
                  </div>
                </div>
              </CardContent>
            </Card>
            <Card className="border-yellow-200 dark:border-yellow-800">
              <CardContent className="pt-6">
                <div className="flex items-center gap-3">
                  <div className="p-2 bg-yellow-100 dark:bg-yellow-900 rounded-full">
                    <AlertTriangle className="h-5 w-5 text-yellow-600 dark:text-yellow-300" />
                  </div>
                  <div>
                    <p className="text-2xl font-bold">{integrations.filter(i => i.healthStatus === 'degraded').length}</p>
                    <p className="text-sm text-muted-foreground">Degraded</p>
                  </div>
                </div>
              </CardContent>
            </Card>
            <Card className="border-red-200 dark:border-red-800">
              <CardContent className="pt-6">
                <div className="flex items-center gap-3">
                  <div className="p-2 bg-red-100 dark:bg-red-900 rounded-full">
                    <X className="h-5 w-5 text-red-600 dark:text-red-300" />
                  </div>
                  <div>
                    <p className="text-2xl font-bold">{integrations.filter(i => i.status === 'disconnected' || i.status === 'error').length}</p>
                    <p className="text-sm text-muted-foreground">Disconnected/Error</p>
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Integration Cards */}
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
            {integrations.map(integration => (
              <Card key={integration.id} className="hover:shadow-md transition-shadow"
                    onClick={() => setSelectedIntegration(integration)}>
                <CardHeader className="pb-3">
                  <div className="flex items-start justify-between">
                    <div className="flex items-center gap-3">
                      <div className="p-2 bg-muted rounded-lg">
                        {INTEGRATION_TYPE_ICONS[integration.type] || <Server className="h-5 w-5" />}
                      </div>
                      <div>
                        <CardTitle className="text-base">{integration.name}</CardTitle>
                        <CardDescription className="capitalize">{integration.type.replace('-', ' ')}</CardDescription>
                      </div>
                    </div>
                    <Badge className={
                      integration.status === 'connected' ? 'bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200' :
                      integration.status === 'error' ? 'bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200' :
                      'bg-gray-100 text-gray-800 dark:bg-gray-800 dark:text-gray-200'
                    }>
                      {integration.status}
                    </Badge>
                  </div>
                </CardHeader>
                <CardContent>
                  <div className="space-y-3">
                    <div className="flex items-center justify-between text-sm">
                      <span className="text-muted-foreground">Version</span>
                      <span className="font-mono">{integration.version}</span>
                    </div>
                    <div className="flex items-center justify-between text-sm">
                      <span className="text-muted-foreground">Health</span>
                      <Badge variant="outline" className={
                        integration.healthStatus === 'healthy' ? 'text-green-600 border-green-600' :
                        'text-yellow-600 border-yellow-600'
                      }>
                        {integration.healthStatus}
                      </Badge>
                    </div>
                    <div className="flex items-center justify-between text-sm">
                      <span className="text-muted-foreground">Uptime</span>
                      <span className="font-medium">{integration.uptime}%</span>
                    </div>
                    <div className="flex items-center justify-between text-sm">
                      <span className="text-muted-foreground">Available Actions</span>
                      <span className="font-medium">{integration.actionCount}</span>
                    </div>
                    <Separator />
                    <div className="flex items-center gap-2">
                      <Button size="sm" variant="outline" className="flex-1" onClick={(e) => { e.stopPropagation(); }}>
                        <Eye className="h-4 w-4 mr-1" /> Actions
                      </Button>
                      <Button size="sm" variant="outline" onClick={(e) => { e.stopPropagation(); }}>
                        <Settings className="h-4 w-4" />
                      </Button>
                    </div>
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>

          {/* Integration Action Catalog */}
          {selectedIntegration && (
            <Dialog open={!!selectedIntegration} onOpenChange={() => setSelectedIntegration(null)}>
              <DialogContent className="max-w-3xl max-h-[80vh] overflow-y-auto">
                <DialogHeader>
                  <DialogTitle className="flex items-center gap-3">
                    {INTEGRATION_TYPE_ICONS[selectedIntegration.type]}
                    {selectedIntegration.name} - Action Catalog
                  </DialogTitle>
                  <DialogDescription>
                    Available actions for this integration ({selectedIntegration.actionCount} total)
                  </DialogDescription>
                </DialogHeader>

                <div className="mt-4">
                  <div className="space-y-3">
                    {Array.from({ length: selectedIntegration.actionCount }).map((_, idx) => (
                      <div key={idx} className="flex items-center gap-4 p-4 bg-muted/30 rounded-lg hover:bg-muted/50 transition-colors">
                        <div className="p-2 bg-primary/10 rounded">
                          <Terminal className="h-5 w-5 text-primary" />
                        </div>
                        <div className="flex-1">
                          <p className="font-medium">Action {idx + 1}: {['Search Events', 'Create Alert', 'Get Incident', 'Update Incident', 'Run Saved Search'][idx % 5]}</p>
                          <p className="text-sm text-muted-foreground">
                            {['Execute SPL search queries', 'Generate new security alert', 'Retrieve incident details', 'Modify incident status or fields', 'Execute pre-configured search'][idx % 5]}
                          </p>
                        </div>
                        <Badge variant="secondary">{['search', 'alerting', 'retrieval', 'management', 'automation'][idx % 5]}</Badge>
                        <Button size="sm" variant="outline">
                          <Play className="h-4 w-4 mr-1" /> Test
                        </Button>
                      </div>
                    ))}
                  </div>
                </div>

                <DialogFooter>
                  <Button variant="outline" onClick={() => setSelectedIntegration(null)}>Close</Button>
                </DialogFooter>
              </DialogContent>
            </Dialog>
          )}
        </TabsContent>

        {/* ===== AUTOMATIONS TAB ===== */}
        <TabsContent value="automations" className="space-y-6 mt-6">
          {/* Automation Stats */}
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            <Card>
              <CardContent className="pt-6 text-center">
                <Zap className="h-8 w-8 mx-auto text-primary mb-2" />
                <p className="text-3xl font-bold">{automations.length}</p>
                <p className="text-sm text-muted-foreground">Total Rules</p>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-6 text-center">
                <Power className="h-8 w-8 mx-auto text-green-500 mb-2" />
                <p className="text-3xl font-bold">{automations.filter(a => a.enabled).length}</p>
                <p className="text-sm text-muted-foreground">Active Rules</p>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-6 text-center">
                <Activity className="h-8 w-8 mx-auto text-blue-500 mb-2" />
                <p className="text-3xl font-bold">{automations.reduce((acc, a) => acc + a.executionCount, 0)}</p>
                <p className="text-sm text-muted-foreground">Total Triggers</p>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-6 text-center">
                <Gauge className="h-8 w-8 mx-auto text-purple-500 mb-2" />
                <p className="text-3xl font-bold">94%</p>
                <p className="text-sm text-muted-foreground">Avg Efficiency</p>
              </CardContent>
            </Card>
          </div>

          {/* Automation Rules List */}
          <div className="space-y-4">
            {automations.map(automation => (
              <Card key={automation.id} className={`${automation.enabled ? '' : 'opacity-60'}`}>
                <CardContent className="pt-6">
                  <div className="flex items-start gap-4">
                    {/* Toggle Switch */}
                    <button
                      onClick={() => handleToggleAutomation(automation.id, automation.enabled)}
                      className={`mt-1 relative inline-flex h-6 w-11 items-center rounded-full transition-colors ${
                        automation.enabled ? 'bg-primary' : 'bg-muted'
                      }`}
                    >
                      <span className={`inline-block h-4 w-4 transform rounded-full bg-white transition-transform ${
                        automation.enabled ? 'translate-x-6' : 'translate-x-1'
                      }`} />
                    </button>

                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2 mb-1">
                        <h3 className="font-semibold">{automation.name}</h3>
                        <Badge variant="outline" className="text-xs">
                          Priority: {automation.priority}
                        </Badge>
                        {automation.enabled ? (
                          <Badge className="bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200 text-xs">
                            Active
                          </Badge>
                        ) : (
                          <Badge variant="secondary" className="text-xs">
                            Disabled
                          </Badge>
                        )}
                      </div>
                      <p className="text-sm text-muted-foreground mb-3">{automation.description}</p>

                      <div className="flex flex-wrap items-center gap-4 text-sm">
                        <div className="flex items-center gap-1">
                          {automation.trigger.type === 'alert' && <Radio className="h-4 w-4 text-blue-500" />}
                          {automation.trigger.type === 'schedule' && <Calendar className="h-4 w-4 text-purple-500" />}
                          {automation.trigger.type === 'ioc-detected' && <Target className="h-4 w-4 text-red-500" />}
                          {automation.trigger.type === 'threshold' && <Gauge className="h-4 w-4 text-orange-500" />}
                          <span className="capitalize">{automation.trigger.type.replace('-', ' ')}</span>
                        </div>
                        <Separator orientation="vertical" className="h-4" />
                        <span className="text-muted-foreground">
                          <strong>{automation.executionCount}</strong> executions
                        </span>
                        {automation.lastExecuted && (
                          <>
                            <Separator orientation="vertical" className="h-4" />
                            <span className="text-muted-foreground">
                              Last: {new Date(automation.lastExecuted).toLocaleDateString()}
                            </span>
                          </>
                        )}
                      </div>
                    </div>

                    <div className="flex items-center gap-2">
                      <Button variant="ghost" size="sm">
                        <Edit3 className="h-4 w-4" />
                      </Button>
                      <Button variant="ghost" size="sm">
                        <MoreVertical className="h-4 w-4" />
                      </Button>
                    </div>
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>

        {/* ===== WORKFLOWS TAB ===== */}
        <TabsContent value="workflows" className="space-y-6 mt-6">
          {/* Workflow Stats */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center gap-3">
                  <GitBranch className="h-8 w-8 text-primary" />
                  <div>
                    <p className="text-2xl font-bold">{workflows.length}</p>
                    <p className="text-sm text-muted-foreground">Total Workflows</p>
                  </div>
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center gap-3">
                  <Play className="h-8 w-8 text-green-500" />
                  <div>
                    <p className="text-2xl font-bold">{workflows.filter(w => w.status === 'active').length}</p>
                    <p className="text-sm text-muted-foreground">Active Workflows</p>
                  </div>
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center gap-3">
                  <Activity className="h-8 w-8 text-blue-500" />
                  <div>
                    <p className="text-2xl font-bold">{workflows.reduce((acc, w) => acc + w.executions, 0).toLocaleString()}</p>
                    <p className="text-sm text-muted-foreground">Total Executions</p>
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Workflow Cards */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {workflows.map(workflow => (
              <Card key={workflow.id}>
                <CardHeader className="pb-3">
                  <div className="flex items-start justify-between">
                    <div>
                      <CardTitle className="text-base flex items-center gap-2">
                        <GitBranch className="h-5 w-5 text-primary" />
                        {workflow.name}
                      </CardTitle>
                      <CardDescription className="mt-1">{workflow.description}</CardDescription>
                    </div>
                    <Badge className={workflow.status === 'active' ? 'bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200' : 'bg-gray-100 text-gray-800'}>
                      {workflow.status}
                    </Badge>
                  </div>
                </CardHeader>
                <CardContent>
                  <div className="space-y-4">
                    {/* Trigger Info */}
                    <div className="flex items-center gap-2 p-2 bg-muted/30 rounded">
                      {workflow.trigger.type === 'event' && <Radio className="h-4 w-4 text-blue-500" />}
                      {workflow.trigger.type === 'schedule' && <Calendar className="h-4 w-4 text-purple-500" />}
                      {workflow.trigger.type === 'alert' && <AlertCircle className="h-4 w-4 text-red-500" />}
                      {workflow.trigger.type === 'manual' && <MousePointer className="h-4 w-4 text-gray-500" />}
                      <span className="text-sm capitalize">Trigger: {workflow.trigger.type}</span>
                    </div>

                    {/* Steps Preview */}
                    <div>
                      <p className="text-sm font-medium mb-2">Steps ({workflow.steps.length})</p>
                      <div className="flex flex-wrap gap-2">
                        {workflow.steps.slice(0, 4).map((step, idx) => (
                          <div key={step.id} className="flex items-center gap-1 text-xs bg-muted px-2 py-1 rounded">
                            <span className="font-mono">{idx + 1}</span>
                            <span>{step.name}</span>
                            {idx < Math.min(workflow.steps.length, 4) - 1 && <ChevronRight className="h-3 w-3" />}
                          </div>
                        ))}
                        {workflow.steps.length > 4 && (
                          <span className="text-xs text-muted-foreground">+{workflow.steps.length - 4} more</span>
                        )}
                      </div>
                    </div>

                    {/* Metrics */}
                    <div className="grid grid-cols-3 gap-2 text-sm">
                      <div className="text-center p-2 bg-muted/30 rounded">
                        <p className="font-semibold">{workflow.executions.toLocaleString()}</p>
                        <p className="text-xs text-muted-foreground">Runs</p>
                      </div>
                      <div className="text-center p-2 bg-muted/30 rounded">
                        <p className="font-semibold">{workflow.successRate}%</p>
                        <p className="text-xs text-muted-foreground">Success</p>
                      </div>
                      <div className="text-center p-2 bg-muted/30 rounded">
                        <p className="font-semibold">{workflow.avgExecutionTime}s</p>
                        <p className="text-xs text-muted-foreground">Avg Time</p>
                      </div>
                    </div>

                    <Button 
                      className="w-full" 
                      disabled={workflow.status !== 'active'}
                      onClick={() => handleTriggerWorkflow(workflow.id)}
                    >
                      <Play className="h-4 w-4 mr-2" /> Trigger Workflow
                    </Button>
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>

        {/* ===== MONITOR TAB ===== */}
        <TabsContent value="monitor" className="space-y-6 mt-6">
          {/* Execution Status Summary */}
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            <Card className="border-blue-200 dark:border-blue-800">
              <CardContent className="pt-6 text-center">
                <Play className="h-8 w-8 mx-auto text-blue-500 mb-2" />
                <p className="text-3xl font-bold">{runs.filter(r => r.status === 'running').length}</p>
                <p className="text-sm text-muted-foreground">Running</p>
              </CardContent>
            </Card>
            <Card className="border-green-200 dark:border-green-800">
              <CardContent className="pt-6 text-center">
                <CheckCircle className="h-8 w-8 mx-auto text-green-500 mb-2" />
                <p className="text-3xl font-bold">{runs.filter(r => r.status === 'completed').length}</p>
                <p className="text-sm text-muted-foreground">Completed</p>
              </CardContent>
            </Card>
            <Card className="border-red-200 dark:border-red-800">
              <CardContent className="pt-6 text-center">
                <X className="h-8 w-8 mx-auto text-red-500 mb-2" />
                <p className="text-3xl font-bold">{runs.filter(r => r.status === 'failed').length}</p>
                <p className="text-sm text-muted-foreground">Failed</p>
              </CardContent>
            </Card>
            <Card className="border-gray-200 dark:border-gray-800">
              <CardContent className="pt-6 text-center">
                <Square className="h-8 w-8 mx-auto text-gray-500 mb-2" />
                <p className="text-3xl font-bold">{runs.filter(r => r.status === 'cancelled').length}</p>
                <p className="text-sm text-muted-foreground">Cancelled</p>
              </CardContent>
            </Card>
          </div>

          {/* Run History Table */}
          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="text-base flex items-center gap-2">
                <History className="h-5 w-5" /> Execution History
              </CardTitle>
            </CardHeader>
            <CardContent>
              <ScrollArea className="h-[400px]">
                <table className="w-full">
                  <thead>
                    <tr className="border-b">
                      <th className="text-left py-3 px-2 font-medium text-sm">Playbook</th>
                      <th className="text-left py-3 px-2 font-medium text-sm hidden md:table-cell">Status</th>
                      <th className="text-left py-3 px-2 font-medium text-sm hidden lg:table-cell">Progress</th>
                      <th className="text-left py-3 px-2 font-medium text-sm hidden xl:table-cell">Duration</th>
                      <th className="text-left py-3 px-2 font-medium text-sm">Started</th>
                      <th className="text-right py-3 px-2 font-medium text-sm">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {runs.map(run => (
                      <tr key={run.id} className="border-b hover:bg-muted/30 transition-colors">
                        <td className="py-3 px-2">
                          <div>
                            <p className="font-medium">{run.playbookName}</p>
                            <p className="text-xs text-muted-foreground">by {run.triggeredBy}</p>
                          </div>
                        </td>
                        <td className="py-3 px-2 hidden md:table-cell">
                          <Badge className={
                            run.status === 'running' ? 'bg-blue-100 text-blue-800' :
                            run.status === 'completed' ? 'bg-green-100 text-green-800' :
                            run.status === 'failed' ? 'bg-red-100 text-red-800' :
                            'bg-gray-100 text-gray-800'
                          }>
                            {run.status}
                          </Badge>
                        </td>
                        <td className="py-3 px-2 hidden lg:table-cell">
                          <div className="flex items-center gap-2">
                            <Progress value={(run.currentStep / run.totalSteps) * 100} className="h-2 w-24" />
                            <span className="text-xs text-muted-foreground">{run.currentStep}/{run.totalSteps}</span>
                          </div>
                        </td>
                        <td className="py-3 px-2 hidden xl:table-cell">
                          <span className="text-sm font-mono">
                            {run.duration ? `${Math.round(run.duration / 60)}m` : '-'}
                          </span>
                        </td>
                        <td className="py-3 px-2">
                          <span className="text-sm text-muted-foreground">
                            {new Date(run.startedAt).toLocaleString()}
                          </span>
                        </td>
                        <td className="py-3 px-2 text-right">
                          {run.status === 'running' ? (
                            <Button variant="outline" size="sm">
                              <Square className="h-4 w-4 mr-1" /> Stop
                            </Button>
                          ) : (
                            <Button variant="ghost" size="sm">
                              <Eye className="h-4 w-4" />
                            </Button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </ScrollArea>
            </CardContent>
          </Card>
        </TabsContent>

        {/* ===== REPORTS TAB ===== */}
        <TabsContent value="reports" className="space-y-6 mt-6">
          {/* Executive Summary */}
          <Card>
            <CardHeader>
              <CardTitle className="text-lg flex items-center gap-2">
                <Award className="h-6 w-6" /> Executive Summary
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
                <div className="text-center p-4 bg-gradient-to-br from-green-50 to-emerald-100 dark:from-green-950 dark:to-emerald-900 rounded-xl">
                  <p className="text-4xl font-bold text-green-600 dark:text-green-300">87</p>
                  <p className="text-sm text-muted-foreground mt-1">Efficiency Score</p>
                  <TrendingUp className="h-5 w-5 mx-auto mt-2 text-green-500" />
                </div>
                <div className="text-center p-4 bg-gradient-to-br from-blue-50 to-indigo-100 dark:from-blue-950 dark:to-indigo-900 rounded-xl">
                  <p className="text-4xl font-bold text-blue-600 dark:text-blue-300">44%</p>
                  <p className="text-sm text-muted-foreground mt-1">Improvement</p>
                  <TrendingUp className="h-5 w-5 mx-auto mt-2 text-blue-500" />
                </div>
                <div className="text-center p-4 bg-gradient-to-br from-purple-50 to-violet-100 dark:from-purple-950 dark:to-violet-900 rounded-xl">
                  <p className="text-4xl font-bold text-purple-600 dark:text-purple-300">$2.4M</p>
                  <p className="text-sm text-muted-foreground mt-1">Annual Savings</p>
                  <DollarSign className="h-5 w-5 mx-auto mt-2 text-purple-500" />
                </div>
                <div className="text-center p-4 bg-gradient-to-br from-orange-50 to-amber-100 dark:from-orange-950 dark:to-amber-900 rounded-xl">
                  <p className="text-4xl font-bold text-orange-600 dark:text-orange-300">1240</p>
                  <p className="text-sm text-muted-foreground mt-1">Hours Saved</p>
                  <Clock className="h-5 w-5 mx-auto mt-2 text-orange-500" />
                </div>
              </div>
            </CardContent>
          </Card>

          {/* MTTR Analysis */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <Card>
              <CardHeader>
                <CardTitle className="text-base flex items-center gap-2">
                  <Timer className="h-5 w-5" /> MTTR Analysis
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  <div className="flex items-center justify-between p-3 bg-muted/30 rounded-lg">
                    <span>Current Average MTTR</span>
                    <span className="text-2xl font-bold">44 min</span>
                  </div>
                  <div className="flex items-center justify-between p-3 bg-muted/30 rounded-lg">
                    <span>Baseline MTTR</span>
                    <span className="text-lg text-muted-foreground">78 min</span>
                  </div>
                  <div className="flex items-center justify-between p-3 bg-green-50 dark:bg-green-950 rounded-lg">
                    <span className="text-green-700 dark:text-green-300">Improvement</span>
                    <span className="text-lg font-bold text-green-600 dark:text-green-400">44% ↓</span>
                  </div>
                  
                  <h4 className="font-semibold pt-2">MTTR by Category</h4>
                  {[
                    { name: 'Malware', current: 42, baseline: 85 },
                    { name: 'Phishing', current: 28, baseline: 55 },
                    { name: 'Data Breach', current: 68, baseline: 145 },
                    { name: 'DDoS', current: 15, baseline: 35 },
                    { name: 'Insider Threat', current: 52, baseline: 95 }
                  ].map(cat => (
                    <div key={cat.name} className="space-y-1">
                      <div className="flex justify-between text-sm">
                        <span>{cat.name}</span>
                        <span>{cat.current}min (was {cat.baseline})</span>
                      </div>
                      <div className="flex gap-1">
                        <Progress value={(cat.current / cat.baseline) * 100} className="h-2 flex-1" />
                        <span className="text-xs text-green-600">
                          {Math.round(((cat.baseline - cat.current) / cat.baseline) * 100)}%↓
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>

            {/* Automation Impact */}
            <Card>
              <CardHeader>
                <CardTitle className="text-base flex items-center gap-2">
                  <Zap className="h-5 w-5" /> Automation Impact
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  <div className="text-center p-4 bg-primary/10 rounded-xl">
                    <p className="text-5xl font-bold text-primary">85%</p>
                    <p className="text-muted-foreground mt-1">Automation Rate</p>
                    <p className="text-sm text-green-600 mt-2">+23% from baseline</p>
                  </div>

                  <div className="grid grid-cols-2 gap-3">
                    <div className="p-3 bg-muted/30 rounded-lg text-center">
                      <p className="text-xl font-bold">$450K</p>
                      <p className="text-xs text-muted-foreground">Implementation Cost</p>
                    </div>
                    <div className="p-3 bg-muted/30 rounded-lg text-center">
                      <p className="text-xl font-bold">$120K</p>
                      <p className="text-xs text-muted-foreground">Annual Ops Cost</p>
                    </div>
                    <div className="p-3 bg-green-50 dark:bg-green-950 rounded-lg text-center col-span-2">
                      <p className="text-xl font-bold text-green-600">520%</p>
                      <p className="text-xs text-green-600">3-Year ROI</p>
                    </div>
                  </div>

                  <h4 className="font-semibold pt-2">Time Saved Per Incident</h4>
                  <div className="space-y-2">
                    {[
                      { type: 'Fully Automated', time: 34, icon: Zap },
                      { type: 'Semi-Automated', time: 18, icon: Settings },
                      { type: 'Manual', time: 0, icon: Users }
                    ].map(item => (
                      <div key={item.type} className="flex items-center justify-between p-2 bg-muted/20 rounded">
                        <div className="flex items-center gap-2">
                          <item.icon className="h-4 w-4 text-muted-foreground" />
                          <span className="text-sm">{item.type}</span>
                        </div>
                        <span className="font-mono font-bold">{item.time > 0 ? `-${item.time}min` : '-'}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Playbook Performance */}
          <Card>
            <CardHeader>
              <CardTitle className="text-base flex items-center gap-2">
                <BarChart3 className="h-5 w-5" /> Playbook Performance
              </CardTitle>
            </CardHeader>
            <CardContent>
              <ScrollArea className="h-[300px]">
                <table className="w-full">
                  <thead>
                    <tr className="border-b">
                      <th className="text-left py-2 px-2 font-medium text-sm">Playbook</th>
                      <th className="text-left py-2 px-2 font-medium text-sm hidden md:table-cell">Category</th>
                      <th className="text-center py-2 px-2 font-medium text-sm">Runs</th>
                      <th className="text-center py-2 px-2 font-medium text-sm">Success</th>
                      <th className="text-center py-2 px-2 font-medium text-sm hidden lg:table-cell">Rating</th>
                    </tr>
                  </thead>
                  <tbody>
                    {playbooks.map(pb => (
                      <tr key={pb.id} className="border-b">
                        <td className="py-2 px-2 font-medium">{pb.name}</td>
                        <td className="py-2 px-2 hidden md:table-cell capitalize">{pb.category.replace('-', ' ')}</td>
                        <td className="py-2 px-2 text-center">{pb.executionCount}</td>
                        <td className="py-2 px-2 text-center">
                          <span className={pb.successRate >= 95 ? 'text-green-600' : pb.successRate >= 85 ? 'text-yellow-600' : 'text-red-600'}>
                            {pb.successRate}%
                          </span>
                        </td>
                        <td className="py-2 px-2 text-center hidden lg:table-cell">
                          <Badge variant="outline" className={
                            pb.successRate >= 95 ? 'border-green-500 text-green-600' :
                            pb.successRate >= 85 ? 'border-yellow-500 text-yellow-600' :
                            'border-red-500 text-red-600'
                          }>
                            {pb.successRate >= 95 ? 'Excellent' : pb.successRate >= 85 ? 'Good' : 'Needs Improvement'}
                          </Badge>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </ScrollArea>
            </CardContent>
          </Card>

          {/* Recommendations */}
          <Card>
            <CardHeader>
              <CardTitle className="text-base flex items-center gap-2">
                <Lightbulb className="h-5 w-5" /> Recommendations
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="space-y-3">
                {[
                  {
                    priority: 'high',
                    title: 'Implement parallel execution for Data Breach playbook',
                    impact: '~25% MTTR reduction',
                    effort: 'Medium'
                  },
                  {
                    priority: 'medium',
                    title: 'Enable Vulnerability Critical Patch automation rule',
                    impact: '~40% faster CVE response',
                    effort: 'Low'
                  },
                  {
                    priority: 'low',
                    title: 'Conduct APT playbook tabletop exercise',
                    impact: 'Improved analyst readiness',
                    effort: 'High'
                  }
                ].map((rec, idx) => (
                  <div key={idx} className="flex items-start gap-4 p-4 bg-muted/30 rounded-lg">
                    <Badge className={
                      rec.priority === 'high' ? 'bg-red-100 text-red-800' :
                      rec.priority === 'medium' ? 'bg-yellow-100 text-yellow-800' :
                      'bg-blue-100 text-blue-800'
                    }>
                      {rec.priority}
                    </Badge>
                    <div className="flex-1">
                      <p className="font-medium">{rec.title}</p>
                      <div className="flex items-center gap-4 mt-1 text-sm text-muted-foreground">
                        <span>Impact: {rec.impact}</span>
                        <span>Effort: {rec.effort}</span>
                      </div>
                    </div>
                    <Button size="sm" variant="outline">Implement</Button>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}

// Additional icons used
function MousePointer(props: React.SVGProps<SVGSVGElement>) {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}>
      <path d="M3 3l7.07 16.97 2.51-7.39 7.39-2.51L3 3z"/>
      <path d="M13 13l6 6"/>
    </svg>
  );
}

function DollarSign(props: React.SVGProps<SVGSVGElement>) {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}>
      <line x1="12" y1="1" x2="12" y2="23"/>
      <path d="M17 5H9.5a3.5 3.5 0 0 0 0 7h5a3.5 3.5 0 0 1 0 7H6"/>
    </svg>
  );
}

function Lightbulb(props: React.SVGProps<SVGSVGElement>) {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}>
      <path d="M15 14c.2-1 .7-1.7 1.5-2.5 1-.9 1.5-2.2 1.5-3.5A6 6 0 0 0 6 8c0 1 .2 2.2 1.5 3.5.7.7 1.3 1.5 1.5 2.5"/>
      <path d="M9 18h6"/>
      <path d="M10 22h4"/>
    </svg>
  );
}
