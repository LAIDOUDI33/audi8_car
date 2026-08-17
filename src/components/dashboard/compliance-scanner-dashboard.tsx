'use client';

import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { Badge } from '@/components/ui/badge';
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Progress } from '@/components/ui/progress';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Separator } from '@/components/ui/separator';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Checkbox } from '@/components/ui/checkbox';
import {
  ShieldCheck,
  FileCheck,
  AlertTriangle,
  CheckCircle,
  XCircle,
  Clock,
  TrendingUp,
  Download,
  BookOpen,
  ClipboardList,
  BarChart3,
  PieChart,
  Filter,
  Search,
  Settings,
  FileText,
  Users,
  Upload,
  Eye,
  Plus,
  Calendar,
  Target,
  Activity,
  Lock,
  Globe,
  CreditCard,
  Building2,
  Award,
  Zap,
  ChevronRight,
  ChevronDown,
  MoreHorizontal,
  RefreshCw,
  FileSpreadsheet,
  FileDown,
  AlertCircle,
  Info,
  ExternalLink
} from 'lucide-react';

// Types
interface Framework {
  id: string;
  name: string;
  version: string;
  description: string;
  category: string;
  controlCount: number;
}

interface Control {
  id: string;
  frameworkId: string;
  code: string;
  title: string;
  description: string;
  category: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  status: 'compliant' | 'partial' | 'non-compliant' | 'not-assessed' | 'not-applicable';
  evidenceRequired: string[];
  evidenceUploaded: EvidenceItem[];
  riskLevel: number;
  remediation?: string;
}

interface EvidenceItem {
  id: string;
  fileName: string;
  type: string;
  uploadedAt: string;
  uploadedBy: string;
  status: 'approved' | 'pending' | 'rejected';
  size: number;
}

interface Scan {
  id: string;
  name: string;
  frameworks: string[];
  status: 'running' | 'completed' | 'failed' | 'scheduled';
  progress: number;
  startedAt: string;
  completedAt?: string;
  overallScore: number;
  totalControls: number;
  compliantControls: number;
  partialControls: number;
  nonCompliantControls: number;
}

interface RemediationTask {
  id: string;
  controlId: string;
  controlCode: string;
  title: string;
  description: string;
  priority: 'critical' | 'high' | 'medium' | 'low';
  status: 'open' | 'in-progress' | 'testing' | 'completed' | 'deferred';
  assignedTo: string;
  dueDate: string;
  estimatedHours: number;
  actualHours?: number;
  progress: number;
}

interface PolicyDocument {
  id: string;
  title: string;
  version: string;
  category: string;
  frameworks: string[];
  status: 'draft' | 'review' | 'approved' | 'archived';
  owner: string;
  lastReviewed: string;
  nextReview: string;
  description: string;
}

interface AuditEntry {
  id: string;
  timestamp: string;
  userId: string;
  action: string;
  resourceType: string;
  resourceId: string;
  details: string;
  ipAddress: string;
}

interface DashboardMetrics {
  totalScans: number;
  activeScans: number;
  averageScore: number;
  criticalIssues: number;
  openRemediations: number;
  policiesDueForReview: number;
  lastScanDate: string;
  trendData: TrendPoint[];
  frameworkScores: FrameworkScore[];
}

interface TrendPoint {
  date: string;
  score: number;
}

interface FrameworkScore {
  frameworkId: string;
  frameworkName: string;
  score: number;
  change: number;
}

// API helper
const API_BASE = '/?XTransformPort=3186';

async function fetchApi<T>(endpoint: string): Promise<T> {
  const response = await fetch(`${API_BASE}${endpoint}`);
  if (!response.ok) throw new Error(`API Error: ${response.status}`);
  return response.json();
}

// Status badge component
function StatusBadge({ status }: { status: string }) {
  const variants: Record<string, { color: string; icon: React.ReactNode; label: string }> = {
    compliant: { color: 'bg-green-100 text-green-800 border-green-200', icon: <CheckCircle className="w-3 h-3" />, label: 'Compliant' },
    partial: { color: 'bg-yellow-100 text-yellow-800 border-yellow-200', icon: <AlertTriangle className="w-3 h-3" />, label: 'Partial' },
    'non-compliant': { color: 'bg-red-100 text-red-800 border-red-200', icon: <XCircle className="w-3 h-3" />, label: 'Non-Compliant' },
    'not-assessed': { color: 'bg-gray-100 text-gray-800 border-gray-200', icon: <Clock className="w-3 h-3" />, label: 'Not Assessed' },
    'not-applicable': { color: 'bg-blue-100 text-blue-800 border-blue-200', icon: <Info className="w-3 h-3" />, label: 'N/A' },
    running: { color: 'bg-blue-100 text-blue-800 border-blue-200', icon: <Activity className="w-3 h-3 animate-pulse" />, label: 'Running' },
    completed: { color: 'bg-green-100 text-green-800 border-green-200', icon: <CheckCircle className="w-3 h-3" />, label: 'Completed' },
    scheduled: { color: 'bg-purple-100 text-purple-800 border-purple-200', icon: <Calendar className="w-3 h-3" />, label: 'Scheduled' },
    failed: { color: 'bg-red-100 text-red-800 border-red-200', icon: <XCircle className="w-3 h-3" />, label: 'Failed' },
    approved: { color: 'bg-green-100 text-green-800 border-green-200', icon: <CheckCircle className="w-3 h-3" />, label: 'Approved' },
    pending: { color: 'bg-yellow-100 text-yellow-800 border-yellow-200', icon: <Clock className="w-3 h-3" />, label: 'Pending' },
    rejected: { color: 'bg-red-100 text-red-800 border-red-200', icon: <XCircle className="w-3 h-3" />, label: 'Rejected' },
    draft: { color: 'bg-gray-100 text-gray-800 border-gray-200', icon: <FileText className="w-3 h-3" />, label: 'Draft' },
    review: { color: 'bg-blue-100 text-blue-800 border-blue-200', icon: <Eye className="w-3 h-3" />, label: 'In Review' },
    archived: { color: 'bg-slate-100 text-slate-800 border-slate-200', icon: <FileText className="w-3 h-3" />, label: 'Archived' },
    'open': { color: 'bg-orange-100 text-orange-800 border-orange-200', icon: <AlertCircle className="w-3 h-3" />, label: 'Open' },
    'in-progress': { color: 'bg-blue-100 text-blue-800 border-blue-200', icon: <Activity className="w-3 h-3" />, label: 'In Progress' },
    testing: { color: 'bg-purple-100 text-purple-800 border-purple-200', icon: <Zap className="w-3 h-3" />, label: 'Testing' },
    completed: { color: 'bg-green-100 text-green-800 border-green-200', icon: <CheckCircle className="w-3 h-3" />, label: 'Completed' },
    deferred: { color: 'bg-yellow-100 text-yellow-800 border-yellow-200', icon: <Clock className="w-3 h-3" />, label: 'Deferred' }
  };

  const variant = variants[status] || variants['not-assessed'];

  return (
    <Badge variant="outline" className={`${variant.color} flex items-center gap-1`}>
      {variant.icon}
      {variant.label}
    </Badge>
  );
}

// Severity badge
function SeverityBadge({ severity }: { severity: string }) {
  const colors: Record<string, string> = {
    critical: 'bg-red-500 text-white',
    high: 'bg-orange-500 text-white',
    medium: 'bg-yellow-500 text-black',
    low: 'bg-green-500 text-white'
  };

  return (
    <span className={`px-2 py-0.5 rounded-full text-xs font-medium ${colors[severity] || colors.low}`}>
      {severity?.toUpperCase()}
    </span>
  );
}

// Score circle component
function ScoreCircle({ score, size = 80, label }: { score: number; size?: number; label?: string }) {
  const radius = (size - 10) / 2;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (score / 100) * circumference;
  
  const getColor = () => {
    if (score >= 90) return '#22c55e';
    if (score >= 75) return '#84cc16';
    if (score >= 60) return '#eab308';
    if (score >= 40) return '#f97316';
    return '#ef4444';
  };

  return (
    <div className="flex flex-col items-center gap-1">
      <div className="relative" style={{ width: size, height: size }}>
        <svg width={size} height={size} className="-rotate-90">
          <circle cx={size / 2} cy={size / 2} r={radius} fill="none" stroke="#e5e7eb" strokeWidth="8" />
          <circle 
            cx={size / 2} 
            cy={size / 2} 
            r={radius} 
            fill="none" 
            stroke={getColor()} 
            strokeWidth="8"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={offset}
            style={{ transition: 'stroke-dashoffset 0.5s ease' }}
          />
        </svg>
        <div className="absolute inset-0 flex items-center justify-center">
          <span className="text-xl font-bold">{score}%</span>
        </div>
      </div>
      {label && <span className="text-xs text-muted-foreground">{label}</span>}
    </div>
  );
}

// Framework icons
function getFrameworkIcon(frameworkId: string) {
  const icons: Record<string, React.ReactNode> = {
    gdpr: <Globe className="w-5 h-5 text-blue-600" />,
    hipaa: <Building2 className="w-5 h-5 text-green-600" />,
    'pci-dss': <CreditCard className="w-5 h-5 text-purple-600" />,
    soc2: <Award className="w-5 h-5 text-orange-600" />,
    iso27001: <ShieldCheck className="w-5 h-5 text-indigo-600" />,
    'nist-csf': <Zap className="w-5 h-5 text-cyan-600" />
  };
  return icons[frameworkId] || <ShieldCheck className="w-5 h-5" />;
}

export default function ComplianceScannerDashboard() {
  // State
  const [loading, setLoading] = useState(true);
  const [activeTab, setActiveTab] = useState('overview');
  const [selectedFrameworks, setSelectedFrameworks] = useState<string[]>([]);
  const [searchQuery, setSearchQuery] = useState('');
  const [filters, setFilters] = useState({
    status: '',
    severity: '',
    category: ''
  });

  // Data state
  const [frameworks, setFrameworks] = useState<Framework[]>([]);
  const [controls, setControls] = useState<Control[]>([]);
  const [scans, setScans] = useState<Scan[]>([]);
  const [remediationTasks, setRemediationTasks] = useState<RemediationTask[]>([]);
  const [policies, setPolicies] = useState<PolicyDocument[]>([]);
  const [auditTrail, setAuditTrail] = useState<AuditEntry[]>([]);
  const [metrics, setMetrics] = useState<DashboardMetrics | null>(null);
  const [selectedControl, setSelectedControl] = useState<Control | null>(null);

  // Fetch data
  const fetchFrameworks = useCallback(async () => {
    try {
      const data = await fetchApi<{ frameworks: Framework[] }>('/api/frameworks');
      setFrameworks(data.frameworks);
      setSelectedFrameworks(data.frameworks.map(f => f.id));
    } catch (error) {
      console.error('Failed to fetch frameworks:', error);
    }
  }, []);

  const fetchControls = useCallback(async () => {
    try {
      const params = new URLSearchParams();
      if (selectedFrameworks.length > 0 && selectedFrameworks.length < frameworks.length) {
        selectedFrameworks.forEach(f => params.append('framework', f));
      }
      if (filters.status) params.set('status', filters.status);
      if (filters.severity) params.set('severity', filters.severity);
      if (searchQuery) params.set('search', searchQuery);
      
      const data = await fetchApi<{ controls: Control[] }>(`/api/controls?${params.toString()}`);
      setControls(data.controls);
    } catch (error) {
      console.error('Failed to fetch controls:', error);
    }
  }, [selectedFrameworks, filters, searchQuery, frameworks.length]);

  const fetchScans = useCallback(async () => {
    try {
      const data = await fetchApi<{ scans: Scan[] }>('/api/scans');
      setScans(data.scans);
    } catch (error) {
      console.error('Failed to fetch scans:', error);
    }
  }, []);

  const fetchRemediationTasks = useCallback(async () => {
    try {
      const data = await fetchApi<{ tasks: RemediationTask[] }>('/api/remediation');
      setRemediationTasks(data.tasks);
    } catch (error) {
      console.error('Failed to fetch remediation tasks:', error);
    }
  }, []);

  const fetchPolicies = useCallback(async () => {
    try {
      const data = await fetchApi<{ policies: PolicyDocument[] }>('/api/policies');
      setPolicies(data.policies);
    } catch (error) {
      console.error('Failed to fetch policies:', error);
    }
  }, []);

  const fetchAuditTrail = useCallback(async () => {
    try {
      const data = await fetchApi<{ entries: AuditEntry[] }>('/api/audit-trail?limit=20');
      setAuditTrail(data.entries);
    } catch (error) {
      console.error('Failed to fetch audit trail:', error);
    }
  }, []);

  const fetchMetrics = useCallback(async () => {
    try {
      const data = await fetchApi<DashboardMetrics>('/api/dashboard/metrics');
      setMetrics(data);
    } catch (error) {
      console.error('Failed to fetch metrics:', error);
    }
  }, []);

  useEffect(() => {
    const init = async () => {
      setLoading(true);
      await Promise.all([
        fetchFrameworks(),
        fetchScans(),
        fetchRemediationTasks(),
        fetchPolicies(),
        fetchAuditTrail(),
        fetchMetrics()
      ]);
      setLoading(false);
    };
    init();
  }, []);

  useEffect(() => {
    if (frameworks.length > 0) {
      fetchControls();
    }
  }, [fetchControls, frameworks.length]);

  // Start new scan
  const startScan = async () => {
    try {
      await fetchApi('/api/scan/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: `Compliance Scan - ${new Date().toLocaleDateString()}`,
          frameworks: selectedFrameworks
        })
      });
      fetchScans();
    } catch (error) {
      console.error('Failed to start scan:', error);
    }
  };

  // Toggle framework selection
  const toggleFramework = (frameworkId: string) => {
    setSelectedFrameworks(prev =>
      prev.includes(frameworkId)
        ? prev.filter(id => id !== frameworkId)
        : [...prev, frameworkId]
    );
  };

  // Calculate stats
  const calculateStats = () => {
    const total = controls.length;
    const compliant = controls.filter(c => c.status === 'compliant').length;
    const partial = controls.filter(c => c.status === 'partial').length;
    const nonCompliant = controls.filter(c => c.status === 'non-compliant').length;
    const notAssessed = controls.filter(c => c.status === 'not-assessed').length;
    
    return { total, compliant, partial, nonCompliant, notAssessed };
  };

  const stats = calculateStats();

  if (loading) {
    return (
      <div className="flex items-center justify-center min-h-[400px]">
        <div className="flex flex-col items-center gap-4">
          <RefreshCw className="w-12 h-12 animate-spin text-primary" />
          <p className="text-lg font-medium">Loading Compliance Scanner...</p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6 p-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="p-3 bg-gradient-to-br from-emerald-500 to-teal-600 rounded-xl shadow-lg">
            <ShieldCheck className="w-8 h-8 text-white" />
          </div>
          <div>
            <h1 className="text-3xl font-bold">Compliance Scanner</h1>
            <p className="text-muted-foreground">Multi-framework compliance auditing & management</p>
          </div>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" onClick={() => window.open(`${API_BASE}/api/report/compliance?format=pdf`, '_blank')}>
            <Download className="w-4 h-4 mr-2" />
            Export PDF
          </Button>
          <Button variant="outline" onClick={() => window.open(`${API_BASE}/api/report/executive`, '_blank')}>
            <FileSpreadsheet className="w-4 h-4 mr-2" />
            Executive Report
          </Button>
          <Button onClick={startScan}>
            <RefreshCw className="w-4 h-4 mr-2" />
            Run Scan
          </Button>
        </div>
      </div>

      {/* Framework Selector */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="flex items-center gap-2">
            <Filter className="w-5 h-5" />
            Framework Selection
          </CardTitle>
          <CardDescription>Select which compliance frameworks to analyze</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3">
            {frameworks.map((fw) => (
              <button
                key={fw.id}
                onClick={() => toggleFramework(fw.id)}
                className={`p-4 rounded-lg border-2 transition-all ${
                  selectedFrameworks.includes(fw.id)
                    ? 'border-primary bg-primary/5 shadow-md'
                    : 'border-border hover:border-primary/50'
                }`}
              >
                <div className="flex flex-col items-center gap-2">
                  {getFrameworkIcon(fw.id)}
                  <span className="font-semibold text-sm">{fw.name}</span>
                  <span className="text-xs text-muted-foreground">{fw.version}</span>
                  <Checkbox checked={selectedFrameworks.includes(fw.id)} readOnly />
                </div>
              </button>
            ))}
          </div>
        </CardContent>
      </Card>

      {/* Main Content Tabs */}
      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList className="grid w-full grid-cols-7 lg:w-auto lg:inline-grid">
          <TabsTrigger value="overview"><BarChart3 className="w-4 h-4 mr-1" />Overview</TabsTrigger>
          <TabsTrigger value="controls"><ClipboardList className="w-4 h-4 mr-1" />Controls</TabsTrigger>
          <TabsTrigger value="gap-analysis"><PieChart className="w-4 h-4 mr-1" />Gap Analysis</TabsTrigger>
          <TabsTrigger value="evidence"><FileCheck className="w-4 h-4 mr-1" />Evidence</TabsTrigger>
          <TabsTrigger value="risk"><AlertTriangle className="w-4 h-4 mr-1" />Risk</TabsTrigger>
          <TabsTrigger value="remediation"><Target className="w-4 h-4 mr-1" />Remediate</TabsTrigger>
          <TabsTrigger value="policies"><BookOpen className="w-4 h-4 mr-1" />Policies</TabsTrigger>
        </TabsList>

        {/* Overview Tab */}
        <TabsContent value="overview" className="space-y-6 mt-6">
          {/* Key Metrics Cards */}
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
            <Card>
              <CardContent className="p-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm text-muted-foreground">Overall Score</p>
                    <p className="text-3xl font-bold text-primary">{metrics?.averageScore || 0}%</p>
                    <p className="text-xs text-green-600 flex items-center gap-1 mt-1">
                      <TrendingUp className="w-3 h-3" /> +5% from last month
                    </p>
                  </div>
                  <div className="p-3 bg-primary/10 rounded-full">
                    <ShieldCheck className="w-6 h-6 text-primary" />
                  </div>
                </div>
              </CardContent>
            </Card>
            
            <Card>
              <CardContent className="p-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm text-muted-foreground">Total Controls</p>
                    <p className="text-3xl font-bold">{stats.total}</p>
                    <p className="text-xs text-muted-foreground mt-1">
                      Across {selectedFrameworks.length} frameworks
                    </p>
                  </div>
                  <div className="p-3 bg-blue-100 rounded-full">
                    <ClipboardList className="w-6 h-6 text-blue-600" />
                  </div>
                </div>
              </CardContent>
            </Card>
            
            <Card>
              <CardContent className="p-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm text-muted-foreground">Critical Issues</p>
                    <p className="text-3xl font-bold text-destructive">{metrics?.criticalIssues || 0}</p>
                    <p className="text-xs text-muted-foreground mt-1">
                      Requires immediate attention
                    </p>
                  </div>
                  <div className="p-3 bg-red-100 rounded-full">
                    <AlertTriangle className="w-6 h-6 text-red-600" />
                  </div>
                </div>
              </CardContent>
            </Card>
            
            <Card>
              <CardContent className="p-6">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-sm text-muted-foreground">Open Tasks</p>
                    <p className="text-3xl font-bold text-orange-600">{remediationTasks.filter(t => t.status !== 'completed').length}</p>
                    <p className="text-xs text-muted-foreground mt-1">
                      Active remediation tasks
                    </p>
                  </div>
                  <div className="p-3 bg-orange-100 rounded-full">
                    <Target className="w-6 h-6 text-orange-600" />
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Framework Scores & Recent Scans */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Framework Scores */}
            <Card>
              <CardHeader>
                <CardTitle>Framework Scores</CardTitle>
                <CardDescription>Current compliance posture by framework</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  {metrics?.frameworkScores.map((fs) => (
                    <div key={fs.frameworkId} className="flex items-center gap-4 p-3 rounded-lg hover:bg-muted/50">
                      {getFrameworkIcon(fs.frameworkId)}
                      <div className="flex-1">
                        <div className="flex items-center justify-between mb-1">
                          <span className="font-medium">{fs.frameworkName}</span>
                          <span className="text-sm font-bold">{fs.score}%</span>
                        </div>
                        <Progress value={fs.score} className="h-2" />
                        <p className={`text-xs mt-1 ${fs.change >= 0 ? 'text-green-600' : 'text-red-600'}`}>
                          {fs.change >= 0 ? '+' : ''}{fs.change}% from last assessment
                        </p>
                      </div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>

            {/* Recent Scans */}
            <Card>
              <CardHeader>
                <CardTitle>Recent Scans</CardTitle>
                <CardDescription>Latest compliance scan results</CardDescription>
              </CardHeader>
              <CardContent>
                <ScrollArea className="h-[300px]">
                  <div className="space-y-3">
                    {scans.slice(0, 5).map((scan) => (
                      <div key={scan.id} className="flex items-center justify-between p-3 rounded-lg border">
                        <div className="flex items-center gap-3">
                          <StatusBadge status={scan.status} />
                          <div>
                            <p className="font-medium text-sm">{scan.name}</p>
                            <p className="text-xs text-muted-foreground">
                              {new Date(scan.startedAt).toLocaleDateString()} • {scan.frameworks.length} frameworks
                            </p>
                          </div>
                        </div>
                        <div className="text-right">
                          <p className="font-bold">{scan.overallScore}%</p>
                          {scan.status === 'running' && (
                            <Progress value={scan.progress} className="w-20 h-1.5 mt-1" />
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>
          </div>

          {/* Control Status Summary */}
          <Card>
            <CardHeader>
              <CardTitle>Control Status Distribution</CardTitle>
              <CardDescription>Overview of control compliance across selected frameworks</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
                <div className="text-center p-4 bg-green-50 dark:bg-green-950/20 rounded-lg">
                  <p className="text-3xl font-bold text-green-600">{stats.compliant}</p>
                  <p className="text-sm text-muted-foreground">Compliant</p>
                  <Progress value={(stats.compliant / stats.total) * 100} className="mt-2 h-2" />
                </div>
                <div className="text-center p-4 bg-yellow-50 dark:bg-yellow-950/20 rounded-lg">
                  <p className="text-3xl font-bold text-yellow-600">{stats.partial}</p>
                  <p className="text-sm text-muted-foreground">Partial</p>
                  <Progress value={(stats.partial / stats.total) * 100} className="mt-2 h-2" />
                </div>
                <div className="text-center p-4 bg-red-50 dark:bg-red-950/20 rounded-lg">
                  <p className="text-3xl font-bold text-red-600">{stats.nonCompliant}</p>
                  <p className="text-sm text-muted-foreground">Non-Compliant</p>
                  <Progress value={(stats.nonCompliant / stats.total) * 100} className="mt-2 h-2" />
                </div>
                <div className="text-center p-4 bg-gray-50 dark:bg-gray-900/20 rounded-lg">
                  <p className="text-3xl font-bold text-gray-600">{stats.notAssessed}</p>
                  <p className="text-sm text-muted-foreground">Not Assessed</p>
                  <Progress value={(stats.notAssessed / stats.total) * 100} className="mt-2 h-2" />
                </div>
                <div className="text-center p-4 bg-primary/10 rounded-lg">
                  <p className="text-3xl font-bold text-primary">{stats.total}</p>
                  <p className="text-sm text-muted-foreground">Total Controls</p>
                  <div className="mt-2 w-8 h-8 mx-auto rounded-full bg-primary/20 flex items-center justify-center">
                    <ClipboardList className="w-4 h-4 text-primary" />
                  </div>
                </div>
              </div>
            </CardContent>
          </Card>

          {/* Audit Trail Preview */}
          <Card>
            <CardHeader className="flex flex-row items-center justify-between">
              <div>
                <CardTitle>Audit Trail</CardTitle>
                <CardDescription>Recent activity and changes</CardDescription>
              </div>
              <Button variant="ghost" size="sm" onClick={() => setActiveTab('audit')}>
                View All <ChevronRight className="w-4 h-4 ml-1" />
              </Button>
            </CardHeader>
            <CardContent>
              <ScrollArea className="h-[250px]">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Timestamp</TableHead>
                      <TableHead>Action</TableHead>
                      <TableHead>User</TableHead>
                      <TableHead>Details</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {auditTrail.slice(0, 8).map((entry) => (
                      <TableRow key={entry.id}>
                        <TableCell className="text-sm whitespace-nowrap">
                          {new Date(entry.timestamp).toLocaleString()}
                        </TableCell>
                        <TableCell>
                          <Badge variant="outline" className="text-xs">
                            {entry.action.replace(/_/g, ' ')}
                          </Badge>
                        </TableCell>
                        <TableCell className="text-sm">{entry.userId.split('@')[0]}</TableCell>
                        <TableCell className="text-sm max-w-[300px] truncate">{entry.details}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </ScrollArea>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Controls Tab */}
        <TabsContent value="controls" className="space-y-6 mt-6">
          {/* Search and Filters */}
          <Card>
            <CardContent className="p-4">
              <div className="flex flex-col md:flex-row gap-4">
                <div className="relative flex-1">
                  <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-muted-foreground" />
                  <Input
                    placeholder="Search controls by code, title, or description..."
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    className="pl-10"
                  />
                </div>
                <Select value={filters.status} onValueChange={(v) => setFilters(prev => ({ ...prev, status: v }))}>
                  <SelectTrigger className="w-[160px]">
                    <SelectValue placeholder="Status" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="">All Statuses</SelectItem>
                    <SelectItem value="compliant">Compliant</SelectItem>
                    <SelectItem value="partial">Partial</SelectItem>
                    <SelectItem value="non-compliant">Non-Compliant</SelectItem>
                    <SelectItem value="not-assessed">Not Assessed</SelectItem>
                  </SelectContent>
                </Select>
                <Select value={filters.severity} onValueChange={(v) => setFilters(prev => ({ ...prev, severity: v }))}>
                  <SelectTrigger className="w-[140px]">
                    <SelectValue placeholder="Severity" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="">All Severities</SelectItem>
                    <SelectItem value="critical">Critical</SelectItem>
                    <SelectItem value="high">High</SelectItem>
                    <SelectItem value="medium">Medium</SelectItem>
                    <SelectItem value="low">Low</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </CardContent>
          </Card>

          {/* Controls Matrix */}
          <Card>
            <CardHeader>
              <CardTitle>Control Matrix ({controls.length} controls)</CardTitle>
              <CardDescription>All controls matching your filters</CardDescription>
            </CardHeader>
            <CardContent>
              <ScrollArea className="h-[500px]">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Control</TableHead>
                      <TableHead>Title</TableHead>
                      <TableHead>Framework</TableHead>
                      <TableHead>Severity</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Risk</TableHead>
                      <TableHead>Evidence</TableHead>
                      <TableHead></TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {controls.slice(0, 100).map((control) => (
                      <TableRow key={control.id} className="cursor-pointer hover:bg-muted/50" onClick={() => setSelectedControl(control)}>
                        <TableCell className="font-mono text-sm font-medium">{control.code}</TableCell>
                        <TableCell className="max-w-[300px]">
                          <p className="truncate font-medium">{control.title}</p>
                        </TableCell>
                        <TableCell>
                          <div className="flex items-center gap-2">
                            {getFrameworkIcon(control.frameworkId)}
                            <span className="text-sm capitalize">{control.frameworkId.replace('-', ' ')}</span>
                          </div>
                        </TableCell>
                        <TableCell><SeverityBadge severity={control.severity} /></TableCell>
                        <TableCell><StatusBadge status={control.status} /></TableCell>
                        <TableCell>
                          <div className="flex items-center gap-2">
                            <Progress value={control.riskLevel} className="w-16 h-1.5" />
                            <span className="text-xs text-muted-foreground">{control.riskLevel}</span>
                          </div>
                        </TableCell>
                        <TableCell>
                          <span className="text-sm">
                            {control.evidenceUploaded.length}/{control.evidenceRequired.length}
                          </span>
                        </TableCell>
                        <TableCell>
                          <ChevronRight className="w-4 h-4 text-muted-foreground" />
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </ScrollArea>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Gap Analysis Tab */}
        <TabsContent value="gap-analysis" className="space-y-6 mt-6">
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {frameworks.filter(f => selectedFrameworks.includes(f.id)).map((fw) => {
              const fwControls = controls.filter(c => c.frameworkId === fw.id);
              const gaps = fwControls.filter(c => c.status !== 'compliant' && c.status !== 'not-applicable');
              const criticalGaps = gaps.filter(g => g.riskLevel >= 70).length;
              
              return (
                <Card key={fw.id}>
                  <CardHeader className="pb-3">
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-2">
                        {getFrameworkIcon(fw.id)}
                        <CardTitle className="text-lg">{fw.name}</CardTitle>
                      </div>
                      <ScoreCircle 
                        score={Math.round(((fwControls.length - gaps.length) / fwControls.length) * 100)} 
                        size={60} 
                      />
                    </div>
                  </CardHeader>
                  <CardContent>
                    <div className="space-y-3">
                      <div className="flex justify-between text-sm">
                        <span>Total Gaps:</span>
                        <span className="font-bold">{gaps.length}</span>
                      </div>
                      <div className="flex justify-between text-sm">
                        <span>Critical:</span>
                        <span className="font-bold text-red-600">{criticalGaps}</span>
                      </div>
                      <Separator />
                      <div className="space-y-2 max-h-[150px] overflow-y-auto">
                        {gaps.slice(0, 5).map(gap => (
                          <div key={gap.id} className="p-2 rounded bg-muted/50 text-xs">
                            <div className="flex items-center gap-2">
                              <SeverityBadge severity={gap.severity} />
                              <span className="font-mono">{gap.code}</span>
                            </div>
                            <p className="truncate mt-1">{gap.title}</p>
                          </div>
                        ))}
                      </div>
                    </div>
                  </CardContent>
                </Card>
              );
            })}
          </div>
        </TabsContent>

        {/* Evidence Tab */}
        <TabsContent value="evidence" className="space-y-6 mt-6">
          <Card>
            <CardHeader>
              <CardTitle>Evidence Manager</CardTitle>
              <CardDescription>Upload and manage evidence for compliance controls</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="space-y-4">
                {/* Upload Area */}
                <div className="border-2 border-dashed border-muted-foreground/25 rounded-lg p-8 text-center hover:border-primary/50 transition-colors cursor-pointer">
                  <Upload className="w-12 h-12 mx-auto text-muted-foreground mb-4" />
                  <p className="text-lg font-medium">Upload Evidence</p>
                  <p className="text-sm text-muted-foreground">Drag and drop files or click to browse</p>
                  <Button variant="outline" className="mt-4">
                    <FileCheck className="w-4 h-4 mr-2" />
                    Choose Files
                  </Button>
                </div>

                {/* Evidence List */}
                <div className="space-y-2">
                  <h4 className="font-medium">Recent Evidence Uploads</h4>
                  {controls.flatMap(c => c.evidenceUploaded).slice(0, 15).map(ev => (
                    <div key={ev.id} className="flex items-center justify-between p-3 rounded-lg border">
                      <div className="flex items-center gap-3">
                        <FileText className="w-5 h-5 text-muted-foreground" />
                        <div>
                          <p className="font-medium text-sm">{ev.fileName}</p>
                          <p className="text-xs text-muted-foreground">
                            Uploaded by {ev.uploadedBy} • {(ev.size / 1024).toFixed(1)} KB
                          </p>
                        </div>
                      </div>
                      <StatusBadge status={ev.status} />
                    </div>
                  ))}
                </div>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Risk Assessment Tab */}
        <TabsContent value="risk" className="space-y-6 mt-6">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Risk Heat Map */}
            <Card>
              <CardHeader>
                <CardTitle>Risk Heat Map</CardTitle>
                <CardDescription>Visual representation of compliance risks</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-5 gap-1">
                  {[...Array(25)].map((_, i) => {
                    const row = Math.floor(i / 5);
                    const col = i % 5;
                    const likelihood = 5 - row;
                    const impact = col + 1;
                    const count = controls.filter(
                      c => Math.ceil(c.riskLevel / 20) === impact && Math.ceil(c.riskLevel % 5 + 1) === likelihood
                    ).length;
                    
                    const intensity = Math.min(count * 30, 255);
                    
                    return (
                      <div
                        key={i}
                        className="aspect-square rounded flex items-center justify-center text-xs font-medium"
                        style={{
                          backgroundColor: `rgba(239, 68, 68, ${intensity / 255})`,
                          color: intensity > 127 ? 'white' : 'black'
                        }}
                      >
                        {count || ''}
                      </div>
                    );
                  })}
                </div>
                <div className="flex justify-between mt-4 text-xs text-muted-foreground">
                  <span>Low Impact →</span>
                  <span>← High Impact</span>
                </div>
                <div className="flex flex-col items-center mt-[-180px] text-xs text-muted-foreground rotate-90 origin-center">
                  <span>High Likelihood ↑</span>
                </div>
              </CardContent>
            </Card>

            {/* Top Risks */}
            <Card>
              <CardHeader>
                <CardTitle>Top Compliance Risks</CardTitle>
                <CardDescription>Highest priority issues requiring attention</CardDescription>
              </CardHeader>
              <CardContent>
                <ScrollArea className="h-[350px]">
                  <div className="space-y-3">
                    {[...controls]
                      .filter(c => c.status !== 'compliant')
                      .sort((a, b) => b.riskLevel - a.riskLevel)
                      .slice(0, 10)
                      .map(control => (
                        <div key={control.id} className="p-3 rounded-lg border space-y-2">
                          <div className="flex items-start justify-between">
                            <div className="flex items-center gap-2">
                              <SeverityBadge severity={control.severity} />
                              <span className="font-mono text-sm">{control.code}</span>
                            </div>
                            <span className="font-bold text-red-600">{control.riskLevel}</span>
                          </div>
                          <p className="text-sm font-medium">{control.title}</p>
                          <p className="text-xs text-muted-foreground line-clamp-2">{control.remediation}</p>
                          <div className="flex items-center gap-2">
                            {getFrameworkIcon(control.frameworkId)}
                            <StatusBadge status={control.status} />
                          </div>
                        </div>
                      ))}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* Remediation Tab */}
        <TabsContent value="remediation" className="space-y-6 mt-6">
          {/* Task Stats */}
          <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
            <Card>
              <CardContent className="p-4 text-center">
                <p className="text-2xl font-bold">{remediationTasks.length}</p>
                <p className="text-xs text-muted-foreground">Total Tasks</p>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="p-4 text-center">
                <p className="text-2xl font-bold text-orange-600">{remediationTasks.filter(t => t.status === 'open').length}</p>
                <p className="text-xs text-muted-foreground">Open</p>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="p-4 text-center">
                <p className="text-2xl font-bold text-blue-600">{remediationTasks.filter(t => t.status === 'in-progress').length}</p>
                <p className="text-xs text-muted-foreground">In Progress</p>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="p-4 text-center">
                <p className="text-2xl font-bold text-green-600">{remediationTasks.filter(t => t.status === 'completed').length}</p>
                <p className="text-xs text-muted-foreground">Completed</p>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="p-4 text-center">
                <p className="text-2xl font-bold text-red-600">{remediationTasks.filter(t => new Date(t.dueDate) < new Date() && t.status !== 'completed').length}</p>
                <p className="text-xs text-muted-foreground">Overdue</p>
              </CardContent>
            </Card>
          </div>

          {/* Task List */}
          <Card>
            <CardHeader className="flex flex-row items-center justify-between">
              <div>
                <CardTitle>Remediation Tasks</CardTitle>
                <CardDescription>Track remediation progress</CardDescription>
              </div>
              <Dialog>
                <DialogTrigger asChild>
                  <Button size="sm">
                    <Plus className="w-4 h-4 mr-2" />
                    New Task
                  </Button>
                </DialogTrigger>
                <DialogContent>
                  <DialogHeader>
                    <DialogTitle>Create Remediation Task</DialogTitle>
                    <DialogDescription>Add a new task for addressing a compliance gap</DialogDescription>
                  </DialogHeader>
                  <div className="space-y-4 pt-4">
                    <Input placeholder="Task Title" />
                    <textarea className="w-full p-3 border rounded-md resize-none" rows={3} placeholder="Description..." />
                    <div className="grid grid-cols-2 gap-4">
                      <Select>
                        <SelectTrigger><SelectValue placeholder="Priority" /></SelectTrigger>
                        <SelectContent>
                          <SelectItem value="critical">Critical</SelectItem>
                          <SelectItem value="high">High</SelectItem>
                          <SelectItem value="medium">Medium</SelectItem>
                          <SelectItem value="low">Low</SelectItem>
                        </SelectContent>
                      </Select>
                      <Input type="date" placeholder="Due Date" />
                    </div>
                    <Input placeholder="Assigned To (email)" />
                    <Input type="number" placeholder="Estimated Hours" />
                    <Button className="w-full">Create Task</Button>
                  </div>
                </DialogContent>
              </Dialog>
            </CardHeader>
            <CardContent>
              <ScrollArea className="h-[450px]">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Priority</TableHead>
                      <TableHead>Task</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Assigned</TableHead>
                      <TableHead>Due Date</TableHead>
                      <TableHead>Progress</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {remediationTasks.map(task => (
                      <TableRow key={task.id}>
                        <TableCell><SeverityBadge severity={task.priority} /></TableCell>
                        <TableCell>
                          <div>
                            <p className="font-medium text-sm">{task.title}</p>
                            <p className="text-xs text-muted-foreground">{task.controlCode}</p>
                          </div>
                        </TableCell>
                        <TableCell><StatusBadge status={task.status} /></TableCell>
                        <TableCell className="text-sm">{task.assignedTo.split('@')[0]}</TableCell>
                        <TableCell className="text-sm">{new Date(task.dueDate).toLocaleDateString()}</TableCell>
                        <TableCell>
                          <div className="flex items-center gap-2">
                            <Progress value={task.progress} className="w-16 h-1.5" />
                            <span className="text-xs">{task.progress}%</span>
                          </div>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </ScrollArea>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Policies Tab */}
        <TabsContent value="policies" className="space-y-6 mt-6">
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
            <Card className="bg-green-50 dark:bg-green-950/20 border-green-200">
              <CardContent className="p-4 text-center">
                <FileCheck className="w-8 h-8 mx-auto text-green-600 mb-2" />
                <p className="text-2xl font-bold text-green-700">{policies.filter(p => p.status === 'approved').length}</p>
                <p className="text-sm text-green-600">Approved</p>
              </CardContent>
            </Card>
            <Card className="bg-blue-50 dark:bg-blue-950/20 border-blue-200">
              <CardContent className="p-4 text-center">
                <Eye className="w-8 h-8 mx-auto text-blue-600 mb-2" />
                <p className="text-2xl font-bold text-blue-700">{policies.filter(p => p.status === 'review').length}</p>
                <p className="text-sm text-blue-600">In Review</p>
              </CardContent>
            </Card>
            <Card className="bg-gray-50 dark:bg-gray-900/20 border-gray-200">
              <CardContent className="p-4 text-center">
                <FileText className="w-8 h-8 mx-auto text-gray-600 mb-2" />
                <p className="text-2xl font-bold text-gray-700">{policies.filter(p => p.status === 'draft').length}</p>
                <p className="text-sm text-gray-600">Draft</p>
              </CardContent>
            </Card>
            <Card className="bg-orange-50 dark:bg-orange-950/20 border-orange-200">
              <CardContent className="p-4 text-center">
                <Calendar className="w-8 h-8 mx-auto text-orange-600 mb-2" />
                <p className="text-2xl font-bold text-orange-700">{policies.filter(p => new Date(p.nextReview) <= new Date(Date.now() + 90 * 24 * 60 * 60 * 1000)).length}</p>
                <p className="text-sm text-orange-600">Due for Review</p>
              </CardContent>
            </Card>
          </div>

          <Card>
            <CardHeader className="flex flex-row items-center justify-between">
              <div>
                <CardTitle>Policy Library</CardTitle>
                <CardDescription>Manage policy documents</CardDescription>
              </div>
              <Dialog>
                <DialogTrigger asChild>
                  <Button size="sm">
                    <Plus className="w-4 h-4 mr-2" />
                    New Policy
                  </Button>
                </DialogTrigger>
                <DialogContent className="max-w-2xl">
                  <DialogHeader>
                    <DialogTitle>Create New Policy</DialogTitle>
                    <DialogDescription>Add a new policy document to the library</DialogDescription>
                  </DialogHeader>
                  <div className="space-y-4 pt-4">
                    <Input placeholder="Policy Title" />
                    <div className="grid grid-cols-2 gap-4">
                      <Select>
                        <SelectTrigger><SelectValue placeholder="Category" /></SelectTrigger>
                        <SelectContent>
                          <SelectItem value="governance">Governance</SelectItem>
                          <SelectItem value="privacy">Privacy</SelectItem>
                          <SelectItem value="security">Security</SelectItem>
                          <SelectItem value="operations">Operations</SelectItem>
                          <SelectItem value="third-party">Third Party</SelectItem>
                        </SelectContent>
                      </Select>
                      <Input placeholder="Owner" />
                    </div>
                    <textarea className="w-full p-3 border rounded-md resize-none" rows={4} placeholder="Policy Description..." />
                    <div className="flex flex-wrap gap-2">
                      {frameworks.map(fw => (
                        <Badge key={fw.id} variant="outline" className="cursor-pointer hover:bg-primary/10">
                          {fw.name}
                        </Badge>
                      ))}
                    </div>
                    <Button className="w-full">Create Policy</Button>
                  </div>
                </DialogContent>
              </Dialog>
            </CardHeader>
            <CardContent>
              <ScrollArea className="h-[400px]">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Title</TableHead>
                      <TableHead>Version</TableHead>
                      <TableHead>Category</TableHead>
                      <TableHead>Frameworks</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Owner</TableHead>
                      <TableHead>Next Review</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {policies.map(policy => (
                      <TableRow key={policy.id}>
                        <TableCell className="font-medium">{policy.title}</TableCell>
                        <TableCell>v{policy.version}</TableCell>
                        <TableCell>{policy.category}</TableCell>
                        <TableCell>
                          <div className="flex gap-1">
                            {policy.frameworks.slice(0, 2).map(fid => (
                              <span key={fid} className="text-xs px-1.5 py-0.5 bg-muted rounded">
                                {fid.toUpperCase().substring(0, 4)}
                              </span>
                            ))}
                            {policy.frameworks.length > 2 && (
                              <span className="text-xs">+{policy.frameworks.length - 2}</span>
                            )}
                          </div>
                        </TableCell>
                        <TableCell><StatusBadge status={policy.status} /></TableCell>
                        <TableCell>{policy.owner}</TableCell>
                        <TableCell className="text-sm">{new Date(policy.nextReview).toLocaleDateString()}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </ScrollArea>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Audit Trail Tab (hidden, accessible via button) */}
        <TabsContent value="audit" className="space-y-6 mt-6">
          <Card>
            <CardHeader>
              <CardTitle>Complete Audit Trail</CardTitle>
              <CardDescription>Full history of compliance activities and changes</CardDescription>
            </CardHeader>
            <CardContent>
              <ScrollArea className="h-[550px]">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Timestamp</TableHead>
                      <TableHead>Action</TableHead>
                      <TableHead>Type</TableHead>
                      <TableHead>User</TableHead>
                      <TableHead>IP Address</TableHead>
                      <TableHead>Details</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {auditTrail.map(entry => (
                      <TableRow key={entry.id}>
                        <TableCell className="text-sm whitespace-nowrap">
                          {new Date(entry.timestamp).toLocaleString()}
                        </TableCell>
                        <TableCell>
                          <Badge variant="outline" className="text-xs">
                            {entry.action.replace(/_/g, ' ')}
                          </Badge>
                        </TableCell>
                        <TableCell className="capitalize text-sm">{entry.resourceType}</TableCell>
                        <TableCell className="text-sm">{entry.userId}</TableCell>
                        <TableCell className="font-mono text-xs">{entry.ipAddress}</TableCell>
                        <TableCell className="max-w-[300px] text-sm">{entry.details}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </ScrollArea>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      {/* Control Detail Dialog */}
      <Dialog open={!!selectedControl} onOpenChange={() => setSelectedControl(null)}>
        <DialogContent className="max-w-3xl max-h-[85vh] overflow-y-auto">
          {selectedControl && (
            <>
              <DialogHeader>
                <div className="flex items-center gap-3">
                  {getFrameworkIcon(selectedControl.frameworkId)}
                  <div>
                    <DialogTitle className="flex items-center gap-2">
                      {selectedControl.code} - {selectedControl.title}
                    </DialogTitle>
                    <DialogDescription className="mt-1">
                      {FRAMEWORKS.find(f => f.id === selectedControl.frameworkId)?.name} Control
                    </DialogDescription>
                  </div>
                </div>
              </DialogHeader>
              
              <div className="space-y-6 pt-4">
                {/* Status & Severity */}
                <div className="flex flex-wrap gap-4">
                  <div className="flex items-center gap-2">
                    <span className="text-sm text-muted-foreground">Status:</span>
                    <StatusBadge status={selectedControl.status} />
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="text-sm text-muted-foreground">Severity:</span>
                    <SeverityBadge severity={selectedControl.severity} />
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="text-sm text-muted-foreground">Risk Level:</span>
                    <div className="flex items-center gap-2">
                      <Progress value={selectedControl.riskLevel} className="w-24 h-2" />
                      <span className="font-bold">{selectedControl.riskLevel}</span>
                    </div>
                  </div>
                </div>

                <Separator />

                {/* Description */}
                <div>
                  <h4 className="font-medium mb-2">Description</h4>
                  <p className="text-sm text-muted-foreground">{selectedControl.description}</p>
                </div>

                {/* Category */}
                <div>
                  <h4 className="font-medium mb-2">Category</h4>
                  <Badge variant="outline">{selectedControl.category}</Badge>
                </div>

                {/* Remediation */}
                {selectedControl.remediation && (
                  <div>
                    <h4 className="font-medium mb-2">Remediation Guidance</h4>
                    <div className="p-3 bg-yellow-50 dark:bg-yellow-950/20 rounded-lg border border-yellow-200">
                      <p className="text-sm">{selectedControl.remediation}</p>
                    </div>
                  </div>
                )}

                {/* Evidence Required */}
                <div>
                  <h4 className="font-medium mb-2">Evidence Required ({selectedControl.evidenceRequired.length})</h4>
                  <ul className="list-disc list-inside space-y-1">
                    {selectedControl.evidenceRequired.map((req, idx) => (
                      <li key={idx} className="text-sm text-muted-foreground">{req}</li>
                    ))}
                  </ul>
                </div>

                {/* Uploaded Evidence */}
                <div>
                  <div className="flex items-center justify-between mb-2">
                    <h4 className="font-medium">Uploaded Evidence ({selectedControl.evidenceUploaded.length})</h4>
                    <Button size="sm" variant="outline">
                      <Upload className="w-4 h-4 mr-2" />
                      Upload Evidence
                    </Button>
                  </div>
                  {selectedControl.evidenceUploaded.length > 0 ? (
                    <div className="space-y-2">
                      {selectedControl.evidenceUploaded.map(ev => (
                        <div key={ev.id} className="flex items-center justify-between p-3 rounded-lg border">
                          <div className="flex items-center gap-3">
                            <FileText className="w-5 h-5 text-muted-foreground" />
                            <div>
                              <p className="font-medium text-sm">{ev.fileName}</p>
                              <p className="text-xs text-muted-foreground">
                                {ev.uploadedBy} • {new Date(ev.uploadedAt).toLocaleDateString()} • {(ev.size / 1024).toFixed(1)} KB
                              </p>
                            </div>
                          </div>
                          <StatusBadge status={ev.status} />
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="text-sm text-muted-foreground italic">No evidence uploaded yet</p>
                  )}
                </div>

                {/* Actions */}
                <div className="flex gap-2 pt-4">
                  <Select defaultValue={selectedControl.status}>
                    <SelectTrigger className="w-[180px]">
                      <SelectValue placeholder="Update Status" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="compliant">Mark Compliant</SelectItem>
                      <SelectItem value="partial">Mark Partial</SelectItem>
                      <SelectItem value="non-compliant">Mark Non-Compliant</SelectItem>
                      <SelectItem value="not-assessed">Not Assessed</SelectItem>
                    </SelectContent>
                  </Select>
                  <Button variant="outline">
                    <ExternalLink className="w-4 h-4 mr-2" />
                    View in Framework
                  </Button>
                </div>
              </div>
            </>
          )}
        </DialogContent>
      </Dialog>
    </div>
  );
}

// Framework reference for display
const FRAMEWORKS: Framework[] = [
  { id: 'gdpr', name: 'GDPR', version: '2018', description: 'General Data Protection Regulation', category: 'Privacy', controlCount: 99 },
  { id: 'hipaa', name: 'HIPAA', version: '2013', description: 'Health Insurance Portability and Accountability Act', category: 'Healthcare', controlCount: 78 },
  { id: 'pci-dss', name: 'PCI-DSS', version: '4.0', description: 'Payment Card Industry Data Security Standard', category: 'Payment', controlCount: 64 },
  { id: 'soc2', name: 'SOC 2', version: 'Type II', description: 'Service Organization Control 2', category: 'Security', controlCount: 93 },
  { id: 'iso27001', name: 'ISO 27001', version: '2022', description: 'Information Security Management System', category: 'Information Security', controlCount: 114 },
  { id: 'nist-csf', name: 'NIST CSF', version: '2.0', description: 'Cybersecurity Framework', category: 'Cybersecurity', controlCount: 108 }
];
