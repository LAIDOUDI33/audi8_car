'use client';

import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { Badge } from '@/components/ui/badge';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Progress } from '@/components/ui/progress';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Separator } from '@/components/ui/separator';
import { Avatar, AvatarFallback } from '@/components/ui/avatar';
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu';
import {
  AlertTriangle,
  Shield,
  Clock,
  Users,
  FileText,
  Play,
  CheckCircle,
  Plus,
  Search,
  Filter,
  Activity,
  Calendar,
  MessageSquare,
  Paperclip,
  BarChart3,
  ArrowRight,
  Settings,
  Download,
  XCircle,
  Eye,
  Upload,
  Lock,
  Unlock,
  Zap,
  Target,
  TrendingUp,
  AlertCircle,
  ChevronRight,
  MoreVertical,
  RefreshCw,
  ExternalLink
} from 'lucide-react';

// ===== TYPES =====
interface Incident {
  id: string;
  title: string;
  description: string;
  type: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  status: string;
  priority: string;
  assignedTo: string | null;
  assigneeName?: string;
  source: string;
  phase: string;
  createdAt: string;
  updatedAt: string;
  resolvedAt?: string;
  timeline: TimelineEvent[];
  comments: Comment[];
  evidence: Evidence[];
  tasks: Task[];
  evidenceCount: number;
  taskCount: number;
  commentCount: number;
  iocCount: number;
  affectedAssets: number;
  businessImpact: string;
  tags: string[];
}

interface TimelineEvent {
  id: string;
  timestamp: string;
  type: string;
  description: string;
  author: string;
}

interface Comment {
  id: string;
  author: string;
  content: string;
  timestamp: string;
  isInternal: boolean;
}

interface Evidence {
  id: string;
  incidentId: string;
  name: string;
  type: string;
  description: string;
  hash: string;
  size: number;
  collectedBy: string;
  collectedAt: string;
  chainOfCustody: CustodyEntry[];
  status: string;
  location: string;
}

interface CustodyEntry {
  action: string;
  performedBy: string;
  timestamp: string;
  notes: string;
}

interface Task {
  id: string;
  incidentId: string;
  title: string;
  description: string;
  status: 'pending' | 'in_progress' | 'completed' | 'blocked';
  priority: string;
  assignedTo: string;
  assigneeName: string;
  dueDate: string;
  completedAt?: string;
  playbookStep?: number;
  dependencies: string[];
}

interface Playbook {
  id: string;
  name: string;
  description: string;
  category: string;
  version: string;
  steps: PlaybookStep[];
  estimatedDuration: number;
  autoExecute: boolean;
  lastUpdated: string;
  stepCount: number;
}

interface PlaybookStep {
  stepNumber: number;
  title: string;
  description: string;
  type: string;
  actions: string[];
  expectedOutcome: string;
  durationMinutes: number;
  dependencies: number[];
}

interface Alert {
  id: string;
  source: string;
  title: string;
  description: string;
  severity: string;
  status: string;
  ruleName: string;
  rawLog: string;
  timestamp: string;
  incidentId?: string;
  iocs: IOC[];
}

interface IOC {
  type: string;
  value: string;
  confidence: number;
}

interface Statistics {
  overview: {
    totalIncidents: number;
    openIncidents: number;
    newThisMonth: number;
    criticalOpen: number;
  };
  kpis: {
    mttrHours: number | null;
    mttdMinutes: number | null;
    slaCompliancePercent: number | null;
    taskCompletionPercent: number | null;
    evidencePreservedPercent: number | null;
    averageIoCsPerIncident: number;
  };
  breakdowns: {
    byType: Record<string, number>;
    bySeverity: Record<string, number>;
    byStatus: Record<string, number>;
  };
  alerts: {
    total: number;
    active: number;
    acknowledged: number;
    resolved: number;
    critical: number;
  };
}

// ===== CONSTANTS =====
const PORT = 3185;

const SEVERITY_COLORS: Record<string, string> = {
  critical: 'bg-red-100 text-red-800 border-red-200',
  high: 'bg-orange-100 text-orange-800 border-orange-200',
  medium: 'bg-yellow-100 text-yellow-800 border-yellow-200',
  low: 'bg-green-100 text-green-800 border-green-200'
};

const STATUS_COLORS: Record<string, string> = {
  new: 'bg-blue-100 text-blue-800',
  triage: 'bg-purple-100 text-purple-800',
  investigation: 'bg-indigo-100 text-indigo-800',
  containment: 'bg-orange-100 text-orange-800',
  eradication: 'bg-pink-100 text-pink-800',
  recovery: 'bg-teal-100 text-teal-800',
  closed: 'bg-gray-100 text-gray-800'
};

const PHASE_COLORS: Record<string, string> = {
  preparation: 'text-gray-600',
  detection: 'text-blue-600',
  analysis: 'text-purple-600',
  containment: 'text-orange-600',
  eradication: 'text-red-600',
  recovery: 'text-teal-600',
  'lessons-learned': 'text-green-600'
};

const INCIDENT_TYPES = ['Malware', 'Data Breach', 'DDoS', 'Insider Threat', 'APT', 'Phishing', 'Ransomware', 'Unauthorized Access'];
const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const STATUSES = ['new', 'triage', 'investigation', 'containment', 'eradication', 'recovery', 'closed'];

// ===== HELPER FUNCTIONS =====
function formatTimestamp(timestamp: string): string {
  const date = new Date(timestamp);
  return date.toLocaleString('en-US', {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit'
  });
}

function formatFullDate(timestamp: string): string {
  const date = new Date(timestamp);
  return date.toLocaleString('en-US', {
    year: 'numeric',
    month: 'long',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit'
  });
}

function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

function getTimeAgo(timestamp: string): string {
  const now = new Date();
  const date = new Date(timestamp);
  const diffMs = now.getTime() - date.getTime();
  const diffMins = Math.floor(diffMs / 60000);
  const diffHours = Math.floor(diffMins / 60);
  const diffDays = Math.floor(diffHours / 24);
  
  if (diffMins < 1) return 'Just now';
  if (diffMins < 60) return `${diffMins}m ago`;
  if (diffHours < 24) return `${diffHours}h ago`;
  return `${diffDays}d ago`;
}

// ===== API FUNCTIONS =====
async function apiFetch(endpoint: string, options?: RequestInit) {
  try {
    const response = await fetch(`${endpoint}?XTransformPort=${PORT}`, {
      ...options,
      headers: {
        'Content-Type': 'application/json',
        ...options?.headers
      }
    });
    if (!response.ok) {
      throw new Error(`API error: ${response.status}`);
    }
    return await response.json();
  } catch (error) {
    console.error('API fetch error:', error);
    throw error;
  }
}

// ===== MAIN COMPONENT =====
export default function IncidentResponseDashboard() {
  // State
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [selectedIncident, setSelectedIncident] = useState<Incident | null>(null);
  const [playbooks, setPlaybooks] = useState<Playbook[]>([]);
  const [tasks, setTasks] = useState<Task[]>([]);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [statistics, setStatistics] = useState<Statistics | null>(null);
  const [loading, setLoading] = useState(true);
  const [activeTab, setActiveTab] = useState('incidents');
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');
  const [severityFilter, setSeverityFilter] = useState('all');
  
  // Dialog states
  const [createDialogOpen, setCreateDialogOpen] = useState(false);
  const [playbookDialogOpen, setPlaybookDialogOpen] = useState(false);
  const [evidenceDialogOpen, setEvidenceDialogOpen] = useState(false);
  const [postMortemDialogOpen, setPostMortemDialogOpen] = useState(false);
  const [selectedPlaybook, setSelectedPlaybook] = useState<Playbook | null>(null);
  
  // Form states
  const [newIncident, setNewIncident] = useState({
    title: '',
    description: '',
    type: 'Malware',
    severity: 'medium',
    priority: 'P3',
    tags: ''
  });
  const [newComment, setNewComment] = useState('');
  const [newEvidence, setNewEvidence] = useState({
    name: '',
    type: 'file',
    description: ''
  });

  // Fetch all data
  const fetchData = useCallback(async () => {
    setLoading(true);
    try {
      const [incidentsData, playbooksData, tasksData, alertsData, statsData] = await Promise.all([
        apiFetch('/api/incidents'),
        apiFetch('/api/playbooks'),
        apiFetch('/api/tasks'),
        apiFetch('/api/alerts'),
        apiFetch('/api/statistics')
      ]);
      
      setIncidents(incidentsData.incidents || []);
      setPlaybooks(playbooksData.playbooks || []);
      setTasks(tasksData.tasks || []);
      setAlerts(alertsData.alerts || []);
      setStatistics(statsData);
    } catch (error) {
      console.error('Error fetching data:', error);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchData();
  }, [fetchData]);

  // Handlers
  const handleCreateIncident = async () => {
    try {
      await apiFetch('/api/incidents/create', {
        method: 'POST',
        body: JSON.stringify({
          ...newIncident,
          tags: newIncident.tags.split(',').map(t => t.trim()).filter(Boolean),
          createdBy: 'Current User'
        })
      });
      setCreateDialogOpen(false);
      setNewIncident({ title: '', description: '', type: 'Malware', severity: 'medium', priority: 'P3', tags: '' });
      fetchData();
    } catch (error) {
      console.error('Error creating incident:', error);
    }
  };

  const handleStatusChange = async (incidentId: string, newStatus: string) => {
    try {
      await apiFetch(`/api/incidents/${incidentId}/status`, {
        method: 'PATCH',
        body: JSON.stringify({ status: newStatus, author: 'Current User' })
      });
      fetchData();
      if (selectedIncident?.id === incidentId) {
        const updated = await apiFetch(`/api/incidents/${incidentId}`);
        setSelectedIncident(updated);
      }
    } catch (error) {
      console.error('Error updating status:', error);
    }
  };

  const handleAssignIncident = async (incidentId: string, analystId: string, analystName: string) => {
    try {
      await apiFetch(`/api/incidents/${incidentId}/assign`, {
        method: 'POST',
        body: JSON.stringify({ assignedTo: analystId, assigneeName: analystName, author: 'Current User' })
      });
      fetchData();
    } catch (error) {
      console.error('Error assigning incident:', error);
    }
  };

  const handleAddComment = async (incidentId: string) => {
    if (!newComment.trim()) return;
    try {
      await apiFetch(`/api/incidents/${incidentId}/comment`, {
        method: 'POST',
        body: JSON.stringify({ content: newComment, author: 'Current User', isInternal: true })
      });
      setNewComment('');
      const updated = await apiFetch(`/api/incidents/${incidentId}`);
      setSelectedIncident(updated);
    } catch (error) {
      console.error('Error adding comment:', error);
    }
  };

  const handleAddEvidence = async (incidentId: string) => {
    try {
      await apiFetch(`/api/incidents/${incidentId}/evidence`, {
        method: 'POST',
        body: JSON.stringify({ ...newEvidence, collectedBy: 'Current User' })
      });
      setEvidenceDialogOpen(false);
      setNewEvidence({ name: '', type: 'file', description: '' });
      fetchData();
    } catch (error) {
      console.error('Error adding evidence:', error);
    }
  };

  const handleExecutePlaybook = async (playbookId: string, incidentId: string) => {
    try {
      await apiFetch('/api/playbooks/execute', {
        method: 'POST',
        body: JSON.stringify({ playbookId, incidentId, executedBy: 'Current User' })
      });
      setPlaybookDialogOpen(false);
      fetchData();
    } catch (error) {
      console.error('Error executing playbook:', error);
    }
  };

  const handleTaskUpdate = async (taskId: string, status: string) => {
    try {
      await apiFetch(`/api/tasks/${taskId}`, {
        method: 'PUT',
        body: JSON.stringify({ status })
      });
      fetchData();
    } catch (error) {
      console.error('Error updating task:', error);
    }
  };

  const handlePullSiemAlerts = async () => {
    try {
      const result = await apiFetch('/api/integrate/siem', {
        method: 'POST',
        body: JSON.stringify({ hours: 24, maxAlerts: 20 })
      });
      console.log('SIEM pull result:', result);
      fetchData();
    } catch (error) {
      console.error('Error pulling SIEM alerts:', error);
    }
  };

  // Filter incidents
  const filteredIncidents = incidents.filter(incident => {
    const matchesSearch = searchQuery === '' || 
      incident.title.toLowerCase().includes(searchQuery.toLowerCase()) ||
      incident.id.toLowerCase().includes(searchQuery.toLowerCase()) ||
      incident.description.toLowerCase().includes(searchQuery.toLowerCase());
    
    const matchesStatus = statusFilter === 'all' || incident.status === statusFilter;
    const matchesSeverity = severityFilter === 'all' || incident.severity === severityFilter;
    
    return matchesSearch && matchesStatus && matchesSeverity;
  });

  // Task board columns
  const pendingTasks = tasks.filter(t => t.status === 'pending');
  const inProgressTasks = tasks.filter(t => t.status === 'in_progress');
  const completedTasks = tasks.filter(t => t.status === 'completed');
  const blockedTasks = tasks.filter(t => t.status === 'blocked');

  if (loading && incidents.length === 0) {
    return (
      <div className="flex items-center justify-center min-h-[400px]">
        <div className="flex flex-col items-center gap-4">
          <RefreshCw className="h-8 w-8 animate-spin text-primary" />
          <p className="text-muted-foreground">Loading Incident Response Hub...</p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6 p-6">
      {/* Header */}
      <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-red-100 rounded-lg">
            <Shield className="h-6 w-6 text-red-600" />
          </div>
          <div>
            <h1 className="text-2xl font-bold">Incident Response Hub</h1>
            <p className="text-muted-foreground">Automated incident response with playbooks & evidence management</p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" onClick={fetchData}>
            <RefreshCw className="h-4 w-4 mr-2" />
            Refresh
          </Button>
          <Dialog open={createDialogOpen} onOpenChange={setCreateDialogOpen}>
            <DialogTrigger asChild>
              <Button size="sm">
                <Plus className="h-4 w-4 mr-2" />
                New Incident
              </Button>
            </DialogTrigger>
          </Dialog>
        </div>
      </div>

      {/* KPI Cards */}
      {statistics && (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
          <Card>
            <CardContent className="p-4">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm text-muted-foreground">Open Incidents</p>
                  <p className="text-3xl font-bold">{statistics.overview.openIncidents}</p>
                </div>
                <AlertTriangle className="h-8 w-8 text-orange-500" />
              </div>
              <div className="mt-2 flex items-center gap-2 text-xs text-muted-foreground">
                <span className="text-red-500">{statistics.overview.criticalOpen} critical</span>
                <Separator orientation="vertical" className="h-3" />
                <span>{statistics.overview.newThisMonth} this month</span>
              </div>
            </CardContent>
          </Card>
          
          <Card>
            <CardContent className="p-4">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm text-muted-foreground">MTTR</p>
                  <p className="text-3xl font-bold">{statistics.kpis.mttrHours ? `${statistics.kpis.mttrHours}h` : 'N/A'}</p>
                </div>
                <Clock className="h-8 w-8 text-blue-500" />
              </div>
              <div className="mt-2 flex items-center gap-2 text-xs text-muted-foreground">
                <span>MTTD: {statistics.kpis.mttdMinutes ? `${statistics.kpis.mttdMinutes}m` : 'N/A'}</span>
              </div>
            </CardContent>
          </Card>
          
          <Card>
            <CardContent className="p-4">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm text-muted-foreground">Active Alerts</p>
                  <p className="text-3xl font-bold">{statistics.alerts.active}</p>
                </div>
                <Activity className="h-8 w-8 text-purple-500" />
              </div>
              <div className="mt-2 flex items-center gap-2 text-xs text-muted-foreground">
                <span className="text-red-500">{statistics.alerts.critical} critical</span>
                <Separator orientation="vertical" className="h-3" />
                <span>{statistics.alerts.acknowledged} acknowledged</span>
              </div>
            </CardContent>
          </Card>
          
          <Card>
            <CardContent className="p-4">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm text-muted-foreground">Task Completion</p>
                  <p className="text-3xl font-bold">{statistics.kpis.taskCompletionPercent || 0}%</p>
                </div>
                <CheckCircle className="h-8 w-8 text-green-500" />
              </div>
              <Progress value={statistics.kpis.taskCompletionPercent || 0} className="mt-2 h-2" />
            </CardContent>
          </Card>
        </div>
      )}

      {/* Main Content */}
      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList className="grid w-full grid-cols-5 lg:w-auto lg:inline-grid">
          <TabsTrigger value="incidents" className="gap-2">
            <AlertTriangle className="h-4 w-4" />
            <span className="hidden sm:inline">Incidents</span>
          </TabsTrigger>
          <TabsTrigger value="playbooks" className="gap-2">
            <FileText className="h-4 w-4" />
            <span className="hidden sm:inline">Playbooks</span>
          </TabsTrigger>
          <TabsTrigger value="tasks" className="gap-2">
            <Target className="h-4 w-4" />
            <span className="hidden sm:inline">Tasks</span>
          </TabsTrigger>
          <TabsTrigger value="evidence" className="gap-2">
            <Paperclip className="h-4 w-4" />
            <span className="hidden sm:inline">Evidence</span>
          </TabsTrigger>
          <TabsTrigger value="analytics" className="gap-2">
            <BarChart3 className="h-4 w-4" />
            <span className="hidden sm:inline">Analytics</span>
          </TabsTrigger>
        </TabsList>

        {/* Incidents Tab */}
        <TabsContent value="incidents" className="space-y-4 mt-4">
          {/* Filters */}
          <div className="flex flex-col sm:flex-row gap-4">
            <div className="relative flex-1">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
              <Input
                placeholder="Search incidents..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="pl-10"
              />
            </div>
            <Select value={severityFilter} onValueChange={setSeverityFilter}>
              <SelectTrigger className="w-full sm:w-[150px]">
                <SelectValue placeholder="Severity" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Severities</SelectItem>
                {SEVERITIES.map(s => (
                  <SelectItem key={s} value={s}>{s.charAt(0).toUpperCase() + s.slice(1)}</SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Select value={statusFilter} onValueChange={setStatusFilter}>
              <SelectTrigger className="w-full sm:w-[150px]">
                <SelectValue placeholder="Status" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Statuses</SelectItem>
                {STATUSES.map(s => (
                  <SelectItem key={s} value={s}>{s.charAt(0).toUpperCase() + s.slice(1)}</SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          {/* Incident Table */}
          <Card>
            <CardContent className="p-0">
              <ScrollArea className="max-h-[500px]">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Incident ID</TableHead>
                      <TableHead>Title</TableHead>
                      <TableHead>Type</TableHead>
                      <TableHead>Severity</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Assigned</TableHead>
                      <TableHead>Created</TableHead>
                      <TableHead></TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {filteredIncidents.length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={8} className="text-center py-8 text-muted-foreground">
                          No incidents found
                        </TableCell>
                      </TableRow>
                    ) : (
                      filteredIncidents.map((incident) => (
                        <TableRow 
                          key={incident.id}
                          className="cursor-pointer hover:bg-muted/50"
                          onClick={() => setSelectedIncident(incident)}
                        >
                          <TableCell className="font-mono text-sm">{incident.id}</TableCell>
                          <TableCell>
                            <div className="max-w-[250px]">
                              <p className="font-medium truncate">{incident.title}</p>
                              <p className="text-xs text-muted-foreground truncate">{incident.description}</p>
                            </div>
                          </TableCell>
                          <TableCell>
                            <Badge variant="outline">{incident.type}</Badge>
                          </TableCell>
                          <TableCell>
                            <Badge variant="outline" className={SEVERITY_COLORS[incident.severity]}>
                              {incident.severity.toUpperCase()}
                            </Badge>
                          </TableCell>
                          <TableCell>
                            <Badge className={STATUS_COLORS[incident.status] || ''}>
                              {incident.status.charAt(0).toUpperCase() + incident.status.slice(1)}
                            </Badge>
                          </TableCell>
                          <TableCell>
                            {incident.assigneeName ? (
                              <div className="flex items-center gap-2">
                                <Avatar className="h-6 w-6">
                                  <AvatarFallback className="text-xs">
                                    {incident.assigneeName.split(' ').map(n => n[0]).join('')}
                                  </AvatarFallback>
                                </Avatar>
                                <span className="text-sm">{incident.assigneeName}</span>
                              </div>
                            ) : (
                              <span className="text-muted-foreground text-sm">Unassigned</span>
                            )}
                          </TableCell>
                          <TableCell className="text-sm text-muted-foreground">
                            {getTimeAgo(incident.createdAt)}
                          </TableCell>
                          <TableCell>
                            <ChevronRight className="h-4 w-4 text-muted-foreground" />
                          </TableCell>
                        </TableRow>
                      ))
                    )}
                  </TableBody>
                </Table>
              </ScrollArea>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Playbooks Tab */}
        <TabsContent value="playbooks" className="space-y-4 mt-4">
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {playbooks.map((playbook) => (
              <Card key={playbook.id} className="hover:shadow-md transition-shadow">
                <CardHeader className="pb-3">
                  <div className="flex items-start justify-between">
                    <div className="flex items-center gap-2">
                      <FileText className="h-5 w-5 text-primary" />
                      <CardTitle className="text-base">{playbook.name}</CardTitle>
                    </div>
                    {playbook.autoExecute && (
                      <Badge variant="secondary" className="text-xs">
                        <Zap className="h-3 w-3 mr-1" />
                        Auto
                      </Badge>
                    )}
                  </div>
                  <CardDescription>{playbook.description.slice(0, 100)}...</CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="space-y-3">
                    <div className="flex items-center justify-between text-sm">
                      <span className="text-muted-foreground">Category</span>
                      <Badge variant="outline">{playbook.category}</Badge>
                    </div>
                    <div className="flex items-center justify-between text-sm">
                      <span className="text-muted-foreground">Steps</span>
                      <span>{playbook.stepCount} steps</span>
                    </div>
                    <div className="flex items-center justify-between text-sm">
                      <span className="text-muted-foreground">Est. Duration</span>
                      <span>{playbook.estimatedDuration}h</span>
                    </div>
                    <div className="flex items-center justify-between text-sm">
                      <span className="text-muted-foreground">Version</span>
                      <span>v{playbook.version}</span>
                    </div>
                    <Separator />
                    <Dialog open={playbookDialogOpen && selectedPlaybook?.id === playbook.id} onOpenChange={(open) => {
                      setPlaybookDialogOpen(open);
                      if (open) setSelectedPlaybook(playbook);
                    }}>
                      <DialogTrigger asChild>
                        <Button className="w-full" size="sm">
                          <Play className="h-4 w-4 mr-2" />
                          Execute Playbook
                        </Button>
                      </DialogTrigger>
                      <DialogContent className="max-w-2xl max-h-[80vh] overflow-y-auto">
                        <DialogHeader>
                          <DialogTitle>Execute: {playbook.name}</DialogTitle>
                          <DialogDescription>
                            This will create tasks for each step of the playbook.
                          </DialogDescription>
                        </DialogHeader>
                        <div className="space-y-4">
                          <div>
                            <label className="text-sm font-medium">Select Incident</label>
                            <Select onValueChange={(value) => {/* Store selected incident */}}>
                              <SelectTrigger className="mt-1">
                                <SelectValue placeholder="Choose an incident..." />
                              </SelectTrigger>
                              <SelectContent>
                                {incidents.filter(i => i.status !== 'closed').map(inc => (
                                  <SelectItem key={inc.id} value={inc.id}>
                                    {inc.id} - {inc.title}
                                  </SelectItem>
                                ))}
                              </SelectContent>
                            </Select>
                          </div>
                          <div>
                            <h4 className="font-medium mb-2">Playbook Steps ({playbook.steps.length})</h4>
                            <div className="space-y-2">
                              {playbook.steps.map((step, idx) => (
                                <div key={step.stepNumber} className="flex items-start gap-3 p-3 bg-muted rounded-lg">
                                  <div className="flex h-6 w-6 items-center justify-center rounded-full bg-primary text-primary-foreground text-xs font-medium">
                                    {step.stepNumber}
                                  </div>
                                  <div className="flex-1">
                                    <p className="font-medium text-sm">{step.title}</p>
                                    <p className="text-xs text-muted-foreground">{step.expectedOutcome}</p>
                                    <div className="flex items-center gap-2 mt-1">
                                      <Badge variant="outline" className="text-xs">
                                        {step.type}
                                      </Badge>
                                      <span className="text-xs text-muted-foreground">
                                        ~{step.durationMinutes}min
                                      </span>
                                    </div>
                                  </div>
                                </div>
                              ))}
                            </div>
                          </div>
                        </div>
                        <DialogFooter>
                          <Button variant="outline" onClick={() => setPlaybookDialogOpen(false)}>
                            Cancel
                          </Button>
                          <Button onClick={() => {
                            // Get selected incident from the select - simplified for demo
                            const firstOpenIncident = incidents.find(i => i.status !== 'closed');
                            if (firstOpenIncident) {
                              handleExecutePlaybook(playbook.id, firstOpenIncident.id);
                            }
                          }}>
                            <Play className="h-4 w-4 mr-2" />
                            Execute Now
                          </Button>
                        </DialogFooter>
                      </DialogContent>
                    </Dialog>
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>

        {/* Tasks Tab - Kanban Board */}
        <TabsContent value="tasks" className="space-y-4 mt-4">
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
            {/* Pending Column */}
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-sm font-medium flex items-center justify-between">
                  <span>Pending</span>
                  <Badge variant="secondary">{pendingTasks.length}</Badge>
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-2">
                {pendingTasks.slice(0, 5).map(task => (
                  <TaskCard key={task.id} task={task} onUpdate={handleTaskUpdate} />
                ))}
                {pendingTasks.length > 5 && (
                  <p className="text-xs text-muted-foreground text-center py-2">
                    +{pendingTasks.length - 5} more tasks
                  </p>
                )}
              </CardContent>
            </Card>

            {/* In Progress Column */}
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-sm font-medium flex items-center justify-between">
                  <span>In Progress</span>
                  <Badge variant="secondary">{inProgressTasks.length}</Badge>
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-2">
                {inProgressTasks.slice(0, 5).map(task => (
                  <TaskCard key={task.id} task={task} onUpdate={handleTaskUpdate} />
                ))}
                {inProgressTasks.length > 5 && (
                  <p className="text-xs text-muted-foreground text-center py-2">
                    +{inProgressTasks.length - 5} more tasks
                  </p>
                )}
              </CardContent>
            </Card>

            {/* Completed Column */}
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-sm font-medium flex items-center justify-between">
                  <span>Completed</span>
                  <Badge variant="secondary">{completedTasks.length}</Badge>
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-2">
                {completedTasks.slice(0, 5).map(task => (
                  <TaskCard key={task.id} task={task} onUpdate={handleTaskUpdate} />
                ))}
                {completedTasks.length > 5 && (
                  <p className="text-xs text-muted-foreground text-center py-2">
                    +{completedTasks.length - 5} more tasks
                  </p>
                )}
              </CardContent>
            </Card>

            {/* Blocked Column */}
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-sm font-medium flex items-center justify-between">
                  <span>Blocked</span>
                  <Badge variant="destructive">{blockedTasks.length}</Badge>
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-2">
                {blockedTasks.slice(0, 5).map(task => (
                  <TaskCard key={task.id} task={task} onUpdate={handleTaskUpdate} />
                ))}
                {blockedTasks.length === 0 && (
                  <p className="text-xs text-muted-foreground text-center py-4">
                    No blocked tasks
                  </p>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* Evidence Tab */}
        <TabsContent value="evidence" className="space-y-4 mt-4">
          <div className="flex justify-end">
            <Dialog open={evidenceDialogOpen} onOpenChange={setEvidenceDialogOpen}>
              <DialogTrigger asChild>
                <Button size="sm">
                  <Upload className="h-4 w-4 mr-2" />
                  Add Evidence
                </Button>
              </DialogTrigger>
              <DialogContent>
                <DialogHeader>
                  <DialogTitle>Add Evidence</DialogTitle>
                  <DialogDescription>
                    Add new evidence to an incident with chain of custody tracking.
                  </DialogDescription>
                </DialogHeader>
                <div className="space-y-4">
                  <div>
                    <label className="text-sm font-medium">Incident</label>
                    <Select onValueChange={() => {}}>
                      <SelectTrigger className="mt-1">
                        <SelectValue placeholder="Select incident..." />
                      </SelectTrigger>
                      <SelectContent>
                        {incidents.filter(i => i.status !== 'closed').map(inc => (
                          <SelectItem key={inc.id} value={inc.id}>
                            {inc.id} - {inc.title}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  <div>
                    <label className="text-sm font-medium">Evidence Name</label>
                    <Input
                      value={newEvidence.name}
                      onChange={(e) => setNewEvidence(prev => ({ ...prev, name: e.target.value }))}
                      placeholder="e.g., Memory Dump - WS-001"
                      className="mt-1"
                    />
                  </div>
                  <div>
                    <label className="text-sm font-medium">Type</label>
                    <Select value={newEvidence.type} onValueChange={(v) => setNewEvidence(prev => ({ ...prev, type: v }))}>
                      <SelectTrigger className="mt-1">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="file">File</SelectItem>
                        <SelectItem value="screenshot">Screenshot</SelectItem>
                        <SelectItem value="log">Log</SelectItem>
                        <SelectItem value="network_capture">Network Capture</SelectItem>
                        <SelectItem value="memory_dump">Memory Dump</SelectItem>
                        <SelectItem value="disk_image">Disk Image</SelectItem>
                        <SelectItem value="metadata">Metadata</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div>
                    <label className="text-sm font-medium">Description</label>
                    <Textarea
                      value={newEvidence.description}
                      onChange={(e) => setNewEvidence(prev => ({ ...prev, description: e.target.value }))}
                      placeholder="Describe the evidence..."
                      className="mt-1"
                    />
                  </div>
                </div>
                <DialogFooter>
                  <Button variant="outline" onClick={() => setEvidenceDialogOpen(false)}>
                    Cancel
                  </Button>
                  <Button onClick={() => {
                    const firstIncident = incidents.find(i => i.status !== 'closed');
                    if (firstIncident) handleAddEvidence(firstIncident.id);
                  }}>
                    Add Evidence
                  </Button>
                </DialogFooter>
              </DialogContent>
            </Dialog>
          </div>

          <Card>
            <CardContent className="p-0">
              <ScrollArea className="max-h-[500px]">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Evidence ID</TableHead>
                      <TableHead>Name</TableHead>
                      <TableHead>Type</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Size</TableHead>
                      <TableHead>Collected By</TableHead>
                      <TableHead>Date</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {incidents.flatMap(inc => inc.evidence || []).length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={7} className="text-center py-8 text-muted-foreground">
                          No evidence collected yet
                        </TableCell>
                      </TableRow>
                    ) : (
                      incidents.flatMap(inc => 
                        (inc.evidence || []).map(evd => (
                          <TableRow key={evd.id}>
                            <TableCell className="font-mono text-sm">{evd.id}</TableCell>
                            <TableCell>
                              <div>
                                <p className="font-medium">{evd.name}</p>
                                <p className="text-xs text-muted-foreground">{inc.id}</p>
                              </div>
                            </TableCell>
                            <TableCell>
                              <Badge variant="outline">{evd.type.replace('_', ' ')}</Badge>
                            </TableCell>
                            <TableCell>
                              <Badge 
                                variant="outline"
                                className={
                                  evd.status === 'preserved' ? 'bg-green-50 text-green-700' :
                                  evd.status === 'analyzing' ? 'bg-yellow-50 text-yellow-700' :
                                  'bg-gray-50 text-gray-700'
                                }
                              >
                                {evd.status}
                              </Badge>
                            </TableCell>
                            <TableCell>{formatBytes(evd.size)}</TableCell>
                            <TableCell>{evd.collectedBy}</TableCell>
                            <TableCell>{formatTimestamp(evd.collectedAt)}</TableCell>
                          </TableRow>
                        ))
                      )
                    )}
                  </TableBody>
                </Table>
              </ScrollArea>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Analytics Tab */}
        <TabsContent value="analytics" className="space-y-4 mt-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Incidents by Type */}
            <Card>
              <CardHeader>
                <CardTitle className="text-base">Incidents by Type</CardTitle>
              </CardHeader>
              <CardContent>
                {statistics && (
                  <div className="space-y-3">
                    {Object.entries(statistics.breakdowns.byType).map(([type, count]) => (
                      <div key={type} className="flex items-center gap-3">
                        <span className="w-28 text-sm truncate">{type}</span>
                        <Progress value={(count / statistics.overview.totalIncidents) * 100} className="flex-1 h-2" />
                        <span className="w-8 text-sm text-right">{count}</span>
                      </div>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>

            {/* Incidents by Severity */}
            <Card>
              <CardHeader>
                <CardTitle className="text-base">Incidents by Severity</CardTitle>
              </CardHeader>
              <CardContent>
                {statistics && (
                  <div className="space-y-3">
                    {Object.entries(statistics.breakdowns.bySeverity).map(([sev, count]) => (
                      <div key={sev} className="flex items-center gap-3">
                        <Badge variant="outline" className={SEVERITY_COLORS[sev]}>
                          {sev.toUpperCase()}
                        </Badge>
                        <Progress value={(count / statistics.overview.totalIncidents) * 100} className="flex-1 h-2" />
                        <span className="w-8 text-sm text-right">{count}</span>
                      </div>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>

            {/* Alerts Feed */}
            <Card className="lg:col-span-2">
              <CardHeader className="flex flex-row items-center justify-between">
                <CardTitle className="text-base flex items-center gap-2">
                  <Activity className="h-4 w-4" />
                  Active Alerts Feed
                </CardTitle>
                <Button variant="outline" size="sm" onClick={handlePullSiemAlerts}>
                  <Download className="h-4 w-4 mr-2" />
                  Pull SIEM
                </Button>
              </CardHeader>
              <CardContent>
                <ScrollArea className="max-h-[300px]">
                  <div className="space-y-2">
                    {alerts.filter(a => a.status !== 'resolved').slice(0, 10).map(alert => (
                      <div key={alert.id} className={`p-3 rounded-lg border ${
                        alert.severity === 'critical' ? 'border-red-200 bg-red-50' :
                        alert.severity === 'high' ? 'border-orange-200 bg-orange-50' :
                        'border-gray-200 bg-gray-50'
                      }`}>
                        <div className="flex items-start justify-between">
                          <div className="flex-1">
                            <div className="flex items-center gap-2">
                              <Badge variant="outline" className={SEVERITY_COLORS[alert.severity]}>
                                {alert.severity.toUpperCase()}
                              </Badge>
                              <span className="font-medium text-sm">{alert.title}</span>
                            </div>
                            <p className="text-xs text-muted-foreground mt-1">{alert.description}</p>
                            <div className="flex items-center gap-4 mt-2 text-xs text-muted-foreground">
                              <span>{alert.source}</span>
                              <span>{formatTimestamp(alert.timestamp)}</span>
                              {alert.incidentId && (
                                <Badge variant="secondary">{alert.incidentId}</Badge>
                              )}
                            </div>
                          </div>
                          <DropdownMenu>
                            <DropdownMenuTrigger asChild>
                              <Button variant="ghost" size="sm">
                                <MoreVertical className="h-4 w-4" />
                              </Button>
                            </DropdownMenuTrigger>
                            <DropdownMenuContent>
                              <DropdownMenuItem>Acknowledge</DropdownMenuItem>
                              <DropdownMenuItem>Create Incident</DropdownMenuItem>
                              <DropdownMenuItem>View Details</DropdownMenuItem>
                            </DropdownMenuContent>
                          </DropdownMenu>
                        </div>
                      </div>
                    ))}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>

            {/* Post-Mortem Generator */}
            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle className="text-base flex items-center gap-2">
                  <FileText className="h-4 w-4" />
                  Post-Mortem Report Generator
                </CardTitle>
                <CardDescription>
                  Generate comprehensive post-incident reports for closed or active incidents.
                </CardDescription>
              </CardHeader>
              <CardContent>
                <div className="flex items-center gap-4">
                  <Select>
                    <SelectTrigger className="w-[300px]">
                      <SelectValue placeholder="Select incident..." />
                    </SelectTrigger>
                    <SelectContent>
                      {incidents.map(inc => (
                        <SelectItem key={inc.id} value={inc.id}>
                          {inc.id} - {inc.title}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  <Dialog open={postMortemDialogOpen} onOpenChange={setPostMortemDialogOpen}>
                    <DialogTrigger asChild>
                      <Button>
                        <Download className="h-4 w-4 mr-2" />
                        Generate Report
                      </Button>
                    </DialogTrigger>
                    <DialogContent className="max-w-3xl max-h-[80vh] overflow-y-auto">
                      <DialogHeader>
                        <DialogTitle>Post-Mortem Report Preview</DialogTitle>
                        <DialogDescription>
                          Report generated for incident analysis.
                        </DialogDescription>
                      </DialogHeader>
                      <PostMortemPreview incidentId={incidents[0]?.id} />
                      <DialogFooter>
                        <Button variant="outline" onClick={() => setPostMortemDialogOpen(false)}>
                          Close
                        </Button>
                        <Button>
                          <Download className="h-4 w-4 mr-2" />
                          Export PDF
                        </Button>
                      </DialogFooter>
                    </DialogContent>
                  </Dialog>
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>
      </Tabs>

      {/* Incident Detail Dialog */}
      <Dialog open={!!selectedIncident} onOpenChange={() => setSelectedIncident(null)}>
        <DialogContent className="max-w-4xl max-h-[90vh] overflow-y-auto">
          {selectedIncident && (
            <>
              <DialogHeader>
                <div className="flex items-start justify-between">
                  <div>
                    <DialogTitle className="text-xl">{selectedIncident.title}</DialogTitle>
                    <DialogDescription className="mt-1 flex items-center gap-3">
                      <span className="font-mono">{selectedIncident.id}</span>
                      <Badge variant="outline" className={SEVERITY_COLORS[selectedIncident.severity]}>
                        {selectedIncident.severity.toUpperCase()}
                      </Badge>
                      <Badge className={STATUS_COLORS[selectedIncident.status] || ''}>
                        {selectedIncident.status}
                      </Badge>
                    </DialogDescription>
                  </div>
                  <DropdownMenu>
                    <DropdownMenuTrigger asChild>
                      <Button variant="ghost" size="sm">
                        <Settings className="h-4 w-4" />
                      </Button>
                    </DropdownMenuTrigger>
                    <DropdownMenuContent align="end">
                      <DropdownMenuItem onClick={() => handleStatusChange(selectedIncident.id, 'containment')}>
                        Move to Containment
                      </DropdownMenuItem>
                      <DropdownMenuItem onClick={() => handleStatusChange(selectedIncident.id, 'eradication')}>
                        Move to Eradication
                      </DropdownMenuItem>
                      <DropdownMenuItem onClick={() => handleStatusChange(selectedIncident.id, 'recovery')}>
                        Move to Recovery
                      </DropdownMenuItem>
                      <DropdownMenuItem onClick={() => handleStatusChange(selectedIncident.id, 'closed')}>
                        Close Incident
                      </DropdownMenuItem>
                    </DropdownMenuContent>
                  </DropdownMenu>
                </div>
              </DialogHeader>

              <Tabs defaultValue="overview">
                <TabsList className="grid w-full grid-cols-5">
                  <TabsTrigger value="overview">Overview</TabsTrigger>
                  <TabsTrigger value="timeline">Timeline</TabsTrigger>
                  <TabsTrigger value="comments">Comments ({selectedIncident.commentCount})</TabsTrigger>
                  <TabsTrigger value="evidence">Evidence ({selectedIncident.evidenceCount})</TabsTrigger>
                  <TabsTrigger value="tasks">Tasks ({selectedIncident.taskCount})</TabsTrigger>
                </TabsList>

                <TabsContent value="overview" className="space-y-4 mt-4">
                  <div className="grid grid-cols-2 gap-4">
                    <div>
                      <label className="text-sm font-medium text-muted-foreground">Description</label>
                      <p className="mt-1 text-sm">{selectedIncident.description}</p>
                    </div>
                    <div className="space-y-3">
                      <div className="flex justify-between">
                        <span className="text-sm text-muted-foreground">Type</span>
                        <Badge variant="outline">{selectedIncident.type}</Badge>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-sm text-muted-foreground">Priority</span>
                        <Badge variant="outline">{selectedIncident.priority}</Badge>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-sm text-muted-foreground">Phase</span>
                        <span className={`text-sm font-medium ${PHASE_COLORS[selectedIncident.phase]}`}>
                          {selectedIncident.phase.replace('-', ' ')}
                        </span>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-sm text-muted-foreground">Source</span>
                        <span className="text-sm">{selectedIncident.source}</span>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-sm text-muted-foreground">Business Impact</span>
                        <Badge variant="outline" className={
                          selectedIncident.businessImpact === 'critical' ? 'bg-red-100 text-red-800' :
                          selectedIncident.businessImpact === 'high' ? 'bg-orange-100 text-orange-800' :
                          'bg-gray-100 text-gray-800'
                        }>
                          {selectedIncident.businessImpact}
                        </Badge>
                      </div>
                    </div>
                  </div>

                  <Separator />

                  <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                    <div className="text-center p-3 bg-muted rounded-lg">
                      <p className="text-2xl font-bold">{selectedIncident.iocCount}</p>
                      <p className="text-xs text-muted-foreground">IOCs</p>
                    </div>
                    <div className="text-center p-3 bg-muted rounded-lg">
                      <p className="text-2xl font-bold">{selectedIncident.affectedAssets.toLocaleString()}</p>
                      <p className="text-xs text-muted-foreground">Affected Assets</p>
                    </div>
                    <div className="text-center p-3 bg-muted rounded-lg">
                      <p className="text-2xl font-bold">{formatTimestamp(selectedIncident.createdAt)}</p>
                      <p className="text-xs text-muted-foreground">Created</p>
                    </div>
                    <div className="text-center p-3 bg-muted rounded-lg">
                      <p className="text-2xl font-bold">{formatTimestamp(selectedIncident.updatedAt)}</p>
                      <p className="text-xs text-muted-foreground">Last Updated</p>
                    </div>
                  </div>

                  <Separator />

                  <div>
                    <label className="text-sm font-medium">Tags</label>
                    <div className="flex flex-wrap gap-2 mt-2">
                      {selectedIncident.tags.map(tag => (
                        <Badge key={tag} variant="secondary">{tag}</Badge>
                      ))}
                    </div>
                  </div>

                  <div>
                    <label className="text-sm font-medium">Assignment</label>
                    <div className="flex items-center gap-4 mt-2">
                      {selectedIncident.assignedTo ? (
                        <div className="flex items-center gap-2">
                          <Avatar>
                            <AvatarFallback>
                              {selectedIncident.assigneeName?.split(' ').map(n => n[0]).join('')}
                            </AvatarFallback>
                          </Avatar>
                          <div>
                            <p className="font-medium">{selectedIncident.assigneeName}</p>
                            <p className="text-xs text-muted-foreground">{selectedIncident.assignedTo}</p>
                          </div>
                        </div>
                      ) : (
                        <p className="text-muted-foreground">Unassigned</p>
                      )}
                      <Select onValueChange={(value) => {
                        const [id, name] = value.split('|');
                        handleAssignIncident(selectedIncident.id, id, name);
                      }}>
                        <SelectTrigger className="w-[200px]">
                          <SelectValue placeholder="Reassign..." />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="analyst01|Sarah Chen">Sarah Chen</SelectItem>
                          <SelectItem value="analyst02|Mike Johnson">Mike Johnson</SelectItem>
                          <SelectItem value="analyst03|Alex Rivera">Alex Rivera</SelectItem>
                          <SelectItem value="analyst04|Emily Watson">Emily Watson</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                  </div>
                </TabsContent>

                <TabsContent value="timeline" className="mt-4">
                  <div className="space-y-4">
                    {selectedIncident.timeline?.sort((a, b) => 
                      new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()
                    ).map(event => (
                      <div key={event.id} className="flex gap-4">
                        <div className="flex flex-col items-center">
                          <div className={`w-3 h-3 rounded-full ${
                            event.type === 'status_change' ? 'bg-blue-500' :
                            event.type === 'action' ? 'bg-green-500' :
                            event.type === 'evidence' ? 'bg-purple-500' :
                            event.type === 'comment' ? 'bg-orange-500' :
                            event.type === 'assignment' ? 'bg-teal-500' :
                            event.type === 'alert' ? 'bg-red-500' :
                            'bg-gray-500'
                          }`} />
                          {event !== selectedIncident.timeline[selectedIncident.timeline.length - 1] && (
                            <div className="w-0.5 flex-1 bg-border" />
                          )}
                        </div>
                        <div className="flex-1 pb-4">
                          <div className="flex items-center gap-2">
                            <span className="font-medium text-sm">{event.description}</span>
                            <Badge variant="outline" className="text-xs">
                              {event.type.replace('_', ' ')}
                            </Badge>
                          </div>
                          <div className="flex items-center gap-2 mt-1 text-xs text-muted-foreground">
                            <span>{event.author}</span>
                            <span>•</span>
                            <span>{formatFullDate(event.timestamp)}</span>
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                </TabsContent>

                <TabsContent value="comments" className="space-y-4 mt-4">
                  <div className="space-y-4">
                    {selectedIncident.comments?.map(comment => (
                      <div key={comment.id} className="p-3 bg-muted rounded-lg">
                        <div className="flex items-center justify-between">
                          <div className="flex items-center gap-2">
                            <Avatar className="h-6 w-6">
                              <AvatarFallback className="text-xs">
                                {comment.author.split(' ').map(n => n[0]).join('')}
                              </AvatarFallback>
                            </Avatar>
                            <span className="font-medium text-sm">{comment.author}</span>
                            {comment.isInternal && (
                              <Lock className="h-3 w-3 text-muted-foreground" />
                            )}
                          </div>
                          <span className="text-xs text-muted-foreground">
                            {formatFullDate(comment.timestamp)}
                          </span>
                        </div>
                        <p className="mt-2 text-sm">{comment.content}</p>
                      </div>
                    ))}
                    
                    {!selectedIncident.comments?.length && (
                      <p className="text-center text-muted-foreground py-8">
                        No comments yet
                      </p>
                    )}
                  </div>

                  <Separator />

                  <div className="space-y-2">
                    <Textarea
                      placeholder="Add a comment..."
                      value={newComment}
                      onChange={(e) => setNewComment(e.target.value)}
                      rows={3}
                    />
                    <div className="flex justify-end">
                      <Button onClick={() => handleAddComment(selectedIncident.id)} disabled={!newComment.trim()}>
                        <MessageSquare className="h-4 w-4 mr-2" />
                        Add Comment
                      </Button>
                    </div>
                  </div>
                </TabsContent>

                <TabsContent value="evidence" className="space-y-4 mt-4">
                  {(selectedIncident.evidence || []).length === 0 ? (
                    <p className="text-center text-muted-foreground py-8">
                      No evidence collected for this incident
                    </p>
                  ) : (
                    <div className="space-y-3">
                      {(selectedIncident.evidence || []).map(evd => (
                        <div key={evd.id} className="p-4 border rounded-lg">
                          <div className="flex items-start justify-between">
                            <div className="flex items-start gap-3">
                              <Paperclip className="h-5 w-5 text-muted-foreground mt-0.5" />
                              <div>
                                <p className="font-medium">{evd.name}</p>
                                <p className="text-sm text-muted-foreground">{evd.description}</p>
                                <div className="flex items-center gap-3 mt-2 text-xs text-muted-foreground">
                                  <Badge variant="outline">{evd.type.replace('_', ' ')}</Badge>
                                  <span>{formatBytes(evd.size)}</span>
                                  <span>Hash: {evd.hash.slice(0, 16)}...</span>
                                </div>
                              </div>
                            </div>
                            <Badge variant="outline" className={
                              evd.status === 'preserved' ? 'bg-green-50 text-green-700' :
                              evd.status === 'analyzing' ? 'bg-yellow-50 text-yellow-700' :
                              'bg-gray-50 text-gray-700'
                            }>
                              {evd.status}
                            </Badge>
                          </div>
                          
                          {/* Chain of Custody */}
                          <div className="mt-3 pt-3 border-t">
                            <p className="text-xs font-medium text-muted-foreground mb-2">Chain of Custody</p>
                            <div className="space-y-1">
                              {evd.chainOfCustody?.map((entry, idx) => (
                                <div key={idx} className="flex items-center gap-2 text-xs">
                                  <Badge variant="outline" className="text-xs">
                                    {entry.action}
                                  </Badge>
                                  <span>{entry.performedBy}</span>
                                  <span className="text-muted-foreground">•</span>
                                  <span className="text-muted-foreground">{formatTimestamp(entry.timestamp)}</span>
                                </div>
                              ))}
                            </div>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </TabsContent>

                <TabsContent value="tasks" className="space-y-4 mt-4">
                  <div className="space-y-3">
                    {tasks.filter(t => t.incidentId === selectedIncident.id).map(task => (
                      <TaskCard key={task.id} task={task} onUpdate={handleTaskUpdate} showDetails />
                    ))}
                    {tasks.filter(t => t.incidentId === selectedIncident.id).length === 0 && (
                      <p className="text-center text-muted-foreground py-8">
                        No tasks for this incident. Execute a playbook to create tasks.
                      </p>
                    )}
                  </div>
                </TabsContent>
              </Tabs>
            </>
          )}
        </DialogContent>
      </Dialog>

      {/* Create Incident Dialog */}
      <Dialog open={createDialogOpen} onOpenChange={setCreateDialogOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Create New Incident</DialogTitle>
            <DialogDescription>
              Create a new security incident record.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4">
            <div>
              <label className="text-sm font-medium">Title *</label>
              <Input
                value={newIncident.title}
                onChange={(e) => setNewIncident(prev => ({ ...prev, title: e.target.value }))}
                placeholder="Brief incident title"
                className="mt-1"
              />
            </div>
            <div>
              <label className="text-sm font-medium">Description</label>
              <Textarea
                value={newIncident.description}
                onChange={(e) => setNewIncident(prev => ({ ...prev, description: e.target.value }))}
                placeholder="Detailed description of the incident"
                className="mt-1"
                rows={3}
              />
            </div>
            <div className="grid grid-cols-2 gap-4">
              <div>
                <label className="text-sm font-medium">Type</label>
                <Select value={newIncident.type} onValueChange={(v) => setNewIncident(prev => ({ ...prev, type: v }))}>
                  <SelectTrigger className="mt-1">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {INCIDENT_TYPES.map(type => (
                      <SelectItem key={type} value={type}>{type}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div>
                <label className="text-sm font-medium">Severity</label>
                <Select value={newIncident.severity} onValueChange={(v) => setNewIncident(prev => ({ ...prev, severity: v }))}>
                  <SelectTrigger className="mt-1">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {SEVERITIES.map(sev => (
                      <SelectItem key={sev} value={sev}>{sev.charAt(0).toUpperCase() + sev.slice(1)}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div>
              <label className="text-sm font-medium">Priority</label>
              <Select value={newIncident.priority} onValueChange={(v) => setNewIncident(prev => ({ ...prev, priority: v }))}>
                <SelectTrigger className="mt-1">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="P1">P1 - Critical</SelectItem>
                  <SelectItem value="P2">P2 - High</SelectItem>
                  <SelectItem value="P3">P3 - Medium</SelectItem>
                  <SelectItem value="P4">P4 - Low</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div>
              <label className="text-sm font-medium">Tags (comma-separated)</label>
              <Input
                value={newIncident.tags}
                onChange={(e) => setNewIncident(prev => ({ ...prev, tags: e.target.value }))}
                placeholder="ransomware, finance, critical"
                className="mt-1"
              />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setCreateDialogOpen(false)}>
              Cancel
            </Button>
            <Button onClick={handleCreateIncident} disabled={!newIncident.title.trim()}>
              <Plus className="h-4 w-4 mr-2" />
              Create Incident
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

// ===== SUB-COMPONENTS =====

function TaskCard({ task, onUpdate, showDetails = false }: { task: Task; onUpdate: (id: string, status: string) => void; showDetails?: boolean }) {
  const statusColors = {
    pending: 'bg-gray-100 text-gray-700',
    in_progress: 'bg-blue-100 text-blue-700',
    completed: 'bg-green-100 text-green-700',
    blocked: 'bg-red-100 text-red-700'
  };

  const priorityColors = {
    P1: 'bg-red-100 text-red-700',
    P2: 'bg-orange-100 text-orange-700',
    P3: 'bg-yellow-100 text-yellow-700',
    P4: 'bg-gray-100 text-gray-700'
  };

  return (
    <div className={`p-3 rounded-lg border ${showDetails ? '' : 'bg-card'} hover:shadow-sm transition-shadow`}>
      <div className="flex items-start justify-between gap-2">
        <div className="flex-1 min-w-0">
          <p className="font-medium text-sm truncate">{task.title}</p>
          {showDetails && task.description && (
            <p className="text-xs text-muted-foreground mt-1 line-clamp-2">{task.description}</p>
          )}
          <div className="flex items-center gap-2 mt-2">
            <Badge variant="outline" className={`text-xs ${priorityColors[task.priority as keyof typeof priorityColors]}`}>
              {task.priority}
            </Badge>
            {task.playbookStep && (
              <Badge variant="secondary" className="text-xs">
                Step {task.playbookStep}
              </Badge>
            )}
          </div>
          <div className="flex items-center gap-2 mt-2 text-xs text-muted-foreground">
            <Users className="h-3 w-3" />
            <span>{task.assigneeName}</span>
            <Calendar className="h-3 w-3 ml-2" />
            <span>{formatTimestamp(task.dueDate)}</span>
          </div>
        </div>
        <div className="flex flex-col items-end gap-2">
          <Badge className={`text-xs ${statusColors[task.status]}`}>
            {task.status.replace('_', ' ')}
          </Badge>
          <Select value={task.status} onValueChange={(v) => onUpdate(task.id, v)}>
            <SelectTrigger className="w-[100px] h-7 text-xs">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="pending">Pending</SelectItem>
              <SelectItem value="in_progress">In Progress</SelectItem>
              <SelectItem value="completed">Completed</SelectItem>
              <SelectItem value="blocked">Blocked</SelectItem>
            </SelectContent>
          </Select>
        </div>
      </div>
    </div>
  );
}

function PostMortemPreview({ incidentId }: { incidentId?: string }) {
  const [report, setReport] = useState<any>(null);

  React.useEffect(() => {
    async function fetchReport() {
      try {
        const data = await apiFetch(`/api/report/post-mortem${incidentId ? `?incidentId=${incidentId}` : ''}`);
        setReport(data.reports?.[0]);
      } catch (error) {
        console.error('Error fetching post-mortem:', error);
      }
    }
    fetchReport();
  }, [incidentId]);

  if (!report) {
    return <div className="py-8 text-center text-muted-foreground">Loading report...</div>;
  }

  return (
    <div className="space-y-6">
      <div className="text-center pb-4 border-b">
        <h2 className="text-xl font-bold">Post-Incident Report</h2>
        <p className="text-muted-foreground">{report.title}</p>
        <p className="text-sm text-muted-foreground mt-1">Generated: {formatFullDate(report.generatedAt)}</p>
      </div>

      <div className="grid grid-cols-2 gap-4">
        <div className="p-4 bg-muted rounded-lg">
          <h4 className="font-medium text-sm text-muted-foreground">Executive Summary</h4>
          <div className="mt-2 space-y-1 text-sm">
            <p><strong>Type:</strong> {report.executiveSummary.type}</p>
            <p><strong>Severity:</strong> {report.executiveSummary.severity}</p>
            <p><strong>Status:</strong> {report.executiveSummary.status}</p>
            <p><strong>Business Impact:</strong> {report.executiveSummary.businessImpact}</p>
            <p><strong>Affected Assets:</strong> {report.executiveSummary.affectedAssets.toLocaleString()}</p>
          </div>
        </div>

        <div className="p-4 bg-muted rounded-lg">
          <h4 className="font-medium text-sm text-muted-foreground">Response Metrics</h4>
          <div className="mt-2 space-y-1 text-sm">
            <p><strong>Total Duration:</strong> {report.responseMetrics.totalDurationHours} hours</p>
            <p><strong>Tasks Completed:</strong> {report.responseMetrics.completedTasks}/{report.responseMetrics.totalTasks}</p>
            <p><strong>Completion Rate:</strong> {report.responseMetrics.taskCompletionRate}%</p>
            <p><strong>Evidence Items:</strong> {report.responseMetrics.evidenceItemsCollected}</p>
          </div>
        </div>
      </div>

      <div>
        <h4 className="font-medium mb-2">Lessons Learned</h4>
        <ul className="list-disc list-inside space-y-1 text-sm text-muted-foreground">
          {report.lessonsLearned?.map((lesson: string, idx: number) => (
            <li key={idx}>{lesson}</li>
          ))}
        </ul>
      </div>

      <div>
        <h4 className="font-medium mb-2">Recommendations</h4>
        <ul className="list-disc list-inside space-y-1 text-sm text-muted-foreground">
          {report.recommendations?.map((rec: string, idx: number) => (
            <li key={idx}>{rec}</li>
          ))}
        </ul>
      </div>
    </div>
  );
}
