'use client';

import React, { useState, useEffect, useCallback } from 'react';
import { 
  Search, Crosshair, Telescope, Radar, Database, FileText, Bookmark, Users, 
  Lightbulb, Target, Filter, Code, BarChart3, Clock, CheckCircle, AlertTriangle,
  GitBranch, Eye, Tag, Play, Pause, Plus, ChevronDown, ChevronRight, X,
  RefreshCw, Download, Upload, Share2, MessageSquare, Calendar, TrendingUp,
  Shield, Activity, Zap, Lock, Globe, Terminal, Fingerprint, Cpu, HardDrive,
  Wifi, Cloud, Server, Key, UserCheck, Bug, ShieldOff, Network, FileSearch
} from 'lucide-react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from '@/components/ui/dialog';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Separator } from '@/components/ui/separator';

// Types
interface Hunt {
  id: string;
  name: string;
  description: string;
  status: 'planning' | 'active' | 'paused' | 'completed' | 'cancelled';
  priority: 'critical' | 'high' | 'medium' | 'low';
  hypothesisId?: string;
  assignedTo: string[];
  createdAt: string;
  updatedAt: string;
  findings: number;
  indicators: number;
  queriesExecuted: number;
  tags: string[];
}

interface Hypothesis {
  id: string;
  title: string;
  description: string;
  mitreTactic: string;
  mitreTechnique?: string;
  techniqueId?: string;
  status: 'draft' | 'testing' | 'validated' | 'invalidated' | 'inconclusive';
  confidence: number;
  dataSources: string[];
  author: string;
}

interface SavedQuery {
  id: string;
  name: string;
  description: string;
  query: string;
  dataSource: string;
  category: string;
  tags: string[];
  isPublic: boolean;
  executions: number;
  lastExecuted?: string;
}

interface Indicator {
  id: string;
  type: 'ip' | 'domain' | 'hash' | 'url' | 'email' | 'pattern' | 'yara';
  value: string;
  description: string;
  source: string;
  confidence: number;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  status: 'new' | 'investigating' | 'confirmed' | 'false_positive' | 'benign';
  tags: string[];
  firstSeen: string;
  lastSeen: string;
}

interface TTP {
  id: string;
  techniqueId: string;
  name: string;
  tactic: string;
  tacticId: string;
  description: string;
  detection: string;
  platforms: string[];
  queries: DetectionQuery[];
}

interface DetectionQuery {
  id: string;
  name: string;
  query: string;
  dataSource: string;
  language: string;
}

interface DataSource {
  id: string;
  name: string;
  type: string;
  status: 'connected' | 'disconnected' | 'error' | 'configuring';
  recordCount: number;
  capabilities: string[];
  lastSync: string;
}

interface Finding {
  id: string;
  huntId: string;
  title: string;
  description: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  category: string;
  status: 'new' | 'investigating' | 'confirmed' | 'false_positive' | 'remediated';
  indicators: string[];
  artifacts: Array<{ type: string; value: string; description: string }>;
  assignedTo?: string;
  createdAt: string;
}

interface HuntTemplate {
  id: string;
  name: string;
  description: string;
  category: string;
  hypothesis: string;
  queries: Array<{ name: string; query: string; dataSource: string }>;
  dataSources: string[];
  estimatedDuration: string;
  difficulty: 'beginner' | 'intermediate' | 'advanced' | 'expert';
  tags: string[];
}

interface Note {
  id: string;
  huntId?: string;
  author: string;
  content: string;
  createdAt: string;
  mentions: string[];
}

// API helper
const API_BASE = '/?XTransformPort=3196';

async function fetchAPI<T>(endpoint: string): Promise<T> {
  const res = await fetch(`${API_BASE}${endpoint}`);
  if (!res.ok) throw new Error(`API Error: ${res.status}`);
  return res.json();
}

// Status badge component
function StatusBadge({ status }: { status: string }) {
  const variants: Record<string, { color: string; icon: React.ReactNode }> = {
    active: { color: 'bg-green-100 text-green-800 border-green-200', icon: <Activity className="w-3 h-3" /> },
    completed: { color: 'bg-blue-100 text-blue-800 border-blue-200', icon: <CheckCircle className="w-3 h-3" /> },
    paused: { color: 'bg-yellow-100 text-yellow-800 border-yellow-200', icon: <Pause className="w-3 h-3" /> },
    planning: { color: 'bg-gray-100 text-gray-800 border-gray-200', icon: <Clock className="w-3 h-3" /> },
    cancelled: { color: 'bg-red-100 text-red-800 border-red-200', icon: <X className="w-3 h-3" /> },
    critical: { color: 'bg-red-100 text-red-800 border-red-200', icon: <AlertTriangle className="w-3 h-3" /> },
    high: { color: 'bg-orange-100 text-orange-800 border-orange-200', icon: <AlertTriangle className="w-3 h-3" /> },
    medium: { color: 'bg-yellow-100 text-yellow-800 border-yellow-200', icon: <AlertTriangle className="w-3 h-3" /> },
    low: { color: 'bg-blue-100 text-blue-800 border-blue-200', icon: <Eye className="w-3 h-3" /> },
    confirmed: { color: 'bg-green-100 text-green-800 border-green-200', icon: <CheckCircle className="w-3 h-3" /> },
    investigating: { color: 'bg-purple-100 text-purple-800 border-purple-200', icon: <Search className="w-3 h-3" /> },
    new: { color: 'bg-cyan-100 text-cyan-800 border-cyan-200', icon: <Zap className="w-3 h-3" /> },
    connected: { color: 'bg-green-100 text-green-800 border-green-200', icon: <CheckCircle className="w-3 h-3" /> },
    error: { color: 'bg-red-100 text-red-800 border-red-200', icon: <AlertTriangle className="w-3 h-3" /> },
    configuring: { color: 'bg-yellow-100 text-yellow-800 border-yellow-200', icon: <RefreshCw className="w-3 h-3" /> },
    validated: { color: 'bg-emerald-100 text-emerald-800 border-emerald-200', icon: <CheckCircle className="w-3 h-3" /> },
    testing: { color: 'bg-blue-100 text-blue-800 border-blue-200', icon: <Search className="w-3 h-3" /> },
    draft: { color: 'bg-gray-100 text-gray-800 border-gray-200', icon: <FileText className="w-3 h-3" /> }
  };
  
  const variant = variants[status] || variants.new;
  
  return (
    <Badge variant="outline" className={`${variant.color} flex items-center gap-1`}>
      {variant.icon}
      {status.charAt(0).toUpperCase() + status.slice(1)}
    </Badge>
  );
}

// Priority indicator
function PriorityIndicator({ priority }: { priority: string }) {
  const colors: Record<string, string> = {
    critical: 'bg-red-500',
    high: 'bg-orange-500',
    medium: 'bg-yellow-500',
    low: 'bg-blue-500'
  };
  
  return (
    <div className="flex items-center gap-2">
      <div className={`w-2 h-2 rounded-full ${colors[priority] || colors.low}`} />
      <span className="text-sm capitalize">{priority}</span>
    </div>
  );
}

// Indicator type icon
function IndicatorTypeIcon({ type }: { type: string }) {
  const icons: Record<string, React.ReactNode> = {
    ip: <Globe className="w-4 h-4" />,
    domain: <Globe className="w-4 h-4" />,
    hash: <Fingerprint className="w-4 h-4" />,
    url: <Globe className="w-4 h-4" />,
    email: <UserCheck className="w-4 h-4" />,
    pattern: <Code className="w-4 h-4" />,
    yara: <Bug className="w-4 h-4" />
  };
  
  return <>{icons[type] || <Tag className="w-4 h-4" />}</>;
}

// Data source type icon
function DataSourceIcon({ type }: { type: string }) {
  const icons: Record<string, React.ReactNode> = {
    windows_event: <Server className="w-5 h-5" />,
    sysmon: <Terminal className="w-5 h-5" />,
    edr: <Shield className="w-5 h-5" />,
    network: <Network className="w-5 h-5" />,
    dns: <Globe className="w-5 h-5" />,
    proxy: <Wifi className="w-5 h-5" />,
    cloud: <Cloud className="w-5 h-5" />
  };
  
  return <>{icons[type] || <Database className="w-5 h-5" />}</>;
}

// Main Component
export default function ThreatHuntingDashboard() {
  // State
  const [activeTab, setActiveTab] = useState('command-center');
  const [hunts, setHunts] = useState<Hunt[]>([]);
  const [hypotheses, setHypotheses] = useState<Hypothesis[]>([]);
  const [queries, setQueries] = useState<SavedQuery[]>([]);
  const [indicators, setIndicators] = useState<Indicator[]>([]);
  const [ttps, setTtps] = useState<TTP[]>([]);
  const [dataSources, setDataSources] = useState<DataSource[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [templates, setTemplates] = useState<HuntTemplate[]>([]);
  const [notes, setNotes] = useState<Note[]>([]);
  const [analytics, setAnalytics] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [selectedHunt, setSelectedHunt] = useState<Hunt | null>(null);
  const [queryInput, setQueryInput] = useState('');
  const [queryResults, setQueryResults] = useState<any[] | null>(null);
  const [executingQuery, setExecutingQuery] = useState(false);
  
  // Form states
  const [showCreateHunt, setShowCreateHunt] = useState(false);
  const [showCreateHypothesis, setShowCreateHypothesis] = useState(false);
  const [showAddIndicator, setShowAddIndicator] = useState(false);

  // Fetch data on mount
  useEffect(() => {
    fetchAllData();
  }, []);

  const fetchAllData = useCallback(async () => {
    setLoading(true);
    try {
      const [
        huntsData,
        hypothesesData,
        queriesData,
        indicatorsData,
        ttpsData,
        dataSourcesData,
        findingsData,
        templatesData,
        notesData,
        analyticsData
      ] = await Promise.all([
        fetchAPI<{ hunts: Hunt[] }>('/api/hunts'),
        fetchAPI<{ hypotheses: Hypothesis[] }>('/api/hypotheses'),
        fetchAPI<{ queries: SavedQuery[] }>('/api/queries'),
        fetchAPI<{ indicators: Indicator[] }>('/api/indicators/hunt'),
        fetchAPI<{ ttps: TTP[] }>('/api/ttps'),
        fetchAPI<{ sources: DataSource[] }>('/api/data-sources'),
        fetchAPI<{ findings: Finding[] }>('/api/findings'),
        fetchAPI<{ templates: HuntTemplate[] }>('/api/templates'),
        fetchAPI<{ notes: Note[] }>('/api/collaboration/notes'),
        fetchAPI<any>('/api/analytics/dashboard')
      ]);
      
      setHunts(huntsData.hunts || []);
      setHypotheses(hypothesesData.hypotheses || []);
      setQueries(queriesData.queries || []);
      setIndicators(indicatorsData.indicators || []);
      setTtps(ttpsData.ttps || []);
      setDataSources(dataSourcesData.sources || []);
      setFindings(findingsData.findings || []);
      setTemplates(templatesData.templates || []);
      setNotes(notesData.notes || []);
      setAnalytics(analyticsData);
    } catch (error) {
      console.error('Failed to fetch data:', error);
    } finally {
      setLoading(false);
    }
  }, []);

  // Execute query
  const executeQuery = async () => {
    if (!queryInput.trim()) return;
    
    setExecutingQuery(true);
    try {
      const result = await fetchAPI<any>('/api/queries/execute', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query: queryInput })
      });
      setQueryResults(result.results || []);
    } catch (error) {
      console.error('Query execution failed:', error);
    } finally {
      setExecutingQuery(false);
    }
  };

  // Create hunt handler
  const createHunt = async (formData: FormData) => {
    const huntData = {
      name: formData.get('name') as string,
      description: formData.get('description') as string,
      priority: formData.get('priority') as string,
      tags: (formData.get('tags') as string)?.split(',').map(t => t.trim()) || []
    };
    
    await fetch(`${API_BASE}/api/hunts/create`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(huntData)
    });
    
    setShowCreateHunt(false);
    fetchAllData();
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center min-h-[400px]">
        <div className="flex flex-col items-center gap-4">
          <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-primary"></div>
          <p className="text-muted-foreground">Loading Threat Hunting Workbench...</p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6 p-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-4">
          <div className="p-3 bg-gradient-to-br from-red-500 to-orange-600 rounded-xl shadow-lg">
            <Crosshair className="w-8 h-8 text-white" />
          </div>
          <div>
            <h1 className="text-3xl font-bold tracking-tight">Threat Hunting Workbench</h1>
            <p className="text-muted-foreground">Proactive threat hunting & hypothesis-driven investigation platform</p>
          </div>
        </div>
        <div className="flex items-center gap-3">
          <Button variant="outline" onClick={fetchAllData}>
            <RefreshCw className="w-4 h-4 mr-2" />
            Refresh
          </Button>
          <Dialog open={showCreateHunt} onOpenChange={setShowCreateHunt}>
            <DialogTrigger asChild>
              <Button className="bg-gradient-to-r from-red-600 to-orange-600 hover:from-red-700 hover:to-orange-700">
                <Plus className="w-4 h-4 mr-2" />
                New Hunt
              </Button>
            </DialogTrigger>
            <DialogContent className="max-w-lg">
              <DialogHeader>
                <DialogTitle>Create New Threat Hunt</DialogTitle>
                <DialogDescription>Start a new proactive threat hunting investigation</DialogDescription>
              </DialogHeader>
              <form action={createHunt} className="space-y-4">
                <div className="space-y-2">
                  <label className="text-sm font-medium">Hunt Name</label>
                  <Input name="name" placeholder="e.g., Cobalt Strike Beacon Detection" required />
                </div>
                <div className="space-y-2">
                  <label className="text-sm font-medium">Description</label>
                  <Textarea name="description" placeholder="Describe what you're hunting for..." rows={3} />
                </div>
                <div className="grid grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <label className="text-sm font-medium">Priority</label>
                    <Select name="priority" defaultValue="medium">
                      <SelectTrigger><SelectValue /></SelectTrigger>
                      <SelectContent>
                        <SelectItem value="critical">Critical</SelectItem>
                        <SelectItem value="high">High</SelectItem>
                        <SelectItem value="medium">Medium</SelectItem>
                        <SelectItem value="low">Low</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="space-y-2">
                    <label className="text-sm font-medium">Tags (comma-separated)</label>
                    <Input name="tags" placeholder="c2, beacon, apt" />
                  </div>
                </div>
                <Button type="submit" className="w-full">Create Hunt</Button>
              </form>
            </DialogContent>
          </Dialog>
        </div>
      </div>

      {/* Stats Overview */}
      <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-6 gap-4">
        <Card className="border-l-4 border-l-red-500">
          <CardContent className="pt-4 pb-3">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-sm text-muted-foreground">Active Hunts</p>
                <p className="text-2xl font-bold">{hunts.filter(h => h.status === 'active').length}</p>
              </div>
              <Crosshair className="w-8 h-8 text-red-500 opacity-50" />
            </div>
          </CardContent>
        </Card>
        <Card className="border-l-4 border-l-orange-500">
          <CardContent className="pt-4 pb-3">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-sm text-muted-foreground">Findings</p>
                <p className="text-2xl font-bold">{findings.length}</p>
              </div>
              <Target className="w-8 h-8 text-orange-500 opacity-50" />
            </div>
          </CardContent>
        </Card>
        <Card className="border-l-4 border-l-yellow-500">
          <CardContent className="pt-4 pb-3">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-sm text-muted-foreground">IOCs</p>
                <p className="text-2xl font-bold">{indicators.length}</p>
              </div>
              <Fingerprint className="w-8 h-8 text-yellow-500 opacity-50" />
            </div>
          </CardContent>
        </Card>
        <Card className="border-l-4 border-l-green-500">
          <CardContent className="pt-4 pb-3">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-sm text-muted-foreground">Validated</p>
                <p className="text-2xl font-bold">{hypotheses.filter(h => h.status === 'validated').length}</p>
              </div>
              <CheckCircle className="w-8 h-8 text-green-500 opacity-50" />
            </div>
          </CardContent>
        </Card>
        <Card className="border-l-4 border-l-blue-500">
          <CardContent className="pt-4 pb-3">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-sm text-muted-foreground">Data Sources</p>
                <p className="text-2xl font-bold">{dataSources.filter(d => d.status === 'connected').length}/{dataSources.length}</p>
              </div>
              <Database className="w-8 h-8 text-blue-500 opacity-50" />
            </div>
          </CardContent>
        </Card>
        <Card className="border-l-4 border-l-purple-500">
          <CardContent className="pt-4 pb-3">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-sm text-muted-foreground">Queries Run</p>
                <p className="text-2xl font-bold">{queries.reduce((sum, q) => sum + q.executions, 0)}</p>
              </div>
              <Code className="w-8 h-8 text-purple-500 opacity-50" />
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Main Tabs */}
      <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-4">
        <TabsList className="grid w-full grid-cols-7 lg:grid-cols-12 auto-cols-max gap-1">
          <TabsTrigger value="command-center" className="gap-2">
            <Radar className="w-4 h-4" />
            <span className="hidden sm:inline">Command Center</span>
          </TabsTrigger>
          <TabsTrigger value="hypothesis-builder" className="gap-2">
            <Lightbulb className="w-4 h-4" />
            <span className="hidden sm:inline">Hypotheses</span>
          </TabsTrigger>
          <TabsTrigger value="query-editor" className="gap-2">
            <Terminal className="w-4 h-4" />
            <span className="hidden sm:inline">Query Editor</span>
          </TabsTrigger>
          <TabsTrigger value="query-library" className="gap-2">
            <Database className="w-4 h-4" />
            <span className="hidden sm:inline">Library</span>
          </TabsTrigger>
          <TabsTrigger value="ttp-explorer" className="gap-2">
            <GitBranch className="w-4 h-4" />
            <span className="hidden sm:inline">TTPs</span>
          </TabsTrigger>
          <TabsTrigger value="indicators" className="gap-2">
            <Fingerprint className="w-4 h-4" />
            <span className="hidden sm:inline">IOCs</span>
          </TabsTrigger>
          <TabsTrigger value="findings" className="gap-2">
            <AlertTriangle className="w-4 h-4" />
            <span className="hidden sm:inline">Findings</span>
          </TabsTrigger>
          <TabsTrigger value="data-sources" className="gap-2 hidden lg:flex">
            <Server className="w-4 h-4" />
            Data Sources
          </TabsTrigger>
          <TabsTrigger value="templates" className="gap-2 hidden lg:flex">
            <FileText className="w-4 h-4" />
            Templates
          </TabsTrigger>
          <TabsTrigger value="collaboration" className="gap-2 hidden lg:flex">
            <Users className="w-4 h-4" />
            Team
          </TabsTrigger>
          <TabsTrigger value="analytics" className="gap-2 hidden lg:flex">
            <BarChart3 className="w-4 h-4" />
            Analytics
          </TabsTrigger>
        </TabsList>

        {/* ===== HUNT COMMAND CENTER ===== */}
        <TabsContent value="command-center" className="space-y-4">
          <div className="grid lg:grid-cols-3 gap-6">
            {/* Active Hunts List */}
            <Card className="lg:col-span-2">
              <CardHeader className="pb-3">
                <CardTitle className="flex items-center gap-2">
                  <Radar className="w-5 h-5 text-red-500" />
                  Active Hunts
                  <Badge variant="secondary">{hunts.filter(h => h.status === 'active').length}</Badge>
                </CardTitle>
                <CardDescription>Ongoing threat hunting investigations</CardDescription>
              </CardHeader>
              <CardContent>
                <ScrollArea className="h-[400px] pr-4">
                  <div className="space-y-3">
                    {hunts.map((hunt) => (
                      <Card 
                        key={hunt.id} 
                        className={`cursor-pointer transition-all hover:shadow-md ${selectedHunt?.id === hunt.id ? 'ring-2 ring-primary' : ''}`}
                        onClick={() => setSelectedHunt(selectedHunt?.id === hunt.id ? null : hunt)}
                      >
                        <CardContent className="p-4">
                          <div className="flex items-start justify-between mb-2">
                            <div className="flex-1">
                              <h4 className="font-semibold flex items-center gap-2">
                                {hunt.name}
                                <StatusBadge status={hunt.status} />
                              </h4>
                              <p className="text-sm text-muted-foreground mt-1 line-clamp-2">{hunt.description}</p>
                            </div>
                            <PriorityIndicator priority={hunt.priority} />
                          </div>
                          <div className="flex items-center gap-4 mt-3 text-xs text-muted-foreground">
                            <span className="flex items-center gap-1"><Target className="w-3 h-3" />{hunt.findings} findings</span>
                            <span className="flex items-center gap-1"><Fingerprint className="w-3 h-3" />{hunt.indicators} IOCs</span>
                            <span className="flex items-center gap-1"><Code className="w-3 h-3" />{hunt.queriesExecuted} queries</span>
                            <span className="flex items-center gap-1"><Clock className="w-3 h-3" />Updated {new Date(hunt.updatedAt).toLocaleDateString()}</span>
                          </div>
                          <div className="flex flex-wrap gap-1 mt-2">
                            {hunt.tags.map(tag => (
                              <Badge key={tag} variant="outline" className="text-xs">{tag}</Badge>
                            ))}
                          </div>
                        </CardContent>
                      </Card>
                    ))}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>

            {/* Selected Hunt Details / Quick Stats */}
            <div className="space-y-4">
              {selectedHunt ? (
                <Card>
                  <CardHeader className="pb-3">
                    <CardTitle className="text-lg">Hunt Details</CardTitle>
                  </CardHeader>
                  <CardContent className="space-y-4">
                    <div>
                      <h4 className="font-medium">{selectedHunt.name}</h4>
                      <p className="text-sm text-muted-foreground mt-1">{selectedHunt.description}</p>
                    </div>
                    <Separator />
                    <div className="grid grid-cols-2 gap-4 text-sm">
                      <div>
                        <p className="text-muted-foreground">Status</p>
                        <StatusBadge status={selectedHunt.status} />
                      </div>
                      <div>
                        <p className="text-muted-foreground">Priority</p>
                        <PriorityIndicator priority={selectedHunt.priority} />
                      </div>
                      <div>
                        <p className="text-muted-foreground">Created</p>
                        <p>{new Date(selectedHunt.createdAt).toLocaleDateString()}</p>
                      </div>
                      <div>
                        <p className="text-muted-foreground">Findings</p>
                        <p className="font-semibold text-red-600">{selectedHunt.findings}</p>
                      </div>
                    </div>
                    <Separator />
                    <div className="flex gap-2">
                      <Button size="sm" variant="outline" className="flex-1">
                        <Play className="w-3 h-3 mr-1" /> Resume
                      </Button>
                      <Button size="sm" variant="outline" className="flex-1">
                        <Pause className="w-3 h-3 mr-1" /> Pause
                      </Button>
                      <Button size="sm" className="flex-1 bg-gradient-to-r from-green-600 to-emerald-600">
                        <CheckCircle className="w-3 h-3 mr-1" /> Complete
                      </Button>
                    </div>
                  </CardContent>
                </Card>
              ) : (
                <Card>
                  <CardContent className="py-8 text-center">
                    <Telescope className="w-12 h-12 mx-auto text-muted-foreground opacity-50" />
                    <p className="mt-4 text-muted-foreground">Select a hunt to view details</p>
                  </CardContent>
                </Card>
              )}

              {/* Quick Actions */}
              <Card>
                <CardHeader className="pb-3">
                  <CardTitle className="text-lg">Quick Actions</CardTitle>
                </CardHeader>
                <CardContent className="space-y-2">
                  <Button variant="outline" className="w-full justify-start gap-2" onClick={() => setActiveTab('query-editor')}>
                    <Terminal className="w-4 h-4" /> Run Query
                  </Button>
                  <Button variant="outline" className="w-full justify-start gap-2" onClick={() => setActiveTab('indicators')}>
                    <Fingerprint className="w-4 h-4" /> Add IOC
                  </Button>
                  <Button variant="outline" className="w-full justify-start gap-2" onClick={() => setActiveTab('findings')}>
                    <AlertTriangle className="w-4 h-4" /> Log Finding
                  </Button>
                  <Button variant="outline" className="w-full justify-start gap-2" onClick={() => setActiveTab('templates')}>
                    <FileText className="w-4 h-4" /> Use Template
                  </Button>
                </CardContent>
              </Card>
            </div>
          </div>
        </TabsContent>

        {/* ===== HYPOTHESIS BUILDER ===== */}
        <TabsContent value="hypothesis-builder" className="space-y-4">
          <div className="grid lg:grid-cols-3 gap-6">
            <Card className="lg:col-span-2">
              <CardHeader className="pb-3">
                <div className="flex items-center justify-between">
                  <CardTitle className="flex items-center gap-2">
                    <Lightbulb className="w-5 h-5 text-yellow-500" />
                    Hypothesis Library
                  </CardTitle>
                  <Dialog open={showCreateHypothesis} onOpenChange={setShowCreateHypothesis}>
                    <DialogTrigger asChild>
                      <Button size="sm">
                        <Plus className="w-4 h-4 mr-1" /> New Hypothesis
                      </Button>
                    </DialogTrigger>
                    <DialogContent className="max-w-2xl">
                      <DialogHeader>
                        <DialogTitle>Create New Hypothesis</DialogTitle>
                        <DialogDescription>Formulate a testable hypothesis based on MITRE ATT&CK framework</DialogDescription>
                      </DialogHeader>
                      <form className="space-y-4">
                        <div className="space-y-2">
                          <label className="text-sm font-medium">Hypothesis Title</label>
                          <Input placeholder="Adversaries are using technique X to achieve Y..." />
                        </div>
                        <div className="space-y-2">
                          <label className="text-sm font-medium">Description</label>
                          <Textarea placeholder="Describe your hypothesis in detail..." rows={4} />
                        </div>
                        <div className="grid grid-cols-2 gap-4">
                          <div className="space-y-2">
                            <label className="text-sm font-medium">MITRE Tactic</label>
                            <Select>
                              <SelectTrigger><SelectValue placeholder="Select tactic" /></SelectTrigger>
                              <SelectContent>
                                <SelectItem value="initial-access">Initial Access</SelectItem>
                                <SelectItem value="execution">Execution</SelectItem>
                                <SelectItem value="persistence">Persistence</SelectItem>
                                <SelectItem value="privilege-escalation">Privilege Escalation</SelectItem>
                                <SelectItem value="defense-evasion">Defense Evasion</SelectItem>
                                <SelectItem value="credential-access">Credential Access</SelectItem>
                                <SelectItem value="discovery">Discovery</SelectItem>
                                <SelectItem value="lateral-movement">Lateral Movement</SelectItem>
                                <SelectItem value="collection">Collection</SelectItem>
                                <SelectItem value="command-and-control">Command and Control</SelectItem>
                                <SelectItem value="exfiltration">Exfiltration</SelectItem>
                                <SelectItem value="impact">Impact</SelectItem>
                              </SelectContent>
                            </Select>
                          </div>
                          <div className="space-y-2">
                            <label className="text-sm font-medium">Initial Confidence (%)</label>
                            <Input type="number" min="0" max="100" defaultValue="50" />
                          </div>
                        </div>
                        <div className="space-y-2">
                          <label className="text-sm font-medium">Required Data Sources</label>
                          <Input placeholder="sysmon, edr, network..." />
                        </div>
                        <Button type="button" className="w-full" onClick={() => setShowCreateHypothesis(false)}>
                          Create Hypothesis
                        </Button>
                      </form>
                    </DialogContent>
                  </Dialog>
                </div>
                <CardDescription>Structured hypotheses based on MITRE ATT&CK framework</CardDescription>
              </CardHeader>
              <CardContent>
                <ScrollArea className="h-[450px] pr-4">
                  <div className="space-y-4">
                    {hypotheses.map((hyp) => (
                      <Card key={hyp.id} className="overflow-hidden">
                        <CardContent className="p-4">
                          <div className="flex items-start justify-between mb-2">
                            <h4 className="font-semibold flex-1">{hyp.title}</h4>
                            <StatusBadge status={hyp.status} />
                          </div>
                          <p className="text-sm text-muted-foreground mb-3 line-clamp-2">{hyp.description}</p>
                          <div className="flex flex-wrap items-center gap-2 text-xs">
                            <Badge variant="outline">{hyp.mitreTactic}</Badge>
                            {hyp.techniqueId && (
                              <Badge variant="outline" className="font-mono">{hyp.techniqueId}</Badge>
                            )}
                            <span className="text-muted-foreground ml-auto">Confidence: {hyp.confidence}%</span>
                          </div>
                          <div className="mt-3 pt-3 border-t">
                            <div className="flex items-center justify-between text-xs text-muted-foreground">
                              <span>Data Sources: {hyp.dataSources.join(', ')}</span>
                              <span>By {hyp.author}</span>
                            </div>
                            <div className="mt-2">
                              <div className="w-full bg-gray-200 rounded-full h-2">
                                <div 
                                  className="bg-gradient-to-r from-yellow-500 to-orange-500 h-2 rounded-full transition-all"
                                  style={{ width: `${hyp.confidence}%` }}
                                ></div>
                              </div>
                            </div>
                          </div>
                        </CardContent>
                      </Card>
                    ))}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>

            {/* Hypothesis Statistics */}
            <div className="space-y-4">
              <Card>
                <CardHeader className="pb-3">
                  <CardTitle className="text-lg">Statistics</CardTitle>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="space-y-3">
                    {[
                      { label: 'Draft', count: hypotheses.filter(h => h.status === 'draft').length, color: 'bg-gray-500' },
                      { label: 'Testing', count: hypotheses.filter(h => h.status === 'testing').length, color: 'bg-blue-500' },
                      { label: 'Validated', count: hypotheses.filter(h => h.status === 'validated').length, color: 'bg-green-500' },
                      { label: 'Invalidated', count: hypotheses.filter(h => h.status === 'invalidated').length, color: 'bg-red-500' }
                    ].map(stat => (
                      <div key={stat.label} className="flex items-center gap-3">
                        <div className={`w-3 h-3 rounded ${stat.color}`} />
                        <span className="flex-1 text-sm">{stat.label}</span>
                        <span className="font-semibold">{stat.count}</span>
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardHeader className="pb-3">
                  <CardTitle className="text-lg">Top Tactics</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="space-y-2">
                    {[...new Set(hypotheses.map(h => h.mitreTactic))].slice(0, 5).map(tactic => (
                      <div key={tactic} className="flex items-center justify-between text-sm py-1">
                        <span>{tactic}</span>
                        <Badge variant="secondary">{hypotheses.filter(h => h.mitreTactic === tactic).length}</Badge>
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>
            </div>
          </div>
        </TabsContent>

        {/* ===== QUERY EDITOR ===== */}
        <TabsContent value="query-editor" className="space-y-4">
          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="flex items-center gap-2">
                <Terminal className="w-5 h-5 text-green-500" />
                Advanced Query Editor
              </CardTitle>
              <CardDescription>Execute custom queries across connected data sources</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="flex gap-4">
                <Select defaultValue="all">
                  <SelectTrigger className="w-48">
                    <SelectValue placeholder="Data Source" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All Sources</SelectItem>
                    <SelectItem value="windows_event">Windows Event Logs</SelectItem>
                    <SelectItem value="sysmon">Sysmon</SelectItem>
                    <SelectItem value="edr">EDR</SelectItem>
                    <SelectItem value="network">Network</SelectItem>
                    <SelectItem value="dns">DNS</SelectItem>
                  </SelectContent>
                </Select>
                <Select defaultValue="kql">
                  <SelectTrigger className="w-32">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="kql">KQL</SelectItem>
                    <SelectItem value="splunk">SPL</SelectItem>
                    <SelectItem value="sql">SQL</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              
              <div className="relative">
                <Textarea
                  value={queryInput}
                  onChange={(e) => setQueryInput(e.target.value)}
                  placeholder="Enter your query here...&#10;&#10;Example: EventID=10 WHERE TargetImage LIKE '%lsass.exe%' AND GrantedAccess Contains '0x1010'"
                  className="font-mono text-sm min-h-[150px] bg-slate-950 text-green-400 border-slate-700 resize-none"
                  onKeyDown={(e) => {
                    if (e.ctrlKey && e.key === 'Enter') executeQuery();
                  }}
                />
                <div className="absolute bottom-2 right-2 text-xs text-muted-foreground">
                  Ctrl+Enter to execute
                </div>
              </div>

              <div className="flex items-center gap-3">
                <Button 
                  onClick={executeQuery} 
                  disabled={executingQuery || !queryInput.trim()}
                  className="bg-gradient-to-r from-green-600 to-emerald-600"
                >
                  {executingQuery ? (
                    <>
                      <RefreshCw className="w-4 h-4 mr-2 animate-spin" />
                      Executing...
                    </>
                  ) : (
                    <>
                      <Play className="w-4 h-4 mr-2" />
                      Execute Query
                    </>
                  )}
                </Button>
                <Button variant="outline">
                  <Bookmark className="w-4 h-4 mr-2" />
                  Save Query
                </Button>
                <Button variant="outline">
                  <Download className="w-4 h-4 mr-2" />
                  Export Results
                </Button>
              </div>

              {/* Query Results */}
              {queryResults && (
                <Card>
                  <CardHeader className="pb-3">
                    <CardTitle className="text-lg flex items-center gap-2">
                      <BarChart3 className="w-4 h-4" />
                      Results ({queryResults.length})
                    </CardTitle>
                  </CardHeader>
                  <CardContent>
                    <ScrollArea className="h-[300px]">
                      <table className="w-full text-sm">
                        <thead className="sticky top-0 bg-background">
                          <tr className="border-b">
                            {Object.keys(queryResults[0] || {}).map(key => (
                              <th key={key} className="text-left p-2 font-medium text-muted-foreground">{key}</th>
                            ))}
                          </tr>
                        </thead>
                        <tbody>
                          {queryResults.map((row, idx) => (
                            <tr key={idx} className="border-b hover:bg-muted/50">
                              {Object.values(row).map((val, i) => (
                                <td key={i} className="p-2 font-mono text-xs max-w-[200px] truncate">{String(val)}</td>
                              ))}
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </ScrollArea>
                  </CardContent>
                </Card>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* ===== QUERY LIBRARY ===== */}
        <TabsContent value="query-library" className="space-y-4">
          <div className="flex items-center gap-4 mb-4">
            <div className="flex-1 relative">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-muted-foreground" />
              <Input placeholder="Search queries..." className="pl-10" />
            </div>
            <Select>
              <SelectTrigger className="w-48">
                <SelectValue placeholder="Category" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Categories</SelectItem>
                <SelectItem value="c2">C2 Detection</SelectItem>
                <SelectItem value="credential">Credential Access</SelectItem>
                <SelectItem value="lateral">Lateral Movement</SelectItem>
                <SelectItem value="persistence">Persistence</SelectItem>
                <SelectItem value="exfiltration">Exfiltration</SelectItem>
              </SelectContent>
            </Select>
          </div>

          <div className="grid md:grid-cols-2 xl:grid-cols-3 gap-4">
            {queries.map((query) => (
              <Card key={query.id} className="hover:shadow-md transition-shadow cursor-pointer">
                <CardHeader className="pb-3">
                  <div className="flex items-start justify-between">
                    <CardTitle className="text-base">{query.name}</CardTitle>
                    <Badge variant="outline">{query.category}</Badge>
                  </div>
                  <CardDescription className="line-clamp-2">{query.description}</CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="bg-slate-950 rounded-lg p-3 mb-3 overflow-hidden">
                    <code className="text-xs text-green-400 font-mono line-clamp-3">{query.query}</code>
                  </div>
                  <div className="flex items-center justify-between text-xs text-muted-foreground">
                    <div className="flex items-center gap-3">
                      <span className="flex items-center gap-1"><Database className="w-3 h-3" />{query.dataSource}</span>
                      <span className="flex items-center gap-1"><Play className="w-3 h-3" />{query.executions} runs</span>
                    </div>
                    {query.isPublic && <Badge variant="secondary" className="text-xs">Public</Badge>}
                  </div>
                  <div className="flex flex-wrap gap-1 mt-3">
                    {query.tags.map(tag => (
                      <Badge key={tag} variant="outline" className="text-xs">{tag}</Badge>
                    ))}
                  </div>
                  <div className="flex gap-2 mt-3">
                    <Button size="sm" variant="outline" className="flex-1" onClick={() => {
                      setQueryInput(query.query);
                      setActiveTab('query-editor');
                    }}>
                      <Play className="w-3 h-3 mr-1" /> Run
                    </Button>
                    <Button size="sm" variant="outline" className="flex-1">
                      <Copy className="w-3 h-3 mr-1" /> Copy
                    </Button>
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>

        {/* ===== TTP EXPLORER ===== */}
        <TabsContent value="ttp-explorer" className="space-y-4">
          <div className="flex items-center gap-4 mb-4">
            <div className="flex-1 relative">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-muted-foreground" />
              <Input placeholder="Search MITRE ATT&CK techniques..." className="pl-10" />
            </div>
            <Select>
              <SelectTrigger className="w-48">
                <SelectValue placeholder="Tactic" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Tactics</SelectItem>
                <SelectItem value="execution">Execution</SelectItem>
                <SelectItem value="credential-access">Credential Access</SelectItem>
                <SelectItem value="lateral-movement">Lateral Movement</SelectItem>
                <SelectItem value="persistence">Persistence</SelectItem>
                <SelectItem value="c2">Command & Control</SelectItem>
                <SelectItem value="defense-evasion">Defense Evasion</SelectItem>
                <SelectItem value="exfiltration">Exfiltration</SelectItem>
              </SelectContent>
            </Select>
          </div>

          <div className="grid gap-4">
            {ttps.map((ttp) => (
              <Card key={ttp.id} className="overflow-hidden">
                <CardContent className="p-0">
                  <div className="flex">
                    <div className="w-1 bg-gradient-to-b from-red-500 via-orange-500 to-yellow-500" />
                    <div className="flex-1 p-4">
                      <div className="flex items-start justify-between mb-2">
                        <div>
                          <div className="flex items-center gap-2 mb-1">
                            <Badge variant="outline" className="font-mono">{ttp.techniqueId}</Badge>
                            <h3 className="font-semibold text-lg">{ttp.name}</h3>
                          </div>
                          <div className="flex items-center gap-2 text-sm text-muted-foreground">
                            <Badge variant="secondary">{ttp.tactic}</Badge>
                            <span>({ttp.tacticId})</span>
                          </div>
                        </div>
                        <div className="flex gap-1">
                          {ttp.platforms.map(p => (
                            <Badge key={p} variant="outline" className="text-xs">{p}</Badge>
                          ))}
                        </div>
                      </div>
                      
                      <p className="text-sm text-muted-foreground mb-3">{ttp.description}</p>
                      
                      <div className="bg-amber-50 dark:bg-amber-950/30 rounded-lg p-3 mb-3">
                        <p className="text-sm font-medium text-amber-800 dark:text-amber-200 mb-1">Detection Guidance</p>
                        <p className="text-sm text-amber-700 dark:text-amber-300">{ttp.detection}</p>
                      </div>

                      {ttp.queries.length > 0 && (
                        <div className="space-y-2">
                          <p className="text-sm font-medium flex items-center gap-1">
                            <Code className="w-4 h-4" />Detection Queries ({ttp.queries.length})
                          </p>
                          {ttp.queries.map(q => (
                            <div key={q.id} className="bg-slate-950 rounded p-2 flex items-center justify-between">
                              <div className="flex-1 min-w-0 mr-4">
                                <p className="text-xs font-medium text-white">{q.name}</p>
                                <code className="text-xs text-green-400 truncate block">{q.query}</code>
                              </div>
                              <div className="flex items-center gap-2 shrink-0">
                                <Badge variant="outline" className="text-xs">{q.dataSource}</Badge>
                                <Button size="sm" variant="ghost" className="h-7 w-7 p-0">
                                  <Play className="w-3 h-3" />
                                </Button>
                              </div>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>

        {/* ===== INDICATOR WORKSPACE ===== */}
        <TabsContent value="indicators" className="space-y-4">
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center gap-4">
              <div className="relative">
                <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-muted-foreground" />
                <Input placeholder="Search IOCs..." className="pl-64 w-80" />
              </div>
              <Select>
                <SelectTrigger className="w-36">
                  <SelectValue placeholder="Type" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All Types</SelectItem>
                  <SelectItem value="ip">IP Address</SelectItem>
                  <SelectItem value="domain">Domain</SelectItem>
                  <SelectItem value="hash">Hash</SelectItem>
                  <SelectItem value="url">URL</SelectItem>
                  <SelectItem value="yara">YARA Rule</SelectItem>
                </SelectContent>
              </Select>
              <Select>
                <SelectTrigger className="w-36">
                  <SelectValue placeholder="Severity" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All Severities</SelectItem>
                  <SelectItem value="critical">Critical</SelectItem>
                  <SelectItem value="high">High</SelectItem>
                  <SelectItem value="medium">Medium</SelectItem>
                  <SelectItem value="low">Low</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <Dialog open={showAddIndicator} onOpenChange={setShowAddIndicator}>
              <DialogTrigger asChild>
                <Button className="bg-gradient-to-r from-red-600 to-orange-600">
                  <Plus className="w-4 h-4 mr-2" />
                  Add IOC
                </Button>
              </DialogTrigger>
              <DialogContent>
                <DialogHeader>
                  <DialogTitle>Add New Indicator of Compromise</DialogTitle>
                  <DialogDescription>Add a new IOC to track during hunts</DialogDescription>
                </DialogHeader>
                <form className="space-y-4">
                  <div className="grid grid-cols-2 gap-4">
                    <div className="space-y-2">
                      <label className="text-sm font-medium">IOC Type</label>
                      <Select>
                        <SelectTrigger><SelectValue placeholder="Select type" /></SelectTrigger>
                        <SelectContent>
                          <SelectItem value="ip">IP Address</SelectItem>
                          <SelectItem value="domain">Domain</SelectItem>
                          <SelectItem value="hash">Hash (SHA256)</SelectItem>
                          <SelectItem value="url">URL</SelectItem>
                          <SelectItem value="yara">YARA Rule</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                    <div className="space-y-2">
                      <label className="text-sm font-medium">Severity</label>
                      <Select>
                        <SelectTrigger><SelectValue /></SelectTrigger>
                        <SelectContent>
                          <SelectItem value="critical">Critical</SelectItem>
                          <SelectItem value="high">High</SelectItem>
                          <SelectItem value="medium">Medium</SelectItem>
                          <SelectItem value="low">Low</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                  </div>
                  <div className="space-y-2">
                    <label className="text-sm font-medium">Value</label>
                    <Input placeholder="Enter IOC value..." />
                  </div>
                  <div className="space-y-2">
                    <label className="text-sm font-medium">Description</label>
                    <Textarea placeholder="Describe this IOC..." rows={3} />
                  </div>
                  <Button type="button" className="w-full" onClick={() => setShowAddIndicator(false)}>Add Indicator</Button>
                </form>
              </DialogContent>
            </Dialog>
          </div>

          <div className="grid gap-3">
            {indicators.map((ioc) => (
              <Card key={ioc.id} className="overflow-hidden">
                <CardContent className="p-4">
                  <div className="flex items-start gap-4">
                    <div className={`p-2 rounded-lg ${
                      ioc.severity === 'critical' ? 'bg-red-100 text-red-600' :
                      ioc.severity === 'high' ? 'bg-orange-100 text-orange-600' :
                      ioc.severity === 'medium' ? 'bg-yellow-100 text-yellow-600' :
                      'bg-blue-100 text-blue-600'
                    }`}>
                      <IndicatorTypeIcon type={ioc.type} />
                    </div>
                    <div className="flex-1 min-w-0">
                      <div className="flex items-start justify-between mb-1">
                        <div className="flex items-center gap-2">
                          <Badge variant="outline" className="capitalize">{ioc.type}</Badge>
                          <StatusBadge status={ioc.severity} />
                          <StatusBadge status={ioc.status} />
                        </div>
                        <span className="text-xs text-muted-foreground">Confidence: {ioc.confidence}%</span>
                      </div>
                      <code className="text-sm font-mono bg-slate-100 dark:bg-slate-900 px-2 py-1 rounded block mb-2 break-all">
                        {ioc.value}
                      </code>
                      <p className="text-sm text-muted-foreground">{ioc.description}</p>
                      <div className="flex items-center gap-4 mt-2 text-xs text-muted-foreground">
                        <span>Source: {ioc.source}</span>
                        <span>First seen: {new Date(ioc.firstSeen).toLocaleDateString()}</span>
                      </div>
                      <div className="flex flex-wrap gap-1 mt-2">
                        {ioc.tags.map(tag => (
                          <Badge key={tag} variant="outline" className="text-xs">{tag}</Badge>
                        ))}
                      </div>
                    </div>
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>

        {/* ===== FINDINGS MANAGER ===== */}
        <TabsContent value="findings" className="space-y-4">
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center gap-4">
              <Select>
                <SelectTrigger className="w-40">
                  <SelectValue placeholder="Severity" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All Severities</SelectItem>
                  <SelectItem value="critical">Critical</SelectItem>
                  <SelectItem value="high">High</SelectItem>
                  <SelectItem value="medium">Medium</SelectItem>
                  <SelectItem value="low">Low</SelectItem>
                </SelectContent>
              </Select>
              <Select>
                <SelectTrigger className="w-40">
                  <SelectValue placeholder="Status" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All Statuses</SelectItem>
                  <SelectItem value="new">New</SelectItem>
                  <SelectItem value="investigating">Investigating</SelectItem>
                  <SelectItem value="confirmed">Confirmed</SelectItem>
                  <SelectItem value="false_positive">False Positive</SelectItem>
                  <SelectItem value="remediated">Remediated</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <Button className="bg-gradient-to-r from-red-600 to-orange-600">
              <Plus className="w-4 h-4 mr-2" />
              Log Finding
            </Button>
          </div>

          <div className="grid gap-4">
            {findings.map((finding) => (
              <Card key={finding.id} className={`overflow-hidden border-l-4 ${
                finding.severity === 'critical' ? 'border-l-red-500' :
                finding.severity === 'high' ? 'border-l-orange-500' :
                finding.severity === 'medium' ? 'border-l-yellow-500' :
                'border-l-blue-500'
              }`}>
                <CardContent className="p-4">
                  <div className="flex items-start justify-between mb-2">
                    <div className="flex-1">
                      <div className="flex items-center gap-2 mb-1">
                        <h4 className="font-semibold">{finding.title}</h4>
                        <StatusBadge status={finding.severity} />
                        <StatusBadge status={finding.status} />
                      </div>
                      <p className="text-sm text-muted-foreground">{finding.description}</p>
                    </div>
                    <Badge variant="outline">{finding.category}</Badge>
                  </div>
                  
                  {finding.artifacts.length > 0 && (
                    <div className="mt-3 space-y-1">
                      <p className="text-xs font-medium text-muted-foreground">Artifacts:</p>
                      <div className="flex flex-wrap gap-2">
                        {finding.artifacts.map((artifact, idx) => (
                          <Badge key={idx} variant="secondary" className="text-xs">
                            <span className="mr-1 capitalize">{artifact.type}:</span>
                            <code className="font-mono">{artifact.value}</code>
                          </Badge>
                        ))}
                      </div>
                    </div>
                  )}

                  <div className="flex items-center justify-between mt-3 pt-3 border-t text-xs text-muted-foreground">
                    <div className="flex items-center gap-4">
                      <span>Hunt: {finding.huntId}</span>
                      <span>{new Date(finding.createdAt).toLocaleString()}</span>
                    </div>
                    {finding.assignedTo && (
                      <span className="flex items-center gap-1">
                        <Users className="w-3 h-3" />Assigned to {finding.assignedTo}
                      </span>
                    )}
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>

        {/* ===== DATA SOURCES PANEL ===== */}
        <TabsContent value="data-sources" className="space-y-4">
          <div className="grid md:grid-cols-2 xl:grid-cols-3 gap-4">
            {dataSources.map((ds) => (
              <Card key={ds.id} className="overflow-hidden">
                <CardContent className="p-4">
                  <div className="flex items-start gap-4">
                    <div className={`p-3 rounded-xl ${
                      ds.status === 'connected' ? 'bg-green-100 text-green-600' :
                      ds.status === 'error' ? 'bg-red-100 text-red-600' :
                      ds.status === 'configuring' ? 'bg-yellow-100 text-yellow-600' :
                      'bg-gray-100 text-gray-600'
                    }`}>
                      <DataSourceIcon type={ds.type} />
                    </div>
                    <div className="flex-1">
                      <div className="flex items-center justify-between mb-1">
                        <h4 className="font-semibold">{ds.name}</h4>
                        <StatusBadge status={ds.status} />
                      </div>
                      <p className="text-xs text-muted-foreground mb-2">{ds.connectionString}</p>
                      <div className="flex items-center justify-between text-xs text-muted-foreground mb-2">
                        <span className="flex items-center gap-1"><HardDrive className="w-3 h-3" />{ds.recordCount.toLocaleString()} records</span>
                        {ds.lastSync && <span>Last sync: {new Date(ds.lastSync).toLocaleTimeString()}</span>}
                      </div>
                      <div className="flex flex-wrap gap-1">
                        {ds.capabilities.slice(0, 4).map(cap => (
                          <Badge key={cap} variant="outline" className="text-xs">{cap}</Badge>
                        ))}
                        {ds.capabilities.length > 4 && (
                          <Badge variant="outline" className="text-xs">+{ds.capabilities.length - 4}</Badge>
                        )}
                      </div>
                    </div>
                  </div>
                </CardContent>
              </Card>
            ))}

            {/* Add Data Source Card */}
            <Card className="border-dashed border-2 flex items-center justify-center min-h-[160px] cursor-pointer hover:bg-muted/50 transition-colors">
              <CardContent className="p-4 text-center">
                <Plus className="w-8 h-8 mx-auto text-muted-foreground mb-2" />
                <p className="font-medium">Connect Data Source</p>
                <p className="text-xs text-muted-foreground">Add a new log or data source</p>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* ===== HUNT TEMPLATES ===== */}
        <TabsContent value="templates" className="space-y-4">
          <div className="grid md:grid-cols-2 xl:grid-cols-3 gap-4">
            {templates.map((template) => (
              <Card key={template.id} className="overflow-hidden hover:shadow-lg transition-shadow">
                <div className="h-2 bg-gradient-to-r from-red-500 via-orange-500 to-yellow-500" />
                <CardHeader className="pb-3">
                  <div className="flex items-start justify-between">
                    <CardTitle className="text-base">{template.name}</CardTitle>
                    <Badge variant={
                      template.difficulty === 'beginner' ? 'secondary' :
                      template.difficulty === 'intermediate' ? 'default' :
                      template.difficulty === 'advanced' ? 'destructive' : 'outline'
                    }>
                      {template.difficulty}
                    </Badge>
                  </div>
                  <CardDescription>{template.description}</CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="space-y-3">
                    <div>
                      <p className="text-xs font-medium text-muted-foreground mb-1">Hypothesis</p>
                      <p className="text-sm line-clamp-2">{template.hypothesis}</p>
                    </div>
                    
                    <div>
                      <p className="text-xs font-medium text-muted-foreground mb-1">Included Queries ({template.queries.length})</p>
                      <div className="space-y-1">
                        {template.queries.slice(0, 2).map((q, idx) => (
                          <div key={idx} className="bg-slate-100 dark:bg-slate-900 rounded px-2 py-1">
                            <p className="text-xs font-medium">{q.name}</p>
                            <code className="text-xs text-muted-foreground line-clamp-1">{q.query}</code>
                          </div>
                        ))}
                        {template.queries.length > 2 && (
                          <p className="text-xs text-muted-foreground">+{template.queries.length - 2} more queries</p>
                        )}
                      </div>
                    </div>

                    <div className="flex items-center justify-between text-xs text-muted-foreground pt-2 border-t">
                      <div className="flex items-center gap-3">
                        <span className="flex items-center gap-1"><Clock className="w-3 h-3" />{template.estimatedDuration}</span>
                        <span className="flex items-center gap-1"><Database className="w-3 h-3" />{template.dataSources.length} sources</span>
                      </div>
                    </div>

                    <div className="flex flex-wrap gap-1">
                      {template.tags.map(tag => (
                        <Badge key={tag} variant="outline" className="text-xs">{tag}</Badge>
                      ))}
                    </div>

                    <Button className="w-full bg-gradient-to-r from-red-600 to-orange-600">
                      <Play className="w-4 h-4 mr-2" />
                      Start This Hunt
                    </Button>
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>

        {/* ===== COLLABORATION SPACE ===== */}
        <TabsContent value="collaboration" className="space-y-4">
          <div className="grid lg:grid-cols-3 gap-6">
            <Card className="lg:col-span-2">
              <CardHeader className="pb-3">
                <CardTitle className="flex items-center gap-2">
                  <MessageSquare className="w-5 h-5 text-blue-500" />
                  Team Notes
                </CardTitle>
                <CardDescription>Collaborative notes and observations from hunting team</CardDescription>
              </CardHeader>
              <CardContent>
                <ScrollArea className="h-[450px] pr-4">
                  <div className="space-y-4">
                    {notes.map((note) => (
                      <Card key={note.id}>
                        <CardContent className="p-4">
                          <div className="flex items-start justify-between mb-2">
                            <div className="flex items-center gap-2">
                              <div className="w-8 h-8 rounded-full bg-gradient-to-br from-blue-500 to-purple-500 flex items-center justify-center text-white text-sm font-bold">
                                {note.author.charAt(0).toUpperCase()}
                              </div>
                              <div>
                                <p className="font-medium text-sm">{note.author}</p>
                                <p className="text-xs text-muted-foreground">{new Date(note.createdAt).toLocaleString()}</p>
                              </div>
                            </div>
                            {note.huntId && <Badge variant="outline" className="text-xs">{note.huntId}</Badge>}
                          </div>
                          <p className="text-sm mt-2 whitespace-pre-wrap">{note.content}</p>
                          {note.attachments.length > 0 && (
                            <div className="flex gap-2 mt-2">
                              {note.attachments.map(att => (
                                <Badge key={att} variant="secondary" className="text-xs">{att}</Badge>
                              ))}
                            </div>
                          )}
                        </CardContent>
                      </Card>
                    ))}
                  </div>
                </ScrollArea>
                
                <div className="mt-4 pt-4 border-t">
                  <div className="flex gap-2">
                    <Textarea placeholder="Add a note... Use @ to mention teammates" className="min-h-[80px]" />
                    <Button className="self-end bg-gradient-to-r from-blue-600 to-purple-600">
                      <Upload className="w-4 h-4" />
                    </Button>
                  </div>
                </div>
              </CardContent>
            </Card>

            <div className="space-y-4">
              <Card>
                <CardHeader className="pb-3">
                  <CardTitle className="text-lg">Team Members</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="space-y-3">
                    {['hunter-1', 'hunter-2', 'hunter-3'].map(member => (
                      <div key={member} className="flex items-center gap-3">
                        <div className="w-10 h-10 rounded-full bg-gradient-to-br from-green-500 to-teal-500 flex items-center justify-center text-white font-bold">
                          {member.split('-')[1].toUpperCase()}
                        </div>
                        <div className="flex-1">
                          <p className="font-medium text-sm">{member}</p>
                          <p className="text-xs text-muted-foreground">Active now</p>
                        </div>
                        <div className="w-2 h-2 rounded-full bg-green-500" />
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardHeader className="pb-3">
                  <CardTitle className="text-lg">Bookmarks</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="space-y-2">
                    {['Critical IOC - CS Team Server', 'WS-0142 Finding', 'LSASS Access Query'].map((bm, idx) => (
                      <div key={idx} className="flex items-center gap-2 p-2 rounded hover:bg-muted cursor-pointer">
                        <Bookmark className="w-4 h-4 text-yellow-500" />
                        <span className="text-sm flex-1 truncate">{bm}</span>
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>
            </div>
          </div>
        </TabsContent>

        {/* ===== ANALYTICS DASHBOARD ===== */}
        <TabsContent value="analytics" className="space-y-4">
          {analytics && (
            <>
              <div className="grid md:grid-cols-2 lg:grid-cols-4 gap-4">
                <Card>
                  <CardContent className="pt-6">
                    <div className="flex items-center justify-between">
                      <div>
                        <p className="text-sm text-muted-foreground">Validation Rate</p>
                        <p className="text-3xl font-bold text-green-600">{analytics.overview?.validationRate || 67}%</p>
                      </div>
                      <TrendingUp className="w-10 h-10 text-green-500 opacity-20" />
                    </div>
                  </CardContent>
                </Card>
                <Card>
                  <CardContent className="pt-6">
                    <div className="flex items-center justify-between">
                      <div>
                        <p className="text-sm text-muted-foreground">Avg Confidence</p>
                        <p className="text-3xl font-bold text-blue-600">{analytics.overview?.averageConfidence || 76}%</p>
                      </div>
                      <Target className="w-10 h-10 text-blue-500 opacity-20" />
                    </div>
                  </CardContent>
                </Card>
                <Card>
                  <CardContent className="pt-6">
                    <div className="flex items-center justify-between">
                      <div>
                        <p className="text-sm text-muted-foreground">Findings/Hunt</p>
                        <p className="text-3xl font-bold text-orange-600">{analytics.overview?.findingsPerHunt || 3.2}</p>
                      </div>
                      <Crosshair className="w-10 h-10 text-orange-500 opacity-20" />
                    </div>
                  </CardContent>
                </Card>
                <Card>
                  <CardContent className="pt-6">
                    <div className="flex items-center justify-between">
                      <div>
                        <p className="text-sm text-muted-foreground">Time to First Finding</p>
                        <p className="text-3xl font-bold text-purple-600">{analytics.overview?.timeToFirstFinding || '4.2h'}</p>
                      </div>
                      <Clock className="w-10 h-10 text-purple-500 opacity-20" />
                    </div>
                  </CardContent>
                </Card>
              </div>

              <div className="grid lg:grid-cols-2 gap-6">
                <Card>
                  <CardHeader className="pb-3">
                    <CardTitle className="text-lg">Top Tactics Investigated</CardTitle>
                  </CardHeader>
                  <CardContent>
                    <div className="space-y-3">
                      {[
                        { tactic: 'Execution', count: 28, pct: 35 },
                        { tactic: 'Credential Access', count: 18, pct: 22 },
                        { tactic: 'Lateral Movement', count: 15, pct: 19 },
                        { tactic: 'Persistence', count: 12, pct: 15 },
                        { tactic: 'Command & Control', count: 7, pct: 9 }
                      ].map(item => (
                        <div key={item.tactic} className="space-y-1">
                          <div className="flex items-center justify-between text-sm">
                            <span>{item.tactic}</span>
                            <span className="text-muted-foreground">{item.count} ({item.pct}%)</span>
                          </div>
                          <div className="w-full bg-gray-200 rounded-full h-2">
                            <div 
                              className="bg-gradient-to-r from-red-500 to-orange-500 h-2 rounded-full"
                              style={{ width: `${item.pct}%` }}
                            ></div>
                          </div>
                        </div>
                      ))}
                    </div>
                  </CardContent>
                </Card>

                <Card>
                  <CardHeader className="pb-3">
                    <CardTitle className="text-lg">Hunter Activity</CardTitle>
                  </CardHeader>
                  <CardContent>
                    <div className="space-y-4">
                      {[
                        { hunter: 'hunter-1', active: 2, findings: 8, queries: 45, last: '2 hours ago' },
                        { hunter: 'hunter-2', active: 2, findings: 5, queries: 38, last: '1 hour ago' },
                        { hunter: 'hunter-3', active: 0, findings: 3, queries: 22, last: '3 days ago' }
                      ].map(activity => (
                        <div key={activity.hunter} className="flex items-center gap-4 p-3 rounded-lg bg-muted/50">
                          <div className="w-10 h-10 rounded-full bg-gradient-to-br from-cyan-500 to-blue-500 flex items-center justify-center text-white font-bold">
                            {activity.hunter.split('-')[1].toUpperCase()}
                          </div>
                          <div className="flex-1">
                            <p className="font-medium">{activity.hunter}</p>
                            <div className="flex items-center gap-3 text-xs text-muted-foreground">
                              <span>{activity.active} active hunts</span>
                              <span>{activity.findings} findings</span>
                              <span>{activity.queries} queries</span>
                            </div>
                          </div>
                          <span className="text-xs text-muted-foreground">{activity.last}</span>
                        </div>
                      ))}
                    </div>
                  </CardContent>
                </Card>
              </div>

              <Card>
                <CardHeader className="pb-3">
                  <CardTitle className="text-lg">MITRE ATT&CK Technique Coverage</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="grid md:grid-cols-2 lg:grid-cols-4 gap-4">
                    {[
                      { tech: 'T1059.001 - PowerShell', covered: true, quality: 'high', queries: 5 },
                      { tech: 'T1003.001 - LSASS', covered: true, quality: 'high', queries: 4 },
                      { tech: 'T1021.002 - SMB', covered: true, quality: 'medium', queries: 3 },
                      { tech: 'T1071.001 - HTTP C2', covered: true, quality: 'medium', queries: 3 },
                      { tech: 'T1547.001 - Run Keys', covered: true, quality: 'high', queries: 4 },
                      { tech: 'T1048.003 - DNS Exfil', covered: false, quality: null, queries: 0 },
                      { tech: 'T1218.010 - Regsvr32', covered: true, quality: 'low', queries: 2 },
                      { tech: 'T1562.001 - Defenses', covered: true, quality: 'medium', queries: 3 }
                    ].map(item => (
                      <div key={item.tech} className={`p-3 rounded-lg border ${
                        item.covered ? 'border-green-200 bg-green-50 dark:bg-green-950/20' : 'border-red-200 bg-red-50 dark:bg-red-950/20'
                      }`}>
                        <div className="flex items-center justify-between mb-2">
                          <span className="text-xs font-mono">{item.tech.split(' ')[0]}</span>
                          {item.covered ? (
                            <CheckCircle className="w-4 h-4 text-green-500" />
                          ) : (
                            <X className="w-4 h-4 text-red-500" />
                          )}
                        </div>
                        <p className="text-sm font-medium">{item.tech.split(' - ')[1]}</p>
                        {item.quality && (
                          <div className="flex items-center gap-2 mt-1">
                            <Badge variant={
                              item.quality === 'high' ? 'default' :
                              item.quality === 'medium' ? 'secondary' : 'outline'
                            } className="text-xs">
                              {item.quality} coverage
                            </Badge>
                            <span className="text-xs text-muted-foreground">{item.queries} queries</span>
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>
            </>
          )}
        </TabsContent>
      </Tabs>
    </div>
  );
}

// Copy icon component
function Copy({ className }: { className?: string }) {
  return (
    <svg className={className} xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect>
      <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path>
    </svg>
  );
}
