'use client';

import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Badge } from '@/components/ui/badge';
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Progress } from '@/components/ui/progress';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Separator } from '@/components/ui/separator';
import { Switch } from '@/components/ui/switch';
import {
  Mail,
  Users,
  BarChart3,
  Target,
  Play,
  Pause,
  FileText,
  Settings,
  Download,
  Eye,
  AlertTriangle,
  CheckCircle,
  Trophy,
  GraduationCap,
  Calendar,
  Send,
  RefreshCw,
  Plus,
  Trash2,
  Edit,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Clock,
  TrendingUp,
  TrendingDown,
  ExternalLink,
  Copy,
  Search,
  Filter
} from 'lucide-react';

// ============== Types ==============
interface Campaign {
  id: string;
  name: string;
  description: string;
  type: string;
  status: 'draft' | 'scheduled' | 'active' | 'paused' | 'completed' | 'cancelled';
  templateId: string;
  targetGroupIds: string[];
  scheduledStart?: string;
  scheduledEnd?: string;
  results: {
    totalSent: number;
    totalOpened: number;
    totalClicked: number;
    totalReported: number;
    totalDataSubmitted: number;
  };
  createdAt: string;
}

interface Template {
  id: string;
  name: string;
  category: string;
  difficulty: string;
  subject: string;
  senderName: string;
  senderEmail: string;
  tags: string[];
  usageCount: number;
  successRate: number;
}

interface TargetGroup {
  id: string;
  name: string;
  description: string;
  department?: string;
  memberCount: number;
}

interface LeaderboardEntry {
  rank: number;
  userName: string;
  department: string;
  score: number;
  level: string;
  simulationsPassed: number;
  simulationsFailed: number;
  phishingReports: number;
}

interface TrainingMaterial {
  id: string;
  title: string;
  description: string;
  type: string;
  duration: number;
  category: string;
  mandatory: boolean;
  assignedUsers: number;
  completedUsers: number;
}

// ============== Constants ==============
const PHISHING_PORT = 3184;

const statusColors: Record<string, string> = {
  draft: 'bg-gray-100 text-gray-700',
  scheduled: 'bg-blue-100 text-blue-700',
  active: 'bg-green-100 text-green-700',
  paused: 'bg-yellow-100 text-yellow-700',
  completed: 'bg-purple-100 text-purple-700',
  cancelled: 'bg-red-100 text-red-700'
};

const difficultyColors: Record<string, string> = {
  easy: 'bg-green-100 text-green-700',
  medium: 'bg-yellow-100 text-yellow-700',
  hard: 'bg-orange-100 text-orange-700',
  expert: 'bg-red-100 text-red-700'
};

const typeLabels: Record<string, string> = {
  'spear-phishing': 'Spear Phishing',
  whaling: 'Whaling (BEC)',
  smishing: 'Smishing',
  vishing: 'Vishing',
  'bulk-phishing': 'Bulk Phishing',
  'credential-harvesting': 'Credential Harvesting'
};

// ============== Component ==============
export default function PhishingSimulatorDashboard() {
  const [activeTab, setActiveTab] = useState('overview');
  const [campaigns, setCampaigns] = useState<Campaign[]>([]);
  const [templates, setTemplates] = useState<Template[]>([]);
  const [targetGroups, setTargetGroups] = useState<TargetGroup[]>([]);
  const [leaderboard, setLeaderboard] = useState<LeaderboardEntry[]>([]);
  const [trainingMaterials, setTrainingMaterials] = useState<TrainingMaterial[]>([]);
  const [stats, setStats] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  
  // Dialog states
  const [createCampaignOpen, setCreateCampaignOpen] = useState(false);
  const [previewOpen, setPreviewOpen] = useState(false);
  const [selectedTemplate, setSelectedTemplate] = useState<Template | null>(null);
  const [previewData, setPreviewData] = useState<any>(null);
  
  // Form states
  const [newCampaign, setNewCampaign] = useState({
    name: '',
    description: '',
    type: 'spear-phishing',
    templateId: '',
    targetGroups: [] as string[]
  });

  // Fetch helper
  const fetchApi = useCallback(async (endpoint: string) => {
    try {
      const res = await fetch(`${endpoint}?XTransformPort=${PHISHING_PORT}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return await res.json();
    } catch (error) {
      console.error(`Error fetching ${endpoint}:`, error);
      return null;
    }
  }, []);

  // Load all data
  const loadData = useCallback(async () => {
    setLoading(true);
    
    const [campaignsRes, templatesRes, targetsRes, leaderboardRes, trainingRes, statsRes] = await Promise.all([
      fetchApi('/api/campaigns'),
      fetchApi('/api/templates'),
      fetchApi('/api/targets'),
      fetchApi('/api/leaderboard?limit=10'),
      fetchApi('/api/training'),
      fetchApi('/api/results/stats')
    ]);
    
    if (campaignsRes?.campaigns) setCampaigns(campaignsRes.campaigns);
    if (templatesRes?.templates) setTemplates(templatesRes.templates);
    if (targetsRes?.groups) setTargetGroups(targetsRes.groups);
    if (leaderboardRes?.leaderboard) setLeaderboard(leaderboardRes.leaderboard);
    if (trainingRes?.materials) setTrainingMaterials(trainingRes.materials);
    if (statsRes) setStats(statsRes);
    
    setLoading(false);
  }, [fetchApi]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  // Handlers
  const handleLaunchCampaign = async (id: string) => {
    await fetch(`/api/campaigns/${id}/launch?XTransformPort=${PHISHING_PORT}`, { method: 'POST' });
    loadData();
  };

  const handlePauseCampaign = async (id: string) => {
    await fetch(`/api/campaigns/${id}/pause?XTransformPort=${PHISHING_PORT}`, { method: 'POST' });
    loadData();
  };

  const handleCreateCampaign = async () => {
    await fetch('/api/campaigns/create?XTransformPort=' + PHISHING_PORT, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(newCampaign)
    });
    setCreateCampaignOpen(false);
    setNewCampaign({ name: '', description: '', type: 'spear-phishing', templateId: '', targetGroups: [] });
    loadData();
  };

  const handlePreviewTemplate = async (template: Template) => {
    setSelectedTemplate(template);
    const data = await fetch('/api/preview?XTransformPort=' + PHISHING_PORT, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ templateId: template.id, recipientEmail: 'demo@company.com', customizeSender: true })
    }).then(r => r.json());
    setPreviewData(data);
    setPreviewOpen(true);
  };

  // Calculate overview metrics
  const activeCampaigns = campaigns.filter(c => c.status === 'active');
  const completedCampaigns = campaigns.filter(c => c.status === 'completed');
  const totalSent = campaigns.reduce((sum, c) => sum + c.results.totalSent, 0);
  const totalClicked = campaigns.reduce((sum, c) => sum + c.results.totalClicked, 0);
  const totalReported = campaigns.reduce((sum, c) => sum + c.results.totalReported, 0);

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-50 to-slate-100 p-4 md:p-6">
      {/* Header */}
      <div className="max-w-7xl mx-auto mb-6">
        <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
          <div>
            <h1 className="text-3xl font-bold text-slate-900 flex items-center gap-3">
              <Shield className="w-10 h-10 text-emerald-600" />
              Phishing Simulator
            </h1>
            <p className="text-slate-600 mt-1">Enterprise Security Awareness Training Platform</p>
          </div>
          <div className="flex gap-2">
            <Button variant="outline" onClick={loadData} disabled={loading}>
              <RefreshCw className={`w-4 h-4 mr-2 ${loading ? 'animate-spin' : ''}`} />
              Refresh
            </Button>
            <Dialog open={createCampaignOpen} onOpenChange={setCreateCampaignOpen}>
              <DialogTrigger asChild>
                <Button className="bg-emerald-600 hover:bg-emerald-700">
                  <Plus className="w-4 h-4 mr-2" />
                  New Campaign
                </Button>
              </DialogTrigger>
              <DialogContent className="max-w-lg max-h-[90vh] overflow-y-auto">
                <DialogHeader>
                  <DialogTitle>Create New Campaign</DialogTitle>
                  <DialogDescription>Set up a new phishing simulation campaign</DialogDescription>
                </DialogHeader>
                <div className="space-y-4 py-4">
                  <div>
                    <label className="text-sm font-medium">Campaign Name</label>
                    <Input 
                      placeholder="Q1 Security Awareness Test"
                      value={newCampaign.name}
                      onChange={e => setNewCampaign({...newCampaign, name: e.target.value})}
                      className="mt-1"
                    />
                  </div>
                  <div>
                    <label className="text-sm font-medium">Description</label>
                    <Textarea 
                      placeholder="Describe the purpose and scope of this campaign..."
                      value={newCampaign.description}
                      onChange={e => setNewCampaign({...newCampaign, description: e.target.value})}
                      className="mt-1"
                    />
                  </div>
                  <div>
                    <label className="text-sm font-medium">Campaign Type</label>
                    <Select value={newCampaign.type} onValueChange={(v) => setNewCampaign({...newCampaign, type: v})}>
                      <SelectTrigger className="mt-1"><SelectValue /></SelectTrigger>
                      <SelectContent>
                        {Object.entries(typeLabels).map(([k, label]) => (
                          <SelectItem key={k} value={k}>{label}</SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  <div>
                    <label className="text-sm font-medium">Email Template</label>
                    <Select value={newCampaign.templateId} onValueChange={(v) => setNewCampaign({...newCampaign, templateId: v})}>
                      <SelectTrigger className="mt-1"><SelectValue placeholder="Select a template" /></SelectTrigger>
                      <SelectContent>
                        {templates.map(t => (
                          <SelectItem key={t.id} value={t.id}>{t.name}</SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  <Button onClick={handleCreateCampaign} className="w-full bg-emerald-600 hover:bg-emerald-700" disabled={!newCampaign.name || !newCampaign.templateId}>
                    <Send className="w-4 h-4 mr-2" />
                    Create Campaign
                  </Button>
                </div>
              </DialogContent>
            </Dialog>
          </div>
        </div>
      </div>

      {/* Main Content */}
      <div className="max-w-7xl mx-auto">
        <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-6">
          <TabsList className="grid grid-cols-5 lg:grid-cols-9 w-full lg:w-auto">
            <TabsTrigger value="overview"><BarChart3 className="w-4 h-4 mr-1" />Overview</TabsTrigger>
            <TabsTrigger value="campaigns"><Target className="w-4 h-4 mr-1" />Campaigns</TabsTrigger>
            <TabsTrigger value="templates"><Mail className="w-4 h-4 mr-1" />Templates</TabsTrigger>
            <TabsTrigger value="targets"><Users className="w-4 h-4 mr-1" />Targets</TabsTrigger>
            <TabsTrigger value="results"><TrendingUp className="w-4 h-4 mr-1" />Results</TabsTrigger>
            <TabsTrigger value="training"><GraduationCap className="w-4 h-4 mr-1" />Training</TabsTrigger>
            <TabsTrigger value="leaderboard"><Trophy className="w-4 h-4 mr-1" />Scores</TabsTrigger>
            <TabsTrigger value="reports"><FileText className="w-4 h-4 mr-1" />Reports</TabsTrigger>
            <TabsTrigger value="timeline"><Calendar className="w-4 h-4 mr-1" />Timeline</TabsTrigger>
          </TabsList>

          {/* Overview Tab */}
          <TabsContent value="overview" className="space-y-6">
            {/* KPI Cards */}
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
              <Card className="border-l-4 border-l-emerald-500">
                <CardContent className="pt-6">
                  <div className="flex items-center justify-between">
                    <div>
                      <p className="text-sm text-slate-600">Active Campaigns</p>
                      <p className="text-3xl font-bold text-slate-900">{activeCampaigns.length}</p>
                    </div>
                    <div className="p-3 bg-emerald-100 rounded-full">
                      <Play className="w-6 h-6 text-emerald-600" />
                    </div>
                  </div>
                  <p className="text-xs text-emerald-600 mt-2 flex items-center">
                    <TrendingUp className="w-3 h-3 mr-1" />+2 from last week
                  </p>
                </CardContent>
              </Card>

              <Card className="border-l-4 border-l-blue-500">
                <CardContent className="pt-6">
                  <div className="flex items-center justify-between">
                    <div>
                      <p className="text-sm text-slate-600">Total Simulations Sent</p>
                      <p className="text-3xl font-bold text-slate-900">{totalSent.toLocaleString()}</p>
                    </div>
                    <div className="p-3 bg-blue-100 rounded-full">
                      <Send className="w-6 h-6 text-blue-600" />
                    </div>
                  </div>
                  <p className="text-xs text-blue-600 mt-2">This quarter</p>
                </CardContent>
              </Card>

              <Card className="border-l-4 border-l-amber-500">
                <CardContent className="pt-6">
                  <div className="flex items-center justify-between">
                    <div>
                      <p className="text-sm text-slate-600">Click Rate</p>
                      <p className="text-3xl font-bold text-slate-900">
                        {totalSent > 0 ? ((totalClicked / totalSent) * 100).toFixed(1) : 0}%
                      </p>
                    </div>
                    <div className="p-3 bg-amber-100 rounded-full">
                      <AlertTriangle className="w-6 h-6 text-amber-600" />
                    </div>
                  </div>
                  <p className="text-xs text-amber-600 mt-2 flex items-center">
                    <TrendingDown className="w-3 h-3 mr-1" />-3.2% improvement
                  </p>
                </CardContent>
              </Card>

              <Card className="border-l-4 border-l-purple-500">
                <CardContent className="pt-6">
                  <div className="flex items-center justify-between">
                    <div>
                      <p className="text-sm text-slate-600">Report Rate</p>
                      <p className="text-3xl font-bold text-slate-900">
                        {totalSent > 0 ? ((totalReported / totalSent) * 100).toFixed(1) : 0}%
                      </p>
                    </div>
                    <div className="p-3 bg-purple-100 rounded-full">
                      <ShieldCheck className="w-6 h-6 text-purple-600" />
                    </div>
                  </div>
                  <p className="text-xs text-purple-600 mt-2 flex items-center">
                    <TrendingUp className="w-3 h-3 mr-1" />+4.8% improvement
                  </p>
                </CardContent>
              </Card>
            </div>

            {/* Charts Row */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <BarChart3 className="w-5 h-5 text-slate-600" />
                    Campaign Performance Summary
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="space-y-4">
                    {campaigns.slice(0, 5).map(campaign => {
                      const rate = campaign.results.totalSent ? 
                        (campaign.results.totalClicked / campaign.results.totalSent) * 100 : 0;
                      return (
                        <div key={campaign.id} className="flex items-center gap-4">
                          <div className="flex-1 min-w-0">
                            <div className="flex items-center justify-between mb-1">
                              <span className="text-sm font-medium truncate">{campaign.name}</span>
                              <span className="text-sm text-slate-600">{rate.toFixed(1)}%</span>
                            </div>
                            <Progress value={rate} className="h-2" />
                          </div>
                          <Badge className={statusColors[campaign.status]}>{campaign.status}</Badge>
                        </div>
                      );
                    })}
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Trophy className="w-5 h-5 text-amber-500" />
                    Top Performers - Security Champions
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="space-y-3">
                    {leaderboard.slice(0, 5).map((entry) => (
                      <div key={entry.rank} className="flex items-center gap-3 p-2 rounded-lg hover:bg-slate-50">
                        <div className={`w-8 h-8 rounded-full flex items-center justify-center font-bold text-white ${
                          entry.rank === 1 ? 'bg-yellow-500' : entry.rank === 2 ? 'bg-gray-400' : entry.rank === 3 ? 'bg-amber-600' : 'bg-slate-400'
                        }`}>
                          {entry.rank}
                        </div>
                        <div className="flex-1 min-w-0">
                          <p className="font-medium text-sm truncate">{entry.userName}</p>
                          <p className="text-xs text-slate-500">{entry.department}</p>
                        </div>
                        <div className="text-right">
                          <p className="font-bold text-emerald-600">{entry.score}</p>
                          <p className="text-xs text-slate-500">{entry.level}</p>
                        </div>
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>
            </div>

            {/* Recent Activity */}
            <Card>
              <CardHeader>
                <CardTitle>Recent Campaign Activity</CardTitle>
                <CardDescription>Latest phishing simulation activities</CardDescription>
              </CardHeader>
              <CardContent>
                <ScrollArea className="h-[300px]">
                  <div className="space-y-4">
                    {campaigns.slice(0, 6).map(campaign => (
                      <div key={campaign.id} className="flex items-start gap-4 p-3 border rounded-lg">
                        <div className={`p-2 rounded-full ${
                          campaign.status === 'active' ? 'bg-green-100' :
                          campaign.status === 'completed' ? 'bg-purple-100' : 'bg-slate-100'
                        }`}>
                          {campaign.status === 'active' ? <Play className="w-4 h-4 text-green-600" /> :
                           campaign.status === 'completed' ? <CheckCircle className="w-4 h-4 text-purple-600" /> :
                           <Clock className="w-4 h-4 text-slate-600" />}
                        </div>
                        <div className="flex-1 min-w-0">
                          <p className="font-medium">{campaign.name}</p>
                          <p className="text-sm text-slate-600">{typeLabels[campaign.type] || campaign.type}</p>
                          <div className="flex gap-4 mt-2 text-xs text-slate-500">
                            <span>Sent: {campaign.results.totalSent}</span>
                            <span>Opened: {campaign.results.totalOpened}</span>
                            <span>Clicked: {campaign.results.totalClicked}</span>
                            <span>Reported: {campaign.results.totalReported}</span>
                          </div>
                        </div>
                        <Badge className={statusColors[campaign.status]}>{campaign.status}</Badge>
                      </div>
                    ))}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>
          </TabsContent>

          {/* Campaigns Tab */}
          <TabsContent value="campaigns" className="space-y-6">
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
              {campaigns.map(campaign => {
                const clickRate = campaign.results.totalSent ?
                  (campaign.results.totalClicked / campaign.results.totalSent) * 100 : 0;
                const reportRate = campaign.results.totalSent ?
                  (campaign.results.totalReported / campaign.results.totalSent) * 100 : 0;

                return (
                  <Card key={campaign.id} className="hover:shadow-lg transition-shadow">
                    <CardHeader className="pb-3">
                      <div className="flex items-start justify-between">
                        <Badge className={statusColors[campaign.status]}>{campaign.status}</Badge>
                        <Badge variant="outline">{typeLabels[campaign.type]}</Badge>
                      </div>
                      <CardTitle className="text-lg mt-2 line-clamp-2">{campaign.name}</CardTitle>
                      <CardDescription className="line-clamp-2">{campaign.description}</CardDescription>
                    </CardHeader>
                    <CardContent>
                      <div className="space-y-3">
                        <div className="grid grid-cols-2 gap-2 text-sm">
                          <div className="bg-slate-50 p-2 rounded">
                            <p className="text-slate-600">Sent</p>
                            <p className="font-bold">{campaign.results.totalSent}</p>
                          </div>
                          <div className="bg-slate-50 p-2 rounded">
                            <p className="text-slate-600">Opened</p>
                            <p className="font-bold">{campaign.results.totalOpened}</p>
                          </div>
                          <div className="bg-amber-50 p-2 rounded">
                            <p className="text-amber-700">Clicked</p>
                            <p className="font-bold text-amber-700">{campaign.results.totalClicked}</p>
                          </div>
                          <div className="bg-emerald-50 p-2 rounded">
                            <p className="text-emerald-700">Reported</p>
                            <p className="font-bold text-emerald-700">{campaign.results.totalReported}</p>
                          </div>
                        </div>
                        
                        <div className="space-y-2">
                          <div className="flex justify-between text-xs">
                            <span>Click Rate</span>
                            <span className="text-amber-600 font-medium">{clickRate.toFixed(1)}%</span>
                          </div>
                          <Progress value={clickRate} className="h-1.5" />
                          
                          <div className="flex justify-between text-xs">
                            <span>Report Rate</span>
                            <span className="text-emerald-600 font-medium">{reportRate.toFixed(1)}%</span>
                          </div>
                          <Progress value={reportRate} className="h-1.5" />
                        </div>

                        <Separator />

                        <div className="flex gap-2">
                          {(campaign.status === 'draft' || campaign.status === 'scheduled') && (
                            <Button size="sm" className="flex-1 bg-emerald-600 hover:bg-emerald-700" onClick={() => handleLaunchCampaign(campaign.id)}>
                              <Play className="w-3 h-3 mr-1" /> Launch
                            </Button>
                          )}
                          {campaign.status === 'active' && (
                            <Button size="sm" variant="outline" className="flex-1" onClick={() => handlePauseCampaign(campaign.id)}>
                              <Pause className="w-3 h-3 mr-1" /> Pause
                            </Button>
                          )}
                          <Button size="sm" variant="outline">
                            <Eye className="w-3 h-3 mr-1" /> View
                          </Button>
                          <Button size="sm" variant="outline">
                            <Settings className="w-3 h-3" />
                          </Button>
                        </div>
                      </div>
                    </CardContent>
                  </Card>
                );
              })}

              {/* Add Campaign Card */}
              <Card className="border-dashed border-2 flex items-center justify-center min-h-[300px] cursor-pointer hover:border-emerald-500 transition-colors" onClick={() => setCreateCampaignOpen(true)}>
                <div className="text-center p-6">
                  <div className="w-16 h-16 bg-slate-100 rounded-full flex items-center justify-center mx-auto mb-4">
                    <Plus className="w-8 h-8 text-slate-400" />
                  </div>
                  <p className="font-medium text-slate-600">Create New Campaign</p>
                  <p className="text-sm text-slate-400 mt-1">Start a new simulation</p>
                </div>
              </Card>
            </div>
          </TabsContent>

          {/* Templates Tab */}
          <TabsContent value="templates" className="space-y-6">
            <div className="flex items-center gap-4 mb-4">
              <div className="relative flex-1 max-w-md">
                <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 w-4 h-4 text-slate-400" />
                <Input placeholder="Search templates..." className="pl-10" />
              </div>
              <Select defaultValue="all">
                <SelectTrigger className="w-[150px]">
                  <Filter className="w-4 h-4 mr-2" /><SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All Categories</SelectItem>
                  <SelectItem value="credential">Credential Harvesting</SelectItem>
                  <SelectItem value="malware">Malware Distribution</SelectItem>
                  <SelectItem value="bec">Business Email Compromise</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-4">
              {templates.map(template => (
                <Card key={template.id} className="hover:shadow-lg transition-all group">
                  <CardHeader className="pb-3">
                    <div className="flex items-start justify-between">
                      <Badge variant="outline" className="text-xs">{template.category}</Badge>
                      <Badge className={`${difficultyColors[template.difficulty]} text-xs`}>{template.difficulty}</Badge>
                    </div>
                    <CardTitle className="text-base mt-2 group-hover:text-emerald-600 transition-colors">
                      {template.name}
                    </CardTitle>
                  </CardHeader>
                  <CardContent>
                    <p className="text-sm text-slate-600 mb-3 line-clamp-2">{template.subject}</p>
                    
                    <div className="flex items-center gap-2 text-xs text-slate-500 mb-3">
                      <Mail className="w-3 h-3" />
                      <span className="truncate">{template.senderName} &lt;{template.senderEmail}&gt;</span>
                    </div>

                    <div className="flex flex-wrap gap-1 mb-4">
                      {template.tags.slice(0, 3).map(tag => (
                        <Badge key={tag} variant="secondary" className="text-xs">{tag}</Badge>
                      ))}
                    </div>

                    <div className="flex items-center justify-between text-xs text-slate-500 mb-4">
                      <span>{template.usageCount} uses</span>
                      <span>{template.successRate}% success rate</span>
                    </div>

                    <div className="flex gap-2">
                      <Button size="sm" variant="outline" className="flex-1" onClick={() => handlePreviewTemplate(template)}>
                        <Eye className="w-3 h-3 mr-1" /> Preview
                      </Button>
                      <Button size="sm" className="flex-1 bg-emerald-600 hover:bg-emerald-700">
                        <Send className="w-3 h-3 mr-1" /> Use
                      </Button>
                    </div>
                  </CardContent>
                </Card>
              ))}
            </div>
          </TabsContent>

          {/* Targets Tab */}
          <TabsContent value="targets" className="space-y-6">
            <div className="flex items-center justify-between">
              <div>
                <h3 className="text-lg font-semibold">Target Groups</h3>
                <p className="text-slate-600">Manage user groups for phishing simulations</p>
              </div>
              <Button className="bg-emerald-600 hover:bg-emerald-700">
                <Plus className="w-4 h-4 mr-2" /> Import Users
              </Button>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
              {targetGroups.map(group => (
                <Card key={group.id}>
                  <CardHeader className="pb-3">
                    <div className="flex items-start justify-between">
                      <CardTitle className="text-base">{group.name}</CardTitle>
                      {group.department && <Badge variant="outline">{group.department}</Badge>}
                    </div>
                    <CardDescription>{group.description}</CardDescription>
                  </CardHeader>
                  <CardContent>
                    <div className="flex items-center gap-4">
                      <div className="flex items-center gap-2 text-slate-600">
                        <Users className="w-5 h-5" />
                        <span className="text-2xl font-bold">{group.memberCount}</span>
                        <span className="text-sm">members</span>
                      </div>
                    </div>
                    
                    <div className="mt-4 pt-4 border-t flex gap-2">
                      <Button size="sm" variant="outline" className="flex-1">
                        <Eye className="w-3 h-3 mr-1" /> View
                      </Button>
                      <Button size="sm" variant="outline" className="flex-1">
                        <Edit className="w-3 h-3 mr-1" /> Edit
                      </Button>
                    </div>
                  </CardContent>
                </Card>
              ))}

              {/* Add Group Card */}
              <Card className="border-dashed border-2 flex items-center justify-center min-h-[180px] cursor-pointer hover:border-emerald-500 transition-colors">
                <div className="text-center">
                  <Users className="w-10 h-10 text-slate-300 mx-auto mb-2" />
                  <p className="font-medium text-slate-600">Import Target List</p>
                  <p className="text-xs text-slate-400">CSV or manual entry</p>
                </div>
              </Card>
            </div>
          </TabsContent>

          {/* Results Tab */}
          <TabsContent value="results" className="space-y-6">
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
              <Card>
                <CardContent className="pt-6 text-center">
                  <Send className="w-8 h-8 text-blue-500 mx-auto mb-2" />
                  <p className="text-3xl font-bold">{totalSent.toLocaleString()}</p>
                  <p className="text-sm text-slate-600">Total Emails Sent</p>
                </CardContent>
              </Card>
              <Card>
                <CardContent className="pt-6 text-center">
                  <Mail className="w-8 h-8 text-indigo-500 mx-auto mb-2" />
                  <p className="text-3xl font-bold">{campaigns.reduce((s, c) => s + c.results.totalOpened, 0)}</p>
                  <p className="text-sm text-slate-600">Total Opened</p>
                </CardContent>
              </Card>
              <Card>
                <CardContent className="pt-6 text-center">
                  <AlertTriangle className="w-8 h-8 text-amber-500 mx-auto mb-2" />
                  <p className="text-3xl font-bold">{totalClicked}</p>
                  <p className="text-sm text-slate-600">Total Clicked</p>
                </CardContent>
              </Card>
              <Card>
                <CardContent className="pt-6 text-center">
                  <ShieldCheck className="w-8 h-8 text-emerald-500 mx-auto mb-2" />
                  <p className="text-3xl font-bold">{totalReported}</p>
                  <p className="text-sm text-slate-600">Total Reported</p>
                </CardContent>
              </Card>
            </div>

            {/* Results by Campaign Table */}
            <Card>
              <CardHeader>
                <CardTitle>Campaign Results Breakdown</CardTitle>
                <CardDescription>Detailed metrics per campaign</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead>
                      <tr className="border-b">
                        <th className="text-left p-3 font-medium">Campaign</th>
                        <th className="text-center p-3 font-medium">Status</th>
                        <th className="text-center p-3 font-medium">Type</th>
                        <th className="text-center p-3 font-medium">Sent</th>
                        <th className="text-center p-3 font-medium">Opened</th>
                        <th className="text-center p-3 font-medium">Clicked</th>
                        <th className="text-center p-3 font-medium">Reported</th>
                        <th className="text-center p-3 font-medium">Click Rate</th>
                        <th className="text-center p-3 font-medium">Report Rate</th>
                      </tr>
                    </thead>
                    <tbody>
                      {campaigns.map(campaign => {
                        const openRate = campaign.results.totalSent ? (campaign.results.totalOpened / campaign.results.totalSent * 100).toFixed(1) : '0.0';
                        const clickRate = campaign.results.totalSent ? (campaign.results.totalClicked / campaign.results.totalSent * 100).toFixed(1) : '0.0';
                        const reportRate = campaign.results.totalSent ? (campaign.results.totalReported / campaign.results.totalSent * 100).toFixed(1) : '0.0';
                        
                        return (
                          <tr key={campaign.id} className="border-b hover:bg-slate-50">
                            <td className="p-3 font-medium max-w-[200px] truncate">{campaign.name}</td>
                            <td className="p-3 text-center"><Badge className={statusColors[campaign.status]}>{campaign.status}</Badge></td>
                            <td className="p-3 text-center text-xs">{typeLabels[campaign.type]?.split(' ')[0]}</td>
                            <td className="p-3 text-center">{campaign.results.totalSent}</td>
                            <td className="p-3 text-center">{campaign.results.totalOpened}</td>
                            <td className="p-3 text-center text-amber-600 font-medium">{campaign.results.totalClicked}</td>
                            <td className="p-3 text-center text-emerald-600 font-medium">{campaign.results.totalReported}</td>
                            <td className="p-3 text-center">
                              <span className={`px-2 py-1 rounded text-xs ${parseFloat(clickRate) > 20 ? 'bg-red-100 text-red-700' : 'bg-green-100 text-green-700'}`}>
                                {clickRate}%
                              </span>
                            </td>
                            <td className="p-3 text-center">
                              <span className={`px-2 py-1 rounded text-xs ${parseFloat(reportRate) > 15 ? 'bg-emerald-100 text-emerald-700' : 'bg-yellow-100 text-yellow-700'}`}>
                                {reportRate}%
                              </span>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </CardContent>
            </Card>

            {/* Risk Analysis */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <ShieldAlert className="w-5 h-5 text-red-500" />
                  High-Risk Users Requiring Attention
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                  {stats?.topRisks?.slice(0, 6).map((user: any, i: number) => (
                    <div key={i} className="flex items-center gap-3 p-3 bg-red-50 rounded-lg border border-red-100">
                      <div className="w-10 h-10 bg-red-200 rounded-full flex items-center justify-center font-bold text-red-700">
                        {user.email.charAt(0).toUpperCase()}
                      </div>
                      <div className="flex-1 min-w-0">
                        <p className="font-medium text-sm truncate">{user.email}</p>
                        <p className="text-xs text-slate-600">{user.department}</p>
                      </div>
                      <div className="text-right">
                        <p className="font-bold text-red-600">{user.score}</p>
                        <p className="text-xs text-slate-500">Score</p>
                      </div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          {/* Training Tab */}
          <TabsContent value="training" className="space-y-6">
            <div className="flex items-center justify-between">
              <div>
                <h3 className="text-lg font-semibold">Training Materials</h3>
                <p className="text-slate-600">Security awareness training content library</p>
              </div>
              <Button className="bg-emerald-600 hover:bg-emerald-700">
                <Plus className="w-4 h-4 mr-2" /> Add Material
              </Button>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
              {trainingMaterials.map(material => {
                const completionRate = material.assignedUsers ? 
                  (material.completedUsers / material.assignedUsers) * 100 : 0;
                
                return (
                  <Card key={material.id}>
                    <CardHeader className="pb-3">
                      <div className="flex items-start justify-between">
                        <Badge variant={material.mandatory ? 'default' : 'secondary'} className="text-xs">
                          {material.mandatory ? 'Required' : 'Optional'}
                        </Badge>
                        <Badge variant="outline" className="text-xs">{material.type}</Badge>
                      </div>
                      <CardTitle className="text-base mt-2">{material.title}</CardTitle>
                      <CardDescription className="line-clamp-2">{material.description}</CardDescription>
                    </CardHeader>
                    <CardContent>
                      <div className="flex items-center gap-4 text-sm text-slate-600 mb-3">
                        <span className="flex items-center gap-1">
                          <Clock className="w-4 h-4" /> {material.duration}m
                        </span>
                        <span className="flex items-center gap-1">
                          <GraduationCap className="w-4 h-4" /> {material.category}
                        </span>
                      </div>
                      
                      <div className="space-y-2">
                        <div className="flex justify-between text-xs">
                          <span>Completion: {material.completedUsers}/{material.assignedUsers}</span>
                          <span>{completionRate.toFixed(0)}%</span>
                        </div>
                        <Progress value={completionRate} className="h-2" />
                      </div>

                      <div className="mt-4 flex gap-2">
                        <Button size="sm" variant="outline" className="flex-1">
                          <ExternalLink className="w-3 h-3 mr-1" /> Preview
                        </Button>
                        <Button size="sm" className="flex-1 bg-emerald-600 hover:bg-emerald-700">
                          <Send className="w-3 h-3 mr-1" /> Assign
                        </Button>
                      </div>
                    </CardContent>
                  </Card>
                );
              })}
            </div>
          </TabsContent>

          {/* Leaderboard Tab */}
          <TabsContent value="leaderboard" className="space-y-6">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Trophy className="w-6 h-6 text-amber-500" />
                  Security Awareness Leaderboard
                </CardTitle>
                <CardDescription>Top performers in phishing awareness</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-3">
                  {leaderboard.map((entry) => (
                    <div key={entry.rank} className={`flex items-center gap-4 p-4 rounded-xl ${
                      entry.rank <= 3 ? 'bg-gradient-to-r from-amber-50 to-yellow-50 border border-amber-200' : 'bg-slate-50'
                    }`}>
                      <div className={`w-12 h-12 rounded-full flex items-center justify-center font-bold text-lg ${
                        entry.rank === 1 ? 'bg-gradient-to-br from-yellow-400 to-amber-500 text-white shadow-lg' :
                        entry.rank === 2 ? 'bg-gradient-to-br from-gray-300 to-gray-400 text-white shadow-lg' :
                        entry.rank === 3 ? 'bg-gradient-to-br from-amber-600 to-amber-700 text-white shadow-lg' :
                        'bg-slate-200 text-slate-600'
                      }`}>
                        {entry.rank <= 3 ? ['🥇', '🥈', '🥉'][entry.rank - 1] : entry.rank}
                      </div>
                      
                      <div className="flex-1 min-w-0">
                        <div className="flex items-center gap-2">
                          <p className="font-semibold text-lg">{entry.userName}</p>
                          <Badge variant="outline" className="text-xs">{entry.level}</Badge>
                        </div>
                        <p className="text-sm text-slate-600">{entry.department}</p>
                      </div>

                      <div className="text-right space-y-1">
                        <p className="text-2xl font-bold text-emerald-600">{entry.score}</p>
                        <p className="text-xs text-slate-500">Security Score</p>
                      </div>

                      <div className="hidden md:flex gap-6 text-center">
                        <div>
                          <p className="font-bold text-emerald-600">{entry.simulationsPassed}</p>
                          <p className="text-xs text-slate-500">Passed</p>
                        </div>
                        <div>
                          <p className="font-bold text-red-500">{entry.simulationsFailed}</p>
                          <p className="text-xs text-slate-500">Failed</p>
                        </div>
                        <div>
                          <p className="font-bold text-blue-500">{entry.phishingReports}</p>
                          <p className="text-xs text-slate-500">Reports</p>
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          {/* Reports Tab */}
          <TabsContent value="reports" className="space-y-6">
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
              <Card className="cursor-pointer hover:shadow-lg transition-shadow">
                <CardHeader>
                  <div className="w-12 h-12 bg-blue-100 rounded-lg flex items-center justify-center mb-3">
                    <FileText className="w-6 h-6 text-blue-600" />
                  </div>
                  <CardTitle>Executive Summary Report</CardTitle>
                  <CardDescription>High-level overview for management</CardDescription>
                </CardHeader>
                <CardContent>
                  <p className="text-sm text-slate-600 mb-4">Comprehensive summary of all phishing simulation activities with key metrics and recommendations.</p>
                  <Button className="w-full bg-blue-600 hover:bg-blue-700">
                    <Download className="w-4 h-4 mr-2" /> Generate PDF
                  </Button>
                </CardContent>
              </Card>

              <Card className="cursor-pointer hover:shadow-lg transition-shadow">
                <CardHeader>
                  <div className="w-12 h-12 bg-emerald-100 rounded-lg flex items-center justify-center mb-3">
                    <BarChart3 className="w-6 h-6 text-emerald-600" />
                  </div>
                  <CardTitle>Detailed Analytics Report</CardTitle>
                  <CardDescription>In-depth analysis by department</CardDescription>
                </CardHeader>
                <CardContent>
                  <p className="text-sm text-slate-600 mb-4">Per-department breakdown with individual user performance metrics and trends.</p>
                  <Button className="w-full bg-emerald-600 hover:bg-emerald-700">
                    <Download className="w-4 h-4 mr-2" /> Generate PDF
                  </Button>
                </CardContent>
              </Card>

              <Card className="cursor-pointer hover:shadow-lg transition-shadow">
                <CardHeader>
                  <div className="w-12 h-12 bg-purple-100 rounded-lg flex items-center justify-center mb-3">
                    <Shield className="w-6 h-6 text-purple-600" />
                  </div>
                  <CardTitle>Compliance Report</CardTitle>
                  <CardDescription>Audit-ready compliance documentation</CardDescription>
                </CardHeader>
                <CardContent>
                  <p className="text-sm text-slate-600 mb-4">NIST CSF, ISO 27001, SOC 2 compliance mapping with evidence.</p>
                  <Button className="w-full bg-purple-600 hover:bg-purple-700">
                    <Download className="w-4 h-4 mr-2" /> Generate PDF
                  </Button>
                </CardContent>
              </Card>
            </div>

            {/* Quick Stats for Reports */}
            <Card>
              <CardHeader>
                <CardTitle>Quick Statistics</CardTitle>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                  <div className="text-center p-4 bg-slate-50 rounded-lg">
                    <p className="text-3xl font-bold text-slate-900">{campaigns.length}</p>
                    <p className="text-sm text-slate-600">Total Campaigns</p>
                  </div>
                  <div className="text-center p-4 bg-slate-50 rounded-lg">
                    <p className="text-3xl font-bold text-slate-900">{targetGroups.reduce((s, g) => s + g.memberCount, 0)}</p>
                    <p className="text-sm text-slate-600">Users Tested</p>
                  </div>
                  <div className="text-center p-4 bg-slate-50 rounded-lg">
                    <p className="text-3xl font-bold text-emerald-600">
                      {stats?.performance?.overallResistanceScore || '68.5'}%
                    </p>
                    <p className="text-sm text-slate-600">Resistance Score</p>
                  </div>
                  <div className="text-center p-4 bg-slate-50 rounded-lg">
                    <p className="text-3xl font-bold text-amber-600">
                      {stats?.topRisks?.length || 47}
                    </p>
                    <p className="text-sm text-slate-600">At-Risk Users</p>
                  </div>
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          {/* Timeline Tab */}
          <TabsContent value="timeline" className="space-y-6">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Calendar className="w-5 h-5 text-slate-600" />
                  Campaign Timeline
                </CardTitle>
                <CardDescription>Visual timeline of all phishing simulation campaigns</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="relative">
                  {/* Timeline Line */}
                  <div className="absolute left-4 top-0 bottom-0 w-0.5 bg-slate-200"></div>
                  
                  <div className="space-y-6">
                    {campaigns.sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime()).map(campaign => (
                      <div key={campaign.id} className="relative pl-10">
                        {/* Timeline Dot */}
                        <div className={`absolute left-2 w-5 h-5 rounded-full border-4 ${
                          campaign.status === 'active' ? 'border-green-500 bg-white' :
                          campaign.status === 'completed' ? 'border-purple-500 bg-white' :
                          campaign.status === 'paused' ? 'border-yellow-500 bg-white' :
                          'border-slate-300 bg-white'
                        }`}></div>
                        
                        <Card className="ml-0">
                          <CardContent className="pt-4">
                            <div className="flex items-start justify-between mb-2">
                              <div>
                                <h4 className="font-semibold">{campaign.name}</h4>
                                <p className="text-sm text-slate-600">{new Date(campaign.createdAt).toLocaleDateString()}</p>
                              </div>
                              <Badge className={statusColors[campaign.status]}>{campaign.status}</Badge>
                            </div>
                            
                            <div className="flex flex-wrap gap-2 mt-3">
                              <span className="text-xs bg-slate-100 px-2 py-1 rounded">
                                Type: {typeLabels[campaign.type]}
                              </span>
                              <span className="text-xs bg-slate-100 px-2 py-1 rounded">
                                Sent: {campaign.results.totalSent}
                              </span>
                              <span className="text-xs bg-amber-100 text-amber-700 px-2 py-1 rounded">
                                Clicked: {campaign.results.totalClicked}
                              </span>
                              <span className="text-xs bg-emerald-100 text-emerald-700 px-2 py-1 rounded">
                                Reported: {campaign.results.totalReported}
                              </span>
                            </div>

                            {campaign.scheduledStart && campaign.scheduledEnd && (
                              <p className="text-xs text-slate-500 mt-2 flex items-center gap-1">
                                <Clock className="w-3 h-3" />
                                {new Date(campaign.scheduledStart).toLocaleDateString()} - {new Date(campaign.scheduledEnd).toLocaleDateString()}
                              </p>
                            )}
                          </CardContent>
                        </Card>
                      </div>
                    ))}
                  </div>
                </div>
              </CardContent>
            </Card>

            {/* Monthly Trends */}
            <Card>
              <CardHeader>
                <CardTitle>Monthly Performance Trends</CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  {stats?.trends?.monthly?.map((month: any, i: number) => (
                    <div key={i} className="flex items-center gap-4">
                      <span className="w-24 text-sm font-medium">{month.month}</span>
                      <div className="flex-1 flex gap-2">
                        <div className="flex-1 relative">
                          <div className="h-6 bg-slate-100 rounded overflow-hidden">
                            <div 
                              className="h-full bg-amber-500 rounded" 
                              style={{ width: `${month.clickRate * 3}%` }}
                            ></div>
                          </div>
                          <span className="absolute right-0 top-0 text-xs leading-6 pr-1 text-amber-700 font-medium">
                            {month.clickRate}%
                          </span>
                        </div>
                        <div className="flex-1 relative">
                          <div className="h-6 bg-slate-100 rounded overflow-hidden">
                            <div 
                              className="h-full bg-emerald-500 rounded" 
                              style={{ width: `${month.reportRate * 4}%` }}
                            ></div>
                          </div>
                          <span className="absolute right-0 top-0 text-xs leading-6 pr-1 text-emerald-700 font-medium">
                            {month.reportRate}%
                          </span>
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
                <div className="flex gap-6 mt-4 text-sm">
                  <span className="flex items-center gap-2">
                    <div className="w-3 h-3 bg-amber-500 rounded"></div> Click Rate
                  </span>
                  <span className="flex items-center gap-2">
                    <div className="w-3 h-3 bg-emerald-500 rounded"></div> Report Rate
                  </span>
                </div>
              </CardContent>
            </Card>
          </TabsContent>
        </Tabs>
      </div>

      {/* Email Preview Dialog */}
      <Dialog open={previewOpen} onOpenChange={setPreviewOpen}>
        <DialogContent className="max-w-4xl max-h-[90vh] overflow-hidden flex flex-col">
          <DialogHeader>
            <DialogTitle>Email Preview: {selectedTemplate?.name}</DialogTitle>
            <DialogDescription>Preview how this phishing email will appear to recipients</DialogDescription>
          </DialogHeader>
          
          {previewData && (
            <div className="flex-1 overflow-hidden flex flex-col md:flex-row gap-4">
              {/* Email Preview */}
              <div className="flex-1 overflow-auto border rounded-lg">
                <div className="bg-slate-100 p-3 border-b flex items-center gap-2">
                  <div className="w-3 h-3 rounded-full bg-red-500"></div>
                  <div className="w-3 h-3 rounded-full bg-yellow-500"></div>
                  <div className="w-3 h-3 rounded-full bg-green-500"></div>
                  <span className="text-sm text-slate-600 ml-2">Email Preview</span>
                </div>
                <div className="bg-white p-4">
                  <div className="mb-4 pb-4 border-b">
                    <p className="font-semibold text-lg">{previewData.preview?.subject}</p>
                    <div className="text-sm text-slate-600 mt-2">
                      <p><strong>From:</strong> {previewData.preview?.from?.name} &lt;{previewData.preview?.from?.email}&gt;</p>
                      <p><strong>To:</strong> {previewData.preview?.to}</p>
                      <p className="text-slate-400 italic">{previewData.preview?.previewText}</p>
                    </div>
                  </div>
                  <div 
                    className="prose prose-sm max-w-none"
                    dangerouslySetInnerHTML={{ __html: previewData.preview?.html }}
                  />
                </div>
              </div>

              {/* Analysis Panel */}
              <div className="w-full md:w-80 space-y-4">
                <Card>
                  <CardHeader className="pb-3">
                    <CardTitle className="text-base">Analysis</CardTitle>
                  </CardHeader>
                  <CardContent className="space-y-3">
                    <div className="flex justify-between items-center">
                      <span className="text-sm text-slate-600">Spam Score</span>
                      <Badge variant={previewData.analysis?.spamScore > 3 ? 'destructive' : 'secondary'}>
                        {previewData.analysis?.spamScore}/5
                      </Badge>
                    </div>
                    <div className="flex justify-between items-center">
                      <span className="text-sm text-slate-600">Risk Level</span>
                      <Badge className={difficultyColors[previewData.analysis?.riskLevel]}>
                        {previewData.analysis?.riskLevel}
                      </Badge>
                    </div>
                    <div className="flex justify-between items-center">
                      <span className="text-sm text-slate-600">Historical Success</span>
                      <span className="font-medium">{previewData.templateInfo?.historicalSuccessRate}%</span>
                    </div>
                  </CardContent>
                </Card>

                <Card>
                  <CardHeader className="pb-3">
                    <CardTitle className="text-base flex items-center gap-2">
                      <AlertTriangle className="w-4 h-4 text-amber-500" />
                      Indicators
                    </CardTitle>
                  </CardHeader>
                  <CardContent>
                    <ul className="space-y-2">
                      {previewData.analysis?.indicators?.map((indicator: string, i: number) => (
                        <li key={i} className="flex items-start gap-2 text-sm">
                          <ShieldAlert className="w-4 h-4 text-amber-500 mt-0.5 shrink-0" />
                          <span>{indicator}</span>
                        </li>
                      ))}
                    </ul>
                  </CardContent>
                </Card>

                <Card>
                  <CardHeader className="pb-3">
                    <CardTitle className="text-base flex items-center gap-2">
                      <GraduationCap className="w-4 h-4 text-blue-500" />
                      Tips
                    </CardTitle>
                  </CardHeader>
                  <CardContent>
                    <ul className="space-y-2">
                      {previewData.analysis?.tips?.map((tip: string, i: number) => (
                        <li key={i} className="flex items-start gap-2 text-sm text-slate-600">
                          <CheckCircle className="w-4 h-4 text-emerald-500 mt-0.5 shrink-0" />
                          <span>{tip}</span>
                        </li>
                      ))}
                    </ul>
                  </CardContent>
                </Card>
              </div>
            </div>
          )}
        </DialogContent>
      </Dialog>
    </div>
  );
}
