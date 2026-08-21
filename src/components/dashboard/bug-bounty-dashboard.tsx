'use client';

import React, { useState, useEffect, useCallback } from 'react';
import {
  Bug,
  DollarSign,
  Trophy,
  Users,
  Target,
  CheckCircle,
  AlertTriangle,
  Clock,
  Star,
  MessageSquare,
  FileText,
  BarChart3,
  Filter,
  Search,
  Eye,
  Download,
  Settings,
  Award,
  Shield,
  Zap,
  TrendingUp,
  TrendingDown,
  ChevronDown,
  ChevronRight,
  X,
  ExternalLink,
  Copy,
  Send,
  MoreHorizontal,
  AlertCircle,
  Info,
  Lock,
  Unlock,
  Globe,
  Smartphone,
  Server,
  Database,
  Code,
  Key,
  FileJson,
  Radio,
  Cpu,
  Cloud,
  RefreshCw,
  Plus,
  ArrowUpRight,
  ArrowDownRight,
  Minus,
  Calendar,
  MapPin,
  Mail,
  Github,
  Twitter,
  Linkedin,
  Link as LinkIcon
} from 'lucide-react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from '@/components/ui/dialog';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Separator } from '@/components/ui/separator';
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar';
import { Progress } from '@/components/ui/progress';

// Types
interface Program {
  id: string;
  name: string;
  organization: string;
  status: string;
  visibility: string;
  budget: number;
  spent: number;
  researchersCount: number;
  submissionsCount: number;
}

interface Submission {
  id: string;
  programName: string;
  researcherName: string;
  researcherHandle: string;
  title: string;
  category: string;
  severity: string;
  cvssScore: number;
  status: string;
  priority: string;
  targetUrl: string;
  bountyAmount?: number;
  bountyStatus?: string;
  submittedAt: string;
  ttrHours: number;
  isDuplicate: boolean;
  tags: string[];
}

interface Researcher {
  id: string;
  name: string;
  handle: string;
  avatar?: string;
  location?: string;
  totalSubmissions: number;
  acceptedSubmissions: number;
  totalEarnings: number;
  rank: number;
  badges: string[];
  specializations: string[];
  validReportRate: number;
  topSeverity: string;
}

interface Notification {
  id: string;
  type: string;
  title: string;
  message: string;
  read: boolean;
  createdAt: string;
}

interface ActivityItem {
  id: string;
  type: string;
  description: string;
  actor: string;
  actorType: string;
  createdAt: string;
}

// API helper
const API_BASE = '/?XTransformPort=3194';

async function fetchAPI<T>(endpoint: string): Promise<T> {
  const res = await fetch(`${API_BASE}${endpoint}`);
  if (!res.ok) throw new Error(`API error: ${res.status}`);
  return res.json();
}

// Severity colors and icons
const severityConfig = {
  critical: { color: 'bg-red-500', textColor: 'text-red-500', bgLight: 'bg-red-50', border: 'border-red-200', icon: AlertCircle },
  high: { color: 'bg-orange-500', textColor: 'text-orange-500', bgLight: 'bg-orange-50', border: 'border-orange-200', icon: AlertTriangle },
  medium: { color: 'bg-yellow-500', textColor: 'text-yellow-500', bgLight: 'bg-yellow-50', border: 'border-yellow-200', icon: Clock },
  low: { color: 'bg-green-500', textColor: 'text-green-500', bgLight: 'bg-green-50', border: 'border-green-200', icon: CheckCircle },
  informational: { color: 'bg-gray-500', textColor: 'text-gray-500', bgLight: 'bg-gray-50', border: 'border-gray-200', icon: Info }
};

const statusConfig = {
  new: { label: 'New', color: 'bg-blue-100 text-blue-800' },
  triage: { label: 'Triage', color: 'bg-purple-100 text-purple-800' },
  'in-review': { label: 'In Review', color: 'bg-yellow-100 text-yellow-800' },
  confirmed: { label: 'Confirmed', color: 'bg-orange-100 text-orange-800' },
  resolved: { label: 'Resolved', color: 'bg-green-100 text-green-800' },
  duplicate: { label: 'Duplicate', color: 'bg-gray-100 text-gray-800' },
  'not-applicable': { label: 'N/A', color: 'bg-slate-100 text-slate-800' }
};

const priorityConfig = {
  p1: { label: 'P1 - Critical', color: 'bg-red-500 text-white' },
  p2: { label: 'P2 - High', color: 'bg-orange-500 text-white' },
  p3: { label: 'P3 - Medium', color: 'bg-yellow-500 text-white' },
  p4: { label: 'P4 - Low', color: 'bg-green-500 text-white' }
};

export default function BugBountyDashboard() {
  const [activeTab, setActiveTab] = useState('overview');
  const [programs, setPrograms] = useState<Program[]>([]);
  const [submissions, setSubmissions] = useState<Submission[]>([]);
  const [researchers, setResearchers] = useState<Researcher[]>([]);
  const [notifications, setNotifications] = useState<Notification[]>([]);
  const [activities, setActivities] = useState<ActivityItem[]>([]);
  const [dashboardStats, setDashboardStats] = useState<any>(null);
  const [selectedSubmission, setSelectedSubmission] = useState<Submission | null>(null);
  const [loading, setLoading] = useState(true);
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [severityFilter, setSeverityFilter] = useState<string>('all');

  // Fetch all data
  const fetchData = useCallback(async () => {
    try {
      setLoading(true);
      const [programsRes, submissionsRes, researchersRes, notificationsRes, activitiesRes, statsRes] = await Promise.all([
        fetchAPI<{ programs: Program[] }>('/api/programs'),
        fetchAPI<{ submissions: Submission[] }>('/api/submissions'),
        fetchAPI<{ researchers: Researcher[] }>('/api/researchers'),
        fetchAPI<{ notifications: Notification[] }>('/api/notifications'),
        fetchAPI<{ activities: ActivityItem[] }>('/api/activity/feed'),
        fetchAPI<any>('/api/stats/dashboard')
      ]);
      
      setPrograms(programsRes.programs || []);
      setSubmissions(submissionsRes.submissions || []);
      setResearchers(researchersRes.researchers || []);
      setNotifications(notificationsRes.notifications || []);
      setActivities(activitiesRes.activities || []);
      setDashboardStats(statsRes);
    } catch (error) {
      console.error('Failed to fetch data:', error);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchData();
  }, [fetchData]);

  // Filtered submissions
  const filteredSubmissions = submissions.filter(s => {
    const matchesSearch = searchQuery === '' || 
      s.title.toLowerCase().includes(searchQuery.toLowerCase()) ||
      s.researcherName.toLowerCase().includes(searchQuery.toLowerCase()) ||
      s.category.toLowerCase().includes(searchQuery.toLowerCase());
    
    const matchesStatus = statusFilter === 'all' || s.status === statusFilter;
    const matchesSeverity = severityFilter === 'all' || s.severity === severityFilter;
    
    return matchesSearch && matchesStatus && matchesSeverity;
  });

  // Format currency
  const formatCurrency = (amount: number) => 
    new Intl.NumberFormat('en-US', { style: 'currency', currency: 'USD' }).format(amount);

  // Format date
  const formatDate = (dateStr: string) => {
    const date = new Date(dateStr);
    return date.toLocaleDateString('en-US', { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
  };

  // Get time ago
  const getTimeAgo = (dateStr: string) => {
    const now = new Date();
    const date = new Date(dateStr);
    const diffMs = now.getTime() - date.getTime();
    const diffHours = Math.floor(diffMs / (1000 * 60 * 60));
    const diffDays = Math.floor(diffHours / 24);
    
    if (diffDays > 0) return `${diffDays}d ago`;
    if (diffHours > 0) return `${diffHours}h ago`;
    return 'Just now';
  };

  if (loading && programs.length === 0) {
    return (
      <div className="flex items-center justify-center min-h-[400px]">
        <div className="flex flex-col items-center gap-4">
          <RefreshCw className="h-8 w-8 animate-spin text-primary" />
          <p className="text-muted-foreground">Loading Bug Bounty Portal...</p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
        <div>
          <h1 className="text-3xl font-bold flex items-center gap-3">
            <Bug className="h-8 w-8 text-red-500" />
            Bug Bounty Portal
          </h1>
          <p className="text-muted-foreground mt-1">
            Vulnerability Disclosure & Bounty Management Platform
          </p>
        </div>
        <div className="flex items-center gap-3">
          <Button variant="outline" onClick={fetchData}>
            <RefreshCw className="h-4 w-4 mr-2" />
            Refresh
          </Button>
          <Dialog>
            <DialogTrigger asChild>
              <Button>
                <Plus className="h-4 w-4 mr-2" />
                New Submission
              </Button>
            </DialogTrigger>
            <DialogContent className="max-w-2xl max-h-[90vh] overflow-y-auto">
              <DialogHeader>
                <DialogTitle>Submit Vulnerability</DialogTitle>
                <DialogDescription>
                  Report a new security vulnerability to our bug bounty program
                </DialogDescription>
              </DialogHeader>
              <form className="space-y-4 pt-4">
                <div className="grid grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <label className="text-sm font-medium">Program</label>
                    <Select>
                      <SelectTrigger><SelectValue placeholder="Select program" /></SelectTrigger>
                      <SelectContent>
                        {programs.filter(p => p.status === 'active').map(p => (
                          <SelectItem key={p.id} value={p.id}>{p.name}</SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="space-y-2">
                    <label className="text-sm font-medium">Category</label>
                    <Select>
                      <SelectTrigger><SelectValue placeholder="Select category" /></SelectTrigger>
                      <SelectContent>
                        <SelectItem value="xss">Cross-Site Scripting (XSS)</SelectItem>
                        <SelectItem value="sqli">SQL Injection</SelectItem>
                        <SelectItem value="rce">Remote Code Execution</SelectItem>
                        <SelectItem value="idor">Insecure Direct Reference</SelectItem>
                        <SelectItem value="ssrf">Server-Side Request Forgery</SelectItem>
                        <SelectItem value="auth">Authentication Bypass</SelectItem>
                        <SelectItem value="other">Other</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>
                <div className="space-y-2">
                  <label className="text-sm font-medium">Title *</label>
                  <Input placeholder="Brief description of the vulnerability" />
                </div>
                <div className="space-y-2">
                  <label className="text-sm font-medium">Target URL *</label>
                  <Input placeholder="https://target.example.com/vulnerable-endpoint" />
                </div>
                <div className="space-y-2">
                  <label className="text-sm font-medium">Description *</label>
                  <Textarea placeholder="Detailed description of the vulnerability..." rows={4} />
                </div>
                <div className="space-y-2">
                  <label className="text-sm font-medium">Steps to Reproduce</label>
                  <Textarea placeholder="Step-by-step reproduction steps..." rows={3} />
                </div>
                <div className="space-y-2">
                  <label className="text-sm font-medium">Proof of Concept</label>
                  <Textarea placeholder="PoC code, screenshots, or video links..." rows={3} />
                </div>
                <div className="flex justify-end gap-3 pt-4">
                  <Button type="button" variant="outline">Save Draft</Button>
                  <Button type="submit">
                    <Send className="h-4 w-4 mr-2" />
                    Submit Report
                  </Button>
                </div>
              </form>
            </DialogContent>
          </Dialog>
          <Button variant="outline" size="icon">
            <Settings className="h-4 w-4" />
          </Button>
        </div>
      </div>

      {/* Stats Overview Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-sm font-medium text-muted-foreground">Active Programs</CardTitle>
            <Target className="h-4 w-4 text-blue-500" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{programs.filter(p => p.status === 'active').length}</div>
            <p className="text-xs text-muted-foreground mt-1">
              {programs.length} total programs
            </p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-sm font-medium text-muted-foreground">Open Submissions</CardTitle>
            <Bug className="h-4 w-4 text-orange-500" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{submissions.filter(s => !['resolved', 'duplicate'].includes(s.status)).length}</div>
            <p className="text-xs text-muted-foreground mt-1">
              {submissions.filter(s => s.status === 'new').length} need triage
            </p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-sm font-medium text-muted-foreground">Total Paid Out</CardTitle>
            <DollarSign className="h-4 w-4 text-green-500" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">
              {formatCurrency(dashboardStats?.overview?.totalBountiesPaid || 213900)}
            </div>
            <p className="text-xs text-muted-foreground mt-1">
              Across {researchers.length} researchers
            </p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-sm font-medium text-muted-foreground">Avg. Resolution Time</CardTitle>
            <Clock className="h-4 w-4 text-purple-500" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">
              {dashboardStats?.overview?.avgResolutionTime || '28.5'}h
            </div>
            <p className="text-xs text-green-600 mt-1 flex items-center">
              <TrendingDown className="h-3 w-3 mr-1" />12% improvement
            </p>
          </CardContent>
        </Card>
      </div>

      {/* Main Content Tabs */}
      <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-4">
        <TabsList className="grid grid-cols-6 lg:w-auto lg:flex">
          <TabsTrigger value="overview"><BarChart3 className="h-4 w-4 mr-2" />Overview</TabsTrigger>
          <TabsTrigger value="submissions"><Bug className="h-4 w-4 mr-2" />Inbox</TabsTrigger>
          <TabsTrigger value="triage"><Shield className="h-4 w-4 mr-2" />Triage</TabsTrigger>
          <TabsTrigger value="leaderboard"><Trophy className="h-4 w-4 mr-2" />Leaders</TabsTrigger>
          <TabsTrigger value="scope"><Target className="h-4 w-4 mr-2" />Scope</TabsTrigger>
          <TabsTrigger value="activity"><Clock className="h-4 w-4 mr-2" />Activity</TabsTrigger>
        </TabsList>

        {/* Overview Tab */}
        <TabsContent value="overview" className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {/* Programs Summary */}
            <Card className="lg:col-span-2">
              <CardHeader>
                <div className="flex items-center justify-between">
                  <CardTitle className="flex items-center gap-2">
                    <Target className="h-5 w-5" />
                    Active Programs
                  </CardTitle>
                  <Button variant="outline" size="sm">
                    View All <ChevronRight className="h-4 w-4 ml-1" />
                  </Button>
                </div>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  {programs.slice(0, 4).map(program => (
                    <div key={program.id} className="flex items-center justify-between p-4 rounded-lg border hover:bg-muted/50 transition-colors">
                      <div className="flex-1">
                        <div className="flex items-center gap-3 mb-2">
                          <h4 className="font-semibold">{program.name}</h4>
                          <Badge variant={program.status === 'active' ? 'default' : 'secondary'}>
                            {program.status}
                          </Badge>
                          <Badge variant="outline" className="capitalize">
                            {program.visibility}
                          </Badge>
                        </div>
                        <p className="text-sm text-muted-foreground">{program.organization}</p>
                      </div>
                      <div className="flex items-center gap-6 text-sm">
                        <div className="text-center">
                          <div className="font-semibold">{program.researchersCount}</div>
                          <div className="text-muted-foreground text-xs">Researchers</div>
                        </div>
                        <div className="text-center">
                          <div className="font-semibold">{program.submissionsCount}</div>
                          <div className="text-muted-foreground text-xs">Reports</div>
                        </div>
                        <div className="text-right">
                          <div className="font-semibold">{formatCurrency(program.spent)}</div>
                          <div className="text-muted-foreground text-xs">of {formatCurrency(program.budget)}</div>
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>

            {/* Quick Stats & Alerts */}
            <div className="space-y-6">
              {/* Critical Alerts */}
              <Card className="border-red-200 bg-red-50/50">
                <CardHeader className="pb-3">
                  <CardTitle className="text-base flex items-center gap-2 text-red-700">
                    <AlertCircle className="h-5 w-5" />
                    Critical Alerts
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="space-y-3">
                    {submissions
                      .filter(s => s.severity === 'critical' && !['resolved', 'duplicate'].includes(s.status))
                      .slice(0, 3)
                      .map(sub => (
                        <div key={sub.id} className="flex items-start gap-3 p-2 rounded bg-white/80">
                          <AlertCircle className="h-4 w-4 text-red-500 mt-0.5 shrink-0" />
                          <div className="flex-1 min-w-0">
                            <p className="text-sm font-medium truncate">{sub.title}</p>
                            <p className="text-xs text-muted-foreground">@{sub.researcherHandle} • {getTimeAgo(sub.submittedAt)}</p>
                          </div>
                        </div>
                      ))}
                    {submissions.filter(s => s.severity === 'critical' && !['resolved', 'duplicate'].includes(s.status)).length === 0 && (
                      <p className="text-sm text-muted-foreground text-center py-2">No critical alerts</p>
                    )}
                  </div>
                </CardContent>
              </Card>

              {/* Recent Notifications */}
              <Card>
                <CardHeader className="pb-3">
                  <CardTitle className="text-base flex items-center gap-2">
                    <BellIcon className="h-5 w-5" />
                    Notifications
                    {notifications.filter(n => !n.read).length > 0 && (
                      <Badge variant="destructive" className="ml-auto">
                        {notifications.filter(n => !n.read).length} new
                      </Badge>
                    )}
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <ScrollArea className="h-[280px]">
                    <div className="space-y-3">
                      {notifications.slice(0, 5).map(notification => (
                        <div key={notification.id} className={`p-3 rounded-lg ${!notification.read ? 'bg-primary/5 border-l-2 border-l-primary' : ''}`}>
                          <div className="flex items-start gap-3">
                            <div className={`w-2 h-2 rounded-full mt-2 shrink-0 ${!notification.read ? 'bg-primary' : 'bg-muted'}`} />
                            <div className="flex-1 min-w-0">
                              <p className="text-sm font-medium">{notification.title}</p>
                              <p className="text-xs text-muted-foreground mt-1 line-clamp-2">{notification.message}</p>
                              <p className="text-xs text-muted-foreground mt-2">{getTimeAgo(notification.createdAt)}</p>
                            </div>
                          </div>
                        </div>
                      ))}
                    </div>
                  </ScrollArea>
                </CardContent>
              </Card>
            </div>
          </div>

          {/* Vulnerability Distribution Chart Placeholder */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <Card>
              <CardHeader>
                <CardTitle className="text-base">Vulnerability Categories</CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-3">
                  {[
                    { name: 'Injection (SQLi/CMDi)', count: 245, percent: 22, color: 'bg-red-500' },
                    { name: 'Access Control (IDOR)', count: 178, percent: 16, color: 'bg-orange-500' },
                    { name: 'Cross-Site Scripting', count: 189, percent: 17, color: 'bg-yellow-500' },
                    { name: 'Information Disclosure', count: 156, percent: 14, color: 'bg-green-500' },
                    { name: 'Broken Authentication', count: 134, percent: 12, color: 'bg-blue-500' },
                    { name: 'Other', count: 204, percent: 19, color: 'bg-gray-400' }
                  ].map(cat => (
                    <div key={cat.name} className="flex items-center gap-3">
                      <span className="text-sm w-40 truncate">{cat.name}</span>
                      <div className="flex-1 h-2 bg-muted rounded-full overflow-hidden">
                        <div className={`h-full ${cat.color} rounded-full`} style={{ width: `${cat.percent}%` }} />
                      </div>
                      <span className="text-sm text-muted-foreground w-10 text-right">{cat.count}</span>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="text-base">Severity Distribution</CardTitle>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-2 gap-4">
                  {[
                    { level: 'Critical', count: submissions.filter(s => s.severity === 'critical').length, color: 'text-red-500', bg: 'bg-red-50', icon: AlertCircle },
                    { level: 'High', count: submissions.filter(s => s.severity === 'high').length, color: 'text-orange-500', bg: 'bg-orange-50', icon: AlertTriangle },
                    { level: 'Medium', count: submissions.filter(s => s.severity === 'medium').length, color: 'text-yellow-500', bg: 'bg-yellow-50', icon: Clock },
                    { level: 'Low', count: submissions.filter(s => s.severity === 'low').length, color: 'text-green-500', bg: 'bg-green-50', icon: CheckCircle },
                    { level: 'Info', count: submissions.filter(s => s.severity === 'informational').length, color: 'text-gray-500', bg: 'bg-gray-50', icon: Info }
                  ].map(sev => (
                    <div key={sev.level} className={`${sev.bg} rounded-lg p-4`}>
                      <div className="flex items-center gap-2 mb-2">
                        <sev.icon className={`h-4 w-4 ${sev.color}`} />
                        <span className={`font-medium ${sev.color}`}>{sev.level}</span>
                      </div>
                      <div className="text-2xl font-bold">{sev.count}</div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* Submissions Inbox Tab */}
        <TabsContent value="submissions" className="space-y-4">
          <Card>
            <CardHeader>
              <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
                <CardTitle className="flex items-center gap-2">
                  <InboxIcon className="h-5 w-5" />
                  Submission Inbox
                  <Badge variant="secondary">{filteredSubmissions.length}</Badge>
                </CardTitle>
                <div className="flex flex-wrap items-center gap-3">
                  <div className="relative">
                    <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                    <Input
                      placeholder="Search submissions..."
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                      className="pl-9 w-[250px]"
                    />
                  </div>
                  <Select value={statusFilter} onValueChange={setStatusFilter}>
                    <SelectTrigger className="w-[140px]">
                      <Filter className="h-4 w-4 mr-2" />
                      <SelectValue placeholder="Status" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All Status</SelectItem>
                      <SelectItem value="new">New</SelectItem>
                      <SelectItem value="triage">Triage</SelectItem>
                      <SelectItem value="in-review">In Review</SelectItem>
                      <SelectItem value="confirmed">Confirmed</SelectItem>
                      <SelectItem value="resolved">Resolved</SelectItem>
                      <SelectItem value="duplicate">Duplicate</SelectItem>
                    </SelectContent>
                  </Select>
                  <Select value={severityFilter} onValueChange={setSeverityFilter}>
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
                  <Button variant="outline" size="icon">
                    <Download className="h-4 w-4" />
                  </Button>
                </div>
              </div>
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="w-[300px]">Vulnerability</TableHead>
                    <TableHead>Researcher</TableHead>
                    <TableHead>Severity</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Bounty</TableHead>
                    <TableHead>Submitted</TableHead>
                    <TableHead className="w-[70px]"></TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filteredSubmissions.map(submission => {
                    const sevConfig = severityConfig[submission.severity as keyof typeof severityConfig];
                    const statConfig = statusConfig[submission.status as keyof typeof statusConfig];
                    const SevIcon = sevConfig?.icon || Bug;
                    
                    return (
                      <TableRow key={submission.id} className="cursor-pointer hover:bg-muted/50" onClick={() => setSelectedSubmission(submission)}>
                        <TableCell>
                          <div className="flex items-start gap-3">
                            <SevIcon className={`h-4 w-4 mt-0.5 shrink-0 ${sevConfig?.textColor}`} />
                            <div>
                              <p className="font-medium line-clamp-1">{submission.title}</p>
                              <p className="text-xs text-muted-foreground">{submission.category} • {submission.programName}</p>
                            </div>
                          </div>
                        </TableCell>
                        <TableCell>
                          <div className="flex items-center gap-2">
                            <Avatar className="h-7 w-7">
                              <AvatarFallback className="text-xs">{submission.researcherHandle.substring(1, 3).toUpperCase()}</AvatarFallback>
                            </Avatar>
                            <span className="text-sm">{submission.researcherHandle}</span>
                          </div>
                        </TableCell>
                        <TableCell>
                          <Badge variant="outline" className={`capitalize ${sevConfig?.bgLight} ${sevConfig?.border} ${sevConfig?.textColor}`}>
                            {submission.severity}
                          </Badge>
                        </TableCell>
                        <TableCell>
                          <Badge className={statConfig?.color}>{statConfig?.label}</Badge>
                        </TableCell>
                        <TableCell>
                          {submission.bountyAmount ? (
                            <span className="font-medium text-green-600">{formatCurrency(submission.bountyAmount)}</span>
                          ) : (
                            <span className="text-muted-foreground">—</span>
                          )}
                        </TableCell>
                        <TableCell className="text-sm text-muted-foreground">
                          {getTimeAgo(submission.submittedAt)}
                        </TableCell>
                        <TableCell>
                          <Button variant="ghost" size="icon" onClick={(e) => e.stopPropagation()}>
                            <Eye className="h-4 w-4" />
                          </Button>
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
              {filteredSubmissions.length === 0 && (
                <div className="text-center py-12 text-muted-foreground">
                  <Search className="h-12 w-12 mx-auto mb-4 opacity-20" />
                  <p>No submissions found matching your filters</p>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* Triage Workflow Tab */}
        <TabsContent value="triage" className="space-y-6">
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            {[
              { status: 'new', label: 'New', color: 'bg-blue-500', count: submissions.filter(s => s.status === 'new').length },
              { status: 'triage', label: 'Triage', color: 'bg-purple-500', count: submissions.filter(s => s.status === 'triage').length },
              { status: 'in-review', label: 'In Review', color: 'bg-yellow-500', count: submissions.filter(s => s.status === 'in-review').length },
              { status: 'confirmed', label: 'Confirmed', color: 'bg-orange-500', count: submissions.filter(s => s.status === 'confirmed').length }
            ].map(col => (
              <Card key={col.status} className={`${col.color}/10 border-${col.color.replace('bg-', '')}/20`}>
                <CardHeader className="pb-2">
                  <div className="flex items-center justify-between">
                    <CardTitle className="text-sm font-medium">{col.label}</CardTitle>
                    <Badge className={`${col.color} text-white`}>{col.count}</Badge>
                  </div>
                </CardHeader>
                <CardContent>
                  <div className="space-y-2">
                    {submissions
                      .filter(s => s.status === col.status)
                      .slice(0, 3)
                      .map(s => (
                        <div key={s.id} className="p-2 rounded bg-background text-sm cursor-pointer hover:bg-muted/50"
                             onClick={() => setSelectedSubmission(s)}>
                          <p className="truncate font-medium">{s.title}</p>
                          <p className="text-xs text-muted-foreground">@{s.researcherHandle}</p>
                        </div>
                      ))}
                    {submissions.filter(s => s.status === col.status).length === 0 && (
                      <p className="text-sm text-muted-foreground text-center py-4">No items</p>
                    )}
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>

          {/* Triage Actions Panel */}
          {selectedSubmission && (
            <Card className="border-2 border-primary/20">
              <CardHeader>
                <div className="flex items-start justify-between">
                  <div>
                    <CardTitle>Triage: {selectedSubmission.title}</CardTitle>
                    <CardDescription className="mt-1">
                      Submitted by @{selectedSubmission.researcherHandle} • {formatDate(selectedSubmission.submittedAt)}
                    </CardDescription>
                  </div>
                  <Button variant="ghost" size="icon" onClick={() => setSelectedSubmission(null)}>
                    <X className="h-4 w-4" />
                  </Button>
                </div>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                  <div className="space-y-4">
                    <div>
                      <h4 className="font-medium mb-2">Details</h4>
                      <div className="space-y-2 text-sm">
                        <div className="flex justify-between">
                          <span className="text-muted-foreground">Category:</span>
                          <span>{selectedSubmission.category}</span>
                        </div>
                        <div className="flex justify-between">
                          <span className="text-muted-foreground">CVSS Score:</span>
                          <Badge variant="outline">{selectedSubmission.cvssScore}</Badge>
                        </div>
                        <div className="flex justify-between">
                          <span className="text-muted-foreground">Target URL:</span>
                          <a href={selectedSubmission.targetUrl} target="_blank" rel="noopener" className="text-primary hover:underline flex items-center gap-1">
                            {selectedSubmission.targetUrl.length > 30 ? selectedSubmission.targetUrl.substring(0, 30) + '...' : selectedSubmission.targetUrl}
                            <ExternalLink className="h-3 w-3" />
                          </a>
                        </div>
                        <div className="flex justify-between">
                          <span className="text-muted-foreground">Priority:</span>
                          <Badge className={priorityConfig[selectedSubmission.priority as keyof typeof priorityConfig]?.color}>
                            {priorityConfig[selectedSubmission.priority as keyof typeof priorityConfig]?.label}
                          </Badge>
                        </div>
                      </div>
                    </div>
                    
                    <Separator />
                    
                    <div>
                      <h4 className="font-medium mb-2">Description</h4>
                      <p className="text-sm text-muted-foreground bg-muted/50 p-3 rounded-lg">
                        {selectedSubmission.description || 'No description provided'}
                      </p>
                    </div>
                  </div>
                  
                  <div className="space-y-4">
                    <div>
                      <h4 className="font-medium mb-3">Triage Actions</h4>
                      <div className="grid grid-cols-2 gap-2">
                        <Button variant="outline" className="justify-start">
                          <CheckCircle className="h-4 w-4 mr-2 text-green-500" />
                          Confirm Valid
                        </Button>
                        <Button variant="outline" className="justify-start">
                          <X className="h-4 w-4 mr-2 text-red-500" />
                          Mark Duplicate
                        </Button>
                        <Button variant="outline" className="justify-start">
                          <AlertTriangle className="h-4 w-4 mr-2 text-yellow-500" />
                          Needs More Info
                        </Button>
                        <Button variant="outline" className="justify-start">
                          <Info className="h-4 w-4 mr-2 text-gray-500" />
                          Informational Only
                        </Button>
                      </div>
                    </div>
                    
                    <Separator />
                    
                    <div>
                      <h4 className="font-medium mb-3">Assign & Update</h4>
                      <div className="space-y-3">
                        <Select>
                          <SelectTrigger>
                            <SelectValue placeholder="Assign to..." />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value="team-a">Security Team A</SelectItem>
                            <SelectItem value="team-b">Security Team B</SelectItem>
                            <SelectItem value="lead">Lead Analyst</SelectItem>
                          </SelectContent>
                        </Select>
                        
                        <div>
                          <label className="text-sm text-muted-foreground">Suggested Bounty Range</label>
                          <div className="flex items-center gap-2 mt-1">
                            <Input type="number" placeholder="Min" defaultValue="1000" className="w-28" />
                            <span>-</span>
                            <Input type="number" placeholder="Max" defaultValue="5000" className="w-28" />
                          </div>
                        </div>
                        
                        <Textarea placeholder="Internal notes..." rows={3} />
                        
                        <div className="flex gap-2">
                          <Button className="flex-1">
                            <CheckCircle className="h-4 w-4 mr-2" />
                            Complete Triage
                          </Button>
                          <Button variant="outline">Save Draft</Button>
                        </div>
                      </div>
                    </div>
                  </div>
                </div>
              </CardContent>
            </Card>
          )}
        </TabsContent>

        {/* Leaderboard Tab */}
        <TabsContent value="leaderboard" className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {/* Top Researchers */}
            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Trophy className="h-5 w-5 text-yellow-500" />
                  Top Researchers Leaderboard
                </CardTitle>
                <CardDescription>Ranked by total bounty earnings across all programs</CardDescription>
              </CardHeader>
              <CardContent>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="w-[60px]">Rank</TableHead>
                      <TableHead>Researcher</TableHead>
                      <TableHead>Specializations</TableHead>
                      <TableHead>Reports</TableHead>
                      <TableHead>Valid %</TableHead>
                      <TableHead className="text-right">Earnings</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {researchers.map((researcher, index) => (
                      <TableRow key={researcher.id}>
                        <TableCell>
                          <div className="flex items-center justify-center">
                            {index < 3 ? (
                              <div className={`w-8 h-8 rounded-full flex items-center justify-center font-bold ${
                                index === 0 ? 'bg-yellow-100 text-yellow-700' :
                                index === 1 ? 'bg-gray-100 text-gray-700' :
                                'bg-orange-100 text-orange-700'
                              }`}>
                                {index + 1}
                              </div>
                            ) : (
                              <span className="text-muted-foreground font-medium">{index + 1}</span>
                            )}
                          </div>
                        </TableCell>
                        <TableCell>
                          <div className="flex items-center gap-3">
                            <Avatar>
                              <AvatarFallback>{researcher.handle.substring(1, 3).toUpperCase()}</AvatarFallback>
                            </Avatar>
                            <div>
                              <p className="font-medium">{researcher.name}</p>
                              <p className="text-xs text-muted-foreground">{researcher.handle}</p>
                            </div>
                          </div>
                        </TableCell>
                        <TableCell>
                          <div className="flex flex-wrap gap-1">
                            {researcher.specializations.slice(0, 2).map(spec => (
                              <Badge key={spec} variant="secondary" className="text-xs">{spec}</Badge>
                            ))}
                          </div>
                        </TableCell>
                        <TableCell>{researcher.totalSubmissions}</TableCell>
                        <TableCell>
                          <span className={researcher.validReportRate >= 70 ? 'text-green-600' : 'text-yellow-600'}>
                            {researcher.validReportRate}%
                          </span>
                        </TableCell>
                        <TableCell className="text-right font-medium text-green-600">
                          {formatCurrency(researcher.totalEarnings)}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>

            {/* Researcher Spotlight */}
            <Card className="bg-gradient-to-br from-yellow-50 to-orange-50 border-yellow-200">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Star className="h-5 w-5 text-yellow-500" />
                  Researcher Spotlight
                </CardTitle>
              </CardHeader>
              <CardContent>
                {researchers[0] && (
                  <div className="text-center space-y-4">
                    <Avatar className="h-24 w-24 mx-auto ring-4 ring-yellow-200">
                      <AvatarFallback className="text-2xl">{researchers[0].handle.substring(1, 3).toUpperCase()}</AvatarFallback>
                    </Avatar>
                    <div>
                      <h3 className="text-xl font-bold">{researchers[0].name}</h3>
                      <p className="text-muted-foreground">{researchers[0].handle}</p>
                      {researchers[0].location && (
                        <p className="text-sm text-muted-foreground flex items-center justify-center gap-1 mt-1">
                          <MapPin className="h-3 w-3" />{researchers[0].location}
                        </p>
                      )}
                    </div>
                    <div className="flex justify-center gap-2 flex-wrap">
                      {researchers[0].badges.map(badge => (
                        <Badge key={badge} variant="secondary" className="capitalize">
                          {badge.replace(/-/g, ' ')}
                        </Badge>
                      ))}
                    </div>
                    <Separator />
                    <div className="grid grid-cols-2 gap-4 text-center">
                      <div>
                        <div className="text-2xl font-bold text-green-600">{formatCurrency(researchers[0].totalEarnings)}</div>
                        <div className="text-xs text-muted-foreground">Total Earnings</div>
                      </div>
                      <div>
                        <div className="text-2xl font-bold">{researchers[0].totalSubmissions}</div>
                        <div className="text-xs text-muted-foreground">Total Reports</div>
                      </div>
                    </div>
                    <div className="flex gap-2 justify-center">
                      <Button size="sm" variant="outline">
                        <MessageSquare className="h-4 w-4 mr-2" />
                        Message
                      </Button>
                      <Button size="sm">
                        <Eye className="h-4 w-4 mr-2" />
                        Profile
                      </Button>
                    </div>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* Scope Management Tab */}
        <TabsContent value="scope" className="space-y-6">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-lg font-semibold">Scope Management</h3>
              <p className="text-sm text-muted-foreground">Define in-scope targets and testing rules</p>
            </div>
            <Dialog>
              <DialogTrigger asChild>
                <Button>
                  <Plus className="h-4 w-4 mr-2" />
                  Add Target
                </Button>
              </DialogTrigger>
              <DialogContent>
                <DialogHeader>
                  <DialogTitle>Add New Target to Scope</DialogTitle>
                  <DialogDescription>Define a new target for researchers to test</DialogDescription>
                </DialogHeader>
                <form className="space-y-4 pt-4">
                  <div className="grid grid-cols-2 gap-4">
                    <div className="space-y-2">
                      <label className="text-sm font-medium">Target Type</label>
                      <Select>
                        <SelectTrigger><SelectValue placeholder="Select type" /></SelectTrigger>
                        <SelectContent>
                          <SelectItem value="web">Web Application</SelectItem>
                          <SelectItem value="api">API Endpoint</SelectItem>
                          <SelectItem value="mobile">Mobile App</SelectItem>
                          <SelectItem value="hardware">Hardware Device</SelectItem>
                          <SelectItem value="network">Network Infrastructure</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                    <div className="space-y-2">
                      <label className="text-sm font-medium">Program</label>
                      <Select>
                        <SelectTrigger><SelectValue placeholder="Select program" /></SelectTrigger>
                        <SelectContent>
                          {programs.map(p => (
                            <SelectItem key={p.id} value={p.id}>{p.name}</SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </div>
                  </div>
                  <div className="space-y-2">
                    <label className="text-sm font-medium">Target Name</label>
                    <Input placeholder="e.g., Main Web Application" />
                  </div>
                  <div className="space-y-2">
                    <label className="text-sm font-medium">URL / Identifier</label>
                    <Input placeholder="https://*.example.com/*" />
                  </div>
                  <div className="space-y-2">
                    <label className="text-sm font-medium">Description</label>
                    <Textarea placeholder="Describe what's in scope for this target..." rows={3} />
                  </div>
                  <div className="space-y-3">
                    <label className="text-sm font-medium">Attributes</label>
                    <div className="grid grid-cols-2 gap-2">
                      {[
                        { label: 'Auth Required', icon: Lock },
                        { label: 'Test Account', icon: Users },
                        { label: 'Rate Limited', icon: Clock },
                        { label: 'WAF Protected', icon: Shield }
                      ].map(attr => (
                        <label key={attr.label} className="flex items-center gap-2 p-2 border rounded cursor-pointer hover:bg-muted/50">
                          <input type="checkbox" className="rounded" />
                          <attr.icon className="h-4 w-4 text-muted-foreground" />
                          <span className="text-sm">{attr.label}</span>
                        </label>
                      ))}
                    </div>
                  </div>
                  <div className="flex justify-end gap-3 pt-4">
                    <Button type="button" variant="outline">Cancel</Button>
                    <Button type="submit">Add Target</Button>
                  </div>
                </form>
              </DialogContent>
            </Dialog>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {[
              { type: 'web', name: 'Main Dashboard', url: 'https://platform.securiti.com/*', inScope: true, findings: 145, icon: Globe },
              { type: 'api', name: 'REST API v1', url: 'https://api.securiti.com/v1/*', inScope: true, findings: 234, icon: Code },
              { type: 'web', name: 'Admin Panel', url: 'https://admin.securiti.com/*', inScope: true, findings: 23, icon: Shield },
              { type: 'api', name: 'Kubernetes API', url: 'https://k8s.cloud.securiti.internal/*', inScope: true, findings: 12, icon: Server },
              { type: 'mobile', name: 'iOS App', url: 'App Store: SECURITI v2.4.1', inScope: true, findings: 34, icon: Smartphone },
              { type: 'mobile', name: 'Android App', url: 'Play Store: SECURITI v2.4.1', inScope: true, findings: 41, icon: Smartphone },
              { type: 'web', name: 'OAuth Provider', url: 'https://auth.securiti.com/*', inScope: false, findings: 0, icon: Lock }
            ].map((target, idx) => (
              <Card key={idx} className={!target.inScope ? 'opacity-60' : ''}>
                <CardHeader className="pb-3">
                  <div className="flex items-start justify-between">
                    <div className="flex items-center gap-3">
                      <div className={`p-2 rounded-lg ${target.inScope ? 'bg-green-50' : 'bg-gray-50'}`}>
                        <target.icon className={`h-5 w-5 ${target.inScope ? 'text-green-600' : 'text-gray-400'}`} />
                      </div>
                      <div>
                        <CardTitle className="text-base">{target.name}</CardTitle>
                        <p className="text-xs text-muted-foreground capitalize">{target.type}</p>
                      </div>
                    </div>
                    <Badge variant={target.inScope ? 'default' : 'secondary'}>
                      {target.inScope ? 'In Scope' : 'Out of Scope'}
                    </Badge>
                  </div>
                </CardHeader>
                <CardContent>
                  <p className="text-xs text-muted-foreground mb-3 truncate">{target.url}</p>
                  <div className="flex items-center justify-between text-sm">
                    <span className="text-muted-foreground">Findings:</span>
                    <span className="font-medium">{target.findings}</span>
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>

        {/* Activity Feed Tab */}
        <TabsContent value="activity" className="space-y-6">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Clock className="h-5 w-5" />
                Recent Activity Feed
              </CardTitle>
              <CardDescription>Real-time updates from your bug bounty programs</CardDescription>
            </CardHeader>
            <CardContent>
              <ScrollArea className="h-[600px] pr-4">
                <div className="space-y-4">
                  {activities.map(activity => {
                    const activityIcons: Record<string, React.ReactNode> = {
                      submission: <Bug className="h-4 w-4 text-blue-500" />,
                      triage: <Shield className="h-4 w-4 text-purple-500" />,
                      resolution: <CheckCircle className="h-4 w-4 text-green-500" />,
                      payment: <DollarSign className="h-4 w-4 text-emerald-500" />,
                      comment: <MessageSquare className="h-4 w-4 text-orange-500" />,
                      'program-update': <Settings className="h-4 w-4 text-gray-500" />
                    };
                    
                    return (
                      <div key={activity.id} className="flex gap-4 p-4 rounded-lg hover:bg-muted/30 transition-colors">
                        <div className="mt-1">
                          {activityIcons[activity.type] || <Clock className="h-4 w-4" />}
                        </div>
                        <div className="flex-1 min-w-0">
                          <p className="text-sm">{activity.description}</p>
                          <div className="flex items-center gap-2 mt-2 text-xs text-muted-foreground">
                            <span className="font-medium">{activity.actor}</span>
                            <span>•</span>
                            <span>{getTimeAgo(activity.createdAt)}</span>
                            <Badge variant="outline" className="ml-2 capitalize text-xs">
                              {activity.actorType}
                            </Badge>
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </ScrollArea>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      {/* Submission Detail Modal */}
      <Dialog open={!!selectedSubmission} onOpenChange={() => setSelectedSubmission(null)}>
        <DialogContent className="max-w-4xl max-h-[90vh] overflow-y-auto">
          {selectedSubmission && (
            <>
              <DialogHeader>
                <div className="flex items-start justify-between">
                  <div>
                    <DialogTitle className="text-xl">{selectedSubmission.title}</DialogTitle>
                    <DialogDescription className="mt-2">
                      #{selectedSubmission.id.toUpperCase()} • Submitted by {selectedSubmission.researcherName} ({selectedSubmission.researcherHandle})
                    </DialogDescription>
                  </div>
                  <Badge className={`${severityConfig[selectedSubmission.severity as keyof typeof severityConfig]?.color} text-white`}>
                    {selectedSubmission.severity.toUpperCase()}
                  </Badge>
                </div>
              </DialogHeader>
              
              <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 pt-4">
                <div className="lg:col-span-2 space-y-6">
                  {/* Metadata Grid */}
                  <div className="grid grid-cols-2 gap-4">
                    <div className="p-3 bg-muted/50 rounded-lg">
                      <p className="text-xs text-muted-foreground">Category</p>
                      <p className="font-medium">{selectedSubmission.category}</p>
                    </div>
                    <div className="p-3 bg-muted/50 rounded-lg">
                      <p className="text-xs text-muted-foreground">CVSS Score</p>
                      <p className="font-medium">{selectedSubmission.cvssScore}</p>
                    </div>
                    <div className="p-3 bg-muted/50 rounded-lg">
                      <p className="text-xs text-muted-foreground">Status</p>
                      <Badge className={statusConfig[selectedSubmission.status as keyof typeof statusConfig]?.color}>
                        {statusConfig[selectedSubmission.status as keyof typeof statusConfig]?.label}
                      </Badge>
                    </div>
                    <div className="p-3 bg-muted/50 rounded-lg">
                      <p className="text-xs text-muted-foreground">Priority</p>
                      <Badge className={priorityConfig[selectedSubmission.priority as keyof typeof priorityConfig]?.color}>
                        {priorityConfig[selectedSubmission.priority as keyof typeof priorityConfig]?.label}
                      </Badge>
                    </div>
                  </div>
                  
                  {/* Description */}
                  <div>
                    <h4 className="font-medium mb-2">Description</h4>
                    <div className="p-4 bg-muted/30 rounded-lg text-sm whitespace-pre-wrap">
                      {selectedSubmission.description}
                    </div>
                  </div>
                  
                  {/* Impact */}
                  <div>
                    <h4 className="font-medium mb-2">Impact</h4>
                    <div className="p-4 bg-red-50 dark:bg-red-950/20 rounded-lg text-sm border border-red-200 dark:border-red-900">
                      {selectedSubmission.impact || 'Impact assessment pending'}
                    </div>
                  </div>
                  
                  {/* Tags */}
                  <div className="flex flex-wrap gap-2">
                    {selectedSubmission.tags.map(tag => (
                      <Badge key={tag} variant="secondary">{tag}</Badge>
                    ))}
                  </div>
                </div>
                
                <div className="space-y-6">
                  {/* Bounty Info */}
                  <Card>
                    <CardHeader className="pb-3">
                      <CardTitle className="text-base flex items-center gap-2">
                        <DollarSign className="h-4 w-4" />
                        Bounty Information
                      </CardTitle>
                    </CardHeader>
                    <CardContent className="space-y-3">
                      <div className="flex justify-between">
                        <span className="text-muted-foreground">Amount</span>
                        <span className="font-bold text-lg text-green-600">
                          {selectedSubmission.bountyAmount ? formatCurrency(selectedSubmission.bountyAmount) : 'Pending'}
                        </span>
                      </div>
                      <Separator />
                      <div className="flex justify-between">
                        <span className="text-muted-foreground">Payment Status</span>
                        <Badge variant="outline" className="capitalize">
                          {selectedSubmission.bountyStatus || 'Not Set'}
                        </Badge>
                      </div>
                      <Separator />
                      <div className="flex justify-between">
                        <span className="text-muted-foreground">Time to Resolve</span>
                        <span>{selectedSubmission.ttrHours} hours</span>
                      </div>
                    </CardContent>
                  </Card>
                  
                  {/* Target URL */}
                  <Card>
                    <CardHeader className="pb-3">
                      <CardTitle className="text-base flex items-center gap-2">
                        <Globe className="h-4 w-4" />
                        Target
                      </CardTitle>
                    </CardHeader>
                    <CardContent>
                      <a 
                        href={selectedSubmission.targetUrl} 
                        target="_blank" 
                        rel="noopener noreferrer"
                        className="text-sm text-primary hover:underline break-all flex items-center gap-1"
                      >
                        {selectedSubmission.targetUrl}
                        <ExternalLink className="h-3 w-3 shrink-0" />
                      </a>
                    </CardContent>
                  </Card>
                  
                  {/* Timeline */}
                  <Card>
                    <CardHeader className="pb-3">
                      <CardTitle className="text-base flex items-center gap-2">
                        <Clock className="h-4 w-4" />
                        Timeline
                      </CardTitle>
                    </CardHeader>
                    <CardContent>
                      <div className="space-y-3">
                        <div className="flex gap-3">
                          <div className="w-2 h-2 rounded-full bg-blue-500 mt-2" />
                          <div>
                            <p className="text-sm font-medium">Submitted</p>
                            <p className="text-xs text-muted-foreground">{formatDate(selectedSubmission.submittedAt)}</p>
                          </div>
                        </div>
                        {selectedSubmission.triageDate && (
                          <div className="flex gap-3">
                            <div className="w-2 h-2 rounded-full bg-purple-500 mt-2" />
                            <div>
                              <p className="text-sm font-medium">Triaged</p>
                              <p className="text-xs text-muted-foreground">{formatDate(selectedSubmission.triageDate)}</p>
                            </div>
                          </div>
                        )}
                      </div>
                    </CardContent>
                  </Card>
                  
                  {/* Actions */}
                  <div className="space-y-2">
                    <Button className="w-full" variant="default">
                      <MessageSquare className="h-4 w-4 mr-2" />
                      Add Comment
                    </Button>
                    <Button className="w-full" variant="outline">
                      <Eye className="h-4 w-4 mr-2" />
                      Update Status
                    </Button>
                    <Button className="w-full" variant="outline">
                      <Download className="h-4 w-4 mr-2" />
                      Export Report
                    </Button>
                  </div>
                </div>
              </div>
            </>
          )}
        </DialogContent>
      </Dialog>
    </div>
  );
}

// Custom Icons
function BellIcon({ className }: { className?: string }) {
  return (
    <svg className={className} xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/>
      <path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/>
    </svg>
  );
}

function InboxIcon({ className }: { className?: string }) {
  return (
    <svg className={className} xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <polyline points="22 12 16 12 14 15 10 15 8 12 2 12"/>
      <path d="M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/>
    </svg>
  );
}
