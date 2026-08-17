'use client';

import React, { useState, useEffect, useCallback } from 'react';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { Badge } from '@/components/ui/badge';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Progress } from '@/components/ui/progress';
import { Separator } from '@/components/ui/separator';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Radar,
  Search,
  ShieldAlert,
  Globe,
  Users,
  Bug,
  Lock,
  AlertTriangle,
  TrendingUp,
  FileText,
  Database,
  Activity,
  MapPin,
  Clock,
  Download,
  Filter,
  Zap,
  Target,
  Eye,
  XCircle,
  CheckCircle2,
  ArrowUpRight,
  ArrowDownRight,
  Minus,
  ExternalLink,
  RefreshCw,
  Server,
  Wifi,
  FileWarning,
  Key,
  Skull,
  Cpu,
  HardDrive,
  Network,
  Globe2,
  Shield,
  Sword,
  Crosshair,
  Radio,
  Fingerprint,
  Hash,
  Mail,
  Link2,
  Monitor,
  CloudDownload,
  BarChart3,
  PieChart,
  Calendar,
  Bell,
  Ban,
  CheckSquare,
  AlertOctagon,
  Info,
  ChevronRight,
  Star,
  Flame,
  EyeOff,
  UserCheck,
  Building2,
  Flag,
  Timer,
  Layers,
  PackageOpen,
  Terminal,
  Webhook
} from 'lucide-react';

// Types
interface IOC {
  id: string;
  type: string;
  value: string;
  threatLevel: string;
  confidence: number;
  source: string;
  description: string;
  firstSeen: string;
  lastSeen: string;
  tags: string[];
  threatScore?: number;
}

interface APTGroup {
  id: string;
  name: string;
  aliases: string[];
  country: string;
  motivation: string;
  sophistication: string;
  active: boolean;
  lastActivity: string;
  description: string;
  targets: string[];
  sectors: string[];
  attributionConfidence: number;
}

interface ThreatActor {
  id: string;
  name: string;
  aliases: string[];
  type: string;
  country: string;
  capabilities: string[];
  activeSince: string;
  profile: string;
}

interface Campaign {
  id: string;
  name: string;
  status: string;
  startDate: string;
  endDate?: string;
  threatActor: string;
  aptGroup?: string;
  targets: string[];
  vectors: string[];
  impact: string;
  description: string;
}

interface MalwareFamily {
  id: string;
  name: string;
  aliases: string[];
  type: string;
  status: string;
  description: string;
  authors: string[];
  ransomAmount?: string;
  encryptionAlgo?: string;
}

interface Vulnerability {
  cve: string;
  cvss: number;
  severity: string;
  product: string;
  vendor: string;
  description: string;
  exploitAvailable: boolean;
  activelyExploited: boolean;
  patchAvailable: boolean;
  threatActors: string[];
}

interface TTAMapping {
  tactic: string;
  techniques: TechniqueDetail[];
}

interface TechniqueDetail {
  id: string;
  name: string;
  description: string;
  coverage: number;
}

interface TrendingThreat {
  name: string;
  change: number;
  category: string;
  severity: string;
}

interface ReportData {
  title: string;
  date: string;
  summary: string;
  keyFindings: string[];
  trendingThreats: TrendingThreat[];
  recommendations: string[];
  statistics: Record<string, number>;
}

// API helper
const API_BASE = '/?XTransformPort=3187';

async function fetchAPI<T>(endpoint: string): Promise<T> {
  const res = await fetch(`${API_BASE}${endpoint}`);
  if (!res.ok) throw new Error(`API Error: ${res.status}`);
  return res.json();
}

// Utility functions
const getThreatColor = (level: string) => {
  switch (level) {
    case 'critical': return 'bg-red-500 text-white';
    case 'high': return 'bg-orange-500 text-white';
    case 'medium': return 'bg-yellow-500 text-black';
    case 'low': return 'bg-green-500 text-white';
    default: return 'bg-gray-500 text-white';
  }
};

const getStatusIcon = (status: string) => {
  switch (status) {
    case 'active': return <Activity className="h-4 w-4 text-green-500" />;
    case 'dormant': return <Clock className="h-4 w-4 text-yellow-500" />;
    case 'concluded': return <CheckCircle2 className="h-4 w-4 text-gray-500" />;
    case 'inactive': return <XCircle className="h-4 w-4 text-red-500" />;
    case 'evolved': return <RefreshCw className="h-4 w-4 text-blue-500" />;
    default: return <Info className="h-4 w-4 text-gray-500" />;
  }
};

const getIOCIcon = (type: string) => {
  switch (type) {
    case 'ip': return <Wifi className="h-4 w-4" />;
    case 'domain': return <Globe className="h-4 w-4" />;
    case 'url': return <Link2 className="h-4 w-4" />;
    case 'hash': return <Hash className="h-4 w-4" />;
    case 'email': return <Mail className="h-4 w-4" />;
    default: return <FileWarning className="h-4 w-4" />;
  }
};

const getMalwareTypeIcon = (type: string) => {
  switch (type) {
    case 'ransomware': return <Lock className="h-5 w-5 text-red-500" />;
    case 'trojan': return <Bug className="h-5 w-5 text-orange-500" />;
    case 'botnet': return <Network className="h-5 w-5 text-purple-500" />;
    case 'backdoor': return <Terminal className="h-5 w-5 text-blue-500" />;
    case 'worm': return <Radio className="h-5 w-5 text-green-500" />;
    case 'rootkit': return <EyeOff className="h-5 w-5 text-gray-700" />;
    default: return <FileWarning className="h-5 w-5" />;
  }
};

const getTrendIcon = (change: number) => {
  if (change > 0) return <ArrowUpRight className="h-4 w-4 text-red-500" />;
  if (change < 0) return <ArrowDownRight className="h-4 w-4 text-green-500" />;
  return <Minus className="h-4 w-4 text-gray-500" />;
};

// Main Component
export default function ThreatIntelDashboard() {
  const [activeTab, setActiveTab] = useState('overview');
  const [iocs, setIOCs] = useState<IOC[]>([]);
  const [aptGroups, setAptGroups] = useState<APTGroup[]>([]);
  const [threatActors, setThreatActors] = useState<ThreatActor[]>([]);
  const [campaigns, setCampaigns] = useState<Campaign[]>([]);
  const [malwareFamilies, setMalwareFamilies] = useState<MalwareFamily[]>([]);
  const [vulnerabilities, setVulnerabilities] = useState<Vulnerability[]>([]);
  const [ttaMappings, setTTAMappings] = useState<TTAMapping[]>([]);
  const [trendingThreats, setTrendingThreats] = useState<TrendingThreat[]>([]);
  const [dailyReport, setDailyReport] = useState<ReportData | null>(null);
  const [weeklyReport, setWeeklyReport] = useState<ReportData | null>(null);
  
  // Search states
  const [iocSearchQuery, setIocSearchQuery] = useState('');
  const [iocSearchResults, setIocSearchResults] = useState<IOC[]>([]);
  const [iocSearchType, setIocSearchType] = useState('all');
  const [threatScoreInput, setThreatScoreInput] = useState('');
  const [threatScoreResult, setThreatScoreResult] = useState<any>(null);
  
  // Loading states
  const [loading, setLoading] = useState(true);
  const [searching, setSearching] = useState(false);
  const [scoring, setScoring] = useState(false);
  
  // Selected item for detail view
  const [selectedAPT, setSelectedAPT] = useState<APTGroup | null>(null);
  const [selectedCampaign, setSelectedCampaign] = useState<Campaign | null>(null);

  // Fetch data on mount
  useEffect(() => {
    const fetchData = async () => {
      try {
        const [
          iocsRes,
          aptsRes,
          actorsRes,
          campaignsRes,
          malwareRes,
          vulnsRes,
          ttaRes,
          trendingRes,
          dailyRes,
          weeklyRes
        ] = await Promise.all([
          fetchAPI<{ iocs: IOC[] }>('/api/iocs'),
          fetchAPI<{ groups: APTGroup[] }>('/api/apts'),
          fetchAPI<{ actors: ThreatActor[] }>('/api/threat-actors'),
          fetchAPI<{ campaigns: Campaign[] }>('/api/campaigns'),
          fetchAPI<{ families: MalwareFamily[] }>('/api/malware-families'),
          fetchAPI<{ vulnerabilities: Vulnerability[] }>('/api/vulnerabilities/exploited'),
          fetchAPI<{ mappings: TTAMapping[] }>('/api/ttas'),
          fetchAPI<{ threats: TrendingThreat[] }>('/api/trending'),
          fetchAPI<ReportData>('/api/reports/daily'),
          fetchAPI<ReportData>('/api/reports/weekly')
        ]);
        
        setIOCs(iocsRes.iocs || []);
        setAptGroups(aptsRes.groups || []);
        setThreatActors(actorsRes.actors || []);
        setCampaigns(campaignsRes.campaigns || []);
        setMalwareFamilies(malwareRes.families || []);
        setVulnerabilities(vulnsRes.vulnerabilities || []);
        setTTAMappings(ttaRes.mappings || []);
        setTrendingThreats(trendingRes.threats || []);
        setDailyReport(dailyRes);
        setWeeklyReport(weeklyRes);
      } catch (error) {
        console.error('Failed to fetch data:', error);
      } finally {
        setLoading(false);
      }
    };
    
    fetchData();
  }, []);

  // Search IOCs
  const handleIOCSearch = useCallback(async () => {
    if (!iocSearchQuery.trim()) return;
    
    setSearching(true);
    try {
      const result = await fetchAPI<{
        results: IOC[];
      }>('/api/iocs/search', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          query: iocSearchQuery,
          type: iocSearchType === 'all' ? undefined : iocSearchType,
          limit: 50
        })
      });
      setIocSearchResults(result.results || []);
    } catch (error) {
      console.error('Search failed:', error);
    } finally {
      setSearching(false);
    }
  }, [iocSearchQuery, iocSearchType]);

  // Calculate threat score
  const handleCalculateScore = useCallback(async () => {
    if (!threatScoreInput.trim()) return;
    
    setScoring(true);
    try {
      const result = await fetchAPI<any>(
        `/api/score/calculate?indicator=${encodeURIComponent(threatScoreInput)}`
      );
      setThreatScoreResult(result);
    } catch (error) {
      console.error('Score calculation failed:', error);
    } finally {
      setScoring(false);
    }
  }, [threatScoreInput]);

  // Stats calculation
  const stats = {
    totalIOCs: iocs.length,
    criticalIOCs: iocs.filter(i => i.threatLevel === 'critical').length,
    activeAPTs: aptGroups.filter(a => a.active).length,
    activeCampaigns: campaigns.filter(c => c.status === 'active').length,
    criticalVulns: vulnerabilities.filter(v => v.severity === 'critical').length,
    exploitedVulns: vulnerabilities.filter(v => v.activelyExploited).length,
    activeMalware: malwareFamilies.filter(m => m.status === 'active').length
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center min-h-[400px]">
        <div className="text-center space-y-4">
          <Radar className="h-12 w-12 animate-pulse mx-auto text-primary" />
          <p className="text-lg font-medium">Loading Threat Intelligence...</p>
          <Progress value={66} className="w-64 mx-auto" />
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6 p-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold flex items-center gap-3">
            <Radar className="h-8 w-8 text-primary" />
            Threat Intelligence Platform
          </h1>
          <p className="text-muted-foreground mt-1">
            Comprehensive IOC feeds, APT tracking, and MITRE ATT&CK mapping
          </p>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" size="sm">
            <Download className="h-4 w-4 mr-2" />
            Export STIX
          </Button>
          <Button variant="outline" size="sm">
            <RefreshCw className="h-4 w-4 mr-2" />
            Refresh Feeds
          </Button>
        </div>
      </div>

      {/* Main Tabs */}
      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList className="grid grid-cols-6 lg:grid-cols-11 w-full h-auto flex-wrap">
          <TabsTrigger value="overview">Overview</TabsTrigger>
          <TabsTrigger value="iocs">IOC Search</TabsTrigger>
          <TabsTrigger value="apts">APT Groups</TabsTrigger>
          <TabsTrigger value="actors">Actors</TabsTrigger>
          <TabsTrigger value="campaigns">Campaigns</TabsTrigger>
          <TabsTrigger value="malware">Malware</TabsTrigger>
          <TabsTrigger value="vulns">Vulns</TabsTrigger>
          <TabsTrigger value="attack">ATT&CK</TabsTrigger>
          <TabsTrigger value="reports">Reports</TabsTrigger>
          <TabsTrigger value="scoring">Scoring</TabsTrigger>
          <TabsTrigger value="feeds">Feeds</TabsTrigger>
        </TabsList>

        {/* Overview Tab */}
        <TabsContent value="overview" className="space-y-6 mt-6">
          {/* Key Metrics */}
          <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-7 gap-4">
            <Card>
              <CardContent className="p-4">
                <div className="flex items-center justify-between">
                  <Database className="h-8 w-8 text-blue-500" />
                  <Badge variant="secondary">{stats.totalIOCs}</Badge>
                </div>
                <p className="text-2xl font-bold mt-2">{stats.totalIOCs}</p>
                <p className="text-xs text-muted-foreground">Total IOCs</p>
              </CardContent>
            </Card>
            
            <Card>
              <CardContent className="p-4">
                <div className="flex items-center justify-between">
                  <AlertTriangle className="h-8 w-8 text-red-500" />
                  <Badge className={getThreatColor('critical')}>{stats.criticalIOCs}</Badge>
                </div>
                <p className="text-2xl font-bold mt-2">{stats.criticalIOCs}</p>
                <p className="text-xs text-muted-foreground">Critical IOCs</p>
              </CardContent>
            </Card>

            <Card>
              <CardContent className="p-4">
                <div className="flex items-center justify-between">
                  <ShieldAlert className="h-8 w-8 text-purple-500" />
                  <Badge variant="outline">{stats.activeAPTs}</Badge>
                </div>
                <p className="text-2xl font-bold mt-2">{stats.activeAPTs}</p>
                <p className="text-xs text-muted-foreground">Active APTs</p>
              </CardContent>
            </Card>

            <Card>
              <CardContent className="p-4">
                <div className="flex items-center justify-between">
                  <Target className="h-8 w-8 text-orange-500" />
                  <Badge variant="secondary">{stats.activeCampaigns}</Badge>
                </div>
                <p className="text-2xl font-bold mt-2">{stats.activeCampaigns}</p>
                <p className="text-xs text-muted-foreground">Active Campaigns</p>
              </CardContent>
            </Card>

            <Card>
              <CardContent className="p-4">
                <div className="flex items-center justify-between">
                  <Bug className="h-8 w-8 text-green-600" />
                  <Badge variant="outline">{stats.activeMalware}</Badge>
                </div>
                <p className="text-2xl font-bold mt-2">{stats.activeMalware}</p>
                <p className="text-xs text-muted-foreground">Active Malware</p>
              </CardContent>
            </Card>

            <Card>
              <CardContent className="p-4">
                <div className="flex items-center justify-between">
                  <Lock className="h-8 w-8 text-red-600" />
                  <Badge className={getThreatColor('critical')}>{stats.criticalVulns}</Badge>
                </div>
                <p className="text-2xl font-bold mt-2">{stats.criticalVulns}</p>
                <p className="text-xs text-muted-foreground">Critical Vulns</p>
              </CardContent>
            </Card>

            <Card>
              <CardContent className="p-4">
                <div className="flex items-center justify-between">
                  <Crosshair className="h-8 w-8 text-orange-600" />
                  <Badge className="bg-red-600 text-white">{stats.exploitedVulns}</Badge>
                </div>
                <p className="text-2xl font-bold mt-2">{stats.exploitedVulns}</p>
                <p className="text-xs text-muted-foreground">Exploited Vulns</p>
              </CardContent>
            </Card>
          </div>

          {/* Trending & Recent Activity */}
          <div className="grid lg:grid-cols-2 gap-6">
            {/* Trending Threats */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Flame className="h-5 w-5 text-orange-500" />
                  Trending Now
                </CardTitle>
                <CardDescription>Top threats this week by activity change</CardDescription>
              </CardHeader>
              <CardContent>
                <ScrollArea className="max-h-[400px]">
                  <div className="space-y-3">
                    {trendingThreats.map((threat, idx) => (
                      <div key={idx} className="flex items-center justify-between p-3 rounded-lg bg-muted/50 hover:bg-muted transition-colors">
                        <div className="flex items-center gap-3">
                          <span className="text-lg font-bold text-muted-foreground w-6">#{idx + 1}</span>
                          <div>
                            <p className="font-medium">{threat.name}</p>
                            <p className="text-xs text-muted-foreground">{threat.category}</p>
                          </div>
                        </div>
                        <div className="flex items-center gap-2">
                          <Badge className={getThreatColor(threat.severity)}>{threat.severity}</Badge>
                          <div className="flex items-center gap-1">
                            {getTrendIcon(threat.change)}
                            <span className={`font-medium ${threat.change > 0 ? 'text-red-500' : threat.change < 0 ? 'text-green-500' : ''}`}>
                              {Math.abs(threat.change)}%
                            </span>
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>

            {/* Active Campaigns Summary */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Activity className="h-5 w-5 text-green-500" />
                  Active Campaigns
                </CardTitle>
                <CardDescription>Currently ongoing threat operations</CardDescription>
              </CardHeader>
              <CardContent>
                <ScrollArea className="max-h-[400px]">
                  <div className="space-y-3">
                    {campaigns.filter(c => c.status === 'active').slice(0, 6).map(campaign => (
                      <div key={campaign.id} className="p-3 rounded-lg border bg-card">
                        <div className="flex items-start justify-between">
                          <div className="flex-1">
                            <p className="font-medium">{campaign.name}</p>
                            <p className="text-sm text-muted-foreground line-clamp-1">{campaign.description}</p>
                            <div className="flex items-center gap-2 mt-2">
                              <Badge className={getThreatColor(campaign.impact)}>{campaign.impact}</Badge>
                              {campaign.aptGroup && (
                                <Badge variant="outline">{aptGroups.find(a => a.id === campaign.aptGroup)?.name || campaign.aptGroup}</Badge>
                              )}
                            </div>
                          </div>
                          <Button 
                            variant="ghost" 
                            size="sm"
                            onClick={() => { setSelectedCampaign(campaign); setActiveTab('campaigns'); }}
                          >
                            <ChevronRight className="h-4 w-4" />
                          </Button>
                        </div>
                      </div>
                    ))}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>
          </div>

          {/* Critical IOCs Quick View */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <ShieldAlert className="h-5 w-5 text-red-500" />
                Critical Indicators of Compromise
              </CardTitle>
              <CardDescription>Highest priority IOCs requiring immediate attention</CardDescription>
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Type</TableHead>
                    <TableHead>Value</TableHead>
                    <TableHead>Source</TableHead>
                    <TableHead>Confidence</TableHead>
                    <TableHead>Last Seen</TableHead>
                    <TableHead>Tags</TableHead>
                    <TableHead>Score</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {iocs.filter(i => i.threatLevel === 'critical').slice(0, 8).map(ioc => (
                    <TableRow key={ioc.id}>
                      <TableCell>
                        <div className="flex items-center gap-2">
                          {getIOCIcon(ioc.type)}
                          <span className="uppercase text-xs">{ioc.type}</span>
                        </div>
                      </TableCell>
                      <TableCell className="font-mono text-sm max-w-[200px] truncate">{ioc.value}</TableCell>
                      <TableCell>{ioc.source}</TableCell>
                      <TableCell>
                        <Progress value={ioc.confidence} className="w-16 h-2" />
                        <span className="text-xs ml-2">{ioc.confidence}%</span>
                      </TableCell>
                      <TableCell>{ioc.lastSeen}</TableCell>
                      <TableCell>
                        <div className="flex flex-wrap gap-1">
                          {ioc.tags.slice(0, 2).map(tag => (
                            <Badge key={tag} variant="secondary" className="text-xs">{tag}</Badge>
                          ))}
                          {ioc.tags.length > 2 && (
                            <Badge variant="secondary" className="text-xs">+{ioc.tags.length - 2}</Badge>
                          )}
                        </div>
                      </TableCell>
                      <TableCell>
                        <Badge className={ioc.threatScore && ioc.threatScore >= 85 ? 'bg-red-500 text-white' : 'bg-orange-500 text-white'}>
                          {ioc.threatScore || '-'}
                        </Badge>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>

        {/* IOC Search Tab */}
        <TabsContent value="iocs" className="space-y-6 mt-6">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Search className="h-5 w-5" />
                IOC Search Engine
              </CardTitle>
              <CardDescription>Search across all indicator types: IPs, domains, hashes, URLs, emails</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="flex flex-col md:flex-row gap-4">
                <div className="flex-1 relative">
                  <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                  <Input
                    placeholder="Enter indicator to search (IP, domain, hash, URL...)"
                    value={iocSearchQuery}
                    onChange={(e) => setIocSearchQuery(e.target.value)}
                    onKeyDown={(e) => e.key === 'Enter' && handleIOCSearch()}
                    className="pl-10"
                  />
                </div>
                <Select value={iocSearchType} onValueChange={setIocSearchType}>
                  <SelectTrigger className="w-[150px]">
                    <SelectValue placeholder="Type" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All Types</SelectItem>
                    <SelectItem value="ip">IP Address</SelectItem>
                    <SelectItem value="domain">Domain</SelectItem>
                    <SelectItem value="url">URL</SelectItem>
                    <SelectItem value="hash">Hash</SelectItem>
                    <SelectItem value="email">Email</SelectItem>
                  </SelectContent>
                </Select>
                <Button onClick={handleIOCSearch} disabled={searching}>
                  {searching ? <RefreshCw className="h-4 w-4 mr-2 animate-spin" /> : <Search className="h-4 w-4 mr-2" />}
                  Search
                </Button>
              </div>

              {/* Filter Chips */}
              <div className="flex flex-wrap gap-2">
                <Badge variant="outline" className="cursor-pointer hover:bg-primary hover:text-primary-foreground">
                  <Filter className="h-3 w-3 mr-1" /> All ({stats.totalIOCs})
                </Badge>
                <Badge variant="outline" className="cursor-pointer hover:bg-red-500 hover:text-white">
                  <AlertTriangle className="h-3 w-3 mr-1" /> Critical ({stats.criticalIOCs})
                </Badge>
                <Badge variant="outline" className="cursor-pointer hover:bg-orange-500 hover:text-white">
                  High ({iocs.filter(i => i.threatLevel === 'high').length})
                </Badge>
                <Badge variant="outline" className="cursor-pointer hover:bg-yellow-500 hover:text-black">
                  Medium ({iocs.filter(i => i.threatLevel === 'medium').length})
                </Badge>
                <Badge variant="outline" className="cursor-pointer hover:bg-green-500 hover:text-white">
                  Low ({iocs.filter(i => i.threatLevel === 'low').length})
                </Badge>
              </div>
            </CardContent>
          </Card>

          {/* Search Results or Full List */}
          <Card>
            <CardHeader>
              <CardTitle>
                {iocSearchResults.length > 0 ? `Search Results (${iocSearchResults.length})` : 'All Indicators'}
              </CardTitle>
            </CardHeader>
            <CardContent>
              <ScrollArea className="max-h-[500px]">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Type</TableHead>
                      <TableHead>Indicator Value</TableHead>
                      <TableHead>Threat Level</TableHead>
                      <TableHead>Confidence</TableHead>
                      <TableHead>Source</TableHead>
                      <TableHead>Description</TableHead>
                      <TableHead>Last Seen</TableHead>
                      <TableHead>Score</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {(iocSearchResults.length > 0 ? iocSearchResults : iocs).map(ioc => (
                      <TableRow key={ioc.id} className="hover:bg-muted/50 cursor-pointer">
                        <TableCell>
                          <div className="flex items-center gap-2">
                            {getIOCIcon(ioc.type)}
                            <span className="uppercase text-xs font-medium">{ioc.type}</span>
                          </div>
                        </TableCell>
                        <TableCell>
                          <code className="text-sm bg-muted px-2 py-1 rounded font-mono break-all">
                            {ioc.value}
                          </code>
                        </TableCell>
                        <TableCell>
                          <Badge className={getThreatColor(ioc.threatLevel)}>
                            {ioc.threatLevel.toUpperCase()}
                          </Badge>
                        </TableCell>
                        <TableCell>
                          <div className="flex items-center gap-2">
                            <Progress value={ioc.confidence} className="w-12 h-2" />
                            <span className="text-sm">{ioc.confidence}%</span>
                          </div>
                        </TableCell>
                        <TableCell>{ioc.source}</TableCell>
                        <TableCell className="max-w-[200px] truncate text-sm">{ioc.description}</TableCell>
                        <TableCell>{ioc.lastSeen}</TableCell>
                        <TableCell>
                          <Badge 
                            className={
                              (ioc.threatScore || 0) >= 85 ? 'bg-red-500 text-white' :
                              (ioc.threatScore || 0) >= 70 ? 'bg-orange-500 text-white' :
                              (ioc.threatScore || 0) >= 50 ? 'bg-yellow-500 text-black' :
                              'bg-green-500 text-white'
                            }
                          >
                            {ioc.threatScore || '-'}
                          </Badge>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </ScrollArea>
            </CardContent>
          </Card>
        </TabsContent>

        {/* APT Groups Tab */}
        <TabsContent value="apts" className="space-y-6 mt-6">
          <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-4">
            {aptGroups.map(apt => (
              <Card key={apt.id} className="hover:shadow-lg transition-shadow cursor-pointer" onClick={() => setSelectedAPT(apt)}>
                <CardHeader className="pb-3">
                  <div className="flex items-start justify-between">
                    <div className="flex items-center gap-2">
                      <ShieldAlert className="h-5 w-5 text-purple-500" />
                      <CardTitle className="text-lg">{apt.name}</CardTitle>
                    </div>
                    <div className="flex items-center gap-1">
                      {apt.active ? (
                        <Badge className="bg-green-500 text-white">ACTIVE</Badge>
                      ) : (
                        <Badge variant="secondary">INACTIVE</Badge>
                      )}
                    </div>
                  </div>
                  <CardDescription className="flex items-center gap-1">
                    <MapPin className="h-3 w-3" /> {apt.country}
                    <Separator orientation="vertical" className="mx-1 h-3" />
                    <Flag className="h-3 w-3" /> {apt.motivation}
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <p className="text-sm text-muted-foreground line-clamp-2 mb-3">{apt.description}</p>
                  
                  <div className="space-y-2">
                    <div className="flex items-center justify-between text-sm">
                      <span className="text-muted-foreground">Sophistication:</span>
                      <Badge variant="outline">{apt.sophistication}</Badge>
                    </div>
                    <div className="flex items-center justify-between text-sm">
                      <span className="text-muted-foreground">Attribution Confidence:</span>
                      <div className="flex items-center gap-2">
                        <Progress value={apt.attributionConfidence} className="w-16 h-2" />
                        <span>{apt.attributionConfidence}%</span>
                      </div>
                    </div>
                    <div className="flex items-center justify-between text-sm">
                      <span className="text-muted-foreground">Last Activity:</span>
                      <span>{apt.lastActivity}</span>
                    </div>
                  </div>

                  <Separator className="my-3" />

                  <div className="flex flex-wrap gap-1">
                    {apt.aliases.slice(0, 3).map(alias => (
                      <Badge key={alias} variant="secondary" className="text-xs">{alias}</Badge>
                    ))}
                    {apt.aliases.length > 3 && (
                      <Badge variant="secondary" className="text-xs">+{apt.aliases.length - 3}</Badge>
                    )}
                  </div>

                  <div className="mt-3 flex flex-wrap gap-1">
                    {apt.sectors.slice(0, 3).map(sector => (
                      <Badge key={sector} variant="outline" className="text-xs">{sector}</Badge>
                    ))}
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>

          {/* APT Detail Dialog */}
          <Dialog open={!!selectedAPT} onOpenChange={() => setSelectedAPT(null)}>
            <DialogContent className="max-w-4xl max-h-[80vh] overflow-y-auto">
              {selectedAPT && (
                <>
                  <DialogHeader>
                    <DialogTitle className="flex items-center gap-2">
                      <ShieldAlert className="h-6 w-6 text-purple-500" />
                      {selectedAPT.name}
                    </DialogTitle>
                    <DialogDescription>
                      {selectedAPT.country} | {selectedAPT.motivation} | Last seen: {selectedAPT.lastActivity}
                    </DialogDescription>
                  </DialogHeader>
                  
                  <div className="space-y-6">
                    <div>
                      <h4 className="font-semibold mb-2">Overview</h4>
                      <p className="text-sm text-muted-foreground">{selectedAPT.description}</p>
                    </div>

                    <div className="grid md:grid-cols-2 gap-4">
                      <div>
                        <h4 className="font-semibold mb-2 flex items-center gap-2"><Users className="h-4 w-4" /> Aliases</h4>
                        <div className="flex flex-wrap gap-1">
                          {selectedAPT.aliases.map(alias => (
                            <Badge key={alias} variant="secondary">{alias}</Badge>
                          ))}
                        </div>
                      </div>
                      <div>
                        <h4 className="font-semibold mb-2 flex items-center gap-2"><Target className="h-4 w-4" /> Target Sectors</h4>
                        <div className="flex flex-wrap gap-1">
                          {selectedAPT.sectors.map(sector => (
                            <Badge key={sector} variant="outline">{sector}</Badge>
                          ))}
                        </div>
                      </div>
                    </div>

                    <div>
                      <h4 className="font-semibold mb-2 flex items-center gap-2"><Crosshair className="h-4 w-4" /> Known Targets</h4>
                      <ul className="list-disc list-inside text-sm space-y-1">
                        {selectedAPT.targets.map((target, idx) => (
                          <li key={idx}>{target}</li>
                        ))}
                      </ul>
                    </div>

                    <div>
                      <h4 className="font-semibold mb-2 flex items-center gap-2"><Sword className="h-4 w-4" /> Tactics, Techniques & Procedures</h4>
                      <div className="grid gap-2">
                        {selectedAPT.ttps?.map(ttp => (
                          <div key={ttp.id} className="p-3 rounded-lg border bg-muted/30">
                            <div className="flex items-center justify-between">
                              <span className="font-medium">{ttp.technique}</span>
                              <Badge variant="outline" className="font-mono text-xs">{ttp.mitreId}</Badge>
                            </div>
                            <p className="text-sm text-muted-foreground mt-1">{ttp.description}</p>
                            <p className="text-xs text-blue-600 mt-1"><strong>Detection:</strong> {ttp.detection}</p>
                          </div>
                        ))}
                      </div>
                    </div>
                  </div>
                </>
              )}
            </DialogContent>
          </Dialog>
        </TabsContent>

        {/* Threat Actors Tab */}
        <TabsContent value="actors" className="space-y-6 mt-6">
          <div className="grid md:grid-cols-2 gap-6">
            {threatActors.map(actor => (
              <Card key={actor.id}>
                <CardHeader>
                  <div className="flex items-start justify-between">
                    <div>
                      <CardTitle className="flex items-center gap-2">
                        <Skull className="h-5 w-5 text-red-500" />
                        {actor.name}
                      </CardTitle>
                      <CardDescription className="mt-1 flex items-center gap-2">
                        <Globe2 className="h-3 w-3" /> {actor.country}
                        <Separator orientation="vertical" className="h-3" />
                        <Badge variant="outline">{actor.type.replace('-', ' ')}</Badge>
                      </CardDescription>
                    </div>
                    <Clock className="h-4 w-4 text-muted-foreground" title={`Since ${actor.activeSince}`} />
                  </div>
                </CardHeader>
                <CardContent>
                  <p className="text-sm text-muted-foreground mb-4">{actor.profile}</p>
                  
                  <div className="mb-4">
                    <h4 className="font-medium text-sm mb-2 flex items-center gap-1">
                      <Zap className="h-4 w-4" /> Capabilities
                    </h4>
                    <div className="flex flex-wrap gap-1">
                      {actor.capabilities.map(cap => (
                        <Badge key={cap} variant="secondary" className="text-xs">{cap}</Badge>
                      ))}
                    </div>
                  </div>

                  <div>
                    <h4 className="font-medium text-sm mb-2 flex items-center gap-1">
                      <PackageOpen className="h-4 w-4" /> Resources
                    </h4>
                    <div className="flex flex-wrap gap-1">
                      {actor.resources?.map(res => (
                        <Badge key={res} variant="outline" className="text-xs">{res}</Badge>
                      ))}
                    </div>
                  </div>

                  {actor.aliases.length > 0 && (
                    <div className="mt-4 pt-4 border-t">
                      <h4 className="font-medium text-sm mb-2">Also Known As</h4>
                      <div className="flex flex-wrap gap-1">
                        {actor.aliases.map(alias => (
                          <Badge key={alias} variant="secondary" className="text-xs">{alias}</Badge>
                        ))}
                      </div>
                    </div>
                  )}
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>

        {/* Campaigns Tab */}
        <TabsContent value="campaigns" className="space-y-6 mt-6">
          <div className="grid gap-4">
            {campaigns.map(campaign => (
              <Card key={campaign.id} className={campaign.status === 'active' ? 'border-red-200 dark:border-red-900' : ''}>
                <CardHeader>
                  <div className="flex items-start justify-between">
                    <div className="flex-1">
                      <div className="flex items-center gap-3">
                        {getStatusIcon(campaign.status)}
                        <CardTitle className="text-xl">{campaign.name}</CardTitle>
                        <Badge className={getThreatColor(campaign.impact)}>{campaign.impact.toUpperCase()}</Badge>
                        <Badge variant={campaign.status === 'active' ? 'default' : 'secondary'}>
                          {campaign.status.toUpperCase()}
                        </Badge>
                      </div>
                      <CardDescription className="mt-2">
                        Started: {campaign.startDate} {campaign.endDate && `| Ended: ${campaign.endDate}`}
                      </CardDescription>
                    </div>
                  </div>
                </CardHeader>
                <CardContent>
                  <p className="text-sm mb-4">{campaign.description}</p>
                  
                  <div className="grid md:grid-cols-2 lg:grid-cols-4 gap-4 mb-4">
                    <div>
                      <h5 className="text-xs font-medium text-muted-foreground uppercase mb-1">Threat Actor</h5>
                      <p className="text-sm font-medium">
                        {campaign.threatActor || threatActors.find(a => a.id === campaign.threatActor)?.name || 'Unknown'}
                      </p>
                    </div>
                    <div>
                      <h5 className="text-xs font-medium text-muted-foreground uppercase mb-1">APT Group</h5>
                      <p className="text-sm font-medium">
                        {campaign.aptGroup ? aptGroups.find(a => a.id === campaign.aptGroup)?.name || campaign.aptGroup : '-'}
                      </p>
                    </div>
                    <div>
                      <h5 className="text-xs font-medium text-muted-foreground uppercase mb-1">Attack Vectors</h5>
                      <div className="flex flex-wrap gap-1">
                        {campaign.vectors.slice(0, 2).map(v => (
                          <Badge key={v} variant="outline" className="text-xs">{v}</Badge>
                        ))}
                      </div>
                    </div>
                    <div>
                      <h5 className="text-xs font-medium text-muted-foreground uppercase mb-1">Targets</h5>
                      <p className="text-sm">{campaign.targets.length} target categories</p>
                    </div>
                  </div>

                  <details className="group">
                    <summary className="cursor-pointer text-sm font-medium text-primary hover:underline">
                      View Target Details & Timeline
                    </summary>
                    <div className="mt-3 pl-4 border-l-2 border-muted space-y-3">
                      <div>
                        <h5 className="text-xs font-medium text-muted-foreground uppercase mb-2">Primary Targets</h5>
                        <ul className="list-disc list-inside text-sm space-y-1">
                          {campaign.targets.map((target, idx) => (
                            <li key={idx}>{target}</li>
                          ))}
                        </ul>
                      </div>
                      
                      {'timeline' in campaign && Array.isArray((campaign as any).timeline) && (
                        <div>
                          <h5 className="text-xs font-medium text-muted-foreground uppercase mb-2">Timeline</h5>
                          <div className="space-y-2">
                            {(campaign as any).timeline.map((event: any, idx: number) => (
                              <div key={idx} className="flex items-start gap-3 text-sm">
                                <Calendar className="h-4 w-4 mt-0.5 text-muted-foreground shrink-0" />
                                <div>
                                  <span className="font-medium">{event.date}:</span> {event.event}
                                </div>
                                <Badge 
                                  variant="outline" 
                                  className={
                                    event.severity === 'danger' ? 'border-red-500 text-red-500' :
                                    event.severity === 'warning' ? 'border-yellow-500 text-yellow-500' :
                                    'border-gray-500'
                                  }
                                >
                                  {event.severity}
                                </Badge>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>
                  </details>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>

        {/* Malware Families Tab */}
        <TabsContent value="malware" className="space-y-6 mt-6">
          <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-4">
            {malwareFamilies.map(malware => (
              <Card key={malware.id}>
                <CardHeader className="pb-3">
                  <div className="flex items-start justify-between">
                    <div className="flex items-center gap-2">
                      {getMalwareTypeIcon(malware.type)}
                      <CardTitle className="text-lg">{malware.name}</CardTitle>
                    </div>
                    <Badge 
                      variant="outline"
                      className={
                        malware.status === 'active' ? 'border-green-500 text-green-500' :
                        malware.status === 'evolved' ? 'border-blue-500 text-blue-500' :
                        'border-gray-500'
                      }
                    >
                      {malware.status.toUpperCase()}
                    </Badge>
                  </div>
                  <CardDescription>
                    {malware.type.charAt(0).toUpperCase() + malware.type.slice(1)} | First seen: {malware.firstSeen.split('-')[0]}
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <p className="text-sm text-muted-foreground line-clamp-2 mb-3">{malware.description}</p>
                  
                  {malware.ransomAmount && (
                    <div className="flex items-center gap-2 mb-2 text-sm">
                      <DollarSign className="h-4 w-4 text-red-500" />
                      <span>Ransom: <strong>{malware.ransomAmount}</strong></span>
                    </div>
                  )}

                  {malware.encryptionAlgo && (
                    <div className="flex items-center gap-2 mb-3 text-sm">
                      <Key className="h-4 w-4 text-orange-500" />
                      <span><strong>{malware.encryptionAlgo}</strong></span>
                    </div>
                  )}

                  <div className="space-y-2">
                    <div>
                      <h5 className="text-xs font-medium text-muted-foreground mb-1">Authors / Operators</h5>
                      <div className="flex flex-wrap gap-1">
                        {malware.authors.map(author => (
                          <Badge key={author} variant="secondary" className="text-xs">{author}</Badge>
                        ))}
                      </div>
                    </div>

                    {malware.aliases.length > 0 && (
                      <div>
                        <h5 className="text-xs font-medium text-muted-foreground mb-1">Aliases</h5>
                        <div className="flex flex-wrap gap-1">
                          {malware.aliases.map(alias => (
                            <Badge key={alias} variant="outline" className="text-xs">{alias}</Badge>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>

        {/* Vulnerabilities Tab */}
        <TabsContent value="vulns" className="space-y-6 mt-6">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <AlertOctagon className="h-5 w-5 text-red-500" />
                Actively Exploited Vulnerabilities
              </CardTitle>
              <CardDescription>Vulnerabilities with confirmed in-the-wild exploitation</CardDescription>
            </CardHeader>
            <CardContent>
              <ScrollArea className="max-h-[600px]">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>CVE</TableHead>
                      <TableHead>Severity</TableHead>
                      <TableHead>CVSS</TableHead>
                      <TableHead>Product</TableHead>
                      <TableHead>Vendor</TableHead>
                      <TableHead>Exploit</TableHead>
                      <TableHead>Patch</TableHead>
                      <TableHead>Threat Actors</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {vulnerabilities.map(vuln => (
                      <TableRow key={vuln.cve} className={vuln.activelyExploited ? 'bg-red-50 dark:bg-red-950/20' : ''}>
                        <TableCell>
                          <code className="font-mono text-sm font-medium">{vuln.cve}</code>
                        </TableCell>
                        <TableCell>
                          <Badge className={getThreatColor(vuln.severity)}>
                            {vuln.severity.toUpperCase()}
                          </Badge>
                        </TableCell>
                        <TableCell>
                          <div className="flex items-center gap-2">
                            <Progress 
                              value={(vuln.cvss / 10) * 100} 
                              className={`w-16 h-2 ${
                                vuln.cvss >= 9 ? '[&>div]:bg-red-500' :
                                vuln.cvss >= 7 ? '[&>div]:bg-orange-500' :
                                vuln.cvss >= 4 ? '[&>div]:bg-yellow-500' :
                                '[&>div]:bg-green-500'
                              }`}
                            />
                            <span className="font-mono text-sm">{vuln.cvss}</span>
                          </div>
                        </TableCell>
                        <TableCell className="max-w-[180px] truncate">{vuln.product}</TableCell>
                        <TableCell>{vuln.vendor}</TableCell>
                        <TableCell>
                          {vuln.exploitAvailable ? (
                            <Badge className="bg-red-500 text-white">Yes</Badge>
                          ) : (
                            <Badge variant="secondary">No</Badge>
                          )}
                        </TableCell>
                        <TableCell>
                          {vuln.patchAvailable ? (
                            <CheckCircle2 className="h-5 w-5 text-green-500" />
                          ) : (
                            <XCircle className="h-5 w-5 text-red-500" />
                          )}
                        </TableCell>
                        <TableCell>
                          <div className="flex flex-wrap gap-1 max-w-[200px]">
                            {vuln.threatActors.slice(0, 2).map(actor => (
                              <Badge key={actor} variant="outline" className="text-xs">{actor}</Badge>
                            ))}
                            {vuln.threatActors.length > 2 && (
                              <Badge variant="outline" className="text-xs">+{vuln.threatActors.length - 2}</Badge>
                            )}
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

        {/* MITRE ATT&CK Navigator Tab */}
        <TabsContent value="attack" className="space-y-6 mt-6">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Crosshair className="h-5 w-5 text-purple-500" />
                MITRE ATT&CK TTA Mappings
              </CardTitle>
              <CardDescription>Tactics, Techniques, and Procedures with detection coverage analysis</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="space-y-6">
                {ttaMappings.map(mapping => (
                  <div key={mapping.tactic}>
                    <h3 className="text-lg font-semibold mb-3 flex items-center gap-2">
                      <Sword className="h-5 w-5 text-purple-500" />
                      {mapping.tactic}
                      <Badge variant="secondary">{mapping.techniques.length} techniques</Badge>
                    </h3>
                    <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-3">
                      {mapping.techniques.map(tech => (
                        <div key={tech.id} className="p-4 rounded-lg border bg-card hover:shadow-md transition-shadow">
                          <div className="flex items-start justify-between mb-2">
                            <div>
                              <p className="font-medium">{tech.name}</p>
                              <code className="text-xs text-muted-foreground">{tech.id}</code>
                            </div>
                          </div>
                          <p className="text-sm text-muted-foreground mb-3 line-clamp-2">{tech.description}</p>
                          
                          <div className="space-y-2">
                            <div className="flex items-center justify-between text-xs">
                              <span className="text-muted-foreground">Detection Coverage</span>
                              <span className="font-medium">{tech.coverage}%</span>
                            </div>
                            <Progress 
                              value={tech.coverage} 
                              className={`h-2 ${
                                tech.coverage >= 80 ? '[&>div]:bg-green-500' :
                                tech.coverage >= 60 ? '[&>div]:bg-yellow-500' :
                                tech.coverage >= 40 ? '[&>div]:bg-orange-500' :
                                '[&>div]:bg-red-500'
                              }`}
                            />
                          </div>
                        </div>
                      ))}
                    </div>
                    <Separator className="my-6" />
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Reports Tab */}
        <TabsContent value="reports" className="space-y-6 mt-6">
          <div className="grid lg:grid-cols-2 gap-6">
            {/* Daily Report */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <FileText className="h-5 w-5 text-blue-500" />
                  Daily Threat Briefing
                </CardTitle>
                <CardDescription>{dailyReport?.date}</CardDescription>
              </CardHeader>
              <CardContent>
                {dailyReport && (
                  <ScrollArea className="max-h-[500px]">
                    <div className="space-y-4">
                      <p className="text-sm">{dailyReport.summary}</p>
                      
                      <div>
                        <h4 className="font-semibold mb-2 flex items-center gap-1">
                          <Bell className="h-4 w-4" /> Key Findings
                        </h4>
                        <ul className="list-disc list-inside text-sm space-y-1">
                          {dailyReport.keyFindings.map((finding, idx) => (
                            <li key={idx}>{finding}</li>
                          ))}
                        </ul>
                      </div>

                      <div>
                        <h4 className="font-semibold mb-2 flex items-center gap-1">
                          <BarChart3 className="h-4 w-4" /> Statistics
                        </h4>
                        <div className="grid grid-cols-2 gap-2 text-sm">
                          <div className="flex justify-between p-2 bg-muted rounded">
                            <span>Total IOCs</span>
                            <span className="font-medium">{dailyReport.statistics.totalIOCs}</span>
                          </div>
                          <div className="flex justify-between p-2 bg-muted rounded">
                            <span>New IOCs</span>
                            <span className="font-medium text-green-600">+{dailyReport.statistics.newIOCs}</span>
                          </div>
                          <div className="flex justify-between p-2 bg-muted rounded">
                            <span>Active Campaigns</span>
                            <span className="font-medium">{dailyReport.statistics.activeCampaigns}</span>
                          </div>
                          <div className="flex justify-between p-2 bg-muted rounded">
                            <span>Critical Vulns</span>
                            <span className="font-medium text-red-600">{dailyReport.statistics.criticalVulns}</span>
                          </div>
                        </div>
                      </div>

                      <div>
                        <h4 className="font-semibold mb-2 flex items-center gap-1">
                          <CheckSquare className="h-4 w-4" /> Recommendations
                        </h4>
                        <ol className="list-decimal list-inside text-sm space-y-1">
                          {dailyReport.recommendations.map((rec, idx) => (
                            <li key={idx}>{rec}</li>
                          ))}
                        </ol>
                      </div>
                    </div>
                  </ScrollArea>
                )}
              </CardContent>
            </Card>

            {/* Weekly Report */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <PieChart className="h-5 w-5 text-purple-500" />
                  Weekly Intelligence Summary
                </CardTitle>
                <CardDescription>{weeklyReport?.date}</CardDescription>
              </CardHeader>
              <CardContent>
                {weeklyReport && (
                  <ScrollArea className="max-h-[500px]">
                    <div className="space-y-4">
                      <p className="text-sm">{weeklyReport.summary}</p>
                      
                      <div>
                        <h4 className="font-semibold mb-2 flex items-center gap-1">
                          <Star className="h-4 w-4" /> Key Findings
                        </h4>
                        <ul className="list-disc list-inside text-sm space-y-1">
                          {weeklyReport.keyFindings.map((finding, idx) => (
                            <li key={idx}>{finding}</li>
                          ))}
                        </ul>
                      </div>

                      <div>
                        <h4 className="font-semibold mb-2 flex items-center gap-1">
                          <TrendingUp className="h-4 w-4" /> Trending Threats
                        </h4>
                        <div className="space-y-2">
                          {weeklyReport.trendingThreats.map((threat, idx) => (
                            <div key={idx} className="flex items-center justify-between p-2 rounded bg-muted/50">
                              <div className="flex items-center gap-2">
                                <span className="text-sm font-medium">{threat.name}</span>
                                <Badge variant="outline" className="text-xs">{threat.category}</Badge>
                              </div>
                              <div className="flex items-center gap-1">
                                {getTrendIcon(threat.change)}
                                <span className={`text-sm font-medium ${threat.change > 0 ? 'text-red-500' : 'text-green-500'}`}>
                                  {threat.change > 0 ? '+' : ''}{threat.change}%
                                </span>
                              </div>
                            </div>
                          ))}
                        </div>
                      </div>

                      <div>
                        <h4 className="font-semibold mb-2 flex items-center gap-1">
                          <CheckSquare className="h-4 w-4" /> Strategic Recommendations
                        </h4>
                        <ol className="list-decimal list-inside text-sm space-y-1">
                          {weeklyReport.recommendations.map((rec, idx) => (
                            <li key={idx}>{rec}</li>
                          ))}
                        </ol>
                      </div>
                    </div>
                  </ScrollArea>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* Threat Scoring Tab */}
        <TabsContent value="scoring" className="space-y-6 mt-6">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <BarChart3 className="h-5 w-5" />
                Threat Score Calculator
              </CardTitle>
              <CardDescription>Calculate risk scores for indicators based on multiple factors</CardDescription>
            </CardHeader>
            <CardContent className="space-y-6">
              <div className="flex flex-col md:flex-row gap-4">
                <div className="flex-1">
                  <label className="text-sm font-medium mb-2 block">Enter Indicator</label>
                  <div className="relative">
                    <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                    <Input
                      placeholder="IP address, domain, hash, URL..."
                      value={threatScoreInput}
                      onChange={(e) => setThreatScoreInput(e.target.value)}
                      onKeyDown={(e) => e.key === 'Enter' && handleCalculateScore()}
                      className="pl-10"
                    />
                  </div>
                </div>
                <div>
                  <label className="text-sm font-medium mb-2 block">Indicator Type</label>
                  <Select defaultValue="auto">
                    <SelectTrigger className="w-[150px]">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="auto">Auto-detect</SelectItem>
                      <SelectItem value="ip">IP Address</SelectItem>
                      <SelectItem value="domain">Domain</SelectItem>
                      <SelectItem value="url">URL</SelectItem>
                      <SelectItem value="hash">Hash</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="flex items-end">
                  <Button onClick={handleCalculateScore} disabled={scoring || !threatScoreInput}>
                    {scoring ? <RefreshCw className="h-4 w-4 mr-2 animate-spin" /> : <Zap className="h-4 w-4 mr-2" />}
                    Calculate Score
                  </Button>
                </div>
              </div>

              {/* Score Result */}
              {threatScoreResult && (
                <Card className={`
                  ${threatScoreResult.threatScore >= 85 ? 'border-red-300 bg-red-50 dark:bg-red-950/20' : ''}
                  ${threatScoreResult.threatScore >= 70 && threatScoreResult.threatScore < 85 ? 'border-orange-300 bg-orange-50 dark:bg-orange-950/20' : ''}
                  ${threatScoreResult.threatScore >= 50 && threatScoreResult.threatScore < 70 ? 'border-yellow-300 bg-yellow-50 dark:bg-yellow-950/20' : ''}
                  ${threatScoreResult.threatScore < 50 ? 'border-green-300 bg-green-50 dark:bg-green-950/20' : ''}
                `}>
                  <CardContent className="pt-6">
                    <div className="grid md:grid-cols-3 gap-6">
                      <div className="text-center">
                        <p className="text-sm text-muted-foreground mb-2">Threat Score</p>
                        <div className={`text-5xl font-bold ${
                          threatScoreResult.threatScore >= 85 ? 'text-red-500' :
                          threatScoreResult.threatScore >= 70 ? 'text-orange-500' :
                          threatScoreResult.threatScore >= 50 ? 'text-yellow-600' :
                          'text-green-500'
                        }`}>
                          {threatScoreResult.threatScore}
                        </div>
                        <Badge className={`mt-2 ${
                          threatScoreResult.threatScore >= 85 ? 'bg-red-500 text-white' :
                          threatScoreResult.threatScore >= 70 ? 'bg-orange-500 text-white' :
                          threatScoreResult.threatScore >= 50 ? 'bg-yellow-500 text-black' :
                          'bg-green-500 text-white'
                        }`}>
                          {threatScoreResult.details?.threatLevel?.toUpperCase() || 'MEDIUM RISK'}
                        </Badge>
                      </div>
                      
                      <div className="md:col-span-2 space-y-3">
                        <div>
                          <p className="text-sm text-muted-foreground">Indicator</p>
                          <code className="text-lg font-mono">{threatScoreResult.indicator}</code>
                        </div>
                        
                        {threatScoreResult.exists && threatScoreResult.details && (
                          <>
                            <div className="grid grid-cols-2 gap-4 text-sm">
                              <div>
                                <p className="text-muted-foreground">Type</p>
                                <p className="font-medium capitalize">{threatScoreResult.details.type}</p>
                              </div>
                              <div>
                                <p className="text-muted-foreground">Confidence</p>
                                <p className="font-medium">{threatScoreResult.details.confidence}%</p>
                              </div>
                              <div>
                                <p className="text-muted-foreground">Source</p>
                                <p className="font-medium">{threatScoreResult.details.source}</p>
                              </div>
                              <div>
                                <p className="text-muted-foreground">Last Seen</p>
                                <p className="font-medium">{threatScoreResult.details.lastSeen}</p>
                              </div>
                            </div>
                            
                            {threatScoreResult.details.tags && (
                              <div className="flex flex-wrap gap-1">
                                {threatScoreResult.details.tags.map((tag: string) => (
                                  <Badge key={tag} variant="secondary" className="text-xs">{tag}</Badge>
                                ))}
                              </div>
                            )}
                          </>
                        )}
                        
                        <div className={`p-3 rounded-lg ${
                          threatScoreResult.threatScore >= 85 ? 'bg-red-100 dark:bg-red-900/30' :
                          threatScoreResult.threatScore >= 70 ? 'bg-orange-100 dark:bg-orange-900/30' :
                          threatScoreResult.threatScore >= 50 ? 'bg-yellow-100 dark:bg-yellow-900/30' :
                          'bg-green-100 dark:bg-green-900/30'
                        }`}>
                          <p className="text-sm font-medium flex items-center gap-2">
                            <Info className="h-4 w-4" />
                            Recommendation
                          </p>
                          <p className="text-sm mt-1">{threatScoreResult.recommendation}</p>
                        </div>
                      </div>
                    </div>
                  </CardContent>
                </Card>
              )}

              {/* Score Explanation */}
              <Card>
                <CardHeader>
                  <CardTitle className="text-base">How Scores Are Calculated</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="grid md:grid-cols-2 gap-4 text-sm">
                    <div className="space-y-2">
                      <h4 className="font-medium">Base Factors</h4>
                      <ul className="list-disc list-inside space-y-1 text-muted-foreground">
                        <li>Threat Level: Critical (85), High (70), Medium (50), Low (25)</li>
                        <li>Confidence: Adjusts score ±10 points</li>
                        <li>Indicator Type Weight: IP (+15), Domain (+12), URL (+10), Hash (+8)</li>
                      </ul>
                    </div>
                    <div className="space-y-2">
                      <h4 className="font-medium">Dynamic Factors</h4>
                      <ul className="list-disc list-inside space-y-1 text-muted-foreground">
                        <li>Recency Bonus: Last seen &lt;7 days (+10 points)</li>
                        <li>Recent Activity: Last seen &lt;30 days (+5 points)</li>
                        <li>Associated Groups: APT affiliation increases score</li>
                      </ul>
                    </div>
                  </div>
                </CardContent>
              </Card>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Feed Management Tab */}
        <TabsContent value="feeds" className="space-y-6 mt-6">
          <div className="grid lg:grid-cols-2 gap-6">
            {/* STIX/TAXII Feeds */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Database className="h-5 w-5" />
                  STIX/TAXII Feed Configuration
                </CardTitle>
                <CardDescription>Configure threat intelligence feed subscriptions</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  <div className="flex items-center justify-between p-3 rounded-lg border">
                    <div className="flex items-center gap-3">
                      <Server className="h-5 w-5 text-blue-500" />
                      <div>
                        <p className="font-medium">STIX 2.1 Feed</p>
                        <p className="text-xs text-muted-foreground">https://threatfeed.example.com/stix</p>
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <Badge className="bg-green-500 text-white">ACTIVE</Badge>
                      <Badge variant="outline">Real-time</Badge>
                    </div>
                  </div>
                  
                  <div className="flex items-center justify-between p-3 rounded-lg border">
                    <div className="flex items-center gap-3">
                      <Webhook className="h-5 w-5 text-purple-500" />
                      <div>
                        <p className="font-medium">CrowdStrike TAXII</p>
                        <p className="text-xs text-muted-foreground">https://taxii.example.com/crowdstrike</p>
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <Badge className="bg-green-500 text-white">ACTIVE</Badge>
                      <Badge variant="outline">Daily</Badge>
                    </div>
                  </div>
                  
                  <div className="flex items-center justify-between p-3 rounded-lg border">
                    <div className="flex items-center gap-3">
                      <CloudDownload className="h-5 w-5 text-orange-500" />
                      <div>
                        <p className="font-medium">AlienVault OTX</p>
                        <p className="text-xs text-muted-foreground">https://api.alienvault.com/iocs</p>
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <Badge className="bg-green-500 text-white">ACTIVE</Badge>
                      <Badge variant="outline">Hourly</Badge>
                    </div>
                  </div>
                  
                  <div className="flex items-center justify-between p-3 rounded-lg border opacity-60">
                    <div className="flex items-center gap-3">
                      <Database className="h-5 w-5 text-gray-500" />
                      <div>
                        <p className="font-medium">AbuseCH Blocklist</p>
                        <p className="text-xs text-muted-foreground">https://feeds.abuse.ch/blocklist/</p>
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <Badge variant="secondary">DISABLED</Badge>
                      <Badge variant="outline">Daily</Badge>
                    </div>
                  </div>
                </div>
                
                <Button className="w-full mt-4" variant="outline">
                  <Plus className="h-4 w-4 mr-2" />
                  Add New Feed
                </Button>
              </CardContent>
            </Card>

            {/* Feed Export Options */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Download className="h-5 w-5" />
                  Export Options
                </CardTitle>
                <CardDescription>Export intelligence data in various formats</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <Button className="w-full justify-start" variant="outline">
                  <FileText className="h-4 w-4 mr-2" />
                  Download STIX 2.1 Bundle
                  <Badge variant="secondary" className="ml-auto">{stats.totalIOCs} IOCs</Badge>
                </Button>
                
                <Button className="w-full justify-start" variant="outline">
                  <FileText className="h-4 w-4 mr-2" />
                  Download CSV Export
                  <Badge variant="secondary" className="ml-auto">All data</Badge>
                </Button>
                
                <Button className="w-full justify-start" variant="outline">
                  <FileText className="h-4 w-4 mr-2" />
                  Download YARA Rules
                  <Badge variant="secondary" className="ml-auto">Auto-generated</Badge>
                </Button>
                
                <Button className="w-full justify-start" variant="outline">
                  <FileText className="h-4 w-4 mr-2" />
                  Download Snort/Suricata Rules
                  <Badge variant="secondary" className="ml-auto">Network IOCs</Badge>
                </Button>
                
                <Separator />
                
                <div className="p-4 rounded-lg bg-muted">
                  <h4 className="font-medium mb-2 flex items-center gap-2">
                    <Bell className="h-4 w-4" />
                    Automated Sync Schedule
                  </h4>
                  <p className="text-sm text-muted-foreground mb-3">
                    Configure automatic feed synchronization and alert notifications.
                  </p>
                  <div className="flex items-center gap-2">
                    <Clock className="h-4 w-4 text-muted-foreground" />
                    <span className="text-sm">Next sync: Every hour</span>
                    <Badge variant="outline" className="ml-auto">Configured</Badge>
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>
      </Tabs>
    </div>
  );
}

// Missing icon component
function DollarSign({ className }: { className?: string }) {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className={className}>
      <line x1="12" y1="2" x2="12" y2="22"></line>
      <path d="M17 5H9.5a3.5 3.5 0 0 0 0 7h5a3.5 3.5 0 0 1 0 7H6"></path>
    </svg>
  );
}

function Plus({ className }: { className?: string }) {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className={className}>
      <line x1="12" y1="5" x2="12" y2="19"></line>
      <line x1="5" y1="12" x2="19" y2="12"></line>
    </svg>
  );
}
