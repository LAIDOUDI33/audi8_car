'use client';

import React, { useState, useEffect } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { Badge } from '@/components/ui/badge';
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Progress } from '@/components/ui/progress';
import { Separator } from '@/components/ui/separator';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import {
  Search,
  User,
  Mail,
  Globe,
  MessageSquare,
  Phone,
  Users,
  Target,
  FileText,
  Shield,
  Eye,
  Camera,
  MapPin,
  Link as LinkIcon,
  BookOpen,
  Play,
  BarChart3,
  Settings,
  Download,
  UserPlus,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Clock,
  Zap,
  Lock,
  Unlock,
  Radio,
  FileSignature,
  GraduationCap,
  TrendingUp,
  Activity,
  ChevronRight,
  Copy,
  ExternalLink
} from 'lucide-react';

const PORT = 3189;

// Types
interface UsernameResult {
  platform: string;
  url: string;
  found: boolean;
  username: string;
  profileUrl?: string;
}

interface EmailResult {
  email: string;
  isValid: boolean;
  isBreached: boolean;
  breaches?: string[];
  reputationScore: number;
}

interface DomainInfo {
  domain: string;
  securityScore: number;
  technologies: string[];
  spfRecord?: string;
  dmarcRecord?: string;
}

interface SocialProfile {
  platform: string;
  displayName: string;
  bio: string;
  followers: number;
  isVerified: boolean;
}

interface TargetProfile {
  id: string;
  name: string;
  role: string;
  department: string;
  email: string;
  riskScore: number;
  status: string;
}

interface Campaign {
  id: string;
  name: string;
  type: string;
  status: string;
  results: {
    totalTargets: number;
    engaged: number;
    successful: number;
    reported: number;
  };
}

export default function SocialEngineeringDashboard() {
  const [activeTab, setActiveTab] = useState('osint');
  
  // OSINT States
  const [usernameQuery, setUsernameQuery] = useState('');
  const [usernameResults, setUsernameResults] = useState<UsernameResult[]>([]);
  const [isSearchingUsername, setIsSearchingUsername] = useState(false);
  
  const [emailQuery, setEmailQuery] = useState('');
  const [emailResult, setEmailResult] = useState<EmailResult | null>(null);
  const [isSearchingEmail, setIsSearchingEmail] = useState(false);
  
  const [domainQuery, setDomainQuery] = useState('');
  const [domainResult, setDomainResult] = useState<DomainInfo | null>(null);
  const [isSearchingDomain, setIsSearchingDomain] = useState(false);
  
  const [socialQuery, setSocialQuery] = useState('');
  const [socialResults, setSocialResults] = useState<SocialProfile[]>([]);
  const [isSearchingSocial, setIsSearchingSocial] = useState(false);

  // Target States
  const [targets, setTargets] = useState<TargetProfile[]>([]);
  const [showAddTarget, setShowAddTarget] = useState(false);
  const [newTarget, setNewTarget] = useState({ name: '', role: '', department: '', company: '', email: '', phone: '' });

  // Campaign States
  const [campaigns, setCampaigns] = useState<Campaign[]>([]);

  // Fetch data on mount
  useEffect(() => {
    fetchTargets();
    fetchCampaigns();
  }, []);

  // API Helper
  async function apiCall(endpoint: string, options?: RequestInit) {
    try {
      const response = await fetch(`${endpoint}?XTransformPort=${PORT}`, {
        headers: { 'Content-Type': 'application/json' },
        ...options
      });
      return await response.json();
    } catch (error) {
      console.error('API Error:', error);
      return null;
    }
  }

  // OSINT Functions
  async function searchUsername() {
    if (!usernameQuery) return;
    setIsSearchingUsername(true);
    const result = await apiCall(`/api/osint/username?username=${encodeURIComponent(usernameQuery)}`);
    if (result) setUsernameResults(result.results || []);
    setIsSearchingUsername(false);
  }

  async function searchEmail() {
    if (!emailQuery) return;
    setIsSearchingEmail(true);
    const result = await apiCall(`/api/osint/email?email=${encodeURIComponent(emailQuery)}`);
    if (result) setEmailResult(result);
    setIsSearchingEmail(false);
  }

  async function searchDomain() {
    if (!domainQuery) return;
    setIsSearchingDomain(true);
    const result = await apiCall(`/api/osint/domain?domain=${encodeURIComponent(domainQuery)}`);
    if (result) setDomainResult(result);
    setIsSearchingDomain(false);
  }

  async function searchSocial() {
    if (!socialQuery) return;
    setIsSearchingSocial(true);
    const result = await apiCall(`/api/osint/social?q=${encodeURIComponent(socialQuery)}`);
    if (result) setSocialResults(result.profiles || []);
    setIsSearchingSocial(false);
  }

  // Target Functions
  async function fetchTargets() {
    const result = await apiCall('/api/targets/list');
    if (result) setTargets(result.targets || []);
  }

  async function addTarget() {
    const result = await apiCall('/api/targets/add', {
      method: 'POST',
      body: JSON.stringify(newTarget)
    });
    if (result?.success) {
      setShowAddTarget(false);
      setNewTarget({ name: '', role: '', department: '', company: '', email: '', phone: '' });
      fetchTargets();
    }
  }

  // Campaign Functions
  async function fetchCampaigns() {
    const result = await apiCall('/api/campaigns');
    if (result) setCampaigns(result.campaigns || []);
  }

  return (
    <div className="min-h-screen bg-background p-4 md:p-6">
      {/* Header */}
      <div className="mb-6">
        <div className="flex items-center gap-3 mb-2">
          <div className="p-2 bg-primary/10 rounded-lg">
            <Shield className="h-6 w-6 text-primary" />
          </div>
          <div>
            <h1 className="text-2xl md:text-3xl font-bold">Social Engineering Toolkit</h1>
            <p className="text-muted-foreground">Comprehensive OSINT and social engineering testing platform</p>
          </div>
        </div>
      </div>

      {/* Main Content */}
      <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-4">
        <TabsList className="grid w-full grid-cols-4 lg:grid-cols-7 h-auto gap-1">
          <TabsTrigger value="osint" className="flex items-center gap-1 text-xs sm:text-sm py-2">
            <Search className="h-4 w-4 hidden sm:block" />
            OSINT
          </TabsTrigger>
          <TabsTrigger value="pretext" className="flex items-center gap-1 text-xs sm:text-sm py-2">
            <UserPlus className="h-4 w-4 hidden sm:block" />
            Pretext
          </TabsTrigger>
          <TabsTrigger value="vishing" className="flex items-center gap-1 text-xs sm:text-sm py-2">
            <Phone className="h-4 w-4 hidden sm:block" />
            Vishing
          </TabsTrigger>
          <TabsTrigger value="phishing" className="flex items-center gap-1 text-xs sm:text-sm py-2">
            <Mail className="h-4 w-4 hidden sm:block" />
            Phishing
          </TabsTrigger>
          <TabsTrigger value="targets" className="flex items-center gap-1 text-xs sm:text-sm py-2">
            <Users className="h-4 w-4 hidden sm:block" />
            Targets
          </TabsTrigger>
          <TabsTrigger value="campaigns" className="flex items-center gap-1 text-xs sm:text-sm py-2">
            <Activity className="h-4 w-4 hidden sm:block" />
            Campaigns
          </TabsTrigger>
          <TabsTrigger value="training" className="flex items-center gap-1 text-xs sm:text-sm py-2">
            <GraduationCap className="h-4 w-4 hidden sm:block" />
            Training
          </TabsTrigger>
        </TabsList>

        {/* ========== OSINT Tab ========== */}
        <TabsContent value="osint" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 xl:grid-cols-3 gap-4">
            
            {/* Username Search */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <User className="h-5 w-5 text-blue-500" />
                  Username Search
                </CardTitle>
                <CardDescription>Check username across 100+ platforms</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="flex gap-2">
                  <Input
                    placeholder="Enter username..."
                    value={usernameQuery}
                    onChange={(e) => setUsernameQuery(e.target.value)}
                    onKeyDown={(e) => e.key === 'Enter' && searchUsername()}
                  />
                  <Button onClick={searchUsername} disabled={isSearchingUsername}>
                    {isSearchingUsername ? <Clock className="h-4 w-4 animate-spin" /> : <Search className="h-4 w-4" />}
                  </Button>
                </div>
                
                {usernameResults.length > 0 && (
                  <ScrollArea className="h-64 border rounded-md p-2">
                    <div className="space-y-2">
                      <div className="text-sm font-medium mb-2 flex justify-between">
                        <span>Found: {usernameResults.filter(r => r.found).length}</span>
                        <span>Total: {usernameResults.length}</span>
                      </div>
                      {usernameResults.slice(0, 20).map((result, i) => (
                        <div key={i} className="flex items-center justify-between text-xs p-2 rounded hover:bg-muted">
                          <span className="truncate max-w-[120px]">{result.platform}</span>
                          <Badge variant={result.found ? 'default' : 'secondary'} className="text-[10px]">
                            {result.found ? 'Found' : 'Not Found'}
                          </Badge>
                        </div>
                      ))}
                      {usernameResults.length > 20 && (
                        <p className="text-xs text-muted-foreground text-center">
                          ...and {usernameResults.length - 20} more platforms
                        </p>
                      )}
                    </div>
                  </ScrollArea>
                )}
              </CardContent>
            </Card>

            {/* Email Recon */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Mail className="h-5 w-5 text-green-500" />
                  Email Intelligence
                </CardTitle>
                <CardDescription>Email address lookup & breach check</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="flex gap-2">
                  <Input
                    placeholder="email@example.com"
                    type="email"
                    value={emailQuery}
                    onChange={(e) => setEmailQuery(e.target.value)}
                    onKeyDown={(e) => e.key === 'Enter' && searchEmail()}
                  />
                  <Button onClick={searchEmail} disabled={isSearchingEmail}>
                    {isSearchingEmail ? <Clock className="h-4 w-4 animate-spin" /> : <Search className="h-4 w-4" />}
                  </Button>
                </div>
                
                {emailResult && (
                  <div className="space-y-3">
                    <div className="grid grid-cols-2 gap-2 text-sm">
                      <div className="flex items-center gap-2">
                        {emailResult.isValid ? (
                          <CheckCircle2 className="h-4 w-4 text-green-500" />
                        ) : (
                          <XCircle className="h-4 w-4 text-red-500" />
                        )}
                        Valid Format
                      </div>
                      <div className="flex items-center gap-2">
                        {emailResult.isBreached ? (
                          <AlertTriangle className="h-4 w-4 text-red-500" />
                        ) : (
                          <CheckCircle2 className="h-4 w-4 text-green-500" />
                        )}
                        Breach Status
                      </div>
                    </div>
                    
                    <div>
                      <div className="flex justify-between text-sm mb-1">
                        <span>Reputation Score</span>
                        <span>{emailResult.reputationScore}/100</span>
                      </div>
                      <Progress value={emailResult.reputationScore} />
                    </div>
                    
                    {emailResult.breaches?.length > 0 && (
                      <div className="p-2 bg-destructive/10 rounded text-xs">
                        <p className="font-medium text-destructive mb-1">Breaches Found:</p>
                        {emailResult.breaches.map((b, i) => (
                          <Badge key={i} variant="destructive" className="mr-1 mb-1 text-[10px]">{b}</Badge>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </CardContent>
            </Card>

            {/* Domain Recon */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Globe className="h-5 w-5 text-purple-500" />
                  Domain Intel
                </CardTitle>
                <CardDescription>Organization profiling & security</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="flex gap-2">
                  <Input
                    placeholder="example.com"
                    value={domainQuery}
                    onChange={(e) => setDomainQuery(e.target.value)}
                    onKeyDown={(e) => e.key === 'Enter' && searchDomain()}
                  />
                  <Button onClick={searchDomain} disabled={isSearchingDomain}>
                    {isSearchingDomain ? <Clock className="h-4 w-4 animate-spin" /> : <Search className="h-4 w-4" />}
                  </Button>
                </div>
                
                {domainResult && (
                  <div className="space-y-3">
                    <div>
                      <div className="flex justify-between text-sm mb-1">
                        <span>Security Score</span>
                        <span className={domainResult.securityScore >= 70 ? 'text-green-600' : 'text-orange-600'}>
                          {domainResult.securityScore}/100
                        </span>
                      </div>
                      <Progress value={domainResult.securityScore} />
                    </div>
                    
                    <div className="space-y-2">
                      <div className="text-xs font-medium">Technologies Detected:</div>
                      <div className="flex flex-wrap gap-1">
                        {domainResult.technologies.map((tech, i) => (
                          <Badge key={i} variant="outline" className="text-[10px]">{tech}</Badge>
                        ))}
                      </div>
                    </div>
                    
                    <div className="grid grid-cols-2 gap-2 text-xs">
                      <div className={`p-2 rounded ${domainResult.spfRecord ? 'bg-green-50 dark:bg-green-950' : 'bg-red-50 dark:bg-red-950'}`}>
                        SPF: {domainResult.spfRecord ? '✓ Configured' : '✗ Missing'}
                      </div>
                      <div className={`p-2 rounded ${domainResult.dmarcRecord ? 'bg-green-50 dark:bg-green-950' : 'bg-red-50 dark:bg-red-950'}`}>
                        DMARC: {domainResult.dmarcRecord ? '✓ Configured' : '✗ Missing'}
                      </div>
                    </div>
                  </div>
                )}
              </CardContent>
            </Card>

            {/* Social Profiling - Full Width */}
            <Card className="lg:col-span-2 xl:col-span-3">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <MessageSquare className="h-5 w-5 text-pink-500" />
                  Social Media Profiling
                </CardTitle>
                <CardDescription>Aggregate social media presence across platforms</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="flex gap-2 max-w-lg">
                  <Input
                    placeholder="Search by name or handle..."
                    value={socialQuery}
                    onChange={(e) => setSocialQuery(e.target.value)}
                    onKeyDown={(e) => e.key === 'Enter' && searchSocial()}
                  />
                  <Button onClick={searchSocial} disabled={isSearchingSocial}>
                    {isSearchingSocial ? <Clock className="h-4 w-4 animate-spin" /> : <Search className="h-4 w-4" />}
                  </Button>
                </div>
                
                {socialResults.length > 0 && (
                  <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                    {socialResults.map((profile, i) => (
                      <Card key={i} className="border-dashed">
                        <CardContent className="pt-4">
                          <div className="flex items-start gap-3">
                            <div className="w-12 h-12 rounded-full bg-gradient-to-br from-primary/20 to-primary/5 flex items-center justify-center">
                              <User className="h-6 w-6 text-primary" />
                            </div>
                            <div className="flex-1 min-w-0">
                              <div className="flex items-center gap-2">
                                <p className="font-medium truncate">{profile.displayName}</p>
                                {profile.isVerified && (
                                  <CheckCircle2 className="h-4 w-4 text-blue-500 shrink-0" />
                                )}
                              </div>
                              <Badge variant="outline" className="text-[10px] mt-1">{profile.platform}</Badge>
                              <p className="text-xs text-muted-foreground mt-2 line-clamp-2">{profile.bio}</p>
                              <div className="flex items-center gap-4 mt-2 text-xs text-muted-foreground">
                                <span className="flex items-center gap-1">
                                  <Users className="h-3 w-3" />
                                  {profile.followers.toLocaleString()}
                                </span>
                              </div>
                            </div>
                          </div>
                        </CardContent>
                      </Card>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* ========== Pretext Tab ========== */}
        <TabsContent value="pretext" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            
            {/* Pre Templates Library */}
            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <FileText className="h-5 w-5 text-orange-500" />
                  Pretext Scenario Templates
                </CardTitle>
                <CardDescription>Browse and customize pretext scenarios for engagement testing</CardDescription>
              </CardHeader>
              <CardContent>
                <ScrollArea className="h-[400px]">
                  <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4 pr-4">
                    {[
                      { name: 'IT Support - Password Reset', category: 'it_support', difficulty: 'Intermediate', successRate: 34, icon: '🖥️', color: 'blue' },
                      { name: 'Vendor - Urgent Invoice', category: 'vendor', difficulty: 'Advanced', successRate: 22, icon: '📦', color: 'amber' },
                      { name: 'Executive - CEO Request', category: 'executive', difficulty: 'Expert', successRate: 15, icon: '👔', color: 'red' },
                      { name: 'HR - Benefits Update', category: 'hr', difficulty: 'Intermediate', successRate: 28, icon: '📋', color: 'green' },
                      { name: 'Delivery - Package Redirect', category: 'delivery', difficulty: 'Beginner', successRate: 42, icon: '📬', color: 'purple' },
                    ].map((template, i) => (
                      <Dialog key={i}>
                        <DialogTrigger asChild>
                          <Card className="cursor-pointer hover:border-primary/50 transition-colors hover:shadow-md">
                            <CardContent className="pt-4">
                              <div className="text-3xl mb-2">{template.icon}</div>
                              <h4 className="font-medium text-sm">{template.name}</h4>
                              <div className="flex items-center gap-2 mt-2">
                                <Badge variant="outline" className="text-[10px] capitalize">{template.category.replace('_', ' ')}</Badge>
                                <Badge 
                                  variant={template.difficulty === 'Beginner' ? 'secondary' : template.difficulty === 'Expert' ? 'destructive' : 'default'} 
                                  className="text-[10px]"
                                >
                                  {template.difficulty}
                                </Badge>
                              </div>
                              <div className="mt-3">
                                <div className="flex justify-between text-xs mb-1">
                                  <span>Success Rate</span>
                                  <span>{template.successRate}%</span>
                                </div>
                                <Progress value={template.successRate} className="h-1.5" />
                              </div>
                            </CardContent>
                          </Card>
                        </DialogTrigger>
                        <DialogContent className="max-w-2xl max-h-[80vh] overflow-y-auto">
                          <DialogHeader>
                            <DialogTitle className="flex items-center gap-2">
                              <span className="text-2xl">{template.icon}</span>
                              {template.name}
                            </DialogTitle>
                            <DialogDescription>
                              Detailed scenario information and usage guidelines
                            </DialogDescription>
                          </DialogHeader>
                          <PretemplateDetail template={template} />
                        </DialogContent>
                      </Dialog>
                    ))}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>

            {/* Custom Pretext Builder */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Settings className="h-5 w-5 text-indigo-500" />
                  Scenario Builder
                </CardTitle>
                <CardDescription>Create custom pretext scenarios</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-3">
                  <div>
                    <label className="text-sm font-medium">Scenario Name</label>
                    <Input placeholder="My custom scenario..." className="mt-1" />
                  </div>
                  
                  <div>
                    <label className="text-sm font-medium">Category</label>
                    <Select>
                      <SelectTrigger className="mt-1">
                        <SelectValue placeholder="Select category" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="it_support">IT Support</SelectItem>
                        <SelectItem value="vendor">Vendor</SelectItem>
                        <SelectItem value="executive">Executive</SelectItem>
                        <SelectItem value="hr">HR</SelectItem>
                        <SelectItem value="finance">Finance</SelectItem>
                        <SelectItem value="delivery">Delivery</SelectItem>
                        <SelectItem value="emergency">Emergency</SelectItem>
                        <SelectItem value="custom">Custom</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  
                  <div>
                    <label className="text-sm font-medium">Target Role</label>
                    <Input placeholder="e.g., Finance Manager" className="mt-1" />
                  </div>
                  
                  <div>
                    <label className="text-sm font-medium">Primary Objective</label>
                    <Textarea placeholder="What do you want to achieve..." className="mt-1" rows={3} />
                  </div>
                  
                  <div>
                    <label className="text-sm font-medium">Backstory / Context</label>
                    <Textarea placeholder="Set the scene for your pretext..." className="mt-1" rows={3} />
                  </div>
                  
                  <Button className="w-full">
                    <Zap className="h-4 w-4 mr-2" />
                    Generate Scenario
                  </Button>
                </div>
              </CardContent>
            </Card>

            {/* Quick Tips */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <BookOpen className="h-5 w-5 text-teal-500" />
                  Best Practices
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-3">
                  {[
                    { title: 'Research Thoroughly', desc: 'Gather intelligence on target before engagement' },
                    { title: 'Prepare Deflections', desc: 'Have answers ready for challenging questions' },
                    { title: 'Exit Strategy', desc: 'Know how to gracefully end if challenged' },
                    { title: 'Document Everything', desc: 'Record interactions for post-analysis' },
                    { title: 'Stay in Character', desc: 'Consistency builds credibility' },
                    { title: 'Legal Boundaries', desc: 'Never exceed authorized scope' },
                  ].map((tip, i) => (
                    <div key={i} className="flex items-start gap-3 p-2 rounded hover:bg-muted">
                      <CheckCircle2 className="h-4 w-4 text-teal-500 mt-0.5 shrink-0" />
                      <div>
                        <p className="text-sm font-medium">{tip.title}</p>
                        <p className="text-xs text-muted-foreground">{tip.desc}</p>
                      </div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* ========== Vishing Tab ========== */}
        <TabsContent value="vishing" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            
            {/* Vishing Templates */}
            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Radio className="h-5 w-5 text-red-500" />
                  Vishing Script Templates
                </CardTitle>
                <CardDescription>Pre-built phone phishing scripts for awareness testing</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  {[
                    { name: 'Bank Fraud Alert', category: 'bank', duration: '8 min', successRate: 38, risk: 'Medium', icon: '🏦' },
                    { name: 'Microsoft Tech Support', category: 'tech_support', duration: '15 min', successRate: 25, risk: 'Low', icon: '💻' },
                    { name: 'IRS Tax Audit', category: 'irs', duration: '10 min', successRate: 18, risk: 'High', icon: '📋' },
                    { name: 'Prize/Sweepstakes Winner', category: 'prize', duration: '12 min', successRate: 32, risk: 'Low', icon: '🎁' },
                  ].map((script, i) => (
                    <Dialog key={i}>
                      <DialogTrigger asChild>
                        <Card className="cursor-pointer hover:border-primary/50 transition-colors">
                          <CardContent className="pt-4">
                            <div className="flex items-start justify-between">
                              <div className="flex items-center gap-3">
                                <div className="text-3xl">{script.icon}</div>
                                <div>
                                  <h4 className="font-medium">{script.name}</h4>
                                  <Badge variant="outline" className="text-[10px] mt-1 capitalize">{script.category.replace('_', ' ')}</Badge>
                                </div>
                              </div>
                              <ChevronRight className="h-5 w-5 text-muted-foreground" />
                            </div>
                            <Separator className="my-3" />
                            <div className="grid grid-cols-3 gap-2 text-center text-xs">
                              <div>
                                <p className="font-medium">{script.duration}</p>
                                <p className="text-muted-foreground">Duration</p>
                              </div>
                              <div>
                                <p className="font-medium">{script.successRate}%</p>
                                <p className="text-muted-foreground">Success</p>
                              </div>
                              <div>
                                <Badge variant={script.risk === 'High' ? 'destructive' : script.risk === 'Medium' ? 'default' : 'secondary'} className="text-[10px]">
                                  {script.risk} Risk
                                </Badge>
                              </div>
                            </div>
                          </CardContent>
                        </Card>
                      </DialogTrigger>
                      <DialogContent className="max-w-3xl max-h-[85vh] overflow-y-auto">
                        <DialogHeader>
                          <DialogTitle className="flex items-center gap-2">
                            <span className="text-2xl">{script.icon}</span>
                            {script.name}
                          </DialogTitle>
                          <DialogDescription>Vishing script details and simulation options</DialogDescription>
                        </DialogHeader>
                        <VishingScriptDetail script={script} />
                      </DialogContent>
                    </Dialog>
                  ))}
                </div>
              </CardContent>
            </Card>

            {/* Script Generator */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <FileSignature className="h-5 w-5 text-blue-500" />
                  Custom Script Builder
                </CardTitle>
                <CardDescription>Generate personalized vishing scripts</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-3">
                  <div>
                    <label className="text-sm font-medium">Script Type</label>
                    <Select>
                      <SelectTrigger className="mt-1">
                        <SelectValue placeholder="Select type" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="bank">Bank/Fraud Alert</SelectItem>
                        <SelectItem value="it_support">IT/Tech Support</SelectItem>
                        <SelectItem value="irs">IRS/Government</SelectItem>
                        <SelectItem value="prize">Prize/Sweepstakes</SelectItem>
                        <SelectItem value="survey">Survey/Research</SelectItem>
                        <SelectItem value="emergency">Emergency</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  
                  <div>
                    <label className="text-sm font-medium">Target Name</label>
                    <Input placeholder="John Smith" className="mt-1" />
                  </div>
                  
                  <div>
                    <label className="text-sm font-medium">Company Name</label>
                    <Input placeholder="Acme Corp" className="mt-1" />
                  </div>
                  
                  <div className="flex items-center space-x-2">
                    <Switch id="record-sim" />
                    <label htmlFor="record-sim" className="text-sm">Enable recording mode</label>
                  </div>
                  
                  <div className="flex gap-2">
                    <Button className="flex-1">
                      <Play className="h-4 w-4 mr-2" />
                      Generate Script
                    </Button>
                    <Button variant="outline">
                      <Download className="h-4 w-4 mr-2" />
                      Export
                    </Button>
                  </div>
                </div>
              </CardContent>
            </Card>

            {/* Simulation Panel */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Play className="h-5 w-5 text-green-500" />
                  Call Simulator
                </CardTitle>
                <CardDescription>Practice vishing scenarios safely</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="p-4 bg-muted rounded-lg">
                  <div className="flex items-center gap-2 mb-3">
                    <div className="w-3 h-3 rounded-full bg-red-500 animate-pulse" />
                    <span className="text-sm font-medium">Simulation Mode</span>
                  </div>
                  <div className="space-y-2 text-sm">
                    <div className="flex items-start gap-2">
                      <Badge variant="default" className="text-[10px] mt-1">AGENT</Badge>
                      <p className="bg-background p-2 rounded flex-1">Hello, this is Sarah from Fraud Prevention. Am I speaking with John?</p>
                    </div>
                    <div className="flex items-start gap-2 justify-end">
                      <p className="bg-primary/10 p-2 rounded flex-1">Yes, this is John. What's this about?</p>
                      <Badge variant="secondary" className="text-[10px] mt-1">TARGET</Badge>
                    </div>
                  </div>
                </div>
                
                <div className="space-y-2">
                  <label className="text-sm font-medium">Your Response:</label>
                  <Textarea placeholder="Type or select a response..." rows={2} />
                  <div className="flex gap-2">
                    <Button size="sm" variant="outline" className="text-xs">Option A</Button>
                    <Button size="sm" variant="outline" className="text-xs">Option B</Button>
                    <Button size="sm" variant="outline" className="text-xs">Option C</Button>
                  </div>
                </div>
                
                <div className="flex items-center justify-between pt-2">
                  <span className="text-xs text-muted-foreground">Phase: Opening → Rapport</span>
                  <Button size="sm" variant="destructive">
                    <XCircle className="h-3 w-3 mr-1" />
                    End Call
                  </Button>
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* ========== Phishing Tab ========== */}
        <TabsContent value="phishing" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            
            {/* Template Creator */}
            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Mail className="h-5 w-5 text-blue-600" />
                  Spear Phishing Template Creator
                </CardTitle>
                <CardDescription>Generate personalized phishing templates for security testing</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                  <div className="lg:col-span-2 space-y-4">
                    <div className="grid grid-cols-2 gap-4">
                      <div>
                        <label className="text-sm font-medium">Template Type</label>
                        <Select>
                          <SelectTrigger className="mt-1">
                            <SelectValue placeholder="Select type" />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value="credential_harvesting">Credential Harvesting</SelectItem>
                            <SelectItem value="business_email_compromise">Business Email Compromise</SelectItem>
                            <SelectItem value="malware_delivery">Malware Delivery</SelectItem>
                            <SelectItem value="whaling">Whaling (Executive)</SelectItem>
                          </SelectContent>
                        </Select>
                      </div>
                      <div>
                        <label className="text-sm font-medium">Urgency Level</label>
                        <Select>
                          <SelectTrigger className="mt-1">
                            <SelectValue placeholder="Select level" />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value="low">Low</SelectItem>
                            <SelectItem value="medium">Medium</SelectItem>
                            <SelectItem value="high">High</SelectItem>
                            <SelectItem value="critical">Critical</SelectItem>
                          </SelectContent>
                        </Select>
                      </div>
                    </div>
                    
                    <div className="grid grid-cols-2 gap-4">
                      <div>
                        <label className="text-sm font-medium">Target First Name</label>
                        <Input placeholder="John" className="mt-1" />
                      </div>
                      <div>
                        <label className="text-sm font-medium">Target Last Name</label>
                        <Input placeholder="Smith" className="mt-1" />
                      </div>
                    </div>
                    
                    <div className="grid grid-cols-2 gap-4">
                      <div>
                        <label className="text-sm font-medium">Target Email</label>
                        <Input placeholder="john@company.com" className="mt-1" />
                      </div>
                      <div>
                        <label className="text-sm font-medium">Department</label>
                        <Input placeholder="Finance" className="mt-1" />
                      </div>
                    </div>
                    
                    <div>
                      <label className="text-sm font-medium">Sender Display Name</label>
                      <Input placeholder="IT Help Desk" className="mt-1" />
                    </div>
                    
                    <div>
                      <label className="text-sm font-medium">Phishing URL (Landing Page)</label>
                      <Input placeholder="https://your-training-server.com/verify" className="mt-1" />
                    </div>
                    
                    <Button className="w-full">
                      <Zap className="h-4 w-4 mr-2" />
                      Generate Template
                    </Button>
                  </div>
                  
                  {/* Preview Panel */}
                  <div className="space-y-4">
                    <div>
                      <h4 className="text-sm font-medium mb-2 flex items-center gap-2">
                        <Eye className="h-4 w-4" />
                        Email Preview
                      </h4>
                      <div className="border rounded-lg overflow-hidden bg-white dark:bg-gray-900">
                        <div className="bg-gray-100 dark:bg-gray-800 px-3 py-2 border-b text-xs">
                          Subject: ⚠️ Action Required: Your password expires in 24 hours
                        </div>
                        <div className="p-3 text-xs space-y-2">
                          <p><strong>From:</strong> IT Help Desk &lt;helpdesk@company.com&gt;</p>
                          <p><strong>To:</strong> john@company.com</p>
                          <hr className="my-2" />
                          <p>Dear John,</p>
                          <p>Your network password will expire in <strong>24 hours</strong>. Failure to update will result in loss of access to all systems.</p>
                          <p className="text-center my-3">
                            <span className="inline-block bg-blue-600 text-white px-4 py-2 rounded text-xs">
                              Update Password Now
                            </span>
                          </p>
                          <p className="text-gray-500 text-[10px]">This is an automated message.</p>
                        </div>
                      </div>
                    </div>
                    
                    <div className="p-3 bg-yellow-50 dark:bg-yellow-950 rounded-lg">
                      <h5 className="text-xs font-medium text-yellow-800 dark:text-yellow-200 mb-2 flex items-center gap-1">
                        <AlertTriangle className="h-3 w-3" />
                        Indicators Present
                      </h5>
                      <ul className="text-[10px] text-yellow-700 dark:text-yellow-300 space-y-1">
                        <li>• Urgency language used</li>
                        <li>• Generic greeting allows reuse</li>
                        <li>• Link may not match sender domain</li>
                      </ul>
                    </div>
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* ========== Targets Tab ========== */}
        <TabsContent value="targets" className="space-y-4">
          <div className="flex justify-between items-center">
            <div>
              <h3 className="text-lg font-semibold">Target Profiles</h3>
              <p className="text-sm text-muted-foreground">Manage targets for social engineering engagements</p>
            </div>
            <Dialog open={showAddTarget} onOpenChange={setShowAddTarget}>
              <DialogTrigger asChild>
                <Button>
                  <UserPlus className="h-4 w-4 mr-2" />
                  Add Target
                </Button>
              </DialogTrigger>
              <DialogContent>
                <DialogHeader>
                  <DialogTitle>Add New Target</DialogTitle>
                  <DialogDescription>Add a target profile for engagement tracking</DialogDescription>
                </DialogHeader>
                <div className="space-y-4 mt-4">
                  <div className="grid grid-cols-2 gap-4">
                    <div>
                      <label className="text-sm font-medium">Full Name *</label>
                      <Input 
                        placeholder="John Doe" 
                        className="mt-1"
                        value={newTarget.name}
                        onChange={(e) => setNewTarget({...newTarget, name: e.target.value})}
                      />
                    </div>
                    <div>
                      <label className="text-sm font-medium">Role</label>
                      <Input 
                        placeholder="Manager" 
                        className="mt-1"
                        value={newTarget.role}
                        onChange={(e) => setNewTarget({...newTarget, role: e.target.value})}
                      />
                    </div>
                  </div>
                  <div className="grid grid-cols-2 gap-4">
                    <div>
                      <label className="text-sm font-medium">Department</label>
                      <Input 
                        placeholder="Finance" 
                        className="mt-1"
                        value={newTarget.department}
                        onChange={(e) => setNewTarget({...newTarget, department: e.target.value})}
                      />
                    </div>
                    <div>
                      <label className="text-sm font-medium">Company</label>
                      <Input 
                        placeholder="Acme Corp" 
                        className="mt-1"
                        value={newTarget.company}
                        onChange={(e) => setNewTarget({...newTarget, company: e.target.value})}
                      />
                    </div>
                  </div>
                  <div className="grid grid-cols-2 gap-4">
                    <div>
                      <label className="text-sm font-medium">Email *</label>
                      <Input 
                        placeholder="john@acme.com" 
                        type="email"
                        className="mt-1"
                        value={newTarget.email}
                        onChange={(e) => setNewTarget({...newTarget, email: e.target.value})}
                      />
                    </div>
                    <div>
                      <label className="text-sm font-medium">Phone</label>
                      <Input 
                        placeholder="+1 234 567 8900" 
                        className="mt-1"
                        value={newTarget.phone}
                        onChange={(e) => setNewTarget({...newTarget, phone: e.target.value})}
                      />
                    </div>
                  </div>
                  <Button onClick={addTarget} className="w-full">Add Target</Button>
                </div>
              </DialogContent>
            </Dialog>
          </div>
          
          <Card>
            <CardContent className="pt-6">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Name</TableHead>
                    <TableHead>Role</TableHead>
                    <TableHead>Department</TableHead>
                    <TableHead>Email</TableHead>
                    <TableHead>Risk Score</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {targets.map((target) => (
                    <TableRow key={target.id}>
                      <TableCell className="font-medium">{target.name}</TableCell>
                      <TableCell>{target.role}</TableCell>
                      <TableCell>{target.department}</TableCell>
                      <TableCell className="text-sm">{target.email}</TableCell>
                      <TableCell>
                        <div className="flex items-center gap-2">
                          <Progress value={target.riskScore} className="w-16 h-2" />
                          <span className="text-xs">{target.riskScore}</span>
                        </div>
                      </TableCell>
                      <TableCell>
                        <Badge 
                          variant={
                            target.status === 'active' ? 'default' :
                            target.status === 'paused' ? 'secondary' :
                            target.status === 'completed' ? 'outline' : 'destructive'
                          }
                          className="capitalize text-xs"
                        >
                          {target.status}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <Button variant="ghost" size="sm">
                          <Eye className="h-4 w-4" />
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                  {targets.length === 0 && (
                    <TableRow>
                      <TableCell colSpan={7} className="text-center text-muted-foreground py-8">
                        No targets added yet. Click "Add Target" to get started.
                      </TableCell>
                    </TableRow>
                  )}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>

        {/* ========== Campaigns Tab ========== */}
        <TabsContent value="campaigns" className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center gap-2">
                  <Activity className="h-5 w-5 text-blue-500" />
                  <span className="text-sm text-muted-foreground">Total Campaigns</span>
                </div>
                <p className="text-3xl font-bold mt-2">{campaigns.length}</p>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center gap-2">
                  <Play className="h-5 w-5 text-green-500" />
                  <span className="text-sm text-muted-foreground">Active</span>
                </div>
                <p className="text-3xl font-bold mt-2">{campaigns.filter(c => c.status === 'active').length}</p>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center gap-2">
                  <CheckCircle2 className="h-5 w-5 text-emerald-500" />
                  <span className="text-sm text-muted-foreground">Completed</span>
                </div>
                <p className="text-3xl font-bold mt-2">{campaigns.filter(c => c.status === 'completed').length}</p>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center gap-2">
                  <TrendingUp className="h-5 w-5 text-orange-500" />
                  <span className="text-sm text-muted-foreground">Avg Success</span>
                </div>
                <p className="text-3xl font-bold mt-2">
                  {campaigns.length > 0 
                    ? Math.round(campaigns.reduce((sum, c) => sum + (c.results.successful / Math.max(c.results.totalTargets, 1)) * 100, 0) / campaigns.length)
                    : 0}%
                </p>
              </CardContent>
            </Card>
          </div>
          
          <Card>
            <CardHeader>
              <div className="flex justify-between items-center">
                <div>
                  <CardTitle>Campaign List</CardTitle>
                  <CardDescription>Track and manage social engineering campaigns</CardDescription>
                </div>
                <Button>
                  <PlusIcon className="h-4 w-4 mr-2" />
                  New Campaign
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Name</TableHead>
                    <TableHead>Type</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Targets</TableHead>
                    <TableHead>Engaged</TableHead>
                    <TableHead>Success</TableHead>
                    <TableHead>Reported</TableHead>
                    <TableHead>Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {campaigns.map((campaign) => (
                    <TableRow key={campaign.id}>
                      <TableCell className="font-medium">{campaign.name}</TableCell>
                      <TableCell>
                        <Badge variant="outline" className="capitalize text-xs">
                          {campaign.type}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <Badge 
                          variant={
                            campaign.status === 'active' ? 'default' :
                            campaign.status === 'completed' ? 'secondary' :
                            campaign.status === 'planning' ? 'outline' : 'destructive'
                          }
                          className="capitalize text-xs"
                        >
                          {campaign.status}
                        </Badge>
                      </TableCell>
                      <TableCell>{campaign.results.totalTargets}</TableCell>
                      <TableCell>{campaign.results.engaged}</TableCell>
                      <TableCell>
                        <span className={campaign.results.successful > 0 ? 'text-green-600 font-medium' : ''}>
                          {campaign.results.successful}
                        </span>
                      </TableCell>
                      <TableCell>{campaign.results.reported}</TableCell>
                      <TableCell>
                        <Button variant="ghost" size="sm">
                          <BarChart3 className="h-4 w-4" />
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                  {campaigns.length === 0 && (
                    <TableRow>
                      <TableCell colSpan={8} className="text-center text-muted-foreground py-8">
                        No campaigns yet. Create one to get started.
                      </TableCell>
                    </TableRow>
                  )}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>

        {/* ========== Training Tab ========== */}
        <TabsContent value="training" className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {[
              {
                title: 'Recognizing Social Engineering Attacks',
                category: 'awareness',
                type: 'article',
                duration: '30 min',
                difficulty: 'Beginner',
                description: 'Comprehensive guide to identifying and responding to social engineering attempts.',
                topics: ['phishing', 'vishing', 'pretexting', 'awareness'],
                icon: Shield,
                color: 'blue'
              },
              {
                title: 'Advanced Pretext Detection Techniques',
                category: 'detection',
                type: 'interactive',
                duration: '45 min',
                difficulty: 'Advanced',
                description: 'Interactive module teaching advanced techniques for detecting pretexting scenarios.',
                topics: ['pretexting', 'detection', 'analysis'],
                icon: Eye,
                color: 'purple'
              },
              {
                title: 'Vishing Defense Workshop',
                category: 'response',
                type: 'video',
                duration: '45 min',
                difficulty: 'Intermediate',
                description: 'Video workshop demonstrating real vishing calls and proper defensive responses.',
                topics: ['vishing', 'phone-security', 'defense'],
                icon: Phone,
                color: 'red'
              },
              {
                title: 'Legal and Ethical Considerations',
                category: 'legal',
                type: 'document',
                duration: '60 min',
                difficulty: 'Advanced',
                description: 'Legal framework governing social engineering testing and authorization requirements.',
                topics: ['legal', 'ethics', 'compliance'],
                icon: Lock,
                color: 'amber'
              },
              {
                title: 'Psychology of Manipulation',
                category: 'psychology',
                type: 'article',
                duration: '40 min',
                difficulty: 'Intermediate',
                description: 'Understanding psychological principles exploited in social engineering attacks.',
                topics: ['psychology', 'manipulation', 'behavioral-science'],
                icon: Users,
                color: 'teal'
              },
            ].map((material, i) => (
              <Card key={i} className="hover:shadow-lg transition-shadow cursor-pointer">
                <CardHeader>
                  <div className="flex items-start justify-between">
                    <div className={`p-2 rounded-lg bg-${material.color}-100 dark:bg-${material.color}-950`}>
                      <material.icon className={`h-6 w-6 text-${material.color}-500`} />
                    </div>
                    <Badge variant="outline" className="text-[10px]">{material.type}</Badge>
                  </div>
                  <CardTitle className="text-base mt-3">{material.title}</CardTitle>
                  <CardDescription className="text-xs">{material.description}</CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="flex items-center gap-4 text-xs text-muted-foreground mb-3">
                    <span className="flex items-center gap-1">
                      <Clock className="h-3 w-3" />
                      {material.duration}
                    </span>
                    <Badge variant="secondary" className="text-[10px]">{material.difficulty}</Badge>
                  </div>
                  <div className="flex flex-wrap gap-1 mb-4">
                    {material.topics.slice(0, 3).map((topic, j) => (
                      <Badge key={j} variant="outline" className="text-[10px] capitalize">{topic}</Badge>
                    ))}
                  </div>
                  <Button className="w-full" size="sm" variant="outline">
                    Start Learning
                    <ChevronRight className="h-3 w-3 ml-1" />
                  </Button>
                </CardContent>
              </Card>
            ))}
          </div>
          
          {/* Quick Quiz Section */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <GraduationCap className="h-5 w-5 text-green-500" />
                Quick Knowledge Check
              </CardTitle>
              <CardDescription>Test your understanding of social engineering defense</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="max-w-2xl mx-auto space-y-6">
                <div className="p-4 border rounded-lg">
                  <p className="font-medium mb-3">1. What is the primary goal of social engineering?</p>
                  <div className="space-y-2">
                    {['To hack computers directly', 'To manipulate people into revealing information', 'To break physical locks', 'To intercept network traffic'].map((option, i) => (
                      <label key={i} className="flex items-center gap-3 p-2 rounded cursor-pointer hover:bg-muted">
                        <input type="radio" name="q1" className="text-primary" />
                        <span className="text-sm">{option}</span>
                      </label>
                    ))}
                  </div>
                </div>
                
                <div className="p-4 border rounded-lg">
                  <p className="font-medium mb-3">2. Which is a red flag for a phishing email?</p>
                  <div className="space-y-2">
                    {['Professional formatting', 'Urgent language demanding immediate action', 'Company logo present', 'Correct spelling throughout'].map((option, i) => (
                      <label key={i} className="flex items-center gap-3 p-2 rounded cursor-pointer hover:bg-muted">
                        <input type="radio" name="q2" className="text-primary" />
                        <span className="text-sm">{option}</span>
                      </label>
                    ))}
                  </div>
                </div>
                
                <Button className="w-full">
                  Check Answers
                  <CheckCircle2 className="h-4 w-4 ml-2" />
                </Button>
              </div>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}

// Sub-components
function PretemplateDetail({ template }: { template: any }) {
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-4 text-sm">
        <div>
          <span className="text-muted-foreground">Category:</span>
          <Badge variant="outline" className="ml-2 capitalize">{template.category.replace('_', ' ')}</Badge>
        </div>
        <div>
          <span className="text-muted-foreground">Difficulty:</span>
          <Badge variant={template.difficulty === 'Expert' ? 'destructive' : 'default'} className="ml-2">{template.difficulty}</Badge>
        </div>
        <div>
          <span className="text-muted-foreground">Success Rate:</span>
          <span className="ml-2 font-medium">{template.successRate}%</span>
        </div>
        <div>
          <span className="text-muted-foreground">Risk Level:</span>
          <Badge variant={template.difficulty === 'Expert' ? 'destructive' : 'secondary'} className="ml-2">
            {template.difficulty === 'Expert' ? 'High' : template.difficulty === 'Advanced' ? 'Medium' : 'Low'}
          </Badge>
        </div>
      </div>
      
      <Separator />
      
      <div>
        <h4 className="font-medium mb-2">Sample Persona</h4>
        <div className="bg-muted p-3 rounded text-sm space-y-1">
          <p><strong>Name:</strong> {template.category === 'executive' ? 'Robert Thompson, CEO' : template.category === 'it_support' ? 'Mike Chen, IT Specialist' : 'Jennifer Martinez, Account Manager'}</p>
          <p><strong>Authority Level:</strong> {template.category === 'executive' ? 'Executive' : 'Medium'}</p>
          <p><strong>Contact Method:</strong> Phone call or Email</p>
        </div>
      </div>
      
      <div>
        <h4 className="font-medium mb-2">Key Talking Points</h4>
        <ul className="list-disc list-inside text-sm space-y-1 text-muted-foreground">
          <li>Create urgency around the situation</li>
          <li>Establish authority early in conversation</li>
          <li>Use specific details to build credibility</li>
          <li>Provide clear action items for target</li>
        </ul>
      </div>
      
      <div>
        <h4 className="font-medium mb-2 text-destructive">Detection Indicators</h4>
        <ul className="list-disc list-inside text-sm space-y-1 text-destructive/80">
          <li>Requests that bypass normal procedures</li>
          <li>Unable to verify identity through official channels</li>
          <li>Pressure tactics and artificial urgency</li>
          <li>Reluctance to provide callback information</li>
        </ul>
      </div>
      
      <div className="flex gap-2">
        <Button className="flex-1">
          <Zap className="h-4 w-4 mr-2" />
          Use This Template
        </Button>
        <Button variant="outline">
          <Copy className="h-4 w-4 mr-2" />
          Customize
        </Button>
      </div>
    </div>
  );
}

function VishingScriptDetail({ script }: { script: any }) {
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-3 gap-4 text-sm">
        <div className="text-center p-3 bg-muted rounded">
          <p className="font-medium">{script.duration}</p>
          <p className="text-xs text-muted-foreground">Duration</p>
        </div>
        <div className="text-center p-3 bg-muted rounded">
          <p className="font-medium">{script.successRate}%</p>
          <p className="text-xs text-muted-foreground">Success Rate</p>
        </div>
        <div className="text-center p-3 bg-muted rounded">
          <Badge variant={script.risk === 'High' ? 'destructive' : script.risk === 'Medium' ? 'default' : 'secondary'}>
            {script.risk} Risk
          </Badge>
        </div>
      </div>
      
      <Separator />
      
      <div>
        <h4 className="font-medium mb-3">Script Flow</h4>
        <div className="space-y-3">
          {[
            { phase: 'Opening', text: `Hello, this is calling from ${script.category === 'bank' ? 'Fraud Prevention' : script.category === 'irs' ? 'the IRS' : 'Support'}. Am I speaking with [Name]?`, tone: 'concerned' },
            { phase: 'Hook', text: script.category === 'bank' ? 'We detected suspicious activity on your account.' : script.category === 'irs' ? 'You owe back taxes and a warrant has been issued.' : 'Your computer shows signs of serious infection.', tone: 'urgent' },
            { phase: 'Pressure', text: 'This needs immediate attention to prevent further issues.', tone: 'urgent' },
            { phase: 'Close', text: 'I can help you resolve this right now. Please provide...', tone: 'authoritative' },
          ].map((section, i) => (
            <div key={i} className="border-l-2 pl-4 py-2" style={{ borderColor: section.tone === 'urgent' ? '#ef4444' : section.tone === 'authoritative' ? '#3b82f6' : '#22c55e' }}>
              <div className="flex items-center gap-2 mb-1">
                <Badge variant="outline" className="text-[10px]">{section.phase}</Badge>
                <Badge variant="secondary" className="text-[10px] capitalize">{section.tone}</Badge>
              </div>
              <p className="text-sm">{section.text}</p>
            </div>
          ))}
        </div>
      </div>
      
      <Separator />
      
      <div>
        <h4 className="font-medium mb-2 text-destructive">Red Flags (For Training)</h4>
        <div className="bg-destructive/10 p-3 rounded text-sm space-y-1">
          {script.category === 'bank' && (
            <>
              <p>• Banks NEVER ask for passwords/PINs over phone</p>
              <p>• Caller ID can be easily spoofed</p>
              <p>• Real banks use official verification methods</p>
            </>
          )}
          {script.category === 'irs' && (
            <>
              <p>• IRS NEVER demands payment by gift card</p>
              <p>• IRS never threatens immediate arrest over phone</p>
              <p>• IRS always sends written notices first</p>
            </>
          )}
          {script.category === 'tech_support' && (
            <>
              <p>• Microsoft does NOT make unsolicited support calls</p>
              <p>• Never grant remote access to unsolicited callers</p>
              <p>• Legitimate errors are not monitored in real-time</p>
            </>
          )}
        </div>
      </div>
      
      <div className="flex gap-2">
        <Button className="flex-1">
          <Play className="h-4 w-4 mr-2" />
          Run Simulation
        </Button>
        <Button variant="outline">
          <Download className="h-4 w-4 mr-2" />
          Export PDF
        </Button>
      </div>
    </div>
  );
}

function PlusIcon(props: React.SVGProps<SVGSVGElement>) {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}>
      <path d="M5 12h14" /><path d="M12 5v14" />
    </svg>
  );
}
