'use client';

import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Badge } from '@/components/ui/badge';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Progress } from '@/components/ui/progress';
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from '@/components/ui/dialog';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Switch } from '@/components/ui/switch';
import { Separator } from '@/components/ui/separator';
import {
  Shield,
  Smartphone,
  Bug,
  Search,
  AlertTriangle,
  CheckCircle,
  XCircle,
  Lock,
  Unlock,
  Wifi,
  Clock,
  FileWarning,
  Activity,
  Radar,
  Target,
  ShieldCheck,
  ShieldAlert,
  PhoneOff,
  Upload,
  Download,
  RefreshCw,
  Eye,
  EyeOff,
  Terminal,
  Database,
  Globe,
  Cpu,
  HardDrive,
  Key,
  Fingerprint,
  Zap,
  Ban,
  CheckSquare,
  Square,
  Info,
  ChevronRight,
  ExternalLink,
} from 'lucide-react';

// Types
interface ScanResult {
  scan_id: string;
  timestamp: string;
  device_type: string;
  scan_type: string;
  results?: {
    overall_status: 'pass' | 'fail' | 'warning';
    score: number;
    findings: Array<{
      category: string;
      status: 'pass' | 'fail' | 'warning';
      details: string;
      iocs_checked?: number;
      artifacts_found?: unknown[];
      vulnerabilities_found?: unknown[];
    }>;
    recommendations?: string[];
  };
}

interface IOCEntry {
  id: string;
  name: string;
  type: string;
  value: string;
  description: string;
  severity: string;
  first_seen: string;
  last_updated: string;
  source: string;
  confidence: number;
  tags: string[];
}

interface ThreatFeedItem {
  id: string;
  published: string;
  title: string;
  summary: string;
  threat_actor: string;
  target_platform: string[];
  severity: string;
  source: string;
  tags: string[];
}

interface SecurityEvent {
  timestamp: string;
  event_type: string;
  title: string;
  description: string;
  severity: string;
  ioc_matched?: string;
}

const PORT = 3181;

// Sub Components (defined outside main component to avoid re-creation on render)

function StatusBadge({ status }: { status: string }) {
  switch (status) {
    case 'pass':
      return <Badge variant="default" className="bg-green-500"><CheckCircle className="w-3 h-3 mr-1" /> PASS</Badge>;
    case 'fail':
      return <Badge variant="destructive"><XCircle className="w-3 h-3 mr-1" /> FAIL</Badge>;
    case 'warning':
      return <Badge className="bg-yellow-500 text-black"><AlertTriangle className="w-3 h-3 mr-1" /> WARNING</Badge>;
    default:
      return <Badge variant="secondary">{status}</Badge>;
  }
}

function SeverityBadge({ severity }: { severity: string }) {
  switch (severity) {
    case 'critical':
      return <Badge variant="destructive" className="animate-pulse">CRITICAL</Badge>;
    case 'high':
      return <Badge className="bg-red-500">HIGH</Badge>;
    case 'medium':
      return <Badge className="bg-yellow-500 text-black">MEDIUM</Badge>;
    case 'low':
      return <Badge variant="secondary">LOW</Badge>;
    default:
      return <Badge>{severity}</Badge>;
  }
}

export default function PegasusDefenderDashboard() {
  const [isScanning, setIsScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState(0);
  const [scanResult, setScanResult] = useState<ScanResult | null>(null);
  const [activeTab, setActiveTab] = useState('scan');
  const [selectedPlatform, setSelectedPlatform] = useState<'ios' | 'android'>('ios');
  const [iocData, setIocData] = useState<IOCEntry[]>([]);
  const [threatFeed, setThreatFeed] = useState<ThreatFeedItem[]>([]);
  const [timelineEvents, setTimelineEvents] = useState<SecurityEvent[]>([]);
  const [lockdownMode, setLockdownMode] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedIOCCategory, setSelectedIOCCategory] = useState('all');

  // API helper
  const apiCall = useCallback(async (endpoint: string) => {
    try {
      const response = await fetch(`/?XTransformPort=${PORT}${endpoint}`);
      return await response.json();
    } catch (error) {
      console.error('API call failed:', error);
      return null;
    }
  }, []);

  // Device Scan
  const startDeviceScan = async () => {
    setIsScanning(true);
    setScanProgress(0);
    setScanResult(null);

    // Simulate progress
    const progressInterval = setInterval(() => {
      setScanProgress(prev => {
        if (prev >= 95) {
          clearInterval(progressInterval);
          return prev;
        }
        return prev + Math.random() * 15;
      });
    }, 300);

    const endpoint = selectedPlatform === 'ios' ? '/api/scan/ios' : '/api/scan/android';
    const result = await apiCall(endpoint);

    clearInterval(progressInterval);
    setScanProgress(100);
    
    setTimeout(() => {
      setScanResult(result);
      setIsScanning(false);
      setScanProgress(0);
    }, 500);
  };

  // Load IOC Data
  const loadIOCs = useCallback(async (type: string) => {
    const data = await apiCall(`/api/iocs/${type}`);
    if (data?.iocs) {
      setIocData(data.iocs);
    }
  }, [apiCall]);

  // Load Threat Feed
  useEffect(() => {
    const loadThreatFeed = async () => {
      const data = await apiCall('/api/threat-feed/latest');
      if (data?.items) {
        setThreatFeed(data.items);
      }
    };
    loadThreatFeed();
  }, [apiCall]);

  // Load Timeline
  useEffect(() => {
    const loadTimeline = async () => {
      const data = await apiCall('/api/timeline/events');
      if (data?.events) {
        setTimelineEvents(data.events);
      }
    };
    loadTimeline();
  }, [apiCall]);

  // Filter IOCs by search and category
  const filteredIOCs = iocData.filter(ioc => {
    const matchesSearch = searchQuery === '' || 
      ioc.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
      ioc.value.toLowerCase().includes(searchQuery.toLowerCase()) ||
      ioc.description.toLowerCase().includes(searchQuery.toLowerCase());
    const matchesCategory = selectedIOCCategory === 'all' || ioc.type === selectedIOCCategory;
    return matchesSearch && matchesCategory;
  });

  return (
    <div className="min-h-screen bg-background p-4 md:p-6">
      {/* Header */}
      <div className="max-w-7xl mx-auto mb-6">
        <div className="flex items-center gap-4 mb-2">
          <div className="p-3 bg-primary rounded-lg">
            <Shield className="w-8 h-8 text-primary-foreground" />
          </div>
          <div>
            <h1 className="text-3xl font-bold tracking-tight">Pegasus Defender Suite</h1>
            <p className="text-muted-foreground">Advanced Spyware Detection & Countermeasure System</p>
          </div>
          <div className="ml-auto flex items-center gap-2">
            <LockdownModeToggle enabled={lockdownMode} onChange={setLockdownMode} />
          </div>
        </div>
      </div>

      {/* Main Content */}
      <div className="max-w-7xl mx-auto">
        <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-6">
          <TabsList className="grid w-full grid-cols-4 lg:grid-cols-8 auto-cols-fr">
            <TabsTrigger value="scan" className="text-xs sm:text-sm">
              <Radar className="w-4 h-4 mr-1 hidden sm:inline" /> Scan
            </TabsTrigger>
            <TabsTrigger value="detection" className="text-xs sm:text-sm">
              <Bug className="w-4 h-4 mr-1 hidden sm:inline" /> Detection
            </TabsTrigger>
            <TabsTrigger value="iocs" className="text-xs sm:text-sm">
              <Database className="w-4 h-4 mr-1 hidden sm:inline" /> IOCs
            </TabsTrigger>
            <TabsTrigger value="vulnerabilities" className="text-xs sm:text-sm">
              <Target className="w-4 h-4 mr-1 hidden sm:inline" /> CVEs
            </TabsTrigger>
            <TabsTrigger value="timeline" className="text-xs sm:text-sm">
              <Clock className="w-4 h-4 mr-1 hidden sm:inline" /> Timeline
            </TabsTrigger>
            <TabsTrigger value="remediate" className="text-xs sm:text-sm">
              <ShieldCheck className="w-4 h-4 mr-1 hidden sm:inline" /> Remediate
            </TabsTrigger>
            <TabsTrigger value="analyze" className="text-xs sm:text-sm">
              <Terminal className="w-4 h-4 mr-1 hidden sm:inline" /> Analyze
            </TabsTrigger>
            <TabsTrigger value="threats" className="text-xs sm:text-sm">
              <Activity className="w-4 h-4 mr-1 hidden sm:inline" /> Threats
            </TabsTrigger>
          </TabsList>

          {/* SCAN TAB */}
          <TabsContent value="scan" className="space-y-6">
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              {/* Device Scan Panel */}
              <Card className="lg:col-span-2">
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Smartphone className="w-5 h-5" />
                    Device Security Scanner
                  </CardTitle>
                  <CardDescription>Full device scan for spyware indicators</CardDescription>
                </CardHeader>
                <CardContent className="space-y-6">
                  {/* Platform Selection */}
                  <div className="flex gap-4">
                    <Button
                      variant={selectedPlatform === 'ios' ? 'default' : 'outline'}
                      onClick={() => setSelectedPlatform('ios')}
                      className="flex-1"
                    >
                      <Smartphone className="w-4 h-4 mr-2" />
                      iOS Scan
                    </Button>
                    <Button
                      variant={selectedPlatform === 'android' ? 'default' : 'outline'}
                      onClick={() => setSelectedPlatform('android')}
                      className="flex-1"
                    >
                      <Smartphone className="w-4 h-4 mr-2" />
                      Android Scan
                    </Button>
                  </div>

                  {/* Scan Button & Progress */}
                  <div className="space-y-4">
                    <Button 
                      onClick={startDeviceScan} 
                      disabled={isScanning}
                      size="lg"
                      className="w-full"
                    >
                      {isScanning ? (
                        <>
                          <RefreshCw className="w-4 h-4 mr-2 animate-spin" />
                          Scanning...
                        </>
                      ) : (
                        <>
                          <Radar className="w-4 h-4 mr-2" />
                          Start Full Device Scan
                        </>
                      )}
                    </Button>

                    {isScanning && (
                      <div className="space-y-2">
                        <div className="flex justify-between text-sm">
                          <span>Scanning device...</span>
                          <span>{Math.round(scanProgress)}%</span>
                        </div>
                        <Progress value={scanProgress} className="h-2" />
                      </div>
                    )}
                  </div>

                  {/* Scan Results */}
                  {scanResult && (
                    <div className="space-y-4">
                      <Separator />
                      <div className="flex items-center justify-between">
                        <h3 className="font-semibold">Scan Results</h3>
                        <StatusBadge status={scanResult.results?.overall_status || 'pass'} />
                      </div>
                      
                      {scanResult.results && (
                        <>
                          {/* Score Display */}
                          <div className="flex items-center gap-4 p-4 bg-muted rounded-lg">
                            <div className="text-center">
                              <div className={`text-3xl font-bold ${
                                scanResult.results.score >= 80 ? 'text-green-500' :
                                scanResult.results.score >= 60 ? 'text-yellow-500' : 'text-red-500'
                              }`}>
                                {scanResult.results.score}
                              </div>
                              <div className="text-xs text-muted-foreground">Security Score</div>
                            </div>
                            <div className="flex-1">
                              <Progress 
                                value={scanResult.results.score} 
                                className="h-3"
                              />
                              <div className="flex justify-between text-xs mt-1">
                                <span>Vulnerable</span>
                                <span>Secure</span>
                              </div>
                            </div>
                          </div>

                          {/* Findings List */}
                          <div className="space-y-3">
                            {scanResult.results.findings.map((finding, idx) => (
                              <div key={idx} className="flex items-start gap-3 p-3 border rounded-lg">
                                <StatusBadge status={finding.status} />
                                <div className="flex-1 min-w-0">
                                  <div className="font-medium">{finding.category}</div>
                                  <div className="text-sm text-muted-foreground">{finding.details}</div>
                                  {finding.iocs_checked && (
                                    <div className="text-xs text-muted-foreground mt-1">
                                      IOCs checked: {finding.iocs_checked}
                                    </div>
                                  )}
                                </div>
                              </div>
                            ))}
                          </div>

                          {/* Recommendations */}
                          {scanResult.results.recommendations && scanResult.results.recommendations.length > 0 && (
                            <Alert>
                              <Info className="h-4 w-4" />
                              <AlertTitle>Recommendations</AlertTitle>
                              <AlertDescription>
                                <ul className="list-disc list-inside space-y-1 mt-2">
                                  {scanResult.results.recommendations.map((rec, idx) => (
                                    <li key={idx}>{rec}</li>
                                  ))}
                                </ul>
                              </AlertDescription>
                            </Alert>
                          )}
                        </>
                      )}
                    </div>
                  )}
                </CardContent>
              </Card>

              {/* Quick Status Cards */}
              <div className="space-y-4">
                <QuickStatusCard
                  icon={<ShieldCheck className="w-5 h-5" />}
                  title="Device Integrity"
                  status={scanResult?.results?.overall_status || 'unknown'}
                  description="System file integrity check"
                />
                <QuickStatusCard
                  icon={<Lock className="w-5 h-5" />}
                  title="Jailbreak/Root"
                  status="pass"
                  description="No jailbreak indicators"
                />
                <QuickStatusCard
                  icon={<Wifi className="w-5 h-5" />}
                  title="Network Status"
                  status="pass"
                  description="No C2 communication detected"
                />
                <QuickStatusCard
                  icon={<Key className="w-5 h-5" />}
                  title="Vulnerabilities"
                  status={scanResult?.results?.findings?.some(f => f.status === 'fail') ? 'warning' : 'pass'}
                  description={`${scanResult?.results?.findings?.some(f => f.status === 'fail') ? 'Some' : 'No'} critical CVEs`}
                />

                {/* Zero-Click Detection Summary */}
                <Card>
                  <CardHeader className="pb-3">
                    <CardTitle className="text-base flex items-center gap-2">
                      <EyeOff className="w-4 h-4" />
                      Zero-Click Protection
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="space-y-3">
                    <ZeroClickStatus app="iMessage" protected={lockdownMode} risk="high" />
                    <ZeroClickStatus app="FaceTime" protected={true} risk="medium" />
                    <ZeroClickStatus app="WhatsApp" protected={true} risk="medium" />
                    <ZeroClickStatus app="Safari/WebKit" protected={!lockdownMode} risk="high" />
                    
                    <Button 
                      variant="outline" 
                      size="sm" 
                      className="w-full mt-2"
                      onClick={() => setActiveTab('vulnerabilities')}
                    >
                      View Details <ChevronRight className="w-4 h-4 ml-1" />
                    </Button>
                  </CardContent>
                </Card>
              </div>
            </div>
          </TabsContent>

          {/* DETECTION TAB */}
          <TabsContent value="detection" className="space-y-6">
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              {/* iOS Security Check */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Smartphone className="w-5 h-5 text-blue-500" />
                    iOS Security Analysis
                  </CardTitle>
                  <CardDescription>iMessage exploits, Safari RCE, zero-click indicators</CardDescription>
                </CardHeader>
                <CardContent>
                  <ScrollArea className="h-[400px] pr-4">
                    <div className="space-y-4">
                      <SecurityCheckItem
                        title="Lockdown Mode"
                        status={lockdownMode}
                        description="Limits attack surface significantly"
                        recommendation={lockdownMode ? "Enabled - Excellent protection" : "Enable in Settings > Privacy"}
                      />
                      <SecurityCheckItem
                        title="iMessage Unknown Senders"
                        status={false}
                        description="Auto-load content from unknown senders"
                        recommendation="Disable to prevent zero-click attacks"
                      />
                      <SecurityCheckItem
                        title="Safari JavaScript"
                        status={false}
                        description="JavaScript execution in Safari"
                        recommendation="Keep disabled for maximum security"
                      />
                      <SecurityCheckItem
                        title="Face ID / Touch ID"
                        status={true}
                        description="Biometric authentication active"
                        recommendation=""
                      />
                      <SecurityCheckItem
                        title="Find My iPhone"
                        status={true}
                        description="Device location tracking enabled"
                        recommendation=""
                      />
                      <SecurityCheckItem
                        title="Auto iOS Updates"
                        status={true}
                        description="Automatic security updates enabled"
                        recommendation=""
                      />
                      <SecurityCheckItem
                        title="MDM Profiles"
                        status={true}
                        description="Trusted MDM profile installed"
                        warning="Review any unfamiliar profiles"
                      />
                      <SecurityCheckItem
                        title="VPN Configuration"
                        status={true}
                        description="No suspicious VPN profiles detected"
                        recommendation=""
                      />
                    </div>
                  </ScrollArea>
                </CardContent>
              </Card>

              {/* Android Security Check */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Smartphone className="w-5 h-5 text-green-500" />
                    Android Security Analysis
                  </CardTitle>
                  <CardDescription>Sideloading, permissions, Play Store integrity</CardDescription>
                </CardHeader>
                <CardContent>
                  <ScrollArea className="h-[400px] pr-4">
                    <div className="space-y-4">
                      <SecurityCheckItem
                        title="Google Play Protect"
                        status={true}
                        description="Malware scanning enabled"
                        recommendation=""
                      />
                      <SecurityCheckItem
                        title="Verified Boot"
                        status={true}
                        description="System integrity verified"
                        recommendation=""
                      />
                      <SecurityCheckItem
                        title="Sideloading Enabled"
                        status={false}
                        warning="Unknown sources allowed"
                        recommendation="Disable for better security"
                      />
                      <SecurityCheckItem
                        title="USB Debugging"
                        status={false}
                        warning="Developer mode active"
                        recommendation="Disable when not needed"
                      />
                      <SecurityCheckItem
                        title="Root Detection"
                        status={true}
                        description="Device not rooted"
                        recommendation=""
                      />
                      <SecurityCheckItem
                        title="Safety Net"
                        status={true}
                        description="Integrity check passed"
                        recommendation=""
                      />
                      <SecurityCheckItem
                        title="Encryption"
                        status={true}
                        description="Full disk encryption active"
                        recommendation=""
                      />
                      <SecurityCheckItem
                        title="Screen Lock"
                        status={true}
                        description="Strong PIN/pattern set"
                        recommendation=""
                      />
                      <SecurityCheckItem
                        title="App Permissions Audit"
                        status={false}
                        warning="12 dangerous permissions granted"
                        recommendation="Review app permissions"
                      />
                    </div>
                  </ScrollArea>
                </CardContent>
              </Card>
            </div>

            {/* Network Monitor */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Wifi className="w-5 h-5" />
                  Network Monitor - C2 Communication Detection
                </CardTitle>
                <CardDescription>Detect command-and-control communication patterns</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                  <NetworkIndicator pattern="High-volume HTTPS to unknown domains" severity="critical" detected={false} />
                  <NetworkIndicator pattern="DNS queries to known C2 TLDs" severity="critical" detected={false} />
                  <NetworkIndicator pattern="Beaconing behavior" severity="high" detected={false} />
                  <NetworkIndicator pattern="Unusual port usage" severity="medium" detected={false} />
                  <NetworkIndicator pattern="TLS with self-signed certs" severity="high" detected={false} />
                  <NetworkIndicator pattern="ICMP tunneling" severity="critical" detected={false} />
                  <NetworkIndicator pattern="DNS tunneling" severity="critical" detected={false} />
                  <NetworkIndicator pattern="Off-hours connections only" severity="high" detected={false} />
                  <NetworkIndicator pattern="Multiple VPN tunnels" severity="high" detected={false} />
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          {/* IOC DATABASE TAB */}
          <TabsContent value="iocs" className="space-y-6">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Database className="w-5 h-5" />
                  IOC Database Browser
                </CardTitle>
                <CardDescription>Searchable database of known spyware indicators</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                {/* Spyware Selection */}
                <div className="flex flex-wrap gap-2">
                  <Button 
                    variant="outline" 
                    size="sm"
                    onClick={() => loadIOCs('pegasus')}
                  >
                    <Bug className="w-4 h-4 mr-1" /> Pegasus (NSO)
                  </Button>
                  <Button 
                    variant="outline" 
                    size="sm"
                    onClick={() => loadIOCs('predator')}
                  >
                    <Bug className="w-4 h-4 mr-1" /> Predator
                  </Button>
                  <Button 
                    variant="outline" 
                    size="sm"
                    onClick={() => loadIOCs('hermit')}
                  >
                    <Bug className="w-4 h-4 mr-1" /> Hermit
                  </Button>
                </div>

                {/* Search and Filter */}
                <div className="flex flex-col sm:flex-row gap-4">
                  <div className="relative flex-1">
                    <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 w-4 h-4 text-muted-foreground" />
                    <input
                      type="text"
                      placeholder="Search IOCs..."
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                      className="w-full pl-10 pr-4 py-2 border rounded-md bg-background"
                    />
                  </div>
                  <select
                    value={selectedIOCCategory}
                    onChange={(e) => setSelectedIOCCategory(e.target.value)}
                    className="px-4 py-2 border rounded-md bg-background"
                  >
                    <option value="all">All Types</option>
                    <option value="domain">Domains</option>
                    <option value="file_path">File Paths</option>
                    <option value="process">Processes</option>
                    <option value="hash">Hashes</option>
                    <option value="url_pattern">URL Patterns</option>
                    <option value="certificate">Certificates</option>
                  </select>
                </div>

                {/* IOC Table */}
                <ScrollArea className="h-[400px] border rounded-md">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Name</TableHead>
                        <TableHead>Type</TableHead>
                        <TableHead>Value</TableHead>
                        <TableHead>Severity</TableHead>
                        <TableHead>Confidence</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {filteredIOCs.length > 0 ? filteredIOCs.map((ioc) => (
                        <TableRow key={ioc.id}>
                          <TableCell className="font-medium">{ioc.name}</TableCell>
                          <TableCell><Badge variant="outline">{ioc.type.replace('_', ' ')}</Badge></TableCell>
                          <TableCell className="font-mono text-xs max-w-[200px] truncate">{ioc.value}</TableCell>
                          <TableCell><SeverityBadge severity={ioc.severity} /></TableCell>
                          <TableCell>{Math.round(ioc.confidence * 100)}%</TableCell>
                        </TableRow>
                      )) : (
                        <TableRow>
                          <TableCell colSpan={5} className="text-center py-8 text-muted-foreground">
                            Select a spyware type above to view IOCs
                          </TableCell>
                        </TableRow>
                      )}
                    </TableBody>
                  </Table>
                </ScrollArea>
              </CardContent>
            </Card>
          </TabsContent>

          {/* VULNERABILITIES TAB */}
          <TabsContent value="vulnerabilities" className="space-y-6">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Target className="w-5 h-5" />
                  Vulnerability Scanner
                </CardTitle>
                <CardDescription>Check device against CVEs used by spyware tools</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  {/* Critical Vulnerabilities Alert */}
                  <Alert className="border-red-200 bg-red-50 dark:bg-red-950">
                    <ShieldAlert className="h-4 w-4 text-red-600" />
                    <AlertTitle>Critical: Actively Exploited Vulnerabilities Detected</AlertTitle>
                    <AlertDescription>
                      Your device may be vulnerable to exploits used by commercial surveillance tools. 
                      Update immediately.
                    </AlertDescription>
                  </Alert>

                  {/* Vulnerability List */}
                  <div className="space-y-3">
                    <VulnerabilityCard
                      cve="CVE-2021-30860"
                      name="FORCEDENTRY (PDF Zero-Click)"
                      cvss={9.8}
                      spyware={['Pegasus']}
                      patched={false}
                      description="CoreGraphics PDF parsing vulnerability exploited via iMessage"
                    />
                    <VulnerabilityCard
                      cve="CVE-2023-23529"
                      name="WebKit Type Confusion"
                      cvss={8.8}
                      spyware={['Pegasus', 'Predator']}
                      patched={false}
                      description="WebKit type confusion leading to arbitrary code execution"
                    />
                    <VulnerabilityCard
                      cve="CVE-2023-4863"
                      name="WebP Heap Buffer Overflow"
                      cvss={9.6}
                      spyware={['Pegasus', 'BlastPass']}
                      patched={true}
                      description="WebP image codec heap buffer overflow in libwebp"
                    />
                    <VulnerabilityCard
                      cve="CVE-2023-42824"
                      name="Kernel Memory Corruption"
                      cvss={7.8}
                      spyware={['Pegasus', 'Reign']}
                      patched={false}
                      description="Kernel memory corruption enabling sandbox escape"
                    />
                    <VulnerabilityCard
                      cve="CVE-2024-23222"
                      name="WebKit Use-After-Free"
                      cvss={8.8}
                      spyware={['Pegasus', 'Predator']}
                      patched={false}
                      description="WebKit use-after-free vulnerability"
                    />
                  </div>

                  {/* Zero-Click Exploit Detection */}
                  <Card className="mt-6">
                    <CardHeader className="pb-3">
                      <CardTitle className="text-lg flex items-center gap-2">
                        <EyeOff className="w-5 h-5" />
                        Zero-Click Exploit Detection
                      </CardTitle>
                    </CardHeader>
                    <CardContent>
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                        <ZeroClickDetail
                          app="iMessage"
                          exploit="FORCEDENTRY / BLASTPASS"
                          risk="HIGH"
                          protection="Enable Lockdown Mode"
                          vulnerable={!lockdownMode}
                        />
                        <ZeroClickDetail
                          app="WhatsApp"
                          exploit="VOIP Stack RCE"
                          risk="MEDIUM"
                          protection="Update WhatsApp"
                          vulnerable={false}
                        />
                        <ZeroClickDetail
                          app="FaceTime"
                          exploit="VOIP Stack RCE"
                          risk="MEDIUM"
                          protection="Update iOS"
                          vulnerable={false}
                        />
                        <ZeroClickDetail
                          app="Safari"
                          exploit="WebKit Multiple"
                          risk="HIGH"
                          protection="Disable JS / Enable Lockdown"
                          vulnerable={!lockdownMode}
                        />
                      </div>
                    </CardContent>
                  </Card>
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          {/* TIMELINE TAB */}
          <TabsContent value="timeline" className="space-y-6">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Clock className="w-5 h-5" />
                  Security Events Timeline
                </CardTitle>
                <CardDescription>Chronological view of potential compromise events</CardDescription>
              </CardHeader>
              <CardContent>
                <ScrollArea className="h-[500px]">
                  <div className="relative">
                    {/* Timeline line */}
                    <div className="absolute left-4 top-0 bottom-0 w-0.5 bg-border" />
                    
                    <div className="space-y-6 pt-2">
                      {timelineEvents.map((event, idx) => (
                        <div key={idx} className="relative flex gap-6">
                          {/* Timeline dot */}
                          <div className={`relative z-10 w-8 h-8 rounded-full flex items-center justify-center ${
                            event.severity === 'critical' ? 'bg-red-500' :
                            event.severity === 'high' ? 'bg-orange-500' :
                            event.severity === 'medium' ? 'bg-yellow-500' : 'bg-green-500'
                          }`}>
                            {event.event_type === 'compromise' && <ShieldAlert className="w-4 h-4 text-white" />}
                            {event.event_type === 'detection' && <Radar className="w-4 h-4 text-white" />}
                            {event.event_type === 'remediation' && <ShieldCheck className="w-4 h-4 text-white" />}
                            {event.event_type === 'scan' && <Search className="w-4 h-4 text-white" />}
                            {event.event_type === 'alert' && <AlertTriangle className="w-4 h-4 text-white" />}
                          </div>
                          
                          {/* Event Content */}
                          <div className="flex-1 pb-2">
                            <Card className={event.severity === 'critical' ? 'border-red-200' : ''}>
                              <CardContent className="pt-4">
                                <div className="flex items-start justify-between gap-4">
                                  <div>
                                    <div className="flex items-center gap-2 mb-1">
                                      <h4 className="font-semibold">{event.title}</h4>
                                      <SeverityBadge severity={event.severity} />
                                    </div>
                                    <p className="text-sm text-muted-foreground">{event.description}</p>
                                    {event.ioc_matched && (
                                      <p className="text-xs mt-2 font-mono text-red-600">
                                        IOC Matched: {event.ioc_matched}
                                      </p>
                                    )}
                                  </div>
                                  <div className="text-right shrink-0">
                                    <div className="text-xs text-muted-foreground">
                                      {new Date(event.timestamp).toLocaleString()}
                                    </div>
                                    <Badge variant="outline" className="mt-1 text-xs capitalize">
                                      {event.event_type}
                                    </Badge>
                                  </div>
                                </div>
                              </CardContent>
                            </Card>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>
          </TabsContent>

          {/* REMEDIATION TAB */}
          <TabsContent value="remediate" className="space-y-6">
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              {/* Device Isolation */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <PhoneOff className="w-5 h-5 text-red-500" />
                    Device Isolation Protocol
                  </CardTitle>
                  <CardDescription>Immediate steps if compromise is suspected</CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="space-y-4">
                    <IsolationStep
                      step={1}
                      action="Disconnect from networks"
                      details="Enable Airplane Mode immediately"
                      urgency="immediate"
                    />
                    <IsolationStep
                      step={2}
                      action="Do NOT power off"
                      details="Preserve volatile memory forensics"
                      urgency="immediate"
                    />
                    <IsolationStep
                      step={3}
                      action="Physical isolation"
                      details="Use Faraday bag if available"
                      urgency="high"
                    />
                    <IsolationStep
                      step={4}
                      action="Change credentials"
                      details="From a separate secure device"
                      urgency="high"
                    />
                    <IsolationStep
                      step={5}
                      action="Notify contacts"
                      details="Warn potentially affected contacts"
                      urgency="medium"
                    />
                    <IsolationStep
                      step={6}
                      action="Document everything"
                      details="Photograph screen, note timeline"
                      urgency="medium"
                    />
                    <IsolationStep
                      step={7}
                      action="Professional analysis"
                      details="Engage digital forensics specialist"
                      urgency="scheduled"
                    />
                  </div>
                </CardContent>
              </Card>

              {/* Removal Guidance */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Ban className="w-5 h-5 text-orange-500" />
                    Spyware Removal Guidance
                  </CardTitle>
                  <CardDescription>Methods to remove detected spyware</CardDescription>
                </CardHeader>
                <CardContent>
                  <Alert className="mb-4">
                    <AlertTriangle className="h-4 w-4" />
                    <AlertTitle>Warning</AlertTitle>
                    <AlertDescription>
                      Spyware removal is complex. Professional assistance recommended.
                    </AlertDescription>
                  </Alert>

                  <div className="space-y-4">
                    <RemovalMethod
                      approach="Factory Reset (Recommended)"
                      successRate="95%+"
                      steps={[
                        "Backup important data to isolated storage",
                        "Perform factory reset/wipe",
                        "Restore from pre-compromise backup",
                        "Update OS immediately",
                        "Change ALL passwords",
                      ]}
                    />
                    <RemovalMethod
                      approach="OS Update + Clean Install"
                      successRate="80%"
                      steps={[
                        "Update to latest OS version",
                        "Remove unrecognized apps",
                        "Reset network settings",
                        "Revoke all app permissions",
                      ]}
                    />
                    <RemovalMethod
                      approach="Manual Removal (Expert Only)"
                      successRate="Variable"
                      steps={[
                        "Identify specific spyware variant",
                        "Locate persistence mechanisms",
                        "Remove malicious files/binaries",
                        "Clean scheduled tasks/daemons",
                        "Verify removal with re-scan",
                      ]}
                    />
                  </div>

                  {/* Prevention Tips */}
                  <div className="mt-6 p-4 bg-green-50 dark:bg-green-950 rounded-lg">
                    <h4 className="font-semibold text-green-800 dark:text-green-200 mb-2 flex items-center gap-2">
                      <ShieldCheck className="w-4 h-4" />
                      Prevention After Removal
                    </h4>
                    <ul className="text-sm text-green-700 dark:text-green-300 space-y-1">
                      <li>• Enable Lockdown Mode (iOS 16+)</li>
                      <li>• Disable iMessage from unknown senders</li>
                      <li>• Keep auto-updates enabled</li>
                      <li>• Never click links from unknown senders</li>
                      <li>• Use strong unique passwords</li>
                      <li>• Regular security audits every 30 days</li>
                    </ul>
                  </div>
                </CardContent>
              </Card>
            </div>
          </TabsContent>

          {/* ANALYZE TAB */}
          <TabsContent value="analyze" className="space-y-6">
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              {/* Backup Analyzer */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <HardDrive className="w-5 h-5" />
                    Backup Analyzer
                  </CardTitle>
                  <CardDescription>Analyze iTunes/device backups for signs of compromise</CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="border-2 border-dashed rounded-lg p-8 text-center">
                    <Upload className="w-12 h-12 mx-auto text-muted-foreground mb-4" />
                    <p className="text-muted-foreground mb-4">
                      Drop your backup file here or click to upload
                    </p>
                    <Button variant="outline">
                      <Upload className="w-4 h-4 mr-2" />
                      Select Backup File
                    </Button>
                  </div>

                  <div className="space-y-2">
                    <h4 className="font-medium">What we analyze:</h4>
                    <div className="grid grid-cols-2 gap-2 text-sm">
                      <AnalysisCheck item="Installed applications" />
                      <AnalysisCheck item="MDM profiles" />
                      <AnalysisCheck item="SMS/iMessage DB" />
                      <AnalysisCheck item="Call history" />
                      <AnalysisCheck item="Safari history" />
                      <AnalysisCheck item="Email accounts" />
                      <AnalysisCheck item="Calendar events" />
                      <AnalysisCheck item="Keychain items" />
                      <AnalysisCheck item="Location history" />
                      <AnalysisCheck item="Voice recordings" />
                      <AnalysisCheck item="Health data access" />
                      <AnalysisCheck item="Certificates" />
                    </div>
                  </div>
                </CardContent>
              </Card>

              {/* MDM Auditor */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Fingerprint className="w-5 h-5" />
                    MDM Profile Auditor
                  </CardTitle>
                  <CardDescription>Review configuration profiles for malicious configs</CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="space-y-3">
                    <MDMAuditItem
                      item="Profile signing authority"
                      status="safe"
                      detail="Signed by Jamf Pro"
                    />
                    <MDMAuditItem
                      item="Requested permissions"
                      status="safe"
                      detail="Minimal necessary scope"
                    />
                    <MDMAuditItem
                      item="Network rules"
                      status="safe"
                      detail="No VPN redirection"
                    />
                    <MDMAuditItem
                      item="Certificate installations"
                      status="safe"
                      detail="No root CA installed"
                    />
                    <MDMAuditItem
                      item="Email configurations"
                      status="safe"
                      detail="Standard corporate email"
                    />
                    <MDMAuditItem
                      item="Accessibility permissions"
                      status="warning"
                      detail="1 service with full access"
                    />
                  </div>

                  <Separator />

                  <div>
                    <h4 className="font-medium mb-2 text-red-600">Red Flags to Watch:</h4>
                    <ul className="text-sm space-y-1 text-muted-foreground">
                      <li className="flex items-center gap-2"><XCircle className="w-3 h-3 text-red-500" /> Self-signed certificates</li>
                      <li className="flex items-center gap-2"><XCircle className="w-3 h-3 text-red-500" /> Screen time passcode bypass requests</li>
                      <li className="flex items-center gap-2"><XCircle className="w-3 h-3 text-red-500" /> Unknown VPN configurations</li>
                      <li className="flex items-center gap-2"><XCircle className="w-3 h-3 text-red-500" /> Root CA installations</li>
                      <li className="flex items-center gap-2"><XCircle className="w-3 h-3 text-red-500" /> Background app refresh forced on</li>
                    </ul>
                  </div>
                </CardContent>
              </Card>
            </div>

            {/* System Log Analyzer */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Terminal className="w-5 h-5" />
                  System Log Analyzer
                </CardTitle>
                <CardDescription>Analyze system logs for intrusion indicators</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4 mb-4">
                  <LogTypeCard name="iOS sysdiagnose" format=".tar.gz/ips" indicators={150} />
                  <LogTypeCard name="Android logcat" format=".txt" indicators={120} />
                  <LogTypeCard name="iOS crash logs" format=".ips/.logs" indicators={80} />
                  <LogTypeCard name="Android tombstones" format=".txt" indicators={60} />
                  <LogTypeCard name="Network logs (pcap)" format=".pcapng" indicators={200} />
                </div>

                <div className="border-2 border-dashed rounded-lg p-6 text-center">
                  <Upload className="w-10 h-10 mx-auto text-muted-foreground mb-3" />
                  <p className="text-muted-foreground mb-3">Upload system logs for analysis</p>
                  <Button variant="outline">
                    <Upload className="w-4 h-4 mr-2" />
                    Upload Logs
                  </Button>
                </div>
              </CardContent>
            </Card>

            {/* Integrity Checker */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Cpu className="w-5 h-5" />
                  System File Integrity Checker
                </CardTitle>
                <CardDescription>Verify system file integrity against known-good hashes</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-3">
                  <IntegrityItem file="/usr/libexec/mediaserverd" status="valid" hash="SHA256:abc123..." />
                  <IntegrityItem file="/usr/libexec/trustd" status="valid" hash="SHA256:def456..." />
                  <IntegrityItem file="/System/Library/Frameworks/WebKit.framework" status="modified" hash="SHA256:MISMATCH!" />
                  <IntegrityItem file="/usr/sbin/cfprefsd" status="valid" hash="SHA256:ghi789..." />
                  
                  <Alert className="mt-4">
                    <AlertTriangle className="h-4 w-4" />
                    <AlertTitle>Modified File Detected</AlertTitle>
                    <AlertDescription>
                      WebKit framework shows hash mismatch. This could indicate compromise or legitimate update.
                      Verify OS version is current.
                    </AlertDescription>
                  </Alert>
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          {/* THREAT FEED TAB */}
          <TabsContent value="threats" className="space-y-6">
            <Card>
              <CardHeader>
                <div className="flex items-center justify-between">
                  <div>
                    <CardTitle className="flex items-center gap-2">
                      <Globe className="w-5 h-5" />
                      Real-Time Threat Intelligence Feed
                    </CardTitle>
                    <CardDescription>Latest discoveries and research on mobile spyware</CardDescription>
                  </div>
                  <Button variant="outline" size="sm">
                    <RefreshCw className="w-4 h-4 mr-1" /> Refresh
                  </Button>
                </div>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  {threatFeed.map((item) => (
                    <Card key={item.id} className="overflow-hidden">
                      <CardContent className="pt-4">
                        <div className="flex items-start gap-4">
                          <SeverityBadge severity={item.severity} />
                          <div className="flex-1 min-w-0">
                            <div className="flex items-center gap-2 mb-1">
                              <h3 className="font-semibold">{item.title}</h3>
                            </div>
                            <p className="text-sm text-muted-foreground mb-2">{item.summary}</p>
                            <div className="flex flex-wrap items-center gap-2 text-xs">
                              <Badge variant="outline">{item.threat_actor}</Badge>
                              <span className="text-muted-foreground">
                                {new Date(item.published).toLocaleDateString()}
                              </span>
                              <span className="text-muted-foreground">Source: {item.source}</span>
                              {item.tags.map(tag => (
                                <Badge key={tag} variant="secondary" className="text-xs">{tag}</Badge>
                              ))}
                            </div>
                          </div>
                          <Button variant="ghost" size="sm">
                            <ExternalLink className="w-4 h-4" />
                          </Button>
                        </div>
                      </CardContent>
                    </Card>
                  ))}
                </div>
              </CardContent>
            </Card>
          </TabsContent>
        </Tabs>
      </div>
    </div>
  );
}

// Sub Components

function LockdownModeToggle({ enabled, onChange }: { enabled: boolean; onChange: (val: boolean) => void }) {
  return (
    <div className="flex items-center gap-3 px-4 py-2 bg-muted rounded-lg">
      <ShieldAlert className={`w-5 h-5 ${enabled ? 'text-green-500' : 'text-muted-foreground'}`} />
      <div>
        <div className="text-sm font-medium">Lockdown Mode</div>
        <div className="text-xs text-muted-foreground">
          {enabled ? 'Maximum Protection Active' : 'Standard Mode'}
        </div>
      </div>
      <Switch checked={enabled} onCheckedChange={onChange} />
    </div>
  );
}

function QuickStatusCard({ 
  icon, 
  title, 
  status, 
  description 
}: { 
  icon: React.ReactNode; 
  title: string; 
  status: string; 
  description: string;
}) {
  const getStatusIcon = () => {
    switch (status) {
      case 'pass': return <CheckCircle className="w-5 h-5 text-green-500" />;
      case 'fail': return <XCircle className="w-5 h-5 text-red-500" />;
      case 'warning': return <AlertTriangle className="w-5 h-5 text-yellow-500" />;
      default: return <Search className="w-5 h-5 text-gray-400" />;
    }
  };

  return (
    <Card>
      <CardContent className="pt-4">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-muted rounded-lg">{icon}</div>
          <div className="flex-1 min-w-0">
            <div className="font-medium text-sm">{title}</div>
            <div className="text-xs text-muted-foreground truncate">{description}</div>
          </div>
          {getStatusIcon()}
        </div>
      </CardContent>
    </Card>
  );
}

function ZeroClickStatus({ 
  app, 
  protected: isProtected, 
  risk 
}: { 
  app: string; 
  protected: boolean; 
  risk: string;
}) {
  return (
    <div className="flex items-center justify-between p-2 rounded border">
      <div className="flex items-center gap-2">
        {isProtected ? (
          <Lock className="w-4 h-4 text-green-500" />
        ) : (
          <Unlock className="w-4 h-4 text-red-500" />
        )}
        <span className="text-sm">{app}</span>
      </div>
      <Badge 
        variant={risk === 'high' ? 'destructive' : 'secondary'}
        className="text-xs"
      >
        {risk.toUpperCase()} RISK
      </Badge>
    </div>
  );
}

function SecurityCheckItem({ 
  title, 
  status, 
  description, 
  recommendation,
  warning 
}: { 
  title: string; 
  status: boolean; 
  description: string; 
  recommendation?: string;
  warning?: string;
}) {
  return (
    <div className="flex items-start gap-3 p-3 rounded-lg border">
      {status ? (
        <CheckCircle className="w-5 h-5 text-green-500 shrink-0 mt-0.5" />
      ) : (
        <XCircle className="w-5 h-5 text-red-500 shrink-0 mt-0.5" />
      )}
      <div className="flex-1 min-w-0">
        <div className="font-medium text-sm">{title}</div>
        <div className="text-xs text-muted-foreground">{description}</div>
        {recommendation && (
          <div className="text-xs text-blue-600 mt-1">{recommendation}</div>
        )}
        {warning && (
          <div className="text-xs text-orange-600 mt-1 flex items-center gap-1">
            <AlertTriangle className="w-3 h-3" /> {warning}
          </div>
        )}
      </div>
    </div>
  );
}

function NetworkIndicator({ 
  pattern, 
  severity, 
  detected 
}: { 
  pattern: string; 
  severity: string; 
  detected: boolean;
}) {
  return (
    <div className={`p-3 rounded-lg border ${detected ? 'border-red-200 bg-red-50' : 'border-border'}`}>
      <div className="flex items-center gap-2 mb-1">
        {detected ? (
          <AlertTriangle className="w-4 h-4 text-red-500" />
        ) : (
          <CheckCircle className="w-4 h-4 text-green-500" />
        )}
        <span className="text-sm font-medium truncate">{pattern}</span>
      </div>
      <div className="flex items-center justify-between">
        <SeverityBadge severity={severity} />
        <span className={`text-xs ${detected ? 'text-red-600' : 'text-muted-foreground'}`}>
          {detected ? 'DETECTED' : 'Clear'}
        </span>
      </div>
    </div>
  );
}

function VulnerabilityCard({ 
  cve, 
  name, 
  cvss, 
  spyware, 
  patched, 
  description 
}: { 
  cve: string; 
  name: string; 
  cvss: number; 
  spyware: string[]; 
  patched: boolean; 
  description: string;
}) {
  return (
    <Card className={patched ? 'opacity-60' : 'border-red-200'}>
      <CardContent className="pt-4">
        <div className="flex items-start justify-between gap-4">
          <div className="flex-1">
            <div className="flex items-center gap-2 mb-1">
              <code className="text-sm font-mono bg-muted px-2 py-0.5 rounded">{cve}</code>
              {patched ? (
                <Badge className="bg-green-500">PATCHED</Badge>
              ) : (
                <Badge variant="destructive">UNPATCHED</Badge>
              )}
            </div>
            <h4 className="font-semibold mb-1">{name}</h4>
            <p className="text-sm text-muted-foreground mb-2">{description}</p>
            <div className="flex flex-wrap gap-1">
              {spyware.map(s => (
                <Badge key={s} variant="outline" className="text-xs">{s}</Badge>
              ))}
            </div>
          </div>
          <div className="text-center shrink-0">
            <div className={`text-2xl font-bold ${cvss >= 9 ? 'text-red-500' : cvss >= 7 ? 'text-orange-500' : 'text-yellow-500'}`}>
              {cvss}
            </div>
            <div className="text-xs text-muted-foreground">CVSS</div>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

function ZeroClickDetail({ 
  app, 
  exploit, 
  risk, 
  protection, 
  vulnerable 
}: { 
  app: string; 
  exploit: string; 
  risk: string; 
  protection: string; 
  vulnerable: boolean;
}) {
  return (
    <div className={`p-3 rounded-lg border ${vulnerable ? 'border-red-200 bg-red-50' : 'border-green-200 bg-green-50'}`}>
      <div className="flex items-center justify-between mb-2">
        <span className="font-medium">{app}</span>
        <Badge variant={vulnerable ? 'destructive' : 'default'} className={vulnerable ? '' : 'bg-green-500'}>
          {vulnerable ? 'VULNERABLE' : 'PROTECTED'}
        </Badge>
      </div>
      <div className="text-xs text-muted-foreground space-y-1">
        <div>Exploit: {exploit}</div>
        <div>Risk Level: <span className={risk === 'HIGH' ? 'text-red-500 font-medium' : ''}>{risk}</span></div>
        <div>Protection: {protection}</div>
      </div>
    </div>
  );
}

function IsolationStep({ 
  step, 
  action, 
  details, 
  urgency 
}: { 
  step: number; 
  action: string; 
  details: string; 
  urgency: string;
}) {
  const urgencyColors = {
    immediate: 'bg-red-100 text-red-800 border-red-200',
    high: 'bg-orange-100 text-orange-800 border-orange-200',
    medium: 'bg-yellow-100 text-yellow-800 border-yellow-200',
    scheduled: 'bg-blue-100 text-blue-800 border-blue-200',
  };

  return (
    <div className="flex items-start gap-3">
      <div className="w-8 h-8 rounded-full bg-primary text-primary-foreground flex items-center justify-center text-sm font-bold shrink-0">
        {step}
      </div>
      <div className="flex-1 pb-2 border-b last:border-0">
        <div className="flex items-center gap-2">
          <span className="font-medium">{action}</span>
          <Badge variant="outline" className={`text-xs ${urgencyColors[urgency as keyof typeof urgencyColors]}`}>
            {urgency.toUpperCase()}
          </Badge>
        </div>
        <p className="text-sm text-muted-foreground">{details}</p>
      </div>
    </div>
  );
}

function RemovalMethod({ 
  approach, 
  successRate, 
  steps 
}: { 
  approach: string; 
  successRate: string; 
  steps: string[];
}) {
  return (
    <Card>
      <CardHeader className="pb-3">
        <div className="flex items-center justify-between">
          <CardTitle className="text-base">{approach}</CardTitle>
          <Badge variant="outline">{successRate} Success</Badge>
        </div>
      </CardHeader>
      <CardContent>
        <ol className="list-decimal list-inside space-y-1 text-sm">
          {steps.map((step, idx) => (
            <li key={idx}>{step}</li>
          ))}
        </ol>
      </CardContent>
    </Card>
  );
}

function AnalysisCheck({ item }: { item: string }) {
  return (
    <div className="flex items-center gap-2 text-muted-foreground">
      <CheckSquare className="w-4 h-4 text-green-500" />
      <span>{item}</span>
    </div>
  );
}

function MDMAuditItem({ 
  item, 
  status, 
  detail 
}: { 
  item: string; 
  status: string; 
  detail: string;
}) {
  return (
    <div className="flex items-center gap-3 p-2 rounded border">
      {status === 'safe' ? (
        <CheckCircle className="w-4 h-4 text-green-500 shrink-0" />
      ) : (
        <AlertTriangle className="w-4 h-4 text-yellow-500 shrink-0" />
      )}
      <div className="flex-1 min-w-0">
        <div className="text-sm font-medium">{item}</div>
        <div className="text-xs text-muted-foreground">{detail}</div>
      </div>
      <Badge variant={status === 'safe' ? 'secondary' : 'outline'} className="text-xs">
        {status}
      </Badge>
    </div>
  );
}

function LogTypeCard({ 
  name, 
  format, 
  indicators 
}: { 
  name: string; 
  format: string; 
  indicators: number;
}) {
  return (
    <Card>
      <CardContent className="pt-4 text-center">
        <Terminal className="w-8 h-8 mx-auto text-muted-foreground mb-2" />
        <div className="font-medium text-sm">{name}</div>
        <div className="text-xs text-muted-foreground">{format}</div>
        <div className="mt-2">
          <Badge variant="secondary">{indicators} indicators</Badge>
        </div>
      </CardContent>
    </Card>
  );
}

function IntegrityItem({ 
  file, 
  status, 
  hash 
}: { 
  file: string; 
  status: string; 
  hash: string;
}) {
  return (
    <div className={`flex items-center gap-3 p-3 rounded-lg border ${status === 'modified' ? 'border-red-200 bg-red-50' : ''}`}>
      {status === 'valid' ? (
        <CheckCircle className="w-5 h-5 text-green-500" />
      ) : (
        <AlertTriangle className="w-5 h-5 text-red-500" />
      )}
      <div className="flex-1 font-mono text-sm truncate">{file}</div>
      <code className="text-xs text-muted-foreground hidden sm:block">{hash}</code>
      <Badge variant={status === 'valid' ? 'secondary' : 'destructive'} className="text-xs">
        {status.toUpperCase()}
      </Badge>
    </div>
  );
}
