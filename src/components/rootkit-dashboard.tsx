'use client';

import React, { useState, useEffect } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Separator } from '@/components/ui/separator';
import { 
  Shield, Bug, Search, Database, AlertTriangle, 
  Terminal, Lock, Eye, FileCode, Activity,
  Cpu, Network, Key, FolderLock, Radio, Zap
} from 'lucide-react';

// Types
interface SimulationResult {
  success: boolean;
  timestamp: string;
  technique: string;
  description: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  details: Record<string, unknown>;
  detectionMethods: string[];
  mitigationSteps: string[];
}

interface ScanResult {
  scanId: string;
  timestamp: string;
  scanType: string;
  results: Array<{
    id: string;
    name: string;
    category: string;
    status: 'pass' | 'warning' | 'critical' | 'info';
    details: string;
    severity: number;
  }>;
  summary: {
    totalChecks: number;
    passed: number;
    warnings: number;
    critical: number;
    riskScore: number;
  };
  recommendations: string[];
}

interface RootkitEntry {
  name: string;
  type: 'linux' | 'windows' | 'both';
  year: number;
  author?: string;
  description: string;
  techniques: string[];
  detectionMethods: string[];
  severity: 'low' | 'medium' | 'high' | 'critical';
}

interface IOC {
  id: string;
  type: 'file_hash' | 'registry_key' | 'network_indicator' | 'process_name' | 'library_path' | 'syscall_pattern';
  value: string;
  description: string;
  source: string;
  confidence: 'low' | 'medium' | 'high' | 'critical';
  relatedRootkits: string[];
  detectionTools: string[];
}

// Severity color mapping
const getSeverityColor = (severity: string) => {
  switch (severity) {
    case 'critical': return 'bg-red-500 text-white';
    case 'high': return 'bg-orange-500 text-white';
    case 'medium': return 'bg-yellow-500 text-black';
    case 'low': return 'bg-blue-500 text-white';
    case 'info': return 'bg-gray-500 text-white';
    default: return 'bg-gray-400 text-white';
  }
};

const getStatusColor = (status: string) => {
  switch (status) {
    case 'pass': return 'bg-green-100 text-green-800 border-green-300';
    case 'warning': return 'bg-yellow-100 text-yellow-800 border-yellow-300';
    case 'critical': return 'bg-red-100 text-red-800 border-red-300';
    default: return 'bg-gray-100 text-gray-800 border-gray-300';
  }
};

const getRiskScoreColor = (score: number) => {
  if (score >= 70) return 'text-red-600';
  if (score >= 40) return 'text-yellow-600';
  if (score >= 20) return 'text-orange-600';
  return 'text-green-600';
};

// API helper
const callAPI = async (endpoint: string, options?: RequestInit) => {
  try {
    const response = await fetch(`/api/rootkit${endpoint}?XTransformPort=3116`, {
      headers: { 'Content-Type': 'application/json' },
      ...options
    });
    return await response.json();
  } catch (error) {
    console.error('API Error:', error);
    return null;
  }
};

// Userland Simulation Component
function UserlandSimulation() {
  const [selectedTechnique, setSelectedTechnique] = useState<string>('all');
  const [result, setResult] = useState<SimulationResult | null>(null);
  const [loading, setLoading] = useState(false);

  const techniques = [
    { id: 'all', name: 'All Techniques', icon: Bug },
    { id: 'ld_preload', name: 'LD_PRELOAD Hijack', icon: FolderLock },
    { id: 'path_manipulation', name: 'PATH Manipulation', icon: Terminal },
    { id: 'alias', name: 'Alias Replacement', icon: Eye },
    { id: 'process_hiding', name: 'Process Hiding', icon: Activity },
    { id: 'file_hiding', name: 'File Hiding', icon: FileCode },
    { id: 'connection_hiding', name: 'Connection Hiding', icon: Network },
    { id: 'keylogging', name: 'Keylogging Demo', icon: Key }
  ];

  const runSimulation = async () => {
    setLoading(true);
    const data = await callAPI('/simulate/userland', {
      method: 'POST',
      body: JSON.stringify({ technique: selectedTechnique })
    });
    setResult(data);
    setLoading(false);
  };

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        {techniques.map((tech) => (
          <Button
            key={tech.id}
            variant={selectedTechnique === tech.id ? 'default' : 'outline'}
            size="sm"
            onClick={() => setSelectedTechnique(tech.id)}
            className="flex items-center gap-2"
          >
            <tech.icon className="h-4 w-4" />
            <span className="hidden sm:inline">{tech.name}</span>
          </Button>
        ))}
      </div>

      <div className="flex gap-4">
        <Button onClick={runSimulation} disabled={loading} className="flex items-center gap-2">
          <Zap className="h-4 w-4" />
          {loading ? 'Running...' : 'Run Simulation'}
        </Button>
        {result && (
          <Badge className={getSeverityColor(result.severity)}>
            {result.severity.toUpperCase()}
          </Badge>
        )}
      </div>

      {result && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Bug className="h-5 w-5" />
              {result.technique}
            </CardTitle>
            <CardDescription>{result.description}</CardDescription>
          </CardHeader>
          <CardContent className="space-y-6">
            {/* Details Section */}
            <div>
              <h4 className="font-semibold mb-2 flex items-center gap-2">
                <FileCode className="h-4 w-4" /> Technical Details
              </h4>
              <ScrollArea className="h-64 rounded-md border p-4 bg-slate-950 text-green-400 font-mono text-sm">
                <pre>{JSON.stringify(result.details, null, 2)}</pre>
              </ScrollArea>
            </div>

            <Separator />

            {/* Detection Methods */}
            <div>
              <h4 className="font-semibold mb-2 flex items-center gap-2">
                <Search className="h-4 w-4" /> Detection Methods
              </h4>
              <div className="flex flex-wrap gap-2">
                {result.detectionMethods.map((method, i) => (
                  <Badge key={i} variant="outline">{method}</Badge>
                ))}
              </div>
            </div>

            <Separator />

            {/* Mitigation Steps */}
            <div>
              <h4 className="font-semibold mb-2 flex items-center gap-2">
                <Shield className="h-4 w-4" /> Mitigation Steps
              </h4>
              <ul className="list-disc list-inside space-y-1 text-sm">
                {result.mitigationSteps.map((step, i) => (
                  <li key={i} className="text-muted-foreground">{step}</li>
                ))}
              </ul>
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  );
}

// Kernel Simulation Component
function KernelSimulation() {
  const [selectedTechnique, setSelectedTechnique] = useState<string>('all');
  const [result, setResult] = useState<SimulationResult | null>(null);
  const [loading, setLoading] = useState(false);

  const techniques = [
    { id: 'all', name: 'All Techniques', icon: Cpu },
    { id: 'lkm_structure', name: 'LKM Structure', icon: FileCode },
    { id: 'syscall_hooking', name: 'Syscall Hooking', icon: Terminal },
    { id: 'kcore_manipulation', name: '/proc/kcore Abuse', icon: Database },
    { id: 'tty_sniffer', name: 'TTY Sniffer', icon: Radio },
    { id: 'network_backdoor', name: 'Network Backdoor', icon: Network },
    { id: 'inline_hooking', name: 'Inline Hooking', icon: Zap }
  ];

  const runSimulation = async () => {
    setLoading(true);
    const data = await callAPI('/simulate/kernel', {
      method: 'POST',
      body: JSON.stringify({ technique: selectedTechnique })
    });
    setResult(data);
    setLoading(false);
  };

  return (
    <div className="space-y-6">
      <div className="bg-red-50 dark:bg-red-950 border border-red-200 dark:border-red-800 rounded-lg p-4 flex items-start gap-3">
        <AlertTriangle className="h-5 w-5 text-red-600 mt-0.5" />
        <div className="text-sm text-red-700 dark:text-red-300">
          <strong>Warning:</strong> Kernel rootkits operate at the highest privilege level and can compromise entire systems.
          These simulations are for educational purposes only.
        </div>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-7 gap-3">
        {techniques.map((tech) => (
          <Button
            key={tech.id}
            variant={selectedTechnique === tech.id ? 'default' : 'outline'}
            size="sm"
            onClick={() => setSelectedTechnique(tech.id)}
            className="flex items-center gap-2"
          >
            <tech.icon className="h-4 w-4" />
            <span className="text-xs">{tech.name}</span>
          </Button>
        ))}
      </div>

      <div className="flex gap-4">
        <Button onClick={runSimulation} disabled={loading} variant="destructive" className="flex items-center gap-2">
          <Cpu className="h-4 w-4" />
          {loading ? 'Simulating...' : 'Run Kernel Simulation'}
        </Button>
        {result && (
          <Badge className={getSeverityColor(result.severity)}>
            {result.severity.toUpperCase()}
          </Badge>
        )}
      </div>

      {result && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Cpu className="h-5 w-5" />
              {result.technique}
            </CardTitle>
            <CardDescription>{result.description}</CardDescription>
          </CardHeader>
          <CardContent className="space-y-6">
            <div>
              <h4 className="font-semibold mb-2 flex items-center gap-2">
                <FileCode className="h-4 w-4" /> Technical Details
              </h4>
              <ScrollArea className="h-72 rounded-md border p-4 bg-slate-950 text-green-400 font-mono text-xs">
                <pre>{JSON.stringify(result.details, null, 2)}</pre>
              </ScrollArea>
            </div>

            <Separator />

            <div className="grid md:grid-cols-2 gap-4">
              <div>
                <h4 className="font-semibold mb-2 flex items-center gap-2">
                  <Search className="h-4 w-4" /> Detection Methods
                </h4>
                <div className="flex flex-wrap gap-2">
                  {result.detectionMethods.map((method, i) => (
                    <Badge key={i} variant="outline" className="text-xs">{method}</Badge>
                  ))}
                </div>
              </div>

              <div>
                <h4 className="font-semibold mb-2 flex items-center gap-2">
                  <Shield className="h-4 w-4" /> Mitigation Steps
                </h4>
                <ul className="list-disc list-inside space-y-1 text-sm">
                  {result.mitigationSteps.slice(0, 5).map((step, i) => (
                    <li key={i} className="text-muted-foreground">{step}</li>
                  ))}
                </ul>
              </div>
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  );
}

// Detection Scanner Component
function DetectionScanner() {
  const [scanResult, setScanResult] = useState<ScanResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [scanType, setScanType] = useState<'quick' | 'standard' | 'deep'>('standard');

  const runScan = async () => {
    setLoading(true);
    const data = await callAPI('/detect/scan', {
      method: 'POST',
      body: JSON.stringify({ quick: scanType === 'quick', deep: scanType === 'deep' })
    });
    setScanResult(data);
    setLoading(false);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap gap-4 items-center">
        <div className="flex gap-2">
          {(['quick', 'standard', 'deep'] as const).map((type) => (
            <Button
              key={type}
              variant={scanType === type ? 'default' : 'outline'}
              size="sm"
              onClick={() => setScanType(type)}
            >
              {type.charAt(0).toUpperCase() + type.slice(1)} Scan
            </Button>
          ))}
        </div>
        <Button onClick={runScan} disabled={loading} className="flex items-center gap-2">
          <Search className="h-4 w-4" />
          {loading ? 'Scanning...' : `Run ${scanType.charAt(0).toUpperCase() + scanType.slice(1)} Scan`}
        </Button>
      </div>

      {scanResult && (
        <>
          {/* Summary Cards */}
          <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
            <Card>
              <CardContent className="pt-4 text-center">
                <p className="text-2xl font-bold">{scanResult.summary.totalChecks}</p>
                <p className="text-xs text-muted-foreground">Total Checks</p>
              </CardContent>
            </Card>
            <Card className="border-green-200 bg-green-50">
              <CardContent className="pt-4 text-center">
                <p className="text-2xl font-bold text-green-600">{scanResult.summary.passed}</p>
                <p className="text-xs text-muted-foreground">Passed</p>
              </CardContent>
            </Card>
            <Card className="border-yellow-200 bg-yellow-50">
              <CardContent className="pt-4 text-center">
                <p className="text-2xl font-bold text-yellow-600">{scanResult.summary.warnings}</p>
                <p className="text-xs text-muted-foreground">Warnings</p>
              </CardContent>
            </Card>
            <Card className="border-red-200 bg-red-50">
              <CardContent className="pt-4 text-center">
                <p className="text-2xl font-bold text-red-600">{scanResult.summary.critical}</p>
                <p className="text-xs text-muted-foreground">Critical</p>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-4 text-center">
                <p className={`text-2xl font-bold ${getRiskScoreColor(scanResult.summary.riskScore)}`}>
                  {scanResult.summary.riskScore}
                </p>
                <p className="text-xs text-muted-foreground">Risk Score</p>
              </CardContent>
            </Card>
          </div>

          {/* Detailed Results */}
          <Card>
            <CardHeader>
              <CardTitle>Scan Results</CardTitle>
              <CardDescription>ID: {scanResult.scanId} • Type: {scanResult.scanType}</CardDescription>
            </CardHeader>
            <CardContent>
              <ScrollArea className="h-[400px]">
                <div className="space-y-2">
                  {scanResult.results.map((check) => (
                    <div
                      key={check.id}
                      className={`p-3 rounded-lg border ${getStatusColor(check.status)} flex justify-between items-start`}
                    >
                      <div>
                        <p className="font-medium text-sm">{check.name}</p>
                        <p className="text-xs opacity-75">{check.details}</p>
                        <Badge variant="secondary" className="mt-1 text-xs">{check.category}</Badge>
                      </div>
                      <Badge className={`${getStatusColor(check.status)} capitalize`}>
                        {check.status}
                      </Badge>
                    </div>
                  ))}
                </div>
              </ScrollArea>
            </CardContent>
          </Card>

          {/* Recommendations */}
          {scanResult.recommendations.length > 0 && (
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <AlertTriangle className="h-5 w-5" /> Recommendations
                </CardTitle>
              </CardHeader>
              <CardContent>
                <ul className="space-y-2">
                  {scanResult.recommendations.map((rec, i) => (
                    <li key={i} className="flex items-start gap-2 text-sm">
                      <span className="text-primary mt-1">•</span>
                      <span>{rec}</span>
                    </li>
                  ))}
                </ul>
              </CardContent>
            </Card>
          )}
        </>
      )}
    </div>
  );
}

// Rootkit Database Component
function RootkitDatabase() {
  const [rootkits, setRootkits] = useState<RootkitEntry[]>([]);
  const [filter, setFilter] = useState<'all' | 'linux' | 'windows'>('all');
  const [loading, setLoading] = useState(true);

  const loadRootkits = async () => {
    setLoading(true);
    const data = await callAPI(`/database/rootkits?platform=${filter}`);
    setRootkits(data?.rootkits || []);
    setLoading(false);
  };

  useEffect(() => {
    loadRootkits();
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filter]);

  return (
    <div className="space-y-4">
      <div className="flex gap-2">
        {(['all', 'linux', 'windows'] as const).map((platform) => (
          <Button
            key={platform}
            variant={filter === platform ? 'default' : 'outline'}
            size="sm"
            onClick={() => setFilter(platform)}
          >
            {platform === 'all' ? 'All Platforms' : platform.charAt(0).toUpperCase() + platform.slice(1)}
          </Button>
        ))}
      </div>

      {loading ? (
        <div className="text-center py-8 text-muted-foreground">Loading database...</div>
      ) : (
        <div className="grid md:grid-cols-2 gap-4">
          {rootkits.map((rootkit) => (
            <Card key={rootkit.name} className="overflow-hidden">
              <CardHeader className="pb-3">
                <div className="flex justify-between items-start">
                  <div>
                    <CardTitle className="text-lg">{rootkit.name}</CardTitle>
                    <CardDescription>{rootkit.year}{rootkit.author ? ` by ${rootkit.author}` : ''}</CardDescription>
                  </div>
                  <div className="flex gap-2">
                    <Badge variant="outline" className="capitalize">{rootkit.type}</Badge>
                    <Badge className={getSeverityColor(rootkit.severity)}>
                      {rootkit.severity.toUpperCase()}
                    </Badge>
                  </div>
                </div>
              </CardHeader>
              <CardContent className="space-y-4">
                <p className="text-sm">{rootkit.description}</p>
                
                <div>
                  <p className="text-xs font-semibold mb-1 text-muted-foreground uppercase tracking-wide">Techniques</p>
                  <div className="flex flex-wrap gap-1">
                    {rootkit.techniques.map((t, i) => (
                      <Badge key={i} variant="secondary" className="text-xs">{t}</Badge>
                    ))}
                  </div>
                </div>

                <div>
                  <p className="text-xs font-semibold mb-1 text-muted-foreground uppercase tracking-wide">Detection Methods</p>
                  <div className="flex flex-wrap gap-1">
                    {rootkit.detectionMethods.map((d, i) => (
                      <Badge key={i} variant="outline" className="text-xs">{d}</Badge>
                    ))}
                  </div>
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}

// IOCs Component
function IndicatorsTab() {
  const [iocs, setIocs] = useState<IOC[]>([]);
  const [filter, setFilter] = useState<string>('all');
  const [loading, setLoading] = useState(true);

  const loadIOCs = async () => {
    setLoading(true);
    const data = await callAPI(`/indicators/iocs?type=${filter !== 'all' ? filter : ''}`);
    setIocs(data?.iocs || []);
    setLoading(false);
  };

  useEffect(() => {
    loadIOCs();
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filter]);

  const iocTypes = ['all', 'file_hash', 'registry_key', 'network_indicator', 'process_name', 'library_path', 'syscall_pattern'];

  const getTypeIcon = (type: string) => {
    switch (type) {
      case 'file_hash': return <FileCode className="h-4 w-4" />;
      case 'registry_key': return <Database className="h-4 w-4" />;
      case 'network_indicator': return <Network className="h-4 w-4" />;
      case 'process_name': return <Activity className="h-4 w-4" />;
      case 'library_path': return <FolderLock className="h-4 w-4" />;
      case 'syscall_pattern': return <Terminal className="h-4 w-4" />;
      default: return <AlertTriangle className="h-4 w-4" />;
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap gap-2">
        {iocTypes.map((type) => (
          <Button
            key={type}
            variant={filter === type ? 'default' : 'outline'}
            size="sm"
            onClick={() => setFilter(type)}
            className="capitalize"
          >
            {type.replace('_', ' ')}
          </Button>
        ))}
      </div>

      {loading ? (
        <div className="text-center py-8 text-muted-foreground">Loading indicators...</div>
      ) : (
        <div className="space-y-3">
          {iocs.map((ioc) => (
            <Card key={ioc.id}>
              <CardContent className="py-4">
                <div className="flex items-start gap-4">
                  <div className="p-2 rounded-lg bg-primary/10 text-primary">
                    {getTypeIcon(ioc.type)}
                  </div>
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2 mb-1">
                      <Badge variant="outline" className="text-xs capitalize">{ioc.type.replace('_', ' ')}</Badge>
                      <Badge className={`${getSeverityColor(ioc.confidence)} text-xs`}>
                        {ioc.confidence}
                      </Badge>
                    </div>
                    <p className="font-mono text-sm bg-slate-100 dark:bg-slate-900 p-2 rounded break-all">
                      {ioc.value}
                    </p>
                    <p className="text-sm text-muted-foreground mt-2">{ioc.description}</p>
                    <div className="flex flex-wrap gap-1 mt-2">
                      <span className="text-xs text-muted-foreground">Source:</span>
                      <Badge variant="secondary" className="text-xs">{ioc.source}</Badge>
                      {ioc.relatedRootkits.map((r, i) => (
                        <Badge key={i} variant="outline" className="text-xs">{r}</Badge>
                      ))}
                    </div>
                    <div className="flex flex-wrap gap-1 mt-1">
                      {ioc.detectionTools.map((tool, i) => (
                        <span key={i} className="text-xs px-1 py-0.5 bg-slate-100 dark:bg-slate-800 rounded">
                          {tool}
                        </span>
                      ))}
                    </div>
                  </div>
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}

// Main Dashboard Component
export function RootkitDashboard() {
  const [activeTab, setActiveTab] = useState('userland');

  return (
    <div className="min-h-screen bg-background p-4 md:p-6">
      <div className="max-w-7xl mx-auto space-y-6">
        {/* Header */}
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <h1 className="text-3xl font-bold flex items-center gap-3">
              <Shield className="h-8 w-8 text-primary" />
              Rootkit Simulator
            </h1>
            <p className="text-muted-foreground mt-1">
              SECURITI Enterprise Security Audit Platform — Educational Tool
            </p>
          </div>
          <Badge variant="outline" className="self-start md:self-auto px-4 py-2">
            <Lock className="h-4 w-4 mr-2" />
            Authorized Use Only
          </Badge>
        </div>

        {/* Main Tabs */}
        <Tabs value={activeTab} onValueChange={setActiveTab}>
          <TabsList className="grid grid-cols-2 md:grid-cols-5 lg:w-full">
            <TabsTrigger value="userland" className="flex items-center gap-2">
              <Terminal className="h-4 w-4 hidden sm:inline" />
              Userland
            </TabsTrigger>
            <TabsTrigger value="kernel" className="flex items-center gap-2">
              <Cpu className="h-4 w-4 hidden sm:inline" />
              Kernel
            </TabsTrigger>
            <TabsTrigger value="detection" className="flex items-center gap-2">
              <Search className="h-4 w-4 hidden sm:inline" />
              Detection
            </TabsTrigger>
            <TabsTrigger value="database" className="flex items-center gap-2">
              <Database className="h-4 w-4 hidden sm:inline" />
              Database
            </TabsTrigger>
            <TabsTrigger value="indicators" className="flex items-center gap-2">
              <AlertTriangle className="h-4 w-4 hidden sm:inline" />
              IOCs
            </TabsTrigger>
          </TabsList>

          <TabsContent value="userland" className="mt-6">
            <Card>
              <CardHeader>
                <CardTitle>Userland Rootkit Simulation</CardTitle>
                <CardDescription>
                  Simulate user-space rootkit techniques including library hijacking, PATH manipulation, and process hiding.
                </CardDescription>
              </CardHeader>
              <CardContent>
                <UserlandSimulation />
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="kernel" className="mt-6">
            <Card>
              <CardHeader>
                <CardTitle>Kernel Rootkit Simulation</CardTitle>
                <CardDescription>
                  Explore kernel-level rootkit techniques including LKM structure analysis, syscall hooking, and inline function patching.
                </CardDescription>
              </CardHeader>
              <CardContent>
                <KernelSimulation />
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="detection" className="mt-6">
            <Card>
              <CardHeader>
                <CardTitle>Detection Scanner</CardTitle>
                <CardDescription>
                  Run comprehensive rootkit detection scans using rkhunter-style and chkrootkit simulation techniques.
                </CardDescription>
              </CardHeader>
              <CardContent>
                <DetectionScanner />
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="database" className="mt-6">
            <Card>
              <CardHeader>
                <CardTitle>Famous Rootkit Database</CardTitle>
                <CardDescription>
                  Browse known rootkits with their techniques, detection methods, and severity ratings.
                </CardDescription>
              </CardHeader>
              <CardContent>
                <RootkitDatabase />
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="indicators" className="mt-6">
            <Card>
              <CardHeader>
                <CardTitle>Indicators of Compromise (IOCs)</CardTitle>
                <CardDescription>
                  View known IOCs for rootkit detection including file hashes, network indicators, and behavioral patterns.
                </CardDescription>
              </CardHeader>
              <CardContent>
                <IndicatorsTab />
              </CardContent>
            </Card>
          </TabsContent>
        </Tabs>

        {/* Footer */}
        <footer className="text-center py-4 text-sm text-muted-foreground border-t mt-8">
          <p>🔒 Rootkit Simulator v1.0 — For authorized security testing only</p>
          <p className="mt-1">SECURITI Enterprise Security Audit Platform</p>
        </footer>
      </div>
    </div>
  );
}

export default RootkitDashboard;
