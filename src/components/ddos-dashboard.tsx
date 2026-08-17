'use client';

import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Progress } from '@/components/ui/progress';
import { Separator } from '@/components/ui/separator';
import { ScrollArea } from '@/components/ui/scroll-area';
import {
  Shield,
  Zap,
  Activity,
  AlertTriangle,
  CheckCircle,
  Server,
  Globe,
  Network,
  BarChart3,
  Target,
  Lock,
  Unlock,
  ArrowRight,
  Play,
  FileText,
  Database,
  Radio,
  Waves,
  Bug,
  Sword,
  Eye,
  Settings,
  Clock,
  TrendingUp,
  TrendingDown,
  Cpu,
  HardDrive,
  Wifi
} from 'lucide-react';

const DDOS_PORT = 3127;

// Types
interface AttackVector {
  id: string;
  name: string;
  layer: number;
  category: string;
  difficulty: string;
  maxBandwidth: string;
  amplificationFactor?: number | null;
}

interface SimulationResult {
  testId: string;
  timestamp: string;
  target: string;
  attackType: string;
  intensity: string;
  duration: number;
  metrics: {
    peakPps: number;
    avgPps: number;
    bandwidthGbps: number;
    totalPackets: number;
    concurrentConnections: number;
    successRate: number;
    errorRate: number;
  };
  impact: {
    availability: number;
    latencyIncrease: number;
    cpuImpact: number;
    memoryImpact: number;
  };
  findings: Array<{ type: string; message: string }>;
  recommendations: string[];
}

interface CaseStudy {
  id: string;
  name: string;
  year: number;
  target: string;
  attackType: string;
  peakBandwidth: string;
  duration: string;
}

// Layer 3/4 Attack Data
const layer34Attacks = [
  { id: 'udp-flood', name: 'UDP Flood', icon: Radio, description: 'Flood with UDP packets to random ports', color: 'bg-orange-500' },
  { id: 'syn-flood', name: 'SYN Flood', icon: Network, description: 'Exhaust connection table with half-open connections', color: 'bg-red-500' },
  { id: 'icmp-flood', name: 'ICMP/Ping Flood', icon: Activity, description: 'Overwhelm with echo requests', color: 'bg-yellow-500' },
  { id: 'ack-flood', name: 'ACK Flood', icon: Zap, description: 'Flood stateful devices with ACK packets', color: 'bg-purple-500' },
  { id: 'rst-flood', name: 'RST Flood', icon: Shield, description: 'Terminate legitimate connections', color: 'bg-pink-500' },
  { id: 'push-ack-flood', name: 'PUSH+ACK Flood', icon: TrendingUp, description: 'Force immediate data processing', color: 'bg-indigo-500' },
  { id: 'fragmentation', name: 'IP Fragmentation', icon: FileText, description: 'Crash systems with malformed fragments', color: 'bg-gray-500' },
  { id: 'smurf', name: 'Smurf Attack', icon: Globe, description: 'ICMP broadcast amplification', color: 'bg-blue-500' },
  { id: 'fraggle', name: 'Fraggle Attack', icon: Wifi, description: 'UDP broadcast amplification', color: 'bg-teal-500' }
];

// Layer 7 Attack Data
const layer7Attacks = [
  { id: 'http-get-flood', name: 'HTTP GET Flood', icon: Globe, description: 'Exhaust server with GET requests', color: 'bg-green-500' },
  { id: 'http-post-flood', name: 'HTTP POST Flood', icon: Database, description: 'Overload with write operations', color: 'bg-emerald-500' },
  { id: 'slowloris', name: 'Slowloris', icon: Clock, description: 'Slow header exhaustion attack', color: 'bg-amber-500' },
  { id: 'rudy', name: 'RUDY (Slow POST)', icon: HardDrive, description: 'Slow body transmission attack', color: 'bg-lime-500' },
  { id: 'http2-rapid-reset', name: 'HTTP/2 Rapid Reset', icon: Zap, description: 'Exploit HTTP/2 cancellation', color: 'bg-cyan-500' },
  { id: 'dns-query-flood', name: 'DNS Query Flood', icon: Server, description: 'Random subdomain water torture', color: 'bg-violet-500' },
  { id: 'hashdos', name: 'HashDoS', icon: Cpu, description: 'Hash collision CPU exhaustion', color: 'bg-rose-500' }
];

// Amplification Attack Data
const amplificationAttacks = [
  { id: 'dns-amp', name: 'DNS Amplification', factor: '~70x', color: 'bg-red-500', risk: 'High' },
  { id: 'ntp-amp', name: 'NTP Amplification', factor: '~556x', color: 'bg-orange-500', risk: 'Very High' },
  { id: 'snmp-amp', name: 'SNMP Amplification', factor: '~650x', color: 'bg-yellow-500', risk: 'High' },
  { id: 'memcached-amp', name: 'Memcached Amplification', factor: '~51,000x!', color: 'bg-red-600', risk: 'EXTREME' },
  { id: 'ssdp-amp', name: 'SSDP Amplification', factor: '~30x', color: 'bg-blue-500', risk: 'Medium' }
];

// Case Studies Data
const caseStudiesData = [
  { id: 'github-2018', name: 'GitHub DDoS (2018)', year: 2018, bandwidth: '1.35 Tbps', type: 'Memcached Amp', icon: '🐙' },
  { id: 'dyn-2016', name: 'Dyn DNS Attack (2016)', year: 2016, bandwidth: '1.2 Tbps', type: 'Mirai Botnet', icon: '🌐' },
  { id: 'aws-2020', name: 'AWS DDoS (2020)', year: 2020, bandwidth: '2.3 Tbps', type: 'CLDAP Amp', icon: '☁️' },
  { id: 'cloudflare-2021', name: 'Cloudflare Attack (2021)', year: 2021, bandwidth: '17.2M rps', type: 'VoIP Amp', icon: '🛡️' },
  { id: 'spamhaus-2013', name: 'Spamhaus Attack (2013)', year: 2013, bandwidth: '300 Gbps', type: 'DNS Amp', icon: '📧' },
  { id: 'krebs-2016', name: 'KrebsOnSecurity (2016)', year: 2016, bandwidth: '620 Gbps', type: 'Mirai Botnet', icon: '🔍' }
];

export default function DDosDashboard() {
  const [activeTab, setActiveTab] = useState('overview');
  const [target, setTarget] = useState('');
  const [intensity, setIntensity] = useState('medium');
  const [duration, setDuration] = useState(60);
  const [isSimulating, setIsSimulating] = useState(false);
  const [currentResult, setCurrentResult] = useState<SimulationResult | null>(null);
  const [attackVectors, setAttackVectors] = useState<AttackVector[]>([]);
  const [selectedAttack, setSelectedAttack] = useState<string>('');
  const [caseStudies, setCaseStudies] = useState<CaseStudy[]>([]);
  const [selectedCaseStudy, setSelectedCaseStudy] = useState<CaseStudy | null>(null);
  const [analysisResult, setAnalysisResult] = useState<any>(null);
  const [mitigationConfig, setMitigationConfig] = useState<any>(null);
  const [httpMethod, setHttpMethod] = useState('GET');
  const [history, setHistory] = useState<SimulationResult[]>([]);

  // Fetch attack vectors on mount
  useEffect(() => {
    fetchVectors();
    fetchCaseStudies();
    fetchTestHistory();
  }, []);

  const fetchVectors = async () => {
    try {
      const res = await fetch(`/api/vectors/list?XTransformPort=${DDOS_PORT}`);
      if (res.ok) {
        const data = await res.json();
        setAttackVectors(data.vectors || []);
      }
    } catch (error) {
      console.error('Failed to fetch vectors:', error);
    }
  };

  const fetchCaseStudies = async () => {
    try {
      const res = await fetch(`/api/history/cases?XTransformPort=${DDOS_PORT}`);
      if (res.ok) {
        const data = await res.json();
        setCaseStudies(data.cases || []);
      }
    } catch (error) {
      console.error('Failed to fetch cases:', error);
    }
  };

  const fetchTestHistory = async () => {
    try {
      const res = await fetch(`/api/history/tests?limit=10&XTransformPort=${DDOS_PORT}`);
      if (res.ok) {
        const data = await res.json();
        setHistory(data.tests || []);
      }
    } catch (error) {
      console.error('Failed to fetch history:', error);
    }
  };

  const runSimulation = useCallback(async (endpoint: string, payload: any) => {
    setIsSimulating(true);
    setCurrentResult(null);
    
    try {
      const res = await fetch(`${endpoint}?XTransformPort=${DDOS_PORT}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      
      if (res.ok) {
        const result = await res.json();
        setCurrentResult(result);
        // Refresh history
        setTimeout(fetchTestHistory, 500);
      }
    } catch (error) {
      console.error('Simulation failed:', error);
    } finally {
      setIsSimulating(false);
    }
  }, []);

  const runUdpFlood = () => runSimulation('/api/simulate/udp-flood', { target, intensity, duration });
  const runSynFlood = () => runSimulation('/api/simulate/syn-flood', { target, intensity, duration });
  const runHttpFlood = () => runSimulation('/api/simulate/http-flood', { target, intensity, duration, method: httpMethod });
  const runSlowloris = () => runSimulation('/api/simulate/slowloris', { target, intensity, duration });
  
  const runAmplification = (type: string) => {
    const endpoints: Record<string, string> = {
      dns: '/api/amplification/dns',
      ntp: '/api/amplification/ntp',
      snmp: '/api/amplification/snmp',
      memcached: '/api/amplification/memcached'
    };
    runSimulation(endpoints[type] || endpoints.dns, { target, intensity, duration });
  };

  const analyzeTarget = async () => {
    if (!target) return;
    
    try {
      const res = await fetch(`/api/analyze/target?XTransformPort=${DDOS_PORT}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target })
      });
      
      if (res.ok) {
        const data = await res.json();
        setAnalysisResult(data);
      }
    } catch (error) {
      console.error('Analysis failed:', error);
    }
  };

  const getMitigationConfig = async (riskLevel: string = 'medium') => {
    try {
      const res = await fetch(`/api/mitigate/configure?XTransformPort=${DDOS_PORT}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ riskLevel })
      });
      
      if (res.ok) {
        const data = await res.json();
        setMitigationConfig(data);
      }
    } catch (error) {
      console.error('Failed to get mitigation config:', error);
    }
  };

  const getCaseStudyDetails = async (caseId: string) => {
    try {
      const res = await fetch(`/api/history/cases/${caseId}?XTransformPort=${DDOS_PORT}`);
      if (res.ok) {
        const data = await res.json();
        setSelectedCaseStudy(data);
      }
    } catch (error) {
      console.error('Failed to get case study:', error);
    }
  };

  const getRiskColor = (score: number) => {
    if (score > 70) return 'text-red-500 bg-red-50 border-red-200';
    if (score > 50) return 'text-yellow-500 bg-yellow-50 border-yellow-200';
    return 'text-green-500 bg-green-50 border-green-200';
  };

  const getAvailabilityColor = (availability: number) => {
    if (availability < 30) return 'text-red-500';
    if (availability < 60) return 'text-yellow-500';
    return 'text-green-500';
  };

  return (
    <div className="space-y-6 p-4 md:p-6">
      {/* Header */}
      <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
        <div>
          <h1 className="text-3xl font-bold tracking-tight flex items-center gap-3">
            <Shield className="h-8 w-8 text-primary" />
            DDoS Stress Tester
          </h1>
          <p className="text-muted-foreground mt-1">
            Infrastructure Resilience Testing & Attack Simulation Platform
          </p>
        </div>
        <Badge variant="outline" className="px-4 py-2 text-sm">
          <Activity className="w-4 h-4 mr-2 animate-pulse" />
          Port {DDOS_PORT} • Simulation Mode
        </Badge>
      </div>

      {/* Configuration Panel */}
      <Card>
        <CardHeader className="pb-4">
          <CardTitle className="text-lg">Simulation Parameters</CardTitle>
          <CardDescription>Configure your stress test parameters</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            <div className="space-y-2">
              <Label htmlFor="target">Target</Label>
              <Input
                id="target"
                placeholder="target.example.com or IP"
                value={target}
                onChange={(e) => setTarget(e.target.value)}
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="intensity">Intensity</Label>
              <Select value={intensity} onValueChange={setIntensity}>
                <SelectTrigger id="intensity">
                  <SelectValue placeholder="Select intensity" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="low">Low (Testing)</SelectItem>
                  <SelectItem value="medium">Medium (Moderate)</SelectItem>
                  <SelectItem value="high">High (Stress)</SelectItem>
                  <SelectItem value="extreme">Extreme (Peak)</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-2">
              <Label htmlFor="duration">Duration (seconds)</Label>
              <Input
                id="duration"
                type="number"
                min="10"
                max="300"
                value={duration}
                onChange={(e) => setDuration(Number(e.target.value))}
              />
            </div>
            <div className="space-y-2">
              <Label>HTTP Method (for L7)</Label>
              <Select value={httpMethod} onValueChange={setHttpMethod}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="GET">GET Request</SelectItem>
                  <SelectItem value="POST">POST Request</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Main Tabs */}
      <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-4">
        <TabsList className="grid grid-cols-3 lg:grid-cols-6 w-full h-auto">
          <TabsTrigger value="l34" className="text-xs sm:text-sm">
            <Network className="w-4 h-4 mr-1 hidden sm:inline" />L3/L4
          </TabsTrigger>
          <TabsTrigger value="l7" className="text-xs sm:text-sm">
            <Globe className="w-4 h-4 mr-1 hidden sm:inline" />L7
          </TabsTrigger>
          <TabsTrigger value="amplification" className="text-xs sm:text-sm">
            <Waves className="w-4 h-4 mr-1 hidden sm:inline" />Amp
          </TabsTrigger>
          <TabsTrigger value="analysis" className="text-xs sm:text-sm">
            <Eye className="w-4 h-4 mr-1 hidden sm:inline" />Analysis
          </TabsTrigger>
          <TabsTrigger value="mitigation" className="text-xs sm:text-sm">
            <Lock className="w-4 h-4 mr-1 hidden sm:inline" />Mitigate
          </TabsTrigger>
          <TabsTrigger value="history" className="text-xs sm:text-sm">
            <FileText className="w-4 h-4 mr-1 hidden sm:inline" />History
          </TabsTrigger>
        </TabsList>

        {/* ==================== LAYER 3/4 ATTACKS TAB ==================== */}
        <TabsContent value="l34" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 xl:grid-cols-3 gap-4">
            {layer34Attacks.map((attack) => (
              <Card key={attack.id} className="hover:shadow-md transition-shadow">
                <CardHeader className="pb-3">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-3">
                      <div className={`p-2 rounded-lg ${attack.color}`}>
                        <attack.icon className="w-5 h-5 text-white" />
                      </div>
                      <CardTitle className="text-base">{attack.name}</CardTitle>
                    </div>
                    <Badge variant="outline" className="text-xs">L{attack.id.includes('fraggle') || attack.id.includes('smurf') ? '3' : '4'}</Badge>
                  </div>
                  <CardDescription className="text-xs">{attack.description}</CardDescription>
                </CardHeader>
                <CardContent>
                  <Button 
                    size="sm" 
                    className="w-full"
                    onClick={() => {
                      setSelectedAttack(attack.id);
                      if (attack.id === 'udp-flood') runUdpFlood();
                      else if (attack.id === 'syn-flood') runSynFlood();
                    }}
                    disabled={isSimulating || !target}
                  >
                    <Play className="w-4 h-4 mr-2" />
                    Simulate
                  </Button>
                </CardContent>
              </Card>
            ))}
          </div>
          
          {/* Quick Actions Row */}
          <Card>
            <CardHeader>
              <CardTitle className="text-lg">Quick Launch</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="flex flex-wrap gap-3">
                <Button onClick={runUdpFlood} disabled={isSimulating || !target} variant="destructive">
                  <Radio className="w-4 h-4 mr-2" /> UDP Flood
                </Button>
                <Button onClick={runSynFlood} disabled={isSimulating || !target} variant="destructive">
                  <Network className="w-4 h-4 mr-2" /> SYN Flood
                </Button>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* ==================== LAYER 7 ATTACKS TAB ==================== */}
        <TabsContent value="l7" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 xl:grid-cols-3 gap-4">
            {layer7Attacks.map((attack) => (
              <Card key={attack.id} className="hover:shadow-md transition-shadow">
                <CardHeader className="pb-3">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-3">
                      <div className={`p-2 rounded-lg ${attack.color}`}>
                        <attack.icon className="w-5 h-5 text-white" />
                      </div>
                      <CardTitle className="text-base">{attack.name}</CardTitle>
                    </div>
                    <Badge variant="secondary" className="text-xs">L7</Badge>
                  </div>
                  <CardDescription className="text-xs">{attack.description}</CardDescription>
                </CardHeader>
                <CardContent>
                  <Button 
                    size="sm" 
                    className="w-full"
                    variant={attack.id === 'slowloris' || attack.id === 'rudy' || attack.id === 'hashdos' ? 'default' : 'destructive'}
                    onClick={() => {
                      if (attack.id.includes('http')) runHttpFlood();
                      else if (attack.id === 'slowloris') runSlowloris();
                      else runSimulation('/api/simulate', { target, intensity, duration, attackType: attack.id });
                    }}
                    disabled={isSimulating || !target}
                  >
                    <Play className="w-4 h-4 mr-2" />
                    Simulate
                  </Button>
                </CardContent>
              </Card>
            ))}
          </div>

          {/* HTTP Flood Config */}
          <Card>
            <CardHeader>
              <CardTitle className="text-lg">HTTP Flood Configuration</CardTitle>
              <CardDescription>Configure application-layer flood parameters</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div className="space-y-2">
                  <Label>Target URL Path</Label>
                  <Input placeholder="/api/search or /login" defaultValue="/" />
                </div>
                <div className="space-y-2">
                  <Label>User-Agent</Label>
                  <Select defaultValue="random">
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="random">Random Rotate</SelectItem>
                      <SelectItem value="chrome">Chrome Latest</SelectItem>
                      <SelectItem value="bot">Bot Signature</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-2">
                  <Label>Request Headers</Label>
                  <Input placeholder="Custom headers (JSON)" />
                </div>
              </div>
              <div className="flex gap-3">
                <Button onClick={runHttpFlood} disabled={isSimulating || !target} size="lg">
                  <Globe className="w-5 h-5 mr-2" /> Run HTTP {httpMethod} Flood
                </Button>
                <Button onClick={runSlowloris} disabled={isSimulating || !target} variant="outline" size="lg">
                  <Clock className="w-5 h-5 mr-2" /> Run Slowloris
                </Button>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* ==================== AMPLIFICATION TAB ==================== */}
        <TabsContent value="amplification" className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5 gap-4">
            {amplificationAttacks.map((amp) => (
              <Card key={amp.id} className={`border-l-4 ${amp.risk === 'EXTREME' ? 'border-l-red-600' : amp.risk === 'Very High' ? 'border-l-orange-500' : 'border-l-yellow-500'}`}>
                <CardHeader className="pb-2">
                  <div className="flex items-center justify-between">
                    <Badge variant={amp.risk === 'EXTREME' ? 'destructive' : amp.risk === 'Very High' ? 'destructive' : 'secondary'} className="text-xs">
                      {amp.risk}
                    </Badge>
                  </div>
                  <CardTitle className="text-base mt-2">{amp.name}</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="text-center mb-4">
                    <div className="text-3xl font-bold text-primary">{amp.factor}</div>
                    <div className="text-xs text-muted-foreground">Amplification Factor</div>
                  </div>
                  <Button 
                    size="sm" 
                    className="w-full"
                    variant={amp.risk === 'EXTREME' ? 'destructive' : 'default'}
                    onClick={() => runAmplification(amp.id.split('-')[0])}
                    disabled={isSimulating || !target}
                  >
                    <Waves className="w-4 h-4 mr-2" /> Simulate
                  </Button>
                </CardContent>
              </Card>
            ))}
          </div>

          {/* Amplification Warning */}
          <Card className="border-red-200 bg-red-50 dark:bg-red-950">
            <CardContent className="pt-6">
              <div className="flex items-start gap-4">
                <AlertTriangle className="w-6 h-6 text-red-500 mt-0.5 flex-shrink-0" />
                <div>
                  <h4 className="font-semibold text-red-800 dark:text-red-200">⚠️ EXTREME CAUTION - Amplification Attacks</h4>
                  <ul className="mt-2 text-sm text-red-700 dark:text-red-300 space-y-1">
                    <li>• Memcached amplification can generate <strong>Tbps-scale</strong> attacks (GitHub 2018: 1.35 Tbps)</li>
                    <li>• These attacks use <strong>spoofed source IPs</strong> - the victim receives amplified traffic</li>
                    <li>• This tool only performs <strong>simulations</strong> - no real traffic is generated</li>
                    <li>• Real-world execution is <strong>illegal</strong> in most jurisdictions without authorization</li>
                  </ul>
                </div>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* ==================== ANALYSIS TAB ==================== */}
        <TabsContent value="analysis" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Target Analysis */}
            <Card>
              <CardHeader>
                <CardTitle className="text-lg flex items-center gap-2">
                  <Target className="w-5 h-5" /> Target Analysis
                </CardTitle>
                <CardDescription>Analyze a target for DDoS vulnerability vectors</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="flex gap-3">
                  <Input
                    placeholder="Enter target domain/IP"
                    value={target}
                    onChange={(e) => setTarget(e.target.value)}
                    onKeyDown={(e) => e.key === 'Enter' && analyzeTarget()}
                  />
                  <Button onClick={analyzeTarget} disabled={!target}>
                    <Eye className="w-4 h-4 mr-2" /> Analyze
                  </Button>
                </div>

                {analysisResult && (
                  <div className="space-y-4 mt-4">
                    <Separator />
                    
                    {/* Risk Score */}
                    <div className="flex items-center justify-between">
                      <span className="font-medium">Vulnerability Score</span>
                      <Badge className={`${getRiskColor(analysisResult.vulnerabilityScore)} text-lg px-4 py-1`}>
                        {analysisResult.vulnerabilityScore}/100
                      </Badge>
                    </div>
                    <Progress value={analysisResult.vulnerabilityScore} className="h-3" />

                    {/* Risk Level */}
                    <div className="flex items-center gap-2">
                      <Badge variant={analysisResult.riskLevel === 'CRITICAL' ? 'destructive' : analysisResult.riskLevel === 'HIGH' ? 'default' : 'secondary'}>
                        {analysisResult.riskLevel} RISK
                      </Badge>
                      <span className="text-sm text-muted-foreground">{analysisResult.summary}</span>
                    </div>

                    {/* Findings */}
                    <div className="space-y-2">
                      <h4 className="font-medium text-sm">Key Findings</h4>
                      <ScrollArea className="max-h-48">
                        <div className="space-y-2">
                          {analysisResult.findings?.critical?.map((f: any, i: number) => (
                            <div key={i} className="flex items-start gap-2 p-2 bg-red-50 dark:bg-red-950 rounded text-sm">
                              <AlertTriangle className="w-4 h-4 text-red-500 mt-0.5 flex-shrink-0" />
                              <div>
                                <span className="font-medium">{f.issue}</span>
                                <span className="text-muted-foreground ml-2">({f.likelihood})</span>
                              </div>
                            </div>
                          ))}
                          {analysisResult.findings?.high?.map((f: any, i: number) => (
                            <div key={i} className="flex items-start gap-2 p-2 bg-yellow-50 dark:bg-yellow-950 rounded text-sm">
                              <AlertTriangle className="w-4 h-4 text-yellow-500 mt-0.5 flex-shrink-0" />
                              <div>
                                <span className="font-medium">{f.issue}</span>
                                <span className="text-muted-foreground ml-2">({f.likelihood})</span>
                              </div>
                            </div>
                          ))}
                        </div>
                      </ScrollArea>
                    </div>

                    {/* Recommended Tests */}
                    <div className="space-y-2">
                      <h4 className="font-medium text-sm">Recommended Tests</h4>
                      <div className="flex flex-wrap gap-2">
                        {analysisResult.recommendedTests?.slice(0, 4).map((test: any, i: number) => (
                          <Badge key={i} variant="outline" className="cursor-pointer hover:bg-accent"
                            onClick={() => { setSelectedAttack(test.attackId); setActiveTab('l34'); }}>
                            {test.name}
                          </Badge>
                        ))}
                      </div>
                    </div>
                  </div>
                )}
              </CardContent>
            </Card>

            {/* Current Result Display */}
            <Card>
              <CardHeader>
                <CardTitle className="text-lg flex items-center gap-2">
                  <BarChart3 className="w-5 h-5" /> Simulation Results
                </CardTitle>
                <CardDescription>Latest simulation output</CardDescription>
              </CardHeader>
              <CardContent>
                {isSimulating ? (
                  <div className="flex flex-col items-center justify-center py-12 space-y-4">
                    <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-primary"></div>
                    <p className="text-muted-foreground">Running simulation...</p>
                  </div>
                ) : currentResult ? (
                  <div className="space-y-4">
                    {/* Test Info */}
                    <div className="grid grid-cols-2 gap-3 text-sm">
                      <div><span className="text-muted-foreground">Test ID:</span> <code className="text-xs">{currentResult.testId.slice(-12)}</code></div>
                      <div><span className="text-muted-foreground">Attack:</span> {currentResult.attackType}</div>
                      <div><span className="text-muted-foreground">Intensity:</span> <Badge variant="outline">{currentResult.intensity}</Badge></div>
                      <div><span className="text-muted-foreground">Duration:</span> {currentResult.duration}s</div>
                    </div>

                    <Separator />

                    {/* Metrics */}
                    <div className="space-y-3">
                      <h4 className="font-medium text-sm">Metrics</h4>
                      <div className="grid grid-cols-2 gap-3">
                        <div className="p-3 bg-muted rounded-lg">
                          <div className="text-2xl font-bold">{(currentResult.metrics.peakPps / 1000).toFixed(0)}K</div>
                          <div className="text-xs text-muted-foreground">Peak PPS</div>
                        </div>
                        <div className="p-3 bg-muted rounded-lg">
                          <div className="text-2xl font-bold">{currentResult.metrics.bandwidthGbps.toFixed(1)}</div>
                          <div className="text-xs text-muted-foreground">Bandwidth (Gbps)</div>
                        </div>
                        <div className="p-3 bg-muted rounded-lg">
                          <div className="text-2xl font-bold">{(currentResult.metrics.totalPackets / 1000000).toFixed(1)}M</div>
                          <div className="text-xs text-muted-foreground">Total Packets</div>
                        </div>
                        <div className="p-3 bg-muted rounded-lg">
                          <div className="text-2xl font-bold">{currentResult.metrics.concurrentConnections.toLocaleString()}</div>
                          <div className="text-xs text-muted-foreground">Connections</div>
                        </div>
                      </div>
                    </div>

                    <Separator />

                    {/* Impact */}
                    <div className="space-y-3">
                      <h4 className="font-medium text-sm">Impact Assessment</h4>
                      <div className="space-y-2">
                        <div className="flex items-center justify-between">
                          <span className="text-sm">Availability</span>
                          <span className={`font-bold ${getAvailabilityColor(currentResult.impact.availability)}`}>
                            {currentResult.impact.availability}%
                          </span>
                        </div>
                        <Progress value={currentResult.impact.availability} className="h-2" />
                        
                        <div className="grid grid-cols-3 gap-2 mt-3 text-center">
                          <div className="p-2 bg-muted rounded">
                            <div className="text-lg font-bold text-orange-500">+{currentResult.impact.latencyIncrease}%</div>
                            <div className="text-xs text-muted-foreground">Latency</div>
                          </div>
                          <div className="p-2 bg-muted rounded">
                            <div className="text-lg font-bold text-red-500">{currentResult.impact.cpuImpact}%</div>
                            <div className="text-xs text-muted-foreground">CPU</div>
                          </div>
                          <div className="p-2 bg-muted rounded">
                            <div className="text-lg font-bold text-yellow-500">{currentResult.impact.memoryImpact}%</div>
                            <div className="text-xs text-muted-foreground">Memory</div>
                          </div>
                        </div>
                      </div>
                    </div>

                    {/* Findings */}
                    {currentResult.findings && currentResult.findings.length > 0 && (
                      <>
                        <Separator />
                        <div className="space-y-2">
                          <h4 className="font-medium text-sm">Findings</h4>
                          {currentResult.findings.map((finding: any, i: number) => (
                            <div key={i} className={`flex items-start gap-2 p-2 rounded text-sm ${
                              finding.type === 'CRITICAL' ? 'bg-red-50 dark:bg-red-950' :
                              finding.type === 'WARNING' ? 'bg-yellow-50 dark:bg-yellow-950' :
                              'bg-blue-50 dark:bg-blue-950'
                            }`}>
                              {finding.type === 'CRITICAL' ? <AlertTriangle className="w-4 h-4 text-red-500" /> :
                               finding.type === 'WARNING' ? <AlertTriangle className="w-4 h-4 text-yellow-500" /> :
                               <CheckCircle className="w-4 h-4 text-blue-500" />}
                              <span>{finding.message}</span>
                            </div>
                          ))}
                        </div>
                      </>
                    )}

                    {/* Recommendations */}
                    {currentResult.recommendations && (
                      <>
                        <Separator />
                        <div className="space-y-2">
                          <h4 className="font-medium text-sm">Recommendations</h4>
                          <ul className="list-disc list-inside text-sm space-y-1 text-muted-foreground">
                            {currentResult.recommendations.map((rec: string, i: number) => (
                              <li key={i}>{rec}</li>
                            ))}
                          </ul>
                        </div>
                      </>
                    )}
                  </div>
                ) : (
                  <div className="flex flex-col items-center justify-center py-12 text-muted-foreground">
                    <BarChart3 className="w-12 h-12 mb-4 opacity-50" />
                    <p>No simulation results yet</p>
                    <p className="text-sm">Run a simulation to see results here</p>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* ==================== MITIGATION TAB ==================== */}
        <TabsContent value="mitigation" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {/* Risk Level Selection */}
            <Card>
              <CardHeader>
                <CardTitle className="text-lg">Generate Mitigation Plan</CardTitle>
                <CardDescription>Select risk level to get tailored recommendations</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2">
                  <Label>Risk Level</Label>
                  <Select onValueChange={(v) => getMitigationConfig(v)}>
                    <SelectTrigger>
                      <SelectValue placeholder="Select risk level" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="low">Low Risk</SelectItem>
                      <SelectItem value="medium">Medium Risk</SelectItem>
                      <SelectItem value="high">High Risk</SelectItem>
                      <SelectItem value="critical">Critical Risk</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                
                <Button onClick={() => getMitigationConfig('medium')} className="w-full">
                  <Settings className="w-4 h-4 mr-2" /> Generate Configuration
                </Button>

                {mitigationConfig && (
                  <div className="space-y-3 mt-4 pt-4 border-t">
                    <div className="flex justify-between text-sm">
                      <span>Estimated Cost:</span>
                      <span className="font-medium">{mitigationConfig.estimatedCost}</span>
                    </div>
                    <Badge variant="outline" className="w-full justify-center py-2">
                      Generated for {mitigationConfig.configurationGeneratedFor} risk
                    </Badge>
                  </div>
                )}
              </CardContent>
            </Card>

            {/* Mitigation Strategies Overview */}
            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle className="text-lg">Mitigation Strategies</CardTitle>
                <CardDescription>Defense-in-depth approach for DDoS protection</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  {[
                    { title: 'Rate Limiting', desc: 'Control request rates per IP/user', icon: TrendingDown, color: 'text-blue-500' },
                    { title: 'CDN Deployment', desc: 'Distribute and cache at edge', icon: Globe, color: 'text-green-500' },
                    { title: 'WAF Rules', desc: 'Block malicious patterns', icon: Shield, color: 'text-purple-500' },
                    { title: 'Anycast Routing', desc: 'Diffuse traffic across POPs', icon: Network, color: 'text-orange-500' },
                    { title: 'Blackhole Routing', desc: 'Sinkhole attack traffic', icon: Radio, color: 'text-red-500' },
                    { title: 'BGP FlowSpec', desc: 'Fine-grained BGP filtering', icon: Server, color: 'text-teal-500' }
                  ].map((strategy, i) => (
                    <div key={i} className="flex items-start gap-3 p-3 border rounded-lg hover:bg-accent transition-colors">
                      <strategy.icon className={`w-5 h-5 mt-0.5 ${strategy.color}`} />
                      <div>
                        <h4 className="font-medium text-sm">{strategy.title}</h4>
                        <p className="text-xs text-muted-foreground">{strategy.desc}</p>
                      </div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Detailed Configuration */}
          {mitigationConfig?.config && (
            <Card>
              <CardHeader>
                <CardTitle className="text-lg">Recommended Configuration</CardTitle>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
                  {/* Rate Limiting Config */}
                  <div className="space-y-3">
                    <h4 className="font-medium flex items-center gap-2"><TrendingDown className="w-4 h-4" /> Rate Limiting</h4>
                    <div className="space-y-2 text-sm">
                      <div className="flex justify-between"><span>Status</span><Badge>{mitigationConfig.config.rateLimiting.enabled ? 'Enabled' : 'Disabled'}</Badge></div>
                      <div className="flex justify-between"><span>Requests/sec</span><span>{mitigationConfig.config.rateLimiting.requestsPerSecond}</span></div>
                      <div className="flex justify-between"><span>Burst Size</span><span>{mitigationConfig.config.rateLimiting.burstSize}</span></div>
                    </div>
                  </div>

                  {/* CDN Config */}
                  <div className="space-y-3">
                    <h4 className="font-medium flex items-center gap-2"><Globe className="w-4 h-4" /> CDN</h4>
                    <div className="space-y-2 text-sm">
                      <div className="flex justify-between"><span>Status</span><Badge>{mitigationConfig.config.cdn.enabled ? 'Enabled' : 'Disabled'}</Badge></div>
                      <div className="flex justify-between"><span>Provider</span><span className="capitalize">{mitigationConfig.config.cdn.provider}</span></div>
                      <div className="flex justify-between"><span>Caching Rules</span><span>{mitigationConfig.config.cdn.cachingRules.length}</span></div>
                    </div>
                  </div>

                  {/* Anycast Config */}
                  <div className="space-y-3">
                    <h4 className="font-medium flex items-center gap-2"><Network className="w-4 h-4" /> Anycast</h4>
                    <div className="space-y-2 text-sm">
                      <div className="flex justify-between"><span>Status</span><Badge>{mitigationConfig.config.anycast.enabled ? 'Enabled' : 'Disabled'}</Badge></div>
                      <div className="flex justify-between"><span>POP Count</span><span>{mitigationConfig.config.anycast.popCount}+</span></div>
                    </div>
                  </div>
                </div>

                {/* Implementation Order */}
                <div className="mt-6 pt-4 border-t">
                  <h4 className="font-medium mb-3">Implementation Order</h4>
                  <div className="space-y-2">
                    {mitigationConfig.implementationOrder?.map((step: string, i: number) => (
                      <div key={i} className="flex items-center gap-3 text-sm">
                        <Badge variant="outline" className="w-8 justify-center">{i + 1}</Badge>
                        <span>{step.split('. ').slice(1).join('. ')}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </CardContent>
            </Card>
          )}
        </TabsContent>

        {/* ==================== HISTORY/CASE STUDIES TAB ==================== */}
        <TabsContent value="history" className="space-y-4">
          <Tabs defaultValue="simulations">
            <TabsList>
              <TabsTrigger value="simulations">Recent Simulations</TabsTrigger>
              <TabsTrigger value="cases">Case Studies</TabsTrigger>
            </TabsList>

            {/* Recent Simulations */}
            <TabsContent value="simulations" className="space-y-4">
              <Card>
                <CardHeader>
                  <CardTitle className="text-lg">Test History</CardTitle>
                  <CardDescription>Your recent stress test simulations</CardDescription>
                </CardHeader>
                <CardContent>
                  {history.length > 0 ? (
                    <div className="space-y-3">
                      {history.map((test, i) => (
                        <div key={i} className="flex items-center justify-between p-3 border rounded-lg hover:bg-accent">
                          <div className="flex items-center gap-4">
                            <Badge variant="outline">{test.intensity}</Badge>
                            <div>
                              <div className="font-medium">{test.attackType}</div>
                              <div className="text-xs text-muted-foreground">{test.target} • {new Date(test.timestamp).toLocaleString()}</div>
                            </div>
                          </div>
                          <div className="flex items-center gap-4 text-right">
                            <div>
                              <div className={`font-bold ${getAvailabilityColor(test.availability)}`}>{test.availability}%</div>
                              <div className="text-xs text-muted-foreground">Available</div>
                            </div>
                            <div>
                              <div className="font-mono text-sm">{test.bandwidthGbps} Gbps</div>
                              <div className="text-xs text-muted-foreground">Bandwidth</div>
                            </div>
                            <div>
                              <div className="font-mono text-sm">{(test.peakPps / 1000).toFixed(0)}K</div>
                              <div className="text-xs text-muted-foreground">PPS</div>
                            </div>
                          </div>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div className="text-center py-12 text-muted-foreground">
                      <FileText className="w-12 h-12 mx-auto mb-4 opacity-50" />
                      <p>No test history yet</p>
                      <p className="text-sm">Run a simulation to see results here</p>
                    </div>
                  )}
                </CardContent>
              </Card>
            </TabsContent>

            {/* Case Studies */}
            <TabsContent value="cases" className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                {caseStudiesData.map((cs) => (
                  <Card 
                    key={cs.id} 
                    className="cursor-pointer hover:shadow-md transition-all"
                    onClick={() => getCaseStudyDetails(cs.id)}
                  >
                    <CardHeader className="pb-3">
                      <div className="flex items-center justify-between">
                        <span className="text-3xl">{cs.icon}</span>
                        <Badge variant="outline">{cs.year}</Badge>
                      </div>
                      <CardTitle className="text-base">{cs.name}</CardTitle>
                      <CardDescription>{cs.type}</CardDescription>
                    </CardHeader>
                    <CardContent>
                      <div className="flex items-center justify-between">
                        <div>
                          <div className="text-xl font-bold text-destructive">{cs.bandwidth}</div>
                          <div className="text-xs text-muted-foreground">Peak Bandwidth</div>
                        </div>
                        <ArrowRight className="w-5 h-5 text-muted-foreground" />
                      </div>
                    </CardContent>
                  </Card>
                ))}
              </div>

              {/* Selected Case Study Details */}
              {selectedCaseStudy && (
                <Card>
                  <CardHeader>
                    <div className="flex items-center justify-between">
                      <CardTitle className="text-xl">{selectedCaseStudy.name}</CardTitle>
                      <Button variant="ghost" size="sm" onClick={() => setSelectedCaseStudy(null)}>✕</Button>
                    </div>
                    <CardDescription>Detailed analysis of this historical attack</CardDescription>
                  </CardHeader>
                  <CardContent className="space-y-6">
                    <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                      <div className="p-4 bg-muted rounded-lg text-center">
                        <div className="text-2xl font-bold">{selectedCaseStudy.year}</div>
                        <div className="text-xs text-muted-foreground">Year</div>
                      </div>
                      <div className="p-4 bg-muted rounded-lg text-center">
                        <div className="text-2xl font-bold text-destructive">{selectedCaseStudy.peakBandwidth}</div>
                        <div className="text-xs text-muted-foreground">Peak Bandwidth</div>
                      </div>
                      <div className="p-4 bg-muted rounded-lg text-center">
                        <div className="text-2xl font-bold">{selectedCaseStudy.duration}</div>
                        <div className="text-xs text-muted-foreground">Duration</div>
                      </div>
                      <div className="p-4 bg-muted rounded-lg text-center">
                        <div className="text-2xl font-bold">{selectedCaseStudy.attackType}</div>
                        <div className="text-xs text-muted-foreground">Attack Type</div>
                      </div>
                    </div>

                    <div className="space-y-4">
                      <div>
                        <h4 className="font-medium mb-2">🎯 Target</h4>
                        <p className="text-sm text-muted-foreground">{selectedCaseStudy.target}</p>
                      </div>
                      
                      <div>
                        <h4 className="font-medium mb-2">💥 Impact</h4>
                        <p className="text-sm text-muted-foreground">{selectedCaseStudy.impact}</p>
                      </div>

                      <div>
                        <h4 className="font-medium mb-2">🛡️ Mitigation Used</h4>
                        <div className="flex flex-wrap gap-2">
                          {(selectedCaseStudy as any).mitigationUsed?.map((m: string, i: number) => (
                            <Badge key={i} variant="secondary">{m}</Badge>
                          ))}
                        </div>
                      </div>

                      <div>
                        <h4 className="font-medium mb-2">📚 Lessons Learned</h4>
                        <ul className="list-disc list-inside text-sm text-muted-foreground space-y-1">
                          {(selectedCaseStudy as any).lessonsLearned?.map((lesson: string, i: number) => (
                            <li key={i}>{lesson}</li>
                          ))}
                        </ul>
                      </div>
                    </div>
                  </CardContent>
                </Card>
              )}
            </TabsContent>
          </Tabs>
        </TabsContent>
      </Tabs>

      {/* Footer Info */}
      <Card className="bg-muted/50">
        <CardContent className="pt-6">
          <div className="flex flex-col md:flex-row items-center justify-between gap-4 text-sm text-muted-foreground">
            <div className="flex items-center gap-2">
              <Shield className="w-4 h-4" />
              <span>All simulations are SAFE MODE - No actual traffic generated</span>
            </div>
            <div className="flex items-center gap-4">
              <span>For authorized security testing only</span>
              <Badge variant="outline">SECURITI v2.0</Badge>
            </div>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
