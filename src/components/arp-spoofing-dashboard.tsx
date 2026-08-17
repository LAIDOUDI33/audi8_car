'use client';

import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Textarea } from '@/components/ui/textarea';
import { Badge } from '@/components/ui/badge';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Separator } from '@/components/ui/separator';
import { 
  Shield, 
  Sword, 
  Search, 
  Lock, 
  Network, 
  Terminal,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Activity,
  Eye,
  Zap,
  Radio,
  Wifi,
  Router,
  Monitor,
  Copy,
  Download,
  Play,
  RotateCcw
} from 'lucide-react';

// Types
interface ARPTarget {
  ip: string;
  mac: string;
  hostname?: string;
  vendor?: string;
}

interface ARPEntry extends ARPTarget {
  status: 'normal' | 'poisoned' | 'suspicious';
}

interface Anomaly {
  id: string;
  type: string;
  severity: string;
  sourceMAC: string;
  description: string;
  evidence: string;
}

interface AnomalyDetectionResult {
  timestamp: string;
  anomalies: Anomaly[];
  riskLevel: 'low' | 'medium' | 'high' | 'critical';
  recommendations: string[];
}

// API helper
const callAPI = async (endpoint: string, options?: RequestInit) => {
  const response = await fetch(`/api${endpoint}?XTransformPort=3129`, {
    headers: { 'Content-Type': 'application/json', ...options?.headers },
    ...options,
  });
  return response.json();
};

export default function ARPSpoofingDashboard() {
  const [activeTab, setActiveTab] = useState('attack');
  
  // State for ARP Table
  const [arpTable, setArpTable] = useState<ARPEntry[]>([]);
  const [loadingARP, setLoadingARP] = useState(false);
  
  // State for MITM Attack
  const [mitmTarget, setMitmTarget] = useState({ ip: '', mac: '', hostname: '' });
  const [mitmGateway, setMitmGateway] = useState({ ip: '192.168.1.1', mac: 'AA:BB:CC:DD:EE:01' });
  const [mitmBidirectional, setMitmBidirectional] = useState(true);
  const [mitmSniffSSL, setMitmSniffSSL] = useState(false);
  const [mitmCaptureCreds, setMitmCaptureCreds] = useState(true);
  const [mitmOutput, setMitmOutput] = useState('');
  const [mitmLoading, setMitmLoading] = useState(false);

  // State for DoS Attack
  const [dosTarget, setDosTarget] = useState({ ip: '', mac: '' });
  const [dosMode, setDosMode] = useState<'flood' | 'cache_poison' | 'blackhole'>('cache_poison');
  const [dosIntensity, setDosIntensity] = useState(7);
  const [dosDuration, setDosDuration] = useState(60);
  const [dosOutput, setDosOutput] = useState('');
  const [dosLoading, setDosLoading] = useState(false);

  // State for Gratuitous ARP
  const [gratTargetIP, setGratTargetIP] = useState('192.168.1.1');
  const [gratSpoofedMAC, setGratSpoofedMAC] = useState('DE:AD:BE:EF:CA:FE');
  const [gratCount, setGratCount] = useState(10);
  const [gratInterval, setGratInterval] = useState(100);
  const [gratOutput, setGratOutput] = useState('');
  const [gratLoading, setGratLoading] = useState(false);

  // State for Tools
  const [ettercapFilterType, setEttercapFilterType] = useState('replace');
  const [ettercapPattern, setEttercapPattern] = useState('');
  const [ettercapReplacement, setEttercapReplacement] = useState('');
  const [ettercapResult, setEttercapResult] = useState<any>(null);
  
  const [scapyScriptType, setScapyScriptType] = useState('mitm');
  const [scapyResult, setScapyResult] = useState<any>(null);
  
  const [wiresharkFilters, setWiresharkFilters] = useState<any>(null);
  const [bettercapTemplates, setBettercapTemplates] = useState<any>(null);

  // State for Detection
  const [detectionResult, setDetectionResult] = useState<AnomalyDetectionResult | null>(null);
  const [detectionLoading, setDetectionLoading] = useState(false);

  // State for Defense
  const [defenseMechanism, setDefenseMechanism] = useState('dai');
  const [defenseConfig, setDefenseConfig] = useState<any>(null);

  // State for Visualization
  const [vizData, setVizData] = useState<any>(null);
  const [vizLoading, setVizLoading] = useState(false);

  // Fetch ARP Table
  const fetchARPTable = useCallback(async () => {
    setLoadingARP(true);
    try {
      const data = await callAPI('/network/arp-table');
      setArpTable(data.table.map((entry: any) => ({
        ...entry,
        status: Math.random() > 0.8 ? 'poisoned' : Math.random() > 0.6 ? 'suspicious' : 'normal'
      })));
    } catch (error) {
      console.error('Failed to fetch ARP table:', error);
    }
    setLoadingARP(false);
  }, []);

  useEffect(() => {
    fetchARPTable();
  }, [fetchARPTable]);

  // MITM Attack Handler
  const handleMITMAttack = async () => {
    if (!mitmTarget.ip || !mitmTarget.mac) {
      alert('Please select a target first');
      return;
    }
    
    setMitmLoading(true);
    try {
      const result = await callAPI('/attack/mitm', {
        method: 'POST',
        body: JSON.stringify({
          target: mitmTarget,
          gateway: mitmGateway,
          interfaceName: 'eth0',
          bidirectional: mitmBidirectional,
          sniffSSL: mitmSniffSSL,
          captureCredentials: mitmCaptureCreds
        })
      });
      setMitmOutput(result.output || JSON.stringify(result, null, 2));
    } catch (error) {
      setMitmOutput('Error executing attack: ' + (error as Error).message);
    }
    setMitmLoading(false);
  };

  // DoS Attack Handler
  const handleDoSAttack = async () => {
    if (!dosTarget.ip || !dosTarget.mac) {
      alert('Please select a target first');
      return;
    }

    setDosLoading(true);
    try {
      const result = await callAPI('/attack/dos', {
        method: 'POST',
        body: JSON.stringify({
          target: dosTarget,
          gateway: mitmGateway,
          interfaceName: 'eth0',
          attackMode: dosMode,
          intensity: dosIntensity,
          duration: dosDuration
        })
      });
      setDosOutput(result.output || JSON.stringify(result, null, 2));
    } catch (error) {
      setDosOutput('Error executing attack: ' + (error as Error).message);
    }
    setDosLoading(false);
  };

  // Gratuitous ARP Handler
  const handleGratuitousARP = async () => {
    setGratLoading(true);
    try {
      const result = await callAPI('/attack/gratuitous', {
        method: 'POST',
        body: JSON.stringify({
          targetIP: gratTargetIP,
          spoofedMAC: gratSpoofedMAC,
          interfaceName: 'eth0',
          count: gratCount,
          interval: gratInterval
        })
      });
      setGratOutput(result.output || JSON.stringify(result, null, 2));
    } catch (error) {
      setGratOutput('Error generating gratuitous ARP: ' + (error as Error).message);
    }
    setGratLoading(false);
  };

  // Ettercap Filter Generator
  const handleEttercapGenerate = async () => {
    if (!ettercapPattern) {
      alert('Please enter a pattern to match');
      return;
    }

    try {
      const result = await callAPI('/tools/ettercap', {
        method: 'POST',
        body: JSON.stringify({
          name: `Custom ${ettercapFilterType} filter`,
          type: ettercapFilterType,
          target: '*',
          pattern: ettercapPattern,
          replacement: ettercapReplacement
        })
      });
      setEttercapResult(result);
    } catch (error) {
      console.error('Error generating filter:', error);
    }
  };

  // Scapy Script Generator
  const handleScapyGenerate = async () => {
    try {
      const result = await callAPI('/tools/scapy', {
        method: 'POST',
        body: JSON.stringify({
          scriptType: scapyScriptType,
          targets: [mitmTarget, mitmGateway],
          options: { interface: 'eth0', subnet: '192.168.1.0/24' }
        })
      });
      setScapyResult(result);
    } catch (error) {
      console.error('Error generating script:', error);
    }
  };

  // Load Wireshark Filters
  useEffect(() => {
    callAPI('/tools/wireshark').then(setWiresharkFilters).catch(console.error);
    callAPI('/tools/bettercap').then(setBettercapTemplates).catch(console.error);
  }, []);

  // Anomaly Detection
  const handleDetectAnomalies = async () => {
    setDetectionLoading(true);
    try {
      const result = await callAPI('/detect/anomaly', { method: 'POST' });
      setDetectionResult(result);
    } catch (error) {
      console.error('Error detecting anomalies:', error);
    }
    setDetectionLoading(false);
  };

  // Defense Configuration
  const handleDefenseConfigure = async () => {
    try {
      const result = await callAPI('/defense/configure', {
        method: 'POST',
        body: JSON.stringify({ mechanism: defenseMechanism })
      });
      setDefenseConfig(result);
    } catch (error) {
      console.error('Error getting defense config:', error);
    }
  };

  useEffect(() => {
    if (defenseMechanism) {
      handleDefenseConfigure();
    }
  }, [defenseMechanism]);

  // Traffic Visualization
  const handleVisualizeTraffic = async () => {
    setVizLoading(true);
    try {
      const data = await callAPI('/visualize/traffic', { method: 'POST' });
      setVizData(data);
    } catch (error) {
      console.error('Error visualizing traffic:', error);
    }
    setVizLoading(false);
  };

  // Copy to clipboard
  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
  };

  // Risk level color
  const getRiskColor = (level: string) => {
    switch (level) {
      case 'critical': return 'bg-red-500 text-white';
      case 'high': return 'bg-orange-500 text-white';
      case 'medium': return 'bg-yellow-500 text-black';
      case 'low': return 'bg-green-500 text-white';
      default: return 'bg-gray-500 text-white';
    }
  };

  // Status badge
  const getStatusBadge = (status: string) => {
    switch (status) {
      case 'normal':
        return <Badge variant="outline" className="bg-green-100 text-green-800 border-green-300"><CheckCircle2 className="w-3 h-3 mr-1" /> Normal</Badge>;
      case 'poisoned':
        return <Badge variant="destructive"><XCircle className="w-3 h-3 mr-1" /> Poisoned</Badge>;
      case 'suspicious':
        return <Badge variant="outline" className="bg-yellow-100 text-yellow-800 border-yellow-300"><AlertTriangle className="w-3 h-3 mr-1" /> Suspicious</Badge>;
      default:
        return <Badge variant="outline">{status}</Badge>;
    }
  };

  return (
    <div className="min-h-screen bg-background p-4 md:p-6">
      {/* Header */}
      <div className="mb-8">
        <div className="flex items-center gap-3 mb-2">
          <div className="p-2 bg-red-100 rounded-lg">
            <Shield className="w-8 h-8 text-red-600" />
          </div>
          <div>
            <h1 className="text-3xl font-bold tracking-tight">ARP Spoofing Suite</h1>
            <p className="text-muted-foreground">Cache Poisoning & MITM Simulation Tool</p>
          </div>
        </div>
        <Alert className="mt-4 border-orange-200 bg-orange-50">
          <AlertTriangle className="h-4 w-4 text-orange-600" />
          <AlertTitle className="text-orange-800">⚠️ Authorized Use Only</AlertTitle>
          <AlertDescription className="text-orange-700">
            This tool is designed for authorized security testing and educational purposes only.
            Unauthorized use against networks you do not own or have explicit permission to test is illegal.
          </AlertDescription>
        </Alert>
      </div>

      {/* Main Tabs */}
      <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-6">
        <TabsList className="grid w-full grid-cols-5 lg:w-auto lg:inline-grid">
          <TabsTrigger value="attack" className="gap-2">
            <Sword className="w-4 h-4" />
            <span className="hidden sm:inline">Attack Config</span>
          </TabsTrigger>
          <TabsTrigger value="tools" className="gap-2">
            <Terminal className="w-4 h-4" />
            <span className="hidden sm:inline">Tools</span>
          </TabsTrigger>
          <TabsTrigger value="detection" className="gap-2">
            <Search className="w-4 h-4" />
            <span className="hidden sm:inline">Detection</span>
          </TabsTrigger>
          <TabsTrigger value="defense" className="gap-2">
            <Lock className="w-4 h-4" />
            <span className="hidden sm:inline">Defense</span>
          </TabsTrigger>
          <TabsTrigger value="visualization" className="gap-2">
            <Network className="w-4 h-4" />
            <span className="hidden sm:inline">Visualization</span>
          </TabsTrigger>
        </TabsList>

        {/* ==================== ATTACK CONFIG TAB ==================== */}
        <TabsContent value="attack" className="space-y-6">
          {/* Target Selection - ARP Table */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Monitor className="w-5 h-5" />
                Target Selection - ARP Table
              </CardTitle>
              <CardDescription>Select targets from the discovered network devices</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="flex justify-between items-center mb-4">
                <Button variant="outline" onClick={fetchARPTable} disabled={loadingARP}>
                  <RotateCcw className={`w-4 h-4 mr-2 ${loadingARP ? 'animate-spin' : ''}`} />
                  Refresh ARP Table
                </Button>
                <Badge variant="secondary">{arpTable.length} entries</Badge>
              </div>
              
              <div className="overflow-x-auto max-h-64 overflow-y-auto rounded-md border">
                <table className="w-full text-sm">
                  <thead className="bg-muted sticky top-0">
                    <tr>
                      <th className="p-3 text-left font-medium">IP Address</th>
                      <th className="p-3 text-left font-medium">MAC Address</th>
                      <th className="p-3 text-left font-medium">Hostname</th>
                      <th className="p-3 text-left font-medium">Vendor</th>
                      <th className="p-3 text-left font-medium">Status</th>
                      <th className="p-3 text-left font-medium">Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {arpTable.map((entry, idx) => (
                      <tr key={idx} className="border-t hover:bg-muted/50">
                        <td className="p-3 font-mono">{entry.ip}</td>
                        <td className="p-3 font-mono">{entry.mac}</td>
                        <td className="p-3">{entry.hostname || '-'}</td>
                        <td className="p-3">{entry.vendor || '-'}</td>
                        <td className="p-3">{getStatusBadge(entry.status)}</td>
                        <td className="p-3">
                          <Button 
                            size="sm" 
                            variant="outline"
                            onClick={() => {
                              setMitmTarget(entry);
                              setDosTarget(entry);
                            }}
                          >
                            Select
                          </Button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              
              {mitmTarget.ip && (
                <div className="mt-4 p-3 bg-muted rounded-md flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-green-600" />
                  <span>Selected Target: <strong>{mitmTarget.ip}</strong> ({mitmTarget.mac})</span>
                </div>
              )}
            </CardContent>
          </Card>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {/* MITM Attack */}
            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Zap className="w-5 h-5 text-yellow-500" />
                  MITM ARP Spoofing
                </CardTitle>
                <CardDescription>Man-in-the-Middle attack configuration</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <Label>Target IP</Label>
                    <Input 
                      placeholder="192.168.1.x" 
                      value={mitmTarget.ip}
                      onChange={(e) => setMitmTarget({...mitmTarget, ip: e.target.value})}
                    />
                  </div>
                  <div className="space-y-2">
                    <Label>Target MAC</Label>
                    <Input 
                      placeholder="AA:BB:CC:DD:EE:FF" 
                      value={mitmTarget.mac}
                      onChange={(e) => setMitmTarget({...mitmTarget, mac: e.target.value})}
                    />
                  </div>
                  <div className="space-y-2">
                    <Label>Gateway IP</Label>
                    <Input 
                      value={mitmGateway.ip}
                      onChange={(e) => setMitmGateway({...mitmGateway, ip: e.target.value})}
                    />
                  </div>
                  <div className="space-y-2">
                    <Label>Gateway MAC</Label>
                    <Input 
                      value={mitmGateway.mac}
                      onChange={(e) => setMitmGateway({...mitmGateway, mac: e.target.value})}
                    />
                  </div>
                </div>
                
                <div className="flex flex-wrap gap-4">
                  <div className="flex items-center space-x-2">
                    <input 
                      type="checkbox" 
                      id="bidirectional"
                      checked={mitmBidirectional}
                      onChange={(e) => setMitmBidirectional(e.target.checked)}
                      className="rounded"
                    />
                    <Label htmlFor="bidirectional">Bidirectional Poisoning</Label>
                  </div>
                  <div className="flex items-center space-x-2">
                    <input 
                      type="checkbox" 
                      id="sniffssl"
                      checked={mitmSniffSSL}
                      onChange={(e) => setMitmSniffSSL(e.target.checked)}
                      className="rounded"
                    />
                    <Label htmlFor="sniffssl">SSL/TLS Interception</Label>
                  </div>
                  <div className="flex items-center space-x-2">
                    <input 
                      type="checkbox" 
                      id="capturecreds"
                      checked={mitmCaptureCreds}
                      onChange={(e) => setMitmCaptureCreds(e.target.checked)}
                      className="rounded"
                    />
                    <Label htmlFor="capturecreds">Credential Capture</Label>
                  </div>
                </div>

                <Button 
                  onClick={handleMITMAttack} 
                  disabled={mitmLoading}
                  className="w-full"
                >
                  <Play className="w-4 h-4 mr-2" />
                  {mitmLoading ? 'Executing...' : 'Launch MITM Attack'}
                </Button>

                {mitmOutput && (
                  <div className="relative">
                    <Button
                      size="sm"
                      variant="ghost"
                      className="absolute right-2 top-2"
                      onClick={() => copyToClipboard(mitmOutput)}
                    >
                      <Copy className="w-4 h-4" />
                    </Button>
                    <Textarea 
                      value={mitmOutput} 
                      readOnly 
                      className="font-mono text-xs min-h-[200px]"
                    />
                  </div>
                )}
              </CardContent>
            </Card>

            {/* DoS & Gratuitous ARP */}
            <div className="space-y-6">
              {/* DoS Attack */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2 text-base">
                    <Radio className="w-4 h-4 text-red-500" />
                    DoS ARP Attack
                  </CardTitle>
                </CardHeader>
                <CardContent className="space-y-3">
                  <div className="space-y-2">
                    <Label className="text-xs">Target IP</Label>
                    <Input 
                      placeholder="Target IP" 
                      value={dosTarget.ip}
                      onChange={(e) => setDosTarget({...dosTarget, ip: e.target.value})}
                      className="text-sm"
                    />
                  </div>
                  <div className="space-y-2">
                    <Label className="text-xs">Attack Mode</Label>
                    <Select value={dosMode} onValueChange={(v: any) => setDosMode(v)}>
                      <SelectTrigger className="text-sm">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="flood">ARP Flood</SelectItem>
                        <SelectItem value="cache_poison">Cache Poison</SelectItem>
                        <SelectItem value="blackhole">Blackhole</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="space-y-2">
                    <Label className="text-xs">Intensity: {dosIntensity}/10</Label>
                    <input 
                      type="range" 
                      min="1" 
                      max="10" 
                      value={dosIntensity}
                      onChange={(e) => setDosIntensity(parseInt(e.target.value))}
                      className="w-full"
                    />
                  </div>
                  <div className="space-y-2">
                    <Label className="text-xs">Duration (seconds)</Label>
                    <Input 
                      type="number" 
                      value={dosDuration}
                      onChange={(e) => setDosDuration(parseInt(e.target.value))}
                      className="text-sm"
                    />
                  </div>
                  <Button 
                    size="sm" 
                    onClick={handleDoSAttack} 
                    disabled={dosLoading}
                    className="w-full"
                  >
                    <Play className="w-3 h-3 mr-1" />
                    Launch DoS
                  </Button>
                  
                  {dosOutput && (
                    <Textarea 
                      value={dosOutput} 
                      readOnly 
                      className="font-mono text-xs min-h-[120px]" 
                    />
                  )}
                </CardContent>
              </Card>

              {/* Gratuitous ARP */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2 text-base">
                    <Wifi className="w-4 h-4 text-purple-500" />
                    Gratuitous ARP
                  </CardTitle>
                </CardHeader>
                <CardContent className="space-y-3">
                  <div className="space-y-2">
                    <Label className="text-xs">Target IP</Label>
                    <Input 
                      value={gratTargetIP}
                      onChange={(e) => setGratTargetIP(e.target.value)}
                      className="text-sm"
                    />
                  </div>
                  <div className="space-y-2">
                    <Label className="text-xs">Spoofed MAC</Label>
                    <Input 
                      value={gratSpoofedMAC}
                      onChange={(e) => setGratSpoofedMAC(e.target.value)}
                      className="text-sm"
                    />
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    <div className="space-y-2">
                      <Label className="text-xs">Count</Label>
                      <Input 
                        type="number" 
                        value={gratCount}
                        onChange={(e) => setGratCount(parseInt(e.target.value))}
                        className="text-sm"
                      />
                    </div>
                    <div className="space-y-2">
                      <Label className="text-xs">Interval (ms)</Label>
                      <Input 
                        type="number" 
                        value={gratInterval}
                        onChange={(e) => setGratInterval(parseInt(e.target.value))}
                        className="text-sm"
                      />
                    </div>
                  </div>
                  <Button 
                    size="sm" 
                    onClick={handleGratuitousARP} 
                    disabled={gratLoading}
                    className="w-full"
                  >
                    <Play className="w-3 h-3 mr-1" />
                    Inject ARP
                  </Button>
                  
                  {gratOutput && (
                    <Textarea 
                      value={gratOutput} 
                      readOnly 
                      className="font-mono text-xs min-h-[120px]" 
                    />
                  )}
                </CardContent>
              </Card>
            </div>
          </div>
        </TabsContent>

        {/* ==================== TOOLS TAB ==================== */}
        <TabsContent value="tools" className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Ettercap Filter Generator */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Terminal className="w-5 h-5" />
                  Ettercap Filter Generator
                </CardTitle>
                <CardDescription>Generate filters for content manipulation</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2">
                  <Label>Filter Type</Label>
                  <Select value={ettercapFilterType} onValueChange={setEttercapFilterType}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="replace">Replace Content</SelectItem>
                      <SelectItem value="inject">Inject Content</SelectItem>
                      <SelectItem value="drop">Drop Packets</SelectItem>
                      <SelectItem value="log">Log Data</SelectItem>
                      <SelectItem value="redirect">URL Redirect</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                
                <div className="space-y-2">
                  <Label>Pattern to Match</Label>
                  <Input 
                    placeholder="<pattern>" 
                    value={ettercapPattern}
                    onChange={(e) => setEttercapPattern(e.target.value)}
                  />
                </div>
                
                {(ettercapFilterType === 'replace' || ettercapFilterType === 'redirect') && (
                  <div className="space-y-2">
                    <Label>Replacement</Label>
                    <Input 
                      placeholder="<replacement>" 
                      value={ettercapReplacement}
                    onChange={(e) => setEttercapReplacement(e.target.value)}
                    />
                  </div>
                )}

                <Button onClick={handleEttercapGenerate} className="w-full">
                  Generate Filter
                </Button>

                {ettercapResult && (
                  <div className="space-y-3">
                    <Separator />
                    <div className="space-y-2">
                      <div className="flex justify-between items-center">
                        <Label className="text-xs">Generated Filter:</Label>
                        <Button size="sm" variant="ghost" onClick={() => copyToClipboard(ettercapResult.filterCode)}>
                          <Copy className="w-3 h-3" />
                        </Button>
                      </div>
                      <pre className="bg-muted p-3 rounded text-xs overflow-x-auto max-h-48 overflow-y-auto">
                        {ettercapResult.filterCode}
                      </pre>
                    </div>
                    <div className="space-y-1">
                      <Label className="text-xs">Compile Command:</Label>
                      <code className="block bg-muted p-2 rounded text-xs break-all">
                        {ettercapResult.compileCommand}
                      </code>
                    </div>
                    <div className="space-y-1">
                      <Label className="text-xs">Usage Command:</Label>
                      <code className="block bg-muted p-2 rounded text-xs break-all">
                        {ettercapResult.usageCommand}
                      </code>
                    </div>
                  </div>
                )}
              </CardContent>
            </Card>

            {/* Scapy Script Generator */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Terminal className="w-5 h-5" />
                  Scapy Script Generator
                </CardTitle>
                <CardDescription>Generate Python scripts using Scapy</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2">
                  <Label>Script Type</Label>
                  <Select value={scapyScriptType} onValueChange={setScapyScriptType}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="mitm">MITM Spoofing</SelectItem>
                      <SelectItem value="dos">DoS Flood</SelectItem>
                      <SelectItem value="sniff">ARP Sniffer</SelectItem>
                      <SelectItem value="probe">Network Discovery</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                <Button onClick={handleScapyGenerate} className="w-full">
                  Generate Script
                </Button>

                {scapyResult && (
                  <div className="space-y-3">
                    <Separator />
                    <div className="flex justify-between items-center">
                      <Label className="text-xs">Generated Script: {scapyResult.filename}</Label>
                      <div className="flex gap-2">
                        <Button size="sm" variant="ghost" onClick={() => copyToClipboard(scapyResult.script)}>
                          <Copy className="w-3 h-3" />
                        </Button>
                        <Button size="sm" variant="ghost">
                          <Download className="w-3 h-3" />
                        </Button>
                      </div>
                    </div>
                    <pre className="bg-muted p-3 rounded text-xs overflow-x-auto max-h-72 overflow-y-auto">
                      {scapyResult.script}
                    </pre>
                    <code className="block bg-blue-50 dark:bg-blue-950 p-2 rounded text-xs text-blue-700 dark:text-blue-300">
                      Run: {scapyResult.runCommand}
                    </code>
                  </div>
                )}
              </CardContent>
            </Card>

            {/* Wireshark Filters */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Eye className="w-5 h-5" />
                  Wireshark Display Filters
                </CardTitle>
                <CardDescription>Ready-to-use capture filters for ARP analysis</CardDescription>
              </CardHeader>
              <CardContent>
                {wiresharkFilters ? (
                  <div className="space-y-3 max-h-80 overflow-y-auto">
                    {Object.entries(wiresharkFilters.filters).map(([key, filter]: [string, any]) => (
                      <div key={key} className="p-3 bg-muted rounded-lg space-y-2">
                        <div className="flex justify-between items-start">
                          <div>
                            <p className="font-medium text-sm">{filter.name}</p>
                            <p className="text-xs text-muted-foreground">{filter.description}</p>
                          </div>
                          <Button size="sm" variant="ghost" onClick={() => copyToClipboard(filter.filter)}>
                            <Copy className="w-3 h-3" />
                          </Button>
                        </div>
                        <code className="block text-xs bg-background p-2 rounded font-mono">
                          {filter.filter}
                        </code>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="text-muted-foreground text-sm">Loading filters...</p>
                )}
              </CardContent>
            </Card>

            {/* Bettercap Templates */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Activity className="w-5 h-5" />
                  Bettercap Commands
                </CardTitle>
                <CardDescription>Command templates for Bettercap framework</CardDescription>
              </CardHeader>
              <CardContent>
                {bettercapTemplates ? (
                  <div className="space-y-3 max-h-80 overflow-y-auto">
                    {Object.entries(bettercapTemplates.commands).map(([key, cmd]: [string, any]) => (
                      <div key={key} className="p-3 bg-muted rounded-lg space-y-2">
                        <div className="flex justify-between items-start">
                          <p className="font-medium text-sm">{cmd.name}</p>
                          <Button size="sm" variant="ghost" onClick={() => copyToClipboard(cmd.commands.join('\n'))}>
                            <Copy className="w-3 h-3" />
                          </Button>
                        </div>
                        <p className="text-xs text-muted-foreground">{cmd.description}</p>
                        <pre className="text-xs bg-background p-2 rounded overflow-x-auto">
                          {cmd.commands.join('\n')}
                        </pre>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="text-muted-foreground text-sm">Loading templates...</p>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* ==================== DETECTION TAB ==================== */}
        <TabsContent value="detection" className="space-y-6">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Search className="w-5 h-5" />
                ARP Anomaly Detection
              </CardTitle>
              <CardDescription>Detect potential ARP spoofing attacks on your network</CardDescription>
            </CardHeader>
            <CardContent className="space-y-6">
              <Button onClick={handleDetectAnomalies} disabled={detectionLoading} size="lg">
                <Activity className="w-4 h-4 mr-2" />
                {detectionLoading ? 'Scanning...' : 'Run Anomaly Detection'}
              </Button>

              {detectionResult && (
                <>
                  {/* Risk Level Summary */}
                  <div className={`p-4 rounded-lg ${getRiskColor(detectionResult.riskLevel)}`}>
                    <div className="flex items-center gap-3">
                      <AlertTriangle className="w-6 h-6" />
                      <div>
                        <p className="font-bold text-lg">Risk Level: {detectionResult.riskLevel.toUpperCase()}</p>
                        <p className="opacity-90">{detectionResult.anomalies.length} anomalies detected</p>
                      </div>
                    </div>
                  </div>

                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                    {/* Anomalies List */}
                    <div className="space-y-3">
                      <h3 className="font-semibold">Detected Anomalies</h3>
                      <div className="space-y-2 max-h-96 overflow-y-auto">
                        {detectionResult.anomalies.map((anomaly) => (
                          <div key={anomaly.id} className="p-3 border rounded-lg space-y-2">
                            <div className="flex justify-between items-start">
                              <Badge variant={
                                anomaly.severity === 'critical' ? 'destructive' :
                                anomaly.severity === 'high' ? 'default' :
                                anomaly.severity === 'medium' ? 'secondary' : 'outline'
                              }>
                                {anomaly.severity.toUpperCase()}
                              </Badge>
                              <span className="text-xs text-muted-foreground font-mono">
                                {anomaly.sourceMAC}
                              </span>
                            </div>
                            <p className="text-sm font-medium">{anomaly.type.replace(/_/g, ' ')}</p>
                            <p className="text-sm text-muted-foreground">{anomaly.description}</p>
                            <p className="text-xs bg-muted p-2 rounded font-mono">{anomaly.evidence}</p>
                          </div>
                        ))}
                      </div>
                    </div>

                    {/* Recommendations */}
                    <div className="space-y-3">
                      <h3 className="font-semibold">Recommendations</h3>
                      <div className="space-y-2">
                        {detectionResult.recommendations.map((rec, idx) => (
                          <div key={idx} className="p-3 bg-blue-50 dark:bg-blue-950 rounded-lg flex gap-3">
                            <CheckCircle2 className="w-5 h-5 text-blue-600 shrink-0 mt-0.5" />
                            <p className="text-sm text-blue-800 dark:text-blue-200">{rec}</p>
                          </div>
                        ))}
                      </div>

                      <Separator />

                      <div className="p-4 bg-muted rounded-lg">
                        <h4 className="font-medium mb-2">Detection Methods Used</h4>
                        <ul className="text-sm space-y-1 text-muted-foreground">
                          <li>• Gratuitous ARP flood detection</li>
                          <li>• MAC address conflict monitoring</li>
                          <li>• ARP request rate analysis</li>
                          <li>• Unsolicited reply identification</li>
                          <li>• Gateway impersonation detection</li>
                          <li>• Cache poisoning pattern recognition</li>
                        </ul>
                      </div>
                    </div>
                  </div>
                </>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* ==================== DEFENSE TAB ==================== */}
        <TabsContent value="defense" className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {/* Defense Mechanisms Selection */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Lock className="w-5 h-5" />
                  Defense Mechanisms
                </CardTitle>
                <CardDescription>Select a defense mechanism to configure</CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                {[
                  { id: 'static_arp', name: 'Static ARP Entries', icon: Router },
                  { id: 'dai', name: 'Dynamic ARP Inspection', icon: Shield },
                  { id: 'port_security', name: 'Port Security', icon: Lock },
                  { id: 'dhcp_snooping', name: 'DHCP Snooping', icon: Activity },
                  { id: 'dot1x', name: '802.1X Authentication', icon: Shield },
                  { id: 'network_segmentation', name: 'Network Segmentation', icon: Network },
                  { id: 'ids_ips_rules', name: 'IDS/IPS Rules', icon: Eye },
                ].map((mech) => (
                  <button
                    key={mech.id}
                    onClick={() => setDefenseMechanism(mech.id)}
                    className={`w-full p-3 rounded-lg border text-left transition-colors ${
                      defenseMechanism === mech.id 
                        ? 'border-primary bg-primary/10' 
                        : 'hover:bg-muted'
                    }`}
                  >
                    <div className="flex items-center gap-2">
                      <mech.icon className="w-4 h-4" />
                      <span className="font-medium text-sm">{mech.name}</span>
                    </div>
                  </button>
                ))}
              </CardContent>
            </Card>

            {/* Defense Configuration Output */}
            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle>Configuration Details</CardTitle>
                <CardDescription>
                  Implementation guide for {defenseMechanism.replace(/_/g, ' ')}
                </CardDescription>
              </CardHeader>
              <CardContent>
                {defenseConfig ? (
                  <div className="space-y-4">
                    <div className="flex items-center gap-2">
                      <Badge variant={defenseConfig.enabled ? 'default' : 'secondary'}>
                        {defenseConfig.enabled ? 'Enabled' : 'Disabled'}
                      </Badge>
                      <span className="text-sm text-muted-foreground">{defenseConfig.mechanism}</span>
                    </div>

                    <Separator />

                    {defenseConfig.parameters.cisco_ios && (
                      <div className="space-y-3">
                        <h4 className="font-semibold">Cisco IOS Configuration</h4>
                        <div className="relative">
                          <Button
                            size="sm"
                            variant="ghost"
                            className="absolute right-2 top-2 z-10"
                            onClick={() => copyToClipboard(
                              Array.isArray(defenseConfig.parameters.cisco_ios.configuration)
                                ? defenseConfig.parameters.cisco_ios.configuration.join('\n')
                                : ''
                          )}
                          >
                            <Copy className="w-3 h-3" />
                          </Button>
                          <pre className="bg-muted p-4 rounded-lg text-sm font-mono overflow-x-auto max-h-64 overflow-y-auto">
                            {Array.isArray(defenseConfig.parameters.cisco_ios.configuration)
                              ? defenseConfig.parameters.cisco_ios.configuration.join('\n')
                              : JSON.stringify(defenseConfig.parameters.cisco_ios, null, 2)
                            }
                          </pre>
                        </div>
                        
                        {defenseConfig.parameters.cisco_ios.verification && (
                          <div className="space-y-1">
                            <Label className="text-xs">Verification Command:</Label>
                            <code className="block bg-blue-50 dark:bg-blue-950 p-2 rounded text-xs">
                              {defenseConfig.parameters.cisco_ios.verification}
                            </code>
                          </div>
                        )}
                      </div>
                    )}

                    {defenseConfig.parameters.linux && (
                      <div className="space-y-3">
                        <h4 className="font-semibold">Linux Configuration</h4>
                        <div className="space-y-2">
                          <div className="p-3 bg-muted rounded">
                            <Label className="text-xs">Command:</Label>
                            <code className="block text-sm font-mono mt-1">
                              {defenseConfig.parameters.linux.command}
                            </code>
                          </div>
                          <div className="p-3 bg-muted rounded">
                            <Label className="text-xs">Example:</Label>
                            <code className="block text-sm font-mono mt-1">
                              {defenseConfig.parameters.linux.example}
                            </code>
                          </div>
                          <div className="p-3 bg-muted rounded">
                            <Label className="text-xs">Persistence:</Label>
                            <code className="block text-sm font-mono mt-1">
                              {defenseConfig.parameters.linux.persistence}
                            </code>
                          </div>
                        </div>
                      </div>
                    )}

                    {defenseConfig.parameters.windows && (
                      <div className="space-y-3">
                        <h4 className="font-semibold">Windows Configuration</h4>
                        <div className="space-y-2">
                          <div className="p-3 bg-muted rounded">
                            <Label className="text-xs">Command:</Label>
                            <code className="block text-sm font-mono mt-1">
                              {defenseConfig.parameters.windows.command}
                            </code>
                          </div>
                          <div className="p-3 bg-muted rounded">
                            <Label className="text-xs">Example:</Label>
                            <code className="block text-sm font-mono mt-1">
                              {defenseConfig.parameters.windows.example}
                            </code>
                          </div>
                        </div>
                      </div>
                    )}

                    {defenseConfig.parameters.strategies && (
                      <div className="space-y-3">
                        <h4 className="font-semibold">Strategies</h4>
                        <ul className="list-disc list-inside space-y-1 text-sm">
                          {defenseConfig.parameters.strategies.map((strategy: string, i: number) => (
                            <li key={i}>{strategy}</li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {defenseConfig.parameters.bestPractices && (
                      <div className="space-y-3">
                        <h4 className="font-semibold">Best Practices</h4>
                        <ul className="list-disc list-inside space-y-1 text-sm">
                          {defenseConfig.parameters.bestPractices.map((practice: string, i: number) => (
                            <li key={i}>{practice}</li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {defenseConfig.parameters.snort_rules && (
                      <div className="space-y-3">
                        <h4 className="font-semibold">Snort Rules</h4>
                        <div className="relative">
                          <Button
                            size="sm"
                            variant="ghost"
                            className="absolute right-2 top-2 z-10"
                            onClick={() => copyToClipboard(defenseConfig.parameters.snort_rules.join('\n'))}
                          >
                            <Copy className="w-3 h-3" />
                          </Button>
                          <pre className="bg-muted p-4 rounded-lg text-sm font-mono overflow-x-auto max-h-48 overflow-y-auto">
                            {defenseConfig.parameters.snort_rules.join('\n\n')}
                          </pre>
                        </div>
                      </div>
                    )}

                    {defenseConfig.parameters.suricata_rules && (
                      <div className="space-y-3">
                        <h4 className="font-semibold">Suricata Rules</h4>
                        <div className="relative">
                          <Button
                            size="sm"
                            variant="ghost"
                            className="absolute right-2 top-2 z-10"
                            onClick={() => copyToClipboard(defenseConfig.parameters.suricata_rules.join('\n'))}
                          >
                            <Copy className="w-3 h-3" />
                          </Button>
                          <pre className="bg-muted p-4 rounded-lg text-sm font-mono overflow-x-auto max-h-48 overflow-y-auto">
                            {defenseConfig.parameters.suricata_rules.join('\n\n')}
                          </pre>
                        </div>
                      </div>
                    )}

                    {defenseConfig.parameters.components && (
                      <div className="space-y-3">
                        <h4 className="font-semibold">Components</h4>
                        <ul className="list-disc list-inside space-y-1 text-sm">
                          {defenseConfig.parameters.components.map((comp: string, i: number) => (
                            <li key={i}>{comp}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                ) : (
                  <p className="text-muted-foreground">Select a mechanism to view configuration details.</p>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* ==================== VISUALIZATION TAB ==================== */}
        <TabsContent value="visualization" className="space-y-6">
          <div className="flex justify-between items-center">
            <div>
              <h2 className="text-xl font-semibold">Network Traffic Visualization</h2>
              <p className="text-muted-foreground">Visualize ARP traffic and attack paths</p>
            </div>
            <Button onClick={handleVisualizeTraffic} disabled={vizLoading}>
              <Activity className="w-4 h-4 mr-2" />
              {vizLoading ? 'Generating...' : 'Generate Visualization'}
            </Button>
          </div>

          {vizData && (
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              {/* Network Map */}
              <Card className="lg:col-span-2">
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Network className="w-5 h-5" />
                    Network Topology
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="relative bg-slate-900 rounded-lg p-6 min-h-[400px] overflow-hidden">
                    {/* SVG Network Diagram */}
                    <svg viewBox="0 0 600 350" className="w-full h-full">
                      {/* Connections (edges) */}
                      {vizData.edges.slice(0, 15).map((edge: any, i: number) => {
                        const sourceNode = vizData.nodes.find((n: any) => n.id === edge.source);
                        const targetNode = vizData.nodes.find((n: any) => n.id === edge.target);
                        if (!sourceNode || !targetNode) return null;
                        
                        const sx = 100 + (vizData.nodes.indexOf(sourceNode) % 5) * 100;
                        const sy = 60 + Math.floor(vizData.nodes.indexOf(sourceNode) / 5) * 120;
                        const tx = 100 + (vizData.nodes.indexOf(targetNode) % 5) * 100;
                        const ty = 60 + Math.floor(vizData.nodes.indexOf(targetNode) / 5) * 120;
                        
                        return (
                          <line
                            key={edge.id}
                            x1={sx} y1={sy}
                            x2={tx} y2={ty}
                            stroke={edge.type === 'spoofed' ? '#ef4444' : edge.type === 'intercepted' ? '#f97316' : '#22c55e'}
                            strokeWidth={edge.type === 'spoofed' ? 3 : 2}
                            strokeDasharray={edge.type !== 'normal' ? '5,5' : undefined}
                            opacity={0.7}
                          />
                        );
                      })}
                      
                      {/* Nodes */}
                      {vizData.nodes.map((node: any, i: number) => {
                        const x = 100 + (i % 5) * 100;
                        const y = 60 + Math.floor(i / 5) * 120;
                        
                        const colors: Record<string, string> = {
                          gateway: '#3b82f6',
                          attacker: '#ef4444',
                          router: '#8b5cf6',
                          target: '#22c55e',
                          unknown: '#6b7280'
                        };
                        
                        const statusColors: Record<string, string> = {
                          normal: colors[node.type],
                          poisoned: '#ef4444',
                          suspicious: '#f59e0b'
                        };
                        
                        return (
                          <g key={node.id}>
                            <circle
                              cx={x} cy={y}
                              r={node.type === 'attacker' ? 25 : 20}
                              fill={statusColors[node.status]}
                              opacity={0.9}
                            />
                            <text
                              x={x} y={y + 35}
                              fill="white"
                              fontSize="10"
                              textAnchor="middle"
                            >
                              {node.label.length > 12 ? node.label.substring(0, 10) + '..' : node.label}
                            </text>
                            <text
                              x={x} y={y + 47}
                              fill="#9ca3af"
                              fontSize="8"
                              textAnchor="middle"
                            >
                              {node.ip}
                            </text>
                          </g>
                        );
                      })}
                      
                      {/* Legend */}
                      <g transform="translate(450, 280)">
                        <rect x="0" y="0" width="140" height="65" rx="5" fill="#1f2937" opacity="0.9"/>
                        <circle cx="15" cy="15" r="6" fill="#22c55e"/><text x="28" y="18" fill="white" fontSize="9">Normal</text>
                        <circle cx="85" cy="15" r="6" fill="#f59e0b"/><text x="98" y="18" fill="white" fontSize="9">Suspicious</text>
                        <circle cx="15" cy="35" r="6" fill="#ef4444"/><text x="28" y="38" fill="white" fontSize="9">Poisoned</text>
                        <circle cx="85" cy="35" r="6" fill="#ef4444"/><text x="98" y="38" fill="white" fontSize="9">Attacker</text>
                        <line x1="10" y1="52" x2="40" y2="52" stroke="#22c55e" strokeWidth="2"/>
                        <text x="48" y="55" fill="white" fontSize="9">Normal Traffic</text>
                        <line x1="90" y1="52" x2="120" y2="52" stroke="#ef4444" strokeWidth="2" strokeDasharray="3,3"/>
                        <text x="128" y="55" fill="white" fontSize="9">Spoofed</text>
                      </g>
                    </svg>
                  </div>
                </CardContent>
              </Card>

              {/* Timeline & Events */}
              <div className="space-y-6">
                {/* Timeline */}
                <Card>
                  <CardHeader>
                    <CardTitle className="text-base">Attack Timeline</CardTitle>
                  </CardHeader>
                  <CardContent>
                    <div className="space-y-2">
                      {vizData.timeline.map((event: any, i: number) => (
                        <div key={i} className="flex items-start gap-3">
                          <div className={`w-2 h-2 rounded-full mt-2 ${
                            event.level === 'danger' ? 'bg-red-500' :
                            event.level === 'warning' ? 'bg-yellow-500' : 'bg-green-500'
                          }`} />
                          <div className="flex-1">
                            <span className="text-xs text-muted-foreground">{event.time}</span>
                            <p className="text-sm">{event.event}</p>
                          </div>
                        </div>
                      ))}
                    </div>
                  </CardContent>
                </Card>

                {/* Recent Attacks */}
                <Card>
                  <CardHeader>
                    <CardTitle className="text-base">Recent Events</CardTitle>
                  </CardHeader>
                  <CardContent>
                    <div className="space-y-2 max-h-48 overflow-y-auto">
                      {vizData.attacks.map((attack: any, i: number) => (
                        <div key={i} className="p-2 bg-muted rounded text-xs space-y-1">
                          <div className="flex justify-between">
                            <Badge variant="outline" className="text-[10px] px-1 py-0">
                              {attack.type.replace(/_/g, ' ')}
                            </Badge>
                            <span className="text-muted-foreground">
                              {new Date(attack.timestamp).toLocaleTimeString()}
                            </span>
                          </div>
                          <p>{attack.details}</p>
                        </div>
                      ))}
                      {(!vizData.attacks || vizData.attacks.length === 0) && (
                        <p className="text-sm text-muted-foreground text-center py-4">
                          No recent events
                        </p>
                      )}
                    </div>
                  </CardContent>
                </Card>

                {/* Statistics */}
                <Card>
                  <CardHeader>
                    <CardTitle className="text-base">Statistics</CardTitle>
                  </CardHeader>
                  <CardContent>
                    <div className="grid grid-cols-2 gap-4">
                      <div className="text-center p-3 bg-muted rounded-lg">
                        <p className="text-2xl font-bold">{vizData.nodes.length}</p>
                        <p className="text-xs text-muted-foreground">Nodes</p>
                      </div>
                      <div className="text-center p-3 bg-muted rounded-lg">
                        <p className="text-2xl font-bold">{vizData.edges.length}</p>
                        <p className="text-xs text-muted-foreground">Connections</p>
                      </div>
                      <div className="text-center p-3 bg-red-100 dark:bg-red-900 rounded-lg">
                        <p className="text-2xl font-bold text-red-600">
                          {vizData.nodes.filter((n: any) => n.status === 'poisoned').length}
                        </p>
                        <p className="text-xs text-red-600">Poisoned</p>
                      </div>
                      <div className="text-center p-3 bg-yellow-100 dark:bg-yellow-900 rounded-lg">
                        <p className="text-2xl font-bold text-yellow-600">
                          {vizData.nodes.filter((n: any) => n.status === 'suspicious').length}
                        </p>
                        <p className="text-xs text-yellow-600">Suspicious</p>
                      </div>
                    </div>
                  </CardContent>
                </Card>
              </div>
            </div>
          )}
        </TabsContent>
      </Tabs>
    </div>
  );
}
