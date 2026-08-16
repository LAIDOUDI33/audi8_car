'use client';

import React, { useState, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Textarea } '@/components/ui/textarea';
import { Badge } from '@/components/ui/badge';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Separator } from '@/components/ui/separator';
import {
  Shield,
  Network,
  Radio,
  Globe,
  Search,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Activity,
  BarChart3,
  Code,
  Eye,
  Lock,
  Unlock,
  Zap,
  Database,
  Cpu,
  Wifi,
  FileText,
  Clock,
  ArrowRightLeft,
  Copy,
  RefreshCw
} from 'lucide-react';

const TUNNELING_PORT = 3121;

// Types
interface DNSTunnelResult {
  queries: string[];
  totalChunks: number;
  encodedSize: number;
}

interface ICMPResult {
  packets: Array<{
    sequence: number;
    payload: string;
    payloadHex: string;
    size: number;
  }>;
  totalPackets: number;
  overhead: number;
}

interface DetectionFinding {
  type: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  confidence: number;
  description: string;
  indicators: string[];
  recommendation: string;
}

interface DGAResult {
  isDGA: boolean;
  confidence: number;
  algorithm?: string;
  characteristics: string[];
  score: number;
}

export default function TunnelingDashboard() {
  const [activeTab, setActiveTab] = useState('dns');
  
  // DNS State
  const [dnsInputData, setDnsInputData] = useState('Secret data to exfiltrate via DNS tunnel');
  const [dnsDomain, setDnsDomain] = useState('tunnel.evil.com');
  const [dnsEncoding, setDnsEncoding] = useState('base32');
  const [dnsEncodedResult, setDnsEncodedResult] = useState<DNSTunnelResult | null>(null);
  const [dnsDecodedResult, setDnsDecodedResult] = useState<string>('');
  const [dnsSimulating, setDnsSimulating] = useState(false);
  const [dnsSimulationResult, setDnsSimulationResult] = useState<any>(null);
  
  // DGA State
  const [dgaDomain, setDgaDomain] = useState('');
  const [dgaResult, setDgaResult] = useState<DGAResult | null>(null);
  
  // ICMP State
  const [icmpInputData, setIcmpInputData] = useState('ICMP covert channel payload data');
  const [icmpPayloadSize, setIcmpPayloadSize] = useState('500');
  const [icmpEncoding, setIcmpEncoding] = useState('raw');
  const [icmpResult, setIcmpResult] = useState<ICMPResult | null>(null);
  const [icmpAnalysisResult, setIcmpAnalysisResult] = useState<any>(null);
  
  // HTTP State
  const [httpInputData, setHttpInputData] = useState('HTTP header exfiltration test data');
  const [httpMethod, setHttpMethod] = useState('header');
  const [httpEncoding, setHttpEncoding] = useState('base64');
  const [httpResult, setHttpResult] = useState<any>(null);
  
  // Detection State
  const [detectionResult, setDetectionResult] = useState<any>(null);
  const [patterns, setPatterns] = useState<any>(null);
  
  // Statistics State
  const [stats, setStats] = useState<any>(null);

  // API Helper
  const apiCall = async (endpoint: string, options?: RequestInit) => {
    try {
      const response = await fetch(`/?XTransformPort=${TUNNELING_PORT}${endpoint}`, {
        headers: { 'Content-Type': 'application/json' },
        ...options
      });
      return await response.json();
    } catch (error) {
      console.error('API Error:', error);
      return { error: 'Failed to connect to service' };
    }
  };

  // DNS Functions
  const handleDNSEncode = async () => {
    const result = await apiCall('/api/dns-tunnel/encode', {
      method: 'POST',
      body: JSON.stringify({
        data: dnsInputData,
        domain: dnsDomain,
        encoding: dnsEncoding,
        chunkSize: 50
      })
    });
    if (result.success) {
      setDnsEncodedResult(result);
    }
  };

  const handleDNSDecode = async () => {
    if (!dnsEncodedResult) return;
    const result = await apiCall('/api/dns-tunnel/decode', {
      method: 'POST',
      body: JSON.stringify({
        queries: dnsEncodedResult.queries.slice(0, 10),
        domain: dnsDomain,
        encoding: dnsEncoding
      })
    });
    if (result.data !== undefined) {
      setDnsDecodedResult(result.data);
    }
  };

  const handleDNSSimulate = async () => {
    setDnsSimulating(true);
    const result = await apiCall('/api/dns-tunnel/simulate', {
      method: 'POST',
      body: JSON.stringify({
        dataSize: dnsInputData.length * 10,
        domain: dnsDomain,
        encoding: dnsEncoding,
        interval: 100,
        noiseRatio: 0.15
      })
    });
    setDnsSimulationResult(result);
    setDnsSimulating(false);
  };

  const handleDGACheck = async () => {
    if (!dgaDomain) return;
    const result = await apiCall(`/api/dga/check?domain=${encodeURIComponent(dgaDomain)}`);
    setDgaResult(result);
  };

  // ICMP Functions
  const handleICMPEncode = async () => {
    const result = await apiCall('/api/icmp-tunnel/encode', {
      method: 'POST',
      body: JSON.stringify({
        data: icmpInputData,
        payloadSize: parseInt(icmpPayloadSize),
        encoding: icmpEncoding
      })
    });
    if (result.success) {
      setIcmpResult(result);
    }
  };

  const handleICMPAnalyze = async () => {
    // Generate sample ICMP packets for analysis
    const samplePackets = Array(20).fill(null).map((_, i) => ({
      type: i % 3 === 0 ? 0 : 8, // Echo reply or request
      code: 0,
      payloadSize: 400 + Math.floor(Math.random() * 800),
      payloadHex: Array(200).fill(0).map(() => 
        Math.floor(Math.random() * 256).toString(16).padStart(2, '0')
      ).join(''),
      timestamp: Date.now() - (20 - i) * 500 + Math.random() * 100,
      srcIp: `192.168.1.${Math.floor(Math.random() * 254) + 1}`,
      dstIp: '93.184.216.34'
    }));
    
    const result = await apiCall('/api/icmp-tunnel/analyze', {
      method: 'POST',
      body: JSON.stringify({ packets: samplePackets })
    });
    setIcmpAnalysisResult(result);
  };

  // HTTP Functions
  const handleHTTPEncode = async () => {
    let endpoint = '/api/http-tunnel/header';
    let body: any = { data: httpInputData, encoding: httpEncoding };
    
    switch (httpMethod) {
      case 'cookie':
        endpoint = '/api/http-tunnel/cookie';
        body = { ...body, domain: 'attacker.com' };
        break;
      case 'user-agent':
        endpoint = '/api/http-tunnel/user-agent';
        body = { data: httpInputData };
        break;
      case 'timestamp':
        endpoint = '/api/http-tunnel/timestamp';
        body = { data: httpInputData };
        break;
    }
    
    const result = await apiCall(endpoint, { method: 'POST', body: JSON.stringify(body) });
    setHttpResult(result);
  };

  // Detection Functions
  const handleDetectAnalyze = async () => {
    const result = await apiCall('/api/detect/analyze', {
      method: 'POST',
      body: JSON.stringify({
        traffic: {
          dnsQueries: Array(30).fill(null).map((_, i) => ({
            timestamp: Date.now() - (30 - i) * 150,
            protocol: 'DNS',
            sourceIP: `10.0.0.${Math.floor(Math.random() * 254) + 1}`,
            destIP: '8.8.8.8',
            dataSize: 40 + Math.floor(Math.random() * 80),
            flags: Math.random() > 0.7 ? ['TUNNEL'] : ['NORMAL'],
            metadata: {
              queryType: Math.random() > 0.8 ? 'TXT' : 'A',
              queryName: `exfil.${i.toString().padStart(4, '0')}.${Array(45).fill(0).map(() => 
                'abcdefghijklmnopqrstuvwxyz234567'[Math.floor(Math.random() * 32)]
              ).join('.')}.evil.com`,
              responseCode: 'NOERROR'
            }
          })),
          icmpPackets: Array(15).fill(null).map((_, i) => ({
            type: 8,
            code: 0,
            payloadSize: 300 + Math.floor(Math.random() * 600),
            payloadHex: Array(300).fill(0).map(() => 
              Math.floor(Math.random() * 256).toString(16).padStart(2, '0')
            ).join(''),
            timestamp: Date.now() - (15 - i) * 300,
            srcIp: `192.168.1.${Math.floor(Math.random() * 254) + 1}`,
            dstIp: '93.184.216.34'
          }))
        }
      })
    });
    setDetectionResult(result);
  };

  const handleGetPatterns = async () => {
    const result = await apiCall('/api/detect/patterns');
    setPatterns(result);
  };

  const handleGetStats = async () => {
    const result = await apiCall('/api/statistics');
    setStats(result);
  };

  // Severity badge helper
  const getSeverityBadge = (severity: string) => {
    const colors: Record<string, string> = {
      critical: 'bg-red-500 text-white',
      high: 'bg-orange-500 text-white',
      medium: 'bg-yellow-500 text-black',
      low: 'bg-blue-500 text-white',
      info: 'bg-gray-500 text-white'
    };
    return (
      <Badge className={colors[severity] || colors.info}>
        {severity.toUpperCase()}
      </Badge>
    );
  };

  // Copy helper
  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
  };

  return (
    <div className="space-y-6 p-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-3xl font-bold flex items-center gap-3">
            <Shield className="h-8 w-8 text-emerald-600" />
            Tunneling Suite
          </h2>
          <p className="text-muted-foreground mt-1">
            DNS/ICMP Covert Channels & Exfiltration Simulation
          </p>
        </div>
        <div className="flex gap-2">
          <Badge variant="outline" className="text-sm">
            Port {TUNNELING_PORT}
          </Badge>
          <Badge variant="outline" className="text-sm">
            Security Audit Tool
          </Badge>
        </div>
      </div>

      <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-4">
        <TabsList className="grid w-full grid-cols-5">
          <TabsTrigger value="dns" className="flex items-center gap-2">
            <Globe className="h-4 w-4" />
            DNS Tunnel
          </TabsTrigger>
          <TabsTrigger value="icmp" className="flex items-center gap-2">
            <Radio className="h-4 w-4" />
            ICMP Tunnel
          </TabsTrigger>
          <TabsTrigger value="http" className="flex items-center gap-2">
            <Network className="h-4 w-4" />
            HTTP Tunnel
          </TabsTrigger>
          <TabsTrigger value="detection" className="flex items-center gap-2">
            <Search className="h-4 w-4" />
            Detection
          </TabsTrigger>
          <TabsTrigger value="statistics" className="flex items-center gap-2">
            <BarChart3 className="h-4 w-4" />
            Statistics
          </TabsTrigger>
        </TabsList>

        {/* ======================================== */}
        {/* DNS TUNNEL TAB */}
        {/* ======================================== */}
        <TabsContent value="dns" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* DNS Encoder */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Lock className="h-5 w-5 text-blue-500" />
                  DNS Encoder
                </CardTitle>
                <CardDescription>
                  Encode data into DNS queries for exfiltration simulation
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div>
                  <label className="text-sm font-medium mb-2 block">Input Data</label>
                  <Textarea
                    value={dnsInputData}
                    onChange={(e) => setDnsInputData(e.target.value)}
                    placeholder="Enter data to encode..."
                    rows={3}
                  />
                </div>
                
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="text-sm font-medium mb-2 block">Target Domain</label>
                    <Input
                      value={dnsDomain}
                      onChange={(e) => setDnsDomain(e.target.value)}
                      placeholder="tunnel.evil.com"
                    />
                  </div>
                  <div>
                    <label className="text-sm font-medium mb-2 block">Encoding</label>
                    <Select value={dnsEncoding} onValueChange={setDnsEncoding}>
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="base32">Base32 (DNS-safe)</SelectItem>
                        <SelectItem value="base64">Base64</SelectItem>
                        <SelectItem value="hex">Hexadecimal</SelectItem>
                        <SelectItem value="binary">Binary</SelectItem>
                        <SelectItem value="txt">TXT Record</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>

                <div className="flex gap-2">
                  <Button onClick={handleDNSEncode} className="flex-1">
                    <Code className="h-4 w-4 mr-2" />
                    Encode Data
                  </Button>
                  <Button onClick={handleDNSDecode} variant="outline" disabled={!dnsEncodedResult}>
                    <Unlock className="h-4 w-4 mr-2" />
                    Decode
                  </Button>
                </div>

                {dnsEncodedResult && (
                  <div className="mt-4 space-y-2">
                    <div className="flex items-center justify-between text-sm">
                      <span><strong>Total Queries:</strong> {dnsEncodedResult.totalChunks}</span>
                      <span><strong>Encoded Size:</strong> {dnsEncodedResult.encodedSize} chars</span>
                    </div>
                    <ScrollArea className="h-48 border rounded-md p-3 bg-muted/50">
                      <div className="space-y-1 font-mono text-xs">
                        {dnsEncodedResult.queries.slice(0, 15).map((q, i) => (
                          <div key={i} className="flex items-center gap-2">
                            <span className="text-muted-foreground">{i}.</span>
                            <span className="truncate flex-1">{q}</span>
                            <Button
                              size="sm"
                              variant="ghost"
                              onClick={() => copyToClipboard(q)}
                            >
                              <Copy className="h-3 w-3" />
                            </Button>
                          </div>
                        ))}
                        {dnsEncodedResult.queries.length > 15 && (
                          <p className="text-muted-foreground text-center py-2">
                            ... and {dnsEncodedResult.queries.length - 15} more queries
                          </p>
                        )}
                      </div>
                    </ScrollArea>
                    {dnsDecodedResult && (
                      <div className="p-3 bg-green-50 dark:bg-green-950 rounded-md">
                        <p className="text-sm"><strong>Decoded:</strong> {dnsDecodedResult}</p>
                      </div>
                    )}
                  </div>
                )}
              </CardContent>
            </Card>

            {/* DNS Simulator */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Activity className="h-5 w-5 text-purple-500" />
                  DNS Tunnel Simulation
                </CardTitle>
                <CardDescription>
                  Simulate realistic DNS tunnel traffic patterns
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <Button 
                  onClick={handleDNSSimulate} 
                  disabled={dnsSimulating}
                  className="w-full"
                >
                  {dnsSimulating ? (
                    <>
                      <RefreshCw className="h-4 w-4 mr-2 animate-spin" />
                      Simulating...
                    </>
                  ) : (
                    <>
                      <Zap className="h-4 w-4 mr-2" />
                      Run Simulation
                    </>
                  )}
                </Button>

                {dnsSimulationResult && (
                  <div className="space-y-3 mt-4">
                    <div className="grid grid-cols-2 gap-3 text-sm">
                      <div className="p-3 bg-muted rounded-md">
                        <p className="text-muted-foreground">Duration</p>
                        <p className="font-semibold text-lg">{dnsSimulationResult.duration}s</p>
                      </div>
                      <div className="p-3 bg-muted rounded-md">
                        <p className="text-muted-foreground">Total Queries</p>
                        <p className="font-semibold text-lg">{dnsSimulationResult.totalQueries}</p>
                      </div>
                      <div className="p-3 bg-muted rounded-md">
                        <p className="text-muted-foreground">Bandwidth Est.</p>
                        <p className="font-semibold text-lg">{dnsSimulationResult.estimatedBandwidth} B/s</p>
                      </div>
                      <div className={`p-3 rounded-md ${
                        dnsSimulationResult.detectionRisk === 'HIGH' ? 'bg-red-50 dark:bg-red-950' :
                        dnsSimulationResult.detectionRisk === 'MEDIUM' ? 'bg-yellow-50 dark:bg-yellow-950' :
                        'bg-green-50 dark:bg-green-950'
                      }`}>
                        <p className="text-muted-foreground">Detection Risk</p>
                        <p className="font-semibold text-lg">{dnsSimulationResult.detectionRisk}</p>
                      </div>
                    </div>

                    <Separator />

                    <div>
                      <h4 className="font-medium mb-2 flex items-center gap-2">
                        <AlertTriangle className="h-4 w-4 text-yellow-500" />
                        Detected Indicators
                      </h4>
                      <div className="space-y-1">
                        {dnsSimulationResult.indicators.map((ind: string, i: number) => (
                          <div key={i} className="flex items-start gap-2 text-sm p-2 bg-yellow-50 dark:bg-yellow-950 rounded">
                            <XCircle className="h-4 w-4 text-yellow-600 mt-0.5 shrink-0" />
                            {ind}
                          </div>
                        ))}
                        {dnsSimulationResult.indicators.length === 0 && (
                          <p className="text-sm text-muted-foreground p-2">No indicators detected</p>
                        )}
                      </div>
                    </div>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>

          {/* DGA Checker */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Search className="h-5 w-5 text-red-500" />
                Domain Generation Algorithm (DGA) Detection
              </CardTitle>
              <CardDescription>
                Detect algorithmically generated domains used by malware C2
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="flex gap-3">
                <Input
                  value={dgaDomain}
                  onChange={(e) => setDgaDomain(e.target.value)}
                  placeholder="Enter domain to check (e.g., abcdefghijklmnop12345.tk)"
                  className="flex-1"
                  onKeyDown={(e) => e.key === 'Enter' && handleDGACheck()}
                />
                <Button onClick={handleDGACheck}>Check Domain</Button>
              </div>

              {dgaResult && (
                <div className={`p-4 rounded-lg border ${
                  dgaResult.isDGA 
                    ? 'bg-red-50 border-red-200 dark:bg-red-950 dark:border-red-800' 
                    : 'bg-green-50 border-green-200 dark:bg-green-950 dark:border-green-800'
                }`}>
                  <div className="flex items-center gap-3 mb-3">
                    {dgaResult.isDGA ? (
                      <XCircle className="h-8 w-8 text-red-500" />
                    ) : (
                      <CheckCircle2 className="h-8 w-8 text-green-500" />
                    )}
                    <div>
                      <p className="font-semibold text-lg">
                        {dgaResult.isDGA ? 'DGA Domain Detected' : 'Legitimate Domain'}
                      </p>
                      <p className="text-sm text-muted-foreground">
                        Confidence: {dgaResult.confidence}% | Score: {dgaResult.score}/100
                      </p>
                    </div>
                    {getSeverityBadge(dgaResult.isDGA ? 'high' : 'low')}
                  </div>

                  {dgaResult.algorithm && (
                    <p className="text-sm mb-2"><strong>Algorithm:</strong> {dgaResult.algorithm}</p>
                  )}

                  <div className="space-y-1">
                    <p className="font-medium text-sm">Characteristics:</p>
                    {dgaResult.characteristics.map((char, i) => (
                      <div key={i} className="flex items-center gap-2 text-sm ml-2">
                        <ArrowRightLeft className="h-3 w-3 text-muted-foreground" />
                        {char}
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* ======================================== */}
        {/* ICMP TUNNEL TAB */}
        {/* ======================================== */}
        <TabsContent value="icmp" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* ICMP Encoder */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Lock className="h-5 w-5 text-cyan-500" />
                  ICMP Payload Encoder
                </CardTitle>
                <CardDescription>
                  Encode data into ICMP echo payloads for tunnel simulation
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div>
                  <label className="text-sm font-medium mb-2 block">Input Data</label>
                  <Textarea
                    value={icmpInputData}
                    onChange={(e) => setIcmpInputData(e.target.value)}
                    placeholder="Data to encode in ICMP..."
                    rows={3}
                  />
                </div>

                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="text-sm font-medium mb-2 block">Payload Size (bytes)</label>
                    <Input
                      type="number"
                      value={icmpPayloadSize}
                      onChange={(e) => setIcmpPayloadSize(e.target.value)}
                      min="32"
                      max="1472"
                    />
                  </div>
                  <div>
                    <label className="text-sm font-medium mb-2 block">Encoding</label>
                    <Select value={icmpEncoding} onValueChange={setIcmpEncoding}>
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="raw">Raw Bytes</SelectItem>
                        <SelectItem value="base64">Base64</SelectItem>
                        <SelectItem value="xor">XOR Obfuscation</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>

                <Button onClick={handleICMPEncode} className="w-full">
                  <Code className="h-4 w-4 mr-2" />
                  Generate ICMP Packets
                </Button>

                {icmpResult && (
                  <div className="mt-4 space-y-2">
                    <div className="flex items-center justify-between text-sm">
                      <span><strong>Total Packets:</strong> {icmpResult.totalPackets}</span>
                      <span><strong>Overhead:</strong> {icmpResult.overhead} bytes</span>
                    </div>
                    <ScrollArea className="h-48 border rounded-md p-3 bg-muted/50">
                      <div className="space-y-2 font-mono text-xs">
                        {icmpResult.packets.slice(0, 10).map((pkt, i) => (
                          <div key={i} className="p-2 bg-background rounded">
                            <div className="flex justify-between">
                              <span>Seq: {pkt.sequence}</span>
                              <span>Size: {pkt.size} bytes</span>
                            </div>
                            <p className="text-muted-foreground truncate mt-1">{pkt.payloadHex.substring(0, 60)}...</p>
                          </div>
                        ))}
                      </div>
                    </ScrollArea>
                  </div>
                )}
              </CardContent>
            </Card>

            {/* ICMP Analyzer */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Eye className="h-5 w-5 text-orange-500" />
                  ICMP Traffic Analyzer
                </CardTitle>
                <CardDescription>
                  Analyze ICMP traffic for tunnel detection patterns
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <Button onClick={handleICMPAnalyze} className="w-full">
                  <Search className="h-4 w-4 mr-2" />
                  Analyze Sample Traffic
                </Button>

                {icmpAnalysisResult && (
                  <div className="space-y-3 mt-4">
                    <div className={`p-4 rounded-lg border ${
                      icmpAnalysisResult.isTunnel 
                        ? 'bg-red-50 border-red-200 dark:bg-red-950 dark:border-red-800' 
                        : 'bg-green-50 border-green-200 dark:bg-green-950 dark:border-green-800'
                    }`}>
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          {icmpAnalysisResult.isTunnel ? (
                            <AlertTriangle className="h-6 w-6 text-red-500" />
                          ) : (
                            <CheckCircle2 className="h-6 w-6 text-green-500" />
                          )}
                          <span className="font-semibold">
                            {icmpAnalysisResult.isTunnel ? 'Tunnel Detected!' : 'No Tunnel Detected'}
                          </span>
                        </div>
                        <div className="text-right">
                          <p className="text-sm text-muted-foreground">Confidence</p>
                          <p className="font-bold text-lg">{icmpAnalysisResult.confidence}%</p>
                        </div>
                      </div>
                      {icmpAnalysisResult.tunnelType !== 'none' && (
                        <p className="text-sm mt-2">
                          <strong>Type:</strong> {icmpAnalysisResult.tunnelType}
                        </p>
                      )}
                    </div>

                    <div className="grid grid-cols-3 gap-2 text-sm">
                      <div className="p-2 bg-muted rounded text-center">
                        <p className="text-muted-foreground">Avg Size</p>
                        <p className="font-semibold">{icmpAnalysisResult.statistics.avgPayloadSize}B</p>
                      </div>
                      <div className="p-2 bg-muted rounded text-center">
                        <p className="text-muted-foreground">Max Size</p>
                        <p className="font-semibold">{icmpAnalysisResult.statistics.maxPayloadSize}B</p>
                      </div>
                      <div className="p-2 bg-muted rounded text-center">
                        <p className="text-muted-foreground">Freq</p>
                        <p className="font-semibold">{icmpAnalysisResult.statistics.packetFrequency}/s</p>
                      </div>
                    </div>

                    {icmpAnalysisResult.findings.length > 0 && (
                      <div className="space-y-2">
                        <h4 className="font-medium text-sm">Findings:</h4>
                        {icmpAnalysisResult.findings.slice(0, 5).map((f: DetectionFinding, i: number) => (
                          <div key={i} className="p-2 border rounded text-sm">
                            <div className="flex items-center justify-between">
                              <span className="font-medium">{f.description}</span>
                              {getSeverityBadge(f.severity)}
                            </div>
                            <p className="text-muted-foreground mt-1">{f.recommendation}</p>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </CardContent>
            </Card>
          </div>

          {/* ICMP Info Cards */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center gap-3">
                  <div className="p-2 bg-blue-100 dark:bg-blue-900 rounded-lg">
                    <Wifi className="h-6 w-6 text-blue-600" />
                  </div>
                  <div>
                    <p className="text-sm text-muted-foreground">Max Payload</p>
                    <p className="font-semibold">1472 bytes</p>
                  </div>
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center gap-3">
                  <div className="p-2 bg-purple-100 dark:bg-purple-900 rounded-lg">
                    <Database className="h-6 w-6 text-purple-600" />
                  </div>
                  <div>
                    <p className="text-sm text-muted-foreground">Est. Bandwidth</p>
                    <p className="font-semibold">~1 KB/s</p>
                  </div>
                </div>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-6">
                <div className="flex items-center gap-3">
                  <div className="p-2 bg-red-100 dark:bg-red-900 rounded-lg">
                    <Shield className="h-6 w-6 text-red-600" />
                  </div>
                  <div>
                    <p className="text-sm text-muted-foreground">Detection Difficulty</p>
                    <p className="font-semibold">Hard</p>
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* ======================================== */}
        {/* HTTP COVERT CHANNEL TAB */}
        {/* ======================================== */}
        <TabsContent value="http" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* HTTP Encoder */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Lock className="h-5 w-5 text-indigo-500" />
                  HTTP Covert Channel Encoder
                </CardTitle>
                <CardDescription>
                  Hide data in HTTP requests using various techniques
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div>
                  <label className="text-sm font-medium mb-2 block">Input Data</label>
                  <Textarea
                    value={httpInputData}
                    onChange={(e) => setHttpInputData(e.target.value)}
                    placeholder="Data to hide in HTTP..."
                    rows={3}
                  />
                </div>

                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="text-sm font-medium mb-2 block">Method</label>
                    <Select value={httpMethod} onValueChange={setHttpMethod}>
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="header">Custom Header</SelectItem>
                        <SelectItem value="cookie">Cookie Values</SelectItem>
                        <SelectItem value="user-agent">User-Agent</SelectItem>
                        <SelectItem value="timestamp">Timestamp Channel</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div>
                    <label className="text-sm font-medium mb-2 block">Encoding</label>
                    <Select value={httpEncoding} onValueChange={setHttpEncoding}>
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="base64">Base64</SelectItem>
                        <SelectItem value="url">URL Encoding</SelectItem>
                        <SelectItem value="hex">Hexadecimal</SelectItem>
                        <SelectItem value="gzip">Gzip+Base64</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>

                <Button onClick={handleHTTPEncode} className="w-full">
                  <Code className="h-4 w-4 mr-2" />
                  Encode & Simulate
                </Button>

                {httpResult && (
                  <div className="mt-4 space-y-3">
                    {httpMethod === 'header' && httpResult.headers && (
                      <div>
                        <h4 className="font-medium text-sm mb-2">Generated Headers:</h4>
                        <ScrollArea className="h-40 border rounded-md p-3 bg-muted/50">
                          <div className="space-y-1 font-mono text-xs">
                            {Object.entries(httpResult.headers).map(([key, val]) => (
                              <div key={key} className="p-1 bg-background rounded">
                                <span className="text-purple-600">{key}:</span>{' '}
                                <span className="truncate block">{String(val).substring(0, 80)}...</span>
                              </div>
                            ))}
                          </div>
                        </ScrollArea>
                      </div>
                    )}

                    {httpMethod === 'cookie' && httpResult.cookies && (
                      <div>
                        <h4 className="font-medium text-sm mb-2">Generated Cookies ({httpResult.cookieCount}):</h4>
                        <ScrollArea className="h-40 border rounded-md p-3 bg-muted/50">
                          <div className="space-y-1 font-mono text-xs">
                            {httpResult.cookies.slice(0, 8).map((c: any, i: number) => (
                              <div key={i} className="p-1 bg-background rounded">
                                <span className="text-orange-600">{c.name}</span>=
                                <span className="truncate">{c.value.substring(0, 50)}...</span>
                              </div>
                            ))}
                          </div>
                        </ScrollArea>
                      </div>
                    )}

                    {httpMethod === 'user-agent' && httpResult.userAgents && (
                      <div>
                        <h4 className="font-medium text-sm mb-2">User-Agent Strings ({httpResult.userAgents.length}):</h4>
                        <ScrollArea className="h-40 border rounded-md p-3 bg-muted/50">
                          <div className="space-y-1 font-mono text-xs">
                            {httpResult.userAgents.slice(0, 5).map((ua: string, i: number) => (
                              <div key={i} className="p-1 bg-background rounded break-all">
                                {ua.substring(0, 120)}...
                              </div>
                            ))}
                          </div>
                        </ScrollArea>
                      </div>
                    )}

                    {httpMethod === 'timestamp' && httpResult.timestamps && (
                      <div>
                        <h4 className="font-medium text-sm mb-2">Timestamp Channel ({httpResult.timestamps.length} values):</h4>
                        <div className="p-3 bg-muted rounded text-sm font-mono">
                          <p className="mb-2 text-muted-foreground">Decoding Key:</p>
                          <p className="mb-3 text-xs break-all">{httpResult.decodingKey}</p>
                          <p className="text-muted-foreground">Sample Timestamps:</p>
                          <p className="text-xs">
                            [{httpResult.timestamps.slice(0, 5).join(', ')}...]
                          </p>
                        </div>
                      </div>
                    )}

                    <div className="flex gap-3 text-sm text-muted-foreground">
                      <span>Requests: {httpResult.requests || httpResult.cookies?.length || httpResult.userAgents?.length || httpResult.timestamps?.length}</span>
                      <span>Technique: {httpResult.technique || 'HTTP Header Exfil'}</span>
                    </div>
                  </div>
                )}
              </CardContent>
            </Card>

            {/* HTTP Techniques Overview */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <FileText className="h-5 w-5 text-teal-500" />
                  Covert Channel Techniques
                </CardTitle>
                <CardDescription>
                  Overview of HTTP-based data hiding methods
                </CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-3">
                  {[
                    { name: 'Header Exfil', desc: 'Hide data in custom HTTP headers', risk: 'medium' as const, bw: '~200 KB/s' },
                    { name: 'Cookie Exfil', desc: 'Encode data in cookie values', risk: 'medium' as const, bw: '~50 KB/s' },
                    { name: 'UA Encoding', desc: 'Embed in User-Agent strings', risk: 'high' as const, bw: '~100 KB/s' },
                    { name: 'Timestamp Channel', desc: 'Use request timing as data carrier', risk: 'hard' as const, bw: '~10 B/s' },
                    { name: 'URL Parameters', desc: 'Embed in GET request parameters', risk: 'easy' as const, bw: '~100 KB/s' },
                    { name: 'Steganography', desc: 'Hide in whitespace/formatting', risk: 'hard' as const, bw: 'Variable' }
                  ].map((tech, i) => (
                    <div key={i} className="flex items-center justify-between p-3 border rounded-lg hover:bg-muted/50 transition-colors">
                      <div>
                        <p className="font-medium">{tech.name}</p>
                        <p className="text-sm text-muted-foreground">{tech.desc}</p>
                      </div>
                      <div className="text-right">
                        {getSeverityBadge(tech.risk)}
                        <p className="text-xs text-muted-foreground mt-1">{tech.bw}</p>
                      </div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* ======================================== */}
        {/* DETECTION TAB */}
        {/* ======================================== */}
        <TabsContent value="detection" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Analysis Panel */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Search className="h-5 w-5 text-rose-500" />
                  Traffic Analysis Engine
                </CardTitle>
                <CardDescription>
                  Run comprehensive covert channel detection analysis
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <Button onClick={handleDetectAnalyze} className="w-full" size="lg">
                  <Cpu className="h-5 w-5 mr-2" />
                  Run Full Analysis
                </Button>

                {detectionResult && (
                  <div className="space-y-4 mt-4">
                    <div className={`p-4 rounded-lg border ${
                      detectionResult.riskScore >= 70 ? 'bg-red-50 border-red-200 dark:bg-red-950 dark:border-red-800' :
                      detectionResult.riskScore >= 40 ? 'bg-yellow-50 border-yellow-200 dark:bg-yellow-950 dark:border-yellow-800' :
                      'bg-green-50 border-green-200 dark:bg-green-950 dark:border-green-800'
                    }`}>
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-3">
                          {detectionResult.riskScore >= 70 ? (
                            <AlertTriangle className="h-8 w-8 text-red-500" />
                          ) : detectionResult.riskScore >= 40 ? (
                            <AlertTriangle className="h-8 w-8 text-yellow-500" />
                          ) : (
                            <CheckCircle2 className="h-8 w-8 text-green-500" />
                          )}
                          <div>
                            <p className="font-bold text-xl uppercase">
                              {detectionResult.overallRisk} RISK
                            </p>
                            <p className="text-sm text-muted-foreground">
                              Score: {detectionResult.riskScore}/100
                            </p>
                          </div>
                        </div>
                      </div>
                    </div>

                    <div className="grid grid-cols-3 gap-2">
                      <div className="p-3 bg-blue-50 dark:bg-blue-950 rounded text-center">
                        <p className="text-2xl font-bold text-blue-600">{detectionResult.summary.dnsFindings}</p>
                        <p className="text-xs text-muted-foreground">DNS Findings</p>
                      </div>
                      <div className="p-3 bg-cyan-50 dark:bg-cyan-950 rounded text-center">
                        <p className="text-2xl font-bold text-cyan-600">{detectionResult.summary.icmpFindings}</p>
                        <p className="text-xs text-muted-foreground">ICMP Findings</p>
                      </div>
                      <div className="p-3 bg-purple-50 dark:bg-purple-950 rounded text-center">
                        <p className="text-2xl font-bold text-purple-600">{detectionResult.summary.httpFindings}</p>
                        <p className="text-xs text-muted-foreground">HTTP Findings</p>
                      </div>
                    </div>

                    {detectionResult.findings.length > 0 && (
                      <div>
                        <h4 className="font-medium mb-2">Detailed Findings:</h4>
                        <ScrollArea className="h-60 border rounded-md p-3">
                          <div className="space-y-3">
                            {detectionResult.findings.map((f: DetectionFinding, i: number) => (
                              <div key={i} className="p-3 border rounded-lg">
                                <div className="flex items-start justify-between gap-2">
                                  <p className="font-medium">{f.description}</p>
                                  {getSeverityBadge(f.severity)}
                                </div>
                                <p className="text-sm text-muted-foreground mt-1">
                                  Confidence: {f.confidence}%
                                </p>
                                <p className="text-sm mt-2">{f.recommendation}</p>
                                <div className="flex flex-wrap gap-1 mt-2">
                                  {f.indicators.map((ind, j) => (
                                    <Badge key={j} variant="outline" className="text-xs">
                                      {ind}
                                    </Badge>
                                  ))}
                                </div>
                              </div>
                            ))}
                          </div>
                        </ScrollArea>
                      </div>
                    )}

                    {detectionResult.recommendations.length > 0 && (
                      <div>
                        <h4 className="font-medium mb-2">Recommendations:</h4>
                        <ul className="space-y-1">
                          {detectionResult.recommendations.map((rec: string, i: number) => (
                            <li key={i} className="flex items-start gap-2 text-sm">
                              <ArrowRightLeft className="h-4 w-4 text-muted-foreground mt-0.5 shrink-0" />
                              {rec}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                )}
              </CardContent>
            </Card>

            {/* Pattern Library */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Database className="h-5 w-5 text-amber-500" />
                  Detection Pattern Library
                </CardTitle>
                <CardDescription>
                  Browse available detection patterns and signatures
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <Button onClick={handleGetPatterns} variant="outline" className="w-full">
                  Load Patterns
                </Button>

                {patterns && (
                  <div className="space-y-4">
                    {patterns.categories.map((cat: any, catIdx: number) => (
                      <div key={catIdx} className="border rounded-lg overflow-hidden">
                        <div className="p-3 bg-muted font-medium flex items-center justify-between">
                          <span>{cat.name}</span>
                          <Badge variant="secondary">{cat.patterns.length} patterns</Badge>
                        </div>
                        <div className="divide-y">
                          {cat.patterns.slice(0, 4).map((pattern: any, patIdx: number) => (
                            <div key={patIdx} className="p-3 hover:bg-muted/50 transition-colors">
                              <div className="flex items-center justify-between mb-1">
                                <span className="font-medium text-sm">{pattern.name}</span>
                                {getSeverityBadge(pattern.severity)}
                              </div>
                              <p className="text-xs text-muted-foreground line-clamp-2">
                                {pattern.description}
                              </p>
                              <div className="flex gap-2 mt-2">
                                <Badge variant="outline" className="text-xs">{pattern.id}</Badge>
                                <span className="text-xs text-muted-foreground">
                                  FP Rate: {pattern.falsePositiveRate}
                                </span>
                              </div>
                            </div>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* ======================================== */}
        {/* STATISTICS TAB */}
        {/* ======================================== */}
        <TabsContent value="statistics" className="space-y-4">
          <div className="flex justify-end">
            <Button onClick={handleGetStats} variant="outline">
              <RefreshCw className="h-4 w-4 mr-2" />
              Refresh Statistics
            </Button>
          </div>

          {stats ? (
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
              <Card>
                <CardContent className="pt-6">
                  <div className="flex items-center gap-3">
                    <div className="p-3 bg-blue-100 dark:bg-blue-900 rounded-full">
                      <Activity className="h-6 w-6 text-blue-600" />
                    </div>
                    <div>
                      <p className="text-sm text-muted-foreground">Total Simulations</p>
                      <p className="text-3xl font-bold">{stats.totalSimulations}</p>
                    </div>
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardContent className="pt-6">
                  <div className="flex items-center gap-3">
                    <div className="p-3 bg-green-100 dark:bg-green-900 rounded-full">
                      <Globe className="h-6 w-6 text-green-600" />
                    </div>
                    <div>
                      <p className="text-sm text-muted-foreground">DNS Tunnels Detected</p>
                      <p className="text-3xl font-bold">{stats.dnsTunnelsDetected}</p>
                    </div>
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardContent className="pt-6">
                  <div className="flex items-center gap-3">
                    <div className="p-3 bg-cyan-100 dark:bg-cyan-900 rounded-full">
                      <Radio className="h-6 w-6 text-cyan-600" />
                    </div>
                    <div>
                      <p className="text-sm text-muted-foreground">ICMP Tunnels Detected</p>
                      <p className="text-3xl font-bold">{stats.icmpTunnelsDetected}</p>
                    </div>
                  </div>
                </CardContent>
              </Card>

              <Card>
                <CardContent className="pt-6">
                  <div className="flex items-center gap-3">
                    <div className="p-3 bg-purple-100 dark:bg-purple-900 rounded-full">
                      <Network className="h-6 w-6 text-purple-600" />
                    </div>
                    <div>
                      <p className="text-sm text-muted-foreground">HTTP Tunnels Detected</p>
                      <p className="text-3xl font-bold">{stats.httpTunnelsDetected}</p>
                    </div>
                  </div>
                </CardContent>
              </Card>

              <Card className="md:col-span-2">
                <CardHeader>
                  <CardTitle className="text-lg">Average Detection Confidence</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="flex items-center gap-4">
                    <div className="flex-1 h-4 bg-muted rounded-full overflow-hidden">
                      <div 
                        className="h-full bg-gradient-to-r from-green-500 via-yellow-500 to-red-500 transition-all duration-500"
                        style={{ width: `${stats.averageDetectionConfidence}%` }}
                      />
                    </div>
                    <span className="font-bold text-xl w-16 text-right">
                      {Math.round(stats.averageDetectionConfidence)}%
                    </span>
                  </div>
                </CardContent>
              </Card>

              <Card className="md:col-span-2">
                <CardHeader>
                  <CardTitle className="text-lg">Bandwidth Estimates by Protocol</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="space-y-4">
                    {[
                      { protocol: 'DNS', ...stats.bandwidthEstimates.dns, color: 'bg-blue-500' },
                      { protocol: 'ICMP', ...stats.bandwidthEstimates.icmp, color: 'bg-cyan-500' },
                      { protocol: 'HTTP', ...stats.bandwidthEstimates.http, color: 'bg-purple-500' }
                    ].map((bw, i) => (
                      <div key={i} className="space-y-1">
                        <div className="flex justify-between text-sm">
                          <span className="font-medium">{bw.protocol}</span>
                          <span className="text-muted-foreground">
                            {bw.min === Infinity ? '-' : `${bw.min}-${bw.max}`} KB/s avg
                          </span>
                        </div>
                        <div className="h-2 bg-muted rounded-full overflow-hidden">
                          <div 
                            className={`h-full ${bw.color} transition-all`}
                            style={{ width: `${Math.min(100, (bw.avg / 500) * 100)}%` }}
                          />
                        </div>
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>
            </div>
          ) : (
            <Card>
              <CardContent className="py-12 text-center">
                <BarChart3 className="h-12 w-12 mx-auto text-muted-foreground mb-4" />
                <p className="text-muted-foreground">Click "Refresh Statistics" to load current statistics</p>
              </CardContent>
            </Card>
          )}
        </TabsContent>
      </Tabs>
    </div>
  );
}
