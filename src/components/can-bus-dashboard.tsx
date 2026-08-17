'use client';

import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Badge } from '@/components/ui/badge';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Textarea } from '@/components/ui/textarea';
import { Separator } from '@/components/ui/separator';
import { ScrollArea } from '@/components/ui/scroll-area';
import { 
  Car, Radio, Zap, Shield, Wrench, Database, Play, Square, RefreshCw,
  AlertTriangle, CheckCircle, XCircle, Info, Search, Copy, Download,
  Activity, Cpu, Lock, Unlock, Eye, EyeOff, Terminal, FileText,
  Gauge, Settings, Network, Bug, Key, Thermometer, Battery, Wind
} from 'lucide-react';

// Types
interface CANFrame {
  id: string;
  idHex: string;
  isExtended: boolean;
  dlc: number;
  data: string[];
  dataHex: string;
  timestamp: string;
  bus: string;
  flags?: string;
}

interface CaptureResult {
  config: {
    interface: string;
    duration: string;
    filters: string[];
    frameCount: number;
  };
  frames: CANFrame[];
  statistics: {
    totalCaptured: number;
    standardFrames: number;
    extendedFrames: number;
    errorFrames: number;
    uniqueIDs: number;
    captureDuration: string;
  };
}

interface InjectionResult {
  injectedFrame: CANFrame;
  injectionCount: number;
  interval: number;
  affectedSystem: string;
  riskAssessment: {
    level: string;
    risks: string[];
    recommendation: string;
  };
  generatedCommand: string;
}

interface FuzzResult {
  sessionId: string;
  config: {
    targetId: string;
    strategy: string;
    range: { start: string; end: string };
    mutationsPerId: number;
    delayMs: number;
  };
  results: Array<{
    id: string;
    data: string;
    response: string | null;
    anomalyDetected: boolean;
  }>;
  statistics: {
    totalMutations: number;
    anomaliesFound: number;
    responsiveIds: string[];
    crashedSystems: string[];
  };
}

interface VehicleInfo {
  make: string;
  model: string;
  years: number[];
  protocol: string;
  obdPort: string;
  knownVulnerabilities: string[];
  ecus: string[];
  notes: string;
}

// API helper
const CAN_BUS_PORT = 3146;

async function canBusAPI(endpoint: string, options?: RequestInit): Promise<Response> {
  return fetch(`/api/can-bus${endpoint}?XTransformPort=${CAN_BUS_PORT}`, {
    headers: { 'Content-Type': 'application/json', ...options?.headers },
    ...options,
  });
}

// Main Component
export function CANBusDashboard() {
  const [activeTab, setActiveTab] = useState('sniffer');
  
  return (
    <div className="container mx-auto p-4 space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="p-3 bg-gradient-to-br from-orange-500 to-red-600 rounded-xl shadow-lg">
            <Car className="h-8 w-8 text-white" />
          </div>
          <div>
            <h1 className="text-3xl font-bold bg-gradient-to-r from-orange-600 to-red-600 bg-clip-text text-transparent">
              Vehicle CAN Bus Security Tool
            </h1>
            <p className="text-muted-foreground">Automotive Cybersecurity Testing & Assessment Platform</p>
          </div>
        </div>
        <Badge variant="outline" className="text-sm px-4 py-2 border-orange-300 text-orange-600">
          <Radio className="w-4 h-4 mr-2" />
          Port 3146
        </Badge>
      </div>

      {/* Main Content */}
      <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-6">
        <TabsList className="grid w-full grid-cols-6 lg:grid-cols-6 gap-2 h-auto p-2">
          <TabsTrigger value="sniffer" className="gap-2 data-[state=active]:bg-orange-500 data-[state=active]:text-white">
            <Eye className="w-4 h-4" />
            <span className="hidden sm:inline">Sniffer</span>
          </TabsTrigger>
          <TabsTrigger value="injection" className="gap-2 data-[state=active]:bg-red-500 data-[state=active]:text-white">
            <Zap className="w-4 h-4" />
            <span className="hidden sm:inline">Injection</span>
          </TabsTrigger>
          <TabsTrigger value="fuzzing" className="gap-2 data-[state=active]:bg-purple-500 data-[state=active]:text-white">
            <Bug className="w-4 h-4" />
            <span className="hidden sm:inline">Fuzzing</span>
          </TabsTrigger>
          <TabsTrigger value="analysis" className="gap-2 data-[state=active]:bg-blue-500 data-[state=active]:text-white">
            <Activity className="w-4 h-4" />
            <span className="hidden sm:inline">Analysis</span>
          </TabsTrigger>
          <TabsTrigger value="vehicles" className="gap-2 data-[state=active]:bg-green-500 data-[state=active]:text-white">
            <Car className="w-4 h-4" />
            <span className="hidden sm:inline">Vehicles</span>
          </TabsTrigger>
          <TabsTrigger value="tools" className="gap-2 data-[state=active]:bg-gray-700 data-[state=active]:text-white">
            <Wrench className="w-4 h-4" />
            <span className="hidden sm:inline">Tools</span>
          </TabsTrigger>
        </TabsList>

        {/* Sniffer Tab */}
        <TabsContent value="sniffer" className="space-y-6">
          <SnifferPanel />
        </TabsContent>

        {/* Injection Tab */}
        <TabsContent value="injection" className="space-y-6">
          <InjectionPanel />
        </TabsContent>

        {/* Fuzzing Tab */}
        <TabsContent value="fuzzing" className="space-y-6">
          <FuzzingPanel />
        </TabsContent>

        {/* Analysis Tab */}
        <TabsContent value="analysis" className="space-y-6">
          <AnalysisPanel />
        </TabsContent>

        {/* Vehicles Tab */}
        <TabsContent value="vehicles" className="space-y-6">
          <VehiclesPanel />
        </TabsContent>

        {/* Tools Tab */}
        <TabsContent value="tools" className="space-y-6">
          <ToolsPanel />
        </TabsContent>
      </Tabs>
    </div>
  );
}

// Sniffer Panel Component
function SnifferPanel() {
  const [isCapturing, setIsCapturing] = useState(false);
  const [captureResult, setCaptureResult] = useState<CaptureResult | null>(null);
  const [selectedInterface, setSelectedInterface] = useState('can0');
  const [frameLimit, setFrameLimit] = useState(100);
  const [filterIds, setFilterIds] = useState('');
  const [loading, setLoading] = useState(false);

  const startCapture = async () => {
    setLoading(true);
    try {
      const res = await canBusAPI('/sniff/capture', {
        method: 'POST',
        body: JSON.stringify({
          interface: selectedInterface,
          maxFrames: frameLimit,
          filters: filterIds ? filterIds.split(',').map(f => f.trim()) : [],
          extended: true
        })
      });
      const data = await res.json();
      if (data.success) {
        setCaptureResult(data.data);
        setIsCapturing(false);
      }
    } catch (error) {
      console.error('Capture error:', error);
    }
    setLoading(false);
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
      {/* Capture Controls */}
      <Card className="lg:col-span-1">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Eye className="w-5 h-5 text-blue-500" />
            Capture Configuration
          </CardTitle>
          <CardDescription>Configure CAN bus capture parameters</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="interface">CAN Interface</Label>
            <Select value={selectedInterface} onValueChange={setSelectedInterface}>
              <SelectTrigger>
                <SelectValue placeholder="Select interface" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="can0">can0</SelectItem>
                <SelectItem value="can1">can1</SelectItem>
                <SelectItem value="vcan0">vcan0 (Virtual)</SelectItem>
                <SelectItem value="slcan0">slcan0 (USB)</SelectItem>
              </SelectContent>
            </Select>
          </div>
          
          <div className="space-y-2">
            <Label htmlFor="frameLimit">Max Frames</Label>
            <Input
              id="frameLimit"
              type="number"
              value={frameLimit}
              onChange={(e) => setFrameLimit(parseInt(e.target.value) || 100)}
              min="10"
              max="10000"
            />
          </div>
          
          <div className="space-y-2">
            <Label htmlFor="filters">ID Filters (comma-separated)</Label>
            <Input
              id="filters"
              placeholder="e.g., 140, 180, 200-2FF"
              value={filterIds}
              onChange={(e) => setFilterIds(e.target.value)}
            />
          </div>
          
          <Button 
            onClick={startCapture} 
            disabled={loading}
            className="w-full bg-blue-600 hover:bg-blue-700"
          >
            {loading ? (
              <>
                <RefreshCw className="w-4 h-4 mr-2 animate-spin" />
                Capturing...
              </>
            ) : (
              <>
                <Play className="w-4 h-4 mr-2" />
                Start Capture
              </>
            )}
          </Button>
          
          <Button 
            variant="outline" 
            onClick={() => setCaptureResult(null)}
            className="w-full"
          >
            <Square className="w-4 h-4 mr-2" />
            Clear Results
          </Button>
        </CardContent>
      </Card>

      {/* Capture Results */}
      <Card className="lg:col-span-2">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Terminal className="w-5 h-5 text-green-500" />
            Captured Frames
          </CardTitle>
          <CardDescription>
            {captureResult ? `${captureResult.statistics.totalCaptured} frames captured` : 'No capture data'}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {captureResult ? (
            <div className="space-y-4">
              {/* Statistics Grid */}
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                <StatCard label="Total Frames" value={captureResult.statistics.totalCaptured.toString()} icon={<Activity className="w-4 h-4" />} color="blue" />
                <StatCard label="Standard (11-bit)" value={captureResult.statistics.standardFrames.toString()} icon={<Network className="w-4 h-4" />} color="green" />
                <StatCard label="Extended (29-bit)" value={captureResult.statistics.extendedFrames.toString()} icon={<Network className="w-4 h-4" />} color="purple" />
                <StatCard label="Error Frames" value={captureResult.statistics.errorFrames.toString()} icon={<AlertTriangle className="w-4 h-4" />} color="red" />
              </div>
              
              {/* Frame Table */}
              <ScrollArea className="h-[400px] rounded-md border">
                <table className="w-full text-sm">
                  <thead className="sticky top-0 bg-background">
                    <tr className="border-b">
                      <th className="p-2 text-left font-medium">Timestamp</th>
                      <th className="p-2 text-left font-medium">ID</th>
                      <th className="p-2 text-left font-medium">DLC</th>
                      <th className="p-2 text-left font-medium">Data</th>
                      <th className="p-2 text-left font-medium">Flags</th>
                    </tr>
                  </thead>
                  <tbody>
                    {captureResult.frames.slice(0, 100).map((frame, idx) => (
                      <tr key={idx} className={`border-b hover:bg-muted/50 ${frame.flags === 'ERR' ? 'bg-red-50' : ''}`}>
                        <td className="p-2 font-mono text-xs">{new Date(frame.timestamp).toLocaleTimeString()}</td>
                        <td className="p-2">
                          <Badge variant={frame.isExtended ? "default" : "secondary"} className="font-mono text-xs">
                            {frame.id}
                          </Badge>
                        </td>
                        <td className="p-2 font-mono">{frame.dlc}</td>
                        <td className="p-2 font-mono text-xs">{frame.dataHex || '-'}</td>
                        <td className="p-2">
                          {frame.flags && <Badge variant="destructive" className="text-xs">{frame.flags}</Badge>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </ScrollArea>
              
              {captureResult.frames.length > 100 && (
                <p className="text-center text-muted-foreground text-sm">
                  Showing 100 of {captureResult.frames.length} frames
                </p>
              )}
            </div>
          ) : (
            <div className="flex flex-col items-center justify-center h-[400px] text-muted-foreground">
              <Eye className="w-16 h-16 mb-4 opacity-20" />
              <p className="text-lg font-medium">No Capture Data</p>
              <p className="text-sm">Configure and start a capture session to see results</p>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

// Injection Panel Component
function InjectionPanel() {
  const [canId, setCanId] = useState('140');
  const [dataBytes, setDataBytes] = useState(['00', '00', '00', '00', '00', '00', '00', '00']);
  const [bus, setBus] = useState('can0');
  const [interval, setInterval] = useState(0);
  const [count, setCount] = useState(1);
  const [result, setResult] = useState<InjectionResult | null>(null);
  const [loading, setLoading] = useState(false);

  const handleDataChange = (index: number, value: string) => {
    const newData = [...dataBytes];
    newData[index] = value.slice(0, 2).toUpperCase();
    setDataBytes(newData);
  };

  const injectFrame = async () => {
    setLoading(true);
    try {
      const res = await canBusAPI('/inject/frame', {
        method: 'POST',
        body: JSON.stringify({
          id: canId.startsWith('0x') ? canId : `0x${canId}`,
          data: dataBytes.filter(d => d !== '').map(d => parseInt(d, 16)),
          interval,
          count,
          bus
        })
      });
      const data = await res.json();
      if (data.success) {
        setResult(data.data);
      }
    } catch (error) {
      console.error('Injection error:', error);
    }
    setLoading(false);
  };

  // Quick action presets
  const presets = [
    { name: 'Speed 80 km/h', id: '140', data: ['50', '00', '00', '00', '00', '00', '00', '00'] },
    { name: 'Full Throttle', id: '100', data: ['FF', 'FF', '00', '00', '00', '00', '00', '00'] },
    { name: 'Unlock Doors', id: '220', data: ['01', '00', '00', '00', '00', '00', '00', '00'] },
    { name: 'Headlights ON', id: '240', data: ['FF', '00', '00', '00', '00', '00', '00', '00'] },
    { name: 'Brake Event', id: '320', data: ['FF', 'FF', '00', '00', '00', '00', '00', '00'] },
  ];

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
      {/* Frame Editor */}
      <Card className="lg:col-span-1">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Zap className="w-5 h-5 text-red-500" />
            Frame Editor
          </CardTitle>
          <CardDescription>Craft and inject CAN frames</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="space-y-2">
            <Label>CAN ID (Hex)</Label>
            <Input
              value={canId}
              onChange={(e) => setCanId(e.target.value)}
              placeholder="e.g., 140 or 18DAF110"
              className="font-mono"
            />
            <p className="text-xs text-muted-foreground">
              Standard: 11-bit (000-7FF) | Extended: 29-bit (00000000-1FFFFFFF)
            </p>
          </div>

          <div className="space-y-2">
            <Label>Data Bytes (Hex)</Label>
            <div className="grid grid-cols-4 gap-2">
              {dataBytes.map((byte, idx) => (
                <Input
                  key={idx}
                  value={byte}
                  onChange={(e) => handleDataChange(idx, e.target.value)}
                  maxLength={2}
                  className="font-mono text-center text-sm"
                  placeholder={`${idx}`}
                />
              ))}
            </div>
          </div>

          <div className="grid grid-cols-2 gap-4">
            <div className="space-y-2">
              <Label>Bus Interface</Label>
              <Select value={bus} onValueChange={setBus}>
                <SelectTrigger><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="can0">can0</SelectItem>
                  <SelectItem value="vcan0">vcan0</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-2">
              <Label>Interval (ms)</Label>
              <Input
                type="number"
                value={interval}
                onChange={(e) => setInterval(parseInt(e.target.value) || 0)}
                min="0"
              />
            </div>
          </div>

          <div className="space-y-2">
            <Label>Repeat Count</Label>
            <Input
              type="number"
              value={count}
              onChange={(e) => setCount(parseInt(e.target.value) || 1)}
              min="1"
            />
          </div>

          <Button 
            onClick={injectFrame} 
            disabled={loading}
            className="w-full bg-red-600 hover:bg-red-700"
          >
            {loading ? (
              <>
                <RefreshCw className="w-4 h-4 mr-2 animate-spin" />
                Injecting...
              </>
            ) : (
              <>
                <Zap className="w-4 h-4 mr-2" />
                Inject Frame
              </>
            )}
          </Button>

          {/* Quick Presets */}
          <Separator />
          <div className="space-y-2">
            <Label className="text-sm">Quick Presets</Label>
            <div className="flex flex-wrap gap-2">
              {presets.map((preset, idx) => (
                <Button
                  key={idx}
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    setCanId(preset.id);
                    setDataBytes(preset.data);
                  }}
                  className="text-xs"
                >
                  {preset.name}
                </Button>
              ))}
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Injection Result & Risk Assessment */}
      <div className="lg:col-span-2 space-y-6">
        {result && (
          <>
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <CheckCircle className="w-5 h-5 text-green-500" />
                  Injection Result
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <Label className="text-muted-foreground">Injected Frame</Label>
                    <div className="p-3 bg-muted rounded-md font-mono text-sm">
                      <p>ID: <span className="text-primary">{result.injectedFrame.id}</span></p>
                      <p>DLC: {result.injectedFrame.dlc}</p>
                      <p>Data: {result.injectedFrame.dataHex}</p>
                      <p>Timestamp: {new Date(result.injectedFrame.timestamp).toLocaleTimeString()}</p>
                    </div>
                  </div>
                  <div className="space-y-2">
                    <Label className="text-muted-foreground">Command Generated</Label>
                    <div className="p-3 bg-black text-green-400 rounded-md font-mono text-sm flex items-center justify-between">
                      <code>{result.generatedCommand}</code>
                      <Copy className="w-4 h-4 cursor-pointer hover:text-white" />
                    </div>
                  </div>
                </div>
                
                <Separator className="my-4" />
                
                <div className="space-y-2">
                  <Label>Affected System</Label>
                  <Badge variant="outline" className="text-base px-4 py-2">
                    <Cpu className="w-4 h-4 mr-2" />
                    {result.affectedSystem}
                  </Badge>
                </div>
              </CardContent>
            </Card>

            <Card className={result.riskAssessment.level === 'critical' ? 'border-red-500' : result.riskAssessment.level === 'high' ? 'border-orange-500' : ''}>
              <CardHeader>
                <CardTitle className={`flex items-center gap-2 ${
                  result.riskAssessment.level === 'critical' ? 'text-red-600' :
                  result.riskAssessment.level === 'high' ? 'text-orange-600' : ''
                }`}>
                  <AlertTriangle className="w-5 h-5" />
                  Risk Assessment - {result.riskAssessment.level.toUpperCase()}
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2">
                  <Label>Risks Identified</Label>
                  <ul className="space-y-2">
                    {result.riskAssessment.risks.map((risk, idx) => (
                      <li key={idx} className="flex items-start gap-2 text-sm">
                        <AlertTriangle className={`w-4 h-4 mt-0.5 shrink-0 ${
                          result.riskAssessment.level === 'critical' ? 'text-red-500' : 'text-orange-500'
                        }`} />
                        {risk}
                      </li>
                    ))}
                  </ul>
                </div>
                
                <div className="p-4 bg-muted rounded-lg">
                  <Label className="text-sm font-medium">Recommendation</Label>
                  <p className="text-sm mt-1">{result.riskAssessment.recommendation}</p>
                </div>
              </CardContent>
            </Card>
          </>
        )}

        {!result && (
          <Card>
            <CardContent className="flex flex-col items-center justify-center h-[400px] text-muted-foreground">
              <Zap className="w-16 h-16 mb-4 opacity-20" />
              <p className="text-lg font-medium">Ready to Inject</p>
              <p className="text-sm">Configure a CAN frame and click Inject to simulate injection</p>
            </CardContent>
          </Card>
        )}
      </div>
    </div>
  );
}

// Fuzzing Panel Component
function FuzzingPanel() {
  const [targetId, setTargetId] = useState('');
  const [strategy, setStrategy] = useState<'sequential' | 'random' | 'mutation' | 'bitflip'>('sequential');
  const [rangeStart, setRangeStart] = useState('000');
  const [rangeEnd, setRangeEnd] = useState('7FF');
  const [mutationsPerId, setMutationsPerId] = useState(10);
  const [delayMs, setDelayMs] = useState(10);
  const [fuzzResult, setFuzzResult] = useState<FuzzResult | null>(null);
  const [isFuzzing, setIsFuzzing] = useState(false);

  const startFuzzing = async () => {
    setIsFuzzing(true);
    try {
      const res = await canBusAPI('/fuzz/start', {
        method: 'POST',
        body: JSON.stringify({
          targetId: targetId || undefined,
          strategy,
          range: { start: `0x${rangeStart}`, end: `0x${rangeEnd}` },
          mutationsPerId,
          delayMs
        })
      });
      const data = await res.json();
      if (data.success) {
        setFuzzResult(data.data);
      }
    } catch (error) {
      console.error('Fuzzing error:', error);
    }
    setIsFuzzing(false);
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
      {/* Fuzzing Configuration */}
      <Card className="lg:col-span-1">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Bug className="w-5 h-5 text-purple-500" />
            Fuzzing Configuration
          </CardTitle>
          <CardDescription>Configure CAN ID fuzzing parameters</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="space-y-2">
            <Label>Target ID (optional)</Label>
            <Input
              value={targetId}
              onChange={(e) => setTargetId(e.target.value)}
              placeholder="Leave empty for range fuzz"
              className="font-mono"
            />
          </div>

          <div className="space-y-2">
            <Label>Fuzzing Strategy</Label>
            <Select value={strategy} onValueChange={(v) => setStrategy(v as typeof strategy)}>
              <SelectTrigger><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="sequential">Sequential</SelectItem>
                <SelectItem value="random">Random</SelectItem>
                <SelectItem value="mutation">Mutation</SelectItem>
                <SelectItem value="bitflip">Bit Flip</SelectItem>
              </SelectContent>
            </Select>
          </div>

          <div className="grid grid-cols-2 gap-4">
            <div className="space-y-2">
              <Label>Range Start</Label>
              <Input
                value={rangeStart}
                onChange={(e) => setRangeStart(e.target.value)}
                className="font-mono"
                placeholder="000"
              />
            </div>
            <div className="space-y-2">
              <Label>Range End</Label>
              <Input
                value={rangeEnd}
                onChange={(e) => setRangeEnd(e.target.value)}
                className="font-mono"
                placeholder="7FF"
              />
            </div>
          </div>

          <div className="grid grid-cols-2 gap-4">
            <div className="space-y-2">
              <Label>Mutations/ID</Label>
              <Input
                type="number"
                value={mutationsPerId}
                onChange={(e) => setMutationsPerId(parseInt(e.target.value) || 10)}
                min="1"
                max="100"
              />
            </div>
            <div className="space-y-2">
              <Label>Delay (ms)</Label>
              <Input
                type="number"
                value={delayMs}
                onChange={(e) => setDelayMs(parseInt(e.target.value) || 10)}
                min="0"
              />
            </div>
          </div>

          <Button 
            onClick={startFuzzing} 
            disabled={isFuzzing}
            className="w-full bg-purple-600 hover:bg-purple-700"
          >
            {isFuzzing ? (
              <>
                <RefreshCw className="w-4 h-4 mr-2 animate-spin" />
                Fuzzing...
              </>
            ) : (
              <>
                <Bug className="w-4 h-4 mr-2" />
                Start Fuzzing
              </>
            )}
          </Button>
        </CardContent>
      </Card>

      {/* Fuzzing Results */}
      <Card className="lg:col-span-2">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <FileText className="w-5 h-5 text-purple-500" />
            Fuzzing Results
          </CardTitle>
        </CardHeader>
        <CardContent>
          {fuzzResult ? (
            <div className="space-y-4">
              {/* Statistics */}
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                <StatCard label="Total Mutations" value={fuzzResult.statistics.totalMutations.toString()} icon={<Bug className="w-4 h-4" />} color="purple" />
                <StatCard label="Anomalies Found" value={fuzzResult.statistics.anomaliesFound.toString()} icon={<AlertTriangle className="w-4 h-4" />} color="red" />
                <StatCard label="Responsive IDs" value={fuzzResult.statistics.responsiveIds.length.toString()} icon={<CheckCircle className="w-4 h-4" />} color="green" />
                <StatCard label="Crashed Systems" value={fuzzResult.statistics.crashedSystems.length.toString()} icon={<XCircle className="w-4 h-4" />} color="orange" />
              </div>

              {/* Session Info */}
              <div className="p-3 bg-muted rounded-md">
                <p className="text-sm"><strong>Session:</strong> {fuzzResult.sessionId}</p>
                <p className="text-sm"><strong>Strategy:</strong> {fuzzResult.config.strategy}</p>
                <p className="text-sm"><strong>Range:</strong> {fuzzResult.config.range.start} - {fuzzResult.config.range.end}</p>
              </div>

              {/* Responsive IDs */}
              {fuzzResult.statistics.responsiveIds.length > 0 && (
                <div className="space-y-2">
                  <Label>Responsive CAN IDs (Potential ECU Targets)</Label>
                  <div className="flex flex-wrap gap-2">
                    {fuzzResult.statistics.responsiveIds.map((id, idx) => (
                      <Badge key={idx} variant="default" className="bg-green-600">{id}</Badge>
                    ))}
                  </div>
                </div>
              )}

              {/* Crashed Systems */}
              {fuzzResult.statistics.crashedSystems.length > 0 && (
                <div className="space-y-2 p-4 bg-red-50 border border-red-200 rounded-lg">
                  <Label className="text-red-700 font-medium">⚠️ Potentially Affected Systems</Label>
                  <ul className="list-disc list-inside space-y-1">
                    {fuzzResult.statistics.crashedSystems.map((system, idx) => (
                      <li key={idx} className="text-sm text-red-700">{system}</li>
                    ))}
                  </ul>
                </div>
              )}

              {/* Sample Results Table */}
              <ScrollArea className="h-[250px] rounded-md border">
                <table className="w-full text-sm">
                  <thead className="sticky top-0 bg-background">
                    <tr className="border-b">
                      <th className="p-2 text-left">ID</th>
                      <th className="p-2 text-left">Data</th>
                      <th className="p-2 text-left">Response</th>
                      <th className="p-2 text-left">Anomaly</th>
                    </tr>
                  </thead>
                  <tbody>
                    {fuzzResult.results.slice(0, 50).map((r, idx) => (
                      <tr key={idx} className={`border-b ${r.anomalyDetected ? 'bg-red-50' : ''}`}>
                        <td className="p-2 font-mono">{r.id}</td>
                        <td className="p-2 font-mono text-xs">{r.data}</td>
                        <td className="p-2">
                          {r.response ? (
                            <Badge variant="secondary" className="text-xs">{r.response}</Badge>
                          ) : '-'}
                        </td>
                        <td className="p-2">
                          {r.anomalyDetected ? (
                            <Badge variant="destructive" className="text-xs">Yes</Badge>
                          ) : (
                            <Badge variant="outline" className="text-xs">No</Badge>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </ScrollArea>
            </div>
          ) : (
            <div className="flex flex-col items-center justify-center h-[400px] text-muted-foreground">
              <Bug className="w-16 h-16 mb-4 opacity-20" />
              <p className="text-lg font-medium">Fuzzing Not Started</p>
              <p className="text-sm">Configure fuzzing parameters and start to discover vulnerabilities</p>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

// Analysis Panel Component
function AnalysisPanel() {
  const [analysisType, setAnalysisType] = useState<'traffic' | 'ecu' | 'ids'>('traffic');
  const [analysisResult, setAnalysisResult] = useState<any>(null);
  const [vehicleMake, setVehicleMake] = useState('');
  const [vehicleModel, setVehicleModel] = useState('');
  const [vehicleYear, setVehicleYear] = useState('');
  const [loading, setLoading] = useState(false);

  const runTrafficAnalysis = async () => {
    setLoading(true);
    try {
      const res = await canBusAPI('/analyze/traffic', {
        method: 'POST',
        body: JSON.stringify({
          analyzePatterns: true,
          detectAnomalies: true,
          identifyEcu: true
        })
      });
      const data = await res.json();
      if (data.success) {
        setAnalysisResult({ type: 'traffic', data: data.data });
      }
    } catch (error) {
      console.error('Analysis error:', error);
    }
    setLoading(false);
  };

  const runECUAssessment = async () => {
    setLoading(true);
    try {
      const res = await canBusAPI('/systems/ecu', {
        method: 'POST',
        body: JSON.stringify({
          vehicleMake,
          vehicleModel,
          year: vehicleYear ? parseInt(vehicleYear) : undefined
        })
      });
      const data = await res.json();
      if (data.success) {
        setAnalysisResult({ type: 'ecu', data: data.data });
      }
    } catch (error) {
      console.error('Assessment error:', error);
    }
    setLoading(false);
  };

  const getScoreColor = (score: number): string => {
    if (score >= 80) return 'text-green-600';
    if (score >= 60) return 'text-yellow-600';
    if (score >= 40) return 'text-orange-600';
    return 'text-red-600';
  };

  return (
    <div className="space-y-6">
      {/* Analysis Type Selector */}
      <div className="flex gap-4">
        <Button
          variant={analysisType === 'traffic' ? 'default' : 'outline'}
          onClick={() => setAnalysisType('traffic')}
          className={analysisType === 'traffic' ? 'bg-blue-600' : ''}
        >
          <Activity className="w-4 h-4 mr-2" />
          Traffic Analysis
        </Button>
        <Button
          variant={analysisType === 'ecu' ? 'default' : 'outline'}
          onClick={() => setAnalysisType('ecu')}
          className={analysisType === 'ecu' ? 'bg-green-600' : ''}
        >
          <Shield className="w-4 h-4 mr-2" />
          ECU Security Assessment
        </Button>
        <Button
          variant={analysisType === 'ids' ? 'default' : 'outline'}
          onClick={() => setAnalysisType('ids')}
          className={analysisType === 'ids' ? 'bg-purple-600' : ''}
        >
          <Lock className="w-4 h-4 mr-2" />
          IDS Rules Reference
        </Button>
      </div>

      {/* Traffic Analysis Panel */}
      {analysisType === 'traffic' && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <Card className="lg:col-span-1">
            <CardHeader>
              <CardTitle>Traffic Analysis Options</CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="space-y-2">
                <Label>Analysis Mode</Label>
                <div className="space-y-2">
                  <label className="flex items-center gap-2">
                    <input type="checkbox" defaultChecked disabled />
                    Pattern Detection
                  </label>
                  <label className="flex items-center gap-2">
                    <input type="checkbox" defaultChecked disabled />
                    Anomaly Detection
                  </label>
                  <label className="flex items-center gap-2">
                    <input type="checkbox" defaultChecked disabled />
                    ECU Identification
                  </label>
                </div>
              </div>
              <Button onClick={runTrafficAnalysis} disabled={loading} className="w-full bg-blue-600">
                {loading ? <RefreshCw className="w-4 h-4 mr-2 animate-spin" /> : <Play className="w-4 h-4 mr-2" />}
                Run Analysis
              </Button>
            </CardContent>
          </Card>

          <Card className="lg:col-span-2">
            <CardHeader>
              <CardTitle>Analysis Results</CardTitle>
            </CardHeader>
            <CardContent>
              {analysisResult?.type === 'traffic' ? (
                <div className="space-y-4">
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                    <StatCard label="Total Frames" value={analysisResult.data.summary.totalFrames.toString()} icon={<Activity className="w-4 h-4" />} color="blue" />
                    <StatCard label="Unique IDs" value={analysisResult.data.summary.uniqueIDs.toString()} icon={<Search className="w-4 h-4" />} color="green" />
                    <StatCard label="Error Frames" value={analysisResult.data.summary.errorFrames.toString()} icon={<XCircle className="w-4 h-4" />} color="red" />
                    <StatCard label="Bus Load" value={`${analysisResult.data.busLoad.toFixed(1)}%`} icon={<Gauge className="w-4 h-4" />} color="purple" />
                  </div>

                  {analysisResult.data.patterns?.length > 0 && (
                    <div className="space-y-2">
                      <Label>Detected Patterns</Label>
                      {analysisResult.data.patterns.map((pattern: any, idx: number) => (
                        <div key={idx} className={`p-3 rounded-md ${pattern.severity === 'warning' ? 'bg-yellow-50 border border-yellow-200' : 'bg-muted'}`}>
                          <p className="font-medium text-sm">{pattern.type}</p>
                          <p className="text-sm text-muted-foreground">{pattern.description}</p>
                        </div>
                      ))}
                    </div>
                  )}

                  {analysisResult.data.anomalies?.length > 0 && (
                    <div className="space-y-2">
                      <Label>Anomalies Detected</Label>
                      {analysisResult.data.anomalies.map((anomaly: any, idx: number) => (
                        <div key={idx} className={`p-3 rounded-md border ${
                          anomaly.severity === 'critical' ? 'bg-red-50 border-red-200' :
                          anomaly.severity === 'high' ? 'bg-orange-50 border-orange-200' :
                          'bg-yellow-50 border-yellow-200'
                        }`}>
                          <p className="font-medium text-sm flex items-center gap-2">
                            <AlertTriangle className={`w-4 h-4 ${
                              anomaly.severity === 'critical' ? 'text-red-500' :
                              anomaly.severity === 'high' ? 'text-orange-500' : 'text-yellow-500'
                            }`} />
                            {anomaly.type}
                          </p>
                          <p className="text-sm text-muted-foreground">{anomaly.description}</p>
                        </div>
                      ))}
                    </div>
                  )}

                  {analysisResult.data.identifiedECUs?.length > 0 && (
                    <div className="space-y-2">
                      <Label>Identified ECUs</Label>
                      <div className="flex flex-wrap gap-2">
                        {analysisResult.data.identifiedECUs.map((ecu: string, idx: number) => (
                          <Badge key={idx} variant="outline" className="px-3 py-1">
                            <Cpu className="w-3 h-3 mr-1" />
                            {ecu}
                          </Badge>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              ) : (
                <div className="flex flex-col items-center justify-center h-[300px] text-muted-foreground">
                  <Activity className="w-12 h-12 mb-3 opacity-20" />
                  <p>No analysis data yet</p>
                </div>
              )}
            </CardContent>
          </Card>
        </div>
      )}

      {/* ECU Security Assessment Panel */}
      {analysisType === 'ecu' && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <Card className="lg:col-span-1">
            <CardHeader>
              <CardTitle>Vehicle Information</CardTitle>
              <CardDescription>Enter target vehicle details</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="space-y-2">
                <Label>Make</Label>
                <Input value={vehicleMake} onChange={(e) => setVehicleMake(e.target.value)} placeholder="e.g., Toyota" />
              </div>
              <div className="space-y-2">
                <Label>Model</Label>
                <Input value={vehicleModel} onChange={(e) => setVehicleModel(e.target.value)} placeholder="e.g., Camry" />
              </div>
              <div className="space-y-2">
                <Label>Year</Label>
                <Input value={vehicleYear} onChange={(e) => setVehicleYear(e.target.value)} placeholder="e.g., 2020" />
              </div>
              <Button onClick={runECUAssessment} disabled={loading} className="w-full bg-green-600">
                {loading ? <RefreshCw className="w-4 h-4 mr-2 animate-spin" /> : <Shield className="w-4 h-4 mr-2" />}
                Run Assessment
              </Button>
            </CardContent>
          </Card>

          <Card className="lg:col-span-2">
            <CardHeader>
              <CardTitle>Security Assessment Report</CardTitle>
            </CardHeader>
            <CardContent>
              {analysisResult?.type === 'ecu' ? (
                <div className="space-y-6">
                  {/* Overall Score */}
                  <div className="text-center p-6 bg-gradient-to-r from-muted to-background rounded-lg">
                    <p className="text-sm text-muted-foreground uppercase tracking-wide">Overall Security Score</p>
                    <p className={`text-6xl font-bold ${getScoreColor(analysisResult.data.overallScore)}`}>
                      {analysisResult.data.overallScore}
                    </p>
                    <p className="text-sm text-muted-foreground">out of 100</p>
                  </div>

                  {/* Category Scores */}
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    {analysisResult.data.categories.map((cat: any, idx: number) => (
                      <Card key={idx}>
                        <CardHeader className="pb-2">
                          <div className="flex justify-between items-center">
                            <CardTitle className="text-base">{cat.name}</CardTitle>
                            <span className={`text-2xl font-bold ${getScoreColor(cat.score)}`}>{cat.score}</span>
                          </div>
                        </CardHeader>
                        <CardContent>
                          <div className="space-y-2">
                            {cat.findings.map((finding: any, fIdx: number) => (
                              <div key={fIdx} className="flex items-start gap-2 text-sm">
                                <Badge variant={
                                  finding.severity === 'critical' ? 'destructive' :
                                  finding.severity === 'high' ? 'destructive' :
                                  finding.severity === 'medium' ? 'secondary' : 'outline'
                                } className="text-xs mt-0.5">
                                  {finding.severity}
                                </Badge>
                                <span>{finding.title}</span>
                              </div>
                            ))}
                          </div>
                        </CardContent>
                      </Card>
                    ))}
                  </div>

                  {/* Recommendations */}
                  <div className="space-y-3">
                    <Label className="text-base font-medium">Recommendations</Label>
                    {analysisResult.data.recommendations.map((rec: any, idx: number) => (
                      <div key={idx} className="p-4 border rounded-lg">
                        <div className="flex items-start gap-3">
                          <span className="flex items-center justify-center w-6 h-6 rounded-full bg-primary text-primary-foreground text-sm font-medium">
                            {rec.priority}
                          </span>
                          <div>
                            <p className="font-medium">{rec.title}</p>
                            <p className="text-sm text-muted-foreground">{rec.description}</p>
                            <p className="text-sm mt-1"><strong>Implementation:</strong> {rec.implementation}</p>
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              ) : (
                <div className="flex flex-col items-center justify-center h-[300px] text-muted-foreground">
                  <Shield className="w-12 h-12 mb-3 opacity-20" />
                  <p>No assessment data yet</p>
                </div>
              )}
            </CardContent>
          </Card>
        </div>
      )}

      {/* IDS Rules Reference */}
      {analysisType === 'ids' && (
        <IDSRulesReference />
      )}
    </div>
  );
}

// Vehicles Panel Component
function VehiclesPanel() {
  const [vehicles, setVehicles] = useState<VehicleInfo[]>([]);
  const [selectedVehicle, setSelectedVehicle] = useState<VehicleInfo | null>(null);
  const [loading, setLoading] = useState(false);
  const [searchTerm, setSearchTerm] = useState('');

  useEffect(() => {
    loadVehicles();
  }, []);

  const loadVehicles = async () => {
    setLoading(true);
    try {
      const res = await canBusAPI('/vehicles/supported');
      const data = await res.json();
      if (data.success) {
        setVehicles(data.data.vehicles);
      }
    } catch (error) {
      console.error('Error loading vehicles:', error);
    }
    setLoading(false);
  };

  const filteredVehicles = vehicles.filter(v =>
    v.make.toLowerCase().includes(searchTerm.toLowerCase()) ||
    v.model.toLowerCase().includes(searchTerm.toLowerCase())
  );

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
      {/* Vehicle List */}
      <Card className="lg:col-span-1">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Car className="w-5 h-5 text-green-500" />
            Supported Vehicles
          </CardTitle>
          <CardDescription>{vehicles.length} vehicles in database</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="relative">
            <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 w-4 h-4 text-muted-foreground" />
            <Input
              placeholder="Search vehicles..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              className="pl-9"
            />
          </div>
          
          <ScrollArea className="h-[500px]">
            <div className="space-y-2 pr-2">
              {filteredVehicles.map((vehicle, idx) => (
                <button
                  key={idx}
                  onClick={() => setSelectedVehicle(vehicle)}
                  className={`w-full text-left p-3 rounded-lg border transition-colors ${
                    selectedVehicle?.make === vehicle.make && selectedVehicle?.model === vehicle.model
                      ? 'border-green-500 bg-green-50'
                      : 'hover:bg-muted'
                  }`}
                >
                  <p className="font-medium">{vehicle.make} {vehicle.model}</p>
                  <p className="text-sm text-muted-foreground">
                    {vehicle.years[0]}-{vehicle.years[vehicle.years.length - 1]}
                  </p>
                </button>
              ))}
            </div>
          </ScrollArea>
        </CardContent>
      </Card>

      {/* Vehicle Details */}
      <Card className="lg:col-span-2">
        <CardHeader>
          <CardTitle>Vehicle Details</CardTitle>
        </CardHeader>
        <CardContent>
          {selectedVehicle ? (
            <div className="space-y-6">
              {/* Header Info */}
              <div className="flex items-start justify-between">
                <div>
                  <h3 className="text-2xl font-bold">
                    {selectedVehicle.make} {selectedVehicle.model}
                  </h3>
                  <p className="text-muted-foreground">
                    Model Years: {selectedVehicle.years[0]} - {selectedVehicle.years[selectedVehicle.years.length - 1]}
                  </p>
                </div>
                <Badge variant="outline" className="px-4 py-2">
                  <Network className="w-4 h-4 mr-2" />
                  {selectedVehicle.protocol}
                </Badge>
              </div>

              <Separator />

              {/* Technical Details */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                <div className="space-y-3">
                  <h4 className="font-medium flex items-center gap-2">
                    <Settings className="w-4 h-4" /> Technical Information
                  </h4>
                  <div className="space-y-2 text-sm">
                    <div className="flex justify-between">
                      <span className="text-muted-foreground">Protocol:</span>
                      <span>{selectedVehicle.protocol}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-muted-foreground">OBD-II Port:</span>
                      <span>{selectedVehicle.obdPort}</span>
                    </div>
                  </div>
                </div>

                <div className="space-y-3">
                  <h4 className="font-medium flex items-center gap-2">
                    <Cpu className="w-4 h-4" /> ECUs Identified
                  </h4>
                  <div className="flex flex-wrap gap-2">
                    {selectedVehicle.ecus.map((ecu, idx) => (
                      <Badge key={idx} variant="secondary">{ecu}</Badge>
                    ))}
                  </div>
                </div>
              </div>

              {/* Known Vulnerabilities */}
              <div className="space-y-3">
                <h4 className="font-medium flex items-center gap-2 text-red-600">
                  <AlertTriangle className="w-4 h-4" /> Known Vulnerabilities
                </h4>
                <div className="space-y-2">
                  {selectedVehicle.knownVulnerabilities.map((vuln, idx) => (
                    <div key={idx} className="flex items-start gap-2 p-3 bg-red-50 border border-red-200 rounded-lg">
                      <XCircle className="w-4 h-4 text-red-500 mt-0.5 shrink-0" />
                      <span className="text-sm">{vuln}</span>
                    </div>
                  ))}
                </div>
              </div>

              {/* Notes */}
              <div className="space-y-2">
                <h4 className="font-medium flex items-center gap-2">
                  <Info className="w-4 h-4" /> Notes
                </h4>
                <p className="text-sm text-muted-foreground p-3 bg-muted rounded-lg">
                  {selectedVehicle.notes}
                </p>
              </div>
            </div>
          ) : (
            <div className="flex flex-col items-center justify-center h-[400px] text-muted-foreground">
              <Car className="w-16 h-16 mb-4 opacity-20" />
              <p className="text-lg font-medium">Select a Vehicle</p>
              <p className="text-sm">Choose a vehicle from the list to view details</p>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

// Tools Panel Component
function ToolsPanel() {
  const [selectedTool, setSelectedTool] = useState<string>('candump');
  const [toolOutput, setToolOutput] = useState<string[]>([]);
  const [options, setOptions] = useState<Record<string, string | boolean>>({
    interface: 'can0',
    timestamp: true,
    examples: true,
    loopMode: false,
    extended: false
  });

  const tools = [
    { id: 'icsim', name: 'ICSim', description: 'Interactive CAN Simulator', icon: <Car className="w-4 h-4" /> },
    { id: 'candump', name: 'candump', description: 'CAN Bus Sniffer', icon: <Eye className="w-4 h-4" /> },
    { id: 'cansend', name: 'cansend', description: 'CAN Frame Injector', icon: <Zap className="w-4 h-4" /> },
    { id: 'cangen', name: 'cagen', description: 'CAN Frame Generator/Fuzzer', icon: <Bug className="w-4 h-4" /> },
    { id: 'savvycan', name: 'SavvyCAN', description: 'GUI Analysis Tool', icon: <Activity className="w-4 h-4" /> },
    { id: 'wireshark', name: 'Wireshark', description: 'Packet Analyzer with CAN', icon: <Network className="w-4 h-4" /> },
    { id: 'canalyzer', name: 'CANalyzer', description: 'Vector Commercial Tool', icon: <Settings className="w-4 h-4" /> },
  ];

  const generateCommands = async () => {
    try {
      const res = await canBusAPI('/tools/generate', {
        method: 'POST',
        body: JSON.stringify({
          tool: selectedTool,
          options
        })
      });
      const data = await res.json();
      if (data.success) {
        setToolOutput(data.data.commands);
      }
    } catch (error) {
      console.error('Error generating commands:', error);
    }
  };

  useEffect(() => {
    generateCommands();
  }, [selectedTool]);

  return (
    <div className="grid grid-cols-1 lg:grid-cols-4 gap-6">
      {/* Tool Selection */}
      <Card className="lg:col-span-1">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Wrench className="w-5 h-5 text-gray-600" />
            Tool Selection
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-2">
          {tools.map((tool) => (
            <button
              key={tool.id}
              onClick={() => setSelectedTool(tool.id)}
              className={`w-full text-left p-3 rounded-lg border transition-colors flex items-center gap-3 ${
                selectedTool === tool.id
                  ? 'border-gray-500 bg-gray-100 dark:bg-gray-800'
                  : 'hover:bg-muted'
              }`}
            >
              {tool.icon}
              <div>
                <p className="font-medium text-sm">{tool.name}</p>
                <p className="text-xs text-muted-foreground">{tool.description}</p>
              </div>
            </button>
          ))}
        </CardContent>
      </Card>

      {/* Tool Options & Output */}
      <div className="lg:col-span-3 space-y-6">
        {/* Options */}
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Options</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
              {(selectedTool === 'candump' || selectedTool === 'cansend' || selectedTool === 'cagen') && (
                <div className="space-y-2">
                  <Label>Interface</Label>
                  <Select 
                    value={String(options.interface)} 
                    onValueChange={(v) => setOptions({...options, interface: v})}
                  >
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="can0">can0</SelectItem>
                      <SelectItem value="can1">can1</SelectItem>
                      <SelectItem value="vcan0">vcan0</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              )}
              
              {['candump', 'cansend', 'cagen'].includes(selectedTool) && (
                <div className="space-y-2">
                  <Label className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      checked={Boolean(options.timestamp)}
                      onChange={(e) => setOptions({...options, timestamp: e.target.checked})}
                    />
                    Timestamps
                  </Label>
                </div>
              )}
              
              {selectedTool === 'cansend' && (
                <div className="space-y-2">
                  <Label className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      checked={Boolean(options.examples)}
                      onChange={(e) => setOptions({...options, examples: e.target.checked})}
                    />
                    Include Examples
                  </Label>
                </div>
              )}
              
              {selectedTool === 'candump' && (
                <div className="space-y-2">
                  <Label className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      checked={Boolean(options.loopMode)}
                      onChange={(e) => setOptions({...options, loopMode: e.target.checked})}
                    />
                    Loop Mode
                  </Label>
                </div>
              )}
              
              {['candump', 'cagen'].includes(selectedTool) && (
                <div className="space-y-2">
                  <Label className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      checked={Boolean(options.extended)}
                      onChange={(e) => setOptions({...options, extended: e.target.checked})}
                    />
                    Extended Frames
                  </Label>
                </div>
              )}
            </div>
            
            <Button onClick={generateCommands} className="mt-4">
              <RefreshCw className="w-4 h-4 mr-2" />
              Regenerate Commands
            </Button>
          </CardContent>
        </Card>

        {/* Command Output */}
        <Card>
          <CardHeader className="flex flex-row items-center justify-between">
            <CardTitle className="flex items-center gap-2">
              <Terminal className="w-5 h-5 text-green-500" />
              Generated Commands
            </CardTitle>
            <Button variant="ghost" size="sm" onClick={() => navigator.clipboard?.writeText(toolOutput.join('\n'))}>
              <Copy className="w-4 h-4 mr-2" />
              Copy All
            </Button>
          </CardHeader>
          <CardContent>
            <ScrollArea className="h-[450px] rounded-md border bg-black p-4">
              <pre className="text-green-400 font-mono text-sm whitespace-pre-wrap">
                {toolOutput.length > 0 ? toolOutput.join('\n') : '# Loading...'}
              </pre>
            </ScrollArea>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

// IDS Rules Reference Component
function IDSRulesReference() {
  const [rules, setRules] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetchIDSRules();
  }, []);

  const fetchIDSRules = async () => {
    try {
      const res = await canBusAPI('/ids/rules');
      const data = await res.json();
      if (data.success) {
        setRules(data.data);
      }
    } catch (error) {
      console.error('Error fetching IDS rules:', error);
    }
    setLoading(false);
  };

  const getSeverityColor = (severity: string): string => {
    switch (severity) {
      case 'critical': return 'bg-red-100 text-red-800 border-red-200';
      case 'high': return 'bg-orange-100 text-orange-800 border-orange-200';
      case 'medium': return 'bg-yellow-100 text-yellow-800 border-yellow-200';
      case 'low': return 'bg-blue-100 text-blue-800 border-blue-200';
      default: return 'bg-gray-100 text-gray-800 border-gray-200';
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Lock className="w-5 h-5 text-purple-500" />
          Intrusion Detection System Rules
        </CardTitle>
        <CardDescription>Recommended IDS rules for automotive network security</CardDescription>
      </CardHeader>
      <CardContent>
        {loading ? (
          <div className="flex items-center justify-center h-[300px]">
            <RefreshCw className="w-6 h-6 animate-spin" />
          </div>
        ) : (
          <div className="space-y-4">
            {rules.map((rule, idx) => (
              <div key={idx} className="p-4 border rounded-lg">
                <div className="flex items-start justify-between mb-2">
                  <div className="flex items-center gap-3">
                    <Badge className={getSeverityColor(rule.severity)}>
                      {rule.severity.toUpperCase()}
                    </Badge>
                    <span className="font-mono font-medium">{rule.ruleId}</span>
                  </div>
                  <Badge variant="outline">{rule.action}</Badge>
                </div>
                <h4 className="font-medium mb-1">{rule.name}</h4>
                <p className="text-sm text-muted-foreground mb-3">{rule.description}</p>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-sm">
                  <div>
                    <span className="text-muted-foreground">Condition:</span>
                    <p className="font-mono text-xs mt-1 bg-muted p-2 rounded">{rule.condition}</p>
                  </div>
                  {rule.threshold && (
                    <div>
                      <span className="text-muted-foreground">Threshold:</span>
                      <p>{rule.threshold}</p>
                    </div>
                  )}
                  {rule.timeWindow && (
                    <div>
                      <span className="text-muted-foreground">Time Window:</span>
                      <p>{rule.timeWindow}</p>
                    </div>
                  )}
                </div>
                <div className="mt-2 text-xs text-muted-foreground">
                  False Positive Rate: <span className="font-medium">{rule.falsePositiveRate}</span>
                </div>
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

// Stat Card Helper Component
function StatCard({ label, value, icon, color }: { label: string; value: string; icon: React.ReactNode; color: string }) {
  const colorClasses: Record<string, string> = {
    blue: 'from-blue-500 to-blue-600',
    green: 'from-green-500 to-green-600',
    red: 'from-red-500 to-red-600',
    purple: 'from-purple-500 to-purple-600',
    orange: 'from-orange-500 to-orange-600',
    yellow: 'from-yellow-500 to-yellow-600',
  };

  return (
    <div className={`p-4 rounded-lg bg-gradient-to-r ${colorClasses[color] || colorClasses.blue} text-white`}>
      <div className="flex items-center justify-between">
        <span className="text-sm opacity-90">{label}</span>
        {icon}
      </div>
      <p className="text-2xl font-bold mt-1">{value}</p>
    </div>
  );
}

export default CANBusDashboard;
