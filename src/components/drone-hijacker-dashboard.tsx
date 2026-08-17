'use client';

import React, { useState, useCallback } from 'react';
import { 
  Radar, Radio, Shield, AlertTriangle, Database, FileText,
  Play, Search, Zap, Lock, Unlock, Wifi, Satellite,
  MapPin, Navigation, Camera, Cpu, Signal, Activity,
  CheckCircle2, XCircle, AlertCircle, Info, ChevronDown,
  ChevronRight, RefreshCw, Download, Eye, Target, Bug,
  RadioIcon, Waves, Crosshair, Plane, Settings, Globe
} from 'lucide-react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Textarea } from '@/components/ui/textarea';
import { Checkbox } from '@/components/ui/checkbox';
import { Progress } from '@/components/ui/progress';
import { Separator } from '@/components/ui/separator';
import { ScrollArea } from '@/components/ui/scroll-area';

// Types
interface DroneModel {
  id: string;
  manufacturer: string;
  model: string;
  series: string;
  protocol: string[];
  frequency: number[];
  encryption: boolean;
  encryptionType?: string;
  geofencing: boolean;
  maxRange: number;
  riskLevel: 'critical' | 'high' | 'medium' | 'low';
  knownVulnerabilities: string[];
}

interface AnalysisResult {
  [key: string]: any;
}

// API helper
const callAPI = async (endpoint: string, data?: any): Promise<any> => {
  try {
    const response = await fetch(`/api/drone-hijacker${endpoint}?XTransformPort=3147`, {
      method: data ? 'POST' : 'GET',
      headers: { 'Content-Type': 'application/json' },
      body: data ? JSON.stringify(data) : undefined,
    });
    return await response.json();
  } catch (error) {
    console.error('API Error:', error);
    return { error: 'Failed to connect to service' };
  }
};

// Risk Level Badge Component
const RiskBadge = ({ level }: { level: string }) => {
  const config: Record<string, { color: string; icon: React.ReactNode }> = {
    critical: { color: 'bg-red-500 text-white', icon: <AlertTriangle className="w-3 h-3" /> },
    high: { color: 'bg-orange-500 text-white', icon: <AlertCircle className="w-3 h-3" /> },
    medium: { color: 'bg-yellow-500 text-black', icon: <Info className="w-3 h-3" /> },
    low: { color: 'bg-green-500 text-white', icon: <CheckCircle2 className="w-3 h-3" /> },
  };
  
  const { color, icon } = config[level] || config.medium;
  
  return (
    <Badge className={`${color} flex items-center gap-1`}>
      {icon}
      {level.toUpperCase()}
    </Badge>
  );
};

// Signal Visualization Component
const SignalVisualization = ({ isActive, signalData }: { isActive: boolean; signalData: any }) => {
  return (
    <div className="relative h-48 bg-slate-900 rounded-lg overflow-hidden">
      <svg viewBox="0 0 400 150" className="w-full h-full">
        {/* Grid */}
        {[...Array(6)].map((_, i) => (
          <line key={`h-${i}`} x1="0" y1={i * 30} x2="400" y2={i * 30} stroke="#334155" strokeWidth="0.5" />
        ))}
        {[...Array(9)].map((_, i) => (
          <line key={`v-${i}`} x1={i * 50} y1="0" x2={i * 50} y2="150" stroke="#334155" strokeWidth="0.5" />
        ))}
        
        {/* Signal Wave */}
        <path
          d={isActive 
            ? "M0,75 Q25,30 50,60 T100,45 T150,80 T200,40 T250,70 T300,35 T350,65 T400,50"
            : "M0,75 L400,75"
          }
          fill="none"
          stroke={isActive ? "#22c55e" : "#475569"}
          strokeWidth="2"
        />
        {isActive && (
          <>
            <path
              d="M0,75 Q25,120 50,90 T100,105 T150,70 T200,110 T250,80 T300,115 T350,85 T400,100"
              fill="none"
              stroke="#ef4444"
              strokeWidth="1.5"
              opacity="0.7"
            />
            {/* Peak markers */}
            <circle cx="200" cy="40" r="4" fill="#22c55e" />
            <circle cx="300" cy="35" r="4" fill="#22c55e" />
          </>
        )}
      </svg>
      
      {/* Overlay Info */}
      <div className="absolute top-2 left-2 flex gap-4 text-xs font-mono">
        <span className="text-green-400">SIG: {isActive ? '-45 dBm' : '--'}</span>
        <span className="text-blue-400">SNR: {isActive ? '24 dB' : '--'}</span>
        <span className="text-yellow-400">FREQ: {signalData?.frequency || '2400'} MHz</span>
      </div>
      
      <div className="absolute bottom-2 right-2">
        {isActive ? (
          <Badge variant="outline" className="text-green-400 border-green-400 animate-pulse">
            <Activity className="w-3 h-3 mr-1" /> LIVE
          </Badge>
        ) : (
          <Badge variant="outline" className="text-slate-500">STANDBY</Badge>
        )}
      </div>
    </div>
  );
};

// Main Dashboard Component
export function DroneHijackerDashboard() {
  const [activeTab, setActiveTab] = useState('analysis');
  const [selectedDrone, setSelectedDrone] = useState<string>('');
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [analysisResult, setAnalysisResult] = useState<AnalysisResult | null>(null);
  const [droneDatabase, setDroneDatabase] = useState<DroneModel[]>([]);
  const [isLoadingDb, setIsLoadingDb] = useState(false);

  // Load drone database
  const loadDroneDatabase = useCallback(async () => {
    setIsLoadingDb(true);
    const result = await callAPI('/drones/database');
    if (result.drones) {
      setDroneDatabase(result.drones);
    }
    setIsLoadingDb(false);
  }, []);

  // Signal Analysis Handler
  const handleSignalAnalysis = async (params: any) => {
    setIsAnalyzing(true);
    const result = await callAPI('/analyze/signal', params);
    setAnalysisResult(result);
    setIsAnalyzing(false);
  };

  // Takeover Simulation Handler
  const handleTakeoverSimulation = async (params: any) => {
    setIsAnalyzing(true);
    const result = await callAPI('/simulate/takeover', params);
    setAnalysisResult(result);
    setIsAnalyzing(false);
  };

  // Jamming Simulation Handler
  const handleJammingSimulation = async (params: any) => {
    setIsAnalyzing(true);
    const result = await callAPI('/simulate/jamming', params);
    setAnalysisResult(result);
    setIsAnalyzing(false);
  };

  // Security Assessment Handler
  const handleSecurityAssessment = async (params: any) => {
    setIsAnalyzing(true);
    const result = await callAPI('/assess/security', params);
    setAnalysisResult(result);
    setIsAnalyzing(false);
  };

  // Generate Pentest Report
  const handleGenerateReport = async (params: any) => {
    setIsAnalyzing(true);
    const result = await callAPI('/reports/pentest', params);
    setAnalysisResult(result);
    setIsAnalyzing(false);
  };

  return (
    <div className="min-h-screen bg-background p-4 md:p-6">
      {/* Header */}
      <div className="mb-6">
        <div className="flex items-center gap-3 mb-2">
          <div className="p-2 bg-red-500/10 rounded-lg">
            <Radio className="w-8 h-8 text-red-500" />
          </div>
          <div>
            <h1 className="text-2xl md:text-3xl font-bold flex items-center gap-2">
              Drone Hijacker
              <Badge variant="outline" className="text-xs">SECURITI</Badge>
            </h1>
            <p className="text-muted-foreground text-sm">
              UAV Security Testing & Vulnerability Assessment Tool
            </p>
          </div>
        </div>
      </div>

      {/* Main Content */}
      <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-4">
        <TabsList className="grid w-full grid-cols-3 lg:grid-cols-6 gap-1">
          <TabsTrigger value="analysis" className="flex items-center gap-1 text-xs sm:text-sm">
            <Radar className="w-4 h-4" />
            <span className="hidden sm:inline">Analysis</span>
          </TabsTrigger>
          <TabsTrigger value="attacks" className="flex items-center gap-1 text-xs sm:text-sm">
            <Target className="w-4 h-4" />
            <span className="hidden sm:inline">Attacks</span>
          </TabsTrigger>
          <TabsTrigger value="exploitation" className="flex items-center gap-1 text-xs sm:text-sm">
            <Bug className="w-4 h-4" />
            <span className="hidden sm:inline">Exploitation</span>
          </TabsTrigger>
          <TabsTrigger value="drones" className="flex items-center gap-1 text-xs sm:text-sm">
            <Plane className="w-4 h-4" />
            <span className="hidden sm:inline">Drones DB</span>
          </TabsTrigger>
          <TabsTrigger value="regulations" className="flex items-center gap-1 text-xs sm:text-sm">
            <Globe className="w-4 h-4" />
            <span className="hidden sm:inline">Regulations</span>
          </TabsTrigger>
          <TabsTrigger value="reports" className="flex items-center gap-1 text-xs sm:text-sm">
            <FileText className="w-4 h-4" />
            <span className="hidden sm:inline">Reports</span>
          </TabsTrigger>
        </TabsList>

        {/* ANALYSIS TAB */}
        <TabsContent value="analysis" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Signal Analysis Panel */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Signal className="w-5 h-5 text-blue-500" />
                  Signal Analysis
                </CardTitle>
                <CardDescription>
                  Analyze drone communication signals and protocols
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-3">
                  <div>
                    <Label htmlFor="frequency">Frequency (MHz)</Label>
                    <Input
                      id="frequency"
                      type="number"
                      placeholder="2400"
                      defaultValue="2400"
                    />
                  </div>
                  
                  <div>
                    <Label>Protocol Type</Label>
                    <Select defaultValue="auto">
                      <SelectTrigger>
                        <SelectValue placeholder="Select protocol" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="auto">Auto-Detect</SelectItem>
                        <SelectItem value="lightbridge">Lightbridge</SelectItem>
                        <SelectItem value="ocusync">OcuSync</SelectItem>
                        <SelectItem value="wifi">WiFi-based</SelectItem>
                        <SelectItem value="mavlink">MAVLink</SelectItem>
                        <SelectItem value="rf-generic">RF Generic</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>

                  <div>
                    <Label>Target Drone</Label>
                    <Select value={selectedDrone} onValueChange={setSelectedDrone}>
                      <SelectTrigger>
                        <SelectValue placeholder="Select drone model" />
                      </SelectTrigger>
                      <SelectContent>
                        {[
                          { id: '', label: 'Generic/Unknown' },
                          { id: 'dji-mavic-3-pro', label: 'DJI Mavic 3 Pro' },
                          { id: 'dji-mavic-air-2s', label: 'DJI Mavic Air 2S' },
                          { id: 'dji-phantom-4-pro', label: 'DJI Phantom 4 Pro' },
                          { id: 'parrot-anafi-ai', label: 'Parrot ANAFI Ai' },
                          { id: 'parrot-bebop-2', label: 'Parrot Bebop 2' },
                          { id: 'autel-evo-ii-pro', label: 'Autel EVO II Pro' },
                          { id: 'skydio-2', label: 'Skydio 2+' },
                          { id: 'fpv-custom-racing', label: 'Custom FPV Racing' },
                        ].map(drone => (
                          <SelectItem key={drone.id} value={drone.id}>{drone.label}</SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                </div>

                <Button 
                  className="w-full" 
                  onClick={() => handleSignalAnalysis({
                    frequency: 2400,
                    protocol: 'auto',
                    targetDrone: selectedDrone || undefined,
                    analysisMode: 'comprehensive'
                  })}
                  disabled={isAnalyzing}
                >
                  {isAnalyzing ? (
                    <>
                      <RefreshCw className="w-4 h-4 mr-2 animate-spin" />
                      Analyzing...
                    </>
                  ) : (
                    <>
                      <Play className="w-4 h-4 mr-2" />
                      Start Analysis
                    </>
                  )}
                </Button>
              </CardContent>
            </Card>

            {/* Signal Visualization */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Activity className="w-5 h-5 text-green-500" />
                  Live Signal Display
                </CardTitle>
              </CardHeader>
              <CardContent>
                <SignalVisualization 
                  isActive={isAnalyzing} 
                  signalData={analysisResult?.results}
                />
                
                {analysisResult?.results && (
                  <div className="mt-4 space-y-3">
                    <Separator />
                    <div className="grid grid-cols-2 gap-4 text-sm">
                      <div>
                        <span className="text-muted-foreground">Detected Signals:</span>
                        <p className="font-medium">{analysisResult.results.detectedSignals?.length || 0}</p>
                      </div>
                      <div>
                        <span className="text-muted-foreground">Encryption:</span>
                        <p className="font-medium flex items-center gap-1">
                          {analysisResult.results.protocolDetection?.encryption ? (
                            <><Lock className="w-3 h-3 text-green-500" /> Enabled</>
                          ) : (
                            <><Unlock className="w-3 h-3 text-red-500" /> Disabled</>
                          )}
                        </p>
                      </div>
                      <div>
                        <span className="text-muted-foreground">SNR:</span>
                        <p className="font-medium">{analysisResult.results.spectralAnalysis?.snr?.toFixed(1)} dB</p>
                      </div>
                      <div>
                        <span className="text-muted-foreground">Risk Level:</span>
                        <p className="font-medium">
                          <RiskBadge level={analysisResult.results.vulnerabilityAssessment?.interceptionRisk === 'high' ? 'critical' : 'medium'} />
                        </p>
                      </div>
                    </div>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>

          {/* Protocol Information */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Wifi className="w-5 h-5 text-purple-500" />
                Supported Protocols
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                {[
                  { name: 'Lightbridge', desc: 'DJI long-range video transmission', freq: '2.4/5.8 GHz', enc: true },
                  { name: 'OcuSync 3.0', desc: 'Next-gen dual-band protocol', freq: '2.4/5.8 GHz', enc: true },
                  { name: 'WiFi Control', desc: 'Standard IEEE 802.11 based', freq: '2.4/5 GHz', enc: false },
                  { name: 'MAVLink', desc: 'Open source drone protocol', freq: 'Any', enc: false },
                  { name: 'RF Generic', desc: 'Analog/digital RF control', freq: '27MHz-5.8GHz', enc: false },
                  { name: 'SkyLink', desc: 'Autel proprietary link', freq: '2.4/5.8/900 MHz', enc: true },
                ].map((protocol, idx) => (
                  <div key={idx} className="p-3 rounded-lg border bg-card">
                    <div className="flex items-center justify-between mb-2">
                      <span className="font-semibold text-sm">{protocol.name}</span>
                      {protocol.enc ? (
                        <Lock className="w-4 h-4 text-green-500" />
                      ) : (
                        <Unlock className="w-4 h-4 text-red-500" />
                      )}
                    </div>
                    <p className="text-xs text-muted-foreground mb-2">{protocol.desc}</p>
                    <Badge variant="outline" className="text-xs">{protocol.freq}</Badge>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* ATTACKS TAB */}
        <TabsContent value="attacks" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Takeover Simulation */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Crosshair className="w-5 h-5 text-orange-500" />
                  Control Takeover Simulation
                </CardTitle>
                <CardDescription>
                  Simulate drone control takeover scenarios
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-3">
                  <div>
                    <Label>Attack Method</Label>
                    <Select defaultValue="command_injection">
                      <SelectTrigger>
                        <SelectValue placeholder="Select method" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="command_injection">Command Injection</SelectItem>
                        <SelectItem value="replay_attack">Replay Attack</SelectItem>
                        <SelectItem value="mitm">Man-in-the-Middle</SelectItem>
                        <SelectItem value="rogue_controller">Rogue Controller</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  
                  <div>
                    <Label>Target Drone</Label>
                    <Select value={selectedDrone} onValueChange={setSelectedDrone}>
                      <SelectTrigger>
                        <SelectValue placeholder="Select target" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="dji-mavic-3-pro">DJI Mavic 3 Pro</SelectItem>
                        <SelectItem value="dji-phantom-4-pro">DJI Phantom 4 Pro</SelectItem>
                        <SelectItem value="parrot-bebop-2">Parrot Bebop 2</SelectItem>
                        <SelectItem value="fpv-custom-racing">Custom FPV Racing</SelectItem>
                        <SelectItem value="ardupilot-cube-orange">ArduPilot Cube Orange</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>

                  <div className="flex items-center space-x-2">
                    <Checkbox id="safe-mode" defaultChecked />
                    <Label htmlFor="safe-mode">Safe simulation mode (no actual commands)</Label>
                  </div>
                </div>

                <Button 
                  className="w-full" 
                  variant="destructive"
                  onClick={() => handleTakeoverSimulation({
                    targetDrone: selectedDrone || 'dji-mavic-3-pro',
                    attackMethod: 'command_injection',
                    simulationMode: 'safe'
                  })}
                  disabled={isAnalyzing}
                >
                  <Zap className="w-4 h-4 mr-2" />
                  Run Takeover Simulation
                </Button>
              </CardContent>
            </Card>

            {/* Jamming Simulation */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <RadioIcon className="w-5 h-5 text-red-500" />
                  Signal Jamming Simulation
                </CardTitle>
                <CardDescription>
                  Simulate RF jamming attacks on drone communications
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-3">
                  <div>
                    <Label>Jamming Type</Label>
                    <Select defaultValue="barrage">
                      <SelectTrigger>
                        <SelectValue placeholder="Select type" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="barrage">Barrage Noise</SelectItem>
                        <SelectItem value="selective">Selective Frequency</SelectItem>
                        <SelectItem value="deceptive">Deceptive Spoofing</SelectItem>
                        <SelectItem value="pulse">Pulse Jamming</SelectItem>
                        <SelectItem value="chirp">Chirp/Sweep</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>

                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <Label htmlFor="power">Power (W)</Label>
                      <Input id="power" type="number" defaultValue="10" min="1" max="100" />
                    </div>
                    <div>
                      <Label htmlFor="duration">Duration (sec)</Label>
                      <Input id="duration" type="number" defaultValue="30" min="5" max="300" />
                    </div>
                  </div>

                  <div>
                    <Label>Target Frequency</Label>
                    <Select defaultValue="2400">
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="2400">2.4 GHz (Control)</SelectItem>
                        <SelectItem value="5800">5.8 GHz (Video)</SelectItem>
                        <SelectItem value="1575">1575 MHz (GPS L1)</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>

                <Button 
                  className="w-full" 
                  variant="outline"
                  onClick={() => handleJammingSimulation({
                    targetFrequency: 2400,
                    jammingType: 'barrage',
                    power: 10,
                    duration: 30,
                    targetDrone: selectedDrone || undefined
                  })}
                  disabled={isAnalyzing}
                >
                  <Waves className="w-4 h-4 mr-2" />
                  Simulate Jamming Attack
                </Button>
              </CardContent>
            </Card>
          </div>

          {/* Attack Results */}
          {analysisResult?.attackDetails && (
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Bug className="w-5 h-5" />
                  Simulation Results
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 mb-4">
                  <div className="p-3 rounded-lg bg-blue-500/10 border border-blue-500/20">
                    <p className="text-xs text-blue-400 mb-1">Feasibility</p>
                    <p className="font-bold capitalize">{analysisResult.attackDetails.feasibility}</p>
                  </div>
                  <div className="p-3 rounded-lg bg-yellow-500/10 border border-yellow-500/20">
                    <p className="text-xs text-yellow-400 mb-1">Success Probability</p>
                    <p className="font-bold">{Math.round((analysisResult.attackDetails.successProbability || 0) * 100)}%</p>
                  </div>
                  <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/20">
                    <p className="text-xs text-red-400 mb-1">Detection Risk</p>
                    <p className="font-bold capitalize">{analysisResult.attackDetails.detectionRisk}</p>
                  </div>
                  <div className="p-3 rounded-lg bg-purple-500/10 border border-purple-500/20">
                    <p className="text-xs text-purple-400 mb-1">Simulation ID</p>
                    <p className="font-mono text-sm">{analysisResult.simulationId}</p>
                  </div>
                </div>

                {analysisResult.attackDetails.steps && (
                  <div>
                    <h4 className="font-semibold mb-2">Attack Steps:</h4>
                    <ol className="list-decimal list-inside space-y-1 text-sm text-muted-foreground">
                      {analysisResult.attackDetails.steps.map((step: string, idx: number) => (
                        <li key={idx}>{step}</li>
                      ))}
                    </ol>
                  </div>
                )}

                <div className="mt-4 p-3 bg-yellow-500/10 border border-yellow-500/20 rounded-lg">
                  <p className="text-xs text-yellow-600 dark:text-yellow-400">
                    ⚠️ Legal Disclaimer: This is a SIMULATION only. Unauthorized drone control is illegal in all jurisdictions.
                  </p>
                </div>
              </CardContent>
            </Card>
          )}

          {/* Jamming Impact Results */}
          {analysisResult?.impactAnalysis && (
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <AlertTriangle className="w-5 h-5 text-yellow-500" />
                  Jamming Impact Analysis
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                  <div className="space-y-2">
                    <h4 className="font-semibold text-sm flex items-center gap-2">
                      <Wifi className="w-4 h-4" /> Control Link
                    </h4>
                    <Badge variant={analysisResult.impactAnalysis.controlLink.status === 'disrupted' ? 'destructive' : 'default'}>
                      {analysisResult.impactAnalysis.controlLink.status.toUpperCase()}
                    </Badge>
                    <Progress value={100 - (analysisResult.impactAnalysis.controlLink.packetLoss || 0)} className="mt-2" />
                    <p className="text-xs text-muted-foreground">
                      Packet Loss: {analysisResult.impactAnalysis.controlLink.packetLoss}%
                    </p>
                  </div>
                  
                  <div className="space-y-2">
                    <h4 className="font-semibold text-sm flex items-center gap-2">
                      <Satellite className="w-4 h-4" /> GPS Receiver
                    </h4>
                    <Badge variant={analysisResult.impactAnalysis.gpsReceiver.status === 'lost_fix' ? 'destructive' : 'default'}>
                      {analysisResult.impactAnalysis.gpsReceiver.status === 'lost_fix' ? 'LOST FIX' : 'LOCKED'}
                    </Badge>
                    <p className="text-xs text-muted-foreground mt-2">
                      Position Error: ±{analysisResult.impactAnalysis.gpsReceiver.positionError}m
                    </p>
                  </div>
                  
                  <div className="space-y-2">
                    <h4 className="font-semibold text-sm flex items-center gap-2">
                      <Camera className="w-4 h-4" /> Video Link
                    </h4>
                    <Badge variant={analysisResult.impactAnalysis.videoLink.status === 'degraded' ? 'secondary' : 'default'}>
                      {analysisResult.impactAnalysis.videoLink.status.toUpperCase()}
                    </Badge>
                    <Progress value={100 - (analysisResult.impactAnalysis.videoLink.qualityLoss || 0)} className="mt-2" />
                    <p className="text-xs text-muted-foreground">
                      Quality Loss: {analysisResult.impactAnalysis.videoLink.qualityLoss}%
                    </p>
                  </div>
                </div>

                {analysisResult.impactAnalysis.droneResponse && (
                  <div className="mt-4 p-3 rounded-lg bg-slate-100 dark:bg-slate-800">
                    <h4 className="font-semibold text-sm mb-2">Expected Drone Response:</h4>
                    <div className="flex flex-wrap gap-2">
                      {analysisResult.impactAnalysis.droneResponse.entersFailsafe && (
                        <Badge variant="outline">Enters Failsafe Mode</Badge>
                      )}
                      {analysisResult.impactAnalysis.droneResponse.rthInitiated && (
                        <Badge variant="outline">Return-to-Home Initiated</Badge>
                      )}
                      {analysisResult.impactAnalysis.droneResponse.landingInitiated && (
                        <Badge variant="destructive">Emergency Landing</Badge>
                      )}
                    </div>
                    <p className="text-xs text-muted-foreground mt-2">
                      Response Time: ~{analysisResult.impactAnalysis.droneResponse.estimatedResponseTime}
                    </p>
                  </div>
                )}
              </CardContent>
            </Card>
          )}
        </TabsContent>

        /* EXPLOITATION TAB */
        <TabsContent value="exploitation" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Firmware Analysis */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Cpu className="w-5 h-5 text-indigo-500" />
                  Firmware Exploitation
                </CardTitle>
                <CardDescription>
                  Analyze drone firmware for security vulnerabilities
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-3">
                  <div>
                    <Label>Firmware File</Label>
                    <div className="flex gap-2">
                      <Input placeholder="firmware.bin or upload file" disabled />
                      <Button variant="outline" size="icon">
                        <Download className="w-4 h-4" />
                      </Button>
                    </div>
                  </div>

                  <div>
                    <Label>Target Drone</Label>
                    <Select defaultValue="dji-mavic-3-pro">
                      <SelectTrigger>
                        <SelectValue placeholder="Select drone" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="dji-mavic-3-pro">DJI Mavic 3 Pro</SelectItem>
                        <SelectItem value="dji-phantom-4-pro">DJI Phantom 4 Pro</SelectItem>
                        <SelectItem value="parrot-bebop-2">Parrot Bebop 2</SelectItem>
                        <SelectItem value="autel-evo-ii-pro">Autel EVO II Pro</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>

                  <div>
                    <Label>Analysis Depth</Label>
                    <Select defaultValue="standard">
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="quick">Quick Scan</SelectItem>
                        <SelectItem value="standard">Standard Analysis</SelectItem>
                        <SelectItem value="deep">Deep Analysis</SelectItem>
                        <SelectItem value="comprehensive">Comprehensive</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>

                  <div className="flex items-center space-x-2">
                    <Checkbox id="check-cve" defaultChecked />
                    <Label htmlFor="check-cve">Check against known CVEs</Label>
                  </div>
                </div>

                <Button 
                  className="w-full"
                  onClick={() => callAPI('/exploit/firmware', {
                    firmwareFile: 'simulated.bin',
                    targetDrone: 'dji-mavic-3-pro',
                    analysisDepth: 'standard'
                  }).then(setAnalysisResult)}
                  disabled={isAnalyzing}
                >
                  <Search className="w-4 h-4 mr-2" />
                  Analyze Firmware
                </Button>
              </CardContent>
            </Card>

            {/* Security Assessment */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Shield className="w-5 h-5 text-emerald-500" />
                  Comprehensive Security Assessment
                </CardTitle>
                <CardDescription>
                  Full security evaluation of drone systems
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-3">
                  <div>
                    <Label>Assessment Scope</Label>
                    <div className="grid grid-cols-2 gap-2 mt-2">
                      {['network', 'protocol', 'firmware', 'physical'].map(scope => (
                        <div key={scope} className="flex items-center space-x-2">
                          <Checkbox id={`scope-${scope}`} defaultChecked />
                          <Label htmlFor={`scope-${scope}`} className="capitalize text-sm">{scope}</Label>
                        </div>
                      ))}
                    </div>
                  </div>

                  <div>
                    <Label>Environment</Label>
                    <Select defaultValue="field">
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="lab">Laboratory</SelectItem>
                        <SelectItem value="field">Field Testing</SelectItem>
                        <SelectItem value="remote">Remote Assessment</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>

                <Button 
                  className="w-full"
                  onClick={() => handleSecurityAssessment({
                    targetDrone: selectedDrone || 'dji-mavic-3-pro',
                    assessmentType: 'comprehensive',
                    scope: ['network', 'protocol', 'firmware', 'physical'],
                    environment: 'field'
                  })}
                  disabled={isAnalyzing}
                >
                  <Shield className="w-4 h-4 mr-2" />
                  Run Security Assessment
                </Button>
              </CardContent>
            </Card>
          </div>

          {/* Firmware Analysis Results */}
          {analysisResult?.results?.vulnerabilities && (
            <Card>
              <CardHeader>
                <CardTitle>Vulnerability Summary</CardTitle>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-4">
                  <div className="text-center p-3 bg-red-500/10 rounded-lg">
                    <p className="text-2xl font-bold text-red-500">{analysisResult.results.vulnerabilities.critical.length}</p>
                    <p className="text-xs text-muted-foreground">Critical</p>
                  </div>
                  <div className="text-center p-3 bg-orange-500/10 rounded-lg">
                    <p className="text-2xl font-bold text-orange-500">{analysisResult.results.vulnerabilities.high.length}</p>
                    <p className="text-xs text-muted-foreground">High</p>
                  </div>
                  <div className="text-center p-3 bg-yellow-500/10 rounded-lg">
                    <p className="text-2xl font-bold text-yellow-500">{analysisResult.results.vulnerabilities.medium.length}</p>
                    <p className="text-xs text-muted-foreground">Medium</p>
                  </div>
                  <div className="text-center p-3 bg-blue-500/10 rounded-lg">
                    <p className="text-2xl font-bold text-blue-500">{analysisResult.results.vulnerabilities.low.length}</p>
                    <p className="text-xs text-muted-foreground">Low</p>
                  </div>
                </div>

                <ScrollArea className="max-h-64">
                  <div className="space-y-2">
                    {analysisResult.results.vulnerabilities.critical.map((vuln: any, idx: number) => (
                      <div key={idx} className="p-3 border border-red-200 dark:border-red-800 rounded-lg bg-red-50 dark:bg-red-950/20">
                        <div className="flex justify-between items-start">
                          <span className="font-semibold text-sm text-red-700 dark:text-red-400">{vuln.title}</span>
                          <Badge className="bg-red-500">CVSS: {vuln.cvss}</Badge>
                        </div>
                        <p className="text-xs mt-1 text-muted-foreground">{vuln.description}</p>
                      </div>
                    ))}
                    {analysisResult.results.vulnerabilities.high.map((vuln: any, idx: number) => (
                      <div key={idx} className="p-3 border border-orange-200 dark:border-orange-800 rounded-lg bg-orange-50 dark:bg-orange-950/20">
                        <div className="flex justify-between items-start">
                          <span className="font-semibold text-sm text-orange-700 dark:text-orange-400">{vuln.title}</span>
                          <Badge className="bg-orange-500">CVSS: {vuln.cvss}</Badge>
                        </div>
                        <p className="text-xs mt-1 text-muted-foreground">{vuln.description}</p>
                      </div>
                    ))}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>
          )}
        </TabsContent>

        {/* DRONES DATABASE TAB */}
        <TabsContent value="drones" className="space-y-4">
          <Card>
            <CardHeader>
              <div className="flex justify-between items-start">
                <div>
                  <CardTitle className="flex items-center gap-2">
                    <Plane className="w-5 h-5 text-cyan-500" />
                    Drone Models Database
                  </CardTitle>
                  <CardDescription>
                    Comprehensive database of drone models with security assessments
                  </CardDescription>
                </div>
                <Button variant="outline" onClick={loadDroneDatabase} disabled={isLoadingDb}>
                  <RefreshCw className={`w-4 h-4 mr-2 ${isLoadingDb ? 'animate-spin' : ''}`} />
                  Refresh
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              <div className="mb-4 flex flex-wrap gap-2">
                <Select onValueChange={(value) => {
                  if (value) setSelectedDrone(value);
                }}>
                  <SelectTrigger className="w-[200px]">
                    <SelectValue placeholder="Filter by manufacturer" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="">All Manufacturers</SelectItem>
                    <SelectItem value="dji">DJI</SelectItem>
                    <SelectItem value="parrot">Parrot</SelectItem>
                    <SelectItem value="autel">Autel Robotics</SelectItem>
                    <SelectItem value="skydio">Skydio</SelectItem>
                  </SelectContent>
                </Select>
                <Select>
                  <SelectTrigger className="w-[150px]">
                    <SelectValue placeholder="Risk Level" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="critical">Critical</SelectItem>
                    <SelectItem value="high">High</SelectItem>
                    <SelectItem value="medium">Medium</SelectItem>
                    <SelectItem value="low">Low</SelectItem>
                  </SelectContent>
                </Select>
              </div>

              <ScrollArea className="max-h-[500px]">
                <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
                  {/* Sample drone cards - in production these would come from API */}
                  {[
                    { id: 'dji-mavic-3-pro', mfr: 'DJI', model: 'Mavic 3 Pro', series: 'Mavic', proto: ['OcuSync 3.0'], enc: true, geo: true, risk: 'medium' as const, vulns: ['CVE-2022-29803'] },
                    { id: 'dji-phantom-4-pro', mfr: 'DJI', model: 'Phantom 4 Pro V2.0', series: 'Phantom', proto: ['Lightbridge HD'], enc: true, geo: true, risk: 'high' as const, vulns: ['CVE-2019-14823'] },
                    { id: 'parrot-bebop-2', mfr: 'Parrot', model: 'Bebop 2 Power', series: 'Bebop', proto: ['WiFi AC'], enc: false, geo: false, risk: 'critical' as const, vulns: ['No encryption', 'Open WiFi AP'] },
                    { id: 'autel-evo-ii-pro', mfr: 'Autel', model: 'EVO II Pro V3', series: 'EVO II', proto: ['SkyLink'], enc: true, geo: true, risk: 'medium' as const, vulns: [] },
                    { id: 'skydio-2', mfr: 'Skydio', model: 'Skydio 2+', series: 'Skydio 2', proto: ['5GHz WiFi'], enc: true, geo: true, risk: 'medium' as const, vulns: [] },
                    { id: 'fpv-custom-racing', mfr: 'Various', model: 'Custom FPV Racing', series: 'FPV', proto: ['Analog/Digital FPV'], enc: false, geo: false, risk: 'critical' as const, vulns: ['No auth', 'Open control'] },
                    { id: 'ardupilot-cube-orange', mfr: 'ArduPilot', model: 'Cube Orange', series: 'Open Source', proto: ['MAVLink'], enc: false, geo: false, risk: 'critical' as const, vulns: ['No MAVLink auth'] },
                    { id: 'dji-mini-3-pro', mfr: 'DJI', model: 'Mini 3 Pro', series: 'Mini', proto: ['OcuSync 3.0'], enc: true, geo: true, risk: 'low' as const, vulns: [] },
                  ].map((drone) => (
                    <Card key={drone.id} className={`cursor-pointer transition-all hover:shadow-md ${selectedDrone === drone.id ? 'ring-2 ring-primary' : ''}`}
                          onClick={() => setSelectedDrone(drone.id)}>
                      <CardContent className="p-4">
                        <div className="flex justify-between items-start mb-3">
                          <div>
                            <h3 className="font-semibold">{drone.model}</h3>
                            <p className="text-xs text-muted-foreground">{drone.mfr} • {drone.series}</p>
                          </div>
                          <RiskBadge level={drone.risk} />
                        </div>
                        
                        <div className="space-y-2 text-xs">
                          <div className="flex items-center gap-2">
                            <Wifi className="w-3 h-3 text-muted-foreground" />
                            <span>{drone.proto.join(', ')}</span>
                            {drone.enc ? (
                              <Lock className="w-3 h-3 text-green-500" />
                            ) : (
                              <Unlock className="w-3 h-3 text-red-500" />
                            )}
                          </div>
                          
                          <div className="flex items-center gap-2">
                            <MapPin className="w-3 h-3 text-muted-foreground" />
                            <span>Geofencing: {drone.geo ? 'Yes' : 'No'}</span>
                          </div>
                          
                          {drone.vulns.length > 0 && (
                            <div className="flex items-center gap-2 text-orange-500">
                              <AlertTriangle className="w-3 h-3" />
                              <span>{drone.vulns.length} known issue(s)</span>
                            </div>
                          )}
                        </div>
                      </CardContent>
                    </Card>
                  ))}
                </div>
              </ScrollArea>
            </CardContent>
          </Card>
        </TabsContent>

        {/* REGULATIONS TAB */}
        <TabsContent value="regulations" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Globe className="w-5 h-5 text-blue-500" />
                  Regulatory Compliance Reference
                </CardTitle>
                <CardDescription>
                  International drone regulations and compliance requirements
                </CardDescription>
              </CardHeader>
              <CardContent>
                <ScrollArea className="max-h-[400px]">
                  <div className="space-y-4">
                    {[
                      { country: '🇺🇸 United States', authority: 'FAA', cat: 'Part 107 - Small UAS', weight: '< 55 lbs', reg: true, license: true },
                      { country: '🇪🇺 European Union', authority: 'EASA', cat: 'Open Category A1/A2/A3', weight: '< 25 kg', reg: true, license: false },
                      { country: '🇬🇧 United Kingdom', authority: 'CAA', cat: 'Open Category', weight: '< 25 kg', reg: true, license: false },
                      { country: '🇨🇦 Canada', authority: 'Transport Canada', cat: 'Basic / Advanced', weight: '< 25 kg', reg: true, license: true },
                      { country: '🇦🇺 Australia', authority: 'CASA', cat: 'Excluded / RPA', weight: '< 2 kg (excluded)', reg: true, license: false },
                      { country: '🇯🇵 Japan', authority: 'MLIT', cat: 'Unmanned Aircraft', weight: '< 100 kg', reg: true, license: false },
                    ].map((reg, idx) => (
                      <div key={idx} className="p-4 border rounded-lg">
                        <div className="flex justify-between items-start mb-2">
                          <h4 className="font-semibold">{reg.country}</h4>
                          <Badge variant="outline">{reg.authority}</Badge>
                        </div>
                        <div className="grid grid-cols-2 gap-2 text-sm">
                          <div>
                            <span className="text-muted-foreground">Category:</span>
                            <p>{reg.cat}</p>
                          </div>
                          <div>
                            <span className="text-muted-foreground">Weight Limit:</span>
                            <p>{reg.weight}</p>
                          </div>
                          <div className="flex items-center gap-1">
                            {reg.reg ? <CheckCircle2 className="w-4 h-4 text-green-500" /> : <XCircle className="w-4 h-4 text-red-500" />}
                            <span className="text-sm">Registration Required</span>
                          </div>
                          <div className="flex items-center gap-1">
                            {reg.license ? <CheckCircle2 className="w-4 h-4 text-green-500" /> : <XCircle className="w-4 h-4 text-red-500" />}
                            <span className="text-sm">Pilot License</span>
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Shield className="w-5 h-5 text-green-500" />
                  Compliance Checklist
                </CardTitle>
                <CardDescription>
                  Track regulatory compliance status
                </CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-3">
                  {[
                    { item: 'Drone registered with aviation authority', checked: true },
                    { item: 'Pilot certification obtained', checked: true },
                    { item: 'Operating within visual line of sight', checked: true },
                    { item: 'Maximum altitude below 400ft AGL', checked: true },
                    { item: 'Not flying near airports (5-mile radius)', checked: true },
                    { item: 'Daytime operations only (or night waiver)', checked: false },
                    { item: 'Airspace authorization obtained (if needed)', checked: true },
                    { item: 'Pre-flight checklist completed', checked: true },
                    { item: 'Insurance coverage active', checked: false },
                    { item: 'Flight log maintained', checked: true },
                  ].map((item, idx) => (
                    <div key={idx} className="flex items-center space-x-3 p-2 rounded hover:bg-muted/50">
                      <Checkbox id={`check-${idx}`} defaultChecked={item.checked} />
                      <Label htmlFor={`check-${idx}`} className={`flex-1 cursor-pointer ${!item.checked ? 'text-muted-foreground' : ''}`}>
                        {item.item}
                      </Label>
                      {item.checked ? (
                        <CheckCircle2 className="w-4 h-4 text-green-500" />
                      ) : (
                        <XCircle className="w-4 h-4 text-red-500" />
                      )}
                    </div>
                  ))}
                </div>

                <Separator className="my-4" />

                <div className="p-3 bg-blue-500/10 border border-blue-500/20 rounded-lg">
                  <h4 className="font-semibold text-sm text-blue-700 dark:text-blue-400 mb-1">Compliance Score</h4>
                  <div className="flex items-center gap-3">
                    <Progress value={80} className="flex-1" />
                    <span className="font-bold text-blue-600 dark:text-blue-400">80%</span>
                  </div>
                  <p className="text-xs text-muted-foreground mt-2">
                    2 items require attention before flight operations.
                  </p>
                </div>
              </CardContent>
            </Card>
          </div>

          {/* No-Fly Zones */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <MapPin className="w-5 h-5 text-red-500" />
                Common No-Fly Zone Categories
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-4 gap-3">
                {[
                  { icon: '✈️', name: 'Airports', radius: '5 mile radius' },
                  { icon: '🏛️', name: 'Government Facilities', radius: 'Restricted airspace' },
                  { icon: '🏥', name: 'Hospitals', radius: 'Variable' },
                  { icon: '🏟️', name: 'Stadiums', radius: 'During events' },
                  { icon: '🚨', name: 'Emergency Scenes', radius: 'Dynamic' },
                  { icon: '🎖️', name: 'Military Bases', radius: 'Restricted' },
                  { icon: '🌲', name: 'National Parks', radius: 'Full area' },
                  { icon: '🏢', name: 'Urban Centers', radius: 'Density dependent' },
                ].map((zone, idx) => (
                  <div key={idx} className="p-3 border rounded-lg text-center">
                    <span className="text-2xl">{zone.icon}</span>
                    <p className="font-medium text-sm mt-1">{zone.name}</p>
                    <p className="text-xs text-muted-foreground">{zone.radius}</p>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* REPORTS TAB */}
        <TabsContent value="reports" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <FileText className="w-5 h-5 text-violet-500" />
                Penetration Test Report Generator
              </CardTitle>
              <CardDescription>
                Generate comprehensive security assessment reports
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="space-y-3">
                  <div>
                    <Label htmlFor="client-name">Client/Organization Name</Label>
                    <Input id="client-name" placeholder="Acme Corporation" />
                  </div>
                  <div>
                    <Label htmlFor="project-name">Project Name</Label>
                    <Input id="project-name" placeholder="Q4 Drone Security Assessment" />
                  </div>
                  <div>
                    <Label htmlFor="tester-name">Lead Tester Name</Label>
                    <Input id="tester-name" placeholder="Security Team Lead" />
                  </div>
                </div>
                
                <div className="space-y-3">
                  <div>
                    <Label>Target Drones</Label>
                    <div className="space-y-2 mt-2">
                      {['dji-mavic-3-pro', 'dji-phantom-4-pro', 'parrot-bebop-2'].map(droneId => (
                        <div key={droneId} className="flex items-center space-x-2">
                          <Checkbox id={`target-${droneId}`} defaultChecked />
                          <Label htmlFor={`target-${droneId}`} className="capitalize text-sm">
                            {droneId.split('-').slice(1).join(' ').replace(/\b\w/g, l => l.toUpperCase())}
                          </Label>
                        </div>
                      ))}
                    </div>
                  </div>
                  
                  <div>
                    <Label>Classification Level</Label>
                    <Select defaultValue="confidential">
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="public">Public</SelectItem>
                        <SelectItem value="internal">Internal Use Only</SelectItem>
                        <SelectItem value="confidential">Confidential</SelectItem>
                        <SelectItem value="secret">Secret</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>
              </div>

              <div className="flex gap-3">
                <Button 
                  className="flex-1"
                  onClick={() => handleGenerateReport({
                    clientName: 'Test Client',
                    projectName: 'Drone Security Assessment',
                    testerName: 'Security Team',
                    targetDrones: ['dji-mavic-3-pro', 'parrot-bebop-2'],
                    classification: 'CONFIDENTIAL'
                  })}
                  disabled={isAnalyzing}
                >
                  <FileText className="w-4 h-4 mr-2" />
                  Generate Report
                </Button>
                <Button variant="outline">
                  <Download className="w-4 h-4 mr-2" />
                  Export PDF
                </Button>
              </div>
            </CardContent>
          </Card>

          {/* Generated Report Preview */}
          {analysisResult?.report && (
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Eye className="w-5 h-5" />
                  Report Preview: {analysisResult.report.metadata.reportId}
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                    <div className="p-3 bg-slate-100 dark:bg-slate-800 rounded-lg">
                      <p className="text-xs text-muted-foreground">Classification</p>
                      <p className="font-semibold">{analysisResult.report.metadata.classification}</p>
                    </div>
                    <div className="p-3 bg-slate-100 dark:bg-slate-800 rounded-lg">
                      <p className="text-xs text-muted-foreground">Overall Risk</p>
                      <p className="font-semibold capitalize">{analysisResult.report.executiveSummary.riskRating}</p>
                    </div>
                    <div className="p-3 bg-slate-100 dark:bg-slate-800 rounded-lg">
                      <p className="text-xs text-muted-foreground">Score</p>
                      <p className="font-semibold">{analysisResult.report.executiveSummary.overallScore}/100</p>
                    </div>
                    <div className="p-3 bg-slate-100 dark:bg-slate-800 rounded-lg">
                      <p className="text-xs text-muted-foreground">Findings</p>
                      <p className="font-semibold">{analysisResult.report.executiveSummary.criticalFindings} Critical</p>
                    </div>
                  </div>

                  <div>
                    <h4 className="font-semibold mb-2">Executive Summary</h4>
                    <p className="text-sm text-muted-foreground">
                      {analysisResult.report.executiveSummary.recommendation}
                    </p>
                  </div>

                  <div>
                    <h4 className="font-semibold mb-2">Key Findings</h4>
                    <ul className="list-disc list-inside space-y-1 text-sm text-muted-foreground">
                      {analysisResult.report.executiveSummary.keyFindings.map((finding: string, idx: number) => (
                        <li key={idx}>{finding}</li>
                      ))}
                    </ul>
                  </div>

                  <div>
                    <h4 className="font-semibold mb-2">Targeted Drones</h4>
                    <div className="space-y-2">
                      {analysisResult.report.findings.map((finding: any, idx: number) => (
                        <div key={idx} className="p-3 border rounded-lg">
                          <div className="flex justify-between items-center">
                            <span className="font-medium">{finding.target}</span>
                            <RiskBadge level={finding.riskLevel} />
                          </div>
                          <div className="mt-2 flex flex-wrap gap-1">
                            {finding.vulnerabilities.slice(0, 3).map((vuln: any, vIdx: number) => (
                              <Badge key={vIdx} variant={vuln.severity === 'critical' ? 'destructive' : 'outline'}>
                                {vuln.title.split(' ').slice(0, 3).join(' ')}...
                              </Badge>
                            ))}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              </CardContent>
            </Card>
          )}
        </TabsContent>
      </Tabs>

      {/* Footer Status Bar */}
      <div className="mt-6 p-4 bg-slate-100 dark:bg-slate-800 rounded-lg flex flex-wrap items-center justify-between gap-4 text-sm">
        <div className="flex items-center gap-4">
          <div className="flex items-center gap-2">
            <div className="w-2 h-2 bg-green-500 rounded-full animate-pulse"></div>
            <span>Service Connected</span>
          </div>
          <span className="text-muted-foreground">|</span>
          <span className="text-muted-foreground">Port: 3147</span>
        </div>
        <div className="text-muted-foreground">
          For authorized security testing only. All activities must have explicit written permission.
        </div>
      </div>
    </div>
  );
}

export default DroneHijackerDashboard;
