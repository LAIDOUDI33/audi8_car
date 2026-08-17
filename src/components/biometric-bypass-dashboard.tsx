'use client';

import React, { useState, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { Switch } from '@/components/ui/switch';
import { Progress } from '@/components/ui/progress';
import { Separator } from '@/components/ui/separator';
import { 
  Fingerprint, 
  ScanFace, 
  Mic, 
  Shield, 
  Search, 
  FileText, 
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Activity,
  Target,
  Lock,
  Unlock,
  Eye,
  EyeOff,
  Zap,
  Database,
  ClipboardList,
  Bug,
  Radio,
  Cpu,
  Camera,
  Key,
  AlertCircle,
  Info,
  ChevronDown,
  ChevronRight
} from 'lucide-react';

// Types
interface BypassResult {
  success: boolean;
  result: Record<string, unknown>;
  meta?: Record<string, unknown>;
}

interface SystemInfo {
  id: string;
  name: string;
  vendor: string;
  type: string[];
  riskScore: number;
  livenessDetection: boolean;
  spoofingResistance: string;
}

interface PAIInstrument {
  id: string;
  category: string;
  name: string;
  materials: string[];
  difficulty: string;
  cost: string;
  effectiveness: Record<string, string>;
  detectionMethods: string[];
  description: string;
}

// Main Component
export default function BiometricBypassDashboard() {
  const [activeTab, setActiveTab] = useState('fingerprint');
  
  // State for fingerprint bypass
  const [fpSensorType, setFpSensorType] = useState('capacitive');
  const [fpAttackMethod, setFpAttackMethod] = useState('gelatin_mold');
  const [fpResult, setFpResult] = useState<BypassResult | null>(null);
  const [fpLoading, setFpLoading] = useState(false);

  // State for facial bypass
  const [facialSystemType, setFacialSystemType] = useState('2d_camera');
  const [facialAttackMethod, setFacialAttackMethod] = useState('photo_attack');
  const [facialLivenessEnabled, setFacialLivenessEnabled] = useState(false);
  const [facialResult, setFacialResult] = useState<BypassResult | null>(null);
  const [facialLoading, setFacialLoading] = useState(false);

  // State for voice bypass
  const [voiceSystemType, setVoiceSystemType] = useState('text_dependent');
  const [voiceAttackMethod, setVoiceAttackMethod] = useState('replay_attack');
  const [voiceAntiReplay, setVoiceAntiReplay] = useState(false);
  const [voiceResult, setVoiceResult] = useState<BypassResult | null>(null);
  const [voiceLoading, setVoiceLoading] = useState(false);

  // State for system analysis
  const [selectedSystemId, setSelectedSystemId] = useState('');
  const [systemAnalysisResult, setSystemAnalysisResult] = useState<Record<string, unknown> | null>(null);
  const [systemLoading, setSystemLoading] = useState(false);
  const [systemsList, setSystemsList] = useState<SystemInfo[]>([]);

  // State for liveness testing
  const [livenessModality, setLivenessModality] = useState('fingerprint');
  const [enabledFeatures, setEnabledFeatures] = useState<string[]>([]);
  const [livenessResult, setLivenessResult] = useState<Record<string, unknown> | null>(null);
  const [livenessLoading, setLivenessLoading] = useState(false);

  // State for reports
  const [pentestReport, setPentestReport] = useState<Record<string, unknown> | null>(null);
  const [reportLoading, setReportLoading] = useState(false);

  // State for PAI database
  const [paiInstruments, setPaiInstruments] = useState<PAIInstrument[]>([]);
  const [paiCategoryFilter, setPaiCategoryFilter] = useState('all');

  // State for vulnerability scan
  const [scanConfig, setScanConfig] = useState({
    livenessDetection: false,
    templateEncryption: true,
    rateLimiting: true,
    apiAccessible: false,
    apiAuthentication: true,
    auditLogging: true,
    sensorType: 'optical',
    multiSpectral: false,
    fallbackToPassword: true,
    passwordPolicy: 'strong',
    enrollmentSupervision: true,
    templateRevocation: true
  });
  const [scanResults, setScanResults] = useState<Record<string, unknown> | null>(null);
  const [scanLoading, setScanLoading] = useState(false);

  // API call helper
  const apiCall = useCallback(async (endpoint: string, data: unknown): Promise<unknown> => {
    try {
      const response = await fetch(`/api/biometric?XTransformPort=3167${endpoint}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(data)
      });
      return await response.json();
    } catch (error) {
      console.error('API Error:', error);
      return { success: false, error: String(error) };
    }
  }, []);

  const apiGet = useCallback(async (endpoint: string): Promise<unknown> => {
    try {
      const response = await fetch(`/api/biometric?XTransformPort=3167${endpoint}`);
      return await response.json();
    } catch (error) {
      console.error('API Error:', error);
      return { success: false, error: String(error) };
    }
  }, []);

  // Fingerprint Bypass Handler
  const handleFingerprintBypass = async () => {
    setFpLoading(true);
    const result = await apiCall('/api/bypass/fingerprint', {
      sensorType: fpSensorType,
      attackMethod: fpAttackMethod,
      targetSystem: 'generic',
      includeMitigations: true
    }) as BypassResult;
    setFpResult(result);
    setFpLoading(false);
  };

  // Facial Bypass Handler
  const handleFacialBypass = async () => {
    setFacialLoading(true);
    const result = await apiCall('/api/bypass/facial', {
      systemType: facialSystemType,
      attackMethod: facialAttackMethod,
      targetSystem: 'generic',
      livenessEnabled: facialLivenessEnabled
    }) as BypassResult;
    setFacialResult(result);
    setFacialLoading(false);
  };

  // Voice Bypass Handler
  const handleVoiceBypass = async () => {
    setVoiceLoading(true);
    const result = await apiCall('/api/bypass/voice', {
      systemType: voiceSystemType,
      attackMethod: voiceAttackMethod,
      targetSystem: 'generic',
      antiReplayEnabled: voiceAntiReplay
    }) as BypassResult;
    setVoiceResult(result);
    setVoiceLoading(false);
  };

  // System Analysis Handler
  const handleSystemAnalysis = async () => {
    if (!selectedSystemId) return;
    setSystemLoading(true);
    const result = await apiCall('/api/analyze/system', { systemId: selectedSystemId }) as Record<string, unknown>;
    setSystemAnalysisResult(result);
    setSystemLoading(false);
  };

  // Load Systems List
  const loadSystemsList = async () => {
    const result = await apiGet('/api/systems/database') as { systems?: SystemInfo[] };
    if (result.success && result.systems) {
      setSystemsList(result.systems);
    }
  };

  // Liveness Detection Test Handler
  const handleLivenessTest = async () => {
    setLivenessLoading(true);
    const result = await apiCall('/api/detect/liveness', {
      testType: 'comprehensive',
      sensorModality: livenessModality,
      enabledFeatures
    }) as Record<string, unknown>;
    setLivenessResult(result);
    setLivenessLoading(false);
  };

  // Toggle Feature Helper
  const toggleFeature = (feature: string) => {
    setEnabledFeatures(prev =>
      prev.includes(feature)
        ? prev.filter(f => f !== feature)
        : [...prev, feature]
    );
  };

  // Generate Pentest Report
  const handleGenerateReport = async () => {
    setReportLoading(true);
    const result = await apiCall('/api/reports/pentest', {
      targetType: 'biometric_system',
      testsPerformed: ['fingerprint_spoofing', 'facial_bypass', 'voice_replay'],
      testerInfo: { name: 'Security Team', organization: 'SECURITI' }
    }) as Record<string, unknown>;
    setPentestReport(result);
    setReportLoading(false);
  };

  // Load PAI Instruments
  const loadPaiInstruments = async () => {
    const endpoint = paiCategoryFilter === 'all' ? '/api/pai/instruments' : `/api/pai/instruments?category=${paiCategoryFilter}`;
    const result = await apiGet(endpoint) as { instruments?: PAIInstrument[] };
    if (result.success && result.instruments) {
      setPaiInstruments(result.instruments);
    }
  };

  // Vulnerability Scanner
  const handleVulnerabilityScan = async () => {
    setScanLoading(true);
    const result = await apiCall('/api/scan/vulnerabilities', {
      systemConfig: scanConfig,
      scanDepth: 'comprehensive'
    }) as Record<string, unknown>;
    setScanResults(result);
    setScanLoading(false);
  };

  // Load initial data
  React.useEffect(() => {
    loadSystemsList();
    loadPaiInstruments();
  }, []);

  React.useEffect(() => {
    loadPaiInstruments();
  }, [paiCategoryFilter]);

  // Risk Score Color Helper
  const getRiskColor = (score: number) => {
    if (score >= 70) return 'text-red-500';
    if (score >= 50) return 'text-orange-500';
    if (score >= 30) return 'text-yellow-500';
    return 'text-green-500';
  };

  const getRiskBadgeVariant = (score: number) => {
    if (score >= 70) return 'destructive' as const;
    if (score >= 50) return 'outline' as const;
    if (score >= 30) return 'secondary' as const;
    return 'default' as const;
  };

  const getDifficultyColor = (difficulty: string) => {
    switch (difficulty) {
      case 'trivial': case 'easy': return 'bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200';
      case 'medium': return 'bg-yellow-100 text-yellow-800 dark:bg-yellow-900 dark:text-yellow-200';
      case 'hard': return 'bg-orange-100 text-orange-800 dark:bg-orange-900 dark:text-orange-200';
      case 'very-hard': case 'critical': return 'bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200';
      default: return 'bg-gray-100 text-gray-800 dark:bg-gray-900 dark:text-gray-200';
    }
  };

  return (
    <div className="min-h-screen bg-background p-4 md:p-6">
      <div className="max-w-7xl mx-auto space-y-6">
        {/* Header */}
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <h1 className="text-3xl font-bold flex items-center gap-3">
              <Shield className="w-8 h-8 text-primary" />
              Biometric Bypass Tool
            </h1>
            <p className="text-muted-foreground mt-1">
              Security Testing & Vulnerability Assessment Platform
            </p>
          </div>
          <Badge variant="outline" className="px-4 py-2 text-sm">
            <Radio className="w-4 h-4 mr-2 animate-pulse" />
            SECURITI Enterprise Security Audit
          </Badge>
        </div>

        {/* Main Tabs */}
        <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-6">
          <TabsList className="grid w-full grid-cols-3 lg:grid-cols-6">
            <TabsTrigger value="fingerprint" className="flex items-center gap-2">
              <Fingerprint className="w-4 h-4" />
              <span className="hidden sm:inline">Fingerprint</span>
            </TabsTrigger>
            <TabsTrigger value="facial" className="flex items-center gap-2">
              <ScanFace className="w-4 h-4" />
              <span className="hidden sm:inline">Facial</span>
            </TabsTrigger>
            <TabsTrigger value="voice" className="flex items-center gap-2">
              <Mic className="w-4 h-4" />
              <span className="hidden sm:inline">Voice</span>
            </TabsTrigger>
            <TabsTrigger value="systems" className="flex items-center gap-2">
              <Database className="w-4 h-4" />
              <span className="hidden sm:inline">Systems</span>
            </TabsTrigger>
            <TabsTrigger value="detection" className="flex items-center gap-2">
              <Eye className="w-4 h-4" />
              <span className="hidden sm:inline">Detection</span>
            </TabsTrigger>
            <TabsTrigger value="reports" className="flex items-center gap-2">
              <FileText className="w-4 h-4" />
              <span className="hidden sm:inline">Reports</span>
            </TabsTrigger>
          </TabsList>

          {/* ==================== FINGERPRINT TAB ==================== */}
          <TabsContent value="fingerprint" className="space-y-6">
            <div className="grid lg:grid-cols-2 gap-6">
              {/* Configuration Panel */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Fingerprint className="w-5 h-5" />
                    Fingerprint Bypass Simulation
                  </CardTitle>
                  <CardDescription>
                    Configure and run fingerprint spoofing attack simulation
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-6">
                  <div className="space-y-2">
                    <Label>Sensor Type</Label>
                    <Select value={fpSensorType} onValueChange={setFpSensorType}>
                      <SelectTrigger>
                        <SelectValue placeholder="Select sensor type" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="capacitive">
                          <div className="flex items-center gap-2">
                            <Cpu className="w-4 h-4" /> Capacitive (Most Common)
                          </div>
                        </SelectItem>
                        <SelectItem value="optical">
                          <div className="flex items-center gap-2">
                            <Camera className="w-4 h-4" /> Optical
                          </div>
                        </SelectItem>
                        <SelectItem value="ultrasonic">
                          <div className="flex items-center gap-2">
                            <Radio className="w-4 h-4" /> Ultrasonic (Advanced)
                          </div>
                        </SelectItem>
                      </SelectContent>
                    </Select>
                  </div>

                  <div className="space-y-2">
                    <Label>Attack Method</Label>
                    <Select value={fpAttackMethod} onValueChange={setFpAttackMethod}>
                      <SelectTrigger>
                        <SelectValue placeholder="Select attack method" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="gelatin_mold">Gelatin Mold Spoofing</SelectItem>
                        <SelectItem value="latex_cast">Latex/Silicone Cast</SelectItem>
                        <SelectItem value="conductive_print">Conductive Paint Print</SelectItem>
                        <SelectItem value="residual_lift">Residual Print Lifting</SelectItem>
                        <SelectItem value="_3d_printed">3D Printed Replica</SelectItem>
                        <SelectItem value="universal_print">Masterprint Attack</SelectItem>
                        <SelectItem value="sensor_hijack">Sensor Data Injection</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>

                  <Button 
                    onClick={handleFingerprintBypass} 
                    disabled={fpLoading}
                    className="w-full"
                  >
                    {fpLoading ? (
                      <>
                        <Activity className="w-4 h-4 mr-2 animate-spin" />
                        Running Simulation...
                      </>
                    ) : (
                      <>
                        <Zap className="w-4 h-4 mr-2" />
                        Run Bypass Simulation
                      </>
                    )}
                  </Button>
                </CardContent>
              </Card>

              {/* Results Panel */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Target className="w-5 h-5" />
                    Simulation Results
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  {!fpResult ? (
                    <div className="flex flex-col items-center justify-center py-12 text-muted-foreground">
                      <Unlock className="w-12 h-12 mb-4 opacity-50" />
                      <p>Run a simulation to see results</p>
                    </div>
                  ) : (
                    <div className="space-y-4">
                      {(fpResult.result as Record<string, unknown>) && (
                        <>
                          <div className="flex items-center justify-between p-4 rounded-lg bg-muted">
                            <span className="font-medium">Success Probability</span>
                            <span className={`text-2xl font-bold ${getRiskColor((fpResult.result as Record<string, unknown>).successProbability as number)}`}>
                              {(fpResult.result as Record<string, unknown>).successProbability}%
                            </span>
                          </div>

                          <div className="grid grid-cols-2 gap-4">
                            <div className="p-3 rounded-lg border">
                              <p className="text-sm text-muted-foreground">Attack Type</p>
                              <p className="font-medium">{(fpResult.result as Record<string, unknown>).attackType}</p>
                            </div>
                            <div className="p-3 rounded-lg border">
                              <p className="text-sm text-muted-foreground">Complexity</p>
                              <Badge className={
                                getDifficultyColor(((fpResult.result as Record<string, unknown>).complexity as string) || '')
                              }>
                                {(fpResult.result as Record<string, unknown>).complexity}
                              </Badge>
                            </div>
                          </div>

                          <div className="space-y-2">
                            <Label>Description</Label>
                            <p className="text-sm text-muted-foreground">
                              {(fpResult.result as Record<string, unknown>).description}
                            </p>
                          </div>

                          {(fpResult.result as Record<string, unknown>).mitigation && Array.isArray((fpResult.result as Record<string, unknown>).mitigation) && (
                            <div className="space-y-2">
                              <Label className="flex items-center gap-2">
                                <Shield className="w-4 h-4" />
                                Mitigation Strategies
                              </Label>
                              <ul className="space-y-1">
                                {((fpResult.result as Record<string, unknown>).mitigation as string[]).map((m, i) => (
                                  <li key={i} className="text-sm flex items-start gap-2">
                                    <CheckCircle2 className="w-4 h-4 text-green-500 mt-0.5 shrink-0" />
                                    {m}
                                  </li>
                                ))}
                              </ul>
                            </div>
                          )}
                        </>
                      )}
                    </div>
                  )}
                </CardContent>
              </Card>
            </div>

            {/* Fingerprint Attack Methods Reference */}
            <Card>
              <CardHeader>
                <CardTitle>Fingerprint Attack Methods Reference</CardTitle>
                <CardDescription>Common fingerprint spoofing techniques and their effectiveness</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead>
                      <tr className="border-b">
                        <th className="text-left p-2">Method</th>
                        <th className="text-left p-2">Difficulty</th>
                        <th className="text-left p-2">Optical</th>
                        <th className="text-left p-2">Capacitive</th>
                        <th className="text-left p-2">Ultrasonic</th>
                        <th className="text-left p-2">Cost</th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr className="border-b"><td className="p-2">Gelatin Mold</td><td className="p-2"><Badge variant="secondary">Easy</Badge></td><td className="p-2">92%</td><td className="p-2">78%</td><td className="p-2">15%</td><td className="p-2">$5-10</td></tr>
                      <tr className="border-b"><td className="p-2">Latex Cast</td><td className="p-2"><Badge variant="secondary">Medium</Badge></td><td className="p-2">88%</td><td className="p-2">72%</td><td className="p-2">25%</td><td className="p-2">$15-30</td></tr>
                      <tr className="border-b"><td className="p-2">Conductive Print</td><td className="p-2"><Badge variant="secondary">Medium</Badge></td><td className="p-2">45%</td><td className="p-2">85%</td><td className="p-2">12%</td><td className="p-2">$10-25</td></tr>
                      <tr className="border-b"><td className="p-2">3D Printed</td><td className="p-2"><Badge variant="outline">Hard</Badge></td><td className="p-2">82%</td><td className="p-2">68%</td><td className="p-2">42%</td><td className="p-2">$100+</td></tr>
                      <tr><td className="p-2">Sensor Injection</td><td className="p-2"><Badge variant="destructive">Critical</Badge></td><td className="p-2">95%</td><td className="p-2">95%</td><td className="p-2">95%</td><td className="p-2">Varies</td></tr>
                    </tbody>
                  </table>
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          {/* ==================== FACIAL TAB ==================== */}
          <TabsContent value="facial" className="space-y-6">
            <div className="grid lg:grid-cols-2 gap-6">
              {/* Configuration */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <ScanFace className="w-5 h-5" />
                    Facial Recognition Bypass
                  </CardTitle>
                  <CardDescription>
                    Simulate facial recognition presentation attacks
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-6">
                  <div className="space-y-2">
                    <Label>System/Camera Type</Label>
                    <Select value={facialSystemType} onValueChange={setFacialSystemType}>
                      <SelectTrigger>
                        <SelectValue placeholder="Select camera type" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="2d_camera">2D Camera (Basic)</SelectItem>
                        <SelectItem value="depth_camera">Depth Camera (IR/Structured Light)</SelectItem>
                        <SelectItem value="ir_camera">IR Camera Only</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>

                  <div className="space-y-2">
                    <Label>Attack Method</Label>
                    <Select value={facialAttackMethod} onValueChange={setFacialAttackMethod}>
                      <SelectTrigger>
                        <SelectValue placeholder="Select attack method" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="photo_attack">Static Photograph Attack</SelectItem>
                        <SelectItem value="screen_replay">Screen/Video Replay</SelectItem>
                        <SelectItem value="_3d_mask">3D Mask Construction</SelectItem>
                        <SelectItem value="morphing_attack">Facial Morphing Attack</SelectItem>
                        <SelectItem value="adversarial_patch">Adversarial Patch/Glasses</SelectItem>
                        <SelectItem value="deepfake_video">Deepfake Video Synthesis</SelectItem>
                        <SelectItem value="twin_lookalike">Lookalike/Twin Bypass</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>

                  <div className="flex items-center justify-between p-4 rounded-lg border">
                    <div className="space-y-0.5">
                      <Label>Liveness Detection Enabled</Label>
                      <p className="text-xs text-muted-foreground">Simulate system with active liveness checks</p>
                    </div>
                    <Switch checked={facialLivenessEnabled} onCheckedChange={setFacialLivenessEnabled} />
                  </div>

                  <Button onClick={handleFacialBypass} disabled={facialLoading} className="w-full">
                    {facialLoading ? (
                      <><Activity className="w-4 h-4 mr-2 animate-spin" />Running...</>
                    ) : (
                      <><Zap className="w-4 h-4 mr-2" />Run Facial Bypass Sim</>
                    )}
                  </Button>
                </CardContent>
              </Card>

              {/* Results */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Target className="w-5 h-5" />
                    Attack Results
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  {!facialResult ? (
                    <div className="flex flex-col items-center justify-center py-12 text-muted-foreground">
                      <ScanFace className="w-12 h-12 mb-4 opacity-50" />
                      <p>Configure and run a facial bypass simulation</p>
                    </div>
                  ) : (
                    <div className="space-y-4">
                      {(facialResult.result as Record<string, unknown>) && (
                        <>
                          <div className="flex items-center justify-between p-4 rounded-lg bg-muted">
                            <span className="font-medium">Success Probability</span>
                            <span className={`text-2xl font-bold ${getRiskColor((facialResult.result as Record<string, unknown>).successProbability as number)}`}>
                              {(facialResult.result as Record<string, unknown>).successProbability}%
                            </span>
                          </div>

                          <div className={`p-4 rounded-lg flex items-center gap-3 ${(facialResult.result as Record<string, unknown>).livenessDetectionBypassed ? 'bg-orange-50 dark:bg-orange-950 border border-orange-200 dark:border-orange-800' : 'bg-green-50 dark:bg-green-950 border border-green-200 dark:border-green-800'}`}>
                            {(facialResult.result as Record<string, unknown>).livenessDetectionBypassed ? (
                              <AlertTriangle className="w-5 h-5 text-orange-500" />
                            ) : (
                              <CheckCircle2 className="w-5 h-5 text-green-500" />
                            )}
                            <span className="text-sm font-medium">
                              Liveness Detection: {(facialResult.result as Record<string, unknown>).livenessDetectionBypassed ? 'BYPASSED' : 'HOLDING'}
                            </span>
                          </div>

                          <div className="space-y-2">
                            <Label>Required Materials</Label>
                            <div className="flex flex-wrap gap-2">
                              {((facialResult.result as Record<string, unknown>).requiredMaterials as string[])?.map((mat, i) => (
                                <Badge key={i} variant="outline">{mat}</Badge>
                              ))}
                            </div>
                          </div>

                          <div className="grid grid-cols-2 gap-4">
                            <div className="p-3 rounded-lg border">
                              <p className="text-sm text-muted-foreground">Time Required</p>
                              <p className="font-medium">{(facialResult.result as Record<string, unknown>).timeRequired}</p>
                            </div>
                            <div className="p-3 rounded-lg border">
                              <p className="text-sm text-muted-foreground">Attack Type</p>
                              <p className="font-medium text-sm">{(facialResult.result as Record<string, unknown>).attackType}</p>
                            </div>
                          </div>
                        </>
                      )}
                    </div>
                  )}
                </CardContent>
              </Card>
            </div>

            {/* Facial Attack Reference */}
            <Card>
              <CardHeader>
                <CardTitle>Facial Recognition Attack Vectors</CardTitle>
              </CardHeader>
              <CardContent>
                <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-4">
                  {[
                    { name: 'Photo Attack', icon: Camera, risk: 'high', desc: 'Simple photograph presentation to basic cameras' },
                    { name: 'Video Replay', icon: Eye, risk: 'medium', desc: 'Screen replay of pre-recorded video' },
                    { name: '3D Mask', icon: ScanFace, risk: 'medium', desc: 'Physical mask to defeat depth sensors' },
                    { name: 'Morphing', icon: Zap, risk: 'high', desc: 'Hybrid image matching multiple identities' },
                    { name: 'Adversarial', icon: Bug, risk: 'low', desc: 'ML-confusing patterns/patches' },
                    { name: 'Deepfake', icon: Activity, risk: 'medium-high', desc: 'AI-synthetic video generation' }
                  ].map((attack, i) => (
                    <div key={i} className="p-4 rounded-lg border space-y-2">
                      <div className="flex items-center gap-2">
                        <attack.icon className="w-5 h-5" />
                        <span className="font-medium">{attack.name}</span>
                        <Badge variant={attack.risk.includes('high') ? 'destructive' : 'secondary'} className="ml-auto">
                          {attack.risk}
                        </Badge>
                      </div>
                      <p className="text-sm text-muted-foreground">{attack.desc}</p>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          {/* ==================== VOICE TAB ==================== */}
          <TabsContent value="voice" className="space-y-6">
            <div className="grid lg:grid-cols-2 gap-6">
              {/* Configuration */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Mic className="w-5 h-5" />
                    Voice Biometric Bypass
                  </CardTitle>
                  <CardDescription>
                    Voice authentication attack simulations
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-6">
                  <div className="space-y-2">
                    <Label>Voice Authentication Type</Label>
                    <Select value={voiceSystemType} onValueChange={setVoiceSystemType}>
                      <SelectTrigger>
                        <SelectValue placeholder="Select auth type" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="text_dependent">Text-Dependent (Fixed Phrase)</SelectItem>
                        <SelectItem value="text_independent">Text-Independent (Free Speech)</SelectItem>
                        <SelectItem value="text_randomized">Text-Randomized (Challenge)</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>

                  <div className="space-y-2">
                    <Label>Attack Method</Label>
                    <Select value={voiceAttackMethod} onValueChange={setVoiceAttackMethod}>
                      <SelectTrigger>
                        <SelectValue placeholder="Select attack method" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="replay_attack">Pre-recorded Audio Replay</SelectItem>
                        <SelectItem value="tts_synthesis">Text-to-Speech Synthesis</SelectItem>
                        <SelectItem value="voice_conversion">Real-time Voice Conversion</SelectItem>
                        <SelectItem value="deepfake_voice">Neural Deepfake Voice</SelectItem>
                        <SelectItem value="synthesis_splicing">Concatenative Splicing</SelectItem>
                        <SelectItem value="channel_attack">Channel/Intercept Attack</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>

                  <div className="flex items-center justify-between p-4 rounded-lg border">
                    <div className="space-y-0.5">
                      <Label>Anti-Replay Protection Active</Label>
                      <p className="text-xs text-muted-foreground">Simulate system with nonce/challenge protection</p>
                    </div>
                    <Switch checked={voiceAntiReplay} onCheckedChange={setVoiceAntiReplay} />
                  </div>

                  <Button onClick={handleVoiceBypass} disabled={voiceLoading} className="w-full">
                    {voiceLoading ? (
                      <><Activity className="w-4 h-4 mr-2 animate-spin" />Running...</>
                    ) : (
                      <><Zap className="w-4 h-4 mr-2" />Run Voice Bypass Sim</>
                    )}
                  </Button>
                </CardContent>
              </Card>

              {/* Results */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Target className="w-5 h-5" />
                    Voice Attack Results
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  {!voiceResult ? (
                    <div className="flex flex-col items-center justify-center py-12 text-muted-foreground">
                      <Mic className="w-12 h-12 mb-4 opacity-50" />
                      <p>Run a voice bypass simulation</p>
                    </div>
                  ) : (
                    <div className="space-y-4">
                      {(voiceResult.result as Record<string, unknown>) && (
                        <>
                          <div className="flex items-center justify-between p-4 rounded-lg bg-muted">
                            <span className="font-medium">Success Probability</span>
                            <span className={`text-2xl font-bold ${getRiskColor((voiceResult.result as Record<string, unknown>).successProbability as number)}`}>
                              {(voiceResult.result as Record<string, unknown>).successProbability}%
                            </span>
                          </div>

                          <div className={`p-4 rounded-lg flex items-center gap-3 ${(voiceResult.result as Record<string, unknown>).antiReplayProtection ? 'bg-blue-50 dark:bg-blue-950 border border-blue-200 dark:border-blue-800' : 'bg-orange-50 dark:bg-orange-950 border border-orange-200 dark:border-orange-800'}`}>
                            <Key className="w-5 h-5 text-blue-500" />
                            <span className="text-sm font-medium">
                              Anti-Replay Protection: {(voiceResult.result as Record<string, unknown>).antiReplayProtection ? 'ACTIVE' : 'DISABLED'}
                            </span>
                          </div>

                          <div className="space-y-2">
                            <Label>Technical Details</Label>
                            <pre className="text-xs bg-muted p-3 rounded-lg overflow-auto max-h-48">
                              {JSON.stringify((voiceResult.result as Record<string, unknown>).technicalDetails, null, 2)}
                            </pre>
                          </div>
                        </>
                      )}
                    </div>
                  )}
                </CardContent>
              </Card>
            </div>

            {/* Voice Attack Reference */}
            <Card>
              <CardHeader>
                <CardTitle>Voice Biometric Threat Landscape</CardTitle>
              </CardHeader>
              <CardContent>
                <div className="grid md:grid-cols-2 gap-6">
                  <div className="space-y-4">
                    <h4 className="font-semibold flex items-center gap-2">
                      <AlertTriangle className="w-4 h-4 text-orange-500" />
                      Emerging Threats
                    </h4>
                    <ul className="space-y-2 text-sm">
                      <li className="flex items-start gap-2">
                        <ChevronRight className="w-4 h-4 mt-0.5 shrink-0" />
                        <span><strong>AI Voice Cloning:</strong> Commercial tools can clone voices from 3+ min samples with >95% similarity</span>
                      </li>
                      <li className="flex items-start gap-2">
                        <ChevronRight className="w-4 h-4 mt-0.5 shrink-0" />
                        <span><strong>Real-time Conversion:</strong> Live voice transformation during calls possible with &lt;200ms latency</span>
                      </li>
                      <li className="flex items-start gap-2">
                        <ChevronRight className="w-4 h-4 mt-0.5 shrink-0" />
                        <span><strong>Deepfake Audio:</strong> Neural synthesis nearly indistinguishable from human speech</span>
                      </li>
                    </ul>
                  </div>
                  <div className="space-y-4">
                    <h4 className="font-semibold flex items-center gap-2">
                      <Shield className="w-4 h-4 text-green-500" />
                      Defense Mechanisms
                    </h4>
                    <ul className="space-y-2 text-sm">
                      <li className="flex items-start gap-2">
                        <CheckCircle2 className="w-4 h-4 mt-0.5 shrink-0 text-green-500" />
                        <span><strong>Device Attestation:</strong> Verify microphone hardware identity</span>
                      </li>
                      <li className="flex items-start gap-2">
                        <CheckCircle2 className="w-4 h-4 mt-0.5 shrink-0 text-green-500" />
                        <span><strong>Randomized Challenges:</strong> Dynamic phrase requirements per session</span>
                      </li>
                      <li className="flex items-start gap-2">
                        <CheckCircle2 className="w-4 h-4 mt-0.5 shrink-0 text-green-500" />
                        <span><strong>Continuous Authentication:</strong> Behavioral analysis throughout session</span>
                      </li>
                    </ul>
                  </div>
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          {/* ==================== SYSTEMS ANALYSIS TAB ==================== */}
          <TabsContent value="systems" className="space-y-6">
            <div className="grid lg:grid-cols-3 gap-6">
              {/* Systems Browser */}
              <Card className="lg:col-span-1">
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Database className="w-5 h-5" />
                    Biometric Systems DB
                  </CardTitle>
                  <CardDescription>Select a system to analyze</CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="space-y-2 max-h-[400px] overflow-y-auto">
                    {systemsList.map(system => (
                      <button
                        key={system.id}
                        onClick={() => setSelectedSystemId(system.id)}
                        className={`w-full text-left p-3 rounded-lg border transition-colors ${
                          selectedSystemId === system.id 
                            ? 'border-primary bg-primary/5' 
                            : 'hover:bg-muted'
                        }`}
                      >
                        <div className="flex items-center justify-between">
                          <span className="font-medium text-sm">{system.name}</span>
                          <Badge variant={getRiskBadgeVariant(system.riskScore)} className="text-xs">
                            {system.riskScore}
                          </Badge>
                        </div>
                        <p className="text-xs text-muted-foreground mt-1">{system.vendor}</p>
                        <div className="flex gap-1 mt-2">
                          {system.type.map(t => (
                            <Badge key={t} variant="outline" className="text-xs px-1 py-0">{t}</Badge>
                          ))}
                        </div>
                      </button>
                    ))}
                  </div>
                </CardContent>
              </Card>

              {/* Analysis Results */}
              <Card className="lg:col-span-2">
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Search className="w-5 h-5" />
                    System Analysis
                  </CardTitle>
                  <CardDescription>
                    Detailed vulnerability assessment for selected system
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  {!selectedSystemId ? (
                    <div className="flex flex-col items-center justify-center py-12 text-muted-foreground">
                      <Database className="w-12 h-12 mb-4 opacity-50" />
                      <p>Select a biometric system to analyze</p>
                    </div>
                  ) : !systemAnalysisResult ? (
                    <div className="space-y-4">
                      <Button onClick={handleSystemAnalysis} disabled={systemLoading} size="lg">
                        {systemLoading ? (
                          <><Activity className="w-4 h-4 mr-2 animate-spin" />Analyzing...</>
                        ) : (
                          <><Search className="w-4 h-4 mr-2" />Analyze Selected System</>
                        )}
                      </Button>
                    </div>
                  ) : (
                    <div className="space-y-6">
                      {(systemAnalysisResult.result as Record<string, unknown>) && (
                        <>
                          {/* Score Overview */}
                          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                            <div className="text-center p-4 rounded-lg bg-muted">
                              <p className="text-3xl font-bold text-red-500">
                                {(systemAnalysisResult.result as Record<string, unknown>).riskScore}
                              </p>
                              <p className="text-sm text-muted-foreground">Risk Score</p>
                            </div>
                            <div className="text-center p-4 rounded-lg bg-muted">
                              <p className={`text-3xl font-bold ${(systemAnalysisResult.result as Record<string, unknown>).livenessDetection ? 'text-green-500' : 'text-red-500'}`}>
                                {(systemAnalysisResult.result as Record<string, unknown>).livenessDetection ? 'Yes' : 'No'}
                              </p>
                              <p className="text-sm text-muted-foreground">Liveness Detect</p>
                            </div>
                            <div className="text-center p-4 rounded-lg bg-muted">
                              <p className="text-lg font-bold uppercase">
                                {(systemAnalysisResult.result as Record<string, unknown>).spoofingResistance}
                              </p>
                              <p className="text-sm text-muted-foreground">Spoof Resistance</p>
                            </div>
                            <div className="text-center p-4 rounded-lg bg-muted">
                              <p className="text-lg font-bold">
                                {(systemAnalysisResult.result as Record<string, unknown>).knownVulnerabilities}
                              </p>
                              <p className="text-sm text-muted-foreground">Known Vulns</p>
                            </div>
                          </div>

                          {/* Recommendations */}
                          {(systemAnalysisResult.result as Record<string, unknown>).recommendations && Array.isArray((systemAnalysisResult.result as Record<string, unknown>).recommendations) && (
                            <div className="space-y-2">
                              <Label className="flex items-center gap-2">
                                <ClipboardList className="w-4 h-4" />
                                Recommendations
                              </Label>
                              <ul className="space-y-2">
                                {((systemAnalysisResult.result as Record<string, unknown>).recommendations as string[]).map((rec, i) => (
                                  <li key={i} className={`p-3 rounded-lg text-sm flex items-start gap-2 ${
                                    rec.includes('CRITICAL') || rec.includes('HIGH') 
                                      ? 'bg-red-50 dark:bg-red-950 border border-red-200 dark:border-red-800'
                                      : rec.includes('MEDIUM')
                                      ? 'bg-yellow-50 dark:bg-yellow-950 border border-yellow-200 dark:border-yellow-800'
                                      : 'bg-blue-50 dark:bg-blue-950 border border-blue-200 dark:border-blue-800'
                                  }`}>
                                    <AlertCircle className="w-4 h-4 mt-0.5 shrink-0" />
                                    {rec}
                                  </li>
                                ))}
                              </ul>
                            </div>
                          )}
                        </>
                      )}
                    </div>
                  )}
                </CardContent>
              </Card>
            </div>

            {/* PAI Instruments Browser */}
            <Card>
              <CardHeader>
                <div className="flex items-center justify-between">
                  <CardTitle className="flex items-center gap-2">
                    <Bug className="w-5 h-5" />
                    Presentation Attack Instruments (PAI)
                  </CardTitle>
                  <Select value={paiCategoryFilter} onValueChange={setPaiCategoryFilter}>
                    <SelectTrigger className="w-[150px]">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All Categories</SelectItem>
                      <SelectItem value="fingerprint">Fingerprint</SelectItem>
                      <SelectItem value="facial">Facial</SelectItem>
                      <SelectItem value="voice">Voice</SelectItem>
                      <SelectItem value="iris">Iris</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <CardDescription>Database of known presentation attack instruments</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="grid md:grid-cols-2 xl:grid-cols-3 gap-4">
                  {paiInstruments.map(instrument => (
                    <div key={instrument.id} className="p-4 rounded-lg border space-y-3">
                      <div className="flex items-start justify-between">
                        <div>
                          <h4 className="font-medium">{instrument.name}</h4>
                          <Badge variant="outline" className="mt-1">{instrument.category}</Badge>
                        </div>
                        <Badge className={getDifficultyColor(instrument.difficulty)}>
                          {instrument.difficulty}
                        </Badge>
                      </div>
                      
                      <p className="text-sm text-muted-foreground">{instrument.description}</p>
                      
                      <div className="space-y-1">
                        <p className="text-xs font-medium">Materials Required:</p>
                        <div className="flex flex-wrap gap-1">
                          {instrument.materials.slice(0, 3).map((m, i) => (
                            <Badge key={i} variant="secondary" className="text-xs">{m}</Badge>
                          ))}
                          {instrument.materials.length > 3 && (
                            <Badge variant="secondary" className="text-xs">+{instrument.materials.length - 3}</Badge>
                          )}
                        </div>
                      </div>

                      <div className="flex items-center justify-between text-sm">
                        <span className="text-muted-foreground">Cost: {instrument.cost}</span>
                        <span className="font-medium">vs Optical: {instrument.effectiveness.optical || instrument.effectiveness['nir-iris'] || 'N/A'}</span>
                      </div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          {/* ==================== DETECTION TAB ==================== */}
          <TabsContent value="detection" className="space-y-6">
            <div className="grid lg:grid-cols-2 gap-6">
              {/* Liveness Test Config */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Eye className="w-5 h-5" />
                    Liveness Detection Tester
                  </CardTitle>
                  <CardDescription>
                    Test liveness detection capabilities across modalities
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-6">
                  <div className="space-y-2">
                    <Label>Biometric Modality</Label>
                    <Select value={livenessModality} onValueChange={setLivenessModality}>
                      <SelectTrigger>
                        <SelectValue placeholder="Select modality" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="fingerprint">Fingerprint</SelectItem>
                        <SelectItem value="facial">Facial Recognition</SelectItem>
                        <SelectItem value="voice">Voice Biometrics</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>

                  <div className="space-y-3">
                    <Label>Enabled Features (Simulated)</Label>
                    <div className="grid grid-cols-2 gap-2">
                      {[
                        { id: 'perspiration', label: 'Perspiration', modality: 'fingerprint' },
                        { id: 'pulse', label: 'Pulse/Blood Flow', modality: 'fingerprint' },
                        { id: 'elasticity', label: 'Skin Elasticity', modality: 'fingerprint' },
                        { id: 'sub_epidermal', label: 'Sub-epidermal Imaging', modality: 'fingerprint' },
                        { id: 'blink', label: 'Eye Blink Detection', modality: 'facial' },
                        { id: 'depth', label: 'Depth Mapping', modality: 'facial' },
                        { id: 'attention', label: 'Attention Challenge', modality: 'facial' },
                        { id: 'thermal', label: 'Thermal Response', modality: 'facial' },
                        { id: 'random_phrase', label: 'Random Phrase', modality: 'voice' },
                        { id: 'audio_fingerprint', label: 'Audio Fingerprint', modality: 'voice' }
                      ].filter(f => f.modality === livenessModality || livenessModality === 'fingerprint').map(feature => (
                        <label key={feature.id} className="flex items-center gap-2 p-2 rounded border cursor-pointer hover:bg-muted">
                          <Switch
                            checked={enabledFeatures.includes(feature.id)}
                            onCheckedChange={() => toggleFeature(feature.id)}
                          />
                          <span className="text-sm">{feature.label}</span>
                        </label>
                      ))}
                    </div>
                  </div>

                  <Button onClick={handleLivenessTest} disabled={livenessLoading} className="w-full">
                    {livenessLoading ? (
                      <><Activity className="w-4 h-4 mr-2 animate-spin" />Testing...</>
                    ) : (
                      <><Eye className="w-4 h-4 mr-2" />Run Liveness Tests</>
                    )}
                  </Button>
                </CardContent>
              </Card>

              {/* Liveness Results */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Activity className="w-5 h-5" />
                    Test Results
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  {!livenessResult ? (
                    <div className="flex flex-col items-center justify-center py-12 text-muted-foreground">
                      <Eye className="w-12 h-12 mb-4 opacity-50" />
                      <p>Configure features and run liveness tests</p>
                    </div>
                  ) : (
                    <div className="space-y-4">
                      {(livenessResult.result as Record<string, unknown>)?.summary && (
                        <div className="p-4 rounded-lg bg-muted text-center">
                          <p className="text-4xl font-bold">
                            {((livenessResult.result as Record<string, unknown>).summary as Record<string, unknown>).grade}
                          </p>
                          <p className="text-sm text-muted-foreground">Overall Grade</p>
                          <Progress 
                            value={(((livenessResult.result as Record<string, unknown>).summary as Record<string, unknown>).overallConfidence as number) * 100} 
                            className="mt-3"
                          />
                        </div>
                      )}

                      {(livenessResult.result as Record<string, unknown>)?.tests && Array.isArray((livenessResult.result as Record<string, unknown>).tests) && (
                        <div className="space-y-2 max-h-[300px] overflow-y-auto">
                          {((livenessResult.result as Record<string, unknown>).tests as Array<Record<string, unknown>>).map((test, i) => (
                            <div key={i} className="p-3 rounded-lg border flex items-center justify-between">
                              <div className="flex items-center gap-3">
                                {test.result === 'passed' ? (
                                  <CheckCircle2 className="w-5 h-5 text-green-500" />
                                ) : test.result === 'failed' ? (
                                  <XCircle className="w-5 h-5 text-red-500" />
                                ) : (
                                  <AlertCircle className="w-5 h-5 text-yellow-500" />
                                )}
                                <div>
                                  <p className="font-medium text-sm">{test.testType}</p>
                                  <p className="text-xs text-muted-foreground">
                                    Confidence: {Math.round((test.confidenceScore as number) * 100)}%
                                  </p>
                                </div>
                              </div>
                              <Badge variant={
                                test.result === 'passed' ? 'default' :
                                test.result === 'failed' ? 'destructive' : 'secondary'
                              }>
                                {test.result}
                              </Badge>
                            </div>
                          ))}
                        </div>
                      )}

                      {(livenessResult.result as Record<string, unknown>)?.recommendations && Array.isArray((livenessResult.result as Record<string, unknown>).recommendations) && (
                        <div className="space-y-2 pt-4 border-t">
                          <Label>Recommendations</Label>
                          {((livenessResult.result as Record<string, unknown>).recommendations as string[]).map((rec, i) => (
                            <p key={i} className="text-sm text-muted-foreground flex items-start gap-2">
                              <Info className="w-4 h-4 mt-0.5 shrink-0" />
                              {rec}
                            </p>
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                </CardContent>
              </Card>
            </div>

            {/* Vulnerability Scanner */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Bug className="w-5 h-5" />
                  Biometric Vulnerability Scanner
                </CardTitle>
                <CardDescription>
                  Comprehensive misconfiguration and vulnerability detection
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-6">
                <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-4">
                  {Object.entries({
                    livenessDetection: 'Liveness Detection',
                    templateEncryption: 'Template Encryption',
                    rateLimiting: 'Rate Limiting',
                    auditLogging: 'Audit Logging',
                    multiSpectral: 'Multi-Spectral Analysis',
                    enrollmentSupervision: 'Supervised Enrollment',
                    templateRevocation: 'Template Revocation',
                }).map(([key, label]) => (
                  <label key={key} className="flex items-center justify-between p-3 rounded-lg border cursor-pointer hover:bg-muted">
                    <span className="text-sm font-medium">{label}</span>
                    <Switch
                      checked={(scanConfig as Record<string, boolean>)[key]}
                      onCheckedChange={(checked) => setScanConfig(prev => ({ ...prev, [key]: checked }))}
                    />
                  </label>
                ))}
                
                  <div className="space-y-2 p-3 rounded-lg border">
                    <Label className="text-sm">Sensor Type</Label>
                    <Select value={scanConfig.sensorType} onValueChange={(v) => setScanConfig(prev => ({ ...prev, sensorType: v }))}>
                      <SelectTrigger className="h-8 text-sm">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="optical">Optical</SelectItem>
                        <SelectItem value="capacitive">Capacitive</SelectItem>
                        <SelectItem value="ultrasonic">Ultrasonic</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  
                  <div className="space-y-2 p-3 rounded-lg border">
                    <Label className="text-sm">Password Policy (Fallback)</Label>
                    <Select value={scanConfig.passwordPolicy} onValueChange={(v) => setScanConfig(prev => ({ ...prev, passwordPolicy: v }))}>
                      <SelectTrigger className="h-8 text-sm">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="weak">Weak</SelectItem>
                        <SelectItem value="medium">Medium</SelectItem>
                        <SelectItem value="strong">Strong</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>

                <Button onClick={handleVulnerabilityScan} disabled={scanLoading} size="lg">
                  {scanLoading ? (
                    <><Activity className="w-4 h-4 mr-2 animate-spin" />Scanning...</>
                  ) : (
                    <><Bug className="w-4 h-4 mr-2" />Run Vulnerability Scan</>
                  )}
                </Button>

                {scanResults && (
                  <div className="space-y-4 pt-4 border-t">
                    {(scanResults.scanResults as Record<string, unknown>)?.summary && (
                      <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
                        {[
                          { label: 'Total', value: ((scanResults.scanResults as Record<string, unknown>).summary as Record<string, unknown>).totalVulnerabilities, color: 'text-foreground' },
                          { label: 'Critical', value: ((scanResults.scanResults as Record<string, unknown>).summary as Record<string, unknown>).critical, color: 'text-red-500' },
                          { label: 'High', value: ((scanResults.scanResults as Record<string, unknown>).summary as Record<string, unknown>).high, color: 'text-orange-500' },
                          { label: 'Medium', value: ((scanResults.scanResults as Record<string, unknown>).summary as Record<string, unknown>).medium, color: 'text-yellow-500' },
                          { label: 'Risk Score', value: ((scanResults.scanResults as Record<string, unknown>).summary as Record<string, unknown>).overallRiskScore, color: 'text-foreground' }
                        ].map((stat, i) => (
                          <div key={i} className="text-center p-3 rounded-lg bg-muted">
                            <p className={`text-2xl font-bold ${stat.color}`}>{stat.value}</p>
                            <p className="text-xs text-muted-foreground">{stat.label}</p>
                          </div>
                        ))}
                      </div>
                    )}

                    {(scanResults.scanResults as Record<string, unknown>)?.vulnerabilities && Array.isArray((scanResults.scanResults as Record<string, unknown>).vulnerabilities) && (
                      <div className="space-y-2 max-h-[400px] overflow-y-auto">
                        {((scanResults.scanResults as Record<string, unknown>).vulnerabilities as Array<Record<string, unknown>>).map((vuln, i) => (
                          <div key={i} className="p-4 rounded-lg border space-y-2">
                            <div className="flex items-center justify-between">
                              <h4 className="font-medium">{vuln.title}</h4>
                              <div className="flex items-center gap-2">
                                <Badge variant={vuln.severity === 'critical' ? 'destructive' : vuln.severity === 'high' ? 'outline' : 'secondary'}>
                                  {vuln.severity}
                                </Badge>
                                <span className="text-sm font-mono">CVSS: {vuln.score}</span>
                              </div>
                            </div>
                            <p className="text-sm text-muted-foreground">{vuln.description}</p>
                            {vuln.remediation && (
                              <p className="text-sm text-green-600 dark:text-green-400 flex items-start gap-2">
                                <CheckCircle2 className="w-4 h-4 mt-0.5 shrink-0" />
                                {vuln.remediation}
                              </p>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </CardContent>
            </Card>
          </TabsContent>

          {/* ==================== REPORTS TAB ==================== */}
          <TabsContent value="reports" className="space-y-6">
            <div className="grid lg:grid-cols-2 gap-6">
              {/* Report Generator */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <FileText className="w-5 h-5" />
                    Penetration Test Report
                  </CardTitle>
                  <CardDescription>
                    Generate comprehensive security assessment report
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-6">
                  <div className="space-y-4">
                    <div className="space-y-2">
                      <Label>Target Type</Label>
                      <Input defaultValue="biometric_system" readOnly />
                    </div>
                    
                    <div className="space-y-2">
                      <Label>Assessment Scope</Label>
                    </div>
                    
                    <div className="space-y-2 p-4 rounded-lg bg-muted">
                      {[
                        'Biometric enrollment system',
                        'Authentication endpoints',
                        'Template storage security',
                        'Sensor interface analysis',
                        'Liveness detection evaluation',
                        'API security assessment'
                      ].map((item, i) => (
                        <label key={i} className="flex items-center gap-2 py-1">
                          <input type="checkbox" defaultChecked readOnly className="rounded" />
                          <span className="text-sm">{item}</span>
                        </label>
                      ))}
                    </div>

                    <Button onClick={handleGenerateReport} disabled={reportLoading} className="w-full" size="lg">
                      {reportLoading ? (
                        <><Activity className="w-4 h-4 mr-2 animate-spin" />Generating Report...</>
                      ) : (
                        <><FileText className="w-4 h-4 mr-2" />Generate Pentest Report</>
                      )}
                    </Button>
                  </div>
                </CardContent>
              </Card>

              {/* Report Preview */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <ClipboardList className="w-5 h-5" />
                    Report Summary
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  {!pentestReport ? (
                    <div className="flex flex-col items-center justify-center py-12 text-muted-foreground">
                      <FileText className="w-12 h-12 mb-4 opacity-50" />
                      <p>Generate a report to see preview</p>
                    </div>
                  ) : (
                    <div className="space-y-4">
                      {(pentestReport.report as Record<string, unknown>)?.executiveSummary && (
                        <div className="p-4 rounded-lg bg-muted space-y-3">
                          <div className="flex items-center justify-between">
                            <span className="font-medium">Overall Risk Rating</span>
                            <Badge variant="destructive" className="text-lg px-3">
                              {(pentestReport.report as Record<string, unknown>).executiveSummary as Record<string, unknown>)?.overallRiskRating}
                            </Badge>
                          </div>
                          
                          <div className="grid grid-cols-4 gap-2 text-center">
                            {[
                              { label: 'Critical', value: ((pentestReport.report as Record<string, unknown>).executiveSummary as Record<string, unknown>)?.criticalFindings, color: 'text-red-500' },
                              { label: 'High', value: ((pentestReport.report as Record<string, unknown>).executiveSummary as Record<string, unknown>)?.highFindings, color: 'text-orange-500' },
                              { label: 'Medium', value: ((pentestReport.report as Record<string, unknown>).executiveSummary as Record<string, unknown>)?.mediumFindings, color: 'text-yellow-500' },
                              { label: 'Low', value: ((pentestReport.report as Record<string, unknown>).executiveSummary as Record<string, unknown>)?.lowFindings, color: 'text-blue-500' }
                            ].map((stat, i) => (
                              <div key={i} className="p-2 rounded bg-background">
                                <p className={`text-xl font-bold ${stat.color}`}>{stat.value}</p>
                                <p className="text-xs text-muted-foreground">{stat.label}</p>
                              </div>
                            ))}
                          </div>

                          <p className="text-sm text-muted-foreground">
                            {((pentestReport.report as Record<string, unknown>).executiveSummary as Record<string, unknown>)?.summary}
                          </p>
                        </div>
                      )}

                      {/* Findings Preview */}
                      {(pentestReport.report as Record<string, unknown>)?.findings && Array.isArray((pentestReport.report as Record<string, unknown>).findings) && (
                        <div className="space-y-2">
                          <Label>Key Findings</Label>
                          <div className="max-h-[300px] overflow-y-auto space-y-2">
                            {((pentestReport.report as Record<string, unknown>).findings as Array<Record<string, unknown>>).slice(0, 3).map((finding, i) => (
                              <div key={i} className="p-3 rounded-lg border">
                                <div className="flex items-center justify-between mb-1">
                                  <span className="font-medium text-sm">{finding.title}</span>
                                  <Badge variant={finding.severity === 'critical' ? 'destructive' : 'outline'}>
                                    CVSS {finding.cvssScore}
                                  </Badge>
                                </div>
                                <p className="text-xs text-muted-foreground line-clamp-2">{finding.description}</p>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>
                  )}
                </CardContent>
              </Card>
            </div>

            {/* Compliance Matrix */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Shield className="w-5 h-5" />
                  NIST SP 800-63 Compliance Matrix
                </CardTitle>
                <CardDescription>Digital Identity Guidelines compliance overview</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead>
                      <tr className="border-b">
                        <th className="text-left p-3">Requirement</th>
                        <th className="text-left p-3">Category</th>
                        <th className="text-left p-3">Status</th>
                        <th className="text-left p-3">Description</th>
                      </tr>
                    </thead>
                    <tbody>
                      {[
                        { id: '5.2.2', title: 'Biometric Comparison Strength', category: 'Authenticator Assurance', status: 'not-assessed', desc: 'Shall use mechanisms with FMR ≤ 0.001 and FNMR ≤ 0.01' },
                        { id: '5.2.3', title: 'Presentation Attack Detection', category: 'Spoofing Resistance', status: 'not-assessed', desc: 'Shall implement PAD meeting ISO/IEC 30107-3' },
                        { id: '5.2.4', title: 'Template Protection', category: 'Data Protection', status: 'not-assessed', desc: 'Protect templates using crypto or transform methods' },
                        { id: '5.2.5', title: 'Enrollment Security', category: 'Enrollment', status: 'not-assessed', desc: 'Verify identity before enrollment using IAL2+' },
                        { id: '5.2.10', title: 'Subscriber Presence', category: 'Liveness', status: 'not-assessed', desc: 'Verify subscriber presence during authentication' },
                      ].map((req, i) => (
                        <tr key={i} className="border-b hover:bg-muted/50">
                          <td className="p-3 font-mono text-xs">{req.id}</td>
                          <td className="p-3">
                            <Badge variant="outline" className="text-xs">{req.category}</Badge>
                          </td>
                          <td className="p-3">
                            <Badge variant="secondary" className="text-xs">{req.status.replace('-', ' ')}</Badge>
                          </td>
                          <td className="p-3 text-muted-foreground max-w-md">{req.desc}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </CardContent>
            </Card>
          </TabsContent>
        </Tabs>

        {/* Footer Info */}
        <Card className="bg-muted/50">
          <CardContent className="pt-6">
            <div className="flex flex-col md:flex-row items-center justify-between gap-4 text-sm text-muted-foreground">
              <div className="flex items-center gap-2">
                <Shield className="w-4 h-4" />
                <span>Biometric Bypass Tool v1.0 - Security Testing Platform</span>
              </div>
              <div className="flex items-center gap-4">
                <span>For authorized security testing only</span>
                <Separator orientation="vertical" className="h-4" />
                <span>SECURITI Enterprise Security Audit</span>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
