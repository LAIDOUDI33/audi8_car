'use client';

import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Textarea } from '@/components/ui/textarea';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Switch } from '@/components/ui/switch';
import { Separator } from '@/components/ui/separator';
import { ScrollArea } from '@/components/ui/scroll-area';
import { 
  Usb, 
  Shield, 
  Terminal, 
  FileText, 
  AlertTriangle, 
  CheckCircle2,
  Zap,
  Lock,
  Eye,
  Code,
  Copy,
  Download,
  RefreshCw,
  Activity,
  Target,
  Bug,
  Key,
  HardDrive,
  Wifi,
  FileCode,
  FileImage,
  Clock,
  TrendingUp,
  AlertCircle,
  Info
} from 'lucide-react';

// Types
interface AttackVector {
  id: string;
  name: string;
  category: string;
  description: string;
  difficulty: string;
  detectionRate: string;
  mitreTechnique: string;
  platforms: string[];
  prerequisites: string[];
  indicators: string[];
}

interface DetectionRule {
  ruleId: string;
  name: string;
  severity: string;
  category: string;
  technique: string;
  description: string;
  indicators: string[];
  detectionLogic: string;
  mitigation: string;
  falsePositiveRate: string;
}

interface PayloadTemplate {
  id: string;
  name: string;
  category: string;
  platform: string;
  language: string;
  template: string;
  description: string;
}

interface SimulationResult {
  timeline: Array<{ phase: string; time: string; action: string; detectionChance: string }>;
  successProbability: number;
  riskScore: number;
  recommendations: string[];
}

interface RiskAssessment {
  overallRisk: string;
  riskScore: number;
  factors: Array<{ factor: string; status: boolean; impact: string; recommendation: string }>;
  mitigations: string[];
}

// Service port
const SERVICE_PORT = 3124;

export default function UsbDropperDashboard() {
  const [activeTab, setActiveTab] = useState('badusb');
  const [loading, setLoading] = useState(false);
  
  // BadUSB state
  const [badUsbType, setBadUsbType] = useState('powershell');
  const [badUsbPlatform, setBadUsbPlatform] = useState('windows');
  const [badUsbCommand, setBadUsbCommand] = useState('');
  const [badUsbUrl, setBadUsbUrl] = useState('');
  const [badUsbHost, setBadUsbHost] = useState('');
  const [badUsbPort, setBadUsbPort] = useState('4444');
  const [badUsbObfuscate, setBadUsbObfuscate] = useState(false);
  const [badUsbResult, setBadUsbResult] = useState<any>(null);
  
  // Autorun state
  const [autorunType, setAutorunType] = useState('inf');
  const [autorunCommand, setAutorunCommand] = useState('malware.exe');
  const [autorunLabel, setAutorunLabel] = useState('Open folder to view files');
  const [autorunIcon, setAutorunIcon] = useState('drive.ico');
  const [autorunResult, setAutorunResult] = useState<any>(null);
  
  // LNK state
  const [lnkTarget, setLnkTarget] = useState('powershell.exe');
  const [lnkArguments, setLnkArguments] = useState('-WindowStyle Hidden -ExecutionPolicy Bypass -Command "Write-Host Test"');
  const [lnkShowCmd, setLnkShowCmd] = useState('hidden');
  const [lnkResult, setLnkResult] = useState<any>(null);
  
  // Document state
  const [docType, setDocType] = useState('word_macro');
  const [docPayload, setDocPayload] = useState('');
  const [docResult, setDocResult] = useState<any>(null);
  
  // Ducky Script state
  const [duckyCommands, setDuckyCommands] = useState('DELAY 1000\nGUI r\nDELAY 500\nSTRING powershell -WindowStyle Hidden\nENTER');
  const [duckyPlatform, setDuckyPlatform] = useState('windows');
  const [duckyDelay, setDuckyDelay] = useState(0);
  const [duckyResult, setDuckyResult] = useState<any>(null);
  
  // Simulation state
  const [simVector, setSimVector] = useState('badusb');
  const [simEnvironment, setSimEnvironment] = useState('corporate');
  const [simPrivileges, setSimPrivileges] = useState('user');
  const [simProtection, setSimProtection] = useState<string[]>(['Antivirus']);
  const [simResult, setSimResult] = useState<SimulationResult | null>(null);
  
  // Detection & Vectors state
  const [vectors, setVectors] = useState<AttackVector[]>([]);
  const [detectionRules, setDetectionRules] = useState<DetectionRule[]>([]);
  const [templates, setTemplates] = useState<PayloadTemplate[]>([]);
  const [riskAssessment, setRiskAssessment] = useState<RiskAssessment | null>(null);
  
  // Risk assessment state
  const [riskVector, setRiskVector] = useState('badusb');
  const [riskFactors, setRiskFactors] = useState({
    usbPortRestrictions: false,
    endpointProtection: false,
    userAwarenessTraining: false,
    networkSegmentation: false,
    deviceEncryption: false
  });
  const [riskSkillLevel, setRiskSkillLevel] = useState('intermediate');

  // API helper
  const apiCall = async (endpoint: string, options?: RequestInit) => {
    try {
      const response = await fetch(`/?XTransformPort=${SERVICE_PORT}${endpoint}`, {
        headers: { 'Content-Type': 'application/json' },
        ...options
      });
      return await response.json();
    } catch (error) {
      console.error('API call failed:', error);
      return { success: false, error: String(error) };
    }
  };

  // Fetch functions
  const fetchVectors = async () => {
    const result = await apiCall('/api/vectors/list');
    if (result.success) setVectors(result.vectors);
  };

  const fetchTemplates = async () => {
    const result = await apiCall('/api/templates/library');
    if (result.success) setTemplates(result.templates);
  };

  const fetchDetectionRules = async (vectorType?: string) => {
    const body: any = {};
    if (vectorType) body.vectorType = vectorType;
    const result = await apiCall('/api/detect/rules', {
      method: 'POST',
      body: JSON.stringify(body)
    });
    if (result.success) setDetectionRules(result.rules);
  };

  // Fetch data on mount
  useEffect(() => {
    const loadInitialData = async () => {
      const [vectorsResult, templatesResult, rulesResult] = await Promise.all([
        apiCall('/api/vectors/list'),
        apiCall('/api/templates/library'),
        apiCall('/api/detect/rules', { method: 'POST', body: '{}' })
      ]);
      if (vectorsResult.success) setVectors(vectorsResult.vectors);
      if (templatesResult.success) setTemplates(templatesResult.templates);
      if (rulesResult.success) setDetectionRules(rulesResult.rules);
    };
    loadInitialData();
  }, []);

  // Generate handlers
  const handleGenerateBadUSB = async () => {
    setLoading(true);
    const result = await apiCall('/api/generate/badusb', {
      method: 'POST',
      body: JSON.stringify({
        payloadType: badUsbType,
        targetPlatform: badUsbPlatform,
        command: badUsbCommand || undefined,
        downloadUrl: badUsbUrl || undefined,
        listenerHost: badUsbHost || undefined,
        listenerPort: parseInt(badUsbPort) || undefined,
        obfuscate: badUsbObfuscate
      })
    });
    setBadUsbResult(result);
    setLoading(false);
  };

  const handleGenerateAutorun = async () => {
    setLoading(true);
    const result = await apiCall('/api/generate/autorun', {
      method: 'POST',
      body: JSON.stringify({
        attackType: autorunType,
        command: autorunCommand,
        label: autorunLabel,
        iconFile: autorunIcon
      })
    });
    setAutorunResult(result);
    setLoading(false);
  };

  const handleGenerateLNK = async () => {
    setLoading(true);
    const result = await apiCall('/api/generate/lnk', {
      method: 'POST',
      body: JSON.stringify({
        targetPath: lnkTarget,
        arguments: lnkArguments,
        showCmd: lnkShowCmd
      })
    });
    setLnkResult(result);
    setLoading(false);
  };

  const handleGenerateDocument = async () => {
    setLoading(true);
    const result = await apiCall('/api/generate/document', {
      method: 'POST',
      body: JSON.stringify({
        docType: docType,
        payload: docPayload || undefined
      })
    });
    setDocResult(result);
    setLoading(false);
  };

  const handleConvertDucky = async () => {
    setLoading(true);
    const commands = duckyCommands.split('\n').filter(c => c.trim());
    const result = await apiCall('/api/generate/ducky', {
      method: 'POST',
      body: JSON.stringify({
        commands,
        platform: duckyPlatform,
        defaultDelay: duckyDelay || undefined
      })
    });
    setDuckyResult(result);
    setLoading(false);
  };

  const handleSimulate = async () => {
    setLoading(true);
    const result = await apiCall('/api/simulate/attack', {
      method: 'POST',
      body: JSON.stringify({
        attackVector: simVector,
        targetEnvironment: simEnvironment,
        userPrivileges: simPrivileges,
        endpointProtection: simProtection
      })
    });
    if (result.success) {
      setSimResult(result.simulation);
    }
    setLoading(false);
  };

  const handleAssessRisk = async () => {
    setLoading(true);
    const result = await apiCall('/api/assess/risk', {
      method: 'POST',
      body: JSON.stringify({
        vectorType: riskVector,
        environmentFactors: riskFactors,
        attackerSkillLevel: riskSkillLevel
      })
    });
    if (result.success) {
      setRiskAssessment(result.assessment);
    }
    setLoading(false);
  };

  // Copy to clipboard
  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
  };

  // Severity badge color
  const getSeverityColor = (severity: string) => {
    switch (severity.toLowerCase()) {
      case 'critical': return 'bg-red-500 text-white';
      case 'high': return 'bg-orange-500 text-white';
      case 'medium': return 'bg-yellow-500 text-black';
      case 'low': return 'bg-green-500 text-white';
      default: return 'bg-gray-500 text-white';
    }
  };

  const getDifficultyColor = (difficulty: string) => {
    switch (difficulty.toLowerCase()) {
      case 'low': return 'bg-green-100 text-green-800';
      case 'medium': return 'bg-yellow-100 text-yellow-800';
      case 'high': return 'bg-orange-100 text-orange-800';
      case 'very high': return 'bg-red-100 text-red-800';
      default: return 'bg-gray-100 text-gray-800';
    }
  };

  const getRiskColor = (risk: string) => {
    switch (risk.toLowerCase()) {
      case 'critical': return 'text-red-600 bg-red-50 border-red-200';
      case 'high': return 'text-orange-600 bg-orange-50 border-orange-200';
      case 'medium': return 'text-yellow-600 bg-yellow-50 border-yellow-200';
      case 'low': return 'text-green-600 bg-green-50 border-green-200';
      default: return 'text-gray-600 bg-gray-50 border-gray-200';
    }
  };

  return (
    <div className="space-y-6 p-6">
      {/* Header */}
      <div className="flex items-center gap-4">
        <div className="p-3 bg-red-100 rounded-xl">
          <Usb className="h-8 w-8 text-red-600" />
        </div>
        <div>
          <h1 className="text-3xl font-bold">USB Dropper Generator</h1>
          <p className="text-muted-foreground">Attack Vector Simulator for Security Awareness Training</p>
        </div>
        <Badge variant="outline" className="ml-auto bg-red-50 text-red-700 border-red-200">
          <AlertTriangle className="h-4 w-4 mr-1" />
          Educational Use Only
        </Badge>
      </div>

      {/* Main Tabs */}
      <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-6">
        <TabsList className="grid grid-cols-3 lg:grid-cols-6 gap-2 h-auto">
          <TabsTrigger value="badusb" className="gap-2">
            <Zap className="h-4 w-4" />
            <span className="hidden sm:inline">BadUSB</span>
          </TabsTrigger>
          <TabsTrigger value="autorun" className="gap-2">
            <HardDrive className="h-4 w-4" />
            <span className="hidden sm:inline">Autorun</span>
          </TabsTrigger>
          <TabsTrigger value="documents" className="gap-2">
            <FileText className="h-4 w-4" />
            <span className="hidden sm:inline">Documents</span>
          </TabsTrigger>
          <TabsTrigger value="simulation" className="gap-2">
            <Activity className="h-4 w-4" />
            <span className="hidden sm:inline">Simulation</span>
          </TabsTrigger>
          <TabsTrigger value="detection" className="gap-2">
            <Shield className="h-4 w-4" />
            <span className="hidden sm:inline">Detection</span>
          </TabsTrigger>
          <TabsTrigger value="templates" className="gap-2">
            <FileCode className="h-4 w-4" />
            <span className="hidden sm:inline">Templates</span>
          </TabsTrigger>
        </TabsList>

        {/* ==================== BADUSB TAB ==================== */}
        <TabsContent value="badusb" className="space-y-6">
          <div className="grid lg:grid-cols-2 gap-6">
            {/* Configuration */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Zap className="h-5 w-5 text-yellow-500" />
                  BadUSB Payload Generator
                </CardTitle>
                <CardDescription>
                  Generate HID keyboard emulation payloads for security testing
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <Label>Payload Type</Label>
                    <Select value={badUsbType} onValueChange={setBadUsbType}>
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="powershell">PowerShell Command</SelectItem>
                        <SelectItem value="cmd">CMD Command</SelectItem>
                        <SelectItem value="download_execute">Download & Execute</SelectItem>
                        <SelectItem value="reverse_shell">Reverse Shell</SelectItem>
                        <SelectItem value="credential_harvest">Credential Harvest</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="space-y-2">
                    <Label>Target Platform</Label>
                    <Select value={badUsbPlatform} onValueChange={setBadUsbPlatform}>
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="windows">Windows</SelectItem>
                        <SelectItem value="linux">Linux</SelectItem>
                        <SelectItem value="macos">macOS</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>

                {(badUsbType === 'powershell' || badUsbType === 'cmd') && (
                  <div className="space-y-2">
                    <Label>Custom Command</Label>
                    <Textarea
                      placeholder="Enter custom command to execute..."
                      value={badUsbCommand}
                      onChange={(e) => setBadUsbCommand(e.target.value)}
                      rows={3}
                    />
                  </div>
                )}

                {badUsbType === 'download_execute' && (
                  <div className="space-y-2">
                    <Label>Download URL</Label>
                    <Input
                      placeholder="http://example.com/payload.ps1"
                      value={badUsbUrl}
                      onChange={(e) => setBadUsbUrl(e.target.value)}
                    />
                  </div>
                )}

                {(badUsbType === 'reverse_shell') && (
                  <div className="grid grid-cols-2 gap-4">
                    <div className="space-y-2">
                      <Label>Listener Host</Label>
                      <Input
                        placeholder="192.168.1.100"
                        value={badUsbHost}
                        onChange={(e) => setBadUsbHost(e.target.value)}
                      />
                    </div>
                    <div className="space-y-2">
                      <Label>Listener Port</Label>
                      <Input
                        placeholder="4444"
                        value={badUsbPort}
                        onChange={(e) => setBadUsbPort(e.target.value)}
                      />
                    </div>
                  </div>
                )}

                <div className="flex items-center justify-between rounded-lg border p-3">
                  <div className="space-y-0.5">
                    <Label>Obfuscate Payload</Label>
                    <p className="text-xs text-muted-foreground">Apply basic encoding to evade detection</p>
                  </div>
                  <Switch checked={badUsbObfuscate} onCheckedChange={setBadUsbObfuscate} />
                </div>

                <Button onClick={handleGenerateBadUSB} disabled={loading} className="w-full">
                  {loading ? <RefreshCw className="h-4 w-4 mr-2 animate-spin" /> : <Terminal className="h-4 w-4 mr-2" />}
                  Generate BadUSB Payload
                </Button>
              </CardContent>
            </Card>

            {/* Results */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center justify-between">
                  <span className="flex items-center gap-2">
                    <Code className="h-5 w-5 text-green-500" />
                    Generated Output
                  </span>
                  {badUsbResult?.payload && (
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => copyToClipboard(badUsbResult.payload)}
                    >
                      <Copy className="h-4 w-4" />
                    </Button>
                  )}
                </CardTitle>
              </CardHeader>
              <CardContent>
                {badUsbResult ? (
                  <div className="space-y-4">
                    <div className="space-y-2">
                      <Label className="flex items-center gap-2">
                        <Terminal className="h-4 w-4" /> PowerShell/CMD Payload
                      </Label>
                      <Textarea
                        value={badUsbResult.payload || 'No output'}
                        readOnly
                        rows={4}
                        className="font-mono text-sm"
                      />
                    </div>
                    
                    <Separator />

                    <div className="space-y-2">
                      <Label className="flex items-center gap-2">
                        <Bug className="h-4 w-4" /> Ducky Script
                      </Label>
                      <Textarea
                        value={badUsbResult.duckyScript || 'No output'}
                        readOnly
                        rows={6}
                        className="font-mono text-xs"
                      />
                    </div>

                    {badUsbResult.explanation && (
                      <>
                        <Separator />
                        <div className="rounded-lg bg-blue-50 p-4 space-y-2">
                          <Label className="flex items-center gap-2 text-blue-700">
                            <Info className="h-4 w-4" /> Explanation
                          </Label>
                          <p className="text-sm text-blue-600">{badUsbResult.explanation}</p>
                        </div>
                      </>
                    )}

                    {badUsbResult.warnings && (
                      <div className="space-y-1">
                        {badUsbResult.warnings.map((warning: string, i: number) => (
                          <div key={i} className="flex items-center gap-2 text-xs text-amber-600">
                            <AlertTriangle className="h-3 w-3" />
                            {warning}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                ) : (
                  <div className="flex flex-col items-center justify-center py-12 text-muted-foreground">
                    <Terminal className="h-12 w-12 mb-4 opacity-20" />
                    <p>Configure parameters and click generate</p>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* ==================== AUTORUN TAB ==================== */}
        <TabsContent value="autorun" className="space-y-6">
          <div className="grid lg:grid-cols-2 gap-6">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <HardDrive className="h-5 w-5 text-blue-500" />
                  Autorun/Autoplay Payload
                </CardTitle>
                <CardDescription>
                  Create autorun.inf, SCF, HTA, and other USB-based payloads
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2">
                  <Label>Attack Type</Label>
                  <Select value={autorunType} onValueChange={setAutorunType}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="inf">Autorun.inf (Legacy)</SelectItem>
                      <SelectItem value="scf">SCF Credential Harvester</SelectItem>
                      <SelectItem value="lnk">Malicious LNK Shortcut</SelectItem>
                      <SelectItem value="hta">HTA Application</SelectItem>
                      <SelectItem value="js">JavaScript (WScript)</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                <div className="space-y-2">
                  <Label>Command / Payload</Label>
                  <Input
                    placeholder="malware.exe or powershell command..."
                    value={autorunCommand}
                    onChange={(e) => setAutorunCommand(e.target.value)}
                  />
                </div>

                {autorunType === 'inf' && (
                  <>
                    <div className="space-y-2">
                      <Label>Display Label</Label>
                      <Input
                        placeholder="Open folder to view files"
                        value={autorunLabel}
                        onChange={(e) => setAutorunLabel(e.target.value)}
                      />
                    </div>
                    <div className="space-y-2">
                      <Label>Icon File</Label>
                      <Input
                        placeholder="drive.ico"
                        value={autorunIcon}
                        onChange={(e) => setAutorunIcon(e.target.value)}
                      />
                    </div>
                  </>
                )}

                <Button onClick={handleGenerateAutorun} disabled={loading} className="w-full">
                  {loading ? <RefreshCw className="h-4 w-4 mr-2 animate-spin" /> : <FileCode className="h-4 w-4 mr-2" />}
                  Generate {autorunType.toUpperCase()} Payload
                </Button>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="flex items-center justify-between">
                  <span className="flex items-center gap-2">
                    <FileCode className="h-5 w-5" />
                    Generated {autorunType.toUpperCase()}
                  </span>
                  {autorunResult?.content && (
                    <Button variant="ghost" size="sm" onClick={() => copyToClipboard(autorunResult.content)}>
                      <Copy className="h-4 w-4" />
                    </Button>
                  )}
                </CardTitle>
              </CardHeader>
              <CardContent>
                {autorunResult ? (
                  <div className="space-y-4">
                    <div className="flex items-center gap-2 text-sm text-muted-foreground">
                      <FileText className="h-4 w-4" />
                      Filename: <code className="bg-muted px-2 py-1 rounded">{autorunResult.filename}</code>
                    </div>
                    <Textarea
                      value={autorunResult.content || 'No output'}
                      readOnly
                      rows={12}
                      className="font-mono text-xs"
                    />
                    {autorunResult.explanation && (
                      <div className="rounded-lg bg-blue-50 p-4">
                        <p className="text-sm text-blue-600">{autorunResult.explanation}</p>
                      </div>
                    )}
                  </div>
                ) : (
                  <div className="flex flex-col items-center justify-center py-12 text-muted-foreground">
                    <HardDrive className="h-12 w-12 mb-4 opacity-20" />
                    <p>Select type and generate payload</p>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>

          {/* LNK Generator Section */}
          <Card className="mt-6">
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <FileImage className="h-5 w-5 text-purple-500" />
                Malicious LNK Generator
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="grid lg:grid-cols-2 gap-6">
                <div className="space-y-4">
                  <div className="grid grid-cols-2 gap-4">
                    <div className="space-y-2">
                      <Label>Target Path</Label>
                      <Input
                        placeholder="powershell.exe"
                        value={lnkTarget}
                        onChange={(e) => setLnkTarget(e.target.value)}
                      />
                    </div>
                    <div className="space-y-2">
                      <Label>Show Window</Label>
                      <Select value={lnkShowCmd} onValueChange={setLnkShowCmd}>
                        <SelectTrigger><SelectValue /></SelectTrigger>
                        <SelectContent>
                          <SelectItem value="normal">Normal</SelectItem>
                          <SelectItem value="minimized">Minimized</SelectItem>
                          <SelectItem value="hidden">Hidden</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                  </div>
                  <div className="space-y-2">
                    <Label>Arguments</Label>
                    <Textarea
                      placeholder="-WindowStyle Hidden -Command ..."
                      value={lnkArguments}
                      onChange={(e) => setLnkArguments(e.target.value)}
                      rows={3}
                    />
                  </div>
                  <Button onClick={handleGenerateLNK} disabled={loading}>
                    <Download className="h-4 w-4 mr-2" /> Generate LNK Structure
                  </Button>
                </div>
                <div>
                  {lnkResult ? (
                    <div className="space-y-3">
                      <Label>LNK Binary Structure Preview</Label>
                      <pre className="bg-slate-900 text-green-400 p-4 rounded-lg text-xs overflow-auto max-h-64">
                        {lnkResult.content || lnkResult.binaryStructure ? JSON.stringify(lnkResult.binaryStructure || lnkResult, null, 2) : 'No output'}
                      </pre>
                    </div>
                  ) : (
                    <div className="flex items-center justify-center h-40 text-muted-foreground">
                      Configure LNK parameters and generate
                    </div>
                  )}
                </div>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* ==================== DOCUMENTS TAB ==================== */}
        <TabsContent value="documents" className="space-y-6">
          <div className="grid lg:grid-cols-2 gap-6">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <FileText className="h-5 w-5 text-orange-500" />
                  Malicious Document Generator
                </CardTitle>
                <CardDescription>
                  Create Office documents with embedded macros or exploit templates
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2">
                  <Label>Document Type</Label>
                  <Select value={docType} onValueChange={setDocType}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="word_macro">Word (.docm) Macro</SelectItem>
                      <SelectItem value="excel_macro">Excel (.xlsm) Macro</SelectItem>
                      <SelectItem value="ppt_macro">PowerPoint (.pptm) Macro</SelectItem>
                      <SelectItem value="rtf_exploit">RTF Exploit Template</SelectItem>
                      <SelectItem value="pdf_js">PDF with JavaScript</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                <div className="space-y-2">
                  <Label>Custom Macro Payload (Optional)</Label>
                  <Textarea
                    placeholder="Leave empty for default payload template..."
                    value={docPayload}
                    onChange={(e) => setDocPayload(e.target.value)}
                    rows={4}
                  />
                </div>

                <Button onClick={handleGenerateDocument} disabled={loading} className="w-full">
                  {loading ? <RefreshCw className="h-4 w-4 mr-2 animate-spin" /> : <FileText className="h-4 w-4 mr-2" />}
                  Generate Document Template
                </Button>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="flex items-center justify-between">
                  <span className="flex items-center gap-2">
                    <Code className="h-5 w-5" />
                    Generated {docType.replace('_', ' ').toUpperCase()}
                  </span>
                  {docResult?.content && (
                    <Button variant="ghost" size="sm" onClick={() => copyToClipboard(docResult.content)}>
                      <Copy className="h-4 w-4" />
                    </Button>
                  )}
                </CardTitle>
              </CardHeader>
              <CardContent>
                {docResult ? (
                  <div className="space-y-4">
                    <div className="flex items-center gap-2 text-sm text-muted-foreground">
                      <FileText className="h-4 w-4" />
                      Filename: <code className="bg-muted px-2 py-1 rounded">{docResult.filename}</code>
                    </div>
                    <ScrollArea className="h-80">
                      <pre className="font-mono text-xs bg-slate-900 text-green-400 p-4 rounded-lg overflow-auto">
                        {docResult.content}
                      </pre>
                    </ScrollArea>
                    {docResult.explanation && (
                      <div className="rounded-lg bg-blue-50 p-4">
                        <p className="text-sm text-blue-600">{docResult.explanation}</p>
                      </div>
                    )}
                  </div>
                ) : (
                  <div className="flex flex-col items-center justify-center py-12 text-muted-foreground">
                    <FileText className="h-12 w-12 mb-4 opacity-20" />
                    <p>Select document type and generate</p>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>

          {/* Ducky Script Converter */}
          <Card className="mt-6">
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Bug className="h-5 w-5 text-green-500" />
                Ducky Script Converter
              </CardTitle>
              <CardDescription>
                Convert commands to USB Rubber Ducky / BadUSB script format
              </CardDescription>
            </CardHeader>
            <CardContent>
              <div className="grid lg:grid-cols-2 gap-6">
                <div className="space-y-4">
                  <div className="grid grid-cols-2 gap-4">
                    <div className="space-y-2">
                      <Label>Target Platform</Label>
                      <Select value={duckyPlatform} onValueChange={setDuckyPlatform}>
                        <SelectTrigger><SelectValue /></SelectTrigger>
                        <SelectContent>
                          <SelectItem value="windows">Windows</SelectItem>
                          <SelectItem value="linux">Linux</SelectItem>
                          <SelectItem value="macos">macOS</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                    <div className="space-y-2">
                      <Label>Default Delay (ms)</Label>
                      <Input
                        type="number"
                        value={duckyDelay}
                        onChange={(e) => setDuckyDelay(parseInt(e.target.value) || 0)}
                      />
                    </div>
                  </div>
                  <div className="space-y-2">
                    <Label>Commands (one per line)</Label>
                    <Textarea
                      placeholder={`DELAY 1000\nGUI r\nSTRING notepad\nENTER`}
                      value={duckyCommands}
                      onChange={(e) => setDuckyCommands(e.target.value)}
                      rows={8}
                      className="font-mono text-sm"
                    />
                  </div>
                  <Button onClick={handleConvertDucky} disabled={loading} className="w-full">
                    <Bug className="h-4 w-4 mr-2" /> Convert to Ducky Script
                  </Button>
                </div>
                <div>
                  {duckyResult ? (
                    <div className="space-y-4">
                      <div className="grid grid-cols-2 gap-4 text-sm">
                        <div className="rounded-lg bg-muted p-3">
                          <p className="text-muted-foreground">Lines</p>
                          <p className="text-2xl font-bold">{duckyResult.lineCount}</p>
                        </div>
                        <div className="rounded-lg bg-muted p-3">
                          <p className="text-muted-foreground">Est. Time</p>
                          <p className="text-2xl font-bold">{duckyResult.estimatedTime}</p>
                        </div>
                      </div>
                      <Label>Ducky Script Output</Label>
                      <pre className="bg-slate-900 text-green-400 p-4 rounded-lg text-xs overflow-auto max-h-48 mt-2">
                        {duckyResult.script}
                      </pre>
                    </div>
                  ) : (
                    <div className="flex items-center justify-center h-48 text-muted-foreground">
                      Enter commands and convert
                    </div>
                  )}
                </div>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* ==================== SIMULATION TAB ==================== */}
        <TabsContent value="simulation" className="space-y-6">
          <div className="grid lg:grid-cols-3 gap-6">
            {/* Configuration */}
            <Card className="lg:col-span-1">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Activity className="h-5 w-5 text-purple-500" />
                  Attack Simulation
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2">
                  <Label>Attack Vector</Label>
                  <Select value={simVector} onValueChange={setSimVector}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>
                      {vectors.map(v => (
                        <SelectItem key={v.id} value={v.id}>{v.name}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>

                <div className="space-y-2">
                  <Label>Target Environment</Label>
                  <Select value={simEnvironment} onValueChange={setSimEnvironment}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="corporate">Corporate Network</SelectItem>
                      <SelectItem value="home">Home User</SelectItem>
                      <SelectItem value="public_kiosk">Public Kiosk</SelectItem>
                      <SelectItem value="air_gapped">Air-Gapped System</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                <div className="space-y-2">
                  <Label>User Privileges</Label>
                  <Select value={simPrivileges} onValueChange={setSimPrivileges}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="admin">Administrator</SelectItem>
                      <SelectItem value="user">Standard User</SelectItem>
                      <SelectItem value="guest">Guest/Limited</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                <div className="space-y-2">
                  <Label>Endpoint Protection</Label>
                  <div className="space-y-2">
                    {['Antivirus', 'EDR', 'ApplicationWhitelisting', 'BehavioralAnalysis'].map(ep => (
                      <label key={ep} className="flex items-center gap-2 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={simProtection.includes(ep)}
                          onChange={(e) => {
                            if (e.target.checked) {
                              setSimProtection([...simProtection, ep]);
                            } else {
                              setSimProtection(simProtection.filter(p => p !== ep));
                            }
                          }}
                          className="rounded"
                        />
                        <span className="text-sm">{ep.replace(/([A-Z])/g, ' $1').trim()}</span>
                      </label>
                    ))}
                  </div>
                </div>

                <Button onClick={handleSimulate} disabled={loading} className="w-full">
                  {loading ? <RefreshCw className="h-4 w-4 mr-2 animate-spin" /> : <Activity className="h-4 w-4 mr-2" />}
                  Run Simulation
                </Button>
              </CardContent>
            </Card>

            {/* Timeline */}
            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle className="flex items-center justify-between">
                  <span className="flex items-center gap-2">
                    <Clock className="h-5 w-5" />
                    Attack Timeline
                  </span>
                  {simResult && (
                    <div className="flex gap-2">
                      <Badge variant="outline" className="bg-blue-50">
                        Success: {simResult.successProbability}%
                      </Badge>
                      <Badge variant="outline" className="bg-red-50">
                        Risk Score: {simResult.riskScore}
                      </Badge>
                    </div>
                  )}
                </CardTitle>
              </CardHeader>
              <CardContent>
                {simResult ? (
                  <div className="space-y-4">
                    <div className="relative">
                      {simResult.timeline.map((step, idx) => (
                        <div key={idx} className="flex gap-4 pb-4 last:pb-0">
                          <div className="flex flex-col items-center">
                            <div className={`w-10 h-10 rounded-full flex items-center justify-center ${
                              parseInt(step.detectionChance) > 60 ? 'bg-red-100 text-red-600' :
                              parseInt(step.detectionChance) > 30 ? 'bg-yellow-100 text-yellow-600' :
                              'bg-green-100 text-green-600'
                            }`}>
                              {idx + 1}
                            </div>
                            {idx < simResult.timeline.length - 1 && (
                              <div className="w-0.5 h-full bg-border mt-2" />
                            )}
                          </div>
                          <div className="flex-1 rounded-lg border p-3 space-y-1">
                            <div className="flex items-center justify-between">
                              <span className="font-medium">{step.phase}</span>
                              <div className="flex items-center gap-2">
                                <Clock className="h-3 w-3 text-muted-foreground" />
                                <span className="text-xs text-muted-foreground">{step.time}</span>
                              </div>
                            </div>
                            <p className="text-sm text-muted-foreground">{step.action}</p>
                            <div className="flex items-center gap-1">
                              <Eye className="h-3 w-3" />
                              <span className="text-xs">Detection Chance: {step.detectionChance}</span>
                            </div>
                          </div>
                        </div>
                      ))}
                    </div>

                    {simResult.recommendations.length > 0 && (
                      <>
                        <Separator />
                        <div className="space-y-2">
                          <Label className="flex items-center gap-2">
                            <Shield className="h-4 w-4 text-green-500" />
                            Recommendations
                          </Label>
                          <ul className="space-y-1">
                            {simResult.recommendations.map((rec, i) => (
                              <li key={i} className="flex items-start gap-2 text-sm">
                                <CheckCircle2 className="h-4 w-4 text-green-500 mt-0.5 shrink-0" />
                                {rec}
                              </li>
                            ))}
                          </ul>
                        </div>
                      </>
                    )}
                  </div>
                ) : (
                  <div className="flex flex-col items-center justify-center py-16 text-muted-foreground">
                    <Activity className="h-16 w-16 mb-4 opacity-20" />
                    <p>Configure simulation parameters and run</p>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>

          {/* Risk Assessment */}
          <Card className="mt-6">
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <TrendingUp className="h-5 w-5 text-red-500" />
                Risk Assessment Calculator
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="grid lg:grid-cols-2 gap-6">
                <div className="space-y-4">
                  <div className="grid grid-cols-2 gap-4">
                    <div className="space-y-2">
                      <Label>Vector Type</Label>
                      <Select value={riskVector} onValueChange={setRiskVector}>
                        <SelectTrigger><SelectValue /></SelectTrigger>
                        <SelectContent>
                          {vectors.map(v => (
                            <SelectItem key={v.id} value={v.id}>{v.name}</SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </div>
                    <div className="space-y-2">
                      <Label>Attacker Skill Level</Label>
                      <Select value={riskSkillLevel} onValueChange={setRiskSkillLevel}>
                        <SelectTrigger><SelectValue /></SelectTrigger>
                        <SelectContent>
                          <SelectItem value="novice">Novice</SelectItem>
                          <SelectItem value="intermediate">Intermediate</SelectItem>
                          <SelectItem value="advanced">Advanced</SelectItem>
                          <SelectItem value="expert">Expert</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                  </div>

                  <div className="space-y-3">
                    <Label>Environmental Controls</Label>
                    {Object.entries(riskFactors).map(([key, value]) => (
                      <label key={key} className="flex items-center justify-between rounded-lg border p-3 cursor-pointer hover:bg-muted/50">
                        <span className="text-sm capitalize">{key.replace(/([A-Z])/g, ' $1')}</span>
                        <Switch
                          checked={value}
                          onCheckedChange={(checked) =>
                            setRiskFactors({ ...riskFactors, [key]: checked })
                          }
                        />
                      </label>
                    ))}
                  </div>

                  <Button onClick={handleAssessRisk} disabled={loading} className="w-full">
                    <TrendingUp className="h-4 w-4 mr-2" /> Calculate Risk
                  </Button>
                </div>

                <div>
                  {riskAssessment ? (
                    <div className="space-y-4">
                      <div className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg border-2 ${getRiskColor(riskAssessment.overallRisk)}`}>
                        <AlertTriangle className="h-5 w-5" />
                        <span className="text-lg font-bold">Overall Risk: {riskAssessment.overallRisk.toUpperCase()}</span>
                      </div>
                      
                      <div className="rounded-lg bg-muted p-4">
                        <div className="text-center mb-2">
                          <span className="text-sm text-muted-foreground">Risk Score</span>
                          <p className="text-4xl font-bold">{riskAssessment.riskScore}/100</p>
                        </div>
                      </div>

                      <div className="space-y-2">
                        <Label>Risk Factors Analysis</Label>
                        <ScrollArea className="h-48">
                          {riskAssessment.factors.map((factor, i) => (
                            <div key={i} className="flex items-start gap-3 rounded-lg border p-3">
                              <div className={`w-8 h-8 rounded-full flex items-center justify-center ${factor.status ? 'bg-green-100 text-green-600' : 'bg-red-100 text-red-600'}`}>
                                {factor.status ? <CheckCircle2 className="h-4 w-4" /> : <AlertCircle className="h-4 w-4" />}
                              </div>
                              <div className="flex-1 min-w-0">
                                <p className="font-medium text-sm">{factor.factor}</p>
                                <p className="text-xs text-muted-foreground">{factor.impact}</p>
                                {!factor.status && (
                                  <p className="text-xs text-blue-600 mt-1">→ {factor.recommendation}</p>
                                )}
                              </div>
                            </div>
                          ))}
                        </ScrollArea>
                      </div>
                    </div>
                  ) : (
                    <div className="flex items-center justify-center h-64 text-muted-foreground">
                      Configure factors and calculate risk
                    </div>
                  )}
                </div>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* ==================== DETECTION TAB ==================== */}
        <TabsContent value="detection" className="space-y-6">
          <div className="grid lg:grid-cols-3 gap-6">
            {/* Vectors List */}
            <Card className="lg:col-span-1">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Target className="h-5 w-5 text-red-500" />
                  Attack Vectors
                </CardTitle>
                <CardDescription>{vectors.length} known USB attack vectors</CardDescription>
              </CardHeader>
              <CardContent>
                <ScrollArea className="h-[500px]">
                  <div className="space-y-3">
                    {vectors.map(vector => (
                      <div
                        key={vector.id}
                        className="rounded-lg border p-3 cursor-pointer hover:bg-muted/50 transition-colors"
                        onClick={() => fetchDetectionRules(vector.id)}
                      >
                        <div className="flex items-start justify-between gap-2">
                          <div className="flex-1 min-w-0">
                            <p className="font-medium text-sm truncate">{vector.name}</p>
                            <p className="text-xs text-muted-foreground mt-1 line-clamp-2">{vector.description}</p>
                          </div>
                          <Badge className={getDifficultyColor(vector.difficulty)} variant="outline">
                            {vector.difficulty}
                          </Badge>
                        </div>
                        <div className="flex items-center gap-2 mt-2">
                          <Badge variant="secondary" className="text-xs">{vector.category}</Badge>
                          <span className="text-xs text-muted-foreground">Detect: {vector.detectionRate}</span>
                        </div>
                      </div>
                    ))}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>

            {/* Detection Rules */}
            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Shield className="h-5 w-5 text-blue-500" />
                  Detection Rules
                </CardTitle>
                <CardDescription>{detectionRules.length} rules available</CardDescription>
              </CardHeader>
              <CardContent>
                {detectionRules.length > 0 ? (
                  <ScrollArea className="h-[500px]">
                    <div className="space-y-4">
                      {detectionRules.map(rule => (
                        <div key={rule.ruleId} className="rounded-lg border p-4 space-y-3">
                          <div className="flex items-start justify-between">
                            <div>
                              <div className="flex items-center gap-2">
                                <Badge className={getSeverityColor(rule.severity)} variant="outline">
                                  {rule.severity.toUpperCase()}
                                </Badge>
                                <span className="font-mono text-sm font-medium">{rule.ruleId}</span>
                              </div>
                              <h4 className="font-semibold mt-2">{rule.name}</h4>
                            </div>
                            <Badge variant="outline">{rule.category}</Badge>
                          </div>
                          
                          <p className="text-sm text-muted-foreground">{rule.description}</p>
                          
                          <div className="grid md:grid-cols-2 gap-4">
                            <div className="space-y-1">
                              <Label className="text-xs text-muted-foreground">Indicators</Label>
                              <ul className="space-y-1">
                                {rule.indicators.slice(0, 3).map((ind, i) => (
                                  <li key={i} className="flex items-start gap-2 text-xs">
                                    <div className="w-1.5 h-1.5 rounded-full bg-orange-400 mt-1.5 shrink-0" />
                                    {ind}
                                  </li>
                                ))}
                              </ul>
                            </div>
                            <div className="space-y-1">
                              <Label className="text-xs text-muted-foreground">Mitigation</Label>
                              <p className="text-xs">{rule.mitigation}</p>
                              <div className="flex items-center gap-2 mt-2">
                                <span className="text-xs text-muted-foreground">False Positive:</span>
                                <span className="text-xs font-medium">{rule.falsePositiveRate}</span>
                              </div>
                            </div>
                          </div>
                          
                          <div className="flex items-center gap-2 text-xs text-muted-foreground">
                            <Key className="h-3 w-3" />
                            MITRE ATT&CK: {rule.technique}
                          </div>
                        </div>
                      ))}
                    </div>
                  </ScrollArea>
                ) : (
                  <div className="flex flex-col items-center justify-center h-96 text-muted-foreground">
                    <Shield className="h-16 w-16 mb-4 opacity-20" />
                    <p>Click a vector to see relevant detection rules</p>
                    <Button variant="outline" size="sm" className="mt-4" onClick={() => fetchDetectionRules()}>
                      Load All Rules
                    </Button>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* ==================== TEMPLATES TAB ==================== */}
        <TabsContent value="templates" className="space-y-6">
          <div className="grid lg:grid-cols-3 gap-6">
            {/* Templates List */}
            <Card className="lg:col-span-1">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <FileCode className="h-5 w-5 text-indigo-500" />
                  Payload Templates
                </CardTitle>
                <CardDescription>{templates.length} ready-to-use templates</CardDescription>
              </CardHeader>
              <CardContent>
                <ScrollArea className="h-[500px]">
                  <div className="space-y-2">
                    {templates.map(template => (
                      <div
                        key={template.id}
                        className="rounded-lg border p-3 cursor-pointer hover:bg-muted/50 transition-colors"
                        onClick={() => copyToClipboard(template.template)}
                      >
                        <div className="flex items-start justify-between gap-2">
                          <div className="flex-1 min-w-0">
                            <p className="font-medium text-sm">{template.name}</p>
                            <p className="text-xs text-muted-foreground mt-1 line-clamp-2">{template.description}</p>
                          </div>
                          <Copy className="h-4 w-4 text-muted-foreground shrink-0" />
                        </div>
                        <div className="flex items-center gap-2 mt-2">
                          <Badge variant="secondary" className="text-xs">{template.category}</Badge>
                          <Badge variant="outline" className="text-xs">{template.platform}</Badge>
                          <Badge variant="outline" className="text-xs font-mono">{template.language}</Badge>
                        </div>
                      </div>
                    ))}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>

            {/* Template Viewer */}
            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Code className="h-5 w-5" />
                  Template Library Browser
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  {/* Stats */}
                  <div className="grid grid-cols-4 gap-4">
                    <div className="rounded-lg bg-muted p-4 text-center">
                      <p className="text-2xl font-bold">{templates.length}</p>
                      <p className="text-xs text-muted-foreground">Total Templates</p>
                    </div>
                    <div className="rounded-lg bg-muted p-4 text-center">
                      <p className="text-2xl font-bold">{[...new Set(templates.map(t => t.category))].length}</p>
                      <p className="text-xs text-muted-foreground">Categories</p>
                    </div>
                    <div className="rounded-lg bg-muted p-4 text-center">
                      <p className="text-2xl font-bold">{[...new Set(templates.map(t => t.platform))].length}</p>
                      <p className="text-xs text-muted-foreground">Platforms</p>
                    </div>
                    <div className="rounded-lg bg-muted p-4 text-center">
                      <p className="text-2xl font-bold">{[...new Set(templates.map(t => t.language))].length}</p>
                      <p className="text-xs text-muted-foreground">Languages</p>
                    </div>
                  </div>

                  {/* Categories Grid */}
                  <div className="space-y-3">
                    <Label>Available Categories</Label>
                    <div className="flex flex-wrap gap-2">
                      {[...new Set(templates.map(t => t.category))].map(cat => (
                        <Badge key={cat} variant="secondary" className="cursor-pointer hover:bg-primary/20">
                          {cat} ({templates.filter(t => t.category === cat).length})
                        </Badge>
                      ))}
                    </div>
                  </div>

                  {/* Quick Reference Table */}
                  <div className="space-y-2">
                    <Label>Quick Reference</Label>
                    <div className="rounded-lg border overflow-hidden">
                      <table className="w-full text-sm">
                        <thead className="bg-muted">
                          <tr>
                            <th className="text-left p-3">Name</th>
                            <th className="text-left p-3">Category</th>
                            <th className="text-left p-3">Platform</th>
                            <th className="text-left p-3">Language</th>
                          </tr>
                        </thead>
                        <tbody>
                          {templates.slice(0, 8).map(template => (
                            <tr key={template.id} className="border-t hover:bg-muted/30 cursor-pointer" onClick={() => copyToClipboard(template.template)}>
                              <td className="p-3 font-medium">{template.name}</td>
                              <td className="p-3"><Badge variant="secondary" className="text-xs">{template.category}</Badge></td>
                              <td className="p-3"><Badge variant="outline" className="text-xs">{template.platform}</Badge></td>
                              <td className="p-3 font-mono text-xs">{template.language}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>

                  {/* Usage Notes */}
                  <div className="rounded-lg bg-amber-50 border border-amber-200 p-4 space-y-2">
                    <div className="flex items-center gap-2 text-amber-700">
                      <AlertTriangle className="h-4 w-4" />
                      <span className="font-medium">Usage Guidelines</span>
                    </div>
                    <ul className="text-sm text-amber-600 space-y-1 ml-6 list-disc">
                      <li>All templates are for authorized security testing only</li>
                      <li>Replace placeholders ({'{HOST}'}, '{PORT}', etc.) with actual values</li>
                      <li>Test in isolated environments before production use</li>
                      <li>Some templates may require additional dependencies or tools</li>
                    </ul>
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>
      </Tabs>

      {/* Footer Warning */}
      <div className="rounded-lg bg-red-50 border border-red-200 p-4 flex items-start gap-3">
        <AlertTriangle className="h-5 w-5 text-red-600 shrink-0 mt-0.5" />
        <div className="space-y-1">
          <p className="font-medium text-red-800">Educational Purpose Only</p>
          <p className="text-sm text-red-600">
            This tool is designed for security awareness training and authorized penetration testing. 
            Unauthorized use of these techniques against systems you do not own or have explicit permission to test is illegal.
            Always obtain proper authorization before conducting any security testing.
          </p>
        </div>
      </div>
    </div>
  );
}
