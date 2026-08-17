'use client';

import React, { useState, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Textarea } from '@/components/ui/textarea';
import { Badge } from '@/components/ui/badge';
import { Switch } from '@/components/ui/switch';
import { Separator } from '@/components/ui/separator';
import { ScrollArea } from '@/components/ui/scroll-area';
import { 
  Shield, 
  Bug, 
  Search, 
  Code2, 
  Lock, 
  FileCode, 
  Upload,
  Play,
  Download,
  AlertTriangle,
  CheckCircle,
  XCircle,
  Info,
  Terminal,
  Key,
  Eye,
  EyeOff,
  Cpu,
  HardDrive,
  Zap,
  Target,
  FileBinary,
  Layers,
  Hash,
  Activity
} from 'lucide-react';

// Types
interface BinaryAnalysis {
  format: string;
  architecture: string;
  entryPoint: string;
  sections: SectionInfo[];
  imports: ImportEntry[];
  strings: string[];
  entropy: number;
  isPacked: boolean;
  hasDigitalSignature: boolean;
  vulnerabilities: Vulnerability[];
  injectionPoints: InjectionPoint[];
}

interface SectionInfo {
  name: string;
  virtualAddress: string;
  virtualSize: number;
  rawSize: number;
  entropy: number;
  permissions: { read: boolean; write: boolean; execute: boolean };
}

interface ImportEntry {
  dll: string;
  functions: string[];
}

interface Vulnerability {
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  type: string;
  description: string;
  location: string;
  recommendation: string;
}

interface InjectionPoint {
  offset: string;
  type: string;
  size: number;
  riskLevel: 'low' | 'medium' | 'high';
  description: string;
}

interface InjectionResult {
  success: boolean;
  modifiedBinary: string;
  originalHash: string;
  modifiedHash: string;
  changesMade: ChangeRecord[];
  warnings: string[];
}

interface ChangeRecord {
  type: string;
  offset: string;
  originalBytes: string;
  modifiedBytes: string;
  description: string;
}

// API helper
const BACKDOOR_FACTORY_PORT = 3117;

async function apiCall(endpoint: string, data?: Record<string, unknown>) {
  const url = `/api/backdoor-factory${endpoint}?XTransformPort=${BACKDOOR_FACTORY_PORT}`;
  const response = await fetch(url, {
    method: data ? 'POST' : 'GET',
    headers: { 'Content-Type': 'application/json' },
    body: data ? JSON.stringify(data) : undefined,
  });
  return response.json();
}

export default function BackdoorFactoryDashboard() {
  // State management
  const [activeTab, setActiveTab] = useState('injection');
  
  // Analysis state
  const [binaryData, setBinaryData] = useState('');
  const [binaryFileName, setBinaryFileName] = useState('');
  const [analysisResult, setAnalysisResult] = useState<BinaryAnalysis | null>(null);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [hexPreview, setHexPreview] = useState('');
  
  // Injection state
  const [injectionType, setInjectionType] = useState('append');
  const [payloadType, setPayloadType] = useState('reverse_shell');
  const [lhost, setLhost] = useState('127.0.0.1');
  const [lport, setLport] = useState('4444');
  const [encoding, setEncoding] = useState('xor');
  const [preserveTimestamp, setPreserveTimestamp] = useState(true);
  const [antiDebug, setAntiDebug] = useState(false);
  const [sandboxEvasion, setSandboxEvasion] = useState(false);
  const [injectionResult, setInjectionResult] = useState<InjectionResult | null>(null);
  const [isInjecting, setIsInjecting] = useState(false);
  
  // Payload generation state
  const [genPlatform, setGenPlatform] = useState('windows');
  const [genType, setGenType] = useState('reverse_shell');
  const [genArch, setGenArch] = useState('x86');
  const [generatedPayload, setGeneratedPayload] = useState<{ payload: string; hex: string; size: number } | null>(null);
  const [showPayload, setShowPayload] = useState(false);
  
  // Source code state
  const [sourceLanguage, setSourceLanguage] = useState('python');
  const [generatedSource, setGeneratedSource] = useState('');
  
  // DLL hijack state
  const [targetDLL, setTargetDLL] = useState('');
  const [dllSource, setDllSource] = useState('');
  
  // Obfuscation state
  const [selectedTechniques, setSelectedTechniques] = useState<string[]>([]);
  const [obfuscationResult, setObfuscationResult] = useState<any>(null);
  
  // Formats/Payloads library
  const [supportedFormats, setSupportedFormats] = useState<any[]>([]);
  const [payloadLibrary, setPayloadLibrary] = useState<any[]>([]);

  // Load initial data
  React.useEffect(() => {
    apiCall('/formats/list').then(setSupportedFormats).catch(console.error);
    apiCall('/payloads/library').then((data) => setPayloadLibrary(data.payloads || [])).catch(console.error);
  }, []);

  // File upload handler
  const handleFileUpload = useCallback((event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;

    setBinaryFileName(file.name);
    
    const reader = new FileReader();
    reader.onload = (e) => {
      const arrayBuffer = e.target?.result as ArrayBuffer;
      const bytes = new Uint8Array(arrayBuffer);
      const base64 = btoa(String.fromCharCode(...bytes.slice(0, 500000))); // Limit size
      setBinaryData(base64);
      
      // Generate hex preview
      let hex = '';
      let ascii = '';
      for (let i = 0; i < Math.min(512, bytes.length); i++) {
        hex += bytes[i].toString(16).padStart(2, '0') + ' ';
        ascii += (bytes[i] >= 32 && bytes[i] <= 127) ? String.fromCharCode(bytes[i]) : '.';
        if ((i + 1) % 16 === 0) {
          hex += '  ' + ascii + '\n';
          ascii = '';
        }
      }
      setHexPreview(hex);
    };
    reader.readAsArrayBuffer(file);
  }, []);

  // Analyze binary
  const handleAnalyze = async () => {
    if (!binaryData) return;
    setIsAnalyzing(true);
    try {
      const result = await apiCall('/analyze/binary', {
        binary: binaryData,
        deepAnalysis: true,
        extractStrings: true,
        checkSignatures: true,
      });
      setAnalysisResult(result);
    } catch (error) {
      console.error('Analysis failed:', error);
    }
    setIsAnalyzing(false);
  };

  // Inject shellcode
  const handleInject = async () => {
    if (!binaryData) return;
    setIsInjecting(true);
    try {
      const result = await apiCall('/inject/shellcode', {
        binary: binaryData,
        injectionType,
        payloadType,
        options: {
          lhost,
          lport: parseInt(lport),
          encoding,
          preserveTimestamp,
          antiDebug,
          sandboxEvasion,
        },
      });
      setInjectionResult(result);
    } catch (error) {
      console.error('Injection failed:', error);
    }
    setIsInjecting(false);
  };

  // Generate payload
  const handleGeneratePayload = async () => {
    try {
      const result = await apiCall('/generate/payload', {
        type: genType,
        platform: genPlatform,
        architecture: genArch,
        lhost,
        lport: parseInt(lport),
        encoding,
      });
      setGeneratedPayload(result);
      setShowPayload(false);
    } catch (error) {
      console.error('Payload generation failed:', error);
    }
  };

  // Generate source backdoor
  const handleGenerateSource = async () => {
    try {
      const result = await apiCall('/inject/source', {
        language: sourceLanguage,
        payload: `${payloadType}:${lhost}:${lport}`,
      });
      setGeneratedSource(result.sourceCode);
    } catch (error) {
      console.error('Source generation failed:', error);
    }
  };

  // Generate DLL hijack
  const handleGenerateDLL = async () => {
    if (!targetDLL) return;
    try {
      const result = await apiCall('/inject/dll', {
        targetDLL,
        payload: `${payloadType}:${lhost}:${lport}`,
      });
      setDllSource(result.sourceCode);
    } catch (error) {
      console.error('DLL generation failed:', error);
    }
  };

  // Obfuscate binary
  const handleObfuscate = async () => {
    if (!binaryData || selectedTechniques.length === 0) return;
    try {
      const result = await apiCall('/obfuscate/binary', {
        binary: binaryData,
        techniques: selectedTechniques,
      });
      setObfuscationResult(result);
    } catch (error) {
      console.error('Obfuscation failed:', error);
    }
  };

  // Toggle technique selection
  const toggleTechnique = (tech: string) => {
    setSelectedTechniques(prev =>
      prev.includes(tech) ? prev.filter(t => t !== tech) : [...prev, tech]
    );
  };

  // Severity badge color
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

  // Risk level color
  const getRiskColor = (risk: string) => {
    switch (risk) {
      case 'high': return 'text-red-500';
      case 'medium': return 'text-yellow-500';
      case 'low': return 'text-green-500';
      default: return 'text-gray-500';
    }
  };

  // Download handler
  const downloadFile = (content: string, filename: string, type: string = 'application/octet-stream') => {
    const blob = new Blob([content], { type });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="container mx-auto p-4 space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="p-3 bg-gradient-to-br from-red-600 to-orange-600 rounded-xl shadow-lg">
            <Bug className="w-8 h-8 text-white" />
          </div>
          <div>
            <h1 className="text-3xl font-bold bg-gradient-to-r from-red-600 to-orange-600 bg-clip-text text-transparent">
              Backdoor Factory
            </h1>
            <p className="text-muted-foreground text-sm">Binary Backdoor Injection Tool • Security Testing</p>
          </div>
        </div>
        <Badge variant="outline" className="gap-1 px-3 py-1">
          <Activity className="w-3 h-3" /> Port 3117
        </Badge>
      </div>

      {/* Main Tabs */}
      <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-4">
        <TabsList className="grid w-full grid-cols-5 lg:w-auto lg:inline-grid">
          <TabsTrigger value="injection" className="gap-2">
            <Zap className="w-4 h-4" /> Injection
          </TabsTrigger>
          <TabsTrigger value="analysis" className="gap-2">
            <Search className="w-4 h-4" /> Analysis
          </TabsTrigger>
          <TabsTrigger value="payloads" className="gap-2">
            <Terminal className="w-4 h-4" /> Payloads
          </TabsTrigger>
          <TabsTrigger value="obfuscation" className="gap-2">
            <EyeOff className="w-4 h-4" /> Obfuscate
          </TabsTrigger>
          <TabsTrigger value="library" className="gap-2">
            <Layers className="w-4 h-4" /> Library
          </TabsTrigger>
        </TabsList>

        {/* INJECTION TAB */}
        <TabsContent value="injection" className="space-y-6">
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
            {/* Left Column - Configuration */}
            <div className="space-y-6">
              {/* Binary Upload */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Upload className="w-5 h-5" /> Binary Upload
                  </CardTitle>
                  <CardDescription>Upload target binary for injection</CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="border-2 border-dashed rounded-lg p-6 text-center hover:border-primary/50 transition-colors">
                    <input
                      type="file"
                      onChange={handleFileUpload}
                      className="hidden"
                      id="binary-upload"
                      accept=".exe,.dll,.so,.dylib,.bin,.elf,.py,.php,.sh"
                    />
                    <label htmlFor="binary-upload" className="cursor-pointer">
                      <FileBinary className="w-12 h-12 mx-auto mb-3 text-muted-foreground" />
                      <p className="font-medium">{binaryFileName || 'Click to upload binary file'}</p>
                      <p className="text-xs text-muted-foreground mt-1">
                        PE, ELF, Mach-O, Python, PHP, Bash supported
                      </p>
                    </label>
                  </div>
                  
                  {hexPreview && (
                    <div className="mt-4">
                      <Label className="text-xs text-muted-foreground">Hex Preview</Label>
                      <pre className="mt-1 p-3 bg-black text-green-400 rounded text-xs font-mono overflow-x-auto max-h-40">
                        {hexPreview}
                      </pre>
                    </div>
                  )}
                </CardContent>
              </Card>

              {/* Injection Configuration */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Target className="w-5 h-5" /> Injection Settings
                  </CardTitle>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="grid grid-cols-2 gap-4">
                    <div className="space-y-2">
                      <Label>Injection Type</Label>
                      <Select value={injectionType} onValueChange={setInjectionType}>
                        <SelectTrigger>
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="append">Append</SelectItem>
                          <SelectItem value="prepend">Prepend</SelectItem>
                          <SelectItem value="insert">Insert</SelectItem>
                          <SelectItem value="code_cave">Code Cave</SelectItem>
                          <SelectItem value="text_section">.text Section</SelectItem>
                          <SelectItem value="resource">Resource Section</SelectItem>
                          <SelectItem value="tls_callback">TLS Callback</SelectItem>
                          <SelectItem value="dll_hijack">DLL Hijack</SelectItem>
                          <SelectItem value="import_patch">Import Patch</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>

                    <div className="space-y-2">
                      <Label>Payload Type</Label>
                      <Select value={payloadType} onValueChange={setPayloadType}>
                        <SelectTrigger>
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="reverse_shell">Reverse Shell</SelectItem>
                          <SelectItem value="bind_shell">Bind Shell</SelectItem>
                          <SelectItem value="meterpreter">Meterpreter</SelectItem>
                          <SelectItem value="custom">Custom</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                  </div>

                  <div className="grid grid-cols-2 gap-4">
                    <div className="space-y-2">
                      <Label>LHOST</Label>
                      <Input
                        value={lhost}
                        onChange={(e) => setLhost(e.target.value)}
                        placeholder="127.0.0.1"
                      />
                    </div>
                    <div className="space-y-2">
                      <Label>LPORT</Label>
                      <Input
                        value={lport}
                        onChange={(e) => setLport(e.target.value)}
                        placeholder="4444"
                        type="number"
                      />
                    </div>
                  </div>

                  <div className="space-y-2">
                    <Label>Encoding</Label>
                    <Select value={encoding} onValueChange={setEncoding}>
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="none">None</SelectItem>
                        <SelectItem value="xor">XOR Encoding</SelectItem>
                        <SelectItem value="rc4">RC4 Encryption</SelectItem>
                        <SelectItem value="aes">AES Encryption</SelectItem>
                        <SelectItem value="base64">Base64</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>

                  <Separator />

                  <div className="space-y-3">
                    <Label>Evasion Options</Label>
                    <div className="flex items-center justify-between">
                      <span className="text-sm">Preserve Timestamp</span>
                      <Switch checked={preserveTimestamp} onCheckedChange={setPreserveTimestamp} />
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="text-sm">Anti-Debugging</span>
                      <Switch checked={antiDebug} onCheckedChange={setAntiDebug} />
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="text-sm">Sandbox Evasion</span>
                      <Switch checked={sandboxEvasion} onCheckedChange={setSandboxEvasion} />
                    </div>
                  </div>

                  <Button
                    onClick={handleInject}
                    disabled={!binaryData || isInjecting}
                    className="w-full"
                  >
                    {isInjecting ? (
                      <>
                        <Activity className="w-4 h-4 mr-2 animate-spin" /> Injecting...
                      </>
                    ) : (
                      <>
                        <Zap className="w-4 h-4 mr-2" /> Execute Injection
                      </>
                    )}
                  </Button>
                </CardContent>
              </Card>
            </div>

            {/* Right Column - Results */}
            <div className="space-y-6">
              {/* Injection Result */}
              {injectionResult && (
                <Card>
                  <CardHeader>
                    <CardTitle className="flex items-center gap-2">
                      {injectionResult.success ? (
                        <CheckCircle className="w-5 h-5 text-green-500" />
                      ) : (
                        <XCircle className="w-5 h-5 text-red-500" />
                      )}
                      Injection Result
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="space-y-4">
                    <div className="grid grid-cols-2 gap-4 text-sm">
                      <div>
                        <span className="text-muted-foreground">Original Hash:</span>
                        <p className="font-mono text-xs break-all">{injectionResult.originalHash}</p>
                      </div>
                      <div>
                        <span className="text-muted-foreground">Modified Hash:</span>
                        <p className="font-mono text-xs break-all">{injectionResult.modifiedHash}</p>
                      </div>
                    </div>

                    {injectionResult.warnings.length > 0 && (
                      <div className="p-3 bg-yellow-50 dark:bg-yellow-950 rounded-lg">
                        <p className="text-sm font-medium flex items-center gap-2 text-yellow-700 dark:text-yellow-300">
                          <AlertTriangle className="w-4 h-4" /> Warnings
                        </p>
                        <ul className="mt-2 space-y-1">
                          {injectionResult.warnings.map((warning, i) => (
                            <li key={i} className="text-xs text-yellow-600 dark:text-yellow-400">• {warning}</li>
                          ))}
                        </ul>
                      </div>
                    )}

                    <div>
                      <Label className="text-sm">Changes Made</Label>
                      <ScrollArea className="h-48 mt-2">
                        <div className="space-y-2">
                          {injectionResult.changesMade.map((change, i) => (
                            <div key={i} className="p-2 bg-muted rounded text-xs font-mono">
                              <div className="flex justify-between">
                                <Badge variant="outline" className="text-[10px]">{change.type}</Badge>
                                <span className="text-muted-foreground">{change.offset}</span>
                              </div>
                              <p className="mt-1 text-muted-foreground">{change.description}</p>
                            </div>
                          ))}
                        </div>
                      </ScrollArea>
                    </div>

                    <Button
                      onClick={() => downloadFile(
                        atob(injectionResult.modifiedBinary),
                        `backdoored_${Date.now()}.bin`
                      )}
                      className="w-full"
                    >
                      <Download className="w-4 h-4 mr-2" /> Download Modified Binary
                    </Button>
                  </CardContent>
                </Card>
              )}

              {/* Source Code Generation */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Code2 className="w-5 h-5" /> Source Code Backdoor
                  </CardTitle>
                  <CardDescription>Generate backdoored source code</CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="grid grid-cols-2 gap-4">
                    <div className="space-y-2">
                      <Label>Language</Label>
                      <Select value={sourceLanguage} onValueChange={setSourceLanguage}>
                        <SelectTrigger><SelectValue /></SelectTrigger>
                        <SelectContent>
                          <SelectItem value="python">Python</SelectItem>
                          <SelectItem value="php">PHP</SelectItem>
                          <SelectItem value="bash">Bash</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                    <div className="space-y-2">
                      <Label>DLL Name (for hijack)</Label>
                      <Input
                        value={targetDLL}
                        onChange={(e) => setTargetDLL(e.target.value)}
                        placeholder="version.dll"
                      />
                    </div>
                  </div>

                  <div className="flex gap-2">
                    <Button onClick={handleGenerateSource} variant="outline" className="flex-1">
                      <Code2 className="w-4 h-4 mr-2" /> Generate Source
                    </Button>
                    <Button onClick={handleGenerateDLL} variant="outline" className="flex-1">
                      <Lock className="w-4 h-4 mr-2" /> Generate DLL
                    </Button>
                  </div>

                  {(generatedSource || dllSource) && (
                    <div className="relative">
                      <Textarea
                        value={generatedSource || dllSource}
                        readOnly
                        className="min-h-[200px] font-mono text-xs"
                      />
                      <Button
                        variant="secondary"
                        size="sm"
                        className="absolute top-2 right-2"
                        onClick={() => downloadFile(generatedSource || dllSource, sourceLanguage === 'php' ? 'backdoor.php' : sourceLanguage === 'bash' ? 'backdoor.sh' : 'backdoor.py')}
                      >
                        <Download className="w-3 h-3 mr-1" /> Save
                      </Button>
                    </div>
                  )}
                </CardContent>
              </Card>
            </div>
          </div>
        </TabsContent>

        {/* ANALYSIS TAB */}
        <TabsContent value="analysis" className="space-y-6">
          <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
            {/* Upload & Controls */}
            <Card className="xl:col-span-1">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Search className="w-5 h-5" /> Binary Analysis
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="border-2 border-dashed rounded-lg p-4 text-center">
                  <input
                    type="file"
                    onChange={handleFileUpload}
                    className="hidden"
                    id="analysis-upload"
                  />
                  <label htmlFor="analysis-upload" className="cursor-pointer">
                    <Upload className="w-8 h-8 mx-auto mb-2 text-muted-foreground" />
                    <p className="text-sm">{binaryFileName || 'Upload binary to analyze'}</p>
                  </label>
                </div>

                <Button
                  onClick={handleAnalyze}
                  disabled={!binaryData || isAnalyzing}
                  className="w-full"
                >
                  {isAnalyzing ? (
                    <>
                      <Activity className="w-4 h-4 mr-2 animate-spin" /> Analyzing...
                    </>
                  ) : (
                    <>
                      <Search className="w-4 h-4 mr-2" /> Analyze Binary
                    </>
                  )}
                </Button>

                {analysisResult && (
                  <div className="space-y-3 mt-4">
                    <Separator />
                    
                    <div className="grid grid-cols-2 gap-3 text-sm">
                      <div className="p-2 bg-muted rounded">
                        <p className="text-muted-foreground text-xs">Format</p>
                        <p className="font-medium truncate">{analysisResult.format}</p>
                      </div>
                      <div className="p-2 bg-muted rounded">
                        <p className="text-muted-foreground text-xs">Architecture</p>
                        <p className="font-medium">{analysisResult.architecture}</p>
                      </div>
                      <div className="p-2 bg-muted rounded">
                        <p className="text-muted-foreground text-xs">Entry Point</p>
                        <p className="font-mono text-xs">{analysisResult.entryPoint}</p>
                      </div>
                      <div className="p-2 bg-muted rounded">
                        <p className="text-muted-foreground text-xs">Entropy</p>
                        <p className={`font-medium ${analysisResult.entropy > 7 ? 'text-red-500' : 'text-green-500'}`}>
                          {analysisResult.entropy.toFixed(2)}
                        </p>
                      </div>
                    </div>

                    <div className="flex gap-2">
                      <Badge variant={analysisResult.isPacked ? 'destructive' : 'secondary'}>
                        {analysisResult.isPacked ? 'Packed' : 'Unpacked'}
                      </Badge>
                      <Badge variant={analysisResult.hasDigitalSignature ? 'default' : 'outline'}>
                        {analysisResult.hasDigitalSignature ? 'Signed' : 'No Signature'}
                      </Badge>
                    </div>
                  </div>
                )}
              </CardContent>
            </Card>

            {/* Sections & Structure */}
            <Card className="xl:col-span-2">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Layers className="w-5 h-5" /> Binary Structure
                </CardTitle>
              </CardHeader>
              <CardContent>
                {analysisResult ? (
                  <div className="space-y-6">
                    {/* Sections Table */}
                    <div>
                      <h4 className="text-sm font-medium mb-3 flex items-center gap-2">
                        <HardDrive className="w-4 h-4" /> Sections ({analysisResult.sections.length})
                      </h4>
                      <div className="rounded-lg border overflow-hidden">
                        <table className="w-full text-sm">
                          <thead className="bg-muted">
                            <tr>
                              <th className="p-2 text-left">Name</th>
                              <th className="p-2 text-left">Address</th>
                              <th className="p-2 text-right">Size</th>
                              <th className="p-2 text-right">Entropy</th>
                              <th className="p-2 text-left">Permissions</th>
                            </tr>
                          </thead>
                          <tbody>
                            {analysisResult.sections.map((section, i) => (
                              <tr key={i} className="border-t">
                                <td className="p-2 font-mono">{section.name}</td>
                                <td className="p-2 font-mono text-xs">{section.virtualAddress}</td>
                                <td className="p-2 text-right">{section.virtualSize.toLocaleString()}</td>
                                <td className={`p-2 text-right ${section.entropy > 7 ? 'text-red-500' : ''}`}>
                                  {section.entropy.toFixed(2)}
                                </td>
                                <td className="p-2">
                                  <div className="flex gap-1">
                                    {section.permissions.read && <Badge variant="secondary" className="text-[10px]">R</Badge>}
                                    {section.permissions.write && <Badge variant="destructive" className="text-[10px]">W</Badge>}
                                    {section.permissions.execute && <Badge className="text-[10px] bg-green-600">X</Badge>}
                                  </div>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>

                    {/* Imports */}
                    {analysisResult.imports.length > 0 && (
                      <div>
                        <h4 className="text-sm font-medium mb-3 flex items-center gap-2">
                          <Key className="w-4 h-4" /> Imports ({analysisResult.imports.length})
                        </h4>
                        <ScrollArea className="h-40">
                          <div className="space-y-2">
                            {analysisResult.imports.slice(0, 10).map((imp, i) => (
                              <div key={i} className="p-2 bg-muted rounded text-xs">
                                <span className="font-semibold">{imp.dll}</span>
                                <span className="text-muted-foreground ml-2">
                                  ({imp.functions.length} functions)
                                </span>
                              </div>
                            ))}
                          </div>
                        </ScrollArea>
                      </div>
                    )}

                    {/* Vulnerabilities */}
                    {analysisResult.vulnerabilities.length > 0 && (
                      <div>
                        <h4 className="text-sm font-medium mb-3 flex items-center gap-2">
                          <AlertTriangle className="w-4 h-4" /> Findings ({analysisResult.vulnerabilities.length})
                        </h4>
                        <div className="space-y-2">
                          {analysisResult.vulnerabilities.map((vuln, i) => (
                            <div key={i} className="p-3 border rounded-lg">
                              <div className="flex items-start gap-2">
                                <Badge className={`${getSeverityColor(vuln.severity)} text-[10px]`}>
                                  {vuln.severity.toUpperCase()}
                                </Badge>
                                <span className="font-medium text-sm">{vuln.type}</span>
                              </div>
                              <p className="text-xs text-muted-foreground mt-1">{vuln.description}</p>
                              <p className="text-xs text-blue-600 mt-1">{vuln.recommendation}</p>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    {/* Injection Points */}
                    <div>
                      <h4 className="text-sm font-medium mb-3 flex items-center gap-2">
                        <Target className="w-4 h-4" /> Available Injection Points
                      </h4>
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                        {analysisResult.injectionPoints.map((point, i) => (
                          <div key={i} className="p-3 border rounded-lg hover:bg-muted/50 cursor-pointer transition-colors">
                            <div className="flex justify-between items-start">
                              <span className="font-mono text-xs">{point.offset}</span>
                              <Badge variant="outline" className={`text-[10px] ${getRiskColor(point.riskLevel)}`}>
                                {point.riskLevel}
                              </Badge>
                            </div>
                            <p className="text-xs font-medium mt-1">{point.type.replace(/_/g, ' ')}</p>
                            <p className="text-[10px] text-muted-foreground mt-1">{point.description}</p>
                          </div>
                        ))}
                      </div>
                    </div>
                  </div>
                ) : (
                  <div className="text-center py-12 text-muted-foreground">
                    <Search className="w-12 h-12 mx-auto mb-3 opacity-50" />
                    <p>Upload and analyze a binary to see its structure</p>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        /* PAYLOADS TAB */
        <TabsContent value="payloads" className="space-y-6">
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
            {/* Generator */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Terminal className="w-5 h-5" /> Payload Generator
                </CardTitle>
                <CardDescription>Generate shellcode and payloads</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid grid-cols-3 gap-4">
                  <div className="space-y-2">
                    <Label>Platform</Label>
                    <Select value={genPlatform} onValueChange={setGenPlatform}>
                      <SelectTrigger><SelectValue /></SelectTrigger>
                      <SelectContent>
                        <SelectItem value="windows">Windows</SelectItem>
                        <SelectItem value="linux">Linux</SelectItem>
                        <SelectItem value="macos">macOS</SelectItem>
                        <SelectItem value="python">Python</SelectItem>
                        <SelectItem value="php">PHP</SelectItem>
                        <SelectItem value="bash">Bash</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="space-y-2">
                    <Label>Type</Label>
                    <Select value={genType} onValueChange={setGenType}>
                      <SelectTrigger><SelectValue /></SelectTrigger>
                      <SelectContent>
                        <SelectItem value="reverse_shell">Reverse Shell</SelectItem>
                        <SelectItem value="bind_shell">Bind Shell</SelectItem>
                        <SelectItem value="meterpreter">Meterpreter</SelectItem>
                        <SelectItem value="custom">Custom</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="space-y-2">
                    <Label>Architecture</Label>
                    <Select value={genArch} onValueChange={setGenArch}>
                      <SelectTrigger><SelectValue /></SelectTrigger>
                      <SelectContent>
                        <SelectItem value="x86">x86</SelectItem>
                        <SelectItem value="x64">x64</SelectItem>
                        <SelectItem value="arm">ARM</SelectItem>
                        <SelectItem value="arm64">AArch64</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <Label>LHOST</Label>
                    <Input value={lhost} onChange={(e) => setLhost(e.target.value)} placeholder="127.0.0.1" />
                  </div>
                  <div className="space-y-2">
                    <Label>LPORT</Label>
                    <Input value={lport} onChange={(e) => setLport(e.target.value)} placeholder="4444" type="number" />
                  </div>
                </div>

                <Button onClick={handleGeneratePayload} className="w-full">
                  <Play className="w-4 h-4 mr-2" /> Generate Payload
                </Button>

                {generatedPayload && (
                  <div className="space-y-3 mt-4 p-4 bg-muted rounded-lg">
                    <div className="flex justify-between items-center">
                      <span className="text-sm font-medium">Generated Payload</span>
                      <Badge variant="secondary">{generatedPayload.size} bytes</Badge>
                    </div>
                    
                    <div className="relative">
                      <Textarea
                        value={showPayload ? generatedPayload.hex : '•'.repeat(Math.min(generatedPayload.hex.length, 1000))}
                        readOnly
                        className="font-mono text-xs min-h-[120px]"
                      />
                      <Button
                        variant="ghost"
                        size="sm"
                        className="absolute top-2 right-2"
                        onClick={() => setShowPayload(!showPayload)}
                      >
                        {showPayload ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                      </Button>
                    </div>

                    <div className="flex gap-2">
                      <Button
                        variant="outline"
                        size="sm"
                        className="flex-1"
                        onClick={() => navigator.clipboard.writeText(generatedPayload.hex)}
                      >
                        Copy Hex
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        className="flex-1"
                        onClick={() => navigator.clipboard.writeText(generatedPayload.payload)}
                      >
                        Copy Raw
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        className="flex-1"
                        onClick={() => downloadFile(generatedPayload.hex, 'payload.txt')}
                      >
                        <Download className="w-3 h-3 mr-1" /> Save
                      </Button>
                    </div>
                  </div>
                )}
              </CardContent>
            </Card>

            {/* Quick Templates */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Cpu className="w-5 h-5" /> Quick Templates
                </CardTitle>
                <CardDescription>Common payload configurations</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="grid gap-3">
                  {[
                    { name: 'Windows x64 Reverse TCP', platform: 'windows', type: 'reverse_shell', arch: 'x64', icon: '🪟' },
                    { name: 'Linux x86 Reverse TCP', platform: 'linux', type: 'reverse_shell', arch: 'x86', icon: '🐧' },
                    { name: 'Python One-Liner', platform: 'python', type: 'reverse_shell', arch: 'x86', icon: '🐍' },
                    { name: 'PHP Web Shell', platform: 'php', type: 'custom', arch: 'x86', icon: '🌐' },
                    { name: 'Bash Reverse Shell', platform: 'bash', type: 'reverse_shell', arch: 'x86', icon: '💻' },
                    { name: 'macOS Reverse Shell', platform: 'macos', type: 'reverse_shell', arch: 'x64', icon: '🍎' },
                  ].map((template, i) => (
                    <button
                      key={i}
                      onClick={() => {
                        setGenPlatform(template.platform);
                        setGenType(template.type);
                        setGenArch(template.arch);
                      }}
                      className="flex items-center gap-3 p-3 rounded-lg border hover:bg-muted transition-colors text-left w-full"
                    >
                      <span className="text-2xl">{template.icon}</span>
                      <div>
                        <p className="font-medium text-sm">{template.name}</p>
                        <p className="text-xs text-muted-foreground">
                          {template.platform} / {template.type.replace('_', ' ')} / {template.arch}
                        </p>
                      </div>
                    </button>
                  ))}
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        /* OBFUSCATION TAB */
        <TabsContent value="obfuscation" className="space-y-6">
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <EyeOff className="w-5 h-5" /> Obfuscation Techniques
                </CardTitle>
                <CardDescription>Select techniques to apply to your binary</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                {!binaryData ? (
                  <div className="text-center py-8 text-muted-foreground">
                    <Upload className="w-10 h-10 mx-auto mb-2 opacity-50" />
                    <p>Upload a binary first in the Injection tab</p>
                  </div>
                ) : (
                  <>
                    <div className="space-y-2">
                      {[
                        { id: 'entropy_adjustment', name: 'Entropy Adjustment', desc: 'Normalize entropy to avoid detection', icon: Hash },
                        { id: 'string_encryption', name: 'String Encryption', desc: 'Encrypt visible strings in binary', icon: Lock },
                        { id: 'control_flow_flattening', name: 'Control Flow Flattening', desc: 'Obfuscate execution flow', icon: Activity },
                        { id: 'dead_code_insertion', name: 'Dead Code Insertion', desc: 'Add junk code blocks', icon: Code2 },
                        { id: 'api_hashing', name: 'API Hashing', desc: 'Hide imported function names', icon: Key },
                        { id: 'timestamp_preservation', name: 'Timestamp Preservation', desc: 'Maintain original timestamps', icon: ClockIcon },
                        { id: 'relocation_modification', name: 'Relocation Modification', desc: 'Modify relocation entries', icon: Layers },
                        { id: 'import_table_obfuscation', name: 'Import Table Obfuscation', desc: 'Randomize import order', icon: Shield },
                      ].map((tech) => (
                        <div
                          key={tech.id}
                          onClick={() => toggleTechnique(tech.id)}
                          className={`flex items-center gap-3 p-3 rounded-lg border cursor-pointer transition-colors ${
                            selectedTechniques.includes(tech.id) ? 'bg-primary/10 border-primary' : 'hover:bg-muted'
                          }`}
                        >
                          <tech.icon className="w-5 h-5 text-muted-foreground" />
                          <div className="flex-1">
                            <p className="font-medium text-sm">{tech.name}</p>
                            <p className="text-xs text-muted-foreground">{tech.desc}</p>
                          </div>
                          <div className={`w-5 h-5 rounded border-2 flex items-center justify-center ${
                            selectedTechniques.includes(tech.id) ? 'bg-primary border-primary' : 'border-muted'
                          }`}>
                            {selectedTechniques.includes(tech.id) && (
                              <CheckCircle className="w-3 h-3 text-primary-foreground" />
                            )}
                          </div>
                        </div>
                      ))}
                    </div>

                    <Button
                      onClick={handleObfuscate}
                      disabled={selectedTechniques.length === 0}
                      className="w-full"
                    >
                      <EyeOff className="w-4 h-4 mr-2" /> Apply Obfuscation
                    </Button>
                  </>
                )}
              </CardContent>
            </Card>

            {/* Results */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Activity className="w-5 h-5" /> Obfuscation Results
                </CardTitle>
              </CardHeader>
              <CardContent>
                {obfuscationResult ? (
                  <div className="space-y-4">
                    <div className="grid grid-cols-2 gap-4">
                      <div className="p-4 bg-muted rounded-lg text-center">
                        <p className="text-xs text-muted-foreground">Before Entropy</p>
                        <p className="text-2xl font-bold">{obfuscationResult.entropyBefore}</p>
                      </div>
                      <div className="p-4 bg-muted rounded-lg text-center">
                        <p className="text-xs text-muted-foreground">After Entropy</p>
                        <p className="text-2xl font-bold">{obfuscationResult.entropyAfter}</p>
                      </div>
                    </div>

                    <div>
                      <Label className="text-sm">Applied Techniques</Label>
                      <div className="flex flex-wrap gap-2 mt-2">
                        {obfuscationResult.techniquesApplied.map((tech: string, i: number) => (
                          <Badge key={i} variant="secondary">{tech}</Badge>
                        ))}
                      </div>
                    </div>

                    <Button
                      className="w-full"
                      onClick={() => downloadFile(atob(obfuscationResult.obfuscatedBinary), `obfuscated_${Date.now()}.bin`)}
                    >
                      <Download className="w-4 h-4 mr-2" /> Download Obfuscated Binary
                    </Button>
                  </div>
                ) : (
                  <div className="text-center py-12 text-muted-foreground">
                    <EyeOff className="w-12 h-12 mx-auto mb-3 opacity-50" />
                    <p>Select techniques and run obfuscation</p>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        /* LIBRARY TAB */
        <TabsContent value="library" className="space-y-6">
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
            {/* Supported Formats */}
            <Card className="md:col-span-2 xl:col-span-1">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <FileBinary className="w-5 h-5" /> Supported Formats
                </CardTitle>
                <CardDescription>{supportedFormats.formats?.length || 0} formats supported</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-2">
                  {supportedFormats.formats?.map((format: any, i: number) => (
                    <div key={i} className="p-3 rounded-lg border">
                      <div className="flex justify-between items-start">
                        <div>
                          <p className="font-medium text-sm">{format.name}</p>
                          <p className="text-xs text-muted-foreground">{format.description}</p>
                        </div>
                        <Badge variant="outline" className="text-[10px]">{format.extension || '*'}</Badge>
                      </div>
                      <div className="flex flex-wrap gap-1 mt-2">
                        {format.supportedOperations?.slice(0, 3).map((op: string, j: number) => (
                          <Badge key={j} variant="secondary" className="text-[10px]">
                            {op.replace(/_/g, ' ')}
                          </Badge>
                        ))}
                        {format.supportedOperations?.length > 3 && (
                          <Badge variant="secondary" className="text-[10px]">
                            +{format.supportedOperations.length - 3} more
                          </Badge>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>

            {/* Payload Library */}
            <Card className="md:col-span-2">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Terminal className="w-5 h-5" /> Payload Library
                </CardTitle>
                <CardDescription>{payloadLibrary.length} payloads available</CardDescription>
              </CardHeader>
              <CardContent>
                <ScrollArea className="h-[500px]">
                  <div className="grid gap-3">
                    {payloadLibrary.map((payload: any, i: number) => (
                      <div
                        key={i}
                        className="p-4 rounded-lg border hover:bg-muted/50 transition-colors cursor-pointer"
                        onClick={() => {
                          setGenPlatform(payload.platform);
                          setGenType(payload.type);
                          setActiveTab('payloads');
                        }}
                      >
                        <div className="flex justify-between items-start">
                          <div>
                            <p className="font-medium">{payload.name}</p>
                            <p className="text-sm text-muted-foreground">{payload.description}</p>
                          </div>
                          <Badge variant="secondary">{payload.size} bytes</Badge>
                        </div>
                        <div className="flex gap-2 mt-2">
                          <Badge variant="outline" className="text-[10px] capitalize">{payload.platform}</Badge>
                          <Badge variant="outline" className="text-[10px] capitalize">{payload.type.replace('_', ' ')}</Badge>
                          {payload.encoderCompatible?.map((enc: string, j: number) => (
                            <Badge key={j} variant="outline" className="text-[10px] uppercase">{enc}</Badge>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>
          </div>
        </TabsContent>
      </Tabs>

      {/* Warning Footer */}
      <div className="mt-6 p-4 bg-red-50 dark:bg-red-950 border border-red-200 dark:border-red-800 rounded-lg">
        <div className="flex items-start gap-3">
          <AlertTriangle className="w-5 h-5 text-red-600 dark:text-red-400 mt-0.5 shrink-0" />
          <div>
            <p className="font-medium text-red-800 dark:text-red-200">Security Testing Only</p>
            <p className="text-sm text-red-700 dark:text-red-300 mt-1">
              This tool is designed for authorized security testing and educational purposes only. 
              Unauthorized use of these tools against systems you do not own or have explicit permission to test is illegal.
              Always obtain proper authorization before conducting any security assessments.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}

// Helper components
function ClockIcon({ className }: { className?: string }) {
  return (
    <svg className={className} fill="none" viewBox="0 0 24 24" stroke="currentColor">
      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z" />
    </svg>
  );
}
