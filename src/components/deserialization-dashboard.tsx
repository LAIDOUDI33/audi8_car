'use client';

import React, { useState, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { Badge } from '@/components/ui/badge';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Separator } from '@/components/ui/separator';
import { ScrollArea } from '@/components/ui/scroll-area';
import {
  Alert,
  AlertDescription,
  AlertTitle,
} from '@/components/ui/alert';
import {
  Shield,
  Bug,
  Code,
  Terminal,
  AlertTriangle,
  CheckCircle2,
  Copy,
  Play,
  Search,
  FileCode,
  Lock,
  Unlock,
  Cpu,
  Database,
  Globe,
  Eye,
  EyeOff,
  Download,
  RefreshCw
} from 'lucide-react';

// Types
interface AttackResult {
  success: boolean;
  technique: string;
  chain?: string;
  popChain?: string;
  module?: string;
  serializer?: string;
  payload: string;
  description: string;
  riskLevel: 'critical' | 'high' | 'medium' | 'low';
  cveReferences?: string[];
  affectedVersions?: string[];
  affectedFrameworks?: string[];
  mitigation: string;
}

interface GadgetChain {
  id: string;
  name: string;
  language: string;
  description: string;
  versions: string[];
  prerequisites: string[];
  severity: 'critical' | 'high' | 'medium' | 'low';
  references: string[];
}

interface DetectionResult {
  scanned: boolean;
  codeLength: number;
  language: string;
  findingsCount: number;
  findings: Array<{
    pattern: string;
    language: string;
    description: string;
    severity: string;
    remediation: string;
    cve?: string;
  }>;
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
}

// Risk level color mapping
const riskColors = {
  critical: 'bg-red-500 text-white',
  high: 'bg-orange-500 text-white',
  medium: 'bg-yellow-500 text-black',
  low: 'bg-green-500 text-white'
};

const riskBadgeVariants = {
  critical: 'destructive' as const,
  high: 'destructive' as const,
  medium: 'secondary' as const,
  low: 'outline' as const
};

// Main Component
export function DeserializationDashboard() {
  const [activeTab, setActiveTab] = useState('java');
  
  // Java state
  const [javaCommand, setJavaCommand] = useState('whoami');
  const [javaChain, setJavaChain] = useState('commons-collections6');
  const [javaTarget, setJavaTarget] = useState('');
  const [javaResult, setJavaResult] = useState<AttackResult | null>(null);
  const [javaLoading, setJavaLoading] = useState(false);

  // PHP state
  const [phpCommand, setPhpCommand] = useState('id');
  const [phpChain, setPhpChain] = useState('phar-deserialization');
  const [phpResult, setPhpResult] = useState<AttackResult | null>(null);
  const [phpLoading, setPhpLoading] = useState(false);

  // Python state
  const [pythonCommand, setPythonCommand] = useState('id');
  const [pythonChain, setPythonChain] = useState('pickle-opcode');
  const [pythonResult, setPythonResult] = useState<AttackResult | null>(null);
  const [pythonLoading, setPythonLoading] = useState(false);

  // .NET state
  const [dotnetCommand, setDotnetCommand] = useState('whoami');
  const [dotnetChain, setDotnetChain] = useState('binaryformatter-generic');
  const [dotnetResult, setDotnetResult] = useState<AttackResult | null>(null);
  const [dotnetLoading, setDotnetLoading] = useState(false);

  // Payload Generator state
  const [payloadLanguage, setPayloadLanguage] = useState<'java' | 'php' | 'python' | 'dotnet'>('java');
  const [payloadCommand, setPayloadCommand] = useState('whoami');
  const [payloadChain, setPayloadChain] = useState('');
  const [payloadEncoding, setPayloadEncoding] = useState<'base64' | 'hex' | 'url' | 'raw'>('base64');
  const [payloadResult, setPayloadResult] = useState<object | null>(null);
  const [payloadLoading, setPayloadLoading] = useState(false);

  // Detection state
  const [detectionCode, setDetectionCode] = useState('');
  const [detectionLanguage, setDetectionLanguage] = useState<string>('');
  const [detectionResult, setDetectionResult] = useState<DetectionResult | null>(null);
  const [detectionLoading, setDetectionLoading] = useState(false);

  // Gadget chains state
  const [gadgetChains, setGadgetChains] = useState<GadgetChain[]>([]);
  const [chainsLoading, setChainsLoading] = useState(false);
  const [selectedChain, setSelectedChain] = useState<GadgetChain | null>(null);

  // Assessment state
  const [assessmentTargets, setAssessmentTargets] = useState<string[]>(['java', 'php', 'python', 'dotnet']);
  const [assessmentResult, setAssessmentResult] = useState<object | null>(null);
  const [assessmentLoading, setAssessmentLoading] = useState(false);

  // API call helper
  const apiCall = async (endpoint: string, data: object) => {
    return fetch(`/api/deserialization${endpoint}?XTransformPort=3136`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data)
    }).then(res => res.json());
  };

  const apiGet = async (endpoint: string) => {
    return fetch(`/api/deserialization${endpoint}?XTransformPort=3136`).then(res => res.json());
  };

  // Attack handlers
  const handleJavaAttack = useCallback(async () => {
    setJavaLoading(true);
    try {
      const result = await apiCall('/attack/java', {
        command: javaCommand,
        gadgetChain: javaChain,
        target: javaTarget
      });
      setJavaResult(result);
    } catch (error) {
      console.error('Java attack error:', error);
    }
    setJavaLoading(false);
  }, [javaCommand, javaChain, javaTarget]);

  const handlePhpAttack = useCallback(async () => {
    setPhpLoading(true);
    try {
      const result = await apiCall('/attack/php', {
        command: phpCommand,
        gadgetChain: phpChain
      });
      setPhpResult(result);
    } catch (error) {
      console.error('PHP attack error:', error);
    }
    setPhpLoading(false);
  }, [phpCommand, phpChain]);

  const handlePythonAttack = useCallback(async () => {
    setPythonLoading(true);
    try {
      const result = await apiCall('/attack/python', {
        command: pythonCommand,
        gadgetChain: pythonChain
      });
      setPythonResult(result);
    } catch (error) {
      console.error('Python attack error:', error);
    }
    setPythonLoading(false);
  }, [pythonCommand, pythonChain]);

  const handleDotnetAttack = useCallback(async () => {
    setDotnetLoading(true);
    try {
      const result = await apiCall('/attack/dotnet', {
        command: dotnetCommand,
        gadgetChain: dotnetChain
      });
      setDotnetResult(result);
    } catch (error) {
      console.error('.NET attack error:', error);
    }
    setDotnetLoading(false);
  }, [dotnetCommand, dotnetChain]);

  // Payload generator handler
  const handleGeneratePayload = useCallback(async () => {
    setPayloadLoading(true);
    try {
      const result = await apiCall('/generate/payload', {
        language: payloadLanguage,
        command: payloadCommand,
        encoding: payloadEncoding,
        gadgetChain: payloadChain || undefined
      });
      setPayloadResult(result);
    } catch (error) {
      console.error('Payload generation error:', error);
    }
    setPayloadLoading(false);
  }, [payloadLanguage, payloadCommand, payloadEncoding, payloadChain]);

  // Detection handler
  const handleDetectVulnerable = useCallback(async () => {
    if (!detectionCode.trim()) return;
    setDetectionLoading(true);
    try {
      const result = await apiCall('/detect/vulnerable', {
        code: detectionCode,
        language: detectionLanguage || undefined
      });
      setDetectionResult(result);
    } catch (error) {
      console.error('Detection error:', error);
    }
    setDetectionLoading(false);
  }, [detectionCode, detectionLanguage]);

  // Load gadget chains
  const loadGadgetChains = useCallback(async (language?: string) => {
    setChainsLoading(true);
    try {
      const params = language ? `?language=${language}` : '';
      const result = await apiGet(`/chains/library${params}`);
      setGadgetChains(result.chains || []);
    } catch (error) {
      console.error('Error loading chains:', error);
    }
    setChainsLoading(false);
  }, []);

  // Generate assessment report
  const handleGenerateAssessment = useCallback(async () => {
    setAssessmentLoading(true);
    try {
      const result = await apiCall('/reports/assessment', {
        targets: assessmentTargets
      });
      setAssessmentResult(result);
    } catch (error) {
      console.error('Assessment error:', error);
    }
    setAssessmentLoading(false);
  }, [assessmentTargets]);

  // Copy to clipboard helper
  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text).then(() => {
      // Could add toast notification here
    });
  };

  // Result display component
  const AttackResultDisplay = ({ result }: { result: AttackResult }) => (
    <div className="space-y-4 mt-4">
      <div className="flex items-center gap-2">
        <Badge variant={riskBadgeVariants[result.riskLevel]} className="text-sm">
          {result.riskLevel.toUpperCase()} RISK
        </Badge>
        <span className="text-sm text-muted-foreground">{result.technique}</span>
      </div>

      <Card>
        <CardHeader className="pb-2">
          <div className="flex items-center justify-between">
            <CardTitle className="text-sm font-medium">Generated Payload</CardTitle>
            <Button variant="ghost" size="sm" onClick={() => copyToClipboard(result.payload)}>
              <Copy className="h-4 w-4" />
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          <Textarea 
            value={result.payload} 
            readOnly 
            className="font-mono text-xs min-h-[200px] max-h-[400px]"
          />
        </CardContent>
      </Card>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">Description</CardTitle>
          </CardHeader>
          <CardContent>
            <p className="text-sm text-muted-foreground">{result.description}</p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">Mitigation</CardTitle>
          </CardHeader>
          <CardContent>
            <p className="text-sm text-muted-foreground">{result.mitigation}</p>
          </CardContent>
        </Card>
      </div>

      {(result.cveReferences || result.affectedVersions || result.affectedFrameworks) && (
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">References</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="flex flex-wrap gap-2">
              {result.cveReferences?.map((cve, i) => (
                <Badge key={i} variant="outline">{cve}</Badge>
              ))}
              {result.affectedVersions?.map((v, i) => (
                <Badge key={i} variant="secondary">{v}</Badge>
              ))}
              {result.affectedFrameworks?.map((f, i) => (
                <Badge key={i} variant="secondary">{f}</Badge>
              ))}
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  );

  return (
    <div className="container mx-auto p-4 space-y-6">
      {/* Header */}
      <div className="flex flex-col gap-2">
        <div className="flex items-center gap-3">
          <Shield className="h-8 w-8 text-red-500" />
          <div>
            <h1 className="text-3xl font-bold tracking-tight">Deserialization Attacker</h1>
            <p className="text-muted-foreground">
              Comprehensive deserialization vulnerability simulation tool for security testing
            </p>
          </div>
        </div>
      </div>

      {/* Warning Banner */}
      <Alert variant="destructive">
        <AlertTriangle className="h-4 w-4" />
        <AlertTitle>Authorized Use Only</AlertTitle>
        <AlertDescription>
          This tool is designed for authorized security testing and educational purposes only.
          Unauthorized use against systems you do not own or have explicit permission to test is illegal.
        </AlertDescription>
      </Alert>

      {/* Main Tabs */}
      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList className="grid w-full grid-cols-6 lg:flex lg:flex-wrap">
          <TabsTrigger value="java" className="gap-2">
            <Cpu className="h-4 w-4" />
            <span className="hidden sm:inline">Java</span>
          </TabsTrigger>
          <TabsTrigger value="php" className="gap-2">
            <FileCode className="h-4 w-4" />
            <span className="hidden sm:inline">PHP</span>
          </TabsTrigger>
          <TabsTrigger value="python" className="gap-2">
            <Terminal className="h-4 w-4" />
            <span className="hidden sm:inline">Python</span>
          </TabsTrigger>
          <TabsTrigger value="dotnet" className="gap-2">
            <Database className="h-4 w-4" />
            <span className="hidden sm:inline">.NET</span>
          </TabsTrigger>
          <TabsTrigger value="payload" className="gap-2">
            <Code className="h-4 w-4" />
            <span className="hidden sm:inline">Payload Gen</span>
          </TabsTrigger>
          <TabsTrigger value="detection" className="gap-2">
            <Search className="h-4 w-4" />
            <span className="hidden sm:inline">Detection</span>
          </TabsTrigger>
        </TabsList>

        {/* Java Tab */}
        <TabsContent value="java" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Cpu className="h-5 w-5 text-red-500" />
                Java Deserialization Attacks
              </CardTitle>
              <CardDescription>
                Simulate Java deserialization vulnerabilities including Commons Collections chains, Fastjson, Jackson, and XXE attacks
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
                <div className="space-y-2">
                  <Label htmlFor="java-command">Command</Label>
                  <Input
                    id="java-command"
                    placeholder="whoami"
                    value={javaCommand}
                    onChange={(e) => setJavaCommand(e.target.value)}
                  />
                </div>
                <div className="space-y-2">
                  <Label>Gadget Chain</Label>
                  <Select value={javaChain} onValueChange={setJavaChain}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="commons-collections1">Commons Collections 1</SelectItem>
                      <SelectItem value="commons-collections2">Commons Collections 2</SelectItem>
                      <SelectItem value="commons-collections3">Commons Collections 3</SelectItem>
                      <SelectItem value="commons-collections4">Commons Collections 4</SelectItem>
                      <SelectItem value="commons-collections5">Commons Collections 5</SelectItem>
                      <SelectItem value="commons-collections6">Commons Collections 6</SelectItem>
                      <SelectItem value="commons-collections7">Commons Collections 7</SelectItem>
                      <SelectItem value="jrmp-client">JRMP Client</SelectItem>
                      <SelectItem value="jrmp-listener">JRMP Listener</SelectItem>
                      <SelectItem value="fastjson1">Fastjson AutoType</SelectItem>
                      <SelectItem value="fastjson-cache">Fastjson Cache Bypass</SelectItem>
                      <SelectItem value="jackson-polymorphic">Jackson Polymorphic</SelectItem>
                      <SelectItem value="xml-decoder">XMLDecoder XXE</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-2">
                  <Label htmlFor="java-target">Target URL (for XXE)</Label>
                  <Input
                    id="java-target"
                    placeholder="/api/xml-endpoint"
                    value={javaTarget}
                    onChange={(e) => setJavaTarget(e.target.value)}
                  />
                </div>
                <div className="flex items-end">
                  <Button 
                    onClick={handleJavaAttack} 
                    disabled={javaLoading}
                    className="w-full"
                  >
                    {javaLoading ? (
                      <RefreshCw className="h-4 w-4 animate-spin mr-2" />
                    ) : (
                      <Play className="h-4 w-4 mr-2" />
                    )}
                    Generate Attack
                  </Button>
                </div>
              </div>

              {javaResult && <AttackResultDisplay result={javaResult} />}
            </CardContent>
          </Card>
        </TabsContent>

        {/* PHP Tab */}
        <TabsContent value="php" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <FileCode className="h-5 w-5 text-purple-500" />
                PHP Deserialization Attacks
              </CardTitle>
              <CardDescription>
                Simulate PHP deserialization vulnerabilities including POP chains, Phar archive exploitation, session injection, and type juggling
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div className="space-y-2">
                  <Label htmlFor="php-command">Command</Label>
                  <Input
                    id="php-command"
                    placeholder="id"
                    value={phpCommand}
                    onChange={(e) => setPhpCommand(e.target.value)}
                  />
                </div>
                <div className="space-y-2">
                  <Label>POP Chain / Technique</Label>
                  <Select value={phpChain} onValueChange={setPhpChain}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="laravel-cookie-forgery">Laravel Cookie Forgery</SelectItem>
                      <SelectItem value="laravel-rce-debug">Laravel Debug RCE</SelectItem>
                      <SelectItem value="drupal-geddon">Drupalgeddon2</SelectItem>
                      <SelectItem value="drupal-geddon3">Drupalgeddon3</SelectItem>
                      <SelectItem value="wordpress-pickle">WordPress Pickle</SelectItem>
                      <SelectItem value="composer-rce">Composer RCE</SelectItem>
                      <SelectItem value="php-type-juggling">Type Juggling</SelectItem>
                      <SelectItem value="phar-deserialization">PHAR Deserialization</SelectItem>
                      <SelectItem value="session-deserialization">Session Injection</SelectItem>
                      <SelectItem value="soap-type-confusion">SOAP Type Confusion</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="flex items-end">
                  <Button 
                    onClick={handlePhpAttack} 
                    disabled={phpLoading}
                    className="w-full"
                  >
                    {phpLoading ? (
                      <RefreshCw className="h-4 w-4 animate-spin mr-2" />
                    ) : (
                      <Play className="h-4 w-4 mr-2" />
                    )}
                    Generate Attack
                  </Button>
                </div>
              </div>

              {phpResult && <AttackResultDisplay result={phpResult} />}
            </CardContent>
          </Card>
        </TabsContent>

        {/* Python Tab */}
        <TabsContent value="python" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Terminal className="h-5 w-5 text-blue-500" />
                Python Deserialization Attacks
              </CardTitle>
              <CardDescription>
                Simulate Python deserialization vulnerabilities including Pickle opcode injection, PyYAML unsafe loading, Django cookie forgery, and Celery task injection
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div className="space-y-2">
                  <Label htmlFor="python-command">Command</Label>
                  <Input
                    id="python-command"
                    placeholder="id"
                    value={pythonCommand}
                    onChange={(e) => setPythonCommand(e.target.value)}
                  />
                </div>
                <div className="space-y-2">
                  <Label>Technique</Label>
                  <Select value={pythonChain} onValueChange={setPythonChain}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="pickle-opcode">Pickle Opcode Injection</SelectItem>
                      <SelectItem value="yaml-unsafe-load">PyYAML Unsafe Load</SelectItem>
                      <SelectItem value="shelve-exploitation">Shelve Exploitation</SelectItem>
                      <SelectItem value="django-cookie-forgery">Django Cookie Forgery</SelectItem>
                      <SelectItem value="celery-task-injection">Celery Task Injection</SelectItem>
                      <SelectItem value="django-jsonfield">Django JSONField</SelectItem>
                      <SelectItem value="pytorch-model">PyTorch Model RCE</SelectItem>
                      <SelectItem value="pandas-pickle">Pandas read_pickle</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="flex items-end">
                  <Button 
                    onClick={handlePythonAttack} 
                    disabled={pythonLoading}
                    className="w-full"
                  >
                    {pythonLoading ? (
                      <RefreshCw className="h-4 w-4 animate-spin mr-2" />
                    ) : (
                      <Play className="h-4 w-4 mr-2" />
                    )}
                    Generate Attack
                  </Button>
                </div>
              </div>

              {pythonResult && <AttackResultDisplay result={pythonResult} />}
            </CardContent>
          </Card>
        </TabsContent>

        {/* .NET Tab */}
        <TabsContent value="dotnet" className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Database className="h-5 w-5 text-green-600" />
                .NET Deserialization Attacks
              </CardTitle>
              <CardDescription>
                Simulate .NET deserialization vulnerabilities including BinaryFormatter, JSON.NET TypeNameHandling, ViewState MAC bypass, and WCF SOAP exploits
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div className="space-y-2">
                  <Label htmlFor="dotnet-command">Command</Label>
                  <Input
                    id="dotnet-command"
                    placeholder="whoami"
                    value={dotnetCommand}
                    onChange={(e) => setDotnetCommand(e.target.value)}
                  />
                </div>
                <div className="space-y-2">
                  <Label>Serializer / Technique</Label>
                  <Select value={dotnetChain} onValueChange={setDotnetChain}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="binaryformatter-generic">BinaryFormatter Generic</SelectItem>
                      <SelectItem value="losformatter">LosFormatter</SelectItem>
                      <SelectItem value="javascriptserializer">JavaScriptSerializer</SelectItem>
                      <SelectItem value="json-net-typename">JSON.NET TypeNameHandling</SelectItem>
                      <SelectItem value="viewstate-mac-bypass">ViewState MAC Bypass</SelectItem>
                      <SelectItem value="soap-wcf">WCF/SOAP Deserialization</SelectItem>
                      <SelectItem value="xmlserializer-typeconfusion">XmlSerializer Type Confusion</SelectItem>
                      <SelectItem value="memorycache-entry">MemoryCache Entry</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="flex items-end">
                  <Button 
                    onClick={handleDotnetAttack} 
                    disabled={dotnetLoading}
                    className="w-full"
                  >
                    {dotnetLoading ? (
                      <RefreshCw className="h-4 w-4 animate-spin mr-2" />
                    ) : (
                      <Play className="h-4 w-4 mr-2" />
                    )}
                    Generate Attack
                  </Button>
                </div>
              </div>

              {dotnetResult && <AttackResultDisplay result={dotnetResult} />}
            </CardContent>
          </Card>
        </TabsContent>

        {/* Payload Generator Tab */}
        <TabsContent value="payload" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Code className="h-5 w-5" />
                  Payload Generator
                </CardTitle>
                <CardDescription>
                  Generate encoded exploit payloads for various languages and frameworks
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <Label>Language</Label>
                    <Select value={payloadLanguage} onValueChange={(v) => setPayloadLanguage(v as any)}>
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="java">Java</SelectItem>
                        <SelectItem value="php">PHP</SelectItem>
                        <SelectItem value="python">Python</SelectItem>
                        <SelectItem value="dotnet">.NET</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="space-y-2">
                    <Label>Encoding</Label>
                    <Select value={payloadEncoding} onValueChange={(v) => setPayloadEncoding(v as any)}>
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="base64">Base64</SelectItem>
                        <SelectItem value="hex">Hex</SelectItem>
                        <SelectItem value="url">URL Encoded</SelectItem>
                        <SelectItem value="raw">Raw</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>

                <div className="space-y-2">
                  <Label htmlFor="payload-command">Command to Execute</Label>
                  <Input
                    id="payload-command"
                    placeholder="whoami"
                    value={payloadCommand}
                    onChange={(e) => setPayloadCommand(e.target.value)}
                  />
                </div>

                <div className="space-y-2">
                  <Label htmlFor="payload-chain">Gadget Chain (Optional)</Label>
                  <Input
                    id="payload-chain"
                    placeholder="e.g., commons-collections6"
                    value={payloadChain}
                    onChange={(e) => setPayloadChain(e.target.value)}
                  />
                </div>

                <Button 
                  onClick={handleGeneratePayload} 
                  disabled={payloadLoading || !payloadCommand}
                  className="w-full"
                >
                  {payloadLoading ? (
                    <RefreshCw className="h-4 w-4 animate-spin mr-2" />
                  ) : (
                    <Code className="h-4 w-4 mr-2" />
                  )}
                  Generate Payload
                </Button>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="flex items-center justify-between">
                  <span className="flex items-center gap-2">
                    <FileCode className="h-5 w-5" />
                    Generated Output
                  </span>
                  {payloadResult && (
                    <Button variant="ghost" size="sm" onClick={() => copyToClipboard(JSON.stringify(payloadResult, null, 2))}>
                      <Copy className="h-4 w-4" />
                    </Button>
                  )}
                </CardTitle>
              </CardHeader>
              <CardContent>
                {payloadResult ? (
                  <ScrollArea className="h-[400px]">
                    <pre className="font-mono text-xs whitespace-pre-wrap bg-muted p-4 rounded-md">
                      {JSON.stringify(payloadResult, null, 2)}
                    </pre>
                  </ScrollArea>
                ) : (
                  <div className="flex items-center justify-center h-[400px] text-muted-foreground">
                    <div className="text-center space-y-2">
                      <Code className="h-12 w-12 mx-auto opacity-50" />
                      <p>Configure options and generate a payload</p>
                    </div>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>

          {/* Gadget Chain Library Section */}
          <Card>
            <CardHeader>
              <div className="flex items-center justify-between">
                <CardTitle className="flex items-center gap-2">
                  <Lock className="h-5 w-5" />
                  Gadget Chain Library
                </CardTitle>
                <Button variant="outline" size="sm" onClick={() => loadGadgetChains()}>
                  <RefreshCw className={`h-4 w-4 mr-2 ${chainsLoading ? 'animate-spin' : ''}`} />
                  Load Chains
                </Button>
              </div>
              <CardDescription>
                Browse available gadget chains for all supported languages
              </CardDescription>
            </CardHeader>
            <CardContent>
              {gadgetChains.length > 0 ? (
                <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4 max-h-[400px] overflow-y-auto">
                  {gadgetChains.map((chain) => (
                    <Card 
                      key={chain.id} 
                      className={`cursor-pointer transition-colors ${selectedChain?.id === chain.id ? 'ring-2 ring-primary' : ''}`}
                      onClick={() => setSelectedChain(chain)}
                    >
                      <CardHeader className="pb-2">
                        <div className="flex items-start justify-between">
                          <CardTitle className="text-sm">{chain.name}</CardTitle>
                          <Badge variant={riskBadgeVariants[chain.severity]}>
                            {chain.severity}
                          </Badge>
                        </div>
                        <CardDescription className="text-xs">
                          {chain.language.toUpperCase()}
                        </CardDescription>
                      </CardHeader>
                      <CardContent>
                        <p className="text-xs text-muted-foreground line-clamp-2">
                          {chain.description}
                        </p>
                      </CardContent>
                    </Card>
                  ))}
                </div>
              ) : (
                <div className="text-center py-8 text-muted-foreground">
                  Click "Load Chains" to browse the gadget chain library
                </div>
              )}

              {selectedChain && (
                <div className="mt-4 p-4 border rounded-lg bg-muted/50">
                  <h4 className="font-semibold mb-2">{selectedChain.name}</h4>
                  <p className="text-sm text-muted-foreground mb-3">{selectedChain.description}</p>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-sm">
                    <div>
                      <strong>Affected Versions:</strong>
                      <ul className="list-disc list-inside ml-2">
                        {selectedChain.versions.map((v, i) => (
                          <li key={i} className="text-muted-foreground">{v}</li>
                        ))}
                      </ul>
                    </div>
                    <div>
                      <strong>Prerequisites:</strong>
                      <ul className="list-disc list-inside ml-2">
                        {selectedChain.prerequisites.map((p, i) => (
                          <li key={i} className="text-muted-foreground">{p}</li>
                        ))}
                      </ul>
                    </div>
                  </div>
                  <div className="mt-3">
                    <strong>References:</strong>
                    <div className="flex flex-wrap gap-2 mt-1">
                      {selectedChain.references.map((r, i) => (
                        <Badge key={i} variant="outline">{r}</Badge>
                      ))}
                    </div>
                  </div>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* Detection Tab */}
        <TabsContent value="detection" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Vulnerable Code Scanner */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Search className="h-5 w-5" />
                  Vulnerable Code Scanner
                </CardTitle>
                <CardDescription>
                  Scan code snippets for known vulnerable deserialization patterns
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2">
                  <Label htmlFor="detection-language">Language Filter (Optional)</Label>
                  <Select value={detectionLanguage} onValueChange={setDetectionLanguage}>
                    <SelectTrigger>
                      <SelectValue placeholder="Auto-detect" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="">Auto-detect</SelectItem>
                      <SelectItem value="java">Java</SelectItem>
                      <SelectItem value="php">PHP</SelectItem>
                      <SelectItem value="python">Python</SelectItem>
                      <SelectItem value="csharp">C#/.NET</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                <div className="space-y-2">
                  <Label htmlFor="detection-code">Paste Code to Analyze</Label>
                  <Textarea
                    id="detection-code"
                    placeholder="Paste your code here to scan for vulnerable patterns..."
                    value={detectionCode}
                    onChange={(e) => setDetectionCode(e.target.value)}
                    rows={10}
                    className="font-mono text-sm"
                  />
                </div>

                <Button 
                  onClick={handleDetectVulnerable} 
                  disabled={detectionLoading || !detectionCode.trim()}
                  className="w-full"
                >
                  {detectionLoading ? (
                    <RefreshCw className="h-4 w-4 animate-spin mr-2" />
                  ) : (
                    <Search className="h-4 w-4 mr-2" />
                  )}
                  Scan for Vulnerabilities
                </Button>
              </CardContent>
            </Card>

            {/* Detection Results */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center justify-between">
                  <span className="flex items-center gap-2">
                    <Eye className="h-5 w-5" />
                    Detection Results
                  </span>
                  {detectionResult && (
                    <Badge variant={detectionResult.findingsCount > 0 ? 'destructive' : 'default'}>
                      {detectionResult.findingsCount} Findings
                    </Badge>
                  )}
                </CardTitle>
              </CardHeader>
              <CardContent>
                {detectionResult ? (
                  <div className="space-y-4">
                    {/* Summary */}
                    <div className="grid grid-cols-4 gap-2">
                      <div className="bg-red-100 dark:bg-red-900/30 p-3 rounded-lg text-center">
                        <div className="text-2xl font-bold text-red-600 dark:text-red-400">
                          {detectionResult.summary.critical}
                        </div>
                        <div className="text-xs text-red-600 dark:text-red-400">Critical</div>
                      </div>
                      <div className="bg-orange-100 dark:bg-orange-900/30 p-3 rounded-lg text-center">
                        <div className="text-2xl font-bold text-orange-600 dark:text-orange-400">
                          {detectionResult.summary.high}
                        </div>
                        <div className="text-xs text-orange-600 dark:text-orange-400">High</div>
                      </div>
                      <div className="bg-yellow-100 dark:bg-yellow-900/30 p-3 rounded-lg text-center">
                        <div className="text-2xl font-bold text-yellow-600 dark:text-yellow-400">
                          {detectionResult.summary.medium}
                        </div>
                        <div className="text-xs text-yellow-600 dark:text-yellow-400">Medium</div>
                      </div>
                      <div className="bg-green-100 dark:bg-green-900/30 p-3 rounded-lg text-center">
                        <div className="text-2xl font-bold text-green-600 dark:text-green-400">
                          {detectionResult.summary.low}
                        </div>
                        <div className="text-xs text-green-600 dark:text-green-400">Low</div>
                      </div>
                    </div>

                    {/* Findings List */}
                    <ScrollArea className="h-[300px]">
                      <div className="space-y-3">
                        {detectionResult.findings.map((finding, idx) => (
                          <Card key={idx} className="border-l-4 border-l-red-500">
                            <CardContent className="pt-4">
                              <div className="flex items-start justify-between mb-2">
                                <Badge variant={riskBadgeVariants[finding.severity as keyof typeof riskBadgeVariants] || 'secondary'}>
                                  {finding.severity.toUpperCase()}
                                </Badge>
                                {finding.cve && (
                                  <Badge variant="outline">{finding.cve}</Badge>
                                )}
                              </div>
                              <p className="text-sm font-medium mb-1">{finding.description}</p>
                              <p className="text-xs text-muted-foreground font-mono mb-2">
                                Pattern: {finding.pattern}
                              </p>
                              <div className="bg-blue-50 dark:bg-blue-900/20 p-2 rounded text-xs">
                                <strong>Remediation:</strong> {finding.remediation}
                              </div>
                            </CardContent>
                          </Card>
                        ))}
                      </div>
                    </ScrollArea>
                  </div>
                ) : (
                  <div className="flex items-center justify-center h-[400px] text-muted-foreground">
                    <div className="text-center space-y-2">
                      <EyeOff className="h-12 w-12 mx-auto opacity-50" />
                      <p>Paste code to analyze for vulnerabilities</p>
                    </div>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>

          {/* Assessment Report Generator */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Download className="h-5 w-5" />
                Security Assessment Report
              </CardTitle>
              <CardDescription>
                Generate a comprehensive deserialization vulnerability assessment report
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="flex flex-wrap gap-2">
                {['java', 'php', 'python', 'dotnet'].map((lang) => (
                  <Badge
                    key={lang}
                    variant={assessmentTargets.includes(lang) ? 'default' : 'outline'}
                    className="cursor-pointer capitalize"
                    onClick={() => {
                      if (assessmentTargets.includes(lang)) {
                        setAssessmentTargets(assessmentTargets.filter(t => t !== lang));
                      } else {
                        setAssessmentTargets([...assessmentTargets, lang]);
                      }
                    }}
                  >
                    {lang === 'dotnet' ? '.NET' : lang.charAt(0).toUpperCase() + lang.slice(1)}
                  </Badge>
                ))}
              </div>

              <Button 
                onClick={handleGenerateAssessment} 
                disabled={assessmentLoading || assessmentTargets.length === 0}
              >
                {assessmentLoading ? (
                  <RefreshCw className="h-4 w-4 animate-spin mr-2" />
                ) : (
                  <Download className="h-4 w-4 mr-2" />
                )}
                Generate Assessment Report
              </Button>

              {assessmentResult && (
                <div className="mt-4 border rounded-lg overflow-hidden">
                  <div className="bg-muted p-4 border-b">
                    <h4 className="font-semibold">Assessment Summary</h4>
                  </div>
                  <ScrollArea className="max-h-[500px]">
                    <pre className="p-4 font-mono text-xs whitespace-pre-wrap">
                      {JSON.stringify(assessmentResult, null, 2)}
                    </pre>
                  </ScrollArea>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      {/* Quick Reference Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <Card className="border-red-200 dark:border-red-800">
          <CardHeader className="pb-2">
            <CardTitle className="text-sm flex items-center gap-2">
              <AlertTriangle className="h-4 w-4 text-red-500" />
              Critical Indicators
            </CardTitle>
          </CardHeader>
          <CardContent>
            <ul className="text-xs space-y-1 text-muted-foreground">
              <li>• ObjectInputStream.readObject()</li>
              <li>• unserialize() with user input</li>
              <li>• pickle.loads() on untrusted data</li>
              <li>• BinaryFormatter.Deserialize()</li>
              <li>• yaml.load() without SafeLoader</li>
            </ul>
          </CardContent>
        </Card>

        <Card className="border-orange-200 dark:border-orange-800">
          <CardHeader className="pb-2">
            <CardTitle className="text-sm flex items-center gap-2">
              <Shield className="h-4 w-4 text-orange-500" />
              Prevention Measures
            </CardTitle>
          </CardHeader>
          <CardContent>
            <ul className="text-xs space-y-1 text-muted-foreground">
              <li>• Use safe serialization formats (JSON)</li>
              <li>• Implement allowlist validation</li>
              <li>• Disable dangerous features</li>
              <li>• Keep dependencies updated</li>
              <li>• Deploy RASP protection</li>
            </ul>
          </CardContent>
        </Card>

        <Card className="border-blue-200 dark:border-blue-800">
          <CardHeader className="pb-2">
            <CardTitle className="text-sm flex items-center gap-2">
              <Bug className="h-4 w-4 text-blue-500" />
              Common Tools
            </CardTitle>
          </CardHeader>
          <CardContent>
            <ul className="text-xs space-y-1 text-muted-foreground">
              <li>• ysoserial (Java)</li>
              <li>• PHPGGC (PHP)</li>
              <li>• marshalsec (Java)</li>
              <li>• ysoserial.net (.NET)</li>
              <li>• pickletool (Python)</li>
            </ul>
          </CardContent>
        </Card>

        <Card className="border-green-200 dark:border-green-800">
          <CardHeader className="pb-2">
            <CardTitle className="text-sm flex items-center gap-2">
              <CheckCircle2 className="h-4 w-4 text-green-500" />
              Safe Alternatives
            </CardTitle>
          </CardHeader>
          <CardContent>
            <ul className="text-xs space-y-1 text-muted-foreground">
              <li>• JSON (all languages)</li>
              <li>• Protocol Buffers</li>
              <li>• MessagePack</li>
              <li>• System.Text.Json (.NET)</li>
              <li>• yaml.safe_load() (Python)</li>
            </ul>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

export default DeserializationDashboard;
