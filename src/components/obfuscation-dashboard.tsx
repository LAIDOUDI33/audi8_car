'use client';

import React, { useState, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Textarea } from '@/components/ui/textarea';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Switch } from '@/components/ui/switch';
import { Separator } from '@/components/ui/separator';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Progress } from '@/components/ui/progress';
import {
  Shield,
  Code2,
  Terminal,
  FileCode,
  Lock,
  Unlock,
  Eye,
  EyeOff,
  Zap,
  Search,
  BarChart3,
  Copy,
  Check,
  RefreshCw,
  AlertTriangle,
  Info,
  ChevronRight,
  Hash,
  Key,
  Binary,
  Layers,
  Target,
  Activity
} from 'lucide-react';

// Types
interface ObfuscationResult {
  success: boolean;
  data?: any;
  error?: string;
  metadata?: Record<string, unknown>;
}

interface EncodingChain {
  id: string;
  method: string;
  key?: string;
}

// Service port
const SERVICE_PORT = 3120;

export default function ObfuscationDashboard() {
  const [activeTab, setActiveTab] = useState('javascript');
  
  // JavaScript state
  const [jsInput, setJsInput] = useState(`console.log("Hello, World!");
function calculateSum(a, b) {
  return a + b;
}
var result = calculateSum(10, 20);
console.log("Result:", result);`);
  const [jsOutput, setJsOutput] = useState('');
  const [jsLevel, setJsLevel] = useState<string>('medium');
  const [jsOptions, setJsOptions] = useState({
    stringEncoding: true,
    controlFlowFlattening: false,
    deadCodeInjection: false,
    debugProtection: false,
    selfDefending: false
  });
  const [jsLoading, setJsLoading] = useState(false);
  const [jsCopied, setJsCopied] = useState(false);

  // PowerShell state
  const [psInput, setPsInput] = useState(`Write-Host "Hello from PowerShell!"
$processes = Get-Process | Where-Object {$_.WorkingSet64 -gt 100MB}
foreach ($proc in $processes) {
    Write-Host $proc.Name $proc.WorkingSet64
}`);
  const [psOutput, setPsOutput] = useState('');
  const [psLevel, setPsLevel] = useState<string>('medium');
  const [psLoading, setPsLoading] = useState(false);
  const [psCopied, setPsCopied] = useState(false);

  // Python state
  const [pyInput, setPyInput] = useState(`#!/usr/bin/env python3
import os
import sys

def get_system_info():
    return {
        'platform': sys.platform,
        'pid': os.getpid(),
        'user': os.environ.get('USER', 'unknown')
    }

info = get_system_info()
print(f"System: {info['platform']}")
print(f"PID: {info['pid']}")`);
  const [pyOutput, setPyOutput] = useState('');
  const [pyLevel, setPyLevel] = useState<string>('medium');
  const [pyLoading, setPyLoading] = useState(false);
  const [pyCopied, setPyCopied] = useState(false);

  // Bash state
  const [bashInput, setBashInput] = useState(`#!/bin/bash
echo "System Information"
echo "=================="
hostname
whoami
uname -a
df -h | head -5`);
  const [bashOutput, setBashOutput] = useState('');
  const [bashLevel, setBashLevel] = useState<string>('medium');
  const [bashLoading, setBashLoading] = useState(false);
  const [bashCopied, setBashCopied] = useState(false);

  // Encoder/Decoder state
  const [encodeInput, setEncodeInput] = useState('');
  const [encodeOutput, setEncodeOutput] = useState('');
  const [encodeMethod, setEncodeMethod] = useState('base64');
  const [encodeKey, setEncodeKey] = useState('secretkey');
  const [encodeLoading, setEncodeLoading] = useState(false);
  const [isDecoding, setIsDecoding] = useState(false);

  // Auto-decode state
  const [autoDecodeInput, setAutoDecodeInput] = useState('');
  const [autoDecodeResult, setAutoDecodeResult] = useState<any>(null);
  const [autoDecodeLoading, setAutoDecodeLoading] = useState(false);

  // Encoding chain state
  const [chainInput, setChainInput] = useState('');
  const [chainSteps, setChainSteps] = useState<EncodingChain[]>([]);
  const [chainOutput, setChainOutput] = useState('');
  const [chainLoading, setChainLoading] = useState(false);

  // Evasion state
  const [evasionTemplate, setEvasionTemplate] = useState('var x = 1; var y = 2; var z = x + y; console.log(z);');
  const [evasionVariants, setEvasionVariants] = useState(3);
  const [evasionResult, setEvasionResult] = useState<any>(null);
  const [evasionLoading, setEvasionLoading] = useState(false);

  // Analysis state
  const [analysisInput, setAnalysisInput] = useState('');
  const [entropyResult, setEntropyResult] = useState<any>(null);
  const [stringsResult, setStringsResult] = useState<any>(null);
  const [signatureResult, setSignatureResult] = useState<any>(null);
  const [difficultyResult, setDifficultyResult] = useState<any>(null);
  const [analysisLoading, setAnalysisLoading] = useState(false);

  // Technique library state
  const [techniques, setTechniques] = useState<any[]>([]);
  const [selectedCategory, setSelectedCategory] = useState('all');
  const [techniquesLoaded, setTechniquesLoaded] = useState(false);

  // Helper function to call API
  const callApi = useCallback(async (endpoint: string, data: any): Promise<any> => {
    const response = await fetch(`/api/proxy?port=${SERVICE_PORT}&path=${encodeURIComponent(endpoint)}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data)
    });
    if (!response.ok) throw new Error(`API Error: ${response.status}`);
    return response.json();
  }, []);

  // Direct fetch to service (bypassing proxy)
  const directFetch = useCallback(async (endpoint: string, options?: RequestInit): Promise<Response> => {
    return fetch(`${endpoint}?XTransformPort=${SERVICE_PORT}`, {
      ...options,
      headers: {
        'Content-Type': 'application/json',
        ...options?.headers
      }
    });
  }, []);

  // Copy to clipboard
  const copyToClipboard = async (text: string, setter: (v: boolean) => void) => {
    try {
      await navigator.clipboard.writeText(text);
      setter(true);
      setTimeout(() => setter(false), 2000);
    } catch (err) {
      console.error('Failed to copy:', err);
    }
  };

  // JavaScript Obfuscation
  const handleJsObfuscate = async () => {
    setJsLoading(true);
    try {
      const res = await directFetch('/api/obfuscate/javascript', {
        method: 'POST',
        body: JSON.stringify({
          code: jsInput,
          options: {
            level: jsLevel,
            ...jsOptions
          }
        })
      });
      const result: ObfuscationResult = await res.json();
      if (result.success && result.data?.obfuscated) {
        setJsOutput(result.data.obfuscated);
      } else {
        setJsOutput(result.error || 'Obfuscation failed');
      }
    } catch (error) {
      setJsOutput(`Error: ${(error as Error).message}`);
    }
    setJsLoading(false);
  };

  // PowerShell Obfuscation
  const handlePsObfuscate = async () => {
    setPsLoading(true);
    try {
      const res = await directFetch('/api/obfuscate/powershell', {
        method: 'POST',
        body: JSON.stringify({
          code: psInput,
          options: { level: psLevel }
        })
      });
      const result: ObfuscationResult = await res.json();
      if (result.success && result.data?.obfuscated) {
        setPsOutput(result.data.obfuscated);
      } else {
        setPsOutput(result.error || 'Obfuscation failed');
      }
    } catch (error) {
      setPsOutput(`Error: ${(error as Error).message}`);
    }
    setPsLoading(false);
  };

  // Python Obfuscation
  const handlePyObfuscate = async () => {
    setPyLoading(true);
    try {
      const res = await directFetch('/api/obfuscate/python', {
        method: 'POST',
        body: JSON.stringify({
          code: pyInput,
          options: { level: pyLevel }
        })
      });
      const result: ObfuscationResult = await res.json();
      if (result.success && result.data?.obfuscated) {
        setPyOutput(result.data.obfuscated);
      } else {
        setPyOutput(result.error || 'Obfuscation failed');
      }
    } catch (error) {
      setPyOutput(`Error: ${(error as Error).message}`);
    }
    setPyLoading(false);
  };

  // Bash Obfuscation
  const handleBashObfuscate = async () => {
    setBashLoading(true);
    try {
      const res = await directFetch('/api/obfuscate/bash', {
        method: 'POST',
        body: JSON.stringify({
          code: bashInput,
          options: { level: bashLevel }
        })
      });
      const result: ObfuscationResult = await res.json();
      if (result.success && result.data?.obfuscated) {
        setBashOutput(result.data.obfuscated);
      } else {
        setBashOutput(result.error || 'Obfuscation failed');
      }
    } catch (error) {
      setBashOutput(`Error: ${(error as Error).message}`);
    }
    setBashLoading(false);
  };

  // Encode/Decode
  const handleEncode = async () => {
    setEncodeLoading(true);
    setIsDecoding(false);
    try {
      const endpoint = isDecoding ? '/api/decode/payload' : '/api/encode/payload';
      const res = await directFetch(endpoint, {
        method: 'POST',
        body: JSON.stringify({
          payload: encodeInput,
          method: encodeMethod,
          key: encodeKey
        })
      });
      const result = await res.json();
      if (result.success) {
        setEncodeOutput(isDecoding ? result.data.decoded : result.data.encoded);
      } else {
        setEncodeOutput(result.error || 'Operation failed');
      }
    } catch (error) {
      setEncodeOutput(`Error: ${(error as Error).message}`);
    }
    setEncodeLoading(false);
  };

  // Auto Decode
  const handleAutoDecode = async () => {
    setAutoDecodeLoading(true);
    try {
      const res = await directFetch('/api/decode/auto', {
        method: 'POST',
        body: JSON.stringify({
          encoded: autoDecodeInput,
          maxDepth: 10
        })
      });
      const result = await res.json();
      setAutoDecodeResult(result);
    } catch (error) {
      setAutoDecodeResult({ success: false, error: (error as Error).message });
    }
    setAutoDecodeLoading(false);
  };

  // Add encoding step to chain
  const addChainStep = (method: string) => {
    const newStep: EncodingChain = {
      id: Date.now().toString(),
      method,
      key: ['xor'].includes(method) ? encodeKey : undefined
    };
    setChainSteps([...chainSteps, newStep]);
  };

  // Execute encoding chain
  const executeChain = async () => {
    if (!chainInput || chainSteps.length === 0) return;
    
    setChainLoading(true);
    try {
      let current = chainInput;
      
      for (const step of chainSteps) {
        const res = await directFetch('/api/encode/payload', {
          method: 'POST',
          body: JSON.stringify({
            payload: current,
            method: step.method,
            key: step.key
          })
        });
        const result = await res.json();
        if (result.success) {
          current = result.data.encoded;
        } else {
          throw new Error(result.error || 'Chain execution failed');
        }
      }
      
      setChainOutput(current);
    } catch (error) {
      setChainOutput(`Error: ${(error as Error).message}`);
    }
    setChainLoading(false);
  };

  // Polymorphic generation
  const handlePolymorphic = async () => {
    setEvasionLoading(true);
    try {
      const res = await directFetch('/api/evasion/polymorphic', {
        method: 'POST',
        body: JSON.stringify({
          template: evasionTemplate,
          variants: evasionVariants
        })
      });
      const result = await res.json();
      setEvasionResult(result);
    } catch (error) {
      setEvasionResult({ success: false, error: (error as Error).message });
    }
    setEvasionLoading(false);
  };

  // Analysis functions
  const runAnalysis = async () => {
    if (!analysisInput) return;
    
    setAnalysisLoading(true);
    try {
      // Run all analyses in parallel
      const [entropyRes, stringsRes, signatureRes, difficultyRes] = await Promise.all([
        directFetch('/api/analyze/entropy', { method: 'POST', body: JSON.stringify({ data: analysisInput }) }),
        directFetch('/api/analyze/strings', { method: 'POST', body: JSON.stringify({ data: analysisInput }) }),
        directFetch('/api/analyze/signature', { method: 'POST', body: JSON.stringify({ data: analysisInput }) }),
        directFetch('/api/analyze/difficulty', { method: 'POST', body: JSON.stringify({ code: analysisInput }) })
      ]);

      const [entropy, strings, signature, difficulty] = await Promise.all([
        entropyRes.json(), stringsRes.json(), signatureRes.json(), difficultyRes.json()
      ]);

      setEntropyResult(entropy);
      setStringsResult(strings);
      setSignatureResult(signature);
      setDifficultyResult(difficulty);
    } catch (error) {
      console.error('Analysis error:', error);
    }
    setAnalysisLoading(false);
  };

  // Load techniques library
  const loadTechniques = async () => {
    try {
      const res = await directFetch(`/api/techniques/library${selectedCategory !== 'all' ? `?category=${selectedCategory}` : ''}`);
      const result = await res.json();
      if (result.success) {
        setTechniques(result.data.techniques);
        setTechniquesLoaded(true);
      }
    } catch (error) {
      console.error('Failed to load techniques:', error);
    }
  };

  // Load techniques on tab change
  React.useEffect(() => {
    if (activeTab === 'library' && !techniquesLoaded) {
      loadTechniques();
    }
  }, [activeTab, techniquesLoaded]);

  // Get entropy color
  const getEntropyColor = (entropy: number) => {
    if (entropy < 3) return 'text-green-600';
    if (entropy < 5) return 'text-yellow-600';
    if (entropy < 7) return 'text-orange-600';
    return 'text-red-600';
  };

  // Get difficulty badge variant
  const getDifficultyBadge = (difficulty: string) => {
    switch (difficulty) {
      case 'trivial': case 'easy': return <Badge variant="secondary" className="bg-green-100 text-green-800">{difficulty}</Badge>;
      case 'medium': return <Badge variant="secondary" className="bg-yellow-100 text-yellow-800">{difficulty}</Badge>;
      case 'hard': return <Badge variant="secondary" className="bg-orange-100 text-orange-800">{difficulty}</Badge>;
      case 'expert': return <Badge variant="destructive">{difficulty}</Badge>;
      default: return <Badge>{difficulty}</Badge>;
    }
  };

  return (
    <div className="min-h-screen bg-background p-4 md:p-6">
      <div className="max-w-7xl mx-auto space-y-6">
        {/* Header */}
        <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
          <div>
            <h1 className="text-3xl font-bold flex items-center gap-3">
              <Shield className="h-8 w-8 text-primary" />
              Obfuscation Engine
            </h1>
            <p className="text-muted-foreground mt-1">
              Code & Payload Obfuscation Suite for Security Research
            </p>
          </div>
          <Badge variant="outline" className="px-4 py-2 text-sm">
            Port: {SERVICE_PORT} • SECURITI Platform
          </Badge>
        </div>

        {/* Main Content */}
        <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-4">
          <TabsList className="grid w-full grid-cols-4 lg:grid-cols-7 gap-1">
            <TabsTrigger value="javascript" className="gap-1.5 text-xs sm:text-sm">
              <Code2 className="h-4 w-4 hidden sm:block" />
              JS
            </TabsTrigger>
            <TabsTrigger value="powershell" className="gap-1.5 text-xs sm:text-sm">
              <Terminal className="h-4 w-4 hidden sm:block" />
              PS
            </TabsTrigger>
            <TabsTrigger value="python" className="gap-1.5 text-xs sm:text-sm">
              <FileCode className="h-4 w-4 hidden sm:block" />
              Py
            </TabsTrigger>
            <TabsTrigger value="bash" className="gap-1.5 text-xs sm:text-sm">
              <Terminal className="h-4 w-4 hidden sm:block rotate-[-90deg]" />
              Bash
            </TabsTrigger>
            <TabsTrigger value="encoder" className="gap-1.5 text-xs sm:text-sm">
              <Lock className="h-4 w-4 hidden sm:block" />
              Encode
            </TabsTrigger>
            <TabsTrigger value="evasion" className="gap-1.5 text-xs sm:text-sm">
              <Zap className="h-4 w-4 hidden sm:block" />
              Evasion
            </TabsTrigger>
            <TabsTrigger value="analysis" className="gap-1.5 text-xs sm:text-sm">
              <BarChart3 className="h-4 w-4 hidden sm:block" />
              Analysis
            </TabsTrigger>
          </TabsList>

          {/* JavaScript Tab */}
          <TabsContent value="javascript" className="space-y-4">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Code2 className="h-5 w-5" />
                  JavaScript Obfuscator
                </CardTitle>
                <CardDescription>
                  Transform JavaScript code with various obfuscation techniques
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <Label>Input Code</Label>
                    <Textarea
                      value={jsInput}
                      onChange={(e) => setJsInput(e.target.value)}
                      placeholder="Enter JavaScript code..."
                      className="font-mono text-sm min-h-[250px]"
                    />
                  </div>
                  <div className="space-y-2">
                    <div className="flex items-center justify-between">
                      <Label>Obfuscated Output</Label>
                      {jsOutput && (
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => copyToClipboard(jsOutput, setJsCopied)}
                        >
                          {jsCopied ? <Check className="h-4 w-4 mr-1" /> : <Copy className="h-4 w-4 mr-1" />}
                          {jsCopied ? 'Copied!' : 'Copy'}
                        </Button>
                      )}
                    </Label>
                    <Textarea
                      value={jsOutput}
                      readOnly
                      placeholder="Obfuscated output will appear here..."
                      className="font-mono text-sm min-h-[250px] bg-muted"
                    />
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-4 p-4 bg-muted/50 rounded-lg">
                  <div className="space-y-1">
                    <Label className="text-xs">Obfuscation Level</Label>
                    <Select value={jsLevel} onValueChange={setJsLevel}>
                      <SelectTrigger className="w-[130px]">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="light">Light</SelectItem>
                        <SelectItem value="medium">Medium</SelectItem>
                        <SelectItem value="heavy">Heavy</SelectItem>
                        <SelectItem value="extreme">Extreme</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>

                  <Separator orientation="vertical" className="h-10" />

                  <div className="space-y-1.5">
                    <Label className="text-xs">String Encoding</Label>
                    <Switch
                      checked={jsOptions.stringEncoding}
                      onCheckedChange={(v) => setJsOptions({...jsOptions, stringEncoding: v})}
                    />
                  </div>

                  <div className="space-y-1.5">
                    <Label className="text-xs">Control Flow</Label>
                    <Switch
                      checked={jsOptions.controlFlowFlattening}
                      onCheckedChange={(v) => setJsOptions({...jsOptions, controlFlowFlattening: v})}
                    />
                  </div>

                  <div className="space-y-1.5">
                    <Label className="text-xs">Dead Code</Label>
                    <Switch
                      checked={jsOptions.deadCodeInjection}
                      onCheckedChange={(v) => setJsOptions({...jsOptions, deadCodeInjection: v})}
                    />
                  </div>

                  <div className="space-y-1.5">
                    <Label className="text-xs">Debug Protection</Label>
                    <Switch
                      checked={jsOptions.debugProtection}
                      onCheckedChange={(v) => setJsOptions({...jsOptions, debugProtection: v})}
                    />
                  </div>

                  <Button 
                    onClick={handleJsObfuscate} 
                    disabled={jsLoading || !jsInput}
                    className="ml-auto"
                  >
                    {jsLoading ? (
                      <>
                        <RefreshCw className="h-4 w-4 mr-2 animate-spin" />
                        Obfuscating...
                      </>
                    ) : (
                      <>
                        <EyeOff className="h-4 w-4 mr-2" />
                        Obfuscate
                      </>
                    )}
                  </Button>
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          {/* PowerShell Tab */}
          <TabsContent value="powershell" className="space-y-4">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Terminal className="h-5 w-5 text-blue-500" />
                  PowerShell Obfuscator
                </CardTitle>
                <CardDescription>
                  Encode and obfuscate PowerShell scripts with AMSI bypass simulation
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <Label>PowerShell Script</Label>
                    <Textarea
                      value={psInput}
                      onChange={(e) => setPsInput(e.target.value)}
                      placeholder="Enter PowerShell script..."
                      className="font-mono text-sm min-h-[250px]"
                    />
                  </div>
                  <div className="space-y-2">
                    <div className="flex items-center justify-between">
                      <Label>Obfuscated Output</Label>
                      {psOutput && (
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => copyToClipboard(psOutput, setPsCopied)}
                        >
                          {psCopied ? <Check className="h-4 w-4 mr-1" /> : <Copy className="h-4 w-4 mr-1" />}
                          {psCopied ? 'Copied!' : 'Copy'}
                        </Button>
                      )}
                    </Label>
                    <Textarea
                      value={psOutput}
                      readOnly
                      placeholder="Obfuscated output will appear here..."
                      className="font-mono text-sm min-h-[250px] bg-muted"
                    />
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-4 p-4 bg-muted/50 rounded-lg">
                  <div className="space-y-1">
                    <Label className="text-xs">Obfuscation Level</Label>
                    <Select value={psLevel} onValueChange={setPsLevel}>
                      <SelectTrigger className="w-[130px]">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="light">Light</SelectItem>
                        <SelectItem value="medium">Medium</SelectItem>
                        <SelectItem value="heavy">Heavy</SelectItem>
                        <SelectItem value="extreme">Extreme</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>

                  <Button 
                    onClick={handlePsObfuscate} 
                    disabled={psLoading || !psInput}
                    className="ml-auto"
                  >
                    {psLoading ? (
                      <>
                        <RefreshCw className="h-4 w-4 mr-2 animate-spin" />
                        Processing...
                      </>
                    ) : (
                      <>
                        <EyeOff className="h-4 w-4 mr-2" />
                        Obfuscate PS1
                      </>
                    )}
                  </Button>
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          {/* Python Tab */}
          <TabsContent value="python" className="space-y-4">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <FileCode className="h-5 w-5 text-yellow-500" />
                  Python Obfuscator
                </CardTitle>
                <CardDescription>
                  Bytecode compilation simulation, string encoding, and import obfuscation
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <Label>Python Code</Label>
                    <Textarea
                      value={pyInput}
                      onChange={(e) => setPyInput(e.target.value)}
                      placeholder="Enter Python code..."
                      className="font-mono text-sm min-h-[250px]"
                    />
                  </div>
                  <div className="space-y-2">
                    <div className="flex items-center justify-between">
                      <Label>Obfuscated Output</Label>
                      {pyOutput && (
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => copyToClipboard(pyOutput, setPyCopied)}
                        >
                          {pyCopied ? <Check className="h-4 w-4 mr-1" /> : <Copy className="h-4 w-4 mr-1" />}
                          {pyCopied ? 'Copied!' : 'Copy'}
                        </Button>
                      )}
                    </Label>
                    <Textarea
                      value={pyOutput}
                      readOnly
                      placeholder="Obfuscated output will appear here..."
                      className="font-mono text-sm min-h-[250px] bg-muted"
                    />
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-4 p-4 bg-muted/50 rounded-lg">
                  <div className="space-y-1">
                    <Label className="text-xs">Obfuscation Level</Label>
                    <Select value={pyLevel} onValueChange={setPyLevel}>
                      <SelectTrigger className="w-[130px]">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="light">Light</SelectItem>
                        <SelectItem value="medium">Medium</SelectItem>
                        <SelectItem value="heavy">Heavy</SelectItem>
                        <SelectItem value="extreme">Extreme</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>

                  <Button 
                    onClick={handlePyObfuscate} 
                    disabled={pyLoading || !pyInput}
                    className="ml-auto"
                  >
                    {pyLoading ? (
                      <>
                        <RefreshCw className="h-4 w-4 mr-2 animate-spin" />
                        Processing...
                      </>
                    ) : (
                      <>
                        <EyeOff className="h-4 w-4 mr-2" />
                        Obfuscate Python
                      </>
                    )}
                  </Button>
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          {/* Bash Tab */}
          <TabsContent value="bash" className="space-y-4">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Terminal className="h-5 w-5 text-green-500 rotate-[-90deg]" />
                  Bash Script Obfuscator
                </CardTitle>
                <CardDescription>
                  Base64 encoding, eval chains, and command substitution hiding
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <Label>Bash Script</Label>
                    <Textarea
                      value={bashInput}
                      onChange={(e) => setBashInput(e.target.value)}
                      placeholder="Enter bash script..."
                      className="font-mono text-sm min-h-[250px]"
                    />
                  </div>
                  <div className="space-y-2">
                    <div className="flex items-center justify-between">
                      <Label>Obfuscated Output</Label>
                      {bashOutput && (
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => copyToClipboard(bashOutput, setBashCopied)}
                        >
                          {bashCopied ? <Check className="h-4 w-4 mr-1" /> : <Copy className="h-4 w-4 mr-1" />}
                          {bashCopied ? 'Copied!' : 'Copy'}
                        </Button>
                      )}
                    </Label>
                    <Textarea
                      value={bashOutput}
                      readOnly
                      placeholder="Obfuscated output will appear here..."
                      className="font-mono text-sm min-h-[250px] bg-muted"
                    />
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-4 p-4 bg-muted/50 rounded-lg">
                  <div className="space-y-1">
                    <Label className="text-xs">Obfuscation Level</Label>
                    <Select value={bashLevel} onValueChange={setBashLevel}>
                      <SelectTrigger className="w-[130px]">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="light">Light</SelectItem>
                        <SelectItem value="medium">Medium</SelectItem>
                        <SelectItem value="heavy">Heavy</SelectItem>
                        <SelectItem value="extreme">Extreme</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>

                  <Button 
                    onClick={handleBashObfuscate} 
                    disabled={bashLoading || !bashInput}
                    className="ml-auto"
                  >
                    {bashLoading ? (
                      <>
                        <RefreshCw className="h-4 w-4 mr-2 animate-spin" />
                        Processing...
                      </>
                    ) : (
                      <>
                        <EyeOff className="h-4 w-4 mr-2" />
                        Obfuscate Bash
                      </>
                    )}
                  </Button>
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          {/* Encoder/Decoder Tab */}
          <TabsContent value="encoder" className="space-y-4">
            <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
              {/* Simple Encoder/Decoder */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    {isDecoding ? <Unlock className="h-5 w-5" /> : <Lock className="h-5 w-5" />}
                    Payload {isDecoding ? 'Decoder' : 'Encoder'}
                  </CardTitle>
                  <CardDescription>
                    Encode or decode payloads using various algorithms
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="space-y-2">
                    <Label>Input</Label>
                    <Textarea
                      value={encodeInput}
                      onChange={(e) => setEncodeInput(e.target.value)}
                      placeholder={isDecoding ? "Enter encoded payload..." : "Enter payload to encode..."}
                      className="font-mono text-sm min-h-[120px]"
                    />
                  </div>

                  <div className="grid grid-cols-2 gap-4">
                    <div className="space-y-1">
                      <Label className="text-xs">Method</Label>
                      <Select value={encodeMethod} onValueChange={setEncodeMethod}>
                        <SelectTrigger>
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="base64">Base64</SelectItem>
                          <SelectItem value="base64url">Base64 URL-Safe</SelectItem>
                          <SelectItem value="hex">Hexadecimal</SelectItem>
                          <SelectItem value="ascii">ASCII Decimal</SelectItem>
                          <SelectItem value="unicode">Unicode Escape</SelectItem>
                          <SelectItem value="rot13">ROT13</SelectItem>
                          <SelectItem value="rot47">ROT47</SelectItem>
                          <SelectItem value="xor">XOR Encoding</SelectItem>
                          <SelectItem value="gzip">Gzip Compression</SelectItem>
                          <SelectItem value="reverse">Reverse</SelectItem>
                          <SelectItem value="url-encode">URL Encode</SelectItem>
                          <SelectItem value="html-entity">HTML Entity</SelectItem>
                          <SelectItem value="double-base64">Double Base64</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>

                    {(encodeMethod === 'xor') && (
                      <div className="space-y-1">
                        <Label className="text-xs">XOR Key</Label>
                        <Input
                          value={encodeKey}
                          onChange={(e) => setEncodeKey(e.target.value)}
                          placeholder="Enter XOR key..."
                        />
                      </div>
                    )}
                  </div>

                  <div className="flex gap-2">
                    <Button
                      variant={isDecoding ? "default" : "outline"}
                      onClick={() => setIsDecoding(!isDecoding)}
                    >
                      {isDecoding ? <Unlock className="h-4 w-4 mr-2" /> : <Lock className="h-4 w-4 mr-2" />}
                      Switch to {isDecoding ? 'Encoding' : 'Decoding'}
                    </Button>
                    <Button
                      onClick={handleEncode}
                      disabled={encodeLoading || !encodeInput}
                      className="flex-1"
                    >
                      {encodeLoading ? (
                        <><RefreshCw className="h-4 w-4 mr-2 animate-spin" />Processing...</>
                      ) : (
                        <>{isDecoding ? <Unlock className="h-4 w-4 mr-2" /> : <Lock className="h-4 w-4 mr-2" />}{isDecoding ? 'Decode' : 'Encode'}</>
                      )}
                    </Button>
                  </div>

                  {encodeOutput && (
                    <div className="space-y-2">
                      <Label>Output</Label>
                      <Textarea
                        value={encodeOutput}
                        readOnly
                        className="font-mono text-sm min-h-[100px] bg-muted"
                      />
                    </div>
                  )}
                </CardContent>
              </Card>

              {/* Auto Decoder */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Search className="h-5 w-5" />
                    Auto Deobfuscator
                  </CardTitle>
                  <CardDescription>
                    Automatically detect and decode multi-layered encodings
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="space-y-2">
                    <Label>Encoded Input</Label>
                    <Textarea
                      value={autoDecodeInput}
                      onChange={(e) => setAutoDecodeInput(e.target.value)}
                      placeholder="Paste encoded content for automatic detection..."
                      className="font-mono text-sm min-h-[120px]"
                    />
                  </div>

                  <Button
                    onClick={handleAutoDecode}
                    disabled={autoDecodeLoading || !autoDecodeInput}
                    className="w-full"
                  >
                    {autoDecodeLoading ? (
                      <><RefreshCw className="h-4 w-4 mr-2 animate-spin" />Analyzing...</>
                    ) : (
                      <><Search className="h-4 w-4 mr-2" />Auto Decode</>
                    )}
                  </Button>

                  {autoDecodeResult && (
                    <ScrollArea className="max-h-[200px]">
                      <div className="space-y-3 p-3 bg-muted/50 rounded-lg">
                        {autoDecodeResult.success ? (
                          <>
                            <div className="flex items-center gap-2">
                              <Check className="h-4 w-4 text-green-500" />
                              <span className="font-medium">Decoded Successfully</span>
                              <Badge variant="secondary">{autoDecodeResult.data.totalSteps} layers</Badge>
                            </div>
                            <div className="text-xs space-y-1">
                              <p><strong>Original:</strong> {autoDecodeResult.data.original?.substring(0, 50)}...</p>
                              <p><strong>Decoded:</strong></p>
                              <pre className="bg-background p-2 rounded text-xs overflow-x-auto whitespace-pre-wrap">
                                {autoDecodeResult.data.decoded}
                              </pre>
                            </div>
                            {autoDecodeResult.data.steps?.length > 0 && (
                              <div className="pt-2 border-t">
                                <p className="text-xs font-medium mb-1">Decoding Steps:</p>
                                {autoDecodeResult.data.steps.map((step: any, i: number) => (
                                  <div key={i} className="flex items-center gap-2 text-xs py-1">
                                    <ChevronRight className="h-3 w-3" />
                                    <Badge variant="outline" className="text-xs">{step.method}</Badge>
                                    <span className="text-muted-foreground">Step {step.step + 1}</span>
                                  </div>
                                ))}
                              </div>
                            )}
                          </>
                        ) : (
                          <div className="flex items-center gap-2 text-destructive">
                            <AlertTriangle className="h-4 w-4" />
                            <span>{autoDecodeResult.error || 'Decoding failed'}</span>
                          </div>
                        )}
                      </div>
                    </ScrollArea>
                  )}
                </CardContent>
              </Card>

              {/* Encoding Chain Builder */}
              <Card className="xl:col-span-2">
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Layers className="h-5 w-5" />
                    Multi-Level Encoding Chain Builder
                  </CardTitle>
                  <CardDescription>
                    Build complex encoding chains by combining multiple methods
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="space-y-2">
                    <Label>Original Input</Label>
                    <Textarea
                      value={chainInput}
                      onChange={(e) => setChainInput(e.target.value)}
                      placeholder="Enter the original payload..."
                      className="font-mono text-sm min-h-[80px]"
                    />
                  </div>

                  <div className="space-y-2">
                    <Label>Encoding Chain ({chainSteps.length} steps)</Label>
                    <div className="flex flex-wrap gap-2 p-3 bg-muted/50 rounded-lg min-h-[60px]">
                      {chainSteps.length === 0 ? (
                        <p className="text-sm text-muted-foreground">Click buttons below to add encoding steps...</p>
                      ) : (
                        chainSteps.map((step, i) => (
                          <div key={step.id} className="flex items-center gap-1">
                            <Badge variant="secondary" className="gap-1">
                              {i + 1}. {step.method.toUpperCase()}
                            </Badge>
                            {i < chainSteps.length - 1 && <ChevronRight className="h-3 w-3 text-muted-foreground" />}
                          </div>
                        ))
                      )}
                    </div>
                  </div>

                  <div className="flex flex-wrap gap-2">
                    <Button size="sm" variant="outline" onClick={() => addChainStep('base64')}>
                      + Base64
                    </Button>
                    <Button size="sm" variant="outline" onClick={() => addChainStep('hex')}>
                      + Hex
                    </Button>
                    <Button size="sm" variant="outline" onClick={() => addChainStep('xor')}>
                      + XOR
                    </Button>
                    <Button size="sm" variant="outline" onClick={() => addChainStep('rot13')}>
                      + ROT13
                    </Button>
                    <Button size="sm" variant="outline" onClick={() => addChainStep('gzip')}>
                      + Gzip
                    </Button>
                    <Button size="sm" variant="outline" onClick={() => addChainStep('reverse')}>
                      + Reverse
                    </Button>
                    <Button size="sm" variant="outline" onClick={() => addChainStep('url-encode')}>
                      + URL
                    </Button>
                    <Button
                      size="sm"
                      variant="destructive"
                      onClick={() => setChainSteps([])}
                      disabled={chainSteps.length === 0}
                    >
                      Clear
                    </Button>
                    <Button
                      size="sm"
                      onClick={executeChain}
                      disabled={chainLoading || !chainInput || chainSteps.length === 0}
                      className="ml-auto"
                    >
                      {chainLoading ? <RefreshCw className="h-4 w-4 mr-2 animate-spin" /> : <Layers className="h-4 w-4 mr-2" />}
                      Execute Chain
                    </Button>
                  </div>

                  {chainOutput && (
                    <div className="space-y-2">
                      <Label>Final Output</Label>
                      <Textarea
                        value={chainOutput}
                        readOnly
                        className="font-mono text-sm min-h-[80px] bg-muted"
                      />
                    </div>
                  )}
                </CardContent>
              </Card>
            </div>
          </TabsContent>

          {/* Evasion Tab */}
          <TabsContent value="evasion" className="space-y-4">
            <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
              {/* Polymorphic Generator */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Target className="h-5 w-5" />
                    Polymorphic Code Generator
                  </CardTitle>
                  <CardDescription>
                    Generate unique variants that evade signature-based detection
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="space-y-2">
                    <Label>Template Code</Label>
                    <Textarea
                      value={evasionTemplate}
                      onChange={(e) => setEvasionTemplate(e.target.value)}
                      placeholder="Enter template code..."
                      className="font-mono text-sm min-h-[150px]"
                    />
                  </div>

                  <div className="flex items-center gap-4">
                    <div className="space-y-1">
                      <Label className="text-xs">Variants</Label>
                      <Input
                        type="number"
                        min="1"
                        max="10"
                        value={evasionVariants}
                        onChange={(e) => setEvasionVariants(parseInt(e.target.value) || 3)}
                        className="w-20"
                      />
                    </div>

                    <Button
                      onClick={handlePolymorphic}
                      disabled={evasionLoading || !evasionTemplate}
                      className="ml-auto"
                    >
                      {evasionLoading ? (
                        <><RefreshCw className="h-4 w-4 mr-2 animate-spin" />Generating...</>
                      ) : (
                        <><Zap className="h-4 w-4 mr-2" />Generate Variants</>
                      )}
                    </Button>
                  </div>

                  {evasionResult && evasionResult.success && (
                    <ScrollArea className="max-h-[300px]">
                      <div className="space-y-3">
                        <p className="text-sm font-medium">{evasionResult.data.variants.length} variants generated</p>
                        {evasionResult.data.variants.map((variant: any, i: number) => (
                          <div key={i} className="p-3 bg-muted/50 rounded-lg">
                            <div className="flex items-center gap-2 mb-2">
                              <Badge variant="outline">Variant #{variant.id}</Badge>
                            </div>
                            <pre className="text-xs font-mono bg-background p-2 rounded overflow-x-auto whitespace-pre-wrap">
                              {variant.code.substring(0, 500)}{variant.code.length > 500 ? '...' : ''}
                            </pre>
                          </div>
                        ))}
                      </div>
                    </ScrollArea>
                  )}

                  {evasionResult && !evasionResult.success && (
                    <div className="p-3 bg-destructive/10 rounded-lg text-destructive text-sm">
                      <AlertTriangle className="h-4 w-4 inline mr-2" />
                      {evasionResult.error}
                    </div>
                  )}
                </CardContent>
              </Card>

              {/* Quick Actions */}
              <div className="space-y-4">
                <Card>
                  <CardHeader>
                    <CardTitle className="text-lg">Quick Evasion Tools</CardTitle>
                  </CardHeader>
                  <CardContent className="space-y-3">
                    <Button variant="outline" className="w-full justify-start gap-2" onClick={async () => {
                      const res = await directFetch('/api/evasion/timestamp', { method: 'POST' });
                      const result = await res.json();
                      alert(JSON.stringify(result.data.randomSelection, null, 2));
                    }}>
                      <Hash className="h-4 w-4" />
                      Randomize Timestamp
                    </Button>
                    <Button variant="outline" className="w-full justify-start gap-2" onClick={async () => {
                      const testStr = "test data for hash evasion";
                      const res = await directFetch('/api/evasion/hash-evasion', { 
                        method: 'POST', 
                        body: JSON.stringify({ data: testStr }) 
                      });
                      const result = await res.json();
                      alert(`Generated ${result.data.variations.length} variations with different hashes`);
                    }}>
                      <Binary className="h-4 w-4" />
                      Evade Hash Computation
                    </Button>
                    <Button variant="outline" className="w-full justify-start gap-2" onClick={async () => {
                      const res = await directFetch('/api/evasion/metamorphic', {
                        method: 'POST',
                        body: JSON.stringify({ template: 'x=1; y=2;', generations: 3 })
                      });
                      const result = await res.json();
                      alert(`Generated ${result.data.generations.length} metamorphic generations`);
                    }}>
                      <Activity className="h-4 w-4" />
                      Metamorphic Engine
                    </Button>
                  </CardContent>
                </Card>

                <Card>
                  <CardHeader>
                    <CardTitle className="text-lg">Available Techniques</CardTitle>
                  </CardHeader>
                  <CardContent>
                    <div className="grid grid-cols-2 gap-2">
                      {[
                        { name: 'Variable Mutation', icon: '🔄' },
                        { name: 'Instruction Reordering', icon: '🔀' },
                        { name: 'Dead Code Insertion', icon: '💀' },
                        { name: 'NOP Sled Addition', icon: '⏭️' },
                        { name: 'Equivalent Substitution', icon: '🔣' },
                        { name: 'Code Expansion/Shrinking', icon: '📐' }
                      ].map((tech) => (
                        <div key={tech.name} className="flex items-center gap-2 p-2 bg-muted/50 rounded text-sm">
                          <span>{tech.icon}</span>
                          <span>{tech.name}</span>
                        </div>
                      ))}
                    </div>
                  </CardContent>
                </Card>
              </div>
            </div>
          </TabsContent>

          {/* Analysis Tab */}
          <TabsContent value="analysis" className="space-y-4">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <BarChart3 className="h-5 w-5" />
                  Code Analysis Toolkit
                </CardTitle>
                <CardDescription>
                  Analyze entropy, extract strings, match patterns, and rate deobfuscation difficulty
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2">
                  <Label>Input Data / Code</Label>
                  <Textarea
                    value={analysisInput}
                    onChange={(e) => setAnalysisInput(e.target.value)}
                    placeholder="Paste code or data to analyze..."
                    className="font-mono text-sm min-h-[150px]"
                  />
                </div>

                <Button
                  onClick={runAnalysis}
                  disabled={analysisLoading || !analysisInput}
                >
                  {analysisLoading ? (
                    <><RefreshCw className="h-4 w-4 mr-2 animate-spin" />Analyzing...</>
                  ) : (
                    <><BarChart3 className="h-4 w-4 mr-2" />Run Full Analysis</>
                  )}
                </Button>

                {analysisInput && (
                  <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
                    {/* Entropy Result */}
                    {entropyResult?.success && (
                      <Card>
                        <CardHeader className="pb-2">
                          <CardTitle className="text-sm flex items-center gap-2">
                            <Activity className="h-4 w-4" />
                            Entropy
                          </CardTitle>
                        </CardHeader>
                        <CardContent>
                          <div className={`text-3xl font-bold ${getEntropyColor(entropyResult.data.entropy)}`}>
                            {entropyResult.data.entropy.toFixed(2)}
                          </div>
                          <p className="text-xs text-muted-foreground mt-1">
                            {entropyResult.data.interpretation}
                          </p>
                          <Progress 
                            value={(entropyResult.data.entropy / 8) * 100} 
                            className="mt-2 h-2" 
                          />
                        </CardContent>
                      </Card>
                    )}

                    {/* Strings Result */}
                    {stringsResult?.success && (
                      <Card>
                        <CardHeader className="pb-2">
                          <CardTitle className="text-sm flex items-center gap-2">
                            <Hash className="h-4 w-4" />
                            Strings
                          </CardTitle>
                        </CardHeader>
                        <CardContent>
                          <div className="text-3xl font-bold">
                            {stringsResult.data.totalStrings}
                          </div>
                          <p className="text-xs text-muted-foreground mt-1">
                            {stringsResult.data.summary.ascii} ASCII, {stringsResult.data.summary.base64Candidates} B64 candidates
                          </p>
                        </CardContent>
                      </Card>
                    )}

                    {/* Signature Result */}
                    {signatureResult?.success && (
                      <Card>
                        <CardHeader className="pb-2">
                          <CardTitle className="text-sm flex items-center gap-2">
                            <Shield className="h-4 w-4" />
                            Signatures
                          </CardTitle>
                        </CardHeader>
                        <CardContent>
                          <div className="text-3xl font-bold">
                            {signatureResult.data.matchedPatterns}
                          </div>
                          <p className="text-xs text-muted-foreground mt-1">
                            Severity: <span className={`font-medium ${
                              signatureResult.data.severity.level === 'high' ? 'text-red-500' :
                              signatureResult.data.severity.level === 'medium' ? 'text-yellow-500' : 'text-green-500'
                            }`}>{signatureResult.data.severity.level}</span>
                          </p>
                        </CardContent>
                      </Card>
                    )}

                    {/* Difficulty Result */}
                    {difficultyResult?.success && (
                      <Card>
                        <CardHeader className="pb-2">
                          <CardTitle className="text-sm flex items-center gap-2">
                            <Lock className="h-4 w-4" />
                            Difficulty
                          </CardTitle>
                        </CardHeader>
                        <CardContent>
                          <div className="flex items-center gap-2">
                            <span className="text-2xl font-bold">{difficultyResult.data.overallRating}</span>
                            {getDifficultyBadge(difficultyResult.data.overallRating.toLowerCase())}
                          </div>
                          <p className="text-xs text-muted-foreground mt-1">
                            Est. time: {difficultyResult.data.estimatedTime}
                          </p>
                          <Progress 
                            value={difficultyResult.data.difficultyPercentage} 
                            className="mt-2 h-2" 
                          />
                        </CardContent>
                      </Card>
                    )}
                  </div>
                )}

                {/* Detailed Results */}
                {(entropyResult || stringsResult || signatureResult || difficultyResult) && (
                  <Tabs defaultValue="entropy-detail" className="mt-4">
                    <TabsList>
                      <TabsTrigger value="entropy-detail">Entropy Details</TabsTrigger>
                      <TabsTrigger value="strings-detail">Extracted Strings</TabsTrigger>
                      <TabsTrigger value="signatures-detail">Pattern Matches</TabsTrigger>
                      <TabsTrigger value="difficulty-detail">Difficulty Factors</TabsTrigger>
                    </TabsList>

                    <TabsContent value="entropy-detail">
                      {entropyResult?.data && (
                        <Card>
                          <CardContent className="pt-4">
                            <div className="space-y-3">
                              <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm">
                                <div><span className="text-muted-foreground">Data Size:</span> {entropyResult.data.dataSize} bytes</div>
                                <div><span className="text-muted-foreground">Unique Chars:</span> {entropyResult.data.uniqueChars}</div>
                                <div><span className="text-muted-foreground">Max Possible:</span> {entropyResult.data.maxPossibleEntropy?.toFixed(2)}</div>
                                <div><span className="text-muted-foreground">Severity:</span> {entropyResult.data.severity}</div>
                              </div>
                              
                              <div>
                                <p className="text-sm font-medium mb-2">Character Distribution (Top 10)</p>
                                <div className="grid grid-cols-2 md:grid-cols-5 gap-2">
                                  {entropyResult.data.charDistribution?.slice(0, 10).map((char: any, i: number) => (
                                    <div key={i} className="flex items-center gap-2 text-xs p-2 bg-muted/50 rounded">
                                      <code className="font-mono">{char.char}</code>
                                      <span className="text-muted-foreground">{char.percentage}</span>
                                    </div>
                                  ))}
                                </div>
                              </div>
                            </div>
                          </CardContent>
                        </Card>
                      )}
                    </TabsContent>

                    <TabsContent value="strings-detail">
                      {stringsResult?.data && (
                        <Card>
                          <CardContent className="pt-4">
                            <ScrollArea className="max-h-[400px]">
                              <div className="space-y-2">
                                {stringsResult.data.strings?.map((str: any, i: number) => (
                                  <div key={i} className="flex items-start gap-2 p-2 bg-muted/30 rounded text-sm">
                                    <Badge variant="outline" className="shrink-0">{str.type}</Badge>
                                    <code className="font-mono break-all">{str.value.substring(0, 100)}{str.value.length > 100 ? '...' : ''}</code>
                                    <span className="text-muted-foreground shrink-0">@{str.offset}</span>
                                  </div>
                                ))}
                              </div>
                            </ScrollArea>
                          </CardContent>
                        </Card>
                      )}
                    </TabsContent>

                    <TabsContent value="signatures-detail">
                      {signatureResult?.data && (
                        <Card>
                          <CardContent className="pt-4">
                            <ScrollArea className="max-h-[400px]">
                              <div className="space-y-3">
                                {signatureResult.data.matches?.map((match: any, i: number) => (
                                  <div key={i} className="p-3 bg-muted/50 rounded-lg">
                                    <div className="flex items-center justify-between mb-2">
                                      <span className="font-medium text-sm">{match.patternName}</span>
                                      <Badge variant="secondary">{match.count} matches</Badge>
                                    </div>
                                    <p className="text-xs text-muted-foreground mb-2">{match.description}</p>
                                    <div className="space-y-1">
                                      {match.matches.slice(0, 3).map((m: any, j: number) => (
                                        <code key={j} className="block text-xs font-mono bg-background p-1 rounded truncate">
                                          {m.value}
                                        </code>
                                      ))}
                                      {match.count > 3 && (
                                        <p className="text-xs text-muted-foreground">...and {match.count - 3} more</p>
                                      )}
                                    </div>
                                  </div>
                                ))}
                              </div>
                            </ScrollArea>
                          </CardContent>
                        </Card>
                      )}
                    </TabsContent>

                    <TabsContent value="difficulty-detail">
                      {difficultyResult?.data && (
                        <Card>
                          <CardContent className="pt-4">
                            <div className="space-y-4">
                              <div className="grid grid-cols-2 gap-4 text-sm">
                                <div><span className="text-muted-foreground">Total Score:</span> {difficultyResult.data.summary.totalScore}/{difficultyResult.data.summary.maxPossible}</div>
                                <div><span className="text-muted-foreground">Active Techniques:</span> {difficultyResult.data.summary.techniqueCount}</div>
                              </div>
                              
                              <div>
                                <p className="text-sm font-medium mb-2">Factors Breakdown</p>
                                <div className="space-y-2">
                                  {difficultyResult.data.factors.map((factor: any, i: number) => (
                                    <div key={i} className="flex items-center gap-3 p-2 bg-muted/30 rounded">
                                      <span className="text-sm w-40 truncate">{factor.factor}</span>
                                      <Progress value={(factor.score / factor.maxScore) * 100} className="flex-1 h-2" />
                                      <span className="text-xs text-muted-foreground w-16 text-right">{factor.score}/{factor.maxScore}</span>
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
                )}
              </CardContent>
            </Card>

            {/* Technique Library */}
            <Card>
              <CardHeader>
                <div className="flex items-center justify-between">
                  <CardTitle className="flex items-center gap-2">
                    <BookIcon className="h-5 w-5" />
                    Technique Library
                  </CardTitle>
                  <Button variant="outline" size="sm" onClick={loadTechniques}>
                    <RefreshCw className="h-4 w-4 mr-2" />
                    Reload
                  </Button>
                </div>
                <CardDescription>
                  Browse available obfuscation and encoding techniques
                </CardDescription>
              </CardHeader>
              <CardContent>
                <div className="flex gap-2 mb-4 flex-wrap">
                  {['all', 'JavaScript', 'PowerShell', 'Python', 'Bash', 'Encoding', 'Evasion'].map(cat => (
                    <Button
                      key={cat}
                      size="sm"
                      variant={selectedCategory === cat ? 'default' : 'outline'}
                      onClick={() => { setSelectedCategory(cat); loadTechniques(); }}
                    >
                      {cat}
                    </Button>
                  ))}
                </div>

                {techniquesLoaded ? (
                  <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
                    {techniques.map((tech: any) => (
                      <div key={tech.id} className="p-3 border rounded-lg hover:bg-muted/50 transition-colors">
                        <div className="flex items-start justify-between mb-2">
                          <h4 className="font-medium text-sm">{tech.name}</h4>
                          {getDifficultyBadge(tech.difficulty)}
                        </div>
                        <p className="text-xs text-muted-foreground mb-2">{tech.description}</p>
                        <div className="flex items-center gap-2">
                          <Badge variant="outline" className="text-xs">{tech.category}</Badge>
                          <Badge 
                            variant="outline" 
                            className={`text-xs ${
                              tech.detectability === 'low' ? 'border-green-300 text-green-700' :
                              tech.detectability === 'medium' ? 'border-yellow-300 text-yellow-700' :
                              tech.detectability === 'high' ? 'border-orange-300 text-orange-700' :
                              'border-red-300 text-red-700'
                            }`}
                          >
                            Detect: {tech.detectability}
                          </Badge>
                        </div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="text-center py-8 text-muted-foreground">
                    Click "Reload" to load technique library
                  </div>
                )}
              </CardContent>
            </Card>
          </TabsContent>
        </Tabs>
      </div>
    </div>
  );
}

// Book icon component
function BookIcon(props: React.SVGProps<SVGSVGElement>) {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}>
      <path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"></path>
      <path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"></path>
    </svg>
  );
}
