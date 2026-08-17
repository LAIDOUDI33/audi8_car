'use client';

import React, { useState, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Badge } from '@/components/ui/badge';
import { Separator } from '@/components/ui/separator';
import { ScrollArea } from '@/components/ui/scroll-area';
import { 
  Zap, 
  Shield, 
  Bug, 
  Search, 
  Lock, 
  FileCode, 
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Clock,
  Target,
  Network,
  Database,
  Code,
  Terminal,
  BookOpen,
  Activity,
  ArrowRight,
  Play,
  Copy,
  Download,
  RefreshCw
} from 'lucide-react';

// Types
interface Finding {
  id: string;
  type: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  description: string;
  location?: string;
  evidence?: string;
  remediation?: string;
}

interface RaceResult {
  success: boolean;
  vulnerable: boolean;
  confidence: number;
  findings: Finding[];
  recommendations: string[];
  timestamp: string;
  executionTimeMs: number;
}

interface VulnerabilityPattern {
  id: string;
  name: string;
  category: string;
  severity: string;
  description: string;
  pattern?: string;
  example?: string;
  mitigation?: string;
}

interface CaseStudy {
  id: string;
  title: string;
  year: number;
  cve: string | null;
  severity: string;
  category: string;
  description: string;
  impact: string;
  rootCause: string;
  fix: string;
  lessonsLearned: string[];
}

// Severity badge component
function SeverityBadge({ severity }: { severity: string }) {
  const colors: Record<string, string> = {
    critical: 'bg-red-500 text-white',
    high: 'bg-orange-500 text-white',
    medium: 'bg-yellow-500 text-black',
    low: 'bg-blue-500 text-white',
    info: 'bg-gray-500 text-white'
  };
  
  return (
    <Badge className={`${colors[severity] || colors.info} text-xs`}>
      {severity.toUpperCase()}
    </Badge>
  );
}

// Main Dashboard Component
export default function RaceConditionDashboard() {
  const [activeTab, setActiveTab] = useState('toctou');
  
  // TOCTOU State
  const [toctouConfig, setToctouConfig] = useState({
    targetUrl: '',
    checkOperation: '',
    useOperation: '',
    delayBetweenOps: '0',
    concurrentRequests: '10'
  });
  const [toctouResult, setToctouResult] = useState<RaceResult | null>(null);
  const [toctouLoading, setToctouLoading] = useState(false);

  // Web Race State
  const [webRaceConfig, setWebRaceConfig] = useState({
    targetEndpoint: '',
    method: 'POST',
    body: '{}',
    concurrentRequests: '50',
    csrfToken: ''
  });
  const [webRaceResult, setWebRaceResult] = useState<RaceResult | null>(null);
  const [webRaceLoading, setWebRaceLoading] = useState(false);

  // Concurrent Test State
  const [concurrentEndpoints, setConcurrentEndpoints] = useState([{ url: '', method: 'GET', body: '' }]);
  const [concurrencyLevel, setConcurrencyLevel] = useState('20');
  const [concurrentResult, setConcurrentResult] = useState<any>(null);
  const [concurrentLoading, setConcurrentLoading] = useState(false);

  // Exploit Generation State
  const [exploitConfig, setExploitConfig] = useState({
    vulnerabilityType: 'toctou',
    targetLanguage: 'python',
    targetSystem: '',
    complexity: 'intermediate'
  });
  const [exploitCode, setExploitCode] = useState('');
  const [exploitLoading, setExploitLoading] = useState(false);

  // Static Analysis State
  const [analysisCode, setAnalysisCode] = useState('');
  const [analysisLanguage, setAnalysisLanguage] = useState('javascript');
  const [analysisResult, setAnalysisResult] = useState<RaceResult | null>(null);
  const [analysisLoading, setAnalysisLoading] = useState(false);

  // Pattern Library State
  const [patterns, setPatterns] = useState<VulnerabilityPattern[]>([]);
  const [patternCategory, setPatternCategory] = useState('all');
  const [patternsLoading, setPatternsLoading] = useState(false);

  // Case Studies State
  const [caseStudies, setCaseStudies] = useState<CaseStudy[]>([]);
  const [caseStudyCategory, setCaseStudyCategory] = useState('all');
  const [casesLoading, setCasesLoading] = useState(false);

  // Mitigation State
  const [mitigationConfig, setMitigationConfig] = useState({
    vulnerabilityType: 'web-race',
    context: 'web-application'
  });
  const [mitigationResult, setMitigationResult] = useState<any>(null);
  const [mitigationLoading, setMitigationLoading] = useState(false);

  // API call helper
  const apiCall = async (endpoint: string, data: any) => {
    const response = await fetch(`/api/race-condition${endpoint}?XTransformPort=3137`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data)
    });
    return response.json();
  };

  const apiGet = async (endpoint: string) => {
    const response = await fetch(`/api/race-condition${endpoint}?XTransformPort=3137`);
    return response.json();
  };

  // TOCTOU Fuzzer Handler
  const handleTOCTOUFuzz = async () => {
    setToctouLoading(true);
    try {
      const result = await apiCall('/fuzz/toctou', toctouConfig);
      setToctouResult(result);
    } catch (error) {
      console.error('TOCTOU fuzz error:', error);
    }
    setToctouLoading(false);
  };

  // Web Race Tester Handler
  const handleWebRaceTest = async () => {
    setWebRaceLoading(true);
    try {
      const config = {
        ...webRaceConfig,
        concurrentRequests: parseInt(webRaceConfig.concurrentRequests),
        body: JSON.parse(webRaceConfig.body || '{}')
      };
      const result = await apiCall('/fuzz/web-race', config);
      setWebRaceResult(result);
    } catch (error) {
      console.error('Web race test error:', error);
    }
    setWebRaceLoading(false);
  };

  // Concurrent Request Tester Handler
  const handleConcurrentTest = async () => {
    setConcurrentLoading(true);
    try {
      const result = await apiCall('/fuzz/concurrent', {
        endpoints: concurrentEndpoints.filter(e => e.url),
        concurrencyLevel: parseInt(concurrencyLevel),
        timingStrategy: 'simultaneous' as const
      });
      setConcurrentResult(result);
    } catch (error) {
      console.error('Concurrent test error:', error);
    }
    setConcurrentLoading(false);
  };

  // Exploit Generator Handler
  const handleGenerateExploit = async () => {
    setExploitLoading(true);
    try {
      const result = await apiCall('/exploit/generate', exploitConfig);
      setExploitCode(result.exploitCode);
    } catch (error) {
      console.error('Exploit generation error:', error);
    }
    setExploitLoading(false);
  };

  // Static Analysis Handler
  const handleStaticAnalysis = async () => {
    setAnalysisLoading(true);
    try {
      const result = await apiCall('/detect/static-analysis', {
        codeContent: analysisCode,
        language: analysisLanguage,
        analysisDepth: 'standard'
      });
      setAnalysisResult(result);
    } catch (error) {
      console.error('Static analysis error:', error);
    }
    setAnalysisLoading(false);
  };

  // Load Patterns Handler
  const loadPatterns = async () => {
    setPatternsLoading(true);
    try {
      const params = patternCategory !== 'all' ? `?category=${patternCategory}` : '';
      const result = await apiGet(`/patterns/vulnerability${params}`);
      setPatterns(result.patterns || []);
    } catch (error) {
      console.error('Load patterns error:', error);
    }
    setPatternsLoading(false);
  };

  // Load Case Studies Handler
  const loadCaseStudies = async () => {
    setCasesLoading(true);
    try {
      const params = caseStudyCategory !== 'all' ? `?category=${caseStudyCategory}` : '';
      const result = await apiGet(`/cases/studies${params}`);
      setCaseStudies(result.cases || []);
    } catch (error) {
      console.error('Load case studies error:', error);
    }
    setCasesLoading(false);
  };

  // Mitigation Config Handler
  const handleGetMitigation = async () => {
    setMitigationLoading(true);
    try {
      const result = await apiCall('/mitigate/configure', mitigationConfig);
      setMitigationResult(result);
    } catch (error) {
      console.error('Get mitigation error:', error);
    }
    setMitigationLoading(false);
  };

  // Add endpoint for concurrent testing
  const addEndpoint = () => {
    setConcurrentEndpoints([...concurrentEndpoints, { url: '', method: 'GET', body: '' }]);
  };

  const updateEndpoint = (index: number, field: string, value: string) => {
    const updated = [...concurrentEndpoints];
    updated[index] = { ...updated[index], [field]: value };
    setConcurrentEndpoints(updated);
  };

  // Copy to clipboard
  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
  };

  // Load initial data
  React.useEffect(() => {
    loadPatterns();
    loadCaseStudies();
  }, []);

  return (
    <div className="container mx-auto p-4 space-y-6">
      {/* Header */}
      <div className="flex items-center gap-4">
        <div className="p-3 bg-gradient-to-br from-purple-600 to-pink-600 rounded-xl">
          <Zap className="h-8 w-8 text-white" />
        </div>
        <div>
          <h1 className="text-3xl font-bold">Race Condition Fuzzer</h1>
          <p className="text-muted-foreground">TOCTOU & Concurrency Vulnerability Testing Tool</p>
        </div>
        <div className="ml-auto">
          <Badge variant="outline" className="text-sm">
            Port 3137
          </Badge>
        </div>
      </div>

      {/* Main Tabs */}
      <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-4">
        <TabsList className="grid w-full grid-cols-6 lg:grid-cols-6">
          <TabsTrigger value="toctou" className="text-xs sm:text-sm">
            <FileCode className="h-4 w-4 mr-1 hidden sm:inline" />
            TOCTOU
          </TabsTrigger>
          <TabsTrigger value="web-races" className="text-xs sm:text-sm">
            <Network className="h-4 w-4 mr-1 hidden sm:inline" />
            Web Races
          </TabsTrigger>
          <TabsTrigger value="fuzzing" className="text-xs sm:text-sm">
            <Activity className="h-4 w-4 mr-1 hidden sm:inline" />
            Fuzzing
          </TabsTrigger>
          <TabsTrigger value="exploitation" className="text-xs sm:text-sm">
            <Bug className="h-4 w-4 mr-1 hidden sm:inline" />
            Exploitation
          </TabsTrigger>
          <TabsTrigger value="detection" className="text-xs sm:text-sm">
            <Search className="h-4 w-4 mr-1 hidden sm:inline" />
            Detection
          </TabsTrigger>
          <TabsTrigger value="mitigation" className="text-xs sm:text-sm">
            <Shield className="h-4 w-4 mr-1 hidden sm:inline" />
            Mitigation
          </TabsTrigger>
        </TabsList>

        {/* ==================== TOCTOU Tab ==================== */}
        <TabsContent value="toctou" className="space-y-4">
          <div className="grid gap-6 md:grid-cols-2">
            {/* Configuration */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <FileCode className="h-5 w-5 text-purple-500" />
                  TOCTOU Configuration
                </CardTitle>
                <CardDescription>
                  Configure Time-of-Check-Time-of-Use vulnerability testing
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2">
                  <Label htmlFor="targetUrl">Target URL (Optional)</Label>
                  <Input
                    id="targetUrl"
                    placeholder="http://target.com/api"
                    value={toctouConfig.targetUrl}
                    onChange={(e) => setToctouConfig({ ...toctouConfig, targetUrl: e.target.value })}
                  />
                </div>
                
                <div className="space-y-2">
                  <Label htmlFor="checkOperation">Check Operation</Label>
                  <Textarea
                    id="checkOperation"
                    placeholder="access(file, R_OK)"
                    value={toctouConfig.checkOperation}
                    onChange={(e) => setToctouConfig({ ...toctouConfig, checkOperation: e.target.value })}
                    rows={3}
                  />
                </div>

                <div className="space-y-2">
                  <Label htmlFor="useOperation">Use Operation</Label>
                  <Textarea
                    id="useOperation"
                    placeholder="open(file, O_RDONLY)"
                    value={toctouConfig.useOperation}
                    onChange={(e) => setToctouConfig({ ...toctouConfig, useOperation: e.target.value })}
                    rows={3}
                  />
                </div>

                <div className="grid grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <Label>Delay (ms)</Label>
                    <Input
                      type="number"
                      placeholder="0"
                      value={toctouConfig.delayBetweenOps}
                      onChange={(e) => setToctouConfig({ ...toctouConfig, delayBetweenOps: e.target.value })}
                    />
                  </div>
                  <div className="space-y-2">
                    <Label>Concurrent Requests</Label>
                    <Input
                      type="number"
                      placeholder="10"
                      value={toctouConfig.concurrentRequests}
                      onChange={(e) => setToctouConfig({ ...toctouConfig, concurrentRequests: e.target.value })}
                    />
                  </div>
                </div>

                <Button 
                  onClick={handleTOCTOUFuzz} 
                  disabled={toctouLoading}
                  className="w-full"
                >
                  {toctouLoading ? (
                    <>
                      <RefreshCw className="mr-2 h-4 w-4 animate-spin" />
                      Fuzzing...
                    </>
                  ) : (
                    <>
                      <Play className="mr-2 h-4 w-4" />
                      Start TOCTOU Fuzzing
                    </>
                  )}
                </Button>
              </CardContent>
            </Card>

            {/* Results */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Target className="h-5 w-5 text-green-500" />
                  Analysis Results
                </CardTitle>
              </CardHeader>
              <CardContent>
                {toctouResult ? (
                  <ScrollArea className="max-h-[500px]">
                    <div className="space-y-4">
                      {/* Summary */}
                      <div className="grid grid-cols-2 gap-4 p-4 bg-muted rounded-lg">
                        <div className="text-center">
                          <p className="text-2xl font-bold">{toctouResult.vulnerable ? 'VULNERABLE' : 'SAFE'}</p>
                          <p className="text-sm text-muted-foreground">Status</p>
                        </div>
                        <div className="text-center">
                          <p className="text-2xl font-bold">{Math.round(toctouResult.confidence * 100)}%</p>
                          <p className="text-sm text-muted-foreground">Confidence</p>
                        </div>
                      </div>

                      {/* Findings */}
                      <div className="space-y-2">
                        <h4 className="font-semibold">Findings</h4>
                        {toctouResult.findings.map((finding) => (
                          <div key={finding.id} className="p-3 border rounded-lg space-y-2">
                            <div className="flex items-center justify-between">
                              <span className="font-medium">{finding.type}</span>
                              <SeverityBadge severity={finding.severity} />
                            </div>
                            <p className="text-sm text-muted-foreground">{finding.description}</p>
                            {finding.location && (
                              <p className="text-xs font-mono bg-background p-2 rounded">
                                Location: {finding.location}
                              </p>
                            )}
                            {finding.remediation && (
                              <p className="text-xs text-green-600 dark:text-green-400">
                                💡 {finding.remediation}
                              </p>
                            )}
                          </div>
                        ))}
                      </div>

                      {/* Recommendations */}
                      {toctouResult.recommendations.length > 0 && (
                        <div className="space-y-2">
                          <h4 className="font-semibold">Recommendations</h4>
                          <ul className="list-disc list-inside space-y-1 text-sm">
                            {toctouResult.recommendations.map((rec, i) => (
                              <li key={i}>{rec}</li>
                            ))}
                          </ul>
                        </div>
                      )}
                    </div>
                  </ScrollArea>
                ) : (
                  <div className="flex flex-col items-center justify-center py-12 text-muted-foreground">
                    <FileCode className="h-12 w-12 mb-4 opacity-50" />
                    <p>Configure and run TOCTOU analysis</p>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>

          {/* TOCTOU Info Cards */}
          <div className="grid gap-4 md:grid-cols-3">
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-sm flex items-center gap-2">
                  <AlertTriangle className="h-4 w-4 text-yellow-500" />
                  Common Patterns
                </CardTitle>
              </CardHeader>
              <CardContent className="text-sm space-y-2">
                <p><code className="bg-muted px-1 rounded">access()</code> before <code className="bg-muted px-1 rounded">open()</code></p>
                <p><code className="bg-muted px-1 rounded">exists()</code> before write</p>
                <p><code className="bg-muted px-1 rounded">stat()</code> before file op</p>
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-sm flex items-center gap-2">
                  <Clock className="h-4 w-4 text-blue-500" />
                  Race Window
                </CardTitle>
              </CardHeader>
              <CardContent className="text-sm">
                <p>The time between check and use creates an opportunity for attackers to change the state of the resource being checked.</p>
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-sm flex items-center gap-2">
                  <Shield className="h-4 w-4 text-green-500" />
                  Mitigation
                </CardTitle>
              </CardHeader>
              <CardContent className="text-sm space-y-2">
                <p>• Use atomic operations</p>
                <p>• Combine check & use</p>
                <p>• Validate after open</p>
                <p>• Use file descriptors</p>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* ==================== Web Races Tab ==================== */}
        <TabsContent value="web-races" className="space-y-4">
          <div className="grid gap-6 md:grid-cols-2">
            {/* Configuration */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Network className="h-5 w-5 text-blue-500" />
                  Web Race Condition Tester
                </CardTitle>
                <CardDescription>
                  Test web applications for race conditions in business logic
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2">
                  <Label htmlFor="webTarget">Target Endpoint</Label>
                  <Input
                    id="webTarget"
                    placeholder="/api/redeem-coupon"
                    value={webRaceConfig.targetEndpoint}
                    onChange={(e) => setWebRaceConfig({ ...webRaceConfig, targetEndpoint: e.target.value })}
                  />
                </div>

                <div className="grid grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <Label>HTTP Method</Label>
                    <Select 
                      value={webRaceConfig.method} 
                      onValueChange={(v) => setWebRaceConfig({ ...webRaceConfig, method: v })}
                    >
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="GET">GET</SelectItem>
                        <SelectItem value="POST">POST</SelectItem>
                        <SelectItem value="PUT">PUT</SelectItem>
                        <SelectItem value="DELETE">DELETE</SelectItem>
                        <SelectItem value="PATCH">PATCH</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="space-y-2">
                    <Label>Concurrent Requests</Label>
                    <Input
                      type="number"
                      placeholder="50"
                      value={webRaceConfig.concurrentRequests}
                      onChange={(e) => setWebRaceConfig({ ...webRaceConfig, concurrentRequests: e.target.value })}
                    />
                  </div>
                </div>

                <div className="space-y-2">
                  <Label htmlFor="requestBody">Request Body (JSON)</Label>
                  <Textarea
                    id="requestBody"
                    placeholder='{"coupon_code": "PROMO2024"}'
                    value={webRaceConfig.body}
                    onChange={(e) => setWebRaceConfig({ ...webRaceConfig, body: e.target.value })}
                    rows={4}
                  />
                </div>

                <div className="space-y-2">
                  <Label htmlFor="csrfToken">CSRF Token (Optional)</Label>
                  <Input
                    id="csrfToken"
                    placeholder="Paste CSRF token here"
                    value={webRaceConfig.csrfToken}
                    onChange={(e) => setWebRaceConfig({ ...webRaceConfig, csrfToken: e.target.value })}
                  />
                </div>

                <Button 
                  onClick={handleWebRaceTest} 
                  disabled={webRaceLoading}
                  className="w-full"
                >
                  {webRaceLoading ? (
                    <>
                      <RefreshCw className="mr-2 h-4 w-4 animate-spin" />
                      Testing...
                    </>
                  ) : (
                    <>
                      <Play className="mr-2 h-4 w-4" />
                      Launch Race Test
                    </>
                  )}
                </Button>
              </CardContent>
            </Card>

            {/* Results */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Activity className="h-5 w-5 text-orange-500" />
                  Race Test Results
                </CardTitle>
              </CardHeader>
              <CardContent>
                {webRaceResult ? (
                  <ScrollArea className="max-h-[500px]">
                    <div className="space-y-4">
                      <div className={`p-4 rounded-lg ${webRaceResult.vulnerable ? 'bg-red-50 dark:bg-red-950 border border-red-200 dark:border-red-800' : 'bg-green-50 dark:bg-green-950 border border-green-200 dark:border-green-800'}`}>
                        <div className="flex items-center gap-2">
                          {webRaceResult.vulnerable ? (
                            <XCircle className="h-5 w-5 text-red-500" />
                          ) : (
                            <CheckCircle2 className="h-5 w-5 text-green-500" />
                          )}
                          <span className="font-semibold">
                            {webRaceResult.vulnerable ? 'RACE CONDITION DETECTED' : 'No Race Conditions Found'}
                          </span>
                        </div>
                        <p className="text-sm mt-1 opacity-80">
                          Confidence: {Math.round(webRaceResult.confidence * 100)}%
                        </p>
                      </div>

                      <div className="space-y-2">
                        <h4 className="font-semibold">Findings ({webRaceResult.findings.length})</h4>
                        {webRaceResult.findings.map((finding) => (
                          <div key={finding.id} className="p-3 border rounded-lg">
                            <div className="flex items-center justify-between mb-1">
                              <span className="font-medium text-sm">{finding.type}</span>
                              <SeverityBadge severity={finding.severity} />
                            </div>
                            <p className="text-sm text-muted-foreground">{finding.description}</p>
                          </div>
                        ))}
                      </div>
                    </div>
                  </ScrollArea>
                ) : (
                  <div className="flex flex-col items-center justify-center py-12 text-muted-foreground">
                    <Network className="h-12 w-12 mb-4 opacity-50" />
                    <p>Configure endpoint and run race test</p>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>

          {/* Web Race Scenarios */}
          <Card>
            <CardHeader>
              <CardTitle className="text-lg">Common Web Race Scenarios</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
                {[
                  { title: 'Coupon Double-Spend', icon: '🎫', desc: 'Redeem same coupon multiple times', severity: 'critical' },
                  { title: 'Vote Manipulation', icon: '🗳️', desc: 'Submit multiple votes concurrently', severity: 'high' },
                  { title: 'Balance Race', icon: '💰', desc: 'Overdraft via parallel withdrawals', severity: 'critical' },
                  { title: 'Account Takeover', icon: '🔐', desc: 'Session fixation during login race', severity: 'high' },
                  { title: 'Inventory Bypass', icon: '📦', desc: 'Purchase out-of-stock items', severity: 'high' },
                  { title: 'Rate Limit Bypass', icon: '⚡', desc: 'Exceed rate limits via racing', severity: 'medium' },
                ].map((scenario, idx) => (
                  <div key={idx} className="p-4 border rounded-lg hover:bg-muted/50 transition-colors">
                    <div className="flex items-center gap-2 mb-2">
                      <span className="text-2xl">{scenario.icon}</span>
                      <span className="font-medium">{scenario.title}</span>
                    </div>
                    <p className="text-sm text-muted-foreground mb-2">{scenario.desc}</p>
                    <SeverityBadge severity={scenario.severity} />
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* ==================== Fuzzing Tab ==================== */}
        <TabsContent value="fuzzing" className="space-y-4">
          <div className="grid gap-6 md:grid-cols-2">
            {/* Concurrent Request Simulator */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Activity className="h-5 w-5 text-indigo-500" />
                  Parallel Request Simulator
                </CardTitle>
                <CardDescription>
                  Send multiple requests simultaneously to test concurrency handling
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2">
                  <Label>Concurrency Level</Label>
                  <Input
                    type="number"
                    placeholder="20"
                    value={concurrencyLevel}
                    onChange={(e) => setConcurrencyLevel(e.target.value)}
                  />
                </div>

                <Separator />

                <div className="space-y-3">
                  <Label>Endpoints to Test</Label>
                  {concurrentEndpoints.map((ep, idx) => (
                    <div key={idx} className="flex gap-2 items-start">
                      <Select 
                        value={ep.method} 
                        onValueChange={(v) => updateEndpoint(idx, 'method', v)}
                      >
                        <SelectTrigger className="w-24">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="GET">GET</SelectItem>
                          <SelectItem value="POST">POST</SelectItem>
                          <SelectItem value="PUT">PUT</SelectItem>
                          <SelectItem value="DELETE">DELETE</SelectItem>
                        </SelectContent>
                      </Select>
                      <Input
                        placeholder="/api/endpoint"
                        value={ep.url}
                        onChange={(e) => updateEndpoint(idx, 'url', e.target.value)}
                        className="flex-1"
                      />
                    </div>
                  ))}
                  
                  <Button variant="outline" size="sm" onClick={addEndpoint} className="w-full">
                    + Add Endpoint
                  </Button>
                </div>

                <Button 
                  onClick={handleConcurrentTest} 
                  disabled={concurrentLoading}
                  className="w-full"
                >
                  {concurrentLoading ? (
                    <>
                      <RefreshCw className="mr-2 h-4 w-4 animate-spin" />
                      Running...
                    </>
                  ) : (
                    <>
                      <Play className="mr-2 h-4 w-4" />
                      Run Concurrent Test
                    </>
                  )}
                </Button>
              </CardContent>
            </Card>

            {/* Concurrent Results */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Terminal className="h-5 w-5 text-green-500" />
                  Test Results
                </CardTitle>
              </CardHeader>
              <CardContent>
                {concurrentResult ? (
                  <ScrollArea className="max-h-[500px]">
                    <div className="space-y-4">
                      {/* Summary Stats */}
                      <div className="grid grid-cols-2 gap-3">
                        <div className="p-3 bg-muted rounded-lg text-center">
                          <p className="text-2xl font-bold">{concurrentResult.summary?.totalRequests || 0}</p>
                          <p className="text-xs text-muted-foreground">Total Requests</p>
                        </div>
                        <div className="p-3 bg-muted rounded-lg text-center">
                          <p className="text-2xl font-bold text-green-600">{concurrentResult.summary?.successful || 0}</p>
                          <p className="text-xs text-muted-foreground">Successful</p>
                        </div>
                        <div className="p-3 bg-muted rounded-lg text-center">
                          <p className="text-2xl font-bold text-red-600">{concurrentResult.summary?.raceConditionsDetected || 0}</p>
                          <p className="text-xs text-muted-foreground">Race Conditions</p>
                        </div>
                        <div className="p-3 bg-muted rounded-lg text-center">
                          <p className="text-2xl font-bold">{concurrentResult.summary?.averageResponseTime || 0}ms</p>
                          <p className="text-xs text-muted-foreground">Avg Response</p>
                        </div>
                      </div>

                      {/* Status Distribution */}
                      {concurrentResult.summary?.statusDistribution && (
                        <div className="space-y-2">
                          <h4 className="font-semibold text-sm">Status Distribution</h4>
                          <div className="flex gap-2 flex-wrap">
                            {Object.entries(concurrentResult.summary.statusDistribution).map(([code, count]) => (
                              <Badge key={code} variant={code.startsWith('2') ? 'default' : 'destructive'}>
                                {code}: {count as number}
                              </Badge>
                            ))}
                          </div>
                        </div>
                      )}

                      {/* Findings */}
                      {concurrentResult.findings?.length > 0 && (
                        <div className="space-y-2">
                          <h4 className="font-semibold text-sm">Findings</h4>
                          {concurrentResult.findings.map((f: any, i: number) => (
                            <div key={i} className="p-2 bg-destructive/10 border border-destructive/20 rounded text-sm">
                              {f.description}
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  </ScrollArea>
                ) : (
                  <div className="flex flex-col items-center justify-center py-12 text-muted-foreground">
                    <Activity className="h-12 w-12 mb-4 opacity-50" />
                    <p>Run concurrent request test to see results</p>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* ==================== Exploitation Tab ==================== */}
        <TabsContent value="exploitation" className="space-y-4">
          <div className="grid gap-6 md:grid-cols-2">
            {/* Exploit Generator */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Bug className="h-5 w-5 text-red-500" />
                  Exploit Code Generator
                </CardTitle>
                <CardDescription>
                  Generate proof-of-concept exploit code for authorized testing
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2">
                  <Label>Vulnerability Type</Label>
                  <Select 
                    value={exploitConfig.vulnerabilityType} 
                    onValueChange={(v) => setExploitConfig({ ...exploitConfig, vulnerabilityType: v })}
                  >
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="toctou">TOCTOU (File Operations)</SelectItem>
                      <SelectItem value="web-race">Web Race Condition</SelectItem>
                      <SelectItem value="check-then-act">Check-Then-Act Pattern</SelectItem>
                      <SelectItem value="double-fetch">Double-Fetch Vulnerability</SelectItem>
                      <SelectItem value="signal-race">Signal Handler Race</SelectItem>
                      <SelectItem value="thread-safety">Thread Safety Issue</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                <div className="grid grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <Label>Language</Label>
                    <Select 
                      value={exploitConfig.targetLanguage} 
                      onValueChange={(v) => setExploitConfig({ ...exploitConfig, targetLanguage: v })}
                    >
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="python">Python</SelectItem>
                        <SelectItem value="javascript">JavaScript/Node.js</SelectItem>
                        <SelectItem value="java">Java</SelectItem>
                        <SelectItem value="c">C</SelectItem>
                        <SelectItem value="cpp">C++</SelectItem>
                        <SelectItem value="go">Go</SelectItem>
                        <SelectItem value="rust">Rust</SelectItem>
                        <SelectItem value="bash">Bash</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="space-y-2">
                    <Label>Complexity</Label>
                    <Select 
                      value={exploitConfig.complexity} 
                      onValueChange={(v) => setExploitConfig({ ...exploitConfig, complexity: v })}
                    >
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="basic">Basic</SelectItem>
                        <SelectItem value="intermediate">Intermediate</SelectItem>
                        <SelectItem value="advanced">Advanced</SelectItem>
                        <SelectItem value="expert">Expert</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>

                <div className="space-y-2">
                  <Label htmlFor="targetSystem">Target System (Optional)</Label>
                  <Input
                    id="targetSystem"
                    placeholder="http://target.com or /path/to/file"
                    value={exploitConfig.targetSystem}
                    onChange={(e) => setExploitConfig({ ...exploitConfig, targetSystem: e.target.value })}
                  />
                </div>

                <Button 
                  onClick={handleGenerateExploit} 
                  disabled={exploitLoading}
                  className="w-full"
                >
                  {exploitLoading ? (
                    <>
                      <RefreshCw className="mr-2 h-4 w-4 animate-spin" />
                      Generating...
                    </>
                  ) : (
                    <>
                      <Code className="mr-2 h-4 w-4" />
                      Generate Exploit Code
                    </>
                  )}
                </Button>
              </CardContent>
            </Card>

            {/* Generated Code */}
            <Card>
              <CardHeader>
                <div className="flex items-center justify-between">
                  <CardTitle className="flex items-center gap-2">
                    <Terminal className="h-5 w-5 text-green-500" />
                    Generated Exploit
                  </CardTitle>
                  {exploitCode && (
                    <div className="flex gap-2">
                      <Button variant="outline" size="sm" onClick={() => copyToClipboard(exploitCode)}>
                        <Copy className="h-4 w-4" />
                      </Button>
                    </div>
                  )}
                </div>
              </CardHeader>
              <CardContent>
                {exploitCode ? (
                  <ScrollArea className="max-h-[500px]">
                    <pre className="p-4 bg-black text-green-400 rounded-lg text-sm overflow-x-auto font-mono">
                      {exploitCode}
                    </pre>
                  </ScrollArea>
                ) : (
                  <div className="flex flex-col items-center justify-center py-12 text-muted-foreground">
                    <Code className="h-12 w-12 mb-4 opacity-50" />
                    <p>Select options and generate exploit code</p>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>

          {/* Warning Banner */}
          <Card className="border-yellow-200 bg-yellow-50 dark:bg-yellow-950 dark:border-yellow-800">
            <CardContent className="pt-6">
              <div className="flex gap-3">
                <AlertTriangle className="h-6 w-6 text-yellow-600 shrink-0 mt-0.5" />
                <div>
                  <h4 className="font-semibold text-yellow-800 dark:text-yellow-200">Authorized Use Only</h4>
                  <p className="text-sm text-yellow-700 dark:text-yellow-300 mt-1">
                    This tool generates exploit code for security testing purposes only. Only use this against systems you own or have explicit written authorization to test. Unauthorized access to computer systems is illegal.
                  </p>
                </div>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* ==================== Detection Tab ==================== */}
        <TabsContent value="detection" className="space-y-4">
          <div className="grid gap-6 md:grid-cols-2">
            {/* Static Analyzer */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Search className="h-5 w-5 text-cyan-500" />
                  Static Code Analysis
                </CardTitle>
                <CardDescription>
                  Analyze source code for race condition patterns
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2">
                  <Label>Language</Label>
                  <Select 
                    value={analysisLanguage} 
                    onValueChange={setAnalysisLanguage}
                  >
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="javascript">JavaScript/TypeScript</SelectItem>
                      <SelectItem value="python">Python</SelectItem>
                      <SelectItem value="java">Java</SelectItem>
                      <SelectItem value="c">C/C++</SelectItem>
                      <SelectItem value="go">Go</SelectItem>
                      <SelectItem value="rust">Rust</SelectItem>
                      <SelectItem value="php">PHP</SelectItem>
                      <SelectItem value="ruby">Ruby</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                <div className="space-y-2">
                  <Label htmlFor="sourceCode">Source Code</Label>
                  <Textarea
                    id="sourceCode"
                    placeholder="Paste your source code here for analysis..."
                    value={analysisCode}
                    onChange={(e) => setAnalysisCode(e.target.value)}
                    rows={12}
                    className="font-mono text-sm"
                  />
                </div>

                <Button 
                  onClick={handleStaticAnalysis} 
                  disabled={analysisLoading || !analysisCode}
                  className="w-full"
                >
                  {analysisLoading ? (
                    <>
                      <RefreshCw className="mr-2 h-4 w-4 animate-spin" />
                      Analyzing...
                    </>
                  ) : (
                    <>
                      <Search className="mr-2 h-4 w-4" />
                      Analyze Code
                    </>
                  )}
                </Button>
              </CardContent>
            </Card>

            {/* Analysis Results */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <FileCode className="h-5 w-5 text-purple-500" />
                  Analysis Results
                </CardTitle>
              </CardHeader>
              <CardContent>
                {analysisResult ? (
                  <ScrollArea className="max-h-[500px]">
                    <div className="space-y-4">
                      {/* Summary */}
                      <div className={`p-4 rounded-lg ${analysisResult.vulnerable ? 'bg-red-50 dark:bg-red-950' : 'bg-green-50 dark:bg-green-950'}`}>
                        <div className="flex items-center gap-2 mb-2">
                          {analysisResult.vulnerable ? (
                            <XCircle className="h-5 w-5 text-red-500" />
                          ) : (
                            <CheckCircle2 className="h-5 w-5 text-green-500" />
                          )}
                          <span className="font-semibold">
                            {analysisResult.vulnerable ? 'Potential Issues Detected' : 'No Critical Issues'}
                          </span>
                        </div>
                        <p className="text-sm opacity-80">
                          Confidence: {Math.round(analysisResult.confidence * 100)}% | 
                          {analysisResult.findings.length} findings
                        </p>
                      </div>

                      {/* Findings List */}
                      <div className="space-y-3">
                        {analysisResult.findings.map((finding) => (
                          <div key={finding.id} className="border rounded-lg overflow-hidden">
                            <div className="flex items-center justify-between p-3 bg-muted/50">
                              <span className="font-medium text-sm">{finding.type}</span>
                              <SeverityBadge severity={finding.severity} />
                            </div>
                            <div className="p-3 space-y-2">
                              <p className="text-sm">{finding.description}</p>
                              {finding.location && (
                                <p className="text-xs font-mono text-muted-foreground">
                                  📍 {finding.location}
                                </p>
                              )}
                              {finding.evidence && (
                                <pre className="text-xs bg-background p-2 rounded overflow-x-auto max-h-24">
                                  {finding.evidence}
                                </pre>
                              )}
                              {finding.remediation && (
                                <p className="text-xs text-green-600 dark:text-green-400 p-2 bg-green-50 dark:bg-green-950 rounded">
                                  ✅ {finding.remediation}
                                </p>
                              )}
                            </div>
                          </div>
                        ))}
                      </div>

                      {/* Recommendations */}
                      {analysisResult.recommendations.length > 0 && (
                        <div className="space-y-2">
                          <h4 className="font-semibold text-sm">Recommendations</h4>
                          <ul className="space-y-1">
                            {analysisResult.recommendations.map((rec, i) => (
                              <li key={i} className="text-sm flex gap-2">
                                <ArrowRight className="h-4 w-4 text-muted-foreground shrink-0 mt-0.5" />
                                {rec}
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}
                    </div>
                  </ScrollArea>
                ) : (
                  <div className="flex flex-col items-center justify-center py-12 text-muted-foreground">
                    <Search className="h-12 w-12 mb-4 opacity-50" />
                    <p>Paste code and run static analysis</p>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>

          {/* Pattern Library Section */}
          <Card>
            <CardHeader>
              <div className="flex items-center justify-between">
                <CardTitle className="flex items-center gap-2">
                  <BookOpen className="h-5 w-5 text-amber-500" />
                  Vulnerability Pattern Library
                </CardTitle>
                <div className="flex gap-2">
                  <Select value={patternCategory} onValueChange={setPatternCategory}>
                    <SelectTrigger className="w-40">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All Categories</SelectItem>
                      <SelectItem value="toctou">TOCTOU</SelectItem>
                      <SelectItem value="webRace">Web Races</SelectItem>
                      <SelectItem value="threadSafety">Thread Safety</SelectItem>
                      <SelectItem value="signalRace">Signal Races</SelectItem>
                    </SelectContent>
                  </Select>
                  <Button variant="outline" size="sm" onClick={loadPatterns} disabled={patternsLoading}>
                    <RefreshCw className={`h-4 w-4 ${patternsLoading ? 'animate-spin' : ''}`} />
                  </Button>
                </div>
              </div>
            </CardHeader>
            <CardContent>
              {patterns.length > 0 ? (
                <div className="grid gap-4 md:grid-cols-2">
                  {patterns.map((pattern) => (
                    <div key={pattern.id} className="p-4 border rounded-lg space-y-3">
                      <div className="flex items-start justify-between">
                        <div>
                          <h4 className="font-semibold">{pattern.name}</h4>
                          <p className="text-xs text-muted-foreground">{pattern.category} • {pattern.id}</p>
                        </div>
                        <SeverityBadge severity={pattern.severity} />
                      </div>
                      <p className="text-sm">{pattern.description}</p>
                      {pattern.example && (
                        <details className="group">
                          <summary className="text-xs cursor-pointer text-muted-foreground hover:text-foreground">
                            View Example ▸
                          </summary>
                          <pre className="mt-2 p-2 bg-muted rounded text-xs overflow-x-auto">
                            {pattern.example}
                          </pre>
                        </details>
                      )}
                      {pattern.mitigation && (
                        <p className="text-xs text-green-600 dark:text-green-400 p-2 bg-green-50 dark:bg-green-950 rounded">
                          💡 {pattern.mitigation}
                        </p>
                      )}
                    </div>
                  ))}
                </div>
              ) : (
                <div className="text-center py-8 text-muted-foreground">
                  Click refresh to load patterns
                </div>
              )}
            </CardContent>
          </Card>

          {/* Case Studies */}
          <Card>
            <CardHeader>
              <div className="flex items-center justify-between">
                <CardTitle className="flex items-center gap-2">
                  <Database className="h-5 w-5 text-teal-500" />
                  Real-World Case Studies
                </CardTitle>
                <div className="flex gap-2">
                  <Select value={caseStudyCategory} onValueChange={setCaseStudyCategory}>
                    <SelectTrigger className="w-40">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All Categories</SelectItem>
                      <SelectItem value="TOCTOU">TOCTOU</SelectItem>
                      <SelectItem value="Web Race">Web Race</SelectItem>
                      <SelectItem value="Kernel Race">Kernel Race</SelectItem>
                    </SelectContent>
                  </Select>
                  <Button variant="outline" size="sm" onClick={loadCaseStudies} disabled={casesLoading}>
                    <RefreshCw className={`h-4 w-4 ${casesLoading ? 'animate-spin' : ''}`} />
                  </Button>
                </div>
              </div>
            </CardHeader>
            <CardContent>
              {caseStudies.length > 0 ? (
                <div className="space-y-4">
                  {caseStudies.map((study) => (
                    <div key={study.id} className="p-4 border rounded-lg space-y-3">
                      <div className="flex items-start justify-between gap-4">
                        <div>
                          <h4 className="font-semibold">{study.title}</h4>
                          <div className="flex items-center gap-2 mt-1">
                            <Badge variant="outline">{study.year}</Badge>
                            {study.cve && <Badge variant="secondary">{study.cve}</Badge>}
                            <Badge>{study.category}</Badge>
                          </div>
                        </div>
                        <SeverityBadge severity={study.severity} />
                      </div>
                      
                      <p className="text-sm">{study.description}</p>
                      
                      <div className="grid gap-4 md:grid-cols-2 text-sm">
                        <div>
                          <p className="font-medium text-red-600 dark:text-red-400">Impact</p>
                          <p className="text-muted-foreground">{study.impact}</p>
                        </div>
                        <div>
                          <p className="font-medium text-orange-600 dark:text-orange-400">Root Cause</p>
                          <p className="text-muted-foreground">{study.rootCause}</p>
                        </div>
                      </div>
                      
                      <details className="group">
                        <summary className="text-sm cursor-pointer text-muted-foreground hover:text-foreground">
                          Lessons Learned & Fix Details ▸
                        </summary>
                        <div className="mt-3 space-y-3 pt-3 border-t">
                          <div>
                            <p className="font-medium text-green-600 dark:text-green-400 text-sm">Fix Applied</p>
                            <p className="text-sm">{study.fix}</p>
                          </div>
                          <div>
                            <p className="font-medium text-sm">Key Lessons</p>
                            <ul className="list-disc list-inside text-sm space-y-1">
                              {study.lessonsLearned.map((lesson, i) => (
                                <li key={i}>{lesson}</li>
                              ))}
                            </ul>
                          </div>
                        </div>
                      </details>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="text-center py-8 text-muted-foreground">
                  Click refresh to load case studies
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* ==================== Mitigation Tab ==================== */}
        <TabsContent value="mitigation" className="space-y-4">
          <div className="grid gap-6 md:grid-cols-2">
            {/* Mitigation Configuration */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Lock className="h-5 w-5 text-emerald-500" />
                  Mitigation Configuration
                </CardTitle>
                <CardDescription>
                  Get tailored mitigation strategies for your context
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2">
                  <Label>Vulnerability Type</Label>
                  <Select 
                    value={mitigationConfig.vulnerabilityType} 
                    onValueChange={(v) => setMitigationConfig({ ...mitigationConfig, vulnerabilityType: v })}
                  >
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="toctou">TOCTOU</SelectItem>
                      <SelectItem value="web-race">Web Race Condition</SelectItem>
                      <SelectItem value="check-then-act">Check-Then-Act</SelectItem>
                      <SelectItem value="double-fetch">Double-Fetch</SelectItem>
                      <SelectItem value="thread-safety">Thread Safety</SelectItem>
                      <SelectItem value="signal-race">Signal Race</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                <div className="space-y-2">
                  <Label>Context</Label>
                  <Select 
                    value={mitigationConfig.context} 
                    onValueChange={(v) => setMitigationConfig({ ...mitigationConfig, context: v })}
                  >
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="web-application">Web Application</SelectItem>
                      <SelectItem value="file-system">File System</SelectItem>
                      <SelectItem value="database">Database</SelectItem>
                      <SelectItem value="api">API Service</SelectItem>
                      <SelectItem value="operating-system">Operating System</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                <Button 
                  onClick={handleGetMitigation} 
                  disabled={mitigationLoading}
                  className="w-full"
                >
                  {mitigationLoading ? (
                    <>
                      <RefreshCw className="mr-2 h-4 w-4 animate-spin" />
                      Loading...
                    </>
                  ) : (
                    <>
                      <Shield className="mr-2 h-4 w-4" />
                      Get Mitigation Strategies
                    </>
                  )}
                </Button>
              </CardContent>
            </Card>

            {/* Mitigation Results */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <CheckCircle2 className="h-5 w-5 text-green-500" />
                  Recommended Strategies
                </CardTitle>
              </CardHeader>
              <CardContent>
                {mitigationResult ? (
                  <ScrollArea className="max-h-[500px]">
                    <div className="space-y-4">
                      {/* Recommended Approach */}
                      {mitigationResult.recommendedApproach && (
                        <div className="p-4 bg-green-50 dark:bg-green-950 border border-green-200 dark:border-green-800 rounded-lg">
                          <h4 className="font-semibold text-green-800 dark:text-green-200 mb-2">
                            {mitigationResult.recommendedApproach.primary}
                          </h4>
                          <p className="text-sm text-green-700 dark:text-green-300 mb-3">
                            {mitigationResult.recommendedApproach.description}
                          </p>
                          <ol className="list-decimal list-inside space-y-1 text-sm">
                            {mitigationResult.recommendedApproach.steps?.map((step: string, i: number) => (
                              <li key={i}>{step}</li>
                            ))}
                          </ol>
                        </div>
                      )}

                      {/* Strategy List */}
                      {mitigationResult.strategies?.map((strategy: any) => (
                        <details key={strategy.id} className="group border rounded-lg overflow-hidden">
                          <summary className={`p-4 cursor-pointer flex items-center justify-between ${strategy.applicable ? 'hover:bg-muted/50' : 'opacity-60'}`}>
                            <div className="flex items-center gap-2">
                              {strategy.applicable ? (
                                <CheckCircle2 className="h-4 w-4 text-green-500" />
                              ) : (
                                <XCircle className="h-4 w-4 text-gray-400" />
                              )}
                              <span className="font-medium">{strategy.name}</span>
                            </div>
                            <div className="flex items-center gap-2">
                              <Badge variant={strategy.priority >= 8 ? 'default' : 'secondary'}>
                                Priority: {strategy.priority}
                              </Badge>
                              {!strategy.applicable && (
                                <Badge variant="outline">Less Applicable</Badge>
                              )}
                            </div>
                          </summary>
                          
                          <div className="p-4 border-t space-y-3">
                            <p className="text-sm">{strategy.description}</p>
                            
                            <div>
                              <p className="font-medium text-sm mb-2">Techniques:</p>
                              <div className="space-y-2">
                                {strategy.techniques?.map((tech: any, i: number) => (
                                  <div key={i} className="p-2 bg-muted rounded text-sm">
                                    <p className="font-medium">{tech.technique}</p>
                                    <p className="text-xs text-muted-foreground">{tech.implementation}</p>
                                  </div>
                                ))}
                              </div>
                            </div>

                            {strategy.codeExamples?.javascript && (
                              <details className="group/code">
                                <summary className="text-sm cursor-pointer text-muted-foreground hover:text-foreground">
                                  JavaScript Example ▸
                                </summary>
                                <pre className="mt-2 p-3 bg-black text-green-400 rounded text-xs overflow-x-auto">
                                  {strategy.codeExamples.javascript}
                                </pre>
                              </details>
                            )}
                          </div>
                        </details>
                      ))}

                      {/* Quick Wins */}
                      {mitigationResult.quickWins && (
                        <div className="space-y-2">
                          <h4 className="font-semibold text-sm">Quick Wins</h4>
                          <ul className="space-y-1">
                            {mitigationResult.quickWins.map((win: string, i: number) => (
                              <li key={i} className="text-sm flex gap-2 items-start">
                                <ArrowRight className="h-4 w-4 text-green-500 shrink-0 mt-0.5" />
                                {win}
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}

                      {/* Compliance Mapping */}
                      {mitigationResult.complianceMapping && Object.keys(mitigationResult.complianceMapping).length > 0 && (
                        <div className="space-y-2">
                          <h4 className="font-semibold text-sm">Compliance Mapping</h4>
                          <div className="grid gap-2">
                            {Object.entries(mitigationResult.complianceMapping).map(([framework, mapping]: [string, any]) => (
                              <div key={framework} className="p-2 bg-muted rounded text-sm">
                                <p className="font-medium">{framework}</p>
                                <p className="text-xs text-muted-foreground">{mapping.control}</p>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>
                  </ScrollArea>
                ) : (
                  <div className="flex flex-col items-center justify-center py-12 text-muted-foreground">
                    <Shield className="h-12 w-12 mb-4 opacity-50" />
                    <p>Configure and get mitigation strategies</p>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>

          {/* Mitigation Overview Cards */}
          <div className="grid gap-4 md:grid-cols-5">
            {[
              { title: 'Atomic Ops', desc: 'Non-interruptible operations', icon: '⚛️', color: 'from-blue-500 to-cyan-500' },
              { title: 'Locking', desc: 'Mutexes & semaphores', icon: '🔒', color: 'from-purple-500 to-pink-500' },
              { title: 'Idempotent', desc: 'Safe retry patterns', icon: '🔄', color: 'from-green-500 to-emerald-500' },
              { title: 'Optimistic CC', desc: 'Version-based control', icon: '📊', color: 'from-orange-500 to-yellow-500' },
              { title: 'Transactions', desc: 'ACID guarantees', icon: '💾', color: 'from-red-500 to-rose-500' },
            ].map((item, idx) => (
              <Card key={idx} className="overflow-hidden">
                <div className={`h-2 bg-gradient-to-r ${item.color}`} />
                <CardContent className="pt-4 text-center">
                  <div className="text-3xl mb-2">{item.icon}</div>
                  <h4 className="font-semibold text-sm">{item.title}</h4>
                  <p className="text-xs text-muted-foreground">{item.desc}</p>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>
      </Tabs>
    </div>
  );
}
