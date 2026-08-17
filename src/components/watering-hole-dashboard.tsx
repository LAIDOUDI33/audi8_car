'use client';

import React, { useState, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Badge } from '@/components/ui/badge';
import { Textarea } from '@/components/ui/textarea';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Progress } from '@/components/ui/progress';
import { Separator } from '@/components/ui/separator';
import { ScrollArea } from '@/components/ui/scroll-area';
import {
  Droplets,
  Target,
  Shield,
  Bug,
  FileText,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Search,
  Play,
  Copy,
  Download,
  ExternalLink,
  Lock,
  Unlock,
  Globe,
  Server,
  Code,
  Eye,
  EyeOff,
  Zap,
  Network,
  Users,
  Clock,
  TrendingUp,
  TrendingDown,
  Activity,
  Fingerprint,
  Link2,
  Database,
  Cpu,
  HardDrive,
  Wifi,
  Radio,
  Key,
  Sword,
  Crosshair,
  AlertCircle,
  Info,
  ChevronRight,
  ChevronDown,
  RefreshCw,
  BarChart3,
  PieChart,
  LineChart
} from 'lucide-react';

// Types
interface AnalysisResult {
  analysisId: string;
  target: { url: string; domain: string };
  summary: {
    overallRiskScore: number;
    riskLevel: string;
    attackSurface: number;
    criticalFindings: number;
    recommendationsCount: number;
  };
  technologies: Array<{ name: string; category: string; version: string | null; confidence: number }>;
  vulnerabilities: Array<{ id: string; type: string; severity: string; recommendation: string }>;
  visitorProfile: Record<string, unknown>;
}

interface SimulationResult {
  simulationId: string;
  technique: string;
  status: string;
  executionSteps: Array<{ phase: string; status: string; duration: string; details: string }>;
  infectionEstimate: Record<string, string>;
  detectionLikelihood: Record<string, string>;
}

interface PayloadResult {
  payloadId: string;
  payloadType: string;
  payload: string;
  description: string;
  indicatorsOfCompromise: string[];
}

interface CaseStudy {
  id: string;
  title: string;
  aptGroup: string;
  year: number;
  targets: string[];
  technique: string;
  description: string;
  attackChain: string[];
  impact: string;
  lessonsLearned: string[];
  mitigationStrategies: string[];
}

// Main Component
export default function WateringHoleDashboard() {
  const [activeTab, setActiveTab] = useState('analysis');
  
  // State for Target Analysis
  const [targetUrl, setTargetUrl] = useState('');
  const [analyzing, setAnalyzing] = useState(false);
  const [analysisResult, setAnalysisResult] = useState<AnalysisResult | null>(null);
  
  // State for Attack Simulation
  const [simTargetUrl, setSimTargetUrl] = useState('');
  const [selectedTechnique, setSelectedTechnique] = useState('');
  const [simulating, setSimulating] = useState(false);
  const [simulationResult, setSimulationResult] = useState<SimulationResult | null>(null);
  
  // State for Payload Generator
  const [payloadType, setPayloadType] = useState('');
  const [payloadOptions, setPayloadOptions] = useState({});
  const [generatingPayload, setGeneratingPayload] = useState(false);
  const [payloadResult, setPayloadResult] = useState<PayloadResult | null>(null);
  const [showPayload, setShowPayload] = useState(true);
  
  // State for Cases
  const [caseSearch, setCaseSearch] = useState('');
  const [cases, setCases] = useState<CaseStudy[]>([]);
  const [selectedCase, setSelectedCase] = useState<CaseStudy | null>(null);
  
  // State for Detection
  const [integrityUrl, setIntegrityUrl] = useState('');
  const [checkingIntegrity, setCheckingIntegrity] = useState(false);
  const [integrityResult, setIntegrityResult] = useState<Record<string, unknown> | null>(null);
  
  // State for Vendor Assessment
  const [vendorName, setVendorName] = useState('');
  const [vendorDomain, setVendorDomain] = useState('');
  const [assessingVendor, setAssessingVendor] = useState(false);
  const [vendorResult, setVendorResult] = useState<Record<string, unknown> | null>(null);

  // API Call Helper
  const apiCall = async (endpoint: string, data?: Record<string, unknown>) => {
    try {
      const response = await fetch(`/api/watering-hole${endpoint}?XTransformPort=3125`, {
        method: data ? 'POST' : 'GET',
        headers: data ? { 'Content-Type': 'application/json' } : undefined,
        body: data ? JSON.stringify(data) : undefined,
      });
      return await response.json();
    } catch (error) {
      console.error('API call error:', error);
      return { error: 'Failed to connect to service' };
    }
  };

  // Analyze Target
  const handleAnalyze = useCallback(async () => {
    if (!targetUrl) return;
    setAnalyzing(true);
    const result = await apiCall('/analyze/target', { url: targetUrl, includeDeepScan: true });
    setAnalysisResult(result);
    setAnalyzing(false);
  }, [targetUrl]);

  // Simulate Compromise
  const handleSimulate = useCallback(async () => {
    if (!simTargetUrl || !selectedTechnique) return;
    setSimulating(true);
    const result = await apiCall('/simulate/compromise', {
      targetUrl: simTargetUrl,
      technique: selectedTechnique,
      options: { stealth: 'medium', injectionPoint: 'auto' }
    });
    setSimulationResult(result);
    setSimulating(false);
  }, [simTargetUrl, selectedTechnique]);

  // Generate Payload
  const handleGeneratePayload = useCallback(async () => {
    if (!payloadType) return;
    setGeneratingPayload(true);
    const result = await apiCall('/generate/payload', {
      type: payloadType,
      target: simTargetUrl || 'generic',
      options: { ...payloadOptions, obfuscate: false }
    });
    setPayloadResult(result);
    setGeneratingPayload(false);
  }, [payloadType, payloadOptions, simTargetUrl]);

  // Load Cases
  const loadCases = useCallback(async () => {
    const result = await apiCall(`/cases/studies?search=${caseSearch}`);
    setCases(result.cases || []);
  }, [caseSearch]);

  // Check Integrity
  const handleCheckIntegrity = useCallback(async () => {
    if (!integrityUrl) return;
    setCheckingIntegrity(true);
    const result = await apiCall('/detect/integrity', {
      url: integrityUrl,
      checkSri: true,
      externalResources: [
        { url: 'https://cdn.example.com/script.js', integrity: false },
        { url: 'https://analytics.example.com/tracker.js', integrity: true, expectedHash: 'sha256-abc123' }
      ]
    });
    setIntegrityResult(result);
    setCheckingIntegrity(false);
  }, [integrityUrl]);

  // Assess Vendor
  const handleAssessVendor = useCallback(async () => {
    if (!vendorName) return;
    setAssessingVendor(true);
    const result = await apiCall('/assess/vendor', {
      vendorName,
      vendorDomain,
      category: 'software',
      assessmentDepth: 'deep'
    });
    setVendorResult(result);
    setAssessingVendor(false);
  }, [vendorName, vendorDomain]);

  // Generate Report
  const handleGenerateReport = useCallback(async () => {
    const result = await apiCall('/reports/assessment', {
      targetType: 'website',
      targetUrl: targetUrl || simTargetUrl || 'example.com',
      scope: 'full',
      includeRecommendations: true
    });
    
    // Create downloadable report
    const blob = new Blob([JSON.stringify(result, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `watering-hole-assessment-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }, [targetUrl, simTargetUrl]);

  // Load cases on mount and search change
  React.useEffect(() => {
    loadCases();
  }, [loadCases]);

  const getSeverityColor = (severity: string) => {
    switch (severity?.toLowerCase()) {
      case 'critical': return 'bg-red-500 text-white';
      case 'high': return 'bg-orange-500 text-white';
      case 'medium': return 'bg-yellow-500 text-black';
      case 'low': return 'bg-green-500 text-white';
      default: return 'bg-gray-500 text-white';
    }
  };

  const getRiskColor = (score: number) => {
    if (score >= 70) return 'text-red-500';
    if (score >= 40) return 'text-yellow-500';
    return 'text-green-500';
  };

  return (
    <div className="min-h-screen bg-background p-4 md:p-6">
      {/* Header */}
      <div className="mb-6">
        <div className="flex items-center gap-3 mb-2">
          <div className="p-2 bg-primary/10 rounded-lg">
            <Droplets className="h-6 w-6 text-primary" />
          </div>
          <div>
            <h1 className="text-2xl font-bold">Watering Hole Attacker</h1>
            <p className="text-muted-foreground text-sm">Supply Chain Attack Simulation Platform</p>
          </div>
        </div>
      </div>

      <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-4">
        <TabsList className="grid w-full grid-cols-3 lg:grid-cols-6 gap-1">
          <TabsTrigger value="analysis" className="text-xs sm:text-sm">
            <Target className="h-4 w-4 mr-1" />
            <span className="hidden sm:inline">Target</span> Analysis
          </TabsTrigger>
          <TabsTrigger value="simulation" className="text-xs sm:text-sm">
            <Bug className="h-4 w-4 mr-1" />
            <span className="hidden sm:inline">Attack</span> Simulation
          </TabsTrigger>
          <TabsTrigger value="payload" className="text-xs sm:text-sm">
            <Code className="h-4 w-4 mr-1" />
            <span className="hidden sm:inline">Payload</span> Generator
          </TabsTrigger>
          <TabsTrigger value="cases" className="text-xs sm:text-sm">
            <FileText className="h-4 w-4 mr-1" />
            <span className="hidden sm:inline">Case</span> Studies
          </TabsTrigger>
          <TabsTrigger value="detection" className="text-xs sm:text-sm">
            <Shield className="h-4 w-4 mr-1" />
            <span className="hidden sm:inline">Detection</span>
          </TabsTrigger>
          <TabsTrigger value="reports" className="text-xs sm:text-sm">
            <BarChart3 className="h-4 w-4 mr-1" />
            <span className="hidden sm:inline">Reports</span>
          </TabsTrigger>
        </TabsList>

        {/* ==================== TARGET ANALYSIS TAB ==================== */}
        <TabsContent value="analysis" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            {/* Input Panel */}
            <Card className="lg:col-span-1">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Crosshair className="h-5 w-5" />
                  Target Input
                </CardTitle>
                <CardDescription>Enter website URL for analysis</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2">
                  <Label htmlFor="target-url">Target URL</Label>
                  <Input
                    id="target-url"
                    placeholder="https://example.com"
                    value={targetUrl}
                    onChange={(e) => setTargetUrl(e.target.value)}
                    onKeyDown={(e) => e.key === 'Enter' && handleAnalyze()}
                  />
                </div>
                
                <Button 
                  onClick={handleAnalyze} 
                  disabled={analyzing || !targetUrl}
                  className="w-full"
                >
                  {analyzing ? (
                    <>
                      <RefreshCw className="mr-2 h-4 w-4 animate-spin" />
                      Analyzing...
                    </>
                  ) : (
                    <>
                      <Search className="mr-2 h-4 w-4" />
                      Analyze Target
                    </>
                  )}
                </Button>

                <Separator />

                <div className="space-y-2">
                  <Label className="text-xs text-muted-foreground">Quick Targets</Label>
                  <div className="flex flex-wrap gap-1">
                    {['https://example.com', 'https://testphp.vulnweb.com', 'https://demo.testfire.net'].map(url => (
                      <Badge 
                        key={url} 
                        variant="outline" 
                        className="cursor-pointer hover:bg-primary/10 text-xs"
                        onClick={() => setTargetUrl(url)}
                      >
                        {url.replace('https://', '')}
                      </Badge>
                    ))}
                  </div>
                </div>
              </CardContent>
            </Card>

            {/* Results Panel */}
            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle className="flex items-center justify-between">
                  <span className="flex items-center gap-2">
                    <Activity className="h-5 w-5" />
                    Analysis Results
                  </span>
                  {analysisResult && (
                    <Badge variant={analysisResult.summary.riskLevel === 'High' ? 'destructive' : 'secondary'}>
                      Risk: {analysisResult.summary.riskLevel}
                    </Badge>
                  )}
                </CardTitle>
              </CardHeader>
              <CardContent>
                {!analysisResult ? (
                  <div className="flex flex-col items-center justify-center py-12 text-muted-foreground">
                    <Fingerprint className="h-12 w-12 mb-4 opacity-50" />
                    <p>Enter a target URL and click analyze to see results</p>
                  </div>
                ) : (
                  <ScrollArea className="max-h-[600px] pr-4">
                    <div className="space-y-4">
                      {/* Risk Score */}
                      <div className="p-4 border rounded-lg bg-card">
                        <div className="flex justify-between items-center mb-2">
                          <span className="font-medium">Overall Risk Score</span>
                          <span className={`text-2xl font-bold ${getRiskColor(analysisResult.summary.overallRiskScore)}`}>
                            {analysisResult.summary.overallRiskScore}/100
                          </span>
                        </div>
                        <Progress value={analysisResult.summary.overallRiskScore} className="h-2" />
                        <div className="grid grid-cols-4 gap-2 mt-4 text-center text-xs">
                          <div className="p-2 bg-muted rounded">
                            <div className="font-bold">{analysisResult.summary.attackSurface}</div>
                            <div className="text-muted-foreground">Attack Surface</div>
                          </div>
                          <div className="p-2 bg-muted rounded">
                            <div className="font-bold text-destructive">{analysisResult.summary.criticalFindings}</div>
                            <div className="text-muted-foreground">Critical Issues</div>
                          </div>
                          <div className="p-2 bg-muted rounded">
                            <div className="font-bold">{analysisResult.technologies.length}</div>
                            <div className="text-muted-foreground">Technologies</div>
                          </div>
                          <div className="p-2 bg-muted rounded">
                            <div className="font-bold">{analysisResult.vulnerabilities.length}</div>
                            <div className="text-muted-foreground">Vulnerabilities</div>
                          </div>
                        </div>
                      </div>

                      {/* Technologies Detected */}
                      <div className="p-4 border rounded-lg bg-card">
                        <h4 className="font-medium mb-3 flex items-center gap-2">
                          <Server className="h-4 w-4" />
                          Technology Stack
                        </h4>
                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                          {analysisResult.technologies.map((tech, i) => (
                            <div key={i} className="flex items-center justify-between p-2 bg-muted rounded text-sm">
                              <span className="font-medium">{tech.name}</span>
                              <div className="flex items-center gap-2">
                                <Badge variant="outline" className="text-xs">{tech.category}</Badge>
                                {tech.version && <span className="text-xs text-muted-foreground">{tech.version}</span>}
                              </div>
                            </div>
                          ))}
                        </div>
                      </div>

                      {/* Vulnerabilities */}
                      <div className="p-4 border rounded-lg bg-card">
                        <h4 className="font-medium mb-3 flex items-center gap-2">
                          <AlertTriangle className="h-4 w-4 text-yellow-500" />
                          Vulnerabilities Found
                        </h4>
                        <div className="space-y-2">
                          {analysisResult.vulnerabilities.map((vuln, i) => (
                            <div key={i} className="p-3 border rounded-lg">
                              <div className="flex items-start justify-between">
                                <div>
                                  <div className="font-medium text-sm">{vuln.type}</div>
                                  <div className="text-xs text-muted-foreground mt-1">{vuln.recommendation}</div>
                                </div>
                                <Badge className={getSeverityColor(vuln.severity)}>{vuln.severity}</Badge>
                              </div>
                            </div>
                          ))}
                        </div>
                      </div>

                      {/* Visitor Profile Summary */}
                      {analysisResult.visitorProfile && (
                        <div className="p-4 border rounded-lg bg-card">
                          <h4 className="font-medium mb-3 flex items-center gap-2">
                            <Users className="h-4 w-4" />
                            Visitor Profile (Estimated)
                          </h4>
                          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-sm">
                            <div>
                              <div className="text-muted-foreground text-xs">Daily Visitors</div>
                              <div className="font-bold">{(analysisResult.visitorProfile as any).estimatedDailyVisitors?.toLocaleString()}</div>
                            </div>
                            <div>
                              <div className="text-muted-foreground text-xs">Desktop</div>
                              <div className="font-bold">{(analysisResult.visitorProfile as any).deviceBreakdown?.desktop}%</div>
                            </div>
                            <div>
                              <div className="text-muted-foreground text-xs">Mobile</div>
                              <div className="font-bold">{(analysisResult.visitorProfile as any).deviceBreakdown?.mobile}%</div>
                            </div>
                            <div>
                              <div className="text-muted-foreground text-xs">Peak Hours</div>
                              <div className="font-bold text-xs">{Array.isArray((analysisResult.visitorProfile as any).peakHours) ? (analysisResult.visitorProfile as any).peakHours[0] : 'N/A'}</div>
                            </div>
                          </div>
                        </div>
                      )}
                    </div>
                  </ScrollArea>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* ==================== ATTACK SIMULATION TAB ==================== */}
        <TabsContent value="simulation" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            {/* Simulation Controls */}
            <Card className="lg:col-span-1">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Zap className="h-5 w-5" />
                  Simulation Setup
                </CardTitle>
                <CardDescription>Configure attack simulation parameters</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2">
                  <Label htmlFor="sim-target">Target URL</Label>
                  <Input
                    id="sim-target"
                    placeholder="https://target.com"
                    value={simTargetUrl}
                    onChange={(e) => setSimTargetUrl(e.target.value)}
                  />
                </div>

                <div className="space-y-2">
                  <Label>Attack Technique</Label>
                  <Select value={selectedTechnique} onValueChange={setSelectedTechnique}>
                    <SelectTrigger>
                      <SelectValue placeholder="Select technique..." />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="wh-001">Website Compromise</SelectItem>
                      <SelectItem value="wh-002">XSS Injection</SelectItem>
                      <SelectItem value="wh-003">Cryptojacking</SelectItem>
                      <SelectItem value="wh-004">Drive-by Download</SelectItem>
                      <SelectItem value="wh-005">Malicious Ad Injection</SelectItem>
                      <SelectItem value="wh-006">DNS Cache Poisoning</SelectItem>
                      <SelectItem value="wh-007">Supply Chain Attack</SelectItem>
                      <SelectItem value="wh-008">Third-Party Compromise</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                <Button 
                  onClick={handleSimulate} 
                  disabled={simulating || !simTargetUrl || !selectedTechnique}
                  className="w-full"
                  variant="destructive"
                >
                  {simulating ? (
                    <>
                      <RefreshCw className="mr-2 h-4 w-4 animate-spin" />
                      Simulating...
                    </>
                  ) : (
                    <>
                      <Play className="mr-2 h-4 w-4" />
                      Run Simulation
                    </>
                  )}
                </Button>

                <Separator />

                <div className="space-y-2">
                  <Label className="text-xs text-muted-foreground">Quick Scenarios</Label>
                  <div className="space-y-1">
                    {[
                      { name: 'Financial Site Attack', tech: 'wh-002', target: 'https://bank.example.com' },
                      { name: 'Tech Company Target', tech: 'wh-007', target: 'https://techcorp.example.com' },
                      { name: 'Government Portal', tech: 'wh-001', target: 'https://gov.example.com' }
                    ].map(s => (
                      <button
                        key={s.name}
                        className="w-full text-left p-2 text-xs bg-muted hover:bg-muted/80 rounded transition-colors"
                        onClick={() => {
                          setSimTargetUrl(s.target);
                          setSelectedTechnique(s.tech);
                        }}
                      >
                        <div className="font-medium">{s.name}</div>
                        <div className="text-muted-foreground truncate">{s.target}</div>
                      </button>
                    ))}
                  </div>
                </div>
              </CardContent>
            </Card>

            {/* Simulation Results */}
            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Sword className="h-5 w-5" />
                  Simulation Results
                </CardTitle>
              </CardHeader>
              <CardContent>
                {!simulationResult ? (
                  <div className="flex flex-col items-center justify-center py-12 text-muted-foreground">
                    <Bug className="h-12 w-12 mb-4 opacity-50" />
                    <p>Configure and run an attack simulation</p>
                  </div>
                ) : (
                  <ScrollArea className="max-h-[600px] pr-4">
                    <div className="space-y-4">
                      {/* Status Banner */}
                      <div className={`p-4 rounded-lg ${simulationResult.status === 'simulated-successful' ? 'bg-green-500/10 border border-green-500/20' : 'bg-red-500/10 border border-red-500/20'}`}>
                        <div className="flex items-center gap-2">
                          {simulationResult.status === 'simulated-successful' ? (
                            <CheckCircle2 className="h-5 w-5 text-green-500" />
                          ) : (
                            <XCircle className="h-5 w-5 text-red-500" />
                          )}
                          <span className="font-medium capitalize">{simulationResult.status.replace(/-/g, ' ')}</span>
                        </div>
                      </div>

                      {/* Execution Steps */}
                      <div className="p-4 border rounded-lg bg-card">
                        <h4 className="font-medium mb-3 flex items-center gap-2">
                          <Clock className="h-4 w-4" />
                          Execution Timeline
                        </h4>
                        <div className="space-y-3">
                          {simulationResult.executionSteps.map((step, i) => (
                            <div key={i} className="flex items-start gap-3">
                              <div className={`w-8 h-8 rounded-full flex items-center justify-center text-xs font-bold ${step.status === 'completed' ? 'bg-green-500/20 text-green-600' : 'bg-gray-200 text-gray-600'}`}>
                                {step.status === 'completed' ? <CheckCircle2 className="h-4 w-4" /> : i + 1}
                              </div>
                              <div className="flex-1 pb-3 border-b last:border-0">
                                <div className="flex items-center justify-between">
                                  <span className="font-medium text-sm capitalize">{step.phase.replace(/-/g, ' ')}</span>
                                  <Badge variant="outline" className="text-xs">{step.duration}</Badge>
                                </div>
                                <p className="text-xs text-muted-foreground mt-1">{step.details}</p>
                              </div>
                            </div>
                          ))}
                        </div>
                      </div>

                      {/* Infection Estimate */}
                      <div className="p-4 border rounded-lg bg-card">
                        <h4 className="font-medium mb-3 flex items-center gap-2">
                          <TrendingUp className="h-4 w-4" />
                          Infection Estimates
                        </h4>
                        <div className="grid grid-cols-2 gap-3">
                          {(Object.entries(simulationResult.infectionEstimate) as [string, string][]).map(([key, value]) => (
                            <div key={key} className="p-3 bg-muted rounded">
                              <div className="text-xs text-muted-foreground capitalize">{key.replace(/([A-Z])/g, ' $1')}</div>
                              <div className="font-bold text-lg">{value}</div>
                            </div>
                          ))}
                        </div>
                      </div>

                      {/* Detection Likelihood */}
                      <div className="p-4 border rounded-lg bg-card">
                        <h4 className="font-medium mb-3 flex items-center gap-2">
                          <Eye className="h-4 w-4" />
                          Detection Likelihood
                        </h4>
                        <div className="space-y-2">
                          {(Object.entries(simulationResult.detectionLikelihood) as [string, string][]).map(([key, value]) => (
                            <div key={key} className="flex items-center justify-between">
                              <span className="text-sm capitalize">{key.replace(/([A-Z])/g, ' $1')}</span>
                              <div className="flex items-center gap-2">
                                <Progress value={parseInt(value)} className="w-24 h-2" />
                                <span className="text-sm font-medium w-12 text-right">{value}</span>
                              </div>
                            </div>
                          ))}
                        </div>
                      </div>

                      {/* Recommendations */}
                      <div className="p-4 border rounded-lg bg-blue-500/5 border-blue-500/20">
                        <h4 className="font-medium mb-3 flex items-center gap-2">
                          <Info className="h-4 w-4 text-blue-500" />
                          Mitigation Recommendations
                        </h4>
                        <ul className="space-y-1">
                          {(simulationResult as any).recommendations?.map((rec: string, i: number) => (
                            <li key={i} className="flex items-start gap-2 text-sm">
                              <ChevronRight className="h-4 w-4 mt-0.5 text-blue-500 shrink-0" />
                              {rec}
                            </li>
                          ))}
                        </ul>
                      </div>
                    </div>
                  </ScrollArea>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* ==================== PAYLOAD GENERATOR TAB ==================== */}
        <TabsContent value="payload" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            {/* Generator Controls */}
            <Card className="lg:col-span-1">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Code className="h-5 w-5" />
                  Payload Generator
                </CardTitle>
                <CardDescription>Generate attack payloads for testing</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2">
                  <Label>Payload Type</Label>
                  <Select value={payloadType} onValueChange={setPayloadType}>
                    <SelectTrigger>
                      <SelectValue placeholder="Select payload type..." />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="xss-stored">Stored XSS</SelectItem>
                      <SelectItem value="xss-reflected">Reflected XSS</SelectItem>
                      <SelectItem value="cryptojacking">Cryptojacking Script</SelectItem>
                      <SelectItem value="credential-harvester">Credential Harvester</SelectItem>
                      <SelectItem value="drive-by-download">Drive-by Download</SelectItem>
                      <SelectItem value="malicious-ad">Malicious Advertisement</SelectItem>
                      <SelectItem value="dns-poisoning-helper">DNS Poisoning Helper</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                <div className="space-y-2">
                  <Label htmlFor="c2-url">C2 / Callback URL (Optional)</Label>
                  <Input
                    id="c2-url"
                    placeholder="http://attacker.com/callback"
                    onChange={(e) => setPayloadOptions(prev => ({ ...prev, c2Url: e.target.value }))}
                  />
                </div>

                <div className="flex items-center space-x-2">
                  <input
                    type="checkbox"
                    id="obfuscate"
                    onChange={(e) => setPayloadOptions(prev => ({ ...prev, obfuscate: e.target.checked }))}
                    className="rounded"
                  />
                  <Label htmlFor="obfuscate">Obfuscate Output</Label>
                </div>

                <Button 
                  onClick={handleGeneratePayload} 
                  disabled={generatingPayload || !payloadType}
                  className="w-full"
                >
                  {generatingPayload ? (
                    <>
                      <RefreshCw className="mr-2 h-4 w-4 animate-spin" />
                      Generating...
                    </>
                  ) : (
                    <>
                      <Code className="mr-2 h-4 w-4" />
                      Generate Payload
                    </>
                  )}
                </Button>
              </CardContent>
            </Card>

            {/* Payload Output */}
            <Card className="lg:col-span-2">
              <CardHeader>
                <div className="flex items-center justify-between">
                  <CardTitle className="flex items-center gap-2">
                    <FileText className="h-5 w-5" />
                    Generated Payload
                  </CardTitle>
                  {payloadResult && (
                    <div className="flex gap-2">
                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={() => setShowPayload(!showPayload)}
                      >
                        {showPayload ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                        {showPayload ? 'Hide' : 'Show'}
                      </Button>
                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={() => navigator.clipboard.writeText(payloadResult.payload)}
                      >
                        <Copy className="h-4 w-4" />
                        Copy
                      </Button>
                    </div>
                  )}
                </div>
              </CardHeader>
              <CardContent>
                {!payloadResult ? (
                  <div className="flex flex-col items-center justify-center py-12 text-muted-foreground">
                    <Code className="h-12 w-12 mb-4 opacity-50" />
                    <p>Select a payload type and generate</p>
                  </div>
                ) : (
                  <div className="space-y-4">
                    {/* Payload Meta */}
                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                      <div className="p-3 bg-muted rounded text-center">
                        <div className="text-xs text-muted-foreground">Type</div>
                        <div className="font-medium text-sm truncate">{payloadResult.payloadType}</div>
                      </div>
                      <div className="p-3 bg-muted rounded text-center">
                        <div className="text-xs text-muted-foreground">Size</div>
                        <div className="font-medium text-sm">{payloadResult.payload.length} bytes</div>
                      </div>
                      <div className="p-3 bg-muted rounded text-center">
                        <div className="text-xs text-muted-foreground">IOCs</div>
                        <div className="font-medium text-sm">{payloadResult.indicatorsOfCompromise.length}</div>
                      </div>
                      <div className="p-3 bg-muted rounded text-center">
                        <div className="text-xs text-muted-foreground">ID</div>
                        <div className="font-medium text-sm font-mono">{payloadResult.payloadId.slice(0, 8)}</div>
                      </div>
                    </div>

                    {/* Description */}
                    <div className="p-3 bg-blue-500/5 border border-blue-500/20 rounded-lg">
                      <p className="text-sm"><strong>Description:</strong> {payloadResult.description}</p>
                    </div>

                    {/* Payload Code */}
                    {showPayload && (
                      <div className="relative">
                        <pre className="p-4 bg-gray-900 text-green-400 rounded-lg overflow-x-auto text-xs max-h-80">
                          <code>{payloadResult.payload}</code>
                        </pre>
                      </div>
                    )}

                    {/* Indicators of Compromise */}
                    <div className="p-4 border rounded-lg bg-card">
                      <h4 className="font-medium mb-2 flex items-center gap-2">
                        <AlertTriangle className="h-4 w-4 text-orange-500" />
                        Indicators of Compromise
                      </h4>
                      <div className="flex flex-wrap gap-1">
                        {payloadResult.indicatorsOfCompromise.map((ioc, i) => (
                          <Badge key={i} variant="destructive" className="text-xs">{ioc}</Badge>
                        ))}
                      </div>
                    </div>

                    {/* Warning */}
                    <div className="p-3 bg-red-500/10 border border-red-500/20 rounded-lg flex items-start gap-2">
                      <AlertCircle className="h-5 w-5 text-red-500 shrink-0 mt-0.5" />
                      <p className="text-sm text-red-700 dark:text-red-400">
                        <strong>Warning:</strong> This payload is for authorized security testing only. 
                        Unauthorized use against systems you do not own or have explicit permission to test is illegal.
                      </p>
                    </div>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* ==================== CASE STUDIES TAB ==================== */}
        <TabsContent value="cases" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            {/* Case List */}
            <Card className="lg:col-span-1">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <FileText className="h-5 w-5" />
                  Case Studies
                </CardTitle>
                <CardDescription>Real-world watering hole attacks</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="relative">
                  <Search className="absolute left-3 top-3 h-4 w-4 text-muted-foreground" />
                  <Input
                    placeholder="Search cases..."
                    value={caseSearch}
                    onChange={(e) => setCaseSearch(e.target.value)}
                    className="pl-9"
                  />
                </div>

                <ScrollArea className="max-h-[500px]">
                  <div className="space-y-2">
                    {cases.map((caseStudy) => (
                      <button
                        key={caseStudy.id}
                        className={`w-full text-left p-3 rounded-lg border transition-colors ${
                          selectedCase?.id === caseStudy.id 
                            ? 'border-primary bg-primary/5' 
                            : 'hover:bg-muted'
                        }`}
                        onClick={() => setSelectedCase(caseStudy)}
                      >
                        <div className="font-medium text-sm line-clamp-1">{caseStudy.title}</div>
                        <div className="flex items-center gap-2 mt-1">
                          <Badge variant="outline" className="text-xs">{caseStudy.aptGroup}</Badge>
                          <span className="text-xs text-muted-foreground">{caseStudy.year}</span>
                        </div>
                      </button>
                    ))}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>

            {/* Case Detail */}
            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <BookOpen className="h-5 w-5" />
                  {selectedCase ? selectedCase.title : 'Case Study Details'}
                </CardTitle>
              </CardHeader>
              <CardContent>
                {!selectedCase ? (
                  <div className="flex flex-col items-center justify-center py-12 text-muted-foreground">
                    <FileText className="h-12 w-12 mb-4 opacity-50" />
                    <p>Select a case study to view details</p>
                  </div>
                ) : (
                  <ScrollArea className="max-h-[600px] pr-4">
                    <div className="space-y-4">
                      {/* Header Info */}
                      <div className="flex flex-wrap gap-2">
                        <Badge>{selectedCase.aptGroup}</Badge>
                        <Badge variant="outline">{selectedCase.year}</Badge>
                        <Badge variant="secondary">{selectedCase.technique}</Badge>
                      </div>

                      <p className="text-sm">{selectedCase.description}</p>

                      {/* Targets */}
                      <div className="p-4 border rounded-lg bg-card">
                        <h4 className="font-medium mb-2 flex items-center gap-2">
                          <Crosshair className="h-4 w-4" />
                          Targets
                        </h4>
                        <div className="flex flex-wrap gap-1">
                          {selectedCase.targets.map((t, i) => (
                            <Badge key={i} variant="outline">{t}</Badge>
                          ))}
                        </div>
                      </div>

                      {/* Attack Chain */}
                      <div className="p-4 border rounded-lg bg-card">
                        <h4 className="font-medium mb-3 flex items-center gap-2">
                          <Link2 className="h-4 w-4" />
                          Attack Chain
                        </h4>
                        <div className="space-y-2">
                          {selectedCase.attackChain.map((step, i) => (
                            <div key={i} className="flex items-start gap-3">
                              <div className="w-6 h-6 rounded-full bg-primary/10 flex items-center justify-center text-xs font-bold text-primary shrink-0">
                                {i + 1}
                              </div>
                              <span className="text-sm pt-0.5">{step}</span>
                            </div>
                          ))}
                        </div>
                      </div>

                      {/* Impact */}
                      <div className="p-4 border rounded-lg bg-red-500/5 border-red-500/20">
                        <h4 className="font-medium mb-2 flex items-center gap-2">
                          <AlertTriangle className="h-4 w-4 text-red-500" />
                          Impact
                        </h4>
                        <p className="text-sm">{selectedCase.impact}</p>
                      </div>

                      {/* Lessons Learned */}
                      <div className="p-4 border rounded-lg bg-card">
                        <h4 className="font-medium mb-3 flex items-center gap-2">
                          <BookOpen className="h-4 w-4 text-blue-500" />
                          Lessons Learned
                        </h4>
                        <ul className="space-y-1">
                          {selectedCase.lessonsLearned.map((lesson, i) => (
                            <li key={i} className="flex items-start gap-2 text-sm">
                              <ChevronRight className="h-4 w-4 mt-0.5 text-blue-500 shrink-0" />
                              {lesson}
                            </li>
                          ))}
                        </ul>
                      </div>

                      {/* Mitigation Strategies */}
                      <div className="p-4 border rounded-lg bg-green-500/5 border-green-500/20">
                        <h4 className="font-medium mb-3 flex items-center gap-2">
                          <Shield className="h-4 w-4 text-green-500" />
                          Mitigation Strategies
                        </h4>
                        <ul className="space-y-1">
                          {selectedCase.mitigationStrategies.map((strategy, i) => (
                            <li key={i} className="flex items-start gap-2 text-sm">
                              <CheckCircle2 className="h-4 w-4 mt-0.5 text-green-500 shrink-0" />
                              {strategy}
                            </li>
                          ))}
                        </ul>
                      </div>
                    </div>
                  </ScrollArea>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* ==================== DETECTION TAB ==================== */}
        <TabsContent value="detection" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Integrity Check */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Shield className="h-5 w-5" />
                  Content Integrity Check
                </CardTitle>
                <CardDescription>Monitor website content for unauthorized changes</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2">
                  <Label htmlFor="integrity-url">Website URL</Label>
                  <Input
                    id="integrity-url"
                    placeholder="https://example.com"
                    value={integrityUrl}
                    onChange={(e) => setIntegrityUrl(e.target.value)}
                  />
                </div>

                <Button 
                  onClick={handleCheckIntegrity} 
                  disabled={checkingIntegrity || !integrityUrl}
                  className="w-full"
                >
                  {checkingIntegrity ? (
                    <>
                      <RefreshCw className="mr-2 h-4 w-4 animate-spin" />
                      Checking...
                    </>
                  ) : (
                    <>
                      <Shield className="mr-2 h-4 w-4" />
                      Check Integrity
                    </>
                  )}
                </Button>

                {integrityResult && (
                  <div className="mt-4 space-y-3">
                    <div className={`p-3 rounded-lg ${
                      (integrityResult as any).overallStatus === 'clean' 
                        ? 'bg-green-500/10 border border-green-500/20' 
                        : (integrityResult as any).overallStatus === 'warning'
                        ? 'bg-yellow-500/10 border border-yellow-500/20'
                        : 'bg-red-500/10 border border-red-500/20'
                    }`}>
                      <div className="flex items-center gap-2">
                        {(integrityResult as any).overallStatus === 'clean' ? (
                          <CheckCircle2 className="h-5 w-5 text-green-500" />
                        ) : (integrityResult as any).overallStatus === 'warning' ? (
                          <AlertTriangle className="h-5 w-5 text-yellow-500" />
                        ) : (
                          <XCircle className="h-5 w-5 text-red-500" />
                        )}
                        <span className="font-medium capitalize">{(integrityResult as any).overallStatus}</span>
                      </div>
                    </div>

                    {(integrityResult as any).summary && (
                      <div className="grid grid-cols-2 gap-2 text-sm">
                        <div className="p-2 bg-muted rounded text-center">
                          <div className="text-xs text-muted-foreground">Files Checked</div>
                          <div className="font-bold">{(integrityResult as any).summary.totalFilesChecked}</div>
                        </div>
                        <div className="p-2 bg-muted rounded text-center">
                          <div className="text-xs text-muted-foreground">Modified</div>
                          <div className="font-bold text-red-500">{(integrityResult as any).summary.filesModified}</div>
                        </div>
                      </div>
                    )}

                    {(integrityResult as any).contentChanges?.map((change: Record<string, unknown>, i: number) => (
                      <div key={i} className="p-3 border rounded-lg text-sm">
                        <div className="flex items-center justify-between mb-1">
                          <span className="font-medium">{change.location}</span>
                          <Badge className={getSeverityColor(change.severity as string)}>{change.severity}</Badge>
                        </div>
                        <p className="text-xs text-muted-foreground">{change.description}</p>
                      </div>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>

            {/* Vendor Risk Assessment */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Users className="h-5 w-5" />
                  Vendor Risk Assessment
                </CardTitle>
                <CardDescription>Assess third-party vendor security posture</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2">
                  <Label htmlFor="vendor-name">Vendor Name</Label>
                  <Input
                    id="vendor-name"
                    placeholder="Acme Corp"
                    value={vendorName}
                    onChange={(e) => setVendorName(e.target.value)}
                  />
                </div>

                <div className="space-y-2">
                  <Label htmlFor="vendor-domain">Vendor Domain (Optional)</Label>
                  <Input
                    id="vendor-domain"
                    placeholder="acme.com"
                    value={vendorDomain}
                    onChange={(e) => setVendorDomain(e.target.value)}
                  />
                </div>

                <Button 
                  onClick={handleAssessVendor} 
                  disabled={assessingVendor || !vendorName}
                  className="w-full"
                >
                  {assessingVendor ? (
                    <>
                      <RefreshCw className="mr-2 h-4 w-4 animate-spin" />
                      Assessing...
                    </>
                  ) : (
                    <>
                      <Users className="mr-2 h-4 w-4" />
                      Assess Vendor
                    </>
                  )}
                </Button>

                {vendorResult && (
                  <div className="mt-4 space-y-3">
                    <div className="p-4 border rounded-lg bg-card text-center">
                      <div className="text-sm text-muted-foreground">Risk Score</div>
                      <div className={`text-4xl font-bold ${(vendorResult as any).riskColor ? '' : getRiskColor((vendorResult as any).overallRiskScore)}`} style={{ color: (vendorResult as any).riskColor }}>
                        {(vendorResult as any).overallRiskScore}
                      </div>
                      <Badge className="mt-2" style={{ backgroundColor: (vendorResult as any).riskColor }}>
                        {(vendorResult as any).riskLevel?.toUpperCase()} RISK
                      </Badge>
                    </div>

                    {(vendorResult as any).categoryScores?.map((cat: Record<string, unknown>, i: number) => (
                      <div key={i} className="space-y-1">
                        <div className="flex justify-between text-sm">
                          <span>{cat.name}</span>
                          <span className="font-medium">{cat.score}/100</span>
                        </div>
                        <Progress value={cat.score as number} className="h-2" />
                      </div>
                    ))}

                    <div className="p-3 bg-blue-500/5 border border-blue-500/20 rounded-lg">
                      <div className="text-xs text-muted-foreground mb-1">Recommended Action</div>
                      <div className="text-sm font-medium">{(vendorResult as any).recommendedAction}</div>
                    </div>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>

          {/* Detection Methods Reference */}
          <Card className="mt-4">
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Eye className="h-5 w-5" />
                Detection Methods Library
              </CardTitle>
              <CardDescription>Reference guide for watering hole detection techniques</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
                {[
                  { name: 'Content Integrity Monitoring', category: 'Proactive', effectiveness: 'High', icon: HardDrive },
                  { name: 'JavaScript Change Detection', category: 'Reactive', effectiveness: 'Medium-High', icon: Code },
                  { name: 'Certificate Transparency Logs', category: 'Proactive', effectiveness: 'High', icon: Lock },
                  { name: 'Subresource Integrity (SRI)', category: 'Preventive', effectiveness: 'High', icon: Shield },
                  { name: 'Vendor Risk Assessment', category: 'Proactive', effectiveness: 'Medium-High', icon: Users },
                  { name: 'DNS Anomaly Detection', category: 'Reactive', effectiveness: 'High', icon: Globe },
                  { name: 'Web Application Firewall', category: 'Preventive', effectiveness: 'Medium-High', icon: Firewall },
                  { name: 'Browser Isolation', category: 'Preventive', effectiveness: 'Very High', icon: Eye }
                ].map((method, i) => (
                  <div key={i} className="p-4 border rounded-lg bg-card hover:border-primary/50 transition-colors">
                    <method.icon className="h-8 w-8 text-primary mb-2" />
                    <h4 className="font-medium text-sm">{method.name}</h4>
                    <div className="flex gap-1 mt-2">
                      <Badge variant="outline" className="text-xs">{method.category}</Badge>
                      <Badge className="text-xs bg-green-500/20 text-green-700">{method.effectiveness}</Badge>
                    </div>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* ==================== REPORTS TAB ==================== */}
        <TabsContent value="reports" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            {/* Report Generation */}
            <Card className="lg:col-span-1">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <BarChart3 className="h-5 w-5" />
                  Assessment Report
                </CardTitle>
                <CardDescription>Generate comprehensive security assessment</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="p-4 bg-muted rounded-lg">
                  <div className="text-sm text-muted-foreground">Target</div>
                  <div className="font-medium">{targetUrl || simTargetUrl || 'Not specified'}</div>
                </div>

                <div className="p-4 bg-muted rounded-lg">
                  <div className="text-sm text-muted-foreground">Scope</div>
                  <div className="font-medium">Full Assessment</div>
                </div>

                <div className="p-4 bg-muted rounded-lg">
                  <div className="text-sm text-muted-foreground">Includes</div>
                  <ul className="text-sm mt-1 space-y-1">
                    <li className="flex items-center gap-2">
                      <CheckCircle2 className="h-3 w-3 text-green-500" />
                      Executive Summary
                    </li>
                    <li className="flex items-center gap-2">
                      <CheckCircle2 className="h-3 w-3 text-green-500" />
                      Threat Landscape Analysis
                    </li>
                    <li className="flex items-center gap-2">
                      <CheckCircle2 className="h-3 w-3 text-green-500" />
                      Vulnerability Findings
                    </li>
                    <li className="flex items-center gap-2">
                      <CheckCircle2 className="h-3 w-3 text-green-500" />
                      Attack Simulation Results
                    </li>
                    <li className="flex items-center gap-2">
                      <CheckCircle2 className="h-3 w-3 text-green-500" />
                      Maturity Assessment
                    </li>
                    <li className="flex items-center gap-2">
                      <CheckCircle2 className="h-3 w-3 text-green-500" />
                      Recommendations
                    </li>
                  </ul>
                </div>

                <Button onClick={handleGenerateReport} className="w-full">
                  <Download className="mr-2 h-4 w-4" />
                  Generate Report
                </Button>
              </CardContent>
            </Card>

            {/* Report Preview / Dashboard */}
            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <PieChart className="h-5 w-5" />
                  Security Dashboard Overview
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  {/* Key Metrics */}
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                    <div className="p-4 border rounded-lg bg-gradient-to-br from-red-500/10 to-red-500/5">
                      <div className="text-2xl font-bold text-red-500">4</div>
                      <div className="text-xs text-muted-foreground">Critical Findings</div>
                    </div>
                    <div className="p-4 border rounded-lg bg-gradient-to-br from-orange-500/10 to-orange-500/5">
                      <div className="text-2xl font-bold text-orange-500">12</div>
                      <div className="text-xs text-muted-foreground">High Severity</div>
                    </div>
                    <div className="p-4 border rounded-lg bg-gradient-to-br from-yellow-500/10 to-yellow-500/5">
                      <div className="text-2xl font-bold text-yellow-600">8</div>
                      <div className="text-xs text-muted-foreground">Medium Severity</div>
                    </div>
                    <div className="p-4 border rounded-lg bg-gradient-to-br from-green-500/10 to-green-500/5">
                      <div className="text-2xl font-bold text-green-500">58%</div>
                      <div className="text-xs text-muted-foreground">Maturity Score</div>
                    </div>
                  </div>

                  {/* Threat Overview */}
                  <div className="p-4 border rounded-lg bg-card">
                    <h4 className="font-medium mb-3">Threat Landscape</h4>
                    <div className="space-y-3">
                      {[
                        { threat: 'Supply Chain Compromises', trend: '+300%', icon: TrendingUp, color: 'text-red-500' },
                        { threat: 'Malvertising Campaigns', trend: '+150%', icon: TrendingUp, color: 'text-orange-500' },
                        { threat: 'DNS Hijacking Incidents', trend: '-15%', icon: TrendingDown, color: 'text-green-500' },
                        { threat: 'XSS Attack Attempts', trend: '+45%', icon: TrendingUp, color: 'text-yellow-500' }
                      ].map((item, i) => (
                        <div key={i} className="flex items-center justify-between p-2 bg-muted rounded">
                          <div className="flex items-center gap-2">
                            <item.icon className={`h-4 w-4 ${item.color}`} />
                            <span className="text-sm">{item.threat}</span>
                          </div>
                          <span className={`text-sm font-medium ${item.color}`}>{item.trend}</span>
                        </div>
                      ))}
                    </div>
                  </div>

                  {/* Top Recommendations */}
                  <div className="p-4 border rounded-lg bg-card">
                    <h4 className="font-medium mb-3">Priority Recommendations</h4>
                    <div className="space-y-2">
                      {[
                        { priority: 'Critical', title: 'Implement Content Security Policy', effort: 'Medium' },
                        { priority: 'High', title: 'Add Subresource Integrity Attributes', effort: 'Low' },
                        { priority: 'High', title: 'Deploy File Integrity Monitoring', effort: 'Medium' },
                        { priority: 'Medium', title: 'Establish Incident Response Playbook', effort: 'Medium' }
                      ].map((rec, i) => (
                        <div key={i} className="flex items-center justify-between p-2 border rounded">
                          <div className="flex items-center gap-2">
                            <Badge className={
                              rec.priority === 'Critical' ? 'bg-red-500' :
                              rec.priority === 'High' ? 'bg-orange-500' : 'bg-yellow-500'
                            }>
                              {rec.priority}
                            </Badge>
                            <span className="text-sm">{rec.title}</span>
                          </div>
                          <Badge variant="outline" className="text-xs">{rec.effort}</Badge>
                        </div>
                      ))}
                    </div>
                  </div>

                  {/* MITRE ATT&CK Mapping */}
                  <div className="p-4 border rounded-lg bg-card">
                    <h4 className="font-medium mb-3">MITRE ATT&CK Techniques Covered</h4>
                    <div className="flex flex-wrap gap-1">
                      {['T1195.002', 'T1059.007', 'T1496', 'T1189', 'T1204.002', 'T1595.002'].map((technique, i) => (
                        <Badge key={i} variant="secondary" className="font-mono text-xs">{technique}</Badge>
                      ))}
                    </div>
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>
      </Tabs>
    </div>
  );
}

// Additional Icon Component
function BookOpen(props: React.SVGProps<SVGSVGElement>) {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}>
      <path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"></path>
      <path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"></path>
    </svg>
  );
}

function Firewall(props: React.SVGProps<SVGSVGElement>) {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}>
      <rect x="4" y="2" width="16" height="20" rx="2"></rect>
      <path d="M9 2v20"></path>
      <path d="M15 2v20"></path>
      <path d="M4 12h16"></path>
      <path d="M4 7h5"></path>
      <path d="M4 17h5"></path>
      <path d="M15 7h5"></path>
      <path d="M15 17h5"></path>
    </svg>
  );
}
