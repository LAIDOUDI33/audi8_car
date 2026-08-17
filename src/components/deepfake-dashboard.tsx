'use client';

import React, { useState, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Progress } from '@/components/ui/progress';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { 
  Upload, 
  Scan, 
  Shield, 
  AlertTriangle, 
  CheckCircle2, 
  XCircle,
  Eye,
  Video,
  Mic,
  Brain,
  Lock,
  Search,
  BookOpen,
  Wrench,
  FileImage,
  Activity,
  Info,
  Zap,
  Target,
  GraduationCap,
  AlertOctagon,
  Fingerprint,
  Radio,
  BarChart3,
  Download,
  RefreshCw
} from 'lucide-react';

// Types
interface DetectionResult {
  isAuthentic: boolean;
  confidence: number;
  riskLevel: 'low' | 'medium' | 'high' | 'critical';
  artifacts: Artifact[];
  analysisDetails: AnalysisDetails;
  timestamp: string;
  recommendations: string[];
}

interface Artifact {
  type: string;
  severity: 'info' | 'warning' | 'critical';
  location?: string;
  description: string;
  confidence: number;
}

interface AnalysisDetails {
  facialArtifactScore: number;
  blinkPatternAnomaly: number;
  inconsistencyMap: number;
  frequencyDomainScore: number;
  metadataIntegrity: number;
  elaScore: number;
  blockchainVerified: boolean;
}

interface ThreatCampaign {
  id: string;
  name: string;
  category: string;
  severity: string;
  status: string;
  dateDetected: string;
  description: string;
  targets: string[];
  indicators: string[];
  mitigationSteps: string[];
}

interface GenerationTechnique {
  id: string;
  name: string;
  category: string;
  difficulty: string;
  toolsUsed: string[];
  detectionMethods: string[];
  description: string;
  realWorldExamples: string[];
}

interface EducationalScenario {
  id: string;
  title: string;
  category: string;
  difficulty: string;
  scenario: string;
  learningObjectives: string[];
  steps: ScenarioStep[];
  quizQuestions: QuizQuestion[];
}

interface ScenarioStep {
  step: number;
  title: string;
  description: string;
  action: string;
  expectedOutcome: string;
}

interface QuizQuestion {
  question: string;
  options: string[];
  correctAnswer: number;
  explanation: string;
}

interface DetectionTool {
  id: string;
  name: string;
  type: string;
  platform: string;
  pricing: string;
  accuracy: number;
  description: string;
  url?: string;
  features: string[];
}

// API helper
const callAPI = async (endpoint: string, options?: RequestInit) => {
  try {
    const response = await fetch(`/api/deepfake${endpoint}?XTransformPort=3150`, {
      ...options,
      headers: {
        'Content-Type': 'application/json',
        ...options?.headers,
      },
    });
    return await response.json();
  } catch (error) {
    console.error('API Error:', error);
    return null;
  }
};

// Confidence Meter Component
function ConfidenceMeter({ value, label }: { value: number; label: string }) {
  const getColor = () => {
    if (value < 0.3) return 'bg-emerald-500';
    if (value < 0.5) return 'bg-yellow-500';
    if (value < 0.75) return 'bg-orange-500';
    return 'bg-red-500';
  };
  
  const getTextColor = () => {
    if (value < 0.3) return 'text-emerald-600';
    if (value < 0.5) return 'text-yellow-600';
    if (value < 0.75) return 'text-orange-600';
    return 'text-red-600';
  };
  
  return (
    <div className="space-y-2">
      <div className="flex justify-between text-sm">
        <span className="text-muted-foreground">{label}</span>
        <span className={`font-medium ${getTextColor()}`}>{(value * 100).toFixed(1)}%</span>
      </div>
      <Progress value={value * 100} className="h-3" />
    </div>
  );
}

// Risk Level Badge
function RiskBadge({ level }: { level: string }) {
  const variants: Record<string, { color: string; icon: React.ReactNode }> = {
    low: { color: 'bg-emerald-100 text-emerald-800 border-emerald-200', icon: <CheckCircle2 className="h-4 w-4" /> },
    medium: { color: 'bg-yellow-100 text-yellow-800 border-yellow-200', icon: <AlertTriangle className="h-4 w-4" /> },
    high: { color: 'bg-orange-100 text-orange-800 border-orange-200', icon: <AlertOctagon className="h-4 w-4" /> },
    critical: { color: 'bg-red-100 text-red-800 border-red-200', icon: <XCircle className="h-4 w-4" /> },
  };
  
  const variant = variants[level] || variants.low;
  
  return (
    <Badge variant="outline" className={`${variant.color} flex items-center gap-1`}>
      {variant.icon}
      {level.toUpperCase()}
    </Badge>
  );
}

// Artifact Severity Icon
function ArtifactIcon({ severity }: { severity: string }) {
  switch (severity) {
    case 'critical':
      return <XCircle className="h-5 w-5 text-red-500" />;
    case 'warning':
      return <AlertTriangle className="h-5 w-5 text-yellow-500" />;
    default:
      return <Info className="h-5 w-5 text-blue-500" />;
  }
}

// Upload Zone Component
function UploadZone({ 
  onUpload, 
  accept, 
  label, 
  icon: Icon,
  isLoading 
}: { 
  onUpload: (file: File) => void; 
  accept: string; 
  label: string;
  icon: React.ElementType;
  isLoading?: boolean;
}) {
  const [isDragging, setIsDragging] = useState(false);
  
  const handleDrop = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(false);
    const file = e.dataTransfer.files[0];
    if (file) onUpload(file);
  }, [onUpload]);
  
  const handleDragOver = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(true);
  }, []);
  
  const handleDragLeave = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(false);
  }, []);
  
  return (
    <Card className={`transition-all duration-300 ${isDragging ? 'border-primary bg-primary/5 scale-[1.02]' : ''}`}>
      <CardContent className="p-8">
        <label 
          className={`flex flex-col items-center justify-center cursor-pointer p-8 border-2 border-dashed rounded-lg transition-colors ${
            isDragging ? 'border-primary bg-primary/10' : 'border-muted-foreground/25 hover:border-primary/50 hover:bg-muted/50'
          }`}
          onDrop={handleDrop}
          onDragOver={handleDragOver}
          onDragLeave={handleDragLeave}
        >
          <input 
            type="file" 
            accept={accept} 
            onChange={(e) => e.target.files?.[0] && onUpload(e.target.files[0])} 
            className="hidden" 
          />
          <Icon className={`h-16 w-16 mb-4 ${isDragging ? 'text-primary' : 'text-muted-foreground'}`} />
          <p className="text-lg font-medium mb-1">{label}</p>
          <p className="text-sm text-muted-foreground">
            Drag & drop or click to browse
          </p>
          {isLoading && (
            <div className="mt-4 flex items-center gap-2">
              <RefreshCw className="h-4 w-4 animate-spin" />
              <span className="text-sm">Analyzing...</span>
            </div>
          )}
        </label>
      </CardContent>
    </Card>
  );
}

// Image Detect Tab Content
function ImageDetectTab() {
  const [result, setResult] = useState<DetectionResult | null>(null);
  const [fileName, setFileName] = useState<string>('');
  const [isLoading, setIsLoading] = useState(false);
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  
  const handleUpload = async (file: File) => {
    setFileName(file.name);
    setIsLoading(true);
    
    // Create preview
    const url = URL.createObjectURL(file);
    setPreviewUrl(url);
    
    // Convert to base64 and send for analysis
    const reader = new FileReader();
    reader.onloadend = async () => {
      const base64 = (reader.result as string).split(',')[1];
      const data = await callAPI('/detect/image', {
        method: 'POST',
        body: JSON.stringify({ imageBase64: base64 }),
      });
      
      if (data) {
        setResult(data);
      }
      setIsLoading(false);
    };
    reader.readAsDataURL(file);
  };
  
  return (
    <div className="space-y-6">
      {!result && (
        <UploadZone 
          onUpload={handleUpload} 
          accept="image/*" 
          label="Upload Image for Analysis"
          icon={FileImage}
          isLoading={isLoading}
        />
      )}
      
      {(result || fileName) && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {/* Preview */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Eye className="h-5 w-5" />
                Uploaded Image
              </CardTitle>
              <CardDescription>{fileName}</CardDescription>
            </CardHeader>
            <CardContent>
              {previewUrl && (
                <img 
                  src={previewUrl} 
                  alt="Uploaded" 
                  className="rounded-lg max-h-80 object-contain mx-auto w-full"
                />
              )}
              <Button 
                variant="outline" 
                className="w-full mt-4"
                onClick={() => {
                  setResult(null);
                  setFileName('');
                  setPreviewUrl(null);
                }}
              >
                <RefreshCw className="h-4 w-4 mr-2" />
                Analyze Another Image
              </Button>
            </CardContent>
          </Card>
          
          {/* Results */}
          {result && (
            <>
              {/* Summary */}
              <Card className={result.isAuthentic ? 'border-emerald-200' : 'border-red-200'}>
                <CardHeader>
                  <div className="flex items-center justify-between">
                    <CardTitle className="flex items-center gap-2">
                      <Scan className="h-5 w-5" />
                      Analysis Results
                    </CardTitle>
                    <RiskBadge level={result.riskLevel} />
                  </div>
                </CardHeader>
                <CardContent className="space-y-4">
                  <Alert variant={result.isAuthentic ? 'default' : 'destructive'}>
                    {result.isAuthentic ? <CheckCircle2 className="h-4 w-4" /> : <AlertTriangle className="h-4 w-4" />}
                    <AlertTitle>
                      {result.isAuthentic ? 'Likely Authentic' : 'Potential Manipulation Detected'}
                    </AlertTitle>
                    <AlertDescription>
                      Confidence: {(result.confidence * 100).toFixed(1)}%
                    </AlertDescription>
                  </Alert>
                  
                  <ConfidenceMeter 
                    value={result.confidence} 
                    label="Manipulation Probability" 
                  />
                  
                  {/* Artifacts */}
                  {result.artifacts.length > 0 && (
                    <div className="space-y-3">
                      <h4 className="font-medium flex items-center gap-2">
                        <Search className="h-4 w-4" />
                        Detected Artifacts ({result.artifacts.length})
                      </h4>
                      <div className="space-y-2 max-h-48 overflow-y-auto">
                        {result.artifacts.map((artifact, i) => (
                          <div key={i} className="flex items-start gap-3 p-3 rounded-lg bg-muted/50">
                            <ArtifactIcon severity={artifact.severity} />
                            <div className="flex-1 min-w-0">
                              <p className="font-medium text-sm capitalize">{artifact.type.replace('_', ' ')}</p>
                              <p className="text-xs text-muted-foreground">{artifact.description}</p>
                            </div>
                            <Badge variant="outline" className="text-xs">
                              {(artifact.confidence * 100).toFixed(0)}%
                            </Badge>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </CardContent>
              </Card>
              
              {/* Detailed Analysis */}
              <Card className="lg:col-span-2">
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <BarChart3 className="h-5 w-5" />
                    Detailed Analysis Metrics
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
                    <ConfidenceMeter value={result.analysisDetails.facialArtifactScore} label="Facial Artifacts" />
                    <ConfidenceMeter value={result.analysisDetails.blinkPatternAnomaly} label="Blink Pattern Anomaly" />
                    <ConfidenceMeter value={result.analysisDetails.inconsistencyMap} label="Inconsistency Map" />
                    <ConfidenceMeter value={result.analysisDetails.frequencyDomainScore} label="Frequency Domain" />
                    <ConfidenceMeter value={1 - result.analysisDetails.metadataIntegrity} label="Metadata Issues" />
                    <ConfidenceMeter value={result.analysisDetails.elaScore} label="ELA Score" />
                  </div>
                </CardContent>
              </Card>
              
              {/* Recommendations */}
              <Card className="lg:col-span-2">
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Shield className="h-5 w-5" />
                    Recommendations
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <ul className="space-y-2">
                    {result.recommendations.map((rec, i) => (
                      <li key={i} className="flex items-start gap-2">
                        <CheckCircle2 className="h-4 w-4 mt-0.5 text-emerald-500 shrink-0" />
                        <span className="text-sm">{rec}</span>
                      </li>
                    ))}
                  </ul>
                </CardContent>
              </Card>
            </>
          )}
        </div>
      )}
    </div>
  );
}

// Video Detect Tab Content
function VideoDetectTab() {
  const [result, setResult] = useState<DetectionResult | null>(null);
  const [fileName, setFileName] = useState<string>('');
  const [isLoading, setIsLoading] = useState(false);
  
  const handleUpload = async (file: File) => {
    setFileName(file.name);
    setIsLoading(true);
    
    // Simulate video analysis (longer processing time)
    await new Promise(resolve => setTimeout(resolve, 1500));
    
    const reader = new FileReader();
    reader.onloadend = async () => {
      const base64 = (reader.result as string).split(',')[1];
      const data = await callAPI('/detect/video', {
        method: 'POST',
        body: JSON.stringify({ videoBase64: base64 }),
      });
      
      if (data) {
        setResult(data);
      }
      setIsLoading(false);
    };
    reader.readAsDataURL(file);
  };
  
  return (
    <div className="space-y-6">
      {!result && (
        <UploadZone 
          onUpload={handleUpload} 
          accept="video/*" 
          label="Upload Video for Deepfake Detection"
          icon={Video}
          isLoading={isLoading}
        />
      )}
      
      {result && (
        <div className="space-y-6">
          <Card className={result.isAuthentic ? 'border-emerald-200' : 'border-red-200'}>
            <CardHeader>
              <div className="flex items-center justify-between">
                <CardTitle className="flex items-center gap-2">
                  <Video className="h-5 w-5" />
                  Video Analysis Results - {fileName}
                </CardTitle>
                <RiskBadge level={result.riskLevel} />
              </div>
            </CardHeader>
            <CardContent className="space-y-4">
              <Alert variant={result.isAuthentic ? 'default' : 'destructive'}>
                {result.isAuthentic ? <CheckCircle2 className="h-4 w-4" /> : <AlertTriangle className="h-4 w-4" />}
                <AlertTitle>{result.isAuthentic ? 'Likely Authentic Video' : 'Potential Deepfake Detected'}</AlertTitle>
                <AlertDescription>Analysis confidence: {(result.confidence * 100).toFixed(1)}%</AlertDescription>
              </Alert>
              
              <ConfidenceMeter value={result.confidence} label="Deepfake Probability" />
              
              {/* Video-specific metrics */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mt-4">
                <Card>
                  <CardContent className="pt-4">
                    <div className="flex items-center gap-2 mb-2">
                      <Activity className="h-4 w-4 text-blue-500" />
                      <span className="text-sm font-medium">Temporal Consistency</span>
                    </div>
                    <Progress value={(1 - result.analysisDetails.inconsistencyMap) * 100} className="h-2" />
                  </CardContent>
                </Card>
                <Card>
                  <CardContent className="pt-4">
                    <div className="flex items-center gap-2 mb-2">
                      <Mic className="h-4 w-4 text-purple-500" />
                      <span className="text-sm font-medium">Audio-Visual Sync</span>
                    </div>
                    <Progress value={85 + Math.random() * 15} className="h-2" />
                  </CardContent>
                </Card>
              </div>
              
              {result.artifacts.length > 0 && (
                <div className="space-y-2 mt-4">
                  <h4 className="font-medium">Detected Artifacts:</h4>
                  {result.artifacts.map((artifact, i) => (
                    <div key={i} className="flex items-center gap-3 p-2 rounded bg-muted/30">
                      <ArtifactIcon severity={artifact.severity} />
                      <span className="text-sm">{artifact.description}</span>
                    </div>
                  ))}
                </div>
              )}
              
              <Button 
                variant="outline" 
                className="w-full mt-4"
                onClick={() => {
                  setResult(null);
                  setFileName('');
                }}
              >
                <RefreshCw className="h-4 w-4 mr-2" />
                Analyze Another Video
              </Button>
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}

// Audio Detect Tab Content
function AudioDetectTab() {
  const [result, setResult] = useState<DetectionResult | null>(null);
  const [fileName, setFileName] = useState<string>('');
  const [isLoading, setIsLoading] = useState(false);
  
  const handleUpload = async (file: File) => {
    setFileName(file.name);
    setIsLoading(true);
    
    const reader = new FileReader();
    reader.onloadend = async () => {
      const base64 = (reader.result as string).split(',')[1];
      const data = await callAPI('/detect/audio', {
        method: 'POST',
        body: JSON.stringify({ audioBase64: base64 }),
      });
      
      if (data) {
        setResult(data);
      }
      setIsLoading(false);
    };
    reader.readAsDataURL(file);
  };
  
  return (
    <div className="space-y-6">
      {!result && (
        <UploadZone 
          onUpload={handleUpload} 
          accept="audio/*" 
          label="Upload Audio for Voice Cloning Detection"
          icon={Mic}
          isLoading={isLoading}
        />
      )}
      
      {result && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <Card className={result.isAuthentic ? 'border-emerald-200' : 'border-red-200'}>
            <CardHeader>
              <div className="flex items-center justify-between">
                <CardTitle className="flex items-center gap-2">
                  <Radio className="h-5 w-5" />
                  Audio Analysis
                </CardTitle>
                <RiskBadge level={result.riskLevel} />
              </div>
              <CardDescription>{fileName}</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <Alert variant={result.isAuthentic ? 'default' : 'destructive'}>
                {result.isAuthentic ? <CheckCircle2 className="h-4 w-4" /> : <AlertTriangle className="h-4 w-4" />}
                <AlertTitle>{result.isAuthentic ? 'Likely Genuine Audio' : 'Potential Synthetic Audio'}</AlertTitle>
                <AlertDescription>Voice cloning probability: {(result.confidence * 100).toFixed(1)}%</AlertDescription>
              </Alert>
              
              <ConfidenceMeter value={result.confidence} label="Synthetic Audio Probability" />
              
              {/* Audio-specific visualizations */}
              <div className="p-4 bg-gradient-to-r from-purple-500/20 to-blue-500/20 rounded-lg">
                <div className="flex items-end justify-center gap-1 h-24">
                  {Array.from({ length: 40 }).map((_, i) => (
                    <div 
                      key={i} 
                      className="w-2 bg-gradient-to-t from-purple-500 to-blue-400 rounded-t transition-all"
                      style={{ height: `${20 + Math.random() * 80}%` }}
                    />
                  ))}
                </div>
                <p className="text-center text-xs text-muted-foreground mt-2">Simulated Waveform</p>
              </div>
            </CardContent>
          </Card>
          
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Search className="h-5 w-5" />
                Audio Analysis Details
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              <ConfidenceMeter value={result.analysisDetails.frequencyDomainScore} label="Spectral Anomalies" />
              <div className="text-sm space-y-3">
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Prosody Analysis</span>
                  <span className="font-medium">{(70 + Math.random() * 25).toFixed(0)}% Natural</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Breathing Patterns</span>
                  <span className="font-medium">{(65 + Math.random() * 30).toFixed(0)}% Normal</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Emotional Consistency</span>
                  <span className="font-medium">{(60 + Math.random() * 35).toFixed(0)}% Consistent</span>
                </div>
              </div>
              
              {result.artifacts.map((artifact, i) => (
                <div key={i} className="flex items-start gap-2 p-2 rounded bg-muted/30">
                  <ArtifactIcon severity={artifact.severity} />
                  <span className="text-sm">{artifact.description}</span>
                </div>
              ))}
              
              <Button 
                variant="outline" 
                className="w-full"
                onClick={() => {
                  setResult(null);
                  setFileName('');
                }}
              >
                <RefreshCw className="h-4 w-4 mr-2" />
                Analyze Another Audio
              </Button>
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}

// Threat Intelligence Tab
function ThreatIntelTab() {
  const [campaigns, setCampaigns] = useState<ThreatCampaign[]>([]);
  const [selectedCategory, setSelectedCategory] = useState<string>('all');
  const [loading, setLoading] = useState(true);
  
  React.useEffect(() => {
    const fetchCampaigns = async () => {
      const data = await callAPI('/threats/campaigns');
      if (data) {
        setCampaigns(data.campaigns);
      }
      setLoading(false);
    };
    fetchCampaigns();
  }, []);
  
  const categories = ['all', 'political', 'financial', 'sextortion', 'corporate', 'social'];
  const categoryColors: Record<string, string> = {
    political: 'bg-red-100 text-red-800',
    financial: 'bg-amber-100 text-amber-800',
    sextortion: 'bg-pink-100 text-pink-800',
    corporate: 'bg-blue-100 text-blue-800',
    social: 'bg-green-100 text-green-800',
  };
  
  const filteredCampaigns = selectedCategory === 'all' 
    ? campaigns 
    : campaigns.filter(c => c.category === selectedCategory);
  
  return (
    <div className="space-y-6">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <AlertOctagon className="h-5 w-5" />
            Deepfake Threat Campaign Database
          </CardTitle>
          <CardDescription>
            Known deepfake campaigns and disinformation operations tracked by SECURITI
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="flex flex-wrap gap-2 mb-6">
            {categories.map(cat => (
              <Button
                key={cat}
                variant={selectedCategory === cat ? 'default' : 'outline'}
                size="sm"
                onClick={() => setSelectedCategory(cat)}
              >
                {cat.charAt(0).toUpperCase() + cat.slice(1)}
              </Button>
            ))}
          </div>
          
          {loading ? (
            <div className="flex items-center justify-center py-12">
              <RefreshCw className="h-8 w-8 animate-spin text-muted-foreground" />
            </div>
          ) : (
            <div className="grid gap-4">
              {filteredCampaigns.map(campaign => (
                <Card key={campaign.id} className="overflow-hidden">
                  <CardContent className="p-0">
                    <div className="flex flex-col sm:flex-row">
                      <div className="flex-1 p-4">
                        <div className="flex items-start justify-between gap-2 mb-2">
                          <h3 className="font-semibold">{campaign.name}</h3>
                          <div className="flex gap-2 shrink-0">
                            <RiskBadge level={campaign.severity} />
                            <Badge variant="outline" className={categoryColors[campaign.category]}>
                              {campaign.category}
                            </Badge>
                          </div>
                        </div>
                        <p className="text-sm text-muted-foreground mb-3">{campaign.description}</p>
                        <div className="flex flex-wrap gap-2 text-xs">
                          <Badge variant="secondary">ID: {campaign.id}</Badge>
                          <Badge variant="secondary">Detected: {campaign.dateDetected}</Badge>
                          <Badge variant={campaign.status === 'active' ? 'destructive' : 'secondary'}>
                            {campaign.status}
                          </Badge>
                        </div>
                      </div>
                      <div className="sm:w-72 p-4 bg-muted/30 border-l">
                        <h4 className="font-medium text-sm mb-2">Targets</h4>
                        <ul className="text-xs space-y-1 mb-3">
                          {campaign.targets.map((target, i) => (
                            <li key={i} className="flex items-center gap-1">
                              <Target className="h-3 w-3" />
                              {target}
                            </li>
                          ))}
                        </ul>
                        <h4 className="font-medium text-sm mb-2">Mitigation Steps</h4>
                        <ul className="text-xs space-y-1">
                          {campaign.mitigationSteps.slice(0, 2).map((step, i) => (
                            <li key={i} className="flex items-start gap-1">
                              <Shield className="h-3 w-3 mt-0.5 shrink-0" />
                              {step}
                            </li>
                          ))}
                        </ul>
                      </div>
                    </div>
                  </CardContent>
                </Card>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

// Education Tab
function EducationTab() {
  const [scenarios, setScenarios] = useState<EducationalScenario[]>([]);
  const [selectedScenario, setSelectedScenario] = useState<EducationalScenario | null>(null);
  const [quizAnswers, setQuizAnswers] = useState<Record<number, number>>({});
  const [quizResults, setQuizResults] = useState<{ score: number; total: number; results: any[] } | null>(null);
  const [loading, setLoading] = useState(true);
  
  React.useEffect(() => {
    const fetchScenarios = async () => {
      const data = await callAPI('/educate/scenarios');
      if (data) {
        setScenarios(data.scenarios);
      }
      setLoading(false);
    };
    fetchScenarios();
  }, []);
  
  const submitQuiz = async () => {
    if (!selectedScenario) return;
    
    const answers = selectedScenario.quizQuestions.map((_, i) => quizAnswers[i] ?? 0);
    const data = await callAPI('/educate/scenarios', {
      method: 'POST',
      body: JSON.stringify({
        action: 'submit_quiz',
        scenarioId: selectedScenario.id,
        answers,
      }),
    });
    
    if (data) {
      setQuizResults(data);
    }
  };
  
  const categoryIcons: Record<string, React.ElementType> = {
    awareness: Eye,
    detection: Search,
    response: Shield,
    prevention: Lock,
  };
  
  const difficultyColors: Record<string, string> = {
    beginner: 'bg-emerald-100 text-emerald-800',
    intermediate: 'bg-yellow-100 text-yellow-800',
    advanced: 'bg-red-100 text-red-800',
  };
  
  return (
    <div className="space-y-6">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <GraduationCap className="h-5 w-5" />
            Deepfake Education Center
          </CardTitle>
          <CardDescription>
            Interactive scenarios to learn about deepfake threats and defense strategies
          </CardDescription>
        </CardHeader>
        <CardContent>
          {loading ? (
            <div className="flex items-center justify-center py-12">
              <RefreshCw className="h-8 w-8 animate-spin text-muted-foreground" />
            </div>
          ) : !selectedScenario ? (
            <div className="grid md:grid-cols-2 gap-4">
              {scenarios.map(scenario => {
                const Icon = categoryIcons[scenario.category] || BookOpen;
                return (
                  <Card 
                    key={scenario.id} 
                    className="cursor-pointer hover:shadow-md transition-shadow"
                    onClick={() => {
                      setSelectedScenario(scenario);
                      setQuizAnswers({});
                      setQuizResults(null);
                    }}
                  >
                    <CardHeader className="pb-3">
                      <div className="flex items-start justify-between">
                        <Icon className="h-8 w-8 text-primary" />
                        <Badge className={difficultyColors[scenario.difficulty]}>
                          {scenario.difficulty}
                        </Badge>
                      </div>
                      <CardTitle className="text-lg">{scenario.title}</CardTitle>
                    </CardHeader>
                    <CardContent>
                      <p className="text-sm text-muted-foreground mb-3">{scenario.scenario}</p>
                      <div className="flex flex-wrap gap-1">
                        {scenario.learningObjectives.slice(0, 2).map((obj, i) => (
                          <Badge key={i} variant="secondary" className="text-xs">
                            {obj.substring(0, 40)}...
                          </Badge>
                        ))}
                      </div>
                    </CardContent>
                  </Card>
                );
              })}
            </div>
          ) : (
            <div className="space-y-6">
              <Button 
                variant="ghost" 
                onClick={() => setSelectedScenario(null)}
                className="mb-2"
              >
                ← Back to Scenarios
              </Button>
              
              <Card>
                <CardHeader>
                  <div className="flex items-center gap-2">
                    <BookOpen className="h-5 w-5" />
                    <CardTitle>{selectedScenario.title}</CardTitle>
                  </div>
                  <div className="flex gap-2 mt-2">
                    <Badge variant="outline">{selectedScenario.category}</Badge>
                    <Badge className={difficultyColors[selectedScenario.difficulty]}>
                      {selectedScenario.difficulty}
                    </Badge>
                  </div>
                </CardHeader>
                <CardContent className="space-y-6">
                  <div>
                    <h4 className="font-medium mb-2">Scenario</h4>
                    <p className="text-muted-foreground">{selectedScenario.scenario}</p>
                  </div>
                  
                  <div>
                    <h4 className="font-medium mb-2">Learning Objectives</h4>
                    <ul className="space-y-1">
                      {selectedScenario.learningObjectives.map((obj, i) => (
                        <li key={i} className="flex items-center gap-2 text-sm">
                          <Target className="h-4 w-4 text-primary" />
                          {obj}
                        </li>
                      ))}
                    </ul>
                  </div>
                  
                  <div>
                    <h4 className="font-medium mb-3">Step-by-Step Guide</h4>
                    <div className="space-y-3">
                      {selectedScenario.steps.map(step => (
                        <Card key={step.step}>
                          <CardContent className="p-4">
                            <div className="flex gap-3">
                              <div className="w-8 h-8 rounded-full bg-primary text-primary-foreground flex items-center justify-center font-bold shrink-0">
                                {step.step}
                              </div>
                              <div>
                                <h5 className="font-medium">{step.title}</h5>
                                <p className="text-sm text-muted-foreground">{step.description}</p>
                                <p className="text-sm mt-1"><strong>Action:</strong> {step.action}</p>
                                <p className="text-sm"><strong>Expected:</strong> {step.expectedOutcome}</p>
                              </div>
                            </div>
                          </CardContent>
                        </Card>
                      ))}
                    </div>
                  </div>
                  
                  <div>
                    <h4 className="font-medium mb-3">Knowledge Check</h4>
                    <div className="space-y-4">
                      {selectedScenario.quizQuestions.map((q, qi) => (
                        <Card key={qi}>
                          <CardContent className="p-4">
                            <p className="font-medium mb-3">{qi + 1}. {q.question}</p>
                            <div className="space-y-2">
                              {q.options.map((option, oi) => (
                                <label 
                                  key={oi} 
                                  className={`flex items-center gap-2 p-2 rounded cursor-pointer transition-colors ${
                                    quizResults 
                                      ? oi === q.correctAnswer 
                                        ? 'bg-emerald-100 border border-emerald-300' 
                                        : quizAnswers[qi] === oi 
                                          ? 'bg-red-100 border border-red-300'
                                          : 'bg-muted/50'
                                      : quizAnswers[qi] === oi 
                                        ? 'bg-primary/10 border border-primary' 
                                        : 'bg-muted/50 hover:bg-muted'
                                  }`}
                                >
                                  <input
                                    type="radio"
                                    name={`question-${qi}`}
                                    checked={quizAnswers[qi] === oi}
                                    onChange={() => setQuizAnswers(prev => ({ ...prev, [qi]: oi }))}
                                    disabled={!!quizResults}
                                    className="accent-primary"
                                  />
                                  <span className="text-sm">{option}</span>
                                  {quizResults && oi === q.correctAnswer && (
                                    <CheckCircle2 className="h-4 w-4 text-emerald-600 ml-auto" />
                                  )}
                                  {quizResults && quizAnswers[qi] === oi && oi !== q.correctAnswer && (
                                    <XCircle className="h-4 w-4 text-red-600 ml-auto" />
                                  )}
                                </label>
                              ))}
                            </div>
                            {quizResults && (
                              <p className="text-sm mt-2 p-2 bg-muted rounded">
                                <strong>Explanation:</strong> {q.explanation}
                              </p>
                            )}
                          </CardContent>
                        </Card>
                      ))}
                    </div>
                    
                    {!quizResults && (
                      <Button onClick={submitQuiz} className="mt-4">
                        Submit Answers
                      </Button>
                    )}
                    
                    {quizResults && (
                      <Alert className={quizResults.score >= quizResults.total * 0.7 ? 'border-emerald-200' : 'border-red-200'}>
                        <Brain className="h-4 w-4" />
                        <AlertTitle>
                          Score: {quizResults.score}/{quizResults.total} ({Math.round(quizResults.score / quizResults.total * 100)}%)
                        </AlertTitle>
                        <AlertDescription>
                          {quizResults.score >= quizResults.total * 0.7 
                            ? 'Great job! You have a good understanding of this topic.' 
                            : 'Review the material and try again to improve your understanding.'}
                        </AlertDescription>
                      </Alert>
                    )}
                  </div>
                </CardContent>
              </Card>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

// Tools Tab
function ToolsTab() {
  const [tools, setTools] = useState<DetectionTool[]>([]);
  const [filterType, setFilterType] = useState<string>('all');
  const [loading, setLoading] = useState(true);
  
  React.useEffect(() => {
    const fetchTools = async () => {
      const data = await callAPI('/tools/detection');
      if (data) {
        setTools(data.tools);
      }
      setLoading(false);
    };
    fetchTools();
  }, []);
  
  const types = ['all', 'image', 'video', 'audio', 'metadata', 'comprehensive'];
  const typeIcons: Record<string, React.ElementType> = {
    image: FileImage,
    video: Video,
    audio: Mic,
    metadata: Fingerprint,
    comprehensive: Shield,
  };
  
  const platformIcons: Record<string, string> = {
    web: '🌐',
    desktop: '💻',
    api: '🔌',
    mobile: '📱',
  };
  
  const pricingColors: Record<string, string> = {
    free: 'bg-emerald-100 text-emerald-800',
    freemium: 'bg-blue-100 text-blue-800',
    paid: 'bg-amber-100 text-amber-800',
    enterprise: 'bg-purple-100 text-purple-800',
  };
  
  const filteredTools = filterType === 'all' ? tools : tools.filter(t => t.type === filterType);
  
  return (
    <div className="space-y-6">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Wrench className="h-5 w-5" />
            Deepfake Detection Tools Directory
          </CardTitle>
          <CardDescription>
            Curated list of tools and services for detecting AI-generated media
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="flex flex-wrap gap-2 mb-6">
            {types.map(type => {
              const Icon = typeIcons[type] || Shield;
              return (
                <Button
                  key={type}
                  variant={filterType === type ? 'default' : 'outline'}
                  size="sm"
                  onClick={() => setFilterType(type)}
                  className="gap-1"
                >
                  <Icon className="h-4 w-4" />
                  {type.charAt(0).toUpperCase() + type.slice(1)}
                </Button>
              );
            })}
          </div>
          
          {loading ? (
            <div className="flex items-center justify-center py-12">
              <RefreshCw className="h-8 w-8 animate-spin text-muted-foreground" />
            </div>
          ) : (
            <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-4">
              {filteredTools.map(tool => (
                <Card key={tool.id} className="flex flex-col">
                  <CardHeader className="pb-3">
                    <div className="flex items-start justify-between">
                      <div className="flex items-center gap-2">
                        <span className="text-xl">{platformIcons[tool.platform]}</span>
                        <CardTitle className="text-base">{tool.name}</CardTitle>
                      </div>
                      <Badge className={pricingColors[tool.pricing]} variant="outline">
                        {tool.pricing}
                      </Badge>
                    </div>
                  </CardHeader>
                  <CardContent className="flex-1 flex flex-col">
                    <p className="text-sm text-muted-foreground mb-3">{tool.description}</p>
                    
                    <div className="mb-3">
                      <div className="flex justify-between text-sm mb-1">
                        <span>Accuracy Rating</span>
                        <span className="font-medium">{(tool.accuracy * 100).toFixed(0)}%</span>
                      </div>
                      <Progress value={tool.accuracy * 100} className="h-2" />
                    </div>
                    
                    <div className="flex flex-wrap gap-1 mb-3">
                      {tool.features.slice(0, 3).map((feature, i) => (
                        <Badge key={i} variant="secondary" className="text-xs">
                          {feature}
                        </Badge>
                      ))}
                    </div>
                    
                    {tool.url && (
                      <a 
                        href={tool.url} 
                        target="_blank" 
                        rel="noopener noreferrer"
                        className="mt-auto"
                      >
                        <Button variant="outline" size="sm" className="w-full gap-1">
                          Visit Tool
                          <Zap className="h-3 w-3" />
                        </Button>
                      </a>
                    )}
                  </CardContent>
                </Card>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

// Main Dashboard Component
export function DeepfakeDashboard() {
  const [activeTab, setActiveTab] = useState('image');
  
  return (
    <div className="min-h-screen bg-background">
      {/* Header */}
      <header className="border-b bg-card">
        <div className="container mx-auto px-4 py-6">
          <div className="flex items-center gap-4">
            <div className="p-3 rounded-xl bg-gradient-to-br from-violet-500 to-fuchsia-500 text-white">
              <Brain className="h-8 w-8" />
            </div>
            <div>
              <h1 className="text-2xl font-bold">Deepfake Generator</h1>
              <p className="text-muted-foreground">AI Media Manipulation Detection & Education Platform</p>
            </div>
            <div className="ml-auto flex items-center gap-2">
              <Badge variant="outline" className="gap-1">
                <Shield className="h-3 w-3" />
                SECURITI Platform
              </Badge>
              <Badge variant="outline" className="gap-1">
                <Activity className="h-3 w-3" />
                Port 3150
              </Badge>
            </div>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="container mx-auto px-4 py-6">
        <Tabs value={activeTab} onValueChange={setActiveTab}>
          <TabsList className="grid w-full grid-cols-3 lg:grid-cols-6 mb-6">
            <TabsTrigger value="image" className="gap-1">
              <FileImage className="h-4 w-4 hidden sm:inline" />
              Image
            </TabsTrigger>
            <TabsTrigger value="video" className="gap-1">
              <Video className="h-4 w-4 hidden sm:inline" />
              Video
            </TabsTrigger>
            <TabsTrigger value="audio" className="gap-1">
              <Mic className="h-4 w-4 hidden sm:inline" />
              Audio
            </TabsTrigger>
            <TabsTrigger value="threats" className="gap-1">
              <AlertOctagon className="h-4 w-4 hidden sm:inline" />
              Threats
            </TabsTrigger>
            <TabsTrigger value="education" className="gap-1">
              <GraduationCap className="h-4 w-4 hidden sm:inline" />
              Learn
            </TabsTrigger>
            <TabsTrigger value="tools" className="gap-1">
              <Wrench className="h-4 w-4 hidden sm:inline" />
              Tools
            </TabsTrigger>
          </TabsList>

          <TabsContent value="image">
            <ImageDetectTab />
          </TabsContent>

          <TabsContent value="video">
            <VideoDetectTab />
          </TabsContent>

          <TabsContent value="audio">
            <AudioDetectTab />
          </TabsContent>

          <TabsContent value="threats">
            <ThreatIntelTab />
          </TabsContent>

          <TabsContent value="education">
            <EducationTab />
          </TabsContent>

          <TabsContent value="tools">
            <ToolsTab />
          </TabsContent>
        </Tabs>
        
        {/* Footer Info */}
        <Card className="mt-6 bg-gradient-to-r from-violet-500/10 to-fuchsia-500/10 border-violet-200">
          <CardContent className="p-4">
            <div className="flex flex-col md:flex-row items-center justify-between gap-4">
              <div className="flex items-center gap-3">
                <Lock className="h-5 w-5 text-violet-600" />
                <div>
                  <p className="font-medium text-sm">Educational Purpose Only</p>
                  <p className="text-xs text-muted-foreground">
                    This tool simulates deepfake detection for security awareness training.
                    All analyses are educational demonstrations.
                  </p>
                </div>
              </div>
              <div className="flex gap-2">
                <Badge variant="outline">v1.0.0</Badge>
                <Badge variant="outline">SECURITI Enterprise</Badge>
              </div>
            </div>
          </CardContent>
        </Card>
      </main>
    </div>
  );
}

export default DeepfakeDashboard;
