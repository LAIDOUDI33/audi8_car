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
import { Progress } from '@/components/ui/progress';
import { Separator } from '@/components/ui/separator';
import { ScrollArea } from '@/components/ui/scroll-area';
import {
  Upload,
  Eye,
  EyeOff,
  FileImage,
  Music,
  FileText,
  Search,
  Shield,
  Database,
  BarChart3,
  Activity,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  Download,
  Copy,
  RefreshCw,
  Lock,
  Unlock,
  Waves,
  Hash,
  Binary,
  Fingerprint
} from 'lucide-react';

// Types
interface AnalysisResult {
  success: boolean;
  timestamp: string;
  results: Record<string, unknown>;
  metadata?: Record<string, unknown>;
}

interface ToolInfo {
  id: string;
  name: string;
  category: string;
  description: string;
  techniques: string[];
  detectionDifficulty: string;
  openSource: boolean;
}

// Main Dashboard Component
export default function SteganographyDashboard() {
  const [activeTab, setActiveTab] = useState('image-hide');
  const [isLoading, setIsLoading] = useState(false);
  const [analysisResult, setAnalysisResult] = useState<AnalysisResult | null>(null);
  const [extractedMessage, setExtractedMessage] = useState('');
  const [encodedImage, setEncodedImage] = useState('');
  
  // Image hide state
  const [hideImageData, setHideImageData] = useState<File | null>(null);
  const [hideMessage, setHideMessage] = useState('');
  const [bitDepth, setBitDepth] = useState('1');
  const [channels, setChannels] = useState<string[]>(['R', 'G', 'B']);
  
  // Extract state
  const [extractImageData, setExtractImageData] = useState<File | null>(null);
  const [extractBitDepth, setExtractBitDepth] = useState('1');
  
  // Audio analysis state
  const [audioFile, setAudioFile] = useState<File | null>(null);
  const [audioAnalysisType, setAudioAnalysisType] = useState('full');
  
  // Text analysis state
  const [textInput, setTextInput] = useState('');
  
  // Detection state
  const [detectFile, setDetectFile] = useState<File | null>(null);
  const [detectType, setDetectType] = useState('statistical');
  const [sensitivity, setSensitivity] = useState('medium');

  // API helper
  const callAPI = async (endpoint: string, data: Record<string, unknown>) => {
    setIsLoading(true);
    try {
      const response = await fetch(`/api/steganography${endpoint}?XTransformPort=3141`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(data)
      });
      return await response.json();
    } catch (error) {
      console.error('API Error:', error);
      return { error: (error as Error).message };
    } finally {
      setIsLoading(false);
    }
  };

  // File to base64 converter
  const fileToBase64 = (file: File): Promise<string> => {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.readAsDataURL(file);
      reader.onload = () => (reader.result as string).split(',')[1];
      reader.onloadend = () => resolve((reader.result as string)?.split(',')[1] || '');
      reader.onerror = reject;
    });
  };

  // Handle LSB Hide
  const handleLSBHide = async () => {
    if (!hideImageData || !hideMessage) return;
    
    const imageData = await fileToBase64(hideImageData);
    const result = await callAPI('/hide/lsb', {
      imageData,
      message: hideMessage,
      bitDepth: parseInt(bitDepth),
      channels
    });
    
    if (result.success) {
      setEncodedImage(result.encodedImage);
    }
    setAnalysisResult(result);
  };

  // Handle LSB Extract
  const handleLSBExtract = async () => {
    if (!extractImageData) return;
    
    const imageData = await fileToBase64(extractImageData);
    const result = await callAPI('/extract/lsb', {
      imageData,
      bitDepth: parseInt(extractBitDepth),
      channels: ['R', 'G', 'B']
    });
    
    if (result.success) {
      setExtractedMessage(result.message);
    }
    setAnalysisResult(result);
  };

  // Handle Image Analysis
  const handleImageAnalysis = async (file: File, type: string) => {
    const imageData = await fileToBase64(file);
    const result = await callAPI('/analyze/image', {
      imageData,
      analysisType: type
    });
    setAnalysisResult(result);
  };

  // Handle Audio Analysis
  const handleAudioAnalysis = async () => {
    if (!audioFile) return;
    
    const audioData = await fileToBase64(audioFile);
    const result = await callAPI('/analyze/audio', {
      audioData,
      analysisType: audioAnalysisType
    });
    setAnalysisResult(result);
  };

  // Handle Statistical Detection
  const handleStatisticalDetection = async () => {
    if (!detectFile) return;
    
    const data = await fileToBase64(detectFile);
    const result = await callAPI('/detect/statistical', {
      data,
      dataType: detectFile.type.startsWith('image/') ? 'image' : 
                detectFile.type.startsWith('audio/') ? 'audio' : 'text',
      sensitivity
    });
    setAnalysisResult(result);
  };

  // Handle Signature Detection
  const handleSignatureDetection = async () => {
    if (!detectFile) return;
    
    const data = await fileToBase64(detectFile);
    const result = await callAPI('/detect/signature', {
      data,
      dataType: detectFile.type.startsWith('image/') ? 'image' : 
                detectFile.type.startsWith('audio/') ? 'audio' : 'text'
    });
    setAnalysisResult(result);
  };

  // Channel toggle handler
  const toggleChannel = (channel: string) => {
    setChannels(prev => 
      prev.includes(channel) 
        ? prev.filter(c => c !== channel)
        : [...prev, channel]
    );
  };

  return (
    <div className="w-full space-y-6 p-4">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-3xl font-bold tracking-tight flex items-center gap-3">
            <Shield className="h-8 w-8 text-emerald-600" />
            Steganography Suite
          </h2>
          <p className="text-muted-foreground mt-1">
            Data Hiding Detection & Analysis Platform
          </p>
        </div>
        <Badge variant="outline" className="text-sm px-4 py-2">
          <Activity className="h-4 w-4 mr-2" />
          Port 3141
        </Badge>
      </div>

      <Tabs value={activeTab} onValueChange={setActiveTab} className="w-full">
        <TabsList className="grid w-full grid-cols-6 lg:grid-cols-6">
          <TabsTrigger value="image-hide" className="flex items-center gap-1 text-xs">
            <EyeOff className="h-4 w-4" />
            <span className="hidden sm:inline">Image Hide</span>
          </TabsTrigger>
          <TabsTrigger value="image-extract" className="flex items-center gap-1 text-xs">
            <Eye className="h-4 w-4" />
            <span className="hidden sm:inline">Extract</span>
          </TabsTrigger>
          <TabsTrigger value="audio" className="flex items-center gap-1 text-xs">
            <Music className="h-4 w-4" />
            <span className="hidden sm:inline">Audio</span>
          </TabsTrigger>
          <TabsTrigger value="text" className="flex items-center gap-1 text-xs">
            <FileText className="h-4 w-4" />
            <span className="hidden sm:inline">Text</span>
          </TabsTrigger>
          <TabsTrigger value="detection" className="flex items-center gap-1 text-xs">
            <Search className="h-4 w-4" />
            <span className="hidden sm:inline">Detection</span>
          </TabsTrigger>
          <TabsTrigger value="tools" className="flex items-center gap-1 text-xs">
            <Database className="h-4 w-4" />
            <span className="hidden sm:inline">Tools</span>
          </TabsTrigger>
        </TabsList>

        {/* Image Hide Tab */}
        <TabsContent value="image-hide" className="space-y-6">
          <div className="grid lg:grid-cols-2 gap-6">
            {/* Input Section */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Lock className="h-5 w-5" />
                  LSB Data Hiding
                </CardTitle>
                <CardDescription>
                  Hide secret messages in images using Least Significant Bit encoding
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                {/* File Upload */}
                <div className="space-y-2">
                  <Label htmlFor="hide-image-upload">Carrier Image</Label>
                  <div className="border-2 border-dashed rounded-lg p-6 text-center hover:border-primary/50 transition-colors">
                    <input
                      id="hide-image-upload"
                      type="file"
                      accept="image/*"
                      onChange={(e) => setHideImageData(e.target.files?.[0] || null)}
                      className="hidden"
                    />
                    <label htmlFor="hide-image-upload" className="cursor-pointer">
                      <Upload className="h-10 w-10 mx-auto mb-2 text-muted-foreground" />
                      <p className="text-sm text-muted-foreground">
                        {hideImageData ? hideImageData.name : 'Click to upload image'}
                      </p>
                    </label>
                  </div>
                </div>

                {/* Message Input */}
                <div className="space-y-2">
                  <Label htmlFor="secret-message">Secret Message</Label>
                  <Textarea
                    id="secret-message"
                    placeholder="Enter your secret message to hide..."
                    value={hideMessage}
                    onChange={(e) => setHideMessage(e.target.value)}
                    rows={4}
                  />
                </div>

                {/* Bit Depth Selector */}
                <div className="space-y-2">
                  <Label>Bit Depth: {bitDepth} bit(s)</Label>
                  <input
                    type="range"
                    min="1"
                    max="8"
                    value={bitDepth}
                    onChange={(e) => setBitDepth(e.target.value)}
                    className="w-full"
                  />
                  <div className="flex justify-between text-xs text-muted-foreground">
                    <span>1 (Stealthy)</span>
                    <span>8 (Max Capacity)</span>
                  </div>
                </div>

                {/* Channel Selection */}
                <div className="space-y-2">
                  <Label>Target Channels</Label>
                  <div className="flex gap-2">
                    {['R', 'G', 'B', 'A'].map(ch => (
                      <Button
                        key={ch}
                        variant={channels.includes(ch) ? 'default' : 'outline'}
                        size="sm"
                        onClick={() => toggleChannel(ch)}
                        className="w-12"
                      >
                        {ch}
                      </Button>
                    ))}
                  </div>
                </div>

                <Button 
                  onClick={handleLSBHide} 
                  disabled={!hideImageData || !hideMessage || isLoading}
                  className="w-full"
                >
                  {isLoading ? (
                    <>
                      <RefreshCw className="mr-2 h-4 w-4 animate-spin" />
                      Encoding...
                    </>
                  ) : (
                    <>
                      <Lock className="mr-2 h-4 w-4" />
                      Hide Message
                    </>
                  )}
                </Button>
              </CardContent>
            </Card>

            {/* Result Section */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <FileImage className="h-5 w-5" />
                  Encoding Results
                </CardTitle>
              </CardHeader>
              <CardContent>
                {encodedImage ? (
                  <div className="space-y-4">
                    <div className="border rounded-lg overflow-hidden">
                      <img
                        src={`data:image/png;base64,${encodedImage}`}
                        alt="Encoded"
                        className="w-full h-auto max-h-80 object-contain bg-muted"
                      />
                    </div>
                    <Button variant="outline" className="w-full" onClick={() => {
                      const link = document.createElement('a');
                      link.href = `data:image/png;base64,${encodedImage}`;
                      link.download = 'stego-image.png';
                      link.click();
                    }}>
                      <Download className="mr-2 h-4 w-4" />
                      Download Encoded Image
                    </Button>
                    
                    {analysisResult?.stats && (
                      <div className="space-y-2 p-4 bg-muted rounded-lg">
                        <h4 className="font-medium text-sm">Encoding Statistics</h4>
                        <ScrollArea className="max-h-40">
                          <pre className="text-xs whitespace-pre-wrap">
                            {JSON.stringify(analysisResult.stats, null, 2)}
                          </pre>
                        </ScrollArea>
                      </div>
                    )}
                  </div>
                ) : (
                  <div className="flex flex-col items-center justify-center h-64 text-muted-foreground">
                    <Binary className="h-16 w-16 mb-4 opacity-50" />
                    <p>Encoding results will appear here</p>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* Image Extract Tab */}
        <TabsContent value="image-extract" className="space-y-6">
          <div className="grid lg:grid-cols-2 gap-6">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Unlock className="h-5 w-5" />
                  LSB Data Extraction
                </CardTitle>
                <CardDescription>
                  Extract hidden messages from steganographic images
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2">
                  <Label htmlFor="extract-image-upload">Stego Image</Label>
                  <div className="border-2 border-dashed rounded-lg p-6 text-center hover:border-primary/50 transition-colors">
                    <input
                      id="extract-image-upload"
                      type="file"
                      accept="image/*"
                      onChange={(e) => setExtractImageData(e.target.files?.[0] || null)}
                      className="hidden"
                    />
                    <label htmlFor="extract-image-upload" className="cursor-pointer">
                      <Upload className="h-10 w-10 mx-auto mb-2 text-muted-foreground" />
                      <p className="text-sm text-muted-foreground">
                        {extractImageData ? extractImageData.name : 'Click to upload stego image'}
                      </p>
                    </label>
                  </div>
                  
                  {extractImageData && (
                    <img
                      src={URL.createObjectURL(extractImageData)}
                      alt="Preview"
                      className="w-full h-48 object-contain border rounded mt-2 bg-muted"
                    />
                  )}
                </div>

                <div className="space-y-2">
                  <Label>Bit Depth for Extraction</Label>
                  <Select value={extractBitDepth} onValueChange={setExtractBitDepth}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {[1, 2, 3, 4, 5, 6, 7, 8].map(b => (
                        <SelectItem key={b} value={String(b)}>{b} bit(s)</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>

                <Button 
                  onClick={handleLSBExtract} 
                  disabled={!extractImageData || isLoading}
                  className="w-full"
                >
                  {isLoading ? (
                    <>
                      <RefreshCw className="mr-2 h-4 w-4 animate-spin" />
                      Extracting...
                    </>
                  ) : (
                    <>
                      <Unlock className="mr-2 h-4 w-4" />
                      Extract Message
                    </>
                  )}
                </Button>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Fingerprint className="h-5 w-5" />
                  Extracted Content
                </CardTitle>
              </CardHeader>
              <CardContent>
                {extractedMessage ? (
                  <div className="space-y-4">
                    <div className="p-4 bg-emerald-50 dark:bg-emerald-950 border border-emerald-200 dark:border-emerald-800 rounded-lg">
                      <div className="flex items-center justify-between mb-2">
                        <span className="text-sm font-medium text-emerald-700 dark:text-emerald-300">
                          Hidden Message Found
                        </span>
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => navigator.clipboard.writeText(extractedMessage)}
                        >
                          <Copy className="h-4 w-4" />
                        </Button>
                      </div>
                      <p className="text-sm whitespace-pre-wrap break-all">
                        {extractedMessage}
                      </p>
                    </div>
                    
                    {analysisResult && (
                      <div className="space-y-2">
                        <Label>Extraction Confidence</Label>
                        <Progress value={analysisResult.confidence || 0} className="h-2" />
                        <p className="text-xs text-muted-foreground">
                          {(analysisResult.confidence || 0).toFixed(1)}% confidence
                        </p>
                      </div>
                    )}
                  </div>
                ) : (
                  <div className="flex flex-col items-center justify-center h-64 text-muted-foreground">
                    <Hash className="h-16 w-16 mb-4 opacity-50" />
                    <p>Extracted message will appear here</p>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>

          {/* Quick Analysis */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <BarChart3 className="h-5 w-5" />
                Quick Image Analysis
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="flex flex-wrap gap-2">
                <Button
                  variant="outline"
                  onClick={() => extractImageData && handleImageAnalysis(extractImageData, 'lsb')}
                  disabled={!extractImageData}
                >
                  LSB Plane Analysis
                </Button>
                <Button
                  variant="outline"
                  onClick={() => extractImageData && handleImageAnalysis(extractImageData, 'histogram')}
                  disabled={!extractImageData}
                >
                  Histogram Analysis
                </Button>
                <Button
                  variant="outline"
                  onClick={() => extractImageData && handleImageAnalysis(extractImageData, 'entropy')}
                  disabled={!extractImageData}
                >
                  Entropy Map
                </Button>
                <Button
                  variant="outline"
                  onClick={() => extractImageData && handleImageAnalysis(extractImageData, 'chi-squared')}
                  disabled={!extractImageData}
                >
                  Chi-Squared Attack
                </Button>
                <Button
                  variant="outline"
                  onClick={() => extractImageData && handleImageAnalysis(extractImageData, 'rs')}
                  disabled={!extractImageData}
                >
                  RS Analysis
                </Button>
                <Button
                  variant="outline"
                  onClick={() => extractImageData && handleImageAnalysis(extractImageData, 'full')}
                  disabled={!extractImageData}
                >
                  Full Analysis
                </Button>
              </div>
              
              {analysisResult?.results && (
                <div className="mt-4 p-4 bg-muted rounded-lg">
                  <ScrollArea className="max-h-96">
                    <pre className="text-xs whitespace-pre-wrap">
                      {JSON.stringify(analysisResult.results, null, 2)}
                    </pre>
                  </ScrollArea>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* Audio Tab */}
        <TabsContent value="audio" className="space-y-6">
          <div className="grid lg:grid-cols-2 gap-6">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Waves className="h-5 w-5" />
                  Audio Steganalysis
                </CardTitle>
                <CardDescription>
                  Analyze audio files for hidden content using various techniques
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2">
                  <Label htmlFor="audio-upload">Audio File</Label>
                  <div className="border-2 border-dashed rounded-lg p-6 text-center hover:border-primary/50 transition-colors">
                    <input
                      id="audio-upload"
                      type="file"
                      accept="audio/*"
                      onChange={(e) => setAudioFile(e.target.files?.[0] || null)}
                      className="hidden"
                    />
                    <label htmlFor="audio-upload" className="cursor-pointer">
                      <Music className="h-10 w-10 mx-auto mb-2 text-muted-foreground" />
                      <p className="text-sm text-muted-foreground">
                        {audioFile ? audioFile.name : 'Click to upload audio file'}
                      </p>
                      <p className="text-xs text-muted-foreground mt-1">
                        Supports WAV, MP3, OGG, FLAC
                      </p>
                    </label>
                  </div>
                </div>

                <div className="space-y-2">
                  <Label>Analysis Type</Label>
                  <Select value={audioAnalysisType} onValueChange={setAudioAnalysisType}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="full">Full Analysis</SelectItem>
                      <SelectItem value="lsb">LSB Detection</SelectItem>
                      <SelectItem value="spectrogram">Spectrogram Analysis</SelectItem>
                      <SelectItem value="echo">Echo Detection</SelectItem>
                      <SelectItem value="spread">Spread Spectrum</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                <Button 
                  onClick={handleAudioAnalysis} 
                  disabled={!audioFile || isLoading}
                  className="w-full"
                >
                  {isLoading ? (
                    <>
                      <RefreshCw className="mr-2 h-4 w-4 animate-spin" />
                      Analyzing...
                    </>
                  ) : (
                    <>
                      <Search className="mr-2 h-4 w-4" />
                      Analyze Audio
                    </>
                  )}
                </Button>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>Audio Analysis Techniques</CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  {[
                    { name: 'LSB Encoding', desc: 'Detects hidden data in least significant bits of audio samples', icon: Binary },
                    { name: 'Spectrogram', desc: 'Visual analysis of frequency spectrum for hidden patterns', icon: BarChart3 },
                    { name: 'Echo Hiding', desc: 'Identifies artificial echoes used to encode information', icon: Waves },
                    { name: 'Spread Spectrum', desc: 'Detects PN sequence correlations indicating hidden signals', icon: Activity },
                  ].map((tech) => (
                    <div key={tech.name} className="flex items-start gap-3 p-3 border rounded-lg">
                      <tech.icon className="h-5 w-5 mt-0.5 text-primary" />
                      <div>
                        <h4 className="font-medium">{tech.name}</h4>
                        <p className="text-sm text-muted-foreground">{tech.desc}</p>
                      </div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Audio Results */}
          {analysisResult && (
            <Card>
              <CardHeader>
                <CardTitle>Analysis Results</CardTitle>
              </CardHeader>
              <CardContent>
                <ScrollArea className="max-h-96">
                  <pre className="text-xs whitespace-pre-wrap">
                    {JSON.stringify(analysisResult, null, 2)}
                  </pre>
                </ScrollArea>
              </CardContent>
            </Card>
          )}
        </TabsContent>

        {/* Text Tab */}
        <TabsContent value="text" className="space-y-6">
          <div className="grid lg:grid-cols-2 gap-6">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <FileText className="h-5 w-5" />
                  Text Steganography Detector
                </CardTitle>
                <CardDescription>
                  Detect hidden data encoded in text using various methods
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2">
                  <Label htmlFor="text-input">Text Content</Label>
                  <Textarea
                    id="text-input"
                    placeholder="Paste or type text to analyze..."
                    value={textInput}
                    onChange={(e) => setTextInput(e.target.value)}
                    rows={10}
                    className="font-mono text-sm"
                  />
                </div>

                <Button 
                  onClick={async () => {
                    if (!textInput) return;
                    setIsLoading(true);
                    try {
                      // Simulate text analysis - would call actual endpoint
                      const result = {
                        success: true,
                        timestamp: new Date().toISOString(),
                        results: analyzeTextLocally(textInput)
                      };
                      setAnalysisResult(result as unknown as AnalysisResult);
                    } finally {
                      setIsLoading(false);
                    }
                  }}
                  disabled={!textInput || isLoading}
                  className="w-full"
                >
                  {isLoading ? (
                    <>
                      <RefreshCw className="mr-2 h-4 w-4 animate-spin" />
                      Analyzing...
                    </>
                  ) : (
                    <>
                      <Search className="mr-2 h-4 w-4" />
                      Analyze Text
                    </>
                  )}
                </Button>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>Detection Methods</CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  {[
                    { name: 'Whitespace Encoding', desc: 'Detects SNOW-style space/tab encoding at line ends', methods: ['Trailing spaces', 'Tab sequences'] },
                    { name: 'Zero-Width Characters', desc: 'Finds invisible Unicode characters hiding data', methods: ['U+200B', 'U+200C', 'U+200D', 'U+FEFF'] },
                    { name: 'HTML Comments', desc: 'Identifies suspicious HTML comment content', methods: ['Base64 in comments', 'Large comment blocks'] },
                    { name: 'Format Abuse', desc: 'Detects misuse of JSON/XML structure', methods: ['Unused fields', 'Suspicious attributes'] },
                  ].map((method) => (
                    <div key={method.name} className="p-3 border rounded-lg">
                      <h4 className="font-medium">{method.name}</h4>
                      <p className="text-sm text-muted-foreground mt-1">{method.desc}</p>
                      <div className="flex flex-wrap gap-1 mt-2">
                        {method.methods.map(m => (
                          <Badge key={m} variant="secondary" className="text-xs">{m}</Badge>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Text Results */}
          {analysisResult && (
            <Card>
              <CardHeader>
                <CardTitle>Text Analysis Results</CardTitle>
              </CardHeader>
              <CardContent>
                <ScrollArea className="max-h-96">
                  <pre className="text-xs whitespace-pre-wrap">
                    {JSON.stringify(analysisResult.results, null, 2)}
                  </pre>
                </ScrollArea>
              </CardContent>
            </Card>
          )}
        </TabsContent>

        {/* Detection Tab */}
        <TabsContent value="detection" className="space-y-6">
          <div className="grid lg:grid-cols-2 gap-6">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Search className="h-5 w-5" />
                  Steganography Detection
                </CardTitle>
                <CardDescription>
                  Advanced detection tools for identifying steganographic content
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2">
                  <Label htmlFor="detect-file-upload">File to Analyze</Label>
                  <div className="border-2 border-dashed rounded-lg p-6 text-center hover:border-primary/50 transition-colors">
                    <input
                      id="detect-file-upload"
                      type="file"
                      onChange={(e) => setDetectFile(e.target.files?.[0] || null)}
                      className="hidden"
                    />
                    <label htmlFor="detect-file-upload" className="cursor-pointer">
                      <Upload className="h-10 w-10 mx-auto mb-2 text-muted-foreground" />
                      <p className="text-sm text-muted-foreground">
                        {detectFile ? detectFile.name : 'Click to upload any file'}
                      </p>
                    </label>
                  </div>
                </div>

                <div className="space-y-2">
                  <Label>Detection Method</Label>
                  <Select value={detectType} onValueChange={setDetectType}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="statistical">Statistical Anomaly Detection</SelectItem>
                      <SelectItem value="signature">Tool Signature Matching</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                {detectType === 'statistical' && (
                  <div className="space-y-2">
                    <Label>Sensitivity Level</Label>
                    <Select value={sensitivity} onValueChange={setSensitivity}>
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="low">Low (Fewer false positives)</SelectItem>
                        <SelectItem value="medium">Medium (Balanced)</SelectItem>
                        <SelectItem value="high">High (Maximum sensitivity)</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                )}

                <Button 
                  onClick={detectType === 'statistical' ? handleStatisticalDetection : handleSignatureDetection}
                  disabled={!detectFile || isLoading}
                  className="w-full"
                >
                  {isLoading ? (
                    <>
                      <RefreshCw className="mr-2 h-4 w-4 animate-spin" />
                      Detecting...
                    </>
                  ) : (
                    <>
                      <Shield className="mr-2 h-4 w-4" />
                      Run Detection
                    </>
                  )}
                </Button>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>Detection Overview</CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  <div className="grid grid-cols-2 gap-4">
                    <div className="p-4 bg-blue-50 dark:bg-blue-950 rounded-lg text-center">
                      <BarChart3 className="h-8 w-8 mx-auto mb-2 text-blue-600" />
                      <h4 className="font-medium">Statistical</h4>
                      <p className="text-xs text-muted-foreground">Entropy & distribution analysis</p>
                    </div>
                    <div className="p-4 bg-purple-50 dark:bg-purple-950 rounded-lg text-center">
                      <Fingerprint className="h-8 w-8 mx-auto mb-2 text-purple-600" />
                      <h4 className="font-medium">Signature</h4>
                      <p className="text-xs text-muted-foreground">Tool-specific pattern matching</p>
                    </div>
                  </div>

                  <Separator />

                  <div className="space-y-2">
                    <h4 className="font-medium">Supported Detections</h4>
                    <div className="grid grid-cols-2 gap-2 text-sm">
                      {['LSB Patterns', 'DCT Anomalies', 'Histogram Artifacts', 'Entropy Maps',
                        'Chi-Squared', 'RS Analysis', 'Echo Hiding', 'Spread Spectrum',
                        'Whitespace', 'Zero-Width Chars', 'Appended Data', 'Format Abuse'].map(item => (
                        <div key={item} className="flex items-center gap-2">
                          <CheckCircle2 className="h-3 w-3 text-green-500" />
                          <span>{item}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Detection Results */}
          {analysisResult && (
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  {(() => {
                    const verdict = (analysisResult.results as Record<string, unknown>)?.verdict as Record<string, unknown>;
                    const prob = verdict?.stegoProbability as string || '0%';
                    const numProb = parseFloat(prob);
                    
                    if (numProb > 70) return <XCircle className="h-5 w-5 text-red-500" />;
                    if (numProb > 30) return <AlertTriangle className="h-5 w-5 text-yellow-500" />;
                    return <CheckCircle2 className="h-5 w-5 text-green-500" />;
                  })()}
                  Detection Results
                </CardTitle>
              </CardHeader>
              <CardContent>
                <ScrollArea className="max-h-96">
                  <pre className="text-xs whitespace-pre-wrap">
                    {JSON.stringify(analysisResult, null, 2)}
                  </pre>
                </ScrollArea>
              </CardContent>
            </Card>
          )}
        </TabsContent>

        {/* Tools Tab */}
        <ToolsLibrary />
      </Tabs>
    </div>
  );
}

// Tools Library Component
function ToolsLibrary() {
  const [tools, setTools] = useState<ToolInfo[]>([]);
  const [loading, setLoading] = useState(false);
  const [categoryFilter, setCategoryFilter] = useState('all');
  const [searchTerm, setSearchTerm] = useState('');

  const loadTools = useCallback(async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams();
      if (categoryFilter !== 'all') params.append('category', categoryFilter);
      if (searchTerm) params.append('search', searchTerm);
      
      const response = await fetch(`/api/steganography/tools/library?XTransformPort=3141&${params}`);
      const data = await response.json();
      setTools(data.tools || []);
    } catch (error) {
      console.error('Failed to load tools:', error);
    } finally {
      setLoading(false);
    }
  }, [categoryFilter, searchTerm]);

  React.useEffect(() => {
    loadTools();
  }, [loadTools]);

  const difficultyColor = (diff: string) => {
    switch (diff) {
      case 'easy': return 'bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200';
      case 'medium': return 'bg-yellow-100 text-yellow-800 dark:bg-yellow-900 dark:text-yellow-200';
      case 'hard': return 'bg-orange-100 text-orange-800 dark:bg-orange-900 dark:text-orange-200';
      case 'very-hard': return 'bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200';
      default: return '';
    }
  };

  const categoryIcon = (cat: string) => {
    switch (cat) {
      case 'image': return <FileImage className="h-4 w-4" />;
      case 'audio': return <Music className="h-4 w-4" />;
      case 'text': return <FileText className="h-4 w-4" />;
      case 'multi':
      case 'executable':
      case 'file':
      default: return <Database className="h-4 w-4" />;
    }
  };

  return (
    <TabsContent value="tools" className="space-y-6">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Database className="h-5 w-5" />
            Steganography Tools Database
          </CardTitle>
          <CardDescription>
            Comprehensive database of known steganography tools and their detection signatures
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {/* Filters */}
          <div className="flex flex-col sm:flex-row gap-4">
            <div className="flex-1">
              <Input
                placeholder="Search tools..."
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
              />
            </div>
            <Select value={categoryFilter} onValueChange={setCategoryFilter}>
              <SelectTrigger className="w-full sm:w-48">
                <SelectValue placeholder="Category" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Categories</SelectItem>
                <SelectItem value="image">Image</SelectItem>
                <SelectItem value="audio">Audio</SelectItem>
                <SelectItem value="text">Text</SelectItem>
                <SelectItem value="video">Video</SelectItem>
                <SelectItem value="network">Network</SelectItem>
              </SelectContent>
            </Select>
            <Button variant="outline" onClick={loadTools} disabled={loading}>
              <RefreshCw className={`mr-2 h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
              Refresh
            </Button>
          </div>

          {/* Tools Grid */}
          {loading ? (
            <div className="flex items-center justify-center h-40">
              <RefreshCw className="h-8 w-8 animate-spin text-muted-foreground" />
            </div>
          ) : tools.length === 0 ? (
            <div className="text-center py-8 text-muted-foreground">
              No tools found matching your criteria.
            </div>
          ) : (
            <div className="grid md:grid-cols-2 xl:grid-cols-3 gap-4">
              {tools.map((tool) => (
                <Card key={tool.id} className="hover:shadow-md transition-shadow">
                  <CardHeader className="pb-3">
                    <div className="flex items-start justify-between">
                      <div className="flex items-center gap-2">
                        {categoryIcon(tool.category)}
                        <CardTitle className="text-base">{tool.name}</CardTitle>
                      </div>
                      <Badge variant="outline" className={`text-xs ${difficultyColor(tool.detectionDifficulty)}`}>
                        {tool.detectionDifficulty.replace('-', ' ')}
                      </Badge>
                    </div>
                    <CardDescription className="text-xs">
                      {tool.description.slice(0, 100)}...
                    </CardDescription>
                  </CardHeader>
                  <CardContent className="pt-0">
                    <div className="space-y-2">
                      <div className="flex flex-wrap gap-1">
                        {tool.techniques.map(t => (
                          <Badge key={t} variant="secondary" className="text-xs">{t}</Badge>
                        ))}
                      </div>
                      <div className="flex items-center justify-between text-xs text-muted-foreground">
                        <span className="flex items-center gap-1">
                          {tool.openSource ? (
                            <CheckCircle2 className="h-3 w-3 text-green-500" />
                          ) : (
                            <XCircle className="h-3 w-3 text-red-500" />
                          )}
                          {tool.openSource ? 'Open Source' : 'Proprietary'}
                        </span>
                        <Badge variant="outline" className="text-xs capitalize">
                          {tool.category}
                        </Badge>
                      </div>
                    </div>
                  </CardContent>
                </Card>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Technique Reference */}
      <Card>
        <CardHeader>
          <CardTitle>Technique Reference Guide</CardTitle>
          <CardDescription>
            Detailed information about steganography techniques and countermeasures
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="grid md:grid-cols-2 lg:grid-cols-4 gap-4">
            {[
              { title: 'Image Stego', techniques: ['LSB Encoding', 'DCT Manipulation', 'Palette-Based', 'Transform Domain'] },
              { title: 'Audio Stego', techniques: ['LSB Audio', 'Echo Hiding', 'Spread Spectrum', 'Phase Coding'] },
              { title: 'Text Stego', techniques: ['Whitespace', 'Syntactic', 'Semantic', 'Format Abuse'] },
              { title: 'Detection', techniques: ['Chi-Squared', 'RS Analysis', 'Histogram', 'Entropy Map'] },
            ].map(category => (
              <div key={category.title} className="p-4 border rounded-lg">
                <h4 className="font-medium mb-2">{category.title}</h4>
                <ul className="space-y-1">
                  {category.techniques.map(t => (
                    <li key={t} className="text-sm text-muted-foreground flex items-center gap-2">
                      <div className="w-1.5 h-1.5 rounded-full bg-primary" />
                      {t}
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>
    </TabsContent>
  );
}

// Local text analysis function
function analyzeTextLocally(text: string): Record<string, unknown> {
  const zeroWidthChars: Array<{ char: string; name: string; count: number }> = [];
  const zwMap: Record<string, string> = {
    '\u200B': 'Zero Width Space',
    '\u200C': 'Zero Width Non-Joiner',
    '\u200D': 'Zero Width Joiner',
    '\uFEFF': 'Zero Width No-Break Space',
    '\u2060': 'Word Joiner',
    '\u2061': 'Function Application',
    '\u2062': 'Invisible Times',
    '\u2063': 'Invisible Separator',
    '\u2064': 'Invisible Plus'
  };

  for (const [char, name] of Object.entries(zwMap)) {
    const count = (text.match(new RegExp(char, 'g')) || []).length;
    if (count > 0) {
      zeroWidthChars.push({ char: `U+${char.charCodeAt(0).toString(16).toUpperCase()}`, name, count });
    }
  }

  const lines = text.split('\n');
  const trailingSpaces = lines.filter(l => l.endsWith(' ') || l.endsWith('\t')).length;

  const htmlComments = (text.match(/<!--[\s\S]*?-->/g) || []).map(c => ({
    content: c.length > 100 ? c.slice(0, 100) + '...' : c,
    suspicious: c.length > 50 || /[A-Za-z0-9+/=]{20,}/.test(c)
  }));

  return {
    whitespaceAnalysis: {
      totalLines: lines.length,
      linesWithTrailingWhitespace: trailingSpaces,
      suspicious: trailingSpaces > lines.length * 0.3
    },
    zeroWidthCharacters: {
      totalFound: zeroWidthChars.reduce((sum, z) => sum + z.count, 0),
      types: zeroWidthChars
    },
    htmlCommentAnalysis: {
      totalComments: htmlComments.length,
      suspicious: htmlComments.some(c => c.suspicious)
    },
    overallAssessment: {
      riskLevel: (trailingSpaces > lines.length * 0.3 || zeroWidthChars.length > 0) ? 'medium' : 'low',
      indicators: [
        ...(trailingSpaces > lines.length * 0.3 ? ['Whitespace encoding'] : []),
        ...(zeroWidthChars.length > 0 ? ['Zero-width characters'] : [])
      ]
    }
  };
}
