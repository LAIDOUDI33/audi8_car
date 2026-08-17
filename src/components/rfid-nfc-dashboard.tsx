'use client';

import React, { useState, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Badge } from '@/components/ui/badge';
import { Textarea } from '@/components/ui/textarea';
import { Separator } from '@/components/ui/separator';
import { 
  RadioCard, 
  Wifi, 
  CreditCard, 
  Search, 
  Wrench, 
  Database, 
  Shield,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Copy,
  Play,
  Terminal,
  Lock,
  Unlock,
  RadioReceiver,
  Key,
  Zap,
  Activity
} from 'lucide-react';

// Types
interface MifareCloneResult {
  success: boolean;
  operation: string;
  targetCard: string;
  sourceUID: string;
  steps: Array<{ step: number; action: string; status: string; output: string }>;
  generatedCommands: string[];
  warnings: string[];
}

interface HIDCloneResult {
  success: boolean;
  format: string;
  facilityCode: number;
  cardNumber: number;
  wiegandRepresentation: { bits: number; hex: string; binary: string };
  proxmarkCommands: string[];
}

interface RelayResult {
  success: boolean;
  attackMode: string;
  attackFlow: Array<{ phase: string; description: string }>;
  mitigations: string[];
}

interface CardAnalysis {
  uid: string;
  uidBytes: number;
  bccValid: boolean;
  possibleTypes: string[];
  riskLevel: string;
  recommendations: string[];
  deepAnalysis?: any;
  cryptoAnalysis?: any;
}

// Port for the mini-service
const SERVICE_PORT = 3132;

export function RfidNfcDashboard() {
  const [activeTab, setActiveTab] = useState('rfid-clone');
  
  // RFID Clone State
  const [mifareUid, setMifareUid] = useState('');
  const [mifareType, setMifareType] = useState('mifare1k');
  const [mifareResult, setMifareResult] = useState<MifareCloneResult | null>(null);
  const [mifareLoading, setMifareLoading] = useState(false);
  
  // HID Clone State
  const [facilityCode, setFacilityCode] = useState('');
  const [cardNumber, setCardNumber] = useState('');
  const [hidFormat, setHidFormat] = useState('HID26');
  const [hidResult, setHidResult] = useState<HIDCloneResult | null>(null);
  const [hidLoading, setHidLoading] = useState(false);
  
  // NFC Relay State
  const [relayUid, setRelayUid] = useState('');
  const [relayMode, setRelayMode] = useState('full');
  const [relayReader, setRelayReader] = useState('acr122u');
  const [relayResult, setRelayResult] = useState<RelayResult | null>(null);
  const [relayLoading, setRelayLoading] = useState(false);
  
  // Analysis State
  const [analysisUid, setAnalysisUid] = useState('');
  const [deepScan, setDeepScan] = useState(true);
  const [cryptoAnalysis, setCryptoAnalysis] = useState(true);
  const [analysisResult, setAnalysisResult] = useState<CardAnalysis | null>(null);
  const [analysisLoading, setAnalysisLoading] = useState(false);
  
  // Tools State
  const [toolOperation, setToolOperation] = useState('read');
  const [toolTechnology, setToolTechnology] = useState('hf');
  const [toolCardType, setToolCardType] = useState('mifare-classic');
  const [toolCommands, setToolCommands] = useState<string[]>([]);
  
  // Cards DB State
  const [cardFilter, setCardFilter] = useState('all');
  const [vulnFilter, setVulnFilter] = useState('all');

  // API Call Helper
  const apiCall = async (endpoint: string, data: any) => {
    try {
      const response = await fetch(`/api/rfid-nfc${endpoint}?XTransformPort=${SERVICE_PORT}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(data)
      });
      return await response.json();
    } catch (error) {
      console.error('API Error:', error);
      return { success: false, error: 'Service unavailable' };
    }
  };

  const apiGet = async (endpoint: string) => {
    try {
      const response = await fetch(`/api/rfid-nfc${endpoint}?XTransformPort=${SERVICE_PORT}`);
      return await response.json();
    } catch (error) {
      console.error('API Error:', error);
      return { success: false, error: 'Service unavailable' };
    }
  };

  // Clone Operations
  const handleMifareClone = async () => {
    if (!mifareUid) return;
    setMifareLoading(true);
    const result = await apiCall('/clone/mifare', {
      uid: mifareUid,
      targetCardType: mifareType
    });
    setMifareResult(result);
    setMifareLoading(false);
  };

  const handleHIDClone = async () => {
    if (!facilityCode || !cardNumber) return;
    setHidLoading(true);
    const result = await apiCall('/clone/hid', {
      facilityCode: parseInt(facilityCode),
      cardNumber: parseInt(cardNumber),
      format: hidFormat
    });
    setHidResult(result);
    setHidLoading(false);
  };

  const handleRelayAttack = async () => {
    if (!relayUid) return;
    setRelayLoading(true);
    const result = await apiCall('/relay/nfc', {
      targetUid: relayUid,
      attackMode: relayMode,
      readerType: relayReader
    });
    setRelayResult(result);
    setRelayLoading(false);
  };

  const handleCardAnalysis = async () => {
    if (!analysisUid) return;
    setAnalysisLoading(true);
    const result = await apiCall('/analyze/card', {
      uid: analysisUid,
      deepScan,
      includeCryptoAnalysis: cryptoAnalysis
    });
    setAnalysisResult(result.analysis);
    setAnalysisLoading(false);
  };

  const generateToolCommands = async () => {
    const result = await apiCall('/tools/proxmark', {
      operation: toolOperation,
      technology: toolTechnology,
      cardType: toolCardType
    });
    setToolCommands(result.generatedCommands || []);
  };

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
  };

  const getRiskColor = (risk: string) => {
    switch (risk?.toUpperCase()) {
      case 'CRITICAL': return 'bg-red-500 text-white';
      case 'HIGH': return 'bg-orange-500 text-white';
      case 'MEDIUM': return 'bg-yellow-500 text-black';
      case 'LOW': return 'bg-green-500 text-white';
      default: return 'bg-gray-500 text-white';
    }
  };

  const getVulnerabilityIcon = (level: string) => {
    switch (level?.toUpperCase()) {
      case 'CRITICAL':
        return <XCircle className="h-5 w-5 text-red-500" />;
      case 'HIGH':
        return <AlertTriangle className="h-5 w-5 text-orange-500" />;
      case 'MEDIUM':
        return <AlertTriangle className="h-5 w-5 text-yellow-500" />;
      case 'LOW':
      case 'VERY LOW':
        return <CheckCircle2 className="h-5 w-5 text-green-500" />;
      default:
        return <Shield className="h-5 w-5 text-gray-500" />;
    }
  };

  return (
    <div className="container mx-auto p-4 space-y-6">
      {/* Header */}
      <div className="flex items-center gap-4">
        <div className="p-3 bg-gradient-to-br from-purple-600 to-blue-600 rounded-xl">
          <RadioCard className="h-8 w-8 text-white" />
        </div>
        <div>
          <h1 className="text-3xl font-bold">RFID/NFC Security Tool</h1>
          <p className="text-muted-foreground">Contactless Card Security Testing Platform</p>
        </div>
        <Badge variant="outline" className="ml-auto">
          <Activity className="h-4 w-4 mr-1" />
          Port {SERVICE_PORT}
        </Badge>
      </div>

      <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-4">
        <TabsList className="grid grid-cols-6 lg:w-full">
          <TabsTrigger value="rfid-clone" className="flex items-center gap-2">
            <RadioCard className="h-4 w-4" />
            <span className="hidden sm:inline">RFID Clone</span>
          </TabsTrigger>
          <TabsTrigger value="nfc-attacks" className="flex items-center gap-2">
            <Zap className="h-4 w-4" />
            <span className="hidden sm:inline">NFC Attacks</span>
          </TabsTrigger>
          <TabsTrigger value="analysis" className="flex items-center gap-2">
            <Search className="h-4 w-4" />
            <span className="hidden sm:inline">Analysis</span>
          </TabsTrigger>
          <TabsTrigger value="tools" className="flex items-center gap-2">
            <Wrench className="h-4 w-4" />
            <span className="hidden sm:inline">Tools</span>
          </TabsTrigger>
          <TabsTrigger value="cards-db" className="flex items-center gap-2">
            <Database className="h-4 w-4" />
            <span className="hidden sm:inline">Cards DB</span>
          </TabsTrigger>
          <TabsTrigger value="access-control" className="flex items-center gap-2">
            <Shield className="h-4 w-4" />
            <span className="hidden sm:inline">Access Ctrl</span>
          </TabsTrigger>
        </TabsList>

        {/* RFID Clone Tab */}
        <TabsContent value="rfid-clone" className="space-y-6">
          <div className="grid md:grid-cols-2 gap-6">
            {/* Mifare Clone */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <CreditCard className="h-5 w-5 text-blue-500" />
                  Mifare Clone Simulation
                </CardTitle>
                <CardDescription>
                  Simulate cloning of Mifare Classic/DESFire cards
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2">
                  <Label htmlFor="mifare-uid">Card UID (Hex)</Label>
                  <Input
                    id="mifare-uid"
                    placeholder="e.g., AABBCCDDEEFF"
                    value={mifareUid}
                    onChange={(e) => setMifareUid(e.target.value)}
                  />
                </div>
                
                <div className="space-y-2">
                  <Label>Target Card Type</Label>
                  <Select value={mifareType} onValueChange={setMifareType}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="mifare1k">Mifare Classic 1K</SelectItem>
                      <SelectItem value="mifare4k">Mifare Classic 4K</SelectItem>
                      <SelectItem value="mini">Mifare Mini</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                <Button 
                  onClick={handleMifareClone} 
                  disabled={mifareLoading || !mifareUid}
                  className="w-full"
                >
                  {mifareLoading ? (
                    <>
                      <Activity className="mr-2 h-4 w-4 animate-spin" />
                        Processing...
                      </>
                  ) : (
                    <>
                      <Play className="mr-2 h-4 w-4" />
                      Simulate Clone
                    </>
                  )}
                </Button>

                {mifareResult && (
                  <div className="mt-4 space-y-3">
                    <Separator />
                    <div className="flex items-center gap-2">
                      {mifareResult.success ? (
                        <CheckCircle2 className="h-5 w-5 text-green-500" />
                      ) : (
                        <XCircle className="h-5 w-5 text-red-500" />
                      )}
                      <span className="font-medium">Simulation Complete</span>
                    </div>
                    
                    <div className="bg-slate-900 rounded-lg p-3 max-h-48 overflow-y-auto">
                      <Terminal className="h-4 w-4 text-green-400 mb-2" />
                      <pre className="text-xs text-green-400 whitespace-pre-wrap">
                        {mifareResult.generatedCommands?.join('\n')}
                      </pre>
                    </div>
                    
                    {mifareResult.warnings?.map((warning, i) => (
                      <div key={i} className="flex items-start gap-2 p-2 bg-yellow-50 rounded text-sm">
                        <AlertTriangle className="h-4 w-4 text-yellow-600 mt-0.5 shrink-0" />
                        {warning}
                      </div>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>

            {/* HID Prox Clone */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Wifi className="h-5 w-5 text-orange-500" />
                  HID Prox Clone Simulation
                </CardTitle>
                <CardDescription>
                  Simulate cloning of 125 kHz HID Proximity cards
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <Label htmlFor="facility-code">Facility Code</Label>
                    <Input
                      id="facility-code"
                      placeholder="e.g., 123"
                      value={facilityCode}
                      onChange={(e) => setFacilityCode(e.target.value)}
                    />
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="card-number">Card Number</Label>
                    <Input
                      id="card-number"
                      placeholder="e.g., 45678"
                      value={cardNumber}
                      onChange={(e) => setCardNumber(e.target.value)}
                    />
                  </div>
                </div>
                
                <div className="space-y-2">
                  <Label>Wiegand Format</Label>
                  <Select value={hidFormat} onValueChange={setHidFormat}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="HID26">HID 26-bit</SelectItem>
                      <SelectItem value="HID34">HID 34-bit</SelectItem>
                      <SelectItem value="HID37">HID 37-bit</SelectItem>
                      <SelectItem value="HID40">HID 40-bit</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                <Button 
                  onClick={handleHIDClone} 
                  disabled={hidLoading || !facilityCode || !cardNumber}
                  className="w-full"
                >
                  {hidLoading ? (
                    <>
                      <Activity className="mr-2 h-4 w-4 animate-spin" />
                        Processing...
                      </>
                  ) : (
                    <>
                      <Unlock className="mr-2 h-4 w-4" />
                      Generate Clone Data
                    </>
                  )}
                </Button>

                {hidResult && (
                  <div className="mt-4 space-y-3">
                    <Separator />
                    <div className="grid grid-cols-2 gap-2 text-sm">
                      <div><span className="text-muted-foreground">Format:</span> {hidResult.format}</div>
                      <div><span className="text-muted-foreground">Bits:</span> {hidResult.wiegandRepresentation.bits}</div>
                      <div className="col-span-2"><span className="text-muted-foreground">Hex:</span> {hidResult.wiegandRepresentation.hex}</div>
                    </div>
                    
                    <div className="bg-slate-900 rounded-lg p-3 max-h-32 overflow-y-auto">
                      <Terminal className="h-4 w-4 text-green-400 mb-2" />
                      <pre className="text-xs text-green-400 whitespace-pre-wrap">
                        {hidResult.proxmarkCommands?.join('\n')}
                      </pre>
                    </div>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>

          {/* Attack Flow Diagram */}
          <Card>
            <CardHeader>
              <CardTitle>RFID Cloning Attack Flow</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="flex flex-wrap items-center justify-center gap-2 md:gap-4 py-8">
                <div className="flex flex-col items-center gap-2 p-4 bg-red-50 rounded-lg border border-red-200">
                  <Lock className="h-8 w-8 text-red-500" />
                  <span className="text-sm font-medium">Original Card</span>
                  <span className="text-xs text-muted-foreground">Read UID/Data</span>
                </div>
                
                <div className="text-2xl text-muted-foreground hidden md:block">→</div>
                <div className="md:hidden text-muted-rotate-90">↓</div>
                
                <div className="flex flex-col items-center gap-2 p-4 bg-blue-50 rounded-lg border border-blue-200">
                  <RadioCard className="h-8 w-8 text-blue-500" />
                  <span className="text-sm font-medium">Reader/Tool</span>
                  <span className="text-xs text-muted-foreground">Proxmark3 / PM3</span>
                </div>
                
                <div className="text-2xl text-muted-foreground hidden md:block">→</div>
                <div className="md:hidden text-muted-rotate-90">↓</div>
                
                <div className="flex flex-col items-center gap-2 p-4 bg-purple-50 rounded-lg border border-purple-200">
                  <Key className="h-8 w-8 text-purple-500" />
                  <span className="text-sm font-medium">Extract Keys</span>
                  <span className="text-xs text-muted-foreground">Nested/Hardnested</span>
                </div>
                
                <div className="text-2xl text-muted-foreground hidden md:block">→</div>
                <div className="md:hidden text-muted-rotate-90">↓</div>
                
                <div className="flex flex-col items-center gap-2 p-4 bg-green-50 rounded-lg border border-green-200">
                  <Unlock className="h-8 w-8 text-green-500" />
                  <span className="text-sm font-medium">Clone Card</span>
                  <span className="text-xs text-muted-foreground">T5577 / Magic</span>
                </div>
                
                <div className="text-2xl text-muted-foreground hidden md:block">→</div>
                <div className="md:hidden text-muted-rotate-90">↓</div>
                
                <div className="flex flex-col items-center gap-2 p-4 bg-emerald-50 rounded-lg border border-emerald-200">
                  <CheckCircle2 className="h-8 w-8 text-emerald-500" />
                  <span className="text-sm font-medium">Access Granted</span>
                  <span className="text-xs text-muted-foreground">⚠️ Vulnerable System</span>
                </div>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* NFC Attacks Tab */}
        <TabsContent value="nfc-attacks" className="space-y-6">
          <div className="grid md:grid-cols-2 gap-6">
            {/* Relay Attack */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Zap className="h-5 w-5 text-yellow-500" />
                  NFC Relay Attack
                </CardTitle>
                <CardDescription>
                  Simulate relay attack scenario between reader and card
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2">
                  <Label htmlFor="relay-uid">Target Card UID</Label>
                  <Input
                    id="relay-uid"
                    placeholder="e.g., 04AABBCCDDEEFF"
                    value={relayUid}
                    onChange={(e) => setRelayUid(e.target.value)}
                  />
                </div>
                
                <div className="space-y-2">
                  <Label>Attack Mode</Label>
                  <Select value={relayMode} onValueChange={setRelayMode}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="full">Full Relay</SelectItem>
                      <SelectItem value="partial">Partial Relay</SelectItem>
                      <SelectItem value="crypto-relay">Crypto Relay</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                <div className="space-y-2">
                  <Label>Reader Type</Label>
                  <Select value={relayReader} onValueChange={setRelayReader}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="acr122u">ACR122U</SelectItem>
                      <SelectItem value="proxmark3">Proxmark3</SelectItem>
                      <SelectItem value="pn532">PN532</SelectItem>
                      <SelectItem value="chameleon">Chameleon</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                <Button 
                  onClick={handleRelayAttack} 
                  disabled={relayLoading || !relayUid}
                  className="w-full"
                >
                  {relayLoading ? (
                    <>
                      <Activity className="mr-2 h-4 w-4 animate-spin" />
                        Simulating...
                      </>
                  ) : (
                    <>
                      <Zap className="mr-2 h-4 w-4" />
                      Run Relay Simulation
                    </>
                  )}
                </Button>

                {relayResult && (
                  <div className="mt-4 space-y-3">
                    <Separator />
                    <div className="font-medium">Attack Flow:</div>
                    <div className="space-y-2">
                      {relayResult.attackFlow?.map((phase, i) => (
                        <div key={i} className="flex items-start gap-3 p-2 bg-slate-50 rounded">
                          <Badge variant="outline">{phase.phase}</Badge>
                          <span className="text-sm">{phase.description}</span>
                        </div>
                      ))}
                    </div>
                    
                    <div className="mt-3 p-3 bg-blue-50 rounded-lg">
                      <div className="font-medium text-sm text-blue-800 mb-2">Mitigations:</div>
                      <ul className="text-xs text-blue-700 space-y-1">
                        {relayResult.mitigations?.map((m, i) => (
                          <li key={i}>• {m}</li>
                        ))}
                      </ul>
                    </div>
                  </div>
                )}
              </CardContent>
            </Card>

            {/* Attack Techniques Reference */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Shield className="h-5 w-5 text-red-500" />
                  Attack Techniques
                </CardTitle>
                <CardDescription>
                  Common attack vectors for contactless cards
                </CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-4 max-h-[500px] overflow-y-auto">
                  {[
                    { name: 'Darkside Attack', difficulty: 'Easy', target: 'Mifare Classic' },
                    { name: 'Nested Auth', difficulty: 'Medium', target: 'Mifare Classic' },
                    { name: 'Hardnested', difficulty: 'Hard', target: 'Mifare Classic' },
                    { name: 'UID Clone', difficulty: 'Trivial', target: 'All UID-based' },
                    { name: 'NFC Relay', difficulty: 'Medium', target: 'NFC Systems' },
                    { name: 'Side-Channel', difficulty: 'Hard', target: 'DESFire/iCLASS' },
                  ].map((attack, i) => (
                    <div key={i} className="flex items-center justify-between p-3 border rounded-lg hover:bg-slate-50">
                      <div>
                        <div className="font-medium">{attack.name}</div>
                        <div className="text-sm text-muted-foreground">{attack.target}</div>
                      </div>
                      <Badge 
                        variant={
                          attack.difficulty === 'Trivial' || attack.difficulty === 'Easy' ? 'destructive' :
                          attack.difficulty === 'Medium' ? 'default' : 'secondary'
                        }
                      >
                        {attack.difficulty}
                      </Badge>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* Analysis Tab */}
        <TabsContent value="analysis" className="space-y-6">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Search className="h-5 w-5 text-indigo-500" />
                Card Analysis
              </CardTitle>
              <CardDescription>
                Deep analysis of RFID/NFC cards including vulnerability assessment
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid md:grid-cols-2 lg:grid-cols-4 gap-4">
                <div className="space-y-2">
                  <Label htmlFor="analysis-uid">Card UID</Label>
                  <Input
                    id="analysis-uid"
                    placeholder="Enter card UID in hex"
                    value={analysisUid}
                    onChange={(e) => setAnalysisUid(e.target.value)}
                  />
                </div>
                
                <div className="flex items-end space-y-2">
                  <label className="flex items-center gap-2 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={deepScan}
                      onChange={(e) => setDeepScan(e.target.checked)}
                      className="rounded"
                    />
                    <span className="text-sm">Deep Scan</span>
                  </label>
                </div>
                
                <div className="flex items-end space-y-2">
                  <label className="flex items-center gap-2 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={cryptoAnalysis}
                      onChange={(e) => setCryptoAnalysis(e.target.checked)}
                      className="rounded"
                    />
                    <span className="text-sm">Crypto Analysis</span>
                  </label>
                </div>
                
                <Button 
                  onClick={handleCardAnalysis} 
                  disabled={analysisLoading || !analysisUid}
                  className="w-full"
                >
                  {analysisLoading ? (
                    <Activity className="mr-2 h-4 w-4 animate-spin" />
                  ) : (
                    <Search className="mr-2 h-4 w-4" />
                  )}
                  Analyze Card
                </Button>
              </div>

              {analysisResult && (
                <div className="mt-6 space-y-4">
                  <Separator />
                  
                  <div className="grid md:grid-cols-2 lg:grid-cols-4 gap-4">
                    <div className="p-4 bg-slate-50 rounded-lg">
                      <div className="text-sm text-muted-foreground">UID</div>
                      <div className="font-mono font-bold">{analysisResult.uid}</div>
                    </div>
                    <div className="p-4 bg-slate-50 rounded-lg">
                      <div className="text-sm text-muted-foreground">Size</div>
                      <div className="font-bold">{analysisResult.uidBytes} bytes</div>
                    </div>
                    <div className="p-4 bg-slate-50 rounded-lg">
                      <div className="text-sm text-muted-foreground">BCC Valid</div>
                      <div className="font-bold flex items-center gap-2">
                        {analysisResult.bccValid ? (
                          <CheckCircle2 className="h-4 w-4 text-green-500" />
                        ) : (
                          <XCircle className="h-4 w-4 text-red-500" />
                        )}
                        {analysisResult.bccValid.toString()}
                      </div>
                    </div>
                    <div className="p-4 bg-slate-50 rounded-lg">
                      <div className="text-sm text-muted-foreground">Risk Level</div>
                      <Badge className={getRiskColor(analysisResult.riskLevel)}>
                        {analysisResult.riskLevel}
                      </Badge>
                    </div>
                  </div>

                  <div className="grid md:grid-cols-2 gap-4">
                    <div>
                      <h4 className="font-medium mb-2">Possible Card Types</h4>
                      <div className="flex flex-wrap gap-2">
                        {analysisResult.possibleTypes?.map((type, i) => (
                          <Badge key={i} variant="outline">{type}</Badge>
                        ))}
                      </div>
                    </div>
                    
                    <div>
                      <h4 className="font-medium mb-2">Recommendations</h4>
                      <ul className="text-sm space-y-1">
                        {analysisResult.recommendations?.map((rec, i) => (
                          <li key={i} className="flex items-start gap-2">
                            <AlertTriangle className="h-4 w-4 text-yellow-500 mt-0.5 shrink-0" />
                            {rec}
                          </li>
                        ))}
                      </ul>
                    </div>
                  </div>

                  {analysisResult.cryptoAnalysis && (
                    <div className="p-4 bg-slate-900 rounded-lg text-green-400">
                      <Terminal className="h-4 w-4 mb-2" />
                      <pre className="text-xs whitespace-pre-wrap">
                        {JSON.stringify(analysisResult.cryptoAnalysis, null, 2)}
                      </pre>
                    </div>
                  )}
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* Tools Tab */}
        <TabsContent value="tools" className="space-y-6">
          <div className="grid md:grid-cols-3 gap-6">
            {/* Command Generator */}
            <Card className="md:col-span-2">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Terminal className="h-5 w-5 text-green-500" />
                  Proxmark3 Command Generator
                </CardTitle>
                <CardDescription>
                  Generate commands for common operations
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid md:grid-cols-3 gap-4">
                  <div className="space-y-2">
                    <Label>Operation</Label>
                    <Select value={toolOperation} onValueChange={setToolOperation}>
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="read">Read</SelectItem>
                        <SelectItem value="write">Write</SelectItem>
                        <SelectItem value="clone">Clone</SelectItem>
                        <SelectItem value="sim">Simulate</SelectItem>
                        <SelectItem value="sniff">Sniff</SelectItem>
                        <SelectItem value="brute">Brute Force</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  
                  <div className="space-y-2">
                    <Label>Technology</Label>
                    <Select value={toolTechnology} onValueChange={setToolTechnology}>
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="lf">LF (125 kHz)</SelectItem>
                        <SelectItem value="hf">HF (13.56 MHz)</SelectItem>
                        <SelectItem value="uhf">UHF (900 MHz)</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  
                  <div className="space-y-2">
                    <Label>Card Type</Label>
                    <Select value={toolCardType} onValueChange={setToolCardType}>
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="mifare-classic">Mifare Classic</SelectItem>
                        <SelectItem value="mifare-desfire">Mifare DESFire</SelectItem>
                        <SelectItem value="ntag">NTAG</SelectItem>
                        <SelectItem value="hid-prox">HID Prox</SelectItem>
                        <SelectItem value="em4100">EM4100</SelectItem>
                        <SelectItem value="awid">AWID</SelectItem>
                        <SelectItem value="epc-gen2">EPC Gen2</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>

                <Button onClick={generateToolCommands} className="w-full">
                  <Terminal className="mr-2 h-4 w-4" />
                  Generate Commands
                </Button>

                {toolCommands.length > 0 && (
                  <div className="relative">
                    <div className="absolute top-2 right-2 z-10">
                      <Button
                        size="sm"
                        variant="secondary"
                        onClick={() => copyToClipboard(toolCommands.join('\n'))}
                      >
                        <Copy className="h-4 w-4" />
                      </Button>
                    </div>
                    <Textarea
                      value={toolCommands.join('\n')}
                      readOnly
                      className="font-mono text-sm bg-slate-900 text-green-400 min-h-[200px]"
                    />
                  </div>
                )}
              </CardContent>
            </Card>

            {/* Quick Reference */}
            <Card>
              <CardHeader>
                <CardTitle>Quick Reference</CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-4 text-sm">
                  <div>
                    <h4 className="font-medium mb-2">Common LF Commands</h4>
                    <div className="space-y-1 font-mono text-xs bg-slate-100 p-2 rounded">
                      <div>lf search - Find cards</div>
                      <div>lf hid read - Read HID</div>
                      <div>lf hid sim - Simulate HID</div>
                      <div>lf em4100 read - Read EM4100</div>
                    </div>
                  </div>
                  
                  <div>
                    <h4 className="font-medium mb-2">Common HF Commands</h4>
                    <div className="space-y-1 font-mono text-xs bg-slate-100 p-2 rounded">
                      <div>hf 14a info - Get info</div>
                      <div>hf mf rdbl 0 A FFFFFF - Read</div>
                      <div>hf mf nested - Nested attack</div>
                      <div>hf mf hardnested - Hardnested</div>
                    </div>
                  </div>
                  
                  <div>
                    <h4 className="font-medium mb-2">Hardware Support</h4>
                    <div className="space-y-1 text-xs">
                      <div className="flex justify-between">
                        <span>Proxmark3</span>
                        <Badge variant="default">Full</Badge>
                      </div>
                      <div className="flex justify-between">
                        <span>Flipper Zero</span>
                        <Badge variant="secondary">Good</Badge>
                      </div>
                      <div className="flex justify-between">
                        <span>ACR122U</span>
                        <Badge variant="outline">Limited</Badge>
                      </div>
                    </div>
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* Cards Database Tab */}
        <TabsContent value="cards-db" className="space-y-6">
          <Card>
            <CardHeader>
              <div className="flex items-center justify-between">
                <div>
                  <CardTitle className="flex items-center gap-2">
                    <Database className="h-5 w-5 text-blue-500" />
                    Card Type Database
                  </CardTitle>
                  <CardDescription>Vulnerability information for common card types</CardDescription>
                </div>
                <div className="flex gap-2">
                  <Select value={cardFilter} onValueChange={setCardFilter}>
                    <SelectTrigger className="w-[120px]">
                      <SelectValue placeholder="Type" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All Types</SelectItem>
                      <SelectItem value="LF">LF Only</SelectItem>
                      <SelectItem value="HF">HF Only</SelectItem>
                      <SelectItem value="UHF">UHF Only</SelectItem>
                    </SelectContent>
                  </Select>
                  <Select value={vulnFilter} onValueChange={setVulnFilter}>
                    <SelectTrigger className="w-[130px]">
                      <SelectValue placeholder="Vulnerability" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All Levels</SelectItem>
                      <SelectItem value="CRITICAL">Critical</SelectItem>
                      <SelectItem value="HIGH">High</SelectItem>
                      <SelectItem value="MEDIUM">Medium</SelectItem>
                      <SelectItem value="LOW">Low</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>
            </CardHeader>
            <CardContent>
              <CardsTable typeFilter={cardFilter} vulnFilter={vulnFilter} getVulnerabilityIcon={getVulnerabilityIcon} />
            </CardContent>
          </Card>
        </TabsContent>

        {/* Access Control Tab */}
        <TabsContent value="access-control" className="space-y-6">
          <div className="grid md:grid-cols-2 gap-6">
            {/* Reader Compatibility Matrix */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <RadioReceiver className="h-5 w-5 text-purple-500" />
                  Reader Compatibility Matrix
                </CardTitle>
                <CardDescription>
                  Hardware compatibility with security tools
                </CardDescription>
              </CardHeader>
              <CardContent>
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead>
                      <tr className="border-b">
                        <th className="text-left p-2">Reader</th>
                        <th className="text-center p-2">PM3</th>
                        <th className="text-center p-2">Flipper</th>
                        <th className="text-center p-2">ACR122U</th>
                        <th className="text-center p-2">Cham.</th>
                      </tr>
                    </thead>
                    <tbody>
                      {[
                        { name: 'HID multiCLASS SE', pm3: true, flipper: true, acr: false, cham: 'partial' },
                        { name: 'HID Mini Reader', pm3: false, flipper: true, acr: true, cham: false },
                        { name: 'AWID LR-3000', pm3: true, flipper: true, acr: false, cham: false },
                        { name: 'Generic Wiegand', pm3: true, flipper: true, acr: false, cham: true },
                        { name: 'OSDP v2 Reader', pm3: 'limited', flipper: false, acr: false, cham: false },
                        { name: 'Biometric + Card', pm3: 'limited', flipper: 'partial', acr: true, cham: false },
                      ].map((reader, i) => (
                        <tr key={i} className="border-b hover:bg-slate-50">
                          <td className="p-2 font-medium">{reader.name}</td>
                          <td className="p-2 text-center">{renderCompat(reader.pm3)}</td>
                          <td className="p-2 text-center">{renderCompat(reader.flipper)}</td>
                          <td className="p-2 text-center">{renderCompat(reader.acr)}</td>
                          <td className="p-2 text-center">{renderCompat(reader.cham)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </CardContent>
            </Card>

            {/* Protocol Information */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Shield className="h-5 w-5 text-red-500" />
                  Protocol Security
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="p-4 border-l-4 border-red-500 bg-red-50">
                  <div className="font-medium text-red-800">Wiegand Protocol</div>
                  <div className="text-sm text-red-700 mt-1">
                    No encryption. Trivially tapped and cloned. All data sent in clear.
                  </div>
                  <Badge variant="destructive" className="mt-2">INSECURE</Badge>
                </div>
                
                <div className="p-4 border-l-4 border-yellow-500 bg-yellow-50">
                  <div className="font-medium text-yellow-800">OSDP Protocol</div>
                  <div className="text-sm text-yellow-700 mt-1">
                    Supports AES encryption but often misconfigured with default keys.
                  </div>
                  <Badge className="mt-2 bg-yellow-500">CONDITIONAL</Badge>
                </div>
                
                <div className="p-4 border-l-4 border-green-500 bg-green-50">
                  <div className="font-medium text-green-800">OSDP Secure Channel</div>
                  <div className="text-sm text-green-700 mt-1">
                    AES-128 encrypted communication when properly configured.
                  </div>
                  <Badge className="mt-2 bg-green-500 text-white">SECURE</Badge>
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Access Control Assessment Form */}
          <Card>
            <CardHeader>
              <CardTitle>Access Control Assessment</CardTitle>
              <CardDescription>Evaluate your access control system security</CardDescription>
            </CardHeader>
            <CardContent>
              <AccessControlForm servicePort={SERVICE_PORT} />
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}

// Sub-components
function CardsTable({ typeFilter, vulnFilter, getVulnerabilityIcon }: {
  typeFilter: string;
  vulnFilter: string;
  getVulnerabilityIcon: (level: string) => React.ReactNode;
}) {
  const [cards, setCards] = useState<any[]>([]);
  const [loading, setLoading] = useState(false);

  React.useEffect(() => {
    setLoading(true);
    fetch(`/api/rfid-nfc/cards/database?XTransformPort=${SERVICE_PORT}&type=${typeFilter !== 'all' ? typeFilter : ''}&vulnerability=${vulnFilter !== 'all' ? vulnFilter : ''}`)
      .then(res => res.json())
      .then(data => {
        setCards(data.cards || []);
        setLoading(false);
      })
      .catch(() => setLoading(false));
  }, [typeFilter, vulnFilter]);

  if (loading) {
    return <div className="text-center py-8"><Activity className="h-8 w-8 animate-spin mx-auto" /></div>;
  }

  return (
    <div className="overflow-x-auto max-h-[500px] overflow-y-auto">
      <table className="w-full text-sm">
        <thead className="sticky top-0 bg-background">
          <tr className="border-b">
            <th className="text-left p-3">Card Type</th>
            <th className="text-left p-3">Frequency</th>
            <th className="text-left p-3">Protocol</th>
            <th className="text-center p-3">Risk</th>
            <th className="text-left p-3">Main Vulnerabilities</th>
          </tr>
        </thead>
        <tbody>
          {cards.map((card, i) => (
            <tr key={i} className="border-b hover:bg-slate-50">
              <td className="p-3">
                <div className="font-medium">{card.name}</div>
                <div className="text-xs text-muted-foreground">{card.type}</div>
              </td>
              <td className="p-3">{card.frequency}</td>
              <td className="p-3 text-xs">{card.protocol}</td>
              <td className="p-3 text-center">
                <div className="flex items-center justify-center gap-1">
                  {getVulnerabilityIcon(card.vulnerability)}
                  <span className="text-xs">{card.vulnerability}</span>
                </div>
              </td>
              <td className="p-3">
                <div className="flex flex-wrap gap-1">
                  {card.vulnerabilities?.slice(0, 2).map((v: string, j: number) => (
                    <Badge key={j} variant="outline" className="text-xs">{v}</Badge>
                  ))}
                  {(card.vulnerabilities?.length || 0) > 2 && (
                    <Badge variant="outline" className="text-xs">+{card.vulnerabilities.length - 2}</Badge>
                  )}
                </div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function renderCompat(value: boolean | string) {
  if (value === true) return <CheckCircle2 className="h-5 w-5 text-green-500 mx-auto" />;
  if (value === false) return <XCircle className="h-5 w-5 text-red-300 mx-auto" />;
  if (typeof value === 'string') return <Badge variant="outline" className="text-xs">{value}</Badge>;
  return null;
}

function AccessControlForm({ servicePort }: { servicePort: number }) {
  const [readerModel, setReaderModel] = useState('generic-wiegand');
  const [protocol, setProtocol] = useState('wiegand');
  const [result, setResult] = useState<any>(null);
  const [loading, setLoading] = useState(false);

  const runAssessment = async () => {
    setLoading(true);
    try {
      const res = await fetch(`/api/rfid-nfc/assess/access-control?XTransformPort=${servicePort}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          readerModel,
          protocol,
          testTypes: ['uid-clone', 'relay', 'timing'],
          environment: 'indoor'
        })
      });
      const data = await res.json();
      setResult(data.assessment);
    } catch (error) {
      console.error(error);
    }
    setLoading(false);
  };

  return (
    <div className="space-y-4">
      <div className="grid md:grid-cols-3 gap-4">
        <div className="space-y-2">
          <Label>Reader Model</Label>
          <Select value={readerModel} onValueChange={setReaderModel}>
            <SelectTrigger>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="generic-wiegand">Generic Wiegand</SelectItem>
              <SelectItem value="hid-reader-4045">HID multiCLASS SE RP40</SelectItem>
              <SelectItem value="awid-reader">AWID LR-3000</SelectItem>
              <SelectItem value="osdp-v2-reader">OSDP v2 Compliant</SelectItem>
              <SelectItem value="biometric-reader">Biometric + Card</SelectItem>
            </SelectContent>
          </Select>
        </div>
        
        <div className="space-y-2">
          <Label>Protocol</Label>
          <Select value={protocol} onValueChange={setProtocol}>
            <SelectTrigger>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="wiegand">Wiegand</SelectItem>
              <SelectItem value="osdp">OSDP</SelectItem>
              <SelectItem value="serial">Serial</SelectItem>
              <SelectItem value="tcpip">TCP/IP</SelectItem>
            </SelectContent>
          </Select>
        </div>
        
        <div className="flex items-end">
          <Button onClick={runAssessment} disabled={loading} className="w-full">
            {loading ? <Activity className="mr-2 h-4 w-4 animate-spin" /> : <Shield className="mr-2 h-4 w-4" />}
            Run Assessment
          </Button>
        </div>
      </div>

      {result && (
        <div className="mt-6 space-y-4">
          <Separator />
          
          <div className="flex items-center gap-4">
            <span className="text-muted-foreground">Overall Risk:</span>
            <Badge className={
              result.overallRisk === 'CRITICAL' ? 'bg-red-500 text-white' :
              result.overallRisk === 'HIGH' ? 'bg-orange-500 text-white' :
              result.overallRisk === 'MEDIUM' ? 'bg-yellow-500 text-black' :
              'bg-green-500 text-white'
            }>
              {result.overallRisk}
            </Badge>
          </div>

          <div className="grid md:grid-cols-2 gap-4">
            <div>
              <h4 className="font-medium mb-2">Findings</h4>
              <div className="space-y-2">
                {result.findings?.map((finding: any, i: number) => (
                  <div key={i} className={`p-3 rounded-lg ${
                    finding.severity === 'CRITICAL' ? 'bg-red-50 border border-red-200' :
                    finding.severity === 'HIGH' ? 'bg-orange-50 border border-orange-200' :
                    'bg-yellow-50 border border-yellow-200'
                  }`}>
                    <div className="flex items-center gap-2">
                      <Badge variant={
                        finding.severity === 'CRITICAL' ? 'destructive' :
                        finding.severity === 'HIGH' ? 'default' : 'secondary'
                      }>
                        {finding.severity}
                      </Badge>
                      <span className="text-sm">{finding.finding}</span>
                    </div>
                    <div className="text-xs text-muted-foreground mt-1">{finding.recommendation}</div>
                  </div>
                ))}
              </div>
            </div>

            <div>
              <h4 className="font-medium mb-2">Test Results</h4>
              <div className="space-y-2">
                {Object.entries(result.testResults || {}).map(([key, test]: [string, any]) => (
                  <div key={key} className="p-3 bg-slate-50 rounded-lg">
                    <div className="flex items-center justify-between">
                      <span className="capitalize font-medium">{key.replace(/([A-Z])/g, ' $1')}</span>
                      <Badge variant={test.status === 'VULNERABLE' ? 'destructive' : 'outline'}>
                        {test.status}
                      </Badge>
                    </div>
                    <div className="text-xs text-muted-foreground mt-1">{test.details}</div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default RfidNfcDashboard;
