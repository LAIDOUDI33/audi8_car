'use client';

import React, { useState, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Progress } from '@/components/ui/progress';
import { Separator } from '@/components/ui/separator';
import { ScrollArea } from '@/components/ui/scroll-area';
import {
  Bluetooth,
  Shield,
  Search,
  Radio,
  Bug,
  Lock,
  Unlock,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Wifi,
  Cpu,
  Activity,
  Database,
  Target,
  Zap,
  Eye,
  EyeOff,
  RefreshCw,
  Play,
  StopCircle,
  FileWarning,
  Fingerprint,
  Smartphone,
  Watch,
  Headphones,
  Car,
  HeartPulse,
  Gamepad2,
  Keyboard,
  Mouse
} from 'lucide-react';

// Types
interface Device {
  id: string;
  name: string;
  address: string;
  type: string;
  manufacturer: string;
  rssi: number;
  paired: boolean;
  connected: boolean;
  version: string;
  services: string[];
  vulnerabilities: string[];
}

interface AttackResult {
  success: boolean;
  attackType: string;
  targetDevice: string;
  timestamp: string;
  details: string;
  recommendations: string[];
  riskLevel: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  simulated: boolean;
}

interface CVE {
  id: string;
  title: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  cvss: number;
  description: string;
  affectedDevices: string[];
  affectedVersions: string[];
  exploitAvailable: boolean;
  mitigation: string;
  year: number;
  category: string;
}

interface SecurityAssessment {
  overallScore: number;
  deviceInfo: {
    name: string;
    address: string;
    type: string;
    firmwareVersion: string;
  };
  findings: Array<{
    category: string;
    severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
    title: string;
    description: string;
    status: 'VULNERABLE' | 'SECURE' | 'UNKNOWN';
  }>;
  recommendations: Array<{
    priority: number;
    category: string;
    action: string;
    impact: string;
  }>;
  timestamp: string;
}

// Constants
const PORT = 3131;

// Helper functions
const getSeverityColor = (severity: string) => {
  switch (severity.toLowerCase()) {
    case 'critical': return 'bg-red-500 text-white';
    case 'high': return 'bg-orange-500 text-white';
    case 'medium': return 'bg-yellow-500 text-black';
    case 'low': return 'bg-blue-500 text-white';
    default: return 'bg-gray-500 text-white';
  }
};

const getRiskIcon = (level: string) => {
  switch (level.toLowerCase()) {
    case 'critical':
    case 'high': return <AlertTriangle className="h-5 w-5 text-red-500" />;
    case 'medium': return <AlertTriangle className="h-5 w-5 text-yellow-500" />;
    case 'low': return <AlertTriangle className="h-5 w-5 text-blue-500" />;
    default: return <Shield className="h-5 w-5" />;
  }
};

const getDeviceIcon = (type: string) => {
  const t = type.toLowerCase();
  if (t.includes('phone') || t.includes('smartphone')) return <Smartphone className="h-4 w-4" />;
  if (t.includes('watch') || t.includes('fitness') || t.includes('wearable')) return <Watch className="h-4 w-4" />;
  if (t.includes('headphone') || t.includes('audio') || t.includes('speaker')) return <Headphones className="h-4 w-4" />;
  if (t.includes('vehicle') || t.includes('car') || t.includes('tesla')) return <Car className="h-4 w-4" />;
  if (t.includes('medical') || t.includes('health')) return <HeartPulse className="h-4 w-4" />;
  if (t.includes('game') || t.includes('controller')) return <Gamepad2 className="h-4 w-4" />;
  if (t.includes('keyboard')) return <Keyboard className="h-4 w-4" />;
  if (t.includes('mouse')) return <Mouse className="h-4 w-4" />;
  return <Bluetooth className="h-4 w-4" />;
};

const getScoreColor = (score: number) => {
  if (score >= 80) return 'text-green-500';
  if (score >= 60) return 'text-yellow-500';
  if (score >= 40) return 'text-orange-500';
  return 'text-red-500';
};

const getScoreLabel = (score: number) => {
  if (score >= 90) return 'Excellent';
  if (score >= 80) return 'Good';
  if (score >= 70) return 'Fair';
  if (score >= 50) return 'Poor';
  return 'Critical';
};

// Main Component
export function BluetoothDashboard() {
  // State management
  const [activeTab, setActiveTab] = useState('attacks');
  const [isScanning, setIsScanning] = useState(false);
  const [isAttacking, setIsAttacking] = useState(false);
  const [selectedDevice, setSelectedDevice] = useState<string>('');
  const [devices, setDevices] = useState<Device[]>([]);
  const [attackResult, setAttackResult] = useState<AttackResult | null>(null);
  const [cves, setCVEs] = useState<CVE[]>([]);
  const [assessment, setAssessment] = useState<SecurityAssessment | null>(null);
  const [cveFilter, setCveFilter] = useState<string>('all');
  const [searchTerm, setSearchTerm] = useState('');
  const [pairingMethod, setPairingMethod] = useState<string>('just-works');
  const [scanDuration, setScanDuration] = useState<number>(10);

  // API call helper
  const apiCall = useCallback(async (endpoint: string, options?: RequestInit) => {
    try {
      const response = await fetch(`${endpoint}?XTransformPort=${PORT}`, {
        headers: { 'Content-Type': 'application/json', ...options?.headers },
        ...options,
      });
      return await response.json();
    } catch (error) {
      console.error('API call failed:', error);
      return null;
    }
  }, []);

  // Scan for devices
  const handleScan = useCallback(async () => {
    setIsScanning(true);
    setDevices([]);
    
    const result = await apiCall('/api/scan/devices', {
      method: 'POST',
      body: JSON.stringify({ duration: scanDuration }),
    });
    
    if (result?.devices) {
      setDevices(result.devices);
    }
    setIsScanning(false);
  }, [apiCall, scanDuration]);

  // Execute attack
  const executeAttack = useCallback(async (attackType: string) => {
    setIsAttacking(true);
    setAttackResult(null);
    
    const result = await apiCall(`/api/attack/${attackType}`, {
      method: 'POST',
      body: JSON.stringify({ targetDevice: selectedDevice || undefined }),
    });
    
    if (result) {
      setAttackResult(result);
    }
    setIsAttacking(false);
  }, [apiCall, selectedDevice]);

  // Load CVEs
  const loadCVEs = useCallback(async () => {
    const params = cveFilter !== 'all' ? `?category=${cveFilter}` : '';
    const result = await apiCall(`/api/database/cves${params}`);
    if (result?.cves) {
      setCVEs(result.cves);
    }
  }, [apiCall, cveFilter]);

  // Security assessment
  const runAssessment = useCallback(async (deviceAddress: string) => {
    const result = await apiCall('/api/assess/security', {
      method: 'POST',
      body: JSON.stringify({ deviceAddress }),
    });
    if (result) {
      setAssessment(result);
    }
  }, [apiCall]);

  // Vulnerability analysis
  const analyzeVulnerability = useCallback(async (deviceAddress?: string) => {
    const result = await apiCall('/api/analyze/vulnerability', {
      method: 'POST',
      body: JSON.stringify({ deviceAddress }),
    });
    return result;
  }, [apiCall]);

  // Initialize CVEs on mount
  React.useEffect(() => {
    loadCVEs();
  }, []);

  React.useEffect(() => {
    loadCVEs();
  }, [loadCVEs]);

  return (
    <div className="min-h-screen bg-background p-4 md:p-6">
      {/* Header */}
      <div className="mb-6">
        <div className="flex items-center gap-3 mb-2">
          <div className="p-2 rounded-lg bg-blue-500/10">
            <Bluetooth className="h-8 w-8 text-blue-500" />
          </div>
          <div>
            <h1 className="text-3xl font-bold tracking-tight">Bluetooth Exploiter</h1>
            <p className="text-muted-foreground">BLE Vulnerability Testing Tool • SECURITI Platform</p>
          </div>
          <Badge variant="outline" className="ml-auto border-blue-500/50 text-blue-500">
            SIMULATION MODE
          </Badge>
        </div>
      </div>

      {/* Main Content */}
      <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-6">
        <TabsList className="grid grid-cols-5 lg:w-full max-w-4xl">
          <TabsTrigger value="attacks" className="flex items-center gap-2">
            <Bug className="h-4 w-4" />
            <span className="hidden sm:inline">Attacks</span>
          </TabsTrigger>
          <TabsTrigger value="scanning" className="flex items-center gap-2">
            <Radio className="h-4 w-4" />
            <span className="hidden sm:inline">Scanning</span>
          </TabsTrigger>
          <TabsTrigger value="ble-analysis" className="flex items-center gap-2">
            <Cpu className="h-4 w-4" />
            <span className="hidden sm:inline">BLE Analysis</span>
          </TabsTrigger>
          <TabsTrigger value="cve-database" className="flex items-center gap-2">
            <Database className="h-4 w-4" />
            <span className="hidden sm:inline">CVE Database</span>
          </TabsTrigger>
          <TabsTrigger value="assessment" className="flex items-center gap-2">
            <Shield className="h-4 w-4" />
            <span className="hidden sm:inline">Assessment</span>
          </TabsTrigger>
        </TabsList>

        {/* ==================== ATTACKS TAB ==================== */}
        <TabsContent value="attacks" className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Attack Selection */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Target className="h-5 w-5" />
                  Attack Scenario Builder
                </CardTitle>
                <CardDescription>Select an attack type and target device to simulate</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2">
                  <Label htmlFor="target-device">Target Device (Optional)</Label>
                  <Select value={selectedDevice} onValueChange={setSelectedDevice}>
                    <SelectTrigger id="target-device">
                      <SelectValue placeholder="Select a discovered device or leave empty" />
                    </SelectTrigger>
                    <SelectContent>
                      {devices.map((device) => (
                        <SelectItem key={device.id} value={device.address}>
                          <div className="flex items-center gap-2">
                            {getDeviceIcon(device.type)}
                            <span>{device.name}</span>
                            <span className="text-muted-foreground text-xs">({device.address})</span>
                          </div>
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>

                <Separator />

                <div className="space-y-2">
                  <Label>Classic Bluetooth Attacks</Label>
                  <div className="grid grid-cols-2 gap-2">
                    <Button 
                      variant="outline" 
                      className="justify-start"
                      disabled={isAttacking}
                      onClick={() => executeAttack('blueborne')}
                    >
                      <Zap className="mr-2 h-4 w-4 text-red-500" />
                      BlueBorne RCE
                    </Button>
                    <Button 
                      variant="outline" 
                      className="justify-start"
                      disabled={isAttacking}
                      onClick={() => executeAttack('bluesmack')}
                    >
                      <Wifi className="mr-2 h-4 w-4 text-orange-500" />
                      BlueSmack DoS
                    </Button>
                    <Button 
                      variant="outline" 
                      className="justify-start"
                      disabled={isAttacking}
                      onClick={() => executeAttack('bluesnarf')}
                    >
                      <Eye className="mr-2 h-4 w-4 text-yellow-500" />
                      Bluesnarfing
                    </Button>
                    <Button 
                      variant="outline" 
                      className="justify-start"
                      disabled={isAttacking}
                      onClick={() => executeAttack('bluebug')}
                    >
                      <Bug className="mr-2 h-4 w-4 text-purple-500" />
                      BlueBug
                    </Button>
                    <Button 
                      variant="outline" 
                      className="justify-start"
                      disabled={isAttacking}
                      onClick={() => executeAttack('bluejacking')}
                    >
                      <FileWarning className="mr-2 h-4 w-4 text-blue-500" />
                      BlueJacking
                    </Button>
                  </div>
                </div>

                <Separator />

                <div className="space-y-2">
                  <Label>BLE Specific Attacks</Label>
                  <div className="grid grid-cols-2 gap-2">
                    <Button 
                      variant="outline" 
                      className="justify-start"
                      disabled={isAttacking}
                      onClick={() => executeAttack('sweyntooth')}
                    >
                      <Cpu className="mr-2 h-4 w-4 text-cyan-500" />
                      SweynTooth
                    </Button>
                    <Button 
                      variant="outline" 
                      className="justify-start"
                      disabled={isAttacking}
                      onClick={() => executeAttack('mitm')}
                    >
                      <Activity className="mr-2 h-4 w-4 text-pink-500" />
                      MITM Attack
                    </Button>
                    <Button 
                      variant="outline" 
                      className="justify-start"
                      disabled={isAttacking}
                      onClick={() => executeAttack('relay')}
                    >
                      <RefreshCw className="mr-2 h-4 w-4 text-indigo-500" />
                      Relay Attack
                    </Button>
                    <Button 
                      variant="outline" 
                      className="justify-start"
                      disabled={isAttacking}
                      onClick={() => executeAttack('heartbleed')}
                    >
                      <Unlock className="mr-2 h-4 w-4 text-red-400" />
                      BLE Heartbleed
                    </Button>
                  </div>
                </div>

                <Separator />

                <div className="space-y-2">
                  <Label htmlFor="pairing-method">Pairing Attack Method</Label>
                  <div className="flex gap-2">
                    <Select value={pairingMethod} onValueChange={setPairingMethod}>
                      <SelectTrigger id="pairing-method" className="flex-1">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="just-works">Just Works</SelectItem>
                        <SelectItem value="passkey">Passkey Entry</SelectItem>
                        <SelectItem value="numeric">Numeric Comparison</SelectItem>
                        <SelectItem value="downgrade">Downgrade Attack</SelectItem>
                      </SelectContent>
                    </Select>
                    <Button 
                      variant="destructive"
                      disabled={isAttacking}
                      onClick={() => executeAttack('pairing')}
                    >
                      {isAttacking ? (
                        <StopCircle className="mr-2 h-4 w-4 animate-pulse" />
                      ) : (
                        <Play className="mr-2 h-4 w-4" />
                      )}
                      Execute Pairing Attack
                    </Button>
                  </div>
                </div>
              </CardContent>
            </Card>

            {/* Attack Results */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Activity className="h-5 w-5" />
                  Attack Results
                </CardTitle>
                <CardDescription>Simulation output and recommendations</CardDescription>
              </CardHeader>
              <CardContent>
                {isAttacking ? (
                  <div className="flex flex-col items-center justify-center py-12 space-y-4">
                    <RefreshCw className="h-12 w-12 animate-spin text-primary" />
                    <p className="text-muted-foreground">Executing attack simulation...</p>
                    <Progress value={66} className="w-48" />
                  </div>
                ) : attackResult ? (
                  <ScrollArea className="max-h-[600px]">
                    <div className="space-y-4">
                      {/* Result Header */}
                      <div className="flex items-center justify-between p-4 rounded-lg bg-muted/50">
                        <div className="flex items-center gap-3">
                          {getRiskIcon(attackResult.riskLevel)}
                          <div>
                            <p className="font-semibold">{attackResult.attackType}</p>
                            <p className="text-sm text-muted-foreground">{attackResult.targetDevice}</p>
                          </div>
                        </div>
                        <div className="text-right">
                          <Badge className={getSeverityColor(attackResult.riskLevel)}>
                            {attackResult.riskLevel}
                          </Badge>
                          <p className="text-xs text-muted-foreground mt-1">
                            {attackResult.success ? 'Vulnerable' : 'Not Vulnerable'}
                          </p>
                        </div>
                      </div>

                      {/* Details */}
                      <div className="space-y-2">
                        <Label className="text-sm font-medium">Details</Label>
                        <p className="text-sm text-muted-foreground p-3 rounded-lg bg-card border">
                          {attackResult.details}
                        </p>
                      </div>

                      {/* Timestamp */}
                      <p className="text-xs text-muted-foreground">
                        Timestamp: {new Date(attackResult.timestamp).toLocaleString()}
                      </p>

                      {/* Recommendations */}
                      <div className="space-y-2">
                        <Label className="text-sm font-medium flex items-center gap-2">
                          <Shield className="h-4 w-4" />
                          Recommendations
                        </Label>
                        <ul className="space-y-1">
                          {attackResult.recommendations.map((rec, idx) => (
                            <li key={idx} className="text-sm p-2 rounded bg-card border-l-2 border-l-blue-500">
                              {idx + 1}. {rec}
                            </li>
                          ))}
                        </ul>
                      </div>

                      <Badge variant="secondary" className="mt-4">
                        ⚠️ Simulation Only - No actual exploitation performed
                      </Badge>
                    </div>
                  </ScrollArea>
                ) : (
                  <div className="flex flex-col items-center justify-center py-12 text-center">
                    <Target className="h-16 w-16 text-muted-foreground/30 mb-4" />
                    <p className="text-muted-foreground">Select an attack and click Execute to see results</p>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* ==================== SCANNING TAB ==================== */}
        <TabsContent value="scanning" className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {/* Scan Controls */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Radio className="h-5 w-5" />
                  Device Scanner
                </CardTitle>
                <CardDescription>Discover nearby Bluetooth/BLE devices</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2">
                  <Label htmlFor="scan-duration">Scan Duration (seconds)</Label>
                  <Input
                    id="scan-duration"
                    type="number"
                    min={5}
                    max={60}
                    value={scanDuration}
                    onChange={(e) => setScanDuration(Number(e.target.value))}
                  />
                </div>

                <Button 
                  className="w-full" 
                  onClick={handleScan}
                  disabled={isScanning}
                >
                  {isScanning ? (
                    <>
                      <RefreshCw className="mr-2 h-4 w-4 animate-spin" />
                      Scanning...
                    </>
                  ) : (
                    <>
                      <Search className="mr-2 h-4 w-4" />
                      Start Scan
                    </>
                  )}
                </Button>

                <div className="pt-4 space-y-2">
                  <div className="flex justify-between text-sm">
                    <span className="text-muted-foreground">Devices Found:</span>
                    <span className="font-semibold">{devices.length}</span>
                  </div>
                  <div className="flex justify-between text-sm">
                    <span className="text-muted-foreground">Paired Devices:</span>
                    <span className="font-semibold">{devices.filter(d => d.paired).length}</span>
                  </div>
                  <div className="flex justify-between text-sm">
                    <span className="text-muted-foreground">Connected:</span>
                    <span className="font-semibold">{devices.filter(d => d.connected).length}</span>
                  </div>
                  <div className="flex justify-between text-sm">
                    <span className="text-muted-foreground">With Vulnerabilities:</span>
                    <span className="font-semibold text-red-500">{devices.filter(d => d.vulnerabilities.length > 0).length}</span>
                  </div>
                </div>
              </CardContent>
            </Card>

            {/* Device List */}
            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Bluetooth className="h-5 w-5" />
                  Discovered Devices
                </CardTitle>
                <CardDescription>
                  {devices.length > 0 
                    ? `${devices.length} devices found - Click device for details`
                    : 'Run a scan to discover nearby devices'
                  }
                </CardDescription>
              </CardHeader>
              <CardContent>
                {devices.length > 0 ? (
                  <ScrollArea className="max-h-[500px]">
                    <div className="space-y-3">
                      {devices.map((device) => (
                        <div 
                          key={device.id}
                          className={`p-4 rounded-lg border transition-colors cursor-pointer hover:bg-muted/50 ${
                            selectedDevice === device.address ? 'border-primary bg-primary/5' : ''
                          }`}
                          onClick={() => setSelectedDevice(device.address)}
                        >
                          <div className="flex items-start justify-between">
                            <div className="flex items-center gap-3">
                              <div className={`p-2 rounded-lg ${
                                device.vulnerabilities.length > 0 
                                  ? 'bg-red-100 dark:bg-red-900/20' 
                                  : 'bg-green-100 dark:bg-green-900/20'
                              }`}>
                                {getDeviceIcon(device.type)}
                              </div>
                              <div>
                                <div className="flex items-center gap-2">
                                  <p className="font-semibold">{device.name}</p>
                                  {device.paired && <Lock className="h-3 w-3 text-green-500" />}
                                  {device.connected && <Badge variant="default" className="text-xs">Connected</Badge>}
                                </div>
                                <p className="text-sm text-muted-foreground">{device.address}</p>
                                <div className="flex items-center gap-2 mt-1">
                                  <Badge variant="outline" className="text-xs">{device.manufacturer}</Badge>
                                  <Badge variant="outline" className="text-xs">BT {device.version}</Badge>
                                  <span className="text-xs text-muted-foreground">RSSI: {device.rssi} dBm</span>
                                </div>
                              </div>
                            </div>
                            
                            {/* Vulnerability Indicators */}
                            <div className="flex flex-col items-end gap-1">
                              {device.vulnerabilities.length > 0 ? (
                                <Badge className={`${getSeverityColor('high')} text-xs`}>
                                  {device.vulnerabilities.length} VULN(s)
                                </Badge>
                              ) : (
                                <Badge variant="secondary" className="text-xs">
                                  <CheckCircle2 className="mr-1 h-3 w-3" /> Secure
                                </Badge>
                              )}
                              
                              {/* Quick Actions */}
                              <div className="flex gap-1 mt-2">
                                <Button 
                                  size="sm" 
                                  variant="ghost" 
                                  className="h-7 text-xs"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    runAssessment(device.address);
                                    setActiveTab('assessment');
                                  }}
                                >
                                  Assess
                                </Button>
                                <Button 
                                  size="sm" 
                                  variant="ghost" 
                                  className="h-7 text-xs"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    analyzeVulnerability(device.address);
                                  }}
                                >
                                  Analyze
                                </Button>
                              </div>
                            </div>
                          </div>
                          
                          {/* Services */}
                          <div className="flex flex-wrap gap-1 mt-3 pt-3 border-t">
                            {device.services.slice(0, 5).map((service) => (
                              <Badge key={service} variant="secondary" className="text-xs">
                                {service}
                              </Badge>
                            ))}
                            {device.services.length > 5 && (
                              <Badge variant="secondary" className="text-xs">
                                +{device.services.length - 5} more
                              </Badge>
                            )}
                          </div>
                          
                          {/* Vulnerability List */}
                          {device.vulnerabilities.length > 0 && (
                            <div className="mt-3 pt-3 border-t">
                              <p className="text-xs font-medium text-red-500 mb-1">Known Vulnerabilities:</p>
                              <div className="flex flex-wrap gap-1">
                                {device.vulnerabilities.map((vuln) => (
                                  <Badge key={vuln} variant="destructive" className="text-xs">
                                    {vuln}
                                  </Badge>
                                ))}
                              </div>
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  </ScrollArea>
                ) : (
                  <div className="flex flex-col items-center justify-center py-16 text-center">
                    <Radio className="h-16 w-16 text-muted-foreground/30 mb-4" />
                    <p className="text-muted-foreground mb-2">No devices discovered yet</p>
                    <p className="text-sm text-muted-foreground">Click "Start Scan" to begin discovering nearby Bluetooth devices</p>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* ==================== BLE ANALYSIS TAB ==================== */}
        <TabsContent value="ble-analysis" className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* BLE Sniffing & GATT */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Eye className="h-5 w-5" />
                  BLE Analysis Tools
                </CardTitle>
                <CardDescription>GATT enumeration, service discovery, and packet analysis</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2">
                  <Label>Target Device Address</Label>
                  <Input 
                    placeholder="e.g., 00:11:22:33:44:55"
                    value={selectedDevice}
                    onChange={(e) => setSelectedDevice(e.target.value)}
                  />
                </div>

                <div className="grid grid-cols-2 gap-2">
                  <Button 
                    variant="outline" 
                    disabled={!selectedDevice}
                    onClick={async () => {
                      const result = await apiCall('/api/scan/services', {
                        method: 'POST',
                        body: JSON.stringify({ deviceAddress: selectedDevice }),
                      });
                      alert(JSON.stringify(result, null, 2));
                    }}
                  >
                    <Search className="mr-2 h-4 w-4" />
                    Enumerate Services
                  </Button>
                  <Button 
                    variant="outline" 
                    disabled={!selectedDevice}
                    onClick={async () => {
                      const result = await apiCall('/api/scan/gatt', {
                        method: 'POST',
                        body: JSON.stringify({ deviceAddress: selectedDevice }),
                      });
                      alert(JSON.stringify(result, null, 2));
                    }}
                  >
                    <Database className="mr-2 h-4 w-4" />
                    GATT Database
                  </Button>
                </div>

                <Separator />

                <div className="space-y-3">
                  <Label className="text-sm font-medium">BLE Concepts Overview</Label>
                  
                  <div className="space-y-2">
                    <div className="p-3 rounded-lg bg-muted/50">
                      <div className="flex items-center gap-2 font-medium text-sm">
                        <Eye className="h-4 w-4 text-cyan-500" />
                        BLE Sniffing
                      </div>
                      <p className="text-xs text-muted-foreground mt-1">
                        Capture and analyze BLE advertising packets and connection data. Requires compatible hardware (nRF52840, Ubertooth).
                      </p>
                    </div>
                    
                    <div className="p-3 rounded-lg bg-muted/50">
                      <div className="flex items-center gap-2 font-medium text-sm">
                        <Database className="h-4 w-4 text-purple-500" />
                        GATT Enumeration
                      </div>
                      <p className="text-xs text-muted-foreground mt-1">
                        Discover all services, characteristics, and descriptors exposed by the BLE peripheral.
                      </p>
                    </div>
                    
                    <div className="p-3 rounded-lg bg-muted/50">
                      <div className="flex items-center gap-2 font-medium text-sm">
                        <Fingerprint className="h-4 w-4 text-orange-500" />
                        Device Fingerprinting
                      </div>
                      <p className="text-xs text-muted-foreground mt-1">
                        Identify device type, manufacturer, and firmware version from advertising data and GATT responses.
                      </p>
                    </div>
                    
                    <div className="p-3 rounded-lg bg-muted/50">
                      <div className="flex items-center gap-2 font-medium text-sm">
                        <Activity className="h-4 w-4 text-red-500" />
                        MITM Proxy
                      </div>
                      <p className="text-xs text-muted-foreground mt-1">
                        Intercept and modify BLE communications using relay/proxy techniques (BtleJuice-style).
                      </p>
                    </div>
                  </div>
                </div>
              </CardContent>
            </Card>

            {/* Device Tracking & Privacy */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Fingerprint className="h-5 w-5" />
                  Tracking & Privacy Analysis
                </CardTitle>
                <CardDescription>Device fingerprinting and privacy mode assessment</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2">
                  <Label>OUI Lookup (MAC Address Manufacturer)</Label>
                  <div className="flex gap-2">
                    <Input placeholder="Enter MAC address" className="flex-1" />
                    <Button 
                      variant="outline"
                      onClick={async () => {
                        const input = document.querySelector('input[placeholder*="MAC"]') as HTMLInputElement;
                        if (input?.value) {
                          const result = await apiCall(`/api/oui/lookup?mac=${input.value}`);
                          alert(JSON.stringify(result, null, 2));
                        }
                      }}
                    >
                      Lookup
                    </Button>
                  </div>
                </div>

                <Separator />

                <div className="space-y-3">
                  <Label className="text-sm font-medium">Privacy Mode Checks</Label>
                  
                  <div className="space-y-2">
                    <div className="flex items-center justify-between p-3 rounded-lg bg-muted/50">
                      <div className="flex items-center gap-2">
                        <EyeOff className="h-4 w-4" />
                        <span className="text-sm">Randomized Address</span>
                      </div>
                      <Badge variant="secondary">Check</Badge>
                    </div>
                    
                    <div className="flex items-center justify-between p-3 rounded-lg bg-muted/50">
                      <div className="flex items-center gap-2">
                        <Eye className="h-4 w-4" />
                        <span className="text-sm">Resolvable Private Address</span>
                      </div>
                      <Badge variant="secondary">Check</Badge>
                    </div>
                    
                    <div className="flex items-center justify-between p-3 rounded-lg bg-muted/50">
                      <div className="flex items-center gap-2">
                        <Radio className="h-4 w-4" />
                        <span className="text-sm">Advertising Interval</span>
                      </div>
                      <Badge variant="secondary">Analyze</Badge>
                    </div>
                    
                    <div className="flex items-center justify-between p-3 rounded-lg bg-muted/50">
                      <div className="flex items-center gap-2">
                        <Shield className="h-4 w-4" />
                        <span className="text-sm">IRK Rotation</span>
                      </div>
                      <Badge variant="secondary">Verify</Badge>
                    </div>
                  </div>
                </div>

                <Separator />

                <div className="space-y-3">
                  <Label className="text-sm font-medium">Encryption Level Verification</Label>
                  
                  <div className="space-y-2">
                    <div className="flex items-center justify-between p-3 rounded-lg border">
                      <span className="text-sm">LE Secure Connections (LESC)</span>
                      <div className="flex items-center gap-1">
                        <CheckCircle2 className="h-4 w-4 text-green-500" />
                        <span className="text-sm text-green-500">Supported</span>
                      </div>
                    </div>
                    
                    <div className="flex items-center justify-between p-3 rounded-lg border">
                      <span className="text-sm">AES-CCM Encryption</span>
                      <div className="flex items-center gap-1">
                        <CheckCircle2 className="h-4 w-4 text-green-500" />
                        <span className="text-sm text-green-500">Active</span>
                      </div>
                    </div>
                    
                    <div className="flex items-center justify-between p-3 rounded-lg border">
                      <span className="text-sm">Key Size (LTK)</span>
                      <div className="flex items-center gap-1">
                        <AlertTriangle className="h-4 w-4 text-yellow-500" />
                        <span className="text-sm text-yellow-500">128-bit</span>
                      </div>
                    </div>
                    
                    <div className="flex items-center justify-between p-3 rounded-lg border">
                      <span className="text-sm">Secure Connections Only Mode</span>
                      <div className="flex items-center gap-1">
                        <XCircle className="h-4 w-4 text-red-500" />
                        <span className="text-sm text-red-500">Disabled</span>
                      </div>
                    </div>
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* ==================== CVE DATABASE TAB ==================== */}
        <TabsContent value="cve-database" className="space-y-6">
          <Card>
            <CardHeader>
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                <div>
                  <CardTitle className="flex items-center gap-2">
                    <Database className="h-5 w-5" />
                    Bluetooth CVE Database
                  </CardTitle>
                  <CardDescription>Browse known Bluetooth and BLE vulnerabilities</CardDescription>
                </div>
                
                <div className="flex gap-2">
                  <Select value={cveFilter} onValueChange={setCveFilter}>
                    <SelectTrigger className="w-40">
                      <SelectValue placeholder="Category" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All Categories</SelectItem>
                      <SelectItem value="BlueBorne">BlueBorne</SelectItem>
                      <SelectItem value="Authentication">Authentication</SelectItem>
                      <SelectItem value="Encryption">Encryption</SelectItem>
                      <SelectItem value="RCE">RCE</SelectItem>
                      <SelectItem value="DoS">DoS</SelectItem>
                      <SelectItem value="SweynTooth">SweynTooth</SelectItem>
                      <SelectItem value="Injection">Injection</SelectItem>
                    </SelectContent>
                  </Select>
                  
                  <div className="relative">
                    <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                    <Input 
                      placeholder="Search CVEs..." 
                      className="pl-9 w-48"
                      value={searchTerm}
                      onChange={(e) => setSearchTerm(e.target.value)}
                    />
                  </div>
                </div>
              </div>
            </CardHeader>
            <CardContent>
              {/* Stats Bar */}
              <div className="grid grid-cols-2 md:grid-cols-5 gap-4 mb-6">
                <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/20">
                  <p className="text-2xl font-bold text-red-500">{cves.filter(c => c.severity === 'CRITICAL').length}</p>
                  <p className="text-xs text-muted-foreground">Critical</p>
                </div>
                <div className="p-3 rounded-lg bg-orange-500/10 border border-orange-500/20">
                  <p className="text-2xl font-bold text-orange-500">{cves.filter(c => c.severity === 'HIGH').length}</p>
                  <p className="text-xs text-muted-foreground">High</p>
                </div>
                <div className="p-3 rounded-lg bg-yellow-500/10 border border-yellow-500/20">
                  <p className="text-2xl font-bold text-yellow-500">{cves.filter(c => c.severity === 'MEDIUM').length}</p>
                  <p className="text-xs text-muted-foreground">Medium</p>
                </div>
                <div className="p-3 rounded-lg bg-blue-500/10 border border-blue-500/20">
                  <p className="text-2xl font-bold text-blue-500">{cves.filter(c => c.severity === 'LOW').length}</p>
                  <p className="text-xs text-muted-foreground">Low</p>
                </div>
                <div className="p-3 rounded-lg bg-green-500/10 border border-green-500/20">
                  <p className="text-2xl font-bold text-green-500">{cves.filter(c => c.exploitAvailable).length}</p>
                  <p className="text-xs text-muted-foreground">Exploits Available</p>
                </div>
              </div>

              {/* CVE List */}
              <ScrollArea className="max-h-[500px]">
                <div className="space-y-3">
                  {cves
                    .filter(cve => {
                      if (!searchTerm) return true;
                      const searchLower = searchTerm.toLowerCase();
                      return (
                        cve.id.toLowerCase().includes(searchLower) ||
                        cve.title.toLowerCase().includes(searchLower) ||
                        cve.description.toLowerCase().includes(searchLower)
                      );
                    })
                    .map((cve) => (
                    <div key={cve.id} className="p-4 rounded-lg border hover:bg-muted/50 transition-colors">
                      <div className="flex items-start justify-between gap-4">
                        <div className="flex-1">
                          <div className="flex items-center gap-2 mb-1">
                            <Badge variant="outline" className="font-mono text-xs">
                              {cve.id}
                            </Badge>
                            <Badge className={getSeverityColor(cve.severity)}>
                              {cve.severity}
                            </Badge>
                            <Badge variant="secondary" className="text-xs">
                              CVSS: {cve.cvss}
                            </Badge>
                            {cve.exploitAvailable && (
                              <Badge variant="destructive" className="text-xs">
                                Exploit Available
                              </Badge>
                            )}
                          </div>
                          
                          <h4 className="font-semibold mb-1">{cve.title}</h4>
                          <p className="text-sm text-muted-foreground line-clamp-2">{cve.description}</p>
                          
                          <div className="flex flex-wrap gap-1 mt-2">
                            <Badge variant="outline" className="text-xs">{cve.category}</Badge>
                            <Badge variant="outline" className="text-xs">{cve.year}</Badge>
                          </div>
                        </div>
                        
                        <div className="hidden md:block min-w-[200px]">
                          <p className="text-xs font-medium mb-1">Affected Devices:</p>
                          <div className="flex flex-wrap gap-1">
                            {cve.affectedDevices.slice(0, 3).map((d) => (
                              <Badge key={d} variant="secondary" className="text-xs">
                                {d}
                              </Badge>
                            ))}
                            {cve.affectedDevices.length > 3 && (
                              <Badge variant="secondary" className="text-xs">
                                +{cve.affectedDevices.length - 3}
                              </Badge>
                            )}
                          </div>
                          
                          <p className="text-xs font-medium mt-2 mb-1">Mitigation:</p>
                          <p className="text-xs text-muted-foreground line-clamp-2">{cve.mitigation}</p>
                        </div>
                      </div>
                    </div>
                  ))}
                  
                  {cves.length === 0 && (
                    <div className="text-center py-12 text-muted-foreground">
                      <Database className="h-12 w-12 mx-auto mb-4 opacity-30" />
                      <p>No CVEs found matching your criteria</p>
                    </div>
                  )}
                </div>
              </ScrollArea>
            </CardContent>
          </Card>
        </TabsContent>

        {/* ==================== ASSESSMENT TAB ==================== */}
        <TabsContent value="assessment" className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {/* Assessment Controls */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Shield className="h-5 w-5" />
                  Security Assessment
                </CardTitle>
                <CardDescription>Comprehensive device security evaluation</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="space-y-2">
                  <Label>Target Device Address</Label>
                  <Select value={selectedDevice} onValueChange={setSelectedDevice}>
                    <SelectTrigger>
                      <SelectValue placeholder="Select or enter address" />
                    </SelectTrigger>
                    <SelectContent>
                      {devices.map((device) => (
                        <SelectItem key={device.id} value={device.address}>
                          {device.name} ({device.address})
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>

                <Button 
                  className="w-full" 
                  disabled={!selectedDevice}
                  onClick={() => runAssessment(selectedDevice)}
                >
                  <Shield className="mr-2 h-4 w-4" />
                  Run Assessment
                </Button>

                {assessment && (
                  <>
                    <Separator />
                    
                    {/* Score Display */}
                    <div className="text-center py-4">
                      <div className={`inline-flex items-center justify-center w-32 h-32 rounded-full border-4 ${
                        assessment.overallScore >= 80 ? 'border-green-500' :
                        assessment.overallScore >= 60 ? 'border-yellow-500' :
                        assessment.overallScore >= 40 ? 'border-orange-500' :
                        'border-red-500'
                      }`}>
                        <div>
                          <p className={`text-4xl font-bold ${getScoreColor(assessment.overallScore)}`}>
                            {assessment.overallScore}
                          </p>
                          <p className="text-xs text-muted-foreground">out of 100</p>
                        </div>
                      </div>
                      <p className={`mt-2 font-semibold ${getScoreColor(assessment.overallScore)}`}>
                        {getScoreLabel(assessment.overallScore)} Security Posture
                      </p>
                    </div>

                    <Separator />

                    <div className="space-y-2">
                      <Label className="text-sm">Device Info</Label>
                      <div className="p-3 rounded-lg bg-muted/50 space-y-1">
                        <p className="text-sm"><strong>Name:</strong> {assessment.deviceInfo.name}</p>
                        <p className="text-sm"><strong>Address:</strong> {assessment.deviceInfo.address}</p>
                        <p className="text-sm"><strong>Type:</strong> {assessment.deviceInfo.type}</p>
                        <p className="text-sm"><strong>Firmware:</strong> {assessment.deviceInfo.firmwareVersion}</p>
                      </div>
                    </div>
                  </>
                )}
              </CardContent>
            </Card>

            {/* Assessment Findings */}
            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <FileWarning className="h-5 w-5" />
                  Assessment Findings
                </CardTitle>
                <CardDescription>
                  {assessment ? `${assessment.findings.length} findings detected` : 'Run an assessment to view findings'}
                </CardDescription>
              </CardHeader>
              <CardContent>
                {assessment ? (
                  <ScrollArea className="max-h-[500px]">
                    <div className="space-y-4">
                      {/* Findings */}
                      <div className="space-y-2">
                        <Label className="text-sm font-medium">Security Findings</Label>
                        {assessment.findings.map((finding, idx) => (
                          <div 
                            key={idx}
                            className={`p-3 rounded-lg border-l-4 ${
                              finding.status === 'SECURE' ? 'border-l-green-500 bg-green-500/5' :
                              finding.status === 'VULNERABLE' ? 'border-l-red-500 bg-red-500/5' :
                              'border-l-gray-500'
                            }`}
                          >
                            <div className="flex items-center justify-between">
                              <div className="flex items-center gap-2">
                                {finding.status === 'SECURE' ? (
                                  <CheckCircle2 className="h-4 w-4 text-green-500" />
                                ) : finding.status === 'VULNERABLE' ? (
                                  <XCircle className="h-4 w-4 text-red-500" />
                                ) : (
                                  <AlertTriangle className="h-4 w-4 text-gray-500" />
                                )}
                                <span className="font-medium text-sm">{finding.title}</span>
                              </div>
                              <div className="flex items-center gap-2">
                                <Badge variant="outline" className="text-xs">{finding.category}</Badge>
                                <Badge className={`${getSeverityColor(finding.severity)} text-xs`}>
                                  {finding.severity}
                                </Badge>
                              </div>
                            </div>
                            <p className="text-sm text-muted-foreground mt-1 ml-6">
                              {finding.description}
                            </p>
                          </div>
                        ))}
                      </div>

                      <Separator />

                      {/* Recommendations */}
                      <div className="space-y-2">
                        <Label className="text-sm font-medium flex items-center gap-2">
                          <Shield className="h-4 w-4" />
                          Remediation Recommendations
                        </Label>
                        {assessment.recommendations.map((rec, idx) => (
                          <div key={idx} className="p-3 rounded-lg bg-muted/50">
                            <div className="flex items-start gap-3">
                              <Badge variant="outline" className="mt-0.5">
                                #{rec.priority}
                              </Badge>
                              <div className="flex-1">
                                <p className="font-medium text-sm">{rec.action}</p>
                                <p className="text-xs text-muted-foreground mt-1">
                                  Category: {rec.category} | Impact: {rec.impact}
                                </p>
                              </div>
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  </ScrollArea>
                ) : (
                  <div className="flex flex-col items-center justify-center py-16 text-center">
                    <Shield className="h-16 w-16 text-muted-foreground/30 mb-4" />
                    <p className="text-muted-foreground mb-2">No assessment results yet</p>
                    <p className="text-sm text-muted-foreground">Select a device and run a security assessment</p>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>
      </Tabs>

      {/* Footer Warning */}
      <div className="mt-8 p-4 rounded-lg bg-yellow-500/10 border border-yellow-500/20">
        <div className="flex items-start gap-3">
          <AlertTriangle className="h-5 w-5 text-yellow-500 mt-0.5 shrink-0" />
          <div>
            <p className="font-semibold text-yellow-700 dark:text-yellow-400">Authorized Use Only</p>
            <p className="text-sm text-yellow-600/80 dark:text-yellow-500/80 mt-1">
              This tool is designed for authorized security testing and educational purposes only. 
              All attacks are simulated and do not perform actual exploitation. Always obtain proper 
              authorization before conducting any security testing against systems you do not own.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}

export default BluetoothDashboard;
