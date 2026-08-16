'use client';

import React, { useState, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Badge } from '@/components/ui/badge';
import { Progress } from '@/components/ui/progress';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Separator } from '@/components/ui/separator';
import { Textarea } from '@/components/ui/textarea';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Wifi,
  Router,
  Camera,
  Lock,
  Shield,
  Search,
  Radio,
  Cpu,
  HardDrive,
  Key,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Info,
  Zap,
  Home,
  Factory,
  FileCode,
  Network,
  Bug,
  Fingerprint,
  Eye,
  Upload,
  Play,
  RefreshCw,
  Download,
  Copy,
  Terminal,
  Globe,
  Bluetooth,
  Tv,
  Plug,
  Mic,
  Thermometer,
  Lightbulb,
} from 'lucide-react';

// Types
interface Device {
  id: string;
  ip: string;
  mac?: string;
  hostname?: string;
  vendor?: string;
  type: string;
  protocols: string[];
  ports: number[];
  riskScore: number;
}

interface Vulnerability {
  cveId: string;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  cvss: number;
  description: string;
}

interface CredentialEntry {
  username: string;
  password: string;
  products: string[];
}

const IOT_PORT = 3145;

// Helper function to call API
async function callApi(endpoint: string, options?: RequestInit): Promise<any> {
  try {
    const response = await fetch(`/?XTransformPort=${IOT_PORT}${endpoint}`, {
      headers: { 'Content-Type': 'application/json', ...options?.headers },
      ...options,
    });
    return await response.json();
  } catch (error) {
    console.error('API Error:', error);
    return { error: 'Failed to connect to IoT Hacking Lab service' };
  }
}

// Severity badge component
function SeverityBadge({ severity }: { severity: string }) {
  const variants: Record<string, { color: string; icon: React.ReactNode }> = {
    critical: { color: 'bg-red-500 text-white', icon: <AlertTriangle className="w-3 h-3" /> },
    high: { color: 'bg-orange-500 text-white', icon: <AlertTriangle className="w-3 h-3" /> },
    medium: { color: 'bg-yellow-500 text-black', icon: <Info className="w-3 h-3" /> },
    low: { color: 'bg-blue-500 text-white', icon: <Info className="w-3 h-3" /> },
    info: { color: 'bg-gray-500 text-white', icon: <Info className="w-3 h-3" /> },
  };
  
  const variant = variants[severity] || variants.info;
  
  return (
    <Badge className={`${variant.color} flex items-center gap-1`}>
      {variant.icon}
      {severity.toUpperCase()}
    </Badge>
  );
}

// Risk score component
function RiskScore({ score }: { score: number }) {
  const getColor = (score: number) => {
    if (score >= 70) return 'text-red-500';
    if (score >= 50) return 'text-orange-500';
    if (score >= 30) return 'text-yellow-500';
    return 'text-green-500';
  };
  
  const getProgressColor = (score: number) => {
    if (score >= 70) return 'bg-red-500';
    if (score >= 50) return 'bg-orange-500';
    if (score >= 30) return 'bg-yellow-500';
    return 'bg-green-500';
  };
  
  return (
    <div className="flex items-center gap-2">
      <span className={`font-bold ${getColor(score)}`}>{score}</span>
      <div className="w-20 h-2 bg-gray-200 rounded-full overflow-hidden">
        <div 
          className={`h-full ${getProgressColor(score)} transition-all`}
          style={{ width: `${score}%` }}
        />
      </div>
    </div>
  );
}

// Loading spinner
function LoadingSpinner() {
  return (
    <div className="flex items-center justify-center p-8">
      <RefreshCw className="w-6 h-6 animate-spin text-primary" />
      <span className="ml-2">Scanning...</span>
    </div>
  );
}

// Discovery Tab Component
function DiscoveryTab() {
  const [scanning, setScanning] = useState(false);
  const [devices, setDevices] = useState<Device[]>([]);
  const [subnet, setSubnet] = useState('192.168.1.0/24');
  const [upnpDevices, setUpnpDevices] = useState<any[]>([]);
  const [mdnsServices, setMdnsServices] = useState<any[]>(null);
  const [mqttBrokers, setMqttBrokers] = useState<any[]>(null);
  const [coapResources, setCoapResources] = useState<any[]>(null);
  const [shodanResults, setShodanResults] = useState<any>(null);

  const runDiscoveryScan = async () => {
    setScanning(true);
    const result = await callApi('/api/discovery/scan', {
      method: 'POST',
      body: JSON.stringify({ subnet, deepScan: true }),
    });
    if (result.success) {
      setDevices(result.devices);
    }
    setScanning(false);
  };

  const runUPnPScan = async () => {
    setScanning(true);
    const result = await callApi('/api/discovery/upnp', { method: 'POST', body: '{}' });
    if (result.success) {
      setUpnpDevices(result.devices);
    }
    setScanning(false);
  };

  const runmDNSScan = async () => {
    setScanning(true);
    const result = await callApi('/api/discovery/mdns', { method: 'POST', body: '{}' });
    if (result.success) {
      setMdnsServices(result.servicesDiscovered);
    }
    setScanning(false);
  };

  const runMQTTDiscovery = async () => {
    setScanning(true);
    const result = await callApi('/api/discovery/mqtt', { method: 'POST', body: '{}' });
    if (result.success) {
      setMqttBrokers(result.brokers);
    }
    setScanning(false);
  };

  const runCoAPScan = async () => {
    setScanning(true);
    const result = await callApi('/api/discovery/coap', { method: 'POST', body: '{}' });
    if (result.success) {
      setCoapResources(result.resources);
    }
    setScanning(false);
  };

  const runShodanSearch = async () => {
    setScanning(true);
    const result = await callApi('/api/discovery/shodan', {
      method: 'POST',
      body: JSON.stringify({ query: 'IoT device port:8080' }),
    });
    if (result.success) {
      setShodanResults(result);
    }
    setScanning(false);
  };

  return (
    <div className="space-y-4">
      {/* Scan Controls */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Search className="w-5 h-5" />
            Network Discovery
          </CardTitle>
          <CardDescription>Discover IoT devices on your network</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4 mb-4">
            <div className="space-y-2">
              <Label>Subnet</Label>
              <Input value={subnet} onChange={(e) => setSubnet(e.target.value)} placeholder="192.168.1.0/24" />
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button onClick={runDiscoveryScan} disabled={scanning}>
              {scanning ? <RefreshCw className="w-4 h-4 mr-2 animate-spin" /> : <Play className="w-4 h-4 mr-2" />}
              Full Network Scan
            </Button>
            <Button variant="outline" onClick={runUPnPScan} disabled={scanning}>
              <Radio className="w-4 h-4 mr-2" /> UPnP/SSDP
            </Button>
            <Button variant="outline" onClick={runmDNSScan} disabled={scanning}>
              <Globe className="w-4 h-4 mr-2" /> mDNS/Bonjour
            </Button>
            <Button variant="outline" onClick={runMQTTDiscovery} disabled={scanning}>
              <Wifi className="w-4 h-4 mr-2" /> MQTT Brokers
            </Button>
            <Button variant="outline" onClick={runCoAPScan} disabled={scanning}>
              <Network className="w-4 h-4 mr-2" /> CoAP Endpoints
            </Button>
            <Button variant="outline" onClick={runShodanSearch} disabled={scanning}>
              <Globe className="w-4 h-4 mr-2" /> Shodan-style Search
            </Button>
          </div>
        </CardContent>
      </Card>

      {/* Discovered Devices */}
      {devices.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>Discovered Devices ({devices.length})</CardTitle>
          </CardHeader>
          <CardContent>
            <ScrollArea className="max-h-[400px]">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>IP Address</TableHead>
                    <TableHead>Hostname</TableHead>
                    <TableHead>Vendor</TableHead>
                    <TableHead>Type</TableHead>
                    <TableHead>Protocols</TableHead>
                    <TableHead>Risk Score</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {devices.map((device) => (
                    <TableRow key={device.id}>
                      <TableCell className="font-mono">{device.ip}</TableCell>
                      <TableCell>{device.hostname}</TableCell>
                      <TableCell>{device.vendor}</TableCell>
                      <TableCell>
                        <Badge variant="secondary">{device.type}</Badge>
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-wrap gap-1">
                          {device.protocols.slice(0, 3).map((p) => (
                            <Badge key={p} variant="outline" className="text-xs">{p}</Badge>
                          ))}
                          {device.protocols.length > 3 && (
                            <Badge variant="outline" className="text-xs">+{device.protocols.length - 3}</Badge>
                          )}
                        </div>
                      </TableCell>
                      <TableCell><RiskScore score={device.riskScore} /></TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </ScrollArea>
          </CardContent>
        </Card>
      )}

      {/* UPnP Results */}
      {upnpDevices.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Radio className="w-5 h-5" />
              UPnP Devices ({upnpDevices.length})
            </CardTitle>
          </CardHeader>
          <CardContent>
            <ScrollArea className="max-h-[300px]">
              <div className="space-y-2">
                {upnpDevices.map((device, idx) => (
                  <div key={idx} className="p-3 border rounded-lg">
                    <div className="flex justify-between items-start">
                      <div>
                        <p className="font-semibold">{device.friendlyName}</p>
                        <p className="text-sm text-muted-foreground">{device.manufacturer} - {device.modelNumber}</p>
                      </div>
                      <Badge variant="outline">{device.st}</Badge>
                    </div>
                    <p className="text-xs font-mono mt-2 text-muted-foreground">{device.location}</p>
                  </div>
                ))}
              </div>
            </ScrollArea>
          </CardContent>
        </Card>
      )}

      {/* Shodan Results */}
      {shodanResults && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Globe className="w-5 h-5" />
              Shodan-style IoT Search ({shodanResults.total} total)
            </CardTitle>
          </CardHeader>
          <CardContent>
            <p className="mb-4 text-sm text-muted-foreground">
              Showing {shodanResults.matches?.length || 0} of {shodanResults.total} results for query: &quot;{shodanResults.query}&quot;
            </p>
            <ScrollArea className="max-h-[400px]">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>IP</TableHead>
                    <TableHost>Organization</TableHead>
                    <TableHead>Country</TableHead>
                    <TableHead>Ports</TableHead>
                    <TableHead>Vulns</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {shodanResults.results?.map((r: any, i: number) => (
                    <TableRow key={i}>
                      <TableCell className="font-mono">{r.ip}</TableCell>
                      <TableCell>{r.org}</TableCell>
                      <TableCell>{r.country_code}</TableCell>
                      <TableCell>{r.ports?.join(', ')}</TableCell>
                      <TableCell>
                        {r.vulns > 0 ? (
                          <Badge variant="destructive">{r.vulns} CVEs</Badge>
                        ) : (
                          <Badge variant="secondary">Clean</Badge>
                        )}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </ScrollArea>
          </CardContent>
        </Card>
      )}

      {scanning && <LoadingSpinner />}
    </div>
  );
}

// Smart Home Tab Component
function SmartHomeTab() {
  const [loading, setLoading] = useState(false);
  const [zigbeeResult, setZigbeeResult] = useState<any>(null);
  const [zwaveResult, setZwaveResult] = useState<any>(null);
  const [cameraResult, setCameraResult] = useState<any>(null);
  const [haResult, setHaResult] = useState<any>(null);
  const [tvResult, setTvResult] = useState<any>(null);
  const [plugResult, setPlugResult] = useState<any>(null);
  const [lockResult, setLockResult] = useState<any>(null);
  const [voiceResult, setVoiceResult] = useState<any>(null);
  const [targetIp, setTargetIp] = useState('');

  const runZigbeeAssessment = async () => {
    setLoading(true);
    const result = await callApi('/api/smart-home/zigbee', { method: 'POST', body: '{}' });
    setZigbeeResult(result);
    setLoading(false);
  };

  const runZwaveAnalysis = async () => {
    setLoading(true);
    const result = await callApi('/api/smart-home/zwave', { method: 'POST', body: '{}' });
    setZwaveResult(result);
    setLoading(false);
  };

  const runCameraCheck = async () => {
    setLoading(true);
    const result = await callApi('/api/smart-home/camera', {
      method: 'POST',
      body: JSON.stringify({ target: targetIp || undefined }),
    });
    setCameraResult(result);
    setLoading(false);
  };

  const runHACheck = async () => {
    setLoading(true);
    const result = await callApi('/api/smart-home/homeassistant', { method: 'POST', body: '{}' });
    setHaResult(result);
    setLoading(false);
  };

  const runTVScan = async () => {
    setLoading(true);
    const result = await callApi('/api/smart-home/tv', { method: 'POST', body: '{}' });
    setTvResult(result);
    setLoading(false);
  };

  const runPlugTest = async () => {
    setLoading(true);
    const result = await callApi('/api/smart-home/plug', { method: 'POST', body: '{}' });
    setPlugResult(result);
    setLoading(false);
  };

  const runLockAnalysis = async () => {
    setLoading(true);
    const result = await callApi('/api/smart-home/lock', { method: 'POST', body: '{}' });
    setLockResult(result);
    setLoading(false);
  };

  const runVoiceCheck = async () => {
    setLoading(true);
    const result = await callApi('/api/smart-home/voice-assistant', { method: 'POST', body: '{}' });
    setVoiceResult(result);
    setLoading(false);
  };

  return (
    <div className="space-y-4">
      {/* Target Input */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Home className="w-5 h-5" />
            Smart Home Security Analysis
          </CardTitle>
          <CardDescription>Analyze security of smart home devices and protocols</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="flex gap-4 mb-4">
            <Input
              value={targetIp}
              onChange={(e) => setTargetIp(e.target.value)}
              placeholder="Target IP address (optional)"
              className="max-w-xs"
            />
          </div>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
            <Button size="sm" onClick={runZigbeeAssessment} disabled={loading}>
              <Bluetooth className="w-4 h-4 mr-1" /> Zigbee
            </Button>
            <Button size="sm" variant="outline" onClick={runZwaveAnalysis} disabled={loading}>
              <Radio className="w-4 h-4 mr-1" /> Z-Wave
            </Button>
            <Button size="sm" variant="outline" onClick={runCameraCheck} disabled={loading}>
              <Camera className="w-4 h-4 mr-1" /> Camera
            </Button>
            <Button size="sm" variant="outline" onClick={runHACheck} disabled={loading}>
              <Home className="w-4 h-4 mr-1" /> Home Assistant
            </Button>
            <Button size="sm" variant="outline" onClick={runTVScan} disabled={loading}>
              <Tv className="w-4 h-4 mr-1" /> Smart TV
            </Button>
            <Button size="sm" variant="outline" onClick={runPlugTest} disabled={loading}>
              <Plug className="w-4 h-4 mr-1" /> Smart Plug
            </Button>
            <Button size="sm" variant="outline" onClick={runLockAnalysis} disabled={loading}>
              <Lock className="w-4 h-4 mr-1" /> Smart Lock
            </Button>
            <Button size="sm" variant="outline" onClick={runVoiceCheck} disabled={loading}>
              <Mic className="w-4 h-4 mr-1" /> Voice Assistant
            </Button>
          </div>
        </CardContent>
      </Card>

      {/* Zigbee Results */}
      {zigbeeResult && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Bluetooth className="w-5 h-5" />
              Zigbee Assessment
              <SeverityBadge severity={zigbeeResult.securityLevel === 'secure' ? 'low' : zigbeeResult.securityLevel === 'insecure' ? 'high' : 'critical'} />
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
              <div className="p-3 bg-muted rounded-lg">
                <p className="text-sm text-muted-foreground">Network ID</p>
                <p className="font-mono font-bold">{zigbeeResult.networkId}</p>
              </div>
              <div className="p-3 bg-muted rounded-lg">
                <p className="text-sm text-muted-foreground">Channel</p>
                <p className="font-bold">{zigbeeResult.channel}</p>
              </div>
              <div className="p-3 bg-muted rounded-lg">
                <p className="text-sm text-muted-foreground">PAN ID</p>
                <p className="font-mono font-bold">0x{zigbeeResult.panId?.toString(16)}</p>
              </div>
              <div className="p-3 bg-muted rounded-lg">
                <p className="text-sm text-muted-foreground">Devices</p>
                <p className="font-bold">{zigbeeResult.devices?.length}</p>
              </div>
            </div>

            {zigbeeResult.devices && (
              <div>
                <h4 className="font-semibold mb-2">Discovered Devices</h4>
                <ScrollArea className="max-h-[200px]">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Type</TableHead>
                        <TableHead>Model</TableHead>
                        <TableHead>Manufacturer</TableHead>
                        <TableHead>Insecure Join</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {zigbeeResult.devices.map((d: any, i: number) => (
                        <TableRow key={i}>
                          <TableCell><Badge variant="outline">{d.type}</Badge></TableCell>
                          <TableCell>{d.model}</TableCell>
                          <TableCell>{d.manufacturer}</TableCell>
                          <TableCell>
                            {d.insecureJoin ? (
                              <XCircle className="w-4 h-4 text-red-500" />
                            ) : (
                              <CheckCircle2 className="w-4 h-4 text-green-500" />
                            )}
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </ScrollArea>
              </div>
            )}

            {zigbeeResult.vulnerabilities?.length > 0 && (
              <div>
                <h4 className="font-semibold mb-2 text-destructive">Vulnerabilities Found</h4>
                <div className="space-y-2">
                  {zigbeeResult.vulnerabilities.map((v: any, i: number) => (
                    <div key={i} className="p-3 border border-destructive/30 rounded-lg bg-destructive/5">
                      <div className="flex items-center gap-2 mb-1">
                        <SeverityBadge severity={v.severity} />
                        <span className="font-semibold">{v.title}</span>
                      </div>
                      <p className="text-sm text-muted-foreground">{v.description}</p>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {/* Camera Results */}
      {cameraResult && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Camera className="w-5 h-5" />
              Camera Security Analysis
              <RiskScore score={cameraResult.riskScore} />
            </CardTitle>
            <CardDescription>{cameraResult.manufacturer} {cameraResult.model} @ {cameraResult.ip}</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
              <div className={`p-3 rounded-lg ${cameraResult.rtspAccessible ? 'bg-red-100 dark:bg-red-900/30' : 'bg-green-100 dark:bg-green-900/30'}`}>
                <p className="text-sm text-muted-foreground">RTSP Access</p>
                <p className="font-bold flex items-center gap-1">
                  {cameraResult.rtspAccessible ? <XCircle className="w-4 h-4 text-red-500" /> : <CheckCircle2 className="w-4 h-4 text-green-500" />}
                  {cameraResult.rtspAccessible ? 'Open' : 'Secured'}
                </p>
              </div>
              <div className={`p-3 rounded-lg ${cameraResult.defaultCredentials?.some((c: any) => c.valid) ? 'bg-red-100 dark:bg-red-900/30' : 'bg-green-100 dark:bg-green-900/30'}`}>
                <p className="text-sm text-muted-foreground">Default Creds</p>
                <p className="font-bold flex items-center gap-1">
                  {cameraResult.defaultCredentials?.some((c: any) => c.valid) ? <XCircle className="w-4 h-4 text-red-500" /> : <CheckCircle2 className="w-4 h-4 text-green-500" />}
                  {cameraResult.defaultCredentials?.filter((c: any) => c.valid).length || 0} Valid
                </p>
              </div>
              <div className={`p-3 rounded-lg ${cameraResult.firmwareVulnerable ? 'bg-red-100 dark:bg-red-900/30' : 'bg-green-100 dark:bg-green-900/30'}`}>
                <p className="text-sm text-muted-foreground">Firmware</p>
                <p className="font-bold flex items-center gap-1">
                  {cameraResult.firmwareVulnerable ? <AlertTriangle className="w-4 h-4 text-yellow-500" /> : <CheckCircle2 className="w-4 h-4 text-green-500" />}
                  {cameraResult.firmwareVulnerable ? 'Vulnerable' : 'OK'}
                </p>
              </div>
              <div className="p-3 bg-muted rounded-lg">
                <p className="text-sm text-muted-foreground">Open Ports</p>
                <p className="font-bold font-mono">{cameraResult.openPorts?.join(', ') || 'None'}</p>
              </div>
            </div>

            {cameraResult.findings?.length > 0 && (
              <div>
                <h4 className="font-semibold mb-2">Findings</h4>
                <div className="space-y-2">
                  {cameraResult.findings.map((f: any, i: number) => (
                    <div key={i} className="p-3 border rounded-lg">
                      <div className="flex items-center gap-2 mb-1">
                        <SeverityBadge severity={f.severity} />
                        <span className="font-medium">{f.title}</span>
                      </div>
                      <p className="text-sm text-muted-foreground">{f.description}</p>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {/* Z-Wave Results */}
      {zwaveResult && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Radio className="w-5 h-5" />
              Z-Wave Protocol Analysis
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
              <div className="p-3 bg-muted rounded-lg">
                <p className="text-sm text-muted-foreground">Home ID</p>
                <p className="font-mono font-bold">{zwaveResult.networkInfo?.homeId}</p>
              </div>
              <div className="p-3 bg-muted rounded-lg">
                <p className="text-sm text-muted-foreground">Devices</p>
                <p className="font-bold">{zwaveResult.devices?.length}</p>
              </div>
              <div className="p-3 bg-muted rounded-lg">
                <p className="text-sm text-muted-foreground">S2 Supported</p>
                <p className="font-bold">{zwaveResult.securityAssessment?.s2Supported ? 'Yes' : 'No'}</p>
              </div>
              <div className="p-3 bg-muted rounded-lg">
                <p className="text-sm text-muted-foreground">Insecure Devices</p>
                <p className="font-bold text-destructive">{zwaveResult.securityAssessment?.insecureDevices}</p>
              </div>
            </div>
          </CardContent>
        </Card>
      )}

      {/* Other Results Summary Cards */}
      {(haResult || tvResult || plugResult || lockResult || voiceResult) && (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {haResult && (
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-base flex items-center gap-2">
                  <Home className="w-4 h-4" /> Home Assistant
                </CardTitle>
              </CardHeader>
              <CardContent>
                <RiskScore score={haResult.riskScore} />
                <div className="mt-2 space-y-1 text-sm">
                  <p>Integrations: {haResult.checks?.integrations?.totalIntegrations}</p>
                  <p>Insecure: {haResult.checks?.integrations?.insecureIntegrations}</p>
                </div>
              </CardContent>
            </Card>
          )}
          {tvResult && (
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-base flex items-center gap-2">
                  <Tv className="w-4 h-4" /> Smart TV
                </CardTitle>
              </CardHeader>
              <CardContent>
                <RiskScore score={tvResult.riskScore} />
                <p className="mt-2 text-sm">Brand: {tvResult.brandDetected}</p>
                <p className="text-sm">Vulns: {tvResult.vulnerabilities?.length}</p>
              </CardContent>
            </Card>
          )}
          {plugResult && (
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-base flex items-center gap-2">
                  <Plug className="w-4 h-4" /> Smart Plug
                </CardTitle>
              </CardHeader>
              <CardContent>
                <RiskScore score={plugResult.riskScore} />
                <p className="mt-2 text-sm">Model: {plugResult.deviceInfo?.model}</p>
                <p className="text-sm">Protocol: {plugResult.deviceInfo?.protocol}</p>
              </CardContent>
            </Card>
          )}
          {lockResult && (
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-base flex items-center gap-2">
                  <Lock className="w-4 h-4" /> Smart Lock
                </CardTitle>
              </CardHeader>
              <CardContent>
                <RiskScore score={lockResult.riskScore} />
                <p className="mt-2 text-sm">Model: {lockResult.lockInfo?.model}</p>
                <p className="text-sm">Protocols: {lockResult.lockInfo?.protocols?.join(', ')}</p>
              </CardContent>
            </Card>
          )}
          {voiceResult && (
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-base flex items-center gap-2">
                  <Mic className="w-4 h-4" /> Voice Assistant
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="flex items-center gap-2">
                  <span className="text-sm">Privacy:</span>
                  <Progress value={voiceResult.privacyScore} className="flex-1" />
                  <span className="text-sm font-bold">{voiceResult.privacyScore}%</span>
                </div>
                <p className="mt-2 text-sm">Detected: {voiceResult.assistantDetected}</p>
              </CardContent>
            </Card>
          )}
        </div>
      )}

      {loading && <LoadingSpinner />}
    </div>
  );
}

// Industrial Tab Component
function IndustrialTab() {
  const [loading, setLoading] = useState(false);
  const [modbusResult, setModbusResult] = useState<any>(null);
  const [bacnetResult, setBacnetResult] = useState<any>(null);
  const [opcuaResult, setOpcuaResult] = useState<any>(null);
  const [fwInterceptResult, setFwInterceptResult] = useState<any>(null);
  const [targetIp, setTargetIp] = useState('');

  const runModbusTest = async () => {
    setLoading(true);
    const result = await callApi('/api/protocol/modbus', {
      method: 'POST',
      body: JSON.stringify({ target: targetIp || undefined }),
    });
    setModbusResult(result);
    setLoading(false);
  };

  const runBacnetTest = async () => {
    setLoading(true);
    const result = await callApi('/api/protocol/bacnet', { method: 'POST', body: '{}' });
    setBacnetResult(result);
    setLoading(false);
  };

  const runOPCUATest = async () => {
    setLoading(true);
    const result = await callApi('/api/protocol/opcua', { method: 'POST', body: '{}' });
    setOpcuaResult(result);
    setLoading(false);
  };

  const runFwInterceptTest = async () => {
    setLoading(true);
    const result = await callApi('/api/protocol/firmware-intercept', { method: 'POST', body: '{}' });
    setFwInterceptResult(result);
    setLoading(false);
  };

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Factory className="w-5 h-5" />
            Industrial IoT Security Testing
          </CardTitle>
          <CardDescription>Test industrial protocols and SCADA systems</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="flex gap-4 mb-4">
            <Input
              value={targetIp}
              onChange={(e) => setTargetIp(e.target.value)}
              placeholder="Target IP (for Modbus)"
              className="max-w-xs"
            />
          </div>
          <div className="flex flex-wrap gap-2">
            <Button onClick={runModbusTest} disabled={loading}>
              <Terminal className="w-4 h-4 mr-2" /> Modbus/TCP Test
            </Button>
            <Button variant="outline" onClick={runBacnetTest} disabled={loading}>
              <Thermometer className="w-4 h-4 mr-2" /> BACnet Analysis
            </Button>
            <Button variant="outline" onClick={runOPCUATest} disabled={loading}>
              <Cpu className="w-4 h-4 mr-2" /> OPC-UA Check
            </Button>
            <Button variant="outline" onClick={runFwInterceptTest} disabled={loading}>
              <Download className="w-4 h-4 mr-2" /> FW Intercept Monitor
            </Button>
          </div>
        </CardContent>
      </Card>

      {/* Modbus Results */}
      {modbusResult && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Terminal className="w-5 h-5" />
              Modbus/TCP Security Test
              <RiskScore score={modbusResult.riskScore} />
            </CardTitle>
            <CardDescription>Target: {modbusResult.target}:{modbusResult.port}</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
              <div className={`p-3 rounded-lg ${modbusResult.accessible ? 'bg-red-100 dark:bg-red-900/30' : 'bg-green-100 dark:bg-green-900/30'}`}>
                <p className="text-sm text-muted-foreground">Accessible</p>
                <p className="font-bold">{modbusResult.accessible ? 'Yes - CRITICAL' : 'No'}</p>
              </div>
              <div className={`p-3 rounded-lg ${modbusResult.authentication ? 'bg-green-100 dark:bg-green-900/30' : 'bg-red-100 dark:bg-red-900/30'}`}>
                <p className="text-sm text-muted-foreground">Authentication</p>
                <p className="font-bold">{modbusResult.authentication ? 'Enabled' : 'NONE'}</p>
              </div>
              <div className={`p-3 rounded-lg ${modbusResult.coilsAccessible ? 'bg-red-100 dark:bg-red-900/30' : 'bg-green-100 dark:bg-green-900/30'}`}>
                <p className="text-sm text-muted-foreground">Coil Write</p>
                <p className="font-bold">{modbusResult.coilsAccessible ? 'VULNERABLE' : 'Protected'}</p>
              </div>
              <div className={`p-3 rounded-lg ${modbusResult.tlsSupported ? 'bg-green-100 dark:bg-green-900/30' : 'bg-red-100 dark:bg-red-900/30'}`}>
                <p className="text-sm text-muted-foreground">TLS Support</p>
                <p className="font-bold">{modbusResult.tlsSupported ? 'Yes' : 'No'}</p>
              </div>
            </div>

            {modbusResult.vulnerabilities?.length > 0 && (
              <div>
                <h4 className="font-semibold mb-2">Vulnerabilities</h4>
                <div className="space-y-2">
                  {modbusResult.vulnerabilities.map((v: any, i: number) => (
                    <div key={i} className="p-3 border border-destructive/30 rounded-lg">
                      <div className="flex items-center gap-2 mb-1">
                        <SeverityBadge severity={v.severity} />
                        <span className="font-semibold">{v.title}</span>
                        <Badge variant="outline">CVSS: {v.cvss}</Badge>
                      </div>
                      <p className="text-sm text-muted-foreground">{v.description}</p>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {/* BACnet Results */}
      {bacnetResult && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Thermometer className="w-5 h-5" />
              BACnet Protocol Analysis
              <RiskScore score={bacnetResult.riskScore} />
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
              <div className="p-3 bg-muted rounded-lg">
                <p className="text-sm text-muted-foreground">Vendor</p>
                <p className="font-bold">{bacnetResult.deviceInfo?.vendorName}</p>
              </div>
              <div className="p-3 bg-muted rounded-lg">
                <p className="text-sm text-muted-foreground">Model</p>
                <p className="font-bold">{bacnetResult.deviceInfo?.modelName}</p>
              </div>
              <div className="p-3 bg-muted rounded-lg">
                <p className="text-sm text-muted-foreground">Objects</p>
                <p className="font-bold">{bacnetResult.deviceInfo?.objectListSize}</p>
              </div>
              <div className="p-3 bg-muted rounded-lg">
                <p className="text-sm text-muted-foreground">Segmentation</p>
                <p className="font-bold">{bacnetResult.deviceInfo?.segmentationSupported}</p>
              </div>
            </div>

            {bacnetResult.objectsDiscovered?.length > 0 && (
              <div>
                <h4 className="font-semibold mb-2">Objects ({bacnetResult.objectsDiscovered.length})</h4>
                <ScrollArea className="max-h-[200px]">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Type</TableHead>
                        <TableHead>Name</TableHead>
                        <TableHead>Value</TableHead>
                        <TableHead>Writable</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {bacnetResult.objectsDiscovered.map((obj: any, i: number) => (
                        <TableRow key={i}>
                          <TableCell><Badge variant="outline">{obj.objectType}</Badge></TableCell>
                          <TableCell>{obj.objectName}</TableCell>
                          <TableCell className="font-mono">{obj.presentValue?.toFixed(2)}</TableCell>
                          <TableCell>
                            {obj.writable ? <XCircle className="w-4 h-4 text-red-500" /> : <CheckCircle2 className="w-4 h-4 text-green-500" />}
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </ScrollArea>
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {/* OPC-UA Results */}
      {opcuaResult && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Cpu className="w-5 h-5" />
              OPC-UA Security Check
              <RiskScore score={opcuaResult.riskScore} />
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
              <div className={`p-3 rounded-lg ${opcuaResult.securityAssessment?.anonymousAccessAllowed ? 'bg-red-100 dark:bg-red-900/30' : 'bg-green-100 dark:bg-green-900/30'}`}>
                <p className="text-sm text-muted-foreground">Anonymous Access</p>
                <p className="font-bold">{opcuaResult.securityAssessment?.anonymousAccessAllowed ? 'ALLOWED' : 'Blocked'}</p>
              </div>
              <div className={`p-3 rounded-lg ${opcuaResult.securityAssessment?.encryptionRequired ? 'bg-green-100 dark:bg-green-900/30' : 'bg-red-100 dark:bg-red-900/30'}`}>
                <p className="text-sm text-muted-foreground">Encryption</p>
                <p className="font-bold">{opcuaResult.securityAssessment?.encryptionRequired ? 'Required' : 'Optional'}</p>
              </div>
              <div className="p-3 bg-muted rounded-lg">
                <p className="text-sm text-muted-foreground">Nodes Accessible</p>
                <p className="font-bold">{opcuaResult.nodesAccessible}</p>
              </div>
              <div className="p-3 bg-muted rounded-lg">
                <p className="text-sm text-muted-foreground">Endpoints</p>
                <p className="font-bold">{opcuaResult.endpoints?.length || 0}</p>
              </div>
            </div>
          </CardContent>
        </Card>
      )}

      {/* Firmware Interception Results */}
      {fwInterceptResult && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Download className="w-5 h-5" />
              Firmware Update Interception Monitor
            </CardTitle>
          </CardHeader>
          <CardContent>
            <p className="mb-4">Monitored {fwInterceptResult.interceptedRequests?.length} firmware update requests</p>
            {fwInterceptResult.interceptedRequests?.map((req: any, i: number) => (
              <div key={i} className={`p-3 rounded-lg mb-2 ${req.intercepted ? 'bg-yellow-100 dark:bg-yellow-900/30' : 'bg-muted'}`}>
                <div className="flex justify-between items-start">
                  <div>
                    <p className="font-mono text-sm">{req.sourceIp} → {req.destinationHost}</p>
                    <p className="text-sm text-muted-foreground">{req.requestPath}</p>
                  </div>
                  <div className="flex gap-1">
                    {req.intercepted && <Badge variant="warning">Intercepted</Badge>}
                    {req.modified && <Badge variant="destructive">Modified!</Badge>}
                  </div>
                </div>
              </div>
            ))}
          </CardContent>
        </Card>
      )}

      {loading && <LoadingSpinner />}
    </div>
  );
}

// Firmware Tab Component
function FirmwareTab() {
  const [loading, setLoading] = useState(false);
  const [analysisResult, setAnalysisResult] = useState<any>(null);
  const [extractResult, setExtractResult] = useState<any>(null);
  const [fileName, setFileName] = useState('firmware_v2.15.bin');

  const runAnalysis = async () => {
    setLoading(true);
    const result = await callApi('/api/firmware/analyze', {
      method: 'POST',
      body: JSON.stringify({ fileName }),
    });
    setAnalysisResult(result);
    setLoading(false);
  };

  const runExtraction = async () => {
    setLoading(true);
    const result = await callApi('/api/firmware/extract', {
      method: 'POST',
      body: JSON.stringify({ firmwareId: analysisResult?.analysisId }),
    });
    setExtractResult(result);
    setLoading(false);
  };

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <HardDrive className="w-5 h-5" />
            Firmware Analysis & Extraction
          </CardTitle>
          <CardDescription>Analyze IoT firmware images for vulnerabilities and extract contents</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="flex gap-4 mb-4">
            <Input
              value={fileName}
              onChange={(e) => setFileName(e.target.value)}
              placeholder="firmware.bin"
              className="max-w-md"
            />
            <Button onClick={runAnalysis} disabled={loading}>
              <FileCode className="w-4 h-4 mr-2" /> Analyze Firmware
            </Button>
            {analysisResult && (
              <Button variant="outline" onClick={runExtraction} disabled={loading}>
                <Upload className="w-4 h-4 mr-2" /> Extract Contents
              </Button>
            )}
          </div>
        </CardContent>
      </Card>

      {/* Analysis Results */}
      {analysisResult && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <FileCode className="w-5 h-5" />
              Firmware Analysis Results
              <RiskScore score={analysisResult.riskScore} />
            </CardTitle>
            <CardDescription>{analysisResult.fileName} ({(analysisResult.fileSize / 1024 / 1024).toFixed(2)} MB)</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            {/* Hashes */}
            <div>
              <h4 className="font-semibold mb-2">File Hashes</h4>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
                <div className="p-2 bg-muted rounded font-mono text-xs break-all">
                  <span className="block text-muted-foreground mb-1">MD5</span>
                  {analysisResult.hash?.md5}
                </div>
                <div className="p-2 bg-muted rounded font-mono text-xs break-all">
                  <span className="block text-muted-foreground mb-1">SHA-1</span>
                  {analysisResult.hash?.sha1}
                </div>
                <div className="p-2 bg-muted rounded font-mono text-xs break-all">
                  <span className="block text-muted-foreground mb-1">SHA-256</span>
                  {analysisResult.hash?.sha256?.substring(0, 32)}...
                </div>
              </div>
            </div>

            {/* Format */}
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
              <div className="p-3 bg-muted rounded-lg">
                <p className="text-sm text-muted-foreground">Format</p>
                <p className="font-bold uppercase">{analysisResult.format}</p>
              </div>
              <div className="p-3 bg-muted rounded-lg">
                <p className="text-sm text-muted-foreground">Structure Entries</p>
                <p className="font-bold">{analysisResult.structure?.length}</p>
              </div>
              <div className="p-3 bg-muted rounded-lg">
                <p className="text-sm text-muted-foreground">Extractable Files</p>
                <p className="font-bold">{analysisResult.extractedFiles?.length}</p>
              </div>
              <div className="p-3 bg-muted rounded-lg">
                <p className="text-sm text-muted-foreground">Credentials Found</p>
                <p className="font-bold text-destructive">{analysisResult.credentials?.length}</p>
              </div>
            </div>

            {/* Structure */}
            {analysisResult.structure && (
              <div>
                <h4 className="font-semibold mb-2">Firmware Structure</h4>
                <div className="space-y-2">
                  {analysisResult.structure.map((entry: any, i: number) => (
                    <div key={i} className="flex items-center gap-4 p-2 bg-muted rounded">
                      <span className="font-mono text-xs w-16">0x{entry.offset.toString(16)}</span>
                      <span className="font-bold w-24">{entry.type}</span>
                      <span className="text-sm text-muted-foreground flex-1">{entry.description}</span>
                      <span className="text-xs">{(entry.size / 1024).toFixed(1)} KB</span>
                      <div className="w-16">
                        <Progress value={entry.entropy * 10} className="h-1" />
                        <span className="text-xs text-muted-foreground">E:{entry.entropy.toFixed(1)}</span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Credentials Found */}
            {analysisResult.credentials?.length > 0 && (
              <div>
                <h4 className="font-semibold mb-2 text-destructive flex items-center gap-2">
                  <Key className="w-4 h-4" />
                  Extracted Credentials
                </h4>
                <div className="space-y-2">
                  {analysisResult.credentials.map((cred: any, i: number) => (
                    <div key={i} className="p-3 border border-destructive/30 rounded-lg bg-destructive/5">
                      <div className="flex items-center gap-2 mb-1">
                        <Badge variant={cred.strength === 'weak' ? 'destructive' : 'secondary'}>
                          {cred.type}
                        </Badge>
                        <SeverityBadge severity={cred.strength === 'weak' ? 'high' : 'medium'} />
                      </div>
                      <p className="font-mono text-sm bg-background p-2 rounded mt-1 break-all">{cred.value.substring(0, 50)}...</p>
                      <p className="text-xs text-muted-foreground mt-1">{cred.context}</p>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Certificates */}
            {analysisResult.certificates?.length > 0 && (
              <div>
                <h4 className="font-semibold mb-2">Certificates</h4>
                {analysisResult.certificates.map((cert: any, i: number) => (
                  <div key={i} className="p-3 border rounded-lg space-y-1">
                    <div className="flex items-center gap-2">
                      <Shield className="w-4 h-4" />
                      <span className="font-medium">{cert.subject}</span>
                      {cert.isSelfSigned && <Badge variant="warning">Self-Signed</Badge>}
                      {cert.isExpired && <Badge variant="destructive">EXPIRED</Badge>}
                    </div>
                    <p className="text-sm text-muted-foreground">Issuer: {cert.issuer}</p>
                    <p className="text-sm text-muted-foreground">Algorithm: {cert.algorithm} {cert.keySize}-bit</p>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {/* Extraction Results */}
      {extractResult && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Upload className="w-5 h-5" />
              Extracted Files ({extractResult.totalFilesExtracted})
            </CardTitle>
          </CardHeader>
          <CardContent>
            <ScrollArea className="max-h-[400px]">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Path</TableHead>
                    <TableHead>Type</TableHead>
                    <TableHead>Permissions</TableHead>
                    <TableHead>Size</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {extractResult.extractedFiles?.map((file: any, i: number) => (
                    <TableRow key={i}>
                      <TableCell className="font-mono">{file.path}</TableCell>
                      <TableCell><Badge variant="outline">{file.type}</Badge></TableCell>
                      <TableCell className="font-mono text-xs">{file.permissions}</TableCell>
                      <TableCell>{(file.size / 1024).toFixed(1)} KB</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </ScrollArea>
          </CardContent>
        </Card>
      )}

      {loading && <LoadingSpinner />}
    </div>
  );
}

// Protocols Tab Component
function ProtocolsTab() {
  const [loading, setLoading] = useState(false);
  const [mqttResult, setMqttResult] = useState<any>(null);
  const [coapSecResult, setCoapSecResult] = useState<any>(null);
  const [httpApiResult, setHttpApiResult] = useState<any>(null);
  const [tlsResult, setTlsResult] = useState<any>(null);
  const [authBypassResult, setAuthBypassResult] = useState<any>(null);
  const [protocols, setProtocols] = useState<any[]>([]);
  const [target, setTarget] = useState('');

  // Load protocols on mount
  React.useEffect(() => {
    callApi('/api/protocols/list').then(setProtocols);
  }, []);

  const runMQTTAudit = async () => {
    setLoading(true);
    const result = await callApi('/api/protocol/mqtt', {
      method: 'POST',
      body: JSON.stringify({ broker: target || undefined }),
    });
    setMqttResult(result);
    setLoading(false);
  };

  const runCoAPSecurity = async () => {
    setLoading(true);
    const result = await callApi('/api/protocol/coap-security', { method: 'POST', body: '{}' });
    setCoapSecResult(result);
    setLoading(false);
  };

  const runHTTPAPITest = async () => {
    setLoading(true);
    const result = await callApi('/api/protocol/http-api', {
      method: 'POST',
      body: JSON.stringify({ target: target || undefined }),
    });
    setHttpApiResult(result);
    setLoading(false);
  };

  const runTLSCheck = async () => {
    setLoading(true);
    const result = await callApi('/api/protocol/tls-check', {
      method: 'POST',
      body: JSON.stringify({ target: target || undefined }),
    });
    setTlsResult(result);
    setLoading(false);
  };

  const runAuthBypassTest = async () => {
    setLoading(true);
    const result = await callApi('/api/protocol/auth-bypass', {
      method: 'POST',
      body: JSON.stringify({ target: target || undefined }),
    });
    setAuthBypassResult(result);
    setLoading(false);
  };

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Network className="w-5 h-5" />
            Communication Protocol Security Auditing
          </CardTitle>
          <CardDescription>Test security of IoT communication protocols</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="flex gap-4 mb-4">
            <Input
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="Target host/IP"
              className="max-w-xs"
            />
          </div>
          <div className="flex flex-wrap gap-2">
            <Button onClick={runMQTTAudit} disabled={loading}>
              <Wifi className="w-4 h-4 mr-2" /> MQTT Audit
            </Button>
            <Button variant="outline" onClick={runCoAPSecurity} disabled={loading}>
              <Network className="w-4 h-4 mr-2" /> CoAP Security
            </Button>
            <Button variant="outline" onClick={runHTTPAPITest} disabled={loading}>
              <Globe className="w-4 h-4 mr-2" /> HTTP/API Test
            </Button>
            <Button variant="outline" onClick={runTLSCheck} disabled={loading}>
              <Shield className="w-4 h-4 mr-2" /> TLS Certificate
            </Button>
            <Button variant="outline" onClick={runAuthBypassTest} disabled={loading}>
              <Key className="w-4 h-4 mr-2" /> Auth Bypass
            </Button>
          </div>
        </CardContent>
      </Card>

      {/* Supported Protocols Database */}
      {protocols.protocols && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Fingerprint className="w-5 h-5" />
              Supported Protocols ({protocols.totalProtocols})
            </CardTitle>
          </CardHeader>
          <CardContent>
            <ScrollArea className="max-h-[400px]">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Protocol</TableHead>
                    <TableHead>Port</TableHead>
                    <TableHead>Transport</TableHead>
                    <TableHead>Category</TableHead>
                    <TableHead>CVEs</TableHead>
                    <TableHead>Has Default Creds</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {protocols.protocols?.map((proto: any, i: number) => (
                    <TableRow key={i}>
                      <TableCell className="font-semibold">{proto.name}</TableCell>
                      <TableCell className="font-mono">{proto.port || '-'}</TableCell>
                      <TableCell>
                        <Badge variant={proto.transport === 'udp' ? 'secondary' : 'default'}>
                          {proto.transport?.toUpperCase()}
                        </Badge>
                      </TableCell>
                      <TableCell><Badge variant="outline">{proto.category}</Badge></TableCell>
                      <TableCell>
                        {proto.knownCVEs > 50 ? (
                          <Badge variant="destructive">{proto.knownCVEs}</Badge>
                        ) : proto.knownCVEs > 20 ? (
                          <Badge variant="warning">{proto.knownCVEs}</Badge>
                        ) : (
                          <Badge variant="secondary">{proto.knownCVEs}</Badge>
                        )}
                      </TableCell>
                      <TableCell>
                        {proto.hasDefaultCredentials ? (
                          <Key className="w-4 h-4 text-yellow-500" />
                        ) : (
                          <CheckCircle2 className="w-4 h-4 text-green-500" />
                        )}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </ScrollArea>
          </CardContent>
        </Card>
      )}

      {/* MQTT Results */}
      {mqttResult && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Wifi className="w-5 h-5" />
              MQTT Security Audit
              <RiskScore score={mqttResult.riskScore} />
            </CardTitle>
            <CardDescription>{mqttResult.brokerUrl}:{mqttResult.port}</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
              <div className={`p-3 rounded-lg ${mqttResult.accessible ? 'bg-green-100 dark:bg-green-900/30' : 'bg-red-100 dark:bg-red-900/30'}`}>
                <p className="text-sm text-muted-foreground">Accessible</p>
                <p className="font-bold">{mqttResult.accessible ? 'Yes' : 'No'}</p>
              </div>
              <div className={`p-3 rounded-lg ${mqttResult.authRequired ? 'bg-green-100 dark:bg-green-900/30' : 'bg-red-100 dark:bg-red-900/30'}`}>
                <p className="text-sm text-muted-foreground">Auth Required</p>
                <p className="font-bold">{mqttResult.authRequired ? 'Yes' : 'NO!'}</p>
              </div>
              <div className={`p-3 rounded-lg ${mqttResult.tlsEnabled ? 'bg-green-100 dark:bg-green-900/30' : 'bg-red-100 dark:bg-red-900/30'}`}>
                <p className="text-sm text-muted-foreground">TLS Enabled</p>
                <p className="font-bold">{mqttResult.tlsEnabled ? 'Yes' : 'NO!'}</p>
              </div>
              <div className={`p-3 rounded-lg ${mqttResult.aclConfigured ? 'bg-green-100 dark:bg-green-900/30' : 'bg-red-100 dark:bg-red-900/30'}`}>
                <p className="text-sm text-muted-foreground">Topic ACL</p>
                <p className="font-bold">{mqttResult.aclConfigured ? 'Configured' : 'NONE!'}</p>
              </div>
            </div>

            {mqttResult.vulnerableTopics?.length > 0 && (
              <div>
                <h4 className="font-semibold mb-2 text-destructive">Vulnerable Topics</h4>
                <div className="space-y-1">
                  {mqttResult.vulnerableTopics.map((topic: any, i: number) => (
                    <div key={i} className="flex items-center gap-2 p-2 bg-destructive/10 rounded">
                      <code className="font-mono text-sm">{topic.topic}</code>
                      <Badge variant={topic.sensitive ? 'destructive' : 'secondary'}>
                        {topic.access}
                      </Badge>
                      {topic.sensitive && <Badge variant="warning">Sensitive</Badge>}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {/* TLS Results */}
      {tlsResult && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Shield className="w-5 h-5" />
              TLS Certificate Analysis
              <Badge className={tlsResult.grade?.startsWith('A') ? 'bg-green-500' : tlsResult.grade?.startsWith('B') ? 'bg-yellow-500' : 'bg-red-500'}>
                Grade: {tlsResult.grade}
              </Badge>
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid grid-cols-2 md:grid-cols-3 gap-4">
              <div className="p-3 bg-muted rounded-lg">
                <p className="text-sm text-muted-foreground">Subject</p>
                <p className="font-mono text-sm truncate">{tlsResult.certificate?.subject}</p>
              </div>
              <div className="p-3 bg-muted rounded-lg">
                <p className="text-sm text-muted-foreground">Issuer</p>
                <p className="font-mono text-sm truncate">{tlsResult.certificate?.issuer}</p>
              </div>
              <div className={`p-3 rounded-lg ${tlsResult.certificate?.isSelfSigned ? 'bg-yellow-100 dark:bg-yellow-900/30' : 'bg-green-100 dark:bg-green-900/30'}`}>
                <p className="text-sm text-muted-foreground">Self-Signed</p>
                <p className="font-bold">{tlsResult.certificate?.isSelfSigned ? 'YES' : 'No'}</p>
              </div>
              <div className="p-3 bg-muted rounded-lg">
                <p className="text-sm text-muted-foreground">Algorithm</p>
                <p className="font-bold">{tlsResult.certificate?.algorithm} {tlsResult.certificate?.keySize}-bit</p>
              </div>
              <div className="p-3 bg-muted rounded-lg">
                <p className="text-sm text-muted-foreground">TLS Version</p>
                <p className="font-bold">{tlsResult.tlsConfiguration?.version}</p>
              </div>
              <div className={`p-3 rounded-lg ${tlsResult.tlsConfiguration?.supportsForwardSecrecy ? 'bg-green-100 dark:bg-green-900/30' : 'bg-red-100 dark:bg-red-900/30'}`}>
                <p className="text-sm text-muted-foreground">Forward Secrecy</p>
                <p className="font-bold">{tlsResult.tlsConfiguration?.supportsForwardSecrecy ? 'Yes' : 'No'}</p>
              </div>
            </div>
          </CardContent>
        </Card>
      )}

      {/* Auth Bypass Results */}
      {authBypassResult && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Key className="w-5 h-5" />
              Authentication Bypass Tests
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="mb-4 p-4 bg-muted rounded-lg">
              <div className="grid grid-cols-3 gap-4 text-center">
                <div>
                  <p className="text-2xl font-bold">{authBypassResult.summary?.totalTested}</p>
                  <p className="text-sm text-muted-foreground">Methods Tested</p>
                </div>
                <div>
                  <p className="text-2xl font-bold text-destructive">{authBypassResult.summary?.vulnerable}</p>
                  <p className="text-sm text-muted-foreground">Vulnerable</p>
                </div>
                <div>
                  <p className="text-2xl font-bold text-destructive">{authBypassResult.summary?.criticalVulnerabilities}</p>
                  <p className="text-sm text-muted-foreground">Critical</p>
                </div>
              </div>
            </div>
            <div className="space-y-2">
              {authBypassResult.methodsTested?.map((method: any, i: number) => (
                <div key={i} className={`p-3 rounded-lg ${method.vulnerable ? 'bg-destructive/10 border border-destructive/30' : 'bg-muted'}`}>
                  <div className="flex items-center justify-between">
                    <span className="font-medium">{method.name}</span>
                    {method.vulnerable ? (
                      <Badge variant="destructive"><XCircle className="w-3 h-3 mr-1" /> VULNERABLE</Badge>
                    ) : (
                      <Badge variant="secondary"><CheckCircle2 className="w-3 h-3 mr-1" /> Secure</Badge>
                    )}
                  </div>
                  <p className="text-sm text-muted-foreground mt-1">{method.description}</p>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      )}

      {loading && <LoadingSpinner />}
    </div>
  );
}

// Vulnerabilities Tab Component
function VulnerabilitiesTab() {
  const [loading, setLoading] = useState(false);
  const [cveResults, setCveResults] = useState<any>(null);
  const [credDb, setCredDb] = useState<any>(null);
  const [credCheckResult, setCredCheckResult] = useState<any>(null);
  const [cveQuery, setCveQuery] = useState('');
  const [credTarget, setCredTarget] = useState('');
  const [report, setReport] = useState<any>(null);

  const searchCVEs = async () => {
    setLoading(true);
    const result = await callApi('/api/vulnerabilities/lookup', {
      method: 'POST',
      body: JSON.stringify({ query: cveQuery || undefined }),
    });
    setCveResults(result);
    setLoading(false);
  };

  const loadCredentialDB = async () => {
    const result = await callApi('/api/credentials/database');
    setCredDb(result);
  };

  const checkCredentials = async () => {
    setLoading(true);
    const result = await callApi('/api/credentials/check', {
      method: 'POST',
      body: JSON.stringify({ target: credTarget || undefined }),
    });
    setCredCheckResult(result);
    setLoading(false);
  };

  const generateReport = async () => {
    setLoading(true);
    const result = await callApi('/api/reports/iot-assessment');
    setReport(result);
    setLoading(false);
  };

  // Load credential DB on mount
  React.useEffect(() => {
    loadCredentialDB();
  }, []);

  return (
    <div className="space-y-4">
      {/* CVE Lookup */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Bug className="w-5 h-5" />
            IoT Vulnerability Database
          </CardTitle>
          <CardDescription>Search known CVEs affecting IoT devices</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="flex gap-4 mb-4">
            <Input
              value={cveQuery}
              onChange={(e) => setCveQuery(e.target.value)}
              placeholder="Search CVEs (e.g., camera, router, CVE-2021-36260)"
              className="max-w-md"
            />
            <Button onClick={searchCVEs} disabled={loading}>
              <Search className="w-4 h-4 mr-2" /> Search CVEs
            </Button>
          </div>
        </CardContent>
      </Card>

      {/* CVE Results */}
      {cveResults && (
        <Card>
          <CardHeader>
            <CardTitle>Found {cveResults.totalResults} Vulnerabilities</CardTitle>
          </CardHeader>
          <CardContent>
            <ScrollArea className="max-h-[400px]">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>CVE ID</TableHead>
                    <TableHead>Title</TableHead>
                    <TableHead>Severity</TableHead>
                    <TableHead>CVSS</TableHead>
                    <TableHead>Affected Products</TableHead>
                    <TableHead>Exploit</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {cveResults.returned?.map((cve: any, i: number) => (
                    <TableRow key={i}>
                      <TableCell className="font-mono font-semibold">{cve.cveId}</TableCell>
                      <TableCell className="max-w-[250px] truncate">{cve.title}</TableCell>
                      <TableCell><SeverityBadge severity={cve.severity} /></TableCell>
                      <TableCell>
                        <span className={`font-bold ${
                          cve.cvss >= 9 ? 'text-red-500' :
                          cve.cvss >= 7 ? 'text-orange-500' :
                          cve.cvss >= 4 ? 'text-yellow-500' : 'text-green-500'
                        }`}>{cve.cvss}</span>
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-wrap gap-1 max-w-[200px]">
                          {cve.affectedProducts?.slice(0, 2).map((p: string) => (
                            <Badge key={p} variant="outline" className="text-xs">{p}</Badge>
                          ))}
                        </div>
                      </TableCell>
                      <TableCell>
                        {cve.exploitAvailable ? (
                          <Badge variant="destructive"><Zap className="w-3 h-3 mr-1" /> Yes</Badge>
                        ) : (
                          <Badge variant="secondary">No</Badge>
                        )}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </ScrollArea>
          </CardContent>
        </Card>
      )}

      {/* Default Credential Database */}
      {credDb && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Key className="w-5 h-5" />
              Default Credential Database ({credDb.totalEntries} entries)
            </CardTitle>
          </CardHeader>
          <CardContent>
            <Tabs defaultValue={Object.keys(credDb.database)[0]}>
              <TabsList className="flex-wrap h-auto">
                {Object.keys(credDb.database).map((cat) => (
                  <TabsTrigger key={cat} value={cat} className="capitalize">
                    {cat.replace(/_/g, ' ')}
                  </TabsTrigger>
                ))}
              </TabsList>
              {Object.entries(credDb.database).map(([category, creds]) => (
                <TabsContent key={category} value={category}>
                  <ScrollArea className="max-h-[300px]">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>Username</TableHead>
                          <TableHead>Password</TableHead>
                          <TableHead>Affects</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {(creds as CredentialEntry[]).map((cred, i) => (
                          <TableRow key={i}>
                            <TableCell className="font-mono">{cred.username}</TableCell>
                            <TableCell className="font-mono">{cred.password || '(empty)'}</TableCell>
                            <TableCell>
                              <div className="flex flex-wrap gap-1">
                                {cred.products.map((p) => (
                                  <Badge key={p} variant="outline" className="text-xs">{p}</Badge>
                                ))}
                              </div>
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </ScrollArea>
                </TabsContent>
              ))}
            </Tabs>
          </CardContent>
        </Card>
      )}

      {/* Credential Checker */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Key className="w-5 h-5" />
            Live Credential Checker
          </CardTitle>
        </CardHeader>
        <CardContent>
          <div className="flex gap-4 mb-4">
            <Input
              value={credTarget}
              onChange={(e) => setCredTarget(e.target.value)}
              placeholder="Target IP or hostname"
              className="max-w-xs"
            />
            <Button onClick={checkCredentials} disabled={loading}>
              <Key className="w-4 h-4 mr-2" /> Check Credentials
            </Button>
          </div>

          {credCheckResult && (
            <div className="space-y-4">
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                <div className="p-3 bg-muted rounded-lg">
                  <p className="text-sm text-muted-foreground">Target</p>
                  <p className="font-mono font-bold">{credCheckResult.target}</p>
                </div>
                <div className="p-3 bg-muted rounded-lg">
                  <p className="text-sm text-muted-foreground">Service</p>
                  <p className="font-bold">{credCheckResult.service}</p>
                </div>
                <div className="p-3 bg-muted rounded-lg">
                  <p className="text-sm text-muted-foreground">Tested</p>
                  <p className="font-bold">{credCheckResult.testedCredentials?.length}</p>
                </div>
                <div className={`p-3 rounded-lg ${credCheckResult.vulnerableCredentials?.length > 0 ? 'bg-red-100 dark:bg-red-900/30' : 'bg-green-100 dark:bg-green-900/30'}`}>
                  <p className="text-sm text-muted-foreground">Vulnerable</p>
                  <p className="font-bold text-destructive">{credCheckResult.vulnerableCredentials?.length || 0}</p>
                </div>
              </div>

              {credCheckResult.vulnerableCredentials?.length > 0 && (
                <div>
                  <h4 className="font-semibold mb-2 text-destructive">Valid Credentials Found!</h4>
                  <div className="space-y-2">
                    {credCheckResult.vulnerableCredentials.map((cred: any, i: number) => (
                      <div key={i} className="p-3 border border-destructive rounded-lg bg-destructive/5">
                        <code className="font-mono">{cred.username}:{cred.password}</code>
                        <Badge variant="destructive" className="ml-2">VALID</Badge>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Generate Report Button */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Eye className="w-5 h-5" />
            IoT Security Assessment Report
          </CardTitle>
        </CardHeader>
        <CardContent>
          <Button onClick={generateReport} disabled={loading}>
            <Eye className="w-4 h-4 mr-2" /> Generate Full Report
          </Button>

          {report && (
            <div className="mt-4 space-y-4">
              <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
                <div className="p-3 bg-muted rounded-lg text-center">
                  <p className="text-2xl font-bold">{report.summary?.totalDevices}</p>
                  <p className="text-sm text-muted-foreground">Devices</p>
                </div>
                <div className="p-3 bg-red-100 dark:bg-red-900/30 rounded-lg text-center">
                  <p className="text-2xl font-bold text-destructive">{report.summary?.criticalFindings}</p>
                  <p className="text-sm text-muted-foreground">Critical</p>
                </div>
                <div className="p-3 bg-orange-100 dark:bg-orange-900/30 rounded-lg text-center">
                  <p className="text-2xl font-bold text-orange-600">{report.summary?.highFindings}</p>
                  <p className="text-sm text-muted-foreground">High</p>
                </div>
                <div className="p-3 bg-yellow-100 dark:bg-yellow-900/30 rounded-lg text-center">
                  <p className="text-2xl font-bold text-yellow-600">{report.summary?.mediumFindings}</p>
                  <p className="text-sm text-muted-foreground">Medium</p>
                </div>
                <div className="p-3 bg-muted rounded-lg text-center">
                  <p className="text-2xl font-bold">{report.summary?.averageRiskScore}%</p>
                  <p className="text-sm text-muted-foreground">Avg Risk</p>
                </div>
              </div>

              {/* Compliance Status */}
              <div>
                <h4 className="font-semibold mb-2">Compliance Status</h4>
                <div className="grid grid-cols-2 md:grid-cols-5 gap-2">
                  {Object.entries(report.complianceStatus || {}).map(([framework, status]) => (
                    <div key={framework} className={`p-2 rounded text-center text-sm ${status ? 'bg-green-100 dark:bg-green-900/30' : 'bg-red-100 dark:bg-red-900/30'}`}>
                      {status ? <CheckCircle2 className="w-4 h-4 inline mr-1" /> : <XCircle className="w-4 h-4 inline mr-1" />}
                      {framework.split(' ')[0]}
                    </div>
                  ))}
                </div>
              </div>

              {/* Recommendations */}
              <div>
                <h4 className="font-semibold mb-2">Recommendations</h4>
                <ul className="list-disc list-inside space-y-1 text-sm">
                  {report.recommendations?.map((rec: string, i: number) => (
                    <li key={i}>{rec}</li>
                  ))}
                </ul>
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      {loading && <LoadingSpinner />}
    </div>
  );
}

// Main Dashboard Component
export default function IoTHackingDashboard() {
  const [activeTab, setActiveTab] = useState('discovery');

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-3xl font-bold tracking-tight flex items-center gap-3">
            <Zap className="w-8 h-8 text-primary" />
            IoT Hacking Lab
          </h2>
          <p className="text-muted-foreground mt-1">
            Embedded Device Security Testing Platform • Port 3145
          </p>
        </div>
        <Badge variant="secondary" className="text-sm py-1 px-3">
          <Radio className="w-3 h-3 mr-1 animate-pulse" />
          SECURITI Platform
        </Badge>
      </div>

      {/* Quick Stats */}
      <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-6 gap-4">
        <Card className="p-4">
          <div className="flex items-center gap-2">
            <Search className="w-4 h-4 text-blue-500" />
            <span className="text-sm font-medium">Discovery</span>
          </div>
          <p className="text-xs text-muted-foreground mt-1">UPnP/mDNS/MQTT</p>
        </Card>
        <Card className="p-4">
          <div className="flex items-center gap-2">
            <Home className="w-4 h-4 text-green-500" />
            <span className="text-sm font-medium">Smart Home</span>
          </div>
          <p className="text-xs text-muted-foreground mt-1">Zigbee/Z-Wave/Cameras</p>
        </Card>
        <Card className="p-4">
          <div className="flex items-center gap-2">
            <Factory className="w-4 h-4 text-orange-500" />
            <span className="text-sm font-medium">Industrial</span>
          </div>
          <p className="text-xs text-muted-foreground mt-1">Modbus/BACnet/OPC-UA</p>
        </Card>
        <Card className="p-4">
          <div className="flex items-center gap-2">
            <HardDrive className="w-4 h-4 text-purple-500" />
            <span className="text-sm font-medium">Firmware</span>
          </div>
          <p className="text-xs text-muted-foreground mt-1">Analyze/Extract</p>
        </Card>
        <Card className="p-4">
          <div className="flex items-center gap-2">
            <Network className="w-4 h-4 text-cyan-500" />
            <span className="text-sm font-medium">Protocols</span>
          </div>
          <p className="text-xs text-muted-foreground mt-1">MQTT/CoAP/TLS</p>
        </Card>
        <Card className="p-4">
          <div className="flex items-center gap-2">
            <Bug className="w-4 h-4 text-red-500" />
            <span className="text-sm font-medium">Vulnerabilities</span>
          </div>
          <p className="text-xs text-muted-foreground mt-1">CVEs/Credentials</p>
        </Card>
      </div>

      {/* Main Tabs */}
      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList className="grid w-full grid-cols-6 lg:flex lg:flex-wrap">
          <TabsTrigger value="discovery" className="gap-1">
            <Search className="w-4 h-4" /> Discovery
          </TabsTrigger>
          <TabsTrigger value="smart-home" className="gap-1">
            <Home className="w-4 h-4" /> Smart Home
          </TabsTrigger>
          <TabsTrigger value="industrial" className="gap-1">
            <Factory className="w-4 h-4" /> Industrial
          </TabsTrigger>
          <TabsTrigger value="firmware" className="gap-1">
            <HardDrive className="w-4 h-4" /> Firmware
          </TabsTrigger>
          <TabsTrigger value="protocols" className="gap-1">
            <Network className="w-4 h-4" /> Protocols
          </TabsTrigger>
          <TabsTrigger value="vulnerabilities" className="gap-1">
            <Bug className="w-4 h-4" /> Vulns
          </TabsTrigger>
        </TabsList>

        <TabsContent value="discovery" className="mt-4">
          <DiscoveryTab />
        </TabsContent>

        <TabsContent value="smart-home" className="mt-4">
          <SmartHomeTab />
        </TabsContent>

        <TabsContent value="industrial" className="mt-4">
          <IndustrialTab />
        </TabsContent>

        <TabsContent value="firmware" className="mt-4">
          <FirmwareTab />
        </TabsContent>

        <TabsContent value="protocols" className="mt-4">
          <ProtocolsTab />
        </TabsContent>

        <TabsContent value="vulnerabilities" className="mt-4">
          <VulnerabilitiesTab />
        </TabsContent>
      </Tabs>
    </div>
  );
}
