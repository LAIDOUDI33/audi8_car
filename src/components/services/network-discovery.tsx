'use client';

/**
 * Network Discovery Component
 * 
 * One-click network and infrastructure discovery
 * Features:
 * - Visual network topology map
 * - Device list with details
 * - Service detection
 * - Real-time scan progress
 * - Infrastructure summary
 */

import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Progress } from '@/components/ui/progress';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Separator } from '@/components/ui/separator';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';

// Icons
import {
  Radar,
  Globe,
  Server,
  Laptop,
  Router,
  Smartphone,
  Wifi,
  Database,
  Lock,
  Shield,
  Cloud,
  Monitor,
  Network,
  CheckCircle2,
  XCircle,
  Loader2,
  Search,
  Play,
  Square,
  RefreshCw,
  Map,
  Activity,
  Layers,
  Cpu,
  HardDrive,
  Clock,
  Zap,
  AlertCircle,
  Info,
  ChevronDown,
  ChevronRight,
  ExternalLink,
  Terminal,
  Eye,
} from 'lucide-react';

// ============================================================================
// TYPES
// ============================================================================

interface DiscoveredDevice {
  ip: string;
  hostname?: string;
  macAddress?: string;
  status: 'online' | 'offline' | 'unknown';
  latency?: number;
  ports: PortInfo[];
  osGuess?: string;
  services: string[];
  firstSeen: string;
  type: 'server' | 'workstation' | 'router' | 'mobile' | 'iot' | 'unknown';
}

interface PortInfo {
  port: number;
  status: 'open' | 'closed' | 'filtered';
  service?: string;
  banner?: string;
}

interface DiscoveryResult {
  scanId: string;
  startTime: string;
  endTime?: string;
  status: 'running' | 'completed' | 'error';
  targetNetwork: string;
  totalDevices: number;
  onlineDevices: number;
  devices: DiscoveredDevice[];
  summary: {
    servers: number;
    workstations: number;
    routers: number;
    mobileDevices: number;
    iotDevices: number;
    openPorts: number;
    services: Record<string, number>;
  };
}

interface NetworkInfo {
  localIP: string;
  interfaces: Array<{
    name: string;
    address: string;
    netmask: string;
    family: string;
    mac: string;
    internal: boolean;
    range: { network: string; broadcast: string; cidr: string };
  }>;
}

// ============================================================================
// DEVICE TYPE CONFIG
// ============================================================================

const DEVICE_TYPE_CONFIG: Record<string, { icon: React.ReactNode; color: string; label: string }> = {
  server: { icon: <Server className="w-5 h-5" />, color: 'text-blue-500 bg-blue-100 dark:bg-blue-950', label: 'Server' },
  workstation: { icon: <Monitor className="w-5 h-5" />, color: 'text-green-500 bg-green-100 dark:bg-green-950', label: 'Workstation' },
  router: { icon: <Router className="w-5 h-5" />, color: 'text-orange-500 bg-orange-100 dark:bg-orange-950', label: 'Router' },
  mobile: { icon: <Smartphone className="w-5 h-5" />, color: 'text-purple-500 bg-purple-100 dark:bg-purple-950', label: 'Mobile' },
  iot: { icon: <Wifi className="w-5 h-5" />, color: 'text-cyan-500 bg-cyan-100 dark:bg-cyan-950', label: 'IoT Device' },
  unknown: { icon: <HelpIcon className="w-5 h-5" />, color: 'text-gray-500 bg-gray-100 dark:bg-gray-900', label: 'Unknown' },
};

function HelpIcon(props: any) {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}>
      <circle cx="12" cy="12" r="10"></circle>
      <path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3"></path>
      <line x1="12" y1="17" x2="12.01" y2="17"></line>
    </svg>
  );
}

// ============================================================================
// MAIN COMPONENT
// ============================================================================

export function NetworkDiscovery() {
  // State
  const [isScanning, setIsScanning] = useState(false);
  const [currentScan, setCurrentScan] = useState<DiscoveryResult | null>(null);
  const [scanHistory, setScanHistory] = useState<DiscoveryResult[]>([]);
  const [networkInfo, setNetworkInfo] = useState<NetworkInfo | null>(null);
  const [scanType, setScanType] = useState<'quick' | 'full'>('quick');
  const [selectedDevice, setSelectedDevice] = useState<DiscoveredDevice | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [progress, setProgress] = useState(0);

  // Fetch network info on mount
  useEffect(() => {
    fetchNetworkInfo();
  }, []);

  // Poll for scan progress when scanning
  useEffect(() => {
    if (!isScanning || !currentScan?.scanId) return;
    
    const interval = setInterval(async () => {
      try {
        const response = await fetch(`/api/discovery?action=result&scanId=${currentScan.scanId}`);
        if (response.ok) {
          const result: DiscoveryResult = await response.json();
          setCurrentScan(result);
          
          if (result.status === 'completed') {
            setIsScanning(false);
            setProgress(100);
            setScanHistory(prev => [result, ...prev.slice(0, 9)]);
          }
        }
      } catch (e) {
        console.error('Failed to poll scan status');
      }
    }, 2000);
    
    return () => clearInterval(interval);
  }, [isScanning, currentScan?.scanId]);

  // Fetch network info
  const fetchNetworkInfo = async () => {
    try {
      const response = await fetch('/api/discovery?action=network-info');
      if (response.ok) {
        const info: NetworkInfo = await response.json();
        setNetworkInfo(info);
      }
    } catch (e) {
      console.error('Failed to fetch network info');
    }
  };

  // Start discovery scan
  const startDiscovery = async () => {
    setIsScanning(true);
    setError(null);
    setProgress(0);
    setCurrentScan(null);
    
    // Simulate progress
    const progressInterval = setInterval(() => {
      setProgress(prev => Math.min(prev + Math.random() * 15, 90));
    }, 1500);
    
    try {
      const response = await fetch('/api/discovery', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ type: scanType }),
      });
      
      if (response.ok) {
        const data = await response.json();
        setCurrentScan({
          scanId: data.scanId,
          startTime: new Date().toISOString(),
          status: 'running',
          targetNetwork: data.targetNetwork,
          totalDevices: data.devicesToScan,
          onlineDevices: 0,
          devices: [],
          summary: {
            servers: 0,
            workstations: 0,
            routers: 0,
            mobileDevices: 0,
            iotDevices: 0,
            openPorts: 0,
            services: {},
          },
        });
      } else {
        const err = await response.json();
        setError(err.error || 'Failed to start scan');
        setIsScanning(false);
      }
    } catch (e) {
      setError('Network error. Please try again.');
      setIsScanning(false);
    } finally {
      clearInterval(progressInterval);
    }
  };

  // Cancel scan
  const cancelScan = async () => {
    if (!currentScan?.scanId) return;
    
    await fetch('/api/discovery', {
      method: 'DELETE',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scanId: currentScan.scanId }),
    });
    
    setIsScanning(false);
    setProgress(0);
  };

  // Get device icon based on type
  const getDeviceIcon = (type: string) => {
    return DEVICE_TYPE_CONFIG[type]?.icon || DEVICE_TYPE_CONFIG.unknown.icon;
  };

  const getDeviceColor = (type: string) => {
    return DEVICE_TYPE_CONFIG[type]?.color || DEVICE_TYPE_CONFIG.unknown.color;
  };

  // Render device card
  const DeviceCard = ({ device }: { device: DiscoveredDevice }) => {
    const config = DEVICE_TYPE_CONFIG[device.type];
    const isExpanded = selectedDevice?.ip === device.ip;

    return (
      <Card 
        className={`transition-all duration-200 cursor-pointer hover:shadow-md ${
          isExpanded ? 'ring-2 ring-primary border-primary' : ''
        }`}
        onClick={() => setSelectedDevice(isExpanded ? null : device)}
      >
        <CardContent className="p-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className={`p-2 rounded-lg ${getDeviceColor(device.type)}`}>
                {getDeviceIcon(device.type)}
              </div>
              <div>
                <div className="font-medium text-sm">{device.hostname || device.ip}</div>
                <div className="text-xs text-muted-foreground">{device.ip}</div>
              </div>
            </div>
            
            <div className="flex items-center gap-2">
              <Badge variant="outline" className="text-xs">
                {config?.label}
              </Badge>
              {device.osGuess && (
                <Badge variant="secondary" className="text-xs">
                  {device.osGuess}
                </Badge>
              )}
              <CheckCircle2 className="w-4 h-4 text-green-500" />
            </div>
          </div>
          
          {/* Expanded details */}
          {isExpanded && (
            <div className="mt-4 pt-4 border-t space-y-3">
              {/* Latency */}
              {device.latency && device.latency > 0 && (
                <div className="flex justify-between text-sm">
                  <span className="text-muted-foreground">Latency:</span>
                  <span>{device.latency}ms</span>
                </div>
              )}
              
              {/* Services */}
              <div>
                <span className="text-sm text-muted-foreground block mb-2">Services ({device.services.length}):</span>
                <div className="flex flex-wrap gap-1">
                  {device.services.map((service, idx) => (
                    <Badge key={idx} variant="secondary" className="text-xs">
                      {service}
                    </Badge>
                  ))}
                </div>
              </div>
              
              {/* Open Ports */}
              <div>
                <span className="text-sm text-muted-foreground block mb-2">Open Ports:</span>
                <ScrollArea className="h-24">
                  <div className="space-y-1">
                    {device.ports.map((port, idx) => (
                      <div key={idx} className="flex items-center justify-between text-xs bg-muted p-2 rounded">
                        <span className="font-mono">{port.port}</span>
                        <span>{port.service}</span>
                        <Badge variant="outline" className="text-[10px] text-green-600">OPEN</Badge>
                      </div>
                    ))}
                  </div>
                </ScrollArea>
              </div>
              
              {/* First seen */}
              <div className="flex justify-between text-xs text-muted-foreground">
                <span>First discovered:</span>
                <span>{new Date(device.firstSeen).toLocaleString()}</span>
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    );
  };

  return (
    <div className="space-y-6">
      {/* Header with Discovery Button */}
      <Card className="bg-gradient-to-r from-blue-50 to-indigo-50 dark:from-blue-950/30 dark:to-indigo-950/30 border-blue-200 dark:border-blue-800">
        <CardHeader className="pb-4">
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
            <div className="flex items-center gap-3">
              <div className="p-3 bg-gradient-to-br from-blue-500 to-indigo-600 rounded-xl shadow-lg">
                <Radar className="w-6 h-6 text-white" />
              </div>
              <div>
                <CardTitle className="text-lg">Network Discovery</CardTitle>
                <CardDescription>
                  Discover all devices and services on your network
                </CardDescription>
              </div>
            </div>
            
            <div className="flex items-center gap-3">
              <Select value={scanType} onValueChange={(v) => setScanType(v as 'quick' | 'full')}>
                <SelectTrigger className="w-[130px]">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="quick">Quick Scan</SelectItem>
                  <SelectItem value="full">Full Scan</SelectItem>
                </SelectContent>
              </Select>
              
              {!isScanning ? (
                <Button
                  onClick={startDiscovery}
                  className="gap-2 bg-gradient-to-r from-blue-600 to-indigo-600 hover:from-blue-700 hover:to-indigo-700"
                  size="lg"
                >
                  <Radar className="w-5 h-5" />
                  Discover Network
                </Button>
              ) : (
                <Button
                  onClick={cancelScan}
                  variant="destructive"
                  size="lg"
                  className="gap-2"
                >
                  <Square className="w-4 h-4" />
                  Cancel
                </Button>
              )}
            </div>
          </div>
        </CardHeader>
        
        {/* Progress bar */}
        {isScanning && (
          <CardContent className="pt-0">
            <div className="space-y-2">
              <div className="flex items-center justify-between text-sm">
                <span className="flex items-center gap-2">
                  <Loader2 className="w-4 h-4 animate-spin text-blue-500" />
                  Scanning network...
                </span>
                <span>{Math.round(progress)}%</span>
              </div>
              <Progress value={progress} className="h-2" />
              {currentScan && (
                <p className="text-xs text-muted-foreground">
                  Found {currentScan.onlineDevices} devices so far...
                </p>
              )}
            </div>
          </CardContent>
        )}
      </Card>

      {/* Error display */}
      {error && (
        <Card className="border-red-200 bg-red-50 dark:border-red-800 dark:bg-red-950/20">
          <CardContent className="p-4 flex items-center gap-3">
            <AlertCircle className="w-5 h-5 text-red-500 shrink-0" />
            <p className="text-sm text-red-700 dark:text-red-300">{error}</p>
          </CardContent>
        </Card>
      )}

      {/* Network Info */}
      {networkInfo && !currentScan && (
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-base flex items-center gap-2">
              <Network className="w-4 h-4" />
              Your Network
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
              {networkInfo.interfaces.slice(0, 3).map((iface, idx) => (
                <div key={idx} className="p-3 bg-muted rounded-lg">
                  <div className="flex items-center gap-2 mb-2">
                    <Wifi className="w-4 h-4 text-green-500" />
                    <span className="font-medium text-sm">{iface.name}</span>
                  </div>
                  <div className="space-y-1 text-xs text-muted-foreground">
                    <div className="flex justify-between">
                      <span>IP Address:</span>
                      <code className="bg-background px-1 rounded">{iface.address}</code>
                    </div>
                    <div className="flex justify-between">
                      <span>Network:</span>
                      <code className="bg-background px-1 rounded">{iface.range.cidr}</code>
                    </div>
                    <div className="flex justify-between">
                      <span>MAC:</span>
                      <code className="bg-background px-1 rounded">{iface.mac}</code>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      )}

      {/* Results Summary */}
      {(currentScan || scanHistory.length > 0) && (
        <>
          {/* Summary Cards */}
          <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
            <SummaryCard
              title="Devices Found"
              value={currentScan?.onlineDevices || scanHistory[0]?.onlineDevices || 0}
              icon={<Monitor className="w-4 h-4" />}
              color="blue"
            />
            <SummaryCard
              title="Servers"
              value={currentScan?.summary.servers || scanHistory[0]?.summary.servers || 0}
              icon={<Server className="w-4 h-4" />}
              color="green"
            />
            <SummaryCard
              title="Workstations"
              value={currentScan?.summary.workstations || scanHistory[0]?.summary.workstations || 0}
              icon={<Laptop className="w-4 h-4" />}
              color="purple"
            />
            <SummaryCard
              title="Routers"
              value={currentScan?.summary.routers || scanHistory[0]?.summary.routers || 0}
              icon={<Router className="w-4 h-4" />}
              color="orange"
            />
            <SummaryCard
              title="Open Ports"
              value={currentScan?.summary.openPorts || scanHistory[0]?.summary.openPorts || 0}
              icon={<Layers className="w-4 h-4" />}
              color="red"
            />
            <SummaryCard
              title="Services"
              value={Object.keys(currentScan?.summary.services || scanHistory[0]?.summary.services || {}).length}
              icon={<Activity className="w-4 h-4" />}
              color="cyan"
            />
          </div>

          {/* Devices List */}
          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="text-base flex items-center gap-2">
                <Globe className="w-4 h-4" />
                Discovered Devices
                {(currentScan || scanHistory[0]) && (
                  <Badge variant="secondary" className="ml-2">
                    {(currentScan || scanHistory[0]).devices.length} found
                  </Badge>
                )}
              </CardTitle>
            </CardHeader>
            <CardContent>
              {(currentScan?.devices.length ?? 0) > 0 || (scanHistory[0]?.devices.length ?? 0) > 0 ? (
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                  {(currentScan?.devices || scanHistory[0]?.devices || []).map((device, idx) => (
                    <DeviceCard key={device.ip + idx} device={device} />
                  ))}
                </div>
              ) : isScanning ? (
                <div className="flex flex-col items-center justify-center py-12 text-muted-foreground">
                  <Loader2 className="w-8 h-8 animate-spin mb-3 text-primary" />
                  <p>Scanning your network...</p>
                  <p className="text-sm">This may take 30-60 seconds</p>
                </div>
              ) : (
                <div className="flex flex-col items-center justify-center py-12 text-muted-foreground">
                  <Radar className="w-12 h-12 mb-3 opacity-50" />
                  <p>No devices discovered yet</p>
                  <p className="text-sm">Click &quot;Discover Network&quot; to start scanning</p>
                </div>
              )}
            </CardContent>
          </Card>

          {/* Services Summary */}
          {(currentScan?.summary.services || scanHistory[0]?.summary.services) && 
           Object.keys(currentScan?.summary.services || scanHistory[0]?.summary.services || {}).length > 0 && (
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-base flex items-center gap-2">
                  <Zap className="w-4 h-4" />
                  Detected Services
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="flex flex-wrap gap-2">
                  {Object.entries(
                    currentScan?.summary.services || 
                    scanHistory[0]?.summary.services || {}
                  ).map(([service, count], idx) => (
                    <Badge key={idx} variant="outline" className="py-1.5 px-3 text-sm">
                      {service} ({count})
                    </Badge>
                  ))}
                </div>
              </CardContent>
            </Card>
          )}
        </>
      )}

      {/* Empty state */}
      {!currentScan && scanHistory.length === 0 && !isScanning && (
        <Card>
          <CardContent className="py-16">
            <div className="flex flex-col items-center text-center">
              <div className="p-6 bg-gradient-to-br from-blue-100 to-indigo-100 dark:from-blue-950 dark:to-indigo-950 rounded-full mb-6">
                <Radar className="w-12 h-12 text-blue-600 dark:text-blue-400" />
              </div>
              <h3 className="text-xl font-semibold mb-2">Ready to Discover Your Network</h3>
              <p className="text-muted-foreground max-w-md mb-6">
                Click the &quot;Discover Network&quot; button to automatically find all devices, 
                servers, and services running on your local network.
              </p>
              
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 max-w-lg w-full">
                <div className="p-4 bg-muted rounded-lg text-center">
                  <Search className="w-6 h-6 mx-auto mb-2 text-blue-500" />
                  <p className="text-sm font-medium">Auto-Detect</p>
                  <p className="text-xs text-muted-foreground">Finds all IPs</p>
                </div>
                <div className="p-4 bg-muted rounded-lg text-center">
                  <Shield className="w-6 h-6 mx-auto mb-2 text-green-500" />
                  <p className="text-sm font-medium">Port Scan</p>
                  <p className="text-xs text-muted-foreground">Common ports</p>
                </div>
                <div className="p-4 bg-muted rounded-lg text-center">
                  <Server className="w-6 h-6 mx-auto mb-2 text-purple-500" />
                  <p className="text-sm font-medium">Identify</p>
                  <p className="text-xs text-muted-foreground">Device types</p>
                </div>
              </div>
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  );
}

// ============================================================================
// HELPER COMPONENTS
// ============================================================================

function SummaryCard({ 
  title, 
  value, 
  icon, 
  color 
}: { 
  title: string; 
  value: number; 
  icon: React.ReactNode; 
  color: string;
}) {
  const colors: Record<string, string> = {
    blue: 'bg-blue-50 dark:bg-blue-950 text-blue-600 dark:text-blue-400 border-blue-200 dark:border-blue-800',
    green: 'bg-green-50 dark:bg-green-950 text-green-600 dark:text-green-400 border-green-200 dark:border-green-800',
    purple: 'bg-purple-50 dark:bg-purple-950 text-purple-600 dark:text-purple-400 border-purple-200 dark:border-purple-800',
    orange: 'bg-orange-50 dark:bg-orange-950 text-orange-600 dark:text-orange-400 border-orange-200 dark:border-orange-800',
    red: 'bg-red-50 dark:bg-red-950 text-red-600 dark:text-red-400 border-red-200 dark:border-red-800',
    cyan: 'bg-cyan-50 dark:bg-cyan-950 text-cyan-600 dark:text-cyan-400 border-cyan-200 dark:border-cyan-800',
  };
  
  return (
    <div className={`p-3 rounded-lg border ${colors[color] || colors.blue}`}>
      <div className="flex items-center gap-2">
        {icon}
        <div>
          <div className="text-2xl font-bold">{value}</div>
          <div className="text-xs opacity-80">{title}</div>
        </div>
      </div>
    </div>
  );
}

export default NetworkDiscovery;
