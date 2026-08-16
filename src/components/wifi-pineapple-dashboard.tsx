"use client";

import React, { useState, useEffect, useCallback } from "react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Separator } from "@/components/ui/separator";
import {
  Wifi,
  Shield,
  ShieldOff,
  Radio,
  LockUnlock,
  Network,
  Activity,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Zap,
  Eye,
  Terminal,
  Users,
  Router,
  Key,
  Globe,
  FileText,
  Settings,
  Play,
  Square,
  RefreshCw,
  ChevronRight,
  Signal,
  Database,
  Cpu,
  Clock
} from "lucide-react";

// Types
interface ApiResponse<T = any> {
  success: boolean;
  data: T;
  metadata: {
    timestamp: string;
    simulatorId: string;
    version: string;
    executionTime: number;
  };
}

interface AccessPoint {
  bssid: string;
  ssid: string;
  channel: number;
  signal: number;
  encryption: string;
  auth: string;
  wps: boolean;
  clients: number;
  hidden: boolean;
  vendor: string;
}

interface ConnectedClient {
  mac: string;
  ip?: string;
  hostname?: string;
  vendor: string;
  connectedTo: string;
  signalStrength: number;
  fingerprint: {
    os?: string;
    deviceType: string;
    browser?: string;
  };
}

interface LogEntry {
  id: string;
  timestamp: string;
  module: string;
  level: "info" | "warning" | "critical" | "success" | "error";
  message: string;
  riskLevel: string;
}

// Risk level badge component
function RiskBadge({ level }: { level: string }) {
  const variants: Record<string, { color: string; label: string }> = {
    critical: { color: "bg-red-500/20 text-red-400 border-red-500/30", label: "CRITICAL" },
    high: { color: "bg-orange-500/20 text-orange-400 border-orange-500/30", label: "HIGH" },
    medium: { color: "bg-yellow-500/20 text-yellow-400 border-yellow-500/30", label: "MEDIUM" },
    low: { color: "bg-green-500/20 text-green-400 border-green-500/30", label: "LOW" },
    info: { color: "bg-blue-500/20 text-blue-400 border-blue-500/30", label: "INFO" }
  };
  
  const variant = variants[level] || variants.info;
  
  return (
    <Badge variant="outline" className={`${variant.color} text-xs font-mono`}>
      {variant.label}
    </Badge>
  );
}

// Status indicator component
function StatusIndicator({ status }: { status: "running" | "stopped" | "active" | "inactive" | "capturing" | "error" }) {
  const colors: Record<string, string> = {
    running: "bg-green-500",
    active: "bg-green-500",
    capturing: "bg-green-500 animate-pulse",
    stopped: "bg-gray-500",
    inactive: "bg-gray-500",
    error: "bg-red-500"
  };
  
  return (
    <div className="flex items-center gap-2">
      <div className={`w-2 h-2 rounded-full ${colors[status] || "bg-gray-500"}`} />
      <span className="text-xs text-muted-foreground capitalize">{status}</span>
    </div>
  );
}

// Glass card wrapper
function GlassCard({ children, className = "" }: { children: React.ReactNode; className?: string }) {
  return (
    <Card className={`backdrop-blur-xl bg-white/5 border-white/10 shadow-xl ${className}`}>
      {children}
    </Card>
  );
}

// Main Dashboard Component
export function WifiPineappleDashboard() {
  const [activeTab, setActiveTab] = useState("evil-twin");
  const [loading, setLoading] = useState<Record<string, boolean>>({});
  const [status, setStatus] = useState<any>(null);
  const [accessPoints, setAccessPoints] = useState<AccessPoint[]>([]);
  const [clients, setClients] = useState<ConnectedClient[]>([]);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [health, setHealth] = useState<any>(null);
  
  // Evil Twin state
  const [evilTwinConfig, setEvilTwinConfig] = useState({
    targetSSID: "",
    rogueSSID: "",
    channel: "6",
    encryption: "WPA2-Personal"
  });
  const [evilTwinResult, setEvilTwinResult] = useState<any>(null);
  
  // Karma state
  const [karmaEnabled, setKarmaEnabled] = useState(false);
  const [karmaResult, setKarmaResult] = useState<any>(null);
  
  // SSL Strip state
  const [sslStripEnabled, setSslStripEnabled] = useState(false);
  const [sslStripResult, setSslStripResult] = useState<any>(null);
  
  // DNS Spoof state
  const [dnsSpoofEnabled, setDnsSpoofEnabled] = useState(false);
  const [dnsRules, setDnsRules] = useState<any[]>([]);
  const [newDnsRule, setNewDnsRule] = useState({ domain: "", redirectIP: "", description: "" });
  
  // Packet Capture state
  const [captureRunning, setCaptureRunning] = useState(false);
  const [packets, setPackets] = useState<any[]>([]);
  
  // Deauth state
  const [deauthTarget, setDeauthTarget] = useState("");
  const [deauthResult, setDeauthResult] = useState<any>(null);
  
  // PineAP state
  const [pineapRules, setPineapRules] = useState<any[]>([]);
  const [pineapEnabled, setPineapEnabled] = useState(false);

  // API helper
  const apiCall = useCallback(async (endpoint: string, options?: RequestInit, key?: string) => {
    if (key) setLoading(prev => ({ ...prev, [key]: true }));
    try {
      const response = await fetch(`/api/wifi-pineapple${endpoint}?XTransformPort=3130`, {
        headers: { "Content-Type": "application/json" },
        ...options
      });
      const data: ApiResponse = await response.json();
      return data;
    } catch (error) {
      console.error("API Error:", error);
      return null;
    } finally {
      if (key) setLoading(prev => ({ ...prev, [key]: false }));
    }
  }, []);

  // Load initial data
  useEffect(() => {
    loadStatus();
    loadHealth();
    loadLogs();
  }, []);

  const loadStatus = async () => {
    const res = await apiCall("/api/status");
    if (res?.success) setStatus(res.data);
  };

  const loadHealth = async () => {
    const res = await apiCall("/api/health");
    if (res?.success) setHealth(res.data);
  };

  const loadLogs = async () => {
    const res = await apiCall("/api/logging?limit=50");
    if (res?.success) setLogs(res.data.logs);
  };

  const loadAccessPoints = async () => {
    const res = await apiCall("/api/ap-scan", undefined, "apScan");
    if (res?.success) {
      setAccessPoints(res.data.accessPoints);
      addLogEntry("AP Scanner", "info", `Scan complete: ${res.data.accessPoints.length} networks found`);
    }
  };

  const loadClients = async () => {
    const res = await apiCall("/api/clients", undefined, "clients");
    if (res?.success) {
      setClients(res.data.clients);
      addLogEntry("Client Tracker", "info", `Enumeration complete: ${res.data.clients.length} devices`);
    }
  };

  const addLogEntry = (module: string, level: any, message: string) => {
    const newLog: LogEntry = {
      id: `local-${Date.now()}`,
      timestamp: new Date().toISOString(),
      module,
      level,
      message,
      riskLevel: level === "critical" ? "critical" : level === "warning" ? "high" : "medium"
    };
    setLogs(prev => [newLog, ...prev.slice(0, 49)]);
  };

  // Evil Twin handlers
  const startEvilTwin = async () => {
    const res = await apiCall("/api/evil-twin", {
      method: "POST",
      body: JSON.stringify(evilTwinConfig)
    }, "evilTwin");
    
    if (res?.success) {
      setEvilTwinResult(res.data);
      addLogEntry("Evil Twin", "warning", `Attack started: ${res.data.rogueSSID}`);
    }
  };

  // Karma handlers
  const toggleKarma = async () => {
    const res = await apiCall("/api/karma", {
      method: "POST",
      body: JSON.stringify({ enabled: !karmaEnabled, respondToAll: true })
    }, "karma");
    
    if (res?.success) {
      setKarmaEnabled(!karmaEnabled);
      setKarmaResult(res.data);
      addLogEntry("Karma", "warning", `Karma attack ${!karmaEnabled ? "enabled" : "disabled"}`);
    }
  };

  // SSL Strip handlers
  const toggleSSLStrip = async () => {
    const res = await apiCall("/api/ssl-strip", {
      method: "POST",
      body: JSON.stringify({ enabled: !sslStripEnabled, hstsBypass: true })
    }, "sslStrip");
    
    if (res?.success) {
      setSslStripEnabled(!sslStripEnabled);
      setSslStripResult(res.data);
      addLogEntry("SSL Strip 2.0", "critical", `SSL stripping ${!sslStripEnabled ? "enabled" : "disabled"}`);
    }
  };

  // DNS Spoof handlers
  const toggleDNSSpoof = async () => {
    const res = await apiCall("/api/dns-spoof", {
      method: "POST",
      body: JSON.stringify({ enabled: !dnsSpoofEnabled, rules: dnsRules })
    }, "dnsSpoof");
    
    if (res?.success) {
      setDnsSpoofEnabled(!dnsSpoofEnabled);
      setDnsRules(res.data.rules || dnsRules);
      addLogEntry("DNS Spoof", "high", `DNS spoofing ${!dnsSpoofEnabled ? "enabled" : "disabled"}`);
    }
  };

  const addDnsRule = () => {
    if (newDnsRule.domain && newDnsRule.redirectIP) {
      setDnsRules([...dnsRules, { ...newDnsRule, enabled: true, hitCount: 0 }]);
      setNewDnsRule({ domain: "", redirectIP: "", description: "" });
    }
  };

  // Packet Capture handlers
  const togglePacketCapture = async () => {
    const res = await apiCall("/api/packet-capture", {
      method: "POST",
      body: JSON.stringify({ interface: "wlan0mon", promiscuous: true })
    }, "packetCapture");
    
    if (res?.success) {
      setCaptureRunning(!captureRunning);
      setPackets(res.data.recentPackets || []);
      addLogEntry("Packet Capture", "info", `Packet capture ${!captureRunning ? "started" : "stopped"}`);
    }
  };

  // Deauth handlers
  const launchDeauth = async () => {
    const res = await apiCall("/api/deauth", {
      method: "POST",
      body: JSON.stringify({ targetBssid: deauthTarget, method: "deauth", duration: 30 })
    }, "deauth");
    
    if (res?.success) {
      setDeauthResult(res.data);
      addLogEntry("Deauth Attack", "critical", `Deauth attack launched against ${deauthTarget}`);
    }
  };

  // PineAP handlers
  const togglePineAP = async () => {
    const res = await apiCall("/api/pineap", {
      method: "POST",
      body: JSON.stringify({ action: pineapEnabled ? "stop" : "start" })
    }, "pineap");
    
    if (res?.success) {
      setPineapEnabled(!pineapEnabled);
      setPineapRules(res.data.rules || []);
      addLogEntry("PineAP", "warning", `PineAP engine ${!pineapEnabled ? "started" : "stopped"}`);
    }
  };

  const toggleRule = async (ruleId: string) => {
    const res = await apiCall("/api/pineap", {
      method: "POST",
      body: JSON.stringify({ action: "toggle_rule", ruleId })
    });
    
    if (res?.success) {
      setPineapRules(res.data.rules || pineapRules);
    }
  };

  return (
    <div className="min-h-screen bg-gradient-to-br from-gray-950 via-purple-950/20 to-gray-950 p-4 md:p-6">
      {/* Header */}
      <div className="max-w-7xl mx-auto mb-6">
        <GlassCard className="border-purple-500/30">
          <CardHeader className="pb-3">
            <div className="flex items-center justify-between flex-wrap gap-4">
              <div className="flex items-center gap-3">
                <div className="p-3 rounded-xl bg-gradient-to-br from-yellow-500 to-orange-600 shadow-lg shadow-orange-500/25">
                  <Wifi className="w-8 h-8 text-white" />
                </div>
                <div>
                  <CardTitle className="text-2xl font-bold text-white flex items-center gap-2">
                    WiFi Pineapple Simulator
                    <Badge variant="outline" className="bg-green-500/20 text-green-400 border-green-500/30 text-xs">
                      v7.5.1
                    </Badge>
                  </CardTitle>
                  <CardDescription className="text-gray-400">
                    Wireless Attack Simulation Tool • SECURITI Platform
                  </CardDescription>
                </div>
              </div>
              
              <div className="flex items-center gap-4">
                {health && (
                  <StatusIndicator status={health.status === "healthy" ? "running" : "error"} />
                )}
                <Button 
                  variant="outline" 
                  size="sm" 
                  onClick={loadStatus}
                  className="border-white/20 text-white hover:bg-white/10"
                >
                  <RefreshCw className="w-4 h-4 mr-2" />
                  Refresh
                </Button>
              </div>
            </div>
          </CardHeader>
          
          {/* Quick Stats */}
          {status && (
            <CardContent className="pt-0">
              <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-6 gap-3">
                <StatCard icon={<Router />} label="APs Found" value={status.statistics?.apsDiscovered || 0} color="blue" />
                <StatCard icon={<Users />} label="Clients" value={status.statistics?.clientsTracked || 0} color="green" />
                <StatCard icon={<Database />} label="Packets" value={status.statistics?.packetsCaptured || 0} color="purple" />
                <StatCard icon={<Key />} label="Credentials" value={status.statistics?.credentialsCaptured || 0} color="red" />
                <StatCard icon={<Zap />} label="Attacks" value={status.statistics?.attacksRunning || 0} color="orange" />
                <StatCard icon={<Clock />} label="Uptime" value={`${Math.floor((status.system?.uptime || 0) / 60)}m`} color="cyan" />
              </div>
            </CardContent>
          )}
        </GlassCard>
      </div>

      {/* Main Content */}
      <div className="max-w-7xl mx-auto">
        <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-4">
          <GlassCard className="border-white/10">
            <CardContent className="pt-4 pb-2">
              <TabsList className="bg-black/40 border border-white/10 h-auto flex-wrap gap-1 p-1">
                <TabsTrigger value="evil-twin" className="data-[state=active]:bg-purple-600/50 data-[state=active]:text-white text-xs py-2 px-3">
                  <ShieldOff className="w-4 h-4 mr-1" /> Evil Twin
                </TabsTrigger>
                <TabsTrigger value="karma" className="data-[state=active]:bg-purple-600/50 data-[state=active]:text-white text-xs py-2 px-3">
                  <Radio className="w-4 h-4 mr-1" /> Karma
                </TabsTrigger>
                <TabsTrigger value="ssl-strip" className="data-[state=active]:bg-purple-600/50 data-[state=active]:text-white text-xs py-2 px-3">
                  <LockUnlock className="w-4 h-4 mr-1" /> SSL Strip
                </TabsTrigger>
                <TabsTrigger value="dns-spoof" className="data-[state=active]:bg-purple-600/50 data-[state=active]:text-white text-xs py-2 px-3">
                  <Globe className="w-4 h-4 mr-1" /> DNS Spoof
                </TabsTrigger>
                <TabsTrigger value="packet-capture" className="data-[state=active]:bg-purple-600/50 data-[state=active]:text-white text-xs py-2 px-3">
                  <Activity className="w-4 h-4 mr-1" /> Packets
                </TabsTrigger>
                <TabsTrigger value="clients" className="data-[state=active]:bg-purple-600/50 data-[state=active]:text-white text-xs py-2 px-3">
                  <Users className="w-4 h-4 mr-1" /> Clients
                </TabsTrigger>
                <TabsTrigger value="pineap" className="data-[state=active]:bg-purple-600/50 data-[state=active]:text-white text-xs py-2 px-3">
                  <Terminal className="w-4 h-4 mr-1" /> PineAP
                </TabsTrigger>
                <TabsTrigger value="logs" className="data-[state=active]:bg-purple-600/50 data-[state=active]:text-white text-xs py-2 px-3">
                  <FileText className="w-4 h-4 mr-1" /> Logs
                </TabsTrigger>
              </TabsList>
            </CardContent>
          </GlassCard>

          {/* Evil Twin Tab */}
          <TabsContent value="evil-twin">
            <div className="grid md:grid-cols-2 gap-4">
              <GlassCard>
                <CardHeader>
                  <CardTitle className="text-white flex items-center gap-2">
                    <ShieldOff className="w-5 h-5 text-red-400" />
                    Evil Twin Configuration
                  </CardTitle>
                  <CardDescription className="text-gray-400">
                    Create a rogue access point to intercept connections
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="space-y-2">
                    <Label className="text-gray-300">Target SSID</Label>
                    <Input
                      placeholder="e.g., Starbucks_WiFi"
                      value={evilTwinConfig.targetSSID}
                      onChange={(e) => setEvilTwinConfig({...evilTwinConfig, targetSSID: e.target.value})}
                      className="bg-black/30 border-white/20 text-white placeholder:text-gray-500"
                    />
                  </div>
                  
                  <div className="space-y-2">
                    <Label className="text-gray-300">Rogue SSID</Label>
                    <Input
                      placeholder="e.g., Free_WiFi (leave same as target)"
                      value={evilTwinConfig.rogueSSID}
                      onChange={(e) => setEvilTwinConfig({...evilTwinConfig, rogueSSID: e.target.value})}
                      className="bg-black/30 border-white/20 text-white placeholder:text-gray-500"
                    />
                  </div>
                  
                  <div className="grid grid-cols-2 gap-4">
                    <div className="space-y-2">
                      <Label className="text-gray-300">Channel</Label>
                      <Select value={evilTwinConfig.channel} onValueChange={(v) => setEvilTwinConfig({...evilTwinConfig, channel: v})}>
                        <SelectTrigger className="bg-black/30 border-white/20 text-white">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent className="bg-gray-900 border-white/20">
                          {[1,2,3,4,5,6,7,8,9,10,11].map(ch => (
                            <SelectItem key={ch} value={String(ch)} className="text-white">Channel {ch}</SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </div>
                    
                    <div className="space-y-2">
                      <Label className="text-gray-300">Encryption</Label>
                      <Select value={evilTwinConfig.encryption} onValueChange={(v) => setEvilTwinConfig({...evilTwinConfig, encryption: v})}>
                        <SelectTrigger className="bg-black/30 border-white/20 text-white">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent className="bg-gray-900 border-white/20">
                          <SelectItem value="WPA2-Personal" className="text-white">WPA2-Personal</SelectItem>
                          <SelectItem value="WPA2-Enterprise" className="text-white">WPA2-Enterprise</SelectItem>
                          <SelectItem value="Open" className="text-white">Open</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                  </div>
                  
                  <Button 
                    onClick={startEvilTwin}
                    disabled={loading.evilTwin || !evilTwinConfig.targetSSID}
                    className="w-full bg-gradient-to-r from-red-600 to-orange-600 hover:from-red-700 hover:to-orange-700 text-white"
                  >
                    {loading.evilTwin ? (
                      <><RefreshCw className="w-4 h-4 mr-2 animate-spin" /> Starting...</>
                    ) : (
                      <><Play className="w-4 h-4 mr-2" /> Launch Evil Twin Attack</>
                    )}
                  </Button>
                  
                  <RiskBadge level="critical" />
                </CardContent>
              </GlassCard>
              
              <GlassCard>
                <CardHeader>
                  <CardTitle className="text-white flex items-center gap-2">
                    <Eye className="w-5 h-5 text-yellow-400" />
                    Attack Results
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  {evilTwinResult ? (
                    <ScrollArea className="h-[350px]">
                      <div className="space-y-3">
                        <div className="flex justify-between items-center p-3 rounded-lg bg-black/30">
                          <span className="text-gray-400">Status</span>
                          <StatusIndicator status={evilTwinResult.status} />
                        </div>
                        <div className="flex justify-between items-center p-3 rounded-lg bg-black/30">
                          <span className="text-gray-400">Connected Clients</span>
                          <span className="text-white font-mono">{evilTwinResult.connectedClients}</span>
                        </div>
                        <div className="flex justify-between items-center p-3 rounded-lg bg-black/30">
                          <span className="text-gray-400">Handshakes Captured</span>
                          <span className="text-white font-mono">{evilTwinResult.capturedHandshakes}</span>
                        </div>
                        
                        <Separator className="bg-white/10" />
                        
                        <div className="text-sm font-medium text-gray-300 mb-2">Captured Credentials:</div>
                        {evilTwinResult.capturedCredentials?.map((cred: any) => (
                          <div key={cred.id} className="p-3 rounded-lg bg-red-500/10 border border-red-500/20">
                            <div className="flex justify-between items-start">
                              <div>
                                <div className="text-white font-mono text-sm">{cred.username}</div>
                                <div className="text-gray-400 font-mono text-xs mt-1">{cred.password}</div>
                              </div>
                              <Badge variant="outline" className="bg-red-500/20 text-red-400 border-red-500/30 text-xs">
                                {cred.type.toUpperCase()}
                              </Badge>
                            </div>
                            <div className="text-xs text-gray-500 mt-2 font-mono">{cred.sourceUrl}</div>
                          </div>
                        ))}
                        
                        <div className="p-3 rounded-lg bg-yellow-500/10 border border-yellow-500/20 text-xs text-yellow-400">
                          ⚠️ This is a simulated attack for educational purposes only.
                        </div>
                      </div>
                    </ScrollArea>
                  ) : (
                    <div className="h-[350px] flex items-center justify-center text-gray-500">
                      <div className="text-center">
                        <ShieldOff className="w-12 h-12 mx-auto mb-3 opacity-50" />
                        <p>Configure and launch an evil twin attack to see results</p>
                      </div>
                    </div>
                  )}
                </CardContent>
              </GlassCard>
            </div>
          </TabsContent>

          {/* Karma Tab */}
          <TabsContent value="karma">
            <div className="grid md:grid-cols-2 gap-4">
              <GlassCard>
                <CardHeader>
                  <CardTitle className="text-white flex items-center gap-2">
                    <Radio className="w-5 h-5 text-purple-400" />
                    Karma / Manager Attack
                  </CardTitle>
                  <CardDescription className="text-gray-400">
                    Exploit probe request behavior to force client connections
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="p-4 rounded-lg bg-purple-500/10 border border-purple-500/20">
                    <div className="flex items-start gap-3">
                      <AlertTriangle className="w-5 h-5 text-purple-400 mt-0.5" />
                      <div className="text-sm text-gray-300">
                        <strong>Karma Attack:</strong> Devices constantly broadcast probe requests for networks they've previously connected to. 
                        This attack responds to those probes, tricking devices into connecting to our rogue AP.
                      </div>
                    </div>
                  </div>
                  
                  <div className="space-y-3">
                    <div className="flex items-center justify-between p-3 rounded-lg bg-black/30">
                      <div>
                        <div className="text-white text-sm font-medium">Respond to All Probes</div>
                        <div className="text-gray-500 text-xs">Answer all probe requests with SSIDs devices are looking for</div>
                      </div>
                      <Badge variant="outline" className="bg-purple-500/20 text-purple-400">ENABLED</Badge>
                    </div>
                    
                    <div className="flex items-center justify-between p-3 rounded-lg bg-black/30">
                      <div>
                        <div className="text-white text-sm font-medium">Auto-Connect Handling</div>
                        <div className="text-gray-500 text-xs">Automatically handle connection requests</div>
                      </div>
                      <Badge variant="outline" className="bg-gray-500/20 text-gray-400">DISABLED</Badge>
                    </div>
                    
                    <div className="flex items-center justify-between p-3 rounded-lg bg-black/30">
                      <div>
                        <div className="text-white text-sm font-medium">Probe Logging</div>
                        <div className="text-gray-500 text-xs">Log all incoming probe requests</div>
                      </div>
                      <Badge variant="outline" className="bg-green-500/20 text-green-400">ACTIVE</Badge>
                    </div>
                  </div>
                  
                  <Button 
                    onClick={toggleKarma}
                    disabled={loading.karma}
                    className={`w-full ${karmaEnabled ? 'bg-gray-600 hover:bg-gray-700' : 'bg-gradient-to-r from-purple-600 to-pink-600 hover:from-purple-700 hover:to-pink-700'} text-white`}
                  >
                    {karmaEnabled ? (
                      <><Square className="w-4 h-4 mr-2" /> Stop Karma Attack</>
                    ) : (
                      <><Play className="w-4 h-4 mr-2" /> Start Karma Attack</>
                    )}
                  </Button>
                  
                  <RiskBadge level="high" />
                </CardContent>
              </GlassCard>
              
              <GlassCard>
                <CardHeader>
                  <CardTitle className="text-white flex items-center gap-2">
                    <Activity className="w-5 h-5 text-cyan-400" />
                    Probe Requests
                  </CardTitle>
                  <CardDescription className="text-gray-400">
                    Captured probe requests from nearby devices
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <ScrollArea className="h-[380px]">
                    <div className="space-y-2">
                      {karmaResult?.recentProbes?.map((probe: any, i: number) => (
                        <div key={i} className="flex items-center justify-between p-2 rounded bg-black/30 text-sm">
                          <div className="flex items-center gap-2">
                            <Signal className={`w-4 h-4 ${probe.signal > -70 ? 'text-green-400' : probe.signal > -85 ? 'text-yellow-400' : 'text-red-400'}`} />
                            <span className="text-white font-mono">{probe.ssid}</span>
                          </div>
                          <div className="flex items-center gap-2">
                            <Badge variant="outline" className={`text-xs ${probe.type === 'directed' ? 'bg-blue-500/20 text-blue-400' : 'bg-gray-500/20 text-gray-400'}`}>
                              {probe.type}
                            </Badge>
                            <span className="text-gray-500 font-mono text-xs">{probe.rssi} dBm</span>
                          </div>
                        </div>
                      )) || Array.from({length: 15}, (_, i) => (
                        <div key={i} className="flex items-center justify-between p-2 rounded bg-black/30 text-sm">
                          <div className="flex items-center gap-2">
                            <Signal className="w-4 h-4 text-green-400" />
                            <span className="text-white font-mono">Network_{i + 1}</span>
                          </div>
                          <div className="flex items-center gap-2">
                            <Badge variant="outline" className="text-xs bg-blue-500/20 text-blue-400">directed</Badge>
                            <span className="text-gray-500 font-mono text-xs">-{60 + Math.floor(Math.random() * 35)} dBm</span>
                          </div>
                        </div>
                      ))}
                    </div>
                  </ScrollArea>
                </CardContent>
              </GlassCard>
            </div>
          </TabsContent>

          {/* SSL Strip Tab */}
          <TabsContent value="ssl-strip">
            <div className="grid md:grid-cols-2 gap-4">
              <GlassCard>
                <CardHeader>
                  <CardTitle className="text-white flex items-center gap-2">
                    <LockUnlock className="w-5 h-5 text-red-400" />
                    SSL Strip 2.0 Configuration
                  </CardTitle>
                  <CardDescription className="text-gray-400">
                    Downgrade HTTPS connections to capture credentials in plaintext
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="p-4 rounded-lg bg-red-500/10 border border-red-500/20">
                    <div className="flex items-start gap-3">
                      <AlertTriangle className="w-5 h-5 text-red-400 mt-0.5" />
                      <div className="text-sm text-gray-300">
                        <strong>SSL Stripping:</strong> Intercepts HTTPS redirects and converts them to HTTP, 
                        allowing credential capture before re-encrypting traffic to the destination.
                      </div>
                    </div>
                  </div>
                  
                  <div className="space-y-3">
                    <div className="flex items-center justify-between p-3 rounded-lg bg-black/30">
                      <div>
                        <div className="text-white text-sm font-medium">Strip SSL</div>
                        <div className="text-gray-500 text-xs">Convert HTTPS links to HTTP</div>
                      </div>
                      <Badge variant="outline" className="bg-red-500/20 text-red-400">ACTIVE</Badge>
                    </div>
                    
                    <div className="flex items-center justify-between p-3 rounded-lg bg-black/30">
                      <div>
                        <div className="text-white text-sm font-medium">HSTS Bypass</div>
                        <div className="text-gray-500 text-xs">Bypass HTTP Strict Transport Security</div>
                      </div>
                      <Badge variant="outline" className="bg-orange-500/20 text-orange-400">ENABLED</Badge>
                    </div>
                    
                    <div className="flex items-center justify-between p-3 rounded-lg bg-black/30">
                      <div>
                        <div className="text-white text-sm font-medium">Favicon Proxy</div>
                        <div className="text-gray-500 text-xs">Proxy favicons to maintain lock icon appearance</div>
                      </div>
                      <Badge variant="outline" className="bg-green-500/20 text-green-400">ACTIVE</Badge>
                    </div>
                    
                    <div className="flex items-center justify-between p-3 rounded-lg bg-black/30">
                      <div>
                        <div className="text-white text-sm font-medium">Logging Level</div>
                        <div className="text-gray-500 text-xs">Verbose logging enabled</div>
                      </div>
                      <Badge variant="outline" className="bg-blue-500/20 text-blue-400">VERBOSE</Badge>
                    </div>
                  </div>
                  
                  <Button 
                    onClick={toggleSSLStrip}
                    disabled={loading.sslStrip}
                    className={`w-full ${sslStripEnabled ? 'bg-gray-600 hover:bg-gray-700' : 'bg-gradient-to-r from-red-600 to-rose-600 hover:from-red-700 hover:to-rose-700'} text-white`}
                  >
                    {sslStripEnabled ? (
                      <><Square className="w-4 h-4 mr-2" /> Stop SSL Strip</>
                    ) : (
                      <><Play className="w-4 h-4 mr-2" /> Enable SSL Strip 2.0</>
                    )}
                  </Button>
                  
                  <RiskBadge level="critical" />
                </CardContent>
              </GlassCard>
              
              <GlassCard>
                <CardHeader>
                  <CardTitle className="text-white flex items-center gap-2">
                    <Eye className="w-5 h-5 text-yellow-400" />
                    SSL Strip Results
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  {sslStripResult ? (
                    <ScrollArea className="h-[360px]">
                      <div className="space-y-3">
                        <div className="grid grid-cols-2 gap-3">
                          <div className="p-3 rounded-lg bg-black/30 text-center">
                            <div className="text-2xl font-bold text-white">{sslStripResult.connectionsIntercepted}</div>
                            <div className="text-xs text-gray-400">Connections Intercepted</div>
                          </div>
                          <div className="p-3 rounded-lg bg-black/30 text-center">
                            <div className="text-2xl font-bold text-red-400">{sslStripResult.sslDowngraded}</div>
                            <div className="text-xs text-gray-400">SSL Downgraded</div>
                          </div>
                          <div className="p-3 rounded-lg bg-black/30 text-center">
                            <div className="text-2xl font-bold text-orange-400">{sslStripResult.hstsEntriesRemoved}</div>
                            <div className="text-xs text-gray-400">HSTS Entries Removed</div>
                          </div>
                          <div className="p-3 rounded-lg bg-black/30 text-center">
                            <div className="text-2xl font-bold text-yellow-400">{sslStripResult.credentialsCaptured?.length || 0}</div>
                            <div className="text-xs text-gray-400">Credentials</div>
                          </div>
                        </div>
                        
                        <Separator className="bg-white/10" />
                        
                        <div className="text-sm font-medium text-gray-300">Captured Credentials:</div>
                        {sslStripResult.credentialsCaptured?.map((cred: any) => (
                          <div key={cred.id} className="p-3 rounded-lg bg-red-500/10 border border-red-500/20">
                            <div className="flex justify-between">
                              <span className="text-white font-mono text-sm">{cred.username}</span>
                              <Badge variant="outline" className="bg-red-500/20 text-red-400 text-xs">{cred.type.toUpperCase()}</Badge>
                            </div>
                            <div className="text-gray-400 font-mono text-xs mt-1">{cred.password}</div>
                            <div className="text-gray-500 text-xs mt-2 font-mono truncate">{cred.sourceUrl}</div>
                          </div>
                        ))}
                      </div>
                    </ScrollArea>
                  ) : (
                    <div className="h-[360px] flex items-center justify-center text-gray-500">
                      <div className="text-center">
                        <LockUnlock className="w-12 h-12 mx-auto mb-3 opacity-50" />
                        <p>Enable SSL Strip to see intercepted credentials</p>
                      </div>
                    </div>
                  )}
                </CardContent>
              </GlassCard>
            </div>
          </TabsContent>

          {/* DNS Spoof Tab */}
          <TabsContent value="dns-spoof">
            <div className="grid md:grid-cols-2 gap-4">
              <GlassCard>
                <CardHeader>
                  <CardTitle className="text-white flex items-center gap-2">
                    <Globe className="w-5 h-5 text-blue-400" />
                    DNS Spoofing Rules
                  </CardTitle>
                  <CardDescription className="text-gray-400">
                    Redirect domains to malicious or phishing servers
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="p-4 rounded-lg bg-blue-500/10 border border-blue-500/20">
                    <div className="flex items-start gap-3">
                      <AlertTriangle className="w-5 h-5 text-blue-400 mt-0.5" />
                      <div className="text-sm text-gray-300">
                        <strong>DNS Spoofing:</strong> Responds to DNS queries with forged IP addresses, 
                        redirecting victims to attacker-controlled servers hosting phishing pages.
                      </div>
                    </div>
                  </div>
                  
                  <div className="space-y-2">
                    <Label className="text-gray-300">Add New Rule</Label>
                    <div className="grid grid-cols-1 gap-2">
                      <Input
                        placeholder="Domain (e.g., google.com)"
                        value={newDnsRule.domain}
                        onChange={(e) => setNewDnsRule({...newDnsRule, domain: e.target.value})}
                        className="bg-black/30 border-white/20 text-white placeholder:text-gray-500"
                      />
                      <Input
                        placeholder="Redirect IP (e.g., 192.168.1.100)"
                        value={newDnsRule.redirectIP}
                        onChange={(e) => setNewDnsRule({...newDnsRule, redirectIP: e.target.value})}
                        className="bg-black/30 border-white/20 text-white placeholder:text-gray-500"
                      />
                      <Input
                        placeholder="Description"
                        value={newDnsRule.description}
                        onChange={(e) => setNewDnsRule({...newDnsRule, description: e.target.value})}
                        className="bg-black/30 border-white/20 text-white placeholder:text-gray-500"
                      />
                      <Button onClick={addDnsRule} variant="outline" className="border-white/20 text-white hover:bg-white/10" size="sm">
                        <ChevronRight className="w-4 h-4 mr-1" /> Add Rule
                      </Button>
                    </div>
                  </div>
                  
                  <Button 
                    onClick={toggleDNSSpoof}
                    disabled={loading.dnsSpoof}
                    className={`w-full ${dnsSpoofEnabled ? 'bg-gray-600 hover:bg-gray-700' : 'bg-gradient-to-r from-blue-600 to-cyan-600 hover:from-blue-700 hover:to-cyan-700'} text-white`}
                  >
                    {dnsSpoofEnabled ? (
                      <><Square className="w-4 h-4 mr-2" /> Disable DNS Spoofing</>
                    ) : (
                      <><Play className="w-4 h-4 mr-2" /> Enable DNS Spoofing</>
                    )}
                  </Button>
                  
                  <RiskBadge level="high" />
                </CardContent>
              </GlassCard>
              
              <GlassCard>
                <CardHeader>
                  <CardTitle className="text-white flex items-center gap-2">
                    <Settings className="w-5 h-5 text-green-400" />
                    Active Rules
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <ScrollArea className="h-[370px]">
                    <div className="space-y-2">
                      {(dnsRules.length > 0 ? dnsRules : [
                        { domain: "google.com", redirectIP: "192.168.1.100", description: "Google phishing page", hitCount: 0, enabled: true },
                        { domain: "facebook.com", redirectIP: "192.168.1.100", description: "Facebook clone", hitCount: 0, enabled: true },
                        { domain: "bank.com", redirectIP: "192.168.1.100", description: "Banking harvest", hitCount: 0, enabled: true },
                        { domain: "*.com", redirectIP: "192.168.1.100", description: "Wildcard catch-all", hitCount: 0, enabled: false },
                        { domain: "login.microsoftonline.com", redirectIP: "192.168.1.100", description: "M365 phishing", hitCount: 0, enabled: true }
                      ]).map((rule, i) => (
                        <div key={i} className={`p-3 rounded-lg border ${rule.enabled ? 'bg-green-500/10 border-green-500/20' : 'bg-gray-500/10 border-gray-500/20'}`}>
                          <div className="flex items-center justify-between">
                            <div>
                              <div className="text-white font-mono text-sm">{rule.domain}</div>
                              <div className="text-gray-500 text-xs">{rule.description}</div>
                            </div>
                            <div className="text-right">
                              <div className="text-cyan-400 font-mono text-sm">{rule.redirectIP}</div>
                              <div className="text-gray-500 text-xs">{rule.hitCount} hits</div>
                            </div>
                          </div>
                        </div>
                      ))}
                    </div>
                  </ScrollArea>
                </CardContent>
              </GlassCard>
            </div>
          </TabsContent>

          {/* Packet Capture Tab */}
          <TabsContent value="packet-capture">
            <div className="grid md:grid-cols-3 gap-4">
              <GlassCard className="md:col-span-1">
                <CardHeader>
                  <CardTitle className="text-white flex items-center gap-2">
                    <Activity className="w-5 h-5 text-green-400" />
                    Capture Control
                  </CardTitle>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="space-y-2">
                    <Label className="text-gray-300">Interface</Label>
                    <Input defaultValue="wlan0mon" className="bg-black/30 border-white/20 text-white" readOnly />
                  </div>
                  
                  <div className="space-y-2">
                    <Label className="text-gray-300">Filter</Label>
                    <Input placeholder="(optional)" className="bg-black/30 border-white/20 text-white placeholder:text-gray-500" />
                  </div>
                  
                  <div className="space-y-2">
                    <Label className="text-gray-300">Max Packets</Label>
                    <Input defaultValue="1000" type="number" className="bg-black/30 border-white/20 text-white" />
                  </div>
                  
                  <div className="space-y-2">
                    <Label className="text-gray-300">Frame Types</Label>
                    <div className="flex flex-wrap gap-2">
                      <Badge variant="outline" className="bg-green-500/20 text-green-400 border-green-500/30 cursor-pointer">Management</Badge>
                      <Badge variant="outline" className="bg-blue-500/20 text-blue-400 border-blue-500/30 cursor-pointer">Control</Badge>
                      <Badge variant="outline" className="bg-purple-500/20 text-purple-400 border-purple-500/30 cursor-pointer">Data</Badge>
                    </div>
                  </div>
                  
                  <Button 
                    onClick={togglePacketCapture}
                    disabled={loading.packetCapture}
                    className={`w-full ${captureRunning ? 'bg-red-600 hover:bg-red-700' : 'bg-gradient-to-r from-green-600 to-emerald-600 hover:from-green-700 hover:to-emerald-700'} text-white`}
                  >
                    {captureRunning ? (
                      <><Square className="w-4 h-4 mr-2" /> Stop Capture</>
                    ) : (
                      <><Play className="w-4 h-4 mr-2" /> Start Capture</>
                    )}
                  </Button>
                  
                  <RiskBadge level="medium" />
                </CardContent>
              </GlassCard>
              
              <GlassCard className="md:col-span-2">
                <CardHeader>
                  <CardTitle className="text-white flex items-center gap-2">
                    <Database className="w-5 h-5 text-purple-400" />
                    Captured Packets
                  </CardTitle>
                  <CardDescription className="text-gray-400">
                    {captureRunning ? "Live capture in progress..." : "Start packet capture to view frames"}
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <ScrollArea className="h-[420px]">
                    <div className="space-y-1 font-mono text-xs">
                      {Array.from({length: 30}, (_, i) => (
                        <div key={i} className="flex items-center gap-2 p-2 rounded hover:bg-white/5 transition-colors">
                          <span className="text-gray-500 w-16 shrink-0">{(i * 0.123).toFixed(3)}s</span>
                          <span className={`w-20 shrink-0 ${
                            i % 3 === 0 ? 'text-green-400' : i % 3 === 1 ? 'text-blue-400' : 'text-purple-400'
                          }`}>
                            {["802.11 Beacon", "EAPOL Handshake", "DHCP Req", "DNS Query", "HTTP GET"][i % 5]}
                          </span>
                          <span className="text-cyan-400 w-28 shrink-0">
                            AA:BB:CC:{(i+1).toString(16).padStart(2,'0')}:00:00
                          </span>
                          <span className="text-gray-400 w-28 shrink-0">
                            → DD:EE:FF:{(i+1).toString(16).padStart(2,'0')}:00:00
                          </span>
                          <span className="text-gray-500">{64 + (i * 47) % 1500} bytes</span>
                        </div>
                      ))}
                    </div>
                  </ScrollArea>
                </CardContent>
              </GlassCard>
            </div>
          </TabsContent>

          {/* Clients Tab */}
          <TabsContent value="clients">
            <div className="grid md:grid-cols-4 gap-4 mb-4">
              <GlassCard>
                <CardContent className="pt-4">
                  <div className="text-center">
                    <div className="text-3xl font-bold text-white">{accessPoints.length || 16}</div>
                    <div className="text-xs text-gray-400">Access Points</div>
                  </div>
                </CardContent>
              </GlassCard>
              <GlassCard>
                <CardContent className="pt-4">
                  <div className="text-center">
                    <div className="text-3xl font-bold text-green-400">{clients.length || 20}</div>
                    <div className="text-xs text-gray-400">Connected Clients</div>
                  </div>
                </CardContent>
              </GlassCard>
              <GlassCard>
                <CardContent className="pt-4">
                  <div className="text-center">
                    <div className="text-3xl font-bold text-blue-400">5</div>
                    <div className="text-xs text-gray-400">Unique Vendors</div>
                  </div>
                </CardContent>
              </GlassCard>
              <GlassCard>
                <CardContent className="pt-4">
                  <div className="text-center">
                    <div className="text-3xl font-bold text-orange-400">3</div>
                    <div className="text-xs text-gray-400">Open Networks</div>
                  </div>
                </CardContent>
              </GlassCard>
            </div>
            
            <div className="grid md:grid-cols-2 gap-4">
              <GlassCard>
                <CardHeader>
                  <div className="flex items-center justify-between">
                    <CardTitle className="text-white flex items-center gap-2">
                      <Router className="w-5 h-5 text-blue-400" />
                      Access Points
                    </CardTitle>
                    <Button onClick={loadAccessPoints} size="sm" variant="outline" className="border-white/20 text-white hover:bg-white/10">
                      <RefreshCw className={`w-4 h-4 ${loading.apScan ? 'animate-spin' : ''}`} />
                    </Button>
                  </div>
                </CardHeader>
                <CardContent>
                  <ScrollArea className="h-[320px]">
                    <div className="space-y-2">
                      {(accessPoints.length > 0 ? accessPoints : generateMockAPs()).map((ap, i) => (
                        <div key={i} className="p-3 rounded-lg bg-black/30 border border-white/5">
                          <div className="flex items-center justify-between">
                            <div className="flex items-center gap-2">
                              <Signal className={`w-4 h-4 ${ap.signal > -60 ? 'text-green-400' : ap.signal > -75 ? 'text-yellow-400' : 'text-red-400'}`} />
                              <span className="text-white font-medium text-sm">{ap.ssid || "(Hidden)"}</span>
                              {ap.hidden && <Badge variant="outline" className="text-xs bg-gray-500/20 text-gray-400">HIDDEN</Badge>}
                            </div>
                            <div className="flex items-center gap-2">
                              <Badge variant="outline" className={`text-xs ${
                                ap.encryption.includes('WPA3') ? 'bg-purple-500/20 text-purple-400' :
                                ap.encryption.includes('WPA2') ? 'bg-green-500/20 text-green-400' :
                                ap.encryption === 'Open' ? 'bg-red-500/20 text-red-400' :
                                'bg-yellow-500/20 text-yellow-400'
                              }`}>
                                {ap.encryption}
                              </Badge>
                              {ap.wps && <Badge variant="outline" className="text-xs bg-orange-500/20 text-orange-400">WPS</Badge>}
                            </div>
                          </div>
                          <div className="flex items-center gap-4 mt-2 text-xs text-gray-500 font-mono">
                            <span>{ap.bssid}</span>
                            <span>Ch {ap.channel}</span>
                            <span>{ap.signal} dBm</span>
                            <span>{ap.vendor}</span>
                            <span>{ap.clients} clients</span>
                          </div>
                        </div>
                      ))}
                    </div>
                  </ScrollArea>
                </CardContent>
              </GlassCard>
              
              <GlassCard>
                <CardHeader>
                  <div className="flex items-center justify-between">
                    <CardTitle className="text-white flex items-center gap-2">
                      <Users className="w-5 h-5 text-green-400" />
                      Connected Clients
                    </CardTitle>
                    <Button onClick={loadClients} size="sm" variant="outline" className="border-white/20 text-white hover:bg-white/10">
                      <RefreshCw className={`w-4 h-4 ${loading.clients ? 'animate-spin' : ''}`} />
                    </Button>
                  </div>
                </CardHeader>
                <CardContent>
                  <ScrollArea className="h-[320px]">
                    <div className="space-y-2">
                      {(clients.length > 0 ? clients : generateMockClients()).map((client, i) => (
                        <div key={i} className="p-3 rounded-lg bg-black/30 border border-white/5">
                          <div className="flex items-center justify-between">
                            <div className="flex items-center gap-2">
                              <div className="w-8 h-8 rounded-full bg-gradient-to-br from-gray-600 to-gray-800 flex items-center justify-center text-xs text-white">
                                    {client.vendor.charAt(0)}
                                  </div>
                                  <div>
                                    <div className="text-white text-sm font-medium">{client.hostname || client.mac}</div>
                                    <div className="text-gray-500 text-xs font-mono">{client.mac}</div>
                                  </div>
                                </div>
                                <div className="text-right">
                                  <div className="text-white text-sm">{client.vendor}</div>
                                  <div className="text-gray-500 text-xs">{client.fingerprint.os} • {client.fingerprint.deviceType}</div>
                                </div>
                              </div>
                              <div className="flex items-center gap-2 mt-2 text-xs text-gray-500">
                                <span>📡 {client.signalStrength} dBm</span>
                                <span>📤 {client.packetsSent.toLocaleString()} pkts</span>
                                <span>📥 {client.packetsReceived.toLocaleString()} pkts</span>
                              </div>
                            </div>
                          ))}
                          </div>
                        </ScrollArea>
                      </CardContent>
                    </GlassCard>
                </div>
              </TabsContent>

              {/* PineAP Tab */}
              <TabsContent value="pineap">
                <div className="grid md:grid-cols-3 gap-4">
                  <GlassCard className="md:col-span-1">
                    <CardHeader>
                      <CardTitle className="text-white flex items-center gap-2">
                        <Terminal className="w-5 h-5 text-orange-400" />
                        PineAP Engine
                      </CardTitle>
                      <CardDescription className="text-gray-400">
                        Automated attack sequencing system
                      </CardDescription>
                    </CardHeader>
                    <CardContent className="space-y-4">
                      <div className="p-4 rounded-lg bg-orange-500/10 border border-orange-500/20">
                        <div className="text-sm text-gray-300">
                          <strong>PineAP</strong> is the automated attack orchestration engine that can chain multiple attacks together based on triggers and rules.
                        </div>
                      </div>
                      
                      <div className="space-y-3">
                        <div className="flex items-center justify-between p-3 rounded-lg bg-black/30">
                          <span className="text-white text-sm">Engine Status</span>
                          <StatusIndicator status={pineapEnabled ? "running" : "stopped"} />
                        </div>
                        
                        <div className="flex items-center justify-between p-3 rounded-lg bg-black/30">
                          <span className="text-white text-sm">Mode</span>
                          <Badge variant="outline" className="bg-blue-500/20 text-blue-400">Normal</Badge>
                        </div>
                        
                        <div className="flex items-center justify-between p-3 rounded-lg bg-black/30">
                          <span className="text-white text-sm">Automation</span>
                          <Badge variant="outline" className="bg-green-500/20 text-green-400">Enabled</Badge>
                        </div>
                        
                        <div className="p-3 rounded-lg bg-black/30">
                          <div className="text-gray-400 text-xs mb-2">Schedule</div>
                          <div className="text-white text-sm">09:00 - 17:00 | Mon-Fri</div>
                        </div>
                      </div>
                      
                      <Button 
                        onClick={togglePineAP}
                        disabled={loading.pineap}
                        className={`w-full ${pineapEnabled ? 'bg-gray-600 hover:bg-gray-700' : 'bg-gradient-to-r from-orange-600 to-amber-600 hover:from-orange-700 hover:to-amber-700'} text-white`}
                      >
                        {pineapEnabled ? (
                          <><Square className="w-4 h-4 mr-2" /> Stop PineAP</>
                        ) : (
                          <><Play className="w-4 h-4 mr-2" /> Start PineAP</>
                        )}
                      </Button>
                    </CardContent>
                  </GlassCard>
                  
                  <GlassCard className="md:col-span-2">
                    <CardHeader>
                      <CardTitle className="text-white flex items-center gap-2">
                        <Settings className="w-5 h-5 text-purple-400" />
                        Automation Rules
                      </CardTitle>
                    </CardHeader>
                    <CardContent>
                      <ScrollArea className="h-[430px]">
                        <div className="space-y-3">
                          {[
                            { name: "Auto Evil Twin on Connect", trigger: "on_connect", enabled: true, actions: ["start_evil_twin", "begin_credential_capture"], count: 0 },
                            { name: "Probe Logging & Tracking", trigger: "on_probe", enabled: true, actions: ["log_probe_request", "track_device"], count: 0 },
                            { name: "SSL Strip High Value Targets", trigger: "on_connect", enabled: false, actions: ["enable_ssl_strip"], count: 0 },
                            { name: "Deauth for Reconnection", trigger: "manual", enabled: false, actions: ["send_deauth"], count: 0 },
                            { name: "DNS Spoof on Connect", trigger: "on_connect", enabled: true, actions: ["activate_dns_spoof"], count: 0 }
                          ].map((rule, i) => (
                            <div key={i} className={`p-4 rounded-lg border ${rule.enabled ? 'bg-green-500/5 border-green-500/20' : 'bg-gray-500/5 border-gray-500/20'}`}>
                              <div className="flex items-start justify-between">
                                <div className="flex-1">
                                  <div className="flex items-center gap-2">
                                    <div className={`w-3 h-3 rounded-full ${rule.enabled ? 'bg-green-500' : 'bg-gray-500'}`} />
                                    <span className="text-white font-medium">{rule.name}</span>
                                  </div>
                                  <div className="flex items-center gap-2 mt-2">
                                    <Badge variant="outline" className="text-xs bg-blue-500/20 text-blue-400">
                                      Trigger: {rule.trigger.replace("_", " ")}
                                    </Badge>
                                    <Badge variant="outline" className="text-xs bg-purple-500/20 text-purple-400">
                                      {rule.actions.length} action(s)
                                    </Badge>
                                  </div>
                                  <div className="flex flex-wrap gap-1 mt-2">
                                    {rule.actions.map((action, j) => (
                                      <Badge key={j} variant="outline" className="text-xs bg-gray-500/10 text-gray-400">
                                        {action}
                                      </Badge>
                                    ))}
                                  </div>
                                </div>
                                <Button
                                  onClick={() => toggleRule(`rule-${String(i+1).padStart(3, '0')}`)}
                                  size="sm"
                                  variant="outline"
                                  className={`ml-2 ${rule.enabled ? 'border-red-500/30 text-red-400 hover:bg-red-500/10' : 'border-green-500/30 text-green-400 hover:bg-green-500/10'}`}
                                >
                                  {rule.enabled ? "Disable" : "Enable"}
                                </Button>
                              </div>
                            </div>
                          ))}
                        </div>
                      </ScrollArea>
                    </CardContent>
                  </GlassCard>
                </div>
              </TabsContent>

              {/* Logs Tab */}
              <TabsContent value="logs">
                <GlassCard>
                  <CardHeader>
                    <div className="flex items-center justify-between">
                      <CardTitle className="text-white flex items-center gap-2">
                        <FileText className="w-5 h-5 text-gray-400" />
                        Attack Logs
                      </CardTitle>
                      <Button onClick={loadLogs} size="sm" variant="outline" className="border-white/20 text-white hover:bg-white/10">
                        <RefreshCw className="w-4 h-4 mr-1" /> Refresh
                      </Button>
                    </div>
                  </CardHeader>
                  <CardContent>
                    <ScrollArea className="h-[500px]">
                      <div className="space-y-2 font-mono text-sm">
                        {(logs.length > 0 ? logs : generateMockLogs()).map((log, i) => (
                          <div key={i} className={`p-3 rounded-lg border-l-4 ${
                            log.level === 'critical' ? 'bg-red-500/10 border-red-500' :
                            log.level === 'warning' ? 'bg-orange-500/10 border-orange-500' :
                            log.level === 'error' ? 'bg-red-500/5 border-red-400' :
                            log.level === 'success' ? 'bg-green-500/10 border-green-500' :
                            'bg-blue-500/5 border-blue-500'
                          }`}>
                            <div className="flex items-center justify-between">
                              <div className="flex items-center gap-2">
                                <Badge variant="outline" className={`text-xs ${
                                  log.level === 'critical' ? 'bg-red-500/20 text-red-400 border-red-500/30' :
                                  log.level === 'warning' ? 'bg-orange-500/20 text-orange-400 border-orange-500/30' :
                                  log.level === 'error' ? 'bg-red-500/20 text-red-400 border-red-500/30' :
                                  log.level === 'success' ? 'bg-green-500/20 text-green-400 border-green-500/30' :
                                  'bg-blue-500/20 text-blue-400 border-blue-500/30'
                                }`}>
                                  {log.level.toUpperCase()}
                                </Badge>
                                <span className="text-white">{log.module}</span>
                              </div>
                              <div className="flex items-center gap-2">
                                <RiskBadge level={log.riskLevel} />
                                <span className="text-gray-500 text-xs">
                                  {new Date(log.timestamp).toLocaleTimeString()}
                                </span>
                              </div>
                            </div>
                            <div className="text-gray-300 mt-1 pl-1">{log.message}</div>
                          </div>
                        ))}
                      </div>
                    </ScrollArea>
                  </CardContent>
                </GlassCard>
              </TabsContent>
            </Tabs>
          </div>
          
          {/* Footer warning */}
          <div className="mt-6 max-w-7xl mx-auto">
            <GlassCard className="border-yellow-500/30 bg-yellow-500/5">
              <CardContent className="py-4">
                <div className="flex items-center gap-3 text-yellow-400">
                  <Shield className="w-5 h-5 shrink-0" />
                  <p className="text-sm">
                    <strong>Educational Purpose Only:</strong> This WiFi Pineapple Simulator is designed for authorized security testing 
                    and educational purposes. All attacks are simulated. Always obtain proper authorization before conducting any security assessments.
                  </p>
                </div>
              </CardContent>
            </GlassCard>
          </div>
        </div>
      );
}

// Helper components
function StatCard({ icon, label, value, color }: { icon: React.ReactNode; label: string; value: string | number; color: string }) {
  const colors: Record<string, string> = {
    blue: "from-blue-500/20 to-blue-600/10 border-blue-500/20",
    green: "from-green-500/20 to-green-600/10 border-green-500/20",
    purple: "from-purple-500/20 to-purple-600/10 border-purple-500/20",
    red: "from-red-500/20 to-red-600/10 border-red-500/20",
    orange: "from-orange-500/20 to-orange-600/10 border-orange-500/20",
    cyan: "from-cyan-500/20 to-cyan-600/10 border-cyan-500/20"
  };
  
  return (
    <div className={`p-3 rounded-lg bg-gradient-to-br ${colors[color]} border`}>
      <div className="flex items-center gap-2 text-gray-400 mb-1">
        <div className="w-4 h-4">{icon}</div>
        <span className="text-xs uppercase tracking-wide">{label}</span>
      </div>
      <div className="text-xl font-bold text-white">{value}</div>
    </div>
  );
}

// Mock data generators
function generateMockAPs(): AccessPoint[] {
  return [
    { bssid: "AA:BB:CC:01:02:FF", ssid: "Starbucks_WiFi", channel: 6, signal: -55, encryption: "WPA2-Personal", auth: "PSK", wps: true, clients: 5, hidden: false, vendor: "TP-Link" },
    { bssid: "AA:BB:CC:02:04:FF", ssid: "HomeNetwork_5G", channel: 36, signal: -42, encryption: "WPA2-Personal", auth: "PSK", wps: false, clients: 8, hidden: false, vendor: "ASUS" },
    { bssid: "AA:BB:CC:03:06:FF", ssid: "Office_Guest", channel: 1, signal: -67, encryption: "WPA2-Enterprise", auth: "802.1X", wps: false, clients: 12, hidden: false, vendor: "Cisco" },
    { bssid: "AA:BB:CC:04:08:FF", ssid: "CoffeeShop_Free", channel: 11, signal: -72, encryption: "Open", auth: "Open", wps: false, clients: 3, hidden: false, vendor: "Netgear" },
    { bssid: "AA:BB:CC:05:0A:FF", ssid: "", channel: 3, signal: -78, encryption: "WPA2-Personal", auth: "PSK", wps: true, clients: 1, hidden: true, vendor: "Linksys" }
  ];
}

function generateMockClients(): ConnectedClient[] {
  return [
    { mac: "DD:EE:FF:01:00:00", ip: "192.168.1.101", hostname: "Johns-iPhone", vendor: "Apple", connectedTo: "AA:BB:CC:01:02:FF", signalStrength: -45, packetsSent: 15234, packetsReceived: 23456, fingerprint: { os: "iOS", deviceType: "phone", browser: "Safari" } },
    { mac: "DD:EE:FF:02:00:00", ip: "192.168.1.102", hostname: "Sarah-MacBook", vendor: "Apple", connectedTo: "AA:BB:CC:03:06:FF", signalStrength: -52, packetsSent: 45678, packetsReceived: 56789, fingerprint: { os: "macOS", deviceType: "laptop", browser: "Chrome" } },
    { mac: "DD:EE:FF:03:00:00", ip: "192.168.1.103", hostname: undefined, vendor: "Samsung", connectedTo: "AA:BB:CC:01:02:FF", signalStrength: -61, packetsSent: 8912, packetsReceived: 12345, fingerprint: { os: "Android", deviceType: "phone", browser: "Chrome" } },
    { mac: "DD:EE:FF:04:00:00", ip: "192.168.1.104", hostname: "Work-Laptop", vendor: "Microsoft", connectedTo: "AA:BB:CC:03:06:FF", signalStrength: -38, packetsSent: 98765, packetsReceived: 87654, fingerprint: { os: "Windows", deviceType: "laptop", browser: "Edge" } },
    { mac: "DD:EE:FF:05:00:00", ip: undefined, hostname: undefined, vendor: "Amazon", connectedTo: "AA:BB:CC:02:04:FF", signalStrength: -71, packetsSent: 2345, packetsReceived: 3456, fingerprint: { os: "Linux", deviceType: "iot" } }
  ];
}

function generateMockLogs(): LogEntry[] {
  return [
    { id: "1", timestamp: new Date().toISOString(), module: "System", level: "info", message: "WiFi Pineapple Simulator initialized", riskLevel: "info" },
    { id: "2", timestamp: new Date(Date.now()-60000).toISOString(), module: "AP Scanner", level: "info", message: "Scan completed: 16 networks found", riskLevel: "low" },
    { id: "3", timestamp: new Date(Date.now()-120000).toISOString(), module: "Client Tracker", level: "info", message: "Device enumeration: 20 clients detected", riskLevel: "low" },
    { id: "4", timestamp: new Date(Date.now()-180000).toISOString(), module: "PineAP", level: "warning", message: "Automation rules loaded successfully", riskLevel: "medium" },
    { id: "5", timestamp: new Date(Date.now()-240000).toISOString(), module: "Karma", level: "warning", message: "Probe request monitoring active", riskLevel: "medium" },
    { id: "6", timestamp: new Date(Date.now()-300000).toISOString(), module: "Packet Capture", level: "info", message: "Interface wlan0mon ready for capture", riskLevel: "low" },
    { id: "7", timestamp: new Date(Date.now()-360000).toISOString(), module: "DNS Spoof", level: "high", message: "5 redirection rules configured", riskLevel: "high" },
    { id: "8", timestamp: new Date(Date.now()-420000).toISOString(), module: "SSL Strip", level: "critical", message: "SSL Strip 2.0 module loaded - HSTS bypass available", riskLevel: "critical" }
  ];
}

export default WifiPineappleDashboard;
