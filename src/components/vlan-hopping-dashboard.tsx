'use client';

import React, { useState, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Separator } from '@/components/ui/separator';
import { ScrollArea } from '@/components/ui/scroll-area';
import { 
  Shield, 
  Network, 
  AlertTriangle, 
  CheckCircle2, 
  XCircle,
  Zap,
  Lock,
  Unlock,
  Activity,
  GitBranch,
  Radio,
  Router,
  Server,
  Terminal,
  FileText,
  Eye,
  Target,
  ArrowRight,
  Info,
  AlertCircle,
  ChevronRight,
  Layers,
  Cable,
  Cpu,
  Database,
  Search,
  RefreshCw,
  Download
} from 'lucide-react';

// Types
interface AttackResult {
  success: boolean;
  timestamp: string;
  attackType: string;
  data: Record<string, unknown>;
  riskLevel: 'critical' | 'high' | 'medium' | 'low';
  warning: string;
}

interface TopologyNode {
  id: string;
  type: 'switch' | 'router' | 'host' | 'firewall' | 'attacker';
  name: string;
  vlan?: number[];
  status: 'secure' | 'vulnerable' | 'compromised' | 'unknown';
}

interface Misconfiguration {
  id: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  category: string;
  device: string;
  description: string;
  impact: string;
  remediation: string;
}

const SERVICE_PORT = 3128;

// Component
export default function VlanHoppingDashboard() {
  const [activeTab, setActiveTab] = useState('double-tagging');
  const [attackResult, setAttackResult] = useState<AttackResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [topologyData, setTopologyData] = useState<Record<string, unknown> | null>(null);
  const [misconfigurations, setMisconfigurations] = useState<Misconfiguration[]>([]);
  const [techniques, setTechniques] = useState<unknown[]>([]);
  const [bestPractices, setBestPractices] = useState<unknown[]>([]);
  
  // Form states for different attacks
  const [doubleTagForm, setDoubleTagForm] = useState({
    attackerVlan: 1,
    targetVlan: 10,
    nativeVlan: 1,
    targetHost: '192.168.10.100'
  });
  
  const [switchSpoofForm, setSwitchSpoofForm] = useState({
    targetPort: 'Gi0/1',
    dtpMode: 'desirable',
    interfaceSpeed: '1Gbps'
  });
  
  const [macFloodForm, setMacFloodForm] = useState({
    targetSwitch: 'Core-Switch-01',
    floodCount: 10000,
    targetVlan: 1
  });
  
  const [stpForm, setStpForm] = useState({
    targetDomain: 'corporate',
    currentRootBridge: 'Core-SW-01',
    attackerPriority: 32768,
    attackMode: 'root-takeover' as const
  });

  // API call helper
  const apiCall = async (endpoint: string, body: Record<string, unknown>) => {
    setLoading(true);
    try {
      const response = await fetch(`/api/vlan-tool?XTransformPort=${SERVICE_PORT}${endpoint}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
      });
      const result = await response.json();
      return result;
    } catch (error) {
      console.error('API Error:', error);
      return { error: 'Failed to connect to service' };
    } finally {
      setLoading(false);
    }
  };

  // Attack handlers
  const handleDoubleTagging = async () => {
    const result = await apiCall('/api/attack/double-tagging', doubleTagForm);
    setAttackResult(result as AttackResult);
  };

  const handleSwitchSpoofing = async () => {
    const result = await apiCall('/api/attack/switch-spoof', switchSpoofForm);
    setAttackResult(result as AttackResult);
  };

  const handleMacFlooding = async () => {
    const result = await apiCall('/api/attack/mac-flood', macFloodForm);
    setAttackResult(result as AttackResult);
  };

  const handleStpManipulation = async () => {
    const result = await apiCall('/api/attack/stp-manipulation', stpForm);
    setAttackResult(result as AttackResult);
  };

  const handleTopologyAnalysis = async () => {
    setLoading(true);
    try {
      const response = await fetch(`/api/vlan-tool?XTransformPort=${SERVICE_PORT}/api/analyze/topology`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          switches: [
            { name: 'Access-SW-01', vlans: [1, 10, 20], trunkPorts: ['Gi0/24'], accessPorts: ['Gi0/1', 'Gi0/2'] },
            { name: 'Dist-SW-01', vlans: [1, 10, 20, 30], trunkPorts: ['Gi0/23', 'Gi0/24'], accessPorts: [] }
          ],
          routers: [
            { name: 'Core-Router', interfaces: [{ name: 'G0/0.10', vlan: 10 }, { name: 'G0/0.20', vlan: 20 }] }
          ],
          hosts: [
            { name: 'Workstation-01', vlan: 10, ip: '192.168.10.50' },
            { name: 'Server-01', vlan: 20, ip: '192.168.20.100' }
          ]
        })
      });
      const result = await response.json();
      setTopologyData(result);
    } catch (error) {
      console.error('Error:', error);
    } finally {
      setLoading(false);
    }
  };

  const handleMisconfigDetection = async () => {
    setLoading(true);
    try {
      const response = await fetch(`/api/vlan-tool?XTransformPort=${SERVICE_PORT}/api/detect/misconfig`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          switches: [
            { name: 'Access-SW-01', nativeVlan: 1, dtpEnabled: true, cdpEnabled: true, portSecurity: false, bpduguard: false, dhcpSnooping: false, daiEnabled: false, vtpMode: 'server', stpMode: 'pvst' },
            { name: 'Dist-SW-01', nativeVlan: 1, dtpEnabled: true, cdpEnabled: true, portSecurity: true, bpduguard: false, dhcpSnooping: false, daiEnabled: false, vtpMode: 'client', stpMode: 'pvst' }
          ]
        })
      });
      const result = await response.json();
      setMisconfigurations(result);
    } catch (error) {
      console.error('Error:', error);
    } finally {
      setLoading(false);
    }
  };

  const loadTechniques = async () => {
    try {
      const response = await fetch(`/api/vlan-tool?XTransformPort=${SERVICE_PORT}/api/techniques/library`);
      const result = await response.json();
      setTechniques(result.techniques || []);
    } catch (error) {
      console.error('Error:', error);
    }
  };

  const loadBestPractices = async () => {
    try {
      const response = await fetch(`/api/vlan-tool?XTransformPort=${SERVICE_PORT}/api/best-practices/security`);
      const result = await response.json();
      setBestPractices(result.practices || []);
    } catch (error) {
      console.error('Error:', error);
    }
  };

  // Risk level badge color
  const getRiskBadgeColor = (level: string) => {
    switch (level) {
      case 'critical': return 'bg-red-500 text-white';
      case 'high': return 'bg-orange-500 text-white';
      case 'medium': return 'bg-yellow-500 text-black';
      case 'low': return 'bg-green-500 text-white';
      default: return 'bg-gray-500 text-white';
    }
  };

  const getSeverityBadgeColor = (severity: string) => {
    switch (severity) {
      case 'critical': return 'destructive';
      case 'high': return 'destructive';
      case 'medium': return 'secondary';
      case 'low': return 'outline';
      default: return 'outline';
    }
  };

  // Render topology visualization
  const renderTopologyVisualization = () => {
    if (!topologyData) return null;
    
    const nodes = topologyData.nodes as TopologyNode[];
    
    return (
      <div className="relative bg-slate-900 rounded-lg p-6 min-h-[400px]">
        <div className="absolute inset-0 overflow-hidden">
          {/* Grid background */}
          <div className="absolute inset-0 opacity-20" style={{
            backgroundImage: 'linear-gradient(rgba(255,255,255,.05) 1px, transparent 1px), linear-gradient(90deg, rgba(255,255,255,.05) 1px, transparent 1px)',
            backgroundSize: '40px 40px'
          }} />
          
          {/* Nodes */}
          <div className="relative z-10 flex flex-wrap gap-6 justify-center items-center h-full p-4">
            {nodes.map((node) => (
              <div
                key={node.id}
                className={`flex flex-col items-center p-4 rounded-lg border-2 transition-all ${
                  node.status === 'compromised' ? 'border-red-500 bg-red-950' :
                  node.status === 'vulnerable' ? 'border-yellow-500 bg-yellow-950' :
                  node.status === 'secure' ? 'border-green-500 bg-green-950' :
                  'border-gray-500 bg-gray-900'
                }`}
              >
                {node.type === 'switch' && <Cpu className={`w-8 h-8 mb-2 ${node.status === 'vulnerable' ? 'text-yellow-400' : 'text-blue-400'}`} />}
                {node.type === 'router' && <Router className="w-8 h-8 mb-2 text-purple-400" />}
                {node.type === 'host' && <Server className="w-8 h-8 mb-2 text-gray-400" />}
                {node.type === 'attacker' && <Target className="w-8 h-8 mb-2 text-red-500 animate-pulse" />}
                
                <span className="text-sm font-medium text-white">{node.name}</span>
                <Badge variant={node.status === 'secure' ? 'default' : 'destructive'} className="mt-1 text-xs">
                  {node.status}
                </Badge>
                {node.vlan && (
                  <div className="flex gap-1 mt-2">
                    {node.vlan.map(v => (
                      <Badge key={v} variant="outline" className="text-xs">VLAN {v}</Badge>
                    ))}
                  </div>
                )}
              </div>
            ))}
            
            {/* Connection lines would be SVG in production */}
            <svg className="absolute inset-0 pointer-events-none" style={{ zIndex: 5 }}>
              <defs>
                <marker id="arrowhead" markerWidth="10" markerHeight="7" refX="9" refY="3.5" orient="auto">
                  <polygon points="0 0, 10 3.5, 0 7" fill="#ef4444" />
                </marker>
              </defs>
              <line x1="25%" y1="50%" x2="45%" y2="50%" stroke="#ef4444" strokeWidth="2" strokeDasharray="5,5" markerEnd="url(#arrowhead)" />
            </svg>
          </div>
        </div>
        
        {/* Metadata */}
        {(topologyData.metadata as Record<string, unknown>) && (
          <div className="absolute bottom-4 left-4 right-4 flex justify-between text-xs text-gray-400">
            <span>Total VLANs: {(topologyData.metadata as { totalVlans: number }).totalVlans}</span>
            <span>Vulnerable Ports: {(topologyData.metadata as { vulnerablePorts: number }).vulnerablePorts}</span>
            <span>Security Score: {(topologyData.metadata as { securityScore: number }).securityScore}/100</span>
          </div>
        )}
      </div>
    );
  };

  return (
    <div className="container mx-auto p-6 space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-4">
          <div className="p-3 bg-gradient-to-br from-purple-600 to-indigo-600 rounded-xl">
            <Network className="w-8 h-8 text-white" />
          </div>
          <div>
            <h1 className="text-3xl font-bold">VLAN Hopping Tool</h1>
            <p className="text-muted-foreground">Network Segmentation Bypass Simulator</p>
          </div>
        </div>
        <div className="flex gap-2">
          <Badge variant="outline" className="gap-1">
            <Shield className="w-3 h-3" /> Security Audit
          </Badge>
          <Badge variant="secondary" className="gap-1">
            <Activity className="w-3 h-3" /> Port 3128
          </Badge>
        </div>
      </div>

      {/* Warning Banner */}
      <Card className="border-yellow-500/50 bg-yellow-500/10">
        <CardContent className="flex items-center gap-3 py-4">
          <AlertTriangle className="w-6 h-6 text-yellow-500 shrink-0" />
          <div>
            <p className="font-medium text-yellow-200">⚠️ Educational Use Only</p>
            <p className="text-sm text-yellow-300/70">
              This tool is designed for authorized security audits and penetration testing only.
              Unauthorized network access is illegal and unethical.
            </p>
          </div>
        </CardContent>
      </Card>

      {/* Main Content Tabs */}
      <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-6">
        <TabsList className="grid w-full grid-cols-4 lg:grid-cols-7 gap-2">
          <TabsTrigger value="double-tagging" className="gap-1 text-xs sm:text-sm">
            <Layers className="w-4 h-4 hidden sm:block" /> Double Tag
          </TabsTrigger>
          <TabsTrigger value="switch-attacks" className="gap-1 text-xs sm:text-sm">
            <Cable className="w-4 h-4 hidden sm:block" /> Switch Atk
          </TabsTrigger>
          <TabsTrigger value="stp-vtp" className="gap-1 text-xs sm:text-sm">
            <GitBranch className="w-4 h-4 hidden sm:block" /> STP/VTP
          </TabsTrigger>
          <TabsTrigger value="detection" className="gap-1 text-xs sm:text-sm">
            <Search className="w-4 h-4 hidden sm:block" /> Detection
          </TabsTrigger>
          <TabsTrigger value="topology" className="gap-1 text-xs sm:text-sm">
            <Network className="w-4 h-4 hidden sm:block" /> Topology
          </TabsTrigger>
          <TabsTrigger value="best-practices" className="gap-1 text-xs sm:text-sm">
            <Lock className="w-4 h-4 hidden sm:block" /> Best Practices
          </TabsTrigger>
          <TabsTrigger value="reports" className="gap-1 text-xs sm:text-sm">
            <FileText className="w-4 h-4 hidden sm:block" /> Reports
          </TabsTrigger>
        </TabsList>

        {/* Double Tagging Tab */}
        <TabsContent value="double-tagging" className="space-y-6">
          <div className="grid lg:grid-cols-2 gap-6">
            {/* Configuration Panel */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Layers className="w-5 h-5 text-purple-500" />
                  802.1Q Double Tagging Attack
                </CardTitle>
                <CardDescription>
                  Simulate a double tagging attack to bypass VLAN segmentation
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <Label>Attacker VLAN</Label>
                    <Input
                      type="number"
                      value={doubleTagForm.attackerVlan}
                      onChange={(e) => setDoubleTagForm({ ...doubleTagForm, attackerVlan: Number(e.target.value) })}
                    />
                  </div>
                  <div className="space-y-2">
                    <Label>Target VLAN</Label>
                    <Input
                      type="number"
                      value={doubleTagForm.targetVlan}
                      onChange={(e) => setDoubleTagForm({ ...doubleTagForm, targetVlan: Number(e.target.value) })}
                    />
                  </div>
                </div>
                <div className="grid grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <Label>Native VLAN</Label>
                    <Input
                      type="number"
                      value={doubleTagForm.nativeVlan}
                      onChange={(e) => setDoubleTagForm({ ...doubleTagForm, nativeVlan: Number(e.target.value) })}
                    />
                  </div>
                  <div className="space-y-2">
                    <Label>Target Host</Label>
                    <Input
                      value={doubleTagForm.targetHost}
                      onChange={(e) => setDoubleTagForm({ ...doubleTagForm, targetHost: e.target.value })}
                    />
                  </div>
                </div>

                <Separator />

                <div className="bg-slate-900 rounded-lg p-4 space-y-2">
                  <p className="text-sm font-mono text-green-400">$ ./double-tag --vlan-in {doubleTagForm.attackerVlan} --vlan-out {doubleTagForm.targetVlan}</p>
                  <p className="text-xs text-gray-500">[*] Constructing 802.1Q frame with dual tags...</p>
                  <p className="text-xs text-gray-500">[*] Outer tag: VLAN {doubleTagForm.attackerVlan} (will be stripped)</p>
                  <p className="text-xs text-gray-500">[*] Inner tag: VLAN {doubleTagForm.targetVlan} (target)</p>
                </div>

                <Button 
                  onClick={handleDoubleTagging}
                  disabled={loading}
                  className="w-full gap-2"
                >
                  {loading ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Zap className="w-4 h-4" />}
                  Execute Attack Simulation
                </Button>
              </CardContent>
            </Card>

            {/* Results Panel */}
            <Card>
              <CardHeader>
                <CardTitle>Attack Results</CardTitle>
              </CardHeader>
              <CardContent>
                {attackResult?.attackType === '802.1q-double-tagging' ? (
                  <ScrollArea className="max-h-[500px]">
                    <div className="space-y-4">
                      <div className="flex items-center gap-2">
                        <Badge className={getRiskBadgeColor(attackResult.riskLevel)}>
                          {attackResult.riskLevel.toUpperCase()} RISK
                        </Badge>
                        <span className="text-xs text-muted-foreground">{attackResult.timestamp}</span>
                      </div>

                      <div className="bg-slate-900 rounded-lg p-4">
                        <h4 className="font-medium mb-2 flex items-center gap-2">
                          <Terminal className="w-4 h-4" /> Frame Construction
                        </h4>
                        <pre className="text-xs text-green-400 overflow-x-auto">
                          {JSON.stringify(attackResult.data.outerTag, null, 2)}
                        </pre>
                        <pre className="text-xs text-yellow-400 overflow-x-auto mt-2">
                          {JSON.stringify(attackResult.data.innerTag, null, 2)}
                        </pre>
                      </div>

                      <div className="bg-slate-900 rounded-lg p-4">
                        <h4 className="font-medium mb-2">Frame Traversal Path</h4>
                        {(attackResult.data.frameTraversal as Array<Record<string, unknown>>).map((step, i) => (
                          <div key={i} className="flex items-center gap-2 text-sm py-1">
                            <Badge variant="outline" className="text-xs">{i + 1}</Badge>
                            <span>{step.switch as string}</span>
                            <ArrowRight className="w-3 h-3 text-gray-500" />
                            <span className="text-muted-foreground">{step.action as string}</span>
                          </div>
                        ))}
                      </div>

                      <div className="bg-red-950/30 border border-red-500/30 rounded-lg p-4">
                        <h4 className="font-medium text-red-400 mb-2 flex items-center gap-2">
                          <AlertCircle className="w-4 h-4" /> Detection Indicators
                        </h4>
                        <ul className="list-disc list-inside text-sm space-y-1 text-red-300">
                          {(attackResult.data.detectionIndicators as string[]).map((ind, i) => (
                            <li key={i}>{ind}</li>
                          ))}
                        </ul>
                      </div>

                      <div className="bg-green-950/30 border border-green-500/30 rounded-lg p-4">
                        <h4 className="font-medium text-green-400 mb-2 flex items-center gap-2">
                          <CheckCircle2 className="w-4 h-4" /> Mitigation Steps
                        </h4>
                        <ul className="list-disc list-inside text-sm space-y-1 text-green-300">
                          {(attackResult.data.mitigationSteps as string[]).map((step, i) => (
                            <li key={i}>{step}</li>
                          ))}
                        </ul>
                      </div>
                    </div>
                  </ScrollArea>
                ) : (
                  <div className="flex flex-col items-center justify-center h-[300px] text-muted-foreground">
                    <Unlock className="w-12 h-12 mb-4 opacity-50" />
                    <p>Configure attack parameters and execute to see results</p>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* Switch Attacks Tab */}
        <TabsContent value="switch-attacks" className="space-y-6">
          <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-4">
            {/* Switch Spoofing Card */}
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-lg flex items-center gap-2">
                  <Cable className="w-5 h-5 text-orange-500" />
                  Switch Spoofing
                </CardTitle>
                <CardDescription>DTP Manipulation Attack</CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                <div className="space-y-2">
                  <Label className="text-xs">Target Port</Label>
                  <Input
                    value={switchSpoofForm.targetPort}
                    onChange={(e) => setSwitchSpoofForm({ ...switchSpoofForm, targetPort: e.target.value })}
                    placeholder="Gi0/1"
                    className="h-8 text-sm"
                  />
                </div>
                <div className="space-y-2">
                  <Label className="text-xs">DTP Mode</Label>
                  <Select
                    value={switchSpoofForm.dtpMode}
                    onValueChange={(v) => setSwitchSpoofForm({ ...switchSpoofForm, dtpMode: v })}
                  >
                    <SelectTrigger className="h-8 text-sm"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="desirable">Desirable</SelectItem>
                      <SelectItem value="auto">Auto</SelectItem>
                      <SelectItem value="on">On</SelectItem>
                      <SelectItem value="nonegotiate">Nonegotiate</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <Button onClick={handleSwitchSpoofing} disabled={loading} size="sm" className="w-full gap-1">
                  <Zap className="w-3 h-3" /> Simulate DTP Attack
                </Button>
              </CardContent>
            </Card>

            {/* MAC Flooding Card */}
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-lg flex items-center gap-2">
                  <Database className="w-5 h-5 text-red-500" />
                  CAM Overflow
                </CardTitle>
                <CardDescription>MAC Flooding Attack</CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                <div className="space-y-2">
                  <Label className="text-xs">Target Switch</Label>
                  <Input
                    value={macFloodForm.targetSwitch}
                    onChange={(e) => setMacFloodForm({ ...macFloodForm, targetSwitch: e.target.value })}
                    placeholder="Core-SW-01"
                    className="h-8 text-sm"
                  />
                </div>
                <div className="space-y-2">
                  <Label className="text-xs">MAC Count</Label>
                  <Input
                    type="number"
                    value={macFloodForm.floodCount}
                    onChange={(e) => setMacFloodForm({ ...macFloodForm, floodCount: Number(e.target.value) })}
                    className="h-8 text-sm"
                  />
                </div>
                <Button onClick={handleMacFlooding} disabled={loading} size="sm" className="w-full gap-1">
                  <Zap className="w-3 h-3" /> Simulate Flood
                </Button>
              </CardContent>
            </Card>

            {/* CDP/LLDP Abuse Card */}
            <Card>
              <CardHeader className="pb-3">
                <CardTitle className="text-lg flex items-center gap-2">
                  <Radio className="w-5 h-5 text-blue-500" />
                  Protocol Abuse
                </CardTitle>
                <CardDescription>CDP / LLDP Information Disclosure</CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                <div className="bg-slate-900 rounded p-3 text-xs space-y-1">
                  <p className="text-gray-400">Available attacks:</p>
                  <div className="flex flex-wrap gap-1 mt-2">
                    <Badge variant="outline" className="text-xs">CDP Recon</Badge>
                    <Badge variant="outline" className="text-xs">LLDP Harvest</Badge>
                    <Badge variant="outline" className="text-xs">CDP Injection</Badge>
                  </div>
                </div>
                <Button 
                  onClick={() => apiCall('/api/attack/cdp-abuse', { targetDevice: 'SW-ACCESS-01', cdpEnabled: true }).then(r => setAttackResult(r))} 
                  disabled={loading} 
                  size="sm" 
                  className="w-full gap-1"
                >
                  <Eye className="w-3 h-3" /> Simulate CDP Abuse
                </Button>
              </CardContent>
            </Card>
          </div>

          {/* Results Area */}
          {attackResult && attackResult.attackType !== '802.1q-double-tagging' && (
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Activity className="w-5 h-5" />
                  Attack Simulation Result
                </CardTitle>
              </CardHeader>
              <CardContent>
                <ScrollArea className="max-h-[400px]">
                  <pre className="text-xs bg-slate-900 p-4 rounded-lg overflow-x-auto text-green-400">
                    {JSON.stringify(attackResult, null, 2)}
                  </pre>
                </ScrollArea>
              </CardContent>
            </Card>
          )}
        </TabsContent>

        {/* STP/VTP Tab */}
        <TabsContent value="stp-vtp" className="space-y-6">
          <div className="grid lg:grid-cols-2 gap-6">
            {/* STP Manipulation */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <GitBranch className="w-5 h-5 text-cyan-500" />
                  STP Manipulation
                </CardTitle>
                <CardDescription>Spanning Tree Protocol Attacks</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <Label>Target Domain</Label>
                    <Input
                      value={stpForm.targetDomain}
                      onChange={(e) => setStpForm({ ...stpForm, targetDomain: e.target.value })}
                      className="h-9"
                    />
                  </div>
                  <div className="space-y-2">
                    <Label>Current Root Bridge</Label>
                    <Input
                      value={stpForm.currentRootBridge}
                      onChange={(e) => setStpForm({ ...stpForm, currentRootBridge: e.target.value })}
                      className="h-9"
                    />
                  </div>
                </div>
                <div className="space-y-2">
                  <Label>Attacker Priority (lower = better)</Label>
                  <Input
                    type="number"
                    value={stpForm.attackerPriority}
                    onChange={(e) => setStpForm({ ...stpForm, attackerPriority: Number(e.target.value) })}
                    className="h-9"
                  />
                </div>
                <div className="space-y-2">
                  <Label>Attack Mode</Label>
                  <Select
                    value={stpForm.attackMode}
                    onValueChange={(v) => setStpForm({ ...stpForm, attackMode: v as typeof stpForm.attackMode })}
                  >
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="root-takeover">Root Bridge Takeover</SelectItem>
                      <SelectItem value="tcn-attack">TCN Flooding</SelectItem>
                      <SelectItem value="bpdu-dos">BPDU DoS</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <Button onClick={handleStpManipulation} disabled={loading} className="w-full gap-2">
                  <Zap className="w-4 h-4" /> Execute STP Attack
                </Button>
              </CardContent>
            </Card>

            {/* VTP Attack Info */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Server className="w-5 h-5 text-pink-500" />
                  VTP Attack Information
                </CardTitle>
                <CardDescription>VLAN Trunking Protocol Vulnerabilities</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid grid-cols-1 gap-3">
                  <div className="bg-slate-900 rounded-lg p-4">
                    <h4 className="font-medium text-red-400 mb-2">🔴 Rogue Server Attack</h4>
                    <p className="text-sm text-gray-400">
                      Inject VTP summary advertisements with higher revision number to delete all VLANs.
                    </p>
                  </div>
                  <div className="bg-slate-900 rounded-lg p-4">
                    <h4 className="font-medium text-orange-400 mb-2">🟠 VLAN Deletion</h4>
                    <p className="text-sm text-gray-400">
                      Malicious VTP messages can remove critical VLANs causing network outage.
                    </p>
                  </div>
                  <div className="bg-slate-900 rounded-lg p-4">
                    <h4 className="font-medium text-yellow-400 mb-2">🟡 Pruning Abuse</h4>
                    <p className="text-sm text-gray-400">
                      Exploit VTP pruning to control which VLANs are forwarded over trunks.
                    </p>
                  </div>
                </div>
                <Button 
                  onClick={() => apiCall('/api/attack/vtp-attack', { 
                    targetDomain: 'CORPORATE', 
                    vtpVersion: 2, 
                    attackMode: 'rogue-server',
                    revisionNumber: 5
                  }).then(r => setAttackResult(r))}
                  disabled={loading}
                  variant="outline"
                  className="w-full gap-2"
                >
                  <Zap className="w-4 h-4" /> Simulate VTP Attack
                </Button>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* Detection Tab */}
        <TabsContent value="detection" className="space-y-6">
          <div className="grid lg:grid-cols-2 gap-6">
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <Search className="w-5 h-5 text-blue-500" />
                  Misconfiguration Detection
                </CardTitle>
                <CardDescription>Analyze switch configurations for security issues</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="bg-slate-900 rounded-lg p-4 text-sm">
                  <p className="text-gray-400 mb-2">This will scan for:</p>
                  <div className="grid grid-cols-2 gap-2">
                    {['Default Native VLAN', 'DTP Enabled', 'No Port Security', 'No BPDU Guard', 'No DHCP Snooping', 'No DAI', 'VTP Issues', 'STP Disabled'].map(item => (
                      <div key={item} className="flex items-center gap-2 text-xs">
                        <ChevronRight className="w-3 h-3 text-gray-500" />
                        {item}
                      </div>
                    ))}
                  </div>
                </div>
                <Button onClick={handleMisconfigDetection} disabled={loading} className="w-full gap-2">
                  {loading ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Search className="w-4 h-4" />}
                  Run Detection Scan
                </Button>
              </CardContent>
            </Card>

            {/* Detection Results */}
            <Card>
              <CardHeader>
                <CardTitle>Detection Results</CardTitle>
                <CardDescription>{misconfigurations.length} issues found</CardDescription>
              </CardHeader>
              <CardContent>
                {misconfigurations.length > 0 ? (
                  <ScrollArea className="max-h-[400px]">
                    <div className="space-y-3">
                      {misconfigurations.map((issue) => (
                        <div key={issue.id} className={`rounded-lg p-3 border ${
                          issue.severity === 'critical' ? 'bg-red-950/30 border-red-500/30' :
                          issue.severity === 'high' ? 'bg-orange-950/30 border-orange-500/30' :
                          issue.severity === 'medium' ? 'bg-yellow-950/30 border-yellow-500/30' :
                          'bg-gray-800/30 border-gray-500/30'
                        }`}>
                          <div className="flex items-start justify-between gap-2">
                            <div className="flex-1">
                              <div className="flex items-center gap-2 mb-1">
                                <Badge variant={getSeverityBadgeColor(issue.severity)} className="text-xs">
                                  {issue.severity.toUpperCase()}
                                </Badge>
                                <span className="text-xs text-gray-400">{issue.device}</span>
                              </div>
                              <p className="text-sm font-medium">{issue.description}</p>
                              <p className="text-xs text-gray-400 mt-1">{issue.remediation}</p>
                            </div>
                          </div>
                        </div>
                      ))}
                    </div>
                  </ScrollArea>
                ) : (
                  <div className="flex flex-col items-center justify-center h-[200px] text-muted-foreground">
                    <Search className="w-10 h-10 mb-2 opacity-50" />
                    <p className="text-sm">Run detection scan to find misconfigurations</p>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* Topology Tab */}
        <TabsContent value="topology" className="space-y-6">
          <Card>
            <CardHeader>
              <div className="flex items-center justify-between">
                <div>
                  <CardTitle className="flex items-center gap-2">
                    <Network className="w-5 h-5 text-emerald-500" />
                    Network Topology Analyzer
                  </CardTitle>
                  <CardDescription>Visualize network segmentation and identify attack paths</CardDescription>
                </div>
                <Button onClick={handleTopologyAnalysis} disabled={loading} variant="outline" className="gap-2">
                  {loading ? <RefreshCw className="w-4 h-4 animate-spin" /> : <RefreshCw className="w-4 h-4" />}
                  Analyze Topology
                </Button>
              </div>
            </CardHeader>
            <CardContent className="space-y-4">
              {renderTopologyVisualization() || (
                <div className="flex flex-col items-center justify-center h-[400px] bg-slate-900 rounded-lg text-muted-foreground">
                  <Network className="w-16 h-16 mb-4 opacity-30" />
                  <p>Click "Analyze Topology" to generate network diagram</p>
                </div>
              )}

              {/* Legend */}
              <div className="flex flex-wrap gap-4 justify-center text-sm">
                <div className="flex items-center gap-2">
                  <div className="w-4 h-4 rounded bg-green-500" />
                  <span>Secure</span>
                </div>
                <div className="flex items-center gap-2">
                  <div className="w-4 h-4 rounded bg-yellow-500" />
                  <span>Vulnerable</span>
                </div>
                <div className="flex items-center gap-2">
                  <div className="w-4 h-4 rounded bg-red-500" />
                  <span>Compromised</span>
                </div>
                <div className="flex items-center gap-2">
                  <div className="w-4 h-4 rounded border-2 border-dashed border-red-500" />
                  <span>Attack Path</span>
                </div>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* Best Practices Tab */}
        <TabsContent value="best-practices" className="space-y-6">
          <Card>
            <CardHeader>
              <div className="flex items-center justify-between">
                <div>
                  <CardTitle className="flex items-center gap-2">
                    <Lock className="w-5 h-5 text-green-500" />
                    Security Best Practices
                  </CardTitle>
                  <CardDescription>VLAN hardening guidelines and configuration recommendations</CardDescription>
                </div>
                <Button onClick={loadBestPractices} variant="outline" className="gap-2">
                  <Download className="w-4 h-4" /> Load Library
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              {bestPractices.length > 0 ? (
                <ScrollArea className="max-h-[600px]">
                  <div className="space-y-4">
                    {(bestPractices as Array<{
                      id: string; category: string; title: string; description: string;
                      implementation: string; priority: string; compliance: string[];
                    }>).map((bp) => (
                      <div key={bp.id} className="border rounded-lg p-4 space-y-3">
                        <div className="flex items-start justify-between gap-4">
                          <div>
                            <div className="flex items-center gap-2 mb-1">
                              <Badge variant={
                                bp.priority === 'critical' ? 'destructive' :
                                bp.priority === 'high' ? 'destructive' :
                                bp.priority === 'medium' ? 'secondary' : 'outline'
                              }>
                                {bp.priority.toUpperCase()}
                              </Badge>
                              <Badge variant="outline">{bp.category}</Badge>
                            </div>
                            <h4 className="font-semibold">{bp.title}</h4>
                          </div>
                        </div>
                        <p className="text-sm text-muted-foreground">{bp.description}</p>
                        <div className="bg-slate-900 rounded p-3">
                          <p className="text-xs text-gray-400 mb-1">Implementation:</p>
                          <code className="text-xs text-green-400 whitespace-pre-wrap">{bp.implementation}</code>
                        </div>
                        <div className="flex flex-wrap gap-1">
                          {bp.compliance.map(c => (
                            <Badge key={c} variant="outline" className="text-xs">{c}</Badge>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                </ScrollArea>
              ) : (
                <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-4">
                  {[
                    { title: 'Change Default Native VLAN', icon: Layers, desc: 'Never use VLAN 1 as native', priority: 'critical' },
                    { title: 'Enable Port Security', icon: Lock, desc: 'Limit MAC addresses per port', priority: 'critical' },
                    { title: 'Enable BPDU Guard', icon: Shield, desc: 'Prevent STP manipulation', priority: 'critical' },
                    { title: 'Disable DTP', icon: Unlock, desc: 'Manual trunk configuration', priority: 'critical' },
                    { title: 'DHCP Snooping', icon: Database, desc: 'Prevent rogue DHCP servers', priority: 'high' },
                    { title: 'Dynamic ARP Inspection', icon: Activity, desc: 'Validate ARP packets', priority: 'high' },
                    { title: 'Disable CDP on Edge', icon: Radio, desc: 'Prevent info disclosure', priority: 'medium' },
                    { title: 'VTP Transparent Mode', icon: Server, desc: 'Prevent VTP attacks', priority: 'medium' },
                    { title: 'VACLs', icon: Network, desc: 'Intra-VLAN traffic control', priority: 'high' },
                    { title: 'Private VLANs', icon: GitBranch, desc: 'Host isolation within VLAN', priority: 'medium' },
                    { title: 'Logging & Monitoring', icon: FileText, desc: 'Comprehensive event logging', priority: 'high' },
                    { title: 'Root Guard', icon: Shield, desc: 'Protect root bridge role', priority: 'high' },
                  ].map((item) => (
                    <Card key={item.title} className="hover:border-primary/50 transition-colors">
                      <CardContent className="pt-4">
                        <div className="flex items-start gap-3">
                          <item.icon className={`w-5 h-5 mt-0.5 ${
                            item.priority === 'critical' ? 'text-red-500' :
                            item.priority === 'high' ? 'text-orange-500' : 'text-yellow-500'
                          }`} />
                          <div>
                            <h4 className="font-medium text-sm">{item.title}</h4>
                            <p className="text-xs text-muted-foreground mt-1">{item.desc}</p>
                            <Badge 
                              variant={item.priority === 'critical' ? 'destructive' : item.priority === 'high' ? 'destructive' : 'secondary'}
                              className="mt-2 text-xs"
                            >
                              {item.priority}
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
        </TabsContent>

        {/* Reports Tab */}
        <TabsContent value="reports" className="space-y-6">
          <div className="grid lg:grid-cols-2 gap-6">
            {/* Generate Assessment */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <FileText className="w-5 h-5 text-indigo-500" />
                  Security Assessment Report
                </CardTitle>
                <CardDescription>Generate comprehensive VLAN security assessment</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="bg-slate-900 rounded-lg p-4 space-y-2">
                  <p className="text-sm text-gray-300">Report will include:</p>
                  <ul className="text-sm space-y-1 text-gray-400">
                    <li className="flex items-center gap-2"><CheckCircle2 className="w-4 h-4 text-green-500" /> Overall security score</li>
                    <li className="flex items-center gap-2"><CheckCircle2 className="w-4 h-4 text-green-500" /> Critical/High/Medium/Low findings</li>
                    <li className="flex items-center gap-2"><CheckCircle2 className="w-4 h-4 text-green-500" /> Topology analysis</li>
                    <li className="flex items-center gap-2"><CheckCircle2 className="w-4 h-4 text-green-500" /> Remediation recommendations</li>
                    <li className="flex items-center gap-2"><CheckCircle2 className="w-4 h-4 text-green-500" /> Compliance mapping</li>
                  </ul>
                </div>
                <Button 
                  onClick={async () => {
                    const result = await apiCall('/api/reports/assessment', {});
                    if (!result.error) {
                      setAttackResult(result as AttackResult);
                    }
                  }}
                  disabled={loading}
                  className="w-full gap-2"
                >
                  <FileText className="w-4 h-4" /> Generate Assessment
                </Button>
              </CardContent>
            </Card>

            {/* Techniques Library */}
            <Card>
              <CardHeader>
                <div className="flex items-center justify-between">
                  <div>
                    <CardTitle className="flex items-center gap-2">
                      <Target className="w-5 h-5 text-red-500" />
                      Technique Library
                    </CardTitle>
                    <CardDescription>Reference database of VLAN attack techniques</CardDescription>
                  </div>
                  <Button onClick={loadTechniques} variant="outline" size="sm">
                    Load
                  </Button>
                </div>
              </CardHeader>
              <CardContent>
                {techniques.length > 0 ? (
                  <ScrollArea className="max-h-[350px]">
                    <div className="space-y-3">
                      {(techniques as Array<{
                        id: string; name: string; category: string; description: string;
                        difficulty: string; detectionMethods: string[]; mitigationStrategies: string[];
                      }>).map((tech) => (
                        <div key={tech.id} className="border rounded-lg p-3 space-y-2">
                          <div className="flex items-center gap-2">
                            <h4 className="font-medium text-sm">{tech.name}</h4>
                            <Badge variant="outline" className="text-xs">{tech.category}</Badge>
                            <Badge variant="secondary" className="text-xs">{tech.difficulty}</Badge>
                          </div>
                          <p className="text-xs text-muted-foreground">{tech.description}</p>
                        </div>
                      ))}
                    </div>
                  </ScrollArea>
                ) : (
                  <div className="flex flex-col items-center justify-center h-[200px] text-muted-foreground">
                    <Target className="w-10 h-10 mb-2 opacity-50" />
                    <p className="text-sm">Click Load to view technique library</p>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>
      </Tabs>

      {/* Footer Info */}
      <Card className="bg-slate-900/50 border-slate-700">
        <CardContent className="py-4">
          <div className="flex flex-wrap items-center justify-between gap-4 text-sm text-muted-foreground">
            <div className="flex items-center gap-4">
              <span className="flex items-center gap-1">
                <Info className="w-4 h-4" /> Port: 3128
              </span>
              <span className="flex items-center gap-1">
                <Shield className="w-4 h-4" /> Educational Use Only
              </span>
            </div>
            <div className="flex items-center gap-2">
              <span>SECURITI Enterprise Security Platform</span>
              <Badge variant="outline">v1.0.0</Badge>
            </div>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
