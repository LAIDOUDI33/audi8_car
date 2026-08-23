'use client';

/**
 * Advanced Hacking Tools Dashboard
 * SECURITI Security Platform - Professional UI for Advanced Penetration Testing Tools
 * 
 * Features:
 * - 7 Advanced Hacking Tool Modules
 * - Interactive Exploit Development Interface
 * - Red Team Operations Center
 * - Cloud Pentest Suite (AWS/Azure/GCP)
 * - Hardware Hacking Lab
 * - Memory Forensics Suite
 * - AD Attack Simulation
 * - Reverse Engineering Toolkit
 */

import React, { useState } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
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
import {
  Skull,
  Shield,
  Terminal,
  Bug,
  Cloud,
  Cpu,
  Database,
  Network,
  Lock,
  Eye,
  Zap,
  Target,
  Key,
  Radio,
  FileCode,
  Globe,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Play,
  Copy,
  Download,
  Upload,
  Search,
  Settings,
  Activity,
  ChevronRight,
  Code,
  HardDrive,
  Wifi,
  Usb,
  Microscope,
  Fingerprint,
  Sword,
  Crosshair,
  Bomb,
  ShieldOff,
  Webhook,
  Server,
  CloudCog,
  MemoryStick,
  Dna,
} from 'lucide-react';

// ============================================================================
// Types & Interfaces
// ============================================================================

interface ToolResult {
  success: boolean;
  data?: any;
  error?: string;
  timestamp: string;
}

// ============================================================================
// Tool Configuration
// ============================================================================

const ADVANCED_TOOLS = [
  {
    id: 'advanced-exploit-kit',
    name: 'Advanced Exploit Kit',
    icon: Bomb,
    color: 'from-red-600 to-orange-600',
    port: 3096,
    description: 'Professional exploit development framework',
    features: ['Shellcode Generator', 'ROP Builder', 'Heap Spray', 'Format String', 'Egg Hunter'],
    category: 'exploit-dev'
  },
  {
    id: 'reverse-engineering-kit',
    name: 'Reverse Engineering Kit',
    icon: Dna,
    color: 'from-purple-600 to-pink-600',
    port: 3097,
    description: 'Binary analysis and reverse engineering toolkit',
    features: ['Disassembler', 'Packer Detection', 'YARA Generator', 'Strings Extractor', 'Fuzzy Hashing'],
    category: 'analysis'
  },
  {
    id: 'ad-attack-suite',
    name: 'AD Attack Suite',
    icon: Shield,
    color: 'from-blue-600 to-cyan-600',
    port: 3098,
    description: 'Active Directory penetration testing suite',
    features: ['Kerberoasting', 'DCSync', 'Golden Ticket', 'BloodHound', 'AS-REP Roast'],
    category: 'ad-attacks'
  },
  {
    id: 'memory-forensics',
    name: 'Memory Forensics',
    icon: MemoryStick,
    color: 'from-green-600 to-emerald-600',
    port: 3099,
    description: 'Volatility-style memory analysis framework',
    features: ['Process Dump', 'Malware Scan', 'Credential Extraction', 'Hook Detection', 'Timeline'],
    category: 'forensics'
  },
  {
    id: 'red-team-ops',
    name: 'Red Team Ops Center',
    icon: Crosshair,
    color: 'from-gray-700 to-gray-900',
    port: 3100,
    description: 'Complete red team operations management',
    features: ['Campaign Manager', 'TTP Library', 'Phishing Simulator', 'C2 Operations', 'Report Gen'],
    category: 'redteam'
  },
  {
    id: 'hardware-hacking-lab',
    name: 'Hardware Hacking Lab',
    icon: Cpu,
    color: 'from-yellow-600 to-amber-600',
    port: 3101,
    description: 'Embedded systems and hardware security testing',
    features: ['Firmware Analysis', 'JTAG/SPI', 'Side-Channel', 'Bus Sniffing', 'RFID'],
    category: 'hardware'
  },
  {
    id: 'cloud-pentest-suite',
    name: 'Cloud Pentest Suite',
    icon: CloudCog,
    color: 'from-indigo-600 to-violet-600',
    port: 3102,
    description: 'Multi-cloud security assessment platform',
    features: ['AWS Testing', 'Azure Assessment', 'GCP Scanner', 'Container Escape', 'Supply Chain'],
    category: 'cloud'
  }
];

// ============================================================================
// Sub-Components
// ============================================================================

function ToolCard({ tool, onSelect }: { tool: typeof ADVANCED_TOOLS[0]; onSelect: () => void }) {
  const IconComponent = tool.icon;
  
  return (
    <Card 
      className="group cursor-pointer transition-all duration-300 hover:scale-[1.02] hover:shadow-xl hover:shadow-black/20 border-white/10 bg-gradient-to-br from-slate-900/90 to-slate-800/90 backdrop-blur-sm"
      onClick={onSelect}
    >
      <CardHeader className="pb-3">
        <div className="flex items-center justify-between">
          <div className={`p-3 rounded-lg bg-gradient-to-br ${tool.color} shadow-lg`}>
            <IconComponent className="w-6 h-6 text-white" />
          </div>
          <Badge variant="outline" className="border-white/20 text-xs">
            :{tool.port}
          </Badge>
        </div>
        <CardTitle className="text-lg mt-3 text-white group-hover:text-transparent group-hover:bg-clip-text group-hover:bg-gradient-to-r group-hover:from-white group-hover:to-white transition-all">
          {tool.name}
        </CardTitle>
        <CardDescription className="text-slate-400 text-sm">
          {tool.description}
        </CardDescription>
      </CardHeader>
      <CardContent className="pt-0">
        <div className="flex flex-wrap gap-1.5">
          {tool.features.slice(0, 3).map((feature) => (
            <Badge key={feature} variant="secondary" className="text-xs bg-white/5 text-slate-300 hover:bg-white/10">
              {feature}
            </Badge>
          ))}
          {tool.features.length > 3 && (
            <Badge variant="secondary" className="text-xs bg-white/5 text-slate-400">
              +{tool.features.length - 3} more
            </Badge>
          )}
        </div>
      </CardContent>
    </Card>
  );
}

// ============================================================================
// Advanced Exploit Kit Panel
// ============================================================================

function AdvancedExploitKitPanel() {
  const [activeTab, setActiveTab] = useState('shellcode');
  const [result, setResult] = useState<ToolResult | null>(null);
  const [loading, setLoading] = useState(false);
  
  // Shellcode config state
  const [shellcodeConfig, setShellcodeConfig] = useState({
    type: 'reverse',
    architecture: 'x64',
    port: 4444,
    host: '10.0.0.1',
    encoding: 'xor'
  });
  
  const generateShellcode = async () => {
    setLoading(true);
    try {
      const response = await fetch(`/api/tools/advanced-exploit-kit/execute?XTransformPort=3096`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          endpoint: '/api/shellcode',
          data: shellcodeConfig
        })
      });
      const data = await response.json();
      setResult({ success: true, data, timestamp: new Date().toISOString() });
    } catch (error) {
      setResult({ success: false, error: String(error), timestamp: new Date().toISOString() });
    }
    setLoading(false);
  };
  
  return (
    <div className="space-y-4">
      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList className="bg-slate-800/50 border border-white/10">
          <TabsTrigger value="shellcode" className="data-[state=active]:bg-red-600">
            <Terminal className="w-4 h-4 mr-2" /> Shellcode
          </TabsTrigger>
          <TabsTrigger value="rop" className="data-[state=active]:bg-red-600">
            <Code className="w-4 h-4 mr-2" /> ROP Chain
          </TabsTrigger>
          <TabsTrigger value="encoder" className="data-[state=active]:bg-red-600">
            <Lock className="w-4 h-4 mr-2" /> Encoder
          </TabsTrigger>
          <TabsTrigger value="templates" className="data-[state=active]:bg-red-600">
            <FileCode className="w-4 h-4 mr-2" /> Templates
          </TabsTrigger>
          <TabsTrigger value="av-check" className="data-[state=active]:bg-red-600">
            <Shield className="w-4 h-4 mr-2" /> AV Check
          </TabsTrigger>
        </TabsList>
        
        {/* Shellcode Generator */}
        <TabsContent value="shellcode" className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <Card className="bg-slate-800/50 border-white/10">
              <CardHeader className="pb-3">
                <CardTitle className="text-base">Configuration</CardTitle>
                <CardDescription>Configure your shellcode payload</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="text-xs text-slate-400 mb-1 block">Type</label>
                    <Select value={shellcodeConfig.type} onValueChange={(v) => setShellcodeConfig({...shellcodeConfig, type: v})}>
                      <SelectTrigger className="bg-slate-900/50 border-white/10"><SelectValue /></SelectTrigger>
                      <SelectContent>
                        <SelectItem value="bind">Bind Shell</SelectItem>
                        <SelectItem value="reverse">Reverse Shell</SelectItem>
                        <SelectItem value="execve">Execve</SelectItem>
                        <SelectItem value="download">Download</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div>
                    <label className="text-xs text-slate-400 mb-1 block">Architecture</label>
                    <Select value={shellcodeConfig.architecture} onValueChange={(v) => setShellcodeConfig({...shellcodeConfig, architecture: v})}>
                      <SelectTrigger className="bg-slate-900/50 border-white/10"><SelectValue /></SelectTrigger>
                      <SelectContent>
                        <SelectItem value="x86">x86 (32-bit)</SelectItem>
                        <SelectItem value="x64">x64 (64-bit)</SelectItem>
                        <SelectItem value="arm">ARM</SelectItem>
                        <SelectItem value="mips">MIPS</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div>
                    <label className="text-xs text-slate-400 mb-1 block">Port</label>
                    <Input 
                      type="number" 
                      value={shellcodeConfig.port}
                      onChange={(e) => setShellcodeConfig({...shellcodeConfig, port: parseInt(e.target.value)})}
                      className="bg-slate-900/50 border-white/10"
                    />
                  </div>
                  <div>
                    <label className="text-xs text-slate-400 mb-1 block">Host</label>
                    <Input 
                      value={shellcodeConfig.host}
                      onChange={(e) => setShellcodeConfig({...shellcodeConfig, host: e.target.value})}
                      className="bg-slate-900/50 border-white/10"
                      placeholder="LHOST"
                    />
                  </div>
                </div>
                <div>
                  <label className="text-xs text-slate-400 mb-1 block">Encoding</label>
                  <Select value={shellcodeConfig.encoding} onValueChange={(v) => setShellcodeConfig({...shellcodeConfig, encoding: v})}>
                    <SelectTrigger className="bg-slate-900/50 border-white/10"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="none">None (Raw)</SelectItem>
                      <SelectItem value="xor">XOR Encoding</SelectItem>
                      <SelectItem value="unicode">Unicode</SelectItem>
                      <SelectItem value="alpha">Alphanumeric</SelectItem>
                      <SelectItem value="base64">Base64</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <Button 
                  onClick={generateShellcode} 
                  disabled={loading}
                  className="w-full bg-gradient-to-r from-red-600 to-orange-600 hover:from-red-500 hover:to-orange-500"
                >
                  {loading ? (
                    <><Activity className="w-4 h-4 mr-2 animate-spin" /> Generating...</>
                  ) : (
                    <><Play className="w-4 h-4 mr-2" /> Generate Shellcode</>
                  )}
                </Button>
              </CardContent>
            </Card>
            
            <Card className="bg-slate-800/50 border-white/10">
              <CardHeader className="pb-3">
                <div className="flex items-center justify-between">
                  <CardTitle className="text-base">Output</CardTitle>
                  {result?.data?.shellcode && (
                    <Button size="sm" variant="ghost" onClick={() => navigator.clipboard.writeText(result.data.shellcode)}>
                      <Copy className="w-4 h-4" />
                    </Button>
                  )}
                </div>
              </CardHeader>
              <CardContent>
                {result ? (
                  <div className="space-y-3">
                    <div className="flex items-center gap-2 text-sm">
                      {result.success ? (
                        <><CheckCircle2 className="w-4 h-4 text-green-500" /><span className="text-green-400">Generated successfully</span></>
                      ) : (
                        <><XCircle className="w-4 h-4 text-red-500" /><span className="text-red-400">{result.error}</span></>
                      )}
                    </div>
                    {result.data?.shellcode && (
                      <Textarea 
                        value={result.data.shellcode}
                        readOnly
                        className="font-mono text-xs bg-slate-900/80 border-white/10 min-h-[200px]"
                      />
                    )}
                    {result.data?.length && (
                      <div className="text-xs text-slate-400">
                        Length: ~{result.data.length} bytes | Format: {result.data.format || 'hex'}
                      </div>
                    )}
                  </div>
                ) : (
                  <div className="flex items-center justify-center h-[200px] text-slate-500">
                    Configure options and click Generate
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>
        
        {/* ROP Chain Builder */}
        <TabsContent value="rop" className="space-y-4">
          <Card className="bg-slate-800/50 border-white/10">
            <CardHeader>
              <CardTitle className="text-base">ROP Chain Builder</CardTitle>
              <CardDescription>Automated Return-Oriented Programming chain construction for DEP bypass</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mb-4">
                <div>
                  <label className="text-xs text-slate-400 mb-1 block">Architecture</label>
                  <Select defaultValue="x64">
                    <SelectTrigger className="bg-slate-900/50 border-white/10"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="x86">x86</SelectItem>
                      <SelectItem value="x64">x64</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div>
                  <label className="text-xs text-slate-400 mb-1 block">Objective</label>
                  <Select defaultValue="virtualprotect">
                    <SelectTrigger className="bg-slate-900/50 border-white/10"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="virtualprotect">VirtualProtect (RWX)</SelectItem>
                      <SelectItem value="mprotect">mprotect (Linux)</SelectItem>
                      <SelectItem value="system">system()</SelectItem>
                      <SelectItem value="execve">execve (Linux)</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>
              
              <div className="bg-slate-900/50 rounded-lg p-4 font-mono text-xs space-y-2">
                <div className="text-slate-400"># Common ROP Gadgets (replace with actual addresses)</div>
                <div className="text-green-400">POP_RDX_RET     = 0x00000000  # pop rdx; ret</div>
                <div className="text-green-400">POP_RCX_RET     = 0x00000000  # pop rcx; ret</div>
                <div className="text-green-400">POP_R8_RET      = 0x00000000  # pop r8; ret</div>
                <div className="text-green-400">POP_R9_RET      = 0x00000000  # pop r9; ret</div>
                <div className="text-cyan-400">VIRTUALPROTECT  = 0x00000000  # VirtualProtect address</div>
                <div className="text-yellow-400">JMP_RSP         = 0x00000000  # jmp rsp gadget</div>
                <Separator className="bg-white/10 my-2" />
                <div className="text-purple-400"># Generated chain will include:</div>
                <div className="text-slate-300">• Stack alignment (ret gadget)</div>
                <div className="text-slate-300">• VirtualProtect arguments setup</div>
                <div className="text-slate-300">• Call to VirtualProtect</div>
                <div className="text-slate-300">• Jump to shellcode via JMP RSP</div>
              </div>
              
              <Button className="mt-4 w-full bg-gradient-to-r from-red-600 to-orange-600">
                <Play className="w-4 h-4 mr-2" /> Build ROP Chain
              </Button>
            </CardContent>
          </Card>
        </TabsContent>
        
        {/* Encoder */}
        <TabsContent value="encoder" className="space-y-4">
          <Card className="bg-slate-800/50 border-white/10">
            <CardHeader>
              <CardTitle className="text-base">Payload Encoder</CardTitle>
              <CardDescription>Encode and obfuscate payloads to bypass signature detection</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div>
                <label className="text-xs text-slate-400 mb-1 block">Input Payload (hex)</label>
                <Textarea 
                  placeholder="\x31\xc0\x50\x68\x2f\x2f\x73\x68..."
                  className="font-mono text-xs bg-slate-900/50 border-white/10 min-h-[100px]"
                  defaultValue="\x31\xc0\x48\xbb\xd1\x9d\x96\x91\xd0\x8c\x97\xff\x48\xf7\xdb\x53\x54\x5f\x99\x52\x57\x54\x5e\xb0\x3b\x0f\x05"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="text-xs text-slate-400 mb-1 block">Encoding Method</label>
                  <Select defaultValue="xor">
                    <SelectTrigger className="bg-slate-900/50 border-white/10"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="xor">XOR Encoding</SelectItem>
                      <SelectItem value="unicode">Unicode Safe</SelectItem>
                      <SelectItem value="alpha">Alphanumeric</SelectItem>
                      <SelectItem value="base64">Base64</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div>
                  <label className="text-xs text-slate-400 mb-1 block">Key (for XOR)</label>
                  <Input placeholder="\xde\xad\xbe\xef" className="bg-slate-900/50 border-white/10" />
                </div>
              </div>
              <Button className="w-full bg-gradient-to-r from-red-600 to-orange-600">
                <Lock className="w-4 h-4 mr-2" /> Encode Payload
              </Button>
            </CardContent>
          </Card>
        </TabsContent>
        
        {/* Templates */}
        <TabsContent value="templates" className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
            {[
              { name: 'Buffer Overflow x86', severity: 'critical', cat: 'Memory Corruption' },
              { name: 'Format String', severity: 'high', cat: 'Input Validation' },
              { name: 'Use-After-Free', severity: 'critical', cat: 'Memory Corruption' },
              { name: 'Race Condition (TOCTOU)', severity: 'high', cat: 'Race Condition' },
              { name: 'Integer Overflow', severity: 'critical', cat: 'Logic Error' },
              { name: 'ROP Chain (DEP Bypass)', severity: 'critical', cat: 'Bypass' },
              { name: 'JavaScript Heap Spray', severity: 'high', cat: 'Client-Side' },
              { name: 'Return-to-libc', severity: 'high', cat: 'Bypass' },
              { name: 'Egg Hunter', severity: 'high', cat: 'Evasion' },
              { name: 'SQLi Auth Bypass', severity: 'critical', cat: 'Web App' },
              { name: 'XSS Keylogger', severity: 'high', cat: 'Web App' }
            ].map((template) => (
              <Card key={template.name} className="bg-slate-800/50 border-white/10 cursor-pointer hover:border-red-500/50 transition-colors">
                <CardContent className="pt-4">
                  <div className="flex items-start justify-between">
                    <div>
                      <h4 className="font-medium text-sm">{template.name}</h4>
                      <p className="text-xs text-slate-400 mt-1">{template.cat}</p>
                    </div>
                    <Badge 
                      variant="outline" 
                      className={
                        template.severity === 'critical' ? 'border-red-500 text-red-400' :
                        template.severity === 'high' ? 'border-orange-500 text-orange-400' :
                        'border-yellow-500 text-yellow-400'
                      }
                    >
                      {template.severity}
                    </Badge>
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>
        
        {/* AV Detection Check */}
        <TabsContent value="av-check" className="space-y-4">
          <Card className="bg-slate-800/50 border-white/10">
            <CardHeader>
              <CardTitle className="text-base">AV/EDR Detection Simulation</CardTitle>
              <CardDescription>Test if your payload would be detected by common security products</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div>
                <label className="text-xs text-slate-400 mb-1 block">Shellcode to Test</label>
                <Textarea 
                  placeholder="Paste shellcode here..."
                  className="font-mono text-xs bg-slate-900/50 border-white/10 min-h-[100px]"
                />
              </div>
              <Button className="w-full bg-gradient-to-r from-red-600 to-orange-600">
                <Shield className="w-4 h-4 mr-2" /> Run AV Detection Check
              </Button>
              
              {/* Simulated Results */}
              <div className="mt-6 space-y-2">
                <div className="text-sm font-medium text-slate-300">Detection Engines:</div>
                {[
                  { name: 'Windows Defender', status: 'detected' },
                  { name: 'McAfee', status: 'clean' },
                  { name: 'Symantec', status: 'detected' },
                  { name: 'Kaspersky', status: 'clean' },
                  { name: 'Avast', status: 'clean' },
                  { name: 'ESET NOD32', status: 'detected' }
                ].map((engine) => (
                  <div key={engine.name} className="flex items-center justify-between py-2 px-3 bg-slate-900/30 rounded">
                    <span className="text-sm">{engine.name}</span>
                    {engine.status === 'detected' ? (
                      <Badge variant="destructive" className="text-xs">Detected</Badge>
                    ) : (
                      <Badge className="bg-green-600 text-xs">Clean</Badge>
                    )}
                  </div>
                ))}
                
                <div className="mt-4 p-3 bg-slate-900/50 rounded-lg">
                  <div className="flex items-center justify-between">
                    <span className="text-sm font-medium">Overall Score:</span>
                    <span className="text-2xl font-bold text-orange-400">67%</span>
                  </div>
                  <Progress value={67} className="mt-2 h-2" />
                  <p className="text-xs text-slate-400 mt-2">Recommend encoding or using polymorphic engine</p>
                </div>
              </div>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}

// ============================================================================
// Red Team Ops Panel
// ============================================================================

function RedTeamOpsPanel() {
  const [activeView, setActiveView] = useState('campaigns');
  
  return (
    <div className="space-y-4">
      <Tabs value={activeView} onValueChange={setActiveView}>
        <TabsList className="bg-slate-800/50 border border-white/10 flex-wrap h-auto">
          <TabsTrigger value="campaigns" className="data-[state=active]:bg-gray-600">
            <Target className="w-4 h-4 mr-2" /> Campaigns
          </TabsTrigger>
          <TabsTrigger value="ttps" className="data-[state=active]:bg-gray-600">
            <Sword className="w-4 h-4 mr-2" /> TTP Library
          </TabsTrigger>
          <TabsTrigger value="phishing" className="data-[state=active]:bg-gray-600">
            <Globe className="w-4 h-4 mr-2" /> Phishing
          </TabsTrigger>
          <TabsTrigger value="c2" className="data-[state=active]:bg-gray-600">
            <Webhook className="w-4 h-4 mr-2" /> C2 Sim
          </TabsTrigger>
          <TabsTrigger value="reports" className="data-[state=active]:bg-gray-600">
            <FileCode className="w-4 h-4 mr-2" /> Reports
          </TabsTrigger>
        </TabsList>
        
        {/* Campaigns */}
        <TabsContent value="campaigns" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <Card className="lg:col-span-2 bg-slate-800/50 border-white/10">
              <CardHeader className="pb-3">
                <div className="flex items-center justify-between">
                  <CardTitle className="text-base">Active Campaigns</CardTitle>
                  <Button size="sm" className="bg-gray-600 hover:bg-gray-500">
                    <PlusIcon className="w-4 h-4 mr-2" /> New Campaign
                  </Button>
                </div>
              </CardHeader>
              <CardContent>
                <div className="space-y-3">
                  {[
                    { name: 'Operation Silent Fox', client: 'Acme Corp', status: 'active', progress: 35, findings: 12, critical: 2 },
                    { name: 'Project Nightshade', client: 'TechCo Inc', status: 'planning', progress: 0, findings: 0, critical: 0 },
                    { name: 'Red October Drill', client: 'Finance Ltd', status: 'completed', progress: 100, findings: 28, critical: 5 }
                  ].map((campaign) => (
                    <div key={campaign.name} className="p-4 bg-slate-900/50 rounded-lg border border-white/5 hover:border-white/20 transition-colors">
                      <div className="flex items-center justify-between mb-2">
                        <div>
                          <h4 className="font-medium">{campaign.name}</h4>
                          <p className="text-xs text-slate-400">{campaign.client}</p>
                        </div>
                        <Badge variant="outline" className={
                          campaign.status === 'active' ? 'border-green-500 text-green-400' :
                          campaign.status === 'completed' ? 'border-blue-500 text-blue-400' :
                          'border-slate-500 text-slate-400'
                        }>
                          {campaign.status}
                        </Badge>
                      </div>
                      <div className="flex items-center gap-4 text-xs text-slate-400 mt-3">
                        <span>Progress: {campaign.progress}%</span>
                        <span>Findings: {campaign.findings}</span>
                        <span className="text-red-400">Critical: {campaign.critical}</span>
                      </div>
                      <Progress value={campaign.progress} className="mt-2 h-1" />
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
            
            <Card className="bg-slate-800/50 border-white/10">
              <CardHeader className="pb-3">
                <CardTitle className="text-base">Quick Stats</CardTitle>
              </CardHeader>
              <CardContent className="space-y-4">
                {[
                  { label: 'Active Campaigns', value: '3', icon: Target, color: 'text-blue-400' },
                  { label: 'Total Findings', value: '40', icon: AlertTriangle, color: 'text-orange-400' },
                  { label: 'Hosts Compromised', value: '47', icon: Server, color: 'text-green-400' },
                  { label: 'Credentials', value: '156', icon: Key, color: 'text-purple-400' },
                  { label: 'Detection Rate', value: '23%', icon: Eye, color: 'text-yellow-400' }
                ].map((stat) => (
                  <div key={stat.label} className="flex items-center justify-between p-3 bg-slate-900/30 rounded-lg">
                    <div className="flex items-center gap-3">
                      <stat.icon className={`w-5 h-5 ${stat.color}`} />
                      <span className="text-sm text-slate-300">{stat.label}</span>
                    </div>
                    <span className="text-lg font-semibold">{stat.value}</span>
                  </div>
                ))}
              </CardContent>
            </Card>
          </div>
        </TabsContent>
        
        {/* TTP Library */}
        <TabsContent value="ttps" className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-3">
            {[
              { tactic: 'Initial Access', count: 6, color: 'from-blue-600 to-blue-800' },
              { tactic: 'Execution', count: 6, color: 'from-green-600 to-green-800' },
              { tactic: 'Persistence', count: 6, color: 'from-yellow-600 to-yellow-800' },
              { tactic: 'Privilege Escalation', count: 6, color: 'from-orange-600 to-orange-800' },
              { tactic: 'Defense Evasion', count: 8, color: 'from-purple-600 to-purple-800' },
              { tactic: 'Credential Access', count: 6, color: 'from-red-600 to-red-800' },
              { tactic: 'Discovery', count: 8, color: 'from-cyan-600 to-cyan-800' },
              { tactic: 'Lateral Movement', count: 6, color: 'from-pink-600 to-pink-800' },
              { tactic: 'Collection', count: 7, color: 'from-indigo-600 to-indigo-800' },
              { tactic: 'Command & Control', count: 8, color: 'from-teal-600 to-teal-800' },
              { tactic: 'Exfiltration', count: 6, color: 'from-rose-600 to-rose-800' },
              { tactic: 'Impact', count: 7, color: 'from-gray-600 to-gray-800' }
            ].map((tactic) => (
              <Card key={tactic.tactic} className="bg-slate-800/50 border-white/10 cursor-pointer hover:border-white/30 transition-all">
                <CardContent className="pt-4">
                  <div className={`w-full p-3 rounded-lg bg-gradient-to-br ${tactic.color} mb-3`}>
                    <h4 className="font-semibold text-white text-sm">{tactic.tactic}</h4>
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-xs text-slate-400">Techniques</span>
                    <Badge variant="secondary" className="bg-white/10">{tactic.count}</Badge>
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>
        
        {/* Phishing Simulator */}
        <TabsContent value="phishing" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <Card className="bg-slate-800/50 border-white/10">
              <CardHeader>
                <CardTitle className="text-base">Create Phishing Campaign</CardTitle>
                <CardDescription>Simulate phishing attacks for security awareness training</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div>
                  <label className="text-xs text-slate-400 mb-1 block">Template</label>
                  <Select>
                    <SelectTrigger className="bg-slate-900/50 border-white/10"><SelectValue placeholder="Select template" /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="password-reset">Password Reset Alert</SelectItem>
                      <SelectItem value="bonus">Bonus Announcement</SelectItem>
                      <SelectItem value="mfa">MFA Setup Required</SelectItem>
                      <SelectItem value="invoice">Invoice Payment</SelectItem>
                      <SelectItem value="vpn">VPN Update Required</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div>
                  <label className="text-xs text-slate-400 mb-1 block">Target Group</label>
                  <Select>
                    <SelectTrigger className="bg-slate-900/50 border-white/10"><SelectValue placeholder="Select targets" /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All Employees</SelectItem>
                      <SelectItem value="executives">Executives Only</SelectItem>
                      <SelectItem value="finance">Finance Department</SelectItem>
                      <SelectItem value="it">IT Department</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div>
                  <label className="text-xs text-slate-400 mb-1 block">Schedule Send</label>
                  <Input type="datetime-local" className="bg-slate-900/50 border-white/10" />
                </div>
                <Button className="w-full bg-gray-600 hover:bg-gray-500">
                  <Globe className="w-4 h-4 mr-2" /> Launch Campaign
                </Button>
              </CardContent>
            </Card>
            
            <Card className="bg-slate-800/50 border-white/10">
              <CardHeader>
                <CardTitle className="text-base">Recent Campaign Results</CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  {[
                    { name: 'Q1 Phishing Drill', sent: 150, opened: 89, clicked: 34, reported: 18 },
                    { name: 'Executive Spearfish', sent: 12, opened: 8, clicked: 3, reported: 5 }
                  ].map((campaign) => (
                    <div key={campaign.name} className="p-3 bg-slate-900/50 rounded-lg">
                      <h4 className="font-medium text-sm mb-3">{campaign.name}</h4>
                      <div className="grid grid-cols-4 gap-2 text-center">
                        <div>
                          <div className="text-lg font-semibold">{campaign.sent}</div>
                          <div className="text-xs text-slate-400">Sent</div>
                        </div>
                        <div>
                          <div className="text-lg font-semibold text-blue-400">{campaign.opened}</div>
                          <div className="text-xs text-slate-400">Opened</div>
                        </div>
                        <div>
                          <div className="text-lg font-semibold text-orange-400">{campaign.clicked}</div>
                          <div className="text-xs text-slate-400">Clicked</div>
                        </div>
                        <div>
                          <div className="text-lg font-semibold text-green-400">{campaign.reported}</div>
                          <div className="text-xs text-slate-400">Reported</div>
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>
        
        {/* C2 Simulator */}
        <TabsContent value="c2" className="space-y-4">
          <Card className="bg-slate-800/50 border-white/10">
            <CardHeader>
              <CardTitle className="text-base">Command & Control Simulation</CardTitle>
              <CardDescription>Simulate C2 beaconing and task execution</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-6">
                <div className="p-4 bg-slate-900/50 rounded-lg text-center">
                  <div className="text-2xl font-bold text-green-400">12</div>
                  <div className="text-xs text-slate-400">Beaconing Agents</div>
                </div>
                <div className="p-4 bg-slate-900/50 rounded-lg text-center">
                  <div className="text-2xl font-bold text-blue-400">45s</div>
                  <div className="text-xs text-slate-400">Avg Interval</div>
                </div>
                <div className="p-4 bg-slate-900/50 rounded-lg text-center">
                  <div className="text-2xl font-bold text-orange-400">23</div>
                  <div className="text-xs text-slate-400">Tasks Issued</div>
                </div>
                <div className="p-4 bg-slate-900/50 rounded-lg text-center">
                  <div className="text-2xl font-bold text-purple-400">2.3 MB</div>
                  <div className="text-xs text-slate-400">Data Exfil</div>
                </div>
              </div>
              
              <div className="space-y-2">
                <div className="text-sm font-medium text-slate-300">Active Agents:</div>
                {['WORKSTATION-001', 'WORKSTATION-007', 'FILESERVER-01', 'DC-01'].map((agent) => (
                  <div key={agent} className="flex items-center justify-between p-3 bg-slate-900/30 rounded-lg">
                    <div className="flex items-center gap-3">
                      <div className="w-2 h-2 rounded-full bg-green-500 animate-pulse"></div>
                      <span className="font-mono text-sm">{agent}</span>
                    </div>
                    <div className="flex items-center gap-3">
                      <span className="text-xs text-slate-400">Last: 23s ago</span>
                      <Button size="sm" variant="outline" className="h-7 text-xs">Task</Button>
                    </div>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>
        
        {/* Reports */}
        <TabsContent value="reports" className="space-y-4">
          <Card className="bg-slate-800/50 border-white/10">
            <CardHeader>
              <CardTitle className="text-base">Generate Report</CardTitle>
              <CardDescription>Create professional red team engagement reports</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <label className="text-xs text-slate-400 mb-1 block">Campaign</label>
                  <Select>
                    <SelectTrigger className="bg-slate-900/50 border-white/10"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="silent-fox">Operation Silent Fox</SelectItem>
                      <SelectItem value="nightshade">Project Nightshade</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div>
                  <label className="text-xs text-slate-400 mb-1 block">Format</label>
                  <Select>
                    <SelectTrigger className="bg-slate-900/50 border-white/10"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="json">JSON</SelectItem>
                      <SelectItem value="pdf">PDF Report</SelectItem>
                      <SelectItem value="html">HTML Report</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>
              <Button className="w-full bg-gray-600 hover:bg-gray-500">
                <FileCode className="w-4 h-4 mr-2" /> Generate Report
              </Button>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}

// ============================================================================
// Cloud Pentest Suite Panel
// ============================================================================

function CloudPentestPanel() {
  return (
    <div className="space-y-4">
      <Tabs defaultValue="aws-test">
        <TabsList className="bg-slate-800/50 border border-white/10 flex-wrap h-auto">
          <TabsTrigger value="aws-test" className="data-[state=active]:bg-indigo-600">
            <Cloud className="w-4 h-4 mr-2" /> AWS Tests
          </TabsTrigger>
          <TabsTrigger value="azure-test" className="data-[state=active]:bg-blue-600">
            <Cloud className="w-4 h-4 mr-2" /> Azure Tests
          </TabsTrigger>
          <TabsTrigger value="gcp-test" className="data-[state=active]:bg-red-600">
            <Cloud className="w-4 h-4 mr-2" /> GCP Tests
          </TabsTrigger>
          <TabsTrigger value="container" className="data-[state=active]:bg-green-600">
            <Cpu className="w-4 h-4 mr-2" /> Container Escape
          </TabsTrigger>
          <TabsTrigger value="serverless" className="data-[state=active]:bg-purple-600">
            <Server className="w-4 h-4 mr-2" /> Serverless
          </TabsTrigger>
          <TabsTrigger value="supply-chain" className="data-[state=active]:bg-orange-600">
            <Network className="w-4 h-4 mr-2" /> Supply Chain
          </TabsTrigger>
        </TabsList>
        
        {/* AWS Tests */}
        <TabsContent value="aws-test" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <Card className="bg-slate-800/50 border-white/10">
              <CardHeader>
                <CardTitle className="text-base">AWS Security Assessment</CardTitle>
                <CardDescription>Select test categories to run</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid grid-cols-2 gap-2">
                  {[
                    { id: 's3', label: 'S3 Misconfig', emoji: '🪣' },
                    { id: 'iam', label: 'IAM Escalation', emoji: '🔑' },
                    { id: 'lambda', label: 'Lambda Attacks', emoji: '⚡' },
                    { id: 'network', label: 'Network Security', emoji: '🌐' }
                  ].map((test) => (
                    <Button key={test.id} variant="outline" className="justify-start bg-slate-900/50 border-white/10 hover:bg-slate-700/50">
                      <span className="mr-2">{test.emoji}</span>
                      {test.label}
                    </Button>
                  ))}
                </div>
                <Button className="w-full bg-gradient-to-r from-indigo-600 to-violet-600">
                  <Play className="w-4 h-4 mr-2" /> Run AWS Assessment
                </Button>
              </CardContent>
            </Card>
            
            <Card className="bg-slate-800/50 border-white/10">
              <CardHeader>
                <CardTitle className="text-base">Common AWS Findings</CardTitle>
              </CardHeader>
              <CardContent>
                <ScrollArea className="h-[300px]">
                  <div className="space-y-2">
                    {[
                      { title: 'Public S3 Bucket', sev: 'critical', desc: 'Bucket allows anonymous read access' },
                      { title: 'iam:PassRole Escalation', sev: 'critical', desc: 'User can pass admin role to EC2' },
                      { title: 'Unencrypted S3 Bucket', sev: 'medium', desc: 'Default encryption not enabled' },
                      { title: 'RDP Open to Internet', sev: 'high', desc: 'Security Group allows 0.0.0.0/0:3389' },
                      { title: 'Lambda Env Vars Exposure', sev: 'high', desc: 'Secrets in environment variables' },
                      { title: 'VPC Flow Logs Disabled', sev: 'medium', desc: 'No network traffic logging' }
                    ].map((finding) => (
                      <div key={finding.title} className="p-3 bg-slate-900/50 rounded-lg">
                        <div className="flex items-center justify-between mb-1">
                          <span className="font-medium text-sm">{finding.title}</span>
                          <Badge variant="outline" className={
                            finding.sev === 'critical' ? 'border-red-500 text-red-400' :
                            finding.sev === 'high' ? 'border-orange-500 text-orange-400' :
                            'border-yellow-500 text-yellow-400'
                          }>{finding.sev}</Badge>
                        </div>
                        <p className="text-xs text-slate-400">{finding.desc}</p>
                      </div>
                    ))}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>
          </div>
        </TabsContent>
        
        {/* Container Escape */}
        <TabsContent value="container" className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <Card className="bg-slate-800/50 border-white/10">
              <CardHeader>
                <CardTitle className="text-base">Container Escape Vectors</CardTitle>
                <CardDescription>Known container escape techniques</CardDescription>
              </CardHeader>
              <CardContent>
                <ScrollArea className="h-[350px]">
                  <div className="space-y-2">
                    {[
                      { name: 'Privileged Mode', diff: 'easy', desc: '--privileged flag gives full capabilities' },
                      { name: 'Socket Mount', diff: 'easy', desc: 'Mount /var/run/docker.sock' },
                      { name: 'Procfs Escape', diff: 'medium', desc: 'Write to /proc sys entries' },
                      { name: 'runc Overwrite', diff: 'medium', desc: 'CVE-2019-5736 binary overwrite' },
                      { name: 'Syscall Exploit', diff: 'hard', desc: 'Kernel vulnerability exploitation' },
                      { name: 'Node Root Escape', diff: 'medium', desc: 'Kubernetes node compromise' },
                      { name: 'Docker API', diff: 'easy', desc: 'Exposed TCP socket 2375' },
                      { name: 'Cgroup release_agent', diff: 'medium', desc: 'Abuse cgroup v1 notify' }
                    ].map((vector) => (
                      <div key={vector.name} className="p-3 bg-slate-900/50 rounded-lg">
                        <div className="flex items-center justify-between mb-1">
                          <span className="font-medium text-sm">{vector.name}</span>
                          <Badge variant="outline" className={
                            vector.diff === 'easy' ? 'border-red-500 text-red-400' :
                            vector.diff === 'medium' ? 'border-yellow-500 text-yellow-400' :
                            'border-green-500 text-green-400'
                          }>{vector.diff}</Badge>
                        </div>
                        <p className="text-xs text-slate-400">{vector.desc}</p>
                      </div>
                    ))}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>
            
            <Card className="bg-slate-800/50 border-white/10">
              <CardHeader>
                <CardTitle className="text-base">Escape Prevention</CardTitle>
              </CardHeader>
              <CardContent className="space-y-3">
                {[
                  'Never run containers as root or privileged',
                  'Drop all capabilities, add only what\'s needed',
                  'Use read-only root filesystem',
                  'Implement Pod Security Standards',
                  'Enable runtime security monitoring (Falco)',
                  'Scan images before deployment',
                  'Use minimal/distroless base images',
                  'Implement network policies'
                ].map((rec, i) => (
                  <div key={i} className="flex items-start gap-3 p-3 bg-slate-900/30 rounded-lg">
                    <CheckCircle2 className="w-5 h-5 text-green-500 mt-0.5 shrink-0" />
                    <span className="text-sm text-slate-300">{rec}</span>
                  </div>
                ))}
              </CardContent>
            </Card>
          </div>
        </TabsContent>
        
        {/* Placeholder tabs for other cloud tests */}
        {['azure-test', 'gcp-test', 'serverless', 'supply-chain'].map((tabId) => (
          <TabsContent key={tabId} value={tabId} className="space-y-4">
            <Card className="bg-slate-800/50 border-white/10">
              <CardContent className="py-16 text-center">
                <CloudCog className="w-16 h-16 mx-auto text-slate-500 mb-4" />
                <h3 className="text-xl font-semibold text-white mb-2 capitalize">
                  {tabId.replace('-', ' ')} Testing
                </h3>
                <p className="text-slate-400 max-w-md mx-auto">
                  Comprehensive {tabId.replace('-', ' ')} assessment tools are available through the backend service.
                </p>
              </CardContent>
            </Card>
          </TabsContent>
        ))}
      </Tabs>
    </div>
  );
}

// ============================================================================
// Main Component
// ============================================================================

export function AdvancedHackingToolsDashboard() {
  const [selectedTool, setSelectedTool] = useState<string | null>(null);
  
  const selectedToolData = ADVANCED_TOOLS.find(t => t.id === selectedTool);
  
  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-2xl font-bold text-white flex items-center gap-3">
            <Skull className="w-8 h-8 text-red-500" />
            Advanced Hacking Tools
          </h2>
          <p className="text-slate-400 mt-1">Professional penetration testing and exploit development toolkit</p>
        </div>
        <Badge variant="outline" className="border-red-500/50 text-red-400 px-4 py-2">
          <AlertTriangle className="w-4 h-4 mr-2" />
          Authorized Use Only
        </Badge>
      </div>
      
      {/* Tool Grid */}
      {!selectedTool ? (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-4 gap-4">
          {ADVANCED_TOOLS.map((tool) => (
            <ToolCard key={tool.id} tool={tool} onSelect={() => setSelectedTool(tool.id)} />
          ))}
        </div>
      ) : (
        <div className="space-y-4">
          {/* Back Button */}
          <Button 
            variant="ghost" 
            onClick={() => setSelectedTool(null)}
            className="text-slate-400 hover:text-white"
          >
            ← Back to Tools
          </Button>
          
          {/* Selected Tool Header */}
          {selectedToolData && (
            <Card className="bg-slate-800/50 border-white/10 overflow-hidden">
              <div className={`h-2 bg-gradient-to-r ${selectedToolData.color}`} />
              <CardHeader>
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-4">
                    <div className={`p-3 rounded-lg bg-gradient-to-br ${selectedToolData.color}`}>
                      <selectedToolData.icon className="w-8 h-8 text-white" />
                    </div>
                    <div>
                      <CardTitle className="text-xl">{selectedToolData.name}</CardTitle>
                      <CardDescription>{selectedToolData.description}</CardDescription>
                    </div>
                  </div>
                  <Badge variant="outline" className="border-white/20 text-lg px-4 py-2">
                    Port :{selectedToolData.port}
                  </Badge>
                </div>
              </CardHeader>
            </Card>
          )}
          
          {/* Tool Content */}
          {selectedTool === 'advanced-exploit-kit' && <AdvancedExploitKitPanel />}
          {selectedTool === 'red-team-ops' && <RedTeamOpsPanel />}
          {selectedTool === 'cloud-pentest-suite' && <CloudPentestPanel />}
          
          {/* Placeholder for other tools */}
          {(selectedTool === 'reverse-engineering-kit' || 
            selectedTool === 'ad-attack-suite' || 
            selectedTool === 'memory-forensics' || 
            selectedTool === 'hardware-hacking-lab') && (
            <Card className="bg-slate-800/50 border-white/10">
              <CardContent className="py-16 text-center">
                {selectedToolData && <selectedToolData.icon className="w-16 h-16 mx-auto text-slate-500 mb-4" />}
                <h3 className="text-xl font-semibold text-white mb-2">
                  {selectedToolData?.name}
                </h3>
                <p className="text-slate-400 max-w-md mx-auto">
                  This tool interface is being built. The backend service is running on port {selectedToolData?.port}.
                </p>
                <div className="flex justify-center gap-2 mt-4 flex-wrap">
                  {selectedToolData?.features.map((feat) => (
                    <Badge key={feat} variant="secondary" className="bg-white/5">{feat}</Badge>
                  ))}
                </div>
              </CardContent>
            </Card>
          )}
        </div>
      )}
      
      {/* Warning Footer */}
      <Card className="bg-red-950/20 border-red-500/20">
        <CardContent className="py-4">
          <div className="flex items-center gap-3 text-red-400">
            <AlertTriangle className="w-5 h-5 shrink-0" />
            <p className="text-sm">
              <strong>Legal Disclaimer:</strong> These tools are designed for authorized security testing only. 
              Unauthorized access to computer systems is illegal. Always obtain written permission before conducting any penetration testing.
            </p>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}

// Plus Icon Component
function PlusIcon(props: React.SVGProps<SVGSVGElement>) {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}>
      <path d="M5 12h14" /><path d="M12 5v14" />
    </svg>
  );
}
