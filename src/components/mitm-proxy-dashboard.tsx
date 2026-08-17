'use client';

import React, { useState, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { Badge } from '@/components/ui/badge';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import { Separator } from '@/components/ui/separator';
import { ScrollArea } from '@/components/ui/scroll-area';
import {
  Shield,
  Network,
  Globe,
  Lock,
  Key,
  Radio,
  Search,
  Eye,
  Terminal,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  ArrowRight,
  Play,
  Copy,
  Download,
  Settings,
  Zap,
  Wifi,
  FileText,
  Code,
  Database,
  Activity,
  Target,
  Bug,
  Crosshair
} from 'lucide-react';

const MITM_PROXY_PORT = 3126;

// Types
interface AttackResult {
  success: boolean;
  executionId?: string;
  attackName?: string;
  findings?: any;
  [key: string]: any;
}

interface DetectionRule {
  id: string;
  name: string;
  category: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  description: string;
  enabled: boolean;
}

export default function MITMProxyDashboard() {
  const [activeTab, setActiveTab] = useState('arp-dhcp');
  const [loading, setLoading] = useState<string | null>(null);
  const [results, setResults] = useState<Record<string, AttackResult>>({});
  const [attackConfig, setAttackConfig] = useState({
    targetIp: '',
    gatewayIp: '192.168.1.1',
    interface: 'eth0',
    targetDomain: '',
    targetUrl: ''
  });

  // API call helper
  const apiCall = useCallback(async (endpoint: string, data?: any): Promise<any> => {
    try {
      const response = await fetch(`/api/?XTransformPort=${MITM_PROXY_PORT}${endpoint}`, {
        method: data ? 'POST' : 'GET',
        headers: { 'Content-Type': 'application/json' },
        body: data ? JSON.stringify(data) : undefined
      });
      return response.json();
    } catch (error) {
      console.error('API Error:', error);
      return { error: error.message };
    }
  }, []);

  // Execute attack simulation
  const executeAttack = async (attackType: string, config: any) => {
    setLoading(attackType);
    try {
      const result = await apiCall(`/api/attacks/${attackType}`, config);
      setResults(prev => ({ ...prev, [attackType]: result }));
    } finally {
      setLoading(null);
    }
  };

  // Severity badge color helper
  const getSeverityColor = (severity: string) => {
    switch (severity) {
      case 'critical': return 'bg-red-500 text-white';
      case 'high': return 'bg-orange-500 text-white';
      case 'medium': return 'bg-yellow-500 text-black';
      case 'low': return 'bg-blue-500 text-white';
      case 'info': return 'bg-gray-500 text-white';
      default: return 'bg-gray-400 text-white';
    }
  };

  // Difficulty badge color
  const getDifficultyColor = (difficulty: string) => {
    switch (difficulty) {
      case 'easy': return 'bg-green-100 text-green-800 border-green-200';
      case 'medium': return 'bg-yellow-100 text-yellow-800 border-yellow-200';
      case 'hard': return 'bg-orange-100 text-orange-800 border-orange-200';
      case 'expert': return 'bg-red-100 text-red-800 border-red-200';
      default: return 'bg-gray-100 text-gray-800';
    }
  };

  // Copy to clipboard
  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
  };

  // ==================== ARP/DHCP TAB ====================
  const ARPDHCPPanel = () => (
    <div className="space-y-6">
      {/* ARP Spoofing Section */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Wifi className="h-5 w-5 text-orange-500" />
            ARP Spoofing Simulation
          </CardTitle>
          <CardDescription>
            Simulate ARP cache poisoning attacks for security testing
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="space-y-2">
              <Label>Target IP</Label>
              <Input 
                placeholder="192.168.1.100" 
                value={attackConfig.targetIp}
                onChange={(e) => setAttackConfig(prev => ({ ...prev, targetIp: e.target.value }))}
              />
            </div>
            <div className="space-y-2">
              <Label>Gateway IP</Label>
              <Input 
                placeholder="192.168.1.1" 
                value={attackConfig.gatewayIp}
                onChange={(e) => setAttackConfig(prev => ({ ...prev, gatewayIp: e.target.value }))}
              />
            </div>
            <div className="space-y-2">
              <Label>Interface</Label>
              <Input 
                placeholder="eth0" 
                value={attackConfig.interface}
                onChange={(e) => setAttackConfig(prev => ({ ...prev, interface: e.target.value }))}
              />
            </div>
            <div className="space-y-2">
              <Label>Spoof Mode</Label>
              <Select defaultValue="half-duplex">
                <SelectTrigger><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="half-duplex">Half Duplex</SelectItem>
                  <SelectItem value="full-duplex">Full Duplex</SelectItem>
                  <SelectItem value="ban">ARP Ban (DoS)</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
          
          <Button 
            onClick={() => executeAttack('arp-spoof', attackConfig)}
            disabled={loading === 'arp-spoof' || !attackConfig.targetIp}
            className="w-full"
          >
            {loading === 'arp-spoof' ? (
              <>Simulating...</>
            ) : (
              <>
                <Play className="mr-2 h-4 w-4" />
                Simulate ARP Spoofing
              </>
            )}
          </Button>

          {results['arp-spoof'] && (
            <Card className="bg-muted">
              <CardContent className="pt-4 space-y-4">
                <div className="flex items-center gap-2">
                  {results['arp-spoof'].success ? (
                    <CheckCircle2 className="h-5 w-5 text-green-500" />
                  ) : (
                    <XCircle className="h-5 w-5 text-red-500" />
                  )}
                  <span className="font-medium">Simulation Results</span>
                  <Badge variant={results['arp-spoof'].actualSuccess ? 'default' : 'destructive'}>
                    Success Rate: {results['arp-spoof'].successProbability}%
                  </Badge>
                </div>

                {results['arp-spoof']?.arpSpecifics && (
                  <div className="space-y-3">
                    <div className="text-sm font-medium">Generated Commands:</div>
                    <ScrollArea className="h-32 rounded-md border p-3 bg-background">
                      <pre className="text-xs font-mono whitespace-pre-wrap">
                        {results['arp-spoof'].arpSpecifics.generatedCommands?.map((cmd: any, i: number) => (
                          <div key={i} className="mb-2 pb-2 border-b last:border-0">
                            <div className="text-muted-foreground">{cmd.description}</div>
                            <code className="text-primary cursor-pointer hover:underline" onClick={() => copyToClipboard(cmd.command)}>
                              $ {cmd.command}
                            </code>
                          </div>
                        ))}
                      </pre>
                    </ScrollArea>
                    
                    <div className="text-sm font-medium">dnsmasq Configuration:</div>
                    <Textarea 
                      value={results['arp-spoof']?.arpSpecifics?.dnsmasqConfig || ''} 
                      readOnly 
                      className="font-mono text-xs h-24"
                    />
                  </div>
                )}

                <div className="text-sm text-muted-foreground">
                  {results['arp-spoof']?.note}
                </div>
              </CardContent>
            </Card>
          )}
        </CardContent>
      </Card>

      {/* DHCP Spoofing Section */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Radio className="h-5 w-5 text-purple-500" />
            DHCP Rogue Server Simulation
          </CardTitle>
          <CardDescription>
            Simulate rogue DHCP server attacks and analyze impact
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="space-y-2">
              <Label>Rogue Gateway IP</Label>
              <Input placeholder="192.168.1.100" defaultValue="192.168.1.100" id="dhcp-gateway" />
            </div>
            <div className="space-y-2">
              <Label>DNS Server(s)</Label>
              <Input placeholder="192.168.1.100" defaultValue="192.168.1.100" id="dhcp-dns" />
            </div>
            <div className="space-y-2">
              <Label>WPAD URL</Label>
              <Input placeholder="http://evil.com/proxy.pac" id="dhcp-wpad" />
            </div>
            <div className="space-y-2">
              <Label>Lease Time (seconds)</Label>
              <Input placeholder="3600" defaultValue="3600" id="dhcp-lease" type="number" />
            </div>
          </div>

          <Button 
            onClick={() => executeAttack('dhcp-spoof', {
              routerIp: (document.getElementById('dhcp-gateway') as HTMLInputElement)?.value,
              dnsServers: [(document.getElementById('dhcp-dns') as HTMLInputElement)?.value],
              wpadUrl: (document.getElementById('dhcp-wpad') as HTMLInputElement)?.value,
              leaseTime: (document.getElementById('dhcp-lease') as HTMLInputElement)?.value
            })}
            disabled={loading === 'dhcp-spoof'}
            className="w-full"
          >
            {loading === 'dhcp-spoof' ? (
              <>Simulating...</>
            ) : (
              <>
                <Play className="mr-2 h-4 w-4" />
                Simulate DHCP Rogue Server
              </>
            )}
          </Button>

          {results['dhcp-spoof'] && (
            <Card className="bg-muted">
              <CardContent className="pt-4 space-y-4">
                <div className="flex items-center gap-2">
                  <CheckCircle2 className="h-5 w-5 text-green-500" />
                  <span className="font-medium">DHCP Spoof Results</span>
                </div>
                
                {results['dhcp-spoof']?.dhcpSpecifics?.affectedClients && (
                  <div className="space-y-2">
                    <div className="text-sm font-medium">Affected Clients:</div>
                    <div className="grid gap-2">
                      {results['dhcp-spoof'].dhcpSpecifics.affectedClients.map((client: any, i: number) => (
                        <div key={i} className="flex justify-between items-center p-2 bg-background rounded text-sm">
                          <span>{client.ip}</span>
                          <code className="text-xs">{client.mac}</code>
                          <Badge variant="outline" className="text-red-500">{client.status}</Badge>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </CardContent>
            </Card>
          )}
        </CardContent>
      </Card>

      {/* Attack Flow Visualization */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Target className="h-5 w-5 text-blue-500" />
            Attack Scenario Builder
          </CardTitle>
        </CardHeader>
        <CardContent>
          <div className="relative">
            <div className="absolute left-6 top-0 bottom-0 w-0.5 bg-border"></div>
            <div className="space-y-6">
              {[
                { icon: <Search className="h-4 w-4" />, title: 'Reconnaissance', desc: 'Identify targets on network' },
                { icon: <Wifi className="h-4 w-4" />, title: 'Position Establishment', desc: 'Achieve MITM via ARP/DHCP' },
                { icon: <Zap className="h-4 w-4" />, title: 'Traffic Interception', desc: 'Capture and modify traffic' },
                { icon: <Key className="h-4 w-4" />, title: 'Credential Harvest', desc: 'Extract sensitive data' },
                { icon: <Shield className="h-4 w-4" />, title: 'Persistence/Maintain', desc: 'Maintain access position' },
              ].map((step, i) => (
                <div key={i} className="relative flex gap-4 pl-12">
                  <div className="absolute left-0 flex h-10 w-10 items-center justify-center rounded-full bg-primary text-primary-foreground">
                    {step.icon}
                  </div>
                  <div className="flex-1 pt-2">
                    <p className="font-medium">{step.title}</p>
                    <p className="text-sm text-muted-foreground">{step.desc}</p>
                  </div>
                  <ArrowRight className="h-5 w-5 text-muted-foreground self-center hidden md:block" />
                </div>
              ))}
            </div>
          </div>
        </CardContent>
      </Card>
    </div>
  );

  // ==================== DNS/SSL TAB ====================
  const DNSSSLPanel = () => (
    <div className="space-y-6">
      {/* DNS Spoofing */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Globe className="h-5 w-5 text-green-500" />
            DNS Spoofing Configuration
          </CardTitle>
          <CardDescription>
            Configure DNS spoofing rules to redirect domains
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="space-y-2">
              <Label>Redirect IP Address</Label>
              <Input placeholder="192.168.1.100" defaultValue="192.168.1.100" id="dns-ip" />
            </div>
            <div className="space-y-2">
              <Label>Spoof Type</Label>
              <Select defaultValue="local">
                <SelectTrigger><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="local">Local DNS Spoof</SelectItem>
                  <SelectItem value="cache">Cache Poisoning</SelectItem>
                  <SelectItem value="proxy">DNS Proxy Mode</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
          
          <div className="space-y-2">
            <Label>Target Domains (one per line)</Label>
            <Textarea 
              placeholder={"*.google.com\n*.bank.com\nlogin.microsoftonline.com"} 
              id="dns-targets"
              rows={4}
            />
          </div>

          <Button 
            onClick={() => executeAttack('dns-spoof', {
              redirectIp: (document.getElementById('dns-ip') as HTMLInputElement)?.value,
              targets: (document.getElementById('dns-targets') as HTMLTextAreaElement)?.value.split('\n').filter(Boolean)
            })}
            disabled={loading === 'dns-spoof'}
            className="w-full"
          >
            <Play className="mr-2 h-4 w-4" />
            Configure DNS Spoofing
          </Button>

          {results['dns-spoof'] && (
            <Card className="bg-muted">
              <CardContent className="pt-4 space-y-4">
                <div className="font-mono text-xs space-y-1">
                  <div className="text-muted-foreground"># /etc/hosts format</div>
                  <pre>{results['dns-spoof']?.dnsSpecifics?.hostsFileFormat}</pre>
                </div>
                <div className="font-mono text-xs bg-background p-2 rounded">
                  <span className="text-muted-foreground">$ </span>
                  <span className="text-green-400">{results['dns-spoof']?.dnsSpecifics?.bettercapCommand}</span>
                </div>
              </CardContent>
            </Card>
          )}
        </CardContent>
      </Card>

      {/* SSL Stripping */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Lock className="h-5 w-5 text-red-500" />
            SSL Stripping Setup
          </CardTitle>
          <CardDescription>
            Downgrade HTTPS connections to HTTP for interception
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="space-y-2">
              <Label>Listen Port</Label>
              <Input placeholder="8080" defaultValue="8080" id="ssl-port" />
            </div>
            <div className="space-y-2">
              <Label>Mode</Label>
              <Select defaultValue="classic">
                <SelectTrigger><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="classic">Classic SSLstrip</SelectItem>
                  <SelectItem value="plus">SSLstrip+ (HSTS bypass)</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-2">
              <Label>HSTS Bypass</Label>
              <Switch id="ssl-hsts" />
            </div>
          </div>

          <Button 
            onClick={() => executeAttack('ssl-strip', {
              listenPort: parseInt((document.getElementById('ssl-port') as HTMLInputElement)?.value || '8080'),
              mode: 'classic',
              hstsBypass: (document.getElementById('ssl-hsts') as HTMLInputElement)?.checked
            })}
            disabled={loading === 'ssl-strip'}
            className="w-full"
          >
            <Play className="mr-2 h-4 w-4" />
            Configure SSL Stripping
          </Button>

          {results['ssl-strip'] && (
            <Card className="bg-muted">
              <CardContent className="pt-4 space-y-4">
                <div className="text-sm font-medium">iptables Rules:</div>
                <div className="font-mono text-xs space-y-1 bg-background p-3 rounded">
                  {results['ssl-strip']?.sslSpecifics?.iptablesRules?.map((rule: string, i: number) => (
                    <div key={i}><span className="text-red-400">#</span> {rule}</div>
                  ))}
                </div>
                
                <div className="text-sm font-medium">mitmproxy Script:</div>
                <Textarea value={results['ssl-strip']?.sslSpecifics?.mitmproxyScript || ''} readOnly className="font-mono text-xs h-40" />
              </CardContent>
            </Card>
          )}
        </CardContent>
      </Card>

      {/* SSL/TLS Interception Info */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Shield className="h-5 w-5 text-purple-500" />
            TLS Interception Methods
          </CardTitle>
        </CardHeader>
        <CardContent>
          <div className="grid gap-4 md:grid-cols-2">
            {[
              { method: 'Certificate Generation', desc: 'Generate CA cert and install on victim', difficulty: 'Medium', risk: 'High' },
              { method: 'Pinning Bypass', desc: 'Use Frida/Xposed to disable app pinning', difficulty: 'Hard', risk: 'Critical' },
              { method: 'Proxy Configuration', desc: 'Configure system/browser proxy', difficulty: 'Easy', risk: 'Medium' },
              { method: 'DNS Redirection', desc: 'Redirect to attacker-controlled server', difficulty: 'Easy', risk: 'High' },
            ].map((item, i) => (
              <div key={i} className="border rounded-lg p-4 space-y-2">
                <div className="flex justify-between items-start">
                  <span className="font-medium">{item.method}</span>
                  <Badge className={getSeverityColor(item.risk.toLowerCase())}>{item.risk}</Badge>
                </div>
                <p className="text-sm text-muted-foreground">{item.desc}</p>
                <Badge variant="outline" className={getDifficultyColor(item.difficulty.toLowerCase())}>
                  {item.difficulty}
                </Badge>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>
    </div>
  );

  // ==================== PROTOCOLS TAB ====================
  const ProtocolsPanel = () => (
    <div className="space-y-6">
      {/* Protocol Selection Grid */}
      <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
        {[
          { protocol: 'HTTP/HTTPS', port: '80, 443', icon: <Globe className="h-4 w-4" />, color: 'text-blue-500' },
          { protocol: 'FTP', port: '21', icon: <FileText className="h-4 w-4" />, color: 'text-orange-500' },
          { protocol: 'IMAP/POP3', port: '143, 110', icon: <Database className="h-4 w-4" />, color: 'text-green-500' },
          { protocol: 'Telnet', port: '23', icon: <Terminal className="h-4 w-4" />, color: 'text-gray-500' },
          { protocol: 'SSH', port: '22', icon: <Lock className="h-4 w-4" />, color: 'text-purple-500' },
          { protocol: 'SMB', port: '139, 445', icon: <Network className="h-4 w-4" />, color: 'text-red-500' },
          { protocol: 'RDP', port: '3389', icon: <Eye className="h-4 w-4" />, color: 'text-cyan-500' },
          { protocol: 'WebSocket', port: '80/443', icon: <Activity className="h-4 w-4" />, color: 'text-pink-500' },
        ].map((proto, i) => (
          <Card key={i} className="cursor-pointer hover:border-primary transition-colors">
            <CardContent className="pt-4">
              <div className={`flex items-center gap-2 ${proto.color}`}>
                {proto.icon}
                <span className="font-medium">{proto.protocol}</span>
              </div>
              <p className="text-sm text-muted-foreground mt-1">Port: {proto.port}</p>
            </CardContent>
          </Card>
        ))}
      </div>

      {/* SMB Relay Section */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Network className="h-5 w-5 text-red-500" />
            SMB Relay Attack Simulation
          </CardTitle>
          <CardDescription>
            Simulate NTLM/SMB relay attacks for privilege escalation testing
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="space-y-2">
              <Label>Relay Target</Label>
              <Input placeholder="smb://dc.example.com" id="relay-target" />
            </div>
            <div className="space-y-2">
              <Label>Relay Mode</Label>
              <Select defaultValue="SMB">
                <SelectTrigger><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="SMB">SMB Relay</SelectItem>
                  <SelectItem value="LDAP">LDAP Relay</SelectItem>
                  <SelectItem value="HTTP">HTTP Relay</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>

          <Button 
            onClick={() => apiCall('/api/protocol/smb-relay', {
              relayTarget: (document.getElementById('relay-target') as HTMLInputElement)?.value
            }).then(setResults(prev => ({ ...prev, smbRelay: { success: true } })))}
            className="w-full"
          >
            <Play className="mr-2 h-4 w-4" />
            Simulate SMB Relay
          </Button>

          <div className="mt-4 p-4 bg-muted rounded-lg">
            <div className="text-sm font-medium mb-2">Attack Chain:</div>
            <ol className="text-sm space-y-1 list-decimal list-inside text-muted-foreground">
              <li>Start Responder to capture NTLM challenge/response</li>
              <li>Victim connects to attacker (SMB/HTTP/HTTPS)</li>
              <li>Responder forwards authentication to ntlmrelayx</li>
              <li>ntlmrelayx relays to target with victim credentials</li>
              <li>Access target system with victim privileges</li>
            </ol>
          </div>
        </CardContent>
      </Card>

      {/* HTTP Manipulation Panel */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Globe className="h-5 w-5 text-blue-500" />
            HTTP/HTTPS Manipulation
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid gap-4 md:grid-cols-2">
            <div className="space-y-3">
              <Label className="text-sm font-medium">Request Manipulation</Label>
              {['Method Override', 'Header Injection', 'Parameter Tampering', 'Cookie Modification'].map((item, i) => (
                <div key={i} className="flex items-center gap-2 p-2 border rounded">
                  <Switch defaultChecked={i % 2 === 0} />
                  <span className="text-sm">{item}</span>
                </div>
              ))}
            </div>
            <div className="space-y-3">
              <Label className="text-sm font-medium">Response Manipulation</Label>
              {['HTML Injection', 'Script Injection', 'Header Removal', 'Status Change'].map((item, i) => (
                <div key={i} className="flex items-center gap-2 p-2 border rounded">
                  <Switch defaultChecked={i % 2 !== 0} />
                  <span className="text-sm">{item}</span>
                </div>
              ))}
            </div>
          </div>
        </CardContent>
      </Card>
    </div>
  );

  // ==================== CREDENTIAL HARVEST TAB ====================
  const CredentialHarvestPanel = () => (
    <div className="space-y-6">
      {/* Login Form Cloning */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Key className="h-5 w-5 text-red-500" />
            Login Form Cloner
          </CardTitle>
          <CardDescription>
            Create credential harvesting pages that mimic legitimate login forms
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="space-y-2">
              <Label>Target URL</Label>
              <Input placeholder="https://example.com/login" id="harvest-url" />
            </div>
            <div className="space-y-2">
              <Label>Harvest Domain</Label>
              <Input placeholder="evil.com" id="harvest-domain" />
            </div>
            <div className="space-y-2">
              <Label>Exfiltration Endpoint</Label>
              <Input placeholder="/api/captured" id="exfil-endpoint" />
            </div>
            <div className="space-y-2">
              <Label>Redirect After Capture</Label>
              <Input placeholder="https://example.com/login" id="redirect-url" />
            </div>
          </div>

          <div className="grid gap-4 md:grid-cols-3">
            <div className="flex items-center gap-2">
              <Switch id="clone-css" defaultChecked />
              <Label htmlFor="clone-css" className="text-sm">Clone CSS</Label>
            </div>
            <div className="flex items-center gap-2">
              <Switch id="inject-keylogger" />
              <Label htmlFor="inject-keylogger" className="text-sm">Inject Keylogger</Label>
            </div>
            <div className="flex items-center gap-2">
              <Switch id="capture-2fa" defaultChecked />
              <Label htmlFor="capture-2fa" className="text-sm">Capture 2FA</Label>
            </div>
          </div>

          <Button 
            onClick={() => apiCall('/api/harvest/credentials', {
              targetUrl: (document.getElementById('harvest-url') as HTMLInputElement)?.value,
              attackerDomain: (document.getElementById('harvest-domain') as HTMLInputElement)?.value,
              exfiltrationEndpoint: (document.getElementById('exfil-endpoint') as HTMLInputElement)?.value,
              redirectUrl: (document.getElementById('redirect-url') as HTMLInputElement)?.value
            })}
            className="w-full"
          >
            <Bug className="mr-2 h-4 w-4" />
            Generate Harvester Page
          </Button>
        </CardContent>
      </Card>

      {/* OAuth Interception */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Shield className="h-5 w-5 text-orange-500" />
            OAuth Token Interception
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="space-y-2">
              <Label>Provider</Label>
              <Select defaultValue="generic">
                <SelectTrigger><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="google">Google</SelectItem>
                  <SelectItem value="microsoft">Microsoft/Azure AD</SelectItem>
                  <SelectItem value="github">GitHub</SelectItem>
                  <SelectItem value="okta">Okta</SelectItem>
                  <SelectItem value="generic">Generic OAuth</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-2">
              <Label>Attack Vector</Label>
              <Select defaultValue="modified-redirect">
                <SelectTrigger><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="modified-redirect">Modified Redirect URI</SelectItem>
                  <SelectItem value="open-redirect">Open Redirect</SelectItem>
                  <SelectItem value="code-intercept">Code Interception</SelectItem>
                  <SelectItem value="implicit-abuse">Implicit Grant Abuse</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>

          <Button 
            onClick={() => apiCall('/api/harvest/oauth', {
              provider: 'generic',
              vector: 'modified-redirect'
            }).then(r => setResults(prev => ({ ...prev, oauth: r })))}
            variant="outline"
            className="w-full"
          >
            <Code className="mr-2 h-4 w-4" />
            Generate OAuth Interceptor
          </Button>

          {results.oauth?.callbackHandler && (
            <div className="mt-4">
              <Label className="text-sm font-medium mb-2 block">Callback Handler Code:</Label>
              <Textarea value={results.oauth.callbackHandler} readOnly className="font-mono text-xs h-48" />
            </div>
          )}
        </CardContent>
      </Card>

      {/* SAML & Kerberos Concepts */}
      <div className="grid gap-4 md:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="text-lg flex items-center gap-2">
              <FileText className="h-4 w-4 text-purple-500" />
              SAML Assertion Attacks
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="space-y-2 text-sm">
              {['XML Signature Wrapping (XSW)', 'Assertion Lifetime Extension', 'Attribute Injection', 'Issuer Forgery'].map((item, i) => (
                <div key={i} className="flex items-center gap-2 p-2 border rounded">
                  <AlertTriangle className="h-4 w-4 text-yellow-500" />
                  {item}
                </div>
              ))}
            </div>
            <Button 
              variant="outline" 
              size="sm" 
              className="w-full mt-4"
              onClick={() => apiCall('/api/harvest/saml', {}).then(r => setResults(prev => ({ ...prev, saml: r })))}
            >
              View SAML Template
            </Button>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-lg flex items-center gap-2">
              <Crosshair className="h-4 w-4 text-red-500" />
              Kerberos Attacks
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="space-y-2 text-sm">
              {['AS-REP Roasting', 'Kerberoasting', 'Golden Ticket', 'Silver Ticket', 'Delegation Abuse'].map((item, i) => (
                <div key={i} className="flex items-center gap-2 p-2 border rounded">
                  <Zap className="h-4 w-4 text-orange-500" />
                  {item}
                </div>
              ))}
            </div>
            <div className="mt-4 p-2 bg-muted rounded text-xs">
              Tools: Rubeus, Mimikatz, Impacket
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );

  // ==================== DETECTION TAB ====================
  const DetectionPanel = () => {
    const [rules, setRules] = useState<DetectionRule[]>([]);
    const [loaded, setLoaded] = useState(false);

    const loadRules = async () => {
      const res = await apiCall('/api/detect/rules');
      if (res.rules) {
        setRules(res.rules);
        setLoaded(true);
      }
    };

    if (!loaded) {
      loadRules();
    }

    return (
      <div className="space-y-6">
        {/* Quick Stats */}
        <div className="grid gap-4 md:grid-cols-4">
          {[
            { label: 'Total Rules', value: rules.length, color: 'text-blue-500' },
            { label: 'Active', value: rules.filter(r => r.enabled).length, color: 'text-green-500' },
            { label: 'Critical', value: rules.filter(r => r.severity === 'critical').length, color: 'text-red-500' },
            { label: 'High', value: rules.filter(r => r.severity === 'high').length, color: 'text-orange-500' },
          ].map((stat, i) => (
            <Card key={i}>
              <CardContent className="pt-4 text-center">
                <div className={`text-3xl font-bold ${stat.color}`}>{stat.value}</div>
                <div className="text-sm text-muted-foreground">{stat.label}</div>
              </CardContent>
            </Card>
          ))}
        </div>

        {/* Detection Rules Editor */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Eye className="h-5 w-5 text-cyan-500" />
              Detection Rule Editor
            </CardTitle>
            <CardDescription>
              Configure detection rules for MITM attack identification
            </CardDescription>
          </CardHeader>
          <CardContent>
            <ScrollArea className="h-[400px]">
              <div className="space-y-3">
                {rules.map((rule) => (
                  <div key={rule.id} className="flex items-start gap-4 p-3 border rounded-lg">
                    <Switch 
                      checked={rule.enabled}
                      onCheckedChange={(checked) => {
                        setRules(prev => prev.map(r => r.id === rule.id ? { ...r, enabled: checked } : r));
                        apiCall('/api/detect/configure', { action: rule.enabled ? 'disable' : 'enable', ruleId: rule.id });
                      }}
                      className="mt-1"
                    />
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="font-medium truncate">{rule.name}</span>
                        <Badge className={getSeverityColor(rule.severity)} variant="secondary">
                          {rule.severity.toUpperCase()}
                        </Badge>
                        <Badge variant="outline">{rule.category}</Badge>
                      </div>
                      <p className="text-sm text-muted-foreground mt-1">{rule.description}</p>
                      <code className="text-xs bg-muted px-1 rounded mt-1 block overflow-x-auto">
                        {rule.pattern}
                      </code>
                    </div>
                  </div>
                ))}
              </div>
            </ScrollArea>
          </CardContent>
        </Card>

        {/* HSTS Checker */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Lock className="h-5 w-5 text-green-500" />
              HSTS Configuration Checker
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="flex gap-2">
              <Input placeholder="Enter domains (comma-separated)" id="hsts-domains" className="flex-1" />
              <Button 
                onClick={() => apiCall('/api/detect/hsts-check', {
                  domains: (document.getElementById('hsts-domains') as HTMLInputElement)?.value.split(',').map(d => d.trim())
                }).then(r => setResults(prev => ({ ...prev, hsts: r })))}
              >
                Check HSTS
              </Button>
            </div>

            {results.hsts?.results && (
              <div className="space-y-2">
                {results.hsts.results.map((domain: any, i: number) => (
                  <div key={i} className="flex items-center justify-between p-3 border rounded">
                    <span className="font-mono">{domain.domain}</span>
                    <div className="flex items-center gap-2">
                      {domain.hstsEnabled ? (
                        <CheckCircle2 className="h-4 w-4 text-green-500" />
                      ) : (
                        <XCircle className="h-4 w-4 text-red-500" />
                      )}
                      <span className="text-sm">{domain.recommendation}</span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        {/* Network Security Config Generators */}
        <div className="grid gap-4 md:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle className="text-lg">Dynamic ARP Inspection</CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid grid-cols-2 gap-2">
                <div className="space-y-1">
                  <Label className="text-xs">VLANs</Label>
                  <Input placeholder="10,20,30" defaultValue="10,20,30" id="dai-vlans" />
                </div>
                <div className="space-y-1">
                  <Label className="text-xs">Trusted Ports</Label>
                  <Input placeholder="Gi0/1,Gi0/2" defaultValue="Gi0/1,Gi0/2" id="dai-ports" />
                </div>
              </div>
              <Button 
                variant="outline" 
                size="sm"
                className="w-full"
                onClick={() => apiCall('/api/detect/dai-config', {
                  vlans: (document.getElementById('dai-vlans') as HTMLInputElement)?.value.split(','),
                  trustedInterfaces: (document.getElementById('dai-ports') as HTMLInputElement)?.value.split(',')
                }).then(r => setResults(prev => ({ ...prev, dai: r })))}
              >
                Generate IOS Config
              </Button>
              {results.dai?.iosConfig && (
                <Textarea value={results.dai.iosConfig} readOnly className="font-mono text-xs h-40" />
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="text-lg">DHCP Snooping</CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid grid-cols-2 gap-2">
                <div className="space-y-1">
                  <Label className="text-xs">VLANs</Label>
                  <Input placeholder="10,20,30" defaultValue="10,20,30" id="ds-vlans" />
                </div>
                <div className="space-y-1">
                  <Label className="text-xs">Rate Limit (pps)</Label>
                  <Input placeholder="100" defaultValue="100" id="ds-rate" />
                </div>
              </div>
              <Button 
                variant="outline" 
                size="sm"
                className="w-full"
                onClick={() => apiCall('/api/detect/dhcp-snooping', {
                  vlans: (document.getElementById('ds-vlans') as HTMLInputElement)?.value.split(',').map(Number),
                  rateLimit: { pps: parseInt((document.getElementById('ds-rate') as HTMLInputElement)?.value || '100') }
                }).then(r => setResults(prev => ({ ...prev, dhcpSnooping: r })))}
              >
                Generate IOS Config
              </Button>
              {results.dhcpSnooping?.iosConfig && (
                <Textarea value={results.dhcpSnooping.iosConfig} readOnly className="font-mono text-xs h-40" />
              )}
            </CardContent>
          </Card>
        </div>
      </div>
    );
  };

  // ==================== TOOLS TAB ====================
  const ToolsPanel = () => {
    const [bettercapResult, setBettercapResult] = useState<any>(null);
    const [wiresharkResult, setWiresharkResult] = useState<any>(null);

    return (
      <div className="space-y-6">
        {/* Bettercap Command Generator */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Terminal className="h-5 w-5 text-green-500" />
              Bettercap Command Generator
            </CardTitle>
            <CardDescription>
              Generate ready-to-use bettercap commands for various attacks
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div className="space-y-2">
                <Label>Attack Category</Label>
                <Select onValueChange={(val) => {
                  apiCall('/api/tools/bettercap', {
                    category: val,
                    target: attackConfig.targetIp,
                    interface: attackConfig.interface,
                    gateway: attackConfig.gatewayIp
                  }).then(setBettercapResult);
                }}>
                  <SelectTrigger><SelectValue placeholder="Select attack..." /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="arp-spoof">ARP Spoofing</SelectItem>
                    <SelectItem value="dns-spoof">DNS Spoofing</SelectItem>
                    <SelectItem value="https-downgrade">HTTPS Downgrade</SelectItem>
                    <SelectItem value="sniffer">Sniffer</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-2">
                <Label>Target IP</Label>
                <Input 
                  placeholder="192.168.1.100" 
                  value={attackConfig.targetIp}
                  onChange={(e) => setAttackConfig(prev => ({ ...prev, targetIp: e.target.value }))}
                />
              </div>
              <div className="space-y-2">
                <Label>Interface</Label>
                <Input 
                  placeholder="eth0" 
                  value={attackConfig.interface}
                  onChange={(e) => setAttackConfig(prev => ({ ...prev, interface: e.target.value }))}
                />
              </div>
            </div>

            {bettercapResult && (
              <div className="space-y-4">
                <div className="text-sm font-medium">Generated Commands:</div>
                {bettercapResult.commands?.map((cmd: any, i: number) => (
                  <div key={i} className="flex items-center gap-2 p-3 bg-muted rounded">
                    <code className="flex-1 font-mono text-sm">{cmd.command}</code>
                    <Button size="sm" variant="ghost" onClick={() => copyToClipboard(cmd.command)}>
                  <Copy className="h-4 w-4" />
                </Button>
              </div>
                ))}

                {bettercapResult.sessionScript && (
                  <div className="space-y-2">
                    <Label>Interactive Session Script:</Label>
                    <Textarea value={bettercapResult.sessionScript} readOnly className="font-mono text-xs h-64" />
                    <Button 
                      size="sm" 
                      variant="outline"
                      onClick={() => copyToClipboard(bettercapResult.sessionScript)}
                    >
                      <Copy className="mr-2 h-4 w-4" /> Copy Script
                    </Button>
                  </div>
                )}
              </div>
            )}
          </CardContent>
        </Card>

        {/* Wireshark Filter Generator */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Search className="h-5 w-5 text-blue-500" />
              Wireshark Capture Filter Generator
            </CardTitle>
            <CardDescription>
              Generate display and capture filters for Wireshark analysis
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-2">
                <Label>Filter Type</Label>
                <Select onValueChange={(val) => {
                  apiCall('/api/tools/wireshark', { filterType: val }).then(setWiresharkResult);
                }}>
                  <SelectTrigger><SelectValue placeholder="Select filter..." /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="full-mitm-capture">Full MITM Capture</SelectItem>
                    <SelectItem value="arp-analysis">ARP Analysis</SelectItem>
                    <SelectItem value="arp-spoof-detect">ARP Spoof Detection</SelectItem>
                    <SelectItem value="dns-all">All DNS Traffic</SelectItem>
                    <SelectItem value="http-credentials">HTTP Credentials</SelectItem>
                    <SelectItem value="tls-handshake">TLS Handshake</SelectItem>
                    <SelectItem value="ftp-login">FTP Login</SelectItem>
                    <SelectItem value="smb-traffic">SMB Traffic</SelectItem>
                    <SelectItem value="ntlm-auth">NTLM Auth</SelectItem>
                    <SelectItem value="websocket">WebSocket</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-2">
                <Label>Host Filter (optional)</Label>
                <Input placeholder="192.168.1.100" id="ws-host" />
              </div>
            </div>

            {wiresharkResult && (
              <div className="space-y-4">
                <div className="grid gap-4 md:grid-cols-2">
                  <div className="space-y-2">
                    <Label>Display Filter</Label>
                    <div className="flex gap-2">
                      <code className="flex-1 p-2 bg-muted rounded font-mono text-sm">{wiresharkResult.displayFilter}</code>
                      <Button size="sm" variant="ghost" onClick={() => copyToClipboard(wiresharkResult.displayFilter)}>
                        <Copy className="h-4 w-4" />
                      </Button>
                    </div>
                  </div>
                  <div className="space-y-2">
                    <Label>Capture Filter</Label>
                    <div className="flex gap-2">
                      <code className="flex-1 p-2 bg-muted rounded font-mono text-sm">{wiresharkResult.captureFilter}</code>
                      <Button size="sm" variant="ghost" onClick={() => copyToClipboard(wiresharkResult.captureFilter)}>
                        <Copy className="h-4 w-4" />
                      </Button>
                    </div>
                  </div>
                </div>

                <div className="p-3 bg-muted rounded text-sm">
                  <strong>tshark CLI:</strong> <code className="ml-2">{wiresharkResult.usage?.cli}</code>
                </div>

                <div className="space-y-2">
                  <Label>All Available Filters:</Label>
                  <div className="grid gap-2 max-h-48 overflow-y-auto">
                    {wiresharkResult.additionalFilters?.map((filter: any, i: number) => (
                      <div key={i} className="flex items-center justify-between p-2 border rounded text-sm">
                        <span className="font-medium">{filter.name}</span>
                        <code className="text-xs">{filter.filter}</code>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            )}
          </CardContent>
        </Card>

        {/* Snort/Suricata Rules */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Shield className="h-5 w-5 text-red-500" />
              Snort/Suricata Rule Generation
            </CardTitle>
          </CardHeader>
          <CardContent>
            <Button 
              variant="outline" 
              onClick={() => apiCall('/api/tools/snort-rules').then(r => setResults(prev => ({ ...prev, snortRules: r })))}
              className="mb-4"
            >
              Load IDS Rules
            </Button>

            {results.snortRules?.rules && (
              <ScrollArea className="h-[300px]">
                <div className="space-y-2">
                  {results.snortRules.rules.map((rule: any, i: number) => (
                    <div key={i} className="p-3 bg-muted rounded">
                      <div className="flex items-center gap-2 mb-1">
                        <Badge variant="outline">SID: {rule.rule.match(/sid:(\d+)/)?.[1]}</Badge>
                        <span className="text-sm">{rule.description}</span>
                      </div>
                      <code className="text-xs break-all">{rule.rule}</code>
                    </div>
                  ))}
                </div>
              </ScrollArea>
            )}
          </CardContent>
        </Card>

        {/* mitmproxy Scripts */}
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Code className="h-5 w-5 text-purple-500" />
              mitmproxy Script Templates
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="grid gap-2 mb-4">
              {['credential-harvester', 'ssl-stripper', 'header-injector', 'websocket-sniffer'].map((script) => (
                <Button
                  key={script}
                  variant="outline"
                  size="sm"
                  onClick={() => apiCall(`/api/tools/mitmproxy?type=${script}`).then(r => setResults(prev => ({ ...prev, mitmproxyScript: r })))}
                >
                  {script.replace('-', ' ')}
                </Button>
              ))}
            </div>

            {results.mitmproxyScript?.scripts && (
              <Textarea 
                value={results.mitmproxyScript.scripts[0]?.script || ''} 
                readOnly 
                className="font-mono text-xs h-64"
              />
            )}
          </CardContent>
        </Card>
      </div>
    );
  };

  // ==================== MAIN RENDER ====================
  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-2xl font-bold tracking-tight flex items-center gap-2">
            <Network className="h-6 w-6 text-primary" />
            MITM Proxy Suite
          </h2>
          <p className="text-muted-foreground">
            Man-in-the-Middle Attack Simulation & Defense Tool
          </p>
        </div>
        <Badge variant="outline" className="text-sm">
          Port {MITM_PROXY_PORT}
        </Badge>
      </div>

      {/* Main Tabs */}
      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList className="grid w-full grid-cols-3 lg:grid-cols-6">
          <TabsTrigger value="arp-dhcp" className="text-xs sm:text-sm">
            <Wifi className="h-4 w-4 mr-1 hidden sm:block" />
            ARP/DHCP
          </TabsTrigger>
          <TabsTrigger value="dns-ssl" className="text-xs sm:text-sm">
            <Globe className="h-4 w-4 mr-1 hidden sm:block" />
            DNS/SSL
          </TabsTrigger>
          <TabsTrigger value="protocols" className="text-xs sm:text-sm">
            <Terminal className="h-4 w-4 mr-1 hidden sm:block" />
            Protocols
          </TabsTrigger>
          <TabsTrigger value="harvest" className="text-xs sm:text-sm">
            <Key className="h-4 w-4 mr-1 hidden sm:block" />
            Harvest
          </TabsTrigger>
          <TabsTrigger value="detection" className="text-xs sm:text-sm">
            <Eye className="h-4 w-4 mr-1 hidden sm:block" />
            Detection
          </TabsTrigger>
          <TabsTrigger value="tools" className="text-xs sm:text-sm">
            <Settings className="h-4 w-4 mr-1 hidden sm:block" />
            Tools
          </TabsTrigger>
        </TabsList>

        <TabsContent value="arp-dhcp" className="mt-6">
          <ARPDHCPPanel />
        </TabsContent>

        <TabsContent value="dns-ssl" className="mt-6">
          <DNSSSLPanel />
        </TabsContent>

        <TabsContent value="protocols" className="mt-6">
          <ProtocolsPanel />
        </TabsContent>

        <TabsContent value="harvest" className="mt-6">
          <CredentialHarvestPanel />
        </TabsContent>

        <TabsContent value="detection" className="mt-6">
          <DetectionPanel />
        </TabsContent>

        <TabsContent value="tools" className="mt-6">
          <ToolsPanel />
        </TabsContent>
      </Tabs>

      {/* Warning Banner */}
      <Card className="border-yellow-500 bg-yellow-50 dark:bg-yellow-950">
        <CardContent className="pt-4 flex items-start gap-3">
          <AlertTriangle className="h-5 w-5 text-yellow-600 shrink-0 mt-0.5" />
          <div className="text-sm text-yellow-800 dark:text-yellow-200">
            <strong>AUTHORIZED USE ONLY:</strong> This tool is designed for authorized penetration testing 
            and security audits only. Unauthorized use is illegal. Always obtain written permission 
            before conducting any security testing.
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
