'use client';

import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Separator } from '@/components/ui/separator';
import { 
  Shield, 
  Terminal, 
  AlertTriangle, 
  Bug, 
  FileText, 
  Copy, 
  Check,
  Search,
  Server,
  Lock,
  Unlock,
  ChevronDown,
  ChevronUp,
  Download,
  RefreshCw,
  ExternalLink,
  Cpu,
  Key,
  Container,
  Settings
} from 'lucide-react';

// Types
interface PrivescTechnique {
  id: string;
  name: string;
  mitreTtp: string;
  description: string;
  category: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  detectionCommands: string[];
  exploitationSteps: string[];
  remediation: string;
  affectedVersions: string[];
  references: string[];
}

interface ScanResult {
  timestamp: string;
  target: string;
  findings: Finding[];
  summary: {
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
}

interface Finding {
  id: string;
  technique: PrivescTechnique;
  status: 'vulnerable' | 'potential' | 'safe' | 'unknown';
  details: string;
  evidence?: string;
}

interface KernelExploit {
  cveId: string;
  name: string;
  os: 'linux' | 'windows';
  affectedVersions: string[];
  description: string;
  exploitDbId?: number;
  severity: string;
  mitigation: string;
}

interface GTFOBinEntry {
  binary: string;
  description: string;
  functions: GTFOBinFunction[];
  suidExamples: string[];
  sudoExamples: string[];
}

interface GTFOBinFunction {
  function: string;
  description: string;
  code: string;
}

// Constants
const PORT = 3135;

// Severity color mapping
const getSeverityColor = (severity: string) => {
  switch (severity) {
    case 'critical': return 'bg-red-500 text-white border-red-600';
    case 'high': return 'bg-orange-500 text-white border-orange-600';
    case 'medium': return 'bg-yellow-500 text-black border-yellow-600';
    case 'low': return 'bg-blue-500 text-white border-blue-600';
    case 'info': return 'bg-gray-500 text-white border-gray-600';
    default: return 'bg-gray-400 text-white';
  }
};

const getStatusColor = (status: string) => {
  switch (status) {
    case 'vulnerable': return 'bg-red-100 text-red-800 border-red-300';
    case 'potential': return 'bg-yellow-100 text-yellow-800 border-yellow-300';
    case 'safe': return 'bg-green-100 text-green-800 border-green-300';
    default: return 'bg-gray-100 text-gray-800 border-gray-300';
  }
};

const getSeverityIcon = (severity: string) => {
  switch (severity) {
    case 'critical': return <AlertTriangle className="h-4 w-4 text-red-500" />;
    case 'high': return <AlertTriangle className="h-4 w-4 text-orange-500" />;
    case 'medium': return <AlertTriangle className="h-4 w-4 text-yellow-500" />;
    default: return <Shield className="h-4 w-4 text-blue-500" />;
  }
};

// Copy to clipboard component
function CopyButton({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    await navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <Button variant="ghost" size="sm" onClick={handleCopy} className="h-6 px-2">
      {copied ? <Check className="h-3 w-3 text-green-500" /> : <Copy className="h-3 w-3" />}
    </Button>
  );
}

// Technique Card Component
function TechniqueCard({ technique, expanded, onToggle }: { 
  technique: PrivescTechnique; 
  expanded?: boolean; 
  onToggle?: () => void;
}) {
  const [isExpanded, setIsExpanded] = useState(expanded || false);

  const handleToggle = () => {
    setIsExpanded(!isExpanded);
    onToggle?.();
  };

  return (
    <Card className={`mb-4 transition-all ${technique.severity === 'critical' ? 'border-red-200 bg-red-50/30' : ''}`}>
      <CardHeader className="pb-3 cursor-pointer" onClick={handleToggle}>
        <div className="flex items-start justify-between">
          <div className="flex items-start gap-3 flex-1">
            {getSeverityIcon(technique.severity)}
            <div className="flex-1">
              <div className="flex items-center gap-2 flex-wrap">
                <CardTitle className="text-base font-semibold">{technique.name}</CardTitle>
                <Badge className={getSeverityColor(technique.severity)} variant="outline">
                  {technique.severity.toUpperCase()}
                </Badge>
                <Badge variant="outline" className="text-xs font-mono">
                  {technique.mitreTtp}
                </Badge>
              </div>
              <CardDescription className="mt-1 text-sm">{technique.description}</CardDescription>
              <div className="flex gap-1 mt-2 flex-wrap">
                <Badge variant="secondary" className="text-xs">{technique.category}</Badge>
              </div>
            </div>
          </div>
          <Button variant="ghost" size="sm">
            {isExpanded ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
          </Button>
        </div>
      </CardHeader>
      
      {isExpanded && (
        <>
          <Separator />
          <CardContent className="pt-4 space-y-4">
            {/* Detection Commands */}
            <div>
              <h4 className="font-semibold text-sm mb-2 flex items-center gap-2">
                <Terminal className="h-4 w-4" /> Detection Commands
              </h4>
              <div className="space-y-2">
                {technique.detectionCommands.map((cmd, idx) => (
                  <div key={idx} className="relative group">
                    <pre className="bg-slate-900 text-green-400 p-3 rounded-md text-xs overflow-x-auto font-mono">
                      {cmd}
                    </pre>
                    <div className="absolute top-2 right-2 opacity-0 group-hover:opacity-100 transition-opacity">
                      <CopyButton text={cmd} />
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* Exploitation Steps */}
            <div>
              <h4 className="font-semibold text-sm mb-2 flex items-center gap-2">
                <Bug className="h-4 w-4" /> Exploitation Steps
              </h4>
              <ol className="list-decimal list-inside space-y-1 text-sm text-muted-foreground ml-2">
                {technique.exploitationSteps.map((step, idx) => (
                  <li key={idx}>{step}</li>
                ))}
              </ol>
            </div>

            {/* Remediation */}
            <div>
              <h4 className="font-semibold text-sm mb-2 flex items-center gap-2">
                <Shield className="h-4 w-4" /> Remediation
              </h4>
              <p className="text-sm bg-blue-50 p-3 rounded-md border border-blue-200">
                {technique.remediation}
              </p>
            </div>

            {/* Affected Versions */}
            <div>
              <h4 className="font-semibold text-sm mb-2">Affected Versions</h4>
              <div className="flex flex-wrap gap-1">
                {technique.affectedVersions.map((ver, idx) => (
                  <Badge key={idx} variant="outline" className="text-xs font-mono">
                    {ver}
                  </Badge>
                ))}
              </div>
            </div>

            {/* References */}
            {technique.references.length > 0 && (
              <div>
                <h4 className="font-semibold text-sm mb-2">References</h4>
                <div className="space-y-1">
                  {technique.references.map((ref, idx) => (
                    <a key={idx} href={ref.startsWith('http') ? ref : undefined} target="_blank" rel="noopener noreferrer"
                       className="block text-sm text-blue-600 hover:underline flex items-center gap-1">
                      <ExternalLink className="h-3 w-3" /> {ref}
                    </a>
                  ))}
                </div>
              </div>
            )}
          </CardContent>
        </>
      )}
    </Card>
  );
}

// Finding Card Component
function FindingCard({ finding }: { finding: Finding }) {
  const [expanded, setExpanded] = useState(finding.status !== 'safe');

  return (
    <Card className={`mb-3 ${finding.status === 'vulnerable' ? 'border-red-300 bg-red-50/20' : ''}`}>
      <CardHeader className="py-3 cursor-pointer" onClick={() => setExpanded(!expanded)}>
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            {finding.status === 'vulnerable' ? (
              <Unlock className="h-5 w-5 text-red-500" />
            ) : finding.status === 'potential' ? (
              <AlertTriangle className="h-5 w-5 text-yellow-500" />
            ) : (
              <Lock className="h-5 w-5 text-green-500" />
            )}
            <div>
              <p className="font-medium text-sm">{finding.technique.name}</p>
              <p className="text-xs text-muted-foreground">{finding.details}</p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <Badge className={getStatusColor(finding.status)}>
              {finding.status.toUpperCase()}
            </Badge>
            <Badge className={getSeverityColor(finding.technique.severity)}>
              {finding.technique.severity}
            </Badge>
          </div>
        </div>
      </CardHeader>
      
      {expanded && (
        <CardContent className="pt-0">
          {finding.evidence && (
            <div className="mb-3">
              <p className="text-xs font-semibold mb-1">Evidence:</p>
              <div className="relative">
                <pre className="bg-slate-900 text-green-400 p-2 rounded text-xs overflow-x-auto font-mono">
                  {finding.evidence}
                </pre>
                <CopyButton text={finding.evidence} />
              </div>
            </div>
          )}
          <TechniqueCard technique={finding.technique} expanded={false} />
        </CardContent>
      )}
    </Card>
  );
}

// Summary Stats Component
function SummaryStats({ summary }: { summary: ScanResult['summary'] }) {
  return (
    <div className="grid grid-cols-2 md:grid-cols-6 gap-3 mb-4">
      <Card className="bg-slate-50">
        <CardContent className="p-3 text-center">
          <p className="text-2xl font-bold">{summary.total}</p>
          <p className="text-xs text-muted-foreground">Total</p>
        </CardContent>
      </Card>
      <Card className="bg-red-50 border-red-200">
        <CardContent className="p-3 text-center">
          <p className="text-2xl font-bold text-red-600">{summary.critical}</p>
          <p className="text-xs text-muted-foreground">Critical</p>
        </CardContent>
      </Card>
      <Card className="bg-orange-50 border-orange-200">
        <CardContent className="p-3 text-center">
          <p className="text-2xl font-bold text-orange-600">{summary.high}</p>
          <p className="text-xs text-muted-foreground">High</p>
        </CardContent>
      </Card>
      <Card className="bg-yellow-50 border-yellow-200">
        <CardContent className="p-3 text-center">
          <p className="text-2xl font-bold text-yellow-600">{summary.medium}</p>
          <p className="text-xs text-muted-foreground">Medium</p>
        </CardContent>
      </Card>
      <Card className="bg-blue-50 border-blue-200">
        <CardContent className="p-3 text-center">
          <p className="text-2xl font-bold text-blue-600">{summary.low}</p>
          <p className="text-xs text-muted-foreground">Low</p>
        </CardContent>
      </Card>
      <Card className="bg-gray-50 border-gray-200">
        <CardContent className="p-3 text-center">
          <p className="text-2xl font-bold text-gray-600">{summary.info}</p>
          <p className="text-xs text-muted-foreground">Info</p>
        </CardContent>
      </Card>
    </div>
  );
}

// Linux Scanner Tab
function LinuxScannerTab() {
  const [scanResult, setScanResult] = useState<ScanResult | null>(null);
  const [scanning, setScanning] = useState(false);
  const [target, setTarget] = useState('');
  const [filterCategory, setFilterCategory] = useState('all');
  const [filterSeverity, setFilterSeverity] = useState('all');
  const [searchQuery, setSearchQuery] = useState('');

  const handleScan = async () => {
    setScanning(true);
    try {
      const response = await fetch(`/api/privesc-db?XTransformPort=${PORT}/api/scan/linux`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target: target || undefined })
      });
      const data = await response.json();
      setScanResult(data);
    } catch (error) {
      console.error('Scan failed:', error);
    }
    setScanning(false);
  };

  let filteredFindings = scanResult?.findings || [];
  
  if (filterCategory !== 'all') {
    filteredFindings = filteredFindings.filter(f => f.technique.category === filterCategory);
  }
  if (filterSeverity !== 'all') {
    filteredFindings = filteredFindings.filter(f => f.technique.severity === filterSeverity);
  }
  if (searchQuery) {
    const q = searchQuery.toLowerCase();
    filteredFindings = filteredFindings.filter(f =>
      f.technique.name.toLowerCase().includes(q) ||
      f.technique.description.toLowerCase().includes(q)
    );
  }

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Server className="h-5 w-5" /> Linux Privilege Escalation Scanner
          </CardTitle>
          <CardDescription>Scan Linux systems for privilege escalation vectors</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="flex gap-3">
            <Input
              placeholder="Target hostname or IP (optional)"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              className="max-w-sm"
            />
            <Button onClick={handleScan} disabled={scanning}>
              {scanning ? (
                <><RefreshCw className="mr-2 h-4 w-4 animate-spin" /> Scanning...</>
              ) : (
                <><Shield className="mr-2 h-4 w-4" /> Start Scan</>
              )}
            </Button>
          </div>
        </CardContent>
      </Card>

      {scanResult && (
        <>
          <SummaryStats summary={scanResult.summary} />
          
          <Card>
            <CardContent className="pt-4">
              <div className="flex flex-wrap gap-3 mb-4">
                <div className="relative flex-1 min-w-[200px]">
                  <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                  <Input
                    placeholder="Search findings..."
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    className="pl-9"
                  />
                </div>
                <Select value={filterCategory} onValueChange={setFilterCategory}>
                  <SelectTrigger className="w-[180px]">
                    <SelectValue placeholder="Category" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All Categories</SelectItem>
                    <SelectItem value="SUID/GUID Misconfiguration">SUID/GUID</SelectItem>
                    <SelectItem value="Cron Job Exploitation">Cron Jobs</SelectItem>
                    <SelectItem value="Sudo Misconfiguration">Sudo</SelectItem>
                    <SelectItem value="Capabilities Abuse">Capabilities</SelectItem>
                    <SelectItem value="NFS Exploits">NFS</SelectItem>
                    <SelectItem value="Container Escape">Containers</SelectItem>
                    <SelectItem value="PATH Abuse">PATH</SelectItem>
                    <SelectItem value="SSH Misconfiguration">SSH</SelectItem>
                    <SelectItem value="Kernel Exploit">Kernel</SelectItem>
                  </SelectContent>
                </Select>
                <Select value={filterSeverity} onValueChange={setFilterSeverity}>
                  <SelectTrigger className="w-[140px]">
                    <SelectValue placeholder="Severity" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All Severities</SelectItem>
                    <SelectItem value="critical">Critical</SelectItem>
                    <SelectItem value="high">High</SelectItem>
                    <SelectItem value="medium">Medium</SelectItem>
                    <SelectItem value="low">Low</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              
              <ScrollArea className="max-h-[500px] overflow-y-auto">
                {filteredFindings.length > 0 ? (
                  filteredFindings.map(finding => (
                    <FindingCard key={finding.id} finding={finding} />
                  ))
                ) : (
                  <p className="text-center text-muted-foreground py-8">No findings match your filters</p>
                )}
              </ScrollArea>
            </CardContent>
          </Card>
        </>
      )}
    </div>
  );
}

// Windows Scanner Tab
function WindowsScannerTab() {
  const [scanResult, setScanResult] = useState<ScanResult | null>(null);
  const [scanning, setScanning] = useState(false);
  const [target, setTarget] = useState('');
  const [filterCategory, setFilterCategory] = useState('all');
  const [filterSeverity, setFilterSeverity] = useState('all');

  const handleScan = async () => {
    setScanning(true);
    try {
      const response = await fetch(`/api/privesc-db?XTransformPort=${PORT}/api/scan/windows`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target: target || undefined })
      });
      const data = await response.json();
      setScanResult(data);
    } catch (error) {
      console.error('Scan failed:', error);
    }
    setScanning(false);
  };

  let filteredFindings = scanResult?.findings || [];
  
  if (filterCategory !== 'all') {
    filteredFindings = filteredFindings.filter(f => f.technique.category === filterCategory);
  }
  if (filterSeverity !== 'all') {
    filteredFindings = filteredFindings.filter(f => f.technique.severity === filterSeverity);
  }

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Terminal className="h-5 w-5 text-blue-500" /> Windows Privilege Escalation Scanner
          </CardTitle>
          <CardDescription>Scan Windows systems for privilege escalation vectors</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="flex gap-3">
            <Input
              placeholder="Target hostname or IP (optional)"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              className="max-w-sm"
            />
            <Button onClick={handleScan} disabled={scanning}>
              {scanning ? (
                <><RefreshCw className="mr-2 h-4 w-4 animate-spin" /> Scanning...</>
              ) : (
                <><Shield className="mr-2 h-4 w-4" /> Start Scan</>
              )}
            </Button>
          </div>
        </CardContent>
      </Card>

      {scanResult && (
        <>
          <SummaryStats summary={scanResult.summary} />
          
          <Card>
            <CardContent className="pt-4">
              <div className="flex flex-wrap gap-3 mb-4">
                <Select value={filterCategory} onValueChange={setFilterCategory}>
                  <SelectTrigger className="w-[220px]">
                    <SelectValue placeholder="Category" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All Categories</SelectItem>
                    <SelectItem value="Service Misconfiguration">Services</SelectItem>
                    <SelectItem value="Registry Misconfiguration">Registry</SelectItem>
                    <SelectItem value="Stored Credentials">Credentials</SelectItem>
                    <SelectItem value="Token Impersonation">Token Impersonation</SelectItem>
                    <SelectItem value="DLL Hijacking">DLL Hijacking</SelectItem>
                    <SelectItem value="Unpatched CVEs">Unpatched CVEs</SelectItem>
                    <SelectItem value="ACL Misconfiguration">ACL</SelectItem>
                    <SelectItem value="Credential Reuse">Credential Reuse</SelectItem>
                    <SelectItem value="UAC Bypass">UAC Bypass</SelectItem>
                    <SelectItem value="Container/VM Escape">Containers/VM</SelectItem>
                    <SelectItem value="Scheduled Tasks">Scheduled Tasks</SelectItem>
                    <SelectItem value="Startup Applications">Startup</SelectItem>
                  </SelectContent>
                </Select>
                <Select value={filterSeverity} onValueChange={setFilterSeverity}>
                  <SelectTrigger className="w-[140px]">
                    <SelectValue placeholder="Severity" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All Severities</SelectItem>
                    <SelectItem value="critical">Critical</SelectItem>
                    <SelectItem value="high">High</SelectItem>
                    <SelectItem value="medium">Medium</SelectItem>
                    <SelectItem value="low">Low</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              
              <ScrollArea className="max-h-[500px] overflow-y-auto">
                {filteredFindings.length > 0 ? (
                  filteredFindings.map(finding => (
                    <FindingCard key={finding.id} finding={finding} />
                  ))
                ) : (
                  <p className="text-center text-muted-foreground py-8">No findings match your filters</p>
                )}
              </ScrollArea>
            </CardContent>
          </Card>
        </>
      )}
    </div>
  );
}

// Exploit Database Tab
function ExploitDatabaseTab() {
  const [exploits, setExploits] = useState<KernelExploit[]>([]);
  const [osFilter, setOsFilter] = useState<'all' | 'linux' | 'windows'>('all');
  const [versionInput, setVersionInput] = useState('');
  const [loading, setLoading] = useState(false);

  const fetchExploits = useCallback(async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams();
      if (osFilter !== 'all') params.append('os', osFilter);
      if (versionInput) params.append('version', versionInput);
      
      const response = await fetch(`/api/privesc-db?XTransformPort=${PORT}/api/exploits/kernel?${params}`);
      const data = await response.json();
      setExploits(data.exploits || []);
    } catch (error) {
      console.error('Failed to fetch exploits:', error);
    }
    setLoading(false);
  }, [osFilter, versionInput]);

  useEffect(() => {
    fetchExploits();
  }, [fetchExploits]);

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Bug className="h-5 w-5" /> Kernel Exploit Database
          </CardTitle>
          <CardDescription>Browse and search kernel exploits by OS and version</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="flex flex-wrap gap-3">
            <Select value={osFilter} onValueChange={(v) => setOsFilter(v as typeof osFilter)}>
              <SelectTrigger className="w-[150px]">
                <SelectValue placeholder="OS" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All OS</SelectItem>
                <SelectItem value="linux">Linux</SelectItem>
                <SelectItem value="windows">Windows</SelectItem>
              </SelectContent>
            </Select>
            <Input
              placeholder="Kernel version (e.g., 4.4.0)"
              value={versionInput}
              onChange={(e) => setVersionInput(e.target.value)}
              className="max-w-[200px]"
            />
            <Button onClick={fetchExploits} variant="outline" size="icon">
              <Search className="h-4 w-4" />
            </Button>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardContent className="pt-4">
          {loading ? (
            <div className="flex justify-center py-8">
              <RefreshCw className="h-8 w-8 animate-spin text-muted-foreground" />
            </div>
          ) : (
            <div className="space-y-3">
              {exploits.map((exploit, idx) => (
                <Card key={idx} className={`${exploit.severity === 'Critical' ? 'border-red-200' : ''}`}>
                  <CardContent className="p-4">
                    <div className="flex items-start justify-between mb-2">
                      <div className="flex items-center gap-3">
                        <Badge className={getSeverityColor(exploit.severity.toLowerCase())}>
                          {exploit.severity}
                        </Badge>
                        <span className="font-mono font-semibold">{exploit.cveId}</span>
                        <Badge variant="outline" className="capitalize">
                          {exploit.os}
                        </Badge>
                      </div>
                      {exploit.exploitDbId && (
                        <a href={`https://www.exploit-db.com/exploits/${exploit.exploitDbId}`} 
                           target="_blank" rel="noopener noreferrer"
                           className="text-sm text-blue-600 hover:underline flex items-center gap-1">
                          EDB #{exploit.exploitDbId} <ExternalLink className="h-3 w-3" />
                        </a>
                      )}
                    </div>
                    <h4 className="font-medium mb-2">{exploit.name}</h4>
                    <p className="text-sm text-muted-foreground mb-3">{exploit.description}</p>
                    
                    <div className="mb-3">
                      <p className="text-xs font-semibold mb-1">Affected Versions:</p>
                      <div className="flex flex-wrap gap-1">
                        {exploit.affectedVersions.map((v, i) => (
                          <Badge key={i} variant="outline" className="font-mono text-xs">{v}</Badge>
                        ))}
                      </div>
                    </div>
                    
                    <div className="bg-green-50 p-3 rounded-md border border-green-200">
                      <p className="text-xs font-semibold text-green-800 mb-1">Mitigation:</p>
                      <p className="text-sm text-green-700">{exploit.mitigation}</p>
                    </div>
                  </CardContent>
                </Card>
              ))}
              
              {exploits.length === 0 && !loading && (
                <p className="text-center text-muted-foreground py-8">No exploits found matching your criteria</p>
              )}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

// GTFOBins Tab
function GtfobinsTab() {
  const [binaries, setBinaries] = useState<{ binary: string; description: string; functionCount: number }[]>([]);
  const [selectedBinary, setSelectedBinary] = useState<GTFOBinEntry | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    const fetchBinaries = async () => {
      setLoading(true);
      try {
        const response = await fetch(`/api/privesc-db?XTransformPort=${PORT}/api/gtfobins`);
        const data = await response.json();
        setBinaries(data.binaries || []);
      } catch (error) {
        console.error('Failed to fetch binaries:', error);
      }
      setLoading(false);
    };
    fetchBinaries();
  }, []);

  const handleSelectBinary = async (binary: string) => {
    setLoading(true);
    try {
      const response = await fetch(`/api/privesc-db?XTransformPort=${PORT}/api/gtfobins?binary=${binary}`);
      const data = await response.json();
      setSelectedBinary(data);
    } catch (error) {
      console.error('Failed to fetch binary info:', error);
    }
    setLoading(false);
  };

  const filteredBinaries = binaries.filter(b =>
    b.binary.toLowerCase().includes(searchQuery.toLowerCase()) ||
    b.description.toLowerCase().includes(searchQuery.toLowerCase())
  );

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Terminal className="h-5 w-5" /> GTFOBins Reference
          </CardTitle>
          <CardDescription>Unix binaries that can be abused to bypass system security restrictions</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="relative mb-4">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
            <Input
              placeholder="Search binaries (bash, python, vim...)"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="pl-9"
            />
          </div>
          
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2 max-h-[300px] overflow-y-auto">
            {filteredBinaries.map(bin => (
              <Button
                key={bin.binary}
                variant={selectedBinary?.binary === bin.binary ? "default" : "outline"}
                className="justify-start font-mono text-sm h-auto py-2"
                onClick={() => handleSelectBinary(bin.binary)}
              >
                <code>{bin.binary}</code>
                <span className="ml-2 text-xs opacity-70">({bin.functionCount})</span>
              </Button>
            ))}
          </div>
        </CardContent>
      </Card>

      {selectedBinary && (
        <Card>
          <CardHeader>
            <div className="flex items-center justify-between">
              <div>
                <CardTitle className="font-mono">{selectedBinary.binary}</CardTitle>
                <CardDescription>{selectedBinary.description}</CardDescription>
              </div>
              <Badge variant="secondary">{selectedBinary.functions.length} functions</Badge>
            </div>
          </CardHeader>
          <CardContent className="space-y-6">
            {/* Functions */}
            <div>
              <h4 className="font-semibold mb-3 flex items-center gap-2">
                <Settings className="h-4 w-4" /> Available Functions
              </h4>
              <div className="space-y-4">
                {selectedBinary.functions.map((func, idx) => (
                  <div key={idx} className="border rounded-lg p-3">
                    <div className="flex items-center justify-between mb-2">
                      <h5 className="font-medium text-sm">{func.function}</h5>
                      <CopyButton text={func.code} />
                    </div>
                    <p className="text-xs text-muted-foreground mb-2">{func.description}</p>
                    <pre className="bg-slate-900 text-green-400 p-3 rounded-md text-xs overflow-x-auto font-mono">
                      {func.code}
                    </pre>
                  </div>
                ))}
              </div>
            </div>

            {/* SUID Examples */}
            {selectedBinary.suidExamples.length > 0 && (
              <div>
                <h4 className="font-semibold mb-3 flex items-center gap-2">
                  <Unlock className="h-4 w-4 text-red-500" /> SUID Examples
                </h4>
                <div className="space-y-2">
                  {selectedBinary.suidExamples.map((example, idx) => (
                    <div key={idx} className="relative">
                      <pre className="bg-red-950 text-red-300 p-3 rounded-md text-xs overflow-x-auto font-mono">
                        {example}
                      </pre>
                      <div className="absolute top-2 right-2">
                        <CopyButton text={example} />
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Sudo Examples */}
            {selectedBinary.sudoExamples.length > 0 && (
              <div>
                <h4 className="font-semibold mb-3 flex items-center gap-2">
                  <Key className="h-4 w-4 text-yellow-500" /> Sudo Examples
                </h4>
                <div className="space-y-2">
                  {selectedBinary.sudoExamples.map((example, idx) => (
                    <div key={idx} className="relative">
                      <pre className="bg-yellow-950 text-yellow-300 p-3 rounded-md text-xs overflow-x-auto font-mono">
                        {example}
                      </pre>
                      <div className="absolute top-2 right-2">
                        <CopyButton text={example} />
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {loading && (
        <div className="flex justify-center py-8">
          <RefreshCw className="h-8 w-8 animate-spin text-muted-foreground" />
        </div>
      )}
    </div>
  );
}

// Reports Tab
function ReportsTab() {
  const [report, setReport] = useState<object | null>(null);
  const [generating, setGenerating] = useState(false);
  const [target, setTarget] = useState('');

  const generateReport = async () => {
    setGenerating(true);
    try {
      const response = await fetch(`/api/privesc-db?XTransformPort=${PORT}/api/generate/report`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target: target || undefined })
      });
      const data = await response.json();
      setReport(data);
    } catch (error) {
      console.error('Failed to generate report:', error);
    }
    setGenerating(false);
  };

  const exportReport = () => {
    if (!report) return;
    
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `privesc-report-${new Date().toISOString().split('T')[0]}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <FileText className="h-5 w-5" /> Privilege Escalation Assessment Report
          </CardTitle>
          <CardDescription>Generate comprehensive privesc assessment reports</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="flex gap-3">
            <Input
              placeholder="Target system (optional)"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              className="max-w-sm"
            />
            <Button onClick={generateReport} disabled={generating}>
              {generating ? (
                <><RefreshCw className="mr-2 h-4 w-4 animate-spin" /> Generating...</>
              ) : (
                <><FileText className="mr-2 h-4 w-4" /> Generate Report</>
              )}
            </Button>
            {report && (
              <Button onClick={exportReport} variant="outline">
                <Download className="mr-2 h-4 w-4" /> Export JSON
              </Button>
            )}
          </div>
        </CardContent>
      </Card>

      {report && (
        <Card>
          <CardHeader>
            <CardTitle>Report Preview</CardTitle>
          </CardHeader>
          <CardContent>
            <ScrollArea className="max-h-[600px] overflow-y-auto">
              <pre className="bg-slate-900 text-slate-100 p-4 rounded-lg text-xs overflow-x-auto font-mono">
                {JSON.stringify(report, null, 2)}
              </pre>
            </ScrollArea>
          </CardContent>
        </Card>
      )}
    </div>
  );
}

// Main Dashboard Component
export default function PrivescDashboard() {
  const [activeTab, setActiveTab] = useState('linux');

  return (
    <div className="container mx-auto p-4 space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold flex items-center gap-3">
            <Shield className="h-8 w-8 text-primary" />
            Privilege Escalation Database
          </h1>
          <p className="text-muted-foreground mt-1">
            SECURITI Enterprise Security Audit Platform - Comprehensive Privesc Testing Tool
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Badge variant="outline" className="text-sm">
            <Cpu className="h-3 w-3 mr-1" /> Port {PORT}
          </Badge>
          <Badge variant="outline" className="text-sm">
            <Container className="h-3 w-3 mr-1" /> v1.0.0
          </Badge>
        </div>
      </div>

      {/* Main Tabs */}
      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList className="grid w-full grid-cols-5">
          <TabsTrigger value="linux" className="flex items-center gap-2">
            <Terminal className="h-4 w-4" /> Linux Scanner
          </TabsTrigger>
          <TabsTrigger value="windows" className="flex items-center gap-2">
            <Server className="h-4 w-4" /> Windows Scanner
          </TabsTrigger>
          <TabsTrigger value="exploits" className="flex items-center gap-2">
            <Bug className="h-4 w-4" /> Exploit Database
          </TabsTrigger>
          <TabsTrigger value="gtfobins" className="flex items-center gap-2">
            <Terminal className="h-4 w-4" /> GTFOBins
          </TabsTrigger>
          <TabsTrigger value="reports" className="flex items-center gap-2">
            <FileText className="h-4 w-4" /> Reports
          </TabsTrigger>
        </TabsList>

        <TabsContent value="linux" className="mt-6">
          <LinuxScannerTab />
        </TabsContent>

        <TabsContent value="windows" className="mt-6">
          <WindowsScannerTab />
        </TabsContent>

        <TabsContent value="exploits" className="mt-6">
          <ExploitDatabaseTab />
        </TabsContent>

        <TabsContent value="gtfobins" className="mt-6">
          <GtfobinsTab />
        </TabsContent>

        <TabsContent value="reports" className="mt-6">
          <ReportsTab />
        </TabsContent>
      </Tabs>

      {/* Footer Info */}
      <Card className="bg-muted/50">
        <CardContent className="py-4">
          <div className="flex flex-wrap items-center justify-between gap-4 text-sm text-muted-foreground">
            <div className="flex items-center gap-4">
              <span className="flex items-center gap-1">
                <Lock className="h-4 w-4" /> MITRE ATT&CK Mapped
              </span>
              <span>|</span>
              <span>{21} Linux Techniques</span>
              <span>{20} Windows Techniques</span>
              <span>{25} Kernel Exploits</span>
              <span>{40+} GTFOBins Entries</span>
            </div>
            <span>For authorized security testing only</span>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
