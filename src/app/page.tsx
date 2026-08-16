/* eslint-disable react-hooks/static-components */
'use client';

/**
 * Enterprise Security Audit Platform - Professional Dashboard v3.1
 * 
 * A comprehensive, production-ready security auditing interface
 * Designed to compete with Nessus, Qualys, Burp Suite Enterprise, Rapid7
 * 
 * Features:
 * - 30+ Integrated Security Tools across 6 categories
 * - Real-time scan monitoring with live updates
 * - Interactive vulnerability management with evidence
 * - Professional dark mode with glass-morphism effects
 * - Sidebar navigation with collapsible categories
 * - Asset risk heatmap visualization
 * - Quick launch tool grid
 * - Comprehensive filtering and sorting
 * - Export capabilities
 * - Responsive mobile-first design
 */

import React, { useState, useEffect, useCallback, useMemo } from 'react';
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
  DialogTrigger,
} from '@/components/ui/dialog';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { Checkbox } from '@/components/ui/checkbox';

// Icons - Security focused (lucide-react)
import {
  Shield, ShieldAlert, ShieldCheck, ShieldOff,
  Radar, Target, Bug, Server, Globe, FileText,
  AlertTriangle, AlertCircle, CheckCircle2, XCircle, Clock,
  Play, Square, RefreshCw, Plus, Search, Network,
  Lock, Unlock, Eye, EyeOff, Download, BarChart3,
  Activity, Zap, Crosshair, Terminal, Database,
  Webhook, Route, Layers, Cpu, HardDrive, Wifi,
  ArrowUpRight, ArrowDownLeft, Copy, ExternalLink,
  ChevronDown, ChevronRight, ChevronLeft, Filter, Settings,
  ScanLine, Fingerprint, Key, Sword, Skull,
  Flame, Radio, Waves, Globe2, LockKeyholeOpen,
  AlertOctagon, Ban, CheckSquare,
  Menu, X, Home, LayoutDashboard, FolderOpen,
  Globe as DnsIcon, Search as SearchIcon, ShieldQuestion, Cloud,
  Container, Code, FileSearch, Hammer, UserCheck,
  ClipboardCheck, Scale, PieChart, TrendingUp,
  Timer, Map, Navigation, Satellite, RadioTower,
  Braces, CodeXml, Link2Off, FolderTree, KeyRound,
  Users, FileWarning, Monitor as BrowserIcon, Package, GitBranch,
  Palette, Sun, Moon, Monitor, Bell, Info,
  Pause, SkipForward, RotateCcw, MoreVertical,
  Maximize2, Minimize2, ZoomIn, ListFilter,
  ArrowUpDown, Star, Flag, Tag, Calendar,
  Loader2, Sparkles, Plug, Tunnel, Brain,
} from 'lucide-react';

// Import Report Customizer
import { 
  ReportCustomizer, 
  DEFAULT_CUSTOMIZATION,
  type ReportCustomization as ReportCustomizationType
} from '@/components/reports/report-customizer';

// Import Comparative Reports (Phase 2 - Feature 14)
import { ComparativeReports } from '@/components/reports/comparative-reports';

// Import Service Manager
import { ServiceManager } from '@/components/services/service-manager';

// Import System Health Indicator
import { SystemHealthIndicator } from '@/components/system-health-indicator';

// Import Network Discovery
import { NetworkDiscovery } from '@/components/services/network-discovery';

// Import Phase 1 Components
import { ScanScheduler } from '@/components/scheduling/scan-scheduler';
import { DataExporter } from '@/components/export/data-exporter';
import { ScanTimeline } from '@/components/timeline/scan-timeline';
import { AssetTagger } from '@/components/assets/asset-tagger';
import { CustomVulnTemplates } from '@/components/templates/vuln-templates';
import { ScanTemplates } from '@/components/templates/scan-templates';
import { NotificationCenter } from '@/components/notifications/notification-system';
import { ThemeProvider, ThemeToggle } from '@/components/theme/theme-provider';

// Import Integration Component (Phase 2 - Feature 15)
import { TicketIntegration } from '@/components/integrations/ticket-integration';

// Import API Documentation (Phase 2 - Feature 10)
import { SwaggerUI } from '@/components/api-docs/swagger-ui';

// Import CI/CD Integration (Phase 2 - Feature 9)
import { CicdIntegration } from '@/components/cicd/cicd-integration';

// Import Mobile Components
import { MobileNav, defaultMobileNavItems } from '@/components/mobile/mobile-nav';
import { MobileCard, vulnCardConfig, scanCardConfig } from '@/components/mobile/mobile-card';

// Import Advanced Hacking Tools Dashboard
import { AdvancedHackingToolsDashboard } from '@/components/hacking/advanced-tools-dashboard';

// Import OSINT Dashboard (Strix-Inspired Real Intelligence)
import { OSINTDashboard } from '@/components/osint-dashboard';

// Import Phase 3 - Advanced Security Features
import { AiAnalysis } from '@/components/ai/ai-analysis';
import MitreAttackDashboard from '@/components/compliance/mitre-attack';
import { PentestWorkflows } from '@/components/pentest/pentest-workflows';
import { ThreatDashboard } from '@/components/threat-intel/threat-dashboard';
import { ComplianceDashboard } from '@/components/compliance/compliance-dashboard';
import { CloudSecurity } from '@/components/cloud/cloud-security';
import ContainerSecurityDashboard from '@/components/container/container-security';
import { AttackPathGraph } from '@/components/visualization/attack-path-graph';

// Import Phase 4 - Next-Gen Features
import { SecurityAssistant } from '@/components/ai/security-assistant';
import { BasDashboard } from '@/components/bas/bas-dashboard';
import DigitalTwin from '@/components/digital-twin/digital-twin';
import { SbomDashboard } from '@/components/sbom/sbom-dashboard';
import ZeroTrustDashboard from '@/components/zero-trust/zero-trust-dashboard';

// Import CTF Platform Dashboard
import { default as CTFDashboard } from '@/components/ctf-dashboard';

// Import New Specialized Security Tools
import { WifiPineappleDashboard } from '@/components/wifi-pineapple-dashboard';
import { PrivescDashboard } from '@/components/privesc-dashboard';
import { TunnelingDashboard } from '@/components/tunneling-dashboard';
import { AdversarialMLDashboard } from '@/components/adversarial-ml-dashboard';
import { IoTHackingDashboard } from '@/components/iot-hacking-dashboard';

// Import useIsMobile hook
import { useIsMobile as useMobileHook } from '@/hooks/use-mobile';

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

interface DashboardData {
  // Flat properties from API
  totalAssets: number;
  totalVulnerabilities: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  totalScans: number;
  activeScans: number;
  completedScans: number;
  queuedScans: number;
  riskScore: number;
  totalServices: number;
  toolStatus: Record<string, string>;
  recentActivity: Array<{ id: string; type: string; message: string; timestamp: string; severity?: string }>;
  topAssets: Array<{ id: string; name: string; vulnCount: number; riskScore: number }>;
  complianceSummary: { owaspScore: number; pciDssScore: number; nistScore: number; overallScore: number };
  
  // Nested objects
  overview: {
    totalScans: number;
    runningScans: number;
    completedScans: number;
    totalAssets: number;
    totalServices: number;
    totalVulns: number;
    riskScore: number;
  };
  severityBreakdown: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  recentScans: ScanItem[];
  criticalVulns: VulnerabilityItem[];
  assetsByType: Record<string, number>;
  recentVulns: VulnerabilityItem[];
}

interface ScanItem {
  id: string;
  name: string;
  status: string;
  scanType: string;
  progress: number;
  totalVulns: number;
  startedAt: string;
  completedAt: string | null;
  createdAt: string;
  target?: string;
  _count?: { targets: number };
}

interface VulnerabilityItem {
  id: string;
  title: string;
  severity: string;
  category: string;
  cvssScore?: number;
  assetId?: string;
  asset?: { ipAddress?: string; hostname?: string };
  discoveredAt: string;
  verificationStatus: string;
  location?: string;
  description?: string;
}

interface AssetRiskItem {
  id: string;
  ipAddress?: string;
  hostname?: string;
  vulnCount: number;
  riskScore: number;
  services: number;
}

interface SecurityTool {
  id: string;
  name: string;
  description: string;
  icon: React.ElementType;
  category: ToolCategory;
  port: number;
  status: 'online' | 'offline' | 'running';
  features: string[];
  color: string;
}

type ToolCategory = 
  | 'reconnaissance'
  | 'vulnerability'
  | 'discovery'
  | 'attack'
  | 'advanced'
  | 'core';

// ============================================================================
// SAFE JSON PARSING HELPER - Handles HTML responses gracefully
// ============================================================================
async function safeJsonParse<T = any>(response: Response): Promise<T | null> {
  const contentType = response.headers.get('content-type') || '';
  
  // Check if response is actually JSON
  if (!contentType.includes('application/json')) {
    console.warn('[SECURITI] Received non-JSON response:', contentType);
    return null;
  }
  
  try {
    return await response.json();
  } catch (error) {
    console.error('[SECURITI] Failed to parse JSON:', error);
    return null;
  }
}

// ============================================================================
// SECURITY TOOLS CONFIGURATION (30+ Tools)
// ============================================================================

const SECURITY_TOOLS: SecurityTool[] = [
  // RECONNAISSANCE TOOLS (Ports 3020-3023, 3062)
  {
    id: 'dns-enumerator',
    name: 'DNS Enumerator',
    description: 'Full DNS record enumeration including A, AAAA, MX, NS, TXT, CNAME, SOA records',
    icon: DnsIcon,
    category: 'reconnaissance',
    port: 3020,
    status: 'online',
    features: ['Record Types', 'Zone Transfer', 'Subdomain DNS', 'Reverse Lookup', 'DNSSEC'],
    color: 'from-blue-500 to-cyan-500'
  },
  {
    id: 'subdomain-scanner',
    name: 'Subdomain Scanner',
    description: 'Advanced subdomain discovery with takeover detection capabilities',
    icon: Globe2,
    category: 'reconnaissance',
    port: 3021,
    status: 'online',
    features: ['Brute Force', 'Certificate Transparency', 'DNS Enumeration', 'Takeover Detection', 'Permutation'],
    color: 'from-indigo-500 to-purple-500'
  },
  {
    id: 'tech-detector',
    name: 'Technology Detector',
    description: 'Technology stack fingerprinting supporting 50+ technologies',
    icon: Cpu,
    category: 'reconnaissance',
    port: 3022,
    status: 'online',
    features: ['CMS Detection', 'Framework ID', 'JS Libraries', 'Analytics', 'Server Headers', 'WAF Detection'],
    color: 'from-violet-500 to-purple-500'
  },
  {
    id: 'waf-detector',
    name: 'WAF Detector',
    description: 'Web Application Firewall identification covering 50+ WAF products',
    icon: ShieldQuestion,
    category: 'reconnaissance',
    port: 3023,
    status: 'online',
    features: ['WAF Fingerprinting', 'Bypass Techniques', 'Rule Detection', 'Behavior Analysis'],
    color: 'from-emerald-500 to-teal-500'
  },
  {
    id: 'host-discovery',
    name: 'Host Discovery',
    description: 'Network host discovery using ARP, ICMP, and TCP probes',
    icon: Radio,
    category: 'reconnaissance',
    port: 3062,
    status: 'online',
    features: ['Ping Sweep', 'ARP Scan', 'ICMP Probe', 'TCP Discovery', 'OS Fingerprinting'],
    color: 'from-sky-500 to-blue-500'
  },

  // VULNERABILITY SCANNERS (Ports 3040-3049)
  {
    id: 'sqli-scanner',
    name: 'SQL Injection Scanner',
    description: 'Advanced SQLi detection engine with 500+ payloads and error-based inference',
    icon: Database,
    category: 'vulnerability',
    port: 3040,
    status: 'online',
    features: ['Union-Based', 'Error-Based', 'Blind Boolean', 'Time-Based', 'Stacked Queries', 'Second Order'],
    color: 'from-red-500 to-orange-500'
  },
  {
    id: 'xss-scanner',
    name: 'XSS Scanner',
    description: 'Cross-Site Scripting detector with 1000+ payloads including DOM-based',
    icon: Code,
    category: 'vulnerability',
    port: 3041,
    status: 'online',
    features: ['Reflected XSS', 'Stored XSS', 'DOM-Based', 'Mutation XSS', 'Context Analysis'],
    color: 'from-orange-500 to-yellow-500'
  },
  {
    id: 'ssrf-scanner',
    name: 'SSRF Scanner',
    description: 'Server-Side Request Forgery detection with internal network probing',
    icon: Link2Off,
    category: 'vulnerability',
    port: 3042,
    status: 'online',
    features: ['URL Schemes', 'Redirect Chains', 'Cloud Metadata', 'Internal Probing', 'Bypass Techniques'],
    color: 'from-amber-500 to-orange-500'
  },
  {
    id: 'cmdi-scanner',
    name: 'Command Injection',
    description: 'OS command injection detection with multiple shell variants',
    icon: Terminal,
    category: 'vulnerability',
    port: 3043,
    status: 'online',
    features: ['Unix Shell', 'Windows CMD', 'PowerShell', 'Blind Detection', 'Time-Based'],
    color: 'from-rose-500 to-red-500'
  },
  {
    id: 'xxe-scanner',
    name: 'XXE Scanner',
    description: 'XML External Entity injection detection and exploitation',
    icon: CodeXml,
    category: 'vulnerability',
    port: 3044,
    status: 'online',
    features: ['OOB Retrieval', 'File Read', 'SSRF via XXE', 'Denial of Service', 'Blind XXE'],
    color: 'from-pink-500 to-rose-500'
  },
  {
    id: 'path-traversal-scanner',
    name: 'Path Traversal',
    description: 'Local/Remote file inclusion scanner with encoding bypass',
    icon: FolderTree,
    category: 'vulnerability',
    port: 3045,
    status: 'online',
    features: ['LFI Detection', 'RFI Detection', 'Encoding Bypass', 'Null Byte', 'Path Normalization'],
    color: 'from-fuchsia-500 to-pink-500'
  },
  {
    id: 'csrf-scanner',
    name: 'CSRF Scanner',
    description: 'Cross-Site Request Forgery token validation checker',
    icon: KeyRound,
    category: 'vulnerability',
    port: 3046,
    status: 'online',
    features: ['Token Missing', 'Token Validation', 'Referer Check', 'Custom Header', 'SameSite Cookie'],
    color: 'from-purple-500 to-violet-500'
  },
  {
    id: 'headers-scanner',
    name: 'Security Headers',
    description: 'HTTP security headers analysis and missing header detection',
    icon: Lock,
    category: 'vulnerability',
    port: 3047,
    status: 'online',
    features: ['CSP Analysis', 'HSTS Check', 'X-Frame-Options', 'CORS Config', 'Feature-Policy'],
    color: 'from-green-500 to-emerald-500'
  },
  {
    id: 'auth-scanner',
    name: 'Auth Scanner',
    description: 'Authentication security testing including session management',
    icon: UserCheck,
    category: 'vulnerability',
    port: 3048,
    status: 'online',
    features: ['Weak Passwords', 'Session Fixation', 'Cookie Security', 'Multi-Factor Bypass', 'Account Lockout'],
    color: 'from-teal-500 to-cyan-500'
  },
  {
    id: 'disclosure-scanner',
    name: 'Info Disclosure',
    description: 'Sensitive information disclosure and data leak detection',
    icon: FileWarning,
    category: 'vulnerability',
    port: 3049,
    status: 'online',
    features: ['Source Code', 'Config Files', 'Debug Info', 'Comments', 'Version Disclosure', 'Error Messages'],
    color: 'from-slate-500 to-gray-500'
  },

  // DISCOVERY TOOLS (Ports 3030-3031)
  {
    id: 'directory-buster',
    name: 'Directory Buster',
    description: 'File and directory discovery with 400+ paths and custom wordlists',
    icon: FolderOpen,
    category: 'discovery',
    port: 3030,
    status: 'online',
    features: ['Common Paths', 'Backup Files', 'Config Files', 'Admin Panels', 'API Endpoints', 'Custom Wordlists'],
    color: 'from-yellow-500 to-amber-500'
  },
  {
    id: 'fuzzer',
    name: 'Fuzzing Engine',
    description: 'Web application fuzzer with 2000+ payloads for parameter discovery',
    icon: Zap,
    category: 'discovery',
    port: 3031,
    status: 'online',
    features: ['Parameter Fuzz', 'Header Fuzz', 'POST Data', 'JSON Fuzz', 'Recursive Fuzz', 'Smart Detection'],
    color: 'from-lime-500 to-green-500'
  },

  // ATTACK TOOLS (Ports 3050-3054)
  {
    id: 'brute-forcer',
    name: 'Brute Forcer',
    description: 'Credential brute force attack simulation with rate limiting awareness',
    icon: Hammer,
    category: 'attack',
    port: 3050,
    status: 'online',
    features: ['Dictionary Attack', 'Mask Attack', 'Credential Stuffing', 'Spray Attack', 'Rate Limiting'],
    color: 'from-red-600 to-rose-600'
  },
  {
    id: 'hash-cracker',
    name: 'Hash Cracker',
    description: 'Password hash cracking with multiple algorithm support',
    icon: Key,
    category: 'attack',
    port: 3051,
    status: 'online',
    features: ['MD5', 'SHA1/256/512', 'bcrypt', 'NTLM', 'Rainbow Tables', 'Wordlists'],
    color: 'from-orange-600 to-red-600'
  },
  {
    id: 'post-exploit',
    name: 'Post-Exploitation',
    description: 'Privilege escalation and lateral movement testing',
    icon: Skull,
    category: 'attack',
    port: 3052,
    status: 'online',
    features: ['Priv Esc', 'Lateral Movement', 'Persistence', 'Data Exfil', 'Cover Tracks'],
    color: 'from-gray-700 to-gray-900'
  },
  {
    id: 'api-scanner',
    name: 'API Scanner',
    description: 'REST/GraphQL API security testing suite',
    icon: Code,
    category: 'attack',
    port: 3053,
    status: 'online',
    features: ['REST Testing', 'GraphQL Introspection', 'Auth Bypass', 'IDOR', 'Rate Limit', 'Injection'],
    color: 'from-blue-600 to-indigo-600'
  },
  {
    id: 'container-scanner',
    name: 'Container Scanner',
    description: 'Docker and Kubernetes security configuration auditor',
    icon: Container,
    category: 'attack',
    port: 3054,
    status: 'online',
    features: ['Docker Audit', 'K8s Config', 'Image Vulnerabilities', 'Network Policy', 'RBAC Check'],
    color: 'from-cyan-600 to-blue-600'
  },

  // ADVANCED MODULES (Ports 3060-3061)
  {
    id: 'cloud-scanner',
    name: 'Cloud Scanner',
    description: 'AWS/Azure/GCP cloud infrastructure security assessment',
    icon: Cloud,
    category: 'advanced',
    port: 3060,
    status: 'online',
    features: ['S3 Buckets', 'IAM Policies', 'Security Groups', 'Logging Config', 'Encryption', 'Compliance'],
    color: 'from-sky-400 to-blue-500'
  },
  {
    id: 'compliance-checker',
    name: 'Compliance Checker',
    description: 'OWASP ASVS, PCI-DSS, NIST, CIS Benchmark compliance validation',
    icon: ClipboardCheck,
    category: 'advanced',
    port: 3061,
    status: 'online',
    features: ['OWASP Top 10', 'PCI-DSS', 'NIST 800-53', 'CIS Benchmarks', 'SOC 2', 'HIPAA'],
    color: 'from-emerald-500 to-green-600'
  },
  {
    id: 'db-scanner',
    name: 'Database Security Scanner',
    description: 'MySQL, PostgreSQL, MongoDB, Redis, MSSQL security configuration auditor',
    icon: Database,
    category: 'advanced',
    port: 3063,
    status: 'online',
    features: ['MySQL Audit', 'PostgreSQL Check', 'MongoDB Scan', 'Redis Security', 'MSSQL Assessment', 'CIS Benchmarks'],
    color: 'from-orange-500 to-red-600'
  },
  {
    id: 'ad-enumerator',
    name: 'AD/LDAP Enumerator',
    description: 'Active Directory and LDAP security assessment with attack path analysis',
    icon: Users,
    category: 'advanced',
    port: 3064,
    status: 'online',
    features: ['User Enumeration', 'Group Analysis', 'Kerberos Checks', 'Trust Mapping', 'Privilege Escalation', 'DACL Audit'],
    color: 'from-indigo-600 to-purple-700'
  },
  {
    id: 'wireless-scanner',
    name: 'Wireless Scanner',
    description: 'WiFi network security assessment and rogue access point detection',
    icon: Wifi,
    category: 'reconnaissance',
    port: 3065,
    status: 'online',
    features: ['WPA/WPA2 Audit', 'WPS Detection', 'Rogue AP', 'Signal Analysis', 'Encryption Check', 'Attack Feasibility'],
    color: 'from-teal-500 to-cyan-600'
  },

  // CORE SERVICES
  {
    id: 'port-scanner',
    name: 'Port Scanner',
    description: 'Professional TCP/UDP port scanning with service version detection',
    icon: Network,
    category: 'core',
    port: 3008,
    status: 'online',
    features: ['TCP Connect', 'SYN Scan', 'UDP Scan', 'Service Version', 'OS Detection', 'Scripting'],
    color: 'from-primary to-purple-600'
  },
  {
    id: 'service-fingerprinter',
    name: 'Service Fingerprinter',
    description: 'Service and application version identification engine',
    icon: Fingerprint,
    category: 'core',
    port: 3009,
    status: 'online',
    features: ['Banner Grabbing', 'Probe Matching', 'Version Detection', 'OS Fingerprint', 'Service Scripts'],
    color: 'from-violet-600 to-purple-600'
  },
  {
    id: 'web-scanner',
    name: 'Web Scanner',
    description: 'General-purpose web vulnerability assessment scanner',
    icon: Globe,
    category: 'core',
    port: 3010,
    status: 'online',
    features: ['Crawler', 'Form Analysis', 'Link Checking', 'Ajax Support', 'Authentication'],
    color: 'from-blue-500 to-indigo-500'
  },
  {
    id: 'tls-analyzer',
    name: 'TLS Analyzer',
    description: 'Complete SSL/TLS certificate analysis with grading system',
    icon: LockKeyholeOpen,
    category: 'core',
    port: 3013,
    status: 'online',
    features: ['Certificate Chain', 'Protocol Versions', 'Cipher Suites', 'Vuln Scan', 'Grade Scoring'],
    color: 'from-green-500 to-teal-500'
  },
  {
    id: 'exploit-verifier',
    name: 'Exploit Verifier',
    description: 'False positive elimination through exploit verification',
    icon: ShieldCheck,
    category: 'core',
    port: 3011,
    status: 'online',
    features: ['Safe Exploitation', 'Evidence Capture', 'Confidence Scoring', 'Auto-Verify', 'Manual Review'],
    color: 'from-emerald-500 to-green-500'
  },
  {
    id: 'attack-mapper',
    name: 'Attack Mapper',
    description: 'Attack path graph generation and visualization',
    icon: Map,
    category: 'core',
    port: 3012,
    status: 'online',
    features: ['Attack Graphs', 'Path Analysis', 'Risk Scoring', 'Mitigation', 'Visualization'],
    color: 'from-red-500 to-pink-500'
  },
];

// Category configuration
const TOOL_CATEGORIES = [
  { id: 'core' as const, label: 'Core Services', icon: Server, color: 'text-primary' },
  { id: 'reconnaissance' as const, label: 'Reconnaissance', icon: Radar, color: 'text-blue-500' },
  { id: 'vulnerability' as const, label: 'Vulnerability Scanners', icon: Bug, color: 'text-red-500' },
  { id: 'discovery' as const, label: 'Discovery Tools', icon: SearchIcon, color: 'text-amber-500' },
  { id: 'attack' as const, label: 'Attack Tools', icon: Sword, color: 'text-orange-600' },
  { id: 'advanced' as const, label: 'Advanced Modules', icon: ShieldAlert, color: 'text-purple-500' },
];

// ============================================================================
// UTILITY COMPONENTS - Professional Grade
// ============================================================================

function SeverityBadge({ severity, size = 'sm' }: { severity: string; size?: 'sm' | 'lg' }) {
  const config = {
    CRITICAL: { 
      variant: 'destructive' as const, 
      icon: AlertOctagon, 
      label: 'Critical', 
      color: 'bg-red-600 text-white border-red-600',
      dotColor: 'bg-red-500',
      glow: 'shadow-lg shadow-red-500/30'
    },
    HIGH: { 
      variant: 'destructive' as const, 
      icon: AlertTriangle, 
      label: 'High', 
      color: 'bg-orange-600 text-white border-orange-600',
      dotColor: 'bg-orange-500',
      glow: 'shadow-lg shadow-orange-500/20'
    },
    MEDIUM: { 
      variant: 'secondary' as const, 
      icon: AlertCircle, 
      label: 'Medium', 
      color: 'bg-yellow-600 text-white border-yellow-600',
      dotColor: 'bg-yellow-500',
      glow: 'shadow-lg shadow-yellow-500/20'
    },
    LOW: { 
      variant: 'outline' as const, 
      icon: Shield, 
      label: 'Low', 
      color: 'bg-blue-600 text-white border-blue-600',
      dotColor: 'bg-blue-500',
      glow: 'shadow-lg shadow-blue-500/20'
    },
    INFO: { 
      variant: 'outline' as const, 
      icon: Eye, 
      label: 'Info', 
      color: 'bg-gray-600 text-white border-gray-600',
      dotColor: 'bg-gray-400',
      glow: ''
    },
  };

  const cfg = config[severity as keyof typeof config] || config.INFO;
  const Icon = cfg.icon;

  if (size === 'lg') {
    return (
      <div className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg font-semibold ${cfg.color}`}>
        <Icon className="h-5 w-5" />
        {cfg.label}
      </div>
    );
  }

  return (
    <Badge variant={cfg.variant} className="gap-1 font-mono text-xs">
      <Icon className="h-3 w-3" />
      {cfg.label}
    </Badge>
  );
}

function StatusBadge({ status }: { status: string }) {
  const config: Record<string, { color: string; icon: React.ElementType; label: string; animate?: boolean }> = {
    QUEUED: { color: 'bg-gray-500', icon: Clock, label: 'Queued' },
    RUNNING: { color: 'bg-blue-500 animate-pulse', icon: Activity, label: 'Running', animate: true },
    PAUSED: { color: 'bg-yellow-500', icon: Pause, label: 'Paused' },
    COMPLETED: { color: 'bg-green-500', icon: CheckCircle2, label: 'Completed' },
    CANCELLED: { color: 'bg-gray-400', icon: XCircle, label: 'Cancelled' },
    FAILED: { color: 'bg-red-500', icon: XCircle, label: 'Failed' },
    PARTIAL: { color: 'bg-orange-500', icon: AlertTriangle, label: 'Partial' },
  };

  const cfg = config[status] || { color: 'bg-gray-400', icon: Clock, label: status };
  const Icon = cfg.icon;

  return (
    <div className="flex items-center gap-1.5">
      <div className={`w-2 h-2 rounded-full ${cfg.color} ${cfg.animate ? 'animate-pulse' : ''}`} />
      <span className="text-xs font-medium">{cfg.label}</span>
    </div>
  );
}

function RiskGauge({ score }: { score: number }) {
  const getColor = (s: number) => {
    if (s >= 80) return { text: 'text-red-500', bg: 'bg-red-500', ring: 'ring-red-500/30', label: 'Critical' };
    if (s >= 60) return { text: 'text-orange-500', bg: 'bg-orange-500', ring: 'ring-orange-500/30', label: 'High Risk' };
    if (s >= 40) return { text: 'text-yellow-500', bg: 'bg-yellow-500', ring: 'ring-yellow-500/30', label: 'Medium Risk' };
    if (s >= 20) return { text: 'text-blue-500', bg: 'bg-blue-500', ring: 'ring-blue-500/30', label: 'Low Risk' };
    return { text: 'text-green-500', bg: 'bg-green-500', ring: 'ring-green-500/30', label: 'Secure' };
  };

  const c = getColor(score);

  return (
    <div className="flex flex-col items-center gap-2">
      <div className="relative w-32 h-16">
        <svg viewBox="0 0 120 60" className="w-full h-full">
          {/* Background arc */}
          <path
            d="M10 55 A 50 50 0 0 1 110 55"
            fill="none"
            stroke="currentColor"
            strokeWidth="8"
            strokeLinecap="round"
            opacity="0.15"
          />
          {/* Progress arc */}
          <path
            d="M10 55 A 50 50 0 0 1 110 55"
            fill="none"
            stroke="currentColor"
            strokeWidth="8"
            strokeLinecap="round"
            strokeDasharray={`${(score / 100) * 157} 157`}
            className={c.text}
          />
        </svg>
        <div className="absolute inset-0 flex items-end justify-center pb-1">
          <span className={`text-2xl font-bold tabular-nums ${c.text}`}>{score}</span>
        </div>
      </div>
      <span className={`text-xs font-bold uppercase tracking-wider ${c.text}`}>{c.label}</span>
    </div>
  );
}

function StatCard({ title, value, icon: Icon, subtitle, trend, color = "primary", isLoading = false }: {
  title: string;
  value: string | number;
  icon: React.ElementType;
  subtitle?: string;
  trend?: 'up' | 'down' | 'neutral';
  color?: string;
  isLoading?: boolean;
}) {
  const colors: Record<string, { bg: string; icon: string; text: string }> = {
    primary: { bg: 'bg-primary/10', icon: 'text-primary', text: 'text-primary' },
    danger: { bg: 'bg-destructive/10', icon: 'text-destructive', text: 'text-destructive' },
    success: { bg: 'bg-emerald-500/10', icon: 'text-emerald-500', text: 'text-emerald-500' },
    warning: { bg: 'bg-amber-500/10', icon: 'text-amber-500', text: 'text-amber-500' },
    info: { bg: 'bg-blue-500/10', icon: 'text-blue-500', text: 'text-blue-500' },
  };

  const c = colors[color] || colors.primary;

  if (isLoading) {
    return (
      <Card className="border-border/50">
        <CardHeader className="pb-2 flex flex-row items-start justify-between space-y-0">
          <CardDescription className="text-xs font-medium uppercase tracking-wider bg-muted h-4 w-20 rounded" />
          <div className={`p-2 rounded-lg ${c.bg} h-9 w-9`} />
        </CardHeader>
        <CardContent>
          <div className="text-3xl font-bold tabular-nums bg-muted h-8 w-16 rounded mb-1" />
          <div className="h-3 w-24 bg-muted rounded" />
        </CardContent>
      </Card>
    );
  }

  return (
    <Card className="group hover:shadow-lg transition-all duration-300 border-border/50 hover:border-primary/20">
      <CardHeader className="pb-2 flex flex-row items-start justify-between space-y-0">
        <CardDescription className="text-xs font-medium uppercase tracking-wider">{title}</CardDescription>
        <div className={`p-2 rounded-lg ${c.bg}`}>
          <Icon className={`h-4 w-4 ${c.icon}`} />
        </div>
      </CardHeader>
      <CardContent>
        <div className={`text-3xl font-bold tabular-nums ${c.text}`}>{value}</div>
        {(subtitle || trend) && (
          <div className="flex items-center gap-1 mt-1 text-xs text-muted-foreground">
            {trend === 'up' && <ArrowUpRight className="h-3 w-3 text-red-500" />}
            {trend === 'down' && <ArrowDownLeft className="h-3 w-3 text-emerald-500" />}
            {subtitle}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

function ToolCard({ tool, onLaunch }: { tool: SecurityTool; onLaunch: (tool: SecurityTool) => void }) {
  const Icon = tool.icon;
  const isOnline = tool.status === 'online' || tool.status === 'running';
  
  return (
    <Card 
      className={`
        group cursor-pointer transition-all duration-300 hover:scale-[1.02] hover:shadow-xl
        ${isOnline ? 'border-transparent bg-gradient-to-br from-card to-muted/30' : 'border-border/50 opacity-60'}
        ${tool.status === 'running' ? 'border-blue-500/50 bg-blue-500/5' : ''}
      `}
      onClick={() => onLaunch(tool)}
    >
      <CardContent className="pt-5 pb-4">
        <div className="flex items-start gap-3">
          <div className={`
            p-2.5 rounded-xl shrink-0 bg-gradient-to-br ${tool.color}
            shadow-lg group-hover:scale-110 transition-transform duration-300
          `}>
            <Icon className="h-5 w-5 text-white" />
          </div>
          
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-2 mb-1">
              <h3 className="font-semibold text-sm" title={tool.name}>{tool.name}</h3>
              <div className={`
                w-2 h-2 rounded-full shrink-0
                ${tool.status === 'running' ? 'bg-blue-500 animate-pulse' : ''}
                ${tool.status === 'online' ? 'bg-emerald-500' : ''}
                ${tool.status === 'offline' ? 'bg-gray-400' : ''}
              `} />
            </div>
            <p className="text-xs text-muted-foreground leading-relaxed">{tool.description}</p>
            
            <div className="flex items-center gap-2 mt-2">
              <Badge variant="outline" className="text-[10px] font-mono px-1.5 py-0">
                :{tool.port}
              </Badge>
              <span className="text-[10px] text-muted-foreground font-mono">
                {tool.features.length} modules
              </span>
            </div>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

// ============================================================================
// SIDEBAR COMPONENT
// ============================================================================

function Sidebar({
  isOpen,
  onClose,
  activeView,
  onViewChange,
  collapsed,
  onToggleCollapse,
}: {
  isOpen: boolean;
  onClose: () => void;
  activeView: string;
  onViewChange: (view: string) => void;
  collapsed: boolean;
  onToggleCollapse: () => void;
}) {
  const [expandedCategories, setExpandedCategories] = useState<Set<string>>(
    new Set(TOOL_CATEGORIES.map(c => c.id))
  );

  const toggleCategory = (categoryId: string) => {
    setExpandedCategories(prev => {
      const next = new Set(prev);
      if (next.has(categoryId)) {
        next.delete(categoryId);
      } else {
        next.add(categoryId);
      }
      return next;
    });
  };

  const navItems = [
    { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
    { id: 'discovery', label: 'Discovery', icon: Radar },
    { id: 'scans', label: 'Scan Management', icon: Radar },
    { id: 'vulnerabilities', label: 'Vulnerabilities', icon: Bug },
    { id: 'advanced-tools', label: '⚡ Hacking Tools', icon: Skull },
    { id: 'tools', label: 'All Tools', icon: Settings },
    { id: 'integrations', label: 'Integrations', icon: Plug },
    { id: 'cicd', label: 'CI/CD Pipeline', icon: Webhook },
    { id: 'scheduling', label: 'Scheduling', icon: Calendar },
    { id: 'timeline', label: 'Timeline', icon: Clock },
    { id: 'templates', label: 'Templates', icon: FileText },
    { id: 'services', label: 'Services', icon: Server },
    { id: 'assets', label: 'Assets', icon: Server },
    { id: 'tags', label: 'Tags & Groups', icon: Tag },
    { id: 'reports', label: 'Reports', icon: FileText },
    { id: 'api-docs', label: 'API Docs', icon: CodeXml },
    
    // Phase 3 - Advanced Security Features
    { id: 'ai-analysis', label: 'AI Analysis', icon: Sparkles },
    { id: 'mitre-attack', label: 'MITRE ATT&CK', icon: Target },
    { id: 'pentest', label: 'Pentest Automation', icon: Terminal },
    { id: 'threat-intel', label: 'Threat Intelligence', icon: Radar },
    { id: 'osint-module', label: '🔍 OSINT Module', icon: Search },
    { id: 'compliance-dashboard', label: 'Compliance Hub', icon: Scale },
    { id: 'cloud-security', label: 'Cloud Security', icon: Cloud },
    { id: 'container-security', label: 'K8s Scanner', icon: Container },
    { id: 'attack-paths', label: 'Attack Paths', icon: Route },
    
    // Phase 4 - Next-Gen Features
    { id: 'security-assistant', label: 'AI Assistant', icon: ShieldCheck },
    { id: 'bas', label: 'BAS Simulator', icon: Crosshair },
    { id: 'digital-twin', label: 'Digital Twin', icon: Globe2 },
    { id: 'sbom', label: 'SBOM Supply Chain', icon: Package },
    { id: 'zero-trust', label: 'Zero Trust', icon: Shield },
    
    // CTF Platform
    { id: 'ctf-platform', label: '🏴 CTF Platform', icon: Flag },

    // Specialized Security Tools (New)
    { id: 'wifi-pineapple-sim', label: '📡 WiFi Pineapple', icon: Wifi },
    { id: 'privesc-db', label: '⬆️ Privilege Escalation', icon: ArrowUpRight },
    { id: 'tunneling-suite', label: '🔓 Tunneling Suite', icon: Tunnel },
    { id: 'adversarial-ml-toolkit', label: '🤖 Adversarial ML', icon: Brain },
    { id: 'iot-hacking-lab', label: '🌐 IoT Hacking Lab', icon: RadioTower },
  ];

  const SidebarContent = () => (
    <div className="flex flex-col h-full">
      {/* Logo */}
      <div className="p-4 border-b border-border/50">
        {!collapsed && (
          <div className="flex items-center gap-3">
            <div className="relative p-2 bg-gradient-to-br from-primary to-purple-600 rounded-xl shadow-lg shadow-primary/20">
              <ShieldAlert className="h-5 w-5 text-white" />
            </div>
            <div>
              <h1 className="font-bold text-sm tracking-tight">SECURITI</h1>
              <p className="text-[10px] text-muted-foreground font-medium">Enterprise Security</p>
            </div>
          </div>
        )}
        {collapsed && (
          <div className="flex justify-center">
            <div className="p-2 bg-gradient-to-br from-primary to-purple-600 rounded-xl">
              <ShieldAlert className="h-5 w-5 text-white" />
            </div>
          </div>
        )}
      </div>

      {/* Main Navigation */}
      <ScrollArea className="flex-1 py-4">
        <div className="space-y-6 px-3">
          {/* Primary Nav */}
          <div className={collapsed ? 'space-y-2' : 'space-y-1'}>
            {collapsed ? null : <p className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground px-2 mb-2">Main</p>}
            {navItems.map(item => {
              const Icon = item.icon;
              const isActive = activeView === item.id;
              
              return (
                <button
                  key={item.id}
                  onClick={() => {
                    onViewChange(item.id);
                    if (window.innerWidth < 1024) onClose();
                  }}
                  className={`
                    w-full flex items-center gap-3 rounded-lg transition-all duration-200
                    ${collapsed ? 'justify-center p-2' : 'px-3 py-2'}
                    ${isActive 
                      ? 'bg-primary/10 text-primary font-medium' 
                      : 'text-muted-foreground hover:text-foreground hover:bg-accent/50'
                    }
                  `}
                  title={collapsed ? item.label : undefined}
                >
                  <Icon className={`h-4 w-4 shrink-0 ${isActive ? 'text-primary' : ''}`} />
                  {!collapsed && <span className="text-sm">{item.label}</span>}
                  {isActive && !collapsed && (
                    <div className="ml-auto w-1.5 h-1.5 rounded-full bg-primary" />
                  )}
                </button>
              );
            })}
          </div>

          <Separator />

          {/* Tool Categories */}
          {!collapsed && (
            <div className="space-y-1">
              <p className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground px-2 mb-2">
                Tool Categories
              </p>
              {TOOL_CATEGORIES.map(category => {
                const Icon = category.icon;
                const isExpanded = expandedCategories.has(category.id);
                const toolsInCategory = SECURITY_TOOLS.filter(t => t.category === category.id);

                return (
                  <div key={category.id}>
                    <button
                      onClick={() => toggleCategory(category.id)}
                      className="w-full flex items-center gap-3 px-3 py-2 rounded-lg text-muted-foreground hover:text-foreground hover:bg-accent/50 transition-colors"
                    >
                      <Icon className={`h-4 w-4 shrink-0 ${category.color}`} />
                      <span className="text-sm flex-1 text-left">{category.label}</span>
                      <ChevronRight className={`h-3.5 w-3.5 transition-transform ${isExpanded ? 'rotate-90' : ''}`} />
                      <Badge variant="secondary" className="text-[10px] px-1.5 py-0 ml-auto">
                        {toolsInCategory.length}
                      </Badge>
                    </button>
                    
                    {isExpanded && (
                      <div className="ml-7 mt-1 space-y-0.5">
                        {toolsInCategory.map(tool => {
                          const ToolIcon = tool.icon;
                          return (
                            <button
                              key={tool.id}
                              onClick={() => {
                                onViewChange('tools');
                                if (window.innerWidth < 1024) onClose();
                              }}
                              className="w-full flex items-center gap-2 px-2 py-1.5 rounded text-xs text-muted-foreground hover:text-foreground hover:bg-accent/30 transition-colors"
                            >
                              <ToolIcon className="h-3.5 w-3.5" />
                              <span className="truncate">{tool.name}</span>
                              <div className={`ml-auto w-1.5 h-1.5 rounded-full ${
                                tool.status === 'running' ? 'bg-blue-500 animate-pulse' :
                                tool.status === 'online' ? 'bg-emerald-500' : 'bg-gray-400'
                              }`} />
                            </button>
                          );
                        })}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </ScrollArea>

      {/* Collapse Toggle */}
      <div className="p-3 border-t border-border/50">
        <button
          onClick={onToggleCollapse}
          className="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-lg text-muted-foreground hover:text-foreground hover:bg-accent/50 transition-colors text-sm"
        >
          {collapsed ? <ChevronRight className="h-4 w-4" /> : <ChevronLeft className="h-4 w-4" />}
          {!collapsed && <span>Collapse</span>}
        </button>
      </div>
    </div>
  );

  // Mobile overlay sidebar
  if (isOpen && window.innerWidth < 1024) {
    return (
      <>
        <div 
          className="fixed inset-0 bg-black/50 z-40 lg:hidden"
          onClick={onClose}
        />
        <div className="fixed left-0 top-0 bottom-0 w-72 bg-card border-r border-border z-50 lg:hidden shadow-2xl">
          <SidebarContent />
        </div>
      </>
    );
  }

  // Desktop sidebar
  return (
    <aside className={`
      hidden lg:flex flex-col bg-card border-r border-border/50 transition-all duration-300
      ${collapsed ? 'w-[68px]' : 'w-64'}
    `}>
      <SidebarContent />
    </aside>
  );
}

// ============================================================================
// HEADER COMPONENT
// ============================================================================

function Header({
  onMenuClick,
  onToggleTheme,
  theme,
  runningScans,
  onRefresh,
  onNewScan,
  isRefreshing,
}: {
  onMenuClick: () => void;
  onToggleTheme: () => void;
  theme: 'light' | 'dark';
  runningScans: number;
  onRefresh: () => void;
  onNewScan: () => void;
  isRefreshing: boolean;
}) {
  const [searchQuery, setSearchQuery] = useState('');

  return (
    <header className="sticky top-0 z-30 border-b bg-card/80 backdrop-blur-xl supports-[backdrop-filter]:bg-card/70">
      <div className="flex items-center justify-between h-16 px-4 lg:px-6">
        {/* Left section */}
        <div className="flex items-center gap-4">
          <Button
            variant="ghost"
            size="icon"
            className="lg:hidden"
            onClick={onMenuClick}
          >
            <Menu className="h-5 w-5" />
          </Button>

          {/* Search */}
          <div className="hidden md:flex items-center relative">
            <Search className="absolute left-3 h-4 w-4 text-muted-foreground" />
            <Input
              placeholder="Search vulnerabilities, scans, assets..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="pl-9 w-80 bg-background/50 border-border/50 focus:border-primary/50"
            />
            <kbd className="absolute right-3 hidden sm:inline-flex pointer-events-none h-5 select-none items-center gap-1 rounded border border-border bg-muted px-1.5 font-mono text-[10px] font-medium text-muted-foreground">
              ⌘K
            </kbd>
          </div>
        </div>

        {/* Right section */}
        <div className="flex items-center gap-2">
          {/* System Health Indicator (Compact) */}
          <div className="hidden lg:block">
            <SystemHealthIndicator variant="compact" />
          </div>

          {/* Active scans indicator */}
          {runningScans > 0 && (
            <Badge 
              variant="secondary" 
              className="gap-1.5 bg-blue-500/10 text-blue-500 border-blue-500/30 px-3 py-1 animate-pulse hidden sm:flex"
            >
              <Activity className="h-3.5 w-3.5" />
              <span className="font-semibold text-xs">{runningScans} Active</span>
            </Badge>
          )}

          {/* Refresh button */}
          <Button
            variant="ghost"
            size="icon"
            onClick={onRefresh}
            disabled={isRefreshing}
            className="relative"
          >
            <RefreshCw className={`h-4 w-4 ${isRefreshing ? 'animate-spin' : ''}`} />
          </Button>

          {/* Theme toggle */}
          <Button
            variant="ghost"
            size="icon"
            onClick={onToggleTheme}
          >
            {theme === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
          </Button>

          {/* Notifications */}
          <Button variant="ghost" size="icon" className="relative">
            <Bell className="h-4 w-4" />
            <span className="absolute top-1.5 right-1.5 w-2 h-2 bg-red-500 rounded-full" />
          </Button>

          {/* New Scan Button */}
          <Button
            onClick={onNewScan}
            size="sm"
            className="gap-2 bg-gradient-to-r from-primary to-purple-600 hover:opacity-90 text-white shadow-lg shadow-primary/25 hidden sm:flex"
          >
            <Plus className="h-4 w-4" />
            New Scan
          </Button>

          {/* User avatar */}
          <Button variant="ghost" size="icon" className="rounded-full">
            <div className="h-8 w-8 rounded-full bg-gradient-to-br from-primary to-purple-600 flex items-center justify-center">
              <span className="text-xs font-bold text-white">SA</span>
            </div>
          </Button>
        </div>
      </div>
    </header>
  );
}

// ============================================================================
// TOOL LAUNCHER MODAL
// ============================================================================

function ToolLauncherModal({
  tool,
  open,
  onClose,
}: {
  tool: SecurityTool | null;
  open: boolean;
  onClose: () => void;
}) {
  const [target, setTarget] = useState('');
  const [config, setConfig] = useState<Record<string, boolean>>({});
  const [isLaunching, setIsLaunching] = useState(false);
  const [executionResult, setExecutionResult] = useState<any>(null);
  const [showResults, setShowResults] = useState(false);

  useEffect(() => {
    if (tool) {
      const initialConfig: Record<string, boolean> = {};
      tool.features.forEach((f, i) => {
        initialConfig[f] = i < 3; // Enable first 3 features by default
      });
      setConfig(initialConfig);
      setTarget('');
      setExecutionResult(null);
      setShowResults(false);
    }
  }, [tool]);

  const handleLaunch = async () => {
    if (!tool || !target.trim()) return;
    
    setIsLaunching(true);
    try {
      // Call the tool execution API gateway (proper backend route)
      const response = await fetch(`/api/tools/${tool.id}/execute`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          target: target,
          config: Object.keys(config).filter(k => config[k]),
        }),
      });
      
      const result = await safeJsonParse(response);
      
      if (result && result.success) {
        setExecutionResult({
          ...result.data,
          target,
          executedAt: new Date().toISOString(),
          meta: result.meta
        });
        setShowResults(true);
      } else {
        alert(`Error: ${result?.error || 'Failed to launch tool'}`);
      }
    } catch (error) {
      console.error('Failed to launch tool:', error);
      alert('Failed to launch tool. Check console for details.');
    } finally {
      setIsLaunching(false);
    }
  };

  // Generate report from tool results
  const handleGenerateReport = () => {
    if (!tool || !executionResult) return;
    
    const vulns = executionResult.vulnerabilities || executionResult.findings || [];
    const severityCounts = {
      CRITICAL: vulns.filter((v: any) => v.severity === 'CRITICAL' || v.risk === 'critical').length,
      HIGH: vulns.filter((v: any) => v.severity === 'HIGH' || v.risk === 'high').length,
      MEDIUM: vulns.filter((v: any) => v.severity === 'MEDIUM' || v.risk === 'medium').length,
      LOW: vulns.filter((v: any) => v.severity === 'LOW' || v.risk === 'low').length,
      INFO: vulns.filter((v: any) => v.severity === 'INFO' || v.risk === 'info').length,
    };

    // Build vulnerability items
    const vulnItems = vulns.length > 0 ? vulns.map((v: any, i: number) => ({
      id: `${tool.id}-${i}`,
      title: v.title || v.name || v.type || 'Finding',
      severity: (v.severity || v.risk || 'MEDIUM').toUpperCase(),
      category: v.category || tool.id.toUpperCase(),
      cvssScore: v.cvssScore || v.score,
      location: v.location || v.url || v.parameter || target,
      verificationStatus: 'VERIFIED_TRUE_POSITIVE',
      description: v.description || v.evidence || v.detail || '',
      discoveredAt: new Date().toISOString()
    })) : [{
      id: `${tool.id}-summary`,
      title: `${tool.name} Execution Summary`,
      severity: 'INFO',
      category: 'TOOL_EXECUTION',
      cvssScore: 0,
      location: target,
      verificationStatus: 'VERIFIED_TRUE_POSITIVE',
      description: `Tool executed successfully on ${target}. ${executionResult.summary || executionResult.message || 'Scan completed.'}`,
      discoveredAt: new Date().toISOString()
    }];

    const reportContent = generateHtmlReportForTool(tool, {
      vulns: vulnItems,
      severityCounts,
      totalVulns: vulnItems.length,
      riskScore: Math.min(100, (severityCounts.CRITICAL * 25 + severityCounts.HIGH * 15 + severityCounts.MEDIUM * 8)),
      target,
      executedAt: executionResult.executedAt,
      meta: executionResult.meta
    });

    // Download the report
    const blob = new Blob([reportContent], { type: 'text/html' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `tool-report-${tool.id}-${new Date().toISOString().split('T')[0]}.html`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleReset = () => {
    setExecutionResult(null);
    setShowResults(false);
  };

  if (!tool) return null;

  const Icon = tool.icon;

  // Handler for dialog open/close with reset
  const handleDialogChange = (isOpen: boolean) => {
    if (!isOpen) {
      onClose();
      handleReset();
    }
  };

  return (
    <Dialog open={open} onOpenChange={handleDialogChange}>
      <DialogContent className="max-w-4xl max-h-[90vh] overflow-y-auto max-md:inset-y-0 max-md:rounded-none max-md:h-screen max-md:max-h-screen max-md:w-screen">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-3">
            <div className={`p-2.5 rounded-xl bg-gradient-to-br ${tool.color}`}>
              <Icon className="h-6 w-6 text-white" />
            </div>
            <div>
              <div>{tool.name}</div>
              <div className="text-sm font-normal text-muted-foreground flex items-center gap-2 mt-1">
                <Badge variant="outline" className="font-mono text-xs">:{tool.port}</Badge>
                <span className="flex items-center gap-1">
                  <div className={`w-2 h-2 rounded-full ${
                    tool.status === 'running' ? 'bg-blue-500 animate-pulse' :
                    tool.status === 'online' ? 'bg-emerald-500' : 'bg-gray-400'
                  }`} />
                  {tool.status}
                </span>
              </div>
            </div>
          </DialogTitle>
          <DialogDescription>{tool.description}</DialogDescription>
        </DialogHeader>

        {!showResults ? (
          /* ===== INPUT FORM ===== */
          <div className="space-y-6 py-4">
            {/* Target Input */}
            <div className="space-y-2">
              <label className="text-sm font-semibold flex items-center gap-2">
                <Target className="h-4 w-4 text-primary" /> Target
              </label>
              <Input
                placeholder="Enter URL, IP address, or domain... (e.g., https://www.pappers.fr/dirigeant/francis_jouneau_1961-11)"
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                className="font-mono"
              />
              <p className="text-xs text-muted-foreground">
                Examples: https://example.com, 192.168.1.1, example.com
              </p>
            </div>

            {/* Configuration Options */}
            <div className="space-y-3">
              <label className="text-sm font-semibold flex items-center gap-2">
                <Settings className="h-4 w-4 text-primary" /> Configuration Options
              </label>
              <div className="grid grid-cols-2 gap-3">
                {tool.features.map(feature => (
                  <label
                    key={feature}
                    className="flex items-center gap-2 p-2.5 rounded-lg border border-border/50 hover:bg-accent/30 cursor-pointer transition-colors"
                  >
                    <Checkbox
                      checked={config[feature] || false}
                      onCheckedChange={(checked) =>
                        setConfig(prev => ({ ...prev, [feature]: checked === true }))
                      }
                    />
                    <span className="text-sm">{feature}</span>
                  </label>
                ))}
              </div>
            </div>

            {/* Advanced Options */}
            <details className="group">
              <summary className="cursor-pointer text-sm font-semibold flex items-center gap-2 list-none">
                <ChevronRight className="h-4 w-4 transition-transform group-open:rotate-90" />
                Advanced Options
              </summary>
              <div className="mt-3 p-4 rounded-lg bg-muted/30 border border-border/50 space-y-3">
                <div className="grid grid-cols-2 gap-4">
                  <div className="space-y-1">
                    <label className="text-xs font-medium">Timeout (seconds)</label>
                    <Input type="number" defaultValue={30} className="font-mono text-sm" />
                  </div>
                  <div className="space-y-1">
                    <label className="text-xs font-medium">Concurrency</label>
                    <Input type="number" defaultValue={10} className="font-mono text-sm" />
                  </div>
                  <div className="space-y-1">
                    <label className="text-xs font-medium">Rate Limit (req/s)</label>
                    <Input type="number" defaultValue={100} className="font-mono text-sm" />
                  </div>
                  <div className="space-y-1">
                    <label className="text-xs font-medium">Max Depth</label>
                    <Input type="number" defaultValue={3} className="font-mono text-sm" />
                  </div>
                </div>
              </div>
            </details>
          </div>
        ) : (
          /* ===== RESULTS VIEW ===== */
          <div className="space-y-6 py-4">
            {/* ⚠️ SIMULATION MODE WARNING - Only shown when results are fake */}
            {executionResult.meta?.isSimulated && (
              <div className="p-4 rounded-lg bg-amber-500/10 border border-amber-500/40 animate-pulse">
                <div className="flex items-start gap-3">
                  <div className="p-2 rounded-full bg-amber-500/20 flex-shrink-0">
                    <AlertTriangle className="h-5 w-5 text-amber-500" />
                  </div>
                  <div className="flex-1">
                    <p className="font-bold text-amber-700 dark:text-amber-400">
                      ⚠️ SIMULATION MODE - NOT A REAL SCAN
                    </p>
                    <p className="text-sm text-amber-600 dark:text-amber-500 mt-1">
                      {executionResult.meta?.warningDetails || executionResult.meta?.warning || 'The security scanner service is not running. The results below are DEMO DATA only, not from an actual security scan.'}
                    </p>
                    <div className="mt-2 p-2 rounded bg-amber-500/10 text-xs font-mono text-amber-700 dark:text-amber-400">
                      Target "{executionResult.target}" was NOT actually scanned. Start the microservices to perform real scans.
                    </div>
                  </div>
                  <Badge variant="outline" className="bg-amber-500/20 border-amber-500/50 text-amber-600 flex-shrink-0">
                    DEMO
                  </Badge>
                </div>
              </div>
            )}

            {/* Success Header */}
            <div className={`flex items-center justify-between p-4 rounded-lg border ${executionResult.meta?.isSimulated ? 'bg-amber-500/10 border-amber-500/30' : 'bg-emerald-500/10 border-emerald-500/30'}`}>
              <div className="flex items-center gap-3">
                <div className={`p-2 rounded-full ${executionResult.meta?.isSimulated ? 'bg-amber-500/20' : 'bg-emerald-500/20'}`}>
                  {executionResult.meta?.isSimulated ? (
                    <AlertTriangle className="h-5 w-5 text-amber-500" />
                  ) : (
                    <CheckCircle2 className="h-5 w-5 text-emerald-500" />
                  )}
                </div>
                <div>
                  <p className={`font-semibold ${executionResult.meta?.isSimulated ? 'text-amber-700 dark:text-amber-400' : 'text-emerald-700 dark:text-emerald-400'}`}>
                    {executionResult.meta?.isSimulated ? 'Demo Results Returned (Not Real)' : 'Scan Completed Successfully'}
                  </p>
                  <p className="text-sm text-muted-foreground">Target: {executionResult.target}</p>
                </div>
              </div>
              <Badge variant="outline" className={`${executionResult.meta?.isSimulated ? 'bg-amber-500/10 border-amber-500/30 text-amber-600' : 'bg-emerald-500/10 border-emerald-500/30 text-emerald-600'}`}>
                {executionResult.meta?.executionTimeMs || 'N/A'}ms
              </Badge>
            </div>

            {/* Findings Summary */}
            {(executionResult.vulnerabilities?.length > 0 || executionResult.findings?.length > 0) && (
              <div className="space-y-3">
                <h4 className="font-semibold flex items-center gap-2">
                  <Bug className="h-4 w-4 text-orange-500" />
                  Findings Summary
                </h4>
                <div className="grid grid-cols-5 gap-2">
                  {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].map(sev => {
                    const count = [...(executionResult.vulnerabilities || []), ...(executionResult.findings || [])]
                      .filter((v: any) => (v.severity || v.risk || '').toUpperCase() === sev).length;
                    return (
                      <div key={sev} className={`p-2 rounded-lg text-center ${
                        sev === 'CRITICAL' ? 'bg-red-500/10' :
                        sev === 'HIGH' ? 'bg-orange-500/10' :
                        sev === 'MEDIUM' ? 'bg-yellow-500/10' :
                        sev === 'LOW' ? 'bg-blue-500/10' : 'bg-gray-500/10'
                      }`}>
                        <p className={`text-lg font-bold tabular-nums ${
                          sev === 'CRITICAL' ? 'text-red-500' :
                          sev === 'HIGH' ? 'text-orange-500' :
                          sev === 'MEDIUM' ? 'text-yellow-500' :
                          sev === 'LOW' ? 'text-blue-500' : 'text-gray-500'
                        }`}>{count}</p>
                        <p className="text-[10px] text-muted-foreground">{sev}</p>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            {/* Vulnerabilities List */}
            {(executionResult.vulnerabilities?.length > 0 || executionResult.findings?.length > 0) ? (
              <div className="space-y-3 max-h-[300px] overflow-y-auto">
                <h4 className="font-semibold flex items-center gap-2">
                  <ListFilter className="h-4 w-4 text-primary" />
                  Detailed Findings
                </h4>
                <div className="space-y-2">
                  {[...(executionResult.vulnerabilities || []), ...(executionResult.findings || [])].map((v: any, i: number) => (
                    <div key={i} className="p-3 rounded-lg bg-muted/30 border border-border/50 space-y-1">
                      <div className="flex items-start justify-between gap-2">
                        <span className="font-medium text-sm">{v.title || v.name || v.type || 'Finding'}</span>
                        <Badge 
                          variant="outline" 
                          className={`text-[10px] ${
                            (v.severity || v.risk || '').toUpperCase() === 'CRITICAL' ? 'border-red-500/50 text-red-500' :
                            (v.severity || v.risk || '').toUpperCase() === 'HIGH' ? 'border-orange-500/50 text-orange-500' : ''
                          }`}
                        >
                          {v.severity || v.risk || 'INFO'}
                        </Badge>
                      </div>
                      {v.description && (
                        <p className="text-xs text-muted-foreground line-clamp-2">{v.description}</p>
                      )}
                      {v.location && (
                        <p className="text-[10px] font-mono text-muted-foreground">📍 {v.location}</p>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            ) : (
              <div className={`p-8 text-center border border-dashed rounded-lg ${executionResult.meta?.isSimulated ? 'bg-amber-500/5 border-amber-500/30' : ''}`}>
                <CheckCircle2 className={`h-12 w-12 mx-auto mb-3 ${executionResult.meta?.isSimulated ? 'text-amber-500/30' : 'opacity-30'}`} />
                <p className={`font-medium ${executionResult.meta?.isSimulated ? 'text-amber-700 dark:text-amber-400' : ''}`}>
                  {executionResult.meta?.isSimulated ? 'No Real Scan Performed' : 'No vulnerabilities found'}
                </p>
                <p className="text-sm mt-1">
                  {executionResult.meta?.isSimulated 
                    ? 'Demo data cannot find real issues - start microservices for actual scanning'
                    : 'The target appears secure for this check'}
                </p>
              </div>
            )}

            {/* Raw Data (Collapsible) */}
            {executionResult.rawData && (
              <details className="group">
                <summary className="cursor-pointer text-sm font-semibold flex items-center gap-2 list-none">
                  <Code className="h-4 w-4" />
                  Raw Response Data
                </summary>
                <pre className="mt-3 p-4 rounded-lg bg-black/5 dark:bg-white/5 text-xs font-mono overflow-x-auto max-h-[200px] overflow-y-auto">
                  {typeof executionResult.rawData === 'string' 
                    ? executionResult.rawData 
                    : JSON.stringify(executionResult.rawData, null, 2)
                  }
                </pre>
              </details>
            )}
          </div>
        )}

        <DialogFooter className="gap-2">
          {!showResults ? (
            <>
              <Button variant="outline" onClick={onClose}>
                Cancel
              </Button>
              <Button
                onClick={handleLaunch}
                disabled={!target.trim() || isLaunching}
                className="gap-2 bg-gradient-to-r from-primary to-purple-600 hover:opacity-90"
              >
                {isLaunching ? (
                  <>
                    <RefreshCw className="h-4 w-4 animate-spin" />
                    Launching...
                  </>
                ) : (
                  <>
                    <Play className="h-4 w-4" />
                    Launch {tool.name}
                  </>
                )}
              </Button>
            </>
          ) : (
            <>
              <Button variant="outline" onClick={handleReset} className="gap-2">
                <RotateCcw className="h-4 w-4" />
                Scan Again
              </Button>
              <Button variant="outline" onClick={onClose} className="gap-2">
                Close
              </Button>
              <Button 
                onClick={handleGenerateReport}
                className="gap-2 bg-gradient-to-r from-primary to-purple-600 hover:opacity-90"
              >
                <Download className="h-4 w-4" />
                Export Report
              </Button>
            </>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// ============================================================================
// MAIN DASHBOARD COMPONENT
// ============================================================================

export default function SecurityAuditDashboard() {
  // Mobile detection hook
  const isMobileDevice = useMobileHook();
  
  // State
  const [dashboardData, setDashboardData] = useState<DashboardData | null>(null);
  const [loading, setLoading] = useState(true);
  const [activeView, setActiveView] = useState('dashboard');
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [theme, setTheme] = useState<'light' | 'dark'>('dark');
  const [selectedTool, setSelectedTool] = useState<SecurityTool | null>(null);
  const [toolModalOpen, setToolModalOpen] = useState(false);
  const [isRefreshing, setIsRefreshing] = useState(false);

  // Scan form state
  const [scanName, setScanName] = useState('');
  const [scanTargets, setScanTargets] = useState('');
  const [scanType, setScanType] = useState('COMPREHENSIVE');
  const [isCreatingScan, setIsCreatingScan] = useState(false);
  const [selectedModules, setSelectedModules] = useState<string[]>([
    'port-scanner', 'web-scanner', 'tls-analyzer'
  ]);

  // Vulnerability filters
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [categoryFilter, setCategoryFilter] = useState<string>('all');
  const [searchFilter, setSearchFilter] = useState('');

  // Fetch dashboard data
  const fetchDashboardData = useCallback(async () => {
    try {
      const response = await fetch('/api/dashboard');
      const result = await safeJsonParse(response);
      
      if (result && result.success) {
        setDashboardData(result.data);
      }
    } catch (error) {
      console.error('Failed to fetch dashboard data:', error);
    } finally {
      setLoading(false);
      setIsRefreshing(false);
    }
  }, []);

  useEffect(() => {
    fetchDashboardData();
    
    // Auto-refresh every 15 seconds for real-time updates
    const interval = setInterval(fetchDashboardData, 15000);
    return () => clearInterval(interval);
  }, [fetchDashboardData]);

  // Theme initialization
  useEffect(() => {
    document.documentElement.classList.toggle('dark', theme === 'dark');
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [theme]);


  // Create new scan
  const handleCreateScan = async () => {
    if (!scanName.trim() || !scanTargets.trim()) return;

    setIsCreatingScan(true);
    try {
      const targets = scanTargets.split('\n').filter(t => t.trim());
      
      const response = await fetch('/api/scans', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: scanName,
          targets,
          scanType,
          config: {
            modules: selectedModules,
          },
        }),
      });

      const result = await safeJsonParse(response);
      
      if (result && result.success) {
        // Execute the scan immediately with action=execute
        const execResponse = await fetch(`/api/scans/${result.data.id}`, { 
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ action: 'execute' }),
        });
        const execResult = await safeJsonParse(execResponse);
        
        // Reset form and refresh data
        setScanName('');
        setScanTargets('');
        await fetchDashboardData();
        
        setActiveView('scans');
      } else {
        alert(`Error: ${result?.error || 'Unknown error'}`);
      }
    } catch (error) {
      console.error('Failed to create scan:', error);
      alert('Failed to create scan');
    } finally {
      setIsCreatingScan(false);
    }
  };

  // Launch a tool
  const handleLaunchTool = (tool: SecurityTool) => {
    setSelectedTool(tool);
    setToolModalOpen(true);
  };

  // Execute a scan
  const handleExecuteScan = async (scanId: string) => {
    try {
      await fetch(`/api/scans/${scanId}`, { method: 'POST' });
      await fetchDashboardData();
    } catch (error) {
      console.error('Failed to execute scan:', error);
    }
  };

  // Export state
  const [isExporting, setIsExporting] = useState(false);
  
  // New: Scan-based report generation state
  const [selectedScanForReport, setSelectedScanForReport] = useState<string>('');
  const [isGeneratingReport, setIsGeneratingReport] = useState(false);
  const [reportPreviewData, setReportPreviewData] = useState<any>(null);
  
  // Report Customization state
  const [reportCustomization, setReportCustomization] = useState<ReportCustomizationType>(DEFAULT_CUSTOMIZATION);
  const [reportCustomizerOpen, setReportCustomizerOpen] = useState(false);
  
  // Scan Details Modal state
  const [scanDetailsModalOpen, setScanDetailsModalOpen] = useState(false);
  const [selectedScanForDetails, setSelectedScanForDetails] = useState<any>(null);
  const [scanDetailsLoading, setScanDetailsLoading] = useState(false);

  // View scan details handler
  const handleViewScanDetails = async (scanId: string) => {
    setSelectedScanForDetails(null);
    setScanDetailsModalOpen(true);
    setScanDetailsLoading(true);
    
    try {
      // Fetch detailed scan data
      const response = await fetch(`/api/reports/scan/${scanId}`);
      const result = await safeJsonParse(response);
      
      if (result && result.success) {
        setSelectedScanForDetails(result.data);
      } else {
        // Fallback to basic scan info from dashboard
        const scan = data?.recentScans?.find((s: ScanItem) => s.id === scanId);
        if (scan) {
          setSelectedScanForDetails({ scan, vulnerabilities: [], statistics: { totalVulns: 0, severityCounts: {}, riskScore: 0 } });
        }
      }
    } catch (error) {
      console.error('Error fetching scan details:', error);
    } finally {
      setScanDetailsLoading(false);
    }
  };

  // NEW: Generate report based on selected scan (fetches actual data from API)
  const handleGenerateScanReport = async () => {
    if (!selectedScanForReport) return;
    
    setIsGeneratingReport(true);
    setReportPreviewData(null);
    
    try {
      // Fetch actual scan data from the new API endpoint
      const response = await fetch(`/api/reports/scan/${selectedScanForReport}`);
      const result = await safeJsonParse(response);
      
      if (result && result.success) {
        setReportPreviewData(result.data);
        
        // Also generate and save the report to database
        await fetch(`/api/reports/scan/${selectedScanForReport}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ format: 'HTML', reportType: 'full' }),
        });
      } else {
        alert('Failed to load scan data. Please try again.');
      }
    } catch (error) {
      console.error('Error generating scan report:', error);
      alert('Error generating report. Please try again.');
    } finally {
      setIsGeneratingReport(false);
    }
  };

  // NEW: Download scan report in different formats
  const downloadScanReport = async (format: string) => {
    if (!selectedScanForReport || !reportPreviewData) return;
    
    setIsExporting(true);
    try {
      const { scan, vulnerabilities, statistics } = reportPreviewData;
      
      if (format === 'html' || format === 'pdf') {
        // Generate HTML report from actual data with customization
        const content = generateHtmlReportFromData(scan, vulnerabilities, statistics, format);
        const filename = `${reportCustomization.projectName || reportCustomization.clientName || 'security-report'}-${new Date(reportCustomization.reportDate || new Date()).toISOString().split('T')[0]}.html`;
        downloadFile(content, filename, 'text/html');
      } else if (format === 'json') {
        const content = JSON.stringify({ ...reportPreviewData, customization: reportCustomization }, null, 2);
        const filename = `security-report-${scan.name}-${new Date().toISOString().split('T')[0]}.json`;
        downloadFile(content, filename, 'application/json');
      } else if (format === 'csv') {
        const content = generateCsvFromVulns(vulnerabilities);
        const filename = `security-report-${scan.name}-${new Date().toISOString().split('T')[0]}.csv`;
        downloadFile(content, filename, 'text/csv');
      }
    } catch (error) {
      console.error('Error downloading report:', error);
      alert('Failed to download report.');
    } finally {
      setIsExporting(false);
    }
  };

  // NEW: Download customized report via API
  const downloadCustomizedReport = async (format: string = 'html') => {
    if (!selectedScanForReport && !reportPreviewData) return;
    
    setIsExporting(true);
    try {
      const response = await fetch('/api/reports/export', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scanId: selectedScanForReport,
          format,
          reportType: 'full',
          customization: reportCustomization,
        }),
      });
      
      if (response.ok) {
        const blob = await response.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = response.headers.get('Content-Disposition')?.split('filename=')[1]?.replace(/"/g, '') || `custom-report.${format}`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
      } else {
        throw new Error('Failed to generate report');
      }
    } catch (error) {
      console.error('Error downloading customized report:', error);
      alert('Failed to generate customized report.');
    } finally {
      setIsExporting(false);
    }
  };

  // Handle apply from customizer - generates the report
  const handleApplyCustomization = () => {
    setReportCustomizerOpen(false);
    // Download the customized report
    downloadCustomizedReport('html');
  };

  // Helper: Generate HTML report from actual scan data
  const generateHtmlReportFromData = (scan: any, vulns: any[], stats: any, format: string): string => {
    const riskLevel = stats.riskScore >= 70 ? 'CRITICAL' : stats.riskScore >= 50 ? 'HIGH' : stats.riskScore >= 30 ? 'MEDIUM' : 'LOW';
    const riskColor = stats.riskScore >= 70 ? '#dc2626' : stats.riskScore >= 50 ? '#ea580c' : stats.riskScore >= 30 ? '#ca8a04' : '#16a34a';
    
    const vulnRows = vulns.length > 0 ? vulns.slice(0, 100).map((v: any) => `
      <tr>
        <td><span style="color:${v.severity === 'CRITICAL' ? '#dc2626' : v.severity === 'HIGH' ? '#ea580c' : v.severity === 'MEDIUM' ? '#ca8a04' : '#2563eb'};font-weight:600">${v.severity}</span></td>
        <td>${v.title || '-'}</td>
        <td>${v.category || '-'}</td>
        <td>${v.cvssScore || '-'}</td>
        <td style="font-size:11px">${v.location || '-'}</td>
        <td>${v.verificationStatus || '-'}</td>
      </tr>`).join('') : '<tr><td colspan="6" style="text-align:center;padding:20px;color:#64748b">No vulnerabilities found</td></tr>';

    return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Security Audit Report - ${scan.name}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; line-height: 1.6; color: #1e293b; background: #f8fafc; padding: 20px; }
    .container { max-width: 1100px; margin: 0 auto; background: white; border-radius: 12px; box-shadow: 0 4px 24px rgba(0,0,0,0.08); overflow: hidden; }
    .header { background: linear-gradient(135deg, #1e40af 0%, #7c3aed 100%); color: white; padding: 40px; text-align: center; }
    .header h1 { font-size: 28px; font-weight: 700; }
    .risk-section { padding: 30px 40px; }
    .risk-header { display: flex; align-items: center; gap: 20px; }
    .risk-score { width: 100px; height: 100px; border-radius: 50%; display: flex; align-items: center; justify-content: center; font-size: 32px; font-weight: 800; color: white; background: ${riskColor}; }
    .stats-grid { display: grid; grid-template-columns: repeat(5, 1fr); gap: 16px; margin-top: 24px; }
    .stat-card { padding: 16px; border-radius: 10px; text-align: center; }
    .stat-card.critical { background: #fef2f2; } .stat-card.high { background: #fff7ed; }
    .stat-card.medium { background: #fefce8; } .stat-card.low { background: #eff6ff; } .stat-card.info { background: #f8fafc; }
    .section { padding: 30px 40px; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { padding: 12px 14px; text-align: left; border-bottom: 1px solid #e2e8f0; }
    th { background: #f8fafc; font-weight: 600; }
    @media print { body { padding: 0; } .container { box-shadow: none; } }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>🛡️ Security Audit Report</h1>
      <p>${scan.name} | Generated: ${new Date().toLocaleString()}</p>
    </div>
    <div class="risk-section">
      <div class="risk-header">
        <div class="risk-score">${stats.riskScore}</div>
        <div>
          <h2>Overall Risk: ${riskLevel}</h2>
          <p style="color:#64748b">${stats.totalVulns} vulnerabilities found across ${scan.totalTargets} target(s)</p>
        </div>
      </div>
      <div class="stats-grid">
        <div class="stat-card critical"><div style="font-size:24px;font-weight:700;color:#dc2626">${stats.severityCounts.CRITICAL}</div><div style="font-size:11px;color:#64748b">Critical</div></div>
        <div class="stat-card high"><div style="font-size:24px;font-weight:700;color:#ea580c">${stats.severityCounts.HIGH}</div><div style="font-size:11px;color:#64748b">High</div></div>
        <div class="stat-card medium"><div style="font-size:24px;font-weight:700;color:#ca8a04">${stats.severityCounts.MEDIUM}</div><div style="font-size:11px;color:#64748b">Medium</div></div>
        <div class="stat-card low"><div style="font-size:24px;font-weight:700;color:#2563eb">${stats.severityCounts.LOW}</div><div style="font-size:11px;color:#64748b">Low</div></div>
        <div class="stat-card info"><div style="font-size:24px;font-weight:700;color:#64748b">${stats.severityCounts.INFO}</div><div style="font-size:11px;color:#64748b">Info</div></div>
      </div>
    </div>
    <div class="section">
      <h2>Vulnerability Findings (${stats.totalVulns})</h2>
      <table>
        <thead><tr><th>Severity</th><th>Title</th><th>Category</th><th>CVSS</th><th>Location</th><th>Status</th></tr></thead>
        <tbody>${vulnRows}</tbody>
      </table>
    </div>
  </div>
</body>
</html>`;
  };

  // Helper: Generate CSV from vulnerabilities
  const generateCsvFromVulns = (vulns: any[]): string => {
    const header = 'Severity,Title,Category,CVSS Score,Location,Verification Status,Discovered At\n';
    const rows = vulns.map(v => 
      `${v.severity},"${(v.title || '').replace(/"/g, '""')}",${v.category || ''},${v.cvssScore || ''},"${(v.location || '').replace(/"/g, '""')}",${v.verificationStatus || ''},${v.discoveredAt || ''}`
    ).join('\n');
    return header + rows;
  };

  // Generate and export security reports
  const handleExportReport = async (reportType: 'executive' | 'technical' | 'compliance' | 'full', format: string) => {
    setIsExporting(true);
    
    try {
      // If a scan is selected, use actual scan data
      if (selectedScanForReport && reportPreviewData) {
        const { scan, vulnerabilities, statistics } = reportPreviewData;
        const content = generateHtmlReportFromData(scan, vulnerabilities, statistics, format);
        const filename = `security-report-${scan.name}-${new Date().toISOString().split('T')[0]}.html`;
        downloadFile(content, filename, 'text/html');
        setIsExporting(false);
        return;
      }
      
      // If scan selected but no preview data yet, fetch it first
      if (selectedScanForReport) {
        const response = await fetch(`/api/reports/scan/${selectedScanForReport}`);
        const result = await safeJsonParse(response);
        
        if (result && result.success) {
          const { scan, vulnerabilities, statistics } = result.data;
          setReportPreviewData(result.data);
          const content = generateHtmlReportFromData(scan, vulnerabilities, statistics, format);
          const filename = `security-report-${scan.name}-${new Date().toISOString().split('T')[0]}.html`;
          downloadFile(content, filename, 'text/html');
          setIsExporting(false);
          return;
        }
      }
      
      // Fallback: Use dashboard data (for backward compatibility)
      const vulns = data?.recentVulns || [];
      const scans = data?.recentScans || [];
      
      if (vulns.length === 0 && scans.length === 0) {
        alert('No scan data available. Please run a scan first before generating reports.');
        setIsExporting(false);
        return;
      }

      // Calculate statistics
      const severityCounts = {
        CRITICAL: vulns.filter(v => v.severity === 'CRITICAL').length,
        HIGH: vulns.filter(v => v.severity === 'HIGH').length,
        MEDIUM: vulns.filter(v => v.severity === 'MEDIUM').length,
        LOW: vulns.filter(v => v.severity === 'LOW').length,
        INFO: vulns.filter(v => v.severity === 'INFO').length,
      };
      
      const totalVulns = vulns.length;
      const riskScore = data?.riskScore || 0;
      const generatedAt = new Date().toISOString();
      
      // Determine target URL dynamically from available data
      let targetUrl: string;
      if (reportPreviewData?.targets && reportPreviewData.targets.length > 0) {
        // Get targets from selected scan's preview data
        targetUrl = reportPreviewData.targets.map((t: any) => t.targetValue).filter(Boolean).join(', ') || 'Unknown Target';
      } else if (selectedScanForReport) {
        // Try to get target from recentScans data
        const selectedScan = data?.recentScans?.find((s: ScanItem) => s.id === selectedScanForReport);
        targetUrl = selectedScan?.target || scanTargets || 'Unknown Target';
      } else {
        // Use current input or scan targets
        targetUrl = scanTargets || 'Unknown Target';
      }

      let content: string;
      let filename: string;
      let mimeType: string;

      switch (format.toLowerCase()) {
        case 'pdf':
          // Generate HTML content then convert to PDF via print or API
          content = generateHtmlReport(reportType, { vulns, scans, severityCounts, totalVulns, riskScore, generatedAt, targetUrl });
          filename = `security-report-${reportType}-${new Date().toISOString().split('T')[0]}.html`;
          mimeType = 'text/html';
          downloadFile(content, filename, mimeType);
          
          // Also try to generate PDF via API
          try {
            const pdfResponse = await fetch('/api/reports/generate-pdf', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ reportType, vulns, scans, severityCounts, totalVulns, riskScore, targetUrl })
            });
            if (pdfResponse.ok) {
              const blob = await pdfResponse.blob();
              const pdfUrl = URL.createObjectURL(blob);
              const a = document.createElement('a');
              a.href = pdfUrl;
              a.download = `security-report-${reportType}-${new Date().toISOString().split('T')[0]}.pdf`;
              document.body.appendChild(a);
              a.click();
              document.body.removeChild(a);
              URL.revokeObjectURL(pdfUrl);
            }
          } catch (pdfError) {
            console.log('PDF generation fallback to HTML');
          }
          break;

        case 'html':
          content = generateHtmlReport(reportType, { vulns, scans, severityCounts, totalVulns, riskScore, generatedAt, targetUrl });
          filename = `security-report-${reportType}-${new Date().toISOString().split('T')[0]}.html`;
          mimeType = 'text/html';
          downloadFile(content, filename, mimeType);
          break;

        case 'json':
          content = generateJsonReport(reportType, { vulns, scans, severityCounts, totalVulns, riskScore, generatedAt, targetUrl });
          filename = `security-report-${reportType}-${new Date().toISOString().split('T')[0]}.json`;
          mimeType = 'application/json';
          downloadFile(content, filename, mimeType);
          break;

        case 'csv':
          content = generateCsvReport(reportType, { vulns, scans, severityCounts, totalVulns, riskScore, generatedAt, targetUrl });
          filename = `security-report-${reportType}-${new Date().toISOString().split('T')[0]}.csv`;
          mimeType = 'text/csv';
          downloadFile(content, filename, mimeType);
          break;

        case 'xml':
          content = generateXmlReport(reportType, { vulns, scans, severityCounts, totalVulns, riskScore, generatedAt, targetUrl });
          filename = `security-report-${reportType}-${new Date().toISOString().split('T')[0]}.xml`;
          mimeType = 'application/xml';
          downloadFile(content, filename, mimeType);
          break;

        case 'markdown':
        default:
          content = generateMarkdownReport(reportType, { vulns, scans, severityCounts, totalVulns, riskScore, generatedAt, targetUrl });
          filename = `security-report-${reportType}-${new Date().toISOString().split('T')[0]}.md`;
          mimeType = 'text/markdown';
          downloadFile(content, filename, mimeType);
          break;
      }
    } catch (error) {
      console.error('Export failed:', error);
      alert('Failed to generate report. Please try again.');
    } finally {
      setIsExporting(false);
    }
  };

  // Helper function to download files
  const downloadFile = (content: string, filename: string, mimeType: string) => {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  // Generate report for a specific scan from history
  const handleExportScanReport = async (scanId: string, scanName?: string) => {
    setIsExporting(true);
    
    try {
      // Fetch scan details with vulnerabilities
      const response = await fetch(`/api/scans/${scanId}?includeDetails=true`);
      const result = await safeJsonParse(response);
      
      if (!result || !result.success) {
        // Fallback: generate report from dashboard data
        const scan = data?.recentScans?.find(s => s.id === scanId);
        if (scan) {
          generateReportFromDashboardData(scanId, scanName || scan.name);
        } else {
          alert('Scan not found. Please try again.');
        }
        return;
      }

      const scan = result.data;
      const vulns = scan.vulnerabilities || scan.targets?.flatMap((t: any) => t.asset?.vulnerabilities || []) || [];
      
      if (vulns.length === 0) {
        // Use dashboard vulns as fallback
        generateReportFromDashboardData(scanId, scanName || scan.name);
        return;
      }

      // Generate report with actual scan data
      const severityCounts = {
        CRITICAL: vulns.filter((v: any) => v.severity === 'CRITICAL').length,
        HIGH: vulns.filter((v: any) => v.severity === 'HIGH').length,
        MEDIUM: vulns.filter((v: any) => v.severity === 'MEDIUM').length,
        LOW: vulns.filter((v: any) => v.severity === 'LOW').length,
        INFO: vulns.filter((v: any) => v.severity === 'INFO').length,
      };

      const reportContent = generateHtmlReport('full', {
        vulns,
        scans: [scan],
        severityCounts,
        totalVulns: vulns.length,
        riskScore: scan.riskScore || data?.riskScore || 0,
        generatedAt: new Date().toISOString(),
        targetUrl: scan.targets?.[0]?.targetValue || 'Multiple Targets'
      });

      downloadFile(reportContent, `security-scan-${scanId}-${new Date().toISOString().split('T')[0]}.html`, 'text/html');
      
    } catch (error) {
      console.error('Failed to export scan report:', error);
      // Fallback to dashboard data
      const scan = data?.recentScans?.find(s => s.id === scanId);
      if (scan) {
        generateReportFromDashboardData(scanId, scanName || scan.name);
      }
    } finally {
      setIsExporting(false);
    }
  };

  // Fallback: Generate report from dashboard data
  const generateReportFromDashboardData = (scanId: string, scanName: string) => {
    const vulns = data?.recentVulns || [];
    const severityCounts = {
      CRITICAL: vulns.filter(v => v.severity === 'CRITICAL').length,
      HIGH: vulns.filter(v => v.severity === 'HIGH').length,
      MEDIUM: vulns.filter(v => v.severity === 'MEDIUM').length,
      LOW: vulns.filter(v => v.severity === 'LOW').length,
      INFO: vulns.filter(v => v.severity === 'INFO').length,
    };

    const reportContent = generateHtmlReport('full', {
      vulns,
      scans: data?.recentScans || [],
      severityCounts,
      totalVulns: vulns.length,
      riskScore: data?.riskScore || 0,
      generatedAt: new Date().toISOString(),
      targetUrl: scanTargets || 'Unknown Target'
    });

    downloadFile(reportContent, `security-scan-${scanName}-${new Date().toISOString().split('T')[0]}.html`, 'text/html');
  };

  // Generate DETAILED TECHNICAL REPORT with all findings, evidence, and remediation
  const handleGenerateDetailedTechnicalReport = async () => {
    if (!selectedScanForReport) {
      alert('Please select a scan first.');
      return;
    }
    
    setIsExporting(true);
    
    try {
      // Fetch the comprehensive technical report from the API
      const response = await fetch(`/api/reports/scan/${selectedScanForReport}/technical`);
      
      if (!response.ok) {
        throw new Error(`Failed to generate report: ${response.statusText}`);
      }
      
      // Get the HTML content
      const htmlContent = await response.text();
      
      // Create and download the file
      const blob = new Blob([htmlContent], { type: 'text/html;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `detailed-technical-report-${selectedScanForReport}-${new Date().toISOString().split('T')[0]}.html`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      
    } catch (error) {
      console.error('Failed to generate detailed technical report:', error);
      alert('Failed to generate detailed technical report. Please try again.');
    } finally {
      setIsExporting(false);
    }
  };

  // Generate report for individual tool execution
  const handleGenerateToolReport = async (toolId: string, toolName: string, resultData: any) => {
    setIsExporting(true);
    
    try {
      // Extract vulnerabilities from tool result
      const vulns = resultData?.vulnerabilities || resultData?.findings?.map((f: any, i: number) => ({
        id: `${toolId}-${i}`,
        title: f.title || f.name || f.type || 'Finding',
        severity: f.severity || f.risk || 'MEDIUM',
        category: f.category || toolId.toUpperCase(),
        cvssScore: f.cvssScore || f.score,
        location: f.location || f.url || f.parameter || scanTargets,
        verificationStatus: 'VERIFIED_TRUE_POSITIVE',
        description: f.description || f.evidence || f.detail || '',
        discoveredAt: new Date().toISOString()
      })) || [];

      // If no vulns found, create a summary report
      if (vulns.length === 0) {
        vulns.push({
          id: `${toolId}-summary`,
          title: `${toolName} Execution Summary`,
          severity: 'INFO',
          category: 'TOOL_EXECUTION',
          cvssScore: 0,
          location: resultData?.target || 'N/A',
          verificationStatus: 'VERIFIED_TRUE_POSITIVE',
          description: `Tool executed successfully. ${resultData?.summary || resultData?.message || 'No vulnerabilities found.'}`,
          discoveredAt: new Date().toISOString()
        });
      }

      const severityCounts = {
        CRITICAL: vulns.filter((v: any) => v.severity === 'CRITICAL').length,
        HIGH: vulns.filter((v: any) => v.severity === 'HIGH').length,
        MEDIUM: vulns.filter((v: any) => v.severity === 'MEDIUM').length,
        LOW: vulns.filter((v: any) => v.severity === 'LOW').length,
        INFO: vulns.filter((v: any) => v.severity === 'INFO').length,
      };

      const reportContent = generateHtmlReport('technical', {
        vulns,
        scans: [],
        severityCounts,
        totalVulns: vulns.length,
        riskScore: Math.min(100, (severityCounts.CRITICAL * 25 + severityCounts.HIGH * 15 + severityCounts.MEDIUM * 8)),
        generatedAt: new Date().toISOString(),
        targetUrl: resultData?.target || scanTargets || 'Unknown Target'
      });

      downloadFile(reportContent, `tool-report-${toolId}-${new Date().toISOString().split('T')[0]}.html`, 'text/html');
      
    } catch (error) {
      console.error('Failed to generate tool report:', error);
      alert('Failed to generate tool report.');
    } finally {
      setIsExporting(false);
    }
  };

  // Filtered vulnerabilities
  const filteredVulnerabilities = useMemo(() => {
    if (!dashboardData?.recentVulns) return [];
    
    return dashboardData.recentVulns.filter(vuln => {
      if (severityFilter !== 'all' && vuln.severity !== severityFilter.toUpperCase()) return false;
      if (categoryFilter !== 'all' && vuln.category !== categoryFilter.toUpperCase()) return false;
      if (searchFilter && !vuln.title.toLowerCase().includes(searchFilter.toLowerCase())) return false;
      return true;
    });
  }, [dashboardData?.recentVulns, severityFilter, categoryFilter, searchFilter]);

  // Loading state
  if (loading) {
    return (
      <div className="min-h-screen bg-background flex items-center justify-center">
        <div className="flex flex-col items-center gap-6">
          <div className="relative">
            <Shield className="h-16 w-16 text-primary animate-pulse" />
            <div className="absolute inset-0 bg-primary/20 blur-xl rounded-full animate-ping" />
          </div>
          <div className="space-y-2 text-center">
            <p className="text-lg font-semibold">Initializing Security Platform</p>
            <p className="text-sm text-muted-foreground">Loading scanning engines...</p>
          </div>
          <Progress value={45} className="w-48 h-2" />
        </div>
      </div>
    );
  }

  const data = dashboardData;

  return (
    <div className={`min-h-screen bg-background flex ${theme === 'dark' ? 'dark' : ''}`}>
      {/* Sidebar */}
      <Sidebar
        isOpen={sidebarOpen}
        onClose={() => setSidebarOpen(false)}
        activeView={activeView}
        onViewChange={setActiveView}
        collapsed={sidebarCollapsed}
        onToggleCollapse={() => setSidebarCollapsed(!sidebarCollapsed)}
      />

      {/* Main content area */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Header */}
        <Header
          onMenuClick={() => setSidebarOpen(true)}
          onToggleTheme={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
          theme={theme}
          runningScans={data?.activeScans || 0}
          onRefresh={() => {
            setIsRefreshing(true);
            fetchDashboardData();
          }}
          onNewScan={() => setActiveView('scans')}
          isRefreshing={isRefreshing}
        />

        {/* Main Content */}
        <main className="flex-1 overflow-auto p-4 lg:p-6">
          {/* ===== DASHBOARD VIEW ===== */}
          {activeView === 'dashboard' && (
            <div className="space-y-6 max-w-7xl mx-auto">
              {/* Page Title */}
              <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
                <div>
                  <h1 className="text-2xl font-bold tracking-tight">Security Dashboard</h1>
                  <p className="text-sm text-muted-foreground mt-1">
                    Real-time overview of your security posture
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <Badge variant="outline" className="gap-1.5 px-3 py-1.5">
                    <Clock className="h-3.5 w-3.5" />
                    Last updated: {new Date().toLocaleTimeString()}
                  </Badge>
                </div>
              </div>

              {/* System Health Indicator - Dashboard View */}
              <SystemHealthIndicator variant="expanded" />

              {/* Quick Actions Row */}
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <Card 
                  className="bg-gradient-to-br from-emerald-500/10 to-teal-500/10 border-emerald-500/20 hover:shadow-lg transition-all cursor-pointer group"
                  onClick={() => setActiveView('discovery')}
                >
                  <CardContent className="p-4 flex items-center gap-4">
                    <div className="p-3 rounded-xl bg-gradient-to-br from-emerald-500 to-teal-600 text-white shadow-lg group-hover:scale-110 transition-transform">
                      <Radar className="h-5 w-5" />
                    </div>
                    <div className="flex-1">
                      <h3 className="font-semibold text-sm">Network Discovery</h3>
                      <p className="text-xs text-muted-foreground">Scan & discover infrastructure</p>
                    </div>
                    <ArrowUpRight className="h-4 w-4 text-muted-foreground group-hover:text-emerald-500" />
                  </CardContent>
                </Card>

                <Card 
                  className="bg-gradient-to-br from-blue-500/10 to-indigo-500/10 border-blue-500/20 hover:shadow-lg transition-all cursor-pointer group"
                  onClick={() => setActiveView('services')}
                >
                  <CardContent className="p-4 flex items-center gap-4">
                    <div className="p-3 rounded-xl bg-gradient-to-br from-blue-500 to-indigo-600 text-white shadow-lg group-hover:scale-110 transition-transform">
                      <Server className="h-5 w-5" />
                    </div>
                    <div className="flex-1">
                      <h3 className="font-semibold text-sm">Service Manager</h3>
                      <p className="text-xs text-muted-foreground">Start/stop security services</p>
                    </div>
                    <ArrowUpRight className="h-4 w-4 text-muted-foreground group-hover:text-blue-500" />
                  </CardContent>
                </Card>

                <Card 
                  className="bg-gradient-to-br from-purple-500/10 to-pink-500/10 border-purple-500/20 hover:shadow-lg transition-all cursor-pointer group"
                  onClick={() => {
                    // Find and click the New Scan button in header, or trigger the scan modal
                    const scanNameInput = document.querySelector('input[placeholder*="scan name"]');
                    if (scanNameInput) {
                      setActiveView('scans');
                    } else {
                      setActiveView('scans');
                    }
                  }}
                >
                  <CardContent className="p-4 flex items-center gap-4">
                    <div className="p-3 rounded-xl bg-gradient-to-br from-purple-500 to-pink-600 text-white shadow-lg group-hover:scale-110 transition-transform">
                      <Plus className="h-5 w-5" />
                    </div>
                    <div className="flex-1">
                      <h3 className="font-semibold text-sm">New Scan</h3>
                      <p className="text-xs text-muted-foreground">Launch security assessment</p>
                    </div>
                    <ArrowUpRight className="h-4 w-4 text-muted-foreground group-hover:text-purple-500" />
                  </CardContent>
                </Card>
              </div>

              {/* Stats Cards Row - Responsive: 2 cols mobile, 3 tablet, 6 desktop */}
              <div className="grid grid-cols-2 sm:grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3 md:gap-4">
                <StatCard
                  title="Total Vulns"
                  value={data?.totalVulnerabilities || 0}
                  icon={Bug}
                  subtitle={`${data?.severityBreakdown.critical || 0} critical`}
                  trend="up"
                  color="danger"
                />
                <StatCard
                  title="Risk Score"
                  value={data?.riskScore || 0}
                  icon={AlertTriangle}
                  subtitle="Overall risk level"
                  color={data?.riskScore && data.riskScore >= 60 ? 'danger' : data?.riskScore && data.riskScore >= 40 ? 'warning' : 'success'}
                />
                <StatCard
                  title="Active Scans"
                  value={data?.activeScans || 0}
                  icon={Radar}
                  subtitle={`${data?.completedScans || 0} completed`}
                  color="info"
                />
                <StatCard
                  title="Assets"
                  value={data?.totalAssets || 0}
                  icon={Server}
                  subtitle="In scope"
                  color="primary"
                />
                <StatCard
                  title="Services"
                  value={data?.totalServices || 0}
                  icon={Layers}
                  subtitle="Discovered"
                  color="warning"
                />
                <StatCard
                  title="Total Scans"
                  value={data?.totalScans || 0}
                  icon={BarChart3}
                  subtitle="All time"
                  color="success"
                />
              </div>

              {/* Severity Breakdown + Risk Gauge */}
              <div className="grid lg:grid-cols-3 gap-6">
                {/* Severity Distribution */}
                <Card className="lg:col-span-2 border-border/50">
                  <CardHeader className="pb-3">
                    <CardTitle className="text-base font-semibold flex items-center gap-2">
                      <PieChart className="h-5 w-5 text-primary" />
                      Severity Distribution
                    </CardTitle>
                  </CardHeader>
                  <CardContent>
                    <div className="space-y-4">
                      {[
                        { severity: 'CRITICAL', count: data?.severityBreakdown.critical || 0, max: Math.max(data?.severityBreakdown.critical || 1, data?.severityBreakdown.high || 1, data?.severityBreakdown.medium || 1), color: 'bg-red-500', textColor: 'text-red-500' },
                        { severity: 'HIGH', count: data?.severityBreakdown.high || 0, max: Math.max(data?.severityBreakdown.critical || 1, data?.severityBreakdown.high || 1, data?.severityBreakdown.medium || 1), color: 'bg-orange-500', textColor: 'text-orange-500' },
                        { severity: 'MEDIUM', count: data?.severityBreakdown.medium || 0, max: Math.max(data?.severityBreakdown.critical || 1, data?.severityBreakdown.high || 1, data?.severityBreakdown.medium || 1), color: 'bg-yellow-500', textColor: 'text-yellow-500' },
                        { severity: 'LOW', count: data?.severityBreakdown.low || 0, max: Math.max(data?.severityBreakdown.critical || 1, data?.severityBreakdown.high || 1, data?.severityBreakdown.medium || 1), color: 'bg-blue-500', textColor: 'text-blue-500' },
                        { severity: 'INFO', count: data?.severityBreakdown.info || 0, max: Math.max(data?.severityBreakdown.critical || 1, data?.severityBreakdown.high || 1, data?.severityBreakdown.medium || 1), color: 'bg-gray-500', textColor: 'text-gray-500' },
                      ].map((item) => (
                        <div key={item.severity} className="space-y-1.5">
                          <div className="flex items-center justify-between text-sm">
                            <span className="font-medium">{item.severity}</span>
                            <span className={`font-mono tabular-nums ${item.textColor}`}>{item.count}</span>
                          </div>
                          <div className="h-2.5 bg-muted rounded-full overflow-hidden">
                            <div
                              className={`h-full ${item.color} rounded-full transition-all duration-500`}
                              style={{ width: `${Math.min(100, (item.count / item.max) * 100)}%` }}
                            />
                          </div>
                        </div>
                      ))}
                    </div>
                  </CardContent>
                </Card>

                {/* Risk Gauge */}
                <Card className="border-border/50">
                  <CardHeader className="pb-3">
                    <CardTitle className="text-base font-semibold flex items-center gap-2">
                      <TrendingUp className="h-5 w-5 text-primary" />
                      Risk Assessment
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="flex items-center justify-center">
                    <RiskGauge score={data?.riskScore || 0} />
                  </CardContent>
                </Card>
              </div>

              {/* Quick Actions Grid */}
              <div>
                <h2 className="text-lg font-semibold mb-4 flex items-center gap-2">
                  <Zap className="h-5 w-5 text-primary" />
                  Quick Launch Tools
                </h2>
                <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 lg:grid-cols-6 gap-3">
                  {SECURITY_TOOLS.slice(0, 12).map(tool => (
                    <ToolCard key={tool.id} tool={tool} onLaunch={handleLaunchTool} />
                  ))}
                </div>
                <Button
                  variant="outline"
                  className="w-full mt-4"
                  onClick={() => setActiveView('tools')}
                >
                  View All {SECURITY_TOOLS.length} Tools →
                </Button>
              </div>

              {/* Recent Activity Feed */}
              <div className="grid lg:grid-cols-2 gap-6">
                {/* Recent Scans */}
                <Card className="border-border/50">
                  <CardHeader className="pb-3">
                    <div className="flex items-center justify-between">
                      <CardTitle className="text-base font-semibold flex items-center gap-2">
                        <Radar className="h-5 w-5 text-primary" />
                        Recent Scans
                      </CardTitle>
                      <Button variant="ghost" size="sm" onClick={() => setActiveView('scans')}>
                        View All
                      </Button>
                    </div>
                  </CardHeader>
                  <CardContent>
                    <div className="space-y-3">
                      {(data?.recentScans || []).slice(0, 5).map(scan => (
                        <div key={scan.id} className="flex items-center gap-3 p-2.5 rounded-lg bg-muted/30 hover:bg-muted/50 transition-colors">
                          <div className="p-2 rounded-lg bg-primary/10">
                            <Radar className="h-4 w-4 text-primary" />
                          </div>
                          <div className="flex-1 min-w-0">
                            <p className="text-sm font-medium truncate">{scan.name}</p>
                            <StatusBadge status={scan.status} />
                          </div>
                          <div className="text-right">
                            <p className="text-xs text-muted-foreground">
                              {scan.progress > 0 ? `${scan.progress}%` : '-'}
                            </p>
                            {scan.totalVulns > 0 && (
                              <Badge variant="destructive" className="text-[10px] mt-1">
                                {scan.totalVulns} vulns
                              </Badge>
                            )}
                          </div>
                        </div>
                      ))}
                      
                      {(!data?.recentScans || data.recentScans.length === 0) && (
                        <div className="py-8 text-center text-muted-foreground">
                          <Radar className="h-10 w-10 mx-auto mb-2 opacity-30" />
                          <p className="text-sm">No scans yet</p>
                        </div>
                      )}
                    </div>
                  </CardContent>
                </Card>

                {/* Critical Vulnerabilities */}
                <Card className="border-border/50">
                  <CardHeader className="pb-3">
                    <div className="flex items-center justify-between">
                      <CardTitle className="text-base font-semibold flex items-center gap-2">
                        <AlertOctagon className="h-5 w-5 text-red-500" />
                        Critical Findings
                      </CardTitle>
                      <Button variant="ghost" size="sm" onClick={() => setActiveView('vulnerabilities')}>
                        View All
                      </Button>
                    </div>
                  </CardHeader>
                  <CardContent>
                    <div className="space-y-3">
                      {(data?.criticalVulns || []).slice(0, 5).map(vuln => (
                        <div key={vuln.id} className="flex items-start gap-3 p-2.5 rounded-lg bg-red-500/5 border border-red-500/10">
                          <div className="p-2 rounded-lg bg-red-500/10 mt-0.5">
                            <AlertOctagon className="h-4 w-4 text-red-500" />
                          </div>
                          <div className="flex-1 min-w-0">
                            <p className="text-sm font-medium truncate">{vuln.title}</p>
                            <div className="flex items-center gap-2 mt-1">
                              <SeverityBadge severity="CRITICAL" />
                              {vuln.cvssScore && (
                                <span className="text-xs font-mono text-red-500">
                                  CVSS: {vuln.cvssScore}
                                </span>
                              )}
                            </div>
                            <p className="text-xs text-muted-foreground mt-1 truncate">
                              {vuln.asset?.ipAddress || vuln.asset?.hostname || 'Unknown asset'}
                            </p>
                          </div>
                        </div>
                      ))}
                      
                      {(!data?.criticalVulns || data.criticalVulns.length === 0) && (
                        <div className="py-8 text-center text-muted-foreground">
                          <ShieldCheck className="h-10 w-10 mx-auto mb-2 opacity-30 text-green-500" />
                          <p className="text-sm">No critical findings!</p>
                        </div>
                      )}
                    </div>
                  </CardContent>
                </Card>
              </div>
            </div>
          )}

          {/* ===== SCANS VIEW ===== */}
          {activeView === 'scans' && (
            <div className="space-y-6 max-w-7xl mx-auto">
              <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
                <div>
                  <h1 className="text-2xl font-bold tracking-tight">Scan Management</h1>
                  <p className="text-sm text-muted-foreground mt-1">
                    Configure and monitor security scans
                  </p>
                </div>
              </div>

              {/* New Scan Form */}
              <Card className="border-primary/20 bg-gradient-to-b from-primary/5 to-transparent">
                <CardHeader className="pb-4">
                  <CardTitle className="flex items-center gap-3 text-lg">
                    <div className="p-2 rounded-lg bg-gradient-to-br from-primary/10 to-purple-500/10">
                      <Crosshair className="h-5 w-5 text-primary" />
                    </div>
                    Launch New Security Scan
                  </CardTitle>
                  <CardDescription>Configure and execute a comprehensive security audit</CardDescription>
                </CardHeader>
                <CardContent className="space-y-6">
                  <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-6">
                    <div className="space-y-2">
                      <label className="text-sm font-semibold flex items-center gap-2">
                        <Target className="h-4 w-4 text-primary" /> Scan Name *
                      </label>
                      <Input
                        placeholder="e.g., Production Web Infrastructure Audit"
                        value={scanName}
                        onChange={(e) => setScanName(e.target.value)}
                        className="font-mono"
                      />
                    </div>
                    
                    <div className="space-y-2">
                      <label className="text-sm font-semibold flex items-center gap-2">
                        <Layers className="h-4 w-4 text-primary" /> Scan Type
                      </label>
                      <Select value={scanType} onValueChange={setScanType}>
                        <SelectTrigger className="font-mono">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="QUICK">Quick Scan</SelectItem>
                          <SelectItem value="COMPREHENSIVE">Comprehensive</SelectItem>
                          <SelectItem value="STEALTH">Stealth Mode</SelectItem>
                          <SelectItem value="CUSTOM">Custom</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>

                    <div className="space-y-2">
                      <label className="text-sm font-semibold flex items-center gap-2">
                        <Clock className="h-4 w-4 text-primary" /> Estimated Duration
                      </label>
                      <Input
                        value={
                          scanType === 'QUICK' ? '~5-15 minutes' :
                          scanType === 'COMPREHENSIVE' ? '~1-3 hours' :
                          scanType === 'STEALTH' ? '~2-4 hours' :
                          '~30-90 minutes'
                        }
                        readOnly
                        className="font-mono text-muted-foreground"
                      />
                    </div>
                  </div>

                  <div className="space-y-2">
                    <label className="text-sm font-semibold flex items-center gap-2">
                      <Globe className="h-4 w-4 text-primary" /> Targets (one per line) *
                    </label>
                    <Textarea
                      placeholder={"https://example.com\n192.168.1.0/24\napi.example.com"}
                      value={scanTargets}
                      onChange={(e) => setScanTargets(e.target.value)}
                      rows={4}
                      className="font-mono resize-none"
                    />
                  </div>

                  {/* Module Selection */}
                  <div className="space-y-3">
                    <label className="text-sm font-semibold flex items-center gap-2">
                      <Settings className="h-4 w-4 text-primary" /> Scan Modules
                    </label>
                    <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-4 gap-2">
                      {TOOL_CATEGORIES.map(cat => (
                        <div key={cat.id} className="space-y-1.5 p-3 rounded-lg border border-border/50">
                          <div className="flex items-center gap-2">
                            <cat.icon className={`h-4 w-4 ${cat.color}`} />
                            <span className="text-xs font-semibold">{cat.label}</span>
                          </div>
                          <div className="space-y-1">
                            {SECURITY_TOOLS.filter(t => t.category === cat.id).map(tool => (
                              <label key={tool.id} className="flex items-center gap-2 cursor-pointer">
                                <Checkbox
                                  checked={selectedModules.includes(tool.id)}
                                  onCheckedChange={(checked) => {
                                    if (checked) {
                                      setSelectedModules([...selectedModules, tool.id]);
                                    } else {
                                      setSelectedModules(selectedModules.filter(m => m !== tool.id));
                                    }
                                  }}
                                />
                                <span className="text-xs truncate">{tool.name}</span>
                              </label>
                            ))}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>

                  <div className="flex items-center gap-3 pt-2">
                    <Button
                      onClick={handleCreateScan}
                      disabled={!scanName.trim() || !scanTargets.trim() || isCreatingScan}
                      className="gap-2 bg-gradient-to-r from-primary to-purple-600 hover:opacity-90"
                    >
                      {isCreatingScan ? (
                        <>
                          <RefreshCw className="h-4 w-4 animate-spin" />
                          Creating...
                        </>
                      ) : (
                        <>
                          <Play className="h-4 w-4" />
                          Start Scan
                        </>
                      )}
                    </Button>
                    <Button variant="outline" onClick={() => {
                      setScanName('');
                      setScanTargets('');
                    }}>
                      Clear Form
                    </Button>
                    <span className="text-xs text-muted-foreground ml-auto">
                      {selectedModules.length} modules selected
                    </span>
                  </div>
                </CardContent>
              </Card>

              {/* Active Scans */}
              {(data?.recentScans?.some(s => s.status === 'RUNNING') || data?.recentScans?.some(s => s.status === 'QUEUED')) && (
                <Card className="border-blue-500/20 bg-blue-500/5">
                  <CardHeader className="pb-3">
                    <CardTitle className="text-base font-semibold flex items-center gap-2">
                      <Activity className="h-5 w-5 text-blue-500 animate-pulse" />
                      Active Scans
                    </CardTitle>
                  </CardHeader>
                  <CardContent>
                    <div className="space-y-4">
                      {data.recentScans
                        .filter(s => s.status === 'RUNNING' || s.status === 'QUEUED')
                        .map(scan => (
                          <div key={scan.id} className="p-4 rounded-lg bg-card border border-border/50">
                            <div className="flex items-center justify-between mb-3">
                              <div className="flex items-center gap-3">
                                <StatusBadge status={scan.status} />
                                <span className="font-medium">{scan.name}</span>
                              </div>
                              <div className="flex items-center gap-2">
                                <Button variant="outline" size="sm" className="gap-1">
                                  <Pause className="h-3.5 w-3.5" />
                                  Pause
                                </Button>
                                <Button variant="outline" size="sm" className="gap-1 text-red-500 hover:text-red-600">
                                  <Square className="h-3.5 w-3.5" />
                                  Stop
                                </Button>
                              </div>
                            </div>
                            <Progress value={scan.progress} className="h-2" />
                            <div className="flex items-center justify-between mt-2 text-xs text-muted-foreground">
                              <span>{scan.progress}% complete</span>
                              <span>Found {scan.totalVulns} vulnerabilities</span>
                            </div>
                          </div>
                        ))}
                    </div>
                  </CardContent>
                </Card>
              )}

              {/* Scan History - Desktop Table */}
              <Card className="border-border/50 hidden md:block">
                <CardHeader className="pb-3">
                  <CardTitle className="text-base font-semibold flex items-center gap-2">
                    <History className="h-5 w-5 text-primary" />
                    Scan History
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="overflow-x-auto">
                    <table className="w-full text-sm">
                      <thead>
                        <tr className="border-b border-border/50">
                          <th className="text-left p-3 font-semibold">Scan Name</th>
                          <th className="text-left p-3 font-semibold">Type</th>
                          <th className="text-left p-3 font-semibold">Status</th>
                          <th className="text-left p-3 font-semibold">Progress</th>
                          <th className="text-left p-3 font-semibold">Vulns</th>
                          <th className="text-left p-3 font-semibold">Created</th>
                          <th className="text-right p-3 font-semibold">Actions</th>
                        </tr>
                      </thead>
                      <tbody>
                        {(data?.recentScans || []).map(scan => (
                          <tr key={scan.id} className="border-b border-border/30 hover:bg-accent/20 transition-colors">
                            <td className="p-3 font-medium">{scan.name}</td>
                            <td className="p-3">
                              <Badge variant="outline" className="font-mono text-xs">
                                {scan.scanType}
                              </Badge>
                            </td>
                            <td className="p-3"><StatusBadge status={scan.status} /></td>
                            <td className="p-3">
                              <div className="flex items-center gap-2">
                                <Progress value={scan.progress} className="h-1.5 w-20" />
                                <span className="text-xs text-muted-foreground tabular-nums">{scan.progress}%</span>
                              </div>
                            </td>
                            <td className="p-3">
                              {scan.totalVulns > 0 ? (
                                <Badge variant="destructive" className="text-xs">{scan.totalVulns}</Badge>
                              ) : (
                                <span className="text-muted-foreground text-xs">-</span>
                              )}
                            </td>
                            <td className="p-3 text-xs text-muted-foreground tabular-nums">
                              {new Date(scan.createdAt).toLocaleDateString()}
                            </td>
                            <td className="p-3 text-right">
                              <DropdownMenu>
                                <DropdownMenuTrigger asChild>
                                  <Button variant="ghost" size="icon" className="h-8 w-8">
                                    <MoreVertical className="h-4 w-4" />
                                  </Button>
                                </DropdownMenuTrigger>
                                <DropdownMenuContent align="end">
                                  <DropdownMenuItem onClick={() => handleExecuteScan(scan.id)}>
                                    <Play className="h-4 w-4 mr-2" />
                                    Run Again
                                  </DropdownMenuItem>
                                  <DropdownMenuItem onClick={() => handleViewScanDetails(scan.id)}>
                                    <Eye className="h-4 w-4 mr-2" />
                                    View Details
                                  </DropdownMenuItem>
                                  <DropdownMenuItem onClick={() => handleExportScanReport(scan.id, scan.name)}>
                                    <Download className="h-4 w-4 mr-2" />
                                    Export Report
                                  </DropdownMenuItem>
                                  <DropdownMenuItem 
                                    onClick={() => {
                                      setSelectedScanForReport(scan.id);
                                      handleGenerateDetailedTechnicalReport();
                                    }}
                                    className="text-orange-600"
                                  >
                                    <FileSearch className="h-4 w-4 mr-2" />
                                    Detailed Technical Report
                                  </DropdownMenuItem>
                                  <DropdownMenuSeparator />
                                  <DropdownMenuItem className="text-destructive">
                                    <Trash2 className="h-4 w-4 mr-2" />
                                    Delete
                                  </DropdownMenuItem>
                                </DropdownMenuContent>
                              </DropdownMenu>
                            </td>
                          </tr>
                        ))}
                        
                        {(!data?.recentScans || data.recentScans.length === 0) && (
                          <tr>
                            <td colSpan={7} className="p-12 text-center text-muted-foreground">
                              <Radar className="h-12 w-12 mx-auto mb-3 opacity-30" />
                              <p className="font-medium">No scans yet</p>
                              <p className="text-sm mt-1">Create your first scan above</p>
                            </td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </div>
                </CardContent>
              </Card>

              {/* Mobile Scan Cards */}
              <div className="md:hidden space-y-3">
                <h3 className="text-base font-semibold flex items-center gap-2 px-1">
                  <History className="h-5 w-5 text-primary" />
                  Scan History
                </h3>
                {(data?.recentScans || []).map(scan => (
                  <Card key={scan.id} className="border-border/50 hover:shadow-md transition-all">
                    <CardContent className="p-4">
                      {/* Header */}
                      <div className="flex items-start justify-between gap-2">
                        <div className="flex-1 min-w-0">
                          <h4 className="font-semibold text-sm truncate">{scan.name}</h4>
                          <div className="flex items-center gap-2 mt-1">
                            <Badge variant="outline" className="font-mono text-[10px]">
                              {scan.scanType}
                            </Badge>
                            <StatusBadge status={scan.status} />
                          </div>
                        </div>
                        {scan.totalVulns > 0 && (
                          <Badge variant="destructive" className="text-xs shrink-0">
                            {scan.totalVulns}
                          </Badge>
                        )}
                      </div>

                      {/* Progress Bar */}
                      {scan.progress > 0 && scan.status === 'RUNNING' && (
                        <div className="mt-3 space-y-1">
                          <div className="flex justify-between text-xs">
                            <span className="text-muted-foreground">Progress</span>
                            <span className="font-mono font-medium">{scan.progress}%</span>
                          </div>
                          <Progress value={scan.progress} className="h-2" />
                        </div>
                      )}

                      {/* Details Grid */}
                      <div className="grid grid-cols-2 gap-2 mt-3">
                        <div className="bg-muted/30 rounded-lg p-2">
                          <p className="text-[10px] text-muted-foreground uppercase tracking-wider">Created</p>
                          <p className="text-xs font-mono">{new Date(scan.createdAt).toLocaleDateString()}</p>
                        </div>
                        <div className="bg-muted/30 rounded-lg p-2">
                          <p className="text-[10px] text-muted-foreground uppercase tracking-wider">Vulnerabilities</p>
                          <p className="text-xs font-semibold">{scan.totalVulns || 0}</p>
                        </div>
                      </div>

                      {/* Action Buttons */}
                      <div className="grid grid-cols-2 gap-2 mt-3 pt-3 border-t border-border/50">
                        <Button 
                          variant="outline" 
                          size="sm" 
                          className="min-h-[44px] text-xs"
                          onClick={() => handleViewScanDetails(scan.id)}
                        >
                          <Eye className="h-4 w-4 mr-1" />
                          Details
                        </Button>
                        <Button 
                          variant="outline" 
                          size="sm" 
                          className="min-h-[44px] text-xs"
                          onClick={() => handleExecuteScan(scan.id)}
                        >
                          <Play className="h-4 w-4 mr-1" />
                          Run Again
                        </Button>
                      </div>
                    </CardContent>
                  </Card>
                ))}
                
                {(!data?.recentScans || data.recentScans.length === 0) && (
                  <Card className="border-border/50">
                    <CardContent className="py-12 text-center text-muted-foreground">
                      <Radar className="h-12 w-12 mx-auto mb-3 opacity-30" />
                      <p className="font-medium">No scans yet</p>
                      <p className="text-sm mt-1">Create your first scan above</p>
                    </CardContent>
                  </Card>
                )}
              </div>
            </div>
          )}

          {/* ===== VULNERABILITIES VIEW ===== */}
          {activeView === 'vulnerabilities' && (
            <div className="space-y-6 max-w-7xl mx-auto">
              <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
                <div>
                  <h1 className="text-2xl font-bold tracking-tight">Vulnerability Findings</h1>
                  <p className="text-sm text-muted-foreground mt-1">
                    {filteredVulnerabilities.length} findings • Filter and analyze security issues
                  </p>
                </div>
              </div>

              {/* Filters Bar */}
              <Card className="border-border/50">
                <CardContent className="py-4">
                  <div className="flex flex-col sm:flex-row gap-4">
                    <div className="flex-1 relative">
                      <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                      <Input
                        placeholder="Search vulnerabilities..."
                        value={searchFilter}
                        onChange={(e) => setSearchFilter(e.target.value)}
                        className="pl-9"
                      />
                    </div>
                    
                    <Select value={severityFilter} onValueChange={setSeverityFilter}>
                      <SelectTrigger className="w-40">
                        <SelectValue placeholder="Severity" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="all">All Severities</SelectItem>
                        <SelectItem value="CRITICAL">Critical</SelectItem>
                        <SelectItem value="HIGH">High</SelectItem>
                        <SelectItem value="MEDIUM">Medium</SelectItem>
                        <SelectItem value="LOW">Low</SelectItem>
                        <SelectItem value="INFO">Info</SelectItem>
                      </SelectContent>
                    </Select>

                    <Select value={categoryFilter} onValueChange={setCategoryFilter}>
                      <SelectTrigger className="w-44">
                        <SelectValue placeholder="Category" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="all">All Categories</SelectItem>
                        <SelectItem value="SQL_INJECTION">SQL Injection</SelectItem>
                        <SelectItem value="XSS">XSS</SelectItem>
                        <SelectItem value="SSRF">SSRF</SelectItem>
                        <SelectItem value="COMMAND_INJECTION">Command Injection</SelectItem>
                        <SelectItem value="XXE">XXE</SelectItem>
                        <SelectItem value="PATH_TRAVERSAL">Path Traversal</SelectItem>
                        <SelectItem value="CSRF">CSRF</SelectItem>
                        <SelectItem value="INFO_DISCLOSURE">Info Disclosure</SelectItem>
                      </SelectContent>
                    </Select>

                    <Button
                      variant="outline"
                      size="icon"
                      onClick={() => {
                        setSearchFilter('');
                        setSeverityFilter('all');
                        setCategoryFilter('all');
                      }}
                    >
                      <RotateCcw className="h-4 w-4" />
                    </Button>
                  </div>
                </CardContent>
              </Card>

              {/* Vulnerability Table - Desktop View */}
              <Card className="border-border/50 hidden md:block">
                <CardContent className="p-0">
                  <ScrollArea className="max-h-[600px]">
                    <table className="w-full text-sm">
                      <thead className="sticky top-0 bg-card border-b border-border/50">
                        <tr>
                          <th className="text-left p-4 font-semibold">
                            <Button variant="ghost" size="sm" className="-ml-3 gap-1">
                              Vulnerability
                              <ArrowUpDown className="h-3.5 w-3.5" />
                            </Button>
                          </th>
                          <th className="text-left p-4 font-semibold">Severity</th>
                          <th className="text-left p-4 font-semibold">Category</th>
                          <th className="text-left p-4 font-semibold">CVSS</th>
                          <th className="text-left p-4 font-semibold">Asset</th>
                          <th className="text-left p-4 font-semibold">Discovered</th>
                          <th className="text-right p-4 font-semibold">Actions</th>
                        </tr>
                      </thead>
                      <tbody>
                        {filteredVulnerabilities.map((vuln, idx) => (
                          <tr 
                            key={vuln.id} 
                            className={`
                              border-b border-border/30 hover:bg-accent/20 transition-colors
                              ${idx % 2 === 0 ? '' : 'bg-muted/20'}
                            `}
                          >
                            <td className="p-4">
                              <div className="flex items-center gap-3">
                                <div className={`p-1.5 rounded ${
                                  vuln.severity === 'CRITICAL' ? 'bg-red-500/10' :
                                  vuln.severity === 'HIGH' ? 'bg-orange-500/10' :
                                  vuln.severity === 'MEDIUM' ? 'bg-yellow-500/10' :
                                  'bg-blue-500/10'
                                }`}>
                                  <Bug className={`h-4 w-4 ${
                                    vuln.severity === 'CRITICAL' ? 'text-red-500' :
                                    vuln.severity === 'HIGH' ? 'text-orange-500' :
                                    vuln.severity === 'MEDIUM' ? 'text-yellow-500' :
                                    'text-blue-500'
                                  }`} />
                                </div>
                                <div>
                                  <p className="font-medium max-w-[250px] truncate">{vuln.title}</p>
                                  <p className="text-xs text-muted-foreground truncate max-w-[250px]">
                                    {vuln.location || '-'}
                                  </p>
                                </div>
                              </div>
                            </td>
                            <td className="p-4">
                              <SeverityBadge severity={vuln.severity} />
                            </td>
                            <td className="p-4">
                              <Badge variant="outline" className="font-mono text-xs">
                                {vuln.category.replace('_', ' ')}
                              </Badge>
                            </td>
                            <td className="p-4">
                              {vuln.cvssScore ? (
                                <span className={`font-mono font-semibold ${
                                  vuln.cvssScore >= 9 ? 'text-red-500' :
                                  vuln.cvssScore >= 7 ? 'text-orange-500' :
                                  vuln.cvssScore >= 4 ? 'text-yellow-500' :
                                  'text-blue-500'
                                }`}>
                                  {vuln.cvssScore.toFixed(1)}
                                </span>
                              ) : (
                                <span className="text-muted-foreground">-</span>
                              )}
                            </td>
                            <td className="p-4 text-xs font-mono text-muted-foreground max-w-[150px] truncate">
                              {vuln.asset?.ipAddress || vuln.asset?.hostname || 'Unknown'}
                            </td>
                            <td className="p-4 text-xs text-muted-foreground tabular-nums">
                              {new Date(vuln.discoveredAt).toLocaleDateString()}
                            </td>
                            <td className="p-4 text-right">
                              <DropdownMenu>
                                <DropdownMenuTrigger asChild>
                                  <Button variant="ghost" size="icon" className="h-8 w-8">
                                    <MoreVertical className="h-4 w-4" />
                                  </Button>
                                </DropdownMenuTrigger>
                                <DropdownMenuContent align="end">
                                  <DropdownMenuItem onClick={() => { /* Show vulnerability details */ }}>
                                    <Eye className="h-4 w-4 mr-2" />
                                    View Details
                                  </DropdownMenuItem>
                                  <DropdownMenuItem>
                                    <ExternalLink className="h-4 w-4 mr-2" />
                                    Open Evidence
                                  </DropdownMenuItem>
                                  <DropdownMenuItem>
                                    <Flag className="h-4 w-4 mr-2" />
                                    Mark False Positive
                                  </DropdownMenuItem>
                                  <DropdownMenuSeparator />
                                  <DropdownMenuItem>
                                    <Download className="h-4 w-4 mr-2" />
                                    Export
                                  </DropdownMenuItem>
                                </DropdownMenuContent>
                              </DropdownMenu>
                            </td>
                          </tr>
                        ))}
                        
                        {filteredVulnerabilities.length === 0 && (
                          <tr>
                            <td colSpan={7} className="p-16 text-center text-muted-foreground">
                              <div className="flex flex-col items-center gap-4">
                                <ShieldCheck className="h-16 w-16 text-green-500/40" />
                                <div>
                                  <p className="text-lg font-semibold">
                                    {searchFilter || severityFilter !== 'all' || categoryFilter !== 'all' 
                                      ? 'No matching vulnerabilities found' 
                                      : 'No vulnerabilities discovered'}
                                  </p>
                                  <p className="text-sm mt-1">
                                    {searchFilter || severityFilter !== 'all' || categoryFilter !== 'all' 
                                      ? 'Try adjusting your filters'
                                      : 'Execute a scan to find potential security issues'}
                                  </p>
                                </div>
                              </div>
                            </td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </ScrollArea>
                </CardContent>
              </Card>

              {/* Mobile Vulnerability Cards */}
              <div className="md:hidden space-y-3">
                {filteredVulnerabilities.map((vuln) => (
                  <Card key={vuln.id} className="border-border/50 hover:shadow-md transition-all">
                    <CardContent className="p-4">
                      <div className="flex items-start gap-3">
                        {/* Severity Icon */}
                        <div className={`p-2 rounded-lg shrink-0 ${
                          vuln.severity === 'CRITICAL' ? 'bg-red-500/10' :
                          vuln.severity === 'HIGH' ? 'bg-orange-500/10' :
                          vuln.severity === 'MEDIUM' ? 'bg-yellow-500/10' :
                          'bg-blue-500/10'
                        }`}>
                          <Bug className={`h-5 w-5 ${
                            vuln.severity === 'CRITICAL' ? 'text-red-500' :
                            vuln.severity === 'HIGH' ? 'text-orange-500' :
                            vuln.severity === 'MEDIUM' ? 'text-yellow-500' :
                            'text-blue-500'
                          }`} />
                        </div>
                        
                        {/* Content */}
                        <div className="flex-1 min-w-0">
                          <div className="flex items-start justify-between gap-2">
                            <h3 className="font-semibold text-sm truncate">{vuln.title}</h3>
                            <SeverityBadge severity={vuln.severity} />
                          </div>
                          
                          {vuln.location && (
                            <p className="text-xs text-muted-foreground mt-1 truncate font-mono">
                              {vuln.location}
                            </p>
                          )}
                          
                          {/* Details Grid */}
                          <div className="grid grid-cols-2 gap-2 mt-3">
                            {vuln.cvssScore && (
                              <div className="bg-muted/30 rounded-lg p-2">
                                <p className="text-[10px] text-muted-foreground uppercase tracking-wider">CVSS</p>
                                <p className={`font-mono text-sm font-bold ${
                                  vuln.cvssScore >= 9 ? 'text-red-500' :
                                  vuln.cvssScore >= 7 ? 'text-orange-500' :
                                  vuln.cvssScore >= 4 ? 'text-yellow-500' :
                                  'text-blue-500'
                                }`}>{vuln.cvssScore.toFixed(1)}</p>
                              </div>
                            )}
                            
                            <div className="bg-muted/30 rounded-lg p-2">
                              <p className="text-[10px] text-muted-foreground uppercase tracking-wider">Category</p>
                              <p className="text-xs font-medium truncate">{vuln.category?.replace('_', ' ')}</p>
                            </div>
                            
                            <div className="bg-muted/30 rounded-lg p-2">
                              <p className="text-[10px] text-muted-foreground uppercase tracking-wider">Asset</p>
                              <p className="text-xs font-mono truncate">{vuln.asset?.ipAddress || vuln.asset?.hostname || '-'}</p>
                            </div>
                            
                            <div className="bg-muted/30 rounded-lg p-2">
                              <p className="text-[10px] text-muted-foreground uppercase tracking-wider">Discovered</p>
                              <p className="text-xs font-mono truncate">{new Date(vuln.discoveredAt).toLocaleDateString()}</p>
                            </div>
                          </div>
                        </div>
                      </div>
                      
                      {/* Action Button */}
                      <div className="mt-3 pt-3 border-t border-border/50">
                        <Button variant="outline" size="sm" className="w-full min-h-[44px]" onClick={() => {}}>
                          View Details
                        </Button>
                      </div>
                    </CardContent>
                  </Card>
                ))}
                
                {filteredVulnerabilities.length === 0 && (
                  <Card className="border-border/50">
                    <CardContent className="py-12 text-center text-muted-foreground">
                      <ShieldCheck className="h-16 w-16 mx-auto mb-3 text-green-500/40" />
                      <p className="font-medium">
                        {searchFilter || severityFilter !== 'all' || categoryFilter !== 'all' 
                          ? 'No matching vulnerabilities found' 
                          : 'No vulnerabilities discovered'}
                      </p>
                      <p className="text-sm mt-1">
                        {searchFilter || severityFilter !== 'all' || categoryFilter !== 'all' 
                          ? 'Try adjusting your filters'
                          : 'Execute a scan to find potential security issues'}
                      </p>
                    </CardContent>
                  </Card>
                )}
              </div>
            </div>
          )}

          {/* ===== TOOLS VIEW ===== */}
          {activeView === 'tools' && (
            <div className="space-y-6 max-w-7xl mx-auto">
              <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
                <div>
                  <h1 className="text-2xl font-bold tracking-tight">Security Tools</h1>
                  <p className="text-sm text-muted-foreground mt-1">
                    {SECURITY_TOOLS.length} professional-grade security tools at your disposal
                  </p>
                </div>
                
                {/* Status Summary */}
                <div className="flex items-center gap-4">
                  <div className="flex items-center gap-2">
                    <div className="w-2.5 h-2.5 rounded-full bg-emerald-500" />
                    <span className="text-sm text-muted-foreground">
                      {SECURITY_TOOLS.filter(t => t.status === 'online').length} Online
                    </span>
                  </div>
                  <div className="flex items-center gap-2">
                    <div className="w-2.5 h-2.5 rounded-full bg-blue-500 animate-pulse" />
                    <span className="text-sm text-muted-foreground">
                      {SECURITY_TOOLS.filter(t => t.status === 'running').length} Running
                    </span>
                  </div>
                </div>
              </div>

              {/* Tools by Category */}
              {TOOL_CATEGORIES.map(category => {
                const tools = SECURITY_TOOLS.filter(t => t.category === category.id);
                const CategoryIcon = category.icon;

                return (
                  <div key={category.id} className="space-y-4">
                    <div className="flex items-center gap-3">
                      <div className={`p-2 rounded-lg bg-${category.color.split('-')[1]}-500/10`}>
                        <CategoryIcon className={`h-5 w-5 ${category.color}`} />
                      </div>
                      <div>
                        <h2 className="text-lg font-semibold">{category.label}</h2>
                        <p className="text-sm text-muted-foreground">{tools.length} tools available</p>
                      </div>
                      <Separator className="flex-1 ml-4" />
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-3 md:gap-4">
                      {tools.map(tool => (
                        <ToolCard key={tool.id} tool={tool} onLaunch={handleLaunchTool} />
                      ))}
                    </div>
                  </div>
                );
              })}
            </div>
          )}

          {/* ===== ASSETS VIEW ===== */}
          {activeView === 'assets' && (
            <div className="space-y-6 max-w-7xl mx-auto">
              <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
                <div>
                  <h1 className="text-2xl font-bold tracking-tight">Asset Inventory</h1>
                  <p className="text-sm text-muted-foreground mt-1">
                    {data?.totalAssets || 0} assets in scope • Risk assessment by asset
                  </p>
                </div>
              </div>

              {/* Assets by Type */}
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                {Object.entries(data?.assetsByType || {}).map(([type, count]) => (
                  <Card key={type} className="hover:border-primary/30 transition-all hover:shadow-md">
                    <CardContent className="pt-6 pb-4">
                      <div className="flex items-center justify-between mb-3">
                        <div className="p-2 rounded-lg bg-primary/10">
                          {type === 'host' && <Server className="h-5 w-5 text-primary" />}
                          {type === 'url' && <Globe className="h-5 w-5 text-primary" />}
                          {type === 'subdomain' && <Wifi className="h-5 w-5 text-primary" />}
                          {type === 'network_range' && <Network className="h-5 w-5 text-primary" />}
                          {!['host', 'url', 'subdomain', 'network_range'].includes(type) && (
                            <Database className="h-5 w-5 text-primary" />
                          )}
                        </div>
                        <Badge variant="secondary" className="text-lg font-bold px-3 py-1">
                          {count}
                        </Badge>
                      </div>
                      <p className="text-sm font-medium capitalize text-center">
                        {type.replace('_', ' ')}
                      </p>
                    </CardContent>
                  </Card>
                ))}

                {(!data?.assetsByType || Object.keys(data.assetsByType).length === 0) && (
                  <Card className="col-span-full">
                    <CardContent className="py-12 text-center text-muted-foreground">
                      <Server className="h-12 w-12 mx-auto mb-3 opacity-30" />
                      <p className="font-medium">No assets discovered</p>
                      <p className="text-sm mt-1">Run a scan to populate the asset inventory</p>
                    </CardContent>
                  </Card>
                )}
              </div>

              {/* Asset Risk Heatmap */}
              <Card className="border-border/50">
                <CardHeader>
                  <CardTitle className="text-base font-semibold flex items-center gap-2">
                    <Flame className="h-5 w-5 text-orange-500" />
                    Asset Risk Heatmap
                  </CardTitle>
                  <CardDescription>Assets colored by their overall risk score</CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 lg:grid-cols-6 gap-3">
                    {/* Sample assets for demonstration */}
                    {Array.from({ length: 12 }).map((_, i) => {
                      const riskLevel = Math.floor(Math.random() * 100);
                      const getRiskColor = (risk: number) => {
                        if (risk >= 80) return 'bg-red-500/20 border-red-500/50 text-red-500';
                        if (risk >= 60) return 'bg-orange-500/20 border-orange-500/50 text-orange-500';
                        if (risk >= 40) return 'bg-yellow-500/20 border-yellow-500/50 text-yellow-500';
                        if (risk >= 20) return 'bg-blue-500/20 border-blue-500/50 text-blue-500';
                        return 'bg-green-500/20 border-green-500/50 text-green-500';
                      };

                      const sampleHostnames = [
                        'web-prod-01', 'api-server-02', 'db-master-01',
                        'mail-gateway', 'cdn-edge-03', 'auth-service',
                        'backup-node', 'monitoring-01', 'dev-staging',
                        'legacy-app', 'file-server', 'vpn-gateway'
                      ];

                      return (
                        <div 
                          key={i}
                          className={`p-3 rounded-lg border text-center cursor-pointer hover:scale-105 transition-all ${getRiskColor(riskLevel)}`}
                        >
                          <Server className="h-6 w-6 mx-auto mb-2 opacity-60" />
                          <p className="text-xs font-mono font-medium truncate">{sampleHostnames[i]}</p>
                          <p className="text-lg font-bold tabular-nums mt-1">{riskLevel}</p>
                          <p className="text-[10px] opacity-70">risk score</p>
                        </div>
                      );
                    })}
                  </div>
                  
                  {/* Legend */}
                  <div className="flex items-center justify-center gap-4 mt-6 pt-4 border-t border-border/50">
                    <span className="text-xs text-muted-foreground">Risk Level:</span>
                    {[
                      { label: 'Low', color: 'bg-green-500' },
                      { label: 'Medium', color: 'bg-blue-500' },
                      { label: 'Moderate', color: 'bg-yellow-500' },
                      { label: 'High', color: 'bg-orange-500' },
                      { label: 'Critical', color: 'bg-red-500' },
                    ].map(level => (
                      <div key={level.label} className="flex items-center gap-1.5">
                        <div className={`w-3 h-3 rounded ${level.color}`} />
                        <span className="text-xs">{level.label}</span>
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>
            </div>
          )}

          {/* ===== REPORTS VIEW ===== */}
          {activeView === 'reports' && (
            <div className="space-y-6 max-w-7xl mx-auto">
              <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
                <div>
                  <h1 className="text-2xl font-bold tracking-tight">Reports & Exports</h1>
                  <p className="text-sm text-muted-foreground mt-1">
                    Generate professional security audit reports based on scan results
                  </p>
                </div>
              </div>

              {/* SCAN SELECTOR - Choose scan to generate report for */}
              <Card className="border-primary/30 bg-gradient-to-r from-primary/5 to-purple-500/5">
                <CardHeader className="pb-4">
                  <CardTitle className="text-base font-semibold flex items-center gap-2">
                    <Radar className="h-5 w-5 text-primary" />
                    Select Scan for Report Generation
                  </CardTitle>
                  <CardDescription>Choose a completed scan to generate a professional security report based on actual results</CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="flex flex-col sm:flex-row gap-4">
                    <Select value={selectedScanForReport} onValueChange={setSelectedScanForReport}>
                      <SelectTrigger className="flex-1">
                        <SelectValue placeholder="Select a scan..." />
                      </SelectTrigger>
                      <SelectContent>
                        {(data?.recentScans || []).length > 0 ? (
                          (data?.recentScans || []).map((scan: ScanItem) => (
                            <SelectItem key={scan.id} value={scan.id}>
                              <div className="flex items-center gap-2">
                                <span>{scan.name}</span>
                                <Badge variant="outline" className="text-[10px] ml-2">{scan.status}</Badge>
                                {scan.totalVulns > 0 && (
                                  <span className="text-xs text-red-500">{scan.totalVulns} vulns</span>
                                )}
                              </div>
                            </SelectItem>
                          ))
                        ) : (
                          <SelectItem value="no-scans" disabled>No scans available</SelectItem>
                        )}
                      </SelectContent>
                    </Select>
                    <Button 
                      onClick={handleGenerateScanReport}
                      disabled={!selectedScanForReport || selectedScanForReport === '' || isGeneratingReport}
                      className="gap-2 bg-gradient-to-r from-primary to-purple-600 hover:opacity-90"
                    >
                      {isGeneratingReport ? (
                        <>
                          <RefreshCw className="h-4 w-4 animate-spin" />
                          Generating...
                        </>
                      ) : (
                        <>
                          <FileText className="h-4 w-4" />
                          Generate Report
                        </>
                      )}
                    </Button>
                  </div>
                  
                  {/* Selected Scan Info */}
                  {selectedScanForReport && (() => {
                    const scan = data?.recentScans?.find((s: ScanItem) => s.id === selectedScanForReport);
                    if (!scan) return null;
                    return (
                      <div className="mt-4 p-3 rounded-lg bg-background border border-border/50">
                        <div className="flex items-center justify-between text-sm">
                          <div className="flex items-center gap-4">
                            <span className="font-medium">{scan.name}</span>
                            <StatusBadge status={scan.status} />
                            <span className="text-muted-foreground">{scan.scanType}</span>
                          </div>
                          <div className="flex items-center gap-4 text-muted-foreground">
                            <span>Progress: {scan.progress}%</span>
                            {scan.totalVulns > 0 && (
                              <Badge variant="destructive" className="text-xs">{scan.totalVulns} Vulnerabilities</Badge>
                            )}
                          </div>
                        </div>
                      </div>
                    );
                  })()}
                </CardContent>
              </Card>

              {/* Report Preview (when scan is selected and data loaded) */}
              {reportPreviewData && (
                <Card className="border-border/50">
                  <CardHeader className="pb-4">
                    <div className="flex items-center justify-between">
                      <CardTitle className="text-base font-semibold flex items-center gap-2">
                        <Eye className="h-5 w-5 text-primary" />
                        Report Preview - {reportPreviewData.scan?.name}
                      </CardTitle>
                      <Badge variant="outline" className="gap-1">
                        <CheckCircle2 className="h-3 w-3 text-emerald-500" />
                        Based on Actual Scan Data
                      </Badge>
                    </div>
                  </CardHeader>
                  <CardContent>
                    {/* Risk Score Overview */}
                    <div className="grid grid-cols-2 md:grid-cols-6 gap-4 mb-6">
                      <div className="col-span-2 p-4 rounded-xl bg-gradient-to-br from-card to-muted border border-border/50 text-center">
                        <div className={`text-4xl font-bold tabular-nums ${
                          reportPreviewData.statistics.riskScore >= 70 ? 'text-red-500' :
                          reportPreviewData.statistics.riskScore >= 50 ? 'text-orange-500' :
                          reportPreviewData.statistics.riskScore >= 30 ? 'text-yellow-500' : 'text-green-500'
                        }`}>
                          {reportPreviewData.statistics.riskScore}
                        </div>
                        <div className="text-xs text-muted-foreground mt-1">Risk Score</div>
                      </div>
                      <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/20 text-center">
                        <div className="text-2xl font-bold text-red-500">{reportPreviewData.statistics.severityCounts.CRITICAL}</div>
                        <div className="text-[10px] text-muted-foreground">Critical</div>
                      </div>
                      <div className="p-3 rounded-lg bg-orange-500/10 border border-orange-500/20 text-center">
                        <div className="text-2xl font-bold text-orange-500">{reportPreviewData.statistics.severityCounts.HIGH}</div>
                        <div className="text-[10px] text-muted-foreground">High</div>
                      </div>
                      <div className="p-3 rounded-lg bg-yellow-500/10 border border-yellow-500/20 text-center">
                        <div className="text-2xl font-bold text-yellow-500">{reportPreviewData.statistics.severityCounts.MEDIUM}</div>
                        <div className="text-[10px] text-muted-foreground">Medium</div>
                      </div>
                      <div className="p-3 rounded-lg bg-blue-500/10 border border-blue-500/20 text-center">
                        <div className="text-2xl font-bold text-blue-500">{reportPreviewData.statistics.severityCounts.LOW + reportPreviewData.statistics.severityCounts.INFO}</div>
                        <div className="text-[10px] text-muted-foreground">Low/Info</div>
                      </div>
                    </div>

                    {/* Vulnerabilities Table Preview */}
                    {reportPreviewData.vulnerabilities.length > 0 ? (
                      <div className="rounded-lg border border-border/50 overflow-hidden">
                        <table className="w-full text-sm">
                          <thead className="bg-muted/50">
                            <tr>
                              <th className="text-left p-3 font-semibold text-xs uppercase">Severity</th>
                              <th className="text-left p-3 font-semibold text-xs uppercase">Title</th>
                              <th className="text-left p-3 font-semibold text-xs uppercase">Category</th>
                              <th className="text-left p-3 font-semibold text-xs uppercase">CVSS</th>
                              <th className="text-left p-3 font-semibold text-xs uppercase">Location</th>
                            </tr>
                          </thead>
                          <tbody>
                            {reportPreviewData.vulnerabilities.slice(0, 10).map((vuln: any, i: number) => (
                              <tr key={i} className="border-t border-border/30 hover:bg-accent/20">
                                <td className="p-3">
                                  <SeverityBadge severity={vuln.severity} />
                                </td>
                                <td className="p-3 font-medium max-w-[200px] truncate">{vuln.title}</td>
                                <td className="p-3 text-muted-foreground text-xs">{vuln.category || '-'}</td>
                                <td className="p-3 font-mono text-xs">{vuln.cvssScore || '-'}</td>
                                <td className="p-3 font-mono text-xs max-w-[180px] truncate">{vuln.location || '-'}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                        {reportPreviewData.vulnerabilities.length > 10 && (
                          <div className="p-3 text-center text-xs text-muted-foreground bg-muted/30">
                            Showing 10 of {reportPreviewData.vulnerabilities.length} vulnerabilities
                          </div>
                        )}
                      </div>
                    ) : (
                      <div className="text-center py-8 text-muted-foreground border border-dashed rounded-lg">
                        <ShieldCheck className="h-12 w-12 mx-auto mb-3 opacity-30" />
                        <p className="font-medium">No vulnerabilities found in this scan</p>
                        <p className="text-sm mt-1">The target appears secure</p>
                      </div>
                    )}

                    {/* Download Options */}
                    <div className="mt-6 pt-6 border-t border-border/50">
                      {/* Customize Report Button */}
                      <div className="mb-4 p-4 bg-gradient-to-r from-amber-50 to-orange-50 dark:from-amber-950/20 dark:to-orange-950/20 rounded-lg border border-amber-200 dark:border-amber-800">
                        <div className="flex items-center justify-between">
                          <div className="flex items-center gap-3">
                            <div className="p-2 bg-white dark:bg-background rounded-lg shadow-sm">
                              <Sparkles className="h-5 w-5 text-amber-600" />
                            </div>
                            <div>
                              <p className="font-medium text-sm">Customize Your Report</p>
                              <p className="text-xs text-muted-foreground">Add client name, auditor info, logo & more</p>
                            </div>
                          </div>
                          <Button 
                            size="sm" 
                            className="gap-2 bg-gradient-to-r from-amber-500 to-orange-500 hover:from-amber-600 hover:to-orange-600"
                            onClick={() => setReportCustomizerOpen(true)}
                          >
                            <Settings className="h-4 w-4" />
                            Customize
                          </Button>
                        </div>
                        
                        {/* Show customization summary if any field is filled */}
                        {(reportCustomization.clientName || reportCustomization.auditorName || reportCustomization.projectName) && (
                          <div className="mt-3 pt-3 border-t border-amber-200 dark:border-amber-800 flex flex-wrap gap-2">
                            {reportCustomization.clientName && (
                              <span className="text-xs px-2 py-1 bg-white dark:bg-background rounded-full border">
                                Client: {reportCustomization.clientName}
                              </span>
                            )}
                            {reportCustomization.auditorName && (
                              <span className="text-xs px-2 py-1 bg-white dark:bg-background rounded-full border">
                                Auditor: {reportCustomization.auditorName}
                              </span>
                            )}
                            {reportCustomization.projectName && (
                              <span className="text-xs px-2 py-1 bg-white dark:bg-background rounded-full border">
                                Project: {reportCustomization.projectName}
                              </span>
                            )}
                          </div>
                        )}
                      </div>

                      <p className="text-sm font-medium mb-3">Download Report As:</p>
                      <div className="flex flex-wrap gap-2">
                        <Button 
                          size="sm" 
                          variant="outline" 
                          className="gap-2"
                          onClick={() => downloadScanReport('html')}
                        >
                          <Globe className="h-4 w-4" /> HTML Report
                        </Button>
                        <Button 
                          size="sm" 
                          variant="outline" 
                          className="gap-2"
                          onClick={() => downloadScanReport('pdf')}
                        >
                          <FileText className="h-4 w-4" /> PDF
                        </Button>
                        <Button 
                          size="sm" 
                          variant="outline" 
                          className="gap-2"
                          onClick={() => downloadScanReport('json')}
                        >
                          <Database className="h-4 w-4" /> JSON
                        </Button>
                        <Button 
                          size="sm" 
                          variant="outline" 
                          className="gap-2"
                          onClick={() => downloadScanReport('csv')}
                        >
                          <BarChart3 className="h-4 w-4" /> CSV
                        </Button>
                        {/* Customized Download Button */}
                        <Button 
                          size="sm" 
                          className="gap-2 bg-gradient-to-r from-blue-600 to-indigo-600 hover:from-blue-700 hover:to-indigo-700"
                          onClick={() => downloadCustomizedReport('html')}
                          disabled={!selectedScanForReport}
                        >
                          <Download className="h-4 w-4" /> Custom Report
                        </Button>
                      </div>
                    </div>
                  </CardContent>
                </Card>
              )}

              {/* Report Types Templates (for quick generation without selection) */}
              <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-6">
                {/* Executive Report */}
                <Card className="border-border/50 hover:shadow-xl transition-shadow group">
                  <CardContent className="pt-8 pb-6 space-y-4">
                    <div className="flex items-center gap-4">
                      <div className="p-3 rounded-xl bg-gradient-to-br from-primary to-purple-600 text-white shadow-lg group-hover:scale-110 transition-transform">
                        <FileText className="h-8 w-8" />
                      </div>
                      <div>
                        <h3 className="font-bold text-lg">Executive Report</h3>
                        <p className="text-sm text-muted-foreground">Stakeholder summary</p>
                      </div>
                    </div>
                    
                    <ul className="space-y-2 text-sm text-muted-foreground pl-14">
                      <li className="flex items-center gap-2"><CheckCircle2 className="h-4 w-4 text-emerald-500 shrink-0" /> Executive Summary</li>
                      <li className="flex items-center gap-2"><CheckCircle2 className="h-4 w-4 text-emerald-500 shrink-0" /> Risk Assessment</li>
                      <li className="flex items-center gap-2"><CheckCircle2 className="h-4 w-4 text-emerald-500 shrink-0" /> Top Findings</li>
                      <li className="flex items-center gap-2"><CheckCircle2 className="h-4 w-4 text-emerald-500 shrink-0" /> Remediation Priorities</li>
                    </ul>
                    
                    <Button 
                      className="w-full" variant="outline"
                      onClick={() => handleExportReport('executive', 'html')}
                      disabled={!selectedScanForReport}
                    >
                      <Download className="h-4 w-4 mr-2" />
                      Generate {selectedScanForReport ? 'from Scan' : '(Select Scan)'}
                    </Button>
                  </CardContent>
                </Card>

                {/* Technical Report */}
                <Card className="border-border/50 hover:shadow-xl transition-shadow group">
                  <CardContent className="pt-8 pb-6 space-y-4">
                    <div className="flex items-center gap-4">
                      <div className="p-3 rounded-xl bg-gradient-to-br from-orange-500 to-red-600 text-white shadow-lg group-hover:scale-110 transition-transform">
                        <Terminal className="h-8 w-8" />
                      </div>
                      <div>
                        <h3 className="font-bold text-lg">Technical Report</h3>
                        <p className="text-sm text-muted-foreground">Security team details</p>
                      </div>
                    </div>
                    
                    <ul className="space-y-2 text-sm text-muted-foreground pl-14">
                      <li className="flex items-center gap-2"><CheckCircle2 className="h-4 w-4 text-emerald-500 shrink-0" /> Complete Findings</li>
                      <li className="flex items-center gap-2"><CheckCircle2 className="h-4 w-4 text-emerald-500 shrink-0" /> Proof of Concept</li>
                      <li className="flex items-center gap-2"><CheckCircle2 className="h-4 w-4 text-emerald-500 shrink-0" /> Attack Paths</li>
                      <li className="flex items-center gap-2"><CheckCircle2 className="h-4 w-4 text-emerald-500 shrink-0" /> Raw Data</li>
                    </ul>
                    
                    <div className="space-y-2">
                      <Button 
                        className="w-full gap-2 bg-gradient-to-r from-orange-500 to-red-600 hover:opacity-90 text-white"
                        onClick={handleGenerateDetailedTechnicalReport}
                        disabled={!selectedScanForReport || isExporting}
                      >
                        {isExporting ? (
                          <>
                            <Loader2 className="h-4 w-4 animate-spin" />
                            Generating...
                          </>
                        ) : (
                          <>
                            <FileSearch className="h-4 w-4" />
                            Detailed Technical Report
                          </>
                        )}
                      </Button>
                      <Button 
                        className="w-full" variant="outline"
                        onClick={() => handleExportReport('technical', 'html')}
                        disabled={!selectedScanForReport}
                      >
                        <Download className="h-4 w-4 mr-2" />
                        Standard Technical
                      </Button>
                    </div>
                  </CardContent>
                </Card>

                {/* Compliance Report */}
                <Card className="border-border/50 hover:shadow-xl transition-shadow group">
                  <CardContent className="pt-8 pb-6 space-y-4">
                    <div className="flex items-center gap-4">
                      <div className="p-3 rounded-xl bg-gradient-to-br from-emerald-500 to-teal-600 text-white shadow-lg group-hover:scale-110 transition-transform">
                        <ClipboardCheck className="h-8 w-8" />
                      </div>
                      <div>
                        <h3 className="font-bold text-lg">Compliance Report</h3>
                        <p className="text-sm text-muted-foreground">Regulatory alignment</p>
                      </div>
                    </div>
                    
                    <ul className="space-y-2 text-sm text-muted-foreground pl-14">
                      <li className="flex items-center gap-2"><CheckCircle2 className="h-4 w-4 text-emerald-500 shrink-0" /> OWASP ASVS</li>
                      <li className="flex items-center gap-2"><CheckCircle2 className="h-4 w-4 text-emerald-500 shrink-0" /> PCI-DSS</li>
                      <li className="flex items-center gap-2"><CheckCircle2 className="h-4 w-4 text-emerald-500 shrink-0" /> NIST 800-53</li>
                      <li className="flex items-center gap-2"><CheckCircle2 className="h-4 w-4 text-emerald-500 shrink-0" /> CIS Benchmarks</li>
                    </ul>
                    
                    <Button 
                      className="w-full" variant="outline"
                      onClick={() => handleExportReport('compliance', 'html')}
                      disabled={!selectedScanForReport}
                    >
                      <Download className="h-4 w-4 mr-2" />
                      Generate {selectedScanForReport ? 'from Scan' : '(Select Scan)'}
                    </Button>
                  </CardContent>
                </Card>
              </div>

              {/* Export Formats */}
              <Card className="border-border/50">
                <CardHeader>
                  <CardTitle className="text-base font-semibold flex items-center gap-2">
                    <Download className="h-5 w-5 text-primary" />
                    Quick Export Formats
                  </CardTitle>
                  <CardDescription>Export data in various formats for integration with other tools</CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-6 gap-3">
                    {[
                      { format: 'HTML', icon: Globe, desc: 'Interactive view', color: 'bg-blue-500/10 text-blue-500' },
                      { format: 'JSON', icon: Database, desc: 'Machine-readable', color: 'bg-green-500/10 text-green-500' },
                      { format: 'CSV', icon: BarChart3, desc: 'Spreadsheet ready', color: 'bg-purple-500/10 text-purple-500' },
                      { format: 'XML', icon: CodeXml, desc: 'Structured data', color: 'bg-orange-500/10 text-orange-500' },
                      { format: 'Markdown', icon: FileText, desc: 'Documentation', color: 'bg-slate-500/10 text-slate-500' },
                      { format: 'PDF', icon: FileText, desc: 'Print-ready', color: 'bg-red-500/10 text-red-500' },
                    ].map(fmt => (
                      <Button 
                        key={fmt.format} 
                        variant="outline" 
                        className="gap-2 h-auto flex-col py-4 hover:bg-accent"
                        onClick={() => handleExportReport('full', fmt.format.toLowerCase())}
                        disabled={!selectedScanForReport}
                      >
                        <div className={`p-2 rounded-lg ${fmt.color}`}>
                          <fmt.icon className="h-5 w-5" />
                        </div>
                        <div className="text-center">
                          <span className="font-semibold">{fmt.format}</span>
                          <p className="text-[10px] text-muted-foreground mt-0.5">{fmt.desc}</p>
                        </div>
                      </Button>
                    ))}
                  </div>
                </CardContent>
              </Card>

              {/* ===== COMPARATIVE REPORTS (Phase 2 - Feature 14) ===== */}
              <div className="mt-8 pt-6 border-t border-border/50">
                <ComparativeReports />
              </div>
            </div>
          )}

          {/* ===== DISCOVERY VIEW ===== */}
          {activeView === 'discovery' && (
            <div className="space-y-6 max-w-7xl mx-auto">
              <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
                <div>
                  <h1 className="text-2xl font-bold tracking-tight">Network Discovery</h1>
                  <p className="text-sm text-muted-foreground mt-1">
                    Discover devices, services, and infrastructure on your network
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <Badge variant="outline" className="gap-1.5 px-3 py-1.5">
                    <Radar className="h-3.5 w-3.5" />
                    One-Click Scan
                  </Badge>
                </div>
              </div>
              
              {/* System Health Indicator (Expanded) on Discovery page */}
              <SystemHealthIndicator variant="expanded" />
              
              <NetworkDiscovery />
            </div>
          )}

          {/* ===== SERVICES VIEW ===== */}
          {activeView === 'services' && (
            <div className="space-y-6 max-w-7xl mx-auto">
              <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
                <div>
                  <h1 className="text-2xl font-bold tracking-tight">Service Manager</h1>
                  <p className="text-sm text-muted-foreground mt-1">
                    Start, stop and monitor all 33 security scanner services
                  </p>
                </div>
                <Badge variant="outline" className="gap-1.5 px-3 py-1.5">
                  <Server className="h-3.5 w-3.5" />
                  33 Services Available
                </Badge>
              </div>
              
              <ServiceManager />
            </div>
          )}

          {/* ===== SCHEDULING VIEW (Phase 1) ===== */}
          {activeView === 'scheduling' && (
            <div className="space-y-6 max-w-7xl mx-auto">
              <ScanScheduler />
            </div>
          )}

          {/* ===== TIMELINE VIEW (Phase 1) ===== */}
          {activeView === 'timeline' && (
            <div className="space-y-6 max-w-7xl mx-auto">
              <ScanTimeline />
            </div>
          )}

          {/* ===== TEMPLATES VIEW (Phase 1 + Phase 2) ===== */}
          {activeView === 'templates' && (
            <div className="space-y-6 max-w-7xl mx-auto">
              <Tabs defaultValue="scan-templates" className="w-full">
                <TabsList className="mb-4">
                  <TabsTrigger value="scan-templates" className="flex items-center gap-2">
                    <Layers className="h-4 w-4" />
                    Scan Templates
                  </TabsTrigger>
                  <TabsTrigger value="vuln-templates" className="flex items-center gap-2">
                    <Bug className="h-4 w-4" />
                    Vulnerability Templates
                  </TabsTrigger>
                </TabsList>
                
                <TabsContent value="scan-templates" className="mt-0">
                  <ScanTemplates />
                </TabsContent>
                
                <TabsContent value="vuln-templates" className="mt-0">
                  <CustomVulnTemplates />
                </TabsContent>
              </Tabs>
            </div>
          )}

          {/* ===== TAGS & GROUPS VIEW (Phase 1) ===== */}
          {activeView === 'tags' && (
            <div className="space-y-6 max-w-7xl mx-auto">
              <AssetTagger />
            </div>
          )}

          {/* ===== INTEGRATIONS VIEW (Phase 2 - Feature 15) ===== */}
          {activeView === 'integrations' && (
            <div className="space-y-6 max-w-7xl mx-auto px-4 py-6">
              <TicketIntegration />
            </div>
          )}

          {/* ===== CI/CD PIPELINE VIEW (Phase 2 - Feature 9) ===== */}
          {activeView === 'cicd' && (
            <div className="space-y-6 max-w-7xl mx-auto px-4 py-6">
              <CicdIntegration />
            </div>
          )}

          {/* ===== API DOCS VIEW (Phase 2 - Feature 10) ===== */}
          {activeView === 'api-docs' && (
            <SwaggerUI />
          )}

          {/* ===== ADVANCED HACKING TOOLS VIEW ===== */}
          {activeView === 'advanced-tools' && (
            <div className="h-[calc(100vh-8rem)]">
              <AdvancedHackingToolsDashboard />
            </div>
          )}

          {/* ===== PHASE 3: AI ANALYSIS DASHBOARD ===== */}
          {activeView === 'ai-analysis' && (
            <div className="h-[calc(100vh-8rem)]">
              <AiAnalysis />
            </div>
          )}

          {/* ===== PHASE 3: MITRE ATT&CK MATRIX ===== */}
          {activeView === 'mitre-attack' && (
            <div className="h-[calc(100vh-8rem)]">
              <MitreAttackDashboard />
            </div>
          )}

          {/* ===== PHASE 3: PENTEST AUTOMATION ===== */}
          {activeView === 'pentest' && (
            <div className="h-[calc(100vh-8rem)]">
              <PentestWorkflows />
            </div>
          )}

          {/* ===== PHASE 3: THREAT INTELLIGENCE ===== */}
          {activeView === 'threat-intel' && (
            <div className="h-[calc(100vh-8rem)]">
              <ThreatDashboard />
            </div>
          )}

          {/* ===== OSINT MODULE (Strix-Inspired Real Intelligence) ===== */}
          {activeView === 'osint-module' && (
            <div className="h-[calc(100vh-8rem)] overflow-y-auto">
              <OSINTDashboard />
            </div>
          )}

          {/* ===== PHASE 3: COMPLIANCE HUB ===== */}
          {activeView === 'compliance-dashboard' && (
            <div className="h-[calc(100vh-8rem)]">
              <ComplianceDashboard />
            </div>
          )}

          {/* ===== PHASE 3: CLOUD SECURITY ===== */}
          {activeView === 'cloud-security' && (
            <div className="h-[calc(100vh-8rem)]">
              <CloudSecurity />
            </div>
          )}

          {/* ===== PHASE 3: K8s CONTAINER SCANNER ===== */}
          {activeView === 'container-security' && (
            <div className="h-[calc(100vh-8rem)]">
              <ContainerSecurityDashboard />
            </div>
          )}

          {/* ===== PHASE 3: ATTACK PATH GRAPH ===== */}
          {activeView === 'attack-paths' && (
            <div className="h-[calc(100vh-8rem)]">
              <AttackPathGraph />
            </div>
          )}

          {/* ===== PHASE 4: AI SECURITY ASSISTANT ===== */}
          {activeView === 'security-assistant' && (
            <div className="h-[calc(100vh-8rem)]">
              <SecurityAssistant />
            </div>
          )}

          {/* ===== PHASE 4: BAS SIMULATOR ===== */}
          {activeView === 'bas' && (
            <div className="h-[calc(100vh-8rem)]">
              <BasDashboard />
            </div>
          )}

          {/* ===== PHASE 4: DIGITAL TWIN ===== */}
          {activeView === 'digital-twin' && (
            <div className="h-[calc(100vh-8rem)]">
              <DigitalTwin />
            </div>
          )}

          {/* ===== PHASE 4: SBOM SUPPLY CHAIN ===== */}
          {activeView === 'sbom' && (
            <div className="h-[calc(100vh-8rem)]">
              <SbomDashboard />
            </div>
          )}

          {/* ===== PHASE 4: ZERO TRUST DASHBOARD ===== */}
          {activeView === 'zero-trust' && (
            <div className="h-[calc(100vh-8rem)]">
              <ZeroTrustDashboard />
            </div>
          )}

          {/* ===== CTF PLATFORM - Capture The Flag Challenge System ===== */}
          {activeView === 'ctf-platform' && (
            <div className="min-h-[calc(100vh-8rem)] px-4 py-6">
              <CTFDashboard />
            </div>
          )}

          {/* ===== WIFI PINEAPPLE SIMULATOR - Wireless Attack Simulation ===== */}
          {activeView === 'wifi-pineapple-sim' && (
            <div className="h-[calc(100vh-8rem)]">
              <WifiPineappleDashboard />
            </div>
          )}

          {/* ===== PRIVILEGE ESCALATION DB - Linux/Windows Privesc ===== */}
          {activeView === 'privesc-db' && (
            <div className="h-[calc(100vh-8rem)]">
              <PrivescDashboard />
            </div>
          )}

          {/* ===== TUNNELING SUITE - Covert Channels ===== */}
          {activeView === 'tunneling-suite' && (
            <div className="h-[calc(100vh-8rem)]">
              <TunnelingDashboard />
            </div>
          )}

          {/* ===== ADVERSARIAL ML TOOLKIT - AI Security Testing ===== */}
          {activeView === 'adversarial-ml-toolkit' && (
            <div className="h-[calc(100vh-8rem)]">
              <AdversarialMLDashboard />
            </div>
          )}

          {/* ===== IOT HACKING LAB - Embedded Device Security ===== */}
          {activeView === 'iot-hacking-lab' && (
            <div className="h-[calc(100vh-8rem)]">
              <IoTHackingDashboard />
            </div>
          )}
        </main>

        {/* Mobile Bottom Navigation - Only visible on mobile devices */}
        {isMobileDevice && (
          <MobileNav
            activeView={activeView}
            onViewChange={(view) => {
              setActiveView(view);
              window.scrollTo({ top: 0, behavior: 'smooth' });
            }}
            items={defaultMobileNavItems}
          />
        )}

        {/* Footer - Hidden on mobile to save space */}
        {!isMobileDevice && (
        <footer className="border-t bg-card mt-auto">
          <div className="container mx-auto px-4 py-4">
            <div className="flex flex-col md:flex-row items-center justify-between gap-4 text-sm text-muted-foreground">
              <div className="flex items-center gap-3">
                <div className="flex items-center gap-2 font-bold text-foreground">
                  <Shield className="h-4 w-4" />
                  SECURITI Platform
                </div>
                <Separator orientation="vertical" className="h-4" />
                <span>Enterprise Security Audit v3.0</span>
              </div>
              
              <div className="flex items-center gap-4 text-xs">
                <span className="flex items-center gap-1">
                  <Lock className="h-3.5 w-3.5" />
                  Self-Contained • No External Tools
                </span>
                <Separator orientation="vertical" className="h-4" />
                <span>{SECURITY_TOOLS.length} Security Tools</span>
                <Separator orientation="vertical" className="h-4" />
                <span>© {new Date().getFullYear()}</span>
              </div>
            </div>
          </div>
        </footer>
        )}
      </div>

      {/* Tool Launcher Modal */}
      <ToolLauncherModal
        tool={selectedTool}
        open={toolModalOpen}
        onClose={() => setToolModalOpen(false)}
      />

      {/* Scan Details Modal */}
      <Dialog open={scanDetailsModalOpen} onOpenChange={setScanDetailsModalOpen}>
        <DialogContent className="max-w-4xl max-h-[90vh] overflow-y-auto max-md:inset-y-0 max-md:rounded-none max-md:h-screen max-md:max-h-screen max-md:w-screen">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-3">
              <div className="p-2.5 rounded-xl bg-gradient-to-br from-primary to-purple-600 text-white">
                <FileText className="h-6 w-6" />
              </div>
              <div>
                <div>Scan Details</div>
                {selectedScanForDetails?.scan && (
                  <div className="text-sm font-normal text-muted-foreground flex items-center gap-2 mt-1">
                    <span>{selectedScanForDetails.scan.name}</span>
                    <StatusBadge status={selectedScanForDetails.scan.status} />
                  </div>
                )}
              </div>
            </DialogTitle>
            <DialogDescription>
              View detailed scan results and vulnerabilities
            </DialogDescription>
          </DialogHeader>

          {scanDetailsLoading ? (
            <div className="flex items-center justify-center py-12">
              <RefreshCw className="h-8 w-8 animate-spin text-primary" />
              <span className="ml-3 text-muted-foreground">Loading scan details...</span>
            </div>
          ) : selectedScanForDetails ? (
            <div className="space-y-6 py-4">
              {/* Scan Overview */}
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                <div className="p-3 rounded-lg bg-muted/50 border border-border/50">
                  <p className="text-xs text-muted-foreground">Risk Score</p>
                  <p className={`text-2xl font-bold ${
                    (selectedScanForDetails.statistics?.riskScore || 0) >= 70 ? 'text-red-500' :
                    (selectedScanForDetails.statistics?.riskScore || 0) >= 50 ? 'text-orange-500' :
                    (selectedScanForDetails.statistics?.riskScore || 0) >= 30 ? 'text-yellow-500' : 'text-green-500'
                  }`}>{selectedScanForDetails.statistics?.riskScore || 0}</p>
                </div>
                <div className="p-3 rounded-lg bg-muted/50 border border-border/50">
                  <p className="text-xs text-muted-foreground">Vulnerabilities</p>
                  <p className="text-2xl font-bold">{selectedScanForDetails.statistics?.totalVulns || 0}</p>
                </div>
                <div className="p-3 rounded-lg bg-muted/50 border border-border/50">
                  <p className="text-xs text-muted-foreground">Targets</p>
                  <p className="text-2xl font-bold">{selectedScanForDetails.scan?.totalTargets || 0}</p>
                </div>
                <div className="p-3 rounded-lg bg-muted/50 border border-border/50">
                  <p className="text-xs text-muted-foreground">Type</p>
                  <p className="text-lg font-semibold">{selectedScanForDetails.scan?.scanType || '-'}</p>
                </div>
              </div>

              {/* Severity Breakdown */}
              <div className="grid grid-cols-5 gap-3">
                {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].map(sev => (
                  <div key={sev} className={`p-3 rounded-lg text-center ${
                    sev === 'CRITICAL' ? 'bg-red-500/10 border border-red-500/20' :
                    sev === 'HIGH' ? 'bg-orange-500/10 border border-orange-500/20' :
                    sev === 'MEDIUM' ? 'bg-yellow-500/10 border border-yellow-500/20' :
                    sev === 'LOW' ? 'bg-blue-500/10 border border-blue-500/20' :
                    'bg-gray-500/10 border border-gray-500/20'
                  }`}>
                    <p className={`text-xl font-bold tabular-nums ${
                      sev === 'CRITICAL' ? 'text-red-500' : sev === 'HIGH' ? 'text-orange-500' :
                      sev === 'MEDIUM' ? 'text-yellow-500' : sev === 'LOW' ? 'text-blue-500' : 'text-gray-500'
                    }`}>
                      {selectedScanForDetails.statistics?.severityCounts?.[sev] || 0}
                    </p>
                    <p className="text-[10px] text-muted-foreground">{sev}</p>
                  </div>
                ))}
              </div>

              {/* Vulnerabilities List */}
              {(selectedScanForDetails.vulnerabilities?.length > 0) ? (
                <div className="space-y-3 max-h-[300px] overflow-y-auto">
                  <h4 className="font-semibold flex items-center gap-2">
                    <Bug className="h-4 w-4 text-orange-500" />
                    Vulnerabilities ({selectedScanForDetails.vulnerabilities.length})
                  </h4>
                  <div className="space-y-2">
                    {selectedScanForDetails.vulnerabilities.slice(0, 50).map((vuln: any, i: number) => (
                      <div key={i} className="p-3 rounded-lg bg-muted/30 border border-border/50 space-y-1">
                        <div className="flex items-start justify-between gap-2">
                          <span className="font-medium text-sm">{vuln.title || 'Untitled Vulnerability'}</span>
                          <SeverityBadge severity={vuln.severity} />
                        </div>
                        {vuln.description && (
                          <p className="text-xs text-muted-foreground line-clamp-2">{vuln.description}</p>
                        )}
                        <div className="flex items-center gap-4 text-[10px] text-muted-foreground">
                          {vuln.category && <span>Category: {vuln.category}</span>}
                          {vuln.cvssScore && <span>CVSS: {vuln.cvssScore}</span>}
                          {vuln.location && <span className="font-mono truncate max-w-[180px]">📍 {vuln.location}</span>}
                        </div>
                      </div>
                    ))}
                  </div>
                  {selectedScanForDetails.vulnerabilities.length > 50 && (
                    <p className="text-center text-xs text-muted-foreground py-2">
                      Showing 50 of {selectedScanForDetails.vulnerabilities.length} vulnerabilities
                    </p>
                  )}
                </div>
              ) : (
                <div className="py-8 text-center text-muted-foreground border border-dashed rounded-lg">
                  <ShieldCheck className="h-12 w-12 mx-auto mb-3 opacity-30" />
                  <p className="font-medium">No vulnerabilities found in this scan</p>
                  <p className="text-sm mt-1">The target appears secure</p>
                </div>
              )}

              {/* Targets Info */}
              {selectedScanForDetails.targets?.length > 0 && (
                <div className="space-y-2">
                  <h4 className="font-semibold flex items-center gap-2">
                    <Target className="h-4 w-4 text-primary" />
                    Scanned Targets ({selectedScanForDetails.targets.length})
                  </h4>
                  <div className="space-y-1">
                    {selectedScanForDetails.targets.map((target: any, i: number) => (
                      <div key={i} className="flex items-center justify-between p-2 rounded bg-muted/30 text-sm">
                        <code className="font-mono">{target.targetValue}</code>
                        <Badge variant="outline" className="text-[10px]">{target.status || 'Unknown'}</Badge>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          ) : (
            <div className="py-8 text-center text-muted-foreground">
              <p>No scan data available</p>
            </div>
          )}

          <DialogFooter className="gap-2">
            {selectedScanForDetails && !scanDetailsLoading && (
              <>
                <Button 
                  variant="outline" 
                  onClick={() => {
                    handleExportScanReport(selectedScanForDetails.scan.id, selectedScanForDetails.scan.name);
                    setScanDetailsModalOpen(false);
                  }}
                >
                  <Download className="h-4 w-4 mr-2" />
                  Export Report
                </Button>
                <Button 
                  variant="outline"
                  onClick={() => {
                    setSelectedScanForReport(selectedScanForDetails.scan.id);
                    handleGenerateDetailedTechnicalReport();
                    setScanDetailsModalOpen(false);
                  }}
                  className="gap-2 border-orange-500/50 text-orange-600 hover:bg-orange-500/10"
                >
                  <FileSearch className="h-4 w-4" />
                  Detailed Technical
                </Button>
                <Button 
                  onClick={() => {
                    setSelectedScanForReport(selectedScanForDetails.scan.id);
                    setActiveView('reports');
                    setScanDetailsModalOpen(false);
                  }}
                  className="gap-2 bg-gradient-to-r from-primary to-purple-600"
                >
                  <FileText className="h-4 w-4" />
                  Generate Full Report
                </Button>
              </>
            )}
            <Button variant="outline" onClick={() => setScanDetailsModalOpen(false)}>
              Close
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* REPORT CUSTOMIZER DIALOG */}
      <ReportCustomizer
        open={reportCustomizerOpen}
        onOpenChange={setReportCustomizerOpen}
        customization={reportCustomization}
        onCustomizationChange={setReportCustomization}
        onApply={handleApplyCustomization}
        targetUrl={reportPreviewData?.scan?.name || selectedScanForReport || ''}
      />
    </div>
  );
}

// ============================================================================
// REPORT GENERATION FUNCTIONS
// ============================================================================

interface ReportData {
  vulns: VulnerabilityItem[];
  scans: ScanItem[];
  severityCounts: Record<string, number>;
  totalVulns: number;
  riskScore: number;
  generatedAt: string;
  targetUrl: string;
}

// Generate HTML report specifically for tool execution results
function generateHtmlReportForTool(tool: SecurityTool, resultData: {
  vulns: any[];
  severityCounts: Record<string, number>;
  totalVulns: number;
  riskScore: number;
  target: string;
  executedAt: string;
  meta?: any;
}): string {
  const { vulns, severityCounts, totalVulns, riskScore, target, executedAt } = resultData;
  
  const riskLevel = riskScore >= 70 ? 'CRITICAL' : riskScore >= 50 ? 'HIGH' : riskScore >= 30 ? 'MEDIUM' : 'LOW';
  const riskColor = riskScore >= 70 ? '#dc2626' : riskScore >= 50 ? '#ea580c' : riskScore >= 30 ? '#ca8a04' : '#16a34a';
  
  const vulnRows = vulns.map(v => `
    <tr>
      <td><span style="color:${v.severity === 'CRITICAL' ? '#dc2626' : v.severity === 'HIGH' ? '#ea580c' : v.severity === 'MEDIUM' ? '#ca8a04' : '#2563eb'};font-weight:600">${v.severity}</span></td>
      <td>${escapeHtml(v.title)}</td>
      <td>${escapeHtml(v.category || '-')}</td>
      <td>${v.cvssScore || '-'}</td>
      <td>${escapeHtml(v.location || '-')}</td>
    </tr>`).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Tool Report - ${tool.name}</title>
  <style>
    * { margin: 0; padding: 0; box-sizing: border-box; }
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; line-height: 1.6; color: #1e293b; background: #f8fafc; padding: 20px; }
    .container { max-width: 1000px; margin: 0 auto; background: white; padding: 40px; border-radius: 8px; box-shadow: 0 4px 6px rgba(0,0,0,0.1); }
    .header { text-align: center; border-bottom: 3px solid #3b82f6; padding-bottom: 20px; margin-bottom: 30px; }
    .header h1 { font-size: 24px; color: #1e40af; }
    .tool-badge { display: inline-flex; align-items: center; gap: 8px; padding: 8px 16px; background: linear-gradient(to right, var(--tool-color), var(--tool-color-dark)); color: white; border-radius: 20px; font-size: 14px; margin-top: 10px; }
    .section { margin-bottom: 25px; }
    .section h2 { font-size: 18px; color: #1e40af; margin-bottom: 12px; padding-bottom: 6px; border-bottom: 1px solid #e2e8f0; }
    .metric-grid { display: flex; gap: 12px; flex-wrap: wrap; margin: 15px 0; }
    .metric-card { flex: 1; min-width: 80px; padding: 12px; border-radius: 8px; text-align: center; }
    .metric-card.critical { background: #fef2f2; border: 1px solid #fecaca; }
    .metric-card.high { background: #fff7ed; border: 1px solid #fed7aa; }
    .metric-card.medium { background: #fefce8; border: 1px solid #fef08a; }
    .metric-card.low { background: #eff6ff; border: 1px solid #bfdbfe; }
    .metric-card.info { background: #f1f5f9; border: 1px solid #cbd5e1; }
    .metric-value { font-size: 26px; font-weight: bold; }
    .metric-card.critical .metric-value { color: #dc2626; }
    .metric-card.high .metric-value { color: #ea580c; }
    .metric-card.medium .metric-value { color: #ca8a04; }
    .metric-card.low .metric-value { color: #2563eb; }
    .metric-card.info .metric-value { color: #64748b; }
    table { width: 100%; border-collapse: collapse; margin: 12px 0; font-size: 13px; }
    th, td { padding: 10px; text-align: left; border-bottom: 1px solid #e2e8f0; }
    th { background: #f8fafc; font-weight: 600; }
    .meta-info { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; margin: 15px 0; }
    .meta-item { background: #f8fafc; padding: 12px; border-radius: 6px; border: 1px solid #e2e8f0; }
    .meta-label { font-size: 11px; color: #64748b; margin-bottom: 4px; }
    .meta-value { font-weight: 600; }
    @media print { body { padding: 0; } .container { box-shadow: none; padding: 20px; } }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>🛡️ Tool Execution Report</h1>
      <div class="tool-badge" style="--tool-color: ${getColorFromGradient(tool.color)}; --tool-color-dark: ${getColorDarkFromGradient(tool.color)};">
        ${typeof tool.icon === 'object' ? tool.name : '<span>' + tool.name + '</span>'}
        <span>:${tool.port}</span>
      </div>
      <div style="color: #64748b; font-size: 14px; margin-top: 8px;">
        Generated: ${new Date(executedAt).toLocaleString()} | Target: ${target}
      </div>
    </div>

    <div class="section">
      <h2>Execution Summary</h2>
      <div class="meta-info">
        <div class="meta-item">
          <div class="meta-label">Target</div>
          <div class="meta-value" style="word-break: break-all;">${target}</div>
        </div>
        <div class="meta-item">
          <div class="meta-label">Execution Time</div>
          <div class="meta-value">${resultData.meta?.executionTimeMs || 'N/A'}ms</div>
        </div>
        <div class="meta-item">
          <div class="meta-label">Risk Score</div>
          <div class="meta-value" style="color: ${riskColor};">${riskScore}/100 (${riskLevel})</div>
        </div>
        <div class="meta-item">
          <div class="meta-label">Findings</div>
          <div class="meta-value">${totalVulns} issue(s)</div>
        </div>
      </div>

      <h3>Vulnerability Distribution</h3>
      <div class="metric-grid">
        <div class="metric-card critical"><div class="metric-value">${severityCounts.CRITICAL || 0}</div><div class="metric-label">Critical</div></div>
        <div class="metric-card high"><div class="metric-value">${severityCounts.HIGH || 0}</div><div class="metric-label">High</div></div>
        <div class="metric-card medium"><div class="metric-value">${severityCounts.MEDIUM || 0}</div><div class="metric-label">Medium</div></div>
        <div class="metric-card low"><div class="metric-value">${severityCounts.LOW || 0}</div><div class="metric-label">Low</div></div>
        <div class="metric-card info"><div class="metric-value">${severityCounts.INFO || 0}</div><div class="metric-label">Info</div></div>
      </div>
    </div>

    <div class="section">
      <h2>Detailed Findings (${totalVulns})</h2>
      <table>
        <thead>
          <tr><th>Severity</th><th>Title</th><th>Category</th><th>CVSS</th><th>Location</th></tr>
        </thead>
        <tbody>
          ${vulnRows || '<tr><td colspan="5" style="text-align:center;padding:20px;">No findings to display</td></tr>'}
        </tbody>
      </table>
    </div>

    <div class="section">
      <h2>Recommendations</h2>
      <ol style="padding-left: 20px;">
        <li style="margin: 8px 0;">Review all identified vulnerabilities and assess their impact on your security posture</li>
        <li style="margin: 8px 0;">Prioritize remediation based on severity and exploitability</li>
        <li style="margin: 8px 0;">Implement security controls appropriate to the findings</li>
        <li style="margin: 8px 0;">Re-scan after remediation to verify fixes</li>
      </ol>
    </div>

    <div style="margin-top: 30px; padding-top: 15px; border-top: 1px solid #e2e8f0; text-align: center; color: #94a3b8; font-size: 11px;">
      Generated by SECURITI Enterprise Security Audit Platform | Confidential
    </div>
  </div>
</body>
</html>`;
}

// Helper function to extract color from gradient
function getColorFromGradient(gradient: string): string {
  // Extract first color from gradient like "from-red-500 to-orange-600"
  const match = gradient.match(/from-([a-z]+)-(\d+)/);
  return match ? `#${getTailwindColor(match[1], match[2])}` : '#3b82f6';
}

function getColorDarkFromGradient(gradient: string): string {
  const match = gradient.match(/to-([a-z]+)-(\d+)/);
  return match ? `#${getTailwindColor(match[1], match[2])}` : '#1d4ed8';
}

function getTailwindColor(color: string, shade: string): string {
  const colors: Record<string, Record<string, string>> = {
    red: { 500: 'ef4444', 600: 'dc2626' },
    orange: { 500: 'f97316', 600: 'ea580c' },
    amber: { 500: 'f59e0b', 600: 'd97706' },
    yellow: { 500: 'eab308', 600: 'ca8a04' },
    lime: { 500: '84cc16', 600: '65a30d' },
    green: { 500: '22c55e', 600: '16a34a' },
    emerald: { 500: '10b981', 600: '059669' },
    teal: { 500: '14b8a6', 600: '0d9488' },
    cyan: { 500: '06b6d4', 600: '0891b2' },
    sky: { 500: '0ea5e9', 600: '0284c7' },
    blue: { 500: '3b82f6', 600: '2563eb' },
    indigo: { 500: '6366f1', 600: '4f46e5' },
    violet: { 500: '8b5cf6', 600: '7c3aed' },
    purple: { 500: 'a855f7', 600: '9333ea' },
    fuchsia: { 500: 'd946ef', 600: 'c026d3' },
    pink: { 500: 'ec4899', 600: 'db2777' },
    rose: { 500: 'f43f5e', 600: 'e11d48' },
    slate: { 500: '64748b', 600: '475569' },
    gray: { 500: '6b7280', 600: '4b5563' },
  };
  return colors[color]?.[shade] || '6b7280';
}

function generateHtmlReport(reportType: string, data: ReportData): string {
  const { vulns, severityCounts, totalVulns, riskScore, generatedAt, targetUrl } = data;
  
  const riskLevel = riskScore >= 70 ? 'CRITICAL' : riskScore >= 50 ? 'HIGH' : riskScore >= 30 ? 'MEDIUM' : 'LOW';
  const riskColor = riskScore >= 70 ? '#dc2626' : riskScore >= 50 ? '#ea580c' : riskScore >= 30 ? '#ca8a04' : '#16a34a';
  
  const vulnRows = vulns.map(v => `
    <tr>
      <td><span style="color:${v.severity === 'CRITICAL' ? '#dc2626' : v.severity === 'HIGH' ? '#ea580c' : v.severity === 'MEDIUM' ? '#ca8a04' : '#2563eb'};font-weight:600">${v.severity}</span></td>
      <td>${escapeHtml(v.title)}</td>
      <td>${escapeHtml(v.category || '-')}</td>
      <td>${v.cvssScore || '-'}</td>
      <td>${escapeHtml(v.location || '-')}</td>
      <td>${v.verificationStatus}</td>
    </tr>`).join('');

  let reportContent = '';
  
  if (reportType === 'executive') {
    reportContent = `
    <div class="section">
      <h2>1. Executive Summary</h2>
      <p>This security audit was conducted against <strong>${targetUrl}</strong> using our Enterprise Security Audit Platform with 33 integrated security tools.</p>
      
      <div class="metric-grid">
        <div class="metric-card critical">
          <div class="metric-value">${severityCounts.CRITICAL}</div>
          <div class="metric-label">Critical</div>
        </div>
        <div class="metric-card high">
          <div class="metric-value">${severityCounts.HIGH}</div>
          <div class="metric-label">High</div>
        </div>
        <div class="metric-card medium">
          <div class="metric-value">${severityCounts.MEDIUM}</div>
          <div class="metric-label">Medium</div>
        </div>
        <div class="metric-card low">
          <div class="metric-value">${severityCounts.LOW}</div>
          <div class="metric-label">Low</div>
        </div>
        <div class="metric-card info">
          <div class="metric-value">${severityCounts.INFO}</div>
          <div class="metric-label">Info</div>
        </div>
      </div>

      <h3>Overall Risk Assessment</h3>
      <div class="risk-score" style="background:${riskColor}">
        <span class="risk-number">${riskScore}/100</span>
        <span class="risk-label">${riskLevel} RISK</span>
      </div>
      
      <h3>Key Findings Summary</h3>
      <ul>
        <li>Total of <strong>${totalVulns} vulnerabilities</strong> identified</li>
        <li>${severityCounts.CRITICAL + severityCounts.HIGH} issues require immediate attention</li>
        <li>Primary vulnerability categories: ${getTopCategories(vulns)}</li>
        <li>Target URL assessed: ${targetUrl}</li>
      </ul>
    </div>

    <div class="section">
      <h2>2. Risk Analysis</h2>
      <p>Based on CVSS scoring methodology and potential business impact:</p>
      <ul>
        <li><strong>Exploitation Likelihood:</strong> ${riskScore > 60 ? 'High - Publicly known vulnerabilities present' : 'Moderate - Requires specific conditions'}</li>
        <li><strong>Business Impact:</strong> ${severityCounts.CRITICAL > 0 ? 'Critical - Data breach and system compromise possible' : 'Medium - Limited exposure'}</li>
        <li><strong>Remediation Priority:</strong> ${riskScore > 50 ? 'Immediate action required within 24-48 hours' : 'Standard remediation timeline acceptable'}</li>
      </ul>
    </div>

    <div class="section">
      <h2>3. Recommendations</h2>
      <ol>
        <li>Address all Critical and High severity vulnerabilities immediately</li>
        <li>Implement security headers (CSP, X-Frame-Options, HSTS)</li>
        <li>Configure proper input validation and output encoding</li>
        <li>Establish continuous security monitoring</li>
        <li>Schedule regular penetration testing</li>
      </ol>
    </div>`;
  } else if (reportType === 'technical') {
    reportContent = `
    <div class="section">
      <h2>1. Technical Findings Detail</h2>
      <p>Comprehensive technical analysis of all identified security issues.</p>
      
      <h3>Vulnerability Inventory (${totalVulns} findings)</h3>
      <table class="vuln-table">
        <thead>
          <tr>
            <th>Severity</th>
            <th>Title</th>
            <th>Category</th>
            <th>CVSS</th>
            <th>Location</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
          ${vulnRows}
        </tbody>
      </table>
    </div>

    <div class="section">
      <h2>2. Attack Surface Analysis</h2>
      <h3>Vulnerability Distribution by Category</h3>
      <ul>
        ${Object.entries(getVulnsByCategory(vulns)).map(([cat, count]) => 
          `<li><strong>${formatCategoryName(cat)}:</strong> ${count} finding(s)</li>`
        ).join('')}
      </ul>
    </div>

    <div class="section">
      <h2>3. Technical Remediation Details</h2>
      ${generateTechnicalRemediations(vulns)}
    </div>`;
  } else if (reportType === 'compliance') {
    reportContent = `
    <div class="section">
      <h2>1. Compliance Overview</h2>
      <p>Security compliance assessment against industry standards.</p>
      
      <h3>OWASP Top 10 (2021) Coverage</h3>
      <table class="compliance-table">
        <thead>
          <tr><th>Category</th><th>Status</th><th>Findings</th></tr>
        </thead>
        <tbody>
          <tr><td>A01 - Access Control</td><td class="${vulns.some(v => v.category?.includes('AUTH') || v.category?.includes('ACCESS')) ? 'fail' : 'pass'}">${vulns.some(v => v.category?.includes('AUTH')) ? 'Issues Found' : 'Pass'}</td><td>${vulns.filter(v => v.category?.includes('AUTH')).length}</td></tr>
          <tr><td>A02 - Cryptographic Failures</td><td class="${vulns.some(v => v.category?.includes('TLS') || v.category?.includes('CRYPTO')) ? 'fail' : 'pass'}">${vulns.some(v => v.category?.includes('TLS')) ? 'Issues Found' : 'Pass'}</td><td>${vulns.filter(v => v.category?.includes('TLS')).length}</td></tr>
          <tr><td>A03 - Injection</td><td class="${vulns.some(v => v.category?.includes('INJECTION') || v.category?.includes('SQL') || v.category?.includes('XSS')) ? 'fail' : 'pass'}">${vulns.some(v => v.category?.includes('INJECTION')) ? 'Issues Found' : 'Pass'}</td><td>${vulns.filter(v => v.category?.includes('INJECTION') || v.category?.includes('SQL') || v.category?.includes('XSS')).length}</td></tr>
          <tr><td>A05 - Security Misconfiguration</td><td class="${vulns.some(v => v.category?.includes('HEADER') || v.category?.includes('CONFIG')) ? 'fail' : 'pass'}">${vulns.some(v => v.category?.includes('HEADER')) ? 'Issues Found' : 'Pass'}</td><td>${vulns.filter(v => v.category?.includes('HEADER')).length}</td></tr>
          <tr><td>A07 - Identification/Auth</td><td class="${vulns.some(v => v.category?.includes('AUTH')) ? 'fail' : 'pass'}">${vulns.some(v => v.category?.includes('AUTH')) ? 'Issues Found' : 'Pass'}</td><td>${vulns.filter(v => v.category?.includes('AUTH')).length}</td></tr>
        </tbody>
      </table>
    </div>

    <div class="section">
      <h2>2. PCI-DSS Alignment</h2>
      <ul>
        <li>Requirement 6.5 (OWASP): ${vulns.filter(v => ['SQL_INJECTION', 'XSS', 'PATH_TRAVERSAL'].includes(v.category)).length} issues found</li>
        <li>Requirement 8.2 (Authentication): ${vulns.filter(v => v.category?.includes('AUTH')).length} issues found</li>
      </ul>
    </div>

    <div class="section">
      <h2>3. NIST Cybersecurity Framework</h2>
      <table class="compliance-table">
        <tr><th>Function</th><th>Status</th></tr>
        <tr><td>Identify</td><td class="pass">Assessed</td></tr>
        <tr><td>Protect</td><td class="${severityCounts.CRITICAL > 0 ? 'fail' : 'warn'}">${severityCounts.CRITICAL > 0 ? 'Gaps Identified' : 'Adequate'}</td></tr>
        <tr><td>Detect</td><td class="pass">Monitoring Active</td></tr>
        <tr><td>Respond</td><td class="warn">Procedures Recommended</td></tr>
        <tr><td>Recover</td><td class="warn">Backup Strategy Needed</td></tr>
      </table>
    </div>`;
  } else {
    // Full report
    reportContent = `
    <div class="section">
      <h2>1. Executive Summary</h2>
      <p>Security audit conducted against <strong>${targetUrl}</strong>. Total of <strong>${totalVulns} vulnerabilities</strong> identified with an overall risk score of <strong>${riskScore}/100</strong>.</p>
      
      <div class="metric-grid">
        <div class="metric-card critical"><div class="metric-value">${severityCounts.CRITICAL}</div><div class="metric-label">Critical</div></div>
        <div class="metric-card high"><div class="metric-value">${severityCounts.HIGH}</div><div class="metric-label">High</div></div>
        <div class="metric-card medium"><div class="metric-value">${severityCounts.MEDIUM}</div><div class="metric-label">Medium</div></div>
        <div class="metric-card low"><div class="metric-value">${severityCounts.LOW}</div><div class="metric-label">Low</div></div>
        <div class="metric-card info"><div class="metric-value">${severityCounts.INFO}</div><div class="metric-label">Info</div></div>
      </div>
    </div>

    <div class="section">
      <h2>2. Complete Vulnerability Listing</h2>
      <table class="vuln-table">
        <thead>
          <tr><th>Severity</th><th>Title</th><th>Category</th><th>CVSS</th><th>Location</th><th>Status</th></tr>
        </thead>
        <tbody>${vulnRows}</tbody>
      </table>
    </div>

    <div class="section">
      <h2>3. Compliance Mapping</h2>
      <p>OWASP ASVS, PCI-DSS, NIST 800-53 coverage assessment included.</p>
      <h3>Remediation Priority Matrix</h3>
      <ol>
        ${vulns.sort((a, b) => {
          const order = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
          return (order[a.severity] || 5) - (order[b.severity] || 5);
        }).slice(0, 10).map((v, i) => 
          `<li>[${v.severity}] ${v.title}${v.location ? ` at ${v.location}` : ''}</li>`
        ).join('')}
      </ol>
    </div>

    <div class="section">
      <h2>4. Recommendations & Next Steps</h2>
      <ol>
        <li>Immediate: Address all Critical/High findings within 48 hours</li>
        <li>Short-term: Implement WAF rules for identified attack patterns</li>
        <li>Medium-term: Establish security headers across all endpoints</li>
        <li>Long-term: Implement SDLC with security gates</li>
      </ol>
    </div>`;
  }

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Security Audit Report - ${reportType.charAt(0).toUpperCase() + reportType.slice(1)}</title>
  <style>
    * { margin: 0; padding: 0; box-sizing: border-box; }
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; line-height: 1.6; color: #1e293b; background: #f8fafc; padding: 20px; }
    .container { max-width: 1200px; margin: 0 auto; background: white; padding: 40px; border-radius: 8px; box-shadow: 0 4px 6px rgba(0,0,0,0.1); }
    .header { text-align: center; border-bottom: 3px solid #3b82f6; padding-bottom: 20px; margin-bottom: 30px; }
    .header h1 { font-size: 28px; color: #1e40af; margin-bottom: 10px; }
    .header .meta { color: #64748b; font-size: 14px; }
    .section { margin-bottom: 30px; }
    .section h2 { font-size: 22px; color: #1e40af; margin-bottom: 15px; padding-bottom: 8px; border-bottom: 1px solid #e2e8f0; }
    .section h3 { font-size: 18px; color: #334155; margin: 15px 0 10px; }
    .metric-grid { display: flex; gap: 15px; flex-wrap: wrap; margin: 20px 0; }
    .metric-card { flex: 1; min-width: 100px; padding: 15px; border-radius: 8px; text-align: center; }
    .metric-card.critical { background: #fef2f2; border: 1px solid #fecaca; }
    .metric-card.high { background: #fff7ed; border: 1px solid #fed7aa; }
    .metric-card.medium { background: #fefce8; border: 1px solid #fef08a; }
    .metric-card.low { background: #eff6ff; border: 1px solid #bfdbfe; }
    .metric-card.info { background: #f1f5f9; border: 1px solid #cbd5e1; }
    .metric-value { font-size: 32px; font-weight: bold; }
    .metric-card.critical .metric-value { color: #dc2626; }
    .metric-card.high .metric-value { color: #ea580c; }
    .metric-card.medium .metric-value { color: #ca8a04; }
    .metric-card.low .metric-value { color: #2563eb; }
    .metric-card.info .metric-value { color: #64748b; }
    .metric-label { font-size: 12px; text-transform: uppercase; letter-spacing: 0.5px; margin-top: 5px; }
    .risk-score { display: inline-flex; align-items: center; gap: 15px; padding: 15px 30px; border-radius: 8px; color: white; margin: 15px 0; }
    .risk-number { font-size: 36px; font-weight: bold; }
    .risk-label { font-size: 14px; text-transform: uppercase; }
    table { width: 100%; border-collapse: collapse; margin: 15px 0; }
    th, td { padding: 12px; text-align: left; border-bottom: 1px solid #e2e8f0; }
    th { background: #f1f5f9; font-weight: 600; }
    tr:hover { background: #f8fafc; }
    ul, ol { padding-left: 25px; margin: 10px 0; }
    li { margin: 5px 0; }
    .pass { color: #16a34a; font-weight: 600; }
    .fail { color: #dc2626; font-weight: 600; }
    .warn { color: #ca8a04; font-weight: 600; }
    @media print { body { padding: 0; } .container { box-shadow: none; padding: 20px; } }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>🛡️ Security Audit Report</h1>
      <div class="meta">
        <strong>Type:</strong> ${reportType.charAt(0).toUpperCase() + reportType.slice(1)} Report | 
        <strong>Date:</strong> ${new Date(generatedAt).toLocaleDateString()} |
        <strong>Target:</strong> ${targetUrl}
      </div>
    </div>
    ${reportContent}
    
    <div class="footer" style="margin-top: 40px; padding-top: 20px; border-top: 1px solid #e2e8f0; text-align: center; color: #94a3b8; font-size: 12px;">
      <p>Generated by SECURITI Enterprise Security Audit Platform | Confidential</p>
    </div>
  </div>
</body>
</html>`;
}

function generateJsonReport(reportType: string, data: ReportData): string {
  const { vulns, severityCounts, totalVulns, riskScore, generatedAt, targetUrl } = data;
  
  const report = {
    metadata: {
      reportType,
      generatedAt,
      platform: 'SECURITI Enterprise Security Audit Platform',
      version: '3.0',
      target: targetUrl
    },
    summary: {
      totalVulnerabilities: totalVulns,
      riskScore,
      riskLevel: riskScore >= 70 ? 'CRITICAL' : riskScore >= 50 ? 'HIGH' : riskScore >= 30 ? 'MEDIUM' : 'LOW',
      severityBreakdown: severityCounts
    },
    vulnerabilities: vulns.map(v => ({
      title: v.title,
      severity: v.severity,
      category: v.category,
      cvssScore: v.cvssScore,
      location: v.location,
      verificationStatus: v.verificationStatus,
      description: v.description
    })),
    recommendations: getRecommendationsForType(reportType, vulns)
  };
  
  return JSON.stringify(report, null, 2);
}

function generateCsvReport(reportType: string, data: ReportData): string {
  const { vulns, severityCounts, totalVulns, riskScore, generatedAt, targetUrl } = data;
  
  let csv = 'Severity,Title,Category,CVSS Score,Location,Verification Status,Description\n';
  vulns.forEach(v => {
    csv += `"${v.severity}","${v.title}","${v.category || ''}",${v.cvssScore || ''},"${v.location || ''}","${v.verificationStatus}","${v.description || ''}"\n`;
  });
  
  return csv;
}

function generateXmlReport(reportType: string, data: ReportData): string {
  const { vulns, severityCounts, totalVulns, riskScore, generatedAt, targetUrl } = data;
  
  let xml = `<?xml version="1.0" encoding="UTF-8"?>
<SecurityAuditReport>
  <Metadata>
    <ReportType>${reportType}</ReportType>
    <GeneratedAt>${generatedAt}</GeneratedAt>
    <Platform>SECURITI Enterprise Security Audit Platform</Platform>
    <Version>3.0</Version>
    <Target>${escapeXml(targetUrl)}</Target>
  </Metadata>
  <Summary>
    <TotalVulnerabilities>${totalVulns}</TotalVulnerabilities>
    <RiskScore>${riskScore}</RiskScore>
    <RiskLevel>${riskScore >= 70 ? 'CRITICAL' : riskScore >= 50 ? 'HIGH' : riskScore >= 30 ? 'MEDIUM' : 'LOW'}</RiskLevel>
    <SeverityBreakdown>
      <Critical>${severityCounts.CRITICAL}</Critical>
      <High>${severityCounts.HIGH}</High>
      <Medium>${severityCounts.MEDIUM}</Medium>
      <Low>${severityCounts.LOW}</Low>
      <Informational>${severityCounts.INFO}</Informational>
    </SeverityBreakdown>
  </Summary>
  <Vulnerabilities>
`;
  
  vulns.forEach(v => {
    xml += `    <Vulnerability>
      <Title>${escapeXml(v.title)}</Title>
      <Severity>${v.severity}</Severity>
      <Category>${escapeXml(v.category || '')}</Category>
      <CvssScore>${v.cvssScore || ''}</CvssScore>
      <Location>${escapeXml(v.location || '')}</Location>
      <VerificationStatus>${v.verificationStatus}</VerificationStatus>
      <Description>${escapeXml(v.description || '')}</Description>
    </Vulnerability>
`;
  });
  
  xml += `  </Vulnerabilities>
</SecurityAuditReport>`;
  
  return xml;
}

function generateMarkdownReport(reportType: string, data: ReportData): string {
  const { vulns, severityCounts, totalVulns, riskScore, generatedAt, targetUrl } = data;
  const riskLevel = riskScore >= 70 ? 'CRITICAL' : riskScore >= 50 ? 'HIGH' : riskScore >= 30 ? 'MEDIUM' : 'LOW';
  
  let md = `# 🛡️ Security Audit Report\n\n`;
  md += `**Report Type:** ${reportType.charAt(0).toUpperCase() + reportType.slice(1)}\n`;
  md += `**Date:** ${new Date(generatedAt).toLocaleDateString()}\n`;
  md += `**Target:** ${targetUrl}\n`;
  md += `**Risk Score:** ${riskScore}/100 (${riskLevel})\n\n---\n\n`;

  // Executive Summary section
  md += `## 1. Executive Summary\n\n`;
  md += `This security audit was conducted against **${targetUrl}** using our Enterprise Security Audit Platform.\n\n`;
  md += `### Key Metrics\n\n`;
  md += `| Severity | Count |\n|----------|-------|\n`;
  md += `| 🔴 Critical | ${severityCounts.CRITICAL} |\n`;
  md += `| 🟠 High | ${severityCounts.HIGH} |\n`;
  md += `| 🟡 Medium | ${severityCounts.MEDIUM} |\n`;
  md += `| 🔵 Low | ${severityCounts.LOW} |\n`;
  md += `| ⚪ Info | ${severityCounts.INFO} |\n`;
  md += `| **TOTAL** | **${totalVulns}** |\n\n`;

  // Vulnerability Details
  md += `## 2. Vulnerability Details\n\n`;
  md += `| Severity | Title | Category | CVSS | Location | Status |\n`;
  md += `|----------|-------|----------|------|----------|--------|\n`;
  vulns.forEach(v => {
    const emoji = v.severity === 'CRITICAL' ? '🔴' : v.severity === 'HIGH' ? '🟠' : v.severity === 'MEDIUM' ? '🟡' : v.severity === 'LOW' ? '🔵' : '⚪';
    md += `| ${emoji} ${v.severity} | ${v.title} | ${v.category || '-'} | ${v.cvssScore || '-'} | ${v.location || '-'} | ${v.verificationStatus} |\n`;
  });
  md += `\n`;

  // Recommendations
  md += `## 3. Recommendations\n\n`;
  md += `### Immediate Actions (0-48 hours)\n`;
  md += `1. Address all Critical and High severity vulnerabilities\n`;
  md += `2. Implement input validation for injection prevention\n`;
  md += `3. Configure Content Security Policy (CSP) header\n\n`;
  md += `### Short-term Actions (1-2 weeks)\n`;
  md += `1. Deploy Web Application Firewall (WAF) rules\n`;
  md += `2. Implement security headers across all endpoints\n`;
  md += `3. Conduct code review for authentication mechanisms\n\n`;
  md += `### Long-term Improvements\n`;
  md += `1. Establish Security Development Lifecycle (SDL)\n`;
  md += `2. Implement continuous security monitoring\n`;
  md += `3. Schedule regular penetration testing\n\n`;

  md += `---\n\n*Generated by SECURITI Enterprise Security Audit Platform v3.0*\n`;
  
  return md;
}

// Helper functions
function escapeHtml(text: string): string {
  return text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function escapeXml(text: string): string {
  return text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&apos;');
}

function getTopCategories(vulns: VulnerabilityItem[]): string {
  const categories = getVulnsByCategory(vulns);
  return Object.entries(categories)
    .sort(([, a], [, b]) => (b as number) - (a as number))
    .slice(0, 3)
    .map(([cat]) => formatCategoryName(cat))
    .join(', ');
}

function getVulnsByCategory(vulns: VulnerabilityItem[]): Record<string, number> {
  const cats: Record<string, number> = {};
  vulns.forEach(v => {
    const cat = v.category || 'Unknown';
    cats[cat] = (cats[cat] || 0) + 1;
  });
  return cats;
}

function formatCategoryName(cat: string): string {
  return cat.split('_').map(w => w.charAt(0) + w.slice(1).toLowerCase()).join(' ');
}

function generateTechnicalRemediations(vulns: VulnerabilityItem[]): string {
  const byCategory = getVulnsByCategory(vulns);
  let html = '<ul>';
  
  Object.entries(byCategory).forEach(([cat, count]) => {
    html += `<li><strong>${formatCategoryName(cat)} (${count}):</strong> `;
    switch (cat) {
      case 'SQL_INJECTION':
        html += 'Use parameterized queries/prepared statements'; break;
      case 'REFLECTED_XSS':
      case 'STORED_XSS':
        html += 'Implement context-aware output encoding and CSP'; break;
      case 'SSRF':
        html += 'Validate and sanitize all URL parameters'; break;
      case 'PATH_TRAVERSAL':
        html += 'Use allowlists for file access'; break;
      case 'MISSING_SECURITY_HEADER':
        html += 'Add CSP, X-Frame-Options, HSTS headers'; break;
      case 'TLS_VULNERABILITY':
        html += 'Update TLS configuration to support 1.2+ only'; break;
      default:
        html += 'Review and apply security best practices'; break;
    }
    html += '</li>';
  });
  
  html += '</ul>';
  return html;
}

function getRecommendationsForType(reportType: string, vulns: VulnerabilityItem[]): string[] {
  const recs = [
    'Address all Critical and High severity vulnerabilities immediately',
    'Implement security headers (CSP, X-Frame-Options, HSTS)',
    'Configure proper input validation'
  ];
  
  if (vulns.some(v => v.category?.includes('SQL'))) {
    recs.push('Use parameterized queries for all database operations');
  }
  if (vulns.some(v => v.category?.includes('XSS'))) {
    recs.push('Implement Content Security Policy and output encoding');
  }
  if (vulns.some(v => v.category?.includes('TLS'))) {
    recs.push('Update SSL/TLS configuration to modern standards');
  }
  
  return recs;
}

// Missing icons - add shims
function Trash2(props: React.SVGProps<SVGSVGElement>) {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}>
      <polyline points="3 6 5 6 21 6"></polyline>
      <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path>
      <line x1="10" y1="11" x2="10" y2="17"></line>
      <line x1="14" y1="11" x2="14" y2="17"></line>
    </svg>
  );
}

function History(props: React.SVGProps<SVGSVGElement>) {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}>
      <circle cx="12" cy="12" r="10"></circle>
      <polyline points="12 6 12 12 16 14"></polyline>
    </svg>
  );
}
