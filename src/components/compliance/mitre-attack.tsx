'use client';

/**
 * MITRE ATT&CK Framework Mapping Component
 * 
 * A comprehensive threat intelligence dashboard providing:
 * - Full 14-tactic ATT&CK matrix display
 * - Color-coded technique coverage (Green/Yellow/Red/Gray)
 * - Vulnerability-to-technique mapping
 * - Adversary emulation profiles
 * - Coverage reporting and STIX export
 * 
 * @version 1.0.0
 * @feature MITRE ATT&CK Framework Mapping (Phase 3 Feature 19)
 */

import React, { useState, useEffect, useMemo, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Input } from '@/components/ui/input';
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
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/tooltip';
import {
  Target,
  Shield,
  Crosshair,
  Eye,
  Search,
  Filter,
  Download,
  AlertTriangle,
  CheckCircle2,
  MinusCircle,
  HelpCircle,
  Users,
  Bug,
  Lock,
  Unlock,
  Activity,
  TrendingUp,
  TrendingDown,
  Zap,
  Globe,
  Server,
  Database,
  FileText,
  Network,
  Cpu,
  Terminal,
  KeyRound,
  Fingerprint,
  Radio,
  Wifi,
  HardDrive,
  Cloud,
  ArrowRightLeft,
  Copy,
  ExternalLink,
  ChevronDown,
  ChevronRight,
  Info,
  AlertOctagon,
  ShieldAlert,
  ShieldCheck,
  XCircle,
  CircleDot,
  Layers,
  GitBranch,
  Package,
  Settings,
  Monitor,
  Smartphone,
  Printer,
  Camera,
  Mail,
  MessageSquare,
  Phone,
  Calendar,
  Clock,
  MapPin,
  BarChart3,
  PieChart,
  LineChart,
} from 'lucide-react';

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

type CoverageStatus = 'detected' | 'partial' | 'gap' | 'na';

interface Technique {
  id: string;
  name: string;
  description: string;
  tactic: string;
  tacticId: string;
  platforms: string[];
  dataSources: string[];
  detection: string;
  mitigation: string;
  coverage: CoverageStatus;
  subTechniques?: Technique[];
  relatedVulns?: string[];
  adversaryGroups?: string[];
}

interface Tactic {
  id: string;
  name: string;
  description: string;
  shortName: string;
  techniques: Technique[];
}

interface AdversaryGroup {
  id: string;
  name: string;
  aliases: string[];
  country: string;
  motivation: string;
  techniques: string[];
  description: string;
  firstSeen: string;
  lastSeen: string;
}

interface CoverageStats {
  totalTechniques: number;
  detected: number;
  partial: number;
  gap: number;
  na: number;
  coveragePercentage: number;
}

interface VulnerabilityMapping {
  vulnId: string;
  vulnName: string;
  severity: string;
  mappedTechniques: Technique[];
  confidence: number;
}

// ============================================================================
// CONSTANTS & DATA
// ============================================================================

const COVERAGE_COLORS: Record<CoverageStatus, { bg: string; text: string; border: string; label: string }> = {
  detected: { bg: 'bg-emerald-500/20', text: 'text-emerald-400', border: 'border-emerald-500/50', label: 'Detected' },
  partial: { bg: 'bg-amber-500/20', text: 'text-amber-400', border: 'border-amber-500/50', label: 'Partial' },
  gap: { bg: 'bg-red-500/20', text: 'text-red-400', border: 'border-red-500/50', label: 'Gap' },
  na: { bg: 'bg-gray-500/20', text: 'text-gray-400', border: 'border-gray-500/50', label: 'N/A' },
};

const SEVERITY_COLORS: Record<string, string> = {
  critical: 'bg-red-500 text-white',
  high: 'bg-orange-500 text-white',
  medium: 'bg-yellow-500 text-black',
  low: 'bg-blue-500 text-white',
  info: 'bg-gray-500 text-white',
};

// Complete MITRE ATT&CK Enterprise Tactics Data
const ATTACK_TACTICS: Tactic[] = [
  {
    id: 'TA0043',
    name: 'Reconnaissance',
    shortName: 'Recon',
    description: 'The adversary is trying to gather information they can use to plan future operations.',
    techniques: [
      { id: 'T1595', name: 'Active Scanning', description: 'Actively scan systems to gather information', tactic: 'Reconnaissance', tacticId: 'TA0043', platforms: ['Windows', 'Linux', 'macOS', 'Network'], dataSources: ['Netflow', 'DNS logs'], detection: 'Network traffic analysis, IDS alerts', mitigation: 'Network segmentation, monitoring', coverage: 'detected' },
      { id: 'T1592', name: 'Gather Victim Host Information', description: 'Collect information about victim hosts', tactic: 'Reconnaissance', tacticId: 'TA0043', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Process logs'], detection: 'File integrity monitoring', mitigation: 'Information disclosure controls', coverage: 'detected' },
      { id: 'T1594', name: 'Gather Victim Organization Information', description: 'Research target organization', tactic: 'Reconnaissance', tacticId: 'TA0043', platforms: ['Windows', 'Linux', 'macOS', 'Network', 'SaaS', 'IaaS'], dataSources: ['Web proxy logs', 'DNS logs'], detection: 'DLP solutions, web filtering', mitigation: 'Employee awareness training', coverage: 'partial' },
      { id: 'T1593', name: 'Gather Victim Network Information', description: 'Collect network infrastructure details', tactic: 'Reconnaissance', tacticId: 'TA0043', platforms: ['Windows', 'Linux', 'macOS', 'Network', 'IaaS'], dataSources: ['Netflow', 'Firewall logs'], detection: 'Network monitoring tools', mitigation: 'Limit public information exposure', coverage: 'partial' },
      { id: 'T1598', name: 'Phishing for Information', description: 'Send phishing messages to gather info', tactic: 'Reconnaissance', tacticId: 'TA0043', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Mail server logs'], detection: 'Email gateway scanning', mitigation: 'Security awareness training', coverage: 'detected' },
      { id: 'T1590', name: 'Gather Victim Identity Information', description: 'Research identities of individuals', tactic: 'Reconnaissance', tacticId: 'TA0043', platforms: ['Windows', 'Linux', 'macOS', 'Network', 'SaaS'], dataSources: ['Authentication logs'], detection: 'Identity monitoring services', mitigation: 'Social media privacy settings', coverage: 'gap' },
      { id: 'T1596', name: 'Search Open Websites/Domains', description: 'Search open sources and websites', tactic: 'Reconnaissance', tacticId: 'TA0043', platforms: ['Windows', 'Linux', 'macOS', 'Network'], dataSources: ['Web proxy logs'], detection: 'DLP, web filtering', mitigation: 'Minimize public information', coverage: 'na' },
      { id: 'T1597', name: 'Search Closed Technical Databases', description: 'Search technical databases for info', tactic: 'Reconnaissance', tacticId: 'TA0043', platforms: ['Windows', 'Linux', 'macOS', 'Network'], dataSources: ['Database logs'], detection: 'Database access monitoring', mitigation: 'Access controls on databases', coverage: 'na' },
    ],
  },
  {
    id: 'TA0042',
    name: 'Resource Development',
    shortName: 'Resource',
    description: 'The adversary is trying to establish resources they can use to support operations.',
    techniques: [
      { id: 'T1582', name: 'Obtain Capabilities', description: 'Acquire malware, tools, or exploit code', tactic: 'Resource Development', tacticId: 'TA0042', platforms: ['Windows', 'Linux', 'macOS', 'Network'], dataSources: ['File logs'], detection: 'Malware analysis, sandboxing', mitigation: 'Code signing requirements', coverage: 'gap' },
      { id: 'T1583', name: 'Establish Infrastructure', description: 'Set up command and control infrastructure', tactic: 'Resource Development', tacticId: 'TA0042', platforms: ['Windows', 'Linux', 'macOS', 'Network', 'IaaS'], dataSources: ['Netflow', 'DNS logs'], detection: 'Threat intelligence feeds', mitigation: 'Domain registration monitoring', coverage: 'partial' },
      { id: 'T1584', name: 'Compromise Infrastructure', description: 'Take over existing infrastructure', tactic: 'Resource Development', tacticId: 'TA0042', platforms: ['Windows', 'Linux', 'macOS', 'Network', 'IaaS'], dataSources: ['Authentication logs'], detection: 'Anomaly detection in accounts', mitigation: 'MFA, account monitoring', coverage: 'detected' },
      { id: 'T1585', name: 'Establish Accounts', description: 'Create accounts for operations', tactic: 'Resource Development', tacticId: 'TA0042', platforms: ['Windows', 'Linux', 'macOS', 'SaaS', 'IaaS'], dataSources: ['Account creation logs'], detection: 'New account monitoring', mitigation: 'Account approval processes', coverage: 'detected' },
      { id: 'T1587', name: 'Develop Capabilities', description: 'Create custom malware or tools', tactic: 'Resource Development', tacticId: 'TA0042', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Process logs'], detection: 'Malware sandboxing', mitigation: 'Secure development practices', coverage: 'gap' },
      { id: 'T1588', name: 'Obtain/Capitalize Capabilities', description: 'Acquire and modify existing capabilities', tactic: 'Resource Development', tacticId: 'TA0042', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs'], detection: 'Malware signature matching', mitigation: 'Application whitelisting', coverage: 'na' },
      { id: 'T1589', name: 'Generate Personas', description: 'Create fake online identities', tactic: 'Resource Development', tacticId: 'TA0042', platforms: ['Windows', 'Linux', 'macOS', 'SaaS'], dataSources: ['Authentication logs'], detection: 'Behavioral analytics', mitigation: 'Identity verification', coverage: 'na' },
      { id: 'T1608', name: 'Stage Capabilities', description: 'Prepare payloads for delivery', tactic: 'Resource Development', tacticId: 'TA0042', platforms: ['Windows', 'Linux', 'macOS', 'Network'], dataSources: ['File logs', 'Netflow'], detection: 'File reputation services', mitigation: 'Download restrictions', coverage: 'partial' },
    ],
  },
  {
    id: 'TA0001',
    name: 'Initial Access',
    shortName: 'Initial',
    description: 'The adversary is trying to get into your network.',
    techniques: [
      { id: 'T1566', name: 'Phishing', description: 'Targeted phishing to gain initial access', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Mail server logs'], detection: 'Email gateway scanning', mitigation: 'Security awareness training', coverage: 'detected', subTechniques: [
        { id: 'T1566.001', name: 'Spearphishing Attachment', description: 'Phishing with malicious attachment', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Mail server logs', 'File logs'], detection: 'AV scanning attachments', mitigation: 'Attachment filtering', coverage: 'detected' },
        { id: 'T1566.002', name: 'Spearphishing Link', description: 'Phishing with malicious link', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Mail server logs', 'Web proxy logs'], detection: 'URL sandboxing', mitigation: 'Link filtering', coverage: 'detected' },
        { id: 'T1566.003', name: 'Spearphishing via Service', description: 'Phishing through external service', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['Windows', 'Linux', 'macOS', 'SaaS'], dataSources: ['Authentication logs'], detection: 'Service-specific logging', mitigation: 'MFA for services', coverage: 'partial' },
      ]},
      { id: 'T1190', name: 'Exploit Public-Facing Application', description: 'Exploit vulnerability in internet-facing app', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['Windows', 'Linux', 'macOS', 'Network'], dataSources: ['Web application logs', 'Netflow'], detection: 'WAF, IDS/IPS alerts', mitigation: 'Patch management, WAF', coverage: 'detected' },
      { id: 'T1133', name: 'External Remote Services', description: 'Exploit external remote access services', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Authentication logs', 'VPN logs'], detection: 'Failed login monitoring', mitigation: 'MFA, VPN security', coverage: 'detected' },
      { id: 'T1091', name: 'Replication Through Removable Media', description: 'Spread via removable media', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Device logs'], detection: 'USB device monitoring', mitigation: 'Port control, encryption', coverage: 'partial' },
      { id: 'T0865', name: 'Supply Chain Compromise', description: 'Compromise software supply chain', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Process logs'], detection: 'Software integrity checks', mitigation: 'Vendor verification, code review', coverage: 'gap' },
      { id: 'T1078', name: 'Valid Accounts', description: 'Use stolen or default credentials', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['Windows', 'Linux', 'macOS', 'Network', 'SaaS', 'IaaS'], dataSources: ['Authentication logs'], detection: 'Impossible travel detection', mitigation: 'Password policies, MFA', coverage: 'detected', subTechniques: [
        { id: 'T1078.001', name: 'Default Accounts', description: 'Use default system accounts', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['Windows', 'Linux', 'macOS', 'Network', 'SaaS', 'IaaS'], dataSources: ['Authentication logs'], detection: 'Default credential scans', mitigation: 'Remove defaults, change passwords', coverage: 'detected' },
        { id: 'T1078.002', name: 'Domain Accounts', description: 'Use Active Directory accounts', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['Windows'], dataSources: ['Active Directory logs'], detection: 'AD anomaly detection', mitigation: 'Password policies, MFA', coverage: 'detected' },
        { id: 'T1078.003', name: 'Local Accounts', description: 'Use local machine accounts', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Authentication logs'], detection: 'Brute force detection', mitigation: 'Account lockout, MFA', coverage: 'detected' },
        { id: 'T1078.004', name: 'Cloud Accounts', description: 'Use cloud service accounts', tactic: 'Initial Access', tacticId: 'TA0001', platforms: ['SaaS', 'IaaS'], dataSources: ['Cloud audit logs'], detection: 'Cloud access patterns', mitigation: 'Cloud MFA, conditional access', coverage: 'partial' },
      ]},
    ],
  },
  {
    id: 'TA0002',
    name: 'Execution',
    shortName: 'Execution',
    description: 'The adversary is trying to run malicious code.',
    techniques: [
      { id: 'T1059', name: 'Command and Scripting Interpreter', description: 'Abuse command/script interpreters', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'Command logs'], detection: 'Process command-line logging', mitigation: 'Application allowlisting', coverage: 'detected', subTechniques: [
        { id: 'T1059.001', name: 'PowerShell', description: 'Use PowerShell for execution', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows'], dataSources: ['Process logs', 'PowerShell logs'], detection: 'PowerShell logging', mitigation: 'Constrained language mode', coverage: 'detected' },
        { id: 'T1059.003', name: 'Windows Command Shell', description: 'Use cmd.exe for execution', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows'], dataSources: ['Process logs'], detection: 'Command-line auditing', mitigation: 'AppLocker rules', coverage: 'detected' },
        { id: 'T1059.004', name: 'Unix Shell', description: 'Use bash/sh/zsh for execution', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Linux', 'macOS'], dataSources: ['Process logs'], detection: 'Shell command logging', mitigation: 'Audit shell activity', coverage: 'detected' },
        { id: 'T1059.005', name: 'Visual Basic', description: 'Use VBScript/VBA for execution', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows'], dataSources: ['Process logs'], detection: 'Macro scanning', mitigation: 'Disable macros', coverage: 'detected' },
        { id: 'T1059.007', name: 'JavaScript', description: 'Use JS/JScript for execution', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows', 'macOS'], dataSources: ['Process logs'], detection: 'Script engine logging', mitigation: 'Restrict script engines', coverage: 'partial' },
      ]},
      { id: 'T1204', name: 'User Execution', description: 'Trick user into executing code', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'File logs'], detection: 'Application execution logs', mitigation: 'User training, app allowlist', coverage: 'detected', subTechniques: [
        { id: 'T1204.001', name: 'Malicious File', description: 'User opens malicious file', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Antivirus logs'], detection: 'AV scanning', mitigation: 'File type restrictions', coverage: 'detected' },
        { id: 'T1204.002', name: 'Malicious Link', description: 'User clicks malicious link', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Web proxy logs'], detection: 'URL filtering', mitigation: 'Link inspection', coverage: 'detected' },
      ]},
      { id: 'T1059.006', name: 'Python', description: 'Use Python for execution', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs'], detection: 'Python process monitoring', mitigation: 'Python installation control', coverage: 'partial' },
      { id: 'T1059.008', name: 'Node.js', description: 'Use Node.js for execution', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs'], detection: 'Node.js process monitoring', mitigation: 'Runtime environment control', coverage: 'partial' },
      { id: 'T1047', name: 'Windows Management Instrumentation', description: 'Use WMI for execution', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows'], dataSources: ['Process logs', 'WMI logs'], detection: 'WMI event logging', mitigation: 'WMI namespace permissions', coverage: 'detected' },
      { id: 'T1053', name: 'Scheduled Task/Job', description: 'Abuse scheduling mechanisms', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'Scheduled task logs'], detection: 'Schedule change monitoring', mitigation: 'Restrict scheduled tasks', coverage: 'detected', subTechniques: [
        { id: 'T1053.005', name: 'Scheduled Task', description: 'Use Windows Task Scheduler', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows'], dataSources: ['Scheduled task logs'], detection: 'Task creation events', mitigation: 'Task restrictions', coverage: 'detected' },
        { id: 'T1053.003', name: 'Cron', description: 'Use cron jobs', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Linux', 'macOS'], dataSources: ['Cron logs'], detection: 'Cron modification alerts', mitigation: 'Cron job restrictions', coverage: 'detected' },
      ]},
      { id: 'T1559', name: 'Inter-Process Communication', description: 'Execute via IPC components', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows', 'macOS'], dataSources: ['Process logs', 'API logs'], detection: 'API call monitoring', mitigation: 'Component access controls', coverage: 'partial' },
      { id: 'T1203', name: 'Exploitation for Client Execution', description: 'Exploit client-side vulnerability', tactic: 'Execution', tacticId: 'TA0002', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process crash logs'], detection: 'Exploit protection', mitigation: 'Patch applications', coverage: 'gap' },
    ],
  },
  {
    id: 'TA0003',
    name: 'Persistence',
    shortName: 'Persistence',
    description: 'The adversary is trying to maintain their foothold.',
    techniques: [
      { id: 'T1547', name: 'Boot or Logon Autostart Execution', description: 'Persist at boot or logon', tactic: 'Persistence', tacticId: 'TA0003', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Registry logs', 'File logs', 'Boot logs'], detection: 'Registry/file change monitoring', mitigation: 'Startup folder restrictions', coverage: 'detected', subTechniques: [
        { id: 'T1547.001', name: 'Registry Run Keys / Startup Folder', description: 'Persist via registry or startup', tactic: 'Persistence', tacticId: 'TA0003', platforms: ['Windows'], dataSources: ['Registry logs', 'File logs'], detection: 'Run key monitoring', mitigation: 'Registry ACLs', coverage: 'detected' },
        { id: 'T1547.006', name: 'Kernel Modules and Drivers', description: 'Load malicious drivers', tactic: 'Persistence', tacticId: 'TA0003', platforms: ['Windows', 'Linux'], dataSources: ['Driver load logs'], detection: 'Driver signature enforcement', mitigation: 'Driver blocklist', coverage: 'partial' },
      ]},
      { id: 'T1543', name: 'Create or Modify System Process', description: 'Create/modify system services', tactic: 'Persistence', tacticId: 'TA0003', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Service logs', 'Process logs'], detection: 'Service modification alerts', mitigation: 'Service permission controls', coverage: 'detected', subTechniques: [
        { id: 'T1543.003', name: 'Windows Service', description: 'Create Windows service', tactic: 'Persistence', tacticId: 'TA0003', platforms: ['Windows'], dataSources: ['Service logs'], detection: 'New service alerts', mitigation: 'Service creation restrictions', coverage: 'detected' },
        { id: 'T1543.002', name: 'Systemd Service', description: 'Create systemd unit', tactic: 'Persistence', tacticId: 'TA0003', platforms: ['Linux'], dataSources: ['Systemd logs'], detection: 'Unit file monitoring', mitigation: 'Systemd permissions', coverage: 'detected' },
      ]},
      { id: 'T1098', name: 'Account Manipulation', description: 'Manipulate accounts for persistence', tactic: 'Persistence', tacticId: 'TA0003', platforms: ['Windows', 'Linux', 'macOS', 'SaaS', 'IaaS'], dataSources: ['Account change logs'], detection: 'Account modification alerts', mitigation: 'Account change reviews', coverage: 'detected', subTechniques: [
        { id: 'T1098.005', name: 'Domain Account Modification', description: 'Modify domain accounts', tactic: 'Persistence', tacticId: 'TA0003', platforms: ['Windows'], dataSources: ['AD logs'], detection: 'AD change monitoring', mitigation: 'AD delegation controls', coverage: 'detected' },
      ]},
      { id: 'T1505', name: 'Server Software Component', description: 'Modify server software', tactic: 'Persistence', tacticId: 'TA0003', platforms: ['Windows', 'Linux'], dataSources: ['File logs', 'Web logs'], detection: 'Web content integrity', mitigation: 'Server hardening', coverage: 'partial' },
      { id: 'T1136', name: 'Create Account', description: 'Create accounts for persistence', tactic: 'Persistence', tacticId: 'TA0003', platforms: ['Windows', 'Linux', 'macOS', 'SaaS', 'IaaS'], dataSources: ['Account creation logs'], detection: 'New account alerts', mitigation: 'Account provisioning controls', coverage: 'detected', subTechniques: [
        { id: 'T1136.001', name: 'Local Account', description: 'Create local user account', tactic: 'Persistence', tacticId: 'TA0003', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Authentication logs'], detection: 'New local user events', mitigation: 'Local admin restrictions', coverage: 'detected' },
        { id: 'T1136.002', name: 'Domain Account', description: 'Create domain account', tactic: 'Persistence', tacticId: 'TA0003', platforms: ['Windows'], dataSources: ['AD logs'], detection: 'New domain user events', mitigation: 'AD provisioning controls', coverage: 'detected' },
      ]},
      { id: 'T1554', name: 'Compromise Client Software Binary', description: 'Modify client executables', tactic: 'Persistence', tacticId: 'TA0003', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File integrity logs'], detection: 'Binary hash monitoring', mitigation: 'Preload/dylib insert', coverage: 'gap' },
    ],
  },
  {
    id: 'TA0004',
    name: 'Privilege Escalation',
    shortName: 'PrivEsc',
    description: 'The adversary is trying to gain higher-level permissions.',
    techniques: [
      { id: 'T1068', name: 'Exploitation for Privilege Escalation', description: 'Exploit for higher privileges', tactic: 'Privilege Escalation', tacticId: 'TA0004', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process crash logs'], detection: 'Exploit protection', mitigation: 'Patch OS and software', coverage: 'gap' },
      { id: 'T1548', name: 'Abuse Elevation Control Mechanism', description: 'Bypass elevation controls', tactic: 'Privilege Escalation', tacticId: 'TA0004', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs'], detection: 'UAC bypass detection', mitigation: 'UAC configuration', coverage: 'detected', subTechniques: [
        { id: 'T1548.002', name: 'Bypass UAC', description: 'Bypass User Account Control', tactic: 'Privilege Escalation', tacticId: 'TA0004', platforms: ['Windows'], dataSources: ['Process logs'], detection: 'UAC event monitoring', mitigation: 'UAC level settings', coverage: 'detected' },
      ]},
      { id: 'T1078', name: 'Valid Accounts', description: 'Use privileged accounts', tactic: 'Privilege Escalation', tacticId: 'TA0004', platforms: ['Windows', 'Linux', 'macOS', 'SaaS', 'IaaS'], dataSources: ['Authentication logs'], detection: 'Privileged account usage', mitigation: 'PAM solutions', coverage: 'detected' },
      { id: 'T1574', name: 'Hijack Execution Flow', description: 'Hijack normal execution flow', tactic: 'Privilege Escalation', tacticId: 'TA0004', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Process logs'], detection: 'DLL search order hijacking', mitigation: 'Known DLLs list', coverage: 'partial', subTechniques: [
        { id: 'T1574.001', name: 'DLL Search Order Hijacking', description: 'Hijack DLL loading', tactic: 'Privilege Escalation', tacticId: 'TA0004', platforms: ['Windows'], dataSources: ['Process logs', 'File logs'], detection: 'DLL load monitoring', mitigation: 'Safe DLL search mode', coverage: 'partial' },
        { id: 'T1574.002', name: 'DLL Side-Loading', description: 'Side-load malicious DLL', tactic: 'Privilege Escalation', tacticId: 'TA0004', platforms: ['Windows'], dataSources: ['Process logs', 'File logs'], detection: 'Unsigned DLL alerts', mitigation: 'Code signing enforcement', coverage: 'partial' },
        { id: 'T1574.010', name: 'Services File Permissions Weakness', description: 'Exploit weak service perms', tactic: 'Privilege Escalation', tacticId: 'TA0004', platforms: ['Windows'], dataSources: ['File logs', 'Process logs'], detection: 'Service binary change alerts', mitigation: 'Service binary permissions', coverage: 'detected' },
        { id: 'T1574.011', name: 'Path Interception by PATH Environment Variable', description: 'Intercept via PATH variable', tactic: 'Privilege Escalation', tacticId: 'TA0004', platforms: ['Windows', 'Linux'], dataSources: ['Process logs'], detection: 'PATH modification alerts', mitigation: 'PATH environment controls', coverage: 'partial' },
      ]},
      { id: 'T1484', name: 'Domain Policy Modification', description: 'Modify domain policies', tactic: 'Privilege Escalation', tacticId: 'TA0004', platforms: ['Windows'], dataSources: ['AD logs', 'GPO logs'], detection: 'GPO change monitoring', mitigation: 'GPO change approvals', coverage: 'detected' },
      { id: 'T1547', name: 'Boot or Logon Autostart Execution', description: 'Persist with elevated privileges', tactic: 'Privilege Escalation', tacticId: 'TA0004', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Registry logs', 'File logs'], detection: 'Rootkit detection', mitigation: 'Secure boot', coverage: 'detected' },
    ],
  },
  {
    id: 'TA0005',
    name: 'Defense Evasion',
    shortName: 'DefenseEv',
    description: 'The adversary is trying to avoid being detected.',
    techniques: [
      { id: 'T1562', name: 'Impair Defenses', description: 'Disable or impair security tools', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'Service logs'], detection: 'Security tool status monitoring', mitigation: 'Tamper protection', coverage: 'detected', subTechniques: [
        { id: 'T1562.001', name: 'Disable or Modify Tools', description: 'Disable AV/firewall', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'Service logs'], detection: 'AV disablement alerts', mitigation: 'Tamper protection enabled', coverage: 'detected' },
        { id: 'T1562.004', name: 'Disable or Modify System Firewall', description: 'Disable host firewall', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Firewall logs'], detection: 'Firewall rule changes', mitigation: 'Firewall policy locks', coverage: 'detected' },
        { id: 'T1562.006', name: 'Indicate Compromise', description: 'Fake indicators of compromise', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Antivirus logs'], detection: 'Behavioral analysis', mitigation: 'Hunt-based detection', coverage: 'gap' },
      ]},
      { id: 'T1027', name: 'Obfuscated Files or Information', description: 'Obfuscate files to evade detection', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs'], detection: 'File entropy analysis', mitigation: 'File scanning', coverage: 'partial', subTechniques: [
        { id: 'T1027.002', name: 'Software Packing', description: 'Pack binaries to hide them', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs'], detection: 'Unpacking sandbox', mitigation: 'Packed binary blocking', coverage: 'partial' },
      ]},
      { id: 'T1036', name: 'Masquerading', description: 'Masquerade as legitimate files', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs'], detection: 'File name/path analysis', mitigation: 'Signed binary policy', coverage: 'detected', subTechniques: [
        { id: 'T1036.005', name: 'Match Legitimate Name or Location', description: 'Match legitimate names', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs'], detection: 'Known good hash comparison', mitigation: 'Allowlist approach', coverage: 'detected' },
        { id: 'T1036.004', name: 'Masquerade Task or Service', description: 'Fake task/service name', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows', 'Linux'], dataSources: ['Process logs', 'Service logs'], detection: 'Service name validation', mitigation: 'Service naming conventions', coverage: 'detected' },
      ]},
      { id: 'T1218', name: 'Signed Binary Proxy Execution', description: 'Use signed binaries for proxy', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows'], dataSources: ['Process logs'], detection: 'LOLBins usage monitoring', mitigation: 'AppLocker rules', coverage: 'detected' },
      { id: 'T1112', name: 'Modify Registry', description: 'Modify registry for evasion', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows'], dataSources: ['Registry logs'], detection: 'Registry change monitoring', mitigation: 'Registry ACLs', coverage: 'detected' },
      { id: 'T1221', name: 'Template Injection', description: 'Inject code into templates', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows'], dataSources: ['Process logs', 'File logs'], detection: 'Template macro scanning', mitigation: 'Template restrictions', coverage: 'partial' },
      { id: 'T1140', name: 'Deobfuscate/Decode Files or Information', description: 'Deobfuscate at runtime', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs'], detection: 'Decode routine detection', mitigation: 'Behavioral analysis', coverage: 'partial' },
      { id: 'T1055', name: 'Process Injection', description: 'Inject into legitimate processes', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'API logs'], detection: 'Injection technique detection', mitigation: 'ETW monitoring', coverage: 'partial' },
      { id: 'T1070', name: 'Indicator Removal', description: 'Remove evidence of compromise', tactic: 'Defense Evasion', tacticId: 'TA0005', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Process logs'], detection: 'Log deletion alerts', mitigation: 'Centralized logging', coverage: 'detected' },
    ],
  },
  {
    id: 'TA0006',
    name: 'Credential Access',
    shortName: 'CredAccess',
    description: 'The adversary is trying to steal account names and passwords.',
    techniques: [
      { id: 'T1003', name: 'OS Credential Dumping', description: 'Dump credentials from OS storage', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'API calls'], detection: 'Credential dump tool detection', mitigation: 'LSASS protection', coverage: 'detected', subTechniques: [
        { id: 'T1003.001', name: 'LSASS Memory', description: 'Dump LSASS memory', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows'], dataSources: ['Process logs'], detection: 'LSASS access alerts', mitigation: 'Protected LSA', coverage: 'detected' },
        { id: 'T1003.002', name: 'Security Account Manager', description: 'Dump SAM database', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows'], dataSources: ['File logs'], detection: 'SAM file access alerts', mitigation: 'SAM encryption', coverage: 'detected' },
        { id: 'T1003.004', name: 'LSA Secrets', description: 'Dump LSA secrets', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows'], dataSources: ['Registry logs'], detection: 'LSA key access alerts', mitigation: 'LSA protection', coverage: 'detected' },
        { id: 'T1003.005', name: 'Cached Domain Credentials', description: 'Dump cached credentials', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows'], dataSources: ['Registry logs'], detection: 'Cached creds access', mitigation: 'Cache size limits', coverage: 'detected' },
      ]},
      { id: 'T1558', name: 'Steal or Forge Kerberos Tickets', description: 'Steal/forg Kerberos tickets', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows'], dataSources: ['Authentication logs'], detection: 'Golden/Silver ticket detection', mitigation: 'Kerberos security features', coverage: 'detected', subTechniques: [
        { id: 'T1558.001', name: 'Golden Ticket', description: 'Forge krbtgt ticket', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows'], dataSources: ['Authentication logs'], detection: 'krbtgt hash use alerts', mitigation: 'krbtgt password rotation', coverage: 'detected' },
        { id: 'T1558.002', name: 'Silver Ticket', description: 'Forge service ticket', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows'], dataSources: ['Authentication logs'], detection: 'Service account misuse', mitigation: 'Service account security', coverage: 'detected' },
      ]},
      { id: 'T1557', name: 'Adversary-in-the-Middle', description: 'Intercept credentials via MitM', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows', 'Linux', 'macOS', 'Network'], dataSources: ['Network traffic', 'Certificate logs'], detection: 'LLMNR/NBT-NS monitoring', mitigation: 'Disable LLMNR/NBT-NS', coverage: 'detected' },
      { id: 'T1110', name: 'Brute Force', description: 'Guess credentials via brute force', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows', 'Linux', 'macOS', 'Network', 'SaaS', 'IaaS'], dataSources: ['Authentication logs'], detection: 'Brute force detection', mitigation: 'Account lockout, rate limiting', coverage: 'detected', subTechniques: [
        { id: 'T1110.001', name: 'Password Guessing', description: 'Guess passwords', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows', 'Linux', 'macOS', 'Network', 'SaaS', 'IaaS'], dataSources: ['Authentication logs'], detection: 'Failed login tracking', mitigation: 'Strong passwords', coverage: 'detected' },
        { id: 'T1110.003', name: 'Password Spraying', description: 'Try common passwords across users', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows', 'Linux', 'macOS', 'SaaS', 'IaaS'], dataSources: ['Authentication logs'], detection: 'Same password multiple users', mitigation: 'Unique passwords per account', coverage: 'detected' },
        { id: 'T1110.004', name: 'Credential Stuffing', description: 'Try leaked credentials', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows', 'Linux', 'macOS', 'SaaS', 'IaaS'], dataSources: ['Authentication logs'], detection: 'Breach credential check', mitigation: 'Password rotation after breach', coverage: 'detected' },
      ]},
      { id: 'T1539', name: 'Steal Web Session Cookie', description: 'Steal session cookies', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Network traffic'], detection: 'Cookie theft detection', mitigation: 'HttpOnly cookies, HTTPS', coverage: 'partial' },
      { id: 'T1556', name: 'Modify Authentication Process', description: 'Modify auth to capture creds', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows'], dataSources: ['Authentication logs'], detection: 'Pluggable auth monitoring', mitigation: 'Auth module integrity', coverage: 'partial' },
      { id: 'T1621', name: 'Multi-Factor Authentication Interception', description: 'Intercept MFA codes', tactic: 'Credential Access', tacticId: 'TA0006', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Authentication logs'], detection: 'MFA bypass attempts', mitigation: 'FIDO2 hardware keys', coverage: 'gap' },
    ],
  },
  {
    id: 'TA0007',
    name: 'Discovery',
    shortName: 'Discovery',
    description: 'The adversary is trying to figure out your environment.',
    techniques: [
      { id: 'T1082', name: 'System Information Discovery', description: 'Gather system information', tactic: 'Discovery', tacticId: 'TA0007', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs'], detection: 'System info command monitoring', mitigation: 'Restrict system commands', coverage: 'detected' },
      { id: 'T1083', name: 'File and Directory Discovery', description: 'Find files and directories', tactic: 'Discovery', tacticId: 'TA0007', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Process logs'], detection: 'File enumeration monitoring', mitigation: 'Access controls', coverage: 'detected' },
      { id: 'T1046', name: 'Network Service Discovery', description: 'Discover network services', tactic: 'Discovery', tacticId: 'TA0007', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Netflow', 'Process logs'], detection: 'Port scan detection', mitigation: 'Network segmentation', coverage: 'detected' },
      { id: 'T1018', name: 'Remote System Discovery', description: 'Find remote systems', tactic: 'Discovery', tacticId: 'TA0007', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs'], detection: 'Network enumeration monitoring', mitigation: 'Host discovery prevention', coverage: 'detected' },
      { id: 'T1007', name: 'System Service Discovery', description: 'Enumerate running services', tactic: 'Discovery', tacticId: 'TA0007', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'Service logs'], detection: 'Service query monitoring', mitigation: 'Service info hiding', coverage: 'detected' },
      { id: 'T1016', name: 'System Network Configuration Discovery', description: 'Get network config info', tactic: 'Discovery', tacticId: 'TA0007', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs'], detection: 'Network config command monitoring', mitigation: 'Network info restrictions', coverage: 'detected' },
      { id: 'T1120', name: 'Peripheral Device Discovery', description: 'Find connected peripherals', tactic: 'Discovery', tacticId: 'TA0007', platforms: ['Windows'], dataSources: ['Process logs'], detection: 'Device query monitoring', mitigation: 'Device driver restrictions', coverage: 'partial' },
      { id: 'T1049', name: 'System Network Connections Discovery', description: 'Find active connections', tactic: 'Discovery', tacticId: 'TA0007', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs'], detection: 'Connection listing monitoring', mitigation: 'Connection info hiding', coverage: 'detected' },
      { id: 'T1057', name: 'Process Discovery', description: 'Enumerate running processes', tactic: 'Discovery', tacticId: 'TA0007', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs'], detection: 'Process listing monitoring', mitigation: 'Process info hiding', coverage: 'detected' },
      { id: 'T1069', name: 'Permission Groups Discovery', description: 'Find permission groups', tactic: 'Discovery', tacticId: 'TA0007', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs'], detection: 'Group query monitoring', mitigation: 'Group membership hiding', coverage: 'detected' },
      { id: 'T1087', name: 'Account Discovery', description: 'Find local/domain accounts', tactic: 'Discovery', tacticId: 'TA0007', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs'], detection: 'Account query monitoring', mitigation: 'Account enumeration limits', coverage: 'detected' },
      { id: 'T1518', name: 'Software Discovery', description: 'Find installed software', tactic: 'Discovery', tacticId: 'TA0007', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'Registry logs'], detection: 'Software query monitoring', mitigation: 'Software inventory hiding', coverage: 'detected' },
      { id: 'T1497', name: 'Virtualization/Sandbox Evasion', description: 'Detect and avoid sandboxes', tactic: 'Discovery', tacticId: 'TA0007', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs'], detection: 'VM detection queries', mitigation: 'Sandbox transparency', coverage: 'partial' },
    ],
  },
  {
    id: 'TA0008',
    name: 'Lateral Movement',
    shortName: 'Lateral',
    description: 'The adversary is trying to move through your environment.',
    techniques: [
      { id: 'T1021', name: 'Remote Services', description: 'Use remote services for movement', tactic: 'Lateral Movement', tacticId: 'TA0008', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Authentication logs', 'Process logs'], detection: 'Remote login monitoring', mitigation: 'MFA, network segmentation', coverage: 'detected', subTechniques: [
        { id: 'T1021.001', name: 'Remote Desktop Protocol', description: 'Use RDP for lateral movement', tactic: 'Lateral Movement', tacticId: 'TA0008', platforms: ['Windows'], dataSources: ['Authentication logs'], detection: 'RDP connection monitoring', mitigation: 'RDP restrictions, MFA', coverage: 'detected' },
        { id: 'T1021.002', name: 'SMB/Windows Admin Shares', description: 'Use SMB shares', tactic: 'Lateral Movement', tacticId: 'TA0008', platforms: ['Windows'], dataSources: ['Network traffic', 'Authentication logs'], detection: 'Admin share access alerts', mitigation: 'Disable admin shares', coverage: 'detected' },
        { id: 'T1021.004', name: 'SSH', description: 'Use SSH for lateral movement', tactic: 'Lateral Movement', tacticId: 'TA0008', platforms: ['Linux', 'macOS'], dataSources: ['Authentication logs'], detection: 'SSH connection monitoring', mitigation: 'SSH key management', coverage: 'detected' },
        { id: 'T1021.006', name: 'Windows Remote Management', description: 'Use WinRM for movement', tactic: 'Lateral Movement', tacticId: 'TA0008', platforms: ['Windows'], dataSources: ['Process logs', 'Authentication logs'], detection: 'WinRM usage monitoring', mitigation: 'WinRM restrictions', coverage: 'detected' },
      ]},
      { id: 'T1021.005', name: 'VNC', description: 'Use VNC for lateral movement', tactic: 'Lateral Movement', tacticId: 'TA0008', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Network traffic'], detection: 'VNC connection monitoring', mitigation: 'VNC restrictions', coverage: 'partial' },
      { id: 'T1570', name: 'Lateral Tool Transfer', description: 'Transfer tools between systems', tactic: 'Lateral Movement', tacticId: 'TA0008', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Network traffic', 'File logs'], detection: 'Unusual file transfers', mitigation: 'File transfer restrictions', coverage: 'detected' },
      { id: 'T1550', name: 'Use Alternate Authentication Material', description: 'Use alternate credentials', tactic: 'Lateral Movement', tacticId: 'TA0008', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Authentication logs'], detection: 'Pass-the-hash/ticket detection', mitigation: 'Credential protections', coverage: 'detected', subTechniques: [
        { id: 'T1550.002', name: 'Pass the Hash', description: 'Use NTLM hashes', tactic: 'Lateral Movement', tacticId: 'TA0008', platforms: ['Windows'], dataSources: ['Authentication logs'], detection: 'PtH detection', mitigation: 'Restricted Admin Mode', coverage: 'detected' },
        { id: 'T1550.003', name: 'Pass the Ticket', description: 'Use Kerberos tickets', tactic: 'Lateral Movement', tacticId: 'TA0008', platforms: ['Windows'], dataSources: ['Authentication logs'], detection: 'PtT detection', mitigation: 'Kerberos protections', coverage: 'detected' },
        { id: 'T1550.001', name: 'Web Session Cookie', description: 'Use stolen cookies', tactic: 'Lateral Movement', tacticId: 'TA0008', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Network traffic'], detection: 'Cookie reuse detection', mitigation: 'Session management', coverage: 'partial' },
      ]},
      { id: 'T1470', name: 'Lateral Phishing', description: 'Phish internal targets', tactic: 'Lateral Movement', tacticId: 'TA0008', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Mail server logs'], detection: 'Internal phishing detection', mitigation: 'Email security', coverage: 'partial' },
    ],
  },
  {
    id: 'TA0009',
    name: 'Collection',
    shortName: 'Collection',
    description: 'The adversary is trying to gather data of interest to their goal.',
    techniques: [
      { id: 'T1005', name: 'Data from Local System', description: 'Collect data from local system', tactic: 'Collection', tacticId: 'TA0009', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Process logs'], detection: 'Sensitive file access alerts', mitigation: 'DLP, file encryption', coverage: 'detected' },
      { id: 'T1039', name: 'Data from Network Shared Drive', description: 'Collect data from shares', tactic: 'Collection', tacticId: 'TA0009', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Network traffic'], detection: 'Share access monitoring', mitigation: 'Share access controls', coverage: 'detected' },
      { id: 'T1025', name: 'Data from Removable Media', description: 'Collect data from USB drives', tactic: 'Collection', tacticId: 'TA0009', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Device logs', 'File logs'], detection: 'USB file copy alerts', mitigation: 'USB port control', coverage: 'detected' },
      { id: 'T1185', name: 'Data from Cloud Storage', description: 'Collect data from cloud', tactic: 'Collection', tacticId: 'TA0009', platforms: ['SaaS', 'IaaS'], dataSources: ['Cloud API logs'], detection: 'Cloud download monitoring', mitigation: 'Cloud DLP', coverage: 'partial' },
      { id: 'T1113', name: 'Screen Capture', description: 'Capture screenshots', tactic: 'Collection', tacticId: 'TA0009', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs'], detection: 'Screenshot tool detection', mitigation: 'Screen capture restrictions', coverage: 'partial' },
      { id: 'T1123', name: 'Audio Capture', description: 'Capture audio from microphone', tactic: 'Collection', tacticId: 'TA0009', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Device logs'], detection: 'Microphone access alerts', mitigation: 'Hardware disabling', coverage: 'gap' },
      { id: 'T1125', name: 'Video Capture', description: 'Capture video from camera', tactic: 'Collection', tacticId: 'TA0009', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Device logs'], detection: 'Camera access alerts', mitigation: 'Camera disabling', coverage: 'gap' },
      { id: 'T1056', name: 'Input Capture', description: 'Capture user input', tactic: 'Collection', tacticId: 'TA0009', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs'], detection: 'Keylogger detection', mitigation: 'Input method security', coverage: 'partial', subTechniques: [
        { id: 'T1056.001', name: 'Keylogging', description: 'Capture keystrokes', tactic: 'Collection', tacticId: 'TA0009', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs'], detection: 'Keylogger signatures', mitigation: 'Secure keyboard input', coverage: 'partial' },
        { id: 'T1056.002', name: 'GUI Input Capture', description: 'Capture GUI interactions', tactic: 'Collection', tacticId: 'TA0009', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs'], detection: 'Screen scraper detection', mitigation: 'Input hook monitoring', coverage: 'gap' },
      ]},
      { id: 'T1560', name: 'Archive Collected Data', description: 'Archive data for exfil', tactic: 'Collection', tacticId: 'TA0009', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Process logs'], detection: 'Archive tool usage', mitigation: 'Archive format restrictions', coverage: 'partial' },
      { id: 'T1114', name: 'Email Collection', description: 'Collect email data', tactic: 'Collection', tacticId: 'TA0009', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Mail client logs'], detection: 'Email export monitoring', mitigation: 'Email access controls', coverage: 'partial' },
    ],
  },
  {
    id: 'TA0010',
    name: 'Command and Control',
    shortName: 'C2',
    description: 'The adversary is trying to communicate with compromised systems to control them.',
    techniques: [
      { id: 'T1071', name: 'Application Layer Protocol', description: 'Use app layer protocols for C2', tactic: 'Command and Control', tacticId: 'TA0010', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Netflow', 'Packet captures'], detection: 'Protocol anomaly detection', mitigation: 'Traffic inspection', coverage: 'detected', subTechniques: [
        { id: 'T1071.001', name: 'Web Protocols', description: 'Use HTTP/HTTPS for C2', tactic: 'Command and Control', tacticId: 'TA0010', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Proxy logs', 'Netflow'], detection: 'HTTP beaconing detection', mitigation: 'TLS inspection', coverage: 'detected' },
        { id: 'T1071.004', name: 'DNS', description: 'Use DNS for C2', tactic: 'Command and Control', tacticId: 'TA0010', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['DNS logs'], detection: 'DNS tunneling detection', mitigation: 'DNS logging, filtering', coverage: 'detected' },
        { id: 'T1071.003', name: 'Mail Protocols', description: 'Use SMTP/POP/IMAP for C2', tactic: 'Command and Control', tacticId: 'TA0010', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Mail server logs'], detection: 'Email pattern analysis', mitigation: 'Email gateway filtering', coverage: 'partial' },
      ]},
      { id: 'T1105', name: 'Ingress Tool Transfer', description: 'Download tools from C2', tactic: 'Command and Control', tacticId: 'TA0010', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Netflow', 'File logs'], detection: 'Download monitoring', mitigation: 'Download restrictions', coverage: 'detected' },
      { id: 'T1095', name: 'Non-Application Layer Protocol', description: 'Use non-standard protocols', tactic: 'Command and Control', tacticId: 'TA0010', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Netflow', 'Packet captures'], detection: 'Unknown protocol detection', mitigation: 'Protocol allowlisting', coverage: 'partial' },
      { id: 'T1092', name: 'Communication through Proxy', description: 'Use proxies for C2', tactic: 'Command and Control', tacticId: 'TA0010', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Proxy logs', 'Netflow'], detection: 'Proxy chain detection', mitigation: 'Proxy restrictions', coverage: 'partial' },
      { id: 'T1102', name: 'Web Service', description: 'Use web services for C2', tactic: 'Command and Control', tacticId: 'TA0010', platforms: ['Windows', 'Linux', 'macOS', 'SaaS'], dataSources: ['Cloud API logs', 'Netflow'], detection: 'Cloud service monitoring', mitigation: 'Cloud access controls', coverage: 'partial' },
      { id: 'T1008', name: 'Fallback Channels', description: 'Fallback channels if primary fails', tactic: 'Command and Control', tacticId: 'TA0010', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Netflow'], detection: 'Multiple channel detection', mitigation: 'Comprehensive traffic analysis', coverage: 'gap' },
      { id: 'T1573', name: 'Encrypted Channel', description: 'Encrypt C2 communications', tactic: 'Command and Control', tacticId: 'TA0010', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Packet captures', 'SSL/TLS logs'], detection: 'Encryption anomalies', mitigation: 'TLS inspection', coverage: 'partial' },
      { id: 'T1132', name: 'Data Encoding', description: 'Encode C2 data', tactic: 'Command and Control', tacticId: 'TA0010', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Packet captures'], detection: 'Encoding detection', mitigation: 'Traffic analysis', coverage: 'partial' },
      { id: 'T1043', name: 'Commonly Used Port', description: 'Use common ports for C2', tactic: 'Command and Control', tacticId: 'TA0010', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Netflow'], detection: 'Port usage analysis', mitigation: 'Port restrictions', coverage: 'detected' },
      { id: 'T1571', name: 'Non-Standard Port', description: 'Use non-standard ports', tactic: 'Command and Control', tacticId: 'TA0010', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Netflow'], detection: 'Unusual port detection', mitigation: 'Port allowlisting', coverage: 'detected' },
    ],
  },
  {
    id: 'TA0011',
    name: 'Exfiltration',
    shortName: 'Exfil',
    description: 'The adversary is trying to steal data.',
    techniques: [
      { id: 'T1048', name: 'Exfiltration Over Alternative Protocol', description: 'Exfiltrate over non-standard protocol', tactic: 'Exfiltration', tacticId: 'TA0011', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Netflow', 'Packet captures'], detection: 'Large transfer detection', mitigation: 'DLP, traffic analysis', coverage: 'detected', subTechniques: [
        { id: 'T1048.003', name: 'Exfiltration Over Unencrypted/Obfuscated Non-C2 Protocol', description: 'Exfiltrate over unencrypted channel', tactic: 'Exfiltration', tacticId: 'TA0011', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Netflow'], detection: 'Unencrypted large transfers', mitigation: 'Encryption requirements', coverage: 'detected' },
        { id: 'T1048.002', name: 'Exfiltration Over Encrypted Non-C2 Protocol', description: 'Exfiltrate over encrypted non-C2', tactic: 'Exfiltration', tacticId: 'TA0011', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Netflow', 'SSL/TLS logs'], detection: 'Encrypted volume analysis', mitigation: 'TLS inspection', coverage: 'partial' },
      ]},
      { id: 'T1041', name: 'Exfiltration Over C2 Channel', description: 'Exfiltrate over existing C2', tactic: 'Exfiltration', tacticId: 'TA0011', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Netflow'], detection: 'C2 volume analysis', mitigation: 'C2 detection', coverage: 'partial' },
      { id: 'T1567', name: 'Exfiltration Over Web Service', description: 'Exfiltrate via web services', tactic: 'Exfiltration', tacticId: 'TA0011', platforms: ['Windows', 'Linux', 'macOS', 'SaaS'], dataSources: ['Cloud API logs', 'Netflow'], detection: 'Cloud upload monitoring', mitigation: 'Cloud DLP', coverage: 'partial', subTechniques: [
        { id: 'T1567.002', name: 'Exfiltration to Cloud Storage', description: 'Upload to cloud storage', tactic: 'Exfiltration', tacticId: 'TA0011', platforms: ['Windows', 'Linux', 'macOS', 'SaaS'], dataSources: ['Cloud API logs'], detection: 'Storage upload alerts', mitigation: 'Cloud access controls', coverage: 'partial' },
      ]},
      { id: 'T1052', name: 'Exfiltration Over Physical Medium', description: 'Physically remove data', tactic: 'Exfiltration', tacticId: 'TA0011', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Device logs'], detection: 'USB/media usage alerts', mitigation: 'Media port control', coverage: 'detected' },
      { id: 'T1537', name: 'Transfer Data to Cloud Account', description: 'Transfer to personal cloud', tactic: 'Exfiltration', tacticId: 'TA0011', platforms: ['Windows', 'Linux', 'macOS', 'SaaS'], dataSources: ['Cloud API logs', 'Netflow'], detection: 'Personal cloud sync alerts', mitigation: 'Sync app restrictions', coverage: 'partial' },
      { id: 'T1011', name: 'Exfiltration Over Other Network Medium', description: 'Exfiltrate over other medium', tactic: 'Exfiltration', tacticId: 'TA0011', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Bluetooth logs', 'Wireless logs'], detection: 'Non-network transfer alerts', mitigation: 'Peripheral restrictions', coverage: 'gap' },
    ],
  },
  {
    id: 'TA0040',
    name: 'Impact',
    shortName: 'Impact',
    description: 'The adversary is trying to manipulate, interrupt, or destroy your systems and data.',
    techniques: [
      { id: 'T1486', name: 'Data Encrypted for Impact', description: 'Encrypt data for ransom', tactic: 'Impact', tacticId: 'TA0040', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Process logs'], detection: 'Mass encryption detection', mitigation: 'Backups, file integrity', coverage: 'detected' },
      { id: 'T1485', name: 'Data Destruction', description: 'Destroy data and systems', tactic: 'Impact', tacticId: 'TA0040', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Process logs'], detection: 'Mass deletion detection', mitigation: 'Backups, file versioning', coverage: 'detected' },
      { id: 'T1498', name: 'Network Denial of Service', description: 'Disrupt network availability', tactic: 'Impact', tacticId: 'TA0040', platforms: ['Windows', 'Linux', 'macOS', 'Network'], dataSources: ['Netflow', 'Performance logs'], detection: 'DoS detection', mitigation: 'DDoS protection', coverage: 'detected' },
      { id: 'T1499', name: 'Endpoint Denial of Service', description: 'Disrupt endpoint availability', tactic: 'Impact', tacticId: 'TA0040', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'Performance logs'], detection: 'Resource exhaustion detection', mitigation: 'Resource limits', coverage: 'partial' },
      { id: 'T1529', name: 'System Shutdown/Reboot', description: 'Shutdown or reboot systems', tactic: 'Impact', tacticId: 'TA0040', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Process logs', 'System logs'], detection: 'Shutdown/reboot alerts', mitigation: 'Shutdown privileges', coverage: 'detected' },
      { id: 'T1565', name: 'Data Manipulation', description: 'Manipulate data for impact', tactic: 'Impact', tacticId: 'TA0040', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Database logs'], detection: 'Data modification alerts', mitigation: 'Data integrity controls', coverage: 'partial' },
      { id: 'T1611', name: 'Defacement', description: 'Deface websites/apps', tactic: 'Impact', tacticId: 'TA0040', platforms: ['Windows', 'Linux', 'macOS', 'Network'], dataSources: ['Web logs', 'File logs'], detection: 'Content change monitoring', mitigation: 'CMS hardening', coverage: 'partial' },
      { id: 'T1561', name: 'Disk Content Wipe', description: 'Wipe disk contents', tactic: 'Impact', tacticId: 'TA0040', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['Disk logs', 'Process logs'], detection: 'Disk wipe tool detection', mitigation: 'Disk encryption, backups', coverage: 'detected' },
      { id: 'T1490', name: 'Inhibit System Recovery', description: 'Prevent recovery', tactic: 'Impact', tacticId: 'TA0040', platforms: ['Windows', 'Linux', 'macOS'], dataSources: ['File logs', 'Backup logs'], detection: 'Backup deletion alerts', mitigation: 'Offline backups', coverage: 'detected' },
      { id: 'T0885', name: 'Account Access Removal', description: 'Remove system access', tactic: 'Impact', tacticId: 'TA0040', platforms: ['Windows', 'Linux', 'macOS', 'SaaS', 'IaaS'], dataSources: ['Account change logs'], detection: 'Account removal alerts', mitigation: 'Account recovery procedures', coverage: 'detected' },
    ],
  },
];

// Adversary Group Profiles
const ADVERSARY_GROUPS: AdversaryGroup[] = [
  {
    id: 'APT29',
    name: 'Cozy Bear',
    aliases: ['APT29', 'CozyBear', 'The Dukes', 'Midnight Blizzard'],
    country: 'Russia',
    motivation: 'Intelligence Collection',
    techniques: ['T1566.001', 'T1566.002', 'T1190', 'T1059.001', 'T1059.003', 'T1027.002', 'T1003.001', 'T1558.001', 'T1071.001'],
    description: 'Russian Foreign Intelligence Service (SVR) group known for sophisticated supply chain attacks and credential harvesting campaigns targeting government and diplomatic organizations.',
    firstSeen: '2008',
    lastSeen: '2024',
  },
  {
    id: 'APT28',
    name: 'Fancy Bear',
    aliases: ['APT28', 'FancyBear', 'Sofacy', 'Strontium', 'Pawn Storm'],
    country: 'Russia',
    motivation: 'Military/Espionage',
    techniques: ['T1566.001', 'T1190', 'T1078.002', 'T1059.001', 'T1059.003', 'T1027.002', 'T1003.001', 'T1071.001', 'T1048.003'],
    description: 'Russian GRU-linked threat actor specializing in spear-phishing, credential theft, and zero-day exploitation against government, military, and think tank targets worldwide.',
    firstSeen: '2007',
    lastSeen: '2024',
  },
  {
    id: 'APT41',
    name: 'Winnti Group',
    aliases: ['APT41', 'Winnti', 'Barium', 'Wicked Panda', 'Wicked Spider'],
    country: 'China',
    motivation: 'Espionage + Financial Gain',
    techniques: ['T1566.001', 'T1190', 'T1059.001', 'T1059.004', 'T1543.003', 'T1547.001', 'T1003.001', 'T1021.001', 'T1071.001'],
    description: 'Chinese state-sponsored group that conducts both espionage and financially-motivated operations, notably targeting gaming, healthcare, and software supply chains.',
    firstSeen: '2012',
    lastSeen: '2024',
  },
  {
    id: 'Lazarus',
    name: 'Lazarus Group',
    aliases: ['Lazarus', 'Hidden Cobra', 'Zinc', 'Appleworm', 'NickyHurler'],
    country: 'North Korea',
    motivation: 'Financial + Espionage',
    techniques: ['T1566.001', 'T1190', 'T1059.001', 'T1059.003', 'T1486', 'T1053.005', 'T1003.001', 'T1071.001', 'T1048.003'],
    description: 'North Korean state-sponsored group responsible for major financial heists including SWIFT attacks, cryptocurrency theft, and ransomware operations funding regime activities.',
    firstSeen: '2009',
    lastSeen: '2024',
  },
  {
    id: 'Sandworm',
    name: 'Sandworm Team',
    aliases: ['Sandworm', 'Electrum', 'Iron Viking', 'Seashell Blizzard', 'Voodoo Bear'],
    country: 'Russia',
    motivation: 'Destruction/Espionage',
    techniques: ['T1566.001', 'T1190', 'T1059.001', 'T1059.003', 'T1486', 'T1485', 'T1498', 'T1499', 'T1490'],
    description: 'Russian military GRU Unit 74455 known for destructive attacks including NotPetya wiper, Ukrainian power grid attacks, and Olympic Destroyer sabotage operations.',
    firstSeen: '2014',
    lastSeen: '2024',
  },
  {
    id: 'FIN7',
    name: 'FIN7',
    aliases: ['FIN7', 'Carbanak', 'Cobra Bat', 'Gold Kingswood', 'Jabber Zeus'],
    country: 'Eastern Europe',
    motivation: 'Financial Crime',
    techniques: ['T1566.001', 'T1190', 'T1059.001', 'T1059.003', 'T1543.003', 'T1003.001', 'T1071.001', 'T1567.002'],
    description: 'Sophisticated cybercrime syndicate focused on point-of-sale (POS) malware and payment card theft, targeting hospitality, restaurant, and gaming industries globally.',
    firstSeen: '2013',
    lastSeen: '2024',
  },
];

// Sample vulnerabilities for mapping
const SAMPLE_VULNERABILITIES = [
  { id: 'CVE-2024-1234', name: 'Remote Code Execution in Apache Struts', severity: 'critical', category: 'web-app' },
  { id: 'CVE-2024-5678', name: 'Privilege Escalation in Linux Kernel', severity: 'high', category: 'priv-esc' },
  { id: 'CVE-2024-9012', name: 'SQL Injection in Enterprise App', severity: 'critical', category: 'web-app' },
  { id: 'CVE-2024-3456', name: 'Authentication Bypass in VPN Gateway', severity: 'high', category: 'auth' },
  { id: 'CVE-2024-7890', name: 'XXE in XML Parser Library', severity: 'medium', category: 'web-app' },
  { id: 'CVE-2024-2345', name: 'Buffer Overflow in PDF Processor', severity: 'high', category: 'client-exec' },
  { id: 'CVE-2024-6789', name: 'Deserialization Vulnerability in Java', severity: 'critical', category: 'exec' },
  { id: 'CVE-2024-4567', name: 'SSRF in Cloud Management Console', severity: 'medium', category: 'cloud' },
];

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

function getCoverageIcon(status: CoverageStatus) {
  switch (status) {
    case 'detected': return <CheckCircle2 className="h-3.5 w-3.5" />;
    case 'partial': return <MinusCircle className="h-3.5 w-3.5" />;
    case 'gap': return <XCircle className="h-3.5 w-3.5" />;
    case 'na': return <HelpCircle className="h-3.5 w-3.5" />;
  }
}

function getStatusBadgeVariant(status: CoverageStatus): 'default' | 'secondary' | 'destructive' | 'outline' {
  switch (status) {
    case 'detected': return 'default';
    case 'partial': return 'secondary';
    case 'gap': return 'destructive';
    case 'na': return 'outline';
  }
}

function calculateCoverageStats(tactics: Tactic[]): CoverageStats {
  let total = 0, detected = 0, partial = 0, gap = 0, na = 0;

  tactics.forEach(tactic => {
    tactic.techniques.forEach(tech => {
      total++;
      switch (tech.coverage) {
        case 'detected': detected++; break;
        case 'partial': partial++; break;
        case 'gap': gap++; break;
        case 'na': na++; break;
      }
      if (tech.subTechniques) {
        tech.subTechniques.forEach(sub => {
          total++;
          switch (sub.coverage) {
            case 'detected': detected++; break;
            case 'partial': partial++; break;
            case 'gap': gap++; break;
            case 'na': na++; break;
          }
        });
      }
    });
  });

  const coveragePercentage = total > 0 ? Math.round(((detected + partial * 0.5) / (total - na)) * 100) : 0;

  return { totalTechniques: total, detected, partial, gap, na, coveragePercentage };
}

function getTacticCoverage(tactic: Tactic): { detected: number; total: number; percentage: number } {
  let detected = 0, total = 0;
  tactic.techniques.forEach(tech => {
    total++;
    if (tech.coverage === 'detected') detected++;
    if (tech.subTechniques) {
      tech.subTechniques.forEach(sub => {
        total++;
        if (sub.coverage === 'detected') detected++;
      });
    }
  });
  return { detected, total, percentage: total > 0 ? Math.round((detected / total) * 100) : 0 };
}

// ============================================================================
// MAIN COMPONENT
// ============================================================================

export default function MitreAttackDashboard() {
  // State management
  const [activeTab, setActiveTab] = useState('matrix');
  const [selectedTactic, setSelectedTactic] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [coverageFilter, setCoverageFilter] = useState<CoverageStatus | 'all'>('all');
  const [selectedTechnique, setSelectedTechnique] = useState<Technique | null>(null);
  const [isDetailOpen, setIsDetailOpen] = useState(false);
  const [expandedTactics, setExpandedTactics] = useState<Set<string>>(new Set());
  const [selectedGroup, setSelectedGroup] = useState<AdversaryGroup | null>(null);
  const [vulnerabilities, setVulnerabilities] = useState(SAMPLE_VULNERABILITIES);
  const [mappingResults, setMappingResults] = useState<VulnerabilityMapping[]>([]);
  const [isMapping, setIsMapping] = useState(false);

  // Computed values
  const coverageStats = useMemo(() => calculateCoverageStats(ATTACK_TACTICS), []);

  const filteredTactics = useMemo(() => {
    let tactics = ATTACK_TACTICS;

    if (selectedTactic !== 'all') {
      tactics = tactics.filter(t => t.id === selectedTactic);
    }

    return tactics.map(tactic => ({
      ...tactic,
      techniques: tactic.techniques.filter(tech => {
        const matchesSearch = !searchQuery || 
          tech.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
          tech.id.toLowerCase().includes(searchQuery.toLowerCase()) ||
          tech.description.toLowerCase().includes(searchQuery.toLowerCase());
        
        const matchesCoverage = coverageFilter === 'all' || tech.coverage === coverageFilter;

        return matchesSearch && matchesCoverage;
      }),
    })).filter(t => t.techniques.length > 0);
  }, [selectedTactic, searchQuery, coverageFilter]);

  const toggleTacticExpansion = useCallback((tacticId: string) => {
    setExpandedTactics(prev => {
      const next = new Set(prev);
      if (next.has(tacticId)) {
        next.delete(tacticId);
      } else {
        next.add(tacticId);
      }
      return next;
    });
  }, []);

  const handleTechniqueClick = useCallback((technique: Technique) => {
    setSelectedTechnique(technique);
    setIsDetailOpen(true);
  }, []);

  const handleMapVulnerabilities = async () => {
    setIsMapping(true);
    try {
      const response = await fetch('/api/mitre/map?XTransformPort=3000', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ vulnerabilities }),
      });
      const data = await response.json();
      setMappingResults(data.mappings || []);
    } catch (error) {
      console.error('Error mapping vulnerabilities:', error);
    } finally {
      setIsMapping(false);
    }
  };

  const exportToSTIX = () => {
    const stixData = {
      type: 'bundle',
      id: `bundle--${Date.now()}`,
      objects: [
        {
          type: 'identity',
          spec_version: '2.1',
          id: `identity--${Date.now()}`,
          name: 'SECURITI Platform',
          identity_class: 'organization',
        },
        ...ATTACK_TACTICS.flatMap(tactic =>
          tactic.techniques.map(tech => ({
            type: 'attack-pattern',
            spec_version: '2.1',
            id: `attack-pattern--${tech.id}`,
            name: tech.name,
            description: tech.description,
            external_references: [{ source_name: 'mitre-attack', external_id: tech.id }],
            kill_chain_phases: [{ kill_chain_name: 'mitre-attack', phase_name: tactic.shortName.toLowerCase() }],
          }))
        ),
      ],
    };

    const blob = new Blob([JSON.stringify(stixData, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `attack-mapping-${new Date().toISOString().split('T')[0]}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  // ============================================================================
  // RENDER
  // ============================================================================

  return (
    <TooltipProvider delayDuration={200}>
      <div className="space-y-6">
        {/* Header */}
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-xl bg-gradient-to-br from-red-500/20 to-orange-500/20 border border-red-500/30">
              <Target className="h-6 w-6 text-red-400" />
            </div>
            <div>
              <h2 className="text-2xl font-bold text-foreground">MITRE ATT&CK Framework</h2>
              <p className="text-sm text-muted-foreground">Enterprise v14.1 • Threat Intelligence Mapping</p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <Button variant="outline" size="sm" onClick={exportToSTIX}>
              <Download className="h-4 w-4 mr-2" />
              Export STIX
            </Button>
          </div>
        </div>

        {/* Coverage Overview Cards */}
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          <Card className="bg-gradient-to-br from-emerald-500/10 to-emerald-600/5 border-emerald-500/20">
            <CardContent className="p-4">
              <div className="flex items-center gap-2 mb-2">
                <ShieldCheck className="h-4 w-4 text-emerald-400" />
                <span className="text-sm font-medium text-emerald-400">Detected</span>
              </div>
              <p className="text-2xl font-bold text-emerald-400">{coverageStats.detected}</p>
              <p className="text-xs text-muted-foreground">{Math.round((coverageStats.detected / coverageStats.totalTechniques) * 100)}% of total</p>
            </CardContent>
          </Card>

          <Card className="bg-gradient-to-br from-amber-500/10 to-amber-600/5 border-amber-500/20">
            <CardContent className="p-4">
              <div className="flex items-center gap-2 mb-2">
                <MinusCircle className="h-4 w-4 text-amber-400" />
                <span className="text-sm font-medium text-amber-400">Partial</span>
              </div>
              <p className="text-2xl font-bold text-amber-400">{coverageStats.partial}</p>
              <p className="text-xs text-muted-foreground">{Math.round((coverageStats.partial / coverageStats.totalTechniques) * 100)}% of total</p>
            </CardContent>
          </Card>

          <Card className="bg-gradient-to-br from-red-500/10 to-red-600/5 border-red-500/20">
            <CardContent className="p-4">
              <div className="flex items-center gap-2 mb-2">
                <XCircle className="h-4 w-4 text-red-400" />
                <span className="text-sm font-medium text-red-400">Gap</span>
              </div>
              <p className="text-2xl font-bold text-red-400">{coverageStats.gap}</p>
              <p className="text-xs text-muted-foreground">{Math.round((coverageStats.gap / coverageStats.totalTechniques) * 100)}% of total</p>
            </CardContent>
          </Card>

          <Card className="bg-gradient-to-br from-violet-500/10 to-violet-600/5 border-violet-500/20">
            <CardContent className="p-4">
              <div className="flex items-center gap-2 mb-2">
                <Activity className="h-4 w-4 text-violet-400" />
                <span className="text-sm font-medium text-violet-400">Coverage Score</span>
              </div>
              <p className="text-2xl font-bold text-violet-400">{coverageStats.coveragePercentage}%</p>
              <Progress value={coverageStats.coveragePercentage} className="mt-2 h-1.5" />
            </CardContent>
          </Card>
        </div>

        {/* Main Tabs */}
        <Tabs value={activeTab} onValueChange={setActiveTab}>
          <TabsList className="grid w-full grid-cols-4 h-auto p-1 bg-muted/50">
            <TabsTrigger value="matrix" className="data-[state=active]:bg-background text-xs sm:text-sm py-2">
              <GridIcon className="h-4 w-4 mr-1 sm:mr-2 hidden sm:inline" />
              Matrix View
            </TabsTrigger>
            <TabsTrigger value="mapping" className="data-[state=active]:bg-background text-xs sm:text-sm py-2">
              <Crosshair className="h-4 w-4 mr-1 sm:mr-2 hidden sm:inline" />
              Vuln Mapping
            </TabsTrigger>
            <TabsTrigger value="adversaries" className="data-[state=active]:bg-background text-xs sm:text-sm py-2">
              <Users className="h-4 w-4 mr-1 sm:mr-2 hidden sm:inline" />
              Adversaries
            </TabsTrigger>
            <TabsTrigger value="reports" className="data-[state=active]:bg-background text-xs sm:text-sm py-2">
              <BarChart3 className="h-4 w-4 mr-1 sm:mr-2 hidden sm:inline" />
              Reports
            </TabsTrigger>
          </TabsList>

          {/* Matrix View Tab */}
          <TabsContent value="matrix" className="space-y-4 mt-4">
            {/* Filters */}
            <Card>
              <CardContent className="p-4">
                <div className="flex flex-col md:flex-row gap-4">
                  <div className="relative flex-1">
                    <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                    <Input
                      placeholder="Search techniques by ID, name, or description..."
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                      className="pl-10"
                    />
                  </div>
                  <Select value={selectedTactic} onValueChange={setSelectedTactic}>
                    <SelectTrigger className="w-full md:w-[220px]">
                      <SelectValue placeholder="Filter by Tactic" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All Tactics</SelectItem>
                      {ATTACK_TACTICS.map(tactic => (
                        <SelectItem key={tactic.id} value={tactic.id}>
                          {tactic.name}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  <Select value={coverageFilter} onValueChange={(v) => setCoverageFilter(v as CoverageStatus | 'all')}>
                    <SelectTrigger className="w-full md:w-[160px]">
                      <SelectValue placeholder="Coverage Status" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All Status</SelectItem>
                      <SelectItem value="detected">Detected</SelectItem>
                      <SelectItem value="partial">Partial</SelectItem>
                      <SelectItem value="gap">Gap</SelectItem>
                      <SelectItem value="na">N/A</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </CardContent>
            </Card>

            {/* Matrix Grid */}
            <div className="space-y-4">
              {filteredTactics.map((tactic) => {
                const tacticCoverage = getTacticCoverage(tactic);
                const isExpanded = expandedTactics.has(tactic.id);

                return (
                  <Card key={tactic.id} className="overflow-hidden">
                    {/* Tactic Header */}
                    <button
                      onClick={() => toggleTacticExpansion(tactic.id)}
                      className="w-full px-4 py-3 flex items-center justify-between hover:bg-muted/50 transition-colors text-left"
                    >
                      <div className="flex items-center gap-3 min-w-0">
                        {isExpanded ? (
                          <ChevronDown className="h-5 w-5 text-muted-foreground shrink-0" />
                        ) : (
                          <ChevronRight className="h-5 w-5 text-muted-foreground shrink-0" />
                        )}
                        <div className="min-w-0">
                          <div className="flex items-center gap-2">
                            <span className="font-semibold text-foreground truncate">{tactic.name}</span>
                            <Badge variant="outline" className="shrink-0 text-xs">{tactic.id}</Badge>
                          </div>
                          <p className="text-sm text-muted-foreground truncate">{tactic.description}</p>
                        </div>
                      </div>
                      <div className="flex items-center gap-4 shrink-0 ml-4">
                        <div className="hidden sm:flex items-center gap-2">
                          <span className="text-xs text-muted-foreground">Coverage:</span>
                          <Progress value={tacticCoverage.percentage} className="w-20 h-2" />
                          <span className="text-xs font-medium w-10 text-right">{tacticCoverage.percentage}%</span>
                        </div>
                        <Badge variant="secondary" className="shrink-0 hidden md:inline-flex">
                          {tactic.techniques.length} techniques
                        </Badge>
                      </div>
                    </button>

                    {/* Techniques Grid */}
                    {isExpanded && (
                      <Separator />
                    )}
                    {isExpanded && (
                      <div className="p-4 pt-0">
                        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-2">
                          {tactic.techniques.map((technique) => (
                            <Tooltip key={technique.id}>
                              <TooltipTrigger asChild>
                                <button
                                  onClick={() => handleTechniqueClick(technique)}
                                  className={`p-3 rounded-lg border text-left transition-all hover:shadow-md hover:scale-[1.02] ${COVERAGE_COLORS[technique.coverage].bg} ${COVERAGE_COLORS[technique.coverage].border}`}
                                >
                                  <div className="flex items-start justify-between gap-2">
                                    <div className="min-w-0 flex-1">
                                      <div className="flex items-center gap-1.5 mb-1">
                                        <span className={`text-xs font-mono ${COVERAGE_COLORS[technique.coverage].text}`}>{technique.id}</span>
                                      </div>
                                      <p className="text-sm font-medium text-foreground line-clamp-2">{technique.name}</p>
                                    </div>
                                    <span className={`${COVERAGE_COLORS[technique.coverage].text} shrink-0`}>
                                      {getCoverageIcon(technique.coverage)}
                                    </span>
                                  </div>
                                  {technique.subTechniques && technique.subTechniques.length > 0 && (
                                    <div className="mt-2 flex items-center gap-1">
                                      <Layers className="h-3 w-3 text-muted-foreground" />
                                      <span className="text-xs text-muted-foreground">
                                        {technique.subTechniques.length} sub-techniques
                                      </span>
                                    </div>
                                  )}
                                </button>
                              </TooltipTrigger>
                              <TooltipContent side="bottom" className="max-w-xs">
                                <p className="font-medium">{technique.name}</p>
                                <p className="text-xs text-muted-foreground mt-1">{technique.description}</p>
                              </TooltipContent>
                            </Tooltip>
                          ))}
                        </div>

                        {/* Sub-techniques display */}
                        {tactic.techniques.some(t => t.subTechniques && t.subTechniques.length > 0) && (
                          <div className="mt-4 space-y-3">
                            {tactic.techniques
                              .filter(t => t.subTechniques && t.subTechniques.length > 0)
                              .map(technique => (
                                <div key={`sub-${technique.id}`} className="ml-4 pl-4 border-l-2 border-muted">
                                  <p className="text-xs font-medium text-muted-foreground mb-2 uppercase tracking-wider">
                                    Sub-techniques: {technique.name}
                                  </p>
                                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
                                    {technique.subTechniques!.map(sub => (
                                      <Tooltip key={sub.id}>
                                        <TooltipTrigger asChild>
                                          <button
                                            onClick={() => handleTechniqueClick(sub)}
                                            className={`p-2.5 rounded-md border text-left transition-all hover:shadow-md ${COVERAGE_COLORS[sub.coverage].bg} ${COVERAGE_COLORS[sub.coverage].border}`}
                                          >
                                            <div className="flex items-center justify-between gap-2">
                                              <div className="min-w-0">
                                                <span className={`text-xs font-mono ${COVERAGE_COLORS[sub.coverage].text}`}>{sub.id}</span>
                                                <p className="text-xs font-medium text-foreground truncate mt-0.5">{sub.name}</p>
                                              </div>
                                              <span className={`${COVERAGE_COLORS[sub.coverage].text} shrink-0`}>
                                                {getCoverageIcon(sub.coverage)}
                                              </span>
                                            </div>
                                          </button>
                                        </TooltipTrigger>
                                        <TooltipContent side="right">
                                          <p className="font-medium text-sm">{sub.name}</p>
                                          <p className="text-xs text-muted-foreground mt-1">{sub.description}</p>
                                        </TooltipContent>
                                      </Tooltip>
                                    ))}
                                  </div>
                                </div>
                              ))}
                          </div>
                        )}
                      </div>
                    )}
                  </Card>
                );
              })}
            </div>
          </TabsContent>

          {/* Vulnerability Mapping Tab */}
          <TabsContent value="mapping" className="space-y-4 mt-4">
            <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
              {/* Vulnerabilities List */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Bug className="h-5 w-5 text-orange-400" />
                    Vulnerabilities
                  </CardTitle>
                  <CardDescription>Select vulnerabilities to map to ATT&CK techniques</CardDescription>
                </CardHeader>
                <CardContent>
                  <ScrollArea className="h-[400px] pr-4">
                    <div className="space-y-2">
                      {vulnerabilities.map((vuln) => (
                        <div
                          key={vuln.id}
                          className="p-3 rounded-lg border bg-card hover:bg-muted/50 transition-colors cursor-pointer"
                        >
                          <div className="flex items-start justify-between gap-2">
                            <div className="min-w-0 flex-1">
                              <div className="flex items-center gap-2 mb-1">
                                <Badge variant="outline" className="font-mono text-xs">{vuln.id}</Badge>
                                <Badge className={`text-xs ${SEVERITY_COLORS[vuln.severity]}`}>
                                  {vuln.severity.toUpperCase()}
                                </Badge>
                              </div>
                              <p className="text-sm font-medium text-foreground">{vuln.name}</p>
                            </div>
                          </div>
                        </div>
                      ))}
                    </div>
                  </ScrollArea>
                  <Button 
                    className="w-full mt-4" 
                    onClick={handleMapVulnerabilities}
                    disabled={isMapping}
                  >
                    {isMapping ? (
                      <>
                        <div className="animate-spin h-4 w-4 mr-2 border-2 border-current border-t-transparent rounded-full" />
                        Mapping...
                      </>
                    ) : (
                      <>
                        <Crosshair className="h-4 w-4 mr-2" />
                        Map to ATT&CK Techniques
                      </>
                    )}
                  </Button>
                </CardContent>
              </Card>

              {/* Mapping Results */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <GitBranch className="h-5 w-5 text-purple-400" />
                    Mapped Techniques
                  </CardTitle>
                  <CardDescription>ATT&CK techniques associated with selected vulnerabilities</CardDescription>
                </CardHeader>
                <CardContent>
                  {mappingResults.length > 0 ? (
                    <ScrollArea className="h-[400px] pr-4">
                      <div className="space-y-4">
                        {mappingResults.map((mapping, idx) => (
                          <div key={idx} className="p-3 rounded-lg border bg-card">
                            <div className="flex items-center gap-2 mb-2">
                              <Badge variant="outline" className="font-mono text-xs">{mapping.vulnId}</Badge>
                              <Badge className={`text-xs ${SEVERITY_COLORS[mapping.severity]}`}>
                                {mapping.severity.toUpperCase()}
                              </Badge>
                              <span className="text-xs text-muted-foreground ml-auto">
                                Confidence: {Math.round(mapping.confidence * 100)}%
                              </span>
                            </div>
                            <p className="text-sm font-medium mb-2">{mapping.vulnName}</p>
                            <div className="space-y-1.5">
                              {mapping.mappedTechniques.map((tech) => (
                                <button
                                  key={tech.id}
                                  onClick={() => handleTechniqueClick(tech)}
                                  className={`w-full p-2 rounded-md border text-left text-sm flex items-center gap-2 ${COVERAGE_COLORS[tech.coverage].bg} ${COVERAGE_COLORS[tech.coverage].border}`}
                                >
                                  <span className={`font-mono text-xs ${COVERAGE_COLORS[tech.coverage].text}`}>{tech.id}</span>
                                  <span className="truncate">{tech.name}</span>
                                  <span className={`ml-auto ${COVERAGE_COLORS[tech.coverage].text}`}>
                                    {getCoverageIcon(tech.coverage)}
                                  </span>
                                </button>
                              ))}
                            </div>
                          </div>
                        ))}
                      </div>
                    </ScrollArea>
                  ) : (
                    <div className="h-[400px] flex items-center justify-center text-muted-foreground">
                      <div className="text-center">
                        <Search className="h-12 w-12 mx-auto mb-3 opacity-50" />
                        <p>No mappings yet</p>
                        <p className="text-sm">Click "Map to ATT&CK Techniques" to start</p>
                      </div>
                    </div>
                  )}
                </CardContent>
              </Card>
            </div>
          </TabsContent>

          {/* Adversaries Tab */}
          <TabsContent value="adversaries" className="space-y-4 mt-4">
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
              {ADVERSARY_GROUPS.map((group) => (
                <Card 
                  key={group.id} 
                  className={`cursor-pointer transition-all hover:shadow-lg hover:border-primary/50 ${
                    selectedGroup?.id === group.id ? 'ring-2 ring-primary border-primary' : ''
                  }`}
                  onClick={() => setSelectedGroup(group)}
                >
                  <CardHeader className="pb-3">
                    <div className="flex items-start justify-between">
                      <div className="flex items-center gap-2">
                        <div className="p-2 rounded-lg bg-red-500/10">
                          <ShieldAlert className="h-5 w-5 text-red-400" />
                        </div>
                        <div>
                          <CardTitle className="text-base">{group.name}</CardTitle>
                          <CardDescription className="text-xs">{group.id}</CardDescription>
                        </div>
                      </div>
                      <Badge variant="outline" className="text-xs">
                        <MapPin className="h-3 w-3 mr-1" />
                        {group.country}
                      </Badge>
                    </div>
                  </CardHeader>
                  <CardContent>
                    <p className="text-sm text-muted-foreground mb-3 line-clamp-3">{group.description}</p>
                    
                    <div className="space-y-2">
                      <div className="flex items-center justify-between text-xs">
                        <span className="text-muted-foreground">Motivation:</span>
                        <Badge variant="secondary" className="text-xs">{group.motivation}</Badge>
                      </div>
                      <div className="flex items-center justify-between text-xs">
                        <span className="text-muted-foreground">Active Period:</span>
                        <span>{group.firstSeen} – {group.lastSeen}</span>
                      </div>
                      <div className="flex items-center justify-between text-xs">
                        <span className="text-muted-foreground">Techniques:</span>
                        <span className="font-medium">{group.techniques.length} mapped</span>
                      </div>
                    </div>

                    <div className="mt-3 flex flex-wrap gap-1">
                      {group.aliases.slice(0, 3).map(alias => (
                        <Badge key={alias} variant="outline" className="text-xs">{alias}</Badge>
                      ))}
                      {group.aliases.length > 3 && (
                        <Badge variant="outline" className="text-xs">+{group.aliases.length - 3}</Badge>
                      )}
                    </div>
                  </CardContent>
                </Card>
              ))}
            </div>

            {/* Selected Group Detail */}
            {selectedGroup && (
              <Card className="mt-4">
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Target className="h-5 w-5 text-red-400" />
                    {selectedGroup.name} - Technique Profile
                  </CardTitle>
                  <CardDescription>ATT&CK techniques used by this adversary group</CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-2">
                    {selectedGroup.techniques.map(techId => {
                      // Find the technique from our data
                      let technique: Technique | null = null;
                      for (const tactic of ATTACK_TACTICS) {
                        const found = tactic.techniques.find(t => t.id === techId) ||
                          tactic.techniques.flatMap(t => t.subTechniques || []).find(st => st.id === techId);
                        if (found) technique = found;
                        if (technique) break;
                      }

                      if (!technique) {
                        return (
                          <div key={techId} className="p-3 rounded-lg border bg-muted/30">
                            <Badge variant="outline" className="font-mono text-xs">{techId}</Badge>
                            <p className="text-sm text-muted-foreground mt-1">Unknown technique</p>
                          </div>
                        );
                      }

                      return (
                        <button
                          key={techId}
                          onClick={() => handleTechniqueClick(technique!)}
                          className={`p-3 rounded-lg border text-left transition-all hover:shadow-md ${COVERAGE_COLORS[technique!.coverage].bg} ${COVERAGE_COLORS[technique!.coverage].border}`}
                        >
                          <div className="flex items-center justify-between gap-2 mb-1">
                            <Badge variant="outline" className={`font-mono text-xs ${COVERAGE_COLORS[technique!.coverage].text}`}>
                              {technique!.id}
                            </Badge>
                            <span className={`${COVERAGE_COLORS[technique!.coverage].text}`}>
                              {getCoverageIcon(technique!.coverage)}
                            </span>
                          </div>
                          <p className="text-sm font-medium text-foreground line-clamp-2">{technique!.name}</p>
                          <p className="text-xs text-muted-foreground mt-1">{technique!.tactic}</p>
                        </button>
                      );
                    })}
                  </div>
                </CardContent>
              </Card>
            )}
          </TabsContent>

          {/* Reports Tab */}
          <TabsContent value="reports" className="space-y-4 mt-4">
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              {/* Detection Gaps Report */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <AlertTriangle className="h-5 w-5 text-red-400" />
                    Detection Gaps
                  </CardTitle>
                  <CardDescription>Techniques with no or partial detection coverage</CardDescription>
                </CardHeader>
                <CardContent>
                  <ScrollArea className="h-[350px] pr-4">
                    <div className="space-y-2">
                      {ATTACK_TACTICS.flatMap(tactic =>
                        tactic.techniques.filter(t => t.coverage === 'gap' || t.coverage === 'partial')
                          .map(tech => ({ ...tech, tacticName: tactic.name }))
                      ).slice(0, 15).map((tech) => (
                        <div key={tech.id} className="p-3 rounded-lg border bg-card flex items-center justify-between gap-3">
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-2 mb-1">
                              <Badge variant="outline" className="font-mono text-xs">{tech.id}</Badge>
                              <Badge variant={tech.coverage === 'gap' ? 'destructive' : 'secondary'} className="text-xs">
                                {COVERAGE_COLORS[tech.coverage].label}
                              </Badge>
                            </div>
                            <p className="text-sm font-medium truncate">{tech.name}</p>
                            <p className="text-xs text-muted-foreground truncate">{(tech as any).tacticName}</p>
                          </div>
                          <Button
                            variant="ghost"
                            size="sm"
                            onClick={() => handleTechniqueClick(tech)}
                          >
                            <Eye className="h-4 w-4" />
                          </Button>
                        </div>
                      ))}
                    </div>
                  </ScrollArea>
                </CardContent>
              </Card>

              {/* Tactic Coverage Summary */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <PieChart className="h-5 w-5 text-blue-400" />
                    Tactic Coverage Summary
                  </CardTitle>
                  <CardDescription>Detection coverage breakdown by tactic</CardDescription>
                </CardHeader>
                <CardContent>
                  <ScrollArea className="h-[350px] pr-4">
                    <div className="space-y-3">
                      {ATTACK_TACTICS.map((tactic) => {
                        const cov = getTacticCoverage(tactic);
                        return (
                          <div key={tactic.id} className="space-y-1.5">
                            <div className="flex items-center justify-between text-sm">
                              <span className="font-medium truncate mr-2">{tactic.name}</span>
                              <span className="text-muted-foreground shrink-0">{cov.detected}/{cov.total}</span>
                            </div>
                            <div className="flex items-center gap-2">
                              <Progress value={cov.percentage} className="flex-1 h-2" />
                              <span className="text-xs font-medium w-10 text-right">{cov.percentage}%</span>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </ScrollArea>
                </CardContent>
              </Card>

              {/* Platform Distribution */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Monitor className="h-5 w-5 text-green-400" />
                    Platform Distribution
                  </CardTitle>
                  <CardDescription>Technique coverage by target platform</CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="space-y-3">
                    {[
                      { platform: 'Windows', icon: <Monitor className="h-4 w-4" />, count: 145, covered: 98 },
                      { platform: 'Linux', icon: <Terminal className="h-4 w-4" />, count: 89, covered: 62 },
                      { platform: 'macOS', icon: <Smartphone className="h-4 w-4" />, count: 67, covered: 41 },
                      { platform: 'Network', icon: <Network className="h-4 w-4" />, count: 54, covered: 38 },
                      { platform: 'SaaS', icon: <Cloud className="h-4 w-4" />, count: 32, covered: 18 },
                      { platform: 'IaaS', icon: <Server className="h-4 w-4" />, count: 28, covered: 15 },
                    ].map(p => (
                      <div key={p.platform} className="flex items-center gap-3 p-2 rounded-lg bg-muted/30">
                        <div className="text-muted-foreground">{p.icon}</div>
                        <div className="flex-1 min-w-0">
                          <div className="flex items-center justify-between text-sm mb-1">
                            <span className="font-medium">{p.platform}</span>
                            <span className="text-xs text-muted-foreground">{p.covered}/{p.count}</span>
                          </div>
                          <Progress value={(p.covered / p.count) * 100} className="h-1.5" />
                        </div>
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>

              {/* Mitigation Status */}
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <Lock className="h-5 w-5 text-purple-400" />
                    Mitigation Status
                  </CardTitle>
                  <CardDescription>Overall mitigation recommendations status</CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="space-y-4">
                    <div className="grid grid-cols-2 gap-3">
                      <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/20 text-center">
                        <ShieldCheck className="h-8 w-8 mx-auto mb-2 text-emerald-400" />
                        <p className="text-2xl font-bold text-emerald-400">68%</p>
                        <p className="text-xs text-muted-foreground">Mitigations Applied</p>
                      </div>
                      <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/20 text-center">
                        <AlertTriangle className="h-8 w-8 mx-auto mb-2 text-amber-400" />
                        <p className="text-2xl font-bold text-amber-400">24%</p>
                        <p className="text-xs text-muted-foreground">Partially Applied</p>
                      </div>
                      <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/20 text-center col-span-2">
                        <ShieldAlert className="h-8 w-8 mx-auto mb-2 text-red-400" />
                        <p className="text-2xl font-bold text-red-400">8%</p>
                        <p className="text-xs text-muted-foreground">No Mitigations</p>
                      </div>
                    </div>

                    <Separator />

                    <div className="space-y-2">
                      <h4 className="text-sm font-semibold">Priority Actions</h4>
                      {[
                        { action: 'Implement MFA for all remote access', priority: 'High', icon: KeyRound },
                        { action: 'Deploy EDR with behavioral detection', priority: 'High', icon: Eye },
                        { action: 'Enable PowerShell logging', priority: 'Medium', icon: Terminal },
                        { action: 'Configure DNS logging and analysis', priority: 'Medium', icon: Globe },
                        { action: 'Review and restrict admin privileges', priority: 'Low', icon: Shield },
                      ].map((item, i) => (
                        <div key={i} className="flex items-center gap-3 p-2 rounded-lg bg-muted/30">
                          <item.icon className="h-4 w-4 text-muted-foreground" />
                          <span className="flex-1 text-sm truncate">{item.action}</span>
                          <Badge 
                            variant={item.priority === 'High' ? 'destructive' : item.priority === 'Medium' ? 'secondary' : 'outline'}
                            className="text-xs"
                          >
                            {item.priority}
                          </Badge>
                        </div>
                      ))}
                    </div>
                  </div>
                </CardContent>
              </Card>
            </div>
          </TabsContent>
        </Tabs>

        {/* Technique Detail Modal */}
        <Dialog open={isDetailOpen} onOpenChange={setIsDetailOpen}>
          <DialogContent className="max-w-2xl max-h-[85vh] overflow-y-auto">
            <DialogHeader>
              <DialogTitle className="flex items-center gap-3">
                {selectedTechnique && (
                  <>
                    <Badge variant="outline" className="font-mono">{selectedTechnique.id}</Badge>
                    <span>{selectedTechnique.name}</span>
                    <Badge 
                      variant={getStatusBadgeVariant(selectedTechnique.coverage)}
                      className="ml-auto"
                    >
                      {getCoverageIcon(selectedTechnique.coverage)}
                      <span className="ml-1">{COVERAGE_COLORS[selectedTechnique.coverage].label}</span>
                    </Badge>
                  </>
                )}
              </DialogTitle>
              <DialogDescription>
                {selectedTechnique?.tactic} • {selectedTechnique?.tacticId}
              </DialogDescription>
            </DialogHeader>

            {selectedTechnique && (
              <div className="space-y-4 mt-4">
                {/* Description */}
                <div>
                  <h4 className="text-sm font-semibold mb-2 flex items-center gap-2">
                    <Info className="h-4 w-4" /> Description
                  </h4>
                  <p className="text-sm text-muted-foreground bg-muted/30 p-3 rounded-lg">
                    {selectedTechnique.description}
                  </p>
                </div>

                {/* Platforms */}
                <div>
                  <h4 className="text-sm font-semibold mb-2 flex items-center gap-2">
                    <Monitor className="h-4 w-4" /> Affected Platforms
                  </h4>
                  <div className="flex flex-wrap gap-1.5">
                    {selectedTechnique.platforms.map(platform => (
                      <Badge key={platform} variant="secondary">{platform}</Badge>
                    ))}
                  </div>
                </div>

                {/* Data Sources */}
                <div>
                  <h4 className="text-sm font-semibold mb-2 flex items-center gap-2">
                    <Database className="h-4 w-4" /> Data Sources
                  </h4>
                  <div className="flex flex-wrap gap-1.5">
                    {selectedTechnique.dataSources.map(source => (
                      <Badge key={source} variant="outline">{source}</Badge>
                    ))}
                  </div>
                </div>

                {/* Detection */}
                <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/20">
                  <h4 className="text-sm font-semibold mb-2 flex items-center gap-2 text-emerald-400">
                    <Eye className="h-4 w-4" /> Detection Methods
                  </h4>
                  <p className="text-sm text-muted-foreground">{selectedTechnique.detection}</p>
                </div>

                {/* Mitigation */}
                <div className="p-3 rounded-lg bg-blue-500/10 border border-blue-500/20">
                  <h4 className="text-sm font-semibold mb-2 flex items-center gap-2 text-blue-400">
                    <Shield className="h-4 w-4" /> Mitigation Strategies
                  </h4>
                  <p className="text-sm text-muted-foreground">{selectedTechnique.mitigation}</p>
                </div>

                {/* Sub-techniques */}
                {selectedTechnique.subTechniques && selectedTechnique.subTechniques.length > 0 && (
                  <div>
                    <h4 className="text-sm font-semibold mb-2 flex items-center gap-2">
                      <Layers className="h-4 w-4" /> Sub-techniques ({selectedTechnique.subTechniques.length})
                    </h4>
                    <div className="space-y-2">
                      {selectedTechnique.subTechniques.map(sub => (
                        <button
                          key={sub.id}
                          onClick={() => {
                            setSelectedTechnique(sub);
                          }}
                          className={`w-full p-2.5 rounded-lg border text-left flex items-center justify-between ${COVERAGE_COLORS[sub.coverage].bg} ${COVERAGE_COLORS[sub.coverage].border}`}
                        >
                          <div>
                            <Badge variant="outline" className="font-mono text-xs mr-2">{sub.id}</Badge>
                            <span className="text-sm font-medium">{sub.name}</span>
                          </div>
                          <span className={COVERAGE_COLORS[sub.coverage].text}>
                            {getCoverageIcon(sub.coverage)}
                          </span>
                        </button>
                      ))}
                    </div>
                  </div>
                )}

                {/* Related Adversary Groups */}
                <div>
                  <h4 className="text-sm font-semibold mb-2 flex items-center gap-2">
                    <Users className="h-4 w-4" /> Associated Threat Actors
                  </h4>
                  <div className="flex flex-wrap gap-1.5">
                    {ADVERSARY_GROUPS.filter(g => g.techniques.includes(selectedTechnique.id)).map(group => (
                      <Badge key={group.id} variant="destructive" className="cursor-pointer">
                        {group.name}
                      </Badge>
                    ))}
                    {ADVERSARY_GROUPS.filter(g => g.techniques.includes(selectedTechnique.id)).length === 0 && (
                      <span className="text-sm text-muted-foreground">No direct associations found</span>
                    )}
                  </div>
                </div>
              </div>
            )}

            <DialogFooter className="mt-4">
              <Button variant="outline" onClick={() => setIsDetailOpen(false)}>
                Close
              </Button>
              <Button onClick={() => {
                navigator.clipboard.writeText(
                  JSON.stringify({
                    type: 'attack-pattern',
                    id: selectedTechnique?.id,
                    name: selectedTechnique?.name,
                    tactic: selectedTechnique?.tactic,
                    external_id: selectedTechnique?.id,
                  }, null, 2)
                );
              }}>
                <Copy className="h-4 w-4 mr-2" />
                Copy STIX Reference
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      </div>
    </TooltipProvider>
  );
}

// Helper component for Grid icon
function GridIcon({ className }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <rect x="3" y="3" width="7" height="7"></rect>
      <rect x="14" y="3" width="7" height="7"></rect>
      <rect x="14" y="14" width="7" height="7"></rect>
      <rect x="3" y="14" width="7" height="7"></rect>
    </svg>
  );
}
