'use client';

import React, { useState, useCallback, useEffect } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Progress } from '@/components/ui/progress';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Separator } from '@/components/ui/separator';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from '@/components/ui/dialog';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Input } from '@/components/ui/input';
import { Switch } from '@/components/ui/switch';
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/tooltip';
import {
  Shield, 
  ShieldAlert, 
  Target, 
  Swords, 
  Play, 
  Pause, 
  RotateCcw, 
  CheckCircle2, 
  XCircle, 
  XIcon,
  AlertTriangle, 
  Clock, 
  TrendingUp, 
  TrendingDown, 
  Activity, 
  Zap, 
  Lock, 
  Unlock, 
  Eye, 
  EyeOff, 
  Terminal, 
  Cpu, 
  Network, 
  Database, 
  FileText, 
  Users, 
  UserX, 
  Bug, 
  Skull, 
  Crosshair, 
  Radar, 
  Radio, 
  Globe, 
  Server, 
  HardDrive, 
  KeyRound, 
  Fingerprint, 
  Wifi, 
  ArrowUpRight, 
  ArrowDownRight, 
  Minus, 
  ChevronRight, 
  ChevronDown, 
  Info, 
  Settings, 
  RefreshCw, 
  Download, 
  Upload, 
  Filter, 
  Search, 
  MoreVertical, 
  Copy, 
  Trash2, 
  Edit3, 
  Plus, 
  BarChart3, 
  PieChart, 
  LineChart, 
  Flame, 
  Snowflake, 
  AlertCircle, 
  CheckCircle, 
  Timer, 
  Gauge, 
  Layers, 
  Grid3X3, 
  MapPin, 
  Navigation, 
  Compass, 
  Flag, 
  Award, 
  Medal, 
  Trophy, 
  Star, 
  Sparkles, 
  Bolt, 
  Rocket, 
  Ship, 
  Anchor, 
  Waves, 
  Wind, 
  CloudRain, 
  CloudLightning, 
  type LucideIcon} from 'lucide-react';

// ============================================================================
// TYPES & INTERFACES
// ============================================================================

interface Scenario {
  id: string;
  name: string;
  mitreId: string;
  mitreName: string;
  tactic: string;
  description: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  status: 'ready' | 'running' | 'completed' | 'failed' | 'paused';
  progress: number;
  duration: string;
  lastRun: string;
  successRate: number;
  detectionRate: number;
  controlsTested: number;
  controlsBypassed: number;
  tags: string[];
}

interface AdversaryProfile {
  id: string;
  name: string;
  alias: string;
  origin: string;
  motivation: string;
  sophistication: 'advanced' | 'expert' | 'intermediate' | 'novice';
  capabilities: string[];
  knownTtps: string[];
  targetIndustries: string[];
  activeSince: string;
  threatLevel: 'critical' | 'high' | 'medium' | 'low';
  avatar: string;
  color: string;
}

interface ExecutionPhase {
  id: string;
  name: string;
  status: 'pending' | 'running' | 'completed' | 'failed' | 'skipped';
  startTime?: string;
  endTime?: string;
  duration?: string;
  logs: ExecutionLog[];
}

interface ExecutionLog {
  timestamp: string;
  level: 'info' | 'success' | 'warning' | 'error' | 'debug';
  message: string;
  source: string;
}

interface ControlGap {
  id: string;
  name: string;
  category: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  affectedScenarios: number;
  remediation: string;
  status: 'open' | 'in_progress' | 'resolved' | 'accepted_risk';
}

interface MitreTactic {
  id: string;
  name: string;
  shortName: string;
  techniques: number;
  coverage: number;
  simulated: number;
  detected: number;
  bypassed: number;
}

interface DashboardMetrics {
  securityPostureScore: number;
  attackSuccessRate: number;
  mttdSimulation: number;
  controlGaps: number;
  totalScenarios: number;
  completedRuns: number;
  avgDetectionTime: string;
  redTeamScore: number;
  blueTeamScore: number;
  trendDirection: 'up' | 'down' | 'stable';
  lastUpdated: string;
}

// ============================================================================
// MOCK DATA
// ============================================================================

const mockScenarios: Scenario[] = [
  {
    id: 'sc-001',
    name: 'APT Spear Phishing',
    mitreId: 'T1566',
    mitreName: 'Phishing',
    tactic: 'Initial Access',
    description: 'Simulates sophisticated spear phishing campaign with weaponized documents and malicious links targeting high-value employees.',
    severity: 'critical',
    status: 'ready',
    progress: 0,
    duration: '45 min',
    lastRun: '2024-01-15T10:30:00Z',
    successRate: 78,
    detectionRate: 45,
    controlsTested: 12,
    controlsBypassed: 7,
    tags: ['email', 'phishing', 'initial-access', 'apt'],
  },
  {
    id: 'sc-002',
    name: 'Ransomware Proliferation',
    mitreId: 'T1486',
    mitreName: 'Data Encrypted for Impact',
    tactic: 'Impact',
    description: 'Simulates ransomware execution including encryption of files, lateral movement, and ransom note deployment.',
    severity: 'critical',
    status: 'ready',
    progress: 0,
    duration: '60 min',
    lastRun: '2024-01-14T14:20:00Z',
    successRate: 65,
    detectionRate: 72,
    controlsTested: 15,
    controlsBypassed: 5,
    tags: ['ransomware', 'encryption', 'impact', 'destructive'],
  },
  {
    id: 'sc-003',
    name: 'Lateral Movement PtH',
    mitreId: 'T1550.002',
    mitreName: 'Pass the Hash',
    tactic: 'Lateral Movement',
    description: 'Simulates lateral movement using NTLM hash authentication to access remote systems without plaintext credentials.',
    severity: 'high',
    status: 'ready',
    progress: 0,
    duration: '30 min',
    lastRun: '2024-01-13T09:15:00Z',
    successRate: 82,
    detectionRate: 38,
    controlsTested: 8,
    controlsBypassed: 5,
    tags: ['lateral-movement', 'credentials', 'pth', 'ntlm'],
  },
  {
    id: 'sc-004',
    name: 'DNS Exfiltration',
    mitreId: 'T1048',
    mitreName: 'Exfiltration Over Alternative Protocol',
    tactic: 'Exfiltration',
    description: 'Simulates data exfiltration via DNS tunneling using encoded subdomain queries to bypass network controls.',
    severity: 'high',
    status: 'ready',
    progress: 0,
    duration: '25 min',
    lastRun: '2024-01-12T16:45:00Z',
    successRate: 71,
    detectionRate: 55,
    controlsTested: 6,
    controlsBypassed: 3,
    tags: ['dns', 'exfiltration', 'tunneling', 'data-loss'],
  },
  {
    id: 'sc-005',
    name: 'Credential Dumping',
    mitreId: 'T1003',
    mitreName: 'OS Credential Dumping',
    tactic: 'Credential Access',
    description: 'Simulates credential extraction from LSASS memory, SAM database, and cached credentials using various tools.',
    severity: 'high',
    status: 'ready',
    progress: 0,
    duration: '20 min',
    lastRun: '2024-01-11T11:30:00Z',
    successRate: 89,
    detectionRate: 42,
    controlsTested: 10,
    controlsBypassed: 6,
    tags: ['credentials', 'lsass', 'memory', 'sam'],
  },
  {
    id: 'sc-006',
    name: 'WMI Persistence',
    mitreId: 'T1546.003',
    mitreName: 'Windows Management Instrumentation Event Subscription',
    tactic: 'Persistence',
    description: 'Simulates persistent access through WMI event subscriptions that trigger malicious code on system events.',
    severity: 'high',
    status: 'ready',
    progress: 0,
    duration: '35 min',
    lastRun: '2024-01-10T08:00:00Z',
    successRate: 75,
    detectionRate: 35,
    controlsTested: 7,
    controlsBypassed: 5,
    tags: ['persistence', 'wmi', 'event-subscription', 'stealth'],
  },
  {
    id: 'sc-007',
    name: 'Privilege Escalation',
    mitreId: 'T1134',
    mitreName: 'Access Token Manipulation',
    tactic: 'Privilege Escalation',
    description: 'Simulates token manipulation techniques including token theft and duplication to elevate privileges.',
    severity: 'critical',
    status: 'ready',
    progress: 0,
    duration: '25 min',
    lastRun: '2024-01-09T13:20:00Z',
    successRate: 68,
    detectionRate: 48,
    controlsTested: 9,
    controlsBypassed: 4,
    tags: ['privilege-escalation', 'token', 'uac', 'admin'],
  },
  {
    id: 'sc-008',
    name: 'AMSI Bypass',
    mitreId: 'T1562.001',
    mitreName: 'Impair Defenses: Disable or Modify Tools',
    tactic: 'Defense Evasion',
    description: 'Simulates AMSI (Antimalware Scan Interface) bypass techniques to execute malicious scripts undetected.',
    severity: 'high',
    status: 'ready',
    progress: 0,
    duration: '15 min',
    lastRun: '2024-01-08T10:00:00Z',
    successRate: 84,
    detectionRate: 28,
    controlsTested: 5,
    controlsBypassed: 4,
    tags: ['amsi', 'defense-evasion', 'powershell', 'script'],
  },
  {
    id: 'sc-009',
    name: 'AD Recon',
    mitreId: 'T1018',
    mitreName: 'Remote System Discovery',
    tactic: 'Discovery',
    description: 'Simulates Active Directory reconnaissance to map domain structure, identify high-value targets, and enumerate trusts.',
    severity: 'medium',
    status: 'ready',
    progress: 0,
    duration: '40 min',
    lastRun: '2024-01-07T15:30:00Z',
    successRate: 92,
    detectionRate: 32,
    controlsTested: 8,
    controlsBypassed: 6,
    tags: ['active-directory', 'reconnaissance', 'enumeration', 'discovery'],
  },
  {
    id: 'sc-010',
    name: 'C2 Beaconing',
    mitreId: 'T1071.001',
    mitreName: 'Application Layer Protocol: Web',
    tactic: 'Command and Control',
    description: 'Simulates command and control communications using legitimate web protocols to blend with normal traffic.',
    severity: 'high',
    status: 'ready',
    progress: 0,
    duration: '50 min',
    lastRun: '2024-01-06T09:45:00Z',
    successRate: 73,
    detectionRate: 58,
    controlsTested: 11,
    controlsBypassed: 5,
    tags: ['c2', 'beaconing', 'http', 'communication'],
  },
  {
    id: 'sc-011',
    name: 'Insider Threat',
    mitreId: '',
    mitreName: 'Insider Threat',
    tactic: 'Initial Access',
    description: 'Simulates insider threat scenarios including data theft, sabotage, and privilege abuse by trusted users.',
    severity: 'critical',
    status: 'ready',
    progress: 0,
    duration: '55 min',
    lastRun: '2024-01-05T14:00:00Z',
    successRate: 88,
    detectionRate: 22,
    controlsTested: 14,
    controlsBypassed: 11,
    tags: ['insider', 'trusted-user', 'data-theft', 'sabotage'],
  },
  {
    id: 'sc-012',
    name: 'Script Kiddie Scanner',
    mitreId: '',
    mitreName: 'Network Service Scanning',
    tactic: 'Discovery',
    description: 'Simulates opportunistic scanning by low-sophistication attackers using common vulnerability scanners.',
    severity: 'low',
    status: 'ready',
    progress: 0,
    duration: '20 min',
    lastRun: '2024-01-04T11:15:00Z',
    successRate: 45,
    detectionRate: 95,
    controlsTested: 6,
    controlsBypassed: 1,
    tags: ['scanner', 'opportunistic', 'low-soph', 'reconnaissance'],
  },
];

const mockAdversaries: AdversaryProfile[] = [
  {
    id: 'adv-001',
    name: 'APT28',
    alias: 'Fancy Bear, Sofacy, STRONTIUM',
    origin: 'Russia',
    motivation: 'Military/Intelligence',
    sophistication: 'advanced',
    capabilities: ['Spear Phishing', 'Zero-Day Exploits', 'Custom Malware', 'Credential Harvesting', 'Infrastructure Resilience'],
    knownTtps: ['T1566', 'T1203', 'T1003', 'T1027', 'T1071'],
    targetIndustries: ['Government', 'Defense', 'Energy', 'Media'],
    activeSince: '2004',
    threatLevel: 'critical',
    avatar: '🐻',
    color: '#dc2626',
  },
  {
    id: 'adv-002',
    name: 'APT29',
    alias: 'Cozy Bear, The Dukes, Midnight Blizzard',
    origin: 'Russia',
    motivation: 'Intelligence Gathering',
    sophistication: 'advanced',
    capabilities: ['Supply Chain Attacks', 'Living-off-the-Land', 'Password Spraying', 'Cloud Exploitation', 'Stealth Operations'],
    knownTtps: ['T1195', 'T1110', 'T1530', 'T1078', 'T1565'],
    targetIndustries: ['Government', 'Diplomatic', 'Think Tanks', 'Healthcare'],
    activeSince: '2008',
    threatLevel: 'critical',
    avatar: '🐻‍❄️',
    color: '#2563eb',
  },
  {
    id: 'adv-003',
    name: 'Nobelium',
    alias: 'APT29 Subgroup, SolarWinds Actor',
    origin: 'Russia',
    motivation: 'Espionage',
    sophistication: 'expert',
    capabilities: ['Supply Chain Compromise', 'Backdoor Deployment', 'Long-term Persistence', 'Data Exfiltration', 'OpSec Excellence'],
    knownTtps: ['T1195', 'T1546', 'T1048', 'T1027', 'T1055'],
    targetIndustries: ['Technology', 'Government', 'Telecommunications', 'NGOs'],
    activeSince: '2018',
    threatLevel: 'critical',
    avatar: '☢️',
    color: '#f59e0b',
  },
  {
    id: 'adv-004',
    name: 'Conti',
    alias: 'Conti Ransomware Gang',
    origin: 'Russia/CIS',
    motivation: 'Financial Gain',
    sophistication: 'advanced',
    capabilities: ['Ransomware-as-a-Service', 'Double Extortion', 'Active Directory Attacks', 'Rapid Encryption', 'Data Leak Sites'],
    knownTtps: ['T1486', 'T1021', 'T1087', 'T1489', 'T1048'],
    targetIndustries: ['Healthcare', 'Education', 'Manufacturing', 'Local Government'],
    activeSince: '2019',
    threatLevel: 'high',
    avatar: '💀',
    color: '#7c3aed',
  },
  {
    id: 'adv-005',
    name: 'LockBit',
    alias: 'LockBit Black, LockBit 2.0/3.0',
    origin: 'International (Russian-speaking)',
    motivation: 'Financial Gain',
    sophistication: 'advanced',
    capabilities: ['RaaS Platform', 'Encrypt-then-Steal', 'Affiliate Program', 'Self-spreading', 'Anti-analysis'],
    knownTtps: ['T1486', 'T1059', 'T1078', 'T1036', 'T1027'],
    targetIndustries: ['Financial Services', 'Manufacturing', 'Professional Services', 'Retail'],
    activeSince: '2019',
    threatLevel: 'high',
    avatar: '🔒',
    color: '#059669',
  },
  {
    id: 'adv-006',
    name: 'Scattered Spider',
    alias: '0ktapus, UNC3944, Star Fraud',
    origin: 'International',
    motivation: 'Financial Gain',
    sophistication: 'intermediate',
    capabilities: ['Social Engineering', 'SIM Swapping', 'MFA Bypass', 'Identity Theft', 'Cloud Account Takeover'],
    knownTtps: ['T1566', 'T1589', 'T1621', 'T1531', 'T1078'],
    targetIndustries: ['Technology', 'Telecommunications', 'Hospitality', 'Finance'],
    activeSince: '2022',
    threatLevel: 'high',
    avatar: '🕷️',
    color: '#ec4899',
  },
];

const mockControlGaps: ControlGap[] = [
  {
    id: 'cg-001',
    name: 'Insufficient Email Filtering',
    category: 'Email Security',
    severity: 'critical',
    affectedScenarios: 3,
    remediation: 'Implement advanced threat protection with sandbox analysis and URL rewriting.',
    status: 'open',
  },
  {
    id: 'cg-002',
    name: 'Weak Lateral Movement Detection',
    category: 'Network Detection',
    severity: 'high',
    affectedScenarios: 4,
    remediation: 'Deploy behavioral analytics for SMB/RDP anomaly detection.',
    status: 'in_progress',
  },
  {
    id: 'cg-003',
    name: 'Credential Protection Gaps',
    category: 'Identity Protection',
    severity: 'high',
    affectedScenarios: 5,
    remediation: 'Enable Protected Users group and implement credential guard.',
    status: 'open',
  },
  {
    id: 'cg-004',
    name: 'DNS Tunneling Blind Spot',
    category: 'Network Security',
    severity: 'medium',
    affectedScenarios: 2,
    remediation: 'Deploy DNS security analytics with ML-based anomaly detection.',
    status: 'open',
  },
  {
    id: 'cg-005',
    name: 'WMI Activity Monitoring Gap',
    category: 'Endpoint Detection',
    severity: 'high',
    affectedScenarios: 2,
    remediation: 'Configure enhanced logging for WMI event consumers and filters.',
    status: 'resolved',
  },
  {
    id: 'cg-006',
    name: 'Privileged Session Monitoring',
    category: 'Access Control',
    severity: 'critical',
    affectedScenarios: 3,
    remediation: 'Implement PAM solution with session recording and just-in-time access.',
    status: 'in_progress',
  },
  {
    id: 'cg-007',
    name: 'AMSI Configuration Weakness',
    category: 'Endpoint Protection',
    severity: 'medium',
    affectedScenarios: 2,
    remediation: 'Ensure AMSI is enabled for all PowerShell versions and script hosts.',
    status: 'open',
  },
  {
    id: 'cg-008',
    name: 'Insider Threat Detection',
    category: 'UEBA',
    severity: 'critical',
    affectedScenarios: 4,
    remediation: 'Deploy user behavior analytics with data loss prevention integration.',
    status: 'open',
  },
];

const mockMitreTactics: MitreTactic[] = [
  { id: 'TA0001', name: 'Initial Access', shortName: 'Access', techniques: 12, coverage: 85, simulated: 10, detected: 7, bypassed: 3 },
  { id: 'TA0002', name: 'Execution', shortName: 'Execute', techniques: 18, coverage: 72, simulated: 13, detected: 9, bypassed: 4 },
  { id: 'TA0003', name: 'Persistence', shortName: 'Persist', techniques: 24, coverage: 68, simulated: 16, detected: 10, bypassed: 6 },
  { id: 'TA0004', name: 'Privilege Escalation', shortName: 'Privesc', techniques: 15, coverage: 78, simulated: 12, detected: 8, bypassed: 4 },
  { id: 'TA0005', name: 'Defense Evasion', shortName: 'Evade', techniques: 42, coverage: 62, simulated: 26, detected: 15, bypassed: 11 },
  { id: 'TA0006', name: 'Credential Access', shortName: 'Creds', techniques: 19, coverage: 74, simulated: 14, detected: 9, bypassed: 5 },
  { id: 'TA0007', name: 'Discovery', shortName: 'Discover', techniques: 38, coverage: 81, simulated: 31, detected: 24, bypassed: 7 },
  { id: 'TA0008', name: 'Lateral Movement', shortName: 'Lateral', techniques: 12, coverage: 58, simulated: 7, detected: 4, bypassed: 3 },
  { id: 'TA0009', name: 'Collection', shortName: 'Collect', techniques: 21, coverage: 70, simulated: 15, detected: 11, bypassed: 4 },
  { id: 'TA0010', name: 'Exfiltration', shortName: 'Exfil', techniques: 14, coverage: 65, simulated: 9, detected: 6, bypassed: 3 },
  { id: 'TA0011', name: 'Command and Control', shortName: 'C2', techniques: 18, coverage: 69, simulated: 12, detected: 8, bypassed: 4 },
  { id: 'TA0040', name: 'Impact', shortName: 'Impact', techniques: 16, coverage: 76, simulated: 12, detected: 9, bypassed: 3 },
  { id: 'TA0042', name: 'Resource Development', shortName: 'Resource', techniques: 9, coverage: 45, simulated: 4, detected: 2, bypassed: 2 },
  { id: 'TA0043', name: 'Reconnaissance', shortName: 'Recon', techniques: 11, coverage: 52, simulated: 6, detected: 4, bypassed: 2 },
];

const mockDashboardMetrics: DashboardMetrics = {
  securityPostureScore: 68,
  attackSuccessRate: 34,
  mttdSimulation: 187, // minutes
  controlGaps: 24,
  totalScenarios: 12,
  completedRuns: 847,
  avgDetectionTime: '4h 23m',
  redTeamScore: 76,
  blueTeamScore: 64,
  trendDirection: 'up',
  lastUpdated: new Date().toISOString(),
};

const mockExecutionPhases: ExecutionPhase[] = [
  {
    id: 'phase-1',
    name: 'Reconnaissance',
    status: 'completed',
    startTime: '2024-01-15T10:00:00Z',
    endTime: '2024-01-15T10:05:32Z',
    duration: '5m 32s',
    logs: [
      { timestamp: '10:00:01', level: 'info', message: 'Initializing reconnaissance phase...', source: 'engine' },
      { timestamp: '10:00:02', level: 'info', message: 'Loading scenario configuration: APT Spear Phishing', source: 'config' },
      { timestamp: '10:00:03', level: 'debug', message: 'Setting up network capture on interface eth0', source: 'network' },
      { timestamp: '10:00:15', level: 'info', message: 'Starting passive OS fingerprinting', source: 'recon' },
      { timestamp: '10:01:23', level: 'success', message: 'Identified 47 active hosts in target subnet', source: 'recon' },
      { timestamp: '10:02:45', level: 'info', message: 'Enumerating email addresses from public sources', source: 'osint' },
      { timestamp: '10:03:12', level: 'success', message: 'Found 156 potential email targets', source: 'osint' },
      { timestamp: '10:04:01', level: 'info', message: 'Cross-referencing with organizational hierarchy', source: 'intel' },
      { timestamp: '10:04:58', level: 'success', message: 'Prioritized 23 high-value targets identified', source: 'intel' },
      { timestamp: '10:05:32', level: 'success', message: 'Reconnaissance phase completed successfully', source: 'engine' },
    ],
  },
  {
    id: 'phase-2',
    name: 'Weaponization',
    status: 'completed',
    startTime: '2024-01-15T10:05:33Z',
    endTime: '2024-01-15T10:12:18Z',
    duration: '6m 45s',
    logs: [
      { timestamp: '10:05:33', level: 'info', message: 'Starting weaponization phase...', source: 'engine' },
      { timestamp: '10:05:45', level: 'info', message: 'Generating malicious document template', source: 'weaponize' },
      { timestamp: '10:06:22', level: 'debug', message: 'Embedding macro payload with evasion techniques', source: 'payload' },
      { timestamp: '10:07:15', level: 'info', message: 'Applying AMSI bypass technique T1562.001', source: 'evasion' },
      { timestamp: '10:08:44', level: 'success', message: 'Payload obfuscation complete - entropy: 7.42', source: 'crypto' },
      { timestamp: '10:09:30', level: 'info', message: 'Creating phishing landing page clone', source: 'web' },
      { timestamp: '10:10:15', level: 'debug', message: 'Configuring credential harvesting form', source: 'web' },
      { timestamp: '10:11:02', level: 'success', message: 'Email template generated with urgency language', source: 'social' },
      { timestamp: '10:12:18', level: 'success', message: 'Weaponization phase completed', source: 'engine' },
    ],
  },
  {
    id: 'phase-3',
    name: 'Delivery',
    status: 'completed',
    startTime: '2024-01-15T10:12:19Z',
    endTime: '2024-01-15T10:18:45Z',
    duration: '6m 26s',
    logs: [
      { timestamp: '10:12:19', level: 'info', message: 'Initiating delivery phase...', source: 'engine' },
      { timestamp: '10:12:30', level: 'info', message: 'Connecting to mail relay server', source: 'smtp' },
      { timestamp: '10:12:45', level: 'success', message: 'SMTP connection established (TLS 1.3)', source: 'smtp' },
      { timestamp: '10:13:00', level: 'info', message: 'Sending batch 1: 10 emails to executive targets', source: 'smtp' },
      { timestamp: '10:14:22', level: 'info', message: 'Sending batch 2: 8 emails to finance department', source: 'smtp' },
      { timestamp: '10:15:48', level: 'warning', message: '3 emails blocked by secure email gateway', source: 'seg' },
      { timestamp: '10:16:15', level: 'info', message: 'Sending batch 3: 5 emails to IT administrators', source: 'smtp' },
      { timestamp: '10:17:33', level: 'success', message: 'All batches delivered successfully', source: 'smtp' },
      { timestamp: '10:18:45', level: 'success', message: 'Delivery complete: 23 sent, 3 blocked', source: 'engine' },
    ],
  },
  {
    id: 'phase-4',
    name: 'Exploitation',
    status: 'running',
    startTime: '2024-01-15T10:18:46Z',
    logs: [
      { timestamp: '10:18:46', level: 'info', message: 'Beginning exploitation phase...', source: 'engine' },
      { timestamp: '10:19:00', level: 'info', message: 'Monitoring for document opens', source: 'callback' },
      { timestamp: '10:20:15', level: 'success', message: 'Callback received from WORKSTATION-07 (192.168.1.147)', source: 'callback' },
      { timestamp: '10:20:16', level: 'info', message: 'Target user: j.smith@company.com (Finance Director)', source: 'intel' },
      { timestamp: '10:20:17', level: 'debug', message: 'Macro execution initiated - checking defenses', source: 'payload' },
      { timestamp: '10:20:18', level: 'warning', message: 'AV scan triggered but payload evaded detection', source: 'evasion' },
      { timestamp: '10:20:25', level: 'success', message: 'Dropper executed successfully', source: 'payload' },
      { timestamp: '10:20:30', level: 'info', message: 'Establishing reverse shell connection...', source: 'c2' },
      { timestamp: '10:20:35', level: 'success', message: 'Beacon established - Session ID: SES-2024-0115-A7F2', source: 'c2' },
      { timestamp: '10:21:00', level: 'info', message: 'Enumerating current user privileges', source: 'enum' },
      { timestamp: '10:21:15', level: 'info', message: 'User context: DOMAIN\\j.smith (Standard User)', source: 'enum' },
    ],
  },
  {
    id: 'phase-5',
    name: 'Installation',
    status: 'pending',
    logs: [],
  },
  {
    id: 'phase-6',
    name: 'C2 Communication',
    status: 'pending',
    logs: [],
  },
  {
    id: 'phase-7',
    name: 'Objective Achievement',
    status: 'pending',
    logs: [],
  },
];

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================

function getSeverityColor(severity: string): string {
  switch (severity) {
    case 'critical': return 'text-red-600 bg-red-50 border-red-200';
    case 'high': return 'text-orange-600 bg-orange-50 border-orange-200';
    case 'medium': return 'text-yellow-600 bg-yellow-50 border-yellow-200';
    case 'low': return 'text-green-600 bg-green-50 border-green-200';
    default: return 'text-gray-600 bg-gray-50 border-gray-200';
  }
}

function getSeverityBadgeVariant(severity: string): 'destructive' | 'default' | 'secondary' | 'outline' {
  switch (severity) {
    case 'critical':
    case 'high': return 'destructive';
    case 'medium': return 'secondary';
    default: return 'outline';
  }
}

const statusIconMap: Record<string, LucideIcon> = {
  completed: CheckCircle2,
  running: Activity,
  failed: XCircle,
  paused: Pause,
  ready: Clock,
  pending: Clock,
};

function StatusIcon({ status, className }: { status: string; className?: string }) {
  const Icon = statusIconMap[status] || Clock;
  return <Icon className={className} />;
}

function getStatusColor(status: string): string {
  switch (status) {
    case 'completed': return 'text-green-600';
    case 'running': return 'text-blue-600 animate-pulse';
    case 'failed': return 'text-red-600';
    case 'paused': return 'text-yellow-600';
    default: return 'text-gray-500';
  }
}

const logIconMap: Record<string, LucideIcon> = {
  success: CheckCircle,
  warning: AlertTriangle,
  error: XIcon,
  debug: Bug,
  info: Info,
};

function LogIcon({ level, className }: { level: string; className?: string }) {
  const Icon = logIconMap[level] || Info;
  return <Icon className={className} />;
}

function getLogColor(level: string): string {
  switch (level) {
    case 'success': return 'text-green-500';
    case 'warning': return 'text-yellow-500';
    case 'error': return 'text-red-500';
    case 'debug': return 'text-gray-400';
    default: return 'text-blue-400';
  }
}

function formatTimestamp(isoString: string): string {
  const date = new Date(isoString);
  return date.toLocaleDateString('en-US', { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

function getCoverageColor(coverage: number): string {
  if (coverage >= 80) return 'bg-green-500';
  if (coverage >= 60) return 'bg-yellow-500';
  if (coverage >= 40) return 'bg-orange-500';
  return 'bg-red-500';
}

function getSophisticationColor(soph: string): string {
  switch (soph) {
    case 'expert': return 'bg-purple-100 text-purple-800 border-purple-300';
    case 'advanced': return 'bg-red-100 text-red-800 border-red-300';
    case 'intermediate': return 'bg-yellow-100 text-yellow-800 border-yellow-300';
    default: return 'bg-green-100 text-green-800 border-green-300';
  }
}

// ============================================================================
// SUB-COMPONENTS
// ============================================================================

// Score Gauge Component
function ScoreGauge({ value, label, size = 'md', showTrend = false, trend }: { 
  value: number; 
  label: string; 
  size?: 'sm' | 'md' | 'lg';
  showTrend?: boolean;
  trend?: 'up' | 'down' | 'stable';
}) {
  const circumference = 2 * Math.PI * 45;
  const strokeDashoffset = circumference - (value / 100) * circumference;
  
  const sizeClasses = {
    sm: 'w-24 h-24',
    md: 'w-32 h-32',
    lg: 'w-40 h-40',
  };

  const textSizeClasses = {
    sm: 'text-lg',
    md: 'text-2xl',
    lg: 'text-3xl',
  };

  const getColor = () => {
    if (value >= 80) return { stroke: '#22c55e', text: 'text-green-600' };
    if (value >= 60) return { stroke: '#eab308', text: 'text-yellow-600' };
    if (value >= 40) return { stroke: '#f97316', text: 'text-orange-600' };
    return { stroke: '#ef4444', text: 'text-red-600' };
  };

  const colors = getColor();
  const TrendIcon = trend === 'up' ? TrendingUp : trend === 'down' ? TrendingDown : Minus;

  return (
    <div className="flex flex-col items-center gap-2">
      <div className={`relative ${sizeClasses[size]}`}>
        <svg className="w-full h-full transform -rotate-90" viewBox="0 0 100 100">
          <circle cx="50" cy="50" r="45" fill="none" stroke="#e5e7eb" strokeWidth="8" />
          <circle
            cx="50"
            cy="50"
            r="45"
            fill="none"
            stroke={colors.stroke}
            strokeWidth="8"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={strokeDashoffset}
            className="transition-all duration-1000 ease-out"
          />
        </svg>
        <div className={`absolute inset-0 flex flex-col items-center justify-center ${colors.text}`}>
          <span className={`font-bold ${textSizeClasses[size]}`}>{value}</span>
          <span className="text-xs opacity-70">/100</span>
        </div>
      </div>
      <span className="text-sm font-medium text-center">{label}</span>
      {showTrend && (
        <div className={`flex items-center gap-1 ${
          trend === 'up' ? 'text-green-600' : trend === 'down' ? 'text-red-600' : 'text-gray-500'
        }`}>
          <TrendIcon className="w-3 h-3" />
          <span className="text-xs capitalize">{trend}</span>
        </div>
      )}
    </div>
  );
}

// Metric Card Component
function MetricCard({ 
  title, 
  value, 
  icon: Icon, 
  trend, 
  trendValue, 
  subtitle,
  colorClass = 'text-primary'
}: { 
  title: string; 
  value: string | number; 
  icon: LucideIcon; 
  trend?: 'up' | 'down' | 'stable';
  trendValue?: string;
  subtitle?: string;
  colorClass?: string;
}) {
  return (
    <Card className="hover:shadow-md transition-shadow">
      <CardContent className="p-4">
        <div className="flex items-start justify-between">
          <div className="space-y-1">
            <p className="text-sm font-medium text-muted-foreground">{title}</p>
            <p className={`text-2xl font-bold ${colorClass}`}>{value}</p>
            {subtitle && <p className="text-xs text-muted-foreground">{subtitle}</p>}
            {trend && trendValue && (
              <div className={`flex items-center gap-1 text-xs ${
                trend === 'up' ? 'text-green-600' : trend === 'down' ? 'text-red-600' : 'text-gray-500'
              }`}>
                {trend === 'up' ? <ArrowUpRight className="w-3 h-3" /> : 
                 trend === 'down' ? <ArrowDownRight className="w-3 h-3" /> :
                 <Minus className="w-3 h-3" />}
                <span>{trendValue}</span>
              </div>
            )}
          </div>
          <div className={`p-2 rounded-lg bg-muted ${colorClass}`}>
            <Icon className="w-5 h-5" />
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

// Team Score Comparison Component
function TeamScoreComparison({ redScore, blueScore }: { redScore: number; blueScore: number }) {
  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="text-base">Red vs Blue Team Scores</CardTitle>
      </CardHeader>
      <CardContent>
        <div className="space-y-4">
          {/* Red Team */}
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 text-red-500" />
                <span className="text-sm font-medium">Red Team</span>
              </div>
              <span className="text-sm font-bold text-red-600">{redScore}%</span>
            </div>
            <Progress value={redScore} className="h-2 [&>div]:bg-red-500" />
          </div>
          
          {/* Blue Team */}
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Shield className="w-4 h-4 text-blue-500" />
                <span className="text-sm font-medium">Blue Team</span>
              </div>
              <span className="text-sm font-bold text-blue-600">{blueScore}%</span>
            </div>
            <Progress value={blueScore} className="h-2 [&>div]:bg-blue-500" />
          </div>

          {/* Gap Indicator */}
          <div className="pt-2 border-t">
            <div className="flex items-center justify-between text-xs text-muted-foreground">
              <span>Effectiveness Gap</span>
              <span className={Math.abs(redScore - blueScore) > 15 ? 'text-orange-600 font-medium' : ''}>
                {Math.abs(redScore - blueScore)}%
              </span>
            </div>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

// Control Gaps List Component
function ControlGapsList({ gaps }: { gaps: ControlGap[] }) {
  const [filter, setFilter] = useState<string>('all');

  const filteredGaps = filter === 'all' 
    ? gaps 
    : gaps.filter(g => g.status === filter);

  return (
    <Card>
      <CardHeader className="pb-3">
        <div className="flex items-center justify-between">
          <CardTitle className="text-base">Critical Control Gaps</CardTitle>
          <Badge variant="destructive">{gaps.length} Open</Badge>
        </div>
      </CardHeader>
      <CardContent>
        <div className="space-y-3 max-h-[320px] overflow-y-auto pr-2">
          {filteredGaps.map((gap) => (
            <div key={gap.id} className="p-3 rounded-lg border bg-card hover:bg-accent/50 transition-colors">
              <div className="flex items-start justify-between gap-2 mb-2">
                <div className="flex-1 min-w-0">
                  <p className="font-medium text-sm truncate">{gap.name}</p>
                  <p className="text-xs text-muted-foreground">{gap.category}</p>
                </div>
                <Badge variant={getSeverityBadgeVariant(gap.severity)} className="shrink-0 text-xs">
                  {gap.severity}
                </Badge>
              </div>
              <p className="text-xs text-muted-foreground line-clamp-2 mb-2">{gap.remediation}</p>
              <div className="flex items-center justify-between">
                <span className="text-xs text-muted-foreground">
                  Affects {gap.affectedScenarios} scenario{gap.affectedScenarios !== 1 ? 's' : ''}
                </span>
                <Badge variant="outline" className="text-xs capitalize">
                  {gap.status.replace('_', ' ')}
                </Badge>
              </div>
            </div>
          ))}
        </div>
      </CardContent>
    </Card>
  );
}

// Scenario Card Component
function ScenarioCard({ scenario, onSelect, isSelected }: { 
  scenario: Scenario; 
  onSelect: (id: string) => void;
  isSelected: boolean;
}) {
  return (
    <Card 
      className={`cursor-pointer transition-all hover:shadow-md ${
        isSelected ? 'ring-2 ring-primary border-primary' : ''
      }`}
      onClick={() => onSelect(scenario.id)}
    >
      <CardHeader className="pb-3">
        <div className="flex items-start justify-between">
          <div className="space-y-1">
            <CardTitle className="text-base leading-tight">{scenario.name}</CardTitle>
            <CardDescription className="flex items-center gap-2">
              <Badge variant="outline" className="text-xs font-mono">{scenario.mitreId || 'N/A'}</Badge>
              <span className="text-xs">{scenario.tactic}</span>
            </CardDescription>
          </div>
          <span className={`shrink-0 ${getStatusColor(scenario.status)}`}>
            <StatusIcon status={scenario.status} className="w-5 h-5" />
          </span>
        </div>
      </CardHeader>
      <CardContent className="space-y-3">
        <p className="text-sm text-muted-foreground line-clamp-2">{scenario.description}</p>
        
        {/* Severity Badge */}
        <div className="flex items-center gap-2">
          <Badge 
            variant={getSeverityBadgeVariant(scenario.severity)} 
            className={`text-xs capitalize ${getSeverityColor(scenario.severity)}`}
          >
            {scenario.severity}
          </Badge>
          <Badge variant="outline" className="text-xs">
            <Clock className="w-3 h-3 mr-1" />
            {scenario.duration}
          </Badge>
        </div>

        {/* Progress Bar */}
        {scenario.progress > 0 && (
          <div className="space-y-1">
            <div className="flex justify-between text-xs text-muted-foreground">
              <span>Progress</span>
              <span>{scenario.progress}%</span>
            </div>
            <Progress value={scenario.progress} className="h-1.5" />
          </div>
        )}

        {/* Metrics */}
        <div className="grid grid-cols-2 gap-3 pt-2 border-t">
          <div className="text-center">
            <p className="text-lg font-bold text-red-600">{scenario.successRate}%</p>
            <p className="text-xs text-muted-foreground">Attack Success</p>
          </div>
          <div className="text-center">
            <p className="text-lg font-bold text-blue-600">{scenario.detectionRate}%</p>
            <p className="text-xs text-muted-foreground">Detection Rate</p>
          </div>
        </div>

        {/* Tags */}
        <div className="flex flex-wrap gap-1">
          {scenario.tags.slice(0, 3).map((tag) => (
            <Badge key={tag} variant="secondary" className="text-xs">
              {tag}
            </Badge>
          ))}
          {scenario.tags.length > 3 && (
            <Badge variant="secondary" className="text-xs">
              +{scenario.tags.length - 3}
            </Badge>
          )}
        </div>

        {/* Last Run */}
        <div className="flex items-center justify-between text-xs text-muted-foreground pt-2 border-t">
          <span>Last run: {formatTimestamp(scenario.lastRun)}</span>
          <span>{scenario.controlsTested} controls tested</span>
        </div>
      </CardContent>
    </Card>
  );
}

// Adversary Profile Card Component
function AdversaryProfileCard({ adversary, onSelect, isSelected }: { 
  adversary: AdversaryProfile; 
  onSelect: (id: string) => void;
  isSelected: boolean;
}) {
  const [expanded, setExpanded] = useState(false);

  return (
    <Card 
      className={`overflow-hidden transition-all hover:shadow-lg ${
        isSelected ? 'ring-2 ring-offset-2' : ''
      }`}
      style={{ '--tw-ring-color': adversary.color } as React.CSSProperties}
    >
      <CardHeader 
        className="pb-3 cursor-pointer hover:bg-accent/50 transition-colors"
        onClick={() => setExpanded(!expanded)}
      >
        <div className="flex items-start justify-between">
          <div className="flex items-center gap-3">
            <div 
              className="w-12 h-12 rounded-xl flex items-center justify-center text-2xl"
              style={{ backgroundColor: `${adversary.color}20` }}
            >
              {adversary.avatar}
            </div>
            <div>
              <CardTitle className="text-base">{adversary.name}</CardTitle>
              <CardDescription className="text-xs">{adversary.alias.split(',')[0]}</CardDescription>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <Badge 
              variant={adversary.threatLevel === 'critical' ? 'destructive' : 'secondary'}
              className="text-xs"
            >
              {adversary.threatLevel.toUpperCase()}
            </Badge>
            {expanded ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
          </div>
        </div>
      </CardHeader>
      
      {expanded && (
        <>
          <Separator />
          <CardContent className="pt-4 space-y-4">
            {/* Basic Info */}
            <div className="grid grid-cols-2 gap-3 text-sm">
              <div>
                <span className="text-muted-foreground">Origin:</span>
                <p className="font-medium">{adversary.origin}</p>
              </div>
              <div>
                <span className="text-muted-foreground">Motivation:</span>
                <p className="font-medium">{adversary.motivation}</p>
              </div>
              <div>
                <span className="text-muted-foreground">Active Since:</span>
                <p className="font-medium">{adversary.activeSince}</p>
              </div>
              <div>
                <span className="text-muted-foreground">Sophistication:</span>
                <Badge variant="outline" className={`ml-1 text-xs ${getSophisticationColor(adversary.sophistication)}`}>
                  {adversary.sophistication}
                </Badge>
              </div>
            </div>

            {/* Capabilities */}
            <div>
              <p className="text-sm font-medium mb-2 flex items-center gap-1">
                <Zap className="w-4 h-4" style={{ color: adversary.color }} />
                Capabilities
              </p>
              <div className="flex flex-wrap gap-1">
                {adversary.capabilities.map((cap) => (
                  <Badge key={cap} variant="secondary" className="text-xs">
                    {cap}
                  </Badge>
                ))}
              </div>
            </div>

            {/* Known TTPs */}
            <div>
              <p className="text-sm font-medium mb-2 flex items-center gap-1">
                <Target className="w-4 h-4" style={{ color: adversary.color }} />
                Known TTPs
              </p>
              <div className="flex flex-wrap gap-1">
                {adversary.knownTtps.map((ttp) => (
                  <Badge key={ttp} variant="outline" className="text-xs font-mono">
                    {ttp}
                  </Badge>
                ))}
              </div>
            </div>

            {/* Target Industries */}
            <div>
              <p className="text-sm font-medium mb-2 flex items-center gap-1">
                <Crosshair className="w-4 h-4" style={{ color: adversary.color }} />
                Target Industries
              </p>
              <div className="flex flex-wrap gap-1">
                {adversary.targetIndustries.map((ind) => (
                  <Badge key={ind} variant="secondary" className="text-xs">
                    {ind}
                  </Badge>
                ))}
              </div>
            </div>

            {/* Action Button */}
            <Button 
              className="w-full"
              style={{ backgroundColor: adversary.color }}
              onClick={(e) => {
                e.stopPropagation();
                onSelect(adversary.id);
              }}
            >
              <Play className="w-4 h-4 mr-2" />
              Simulate Attack Profile
            </Button>
          </CardContent>
        </>
      )}

      {!expanded && (
        <CardContent className="pt-0">
          <Button 
            variant="outline" 
            size="sm" 
            className="w-full mt-2"
            onClick={(e) => {
              e.stopPropagation();
              onSelect(adversary.id);
            }}
          >
            <Play className="w-4 h-4 mr-2" />
            Quick Simulate
          </Button>
        </CardContent>
      )}
    </Card>
  );
}

// MITRE ATT&CK Heatmap Cell Component
function HeatmapCell({ tactic }: { tactic: MitreTactic }) {
  return (
    <TooltipProvider>
      <Tooltip>
        <TooltipTrigger asChild>
          <div className="group relative cursor-pointer">
            <div 
              className={`h-10 rounded-md flex items-center justify-center text-white text-xs font-bold transition-transform group-hover:scale-105 ${getCoverageColor(tactic.coverage)}`}
              style={{ opacity: 0.6 + (tactic.coverage / 250) }}
            >
              {tactic.coverage}%
            </div>
            <div className="absolute inset-x-0 -bottom-5 text-center">
              <span className="text-[10px] text-muted-foreground whitespace-nowrap">{tactic.shortName}</span>
            </div>
          </div>
        </TooltipTrigger>
        <TooltipContent side="top" className="max-w-xs">
          <div className="space-y-2">
            <p className="font-semibold">{tactic.name} ({tactic.id})</p>
            <div className="grid grid-cols-2 gap-2 text-xs">
              <div>Total Techniques: <strong>{tactic.techniques}</strong></div>
              <div>Coverage: <strong>{tactic.coverage}%</strong></div>
              <div>Simulated: <strong>{tactic.simulated}</strong></div>
              <div>Detected: <strong>{tactic.detected}</strong></div>
              <div>Bypassed: <strong className="text-red-500">{tactic.bypassed}</strong></div>
            </div>
          </div>
        </TooltipContent>
      </Tooltip>
    </TooltipProvider>
  );
}

// Execution Phase Component
function ExecutionPhaseItem({ phase, isExpanded, onToggle }: { 
  phase: ExecutionPhase; 
  isExpanded: boolean;
  onToggle: () => void;
}) {
  const [logFilter, setLogFilter] = useState<string>('all');

  const filteredLogs = logFilter === 'all' 
    ? phase.logs 
    : phase.logs.filter(l => l.level === logFilter);

  return (
    <div className="border rounded-lg overflow-hidden bg-card">
      {/* Phase Header */}
      <div 
        className={`flex items-center justify-between p-3 cursor-pointer transition-colors ${
          phase.status === 'running' ? 'bg-blue-50 dark:bg-blue-950/30' : 'hover:bg-accent/50'
        }`}
        onClick={onToggle}
      >
        <div className="flex items-center gap-3">
          <StatusIcon status={phase.status} className={`w-5 h-5 ${getStatusColor(phase.status)}`} />
          <div>
            <p className="font-medium text-sm">{phase.name}</p>
            {phase.duration && (
              <p className="text-xs text-muted-foreground">Duration: {phase.duration}</p>
            )}
          </div>
        </div>
        <div className="flex items-center gap-2">
          <Badge 
            variant={
              phase.status === 'completed' ? 'default' :
              phase.status === 'running' ? 'secondary' :
              phase.status === 'failed' ? 'destructive' : 'outline'
            }
            className="text-xs capitalize"
          >
            {phase.status.replace('_', ' ')}
          </Badge>
          {isExpanded ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
        </div>
      </div>

      {/* Expanded Content */}
      {isExpanded && phase.logs.length > 0 && (
        <>
          <Separator />
          <div className="p-3 space-y-3">
            {/* Log Filters */}
            <div className="flex items-center gap-2 flex-wrap">
              <span className="text-xs text-muted-foreground">Filter:</span>
              {['all', 'info', 'success', 'warning', 'error', 'debug'].map((level) => (
                <button
                  key={level}
                  onClick={(e) => {
                    e.stopPropagation();
                    setLogFilter(level);
                  }}
                  className={`px-2 py-0.5 rounded text-xs transition-colors ${
                    logFilter === level 
                      ? 'bg-primary text-primary-foreground' 
                      : 'bg-secondary hover:bg-secondary/80'
                  }`}
                >
                  {level.charAt(0).toUpperCase() + level.slice(1)}
                </button>
              ))}
            </div>

            {/* Terminal-style Logs */}
            <div className="bg-gray-900 rounded-md p-3 font-mono text-xs max-h-48 overflow-y-auto">
              <div className="flex items-center gap-2 pb-2 mb-2 border-b border-gray-700">
                <div className="w-3 h-3 rounded-full bg-red-500" />
                <div className="w-3 h-3 rounded-full bg-yellow-500" />
                <div className="w-3 h-3 rounded-full bg-green-500" />
                <span className="text-gray-500 ml-2">execution-log-{phase.id}.log</span>
              </div>
              <ScrollArea className="h-36">
                <div className="space-y-1">
                  {filteredLogs.map((log, idx) => (
                    <div key={idx} className="flex items-start gap-2 text-gray-300">
                      <span className="text-gray-500 shrink-0 w-16">{log.timestamp}</span>
                      <LogIcon level={log.level} className={`w-3 h-3 shrink-0 mt-0.5 ${getLogColor(log.level)}`} />
                      <span className={`${getLogColor(log.level)}`}>{log.message}</span>
                      <span className="text-gray-600 shrink-0 ml-auto">[{log.source}]</span>
                    </div>
                  ))}
                </div>
              </ScrollArea>
            </div>
          </div>
        </>
      )}
    </div>
  );
}

// Overview Tab Content
function OverviewTab() {
  const metrics = mockDashboardMetrics;
  const gaps = mockControlGaps;

  return (
    <div className="space-y-6">
      {/* Top Metrics Row */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard
          title="Security Posture Score"
          value={metrics.securityPostureScore}
          icon={Shield}
          trend={metrics.trendDirection}
          trendValue="+3% this month"
          colorClass="text-green-600"
        />
        <MetricCard
          title="Attack Success Rate"
          value={`${metrics.attackSuccessRate}%`}
          icon={ShieldAlert}
          trend="down"
          trendValue="-5% improvement"
          colorClass="text-red-600"
        />
        <MetricCard
          title="MTTD Simulation"
          value={`${metrics.mttdSimulation} min`}
          icon={Timer}
          trend="down"
          trendValue="-23 min faster"
          subtitle="Mean Time To Detect"
          colorClass="text-blue-600"
        />
        <MetricCard
          title="Open Control Gaps"
          value={metrics.controlGaps}
          icon={AlertTriangle}
          trend="stable"
          trendValue="No change"
          colorClass="text-orange-600"
        />
      </div>

      {/* Score Gauges Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Overall Security Posture</CardTitle>
            <CardDescription>Composite score based on all simulation results</CardDescription>
          </CardHeader>
          <CardContent className="flex justify-center py-4">
            <ScoreGauge 
              value={metrics.securityPostureScore} 
              label="Posture Score" 
              size="lg" 
              showTrend 
              trend={metrics.trendDirection}
            />
          </CardContent>
        </Card>

        <TeamScoreComparison redScore={metrics.redTeamScore} blueScore={metrics.blueTeamScore} />

        <Card>
          <CardHeader>
            <CardTitle className="text-base">Quick Stats</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="flex items-center justify-between p-3 rounded-lg bg-muted/50">
              <div className="flex items-center gap-2">
                <Target className="w-4 h-4 text-primary" />
                <span className="text-sm">Total Scenarios</span>
              </div>
              <span className="font-bold">{metrics.totalScenarios}</span>
            </div>
            <div className="flex items-center justify-between p-3 rounded-lg bg-muted/50">
              <div className="flex items-center gap-2">
                <Activity className="w-4 h-4 text-green-600" />
                <span className="text-sm">Completed Runs</span>
              </div>
              <span className="font-bold">{metrics.completedRuns.toLocaleString()}</span>
            </div>
            <div className="flex items-center justify-between p-3 rounded-lg bg-muted/50">
              <div className="flex items-center gap-2">
                <Clock className="w-4 h-4 text-blue-600" />
                <span className="text-sm">Avg Detection Time</span>
              </div>
              <span className="font-bold">{metrics.avgDetectionTime}</span>
            </div>
            <div className="flex items-center justify-between p-3 rounded-lg bg-muted/50">
              <div className="flex items-center gap-2">
                <RefreshCw className="w-4 h-4 text-purple-600" />
                <span className="text-sm">Last Updated</span>
              </div>
              <span className="text-xs text-muted-foreground">
                {new Date(metrics.lastUpdated).toLocaleTimeString()}
              </span>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Control Gaps */}
      <ControlGapsList gaps={gaps} />

      {/* Recent Activity */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">Recent Simulation Results</CardTitle>
          <CardDescription>Latest attack simulation executions</CardDescription>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Scenario</TableHead>
                <TableHead>TTP</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Success</TableHead>
                <TableHead>Detected</TableHead>
                <TableHead>Duration</TableHead>
                <TableHead>Executed</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {mockScenarios.slice(0, 5).map((scenario) => (
                <TableRow key={scenario.id}>
                  <TableCell className="font-medium">{scenario.name}</TableCell>
                  <TableCell>
                    <Badge variant="outline" className="font-mono text-xs">
                      {scenario.mitreId || 'N/A'}
                    </Badge>
                  </TableCell>
                  <TableCell>
                    <Badge variant="outline" className="capitalize">
                      {scenario.status}
                    </Badge>
                  </TableCell>
                  <TableCell>
                    <span className={scenario.successRate > 70 ? 'text-red-600' : 'text-green-600'}>
                      {scenario.successRate}%
                    </span>
                  </TableCell>
                  <TableCell>
                    <span className={scenario.detectionRate > 60 ? 'text-green-600' : 'text-orange-600'}>
                      {scenario.detectionRate}%
                    </span>
                  </TableCell>
                  <TableCell>{scenario.duration}</TableCell>
                  <TableCell className="text-muted-foreground text-sm">
                    {formatTimestamp(scenario.lastRun)}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}

// Scenarios Tab Content
function ScenariosTab() {
  const [selectedScenario, setSelectedScenario] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [tacticFilter, setTacticFilter] = useState<string>('all');

  const tactics = [...new Set(mockScenarios.map(s => s.tactic))];

  const filteredScenarios = mockScenarios.filter(s => {
    const matchesSearch = s.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
                         s.description.toLowerCase().includes(searchQuery.toLowerCase());
    const matchesSeverity = severityFilter === 'all' || s.severity === severityFilter;
    const matchesTactic = tacticFilter === 'all' || s.tactic === tacticFilter;
    return matchesSearch && matchesSeverity && matchesTactic;
  });

  const selectedScenarioData = mockScenarios.find(s => s.id === selectedScenario);

  return (
    <div className="space-y-6">
      {/* Filters */}
      <div className="flex flex-col sm:flex-row gap-4">
        <div className="relative flex-1">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-muted-foreground" />
          <Input
            placeholder="Search scenarios..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="pl-10"
          />
        </div>
        <Select value={severityFilter} onValueChange={setSeverityFilter}>
          <SelectTrigger className="w-[150px]">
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
        <Select value={tacticFilter} onValueChange={setTacticFilter}>
          <SelectTrigger className="w-[180px]">
            <SelectValue placeholder="Tactic" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">All Tactics</SelectItem>
            {tactics.map(tactic => (
              <SelectItem key={tactic} value={tactic}>{tactic}</SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>

      {/* Results Count */}
      <div className="flex items-center justify-between">
        <p className="text-sm text-muted-foreground">
          Showing {filteredScenarios.length} of {mockScenarios.length} scenarios
        </p>
        <div className="flex items-center gap-2">
          <Badge variant="outline" className="text-red-600 border-red-200">
            <ShieldAlert className="w-3 h-3 mr-1" />
            Red Team View
          </Badge>
          <Switch />
          <Badge variant="outline" className="text-blue-600 border-blue-200">
            <Shield className="w-3 h-3 mr-1" />
            Blue Team View
          </Badge>
        </div>
      </div>

      {/* Scenario Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
        {filteredScenarios.map((scenario) => (
          <ScenarioCard
            key={scenario.id}
            scenario={scenario}
            onSelect={setSelectedScenario}
            isSelected={selectedScenario === scenario.id}
          />
        ))}
      </div>

      {/* Selected Scenario Detail Modal */}
      {selectedScenarioData && (
        <Dialog open={!!selectedScenario} onOpenChange={() => setSelectedScenario(null)}>
          <DialogContent className="max-w-2xl max-h-[80vh] overflow-y-auto">
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2">
                <Target className="w-5 h-5" />
                {selectedScenarioData.name}
              </DialogTitle>
              <DialogDescription>
                MITRE ATT&CK: {selectedScenarioData.mitreId} - {selectedScenarioData.mitreName}
              </DialogDescription>
            </DialogHeader>
            
            <div className="space-y-4 mt-4">
              {/* Description */}
              <div>
                <h4 className="font-medium mb-2">Description</h4>
                <p className="text-sm text-muted-foreground">{selectedScenarioData.description}</p>
              </div>

              {/* Metadata Grid */}
              <div className="grid grid-cols-2 gap-4">
                <div className="p-3 rounded-lg bg-muted/50">
                  <p className="text-xs text-muted-foreground">Tactic</p>
                  <p className="font-medium">{selectedScenarioData.tactic}</p>
                </div>
                <div className="p-3 rounded-lg bg-muted/50">
                  <p className="text-xs text-muted-foreground">Duration</p>
                  <p className="font-medium">{selectedScenarioData.duration}</p>
                </div>
                <div className="p-3 rounded-lg bg-muted/50">
                  <p className="text-xs text-muted-foreground">Severity</p>
                  <Badge variant={getSeverityBadgeVariant(selectedScenarioData.severity)} className="capitalize">
                    {selectedScenarioData.severity}
                  </Badge>
                </div>
                <div className="p-3 rounded-lg bg-muted/50">
                  <p className="text-xs text-muted-foreground">Last Run</p>
                  <p className="font-medium text-sm">{formatTimestamp(selectedScenarioData.lastRun)}</p>
                </div>
              </div>

              {/* Performance Metrics */}
              <div className="grid grid-cols-2 gap-4">
                <Card className={selectedScenarioData.successRate > 70 ? 'border-red-200' : 'border-green-200'}>
                  <CardContent className="p-4 text-center">
                    <ShieldAlert className="w-8 h-8 mx-auto mb-2 text-red-500" />
                    <p className="text-3xl font-bold text-red-600">{selectedScenarioData.successRate}%</p>
                    <p className="text-sm text-muted-foreground">Attack Success Rate</p>
                  </CardContent>
                </Card>
                <Card className={selectedScenarioData.detectionRate > 60 ? 'border-green-200' : 'border-orange-200'}>
                  <CardContent className="p-4 text-center">
                    <Shield className="w-8 h-8 mx-auto mb-2 text-blue-500" />
                    <p className="text-3xl font-bold text-blue-600">{selectedScenarioData.detectionRate}%</p>
                    <p className="text-sm text-muted-foreground">Detection Rate</p>
                  </CardContent>
                </Card>
              </div>

              {/* Controls Tested */}
              <div className="p-4 rounded-lg border">
                <div className="flex items-center justify-between mb-2">
                  <h4 className="font-medium">Controls Assessment</h4>
                  <span className="text-sm text-muted-foreground">
                    {selectedScenarioData.controlsTested - selectedScenarioData.controlsBypassed}/{selectedScenarioData.controlsTested} effective
                  </span>
                </div>
                <Progress 
                  value={(selectedScenarioData.controlsTested - selectedScenarioData.controlsBypassed) / selectedScenarioData.controlsTested * 100} 
                  className="h-3"
                />
                <div className="flex justify-between mt-2 text-xs text-muted-foreground">
                  <span className="text-green-600">
                    {selectedScenarioData.controlsTested - selectedScenarioData.controlsBypassed} blocked
                  </span>
                  <span className="text-red-600">
                    {selectedScenarioData.controlsBypassed} bypassed
                  </span>
                </div>
              </div>

              {/* Tags */}
              <div>
                <h4 className="font-medium mb-2">Tags</h4>
                <div className="flex flex-wrap gap-2">
                  {selectedScenarioData.tags.map(tag => (
                    <Badge key={tag} variant="secondary">{tag}</Badge>
                  ))}
                </div>
              </div>

              {/* Actions */}
              <div className="flex gap-2 pt-4">
                <Button className="flex-1">
                  <Play className="w-4 h-4 mr-2" />
                  Run Simulation
                </Button>
                <Button variant="outline">
                  <Edit3 className="w-4 h-4 mr-2" />
                  Configure
                </Button>
                <Button variant="outline">
                  <Copy className="w-4 h-4" />
                </Button>
              </div>
            </div>
          </DialogContent>
        </Dialog>
      )}
    </div>
  );
}

// Execution Tab Content
function ExecutionTab() {
  const [isRunning, setIsRunning] = useState(true);
  const [currentPhase, setCurrentPhase] = useState(3); // Index of running phase
  const [expandedPhase, setExpandedPhase] = useState<number | null>(3);
  const [progress, setProgress] = useState(57);
  const [selectedScenario, setSelectedScenario] = useState('sc-001');
  const [selectedAdversary, setSelectedAdversary] = useState('adv-001');
  const [speed, setSpeed] = useState('normal');

  // Simulate progress updates
  useEffect(() => {
    if (!isRunning) return;
    
    const interval = setInterval(() => {
      setProgress(prev => {
        if (prev >= 100) {
          setIsRunning(false);
          return 100;
        }
        const increment = speed === 'fast' ? 2 : speed === 'slow' ? 0.5 : 1;
        return Math.min(prev + increment, 100);
      });
    }, speed === 'fast' ? 500 : speed === 'slow' ? 2000 : 1000);

    return () => clearInterval(interval);
  }, [isRunning, speed]);

  const phases = mockExecutionPhases;

  const handleTogglePhase = (index: number) => {
    setExpandedPhase(expandedPhase === index ? null : index);
  };

  return (
    <div className="space-y-6">
      {/* Execution Controls */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Terminal className="w-5 h-5" />
            Simulation Execution Console
          </CardTitle>
          <CardDescription>Configure and run breach and attack simulations</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {/* Configuration Row */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="space-y-2">
              <label className="text-sm font-medium">Scenario</label>
              <Select value={selectedScenario} onValueChange={setSelectedScenario}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {mockScenarios.map(s => (
                    <SelectItem key={s.id} value={s.id}>{s.name}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-2">
              <label className="text-sm font-medium">Adversary Profile</label>
              <Select value={selectedAdversary} onValueChange={setSelectedAdversary}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {mockAdversaries.map(a => (
                    <SelectItem key={a.id} value={a.id}>{a.name}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-2">
              <label className="text-sm font-medium">Execution Speed</label>
              <Select value={speed} onValueChange={setSpeed}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="slow">Slow (Demo)</SelectItem>
                  <SelectItem value="normal">Normal</SelectItem>
                  <SelectItem value="fast">Fast</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>

          {/* Progress Bar */}
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-sm font-medium">Overall Progress</span>
              <span className="text-sm text-muted-foreground">{Math.round(progress)}%</span>
            </div>
            <Progress value={progress} className="h-3" />
          </div>

          {/* Control Buttons */}
          <div className="flex items-center gap-2">
            <Button 
              onClick={() => setIsRunning(!isRunning)}
              variant={isRunning ? "secondary" : "default"}
            >
              {isRunning ? (
                <>
                  <Pause className="w-4 h-4 mr-2" />
                  Pause
                </>
              ) : (
                <>
                  <Play className="w-4 h-4 mr-2" />
                  Resume
                </>
              )}
            </Button>
            <Button variant="outline" onClick={() => { setProgress(0); setIsRunning(false); }}>
              <RotateCcw className="w-4 h-4 mr-2" />
              Reset
            </Button>
            <Button variant="outline">
              <Download className="w-4 h-4 mr-2" />
              Export Logs
            </Button>
            <div className="ml-auto flex items-center gap-2">
              {isRunning && (
                <div className="flex items-center gap-2 px-3 py-1.5 bg-blue-50 dark:bg-blue-950/30 rounded-full">
                  <div className="w-2 h-2 bg-blue-500 rounded-full animate-pulse" />
                  <span className="text-sm text-blue-700 dark:text-blue-300">Executing...</span>
                </div>
              )}
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Execution Phases */}
      <div className="space-y-3">
        <h3 className="text-lg font-semibold flex items-center gap-2">
          <Layers className="w-5 h-5" />
          Execution Phases
        </h3>
        
        {phases.map((phase, index) => (
          <ExecutionPhaseItem
            key={phase.id}
            phase={phase}
            isExpanded={expandedPhase === index}
            onToggle={() => handleTogglePhase(index)}
          />
        ))}
      </div>

      {/* Live Statistics */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <Card className="border-l-4 border-l-blue-500">
          <CardContent className="p-4">
            <div className="flex items-center gap-3">
              <Clock className="w-8 h-8 text-blue-500" />
              <div>
                <p className="text-2xl font-bold">12:34</p>
                <p className="text-xs text-muted-foreground">Elapsed Time</p>
              </div>
            </div>
          </CardContent>
        </Card>
        <Card className="border-l-4 border-l-green-500">
          <CardContent className="p-4">
            <div className="flex items-center gap-3">
              <CheckCircle2 className="w-8 h-8 text-green-500" />
              <div>
                <p className="text-2xl font-bold">3</p>
                <p className="text-xs text-muted-foreground">Phases Complete</p>
              </div>
            </div>
          </CardContent>
        </Card>
        <Card className="border-l-4 border-l-orange-500">
          <CardContent className="p-4">
            <div className="flex items-center gap-3">
              <AlertTriangle className="w-8 h-8 text-orange-500" />
              <div>
                <p className="text-2xl font-bold">2</p>
                <p className="text-xs text-muted-foreground">Warnings</p>
              </div>
            </div>
          </CardContent>
        </Card>
        <Card className="border-l-4 border-l-red-500">
          <CardContent className="p-4">
            <div className="flex items-center gap-3">
              <XCircle className="w-8 h-8 text-red-500" />
              <div>
                <p className="text-2xl font-bold">0</p>
                <p className="text-xs text-muted-foreground">Errors</p>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

// Adversary Profiles Tab Content
function AdversaryProfilesTab() {
  const [selectedAdversary, setSelectedAdversary] = useState<string | null>(null);
  const [viewMode, setViewMode] = useState<'grid' | 'list'>('grid');

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h3 className="text-lg font-semibold flex items-center gap-2">
            <Skull className="w-5 h-5 text-red-500" />
            Adversary Emulation Profiles
          </h3>
          <p className="text-sm text-muted-foreground">
            Real-world threat actor profiles for realistic attack simulation
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button
            variant={viewMode === 'grid' ? 'default' : 'outline'}
            size="icon"
            onClick={() => setViewMode('grid')}
          >
            <Grid3X3 className="w-4 h-4" />
          </Button>
          <Button
            variant={viewMode === 'list' ? 'default' : 'outline'}
            size="icon"
            onClick={() => setViewMode('list')}
          >
            <BarChart3 className="w-4 h-4" />
          </Button>
        </div>
      </div>

      {/* Threat Level Legend */}
      <div className="flex items-center gap-4 p-3 rounded-lg bg-muted/50">
        <span className="text-sm font-medium">Threat Levels:</span>
        <div className="flex items-center gap-1.5">
          <div className="w-3 h-3 rounded-full bg-red-500" />
          <span className="text-xs">Critical</span>
        </div>
        <div className="flex items-center gap-1.5">
          <div className="w-3 h-3 rounded-full bg-orange-500" />
          <span className="text-xs">High</span>
        </div>
        <div className="flex items-center gap-1.5">
          <div className="w-3 h-3 rounded-full bg-yellow-500" />
          <span className="text-xs">Medium</span>
        </div>
        <div className="flex items-center gap-1.5">
          <div className="w-3 h-3 rounded-full bg-green-500" />
          <span className="text-xs">Low</span>
        </div>
      </div>

      {/* Profiles Grid/List */}
      {viewMode === 'grid' ? (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {mockAdversaries.map((adversary) => (
            <AdversaryProfileCard
              key={adversary.id}
              adversary={adversary}
              onSelect={setSelectedAdversary}
              isSelected={selectedAdversary === adversary.id}
            />
          ))}
        </div>
      ) : (
        <Card>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Actor</TableHead>
                  <TableHead>Alias</TableHead>
                  <TableHead>Origin</TableHead>
                  <TableHead>Motivation</TableHead>
                  <TableHead>Sophistication</TableHead>
                  <TableHead>Threat Level</TableHead>
                  <TableHead>Active Since</TableHead>
                  <TableHead>Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {mockAdversaries.map((adversary) => (
                  <TableRow key={adversary.id}>
                    <TableCell>
                      <div className="flex items-center gap-2">
                        <span className="text-xl">{adversary.avatar}</span>
                        <span className="font-medium">{adversary.name}</span>
                      </div>
                    </TableCell>
                    <TableCell className="text-sm text-muted-foreground max-w-[200px] truncate">
                      {adversary.alias}
                    </TableCell>
                    <TableCell>{adversary.origin}</TableCell>
                    <TableCell>{adversary.motivation}</TableCell>
                    <TableCell>
                      <Badge variant="outline" className={`capitalize ${getSophisticationColor(adversary.sophistication)}`}>
                        {adversary.sophistication}
                      </Badge>
                    </TableCell>
                    <TableCell>
                      <Badge 
                        variant={adversary.threatLevel === 'critical' ? 'destructive' : 'secondary'}
                        className="capitalize"
                      >
                        {adversary.threatLevel}
                      </Badge>
                    </TableCell>
                    <TableCell>{adversary.activeSince}</TableCell>
                    <TableCell>
                      <Button 
                        size="sm" 
                        variant="outline"
                        onClick={() => setSelectedAdversary(adversary.id)}
                      >
                        <Play className="w-3 h-3 mr-1" />
                        Simulate
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}

      {/* Capabilities Matrix */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base flex items-center gap-2">
            <Grid3X3 className="w-4 h-4" />
            Capability Matrix
          </CardTitle>
          <CardDescription>Comparison of adversary technical capabilities</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b">
                  <th className="text-left p-2 font-medium">Capability</th>
                  {mockAdversaries.map(a => (
                    <th key={a.id} className="text-center p-2 font-medium" style={{ color: a.color }}>
                      {a.name}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {['Spear Phishing', 'Zero-Days', 'Custom Malware', 'Ransomware', 'Supply Chain', 'Living-off-Land', 'Cloud Attacks', 'Social Engineering'].map(capability => (
                  <tr key={capability} className="border-b last:border-0">
                    <td className="p-2 text-muted-foreground">{capability}</td>
                    {mockAdversaries.map(adversary => {
                      const hasCapability = adversary.capabilities.some(c => 
                        c.toLowerCase().includes(capability.toLowerCase().split(' ')[0]) ||
                        capability.toLowerCase().includes(c.toLowerCase().split(' ')[0])
                      ) || (
                        capability === 'Zero-Days' && adversary.capabilities.includes('Zero-Day Exploits') ||
                        capability === 'Ransomware' && (adversary.capabilities.includes('Ransomware') || adversary.capabilities.includes('Ransomware-as-a-Service')) ||
                        capability === 'Social Engineering' && (adversary.capabilities.includes('Social Engineering') || adversary.capabilities.includes('Credential Harvesting'))
                      );
                      return (
                        <td key={adversary.id} className="text-center p-2">
                          {hasCapability ? (
                            <CheckCircle2 className="w-4 h-4 mx-auto text-green-500" />
                          ) : (
                            <XIcon className="w-4 h-4 mx-auto text-gray-300" />
                          )}
                        </td>
                      );
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}

// MITRE ATT&CK Coverage Tab Content
function MitreCoverageTab() {
  const [selectedTactic, setSelectedTactic] = useState<MitreTactic | null>(null);
  const [sortBy, setSortBy] = useState<'name' | 'coverage' | 'techniques'>('coverage');

  const sortedTactics = [...mockMitreTactics].sort((a, b) => {
    switch (sortBy) {
      case 'coverage': return b.coverage - a.coverage;
      case 'techniques': return b.techniques - a.techniques;
      default: return a.name.localeCompare(b.name);
    }
  });

  const averageCoverage = Math.round(
    mockMitreTactics.reduce((sum, t) => sum + t.coverage, 0) / mockMitreTactics.length
  );

  const totalTechniques = mockMitreTactics.reduce((sum, t) => sum + t.techniques, 0);
  const totalSimulated = mockMitreTactics.reduce((sum, t) => sum + t.simulated, 0);
  const totalDetected = mockMitreTactics.reduce((sum, t) => sum + t.detected, 0);
  const totalBypassed = mockMitreTactics.reduce((sum, t) => sum + t.bypassed, 0);

  return (
    <div className="space-y-6">
      {/* Summary Cards */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
        <Card>
          <CardContent className="p-4 text-center">
            <MapPin className="w-8 h-8 mx-auto mb-2 text-primary" />
            <p className="text-2xl font-bold">{mockMitreTactics.length}</p>
            <p className="text-xs text-muted-foreground">Tactics Covered</p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4 text-center">
            <Target className="w-8 h-8 mx-auto mb-2 text-blue-500" />
            <p className="text-2xl font-bold">{totalTechniques}</p>
            <p className="text-xs text-muted-foreground">Total Techniques</p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4 text-center">
            <Flame className="w-8 h-8 mx-auto mb-2 text-orange-500" />
            <p className="text-2xl font-bold">{totalSimulated}</p>
            <p className="text-xs text-muted-foreground">Simulated</p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4 text-center">
            <Snowflake className="w-8 h-8 mx-auto mb-2 text-cyan-500" />
            <p className="text-2xl font-bold">{totalDetected}</p>
            <p className="text-xs text-muted-foreground">Detected</p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4 text-center">
            <Skull className="w-8 h-8 mx-auto mb-2 text-red-500" />
            <p className="text-2xl font-bold">{totalBypassed}</p>
            <p className="text-xs text-muted-foreground">Bypassed</p>
          </CardContent>
        </Card>
      </div>

      {/* Coverage Heatmap */}
      <Card>
        <CardHeader>
          <div className="flex items-center justify-between">
            <div>
              <CardTitle className="text-base flex items-center gap-2">
                <Flame className="w-5 h-5" />
                MITRE ATT&CK Coverage Heatmap
              </CardTitle>
              <CardDescription>
                Average Coverage: <span className="font-bold text-primary">{averageCoverage}%</span>
              </CardDescription>
            </div>
            <Select value={sortBy} onValueChange={(v) => setSortBy(v as typeof sortBy)}>
              <SelectTrigger className="w-[140px]">
                <SelectValue placeholder="Sort by" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="coverage">Coverage %</SelectItem>
                <SelectItem value="techniques">Techniques</SelectItem>
                <SelectItem value="name">Name</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </CardHeader>
        <CardContent>
          {/* Heatmap Grid */}
          <div className="grid grid-cols-7 gap-4 p-4 bg-muted/30 rounded-lg">
            {sortedTactics.map((tactic) => (
              <HeatmapCell key={tactic.id} tactic={tactic} />
            ))}
          </div>

          {/* Legend */}
          <div className="flex items-center justify-center gap-4 mt-4 pt-4 border-t">
            <span className="text-sm text-muted-foreground">Coverage:</span>
            {[0, 25, 50, 75, 100].map(val => (
              <div key={val} className="flex items-center gap-1">
                <div className={`w-4 h-4 rounded ${getCoverageColor(val)}`} style={{ opacity: 0.6 + val / 250 }} />
                <span className="text-xs text-muted-foreground">{val}%</span>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      {/* Detailed Tactics Table */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">Tactic Details</CardTitle>
          <CardDescription>Detailed breakdown of each MITRE ATT&CK tactic coverage</CardDescription>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Tactic ID</TableHead>
                <TableHead>Name</TableHead>
                <TableHead className="text-center">Techniques</TableHead>
                <TableHead className="text-center">Coverage</TableHead>
                <TableHead className="text-center">Simulated</TableHead>
                <TableHead className="text-center">Detected</TableHead>
                <TableHead className="text-center">Bypassed</TableHead>
                <TableHead>Progress</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {sortedTactics.map((tactic) => (
                <TableRow 
                  key={tactic.id} 
                  className="cursor-pointer hover:bg-accent/50"
                  onClick={() => setSelectedTactic(selectedTactic?.id === tactic.id ? null : tactic)}
                >
                  <TableCell className="font-mono text-xs">{tactic.id}</TableCell>
                  <TableCell>
                    <div className="flex items-center gap-2">
                      <span className="font-medium">{tactic.name}</span>
                      <Badge variant="outline" className="text-xs hidden sm:inline-flex">
                        {tactic.shortName}
                      </Badge>
                    </div>
                  </TableCell>
                  <TableCell className="text-center">{tactic.techniques}</TableCell>
                  <TableCell className="text-center">
                    <span className={`font-bold ${
                      tactic.coverage >= 80 ? 'text-green-600' :
                      tactic.coverage >= 60 ? 'text-yellow-600' :
                      tactic.coverage >= 40 ? 'text-orange-600' : 'text-red-600'
                    }`}>
                      {tactic.coverage}%
                    </span>
                  </TableCell>
                  <TableCell className="text-center">{tactic.simulated}</TableCell>
                  <TableCell className="text-center text-green-600">{tactic.detected}</TableCell>
                  <TableCell className="text-center text-red-600">{tactic.bypassed}</TableCell>
                  <TableCell className="w-32">
                    <Progress value={tactic.coverage} className="h-2" />
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      {/* Selected Tactic Detail */}
      {selectedTactic && (
        <Card className="border-primary">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Target className="w-5 h-5 text-primary" />
              {selectedTactic.name} ({selectedTactic.id})
            </CardTitle>
            <CardDescription>Detailed view of tactic coverage and simulation results</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
              <div className="p-4 rounded-lg bg-muted/50 text-center">
                <p className="text-3xl font-bold">{selectedTactic.techniques}</p>
                <p className="text-sm text-muted-foreground">Total Techniques</p>
              </div>
              <div className="p-4 rounded-lg bg-muted/50 text-center">
                <p className="text-3xl font-bold text-primary">{selectedTactic.coverage}%</p>
                <p className="text-sm text-muted-foreground">Coverage</p>
              </div>
              <div className="p-4 rounded-lg bg-green-50 dark:bg-green-950/30 text-center">
                <p className="text-3xl font-bold text-green-600">{selectedTactic.detected}</p>
                <p className="text-sm text-muted-foreground">Successfully Detected</p>
              </div>
              <div className="p-4 rounded-lg bg-red-50 dark:bg-red-950/30 text-center">
                <p className="text-3xl font-bold text-red-600">{selectedTactic.bypassed}</p>
                <p className="text-sm text-muted-foreground">Bypassed Controls</p>
              </div>
            </div>

            {/* Related Scenarios */}
            <div>
              <h4 className="font-medium mb-2">Related Scenarios</h4>
              <div className="flex flex-wrap gap-2">
                {mockScenarios
                  .filter(s => s.tactic === selectedTactic.name)
                  .map(s => (
                    <Badge key={s.id} variant="secondary" className="py-1.5 px-3">
                      {s.name}
                    </Badge>
                  ))
                }
                {mockScenarios.filter(s => s.tactic === selectedTactic.name).length === 0 && (
                  <p className="text-sm text-muted-foreground">No direct scenarios mapped to this tactic.</p>
                )}
              </div>
            </div>

            <Button variant="outline" onClick={() => setSelectedTactic(null)}>
              Close Detail View
            </Button>
          </CardContent>
        </Card>
      )}
    </div>
  );
}

// ============================================================================
// MAIN COMPONENT
// ============================================================================

export function BasDashboard() {
  const [activeTab, setActiveTab] = useState('overview');

  return (
    <div className="min-h-screen bg-background p-4 md:p-6">
      {/* Header */}
      <div className="mb-6">
        <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
          <div>
            <h1 className="text-2xl md:text-3xl font-bold flex items-center gap-3">
              <div className="flex items-center gap-2">
                <Swords className="w-8 h-8 text-primary" />
                <span>Breach & Attack Simulation</span>
              </div>
            </h1>
            <p className="text-muted-foreground mt-1">
              Continuous security validation through adversarial emulation and attack path analysis
            </p>
          </div>
          <div className="flex items-center gap-2">
            <Button variant="outline">
              <Download className="w-4 h-4 mr-2" />
              Export Report
            </Button>
            <Button variant="outline">
              <Settings className="w-4 h-4 mr-2" />
              Settings
            </Button>
            <Button>
              <Play className="w-4 h-4 mr-2" />
              New Simulation
            </Button>
          </div>
        </div>
      </div>

      {/* Status Banner */}
      <div className="mb-6 p-4 rounded-lg bg-gradient-to-r from-blue-50 to-indigo-50 dark:from-blue-950/30 dark:to-indigo-950/30 border border-blue-200 dark:border-blue-800">
        <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-blue-500 text-white">
              <Shield className="w-5 h-5" />
            </div>
            <div>
              <p className="font-medium">Security Posture: Moderate Risk</p>
              <p className="text-sm text-muted-foreground">
                Last assessment: {new Date().toLocaleDateString()} • Next scheduled: Tomorrow 02:00 UTC
              </p>
            </div>
          </div>
          <div className="flex items-center gap-4">
            <div className="flex items-center gap-2">
              <div className="w-3 h-3 rounded-full bg-green-500 animate-pulse" />
              <span className="text-sm">System Active</span>
            </div>
            <div className="flex items-center gap-2">
              <Activity className="w-4 h-4 text-muted-foreground" />
              <span className="text-sm">3 simulations running</span>
            </div>
          </div>
        </div>
      </div>

      {/* Main Tabs */}
      <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-6">
        <TabsList className="grid w-full grid-cols-5 lg:w-auto lg:inline-grid">
          <TabsTrigger value="overview" className="gap-2">
            <Gauge className="w-4 h-4" />
            <span className="hidden sm:inline">Overview</span>
          </TabsTrigger>
          <TabsTrigger value="scenarios" className="gap-2">
            <Target className="w-4 h-4" />
            <span className="hidden sm:inline">Scenarios</span>
          </TabsTrigger>
          <TabsTrigger value="execution" className="gap-2">
            <Terminal className="w-4 h-4" />
            <span className="hidden sm:inline">Execution</span>
          </TabsTrigger>
          <TabsTrigger value="adversaries" className="gap-2">
            <Skull className="w-4 h-4" />
            <span className="hidden sm:inline">Adversaries</span>
          </TabsTrigger>
          <TabsTrigger value="mitre" className="gap-2">
            <Grid3X3 className="w-4 h-4" />
            <span className="hidden sm:inline">MITRE ATT&CK</span>
          </TabsTrigger>
        </TabsList>

        {/* Tab Contents */}
        <TabsContent value="overview">
          <OverviewTab />
        </TabsContent>

        <TabsContent value="scenarios">
          <ScenariosTab />
        </TabsContent>

        <TabsContent value="execution">
          <ExecutionTab />
        </TabsContent>

        <TabsContent value="adversaries">
          <AdversaryProfilesTab />
        </TabsContent>

        <TabsContent value="mitre">
          <MitreCoverageTab />
        </TabsContent>
      </Tabs>

      {/* Footer Stats Bar */}
      <div className="mt-8 p-4 rounded-lg border bg-card">
        <div className="flex flex-col md:flex-row items-center justify-between gap-4">
          <div className="flex items-center gap-6 text-sm text-muted-foreground">
            <div className="flex items-center gap-2">
              <Database className="w-4 h-4" />
              <span>v2.4.1</span>
            </div>
            <div className="flex items-center gap-2">
              <RefreshCw className="w-4 h-4" />
              <span>Last sync: Just now</span>
            </div>
            <div className="flex items-center gap-2">
              <Users className="w-4 h-4" />
              <span>847 total runs</span>
            </div>
          </div>
          <div className="flex items-center gap-4">
            <div className="flex items-center gap-2">
              <div className="w-3 h-3 rounded-full bg-red-500" />
              <span className="text-xs">Red Team</span>
            </div>
            <div className="flex items-center gap-2">
              <div className="w-3 h-3 rounded-full bg-blue-500" />
              <span className="text-xs">Blue Team</span>
            </div>
            <Separator orientation="vertical" className="h-4" />
            <span className="text-xs text-muted-foreground">
              © BAS Platform • Enterprise Security Suite
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}

export default BasDashboard;
