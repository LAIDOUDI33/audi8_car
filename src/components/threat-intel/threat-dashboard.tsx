'use client';

/**
 * Threat Intelligence Dashboard Component
 * 
 * Comprehensive threat intelligence workspace for SOC analysts
 * Features:
 * - Multi-source threat feed integration (CISA KEV, EPSS, NIST NVD, Vendor advisories)
 * - IOC Management (IPs, domains, hashes, URLs)
 * - Threat Analytics & Timeline
 * - Asset-Threat Correlation Engine
 * - Threat Actor Profiles & Campaign Tracking
 */

import React, { useState, useEffect, useMemo, useCallback } from 'react';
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
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/tooltip';
import {
  Radar,
  Shield,
  AlertTriangle,
  AlertCircle,
  Globe,
  Eye,
  Search,
  Filter,
  Download,
  RefreshCw,
  Clock,
  Target,
  User,
  Users,
  Activity,
  TrendingUp,
  TrendingDown,
  Minus,
  Lock,
  Unlock,
  Fingerprint,
  FileText,
  Link2,
  Server,
  Database,
  Zap,
  Radio,
  Ban,
  CheckCircle2,
  XCircle,
  ChevronRight,
  ExternalLink,
  Calendar,
  MapPin,
  Cpu,
  HardDrive,
  Wifi,
  MoreVertical,
  Plus,
  Trash2,
  Copy,
  ChevronDown,
  ChevronUp,
  ArrowUpRight,
  ArrowDownRight,
  Bug,
  Sword,
  Skull,
  Ghost,
  Crown,
  UserX,
  Webhook,
  Bell,
  BellRing,
} from 'lucide-react';

// Import CVE Intel Card
import { CVEIntelCard, CVEDetail as CVEDetailType } from './cve-intel-card';

// ============================================================================
// Types & Interfaces
// ============================================================================

export interface ThreatFeed {
  id: string;
  source: 'CISA_KEV' | 'EPSS' | 'NIST_NVD' | 'VENDOR' | 'INDUSTRY';
  sourceName: string;
  title: string;
  description: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  cveId?: string;
  cvssScore?: number;
  epssScore?: number;
  isKEV: boolean;
  publishedAt: string;
  updatedAt: string;
  tags: string[];
  iocCount: number;
}

export interface IOC {
  id: string;
  type: 'ip' | 'domain' | 'hash' | 'url' | 'email' | 'mutex' | 'registry';
  value: string;
  threatLevel: 'critical' | 'high' | 'medium' | 'low';
  confidence: number; // 0-100
  source: string;
  description: string;
  firstSeen: string;
  lastSeen: string;
  tags: string[];
  tlp: 'WHITE' | 'GREEN' | 'AMBER' | 'RED';
  status: 'active' | 'expired' | 'false_positive' | 'under_review';
  relatedCVEs: string[];
  relatedActors: string[];
}

export interface ThreatActor {
  id: string;
  name: string;
  alias: string[];
  country: string;
  motivation: 'espionage' | 'financial' | 'destructive' | 'hacktivism' | 'unknown';
  sophistication: 'advanced' | 'expert' | 'intermediate' | 'novice';
  primarySectors: string[];
  techniques: string[]; // MITRE ATT&CK technique IDs
  active: boolean;
  lastActivity: string;
  description: string;
  associatedCampaigns: string[];
  iocCount: number;
}

export interface Campaign {
  id: string;
  name: string;
  actorId: string;
  actorName: string;
  startDate: string;
  endDate?: string;
  status: 'active' | 'dormant' | 'concluded' | 'emerging';
  targetSectors: string[];
  targetRegions: string[];
  description: string;
  tactics: string[];
  iocs: string[];
  milestones: CampaignMilestone[];
}

export interface CampaignMilestone {
  date: string;
  title: string;
  description: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
}

export interface ThreatAlert {
  id: string;
  type: 'new_threat' | 'ioc_match' | 'kev_update' | 'actor_activity' | 'campaign_emerging' | 'zero_day';
  title: string;
  description: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  timestamp: string;
  read: boolean;
  actionable: boolean;
  relatedAssetId?: string;
  relatedCVE?: string;
  relatedIOC?: string;
}

export interface CorrelatedThreat {
  assetName: string;
  assetType: string;
  assetIp: string;
  matchedCVE: string;
  severity: string;
  riskScore: number;
  epssProbability: number;
  isExploited: boolean;
  recommendation: string;
}

// ============================================================================
// Mock Data Generators
// ============================================================================

const generateMockFeeds = (): ThreatFeed[] => [
  {
    id: 'feed-001',
    source: 'CISA_KEV',
    sourceName: 'CISA Known Exploited Vulnerabilities',
    title: 'Panic Zero-Day in macOS/iOS - Active Exploitation Detected',
    description: 'A critical vulnerability in Apple CoreGraphics allows remote code execution. CISA has confirmed active exploitation in the wild.',
    severity: 'critical',
    cveId: 'CVE-2024-23222',
    cvssScore: 9.8,
    epssScore: 0.95432,
    isKEV: true,
    publishedAt: '2024-02-15T10:00:00Z',
    updatedAt: '2024-02-16T08:30:00Z',
    tags: ['zero-day', 'rce', 'apple', 'macos', 'ios'],
    iocCount: 47,
  },
  {
    id: 'feed-002',
    source: 'EPSS',
    sourceName: 'Exploit Prediction Scoring System',
    title: 'Ivanti EPMM Critical RCE Vulnerability',
    description: 'Authentication bypass leading to remote code execution in Ivanti Endpoint Manager Mobile.',
    severity: 'critical',
    cveId: 'CVE-2024-21887',
    cvssScore: 9.8,
    epssScore: 0.89123,
    isKEV: true,
    publishedAt: '2024-01-23T14:00:00Z',
    updatedAt: '2024-02-01T09:15:00Z',
    tags: ['rce', 'ivanti', 'mobile', 'auth-bypass'],
    iocCount: 23,
  },
  {
    id: 'feed-003',
    source: 'NIST_NVD',
    sourceName: 'National Vulnerability Database',
    title: 'Progress OpenEdge Authentication Bypass',
    description: 'Critical authentication bypass vulnerability in Progress OpenEdge allowing unauthorized access to databases.',
    severity: 'critical',
    cveId: 'CVE-2024-2362',
    cvssScore: 9.8,
    epssScore: 0.76543,
    isKEV: false,
    publishedAt: '2024-02-08T12:00:00Z',
    updatedAt: '2024-02-10T16:45:00Z',
    tags: ['auth-bypass', 'database', 'progress'],
    iocCount: 12,
  },
  {
    id: 'feed-004',
    source: 'VENDOR',
    sourceName: 'Microsoft Security Response Center',
    title: 'Windows SmartScreen Security Feature Bypass',
    description: 'Security feature bypass in Windows SmartScreen could allow malicious files to be executed without warnings.',
    severity: 'high',
    cveId: 'CVE-2024-21412',
    cvssScore: 8.8,
    epssScore: 0.67891,
    isKEV: true,
    publishedAt: '2024-02-13T18:00:00Z',
    updatedAt: '2024-02-14T11:20:00Z',
    tags: ['windows', 'smart-screen', 'bypass', 'microsoft'],
    iocCount: 34,
  },
  {
    id: 'feed-005',
    source: 'INDUSTRY',
    sourceName: 'Healthcare ISAC',
    title: 'Healthcare Sector Targeted by Ransomware Campaign',
    description: 'New ransomware variant specifically targeting healthcare systems with double-extortion tactics.',
    severity: 'critical',
    cveId: undefined,
    cvssScore: undefined,
    epssScore: undefined,
    isKEV: false,
    publishedAt: '2024-02-17T06:00:00Z',
    updatedAt: '2024-02-17T08:00:00Z',
    tags: ['ransomware', 'healthcare', 'double-extortion', 'sector-specific'],
    iocCount: 156,
  },
  {
    id: 'feed-006',
    source: 'CISA_KEV',
    sourceName: 'CISA Known Exploited Vulnerabilities',
    title: 'XZ Utils Backdoor Supply Chain Attack',
    description: 'Sophisticated supply chain attack discovered in XZ utils compression library affecting Linux distributions.',
    severity: 'critical',
    cveId: 'CVE-2024-3094',
    cvssScore: 10.0,
    epssScore: 0.98765,
    isKEV: true,
    publishedAt: '2024-03-29T14:00:00Z',
    updatedAt: '2024-03-30T10:00:00Z',
    tags: ['supply-chain', 'backdoor', 'linux', 'xz-utils', 'critical'],
    iocCount: 89,
  },
  {
    id: 'feed-007',
    source: 'EPSS',
    sourceName: 'Exploit Prediction Scoring System',
    title: 'Apache ActiveMQ RCE Vulnerability',
    description: 'Remote code execution via improper deserialization in Apache ActiveMQ message broker.',
    severity: 'critical',
    cveId: 'CVE-2023-46604',
    cvssScore: 10.0,
    epssScore: 0.94321,
    isKEV: true,
    publishedAt: '2023-10-26T10:00:00Z',
    updatedAt: '2024-01-15T14:30:00Z',
    tags: ['rce', 'apache', 'messaging', 'deserialization'],
    iocCount: 67,
  },
  {
    id: 'feed-008',
    source: 'NIST_NVD',
    sourceName: 'National Vulnerability Database',
    title: 'Citrix NetScaler Gateway Information Disclosure',
    description: 'Sensitive information disclosure in Citrix ADC and Gateway devices.',
    severity: 'high',
    cveId: 'CVE-2023-4966',
    cvssScore: 9.4,
    epssScore: 0.82345,
    isKEV: true,
    publishedAt: '2023-10-10T08:00:00Z',
    updatedAt: '2024-02-05T16:00:00Z',
    tags: ['info-disclosure', 'citrix', 'gateway', 'session-hijack'],
    iocCount: 41,
  },
];

const generateMockIOCs = (): IOC[] => [
  {
    id: 'ioc-001',
    type: 'ip',
    value: '185.220.101[.]44',
    threatLevel: 'critical',
    confidence: 95,
    source: 'Abuse.ch Feodo Tracker',
    description: 'Known Cobalt Strike C2 server - APT29 infrastructure',
    firstSeen: '2023-11-15T00:00:00Z',
    lastSeen: '2024-02-17T12:00:00Z',
    tags: ['apt29', 'cobalt-strike', 'c2', 'russia'],
    tlp: 'WHITE',
    status: 'active',
    relatedCVEs: [],
    relatedActors: ['APT29', 'Cozy Bear'],
  },
  {
    id: 'ioc-002',
    type: 'domain',
    value: 'update-windows-security[.]com',
    threatLevel: 'critical',
    confidence: 92,
    source: 'Internal Analysis',
    description: 'Typosquatting domain targeting Windows users for malware distribution',
    firstSeen: '2024-01-20T00:00:00Z',
    lastSeen: '2024-02-16T08:00:00Z',
    tags: ['typosquatting', 'malware', 'phishing', 'social-engineering'],
    tlp: 'AMBER',
    status: 'active',
    relatedCVEs: [],
    relatedActors: ['Unknown'],
  },
  {
    id: 'ioc-003',
    type: 'hash',
    value: 'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2',
    threatLevel: 'high',
    confidence: 88,
    source: 'VirusTotal',
    description: 'LockBit 3.0 ransomware payload SHA-256 hash',
    firstSeen: '2024-02-01T00:00:00Z',
    lastSeen: '2024-02-15T18:00:00Z',
    tags: ['ransomware', 'lockbit', 'payload', 'encryptor'],
    tlp: 'WHITE',
    status: 'active',
    relatedCVEs: [],
    relatedActors: ['LockBit'],
  },
  {
    id: 'ioc-004',
    type: 'url',
    value: 'hxxp://cdn.update-server[.]net/payload.exe',
    threatLevel: 'high',
    confidence: 85,
    source: 'URLhaus',
    description: 'Malicious download URL distributing RedLine stealer',
    firstSeen: '2024-02-10T00:00:00Z',
    lastSeen: '2024-02-17T06:00:00Z',
    tags: ['malware', 'stealer', 'redline', 'dropper'],
    tlp: 'WHITE',
    status: 'active',
    relatedCVEs: [],
    relatedActors: ['Unknown'],
  },
  {
    id: 'ioc-005',
    type: 'ip',
    value: '45.33.32[.]156',
    threatLevel: 'medium',
    confidence: 75,
    source: 'Spamhaus',
    description: 'Compromised server used for scanning activity',
    firstSeen: '2024-01-05T00:00:00Z',
    lastSeen: '2024-02-14T22:00:00Z',
    tags: ['scanner', 'compromised', 'reconnaissance'],
    tlp: 'GREEN',
    status: 'active',
    relatedCVEs: [],
    relatedActors: [],
  },
  {
    id: 'ioc-006',
    type: 'hash',
    value: 'f9e8d7c6b5a4[...]truncated',
    threatLevel: 'critical',
    confidence: 99,
    source: 'ESET Research',
    description: 'Lazarus Group AppleJeus malware variant',
    firstSeen: '2023-12-01T00:00:00Z',
    lastSeen: '2024-02-12T10:00:00Z',
    tags: ['lazarus', 'north-korea', 'applejeus', 'cryptocurrency'],
    tlp: 'AMBER',
    status: 'active',
    relatedCVEs: [],
    relatedActors: ['Lazarus', 'APT38'],
  },
  {
    id: 'ioc-007',
    type: 'domain',
    value: 'api.microsoft-verify[.]online',
    threatLevel: 'high',
    confidence: 90,
    source: 'PhishTank',
    description: 'Credential harvesting domain impersonating Microsoft',
    firstSeen: '2024-02-05T00:00:00Z',
    lastSeen: '2024-02-17T14:00:00Z',
    tags: ['phishing', 'credential-theft', 'o365', 'impersonation'],
    tlp: 'WHITE',
    status: 'active',
    relatedCVEs: [],
    relatedActors: ['Unknown'],
  },
  {
    id: 'ioc-008',
    type: 'email',
    value: 'security-alert@micros0ft-support[.]com',
    threatLevel: 'medium',
    confidence: 70,
    source: 'Internal Analysis',
    description: 'Lookalike email address used in phishing campaigns',
    firstSeen: '2024-02-12T00:00:00Z',
    lastSeen: '2024-02-16T09:00:00Z',
    tags: ['phishing', 'bec', 'lookalike', 'email'],
    tlp: 'GREEN',
    status: 'under_review',
    relatedCVEs: [],
    relatedActors: [],
  },
];

const generateMockActors = (): ThreatActor[] => [
  {
    id: 'actor-001',
    name: 'APT29 (Cozy Bear)',
    alias: ['Cozy Bear', 'The Dukes', ' Midnight Blizzard'],
    country: 'Russia',
    motivation: 'espionage',
    sophistication: 'advanced',
    primarySectors: ['Government', 'Defense', 'Think Tanks', 'Diplomatic'],
    techniques: ['T1566', 'T1204', 'T1059', 'T1086', 'T1027', 'T1071'],
    active: true,
    lastActivity: '2024-02-15T00:00:00Z',
    description: 'Russian state-sponsored threat group specializing in sophisticated spear-phishing campaigns and supply chain attacks. Associated with SolarWinds compromise and recent Microsoft breach.',
    associatedCampaigns: ['camp-001', 'camp-003'],
    iocCount: 234,
  },
  {
    id: 'actor-002',
    name: 'LockBit Ransomware Group',
    alias: ['LockBit 2.0', 'LockBit 3.0', 'LockBit Black'],
    country: 'Russia/CIS (attributed)',
    motivation: 'financial',
    sophistication: 'expert',
    primarySectors: ['Healthcare', 'Finance', 'Manufacturing', 'Critical Infrastructure'],
    techniques: ['T1486', 'T1490', 'T1048', 'T1021', 'T1078'],
    active: true,
    lastActivity: '2024-02-17T00:00:00Z',
    description: 'Ransomware-as-a-Service (RaaS) operation. Most prolific ransomware group in 2023-2024. Uses double extortion tactics with data leak site.',
    associatedCampaigns: ['camp-002'],
    iocCount: 567,
  },
  {
    id: 'actor-003',
    name: 'Lazarus Group',
    alias: ['Hidden Cobra', 'Appleworm', 'Zinc', 'Diamond Sleet'],
    country: 'North Korea',
    motivation: 'financial',
    sophistication: 'advanced',
    primarySectors: ['Financial Services', 'Cryptocurrency', 'Defense', 'Healthcare'],
    techniques: ['T1059', 'T1086', 'T1071', 'T1003', 'T1119'],
    active: true,
    lastActivity: '2024-02-14T00:00:00Z',
    description: 'North Korean state-sponsored group focused on cryptocurrency theft and financial gain to fund regime operations. Developed custom malware families including AppleJeus and DreamJob.',
    associatedCampaigns: ['camp-004'],
    iocCount: 445,
  },
  {
    id: 'actor-004',
    name: 'Scattered Spider',
    alias: ['0ktapus', 'UNC3944', 'Star Fraud'],
    country: 'International (English-speaking)',
    motivation: 'financial',
    sophistication: 'intermediate',
    primarySectors: ['Telecommunications', 'Technology', 'Hospitality', 'BPO'],
    techniques: ['T1566', 'T1078', 'T1119', 'T1534', 'T1589'],
    active: true,
    lastActivity: '2024-02-16T00:00:00Z',
    description: 'Financially motivated group using social engineering and SIM swapping. Notable for high-profile telecom breaches. Young, English-speaking operators.',
    associatedCampaigns: ['camp-005'],
    iocCount: 123,
  },
  {
    id: 'actor-005',
    name: 'Sandworm Team',
    alias: ['Electrum', 'Iron Viking', 'Voodoo Bear', 'UNC2589'],
    country: 'Russia',
    motivation: 'destructive',
    sophistication: 'advanced',
    primarySectors: ['Energy', 'Transportation', 'Government (Ukraine)', 'Critical Infrastructure'],
    techniques: ['T1486', 'T1489', 'T1059', 'T1027', 'T1048'],
    active: true,
    lastActivity: '2024-02-13T00:00:00Z',
    description: 'Russian GRU Unit 74455. Responsible for destructive attacks including NotPetya, Ukrainian power grid attacks, and various wiper malware deployments against Ukraine infrastructure.',
    associatedCampaigns: ['camp-006'],
    iocCount: 389,
  },
];

const generateMockCampaigns = (): Campaign[] => [
  {
    id: 'camp-001',
    name: 'Diplomatic Spear-Phishing Wave',
    actorId: 'actor-001',
    actorName: 'APT29 (Cozy Bear)',
    startDate: '2024-01-15T00:00:00Z',
    endDate: undefined,
    status: 'active',
    targetSectors: ['Government', 'Think Tanks', 'NGOs'],
    targetRegions: ['NATO countries', 'Eastern Europe'],
    description: 'Ongoing campaign targeting diplomatic organizations with embassy-themed lures. Uses HTML smuggling and legitimate service abuse.',
    tactics: ['Initial Access: Spear Phishing', 'Execution: HTML Smuggling', 'Persistence: Scheduled Tasks'],
    iocs: ['ioc-001'],
    milestones: [
      { date: '2024-01-15', title: 'Campaign Start', description: 'Initial phishing emails detected', severity: 'high' },
      { date: '2024-01-28', title: 'Infrastructure Update', description: 'New C2 domains registered', severity: 'medium' },
      { date: '2024-02-10', title: 'Target Expansion', description: 'Expanded to NATO defense contractors', severity: 'critical' },
    ],
  },
  {
    id: 'camp-002',
    name: 'Healthcare Ransomware Surge',
    actorId: 'actor-002',
    actorName: 'LockBit',
    startDate: '2024-02-01T00:00:00Z',
    endDate: undefined,
    status: 'active',
    targetSectors: ['Healthcare', 'Pharmaceuticals', 'Biotech'],
    targetRegions: ['North America', 'Europe', 'APAC'],
    description: 'Intensified targeting of healthcare organizations. LockBit has declared healthcare off-limits but affiliates continue attacks.',
    tactics: ['Initial Access: Exploitation', 'Execution: Ransomware', 'Impact: Data Exfiltration + Encryption'],
    iocs: ['ioc-003'],
    milestones: [
      { date: '2024-02-01', title: 'Surge Begins', description: '3x increase in healthcare targeting', severity: 'critical' },
      { date: '2024-02-08', title: 'Major Incident', description: 'Regional hospital system compromised', severity: 'critical' },
    ],
  },
  {
    id: 'camp-003',
    name: 'Supply Chain Reconnaissance',
    actorId: 'actor-001',
    actorName: 'APT29 (Cozy Bear)',
    startDate: '2023-12-01T00:00:00Z',
    endDate: undefined,
    status: 'active',
    targetSectors: ['Software', 'IT Services', 'Cloud Providers'],
    targetRegions: ['Global'],
    description: 'Long-term reconnaissance of software supply chains. Potential preparation for major supply chain attack similar to SolarWinds.',
    tactics: ['Reconnaissance: Passive DNS', 'Resource Development: Capabilities Acquisition', 'Initial Access: Trusted Relationship'],
    iocs: [],
    milestones: [
      { date: '2023-12-01', title: 'Reconnaissance Started', description: 'Increased scanning of build systems', severity: 'medium' },
      { date: '2024-01-15', title: 'Vendor Targeting', description: 'Specific vendors being researched', severity: 'high' },
    ],
  },
  {
    id: 'camp-004',
    name: 'Cryptocurrency Heist Operations',
    actorId: 'actor-003',
    actorName: 'Lazarus Group',
    startDate: '2024-01-01T00:00:00Z',
    endDate: undefined,
    status: 'active',
    targetSectors: ['Financial Services', 'Cryptocurrency', 'Web3/DeFi'],
    targetRegions: ['Global (remote operations)'],
    description: 'Multi-pronged operation targeting crypto exchanges, DeFi protocols, and individual wallets using social engineering and supply chain attacks.',
    tactics: ['Initial Access: Social Engineering', 'Execution: Malicious Code', 'Collection: Crypto Wallet Access'],
    iocs: ['ioc-006'],
    milestones: [
      { date: '2024-01-10', title: 'DeFi Protocol Compromised', description: '$80M stolen via private key compromise', severity: 'critical' },
      { date: '2024-02-05', title: 'New Lure Documents', description: 'Fake job offers targeting blockchain developers', severity: 'high' },
    ],
  },
];

const generateMockAlerts = (): ThreatAlert[] => [
  {
    id: 'alert-001',
    type: 'zero_day',
    title: 'CRITICAL: XZ Utils Backdoor (CVE-2024-3094)',
    description: 'Supply chain backdoor detected in XZ Utils liblzma. Immediate patching required for affected Linux distributions.',
    severity: 'critical',
    timestamp: '2024-03-29T18:30:00Z',
    read: false,
    actionable: true,
    relatedCVE: 'CVE-2024-3094',
  },
  {
    id: 'alert-002',
    type: 'kev_update',
    title: 'CISA KEV Update: New Deadline Added',
    description: 'CISA has added new remediation deadlines for actively exploited vulnerabilities. Review affected assets immediately.',
    severity: 'high',
    timestamp: '2024-02-17T14:00:00Z',
    read: false,
    actionable: true,
  },
  {
    id: 'alert-003',
    type: 'ioc_match',
    title: 'IOC Match: Malicious IP Detected',
    description: 'Known malicious IP (185.220.101[.]44) was observed communicating with internal asset WEB-SERVER-PROD-01.',
    severity: 'critical',
    timestamp: '2024-02-17T12:35:00Z',
    read: false,
    actionable: true,
    relatedAssetId: 'WEB-SERVER-PROD-01',
    relatedIOC: 'ioc-001',
  },
  {
    id: 'alert-004',
    type: 'actor_activity',
    title: 'APT29 Activity Spike Detected',
    description: 'Increased reconnaissance activity attributed to APT29 targeting your sector. Review latest IOCs.',
    severity: 'high',
    timestamp: '2024-02-17T10:15:00Z',
    read: true,
    actionable: true,
  },
  {
    id: 'alert-005',
    type: 'campaign_emerging',
    title: 'NEW CAMPAIGN: Healthcare Ransomware Surge',
    description: 'LockBit affiliates intensifying attacks on healthcare sector. Ensure backups are isolated and EDR rules updated.',
    severity: 'critical',
    timestamp: '2024-02-16T22:00:00Z',
    read: false,
    actionable: true,
  },
  {
    id: 'alert-006',
    type: 'new_threat',
    title: 'New High-Risk CVE: Ivanti EPMM (CVE-2024-21887)',
    description: 'Critical auth bypass in Ivanti EPMM now has known exploitation. EPSS score elevated to 89%.',
    severity: 'high',
    timestamp: '2024-02-16T16:45:00Z',
    read: true,
    actionable: true,
    relatedCVE: 'CVE-2024-21887',
  },
  {
    id: 'alert-007',
    type: 'ioc_match',
    title: 'IOC Match: Suspicious Domain Request',
    description: 'Internal system queried typosquatting domain update-windows-security[.]com.',
    severity: 'high',
    timestamp: '2024-02-16T14:20:00Z',
    read: true,
    actionable: true,
    relatedAssetId: 'WORKSTATION-FIN-12',
    relatedIOC: 'ioc-002',
  },
  {
    id: 'alert-008',
    type: 'kev_update',
    title: 'KEV Deadline Approaching: Citrix ADC (CVE-2023-4966)',
    description: 'CISA deadline for CVE-2023-4966 remediation is in 5 days. 3 affected assets still unpatched.',
    severity: 'high',
    timestamp: '2024-02-16T09:00:00Z',
    read: false,
    actionable: true,
    relatedCVE: 'CVE-2023-4966',
  },
];

const generateMockCorrelations = (): CorrelatedThreat[] => [
  {
    assetName: 'WEB-SERVER-PROD-01',
    assetType: 'Web Server',
    assetIp: '192.168.1.100',
    matchedCVE: 'CVE-2024-23222',
    severity: 'critical',
    riskScore: 98,
    epssProbability: 95.4,
    isExploited: true,
    recommendation: 'Immediate patching required. Isolate from network until patched.',
  },
  {
    assetName: 'MAIL-SERVER-EXCHANGE',
    assetType: 'Mail Server',
    assetIp: '192.168.1.101',
    matchedCVE: 'CVE-2024-21412',
    severity: 'high',
    riskScore: 85,
    epssProbability: 67.9,
    isExploited: true,
    recommendation: 'Apply February 2024 security updates. Enable SmartScreen enforcement.',
  },
  {
    assetName: 'VPN-GATEWAY-CITRIX',
    assetType: 'VPN Gateway',
    assetIp: '192.168.1.102',
    matchedCVE: 'CVE-2023-4966',
    severity: 'high',
    riskScore: 82,
    epssProbability: 82.3,
    isExploited: true,
    recommendation: 'Apply Citrix ADC patches immediately. Rotate session tokens.',
  },
  {
    assetName: 'APP-SERVER-JAVA',
    assetType: 'Application Server',
    assetIp: '192.168.1.103',
    matchedCVE: 'CVE-2024-2362',
    severity: 'critical',
    riskScore: 79,
    epssProbability: 76.5,
    isExploited: false,
    recommendation: 'Update Progress OpenEdge to latest version. Restrict network access.',
  },
  {
    assetName: 'MSG-BROKER-ACTIVEMQ',
    assetType: 'Message Broker',
    assetIp: '192.168.1.104',
    matchedCVE: 'CVE-2023-46604',
    severity: 'critical',
    riskScore: 95,
    epssProbability: 94.3,
    isExploited: true,
    recommendation: 'CRITICAL: Patch or decommission immediately. This is actively exploited.',
  },
  {
    assetName: 'FILE-SERVER-LINUX',
    assetType: 'File Server',
    assetIp: '192.168.1.105',
    matchedCVE: 'CVE-2024-3094',
    severity: 'critical',
    riskScore: 99,
    epssProbability: 98.8,
    isExploited: true,
    recommendation: 'URGENT: Check for vulnerable xz version. May require full rebuild.',
  },
];

// Generate mock CVE details for detailed view
const generateMockCVEDetail = (cveId: string): CVEDetailType => ({
  id: cveId,
  title: getCVETitle(cveId),
  description: getCVEDescription(cveId),
  cvssScore: getCVSSScore(cveId),
  cvssVersion: '3.1',
  cvssVector: getCVSSVector(cveId),
  severity: getSeverityFromScore(getCVSSScore(cveId)),
  epssScore: getEPSSScore(cveId),
  epssPercentile: Math.floor(Math.random() * 100) + 1,
  kevStatus: isKEV(cveId),
  kevDueDate: getKevDueDate(cveId),
  cweId: getCWE(cveId).id,
  cweName: getCWE(cveId).name,
  publishedDate: getPublishedDate(cveId),
  lastModified: getLastModified(cveId),
  affectedProducts: getAffectedProducts(cveId),
  references: getReferences(cveId),
  patchesAvailable: hasPatch(cveId),
  vendorAdvisories: getVendorAdvisories(cveId),
});

// Helper functions for mock data
function getCVETitle(id: string): string {
  const titles: Record<string, string> = {
    'CVE-2024-3094': 'XZ Utils Backdoor via liblzma',
    'CVE-2024-23222': 'Apple CoreGraphics Out-of-Bounds Write',
    'CVE-2024-21887': 'Ivanti EPMM Command Injection',
    'CVE-2024-2362': 'Progress OpenEdge Authentication Bypass',
    'CVE-2024-21412': 'Windows SmartScreen Security Feature Bypass',
    'CVE-2023-46604': 'Apache ActiveMQ Deserialization RCE',
    'CVE-2023-4966': 'Citrix ADC Session Token Disclosure',
  };
  return titles[id] || 'Vulnerability Details';
}

function getCVEDescription(id: string): string {
  const descriptions: Record<string, string> = {
    'CVE-2024-3094': 'A critical backdoor was discovered in the xz-utils compression library, specifically in the liblzma component. The backdoor allows remote attackers to bypass sshd authentication and gain unauthorized access to affected systems via modified code that was surreptitiously introduced into the build process.',
    'CVE-2024-23222': 'An out-of-bounds write issue exists in the ImageIO framework that could lead to arbitrary code execution when processing a maliciously crafted image file. Apple is aware of reports that this issue may have been exploited against iOS versions prior to iOS 16.6.1.',
    'CVE-2024-21887': 'A command injection vulnerability exists in the web API endpoint of Ivanti EPMM that allows authenticated administrative users to execute arbitrary commands on the appliance through specially crafted input. This can lead to complete system compromise.',
    'CVE-2024-2362': 'An authentication bypass vulnerability exists in Progress OpenEdge that allows unauthenticated remote attackers to access sensitive database resources and potentially execute arbitrary commands.',
    'CVE-2024-21412': 'A security feature bypass vulnerability exists in Windows SmartScreen that could allow an attacker to evade SmartScreen protections. An attacker could create a malicious file that would appear trusted to the user.',
    'CVE-2023-46604': 'Deserialization of untrusted data vulnerability in OpenWire protocol listener of Apache ActiveMQ allows remote attackers to run arbitrary shell commands by manipulating serialized class types in the OpenWire command.',
    'CVE-2023-4966': 'Citrix ADC and Gateway are susceptible to a session token disclosure vulnerability that could allow an attacker to hijack existing user sessions and gain unauthorized access to applications.',
  };
  return descriptions[id] || 'A security vulnerability has been identified in this product.';
}

function getCVSSScore(id: string): number {
  const scores: Record<string, number> = {
    'CVE-2024-3094': 10.0,
    'CVE-2024-23222': 9.8,
    'CVE-2024-21887': 9.8,
    'CVE-2024-2362': 9.8,
    'CVE-2024-21412': 8.8,
    'CVE-2023-46604': 10.0,
    'CVE-2023-4966': 9.4,
  };
  return scores[id] || 7.5;
}

function getCVSSVector(id: string): string {
  const vectors: Record<string, string> = {
    'CVE-2024-3094': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
    'CVE-2024-23222': 'CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H',
    'CVE-2024-21887': 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H',
    'CVE-2024-2362': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
    'CVE-2024-21412': 'CVSS:3.1/AV:L/AC:L/PR:S/UI:R/S:U/C:H/I:H/A:H',
    'CVE-2023-46604': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    'CVE-2023-4966': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N',
  };
  return vectors[id] || 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N';
}

function getEPSSScore(id: string): number {
  const scores: Record<string, number> = {
    'CVE-2024-3094': 0.98765,
    'CVE-2024-23222': 0.95432,
    'CVE-2024-21887': 0.89123,
    'CVE-2024-2362': 0.76543,
    'CVE-2024-21412': 0.67891,
    'CVE-2023-46604': 0.94321,
    'CVE-2023-4966': 0.82345,
  };
  return scores[id] || Math.random() * 0.5 + 0.2;
}

function isKEV(id: string): boolean {
  return ['CVE-2024-3094', 'CVE-2024-23222', 'CVE-2024-21887', 'CVE-2024-21412', 'CVE-2023-46604', 'CVE-2023-4966'].includes(id);
}

function getKevDueDate(id: string): string | undefined {
  const dates: Record<string, string> = {
    'CVE-2024-3094': '2024-04-15',
    'CVE-2024-23222': '2024-03-07',
    'CVE-2024-21887': '2024-02-19',
    'CVE-2024-21412': '2024-03-07',
    'CVE-2023-46604': '2024-02-22',
    'CVE-2023-4966': '2024-02-22',
  };
  return dates[id];
}

function getCWE(id: string): { id: string; name: string } {
  const cwes: Record<string, { id: string; name: string }> = {
    'CVE-2024-3094': { id: 'CWE-502', name: 'Deserialization of Untrusted Data' },
    'CVE-2024-23222': { id: 'CWE-787', name: 'Out-of-bounds Write' },
    'CVE-2024-21887': { id: 'CWE-77', name: 'Command Injection' },
    'CVE-2024-2362': { id: 'CWE-287', name: 'Improper Authentication' },
    'CVE-2024-21412': { id: 'CWE-345', name: 'Insufficient Verification of Data Authenticity' },
    'CVE-2023-46604': { id: 'CWE-502', name: 'Deserialization of Untrusted Data' },
    'CVE-2023-4966': { id: 'CWE-200', name: 'Exposure of Sensitive Information' },
  };
  return cwes[id] || { id: 'CWE-20', name: 'Improper Input Validation' };
}

function getPublishedDate(id: string): string {
  const dates: Record<string, string> = {
    'CVE-2024-3094': '2024-03-29',
    'CVE-2024-23222': '2024-02-15',
    'CVE-2024-21887': '2024-01-23',
    'CVE-2024-2362': '2024-02-08',
    'CVE-2024-21412': '2024-02-13',
    'CVE-2023-46604': '2023-10-26',
    'CVE-2023-4966': '2023-10-10',
  };
  return dates[id] || '2024-01-01';
}

function getLastModified(id: string): string {
  return getPublishedDate(id); // Simplified
}

function getAffectedProducts(id: string): CVEDetailType['affectedProducts'] {
  const products: Record<string, CVEDetailType['affectedProducts']> = {
    'CVE-2024-3094': [
      { vendor: 'xz-utils', product: 'liblzma', versions: ['5.6.0', '5.6.1'], platform: 'Linux' },
      { vendor: 'Fedora', product: 'Fedora Linux', versions: ['40'], platform: 'Linux' },
      { vendor: 'Debian', product: 'Debian GNU/Linux', versions: ['testing (unstable)'], platform: 'Linux' },
    ],
    'CVE-2024-23222': [
      { vendor: 'Apple', product: 'macOS', versions: ['< 14.4'], platform: 'macOS' },
      { vendor: 'Apple', product: 'iOS', versions: ['< 17.4'], platform: 'iOS' },
      { vendor: 'Apple', product: 'iPadOS', versions: ['< 17.4'], platform: 'iPadOS' },
    ],
    'CVE-2024-21887': [
      { vendor: 'Ivanti', product: 'Endpoint Manager Mobile (EPMM)', versions: ['< 11.4'] },
    ],
    'CVE-2024-2362': [
      { vendor: 'Progress', product: 'OpenEdge', versions: ['11.7', '12.x < 12.2.13'] },
    ],
    'CVE-2024-21412': [
      { vendor: 'Microsoft', product: 'Windows 10', versions: ['all supported'] },
      { vendor: 'Microsoft', product: 'Windows 11', versions: ['all supported'] },
      { vendor: 'Microsoft', product: 'Server 2019/2022', versions: ['all supported'] },
    ],
    'CVE-2023-46604': [
      { vendor: 'Apache', product: 'ActiveMQ', versions: ['< 5.15.16', '5.16.x < 5.16.7', '5.17.x < 5.17.4', '5.18.x < 5.18.3'] },
    ],
    'CVE-2023-4966': [
      { vendor: 'Citrix', product: 'ADC (NetScaler)', versions: ['< 13.1-49.15', '< 13.0-92.21', '14.0 < 14.0-25.215'] },
      { vendor: 'Citrix', product: 'Gateway', versions: ['< 13.1-49.15', '< 13.0-92.21'] },
    ],
  };
  return products[id] || [{ vendor: 'Unknown', product: 'Unknown Product', versions: ['unknown'] }];
}

function getReferences(id: string): CVEDetailType['references'] {
  return [
    { url: `https://nvd.nist.gov/vuln/detail/${id}`, source: 'NVD', tags: ['vuln-description'] },
    { url: `https://github.com/advisories/${id.toLowerCase()}`, source: 'GitHub Advisories', tags: ['patch'] },
  ];
}

function hasPatch(id: string): boolean {
  return !['CVE-2024-3094'].includes(id);
}

function getVendorAdvisories(id: string): CVEDetailType['vendorAdvisories'] {
  const advisories: Record<string, CVEDetailType['vendorAdvisories']> = {
    'CVE-2024-3094': [
      { vendor: 'Red Hat', url: 'https://access.redhat.com/security/cve/CVE-2024-3094', advisoryId: 'RHSA-2024:1491' },
      { vendor: 'Debian', url: 'https://security-tracker.debian.org/tracker/CVE-2024-3094', advisoryId: 'DSA-xxxx' },
    ],
    'CVE-2024-23222': [
      { vendor: 'Apple', url: 'https://support.apple.com/en-us/HT213926', advisoryId: 'HT213926' },
    ],
    'CVE-2024-21887': [
      { vendor: 'Ivanti', url: 'https://forums.ivanti.com/s/article/CVE-2024-21887-Command-Injection', advisoryId: 'KB-20240123' },
    ],
    'CVE-2024-21412': [
      { vendor: 'Microsoft', url: 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-21412', advisoryId: 'KB5034843' },
    ],
    'CVE-2023-46604': [
      { vendor: 'Apache', url: 'https://activemq.apache.org/security-advisories.data/CVE-2023-46604-announcement.txt', advisoryId: 'ActiveMQ Security Bulletin' },
    ],
    'CVE-2023-4966': [
      { vendor: 'Citrix', url: 'https://support.citrix.com/article/CTX579577', advisoryId: 'CTX579577' },
      { vendor: 'CISA', url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog', advisoryId: 'KEV' },
    ],
  };
  return advisories[id] || [];
}

function getSeverityFromScore(score: number): 'critical' | 'high' | 'medium' | 'low' {
  if (score >= 9.0) return 'critical';
  if (score >= 7.0) return 'high';
  if (score >= 4.0) return 'medium';
  return 'low';
}

// ============================================================================
// Utility Components
// ============================================================================

const SeverityBadge = ({ severity }: { severity: string }) => {
  const config: Record<string, string> = {
    critical: 'bg-red-500/20 text-red-300 border-red-500/40',
    high: 'bg-orange-500/20 text-orange-300 border-orange-500/40',
    medium: 'bg-yellow-500/20 text-yellow-300 border-yellow-500/40',
    low: 'bg-green-500/20 text-green-300 border-green-500/40',
    info: 'bg-blue-500/20 text-blue-300 border-blue-500/40',
  };

  return (
    <Badge variant="outline" className={config[severity] || config.info}>
      {severity.toUpperCase()}
    </Badge>
  );
};

const TLPBadge = ({ tlp }: { tlp: string }) => {
  const config: Record<string, { bg: string; label: string }> = {
    WHITE: { bg: 'bg-white/20 text-white border-white/40', label: 'TLP:WHITE' },
    GREEN: { bg: 'bg-green-500/20 text-green-300 border-green-500/40', label: 'TLP:GREEN' },
    AMBER: { bg: 'bg-amber-500/20 text-amber-300 border-amber-500/40', label: 'TLP:AMBER' },
    RED: { bg: 'bg-red-600/90 text-white border-red-600', label: 'TLP:RED' },
  };

  const c = config[tlp] || config.WHITE;

  return (
    <TooltipProvider>
      <Tooltip>
        <TooltipTrigger asChild>
          <Badge variant="outline" className={c.bg}>
            {c.label}
          </Badge>
        </TooltipTrigger>
        <TooltipContent>
          <p>Traffic Light Protocol: {tlp}</p>
        </TooltipContent>
      </Tooltip>
    </TooltipProvider>
  );
};

const IOCTypeIcon = ({ type }: { type: string }) => {
  const icons: Record<string, React.ReactNode> = {
    ip: <Globe className="h-4 w-4" />,
    domain: <Globe className="h-4 w-4" />,
    hash: <Fingerprint className="h-4 w-4" />,
    url: <Link2 className="h-4 w-4" />,
    email: <FileText className="h-4 w-4" />,
    mutex: <Database className="h-4 w-4" />,
    registry: <HardDrive className="h-4 w-4" />,
  };

  return icons[type] || <Bug className="h-4 w-4" />;
};

const MotivationIcon = ({ motivation }: { motivation: string }) => {
  const icons: Record<string, React.ReactNode> = {
    espionage: <Eye className="h-5 w-5" />,
    financial: <DollarSign className="h-5 w-5" />,
    destructive: <Skull className="h-5 w-5" />,
    hacktivism: <Ghost className="h-5 w-5" />,
    unknown: <QuestionMark className="h-5 w-5" />,
  };

  return icons[motivation] || <QuestionMark className="h-5 w-5" />;
};

const StatusBadge = ({ status }: { status: string }) => {
  const config: Record<string, { bg: string; icon: React.ReactNode }> = {
    active: { bg: 'bg-green-500/20 text-green-300', icon: <CheckCircle2 className="h-3 w-3 mr-1" /> },
    expired: { bg: 'bg-gray-500/20 text-gray-400', icon: <XCircle className="h-3 w-3 mr-1" /> },
    false_positive: { bg: 'bg-blue-500/20 text-blue-300', icon: <Minus className="h-3 w-3 mr-1" /> },
    under_review: { bg: 'bg-yellow-500/20 text-yellow-300', icon: <Clock className="h-3 w-3 mr-1" /> },
    dormant: { bg: 'bg-purple-500/20 text-purple-300', icon: <Moon className="h-3 w-3 mr-1" /> },
    concluded: { bg: 'bg-gray-500/20 text-gray-400', icon: <CheckCircle2 className="h-3 w-3 mr-1" /> },
    emerging: { bg: 'bg-red-500/20 text-red-300 animate-pulse', icon: <Zap className="h-3 w-3 mr-1" /> },
  };

  const c = config[status] || config.active;

  return (
    <Badge variant="outline" className={`${c.bg} border-transparent flex items-center`}>
      {c.icon}
      {status.replace('_', ' ').toUpperCase()}
    </Badge>
  );
};

// Simple DollarSign icon replacement
function DollarSign({ className }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <line x1="12" y1="1" x2="12" y2="23"></line>
      <path d="M17 5H9.5a3.5 3.5 0 0 0 0 7h5a3.5 3.5 0 0 1 0 7H6"></path>
    </svg>
  );
}

// QuestionMark icon
function QuestionMark({ className }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <circle cx="12" cy="12" r="10"></circle>
      <path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3"></path>
      <line x1="12" y1="17" x2="12.01" y2="17"></line>
    </svg>
  );
}

// Moon icon
function Moon({ className }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"></path>
    </svg>
  );
}

// Source Icon mapping
const SourceIcon = ({ source }: { source: string }) => {
  const icons: Record<string, React.ReactNode> = {
    CISA_KEV: <Target className="h-4 w-4 text-red-400" />,
    EPSS: <TrendingUp className="h-4 w-4 text-purple-400" />,
    NIST_NVD: <Database className="h-4 w-4 text-blue-400" />,
    VENDOR: <Server className="h-4 w-4 text-green-400" />,
    INDUSTRY: <Radio className="h-4 w-4 text-yellow-400" />,
  };

  return icons[source] || <Shield className="h-4 w-4" />;
};

// Format relative time
const formatRelativeTime = (dateStr: string) => {
  const date = new Date(dateStr);
  const now = new Date();
  const diffMs = now.getTime() - date.getTime();
  const diffMins = Math.floor(diffMs / 60000);
  const diffHours = Math.floor(diffMs / 3600000);
  const diffDays = Math.floor(diffMs / 86400000);

  if (diffMins < 60) return `${diffMins}m ago`;
  if (diffHours < 24) return `${diffHours}h ago`;
  if (diffDays < 7) return `${diffDays}d ago`;
  return date.toLocaleDateString();
};

// ============================================================================
// Main Dashboard Component
// ============================================================================

interface ThreatDashboardProps {
  className?: string;
}

export function ThreatDashboard({ className = '' }: ThreatDashboardProps) {
  // State management
  const [activeTab, setActiveTab] = useState('dashboard');
  const [feeds, setFeeds] = useState<ThreatFeed[]>([]);
  const [iocs, setIocs] = useState<IOC[]>([]);
  const [actors, setActors] = useState<ThreatActor[]>([]);
  const [campaigns, setCampaigns] = useState<Campaign[]>([]);
  const [alerts, setAlerts] = useState<ThreatAlert[]>([]);
  const [correlations, setCorrelations] = useState<CorrelatedThreat[]>([]);
  
  // Search/filter states
  const [feedSearch, setFeedSearch] = useState('');
  const [iocSearch, setIocSearch] = useState('');
  const [iocTypeFilter, setIocTypeFilter] = useState<string>('all');
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  
  // Dialog states
  const [selectedCVE, setSelectedCVE] = useState<string | null>(null);
  const [addIODialogOpen, setAddIODialogOpen] = useState(false);
  const [selectedActor, setSelectedActor] = useState<ThreatActor | null>(null);

  // Loading states
  const [isLoading, setIsLoading] = useState(true);

  // Initialize data
  useEffect(() => {
    // Simulate API loading
    const timer = setTimeout(() => {
      setFeeds(generateMockFeeds());
      setIocs(generateMockIOCs());
      setActors(generateMockActors());
      setCampaigns(generateMockCampaigns());
      setAlerts(generateMockAlerts());
      setCorrelations(generateMockCorrelations());
      setIsLoading(false);
    }, 800);

    return () => clearTimeout(timer);
  }, []);

  // Computed values
  const filteredFeeds = useMemo(() => {
    return feeds.filter(feed => {
      const matchesSearch = feedSearch === '' || 
        feed.title.toLowerCase().includes(feedSearch.toLowerCase()) ||
        feed.description.toLowerCase().includes(feedSearch.toLowerCase()) ||
        (feed.cveId && feed.cveId.toLowerCase().includes(feedSearch.toLowerCase()));
      const matchesSeverity = severityFilter === 'all' || feed.severity === severityFilter;
      return matchesSearch && matchesSeverity;
    });
  }, [feeds, feedSearch, severityFilter]);

  const filteredIOCs = useMemo(() => {
    return iocs.filter(ioc => {
      const matchesSearch = iocSearch === '' ||
        ioc.value.toLowerCase().includes(iocSearch.toLowerCase()) ||
        ioc.description.toLowerCase().includes(iocSearch.toLowerCase());
      const matchesType = iocTypeFilter === 'all' || ioc.type === iocTypeFilter;
      return matchesSearch && matchesType;
    });
  }, [iocs, iocSearch, iocTypeFilter]);

  const unreadAlertCount = useMemo(() => alerts.filter(a => !a.read).length, [alerts]);
  const criticalAlertCount = useMemo(() => alerts.filter(a => a.severity === 'critical').length, [alerts]);

  // Handlers
  const handleRefresh = useCallback(() => {
    setIsLoading(true);
    setTimeout(() => {
      setFeeds(generateMockFeeds());
      setIocs(generateMockIOCs());
      setAlerts(generateMockAlerts());
      setIsLoading(false);
    }, 1000);
  }, []);

  const handleMarkAlertRead = useCallback((alertId: string) => {
    setAlerts(prev => prev.map(a => a.id === alertId ? { ...a, read: true } : a));
  }, []);

  const handleMarkAllRead = useCallback(() => {
    setAlerts(prev => prev.map(a => ({ ...a, read: true })));
  }, []);

  // Stats calculations
  const stats = useMemo(() => ({
    totalFeeds: feeds.length,
    criticalCount: feeds.filter(f => f.severity === 'critical').length,
    kevCount: feeds.filter(f => f.isKEV).length,
    totalIOCs: iocs.length,
    criticalIOCs: iocs.filter(i => i.threatLevel === 'critical').length,
    activeActors: actors.filter(a => a.active).length,
    activeCampaigns: campaigns.filter(c => c.status === 'active').length,
    avgRiskScore: correlations.length > 0 
      ? Math.round(correlations.reduce((sum, c) => sum + c.riskScore, 0) / correlations.length)
      : 0,
  }), [feeds, iocs, actors, campaigns, correlations]);

  if (isLoading) {
    return (
      <div className={`space-y-6 p-6 ${className}`}>
        <div className="flex items-center justify-center h-96">
          <div className="space-y-4 text-center">
            <Radar className="h-12 w-12 animate-pulse mx-auto text-primary" />
            <p className="text-lg font-medium">Loading Threat Intelligence...</p>
            <p className="text-sm text-muted-foreground">Aggregating feeds from multiple sources</p>
          </div>
        </div>
      </div>
    );
  }

  return (
    <TooltipProvider>
      <div className={`space-y-6 ${className}`}>
        {/* Header */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <h2 className="text-2xl font-bold tracking-tight flex items-center gap-3">
              <Radar className="h-7 w-7 text-primary" />
              Threat Intelligence Center
            </h2>
            <p className="text-muted-foreground mt-1">
              Real-time threat monitoring • IOC management • Actor tracking
            </p>
          </div>
          <div className="flex items-center gap-3">
            <Button variant="outline" size="sm" onClick={handleRefresh} className="gap-2">
              <RefreshCw className="h-4 w-4" />
              Refresh
            </Button>
            <Button size="sm" className="gap-2">
              <Download className="h-4 w-4" />
              Export Report
            </Button>
          </div>
        </div>

        {/* Summary Cards */}
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          <Card className="bg-gradient-to-br from-red-500/10 to-red-900/10 border-red-500/20">
            <CardContent className="p-4">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm text-muted-foreground">Critical Threats</p>
                  <p className="text-3xl font-bold text-red-400">{stats.criticalCount}</p>
                </div>
                <AlertCircle className="h-8 w-8 text-red-400/50" />
              </div>
            </CardContent>
          </Card>

          <Card className="bg-gradient-to-br from-orange-500/10 to-orange-900/10 border-orange-500/20">
            <CardContent className="p-4">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm text-muted-foreground">CISA KEVs</p>
                  <p className="text-3xl font-bold text-orange-400">{stats.kevCount}</p>
                </div>
                <Target className="h-8 w-8 text-orange-400/50" />
              </div>
            </CardContent>
          </Card>

          <Card className="bg-gradient-to-br from-purple-500/10 to-purple-900/10 border-purple-500/20">
            <CardContent className="p-4">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm text-muted-foreground">Tracked IOCs</p>
                  <p className="text-3xl font-bold text-purple-400">{stats.totalIOCs}</p>
                </div>
                <Fingerprint className="h-8 w-8 text-purple-400/50" />
              </div>
            </CardContent>
          </Card>

          <Card className="bg-gradient-to-br from-yellow-500/10 to-yellow-900/10 border-yellow-500/20">
            <CardContent className="p-4">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-sm text-muted-foreground">Avg Risk Score</p>
                  <p className="text-3xl font-bold text-yellow-400">{stats.avgRiskScore}</p>
                </div>
                <TrendingUp className="h-8 w-8 text-yellow-400/50" />
              </div>
            </CardContent>
          </Card>
        </div>

        {/* Main Content Tabs */}
        <Tabs value={activeTab} onValueChange={setActiveTab}>
          <TabsList className="grid w-full grid-cols-5 lg:w-auto lg:inline-grid">
            <TabsTrigger value="dashboard" className="gap-2">
              <Radar className="h-4 w-4" />
              <span className="hidden sm:inline">Dashboard</span>
            </TabsTrigger>
            <TabsTrigger value="iocs" className="gap-2">
              <Fingerprint className="h-4 w-4" />
              <span className="hidden sm:inline">IOCs</span>
              <Badge variant="secondary" className="ml-1 h-5 px-1.5 text-xs">{stats.criticalIOCs}</Badge>
            </TabsTrigger>
            <TabsTrigger value="actors" className="gap-2">
              <Users className="h-4 w-4" />
              <span className="hidden sm:inline">Actors</span>
            </TabsTrigger>
            <TabsTrigger value="campaigns" className="gap-2">
              <Sword className="h-4 w-4" />
              <span className="hidden sm:inline">Campaigns</span>
            </TabsTrigger>
            <TabsTrigger value="alerts" className="gap-2 relative">
              <Bell className="h-4 w-4" />
              <span className="hidden sm:inline">Alerts</span>
              {unreadAlertCount > 0 && (
                <span className="absolute -top-1 -right-1 h-4 w-4 rounded-full bg-red-500 text-[10px] font-bold flex items-center justify-center text-white">
                  {unreadAlertCount}
                </span>
              )}
            </TabsTrigger>
          </TabsList>

          {/* ======================================== */}
          {/* DASHBOARD TAB */}
          {/* ======================================== */}
          <TabsContent value="dashboard" className="space-y-6 mt-6">
            {/* Latest Alerts Banner */}
            {(criticalAlertCount > 0 || unreadAlertCount > 0) && (
              <Card className="border-red-500/30 bg-red-500/5">
                <CardContent className="p-4">
                  <div className="flex items-center gap-4">
                    <BellRing className="h-6 w-6 text-red-400 animate-pulse" />
                    <div className="flex-1">
                      <p className="font-semibold text-red-400">
                        {criticalAlertCount} Critical Alert{criticalAlertCount !== 1 ? 's' : ''} • {unreadAlertCount} Unread
                      </p>
                      <p className="text-sm text-muted-foreground">
                        Immediate attention required. Click on Alerts tab for details.
                      </p>
                    </div>
                    <Button variant="outline" size="sm" onClick={() => setActiveTab('alerts')}>
                      View Alerts
                    </Button>
                  </div>
                </CardContent>
              </Card>
            )}

            {/* Two Column Layout */}
            <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
              {/* Latest Threat Feeds */}
              <Card>
                <CardHeader className="pb-4">
                  <div className="flex items-center justify-between">
                    <CardTitle className="text-base flex items-center gap-2">
                      <Activity className="h-5 w-5" />
                      Latest Threat Feeds
                    </CardTitle>
                    <div className="relative">
                      <Search className="absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
                      <Input
                        placeholder="Search threats..."
                        value={feedSearch}
                        onChange={(e) => setFeedSearch(e.target.value)}
                        className="pl-8 h-9 w-[200px]"
                      />
                    </div>
                  </div>
                </CardHeader>
                <CardContent>
                  <ScrollArea className="h-[450px] pr-4">
                    <div className="space-y-3">
                      {filteredFeeds.slice(0, 8).map((feed) => (
                        <Card
                          key={feed.id}
                          className={`cursor-pointer transition-all hover:shadow-md ${
                            feed.severity === 'critical'
                              ? 'border-red-500/30 bg-red-500/5'
                              : feed.severity === 'high'
                              ? 'border-orange-500/20 bg-orange-500/5'
                              : 'border-border/50 hover:bg-accent/50'
                          }`}
                          onClick={() => feed.cveId && setSelectedCVE(feed.cveId)}
                        >
                          <CardContent className="p-4">
                            <div className="flex items-start gap-3">
                              <SourceIcon source={feed.source} />
                              <div className="flex-1 min-w-0 space-y-2">
                                <div className="flex items-center gap-2 flex-wrap">
                                  <SeverityBadge severity={feed.severity} />
                                  {feed.isKEV && (
                                    <Badge className="bg-red-600/90 text-white text-xs animate-pulse">
                                      <Target className="h-3 w-3 mr-1" />
                                      KEV
                                    </Badge>
                                  )}
                                  {feed.cveId && (
                                    <Badge variant="outline" className="font-mono text-xs">
                                      {feed.cveId}
                                    </Badge>
                                  )}
                                </div>
                                <p className="font-medium text-sm line-clamp-2">{feed.title}</p>
                                <p className="text-xs text-muted-foreground line-clamp-1">
                                  {feed.sourceName}
                                </p>
                                <div className="flex items-center gap-4 text-xs text-muted-foreground">
                                  <span className="flex items-center gap-1">
                                    <Clock className="h-3 w-3" />
                                    {formatRelativeTime(feed.publishedAt)}
                                  </span>
                                  {feed.iocCount > 0 && (
                                    <span>{feed.iocCount} IOCs</span>
                                  )}
                                </div>
                              </div>
                            </div>
                          </CardContent>
                        </Card>
                      ))}
                    </div>
                  </ScrollArea>
                </CardContent>
              </Card>

              {/* Asset-Threat Correlation */}
              <Card>
                <CardHeader className="pb-4">
                  <CardTitle className="text-base flex items-center gap-2">
                    <Server className="h-5 w-5" />
                    Asset-Threat Correlation
                  </CardTitle>
                  <CardDescription>
                    Assets matched to known vulnerabilities, prioritized by risk
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <ScrollArea className="h-[450px] pr-4">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>Asset</TableHead>
                          <TableHead>CVE</TableHead>
                          <TableHead>Risk</TableHead>
                          <TableHead>Status</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {correlations.map((corr, idx) => (
                          <TableRow 
                            key={idx} 
                            className={`cursor-pointer ${
                              corr.riskScore >= 90 ? 'bg-red-500/5' : ''
                            }`}
                            onClick={() => setSelectedCVE(corr.matchedCVE)}
                          >
                            <TableCell>
                              <div>
                                <p className="font-medium text-sm">{corr.assetName}</p>
                                <p className="text-xs text-muted-foreground">{corr.assetType}</p>
                              </div>
                            </TableCell>
                            <TableCell>
                              <Badge variant="outline" className="font-mono text-xs">
                                {corr.matchedCVE}
                              </Badge>
                            </TableCell>
                            <TableCell>
                              <div className="flex items-center gap-2">
                                <div className="w-16">
                                  <Progress 
                                    value={corr.riskScore} 
                                    className={`h-2 ${
                                      corr.riskScore >= 90 ? '[&>div]:bg-red-500' :
                                      corr.riskScore >= 70 ? '[&>div]:bg-orange-500' :
                                      '[&>div]:bg-yellow-500'
                                    }`}
                                  />
                                </div>
                                <span className={`text-sm font-mono ${
                                  corr.riskScore >= 90 ? 'text-red-400' :
                                  corr.riskScore >= 70 ? 'text-orange-400' :
                                  'text-yellow-400'
                                }`}>
                                  {corr.riskScore}
                                </span>
                              </div>
                            </TableCell>
                            <TableCell>
                              {corr.isExploited ? (
                                <Badge className="bg-red-500/20 text-red-300 border-red-500/40 text-xs">
                                  Exploited
                                </Badge>
                              ) : (
                                <Badge variant="outline" className="text-xs">
                                  At Risk
                                </Badge>
                              )}
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </ScrollArea>
                </CardContent>
              </Card>
            </div>

            {/* Threat Timeline */}
            <Card>
              <CardHeader>
                <CardTitle className="text-base flex items-center gap-2">
                  <Clock className="h-5 w-5" />
                  Emerging Threats Timeline
                </CardTitle>
              </CardHeader>
              <CardContent>
                <ScrollArea className="h-[250px]">
                  <div className="relative">
                    {/* Timeline line */}
                    <div className="absolute left-4 top-0 bottom-0 w-0.5 bg-border" />
                    
                    <div className="space-y-6 pt-2">
                      {generateTimelineEvents().map((event, idx) => (
                        <div key={idx} className="relative pl-10">
                          {/* Timeline dot */}
                          <div className={`absolute left-2.5 w-3 h-3 rounded-full border-2 ${
                            event.severity === 'critical' ? 'bg-red-500 border-red-400' :
                            event.severity === 'high' ? 'bg-orange-500 border-orange-400' :
                            'bg-yellow-500 border-yellow-400'
                          }`} />
                          
                          <div className="bg-background/50 rounded-lg p-4 border border-border/50">
                            <div className="flex items-center gap-2 mb-1">
                              <span className="text-xs text-muted-foreground">{event.date}</span>
                              <SeverityBadge severity={event.severity} />
                            </div>
                            <p className="font-medium text-sm">{event.title}</p>
                            <p className="text-xs text-muted-foreground mt-1">{event.description}</p>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>
          </TabsContent>

          {/* ======================================== */}
          {/* IOCS TAB */}
          {/* ======================================== */}
          <TabsContent value="iocs" className="space-y-6 mt-6">
            {/* IOC Search & Filters */}
            <Card>
              <CardContent className="p-4">
                <div className="flex flex-col sm:flex-row gap-4">
                  <div className="relative flex-1">
                    <Search className="absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
                    <Input
                      placeholder="Search IOCs by value, description..."
                      value={iocSearch}
                      onChange={(e) => setIocSearch(e.target.value)}
                      className="pl-8"
                    />
                  </div>
                  <Select value={iocTypeFilter} onValueChange={setIocTypeFilter}>
                    <SelectTrigger className="w-[150px]">
                      <SelectValue placeholder="Type" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All Types</SelectItem>
                      <SelectItem value="ip">IP Address</SelectItem>
                      <SelectItem value="domain">Domain</SelectItem>
                      <SelectItem value="hash">Hash</SelectItem>
                      <SelectItem value="url">URL</SelectItem>
                      <SelectItem value="email">Email</SelectItem>
                    </SelectContent>
                  </Select>
                  <Dialog open={addIODialogOpen} onOpenChange={setAddIODialogOpen}>
                    <DialogTrigger asChild>
                      <Button size="sm" className="gap-2">
                        <Plus className="h-4 w-4" />
                        Add IOC
                      </Button>
                    </DialogTrigger>
                    <DialogContent className="max-w-md">
                      <DialogHeader>
                        <DialogTitle>Add New Indicator of Compromise</DialogTitle>
                        <DialogDescription>
                          Add a new IOC to your threat intelligence database.
                        </DialogDescription>
                      </DialogHeader>
                      <div className="space-y-4 py-4">
                        <div className="space-y-2">
                          <label className="text-sm font-medium">IOC Type</label>
                          <Select defaultValue="ip">
                            <SelectTrigger>
                              <SelectValue />
                            </SelectTrigger>
                            <SelectContent>
                              <SelectItem value="ip">IP Address</SelectItem>
                              <SelectItem value="domain">Domain</SelectItem>
                              <SelectItem value="hash">Hash (SHA256)</SelectItem>
                              <SelectItem value="url">URL</SelectItem>
                              <SelectItem value="email">Email</SelectItem>
                            </SelectContent>
                          </Select>
                        </div>
                        <div className="space-y-2">
                          <label className="text-sm font-medium">Value</label>
                          <Input placeholder="Enter IOC value..." />
                        </div>
                        <div className="space-y-2">
                          <label className="text-sm font-medium">Description</label>
                          <Textarea placeholder="Describe this indicator..." rows={3} />
                        </div>
                        <div className="grid grid-cols-2 gap-4">
                          <div className="space-y-2">
                            <label className="text-sm font-medium">Threat Level</label>
                            <Select defaultValue="medium">
                              <SelectTrigger>
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                <SelectItem value="critical">Critical</SelectItem>
                                <SelectItem value="high">High</SelectItem>
                                <SelectItem value="medium">Medium</SelectItem>
                                <SelectItem value="low">Low</SelectItem>
                              </SelectContent>
                            </Select>
                          </div>
                          <div className="space-y-2">
                            <label className="text-sm font-medium">TLP Level</label>
                            <Select defaultValue="white">
                              <SelectTrigger>
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                <SelectItem value="white">TLP:WHITE</SelectItem>
                                <SelectItem value="green">TLP:GREEN</SelectItem>
                                <SelectItem value="amber">TLP:AMBER</SelectItem>
                                <SelectItem value="red">TLP:RED</SelectItem>
                              </SelectContent>
                            </Select>
                          </div>
                        </div>
                      </div>
                      <DialogFooter>
                        <Button variant="outline" onClick={() => setAddIODialogOpen(false)}>
                          Cancel
                        </Button>
                        <Button onClick={() => setAddIODialogOpen(false)}>
                          Add IOC
                        </Button>
                      </DialogFooter>
                    </DialogContent>
                  </Dialog>
                </div>
              </CardContent>
            </Card>

            {/* IOC List */}
            <Card>
              <CardHeader className="pb-4">
                <div className="flex items-center justify-between">
                  <CardTitle className="text-base">
                    Indicators of Compromise
                    <span className="ml-2 text-sm font-normal text-muted-foreground">
                      ({filteredIOCs.length} results)
                    </span>
                  </CardTitle>
                  <div className="flex items-center gap-2">
                    <Button variant="ghost" size="sm" className="gap-1">
                      <Download className="h-4 w-4" />
                      Export
                    </Button>
                  </div>
                </div>
              </CardHeader>
              <CardContent>
                <ScrollArea className="h-[500px]">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Type</TableHead>
                        <TableHead>Value</TableHead>
                        <TableHead>Level</TableHead>
                        <TableHead>Confidence</TableHead>
                        <TableHead>TLP</TableHead>
                        <TableHead>Status</TableHead>
                        <TableHead>Last Seen</TableHead>
                        <TableHead></TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {filteredIOCs.map((ioc) => (
                        <TableRow key={ioc.id} className="group">
                          <TableCell>
                            <div className="flex items-center gap-2 text-muted-foreground">
                              <IOCTypeIcon type={ioc.type} />
                              <span className="uppercase text-xs">{ioc.type}</span>
                            </div>
                          </TableCell>
                          <TableCell>
                            <div>
                              <p className="font-mono text-sm max-w-[200px] truncate">{ioc.value}</p>
                              <p className="text-xs text-muted-foreground truncate max-w-[200px]">
                                {ioc.source}
                              </p>
                            </div>
                          </TableCell>
                          <TableCell>
                            <SeverityBadge severity={ioc.threatLevel} />
                          </TableCell>
                          <TableCell>
                            <div className="flex items-center gap-2">
                              <Progress 
                                value={ioc.confidence} 
                                className="w-12 h-2"
                              />
                              <span className="text-xs text-muted-foreground">{ioc.confidence}%</span>
                            </div>
                          </TableCell>
                          <TableCell>
                            <TLPBadge tlp={ioc.tlp} />
                          </TableCell>
                          <TableCell>
                            <StatusBadge status={ioc.status} />
                          </TableCell>
                          <TableCell>
                            <span className="text-xs text-muted-foreground">
                              {formatRelativeTime(ioc.lastSeen)}
                            </span>
                          </TableCell>
                          <TableCell>
                            <div className="flex items-center gap-1 opacity-0 group-hover:opacity-100 transition-opacity">
                              <Button variant="ghost" size="icon" className="h-8 w-8">
                                <Copy className="h-4 w-4" />
                              </Button>
                              <Button variant="ghost" size="icon" className="h-8 w-8">
                                <ExternalLink className="h-4 w-4" />
                              </Button>
                            </div>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </ScrollArea>
              </CardContent>
            </Card>
          </TabsContent>

          {/* ======================================== */}
          {/* ACTORS TAB */}
          {/* ======================================== */}
          <TabsContent value="actors" className="space-y-6 mt-6">
            <div className="grid grid-cols-1 lg:grid-cols-2 xl:grid-cols-3 gap-6">
              {actors.map((actor) => (
                <Card 
                  key={actor.id} 
                  className={`cursor-pointer transition-all hover:shadow-lg ${
                    actor.active ? 'border-primary/30' : 'border-border/50 opacity-75'
                  }`}
                  onClick={() => setSelectedActor(actor)}
                >
                  <CardHeader className="pb-3">
                    <div className="flex items-start justify-between">
                      <div className="flex items-center gap-3">
                        <div className={`h-10 w-10 rounded-full flex items-center justify-center ${
                          actor.motivation === 'espionage' ? 'bg-blue-500/20' :
                          actor.motivation === 'financial' ? 'bg-green-500/20' :
                          actor.motivation === 'destructive' ? 'bg-red-500/20' :
                          'bg-purple-500/20'
                        }`}>
                          <MotivationIcon motivation={actor.motivation} />
                        </div>
                        <div>
                          <CardTitle className="text-base">{actor.name}</CardTitle>
                          <p className="text-xs text-muted-foreground">
                            {actor.alias.slice(0, 2).join(', ')}
                            {actor.alias.length > 2 && ` +${actor.alias.length - 2}`}
                          </p>
                        </div>
                      </div>
                      {actor.active && (
                        <div className="h-2 w-2 rounded-full bg-green-500 animate-pulse" />
                      )}
                    </div>
                  </CardHeader>
                  <CardContent className="space-y-4">
                    <p className="text-sm text-muted-foreground line-clamp-3">
                      {actor.description}
                    </p>
                    
                    <Separator />

                    <div className="grid grid-cols-2 gap-3 text-sm">
                      <div>
                        <p className="text-muted-foreground text-xs">Country</p>
                        <p className="font-medium flex items-center gap-1">
                          <MapPin className="h-3 w-3" />
                          {actor.country}
                        </p>
                      </div>
                      <div>
                        <p className="text-muted-foreground text-xs">Motivation</p>
                        <p className="font-medium capitalize">{actor.motivation}</p>
                      </div>
                      <div>
                        <p className="text-muted-foreground text-xs">Sophistication</p>
                        <p className="font-medium capitalize">{actor.sophistication}</p>
                      </div>
                      <div>
                        <p className="text-muted-foreground text-xs">Last Activity</p>
                        <p className="font-medium">{formatRelativeTime(actor.lastActivity)}</p>
                      </div>
                    </div>

                    <div className="space-y-2">
                      <p className="text-xs text-muted-foreground">Target Sectors</p>
                      <div className="flex flex-wrap gap-1">
                        {actor.primarySectors.slice(0, 3).map((sector, idx) => (
                          <Badge key={idx} variant="secondary" className="text-xs">
                            {sector}
                          </Badge>
                        ))}
                        {actor.primarySectors.length > 3 && (
                          <Badge variant="secondary" className="text-xs">
                            +{actor.primarySectors.length - 3}
                          </Badge>
                        )}
                      </div>
                    </div>

                    <div className="flex items-center justify-between pt-2">
                      <div className="flex items-center gap-3 text-xs text-muted-foreground">
                        <span className="flex items-center gap-1">
                          <Fingerprint className="h-3 w-3" />
                          {actor.iocCount} IOCs
                        </span>
                        <span className="flex items-center gap-1">
                          <Sword className="h-3 w-3" />
                          {actor.associatedCampaigns.length} campaigns
                        </span>
                      </div>
                      <ChevronRight className="h-4 w-4 text-muted-foreground" />
                    </div>
                  </CardContent>
                </Card>
              ))}
            </div>

            {/* Actor Detail Dialog */}
            {selectedActor && (
              <Dialog open={!!selectedActor} onOpenChange={() => setSelectedActor(null)}>
                <DialogContent className="max-w-2xl max-h-[80vh] overflow-y-auto">
                  <DialogHeader>
                    <div className="flex items-center gap-3">
                      <div className={`h-12 w-12 rounded-full flex items-center justify-center ${
                        selectedActor.motivation === 'espionage' ? 'bg-blue-500/20' :
                        selectedActor.motivation === 'financial' ? 'bg-green-500/20' :
                        selectedActor.motivation === 'destructive' ? 'bg-red-500/20' :
                        'bg-purple-500/20'
                      }`}>
                        <MotivationIcon motivation={selectedActor.motivation} />
                      </div>
                      <div>
                        <DialogTitle className="text-xl">{selectedActor.name}</DialogTitle>
                        <DialogDescription>
                          {selectedActor.alias.join(' • ')}
                        </DialogDescription>
                      </div>
                    </div>
                  </DialogHeader>
                  
                  <div className="space-y-6 mt-4">
                    <p className="text-sm leading-relaxed">{selectedActor.description}</p>

                    <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                      <div className="bg-background/50 rounded-lg p-3">
                        <p className="text-xs text-muted-foreground">Country</p>
                        <p className="font-semibold flex items-center gap-1">
                          <MapPin className="h-4 w-4" />
                          {selectedActor.country}
                        </p>
                      </div>
                      <div className="bg-background/50 rounded-lg p-3">
                        <p className="text-xs text-muted-foreground">Motivation</p>
                        <p className="font-semibold capitalize">{selectedActor.motivation}</p>
                      </div>
                      <div className="bg-background/50 rounded-lg p-3">
                        <p className="text-xs text-muted-foreground">Sophistication</p>
                        <p className="font-semibold capitalize">{selectedActor.sophistication}</p>
                      </div>
                      <div className="bg-background/50 rounded-lg p-3">
                        <p className="text-xs text-muted-foreground">Status</p>
                        <StatusBadge status={selectedActor.active ? 'active' : 'inactive'} />
                      </div>
                    </div>

                    <div className="space-y-3">
                      <h4 className="font-semibold text-sm">Target Sectors</h4>
                      <div className="flex flex-wrap gap-2">
                        {selectedActor.primarySectors.map((sector, idx) => (
                          <Badge key={idx} variant="secondary">{sector}</Badge>
                        ))}
                      </div>
                    </div>

                    <div className="space-y-3">
                      <h4 className="font-semibold text-sm">MITRE ATT&CK Techniques</h4>
                      <div className="flex flex-wrap gap-2">
                        {selectedActor.techniques.map((tech, idx) => (
                          <Badge key={idx} variant="outline" className="font-mono text-xs">
                            {tech}
                          </Badge>
                        ))}
                      </div>
                    </div>

                    <div className="space-y-3">
                      <h4 className="font-semibold text-sm">Associated Campaigns</h4>
                      <div className="space-y-2">
                        {selectedActor.associatedCampaigns.map((campId) => {
                          const campaign = campaigns.find(c => c.id === campId);
                          return campaign ? (
                            <div key={campId} className="flex items-center justify-between bg-background/50 rounded-lg p-3">
                              <div>
                                <p className="font-medium text-sm">{campaign.name}</p>
                                <p className="text-xs text-muted-foreground">
                                  {formatRelativeTime(campaign.startDate)} • <StatusBadge status={campaign.status} />
                                </p>
                              </div>
                              <ChevronRight className="h-4 w-4 text-muted-foreground" />
                            </div>
                          ) : null;
                        })}
                      </div>
                    </div>
                  </div>
                </DialogContent>
              </Dialog>
            )}
          </TabsContent>

          {/* ======================================== */}
          {/* CAMPAIGNS TAB */}
          {/* ======================================== */}
          <TabsContent value="campaigns" className="space-y-6 mt-6">
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              {campaigns.map((campaign) => (
                <Card key={campaign.id} className="overflow-hidden">
                  <CardHeader className="pb-4">
                    <div className="flex items-start justify-between">
                      <div className="space-y-1">
                        <div className="flex items-center gap-2">
                          <StatusBadge status={campaign.status} />
                          <Badge variant="outline" className="text-xs">
                            {campaign.actorName}
                          </Badge>
                        </div>
                        <CardTitle className="text-lg mt-2">{campaign.name}</CardTitle>
                      </div>
                      <User className="h-8 w-8 text-muted-foreground/50" />
                    </div>
                  </CardHeader>
                  <CardContent className="space-y-4">
                    <p className="text-sm text-muted-foreground">{campaign.description}</p>

                    <div className="grid grid-cols-2 gap-3 text-sm">
                      <div>
                        <p className="text-xs text-muted-foreground">Started</p>
                        <p className="font-medium">{formatRelativeTime(campaign.startDate)}</p>
                      </div>
                      <div>
                        <p className="text-xs text-muted-foreground">Targets</p>
                        <div className="flex flex-wrap gap-1 mt-1">
                          {campaign.targetSectors.slice(0, 2).map((s, idx) => (
                            <Badge key={idx} variant="secondary" className="text-xs">{s}</Badge>
                          ))}
                        </div>
                      </div>
                    </div>

                    {/* Tactics */}
                    <div className="space-y-2">
                      <p className="text-xs text-muted-foreground">Observed Tactics</p>
                      <div className="space-y-1">
                        {campaign.tactics.map((tactic, idx) => (
                          <div key={idx} className="flex items-center gap-2 text-xs bg-background/30 rounded px-2 py-1.5">
                            <ChevronRight className="h-3 w-3 text-muted-foreground" />
                            {tactic}
                          </div>
                        ))}
                      </div>
                    </div>

                    {/* Milestones Timeline */}
                    {campaign.milestones.length > 0 && (
                      <div className="space-y-2">
                        <p className="text-xs text-muted-foreground">Key Milestones</p>
                        <div className="space-y-2">
                          {campaign.milestones.map((ms, idx) => (
                            <div key={idx} className="flex items-start gap-3 text-xs">
                              <div className={`mt-1 h-2 w-2 rounded-full flex-shrink-0 ${
                                ms.severity === 'critical' ? 'bg-red-500' :
                                ms.severity === 'high' ? 'bg-orange-500' :
                                'bg-yellow-500'
                              }`} />
                              <div>
                                <p className="font-medium">{ms.title}</p>
                                <p className="text-muted-foreground">{ms.date} • {ms.description}</p>
                              </div>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </CardContent>
                </Card>
              ))}
            </div>
          </TabsContent>

          {/* ======================================== */}
          {/* ALERTS TAB */}
          {/* ======================================== */}
          <TabsContent value="alerts" className="space-y-6 mt-6">
            <Card>
              <CardHeader className="pb-4">
                <div className="flex items-center justify-between">
                  <div>
                    <CardTitle className="text-base flex items-center gap-2">
                      <Bell className="h-5 w-5" />
                      Threat Intelligence Alerts
                      <Badge variant="secondary" className="ml-2">
                        {alerts.length} total
                      </Badge>
                    </CardTitle>
                    <CardDescription>
                      {unreadAlertCount} unread • {criticalAlertCount} critical
                    </CardDescription>
                  </div>
                  <Button variant="outline" size="sm" onClick={handleMarkAllRead} className="gap-2">
                    <CheckCircle2 className="h-4 w-4" />
                    Mark All Read
                  </Button>
                </div>
              </CardHeader>
              <CardContent>
                <ScrollArea className="h-[550px]">
                  <div className="space-y-3">
                    {alerts.map((alert) => (
                      <Card
                        key={alert.id}
                        className={`transition-all cursor-pointer hover:shadow-md ${
                          !alert.read ? 'border-primary/30 bg-primary/5' : 'border-border/50'
                        } ${alert.severity === 'critical' ? 'border-red-500/30' : ''}`}
                        onClick={() => handleMarkAlertRead(alert.id)}
                      >
                        <CardContent className="p-4">
                          <div className="flex items-start gap-4">
                            {/* Alert Type Icon */}
                            <div className={`h-10 w-10 rounded-lg flex items-center justify-center flex-shrink-0 ${
                              alert.type === 'zero_day' ? 'bg-red-500/20' :
                              alert.type === 'ioc_match' ? 'bg-orange-500/20' :
                              alert.type === 'kev_update' ? 'bg-yellow-500/20' :
                              alert.type === 'campaign_emerging' ? 'bg-purple-500/20' :
                              'bg-blue-500/20'
                            }`}>
                              {alert.type === 'zero_day' && <Zap className="h-5 w-5 text-red-400" />}
                              {alert.type === 'ioc_match' && <Fingerprint className="h-5 w-5 text-orange-400" />}
                              {alert.type === 'kev_update' && <Target className="h-5 w-5 text-yellow-400" />}
                              {alert.type === 'actor_activity' && <User className="h-5 w-5 text-blue-400" />}
                              {alert.type === 'campaign_emerging' && <Radio className="h-5 w-5 text-purple-400" />}
                              {alert.type === 'new_threat' && <AlertTriangle className="h-5 w-5 text-orange-400" />}
                            </div>

                            <div className="flex-1 min-w-0 space-y-2">
                              <div className="flex items-center gap-2 flex-wrap">
                                {!alert.read && (
                                  <div className="h-2 w-2 rounded-full bg-primary" />
                                )}
                                <SeverityBadge severity={alert.severity} />
                                <Badge variant="outline" className="text-xs capitalize">
                                  {alert.type.replace('_', ' ')}
                                </Badge>
                                {alert.actionable && (
                                  <Badge className="bg-green-500/20 text-green-300 border-green-500/40 text-xs">
                                    Actionable
                                  </Badge>
                                )}
                              </div>
                              
                              <p className={`font-medium ${!alert.read ? '' : 'text-muted-foreground'}`}>
                                {alert.title}
                              </p>
                              <p className="text-sm text-muted-foreground line-clamp-2">
                                {alert.description}
                              </p>

                              <div className="flex items-center gap-4 text-xs text-muted-foreground">
                                <span className="flex items-center gap-1">
                                  <Clock className="h-3 w-3" />
                                  {formatRelativeTime(alert.timestamp)}
                                </span>
                                {alert.relatedCVE && (
                                  <Badge 
                                    variant="outline" 
                                    className="font-mono text-xs cursor-pointer hover:bg-accent"
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      setSelectedCVE(alert.relatedCVE);
                                    }}
                                  >
                                    {alert.relatedCVE}
                                  </Badge>
                                )}
                                {alert.relatedAssetId && (
                                  <span className="flex items-center gap-1">
                                    <Server className="h-3 w-3" />
                                    {alert.relatedAssetId}
                                  </span>
                                )}
                              </div>
                            </div>

                            <ChevronRight className="h-5 w-5 text-muted-foreground flex-shrink-0" />
                          </div>
                        </CardContent>
                      </Card>
                    ))}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>
          </TabsContent>
        </Tabs>

        {/* CVE Detail Dialog */}
        {selectedCVE && (
          <Dialog open={!!selectedCVE} onOpenChange={() => setSelectedCVE(null)}>
            <DialogContent className="max-w-4xl max-h-[90vh] overflow-y-auto">
              <DialogHeader>
                <DialogTitle>CVE Intelligence: {selectedCVE}</DialogTitle>
                <DialogDescription>
                  Comprehensive vulnerability intelligence from multiple sources
                </DialogDescription>
              </DialogHeader>
              <CVEIntelCard
                cve={generateMockCVEDetail(selectedCVE)}
                showActions={true}
                onRemediate={(cveId) => console.log('Remediate:', cveId)}
                onExport={(cveId) => console.log('Export:', cveId)}
              />
            </DialogContent>
          </Dialog>
        )}
      </div>
    </TooltipProvider>
  );
}

// Sword icon for campaigns
function Sword({ className }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <polyline points="14.5 17.5 3 6 3 3 6 3 17.5 14.5"></polyline>
      <line x1="13" y1="19" x2="19" y2="13"></line>
      <line x1="16" y1="16" x2="20" y2="20"></line>
      <line x1="19" y1="21" x2="21" y2="19"></line>
    </svg>
  );
}

// Skull icon
function Skull({ className }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <circle cx="9" cy="12" r="1"></circle>
      <circle cx="15" cy="12" r="1"></circle>
      <path d="M8 20v2h8v-2"></path>
      <path d="M12.5 17l-.5-1-.5 1h1z"></path>
      <path d="M16 20a2 2 0 0 0 1.56-3.25 8 8 0 1 0-11.12 0A2 2 0 0 0 8 20"></path>
    </svg>
  );
}

// Ghost icon
function Ghost({ className }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M9 10h.01"></path>
      <path d="M15 10h.01"></path>
      <path d="M12 2a8 8 0 0 0-8 8v12l3-3 2 2 3-3 3 3 2-2 3 3V10a8 8 0 0 0-8-8z"></path>
    </svg>
  );
}

// Crown icon
function Crown({ className }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M2 4l3 12h14l3-12-6 7-4-7-4 7-6-7zm3 16h14"></path>
    </svg>
  );
}

// UserX icon
function UserX({ className }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"></path>
      <circle cx="9" cy="7" r="4"></circle>
      <line x1="17" y1="8" x2="23" y2="14"></line>
      <line x1="23" y1="8" x2="17" y2="14"></line>
    </svg>
  );
}

// Timeline events generator
function generateTimelineEvents(): Array<{ date: string; title: string; description: string; severity: string }> {
  return [
    {
      date: 'Today, 14:30 UTC',
      title: 'XZ Utils Backdoor Discovered (CVE-2024-3094)',
      description: 'Critical supply chain attack discovered in xz-utils. Multiple Linux distributions affected.',
      severity: 'critical',
    },
    {
      date: 'Yesterday, 22:00 UTC',
      title: 'LockBit Healthcare Campaign Intensifies',
      description: '3x increase in healthcare sector targeting by LockBit affiliates despite "off-limits" declaration.',
      severity: 'critical',
    },
    {
      date: 'Feb 16, 16:45 UTC',
      title: 'EPSS Score Update: CVE-2024-21887 Elevated',
      description: 'Ivanti EPSS exploit probability increased to 89% based on new telemetry data.',
      severity: 'high',
    },
    {
      date: 'Feb 16, 10:15 UTC',
      title: 'APT29 Reconnaissance Activity Spike',
      description: 'Increased scanning activity targeting Western government networks attributed to APT29.',
      severity: 'high',
    },
    {
      date: 'Feb 15, 18:00 UTC',
      title: 'New Microsoft SmartScreen Bypass (CVE-2024-21412)',
      description: 'CISA adds CVE-2024-21412 to KEV list. Remediation deadline: March 7, 2024.',
      severity: 'high',
    },
    {
      date: 'Feb 14, 09:00 UTC',
      title: 'Citrix ADC KEV Deadline Approaching',
      description: '5 days remaining to remediate CVE-2023-4966. 3 assets still vulnerable.',
      severity: 'medium',
    },
  ];
}

export default ThreatDashboard;
