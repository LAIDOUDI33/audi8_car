'use client';

/**
 * Attack Path Visualization Component
 * 
 * Interactive SVG-based attack graph for security operations
 * Features:
 * - Network attack graph with nodes and edges
 * - Color-coded risk levels
 * - Interactive node selection and detail panels
 * - Zoom/pan controls
 * - Path animation and stepping
 * - Export functionality
 * 
 * @version 1.0.0
 * @SECURITI Enterprise Security Audit Platform
 */

import React, { useState, useRef, useCallback, useEffect, useMemo } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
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
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/tooltip';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import {
  GitBranch,
  ArrowRight,
  Target,
  Shield,
  Zap,
  Lock,
  Unlock,
  Server,
  Database,
  Globe,
  Wifi,
  Monitor,
  Cloud,
  User,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Play,
  Pause,
  SkipForward,
  RotateCcw,
  ZoomIn,
  ZoomOut,
  Maximize2,
  Move,
  Download,
  Image,
  FileText,
  Eye,
  EyeOff,
  Layers,
  Network,
  Route,
  Crosshair,
  Info,
  ChevronRight,
  Clock,
  ShieldAlert,
  ShieldCheck,
  Radio,
  Cpu,
  HardDrive,
  Building2,
  Activity,
  ArrowUpRight,
  ArrowDownRight,
  Minus,
  Plus,
  RefreshCw,
  Filter,
  Search,
  LayoutGrid,
  List,
} from 'lucide-react';

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

export type AssetType = 
  | 'workstation'
  | 'server'
  | 'database'
  | 'domain-controller'
  | 'firewall'
  | 'router'
  | 'switch'
  | 'cloud'
  | 'web-server'
  | 'mail-server'
  | 'dns-server'
  | 'vpn'
  | 'endpoint'
  | 'iot';

export type RiskLevel = 'critical' | 'high' | 'medium' | 'low' | 'info' | 'secure';

export type AttackVector = 
  | 'network'
  | 'local'
  | 'adjacent'
  | 'physical'
  | 'phishing'
  | 'credential-theft'
  | 'exploit'
  | 'lateral-movement'
  | 'privilege-escalation'
  | 'data-exfiltration';

interface Position {
  x: number;
  y: number;
}

interface AttackNode {
  id: string;
  name: string;
  type: AssetType;
  riskLevel: RiskLevel;
  position: Position;
  ip?: string;
  os?: string;
  services?: string[];
  vulnerabilities?: number;
  compromised?: boolean;
  criticalAsset?: boolean;
  description?: string;
  cvssScore?: number;
}

interface AttackEdge {
  id: string;
  source: string;
  target: string;
  vector: AttackVector;
  probability: number; // 0-1
  exploitAvailable: boolean;
  activePath?: boolean;
  pathStep?: number;
  description?: string;
  techniques?: string[]; // MITRE ATT&CK technique IDs
}

interface AttackPath {
  id: string;
  name: string;
  nodes: string[];
  edges: string[];
  totalProbability: number;
  steps: AttackStep[];
  estimatedTime: string;
  blastRadius: number;
}

interface AttackStep {
  stepNumber: number;
  nodeId: string;
  edgeId?: string;
  action: string;
  technique: string;
  tactic: string;
  probability: number;
  timestamp?: string;
}

interface SimulationResult {
  timeline: SimulationEvent[];
  totalCompromised: number;
  totalTime: string;
  criticalAssetsAffected: string[];
}

interface SimulationEvent {
  step: number;
  nodeId: string;
  nodeName: string;
  action: string;
  timestamp: string;
  newCompromised: boolean;
}

// ============================================================================
// CONSTANTS & CONFIGURATION
// ============================================================================

const RISK_COLORS: Record<RiskLevel, { fill: string; stroke: string; glow: string }> = {
  critical: { fill: '#dc2626', stroke: '#991b1b', glow: 'rgba(220, 38, 38, 0.6)' },
  high: { fill: '#ea580c', stroke: '#c2410c', glow: 'rgba(234, 88, 12, 0.5)' },
  medium: { fill: '#ca8a04', stroke: '#a16207', glow: 'rgba(202, 138, 4, 0.4)' },
  low: { fill: '#16a34a', stroke: '#15803d', glow: 'rgba(22, 163, 74, 0.3)' },
  info: { fill: '#2563eb', stroke: '#1d4ed8', glow: 'rgba(37, 99, 235, 0.3)' },
  secure: { fill: '#059669', stroke: '#047857', glow: 'rgba(5, 150, 105, 0.3)' },
};

const ASSET_ICONS: Partial<Record<AssetType, typeof Server>> = {
  workstation: Monitor,
  server: Server,
  database: Database,
  'domain-controller': Building2,
  firewall: Shield,
  router: Wifi,
  switch: Network,
  cloud: Cloud,
  'web-server': Globe,
  'mail-server': Globe,
  'dns-server': Globe,
  vpn: Lock,
  endpoint: Monitor,
  iot: Radio,
};

const VECTOR_LABELS: Record<AttackVector, string> = {
  network: 'Network Access',
  local: 'Local Access',
  adjacent: 'Adjacent Network',
  physical: 'Physical Access',
  phishing: 'Phishing',
  'credential-theft': 'Credential Theft',
  exploit: 'Exploitation',
  'lateral-movement': 'Lateral Movement',
  'privilege-escalation': 'Privilege Escalation',
  'data-exfiltration': 'Data Exfiltration',
};

const ASSET_TYPE_LABELS: Record<AssetType, string> = {
  workstation: 'Workstation',
  server: 'Server',
  database: 'Database',
  'domain-controller': 'Domain Controller',
  firewall: 'Firewall',
  router: 'Router',
  switch: 'Switch',
  cloud: 'Cloud Service',
  'web-server': 'Web Server',
  'mail-server': 'Mail Server',
  'dns-server': 'DNS Server',
  vpn: 'VPN Gateway',
  endpoint: 'Endpoint',
  iot: 'IoT Device',
};

// ============================================================================
// MOCK DATA - Enterprise Network Topology
// ============================================================================

function generateMockAttackData(): { nodes: AttackNode[]; edges: AttackEdge[]; paths: AttackPath[] } {
  const nodes: AttackNode[] = [
    // Internet / External
    {
      id: 'internet',
      name: 'Internet',
      type: 'cloud',
      riskLevel: 'info',
      position: { x: 400, y: 50 },
      description: 'Public Internet entry point',
    },
    
    // Perimeter
    {
      id: 'firewall-ext',
      name: 'FW-EXT-01',
      type: 'firewall',
      riskLevel: 'medium',
      position: { x: 400, y: 140 },
      ip: '203.0.113.10',
      services: ['Firewall', 'NAT', 'IDS'],
      vulnerabilities: 2,
      description: 'External perimeter firewall',
      cvssScore: 5.5,
    },
    {
      id: 'dmz-web',
      name: 'WEB-DMZ-01',
      type: 'web-server',
      riskLevel: 'high',
      position: { x: 250, y: 240 },
      ip: '192.168.1.10',
      os: 'Ubuntu 20.04 LTS',
      services: ['Apache 2.4.41', 'PHP 7.4', 'MySQL'],
      vulnerabilities: 12,
      compromised: false,
      criticalAsset: true,
      description: 'Public-facing web server in DMZ',
      cvssScore: 7.8,
    },
    {
      id: 'dmz-mail',
      name: 'MAIL-DMZ-01',
      type: 'mail-server',
      riskLevel: 'high',
      position: { x: 550, y: 240 },
      ip: '192.168.1.20',
      os: 'Windows Server 2019',
      services: ['Exchange 2019', 'SMTP', 'IMAP'],
      vulnerabilities: 8,
      compromised: false,
      description: 'Email gateway in DMZ',
      cvssScore: 7.2,
    },
    
    // Internal Network
    {
      id: 'firewall-int',
      name: 'FW-INT-01',
      type: 'firewall',
      riskLevel: 'low',
      position: { x: 400, y: 340 },
      ip: '192.168.2.1',
      services: ['Firewall', 'ACL'],
      vulnerabilities: 1,
      description: 'Internal network firewall',
      cvssScore: 3.5,
    },
    {
      id: 'router-core',
      name: 'RTR-CORE-01',
      type: 'router',
      riskLevel: 'low',
      position: { x: 400, y: 430 },
      ip: '192.168.2.254',
      services: ['OSPF', 'BGP', 'VLAN'],
      vulnerabilities: 3,
      description: 'Core network router',
      cvssScore: 6.1,
    },
    
    // Domain Services
    {
      id: 'dc-primary',
      name: 'DC-CORP-01',
      type: 'domain-controller',
      riskLevel: 'critical',
      position: { x: 200, y: 530 },
      ip: '10.0.0.10',
      os: 'Windows Server 2022',
      services: ['Active Directory', 'DNS', 'Kerberos', 'LDAP'],
      vulnerabilities: 5,
      compromised: false,
      criticalAsset: true,
      description: 'Primary Domain Controller - CRITICAL ASSET',
      cvssScore: 9.8,
    },
    {
      id: 'dc-secondary',
      name: 'DC-CORP-02',
      type: 'domain-controller',
      riskLevel: 'high',
      position: { x: 350, y: 530 },
      ip: '10.0.0.11',
      os: 'Windows Server 2022',
      services: ['Active Directory', 'DNS', 'Kerberos'],
      vulnerabilities: 4,
      compromised: false,
      criticalAsset: true,
      description: 'Secondary Domain Controller',
      cvssScore: 9.8,
    },
    
    // Database Tier
    {
      id: 'db-primary',
      name: 'DB-PROD-01',
      type: 'database',
      riskLevel: 'critical',
      position: { x: 550, y: 530 },
      ip: '10.0.1.10',
      os: 'RHEL 8',
      services: ['PostgreSQL 14', 'Replication'],
      vulnerabilities: 6,
      compromised: false,
      criticalAsset: true,
      description: 'Primary Production Database - PII Data',
      cvssScore: 9.1,
    },
    {
      id: 'db-backup',
      name: 'DB-BACKUP-01',
      type: 'database',
      riskLevel: 'high',
      position: { x: 700, y: 530 },
      ip: '10.0.1.11',
      os: 'RHEL 8',
      services: ['PostgreSQL 14', 'Backup Agent'],
      vulnerabilities: 4,
      compromised: false,
      description: 'Backup Database Server',
      cvssScore: 7.5,
    },
    
    // Application Servers
    {
      id: 'app-server-1',
      name: 'APP-SRV-01',
      type: 'server',
      riskLevel: 'high',
      position: { x: 150, y: 650 },
      ip: '10.0.2.10',
      os: 'Windows Server 2019',
      services: ['IIS 10', '.NET Framework', 'WCF'],
      vulnerabilities: 15,
      compromised: false,
      description: 'Application Server 1 - Internal Web App',
      cvssScore: 7.8,
    },
    {
      id: 'app-server-2',
      name: 'APP-SRV-02',
      type: 'server',
      riskLevel: 'medium',
      position: { x: 300, y: 650 },
      ip: '10.0.2.11',
      os: 'Windows Server 2022',
      services: ['IIS 10', '.NET Core', 'Redis'],
      vulnerabilities: 8,
      compromised: false,
      description: 'Application Server 2 - API Gateway',
      cvssScore: 6.5,
    },
    
    // Workstations
    {
      id: 'ws-hr-01',
      name: 'WS-HR-001',
      type: 'workstation',
      riskLevel: 'medium',
      position: { x: 500, y: 650 },
      ip: '10.0.3.100',
      os: 'Windows 11 Pro',
      services: ['Office 365', 'Chrome', 'HR Software'],
      vulnerabilities: 18,
      compromised: false,
      description: 'HR Department Workstation',
      cvssScore: 5.2,
    },
    {
      id: 'ws-dev-01',
      name: 'WS-DEV-001',
      type: 'workstation',
      riskLevel: 'high',
      position: { x: 650, y: 650 },
      ip: '10.0.3.101',
      os: 'Windows 11 Pro',
      services: ['VS Code', 'Git', 'Docker', 'Python'],
      vulnerabilities: 22,
      compromised: false,
      description: 'Developer Workstation - Admin Rights',
      cvssScore: 7.4,
    },
    
    // VPN & Remote Access
    {
      id: 'vpn-gateway',
      name: 'VPN-GW-01',
      type: 'vpn',
      riskLevel: 'high',
      position: { x: 700, y: 340 },
      ip: '203.0.113.20',
      services: ['OpenVPN', '2FA', 'LDAP Auth'],
      vulnerabilities: 4,
      description: 'VPN Gateway for Remote Access',
      cvssScore: 6.8,
    },
    
    // IoT / OT (if applicable)
    {
      id: 'iot-sensor',
      name: 'IOT-SENSOR-01',
      type: 'iot',
      riskLevel: 'critical',
      position: { x: 100, y: 430 },
      ip: '192.168.10.50',
      services: ['Modbus', 'SNMP'],
      vulnerabilities: 28,
      compromised: false,
      description: 'Industrial Sensor - Unpatched Firmware',
      cvssScore: 9.8,
    },
  ];

  const edges: AttackEdge[] = [
    // External to perimeter
    {
      id: 'e-int-fw',
      source: 'internet',
      target: 'firewall-ext',
      vector: 'network',
      probability: 1.0,
      exploitAvailable: true,
      description: 'Internet ingress path',
      techniques: ['T1190', 'T1078'],
    },
    
    // Firewall to DMZ
    {
      id: 'e-fw-web',
      source: 'firewall-ext',
      target: 'dmz-web',
      vector: 'network',
      probability: 0.85,
      exploitAvailable: true,
      description: 'HTTP/HTTPS allowed (80, 443)',
      techniques: ['T1190', 'T1111'],
    },
    {
      id: 'e-fw-mail',
      source: 'firewall-ext',
      target: 'dmz-mail',
      vector: 'phishing',
      probability: 0.75,
      exploitAvailable: true,
      description: 'SMTP allowed (25, 587)',
      techniques: ['T1566', 'T1534'],
    },
    
    // DMZ to internal
    {
      id: 'e-web-fwint',
      source: 'dmz-web',
      target: 'firewall-int',
      vector: 'exploit',
      probability: 0.65,
      exploitAvailable: true,
      description: 'Web app vulnerability chain',
      techniques: ['T1190', 'T1505'],
    },
    {
      id: 'e-vpn-fwint',
      source: 'vpn-gateway',
      target: 'firewall-int',
      vector: 'credential-theft',
      probability: 0.55,
      exploitAvailable: true,
      description: 'VPN tunnel to internal',
      techniques: ['T1078', 'T1110'],
    },
    
    // Internal network connections
    {
      id: 'e-fwint-router',
      source: 'firewall-int',
      target: 'router-core',
      vector: 'network',
      probability: 0.90,
      exploitAvailable: false,
      description: 'Core routing path',
      techniques: ['T1048'],
    },
    {
      id: 'e-router-dc1',
      source: 'router-core',
      target: 'dc-primary',
      vector: 'lateral-movement',
      probability: 0.70,
      exploitAvailable: true,
      description: 'LDAP/Kerberos traffic',
      techniques: ['T1021', 'T1087'],
    },
    {
      id: 'e-router-dc2',
      source: 'router-core',
      target: 'dc-secondary',
      vector: 'lateral-movement',
      probability: 0.65,
      exploitAvailable: true,
      description: 'AD replication traffic',
      techniques: ['T1021', 'T1087'],
    },
    {
      id: 'e-router-db',
      source: 'router-core',
      target: 'db-primary',
      vector: 'network',
      probability: 0.60,
      exploitAvailable: true,
      description: 'Database access VLAN',
      techniques: ['T1048', 'T1188'],
    },
    {
      id: 'e-db1-db2',
      source: 'db-primary',
      target: 'db-backup',
      vector: 'network',
      probability: 0.85,
      exploitAvailable: true,
      description: 'Database replication',
      techniques: ['T1048'],
    },
    
    // Lateral movement paths
    {
      id: 'e-dc1-app1',
      source: 'dc-primary',
      target: 'app-server-1',
      vector: 'privilege-escalation',
      probability: 0.75,
      exploitAvailable: true,
      description: 'Domain admin access',
      techniques: ['T1068', 'T1078'],
    },
    {
      id: 'e-app1-ws',
      source: 'app-server-1',
      target: 'ws-hr-01',
      vector: 'lateral-movement',
      probability: 0.55,
      exploitAvailable: true,
      description: 'File share access',
      techniques: ['T1021', 'T1021.002'],
    },
    {
      id: 'e-dc1-dev',
      source: 'dc-primary',
      target: 'ws-dev-01',
      vector: 'credential-theft',
      probability: 0.65,
      exploitAvailable: true,
      description: 'Developer domain credentials',
      techniques: ['T1558', 'T1110'],
    },
    {
      id: 'e-dev-db',
      source: 'ws-dev-01',
      target: 'db-primary',
      vector: 'data-exfiltration',
      probability: 0.45,
      exploitAvailable: true,
      description: 'Direct DB connection (dev tools)',
      techniques: ['T1005', 'T1048'],
    },
    
    // IoT path
    {
      id: 'e-iot-router',
      source: 'iot-sensor',
      target: 'router-core',
      vector: 'network',
      probability: 0.80,
      exploitAvailable: true,
      description: 'IoT network segment',
      techniques: ['T0865', 'T0890'],
    },
    
    // App server to DB
    {
      id: 'e-app2-db',
      source: 'app-server-2',
      target: 'db-primary',
      vector: 'network',
      probability: 0.75,
      exploitAvailable: true,
      description: 'Application data access',
      techniques: ['T1188', 'T1005'],
    },
  ];

  const paths: AttackPath[] = [
    {
      id: 'path-1',
      name: 'Web Exploitation Chain',
      nodes: ['internet', 'firewall-ext', 'dmz-web', 'firewall-int', 'router-core', 'dc-primary', 'db-primary'],
      edges: ['e-int-fw', 'e-fw-web', 'e-web-fwint', 'e-fwint-router', 'e-router-dc1', 'e-dc1-app1', 'e-dev-db'],
      totalProbability: 0.089,
      steps: [
        { stepNumber: 1, nodeId: 'internet', action: 'Initial Access', technique: 'T1190', tactic: 'Initial Access', probability: 1.0 },
        { stepNumber: 2, nodeId: 'firewall-ext', edgeId: 'e-int-fw', action: 'Bypass perimeter firewall', technique: 'T1190', tactic: 'Initial Access', probability: 0.95 },
        { stepNumber: 3, nodeId: 'dmz-web', edgeId: 'e-fw-web', action: 'Exploit web vulnerability (CVE-2024-1234)', technique: 'T1190', tactic: 'Initial Access', probability: 0.85 },
        { stepNumber: 4, nodeId: 'firewall-int', edgeId: 'e-web-fwint', action: 'Pivot through web shell', technique: 'T1505', tactic: 'Persistence', probability: 0.65 },
        { stepNumber: 5, nodeId: 'router-core', edgeId: 'e-fwint-router', action: 'Access core network', technique: 'T1021', tactic: 'Lateral Movement', probability: 0.60 },
        { stepNumber: 6, nodeId: 'dc-primary', edgeId: 'e-router-dc1', action: 'Enumerate AD, dump credentials', technique: 'T1087', tactic: 'Credential Access', probability: 0.50 },
        { stepNumber: 7, nodeId: 'db-primary', edgeId: 'e-dev-db', action: 'Exfiltrate PII database', technique: 'T1048', tactic: 'Exfiltration', probability: 0.35 },
      ],
      estimatedTime: '4-8 hours',
      blastRadius: 12,
    },
    {
      id: 'path-2',
      name: 'Phishing → Credential Theft',
      nodes: ['internet', 'firewall-ext', 'dmz-mail', 'ws-dev-01', 'dc-primary', 'db-primary'],
      edges: ['e-int-fw', 'e-fw-mail', 'e-dc1-dev', 'e-dev-db'],
      totalProbability: 0.142,
      steps: [
        { stepNumber: 1, nodeId: 'internet', action: 'Spear phishing email', technique: 'T1566', tactic: 'Initial Access', probability: 0.75 },
        { stepNumber: 2, nodeId: 'firewall-ext', edgeId: 'e-int-fw', action: 'Email delivered', technique: 'T1566.001', tactic: 'Initial Access', probability: 0.72 },
        { stepNumber: 3, nodeId: 'dmz-mail', edgeId: 'e-fw-mail', action: 'Malicious attachment executed', technique: 'T1566.001', tactic: 'Execution', probability: 0.65 },
        { stepNumber: 4, nodeId: 'ws-dev-01', action: 'Credential harvesting malware', technique: 'T1110', tactic: 'Credential Access', probability: 0.55 },
        { stepNumber: 5, nodeId: 'dc-primary', edgeId: 'e-dc1-dev', action: 'Pass-the-hash to DC', technique: 'T1558', tactic: 'Lateral Movement', probability: 0.48 },
        { stepNumber: 6, nodeId: 'db-primary', edgeId: 'e-dev-db', action: 'Database access with stolen creds', technique: 'T1005', tactic: 'Collection', probability: 0.38 },
      ],
      estimatedTime: '2-6 hours',
      blastRadius: 8,
    },
    {
      id: 'path-3',
      name: 'VPN Compromise Path',
      nodes: ['internet', 'vpn-gateway', 'firewall-int', 'router-core', 'dc-primary', 'app-server-1', 'ws-hr-01'],
      edges: ['e-vpn-fwint', 'e-fwint-router', 'e-router-dc1', 'e-dc1-app1', 'e-app1-ws'],
      totalProbability: 0.098,
      steps: [
        { stepNumber: 1, nodeId: 'internet', action: 'Stolen VPN credentials', technique: 'T1078', tactic: 'Initial Access', probability: 0.60 },
        { stepNumber: 2, nodeId: 'vpn-gateway', action: 'VPN authentication bypass', technique: 'T1078.004', tactic: 'Initial Access', probability: 0.55 },
        { stepNumber: 3, nodeId: 'firewall-int', edgeId: 'e-vpn-fwint', action: 'Establish internal tunnel', technique: 'T1090', tactic: 'Command & Control', probability: 0.52 },
        { stepNumber: 4, nodeId: 'router-core', edgeId: 'e-fwint-router', action: 'Network reconnaissance', technique: 'T1046', tactic: 'Discovery', probability: 0.48 },
        { stepNumber: 5, nodeId: 'dc-primary', edgeId: 'e-router-dc1', action: 'Domain enumeration', technique: 'T1018', tactic: 'Discovery', probability: 0.42 },
        { stepNumber: 6, nodeId: 'app-server-1', edgeId: 'e-dc1-app1', action: 'Deploy ransomware payload', technique: 'T1486', tactic: 'Impact', probability: 0.38 },
        { stepNumber: 7, nodeId: 'ws-hr-01', edgeId: 'e-app1-ws', action: 'Lateral spread via SMB', technique: 'T1021.002', tactic: 'Lateral Movement', probability: 0.32 },
      ],
      estimatedTime: '6-12 hours',
      blastRadius: 15,
    },
    {
      id: 'path-4',
      name: 'IoT Pivot to Critical Assets',
      nodes: ['internet', 'iot-sensor', 'router-core', 'dc-primary', 'db-primary'],
      edges: ['e-iot-router', 'e-router-dc1', 'e-dev-db'],
      totalProbability: 0.176,
      steps: [
        { stepNumber: 1, nodeId: 'internet', action: 'IoT firmware exploit', technique: 'T0865', tactic: 'Initial Access', probability: 0.82 },
        { stepNumber: 2, nodeId: 'iot-sensor', action: 'Root access on unpatched device', technique: 'T0865', tactic: 'Execution', probability: 0.78 },
        { stepNumber: 3, nodeId: 'router-core', edgeId: 'e-iot-router', action: 'Pivot to corporate network', technique: 'T0890', tactic: 'Lateral Movement', probability: 0.68 },
        { stepNumber: 4, nodeId: 'dc-primary', edgeId: 'e-router-dc1', action: 'Sniff LDAP credentials', technique: 'T1040', tactic: 'Credential Access', probability: 0.55 },
        { stepNumber: 5, nodeId: 'db-primary', edgeId: 'e-dev-db', action: 'Full database compromise', technique: 'T1005', tactic: 'Collection', probability: 0.42 },
      ],
      estimatedTime: '1-3 hours',
      blastRadius: 10,
    },
  ];

  return { nodes, edges, paths };
}

// ============================================================================
// SVG COMPONENTS
// ============================================================================

interface GraphEdgeProps {
  edge: AttackEdge;
  sourceNode: AttackNode;
  targetNode: AttackNode;
  isSelected: boolean;
  isActive: boolean;
  isAnimated: boolean;
  animationProgress: number;
  onClick: () => void;
}

function GraphEdge({
  edge,
  sourceNode,
  targetNode,
  isSelected,
  isActive,
  isAnimated,
  animationProgress,
  onClick,
}: GraphEdgeProps) {
  const dx = targetNode.position.x - sourceNode.position.x;
  const dy = targetNode.position.y - sourceNode.position.y;
  const length = Math.sqrt(dx * dx + dy * dy);
  
  // Calculate control point for curved edges
  const midX = (sourceNode.position.x + targetNode.position.x) / 2;
  const midY = (sourceNode.position.y + targetNode.position.y) / 2;
  const perpX = -dy / length * 20;
  const perpY = dx / length * 20;
  
  const pathData = `M ${sourceNode.position.x} ${sourceNode.position.y} Q ${midX + perpX} ${midY + perpY} ${targetNode.position.x} ${targetNode.position.y}`;
  
  // Edge color based on probability and state
  let strokeColor = '#475569'; // default slate
  let strokeWidth = 2;
  
  if (isActive || isAnimated) {
    if (edge.probability > 0.7) {
      strokeColor = '#ef4444'; // red for high prob
    } else if (edge.probability > 0.5) {
      strokeColor = '#f97316'; // orange
    } else {
      strokeColor = '#eab308'; // yellow
    }
    strokeWidth = 3;
  }
  
  if (isSelected) {
    strokeColor = '#3b82f6'; // blue when selected
    strokeWidth = 4;
  }

  return (
    <g className="cursor-pointer" onClick={onClick}>
      {/* Glow effect for active edges */}
      {(isActive || isAnimated) && (
        <path
          d={pathData}
          fill="none"
          stroke={strokeColor}
          strokeWidth={8}
          opacity={0.2}
          strokeLinecap="round"
        />
      )}
      
      {/* Main edge line */}
      <path
        d={pathData}
        fill="none"
        stroke={strokeColor}
        strokeWidth={strokeWidth}
        strokeDasharray={isAnimated ? '8 4' : 'none'}
        className="transition-all duration-300"
        style={{
          ...(isAnimated && {
            strokeDashoffset: -animationProgress * 100,
            animation: 'dash 1s linear infinite',
          }),
        }}
      />
      
      {/* Animated particle for active paths */}
      {isAnimated && (
        <circle r={4} fill={strokeColor} opacity={0.8}>
          <animateMotion dur="2s" repeatCount="indefinite" path={pathData} />
        </circle>
      )}
      
      {/* Arrow head */}
      <polygon
        points={`0,-6 12,0 0,6`}
        fill={strokeColor}
        transform={`translate(${targetNode.position.x}, ${targetNode.position.y}) rotate(${Math.atan2(dy, dx) * 180 / Math.PI}) translate(${-30}, 0)`}
        opacity={isActive ? 1 : 0.6}
      />
      
      {/* Probability label */}
      <text
        x={midX + perpX + 10}
        y={midY + perpY - 5}
        fontSize={10}
        fill="#94a3b8"
        className="pointer-events-none select-none"
      >
        {(edge.probability * 100).toFixed(0)}%
      </text>
    </g>
  );
}

interface GraphNodeProps {
  node: AttackNode;
  isSelected: boolean;
  isInPath: boolean;
  isCompromised: boolean;
  isHighlighted: boolean;
  scale: number;
  onClick: () => void;
}

function GraphNode({
  node,
  isSelected,
  isInPath,
  isCompromised,
  isHighlighted,
  scale,
  onClick,
}: GraphNodeProps) {
  const colors = RISK_COLORS[node.riskLevel];
  const IconComponent = ASSET_ICONS[node.type] || Server;
  
  const nodeSize = node.criticalAsset ? 40 : 32;
  const pulseAnimation = isCompromised || node.riskLevel === 'critical';
  
  return (
    <g
      transform={`translate(${node.position.x}, ${node.position.y})`}
      className="cursor-pointer transition-transform duration-200 hover:scale-110"
      style={{ transformOrigin: `${node.position.x}px ${node.position.y}px` }}
      onClick={onClick}
    >
      {/* Outer glow for critical/compromised nodes */}
      {(pulseAnimation || isSelected || isHighlighted) && (
        <circle
          r={nodeSize + 8}
          fill="none"
          stroke={colors.glow}
          strokeWidth={2}
          opacity={isSelected ? 0.8 : 0.4}
          className={pulseAnimation ? 'animate-ping' : ''}
          style={{ animationDuration: '2s' }}
        />
      )}
      
      {/* Selection ring */}
      {isSelected && (
        <circle
          r={nodeSize + 5}
          fill="none"
          stroke="#3b82f6"
          strokeWidth={3}
          strokeDasharray="4 2"
        />
      )}
      
      {/* In-path indicator */}
      {isInPath && !isSelected && (
        <circle
          r={nodeSize + 4}
          fill="none"
          stroke="#f97316"
          strokeWidth={2}
          opacity={0.6}
        />
      )}
      
      {/* Main node circle */}
      <circle
        r={nodeSize}
        fill={colors.fill}
        stroke={colors.stroke}
        strokeWidth={3}
        className="transition-all duration-300"
        filter={isHighlighted ? 'url(#glow)' : undefined}
      />
      
      {/* Inner icon */}
      <foreignObject
        x={-nodeSize / 2}
        y={-nodeSize / 2}
        width={nodeSize}
        height={nodeSize}
        className="flex items-center justify-center pointer-events-none"
      >
        <div className="w-full h-full flex items-center justify-center">
          <IconComponent size={nodeSize * 0.5} className="text-white" />
        </div>
      </foreignObject>
      
      {/* Critical asset indicator */}
      {node.criticalAsset && (
        <circle
          cx={nodeSize - 5}
          cy={-(nodeSize - 5)}
          r={8}
          fill="#ef4444"
          stroke="#fff"
          strokeWidth={1.5}
        />
      )}
      
      {/* Compromised indicator */}
      {isCompromised && (
        <circle
          cx={nodeSize - 5}
          cy={nodeSize - 8}
          r={8}
          fill="#000"
          stroke="#ef4444"
          strokeWidth={1.5}
        >
          <title>Compromised</title>
        </circle>
      )}
      
      {/* Node label */}
      <text
        y={nodeSize + 16}
        textAnchor="middle"
        fontSize={11}
        fill="#e2e8f0"
        fontWeight={isSelected ? 600 : 400}
        className="pointer-events-none select-none"
      >
        {node.name}
      </text>
      
      {/* Risk badge */}
      <text
        y={nodeSize + 28}
        textAnchor="middle"
        fontSize={9}
        fill={colors.fill}
        className="pointer-events-none select-none uppercase tracking-wider"
      >
        {node.riskLevel}
      </text>
    </g>
  );
}

// ============================================================================
// MAIN COMPONENT
// ============================================================================

interface AttackPathGraphProps {
  className?: string;
  compact?: boolean;
}

export function AttackPathGraph({ className = '', compact = false }: AttackPathGraphProps) {
  // State management
  const [selectedNode, setSelectedNode] = useState<AttackNode | null>(null);
  const [selectedEdge, setSelectedEdge] = useState<AttackEdge | null>(null);
  const [selectedPath, setSelectedPath] = useState<AttackPath | null>(null);
  const [activePathIndex, setActivePathIndex] = useState<number>(0);
  const [isSimulating, setIsSimulating] = useState(false);
  const [simulationStep, setSimulationStep] = useState(0);
  const [simulationResults, setSimulationResults] = useState<SimulationResult | null>(null);
  
  // View controls
  const [scale, setScale] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [isPanning, setIsPanning] = useState(false);
  const [panStart, setPanStart] = useState({ x: 0, y: 0 });
  
  // UI state
  const [showLegend, setShowLegend] = useState(true);
  const [showDetails, setShowDetails] = useState(true);
  const [viewMode, setViewMode] = useState<'graph' | 'list'>('graph');
  const [filterRisk, setFilterRisk] = useState<RiskLevel | 'all'>('all');
  const [animationProgress, setAnimationProgress] = useState(0);
  const [isAnimating, setIsAnimating] = useState(false);
  const [showExportDialog, setShowExportDialog] = useState(false);
  
  // Refs
  const svgRef = useRef<SVGSVGElement>(null);
  const containerRef = useRef<HTMLDivElement>(null);

  // Generate mock data
  const { nodes, edges, paths } = useMemo(() => generateMockAttackData(), []);
  
  // Animation effect
  useEffect(() => {
    if (isAnimating) {
      const interval = setInterval(() => {
        setAnimationProgress((prev) => (prev >= 1 ? 0 : prev + 0.02));
      }, 50);
      return () => clearInterval(interval);
    }
  }, [isAnimating]);

  // Get current active path
  const currentPath = paths[activePathIndex] || paths[0];

  // Filtered nodes based on risk level
  const filteredNodes = useMemo(() => {
    if (filterRisk === 'all') return nodes;
    return nodes.filter((n) => n.riskLevel === filterRisk);
  }, [nodes, filterRisk]);

  // Handlers
  const handleNodeClick = useCallback((node: AttackNode) => {
    setSelectedNode(node);
    setSelectedEdge(null);
  }, []);

  const handleEdgeClick = useCallback((edge: AttackEdge) => {
    setSelectedEdge(edge);
    setSelectedNode(null);
  }, []);

  const handleZoomIn = () => setScale((s) => Math.min(s * 1.2, 3));
  const handleZoomOut = () => setScale((s) => Math.max(s / 1.2, 0.3));
  const handleResetView = () => {
    setScale(1);
    setPan({ x: 0, y: 0 });
  };

  // Pan handlers
  const handleMouseDown = (e: React.MouseEvent) => {
    if (e.button === 1 || (e.button === 0 && e.altKey)) {
      setIsPanning(true);
      setPanStart({ x: e.clientX - pan.x, y: e.clientY - pan.y });
    }
  };

  const handleMouseMove = (e: React.MouseEvent) => {
    if (isPanning) {
      setPan({ x: e.clientX - panStart.x, y: e.clientY - panStart.y });
    }
  };

  const handleMouseUp = () => setIsPanning(false);

  // Wheel zoom
  const handleWheel = (e: React.WheelEvent) => {
    e.preventDefault();
    const delta = e.deltaY > 0 ? 0.9 : 1.1;
    setScale((s) => Math.max(0.3, Math.min(3, s * delta)));
  };

  // Simulation handlers
  const startSimulation = async () => {
    setIsSimulating(true);
    setSimulationStep(0);
    
    try {
      const response = await fetch('/api/attack-paths/simulate?XTransformPort=3000', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ 
          startNode: selectedNode?.id || 'internet',
          targetNodes: nodes.filter(n => n.criticalAsset).map(n => n.id),
        }),
      });
      const result = await response.json();
      setSimulationResults(result);
    } catch (error) {
      console.error('Simulation failed:', error);
    }
  };

  const stepSimulation = () => {
    if (simulationResults && simulationStep < simulationResults.timeline.length - 1) {
      setSimulationStep((s) => s + 1);
    }
  };

  const resetSimulation = () => {
    setIsSimulating(false);
    setSimulationStep(0);
    setSimulationResults(null);
  };

  // Export handlers
  const exportAsImage = () => {
    if (svgRef.current) {
      const svgData = new XMLSerializer().serializeToString(svgRef.current);
      const canvas = document.createElement('canvas');
      const ctx = canvas.getContext('2d');
      const img = new Image();
      
      canvas.width = 1200;
      canvas.height = 800;
      
      img.onload = () => {
        if (ctx) {
          ctx.fillStyle = '#0f172a';
          ctx.fillRect(0, 0, canvas.width, canvas.height);
          ctx.drawImage(img, 0, 0);
        }
        
        const link = document.createElement('a');
        link.download = 'attack-path-graph.png';
        link.href = canvas.toDataURL();
        link.click();
      };
      
      img.src = 'data:image/svg+xml;base64,' + btoa(svgData);
      setShowExportDialog(false);
    }
  };

  // Calculate graph bounds
  const graphBounds = useMemo(() => {
    if (nodes.length === 0) return { minX: 0, minY: 0, maxX: 800, maxY: 600 };
    
    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    nodes.forEach(n => {
      minX = Math.min(minX, n.position.x);
      minY = Math.min(minY, n.position.y);
      maxX = Math.max(maxX, n.position.x);
      maxY = Math.max(maxY, n.position.y);
    });
    
    return { minX: minX - 50, minY: minY - 50, maxX: maxX + 50, maxY: maxY + 80 };
  }, [nodes]);

  const graphWidth = graphBounds.maxX - graphBounds.minX;
  const graphHeight = graphBounds.maxY - graphBounds.minY;

  return (
    <TooltipProvider delayDuration={200}>
      <Card className={`bg-slate-900 border-slate-700 ${className}`}>
        <CardHeader className="pb-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className="p-2 bg-red-500/20 rounded-lg">
                <GitBranch className="h-5 w-5 text-red-400" />
              </div>
              <div>
                <CardTitle className="text-lg text-white">Attack Path Analysis</CardTitle>
                <CardDescription className="text-slate-400">
                  Interactive threat modeling & attack surface visualization
                </CardDescription>
              </div>
            </div>
            
            {/* Toolbar */}
            <div className="flex items-center gap-2">
              {/* View Mode Toggle */}
              <div className="flex bg-slate-800 rounded-lg p-1">
                <Button
                  variant={viewMode === 'graph' ? 'default' : 'ghost'}
                  size="sm"
                  onClick={() => setViewMode('graph')}
                  className={viewMode === 'graph' ? 'bg-slate-700 text-white' : 'text-slate-400'}
                >
                  <LayoutGrid className="h-4 w-4 mr-1" />
                  Graph
                </Button>
                <Button
                  variant={viewMode === 'list' ? 'default' : 'ghost'}
                  size="sm"
                  onClick={() => setViewMode('list')}
                  className={viewMode === 'list' ? 'bg-slate-700 text-white' : 'text-slate-400'}
                >
                  <List className="h-4 w-4 mr-1" />
                  List
                </Button>
              </div>
              
              {/* Zoom Controls */}
              <div className="flex items-center gap-1 bg-slate-800 rounded-lg p-1">
                <Tooltip>
                  <TooltipTrigger asChild>
                    <Button variant="ghost" size="sm" onClick={handleZoomOut} className="text-slate-400 hover:text-white h-8 w-8 p-0">
                      <ZoomOut className="h-4 w-4" />
                    </Button>
                  </TooltipTrigger>
                  <TooltipContent>Zoom Out</TooltipContent>
                </Tooltip>
                
                <span className="text-xs text-slate-400 min-w-[50px] text-center">
                  {Math.round(scale * 100)}%
                </span>
                
                <Tooltip>
                  <TooltipTrigger asChild>
                    <Button variant="ghost" size="sm" onClick={handleZoomIn} className="text-slate-400 hover:text-white h-8 w-8 p-0">
                      <ZoomIn className="h-4 w-4" />
                    </Button>
                  </TooltipTrigger>
                  <TooltipContent>Zoom In</TooltipContent>
                </Tooltip>
                
                <Tooltip>
                  <TooltipTrigger asChild>
                    <Button variant="ghost" size="sm" onClick={handleResetView} className="text-slate-400 hover:text-white h-8 w-8 p-0">
                      <Maximize2 className="h-4 w-4" />
                    </Button>
                  </TooltipTrigger>
                  <TooltipContent>Reset View</TooltipContent>
                </Tooltip>
              </div>
              
              {/* Action Buttons */}
              <Tooltip>
                <TooltipTrigger asChild>
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => setIsAnimating(!isAnimating)}
                    className={`${isAnimating ? 'text-green-400 bg-green-500/20' : 'text-slate-400'} hover:text-white`}
                  >
                    {isAnimating ? <Pause className="h-4 w-4" /> : <Play className="h-4 w-4" />}
                  </Button>
                </TooltipTrigger>
                <TooltipContent>{isAnimating ? 'Pause Animation' : 'Play Animation'}</TooltipContent>
              </Tooltip>
              
              <Tooltip>
                <TooltipTrigger asChild>
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => setShowExportDialog(true)}
                    className="text-slate-400 hover:text-white"
                  >
                    <Download className="h-4 w-4" />
                  </Button>
                </TooltipTrigger>
                <TooltipContent>Export Graph</TooltipContent>
              </Tooltip>
              
              <Tooltip>
                <TooltipTrigger asChild>
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => setShowLegend(!showLegend)}
                    className={`text-slate-400 hover:text-white ${!showLegend ? 'bg-slate-700' : ''}`}
                  >
                    <Layers className="h-4 w-4" />
                  </Button>
                </TooltipTrigger>
                <TooltipContent>Toggle Legend</TooltipContent>
              </Tooltip>
            </div>
          </div>
          
          {/* Path Selector */}
          <div className="flex items-center gap-4 mt-4">
            <div className="flex items-center gap-2">
              <Route className="h-4 w-4 text-orange-400" />
              <span className="text-sm text-slate-400">Attack Path:</span>
              <Select value={currentPath.id} onValueChange={(v) => {
                const idx = paths.findIndex(p => p.id === v);
                setActivePathIndex(idx);
                setSelectedPath(paths[idx]);
              }}>
                <SelectTrigger className="w-[250px] bg-slate-800 border-slate-600 text-white">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent className="bg-slate-800 border-slate-600">
                  {paths.map((path) => (
                    <SelectItem key={path.id} value={path.id} className="text-white focus:bg-slate-700">
                      <div className="flex items-center gap-2">
                        <Badge variant={path.totalProbability > 0.15 ? 'destructive' : 'secondary'} className="text-xs">
                          {(path.totalProbability * 100).toFixed(1)}%
                        </Badge>
                        {path.name}
                      </div>
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            
            <div className="flex items-center gap-2">
              <Target className="h-4 w-4 text-red-400" />
              <span className="text-sm text-slate-400">Filter by Risk:</span>
              <Select value={filterRisk} onValueChange={(v) => setFilterRisk(v as RiskLevel | 'all')}>
                <SelectTrigger className="w-[130px] bg-slate-800 border-slate-600 text-white">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent className="bg-slate-800 border-slate-600">
                  <SelectItem value="all">All Levels</SelectItem>
                  <SelectItem value="critical">Critical</SelectItem>
                  <SelectItem value="high">High</SelectItem>
                  <SelectItem value="medium">Medium</SelectItem>
                  <SelectItem value="low">Low</SelectItem>
                </SelectContent>
              </Select>
            </div>
            
            {/* Current Path Stats */}
            <div className="ml-auto flex items-center gap-4">
              <div className="flex items-center gap-1">
                <Clock className="h-4 w-4 text-slate-400" />
                <span className="text-sm text-slate-400">Est. Time:</span>
                <Badge variant="outline" className="border-slate-600 text-white">{currentPath.estimatedTime}</Badge>
              </div>
              <div className="flex items-center gap-1">
                <Activity className="h-4 w-4 text-slate-400" />
                <span className="text-sm text-slate-400">Blast Radius:</span>
                <Badge variant="outline" className="border-orange-600 text-orange-400">{currentPath.blastRadius} assets</Badge>
              </div>
            </div>
          </div>
        </CardHeader>
        
        <CardContent className="p-0">
          <div className="flex">
            {/* Main Graph Area */}
            <div 
              ref={containerRef}
              className={`relative flex-1 overflow-hidden bg-slate-950/50 ${compact ? 'h-[500px]' : 'h-[650px]'}`}
              onMouseDown={handleMouseDown}
              onMouseMove={handleMouseMove}
              onMouseUp={handleMouseUp}
              onMouseLeave={handleMouseUp}
              onWheel={handleWheel}
              style={{ cursor: isPanning ? 'grabbing' : 'grab' }}
            >
              <svg
                ref={svgRef}
                width="100%"
                height="100%"
                viewBox={`${graphBounds.minX} ${graphBounds.minY} ${graphWidth} ${graphHeight}`}
                className="w-full h-full"
              >
                <defs>
                  {/* Glow filter */}
                  <filter id="glow" x="-50%" y="-50%" width="200%" height="200%">
                    <feGaussianBlur stdDeviation="4" result="coloredBlur" />
                    <feMerge>
                      <feMergeNode in="coloredBlur" />
                      <feMergeNode in="SourceGraphic" />
                    </feMerge>
                  </filter>
                  
                  {/* Arrow marker */}
                  <marker
                    id="arrowhead"
                    markerWidth="10"
                    markerHeight="7"
                    refX="9"
                    refY="3.5"
                    orient="auto"
                  >
                    <polygon points="0 0, 10 3.5, 0 7" fill="#64748b" />
                  </marker>
                  
                  {/* Gradient for background grid */}
                  <pattern id="grid" width="40" height="40" patternUnits="userSpaceOnUse">
                    <path d="M 40 0 L 0 0 0 40" fill="none" stroke="#1e293b" strokeWidth="0.5" />
                  </pattern>
                </defs>
                
                {/* Background grid */}
                <rect
                  x={graphBounds.minX}
                  y={graphBounds.minY}
                  width={graphWidth}
                  height={graphHeight}
                  fill="url(#grid)"
                />
                
                {/* Group with transform for zoom/pan */}
                <g transform={`translate(${pan.x / scale}, ${pan.y / scale}) scale(${scale})`}>
                  {/* Render edges first (behind nodes) */}
                  {edges.map((edge) => {
                    const sourceNode = nodes.find(n => n.id === edge.source);
                    const targetNode = nodes.find(n => n.id === edge.target);
                    if (!sourceNode || !targetNode) return null;
                    
                    const isActive = currentPath.edges.includes(edge.id);
                    const isAnimated = isAnimating && isActive;
                    
                    return (
                      <GraphEdge
                        key={edge.id}
                        edge={edge}
                        sourceNode={sourceNode}
                        targetNode={targetNode}
                        isSelected={selectedEdge?.id === edge.id}
                        isActive={isActive}
                        isAnimated={isAnimated}
                        animationProgress={animationProgress}
                        onClick={() => handleEdgeClick(edge)}
                      />
                    );
                  })}
                  
                  {/* Render nodes */}
                  {filteredNodes.map((node) => {
                    const isInPath = currentPath.nodes.includes(node.id);
                    const isCompromised = simulationResults
                      ? simulationStep >= simulationResults.timeline.findIndex(e => e.nodeId === node.id)
                      : false;
                    const isHighlighted = selectedPath?.nodes.includes(node.id) || false;
                    
                    return (
                      <GraphNode
                        key={node.id}
                        node={node}
                        isSelected={selectedNode?.id === node.id}
                        isInPath={isInPath}
                        isCompromised={isCompromised}
                        isHighlighted={isHighlighted}
                        scale={scale}
                        onClick={() => handleNodeClick(node)}
                      />
                    );
                  })}
                </g>
              </svg>
              
              {/* Overlay instructions */}
              <div className="absolute bottom-4 left-4 text-xs text-slate-500 bg-slate-900/80 px-3 py-2 rounded-lg">
                <span className="mr-3"><kbd className="px-1 bg-slate-700 rounded">Scroll</kbd> Zoom</span>
                <span><kbd className="px-1 bg-slate-700 rounded">Alt+Drag</kbd> Pan</span>
              </div>
            </div>
            
            {/* Side Panel - Details */}
            {showDetails && (
              <div className="w-[350px] border-l border-slate-700 bg-slate-900/80 flex flex-col">
                {/* Legend Section */}
                {showLegend && (
                  <div className="p-4 border-b border-slate-700">
                    <h4 className="text-sm font-semibold text-white mb-3 flex items-center gap-2">
                      <Layers className="h-4 w-4 text-blue-400" />
                      Legend
                    </h4>
                    
                    {/* Risk Levels */}
                    <div className="space-y-2 mb-4">
                      <p className="text-xs text-slate-400 uppercase tracking-wider">Risk Levels</p>
                      <div className="grid grid-cols-2 gap-2">
                        {(Object.entries(RISK_COLORS) as [RiskLevel, typeof RISK_COLORS.critical][]).map(([level, colors]) => (
                          <div key={level} className="flex items-center gap-2">
                            <div className="w-3 h-3 rounded-full" style={{ backgroundColor: colors.fill }} />
                            <span className="text-xs text-slate-300 capitalize">{level}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                    
                    {/* Asset Types */}
                    <div className="space-y-2 mb-4">
                      <p className="text-xs text-slate-400 uppercase tracking-wider">Asset Types</p>
                      <ScrollArea className="h-[120px]">
                        <div className="grid grid-cols-2 gap-1.5">
                          {Object.entries(ASSET_TYPE_LABELS).slice(0, 10).map(([type, label]) => {
                            const Icon = ASSET_ICONS[type as AssetType] || Server;
                            return (
                              <div key={type} className="flex items-center gap-1.5">
                                <Icon className="h-3 w-3 text-slate-400" />
                                <span className="text-xs text-slate-300 truncate">{label}</span>
                              </div>
                            );
                          })}
                        </div>
                      </ScrollArea>
                    </div>
                    
                    {/* Attack Vectors */}
                    <div className="space-y-2">
                      <p className="text-xs text-slate-400 uppercase tracking-wider">Attack Vectors</p>
                      <div className="flex flex-wrap gap-1">
                        {['network', 'phishing', 'exploit', 'lateral'].map((v) => (
                          <Badge key={v} variant="outline" className="text-xs border-slate-600 text-slate-300 py-0">
                            {VECTOR_LABELS[v as AttackVector]}
                          </Badge>
                        ))}
                      </div>
                    </div>
                  </div>
                )}
                
                {/* Selected Node Details */}
                {selectedNode && (
                  <div className="p-4 border-b border-slate-700">
                    <h4 className="text-sm font-semibold text-white mb-3 flex items-center gap-2">
                      <Info className="h-4 w-4 text-green-400" />
                      Asset Details
                    </h4>
                    
                    <div className="space-y-3">
                      <div className="flex items-start justify-between">
                        <div>
                          <p className="font-medium text-white">{selectedNode.name}</p>
                          <p className="text-xs text-slate-400">{ASSET_TYPE_LABELS[selectedNode.type]}</p>
                        </div>
                        <Badge 
                          variant={selectedNode.riskLevel === 'critical' || selectedNode.riskLevel === 'high' ? 'destructive' : 'secondary'}
                          className="capitalize"
                        >
                          {selectedNode.riskLevel}
                        </Badge>
                      </div>
                      
                      {selectedNode.ip && (
                        <div className="flex items-center gap-2 text-xs">
                          <Network className="h-3 w-3 text-slate-400" />
                          <span className="text-slate-400">IP:</span>
                          <code className="text-sky-400 bg-slate-800 px-1.5 py-0.5 rounded">{selectedNode.ip}</code>
                        </div>
                      )}
                      
                      {selectedNode.os && (
                        <div className="flex items-center gap-2 text-xs">
                          <Monitor className="h-3 w-3 text-slate-400" />
                          <span className="text-slate-400">OS:</span>
                          <span className="text-slate-300">{selectedNode.os}</span>
                        </div>
                      )}
                      
                      {selectedNode.cvssScore !== undefined && (
                        <div className="flex items-center gap-2 text-xs">
                          <ShieldAlert className="h-3 w-3 text-slate-400" />
                          <span className="text-slate-400">CVSS:</span>
                          <Badge 
                            variant={selectedNode.cvssScore >= 9 ? 'destructive' : 'outline'}
                            className="text-xs"
                                  >
                            {selectedNode.cvssScore.toFixed(1)}
                          </Badge>
                        </div>
                      )}
                      
                      {selectedNode.vulnerabilities !== undefined && (
                        <div className="flex items-center gap-2 text-xs">
                          <AlertTriangle className="h-3 w-3 text-slate-400" />
                          <span className="text-slate-400">Vulnerabilities:</span>
                          <Badge variant={selectedNode.vulnerabilities > 10 ? 'destructive' : 'secondary'} className="text-xs">
                            {selectedNode.vulnerabilities}
                          </Badge>
                        </div>
                      )}
                      
                      {selectedNode.services && selectedNode.services.length > 0 && (
                        <div>
                          <p className="text-xs text-slate-400 mb-1">Services:</p>
                          <div className="flex flex-wrap gap-1">
                            {selectedNode.services.map(s => (
                              <Badge key={s} variant="outline" className="text-xs border-slate-600 text-slate-300 py-0">
                                {s}
                              </Badge>
                            ))}
                          </div>
                        </div>
                      )}
                      
                      {selectedNode.description && (
                        <p className="text-xs text-slate-400 italic">{selectedNode.description}</p>
                      )}
                      
                      {selectedNode.criticalAsset && (
                        <div className="flex items-center gap-2 p-2 bg-red-500/10 border border-red-500/30 rounded-lg">
                          <Target className="h-4 w-4 text-red-400" />
                          <span className="text-xs text-red-400 font-medium">Critical Asset</span>
                        </div>
                      )}
                    </div>
                  </div>
                )}
                
                {/* Selected Edge Details */}
                {selectedEdge && (
                  <div className="p-4 border-b border-slate-700">
                    <h4 className="text-sm font-semibold text-white mb-3 flex items-center gap-2">
                      <ArrowRight className="h-4 w-4 text-orange-400" />
                      Attack Vector
                    </h4>
                    
                    <div className="space-y-3">
                      <div className="flex items-center justify-between">
                        <span className="text-sm text-slate-300">{VECTOR_LABELS[selectedEdge.vector]}</span>
                        <Badge variant="outline" className="border-orange-600 text-orange-400">
                          {(selectedEdge.probability * 100).toFixed(0)}% success
                        </Badge>
                      </div>
                      
                      {selectedEdge.description && (
                        <p className="text-xs text-slate-400">{selectedEdge.description}</p>
                      )}
                      
                      {selectedEdge.exploitAvailable && (
                        <div className="flex items-center gap-2 p-2 bg-yellow-500/10 border border-yellow-500/30 rounded-lg">
                          <Zap className="h-4 w-4 text-yellow-400" />
                          <span className="text-xs text-yellow-400">Known exploit available</span>
                        </div>
                      )}
                      
                      {selectedEdge.techniques && (
                        <div>
                          <p className="text-xs text-slate-400 mb-1">MITRE ATT&CK Techniques:</p>
                          <div className="flex flex-wrap gap-1">
                            {selectedEdge.techniques.map(t => (
                              <code key={t} className="text-xs text-purple-400 bg-purple-500/10 px-1.5 py-0.5 rounded">
                                {t}
                              </code>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>
                  </div>
                )}
                
                {/* Attack Path Steps */}
                <div className="flex-1 p-4 overflow-hidden flex flex-col">
                  <h4 className="text-sm font-semibold text-white mb-3 flex items-center gap-2">
                    <Route className="h-4 w-4 text-orange-400" />
                    Attack Chain Steps
                  </h4>
                  
                  <ScrollArea className="flex-1">
                    <div className="space-y-2 pr-2">
                      {currentPath.steps.map((step, idx) => {
                        const isPastStep = simulationStep > idx;
                        const isCurrentStep = simulationStep === idx;
                        
                        return (
                          <div
                            key={step.stepNumber}
                            className={`p-2.5 rounded-lg border transition-all ${
                              isCurrentStep 
                                ? 'bg-orange-500/20 border-orange-500/50' 
                                : isPastStep 
                                  ? 'bg-red-500/10 border-red-500/30' 
                                  : 'bg-slate-800/50 border-slate-700'
                            }`}
                          >
                            <div className="flex items-start gap-2">
                              <div className={`w-6 h-6 rounded-full flex items-center justify-center text-xs font-bold shrink-0 ${
                                isCurrentStep 
                                  ? 'bg-orange-500 text-white' 
                                  : isPastStep 
                                    ? 'bg-red-500 text-white' 
                                    : 'bg-slate-700 text-slate-400'
                              }`}>
                                {isPastStep ? <CheckCircle2 className="h-3.5 w-3.5" /> : step.stepNumber}
                              </div>
                              
                              <div className="flex-1 min-w-0">
                                <p className="text-xs font-medium text-white truncate">{step.action}</p>
                                <p className="text-xs text-slate-400 mt-0.5">
                                  {step.technique} • {step.tactic}
                                </p>
                                
                                <div className="flex items-center gap-2 mt-1.5">
                                  <div className="flex-1 h-1 bg-slate-700 rounded-full overflow-hidden">
                                    <div 
                                      className={`h-full rounded-full ${
                                        step.probability > 0.7 ? 'bg-red-500' : step.probability > 0.5 ? 'bg-orange-500' : 'bg-yellow-500'
                                      }`}
                                      style={{ width: `${step.probability * 100}%` }}
                                    />
                                  </div>
                                  <span className="text-xs text-slate-400">{(step.probability * 100).toFixed(0)}%</span>
                                </div>
                              </div>
                            </div>
                            
                            {idx < currentPath.steps.length - 1 && (
                              <div className="ml-3 pl-3 border-l border-slate-700 my-1" />
                            )}
                          </div>
                        );
                      })}
                    </div>
                  </ScrollArea>
                  
                  {/* Simulation Controls */}
                  <Separator className="my-3 bg-slate-700" />
                  
                  <div className="flex items-center gap-2">
                    {!isSimulating ? (
                      <Button
                        size="sm"
                        onClick={startSimulation}
                        className="flex-1 bg-gradient-to-r from-red-600 to-orange-600 hover:from-red-500 hover:to-orange-500"
                      >
                        <Play className="h-4 w-4 mr-1" />
                        Simulate Attack
                      </Button>
                    ) : (
                      <>
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={stepSimulation}
                          disabled={simulationStep >= (simulationResults?.timeline.length ?? 0) - 1}
                          className="border-slate-600 text-white hover:bg-slate-800"
                        >
                          <SkipForward className="h-4 w-4 mr-1" />
                          Next Step
                        </Button>
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={resetSimulation}
                          className="border-slate-600 text-white hover:bg-slate-800"
                        >
                          <RotateCcw className="h-4 w-4 mr-1" />
                          Reset
                        </Button>
                      </>
                    )}
                  </div>
                  
                  {simulationResults && (
                    <div className="mt-3 p-2 bg-slate-800 rounded-lg">
                      <p className="text-xs text-slate-400">
                        Step <span className="text-white font-bold">{simulationStep + 1}</span> of{' '}
                        <span className="text-white">{simulationResults.timeline.length}</span>
                      </p>
                      <p className="text-xs text-slate-400 mt-1">
                        <span className="text-red-400 font-medium">{simulationResults.totalCompromised}</span> assets compromised
                      </p>
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        </CardContent>
      </Card>
      
      {/* Export Dialog */}
      <Dialog open={showExportDialog} onOpenChange={setShowExportDialog}>
        <DialogContent className="bg-slate-900 border-slate-700 text-white sm:max-w-md">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Download className="h-5 w-5 text-blue-400" />
              Export Attack Graph
            </DialogTitle>
            <DialogDescription className="text-slate-400">
              Choose an export format for the attack path visualization
            </DialogDescription>
          </DialogHeader>
          
          <div className="grid grid-cols-2 gap-3 mt-4">
            <Button
              variant="outline"
              onClick={exportAsImage}
              className="h-24 flex-col gap-2 border-slate-600 hover:bg-slate-800 hover:border-slate-500"
            >
              <Image className="h-8 w-8 text-green-400" alt="Export as PNG icon" />
              <span>PNG Image</span>
              <span className="text-xs text-slate-500">High resolution image</span>
            </Button>
            
            <Button
              variant="outline"
              disabled
              className="h-24 flex-col gap-2 border-slate-600 hover:bg-slate-800 opacity-50 cursor-not-allowed"
            >
              <FileText className="h-8 w-8 text-blue-400" />
              <span>PDF Report</span>
              <span className="text-xs text-slate-500">Coming soon</span>
            </Button>
          </div>
          
          <div className="mt-4 p-3 bg-slate-800 rounded-lg">
            <p className="text-xs text-slate-400">
              <strong className="text-white">Note:</strong> The exported image will include the current view state, 
              including any selected paths and highlighted nodes.
            </p>
          </div>
        </DialogContent>
      </Dialog>
      
      {/* CSS for animations */}
      <style jsx global>{`
        @keyframes dash {
          to {
            stroke-dashoffset: -100;
          }
        }
      `}</style>
    </TooltipProvider>
  );
}

// Named exports
export default AttackPathGraph;

// Re-export types for external use
export type {
  AttackNode,
  AttackEdge,
  AttackPath,
  AttackStep,
  SimulationResult,
  SimulationEvent,
  Position,
};
