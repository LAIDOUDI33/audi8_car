'use client';

import React, { useState, useRef, useCallback, useEffect, useMemo } from 'react';
import {
  Shield, 
  Server, 
  Laptop, 
  Cloud, 
  Lock, 
  Unlock, 
  AlertTriangle, 
  CheckCircle2, 
  XCircle, 
  Info, 
  Zap, 
  Network,
  Network as SwitchIcon, 
  MousePointer2, 
  Move, 
  Plus, 
  Link2, 
  Trash2, 
  Search, 
  Play, 
  Pause, 
  RotateCcw, 
  Maximize2, 
  Minimize2, 
  ChevronDown, 
  ChevronUp, 
  Settings, 
  Activity, 
  Target, 
  Radio, 
  Wifi, 
  Database, 
  HardDrive, 
  Globe, 
  Building2, 
  User, 
  Users, 
  FileText, 
  Key, 
  Eye, 
  EyeOff, 
  RefreshCw, 
  Download, 
  Upload, 
  Filter, 
  Layers, 
  GitBranch, 
  ArrowRight, 
  Clock, 
  TrendingUp, 
  TrendingDown, 
  Minus, 
  Circle, 
  Square, 
  TriangleAlert, 
  Bug, 
  ShieldCheck, 
  ShieldAlert, 
  ShieldQuestion, 
  Crosshair, 
  ScanLine, 
  Radar, 
  Route, 
  MapPin, 
  Compass, 
  Navigation, 
  Gauge, 
  BarChart3, 
  PieChart, 
  LineChart, 
  AlertOctagon, 
  Ban, 
  CheckSquare, 
  SquareDot, 
  Workflow, 
  Cpu, 
  MemoryStick, 
  Monitor, 
  Smartphone, 
  Tablet, 
  Printer, 
  Camera, 
  Router, 
  Plug, 
  Unplug, 
  Power, 
  PowerOff, 
  Thermometer, 
  Flame, 
  Snowflake, 
  Droplets, 
  Wind, 
  Sun, 
  Moon, 
  Star, 
  Heart, 
  Brain, 
  Fingerprint, 
  ScanFace, 
  BadgeCheck, 
  BadgeAlert, 
  BadgeHelp, 
  Crown, 
  Medal, 
  Trophy, 
  Award, 
  Gift, 
  Package, 
  Box, 
  Archive, 
  Inbox, 
  Send, 
  ArrowUpRight, 
  ArrowDownRight, 
  ArrowLeftRight, 
  Expand, 
  Shrink, 
  Fullscreen, 
  Minimize, 
  ZoomIn, 
  ZoomOut, 
  Focus, 
  Grid3X3, 
  LayoutGrid, 
  Columns, 
  Rows, 
  Split, 
  Merge, 
  Shuffle, 
  Repeat, 
  Rewind, 
  FastForward, 
  SkipForward, 
  SkipBack, 
  Forward} from 'lucide-react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle, CardFooter } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Slider } from '@/components/ui/slider';
import { Switch as ToggleSwitch } from '@/components/ui/switch';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger, DialogFooter } from '@/components/ui/dialog';
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from '@/components/ui/tooltip';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Separator } from '@/components/ui/separator';
import { Progress } from '@/components/ui/progress';
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible';

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

type RiskLevel = 'critical' | 'high' | 'medium' | 'low' | 'info' | 'unknown';
type NodeType = 'server' | 'workstation' | 'firewall' | 'cloud' | 'database' | 'router' | 'switch' | 'iot' | 'mobile' | 'printer' | 'storage' | 'loadbalancer' | 'vpn' | 'ids' | 'siem' | 'endpoint' | 'domain' | 'user' | 'application' | 'container' | 'service' | 'api' | 'gateway' | 'proxy';
type InteractionMode = 'select' | 'pan' | 'add' | 'connect' | 'delete' | 'simulate';
type SimulationState = 'idle' | 'running' | 'paused' | 'complete';

interface Position {
  x: number;
  y: number;
}

interface NodeData {
  id: string;
  name: string;
  type: NodeType;
  position: Position;
  riskLevel: RiskLevel;
  riskScore: number;
  vulnerabilities: number;
  criticalVulns: number;
  os: string;
  ip: string;
  mac?: string;
  status: 'online' | 'offline' | 'warning' | 'maintenance';
  lastScan: string;
  compliance: string;
  dataClassification: string;
  owner: string;
  department: string;
  description: string;
  services: string[];
  openPorts: number[];
  patched: boolean;
  encryption: boolean;
  mfaEnabled: boolean;
  backupStatus: string;
  incidentCount: number;
  assetValue: 'critical' | 'high' | 'medium' | 'low';
  businessImpact: string;
  recoveryTime: number;
  recoveryPoint: number;
  dependencies: string[];
  connectedTo: string[];
  tags: string[];
  customFields: Record<string, string>;
}

interface EdgeData {
  id: string;
  source: string;
  target: string;
  type: 'network' | 'trust' | 'dataflow' | 'auth' | 'api' | 'physical';
  bandwidth?: string;
  latency?: number;
  encrypted: boolean;
  monitored: boolean;
  firewallRule?: string;
  protocol: string;
  description: string;
}

interface SimulationResult {
  compromisedNodes: string[];
  attackPath: string[];
  timeSteps: number[];
  blastRadius: number;
  criticalAssetsAffected: number;
  dataExposureRisk: string;
  estimatedDamage: string;
}

interface BreachScenario {
  id: string;
  name: string;
  description: string;
  entryPoint: string;
  attackVector: string;
  severity: RiskLevel;
  likelihood: string;
}

// ============================================================================
// CONSTANTS & CONFIGURATION
// ============================================================================

const RISK_COLORS: Record<RiskLevel, { fill: string; stroke: string; bg: string; text: string }> = {
  critical: { fill: '#dc2626', stroke: '#991b1b', bg: '#fef2f2', text: '#dc2626' },
  high: { fill: '#ea580c', stroke: '#c2410c', bg: '#fff7ed', text: '#ea580c' },
  medium: { fill: '#ca8a04', stroke: '#a16207', bg: '#fefce8', text: '#ca8a04' },
  low: { fill: '#16a34a', stroke: '#15803d', bg: '#f0fdf4', text: '#16a34a' },
  info: { fill: '#2563eb', stroke: '#1d4ed8', bg: '#eff6ff', text: '#2563eb' },
  unknown: { fill: '#71717a', stroke: '#52525b', bg: '#fafafa', text: '#71717a' },
};

const NODE_TYPE_CONFIG: Record<NodeType, { icon: React.ReactNode; color: string; label: string }> = {
  server: { icon: <Server className="w-4 h-4" />, color: '#6366f1', label: 'Server' },
  workstation: { icon: <Monitor className="w-4 h-4" />, color: '#8b5cf6', label: 'Workstation' },
  firewall: { icon: <Shield className="w-4 h-4" />, color: '#ef4444', label: 'Firewall' },
  cloud: { icon: <Cloud className="w-4 h-4" />, color: '#06b6d4', label: 'Cloud' },
  database: { icon: <Database className="w-4 h-4" />, color: '#f59e0b', label: 'Database' },
  router: { icon: <Router className="w-4 h-4" />, color: '#10b981', label: 'Router' },
  switch: { icon: <SwitchIcon className="w-4 h-4" />, color: '#14b8a6', label: 'Switch' },
  iot: { icon: <Radio className="w-4 h-4" />, color: '#ec4899', label: 'IoT Device' },
  mobile: { icon: <Smartphone className="w-4 h-4" />, color: '#a855f7', label: 'Mobile' },
  printer: { icon: <Printer className="w-4 h-4" />, color: '#78716c', label: 'Printer' },
  storage: { icon: <HardDrive className="w-4 h-4" />, color: '#0891b2', label: 'Storage' },
  loadbalancer: { icon: <Activity className="w-4 h-4" />, color: '#e11d48', label: 'Load Balancer' },
  vpn: { icon: <Lock className="w-4 h-4" />, color: '#22c55e', label: 'VPN Gateway' },
  ids: { icon: <Eye className="w-4 h-4" />, color: '#f97316', label: 'IDS/IPS' },
  siem: { icon: <Brain className="w-4 h-4" />, color: '#7c3aed', label: 'SIEM' },
  endpoint: { icon: <Laptop className="w-4 h-4" />, color: '#64748b', label: 'Endpoint' },
  domain: { icon: <Globe className="w-4 h-4" />, color: '#0ea5e9', label: 'Domain Controller' },
  user: { icon: <User className="w-4 h-4" />, color: '#84cc16', label: 'User Account' },
  application: { icon: <Package className="w-4 h-4" />, color: '#d946ef', label: 'Application' },
  container: { icon: <Box className="w-4 h-4" />, color: '#2dd4bf', label: 'Container' },
  service: { icon: <Cpu className="w-4 h-4" />, color: '#fb923c', label: 'Service' },
  api: { icon: <Plug className="w-4 h-4" />, color: '#a78bfa', label: 'API Gateway' },
  gateway: { icon: <Navigation className="w-4 h-4" />, color: '#4ade80', label: 'Gateway' },
  proxy: { icon: <Globe className="w-4 h-4" />, color: '#67e8f9', label: 'Proxy' },
};

const EDGE_TYPE_CONFIG: Record<EdgeData['type'], { color: string; dashArray?: string; width: number }> = {
  network: { color: '#94a3b8', width: 2 },
  trust: { color: '#22c55e', width: 2, dashArray: '5,5' },
  dataflow: { color: '#3b82f6', width: 2 },
  auth: { color: '#f59e0b', width: 2, dashArray: '3,3' },
  api: { color: '#a855f7', width: 1.5 },
  physical: { color: '#6b7280', width: 1, dashArray: '10,5' },
};

const CANVAS_SIZE = { width: 2000, height: 1500 };
const NODE_RADIUS = 30;
const MIN_ZOOM = 0.25;
const MAX_ZOOM = 3;
const ZOOM_STEP = 0.1;

// ============================================================================
// MOCK DATA - ENTERPRISE NETWORK TOPOLOGY (22 NODES)
// ============================================================================

const INITIAL_NODES: NodeData[] = [
  // Core Infrastructure
  {
    id: 'fw-main',
    name: 'Main Firewall',
    type: 'firewall',
    position: { x: 400, y: 300 },
    riskLevel: 'low',
    riskScore: 15,
    vulnerabilities: 2,
    criticalVulns: 0,
    os: 'Palo Alto PAN-OS 11.0',
    ip: '10.0.0.1',
    mac: '00:1A:2B:3C:4D:01',
    status: 'online',
    lastScan: '2024-01-15T08:00:00Z',
    compliance: 'SOC2 Compliant',
    dataClassification: 'Public',
    owner: 'Network Team',
    department: 'IT Infrastructure',
    description: 'Primary perimeter firewall protecting the enterprise network',
    services: ['HTTPS', 'SSH'],
    openPorts: [443, 22],
    patched: true,
    encryption: true,
    mfaEnabled: true,
    backupStatus: 'N/A',
    incidentCount: 0,
    assetValue: 'critical',
    businessImpact: 'Complete network isolation if compromised',
    recoveryTime: 4,
    recoveryPoint: 1,
    dependencies: [],
    connectedTo: ['router-core', 'ids-primary', 'internet-gateway'],
    tags: ['perimeter', 'security', 'critical'],
    customFields: { vendor: 'Palo Alto Networks', model: 'PA-5260', throughput: '52 Gbps' },
  },
  {
    id: 'router-core',
    name: 'Core Router',
    type: 'router',
    position: { x: 600, y: 300 },
    riskLevel: 'medium',
    riskScore: 35,
    vulnerabilities: 5,
    criticalVulns: 1,
    os: 'Cisco IOS XE 17.9',
    ip: '10.0.0.2',
    mac: '00:1A:2B:3C:4D:02',
    status: 'online',
    lastScan: '2024-01-14T12:00:00Z',
    compliance: 'PCI-DSS Partial',
    dataClassification: 'Internal',
    owner: 'Network Team',
    department: 'IT Infrastructure',
    description: 'Core routing device for internal traffic distribution',
    services: ['OSPF', 'BGP', 'SNMP'],
    openPorts: [161, 179],
    patched: false,
    encryption: false,
    mfaEnabled: false,
    backupStatus: 'Config Backup Daily',
    incidentCount: 2,
    assetValue: 'critical',
    businessImpact: 'Network partitioning and routing failures',
    recoveryTime: 2,
    recoveryPoint: 0.5,
    dependencies: ['fw-main'],
    connectedTo: ['fw-main', 'switch-dmz', 'switch-internal', 'switch-server'],
    tags: ['core', 'routing', 'critical'],
    customFields: { vendor: 'Cisco', model: 'Catalyst 9500', uptime: '99.999%' },
  },
  {
    id: 'ids-primary',
    name: 'Primary IDS/IPS',
    type: 'ids',
    position: { x: 400, y: 500 },
    riskLevel: 'low',
    riskScore: 20,
    vulnerabilities: 3,
    criticalVulns: 0,
    os: 'Snort 3.1',
    ip: '10.0.0.3',
    mac: '00:1A:2B:3C:4D:03',
    status: 'online',
    lastScan: '2024-01-15T06:00:00Z',
    compliance: 'NIST Compliant',
    dataClassification: 'Confidential',
    owner: 'Security Ops',
    department: 'Security',
    description: 'Intrusion detection and prevention system monitoring all traffic',
    services: ['IDS', 'IPS', 'Logging'],
    openPorts: [80, 443],
    patched: true,
    encryption: true,
    mfaEnabled: true,
    backupStatus: 'Rules Auto-sync',
    incidentCount: 45,
    assetValue: 'high',
    businessImpact: 'Blind spot for threat detection',
    recoveryTime: 1,
    recoveryPoint: 0.25,
    dependencies: ['fw-main'],
    connectedTo: ['fw-main', 'siem-corp'],
    tags: ['security', 'monitoring', 'detection'],
    customFields: { vendor: 'Open Source', ruleset: 'ET Pro', alerts_per_day: '150+' },
  },
  // DMZ Zone
  {
    id: 'web-server-01',
    name: 'Web Server 01',
    type: 'server',
    position: { x: 250, y: 600 },
    riskLevel: 'high',
    riskScore: 72,
    vulnerabilities: 12,
    criticalVulns: 3,
    os: 'Ubuntu 20.04 LTS',
    ip: '10.1.1.10',
    mac: '00:1A:2B:3C:4D:10',
    status: 'online',
    lastScan: '2024-01-13T10:00:00Z',
    compliance: 'Non-Compliant',
    dataClassification: 'Public',
    owner: 'Web Team',
    department: 'Engineering',
    description: 'Primary web server hosting corporate website and customer portal',
    services: ['Apache', 'PHP', 'MySQL Client'],
    openPorts: [80, 443, 8080, 3306],
    patched: false,
    encryption: true,
    mfaEnabled: false,
    backupStatus: 'Daily at 02:00',
    incidentCount: 8,
    assetValue: 'high',
    businessImpact: 'Customer-facing service disruption',
    recoveryTime: 4,
    recoveryPoint: 24,
    dependencies: ['switch-dmz'],
    connectedTo: ['switch-dmz', 'db-web'],
    tags: ['dmz', 'web', 'public-facing'],
    customFields: { vendor: 'Dell', model: 'PowerEdge R750', cpu: '32 cores', ram: '128GB' },
  },
  {
    id: 'web-server-02',
    name: 'Web Server 02',
    type: 'server',
    position: { x: 450, y: 600 },
    riskLevel: 'high',
    riskScore: 68,
    vulnerabilities: 10,
    criticalVulns: 2,
    os: 'Ubuntu 20.04 LTS',
    ip: '10.1.1.11',
    mac: '00:1A:2B:3C:4D:11',
    status: 'online',
    lastScan: '2024-01-13T10:00:00Z',
    compliance: 'Non-Compliant',
    dataClassification: 'Public',
    owner: 'Web Team',
    department: 'Engineering',
    description: 'Secondary web server for load balancing and failover',
    services: ['Apache', 'PHP', 'Redis Client'],
    openPorts: [80, 443, 8080, 6379],
    patched: false,
    encryption: true,
    mfaEnabled: false,
    backupStatus: 'Daily at 02:00',
    incidentCount: 5,
    assetValue: 'high',
    businessImpact: 'Reduced capacity for web services',
    recoveryTime: 4,
    recoveryPoint: 24,
    dependencies: ['switch-dmz'],
    connectedTo: ['switch-dmz', 'db-web'],
    tags: ['dmz', 'web', 'public-facing'],
    customFields: { vendor: 'Dell', model: 'PowerEdge R750', cpu: '32 cores', ram: '128GB' },
  },
  {
    id: 'lb-public',
    name: 'Public Load Balancer',
    type: 'loadbalancer',
    position: { x: 350, y: 450 },
    riskLevel: 'medium',
    riskScore: 42,
    vulnerabilities: 4,
    criticalVulns: 0,
    os: 'NGINX Plus R27',
    ip: '10.1.1.5',
    mac: '00:1A:2B:3C:4D:05',
    status: 'online',
    lastScan: '2024-01-14T14:00:00Z',
    compliance: 'SOC2 Compliant',
    dataClassification: 'Public',
    owner: 'Web Team',
    department: 'Engineering',
    description: 'Load balancer distributing traffic to web servers',
    services: ['HTTP', 'HTTPS', 'Health Checks'],
    openPorts: [80, 443],
    patched: true,
    encryption: true,
    mfaEnabled: false,
    backupStatus: 'Config Versioned',
    incidentCount: 1,
    assetValue: 'high',
    businessImpact: 'Single point of failure for web traffic',
    recoveryTime: 1,
    recoveryPoint: 0.5,
    dependencies: ['switch-dmz'],
    connectedTo: ['switch-dmz', 'web-server-01', 'web-server-02'],
    tags: ['dmz', 'load-balancing', 'availability'],
    customFields: { vendor: 'NGINX', algorithm: 'Least Connections', ssl_offload: 'Yes' },
  },
  {
    id: 'switch-dmz',
    name: 'DMZ Switch',
    type: 'switch',
    position: { x: 350, y: 550 },
    riskLevel: 'low',
    riskScore: 25,
    vulnerabilities: 2,
    criticalVulns: 0,
    os: 'Cisco NX-OS 10.2',
    ip: '10.1.1.2',
    mac: '00:1A:2B:3C:4D:04',
    status: 'online',
    lastScan: '2024-01-15T09:00:00Z',
    compliance: 'Fully Compliant',
    dataClassification: 'Internal',
    owner: 'Network Team',
    department: 'IT Infrastructure',
    description: 'Network switch for DMZ segment',
    services: ['VLAN', 'STP', 'LACP'],
    openPorts: [],
    patched: true,
    encryption: false,
    mfaEnabled: false,
    backupStatus: 'Config Backup Weekly',
    incidentCount: 0,
    assetValue: 'medium',
    businessImpact: 'DMZ network segment isolation',
    recoveryTime: 0.5,
    recoveryPoint: 0.25,
    dependencies: ['router-core'],
    connectedTo: ['router-core', 'lb-public', 'web-server-01', 'web-server-02', 'vpn-gateway'],
    tags: ['dmz', 'network', 'segmentation'],
    customFields: { vendor: 'Cisco', model: 'Nexus 3000', ports: '48x 10GbE' },
  },
  // Internal Network
  {
    id: 'switch-internal',
    name: 'Internal Switch',
    type: 'switch',
    position: { x: 700, y: 550 },
    riskLevel: 'low',
    riskScore: 18,
    vulnerabilities: 1,
    criticalVulns: 0,
    os: 'Arista EOS 4.28',
    ip: '10.0.0.10',
    mac: '00:1A:2B:3C:4D:10',
    status: 'online',
    lastScan: '2024-01-15T09:00:00Z',
    compliance: 'Fully Compliant',
    dataClassification: 'Internal',
    owner: 'Network Team',
    department: 'IT Infrastructure',
    description: 'Core switch for internal network segment',
    services: ['VLAN', 'QoS', 'PoE'],
    openPorts: [],
    patched: true,
    encryption: false,
    mfaEnabled: false,
    backupStatus: 'Config Backup Weekly',
    incidentCount: 0,
    assetValue: 'high',
    businessImpact: 'Internal connectivity loss',
    recoveryTime: 1,
    recoveryPoint: 0.5,
    dependencies: ['router-core'],
    connectedTo: ['router-core', 'workstation-cluster', 'print-server', 'phone-system'],
    tags: ['internal', 'network', 'core'],
    customFields: { vendor: 'Arista', model: '7280R3', ports: '96x 100GbE' },
  },
  {
    id: 'workstation-cluster',
    name: 'Workstation Cluster',
    type: 'workstation',
    position: { x: 900, y: 400 },
    riskLevel: 'medium',
    riskScore: 55,
    vulnerabilities: 8,
    criticalVulns: 1,
    os: 'Windows 11 Enterprise',
    ip: '10.0.1.100/24',
    mac: 'Multiple',
    status: 'online',
    lastScan: '2024-01-12T08:00:00Z',
    compliance: 'Partial Compliance',
    dataClassification: 'Internal',
    owner: 'End Users',
    department: 'Various',
    description: 'Cluster of 50+ employee workstations',
    services: ['RDP', 'SMB', 'Print Services'],
    openPorts: [3389, 139, 445],
    patched: false,
    encryption: true,
    mfaEnabled: true,
    backupStatus: 'OneDrive Sync',
    incidentCount: 23,
    assetValue: 'medium',
    businessImpact: 'Productivity loss for employees',
    recoveryTime: 8,
    recoveryPoint: 1,
    dependencies: ['switch-internal', 'domain-controller'],
    connectedTo: ['switch-internal', 'domain-controller', 'file-server'],
    tags: ['endpoints', 'workstations', 'users'],
    customFields: { count: '50+', avg_age: '3 years', antivirus: 'Defender for Endpoint' },
  },
  {
    id: 'domain-controller',
    name: 'Domain Controller',
    type: 'domain',
    position: { x: 900, y: 650 },
    riskLevel: 'critical',
    riskScore: 88,
    vulnerabilities: 6,
    criticalVulns: 2,
    os: 'Windows Server 2022',
    ip: '10.0.0.100',
    mac: '00:1A:2B:3C:4D:20',
    status: 'online',
    lastScan: '2024-01-14T06:00:00Z',
    compliance: 'Non-Compliant',
    dataClassification: 'Highly Confidential',
    owner: 'Identity Team',
    department: 'IT Operations',
    description: 'Primary Active Directory domain controller managing authentication',
    services: ['AD DS', 'DNS', 'LDAP', 'Kerberos'],
    openPorts: [53, 88, 389, 445, 636],
    patched: false,
    encryption: true,
    mfaEnabled: true,
    backupStatus: 'Hourly System State',
    incidentCount: 3,
    assetValue: 'critical',
    businessImpact: 'Complete authentication failure across enterprise',
    recoveryTime: 8,
    recoveryPoint: 1,
    dependencies: ['switch-internal'],
    connectedTo: ['switch-internal', 'workstation-cluster', 'file-server', 'app-servers'],
    tags: ['identity', 'authentication', 'critical'],
    customFields: { domain: 'corp.example.com', forest_level: '2016', users: '2500+' },
  },
  {
    id: 'file-server',
    name: 'File Server',
    type: 'storage',
    position: { x: 1100, y: 550 },
    riskLevel: 'high',
    riskScore: 65,
    vulnerabilities: 9,
    criticalVulns: 2,
    os: 'Windows Server 2022',
    ip: '10.0.0.101',
    mac: '00:1A:2B:3C:4D:21',
    status: 'online',
    lastScan: '2024-01-13T14:00:00Z',
    compliance: 'Non-Compliant',
    dataClassification: 'Confidential',
    owner: 'Storage Team',
    department: 'IT Operations',
    description: 'Centralized file storage for documents and shared resources',
    services: ['SMB', 'NFS', 'DFS'],
    openPorts: [139, 445, 2049],
    patched: false,
    encryption: true,
    mfaEnabled: false,
    backupStatus: 'Incremental Hourly, Full Daily',
    incidentCount: 12,
    assetValue: 'high',
    businessImpact: 'Data unavailability and potential data loss',
    recoveryTime: 12,
    recoveryPoint: 1,
    dependencies: ['switch-internal'],
    connectedTo: ['switch-internal', 'workstation-cluster', 'backup-server'],
    tags: ['storage', 'files', 'shares'],
    customFields: { capacity: '100TB', used: '78%', raid: 'RAID 6', nas_type: 'NetApp AFF A400' },
  },
  {
    id: 'backup-server',
    name: 'Backup Server',
    type: 'storage',
    position: { x: 1300, y: 650 },
    riskLevel: 'low',
    riskScore: 22,
    vulnerabilities: 2,
    criticalVulns: 0,
    os: 'Veeam Backup & Replication v12',
    ip: '10.0.0.102',
    mac: '00:1A:2B:3C:4D:22',
    status: 'online',
    lastScan: '2024-01-15T02:00:00Z',
    compliance: 'Fully Compliant',
    dataClassification: 'Confidential',
    owner: 'Backup Team',
    department: 'IT Operations',
    description: 'Enterprise backup solution managing all backup operations',
    services: ['Veeam', 'SMB', 'Repository'],
    openPorts: [6180, 9392],
    patched: true,
    encryption: true,
    mfaEnabled: true,
    backupStatus: 'Replicated to DR Site',
    incidentCount: 1,
    assetValue: 'high',
    businessImpact: 'Backup job failures and recovery point gaps',
    recoveryTime: 4,
    recoveryPoint: 24,
    dependencies: ['switch-internal'],
    connectedTo: ['switch-internal', 'file-server', 'db-financial', 'db-hr'],
    tags: ['backup', 'recovery', 'dr'],
    customFields: { retention: '90 days', dedup_ratio: '5:1', cloud_tier: 'AWS S3 Glacier' },
  },
  // Server Farm
  {
    id: 'switch-server',
    name: 'Server Farm Switch',
    type: 'switch',
    position: { x: 700, y: 800 },
    riskLevel: 'low',
    riskScore: 20,
    vulnerabilities: 2,
    criticalVulns: 0,
    os: 'Juniper Junos 22.2',
    ip: '10.0.0.20',
    mac: '00:1A:2B:3C:4D:30',
    status: 'online',
    lastScan: '2024-01-15T09:00:00Z',
    compliance: 'Fully Compliant',
    dataClassification: 'Internal',
    owner: 'Network Team',
    department: 'IT Infrastructure',
    description: 'Network switch for server farm segment',
    services: ['VLAN', 'LAG', 'MLAG'],
    openPorts: [],
    patched: true,
    encryption: false,
    mfaEnabled: false,
    backupStatus: 'Config Backup Weekly',
    incidentCount: 0,
    assetValue: 'medium',
    businessImpact: 'Server farm connectivity loss',
    recoveryTime: 1,
    recoveryPoint: 0.5,
    dependencies: ['router-core'],
    connectedTo: ['router-core', 'app-servers', 'db-financial', 'db-hr', 'db-web'],
    tags: ['servers', 'network', 'farm'],
    customFields: { vendor: 'Juniper', model: 'EX4300', ports: '48x 1GbE + 4x 10GbE' },
  },
  {
    id: 'app-servers',
    name: 'Application Servers',
    type: 'server',
    position: { x: 500, y: 950 },
    riskLevel: 'high',
    riskScore: 70,
    vulnerabilities: 14,
    criticalVulns: 4,
    os: 'Red Hat Enterprise Linux 8',
    ip: '10.0.2.50/24',
    mac: 'Multiple',
    status: 'warning',
    lastScan: '2024-01-10T16:00:00Z',
    compliance: 'Non-Compliant',
    dataClassification: 'Confidential',
    owner: 'App Team',
    department: 'Engineering',
    description: 'Cluster of application servers running business logic tier',
    services: ['Java/Tomcat', 'Node.js', '.NET Core'],
    openPorts: [8080, 8443, 3000, 5000],
    patched: false,
    encryption: true,
    mfaEnabled: false,
    backupStatus: 'Container Images Registry',
    incidentCount: 18,
    assetValue: 'high',
    businessImpact: 'Business application downtime',
    recoveryTime: 4,
    recoveryPoint: 2,
    dependencies: ['switch-server', 'domain-controller'],
    connectedTo: ['switch-server', 'domain-controller', 'db-financial', 'db-hr'],
    tags: ['applications', 'business-logic', 'tier-2'],
    customFields: { count: '8', orchestrator: 'Kubernetes', avg_cpu: '65%' },
  },
  {
    id: 'db-financial',
    name: 'Financial Database',
    type: 'database',
    position: { x: 800, y: 1050 },
    riskLevel: 'critical',
    riskScore: 92,
    vulnerabilities: 8,
    criticalVulns: 4,
    os: 'Oracle Linux 8',
    ip: '10.0.2.100',
    mac: '00:1A:2B:3C:4D:40',
    status: 'online',
    lastScan: '2024-01-11T10:00:00Z',
    compliance: 'SOX Non-Compliant',
    dataClassification: 'Highly Confidential',
    owner: 'DBA Team',
    department: 'Finance',
    description: 'Primary financial database containing transactions, payroll, and accounting data',
    services: ['Oracle 19c', 'TNS Listener', 'EM Express'],
    openPorts: [1521, 5500, 1158],
    patched: false,
    encryption: true,
    mfaEnabled: true,
    backupStatus: 'RMAN Every 6 Hours',
    incidentCount: 5,
    assetValue: 'critical',
    businessImpact: 'Financial reporting failure, regulatory penalties',
    recoveryTime: 24,
    recoveryPoint: 6,
    dependencies: ['switch-server'],
    connectedTo: ['switch-server', 'app-servers', 'backup-server'],
    tags: ['database', 'financial', 'pci', 'sox'],
    customFields: { vendor: 'Oracle', version: '19c EE', size: '5TB', ha_mode: 'Data Guard' },
  },
  {
    id: 'db-hr',
    name: 'HR Database',
    type: 'database',
    position: { x: 1050, y: 1050 },
    riskLevel: 'critical',
    riskScore: 85,
    vulnerabilities: 7,
    criticalVulns: 3,
    os: 'Windows Server 2022',
    ip: '10.0.2.101',
    mac: '00:1A:2B:3C:4D:41',
    status: 'online',
    lastScan: '2024-01-11T10:00:00Z',
    compliance: 'GDPR Non-Compliant',
    dataClassification: 'PII / Highly Confidential',
    owner: 'DBA Team',
    department: 'Human Resources',
    description: 'HR database containing employee PII, salaries, and performance records',
    services: ['SQL Server 2022', 'SSRS', 'SSIS'],
    openPorts: [1433, 1434, 80],
    patched: false,
    encryption: true,
    mfaEnabled: true,
    backupStatus: 'Every 4 Hours to Geo-Replicated Storage',
    incidentCount: 3,
    assetValue: 'critical',
    businessImpact: 'PII breach, GDPR fines up to 4% revenue',
    recoveryTime: 12,
    recoveryPoint: 4,
    dependencies: ['switch-server'],
    connectedTo: ['switch-server', 'app-servers', 'backup-server'],
    tags: ['database', 'hr', 'pii', 'gdpr'],
    customFields: { vendor: 'Microsoft', version: 'SQL 2022 EE', size: '2TB', encryption: 'TDE Enabled' },
  },
  {
    id: 'db-web',
    name: 'Web Content Database',
    type: 'database',
    position: { x: 150, y: 750 },
    riskLevel: 'high',
    riskScore: 62,
    vulnerabilities: 10,
    criticalVulns: 2,
    os: 'Debian 11',
    ip: '10.1.1.20',
    mac: '00:1A:2B:3C:4D:42',
    status: 'online',
    lastScan: '2024-01-13T10:00:00Z',
    compliance: 'Partially Compliant',
    dataClassification: 'Public/Internal',
    owner: 'Web Team',
    department: 'Engineering',
    description: 'Database supporting web applications in DMZ',
    services: ['PostgreSQL 15', 'pgAdmin'],
    openPorts: [5432, 80],
    patched: false,
    encryption: true,
    mfaEnabled: false,
    backupStatus: 'Daily at 03:00',
    incidentCount: 6,
    assetValue: 'medium',
    businessImpact: 'Website content and user session data loss',
    recoveryTime: 6,
    recoveryPoint: 24,
    dependencies: ['switch-dmz'],
    connectedTo: ['switch-dmz', 'web-server-01', 'web-server-02'],
    tags: ['database', 'web', 'dmz'],
    customFields: { vendor: 'PostgreSQL', version: '15.2', size: '500GB', replication: 'Streaming' },
  },
  // Cloud & Remote Access
  {
    id: 'cloud-aws',
    name: 'AWS Cloud VPC',
    type: 'cloud',
    position: { x: 1400, y: 200 },
    riskLevel: 'medium',
    riskScore: 48,
    vulnerabilities: 6,
    criticalVulns: 1,
    os: 'Amazon Linux 2023',
    ip: '172.16.0.0/16',
    mac: 'N/A',
    status: 'online',
    lastScan: '2024-01-14T18:00:00Z',
    compliance: 'SOC2 / HIPAA',
    dataClassification: 'Mixed',
    owner: 'Cloud Team',
    department: 'Cloud Operations',
    description: 'Primary AWS environment hosting cloud-native applications and workloads',
    services: ['EC2', 'S3', 'RDS', 'Lambda', 'EKS'],
    openPorts: [443, 22],
    patched: true,
    encryption: true,
    mfaEnabled: true,
    backupStatus: 'AWS Backup + Cross-Region Replication',
    incidentCount: 7,
    assetValue: 'high',
    businessImpact: 'Cloud service disruption, cost implications',
    recoveryTime: 2,
    recoveryPoint: 1,
    dependencies: ['vpn-gateway', 'internet-gateway'],
    connectedTo: ['vpn-gateway', 'internet-gateway', 'cloud-storage'],
    tags: ['cloud', 'aws', 'hybrid'],
    customFields: { region: 'us-east-1', vpc_id: 'vpc-12345', instances: '25', monthly_cost: '$45,000' },
  },
  {
    id: 'cloud-storage',
    name: 'Cloud Object Storage',
    type: 'storage',
    position: { x: 1600, y: 350 },
    riskLevel: 'medium',
    riskScore: 45,
    vulnerabilities: 4,
    criticalVulns: 1,
    os: 'AWS S3',
    ip: 'N/A',
    mac: 'N/A',
    status: 'online',
    lastScan: '2024-01-14T20:00:00Z',
    compliance: 'CIS Benchmark Partial',
    dataClassification: 'Mixed',
    owner: 'Cloud Team',
    department: 'Cloud Operations',
    description: 'S3 buckets storing backups, logs, and static assets',
    services: ['S3', 'CloudFront', 'Glacier'],
    openPorts: [443],
    patched: true,
    encryption: true,
    mfaEnabled: true,
    backupStatus: 'Versioning + Cross-Region Replication',
    incidentCount: 4,
    assetValue: 'high',
    businessImpact: 'Data exposure or loss, compliance violations',
    recoveryTime: 4,
    recoveryPoint: 0,
    dependencies: ['cloud-aws'],
    connectedTo: ['cloud-aws', 'backup-server'],
    tags: ['cloud', 'storage', 's3'],
    customFields: { total_size: '50TB', bucket_count: '45', public_buckets: '2 (flagged)' },
  },
  {
    id: 'vpn-gateway',
    name: 'VPN Gateway',
    type: 'vpn',
    position: { x: 200, y: 450 },
    riskLevel: 'medium',
    riskScore: 38,
    vulnerabilities: 4,
    criticalVulns: 1,
    os: 'FortiOS 7.2',
    ip: '10.1.0.1',
    mac: '00:1A:2B:3C:4D:50',
    status: 'online',
    lastScan: '2024-01-14T12:00:00Z',
    compliance: 'Partial Compliance',
    dataClassification: 'Internal',
    owner: 'Network Security',
    department: 'IT Infrastructure',
    description: 'Remote access VPN gateway for employees and third parties',
    services: ['IPSec', 'SSL VPN', 'MFA'],
    openPorts: [443, 500, 4500],
    patched: false,
    encryption: true,
    mfaEnabled: true,
    backupStatus: 'Config Backup Daily',
    incidentCount: 9,
    assetValue: 'high',
    businessImpact: 'Remote workforce unable to connect',
    recoveryTime: 2,
    recoveryPoint: 0.5,
    dependencies: ['switch-dmz'],
    connectedTo: ['switch-dmz', 'cloud-aws'],
    tags: ['remote-access', 'vpn', 'security'],
    customFields: { vendor: 'Fortinet', model: 'FortiGate 600F', concurrent_users: '500', vpn_type: 'SSL/IPSec' },
  },
  // Additional Assets
  {
    id: 'siem-corp',
    name: 'Corporate SIEM',
    type: 'siem',
    position: { x: 1100, y: 300 },
    riskLevel: 'low',
    riskScore: 15,
    vulnerabilities: 2,
    criticalVulns: 0,
    os: 'Splunk Enterprise 9.1',
    ip: '10.0.0.200',
    mac: '00:1A:2B:3C:4D:60',
    status: 'online',
    lastScan: '2024-01-15T04:00:00Z',
    compliance: 'Fully Compliant',
    dataClassification: 'Confidential',
    owner: 'SOC Team',
    department: 'Security Operations',
    description: 'Central security information and event management platform',
    services: ['Splunk', 'ES', 'UEBA'],
    openPorts: [8000, 8089, 9997],
    patched: true,
    encryption: true,
    mfaEnabled: true,
    backupStatus: 'Indexed Replication to DR',
    incidentCount: 0,
    assetValue: 'high',
    businessImpact: 'Loss of visibility into security events',
    recoveryTime: 8,
    recoveryPoint: 1,
    dependencies: ['ids-primary'],
    connectedTo: ['ids-primary', 'endpoint-protection'],
    tags: ['security', 'logging', 'analytics', 'soc'],
    customFields: { vendor: 'Splunk', eps: '50,000', retention: '1 year hot, 1 year warm' },
  },
  {
    id: 'endpoint-protection',
    name: 'Endpoint Protection Manager',
    type: 'endpoint',
    position: { x: 1300, y: 450 },
    riskLevel: 'low',
    riskScore: 18,
    vulnerabilities: 1,
    criticalVulns: 0,
    os: 'CrowdStrike Falcon Cloud',
    ip: '10.0.0.201',
    mac: 'N/A',
    status: 'online',
    lastScan: '2024-01-15T00:00:00Z',
    compliance: 'Fully Compliant',
    dataClassification: 'Internal',
    owner: 'Security Ops',
    department: 'Security',
    description: 'Central management console for endpoint detection and response',
    services: ['EDR', 'AV', 'Device Control'],
    openPorts: [443],
    patched: true,
    encryption: true,
    mfaEnabled: true,
    backupStatus: 'Cloud-Managed',
    incidentCount: 156,
    assetValue: 'high',
    businessImpact: 'Endpoint protection blind spots',
    recoveryTime: 1,
    recoveryPoint: 0,
    dependencies: ['siem-corp'],
    connectedTo: ['siem-corp', 'workstation-cluster'],
    tags: ['security', 'endpoints', 'edr'],
    customFields: { vendor: 'CrowdStrike', managed_endpoints: '2800', detection_rate: '99.7%' },
  },
  {
    id: 'print-server',
    name: 'Print Server',
    type: 'printer',
    position: { x: 1100, y: 700 },
    riskLevel: 'medium',
    riskScore: 52,
    vulnerabilities: 7,
    criticalVulns: 1,
    os: 'Windows Server 2019',
    ip: '10.0.1.50',
    mac: '00:1A:2B:3C:4D:70',
    status: 'online',
    lastScan: '2024-01-12T12:00:00Z',
    compliance: 'Non-Compliant',
    dataClassification: 'Internal',
    owner: 'IT Support',
    department: 'IT Operations',
    description: 'Print server managing network printers and print queues',
    services: ['Print Spooler', 'LPD', 'IPP'],
    openPorts: [9100, 631, 515],
    patched: false,
    encryption: false,
    mfaEnabled: false,
    backupStatus: 'Weekly Config Export',
    incidentCount: 2,
    assetValue: 'low',
    businessImpact: 'Printing service disruption',
    recoveryTime: 2,
    recoveryPoint: 1,
    dependencies: ['switch-internal'],
    connectedTo: ['switch-internal'],
    tags: ['printing', 'infrastructure', 'legacy'],
    customFields: { printer_count: '15', monthly_volume: '125,000 pages', vendor: 'HP/Kyocera' },
  },
  {
    id: 'phone-system',
    name: 'VoIP Phone System',
    type: 'iot',
    position: { x: 900, y: 850 },
    riskLevel: 'medium',
    riskScore: 58,
    vulnerabilities: 9,
    criticalVulns: 2,
    os: 'Cisco CUCM 14',
    ip: '10.0.1.60',
    mac: '00:1A:2B:3C:4D:80',
    status: 'warning',
    lastScan: '2024-01-11T14:00:00Z',
    compliance: 'Non-Compliant',
    dataClassification: 'Internal',
    owner: 'Telecom Team',
    department: 'Facilities',
    description: 'Unified communications manager for VoIP telephony',
    services: ['SIP', 'RTP', 'CTI', 'VM'],
    openPorts: [2000, 5060, 5061, 6970-6999],
    patched: false,
    encryption: true,
    mfaEnabled: false,
    backupStatus: 'Daily Publisher-Subscriber Sync',
    incidentCount: 4,
    assetValue: 'medium',
    businessImpact: 'Voice communication outage',
    recoveryTime: 4,
    recoveryPoint: 2,
    dependencies: ['switch-internal'],
    connectedTo: ['switch-internal'],
    tags: ['voip', 'telecom', 'iot'],
    customFields: { vendor: 'Cisco', phones: '200', call_volume: '5000/day', sip_trunks: '20' },
  },
  {
    id: 'internet-gateway',
    name: 'Internet Gateway',
    type: 'gateway',
    position: { x: 200, y: 200 },
    riskLevel: 'medium',
    riskScore: 40,
    vulnerabilities: 5,
    criticalVulns: 1,
    os: 'MikroTik RouterOS 7.8',
    ip: '203.0.113.10',
    mac: '00:1A:2B:3C:4D:90',
    status: 'online',
    lastScan: '2024-01-14T16:00:00Z',
    compliance: 'Partial Compliance',
    dataClassification: 'Public',
    owner: 'Network Team',
    department: 'IT Infrastructure',
    description: 'Border gateway providing internet connectivity and NAT',
    services: ['NAT', 'DDNS', 'QoS', 'BGP'],
    openPorts: [80, 443, 22],
    patched: false,
    encryption: true,
    mfaEnabled: false,
    backupStatus: 'Weekly Config Export',
    incidentCount: 6,
    assetValue: 'high',
    businessImpact: 'Complete internet connectivity loss',
    recoveryTime: 2,
    recoveryPoint: 1,
    dependencies: [],
    connectedTo: ['fw-main', 'cloud-aws'],
    tags: ['border', 'internet', 'external'],
    customFields: { vendor: 'MikroTik', model: 'CCR2004-16G-2S+', bandwidth: '10 Gbps', isp: 'Tier 1 Provider' },
  },
];

const INITIAL_EDGES: EdgeData[] = [
  // Perimeter connections
  { id: 'edge-1', source: 'internet-gateway', target: 'fw-main', type: 'network', bandwidth: '10 Gbps', latency: 1, encrypted: false, monitored: true, protocol: 'BGP', description: 'Primary internet uplink' },
  { id: 'edge-2', source: 'fw-main', target: 'router-core', type: 'network', bandwidth: '10 Gbps', latency: 0.5, encrypted: false, monitored: true, protocol: 'OSPF', description: 'Core backbone link' },
  { id: 'edge-3', source: 'fw-main', target: 'ids-primary', type: 'dataflow', bandwidth: '10 Gbps', latency: 0.5, encrypted: false, monitored: true, protocol: 'SPAN/Mirror', description: 'Traffic mirroring to IDS' },
  
  // DMZ connections
  { id: 'edge-4', source: 'router-core', target: 'switch-dmz', type: 'network', bandwidth: '10 Gbps', latency: 1, encrypted: false, monitored: true, protocol: '802.1Q', description: 'DMZ VLAN trunk' },
  { id: 'edge-5', source: 'switch-dmz', target: 'lb-public', type: 'network', bandwidth: '10 Gbps', latency: 0.5, encrypted: true, monitored: true, protocol: 'TCP', description: 'Load balancer connection' },
  { id: 'edge-6', source: 'lb-public', target: 'web-server-01', type: 'network', bandwidth: '1 Gbps', latency: 0.5, encrypted: true, monitored: true, protocol: 'HTTP/HTTPS', description: 'Web traffic to server 1' },
  { id: 'edge-7', source: 'lb-public', target: 'web-server-02', type: 'network', bandwidth: '1 Gbps', latency: 0.5, encrypted: true, monitored: true, protocol: 'HTTP/HTTPS', description: 'Web traffic to server 2' },
  { id: 'edge-8', source: 'switch-dmz', target: 'vpn-gateway', type: 'network', bandwidth: '1 Gbps', latency: 1, encrypted: true, monitored: true, protocol: 'IPSec/SSL', description: 'VPN gateway link' },
  { id: 'edge-9', source: 'web-server-01', target: 'db-web', type: 'dataflow', bandwidth: '1 Gbps', latency: 2, encrypted: true, monitored: true, protocol: 'TCP/5432', description: 'Database queries' },
  { id: 'edge-10', source: 'web-server-02', target: 'db-web', type: 'dataflow', bandwidth: '1 Gbps', latency: 2, encrypted: true, monitored: true, protocol: 'TCP/5432', description: 'Database queries' },
  
  // Internal connections
  { id: 'edge-11', source: 'router-core', target: 'switch-internal', type: 'network', bandwidth: '10 Gbps', latency: 1, encrypted: false, monitored: true, protocol: '802.1Q', description: 'Internal VLAN trunk' },
  { id: 'edge-12', source: 'switch-internal', target: 'workstation-cluster', type: 'network', bandwidth: '1 Gbps', latency: 1, encrypted: false, monitored: true, protocol: 'TCP/IP', description: 'Workstation access' },
  { id: 'edge-13', source: 'switch-internal', target: 'domain-controller', type: 'auth', bandwidth: '1 Gbps', latency: 1, encrypted: true, monitored: true, protocol: 'LDAP/Kerberos', description: 'Authentication traffic' },
  { id: 'edge-14', source: 'switch-internal', target: 'file-server', type: 'dataflow', bandwidth: '10 Gbps', latency: 1, encrypted: true, monitored: true, protocol: 'SMBv3', description: 'File sharing' },
  { id: 'edge-15', source: 'switch-internal', target: 'print-server', type: 'network', bandwidth: '100 Mbps', latency: 2, encrypted: false, monitored: false, protocol: 'IPP/LPD', description: 'Print spooling' },
  { id: 'edge-16', source: 'switch-internal', target: 'phone-system', type: 'network', bandwidth: '1 Gbps', latency: 5, encrypted: true, monitored: true, protocol: 'SIP/RTP', description: 'VoIP traffic' },
  
  // Workstation connections
  { id: 'edge-17', source: 'workstation-cluster', target: 'domain-controller', type: 'auth', bandwidth: '1 Gbps', latency: 2, encrypted: true, monitored: true, protocol: 'Kerberos', description: 'User authentication' },
  { id: 'edge-18', source: 'workstation-cluster', target: 'file-server', type: 'dataflow', bandwidth: '1 Gbps', latency: 2, encrypted: true, monitored: true, protocol: 'SMB', description: 'File access' },
  { id: 'edge-19', source: 'workstation-cluster', target: 'endpoint-protection', type: 'dataflow', bandwidth: '100 Mbps', latency: 5, encrypted: true, monitored: true, protocol: 'HTTPS', description: 'EDR telemetry' },
  
  // Server farm connections
  { id: 'edge-20', source: 'router-core', target: 'switch-server', type: 'network', bandwidth: '10 Gbps', latency: 1, encrypted: false, monitored: true, protocol: '802.1Q', description: 'Server VLAN trunk' },
  { id: 'edge-21', source: 'switch-server', target: 'app-servers', type: 'network', bandwidth: '10 Gbps', latency: 1, encrypted: false, monitored: true, protocol: 'TCP/IP', description: 'Application server access' },
  { id: 'edge-22', source: 'switch-server', target: 'db-financial', type: 'dataflow', bandwidth: '10 Gbps', latency: 1, encrypted: true, monitored: true, protocol: 'Oracle SQL*Net', description: 'Financial DB queries' },
  { id: 'edge-23', source: 'switch-server', target: 'db-hr', type: 'dataflow', bandwidth: '10 Gbps', latency: 1, encrypted: true, monitored: true, protocol: 'TDS', description: 'HR DB queries' },
  { id: 'edge-24', source: 'switch-server', target: 'db-web', type: 'dataflow', bandwidth: '1 Gbps', latency: 2, encrypted: true, monitored: true, protocol: 'PostgreSQL', description: 'Web DB replication' },
  
  // Application connections
  { id: 'edge-25', source: 'app-servers', target: 'domain-controller', type: 'auth', bandwidth: '1 Gbps', latency: 2, encrypted: true, monitored: true, protocol: 'LDAP/Kerberos', description: 'Service authentication' },
  { id: 'edge-26', source: 'app-servers', target: 'db-financial', type: 'dataflow', bandwidth: '10 Gbps', latency: 1, encrypted: true, monitored: true, protocol: 'JDBC/OCI', description: 'Financial data access' },
  { id: 'edge-27', source: 'app-servers', target: 'db-hr', type: 'dataflow', bandwidth: '1 Gbps', latency: 1, encrypted: true, monitored: true, protocol: 'JDBC/TDS', description: 'HR data access' },
  
  // Backup connections
  { id: 'edge-28', source: 'file-server', target: 'backup-server', type: 'dataflow', bandwidth: '10 Gbps', latency: 2, encrypted: true, monitored: true, protocol: 'Veeam', description: 'File server backup' },
  { id: 'edge-29', source: 'backup-server', target: 'db-financial', type: 'dataflow', bandwidth: '10 Gbps', latency: 2, encrypted: true, monitored: true, protocol: 'RMAN', description: 'Financial DB backup' },
  { id: 'edge-30', source: 'backup-server', target: 'db-hr', type: 'dataflow', bandwidth: '10 Gbps', latency: 2, encrypted: true, monitored: true, protocol: 'SQL Backup', description: 'HR DB backup' },
  
  // Security connections
  { id: 'edge-31', source: 'ids-primary', target: 'siem-corp', type: 'dataflow', bandwidth: '1 Gbps', latency: 5, encrypted: true, monitored: true, protocol: 'Syslog/CEF', description: 'Security event forwarding' },
  { id: 'edge-32', source: 'siem-corp', target: 'endpoint-protection', type: 'dataflow', bandwidth: '100 Mbps', latency: 5, encrypted: true, monitored: true, protocol: 'REST API', description: 'SIEM-EDR integration' },
  
  // Cloud connections
  { id: 'edge-33', source: 'vpn-gateway', target: 'cloud-aws', type: 'network', bandwidth: '1 Gbps', latency: 20, encrypted: true, monitored: true, protocol: 'AWS VPN', description: 'Hybrid cloud tunnel' },
  { id: 'edge-34', source: 'internet-gateway', target: 'cloud-aws', type: 'network', bandwidth: '10 Gbps', latency: 15, encrypted: true, monitored: true, protocol: 'Direct Connect', description: 'Cloud direct connect' },
  { id: 'edge-35', source: 'cloud-aws', target: 'cloud-storage', type: 'dataflow', bandwidth: '10 Gbps', latency: 5, encrypted: true, monitored: true, protocol: 'S3 API', description: 'Cloud storage access' },
  { id: 'edge-36', source: 'backup-server', target: 'cloud-storage', type: 'dataflow', bandwidth: '1 Gbps', latency: 30, encrypted: true, monitored: true, protocol: 'S3 API', description: 'Cloud backup target' },
];

const BREACH_SCENARIOS: BreachScenario[] = [
  {
    id: 'scenario-1',
    name: 'Phishing Attack on Finance',
    description: 'Targeted phishing campaign against finance department users leading to credential theft and lateral movement',
    entryPoint: 'workstation-cluster',
    attackVector: 'Spear Phishing -> Credential Theft -> Lateral Movement',
    severity: 'critical',
    likelihood: 'High',
  },
  {
    id: 'scenario-2',
    name: 'DMZ Web Exploitation',
    description: 'Exploitation of unpatched vulnerability in public-facing web application',
    entryPoint: 'web-server-01',
    attackVector: 'CVE Exploit -> Reverse Shell -> Privilege Escalation',
    severity: 'high',
    likelihood: 'Medium-High',
  },
  {
    id: 'scenario-3',
    name: 'VPN Gateway Compromise',
    description: 'Zero-day vulnerability exploitation in VPN appliance allowing perimeter bypass',
    entryPoint: 'vpn-gateway',
    attackVector: 'Zero-Day -> RCE -> Tunnel Establishment',
    severity: 'critical',
    likelihood: 'Low-Medium',
  },
  {
    id: 'scenario-4',
    name: 'Supply Chain Attack',
    description: 'Malicious software update distributed through application deployment pipeline',
    entryPoint: 'app-servers',
    attackVector: 'Poisoned Update -> Code Execution -> Persistence',
    severity: 'high',
    likelihood: 'Medium',
  },
  {
    id: 'scenario-5',
    name: 'Insider Threat - Privileged User',
    description: 'Malicious privileged user attempting data exfiltration from sensitive databases',
    entryPoint: 'domain-controller',
    attackVector: 'Abuse of Privilege -> Data Access -> Exfiltration',
    severity: 'critical',
    likelihood: 'Low',
  },
  {
    id: 'scenario-6',
    name: 'Ransomware Propagation',
    description: 'Ransomware infection spreading through file shares and network drives',
    entryPoint: 'workstation-cluster',
    attackVector: 'Malicious Email -> Execution -> SMB Propagation',
    severity: 'critical',
    likelihood: 'High',
  },
];

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

function getRiskIcon(level: RiskLevel): React.ReactNode {
  switch (level) {
    case 'critical':
      return <XCircle className="w-4 h-4" />;
    case 'high':
      return <AlertTriangle className="w-4 h-4" />;
    case 'medium':
      return <AlertTriangle className="w-4 h-4" />;
    case 'low':
      return <CheckCircle2 className="w-4 h-4" />;
    case 'info':
      return <Info className="w-4 h-4" />;
    default:
      return <ShieldQuestion className="w-4 h-4" />;
  }
}

function getStatusColor(status: NodeData['status']): string {
  switch (status) {
    case 'online':
      return 'bg-green-500';
    case 'offline':
      return 'bg-red-500';
    case 'warning':
      return 'bg-yellow-500';
    case 'maintenance':
      return 'bg-blue-500';
    default:
      return 'bg-gray-500';
  }
}

function getAssetValueColor(value: NodeData['assetValue']): string {
  switch (value) {
    case 'critical':
      return 'text-red-600 bg-red-50 border-red-200';
    case 'high':
      return 'text-orange-600 bg-orange-50 border-orange-200';
    case 'medium':
      return 'text-yellow-600 bg-yellow-50 border-yellow-200';
    case 'low':
      return 'text-green-600 bg-green-50 border-green-200';
    default:
      return 'text-gray-600 bg-gray-50 border-gray-200';
  }
}

function formatTimestamp(isoString: string): string {
  const date = new Date(isoString);
  return date.toLocaleDateString('en-US', {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function calculateDistance(pos1: Position, pos2: Position): number {
  return Math.sqrt(Math.pow(pos2.x - pos1.x, 2) + Math.pow(pos2.y - pos1.y, 2));
}

// BFS Algorithm for Attack Path Simulation
function simulateAttackPath(
  startNodeId: string,
  nodes: NodeData[],
  edges: EdgeData[],
  maxSteps: number = 10
): SimulationResult {
  const adjacencyList = new Map<string, Array<{ node: string; edge: string }>>();
  
  edges.forEach(edge => {
    if (!adjacencyList.has(edge.source)) {
      adjacencyList.set(edge.source, []);
    }
    if (!adjacencyList.has(edge.target)) {
      adjacencyList.set(edge.target, []);
    }
    adjacencyList.get(edge.source)?.push({ node: edge.target, edge: edge.id });
    adjacencyList.get(edge.target)?.push({ node: edge.source, edge: edge.id });
  });

  const visited = new Set<string>();
  const queue: Array<{ nodeId: string; path: string[]; step: number }> = [{ 
    nodeId: startNodeId, 
    path: [startNodeId], 
    step: 0 
  }];
  const compromisedNodes: string[] = [];
  const attackPaths: string[][] = [];
  const timeSteps: number[] = [];

  while (queue.length > 0) {
    const current = queue.shift()!;
    
    if (visited.has(current.nodeId)) continue;
    
    visited.add(current.nodeId);
    compromisedNodes.push(current.nodeId);
    attackPaths.push(current.path);
    timeSteps.push(current.step);

    if (current.step >= maxSteps) continue;

    const neighbors = adjacencyList.get(current.nodeId) || [];
    const node = nodes.find(n => n.id === current.nodeId);
    
    neighbors.forEach(neighbor => {
      if (!visited.has(neighbor.node)) {
        const neighborNode = nodes.find(n => n.id === neighbor.node);
        // Probability of compromise based on risk score
        const compromiseProbability = neighborNode ? (neighborNode.riskScore / 100) : 0.5;
        const randomFactor = Math.random();
        
        if (randomFactor < compromiseProbability || current.step === 0) {
          queue.push({
            nodeId: neighbor.node,
            path: [...current.path, neighbor.node],
            step: current.step + 1,
          });
        }
      }
    });
  }

  const criticalAssetsCompromised = compromisedNodes.filter(id => {
    const node = nodes.find(n => n.id === id);
    return node?.assetValue === 'critical';
  }).length;

  const hasPIIData = compromisedNodes.some(id => {
    const node = nodes.find(n => n.id === id);
    return node?.dataClassification.includes('PII') || node?.dataClassification.includes('Highly Confidential');
  });

  let dataExposureRisk = 'Low';
  if (hasPIIData && criticalAssetsCompromised > 0) {
    dataExposureRisk = 'Critical';
  } else if (hasPIIData || criticalAssetsCompromised > 0) {
    dataExposureRisk = 'High';
  } else if (compromisedNodes.length > 5) {
    dataExposureRisk = 'Medium';
  }

  let estimatedDamage = 'Minimal ($0 - $10K)';
  const damageEstimate = compromisedNodes.length * criticalAssetsCompromised * 50000;
  if (damageEstimate > 1000000) {
    estimatedDamage = `Severe ($${Math.round(damageEstimate / 1000000)}M+)`;
  } else if (damageEstimate > 100000) {
    estimatedDamage = `Significant ($${Math.round(damageEstimate / 1000)}K)`;
  } else if (damageEstimate > 10000) {
    estimatedDamage = `Moderate ($${Math.round(damageEstimate / 1000)}K)`;
  }

  return {
    compromisedNodes,
    attackPath: attackPaths[attackPaths.length - 1] || [startNodeId],
    timeSteps,
    blastRadius: compromisedNodes.length,
    criticalAssetsAffected: criticalAssetsCompromised,
    dataExposureRisk,
    estimatedDamage,
  };
}

// Calculate blast radius for a given node
function calculateBlastRadius(
  nodeId: string,
  nodes: NodeData[],
  edges: EdgeData[],
  depth: number = 3
): { affected: string[]; radius: number; riskScore: number } {
  const result = simulateAttackPath(nodeId, nodes, edges, depth);
  const totalRiskScore = result.compromisedNodes.reduce((sum, id) => {
    const node = nodes.find(n => n.id === id);
    return sum + (node?.riskScore || 0);
  }, 0);

  return {
    affected: result.compromisedNodes,
    radius: result.blastRadius,
    riskScore: Math.round(totalRiskScore / result.compromisedNodes.length),
  };
}

// ============================================================================
// MAIN COMPONENT
// ============================================================================

export default function DigitalTwin() {
  // ==========================================================================
  // STATE MANAGEMENT
  // ==========================================================================

  // Canvas state
  const [nodes, setNodes] = useState<NodeData[]>(INITIAL_NODES);
  const [edges, setEdges] = useState<EdgeData[]>(INITIAL_EDGES);
  const [zoom, setZoom] = useState(0.8);
  const [pan, setPan] = useState<Position>({ x: 100, y: 50 });

  // Interaction state
  const [mode, setMode] = useState<InteractionMode>('select');
  const [selectedNode, setSelectedNode] = useState<string | null>(null);
  const [selectedEdge, setSelectedEdge] = useState<string | null>(null);
  const [hoveredNode, setHoveredNode] = useState<string | null>(null);
  const [draggingNode, setDraggingNode] = useState<string | null>(null);
  const [connectingFrom, setConnectingFrom] = useState<string | null>(null);

  // UI state
  const [showNodePanel, setShowNodePanel] = useState(false);
  const [showSimulationPanel, setShowSimulationPanel] = useState(false);
  const [showLegend, setShowLegend] = useState(true);
  const [showMinimap, setShowMinimap] = useState(true);
  const [searchQuery, setSearchQuery] = useState('');
  const [filterType, setFilterType] = useState<NodeType | 'all'>('all');
  const [filterRisk, setFilterRisk] = useState<RiskLevel | 'all'>('all');

  // Simulation state
  const [simulationState, setSimulationState] = useState<SimulationState>('idle');
  const [simulationResult, setSimulationResult] = useState<SimulationResult | null>(null);
  const [selectedScenario, setSelectedScenario] = useState<BreachScenario | null>(null);
  const [simulationStep, setSimulationStep] = useState(0);
  const [simulationSpeed, setSimulationSpeed] = useState(500);

  // Refs
  const svgRef = useRef<SVGSVGElement>(null);
  const canvasRef = useRef<HTMLDivElement>(null);
  const isPanningRef = useRef(false);
  const panStartRef = useRef<Position>({ x: 0, y: 0 });
  const animationFrameRef = useRef<number | null>(null);

  // ==========================================================================
  // COMPUTED VALUES
  // ==========================================================================

  const filteredNodes = useMemo(() => {
    return nodes.filter(node => {
      const matchesSearch = searchQuery === '' || 
        node.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
        node.ip.includes(searchQuery) ||
        node.type.toLowerCase().includes(searchQuery.toLowerCase());
      const matchesType = filterType === 'all' || node.type === filterType;
      const matchesRisk = filterRisk === 'all' || node.riskLevel === filterRisk;
      return matchesSearch && matchesType && matchesRisk;
    });
  }, [nodes, searchQuery, filterType, filterRisk]);

  const selectedNodeData = useMemo(() => {
    return selectedNode ? nodes.find(n => n.id === selectedNode) : null;
  }, [selectedNode, nodes]);

  const selectedEdgeData = useMemo(() => {
    return selectedEdge ? edges.find(e => e.id === selectedEdge) : null;
  }, [selectedEdge, edges]);

  const networkStats = useMemo(() => {
    const totalNodes = nodes.length;
    const totalEdges = edges.length;
    const riskDistribution = {
      critical: nodes.filter(n => n.riskLevel === 'critical').length,
      high: nodes.filter(n => n.riskLevel === 'high').length,
      medium: nodes.filter(n => n.riskLevel === 'medium').length,
      low: nodes.filter(n => n.riskLevel === 'low').length,
      info: nodes.filter(n => n.riskLevel === 'info').length,
    };
    const avgRiskScore = Math.round(nodes.reduce((sum, n) => sum + n.riskScore, 0) / totalNodes);
    const totalVulnerabilities = nodes.reduce((sum, n) => sum + n.vulnerabilities, 0);
    const criticalVulns = nodes.reduce((sum, n) => sum + n.criticalVulns, 0);
    const onlineNodes = nodes.filter(n => n.status === 'online').length;

    return {
      totalNodes,
      totalEdges,
      riskDistribution,
      avgRiskScore,
      totalVulnerabilities,
      criticalVulns,
      onlineNodes,
      onlinePercentage: Math.round((onlineNodes / totalNodes) * 100),
    };
  }, [nodes, edges]);

  // ==========================================================================
  // EVENT HANDLERS
  // ==========================================================================

  const handleZoomIn = useCallback(() => {
    setZoom(prev => Math.min(prev + ZOOM_STEP, MAX_ZOOM));
  }, []);

  const handleZoomOut = useCallback(() => {
    setZoom(prev => Math.max(prev - ZOOM_STEP, MIN_ZOOM));
  }, []);

  const handleZoomReset = useCallback(() => {
    setZoom(0.8);
    setPan({ x: 100, y: 50 });
  }, []);

  const handleWheel = useCallback((e: React.WheelEvent) => {
    e.preventDefault();
    const delta = e.deltaY > 0 ? -ZOOM_STEP : ZOOM_STEP;
    setZoom(prev => Math.min(Math.max(prev + delta, MIN_ZOOM), MAX_ZOOM));
  }, []);

  const handleMouseDown = useCallback((e: React.MouseEvent) => {
    if (e.button === 0) { // Left click
      if (mode === 'pan') {
        isPanningRef.current = true;
        panStartRef.current = { x: e.clientX - pan.x, y: e.clientY - pan.y };
      } else if (mode === 'select') {
        // Deselect when clicking empty space
        const target = e.target as SVGElement;
        if (target.tagName === 'svg' || target.tagName === 'g' || target.id === 'canvas-background') {
          setSelectedNode(null);
          setSelectedEdge(null);
          setShowNodePanel(false);
        }
      }
    }
  }, [mode, pan]);

  const handleMouseMove = useCallback((e: React.MouseEvent) => {
    if (isPanningRef.current) {
      setPan({
        x: e.clientX - panStartRef.current.x,
        y: e.clientY - panStartRef.current.y,
      });
    }

    if (draggingNode) {
      const svgRect = svgRef.current?.getBoundingClientRect();
      if (svgRect) {
        const newX = (e.clientX - svgRect.left - pan.x) / zoom;
        const newY = (e.clientY - svgRect.top - pan.y) / zoom;
        
        setNodes(prev => prev.map(node => 
          node.id === draggingNode 
            ? { ...node, position: { x: Math.max(50, Math.min(newX, CANVAS_SIZE.width - 50)), y: Math.max(50, Math.min(newY, CANVAS_SIZE.height - 50)) } }
            : node
        ));
      }
    }
  }, [draggingNode, zoom, pan]);

  const handleMouseUp = useCallback(() => {
    isPanningRef.current = false;
    setDraggingNode(null);
  }, []);

  const handleNodeClick = useCallback((nodeId: string, e: React.MouseEvent) => {
    e.stopPropagation();
    
    switch (mode) {
      case 'select':
        setSelectedNode(nodeId);
        setSelectedEdge(null);
        setShowNodePanel(true);
        break;
      case 'connect':
        if (!connectingFrom) {
          setConnectingFrom(nodeId);
        } else if (connectingFrom !== nodeId) {
          // Create new edge
          const newEdge: EdgeData = {
            id: `edge-${Date.now()}`,
            source: connectingFrom,
            target: nodeId,
            type: 'network',
            encrypted: false,
            monitored: false,
            protocol: 'TCP/IP',
            description: 'Manually created connection',
          };
          setEdges(prev => [...prev, newEdge]);
          setConnectingFrom(null);
        }
        break;
      case 'delete':
        setNodes(prev => prev.filter(n => n.id !== nodeId));
        setEdges(prev => prev.filter(e => e.source !== nodeId && e.target !== nodeId));
        if (selectedNode === nodeId) {
          setSelectedNode(null);
          setShowNodePanel(false);
        }
        break;
      default:
        break;
    }
  }, [mode, connectingFrom, selectedNode]);

  const handleNodeDragStart = useCallback((nodeId: string, e: React.MouseEvent) => {
    if (mode === 'select' || mode === 'pan') {
      e.stopPropagation();
      setDraggingNode(nodeId);
      setSelectedNode(nodeId);
    }
  }, [mode]);

  const handleEdgeClick = useCallback((edgeId: string, e: React.MouseEvent) => {
    e.stopPropagation();
    if (mode === 'select') {
      setSelectedEdge(edgeId);
      setSelectedNode(null);
    } else if (mode === 'delete') {
      setEdges(prev => prev.filter(edge => edge.id !== edgeId));
      setSelectedEdge(null);
    }
  }, [mode]);

  const handleCanvasDoubleClick = useCallback((e: React.MouseEvent) => {
    if (mode === 'add') {
      const svgRect = svgRef.current?.getBoundingClientRect();
      if (svgRect) {
        const x = (e.clientX - svgRect.left - pan.x) / zoom;
        const y = (e.clientY - svgRect.top - pan.y) / zoom;
        
        const newNode: NodeData = {
          id: `node-${Date.now()}`,
          name: `New Asset ${nodes.length + 1}`,
          type: 'server',
          position: { x: Math.round(x), y: Math.round(y) },
          riskLevel: 'unknown',
          riskScore: 50,
          vulnerabilities: 0,
          criticalVulns: 0,
          os: 'Unknown',
          ip: '0.0.0.0',
          status: 'offline',
          lastScan: new Date().toISOString(),
          compliance: 'Not Assessed',
          dataClassification: 'Unclassified',
          owner: 'Unassigned',
          department: 'Unassigned',
          description: 'Newly added asset',
          services: [],
          openPorts: [],
          patched: false,
          encryption: false,
          mfaEnabled: false,
          backupStatus: 'Not Configured',
          incidentCount: 0,
          assetValue: 'medium',
          businessImpact: 'Not Assessed',
          recoveryTime: 0,
          recoveryPoint: 0,
          dependencies: [],
          connectedTo: [],
          tags: ['new'],
          customFields: {},
        };
        
        setNodes(prev => [...prev, newNode]);
      }
    }
  }, [mode, zoom, pan, nodes.length]);

  const runSimulation = useCallback(() => {
    if (!selectedNode && !selectedScenario) return;

    const entryPoint = selectedScenario?.entryPoint || selectedNode;
    if (!entryPoint) return;

    setSimulationState('running');
    setSimulationStep(0);
    setShowSimulationPanel(true);

    // Animate simulation steps
    let step = 0;
    const maxSteps = 10;

    const animateStep = () => {
      if (step <= maxSteps) {
        const result = simulateAttackPath(entryPoint!, nodes, edges, step);
        setSimulationResult(result);
        setSimulationStep(step);
        step++;
        animationFrameRef.current = window.setTimeout(animateStep, simulationSpeed);
      } else {
        setSimulationState('complete');
      }
    };

    animateStep();
  }, [selectedNode, selectedScenario, nodes, edges, simulationSpeed]);

  const pauseSimulation = useCallback(() => {
    setSimulationState('paused');
    if (animationFrameRef.current) {
      clearTimeout(animationFrameRef.current);
    }
  }, []);

  const resetSimulation = useCallback(() => {
    setSimulationState('idle');
    setSimulationResult(null);
    setSimulationStep(0);
    setSelectedScenario(null);
    if (animationFrameRef.current) {
      clearTimeout(animationFrameRef.current);
    }
  }, []);

  // Cleanup animation frame on unmount
  useEffect(() => {
    return () => {
      if (animationFrameRef.current) {
        clearTimeout(animationFrameRef.current);
      }
    };
  }, []);

  // ==========================================================================
  // RENDER HELPERS
  // ==========================================================================

  const renderNode = (node: NodeData) => {
    const isSelected = selectedNode === node.id;
    isHovered = hoveredNode === node.id;
    isCompromised = simulationResult?.compromisedNodes.includes(node.id) || false;
    isInAttackPath = simulationResult?.attackPath.includes(node.id) || false;
    const config = NODE_TYPE_CONFIG[node.type];
    const colors = RISK_COLORS[node.riskLevel];
    const scale = isSelected ? 1.15 : isHovered ? 1.1 : isCompromised ? 1.05 : 1;
    const radius = NODE_RADIUS * scale;

    return (
      <g
        key={node.id}
        transform={`translate(${node.position.x}, ${node.position.y})`}
        onClick={(e) => handleNodeClick(node.id, e)}
        onMouseDown={(e) => handleNodeDragStart(node.id, e)}
        onMouseEnter={() => setHoveredNode(node.id)}
        onMouseLeave={() => setHoveredNode(null)}
        style={{ cursor: mode === 'pan' ? 'grab' : 'pointer' }}
        className="transition-transform duration-150"
      >
        {/* Outer glow for compromised nodes */}
        {isCompromised && (
          <circle
            r={radius + 15}
            fill={simulationState === 'running' ? `rgba(220, 38, 38, ${0.3 + Math.sin(Date.now() / 200) * 0.2})` : 'rgba(220, 38, 38, 0.3)'}
            className="animate-pulse"
          />
        )}
        
        {/* Selection ring */}
        {isSelected && (
          <circle
            r={radius + 8}
            fill="none"
            stroke="#3b82f6"
            strokeWidth="3"
            strokeDasharray="5,5"
            className="animate-spin"
            style={{ animationDuration: '10s' }}
          />
        )}

        {/* Attack path indicator */}
        {isInAttackPath && !isCompromised && (
          <circle
            r={radius + 5}
            fill="none"
            stroke="#f59e0b"
            strokeWidth="2"
            strokeDasharray="3,3"
          />
        )}

        {/* Connecting indicator */}
        {connectingFrom === node.id && (
          <circle
            r={radius + 10}
            fill="none"
            stroke="#22c55e"
            strokeWidth="3"
            strokeDasharray="10,5"
            className="animate-pulse"
          />
        )}

        {/* Main node circle */}
        <circle
          r={radius}
          fill={colors.fill}
          stroke={isSelected ? '#3b82f6' : colors.stroke}
          strokeWidth={isSelected ? 4 : 2}
          opacity={node.status === 'offline' ? 0.5 : 1}
        />

        {/* Inner circle gradient effect */}
        <circle
          r={radius - 5}
          fill={`url(#gradient-${node.type})`}
          opacity={0.3}
        />

        {/* Icon */}
        <g transform={`translate(${-12}, {-12})`}>
          <foreignObject width="24" height="24">
            <div className="flex items-center justify-center w-full h-full text-white">
              {config.icon}
            </div>
          </foreignObject>
        </g>

        {/* Status indicator */}
        <circle
          cx={radius - 5}
          cy={-(radius - 5)}
          r={6}
          fill={getStatusColor(node.status)}
          stroke="#fff"
          strokeWidth="2"
        />

        {/* Vulnerability badge */}
        {node.criticalVulns > 0 && (
          <g transform={`translate(${radius - 8}, ${radius - 15})`}>
            <rect
              x="-10"
              y="-8"
              width="20"
              height="16"
              rx="4"
              fill="#dc2626"
            />
            <text
              x="0"
              y="3"
              textAnchor="middle"
              fill="white"
              fontSize="10"
              fontWeight="bold"
            >
              {node.criticalVulns}
            </text>
          </g>
        )}

        {/* Node label */}
        <text
          y={radius + 18}
          textAnchor="middle"
          fill="#374151"
          fontSize="12"
          fontWeight="500"
          className="pointer-events-none select-none"
        >
          {node.name.length > 15 ? node.name.substring(0, 15) + '...' : node.name}
        </text>

        {/* IP address label */}
        <text
          y={radius + 32}
          textAnchor="middle"
          fill="#9ca3af"
          fontSize="10"
          className="pointer-events-none select-none"
        >
          {node.ip}
        </text>

        {/* Risk score badge */}
        <g transform={`translate(${-radius}, ${-radius - 20})`}>
          <rect
            width="40"
            height="16"
            rx="8"
            fill={colors.bg}
            stroke={colors.stroke}
            strokeWidth="1"
          />
          <text
            x="20"
            y="12"
            textAnchor="middle"
            fill={colors.text}
            fontSize="10"
            fontWeight="bold"
          >
            {node.riskScore}
          </text>
        </g>
      </g>
    );
  };

  let isHovered: boolean;
  let isCompromised: boolean;
  let isInAttackPath: boolean;

  const renderEdge = (edge: EdgeData) => {
    const sourceNode = nodes.find(n => n.id === edge.source);
    const targetNode = nodes.find(n => n.id === edge.target);
    const isSelected = selectedEdge === edge.id;
    const isInSimulationPath = simulationResult?.attackPath &&
      simulationResult.attackPath.includes(edge.source) &&
      simulationResult.attackPath.includes(edge.target);

    if (!sourceNode || !targetNode) return null;

    const config = EDGE_TYPE_CONFIG[edge.type];
    const midX = (sourceNode.position.x + targetNode.position.x) / 2;
    const midY = (sourceNode.position.y + targetNode.position.y) / 2;

    // Calculate control points for curved lines
    const dx = targetNode.position.x - sourceNode.position.x;
    const dy = targetNode.position.y - sourceNode.position.y;
    const distance = Math.sqrt(dx * dx + dy * dy);
    const curvature = Math.min(distance * 0.1, 30);
    
    // Offset perpendicular to line direction
    const perpX = -dy / distance * curvature;
    const perpY = dx / distance * curvature;

    return (
      <g key={edge.id} onClick={(e) => handleEdgeClick(edge.id, e)}>
        {/* Edge shadow/glow for selected or simulated paths */}
        {(isSelected || isInSimulationPath) && (
          <path
            d={`M ${sourceNode.position.x} ${sourceNode.position.y} Q ${midX + perpX} ${midY + perpY} ${targetNode.position.x} ${targetNode.position.y}`}
            fill="none"
            stroke={isInSimulationPath ? '#ef4444' : '#3b82f6'}
            strokeWidth="6"
            opacity="0.3"
            className={isInSimulationPath ? 'animate-pulse' : ''}
          />
        )}

        {/* Main edge line */}
        <path
          d={`M ${sourceNode.position.x} ${sourceNode.position.y} Q ${midX + perpX} ${midY + perpY} ${targetNode.position.x} ${targetNode.position.y}`}
          fill="none"
          stroke={isSelected ? '#3b82f6' : isInSimulationPath ? '#ef4444' : config.color}
          strokeWidth={isSelected ? 3 : config.width}
          strokeDasharray={config.dashArray || 'none'}
          opacity={isInSimulationPath ? 1 : 0.7}
          style={{ cursor: 'pointer' }}
        />

        {/* Animated flow indicator for dataflow edges */}
        {edge.type === 'dataflow' && (
          <circle r="3" fill={config.color} opacity="0.8">
            <animateMotion
              dur={`${distance / 100}s`}
              repeatCount="indefinite"
              path={`M ${sourceNode.position.x} ${sourceNode.position.y} Q ${midX + perpX} ${midY + perpY} ${targetNode.position.x} ${targetNode.position.y}`}
            />
          </circle>
        )}

        {/* Edge label */}
        {isSelected && (
          <g transform={`translate(${midX + perpX}, ${midY + perpY})`}>
            <rect
              x="-50"
              y="-12"
              width="100"
              height="24"
              rx="4"
              fill="white"
              stroke="#e5e7eb"
              strokeWidth="1"
            />
            <text
              x="0"
              y="5"
              textAnchor="middle"
              fill="#374151"
              fontSize="11"
              fontWeight="500"
            >
              {edge.protocol}
            </text>
            {!edge.encrypted && (
              <text
                x="35"
                y="5"
                textAnchor="middle"
                fill="#ef4444"
                fontSize="10"
              >
                🔓
              </text>
            )}
          </g>
        )}
      </g>
    );
  };

  const renderToolbar = () => (
    <div className="absolute top-4 left-4 z-20 flex flex-col gap-2">
      {/* Mode Selection */}
      <Card className="shadow-lg border-border/50 backdrop-blur-sm bg-card/95">
        <CardContent className="p-2">
          <div className="flex flex-col gap-1">
            <TooltipProvider>
              <Tooltip>
                <TooltipTrigger asChild>
                  <Button
                    variant={mode === 'select' ? 'default' : 'ghost'}
                    size="sm"
                    onClick={() => setMode('select')}
                    className="justify-start w-full"
                  >
                    <MousePointer2 className="w-4 h-4 mr-2" />
                    Select
                  </Button>
                </TooltipTrigger>
                <TooltipContent>Select and inspect nodes</TooltipContent>
              </Tooltip>
            </TooltipProvider>

            <TooltipProvider>
              <Tooltip>
                <TooltipTrigger asChild>
                  <Button
                    variant={mode === 'pan' ? 'default' : 'ghost'}
                    size="sm"
                    onClick={() => setMode('pan')}
                    className="justify-start w-full"
                  >
                    <Move className="w-4 h-4 mr-2" />
                    Pan
                  </Button>
                </TooltipTrigger>
                <TooltipContent>Pan around the canvas</TooltipContent>
              </Tooltip>
            </TooltipProvider>

            <TooltipProvider>
              <Tooltip>
                <TooltipTrigger asChild>
                  <Button
                    variant={mode === 'add' ? 'default' : 'ghost'}
                    size="sm"
                    onClick={() => setMode('add')}
                    className="justify-start w-full"
                  >
                    <Plus className="w-4 h-4 mr-2" />
                    Add Node
                  </Button>
                </TooltipTrigger>
                <TooltipContent>Double-click to add a new node</TooltipContent>
              </Tooltip>
            </TooltipProvider>

            <TooltipProvider>
              <Tooltip>
                <TooltipTrigger asChild>
                  <Button
                    variant={mode === 'connect' ? 'default' : 'ghost'}
                    size="sm"
                    onClick={() => setMode('connect')}
                    className="justify-start w-full"
                  >
                    <Link2 className="w-4 h-4 mr-2" />
                    Connect
                  </Button>
                </TooltipTrigger>
                <TooltipContent>Click two nodes to create a connection</TooltipContent>
              </Tooltip>
            </TooltipProvider>

            <TooltipProvider>
              <Tooltip>
                <TooltipTrigger asChild>
                  <Button
                    variant={mode === 'delete' ? 'default' : 'destructive'}
                    size="sm"
                    onClick={() => setMode('delete')}
                    className="justify-start w-full"
                  >
                    <Trash2 className="w-4 h-4 mr-2" />
                    Delete
                  </Button>
                </TooltipTrigger>
                <TooltipContent>Click to delete nodes or edges</TooltipContent>
              </Tooltip>
            </TooltipProvider>

            <Separator className="my-1" />

            <TooltipProvider>
              <Tooltip>
                <TooltipTrigger asChild>
                  <Button
                    variant={mode === 'simulate' ? 'default' : 'ghost'}
                    size="sm"
                    onClick={() => setMode('simulate')}
                    className="justify-start w-full"
                  >
                    <Zap className="w-4 h-4 mr-2" />
                    Simulate
                  </Button>
                </TooltipTrigger>
                <TooltipContent>Run breach simulation</TooltipContent>
              </Tooltip>
            </TooltipProvider>
          </div>
        </CardContent>
      </Card>

      {/* Zoom Controls */}
      <Card className="shadow-lg border-border/50 backdrop-blur-sm bg-card/95">
        <CardContent className="p-2">
          <div className="flex flex-col gap-1">
            <TooltipProvider>
              <Tooltip>
                <TooltipTrigger asChild>
                  <Button variant="ghost" size="sm" onClick={handleZoomIn} className="w-full justify-center">
                    <ZoomIn className="w-4 h-4" />
                  </Button>
                </TooltipTrigger>
                <TooltipContent>Zoom In</TooltipContent>
              </Tooltip>
            </TooltipProvider>

            <div className="px-2 py-1">
              <div className="text-xs text-center text-muted-foreground font-mono">
                {Math.round(zoom * 100)}%
              </div>
            </div>

            <TooltipProvider>
              <Tooltip>
                <TooltipTrigger asChild>
                  <Button variant="ghost" size="sm" onClick={handleZoomOut} className="w-full justify-center">
                    <ZoomOut className="w-4 h-4" />
                  </Button>
                </TooltipTrigger>
                <TooltipContent>Zoom Out</TooltipContent>
              </Tooltip>
            </TooltipProvider>

            <TooltipProvider>
              <Tooltip>
                <TooltipTrigger asChild>
                  <Button variant="ghost" size="sm" onClick={handleZoomReset} className="w-full justify-center">
                    <Focus className="w-4 h-4" />
                  </Button>
                </TooltipTrigger>
                <TooltipContent>Reset View</TooltipContent>
              </Tooltip>
            </TooltipProvider>
          </div>
        </CardContent>
      </Card>
    </div>
  );

  const renderSearchAndFilters = () => (
    <div className="absolute top-4 left-[180px] z-20 flex gap-2">
      <Card className="shadow-lg border-border/50 backdrop-blur-sm bg-card/95">
        <CardContent className="p-2 flex items-center gap-2">
          <Search className="w-4 h-4 text-muted-foreground" />
          <Input
            placeholder="Search nodes..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="w-48 h-8 text-sm"
          />
        </CardContent>
      </Card>

      <Card className="shadow-lg border-border/50 backdrop-blur-sm bg-card/95">
        <CardContent className="p-2">
          <Select value={filterType} onValueChange={(value) => setFilterType(value as NodeType | 'all')}>
            <SelectTrigger className="w-36 h-8 text-sm">
              <SelectValue placeholder="All Types" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All Types</SelectItem>
              {Object.entries(NODE_TYPE_CONFIG).map(([key, config]) => (
                <SelectItem key={key} value={key}>{config.label}</SelectItem>
              ))}
            </SelectContent>
          </Select>
        </CardContent>
      </Card>

      <Card className="shadow-lg border-border/50 backdrop-blur-sm bg-card/95">
        <CardContent className="p-2">
          <Select value={filterRisk} onValueChange={(value) => setFilterRisk(value as RiskLevel | 'all')}>
            <SelectTrigger className="w-32 h-8 text-sm">
              <SelectValue placeholder="All Risks" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All Risks</SelectItem>
              <SelectItem value="critical">Critical</SelectItem>
              <SelectItem value="high">High</SelectItem>
              <SelectItem value="medium">Medium</SelectItem>
              <SelectItem value="low">Low</SelectItem>
              <SelectItem value="info">Info</SelectItem>
            </SelectContent>
          </Select>
        </CardContent>
      </Card>
    </div>
  );

  const renderLegend = () => (
    showLegend && (
      <div className="absolute bottom-4 left-4 z-20">
        <Card className="shadow-lg border-border/50 backdrop-blur-sm bg-card/95 w-64">
          <CardHeader className="pb-2 pt-3 px-4">
            <div className="flex items-center justify-between">
              <CardTitle className="text-sm font-semibold flex items-center gap-2">
                <Layers className="w-4 h-4" />
                Legend
              </CardTitle>
              <Button variant="ghost" size="sm" className="h-6 w-6 p-0" onClick={() => setShowLegend(false)}>
                <ChevronDown className="w-4 h-4" />
              </Button>
            </div>
          </CardHeader>
          <CardContent className="px-4 pb-3">
            <div className="space-y-3">
              {/* Risk Levels */}
              <div>
                <div className="text-xs font-medium text-muted-foreground mb-2">Risk Levels</div>
                <div className="grid grid-cols-2 gap-1">
                  {Object.entries(RISK_COLORS).map(([level, colors]) => (
                    <div key={level} className="flex items-center gap-2">
                      <div className="w-3 h-3 rounded-full" style={{ backgroundColor: colors.fill }} />
                      <span className="text-xs capitalize">{level}</span>
                    </div>
                  ))}
                </div>
              </div>

              <Separator />

              {/* Node Types (abbreviated) */}
              <div>
                <div className="text-xs font-medium text-muted-foreground mb-2">Node Types</div>
                <div className="grid grid-cols-2 gap-1 max-h-32 overflow-y-auto">
                  {Object.entries(NODE_TYPE_CONFIG).slice(0, 12).map(([key, config]) => (
                    <div key={key} className="flex items-center gap-2">
                      <div className="w-3 h-3 rounded" style={{ backgroundColor: config.color }} />
                      <span className="text-xs">{config.label}</span>
                    </div>
                  ))}
                </div>
              </div>

              <Separator />

              {/* Edge Types */}
              <div>
                <div className="text-xs font-medium text-muted-foreground mb-2">Connection Types</div>
                <div className="space-y-1">
                  {Object.entries(EDGE_TYPE_CONFIG).map(([key, config]) => (
                    <div key={key} className="flex items-center gap-2">
                      <div className="w-6 h-0.5" style={{ backgroundColor: config.color, borderStyle: config.dashArray ? 'dashed' : 'solid' }} />
                      <span className="text-xs capitalize">{key}</span>
                    </div>
                  ))}
                </div>
              </div>

              <Separator />

              {/* Status Indicators */}
              <div>
                <div className="text-xs font-medium text-muted-foreground mb-2">Status</div>
                <div className="flex gap-3">
                  {['online', 'offline', 'warning', 'maintenance'].map(status => (
                    <div key={status} className="flex items-center gap-1">
                      <div className={`w-2.5 h-2.5 rounded-full ${getStatusColor(status as NodeData['status'])}`} />
                      <span className="text-xs capitalize">{status}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>
    )
  );

  const renderStatsBar = () => (
    <div className="absolute top-4 right-4 z-20 flex gap-2">
      {/* Network Statistics */}
      <Card className="shadow-lg border-border/50 backdrop-blur-sm bg-card/95">
        <CardContent className="p-3">
          <div className="flex items-center gap-4">
            <div className="flex items-center gap-2">
              <Network className="w-4 h-4 text-muted-foreground" />
              <span className="text-sm font-medium">{networkStats.totalNodes} Nodes</span>
            </div>
            <Separator orientation="vertical" className="h-4" />
            <div className="flex items-center gap-2">
              <Link2 className="w-4 h-4 text-muted-foreground" />
              <span className="text-sm font-medium">{networkStats.totalEdges} Edges</span>
            </div>
            <Separator orientation="vertical" className="h-4" />
            <div className="flex items-center gap-2">
              <Activity className="w-4 h-4 text-green-500" />
              <span className="text-sm font-medium">{networkStats.onlinePercentage}% Online</span>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Quick Actions */}
      <div className="flex gap-1">
        <TooltipProvider>
          <Tooltip>
            <TooltipTrigger asChild>
              <Button
                variant="outline"
                size="icon"
                className="shadow-lg bg-card/95 backdrop-blur-sm"
                onClick={() => setShowLegend(!showLegend)}
              >
                <Layers className="w-4 h-4" />
              </Button>
            </TooltipTrigger>
            <TooltipContent>Toggle Legend</TooltipContent>
          </Tooltip>
        </TooltipProvider>

        <TooltipProvider>
          <Tooltip>
            <TooltipTrigger asChild>
              <Button
                variant="outline"
                size="icon"
                className="shadow-lg bg-card/95 backdrop-blur-sm"
                onClick={() => setShowMinimap(!showMinimap)}
              >
                <LayoutGrid className="w-4 h-4" />
              </Button>
            </TooltipTrigger>
            <TooltipContent>Toggle Minimap</TooltipContent>
          </Tooltip>
        </TooltipProvider>

        <TooltipProvider>
          <Tooltip>
            <TooltipTrigger asChild>
              <Button
                variant="outline"
                size="icon"
                className="shadow-lg bg-card/95 backdrop-blur-sm"
                onClick={handleZoomReset}
              >
                <Maximize2 className="w-4 h-4" />
              </Button>
            </TooltipTrigger>
            <TooltipContent>Fit to Screen</TooltipContent>
          </Tooltip>
        </TooltipProvider>
      </div>
    </div>
  );

  const renderMinimap = () => (
    showMinimap && (
      <div className="absolute bottom-4 right-4 z-20">
        <Card className="shadow-lg border-border/50 backdrop-blur-sm bg-card/95 w-56">
          <CardHeader className="pb-2 pt-3 px-3">
            <div className="flex items-center justify-between">
              <CardTitle className="text-xs font-semibold flex items-center gap-1">
                <Compass className="w-3 h-3" />
                Overview
              </CardTitle>
              <Button variant="ghost" size="sm" className="h-5 w-5 p-0" onClick={() => setShowMinimap(false)}>
                <ChevronDown className="w-3 h-3" />
              </Button>
            </div>
          </CardHeader>
          <CardContent className="px-3 pb-3">
            <div className="relative bg-muted rounded border aspect-video overflow-hidden">
              <svg viewBox={`0 0 ${CANVAS_SIZE.width} ${CANVAS_SIZE.height}`} className="w-full h-full">
                {/* Edges */}
                {edges.map(edge => {
                  const source = nodes.find(n => n.id === edge.source);
                  const target = nodes.find(n => n.id === edge.target);
                  if (!source || !target) return null;
                  return (
                    <line
                      key={edge.id}
                      x1={source.position.x}
                      y1={source.position.y}
                      x2={target.position.x}
                      y2={target.position.y}
                      stroke="#94a3b8"
                      strokeWidth="0.5"
                      opacity="0.5"
                    />
                  );
                })}
                
                {/* Nodes */}
                {nodes.map(node => {
                  const colors = RISK_COLORS[node.riskLevel];
                  return (
                    <circle
                      key={node.id}
                      cx={node.position.x}
                      cy={node.position.y}
                      r="4"
                      fill={colors.fill}
                      opacity={node.status === 'offline' ? 0.4 : 0.9}
                    />
                  );
                })}

                {/* Viewport indicator */}
                <rect
                  x={-pan.x / zoom}
                  y={-pan.y / zoom}
                  width={800 / zoom}
                  height={600 / zoom}
                  fill="none"
                  stroke="#3b82f6"
                  strokeWidth="1"
                  strokeDasharray="2,2"
                  opacity="0.8"
                  pointerEvents="none"
                />
              </svg>
            </div>
            
            {/* Quick stats */}
            <div className="grid grid-cols-3 gap-2 mt-2">
              <div className="text-center">
                <div className="text-xs text-red-500 font-bold">{networkStats.riskDistribution.critical}</div>
                <div className="text-[10px] text-muted-foreground">Critical</div>
              </div>
              <div className="text-center">
                <div className="text-xs text-orange-500 font-bold">{networkStats.riskDistribution.high}</div>
                <div className="text-[10px] text-muted-foreground">High</div>
              </div>
              <div className="text-center">
                <div className="text-xs text-green-500 font-bold">{networkStats.riskDistribution.low}</div>
                <div className="text-[10px] text-muted-foreground">Low</div>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>
    )
  );

  const renderNodeDetailPanel = () => (
    showNodePanel && selectedNodeData && (
      <div className="absolute top-20 right-4 z-30 w-96 max-h-[calc(100vh-120px)]">
        <Card className="shadow-xl border-border/50 backdrop-blur-sm bg-card/98">
          <CardHeader className="pb-3">
            <div className="flex items-start justify-between">
              <div className="flex items-center gap-3">
                <div
                  className="w-10 h-10 rounded-lg flex items-center justify-center text-white"
                  style={{ backgroundColor: NODE_TYPE_CONFIG[selectedNodeData.type].color }}
                >
                  {NODE_TYPE_CONFIG[selectedNodeData.type].icon}
                </div>
                <div>
                  <CardTitle className="text-base">{selectedNodeData.name}</CardTitle>
                  <CardDescription className="capitalize">{NODE_TYPE_CONFIG[selectedNodeData.type].label}</CardDescription>
                </div>
              </div>
              <Button variant="ghost" size="sm" className="h-8 w-8 p-0" onClick={() => setShowNodePanel(false)}>
                ✕
              </Button>
            </div>
          </CardHeader>
          
          <ScrollArea className="max-h-[calc(100vh-260px)]">
            <CardContent className="pb-4 space-y-4">
              {/* Status & Risk Badges */}
              <div className="flex flex-wrap gap-2">
                <Badge variant="outline" className="flex items-center gap-1">
                  <span className={`w-2 h-2 rounded-full ${getStatusColor(selectedNodeData.status)}`} />
                  {selectedNodeData.status}
                </Badge>
                <Badge 
                  variant="outline" 
                  className={`flex items-center gap-1 ${getAssetValueColor(selectedNodeData.assetValue)}`}
                >
                  {getRiskIcon(selectedNodeData.riskLevel)}
                  {selectedNodeData.riskLevel.toUpperCase()} ({selectedNodeData.riskScore})
                </Badge>
                <Badge variant="outline" className={getAssetValueColor(selectedNodeData.assetValue)}>
                  {selectedNodeData.assetValue.toUpperCase()} Value
                </Badge>
              </div>

              {/* Risk Score Visualization */}
              <div>
                <div className="flex items-center justify-between mb-2">
                  <span className="text-sm font-medium">Risk Score</span>
                  <span className="text-sm font-bold" style={{ color: RISK_COLORS[selectedNodeData.riskLevel].text }}>
                    {selectedNodeData.riskScore}/100
                  </span>
                </div>
                <Progress 
                  value={selectedNodeData.riskScore} 
                  className="h-2"
                />
              </div>

              <Separator />

              {/* Basic Information */}
              <div className="space-y-2">
                <h4 className="text-sm font-semibold flex items-center gap-2">
                  <Info className="w-4 h-4" />
                  Information
                </h4>
                <div className="grid grid-cols-2 gap-2 text-sm">
                  <div>
                    <span className="text-muted-foreground">IP Address:</span>
                    <div className="font-mono text-xs">{selectedNodeData.ip}</div>
                  </div>
                  {selectedNodeData.mac && (
                    <div>
                      <span className="text-muted-foreground">MAC:</span>
                      <div className="font-mono text-xs">{selectedNodeData.mac}</div>
                    </div>
                  )}
                  <div>
                    <span className="text-muted-foreground">OS:</span>
                    <div className="text-xs truncate">{selectedNodeData.os}</div>
                  </div>
                  <div>
                    <span className="text-muted-foreground">Owner:</span>
                    <div className="text-xs">{selectedNodeData.owner}</div>
                  </div>
                  <div>
                    <span className="text-muted-foreground">Department:</span>
                    <div className="text-xs">{selectedNodeData.department}</div>
                  </div>
                  <div>
                    <span className="text-muted-foreground">Last Scan:</span>
                    <div className="text-xs">{formatTimestamp(selectedNodeData.lastScan)}</div>
                  </div>
                </div>
              </div>

              <Separator />

              {/* Security Posture */}
              <div className="space-y-2">
                <h4 className="text-sm font-semibold flex items-center gap-2">
                  <Shield className="w-4 h-4" />
                  Security Posture
                </h4>
                <div className="grid grid-cols-2 gap-3">
                  <div className="p-2 rounded-md bg-red-50 border border-red-200">
                    <div className="text-lg font-bold text-red-600">{selectedNodeData.vulnerabilities}</div>
                    <div className="text-xs text-red-600">Total Vulns</div>
                  </div>
                  <div className="p-2 rounded-md bg-red-100 border border-red-300">
                    <div className="text-lg font-bold text-red-700">{selectedNodeData.criticalVulns}</div>
                    <div className="text-xs text-red-700">Critical</div>
                  </div>
                  <div className="p-2 rounded-md bg-blue-50 border border-blue-200">
                    <div className="text-xs text-blue-600">Compliance</div>
                    <div className="text-sm font-medium text-blue-700 truncate">{selectedNodeData.compliance}</div>
                  </div>
                  <div className="p-2 rounded-md bg-purple-50 border border-purple-200">
                    <div className="text-xs text-purple-600">Data Class</div>
                    <div className="text-sm font-medium text-purple-700 truncate">{selectedNodeData.dataClassification}</div>
                  </div>
                </div>

                {/* Security Controls */}
                <div className="flex flex-wrap gap-2 mt-2">
                  <Badge variant={selectedNodeData.patched ? 'default' : 'destructive'} className="text-xs">
                    {selectedNodeData.patched ? '✓ Patched' : '✗ Unpatched'}
                  </Badge>
                  <Badge variant={selectedNodeData.encryption ? 'default' : 'destructive'} className="text-xs">
                    {selectedNodeData.encryption ? '🔒 Encrypted' : '🔓 No Encryption'}
                  </Badge>
                  <Badge variant={selectedNodeData.mfaEnabled ? 'default' : 'destructive'} className="text-xs">
                    {selectedNodeData.mfaEnabled ? '🔐 MFA' : 'No MFA'}
                  </Badge>
                </div>
              </div>

              <Separator />

              {/* Business Impact */}
              <div className="space-y-2">
                <h4 className="text-sm font-semibold flex items-center gap-2">
                  <TrendingUp className="w-4 h-4" />
                  Business Impact
                </h4>
                <p className="text-sm text-muted-foreground">{selectedNodeData.businessImpact}</p>
                <div className="grid grid-cols-2 gap-2 text-sm">
                  <div className="flex items-center gap-2">
                    <Clock className="w-4 h-4 text-muted-foreground" />
                    <span>RTO: {selectedNodeData.recoveryTime}h</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <RotateCcw className="w-4 h-4 text-muted-foreground" />
                    <span>RPO: {selectedNodeData.recoveryPoint}h</span>
                  </div>
                </div>
                <div className="mt-2">
                  <span className="text-xs text-muted-foreground">Incidents (90 days):</span>
                  <Badge variant={selectedNodeData.incidentCount > 5 ? 'destructive' : 'secondary'} className="ml-2">
                    {selectedNodeData.incidentCount}
                  </Badge>
                </div>
              </div>

              <Separator />

              {/* Services & Ports */}
              {selectedNodeData.services.length > 0 && (
                <div className="space-y-2">
                  <h4 className="text-sm font-semibold flex items-center gap-2">
                    <Server className="w-4 h-4" />
                    Services
                  </h4>
                  <div className="flex flex-wrap gap-1">
                    {selectedNodeData.services.map(service => (
                      <Badge key={service} variant="secondary" className="text-xs">
                        {service}
                      </Badge>
                    ))}
                  </div>
                </div>
              )}

              {selectedNodeData.openPorts.length > 0 && (
                <div className="space-y-2">
                  <h4 className="text-sm font-semibold flex items-center gap-2">
                    <Plug className="w-4 h-4" />
                    Open Ports
                  </h4>
                  <div className="flex flex-wrap gap-1">
                    {selectedNodeData.openPorts.map(port => (
                      <Badge key={port} variant="outline" className="font-mono text-xs">
                        {port}
                      </Badge>
                    ))}
                  </div>
                </div>
              )}

              <Separator />

              {/* Tags */}
              {selectedNodeData.tags.length > 0 && (
                <div className="space-y-2">
                  <h4 className="text-sm font-semibold flex items-center gap-2">
                    <TagIcon className="w-4 h-4" />
                    Tags
                  </h4>
                  <div className="flex flex-wrap gap-1">
                    {selectedNodeData.tags.map(tag => (
                      <Badge key={tag} variant="secondary" className="text-xs">
                        #{tag}
                      </Badge>
                    ))}
                  </div>
                </div>
              )}

              {/* Custom Fields */}
              {Object.keys(selectedNodeData.customFields).length > 0 && (
                <>
                  <Separator />
                  <div className="space-y-2">
                    <h4 className="text-sm font-semibold flex items-center gap-2">
                      <Settings className="w-4 h-4" />
                      Attributes
                    </h4>
                    <div className="grid grid-cols-2 gap-2">
                      {Object.entries(selectedNodeData.customFields).map(([key, value]) => (
                        <div key={key} className="text-xs">
                          <span className="text-muted-foreground capitalize">{key.replace(/_/g, ' ')}:</span>
                          <div className="font-medium truncate">{value}</div>
                        </div>
                      ))}
                    </div>
                  </div>
                </>
              )}

              {/* Description */}
              {selectedNodeData.description && (
                <>
                  <Separator />
                  <div className="space-y-2">
                    <h4 className="text-sm font-semibold">Description</h4>
                    <p className="text-sm text-muted-foreground">{selectedNodeData.description}</p>
                  </div>
                </>
              )}

              {/* Action Buttons */}
              <div className="flex gap-2 pt-2">
                <Button 
                  size="sm" 
                  className="flex-1"
                  onClick={() => {
                    setSelectedNode(selectedNodeData.id);
                    setMode('simulate');
                    setShowSimulationPanel(true);
                  }}
                >
                  <Zap className="w-4 h-4 mr-1" />
                  Simulate Breach
                </Button>
                <Button size="sm" variant="outline">
                  <Download className="w-4 h-4" />
                </Button>
              </div>
            </CardContent>
          </ScrollArea>
        </Card>
      </div>
    )
  );

  const renderSimulationPanel = () => (
    showSimulationPanel && (
      <div className="absolute bottom-4 left-[280px] z-30 w-[500px]">
        <Card className="shadow-xl border-border/50 backdrop-blur-sm bg-card/98">
          <CardHeader className="pb-3">
            <div className="flex items-center justify-between">
              <CardTitle className="text-base flex items-center gap-2">
                <Zap className="w-5 h-5 text-yellow-500" />
                Breach Simulation
              </CardTitle>
              <div className="flex items-center gap-2">
                <Badge variant={
                  simulationState === 'running' ? 'default' :
                  simulationState === 'paused' ? 'secondary' :
                  simulationState === 'complete' ? 'destructive' :
                  'outline'
                }>
                  {simulationState === 'idle' && 'Ready'}
                  {simulationState === 'running' && 'Running...'}
                  {simulationState === 'paused' && 'Paused'}
                  {simulationState === 'complete' && 'Complete'}
                </Badge>
                <Button variant="ghost" size="sm" className="h-8 w-8 p-0" onClick={() => {
                  setShowSimulationPanel(false);
                  resetSimulation();
                }}>
                  ✕
                </Button>
              </div>
            </div>
          </CardHeader>
          
          <CardContent className="space-y-4">
            {/* Scenario Selection */}
            <div className="space-y-2">
              <Label className="text-sm font-medium">Select Scenario</Label>
              <Select 
                value={selectedScenario?.id || ''} 
                onValueChange={(value) => {
                  const scenario = BREACH_SCENARIOS.find(s => s.id === value);
                  setSelectedScenario(scenario || null);
                }}
              >
                <SelectTrigger>
                  <SelectValue placeholder="Choose a breach scenario..." />
                </SelectTrigger>
                <SelectContent>
                  {BREACH_SCENARIOS.map(scenario => (
                    <SelectItem key={scenario.id} value={scenario.id}>
                      <div className="flex items-center gap-2">
                        {getRiskIcon(scenario.severity)}
                        {scenario.name}
                      </div>
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              
              {selectedScenario && (
                <div className="p-3 rounded-md bg-muted space-y-2">
                  <p className="text-sm">{selectedScenario.description}</p>
                  <div className="flex flex-wrap gap-2">
                    <Badge variant="outline" className="text-xs">
                      Vector: {selectedScenario.attackVector.split(' -> ')[0]}
                    </Badge>
                    <Badge variant="outline" className="text-xs">
                      Likelihood: {selectedScenario.likelihood}
                    </Badge>
                    <Badge variant="outline" className={`text-xs ${
                      selectedScenario.severity === 'critical' ? 'border-red-300 text-red-600' :
                      selectedScenario.severity === 'high' ? 'border-orange-300 text-orange-600' :
                      'border-yellow-300 text-yellow-600'
                    }`}>
                      Severity: {selectedScenario.severity.toUpperCase()}
                    </Badge>
                  </div>
                </div>
              )}

              {!selectedScenario && selectedNodeData && (
                <div className="p-3 rounded-md bg-muted">
                  <p className="text-sm">
                    Simulating from: <strong>{selectedNodeData.name}</strong>
                  </p>
                </div>
              )}
            </div>

            {/* Simulation Controls */}
            <div className="flex items-center gap-3">
              <div className="flex-1">
                <Label className="text-xs text-muted-foreground">Speed</Label>
                <Slider
                  value={[1000 - simulationSpeed]}
                  onValueChange={(val) => setSimulationSpeed(1000 - val[0])}
                  min={100}
                  max={900}
                  step={100}
                  className="mt-1"
                />
              </div>
              
              <div className="flex gap-2">
                {simulationState === 'idle' && (
                  <Button onClick={runSimulation} disabled={!selectedNode && !selectedScenario}>
                    <Play className="w-4 h-4 mr-1" />
                    Run
                  </Button>
                )}
                {simulationState === 'running' && (
                  <Button onClick={pauseSimulation} variant="secondary">
                    <Pause className="w-4 h-4 mr-1" />
                    Pause
                  </Button>
                )}
                {(simulationState === 'paused' || simulationState === 'complete') && (
                  <Button onClick={runSimulation}>
                    <Play className="w-4 h-4 mr-1" />
                    {simulationState === 'paused' ? 'Resume' : 'Re-run'}
                  </Button>
                )}
                <Button onClick={resetSimulation} variant="outline">
                  <RotateCcw className="w-4 h-4" />
                </Button>
              </div>
            </div>

            {/* Results */}
            {simulationResult && (
              <div className="space-y-3">
                <Separator />
                
                {/* Summary Cards */}
                <div className="grid grid-cols-4 gap-2">
                  <div className="p-2 rounded-md bg-red-50 border border-red-200 text-center">
                    <div className="text-xl font-bold text-red-600">{simulationResult.blastRadius}</div>
                    <div className="text-xs text-red-600">Blast Radius</div>
                  </div>
                  <div className="p-2 rounded-md bg-orange-50 border border-orange-200 text-center">
                    <div className="text-xl font-bold text-orange-600">{simulationResult.criticalAssetsAffected}</div>
                    <div className="text-xs text-orange-600">Critical Hit</div>
                  </div>
                  <div className="p-2 rounded-md bg-yellow-50 border border-yellow-200 text-center">
                    <div className="text-xl font-bold text-yellow-600">{simulationResult.timeSteps.length}</div>
                    <div className="text-xs text-yellow-600">Steps</div>
                  </div>
                  <div className="p-2 rounded-md bg-purple-50 border border-purple-200 text-center">
                    <div className="text-xs text-purple-600 font-medium truncate px-1">
                      {simulationResult.dataExposureRisk}
                    </div>
                    <div className="text-xs text-purple-600">Data Risk</div>
                  </div>
                </div>

                {/* Attack Path */}
                <div className="space-y-2">
                  <Label className="text-sm font-medium flex items-center gap-2">
                    <Route className="w-4 h-4" />
                    Attack Path
                  </Label>
                  <div className="flex items-center gap-1 flex-wrap p-2 rounded-md bg-muted">
                    {simulationResult.attackPath.map((nodeId, index) => {
                      const node = nodes.find(n => n.id === nodeId);
                      return (
                        <React.Fragment key={nodeId}>
                          {index > 0 && <ArrowRight className="w-4 h-4 text-muted-foreground mx-1" />}
                          <Badge 
                            variant="outline" 
                            className="text-xs cursor-pointer hover:bg-accent"
                            onClick={() => {
                              setSelectedNode(nodeId);
                              setShowNodePanel(true);
                            }}
                          >
                            {node?.name || nodeId}
                          </Badge>
                        </React.Fragment>
                      );
                    })}
                  </div>
                </div>

                {/* Compromised Nodes List */}
                <Collapsible>
                  <CollapsibleTrigger asChild>
                    <Button variant="ghost" className="w-full justify-between">
                      <span className="text-sm font-medium flex items-center gap-2">
                        <ShieldAlert className="w-4 h-4 text-red-500" />
                        Compromised Assets ({simulationResult.compromisedNodes.length})
                      </span>
                      <ChevronDown className="w-4 h-4" />
                    </Button>
                  </CollapsibleTrigger>
                  <CollapsibleContent>
                    <div className="max-h-40 overflow-y-auto mt-2 space-y-1">
                      {simulationResult.compromisedNodes.map(nodeId => {
                        const node = nodes.find(n => n.id === nodeId);
                        if (!node) return null;
                        return (
                          <div 
                            key={nodeId}
                            className="flex items-center justify-between p-2 rounded-md bg-muted/50 hover:bg-muted cursor-pointer text-sm"
                            onClick={() => {
                              setSelectedNode(nodeId);
                              setShowNodePanel(true);
                            }}
                          >
                            <div className="flex items-center gap-2">
                              <div 
                                className="w-3 h-3 rounded-full"
                                style={{ backgroundColor: RISK_COLORS[node.riskLevel].fill }}
                              />
                              <span>{node.name}</span>
                            </div>
                            <div className="flex items-center gap-2">
                              <Badge variant="outline" className="text-xs capitalize">
                                {node.assetValue}
                              </Badge>
                              <span className="font-mono text-xs text-muted-foreground">
                                {node.riskScore}
                              </span>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </CollapsibleContent>
                </Collapsible>

                {/* Damage Estimate */}
                <div className="p-3 rounded-md bg-gradient-to-r from-red-50 to-orange-50 border border-red-200">
                  <div className="flex items-center justify-between">
                    <span className="text-sm font-medium">Estimated Damage:</span>
                    <span className="text-lg font-bold text-red-600">{simulationResult.estimatedDamage}</span>
                  </div>
                </div>
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    )
  );

  // Simple tag icon component
  const TagIcon = ({ className }: { className?: string }) => (
    <svg className={className} xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M12 2H2v10l9.29 9.29c.94.94 2.48.94 3.42 0l6.58-6.58c.94-.94.94-2.48 0-3.42L12 2Z"/>
      <path d="M7 7h.01"/>
    </svg>
  );

  // ==========================================================================
  // MAIN RENDER
  // ==========================================================================

  return (
    <div className="relative w-full h-screen overflow-hidden bg-gradient-to-br from-slate-50 via-white to-slate-100">
      {/* Header */}
      <header className="absolute top-0 left-0 right-0 z-10 bg-white/80 backdrop-blur-md border-b border-border/50">
        <div className="flex items-center justify-between px-4 py-2">
          <div className="flex items-center gap-3">
            <div className="flex items-center gap-2">
              <Shield className="w-6 h-6 text-primary" />
              <h1 className="text-lg font-bold">Digital Twin Security Model</h1>
            </div>
            <Badge variant="secondary" className="hidden sm:flex">
              SECURITI Platform
            </Badge>
          </div>
          
          <div className="flex items-center gap-4">
            <div className="hidden md:flex items-center gap-2 text-sm text-muted-foreground">
              <Activity className="w-4 h-4 text-green-500" />
              <span>Live</span>
              <Separator orientation="vertical" className="h-4" />
              <span>Last updated: Just now</span>
            </div>
            
            <Tabs defaultValue="topology" className="hidden lg:block">
              <TabsList className="h-8">
                <TabsTrigger value="topology" className="text-xs px-3">
                  <Network className="w-3 h-3 mr-1" />
                  Topology
                </TabsTrigger>
                <TabsTrigger value="risks" className="text-xs px-3">
                  <AlertTriangle className="w-3 h-3 mr-1" />
                  Risks
                </TabsTrigger>
                <TabsTrigger value="simulation" className="text-xs px-3">
                  <Zap className="w-3 h-3 mr-1" />
                  Simulation
                </TabsTrigger>
              </TabsList>
            </Tabs>
          </div>
        </div>
      </header>

      {/* Main Canvas */}
      <div
        ref={canvasRef}
        className="absolute inset-0 pt-12"
        onMouseDown={handleMouseDown}
        onMouseMove={handleMouseMove}
        onMouseUp={handleMouseUp}
        onMouseLeave={handleMouseUp}
        onWheel={handleWheel}
        onDoubleClick={handleCanvasDoubleClick}
        style={{ cursor: mode === 'pan' ? 'grabbing' : mode === 'add' ? 'crosshair' : 'default' }}
      >
        <svg
          ref={svgRef}
          className="w-full h-full"
          style={{
            background: `
              radial-gradient(circle at 20% 30%, rgba(99, 102, 241, 0.03) 0%, transparent 50%),
              radial-gradient(circle at 80% 70%, rgba(236, 72, 153, 0.03) 0%, transparent 50%),
              linear-gradient(to bottom, #f8fafc, #f1f5f9)
            `,
          }}
        >
          {/* Definitions */}
          <defs>
            {/* Gradients for each node type */}
            {Object.entries(NODE_TYPE_CONFIG).map(([type, config]) => (
              <linearGradient key={type} id={`gradient-${type}`} x1="0%" y1="0%" x2="100%" y2="100%">
                <stop offset="0%" stopColor="white" stopOpacity="0.4" />
                <stop offset="100%" stopColor="white" stopOpacity="0" />
              </linearGradient>
            ))}

            {/* Glow filter */}
            <filter id="glow" x="-50%" y="-50%" width="200%" height="200%">
              <feGaussianBlur stdDeviation="3" result="coloredBlur" />
              <feMerge>
                <feMergeNode in="coloredBlur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>

            {/* Shadow filter */}
            <filter id="shadow" x="-20%" y="-20%" width="140%" height="140%">
              <feDropShadow dx="0" dy="2" stdDeviation="3" floodOpacity="0.1" />
            </filter>

            {/* Grid pattern */}
            <pattern id="grid" width="40" height="40" patternUnits="userSpaceOnUse">
              <path d="M 40 0 L 0 0 0 40" fill="none" stroke="#e2e8f0" strokeWidth="0.5" />
            </pattern>
          </defs>

          {/* Background with grid */}
          <g transform={`scale(${zoom}) translate(${pan.x / zoom}, ${pan.y / zoom})`}>
            {/* Grid background */}
            <rect
              id="canvas-background"
              x={-CANVAS_SIZE.width}
              y={-CANVAS_SIZE.height}
              width={CANVAS_SIZE.width * 3}
              height={CANVAS_SIZE.height * 3}
              fill="url(#grid)"
              opacity="0.5"
            />

            {/* Edges layer */}
            <g className="edges-layer">
              {edges.map(renderEdge)}

              {/* Connection preview line */}
              {connectingFrom && (
                <line
                  id="connection-preview"
                  x1={nodes.find(n => n.id === connectingFrom)?.position.x || 0}
                  y1={nodes.find(n => n.id === connectingFrom)?.position.y || 0}
                  x2={0}
                  y2={0}
                  stroke="#22c55e"
                  strokeWidth="2"
                  strokeDasharray="10,5"
                  className="opacity-50 pointer-events-none"
                />
              )}
            </g>

            {/* Nodes layer */}
            <g className="nodes-layer">
              {filteredNodes.map(renderNode)}
            </g>
          </g>
        </svg>
      </div>

      {/* UI Overlays */}
      {renderToolbar()}
      {renderSearchAndFilters()}
      {renderStatsBar()}
      {renderLegend()}
      {renderMinimap()}
      {renderNodeDetailPanel()}
      {renderSimulationPanel()}

      {/* Connecting mode indicator */}
      {connectingFrom && (
        <div className="fixed bottom-4 left-1/2 -translate-x-1/2 z-40">
          <Card className="shadow-lg border-green-300 bg-green-50">
            <CardContent className="p-3 flex items-center gap-3">
              <div className="w-3 h-3 rounded-full bg-green-500 animate-pulse" />
              <span className="text-sm font-medium">
                Click another node to connect to{' '}
                <strong>{nodes.find(n => n.id === connectingFrom)?.name}</strong>
              </span>
              <Button size="sm" variant="ghost" onClick={() => setConnectingFrom(null)}>
                Cancel
              </Button>
            </CardContent>
          </Card>
        </div>
      )}

      {/* Empty state for filters */}
      {filteredNodes.length === 0 && (
        <div className="absolute inset-0 flex items-center justify-center pointer-events-none pt-12">
          <Card className="shadow-lg max-w-md">
            <CardContent className="p-6 text-center">
              <Search className="w-12 h-12 mx-auto text-muted-foreground mb-4" />
              <h3 className="text-lg font-semibold mb-2">No nodes found</h3>
              <p className="text-sm text-muted-foreground">
                Try adjusting your search query or filters to find what you're looking for.
              </p>
              <Button 
                variant="outline" 
                className="mt-4"
                onClick={() => {
                  setSearchQuery('');
                  setFilterType('all');
                  setFilterRisk('all');
                }}
              >
                Clear Filters
              </Button>
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}
