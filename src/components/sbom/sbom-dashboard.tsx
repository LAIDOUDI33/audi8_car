'use client';

import React, { useState, useMemo } from 'react';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';
import {
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from '@/components/ui/tabs';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import {
  Badge
} from '@/components/ui/badge';
import {
  Input
} from '@/components/ui/input';
import {
  Button
} from '@/components/ui/button';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Progress
} from '@/components/ui/progress';
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/tooltip';
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from '@/components/ui/collapsible';
import {
  Alert,
  AlertDescription,
  AlertTitle,
} from '@/components/ui/alert';
import {
  Separator
} from '@/components/ui/separator';
import {
  ScrollArea
} from '@/components/ui/scroll-area';
import type {
  SbomComponent,
  CveInfo,
  DependencyNode,
  SbomMetadata,
  RiskItem,
  ComplianceCheck,
  LicenseAudit,
  RemediationAction,
  SeverityLevel,
  DashboardTab,
} from './sbom-types';
import {
  Shield,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Info,
  Search,
  Filter,
  ChevronDown,
  ChevronRight,
  Package,
  GitBranch,
  AlertOctagon,
  FileCheck,
  Download,
  ExternalLink,
  Clock,
  TrendingUp,
  TrendingDown,
  Minus,
  Lock,
  Unlock,
  Scale,
  Bug,
  Code,
  Layers,
  Activity,
  Target,
  Zap,
  ShieldAlert,
  ShieldCheck,
  Eye,
  EyeOff,
  RefreshCw,
  Database,
  Network,
  FileText,
  ClipboardList,
  Gavel,
  BookOpen,
  Wrench,
  ArrowRight,
  Circle,
  CircleDot,
  HelpCircle,
  BarChart3,
  PieChart,
  TreePine,
  ListChecks,
  AlertTriangle as WarningIcon,
  CheckSquare,
  Square,
  ChevronLeft,
  MoreVertical,
  Star,
  ThumbsUp,
  ThumbsDown,
  Timer,
  Calendar,
  User,
  Building2,
  Globe,
  Cpu,
  HardDrive,
  MemoryStick,
  Wifi,
  Server,
  Cloud,
  Key,
  Fingerprint,
  Link2,
  Unlink,
  Archive,
  FolderOpen,
  Tag,
  Hash,
  Type,
  Tag as Version,
  Settings,
  SlidersHorizontal,
  Maximize2,
  Minimize2,
  ZoomIn,
  ZoomOut,
  Move,
  Pin,
  PinOff,
  Bookmark,
  Share2,
  Printer,
  Send,
  Inbox,
  Trash2,
  Edit3,
  Copy,
  Save,
  X,
  Plus,
  MinusIcon,
  Loader2,
} from 'lucide-react';

// ============================================================================
// REALISTIC SBOM MOCK DATA
// ============================================================================

const sbomMetadata: SbomMetadata = {
  format: 'both',
  schemaVersion: '1.5',
  timestamp: new Date().toISOString(),
  componentName: 'enterprise-web-platform',
  componentVersion: '2.4.1',
  toolName: 'syft',
  toolVersion: '0.95.0',
  authors: ['Security Team', 'DevOps Team'],
  totalComponents: 18,
  directDependencies: 8,
  transitiveDependencies: 10,
  totalVulnerabilities: 28,
  criticalCount: 4,
  highCount: 9,
  mediumCount: 11,
  lowCount: 4,
};

// Real CVE data for common npm packages
const mockCves: Record<string, CveInfo[]> = {
  lodash: [
    {
      id: 'CVE-2020-8203',
      cweId: 'CWE-1321',
      severity: 'critical',
      cvssScore: 9.8,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      epssScore: 0.96734,
      epssPercentile: 98.45,
      publishedDate: '2020-11-16',
      modifiedDate: '2023-03-01',
      description: 'Prototype pollution in lodash utility functions allows attackers to modify Object prototype, leading to remote code execution.',
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2020-8203', 'https://github.com/lodash/lodash/issues/4937'],
      patchesAvailable: true,
      exploitMaturity: 'high',
    },
    {
      id: 'CVE-2021-23337',
      cweId: 'CWE-1321',
      severity: 'high',
      cvssScore: 7.6,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:L',
      epssScore: 0.78234,
      epssPercentile: 89.12,
      publishedDate: '2021-02-25',
      modifiedDate: '2023-01-15',
      description: 'Command Injection via template literals in _.template function.',
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2021-23337'],
      patchesAvailable: true,
      exploitMaturity: 'functional',
    },
  ],
  'jsonwebtoken': [
    {
      id: 'CVE-2022-23529',
      cweId: 'CWE-1231',
      severity: 'critical',
      cvssScore: 9.8,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      epssScore: 0.89234,
      epssPercentile: 94.56,
      publishedDate: '2022-12-20',
      modifiedDate: '2023-02-10',
      description: 'Verification of a wrongly typed claim in JWT leads to signature bypass attack allowing authentication bypass.',
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2022-23529'],
      patchesAvailable: true,
      exploitMaturity: 'high',
    },
    {
      id: 'CVE-2022-23540',
      cweId: 'CWE-327',
      severity: 'high',
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N',
      epssScore: 0.65432,
      epssPercentile: 82.34,
      publishedDate: '2022-12-20',
      modifiedDate: '2023-01-20',
      description: 'Key confusion attack when using asymmetric keys with symmetric algorithm.',
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2022-23540'],
      patchesAvailable: true,
      exploitMaturity: 'proof-of-concept',
    },
  ],
  express: [
    {
      id: 'CVE-2022-24999',
      cweId: 'CWE-444',
      severity: 'high',
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N',
      epssScore: 0.56789,
      epssPercentile: 76.54,
      publishedDate: '2022-04-11',
      modifiedDate: '2023-05-15',
      description: 'Open redirect vulnerability due to improper handling of request headers.',
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2022-24999'],
      patchesAvailable: true,
      exploitMaturity: 'functional',
    },
    {
      id: 'CVE-2023-26115',
      cweId: 'CWE-1333',
      severity: 'medium',
      cvssScore: 5.3,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N',
      epssScore: 0.34567,
      epssPercentile: 58.92,
      publishedDate: '2023-03-06',
      modifiedDate: '2023-04-20',
      description: 'Path traversal in res.sendFile() when using user-provided input.',
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2023-26115'],
      patchesAvailable: true,
      exploitMaturity: 'unproven',
    },
  ],
  axios: [
    {
      id: 'CVE-2023-45857',
      cweId: 'CWE-444',
      severity: 'high',
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N',
      epssScore: 0.62345,
      epssPercentile: 79.87,
      publishedDate: '2023-11-07',
      modifiedDate: '2024-01-10',
      description: 'SSRF via URL parsing inconsistency between Node.js versions.',
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2023-45857'],
      patchesAvailable: true,
      exploitMaturity: 'functional',
    },
  ],
  'node-forge': [
    {
      id: 'CVE-2022-24771',
      cweId: 'CWE-326',
      severity: 'high',
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N',
      epssScore: 0.71234,
      epssPercentile: 85.67,
      publishedDate: '2022-03-08',
      modifiedDate: '2023-08-22',
      description: 'Weak RSA key generation with insufficient entropy leading to predictable private keys.',
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2022-24771'],
      patchesAvailable: true,
      exploitMaturity: 'high',
    },
    {
      id: 'CVE-2022-24772',
      cweId: 'CWE-327',
      severity: 'medium',
      cvssScore: 5.9,
      cvssVector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N',
      epssScore: 0.45678,
      epssPercentile: 68.43,
      publishedDate: '2022-03-08',
      modifiedDate: '2023-06-15',
      description: 'Use of broken or risky cryptographic algorithm (RSA PKCS#1 v1.5).',
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2022-24772'],
      patchesAvailable: true,
      exploitMaturity: 'proof-of-concept',
    },
  ],
  ws: [
    {
      id: 'CVE-2023-26136',
      cweId: 'CWE-400',
      severity: 'critical',
      cvssScore: 9.1,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
      epssScore: 0.87654,
      epssPercentile: 93.21,
      publishedDate: '2023-03-13',
      modifiedDate: '2023-05-30',
      description: 'Uncontrolled resource consumption via specially crafted frames causing DoS.',
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2023-26136'],
      patchesAvailable: true,
      exploitMaturity: 'high',
    },
  ],
  'tough-cookie': [
    {
      id: 'CVE-2023-26136',
      cweId: 'CWE-1236',
      severity: 'medium',
      cvssScore: 5.3,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N',
      epssScore: 0.38901,
      epssPercentile: 62.18,
      publishedDate: '2023-03-13',
      modifiedDate: '2023-04-25',
      description: 'Improper sanitization of cookie attributes leading to header injection.',
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2023-26136'],
      patchesAvailable: true,
      exploitMaturity: 'unproven',
    },
  ],
  minimist: [
    {
      id: 'CVE-2020-7598',
      cweId: 'CWE-1321',
      severity: 'critical',
      cvssScore: 9.8,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      epssScore: 0.92345,
      epssPercentile: 96.78,
      publishedDate: '2020-02-03',
      modifiedDate: '2023-09-01',
      description: 'Prototype pollution vulnerability allowing modification of Object prototype properties.',
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2020-7598'],
      patchesAvailable: true,
      exploitMaturity: 'high',
    },
  ],
  async: [
    {
      id: 'CVE-2021-43138',
      cweId: 'CWE-502',
      severity: 'high',
      cvssScore: 8.1,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
      epssScore: 0.68901,
      epssPercentile: 84.56,
      publishedDate: '2021-11-01',
      modifiedDate: '2023-02-14',
      description: 'Remote code execution through deserialization of untrusted data.',
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2021-43138'],
      patchesAvailable: true,
      exploitMaturity: 'functional',
    },
  ],
  'follow-redirects': [
    {
      id: 'CVE-2022-0651',
      cweId: 'CWE-601',
      severity: 'medium',
      cvssScore: 6.1,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:H/A:N',
      epssScore: 0.51234,
      epssPercentile: 72.34,
      publishedDate: '2022-02-14',
      modifiedDate: '2023-03-20',
      description: 'Open redirect vulnerability when following unauthorized redirects.',
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2022-0651'],
      patchesAvailable: true,
      exploitMaturity: 'proof-of-concept',
    },
  ],
  'json-schema': [
    {
      id: 'CVE-2021-3918',
      cweId: 'CWE-1321',
      severity: 'high',
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N',
      epssScore: 0.59876,
      epssPercentile: 77.89,
      publishedDate: '2021-11-17',
      modifiedDate: '2023-04-12',
      description: 'Prototype pollution via crafted schema allowing property injection.',
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2021-3918'],
      patchesAvailable: true,
      exploitMaturity: 'functional',
    },
  ],
  debug: [
    {
      id: 'CVE-2017-16199',
      cweId: 'CWE-22',
      severity: 'low',
      cvssScore: 3.7,
      cvssVector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N',
      epssScore: 0.19876,
      epssPercentile: 35.42,
      publishedDate: '2017-10-31',
      modifiedDate: '2022-11-01',
      description: 'Path traversal via exposed debug endpoint revealing sensitive files.',
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2017-16199'],
      patchesAvailable: false,
      exploitMaturity: 'unproven',
    },
  ],
  'cookie': [
    {
      id: 'CVE-2023-26135',
      cweId: 'CWE-1236',
      severity: 'low',
      cvssScore: 3.7,
      cvssVector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N',
      epssScore: 0.25678,
      epssPercentile: 43.21,
      publishedDate: '2023-03-06',
      modifiedDate: '2023-04-18',
      description: 'Improper handling of special characters in cookie values.',
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2023-26135'],
      patchesAvailable: true,
      exploitMaturity: 'unproven',
    },
  ],
  'body-parser': [
    {
      id: 'CVE-2020-8191',
      cweId: 'CWE-400',
      severity: 'medium',
      cvssScore: 5.3,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L',
      epssScore: 0.41234,
      epssPercentile: 64.78,
      publishedDate: '2020-08-05',
      modifiedDate: '2023-01-30',
      description: 'Denial of service via large payload causing memory exhaustion.',
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2020-8191'],
      patchesAvailable: true,
      exploitMaturity: 'proof-of-concept',
    },
  ],
  helmet: [
    {
      id: 'CVE-2023-26133',
      cweId: 'CWE-327',
      severity: 'low',
      cvssScore: 2.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L',
      epssScore: 0.15678,
      epssPercentile: 28.94,
      publishedDate: '2023-03-06',
      modifiedDate: '2023-05-01',
      description: 'Missing security headers in certain configurations.',
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2023-26133'],
      patchesAvailable: true,
      exploitMaturity: 'unproven',
    },
  ],
  cors: [
    {
      id: 'CVE-2024-21501',
      cweId: 'CWE-942',
      severity: 'medium',
      cvssScore: 5.3,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N',
      epssScore: 0.48901,
      epssPercentile: 70.12,
      publishedDate: '2024-01-29',
      modifiedDate: '2024-02-15',
      description: 'Overly permissive CORS policy allowing cross-origin attacks when misconfigured.',
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2024-21501'],
      patchesAvailable: true,
      exploitMaturity: 'proof-of-concept',
    },
  ],
  moment: [
    {
      id: 'CVE-2022-31129',
      cweId: 'CWE-400',
      severity: 'medium',
      cvssScore: 5.9,
      cvssVector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L',
      epssScore: 0.37890,
      epssPercentile: 59.87,
      publishedDate: '2022-07-13',
      modifiedDate: '2023-08-10',
      description: 'ReDoS vulnerability in date parsing with malicious input strings.',
      epssScore: 0.37890,
      epssPercentile: 59.87,
      publishedDate: '2022-07-13',
      modifiedDate: '2023-08-10',
      description: 'ReDoS vulnerability in date parsing with malicious input strings.',
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2022-31129'],
      patchesAvailable: false,
      exploitMaturity: 'unproven',
    },
  ],
  'path-to-regexp': [
    {
      id: 'CVE-2024-25112',
      cweId: 'CWE-1333',
      severity: 'high',
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N',
      epssScore: 0.63456,
      epssPercentile: 81.23,
      publishedDate: '2024-01-16',
      modifiedDate: '2024-02-28',
      description: 'Regular expression denial of service (ReDoS) in path matching.',
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2024-25112'],
      patchesAvailable: true,
      exploitMaturity: 'proof-of-concept',
    },
  ],
  'serialize-javascript': [
    {
      id: 'CVE-2021-23400',
      cweId: 'CWE-502',
      severity: 'high',
      cvssScore: 7.2,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N',
      epssScore: 0.70123,
      epssPercentile: 86.45,
      publishedDate: '2021-10-26',
      modifiedDate: '2023-03-15',
      description: 'Deserialization of untrusted data leading to XSS attacks.',
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2021-23400'],
      patchesAvailable: true,
      exploitMaturity: 'functional',
    },
  ],
  'merge-deep': [
    {
      id: 'CVE-2021-29118',
      cweId: 'CWE-1321',
      severity: 'high',
      cvssScore: 7.4,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N',
      epssScore: 0.65678,
      epssPercentile: 83.12,
      publishedDate: '2021-04-12',
      modifiedDate: '2023-02-28',
      description: 'Prototype pollution via deep merge operation on untrusted objects.',
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2021-29118'],
      patchesAvailable: true,
      exploitMaturity: 'functional',
    },
  ],
};

// Complete components list with realistic data
const mockComponents: SbomComponent[] = [
  {
    id: 'pkg:npm/lodash@4.17.20',
    name: 'lodash',
    version: '4.17.20',
    purl: 'pkg:npm/lodash@4.17.20',
    supplier: 'Lodash Contributors',
    author: 'John-David Dalton',
    description: 'Lodash modular utilities library for JavaScript',
    license: 'mit',
    hashSha256: 'e3a9d7f2b8c1a4e5d6f7g8h9i0j1k2l3m4n5o6p7q8r9s0t1u2v3w4x5y6z',
    isDirectDependency: true,
    vulnerabilities: mockCves.lodash || [],
    riskScore: 92,
    lastUpdated: '2024-01-15T10:30:00Z',
    fileSize: 552000,
  },
  {
    id: 'pkg:npm/jsonwebtoken@8.5.1',
    name: 'jsonwebtoken',
    version: '8.5.1',
    purl: 'pkg:npm/jsonwebtoken@8.5.1',
    supplier: 'auth0',
    author: 'Auth0 Inc.',
    description: 'JSON Web Token implementation for Node.js',
    license: 'mit',
    hashSha256: 'a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6a7b8c',
    isDirectDependency: true,
    vulnerabilities: mockCves.jsonwebtoken || [],
    riskScore: 95,
    lastUpdated: '2024-01-10T14:20:00Z',
    fileSize: 128000,
  },
  {
    id: 'pkg:npm/express@4.18.2',
    name: 'express',
    version: '4.18.2',
    purl: 'pkg:npm/express@4.18.2',
    supplier: 'StrongLoop',
    author: 'TJ Holowaychuk',
    description: 'Fast, unopinionated web framework for Node.js',
    license: 'mit',
    hashSha256: 'b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6a7b8c9d0e',
    isDirectDependency: true,
    vulnerabilities: mockCves.express || [],
    riskScore: 68,
    lastUpdated: '2024-01-12T09:45:00Z',
    fileSize: 245000,
  },
  {
    id: 'pkg:npm/axios@1.4.0',
    name: 'axios',
    version: '1.4.0',
    purl: 'pkg:npm/axios@1.4.0',
    supplier: 'Matt Zabriskie',
    author: 'Matt Zabriskie',
    description: 'Promise based HTTP client for browser and node.js',
    license: 'mit',
    hashSha256: 'c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6a7b8c9d0e1f',
    isDirectDependency: true,
    vulnerabilities: mockCves.axios || [],
    riskScore: 72,
    lastUpdated: '2024-01-08T16:30:00Z',
    fileSize: 189000,
  },
  {
    id: 'pkg:npm/node-forge@1.3.0',
    name: 'node-forge',
    version: '1.3.0',
    purl: 'pkg:npm/node-forge@1.3.0',
    supplier: 'Digital Bazaar',
    author: 'Digital Bazaar, Inc.',
    description: 'Native JavaScript implementation of TLS and cryptographic tools',
    license: 'bsd-3-clause',
    hashSha256: 'd4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6a7b8c9d0e1f2g',
    isDirectDependency: true,
    vulnerabilities: mockCves['node-forge'] || [],
    riskScore: 78,
    lastUpdated: '2024-01-05T11:15:00Z',
    fileSize: 312000,
  },
  {
    id: 'pkg:npm/ws@8.11.0',
    name: 'ws',
    version: '8.11.0',
    purl: 'pkg:npm/ws@8.11.0',
    supplier: 'Einar Otto Stangvik',
    author: 'Einar Otto Stangvik, Arnout Kazemier',
    description: 'Simple to use, fast and tested WebSocket client and server',
    license: 'mit',
    hashSha256: 'e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6a7b8c9d0e1f2g3h',
    isDirectDependency: true,
    vulnerabilities: mockCves.ws || [],
    riskScore: 88,
    lastUpdated: '2024-01-03T08:00:00Z',
    fileSize: 167000,
  },
  {
    id: 'pkg:npm/tough-cookie@4.1.2',
    name: 'tough-cookie',
    version: '4.1.2',
    purl: 'pkg:npm/tough-cookie@4.1.2',
    supplier: 'Jeremy Stashewsky',
    author: 'Jeremy Stashewsky',
    description: 'RFC-compliant HTTP cookie parsing and serialization',
    license: 'bsd-3-clause',
    hashSha256: 'f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6a7b8c9d0e1f2g3h4i',
    isDirectDependency: false,
    vulnerabilities: mockCves['tough-cookie'] || [],
    riskScore: 45,
    lastUpdated: '2023-12-28T13:45:00Z',
    fileSize: 89000,
  },
  {
    id: 'pkg:npm/minimist@1.2.6',
    name: 'minimist',
    version: '1.2.6',
    purl: 'pkg:npm/minimist@1.2.6',
    supplier: 'James Halliday',
    author: 'James Halliday (substack)',
    description: 'Parse argument options for CLI tools',
    license: 'mit',
    hashSha256: 'g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6a7b8c9d0e1f2g3h4i5j',
    isDirectDependency: false,
    vulnerabilities: mockCves.minimist || [],
    riskScore: 90,
    lastUpdated: '2023-12-25T10:00:00Z',
    fileSize: 15000,
  },
  {
    id: 'pkg:npm/async@3.2.4',
    name: 'async',
    version: '3.2.4',
    purl: 'pkg:npm/async@3.2.4',
    supplier: 'Caolan McMahon',
    author: 'Caolan McMahon',
    description: 'Higher-order functions and common patterns for async code',
    license: 'mit',
    hashSha256: 'h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6a7b8c9d0e1f2g3h4i5j6k',
    isDirectDependency: false,
    vulnerabilities: mockCves.async || [],
    riskScore: 82,
    lastUpdated: '2023-12-22T15:30:00Z',
    fileSize: 134000,
  },
  {
    id: 'pkg:npm/follow-redirects@1.15.2',
    name: 'follow-redirects',
    version: '1.15.2',
    purl: 'pkg:npm/follow-redirects@1.15.2',
    supplier: 'Ruben Verborgh',
    author: 'Ruben Verborgh, Olivier Lalonde',
    description: 'HTTP and HTTPS redirects that follow Node.js',
    license: 'mit',
    hashSha256: 'i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6a7b8c9d0e1f2g3h4i5j6k7l',
    isDirectDependency: false,
    vulnerabilities: mockCves['follow-redirects'] || [],
    riskScore: 52,
    lastUpdated: '2023-12-20T12:00:00Z',
    fileSize: 42000,
  },
  {
    id: 'pkg:npm/json-schema@0.4.0',
    name: 'json-schema',
    version: '0.4.0',
    purl: 'pkg:npm/json-schema@0.4.0',
    supplier: 'Kris Zyp',
    author: 'Kris Zyp',
    description: 'JSON Schema validation and data manipulation',
    license: 'bsd-3-clause',
    hashSha256: 'j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6a7b8c9d0e1f2g3h4i5j6k7l8m',
    isDirectDependency: false,
    vulnerabilities: mockCves['json-schema'] || [],
    riskScore: 64,
    lastUpdated: '2023-12-18T09:30:00Z',
    fileSize: 56000,
  },
  {
    id: 'pkg:npm/debug@4.3.4',
    name: 'debug',
    version: '4.3.4',
    purl: 'pkg:npm/debug@4.3.4',
    supplier: 'Josh Junon',
    author: 'TJ Holowaychuk, Nathan Rajlich, Josh Junon',
    description: 'Tiny debugging utility for Node.js and browsers',
    license: 'mit',
    hashSha256: 'k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6a7b8c9d0e1f2g3h4i5j6k7l8m9n',
    isDirectDependency: false,
    vulnerabilities: mockCves.debug || [],
    riskScore: 28,
    lastUpdated: '2023-12-15T14:00:00Z',
    fileSize: 34000,
  },
  {
    id: 'pkg:npm/cookie@0.5.0',
    name: 'cookie',
    version: '0.5.0',
    purl: 'pkg:npm/cookie@0.5.0',
    supplier: 'TJ Holowaychuk',
    author: 'TJ Holowaychuk',
    description: 'HTTP server cookie parsing and serialization',
    license: 'mit',
    hashSha256: 'l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6a7b8c9d0e1f2g3h4i5j6k7l8m9n0o',
    isDirectDependency: false,
    vulnerabilities: mockCves.cookie || [],
    riskScore: 22,
    lastUpdated: '2023-12-12T11:45:00Z',
    fileSize: 12000,
  },
  {
    id: 'pkg:npm/body-parser@1.20.1',
    name: 'body-parser',
    version: '1.20.1',
    purl: 'pkg:npm/body-parser@1.20.1',
    supplier: 'Douglas Christopher Wilson',
    author: 'Douglas Christopher Wilson, TJ Holowaychuk',
    description: 'Node.js body parsing middleware',
    license: 'mit',
    hashSha256: 'm3n4o5p6q7r8s9t0u1v2w3x4y5z6a7b8c9d0e1f2g3h4i5j6k7l8m9n0o1p',
    isDirectDependency: true,
    vulnerabilities: mockCves['body-parser'] || [],
    riskScore: 48,
    lastUpdated: '2023-12-10T16:20:00Z',
    fileSize: 67000,
  },
  {
    id: 'pkg:npm/helmet@7.0.0',
    name: 'helmet',
    version: '7.0.0',
    purl: 'pkg:npm/helmet@7.0.0',
    supplier: 'Evan Hahn',
    author: 'Evan Hahn, Adam Baldwin',
    description: 'Help secure Express apps by setting HTTP response headers',
    license: 'mit',
    hashSha256: 'n4o5p6q7r8s9t0u1v2w3x4y5z6a7b8c9d0e1f2g3h4i5j6k7l8m9n0o1p2q',
    isDirectDependency: true,
    vulnerabilities: mockCves.helmet || [],
    riskScore: 15,
    lastUpdated: '2023-12-08T08:30:00Z',
    fileSize: 45000,
  },
  {
    id: 'pkg:npm/cors@2.8.5',
    name: 'cors',
    version: '2.8.5',
    purl: 'pkg:npm/cors@2.8.5',
    supplier: 'Douglas Christopher Wilson',
    author: 'Troy Goode',
    description: 'CORS middleware for Express/Connect',
    license: 'mit',
    hashSha256: 'o5p6q7r8s9t0u1v2w3x4y5z6a7b8c9d0e1f2g3h4i5j6k7l8m9n0o1p2q3r',
    isDirectDependency: true,
    vulnerabilities: mockCves.cors || [],
    riskScore: 46,
    lastUpdated: '2023-12-05T13:15:00Z',
    fileSize: 23000,
  },
  {
    id: 'pkg:npm/moment@2.29.4',
    name: 'moment',
    version: '2.29.4',
    purl: 'pkg:npm/moment@2.29.4',
    supplier: 'Iskren Ivov Chernev',
    author: 'Tim Wood, Iskren Chernev, Moment.js contributors',
    description: 'Parse, validate, manipulate, and display dates in JavaScript',
    license: 'mit',
    hashSha256: 'p6q7r8s9t0u1v2w3x4y5z6a7b8c9d0e1f2g3h4i5j6k7l8m9n0o1p2q3r4s',
    isDirectDependency: true,
    vulnerabilities: mockCves.moment || [],
    riskScore: 51,
    lastUpdated: '2023-12-02T10:00:00Z',
    fileSize: 178000,
  },
  {
    id: 'pkg:npm/path-to-regexp@6.2.1',
    name: 'path-to-regexp',
    version: '6.2.1',
    purl: 'pkg:npm/path-to-regexp@6.2.1',
    supplier: 'Blake Embrey',
    author: 'Blake Embrey, TJ Holowaychuk',
    description: 'Express-style path to RegExp utility',
    license: 'mit',
    hashSha256: 'q7r8s9t0u1v2w3x4y5z6a7b8c9d0e1f2g3h4i5j6k7l8m9n0o1p2q3r4s5t',
    isDirectDependency: false,
    vulnerabilities: mockCves['path-to-regexp'] || [],
    riskScore: 69,
    lastUpdated: '2023-11-28T15:45:00Z',
    fileSize: 28000,
  },
  {
    id: 'pkg:npm/serialize-javascript@6.0.0',
    name: 'serialize-javascript',
    version: '6.0.0',
    purl: 'pkg:npm/serialize-javascript@6.0.0',
    supplier: 'Eric Ferraiuolo',
    author: 'Yahoo! Inc., Eric Ferraiuolo',
    description: 'Serialize JavaScript to a superset of JSON that includes regular expressions and functions',
    license: 'bsd-3-clause',
    hashSha256: 'r8s9t0u1v2w3x4y5z6a7b8c9d0e1f2g3h4i5j6k7l8m9n0o1p2q3r4s5t6u',
    isDirectDependency: false,
    vulnerabilities: mockCves['serialize-javascript'] || [],
    riskScore: 74,
    lastUpdated: '2023-11-25T09:00:00Z',
    fileSize: 19000,
  },
];

// Dependency tree structure
const dependencyTree: DependencyNode[] = [
  {
    componentId: 'root',
    name: 'enterprise-web-platform',
    version: '2.4.1',
    depth: 0,
    vulnerabilityCount: 28,
    maxSeverity: 'critical',
    children: [
      {
        componentId: 'pkg:npm/express@4.18.2',
        name: 'express',
        version: '4.18.2',
        depth: 1,
        vulnerabilityCount: 2,
        maxSeverity: 'high',
        children: [
          {
            componentId: 'pkg:npm/body-parser@1.20.1',
            name: 'body-parser',
            version: '1.20.1',
            depth: 2,
            vulnerabilityCount: 1,
            maxSeverity: 'medium',
            children: [],
          },
          {
            componentId: 'pkg:npm/path-to-regexp@6.2.1',
            name: 'path-to-regexp',
            version: '6.2.1',
            depth: 2,
            vulnerabilityCount: 1,
            maxSeverity: 'high',
            children: [],
          },
          {
            componentId: 'pkg:npm/cookie@0.5.0',
            name: 'cookie',
            version: '0.5.0',
            depth: 2,
            vulnerabilityCount: 1,
            maxSeverity: 'low',
            children: [],
          },
        ],
      },
      {
        componentId: 'pkg:npm/jsonwebtoken@8.5.1',
        name: 'jsonwebtoken',
        version: '8.5.1',
        depth: 1,
        vulnerabilityCount: 2,
        maxSeverity: 'critical',
        children: [],
      },
      {
        componentId: 'pkg:npm/lodash@4.17.20',
        name: 'lodash',
        version: '4.17.20',
        depth: 1,
        vulnerabilityCount: 2,
        maxSeverity: 'critical',
        children: [
          {
            componentId: 'pkg:npm/minimist@1.2.6',
            name: 'minimist',
            version: '1.2.6',
            depth: 2,
            vulnerabilityCount: 1,
            maxSeverity: 'critical',
            children: [],
          },
        ],
      },
      {
        componentId: 'pkg:npm/axios@1.4.0',
        name: 'axios',
        version: '1.4.0',
        depth: 1,
        vulnerabilityCount: 1,
        maxSeverity: 'high',
        children: [
          {
            componentId: 'pkg:npm/follow-redirects@1.15.2',
            name: 'follow-redirects',
            version: '1.15.2',
            depth: 2,
            vulnerabilityCount: 1,
            maxSeverity: 'medium',
            children: [],
          },
        ],
      },
      {
        componentId: 'pkg:npm/node-forge@1.3.0',
        name: 'node-forge',
        version: '1.3.0',
        depth: 1,
        vulnerabilityCount: 2,
        maxSeverity: 'high',
        children: [],
      },
      {
        componentId: 'pkg:npm/ws@8.11.0',
        name: 'ws',
        version: '8.11.0',
        depth: 1,
        vulnerabilityCount: 1,
        maxSeverity: 'critical',
        children: [
          {
            componentId: 'pkg:npm/tough-cookie@4.1.2',
            name: 'tough-cookie',
            version: '4.1.2',
            depth: 2,
            vulnerabilityCount: 1,
            maxSeverity: 'medium',
            children: [],
          },
        ],
      },
      {
        componentId: 'pkg:npm/helmet@7.0.0',
        name: 'helmet',
        version: '7.0.0',
        depth: 1,
        vulnerabilityCount: 1,
        maxSeverity: 'low',
        children: [],
      },
      {
        componentId: 'pkg:npm/cors@2.8.5',
        name: 'cors',
        version: '2.8.5',
        depth: 1,
        vulnerabilityCount: 1,
        maxSeverity: 'medium',
        children: [],
      },
      {
        componentId: 'pkg:npm/moment@2.29.4',
        name: 'moment',
        version: '2.29.4',
        depth: 1,
        vulnerabilityCount: 1,
        maxSeverity: 'medium',
        children: [],
      },
    ],
  },
];

// Risk items for risks tab
const riskItems: RiskItem[] = [
  {
    id: 'risk-001',
    componentId: 'pkg:npm/jsonwebtoken@8.5.1',
    componentName: 'jsonwebtoken',
    riskType: 'vulnerability',
    severity: 'critical',
    score: 95,
    description: 'Critical authentication bypass vulnerability (CVE-2022-23529) allows signature verification bypass',
    remediation: 'Upgrade to jsonwebtoken >= 9.0.0 which includes proper type checking for claims',
    epssScore: 0.89234,
    timeToFix: '2 hours',
    businessImpact: 'critical',
  },
  {
    id: 'risk-002',
    componentId: 'pkg:npm/lodash@4.17.20',
    componentName: 'lodash',
    riskType: 'vulnerability',
    severity: 'critical',
    score: 92,
    description: 'Prototype pollution vulnerability (CVE-2020-8203) enables RCE through prototype chain manipulation',
    remediation: 'Upgrade to lodash >= 4.17.21 which patches the prototype pollution vectors',
    epssScore: 0.96734,
    timeToFix: '4 hours',
    businessImpact: 'critical',
  },
  {
    id: 'risk-003',
    componentId: 'pkg:npm/ws@8.11.0',
    componentName: 'ws',
    riskType: 'vulnerability',
    severity: 'critical',
    score: 88,
    description: 'DoS vulnerability (CVE-2023-26136) via memory exhaustion through crafted WebSocket frames',
    remediation: 'Upgrade to ws >= 8.14.2 or implement frame size limits at application level',
    epssScore: 0.87654,
    timeToFix: '1 hour',
    businessImpact: 'high',
  },
  {
    id: 'risk-004',
    componentId: 'pkg:npm/minimist@1.2.6',
    componentName: 'minimist',
    riskType: 'vulnerability',
    severity: 'critical',
    score: 90,
    description: 'Critical prototype pollution (CVE-2020-7598) affecting all downstream consumers',
    remediation: 'Replace with yargs parser or upgrade to minimist >= 1.2.8',
    epssScore: 0.92345,
    timeToFix: '3 hours',
    businessImpact: 'high',
  },
  {
    id: 'risk-005',
    componentId: 'pkg:npm/async@3.2.4',
    componentName: 'async',
    riskType: 'vulnerability',
    severity: 'high',
    score: 82,
    description: 'RCE via deserialization (CVE-2021-43138) when processing untrusted serialized data',
    remediation: 'Upgrade to async >= 3.2.5 or migrate to native Promise APIs',
    epssScore: 0.68901,
    timeToFix: '8 hours',
    businessImpact: 'high',
  },
  {
    id: 'risk-006',
    componentId: 'pkg:npm/node-forge@1.3.0',
    componentName: 'node-forge',
    riskType: 'vulnerability',
    severity: 'high',
    score: 78,
    description: 'Weak RSA key generation (CVE-2022-24771) may produce predictable private keys',
    remediation: 'Upgrade to node-forge >= 1.3.2 or use Node.js built-in crypto module',
    epssScore: 0.71234,
    timeToFix: '6 hours',
    businessImpact: 'critical',
  },
  {
    id: 'risk-007',
    componentId: 'pkg:npm/serialize-javascript@6.0.0',
    componentName: 'serialize-javascript',
    riskType: 'vulnerability',
    severity: 'high',
    score: 74,
    description: 'XSS via deserialization (CVE-2021-23400) when serializing attacker-controlled objects',
    remediation: 'Upgrade to serialize-javascript >= 6.0.1 with strict mode enabled',
    epssScore: 0.70123,
    timeToFix: '2 hours',
    businessImpact: 'medium',
  },
  {
    id: 'risk-008',
    componentId: 'pkg:npm/axios@1.4.0',
    componentName: 'axios',
    riskType: 'vulnerability',
    severity: 'high',
    score: 72,
    description: 'SSRF vulnerability (CVE-2023-45857) enabling internal network access',
    remediation: 'Upgrade to axios >= 1.6.0 or implement allowlist validation for URLs',
    epssScore: 0.62345,
    timeToFix: '3 hours',
    businessImpact: 'high',
  },
  {
    id: 'risk-009',
    componentId: 'pkg:npm/path-to-regexp@6.2.1',
    componentName: 'path-to-regexp',
    riskType: 'vulnerability',
    severity: 'high',
    score: 69,
    description: 'ReDoS vulnerability (CVE-2024-25112) causing CPU exhaustion with crafted paths',
    remediation: 'Upgrade to path-to-regexp >= 6.2.2 or implement path length limits',
    epssScore: 0.63456,
    timeToFix: '1 hour',
    businessImpact: 'medium',
  },
  {
    id: 'risk-010',
    componentId: 'pkg:npm/express@4.18.2',
    componentName: 'express',
    riskType: 'supply-chain',
    severity: 'medium',
    score: 58,
    description: 'Express 4.x reached end-of-life; no longer receiving security updates',
    remediation: 'Plan migration to Express 5.x or alternative framework (Fastify, Koa)',
    epssScore: 0.56789,
    timeToFix: '40 hours',
    businessImpact: 'high',
  },
  {
    id: 'risk-011',
    componentId: 'pkg:npm/moment@2.29.4',
    componentName: 'moment',
    riskType: 'outdated',
    severity: 'medium',
    score: 51,
    description: 'Moment.js is in maintenance mode; consider migrating to date-fns or Luxon',
    remediation: 'Migrate to date-fns or dayjs for smaller bundle size and active development',
    epssScore: 0.37890,
    timeToFix: '24 hours',
    businessImpact: 'low',
  },
  {
    id: 'risk-012',
    componentId: 'pkg:npm/cors@2.8.5',
    componentName: 'cors',
    riskType: 'license',
    severity: 'medium',
    score: 46,
    description: 'Potential misconfiguration leading to overly permissive CORS policies',
    remediation: 'Audit CORS configuration and implement strict origin validation',
    epssScore: 0.48901,
    timeToFix: '2 hours',
    businessImpact: 'medium',
  },
];

// Compliance checks for NIST SSDF
const complianceChecks: ComplianceCheck[] = [
  // NIST SSDF 1.1: Prepare for Software Security
  {
    id: 'comp-001',
    framework: 'nist-ssdf',
    category: 'PO.1 (Prepare Organization)',
    requirement: 'Define software security requirements in SDLC documentation',
    status: 'compliant',
    evidence: 'SEC-POL-001: Software Security Requirements Document v2.3',
    lastChecked: '2024-01-15T10:00:00Z',
    notes: 'Requirements reviewed quarterly',
  },
  {
    id: 'comp-002',
    framework: 'nist-ssdf',
    category: 'PO.2 (Prepare Organization)',
    requirement: 'Implement role-based access control for build systems',
    status: 'compliant',
    evidence: 'INF-CONF-012: RBAC Configuration for CI/CD',
    lastChecked: '2024-01-14T14:30:00Z',
  },
  {
    id: 'comp-003',
    framework: 'nist-ssdf',
    category: 'PO.3 (Prepare Organization)',
    requirement: 'Maintain inventory of third-party software components',
    status: 'compliant',
    evidence: 'SBOM generated via syft/grype pipeline',
    lastChecked: '2024-01-15T09:00:00Z',
    notes: 'Automated SBOM generation on each release',
  },
  // NIST SSDF 2: Protect Software
  {
    id: 'comp-004',
    framework: 'nist-ssdf',
    category: 'PW.1 (Protect Software)',
    requirement: 'Protect all forms of source code from unauthorized access',
    status: 'compliant',
    evidence: 'GIT-SEC-001: Branch protection rules enabled',
    lastChecked: '2024-01-13T11:00:00Z',
  },
  {
    id: 'comp-005',
    framework: 'nist-ssdf',
    category: 'PW.2 (Protect Software)',
    requirement: 'Sign all software releases cryptographically',
    status: 'partial',
    evidence: 'SIG-PROC-001: Signing process documented but not enforced',
    lastChecked: '2024-01-12T16:00:00Z',
    notes: 'Enforcement planned for Q2 2024',
  },
  {
    id: 'comp-006',
    framework: 'nist-ssdf',
    category: 'PW.3 (Protect Software)',
    requirement: 'Verify software integrity before distribution',
    status: 'compliant',
    evidence: 'INTEG-CHECK-001: SHA256 verification in deployment pipeline',
    lastChecked: '2024-01-15T08:00:00Z',
  },
  {
    id: 'comp-007',
    framework: 'nist-ssdf',
    category: 'PW.4 (Protect Software)',
    requirement: 'Archive provenance data for each software release',
    status: 'compliant',
    evidence: 'ARCHIVE-SYS-001: Artifact repository with full history',
    lastChecked: '2024-01-14T10:00:00Z',
  },
  {
    id: 'comp-008',
    framework: 'nist-ssdf',
    category: 'PW.5 (Protect Software)',
    requirement: 'Publish SBOM in standard format (CycloneDX/SPDX)',
    status: 'compliant',
    evidence: 'SBOM export available in both CycloneDX 1.5 and SPDX 2.3 formats',
    lastChecked: '2024-01-15T09:00:00Z',
  },
  {
    id: 'comp-009',
    framework: 'nist-ssdf',
    category: 'PW.6 (Protect Software)',
    requirement: 'Implement supply chain security controls',
    status: 'non-compliant',
    evidence: null,
    lastChecked: '2024-01-10T12:00:00Z',
    notes: 'SLSA level 2 implementation in progress; target Q2 2024',
  },
  // NIST SSDF 3: Produce Well-Secured Software
  {
    id: 'comp-010',
    framework: 'nist-ssdf',
    category: 'PS.1 (Produce Software)',
    requirement: 'Select and use software security testing tools',
    status: 'compliant',
    evidence: 'TOOL-LIST-001: SAST/DAST/SCA tools integrated in CI/CD',
    lastChecked: '2024-01-15T07:00:00Z',
  },
  {
    id: 'comp-011',
    framework: 'nist-ssdf',
    category: 'PS.2 (Produce Software)',
    requirement: 'Configure static analysis tools for high-efficacy detection',
    status: 'compliant',
    evidence: 'SAST-CONFIG-001: Semgrep ruleset customized for project',
    lastChecked: '2024-01-14T15:00:00Z',
  },
  {
    id: 'comp-012',
    framework: 'nist-ssdf',
    category: 'PS.3 (Produce Software)',
    requirement: 'Perform dynamic analysis on all releases',
    status: 'compliant',
    evidence: 'DAST-REPORT-001: OWASP ZAP scan results',
    lastChecked: '2024-01-13T14:00:00Z',
  },
  {
    id: 'comp-013',
    framework: 'nist-ssdf',
    category: 'PS.4 (Produce Software)',
    requirement: 'Remove unresolved critical/high vulnerabilities before release',
    status: 'non-compliant',
    evidence: 'VULN-REPORT-001: 4 critical CVEs remaining',
    lastChecked: '2024-01-15T10:00:00Z',
    notes: 'Remediation plan approved; ETA January 31, 2024',
  },
  {
    id: 'comp-014',
    framework: 'nist-ssdf',
    category: 'PS.5 (Produce Software)',
    requirement: 'Automate vulnerability scanning in CI/CD pipeline',
    status: 'compliant',
    evidence: 'CI-PIPELINE-001: Trivy + Grype scanning stages configured',
    lastChecked: '2024-01-15T06:00:00Z',
  },
  // NIST SSDF 4: Respond to Vulnerabilities
  {
    id: 'comp-015',
    framework: 'nist-ssdf',
    category: 'RV.1 (Respond to Vulnerabilities)',
    requirement: 'Establish vulnerability disclosure process',
    status: 'compliant',
    evidence: 'VDP-PROC-001: Security.txt and VDP page published',
    lastChecked: '2024-01-12T10:00:00Z',
  },
  {
    id: 'comp-016',
    framework: 'nist-ssdf',
    category: 'RV.2 (Respond to Vulnerabilities)',
    requirement: 'Define SLAs for vulnerability remediation',
    status: 'compliant',
    evidence: 'SLA-DOC-001: Critical=24h, High=7d, Medium=30d, Low=90d',
    lastChecked: '2024-01-11T09:00:00Z',
  },
  {
    id: 'comp-017',
    framework: 'nist-ssdf',
    category: 'RV.3 (Respond to Vulnerabilities)',
    requirement: 'Monitor for newly disclosed vulnerabilities',
    status: 'compliant',
    evidence: 'MONITOR-SYS-001: Dependabot + GitHub Advisory integration',
    lastChecked: '2024-01-15T10:00:00Z',
  },
  {
    id: 'comp-018',
    framework: 'nist-ssdf',
    category: 'RV.4 (Respond to Vulnerabilities)',
    requirement: 'Share vulnerability information with downstream consumers',
    status: 'pending-review',
    evidence: null,
    lastChecked: '2024-01-08T14:00:00Z',
    notes: 'Process under legal review',
  },
];

// License audit data
const licenseAudits: LicenseAudit[] = [
  {
    componentName: 'lodash',
    version: '4.17.20',
    license: 'mit',
    spdxId: 'MIT',
    isOsiApproved: true,
    fsfLibre: true,
    copyleft: false,
    patentGrant: true,
    liabilityDisclaimer: true,
    compatibilityIssues: [],
    riskLevel: 'info',
  },
  {
    componentName: 'jsonwebtoken',
    version: '8.5.1',
    license: 'mit',
    spdxId: 'MIT',
    isOsiApproved: true,
    fsfLibre: true,
    copyleft: false,
    patentGrant: true,
    liabilityDisclaimer: true,
    compatibilityIssues: [],
    riskLevel: 'info',
  },
  {
    componentName: 'express',
    version: '4.18.2',
    license: 'mit',
    spdxId: 'MIT',
    isOsiApproved: true,
    fsfLibre: true,
    copyleft: false,
    patentGrant: true,
    liabilityDisclaimer: true,
    compatibilityIssues: [],
    riskLevel: 'info',
  },
  {
    componentName: 'axios',
    version: '1.4.0',
    license: 'mit',
    spdxId: 'MIT',
    isOsiApproved: true,
    fsfLibre: true,
    copyleft: false,
    patentGrant: true,
    liabilityDisclaimer: true,
    compatibilityIssues: [],
    riskLevel: 'info',
  },
  {
    componentName: 'node-forge',
    version: '1.3.0',
    license: 'bsd-3-clause',
    spdxId: 'BSD-3-Clause',
    isOsiApproved: true,
    fsfLibre: true,
    copyleft: false,
    patentGrant: true,
    liabilityDisclaimer: true,
    compatibilityIssues: [],
    riskLevel: 'info',
  },
  {
    componentName: 'ws',
    version: '8.11.0',
    license: 'mit',
    spdxId: 'MIT',
    isOsiApproved: true,
    fsfLibre: true,
    copyleft: false,
    patentGrant: true,
    liabilityDisclaimer: true,
    compatibilityIssues: [],
    riskLevel: 'info',
  },
  {
    componentName: 'tough-cookie',
    version: '4.1.2',
    license: 'bsd-3-clause',
    spdxId: 'BSD-3-Clause',
    isOsiApproved: true,
    fsfLibre: true,
    copyleft: false,
    patentGrant: true,
    liabilityDisclaimer: true,
    compatibilityIssues: [],
    riskLevel: 'info',
  },
  {
    componentName: 'minimist',
    version: '1.2.6',
    license: 'mit',
    spdxId: 'MIT',
    isOsiApproved: true,
    fsfLibre: true,
    copyleft: false,
    patentGrant: true,
    liabilityDisclaimer: true,
    compatibilityIssues: [],
    riskLevel: 'info',
  },
  {
    componentName: 'async',
    version: '3.2.4',
    license: 'mit',
    spdxId: 'MIT',
    isOsiApproved: true,
    fsfLibre: true,
    copyleft: false,
    patentGrant: true,
    liabilityDisclaimer: true,
    compatibilityIssues: [],
    riskLevel: 'info',
  },
  {
    componentName: 'follow-redirects',
    version: '1.15.2',
    license: 'mit',
    spdxId: 'MIT',
    isOsiApproved: true,
    fsfLibre: true,
    copyleft: false,
    patentGrant: true,
    liabilityDisclaimer: true,
    compatibilityIssues: [],
    riskLevel: 'info',
  },
  {
    componentName: 'json-schema',
    version: '0.4.0',
    license: 'bsd-3-clause',
    spdxId: 'BSD-3-Clause',
    isOsiApproved: true,
    fsfLibre: true,
    copyleft: false,
    patentGrant: true,
    liabilityDisclaimer: true,
    compatibilityIssues: [],
    riskLevel: 'info',
  },
  {
    componentName: 'debug',
    version: '4.3.4',
    license: 'mit',
    spdxId: 'MIT',
    isOsiApproved: true,
    fsfLibre: true,
    copyleft: false,
    patentGrant: true,
    liabilityDisclaimer: true,
    compatibilityIssues: [],
    riskLevel: 'info',
  },
  {
    componentName: 'cookie',
    version: '0.5.0',
    license: 'mit',
    spdxId: 'MIT',
    isOsiApproved: true,
    fsfLibre: true,
    copyleft: false,
    patentGrant: true,
    liabilityDisclaimer: true,
    compatibilityIssues: [],
    riskLevel: 'info',
  },
  {
    componentName: 'body-parser',
    version: '1.20.1',
    license: 'mit',
    spdxId: 'MIT',
    isOsiApproved: true,
    fsfLibre: true,
    copyleft: false,
    patentGrant: true,
    liabilityDisclaimer: true,
    compatibilityIssues: [],
    riskLevel: 'info',
  },
  {
    componentName: 'helmet',
    version: '7.0.0',
    license: 'mit',
    spdxId: 'MIT',
    isOsiApproved: true,
    fsfLibre: true,
    copyleft: false,
    patentGrant: true,
    liabilityDisclaimer: true,
    compatibilityIssues: [],
    riskLevel: 'info',
  },
  {
    componentName: 'cors',
    version: '2.8.5',
    license: 'mit',
    spdxId: 'MIT',
    isOsiApproved: true,
    fsfLibre: true,
    copyleft: false,
    patentGrant: true,
    liabilityDisclaimer: true,
    compatibilityIssues: [],
    riskLevel: 'info',
  },
  {
    componentName: 'moment',
    version: '2.29.4',
    license: 'mit',
    spdxId: 'MIT',
    isOsiApproved: true,
    fsfLibre: true,
    copyleft: false,
    patentGrant: true,
    liabilityDisclaimer: true,
    compatibilityIssues: [],
    riskLevel: 'info',
  },
  {
    componentName: 'path-to-regexp',
    version: '6.2.1',
    license: 'mit',
    spdxId: 'MIT',
    isOsiApproved: true,
    fsfLibre: true,
    copyleft: false,
    patentGrant: true,
    liabilityDisclaimer: true,
    compatibilityIssues: [],
    riskLevel: 'info',
  },
  {
    componentName: 'serialize-javascript',
    version: '6.0.0',
    license: 'bsd-3-clause',
    spdxId: 'BSD-3-Clause',
    isOsiApproved: true,
    fsfLibre: true,
    copyleft: false,
    patentGrant: true,
    liabilityDisclaimer: true,
    compatibilityIssues: [],
    riskLevel: 'info',
  },
];

// Remediation actions
const remediationActions: RemediationAction[] = [
  {
    id: 'rem-001',
    priority: 1,
    componentId: 'pkg:npm/jsonwebtoken@8.5.1',
    componentName: 'jsonwebtoken',
    currentVersion: '8.5.1',
    recommendedVersion: '9.0.2',
    actionType: 'upgrade',
    effort: 'easy',
    estimatedTime: '2 hours',
    breakingChanges: false,
    description: 'Upgrade jsonwebtoken to fix critical authentication bypass vulnerability',
    references: ['https://github.com/auth0/node-jsonwebtoken/releases/tag/v9.0.0'],
  },
  {
    id: 'rem-002',
    priority: 2,
    componentId: 'pkg:npm/lodash@4.17.20',
    componentName: 'lodash',
    currentVersion: '4.17.20',
    recommendedVersion: '4.17.21',
    actionType: 'upgrade',
    effort: 'easy',
    estimatedTime: '1 hour',
    breakingChanges: false,
    description: 'Patch lodash to fix prototype pollution vulnerabilities',
    references: ['https://github.com/lodash/lodash/releases/tag/4.17.21'],
  },
  {
    id: 'rem-003',
    priority: 3,
    componentId: 'pkg:npm/minimist@1.2.6',
    componentName: 'minimist',
    currentVersion: '1.2.6',
    recommendedVersion: '1.2.8',
    actionType: 'upgrade',
    effort: 'easy',
    estimatedTime: '30 minutes',
    breakingChanges: false,
    description: 'Update minimist to address prototype pollution issue',
    references: ['https://github.com/substack/minimist/releases'],
  },
  {
    id: 'rem-004',
    priority: 4,
    componentId: 'pkg:npm/ws@8.11.0',
    componentName: 'ws',
    currentVersion: '8.11.0',
    recommendedVersion: '8.14.2',
    actionType: 'upgrade',
    effort: 'easy',
    estimatedTime: '1 hour',
    breakingChanges: false,
    description: 'Upgrade ws to fix DoS vulnerability in frame processing',
    references: ['https://github.com/websockets/ws/releases/tag/8.14.2'],
  },
  {
    id: 'rem-005',
    priority: 5,
    componentId: 'pkg:npm/node-forge@1.3.0',
    componentName: 'node-forge',
    currentVersion: '1.3.0',
    recommendedVersion: '1.3.2',
    actionType: 'upgrade',
    effort: 'medium',
    estimatedTime: '4 hours',
    breakingChanges: false,
    description: 'Patch node-forge to strengthen RSA key generation',
    references: ['https://github.com/digitalbazaar/forge/releases'],
  },
  {
    id: 'rem-006',
    priority: 6,
    componentId: 'pkg:npm/async@3.2.4',
    componentName: 'async',
    currentVersion: '3.2.4',
    recommendedVersion: '3.2.5',
    actionType: 'upgrade',
    effort: 'medium',
    estimatedTime: '8 hours',
    breakingChanges: false,
    description: 'Fix deserialization RCE vulnerability in async library',
    references: ['https://github.com/caolan/async/releases'],
  },
  {
    id: 'rem-007',
    priority: 7,
    componentId: 'pkg:npm/axios@1.4.0',
    componentName: 'axios',
    currentVersion: '1.4.0',
    recommendedVersion: '1.6.7',
    actionType: 'upgrade',
    effort: 'easy',
    estimatedTime: '2 hours',
    breakingChanges: false,
    description: 'Address SSRF vulnerability with improved URL validation',
    references: ['https://github.com/axios/axios/releases/tag/v1.6.0'],
  },
  {
    id: 'rem-008',
    priority: 8,
    componentId: 'pkg:npm/serialize-javascript@6.0.0',
    componentName: 'serialize-javascript',
    currentVersion: '6.0.0',
    recommendedVersion: '6.0.2',
    actionType: 'upgrade',
    effort: 'easy',
    estimatedTime: '1 hour',
    breakingChanges: false,
    description: 'Enable strict mode to prevent XSS via serialization',
    references: ['https://github.com/yahoo/serialize-javascript/releases'],
  },
  {
    id: 'rem-009',
    priority: 9,
    componentId: 'pkg:npm/path-to-regexp@6.2.1',
    componentName: 'path-to-regexp',
    currentVersion: '6.2.1',
    recommendedVersion: '6.2.2',
    actionType: 'upgrade',
    effort: 'easy',
    estimatedTime: '1 hour',
    breakingChanges: false,
    description: 'Fix ReDoS vulnerability in path pattern matching',
    references: ['https://github.com/pillarjs/path-to-regexp/releases'],
  },
  {
    id: 'rem-010',
    priority: 10,
    componentId: 'pkg:npm/moment@2.29.4',
    componentName: 'moment',
    currentVersion: '2.29.4',
    recommendedVersion: 'N/A',
    actionType: 'replace',
    effort: 'hard',
    estimatedTime: '24 hours',
    breakingChanges: true,
    description: 'Replace moment.js with date-fns or dayjs for better bundle size and active maintenance',
    references: ['https://date-fns.org/', 'https://day.js.org/'],
  },
];

// ============================================================================
// HELPER COMPONENTS
// ============================================================================

function getSeverityColor(severity: SeverityLevel): string {
  switch (severity) {
    case 'critical':
      return 'bg-red-500 text-white border-red-600';
    case 'high':
      return 'bg-orange-500 text-white border-orange-600';
    case 'medium':
      return 'bg-yellow-500 text-black border-yellow-600';
    case 'low':
      return 'bg-blue-500 text-white border-blue-600';
    case 'info':
      return 'bg-gray-500 text-white border-gray-600';
    default:
      return 'bg-gray-400 text-white border-gray-500';
  }
}

function getSeverityIcon(severity: SeverityLevel) {
  switch (severity) {
    case 'critical':
      return <ShieldAlert className="h-4 w-4 text-red-500" />;
    case 'high':
      return <AlertTriangle className="h-4 w-4 text-orange-500" />;
    case 'medium':
      return <AlertTriangle className="h-4 w-4 text-yellow-500" />;
    case 'low':
      return <Info className="h-4 w-4 text-blue-500" />;
    case 'info':
      return <Info className="h-4 w-4 text-gray-500" />;
    default:
      return <HelpCircle className="h-4 w-4 text-gray-400" />;
  }
}

function getRiskColor(score: number): string {
  if (score >= 80) return 'text-red-500';
  if (score >= 60) return 'text-orange-500';
  if (score >= 40) return 'text-yellow-500';
  if (score >= 20) return 'text-blue-500';
  return 'text-green-500';
}

function getRiskBgColor(score: number): string {
  if (score >= 80) return 'bg-red-100 dark:bg-red-950';
  if (score >= 60) return 'bg-orange-100 dark:bg-orange-950';
  if (score >= 40) return 'bg-yellow-100 dark:bg-yellow-950';
  if (score >= 20) return 'bg-blue-100 dark:bg-blue-950';
  return 'bg-green-100 dark:bg-green-950';
}

function getComplianceStatusIcon(status: ComplianceStatus) {
  switch (status) {
    case 'compliant':
      return <CheckCircle2 className="h-5 w-5 text-green-500" />;
    case 'non-compliant':
      return <XCircle className="h-5 w-5 text-red-500" />;
    case 'partial':
      return <AlertTriangle className="h-5 w-5 text-yellow-500" />;
    case 'pending-review':
      return <Clock className="h-5 w-5 text-blue-500" />;
    default:
      return <HelpCircle className="h-5 w-5 text-gray-400" />;
  }
}

function getComplianceStatusBadgeVariant(status: ComplianceStatus): "default" | "secondary" | "destructive" | "outline" {
  switch (status) {
    case 'compliant':
      return 'default';
    case 'non-compliant':
      return 'destructive';
    case 'partial':
      return 'secondary';
    case 'pending-review':
      return 'outline';
    default:
      return 'outline';
  }
}

function formatFileSize(bytes: number): string {
  if (bytes === 0) return '0 Bytes';
  const k = 1024;
  const sizes = ['Bytes', 'KB', 'MB', 'GB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

function formatDate(dateString: string): string {
  const date = new Date(dateString);
  return date.toLocaleDateString('en-US', {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
  });
}

// ============================================================================
// SUB-COMPONENTS
// ============================================================================

interface SummaryCardProps {
  title: string;
  value: number | string;
  subtitle?: string;
  icon: React.ReactNode;
  trend?: 'up' | 'down' | 'stable';
  trendValue?: string;
  colorClass?: string;
}

function SummaryCard({ title, value, subtitle, icon, trend, trendValue, colorClass }: SummaryCardProps) {
  return (
    <Card className="relative overflow-hidden">
      <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
        <CardTitle className="text-sm font-medium text-muted-foreground">{title}</CardTitle>
        <div className={`rounded-md p-2 ${colorClass || 'bg-primary/10'}`}>
          {icon}
        </div>
      </CardHeader>
      <CardContent>
        <div className="text-2xl font-bold">{value}</div>
        {(subtitle || trend) && (
          <div className="flex items-center gap-1 mt-1">
            {trend && (
              <>
                {trend === 'up' ? (
                  <TrendingUp className="h-3 w-3 text-red-500" />
                ) : trend === 'down' ? (
                  <TrendingDown className="h-3 w-3 text-green-500" />
                ) : (
                  <Minus className="h-3 w-3 text-gray-500" />
                )}
              </>
            )}
            {trendValue && (
              <span className="text-xs text-muted-foreground">{trendValue}</span>
            )}
            {subtitle && !trendValue && (
              <span className="text-xs text-muted-foreground">{subtitle}</span>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

interface SeverityBarProps {
  label: string;
  count: number;
  total: number;
  color: string;
}

function SeverityBar({ label, count, total, color }: SeverityBarProps) {
  const percentage = total > 0 ? (count / total) * 100 : 0;
  
  return (
    <div className="flex items-center gap-3 mb-2">
      <span className="text-xs font-medium w-16 flex-shrink-0">{label}</span>
      <div className="flex-1 h-6 bg-muted rounded-full overflow-hidden relative">
        <div
          className={`h-full rounded-full transition-all duration-500 ${color}`}
          style={{ width: `${percentage}%` }}
        />
        <span className="absolute inset-0 flex items-center justify-center text-xs font-medium">
          {count} ({Math.round(percentage)}%)
        </span>
      </div>
    </div>
  );
}

interface DependencyTreeNodeProps {
  node: DependencyNode;
  expandedNodes: Set<string>;
  toggleNode: (id: string) => void;
  depth?: number;
}

function DependencyTreeNode({ node, expandedNodes, toggleNode, depth = 0 }: DependencyTreeNodeProps) {
  const isExpanded = expandedNodes.has(node.componentId);
  const hasChildren = node.children.length > 0;

  return (
    <div style={{ marginLeft: `${depth * 24}px` }}>
      <Collapsible open={isExpanded} onOpenChange={() => toggleNode(node.componentId)}>
        <div className="flex items-center gap-2 py-1.5 px-2 rounded-md hover:bg-muted/50 transition-colors">
          <CollapsibleTrigger asChild>
            <Button variant="ghost" size="sm" className="h-6 w-6 p-0">
              {hasChildren ? (
                isExpanded ? (
                  <ChevronDown className="h-4 w-4" />
                ) : (
                  <ChevronRight className="h-4 w-4" />
                )
              ) : (
                <Circle className="h-2 w-2 ml-1" />
              )}
            </Button>
          </CollapsibleTrigger>
          
          <Package className="h-4 w-4 text-muted-foreground flex-shrink-0" />
          <span className="font-medium text-sm truncate flex-1">{node.name}</span>
          <Badge variant="outline" className="text-xs font-mono">
            v{node.version}
          </Badge>
          
          {node.vulnerabilityCount > 0 && (
            <TooltipProvider>
              <Tooltip>
                <TooltipTrigger asChild>
                  <Badge 
                    variant="outline" 
                    className={`${getSeverityColor(node.maxSeverity)} text-xs`}
                  >
                    {node.vulnerabilityCount}
                  </Badge>
                </TooltipTrigger>
                <TooltipContent>
                  <p>{node.vulnerabilityCount} vulnerability(ies) - Highest: {node.maxSeverity.toUpperCase()}</p>
                </TooltipContent>
              </Tooltip>
            </TooltipProvider>
          )}
        </div>
        
        <CollapsibleContent>
          {hasChildren && (
            <div className="border-l-2 border-muted ml-4 pl-2">
              {node.children.map((child) => (
                <DependencyTreeNode
                  key={child.componentId}
                  node={child}
                  expandedNodes={expandedNodes}
                  toggleNode={toggleNode}
                  depth={0}
                />
              ))}
            </div>
          )}
        </CollapsibleContent>
      </Collapsible>
    </div>
  );
}

interface VulnerabilityPopoverProps {
  vulnerabilities: CveInfo[];
}

function VulnerabilityPopover({ vulnerabilities }: VulnerabilityPopoverProps) {
  if (vulnerabilities.length === 0) {
    return (
      <Badge variant="outline" className="bg-green-100 text-green-800 border-green-300">
        <ShieldCheck className="h-3 w-3 mr-1" />
        No Known CVEs
      </Badge>
    );
  }

  const sortedVulns = [...vulnerabilities].sort((a, b) => {
    const severityOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    return severityOrder[a.severity] - severityOrder[b.severity];
  });

  const highestSeverity = sortedVulns[0].severity;

  return (
    <TooltipProvider delayDuration={200}>
      <Tooltip>
        <TooltipTrigger asChild>
          <Badge className={`${getSeverityColor(highestSeverity)} cursor-pointer`}>
            <Bug className="h-3 w-3 mr-1" />
            {vulnerabilities.length} CVE{vulnerabilities.length !== 1 ? 's' : ''}
          </Badge>
        </TooltipTrigger>
        <TooltipContent side="left" className="max-w-md p-0">
          <div className="p-3 space-y-2">
            <h4 className="font-semibold text-sm">Vulnerabilities</h4>
            {sortedVulns.map((vuln) => (
              <div key={vuln.id} className="border-t pt-2 first:border-0 first:pt-0">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs font-semibold">{vuln.id}</span>
                  <Badge variant="outline" className={`${getSeverityColor(vuln.severity)} text-[10px] px-1.5 py-0`}>
                    {vuln.severity.toUpperCase()}
                  </Badge>
                </div>
                <p className="text-xs text-muted-foreground mt-1 line-clamp-2">{vuln.description}</p>
                <div className="flex items-center gap-3 mt-1.5 text-[10px] text-muted-foreground">
                  <span>CVSS: {vuln.cvssScore}</span>
                  <span>EPSS: {(vuln.epssScore * 100).toFixed(1)}%</span>
                </div>
              </div>
            ))}
          </div>
        </TooltipContent>
      </Tooltip>
    </TooltipProvider>
  );
}

// ============================================================================
// MAIN DASHBOARD COMPONENT
// ============================================================================

export function SbomDashboard() {
  const [activeTab, setActiveTab] = useState<DashboardTab>('overview');
  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [directOnly, setDirectOnly] = useState(false);
  const [vulnerableOnly, setVulnerableOnly] = useState(false);
  const [expandedNodes, setExpandedNodes] = useState<Set<string>>(new Set(['root']));
  const [complianceFilter, setComplianceFilter] = useState<string>('all');

  // Filter components based on search and filters
  const filteredComponents = useMemo(() => {
    let result = [...mockComponents];

    // Apply search filter
    if (searchQuery.trim()) {
      const query = searchQuery.toLowerCase();
      result = result.filter(
        (component) =>
          component.name.toLowerCase().includes(query) ||
          component.version.toLowerCase().includes(query) ||
          component.purl.toLowerCase().includes(query) ||
          component.description?.toLowerCase().includes(query)
      );
    }

    // Apply severity filter
    if (severityFilter !== 'all') {
      result = result.filter((component) =>
        component.vulnerabilities.some((v) => v.severity === severityFilter)
      );
    }

    // Apply direct dependency filter
    if (directOnly) {
      result = result.filter((component) => component.isDirectDependency);
    }

    // Apply vulnerable only filter
    if (vulnerableOnly) {
      result = result.filter((component) => component.vulnerabilities.length > 0);
    }

    return result;
  }, [searchQuery, severityFilter, directOnly, vulnerableOnly]);

  // Filter compliance checks
  const filteredComplianceChecks = useMemo(() => {
    if (complianceFilter === 'all') return complianceChecks;
    return complianceChecks.filter((check) => check.status === complianceFilter);
  }, [complianceFilter]);

  // Calculate statistics
  const stats = useMemo(() => {
    const totalVulns = mockComponents.reduce(
      (sum, comp) => sum + comp.vulnerabilities.length,
      0
    );
    const vulnBySeverity = mockComponents.reduce(
      (acc, comp) => {
        comp.vulnerabilities.forEach((v) => {
          acc[v.severity] = (acc[v.severity] || 0) + 1;
        });
        return acc;
      },
      {} as Record<string, number>
    );
    
    const avgRiskScore = Math.round(
      mockComponents.reduce((sum, comp) => sum + comp.riskScore, 0) /
        mockComponents.length
    );

    const componentsWithVulns = mockComponents.filter(
      (comp) => comp.vulnerabilities.length > 0
    ).length;

    return {
      totalVulns,
      vulnBySeverity,
      avgRiskScore,
      componentsWithVulns,
      totalComponents: mockComponents.length,
      directDeps: mockComponents.filter((c) => c.isDirectDependency).length,
      transitiveDeps: mockComponents.filter((c) => !c.isDirectDependency).length,
    };
  }, []);

  // Toggle dependency tree node expansion
  const toggleNode = (id: string) => {
    setExpandedNodes((prev) => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      return next;
    });
  };

  // Expand/collapse all nodes
  const expandAll = () => {
    const allIds = new Set<string>();
    const collectIds = (nodes: DependencyNode[]) => {
      nodes.forEach((node) => {
        if (node.children.length > 0) {
          allIds.add(node.componentId);
          collectIds(node.children);
        }
      });
    };
    collectIds(dependencyTree);
    setExpandedNodes(allIds);
  };

  const collapseAll = () => {
    setExpandedNodes(new Set());
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h2 className="text-3xl font-bold tracking-tight flex items-center gap-3">
            <Shield className="h-8 w-8 text-primary" />
            SBOM Dashboard
          </h2>
          <p className="text-muted-foreground mt-1">
            Supply Chain Security Analysis &amp; Component Inventory
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Badge variant="outline" className="gap-1">
            <Database className="h-3 w-3" />
            CycloneDX 1.5
          </Badge>
          <Badge variant="outline" className="gap-1">
            <FileText className="h-3 w-3" />
            SPDX 2.3
          </Badge>
          <Button variant="outline" size="sm" className="gap-1">
            <Download className="h-4 w-4" />
            Export
          </Button>
        </div>
      </div>

      {/* Metadata Banner */}
      <Card className="bg-gradient-to-r from-primary/5 to-primary/10 border-primary/20">
        <CardContent className="py-4">
          <div className="flex flex-wrap items-center gap-x-6 gap-y-2 text-sm">
            <div className="flex items-center gap-2">
              <Package className="h-4 w-4 text-primary" />
              <span className="font-medium">{sbomMetadata.componentName}</span>
              <Badge variant="secondary">v{sbomMetadata.componentVersion}</Badge>
            </div>
            <Separator orientation="vertical" className="h-4" />
            <div className="flex items-center gap-2">
              <Calendar className="h-4 w-4 text-muted-foreground" />
              <span className="text-muted-foreground">Generated:</span>
              <span>{formatDate(sbomMetadata.timestamp)}</span>
            </div>
            <Separator orientation="vertical" className="h-4" />
            <div className="flex items-center gap-2">
              <Settings className="h-4 w-4 text-muted-foreground" />
              <span className="text-muted-foreground">Tool:</span>
              <span>{sbomMetadata.toolName} v{sbomMetadata.toolVersion}</span>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Main Tabs */}
      <Tabs value={activeTab} onValueChange={(v) => setActiveTab(v as DashboardTab)}>
        <TabsList className="grid w-full grid-cols-5 lg:w-auto lg:inline-grid">
          <TabsTrigger value="overview" className="gap-2">
            <BarChart3 className="h-4 w-4 hidden sm:inline" />
            Overview
          </TabsTrigger>
          <TabsTrigger value="components" className="gap-2">
            <Package className="h-4 w-4 hidden sm:inline" />
            Components
          </TabsTrigger>
          <TabsTrigger value="dependencies" className="gap-2">
            <GitBranch className="h-4 w-4 hidden sm:inline" />
            Dependencies
          </TabsTrigger>
          <TabsTrigger value="risks" className="gap-2">
            <AlertOctagon className="h-4 w-4 hidden sm:inline" />
            Risks
          </TabsTrigger>
          <TabsTrigger value="compliance" className="gap-2">
            <FileCheck className="h-4 w-4 hidden sm:inline" />
            Compliance
          </TabsTrigger>
        </TabsList>

        {/* ==================== OVERVIEW TAB ==================== */}
        <TabsContent value="overview" className="space-y-6 mt-6">
          {/* Summary Cards */}
          <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
            <SummaryCard
              title="Total Components"
              value={stats.totalComponents}
              subtitle={`${stats.directDeps} direct • ${stats.transitiveDeps} transitive`}
              icon={<Package className="h-4 w-4 text-primary" />}
              colorClass="bg-blue-100 dark:bg-blue-900"
            />
            <SummaryCard
              title="Total Vulnerabilities"
              value={stats.totalVulns}
              trend="up"
              trendValue="+3 this week"
              icon={<Bug className="h-4 w-4 text-red-500" />}
              colorClass="bg-red-100 dark:bg-red-900"
            />
            <SummaryCard
              title="Affected Components"
              value={stats.componentsWithVulns}
              subtitle={`${Math.round((stats.componentsWithVulns / stats.totalComponents) * 100)}% of total`}
              icon={<AlertTriangle className="h-4 w-4 text-orange-500" />}
              colorClass="bg-orange-100 dark:bg-orange-900"
            />
            <SummaryCard
              title="Avg Risk Score"
              value={stats.avgRiskScore}
              subtitle="/ 100"
              icon={<Activity className="h-4 w-4 text-purple-500" />}
              colorClass="bg-purple-100 dark:bg-purple-900"
            />
          </div>

          {/* Severity Distribution & Critical Alerts */}
          <div className="grid gap-6 lg:grid-cols-2">
            {/* Severity Distribution */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <PieChart className="h-5 w-5" />
                  Severity Distribution
                </CardTitle>
                <CardDescription>Breakdown of vulnerabilities by severity level</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-1">
                  <SeverityBar
                    label="CRITICAL"
                    count={stats.vulnBySeverity.critical || sbomMetadata.criticalCount}
                    total={stats.totalVulns}
                    color="bg-red-500"
                  />
                  <SeverityBar
                    label="HIGH"
                    count={stats.vulnBySeverity.high || sbomMetadata.highCount}
                    total={stats.totalVulns}
                    color="bg-orange-500"
                  />
                  <SeverityBar
                    label="MEDIUM"
                    count={stats.vulnBySeverity.medium || sbomMetadata.mediumCount}
                    total={stats.totalVulns}
                    color="bg-yellow-500"
                  />
                  <SeverityBar
                    label="LOW"
                    count={stats.vulnBySeverity.low || sbomMetadata.lowCount}
                    total={stats.totalVulns}
                    color="bg-blue-500"
                  />
                </div>
                
                {/* Visual bar chart */}
                <div className="mt-6 h-8 flex rounded-lg overflow-hidden bg-muted">
                  {(() => {
                    const critical = stats.vulnBySeverity.critical || sbomMetadata.criticalCount;
                    const high = stats.vulnBySeverity.high || sbomMetadata.highCount;
                    const medium = stats.vulnBySeverity.medium || sbomMetadata.mediumCount;
                    const low = stats.vulnBySeverity.low || sbomMetadata.lowCount;
                    
                    return (
                      <>
                        <div 
                          className="bg-red-500 flex items-center justify-center text-white text-xs font-medium"
                          style={{ width: `${(critical / stats.totalVulns) * 100}%` }}
                        >
                          {critical > 0 && `${critical}`}
                        </div>
                        <div 
                          className="bg-orange-500 flex items-center justify-center text-white text-xs font-medium"
                          style={{ width: `${(high / stats.totalVulns) * 100}%` }}
                        >
                          {high > 0 && `${high}`}
                        </div>
                        <div 
                          className="bg-yellow-500 flex items-center justify-center text-black text-xs font-medium"
                          style={{ width: `${(medium / stats.totalVulns) * 100}%` }}
                        >
                          {medium > 0 && `${medium}`}
                        </div>
                        <div 
                          className="bg-blue-500 flex items-center justify-center text-white text-xs font-medium"
                          style={{ width: `${(low / stats.totalVulns) * 100}%` }}
                        >
                          {low > 0 && `${low}`}
                        </div>
                      </>
                    );
                  })()}
                </div>
              </CardContent>
            </Card>

            {/* Critical Alerts */}
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <ShieldAlert className="h-5 w-5 text-red-500" />
                  Critical Alerts
                </CardTitle>
                <CardDescription>Immediate attention required</CardDescription>
              </CardHeader>
              <CardContent>
                <ScrollArea className="h-[280px] pr-4">
                  <div className="space-y-3">
                    {riskItems
                      .filter((r) => r.severity === 'critical')
                      .slice(0, 5)
                      .map((risk) => (
                        <Alert key={risk.id} className="border-red-200 bg-red-50 dark:border-red-900 dark:bg-red-950">
                          <ShieldAlert className="h-4 w-4 text-red-500" />
                          <AlertTitle className="text-sm font-semibold text-red-800 dark:text-red-300">
                            {risk.componentName}
                          </AlertTitle>
                          <AlertDescription className="text-xs text-red-700 dark:text-red-400 mt-1">
                            {risk.description.substring(0, 120)}...
                            <div className="mt-2 flex items-center gap-2">
                              <Badge variant="outline" className="text-[10px] border-red-300 text-red-700">
                                EPSS: {(risk.epssScore * 100).toFixed(1)}%
                              </Badge>
                              <Badge variant="outline" className="text-[10px] border-red-300 text-red-700">
                                Score: {risk.score}/100
                              </Badge>
                              <Badge variant="outline" className="text-[10px] border-red-300 text-red-700">
                                Fix: {risk.timeToFix}
                              </Badge>
                            </div>
                          </AlertDescription>
                        </Alert>
                      ))}
                  </div>
                </ScrollArea>
              </CardContent>
            </Card>
          </div>

          {/* Top Risk Components */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <TrendingUp className="h-5 w-5" />
                Top Risk Components
              </CardTitle>
              <CardDescription>Components ranked by composite risk score</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="space-y-3">
                {[...mockComponents]
                  .sort((a, b) => b.riskScore - a.riskScore)
                  .slice(0, 8)
                  .map((component, index) => (
                    <div
                      key={component.id}
                      className="flex items-center gap-4 p-3 rounded-lg hover:bg-muted/50 transition-colors"
                    >
                      <div className="flex-shrink-0 w-8 h-8 rounded-full bg-muted flex items-center justify-center text-sm font-bold">
                        {index + 1}
                      </div>
                      <div className="flex-1 min-w-0">
                        <div className="flex items-center gap-2">
                          <span className="font-medium truncate">{component.name}</span>
                          {!component.isDirectDependency && (
                            <Badge variant="secondary" className="text-[10px]">transitive</Badge>
                          )}
                        </div>
                        <span className="text-xs text-muted-foreground font-mono">
                          {component.version}
                        </span>
                      </div>
                      <div className="flex items-center gap-3">
                        <VulnerabilityPopover vulnerabilities={component.vulnerabilities} />
                        <div className="flex items-center gap-1.5">
                          <Progress
                            value={component.riskScore}
                            className="w-20 h-2"
                          />
                          <span className={`text-sm font-bold w-10 text-right ${getRiskColor(component.riskScore)}`}>
                            {component.riskScore}
                          </span>
                        </div>
                      </div>
                    </div>
                  ))}
              </div>
            </CardContent>
          </Card>

          {/* Quick Stats Row */}
          <div className="grid gap-4 md:grid-cols-3">
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-medium text-muted-foreground flex items-center gap-2">
                  <Lock className="h-4 w-4" />
                  License Compliance
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="text-2xl font-bold text-green-600">100%</div>
                <p className="text-xs text-muted-foreground mt-1">
                  All licenses are OSI-approved and compatible
                </p>
              </CardContent>
            </Card>
            
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-medium text-muted-foreground flex items-center gap-2">
                  <RefreshCw className="h-4 w-4" />
                  Last Scan
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="text-2xl font-bold">Today</div>
                <p className="text-xs text-muted-foreground mt-1">
                  2 hours ago • Auto-scan enabled
                </p>
              </CardContent>
            </Card>
            
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-medium text-muted-foreground flex items-center gap-2">
                  <Wrench className="h-4 w-4" />
                  Remediation Ready
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="text-2xl font-bold text-blue-600">{remediationActions.length}</div>
                <p className="text-xs text-muted-foreground mt-1">
                  Automated fixes available
                </p>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* ==================== COMPONENTS TAB ==================== */}
        <TabsContent value="components" className="space-y-6 mt-6">
          {/* Filters */}
          <Card>
            <CardContent className="pt-6">
              <div className="flex flex-col lg:flex-row gap-4">
                <div className="relative flex-1">
                  <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                  <Input
                    placeholder="Search components by name, version, or PURL..."
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    className="pl-10"
                  />
                </div>
                <Select value={severityFilter} onValueChange={setSeverityFilter}>
                  <SelectTrigger className="w-full lg:w-[180px]">
                    <SelectValue placeholder="Severity" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All Severities</SelectItem>
                    <SelectItem value="critical">Critical Only</SelectItem>
                    <SelectItem value="high">High Only</SelectItem>
                    <SelectItem value="medium">Medium Only</SelectItem>
                    <SelectItem value="low">Low Only</SelectItem>
                  </SelectContent>
                </Select>
                <div className="flex items-center gap-2">
                  <label className="flex items-center gap-2 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={directOnly}
                      onChange={(e) => setDirectOnly(e.target.checked)}
                      className="rounded"
                    />
                    <span className="text-sm whitespace-nowrap">Direct Only</span>
                  </label>
                  <label className="flex items-center gap-2 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={vulnerableOnly}
                      onChange={(e) => setVulnerableOnly(e.target.checked)}
                      className="rounded"
                    />
                    <span className="text-sm whitespace-nowrap">Vulnerable Only</span>
                  </label>
                </div>
              </div>
              
              {/* Active filters display */}
              {(searchQuery || severityFilter !== 'all' || directOnly || vulnerableOnly) && (
                <div className="flex items-center gap-2 mt-3 pt-3 border-t">
                  <Filter className="h-4 w-4 text-muted-foreground" />
                  <span className="text-sm text-muted-foreground">Active filters:</span>
                  {searchQuery && (
                    <Badge variant="secondary" className="gap-1">
                      Search: "{searchQuery}"
                      <X
                        className="h-3 w-3 cursor-pointer"
                        onClick={() => setSearchQuery('')}
                      />
                    </Badge>
                  )}
                  {severityFilter !== 'all' && (
                    <Badge variant="secondary" className="gap-1 capitalize">
                      {severityFilter}
                      <X
                        className="h-3 w-3 cursor-pointer"
                        onClick={() => setSeverityFilter('all')}
                      />
                    </Badge>
                  )}
                  {directOnly && (
                    <Badge variant="secondary" className="gap-1">
                      Direct Only
                      <X
                        className="h-3 w-3 cursor-pointer"
                        onClick={() => setDirectOnly(false)}
                      />
                    </Badge>
                  )}
                  {vulnerableOnly && (
                    <Badge variant="secondary" className="gap-1">
                      Vulnerable Only
                      <X
                        className="h-3 w-3 cursor-pointer"
                        onClick={() => setVulnerableOnly(false)}
                      />
                    </Badge>
                  )}
                  <Button
                    variant="ghost"
                    size="sm"
                    className="ml-auto text-xs"
                    onClick={() => {
                      setSearchQuery('');
                      setSeverityFilter('all');
                      setDirectOnly(false);
                      setVulnerableOnly(false);
                    }}
                  >
                    Clear All
                  </Button>
                </div>
              )}
            </CardContent>
          </Card>

          {/* Results Count */}
          <div className="flex items-center justify-between">
            <p className="text-sm text-muted-foreground">
              Showing <span className="font-medium text-foreground">{filteredComponents.length}</span> of{' '}
              <span className="font-medium text-foreground">{mockComponents.length}</span> components
            </p>
          </div>

          {/* Components Table */}
          <Card>
            <CardContent className="p-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="w-[250px]">Component</TableHead>
                    <TableHead>Version</TableHead>
                    <TableHead>License</TableHead>
                    <TableHead>Vulnerabilities</TableHead>
                    <TableHead>Risk Score</TableHead>
                    <TableHead>Type</TableHead>
                    <TableHead>Last Updated</TableHead>
                    <TableHead className="w-[100px]"></TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filteredComponents.map((component) => (
                    <TableRow key={component.id} className="group">
                      <TableCell>
                        <div className="flex items-start gap-3">
                          <Package className="h-5 w-5 text-muted-foreground mt-0.5 flex-shrink-0" />
                          <div className="min-w-0">
                            <div className="font-medium truncate">{component.name}</div>
                            <div className="text-xs text-muted-foreground font-mono truncate">
                              {component.purl}
                            </div>
                          </div>
                        </div>
                      </TableCell>
                      <TableCell>
                        <code className="text-sm bg-muted px-2 py-0.5 rounded">
                          {component.version}
                        </code>
                      </TableCell>
                      <TableCell>
                        <Badge variant="outline" className="capitalize">
                          {component.license.replace('-', ' ')}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <VulnerabilityPopover vulnerabilities={component.vulnerabilities} />
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center gap-2">
                          <div className={`px-2 py-1 rounded text-sm font-bold ${getRiskBgColor(component.riskScore)} ${getRiskColor(component.riskScore)}`}>
                            {component.riskScore}
                          </div>
                        </div>
                      </TableCell>
                      <TableCell>
                        {component.isDirectDependency ? (
                          <Badge variant="default" className="bg-blue-100 text-blue-800 border-blue-200">
                            Direct
                          </Badge>
                        ) : (
                          <Badge variant="secondary">Transitive</Badge>
                        )}
                      </TableCell>
                      <TableCell>
                        <span className="text-sm text-muted-foreground">
                          {formatDate(component.lastUpdated)}
                        </span>
                      </TableCell>
                      <TableCell>
                        <Button variant="ghost" size="sm" className="opacity-0 group-hover:opacity-100 transition-opacity">
                          <ExternalLink className="h-4 w-4" />
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                  
                  {filteredComponents.length === 0 && (
                    <TableRow>
                      <TableCell colSpan={8} className="text-center py-12">
                        <div className="flex flex-col items-center gap-2 text-muted-foreground">
                          <Search className="h-8 w-8" />
                          <p>No components match your filters</p>
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => {
                              setSearchQuery('');
                              setSeverityFilter('all');
                              setDirectOnly(false);
                              setVulnerableOnly(false);
                            }}
                          >
                            Clear Filters
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  )}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>

        {/* ==================== DEPENDENCIES TAB ==================== */}
        <TabsContent value="dependencies" className="space-y-6 mt-6">
          <Card>
            <CardHeader>
              <div className="flex items-center justify-between">
                <div>
                  <CardTitle className="flex items-center gap-2">
                    <TreePine className="h-5 w-5" />
                    Dependency Tree
                  </CardTitle>
                  <CardDescription>
                    Hierarchical view of component dependencies with vulnerability indicators
                  </CardDescription>
                </div>
                <div className="flex items-center gap-2">
                  <Button variant="outline" size="sm" onClick={expandAll}>
                    <Maximize2 className="h-4 w-4 mr-1" />
                    Expand All
                  </Button>
                  <Button variant="outline" size="sm" onClick={collapseAll}>
                    <Minimize2 className="h-4 w-4 mr-1" />
                    Collapse All
                  </Button>
                </div>
              </div>
            </CardHeader>
            <CardContent>
              <ScrollArea className="h-[500px] pr-4">
                <div className="space-y-0.5">
                  {dependencyTree.map((node) => (
                    <DependencyTreeNode
                      key={node.componentId}
                      node={node}
                      expandedNodes={expandedNodes}
                      toggleNode={toggleNode}
                    />
                  ))}
                </div>
              </ScrollArea>
            </CardContent>
          </Card>

          {/* Dependency Stats */}
          <div className="grid gap-4 md:grid-cols-3">
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-medium text-muted-foreground flex items-center gap-2">
                  <Layers className="h-4 w-4" />
                  Total Dependencies
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="text-2xl font-bold">{sbomMetadata.totalComponents}</div>
                <div className="flex gap-4 mt-2 text-xs text-muted-foreground">
                  <span>{sbomMetadata.directDependencies} direct</span>
                  <span>{sbomMetadata.transitiveDependencies} transitive</span>
                </div>
              </CardContent>
            </Card>
            
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-medium text-muted-foreground flex items-center gap-2">
                  <GitBranch className="h-4 w-4" />
                  Max Depth
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="text-2xl font-bold">3</div>
                <p className="text-xs text-muted-foreground mt-1">
                  Levels of nested dependencies
                </p>
              </CardContent>
            </Card>
            
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-medium text-muted-foreground flex items-center gap-2">
                  <AlertTriangle className="h-4 w-4" />
                  Vulnerable Paths
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="text-2xl font-bold text-orange-600">
                  {mockComponents.filter(c => c.vulnerabilities.length > 0).length}
                </div>
                <p className="text-xs text-muted-foreground mt-1">
                  Dependency chains with known CVEs
                </p>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* ==================== RISKS TAB ==================== */}
        <TabsContent value="risks" className="space-y-6 mt-6">
          {/* EPSS Overview */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Target className="h-5 w-5" />
                Exploit Prediction Scoring System (EPSS)
              </CardTitle>
              <CardDescription>
                Probability of exploitation in the next 30 days based on threat intelligence
              </CardDescription>
            </CardHeader>
            <CardContent>
              <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
                {riskItems
                  .filter(r => r.severity === 'critical' || r.severity === 'high')
                  .slice(0, 4)
                  .map(risk => (
                    <div key={risk.id} className="p-4 rounded-lg border bg-card">
                      <div className="flex items-center justify-between mb-2">
                        <span className="font-medium text-sm">{risk.componentName}</span>
                        <Badge className={`${getSeverityColor(risk.severity)} text-[10px]`}>
                          {risk.severity.toUpperCase()}
                        </Badge>
                      </div>
                      <div className="text-2xl font-bold text-red-600 mb-1">
                        {(risk.epssScore * 100).toFixed(1)}%
                      </div>
                      <Progress value={risk.epssScore * 100} className="h-2 mb-2" />
                      <div className="flex justify-between text-xs text-muted-foreground">
                        <span>Percentile: {risk.epssPercentile.toFixed(1)}</span>
                        <span>Score: {risk.score}</span>
                      </div>
                    </div>
                  ))}
              </div>
            </CardContent>
          </Card>

          {/* Risk Items Table */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <ClipboardList className="h-5 w-5" />
                Risk Register
              </CardTitle>
              <CardDescription>
                Comprehensive view of identified risks with remediation guidance
              </CardDescription>
            </CardHeader>
            <CardContent className="p-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="w-[50px]">#</TableHead>
                    <TableHead>Component</TableHead>
                    <TableHead>Risk Type</TableHead>
                    <TableHead>Severity</TableHead>
                    <TableHead>Score</TableHead>
                    <TableHead>EPSS</TableHead>
                    <TableHead>Business Impact</TableHead>
                    <TableHead>Time to Fix</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {riskItems.map((risk, index) => (
                    <TableRow key={risk.id}>
                      <TableCell className="font-mono text-xs text-muted-foreground">
                        {index + 1}
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center gap-2">
                          <span className="font-medium">{risk.componentName}</span>
                          {risk.riskType === 'supply-chain' && (
                            <Badge variant="outline" className="text-[10px] border-purple-300 text-purple-700">
                              Supply Chain
                            </Badge>
                          )}
                          {risk.riskType === 'outdated' && (
                            <Badge variant="outline" className="text-[10px] border-gray-300 text-gray-700">
                              Outdated
                            </Badge>
                          )}
                        </div>
                      </TableCell>
                      <TableCell>
                        <span className="capitalize text-sm">{risk.riskType.replace('-', ' ')}</span>
                      </TableCell>
                      <TableCell>
                        <Badge className={`${getSeverityColor(risk.severity)} text-xs`}>
                          {risk.severity.toUpperCase()}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <div className={`inline-flex items-center px-2 py-1 rounded text-sm font-bold ${getRiskBgColor(risk.score)} ${getRiskColor(risk.score)}`}>
                          {risk.score}
                        </div>
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center gap-2">
                          <Progress value={risk.epssScore * 100} className="w-16 h-2" />
                          <span className="text-xs font-mono">{(risk.epssScore * 100).toFixed(1)}%</span>
                        </div>
                      </TableCell>
                      <TableCell>
                        <Badge 
                          variant="outline" 
                          className={
                            risk.businessImpact === 'critical' ? 'border-red-300 text-red-700' :
                            risk.businessImpact === 'high' ? 'border-orange-300 text-orange-700' :
                            risk.businessImpact === 'medium' ? 'border-yellow-300 text-yellow-700' :
                            'border-blue-300 text-blue-700'
                          }
                        >
                          {risk.businessImpact.charAt(0).toUpperCase() + risk.businessImpact.slice(1)}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <span className="text-sm text-muted-foreground">{risk.timeToFix}</span>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>

          {/* Remediation Actions */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Wrench className="h-5 w-5" />
                Recommended Remediations
              </CardTitle>
              <CardDescription>
                Prioritized actions to mitigate identified risks
              </CardDescription>
            </CardHeader>
            <CardContent>
              <div className="space-y-4">
                {remediationActions.slice(0, 6).map((action) => (
                  <div
                    key={action.id}
                    className="flex items-start gap-4 p-4 rounded-lg border bg-card hover:bg-muted/50 transition-colors"
                  >
                    <div className="flex-shrink-0 w-8 h-8 rounded-full bg-primary/10 flex items-center justify-center text-sm font-bold text-primary">
                      {action.priority}
                    </div>
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="font-semibold">{action.componentName}</span>
                        <ArrowRight className="h-4 w-4 text-muted-foreground" />
                        <code className="text-sm bg-muted px-2 py-0.5 rounded">
                          {action.currentVersion}
                        </code>
                        <span className="text-muted-foreground">→</span>
                        <code className="text-sm bg-green-100 dark:bg-green-900 text-green-800 dark:text-green-200 px-2 py-0.5 rounded">
                          {action.recommendedVersion}
                        </code>
                        <Badge
                          variant="outline"
                          className={
                            action.actionType === 'upgrade' ? 'border-blue-300 text-blue-700' :
                            action.actionType === 'replace' ? 'border-purple-300 text-purple-700' :
                            'border-gray-300'
                          }
                        >
                          {action.actionType === 'upgrade' ? 'Upgrade' :
                           action.actionType === 'replace' ? 'Replace' :
                           action.actionType}
                        </Badge>
                        {action.breakingChanges && (
                          <Badge variant="destructive" className="text-[10px]">
                            Breaking Changes
                          </Badge>
                        )}
                      </div>
                      <p className="text-sm text-muted-foreground mt-1">
                        {action.description}
                      </p>
                      <div className="flex items-center gap-4 mt-2 text-xs text-muted-foreground">
                        <span className="flex items-center gap-1">
                          <Timer className="h-3 w-3" />
                          Effort: <span className="capitalize font-medium">{action.effort}</span>
                        </span>
                        <span className="flex items-center gap-1">
                          <Clock className="h-3 w-3" />
                          Est. Time: {action.estimatedTime}
                        </span>
                      </div>
                    </div>
                    <Button variant="outline" size="sm" className="flex-shrink-0">
                      Apply
                    </Button>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* ==================== COMPLIANCE TAB ==================== */}
        <TabsContent value="compliance" className="space-y-6 mt-6">
          {/* NIST SSDF Compliance */}
          <Card>
            <CardHeader>
              <div className="flex items-center justify-between flex-wrap gap-4">
                <div>
                  <CardTitle className="flex items-center gap-2">
                    <Gavel className="h-5 w-5" />
                    NIST Secure Software Development Framework (SSDF) 1.1
                  </CardTitle>
                  <CardDescription>
                    Compliance assessment against NIST SP 800-218 requirements
                  </CardDescription>
                </div>
                <Select value={complianceFilter} onValueChange={setComplianceFilter}>
                  <SelectTrigger className="w-[160px]">
                    <SelectValue placeholder="Filter Status" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All Statuses</SelectItem>
                    <SelectItem value="compliant">Compliant</SelectItem>
                    <SelectItem value="partial">Partial</SelectItem>
                    <SelectItem value="non-compliant">Non-Compliant</SelectItem>
                    <SelectItem value="pending-review">Pending Review</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </CardHeader>
            <CardContent className="p-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Status</TableHead>
                    <TableHead>Category</TableHead>
                    <TableHead>Requirement</TableHead>
                    <TableHead>Evidence</TableHead>
                    <TableHead>Last Checked</TableHead>
                    <TableHead>Notes</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filteredComplianceChecks.map((check) => (
                    <TableRow key={check.id}>
                      <TableCell>
                        {getComplianceStatusIcon(check.status)}
                      </TableCell>
                      <TableCell>
                        <Badge variant="outline" className="text-xs font-mono">
                          {check.category.split(' ')[0]}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <span className="text-sm">{check.requirement}</span>
                      </TableCell>
                      <TableCell>
                        {check.evidence ? (
                          <TooltipProvider>
                            <Tooltip>
                              <TooltipTrigger asChild>
                                <Button variant="ghost" size="sm" className="h-auto p-0 text-left">
                                  <span className="text-xs text-primary underline truncate block max-w-[200px]">
                                    {check.evidence}
                                  </span>
                                </Button>
                              </TooltipTrigger>
                              <TooltipContent>
                                <p>{check.evidence}</p>
                              </TooltipContent>
                            </Tooltip>
                          </TooltipProvider>
                        ) : (
                          <span className="text-xs text-muted-foreground italic">None provided</span>
                        )}
                      </TableCell>
                      <TableCell>
                        <span className="text-sm text-muted-foreground">
                          {formatDate(check.lastChecked)}
                        </span>
                      </TableCell>
                      <TableCell>
                        {check.notes ? (
                          <TooltipProvider>
                            <Tooltip>
                              <TooltipTrigger asChild>
                                <span className="text-xs text-muted-foreground truncate block max-w-[150px]">
                                  {check.notes}
                                </span>
                              </TooltipTrigger>
                              <TooltipContent>
                                <p>{check.notes}</p>
                              </TooltipContent>
                            </Tooltip>
                          </TooltipProvider>
                        ) : (
                          <span className="text-muted-foreground">—</span>
                        )}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>

          {/* Compliance Summary */}
          <div className="grid gap-4 md:grid-cols-4">
            <Card>
              <CardContent className="pt-6 text-center">
                <CheckCircle2 className="h-8 w-8 mx-auto text-green-500 mb-2" />
                <div className="text-2xl font-bold text-green-600">
                  {complianceChecks.filter(c => c.status === 'compliant').length}
                </div>
                <p className="text-xs text-muted-foreground">Compliant</p>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-6 text-center">
                <AlertTriangle className="h-8 w-8 mx-auto text-yellow-500 mb-2" />
                <div className="text-2xl font-bold text-yellow-600">
                  {complianceChecks.filter(c => c.status === 'partial').length}
                </div>
                <p className="text-xs text-muted-foreground">Partial</p>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-6 text-center">
                <XCircle className="h-8 w-8 mx-auto text-red-500 mb-2" />
                <div className="text-2xl font-bold text-red-600">
                  {complianceChecks.filter(c => c.status === 'non-compliant').length}
                </div>
                <p className="text-xs text-muted-foreground">Non-Compliant</p>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-6 text-center">
                <Clock className="h-8 w-8 mx-auto text-blue-500 mb-2" />
                <div className="text-2xl font-bold text-blue-600">
                  {complianceChecks.filter(c => c.status === 'pending-review').length}
                </div>
                <p className="text-xs text-muted-foreground">Pending Review</p>
              </CardContent>
            </Card>
          </div>

          {/* License Audit */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Scale className="h-5 w-5" />
                License Audit
              </CardTitle>
              <CardDescription>
                Open source license compliance analysis for all components
              </CardDescription>
            </CardHeader>
            <CardContent className="p-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Component</TableHead>
                    <TableHead>Version</TableHead>
                    <TableHead>License</TableHead>
                    <TableHead>SPDX ID</TableHead>
                    <TableHead>OSI Approved</TableHead>
                    <TableHead>FSF Libre</TableHead>
                    <TableHead>Copyleft</TableHead>
                    <TableHead>Risk</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {licenseAudits.map((audit, index) => (
                    <TableRow key={index}>
                      <TableCell className="font-medium">{audit.componentName}</TableCell>
                      <TableCell>
                        <code className="text-sm bg-muted px-2 py-0.5 rounded">
                          {audit.version}
                        </code>
                      </TableCell>
                      <TableCell>
                        <Badge variant="outline" className="capitalize">
                          {audit.license.replace('-', ' ')}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <code className="text-xs font-mono">{audit.spdxId}</code>
                      </TableCell>
                      <TableCell>
                        {audit.isOsiApproved ? (
                          <CheckCircle2 className="h-4 w-4 text-green-500" />
                        ) : (
                          <XCircle className="h-4 w-4 text-red-500" />
                        )}
                      </TableCell>
                      <TableCell>
                        {audit.fsfLibre ? (
                          <CheckCircle2 className="h-4 w-4 text-green-500" />
                        ) : (
                          <XCircle className="h-4 w-4 text-red-500" />
                        )}
                      </TableCell>
                      <TableCell>
                        {audit.copyleft ? (
                          <AlertTriangle className="h-4 w-4 text-yellow-500" />
                        ) : (
                          <CheckCircle2 className="h-4 w-4 text-green-500" />
                        )}
                      </TableCell>
                      <TableCell>
                        <Badge variant="outline" className={`${getSeverityColor(audit.riskLevel)} text-xs`}>
                          {audit.riskLevel.toUpperCase()}
                        </Badge>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>

          {/* License Summary Chart */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <BookOpen className="h-5 w-5" />
                License Distribution
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="space-y-3">
                {[
                  { license: 'MIT', count: licenseAudits.filter(l => l.license === 'mit').length, color: 'bg-blue-500' },
                  { license: 'BSD-3-Clause', count: licenseAudits.filter(l => l.license === 'bsd-3-clause').length, color: 'bg-green-500' },
                ].map(item => (
                  <div key={item.license} className="flex items-center gap-3">
                    <span className="text-sm font-medium w-28">{item.license}</span>
                    <div className="flex-1 h-6 bg-muted rounded-full overflow-hidden">
                      <div
                        className={`h-full rounded-full ${item.color} flex items-center justify-center text-white text-xs font-medium`}
                        style={{ width: `${(item.count / licenseAudits.length) * 100}%` }}
                      >
                        {item.count}
                      </div>
                    </div>
                    <span className="text-sm text-muted-foreground w-12 text-right">
                      {Math.round((item.count / licenseAudits.length) * 100)}%
                    </span>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}

export default SbomDashboard;
