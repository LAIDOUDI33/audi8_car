'use client';

import React, { useState, useMemo } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Progress } from '@/components/ui/progress';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { Separator } from '@/components/ui/separator';
import {
  Shield,
  ShieldCheck,
  ShieldAlert,
  User,
  Smartphone,
  Network,
  AppWindow,
  Database,
  BarChart3,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Clock,
  TrendingUp,
  Lock,
  Eye,
  FileText,
  Target,
  Zap,
  ArrowRight,
  ChevronRight,
  Star,
  Award,
  AlertCircle,
  CheckSquare,
  Square,
  HelpCircle,
  RefreshCw,
  Download,
  Printer,
  Calendar,
  Flag,
  Rocket,
  Building2,
  Cpu,
  KeyRound,
  Fingerprint,
  Globe,
  Server,
  Cloud,
  Wifi,
  ScanLine,
  Activity,
  LineChart,
  PieChart,
  Layers,
  GitBranch,
  Code,
  Bug,
  LockKeyhole,
  FileLock2,
  Search,
  Filter,
  Settings,
  Info,
  ExternalLink,
} from 'lucide-react';

// Types
interface PillarScore {
  id: string;
  name: string;
  icon: React.ReactNode;
  score: number;
  maxScore: number;
  status: 'excellent' | 'good' | 'fair' | 'poor';
  color: string;
}

interface AssessmentQuestion {
  id: string;
  pillarId: string;
  question: string;
  description: string;
  weight: number;
  answer?: 'yes' | 'no' | 'partial' | null;
}

interface Control {
  id: string;
  pillarId: string;
  category: string;
  name: string;
  description: string;
  nistMapping: string;
  cisaMapping: string;
  dodMapping: string;
  status: 'pass' | 'fail' | 'partial' | 'not-assessed';
  evidence?: string;
  owner?: string;
  lastAssessed?: string;
}

interface RoadmapItem {
  phase: number;
  title: string;
  duration: string;
  items: string[];
  pillars: string[];
  status: 'completed' | 'in-progress' | 'planned' | 'not-started';
  progress: number;
}

interface FrameworkReference {
  name: string;
  version: string;
  url: string;
  description: string;
}

// Mock Data - Assessment Questions
const assessmentQuestions: AssessmentQuestion[] = [
  // Identity Pillar (3 questions)
  {
    id: 'id-1',
    pillarId: 'identity',
    question: 'Is Multi-Factor Authentication (MFA) enforced for all users?',
    description: 'MFA should be required for all user accounts, including privileged users and third-party access.',
    weight: 10,
    answer: 'yes',
  },
  {
    id: 'id-2',
    pillarId: 'identity',
    question: 'Is Single Sign-On (SSO) implemented across all applications?',
    description: 'Centralized identity management through SSO reduces credential sprawl and improves security.',
    weight: 8,
    answer: 'yes',
  },
  {
    id: 'id-3',
    pillarId: 'identity',
    question: 'Is Privileged Access Management (PAM) deployed for admin accounts?',
    description: 'PAM solutions provide just-in-time access, session recording, and credential vaulting.',
    weight: 9,
    answer: 'partial',
  },

  // Devices Pillar (2 questions)
  {
    id: 'dev-1',
    pillarId: 'devices',
    question: 'Is Endpoint Detection and Response (EDR) deployed on all endpoints?',
    description: 'EDR provides real-time threat detection, investigation, and response capabilities.',
    weight: 10,
    answer: 'yes',
  },
  {
    id: 'dev-2',
    pillarId: 'devices',
    question: 'Are all devices encrypted and managed via MDM?',
    description: 'Full disk encryption and Mobile Device Management ensure device compliance.',
    weight: 8,
    answer: 'partial',
  },

  // Network Pillar (3 questions)
  {
    id: 'net-1',
    pillarId: 'network',
    question: 'Is micro-segmentation implemented in the network architecture?',
    description: 'Micro-segmentation limits lateral movement by isolating workloads.',
    weight: 10,
    answer: 'partial',
  },
  {
    id: 'net-2',
    pillarId: 'network',
    question: 'Is Zero Trust Network Access (ZTNA) replacing traditional VPN?',
    description: 'ZTNA provides per-application access rather than full network access.',
    weight: 9,
    answer: 'yes',
  },
  {
    id: 'net-3',
    pillarId: 'network',
    question: 'Are all network communications encrypted (mTLS)?',
    description: 'Mutual TLS ensures both client and server authentication and encryption.',
    weight: 8,
    answer: 'yes',
  },

  // Application Pillar (2 questions)
  {
    id: 'app-1',
    pillarId: 'application',
    question: 'Is Secure SDLC integrated into the development process?',
    description: 'Security requirements, testing, and reviews throughout the development lifecycle.',
    weight: 9,
    answer: 'yes',
  },
  {
    id: 'app-2',
    pillarId: 'application',
    question: 'Are API security controls implemented (gateway, auth, rate limiting)?',
    description: 'APIs require authentication, authorization, input validation, and rate limiting.',
    weight: 8,
    answer: 'partial',
  },

  // Data Pillar (2 questions)
  {
    id: 'data-1',
    pillarId: 'data',
    question: 'Is data classification implemented across the organization?',
    description: 'Data must be classified by sensitivity level to apply appropriate protections.',
    weight: 9,
    answer: 'partial',
  },
  {
    id: 'data-2',
    pillarId: 'data',
    question: 'Is Data Loss Prevention (DLP) deployed on endpoints and network?',
    description: 'DLP prevents unauthorized data exfiltration through monitoring and blocking.',
    weight: 8,
    answer: 'yes',
  },

  // Visibility & Analytics Pillar (2 questions)
  {
    id: 'vis-1',
    pillarId: 'visibility',
    question: 'Is SIEM collecting logs from all critical systems?',
    description: 'Centralized log collection and correlation for threat detection.',
    weight: 10,
    answer: 'yes',
  },
  {
    id: 'vis-2',
    pillarId: 'visibility',
    question: 'Is UEBA implemented for anomaly detection?',
    description: 'User and Entity Behavior Analytics identifies risky behavior patterns.',
    weight: 8,
    answer: 'no',
  },
];

// Mock Data - Controls Matrix (30 controls)
const controlsMatrix: Control[] = [
  // Identity Controls (5)
  {
    id: 'ctrl-id-01',
    pillarId: 'identity',
    category: 'Authentication',
    name: 'MFA Enforcement',
    description: 'Multi-factor authentication required for all user authentications including VPN, cloud services, and internal applications.',
    nistMapping: 'IA-1, IA-2, IA-5',
    cisaMapping: 'ID.AM-2, ID.AM-3',
    dodMapping: 'PM-11, SC-8',
    status: 'pass',
    evidence: 'Azure AD MFA policies configured',
    owner: 'Identity Team',
    lastAssessed: '2024-12-15',
  },
  {
    id: 'ctrl-id-02',
    pillarId: 'identity',
    category: 'Authentication',
    name: 'SSO Implementation',
    description: 'Single Sign-On implemented using SAML/OIDC for federated identity management.',
    nistMapping: 'IA-4, IA-8',
    cisaMapping: 'ID.AM-1, PR.AC-1',
    dodMapping: 'IA-3, IA-6',
    status: 'pass',
    evidence: 'Okta SSO integration complete',
    owner: 'Identity Team',
    lastAssessed: '2024-12-15',
  },
  {
    id: 'ctrl-id-03',
    pillarId: 'identity',
    category: 'Privileged Access',
    name: 'PAM Solution',
    description: 'Privileged Access Management for administrative accounts with just-in-time access and session recording.',
    nistMapping: 'AC-2, AC-6',
    cisaMapping: 'PR.AC-4, PR.AC-5',
    dodMapping: 'AC-2(3), AC-6(9)',
    status: 'partial',
    evidence: 'CyberArk PAM partially deployed',
    owner: 'Security Ops',
    lastAssessed: '2024-12-10',
  },
  {
    id: 'ctrl-id-04',
    pillarId: 'identity',
    category: 'Identity Governance',
    name: 'Access Reviews',
    description: 'Regular access certification reviews for all users with automated deprovisioning.',
    nistMapping: 'AC-2(1)',
    cisaMapping: 'PR.AC-1',
    dodMapping: 'AC-2(1)',
    status: 'pass',
    evidence: 'Quarterly access reviews in SailPoint',
    owner: 'IAM Team',
    lastAssessed: '2024-12-01',
  },
  {
    id: 'ctrl-id-05',
    pillarId: 'identity',
    category: 'Identity Protection',
    name: 'Conditional Access Policies',
    description: 'Risk-based conditional access policies evaluating user, device, location, and behavior signals.',
    nistMapping: 'IA-1, PL-8',
    cisaMapping: 'ID.RA-1, PR.AC-5',
    dodMapping: 'SC-8, SI-4',
    status: 'pass',
    evidence: 'Azure CA policies active',
    owner: 'Identity Team',
    lastAssessed: '2024-12-15',
  },

  // Device Controls (5)
  {
    id: 'ctrl-dev-01',
    pillarId: 'devices',
    category: 'Endpoint Security',
    name: 'EDR Deployment',
    description: 'Endpoint Detection and Response solution deployed on all managed endpoints with 24/7 monitoring.',
    nistMapping: 'SI-4, IR-4',
    cisaMapping: 'DE.CM-1, DE.CM-3',
    dodMapping: 'SI-4, IR-4',
    status: 'pass',
    evidence: 'CrowdStrike Falcon on 98% of endpoints',
    owner: 'Endpoint Security',
    lastAssessed: '2024-12-14',
  },
  {
    id: 'ctrl-dev-02',
    pillarId: 'devices',
    category: 'Device Management',
    name: 'MDM/MEM Enrollment',
    description: 'All corporate devices enrolled in Mobile Device Management with compliance policies.',
    nistMapping: 'CM-3, CM-7',
    cisaMapping: 'ID.AM-6, PR.IP-1',
    dodMapping: 'CM-3, CM-7',
    status: 'pass',
    evidence: 'Intune managing 95% of devices',
    owner: 'IT Operations',
    lastAssessed: '2024-12-13',
  },
  {
    id: 'ctrl-dev-03',
    pillarId: 'devices',
    category: 'Encryption',
    name: 'Disk Encryption',
    description: 'Full disk encryption enabled on all laptops and mobile devices.',
    nistMapping: 'SC-28',
    cisaMapping: 'PR.DS-1, PR.DS-2',
    dodMapping: 'SC-28, MP-8',
    status: 'partial',
    evidence: 'BitLocker on Windows, FileVault pending on Macs',
    owner: 'IT Operations',
    lastAssessed: '2024-12-08',
  },
  {
    id: 'ctrl-dev-04',
    pillarId: 'devices',
    category: 'Patch Management',
    name: 'Automated Patching',
    description: 'Automated patching for OS and critical applications within defined SLAs.',
    nistMapping: 'SI-2, RA-5',
    cisaMapping: 'PR.IP-12, DE.CM-4',
    dodMapping: 'SI-2, RA-5',
    status: 'pass',
    evidence: 'WSUS/Intune patch automation',
    owner: 'IT Operations',
    lastAssessed: '2024-12-12',
  },
  {
    id: 'ctrl-dev-05',
    pillarId: 'devices',
    category: 'Device Compliance',
    name: 'Health Attestation',
    description: 'Device health verification before granting access to resources.',
    nistMapping: 'AC-2, AC-16',
    cisaMapping: 'PR.AC-1, ID.AM-6',
    dodMapping: 'AC-2, AC-16',
    status: 'partial',
    evidence: 'Windows Health Attestation configured',
    owner: 'Security Engineering',
    lastAssessed: '2024-12-05',
  },

  // Network Controls (5)
  {
    id: 'ctrl-net-01',
    pillarId: 'network',
    category: 'Segmentation',
    name: 'Micro-Segmentation',
    description: 'Network micro-segmentation isolating workloads and limiting lateral movement.',
    nistMapping: 'SC-7, SC-39',
    cisaMapping: 'PR.AC-5, PR.DS-4',
    dodMapping: 'SC-7, SC-39',
    status: 'partial',
    evidence: 'NSX-T segmentation in data center only',
    owner: 'Network Security',
    lastAssessed: '2024-12-07',
  },
  {
    id: 'ctrl-net-02',
    pillarId: 'network',
    category: 'Access',
    name: 'ZTNA Implementation',
    description: 'Zero Trust Network Access replacing traditional VPN for application access.',
    nistMapping: 'SC-7, AC-17',
    cisaMapping: 'PR.AC-4, PR.AC-5',
    dodMapping: 'SC-8, AC-17',
    status: 'pass',
    evidence: 'Zscaler ZPA deployed for remote access',
    owner: 'Network Security',
    lastAssessed: '2024-12-14',
  },
  {
    id: 'ctrl-net-03',
    pillarId: 'network',
    category: 'Encryption',
    name: 'mTLS Enforcement',
    description: 'Mutual TLS required for all service-to-service communication.',
    nistMapping: 'SC-8, SC-23',
    cisaMapping: 'PR.DS-2, PR.DS-5',
    dodMapping: 'SC-8, SC-23',
    status: 'pass',
    evidence: 'Istio mTLS mesh in Kubernetes',
    owner: 'Platform Engineering',
    lastAssessed: '2024-12-11',
  },
  {
    id: 'ctrl-net-04',
    pillarId: 'network',
    category: 'Monitoring',
    name: 'NDR Deployment',
    description: 'Network Detection and Response for encrypted traffic analysis and threat detection.',
    nistMapping: 'SI-4, SI-7',
    cisaMapping: 'DE.CM-1, DE.AE-2',
    dodMapping: 'SI-4, SI-7',
    status: 'fail',
    evidence: 'NDR evaluation in progress',
    owner: 'SOC Team',
    lastAssessed: '2024-11-20',
  },
  {
    id: 'ctrl-net-05',
    pillarId: 'network',
    category: 'DNS Security',
    name: 'DNS Filtering',
    description: 'Secure DNS resolution with malicious domain filtering.',
    nistMapping: 'SC-21, SI-3',
    cisaMapping: 'DE.CM-4, DE.CM-8',
    dodMapping: 'SC-21, SI-3',
    status: 'pass',
    evidence: 'Cisco Umbrella DNS filtering',
    owner: 'Network Security',
    lastAssessed: '2024-12-10',
  },

  // Application Controls (5)
  {
    id: 'ctrl-app-01',
    pillarId: 'application',
    category: 'Development',
    name: 'Secure SDLC',
    description: 'Secure Software Development Lifecycle with security gates and requirements.',
    nistMapping: 'SA-3, SA-11',
    cisaMapping: 'PR.IP-1, PR.IP-12',
    dodMapping: 'SA-3, SA-11',
    status: 'pass',
    evidence: 'DevSecOps pipeline with SAST/DAST',
    owner: 'AppSec Team',
    lastAssessed: '2024-12-09',
  },
  {
    id: 'ctrl-app-02',
    pillarId: 'application',
    category: 'API Security',
    name: 'API Gateway',
    description: 'Centralized API gateway with authentication, rate limiting, and input validation.',
    nistMapping: 'AC-4, SI-10',
    cisaMapping: 'PR.AC-4, PR.DS-5',
    dodMapping: 'AC-4, SI-10',
    status: 'partial',
    evidence: 'Kong Gateway for public APIs only',
    owner: 'Platform Engineering',
    lastAssessed: '2024-12-06',
  },
  {
    id: 'ctrl-app-03',
    pillarId: 'application',
    category: 'Testing',
    name: 'Dynamic Application Security Testing',
    description: 'Regular DAST scans for production applications.',
    nistMapping: 'RA-5, SI-2',
    cisaMapping: 'DE.CM-4, PR.IP-12',
    dodMapping: 'RA-5, SI-2',
    status: 'pass',
    evidence: 'Burp Suite Enterprise scanning weekly',
    owner: 'AppSec Team',
    lastAssessed: '2024-12-13',
  },
  {
    id: 'ctrl-app-04',
    pillarId: 'application',
    category: 'Container Security',
    name: 'Container Image Scanning',
    description: 'Vulnerability scanning for container images before deployment.',
    nistMapping: 'SA-11, SA-12',
    cisaMapping: 'PR.IP-12, DE.CM-8',
    dodMapping: 'SA-11, SA-12',
    status: 'pass',
    evidence: 'Trivy scanning in CI/CD pipeline',
    owner: 'Platform Engineering',
    lastAssessed: '2024-12-12',
  },
  {
    id: 'ctrl-app-05',
    pillarId: 'application',
    category: 'WAF',
    name: 'Web Application Firewall',
    description: 'WAF protection for all web-facing applications.',
    nistMapping: 'SI-10, SC-7',
    cisaMapping: 'DE.CM-3, PR.DS-5',
    dodMapping: 'SI-10, SC-7',
    status: 'pass',
    evidence: 'AWS WAF + ModSecurity rules',
    owner: 'Security Engineering',
    lastAssessed: '2024-12-14',
  },

  // Data Controls (5)
  {
    id: 'ctrl-data-01',
    pillarId: 'data',
    category: 'Classification',
    name: 'Data Classification',
    description: 'Automated data classification based on content sensitivity.',
    nistMapping: 'MP-3, MP-4',
    cisaMapping: 'ID.AM-5, PR.DS-2',
    dodMapping: 'MP-3, MP-4',
    status: 'partial',
    evidence: 'Microsoft Purview labels for Office docs',
    owner: 'Data Governance',
    lastAssessed: '2024-12-04',
  },
  {
    id: 'ctrl-data-02',
    pillarId: 'data',
    category: 'Loss Prevention',
    name: 'DLP Solution',
    description: 'Data Loss Prevention monitoring and blocking sensitive data transfers.',
    nistMapping: 'MP-6, MP-7',
    cisaMapping: 'PR.DS-2, PR.DS-6',
    dodMapping: 'MP-6, MP-7',
    status: 'pass',
    evidence: 'Microsoft Purview DLP deployed',
    owner: 'Security Operations',
    lastAssessed: '2024-12-11',
  },
  {
    id: 'ctrl-data-03',
    pillarId: 'data',
    category: 'Encryption',
    name: 'Data-at-Rest Encryption',
    description: 'Encryption for databases, file shares, and cloud storage.',
    nistMapping: 'SC-28, SC-29',
    cisaMapping: 'PR.DS-1, PR.DS-2',
    dodMapping: 'SC-28, SC-29',
    status: 'pass',
    evidence: 'TDE for SQL, SSE for S3',
    owner: 'Database Team',
    lastAssessed: '2024-12-08',
  },
  {
    id: 'ctrl-data-04',
    pillarId: 'data',
    category: 'Access Control',
    name: 'Attribute-Based Access Control',
    description: 'ABAC policies for data access based on user attributes and context.',
    nistMapping: 'AC-3, AC-4',
    cisaMapping: 'PR.AC-4, PR.AC-5',
    dodMapping: 'AC-3, AC-4',
    status: 'fail',
    evidence: 'RBAC currently in use, ABAC planned',
    owner: 'Identity Team',
    lastAssessed: '2024-11-15',
  },
  {
    id: 'ctrl-data-05',
    pillarId: 'data',
    category: 'Backup',
    name: 'Secure Backup & Recovery',
    description: 'Encrypted, immutable backups with tested recovery procedures.',
    nistMapping: 'CP-9, CP-10, CP-11',
    cisaMapping: 'PR.IP-4, PR.IP-9',
    dodMapping: 'CP-9, CP-10',
    status: 'pass',
    evidence: 'Veeam with immutability enabled',
    owner: 'Infrastructure',
    lastAssessed: '2024-12-10',
  },

  // Visibility & Analytics Controls (5)
  {
    id: 'ctrl-vis-01',
    pillarId: 'visibility',
    category: 'Log Management',
    name: 'SIEM Platform',
    description: 'Centralized Security Information and Event Management with correlation rules.',
    nistMapping: 'AU-2, AU-6, SI-4',
    cisaMapping: 'DE.AE-3, DE.CM-1',
    dodMapping: 'AU-2, AU-6, SI-4',
    status: 'pass',
    evidence: 'Splunk Enterprise Security deployed',
    owner: 'SOC Team',
    lastAssessed: '2024-12-14',
  },
  {
    id: 'ctrl-vis-02',
    pillarId: 'visibility',
    category: 'Behavioral Analysis',
    name: 'UEBA Solution',
    description: 'User and Entity Behavior Analytics for anomaly detection.',
    nistMapping: 'AU-6, SI-4, SI-7',
    cisaMapping: 'DE.AE-1, DE.AE-2',
    dodMapping: 'AU-6, SI-4',
    status: 'fail',
    evidence: 'UEBA vendor selection in progress',
    owner: 'Security Architecture',
    lastAssessed: '2024-11-25',
  },
  {
    id: 'ctrl-vis-03',
    pillarId: 'visibility',
    category: 'Automation',
    name: 'SOAR Platform',
    description: 'Security Orchestration, Automation, and Response for incident handling.',
    nistMapping: 'IR-4, IR-5, SI-3',
    cisaMapping: 'DE.CM-3, RS.RP-1',
    dodMapping: 'IR-4, IR-5',
    status: 'partial',
    evidence: 'Splunk SOAR for Tier 1 playbooks',
    owner: 'SOC Team',
    lastAssessed: '2024-12-02',
  },
  {
    id: 'ctrl-vis-04',
    pillarId: 'visibility',
    category: 'Threat Intelligence',
    name: 'TI Integration',
    description: 'Threat intelligence feeds integrated into security tools.',
    nistMapping: 'RA-3, SI-3',
    cisaMapping: 'DE.AE-3, DE.CM-8',
    dodMapping: 'RA-3, SI-3',
    status: 'pass',
    evidence: 'Recorded Future + MISP integration',
    owner: 'Threat Intel',
    lastAssessed: '2024-12-09',
  },
  {
    id: 'ctrl-vis-05',
    pillarId: 'visibility',
    category: 'Reporting',
    name: 'Security Dashboards',
    description: 'Real-time security dashboards and executive reporting.',
    nistMapping: 'PM-14, PM-15',
    cisaMapping: 'RC.MA-1, RC.ME-2',
    dodMapping: 'PM-14, PM-15',
    status: 'pass',
    evidence: 'Custom Splunk dashboards + Power BI',
    owner: 'GRC Team',
    lastAssessed: '2024-12-12',
  },
];

// Mock Data - Roadmap
const roadmapItems: RoadmapItem[] = [
  {
    phase: 1,
    title: 'Foundation & Identity',
    duration: 'Q1 2025 (Jan-Mar)',
    items: [
      'Complete MFA enforcement for remaining legacy apps',
      'Deploy PAM for all privileged accounts',
      'Implement ABAC for critical data repositories',
      'Establish Zero Trust policy framework',
    ],
    pillars: ['identity', 'data'],
    status: 'planned',
    progress: 0,
  },
  {
    phase: 2,
    title: 'Device & Endpoint Hardening',
    duration: 'Q2 2025 (Apr-Jun)',
    items: [
      'Complete disk encryption rollout (100% coverage)',
      'Implement device health attestation for all platforms',
      'Deploy NDR for network visibility',
      'Enhance EDR coverage for IoT devices',
    ],
    pillars: ['devices', 'network'],
    status: 'planned',
    progress: 0,
  },
  {
    phase: 3,
    title: 'Network Transformation',
    duration: 'Q3 2025 (Jul-Sep)',
    items: [
      'Extend micro-segmentation to cloud environments',
      'Migrate remaining VPN users to ZTNA',
      'Implement software-defined perimeter',
      'Deploy API security gateway for internal APIs',
    ],
    pillars: ['network', 'application'],
    status: 'planned',
    progress: 0,
  },
  {
    phase: 4,
    title: 'Advanced Analytics & Automation',
    duration: 'Q4 2025 (Oct-Dec)',
    items: [
      'Deploy enterprise UEBA platform',
      'Expand SOAR playbook library (Tier 2/3)',
      'Implement continuous adaptive risk scoring',
      'Enable automated response for low-risk alerts',
    ],
    pillars: ['visibility', 'data'],
    status: 'planned',
    progress: 0,
  },
  {
    phase: 5,
    title: 'Optimization & Maturity',
    duration: 'H1 2026',
    items: [
      'Achieve Zero Trust maturity Level 4+ across pillars',
      'Implement AI-driven threat detection',
      'Continuous compliance automation',
      'Zero Trust extension to supply chain partners',
    ],
    pillars: ['all'],
    status: 'not-started',
    progress: 0,
  },
];

// Framework References
const frameworkReferences: FrameworkReference[] = [
  {
    name: 'NIST SP 800-207',
    version: 'August 2020',
    url: 'https://csrc.nist.gov/publications/detail/sp/800-207/final',
    description: 'Zero Trust Architecture - Defines core logical components and deployment models for Zero Trust architecture.',
  },
  {
    name: 'CISA Zero Trust Maturity Model v2',
    version: 'April 2023',
    url: 'https://www.cisa.gov/zero-trust-maturity-model',
    description: 'Provides a roadmap for Zero Trust implementation across five pillars with four maturity stages.',
  },
  {
    name: 'DoD Zero Trust Reference Architecture v2',
    version: 'November 2022',
    url: 'https://www.dodcio.mil/',
    description: 'Department of Defense guidance for implementing Zero Trust across seven tenets with technical standards.',
  },
];

// Helper Functions
function getScoreColor(score: number): string {
  if (score >= 80) return 'text-emerald-600';
  if (score >= 60) return 'text-amber-600';
  return 'text-red-600';
}

function getScoreBgColor(score: number): string {
  if (score >= 80) return 'bg-emerald-100 dark:bg-emerald-900/30';
  if (score >= 60) return 'bg-amber-100 dark:bg-amber-900/30';
  return 'bg-red-100 dark:bg-red-900/30';
}

function getStatusBadge(status: 'pass' | 'fail' | 'partial' | 'not-assessed' | 'excellent' | 'good' | 'fair' | 'poor') {
  const variants = {
    pass: { label: 'Pass', className: 'bg-emerald-100 text-emerald-800 border-emerald-200', icon: CheckCircle2 },
    fail: { label: 'Fail', className: 'bg-red-100 text-red-800 border-red-200', icon: XCircle },
    partial: { label: 'Partial', className: 'bg-amber-100 text-amber-800 border-amber-200', icon: AlertTriangle },
    'not-assessed': { label: 'Not Assessed', className: 'bg-gray-100 text-gray-800 border-gray-200', icon: HelpCircle },
    excellent: { label: 'Excellent', className: 'bg-emerald-100 text-emerald-800 border-emerald-200', icon: Award },
    good: { label: 'Good', className: 'bg-blue-100 text-blue-800 border-blue-200', icon: Star },
    fair: { label: 'Fair', className: 'bg-amber-100 text-amber-800 border-amber-200', icon: AlertCircle },
    poor: { label: 'Poor', className: 'bg-red-100 text-red-800 border-red-200', icon: ShieldAlert },
  };
  
  const variant = variants[status];
  const Icon = variant.icon;
  
  return (
    <Badge variant="outline" className={variant.className}>
      <Icon className="w-3 h-3 mr-1" />
      {variant.label}
    </Badge>
  );
}

function getRoadmapStatusBadge(status: RoadmapItem['status']) {
  const variants = {
    completed: { label: 'Completed', className: 'bg-emerald-100 text-emerald-800', icon: CheckCircle2 },
    'in-progress': { label: 'In Progress', className: 'bg-blue-100 text-blue-800', icon: Clock },
    planned: { label: 'Planned', className: 'bg-purple-100 text-purple-800', icon: Calendar },
    'not-started': { label: 'Not Started', className: 'bg-gray-100 text-gray-800', icon: Circle },
  };
  
  const variant = variants[status];
  const Icon = variant.icon;
  
  return (
    <Badge variant="outline" className={variant.className}>
      <Icon className="w-3 h-3 mr-1" />
      {variant.label}
    </Badge>
  );
}

function Circle({ className }: { className?: string }) {
  return <div className={`rounded-full border-2 border-current w-3 h-3 ${className || ''}`} />;
}

// Circular Progress Component
function CircularProgress({ 
  score, 
  size = 120, 
  strokeWidth = 10, 
  showLabel = true 
}: { 
  score: number; 
  size?: number; 
  strokeWidth?: number;
  showLabel?: boolean;
}) {
  const radius = (size - strokeWidth) / 2;
  const circumference = radius * 2 * Math.PI;
  const offset = circumference - (score / 100) * circumference;
  
  let colorClass = '#ef4444'; // red
  if (score >= 80) colorClass = '#10b981'; // emerald
  else if (score >= 60) colorClass = '#f59e0b'; // amber
  
  return (
    <div className="relative inline-flex items-center justify-center">
      <svg width={size} height={size} className="-rotate-90">
        {/* Background circle */}
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="currentColor"
          strokeWidth={strokeWidth}
          className="text-gray-200 dark:text-gray-700"
        />
        {/* Progress circle */}
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={colorClass}
          strokeWidth={strokeWidth}
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          strokeLinecap="round"
          className="transition-all duration-500 ease-out"
        />
      </svg>
      {showLabel && (
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className={`text-2xl font-bold ${getScoreColor(score)}`}>
            {Math.round(score)}
          </span>
          <span className="text-xs text-muted-foreground">out of 100</span>
        </div>
      )}
    </div>
  );
}

// Radar Chart Component (SVG)
function RadarChart({ scores }: { scores: PillarScore[] }) {
  const size = 300;
  const center = size / 2;
  const maxRadius = 120;
  const levels = 5;
  const angleStep = (Math.PI * 2) / scores.length;

  // Generate polygon points
  const getPoints = (valueFn: (i: number) => number) => {
    return scores.map((_, i) => {
      const angle = i * angleStep - Math.PI / 2;
      const r = valueFn(i);
      return {
        x: center + r * Math.cos(angle),
        y: center + r * Math.sin(angle),
      };
    });
  };

  const pointsToString = (points: { x: number; y: number }[]) =>
    points.map((p) => `${p.x},${p.y}`).join(' ');

  const dataPoints = getPoints((i) => (scores[i].score / 100) * maxRadius);

  return (
    <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} className="mx-auto">
      {/* Background circles */}
      {Array.from({ length: levels }).map((_, i) => {
        const r = ((i + 1) / levels) * maxRadius;
        const points = getPoints(() => r);
        return (
          <polygon
            key={i}
            points={pointsToString(points)}
            fill="none"
            stroke="currentColor"
            className="text-gray-200 dark:text-gray-700"
            strokeWidth="1"
          />
        );
      })}

      {/* Axis lines */}
      {scores.map((_, i) => {
        const angle = i * angleStep - Math.PI / 2;
        return (
          <line
            key={i}
            x1={center}
            y1={center}
            x2={center + maxRadius * Math.cos(angle)}
            y2={center + maxRadius * Math.sin(angle)}
            stroke="currentColor"
            className="text-gray-200 dark:text-gray-700"
            strokeWidth="1"
          />
        );
      })}

      {/* Data polygon */}
      <polygon
        points={pointsToString(dataPoints)}
        fill="rgba(16, 185, 129, 0.2)"
        stroke="#10b981"
        strokeWidth="2"
        className="transition-all duration-500"
      />

      {/* Data points */}
      {dataPoints.map((point, i) => (
        <circle
          key={i}
          cx={point.x}
          cy={point.y}
          r="5"
          fill={scores[i].color}
          stroke="white"
          strokeWidth="2"
        />
      ))}

      {/* Labels */}
      {scores.map((score, i) => {
        const angle = i * angleStep - Math.PI / 2;
        const labelRadius = maxRadius + 30;
        const x = center + labelRadius * Math.cos(angle);
        const y = center + labelRadius * Math.sin(angle);
        
        // Adjust text anchor based on position
        let textAnchor = 'middle';
        if (Math.abs(Math.cos(angle)) > 0.5) {
          textAnchor = Math.cos(angle) > 0 ? 'start' : 'end';
        }
        
        return (
          <text
            key={i}
            x={x}
            y={y}
            textAnchor={textAnchor as "end" | "inherit" | "start" | "middle"}
            dominantBaseline="middle"
            className="fill-current text-xs font-medium text-gray-700 dark:text-gray-300"
          >
            {score.name}
          </text>
        );
      })}
    </svg>
  );
}

// Main Component
export default function ZeroTrustDashboard() {
  const [activeTab, setActiveTab] = useState('dashboard');
  const [selectedPillar, setSelectedPillar] = useState<string>('all');

  // Calculate pillar scores from assessment answers
  const pillarScores: PillarScore[] = useMemo(() => {
    const calculatePillarScore = (pillarId: string): PillarScore => {
      const pillarQuestions = assessmentQuestions.filter(q => q.pillarId === pillarId);
      const totalWeight = pillarQuestions.reduce((sum, q) => sum + q.weight, 0);
      
      let earnedScore = 0;
      pillarQuestions.forEach(q => {
        if (q.answer === 'yes') earnedScore += q.weight;
        else if (q.answer === 'partial') earnedScore += q.weight * 0.5;
      });
      
      const score = totalWeight > 0 ? Math.round((earnedScore / totalWeight) * 100) : 0;
      
      let status: PillarScore['status'] = 'poor';
      if (score >= 80) status = 'excellent';
      else if (score >= 65) status = 'good';
      else if (score >= 40) status = 'fair';

      const pillarConfig = {
        identity: { name: 'Identity', icon: <User className="w-5 h-5" />, color: '#8b5cf6' },
        devices: { name: 'Devices', icon: <Smartphone className="w-5 h-5" />, color: '#06b6d4' },
        network: { name: 'Network', icon: <Network className="w-5 h-5" />, color: '#f59e0b' },
        application: { name: 'Application', icon: <AppWindow className="w-5 h-5" />, color: '#10b981' },
        data: { name: 'Data', icon: <Database className="w-5 h-5" />, color: '#ef4444' },
        visibility: { name: 'Visibility', icon: <BarChart3 className="w-5 h-5" />, color: '#6366f1' },
      };

      const config = pillarConfig[pillarId as keyof typeof pillarConfig];

      return {
        id: pillarId,
        name: config.name,
        icon: config.icon,
        score,
        maxScore: 100,
        status,
        color: config.color,
      };
    };

    return [
      calculatePillarScore('identity'),
      calculatePillarScore('devices'),
      calculatePillarScore('network'),
      calculatePillarScore('application'),
      calculatePillarScore('data'),
      calculatePillarScore('visibility'),
    ];
  }, []);

  // Calculate overall maturity score
  const overallScore = useMemo(() => {
    const totalScore = pillarScores.reduce((sum, p) => sum + p.score, 0);
    return Math.round(totalScore / pillarScores.length);
  }, [pillarScores]);

  // Get control statistics
  const controlStats = useMemo(() => {
    const filteredControls = selectedPillar === 'all' 
      ? controlsMatrix 
      : controlsMatrix.filter(c => c.pillarId === selectedPillar);
    
    const passed = filteredControls.filter(c => c.status === 'pass').length;
    const partial = filteredControls.filter(c => c.status === 'partial').length;
    const failed = filteredControls.filter(c => c.status === 'fail').length;
    const notAssessed = filteredControls.filter(c => c.status === 'not-assessed').length;
    
    return { total: filteredControls.length, passed, partial, failed, notAssessed };
  }, [selectedPillar]);

  // Get filtered controls
  const filteredControls = useMemo(() => {
    return selectedPillar === 'all' 
      ? controlsMatrix 
      : controlsMatrix.filter(c => c.pillarId === selectedPillar);
  }, [selectedPillar]);

  // Determine overall maturity level
  const getMaturityLevel = (score: number) => {
    if (score >= 90) return { level: 5, label: 'Optimizing', description: 'Advanced automation and continuous improvement' };
    if (score >= 75) return { level: 4, label: 'Advanced', description: 'Comprehensive implementation with analytics' };
    if (score >= 55) return { level: 3, label: 'Traditional', description: 'Basic Zero Trust principles established' };
    if (score >= 35) return { level: 2, label: 'Initial', description: 'Initial awareness and planning phase' };
    return { level: 1, label: 'Pre-Zero Trust', description: 'Perimeter-based security model' };
  };

  const maturityLevel = getMaturityLevel(overallScore);

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-50 to-slate-100 dark:from-slate-950 dark:to-slate-900 p-4 md:p-6 lg:p-8">
      {/* Header */}
      <div className="max-w-7xl mx-auto mb-8">
        <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
          <div className="flex items-center gap-4">
            <div className="p-3 rounded-xl bg-gradient-to-br from-emerald-500 to-teal-600 shadow-lg shadow-emerald-500/25">
              <ShieldCheck className="w-8 h-8 text-white" />
            </div>
            <div>
              <h1 className="text-2xl md:text-3xl font-bold text-gray-900 dark:text-white">
                Zero Trust Architecture Validator
              </h1>
              <p className="text-sm text-muted-foreground mt-1">
                SECURITI Platform • Comprehensive Security Posture Assessment
              </p>
            </div>
          </div>
          <div className="flex items-center gap-3">
            <Button variant="outline" size="sm" className="gap-2">
              <RefreshCw className="w-4 h-4" />
              Refresh
            </Button>
            <Button variant="outline" size="sm" className="gap-2">
              <Download className="w-4 h-4" />
              Export
            </Button>
            <Button variant="outline" size="sm" className="gap-2">
              <Printer className="w-4 h-4" />
              Print
            </Button>
          </div>
        </div>

        {/* Maturity Badge */}
        <div className="mt-4 flex flex-wrap items-center gap-3">
          <Badge variant="outline" className="px-3 py-1 text-sm bg-white dark:bg-slate-800">
            <Award className="w-4 h-4 mr-1.5" />
            Maturity Level {maturityLevel.level}: {maturityLevel.label}
          </Badge>
          <Badge variant="outline" className="px-3 py-1 text-sm bg-white dark:bg-slate-800">
            <Calendar className="w-4 h-4 mr-1.5" />
            Last Updated: December 15, 2024
          </Badge>
          <Badge variant="outline" className="px-3 py-1 text-sm bg-white dark:bg-slate-800">
            <FileText className="w-4 h-4 mr-1.5" />
            NIST SP 800-207 • CISA ZTM v2 • DoD ZTRA
          </Badge>
        </div>
      </div>

      {/* Main Content */}
      <div className="max-w-7xl mx-auto">
        <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-6">
          <TabsList className="grid w-full grid-cols-5 bg-white dark:bg-slate-800 p-1 rounded-xl shadow-sm">
            <TabsTrigger value="dashboard" className="gap-2 data-[state=active]:bg-emerald-50 data-[state=active]:text-emerald-700 dark:data-[state=active]:bg-emerald-900/30 dark:data-[state=active]:text-emerald-400">
              <LayoutDashboard className="w-4 h-4" />
              <span className="hidden sm:inline">Dashboard</span>
            </TabsTrigger>
            <TabsTrigger value="assessment" className="gap-2 data-[state=active]:bg-emerald-50 data-[state=active]:text-emerald-700 dark:data-[state=active]:bg-emerald-900/30 dark:data-[state=active]:text-emerald-400">
              <ClipboardCheck className="w-4 h-4" />
              <span className="hidden sm:inline">Assessment</span>
            </TabsTrigger>
            <TabsTrigger value="controls" className="gap-2 data-[state=active]:bg-emerald-50 data-[state=active]:text-emerald-700 dark:data-[state=active]:bg-emerald-900/30 dark:data-[state=active]:text-emerald-400">
              <Grid3x3 className="w-4 h-4" />
              <span className="hidden sm:inline">Controls</span>
            </TabsTrigger>
            <TabsTrigger value="roadmap" className="gap-2 data-[state=active]:bg-emerald-50 data-[state=active]:text-emerald-700 dark:data-[state=active]:bg-emerald-900/30 dark:data-[state=active]:text-emerald-400">
              <Map className="w-4 h-4" />
              <span className="hidden sm:inline">Roadmap</span>
            </TabsTrigger>
            <TabsTrigger value="report" className="gap-2 data-[state=active]:bg-emerald-50 data-[state=active]:text-emerald-700 dark:data-[state=active]:bg-emerald-900/30 dark:data-[state=active]:text-emerald-400">
              <FileText className="w-4 h-4" />
              <span className="hidden sm:inline">Report</span>
            </TabsTrigger>
          </TabsList>

          {/* Dashboard Tab */}
          <TabsContent value="dashboard" className="space-y-6">
            {/* Score Cards Row */}
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              {/* Overall Score Card */}
              <Card className="bg-white dark:bg-slate-800 shadow-sm border-0 overflow-hidden">
                <CardHeader className="pb-4">
                  <CardTitle className="flex items-center gap-2 text-lg">
                    <Target className="w-5 h-5 text-emerald-600" />
                    Overall Maturity Score
                  </CardTitle>
                  <CardDescription>
                    {maturityLevel.description}
                  </CardDescription>
                </CardHeader>
                <CardContent className="flex flex-col items-center pb-6">
                  <CircularProgress score={overallScore} size={160} strokeWidth={12} />
                  <div className="mt-4 flex items-center gap-2">
                    {overallScore > 50 ? (
                      <TrendingUp className="w-4 h-4 text-emerald-600" />
                    ) : (
                      <AlertTriangle className="w-4 h-4 text-amber-600" />
                    )}
                    <span className="text-sm text-muted-foreground">
                      {overallScore > 70 ? '+5% from last quarter' : 'Needs improvement'}
                    </span>
                  </div>
                </CardContent>
              </Card>

              {/* Radar Chart Card */}
              <Card className="bg-white dark:bg-slate-800 shadow-sm border-0 lg:col-span-2">
                <CardHeader className="pb-2">
                  <CardTitle className="flex items-center gap-2 text-lg">
                    <PieChart className="w-5 h-5 text-emerald-600" />
                    Principle Coverage Analysis
                  </CardTitle>
                  <CardDescription>
                    Zero Trust pillar maturity distribution
                  </CardDescription>
                </CardHeader>
                <CardContent className="pt-4">
                  <RadarChart scores={pillarScores} />
                </CardContent>
              </Card>
            </div>

            {/* Pillar Score Cards */}
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-4">
              {pillarScores.map((pillar) => (
                <Card key={pillar.id} className="bg-white dark:bg-slate-800 shadow-sm border-0 hover:shadow-md transition-shadow">
                  <CardContent className="p-5">
                    <div className="flex items-start justify-between mb-3">
                      <div className={`p-2.5 rounded-lg`} style={{ backgroundColor: `${pillar.color}15` }}>
                        <div style={{ color: pillar.color }}>{pillar.icon}</div>
                      </div>
                      {getStatusBadge(pillar.status)}
                    </div>
                    <h3 className="font-semibold text-gray-900 dark:text-white mb-1">{pillar.name}</h3>
                    <div className="flex items-baseline gap-1 mb-2">
                      <span className={`text-2xl font-bold ${getScoreColor(pillar.score)}`}>{pillar.score}</span>
                      <span className="text-sm text-muted-foreground">/100</span>
                    </div>
                    <Progress value={pillar.score} className="h-2" />
                  </CardContent>
                </Card>
              ))}
            </div>

            {/* Quick Stats & Framework Mapping */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              {/* Quick Stats */}
              <Card className="bg-white dark:bg-slate-800 shadow-sm border-0">
                <CardHeader>
                  <CardTitle className="flex items-center gap-2 text-lg">
                    <Activity className="w-5 h-5 text-emerald-600" />
                    Control Status Summary
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="space-y-4">
                    <div className="flex items-center justify-between p-3 rounded-lg bg-emerald-50 dark:bg-emerald-900/20">
                      <div className="flex items-center gap-3">
                        <CheckCircle2 className="w-5 h-5 text-emerald-600" />
                        <span className="font-medium text-emerald-800 dark:text-emerald-300">Passed Controls</span>
                      </div>
                      <span className="text-xl font-bold text-emerald-600">{controlStats.passed}</span>
                    </div>
                    <div className="flex items-center justify-between p-3 rounded-lg bg-amber-50 dark:bg-amber-900/20">
                      <div className="flex items-center gap-3">
                        <AlertTriangle className="w-5 h-5 text-amber-600" />
                        <span className="font-medium text-amber-800 dark:text-amber-300">Partial Implementation</span>
                      </div>
                      <span className="text-xl font-bold text-amber-600">{controlStats.partial}</span>
                    </div>
                    <div className="flex items-center justify-between p-3 rounded-lg bg-red-50 dark:bg-red-900/20">
                      <div className="flex items-center gap-3">
                        <XCircle className="w-5 h-5 text-red-600" />
                        <span className="font-medium text-red-800 dark:text-red-300">Failed / Gap</span>
                      </div>
                      <span className="text-xl font-bold text-red-600">{controlStats.failed}</span>
                    </div>
                    <Separator />
                    <div className="flex items-center justify-between pt-2">
                      <span className="font-semibold text-gray-700 dark:text-gray-300">Total Coverage</span>
                      <span className="text-lg font-bold text-gray-900 dark:text-white">
                        {Math.round(((controlStats.passed + controlStats.partial * 0.5) / controlStats.total) * 100)}%
                      </span>
                    </div>
                  </div>
                </CardContent>
              </Card>

              {/* Framework Mapping */}
              <Card className="bg-white dark:bg-slate-800 shadow-sm border-0">
                <CardHeader>
                  <CardTitle className="flex items-center gap-2 text-lg">
                    <BookOpen className="w-5 h-5 text-emerald-600" />
                    Framework Alignment
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="space-y-4">
                    {frameworkReferences.map((fw) => (
                      <div key={fw.name} className="p-4 rounded-lg border border-gray-100 dark:border-slate-700 hover:border-emerald-200 dark:hover:border-emerald-800 transition-colors">
                        <div className="flex items-start justify-between">
                          <div>
                            <h4 className="font-semibold text-gray-900 dark:text-white flex items-center gap-2">
                              {fw.name}
                              <Badge variant="outline" className="text-xs">{fw.version}</Badge>
                            </h4>
                            <p className="text-sm text-muted-foreground mt-1 line-clamp-2">{fw.description}</p>
                          </div>
                          <ExternalLink className="w-4 h-4 text-muted-foreground flex-shrink-0 ml-2" />
                        </div>
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>
            </div>

            {/* Key Findings */}
            <Card className="bg-white dark:bg-slate-800 shadow-sm border-0">
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-lg">
                  <Lightbulb className="w-5 h-5 text-amber-500" />
                  Key Findings & Recommendations
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                  <div className="p-4 rounded-lg bg-emerald-50 dark:bg-emerald-900/20 border border-emerald-100 dark:border-emerald-800">
                    <div className="flex items-center gap-2 mb-2">
                      <CheckCircle2 className="w-5 h-5 text-emerald-600" />
                      <span className="font-semibold text-emerald-800 dark:text-emerald-300">Strengths</span>
                    </div>
                    <ul className="space-y-1.5 text-sm text-emerald-700 dark:text-emerald-400">
                      <li>• Strong identity governance with MFA & SSO</li>
                      <li>• Comprehensive EDR deployment</li>
                      <li>• Effective ZTNA implementation</li>
                      <li>• Robust SIEM logging infrastructure</li>
                    </ul>
                  </div>
                  <div className="p-4 rounded-lg bg-amber-50 dark:bg-amber-900/20 border border-amber-100 dark:border-amber-800">
                    <div className="flex items-center gap-2 mb-2">
                      <AlertTriangle className="w-5 h-5 text-amber-600" />
                      <span className="font-semibold text-amber-800 dark:text-amber-300">Areas for Improvement</span>
                    </div>
                    <ul className="space-y-1.5 text-sm text-amber-700 dark:text-amber-400">
                      <li>• Complete PAM deployment</li>
                      <li>• Extend micro-segmentation to cloud</li>
                      <li>• Enhance data classification coverage</li>
                      <li>• Expand SOAR automation</li>
                    </ul>
                  </div>
                  <div className="p-4 rounded-lg bg-red-50 dark:bg-red-900/20 border border-red-100 dark:border-red-800">
                    <div className="flex items-center gap-2 mb-2">
                      <XCircle className="w-5 h-5 text-red-600" />
                      <span className="font-semibold text-red-800 dark:text-red-300">Critical Gaps</span>
                    </div>
                    <ul className="space-y-1.5 text-sm text-red-700 dark:text-red-400">
                      <li>• UEBA not yet implemented</li>
                      <li>• NDR deployment pending</li>
                      <li>• ABAC for data access needed</li>
                      <li>• Device encryption incomplete</li>
                    </ul>
                  </div>
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          {/* Assessment Tab */}
          <TabsContent value="assessment" className="space-y-6">
            <Card className="bg-white dark:bg-slate-800 shadow-sm border-0">
              <CardHeader>
                <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
                  <div>
                    <CardTitle className="flex items-center gap-2 text-xl">
                      <ClipboardCheck className="w-6 h-6 text-emerald-600" />
                      Zero Trust Assessment Questionnaire
                    </CardTitle>
                    <CardDescription className="mt-2">
                      14 questions across 6 Zero Trust pillars • Based on NIST SP 800-207, CISA ZTM v2, DoD ZTRA
                    </CardDescription>
                  </div>
                  <div className="flex items-center gap-2">
                    <Badge variant="outline" className="px-3 py-1">
                      <Clock className="w-3 h-3 mr-1" />
                      ~15 min
                    </Badge>
                    <Badge variant="outline" className="px-3 py-1">
                      <HelpCircle className="w-3 h-3 mr-1" />
                      14 Questions
                    </Badge>
                  </div>
                </div>
              </CardHeader>
              <CardContent>
                <div className="space-y-8">
                  {/* Identity Section */}
                  <section>
                    <div className="flex items-center gap-3 mb-4 p-3 rounded-lg bg-violet-50 dark:bg-violet-900/20">
                      <div className="p-2 rounded-lg bg-violet-100 dark:bg-violet-900/50">
                        <User className="w-5 h-5 text-violet-600" />
                      </div>
                      <div>
                        <h3 className="font-semibold text-violet-900 dark:text-violet-200">Identity Pillar</h3>
                        <p className="text-sm text-violet-600 dark:text-violet-400">MFA, SSO, PAM, Identity Governance</p>
                      </div>
                      <div className="ml-auto">
                        {getStatusBadge(pillarScores.find(p => p.id === 'identity')?.status || 'poor')}
                      </div>
                    </div>
                    <div className="space-y-4 ml-4 pl-4 border-l-2 border-violet-200 dark:border-violet-800">
                      {assessmentQuestions.filter(q => q.pillarId === 'identity').map((q) => (
                        <AssessmentQuestionCard key={q.id} question={q} />
                      ))}
                    </div>
                  </section>

                  {/* Devices Section */}
                  <section>
                    <div className="flex items-center gap-3 mb-4 p-3 rounded-lg bg-cyan-50 dark:bg-cyan-900/20">
                      <div className="p-2 rounded-lg bg-cyan-100 dark:bg-cyan-900/50">
                        <Smartphone className="w-5 h-5 text-cyan-600" />
                      </div>
                      <div>
                        <h3 className="font-semibold text-cyan-900 dark:text-cyan-200">Devices Pillar</h3>
                        <p className="text-sm text-cyan-600 dark:text-cyan-400">EDR, Encryption, MDM, Patch Management</p>
                      </div>
                      <div className="ml-auto">
                        {getStatusBadge(pillarScores.find(p => p.id === 'devices')?.status || 'poor')}
                      </div>
                    </div>
                    <div className="space-y-4 ml-4 pl-4 border-l-2 border-cyan-200 dark:border-cyan-800">
                      {assessmentQuestions.filter(q => q.pillarId === 'devices').map((q) => (
                        <AssessmentQuestionCard key={q.id} question={q} />
                      ))}
                    </div>
                  </section>

                  {/* Network Section */}
                  <section>
                    <div className="flex items-center gap-3 mb-4 p-3 rounded-lg bg-amber-50 dark:bg-amber-900/20">
                      <div className="p-2 rounded-lg bg-amber-100 dark:bg-amber-900/50">
                        <Network className="w-5 h-5 text-amber-600" />
                      </div>
                      <div>
                        <h3 className="font-semibold text-amber-900 dark:text-amber-200">Network Pillar</h3>
                        <p className="text-sm text-amber-600 dark:text-amber-400">Micro-segmentation, ZTNA, mTLS, DNS Security</p>
                      </div>
                      <div className="ml-auto">
                        {getStatusBadge(pillarScores.find(p => p.id === 'network')?.status || 'poor')}
                      </div>
                    </div>
                    <div className="space-y-4 ml-4 pl-4 border-l-2 border-amber-200 dark:border-amber-800">
                      {assessmentQuestions.filter(q => q.pillarId === 'network').map((q) => (
                        <AssessmentQuestionCard key={q.id} question={q} />
                      ))}
                    </div>
                  </section>

                  {/* Application Section */}
                  <section>
                    <div className="flex items-center gap-3 mb-4 p-3 rounded-lg bg-green-50 dark:bg-green-900/20">
                      <div className="p-2 rounded-lg bg-green-100 dark:bg-green-900/50">
                        <AppWindow className="w-5 h-5 text-green-600" />
                      </div>
                      <div>
                        <h3 className="font-semibold text-green-900 dark:text-green-200">Application Pillar</h3>
                        <p className="text-sm text-green-600 dark:text-green-400">Secure SDLC, API Security, Container Security, WAF</p>
                      </div>
                      <div className="ml-auto">
                        {getStatusBadge(pillarScores.find(p => p.id === 'application')?.status || 'poor')}
                      </div>
                    </div>
                    <div className="space-y-4 ml-4 pl-4 border-l-2 border-green-200 dark:border-green-800">
                      {assessmentQuestions.filter(q => q.pillarId === 'application').map((q) => (
                        <AssessmentQuestionCard key={q.id} question={q} />
                      ))}
                    </div>
                  </section>

                  {/* Data Section */}
                  <section>
                    <div className="flex items-center gap-3 mb-4 p-3 rounded-lg bg-red-50 dark:bg-red-900/20">
                      <div className="p-2 rounded-lg bg-red-100 dark:bg-red-900/50">
                        <Database className="w-5 h-5 text-red-600" />
                      </div>
                      <div>
                        <h3 className="font-semibold text-red-900 dark:text-red-200">Data Pillar</h3>
                        <p className="text-sm text-red-600 dark:text-red-400">Classification, DLP, Encryption, Backup</p>
                      </div>
                      <div className="ml-auto">
                        {getStatusBadge(pillarScores.find(p => p.id === 'data')?.status || 'poor')}
                      </div>
                    </div>
                    <div className="space-y-4 ml-4 pl-4 border-l-2 border-red-200 dark:border-red-800">
                      {assessmentQuestions.filter(q => q.pillarId === 'data').map((q) => (
                        <AssessmentQuestionCard key={q.id} question={q} />
                      ))}
                    </div>
                  </section>

                  {/* Visibility & Analytics Section */}
                  <section>
                    <div className="flex items-center gap-3 mb-4 p-3 rounded-lg bg-indigo-50 dark:bg-indigo-900/20">
                      <div className="p-2 rounded-lg bg-indigo-100 dark:bg-indigo-900/50">
                        <BarChart3 className="w-5 h-5 text-indigo-600" />
                      </div>
                      <div>
                        <h3 className="font-semibold text-indigo-900 dark:text-indigo-200">Visibility & Analytics Pillar</h3>
                        <p className="text-sm text-indigo-600 dark:text-indigo-400">SIEM, UEBA, SOAR, Threat Intelligence</p>
                      </div>
                      <div className="ml-auto">
                        {getStatusBadge(pillarScores.find(p => p.id === 'visibility')?.status || 'poor')}
                      </div>
                    </div>
                    <div className="space-y-4 ml-4 pl-4 border-l-2 border-indigo-200 dark:border-indigo-800">
                      {assessmentQuestions.filter(q => q.pillarId === 'visibility').map((q) => (
                        <AssessmentQuestionCard key={q.id} question={q} />
                      ))}
                    </div>
                  </section>
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          {/* Controls Tab */}
          <TabsContent value="controls" className="space-y-6">
            {/* Filters */}
            <Card className="bg-white dark:bg-slate-800 shadow-sm border-0">
              <CardContent className="p-4">
                <div className="flex flex-wrap items-center gap-4">
                  <div className="flex items-center gap-2">
                    <Filter className="w-4 h-4 text-muted-foreground" />
                    <span className="text-sm font-medium">Filter by Pillar:</span>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <Button
                      variant={selectedPillar === 'all' ? 'default' : 'outline'}
                      size="sm"
                      onClick={() => setSelectedPillar('all')}
                      className={selectedPillar === 'all' ? 'bg-emerald-600 hover:bg-emerald-700' : ''}
                    >
                      All ({controlsMatrix.length})
                    </Button>
                    <Button
                      variant={selectedPillar === 'identity' ? 'default' : 'outline'}
                      size="sm"
                      onClick={() => setSelectedPillar('identity')}
                      className={selectedPillar === 'identity' ? 'bg-violet-600 hover:bg-violet-700' : ''}
                    >
                      <User className="w-3 h-3 mr-1" />
                      Identity ({controlsMatrix.filter(c => c.pillarId === 'identity').length})
                    </Button>
                    <Button
                      variant={selectedPillar === 'devices' ? 'default' : 'outline'}
                      size="sm"
                      onClick={() => setSelectedPillar('devices')}
                      className={selectedPillar === 'devices' ? 'bg-cyan-600 hover:bg-cyan-700' : ''}
                    >
                      <Smartphone className="w-3 h-3 mr-1" />
                      Devices ({controlsMatrix.filter(c => c.pillarId === 'devices').length})
                    </Button>
                    <Button
                      variant={selectedPillar === 'network' ? 'default' : 'outline'}
                      size="sm"
                      onClick={() => setSelectedPillar('network')}
                      className={selectedPillar === 'network' ? 'bg-amber-600 hover:bg-amber-700' : ''}
                    >
                      <Network className="w-3 h-3 mr-1" />
                      Network ({controlsMatrix.filter(c => c.pillarId === 'network').length})
                    </Button>
                    <Button
                      variant={selectedPillar === 'application' ? 'default' : 'outline'}
                      size="sm"
                      onClick={() => setSelectedPillar('application')}
                      className={selectedPillar === 'application' ? 'bg-green-600 hover:bg-green-700' : ''}
                    >
                      <AppWindow className="w-3 h-3 mr-1" />
                      Application ({controlsMatrix.filter(c => c.pillarId === 'application').length})
                    </Button>
                    <Button
                      variant={selectedPillar === 'data' ? 'default' : 'outline'}
                      size="sm"
                      onClick={() => setSelectedPillar('data')}
                      className={selectedPillar === 'data' ? 'bg-red-600 hover:bg-red-700' : ''}
                    >
                      <Database className="w-3 h-3 mr-1" />
                      Data ({controlsMatrix.filter(c => c.pillarId === 'data').length})
                    </Button>
                    <Button
                      variant={selectedPillar === 'visibility' ? 'default' : 'outline'}
                      size="sm"
                      onClick={() => setSelectedPillar('visibility')}
                      className={selectedPillar === 'visibility' ? 'bg-indigo-600 hover:bg-indigo-700' : ''}
                    >
                      <BarChart3 className="w-3 h-3 mr-1" />
                      Visibility ({controlsMatrix.filter(c => c.pillarId === 'visibility').length})
                    </Button>
                  </div>
                </div>
              </CardContent>
            </Card>

            {/* Controls Summary Stats */}
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
              <Card className="bg-white dark:bg-slate-800 shadow-sm border-0">
                <CardContent className="p-4 flex items-center gap-3">
                  <div className="p-2 rounded-lg bg-emerald-100 dark:bg-emerald-900/30">
                    <CheckCircle2 className="w-5 h-5 text-emerald-600" />
                  </div>
                  <div>
                    <p className="text-2xl font-bold text-emerald-600">{controlStats.passed}</p>
                    <p className="text-xs text-muted-foreground">Passed</p>
                  </div>
                </CardContent>
              </Card>
              <Card className="bg-white dark:bg-slate-800 shadow-sm border-0">
                <CardContent className="p-4 flex items-center gap-3">
                  <div className="p-2 rounded-lg bg-amber-100 dark:bg-amber-900/30">
                    <AlertTriangle className="w-5 h-5 text-amber-600" />
                  </div>
                  <div>
                    <p className="text-2xl font-bold text-amber-600">{controlStats.partial}</p>
                    <p className="text-xs text-muted-foreground">Partial</p>
                  </div>
                </CardContent>
              </Card>
              <Card className="bg-white dark:bg-slate-800 shadow-sm border-0">
                <CardContent className="p-4 flex items-center gap-3">
                  <div className="p-2 rounded-lg bg-red-100 dark:bg-red-900/30">
                    <XCircle className="w-5 h-5 text-red-600" />
                  </div>
                  <div>
                    <p className="text-2xl font-bold text-red-600">{controlStats.failed}</p>
                    <p className="text-xs text-muted-foreground">Failed</p>
                  </div>
                </CardContent>
              </Card>
              <Card className="bg-white dark:bg-slate-800 shadow-sm border-0">
                <CardContent className="p-4 flex items-center gap-3">
                  <div className="p-2 rounded-lg bg-blue-100 dark:bg-blue-900/30">
                    <Activity className="w-5 h-5 text-blue-600" />
                  </div>
                  <div>
                    <p className="text-2xl font-bold text-blue-600">{controlStats.total}</p>
                    <p className="text-xs text-muted-foreground">Total Controls</p>
                  </div>
                </CardContent>
              </Card>
            </div>

            {/* Controls Table */}
            <Card className="bg-white dark:bg-slate-800 shadow-sm border-0">
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-lg">
                  <Grid3x3 className="w-5 h-5 text-emerald-600" />
                  Controls Matrix ({filteredControls.length} controls)
                </CardTitle>
                <CardDescription>
                  Detailed control status with framework mappings (NIST, CISA, DoD)
                </CardDescription>
              </CardHeader>
              <CardContent>
                <div className="overflow-x-auto">
                  <Table>
                    <TableHeader>
                      <TableRow className="border-b border-gray-200 dark:border-slate-700">
                        <TableHead className="w-24">Control ID</TableHead>
                        <TableHead className="w-20">Status</TableHead>
                        <TableHead>Name</TableHead>
                        <TableHead>Description</TableHead>
                        <TableHead className="w-32">NIST</TableHead>
                        <TableHead className="w-32">CISA</TableHead>
                        <TableHead className="w-32">DoD</TableHead>
                        <TableHead className="w-28">Owner</TableHead>
                        <TableHead className="w-28">Last Assessed</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {filteredControls.map((control) => (
                        <TableRow key={control.id} className="hover:bg-gray-50 dark:hover:bg-slate-800/50">
                          <TableCell>
                            <code className="text-xs bg-gray-100 dark:bg-slate-700 px-2 py-1 rounded">
                              {control.id}
                            </code>
                          </TableCell>
                          <TableCell>{getStatusBadge(control.status)}</TableCell>
                          <TableCell className="font-medium">{control.name}</TableCell>
                          <TableCell className="max-w-xs truncate text-sm text-muted-foreground">
                            {control.description}
                          </TableCell>
                          <TableCell>
                            <code className="text-xs text-blue-600 dark:text-blue-400">
                              {control.nistMapping}
                            </code>
                          </TableCell>
                          <TableCell>
                            <code className="text-xs text-green-600 dark:text-green-400">
                              {control.cisaMapping}
                            </code>
                          </TableCell>
                          <TableCell>
                            <code className="text-xs text-orange-600 dark:text-orange-400">
                              {control.dodMapping}
                            </code>
                          </TableCell>
                          <TableCell className="text-sm">{control.owner}</TableCell>
                          <TableCell className="text-sm text-muted-foreground">
                            {control.lastAssessed}
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          {/* Roadmap Tab */}
          <TabsContent value="roadmap" className="space-y-6">
            {/* Timeline Header */}
            <Card className="bg-white dark:bg-slate-800 shadow-sm border-0">
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-xl">
                  <Map className="w-6 h-6 text-emerald-600" />
                  Zero Trust Implementation Roadmap
                </CardTitle>
                <CardDescription>
                  Phased approach to achieving Zero Trust maturity • Timeline: Q1 2025 - H1 2026
                </CardDescription>
              </CardHeader>
              <CardContent>
                {/* Progress Overview */}
                <div className="mb-8 p-4 rounded-lg bg-gradient-to-r from-emerald-50 to-teal-50 dark:from-emerald-900/20 dark:to-teal-900/20 border border-emerald-100 dark:border-emerald-800">
                  <div className="flex items-center justify-between mb-3">
                    <div className="flex items-center gap-2">
                      <Rocket className="w-5 h-5 text-emerald-600" />
                      <span className="font-semibold text-emerald-800 dark:text-emerald-200">Overall Roadmap Progress</span>
                    </div>
                    <span className="text-2xl font-bold text-emerald-600">0%</span>
                  </div>
                  <Progress value={0} className="h-3" />
                  <p className="mt-2 text-sm text-emerald-600 dark:text-emerald-400">
                    Implementation scheduled to begin Q1 2025. Current phase: Planning & Preparation.
                  </p>
                </div>

                {/* Phase Cards */}
                <div className="relative">
                  {/* Timeline Line */}
                  <div className="absolute left-8 top-0 bottom-0 w-0.5 bg-gradient-to-b from-emerald-500 via-amber-500 to-gray-300 hidden md:block" />
                  
                  <div className="space-y-6">
                    {roadmapItems.map((phase, index) => (
                      <div key={phase.phase} className="relative flex gap-6">
                        {/* Timeline Node */}
                        <div className="hidden md:flex flex-col items-center z-10">
                          <div className={`w-16 h-16 rounded-full flex items-center justify-center text-white font-bold text-lg shadow-lg ${
                            index === 0 ? 'bg-emerald-500' :
                            index === 1 ? 'bg-blue-500' :
                            index === 2 ? 'bg-amber-500' :
                            index === 3 ? 'bg-purple-500' :
                            'bg-gray-400'
                          }`}>
                            {phase.phase}
                          </div>
                        </div>

                        {/* Phase Content */}
                        <Card className={`flex-1 shadow-sm border-0 transition-all hover:shadow-md ${
                          index === 0 ? 'ring-2 ring-emerald-200 dark:ring-emerald-800' : ''
                        }`}>
                          <CardHeader className="pb-3">
                            <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
                              <div>
                                <CardTitle className="text-lg flex items-center gap-2">
                                  Phase {phase.phase}: {phase.title}
                                  {index === 0 && (
                                    <Badge className="bg-emerald-100 text-emerald-800 border-0">
                                      Next Up
                                    </Badge>
                                  )}
                                </CardTitle>
                                <CardDescription className="flex items-center gap-2 mt-1">
                                  <Calendar className="w-3 h-3" />
                                  {phase.duration}
                                </CardDescription>
                              </div>
                              <div className="flex items-center gap-3">
                                {getRoadmapStatusBadge(phase.status)}
                                <span className="text-sm font-medium text-muted-foreground">
                                  {phase.progress}% Complete
                                </span>
                              </div>
                            </div>
                          </CardHeader>
                          <CardContent>
                            <Progress value={phase.progress} className="h-2 mb-4" />
                            
                            {/* Affected Pillars */}
                            <div className="flex flex-wrap gap-2 mb-4">
                              {phase.pillars.map((pillar) => {
                                const pillarNames: Record<string, { name: string; icon: React.ReactNode }> = {
                                  identity: { name: 'Identity', icon: <User className="w-3 h-3" /> },
                                  devices: { name: 'Devices', icon: <Smartphone className="w-3 h-3" /> },
                                  network: { name: 'Network', icon: <Network className="w-3 h-3" /> },
                                  application: { name: 'Application', icon: <AppWindow className="w-3 h-3" /> },
                                  data: { name: 'Data', icon: <Database className="w-3 h-3" /> },
                                  visibility: { name: 'Visibility', icon: <BarChart3 className="w-3 h-3" /> },
                                  all: { name: 'All Pillars', icon: <Layers className="w-3 h-3" /> },
                                };
                                const p = pillarNames[pillar] || { name: pillar, icon: null };
                                return (
                                  <Badge key={pillar} variant="outline" className="gap-1">
                                    {p.icon}
                                    {p.name}
                                  </Badge>
                                );
                              })}
                            </div>

                            {/* Deliverables */}
                            <ul className="space-y-2">
                              {phase.items.map((item, idx) => (
                                <li key={idx} className="flex items-start gap-2 text-sm">
                                  <ChevronRight className="w-4 h-4 text-muted-foreground mt-0.5 flex-shrink-0" />
                                  <span>{item}</span>
                                </li>
                              ))}
                            </ul>
                          </CardContent>
                        </Card>
                      </div>
                    ))}
                  </div>
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          {/* Report Tab */}
          <TabsContent value="report" className="space-y-6">
            <Card className="bg-white dark:bg-slate-800 shadow-sm border-0">
              <CardHeader>
                <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
                  <div>
                    <CardTitle className="flex items-center gap-2 text-xl">
                      <FileText className="w-6 h-6 text-emerald-600" />
                      Executive Summary Report
                    </CardTitle>
                    <CardDescription className="mt-2">
                      Zero Trust Architecture Assessment • Generated: December 15, 2024
                    </CardDescription>
                  </div>
                  <div className="flex gap-2">
                    <Button variant="outline" size="sm" className="gap-2">
                      <Download className="w-4 h-4" />
                      Download PDF
                    </Button>
                    <Button variant="outline" size="sm" className="gap-2">
                      <Printer className="w-4 h-4" />
                      Print Report
                    </Button>
                  </div>
                </div>
              </CardHeader>
              <CardContent className="space-y-8">
                {/* Executive Overview */}
                <section className="p-6 rounded-xl bg-gradient-to-br from-slate-50 to-slate-100 dark:from-slate-800 dark:to-slate-900 border border-slate-200 dark:border-slate-700">
                  <h2 className="text-xl font-bold text-gray-900 dark:text-white mb-4 flex items-center gap-2">
                    <Building2 className="w-5 h-5 text-emerald-600" />
                    Executive Overview
                  </h2>
                  <div className="prose prose-slate dark:prose-invert max-w-none">
                    <p className="text-gray-700 dark:text-gray-300 leading-relaxed">
                      This report presents a comprehensive assessment of the organization's Zero Trust Architecture 
                      maturity based on the <strong>NIST SP 800-207</strong>, <strong>CISA Zero Trust Maturity Model v2</strong>, 
                      and <strong>DoD Zero Trust Reference Architecture v2</strong> frameworks. The assessment evaluates 
                      security controls across six fundamental pillars: Identity, Devices, Network, Application, Data, 
                      and Visibility & Analytics.
                    </p>
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mt-6">
                      <div className="p-4 rounded-lg bg-white dark:bg-slate-800 shadow-sm text-center">
                        <p className="text-3xl font-bold text-emerald-600">{overallScore}%</p>
                        <p className="text-sm text-muted-foreground">Overall Maturity Score</p>
                      </div>
                      <div className="p-4 rounded-lg bg-white dark:bg-slate-800 shadow-sm text-center">
                        <p className="text-3xl font-bold text-blue-600">{controlStats.passed}/{controlStats.total}</p>
                        <p className="text-sm text-muted-foreground">Controls Implemented</p>
                      </div>
                      <div className="p-4 rounded-lg bg-white dark:bg-slate-800 shadow-sm text-center">
                        <p className="text-3xl font-bold text-amber-600">{maturityLevel.label}</p>
                        <p className="text-sm text-muted-foreground">Current Maturity Level</p>
                      </div>
                    </div>
                  </div>
                </section>

                {/* Methodology */}
                <section>
                  <h2 className="text-xl font-bold text-gray-900 dark:text-white mb-4 flex items-center gap-2">
                    <Search className="w-5 h-5 text-emerald-600" />
                    Assessment Methodology
                  </h2>
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                    <Card className="shadow-sm border-0">
                      <CardContent className="p-4">
                        <div className="flex items-center gap-3 mb-3">
                          <div className="p-2 rounded-lg bg-blue-100 dark:bg-blue-900/30">
                            <ClipboardCheck className="w-5 h-5 text-blue-600" />
                          </div>
                          <h3 className="font-semibold">Questionnaire</h3>
                        </div>
                        <p className="text-sm text-muted-foreground">
                          14 weighted questions across 6 pillars assessing current state and capabilities.
                        </p>
                      </CardContent>
                    </Card>
                    <Card className="shadow-sm border-0">
                      <CardContent className="p-4">
                        <div className="flex items-center gap-3 mb-3">
                          <div className="p-2 rounded-lg bg-purple-100 dark:bg-purple-900/30">
                            <Grid3x3 className="w-5 h-5 text-purple-600" />
                          </div>
                          <h3 className="font-semibold">Control Mapping</h3>
                        </div>
                        <p className="text-sm text-muted-foreground">
                          30 security controls mapped to NIST, CISA, and DoD frameworks.
                        </p>
                      </CardContent>
                    </Card>
                    <Card className="shadow-sm border-0">
                      <CardContent className="p-4">
                        <div className="flex items-center gap-3 mb-3">
                          <div className="p-2 rounded-lg bg-amber-100 dark:bg-amber-900/30">
                            <LineChart className="w-5 h-5 text-amber-600" />
                          </div>
                          <h3 className="font-semibold">Scoring Model</h3>
                        </div>
                        <p className="text-sm text-muted-foreground">
                          Weighted scoring algorithm aligned with CISA maturity stages.
                        </p>
                      </CardContent>
                    </Card>
                  </div>
                </section>

                {/* Pillar-by-Pillar Analysis */}
                <section>
                  <h2 className="text-xl font-bold text-gray-900 dark:text-white mb-4 flex items-center gap-2">
                    <Layers className="w-5 h-5 text-emerald-600" />
                    Pillar-by-Pillar Analysis
                  </h2>
                  <div className="space-y-4">
                    {pillarScores.map((pillar) => (
                      <Card key={pillar.id} className="shadow-sm border-0 overflow-hidden">
                        <CardContent className="p-0">
                          <div className="flex flex-col md:flex-row">
                            {/* Pillar Header */}
                            <div 
                              className="md:w-48 p-4 flex items-center gap-3"
                              style={{ backgroundColor: `${pillar.color}10` }}
                            >
                              <div style={{ color: pillar.color }}>{pillar.icon}</div>
                              <div>
                                <h3 className="font-semibold text-gray-900 dark:text-white">{pillar.name}</h3>
                                <p className={`text-2xl font-bold ${getScoreColor(pillar.score)}`}>{pillar.score}%</p>
                              </div>
                            </div>
                            {/* Pillar Details */}
                            <div className="flex-1 p-4">
                              <div className="flex items-center gap-2 mb-3">
                                {getStatusBadge(pillar.status)}
                                <Progress value={pillar.score} className="flex-1 h-2" />
                              </div>
                              
                              {/* Pillar-specific findings */}
                              <div className="text-sm space-y-2">
                                {pillar.id === 'identity' && (
                                  <>
                                    <p><strong>Strengths:</strong> MFA fully enforced, SSO operational across major applications.</p>
                                    <p><strong>Gaps:</strong> PAM deployment incomplete - privileged account management needs expansion.</p>
                                    <p><strong>Priority:</strong> Complete PAM implementation for all admin accounts.</p>
                                  </>
                                )}
                                {pillar.id === 'devices' && (
                                  <>
                                    <p><strong>Strengths:</strong> EDR coverage excellent (98%), MDM enrollment strong (95%).</p>
                                    <p><strong>Gaps:</strong> Disk encryption incomplete on macOS devices.</p>
                                    <p><strong>Priority:</strong> Complete FileVault deployment on all Macs.</p>
                                  </>
                                )}
                                {pillar.id === 'network' && (
                                  <>
                                    <p><strong>Strengths:</strong> ZTNA successfully replacing VPN, mTLS enforced in K8s.</p>
                                    <p><strong>Gaps:</strong> Micro-segmentation limited to data center, NDR not deployed.</p>
                                    <p><strong>Priority:</strong> Deploy NDR and extend segmentation to cloud.</p>
                                  </>
                                )}
                                {pillar.id === 'application' && (
                                  <>
                                    <p><strong>Strengths:</strong> DevSecOps mature, container scanning in CI/CD, WAF deployed.</p>
                                    <p><strong>Gaps:</strong> API gateway only covers public APIs.</p>
                                    <p><strong>Priority:</strong> Extend API security to internal APIs.</p>
                                  </>
                                )}
                                {pillar.id === 'data' && (
                                  <>
                                    <p><strong>Strengths:</strong> DLP deployed, database encryption (TDE/SSE), secure backups.</p>
                                    <p><strong>Gaps:</strong> Classification limited to Office docs, RBAC instead of ABAC.</p>
                                    <p><strong>Priority:</strong> Implement ABAC for sensitive data access.</p>
                                  </>
                                )}
                                {pillar.id === 'visibility' && (
                                  <>
                                    <p><strong>Strengths:</strong> SIEM comprehensive (Splunk ES), TI integration active.</p>
                                    <p><strong>Gaps:</strong> UEBA not implemented, SOAR limited to Tier 1.</p>
                                    <p><strong>Priority:</strong> Deploy UEBA platform urgently.</p>
                                  </>
                                )}
                              </div>
                            </div>
                          </div>
                        </CardContent>
                      </Card>
                    ))}
                  </div>
                </section>

                {/* Risk Summary */}
                <section>
                  <h2 className="text-xl font-bold text-gray-900 dark:text-white mb-4 flex items-center gap-2">
                    <AlertCircle className="w-5 h-5 text-red-600" />
                    Critical Risk Summary
                  </h2>
                  <div className="overflow-x-auto">
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>Risk</TableHead>
                          <TableHead>Pillar</TableHead>
                          <TableHead>Impact</TableHead>
                          <TableHead>Likelihood</TableHead>
                          <TableHead>Mitigation</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        <TableRow>
                          <TableCell className="font-medium">No behavioral anomaly detection</TableCell>
                          <TableCell><Badge variant="outline"><BarChart3 className="w-3 h-3 mr-1" />Visibility</Badge></TableCell>
                          <TableCell><Badge className="bg-red-100 text-red-800">High</Badge></TableCell>
                          <TableCell><Badge className="bg-amber-100 text-amber-800">Medium</Badge></TableCell>
                          <TableCell className="text-sm">Deploy UEBA in Q1 2025</TableCell>
                        </TableRow>
                        <TableRow>
                          <TableCell className="font-medium">Limited network traffic visibility</TableCell>
                          <TableCell><Badge variant="outline"><Network className="w-3 h-3 mr-1" />Network</Badge></TableCell>
                          <TableCell><Badge className="bg-red-100 text-red-800">High</Badge></TableCell>
                          <TableCell><Badge className="bg-amber-100 text-amber-800">Medium</Badge></TableCell>
                          <TableCell className="text-sm">Deploy NDR in Q2 2025</TableCell>
                        </TableRow>
                        <TableRow>
                          <TableCell className="font-medium">Incomplete device encryption</TableCell>
                          <TableCell><Badge variant="outline"><Smartphone className="w-3 h-3 mr-1" />Devices</Badge></TableCell>
                          <TableCell><Badge className="bg-amber-100 text-amber-800">Medium</Badge></TableCell>
                          <TableCell><Badge className="bg-red-100 text-red-800">High</Badge></TableCell>
                          <TableCell className="text-sm">Complete by end of Q1 2025</TableCell>
                        </TableRow>
                        <TableRow>
                          <TableCell className="font-medium">Privileged access not fully controlled</TableCell>
                          <TableCell><Badge variant="outline"><User className="w-3 h-3 mr-1" />Identity</Badge></TableCell>
                          <TableCell><Badge className="bg-red-100 text-red-800">High</Badge></TableCell>
                          <TableCell><Badge className="bg-amber-100 text-amber-800">Medium</Badge></TableCell>
                          <TableCell className="text-sm">Complete PAM deployment Q1 2025</TableCell>
                        </TableRow>
                      </TableBody>
                    </Table>
                  </div>
                </section>

                {/* Recommendations */}
                <section className="p-6 rounded-xl bg-gradient-to-br from-emerald-50 to-teal-50 dark:from-emerald-900/20 dark:to-teal-900/20 border border-emerald-200 dark:border-emerald-800">
                  <h2 className="text-xl font-bold text-emerald-900 dark:text-emerald-200 mb-4 flex items-center gap-2">
                    <Lightbulb className="w-5 h-5" />
                    Strategic Recommendations
                  </h2>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div className="p-4 rounded-lg bg-white dark:bg-slate-800 shadow-sm">
                      <div className="flex items-center gap-2 mb-2">
                        <Flag className="w-4 h-4 text-red-500" />
                        <h3 className="font-semibold">Immediate (0-90 days)</h3>
                      </div>
                      <ul className="text-sm space-y-1 text-gray-600 dark:text-gray-400">
                        <li>• Prioritize UEBA vendor selection and procurement</li>
                        <li>• Complete macOS disk encryption rollout</li>
                        <li>• Expand PAM scope to cover all privileged accounts</li>
                      </ul>
                    </div>
                    <div className="p-4 rounded-lg bg-white dark:bg-slate-800 shadow-sm">
                      <div className="flex items-center gap-2 mb-2">
                        <Target className="w-4 h-4 text-amber-500" />
                        <h3 className="font-semibold">Short-term (90-180 days)</h3>
                      </div>
                      <ul className="text-sm space-y-1 text-gray-600 dark:text-gray-400">
                        <li>• Deploy NDR for encrypted traffic analysis</li>
                        <li>• Implement ABAC for critical data repositories</li>
                        <li>• Extend micro-segmentation to AWS/Azure VPCs</li>
                      </ul>
                    </div>
                    <div className="p-4 rounded-lg bg-white dark:bg-slate-800 shadow-sm">
                      <div className="flex items-center gap-2 mb-2">
                        <TrendingUp className="w-4 h-4 text-blue-500" />
                        <h3 className="font-semibold">Medium-term (180-365 days)</h3>
                      </div>
                      <ul className="text-sm space-y-1 text-gray-600 dark:text-gray-400">
                        <li>• Achieve full ZTNA migration (retire VPN)</li>
                        <li>• Expand SOAR playbook library to Tier 2/3</li>
                        <li>• Implement continuous adaptive risk scoring</li>
                      </ul>
                    </div>
                    <div className="p-4 rounded-lg bg-white dark:bg-slate-800 shadow-sm">
                      <div className="flex items-center gap-2 mb-2">
                        <Rocket className="w-4 h-4 text-emerald-500" />
                        <h3 className="font-semibold">Long-term (12-18 months)</h3>
                      </div>
                      <ul className="text-sm space-y-1 text-gray-600 dark:text-gray-400">
                        <li>• Achieve Level 4+ maturity across all pillars</li>
                        <li>• Implement AI-driven threat detection</li>
                        <li>• Extend Zero Trust to supply chain partners</li>
                      </ul>
                    </div>
                  </div>
                </section>

                {/* Conclusion */}
                <section className="text-center py-6">
                  <div className="inline-flex items-center justify-center w-16 h-16 rounded-full bg-emerald-100 dark:bg-emerald-900/30 mb-4">
                    <ShieldCheck className="w-8 h-8 text-emerald-600" />
                  </div>
                  <h2 className="text-xl font-bold text-gray-900 dark:text-white mb-2">Assessment Complete</h2>
                  <p className="text-muted-foreground max-w-2xl mx-auto">
                    The organization demonstrates a solid foundation for Zero Trust adoption with particular strength 
                    in identity management and endpoint security. Focus areas should include visibility/analytics 
                    capabilities and completing partial implementations across multiple pillars.
                  </p>
                  <div className="flex justify-center gap-4 mt-6">
                    <Button className="gap-2 bg-emerald-600 hover:bg-emerald-700">
                      <Download className="w-4 h-4" />
                      Download Full Report
                    </Button>
                    <Button variant="outline" className="gap-2" onClick={() => setActiveTab('roadmap')}>
                      <Map className="w-4 h-4" />
                      View Implementation Plan
                    </Button>
                  </div>
                </section>
              </CardContent>
            </Card>
          </TabsContent>
        </Tabs>
      </div>

      {/* Footer */}
      <footer className="max-w-7xl mx-auto mt-12 pt-6 border-t border-gray-200 dark:border-slate-700">
        <div className="flex flex-col md:flex-row items-center justify-between gap-4 text-sm text-muted-foreground">
          <div className="flex items-center gap-2">
            <Shield className="w-4 h-4" />
            <span>SECURITI Zero Trust Architecture Validator</span>
          </div>
          <div className="flex items-center gap-4">
            <span>Framework: NIST SP 800-207 • CISA ZTM v2 • DoD ZTRA</span>
            <span>•</span>
            <span>v2.1.0</span>
          </div>
        </div>
      </footer>
    </div>
  );
}

// Sub-components
function AssessmentQuestionCard({ question }: { question: AssessmentQuestion }) {
  const getAnswerBadge = (answer: AssessmentQuestion['answer']) => {
    switch (answer) {
      case 'yes':
        return (
          <Badge className="bg-emerald-100 text-emerald-800 border-0 gap-1">
            <CheckCircle2 className="w-3 h-3" />
            Yes - Implemented
          </Badge>
        );
      case 'no':
        return (
          <Badge className="bg-red-100 text-red-800 border-0 gap-1">
            <XCircle className="w-3 h-3" />
            No - Not Implemented
          </Badge>
        );
      case 'partial':
        return (
          <Badge className="bg-amber-100 text-amber-800 border-0 gap-1">
            <AlertTriangle className="w-3 h-3" />
            Partial - In Progress
          </Badge>
        );
      default:
        return (
          <Badge variant="outline" className="gap-1">
            <HelpCircle className="w-3 h-3" />
            Not Answered
          </Badge>
        );
    }
  };

  return (
    <div className="p-4 rounded-lg bg-white dark:bg-slate-800 shadow-sm border border-gray-100 dark:border-slate-700">
      <div className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-3">
        <div className="flex-1">
          <div className="flex items-center gap-2 mb-1">
            <span className="text-xs font-mono text-muted-foreground bg-gray-100 dark:bg-slate-700 px-2 py-0.5 rounded">
              {question.id.toUpperCase()}
            </span>
            <span className="text-xs text-muted-foreground">
              Weight: {question.weight}%
            </span>
          </div>
          <h4 className="font-medium text-gray-900 dark:text-white mb-1">{question.question}</h4>
          <p className="text-sm text-muted-foreground">{question.description}</p>
        </div>
        <div className="flex-shrink-0">
          {getAnswerBadge(question.answer)}
        </div>
      </div>
    </div>
  );
}

// Icon Components (for cleaner imports)
function LayoutDashboard(props: React.SVGProps<SVGSVGElement>) {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}>
      <rect width="7" height="9" x="3" y="3" rx="1"/>
      <rect width="7" height="5" x="14" y="3" rx="1"/>
      <rect width="7" height="9" x="14" y="12" rx="1"/>
      <rect width="7" height="5" x="3" y="16" rx="1"/>
    </svg>
  );
}

function ClipboardCheck(props: React.SVGProps<SVGSVGElement>) {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}>
      <rect width="8" height="4" x="8" y="2" rx="1" ry="1"/>
      <path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"/>
      <path d="m9 14 2 2 4-4"/>
    </svg>
  );
}

function Grid3x3(props: React.SVGProps<SVGSVGElement>) {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}>
      <rect width="7" height="7" x="3" y="3" rx="1"/>
      <rect width="7" height="7" x="14" y="3" rx="1"/>
      <rect width="7" height="7" x="14" y="14" rx="1"/>
      <rect width="7" height="7" x="3" y="14" rx="1"/>
    </svg>
  );
}

function Map(props: React.SVGProps<SVGSVGElement>) {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}>
      <path d="M14.5 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7.5L14.5 2z"/>
      <polyline points="14 2 14 8 20 8"/>
      <path d="m9 15 2 2 4-4"/>
    </svg>
  );
}

function BookOpen(props: React.SVGProps<SVGSVGElement>) {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}>
      <path d="M2 3h6a4 4 0 0 1 4 4v14a3 3 0 0 0-3-3H2z"/>
      <path d="M22 3h-6a4 4 0 0 0-4 4v14a3 3 0 0 1 3-3h7z"/>
    </svg>
  );
}

function Lightbulb(props: React.SVGProps<SVGSVGElement>) {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}>
      <path d="M15 14c.2-1 .7-1.7 1.5-2.5 1-.9 1.5-2.2 1.5-3.5A6 6 0 0 0 6 8c0 1 .2 2.2 1.5 3.5.7.7 1.3 1.5 1.5 2.5"/>
      <path d="M9 18h6"/>
      <path d="M10 22h4"/>
    </svg>
  );
}
