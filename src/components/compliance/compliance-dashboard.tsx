'use client';

/**
 * Compliance Dashboard & Scoring System
 * 
 * A unified compliance management system supporting:
 * - PCI DSS v4.0 (12 requirements)
 * - SOC 2 Type II (Trust Service Criteria)
 * - HIPAA Security Rule
 * - ISO 27001:2022
 * - GDPR (key articles)
 * - NIST Cybersecurity Framework (CSF)
 * 
 * Features:
 * - Multi-framework scorecards with compliance percentages
 * - Control-level pass/fail/partial status tracking
 * - Evidence management and linking
 * - Gap analysis and remediation roadmap
 * - Audit readiness checklist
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
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { Checkbox } from '@/components/ui/checkbox';
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from '@/components/ui/tooltip';
import {
  Scale,
  ClipboardCheck,
  ShieldCheck,
  FileCheck,
  Award,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Clock,
  TrendingUp,
  TrendingDown,
  Minus,
  Upload,
  Download,
  Search,
  Filter,
  RefreshCw,
  FileText,
  FolderOpen,
  BarChart3,
  Target,
  Zap,
  Calendar,
  Users,
  Lock,
  Eye,
  ChevronRight,
  ChevronDown,
  ExternalLink,
  Link2,
  Archive,
  AlertCircle,
  Info,
  Star,
  Activity,
  PieChart,
  ListChecks,
  Route,
  ClipboardList,
} from 'lucide-react';

// ============================================================================
// Types & Interfaces
// ============================================================================

export type ComplianceStatus = 'compliant' | 'partial' | 'non-compliant' | 'not-assessed' | 'not-applicable';

export interface FrameworkControl {
  id: string;
  code: string;
  name: string;
  description: string;
  category: string;
  status: ComplianceStatus;
  score: number;
  evidenceCount: number;
  lastAssessed?: string;
  riskLevel: 'critical' | 'high' | 'medium' | 'low';
  requirements?: string[];
}

export interface Framework {
  id: string;
  name: string;
  version: string;
  description: string;
  icon: string;
  category: string;
  totalControls: number;
  compliantControls: number;
  partialControls: number;
  nonCompliantControls: number;
  overallScore: number;
  lastUpdated: string;
  nextAuditDate?: string;
  controls: FrameworkControl[];
}

export interface EvidenceItem {
  id: string;
  title: string;
  description: string;
  controlIds: string[];
  frameworkId: string;
  type: 'document' | 'screenshot' | 'scan-result' | 'policy' | 'configuration' | 'other';
  fileName?: string;
  fileSize?: number;
  uploadedBy: string;
  uploadedAt: string;
  expiresAt?: string;
  status: 'valid' | 'expiring' | 'expired' | 'pending-review';
  linkedScans?: string[];
}

export interface GapItem {
  id: string;
  frameworkId: string;
  controlId: string;
  controlName: string;
  currentStatus: ComplianceStatus;
  targetStatus: ComplianceStatus;
  gapDescription: string;
  remediationSteps: string[];
  effortEstimate: 'low' | 'medium' | 'high' | 'very-high';
  priority: number;
  owner?: string;
  dueDate?: string;
}

export interface ScoreHistory {
  date: string;
  frameworkId: string;
  score: number;
  compliant: number;
  partial: number;
  nonCompliant: number;
}

export interface AuditChecklistItem {
  id: string;
  frameworkId: string;
  category: string;
  item: string;
  completed: boolean;
  notes?: string;
  completedAt?: string;
  completedBy?: string;
}

// ============================================================================
// Constants & Mock Data
// ============================================================================

const STATUS_COLORS: Record<ComplianceStatus, string> = {
  compliant: 'bg-emerald-500',
  partial: 'bg-amber-500',
  'non-compliant': 'bg-red-500',
  'not-assessed': 'bg-gray-400',
  'not-applicable': 'bg-slate-400',
};

const STATUS_BADGE_VARIANTS: Record<ComplianceStatus, 'default' | 'secondary' | 'destructive' | 'outline'> = {
  compliant: 'default',
  partial: 'secondary',
  'non-compliant': 'destructive',
  'not-assessed': 'outline',
  'not-applicable': 'outline',
};

const RISK_COLORS = {
  critical: 'text-red-600 bg-red-50 border-red-200',
  high: 'text-orange-600 bg-orange-50 border-orange-200',
  medium: 'text-amber-600 bg-amber-50 border-amber-200',
  low: 'text-green-600 bg-green-50 border-green-200',
};

const EFFORT_COLORS = {
  low: 'text-green-700 bg-green-100',
  medium: 'text-yellow-700 bg-yellow-100',
  high: 'text-orange-700 bg-orange-100',
  'very-high': 'text-red-700 bg-red-100',
};

// PCI DSS v4.0 Controls
const pciDssControls: FrameworkControl[] = [
  { id: 'pci-1', code: '1.1', name: 'Firewall Configuration', description: 'Review firewall rules every 6 months', category: 'Network Security', status: 'compliant', score: 95, evidenceCount: 3, lastAssessed: '2024-12-15', riskLevel: 'critical', requirements: ['Firewall rules review', 'Change documentation'] },
  { id: 'pci-2', code: '2.1', name: 'Default Vendor Passwords', description: 'Remove default passwords before deployment', category: 'Configuration', status: 'compliant', score: 100, evidenceCount: 2, lastAssessed: '2024-11-20', riskLevel: 'critical' },
  { id: 'pci-3', code: '3.1', name: 'Stored Cardholder Data', description: 'Minimize storage of cardholder data', category: 'Data Protection', status: 'partial', score: 70, evidenceCount: 1, lastAssessed: '2024-10-05', riskLevel: 'high' },
  { id: 'pci-4', code: '4.1', name: 'Encryption in Transit', description: 'Use strong cryptography for transmission', category: 'Encryption', status: 'compliant', score: 98, evidenceCount: 4, lastAssessed: '2024-12-01', riskLevel: 'critical' },
  { id: 'pci-5', code: '5.1', name: 'Anti-Virus Software', description: 'Deploy anti-virus on all systems', category: 'Malware Protection', status: 'compliant', score: 90, evidenceCount: 3, lastAssessed: '2024-12-10', riskLevel: 'high' },
  { id: 'pci-6', code: '6.1', name: 'Secure Development', description: 'Follow secure coding practices', category: 'Development', status: 'partial', score: 65, evidenceCount: 1, lastAssessed: '2024-09-15', riskLevel: 'high' },
  { id: 'pci-7', code: '7.1', name: 'Access Control', description: 'Restrict access by need-to-know', category: 'Access Control', status: 'compliant', score: 88, evidenceCount: 3, lastAssessed: '2024-11-30', riskLevel: 'high' },
  { id: 'pci-8', code: '8.1', name: 'User Identification', description: 'Unique user IDs for all users', category: 'Identity Management', status: 'compliant', score: 95, evidenceCount: 2, lastAssessed: '2024-12-05', riskLevel: 'critical' },
  { id: 'pci-9', code: '9.1', name: 'Physical Access', description: 'Control physical access to systems', category: 'Physical Security', status: 'compliant', score: 92, evidenceCount: 2, lastAssessed: '2024-10-20', riskLevel: 'medium' },
  { id: 'pci-10', code: '10.1', name: 'Logging & Monitoring', description: 'Track and monitor all access', category: 'Monitoring', status: 'partial', score: 72, evidenceCount: 2, lastAssessed: '2024-11-10', riskLevel: 'high' },
  { id: 'pci-11', code: '11.1', name: 'Vulnerability Scanning', description: 'Run quarterly internal/external scans', category: 'Testing', status: 'compliant', score: 85, evidenceCount: 4, lastAssessed: '2024-12-18', riskLevel: 'high' },
  { id: 'pci-12', code: '12.1', name: 'Security Policy', description: 'Maintain security policy documentation', category: 'Governance', status: 'compliant', score: 90, evidenceCount: 3, lastAssessed: '2024-11-25', riskLevel: 'medium' },
];

// SOC 2 Type II Controls
const soc2Controls: FrameworkControl[] = [
  { id: 'soc2-cc6', code: 'CC6.1', name: 'Logical & Physical Access', description: 'Implement access controls', category: 'Common Criteria', status: 'compliant', score: 88, evidenceCount: 4, lastAssessed: '2024-12-10', riskLevel: 'critical' },
  { id: 'soc2-cc7', code: 'CC7.1', name: 'System Operation Monitoring', description: 'Monitor system operations', category: 'Common Criteria', status: 'compliant', score: 82, evidenceCount: 3, lastAssessed: '2024-12-08', riskLevel: 'high' },
  { id: 'soc2-cc8', code: 'CC8.1', name: 'Incident Management', description: 'Handle security incidents', category: 'Common Criteria', status: 'partial', score: 68, evidenceCount: 2, lastAssessed: '2024-10-22', riskLevel: 'high' },
  { id: 'soc2-a1', code: 'A1.1', name: 'Control Environment', description: 'Demonstrate commitment to integrity', category: 'Trust Services', status: 'compliant', score: 90, evidenceCount: 3, lastAssessed: '2024-11-15', riskLevel: 'medium' },
  { id: 'soc2-c1', code: 'C1.1', name: 'Communication of Criteria', description: 'Communicate responsibilities', category: 'Trust Services', status: 'compliant', score: 85, evidenceCount: 2, lastAssessed: '2024-11-28', riskLevel: 'medium' },
  { id: 'soc2-c2', code: 'C2.1', name: 'Risk Assessment', description: 'Identify and assess risks', category: 'Trust Services', status: 'compliant', score: 78, evidenceCount: 3, lastAssessed: '2024-12-02', riskLevel: 'high' },
];

// HIPAA Security Rule Controls
const hipaaControls: FrameworkControl[] = [
  { id: 'hipaa-164.308', code: '164.308(a)', name: 'Security Management Process', description: 'Implement policies to prevent/detect violations', category: 'Administrative', status: 'compliant', score: 85, evidenceCount: 4, lastAssessed: '2024-11-20', riskLevel: 'high' },
  { id: 'hipaa-164.308b', code: '164.308(b)', name: 'Workforce Security', description: 'Authorize and supervise workforce', category: 'Administrative', status: 'compliant', score: 90, evidenceCount: 3, lastAssessed: '2024-12-01', riskLevel: 'high' },
  { id: 'hipaa-164.310', code: '164.310(a)', name: 'Facility Access Controls', description: 'Implement facility access controls', category: 'Physical', status: 'compliant', score: 88, evidenceCount: 2, lastAssessed: '2024-10-15', riskLevel: 'medium' },
  { id: 'hipaa-164.312a', code: '164.312(a)(1)', name: 'Access Control', description: 'Technical access controls for ePHI', category: 'Technical', status: 'partial', score: 72, evidenceCount: 2, lastAssessed: '2024-09-30', riskLevel: 'critical' },
  { id: 'hipaa-164.312c', code: '164.312(c)(1)', name: 'Encryption', description: 'Implement encryption mechanisms', category: 'Technical', status: 'compliant', score: 95, evidenceCount: 3, lastAssessed: '2024-12-12', riskLevel: 'critical' },
  { id: 'hipaa-164.312d', code: '164.312(d)', name: 'Audit Controls', description: 'Implement hardware/software audit trails', category: 'Technical', status: 'partial', score: 68, evidenceCount: 1, lastAssessed: '2024-10-25', riskLevel: 'high' },
];

// ISO 27001:2022 Controls (Annex A)
const isoControls: FrameworkControl[] = [
  { id: 'iso-5', code: 'A.5.1', name: 'Information Security Policies', description: 'Policies must be defined and reviewed', category: 'Organizational', status: 'compliant', score: 90, evidenceCount: 3, lastAssessed: '2024-11-15', riskLevel: 'medium' },
  { id: 'iso-6', code: 'A.6.1', name: 'Organization Roles', description: 'Define ISMS roles and responsibilities', category: 'Organizational', status: 'compliant', score: 88, evidenceCount: 2, lastAssessed: '2024-11-28', riskLevel: 'medium' },
  { id: 'iso-7', code: 'A.7.1', name: 'Screening', description: 'Background verification for personnel', category: 'Human Resource', status: 'compliant', score: 82, evidenceCount: 2, lastAssessed: '2024-10-10', riskLevel: 'medium' },
  { id: 'iso-8', code: 'A.8.1', name: 'Asset Inventory', description: 'Maintain inventory of information assets', category: 'Physical', status: 'compliant', score: 78, evidenceCount: 3, lastAssessed: '2024-12-05', riskLevel: 'high' },
  { id: 'iso-8-8', code: 'A.8.8', name: 'Media Handling', description: 'Manage transfer and disposal of media', category: 'Physical', status: 'partial', score: 65, evidenceCount: 1, lastAssessed: '2024-09-20', riskLevel: 'medium' },
  { id: 'iso-9', code: 'A.9.1', name: 'Access Control Policy', description: 'Business requirement for access control', category: 'Technological', status: 'compliant', score: 85, evidenceCount: 4, lastAssessed: '2024-12-08', riskLevel: 'critical' },
  { id: 'iso-9-4', code: 'A.9.4', name: 'Access to Source Code', description: 'Restrict read/write access to source code', category: 'Technological', status: 'compliant', score: 92, evidenceCount: 2, lastAssessed: '2024-11-30', riskLevel: 'high' },
  { id: 'iso-10', code: 'A.10.1', name: 'Cryptographic Controls', description: 'Use cryptography per policy', category: 'Technological', status: 'compliant', score: 95, evidenceCount: 3, lastAssessed: '2024-12-14', riskLevel: 'critical' },
];

// GDPR Key Articles
const gdprControls: FrameworkControl[] = [
  { id: 'gdpr-5', code: 'Art. 5', name: 'Data Processing Principles', description: 'Lawfulness, fairness, transparency', category: 'Principles', status: 'compliant', score: 88, evidenceCount: 4, lastAssessed: '2024-11-20', riskLevel: 'critical' },
  { id: 'gdpr-7', code: 'Art. 7', name: 'Lawful Basis for Processing', description: 'Establish lawful basis for processing', category: 'Legal Basis', status: 'compliant', score: 90, evidenceCount: 3, lastAssessed: '2024-12-01', riskLevel: 'critical' },
  { id: 'gdpr-13', code: 'Art. 13', name: 'Information Provision', description: 'Provide data subjects with information', category: 'Rights', status: 'partial', score: 72, evidenceCount: 2, lastAssessed: '2024-10-15', riskLevel: 'high' },
  { id: 'gdpr-17', code: 'Art. 17', name: 'Right to Erasure', description: 'Enable data deletion requests', category: 'Rights', status: 'compliant', score: 80, evidenceCount: 2, lastAssessed: '2024-11-10', riskLevel: 'high' },
  { id: 'gdpr-25', code: 'Art. 25', name: 'Privacy by Design', description: 'Implement data protection by design', category: 'Implementation', status: 'partial', score: 62, evidenceCount: 1, lastAssessed: '2024-09-28', riskLevel: 'high' },
  { id: 'gdpr-32', code: 'Art. 32', name: 'Security of Processing', description: 'Implement appropriate technical measures', category: 'Security', status: 'compliant', score: 85, evidenceCount: 4, lastAssessed: '2024-12-10', riskLevel: 'critical' },
  { id: 'gdpr-33', code: 'Art. 33', name: 'Breach Notification', description: 'Notify supervisory authority within 72h', category: 'Breach', status: 'compliant', score: 75, evidenceCount: 2, lastAssessed: '2024-11-05', riskLevel: 'critical' },
];

// NIST CSF Controls
const nistControls: FrameworkControl[] = [
  { id: 'nist-id-am', code: 'ID.AM-1', name: 'Asset Inventory', description: 'Maintain inventory of physical and logical assets', category: 'Identify', status: 'compliant', score: 82, evidenceCount: 3, lastAssessed: '2024-12-05', riskLevel: 'high' },
  { id: 'nist-id-gv', code: 'ID.GV-1', name: 'Governance Policies', description: 'Governance policies are established', category: 'Identify', status: 'compliant', score: 88, evidenceCount: 2, lastAssessed: '2024-11-20', riskLevel: 'medium' },
  { id: 'nist-pr-ac', code: 'PR.AC-1', name: 'Access Control Policies', description: 'Identity management and access control', category: 'Protect', status: 'compliant', score: 85, evidenceCount: 4, lastAssessed: '2024-12-08', riskLevel: 'critical' },
  { id: 'nist-pr-ds', code: 'PR.DS-1', name: 'Data-at-Rest Protection', description: 'Data-at-rest is protected', category: 'Protect', status: 'compliant', score: 92, evidenceCount: 3, lastAssessed: '2024-12-12', riskLevel: 'critical' },
  { id: 'nist-de-cm', code: 'DE.CM-1', name: 'Network Monitoring', description: 'Monitor network for anomalies', category: 'Detect', status: 'partial', score: 70, evidenceCount: 2, lastAssessed: '2024-10-30', riskLevel: 'high' },
  { id: 'nist-de-ae', code: 'DE.AE-1', name: 'Event Analysis', description: 'Analyze events for potential incidents', category: 'Detect', status: 'partial', score: 65, evidenceCount: 1, lastAssessed: '2024-09-25', riskLevel: 'high' },
  { id: 'nist-rs-an', code: 'RS.AN-1', name: 'Notification', description: 'Notify stakeholders during incidents', category: 'Respond', status: 'compliant', score: 78, evidenceCount: 2, lastAssessed: '2024-11-15', riskLevel: 'high' },
  { id: 'nist-rp-im', code: 'RP.IM-1', name: 'Recovery Plan', description: 'Execute recovery procedures', category: 'Recover', status: 'compliant', score: 80, evidenceCount: 3, lastAssessed: '2024-11-28', riskLevel: 'high' },
];

// Complete Framework Data
const frameworksData: Framework[] = [
  {
    id: 'pci-dss',
    name: 'PCI DSS',
    version: 'v4.0',
    description: 'Payment Card Industry Data Security Standard',
    icon: '💳',
    category: 'Payment Security',
    totalControls: 12,
    compliantControls: 9,
    partialControls: 3,
    nonCompliantControls: 0,
    overallScore: 87,
    lastUpdated: '2024-12-18',
    nextAuditDate: '2025-03-15',
    controls: pciDssControls,
  },
  {
    id: 'soc2',
    name: 'SOC 2 Type II',
    version: '2022',
    description: 'Service Organization Control Trust Service Criteria',
    icon: '🏢',
    category: 'Service Organizations',
    totalControls: 6,
    compliantControls: 5,
    partialControls: 1,
    nonCompliantControls: 0,
    overallScore: 83,
    lastUpdated: '2024-12-10',
    nextAuditDate: '2025-06-01',
    controls: soc2Controls,
  },
  {
    id: 'hipaa',
    name: 'HIPAA',
    version: 'Security Rule',
    description: 'Health Insurance Portability and Accountability Act',
    icon: '🏥',
    category: 'Healthcare',
    totalControls: 6,
    compliantControls: 4,
    partialControls: 2,
    nonCompliantControls: 0,
    overallScore: 83,
    lastUpdated: '2024-12-12',
    nextAuditDate: '2025-04-20',
    controls: hipaaControls,
  },
  {
    id: 'iso27001',
    name: 'ISO 27001',
    version: '2022',
    description: 'Information Security Management Systems',
    icon: '🔐',
    category: 'International Standard',
    totalControls: 8,
    compliantControls: 7,
    partialControls: 1,
    nonCompliantControls: 0,
    overallScore: 86,
    lastUpdated: '2024-12-14',
    nextAuditDate: '2025-07-10',
    controls: isoControls,
  },
  {
    id: 'gdpr',
    name: 'GDPR',
    version: 'EU 2016/679',
    description: 'General Data Protection Regulation',
    icon: '🇪🇺',
    category: 'Data Privacy',
    totalControls: 7,
    compliantControls: 5,
    partialControls: 2,
    nonCompliantControls: 0,
    overallScore: 79,
    lastUpdated: '2024-12-10',
    nextAuditDate: '2025-05-25',
    controls: gdprControls,
  },
  {
    id: 'nist-csf',
    name: 'NIST CSF',
    version: '2.0',
    description: 'Cybersecurity Framework',
    icon: '🛡️',
    category: 'Risk Management',
    totalControls: 8,
    compliantControls: 6,
    partialControls: 2,
    nonCompliantControls: 0,
    overallScore: 80,
    lastUpdated: '2024-12-08',
    nextAuditDate: '2025-02-28',
    controls: nistControls,
  },
];

// Mock Evidence Data
const mockEvidence: EvidenceItem[] = [
  { id: 'ev-1', title: 'Firewall Rules Review Q4 2024', description: 'Quarterly firewall rules review and cleanup', controlIds: ['pci-1'], frameworkId: 'pci-dss', type: 'document', fileName: 'firewall-review-q4.pdf', fileSize: 2450000, uploadedBy: 'Security Team', uploadedAt: '2024-12-15T10:30:00Z', expiresAt: '2025-06-15T10:30:00Z', status: 'valid' },
  { id: 'ev-2', title: 'TLS Configuration Scan Results', description: 'Automated TLS configuration assessment', controlIds: ['pci-4', 'iso-10', 'nist-pr-ds'], frameworkId: 'pci-dss', type: 'scan-result', uploadedBy: 'Automated Scanner', uploadedAt: '2024-12-18T02:00:00Z', expiresAt: '2025-01-18T02:00:00Z', status: 'valid', linkedScans: ['scan-001'] },
  { id: 'ev-3', title: 'Encryption Policy Document', description: 'Enterprise encryption standards policy', controlIds: ['hipaa-164.312c', 'iso-10', 'gdpr-32'], frameworkId: 'hipaa', type: 'policy', fileName: 'encryption-policy.pdf', fileSize: 1200000, uploadedBy: 'Compliance Officer', uploadedAt: '2024-12-12T14:00:00Z', status: 'valid' },
  { id: 'ev-4', title: 'Access Control Matrix', description: 'Role-based access control definitions', controlIds: ['pci-7', 'pci-8', 'soc2-cc6', 'iso-9'], frameworkId: 'soc2', type: 'document', fileName: 'access-matrix.xlsx', fileSize: 890000, uploadedBy: 'IAM Team', uploadedAt: '2024-12-10T09:00:00Z', expiresAt: '2025-06-10T09:00:00Z', status: 'valid' },
  { id: 'ev-5', title: 'Vulnerability Assessment Report', description: 'Q4 external vulnerability scan results', controlIds: ['pci-11', 'nist-de-cm'], frameworkId: 'pci-dss', type: 'scan-result', uploadedBy: 'Automated Scanner', uploadedAt: '2024-12-18T03:00:00Z', expiresAt: '2025-01-18T03:00:00Z', status: 'valid', linkedScans: ['scan-002'] },
  { id: 'ev-6', title: 'Data Retention Policy', description: 'GDPR-compliant data retention guidelines', controlIds: ['gdpr-5', 'gdpr-13'], frameworkId: 'gdpr', type: 'policy', fileName: 'data-retention.pdf', fileSize: 750000, uploadedBy: 'DPO Office', uploadedAt: '2024-11-20T11:00:00Z', expiresAt: '2025-05-20T11:00:00Z', status: 'expiring' },
  { id: 'ev-7', title: 'Incident Response Procedure', description: 'Documented incident response plan', controlIds: ['soc2-cc8', 'nist-rs-an', 'gdpr-33'], frameworkId: 'soc2', type: 'document', fileName: 'ir-procedure.docx', fileSize: 1500000, uploadedBy: 'Security Operations', uploadedAt: '2024-10-22T16:00:00Z', expiresAt: '2025-04-22T16:00:00Z', status: 'valid' },
  { id: 'ev-8', title: 'Physical Security Audit Report', description: 'Annual physical security assessment', controlIds: ['pci-9', 'hipaa-164.310', 'iso-8'], frameworkId: 'hipaa', type: 'document', fileName: 'physical-audit-2024.pdf', fileSize: 3200000, uploadedBy: 'Facilities Team', uploadedAt: '2024-10-15T12:00:00Z', expiresAt: '2025-10-15T12:00:00Z', status: 'valid' },
  { id: 'ev-9', title: 'SIEM Dashboard Screenshot', description: 'Real-time monitoring dashboard capture', controlIds: ['pci-10', 'nist-de-cm', 'hipaa-164.312d'], frameworkId: 'nist-csf', type: 'screenshot', uploadedBy: 'SOC Analyst', uploadedAt: '2024-12-08T08:00:00Z', expiresAt: '2025-01-08T08:00:00Z', status: 'expiring' },
  { id: 'ev-10', title: 'Employee Training Records', description: 'Q4 security awareness training completion', controlIds: ['pci-12', 'iso-7', 'hipaa-164.308b'], frameworkId: 'iso27001', type: 'document', fileName: 'training-q4.xlsx', fileSize: 450000, uploadedBy: 'HR Department', uploadedAt: '2024-12-01T10:00:00Z', expiresAt: '2025-03-01T10:00:00Z', status: 'valid' },
];

// Mock Gap Analysis Data
const mockGaps: GapItem[] = [
  { id: 'gap-1', frameworkId: 'pci-dss', controlId: 'pci-3', controlName: 'Stored Cardholder Data', currentStatus: 'partial', targetStatus: 'compliant', gapDescription: 'Cardholder data retention exceeds minimum required period', remediationSteps: ['Implement automated data purging', 'Update retention schedules', 'Deploy tokenization'], effortEstimate: 'high', priority: 1, owner: 'Application Team', dueDate: '2025-02-15' },
  { id: 'gap-2', frameworkId: 'pci-dss', controlId: 'pci-6', controlName: 'Secure Development', currentStatus: 'partial', targetStatus: 'compliant', gapDescription: 'Secure SDLC practices not fully integrated into CI/CD pipeline', remediationSteps: ['Integrate SAST/DAST tools', 'Update secure coding guidelines', 'Developer security training'], effortEstimate: 'very-high', priority: 2, owner: 'DevOps Team', dueDate: '2025-03-31' },
  { id: 'gap-3', frameworkId: 'pci-dss', controlId: 'pci-10', controlName: 'Logging & Monitoring', currentStatus: 'partial', targetStatus: 'compliant', gapDescription: 'Log retention period below recommended threshold', remediationSteps: ['Extend log retention to 1 year', 'Implement centralized logging', 'Add correlation rules'], effortEstimate: 'medium', priority: 3, owner: 'Security Ops', dueDate: '2025-01-31' },
  { id: 'gap-4', frameworkId: 'hipaa', controlId: 'hipaa-164.312a', controlName: 'Access Control Technical', currentStatus: 'partial', targetStatus: 'compliant', gapDescription: 'Emergency access procedures need formal documentation', remediationSteps: ['Document break-glass procedure', 'Implement emergency access logging', 'Add approval workflow'], effortEstimate: 'low', priority: 4, owner: 'IAM Team', dueDate: '2025-01-15' },
  { id: 'gap-5', frameworkId: 'hipaa', controlId: 'hipaa-164.312d', controlName: 'Audit Controls', currentStatus: 'partial', targetStatus: 'compliant', gapDescription: 'Audit trail coverage incomplete for legacy systems', remediationSteps: ['Extend auditing to legacy apps', 'Implement immutable logs', 'Add alerting on suspicious activity'], effortEstimate: 'high', priority: 5, owner: 'Infrastructure Team', dueDate: '2025-02-28' },
  { id: 'gap-6', frameworkId: 'gdpr', controlId: 'gdpr-13', controlName: 'Information Provision', currentStatus: 'partial', targetStatus: 'compliant', gapDescription: 'Privacy notice needs update for new data processing activities', remediationSteps: ['Update privacy notice', 'Legal review', 'Publish updated notice'], effortEstimate: 'low', priority: 6, owner: 'Legal Team', dueDate: '2025-01-20' },
  { id: 'gap-7', frameworkId: 'gdpr', controlId: 'gdpr-25', controlName: 'Privacy by Design', currentStatus: 'partial', targetStatus: 'compliant', gapDescription: 'PIA process not consistently applied to new projects', remediationSteps: ['Mandate PIA for all projects', 'Create PIA template', 'Train project managers'], effortEstimate: 'medium', priority: 7, owner: 'DPO Office', dueDate: '2025-02-15' },
  { id: 'gap-8', frameworkId: 'nist-csf', controlId: 'nist-de-cm', controlName: 'Network Monitoring', currentStatus: 'partial', targetStatus: 'compliant', gapDescription: 'IDS coverage gaps in cloud environment', remediationSteps: ['Deploy cloud-native IDS', 'Configure network monitoring', 'Baseline normal traffic patterns'], effortEstimate: 'high', priority: 8, owner: 'Cloud Team', dueDate: '2025-03-15' },
  { id: 'gap-9', frameworkId: 'nist-csf', controlId: 'nist-de-ae', controlName: 'Event Analysis', currentStatus: 'partial', targetStatus: 'compliant', gapDescription: 'Automated event correlation not fully implemented', remediationSteps: ['Deploy SIEM correlation rules', 'Create use case library', 'Tune detection thresholds'], effortEstimate: 'very-high', priority: 9, owner: 'SOC Team', dueDate: '2025-04-30' },
  { id: 'gap-10', frameworkId: 'soc2', controlId: 'soc2-cc8', controlName: 'Incident Management', currentStatus: 'partial', targetStatus: 'compliant', gapDescription: 'Incident response testing frequency below annual requirement', remediationSteps: ['Schedule tabletop exercise', 'Conduct red team exercise', 'Update playbooks based on findings'], effortEstimate: 'medium', priority: 10, owner: 'IR Team', dueDate: '2025-02-28' },
  { id: 'gap-11', frameworkId: 'iso27001', controlId: 'iso-8-8', controlName: 'Media Handling', currentStatus: 'partial', targetStatus: 'compliant', gapDescription: 'Media disposal procedures not documented for all device types', remediationSteps: ['Update media handling SOP', 'Procure certified destruction service', 'Maintain certificate of destruction'], effortEstimate: 'low', priority: 11, owner: 'IT Operations', dueDate: '2025-01-31' },
];

// Mock Audit Checklist
const mockAuditChecklist: AuditChecklistItem[] = [
  // Pre-Audit Preparation
  { id: 'ac-1', frameworkId: 'all', category: 'Pre-Audit Preparation', item: 'Confirm audit scope and boundaries', completed: true, notes: 'Scope document approved', completedAt: '2024-11-15', completedBy: 'Compliance Manager' },
  { id: 'ac-2', frameworkId: 'all', category: 'Pre-Audit Preparation', item: 'Assign audit liaison contacts', completed: true, completedAt: '2024-11-16', completedBy: 'Compliance Manager' },
  { id: 'ac-3', frameworkId: 'all', category: 'Pre-Audit Preparation', item: 'Prepare evidence room/documentation repository', completed: true, completedAt: '2024-11-20', completedBy: 'IT Team' },
  { id: 'ac-4', frameworkId: 'all', category: 'Pre-Audit Preparation', item: 'Verify auditor credentials and NDA', completed: false },
  { id: 'ac-5', frameworkId: 'all', category: 'Pre-Audit Preparation', item: 'Schedule opening meeting agenda', completed: true, completedAt: '2024-12-01', completedBy: 'Compliance Manager' },
  
  // Documentation Readiness
  { id: 'ac-6', frameworkId: 'all', category: 'Documentation', item: 'Security policies current and signed', completed: true, completedAt: '2024-11-25', completedBy: 'CISO' },
  { id: 'ac-7', frameworkId: 'all', category: 'Documentation', item: 'Risk assessment documentation complete', completed: true, completedAt: '2024-11-28', completedBy: 'Risk Manager' },
  { id: 'ac-8', frameworkId: 'all', category: 'Documentation', item: 'Asset inventory up-to-date', completed: true, completedAt: '2024-12-05', completedBy: 'Asset Manager' },
  { id: 'ac-9', frameworkId: 'all', category: 'Documentation', item: 'Vendor/third-party agreements documented', completed: true, completedAt: '2024-11-30', completedBy: 'Vendor Management' },
  { id: 'ac-10', frameworkId: 'all', category: 'Documentation', item: 'Incident response plans tested within 12 months', completed: true, completedAt: '2024-10-15', completedBy: 'IR Team' },
  { id: 'ac-11', frameworkId: 'all', category: 'Documentation', item: 'Business continuity plan current', completed: true, completedAt: '2024-09-30', completedBy: 'BCP Coordinator' },
  { id: 'ac-12', frameworkId: 'all', category: 'Documentation', item: 'Training records available for all staff', completed: true, completedAt: '2024-12-01', completedBy: 'HR' },
  
  // Technical Controls
  { id: 'ac-13', frameworkId: 'all', category: 'Technical Controls', item: 'Firewall rules reviewed and documented', completed: true, completedAt: '2024-12-15', completedBy: 'Network Team' },
  { id: 'ac-14', frameworkId: 'all', category: 'Technical Controls', item: 'Encryption implemented per policy', completed: true, completedAt: '2024-12-12', completedBy: 'Crypto Team' },
  { id: 'ac-15', frameworkId: 'all', category: 'Technical Controls', item: 'Access reviews completed for privileged accounts', completed: true, completedAt: '2024-12-08', completedBy: 'IAM Team' },
  { id: 'ac-16', frameworkId: 'all', category: 'Technical Controls', item: 'Vulnerability scans completed (internal + external)', completed: true, completedAt: '2024-12-18', completedBy: 'Security Ops' },
  { id: 'ac-17', frameworkId: 'all', category: 'Technical Controls', item: 'Log aggregation and SIEM operational', completed: true, completedAt: '2024-12-10', completedBy: 'SOC Team' },
  { id: 'ac-18', frameworkId: 'all', category: 'Technical Controls', item: 'Patch management reports available', completed: true, completedAt: '2024-12-14', completedBy: 'Patch Team' },
  { id: 'ac-19', frameworkId: 'all', category: 'Technical Controls', item: 'Backup and recovery tests successful', completed: true, completedAt: '2024-11-20', completedBy: 'DR Team' },
  { id: 'ac-20', frameworkId: 'all', category: 'Technical Controls', item: 'MFA enforced for all remote access', completed: true, completedAt: '2024-12-01', completedBy: 'IAM Team' },
  
  // Physical & Environmental
  { id: 'ac-21', frameworkId: 'all', category: 'Physical Security', item: 'Badge access logs available', completed: true, completedAt: '2024-12-10', completedBy: 'Facilities' },
  { id: 'ac-22', frameworkId: 'all', category: 'Physical Security', item: 'CCTV footage retention verified', completed: true, completedAt: '2024-12-05', completedBy: 'Facilities' },
  { id: 'ac-23', frameworkId: 'all', category: 'Physical Security', item: 'Visitor logs maintained', completed: true, completedAt: '2024-12-15', completedBy: 'Reception' },
  { id: 'ac-24', frameworkId: 'all', category: 'Physical Security', item: 'Environmental monitoring operational', completed: true, completedAt: '2024-12-12', completedBy: 'Facilities' },
];

// Mock Score History
const mockScoreHistory: ScoreHistory[] = [
  { date: '2024-07-01', frameworkId: 'pci-dss', score: 81, compliant: 8, partial: 4, nonCompliant: 0 },
  { date: '2024-08-01', frameworkId: 'pci-dss', score: 83, compliant: 9, partial: 3, nonCompliant: 0 },
  { date: '2024-09-01', frameworkId: 'pci-dss', score: 84, compliant: 9, partial: 3, nonCompliant: 0 },
  { date: '2024-10-01', frameworkId: 'pci-dss', score: 85, compliant: 9, partial: 3, nonCompliant: 0 },
  { date: '2024-11-01', frameworkId: 'pci-dss', score: 86, compliant: 9, partial: 3, nonCompliant: 0 },
  { date: '2024-12-01', frameworkId: 'pci-dss', score: 87, compliant: 9, partial: 3, nonCompliant: 0 },
  { date: '2024-07-01', frameworkId: 'soc2', score: 78, compliant: 4, partial: 2, nonCompliant: 0 },
  { date: '2024-08-01', frameworkId: 'soc2', score: 80, compliant: 5, partial: 1, nonCompliant: 0 },
  { date: '2024-09-01', frameworkId: 'soc2', score: 81, compliant: 5, partial: 1, nonCompliant: 0 },
  { date: '2024-10-01', frameworkId: 'soc2', score: 82, compliant: 5, partial: 1, nonCompliant: 0 },
  { date: '2024-11-01', frameworkId: 'soc2', score: 83, compliant: 5, partial: 1, nonCompliant: 0 },
  { date: '2024-12-01', frameworkId: 'soc2', score: 83, compliant: 5, partial: 1, nonCompliant: 0 },
];

// ============================================================================
// Helper Components
// ============================================================================

interface ScoreGaugeProps {
  score: number;
  size?: 'sm' | 'md' | 'lg';
  showLabel?: boolean;
}

function ScoreGauge({ score, size = 'md', showLabel = true }: ScoreGaugeProps) {
  const sizeClasses = {
    sm: 'w-16 h-16',
    md: 'w-24 h-24',
    lg: 'w-32 h-32',
  };

  const textSizes = {
    sm: 'text-lg font-bold',
    md: 'text-2xl font-bold',
    lg: 'text-3xl font-bold',
  };

  const getColor = (score: number) => {
    if (score >= 90) return 'text-emerald-500';
    if (score >= 75) return 'text-amber-500';
    if (score >= 60) return 'text-orange-500';
    return 'text-red-500';
  };

  const getStrokeColor = (score: number) => {
    if (score >= 90) return '#10b981';
    if (score >= 75) return '#f59e0b';
    if (score >= 60) return '#f97316';
    return '#ef4444';
  };

  const radius = size === 'sm' ? 26 : size === 'md' ? 40 : 54;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (score / 100) * circumference;

  return (
    <div className="relative flex items-center justify-center">
      <svg className={`${sizeClasses[size]} transform -rotate-90`}>
        <circle
          cx="50%"
          cy="50%"
          r={radius}
          stroke="currentColor"
          strokeWidth="8"
          fill="none"
          className="text-gray-200 dark:text-gray-700"
        />
        <circle
          cx="50%"
          cy="50%"
          r={radius}
          stroke={getStrokeColor(score)}
          strokeWidth="8"
          fill="none"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          className="transition-all duration-500 ease-out"
        />
      </svg>
      <div className={`absolute ${textSizes[size]} ${getColor(score)}`}>
        {score}%
      </div>
      {showLabel && (
        <div className="absolute -bottom-6 text-xs text-muted-foreground whitespace-nowrap">
          Compliant
        </div>
      )}
    </div>
  );
}

function StatusIcon({ status }: { status: ComplianceStatus }) {
  switch (status) {
    case 'compliant':
      return <CheckCircle2 className="h-4 w-4 text-emerald-500" />;
    case 'partial':
      return <AlertTriangle className="h-4 w-4 text-amber-500" />;
    case 'non-compliant':
      return <XCircle className="h-4 w-4 text-red-500" />;
    case 'not-assessed':
      return <Minus className="h-4 w-4 text-gray-400" />;
    case 'not-applicable':
      return <Minus className="h-4 w-4 text-slate-400" />;
  }
}

function StatusBadge({ status }: { status: ComplianceStatus }) {
  const variants = {
    compliant: 'bg-emerald-100 text-emerald-800 border-emerald-200',
    partial: 'bg-amber-100 text-amber-800 border-amber-200',
    'non-compliant': 'bg-red-100 text-red-800 border-red-200',
    'not-assessed': 'bg-gray-100 text-gray-800 border-gray-200',
    'not-applicable': 'bg-slate-100 text-slate-800 border-slate-200',
  };

  return (
    <Badge variant="outline" className={`flex items-center gap-1 ${variants[status]}`}>
      <StatusIcon status={status} />
      {status.replace('-', ' ').replace(/\b\w/g, l => l.toUpperCase())}
    </Badge>
  );
}

function RiskBadge({ level }: { level: 'critical' | 'high' | 'medium' | 'low' }) {
  return (
    <Badge variant="outline" className={`${RISK_COLORS[level]}`}>
      {level.toUpperCase()}
    </Badge>
  );
}

function EffortBadge({ effort }: { effort: 'low' | 'medium' | 'high' | 'very-high' }) {
  return (
    <Badge variant="outline" className={`${EFFORT_COLORS[effort]}`}>
      {effort.replace('-', ' ').toUpperCase()}
    </Badge>
  );
}

// ============================================================================
// Main Component
// ============================================================================

export function ComplianceDashboard() {
  // State
  const [frameworks, setFrameworks] = useState<Framework[]>(frameworksData);
  const [selectedFramework, setSelectedFramework] = useState<string>('pci-dss');
  const [evidence, setEvidence] = useState<EvidenceItem[]>(mockEvidence);
  const [gaps, setGaps] = useState<GapItem[]>(mockGaps);
  const [checklist, setChecklist] = useState<AuditChecklistItem[]>(mockAuditChecklist);
  const [searchQuery, setSearchQuery] = useState('');
  const [filterCategory, setFilterCategory] = useState<string>('all');
  const [filterStatus, setFilterStatus] = useState<string>('all');
  const [expandedControls, setExpandedControls] = useState<Set<string>>(new Set());
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [showUploadDialog, setShowUploadDialog] = useState(false);
  const [activeTab, setActiveTab] = useState('overview');

  // Derived state
  const currentFramework = useMemo(
    () => frameworks.find(f => f.id === selectedFramework),
    [frameworks, selectedFramework]
  );

  const overallHealthScore = useMemo(() => {
    if (!frameworks.length) return 0;
    const weightedSum = frameworks.reduce((acc, fw) => acc + fw.overallScore, 0);
    return Math.round(weightedSum / frameworks.length);
  }, [frameworks]);

  const filteredControls = useMemo(() => {
    if (!currentFramework) return [];
    return currentFramework.controls.filter(control => {
      const matchesSearch =
        !searchQuery ||
        control.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
        control.code.toLowerCase().includes(searchQuery.toLowerCase()) ||
        control.description.toLowerCase().includes(searchQuery.toLowerCase());
      const matchesCategory = filterCategory === 'all' || control.category === filterCategory;
      const matchesStatus = filterStatus === 'all' || control.status === filterStatus;
      return matchesSearch && matchesCategory && matchesStatus;
    });
  }, [currentFramework, searchQuery, filterCategory, filterStatus]);

  const filteredEvidence = useMemo(() => {
    if (selectedFramework === 'all') return evidence;
    return evidence.filter(e => e.frameworkId === selectedFramework || e.controlIds.some(cid => 
      currentFramework?.controls.some(c => c.id === cid)
    ));
  }, [evidence, selectedFramework, currentFramework]);

  const filteredGaps = useMemo(() => {
    let result = gaps;
    if (selectedFramework !== 'all') {
      result = result.filter(g => g.frameworkId === selectedFramework);
    }
    if (searchQuery) {
      result = result.filter(g => 
        g.controlName.toLowerCase().includes(searchQuery.toLowerCase()) ||
        g.gapDescription.toLowerCase().includes(searchQuery.toLowerCase())
      );
    }
    return result.sort((a, b) => a.priority - b.priority);
  }, [gaps, selectedFramework, searchQuery]);

  const categories = useMemo(() => {
    if (!currentFramework) return [];
    const cats = new Set(currentFramework.controls.map(c => c.category));
    return Array.from(cats);
  }, [currentFramework]);

  const checklistStats = useMemo(() => {
    const total = checklist.length;
    const completed = checklist.filter(item => item.completed).length;
    const percentage = Math.round((completed / total) * 100);
    return { total, completed, percentage };
  }, [checklist]);

  const checklistByCategory = useMemo(() => {
    const grouped = checklist.reduce((acc, item) => {
      if (!acc[item.category]) acc[item.category] = [];
      acc[item.category].push(item);
      return acc;
    }, {} as Record<string, AuditChecklistItem[]>);
    return grouped;
  }, [checklist]);

  // Handlers
  const toggleControlExpand = useCallback((controlId: string) => {
    setExpandedControls(prev => {
      const next = new Set(prev);
      if (next.has(controlId)) {
        next.delete(controlId);
      } else {
        next.add(controlId);
      }
      return next;
    });
  }, []);

  const handleRefreshScores = useCallback(async () => {
    setIsRefreshing(true);
    try {
      const response = await fetch('/api/compliance/score?XTransformPort=3000');
      if (response.ok) {
        const data = await response.json();
        if (data.scores) {
          setFrameworks(prev =>
            prev.map(fw => ({
              ...fw,
              overallScore: data.scores[fw.id]?.score ?? fw.overallScore,
              compliantControls: data.scores[fw.id]?.compliant ?? fw.compliantControls,
              partialControls: data.scores[fw.id]?.partial ?? fw.partialControls,
            }))
          );
        }
      }
    } catch (error) {
      console.error('Failed to refresh scores:', error);
    } finally {
      setTimeout(() => setIsRefreshing(false), 800);
    }
  }, []);

  const handleToggleChecklistItem = useCallback((itemId: string) => {
    setChecklist(prev =>
      prev.map(item =>
        item.id === itemId
          ? {
              ...item,
              completed: !item.completed,
              completedAt: !item.completed ? new Date().toISOString() : undefined,
              completedBy: !item.completed ? 'Current User' : undefined,
            }
          : item
      )
    );
  }, []);

  const handleExportReport = useCallback(async (format: 'pdf' | 'csv') => {
    try {
      const params = new URLSearchParams({
        format,
        framework: selectedFramework,
      });
      window.open(`/api/compliance/score/export?${params.toString()}`, '_blank');
    } catch (error) {
      console.error('Export failed:', error);
    }
  }, [selectedFramework]);

  // Render helpers
  const renderOverviewTab = () => (
    <div className="space-y-6">
      {/* Overall Health Score */}
      <Card className="border-l-4 border-l-primary">
        <CardHeader className="pb-4">
          <CardTitle className="flex items-center gap-2">
            <Award className="h-5 w-5 text-primary" />
            Overall Compliance Health
          </CardTitle>
          <CardDescription>Aggregated compliance posture across all frameworks</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="flex items-center justify-around flex-wrap gap-6">
            <ScoreGauge score={overallHealthScore} size="lg" />
            <div className="space-y-3">
              <div className="grid grid-cols-2 gap-x-8 gap-y-2">
                <div className="flex items-center gap-2">
                  <div className="w-3 h-3 rounded-full bg-emerald-500" />
                  <span className="text-sm">Compliant:</span>
                  <span className="font-semibold">{frameworks.reduce((sum, f) => sum + f.compliantControls, 0)}</span>
                </div>
                <div className="flex items-center gap-2">
                  <div className="w-3 h-3 rounded-full bg-amber-500" />
                  <span className="text-sm">Partial:</span>
                  <span className="font-semibold">{frameworks.reduce((sum, f) => sum + f.partialControls, 0)}</span>
                </div>
                <div className="flex items-center gap-2">
                  <div className="w-3 h-3 rounded-full bg-red-500" />
                  <span className="text-sm">Non-Compliant:</span>
                  <span className="font-semibold">{frameworks.reduce((sum, f) => sum + f.nonCompliantControls, 0)}</span>
                </div>
                <div className="flex items-center gap-2">
                  <Scale className="h-4 w-4 text-muted-foreground" />
                  <span className="text-sm">Frameworks:</span>
                  <span className="font-semibold">{frameworks.length}</span>
                </div>
              </div>
              <div className="pt-2">
                <Button
                  variant="outline"
                  size="sm"
                  onClick={handleRefreshScores}
                  disabled={isRefreshing}
                >
                  <RefreshCw className={`h-4 w-4 mr-2 ${isRefreshing ? 'animate-spin' : ''}`} />
                  Recalculate Scores
                </Button>
              </div>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Framework Scorecards Grid */}
      <div>
        <h3 className="text-lg font-semibold mb-4 flex items-center gap-2">
          <BarChart3 className="h-5 w-5" />
          Framework Scorecards
        </h3>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {frameworks.map(framework => (
            <Card
              key={framework.id}
              className={`cursor-pointer transition-all hover:shadow-md ${
                selectedFramework === framework.id ? 'ring-2 ring-primary' : ''
              }`}
              onClick={() => setSelectedFramework(framework.id)}
            >
              <CardHeader className="pb-3">
                <div className="flex items-start justify-between">
                  <div className="flex items-center gap-3">
                    <span className="text-2xl">{framework.icon}</span>
                    <div>
                      <CardTitle className="text-base">{framework.name}</CardTitle>
                      <CardDescription className="text-xs">{framework.version}</CardDescription>
                    </div>
                  </div>
                  <ScoreGauge score={framework.overallScore} size="sm" showLabel={false} />
                </div>
              </CardHeader>
              <CardContent className="space-y-3">
                <p className="text-xs text-muted-foreground line-clamp-2">
                  {framework.description}
                </p>
                <div className="space-y-2">
                  <div className="flex justify-between text-xs">
                    <span className="text-muted-foreground">Progress</span>
                    <span>{framework.compliantControls}/{framework.totalControls} controls</span>
                  </div>
                  <Progress value={framework.overallScore} className="h-2" />
                </div>
                <div className="flex items-center justify-between text-xs text-muted-foreground">
                  <span>Last Updated: {new Date(framework.lastUpdated).toLocaleDateString()}</span>
                  {framework.nextAuditDate && (
                    <TooltipProvider>
                      <Tooltip>
                        <TooltipTrigger asChild>
                          <span className="flex items-center gap-1">
                            <Calendar className="h-3 w-3" />
                            Next Audit
                          </span>
                        </TooltipTrigger>
                        <TooltipContent>
                          {new Date(framework.nextAuditDate).toLocaleDateString()}
                        </TooltipContent>
                      </Tooltip>
                    </TooltipProvider>
                  )}
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      </div>

      {/* Quick Stats Row */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <Card>
          <CardContent className="pt-6">
            <div className="flex items-center gap-3">
              <div className="p-2 rounded-lg bg-emerald-100">
                <CheckCircle2 className="h-5 w-5 text-emerald-600" />
              </div>
              <div>
                <p className="text-2xl font-bold text-emerald-600">
                  {frameworks.reduce((sum, f) => sum + f.compliantControls, 0)}
                </p>
                <p className="text-xs text-muted-foreground">Compliant Controls</p>
              </div>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-6">
            <div className="flex items-center gap-3">
              <div className="p-2 rounded-lg bg-amber-100">
                <AlertTriangle className="h-5 w-5 text-amber-600" />
              </div>
              <div>
                <p className="text-2xl font-bold text-amber-600">
                  {frameworks.reduce((sum, f) => sum + f.partialControls, 0)}
                </p>
                <p className="text-xs text-muted-foreground">Partial Compliance</p>
              </div>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-6">
            <div className="flex items-center gap-3">
              <div className="p-2 rounded-lg bg-blue-100">
                <FileCheck className="h-5 w-5 text-blue-600" />
              </div>
              <div>
                <p className="text-2xl font-bold text-blue-600">{evidence.length}</p>
                <p className="text-xs text-muted-foreground">Evidence Items</p>
              </div>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-6">
            <div className="flex items-center gap-3">
              <div className="p-2 rounded-lg bg-purple-100">
                <Target className="h-5 w-5 text-purple-600" />
              </div>
              <div>
                <p className="text-2xl font-bold text-purple-600">{gaps.length}</p>
                <p className="text-xs text-muted-foreground">Remediation Items</p>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Score Trend Chart Placeholder */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <TrendingUp className="h-5 w-5" />
            Compliance Score Trends (6 Months)
          </CardTitle>
        </CardHeader>
        <CardContent>
          <div className="space-y-4">
            {['pci-dss', 'soc2'].map(fwId => {
              const history = mockScoreHistory.filter(h => h.frameworkId === fwId);
              const fw = frameworks.find(f => f.id === fwId);
              if (!fw || !history.length) return null;
              
              const latestScore = history[history.length - 1].score;
              const previousScore = history[0].score;
              const trend = latestScore > previousScore ? 'up' : latestScore < previousScore ? 'down' : 'stable';
              
              return (
                <div key={fwId} className="space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-sm font-medium">{fw.name}</span>
                    <div className="flex items-center gap-2">
                      <span className="text-sm font-semibold">{latestScore}%</span>
                      {trend === 'up' && <TrendingUp className="h-4 w-4 text-emerald-500" />}
                      {trend === 'down' && <TrendingDown className="h-4 w-4 text-red-500" />}
                      {trend === 'stable' && <Minus className="h-4 w-4 text-gray-400" />}
                    </div>
                  </div>
                  <div className="flex items-end gap-1 h-12">
                    {history.map((point, idx) => (
                      <div
                        key={idx}
                        className="flex-1 bg-primary/70 rounded-t transition-all hover:bg-primary"
                        style={{ height: `${point.score}%` }}
                        title={`${new Date(point.date).toLocaleDateString()}: ${point.score}%`}
                      />
                    ))}
                  </div>
                </div>
              );
            })}
          </div>
        </CardContent>
      </Card>
    </div>
  );

  const renderControlsTab = () => (
    <div className="space-y-4">
      {/* Filters */}
      <Card>
        <CardContent className="pt-6">
          <div className="flex flex-col md:flex-row gap-4">
            <div className="relative flex-1">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
              <Input
                placeholder="Search controls..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="pl-9"
              />
            </div>
            <Select value={filterCategory} onValueChange={setFilterCategory}>
              <SelectTrigger className="w-[180px]">
                <SelectValue placeholder="Category" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Categories</SelectItem>
                {categories.map(cat => (
                  <SelectItem key={cat} value={cat}>{cat}</SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Select value={filterStatus} onValueChange={setFilterStatus}>
              <SelectTrigger className="w-[160px]">
                <SelectValue placeholder="Status" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Statuses</SelectItem>
                <SelectItem value="compliant">Compliant</SelectItem>
                <SelectItem value="partial">Partial</SelectItem>
                <SelectItem value="non-compliant">Non-Compliant</SelectItem>
                <SelectItem value="not-assessed">Not Assessed</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </CardContent>
      </Card>

      {/* Current Framework Header */}
      {currentFramework && (
        <Card className="border-l-4 border-l-blue-500">
          <CardHeader className="pb-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-3">
                <span className="text-2xl">{currentFramework.icon}</span>
                <div>
                  <CardTitle className="text-lg">
                    {currentFramework.name} - {currentFramework.version}
                  </CardTitle>
                  <CardDescription>{currentFramework.description}</CardDescription>
                </div>
              </div>
              <div className="flex items-center gap-4">
                <ScoreGauge score={currentFramework.overallScore} size="md" showLabel={false} />
              </div>
            </div>
          </CardHeader>
        </Card>
      )}

      {/* Controls Table */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-base flex items-center gap-2">
            <ListChecks className="h-4 w-4" />
            Control Matrix ({filteredControls.length} controls)
          </CardTitle>
        </CardHeader>
        <CardContent>
          <ScrollArea className="max-h-[500px] overflow-y-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-[80px]">Code</TableHead>
                  <TableHead>Control Name</TableHead>
                  <TableHead className="hidden md:table-cell">Category</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead className="w-[80px]">Score</TableHead>
                  <TableHead className="hidden lg:table-cell">Risk</TableHead>
                  <TableHead className="w-[60px]"></TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filteredControls.map(control => (
                  <React.Fragment key={control.id}>
                    <TableRow
                      className="cursor-pointer hover:bg-muted/50"
                      onClick={() => toggleControlExpand(control.id)}
                    >
                      <TableCell className="font-mono text-sm">{control.code}</TableCell>
                      <TableCell>
                        <div>
                          <p className="font-medium">{control.name}</p>
                          <p className="text-xs text-muted-foreground line-clamp-1 hidden sm:block">
                            {control.description}
                          </p>
                        </div>
                      </TableCell>
                      <TableCell className="hidden md:table-cell">
                        <Badge variant="outline">{control.category}</Badge>
                      </TableCell>
                      <TableCell>
                        <StatusBadge status={control.status} />
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center gap-2">
                          <Progress value={control.score} className="h-2 w-16" />
                          <span className="text-xs font-medium w-8">{control.score}%</span>
                        </div>
                      </TableCell>
                      <TableCell className="hidden lg:table-cell">
                        <RiskBadge level={control.riskLevel} />
                      </TableCell>
                      <TableCell>
                        {expandedControls.has(control.id) ? (
                          <ChevronDown className="h-4 w-4 text-muted-foreground" />
                        ) : (
                          <ChevronRight className="h-4 w-4 text-muted-foreground" />
                        )}
                      </TableCell>
                    </TableRow>
                    {expandedControls.has(control.id) && (
                      <TableRow className="bg-muted/30">
                        <TableCell colSpan={7} className="p-4">
                          <div className="space-y-4">
                            <div>
                              <h5 className="font-medium mb-2">Description</h5>
                              <p className="text-sm text-muted-foreground">{control.description}</p>
                            </div>
                            {control.requirements && (
                              <div>
                                <h5 className="font-medium mb-2">Requirements</h5>
                                <ul className="list-disc list-inside space-y-1">
                                  {control.requirements.map((req, idx) => (
                                    <li key={idx} className="text-sm text-muted-foreground">{req}</li>
                                  ))}
                                </ul>
                              </div>
                            )}
                            <div className="grid grid-cols-2 md:grid-cols-4 gap-4 pt-2">
                              <div>
                                <p className="text-xs text-muted-foreground">Last Assessed</p>
                                <p className="text-sm font-medium">
                                  {control.lastAssessed
                                    ? new Date(control.lastAssessed).toLocaleDateString()
                                    : 'Never'}
                                </p>
                              </div>
                              <div>
                                <p className="text-xs text-muted-foreground">Evidence Count</p>
                                <p className="text-sm font-medium">{control.evidenceCount} items</p>
                              </div>
                              <div>
                                <p className="text-xs text-muted-foreground">Risk Level</p>
                                <RiskBadge level={control.riskLevel} />
                              </div>
                              <div>
                                <Button variant="outline" size="sm" className="mt-1">
                                  <Link2 className="h-3 w-3 mr-1" />
                                  Link Evidence
                                </Button>
                              </div>
                            </div>
                            {/* Linked Evidence Preview */}
                            <div>
                              <h5 className="font-medium mb-2">Linked Evidence</h5>
                              <div className="space-y-2">
                                {evidence
                                  .filter(e => e.controlIds.includes(control.id))
                                  .map(e => (
                                    <div
                                      key={e.id}
                                      className="flex items-center justify-between p-2 bg-background rounded border"
                                    >
                                      <div className="flex items-center gap-2">
                                        <FileText className="h-4 w-4 text-muted-foreground" />
                                        <span className="text-sm">{e.title}</span>
                                      </div>
                                      <Badge variant="outline" className="text-xs">
                                        {e.type.replace('-', ' ')}
                                      </Badge>
                                    </div>
                                  ))}
                                {evidence.filter(e => e.controlIds.includes(control.id)).length === 0 && (
                                  <p className="text-sm text-muted-foreground italic">No evidence linked</p>
                                )}
                              </div>
                            </div>
                          </div>
                        </TableCell>
                      </TableRow>
                    )}
                  </React.Fragment>
                ))}
              </TableBody>
            </Table>
          </ScrollArea>
        </CardContent>
      </Card>
    </div>
  );

  const renderEvidenceTab = () => (
    <div className="space-y-4">
      {/* Evidence Stats & Actions */}
      <div className="flex flex-col md:flex-row justify-between gap-4">
        <div className="flex items-center gap-4">
          <div className="flex items-center gap-2 px-3 py-2 bg-emerald-50 rounded-lg">
            <div className="w-2 h-2 rounded-full bg-emerald-500" />
            <span className="text-sm font-medium text-emerald-700">
              Valid: {evidence.filter(e => e.status === 'valid').length}
            </span>
          </div>
          <div className="flex items-center gap-2 px-3 py-2 bg-amber-50 rounded-lg">
            <Clock className="h-4 w-4 text-amber-500" />
            <span className="text-sm font-medium text-amber-700">
              Expiring: {evidence.filter(e => e.status === 'expiring').length}
            </span>
          </div>
          <div className="flex items-center gap-2 px-3 py-2 bg-red-50 rounded-lg">
            <AlertCircle className="h-4 w-4 text-red-500" />
            <span className="text-sm font-medium text-red-700">
              Expired: {evidence.filter(e => e.status === 'expired').length}
            </span>
          </div>
        </div>
        <div className="flex gap-2">
          <Dialog open={showUploadDialog} onOpenChange={setShowUploadDialog}>
            <DialogTrigger asChild>
              <Button>
                <Upload className="h-4 w-4 mr-2" />
                Upload Evidence
              </Button>
            </DialogTrigger>
            <DialogContent className="max-w-md">
              <DialogHeader>
                <DialogTitle>Upload Evidence</DialogTitle>
                <DialogDescription>
                  Add supporting documentation for compliance controls
                </DialogDescription>
              </DialogHeader>
              <div className="space-y-4 py-4">
                <div className="space-y-2">
                  <label className="text-sm font-medium">Title</label>
                  <Input placeholder="Evidence title..." />
                </div>
                <div className="space-y-2">
                  <label className="text-sm font-medium">Description</label>
                  <Textarea placeholder="Describe this evidence..." rows={3} />
                </div>
                <div className="space-y-2">
                  <label className="text-sm font-medium">Type</label>
                  <Select defaultValue="document">
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="document">Document</SelectItem>
                      <SelectItem value="screenshot">Screenshot</SelectItem>
                      <SelectItem value="scan-result">Scan Result</SelectItem>
                      <SelectItem value="policy">Policy</SelectItem>
                      <SelectItem value="configuration">Configuration</SelectItem>
                      <SelectItem value="other">Other</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-2">
                  <label className="text-sm font-medium">File</label>
                  <div className="border-2 border-dashed rounded-lg p-6 text-center cursor-pointer hover:bg-muted/50 transition-colors">
                    <Upload className="h-8 w-8 mx-auto text-muted-foreground mb-2" />
                    <p className="text-sm text-muted-foreground">
                      Click or drag file to upload
                    </p>
                  </div>
                </div>
              </div>
              <DialogFooter>
                <Button variant="outline" onClick={() => setShowUploadDialog(false)}>
                  Cancel
                </Button>
                <Button onClick={() => setShowUploadDialog(false)}>
                  Upload
                </Button>
              </DialogFooter>
            </DialogContent>
          </Dialog>
          <Button variant="outline">
            <Download className="h-4 w-4 mr-2" />
            Export
          </Button>
        </div>
      </div>

      {/* Evidence Repository */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-base flex items-center gap-2">
            <FolderOpen className="h-4 w-4" />
            Evidence Repository ({filteredEvidence.length} items)
          </CardTitle>
        </CardHeader>
        <CardContent>
          <ScrollArea className="max-h-[500px] overflow-y-auto">
            <div className="space-y-3">
              {filteredEvidence.map(item => (
                <div
                  key={item.id}
                  className="p-4 border rounded-lg hover:bg-muted/30 transition-colors"
                >
                  <div className="flex items-start justify-between gap-4">
                    <div className="flex items-start gap-3 flex-1 min-w-0">
                      <div className="p-2 rounded-lg bg-primary/10 mt-0.5">
                        {item.type === 'document' && <FileText className="h-5 w-5 text-primary" />}
                        {item.type === 'screenshot' && <Eye className="h-5 w-5 text-primary" />}
                        {item.type === 'scan-result' && <Activity className="h-5 w-5 text-primary" />}
                        {item.type === 'policy' && <ClipboardList className="h-5 w-5 text-primary" />}
                        {item.type === 'configuration' && <Settings className="h-5 w-5 text-primary" />}
                        {item.type === 'other' && <Archive className="h-5 w-5 text-primary" />}
                      </div>
                      <div className="flex-1 min-w-0">
                        <h4 className="font-medium truncate">{item.title}</h4>
                        <p className="text-sm text-muted-foreground line-clamp-1 mt-0.5">
                          {item.description}
                        </p>
                        <div className="flex flex-wrap items-center gap-2 mt-2">
                          <Badge variant="outline" className="text-xs capitalize">
                            {item.type.replace('-', ' ')}
                          </Badge>
                          <Badge
                            variant="outline"
                            className={`text-xs ${
                              item.status === 'valid'
                                ? 'border-emerald-200 text-emerald-700'
                                : item.status === 'expiring'
                                ? 'border-amber-200 text-amber-700'
                                : 'border-red-200 text-red-700'
                            }`}
                          >
                            {item.status.replace('-', ' ').toUpperCase()}
                          </Badge>
                          {item.fileName && (
                            <span className="text-xs text-muted-foreground flex items-center gap-1">
                              <FileText className="h-3 w-3" />
                              {item.fileName}
                            </span>
                          )}
                        </div>
                        <div className="flex items-center gap-4 mt-2 text-xs text-muted-foreground">
                          <span>Uploaded by {item.uploadedBy}</span>
                          <span>{new Date(item.uploadedAt).toLocaleDateString()}</span>
                          {item.expiresAt && (
                            <span>
                              Expires: {new Date(item.expiresAt).toLocaleDateString()}
                            </span>
                          )}
                        </div>
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <Button variant="ghost" size="icon" className="shrink-0">
                        <Eye className="h-4 w-4" />
                      </Button>
                      <Button variant="ghost" size="icon" className="shrink-0">
                        <ExternalLink className="h-4 w-4" />
                      </Button>
                    </div>
                  </div>
                  
                  {/* Linked Controls */}
                  <div className="mt-3 pt-3 border-t">
                    <p className="text-xs text-muted-foreground mb-2">Linked Controls:</p>
                    <div className="flex flex-wrap gap-1">
                      {item.controlIds.map(cid => {
                        const control = frameworks
                          .flatMap(f => f.controls)
                          .find(c => c.id === cid);
                        return control ? (
                          <Badge key={cid} variant="secondary" className="text-xs">
                            {control.code}: {control.name}
                          </Badge>
                        ) : null;
                      })}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </ScrollArea>
        </CardContent>
      </Card>
    </div>
  );

  const renderGapAnalysisTab = () => (
    <div className="space-y-4">
      {/* Gap Summary */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <Card>
          <CardContent className="pt-6">
            <div className="flex items-center gap-3">
              <div className="p-2 rounded-lg bg-red-100">
                <AlertTriangle className="h-5 w-5 text-red-600" />
              </div>
              <div>
                <p className="text-2xl font-bold">{filteredGaps.length}</p>
                <p className="text-xs text-muted-foreground">Total Gaps Identified</p>
              </div>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-6">
            <div className="flex items-center gap-3">
              <div className="p-2 rounded-lg bg-orange-100">
                <Zap className="h-5 w-5 text-orange-600" />
              </div>
              <div>
                <p className="text-2xl font-bold">
                  {filteredGaps.filter(g => g.effortEstimate === 'high' || g.effortEstimate === 'very-high').length}
                </p>
                <p className="text-xs text-muted-foreground">High Effort Items</p>
              </div>
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-6">
            <div className="flex items-center gap-3">
              <div className="p-2 rounded-lg bg-blue-100">
                <Route className="h-5 w-5 text-blue-600" />
              </div>
              <div>
                <p className="text-2xl font-bold">
                  {Math.max(0, ...filteredGaps.map(g => g.priority))}
                </p>
                <p className="text-xs text-muted-foreground">Highest Priority</p>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Gap Analysis Table */}
      <Card>
        <CardHeader className="pb-3">
          <div className="flex items-center justify-between">
            <CardTitle className="text-base flex items-center gap-2">
              <Target className="h-4 w-4" />
              Remediation Roadmap ({filteredGaps.length} items)
            </CardTitle>
            <div className="relative w-64">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
              <Input
                placeholder="Search gaps..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="pl-9"
              />
            </div>
          </div>
        </CardHeader>
        <CardContent>
          <ScrollArea className="max-h-[500px] overflow-y-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-[60px]">#</TableHead>
                  <TableHead>Control</TableHead>
                  <TableHead className="hidden md:table-cell">Gap Description</TableHead>
                  <TableHead>Effort</TableHead>
                  <TableHead>Owner</TableHead>
                  <TableHead className="hidden lg:table-cell">Due Date</TableHead>
                  <TableHead className="w-[100px]">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filteredGaps.map((gap, index) => (
                  <TableRow key={gap.id}>
                    <TableCell>
                      <Badge
                        variant={index < 3 ? 'destructive' : 'outline'}
                        className="w-7 h-7 p-0 flex items-center justify-center"
                      >
                        {index + 1}
                      </Badge>
                    </TableCell>
                    <TableCell>
                      <div>
                        <p className="font-medium text-sm">{gap.controlName}</p>
                        <p className="text-xs text-muted-foreground">
                          {frameworks.find(f => f.id === gap.frameworkId)?.name} • {gap.controlId.split('-')[0]?.toUpperCase()}
                        </p>
                      </div>
                    </TableCell>
                    <TableCell className="hidden md:table-cell max-w-[300px]">
                      <p className="text-sm line-clamp-2">{gap.gapDescription}</p>
                    </TableCell>
                    <TableCell>
                      <EffortBadge effort={gap.effortEstimate} />
                    </TableCell>
                    <TableCell>
                      <span className="text-sm">{gap.owner || 'Unassigned'}</span>
                    </TableCell>
                    <TableCell className="hidden lg:table-cell">
                      {gap.dueDate ? (
                        <span className={`text-sm ${
                          new Date(gap.dueDate) < new Date(Date.now() + 30 * 24 * 60 * 60 * 1000)
                            ? 'text-orange-600 font-medium'
                            : ''
                        }`}>
                          {new Date(gap.dueDate).toLocaleDateString()}
                        </span>
                      ) : (
                        <span className="text-sm text-muted-foreground">Not set</span>
                      )}
                    </TableCell>
                    <TableCell>
                      <Button variant="ghost" size="sm">
                        View
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </ScrollArea>
        </CardContent>
      </Card>

      {/* Remediation Steps Detail (for top priority gap) */}
      {filteredGaps.length > 0 && (
        <Card className="border-l-4 border-l-orange-500">
          <CardHeader className="pb-3">
            <CardTitle className="text-base flex items-center gap-2">
              <Star className="h-4 w-4 text-orange-500" />
              Top Priority: {filteredGaps[0].controlName}
            </CardTitle>
            <CardDescription>{filteredGaps[0].gapDescription}</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="space-y-4">
              <div>
                <h5 className="font-medium mb-2">Remediation Steps</h5>
                <ol className="list-decimal list-inside space-y-2">
                  {filteredGaps[0].remediationSteps.map((step, idx) => (
                    <li key={idx} className="text-sm text-muted-foreground pl-2">
                      {step}
                    </li>
                  ))}
                </ol>
              </div>
              <Separator />
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm">
                <div>
                  <p className="text-muted-foreground">Effort Estimate</p>
                  <EffortBadge effort={filteredGaps[0].effortEstimate} />
                </div>
                <div>
                  <p className="text-muted-foreground">Assigned To</p>
                  <p className="font-medium">{filteredGaps[0].owner || 'Unassigned'}</p>
                </div>
                <div>
                  <p className="text-muted-foreground">Due Date</p>
                  <p className="font-medium">
                    {filteredGaps[0].dueDate
                      ? new Date(filteredGaps[0].dueDate).toLocaleDateString()
                      : 'Not set'}
                  </p>
                </div>
                <div>
                  <p className="text-muted-foreground">Current Status</p>
                  <StatusBadge status={filteredGaps[0].currentStatus} />
                </div>
              </div>
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  );

  const renderAuditReadinessTab = () => (
    <div className="space-y-4">
      {/* Audit Readiness Progress */}
      <Card className="border-l-4 border-l-purple-500">
        <CardHeader className="pb-4">
          <div className="flex items-center justify-between">
            <div>
              <CardTitle className="flex items-center gap-2">
                <ClipboardCheck className="h-5 w-5" />
                Audit Readiness Checklist
              </CardTitle>
              <CardDescription>
                Track your preparation for upcoming audits
              </CardDescription>
            </div>
            <div className="text-right">
              <p className="text-3xl font-bold text-primary">{checklistStats.percentage}%</p>
              <p className="text-sm text-muted-foreground">
                {checklistStats.completed}/{checklistStats.total} items complete
              </p>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          <Progress value={checklistStats.percentage} className="h-3" />
          <div className="flex items-center justify-between mt-2 text-xs text-muted-foreground">
            <span>Not Started</span>
            <span>In Progress</span>
            <span>Audit Ready</span>
          </div>
        </CardContent>
      </Card>

      {/* Checklist by Category */}
      {Object.entries(checklistByCategory).map(([category, items]) => {
        const categoryCompleted = items.filter(i => i.completed).length;
        const categoryPercentage = Math.round((categoryCompleted / items.length) * 100);

        return (
          <Card key={category}>
            <CardHeader className="pb-3">
              <div className="flex items-center justify-between">
                <CardTitle className="text-base">{category}</CardTitle>
                <div className="flex items-center gap-2">
                  <span className="text-sm text-muted-foreground">
                    {categoryCompleted}/{items.length}
                  </span>
                  <Progress value={categoryPercentage} className="h-2 w-20" />
                </div>
              </div>
            </CardHeader>
            <CardContent>
              <div className="space-y-2">
                {items.map(item => (
                  <div
                    key={item.id}
                    className={`flex items-start gap-3 p-3 rounded-lg border transition-colors ${
                      item.completed ? 'bg-emerald-50 border-emerald-200' : 'hover:bg-muted/50'
                    }`}
                  >
                    <Checkbox
                      checked={item.completed}
                      onCheckedChange={() => handleToggleChecklistItem(item.id)}
                      className="mt-0.5"
                    />
                    <div className="flex-1 min-w-0">
                      <p className={`text-sm ${item.completed ? 'line-through text-muted-foreground' : ''}`}>
                        {item.item}
                      </p>
                      {(item.notes || item.completedAt) && (
                        <div className="flex items-center gap-3 mt-1 text-xs text-muted-foreground">
                          {item.notes && <span>Note: {item.notes}</span>}
                          {item.completedAt && (
                            <>
                              <span>
                                Completed {new Date(item.completedAt).toLocaleDateString()}
                              </span>
                              {item.completedBy && <span>by {item.completedBy}</span>}
                            </>
                          )}
                        </div>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        );
      })}
    </div>
  );

  const renderReportsTab = () => (
    <div className="space-y-6">
      {/* Report Generation Options */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <PieChart className="h-5 w-5" />
            Compliance Reports
          </CardTitle>
          <CardDescription>
            Generate executive-ready compliance reports for stakeholders and auditors
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            <Card className="cursor-pointer hover:shadow-md transition-shadow">
              <CardHeader className="pb-3">
                <div className="flex items-center gap-3">
                  <div className="p-2 rounded-lg bg-blue-100">
                    <BarChart3 className="h-5 w-5 text-blue-600" />
                  </div>
                  <CardTitle className="text-base">Executive Summary</CardTitle>
                </div>
              </CardHeader>
              <CardContent>
                <p className="text-sm text-muted-foreground mb-4">
                  High-level overview of compliance posture across all frameworks
                </p>
                <Button className="w-full" variant="outline" onClick={() => handleExportReport('pdf')}>
                  <Download className="h-4 w-4 mr-2" />
                  Generate PDF
                </Button>
              </CardContent>
            </Card>

            <Card className="cursor-pointer hover:shadow-md transition-shadow">
              <CardHeader className="pb-3">
                <div className="flex items-center gap-3">
                  <div className="p-2 rounded-lg bg-emerald-100">
                    <ShieldCheck className="h-5 w-5 text-emerald-600" />
                  </div>
                  <CardTitle className="text-base">Framework Detail</CardTitle>
                </div>
              </CardHeader>
              <CardContent>
                <p className="text-sm text-muted-foreground mb-4">
                  Detailed control-by-control breakdown for specific framework
                </p>
                <Button className="w-full" variant="outline" onClick={() => handleExportReport('pdf')}>
                  <Download className="h-4 w-4 mr-2" />
                  Generate PDF
                </Button>
              </CardContent>
            </Card>

            <Card className="cursor-pointer hover:shadow-md transition-shadow">
              <CardHeader className="pb-3">
                <div className="flex items-center gap-3">
                  <div className="p-2 rounded-lg bg-amber-100">
                    <Target className="h-5 w-5 text-amber-600" />
                  </div>
                  <CardTitle className="text-base">Gap Analysis</CardTitle>
                </div>
              </CardHeader>
              <CardContent>
                <p className="text-sm text-muted-foreground mb-4">
                  Comprehensive gap analysis with remediation recommendations
                </p>
                <Button className="w-full" variant="outline" onClick={() => handleExportReport('pdf')}>
                  <Download className="h-4 w-4 mr-2" />
                  Generate PDF
                </Button>
              </CardContent>
            </Card>

            <Card className="cursor-pointer hover:shadow-md transition-shadow">
              <CardHeader className="pb-3">
                <div className="flex items-center gap-3">
                  <div className="p-2 rounded-lg bg-purple-100">
                    <FileCheck className="h-5 w-5 text-purple-600" />
                  </div>
                  <CardTitle className="text-base">Evidence Summary</CardTitle>
                </div>
              </CardHeader>
              <CardContent>
                <p className="text-sm text-muted-foreground mb-4">
                  Complete evidence inventory with expiration tracking
                </p>
                <Button className="w-full" variant="outline" onClick={() => handleExportReport('csv')}>
                  <Download className="h-4 w-4 mr-2" />
                  Export CSV
                </Button>
              </CardContent>
            </Card>

            <Card className="cursor-pointer hover:shadow-md transition-shadow">
              <CardHeader className="pb-3">
                <div className="flex items-center gap-3">
                  <div className="p-2 rounded-lg bg-red-100">
                    <AlertTriangle className="h-5 w-5 text-red-600" />
                  </div>
                  <CardTitle className="text-base">Audit Trail</CardTitle>
                </div>
              </CardHeader>
              <CardContent>
                <p className="text-sm text-muted-foreground mb-4">
                  Historical compliance changes and audit history
                </p>
                <Button className="w-full" variant="outline" onClick={() => handleExportReport('pdf')}>
                  <Download className="h-4 w-4 mr-2" />
                  Generate PDF
                </Button>
              </CardContent>
            </Card>

            <Card className="cursor-pointer hover:shadow-md transition-shadow">
              <CardHeader className="pb-3">
                <div className="flex items-center gap-3">
                  <div className="p-2 rounded-lg bg-teal-100">
                    <Users className="h-5 w-5 text-teal-600" />
                  </div>
                  <CardTitle className="text-base">Auditor Package</CardTitle>
                </div>
              </CardHeader>
              <CardContent>
                <p className="text-sm text-muted-foreground mb-4">
                  Complete package with all artifacts for external auditors
                </p>
                <Button className="w-full" variant="outline" onClick={() => handleExportReport('pdf')}>
                  <Download className="h-4 w-4 mr-2" />
                  Generate Package
                </Button>
              </CardContent>
            </Card>
          </div>
        </CardContent>
      </Card>

      {/* Recent Reports */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">Recently Generated Reports</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="space-y-3">
            {[
              { name: 'Q4 Executive Summary - All Frameworks', date: '2024-12-18', type: 'PDF', size: '2.4 MB' },
              { name: 'PCI DSS v4.0 Control Assessment', date: '2024-12-15', type: 'PDF', size: '1.8 MB' },
              { name: 'SOC 2 Type II Evidence Inventory', date: '2024-12-10', type: 'CSV', size: '156 KB' },
              { name: 'HIPAA Gap Analysis Report', date: '2024-12-05', type: 'PDF', size: '3.1 MB' },
            ].map((report, idx) => (
              <div
                key={idx}
                className="flex items-center justify-between p-3 border rounded-lg hover:bg-muted/30 transition-colors"
              >
                <div className="flex items-center gap-3">
                  <FileText className="h-5 w-5 text-muted-foreground" />
                  <div>
                    <p className="font-medium text-sm">{report.name}</p>
                    <p className="text-xs text-muted-foreground">
                      {new Date(report.date).toLocaleDateString()} • {report.type} • {report.size}
                    </p>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <Button variant="ghost" size="sm">
                    <Eye className="h-4 w-4" />
                  </Button>
                  <Button variant="ghost" size="sm">
                    <Download className="h-4 w-4" />
                  </Button>
                </div>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>
    </div>
  );

  // Main Render
  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold tracking-tight flex items-center gap-3">
            <Scale className="h-7 w-7 text-primary" />
            Compliance Dashboard
          </h2>
          <p className="text-muted-foreground mt-1">
            Multi-framework compliance management and scoring system
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Select value={selectedFramework} onValueChange={setSelectedFramework}>
            <SelectTrigger className="w-[180px]">
              <SelectValue placeholder="Select Framework" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All Frameworks</SelectItem>
              {frameworks.map(fw => (
                <SelectItem key={fw.id} value={fw.id}>
                  <span className="flex items-center gap-2">
                    <span>{fw.icon}</span>
                    {fw.name}
                  </span>
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Button variant="outline" size="icon" onClick={handleRefreshScores} disabled={isRefreshing}>
            <RefreshCw className={`h-4 w-4 ${isRefreshing ? 'animate-spin' : ''}`} />
          </Button>
        </div>
      </div>

      {/* Main Content Tabs */}
      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList className="grid w-full grid-cols-5 lg:flex lg:flex-wrap lg:justify-start">
          <TabsTrigger value="overview" className="gap-2">
            <PieChart className="h-4 w-4" />
            <span className="hidden sm:inline">Overview</span>
          </TabsTrigger>
          <TabsTrigger value="controls" className="gap-2">
            <ListChecks className="h-4 w-4" />
            <span className="hidden sm:inline">Controls</span>
          </TabsTrigger>
          <TabsTrigger value="evidence" className="gap-2">
            <FolderOpen className="h-4 w-4" />
            <span className="hidden sm:inline">Evidence</span>
          </TabsTrigger>
          <TabsTrigger value="gaps" className="gap-2">
            <Target className="h-4 w-4" />
            <span className="hidden sm:inline">Gap Analysis</span>
          </TabsTrigger>
          <TabsTrigger value="audit" className="gap-2">
            <ClipboardCheck className="h-4 w-4" />
            <span className="hidden sm:inline">Audit Ready</span>
          </TabsTrigger>
          <TabsTrigger value="reports" className="gap-2">
            <FileText className="h-4 w-4" />
            <span className="hidden sm:inline">Reports</span>
          </TabsTrigger>
        </TabsList>

        <TabsContent value="overview" className="mt-6">
          {renderOverviewTab()}
        </TabsContent>

        <TabsContent value="controls" className="mt-6">
          {renderControlsTab()}
        </TabsContent>

        <TabsContent value="evidence" className="mt-6">
          {renderEvidenceTab()}
        </TabsContent>

        <TabsContent value="gaps" className="mt-6">
          {renderGapAnalysisTab()}
        </TabsContent>

        <TabsContent value="audit" className="mt-6">
          {renderAuditReadinessTab()}
        </TabsContent>

        <TabsContent value="reports" className="mt-6">
          {renderReportsTab()}
        </TabsContent>
      </Tabs>
    </div>
  );
}

// Settings component icon (for sidebar compatibility)
function Settings(props: React.SVGProps<SVGSVGElement>) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      width="24"
      height="24"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      {...props}
    >
      <path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z" />
      <circle cx="12" cy="12" r="3" />
    </svg>
  );
}

export default ComplianceDashboard;
