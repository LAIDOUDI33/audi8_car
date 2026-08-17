/**
 * Compliance Scanner Service
 * Multi-framework compliance auditing tool for GDPR, HIPAA, PCI-DSS, SOC2, ISO 27001, NIST CSF
 * Port: 3186
 */

import { serve } from "bun";

const PORT = 3186;

// ============== TYPES ==============
interface ComplianceFramework {
  id: string;
  name: string;
  version: string;
  description: string;
  category: string;
  controlCount: number;
  lastUpdated: string;
}

interface Control {
  id: string;
  frameworkId: string;
  code: string;
  title: string;
  description: string;
  category: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  status: 'compliant' | 'partial' | 'non-compliant' | 'not-assessed' | 'not-applicable';
  evidenceRequired: string[];
  evidenceUploaded: EvidenceItem[];
  riskLevel: number;
  remediation?: string;
  mappings: string[];
}

interface EvidenceItem {
  id: string;
  fileName: string;
  type: string;
  uploadedAt: string;
  uploadedBy: string;
  status: 'approved' | 'pending' | 'rejected';
  size: number;
}

interface Scan {
  id: string;
  name: string;
  frameworks: string[];
  status: 'running' | 'completed' | 'failed' | 'scheduled';
  progress: number;
  startedAt: string;
  completedAt?: string;
  results: ScanResult[];
  overallScore: number;
  totalControls: number;
  compliantControls: number;
  partialControls: number;
  nonCompliantControls: number;
}

interface ScanResult {
  frameworkId: string;
  score: number;
  compliant: number;
  partial: number;
  nonCompliant: number;
  notAssessed: number;
  controls: ControlSummary[];
}

interface ControlSummary {
  controlId: string;
  code: string;
  status: string;
  severity: string;
}

interface GapAnalysis {
  frameworkId: string;
  totalGaps: number;
  criticalGaps: number;
  highGaps: number;
  mediumGaps: number;
  lowGaps: number;
  gaps: GapItem[];
}

interface GapItem {
  controlId: string;
  code: string;
  title: string;
  currentStatus: string;
  targetStatus: string;
  gapDescription: string;
  effort: 'low' | 'medium' | 'high';
  priority: number;
}

interface RiskAssessment {
  id: string;
  frameworkId: string;
  controlCount: number;
  highRiskCount: number;
  mediumRiskCount: number;
  lowRiskCount: number;
  risks: RiskItem[];
}

interface RiskItem {
  controlId: string;
  code: string;
  title: string;
  likelihood: number;
  impact: number;
  riskScore: number;
  category: string;
  mitigation: string;
}

interface RemediationTask {
  id: string;
  controlId: string;
  controlCode: string;
  title: string;
  description: string;
  priority: 'critical' | 'high' | 'medium' | 'low';
  status: 'open' | 'in-progress' | 'testing' | 'completed' | 'deferred';
  assignedTo: string;
  dueDate: string;
  estimatedHours: number;
  actualHours?: number;
  progress: number;
  createdAt: string;
  updatedAt: string;
}

interface PolicyDocument {
  id: string;
  title: string;
  version: string;
  category: string;
  frameworks: string[];
  status: 'draft' | 'review' | 'approved' | 'archived';
  owner: string;
  lastReviewed: string;
  nextReview: string;
  description: string;
}

interface AuditTrailEntry {
  id: string;
  timestamp: string;
  userId: string;
  action: string;
  resourceType: string;
  resourceId: string;
  details: string;
  ipAddress: string;
}

interface DashboardMetrics {
  totalScans: number;
  activeScans: number;
  averageScore: number;
  criticalIssues: number;
  openRemediations: number;
  policiesDueForReview: number;
  lastScanDate: string;
  trendData: TrendPoint[];
  frameworkScores: FrameworkScore[];
}

interface TrendPoint {
  date: string;
  score: number;
}

interface FrameworkScore {
  frameworkId: string;
  frameworkName: string;
  score: number;
  change: number;
}

// ============== MOCK DATA ==============

const FRAMEWORKS: ComplianceFramework[] = [
  {
    id: 'gdpr',
    name: 'GDPR',
    version: '2018',
    description: 'General Data Protection Regulation - EU data protection law with 99 articles covering data subject rights, controller/processor obligations, and cross-border transfers.',
    category: 'Privacy',
    controlCount: 99,
    lastUpdated: '2024-01-15'
  },
  {
    id: 'hipaa',
    name: 'HIPAA',
    version: '2013',
    description: 'Health Insurance Portability and Accountability Act - Security Rule, Privacy Rule, and Breach Notification Rule for protected health information.',
    category: 'Healthcare',
    controlCount: 78,
    lastUpdated: '2024-02-20'
  },
  {
    id: 'pci-dss',
    name: 'PCI-DSS',
    version: '4.0',
    description: 'Payment Card Industry Data Security Standard - 12 requirements for organizations handling payment card data.',
    category: 'Payment',
    controlCount: 64,
    lastUpdated: '2024-03-10'
  },
  {
    id: 'soc2',
    name: 'SOC 2',
    version: 'Type II',
    description: 'Service Organization Control 2 - Trust Service Criteria for security, availability, processing integrity, confidentiality, and privacy.',
    category: 'Security',
    controlCount: 93,
    lastUpdated: '2024-01-30'
  },
  {
    id: 'iso27001',
    name: 'ISO 27001',
    version: '2022',
    description: 'Information Security Management System - Annex A controls (A.5-A.18) covering organizational, people, physical, and technical security.',
    category: 'Information Security',
    controlCount: 114,
    lastUpdated: '2024-04-01'
  },
  {
    id: 'nist-csf',
    name: 'NIST CSF',
    version: '2.0',
    description: 'National Institute of Standards and Technology Cybersecurity Framework - Identify, Protect, Detect, Respond, Recover functions.',
    category: 'Cybersecurity',
    controlCount: 108,
    lastUpdated: '2024-03-25'
  }
];

// GDPR Controls (subset of 99 articles)
const GDPR_CONTROLS: Omit<Control, 'evidenceUploaded'>[] = [
  { id: 'gdpr-1', frameworkId: 'gdpr', code: 'Art. 5', title: 'Principles relating to processing of personal data', description: 'Personal data shall be processed lawfully, fairly, transparently, for specified purposes, adequate, relevant, limited, accurate, and retained no longer than necessary.', category: 'Data Principles', severity: 'critical', status: 'partial', evidenceRequired: ['Data inventory', 'Processing register', 'Retention policy'], riskLevel: 85, remediation: 'Complete data mapping exercise and update retention schedules', mappings: ['iso27001-A.8', 'soc2-CC6.1'] },
  { id: 'gdpr-2', frameworkId: 'gdpr', code: 'Art. 6', title: 'Lawfulness of processing', description: 'Processing shall be lawful only if at least one legal basis applies: consent, contract, legal obligation, vital interests, public interest, or legitimate interests.', category: 'Legal Basis', severity: 'critical', status: 'compliant', evidenceRequired: ['Legal basis documentation', 'Consent records', 'Legitimate interest assessment'], riskLevel: 15, mappings: ['hipaa-164.512'] },
  { id: 'gdpr-3', frameworkId: 'gdpr', code: 'Art. 7', title: 'Conditions for consent', description: 'Consent must be freely given, specific, informed, unambiguous, and demonstrated by a clear affirmative action. It can be withdrawn at any time.', category: 'Consent', severity: 'high', status: 'compliant', evidenceRequired: ['Consent forms', 'Withdrawal mechanism', 'Consent logs'], riskLevel: 10, mappings: ['pci-dss-7.2'] },
  { id: 'gdpr-4', frameworkId: 'gdpr', code: 'Art. 12', title: 'Transparent information', description: 'Controller shall take appropriate measures to provide information to data subjects regarding processing activities in a concise, transparent, intelligible, and easily accessible form.', category: 'Transparency', severity: 'high', status: 'partial', evidenceRequired: ['Privacy notice', 'Communication channels', 'Accessibility review'], riskLevel: 55, remediation: 'Update privacy notices to be more accessible and add layered approach', mappings: ['soc2-CC7.4'] },
  { id: 'gdpr-5', frameworkId: 'gdpr', code: 'Art. 13', title: 'Information to be provided when data collected from subject', description: 'When personal data is obtained from the data subject, the controller shall provide identity, purposes, legal basis, recipients, retention period, and rights information.', category: 'Transparency', severity: 'high', status: 'compliant', evidenceRequired: ['Collection notices', 'Purpose documentation'], riskLevel: 20, mappings: ['iso27001-A.5.34'] },
  { id: 'gdpr-6', frameworkId: 'gdpr', code: 'Art. 14', title: 'Information when data not obtained from subject', description: 'When data is not obtained from the data subject, provide categories of data, source, categories of recipients, and applicable safeguards.', category: 'Transparency', severity: 'medium', status: 'not-assessed', evidenceRequired: ['Third-party data agreements', 'Source documentation'], riskLevel: 40, mappings: [] },
  { id: 'gdpr-7', frameworkId: 'gdpr', code: 'Art. 15', title: 'Right of access by data subject', description: 'Data subjects have the right to obtain confirmation of processing, access to their personal data, and supplementary information about the processing.', category: 'Data Subject Rights', severity: 'high', status: 'compliant', evidenceRequired: ['Access request procedure', 'Response templates', 'Identity verification process'], riskLevel: 15, mappings: ['hipaa-164.524'] },
  { id: 'gdpr-8', frameworkId: 'gdpr', code: 'Art. 16', title: 'Right to rectification', description: 'Data subjects have the right to obtain inaccurate personal data rectified without undue delay and incomplete data completed.', category: 'Data Subject Rights', severity: 'high', status: 'compliant', evidenceRequired: ['Rectification procedure', 'Data quality controls'], riskLevel: 10, mappings: ['iso27001-A.8.9'] },
  { id: 'gdpr-9', frameworkId: 'gdpr', code: 'Art. 17', title: 'Right to erasure (right to be forgotten)', description: 'Data subjects have the right to obtain erasure of personal data without undue delay when grounds apply including consent withdrawal or unlawful processing.', category: 'Data Subject Rights', severity: 'critical', status: 'partial', evidenceRequired: ['Erasure procedure', 'Third-party notification process', 'Backup deletion policy'], riskLevel: 65, remediation: 'Implement automated erasure workflow across all systems', mappings: ['pci-dss-3.1'] },
  { id: 'gdpr-10', frameworkId: 'gdpr', code: 'Art. 18', title: 'Right to restriction of processing', description: 'Data subjects have the right to restrict processing where accuracy is contested, processing is unlawful, or controller no longer needs data but subject requires for claims.', category: 'Data Subject Rights', severity: 'medium', status: 'non-compliant', evidenceRequired: ['Restriction marking system', 'Restricted data handling procedures'], riskLevel: 75, remediation: 'Implement restriction flags in database schema', mappings: [] },
  { id: 'gdpr-11', frameworkId: 'gdpr', code: 'Art. 19', title: 'Notification obligation regarding rectification/erasure', description: 'Controller shall communicate rectification, erasure, or restriction to each recipient to whom personal data has been disclosed.', category: 'Data Subject Rights', severity: 'medium', status: 'partial', evidenceRequired: ['Disclosure log', 'Notification automation'], riskLevel: 50, mappings: [] },
  { id: 'gdpr-12', frameworkId: 'gdpr', code: 'Art. 20', title: 'Right to data portability', description: 'Data subjects have the right to receive their personal data in a structured, commonly used, machine-readable format and transmit it to another controller.', category: 'Data Subject Rights', severity: 'high', status: 'compliant', evidenceRequired: ['Export functionality', 'Standard format support (JSON/XML/CSV)'], riskLevel: 20, mappings: ['iso27001-A.5.35'] },
  { id: 'gdpr-13', frameworkId: 'gdpr', code: 'Art. 21', title: 'Right to object', description: 'Data subjects have the right to object to processing based on legitimate interests or direct marketing at any time.', category: 'Data Subject Rights', severity: 'high', status: 'compliant', evidenceRequired: ['Objection handling procedure', 'Marketing opt-out mechanism'], riskLevel: 15, mappings: ['pci-dss-7.2'] },
  { id: 'gdpr-14', frameworkId: 'gdpr', code: 'Art. 22', title: 'Automated individual decision-making', description: 'Data subject has the right not to be subject to solely automated decision-making that produces legal or similarly significant effects.', category: 'Automated Processing', severity: 'critical', status: 'not-assessed', evidenceRequired: ['Algorithm audit', 'Human review process', 'Impact assessment'], riskLevel: 60, mappings: ['nist-csf-ID.RA-1'] },
  { id: 'gdpr-15', frameworkId: 'gdpr', code: 'Art. 24', title: 'Responsibility of the controller', description: 'Controller shall implement appropriate technical and organizational measures to ensure and demonstrate compliance with GDPR principles.', category: 'Accountability', severity: 'critical', status: 'partial', evidenceRequired: ['Compliance program documentation', 'Governance structure', 'Training records'], riskLevel: 55, mappings: ['soc2-CC1.1', 'iso27001-A.5.1'] },
  { id: 'gdpr-16', frameworkId: 'gdpr', code: 'Art. 25', title: 'Data protection by design and by default', description: 'Controller shall implement appropriate measures both at the time of determination of means of processing and at the time of processing itself.', category: 'Privacy Engineering', severity: 'critical', status: 'partial', evidenceRequired: ['Privacy impact assessments', 'Design guidelines', 'Default settings review'], riskLevel: 70, remediation: 'Integrate privacy reviews into SDLC', mappings: ['nist-csf-ID.AM-4', 'iso27001-A.14'] },
  { id: 'gdpr-17', frameworkId: 'gdpr', code: 'Art. 28', title: 'Processor', description: 'Processor shall only act on documented instructions, ensure confidentiality, engage sub-processors with authorization, and assist controller with subject rights.', category: 'Third Party', severity: 'critical', status: 'partial', evidenceRequired: ['DPA templates', 'Processor inventory', 'Audit rights clauses'], riskLevel: 60, mappings: ['pci-dss-12.8', 'soc2-CC9.2'] },
  { id: 'gdpr-18', frameworkId: 'gdpr', code: 'Art. 32', title: 'Security of processing', description: 'Controller and processor shall implement appropriate technical and organizational measures to ensure security appropriate to risk including pseudonymization and encryption.', category: 'Security', severity: 'critical', status: 'compliant', evidenceRequired: ['Security policies', 'Encryption standards', 'Access controls', 'Incident response plan'], riskLevel: 25, mappings: ['iso27001-A.10', 'hipaa-164.306', 'pci-dss-3.4'] },
  { id: 'gdpr-19', frameworkId: 'gdpr', code: 'Art. 33', title: 'Notification of personal data breach to supervisory authority', description: 'Controller shall notify supervisory authority of breach within 72 hours unless unlikely to result in risk to rights and freedoms.', category: 'Breach Management', severity: 'critical', status: 'compliant', evidenceRequired: ['Breach detection capability', 'Notification procedure', '72-hour timeline test'], riskLevel: 20, mappings: ['hipaa-164.308', 'nist-csf-DE.AE-3'] },
  { id: 'gdpr-20', frameworkId: 'gdpr', code: 'Art. 34', title: 'Communication of personal data breach to data subject', description: 'When breach is likely to result in high risk to rights and freedoms, communicate to data subject without undue delay describing nature and consequences.', category: 'Breach Management', severity: 'high', status: 'compliant', evidenceRequired: ['Subject notification template', 'Risk assessment criteria'], riskLevel: 18, mappings: ['hipaa-164.404'] },
  { id: 'gdpr-21', frameworkId: 'gdpr', code: 'Art. 35', title: 'Data protection impact assessment', description: 'DPIA required where processing is likely to result in high risk to rights and freedoms, especially using new technologies, systematic evaluation, large scale, etc.', category: 'Risk Assessment', severity: 'high', status: 'partial', evidenceRequired: ['DPIA methodology', 'DPIA registry', 'DPO consultation records'], riskLevel: 58, mappings: ['nist-csf-ID.RA-1', 'iso27001-A.14'] },
  { id: 'gdpr-22', frameworkId: 'gdpr', code: 'Art. 37', title: 'Designation of DPO', description: 'Controller and processor shall designate a DPO where processing is carried out by public authority, core activities require regular monitoring, or special categories at large scale.', category: 'Governance', severity: 'high', status: 'compliant', evidenceRequired: ['DPO appointment letter', 'DPO contact details published', 'DPO independence documentation'], riskLevel: 12, mappings: ['iso27001-A.6.1'] },
  { id: 'gdpr-23', frameworkId: 'gdpr', code: 'Art. 44', title: 'General principle for transfers', description: 'Transfer of personal data to third country or international organization may take place only if conditions of this chapter are complied with by controller and processor.', category: 'International Transfers', severity: 'critical', status: 'non-compliant', evidenceRequired: ['Transfer mechanisms', 'Adequacy decisions', 'SCCs executed'], riskLevel: 80, remediation: 'Execute standard contractual clauses with all international vendors', mappings: ['iso27001-A.13', 'soc2-CC6.7'] },
  { id: 'gdpr-24', frameworkId: 'gdpr', code: 'Art. 45', title: 'Transfers based on adequacy decision', description: 'Transfer may take place where Commission has decided third country ensures adequate level of protection.', category: 'International Transfers', severity: 'high', status: 'compliant', evidenceRequired: ['Adequacy decision register', 'Country-specific assessments'], riskLevel: 15, mappings: [] }
];

// HIPAA Controls
const HIPAA_CONTROLS: Omit<Control, 'evidenceUploaded'>[] = [
  { id: 'hipaa-1', frameworkId: 'hipaa', code: '164.302(a)', title: 'Administrative Safeguards - General Requirements', description: 'Covered entities must implement administrative safeguards to protect ePHI.', category: 'Administrative Safeguards', severity: 'critical', status: 'compliant', evidenceRequired: ['Security management process', 'Policies and procedures'], riskLevel: 10, mappings: ['iso27001-A.5', 'soc2-CC1'] },
  { id: 'hipaa-2', frameworkId: 'hipaa', code: '164.302(b)', title: 'Physical Safeguards - General Requirements', description: 'Covered entities must implement physical safeguards to protect ePHI.', category: 'Physical Safeguards', severity: 'critical', status: 'compliant', evidenceRequired: ['Facility access controls', 'Workstation security'], riskLevel: 15, mappings: ['iso27001-A.11', 'pci-dss-9.1'] },
  { id: 'hipaa-3', frameworkId: 'hipaa', code: '164.302(c)', title: 'Technical Safeguards - General Requirements', description: 'Covered entities must implement technical safeguards to protect ePHI.', category: 'Technical Safeguards', severity: 'critical', status: 'compliant', evidenceRequired: ['Access control', 'Audit controls', 'Integrity controls'], riskLevel: 12, mappings: ['iso27001-A.9', 'nist-csf-PR.AC'] },
  { id: 'hipaa-4', frameworkId: 'hipaa', code: '164.304', title: 'Definition - Electronic Protected Health Information', description: 'Establishes definition of ePHI as individually identifiable health information created, received, maintained, or transmitted electronically.', category: 'Definitions', severity: 'medium', status: 'compliant', evidenceRequired: ['ePHI classification guide', 'Data flow diagrams'], riskLevel: 5, mappings: ['gdpr-art.4'] },
  { id: 'hipaa-5', frameworkId: 'hipaa', code: '164.306(a)', title: 'Security Management Process', description: 'Implement policies and procedures to prevent, detect, contain, and correct security violations.', category: 'Administrative Safeguards', severity: 'critical', status: 'partial', evidenceRequired: ['Risk analysis', 'Risk management strategy', 'Sanction policy'], riskLevel: 45, mappings: ['iso27001-A.5', 'nist-csf-ID.RA'] },
  { id: 'hipaa-6', frameworkId: 'hipaa', code: '164.306(a)(1)', title: 'Risk Analysis', description: 'Conduct accurate and thorough assessment of potential risks and vulnerabilities to confidentiality, integrity, and availability of ePHI.', category: 'Risk Assessment', severity: 'critical', status: 'partial', evidenceRequired: ['Risk assessment report', 'Threat identification', 'Vulnerability scan results'], riskLevel: 50, mappings: ['iso27001-A.5.7', 'nist-csf-ID.RA-1'] },
  { id: 'hipaa-7', frameworkId: 'hipaa', code: '164.306(a)(2)', title: 'Risk Management', description: 'Implement security measures sufficient to reduce risks and vulnerabilities to reasonable and appropriate level.', category: 'Risk Management', severity: 'critical', status: 'partial', evidenceRequired: ['Risk treatment plan', 'Control implementation evidence', 'Residual risk acceptance'], riskLevel: 48, mappings: ['iso27001-A.5.8', 'nist-csf-ID.RA-2'] },
  { id: 'hipaa-8', frameworkId: 'hipaa', code: '164.306(a)(3)(ii)', title: 'Sanction Policy', description: 'Apply appropriate sanctions against workforce members who fail to comply with security policies.', category: 'Workforce Security', severity: 'high', status: 'compliant', evidenceRequired: ['Sanction policy document', 'Enforcement records'], riskLevel: 18, mappings: ['iso27001-A.7.2'] },
  { id: 'hipaa-9', frameworkId: 'hipaa', code: '164.306(a)(4)', title: 'Information System Activity Review', description: 'Implement procedures to regularly review records of information system activity.', category: 'Audit Controls', severity: 'high', status: 'compliant', evidenceRequired: ['Log review schedule', 'Review findings', 'Anomaly reports'], riskLevel: 22, mappings: ['iso27001-A.12.4', 'pci-dss-10.2'] },
  { id: 'hipaa-10', frameworkId: 'hipaa', code: '164.308(a)(1)', title: 'Workforce Security - Authorization/Supervision', description: 'Implement procedures to verify work force member has appropriate access to ePHI.', category: 'Workforce Security', severity: 'high', status: 'compliant', evidenceRequired: ['Authorization matrix', 'Supervision procedures'], riskLevel: 15, mappings: ['iso27001-A.7.1', 'nist-csf-PR.AC-1'] },
  { id: 'hipaa-11', frameworkId: 'hipaa', code: '164.308(a)(2)', title: 'Workforce Clearance Procedure', description: 'Implement procedures for granting access based on need and role.', category: 'Workforce Security', severity: 'high', status: 'compliant', evidenceRequired: ['Clearance levels', 'Background check policy', 'Access request forms'], riskLevel: 12, mappings: ['iso27001-A.7.1.1', 'soc2-CC6.1'] },
  { id: 'hipaa-12', frameworkId: 'hipaa', code: '164.308(a)(3)', title: 'Termination Procedures', description: 'Implement procedures for terminating access to ePHI when employment ends or role changes.', category: 'Workforce Security', severity: 'high', status: 'compliant', evidenceRequired: ['Termination checklist', 'Access revocation log', 'Offboarding procedure'], riskLevel: 10, mappings: ['iso27001-A.8.3', 'pci-dss-8.3'] },
  { id: 'hipaa-13', frameworkId: 'hipaa', code: '164.308(a)(4)', title: 'Information Access Management - Isolate Healthcare Operations', description: 'Implement procedures for isolating healthcare clearinghouse functions if part of larger organization.', category: 'Access Management', severity: 'medium', status: 'not-applicable', evidenceRequired: ['Network segmentation diagram', 'Isolation evidence'], riskLevel: 0, mappings: [] },
  { id: 'hipaa-14', frameworkId: 'hipaa', code: '164.308(a)(5)', title: 'Access Establishment and Modification', description: 'Implement policies for establishing and modifying access to ePHI systems.', category: 'Access Management', severity: 'high', status: 'compliant', evidenceRequired: ['Access provisioning procedure', 'Change management process'], riskLevel: 18, mappings: ['iso27001-A.9.2', 'nist-csf-PR.AC-4'] },
  { id: 'hipaa-15', frameworkId: 'hipaa', code: '164.310(a)(1)', title: 'Contingency Plan - Data Backup Plan', description: 'Implement procedures to create and maintain retrievable exact copies of ePHI.', category: 'Contingency Planning', severity: 'critical', status: 'compliant', evidenceRequired: ['Backup schedule', 'Recovery test results', 'Backup storage location'], riskLevel: 15, mappings: ['iso27001-A.12.3', 'pci-dSS-9.5'] },
  { id: 'hipaa-16', frameworkId: 'hipaa', code: '164.310(a)(2)', title: 'Disaster Recovery Plan', description: 'Implement procedures to restore any loss of data due to disaster.', category: 'Contingency Planning', severity: 'critical', status: 'partial', evidenceRequired: ['DR plan document', 'RTO/RPO definitions', 'DR test results'], riskLevel: 38, mappings: ['iso27001-A.17', 'soc2-CC7.4'] },
  { id: 'hipaa-17', frameworkId: 'hipaa', code: '164.310(a)(3)', title: 'Emergency Mode Operation Plan', description: 'Procedures enabling continuation of critical business functions during emergency operations.', category: 'Contingency Planning', severity: 'high', status: 'compliant', evidenceRequired: ['Emergency procedures', 'Critical function list', 'Contact lists'], riskLevel: 20, mappings: ['iso27001-A.17.1.3', 'nist-csf-PR.IP-9'] },
  { id: 'hipaa-18', frameworkId: 'hipaa', code: '164.312(a)(1)', title: 'Technical Safeguards - Unique User Identification', description: 'Assign unique name/number for tracking and identifying user identity.', category: 'Access Control', severity: 'critical', status: 'compliant', evidenceRequired: ['User account list', 'Unique ID policy'], riskLevel: 8, mappings: ['iso27001-A.9.4.2', 'pci-dss-8.2.1'] },
  { id: 'hipaa-19', frameworkId: 'hipaa', code: '164.312(a)(2)(i)', title: 'Emergency Access Procedure', description: 'Establish procedures for obtaining necessary ePHI during emergency.', category: 'Access Control', severity: 'high', status: 'compliant', evidenceRequired: ['Emergency access procedure', 'Break-glass accounts'], riskLevel: 15, mappings: ['iso27001-A.9.4.3'] },
  { id: 'hipaa-20', frameworkId: 'hipaa', code: '164.312(c)', title: 'Integrity Controls', description: 'Implement policies to protect ePHIA from improper alteration or destruction.', category: 'Integrity', severity: 'high', status: 'compliant', evidenceRequired: ['Integrity controls', 'Change detection mechanisms'], riskLevel: 12, mappings: ['iso27001-A.12.2', 'nist-csf-PR.DS-6'] },
  { id: 'hipaa-21', frameworkId: 'hipaa', code: '164.312(e)', title: 'Transmission Security', description: 'Implement technical security measures to guard against unauthorized access during transmission.', category: 'Transmission Security', severity: 'critical', status: 'compliant', evidenceRequired: ['Encryption configuration', 'TLS certificates', 'VPN documentation'], riskLevel: 10, mappings: ['iso27001-A.14.1.3', 'pci-dss-4.1'] },
  { id: 'hipaa-22', frameworkId: 'hipaa', code: '164.500', title: 'Privacy Rule - General Requirement', description: 'Establish national standards for protection of individually identifiable health information.', category: 'Privacy Rule', severity: 'critical', status: 'compliant', evidenceRequired: ['Notice of Privacy Practices', 'Patient rights procedures'], riskLevel: 15, mappings: ['gdpr-art.5', 'soc2-CC7'] },
  { id: 'hipaa-23', frameworkId: 'hipaa', code: '164.502(a)', title: 'Minimum Necessary Standard', description: 'Use/disclose only minimum necessary PHI to accomplish intended purpose.', category: 'Privacy Rule', severity: 'high', status: 'partial', evidenceRequired: ['Minimum necessary policies', 'Role-based access limits'], riskLevel: 42, mappings: ['gdpr-art.5(1)(c)', 'iso27001-A.9.4.1'] },
  { id: 'hipaa-24', frameworkId: 'hipaa', code: '164.530(c)', title: 'Safeguards - Administrative', description: 'Implement administrative procedures to safeguard PHI.', category: 'Safeguards', severity: 'high', status: 'compliant', evidenceRequired: ['Administrative safeguards documentation', 'Training materials'], riskLevel: 18, mappings: ['iso27001-A.7'] }
];

// PCI-DSS Controls
const PCI_DSS_CONTROLS: Omit<Control, 'evidenceUploaded'>[] = [
  { id: 'pci-1', frameworkId: 'pci-dss', code: 'Req. 1', title: 'Install and maintain network security controls', description: 'Process and requirement for installing and maintaining network security controls to protect cardholder data environment.', category: 'Network Security', severity: 'critical', status: 'compliant', evidenceRequired: ['Network diagram', 'Firewall ruleset review', 'Change control records'], riskLevel: 12, mappings: ['iso27001-A.13.1', 'nist-csf-PR.AC-5'] },
  { id: 'pci-2', frameworkId: 'pci-dss', code: 'Req. 2', title: 'Apply secure configurations to all system components', description: 'Ensure systems are configured securely with standard security configurations applied.', category: 'Configuration', severity: 'critical', status: 'partial', evidenceRequired: ['Configuration standards', 'Hardening guides', 'Baseline configurations'], riskLevel: 45, mappings: ['iso27001-A.14.2', 'nist-csf-PR.IP-1'] },
  { id: 'pci-3', frameworkId: 'pci-dss', code: 'Req. 3', title: 'Protect stored account data', description: 'Protect stored cardholder data through encryption, masking, hashing, or truncation.', category: 'Data Protection', severity: 'critical', status: 'compliant', evidenceRequired: ['Dataflow diagram', 'Encryption inventory', 'Key management procedures'], riskLevel: 15, mappings: ['gdpr-art.32', 'hipaa-164.312', 'iso27001-A.10.1'] },
  { id: 'pci-4', frameworkId: 'pci-dss', code: 'Req. 4', title: 'Protect cardholder data in transit', description: 'Encrypt cardholder data transmission over open, public networks using strong cryptography.', category: 'Data Protection', severity: 'critical', status: 'compliant', evidenceRequired: ['TLS configuration', 'Certificate inventory', 'Wireless encryption'], riskLevel: 10, mappings: ['hipaa-164.312(e)', 'iso27001-A.14.1.3'] },
  { id: 'pci-5', frameworkId: 'pci-dss', code: 'Req. 5', title: 'Protect all systems and networks from malicious software', description: 'Protect against malware through anti-malware solutions and periodic updates.', category: 'Malware Protection', severity: 'critical', status: 'compliant', evidenceRequired: ['Anti-malware solution', 'Update frequency', 'Scan reports'], riskLevel: 8, mappings: ['iso27001-A.12.2', 'nist-csf-DE.CM-4'] },
  { id: 'pci-6', frameworkId: 'pci-dss', code: 'Req. 6', title: 'Develop and maintain secure systems and software', description: 'Develop secure applications through secure development lifecycle practices.', category: 'Secure Development', severity: 'critical', status: 'partial', evidenceRequired: ['SDLC documentation', 'Secure coding standards', 'Code review process'], riskLevel: 52, mappings: ['iso27001-A.14.2', 'nist-csf-PR.IP-12'] },
  { id: 'pci-7', frameworkId: 'pci-dss', code: 'Req. 7', title: 'Restrict access to system components by business need-to-know', description: 'Limit access to cardholder data to those with legitimate business need.', category: 'Access Control', severity: 'critical', status: 'compliant', evidenceRequired: ['Access control policy', 'Role definitions', 'Need-to-know justification'], riskLevel: 12, mappings: ['hipaa-164.312(a)(4)', 'iso27001-A.9.4.1', 'gdpr-art.25'] },
  { id: 'pci-8', frameworkId: 'pci-dss', code: 'Req. 8', title: 'Identify users and authenticate access to system components', description: 'Implement strong authentication methods for accessing CDE components.', category: 'Authentication', severity: 'critical', status: 'compliant', evidenceRequired: ['Authentication policy', 'Password complexity rules', 'MFA configuration'], riskLevel: 10, mappings: ['iso27001-A.9.4.2', 'nist-csf-PR.AC-1'] },
  { id: 'pci-9', frameworkId: 'pci-dss', code: 'Req. 9', title: 'Restrict physical access to cardholder data', description: 'Restrict physical access to cardholder data to authorized personnel only.', category: 'Physical Security', severity: 'high', status: 'compliant', evidenceRequired: ['Physical access logs', 'Visitor management', 'Media disposal procedures'], riskLevel: 15, mappings: ['iso27001-A.11', 'hipaa-164.310(b)'] },
  { id: 'pci-10', frameworkId: 'pci-dss', code: 'Req. 10', title: 'Log and monitor all access to system components and cardholder data', description: 'Implement logging and monitoring to track, alert, and analyze activity.', category: 'Monitoring', severity: 'critical', status: 'partial', evidenceRequired: ['Logging policy', 'SIEM configuration', 'Alert thresholds'], riskLevel: 48, mappings: ['iso27001-A.12.4', 'nist-csf-DE.AE'] },
  { id: 'pci-11', frameworkId: 'pci-dss', code: 'Req. 11', title: 'Regularly test security systems and processes', description: 'Test security systems and processes regularly including vulnerability scans and penetration testing.', category: 'Testing', severity: 'critical', status: 'partial', evidenceRequired: ['Vulnerability scan reports', 'Penetration test report', 'Internal scan results'], riskLevel: 42, mappings: ['iso27001-A.14.2', 'nist-csf-DE.CM-8'] },
  { id: 'pci-12', frameworkId: 'pci-dss', code: 'Req. 12', title: 'Support information security with organizational policies and programs', description: 'Maintain policy addressing information security for employees and contractors.', category: 'Policy & Governance', severity: 'critical', status: 'compliant', evidenceRequired: ['Security policy', 'Risk assessment', 'Annual awareness training'], riskLevel: 18, mappings: ['iso27001-A.5', 'soc2-CC1', 'hipaa-164.308'] },
  { id: 'pci-13', frameworkId: 'pci-dss', code: 'Req. 1.1', title: 'Business Justification and Documentation', description: 'Document and justify all services, protocols, and ports allowed.', category: 'Network Security', severity: 'high', status: 'compliant', evidenceRequired: ['Port/service inventory', 'Business justification documents'], riskLevel: 10, mappings: [] },
  { id: 'pci-14', frameworkId: 'pci-dss', code: 'Req. 1.3', title: 'Secure Network Architecture', description: 'Deploy network segmentation between CDE and other networks.', category: 'Network Security', severity: 'critical', status: 'compliant', evidenceRequired: ['Segmentation diagram', 'ACL configurations', 'DMZ architecture'], riskLevel: 12, mappings: ['iso27001-A.13.1.3'] },
  { id: 'pci-15', frameworkId: 'pci-dss', code: 'Req. 3.x', title: 'Sensitive Authentication Data Storage Prohibition', description: 'Prohibit storage of sensitive authentication data after authorization.', category: 'Data Protection', severity: 'critical', status: 'compliant', evidenceRequired: ['Storage prohibition evidence', 'Data discovery scan'], riskLevel: 5, mappings: [] },
  { id: 'pci-16', frameworkId: 'pci-dss', code: 'Req. 6.4', title: 'Change Control Processes', description: 'Address common software vulnerabilities via change control processes.', category: 'Secure Development', severity: 'high', status: 'partial', evidenceRequired: ['Change control procedure', 'Vulnerability patching SLA'], riskLevel: 38, mappings: ['iso27001-A.12.1.2'] },
  { id: 'pci-17', frameworkId: 'pci-dss', code: 'Req. 8.3.1', title: 'Multi-Factor Authentication', description: 'Implement MFA for all access into CDE.', category: 'Authentication', severity: 'critical', status: 'compliant', evidenceRequired: ['MFA solution documentation', 'MFA coverage evidence'], riskLevel: 8, mappings: ['nist-csf-PR.AC-2'] },
  { id: 'pci-18', frameworkId: 'pci-dss', code: 'Req. 11.3.1', title: 'Penetration Testing', description: 'Perform penetration testing at least annually and after significant changes.', category: 'Testing', severity: 'critical', status: 'partial', evidenceRequired: ['Penetration test report', 'Methodology documentation', 'Remediation evidence'], riskLevel: 45, mappings: ['iso27001-A.14.2.7'] }
];

// SOC 2 Controls
const SOC2_CONTROLS: Omit<Control, 'evidenceUploaded'>[] = [
  { id: 'soc2-1', frameworkId: 'soc2', code: 'CC1.1', title: 'Commitment to Integrity and Ethical Values', description: 'Management demonstrates commitment to integrity and ethical values.', category: 'Control Environment', severity: 'critical', status: 'compliant', evidenceRequired: ['Code of conduct', 'Ethics policy', 'Tone at top communications'], riskLevel: 10, mappings: ['iso27001-A.5.1', 'pci-dss-12.3'] },
  { id: 'soc2-2', frameworkId: 'soc2', code: 'CC1.2', title: 'Board Independence and Oversight', description: 'Board of directors demonstrates independence from management and exercises oversight.', category: 'Control Environment', severity: 'high', status: 'compliant', evidenceRequired: ['Board charter', 'Meeting minutes', 'Independence declarations'], riskLevel: 12, mappings: [] },
  { id: 'soc2-3', frameworkId: 'soc2', code: 'CC1.3', title: 'Organizational Structure', description: 'Management establishes structures, reporting lines, and authorities.', category: 'Control Environment', severity: 'high', status: 'compliant', evidenceRequired: ['Org chart', 'Job descriptions', 'Authority matrices'], riskLevel: 8, mappings: ['iso27001-A.6.1'] },
  { id: 'soc2-4', frameworkId: 'soc2', code: 'CC2.1', title: 'Risk Assessment Process', description: 'Entity specifies objectives with enough clarity to identify risks.', category: 'Risk Assessment', severity: 'critical', status: 'partial', evidenceRequired: ['Risk appetite statement', 'Objective documentation', 'Risk criteria'], riskLevel: 42, mappings: ['iso27001-A.5.6', 'nist-csf-ID.RA'] },
  { id: 'soc2-5', frameworkId: 'soc2', code: 'CC2.2', title: 'Fraud Risk Identification', description: 'Entity identifies and analyzes fraud risks related to objectives.', category: 'Risk Assessment', severity: 'high', status: 'compliant', evidenceRequired: ['Fraud risk assessment', 'Fraud scenarios', 'Anti-fraud program'], riskLevel: 18, mappings: [] },
  { id: 'soc2-6', frameworkId: 'soc2', code: 'CC3.1', title: 'Selection and Development of Controls', description: 'Entity selects and develops general controls over technology.', category: 'Control Activities', severity: 'critical', status: 'compliant', evidenceRequired: ['IT control framework', 'Control design documentation'], riskLevel: 15, mappings: ['iso27001-A.6', 'pci-dss-12.6'] },
  { id: 'soc2-7', frameworkId: 'soc2', code: 'CC3.2', title: 'Technology Change Management', description: 'Entity manages changes to technology to maintain continued operation.', category: 'Control Activities', severity: 'high', status: 'partial', evidenceRequired: ['Change management procedure', 'CAB meeting records', 'Emergency change process'], riskLevel: 38, mappings: ['iso27001-A.12.1.2', 'nist-csf-IP.DS-5'] },
  { id: 'soc2-8', frameworkId: 'soc2', code: 'CC4.1', title: 'Information Communication', description: 'Entity obtains or generates quality information for internal use.', category: 'Information & Communication', severity: 'high', status: 'compliant', evidenceRequired: ['Data quality standards', 'Reporting procedures'], riskLevel: 12, mappings: ['iso27001-A.4.1'] },
  { id: 'soc2-9', frameworkId: 'soc2', code: 'CC5.1', title: 'Ongoing and Separate Evaluations', description: 'Entity conducts ongoing and separate evaluations to determine if controls are operating effectively.', category: 'Monitoring Activities', severity: 'high', status: 'compliant', evidenceRequired: ['Internal audit plan', 'Control testing results', 'Deficiency tracking'], riskLevel: 18, mappings: ['iso27001-A.9.3', 'pci-dss-11.3'] },
  { id: 'soc2-10', frameworkId: 'soc2', code: 'CC6.1', title: 'Logical and Physical Access Controls', description: 'Entity restricts logical and physical access to assets to authorized users.', category: 'Common Criteria', severity: 'critical', status: 'compliant', evidenceRequired: ['Access control policy', 'Physical security procedures', 'Access reviews'], riskLevel: 12, mappings: ['iso27001-A.9', 'hipaa-164.312(a)', 'pci-dss-7'] },
  { id: 'soc2-11', frameworkId: 'soc2', code: 'CC6.2', title: 'System Account Management', description: 'Entity uses procedures to manage system accounts throughout lifecycle.', category: 'Common Criteria', severity: 'high', status: 'compliant', evidenceRequired: ['Account provisioning/deprovisioning', 'Privileged access management'], riskLevel: 15, mappings: ['iso27001-A.9.2', 'pci-dss-8.2'] },
  { id: 'soc2-12', frameworkId: 'soc2', code: 'CC6.3', title: 'Boundary Protection', description: 'Entity monitors and controls communications at external boundaries.', category: 'Common Criteria', severity: 'critical', status: 'compliant', evidenceRequired: ['Firewall rules', 'IDS/IPS configuration', 'DMZ architecture'], riskLevel: 10, mappings: ['iso27001-A.13.1', 'pci-dss-1.1'] },
  { id: 'soc2-13', frameworkId: 'soc2', code: 'CC6.6', title: 'Threat Management', description: 'Entity detects, protects against, and mitigates malware.', category: 'Common Criteria', severity: 'critical', status: 'compliant', evidenceRequired: ['Anti-malware solution', 'Threat intelligence feed', 'Incident response'], riskLevel: 12, mappings: ['iso27001-A.12.2', 'pci-dss-5'] },
  { id: 'soc2-14', frameworkId: 'soc2', code: 'CC6.7', title: 'Data Backup and Recovery', description: 'Entity backs up data and tests restoration capabilities.', category: 'Common Criteria', severity: 'critical', status: 'compliant', evidenceRequired: ['Backup policy', 'Restoration test results', 'RTO/RPO documentation'], riskLevel: 15, mappings: ['iso27001-A.12.3', 'hipaa-164.308(a)(7)'] },
  { id: 'soc2-15', frameworkId: 'soc2', code: 'CC6.8', title: 'Transaction Integrity', description: 'Entity implements input controls to ensure data completeness and validity.', category: 'Common Criteria', severity: 'high', status: 'compliant', evidenceRequired: ['Input validation rules', 'Error handling procedures'], riskLevel: 10, mappings: ['iso27001-A.14.1.1', 'pci-dss-6.5'] },
  { id: 'soc2-16', frameworkId: 'soc2', code: 'CC7.1', title: 'Detection of System Anomalies', description: 'Entity detects anomalies indicating potential security incidents.', category: 'Common Criteria', severity: 'high', status: 'partial', evidenceRequired: ['SIEM configuration', 'Alerting rules', 'Correlation rules'], riskLevel: 42, mappings: ['iso27001-A.16.1', 'nist-csf-DE.AE'] },
  { id: 'soc2-17', frameworkId: 'soc2', code: 'CC7.2', title: 'Incident Response', description: 'Entity responds to identified security incidents.', category: 'Common Criteria', severity: 'critical', status: 'compliant', evidenceRequired: ['IR plan', 'Playbooks', 'Incident log'], riskLevel: 15, mappings: ['iso27001-A.16', 'nist-csf-RS.RP'] },
  { id: 'soc2-18', frameworkId: 'soc2', code: 'CC7.3', title: 'Security Incident Tracking', description: 'Entity tracks and communicates security incident information.', category: 'Common Criteria', severity: 'high', status: 'compliant', evidenceRequired: ['Incident tracking system', 'Escalation procedures', 'Communication templates'], riskLevel: 12, mappings: ['iso27001-A.16.1.2'] },
  { id: 'soc2-19', frameworkId: 'soc2', code: 'CC7.4', title: 'Security Incident Resolution', description: 'Entity resolves security incidents and documents resolution activities.', category: 'Common Criteria', severity: 'high', status: 'compliant', evidenceRequired: ['Resolution procedures', 'Post-incident review', 'Lessons learned'], riskLevel: 14, mappings: ['iso27001-A.16.1.5'] },
  { id: 'soc2-20', frameworkId: 'soc2', code: 'CC8.1', title: 'Availability Monitoring', description: 'Entity monitors system components for availability.', category: 'Availability', severity: 'high', status: 'compliant', evidenceRequired: ['Monitoring tools', 'Uptime metrics', 'SLA documentation'], riskLevel: 10, mappings: ['iso27001-A.17.2.1'] }
];

// ISO 27001 Controls
const ISO27001_CONTROLS: Omit<Control, 'evidenceUploaded'>[] = [
  { id: 'iso-1', frameworkId: 'iso27001', code: 'A.5.1', title: 'Policies for information security', description: 'Set of information security policies defined, approved, and communicated.', category: 'Organizational', severity: 'critical', status: 'compliant', evidenceRequired: ['ISMS policy', 'Policy approval records', 'Communication evidence'], riskLevel: 10, mappings: ['soc2-CC1', 'pci-dss-12.1', 'nist-csf-ID.GV-1'] },
  { id: 'iso-2', frameworkId: 'iso27001', code: 'A.5.4', title: 'Management responsibilities', description: 'Management direction and support for information security.', category: 'Organizational', severity: 'critical', status: 'compliant', evidenceRequired: ['Leadership commitment', 'Resource allocation', 'ISMS scope definition'], riskLevel: 12, mappings: ['soc2-CC1.1'] },
  { id: 'iso-3', frameworkId: 'iso27001', code: 'A.5.7', title: 'Threat intelligence', description: 'Information about threats collected and analyzed to produce threat intelligence.', category: 'Organizational', severity: 'high', status: 'partial', evidenceRequired: ['Threat intel feeds', 'Analysis reports', 'Integration with operations'], riskLevel: 45, mappings: ['nist-csf-DE.CM-4', 'soc2-CC6.6'] },
  { id: 'iso-4', frameworkId: 'iso27001', code: 'A.5.8', title: 'Information security in project management', description: 'Information security integrated into project management.', category: 'Organizational', severity: 'high', status: 'compliant', evidenceRequired: ['Project security requirements', 'Security gates', 'Project templates'], riskLevel: 18, mappings: ['pci-dss-6.4', 'nist-csf-PR.IP-12'] },
  { id: 'iso-5', frameworkId: 'iso27001', code: 'A.5.9', title: 'Inventory of information and assets', description: 'Inventory of information and associated assets maintained.', category: 'Organizational', severity: 'critical', status: 'compliant', evidenceRequired: ['Asset inventory', 'Classification scheme', 'Ownership assignment'], riskLevel: 12, mappings: ['pci-dss-1.1.2', 'gdpr-art.30'] },
  { id: 'iso-6', frameworkId: 'iso27001', code: 'A.5.12', title: 'Classification of information', description: 'Information classified according to information security needs.', category: 'Organizational', severity: 'high', status: 'compliant', evidenceRequired: ['Classification policy', 'Labels', 'Handling procedures'], riskLevel: 15, mappings: ['nist-csf-ID.AM-5', 'hipaa-164.530(c)'] },
  { id: 'iso-7', frameworkId: 'iso27001', code: 'A.5.14', title: 'Information transfer', description: 'Rules for information transfer established and enforced.', category: 'Organizational', severity: 'high', status: 'compliant', evidenceRequired: ['Transfer policy', 'Encryption standards', 'Secure channels'], riskLevel: 14, mappings: ['pci-dss-4.1', 'hipaa-164.312(e)'] },
  { id: 'iso-8', frameworkId: 'iso27001', code: 'A.5.15', title: 'Access control', description: 'Rules to control physical and logical access to information established.', category: 'Organizational', severity: 'critical', status: 'compliant', evidenceRequired: ['Access control policy', 'Role definitions', 'Privileged access procedures'], riskLevel: 12, mappings: ['pci-dss-7', 'soc2-CC6.1', 'hipaa-164.312(a)'] },
  { id: 'iso-9', frameworkId: 'iso27001', code: 'A.5.16', title: 'Identity management', description: 'Full life cycle of identities managed.', category: 'Organizational', severity: 'high', status: 'compliant', evidenceRequired: ['IAM policy', 'Provisioning/deprovisioning', 'Identity governance'], riskLevel: 15, mappings: ['pci-dss-8.2', 'soc2-CC6.2'] },
  { id: 'iso-10', frameworkId: 'iso27001', code: 'A.5.17', title: 'Authentication information', description: 'Authentication information protected and managed.', category: 'Organizational', severity: 'critical', status: 'compliant', evidenceRequired: ['Password policy', 'Credential storage', 'MFA implementation'], riskLevel: 10, mappings: ['pci-dss-8.2.4', 'nist-csf-PR.AC-1'] },
  { id: 'iso-11', frameworkId: 'iso27001', code: 'A.5.18', title: 'Access rights', description: 'Access rights established, documented, and reviewed.', category: 'Organizational', severity: 'high', status: 'partial', evidenceRequired: ['Access rights matrix', 'Review schedule', 'Segregation of duties'], riskLevel: 32, mappings: ['pci-dss-7.1', 'soc2-CC6.1'] },
  { id: 'iso-12', frameworkId: 'iso27001', code: 'A.5.19', title: 'Information security in supplier relationships', description: 'Supplier information security addressed in agreements.', category: 'Organizational', severity: 'high', status: 'partial', evidenceRequired: ['Vendor risk assessment', 'Contractual requirements', 'Audit rights'], riskLevel: 48, mappings: ['pci-dss-12.8', 'gdpr-art.28', 'soc2-CC9.2'] },
  { id: 'iso-13', frameworkId: 'iso27001', code: 'A.5.20', title: 'Addressing information security in supplier agreements', description: 'Information security requirements established in agreements.', category: 'Organizational', severity: 'high', status: 'partial', evidenceRequired: ['Security clauses', 'SLAs', 'Breach notification terms'], riskLevel: 44, mappings: ['gdpr-art.28'] },
  { id: 'iso-14', frameworkId: 'iso27001', code: 'A.5.21', title: 'Managing information security in ICT supply chain', description: 'ICT supply chain security managed.', category: 'Organizational', severity: 'high', status: 'not-assessed', evidenceRequired: ['Supply chain map', 'Vendor tiers', 'Continuity plans'], riskLevel: 52, mappings: ['nist-csf-SC.SC-1'] },
  { id: 'iso-15', frameworkId: 'iso27001', code: 'A.5.22', title: 'Managing information security in ICT service delivery', description: 'ICT service delivery monitored, reviewed, and managed.', category: 'Organizational', severity: 'medium', status: 'compliant', evidenceRequired: ['Service contracts', 'Performance metrics', 'SLA monitoring'], riskLevel: 18, mappings: ['soc2-CC7.1'] },
  { id: 'iso-16', frameworkId: 'iso27001', code: 'A.5.23', title: 'ICT readiness for business continuity', description: 'ICT readiness ensured for business continuity.', category: 'Organizational', severity: 'high', status: 'compliant', evidenceRequired: ['BCP documentation', 'DR tests', 'RTO/RPO targets'], riskLevel: 15, mappings: ['hipaa-164.308(a)(7)', 'pci-dss-9.5'] },
  { id: 'iso-17', frameworkId: 'iso27001', code: 'A.5.24', title: 'Information security event reporting', description: 'Events affecting information security reported promptly.', category: 'Organizational', severity: 'high', status: 'compliant', evidenceRequired: ['Event reporting procedure', 'Help desk integration', 'Escalation paths'], riskLevel: 12, mappings: ['iso27001-A.16', 'nist-csf-DE.AE-1'] },
  { id: 'iso-18', frameworkId: 'iso27001', code: 'A.5.25', title: 'Information security vulnerabilities reported', description: 'Vulnerabilities reported and acted upon.', category: 'Organizational', severity: 'high', status: 'compliant', evidenceRequired: ['Vulnerability management process', 'Patch management', 'CVE tracking'], riskLevel: 14, mappings: ['pci-dss-6.2', 'nist-csf-DE.CM-8'] },
  { id: 'iso-19', frameworkId: 'iso27001', code: 'A.5.26', title: 'Information security incident management', description: 'Incidents managed consistently using consistent processes.', category: 'Organizational', severity: 'critical', status: 'compliant', evidenceRequired: ['IR plan', 'Incident categories', 'Response team'], riskLevel: 12, mappings: ['soc2-CC7.2', 'nist-csf-RS.RP'] },
  { id: 'iso-20', frameworkId: 'iso27001', code: 'A.5.27', title: 'Assessment of information security', description: 'Effectiveness of ISMS evaluated regularly.', category: 'Organizational', severity: 'high', status: 'compliant', evidenceRequired: ['Internal audits', 'Management review', 'KPIs'], riskLevel: 16, mappings: ['soc2-CC5.1', 'pci-dss-11.3'] },
  { id: 'iso-21', frameworkId: 'iso27001', code: 'A.5.28', title: 'Compliance with policies and standards', description: 'Compliance with policies, standards, and requirements evaluated.', category: 'Organizational', severity: 'high', status: 'compliant', evidenceRequired: ['Compliance checks', 'Exception process', 'Evidence collection'], riskLevel: 14, mappings: [] },
  { id: 'iso-22', frameworkId: 'iso27001', code: 'A.5.29', title: 'Documentation of records', description: 'Records produced, controlled, and protected.', category: 'Organizational', severity: 'medium', status: 'compliant', evidenceRequired: ['Records management policy', 'Retention schedule', 'Archive procedures'], riskLevel: 10, mappings: ['gdpr-art.5(1)(e)'] },
  { id: 'iso-23', frameworkId: 'iso27001', code: 'A.5.30', title: 'Operational procedures', description: 'Operational procedures documented and available.', category: 'Organizational', severity: 'medium', status: 'compliant', evidenceRequired: ['Runbooks', 'SOPs', 'Knowledge base'], riskLevel: 8, mappings: [] },
  { id: 'iso-24', frameworkId: 'iso27001', code: 'A.5.33', title: 'Protection of records', description: 'Records protected from loss, destruction, falsification, unauthorized access.', category: 'Organizational', severity: 'medium', status: 'compliant', evidenceRequired: ['Record protection measures', 'Backup verification'], riskLevel: 10, mappings: ['hipaa-164.530(j)'] },
  { id: 'iso-25', frameworkId: 'iso27001', code: 'A.5.34', title: 'Privacy and protection of PII', description: 'Privacy and protection of PII ensured according to regulations.', category: 'Organizational', severity: 'critical', status: 'partial', evidenceRequired: ['Privacy policy', 'PII inventory', 'Consent mechanisms'], riskLevel: 42, mappings: ['gdpr-all', 'hipaa-privacy'] },
  { id: 'iso-26', frameworkId: 'iso27001', code: 'A.5.35', title: 'Independent review of information security', description: 'ISMS reviewed independently at planned intervals.', category: 'Organizational', severity: 'high', status: 'compliant', evidenceRequired: ['External audit reports', 'Certification status', 'Improvement actions'], riskLevel: 12, mappings: ['soc2-Type-II', 'pci-dss-QSA'] },
  { id: 'iso-27', frameworkId: 'iso27001', code: 'A.5.36', title: 'Compliance with cryptographic requirements', description: 'Cryptographic controls used in accordance with laws and regulations.', category: 'Organizational', severity: 'high', status: 'compliant', evidenceRequired: ['Crypto policy', 'Approved algorithms', 'Key lengths'], riskLevel: 10, mappings: ['pci-dss-3.5', 'nist-csf-PR.DS-1'] },
  { id: 'iso-28', frameworkId: 'iso27001', code: 'A.6.1', title: 'Screening', description: 'Background verification checks performed on candidates.', category: 'Human Resource', severity: 'high', status: 'compliant', evidenceRequired: ['Screening policy', 'Background check vendor', 'Check levels by role'], riskLevel: 12, mappings: ['soc2-CC1.4', 'pci-dss-8.4'] },
  { id: 'iso-29', frameworkId: 'iso27001', code: 'A.6.3', title: 'Terms and conditions of employment', description: 'Employment terms state responsibilities for information security.', category: 'Human Resource', severity: 'medium', status: 'compliant', evidenceRequired: ['Employment contracts', 'NDAs', 'Acceptable use policy'], riskLevel: 8, mappings: [] },
  { id: 'iso-30', frameworkId: 'iso27001', code: 'A.6.5', title: 'Responsibilities after termination', description: 'Information security responsibilities continue after termination.', category: 'Human Resource', severity: 'high', status: 'compliant', evidenceRequired: ['Termination checklist', 'Return of assets', 'Ongoing obligations'], riskLevel: 10, mappings: ['hipaa-164.308(a)(3)(iii)', 'pci-dss-8.3'] },
  { id: 'iso-31', frameworkId: 'iso27001', code: 'A.6.6', title: 'Confidentiality or non-disclosure agreements', description: 'NDAs reflecting organization\'s needs signed.', category: 'Human Resource', severity: 'medium', status: 'compliant', evidenceRequired: ['NDA template', 'Signed NDAs', 'NDA tracking'], riskLevel: 8, mappings: [] },
  { id: 'iso-32', frameworkId: 'iso27001', code: 'A.6.7', title: 'Remote working', description: 'Security measures implemented for remote working.', category: 'Human Resource', severity: 'high', status: 'partial', evidenceRequired: ['Remote work policy', 'Device requirements', 'Secure connectivity'], riskLevel: 38, mappings: ['nist-csf-PR.AC-3', 'pci-dss-1.1'] },
  { id: 'iso-33', frameworkId: 'iso27001', code: 'A.6.8', title: 'Information security awareness, education and training', description: 'Personnel receive awareness and training.', category: 'Human Resource', severity: 'high', status: 'compliant', evidenceRequired: ['Training program', 'Completion records', 'Phishing simulations'], riskLevel: 15, mappings: ['pci-dss-12.6', 'soc2-CC1.4'] },
  { id: 'iso-34', frameworkId: 'iso27001', code: 'A.7.1', title: 'Physical security perimeters', description: 'Perimeters secured against unauthorized access.', category: 'Physical Security', severity: 'high', status: 'compliant', evidenceRequired: ['Building security', 'Access badges', 'Visitor logs'], riskLevel: 12, mappings: ['pci-dss-9.1', 'hipaa-164.310(b)'] },
  { id: 'iso-35', frameworkId: 'iso27001', code: 'A.7.3', title: 'Securing offices, rooms and facilities', description: 'Offices, rooms, facilities secured and protected.', category: 'Physical Security', severity: 'high', status: 'compliant', evidenceRequired: ['Office security', 'Clean desk policy', 'Locking procedures'], riskLevel: 10, mappings: ['pci-dss-9.9'] },
  { id: 'iso-36', frameworkId: 'iso27001', code: 'A.7.6', title: 'Working in secure areas', description: 'Additional controls for secure areas.', category: 'Physical Security', severity: 'medium', status: 'compliant', evidenceRequired: ['Secure area procedures', 'Escort requirements'], riskLevel: 8, mappings: [] },
  { id: 'iso-37', frameworkId: 'iso27001', code: 'A.7.9', title: 'Security of assets off-premises', description: 'Assets off-premises protected appropriately.', category: 'Physical Security', severity: 'high', status: 'partial', evidenceRequired: ['Remote asset policy', 'Device encryption', 'Tracking mechanisms'], riskLevel: 35, mappings: ['nist-csf-PR.DS-2', 'pci-dss-9.3'] },
  { id: 'iso-38', frameworkId: 'iso27001', code: 'A.7.11', title: 'Supporting utilities', description: 'Utilities protected from failures and disruptions.', category: 'Physical Security', severity: 'high', status: 'compliant', evidenceRequired: ['UPS systems', 'Generator', 'Utility maintenance'], riskLevel: 12, mappings: ['hipaa-164.308(a)(7)(ii)(C)'] },
  { id: 'iso-39', frameworkId: 'iso27001', code: 'A.7.13', title: 'Cabling security', description: 'Power and data cabling protected from interception/damage.', category: 'Physical Security', severity: 'medium', status: 'compliant', evidenceRequired: ['Cable management', 'Fiber vs copper', 'Conduit usage'], riskLevel: 10, mappings: [] },
  { id: 'iso-40', frameworkId: 'iso27001', code: 'A.8.1', title: 'User endpoint devices', description: 'Information on user endpoints protected.', category: 'Technological', severity: 'high', status: 'compliant', evidenceRequired: ['Endpoint protection', 'MDM solution', 'Device encryption'], riskLevel: 14, mappings: ['pci-dss-1.4', 'nist-csf-PR.DS-2'] },
  { id: 'iso-41', frameworkId: 'iso27001', code: 'A.8.3', title: 'Termination and deactivation of assets', description: 'Assets reused, decommissioned, or disposed of properly.', category: 'Technological', severity: 'high', status: 'compliant', evidenceRequired: ['Disposal procedure', 'Wiping tools', 'Certificates of destruction'], riskLevel: 10, mappings: ['pci-dss-3.2', 'hipaa-164.310(d)(2)(i)'] },
  { id: 'iso-42', frameworkId: 'iso27001', code: 'A.8.7', title: 'Protection against malware', description: 'Malware protection implemented and maintained.', category: 'Technological', severity: 'critical', status: 'compliant', evidenceRequired: ['AV/EDR solution', 'Update frequency', 'Quarantine procedures'], riskLevel: 8, mappings: ['pci-dss-5.1', 'soc2-CC6.6'] },
  { id: 'iso-43', frameworkId: 'iso27001', code: 'A.8.8', title: 'Management of technical vulnerabilities', description: 'Timely information about vulnerabilities obtained and exposure evaluated.', category: 'Technological', severity: 'critical', status: 'partial', evidenceRequired: ['Vulnerability scanner', 'Patch management', 'Risk acceptance process'], riskLevel: 42, mappings: ['pci-dss-6.2', 'nist-csf-DE.CM-8'] },
  { id: 'iso-44', frameworkId: 'iso27001', code: 'A.8.9', title: 'Configuration management', description: 'Configurations set, documented, monitored, and reviewed.', category: 'Technological', severity: 'high', status: 'partial', evidenceRequired: ['CMDB', 'Baseline configs', 'Drift detection'], riskLevel: 38, mappings: ['pci-dss-2.2', 'nist-csf-PR.IP-1'] },
  { id: 'iso-45', frameworkId: 'iso27001', code: 'A.8.11', title: 'Data leakage prevention', description: 'Measures against data leakage implemented.', category: 'Technological', severity: 'high', status: 'partial', evidenceRequired: ['DLP solution', 'Data classification integration', 'Incident workflows'], riskLevel: 48, mappings: ['gdpr-art.32', 'hipaa-164.310(d)(1)'] },
  { id: 'iso-46', frameworkId: 'iso27001', code: 'A.8.12', title: 'Information backup', description: 'Appropriate backup copies made and tested.', category: 'Technological', severity: 'critical', status: 'compliant', evidenceRequired: ['Backup schedule', 'Restore tests', 'Offsite copies'], riskLevel: 12, mappings: ['hipaa-164.308(a)(7)(i)', 'pci-dss-9.5'] },
  { id: 'iso-47', frameworkId: 'iso27001', code: 'A.8.15', title: 'Logging', description: 'Logs produced, stored, protected, and analyzed.', category: 'Technological', severity: 'high', status: 'compliant', evidenceRequired: ['Logging policy', 'Log retention', 'Centralized logging'], riskLevel: 14, mappings: ['pci-dss-10.1', 'soc2-CC7.1'] },
  { id: 'iso-48', frameworkId: 'iso27001', code: 'A.8.19', title: 'Installation of software on operational systems', description: 'Software installation controlled.', category: 'Technological', severity: 'high', status: 'compliant', evidenceRequired: ['Software approval process', 'Whitelisting', 'Change management'], riskLevel: 12, mappings: ['pci-dss-6.4', 'nist-csf-PR.IP-12'] },
  { id: 'iso-49', frameworkId: 'iso27001', code: 'A.8.20', title: 'Security of networks', description: 'Networks secured and protected.', category: 'Technological', severity: 'critical', status: 'compliant', evidenceRequired: ['Network architecture', 'Segmentation', 'IDS/IPS'], riskLevel: 10, mappings: ['pci-dss-1.1', 'soc2-CC6.3'] },
  { id: 'iso-50', frameworkId: 'iso27001', code: 'A.8.21', title: 'Security of network services', description: 'Security mechanisms and service levels agreed and implemented.', category: 'Technological', severity: 'high', status: 'compliant', evidenceRequired: ['Network service agreements', 'SLAs', 'Security requirements'], riskLevel: 14, mappings: ['soc2-CC6.3'] },
  { id: 'iso-51', frameworkId: 'iso27001', code: 'A.8.22', title: 'Segregation of networks', description: 'Groups segregated, separated, and isolated.', category: 'Technological', severity: 'high', status: 'compliant', evidenceRequired: ['Network zones', 'VLANs', 'Firewall rules'], riskLevel: 12, mappings: ['pci-dss-1.3', 'hipaa-164.312(e)(1)'] },
  { id: 'iso-52', frameworkId: 'iso27001', code: 'A.8.23', title: 'Web filtering', description: 'Web access filtered to reduce exposure to attacks.', category: 'Technological', severity: 'medium', status: 'compliant', evidenceRequired: ['Web filter', 'Category blocking', 'Allow/block lists'], riskLevel: 10, mappings: [] },
  { id: 'iso-53', frameworkId: 'iso27001', code: 'A.8.24', title: 'Use of cryptography', description: 'Cryptography used to protect confidentiality/authenticity/integrity.', category: 'Technological', severity: 'critical', status: 'compliant', evidenceRequired: ['Encryption standards', 'Key management', 'TLS configuration'], riskLevel: 10, mappings: ['pci-dss-3.4', 'gdpr-art.32'] },
  { id: 'iso-54', frameworkId: 'iso27001', code: 'A.8.27', title: 'Exchange of information', description: 'Rules, procedures, and agreements for exchange of info.', category: 'Technological', severity: 'high', status: 'compliant', evidenceRequired: ['Secure transfer protocols', 'File sharing policy', 'Email security'], riskLevel: 12, mappings: ['pci-dss-4.1', 'hipaa-164.312(e)'] },
  { id: 'iso-55', frameworkId: 'iso27001', code: 'A.8.31', title: 'Separation of development, test and production environments', description: 'Development/test/production environments separated.', category: 'Technological', severity: 'high', status: 'compliant', evidenceRequired: ['Environment separation', 'Promotion process', 'Data masking'], riskLevel: 10, mappings: ['pci-dss-6.4.3', 'soc2-CC6.7'] }
];

// NIST CSF Controls
const NIST_CSF_CONTROLS: Omit<Control, 'evidenceUploaded'>[] = [
  { id: 'nist-1', frameworkId: 'nist-csf', code: 'ID.AM-1', title: 'Asset Inventory', description: 'Maintain an inventory of physical and software assets.', category: 'Identify', severity: 'critical', status: 'compliant', evidenceRequired: ['Asset inventory', 'Discovery tools', 'Ownership assignment'], riskLevel: 10, mappings: ['iso27001-A.5.9', 'pci-dss-1.1.2'] },
  { id: 'nist-2', frameworkId: 'nist-csf', code: 'ID.AM-2', title: 'Software Platform Inventory', description: 'Maintain an inventory of software platforms and applications.', category: 'Identify', severity: 'high', status: 'compliant', evidenceRequired: ['Application portfolio', 'License management', 'Version tracking'], riskLevel: 12, mappings: ['iso27001-A.8.9'] },
  { id: 'nist-3', frameworkId: 'nist-csf', code: 'ID.AM-3', title: 'Organizational Communication and Data Flow', description: 'Document data flows between systems and organizations.', category: 'Identify', severity: 'high', status: 'partial', evidenceRequired: ['Data flow diagrams', 'System interfaces', 'Data classification'], riskLevel: 35, mappings: ['gdpr-art.30', 'iso27001-A.5.12'] },
  { id: 'nist-4', frameworkId: 'nist-csf', code: 'ID.AM-4', title: 'External Information System Catalog', description: 'Maintain catalog of external information systems.', category: 'Identify', severity: 'medium', status: 'compliant', evidenceRequired: ['External system inventory', 'Vendor list', 'Integration points'], riskLevel: 15, mappings: ['iso27001-A.5.19'] },
  { id: 'nist-5', frameworkId: 'nist-csf', code: 'ID.AM-5', title: 'Resources Prioritized Based on Risk Classification', description: 'Prioritize resources based on risk classification.', category: 'Identify', severity: 'high', status: 'compliant', evidenceRequired: ['Risk-based prioritization', 'Criticality ratings'], riskLevel: 14, mappings: ['iso27001-A.5.12'] },
  { id: 'nist-6', frameworkId: 'nist-csf', code: 'ID.AM-6', title: 'Cybersecurity Roles and Responsibilities', description: 'Define cybersecurity roles and responsibilities.', category: 'Identify', severity: 'high', status: 'compliant', evidenceRequired: ['RACI matrix', 'Job descriptions', 'Org chart'], riskLevel: 10, mappings: ['iso27001-A.5.4', 'soc2-CC1.3'] },
  { id: 'nist-7', frameworkId: 'nist-csf', code: 'ID.GV-1', title: 'Organizational Cybersecurity Policy', description: 'Establish cybersecurity policy.', category: 'Identify', severity: 'critical', status: 'compliant', evidenceRequired: ['Cybersecurity policy', 'Policy approval', 'Distribution evidence'], riskLevel: 8, mappings: ['iso27001-A.5.1', 'pci-dss-12.1'] },
  { id: 'nist-8', frameworkId: 'nist-csf', code: 'ID.GV-2', title: 'Prioritization of Cybersecurity Objectives', description: 'Prioritize cybersecurity objectives.', category: 'Identify', severity: 'high', status: 'compliant', evidenceRequired: ['Strategic alignment', 'Objectives hierarchy', 'KPIs'], riskLevel: 12, mappings: ['iso27001-A.5.4'] },
  { id: 'nist-9', frameworkId: 'nist-csf', code: 'ID.GV-3', title: 'Legal and Regulatory Requirements', description: 'Understand legal and regulatory requirements.', category: 'Identify', severity: 'high', status: 'compliant', evidenceRequired: ['Compliance register', 'Regulatory mapping', 'Legal counsel input'], riskLevel: 15, mappings: ['gdpr-all', 'hipaa-all', 'pci-dss-all'] },
  { id: 'nist-10', frameworkId: 'nist-csf', code: 'ID.RA-1', title: 'Asset Vulnerability Identification', description: 'Identify and document asset vulnerabilities.', category: 'Identify', severity: 'critical', status: 'partial', evidenceRequired: ['Vulnerability scans', 'Penetration tests', 'Risk assessments'], riskLevel: 42, mappings: ['iso27001-A.5.7', 'pci-dss-6.2', '11.3'] },
  { id: 'nist-11', frameworkId: 'nist-csf', code: 'ID.RA-2', title: 'Threat Identification', description: 'Identify and document threat actors and vectors.', category: 'Identify', severity: 'critical', status: 'partial', evidenceRequired: ['Threat modeling', 'Threat intel feeds', 'Attack surface analysis'], riskLevel: 48, mappings: ['iso27001-A.5.7', 'soc2-CC2.2'] },
  { id: 'nist-12', frameworkId: 'nist-csf', code: 'ID.RA-3', title: 'Vulnerability Discovery and Analysis', description: 'Discover and analyze vulnerabilities.', category: 'Identify', severity: 'high', status: 'compliant', evidenceRequired: ['Vuln scanning tools', 'CVSS scoring', 'Remediation tracking'], riskLevel: 18, mappings: ['iso27001-A.8.8'] },
  { id: 'nist-13', frameworkId: 'nist-csf', code: 'ID.RA-5', title: 'Understanding Threats and Vulnerabilities', description: 'Understand threats and vulnerabilities to internal/external systems.', category: 'Identify', severity: 'high', status: 'compliant', evidenceRequired: ['Risk register', 'Threat landscape reports'], riskLevel: 16, mappings: ['iso27001-A.5.7'] },
  { id: 'nist-14', frameworkId: 'nist-csf', code: 'ID.RA-6', title: 'Risk Response Strategy', description: 'Develop risk response strategies.', category: 'Identify', severity: 'high', status: 'compliant', evidenceRequired: ['Risk treatment options', 'Acceptance criteria', 'Mitigation plans'], riskLevel: 14, mappings: ['iso27001-A.5.8'] },
  { id: 'nist-15', frameworkId: 'nist-csf', code: 'ID.RM-1', title: 'Risk Management Processes', description: 'Establish risk management processes.', category: 'Identify', severity: 'critical', status: 'compliant', evidenceRequired: ['RMF implementation', 'Risk tolerance', 'Governance structure'], riskLevel: 10, mappings: ['iso27001-A.5.7', 'soc2-CC2.1'] },
  { id: 'nist-16', frameworkId: 'nist-csf', code: 'PR.AC-1', title: 'Identities and Credentials Managed', description: 'Manage identities and credentials.', category: 'Protect', severity: 'critical', status: 'compliant', evidenceRequired: ['IAM system', 'Provisioning workflow', 'Credential policy'], riskLevel: 8, mappings: ['iso27001-A.5.9', 'pci-dss-8.2'] },
  { id: 'nist-17', frameworkId: 'nist-csf', code: 'PR.AC-3', title: 'Remote Access Securely Managed', description: 'Manage remote access securely.', category: 'Protect', severity: 'high', status: 'partial', evidenceRequired: ['VPN/ZTNA', 'MFA for remote', 'Session controls'], riskLevel: 38, mappings: ['iso27001-A.6.7', 'pci-dss-1.1'] },
  { id: 'nist-18', frameworkId: 'nist-csf', code: 'PR.AC-4', title: 'Access Permissions', description: 'Access permissions are managed.', category: 'Protect', severity: 'high', status: 'compliant', evidenceRequired: ['RBAC model', 'Access reviews', 'SoD enforcement'], riskLevel: 12, mappings: ['iso27001-A.5.18', 'soc2-CC6.1'] },
  { id: 'nist-19', frameworkId: 'nist-csf', code: 'PR.DS-1', title: 'Data-at-Protection', description: 'Protect data at rest.', category: 'Protect', severity: 'critical', status: 'compliant', evidenceRequired: ['Encryption at rest', 'Key management', 'Database encryption'], riskLevel: 10, mappings: ['iso27001-A.8.24', 'pci-dss-3.4'] },
  { id: 'nist-20', frameworkId: 'nist-csf', code: 'PR.DS-2', title: 'Data-in-Transit Protection', description: 'Protect data in transit.', category: 'Protect', severity: 'critical', status: 'compliant', evidenceRequired: ['TLS configuration', 'Certificate management', 'Protocol standards'], riskLevel: 8, mappings: ['iso27001-A.8.24', 'pci-dss-4.1'] },
  { id: 'nist-21', frameworkId: 'nist-csf', code: 'PR.DS-5', title: 'Protections Against Data Leaks', description: 'Implement protections against data leaks.', category: 'Protect', severity: 'high', status: 'partial', evidenceRequired: ['DLP solution', 'Data classification', 'Exit point controls'], riskLevel: 45, mappings: ['iso27001-A.8.11', 'gdpr-art.32'] },
  { id: 'nist-22', frameworkId: 'nist-csf', code: 'PR.DS-6', title: 'Data Integrity Verification', description: 'Verify integrity of data.', category: 'Protect', severity: 'high', status: 'compliant', evidenceRequired: ['Checksums', 'Hashing', 'Tamper detection'], riskLevel: 12, mappings: ['iso27001-A.12.2', 'hipaa-164.312(c)'] },
  { id: 'nist-23', frameworkId: 'nist-csf', code: 'PR.PT-1', title: 'Audit Log Management', description: 'Manage audit/log records.', category: 'Protect', severity: 'high', status: 'compliant', evidenceRequired: ['Centralized logging', 'Log retention', 'Log protection'], riskLevel: 14, mappings: ['iso27001-A.8.15', 'pci-dss-10.1'] },
  { id: 'nist-24', frameworkId: 'nist-csf', code: 'DE.AE-1', title: 'Network Protective Measures', description: 'Deploy protective measures for network.', category: 'Detect', severity: 'high', status: 'compliant', evidenceRequired: ['Firewall rules', 'IDS/IPS', 'Network monitoring'], riskLevel: 10, mappings: ['iso27001-A.8.20', 'pci-dss-1.1'] },
  { id: 'nist-25', frameworkId: 'nist-csf', code: 'DE.AE-3', title: 'Event Detection', description: 'Detect events.', category: 'Detect', severity: 'high', status: 'partial', evidenceRequired: ['SIEM deployment', 'Detection rules', 'Alert tuning'], riskLevel: 42, mappings: ['iso27001-A.8.15', 'soc2-CC7.1'] },
  { id: 'nist-26', frameworkId: 'nist-csf', code: 'DE.CM-1', title: 'Network Monitoring', description: 'Monitor networks for potential cyber events.', category: 'Detect', severity: 'high', status: 'compliant', evidenceRequired: ['Network monitoring tools', 'Traffic analysis', 'Anomaly detection'], riskLevel: 12, mappings: ['iso27001-A.8.20'] },
  { id: 'nist-27', frameworkId: 'nist-csf', code: 'DE.CM-4', title: 'Malicious Code Detection', description: 'Detect malicious code.', category: 'Detect', severity: 'critical', status: 'compliant', evidenceRequired: ['AV/EDR', 'Behavioral analysis', 'Sandboxing'], riskLevel: 8, mappings: ['iso27001-A.8.7', 'pci-dss-5.1'] },
  { id: 'nist-28', frameworkId: 'nist-csf', code: 'DE.CM-8', title: 'Vulnerability Scans', description: 'Perform vulnerability scans.', category: 'Detect', severity: 'high', status: 'compliant', evidenceRequired: ['Scanner configuration', 'Schedule', 'Report distribution'], riskLevel: 15, mappings: ['iso27001-A.8.8', 'pci-dss-11.2'] },
  { id: 'nist-29', frameworkId: 'nist-csf', code: 'RS.RP-1', title: 'Incident Response Plan', description: 'Execute incident response plan.', category: 'Respond', severity: 'critical', status: 'compliant', evidenceRequired: ['IR plan', 'Playbooks', 'Team roster'], riskLevel: 10, mappings: ['iso27001-A.5.26', 'soc2-CC7.2'] },
  { id: 'nist-30', frameworkId: 'nist-csf', code: 'RS.CO-3', title: 'Incident Coordination', description: 'Coordinate incident handling.', category: 'Respond', severity: 'high', status: 'compliant', evidenceRequired: ['Coordination procedures', 'Escalation matrix', 'Comms plan'], riskLevel: 12, mappings: ['iso27001-A.5.24'] },
  { id: 'nist-31', frameworkId: 'nist-csf', code: 'RC.RP-1', title: 'Recovery Plan Execution', description: 'Execute recovery plan.', category: 'Recover', severity: 'critical', status: 'compliant', evidenceRequired: ['DR plan', 'Recovery procedures', 'RTO/RPO targets'], riskLevel: 12, mappings: ['iso27001-A.5.23', 'hipaa-164.308(a)(7)'] },
  { id: 'nist-32', frameworkId: 'nist-csf', code: 'RC.RP-2', title: 'Recovery Plan Improvement', description: 'Improve recovery planning.', category: 'Recover', severity: 'high', status: 'compliant', evidenceRequired: ['Lessons learned', 'Plan updates', 'Testing feedback'], riskLevel: 14, mappings: ['iso27001-A.17'] }
];

// Combine all controls
const ALL_CONTROLS: Omit<Control, 'evidenceUploaded'>[] = [
  ...GDPR_CONTROLS,
  ...HIPAA_CONTROLS,
  ...PCI_DSS_CONTROLS,
  ...SOC2_CONTROLS,
  ...ISO27001_CONTROLS,
  ...NIST_CSF_CONTROLS
];

// Add evidence to controls
function getControls(): Control[] {
  return ALL_CONTROLS.map(control => ({
    ...control,
    evidenceUploaded: generateEvidence(control.id)
  }));
}

function generateEvidence(controlId: string): EvidenceItem[] {
  const statuses: ('approved' | 'pending' | 'rejected')[] = ['approved', 'pending'];
  const count = Math.floor(Math.random() * 3);
  
  const evidenceTypes = [
    { type: 'document/pdf', names: ['Policy Document.pdf', 'Procedure Manual.pdf', 'Evidence Report.pdf'] },
    { type: 'document/xlsx', names: ['Inventory Spreadsheet.xlsx', 'Risk Assessment.xlsx', 'Control Matrix.xlsx'] },
    { type: 'image/png', names: ['Screenshot.png', 'Configuration Proof.png', 'Dashboard Export.png'] },
    { type: 'text/plain', names: ['Configuration File.txt', 'Log Extract.txt', 'Script Output.txt'] }
  ];
  
  return Array.from({ length: count }, (_, i) => ({
    id: `ev-${controlId}-${i + 1}`,
    fileName: evidenceTypes[i % evidenceTypes.length].names[i % 3],
    type: evidenceTypes[i % evidenceTypes.length].type,
    uploadedAt: new Date(Date.now() - Math.random() * 90 * 24 * 60 * 60 * 1000).toISOString(),
    uploadedBy: ['admin@company.com', 'security@company.com', 'compliance@company.com'][i % 3],
    status: statuses[Math.floor(Math.random() * statuses.length)],
    size: Math.floor(Math.random() * 2000000) + 100000
  }));
}

// Mock scans
const SCANS: Scan[] = [
  {
    id: 'scan-001',
    name: 'Q1 2024 Compliance Assessment',
    frameworks: ['gdpr', 'hipaa', 'pci-dss'],
    status: 'completed',
    progress: 100,
    startedAt: '2024-01-15T08:00:00Z',
    completedAt: '2024-01-15T09:30:00Z',
    results: [
      { frameworkId: 'gdpr', score: 78, compliant: 156, partial: 34, nonCompliant: 12, notAssessed: 8, controls: [] },
      { frameworkId: 'hipaa', score: 85, compliant: 62, partial: 12, nonCompliant: 4, notAssessed: 0, controls: [] },
      { frameworkId: 'pci-dss', score: 92, compliant: 58, partial: 5, nonCompliant: 1, notAssessed: 0, controls: [] }
    ],
    overallScore: 85,
    totalControls: 241,
    compliantControls: 276,
    partialControls: 51,
    nonCompliantControls: 17
  },
  {
    id: 'scan-002',
    name: 'ISO 27001 Certification Prep',
    frameworks: ['iso27001'],
    status: 'completed',
    progress: 100,
    startedAt: '2024-02-20T10:00:00Z',
    completedAt: '2024-02-20T12:00:00Z',
    results: [
      { frameworkId: 'iso27001', score: 81, compliant: 88, partial: 18, nonCompliant: 8, notAssessed: 0, controls: [] }
    ],
    overallScore: 81,
    totalControls: 114,
    compliantControls: 88,
    partialControls: 18,
    nonCompliantControls: 8
  },
  {
    id: 'scan-003',
    name: 'SOC 2 Type II Readiness',
    frameworks: ['soc2'],
    status: 'running',
    progress: 67,
    startedAt: '2024-03-10T14:00:00Z',
    results: [],
    overallScore: 74,
    totalControls: 93,
    compliantControls: 65,
    partialControls: 18,
    nonCompliantControls: 10
  },
  {
    id: 'scan-004',
    name: 'Full Compliance Audit - All Frameworks',
    frameworks: ['gdpr', 'hipaa', 'pci-dss', 'soc2', 'iso27001', 'nist-csf'],
    status: 'scheduled',
    progress: 0,
    startedAt: '2024-04-01T09:00:00Z',
    results: [],
    overallScore: 0,
    totalControls: 556,
    compliantControls: 0,
    partialControls: 0,
    nonCompliantControls: 0
  }
];

// Mock remediation tasks
const REMEDIATION_TASKS: RemediationTask[] = [
  { id: 'task-001', controlId: 'gdpr-23', controlCode: 'Art. 44', title: 'Implement SCCs for International Transfers', description: 'Execute standard contractual clauses with all international vendors processing EU personal data', priority: 'critical', status: 'in-progress', assignedTo: 'legal@company.com', dueDate: '2024-05-15', estimatedHours: 40, actualHours: 25, progress: 62, createdAt: '2024-03-01T10:00:00Z', updatedAt: '2024-03-20T14:00:00Z' },
  { id: 'task-002', controlId: 'gdpr-10', controlCode: 'Art. 18', title: 'Implement Restriction Flags in Database', description: 'Add restriction flagging capability to customer database schema', priority: 'high', status: 'open', assignedTo: 'engineering@company.com', dueDate: '2024-06-01', estimatedHours: 80, progress: 0, createdAt: '2024-03-05T09:00:00Z', updatedAt: '2024-03-05T09:00:00Z' },
  { id: 'task-003', controlId: 'pci-2', controlCode: 'Req. 2', title: 'Complete Server Hardening Initiative', description: 'Apply CIS benchmarks to all production servers', priority: 'critical', status: 'in-progress', assignedTo: 'ops@company.com', dueDate: '2024-04-30', estimatedHours: 120, actualHours: 75, progress: 63, createdAt: '2024-02-15T08:00:00Z', updatedAt: '2024-03-22T16:00:00Z' },
  { id: 'task-004', controlId: 'iso-43', controlCode: 'A.8.8', title: 'Automate Vulnerability Patching', description: 'Implement automated patch management for critical vulnerabilities', priority: 'high', status: 'testing', assignedTo: 'security@company.com', dueDate: '2024-04-15', estimatedHours: 60, actualHours: 48, progress: 80, createdAt: '2024-02-20T11:00:00Z', updatedAt: '2024-03-25T10:00:00Z' },
  { id: 'task-005', controlId: 'hipaa-16', controlCode: '164.310(a)(2)', title: 'Update Disaster Recovery Plan', description: 'Revise DR plan to include RTO/RPO targets and test results', priority: 'high', status: 'open', assignedTo: 'it@company.com', dueDate: '2024-05-30', estimatedHours: 40, progress: 0, createdAt: '2024-03-10T14:00:00Z', updatedAt: '2024-03-10T14:00:00Z' },
  { id: 'task-006', controlId: 'soc2-7', controlCode: 'CC3.2', title: 'Enhance Change Management Process', description: 'Implement formal CAB process with emergency change procedures', priority: 'medium', status: 'open', assignedTo: 'pmo@company.com', dueDate: '2024-07-01', estimatedHours: 60, progress: 0, createdAt: '2024-03-12T09:00:00Z', updatedAt: '2024-03-12T09:00:00Z' },
  { id: 'task-007', controlId: 'pci-10', controlCode: 'Req. 10', title: 'Enhance SIEM Correlation Rules', description: 'Add additional correlation rules for PCI-specific threat patterns', priority: 'high', status: 'in-progress', assignedTo: 'soc@company.com', dueDate: '2024-04-20', estimatedHours: 35, actualHours: 18, progress: 51, createdAt: '2024-03-08T10:00:00Z', updatedAt: '2024-03-24T11:00:00Z' },
  { id: 'task-008', controlId: 'iso-37', controlCode: 'A.7.9', title: 'Implement Device Encryption Policy', description: 'Ensure all laptops and mobile devices have full disk encryption enabled', priority: 'medium', status: 'completed', assignedTo: 'helpdesk@company.com', dueDate: '2024-03-15', estimatedHours: 20, actualHours: 22, progress: 100, createdAt: '2024-02-01T08:00:00Z', updatedAt: '2024-03-14T16:00:00Z' }
];

// Mock policies
const POLICIES: PolicyDocument[] = [
  { id: 'pol-001', title: 'Information Security Policy', version: '3.2', category: 'Governance', frameworks: ['iso27001', 'soc2', 'nist-csf'], status: 'approved', owner: 'CISO', lastReviewed: '2024-01-15', nextReview: '2025-01-15', description: 'Overarching policy governing information security across the organization.' },
  { id: 'pol-002', title: 'Data Protection Policy (GDPR)', version: '2.1', category: 'Privacy', frameworks: ['gdpr', 'iso27001'], status: 'approved', owner: 'DPO', lastReviewed: '2024-02-01', nextReview: '2025-02-01', description: 'Policy governing processing of personal data in accordance with GDPR.' },
  { id: 'pol-003', title: 'HIPAA Privacy and Security Policies', version: '4.0', category: 'Healthcare', frameworks: ['hipaa'], status: 'approved', owner: 'Privacy Officer', lastReviewed: '2024-02-20', nextReview: '2025-02-20', description: 'Comprehensive HIPAA Privacy and Security Rule policies.' },
  { id: 'pol-004', title: 'PCI-DSS Payment Card Handling Policy', version: '2.5', category: 'Payment', frameworks: ['pci-dss'], status: 'review', owner: 'CFO', lastReviewed: '2024-03-01', nextReview: '2024-09-01', description: 'Policy for handling, storing, and transmitting payment card data.' },
  { id: 'pol-005', title: 'Acceptable Use Policy', version: '2.0', category: 'General', frameworks: ['iso27001', 'soc2', 'nist-csf'], status: 'approved', owner: 'HR Director', lastReviewed: '2024-01-10', nextReview: '2025-01-10', description: 'Defines acceptable use of company IT resources.' },
  { id: 'pol-006', title: 'Incident Response Plan', version: '3.1', category: 'Operations', frameworks: ['iso27001', 'soc2', 'nist-csf', 'pci-dss'], status: 'approved', owner: 'CSIRT Lead', lastReviewed: '2024-03-01', nextReview: '2024-09-01', description: 'Procedures for detecting, responding to, and recovering from security incidents.' },
  { id: 'pol-007', title: 'Vendor Risk Management Policy', version: '1.5', category: 'Third Party', frameworks: ['iso27001', 'soc2', 'pci-dss'], status: 'draft', owner: 'Procurement', lastReviewed: '2024-02-15', nextReview: '2024-08-15', description: 'Policy for assessing and managing third-party vendor security risks.' },
  { id: 'pol-008', title: 'Business Continuity Plan', version: '2.3', category: 'Operations', frameworks: ['iso27001', 'hipaa', 'soc2'], status: 'approved', owner: 'COO', lastReviewed: '2024-02-28', nextReview: '2024-08-28', description: 'Plan for maintaining business operations during disruptions.' },
  { id: 'pol-009', title: 'Data Retention and Disposal Policy', version: '1.8', category: 'Data Governance', frameworks: ['gdpr', 'hipaa', 'iso27001'], status: 'approved', owner: 'Records Manager', lastReviewed: '2024-01-20', nextReview: '2025-01-20', description: 'Guidelines for retaining and disposing of data in compliance with regulations.' },
  { id: 'pol-010', title: 'Access Control Policy', version: '2.2', category: 'Security', frameworks: ['iso27001', 'soc2', 'pci-dss', 'nist-csf', 'hipaa'], status: 'approved', owner: 'IAM Team Lead', lastReviewed: '2024-03-05', nextReview: '2024-09-05', description: 'Policy governing user access to systems and data.' }
];

// Mock audit trail
const AUDIT_TRAIL: AuditTrailEntry[] = [
  { id: 'audit-001', timestamp: '2024-03-25T14:32:00Z', userId: 'admin@company.com', action: 'SCAN_STARTED', resourceType: 'scan', resourceId: 'scan-003', details: 'Started SOC 2 Type II Readiness scan', ipAddress: '192.168.1.100' },
  { id: 'audit-002', timestamp: '2024-03-25T14:15:00Z', userId: 'security@company.com', action: 'CONTROL_STATUS_UPDATED', resourceType: 'control', resourceId: 'iso-43', details: 'Changed A.8.8 status from non-compliant to partial', ipAddress: '192.168.1.105' },
  { id: 'audit-003', timestamp: '2024-03-25T13:45:00Z', userId: 'compliance@company.com', action: 'EVIDENCE_UPLOADED', resourceType: 'evidence', resourceId: 'ev-pci-10-1', details: 'Uploaded vulnerability scan report for Req. 10', ipAddress: '192.168.1.110' },
  { id: 'audit-004', timestamp: '2024-03-25T12:20:00Z', userId: 'legal@company.com', action: 'REMEDIATION_TASK_UPDATED', resourceType: 'task', resourceId: 'task-001', details: 'Updated task progress to 62%', ipAddress: '192.168.1.115' },
  { id: 'audit-005', timestamp: '2024-03-25T11:00:00Z', userId: 'dpo@company.com', action: 'POLICY_REVIEWED', resourceType: 'policy', resourceId: 'pol-002', details: 'Completed annual review of Data Protection Policy', ipAddress: '192.168.1.120' },
  { id: 'audit-006', timestamp: '2024-03-24T16:45:00Z', userId: 'admin@company.com', action: 'SCAN_COMPLETED', resourceType: 'scan', resourceId: 'scan-002', details: 'ISO 27001 Certification Prep scan completed with score 81%', ipAddress: '192.168.1.100' },
  { id: 'audit-007', timestamp: '2024-03-24T15:30:00Z', userId: 'security@company.com', action: 'CONTROL_STATUS_UPDATED', resourceType: 'control', resourceId: 'pci-6', details: 'Changed Req. 6 status from non-compliant to partial', ipAddress: '192.168.1.105' },
  { id: 'audit-008', timestamp: '2024-03-24T14:10:00Z', userId: 'ops@company.com', action: 'REMEDIATION_TASK_COMPLETED', resourceType: 'task', resourceId: 'task-008', details: 'Completed device encryption policy implementation', ipAddress: '192.168.1.125' },
  { id: 'audit-009', timestamp: '2024-03-23T10:00:00Z', userId: 'ciso@company.com', action: 'REPORT_GENERATED', resourceType: 'report', resourceId: 'rpt-q1-2024', details: 'Generated Q1 2024 Executive Summary Report', ipAddress: '192.168.1.130' },
  { id: 'audit-010', timestamp: '2024-03-22T09:30:00Z', userId: 'admin@company.com', action: 'USER_LOGIN', resourceType: 'user', resourceId: 'admin', details: 'Successful login from corporate network', ipAddress: '192.168.1.100' }
];

// Generate gap analysis
function generateGapAnalysis(frameworkId?: string): GapAnalysis[] {
  const frameworks = frameworkId ? [frameworkId] : FRAMEWORKS.map(f => f.id);
  
  return frameworks.map(fid => {
    const controls = ALL_CONTROLS.filter(c => c.frameworkId === fid);
    const gaps = controls.filter(c => c.status !== 'compliant').map(c => ({
      controlId: c.id,
      code: c.code,
      title: c.title,
      currentStatus: c.status,
      targetStatus: 'compliant',
      gapDescription: c.remediation || `Implementation needed for ${c.code}: ${c.title}`,
      effort: c.severity === 'critical' ? 'high' : c.severity === 'high' ? 'medium' : 'low' as 'low' | 'medium' | 'high',
      priority: c.riskLevel
    }));
    
    return {
      frameworkId: fid,
      totalGaps: gaps.length,
      criticalGaps: gaps.filter(g => g.priority >= 70).length,
      highGaps: gaps.filter(g => g.priority >= 50 && g.priority < 70).length,
      mediumGaps: gaps.filter(g => g.priority >= 30 && g.priority < 50).length,
      lowGaps: gaps.filter(g => g.priority < 30).length,
      gaps: gaps.slice(0, 20)
    };
  });
}

// Generate risk assessment
function generateRiskAssessment(frameworkId?: string): RiskAssessment[] {
  const frameworks = frameworkId ? [frameworkId] : FRAMEWORKS.map(f => f.id);
  
  return frameworks.map(fid => {
    const controls = ALL_CONTROLS.filter(c => c.frameworkId === fid && c.status !== 'compliant');
    
    const risks: RiskItem[] = controls.map(c => ({
      controlId: c.id,
      code: c.code,
      title: c.title,
      likelihood: Math.min(10, Math.ceil(c.riskLevel / 10)),
      impact: c.severity === 'critical' ? 10 : c.severity === 'high' ? 8 : c.severity === 'medium' ? 5 : 3,
      riskScore: c.riskLevel,
      category: c.category,
      mitigation: c.remediation || `Implement controls for ${c.code}`
    }));
    
    return {
      id: `ra-${fid}`,
      frameworkId: fid,
      controlCount: controls.length,
      highRiskCount: risks.filter(r => r.riskScore >= 70).length,
      mediumRiskCount: risks.filter(r => r.riskScore >= 40 && r.riskScore < 70).length,
      lowRiskCount: risks.filter(r => r.riskScore < 40).length,
      risks: risks.sort((a, b) => b.riskScore - a.riskScore).slice(0, 25)
    };
  });
}

// Generate dashboard metrics
function getDashboardMetrics(): DashboardMetrics {
  const now = new Date();
  const trendData: TrendPoint[] = [];
  
  for (let i = 11; i >= 0; i--) {
    const date = new Date(now.getFullYear(), now.getMonth() - i, 1);
    trendData.push({
      date: date.toISOString().split('T')[0],
      score: 70 + Math.floor(Math.random() * 20) + (12 - i) * 0.5
    });
  }
  
  const frameworkScores: FrameworkScore[] = FRAMEWORKS.map((f, idx) => {
    const baseScore = [78, 85, 92, 74, 81, 79][idx];
    return {
      frameworkId: f.id,
      frameworkName: f.name,
      score: baseScore + Math.floor(Math.random() * 5),
      change: Math.floor(Math.random() * 6) - 2
    };
  });
  
  return {
    totalScans: SCANS.length,
    activeScans: SCANS.filter(s => s.status === 'running').length,
    averageScore: Math.round(frameworkScores.reduce((a, b) => a + b.score, 0) / frameworkScores.length),
    criticalIssues: ALL_CONTROLS.filter(c => c.severity === 'critical' && c.status !== 'compliant').length,
    openRemediations: REMEDIATION_TASKS.filter(t => t.status !== 'completed').length,
    policiesDueForReview: POLICIES.filter(p => new Date(p.nextReview) <= new Date(now.getTime() + 90 * 24 * 60 * 60 * 1000)).length,
    lastScanDate: SCANS.find(s => s.status === 'completed')?.startedAt || now.toISOString(),
    trendData,
    frameworkScores
  };
}

// ============== ROUTES ==============

const server = serve({
  port: PORT,
  async fetch(req) {
    const url = new URL(req.url);
    const path = url.pathname;
    const method = req.method;

    // CORS headers
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Content-Type': 'application/json'
    };

    // Handle preflight
    if (method === 'OPTIONS') {
      return new Response(null, { headers: corsHeaders });
    }

    try {
      // GET / - Service Info
      if (path === '/' && method === 'GET') {
        return Response.json({
          service: 'Compliance Scanner',
          version: '1.0.0',
          description: 'Multi-framework compliance auditing tool supporting GDPR, HIPAA, PCI-DSS, SOC2, ISO 27001, NIST CSF',
          port: PORT,
          endpoints: [
            '/api/health',
            '/api/frameworks',
            '/api/scan/start',
            '/api/scans',
            '/api/scans/:id',
            '/api/controls',
            '/api/controls/:framework',
            '/api/controls/:id',
            '/api/gap-analysis',
            '/api/risk-assessment',
            '/api/report/compliance',
            '/api/report/executive',
            '/api/remediation',
            '/api/policies',
            '/api/audit-trail',
            '/api/dashboard/metrics'
          ],
          supportedFrameworks: FRAMEWORKS.map(f => f.id),
          timestamp: new Date().toISOString()
        }, { headers: corsHeaders });
      }

      // GET /api/health - Health Check
      if (path === '/api/health' && method === 'GET') {
        return Response.json({
          status: 'healthy',
          uptime: process.uptime(),
          memory: {
            used: Math.round(process.memoryUsage().heapUsed / 1024 / 1024),
            total: Math.round(process.memoryUsage().heapTotal / 1024 / 1024)
          },
          timestamp: new Date().toISOString()
        }, { headers: corsHeaders });
      }

      // GET /api/frameworks - Available Frameworks
      if (path === '/api/frameworks' && method === 'GET') {
        return Response.json({
          frameworks: FRAMEWORKS,
          total: FRAMEWORKS.length
        }, { headers: corsHeaders });
      }

      // POST /api/scan/start - Start New Scan
      if (path === '/api/scan/start' && method === 'POST') {
        const body = await req.json();
        const newScan: Scan = {
          id: `scan-${String(SCANS.length + 1).padStart(3, '0')}`,
          name: body.name || `Scan ${new Date().toLocaleDateString()}`,
          frameworks: body.frameworks || ['gdpr'],
          status: 'running',
          progress: 0,
          startedAt: new Date().toISOString(),
          results: [],
          overallScore: 0,
          totalControls: body.frameworks?.reduce((acc: number, fid: string) => 
            acc + ALL_CONTROLS.filter(c => c.frameworkId === fid).length, 0) || 0,
          compliantControls: 0,
          partialControls: 0,
          nonCompliantControls: 0
        };
        
        SCANS.unshift(newScan);
        
        // Simulate scan completion after delay
        setTimeout(() => {
          const scanIdx = SCANS.findIndex(s => s.id === newScan.id);
          if (scanIdx !== -1) {
            SCANS[scanIdx].status = 'completed';
            SCANS[scanIdx].progress = 100;
            SCANS[scanIdx].completedAt = new Date().toISOString();
            
            // Generate mock results
            SCANS[scanIdx].results = newScan.frameworks.map(fid => {
              const controls = ALL_CONTROLS.filter(c => c.frameworkId === fid);
              const compliant = controls.filter(c => c.status === 'compliant').length;
              const partial = controls.filter(c => c.status === 'partial').length;
              const nonCompliant = controls.filter(c => c.status === 'non-compliant').length;
              
              return {
                frameworkId: fid,
                score: Math.round(((compliant * 100) + (partial * 50)) / controls.length),
                compliant,
                partial,
                nonCompliant,
                notAssessed: controls.filter(c => c.status === 'not-assessed').length,
                controls: []
              };
            });
            
            SCANS[scanIdx].overallScore = Math.round(
              SCANS[scanIdx].results.reduce((a, r) => a + r.score, 0) / SCANS[scanIdx].results.length
            );
          }
        }, 30000); // 30 seconds simulation
        
        return Response.json({
          success: true,
          scan: newScan,
          message: 'Scan initiated successfully'
        }, { status: 201, headers: corsHeaders });
      }

      // GET /api/scans - List Scans
      if (path === '/api/scans' && method === 'GET') {
        const limit = parseInt(url.searchParams.get('limit') || '20');
        const offset = parseInt(url.searchParams.get('offset') || '0');
        const status = url.searchParams.get('status');
        
        let filteredScans = [...SCANS];
        if (status) {
          filteredScans = filteredScans.filter(s => s.status === status);
        }
        
        return Response.json({
          scans: filteredScans.slice(offset, offset + limit),
          total: filteredScans.length,
          pagination: { limit, offset, hasMore: offset + limit < filteredScans.length }
        }, { headers: corsHeaders });
      }

      // GET /api/scans/:id - Scan Detail
      if (path.match(/^\/api\/scans\//) && method === 'GET') {
        const scanId = path.split('/')[3];
        const scan = SCANS.find(s => s.id === scanId);
        
        if (!scan) {
          return Response.json({ error: 'Scan not found' }, { status: 404, headers: corsHeaders });
        }
        
        return Response.json({ scan }, { headers: corsHeaders });
      }

      // DELETE /api/scans/:id - Delete Scan
      if (path.match(/^\/api\/scans\//) && method === 'DELETE') {
        const scanId = path.split('/')[3];
        const scanIdx = SCANS.findIndex(s => s.id === scanId);
        
        if (scanIdx === -1) {
          return Response.json({ error: 'Scan not found' }, { status: 404, headers: corsHeaders });
        }
        
        SCANS.splice(scanIdx, 1);
        return Response.json({ success: true, message: 'Scan deleted' }, { headers: corsHeaders });
      }

      // GET /api/controls - All Controls
      if (path === '/api/controls' && method === 'GET') {
        const framework = url.searchParams.get('framework');
        const status = url.searchParams.get('status');
        const severity = url.searchParams.get('severity');
        const search = url.searchParams.get('search');
        const page = parseInt(url.searchParams.get('page') || '1');
        const pageSize = parseInt(url.searchParams.get('pageSize') || '50');
        
        let controls = getControls();
        
        if (framework) {
          controls = controls.filter(c => c.frameworkId === framework);
        }
        if (status) {
          controls = controls.filter(c => c.status === status);
        }
        if (severity) {
          controls = controls.filter(c => c.severity === severity);
        }
        if (search) {
          const searchLower = search.toLowerCase();
          controls = controls.filter(c => 
            c.code.toLowerCase().includes(searchLower) ||
            c.title.toLowerCase().includes(searchLower) ||
            c.description.toLowerCase().includes(searchLower)
          );
        }
        
        const total = controls.length;
        const start = (page - 1) * pageSize;
        const paginatedControls = controls.slice(start, start + pageSize);
        
        return Response.json({
          controls: paginatedControls,
          total,
          pagination: { page, pageSize, totalPages: Math.ceil(total / pageSize), hasMore: start + pageSize < total }
        }, { headers: corsHeaders });
      }

      // GET /api/controls/:framework - Controls by Framework
      if (path.match(/^\/api\/controls\/(gdpr|hipaa|pci-dss|soc2|iso27001|nist-csf)$/) && method === 'GET') {
        const frameworkId = path.split('/')[3];
        const controls = getControls().filter(c => c.frameworkId === frameworkId);
        
        const summary = {
          framework: FRAMEWORKS.find(f => f.id === frameworkId),
          total: controls.length,
          byStatus: {
            compliant: controls.filter(c => c.status === 'compliant').length,
            partial: controls.filter(c => c.status === 'partial').length,
            'non-compliant': controls.filter(c => c.status === 'non-compliant').length,
            'not-assessed': controls.filter(c => c.status === 'not-assessed').length,
            'not-applicable': controls.filter(c => c.status === 'not-applicable').length
          },
          bySeverity: {
            critical: controls.filter(c => c.severity === 'critical').length,
            high: controls.filter(c => c.severity === 'high').length,
            medium: controls.filter(c => c.severity === 'medium').length,
            low: controls.filter(c => c.severity === 'low').length
          },
          controls
        };
        
        return Response.json(summary, { headers: corsHeaders });
      }

      // GET /api/controls/:id - Control Detail
      if (path.match(/^\/api\/controls\/[^/]+$/) && !path.match(/\/(gdpr|hipaa|pci-dss|soc2|iso27001|nist-csf)/) && method === 'GET') {
        const controlId = path.split('/')[3];
        const control = getControls().find(c => c.id === controlId);
        
        if (!control) {
          return Response.json({ error: 'Control not found' }, { status: 404, headers: corsHeaders });
        }
        
        const framework = FRAMEWORKS.find(f => f.id === control.frameworkId);
        const relatedControls = getControls()
          .filter(c => c.mappings.includes(control.code) || control.mappings.includes(c.code))
          .slice(0, 10);
        
        return Response.json({
          control,
          framework,
          relatedControls,
          evidenceStats: {
            total: control.evidenceUploaded.length,
            approved: control.evidenceUploaded.filter(e => e.status === 'approved').length,
            pending: control.evidenceUploaded.filter(e => e.status === 'pending').length,
            rejected: control.evidenceUploaded.filter(e => e.status === 'rejected').length
          }
        }, { headers: corsHeaders });
      }

      // PUT /api/controls/:id/status - Update Control Status
      if (path.match(/^\/api\/controls\/[^/]+\/status/) && method === 'PUT') {
        const controlId = path.split('/')[3];
        const body = await req.json();
        const controls = getControls();
        const controlIdx = controls.findIndex(c => c.id === controlId);
        
        if (controlIdx === -1) {
          return Response.json({ error: 'Control not found' }, { status: 404, headers: corsHeaders });
        }
        
        const validStatuses = ['compliant', 'partial', 'non-compliant', 'not-assessed', 'not-applicable'];
        if (!validStatuses.includes(body.status)) {
          return Response.json({ error: 'Invalid status value' }, { status: 400, headers: corsHeaders });
        }
        
        // Update would happen here in real implementation
        
        return Response.json({
          success: true,
          controlId,
          previousStatus: controls[controlIdx].status,
          newStatus: body.status,
          updatedBy: body.updatedBy || 'system',
          timestamp: new Date().toISOString()
        }, { headers: corsHeaders });
      }

      // POST /api/controls/:id/evidence - Upload Evidence
      if (path.match(/^\/api\/controls\/[^/]+\/evidence/) && method === 'POST') {
        const controlId = path.split('/')[3];
        const body = await req.json();
        const control = getControls().find(c => c.id === controlId);
        
        if (!control) {
          return Response.json({ error: 'Control not found' }, { status: 404, headers: corsHeaders });
        }
        
        const newEvidence: EvidenceItem = {
          id: `ev-${controlId}-${Date.now()}`,
          fileName: body.fileName || 'uploaded_file.pdf',
          type: body.type || 'application/pdf',
          uploadedAt: new Date().toISOString(),
          uploadedBy: body.uploadedBy || 'user@company.com',
          status: 'pending',
          size: body.size || 0
        };
        
        return Response.json({
          success: true,
          evidence: newEvidence,
          message: 'Evidence uploaded successfully, pending review'
        }, { status: 201, headers: corsHeaders });
      }

      // GET /api/gap-analysis - Gap Analysis
      if (path === '/api/gap-analysis' && method === 'GET') {
        const framework = url.searchParams.get('framework');
        const analyses = generateGapAnalysis(framework || undefined);
        
        return Response.json({
          analyses,
          summary: {
            totalGaps: analyses.reduce((a, ana) => a + ana.totalGaps, 0),
            criticalGaps: analyses.reduce((a, ana) => a + ana.criticalGaps, 0),
            highGaps: analyses.reduce((a, ana) => a + ana.highGaps, 0),
            mediumGaps: analyses.reduce((a, ana) => a + ana.mediumGaps, 0),
            lowGaps: analyses.reduce((a, ana) => a + ana.lowGaps, 0)
          }
        }, { headers: corsHeaders });
      }

      // GET /api/risk-assessment - Risk Assessment
      if (path === '/api/risk-assessment' && method === 'GET') {
        const framework = url.searchParams.get('framework');
        const assessments = generateRiskAssessment(framework || undefined);
        
        return Response.json({
          assessments,
          summary: {
            totalRisks: assessments.reduce((a, ra) => a + ra.controlCount, 0),
            highRiskTotal: assessments.reduce((a, ra) => a + ra.highRiskCount, 0),
            mediumRiskTotal: assessments.reduce((a, ra) => a + ra.mediumRiskCount, 0),
            lowRiskTotal: assessments.reduce((a, ra) => a + ra.lowRiskCount, 0),
            avgRiskScore: Math.round(
              assessments.flatMap(ra => ra.risks).reduce((a, r) => a + r.riskScore, 0) / 
              assessments.flatMap(ra => ra.risks).length
            )
          }
        }, { headers: corsHeaders });
      }

      // GET /api/report/compliance - Compliance Report
      if (path === '/api/report/compliance' && method === 'GET') {
        const format = url.searchParams.get('format') || 'json';
        const framework = url.searchParams.get('framework');
        
        const report = {
          generatedAt: new Date().toISOString(),
          reportPeriod: {
            from: new Date(Date.now() - 90 * 24 * 60 * 60 * 1000).toISOString(),
            to: new Date().toISOString()
          },
          executiveSummary: {
            overallComplianceScore: 82,
            frameworksAssessed: framework ? [framework] : FRAMEWORKS.map(f => f.id),
            totalControls: framework ? ALL_CONTROLS.filter(c => c.frameworkId === framework).length : ALL_CONTROLS.length,
            compliantPercentage: 68,
            issuesRequiringAttention: 47,
            criticalFindings: 8
          },
          frameworkDetails: (framework ? [framework] : FRAMEWORKS.map(f => f.id)).map(fid => {
            const controls = ALL_CONTROLS.filter(c => c.frameworkId === fid);
            const fw = FRAMEWORKS.find(f => f.id === fid)!;
            return {
              framework: fw.name,
              version: fw.version,
              totalControls: controls.length,
              scores: {
                overall: Math.round((controls.filter(c => c.status === 'compliant').length * 100 + 
                  controls.filter(c => c.status === 'partial').length * 50) / controls.length),
                compliant: controls.filter(c => c.status === 'compliant').length,
                partial: controls.filter(c => c.status === 'partial').length,
                nonCompliant: controls.filter(c => c.status === 'non-compliant').length,
                notAssessed: controls.filter(c => c.status === 'not-assessed').length
              },
              criticalIssues: controls.filter(c => c.severity === 'critical' && c.status !== 'compliant')
            };
          }),
          recommendations: [
            { priority: 'critical', item: 'Implement standard contractual clauses for international data transfers (GDPR Art. 44)' },
            { priority: 'high', item: 'Complete server hardening initiative with CIS benchmarks (PCI-DSS Req. 2)' },
            { priority: 'high', item: 'Automate vulnerability patching workflow (ISO 27001 A.8.8)' },
            { priority: 'medium', item: 'Enhance SIEM correlation rules for PCI patterns (PCI-DSS Req. 10)' },
            { priority: 'medium', item: 'Update disaster recovery plan with latest RTO/RPO targets (HIPAA 164.310)' }
          ]
        };
        
        if (format === 'json') {
          return Response.json(report, { headers: corsHeaders });
        } else {
          return Response.json({ 
            message: 'Export format requested', 
            format,
            downloadUrl: `/api/download/report-${Date.now()}.${format}` 
          }, { headers: corsHeaders });
        }
      }

      // GET /api/report/executive - Executive Summary
      if (path === '/api/report/executive' && method === 'GET') {
        const executiveSummary = {
          generatedAt: new Date().toISOString(),
          preparedFor: 'Executive Leadership Team',
          keyMetrics: {
            overallComplianceHealth: 'Good',
            complianceScore: 82,
            scoreTrend: '+5%',
            frameworksInScope: 6,
            totalControlsMonitored: 556,
            controlsCompliant: 380,
            controlsWithIssues: 176,
            criticalActionsRequired: 8,
            daysUntilNextAudit: 127
          },
          frameworkStatus: FRAMEWORKS.map((f, idx) => {
            const scores = [78, 85, 92, 74, 81, 79];
            return {
              framework: f.name,
              score: scores[idx],
              status: scores[idx] >= 90 ? 'Excellent' : scores[idx] >= 80 ? 'Good' : scores[idx] >= 70 ? 'Fair' : 'Needs Attention',
              change: '+2%',
              lastAssessed: f.lastUpdated
            };
          }),
          topRisks: [
            { rank: 1, title: 'International Data Transfer Non-Compliance', framework: 'GDPR', potentialFine: '€20M or 4% revenue', status: 'In Progress' },
            { rank: 2, title: 'Server Configuration Weaknesses', framework: 'PCI-DSS', potentialFine: '$100K-$500K', status: 'In Progress' },
            { rank: 3, title: 'Vulnerability Management Gaps', framework: 'ISO 27001', potentialFine: 'Certification Risk', status: 'In Progress' },
            { rank: 4, title: 'DR Plan Outdated', framework: 'HIPAA', potentialFine: '$50K-$250K', status: 'Open' },
            { rank: 5, title: 'Change Control Improvements Needed', framework: 'SOC 2', potentialFine: 'Audit Finding', status: 'Open' }
          ],
          remediationProgress: {
            totalTasks: REMEDIATION_TASKS.length,
            completed: REMEDIATION_TASKS.filter(t => t.status === 'completed').length,
            inProgress: REMEDIATION_TASKS.filter(t => t.status === 'in-progress').length,
            open: REMEDIATION_TASKS.filter(t => t.status === 'open').length,
            completionRate: Math.round(REMEDIATION_TASKS.filter(t => t.status === 'completed').length / REMEDIATION_TASKS.length * 100)
          },
          budgetConsiderations: {
            estimatedRemediationCost: '$450,000',
            projectedAuditCost: '$150,000',
            toolInvestmentNeeded: '$75,000',
            recommendedBudgetIncrease: '12%'
          },
          boardRecommendations: [
            'Approve budget allocation for GDPR international transfer compliance project',
            'Prioritize PCI-DSS server hardening before QSA assessment',
            'Authorize additional headcount for compliance team (2 FTE)',
            'Schedule quarterly compliance update briefings for board'
          ]
        };
        
        return Response.json(executiveSummary, { headers: corsHeaders });
      }

      // GET /api/remediation - Remediation Recommendations
      if (path === '/api/remediation' && method === 'GET') {
        const status = url.searchParams.get('status');
        const priority = url.searchParams.get('priority');
        
        let tasks = [...REMEDIATION_TASKS];
        
        if (status) {
          tasks = tasks.filter(t => t.status === status);
        }
        if (priority) {
          tasks = tasks.filter(t => t.priority === priority);
        }
        
        return Response.json({
          tasks,
          summary: {
            total: tasks.length,
            byStatus: {
              open: tasks.filter(t => t.status === 'open').length,
              'in-progress': tasks.filter(t => t.status === 'in-progress').length,
              testing: tasks.filter(t => t.status === 'testing').length,
              completed: tasks.filter(t => t.status === 'completed').length,
              deferred: tasks.filter(t => t.status === 'deferred').length
            },
            byPriority: {
              critical: tasks.filter(t => t.priority === 'critical').length,
              high: tasks.filter(t => t.priority === 'high').length,
              medium: tasks.filter(t => t.priority === 'medium').length,
              low: tasks.filter(t => t.priority === 'low').length
            },
            totalEstimatedHours: tasks.reduce((a, t) => a + t.estimatedHours, 0),
            totalActualHours: tasks.reduce((a, t) => a + (t.actualHours || 0), 0),
            overdueTasks: tasks.filter(t => new Date(t.dueDate) < new Date() && t.status !== 'completed').length
          }
        }, { headers: corsHeaders });
      }

      // POST /api/remediation/task - Create Remediation Task
      if (path === '/api/remediation/task' && method === 'POST') {
        const body = await req.json();
        
        const newTask: RemediationTask = {
          id: `task-${String(REMEDIATION_TASKS.length + 1).padStart(3, '0')}`,
          controlId: body.controlId || '',
          controlCode: body.controlCode || '',
          title: body.title || 'New Remediation Task',
          description: body.description || '',
          priority: body.priority || 'medium',
          status: 'open',
          assignedTo: body.assignedTo || '',
          dueDate: body.dueDate || new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString().split('T')[0],
          estimatedHours: body.estimatedHours || 8,
          progress: 0,
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString()
        };
        
        REMEDIATION_TASKS.push(newTask);
        
        return Response.json({
          success: true,
          task: newTask,
          message: 'Remediation task created successfully'
        }, { status: 201, headers: corsHeaders });
      }

      // GET /api/policies - Policy Library
      if (path === '/api/policies' && method === 'GET') {
        const category = url.searchParams.get('category');
        const status = url.searchParams.get('status');
        const framework = url.searchParams.get('framework');
        
        let policies = [...POLICIES];
        
        if (category) {
          policies = policies.filter(p => p.category === category);
        }
        if (status) {
          policies = policies.filter(p => p.status === status);
        }
        if (framework) {
          policies = policies.filter(p => p.frameworks.includes(framework));
        }
        
        return Response.json({
          policies,
          categories: [...new Set(POLICIES.map(p => p.category))],
          summary: {
            total: policies.length,
            approved: policies.filter(p => p.status === 'approved').length,
            draft: policies.filter(p => p.status === 'draft').length,
            review: policies.filter(p => p.status === 'review').length,
            archived: policies.filter(p => p.status === 'archived').length,
            dueForReview: policies.filter(p => new Date(p.nextReview) <= new Date(Date.now() + 90 * 24 * 60 * 60 * 1000)).length
          }
        }, { headers: corsHeaders });
      }

      // POST /api/policies/create - Create Policy
      if (path === '/api/policies/create' && method === 'POST') {
        const body = await req.json();
        
        const newPolicy: PolicyDocument = {
          id: `pol-${String(POLICIES.length + 1).padStart(3, '0')}`,
          title: body.title || 'New Policy',
          version: '1.0',
          category: body.category || 'General',
          frameworks: body.frameworks || [],
          status: 'draft',
          owner: body.owner || '',
          lastReviewed: new Date().toISOString().split('T')[0],
          nextReview: new Date(Date.now() + 365 * 24 * 60 * 60 * 1000).toISOString().split('T')[0],
          description: body.description || ''
        };
        
        POLICIES.push(newPolicy);
        
        return Response.json({
          success: true,
          policy: newPolicy,
          message: 'Policy created successfully'
        }, { status: 201, headers: corsHeaders });
      }

      // GET /api/audit-trail - Audit Trail
      if (path === '/api/audit-trail' && method === 'GET') {
        const limit = parseInt(url.searchParams.get('limit') || '50');
        const offset = parseInt(url.searchParams.get('offset') || '0');
        const action = url.searchParams.get('action');
        const resourceType = url.searchParams.get('resourceType');
        const fromDate = url.searchParams.get('fromDate');
        const toDate = url.searchParams.get('toDate');
        
        let trail = [...AUDIT_TRAIL];
        
        if (action) {
          trail = trail.filter(e => e.action === action);
        }
        if (resourceType) {
          trail = trail.filter(e => e.resourceType === resourceType);
        }
        if (fromDate) {
          trail = trail.filter(e => e.timestamp >= fromDate);
        }
        if (toDate) {
          trail = trail.filter(e => e.timestamp <= toDate);
        }
        
        return Response.json({
          entries: trail.slice(offset, offset + limit),
          total: trail.length,
          pagination: { limit, offset, hasMore: offset + limit < trail.length },
          actionTypes: [...new Set(AUDIT_TRAIL.map(e => e.action))],
          resourceTypes: [...new Set(AUDIT_TRAIL.map(e => e.resourceType))]
        }, { headers: corsHeaders });
      }

      // GET /api/dashboard/metrics - Dashboard Statistics
      if (path === '/api/dashboard/metrics' && method === 'GET') {
        const metrics = getDashboardMetrics();
        
        return Response.json(metrics, { headers: corsHeaders });
      }

      // 404 Not Found
      return Response.json({ 
        error: 'Not Found', 
        path,
        availableEndpoints: [
          'GET /',
          'GET /api/health',
          'GET /api/frameworks',
          'POST /api/scan/start',
          'GET /api/scans',
          'GET /api/scans/:id',
          'DELETE /api/scans/:id',
          'GET /api/controls',
          'GET /api/controls/:framework',
          'GET /api/controls/:id',
          'PUT /api/controls/:id/status',
          'POST /api/controls/:id/evidence',
          'GET /api/gap-analysis',
          'GET /api/risk-assessment',
          'GET /api/report/compliance',
          'GET /api/report/executive',
          'GET /api/remediation',
          'POST /api/remediation/task',
          'GET /api/policies',
          'POST /api/policies/create',
          'GET /api/audit-trail',
          'GET /api/dashboard/metrics'
        ]
      }, { status: 404, headers: corsHeaders });

    } catch (error) {
      console.error('Server error:', error);
      return Response.json({ 
        error: 'Internal Server Error',
        message: error instanceof Error ? error.message : 'Unknown error'
      }, { status: 500, headers: corsHeaders });
    }
  }
});

console.log(`🔒 Compliance Scanner Service running on http://localhost:${PORT}`);
console.log(`   API Health: http://localhost:${PORT}/api/health`);
console.log(`   Frameworks: ${FRAMEWORKS.map(f => f.name).join(', ')}`);
