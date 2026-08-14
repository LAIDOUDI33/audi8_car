/**
 * Compliance Frameworks API
 * 
 * GET /api/compliance/frameworks - List supported frameworks
 * GET /api/compliance/frameworks/:id - Get specific framework with controls
 */

import { NextRequest, NextResponse } from 'next/server';

// ============================================================================
// Types
// ============================================================================

export interface FrameworkControl {
  id: string;
  code: string;
  name: string;
  description: string;
  category: string;
  weight: number; // For score calculation
  requirements?: string[];
  mapping?: {
    pciDss?: string[];
    soc2?: string[];
    hipaa?: string[];
    iso27001?: string[];
    gdpr?: string[];
    nistCsf?: string[];
  };
}

export interface Framework {
  id: string;
  name: string;
  version: string;
  fullName: string;
  description: string;
  category: string;
  authority: string;
  url: string;
  totalControls: number;
  categories: string[];
  controls: FrameworkControl[];
}

// ============================================================================
// PCI DSS v4.0 Framework Definition
// ============================================================================

const pciDssFramework: Framework = {
  id: 'pci-dss',
  name: 'PCI DSS',
  version: '4.0',
  fullName: 'Payment Card Industry Data Security Standard',
  description: 'Information security standard for organizations that handle branded credit cards',
  category: 'Payment Security',
  authority: 'PCI Security Standards Council',
  url: 'https://www.pcisecuritystandards.org/',
  totalControls: 12,
  categories: ['Network Security', 'Configuration', 'Data Protection', 'Encryption', 'Malware Protection', 'Development', 'Access Control', 'Identity Management', 'Physical Security', 'Monitoring', 'Testing', 'Governance'],
  controls: [
    {
      id: 'pci-1',
      code: '1.1',
      name: 'Firewall Configuration Standards',
      description: 'Establish and implement firewall and router configuration standards to prevent unauthorized access between networks',
      category: 'Network Security',
      weight: 10,
      requirements: [
        'Review firewall rules every 6 months',
        'Document all firewall rules with business justification',
        'Implement default-deny policy',
        'Review rule changes monthly'
      ],
      mapping: { soc2: ['CC6.1'], iso27001: ['A.13.1'], nistCsf: ['PR.AC-5'], gdpr: ['Art. 32'] }
    },
    {
      id: 'pci-2',
      code: '2.1',
      name: 'Default Vendor Passwords',
      description: 'Always change vendor-supplied defaults before installing a system on the network',
      category: 'Configuration',
      weight: 9,
      requirements: [
        'Remove/disable default accounts before deployment',
        'Change all default passwords',
        'Document custom credentials securely'
      ],
      mapping: { soc2: ['CC6.1'], iso27001: ['A.9.4'], nistCsf: ['PR.AC-1'], hipaa: ['164.312(a)(1)'] }
    },
    {
      id: 'pci-3',
      code: '3.1',
      name: 'Stored Cardholder Data',
      description: 'Keep storage of cardholder data to a minimum by implementing data retention policies',
      category: 'Data Protection',
      weight: 10,
      requirements: [
        'Implement data retention and disposal policies',
        'Minimize stored PAN data',
        'Implement tokenization where possible',
        'Quarterly review of stored data'
      ],
      mapping: { gdpr: ['Art. 5', 'Art. 25'], iso27001: ['A.8.8'], nistCsf: ['PR.DS-1'] }
    },
    {
      id: 'pci-4',
      code: '4.1',
      name: 'Encryption in Transit',
      description: 'Encrypt transmission of cardholder data across open, public networks',
      category: 'Encryption',
      weight: 10,
      requirements: [
        'Use strong cryptography (TLS 1.2+)',
        'Implement proper certificate management',
        'Disable weak protocols (SSL, TLS 1.0/1.1)',
        'Regular security configuration reviews'
      ],
      mapping: { soc2: ['CC6.7'], hipaa: ['164.312(c)(1)'], iso27001: ['A.10.1'], gdpr: ['Art. 32'], nistCsf: ['PR.DS-2'] }
    },
    {
      id: 'pci-5',
      code: '5.1',
      name: 'Anti-Virus Software',
      description: 'Deploy anti-virus software on all systems commonly affected by malware',
      category: 'Malware Protection',
      weight: 8,
      requirements: [
        'Deploy AV on all affected systems',
        'Keep signatures updated automatically',
        'Configure regular scans',
        'Protect from tampering'
      ],
      mapping: { iso27001: ['A.12.2'], nistCsf: ['DE.CM-4'] }
    },
    {
      id: 'pci-6',
      code: '6.1',
      name: 'Secure Development',
      description: 'Develop applications based on secure coding guidelines',
      category: 'Development',
      weight: 9,
      requirements: [
        'Follow secure coding standards',
        'Integrate security into SDLC',
        'Conduct code reviews',
        'Use automated security testing tools'
      ],
      mapping: { soc2: ['CC7.2'], iso27001: ['A.14.2'], gdpr: ['Art. 25'], nistCsf: ['PR.IP-12'] }
    },
    {
      id: 'pci-7',
      code: '7.1',
      name: 'Access Control',
      description: 'Limit access to system components and cardholder data to those whose job requires it',
      category: 'Access Control',
      weight: 9,
      requirements: [
        'Implement need-to-know basis access',
        'Define access control matrix',
        'Review access rights quarterly',
        'Document authorization process'
      ],
      mapping: { soc2: ['CC6.1'], hipaa: ['164.312(a)(1)'], iso27001: ['A.9.1', 'A.9.2'], nistCsf: ['PR.AC-4'], gdpr: ['Art. 25'] }
    },
    {
      id: 'pci-8',
      code: '8.1',
      name: 'User Identification',
      description: 'Assign all users a unique ID before allowing them to access system components',
      category: 'Identity Management',
      weight: 9,
      requirements: [
        'Unique user IDs for all users',
        'No shared accounts',
        'Disable inactive accounts after 90 days',
        'MFA for remote access'
      ],
      mapping: { soc2: ['CC6.1'], hipaa: ['164.312(d)(2)'], iso27001: ['A.9.2'], nistCsf: ['PR.AC-1'] }
    },
    {
      id: 'pci-9',
      code: '9.1',
      name: 'Physical Access Controls',
      description: 'Use appropriate facility entry controls to limit physical access to systems',
      category: 'Physical Security',
      weight: 7,
      requirements: [
        'Visitor logging required',
        'Badge access for employees',
        'Secure server room access',
        'Video surveillance at entry points'
      ],
      mapping: { hipaa: ['164.310(a)'], iso27001: ['A.7.1', 'A.11.1'], nistCsf: ['PR.AC-2'] }
    },
    {
      id: 'pci-10',
      code: '10.1',
      name: 'Logging & Monitoring',
      description: 'Implement audit trails to link all access to system components',
      category: 'Monitoring',
      weight: 8,
      requirements: [
        'Log all user actions',
        'Centralized log collection',
        'Minimum 1-year log retention',
        'Real-time alerting on anomalies'
      ],
      mapping: { soc2: ['CC7.2'], hipaa: ['164.312(b)'], iso27001: ['A.12.4'], nistCsf: ['DE.AE-3'] }
    },
    {
      id: 'pci-11',
      code: '11.1',
      name: 'Vulnerability Scanning',
      description: 'Run internal and external vulnerability scans at least quarterly',
      category: 'Testing',
      weight: 8,
      requirements: [
        'Quarterly external scan by ASV',
        'Quarterly internal vulnerability scan',
        'Remediate critical findings within 30 days',
        'Maintain scan reports'
      ],
      mapping: { iso27001: ['A.18.2'], nistCsf: ['ID.RA-1'] }
    },
    {
      id: 'pci-12',
      code: '12.1',
      name: 'Security Policy',
      description: 'Establish, publish, maintain, and disseminate a security policy',
      category: 'Governance',
      weight: 7,
      requirements: [
        'Annual policy review',
        'Executive acknowledgment',
        'Employee awareness training',
        'Policy exception process'
      ],
      mapping: { soc2: ['CC1.1'], hipaa: ['164.308(a)(1)'], iso27001: ['A.5.1'], nistCsf: ['ID.GV-1'] }
    }
  ]
};

// ============================================================================
// SOC 2 Type II Framework Definition
// ============================================================================

const soc2Framework: Framework = {
  id: 'soc2',
  name: 'SOC 2 Type II',
  version: '2022',
  fullName: 'Service Organization Control Type II Report',
  description: 'Framework based on Trust Service Criteria for service organizations',
  category: 'Service Organizations',
  authority: 'AICPA',
  url: 'https://www.aicpa.org/',
  totalControls: 6,
  categories: ['Common Criteria', 'Trust Services'],
  controls: [
    {
      id: 'soc2-cc6',
      code: 'CC6.1',
      name: 'Logical & Physical Access',
      description: 'The entity implements logical and physical access restrictions to authorized users',
      category: 'Common Criteria',
      weight: 17,
      requirements: [
        'Role-based access control',
        'Least privilege principle',
        'Access provisioning/deprovisioning procedures',
        'Periodic access reviews'
      ],
      mapping: { pciDss: ['7.1', '8.1'], hipaa: ['164.312(a)(1)'], iso27001: ['A.9.1', 'A.9.2'], nistCsf: ['PR.AC-1', 'PR.AC-4'] }
    },
    {
      id: 'soc2-cc7',
      code: 'CC7.1',
      name: 'System Operation Monitoring',
      description: 'The entity monitors system operations to detect anomalies',
      category: 'Common Criteria',
      weight: 16,
      requirements: [
        'Real-time monitoring capabilities',
        'Anomaly detection mechanisms',
        'Alert escalation procedures',
        'Monitoring coverage documentation'
      ],
      mapping: { pciDss: ['10.1'], hipaa: ['164.312(b)'], iso27001: ['A.12.4'], nistCsf: ['DE.CM-1', 'DE.AE-1'] }
    },
    {
      id: 'soc2-cc8',
      code: 'CC8.1',
      name: 'Incident Management',
      description: 'The entity manages incidents to mitigate impact',
      category: 'Common Criteria',
      weight: 17,
      requirements: [
        'Incident response plan',
        'Incident classification criteria',
        'Communication procedures',
        'Post-incident review process'
      ],
      mapping: { pciDss: ['12.10'], hipaa: ['164.308(a)(6)'], iso27001: ['A.5.24'], nistCsf: ['RS.RP-1'], gdpr: ['Art. 33'] }
    },
    {
      id: 'soc2-a1',
      code: 'A1.1',
      name: 'Control Environment',
      description: 'Management demonstrates commitment to integrity and ethical values',
      category: 'Trust Services',
      weight: 15,
      requirements: [
        'Tone at the top communication',
        'Code of conduct',
        'Ethics reporting mechanism',
        'Board oversight'
      ]
    },
    {
      id: 'soc2-c1',
      code: 'C1.1',
      name: 'Communication of Criteria',
      description: 'Responsibilities are communicated to personnel',
      category: 'Trust Services',
      weight: 14,
      requirements: [
        'Job descriptions include responsibilities',
        'Training on security responsibilities',
        'Acknowledgment of duties',
        'Performance evaluation includes criteria'
      ]
    },
    {
      id: 'soc2-c2',
      code: 'C2.1',
      name: 'Risk Assessment',
      description: 'Entity identifies and assesses risks to objectives',
      category: 'Trust Services',
      weight: 21,
      requirements: [
        'Formal risk assessment methodology',
        'Risk register maintenance',
        'Annual risk assessment cycle',
        'Risk treatment planning'
      ],
      mapping: { iso27001: ['A.5.7'], nistCsf: ['ID.RA-1', 'ID.RA-2'] }
    }
  ]
};

// ============================================================================
// HIPAA Security Rule Framework Definition
// ============================================================================

const hipaaFramework: Framework = {
  id: 'hipaa',
  name: 'HIPAA',
  version: 'Security Rule',
  fullName: 'Health Insurance Portability and Accountability Act Security Rule',
  description: 'National standards for protecting electronic protected health information (ePHI)',
  category: 'Healthcare',
  authority: 'HHS Office for Civil Rights',
  url: 'https://www.hhs.gov/hipaa/index.html',
  totalControls: 6,
  categories: ['Administrative', 'Physical', 'Technical'],
  controls: [
    {
      id: 'hipaa-164.308',
      code: '164.308(a)',
      name: 'Security Management Process',
      description: 'Implement policies to prevent, detect, and contain security violations',
      category: 'Administrative',
      weight: 18,
      requirements: [
        'Risk analysis and management',
        'Sanction policy for violations',
        'Information system activity review',
        'Security incident procedures'
      ],
      mapping: { pciDss: ['12.1'], soc2: ['C2.1'], iso27001: ['A.5.7', 'A.16.1'], nistCsf: ['ID.RA-1', 'RS.MI-1'] }
    },
    {
      id: 'hipaa-164.308b',
      code: '164.308(b)',
      name: 'Workforce Security',
      description: 'Ensure workforce members have appropriate access to ePHI',
      category: 'Administrative',
      weight: 16,
      requirements: [
        'Authorization and supervision',
        'Workforce clearance procedures',
        'Termination procedures',
        'Background checks as appropriate'
      ],
      mapping: { pciDss: ['8.1'], soc2: ['CC6.1'], iso27001: ['A.7.1'], nistCsf: ['PR.AC-1'] }
    },
    {
      id: 'hipaa-164.310',
      code: '164.310(a)',
      name: 'Facility Access Controls',
      description: 'Implement policies for physical access to facilities',
      category: 'Physical',
      weight: 15,
      requirements: [
        'Contingency operations',
        'Facility security plan',
        'Access control and validation',
        'Maintenance records'
      ],
      mapping: { pciDss: ['9.1'], iso27001: ['A.11.1'], nistCsf: ['PR.AC-2'] }
    },
    {
      id: 'hipaa-164.312a',
      code: '164.312(a)(1)',
      name: 'Technical Access Control',
      description: 'Implement technical policies for ePHI access',
      category: 'Technical',
      value: 18,
      requirements: [
        'Unique user identification',
        'Emergency access procedure',
        'Automatic logoff',
        'Encryption and decryption'
      ],
      mapping: { pciDss: ['7.1', '8.1'], soc2: ['CC6.1'], iso27001: ['A.9.2', 'A.9.4'], nistCsf: ['PR.AC-1', 'PR.DS-2'] }
    },
    {
      id: 'hipaa-164.312c',
      code: '164.312(c)(1)',
      name: 'Integrity Controls',
      description: 'Implement policies to protect ePHI from improper alteration or destruction',
      category: 'Technical',
      weight: 17,
      requirements: [
        'Mechanism to authenticate ePHI',
        'Procedures for data integrity verification',
        'Audit trail for modifications'
      ],
      mapping: { pciDss: ['4.1'], iso27001: ['A.10.1', 'A.12.3'], nistCsf: ['PR.DS-6'], gdpr: ['Art. 32'] }
    },
    {
      id: 'hipaa-164.312d',
      code: '164.312(d)',
      name: 'Audit Controls',
      description: 'Implement hardware, software, and procedural mechanisms to examine system activity',
      category: 'Technical',
      weight: 16,
      requirements: [
        'Comprehensive audit logging',
        'Log protection and retention',
        'Regular log review',
        'Automated alerting on suspicious activity'
      ],
      mapping: { pciDss: ['10.1'], soc2: ['CC7.1'], iso27001: ['A.12.4'], nistCsf: ['DE.AE-3'] }
    }
  ]
};

// Fix the typo in hipaa framework
hipaaFramework.controls[3].weight = 18;

// ============================================================================
// ISO 27001:2022 Framework Definition
// ============================================================================

const iso27001Framework: Framework = {
  id: 'iso27001',
  name: 'ISO 27001',
  version: '2022',
  fullName: 'ISO/IEC 27001:2022 Information Security Management Systems',
  description: 'International standard for information security management systems (ISMS)',
  category: 'International Standard',
  authority: 'ISO/IEC',
  url: 'https://www.iso.org/isoiec-27001-information-security.html',
  totalControls: 8,
  categories: ['Organizational', 'Human Resource', 'Physical', 'Technological'],
  controls: [
    {
      id: 'iso-5',
      code: 'A.5.1',
      name: 'Policies for Information Security',
      description: 'Set of information security policies must be defined, reviewed and approved',
      category: 'Organizational',
      weight: 13,
      requirements: [
        'Documented ISMS policy',
        'Policy review schedule',
        'Management approval',
        'Communication to stakeholders'
      ],
      mapping: { pciDss: ['12.1'], soc2: ['A1.1'], hipaa: ['164.308(a)(1)'], nistCsf: ['ID.GV-1'] }
    },
    {
      id: 'iso-6',
      code: 'A.6.1',
      name: 'Organizational Roles and Responsibilities',
      description: 'All information security responsibilities must be defined and allocated',
      category: 'Organizational',
      weight: 12,
      requirements: [
        'RACI matrix for security roles',
        'Segregation of duties',
        'Contact information maintained',
        'Authority levels documented'
      ],
      mapping: { soc2: ['C1.1'], hipaa: ['164.308(a)(2)'], nistCsf: ['ID.GV-2'] }
    },
    {
      id: 'iso-7',
      code: 'A.7.1',
      name: 'Screening',
      description: 'Background verification checks shall be carried out in accordance with laws',
      category: 'Human Resource',
      weight: 11,
      requirements: [
        'Background check policy',
        'Verification scope defined',
        'Records retained appropriately',
        'Periodic re-screening for sensitive roles'
      ],
      mapping: { hipaa: ['164.308(b)(1)'], soc2: ['CC6.1'] }
    },
    {
      id: 'iso-8',
      code: 'A.8.1',
      name: 'Inventory of Assets',
      description: 'Assets associated with information and information facilities shall be identified',
      category: 'Physical',
      weight: 12,
      requirements: [
        'Asset inventory maintained',
        'Ownership assigned',
        'Classification applied',
        'Regular inventory updates'
      ],
      mapping: { pciDss: [], nistCsf: ['ID.AM-1'] }
    },
    {
      id: 'iso-8-8',
      code: 'A.8.8',
      name: 'Management of Technical Vulnerabilities',
      description: 'Information about technical vulnerabilities shall be obtained and remediated',
      category: 'Physical',
      weight: 12,
      requirements: [
        'Vulnerability scanning program',
        'Patch management process',
        'Risk-based prioritization',
        'Vendor advisories monitored'
      ],
      mapping: { pciDss: ['5.1', '6.1', '11.1'], nistCsf: ['ID.RA-1', 'PR.IP-12'] }
    },
    {
      id: 'iso-9',
      code: 'A.9.1',
      name: 'Access Control Policy',
      description: 'Business requirement for access control shall be documented and implemented',
      category: 'Technological',
      weight: 14,
      requirements: [
        'Access control policy document',
        'Registration formal process',
        'Provisioning procedures',
        'Privileged access management'
      ],
      mapping: { pciDss: ['7.1', '8.1'], soc2: ['CC6.1'], hipaa: ['164.312(a)(1)'], nistCsf: ['PR.AC-1', 'PR.AC-4'] }
    },
    {
      id: 'iso-9-4',
      code: 'A.9.4',
      name: 'Access to Source Code',
      description: 'Read and write access to source code shall be restricted',
      category: 'Technological',
      weight: 13,
      requirements: [
        'Source code repository secured',
        'Code review process',
        'Deployment approval workflow',
        'Production environment separation'
      ],
      mapping: { pciDss: ['6.1'], soc2: ['CC7.2'], nistCsf: ['PR.IP-1'] }
    },
    {
      id: 'iso-10',
      code: 'A.10.1',
      name: 'Cryptographic Controls',
      description: 'Appropriate cryptographic controls shall be used per policy',
      category: 'Technological',
      weight: 13,
      requirements: [
        'Cryptographic policy',
        'Key management lifecycle',
        'Algorithm selection guidelines',
        'Certificate management'
      ],
      mapping: { pciDss: ['3.1', '4.1'], hipaa: ['164.312(a)(2)(iv)', '164.312(e)(2)(ii)'], soc2: ['CC6.7'], gdpr: ['Art. 32'], nistCsf: ['PR.DS-1', 'PR.DS-2'] }
    }
  ]
};

// ============================================================================
// GDPR Framework Definition
// ============================================================================

const gdprFramework: Framework = {
  id: 'gdpr',
  name: 'GDPR',
  version: 'EU 2016/679',
  fullName: 'General Data Protection Regulation',
  description: 'Regulation on data protection and privacy for individuals within EU/EEA',
  category: 'Data Privacy',
  authority: 'European Commission',
  url: 'https://gdpr.eu/',
  totalControls: 7,
  categories: ['Principles', 'Legal Basis', 'Rights', 'Implementation', 'Security', 'Breach'],
  controls: [
    {
      id: 'gdpr-5',
      code: 'Art. 5',
      name: 'Personal Data Processing Principles',
      description: 'Process data lawfully, fairly, transparently; for specified purposes; adequate/relevant/limited; accurate; retained no longer than necessary; secure',
      category: 'Principles',
      weight: 16,
      requirements: [
        'Lawfulness, fairness, transparency',
        'Purpose limitation',
        'Data minimization',
        'Accuracy, storage limitation, integrity/confidentiality',
        'Accountability demonstration'
      ],
      mapping: { pciDss: ['3.1'], iso27001: ['A.5.34', 'A.8.8'], nistCsf: ['PR.DS-1'] }
    },
    {
      id: 'gdpr-7',
      code: 'Art. 7',
      name: 'Lawful Basis for Processing',
      description: 'Establish and document lawful basis for each processing activity',
      category: 'Legal Basis',
      weight: 15,
      requirements: [
        'Identify lawful basis for each processing',
        'Document legal basis determination',
        'Consent management if applicable',
        'Legitimate interest assessments'
      ]
    },
    {
      id: 'gdpr-13',
      code: 'Art. 13',
      name: 'Information Provision to Data Subjects',
      description: 'Provide comprehensive information to data subjects at time of collection',
      category: 'Rights',
      weight: 14,
      requirements: [
        'Privacy notice published',
        'Identity and contact details provided',
        'Purpose and lawful basis stated',
        'Data retention periods disclosed',
        'Rights explained clearly'
      ]
    },
    {
      id: 'gdpr-17',
      code: 'Art. 17',
      name: 'Right to Erasure (Right to be Forgotten)',
      description: 'Enable data subjects to request deletion of their personal data',
      category: 'Rights',
      weight: 14,
      requirements: [
        'Erasure request handling process',
        'Third-party notification procedures',
        'Exception documentation',
        'Response timeline compliance (30 days)'
      ],
      mapping: { iso27001: ['A.8.8'] }
    },
    {
      id: 'gdpr-25',
      code: 'Art. 25',
      name: 'Privacy by Design & Default',
      description: 'Implement data protection measures into processing activities from design stage',
      category: 'Implementation',
      weight: 15,
      requirements: [
        'PIA/DPIA process established',
        'Privacy embedded in design',
        'Default privacy settings',
        'Data minimization by design'
      ],
      mapping: { pciDss: ['6.1'], iso27001: ['A.14.2', 'A.16.11'], nistCsf: ['PR.IP-12'] }
    },
    {
      id: 'gdpr-32',
      code: 'Art. 32',
      name: 'Security of Processing',
      description: 'Implement appropriate technical and organizational security measures',
      category: 'Security',
      weight: 15,
      requirements: [
        'Risk-based security measures',
        'Encryption/pseudonymization',
        'Access controls',
        'Resilience and availability',
        'Regular testing and assessment'
      ],
      mapping: { pciDss: ['1.1', '4.1', '7.1', '8.1'], hipaa: ['164.312(a)', '164.312(c)', '164.312(d)'], iso27001: ['A.9.1', 'A.10.1'], nistCsf: ['PR.AC-1', 'PR.DS-1'] }
    },
    {
      id: 'gdpr-33',
      code: 'Art. 33',
      name: 'Breach Notification',
      description: 'Notify supervisory authority of personal data breaches within 72 hours',
      category: 'Breach',
      riskLevel: 'critical',
      weight: 11,
      requirements: [
        'Breach detection capability',
        '72-hour notification process',
        'Documentation requirements',
        'Data subject notification (Art. 34)'
      ],
      mapping: { hipaa: ['164.308(a)(6)'], iso27001: ['A.5.24'], nistCsf: ['RS.AN-1'] }
    }
  ]
};

// ============================================================================
// NIST CSF Framework Definition
// ============================================================================

const nistCsfFramework: Framework = {
  id: 'nist-csf',
  name: 'NIST CSF',
  version: '2.0',
  fullName: 'NIST Cybersecurity Framework',
  description: 'Voluntary framework for managing cybersecurity risk based on existing standards',
  category: 'Risk Management',
  authority: 'NIST',
  url: 'https://www.nist.gov/cyberframework',
  totalControls: 8,
  categories: ['Identify', 'Protect', 'Detect', 'Respond', 'Recover'],
  controls: [
    {
      id: 'nist-id-am',
      code: 'ID.AM-1',
      name: 'Asset Inventory',
      description: 'Maintain an inventory of physical and logical assets',
      category: 'Identify',
      weight: 13,
      requirements: [
        'Comprehensive asset inventory',
        'Ownership assignment',
        'Classification scheme',
        'Regular inventory reconciliation'
      ],
      mapping: { iso27001: ['A.8.1'], pciDss: [] }
    },
    {
      id: 'nist-id-gv',
      code: 'ID.GV-1',
      name: 'Governance Policies',
      description: 'Organizational cybersecurity policies are established and communicated',
      category: 'Identify',
      weight: 12,
      requirements: [
        'Security program governance',
        'Policy framework',
        'Legal/regulatory requirements addressed',
        'Roles and responsibilities defined'
      ],
      mapping: { pciDss: ['12.1'], soc2: ['A1.1'], iso27001: ['A.5.1'], hipaa: ['164.308(a)(1)'] }
    },
    {
      id: 'nist-pr-ac',
      code: 'PR.AC-1',
      name: 'Identities and Credentials',
      description: 'Identity and credential management is implemented',
      category: 'Protect',
      weight: 14,
      requirements: [
        'Identity management system',
        'Credential lifecycle management',
        'Strong authentication methods',
        'Federation/provisioning as needed'
      ],
      mapping: { pciDss: ['8.1'], soc2: ['CC6.1'], hipaa: ['164.312(d)(2)'], iso27001: ['A.9.2'] }
    },
    {
      id: 'nist-pr-ds',
      code: 'PR.DS-1',
      name: 'Data-at-Rest Protection',
      description: 'Data-at-rest is protected',
      category: 'Protect',
      weight: 14,
      requirements: [
        'Encryption implementation',
        'Key management',
        'Access controls for data stores',
        'Backup encryption'
      ],
      mapping: { pciDss: ['3.1', '4.1'], hipaa: ['164.312(a)(2)(iv)'], iso27001: ['A.10.1'], gdpr: ['Art. 32'] }
    },
    {
      id: 'nist-de-cm',
      code: 'DE.CM-1',
      name: 'Network Monitoring',
      description: 'The network is monitored for potential cybersecurity events',
      category: 'Detect',
      weight: 13,
      requirements: [
        'Network monitoring tools deployed',
        'Baseline traffic patterns established',
        'Anomaly detection configured',
        'Alert thresholds tuned'
      ],
      mapping: { pciDss: ['10.1', '11.1'], soc2: ['CC7.1'], hipaa: ['164.312(b)'], iso27001: ['A.12.4'] }
    },
    {
      id: 'nist-de-ae',
      code: 'DE.AE-1',
      name: 'Event Analysis',
      description: 'Network events are analyzed to detect potential attacks',
      category: 'Detect',
      weight: 13,
      requirements: [
        'SIEM/log aggregation',
        'Correlation rules defined',
        'Analyst investigation procedures',
        'Threat intelligence integration'
      ],
      mapping: { pciDss: ['10.1'], soc2: ['CC7.1'], hipaa: ['164.312(b)'], iso27001: ['A.16.1'] }
    },
    {
      id: 'nist-rs-an',
      code: 'RS.AN-1',
      name: 'Notification',
      description: 'Notifications from detection systems are analyzed',
      category: 'Respond',
      weight: 12,
      requirements: [
        'Incident classification',
        'Escalation procedures',
        'Stakeholder notification lists',
        'Communication templates'
      ],
      mapping: { pciDss: ['12.10'], soc2: ['CC8.1'], hipaa: ['164.308(a)(6)'], iso27001: ['A.5.24'], gdpr: ['Art. 33'] }
    },
    {
      id: 'nist-rp-im',
      code: 'RP.IM-1',
      name: 'Recovery Plan Execution',
      description: 'Recovery plan is executed during or after an incident',
      category: 'Recover',
      weight: 19,
      requirements: [
        'Documented recovery procedures',
        'Recovery team assignments',
        'Communication plan',
        'Regular recovery testing'
      ],
      mapping: { iso27001: ['A.5.29', 'A.17.1'], hipaa: ['164.308(a)(7)'] }
    }
  ]
};

// ============================================================================
// All Frameworks Registry
// ============================================================================

export const frameworksRegistry: Record<string, Framework> = {
  'pci-dss': pciDssFramework,
  'soc2': soc2Framework,
  'hipaa': hipaaFramework,
  'iso27001': iso27001Framework,
  'gdpr': gdprFramework,
  'nist-csf': nistCsfFramework,
};

// ============================================================================
// API Handlers
// ============================================================================

export async function GET(request: NextRequest) {
  const searchParams = request.nextUrl.searchParams;
  const frameworkId = searchParams.get('id');
  
  try {
    // Return specific framework
    if (frameworkId) {
      const framework = frameworksRegistry[frameworkId];
      
      if (!framework) {
        return NextResponse.json(
          { error: `Framework '${frameworkId}' not found` },
          { status: 404 }
        );
      }

      // Include controls if requested
      const includeControls = searchParams.get('controls') === 'true';
      
      return NextResponse.json({
        success: true,
        data: {
          ...framework,
          controls: includeControls ? framework.controls : undefined,
        },
      });
    }

    // Return list of all frameworks (summary without full controls)
    const frameworkList = Object.values(frameworksRegistry).map(fw => ({
      id: fw.id,
      name: fw.name,
      version: fw.version,
      fullName: fw.fullName,
      description: fw.description,
      category: fw.category,
      authority: fw.authority,
      totalControls: fw.totalControls,
      categories: fw.categories,
    }));

    return NextResponse.json({
      success: true,
      count: frameworkList.length,
      data: frameworkList,
    });
    
  } catch (error) {
    console.error('Frameworks API error:', error);
    return NextResponse.json(
      { error: 'Internal server error' },
      { status: 500 }
    );
  }
}
