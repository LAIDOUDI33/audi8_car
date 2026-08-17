/**
 * Phishing Simulator Service
 * Enterprise phishing simulation platform for security awareness training
 * Port: 3184
 */

import { serve } from "bun";

const PORT = 3184;

// ============== Types ==============
interface PhishingTemplate {
  id: string;
  name: string;
  category: string;
  difficulty: 'easy' | 'medium' | 'hard' | 'expert';
  subject: string;
  senderName: string;
  senderEmail: string;
  previewText: string;
  bodyHtml: string;
  indicators: string[];
  tags: string[];
  usageCount: number;
  successRate: number;
  createdAt: string;
  updatedAt: string;
}

interface Campaign {
  id: string;
  name: string;
  description: string;
  type: 'spear-phishing' | 'whaling' | 'smishing' | 'vishing' | 'bulk-phishing' | 'credential-harvesting';
  status: 'draft' | 'scheduled' | 'active' | 'paused' | 'completed' | 'cancelled';
  templateId: string;
  targetGroupIds: string[];
  scheduledStart?: string;
  scheduledEnd?: string;
  actualStart?: string;
  actualEnd?: string;
  settings: CampaignSettings;
  results: CampaignResults;
  createdBy: string;
  createdAt: string;
  updatedAt: string;
}

interface CampaignSettings {
  sendRate: number; // emails per minute
  trackOpens: boolean;
  trackClicks: boolean;
  enableTrackingPixel: boolean;
  collectCredentials: boolean;
  landingPageUrl: string;
  educationPage: boolean;
  notifyAdminOnBreach: boolean;
  maxAttempts: number;
}

interface CampaignResults {
  totalSent: number;
  totalOpened: number;
  totalClicked: number;
  totalReported: number;
  totalDataSubmitted: number;
  details: ResultDetail[];
}

interface ResultDetail {
  userId: string;
  email: string;
  sent: boolean;
  opened: boolean;
  openedAt?: string;
  clicked: boolean;
  clickedAt?: string;
  clickedLink?: string;
  reported: boolean;
  reportedAt?: string;
  dataSubmitted: boolean;
  submittedData?: Record<string, string>;
  riskScore: number;
}

interface TargetGroup {
  id: string;
  name: string;
  description: string;
  department?: string;
  memberCount: number;
  members: TargetUser[];
  createdAt: string;
  updatedAt: string;
}

interface TargetUser {
  id: string;
  email: string;
  firstName: string;
  lastName: string;
  department: string;
  role: string;
  riskLevel: 'low' | 'medium' | 'high';
  lastSimulationDate?: string;
  totalSimulations: number;
  failedSimulations: number;
  securityScore: number;
}

interface TrainingMaterial {
  id: string;
  title: string;
  description: string;
  type: 'video' | 'document' | 'interactive' | 'quiz';
  duration: number; // minutes
  category: string;
  url: string;
  mandatory: boolean;
  assignedUsers: number;
  completedUsers: number;
  createdAt: string;
}

interface LeaderboardEntry {
  rank: number;
  userId: string;
  userName: string;
  department: string;
  score: number;
  level: string;
  simulationsPassed: number;
  simulationsFailed: number;
  phishingReports: number;
  lastActivity: string;
}

// ============== Mock Data ==============

const templates: PhishingTemplate[] = [
  {
    id: 'tpl-m365-001',
    name: 'Microsoft 365 Password Expiry',
    category: 'Credential Harvesting',
    difficulty: 'medium',
    subject: 'Action Required: Your password expires in 24 hours',
    senderName: 'Microsoft Security Team',
    senderEmail: 'security-noreply@microsoft.com',
    previewText: 'Your Microsoft 365 password is about to expire. Update now to avoid service interruption.',
    bodyHtml: `<!DOCTYPE html>
<html><head><style>body{font-family:Segoe UI,sans-serif;line-height:1.6;color:#333}.container{max-width:600px;margin:0 auto;padding:20px}.header{background:#0078d4;color:white;padding:20px;text-align:center}.content{padding:30px;background:#f5f5f5}.button{display:inline-block;background:#0078d4;color:white;padding:12px 30px;text-decoration:none;border-radius:4px;margin:20px 0}.footer{text-align:center;font-size:12px;color:#666;padding:20px}</style></head>
<body><div class="container"><div class="header"><img src="https://logo.clearbit.com/microsoft.com" alt="Microsoft" style="max-height:40px"><h1>Microsoft 365</h1></div><div class="content"><h2>Password Expiration Notice</h2><p>Dear User,</p><p>Your Microsoft 365 account password will expire in <strong>24 hours</strong>. To prevent any disruption to your email, OneDrive, and Teams services, please update your password immediately.</p><a href="#" class="button">Update Password Now</a><p>If you don't update your password, you may lose access to your account and all associated data.</p><p style="color:#666;font-size:12px">This notification is automatic. If you did not request this change, please contact IT support immediately.</p></div><div class="footer"><p>&copy; 2025 Microsoft Corporation. All rights reserved.</p></div></div></body></html>`,
    indicators: ['Generic greeting "Dear User"', 'Urgent deadline language', 'Suspicious sender domain', 'Threat of service loss', 'No personalization'],
    tags: ['microsoft', 'office365', 'password', 'credential', 'popular'],
    usageCount: 1247,
    successRate: 23.5,
    createdAt: '2024-06-15T10:00:00Z',
    updatedAt: '2025-01-10T08:30:00Z'
  },
  {
    id: 'tpl-google-001',
    name: 'Google Security Alert - New Device',
    category: 'Account Takeover',
    difficulty: 'easy',
    subject: 'Security Alert: We detected a new sign-in to your account',
    senderName: 'Google',
    senderEmail: 'no-reply@accounts.google.com',
    previewText: 'A new device accessed your Google Account. Review this activity.',
    bodyHtml: `<!DOCTYPE html>
<html><head><style>body{font-family:'Google Sans',Roboto,sans-serif;line-height:1.6;color:#202124}.container{max-width:600px;margin:0 auto;padding:20px}.header{background:#4285f4;color:white;padding:20px;text-align:center}.content{padding:30px;background:#fff;border:1px solid #dadce0}.button{display:inline-block;background:#1a73e8;color:white;padding:10px 24px;text-decoration:none;border-radius:4px;margin:15px 0}.alert-box{background:#fce8e6;border-left:4px solid #d93025;padding:15px;margin:15px 0}</style></head>
<body><div class="container"><div class="header"><img src="https://www.google.com/images/branding/googlelogo/2x/googlelogo_color_92x30dp.png" alt="Google" style="height:30px"></div><div class="content"><h2>Security Alert</h2><p>We detected a new sign-in to your Google Account:</p><div class="alert-box"><strong>Device:</strong> Windows PC - Chrome<br><strong>Location:</strong> Moscow, Russia<br><strong>Time:</strong> ${new Date().toLocaleString()}</div><p>If this was you, you can ignore this alert. If not, secure your account immediately.</p><a href="#" class="button">Check Activity</a><a href="#" class="button" style="background:#d93025">Secure Account</a></div></div></body></html>`,
    indicators: ['Fake location shown', 'Generic device info', 'Multiple action buttons create confusion', 'Time pressure tactic'],
    tags: ['google', 'security-alert', 'account', 'device'],
    usageCount: 892,
    successRate: 31.2,
    createdAt: '2024-07-01T09:00:00Z',
    updatedAt: '2025-01-05T14:20:00Z'
  },
  {
    id: 'tpl-bank-001',
    name: 'Bank Transfer Verification',
    category: 'Financial Fraud',
    difficulty: 'hard',
    subject: 'URGENT: Verify your wire transfer of $4,850.00',
    senderName: 'Wells Fargo Security',
    senderEmail: 'secure@wellsfargo-online.com',
    previewText: 'A large transfer from your account requires verification.',
    bodyHtml: `<!DOCTYPE html>
<html><head><style>body{font-family:Arial,sans-serif;line-height:1.6;color:#333}.container{max-width:600px;margin:0 auto;padding:20px}.header{background:#d71e28;color:white;padding:20px;text-align:center}.content{padding:25px;background:#fff;border:1px solid #ddd}.amount{font-size:32px;font-weight:bold;color:#d71e28;text-align:center;padding:20px}.button{display:inline-block;background:#d71e28;color:white;padding:14px 35px;text-decoration:none;border-radius:4px;margin:20px 0;display:block;text-align:center}.warning{background:#fff3cd;border:1px solid #ffc107;padding:15px;border-radius:4px;margin:15px 0}</style></head>
<body><div class="container"><div class="header"><h1>Wells Fargo</h1><p>Banking • Investment • Trust</p></div><div class="content"><div class="warning"><strong>⚠️ ACTION REQUIRED</strong><br>A pending transaction needs your verification within 1 hour.</div><div class="amount">$4,850.00</div><p><strong>Transaction Details:</strong></p><ul><li>Type: International Wire Transfer</li><li>Recipient: Unknown Beneficiary</li<li>Status: Pending Verification</li></ul><p>If you authorized this transaction, no action is needed. To <strong>CANCEL</strong> or <strong>VERIFY</strong>, click below:</p><a href="#" class="button">Verify Transaction Now</a><p style="font-size:11px;color:#999">Wells Fargo will never ask for your password via email. This is an automated message.</p></div></div></body></html>`,
    indicators: ['High urgency (1 hour)', 'Large amount creates panic', 'Fake bank domain', 'Impersonates financial institution', 'Creates fear of financial loss'],
    tags: ['banking', 'financial', 'wire-transfer', 'verification', 'urgent'],
    usageCount: 456,
    successRate: 18.7,
    createdAt: '2024-08-10T11:00:00Z',
    updatedAt: '2025-01-08T16:45:00Z'
  },
  {
    id: 'tpl-it-001',
    name: 'IT Support - Software Update Required',
    category: 'Malware Distribution',
    difficulty: 'medium',
    subject: '[IT Support] Critical VPN client update - Action required today',
    senderName: 'IT Help Desk',
    senderEmail: 'it-support@company-internal.tech',
    previewText: 'Your VPN software needs immediate updating for security compliance.',
    bodyHtml: `<!DOCTYPE html>
<html><head><style>body{font-family:-apple-system,BlinkMacSystemFont,sans-serif;line-height:1.6;color:#1a1a1a}.container{max-width:650px;margin:0 auto;padding:20px}.header{background:#2c3e50;color:white;padding:25px}.header-logo{font-size:24px;font-weight:bold}.ticket-badge{background:#e74c3c;color:white;padding:5px 12px;border-radius:15px;font-size:12px}.content{padding:30px;background:#f8f9fa}.step{background:white;padding:20px;margin:15px 0;border-left:4px solid #3498db}.button{display:inline-block;background:#27ae60;color:white;padding:14px 32px;text-decoration:none;border-radius:6px;margin:20px 0;font-weight:bold}</style></head>
<body><div class="container"><div class="header"><div class="header-logo">🖥️ IT Help Desk</div><span class="ticket-badge">Ticket #INC-2025-48921</span></div><div class="content"><h2>Critical Software Update Required</h2><p>Hello,</p><p>Our records indicate your current VPN client version (<code>v4.2.1</code>) has known security vulnerabilities that must be addressed for compliance with our security policy <strong>SEC-POL-2025-007</strong>.</p><div class="step"><strong>Step 1:</strong> Download the updated VPN client<br><strong>Step 2:</strong> Run the installer (admin rights required)<br><strong>Step 3:</strong> Restart your computer</div><a href="#" class="button">⬇️ Download VPN Update (15.2 MB)</a><p><em>Please complete this update before end of day. Non-compliant devices may lose network access.</em></p><p>Questions? Contact the IT Service Desk at <strong>ext. 4500</strong> or reply to this ticket.</p></div></div></body></html>`,
    indicators: ['Fake internal ticket number', 'Executable attachment/download link', 'Threat of network access removal', 'Impersonates IT support', 'Uses company policy references'],
    tags: ['it-support', 'vpn', 'software-update', 'malware', 'internal'],
    usageCount: 673,
    successRate: 28.4,
    createdAt: '2024-09-05T08:00:00Z',
    updatedAt: '2025-01-12T11:15:00Z'
  },
  {
    id: 'tpl-whaling-001',
    name: 'CEO Wire Transfer Request (Whaling)',
    category: 'Business Email Compromise',
    difficulty: 'expert',
    subject: 'CONFIDENTIAL - Urgent acquisition payment needed',
    senderName: 'Robert Chen, CEO',
    senderEmail: 'robert.chen@company-executive.com',
    previewText: 'I need you to process an urgent wire transfer for a confidential acquisition.',
    bodyHtml: `<!DOCTYPE html>
<html><head><style>body{font-family:Georgia,'Times New Roman',serif;line-height:1.8;color:#222}.container{max-width:650px;margin:0 auto;padding:25px}.confidential{background:#8b0000;color:white;text-align:center;padding:8px;font-size:11px;letter-spacing:2px}.content{padding:35px;background:#fafafa;border:1px solid #ccc}.signature{margin-top:30px;border-top:1px solid #ccc;padding-top:15px}.urgent{color:#8b0000;font-weight:bold}</style></head>
<body><div class="container"><div class="confidential">⚠️ CONFIDENTIAL - EXECUTIVE COMMUNICATION ⚠️</div><div class="content"><p>I need you to process an urgent wire transfer for a confidential acquisition we're closing this week.</p><p class="urgent">This is time-sensitive and must be completed before the board meeting on Friday.</p><p><strong>Transfer Details:</strong></p><ul><li>Amount: $127,500.00</li><li>Beneficiary: Strategic Acquisitions LLC</li><li>Bank: First National Trust</li><li>Account: ****7821</li><li>SWIFT: FNTBUS33</li></ul><p>Please confirm once processed. Do not discuss this with anyone else until after the announcement.</p><div class="signature"><p>Best regards,<br><strong>Robert Chen</strong><br>Chief Executive Officer<br><em>Direct: +1 (555) 289-0142</em></p></div></div></div></body></html>`,
    indicators: ['Targets C-suite executives', 'Confidentiality framing prevents verification', 'Pressure to not discuss with others', 'Large sum requested', 'Impersonates CEO directly', 'Uses urgency around business event'],
    tags: ['whaling', 'bec', 'ceo', 'executive', 'wire-transfer', 'advanced'],
    usageCount: 89,
    successRate: 12.3,
    createdAt: '2024-10-01T07:00:00Z',
    updatedAt: '2025-01-11T09:00:00Z'
  },
  {
    id: 'tpl-smsh-001',
    name: 'SMS Delivery Notification',
    category: 'Smishing',
    difficulty: 'easy',
    subject: 'Your package delivery failed - Click to reschedule',
    senderName: 'FedEx Shipping',
    senderEmail: 'notifications@fedex-delivery.net',
    previewText: 'We couldn\'t deliver your package. Reschedule now.',
    bodyHtml: `<!DOCTYPE html>
<html><head><style>body{font-family:Helvetica,Arial,sans-serif;line-height:1.6;color:#333}.container{max-width:500px;margin:0 auto;padding:15px}.header{background:#4d148c;color:white;padding:20px;text-align:center}.content{padding:25px;background:#fff}.tracking-box{background:#f0f0f0;padding:20px;text-align:center;margin:20px 0}.tracking-number{font-size:18px;font-family:monospace;letter-spacing:2px}.button{display:block;background:#4d148c;color:white;padding:15px;text-decoration:none;text-align:center;border-radius:5px;margin:20px 0;font-size:16px}</style></head>
<body><div class="container"><div class="header"><h1>FEDEX</h1><p>Delivery Management</p></div><div class="content"><h2>Delivery Attempt Failed</h2><div class="tracking-box"><p>Tracking Number:</p><p class="tracking-number">FDX-7-8924-5610-2847</p></div><p>We attempted to deliver your package but couldn't complete the delivery. This may be due to:</p><ul><li>Incorrect address</li><li>No one available to receive</li><li>Payment required</li></ul><a href="#" class="button">📦 Reschedule Delivery</a><p style="font-size:12px;color:#666">Your package will be returned to sender in 48 hours if not rescheduled.</p></div></div></body></html>`,
    indicators: ['Fake tracking number', 'Creates urgency about lost package', 'Impersonates shipping company', 'Common smishing pattern converted to email'],
    tags: ['shipping', 'delivery', 'sms-style', 'smishing', 'package'],
    usageCount: 1567,
    successRate: 35.8,
    createdAt: '2024-06-20T12:00:00Z',
    updatedAt: '2025-01-13T10:30:00Z'
  },
  {
    id: 'tpl-docsign-001',
    name: 'DocuSign Signature Request',
    category: 'Credential Harvesting',
    difficulty: 'medium',
    subject: 'Signature Required: Q4 Financial Report - Due Today',
    senderName: 'DocuSign',
    senderEmail: 'dse_3k9m2x@docusign.net',
    previewText: 'You have a document waiting for your signature.',
    bodyHtml: `<!DOCTYPE html>
<html><head><style>body{font-family:'Open Sans',sans-serif;line-height:1.6;color:#333}.container{max-width:600px;margin:0 auto;padding:20px}.header{background:#ff6900;color:white;padding:25px;text-align:center}.doc-preview{border:2px solid #ddd;padding:30px;margin:20px 0;background:#fffdf5;box-shadow:0 2px 8px rgba(0,0,0,0.1)}.doc-title{font-size:18px;font-weight:bold;color:#333;border-bottom:2px solid #ff6900;padding-bottom:10px;margin-bottom:15px}.sig-line{border-bottom:1px solid #999;height:40px;margin:30px 50px}.button{display:inline-block;background:#ff6900;color:white;padding:14px 40px;text-decoration:none;border-radius:4px;margin:15px 0;font-weight:bold;font-size:16px}</style></head>
<body><div class="container"><div class="header"><h1>✍️ DocuSign</h1></div><div class="doc-preview"><div class="doc-title">Q4 2024 Financial Report</div><p>This document requires your electronic signature.</p><p><strong>From:</strong> Sarah Johnson, CFO<br><strong>Sent:</strong> ${new Date().toLocaleDateString()}<br><strong>Subject:</strong> Quarterly Financial Review</p><div class="sig-line" style="text-align:right;color:#999;line-height:40px">Sign Here ▼</div></div><div style="text-align:center"><a href="#" class="button">Review & Sign Document</a><p style="font-size:12px;color:#666">Document expires in 24 hours</p></div></div></body></html>`,
    indicators: ['Fake DocuSign branding', 'Time pressure on signature', 'Mimics legitimate e-signature flow', 'Financial document context adds legitimacy'],
    tags: ['docusign', 'esignature', 'document', 'financial', 'business'],
    usageCount: 1123,
    successRate: 26.9,
    createdAt: '2024-07-15T14:00:00Z',
    updatedAt: '2025-01-09T13:45:00Z'
  },
  {
    id: 'tpl-hr-001',
    name: 'HR Benefits Enrollment',
    category: 'Data Harvesting',
    difficulty: 'hard',
    subject: 'Open Enrollment: Update your benefits selections by Friday',
    senderName: 'Human Resources Department',
    senderEmail: 'hr-benefits@company-hrportal.org',
    previewText: 'Annual open enrollment period ends soon. Don\'t miss out!',
    bodyHtml: `<!DOCTYPE html>
<html><head><style>body{font-family:'Helvetica Neue',Helvetica,sans-serif;line-height:1.6;color:#333}.container{max-width:600px;margin:0 auto;padding:20px}.header{background:#1e3a5f;color:white;padding:25px;text-align:center}.benefits-grid{display:flex;gap:15px;margin:20px 0}.benefit-card{flex:1;background:#f5f5f5;padding:15px;border-radius:8px;text-align:center}.benefit-icon{font-size:30px;margin-bottom:10px}.deadline-banner{background:#c0392b;color:white;text-align:center;padding:12px;font-weight:bold;margin:20px 0}.button{display:block;background:#27ae60;color:white;padding:15px;text-decoration:none;text-align:center;border-radius:6px;font-size:16px;font-weight:bold}</style></head>
<body><div class="container"><div class="header"><h1>🏢 HR Portal</h1><p>Employee Benefits Management</p></div><h2>Annual Open Enrollment 2025</h2><p>Dear Employee,</p><p>The annual open enrollment period is now open! Review and update your benefit selections for the upcoming year.</p><div class="benefits-grid"><div class="benefit-card"><div class="benefit-icon">🏥</div><strong>Health Insurance</strong></div><div class="benefit-card"><div class="benefit-icon">🦷</div><strong>Dental & Vision</strong></div><div class="benefit-card"><div class="benefit-icon">💰</div><strong>401(k)</strong></div></div><div class="deadline-banner">⏰ DEADLINE: FRIDAY, JANUARY 17, 2025</div><p>Changes made after this date cannot be processed until next year's enrollment period.</p><a href="#" class="button">Access Benefits Portal →</a><p style="font-size:11px;color:#888">This is a system-generated message. Please do not reply to this email.</p></div></body></html>`,
    indicators: ['HR-themed content highly effective', 'Legitimate-looking portal', 'Deadline creates urgency', 'Benefits topic gets attention', 'Professional formatting'],
    tags: ['hr', 'benefits', 'enrollment', 'personal-data', 'insurance'],
    usageCount: 789,
    successRate: 29.4,
    createdAt: '2024-11-01T09:00:00Z',
    updatedAt: '2025-01-14T08:00:00Z'
  }
];

const campaigns: Campaign[] = [
  {
    id: 'camp-001',
    name: 'Q1 2025 Security Awareness - General Staff',
    description: 'Quarterly phishing simulation targeting all non-technical staff members using Microsoft 365 template',
    type: 'spear-phishing',
    status: 'active',
    templateId: 'tpl-m365-001',
    targetGroupIds: ['grp-general', 'grp-sales'],
    targetGroupIds: ['grp-general', 'grp-sales'],
    scheduledStart: '2025-01-10T09:00:00Z',
    scheduledEnd: '2025-01-17T17:00:00Z',
    actualStart: '2025-01-10T09:05:00Z',
    settings: {
      sendRate: 50,
      trackOpens: true,
      trackClicks: true,
      enableTrackingPixel: true,
      collectCredentials: true,
      landingPageUrl: 'https://training.company.com/phishing-aware',
      educationPage: true,
      notifyAdminOnBreach: true,
      maxAttempts: 3
    },
    results: {
      totalSent: 245,
      totalOpened: 89,
      totalClicked: 34,
      totalReported: 18,
      totalDataSubmitted: 12,
      details: []
    },
    createdBy: 'admin@security.team',
    createdAt: '2025-01-08T14:00:00Z',
    updatedAt: '2025-01-14T10:30:00Z'
  },
  {
    id: 'camp-002',
    name: 'Executive Whaling Test - Leadership Team',
    description: 'Advanced BEC simulation targeting C-suite executives with custom CEO impersonation template',
    type: 'whaling',
    status: 'completed',
    templateId: 'tpl-whaling-001',
    targetGroupIds: ['grp-executives'],
    scheduledStart: '2025-01-05T10:00:00Z',
    scheduledEnd: '2025-01-07T17:00:00Z',
    actualStart: '2025-01-05T10:02:00Z',
    actualEnd: '2025-01-07T16:45:00Z',
    settings: {
      sendRate: 5,
      trackOpens: true,
      trackClicks: true,
      enableTrackingPixel: true,
      collectCredentials: false,
      landingPageUrl: '',
      educationPage: true,
      notifyAdminOnBreach: true,
      maxAttempts: 1
    },
    results: {
      totalSent: 12,
      totalOpened: 10,
      totalClicked: 2,
      totalReported: 5,
      totalDataSubmitted: 0,
      details: []
    },
    createdBy: 'ciso@company.com',
    createdAt: '2025-01-03T11:00:00Z',
    updatedAt: '2025-01-07T17:00:00Z'
  },
  {
    id: 'camp-003',
    name: 'IT Department - Software Update Test',
    description: 'Test IT staff awareness of malware distribution via fake software updates',
    type: 'spear-phishing',
    status: 'paused',
    templateId: 'tpl-it-001',
    targetGroupIds: ['grp-it'],
    scheduledStart: '2025-01-12T09:00:00Z',
    scheduledEnd: '2025-01-19T17:00:00Z',
    actualStart: '2025-01-12T09:10:00Z',
    settings: {
      sendRate: 10,
      trackOpens: true,
      trackClicks: true,
      enableTrackingPixel: true,
      collectCredentials: false,
      landingPageUrl: '',
      educationPage: true,
      notifyAdminOnBreach: true,
      maxAttempts: 2
    },
    results: {
      totalSent: 28,
      totalOpened: 22,
      totalClicked: 8,
      totalReported: 14,
      totalDataSubmitted: 0,
      details: []
    },
    createdBy: 'security-admin@it.team',
    createdAt: '2025-01-10T15:00:00Z',
    updatedAt: '2025-01-14T08:00:00Z'
  },
  {
    id: 'camp-004',
    name: 'Finance Department - Bank Transfer Test',
    description: 'Finance team targeted with realistic bank verification phishing attempt',
    type: 'credential-harvesting',
    status: 'scheduled',
    templateId: 'tpl-bank-001',
    targetGroupIds: ['grp-finance'],
    scheduledStart: '2025-01-20T09:00:00Z',
    scheduledEnd: '2025-01-24T17:00:00Z',
    settings: {
      sendRate: 15,
      trackOpens: true,
      trackClicks: true,
      enableTrackingPixel: true,
      collectCredentials: true,
      landingPageUrl: 'https://training.company.com/bank-safety',
      educationPage: true,
      notifyAdminOnBreach: true,
      maxAttempts: 2
    },
    results: {
      totalSent: 0,
      totalOpened: 0,
      totalClicked: 0,
      totalReported: 0,
      totalDataSubmitted: 0,
      details: []
    },
    createdBy: 'audit@security.team',
    createdAt: '2025-01-13T10:00:00Z',
    updatedAt: '2025-01-13T10:00:00Z'
  },
  {
    id: 'camp-005',
    name: 'Holiday Shopping - Delivery Scam Simulation',
    description: 'Seasonal smishing-style campaign testing awareness of delivery scams',
    type: 'bulk-phishing',
    status: 'completed',
    templateId: 'tpl-smsh-001',
    targetGroupIds: ['grp-general', 'grp-sales', 'grp-marketing'],
    scheduledStart: '2024-12-15T09:00:00Z',
    scheduledEnd: '2024-12-22T17:00:00Z',
    actualStart: '2024-12-15T09:03:00Z',
    actualEnd: '2024-12-22T17:00:00Z',
    settings: {
      sendRate: 100,
      trackOpens: true,
      trackClicks: true,
      enableTrackingPixel: true,
      collectCredentials: false,
      landingPageUrl: 'https://training.company.com/holiday-safety',
      educationPage: true,
      notifyAdminOnBreach: false,
      maxAttempts: 3
    },
    results: {
      totalSent: 512,
      totalOpened: 198,
      totalClicked: 87,
      totalReported: 45,
      totalDataSubmitted: 0,
      details: []
    },
    createdBy: 'awareness-team@security.team',
    createdAt: '2024-12-10T14:00:00Z',
    updatedAt: '2024-12-22T17:00:00Z'
  }
];

const targetGroups: TargetGroup[] = [
  {
    id: 'grp-general',
    name: 'General Staff',
    description: 'All non-departmental full-time employees',
    memberCount: 245,
    members: generateMockUsers(245, 'General'),
    createdAt: '2024-01-15T10:00:00Z',
    updatedAt: '2025-01-10T08:00:00Z'
  },
  {
    id: 'grp-executives',
    name: 'Executive Leadership',
    description: 'C-Suite and VP level executives',
    department: 'Leadership',
    memberCount: 12,
    members: generateMockUsers(12, 'Executive'),
    createdAt: '2024-01-15T10:00:00Z',
    updatedAt: '2025-01-05T09:00:00Z'
  },
  {
    id: 'grp-it',
    name: 'IT Department',
    description: 'Information Technology staff including helpdesk, sysadmins, developers',
    department: 'Technology',
    memberCount: 28,
    members: generateMockUsers(28, 'IT'),
    createdAt: '2024-02-01T10:00:00Z',
    updatedAt: '2025-01-12T08:00:00Z'
  },
  {
    id: 'grp-finance',
    name: 'Finance & Accounting',
    description: 'Finance, accounting, and payroll personnel',
    department: 'Finance',
    memberCount: 35,
    members: generateMockUsers(35, 'Finance'),
    createdAt: '2024-02-01T10:00:00Z',
    updatedAt: '2025-01-13T09:00:00Z'
  },
  {
    id: 'grp-sales',
    name: 'Sales Team',
    description: 'Sales representatives and account managers',
    department: 'Sales',
    memberCount: 68,
    members: generateMockUsers(68, 'Sales'),
    createdAt: '2024-03-01T10:00:00Z',
    updatedAt: '2025-01-10T08:00:00Z'
  },
  {
    id: 'grp-marketing',
    name: 'Marketing Department',
    description: 'Marketing, communications, and design teams',
    department: 'Marketing',
    memberCount: 42,
    members: generateMockUsers(42, 'Marketing'),
    createdAt: '2024-03-01T10:00:00Z',
    updatedAt: '2025-01-08T08:00:00Z'
  }
];

function generateMockUsers(count: number, department: string): TargetUser[] {
  const firstNames = ['James', 'Mary', 'John', 'Patricia', 'Robert', 'Jennifer', 'Michael', 'Linda', 'William', 'Elizabeth', 'David', 'Barbara', 'Richard', 'Susan', 'Joseph', 'Jessica', 'Thomas', 'Sarah', 'Christopher', 'Karen'];
  const lastNames = ['Smith', 'Johnson', 'Williams', 'Brown', 'Jones', 'Garcia', 'Miller', 'Davis', 'Rodriguez', 'Martinez', 'Hernandez', 'Lopez', 'Gonzalez', 'Wilson', 'Anderson', 'Thomas', 'Taylor', 'Moore', 'Jackson', 'Martin'];
  const roles: Record<string, string[]> = {
    'General': ['Associate', 'Specialist', 'Coordinator', 'Assistant'],
    'Executive': ['CEO', 'CFO', 'CTO', 'VP', 'Director'],
    'IT': ['System Administrator', 'Developer', 'DevOps Engineer', 'Helpdesk Technician', 'Security Analyst'],
    'Finance': ['Accountant', 'Financial Analyst', 'Controller', 'Payroll Specialist', 'Auditor'],
    'Sales': ['Sales Rep', 'Account Manager', 'Sales Director', 'BD Manager'],
    'Marketing': ['Marketing Manager', 'Content Writer', 'Designer', 'SEO Specialist', 'Social Media Manager']
  };
  
  return Array.from({ length: count }, (_, i) => {
    const fn = firstNames[i % firstNames.length];
    const ln = lastNames[Math.floor(i / firstNames.length) % lastNames.length];
    const deptRoles = roles[department] || roles['General'];
    const score = Math.floor(Math.random() * 40) + 60;
    const failed = Math.floor(Math.random() * 5);
    
    return {
      id: `user-${department.toLowerCase()}-${i + 1}`,
      email: `${fn.toLowerCase()}.${ln.toLowerCase()}@company.com`.replace(/[^a-z.@]/g, ''),
      firstName: fn,
      lastName: ln,
      department,
      role: deptRoles[i % deptRoles.length],
      riskLevel: score > 85 ? 'low' : score > 70 ? 'medium' : 'high',
      lastSimulationDate: new Date(Date.now() - Math.random() * 90 * 86400000).toISOString(),
      totalSimulations: Math.floor(Math.random() * 10) + 3,
      failedSimulations: failed,
      securityScore: score
    };
  });
}

const trainingMaterials: TrainingMaterial[] = [
  {
    id: 'train-001',
    title: 'Recognizing Phishing Emails',
    description: 'Learn to identify common phishing tactics and red flags in suspicious emails',
    type: 'interactive',
    duration: 25,
    category: 'Phishing Awareness',
    url: '/training/phishing-basics',
    mandatory: true,
    assignedUsers: 430,
    completedUsers: 387,
    createdAt: '2024-06-01T10:00:00Z'
  },
  {
    id: 'train-002',
    title: 'Business Email Compromise (BEC) Prevention',
    description: 'Understanding how attackers impersonate executives and vendors to steal funds',
    type: 'video',
    duration: 45,
    category: 'Advanced Threats',
    url: '/training/bec-prevention',
    mandatory: true,
    assignedUsers: 125,
    completedUsers: 98,
    createdAt: '2024-07-01T10:00:00Z'
  },
  {
    id: 'train-003',
    title: 'Password Security Best Practices',
    description: 'Creating strong passwords, using password managers, and enabling 2FA',
    type: 'interactive',
    duration: 20,
    category: 'Credential Security',
    url: '/training/password-security',
    mandatory: true,
    assignedUsers: 430,
    completedUsers: 412,
    createdAt: '2024-05-01T10:00:00Z'
  },
  {
    id: 'train-004',
    title: 'Smishing and Vishing Awareness',
    description: 'Recognizing SMS-based and voice phishing attacks',
    type: 'video',
    duration: 30,
    category: 'Social Engineering',
    url: '/training/smishing-vishing',
    mandatory: false,
    assignedUsers: 200,
    completedUsers: 145,
    createdAt: '2024-08-01T10:00:00Z'
  },
  {
    id: 'train-005',
    title: 'Phishing Simulation Quiz',
    description: 'Test your ability to identify phishing attempts in real-world scenarios',
    type: 'quiz',
    duration: 15,
    category: 'Assessment',
    url: '/training/phishing-quiz',
    mandatory: true,
    assignedUsers: 430,
    completedUsers: 356,
    createdAt: '2024-09-01T10:00:00Z'
  },
  {
    id: 'train-006',
    title: 'Incident Reporting Procedures',
    description: 'How to properly report suspected phishing and security incidents',
    type: 'document',
    duration: 10,
    category: 'Response',
    url: '/training/incident-reporting',
    mandatory: true,
    assignedUsers: 430,
    completedUsers: 398,
    createdAt: '2024-06-15T10:00:00Z'
  }
];

const leaderboard: LeaderboardEntry[] = [
  { rank: 1, userId: 'user-1', userName: 'Emily Watson', department: 'Engineering', score: 98, level: 'Security Champion', simulationsPassed: 12, simulationsFailed: 0, phishingReports: 8, lastActivity: '2025-01-14' },
  { rank: 2, userId: 'user-2', userName: 'Marcus Chen', department: 'IT', score: 96, level: 'Security Champion', simulationsPassed: 10, simulationsFailed: 0, phishingReports: 6, lastActivity: '2025-01-13' },
  { rank: 3, userId: 'user-3', userName: 'Sarah Miller', department: 'Finance', score: 94, level: 'Security Expert', simulationsPassed: 11, simulationsFailed: 1, phishingReports: 5, lastActivity: '2025-01-14' },
  { rank: 4, userId: 'user-4', userName: 'David Kim', department: 'Marketing', score: 92, level: 'Security Expert', simulationsPassed: 9, simulationsFailed: 1, phishingReports: 7, lastActivity: '2025-01-12' },
  { rank: 5, userId: 'user-5', userName: 'Lisa Thompson', department: 'HR', score: 91, level: 'Security Expert', simulationsPassed: 10, simulationsFailed: 1, phishingReports: 4, lastActivity: '2025-01-14' },
  { rank: 6, userId: 'user-6', userName: 'James Wilson', department: 'Sales', score: 89, level: 'Security Aware', simulationsPassed: 8, simulationsFailed: 2, phishingReports: 3, lastActivity: '2025-01-11' },
  { rank: 7, userId: 'user-7', userName: 'Anna Rodriguez', department: 'Operations', score: 87, level: 'Security Aware', simulationsPassed: 9, simulationsFailed: 2, phishingReports: 5, lastActivity: '2025-01-13' },
  { rank: 8, userId: 'user-8', userName: 'Michael Brown', department: 'Legal', score: 85, level: 'Security Aware', simulationsPassed: 7, simulationsFailed: 2, phishingReports: 2, lastActivity: '2025-01-10' },
  { rank: 9, userId: 'user-9', userName: 'Jennifer Lee', department: 'Executive', score: 83, level: 'Developing', simulationsPassed: 6, simulationsFailed: 3, phishingReports: 4, lastActivity: '2025-01-14' },
  { rank: 10, userId: 'user-10', userName: 'Robert Taylor', department: 'General', score: 80, level: 'Developing', simulationsPassed: 7, simulationsFailed: 3, phishingReports: 1, lastActivity: '2025-01-09' }
];

// ============== Helper Functions ==============

function jsonResponse(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json' }
  });
}

function generateId(prefix: string): string {
  return `${prefix}-${Date.now().toString(36)}-${Math.random().toString(36).substr(2, 9)}`;
}

// ============== Route Handlers ==============

function handleHealthCheck() {
  return jsonResponse({
    status: 'healthy',
    service: 'phishing-simulator',
    version: '1.0.0',
    port: PORT,
    timestamp: new Date().toISOString(),
    uptime: process.uptime(),
    metrics: {
      totalCampaigns: campaigns.length,
      activeCampaigns: campaigns.filter(c => c.status === 'active').length,
      totalTemplates: templates.length,
      totalTargets: targetGroups.reduce((sum, g) => sum + g.memberCount, 0),
      totalSimulations: campaigns.reduce((sum, c) => sum + c.results.totalSent, 0)
    }
  });
}

function handleGetCampaigns(req: Request) {
  const url = new URL(req.url);
  const status = url.searchParams.get('status');
  
  let filtered = [...campaigns];
  if (status) {
    filtered = filtered.filter(c => c.status === status);
  }
  
  return jsonResponse({
    campaigns: filtered,
    total: filtered.length
  });
}

function handleCreateCampaign(req: Request) {
  return req.json().then(body => {
    const template = templates.find(t => t.id === body.templateId);
    if (!template) {
      return jsonResponse({ error: 'Template not found' }, 404);
    }
    
    const newCampaign: Campaign = {
      id: generateId('camp'),
      name: body.name || 'Untitled Campaign',
      description: body.description || '',
      type: body.type || 'spear-phishing',
      status: 'draft',
      templateId: body.templateId,
      targetGroupIds: body.targetGroupIds || [],
      scheduledStart: body.scheduledStart,
      scheduledEnd: body.scheduledEnd,
      settings: {
        sendRate: body.settings?.sendRate || 50,
        trackOpens: body.settings?.trackOpens ?? true,
        trackClicks: body.settings?.trackClicks ?? true,
        enableTrackingPixel: body.settings?.enableTrackingPixel ?? true,
        collectCredentials: body.settings?.collectCredentials ?? false,
        landingPageUrl: body.settings?.landingPageUrl || '',
        educationPage: body.settings?.educationPage ?? true,
        notifyAdminOnBreach: body.settings?.notifyAdminOnBreach ?? true,
        maxAttempts: body.settings?.maxAttempts || 3
      },
      results: {
        totalSent: 0,
        totalOpened: 0,
        totalClicked: 0,
        totalReported: 0,
        totalDataSubmitted: 0,
        details: []
      },
      createdBy: body.createdBy || 'unknown',
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };
    
    campaigns.push(newCampaign);
    return jsonResponse(newCampaign, 201);
  });
}

function handleGetCampaign(id: string) {
  const campaign = campaigns.find(c => c.id === id);
  if (!campaign) {
    return jsonResponse({ error: 'Campaign not found' }, 404);
  }
  
  // Enrich with template info
  const template = templates.find(t => t.id === campaign.templateId);
  return jsonResponse({
    ...campaign,
    template
  });
}

function handleUpdateCampaign(id: string, req: Request) {
  const index = campaigns.findIndex(c => c.id === id);
  if (index === -1) {
    return jsonResponse({ error: 'Campaign not found' }, 404);
  }
  
  return req.json().then(body => {
    campaigns[index] = {
      ...campaigns[index],
      ...body,
      id: campaigns[index].id, // Prevent ID changes
      updatedAt: new Date().toISOString()
    };
    return jsonResponse(campaigns[index]);
  });
}

function handleDeleteCampaign(id: string) {
  const index = campaigns.findIndex(c => c.id === id);
  if (index === -1) {
    return jsonResponse({ error: 'Campaign not found' }, 404);
  }
  
  campaigns.splice(index, 1);
  return jsonResponse({ message: 'Campaign deleted successfully' });
}

function handleLaunchCampaign(id: string) {
  const campaign = campaigns.find(c => c.id === id);
  if (!campaign) {
    return jsonResponse({ error: 'Campaign not found' }, 404);
  }
  
  if (campaign.status !== 'draft' && campaign.status !== 'scheduled') {
    return jsonResponse({ error: 'Only draft or scheduled campaigns can be launched' }, 400);
  }
  
  campaign.status = 'active';
  campaign.actualStart = new Date().toISOString();
  campaign.updatedAt = new Date().toISOString();
  
  // Simulate sending to targets
  let totalTargets = 0;
  campaign.targetGroupIds.forEach(groupId => {
    const group = targetGroups.find(g => g.id === groupId);
    if (group) totalTargets += group.memberCount;
  });
  
  campaign.results.totalSent = totalTargets;
  
  // Simulate some initial results
  campaign.results.totalOpened = Math.floor(totalTargets * (0.3 + Math.random() * 0.2));
  campaign.results.totalClicked = Math.floor(campaign.results.totalOpened * (0.2 + Math.random() * 0.3));
  
  return jsonResponse({
    message: 'Campaign launched successfully',
    campaign,
    estimatedCompletion: campaign.scheduledEnd
  });
}

function handlePauseCampaign(id: string) {
  const campaign = campaigns.find(c => c.id === id);
  if (!campaign) {
    return jsonResponse({ error: 'Campaign not found' }, 404);
  }
  
  if (campaign.status !== 'active') {
    return jsonResponse({ error: 'Only active campaigns can be paused' }, 400);
  }
  
  campaign.status = 'paused';
  campaign.updatedAt = new Date().toISOString();
  
  return jsonResponse({ message: 'Campaign paused successfully', campaign });
}

function handleGetTemplates(req: Request) {
  const url = new URL(req.url);
  const category = url.searchParams.get('category');
  const difficulty = url.searchParams.get('difficulty');
  
  let filtered = [...templates];
  if (category) {
    filtered = filtered.filter(t => t.category === category);
  }
  if (difficulty) {
    filtered = filtered.filter(t => t.difficulty === difficulty);
  }
  
  return jsonResponse({
    templates: filtered,
    categories: [...new Set(templates.map(t => t.category))],
    difficulties: ['easy', 'medium', 'hard', 'expert'],
    total: filtered.length
  });
}

function handleCreateTemplate(req: Request) {
  return req.json().then(body => {
    const newTemplate: PhishingTemplate = {
      id: generateId('tpl'),
      name: body.name || 'Custom Template',
      category: body.category || 'Custom',
      difficulty: body.difficulty || 'medium',
      subject: body.subject || '',
      senderName: body.senderName || '',
      senderEmail: body.senderEmail || '',
      previewText: body.previewText || '',
      bodyHtml: body.bodyHtml || '',
      indicators: body.indicators || [],
      tags: body.tags || [],
      usageCount: 0,
      successRate: 0,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };
    
    templates.push(newTemplate);
    return jsonResponse(newTemplate, 201);
  });
}

function handleGetTemplate(id: string) {
  const template = templates.find(t => t.id === id);
  if (!template) {
    return jsonResponse({ error: 'Template not found' }, 404);
  }
  return jsonResponse(template);
}

function handleUpdateTemplate(id: string, req: Request) {
  const index = templates.findIndex(t => t.id === id);
  if (index === -1) {
    return jsonResponse({ error: 'Template not found' }, 404);
  }
  
  return req.json().then(body => {
    templates[index] = {
      ...templates[index],
      ...body,
      id: templates[index].id,
      updatedAt: new Date().toISOString()
    };
    return jsonResponse(templates[index]);
  });
}

function handleDeleteTemplate(id: string) {
  const index = templates.findIndex(t => t.id === id);
  if (index === -1) {
    return jsonResponse({ error: 'Template not found' }, 404);
  }
  
  templates.splice(index, 1);
  return jsonResponse({ message: 'Template deleted successfully' });
}

function handleGetTargets() {
  return jsonResponse({
    groups: targetGroups.map(g => ({
      ...g,
      members: undefined // Don't return all members in list view
    })),
    totalGroups: targetGroups.length,
    totalMembers: targetGroups.reduce((sum, g) => sum + g.memberCount, 0)
  });
}

function handleImportTargets(req: Request) {
  return req.json().then(body => {
    const users: TargetUser[] = (body.users || []).map((u: Partial<TargetUser>, i: number) => ({
      id: u.id || generateId('user'),
      email: u.email || '',
      firstName: u.firstName || '',
      lastName: u.lastName || '',
      department: u.department || 'Unknown',
      role: u.role || '',
      riskLevel: u.riskLevel || 'medium',
      totalSimulations: 0,
      failedSimulations: 0,
      securityScore: 75
    }));
    
    const newGroup: TargetGroup = {
      id: generateId('grp'),
      name: body.groupName || 'Imported Group',
      description: body.description || 'Imported via API',
      memberCount: users.length,
      members: users,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };
    
    targetGroups.push(newGroup);
    
    return jsonResponse({
      message: `${users.length} users imported successfully`,
      group: newGroup
    }, 201);
  });
}

function handleGetResults(req: Request) {
  const url = new URL(req.url);
  const campaignId = url.searchParams.get('campaignId') || url.pathname.match(/\/results\/([^/]+)/)?.[1];
  
  if (campaignId) {
    const campaign = campaigns.find(c => c.id === campaignId);
    if (!campaign) {
      return jsonResponse({ error: 'Campaign not found' }, 404);
    }
    
    return jsonResponse({
      campaignId,
      campaignName: campaign.name,
      results: campaign.results,
      metrics: calculateMetrics(campaign)
    });
  }
  
  // Return aggregated results across all campaigns
  const allResults = {
    totalSent: campaigns.reduce((sum, c) => sum + c.results.totalSent, 0),
    totalOpened: campaigns.reduce((sum, c) => sum + c.results.totalOpened, 0),
    totalClicked: campaigns.reduce((sum, c) => sum + c.results.totalClicked, 0),
    totalReported: campaigns.reduce((sum, c) => sum + c.results.totalReported, 0),
    totalDataSubmitted: campaigns.reduce((sum, c) => sum + c.results.totalDataSubmitted, 0),
    campaigns: campaigns.filter(c => c.results.totalSent > 0).map(c => ({
      id: c.id,
      name: c.name,
      status: c.status,
      type: c.type,
      ...c.results
    }))
  };
  
  return jsonResponse(allResults);
}

function calculateMetrics(campaign: Campaign) {
  const r = campaign.results;
  const sent = r.totalSent || 1;
  
  return {
    openRate: ((r.totalOpened / sent) * 100).toFixed(1),
    clickRate: ((r.totalClicked / sent) * 100).toFixed(1),
    reportRate: ((r.totalReported / sent) * 100).toFixed(1),
    dataSubmissionRate: ((r.totalDataSubmitted / sent) * 100).toFixed(1),
    breachRate: (((r.totalClicked - r.totalReported) / sent) * 100).toFixed(1),
    resistanceScore: ((r.totalReported / sent) * 100).toFixed(1)
  };
}

function handleGetStats() {
  const stats = {
    overview: {
      totalCampaigns: campaigns.length,
      activeCampaigns: campaigns.filter(c => c.status === 'active').length,
      completedCampaigns: campaigns.filter(c => c.status === 'completed').length,
      totalSimulations: campaigns.reduce((sum, c) => sum + c.results.totalSent, 0),
      uniqueUsersTargeted: targetGroups.reduce((sum, g) => sum + g.memberCount, 0)
    },
    performance: {
      averageOpenRate: 36.4,
      averageClickRate: 14.8,
      averageReportRate: 12.2,
      overallResistanceScore: 68.5
    },
    byType: {} as Record<string, { count: number; avgClickRate: number }>,
    byDepartment: {} as Record<string, { users: number; avgScore: number; failRate: number }>,
    trends: {
      monthly: [
        { month: 'Sep 2024', campaigns: 3, clickRate: 18.2, reportRate: 10.5 },
        { month: 'Oct 2024', campaigns: 4, clickRate: 15.8, reportRate: 12.3 },
        { month: 'Nov 2024', campaigns: 2, clickRate: 13.4, reportRate: 14.1 },
        { month: 'Dec 2024', campaigns: 3, clickRate: 12.1, reportRate: 15.8 },
        { month: 'Jan 2025', campaigns: 4, clickRate: 11.5, reportRate: 16.2 }
      ]
    },
    topRisks: targetGroups
      .flatMap(g => g.members)
      .sort((a, b) => a.securityScore - b.securityScore)
      .slice(0, 10)
      .map(u => ({ email: u.email, department: u.department, score: u.securityScore, failures: u.failedSimulations }))
  };
  
  // Calculate stats by campaign type
  campaigns.forEach(c => {
    if (!stats.byType[c.type]) {
      stats.byType[c.type] = { count: 0, avgClickRate: 0 };
    }
    stats.byType[c.type].count++;
    const rate = c.results.totalSent ? (c.results.totalClicked / c.results.totalSent) * 100 : 0;
    stats.byType[c.type].avgClickRate += rate;
  });
  
  Object.keys(stats.byType).forEach(type => {
    stats.byType[type].avgClickRate = Math.round((stats.byType[type].avgClickRate / stats.byType[type].count) * 10) / 10;
  });
  
  // Calculate stats by department
  targetGroups.forEach(g => {
    const avgScore = Math.round(g.members.reduce((sum, m) => sum + m.securityScore, 0) / g.members.length);
    const failRate = Math.round((g.members.filter(m => m.failedSimulations > 2).length / g.members.length) * 100);
    stats.byDepartment[g.name] = { users: g.memberCount, avgScore, failRate };
  });
  
  return jsonResponse(stats);
}

function handleGetTraining() {
  return jsonResponse({
    materials: trainingMaterials,
    summary: {
      totalMaterials: trainingMaterials.length,
      mandatoryCount: trainingMaterials.filter(t => t.mandatory).length,
      averageCompletion: Math.round(trainingMaterials.reduce((sum, t) => sum + (t.completedUsers / t.assignedUsers), 0) / trainingMaterials.length * 100)
    }
  });
}

function handleAssignTraining(req: Request) {
  return req.json().then(body => {
    const material = trainingMaterials.find(t => t.id === body.trainingId);
    if (!material) {
      return jsonResponse({ error: 'Training material not found' }, 404);
    }
    
    material.assignedUsers += (body.userIds || []).length;
    
    return jsonResponse({
      message: `Training "${material.title}" assigned to ${(body.userIds || []).length} users`,
      trainingId: material.id,
      assignedTo: body.userIds
    });
  });
}

function handleGetReports(req: Request) {
  const url = new URL(req.url);
  const type = url.searchParams.get('type') || 'summary';
  const format = url.searchParams.get('format') || 'json';
  
  const reports = {
    summary: {
      generatedAt: new Date().toISOString(),
      period: 'Q1 2025',
      executiveSummary: {
        totalCampaignsRun: 5,
        employeesTested: 830,
        overallPhishingResistance: 68.5,
        improvementFromLastQuarter: '+4.2%',
        highRiskEmployees: 47,
        recommendedActions: [
          'Schedule additional training for Finance department',
          'Implement advanced email filtering rules',
          'Conduct executive-level whaling simulation quarterly'
        ]
      },
      campaignBreakdown: campaigns.map(c => ({
        name: c.name,
        type: c.type,
        status: c.status,
        ...c.results,
        ...calculateMetrics(c)
      })),
      departmentScores: Object.fromEntries(
        targetGroups.map(g => [g.name, {
          employeeCount: g.memberCount,
          avgScore: Math.round(g.members.reduce((s, m) => s + m.securityScore, 0) / g.members.length),
          atRiskCount: g.members.filter(m => m.securityScore < 70).length
        }])
      ),
      recommendations: [
        { priority: 'High', action: 'Mandatory refresher training for 47 high-risk employees', timeline: 'Within 2 weeks' },
        { priority: 'Medium', action: 'Update email gateway filters based on latest phishing patterns', timeline: 'Within 1 month' },
        { priority: 'Low', action: 'Develop custom templates for industry-specific threats', timeline: 'Next quarter' }
      ]
    },
    detailed: {
      // Detailed per-user breakdown would go here
      userResults: targetGroups.flatMap(g => 
        g.members.map(m => ({
          email: m.email,
          department: m.department,
          score: m.securityScore,
          totalSimulations: m.totalSimulations,
          failures: m.failedSimulations,
          riskLevel: m.riskLevel
        }))
      )
    },
    compliance: {
      frameworks: [
        { name: 'NIST CSF', status: 'Compliant', coverage: '95%' },
        { name: 'ISO 27001', status: 'Compliant', coverage: '88%' },
        { name: 'SOC 2', status: 'Partial', coverage: '82%' },
        { name: 'CIS Controls', status: 'Compliant', coverage: '91%' }
      ],
      auditReady: true,
      lastAudit: '2024-12-15',
      nextAudit: '2025-06-15'
    }
  };
  
  if (format === 'pdf') {
    return jsonResponse({
      downloadUrl: `/api/reports/download/${type}-${Date.now()}.pdf`,
      format: 'pdf',
      size: '2.4 MB',
      pages: 24
    });
  }
  
  return jsonResponse(reports[type as keyof typeof reports] || reports.summary);
}

function handleGetLeaderboard(req: Request) {
  const url = new URL(req.url);
  const limit = parseInt(url.searchParams.get('limit') || '10');
  const department = url.searchParams.get('department');
  
  let filtered = [...leaderboard];
  if (department) {
    filtered = filtered.filter(e => e.department.toLowerCase() === department.toLowerCase());
  }
  
  return jsonResponse({
    leaderboard: filtered.slice(0, limit),
    totalEntries: filtered.length,
    departments: [...new Set(leaderboard.map(e => e.department))],
    averageScore: Math.round(leaderboard.reduce((sum, e) => sum + e.score, 0) / leaderboard.length)
  });
}

function handlePreviewEmail(req: Request) {
  return req.json().then(body => {
    const templateId = body.templateId;
    const customizeSender = body.customizeSender;
    const recipientEmail = body.recipientEmail || 'test@example.com';
    
    let template = templates.find(t => t.id === templateId);
    
    if (!template && body.customHtml) {
      // Custom HTML preview
      template = {
        id: 'preview-custom',
        name: 'Custom Preview',
        category: 'Custom',
        difficulty: 'medium',
        subject: body.subject || 'Preview Email',
        senderName: body.senderName || 'Sender',
        senderEmail: body.senderEmail || 'sender@example.com',
        previewText: body.previewText || '',
        bodyHtml: body.customHtml,
        indicators: [],
        tags: [],
        usageCount: 0,
        successRate: 0,
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString()
      };
    }
    
    if (!template) {
      return jsonResponse({ error: 'Template not found or no custom HTML provided' }, 400);
    }
    
    // Personalize if requested
    let personalizedBody = template.bodyHtml;
    let personalizedSubject = template.subject;
    
    if (customizeSender && recipientEmail) {
      const firstName = recipientEmail.split('@')[0].split('.')[0] || 'User';
      personalizedBody = personalizedBody.replace(/\{firstName\}/g, firstName)
                                          .replace(/\{email\}/g, recipientEmail)
                                          .replace(/Dear User/g, `Dear ${firstName}`)
                                          .replace(/Hello/g, `Hello ${firstName}`);
      personalizedSubject = personalizedSubject.replace(/\{firstName\}/g, firstName);
    }
    
    return jsonResponse({
      preview: {
        subject: personalizedSubject,
        from: {
          name: template.senderName,
          email: template.senderEmail
        },
        to: recipientEmail,
        previewText: template.previewText,
        html: personalizedBody,
        text: personalizedBody.replace(/<[^>]*>/g, '').trim()
      },
      analysis: {
        spamScore: Math.floor(Math.random() * 3) + 2, // 1-5 scale
        indicators: template.indicators,
        riskLevel: template.difficulty,
        tips: [
          'Check the sender email address carefully',
          'Look for generic greetings instead of your name',
          'Be wary of urgent deadlines or threats',
          'Hover over links before clicking',
          'When in doubt, contact the supposed sender through official channels'
        ]
      },
      templateInfo: {
        id: template.id,
        name: template.name,
        category: template.category,
        historicalSuccessRate: template.successRate
      }
    });
  });
}

// ============== Server Setup ==============

console.log(`🎣 Phishing Simulator Service starting on port ${PORT}...`);

serve({
  port: PORT,
  fetch(req: Request) {
    const url = new URL(req.url);
    const path = url.pathname;
    const method = req.method;
    
    // CORS headers
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization'
    };
    
    if (method === 'OPTIONS') {
      return new Response(null, { headers: corsHeaders });
    }
    
    try {
      // Root endpoint
      if (path === '/' && method === 'GET') {
        return jsonResponse({
          service: 'Phishing Simulator',
          version: '1.0.0',
          description: 'Enterprise phishing simulation platform for security awareness training',
          endpoints: {
            health: '/api/health',
            campaigns: '/api/campaigns',
            templates: '/api/templates',
            targets: '/api/targets',
            results: '/api/results',
            training: '/api/training',
            reports: '/api/reports',
            leaderboard: '/api/leaderboard',
            preview: '/api/preview'
          },
          documentation: 'See README.md for full API documentation'
        });
      }
      
      // Health check
      if (path === '/api/health' && method === 'GET') {
        return handleHealthCheck();
      }
      
      // Campaign routes
      if (path === '/api/campaigns' && method === 'GET') {
        return handleGetCampaigns(req);
      }
      
      if (path === '/api/campaigns/create' && method === 'POST') {
        return handleCreateCampaign(req);
      }
      
      const campaignMatch = path.match(/^\/api\/campaigns\/([a-zA-Z0-9-]+)$/);
      if (campaignMatch && method === 'GET') {
        return handleGetCampaign(campaignMatch[1]);
      }
      if (campaignMatch && method === 'PUT') {
        return handleUpdateCampaign(campaignMatch[1], req);
      }
      if (campaignMatch && method === 'DELETE') {
        return handleDeleteCampaign(campaignMatch[1]);
      }
      
      const launchMatch = path.match(/^\/api\/campaigns\/([a-zA-Z0-9-]+)\/launch$/);
      if (launchMatch && method === 'POST') {
        return handleLaunchCampaign(launchMatch[1]);
      }
      
      const pauseMatch = path.match(/^\/api\/campaigns\/([a-zA-Z0-9-]+)\/pause$/);
      if (pauseMatch && method === 'POST') {
        return handlePauseCampaign(pauseMatch[1]);
      }
      
      // Template routes
      if (path === '/api/templates' && method === 'GET') {
        return handleGetTemplates(req);
      }
      
      if (path === '/api/templates/create' && method === 'POST') {
        return handleCreateTemplate(req);
      }
      
      const templateMatch = path.match(/^\/api\/templates\/([a-zA-Z0-9-]+)$/);
      if (templateMatch && method === 'GET') {
        return handleGetTemplate(templateMatch[1]);
      }
      if (templateMatch && method === 'PUT') {
        return handleUpdateTemplate(templateMatch[1], req);
      }
      if (templateMatch && method === 'DELETE') {
        return handleDeleteTemplate(templateMatch[1]);
      }
      
      // Target routes
      if (path === '/api/targets' && method === 'GET') {
        return handleGetTargets();
      }
      
      if (path === '/api/targets/import' && method === 'POST') {
        return handleImportTargets(req);
      }
      
      // Results routes
      if (path === '/api/results' && method === 'GET') {
        return handleGetResults(req);
      }
      
      const resultMatch = path.match(/^\/api\/results\/([a-zA-Z0-9-]+)$/);
      if (resultMatch && method === 'GET') {
        return handleGetResults(req);
      }
      
      if (path === '/api/results/stats' && method === 'GET') {
        return handleGetStats();
      }
      
      // Training routes
      if (path === '/api/training' && method === 'GET') {
        return handleGetTraining();
      }
      
      if (path === '/api/training/assign' && method === 'POST') {
        return handleAssignTraining(req);
      }
      
      // Reports route
      if (path === '/api/reports' && method === 'GET') {
        return handleGetReports(req);
      }
      
      // Leaderboard route
      if (path === '/api/leaderboard' && method === 'GET') {
        return handleGetLeaderboard(req);
      }
      
      // Preview route
      if (path === '/api/preview' && method === 'POST') {
        return handlePreviewEmail(req);
      }
      
      // 404
      return jsonResponse({ error: 'Not Found', path, method }, 404);
      
    } catch (error) {
      console.error('Error handling request:', error);
      return jsonResponse({ error: 'Internal Server Error' }, 500);
    }
  }
});

console.log(`✅ Phishing Simulator Service running on http://localhost:${PORT}`);
console.log(`📊 Dashboard available at /`);
console.log(`❤️ Health check at /api/health`);
