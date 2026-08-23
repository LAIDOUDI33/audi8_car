import { serve } from "bun";

// ============================================================================
// Types & Interfaces
// ============================================================================

interface EmailHeaders {
  [key: string]: string | string[];
}

interface EmailAnalysisRequest {
  headers?: EmailHeaders;
  subject?: string;
  body?: string;
  from?: string;
  to?: string;
  replyTo?: string;
  attachments?: AttachmentInfo[];
}

interface AttachmentInfo {
  filename: string;
  size: number;
  mimeType: string;
}

interface PhishingSimulationRequest {
  type: 'bec' | 'credential_harvest' | 'malware_delivery' | 'invoice_fraud';
  targetDepartment?: string;
  targetRole?: string;
  companyName?: string;
  difficulty?: 'easy' | 'medium' | 'hard' | 'expert';
}

interface AuditRequest {
  gatewayConfig?: GatewayConfig;
  domain?: string;
}

interface GatewayConfig {
  tlsEnforced?: boolean;
  tlsMinVersion?: string;
  contentFilteringEnabled?: boolean;
  maxMessageSizeMB?: number;
  maxRecipients?: number;
  attachmentFilteringEnabled?: boolean;
  spamThreshold?: number;
  enableSpfCheck?: boolean;
  enableDkimCheck?: boolean;
  enableDmarcCheck?: boolean;
}

// ============================================================================
// Constants & Databases
// ============================================================================

const PORT = 3079;

// Known phishing domains and patterns
const PHISHING_DOMAINS = new Set([
  'secure-login.com', 'account-verify.net', 'banking-secure.org',
  'microsoft-online.com', 'appleid-verify.com', 'amazon-security.net',
  'paypal-secure.info', 'chase-bank-login.com', 'wells-fargo-secure.net',
  'update-account.info', 'verify-email.org', 'confirm-identity.net',
  'secure-docs.com', 'shared-files.net', 'dropbox-secure.org',
  'office365-login.com', 'adobe-verify.net', 'google-drive-secure.com'
]);

const KNOWN_BRANDS = [
  'Microsoft', 'Apple', 'Amazon', 'Google', 'PayPal', 'Facebook',
  'Meta', 'Netflix', 'LinkedIn', 'Twitter', 'Instagram', 'Wells Fargo',
  'Chase', 'Bank of America', 'Citibank', 'Adobe', 'Dropbox', 'Zoom'
];

const URGENCY_PATTERNS = [
  /\b(urgent|immediately|asap|emergency|critical|alert)\b/i,
  /\b(act now|respond immediately|limited time|expires? (soon|today))\b/i,
  /\b(suspended|locked|compromised|unusual activity|security breach)\b/i,
  /\b(verify your account|confirm your identity|update payment)\b/i,
  /\b(within \d+ hours?|within \d+ minutes?|right away)\b/i,
  /\b(failure to act|account will be|will be (suspended|closed|locked))\b/i
];

const DANGEROUS_EXTENSIONS = [
  '.exe', '.scr', '.bat', '.cmd', '.com', '.pif', '.vbs', '.js',
  '.jar', '.msi', '.hta', '.wsf', '.ps1', '.docm', '.xlsm', '.pptm',
  '.zip', '.rar', '.7z', '.iso' // Archives can contain executables
];

const SUSPICIOUS_URL_PATTERNS = [
  /@/, // Username in URL
  /ip=\d+\.\d+\.\d+\.\d+/, // IP address parameter
  /[a-z0-9]{20,}/, // Long random strings
  /bit\.ly|tinyurl|t\.co|ow\.ly|is\.gd/i, // URL shorteners
  /login|signin|sign[_-]?in|authenticate|verify|secure/i, // Auth-related
  /account|update|confirm|validate/i, // Account-related
  /[\d]+\.[\d]+\.[\d]+\.[\d]+/ // Raw IP addresses
];

// Phishing simulation templates
const SIMULATION_TEMPLATES = {
  bec: {
    name: "Business Email Compromise (BEC)",
    description: "CEO Fraud / Executive Impersonation",
    templates: [
      {
        difficulty: "medium",
        subject: "Urgent: Wire Transfer Required - {companyName}",
        from: "ceo@{domain}",
        body: `I need you to process an urgent wire transfer for a confidential acquisition we're closing today.

Amount: $45,000.00
Beneficiary: TechVentures LLC
Bank: First National Bank
Account: ****7823
Routing: 021000089

This is time-sensitive. Please confirm once completed. I'm in meetings all day so call my personal line if there are any issues: +1-555-0123.

Thanks,
{executiveName}
CEO, {companyName}`,
        indicators: ["Urgency language", "Unusual request", "Personal contact info", "Confidentiality appeal"]
      },
      {
        difficulty: "hard",
        subject: "RE: Q4 Vendor Payment Approval Needed",
        from: "cfo@{domain}",
        body: `Following up on our earlier discussion about the vendor payment that needs to be processed before EOD.

Due to some banking compliance updates, please use the updated wire details below:

Vendor: Global Solutions Inc.
New Account Number: 9876543210
New Routing Number: 121000248
Bank: International Commerce Bank
SWIFT: ICBAUS33

Amount: $128,500.00
Invoice Reference: INV-2024-Q4-8847

Please send confirmation when done. This needs to be completed by 4 PM EST to avoid late fees.

Best regards,
{executiveName}
Chief Financial Officer`,
        indicators: ["Changed payment details", "Reply-chain spoofing", "Authority figure", "Time pressure"]
      }
    ]
  },
  credential_harvest: {
    name: "Credential Harvesting",
    description: "Fake Login Pages & Password Theft",
    templates: [
      {
        difficulty: "easy",
        subject: "Your Microsoft 365 Password Expires Today",
        from: "security-notification@microsoftonline.com",
        body: `Your organization's administrator has initiated a mandatory password reset for your account.

Account: {email}
Expiration: Today at 11:59 PM
Reason: Security policy update

To maintain access to your email, Teams, SharePoint, and other services, you must reset your password now:

[ Reset Password Now ]

If you don't reset your password, your account will be locked and you may lose access to important files.

This is an automated message. Please do not reply.

© 2024 Microsoft Corporation
One Microsoft Way, Redmond, WA 98052`,
        indicators: ["Fake sender domain", "Threat of account lockout", "Official-looking footer", "Urgent deadline"]
      },
      {
        difficulty: "medium",
        subject: "Unusual Sign-In Activity Detected - Action Required",
        from: "no-reply@accounts.googlemail.com",
        body: `We noticed a new sign-in to your Google Account from an unrecognized device:

Device: Windows PC
Location: Kiev, Ukraine
IP Address: 185.xxx.xx.xxx
Time: {timestamp}

If this wasn't you, someone may have accessed your account. Most likely it was you signing in from a new location or device.

Review this activity now:
[ Check Activity ]

You can also secure your account by enabling two-factor authentication.

© 2024 Google LLC, 1600 Amphitheatre Parkway, Mountain View, CA 94043`,
        indicators: ["Fear tactic (foreign location)", "Legitimate-looking format", "Brand impersonation"]
      }
    ]
  },
  malware_delivery: {
    name: "Malware Delivery",
    description: "Malicious Attachments & Downloads",
    templates: [
      {
        difficulty: "easy",
        subject: "Your Invoice is Attached - Due Immediately",
        from: "invoices@quickbooks-notifications.com",
        body: `Dear Customer,

Your invoice #INV-{random} is now overdue. Please find the attached invoice document and process payment immediately to avoid service interruption.

Invoice Amount: $2,847.50
Due Date: {yesterdayDate}
Late Fee: $150.00 (applied after due date)

Open the attached document to view full invoice details and payment options.

If you have already paid, please disregard this notice.

Thank you,
Billing Department
QuickBooks Accounting`,
        indicators: ["Malicious attachment", "Financial urgency", "Fake billing system", "Overdue threat"]
      },
      {
        difficulty: "medium",
        subject: "Updated COVID-19 Workplace Safety Guidelines",
        from: "hr-department@{domain}",
        body: `Dear Team,

Please review the attached document containing our updated workplace safety protocols effective immediately.

Key Updates:
• New mask requirements for common areas
• Updated visitor policy
• Revised remote work guidelines
• Mandatory training acknowledgment required

This policy update requires your electronic signature by end of business day {date}.

Download and open the attached document to acknowledge receipt.

HR Department
{companyName}
"This message contains confidential information."`,
        indicators: ["Macro-enabled document", "Internal impersonation", "Mandatory action", "Policy language"]
      }
    ]
  },
  invoice_fraud: {
    name: "Invoice Fraud",
    description: "Fake Invoices & Payment Diversion",
    templates: [
      {
        difficulty: "medium",
        subject: "Invoice #INV-2024-7892 - Payment Overdue",
        from: "ap@legitimate-vendor.com",
        body: `Hello,

Our records indicate that Invoice #INV-2024-7892 remains unpaid past the due date.

INVOICE DETAILS
===============
Invoice Number: INV-2024-7892
Issue Date: {date30DaysAgo}
Due Date: {date15DaysAgo}
Amount Due: $18,450.00
Late Fees Accrued: $369.00
Total Balance: $18,819.00

Please remit payment to our updated bank account:
Account Name: Legitimate Solutions LLC
Bank: Metro National Bank
Account: ****4589
Routing: 071000013

Reference your invoice number when making payment.

Questions? Contact our AP team directly.

Accounts Payable
Legitimate Solutions LLC`,
        indicators: ["Fake vendor", "Realistic formatting", "Updated bank details", "Payment pressure"]
      },
      {
        difficulty: "hard",
        subject: "Revised Quote for Q4 Project - {companyName}",
        from: "sales@trusted-partner.net",
        body: `Hi {name},

Per our conversation last week, please find the revised quote attached for the Q4 infrastructure project.

REVISED QUOTE SUMMARY
=====================
Original Quote: QT-2024-4421
Revised Amount: $67,800.00 (reduced from $72,500)
Discount Applied: 6.5% (Preferred Partner Rate)
Valid Until: {nextWeek}

Changes from original quote:
✓ Reduced licensing costs
✓ Extended support period (12 months → 18 months)
✓ Free migration assistance included

To accept this quote and begin processing, please sign the attached PDF and return to us.

We can start implementation as early as next Monday upon approval.

Best regards,
{salesRep}
Senior Account Manager
Trusted Partner Solutions`,
        indicators: ["Professional formatting", "Familiar relationship", "Attractive discount", "Attachment with macro"]
      }
    ]
  }
};

// ============================================================================
// Analysis Functions
// ============================================================================

function analyzeSPF(headers: EmailHeaders): SPFResult {
  const spfHeader = getHeaderValue(headers, 'Received-SPF') || 
                     getHeaderValue(headers, 'Authentication-Results');
  
  if (!spfHeader) {
    return {
      present: false,
      result: 'none',
      detail: 'No SPF record found in headers',
      risk: 'high'
    };
  }

  const spfString = String(spfHeader).toLowerCase();
  
  if (spfString.includes('pass') || spfString.includes('pass')) {
    return { present: true, result: 'pass', detail: spfString, risk: 'low' };
  } else if (spfString.includes('fail') || spfString.includes('hardfail')) {
    return { present: true, result: 'fail', detail: spfString, risk: 'high' };
  } else if (spfString.includes('softfail')) {
    return { present: true, result: 'softfail', detail: spfString, risk: 'medium' };
  } else if (spfString.includes('neutral')) {
    return { present: true, result: 'neutral', detail: spfString, risk: 'medium' };
  } else if (spfString.includes('permerror')) {
    return { present: true, result: 'permerror', detail: spfString, risk: 'medium' };
  } else if (spfString.includes('temperror')) {
    return { present: true, result: 'temperror', detail: spfString, risk: 'low' };
  }

  return { present: true, result: 'unknown', detail: spfString, risk: 'medium' };
}

function analyzeDKIM(headers: EmailHeaders): DKIMResult {
  const authResults = getHeaderValue(headers, 'Authentication-Results');
  const dkimSignature = getHeaderValue(headers, 'DKIM-Signature');

  if (!dkimSignature) {
    return {
      present: false,
      signed: false,
      result: 'none',
      detail: 'No DKIM signature found',
      risk: 'medium'
    };
  }

  if (!authResults) {
    return {
      present: true,
      signed: true,
      result: 'unknown',
      detail: 'DKIM signature present but no authentication results header',
      risk: 'low'
    };
  }

  const authString = String(authResults).toLowerCase();
  
  if (authString.includes('dkim=pass')) {
    return { present: true, signed: true, result: 'pass', detail: authString, risk: 'low' };
  } else if (authString.includes('dkim=fail')) {
    return { present: true, signed: true, result: 'fail', detail: authString, risk: 'high' };
  }

  return { present: true, signed: true, result: 'unknown', detail: authString, risk: 'medium' };
}

function analyzeDMARC(headers: EmailHeaders): DMARCResult {
  const authResults = getHeaderValue(headers, 'Authentication-Results');
  
  if (!authResults) {
    return {
      present: false,
      aligned: false,
      policy: 'none',
      detail: 'No DMARC information available',
      risk: 'medium'
    };
  }

  const authString = String(authResults).toLowerCase();

  let dmarcResult = 'none';
  if (authString.includes('dmarc=pass')) dmarcResult = 'pass';
  else if (authString.includes('dmarc=fail')) dmarcResult = 'fail';

  return {
    present: dmarcResult !== 'none',
    aligned: dmarcResult === 'pass',
    result: dmarcResult,
    detail: authString,
    risk: dmarcResult === 'pass' ? 'low' : dmarcResult === 'fail' ? 'high' : 'medium'
  };
}

function analyzeReceivedChain(headers: EmailHeaders): ReceivedChainResult {
  const receivedHeaders = getAllHeaderValues(headers, 'Received');
  
  if (receivedHeaders.length === 0) {
    return {
      hopCount: 0,
      chain: [],
      anomalies: ['No Received headers found - highly suspicious'],
      risk: 'high'
    };
  }

  const chain: Hop[] = [];
  const anomalies: string[] = [];

  receivedHeaders.forEach((header, index) => {
    const hop = parseReceivedHeader(String(header));
    hop.hopNumber = receivedHeaders.length - index;
    chain.push(hop);

    // Detect anomalies
    if (hop.by && hop.by.match(/\d+\.\d+\.\d+\.\d+/) && !hop.by.match(/[a-zA-Z]/)) {
      anomalies.push(`Hop ${hop.hopNumber}: IP address without hostname in 'by' field`);
    }
    
    if (hop.from && PHISHING_DOMAINS.has(hop.from.toLowerCase())) {
      anomalies.push(`Hop ${hop.hopNumber}: Known suspicious domain in chain`);
    }

    // Check for missing reverse DNS
    if (hop.from && /^\d+\.\d+\.\d+\.\d+$/.test(hop.from)) {
      anomalies.push(`Hop ${hop.hopNumber}: No reverse DNS for IP ${hop.from}`);
    }
  });

  // Check for too few hops (direct-to-MX spoofing)
  if (receivedHeaders.length < 2) {
    anomalies.push('Very short received chain - possible direct injection');
  }

  // Check for too many hops (obfuscation attempt)
  if (receivedHeaders.length > 15) {
    anomalies.push('Unusually long received chain - possible routing obfuscation');
  }

  return {
    hopCount: receivedHeaders.length,
    chain,
    anomalies,
    risk: anomalies.length > 2 ? 'high' : anomalies.length > 0 ? 'medium' : 'low'
  };
}

function parseReceivedHeader(header: string): Hop {
  const hop: Hop = {
    raw: header,
    hopNumber: 0,
    from: null,
    by: null,
    via: null,
    with: null,
    date: null,
    id: null,
    for: null
  };

  // Extract 'from'
  const fromMatch = header.match(/from\s+([^\s(]+)/i);
  if (fromMatch) hop.from = fromMatch[1].replace(/[\[\]]/g, '');

  // Extract 'by'
  const byMatch = header.match(/by\s+([^\s(]+)/i);
  if (byMatch) hop.by = byMatch[1];

  // Extract 'via'
  const viaMatch = header.match(/via\s+([^\s]+)/i);
  if (viaMatch) hop.via = viaMatch[1];

  // Extract 'with'
  const withMatch = header.match(/with\s+([^\s;]+)/i);
  if (withMatch) hop.with = withMatch[1];

  // Extract date
  const dateMatch = header.match(/;\s*(.+)$/);
  if (dateMatch) hop.date = dateMatch[1].trim();

  // Extract 'for'
  const forMatch = header.match(/for\s+<([^>]+)>/);
  if (forMatch) hop.for = forMatch[1];

  return hop;
}

function detectSpoofing(request: EmailAnalysisRequest): SpoofingResult {
  const issues: string[] = [];
  let riskScore = 0;

  const fromAddress = request.from || extractFromHeader(request.headers);
  const replyTo = request.replyTo || extractReplyTo(request.headers);
  const returnPath = getHeaderValue(request.headers, 'Return-Path');

  // Check From domain vs Reply-To mismatch
  if (fromAddress && replyTo) {
    const fromDomain = fromAddress.split('@')[1]?.toLowerCase();
    const replyDomain = replyTo.split('@')[1]?.toLowerCase();
    
    if (fromDomain && replyDomain && fromDomain !== replyDomain) {
      issues.push(`From domain (${fromDomain}) doesn't match Reply-To domain (${replyDomain})`);
      riskScore += 30;
    }
  }

  // Check Return-Path vs From mismatch
  if (fromAddress && returnPath) {
    const fromDomain = fromAddress.split('@')[1]?.toLowerCase();
    const returnDomain = String(returnPath).split('@')[1]?.toLowerCase().replace(/[<>]/g, '');
    
    if (fromDomain && returnDomain && fromDomain !== returnDomain) {
      issues.push(`From domain (${fromDomain}) doesn't match Return-Path domain (${returnDomain})`);
      riskScore += 25;
    }
  }

  // Check for display name spoofing
  if (fromAddress) {
    const displayNameMatch = request.headers?.['From'] as string || '';
    if (displayNameMatch) {
      // Look for patterns like "support@google.com <attacker@evil.com>"
      const spoofPattern = /"?\S+@\S+\.\S+"?\s*<\S+@\S+>/;
      if (spoofPattern.test(displayNameMatch)) {
        issues.push('Possible display name spoofing detected');
        riskScore += 35;
      }
    }
  }

  // Check for lookalike domains
  if (fromAddress) {
    const domain = fromAddress.split('@')[1]?.toLowerCase();
    if (domain && isLookalikeDomain(domain)) {
      issues.push(`Possible lookalike domain: ${domain}`);
      riskScore += 40;
    }
  }

  return {
    isSpoofed: riskScore >= 50,
    confidence: Math.min(riskScore, 100),
    issues,
    risk: riskScore >= 50 ? 'high' : riskScore >= 25 ? 'medium' : 'low'
  };
}

function isLookalikeDomain(domain: string): boolean {
  const knownDomains = ['microsoft.com', 'google.com', 'amazon.com', 'apple.com', 
                        'facebook.com', 'linkedin.com', 'paypal.com', 'netflix.com'];
  
  for (const known of knownDomains) {
    if (levenshteinDistance(domain, known) <= 2 && domain !== known) {
      return true;
    }
    // Check for character substitution attacks (homoglyphs like 0 vs o, 1 vs l)
    const normalizedDomain = domain.replace(/[0o]/g, 'o').replace(/[1l]/g, 'l').toLowerCase();
    const normalizedKnown = known.replace(/[0o]/g, 'o').replace(/[1l]/g, 'l').toLowerCase();
    if (normalizedDomain === normalizedKnown && domain.toLowerCase() !== known) {
      return true;
    }
  }
  return false;
}

function levenshteinDistance(a: string, b: string): number {
  const matrix: number[][] = [];

  for (let i = 0; i <= b.length; i++) {
    matrix[i] = [i];
  }
  for (let j = 0; j <= a.length; j++) {
    matrix[0][j] = j;
  }

  for (let i = 1; i <= b.length; i++) {
    for (let j = 1; j <= a.length; j++) {
      if (b.charAt(i - 1) === a.charAt(j - 1)) {
        matrix[i][j] = matrix[i - 1][j - 1];
      } else {
        matrix[i][j] = Math.min(
          matrix[i - 1][j - 1] + 1,
          matrix[i][j - 1] + 1,
          matrix[i - 1][j] + 1
        );
      }
    }
  }

  return matrix[b.length][a.length];
}

function analyzeURLs(text: string): URLAnalysisResult {
  const urlRegex = /https?:\/\/[^\s<>"']+/gi;
  const urls = text.match(urlRegex) || [];

  const findings: URLFinding[] = [];
  let suspiciousCount = 0;

  urls.forEach(url => {
    const finding: URLFinding = {
      url,
      suspicious: false,
      reasons: [],
      risk: 'low'
    };

    try {
      const urlObj = new URL(url);
      
      // Check for HTTP (non-secure)
      if (urlObj.protocol === 'http:') {
        finding.suspicious = true;
        finding.reasons.push('Uses insecure HTTP protocol');
        finding.risk = 'medium';
      }

      // Check for IP address instead of domain
      if (/^\d+\.\d+\.\d+\.\d+$/.test(urlObj.hostname)) {
        finding.suspicious = true;
        finding.reasons.push('Uses IP address instead of domain name');
        finding.risk = 'high';
      }

      // Check for known phishing domains
      if (PHISHING_DOMAINS.has(urlObj.hostname.toLowerCase())) {
        finding.suspicious = true;
        finding.reasons.push('Known phishing/suspicious domain');
        finding.risk = 'high';
      }

      // Check for lookalike domains
      if (isLookalikeDomain(urlObj.hostname)) {
        finding.suspicious = true;
        finding.reasons.push('Possible lookalike/typosquatting domain');
        finding.risk = 'high';
      }

      // Check for suspicious URL patterns
      for (const pattern of SUSPICIOUS_URL_PATTERNS) {
        if (pattern.test(url)) {
          finding.suspicious = true;
          finding.reasons.push(`Suspicious URL pattern detected`);
          break;
        }
      }

      // Check for URL shorteners
      if (/bit\.ly|tinyurl|t\.co|ow\.ly|is\.gd|shorturl|goo\.gl/i.test(urlObj.hostname)) {
        finding.suspicious = true;
        finding.reasons.push('URL shortener used (cannot verify destination)');
        finding.risk = 'medium';
      }

      // Check for unusual ports
      if (urlObj.port && urlObj.port !== '80' && urlObj.port !== '443') {
        finding.suspicious = true;
        finding.reasons.push(`Non-standard port: ${urlObj.port}`);
        finding.risk = 'medium';
      }

      // Check for excessive subdomains
      const subdomainCount = urlObj.hostname.split('.').length - 2;
      if (subdomainCount > 3) {
        finding.suspicious = true;
        finding.reasons.push('Excessive subdomain levels');
        finding.risk = 'medium';
      }

    } catch {
      finding.suspicious = true;
      finding.reasons.push('Invalid URL format');
      finding.risk = 'high';
    }

    if (finding.suspicious) suspiciousCount++;
    findings.push(finding);
  });

  return {
    totalUrls: urls.length,
    suspiciousUrls: suspiciousCount,
    findings,
    risk: suspiciousCount > 2 ? 'high' : suspiciousCount > 0 ? 'medium' : 'low'
  };
}

function detectBrandImpersonation(subject: string, body: string, from: string): BrandImpersonationResult {
  const text = `${subject} ${body} ${from}`.toLowerCase();
  const detectedBrands: BrandDetection[] = [];

  for (const brand of KNOWN_BRANDS) {
    const brandLower = brand.toLowerCase();
    const regex = new RegExp(`\\b${brandLower}\\b`, 'gi');
    const matches = text.match(regex);

    if (matches && matches.length > 0) {
      // Check if the email is actually FROM the legitimate domain
      const legitimateDomains: Record<string, string> = {
        'microsoft': 'microsoft.com',
        'apple': 'apple.com',
        'amazon': 'amazon.com',
        'google': 'google.com',
        'paypal': 'paypal.com',
        'facebook': 'facebook.com',
        'meta': 'meta.com',
        'netflix': 'netflix.com',
        'linkedin': 'linkedin.com',
        'twitter': 'twitter.com',
        'instagram': 'instagram.com'
      };

      const legitDomain = legitimateDomains[brandLower];
      const isLegitimateSender = legitDomain ? from.toLowerCase().includes(legitDomain) : false;

      detectedBrands.push({
        brand,
        mentions: matches.length,
        context: matches.length > 2 ? 'heavy' : matches.length > 1 ? 'moderate' : 'light',
        legitimateSender: isLegitimateSender,
        suspicious: !isLegitimateSender
      });
    }
  }

  const suspiciousBrands = detectedBrands.filter(b => b.suspicious);

  return {
    brandsDetected: detectedBrands,
    suspiciousBrands: suspiciousBrands.length,
    risk: suspiciousBrands.length > 0 ? 'high' : detectedBrands.length > 0 ? 'medium' : 'low'
  };
}

function detectUrgencyLanguage(text: string): UrgencyAnalysisResult {
  const detections: UrgencyDetection[] = [];

  for (const pattern of URGENCY_PATTERNS) {
    const matches = text.match(pattern);
    if (matches) {
      detections.push({
        pattern: pattern.toString(),
        matchedText: matches.join(', '),
        severity: calculateUrgencySeverity(matches[0])
      });
    }
  }

  const uniqueDetections = deduplicateDetections(detections);
  const overallSeverity = uniqueDetections.reduce((max, d) => 
    d.severity === 'critical' ? 'critical' : max, 'low' as string);

  return {
    detections: uniqueDetections,
    urgencyScore: Math.min(uniqueDetections.length * 15, 100),
    overallSeverity,
    risk: uniqueDetections.length > 3 ? 'high' : uniqueDetections.length > 1 ? 'medium' : 'low'
  };
}

function calculateUrgencySeverity(match: string): string {
  const criticalWords = ['suspend', 'lock', 'terminate', 'delete', 'immediate', 'emergency'];
  const highWords = ['urgent', 'asap', 'expires', 'limited time', 'act now'];
  const mediumWords = ['important', 'attention', 'notice', 'reminder'];

  const lower = match.toLowerCase();
  if (criticalWords.some(w => lower.includes(w))) return 'critical';
  if (highWords.some(w => lower.includes(w))) return 'high';
  if (mediumWords.some(w => lower.includes(w))) return 'medium';
  return 'low';
}

function deduplicateDetections(detections: UrgencyDetection[]): UrgencyDetection[] {
  const seen = new Set<string>();
  return detections.filter(d => {
    const key = d.matchedText.toLowerCase();
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function analyzeAttachments(attachments: AttachmentInfo[]): AttachmentAnalysisResult {
  if (!attachments || attachments.length === 0) {
    return {
      totalAttachments: 0,
      dangerousAttachments: 0,
      findings: [],
      risk: 'low'
    };
  }

  const findings: AttachmentFinding[] = [];
  let dangerousCount = 0;

  attachments.forEach(att => {
    const finding: AttachmentFinding = {
      filename: att.filename,
      size: att.size,
      mimeType: att.mimeType,
      dangerous: false,
      reasons: [],
      risk: 'low'
    };

    // Check extension
    const ext = att.filename.substring(att.filename.lastIndexOf('.')).toLowerCase();
    if (DANGEROUS_EXTENSIONS.includes(ext)) {
      finding.dangerous = true;
      finding.reasons.push(`Dangerous file extension: ${ext}`);
      finding.risk = 'high';
      dangerousCount++;
    }

    // Check for double extensions (trojan technique)
    if ((att.filename.match(/\./g) || []).length > 1) {
      finding.dangerous = true;
      finding.reasons.push('Multiple file extensions (possible disguise)');
      finding.risk = 'high';
      if (!dangerousCount) dangerousCount++;
    }

    // Check for executable content in archives
    if ( ['.zip', '.rar', '.7z'].includes(ext) ) {
      finding.reasons.push('Archive file - cannot scan contents');
      finding.risk = 'medium';
    }

    // Check size (very small attachments can be exploits)
    if (att.size > 0 && att.size < 1024) {
      finding.reasons.push('Unusually small file size (possible exploit)');
      finding.risk = finding.risk === 'high' ? 'high' : 'medium';
    }

    // Check for suspicious MIME types
    const suspiciousMimes = ['application/x-msdownload', 'application/x-executable', 
                             'application/javascript', 'application/x-dosexec'];
    if (suspiciousMimes.includes(att.mimeType)) {
      finding.dangerous = true;
      finding.reasons.push(`Suspicious MIME type: ${att.mimeType}`);
      finding.risk = 'high';
      if (!dangerousCount) dangerousCount++;
    }

    findings.push(finding);
  });

  return {
    totalAttachments: attachments.length,
    dangerousAttachments: dangerousCount,
    findings,
    risk: dangerousCount > 0 ? 'high' : findings.some(f => f.risk === 'medium') ? 'medium' : 'low'
  };
}

// ============================================================================
// Audit Functions
// ============================================================================

function performGatewayAudit(config: Partial<GatewayConfig>): GatewayAuditResult {
  const findings: AuditFinding[] = [];
  let score = 0;
  const maxScore = 100;

  // TLS Enforcement
  if (!config.tlsEnforced) {
    findings.push({
      category: 'TLS Security',
      severity: 'critical',
      issue: 'TLS encryption not enforced',
      recommendation: 'Enable TLS enforcement for all incoming and outgoing mail',
      pointsLost: 15
    });
  } else {
    score += 15;
    
    if (config.tlsMinVersion === '1.2' || config.tlsMinVersion === '1.3') {
      score += 5;
    } else if (!config.tlsMinVersion) {
      findings.push({
        category: 'TLS Security',
        severity: 'medium',
        issue: 'Minimum TLS version not specified',
        recommendation: 'Set minimum TLS version to 1.2 or higher',
        pointsLost: 5
      });
    } else if (config.tlsMinVersion === '1.0' || config.tlsMinVersion === '1.1') {
      findings.push({
        category: 'TLS Security',
        severity: 'high',
        issue: `Outdated minimum TLS version: ${config.tlsMinVersion}`,
        recommendation: 'Upgrade minimum TLS version to 1.2 or higher',
        pointsLost: 5
      });
    }
  }

  // Content Filtering
  if (!config.contentFilteringEnabled) {
    findings.push({
      category: 'Content Filtering',
      severity: 'critical',
      issue: 'Content filtering disabled',
      recommendation: 'Enable content filtering to block malicious content',
      pointsLost: 15
    });
  } else {
    score += 15;
  }

  // Authentication Checks
  if (!config.enableSpfCheck) {
    findings.push({
      category: 'Email Authentication',
      severity: 'high',
      issue: 'SPF checking disabled',
      recommendation: 'Enable SPF validation to detect spoofed emails',
      pointsLost: 10
    });
  } else {
    score += 10;
  }

  if (!config.enableDkimCheck) {
    findings.push({
      category: 'Email Authentication',
      severity: 'high',
      issue: 'DKIM checking disabled',
      recommendation: 'Enable DKIM validation to verify message integrity',
      pointsLost: 10
    });
  } else {
    score += 10;
  }

  if (!config.enableDmarcCheck) {
    findings.push({
      category: 'Email Authentication',
      severity: 'high',
      issue: 'DMARC checking disabled',
      recommendation: 'Enable DMARC validation for comprehensive authentication',
      pointsLost: 10
    });
  } else {
    score += 10;
  }

  // Size Limits
  if (!config.maxMessageSizeMB || config.maxMessageSizeMB > 50) {
    findings.push({
      category: 'Resource Limits',
      severity: 'medium',
      issue: config.maxMessageSizeMB 
        ? `Large maximum message size: ${config.maxMessageSizeMB}MB` 
        : 'No message size limit configured',
      recommendation: 'Set reasonable message size limit (25-50 MB)',
      pointsLost: 5
    });
  } else {
    score += 5;
  }

  // Recipient Limits
  if (!config.maxRecipients || config.maxRecipients > 500) {
    findings.push({
      category: 'Resource Limits',
      severity: 'medium',
      issue: config.maxRecipients
        ? `High recipient limit: ${config.maxRecipients}`
        : 'No recipient limit configured',
      recommendation: 'Set recipient limit to prevent spam blasts (100-500)',
      pointsLost: 5
    });
  } else {
    score += 5;
  }

  // Attachment Filtering
  if (!config.attachmentFilteringEnabled) {
    findings.push({
      category: 'Attachment Security',
      severity: 'high',
      issue: 'Attachment filtering disabled',
      recommendation: 'Enable attachment filtering to block dangerous file types',
      pointsLost: 10
    });
  } else {
    score += 10;
  }

  // Spam Threshold
  if (!config.spamThreshold) {
    findings.push({
      category: 'Spam Protection',
      severity: 'low',
      issue: 'Spam threshold not configured',
      recommendation: 'Configure appropriate spam threshold (recommended: 5-7)',
      pointsLost: 5
    });
  } else if (config.spamThreshold > 8) {
    findings.push({
      category: 'Spam Protection',
      severity: 'medium',
      issue: `Spam threshold too high: ${config.spamThreshold}`,
      recommendation: 'Lower spam threshold to catch more spam (recommended: 5-7)',
      pointsLost: 5
    });
  } else {
    score += 5;
  }

  const grade = calculateGrade(score, maxScore);

  return {
    overallScore: score,
    maxScore,
    grade,
    findings,
    summary: generateAuditSummary(score, findings)
  };
}

function calculateGrade(score: number, max: number): string {
  const percentage = (score / max) * 100;
  if (percentage >= 90) return 'A';
  if (percentage >= 80) return 'B';
  if (percentage >= 70) return 'C';
  if (percentage >= 60) return 'D';
  return 'F';
}

function generateAuditSummary(score: number, findings: AuditFinding[]): string {
  const criticalCount = findings.filter(f => f.severity === 'critical').length;
  const highCount = findings.filter(f => f.severity === 'high').length;
  
  if (criticalCount > 0) {
    return `CRITICAL: ${criticalCount} critical security issues require immediate attention.`;
  }
  if (highCount > 0) {
    return `WARNING: ${highCount} high-priority issues should be addressed soon.`;
  }
  if (findings.length === 0) {
    return 'Excellent! Your email gateway configuration meets security best practices.';
  }
  return `Good foundation with ${findings.length} minor improvements recommended.`;
}

// ============================================================================
// Simulation Functions
// ============================================================================

function generatePhishingTemplate(request: PhishingSimulationRequest): SimulationResult {
  const templateType = SIMULATION_TEMPLATES[request.type];
  
  if (!templateType) {
    throw new Error(`Unknown simulation type: ${request.type}`);
  }

  // Select template based on difficulty
  const availableTemplates = templateType.templates;
  const templateIndex = request.difficulty === 'expert' || request.difficulty === 'hard' 
    ? Math.min(1, availableTemplates.length - 1) 
    : 0;
    
  const template = availableTemplates[templateIndex];
  const companyName = request.companyName || 'Acme Corporation';

  // Generate realistic values
  const variables = {
    companyName,
    domain: `${companyName.toLowerCase().replace(/\s+/g, '')}.com`,
    executiveName: getRandomExecutive(),
    salesRep: getRandomSalesRep(),
    email: `employee@${companyName.toLowerCase().replace(/\s+/g, '')}.com`,
    timestamp: new Date().toISOString(),
    date: formatDate(new Date()),
    yesterdayDate: formatDate(subtractDays(new Date(), 1)),
    date15DaysAgo: formatDate(subtractDays(new Date(), 15)),
    date30DaysAgo: formatDate(subtractDays(new Date(), 30)),
    nextWeek: formatDate(addDays(new Date(), 7)),
    random: Math.random().toString(36).substring(2, 8).toUpperCase(),
    name: getRandomName()
  };

  // Replace template variables
  let subject = replaceVariables(template.subject, variables);
  let from = replaceVariables(template.from, variables);
  let body = replaceVariables(template.body, variables);

  return {
    type: request.type,
    typeName: templateType.name,
    description: templateType.description,
    difficulty: template.difficulty,
    subject,
    from,
    body,
    educationalTips: generateEducationalTips(request.type, template.indicators),
    redFlags: template.indicators,
    targetAudience: {
      department: request.targetDepartment || 'All Departments',
      role: request.targetRole || 'All Roles'
    }
  };
}

function replaceVariables(text: string, vars: Record<string, string>): string {
  let result = text;
  for (const [key, value] of Object.entries(vars)) {
    result = result.replace(new RegExp(`\\{${key}\\}`, 'g'), value);
  }
  return result;
}

function generateEducationalTips(type: string, indicators: string[]): EducationalTip[] {
  const baseTips: Record<string, EducationalTip[]> = {
    bec: [
      {
        title: 'Verify Through Another Channel',
        description: 'Always verify unusual financial requests through a different communication channel (phone call, in-person).'
      },
      {
        title: 'Check the Actual Email Address',
        description: 'Don\'t just look at the display name - check the actual email address in the From field.'
      },
      {
        title: 'Be Wary of Urgency',
        description: 'Attackers create artificial urgency to bypass normal verification procedures.'
      },
      {
        title: 'Establish Verification Protocols',
        description: 'Have company-wide procedures for verifying payment changes requiring dual authorization.'
      }
    ],
    credential_harvest: [
      {
        title: 'Inspect URLs Before Clicking',
        description: 'Hover over links to see the actual destination. Look for misspellings or wrong domains.'
      },
      {
        title: 'Go Direct to Websites',
        description: 'Instead of clicking links, navigate directly to the official website using your browser.'
      },
      {
        title: 'Enable Multi-Factor Authentication',
        description: 'Even if credentials are stolen, MFA prevents attackers from accessing accounts.'
      },
      {
        title: 'Recognize Official Communications',
        description: 'Legitimate companies rarely ask for passwords via email. When in doubt, contact IT.'
      }
    ],
    malware_delivery: [
      {
        title: 'Be Suspicious of Unexpected Attachments',
        description: 'Don\'t open attachments from unknown senders or unexpected messages from known contacts.'
      },
      {
        title: 'Check File Extensions',
        description: 'Be especially careful with .exe, .zip, .docm, .xlsm files which can contain malicious code.'
      },
      {
        title: 'Use Sandboxed Preview',
        description: 'Use email security tools that preview attachments in a safe environment before opening.'
      },
      {
        title: 'Verify with Sender',
        description: 'If you receive an unexpected attachment from someone you know, verify they sent it.'
      }
    ],
    invoice_fraud: [
      {
        title: 'Verify Vendor Changes',
        description: 'Always verify bank account changes through established contacts, not email.'
      },
      {
        title: 'Watch for Slight Variations',
        description: 'Attackers use domains that look similar to real vendors (e.g., vendor-invoice.com vs vendor.com).'
      },
      {
        title: 'Cross-Reference Invoices',
        description: 'Match invoices against purchase orders and delivery receipts before payment.'
      },
      {
        title: 'Implement Payment Controls',
        description: 'Use dual authorization for payments above a certain threshold.'
      }
    ]
  };

  return baseTips[type] || baseTips.credential_harvest;
}

// ============================================================================
// Utility Functions
// ============================================================================

function getHeaderValue(headers: EmailHeaders, name: string): string | null {
  if (!headers) return null;
  
  // Case-insensitive lookup
  const key = Object.keys(headers).find(k => k.toLowerCase() === name.toLowerCase());
  return key ? (Array.isArray(headers[key]) ? headers[key][0] : headers[key]) : null;
}

function getAllHeaderValues(headers: EmailHeaders, name: string): string[] {
  if (!headers) return [];
  
  const key = Object.keys(headers).find(k => k.toLowerCase() === name.toLowerCase());
  if (!key) return [];
  
  const value = headers[key];
  return Array.isArray(value) ? value : [value];
}

function extractFromHeader(headers: EmailHeaders): string | null {
  const from = getHeaderValue(headers, 'From');
  if (!from) return null;
  
  // Extract email from various formats
  const emailMatch = from.match(/<(.+?)>/);
  return emailMatch ? emailMatch[1] : from;
}

function extractReplyTo(headers: EmailHeaders): string | null {
  const replyTo = getHeaderValue(headers, 'Reply-To');
  if (!replyTo) return null;
  
  const emailMatch = String(replyTo).match(/<(.+?)>/);
  return emailMatch ? emailMatch[1] : replyTo;
}

function formatDate(date: Date): string {
  return date.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
}

function addDays(date: Date, days: number): Date {
  const result = new Date(date);
  result.setDate(result.getDate() + days);
  return result;
}

function subtractDays(date: Date, days: number): Date {
  return addDays(date, -days);
}

function getRandomExecutive(): string {
  const names = ['Robert Chen', 'Sarah Johnson', 'Michael Torres', 'Jennifer Williams', 'David Park'];
  return names[Math.floor(Math.random() * names.length)];
}

function getRandomSalesRep(): string {
  const names = ['Alex Morgan', 'Jordan Lee', 'Taylor Brooks', 'Casey Rivera', 'Morgan Quinn'];
  return names[Math.floor(Math.random() * names.length)];
}

function getRandomName(): string {
  const firstNames = ['John', 'Jane', 'Michael', 'Emily', 'David', 'Sarah', 'Chris', 'Amanda'];
  const lastNames = ['Smith', 'Johnson', 'Williams', 'Brown', 'Jones', 'Garcia', 'Miller', 'Davis'];
  return `${firstNames[Math.floor(Math.random() * firstNames.length)]} ${lastNames[Math.floor(Math.random() * lastNames.length)]}`;
}

// ============================================================================
// Response Types
// ============================================================================

interface SPFResult {
  present: boolean;
  result: string;
  detail: string;
  risk: string;
}

interface DKIMResult {
  present: boolean;
  signed: boolean;
  result: string;
  detail: string;
  risk: string;
}

interface DMARCResult {
  present: boolean;
  aligned: boolean;
  result: string;
  policy?: string;
  detail: string;
  risk: string;
}

interface Hop {
  raw: string;
  hopNumber: number;
  from: string | null;
  by: string | null;
  via: string | null;
  with: string | null;
  date: string | null;
  id: string | null;
  for: string | null;
}

interface ReceivedChainResult {
  hopCount: number;
  chain: Hop[];
  anomalies: string[];
  risk: string;
}

interface SpoofingResult {
  isSpoofed: boolean;
  confidence: number;
  issues: string[];
  risk: string;
}

interface URLFinding {
  url: string;
  suspicious: boolean;
  reasons: string[];
  risk: string;
}

interface URLAnalysisResult {
  totalUrls: number;
  suspiciousUrls: number;
  findings: URLFinding[];
  risk: string;
}

interface BrandDetection {
  brand: string;
  mentions: number;
  context: string;
  legitimateSender: boolean;
  suspicious: boolean;
}

interface BrandImpersonationResult {
  brandsDetected: BrandDetection[];
  suspiciousBrands: number;
  risk: string;
}

interface UrgencyDetection {
  pattern: string;
  matchedText: string;
  severity: string;
}

interface UrgencyAnalysisResult {
  detections: UrgencyDetection[];
  urgencyScore: number;
  overallSeverity: string;
  risk: string;
}

interface AttachmentFinding {
  filename: string;
  size: number;
  mimeType: string;
  dangerous: boolean;
  reasons: string[];
  risk: string;
}

interface AttachmentAnalysisResult {
  totalAttachments: number;
  dangerousAttachments: number;
  findings: AttachmentFinding[];
  risk: string;
}

interface AuditFinding {
  category: string;
  severity: string;
  issue: string;
  recommendation: string;
  pointsLost: number;
}

interface GatewayAuditResult {
  overallScore: number;
  maxScore: number;
  grade: string;
  findings: AuditFinding[];
  summary: string;
}

interface EducationalTip {
  title: string;
  description: string;
}

interface SimulationResult {
  type: string;
  typeName: string;
  description: string;
  difficulty: string;
  subject: string;
  from: string;
  body: string;
  educationalTips: EducationalTip[];
  redFlags: string[];
  targetAudience: {
    department: string;
    role: string;
  };
}

// ============================================================================
// API Handlers
// ============================================================================

async function handleAnalyze(request: EmailAnalysisRequest): Promise<object> {
  const startTime = Date.now();

  // Run all analyses in parallel
  const spf = analyzeSPF(request.headers || {});
  const dkim = analyzeDKIM(request.headers || {});
  const dmarc = analyzeDMARC(request.headers || {});
  const receivedChain = analyzeReceivedChain(request.headers || {});
  const spoofing = detectSpoofing(request);
  const urlAnalysis = analyzeURLs(`${request.subject || ''} ${request.body || ''}`);
  const brandImpersonation = detectBrandImpersonation(
    request.subject || '', 
    request.body || '', 
    request.from || ''
  );
  const urgencyLanguage = detectUrgencyLanguage(`${request.subject || ''} ${request.body || ''}`);
  const attachmentAnalysis = analyzeAttachments(request.attachments || []);

  // Calculate overall risk
  const risks = [spf.risk, dkim.risk, dmarc.risk, receivedChain.risk, spoofing.risk, 
                 urlAnalysis.risk, brandImpersonation.risk, urgencyLanguage.risk, 
                 attachmentAnalysis.risk];
  
  const highRiskCount = risks.filter(r => r === 'high').length;
  const mediumRiskCount = risks.filter(r => r === 'medium').length;
  
  let overallRisk: string;
  let overallScore: number;
  
  if (highRiskCount >= 3) {
    overallRisk = 'critical';
    overallScore = 10;
  } else if (highRiskCount >= 1) {
    overallRisk = 'high';
    overallScore = 30 + (highRiskCount * 10);
  } else if (mediumRiskCount >= 3) {
    overallRisk = 'medium';
    overallScore = 55;
  } else if (mediumRiskCount >= 1) {
    overallRisk = 'low';
    overallScore = 75;
  } else {
    overallRisk = 'safe';
    overallScore = 95;
  }

  return {
    success: true,
    analysisId: `ANA-${Date.now().toString(36).toUpperCase()}`,
    timestamp: new Date().toISOString(),
    processingTimeMs: Date.now() - startTime,
    overall: {
      risk: overallRisk,
      score: overallScore,
      verdict: getVerdict(overallRisk)
    },
    authentication: {
      spf,
      dkim,
      dmarc
    },
    headerAnalysis: {
      receivedChain,
      spoofing
    },
    contentAnalysis: {
      urls: urlAnalysis,
      brandImpersonation,
      urgencyLanguage,
      attachments: attachmentAnalysis
    },
    recommendations: generateRecommendations({ spf, dkim, dmarc, receivedChain, spoofing, 
                                                urlAnalysis, brandImpersonation, urgencyLanguage, 
                                                attachmentAnalysis })
  };
}

function getVerdict(risk: string): string {
  switch (risk) {
    case 'critical': return 'BLOCK - Highly suspicious email, likely malicious';
    case 'high': return 'QUARANTINE - Multiple security concerns detected';
    case 'medium': return 'REVIEW - Some suspicious elements, user caution advised';
    case 'low': return 'MONITOR - Minor concerns, generally safe but verify if unsure';
    case 'safe': return 'PASS - No significant threats detected';
    default: return 'UNKNOWN';
  }
}

function generateRecommendations(results: object): string[] {
  const recs: string[] = [];
  const r = results as any;
  
  if (r.spf.result === 'fail' || r.spf.result === 'softfail') {
    recs.push('SPF validation failed - email may be spoofed. Verify sender through another channel.');
  }
  if (r.dkim.result === 'fail') {
    recs.push('DKIM signature invalid - message may have been tampered with.');
  }
  if (r.spoofing.isSpoofed) {
    recs.push(`Spoofing detected: ${r.spoofing.issues.join('; ')}. Do not trust this email.`);
  }
  if (r.urlAnalysis.suspiciousUrls > 0) {
    recs.push(`${r.urlAnalysis.suspiciousUrls} suspicious URL(s) found. Do not click links.`);
  }
  if (r.brandImpersonation.suspiciousBrands > 0) {
    recs.push(`Possible brand impersonation of ${r.brandImpersonation.brandsDetected.filter((b: any) => b.suspicious).map((b: any) => b.brand).join(', ')}. Verify legitimacy.`);
  }
  if (r.urgencyLanguage.urgencyScore > 40) {
    recs.push('High urgency language detected - attackers often use pressure tactics. Take time to verify.');
  }
  if (r.attachmentAnalysis.dangerousAttachments > 0) {
    recs.push(`${r.attachmentAnalysis.dangerousAttachments} dangerous attachment(s) detected. Do not open.`);
  }
  if (recs.length === 0) {
    recs.push('No specific recommendations - email appears safe based on analysis.');
  }

  return recs;
}

async function handleSimulate(request: PhishingSimulationRequest): Promise<object> {
  const result = generatePhishingTemplate(request);
  
  return {
    success: true,
    simulationId: `SIM-${Date.now().toString(36).toUpperCase()}`,
    timestamp: new Date().toISOString(),
    ...result,
    usageGuidelines: [
      'Use only for authorized security awareness training',
      'Obtain proper consent before sending simulations',
      'Provide immediate feedback and education after simulation',
      'Track metrics but respect employee privacy',
      'Never use real malware or actual data exfiltration'
    ],
    trackingOptions: {
      trackingPixel: 'Include invisible tracking pixel to measure email opens',
      linkTracking: 'Replace URLs with tracked redirects to measure clicks',
      reportButton: 'Add "Report Phishing" button to train reporting behavior',
      timingTracking: 'Measure time between email receipt and link click/report'
    }
  };
}

async function handleAudit(request: AuditRequest): Promise<object> {
  const gatewayConfig: GatewayConfig = {
    tlsEnforced: request.gatewayConfig?.tlsEnforced ?? false,
    tlsMinVersion: request.gatewayConfig?.tlsMinVersion,
    contentFilteringEnabled: request.gatewayConfig?.contentFilteringEnabled ?? false,
    maxMessageSizeMB: request.gatewayConfig?.maxMessageSizeMB,
    maxRecipients: request.gatewayConfig?.maxRecipients,
    attachmentFilteringEnabled: request.gatewayConfig?.attachmentFilteringEnabled ?? false,
    spamThreshold: request.gatewayConfig?.spamThreshold,
    enableSpfCheck: request.gatewayConfig?.enableSpfCheck ?? false,
    enableDkimCheck: request.gatewayConfig?.enableDkimCheck ?? false,
    enableDmarcCheck: request.gatewayConfig?.enableDmarcCheck ?? false
  };

  const gatewayAudit = performGatewayAudit(gatewayConfig);

  // Domain-based checks
  const domainChecks = request.domain ? analyzeDomainSecurity(request.domain) : null;

  // Compliance checks
  const complianceChecks = checkCompliance(gatewayConfig);

  return {
    success: true,
    auditId: `AUD-${Date.now().toString(36).toUpperCase()}`,
    timestamp: new Date().toISOString(),
    auditedDomain: request.domain || 'Not specified',
    gatewayConfiguration: gatewayAudit,
    domainSecurity: domainChecks,
    compliance: complianceChecks,
    remediationPlan: generateRemediationPlan(gatewayAudit.findings)
  };
}

function analyzeDomainSecurity(domain: string): object {
  // Simulated domain security analysis
  return {
    domain,
    checks: {
      spf: {
        status: 'check_required',
        recommendation: `Ensure SPF record exists for ${domain} with -all termination`
      },
      dkim: {
        status: 'check_required',
        recommendation: 'Implement DKIM signing for outgoing emails'
      },
      dmarc: {
        status: 'check_required',
        recommendation: `Create DMARC record for ${domain}, start with p=none and monitor`
      },
      mx: {
        status: 'check_required',
        recommendation: 'Verify MX records point to legitimate mail servers'
      }
    },
    recommendedRecord: {
      spf: `v=spf1 include:_spf.${domain} ~all`,
      dmarc: `v=DMARC1; p=none; rua=mailto:dmarc@${domain}; ruf=mailto:dmarc@${domain}; ad=r; fo=1`
    }
  };
}

function checkCompliance(config: GatewayConfig): object {
  const checks: object[] = [];

  // GDPR Compliance
  checks.push({
    framework: 'GDPR',
    requirements: [
      {
        requirement: 'Email Consent Management',
        status: config.contentFilteringEnabled ? 'partial' : 'warning',
        description: 'Must obtain explicit consent for marketing emails'
      },
      {
        requirement: 'Data Subject Access Requests',
        status: 'informational',
        description: 'Ability to export/delete user email data on request'
      },
      {
        requirement: 'Data Retention Policies',
        status: 'informational',
        description: 'Define and enforce email retention periods'
      },
      {
        requirement: 'Breach Notification',
        status: config.enableDmarcCheck ? 'pass' : 'warning',
        description: 'DMARC reports help detect potential breaches'
      }
    ]
  });

  // CAN-SPAM Compliance
  checks.push({
    framework: 'CAN-SPAM Act',
    requirements: [
      {
        requirement: 'Accurate Header Information',
        status: config.enableSpfCheck ? 'pass' : 'warning',
        description: 'From domain must accurately identify sender'
      },
      {
        requirement: 'Subject Line Truthfulness',
        status: 'informational',
        description: 'Subject lines must not be misleading'
      },
      {
        requirement: 'Opt-out Mechanism',
        status: 'informational',
        description: 'Must provide working unsubscribe mechanism'
      },
      {
        requirement: 'Physical Address',
        status: 'informational',
        description: 'Must include valid physical postal address'
      },
      {
        requirement: 'Monitoring Third Parties',
        status: config.contentFilteringEnabled ? 'pass' : 'warning',
        description: 'Monitor marketing partners for compliance'
      }
    ]
  });

  return checks;
}

function generateRemediationPlan(findings: AuditFinding[]): object {
  const critical = findings.filter(f => f.severity === 'critical');
  const high = findings.filter(f => f.severity === 'high');
  const medium = findings.filter(f => f.severity === 'medium');
  const low = findings.filter(f => f.severity === 'low');

  return {
    immediateActions: critical.map(f => ({
      priority: 'P1 - Immediate',
      issue: f.issue,
      action: f.recommendation,
      timeframe: 'Within 24 hours'
    })),
    shortTermActions: high.map(f => ({
      priority: 'P2 - This Week',
      issue: f.issue,
      action: f.recommendation,
      timeframe: 'Within 7 days'
    })),
    mediumTermActions: medium.map(f => ({
      priority: 'P3 - This Month',
      issue: f.issue,
      action: f.recommendation,
      timeframe: 'Within 30 days'
    })),
    longTermImprovements: low.map(f => ({
      priority: 'P4 - Ongoing',
      issue: f.issue,
      action: f.recommendation,
      timeframe: 'Next quarter'
    }))
  };
}

// ============================================================================
// Server Setup
// ============================================================================

console.log(`🔐 Email Security & Phishing Simulation Service starting on port ${PORT}...`);

serve({
  port: PORT,
  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const path = url.pathname;

    // CORS headers
    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Content-Type': 'application/json'
    };

    // Handle preflight
    if (req.method === 'OPTIONS') {
      return new Response(null, { headers: corsHeaders });
    }

    try {
      // Health check endpoint
      if (path === '/health' && req.method === 'GET') {
        return Response.json({
          status: 'healthy',
          service: 'email-security',
          version: '1.0.0',
          uptime: process.uptime(),
          endpoints: [
            'POST /api/analyze - Analyze email headers/content for security threats',
            'POST /api/simulate - Generate phishing simulation templates',
            'POST /api/audit - Perform email security audit',
            'GET /health - Service health check'
          ],
          capabilities: [
            'Email Header Analysis (SPF/DKIM/DMARC)',
            'Received Chain Analysis',
            'Spoofing Detection',
            'URL Analysis',
            'Brand Impersonation Detection',
            'Urgency Language Detection',
            'Attachment Risk Analysis',
            'Gateway Configuration Audit',
            'Phishing Simulation Templates',
            'Compliance Checking (GDPR/CAN-SPAM)'
          ]
        }, { headers: corsHeaders });
      }

      // Analyze endpoint
      if (path === '/api/analyze' && req.method === 'POST') {
        const body = await req.json() as EmailAnalysisRequest;
        const result = await handleAnalyze(body);
        return Response.json(result, { headers: corsHeaders });
      }

      // Simulate endpoint
      if (path === '/api/simulate' && req.method === 'POST') {
        const body = await req.json() as PhishingSimulationRequest;
        
        // Validate request
        if (!body.type || !['bec', 'credential_harvest', 'malware_delivery', 'invoice_fraud'].includes(body.type)) {
          return Response.json({
            success: false,
            error: 'Invalid simulation type. Must be one of: bec, credential_harvest, malware_delivery, invoice_fraud'
          }, { status: 400, headers: corsHeaders });
        }

        const result = await handleSimulate(body);
        return Response.json(result, { headers: corsHeaders });
      }

      // Audit endpoint
      if (path === '/api/audit' && req.method === 'POST') {
        const body = await req.json() as AuditRequest;
        const result = await handleAudit(body);
        return Response.json(result, { headers: corsHeaders });
      }

      // 404 for unknown routes
      return Response.json({
        success: false,
        error: 'Endpoint not found',
        availableEndpoints: {
          'GET /health': 'Service health check',
          'POST /api/analyze': 'Analyze email for security threats',
          'POST /api/simulate': 'Generate phishing simulation',
          'POST /api/audit': 'Run security audit'
        }
      }, { status: 404, headers: corsHeaders });

    } catch (error) {
      console.error('Error processing request:', error);
      return Response.json({
        success: false,
        error: 'Internal server error',
        message: error instanceof Error ? error.message : 'Unknown error'
      }, { status: 500, headers: corsHeaders });
    }
  }
});

console.log(`
╔══════════════════════════════════════════════════════════════╗
║           🔐 Email Security & Phishing Simulation 🔐         ║
╠══════════════════════════════════════════════════════════════╣
║  Service running at: http://localhost:${PORT}                    ║
║                                                               ║
║  Available Endpoints:                                         ║
║  • POST /api/analyze   - Analyze email security              ║
║  • POST /api/simulate  - Generate phishing simulation        ║
║  • POST /api/audit     - Full security audit                 ║
║  • GET  /health        - Health check                        ║
╚══════════════════════════════════════════════════════════════╝
`);
