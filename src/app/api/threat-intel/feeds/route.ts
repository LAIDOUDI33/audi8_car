/**
 * Threat Intelligence Feeds API Route
 * 
 * Provides aggregated threat feed data from multiple sources:
 * - CISA Known Exploited Vulnerabilities (KEV)
 * - EPSS (Exploit Prediction Scoring System)
 * - NIST National Vulnerability Database (NVD)
 * - Vendor Security Advisories
 * - Industry-Specific Threat Feeds
 */

import { NextRequest, NextResponse } from 'next/server';

// ============================================================================
// Types
// ============================================================================

interface ThreatFeedItem {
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
  kevDueDate?: string;
  publishedAt: string;
  updatedAt: string;
  tags: string[];
  iocCount: number;
  references: Array<{ url: string; label: string }>;
}

interface FeedSource {
  id: string;
  name: string;
  description: string;
  type: string;
  updateFrequency: string;
  lastSync: string;
  status: 'active' | 'error' | 'syncing';
  itemCount: number;
}

// ============================================================================
// Mock Data
// ============================================================================

const mockFeeds: ThreatFeedItem[] = [
  // CISA KEV Entries
  {
    id: 'feed-001',
    source: 'CISA_KEV',
    sourceName: 'CISA Known Exploited Vulnerabilities',
    title: 'XZ Utils Backdoor via liblzma (CVE-2024-3094)',
    description: 'A critical backdoor was discovered in the xz-utils compression library, specifically in the liblzma component. The backdoor allows remote attackers to bypass sshd authentication and gain unauthorized access to affected systems.',
    severity: 'critical',
    cveId: 'CVE-2024-3094',
    cvssScore: 10.0,
    epssScore: 0.98765,
    isKEV: true,
    kevDueDate: '2024-04-15',
    publishedAt: '2024-03-29T14:00:00Z',
    updatedAt: '2024-03-30T10:00:00Z',
    tags: ['supply-chain', 'backdoor', 'linux', 'xz-utils', 'critical', 'rce'],
    iocCount: 89,
    references: [
      { url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog', label: 'CISA Catalog' },
      { url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-3094', label: 'NVD Entry' },
    ],
  },
  {
    id: 'feed-002',
    source: 'CISA_KEV',
    sourceName: 'CISA Known Exploited Vulnerabilities',
    title: 'Apple CoreGraphics Out-of-Bounds Write (CVE-2024-23222)',
    description: 'An out-of-bounds write issue exists in the ImageIO framework that could lead to arbitrary code execution when processing a maliciously crafted image file. Apple is aware of reports of active exploitation.',
    severity: 'critical',
    cveId: 'CVE-2024-23222',
    cvssScore: 9.8,
    epssScore: 0.95432,
    isKEV: true,
    kevDueDate: '2024-03-07',
    publishedAt: '2024-02-15T10:00:00Z',
    updatedAt: '2024-02-16T08:30:00Z',
    tags: ['zero-day', 'rce', 'apple', 'macos', 'ios', 'ipados'],
    iocCount: 47,
    references: [
      { url: 'https://support.apple.com/en-us/HT213926', label: 'Apple Advisory' },
      { url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog', label: 'CISA Catalog' },
    ],
  },
  {
    id: 'feed-003',
    source: 'CISA_KEV',
    sourceName: 'CISA Known Exploited Vulnerabilities',
    title: 'Ivanti EPMM Command Injection (CVE-2024-21887)',
    description: 'A command injection vulnerability exists in the web API endpoint of Ivanti EPMM that allows authenticated administrative users to execute arbitrary commands on the appliance through specially crafted input.',
    severity: 'critical',
    cveId: 'CVE-2024-21887',
    cvssScore: 9.8,
    epssScore: 0.89123,
    isKEV: true,
    kevDueDate: '2024-02-19',
    publishedAt: '2024-01-23T14:00:00Z',
    updatedAt: '2024-02-01T09:15:00Z',
    tags: ['rce', 'ivanti', 'mobile', 'auth-bypass', 'command-injection'],
    iocCount: 23,
    references: [
      { url: 'https://forums.ivanti.com/s/article/CVE-2024-21887', label: 'Ivanti Advisory' },
      { url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog', label: 'CISA Catalog' },
    ],
  },
  {
    id: 'feed-004',
    source: 'CISA_KEV',
    sourceName: 'CISA Known Exploited Vulnerabilities',
    title: 'Windows SmartScreen Security Feature Bypass (CVE-2024-21412)',
    description: 'A security feature bypass vulnerability exists in Windows SmartScreen that could allow an attacker to evade SmartScreen protections. An attacker could create a malicious file that would appear trusted to the user.',
    severity: 'high',
    cveId: 'CVE-2024-21412',
    cvssScore: 8.8,
    epssScore: 0.67891,
    isKEV: true,
    kevDueDate: '2024-03-07',
    publishedAt: '2024-02-13T18:00:00Z',
    updatedAt: '2024-02-14T11:20:00Z',
    tags: ['windows', 'smart-screen', 'bypass', 'microsoft', 'social-engineering'],
    iocCount: 34,
    references: [
      { url: 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-21412', label: 'MSRC' },
      { url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog', label: 'CISA Catalog' },
    ],
  },
  {
    id: 'feed-005',
    source: 'CISA_KEV',
    sourceName: 'CISA Known Exploited Vulnerabilities',
    title: 'Apache ActiveMQ Deserialization RCE (CVE-2023-46604)',
    description: 'Deserialization of untrusted data vulnerability in OpenWire protocol listener of Apache ActiveMQ allows remote attackers to run arbitrary shell commands by manipulating serialized class types in the OpenWire command.',
    severity: 'critical',
    cveId: 'CVE-2023-46604',
    cvssScore: 10.0,
    epssScore: 0.94321,
    isKEV: true,
    kevDueDate: '2024-02-22',
    publishedAt: '2023-10-26T10:00:00Z',
    updatedAt: '2024-01-15T14:30:00Z',
    tags: ['rce', 'apache', 'messaging', 'deserialization', 'java'],
    iocCount: 67,
    references: [
      { url: 'https://activemq.apache.org/security-advisories.data/CVE-2023-46604-announcement.txt', label: 'Apache Advisory' },
      { url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog', label: 'CISA Catalog' },
    ],
  },
  {
    id: 'feed-006',
    source: 'CISA_KEV',
    sourceName: 'CISA Known Exploited Vulnerabilities',
    title: 'Citrix ADC Session Token Disclosure (CVE-2023-4966)',
    description: 'Citrix ADC and Gateway are susceptible to a session token disclosure vulnerability that could allow an attacker to hijack existing user sessions and gain unauthorized access to applications.',
    severity: 'high',
    cveId: 'CVE-2023-4966',
    cvssScore: 9.4,
    epssScore: 0.82345,
    isKEV: true,
    kevDueDate: '2024-02-22',
    publishedAt: '2023-10-10T08:00:00Z',
    updatedAt: '2024-02-05T16:00:00Z',
    tags: ['info-disclosure', 'citrix', 'gateway', 'session-hijack', 'authentication'],
    iocCount: 41,
    references: [
      { url: 'https://support.citrix.com/article/CTX579577', label: 'Citrix Advisory' },
      { url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog', label: 'CISA Catalog' },
    ],
  },

  // EPSS Entries
  {
    id: 'feed-007',
    source: 'EPSS',
    sourceName: 'Exploit Prediction Scoring System',
    title: 'Progress OpenEdge Authentication Bypass (CVE-2024-2362)',
    description: 'Critical authentication bypass vulnerability in Progress OpenEdge allowing unauthorized access to databases. High exploitation probability based on EPSS model.',
    severity: 'critical',
    cveId: 'CVE-2024-2362',
    cvssScore: 9.8,
    epssScore: 0.76543,
    isKEV: false,
    publishedAt: '2024-02-08T12:00:00Z',
    updatedAt: '2024-02-10T16:45:00Z',
    tags: ['auth-bypass', 'database', 'progress', 'openedge'],
    iocCount: 12,
    references: [
      { url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-2362', label: 'NVD Entry' },
      { url: 'https://epss.cyentia.com/', label: 'EPSS Data' },
    ],
  },
  {
    id: 'feed-008',
    source: 'EPSS',
    sourceName: 'Exploit Prediction Scoring System',
    title: 'Chrome V8 Type Confusion (CVE-2024-XXXXX)',
    description: 'Type confusion vulnerability in Chrome V8 engine. EPSS indicates elevated exploitation probability due to widespread attack surface.',
    severity: 'high',
    cveId: 'CVE-2024-28268',
    cvssScore: 8.8,
    epssScore: 0.65432,
    isKEV: false,
    publishedAt: '2024-02-20T09:00:00Z',
    updatedAt: '2024-02-21T11:30:00Z',
    tags: ['chrome', 'browser', 'type-confusion', 'rce'],
    iocCount: 8,
    references: [
      { url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-28268', label: 'NVD Entry' },
      { url: 'https://chromereleases.googleblog.com/', label: 'Chrome Releases' },
    ],
  },

  // NIST NVD Entries
  {
    id: 'feed-009',
    source: 'NIST_NVD',
    sourceName: 'National Vulnerability Database',
    title: 'WordPress Plugin SQL Injection (CVE-2024-XXXXX)',
    description: 'SQL injection vulnerability discovered in popular WordPress plugin with over 1M installations. Allows unauthenticated data extraction.',
    severity: 'high',
    cveId: 'CVE-2024-27856',
    cvssScore: 9.8,
    epssScore: 0.45678,
    isKEV: false,
    publishedAt: '2024-02-25T14:00:00Z',
    updatedAt: '2024-02-25T16:00:00Z',
    tags: ['wordpress', 'sql-injection', 'cms', 'web'],
    iocCount: 5,
    references: [
      { url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-27856', label: 'NVD Entry' },
      { url: 'https://plugins.wordpress.org/', label: 'Plugin Repository' },
    ],
  },
  {
    id: 'feed-010',
    source: 'NIST_NVD',
    sourceName: 'National Vulnerability Database',
    title: 'Linux Kernel Netfilter Use-After-Free (CVE-2024-XXXXX)',
    description: 'Use-after-free vulnerability in Linux kernel netfilter subsystem could allow local privilege escalation or denial of service.',
    severity: 'high',
    cveId: 'CVE-2024-1086',
    cvssScore: 7.8,
    epssScore: 0.54321,
    isKEV: false,
    publishedAt: '2024-02-18T10:00:00Z',
    updatedAt: '2024-02-19T12:00:00Z',
    tags: ['linux', 'kernel', 'privilege-escalation', 'uaf'],
    iocCount: 15,
    references: [
      { url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-1086', label: 'NVD Entry' },
      { url: 'https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/', label: 'Kernel Git' },
    ],
  },

  // Vendor Advisories
  {
    id: 'feed-011',
    source: 'VENDOR',
    sourceName: 'Microsoft Security Response Center',
    title: 'February 2024 Patch Tuesday - Critical Updates',
    description: 'Microsoft released security updates for 94 vulnerabilities, including 3 actively exploited zero-days. Priority patches for Exchange Server, Office, and Windows components.',
    severity: 'critical',
    cvssScore: undefined,
    epssScore: undefined,
    isKEV: false,
    publishedAt: '2024-02-13T18:00:00Z',
    updatedAt: '2024-02-13T18:00:00Z',
    tags: ['microsoft', 'patch-tuesday', 'windows', 'exchange', 'office'],
    iocCount: 156,
    references: [
      { url: 'https://msrc.microsoft.com/update-guide/releaseNote/2024-Feb', label: 'MSRC Release Notes' },
    ],
  },
  {
    id: 'feed-012',
    source: 'VENDOR',
    sourceName: 'Cisco Security Advisories',
    title: 'Critical IOS XE Web UI Vulnerability (CVE-2023-20198)',
    description: 'Critical vulnerability in Cisco IOS XE Web UI could allow remote code execution with root privileges. Affects thousands of internet-facing devices.',
    severity: 'critical',
    cveId: 'CVE-2023-20198',
    cvssScore: 9.9,
    epssScore: 0.87654,
    isKEV: false,
    publishedAt: '2024-02-05T12:00:00Z',
    updatedAt: '2024-02-06T08:00:00Z',
    tags: ['cisco', 'ios-xe', 'networking', 'rce', 'web-ui'],
    iocCount: 34,
    references: [
      { url: 'https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-iosxe-webui-privesc', label: 'Cisco Advisory' },
    ],
  },

  // Industry-Specific Feeds
  {
    id: 'feed-013',
    source: 'INDUSTRY',
    sourceName: 'Healthcare ISAC',
    title: 'Healthcare Sector Targeted by Ransomware Campaign',
    description: 'New ransomware variant specifically targeting healthcare systems with double-extortion tactics. Multiple hospitals reported incidents this week.',
    severity: 'critical',
    cvssScore: undefined,
    epssScore: undefined,
    isKEV: false,
    publishedAt: '2024-02-17T06:00:00Z',
    updatedAt: '2024-02-17T08:00:00Z',
    tags: ['ransomware', 'healthcare', 'double-extortion', 'sector-specific', 'patient-safety'],
    iocCount: 156,
    references: [
      { url: 'https://www.h-isac.org/', label: 'H-ISAC' },
    ],
  },
  {
    id: 'feed-014',
    source: 'INDUSTRY',
    sourceName: 'Financial Services ISAC',
    title: 'Financial Sector: Increased Credential Stuffing Attacks',
    description: 'Coordinated credential stuffing campaign targeting major financial institutions. Leaked credentials from third-party breaches being weaponized.',
    severity: 'high',
    cvssScore: undefined,
    epssScore: undefined,
    isKEV: false,
    publishedAt: '2024-02-16T09:00:00Z',
    updatedAt: '2024-02-16T14:00:00Z',
    tags: ['credential-stuffing', 'financial', 'account-takeover', 'fs-isac'],
    iocCount: 234,
    references: [
      { url: 'https://www.fs-isac.org/', label: 'FS-ISAC' },
    ],
  },
];

const feedSources: FeedSource[] = [
  {
    id: 'cisa_kev',
    name: 'CISA Known Exploited Vulnerabilities',
    description: 'Binding operational directive requiring federal agencies to remediate actively exploited vulnerabilities',
    type: 'Government',
    updateFrequency: 'Weekly',
    lastSync: new Date().toISOString(),
    status: 'active',
    itemCount: 967,
  },
  {
    id: 'epss',
    name: 'Exploit Prediction Scoring System',
    description: 'Data-driven model estimating probability of vulnerability exploitation in the next 30 days',
    type: 'Research',
    updateFrequency: 'Daily',
    lastSync: new Date(Date.now() - 3600000).toISOString(),
    status: 'active',
    itemCount: 195000,
  },
  {
    id: 'nist_nvd',
    name: 'National Vulnerability Database',
    description: 'US government repository of standards based vulnerability management data',
    type: 'Government',
    updateFrequency: 'Daily',
    lastSync: new Date(Date.now() - 7200000).toISOString(),
    status: 'active',
    itemCount: 210000,
  },
  {
    id: 'vendor_ms',
    name: 'Microsoft Security Response Center',
    description: 'Official Microsoft security bulletins and advisories',
    type: 'Vendor',
    updateFrequency: 'Monthly (Patch Tuesday)',
    lastSync: new Date(Date.now() - 86400000).toISOString(),
    status: 'active',
    itemCount: 4500,
  },
  {
    id: 'industry_healthcare',
    name: 'Healthcare ISAC',
    description: 'Threat intelligence specific to healthcare sector organizations',
    type: 'Industry',
    updateFrequency: 'Real-time',
    lastSync: new Date(Date.now() - 1800000).toISOString(),
    status: 'active',
    itemCount: 12450,
  },
  {
    id: 'industry_financial',
    name: 'Financial Services ISAC',
    description: 'Threat intelligence for financial services sector',
    type: 'Industry',
    updateFrequency: 'Real-time',
    lastSync: new Date(Date.now() - 900000).toISOString(),
    status: 'active',
    itemCount: 28700,
  },
];

// ============================================================================
// Helper Functions
// ============================================================================

function filterFeeds(feeds: ThreatFeedItem[], params: URLSearchParams): ThreatFeedItem[] {
  let result = [...feeds];

  // Filter by source
  const source = params.get('source');
  if (source) {
    result = result.filter(f => f.source === source);
  }

  // Filter by severity
  const severity = params.get('severity');
  if (severity && ['critical', 'high', 'medium', 'low'].includes(severity)) {
    result = result.filter(f => f.severity === severity);
  }

  // Filter by KEV status
  const kevOnly = params.get('kevOnly');
  if (kevOnly === 'true') {
    result = result.filter(f => f.isKEV);
  }

  // Filter by CVE ID
  const cveId = params.get('cveId');
  if (cveId) {
    result = result.filter(f => f.cveId?.toLowerCase().includes(cveId.toLowerCase()));
  }

  // Search query
  const search = params.get('search');
  if (search) {
    const query = search.toLowerCase();
    result = result.filter(f =>
      f.title.toLowerCase().includes(query) ||
      f.description.toLowerCase().includes(query) ||
      f.tags.some(t => t.toLowerCase().includes(query))
    );
  }

  // Sort
  const sortBy = params.get('sortBy') || 'updatedAt';
  const sortOrder = params.get('sortOrder') || 'desc';

  result.sort((a, b) => {
    let comparison = 0;

    switch (sortBy) {
      case 'publishedAt':
        comparison = new Date(a.publishedAt).getTime() - new Date(b.publishedAt).getTime();
        break;
      case 'severity':
        const severityOrder = { critical: 4, high: 3, medium: 2, low: 1 };
        comparison = (severityOrder[a.severity] || 0) - (severityOrder[b.severity] || 0);
        break;
      case 'cvssScore':
        comparison = (a.cvssScore || 0) - (b.cvssScore || 0);
        break;
      case 'epssScore':
        comparison = (a.epssScore || 0) - (b.epssScore || 0);
        break;
      case 'updatedAt':
      default:
        comparison = new Date(a.updatedAt).getTime() - new Date(b.updatedAt).getTime();
        break;
    }

    return sortOrder === 'desc' ? -comparison : comparison;
  });

  return result;
}

function paginate<T>(items: T[], page: number, limit: number): { data: T[]; total: number; page: number; totalPages: number; limit: number } {
  const total = items.length;
  const totalPages = Math.ceil(total / limit);
  const startIndex = (page - 1) * limit;
  const data = items.slice(startIndex, startIndex + limit);

  return { data, total, page, totalPages, limit };
}

// ============================================================================
// API Handler
// ============================================================================

export async function GET(request: NextRequest) {
  try {
    const { searchParams } = new URL(request.url);

    // Check if requesting feed sources metadata
    if (searchParams.get('sources') === 'true') {
      return NextResponse.json({
        success: true,
        data: feedSources,
        timestamp: new Date().toISOString(),
      });
    }

    // Parse pagination parameters
    const page = Math.max(1, parseInt(searchParams.get('page') || '1'));
    const limit = Math.min(100, Math.max(1, parseInt(searchParams.get('limit') || '20')));

    // Filter and sort feeds
    const filteredFeeds = filterFeeds(mockFeeds, searchParams);

    // Paginate results
    const paginatedResult = paginate(filteredFeeds, page, limit);

    // Calculate summary statistics
    const stats = {
      totalFeeds: mockFeeds.length,
      criticalCount: mockFeeds.filter(f => f.severity === 'critical').length,
      highCount: mockFeeds.filter(f => f.severity === 'high').length,
      kevCount: mockFeeds.filter(f => f.isKEV).length,
      avgEPSS: mockFeeds.reduce((sum, f) => sum + (f.epssScore || 0), 0) / mockFeeds.filter(f => f.epssScore).length,
      sources: {
        CISA_KEV: mockFeeds.filter(f => f.source === 'CISA_KEV').length,
        EPSS: mockFeeds.filter(f => f.source === 'EPSS').length,
        NIST_NVD: mockFeeds.filter(f => f.source === 'NIST_NVD').length,
        VENDOR: mockFeeds.filter(f => f.source === 'VENDOR').length,
        INDUSTRY: mockFeeds.filter(f => f.source === 'INDUSTRY').length,
      },
    };

    return NextResponse.json({
      success: true,
      data: paginatedResult.data,
      pagination: {
        total: paginatedResult.total,
        page: paginatedResult.page,
        totalPages: paginatedResult.totalPages,
        limit: paginatedResult.limit,
      },
      stats,
      timestamp: new Date().toISOString(),
    });
  } catch (error) {
    console.error('Error fetching threat feeds:', error);
    return NextResponse.json(
      {
        success: false,
        error: 'Failed to fetch threat feeds',
        message: error instanceof Error ? error.message : 'Unknown error',
      },
      { status: 500 }
    );
  }
}

export async function POST(request: NextRequest) {
  try {
    const body = await request.json();
    const { action, feedIds } = body;

    switch (action) {
      case 'refresh':
        // Simulate refreshing feeds
        return NextResponse.json({
          success: true,
          message: `Refreshing ${feedIds?.length || 'all'} feeds`,
          refreshStarted: true,
          estimatedCompletion: new Date(Date.now() + 60000).toISOString(),
          timestamp: new Date().toISOString(),
        });

      case 'subscribe':
        // Subscribe to a new feed source
        return NextResponse.json({
          success: true,
          message: 'Successfully subscribed to feed',
          subscription: {
            id: body.sourceId,
            status: 'active',
            subscribedAt: new Date().toISOString(),
          },
          timestamp: new Date().toISOString(),
        });

      case 'unsubscribe':
        return NextResponse.json({
          success: true,
          message: 'Successfully unsubscribed from feed',
          timestamp: new Date().toISOString(),
        });

      default:
        return NextResponse.json(
          {
            success: false,
            error: 'Invalid action specified',
            validActions: ['refresh', 'subscribe', 'unsubscribe'],
          },
          { status: 400 }
        );
    }
  } catch (error) {
    console.error('Error processing feeds request:', error);
    return NextResponse.json(
      {
        success: false,
        error: 'Failed to process request',
        message: error instanceof Error ? error.message : 'Unknown error',
      },
      { status: 500 }
    );
  }
}
