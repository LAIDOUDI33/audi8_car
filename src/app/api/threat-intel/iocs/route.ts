/**
 * Indicators of Compromise (IOC) API Route
 * 
 * CRUD operations for IOC management:
 * - IP addresses, domains, hashes, URLs, emails
 * - IOC reputation lookup and scoring
 * - Blocklist integration hints
 * - Search and filter capabilities
 */

import { NextRequest, NextResponse } from 'next/server';

// ============================================================================
// Types
// ============================================================================

interface IOC {
  id: string;
  type: 'ip' | 'domain' | 'hash' | 'url' | 'email' | 'mutex' | 'registry';
  value: string;
  threatLevel: 'critical' | 'high' | 'medium' | 'low';
  confidence: number; // 0-100
  source: string;
  sourceUrl?: string;
  description: string;
  firstSeen: string;
  lastSeen: string;
  tags: string[];
  tlp: 'WHITE' | 'GREEN' | 'AMBER' | 'RED';
  status: 'active' | 'expired' | 'false_positive' | 'under_review';
  relatedCVEs: string[];
  relatedActors: string[];
  campaigns: string[];
  reputationData?: ReputationData;
}

interface ReputationData {
  overallScore: number; // 0-100 (higher = more malicious)
  category: 'malicious' | 'suspicious' | 'neutral' | 'safe';
  enginesDetected: number;
  totalEngines: number;
  firstSubmission: string;
  lastAnalysis: string;
  details: Array<{
    engine: string;
    result: string;
    detected: boolean;
    date: string;
  }>;
}

interface CreateIOCRequest {
  type: IOC['type'];
  value: string;
  threatLevel: IOC['threatLevel'];
  confidence: number;
  source: string;
  description: string;
  tlp: IOC['tlp'];
  tags: string[];
  relatedCVEs?: string[];
  relatedActors?: string[];
}

interface UpdateIOCRequest {
  threatLevel?: IOC['threatLevel'];
  confidence?: number;
  status?: IOC['status'];
  tlp?: IOC['tlp'];
  description?: string;
  tags?: string[];
  relatedCVEs?: string[];
  relatedActors?: string[];
}

// ============================================================================
// Mock Data
// ============================================================================

const mockIOCs: IOC[] = [
  {
    id: 'ioc-001',
    type: 'ip',
    value: '185.220.101[.]44',
    threatLevel: 'critical',
    confidence: 95,
    source: 'Abuse.ch Feodo Tracker',
    sourceUrl: 'https://feodotracker.abuse.ch/browse/ip/185.220.101.44/',
    description: 'Known Cobalt Strike C2 server - APT29 infrastructure used in diplomatic targeting campaign.',
    firstSeen: '2023-11-15T00:00:00Z',
    lastSeen: '2024-02-17T12:00:00Z',
    tags: ['apt29', 'cobalt-strike', 'c2', 'russia', 'diplomatic'],
    tlp: 'WHITE',
    status: 'active',
    relatedCVEs: [],
    relatedActors: ['APT29', 'Cozy Bear'],
    campaigns: ['camp-001'],
    reputationData: {
      overallScore: 98,
      category: 'malicious',
      enginesDetected: 28,
      totalEngines: 32,
      firstSubmission: '2023-11-15T00:00:00Z',
      lastAnalysis: '2024-02-17T12:00:00Z',
      details: [
        { engine: 'VirusTotal', result: 'Malicious', detected: true, date: '2024-02-17' },
        { engine: 'AlienVault', result: 'C2', detected: true, date: '2024-02-16' },
        { engine: 'ThreatCrowd', result: 'Malicious', detected: true, date: '2024-02-16' },
        { engine: 'IBM X-Force', result: 'High Risk', detected: true, date: '2024-02-15' },
        { engine: 'AbuseIPDB', result: 'Confidence 95%', detected: true, date: '2024-02-17' },
      ],
    },
  },
  {
    id: 'ioc-002',
    type: 'domain',
    value: 'update-windows-security[.]com',
    threatLevel: 'critical',
    confidence: 92,
    source: 'Internal Analysis',
    description: 'Typosquatting domain targeting Windows users for malware distribution. Mimics legitimate Microsoft update domains.',
    firstSeen: '2024-01-20T00:00:00Z',
    lastSeen: '2024-02-16T08:00:00Z',
    tags: ['typosquatting', 'malware', 'phishing', 'social-engineering', 'microsoft-impersonation'],
    tlp: 'AMBER',
    status: 'active',
    relatedCVEs: [],
    relatedActors: ['Unknown'],
    campaigns: [],
    reputationData: {
      overallScore: 95,
      category: 'malicious',
      enginesDetected: 25,
      totalEngines: 30,
      firstSubmission: '2024-01-20T00:00:00Z',
      lastAnalysis: '2024-02-16T08:00:00Z',
      details: [
        { engine: 'VirusTotal', result: 'Phishing/Malware', detected: true, date: '2024-02-16' },
        { engine: 'URLhaus', result: 'Malicious URL', detected: true, date: '2024-02-15' },
        { engine: 'PhishTank', result: 'Confirmed Phishing', detected: true, date: '2024-02-14' },
        { engine: 'Google Safe Browsing', result: 'Dangerous', detected: true, date: '2024-02-16' },
      ],
    },
  },
  {
    id: 'ioc-003',
    type: 'hash',
    value: 'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2',
    threatLevel: 'high',
    confidence: 88,
    source: 'VirusTotal',
    sourceUrl: 'https://www.virustotal.com/gui/file/a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2',
    description: 'LockBit 3.0 ransomware encryptor payload. SHA-256 hash of latest variant observed in healthcare attacks.',
    firstSeen: '2024-02-01T00:00:00Z',
    lastSeen: '2024-02-15T18:00:00Z',
    tags: ['ransomware', 'lockbit', 'payload', 'encryptor', 'healthcare-targeting'],
    tlp: 'WHITE',
    status: 'active',
    relatedCVEs: [],
    relatedActors: ['LockBit'],
    campaigns: ['camp-002'],
    reputationData: {
      overallScore: 99,
      category: 'malicious',
      enginesDetected: 45,
      totalEngines: 72,
      firstSubmission: '2024-02-01T00:00:00Z',
      lastAnalysis: '2024-02-15T18:00:00Z',
      details: [
        { engine: 'Kaspersky', result: 'Trojan.Ransom.LockBit.3', detected: true, date: '2024-02-15' },
        { engine: 'Microsoft', result: 'Ransom:Win32/Lockbit!MSR', detected: true, date: '2024-02-15' },
        { engine: 'Symantec', result: 'Ransom.LockBit.3', detected: true, date: '2024-02-15' },
        { engine: 'McAfee', result: 'Ransomware-AQ!D1B23456', detected: true, date: '2024-02-15' },
        { engine: 'Sophos', result: 'Troj/Ransom-GXW', detected: true, date: '2024-02-15' },
      ],
    },
  },
  {
    id: 'ioc-004',
    type: 'url',
    value: 'hxxp://cdn.update-server[.]net/payload.exe',
    threatLevel: 'high',
    confidence: 85,
    source: 'URLhaus',
    sourceUrl: 'https://urlhaus.abuse.ch/url/123456/',
    description: 'Malicious download URL distributing RedLine stealer via fake software update lure.',
    firstSeen: '2024-02-10T00:00:00Z',
    lastSeen: '2024-02-17T06:00:00Z',
    tags: ['malware', 'stealer', 'redline', 'dropper', 'fake-update'],
    tlp: 'WHITE',
    status: 'active',
    relatedCVEs: [],
    relatedActors: ['Unknown'],
    campaigns: [],
    reputationData: {
      overallScore: 92,
      category: 'malicious',
      enginesDetected: 20,
      totalEngines: 28,
      firstSubmission: '2024-02-10T00:00:00Z',
      lastAnalysis: '2024-02-17T06:00:00Z',
      details: [
        { engine: 'URLhaus', result: 'Malicious download', detected: true, date: '2024-02-17' },
        { engine: 'VirusTotal', result: 'Malicious', detected: true, date: '2024-02-16' },
        { engine: 'ESET', result: 'RedLine Stealer', detected: true, date: '2024-02-15' },
      ],
    },
  },
  {
    id: 'ioc-005',
    type: 'ip',
    value: '45.33.32[.]156',
    threatLevel: 'medium',
    confidence: 75,
    source: 'Spamhaus',
    sourceUrl: 'https://www.spamhaus.org/query/ip/45.33.32.156',
    description: 'Compromised server being used for port scanning and vulnerability reconnaissance activity.',
    firstSeen: '2024-01-05T00:00:00Z',
    lastSeen: '2024-02-14T22:00:00Z',
    tags: ['scanner', 'compromised', 'reconnaissance', 'botnet-node'],
    tlp: 'GREEN',
    status: 'active',
    relatedCVEs: [],
    relatedActors: [],
    campaigns: [],
    reputationData: {
      overallScore: 65,
      category: 'suspicious',
      enginesDetected: 8,
      totalEngines: 25,
      firstSubmission: '2024-01-05T00:00:00Z',
      lastAnalysis: '2024-02-14T22:00:00Z',
      details: [
        { engine: 'Spamhaus', result: 'SBL Listed', detected: true, date: '2024-02-14' },
        { engine: 'AbuseIPDB', result: 'Spam/Scan Activity', detected: true, date: '2024-02-13' },
        { engine: 'VirusTotal', result: 'Suspicious', detected: false, date: '2024-02-12' },
      ],
    },
  },
  {
    id: 'ioc-006',
    type: 'hash',
    value: 'f9e8d7c6b5a4987654321fedcba9876543210abcdefabcdef1234567890abcdef12',
    threatLevel: 'critical',
    confidence: 99,
    source: 'ESET Research',
    description: 'Lazarus Group AppleJeus malware variant targeting cryptocurrency organizations.',
    firstSeen: '2023-12-01T00:00:00Z',
    lastSeen: '2024-02-12T10:00:00Z',
    tags: ['lazarus', 'north-korea', 'applejeus', 'cryptocurrency', 'apt38'],
    tlp: 'AMBER',
    status: 'active',
    relatedCVEs: [],
    relatedActors: ['Lazarus', 'APT38'],
    campaigns: ['camp-004'],
    reputationData: {
      overallScore: 100,
      category: 'malicious',
      enginesDetected: 52,
      totalEngines: 72,
      firstSubmission: '2023-12-01T00:00:00Z',
      lastAnalysis: '2024-02-12T10:00:00Z',
      details: [
        { engine: 'ESET', result: 'AppleJeus.Lazarus', detected: true, date: '2024-02-12' },
        { engine: 'Kaspersky', result: 'Backdoor.Win64.AppleJeus', detected: true, date: '2024-02-11' },
        { engine: 'CrowdStrike', result: 'APPLEJUS (Lazarus)', detected: true, date: '2024-02-11' },
        { engine: 'Mandiant', result: 'APT38 Malware', detected: true, date: '2024-02-10' },
      ],
    },
  },
  {
    id: 'ioc-007',
    type: 'domain',
    value: 'api.microsoft-verify[.]online',
    threatLevel: 'high',
    confidence: 90,
    source: 'PhishTank',
    sourceUrl: 'https://www.phishtank.com/phish_detail.php?phish_id=789012',
    description: 'Credential harvesting domain impersonating Microsoft verification services. Used in BEC campaigns.',
    firstSeen: '2024-02-05T00:00:00Z',
    lastSeen: '2024-02-17T14:00:00Z',
    tags: ['phishing', 'credential-theft', 'o365', 'impersonation', 'bec'],
    tlp: 'WHITE',
    status: 'active',
    relatedCVEs: [],
    relatedActors: ['Unknown'],
    campaigns: [],
    reputationData: {
      overallScore: 94,
      category: 'malicious',
      enginesDetected: 22,
      totalEngines: 28,
      firstSubmission: '2024-02-05T00:00:00Z',
      lastAnalysis: '2024-02-17T14:00:00Z',
      details: [
        { engine: 'PhishTank', result: 'Verified Phishing', detected: true, date: '2024-02-17' },
        { engine: 'Google Safe Browsing', result: 'Deceptive Site', detected: true, date: '2024-02-16' },
        { engine: 'Microsoft SmartScreen', result: 'Phishing', detected: true, date: '2024-02-16' },
      ],
    },
  },
  {
    id: 'ioc-008',
    type: 'email',
    value: 'security-alert@micros0ft-support[.]com',
    threatLevel: 'medium',
    confidence: 70,
    source: 'Internal Analysis',
    description: 'Lookalike email address used in phishing campaigns impersonating Microsoft security alerts.',
    firstSeen: '2024-02-12T00:00:00Z',
    lastSeen: '2024-02-16T09:00:00Z',
    tags: ['phishing', 'bec', 'lookalike', 'email-spoofing', 'microsoft-impersonation'],
    tlp: 'GREEN',
    status: 'under_review',
    relatedCVEs: [],
    relatedActors: [],
    campaigns: [],
    reputationData: undefined,
  },
  {
    id: 'ioc-009',
    type: 'ip',
    value: '91.240.118[.]172',
    threatLevel: 'high',
    confidence: 88,
    source: 'FireEye/Mandiant',
    description: 'Known FIN7/Carpenter Bear C2 infrastructure associated with POS malware campaigns.',
    firstSeen: '2024-01-18T00:00:00Z',
    lastSeen: '2024-02-15T03:00:00Z',
    tags: ['fin7', 'carpenter-bear', 'c2', 'pos-malware', 'financial-crime'],
    tlp: 'AMBER',
    status: 'active',
    relatedCVEs: [],
    relatedActors: ['FIN7', 'Carpenter Bear'],
    campaigns: [],
    reputationData: {
      overallScore: 96,
      category: 'malicious',
      enginesDetected: 30,
      totalEngines: 35,
      firstSubmission: '2024-01-18T00:00:00Z',
      lastAnalysis: '2024-02-15T03:00:00Z',
      details: [
        { engine: 'Mandiant', result: 'FIN7 Infrastructure', detected: true, date: '2024-02-15' },
        { engine: 'Anomali', result: 'APT Actor IP', detected: true, date: '2024-02-14' },
        { engine: 'Recorded Future', result: 'High Risk', detected: true, date: '2024-02-13' },
      ],
    },
  },
  {
    id: 'ioc-010',
    type: 'mutex',
    value: '{B8F9-4A2E-LAZARUS-MUTEX-2024}',
    threatLevel: 'high',
    confidence: 82,
    source: 'Internal Sandbox Analysis',
    description: 'Mutex created by Lazarus Group malware to ensure single instance execution.',
    firstSeen: '2024-02-08T00:00:00Z',
    lastSeen: '2024-02-14T16:00:00Z',
    tags: ['lazarus', 'mutex', 'malware-behavior', 'north-korea'],
    tlp: 'AMBER',
    status: 'active',
    relatedCVEs: [],
    relatedActors: ['Lazarus'],
    campaigns: ['camp-004'],
    reputationData: undefined,
  },
];

// ============================================================================
// Helper Functions
// ============================================================================

function filterIOCs(iocs: IOC[], params: URLSearchParams): IOC[] {
  let result = [...iocs];

  // Filter by type
  const type = params.get('type');
  if (type && ['ip', 'domain', 'hash', 'url', 'email', 'mutex', 'registry'].includes(type)) {
    result = result.filter(i => i.type === type);
  }

  // Filter by threat level
  const threatLevel = params.get('threatLevel');
  if (threatLevel && ['critical', 'high', 'medium', 'low'].includes(threatLevel)) {
    result = result.filter(i => i.threatLevel === threatLevel);
  }

  // Filter by status
  const status = params.get('status');
  if (status && ['active', 'expired', 'false_positive', 'under_review'].includes(status)) {
    result = result.filter(i => i.status === status);
  }

  // Filter by TLP level
  const tlp = params.get('tlp');
  if (tlp && ['WHITE', 'GREEN', 'AMBER', 'RED'].includes(tlp)) {
    result = result.filter(i => i.tlp === tlp);
  }

  // Search query
  const search = params.get('search');
  if (search) {
    const query = search.toLowerCase();
    result = result.filter(i =>
      i.value.toLowerCase().includes(query) ||
      i.description.toLowerCase().includes(query) ||
      i.source.toLowerCase().includes(query) ||
      i.tags.some(t => t.toLowerCase().includes(query))
    );
  }

  // Filter by related actor
  const actor = params.get('actor');
  if (actor) {
    result = result.filter(i =>
      i.relatedActors.some(a => a.toLowerCase().includes(actor.toLowerCase()))
    );
  }

  // Filter by related CVE
  const cve = params.get('cve');
  if (cve) {
    result = result.filter(i =>
      i.relatedCVEs.some(c => c.toLowerCase().includes(cve.toLowerCase()))
    );
  }

  return result;
}

function sortIOCs(iocs: IOC[], sortBy: string, sortOrder: string): IOC[] {
  return [...iocs].sort((a, b) => {
    let comparison = 0;

    switch (sortBy) {
      case 'confidence':
        comparison = a.confidence - b.confidence;
        break;
      case 'lastSeen':
        comparison = new Date(a.lastSeen).getTime() - new Date(b.lastSeen).getTime();
        break;
      case 'firstSeen':
        comparison = new Date(a.firstSeen).getTime() - new Date(b.firstSeen).getTime();
        break;
      case 'threatLevel':
        const levelOrder = { critical: 4, high: 3, medium: 2, low: 1 };
        comparison = (levelOrder[a.threatLevel] || 0) - (levelOrder[b.threatLevel] || 0);
        break;
      case 'value':
      default:
        comparison = a.value.localeCompare(b.value);
        break;
    }

    return sortOrder === 'desc' ? -comparison : comparison;
  });
}

function paginate<T>(items: T[], page: number, limit: number): { data: T[]; total: number; page: number; totalPages: number; limit: number } {
  const total = items.length;
  const totalPages = Math.ceil(total / limit);
  const startIndex = (page - 1) * limit;
  const data = items.slice(startIndex, startIndex + limit);

  return { data, total, page, totalPages, limit };
}

function generateId(): string {
  return `ioc-${Date.now()}-${Math.random().toString(36).substring(2, 8)}`;
}

// Validate IOC value based on type
function validateIOCValue(type: IOC['type'], value: string): { valid: boolean; error?: string } {
  switch (type) {
    case 'ip':
      // Basic IPv4 format check (allow bracket notation for obfuscation)
      if (!/^(\d{1,3}\.){3}\d{1,3}(\[\.\]\d+)*$/.test(value.replace('[.]', '.'))) {
        return { valid: false, error: 'Invalid IP address format' };
      }
      break;
    case 'domain':
      if (!/^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/.test(value.replace('[.]', '.'))) {
        return { valid: false, error: 'Invalid domain name format' };
      }
      break;
    case 'hash':
      if (!/^[a-fA-F0-9]{32,128}$/.test(value)) {
        return { valid: false, error: 'Invalid hash format (expected hex string)' };
      }
      break;
    case 'url':
      try {
        new URL(value.replace('hxxp', 'http').replace('[.]', '.'));
      } catch {
        return { valid: false, error: 'Invalid URL format' };
      }
      break;
    case 'email':
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value.replace('[.]', '.'))) {
        return { valid: false, error: 'Invalid email format' };
      }
      break;
    default:
      break;
  }

  return { valid: true };
}

// ============================================================================
// API Handlers
// ============================================================================

/**
 * GET /api/threat-intel/iocs
 * 
 * Query parameters:
 * - search: Search query for value, description, source, or tags
 * - type: Filter by IOC type (ip, domain, hash, url, email, mutex, registry)
 * - threatLevel: Filter by severity (critical, high, medium, low)
 * - status: Filter by status (active, expired, false_positive, under_review)
 * - tlp: Filter by TLP level (WHITE, GREEN, AMBER, RED)
 * - actor: Filter by related actor name
 * - cve: Filter by related CVE ID
 * - sortBy: Sort field (value, confidence, firstSeen, lastSeen, threatLevel)
 * - sortOrder: Sort direction (asc, desc)
 * - page: Page number (default: 1)
 * - limit: Items per page (default: 20, max: 100)
 */
export async function GET(request: NextRequest) {
  try {
    const { searchParams } = new URL(request.url);

    // Parse pagination parameters
    const page = Math.max(1, parseInt(searchParams.get('page') || '1'));
    const limit = Math.min(100, Math.max(1, parseInt(searchParams.get('limit') || '20')));
    
    // Parse sort parameters
    const sortBy = searchParams.get('sortBy') || 'lastSeen';
    const sortOrder = searchParams.get('sortOrder') || 'desc';

    // Filter IOCs
    const filteredIOCs = filterIOCs(mockIOCs, searchParams);

    // Sort results
    const sortedIOCs = sortIOCs(filteredIOCs, sortBy, sortOrder);

    // Paginate
    const paginatedResult = paginate(sortedIOCs, page, limit);

    // Calculate statistics
    const stats = {
      totalIOCs: mockIOCs.length,
      activeCount: mockIOCs.filter(i => i.status === 'active').length,
      criticalCount: mockIOCs.filter(i => i.threatLevel === 'critical').length,
      highCount: mockIOCs.filter(i => i.threatLevel === 'high').length,
      types: {
        ip: mockIOCs.filter(i => i.type === 'ip').length,
        domain: mockIOCs.filter(i => i.type === 'domain').length,
        hash: mockIOCs.filter(i => i.type === 'hash').length,
        url: mockIOCs.filter(i => i.type === 'url').length,
        email: mockIOCs.filter(i => i.type === 'email').length,
        mutex: mockIOCs.filter(i => i.type === 'mutex').length,
        registry: mockIOCs.filter(i => i.type === 'registry').length,
      },
      sources: [...new Set(mockIOCs.map(i => i.source))],
      topTags: Object.entries(
        mockIOCs.flatMap(i => i.tags).reduce((acc, tag) => {
          acc[tag] = (acc[tag] || 0) + 1;
          return acc;
        }, {} as Record<string, number>)
      )
        .sort(([, a], [, b]) => b - a)
        .slice(0, 10)
        .map(([tag, count]) => ({ tag, count })),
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
    console.error('Error fetching IOCs:', error);
    return NextResponse.json(
      {
        success: false,
        error: 'Failed to fetch IOCs',
        message: error instanceof Error ? error.message : 'Unknown error',
      },
      { status: 500 }
    );
  }
}

/**
 * POST /api/threat-intel/iocs
 * 
 * Create a new IOC entry.
 */
export async function POST(request: NextRequest) {
  try {
    const body: CreateIOCRequest = await request.json();

    // Validate required fields
    if (!body.type || !body.value) {
      return NextResponse.json(
        {
          success: false,
          error: 'Missing required fields: type and value are required',
        },
        { status: 400 }
      );
    }

    // Validate IOC value format
    const validation = validateIOCValue(body.type, body.value);
    if (!validation.valid) {
      return NextResponse.json(
        {
          success: false,
          error: validation.error || 'Invalid IOC value',
        },
        { status: 400 }
      );
    }

    // Check for duplicates
    const existing = mockIOCs.find(
      i => i.type === body.type && i.value.toLowerCase() === body.value.toLowerCase()
    );

    if (existing) {
      return NextResponse.json(
        {
          success: false,
          error: 'IOC already exists',
          existingId: existing.id,
        },
        { status: 409 }
      );
    }

    // Create new IOC
    const now = new Date().toISOString();
    const newIOC: IOC = {
      id: generateId(),
      type: body.type,
      value: body.value,
      threatLevel: body.threatLevel || 'medium',
      confidence: Math.min(100, Math.max(0, body.confidence || 50)),
      source: body.source || 'Manual Entry',
      description: body.description || '',
      firstSeen: now,
      lastSeen: now,
      tags: body.tags || [],
      tlp: body.tlp || 'WHITE',
      status: 'active',
      relatedCVEs: body.relatedCVEs || [],
      relatedActors: body.relatedActors || [],
      campaigns: [],
    };

    // In production, this would save to database
    mockIOCs.push(newIOC);

    return NextResponse.json({
      success: true,
      data: newIOC,
      message: 'IOC created successfully',
      timestamp: now,
    }, { status: 201 });
  } catch (error) {
    console.error('Error creating IOC:', error);
    return NextResponse.json(
      {
        success: false,
        error: 'Failed to create IOC',
        message: error instanceof Error ? error.message : 'Unknown error',
      },
      { status: 500 }
    );
  }
}

/**
 * PUT /api/threat-intel/iocs
 * 
 * Bulk update multiple IOCs.
 */
export async function PUT(request: NextRequest) {
  try {
    const body = await request.json();
    const { ids, updates }: { ids: string[]; updates: UpdateIOCRequest } = body;

    if (!ids || !Array.isArray(ids) || ids.length === 0) {
      return NextResponse.json(
        {
          success: false,
          error: 'ids array is required',
        },
        { status: 400 }
      );
    }

    if (!updates || typeof updates !== 'object') {
      return NextResponse.json(
        {
          success: false,
          error: 'updates object is required',
        },
        { status: 400 }
      );
    }

    // Find and update matching IOCs
    const updatedIds: string[] = [];
    for (const id of ids) {
      const index = mockIOCs.findIndex(i => i.id === id);
      if (index !== -1) {
        // Apply updates
        if (updates.threatLevel) mockIOCs[index].threatLevel = updates.threatLevel;
        if (updates.confidence !== undefined) mockIOCs[index].confidence = updates.confidence;
        if (updates.status) mockIOCs[index].status = updates.status;
        if (updates.tlp) mockIOCs[index].tlp = updates.tlp;
        if (updates.description !== undefined) mockIOCs[index].description = updates.description;
        if (updates.tags) mockIOCs[index].tags = updates.tags;
        if (updates.relatedCVEs) mockIOCs[index].relatedCVEs = updates.relatedCVEs;
        if (updates.relatedActors) mockIOCs[index].relatedActors = updates.relatedActors;
        mockIOCs[index].lastSeen = new Date().toISOString();
        updatedIds.push(id);
      }
    }

    return NextResponse.json({
      success: true,
      message: `${updatedIds.length} IOCs updated`,
      updatedIds,
      timestamp: new Date().toISOString(),
    });
  } catch (error) {
    console.error('Error updating IOCs:', error);
    return NextResponse.json(
      {
        success: false,
        error: 'Failed to update IOCs',
        message: error instanceof Error ? error.message : 'Unknown error',
      },
      { status: 500 }
    );
  }
}

/**
 * DELETE /api/threat-intel/iocs
 * 
 * Delete one or more IOCs.
 */
export async function DELETE(request: NextRequest) {
  try {
    const { searchParams } = new URL(request.url);
    const idsParam = searchParams.get('ids');

    if (!idsParam) {
      return NextResponse.json(
        {
          success: false,
          error: 'ids parameter is required (comma-separated list)',
        },
        { status: 400 }
      );
    }

    const idsToDelete = idsParam.split(',').map(id => id.trim());
    const initialLength = mockIOCs.length;

    // Remove IOCs
    const deletedIds: string[] = [];
    for (const id of idsToDelete) {
      const index = mockIOCs.findIndex(i => i.id === id);
      if (index !== -1) {
        mockIOCs.splice(index, 1);
        deletedIds.push(id);
      }
    }

    return NextResponse.json({
      success: true,
      message: `${deletedIds.length} IOCs deleted`,
      deletedIds,
      remainingCount: mockIOCs.length,
      timestamp: new Date().toISOString(),
    });
  } catch (error) {
    console.error('Error deleting IOCs:', error);
    return NextResponse.json(
      {
        success: false,
        error: 'Failed to delete IOCs',
        message: error instanceof Error ? error.message : 'Unknown error',
      },
      { status: 500 }
    );
  }
}
