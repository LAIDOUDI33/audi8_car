/**
 * Evidence Management API
 * 
 * GET /api/compliance/evidence - List evidence items
 * POST /api/compliance/evidence - Create new evidence item
 * PUT /api/compliance/evidence/:id - Update evidence item
 * DELETE /api/compliance/evidence/:id - Delete evidence item
 */

import { NextRequest, NextResponse } from 'next/server';

// ============================================================================
// Types
// ============================================================================

export interface EvidenceItem {
  id: string;
  title: string;
  description: string;
  controlIds: string[];
  frameworkIds: string[];
  type: 'document' | 'screenshot' | 'scan-result' | 'policy' | 'configuration' | 'other';
  fileName?: string;
  fileSize?: number;
  mimeType?: string;
  uploadedBy: string;
  uploadedAt: string;
  expiresAt?: string;
  status: 'valid' | 'expiring' | 'expired' | 'pending-review';
  linkedScans?: string[];
  tags?: string[];
  metadata?: Record<string, unknown>;
  version?: number;
  parentId?: string; // For evidence revisions
}

export interface EvidenceFilter {
  frameworkId?: string;
  controlId?: string;
  type?: string;
  status?: string;
  searchQuery?: string;
  expiringWithinDays?: number;
  uploadedBy?: string;
  dateFrom?: string;
  dateTo?: string;
}

// ============================================================================
// Mock Evidence Database
// ============================================================================

let evidenceDatabase: EvidenceItem[] = [
  {
    id: 'ev-001',
    title: 'Firewall Rules Review Q4 2024',
    description: 'Quarterly firewall rules review and cleanup documentation including all approved rules and their business justification.',
    controlIds: ['pci-1'],
    frameworkIds: ['pci-dss'],
    type: 'document',
    fileName: 'firewall-review-q4-2024.pdf',
    fileSize: 2450000,
    mimeType: 'application/pdf',
    uploadedBy: 'Security Team',
    uploadedAt: '2024-12-15T10:30:00Z',
    expiresAt: '2025-06-15T10:30:00Z',
    status: 'valid',
    tags: ['firewall', 'network-security', 'quarterly-review'],
    version: 1,
  },
  {
    id: 'ev-002',
    title: 'TLS Configuration Scan Results',
    description: 'Automated TLS configuration assessment showing cipher suite strength, protocol versions, and certificate validity.',
    controlIds: ['pci-4', 'iso-10', 'nist-pr-ds'],
    frameworkIds: ['pci-dss', 'iso27001', 'nist-csf'],
    type: 'scan-result',
    uploadedBy: 'Automated Scanner',
    uploadedAt: '2024-12-18T02:00:00Z',
    expiresAt: '2025-01-18T02:00:00Z',
    status: 'valid',
    linkedScans: ['scan-001', 'scan-002'],
    tags: ['tls', 'encryption', 'automated'],
    metadata: {
      scannerVersion: '2.1.0',
      targetScope: 'external-facing-systems',
      findings: { passing: 45, warning: 3, failing: 0 },
    },
    version: 1,
  },
  {
    id: 'ev-003',
    title: 'Enterprise Encryption Policy Document',
    description: 'Comprehensive encryption standards policy covering data at rest, data in transit, and key management.',
    controlIds: ['hipaa-164.312c', 'iso-10', 'gdpr-32'],
    frameworkIds: ['hipaa', 'iso27001', 'gdpr'],
    type: 'policy',
    fileName: 'encryption-policy-v3.pdf',
    fileSize: 1200000,
    mimeType: 'application/pdf',
    uploadedBy: 'Compliance Officer',
    uploadedAt: '2024-12-12T14:00:00Z',
    status: 'valid',
    tags: ['policy', 'encryption', 'key-management'],
    version: 3,
    parentId: 'ev-002-prev',
  },
  {
    id: 'ev-004',
    title: 'Role-Based Access Control Matrix',
    description: 'Complete RBAC definitions showing roles, permissions, and role assignments for all systems.',
    controlIds: ['pci-7', 'pci-8', 'soc2-cc6', 'iso-9'],
    frameworkIds: ['pci-dss', 'soc2', 'iso27001'],
    type: 'document',
    fileName: 'access-matrix-q4.xlsx',
    fileSize: 890000,
    mimeType: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    uploadedBy: 'IAM Team',
    uploadedAt: '2024-12-10T09:00:00Z',
    expiresAt: '2025-06-10T09:00:00Z',
    status: 'valid',
    tags: ['rbac', 'access-control', 'iam'],
    version: 2,
  },
  {
    id: 'ev-005',
    title: 'Q4 External Vulnerability Assessment Report',
    description: 'External penetration test and vulnerability scan results with detailed findings and remediation recommendations.',
    controlIds: ['pci-11', 'nist-de-cm'],
    frameworkIds: ['pci-dss', 'nist-csf'],
    type: 'scan-result',
    fileName: 'va-report-q4-2024.pdf',
    fileSize: 4500000,
    mimeType: 'application/pdf',
    uploadedBy: 'Security Operations',
    uploadedAt: '2024-12-18T03:00:00Z',
    expiresAt: '2025-03-18T03:00:00Z',
    status: 'valid',
    linkedScans: ['scan-003'],
    tags: ['vulnerability', 'penetration-test', 'external'],
    metadata: {
      vendorName: 'ThirdParty Security Inc.',
      methodology: 'OWASP Top 10 + SANS Top 25',
      criticalFindings: 0,
      highFindings: 2,
      mediumFindings: 8,
      lowFindings: 15,
    },
    version: 1,
  },
  {
    id: 'ev-006',
    title: 'GDPR Data Retention Policy',
    description: 'Data retention schedules and procedures aligned with GDPR Article 5(1)(e) requirements.',
    controlIds: ['gdpr-5', 'gdpr-13'],
    frameworkIds: ['gdpr'],
    type: 'policy',
    fileName: 'data-retention-policy.pdf',
    fileSize: 750000,
    mimeType: 'application/pdf',
    uploadedBy: 'DPO Office',
    uploadedAt: '2024-11-20T11:00:00Z',
    expiresAt: '2025-05-20T11:00:00Z',
    status: 'expiring',
    tags: ['gdpr', 'retention', 'privacy'],
    version: 1,
  },
  {
    id: 'ev-007',
    title: 'Incident Response Procedure Document',
    description: 'Documented incident response plan with playbooks, escalation matrices, and communication templates.',
    controlIds: ['soc2-cc8', 'nist-rs-an', 'gdpr-33'],
    frameworkIds: ['soc2', 'nist-csf', 'gdpr'],
    type: 'document',
    fileName: 'ir-procedure-v2.docx',
    fileSize: 1500000,
    mimeType: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    uploadedBy: 'Security Operations',
    uploadedAt: '2024-10-22T16:00:00Z',
    expiresAt: '2025-04-22T16:00:00Z',
    status: 'valid',
    tags: ['incident-response', 'playbook', 'ir'],
    version: 2,
  },
  {
    id: 'ev-008',
    title: 'Physical Security Audit Report 2024',
    description: 'Annual physical security assessment covering access controls, surveillance, and environmental controls.',
    controlIds: ['pci-9', 'hipaa-164.310', 'iso-8'],
    frameworkIds: ['pci-dss', 'hipaa', 'iso27001'],
    type: 'document',
    fileName: 'physical-audit-2024.pdf',
    fileSize: 3200000,
    mimeType: 'application/pdf',
    uploadedBy: 'Facilities Team',
    uploadedAt: '2024-10-15T12:00:00Z',
    expiresAt: '2025-10-15T12:00:00Z',
    status: 'valid',
    tags: ['physical-security', 'facilities', 'audit'],
    version: 1,
  },
  {
    id: 'ev-009',
    title: 'SIEM Dashboard Screenshot - Real-Time Monitoring',
    description: 'Screenshot capture of SIEM dashboard showing real-time monitoring configuration and active alerts.',
    controlIds: ['pci-10', 'nist-de-cm', 'hipaa-164.312d'],
    frameworkIds: ['pci-dss', 'nist-csf', 'hipaa'],
    type: 'screenshot',
    fileName: 'siem-dashboard-2024-12-08.png',
    fileSize: 850000,
    mimeType: 'image/png',
    uploadedBy: 'SOC Analyst',
    uploadedAt: '2024-12-08T08:00:00Z',
    expiresAt: '2025-01-08T08:00:00Z',
    status: 'expiring',
    tags: ['siem', 'monitoring', 'dashboard'],
    version: 1,
  },
  {
    id: 'ev-010',
    title: 'Q4 Security Awareness Training Completion Records',
    description: 'Employee training completion records for Q4 2024 security awareness program.',
    controlIds: ['pci-12', 'iso-7', 'hipaa-164.308b'],
    frameworkIds: ['pci-dss', 'iso27001', 'hipaa'],
    type: 'document',
    fileName: 'training-completion-q4.xlsx',
    fileSize: 450000,
    mimeType: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    uploadedBy: 'HR Department',
    uploadedAt: '2024-12-01T10:00:00Z',
    expiresAt: '2025-03-01T10:00:00Z',
    status: 'valid',
    tags: ['training', 'awareness', 'hr'],
    metadata: {
      totalEmployees: 250,
      completedTraining: 238,
      completionRate: 95.2,
      trainingModule: 'Security Fundamentals Q4',
    },
    version: 1,
  },
];

// Helper to generate unique ID
function generateId(): string {
  return `ev-${Date.now()}-${Math.random().toString(36).substring(2, 8)}`;
}

// Helper to determine evidence status based on expiration
function updateEvidenceStatus(evidence: EvidenceItem): EvidenceItem {
  if (!evidence.expiresAt) {
    return { ...evidence, status: 'valid' as const };
  }

  const now = new Date();
  const expiresAt = new Date(evidence.expiresAt);
  const daysUntilExpiry = Math.ceil((expiresAt.getTime() - now.getTime()) / (1000 * 60 * 60 * 24));

  if (daysUntilExpiry < 0) {
    return { ...evidence, status: 'expired' };
  } else if (daysUntilExpiry <= 30) {
    return { ...evidence, status: 'expiring' };
  }

  return { ...evidence, status: 'valid' };
}

// ============================================================================
// Filtering Logic
// ============================================================================

function filterEvidence(evidence: EvidenceItem[], filters: EvidenceFilter): EvidenceItem[] {
  let result = [...evidence];

  // Filter by framework ID
  if (filters.frameworkId && filters.frameworkId !== 'all') {
    result = result.filter(e => e.frameworkIds.includes(filters.frameworkId!));
  }

  // Filter by control ID
  if (filters.controlId) {
    result = result.filter(e => e.controlIds.includes(filters.controlId!));
  }

  // Filter by type
  if (filters.type && filters.type !== 'all') {
    result = result.filter(e => e.type === filters.type);
  }

  // Filter by status
  if (filters.status && filters.status !== 'all') {
    result = result.filter(e => e.status === filters.status);
  }

  // Search query (searches title, description, filename, tags)
  if (filters.searchQuery) {
    const query = filters.searchQuery.toLowerCase();
    result = result.filter(e =>
      e.title.toLowerCase().includes(query) ||
      e.description.toLowerCase().includes(query) ||
      e.fileName?.toLowerCase().includes(query) ||
      e.tags?.some(tag => tag.toLowerCase().includes(query))
    );
  }

  // Expiring within X days
  if (filters.expiringWithinDays) {
    const now = new Date();
    const futureDate = new Date(now.getTime() + filters.expiringWithinDays * 24 * 60 * 60 * 1000);
    result = result.filter(e => {
      if (!e.expiresAt) return false;
      const expiresAt = new Date(e.expiresAt);
      return expiresAt <= futureDate && expiresAt >= now;
    });
  }

  // Filter by uploader
  if (filters.uploadedBy) {
    result = result.filter(e => e.uploadedBy === filters.uploadedBy);
  }

  // Date range filter
  if (filters.dateFrom) {
    const fromDate = new Date(filters.dateFrom);
    result = result.filter(e => new Date(e.uploadedAt) >= fromDate);
  }

  if (filters.dateTo) {
    const toDate = new Date(filters.dateTo);
    result = result.filter(e => new Date(e.uploadedAt) <= toDate);
  }

  return result;
}

// ============================================================================
// API Handlers
// ============================================================================

export async function GET(request: NextRequest) {
  const searchParams = request.nextUrl.searchParams;

  try {
    // Parse query parameters for filtering
    const filters: EvidenceFilter = {
      frameworkId: searchParams.get('frameworkId') || undefined,
      controlId: searchParams.get('controlId') || undefined,
      type: searchParams.get('type') || undefined,
      status: searchParams.get('status') || undefined,
      searchQuery: searchParams.get('q') || searchParams.get('search') || undefined,
      expiringWithinDays: searchParams.get('expiring') ? parseInt(searchParams.get('expiring')!, 10) : undefined,
      uploadedBy: searchParams.get('uploadedBy') || undefined,
      dateFrom: searchParams.get('dateFrom') || undefined,
      dateTo: searchParams.get('dateTo') || undefined,
    };

    // Check for single evidence request
    const evidenceId = searchParams.get('id');
    if (evidenceId) {
      const evidence = evidenceDatabase.find(e => e.id === evidenceId);
      
      if (!evidence) {
        return NextResponse.json(
          { error: `Evidence with ID '${evidenceId}' not found` },
          { status: 404 }
        );
      }

      return NextResponse.json({
        success: true,
        data: updateEvidenceStatus(evidence),
      });
    }

    // Apply filters and update statuses
    const filteredResults = filterEvidence(evidenceDatabase, filters).map(updateEvidenceStatus);

    // Calculate summary statistics
    const validCount = filteredResults.filter(e => e.status === 'valid').length;
    const expiringCount = filteredResults.filter(e => e.status === 'expiring').length;
    const expiredCount = filteredResults.filter(e => e.status === 'expired').length;
    const pendingReviewCount = filteredResults.filter(e => e.status === 'pending-review').length;

    // Group by type
    const byType = filteredResults.reduce((acc, e) => {
      acc[e.type] = (acc[e.type] || 0) + 1;
      return acc;
    }, {} as Record<string, number>);

    // Group by framework
    const byFramework = filteredResults.reduce((acc, e) => {
      e.frameworkIds.forEach(fwId => {
        acc[fwId] = (acc[fwId] || 0) + 1;
      });
      return acc;
    }, {} as Record<string, number>);

    return NextResponse.json({
      success: true,
      count: filteredResults.length,
      summary: {
        total: filteredResults.length,
        valid: validCount,
        expiring: expiringCount,
        expired: expiredCount,
        pendingReview: pendingReviewCount,
        byType,
        byFramework,
      },
      data: filteredResults.sort((a, b) => 
        new Date(b.uploadedAt).getTime() - new Date(a.uploadedAt).getTime()
      ),
    });

  } catch (error) {
    console.error('Evidence GET API error:', error);
    return NextResponse.json(
      { error: 'Internal server error' },
      { status: 500 }
    );
  }
}

export async function POST(request: NextRequest) {
  try {
    const body = await request.json();
    const {
      title,
      description,
      controlIds = [],
      frameworkIds = [],
      type = 'document',
      fileName,
      fileSize,
      mimeType,
      uploadedBy = 'Unknown User',
      expiresAt,
      tags = [],
      linkedScans = [],
      metadata = {},
    } = body;

    // Validate required fields
    if (!title || typeof title !== 'string' || title.trim().length === 0) {
      return NextResponse.json(
        { error: 'Title is required and must be a non-empty string' },
        { status: 400 }
      );
    }

    if (!Array.isArray(controlIds)) {
      return NextResponse.json(
        { error: 'controlIds must be an array' },
        { status: 400 }
      );
    }

    if (!Array.isArray(frameworkIds)) {
      return NextResponse.json(
        { error: 'frameworkIds must be an array' },
        { status: 400 }
      );
    }

    // Validate type
    const validTypes = ['document', 'screenshot', 'scan-result', 'policy', 'configuration', 'other'];
    if (!validTypes.includes(type)) {
      return NextResponse.json(
        { error: `Invalid type. Must be one of: ${validTypes.join(', ')}` },
        { status: 400 }
      );
    }

    // Create new evidence item
    const newEvidence: EvidenceItem = {
      id: generateId(),
      title: title.trim(),
      description: description?.trim() || '',
      controlIds,
      frameworkIds,
      type,
      fileName,
      fileSize,
      mimeType,
      uploadedBy,
      uploadedAt: new Date().toISOString(),
      expiresAt: expiresAt || undefined,
      status: 'pending-review',
      tags,
      linkedScans,
      metadata,
      version: 1,
    };

    // Determine initial status
    const finalEvidence = updateEvidenceStatus(newEvidence);

    // Add to database
    evidenceDatabase.push(finalEvidence);

    return NextResponse.json({
      success: true,
      message: 'Evidence created successfully',
      data: finalEvidence,
    }, { status: 201 });

  } catch (error) {
    console.error('Evidence POST API error:', error);
    
    if (error instanceof SyntaxError) {
      return NextResponse.json(
        { error: 'Invalid JSON in request body' },
        { status: 400 }
      );
    }

    return NextResponse.json(
      { error: 'Internal server error creating evidence' },
      { status: 500 }
    );
  }
}

export async function PUT(request: NextRequest) {
  try {
    const searchParams = request.nextUrl.searchParams;
    const evidenceId = searchParams.get('id');

    if (!evidenceId) {
      return NextResponse.json(
        { error: 'Evidence ID is required in query parameter' },
        { status: 400 }
      );
    }

    const existingIndex = evidenceDatabase.findIndex(e => e.id === evidenceId);
    
    if (existingIndex === -1) {
      return NextResponse.json(
        { error: `Evidence with ID '${evidenceId}' not found` },
        { status: 404 }
      );
    }

    const body = await request.json();
    const existing = evidenceDatabase[existingIndex];

    // Create updated evidence with version increment
    const updatedEvidence: EvidenceItem = {
      ...existing,
      ...body,
      id: evidenceId, // Prevent ID changes
      version: (existing.version || 1) + 1,
      uploadedAt: existing.uploadedAt, // Preserve original upload date
      uploadedAt: existing.uploadedAt,
    };

    // Recalculate status
    const finalEvidence = updateEvidenceStatus(updatedEvidence);

    // Update database
    evidenceDatabase[existingIndex] = finalEvidence;

    return NextResponse.json({
      success: true,
      message: 'Evidence updated successfully',
      data: finalEvidence,
    });

  } catch (error) {
    console.error('Evidence PUT API error:', error);
    
    if (error instanceof SyntaxError) {
      return NextResponse.json(
        { error: 'Invalid JSON in request body' },
        { status: 400 }
      );
    }

    return NextResponse.json(
      { error: 'Internal server error updating evidence' },
      { status: 500 }
    );
  }
}

export async function DELETE(request: NextRequest) {
  try {
    const searchParams = request.nextUrl.searchParams;
    const evidenceId = searchParams.get('id');

    if (!evidenceId) {
      return NextResponse.json(
        { error: 'Evidence ID is required in query parameter' },
        { status: 400 }
      );
    }

    const existingIndex = evidenceDatabase.findIndex(e => e.id === evidenceId);
    
    if (existingIndex === -1) {
      return NextResponse.json(
        { error: `Evidence with ID '${evidenceId}' not found` },
        { status: 404 }
      );
    }

    // Remove from database
    const deleted = evidenceDatabase.splice(existingIndex, 1)[0];

    return NextResponse.json({
      success: true,
      message: 'Evidence deleted successfully',
      deleted: {
        id: deleted.id,
        title: deleted.title,
        deletedAt: new Date().toISOString(),
      },
    });

  } catch (error) {
    console.error('Evidence DELETE API error:', error);
    return NextResponse.json(
      { error: 'Internal server error deleting evidence' },
      { status: 500 }
    );
  }
}
