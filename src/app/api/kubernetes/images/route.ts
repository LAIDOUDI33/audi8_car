/**
 * Kubernetes Container Images API Route
 * 
 * GET /api/kubernetes/images - List container images with vulnerability data
 * POST /api/kubernetes/images - Trigger image scan
 */

import { NextRequest, NextResponse } from 'next/server';

// ============================================================================
// TYPES
// ============================================================================

interface ContainerImage {
  id: string;
  repository: string;
  tag: string;
  digest: string;
  size: string;
  layers: number;
  baseImage: string;
  os: string;
  architecture: string;
  createdAt: string;
  lastScannedAt: string;
  vulnerabilitySummary: VulnerabilitySummary;
  packages: ImagePackage[];
  secretsDetected: DetectedSecret[];
  malwareScanResult: MalwareScanResult;
}

interface VulnerabilitySummary {
  critical: number;
  high: number;
  medium: number;
  low: number;
  unknown: number;
  total: number;
  score: number;
}

interface ImagePackage {
  name: string;
  version: string;
  type: 'apk' | 'deb' | 'rpm' | 'pip' | 'npm' | 'gem' | 'go' | 'java';
  vulnerabilities: number;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'none';
}

interface DetectedSecret {
  type: 'api_key' | 'password' | 'token' | 'private_key' | 'certificate' | 'ssh_key';
  location: string;
  confidence: 'high' | 'medium' | 'low';
  description: string;
}

interface MalwareScanResult {
  scanned: boolean;
  threatsFound: number;
  signaturesMatched: string[];
  scanTime: string;
  status: 'clean' | 'suspicious' | 'infected' | 'error';
}

// ============================================================================
// MOCK DATA
// ============================================================================

const mockImages: ContainerImage[] = [
  {
    id: 'img-001',
    repository: 'registry.corp.internal/api-server',
    tag: 'v2.4.1',
    digest: 'sha256:a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6',
    size: '245MB',
    layers: 8,
    baseImage: 'debian:bullseye-slim',
    os: 'linux',
    architecture: 'amd64',
    createdAt: '2024-04-01T06:00:00Z',
    lastScannedAt: new Date(Date.now() - 3600000).toISOString(),
    vulnerabilitySummary: {
      critical: 0,
      high: 1,
      medium: 3,
      low: 5,
      unknown: 0,
      total: 9,
      score: 5.2,
    },
    packages: [
      { name: 'openssl', version: '1.1.1n-0+deb11u4', type: 'deb', vulnerabilities: 1, severity: 'high' },
      { name: 'libssl1.1', version: '1.1.1n-0+deb11u4', type: 'deb', vulnerabilities: 1, severity: 'high' },
      { name: 'nodejs', version: '18.19.0-1nodesource1', type: 'deb', vulnerabilities: 2, severity: 'medium' },
      { name: 'express', version: '4.18.2', type: 'npm', vulnerabilities: 1, severity: 'low' },
      { name: 'body-parser', version: '1.20.2', type: 'npm', vulnerabilities: 0, severity: 'none' },
    ],
    secretsDetected: [],
    malwareScanResult: {
      scanned: true,
      threatsFound: 0,
      signaturesMatched: [],
      scanTime: '2.3s',
      status: 'clean',
    },
  },
  {
    id: 'img-002',
    repository: 'docker.io/library/legacy-app',
    tag: 'latest',
    digest: 'sha256:f7e8h9i0j1k2l3m4n5o6p7q8r9s0t1u2v3w4x5y6z7a8b9c0d1e2f3g4h5i6j7',
    size: '1.2GB',
    layers: 15,
    baseImage: 'ubuntu:20.04',
    os: 'linux',
    architecture: 'amd64',
    createdAt: '2024-03-15T12:00:00Z',
    lastScannedAt: new Date(Date.now() - 7200000).toISOString(),
    vulnerabilitySummary: {
      critical: 5,
      high: 18,
      medium: 34,
      low: 21,
      unknown: 2,
      total: 80,
      score: 8.7,
    },
    packages: [
      { name: 'python3', version: '3.8.10-0ubuntu1~20.04.7', type: 'deb', vulnerabilities: 3, severity: 'critical' },
      { name: 'flask', version: '2.0.1', type: 'pip', vulnerabilities: 4, severity: 'high' },
      { name: 'django', version: '3.2.13', type: 'pip', vulnerabilities: 5, severity: 'critical' },
      { name: 'requests', version: '2.26.0', type: 'pip', vulnerabilities: 2, severity: 'medium' },
      { name: 'urllib3', version: '1.26.11', type: 'pip', vulnerabilities: 3, severity: 'high' },
      { name: 'openssl', version: '1.1.1f-1ubuntu2.16', type: 'deb', vulnerabilities: 2, severity: 'critical' },
      { name: 'libcurl4', version: '7.68.0-4ubuntu1.4', type: 'deb', vulnerabilities: 1, severity: 'critical' },
      { name: 'sqlite3', version: '3.31.1-4ubuntu0.3', type: 'deb', vulnerabilities: 1, severity: 'medium' },
    ],
    secretsDetected: [
      {
        type: 'api_key',
        location: '/app/config/settings.py:45',
        confidence: 'high',
        description: 'AWS Access Key ID detected (AKIAIOSFODNN7EXAMPLE)',
      },
      {
        type: 'password',
        location: '/app/.env:12',
        confidence: 'high',
        description: 'Database password in plaintext (postgres://admin:password123@db:5432)',
      },
      {
        type: 'token',
        location: '/app/secrets/token.json:8',
        confidence: 'medium',
        description: 'Possible JWT secret or API token detected',
      },
      {
        type: 'private_key',
        location: '/root/.ssh/id_rsa',
        confidence: 'high',
        description: 'SSH private key found in image layer',
      },
    ],
    malwareScanResult: {
      scanned: true,
      threatsFound: 1,
      signaturesMatched: ['XMRig.CryptoMiner', 'Trojan.GenericKD.47200056'],
      scanTime: '8.5s',
      status: 'infected',
    },
  },
  {
    id: 'img-003',
    repository: 'quay.io/prometheus/prometheus',
    tag: 'v2.48.0',
    digest: 'sha256:m3n4o5p6q7r8s9t0u1v2w3x4y5z6a7b8c9d0e1f2g3h4i5j6k7l8m9n0o1p2q3r4',
    size: '89MB',
    layers: 6,
    baseImage: 'alpine:3.19',
    os: 'linux',
    architecture: 'amd64',
    createdAt: '2024-03-28T18:00:00Z',
    lastScannedAt: new Date(Date.now() - 1800000).toISOString(),
    vulnerabilitySummary: {
      critical: 0,
      high: 0,
      medium: 1,
      low: 2,
      unknown: 0,
      total: 3,
      score: 2.1,
    },
    packages: [
      { name: 'musl', version: '1.2.4-r3', type: 'apk', vulnerabilities: 1, severity: 'low' },
      { name: 'busybox', version: '1.36.1-r6', type: 'apk', vulnerabilities: 1, severity: 'low' },
      { name: 'ca-certificates-bundle', version: '20240226-r0', type: 'apk', vulnerabilities: 0, severity: 'none' },
    ],
    secretsDetected: [],
    malwareScanResult: {
      scanned: true,
      threatsFound: 0,
      signaturesMatched: [],
      scanTime: '1.1s',
      status: 'clean',
    },
  },
  {
    id: 'img-004',
    repository: 'registry.corp.internal/postgres',
    tag: '15.3-custom',
    digest: 'sha256:s9t0u1v2w3x4y5z6a7b8c9d0e1f2g3h4i5j6k7l8m9n0o1p2q3r4s5t6u7v8w9x0y1z2',
    size: '412MB',
    layers: 10,
    baseImage: 'debian:bookworm-slim',
    os: 'linux',
    architecture: 'amd64',
    createdAt: '2024-03-20T09:00:00Z',
    lastScannedAt: new Date(Date.now() - 5400000).toISOString(),
    vulnerabilitySummary: {
      critical: 1,
      high: 3,
      medium: 8,
      low: 6,
      unknown: 1,
      total: 19,
      score: 6.8,
    },
    packages: [
      { name: 'libpq5', version: '15.3-1.pgdg120+1', type: 'deb', vulnerabilities: 1, severity: 'critical' },
      { name: 'postgresql-15', version: '15.3-1.pgdg120+1', type: 'deb', vulnerabilities: 2, severity: 'high' },
      { name: 'postgresql-client-15', version: '15.3-1.pgdg120+1', type: 'deb', vulnerabilities: 1, severity: 'high' },
      { name: 'openssl', version: '3.0.11-1', type: 'deb', vulnerabilities: 1, severity: 'high' },
      { name: 'libssl3', version: '3.0.11-1', type: 'deb', vulnerabilities: 1, severity: 'high' },
      { name: 'libreadline8', version: '8.2-1.3', type: 'deb', vulnerabilities: 0, severity: 'none' },
      { name: 'zlib1g', version: '1.2.13.dfsg-1', type: 'deb', vulnerabilities: 0, severity: 'none' },
    ],
    secretsDetected: [
      {
        type: 'certificate',
        location: '/var/lib/postgresql/server.crt',
        confidence: 'medium',
        description: 'Self-signed certificate detected - should use proper CA-signed cert for production',
      },
    ],
    malwareScanResult: {
      scanned: true,
      threatsFound: 0,
      signaturesMatched: [],
      scanTime: '3.2s',
      status: 'clean',
    },
  },
  {
    id: 'img-005',
    repository: 'nginx',
    tag: '1.25-alpine',
    digest: 'sha256:y5z6a7b8c9d0e1f2g3h4i5j6k7l8m9n0o1p2q3r4s5t6u7v8w9x0y1z2a3b4c5d6e7f8',
    size: '43MB',
    layers: 5,
    baseImage: 'alpine:3.19',
    os: 'linux',
    architecture: 'amd64',
    createdAt: '2024-04-01T00:00:00Z',
    lastScannedAt: new Date(Date.now() - 900000).toISOString(),
    vulnerabilitySummary: {
      critical: 0,
      high: 0,
      medium: 0,
      low: 1,
      unknown: 0,
      total: 1,
      score: 1.0,
    },
    packages: [
      { name: 'nginx', version: '1.25.4-r0', type: 'apk', vulnerabilities: 1, severity: 'low' },
      { name: 'ca-certificates-bundle', version: '20240226-r0', type: 'apk', vulnerabilities: 0, severity: 'none' },
    ],
    secretsDetected: [],
    malwareScanResult: {
      scanned: true,
      threatsFound: 0,
      signaturesMatched: [],
      scanTime: '0.8s',
      status: 'clean',
    },
  },
];

// ============================================================================
// HANDLERS
// ============================================================================

export async function GET(request: NextRequest) {
  const { searchParams } = new URL(request.url);
  
  // Query parameters
  const includePackages = searchParams.get('includePackages') === 'true';
  includePackages; // Use to conditionally include package details
  const includeSecrets = searchParams.get('includeSecrets') === 'true';
  const vulnerableOnly = searchParams.get('vulnerableOnly') === 'true';
  const minSeverity = searchParams.get('minSeverity');
  const search = searchParams.get('search');

  let images = [...mockImages];

  // Apply filters
  if (vulnerableOnly) {
    images = images.filter(img => img.vulnerabilitySummary.total > 0);
  }

  if (minSeverity) {
    images = images.filter(img => {
      if (minSeverity === 'critical') return img.vulnerabilitySummary.critical > 0;
      if (minSeverity === 'high') return img.vulnerabilitySummary.critical > 0 || img.vulnerabilitySummary.high > 0;
      if (minSeverity === 'medium') return img.vulnerabilitySummary.critical > 0 || img.vulnerabilitySummary.high > 0 || img.vulnerabilitySummary.medium > 0;
      return true;
    });
  }

  if (search) {
    const query = search.toLowerCase();
    images = images.filter(img =>
      img.repository.toLowerCase().includes(query) ||
      img.tag.toLowerCase().includes(query) ||
      img.baseImage.toLowerCase().includes(query)
    );
  }

  // Conditionally include/exclude sensitive data
  let processedImages = images.map(img => ({
    ...img,
    packages: includePackages ? img.packages : undefined,
    secretsDetected: includeSecrets ? img.secretsDetected : undefined,
    secretsCount: img.secretsDetected.length,
  }));

  // Calculate summary statistics
  const summary = {
    totalImages: mockImages.length,
    scannedImages: images.length,
    vulnerableImages: mockImages.filter(i => i.vulnerabilitySummary.total > 0).length,
    infectedImages: mockImages.filter(i => i.malwareScanResult.status === 'infected').length,
    imagesWithSecrets: mockImages.filter(i => i.secretsDetected.length > 0).length,
    totalVulnerabilities: mockImages.reduce((sum, i) => sum + i.vulnerabilitySummary.total, 0),
    vulnerabilitiesBySeverity: {
      critical: mockImages.reduce((sum, i) => sum + i.vulnerabilitySummary.critical, 0),
      high: mockImages.reduce((sum, i) => sum + i.vulnerabilitySummary.high, 0),
      medium: mockImages.reduce((sum, i) => sum + i.vulnerabilitySummary.medium, 0),
      low: mockImages.reduce((sum, i) => sum + i.vulnerabilitySummary.low, 0),
    },
    averageRiskScore: Math.round(
      mockImages.reduce((sum, i) => sum + i.vulnerabilitySummary.score, 0) / mockImages.length * 10
    ) / 10,
    totalSize: '2.0GB',
    baseImages: [...new Set(mockImages.map(i => i.baseImage))],
  };

  return NextResponse.json({
    success: true,
    data: {
      images: processedImages,
      summary,
    },
    meta: {
      timestamp: new Date().toISOString(),
      scannerVersion: '2.4.1',
      databaseVersion: '2024-04-07',
    },
  });
}

export async function POST(request: NextRequest) {
  try {
    const body = await request.json();
    const { imageDigest, imageName, forceRescan } = body;

    if (!imageDigest && !imageName) {
      return NextResponse.json(
        {
          success: false,
          error: 'Either imageDigest or imageName is required',
          code: 'MISSING_IMAGE_IDENTIFIER',
        },
        { status: 400 }
      );
    }

    // Simulate initiating an image scan
    const targetImage = mockImages.find(
      img => img.digest === imageDigest || `${img.repository}:${img.tag}` === imageName
    );

    if (!targetImage && !forceRescan) {
      return NextResponse.json(
        {
          success: false,
          error: 'Image not found in registry. Use forceRescan to scan new images.',
          code: 'IMAGE_NOT_FOUND',
        },
        { status: 404 }
      );
    }

    // In a real implementation, this would:
    // 1. Pull image layers from registry
    // 2. Extract and analyze filesystem
    // 3. Check package manifests against vulnerability databases
    // 4. Run pattern matching for secrets detection
    // 5. Execute YARA rules for malware scanning
    // 6. Store results in database

    return NextResponse.json({
      success: true,
      data: {
        message: 'Image scan initiated successfully',
        scanId: `img-scan-${Date.now()}`,
        image: targetImage ? `${targetImage.repository}:${targetImage.tag}` : imageName,
        estimatedDuration: '30-120 seconds',
        scanTypes: [
          'vulnerability_scan',
          'secrets_detection',
          'malware_scan',
          'base_image_analysis',
          'package_audit',
        ],
        webhookUrl: `/api/webhooks/image-scan/img-scan-${Date.now()}`,
      },
      meta: {
        timestamp: new Date().toISOString(),
      },
    }, { status: 202 });
  } catch (error) {
    return NextResponse.json(
      {
        success: false,
        error: 'Invalid request body',
        code: 'INVALID_BODY',
      },
      { status: 400 }
    );
  }
}
