/**
 * Scan Templates API - Individual Template Route
 * Handles getting, updating, and deleting individual scan templates
 * 
 * GET /api/scan-templates/[id] - Get template details
 * PUT /api/scan-templates/[id] - Update template
 * DELETE /api/scan-templates/[id] - Delete template
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';

// ============================================================================
// Built-in Templates Definition (for reference)
// ============================================================================

const BUILTIN_TEMPLATES: Record<string, any> = {
  'builtin-quick-security-check': {
    id: 'builtin-quick-security-check',
    name: 'Quick Security Check',
    description: 'Fast security assessment focusing on low-hanging fruit and quick wins. Ideal for initial reconnaissance or routine checks.',
    category: 'QUICK',
    icon: 'Zap',
    isBuiltIn: true,
    isActive: true,
    tools: JSON.stringify([
      { toolId: 'headers-scanner', name: 'Security Headers Auditor', enabled: true, aggressionLevel: 'LOW', timeout: 300 },
      { toolId: 'tech-detector', name: 'Technology Detector', enabled: true, aggressionLevel: 'LOW', timeout: 180 },
      { toolId: 'directory-buster', name: 'Directory Buster', enabled: true, aggressionLevel: 'LOW', timeout: 300, config: { topPathsOnly: true } }
    ]),
    executionOrder: JSON.stringify(['tech-detector', 'headers-scanner', 'directory-buster']),
    globalSettings: JSON.stringify({ maxConcurrentScans: 2, stopOnFirstFind: false }),
    estimatedDuration: 15,
    severityFocus: 'ALL',
    tags: JSON.stringify(['quick', 'initial', 'routine']),
  },
  'builtin-owasp-top10-scan': {
    id: 'builtin-owasp-top10-scan',
    name: 'OWASP Top 10 Scan',
    description: 'Comprehensive web application security scan covering all OWASP Top 10 vulnerability categories.',
    category: 'OWASP',
    icon: 'Shield',
    isBuiltIn: true,
    isActive: true,
    tools: JSON.stringify([
      { toolId: 'sqli-scanner', name: 'SQL Injection Scanner', enabled: true, aggressionLevel: 'MEDIUM', timeout: 600 },
      { toolId: 'xss-scanner', name: 'Cross-Site Scripting Scanner', enabled: true, aggressionLevel: 'MEDIUM', timeout: 600 },
      { toolId: 'csrf-scanner', name: 'CSRF Token Analyzer', enabled: true, aggressionLevel: 'MEDIUM', timeout: 300 },
      { toolId: 'ssrf-scanner', name: 'SSRF Scanner', enabled: true, aggressionLevel: 'MEDIUM', timeout: 450 },
      { toolId: 'cmdi-scanner', name: 'Command Injection Scanner', enabled: true, aggressionLevel: 'MEDIUM', timeout: 450 },
      { toolId: 'xxe-scanner', name: 'XXE Scanner', enabled: true, aggressionLevel: 'MEDIUM', timeout: 300 },
      { toolId: 'path-traversal-scanner', name: 'Path Traversal Scanner', enabled: true, aggressionLevel: 'MEDIUM', timeout: 300 },
      { toolId: 'auth-scanner', name: 'Authentication Scanner', enabled: true, aggressionLevel: 'MEDIUM', timeout: 450 }
    ]),
    executionOrder: JSON.stringify(['auth-scanner', 'sqli-scanner', 'xss-scanner', 'csrf-scanner', 'ssrf-scanner', 'cmdi-scanner', 'xxe-scanner', 'path-traversal-scanner']),
    globalSettings: JSON.stringify({ maxConcurrentScans: 3, stopOnFirstFind: false, owaspVersion: '2021' }),
    estimatedDuration: 45,
    severityFocus: 'HIGH',
    tags: JSON.stringify(['owasp', 'web-app', 'comprehensive']),
  },
  'builtin-full-network-recon': {
    id: 'builtin-full-network-recon',
    name: 'Full Network Reconnaissance',
    description: 'Complete attack surface mapping including DNS enumeration, subdomain discovery, host detection.',
    category: 'COMPREHENSIVE',
    icon: 'Network',
    isBuiltIn: true,
    isActive: true,
    tools: JSON.stringify([
      { toolId: 'dns-enumerator', name: 'DNS Enumerator', enabled: true, aggressionLevel: 'MEDIUM', timeout: 600 },
      { toolId: 'subdomain-scanner', name: 'Subdomain Scanner', enabled: true, aggressionLevel: 'MEDIUM', timeout: 900 },
      { toolId: 'host-discovery', name: 'Host Discovery', enabled: true, aggressionLevel: 'MEDIUM', timeout: 600 },
      { toolId: 'tech-detector', name: 'Technology Detector', enabled: true, aggressionLevel: 'LOW', timeout: 300 },
      { toolId: 'waf-detector', name: 'WAF/IDS/IPS Detector', enabled: true, aggressionLevel: 'LOW', timeout: 300 },
      { toolId: 'port-scanner', name: 'Port Scanner', enabled: true, aggressionLevel: 'MEDIUM', timeout: 900 },
      { toolId: 'service-fingerprinter', name: 'Service Fingerprinter', enabled: true, aggressionLevel: 'LOW', timeout: 600 }
    ]),
    executionOrder: JSON.stringify(['dns-enumerator', 'subdomain-scanner', 'host-discovery', 'port-scanner', 'service-fingerprinter', 'tech-detector', 'waf-detector']),
    globalSettings: JSON.stringify({ maxConcurrentScans: 4, comprehensiveMode: true }),
    estimatedDuration: 60,
    severityFocus: 'ALL',
    tags: JSON.stringify(['recon', 'network', 'enumeration', 'mapping']),
  },
  'builtin-api-security-assessment': {
    id: 'builtin-api-security-assessment',
    name: 'API Security Assessment',
    description: 'Specialized security testing for REST and GraphQL API endpoints.',
    category: 'API',
    icon: 'Code',
    isBuiltIn: true,
    isActive: true,
    tools: JSON.stringify([
      { toolId: 'api-scanner', name: 'API Security Scanner', enabled: true, aggressionLevel: 'MEDIUM', timeout: 900 },
      { toolId: 'headers-scanner', name: 'Security Headers Auditor', enabled: true, aggressionLevel: 'MEDIUM', timeout: 300 },
      { toolId: 'auth-scanner', name: 'Authentication Scanner', enabled: true, aggressionLevel: 'MEDIUM', timeout: 450 },
      { toolId: 'ssrf-scanner', name: 'SSRF Scanner', enabled: true, aggressionLevel: 'MEDIUM', timeout: 450 }
    ]),
    executionOrder: JSON.stringify(['headers-scanner', 'auth-scanner', 'api-scanner', 'ssrf-scanner']),
    globalSettings: JSON.stringify({ maxConcurrentScans: 3, apiTypes: ['REST', 'GraphQL'] }),
    estimatedDuration: 30,
    severityFocus: 'HIGH',
    tags: JSON.stringify(['api', 'rest', 'graphql', 'backend']),
  },
  'builtin-container-cloud-audit': {
    id: 'builtin-container-cloud-audit',
    name: 'Container & Cloud Audit',
    description: 'Security assessment for containerized environments and cloud infrastructure.',
    category: 'CLOUD',
    icon: 'Cloud',
    isBuiltIn: true,
    isActive: true,
    tools: JSON.stringify([
      { toolId: 'container-scanner', name: 'Container Security Scanner', enabled: true, aggressionLevel: 'MEDIUM', timeout: 900 },
      { toolId: 'cloud-scanner', name: 'Cloud Security Posture Scanner', enabled: true, aggressionLevel: 'MEDIUM', timeout: 900 },
      { toolId: 'headers-scanner', name: 'Security Headers Auditor', enabled: true, aggressionLevel: 'LOW', timeout: 300 },
      { toolId: 'disclosure-scanner', name: 'Information Disclosure Scanner', enabled: true, aggressionLevel: 'MEDIUM', timeout: 450 }
    ]),
    executionOrder: JSON.stringify(['container-scanner', 'cloud-scanner', 'disclosure-scanner', 'headers-scanner']),
    globalSettings: JSON.stringify({ maxConcurrentScans: 3, cloudProviders: ['AWS', 'Azure', 'GCP'] }),
    estimatedDuration: 40,
    severityFocus: 'HIGH',
    tags: JSON.stringify(['container', 'cloud', 'docker', 'kubernetes']),
  },
  'builtin-compliance-baseline': {
    id: 'builtin-compliance-baseline',
    name: 'Compliance Baseline Check',
    description: 'Comprehensive compliance scanning against PCI-DSS, SOC2, HIPAA frameworks.',
    category: 'COMPLIANCE',
    icon: 'FileCheck',
    isBuiltIn: true,
    isActive: true,
    tools: JSON.stringify([
      { toolId: 'compliance-checker', name: 'Compliance Checker', enabled: true, aggressionLevel: 'LOW', timeout: 1800 },
      { toolId: 'headers-scanner', name: 'Security Headers Auditor', enabled: true, aggressionLevel: 'LOW', timeout: 300 },
      { toolId: 'tls-analyzer', name: 'TLS/SSL Analyzer', enabled: true, aggressionLevel: 'LOW', timeout: 450 },
      { toolId: 'sqli-scanner', name: 'SQL Injection Scanner', enabled: true, aggressionLevel: 'LOW', timeout: 600 },
      { toolId: 'xss-scanner', name: 'XSS Scanner', enabled: true, aggressionLevel: 'LOW', timeout: 600 },
      { toolId: 'auth-scanner', name: 'Authentication Scanner', enabled: true, aggressionLevel: 'LOW', timeout: 450 },
      { toolId: 'disclosure-scanner', name: 'Information Disclosure Scanner', enabled: true, aggressionLevel: 'LOW', timeout: 450 },
      { toolId: 'csrf-scanner', name: 'CSRF Token Analyzer', enabled: true, aggressionLevel: 'LOW', timeout: 300 }
    ]),
    executionOrder: JSON.stringify(['tls-analyzer', 'headers-scanner', 'compliance-checker', 'auth-scanner', 'sqli-scanner', 'xss-scanner', 'csrf-scanner', 'disclosure-scanner']),
    globalSettings: JSON.stringify({ maxConcurrentScans: 2, frameworks: ['PCI-DSS', 'SOC2', 'HIPAA'] }),
    estimatedDuration: 90,
    severityFocus: 'ALL',
    tags: JSON.stringify(['compliance', 'pci-dss', 'soc2', 'hipaa']),
  },
  'builtin-pentest-starter': {
    id: 'builtin-pentest-starter',
    name: 'Penetration Test Starter Kit',
    description: 'Comprehensive penetration testing toolkit with recon, vuln scanning, and attack tools.',
    category: 'PENTEST',
    icon: 'Sword',
    isBuiltIn: true,
    isActive: true,
    tools: JSON.stringify([
      { toolId: 'dns-enumerator', name: 'DNS Enumerator', enabled: true, aggressionLevel: 'HIGH', timeout: 600 },
      { toolId: 'subdomain-scanner', name: 'Subdomain Scanner', enabled: true, aggressionLevel: 'HIGH', timeout: 900 },
      { toolId: 'host-discovery', name: 'Host Discovery', enabled: true, aggressionLevel: 'HIGH', timeout: 600 },
      { toolId: 'port-scanner', name: 'Port Scanner', enabled: true, aggressionLevel: 'HIGH', timeout: 900 },
      { toolId: 'sqli-scanner', name: 'SQL Injection Scanner', enabled: true, aggressionLevel: 'HIGH', timeout: 900 },
      { toolId: 'xss-scanner', name: 'XSS Scanner', enabled: true, aggressionLevel: 'HIGH', timeout: 900 },
      { toolId: 'brute-forcer', name: 'Brute Forcer', enabled: true, aggressionLevel: 'AGGRESSIVE', timeout: 1200 },
      { toolId: 'hash-cracker', name: 'Hash Cracker', enabled: true, aggressionLevel: 'AGGRESSIVE', timeout: 900 }
    ]),
    executionOrder: JSON.stringify(['dns-enumerator', 'subdomain-scanner', 'host-discovery', 'port-scanner', 'sqli-scanner', 'xss-scanner', 'brute-forcer', 'hash-cracker']),
    globalSettings: JSON.stringify({ maxConcurrentScans: 5, aggressiveMode: true }),
    estimatedDuration: 120,
    severityFocus: 'CRITICAL',
    tags: JSON.stringify(['pentest', 'comprehensive', 'offensive']),
  },
  'builtin-critical-vulns-only': {
    id: 'builtin-critical-vulns-only',
    name: 'Critical Vulnerabilities Only',
    description: 'Focused high-severity vulnerability scan targeting only critical findings.',
    category: 'QUICK',
    icon: 'AlertTriangle',
    isBuiltIn: true,
    isActive: true,
    tools: JSON.stringify([
      { toolId: 'sqli-scanner', name: 'SQL Injection Scanner', enabled: true, aggressionLevel: 'AGGRESSIVE', timeout: 600 },
      { toolId: 'xss-scanner', name: 'XSS Scanner', enabled: true, aggressionLevel: 'AGGRESSIVE', timeout: 600 },
      { toolId: 'cmdi-scanner', name: 'Command Injection Scanner', enabled: true, aggressionLevel: 'AGGRESSIVE', timeout: 450 },
      { toolId: 'auth-scanner', name: 'Authentication Scanner', enabled: true, aggressionLevel: 'AGGRESSIVE', timeout: 450 }
    ]),
    executionOrder: JSON.stringify(['auth-scanner', 'sqli-scanner', 'xss-scanner', 'cmdi-scanner']),
    globalSettings: JSON.stringify({ maxConcurrentScans: 4, criticalOnly: true }),
    estimatedDuration: 20,
    severityFocus: 'CRITICAL',
    tags: JSON.stringify(['critical', 'high-priority', 'fast']),
  }
};

// ============================================================================
// Helper to get template by ID (built-in or custom)
// ============================================================================

async function getTemplateById(id: string) {
  // Check if it's a built-in template
  if (id.startsWith('builtin-')) {
    return BUILTIN_TEMPLATES[id] || null;
  }

  // Otherwise fetch from database
  return await db.scanTemplate.findUnique({
    where: { id }
  });
}

// ============================================================================
// GET /api/scan-templates/[id] - Get template details
// ============================================================================

export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  try {
    const { id } = await params;
    const template = await getTemplateById(id);

    if (!template) {
      return NextResponse.json(
        { success: false, error: 'Template not found' },
        { status: 404 }
      );
    }

    // Parse JSON fields for response
    const response = {
      ...template,
      tools: typeof template.tools === 'string' ? JSON.parse(template.tools) : template.tools,
      executionOrder: template.executionOrder ? (typeof template.executionOrder === 'string' ? JSON.parse(template.executionOrder) : template.executionOrder) : null,
      globalSettings: template.globalSettings ? (typeof template.globalSettings === 'string' ? JSON.parse(template.globalSettings) : template.globalSettings) : null,
      tags: template.tags ? (typeof template.tags === 'string' ? JSON.parse(template.tags) : template.tags) : null,
    };

    return NextResponse.json({
      success: true,
      data: response
    });
  } catch (error) {
    console.error('Error fetching scan template:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to fetch scan template' },
      { status: 500 }
    );
  }
}

// ============================================================================
// PUT /api/scan-templates/[id] - Update template
// ============================================================================

export async function PUT(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  try {
    const { id } = await params;

    // Built-in templates cannot be modified
    if (id.startsWith('builtin-')) {
      return NextResponse.json(
        { success: false, error: 'Built-in templates cannot be modified' },
        { status: 400 }
      );
    }

    const body = await request.json();
    const { 
      name, 
      description, 
      category, 
      icon, 
      tools, 
      executionOrder, 
      globalSettings,
      estimatedDuration,
      severityFocus,
      tags,
      isActive
    } = body;

    // Check if template exists
    const existingTemplate = await db.scanTemplate.findUnique({
      where: { id }
    });

    if (!existingTemplate) {
      return NextResponse.json(
        { success: false, error: 'Template not found' },
        { status: 404 }
      );
    }

    // Update template
    const updateData: any = {};
    if (name !== undefined) updateData.name = name.trim();
    if (description !== undefined) updateData.description = description?.trim() || null;
    if (category !== undefined) updateData.category = category.toUpperCase();
    if (icon !== undefined) updateData.icon = icon || null;
    if (tools !== undefined) updateData.tools = JSON.stringify(tools);
    if (executionOrder !== undefined) updateData.executionOrder = JSON.stringify(executionOrder);
    if (globalSettings !== undefined) updateData.globalSettings = JSON.stringify(globalSettings);
    if (estimatedDuration !== undefined) updateData.estimatedDuration = estimatedDuration;
    if (severityFocus !== undefined) updateData.severityFocus = severityFocus.toUpperCase();
    if (tags !== undefined) updateData.tags = JSON.stringify(tags);
    if (isActive !== undefined) updateData.isActive = isActive;

    const template = await db.scanTemplate.update({
      where: { id },
      data: updateData
    });

    return NextResponse.json({
      success: true,
      data: template,
      message: 'Template updated successfully'
    });
  } catch (error) {
    console.error('Error updating scan template:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to update scan template' },
      { status: 500 }
    );
  }
}

// ============================================================================
// DELETE /api/scan-templates/[id] - Delete template
// ============================================================================

export async function DELETE(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  try {
    const { id } = await params;

    // Built-in templates cannot be deleted
    if (id.startsWith('builtin-')) {
      return NextResponse.json(
        { success: false, error: 'Built-in templates cannot be deleted' },
        { status: 400 }
      );
    }

    // Check if template exists
    const existingTemplate = await db.scanTemplate.findUnique({
      where: { id }
    });

    if (!existingTemplate) {
      return NextResponse.json(
        { success: false, error: 'Template not found' },
        { status: 404 }
      );
    }

    // Delete template
    await db.scanTemplate.delete({
      where: { id }
    });

    return NextResponse.json({
      success: true,
      message: 'Template deleted successfully'
    });
  } catch (error) {
    console.error('Error deleting scan template:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to delete scan template' },
      { status: 500 }
    );
  }
}
