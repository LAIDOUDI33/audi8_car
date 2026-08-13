/**
 * Scan Templates API - Main Route
 * Handles listing and creating scan templates
 * 
 * GET /api/scan-templates - List all templates (built-in + custom)
 * POST /api/scan-templates - Create custom template
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';

// ============================================================================
// Built-in Templates Definition
// ============================================================================

const BUILTIN_TEMPLATES = [
  {
    name: 'quick-security-check',
    displayName: 'Quick Security Check',
    description: 'Fast security assessment focusing on low-hanging fruit and quick wins. Ideal for initial reconnaissance or routine checks.',
    category: 'QUICK',
    icon: 'Zap',
    isBuiltIn: true,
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
  {
    name: 'owasp-top10-scan',
    displayName: 'OWASP Top 10 Scan',
    description: 'Comprehensive web application security scan covering all OWASP Top 10 vulnerability categories (2021 edition).',
    category: 'OWASP',
    icon: 'Shield',
    isBuiltIn: true,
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
  {
    name: 'full-network-recon',
    displayName: 'Full Network Reconnaissance',
    description: 'Complete attack surface mapping including DNS enumeration, subdomain discovery, host detection, and service fingerprinting.',
    category: 'COMPREHENSIVE',
    icon: 'Network',
    isBuiltIn: true,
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
  {
    name: 'api-security-assessment',
    displayName: 'API Security Assessment',
    description: 'Specialized security testing for REST and GraphQL API endpoints including authentication, authorization, and injection attacks.',
    category: 'API',
    icon: 'Code',
    isBuiltIn: true,
    tools: JSON.stringify([
      { toolId: 'api-scanner', name: 'API Security Scanner', enabled: true, aggressionLevel: 'MEDIUM', timeout: 900 },
      { toolId: 'headers-scanner', name: 'Security Headers Auditor', enabled: true, aggressionLevel: 'MEDIUM', timeout: 300 },
      { toolId: 'auth-scanner', name: 'Authentication Scanner', enabled: true, aggressionLevel: 'MEDIUM', timeout: 450 },
      { toolId: 'ssrf-scanner', name: 'SSRF Scanner', enabled: true, aggressionLevel: 'MEDIUM', timeout: 450 },
      { toolId: 'sqli-scanner', name: 'SQL Injection Scanner', enabled: true, aggressionLevel: 'LOW', timeout: 300 },
      { toolId: 'xss-scanner', name: 'XSS Scanner', enabled: true, aggressionLevel: 'LOW', timeout: 300 }
    ]),
    executionOrder: JSON.stringify(['headers-scanner', 'auth-scanner', 'api-scanner', 'ssrf-scanner', 'sqli-scanner', 'xss-scanner']),
    globalSettings: JSON.stringify({ maxConcurrentScans: 3, apiTypes: ['REST', 'GraphQL'] }),
    estimatedDuration: 30,
    severityFocus: 'HIGH',
    tags: JSON.stringify(['api', 'rest', 'graphql', 'backend']),
  },
  {
    name: 'container-cloud-audit',
    displayName: 'Container & Cloud Audit',
    description: 'Security assessment for containerized environments (Docker, Kubernetes) and cloud infrastructure (AWS, Azure, GCP).',
    category: 'CLOUD',
    icon: 'Cloud',
    isBuiltIn: true,
    tools: JSON.stringify([
      { toolId: 'container-scanner', name: 'Container Security Scanner', enabled: true, aggressionLevel: 'MEDIUM', timeout: 900 },
      { toolId: 'cloud-scanner', name: 'Cloud Security Posture Scanner', enabled: true, aggressionLevel: 'MEDIUM', timeout: 900 },
      { toolId: 'headers-scanner', name: 'Security Headers Auditor', enabled: true, aggressionLevel: 'LOW', timeout: 300 },
      { toolId: 'disclosure-scanner', name: 'Information Disclosure Scanner', enabled: true, aggressionLevel: 'MEDIUM', timeout: 450 }
    ]),
    executionOrder: JSON.stringify(['container-scanner', 'cloud-scanner', 'disclosure-scanner', 'headers-scanner']),
    globalSettings: JSON.stringify({ maxConcurrentScans: 3, cloudProviders: ['AWS', 'Azure', 'GCP'], containerRuntimes: ['docker', 'kubernetes'] }),
    estimatedDuration: 40,
    severityFocus: 'HIGH',
    tags: JSON.stringify(['container', 'cloud', 'docker', 'kubernetes', 'devops']),
  },
  {
    name: 'compliance-baseline',
    displayName: 'Compliance Baseline Check',
    description: 'Comprehensive compliance scanning against PCI-DSS, SOC2, HIPAA, and other regulatory frameworks with detailed reporting.',
    category: 'COMPLIANCE',
    icon: 'FileCheck',
    isBuiltIn: true,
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
    globalSettings: JSON.stringify({ 
      maxConcurrentScans: 2, 
      frameworks: ['PCI-DSS', 'SOC2', 'HIPAA', 'ISO-27001'],
      generateReport: true,
      verboseLogging: true
    }),
    estimatedDuration: 90,
    severityFocus: 'ALL',
    tags: JSON.stringify(['compliance', 'pci-dss', 'soc2', 'hipaa', 'audit']),
  },
  {
    name: 'pentest-starter',
    displayName: 'Penetration Test Starter Kit',
    description: 'Comprehensive penetration testing toolkit combining reconnaissance, vulnerability scanning, and exploitation tools. Full pentest coverage.',
    category: 'PENTEST',
    icon: 'Sword',
    isBuiltIn: true,
    tools: JSON.stringify([
      // Reconnaissance
      { toolId: 'dns-enumerator', name: 'DNS Enumerator', enabled: true, aggressionLevel: 'HIGH', timeout: 600 },
      { toolId: 'subdomain-scanner', name: 'Subdomain Scanner', enabled: true, aggressionLevel: 'HIGH', timeout: 900 },
      { toolId: 'host-discovery', name: 'Host Discovery', enabled: true, aggressionLevel: 'HIGH', timeout: 600 },
      { toolId: 'port-scanner', name: 'Port Scanner', enabled: true, aggressionLevel: 'HIGH', timeout: 900 },
      // Vulnerability Scanning
      { toolId: 'sqli-scanner', name: 'SQL Injection Scanner', enabled: true, aggressionLevel: 'HIGH', timeout: 900 },
      { toolId: 'xss-scanner', name: 'XSS Scanner', enabled: true, aggressionLevel: 'HIGH', timeout: 900 },
      { toolId: 'ssrf-scanner', name: 'SSRF Scanner', enabled: true, aggressionLevel: 'HIGH', timeout: 600 },
      { toolId: 'cmdi-scanner', name: 'Command Injection Scanner', enabled: true, aggressionLevel: 'HIGH', timeout: 600 },
      { toolId: 'xxe-scanner', name: 'XXE Scanner', enabled: true, aggressionLevel: 'HIGH', timeout: 450 },
      { toolId: 'path-traversal-scanner', name: 'Path Traversal Scanner', enabled: true, aggressionLevel: 'HIGH', timeout: 450 },
      { toolId: 'auth-scanner', name: 'Authentication Scanner', enabled: true, aggressionLevel: 'HIGH', timeout: 600 },
      // Attack Tools
      { toolId: 'brute-forcer', name: 'Brute Forcer', enabled: true, aggressionLevel: 'AGGRESSIVE', timeout: 1200 },
      { toolId: 'hash-cracker', name: 'Hash Cracker', enabled: true, aggressionLevel: 'AGGRESSIVE', timeout: 900 }
    ]),
    executionOrder: JSON.stringify([
      'dns-enumerator', 'subdomain-scanner', 'host-discovery', 'port-scanner',
      'auth-scanner', 'sqli-scanner', 'xss-scanner', 'ssrf-scanner', 'cmdi-scanner',
      'xxe-scanner', 'path-traversal-scanner', 'brute-forcer', 'hash-cracker'
    ]),
    globalSettings: JSON.stringify({ 
      maxConcurrentScans: 5, 
      aggressiveMode: true,
      enableExploitation: false,
      generateFullReport: true
    }),
    estimatedDuration: 120,
    severityFocus: 'CRITICAL',
    tags: JSON.stringify(['pentest', 'comprehensive', 'offensive', 'advanced']),
  },
  {
    name: 'critical-vulns-only',
    displayName: 'Critical Vulnerabilities Only',
    description: 'Focused high-severity vulnerability scan targeting only critical and high-risk findings. Fast triage mode.',
    category: 'QUICK',
    icon: 'AlertTriangle',
    isBuiltIn: true,
    tools: JSON.stringify([
      { toolId: 'sqli-scanner', name: 'SQL Injection Scanner', enabled: true, aggressionLevel: 'AGGRESSIVE', timeout: 600, config: { criticalPayloadsOnly: true } },
      { toolId: 'xss-scanner', name: 'XSS Scanner', enabled: true, aggressionLevel: 'AGGRESSIVE', timeout: 600, config: { criticalPayloadsOnly: true } },
      { toolId: 'cmdi-scanner', name: 'Command Injection Scanner', enabled: true, aggressionLevel: 'AGGRESSIVE', timeout: 450, config: { criticalPayloadsOnly: true } },
      { toolId: 'auth-scanner', name: 'Authentication Scanner', enabled: true, aggressionLevel: 'AGGRESSIVE', timeout: 450, config: { criticalPayloadsOnly: true } }
    ]),
    executionOrder: JSON.stringify(['auth-scanner', 'sqli-scanner', 'xss-scanner', 'cmdi-scanner']),
    globalSettings: JSON.stringify({ 
      maxConcurrentScans: 4, 
      criticalOnly: true,
      minSeverity: 'CRITICAL',
      fastMode: true
    }),
    estimatedDuration: 20,
    severityFocus: 'CRITICAL',
    tags: JSON.stringify(['critical', 'high-priority', 'fast', 'triage']),
  }
];

// ============================================================================
// GET /api/scan-templates - List all templates
// ============================================================================

export async function GET(request: NextRequest) {
  try {
    const { searchParams } = new URL(request.url);
    const category = searchParams.get('category');
    const includeBuiltIn = searchParams.get('includeBuiltIn') !== 'false';

    // Get custom templates from database
    const whereClause: any = {};
    if (category) {
      whereClause.category = category.toUpperCase();
    }

    const customTemplates = await db.scanTemplate.findMany({
      where: whereClause,
      orderBy: { createdAt: 'desc' },
    });

    // Combine built-in and custom templates
    let templates: any[] = [];

    if (includeBuiltIn) {
      templates = BUILTIN_TEMPLATES.map(t => ({
        id: `builtin-${t.name}`,
        name: t.displayName,
        description: t.description,
        category: t.category,
        icon: t.icon,
        isBuiltIn: true,
        isActive: true,
        tools: t.tools,
        executionOrder: t.executionOrder,
        globalSettings: t.globalSettings,
        estimatedDuration: t.estimatedDuration,
        severityFocus: t.severityFocus,
        tags: t.tags,
        usageCount: 0,
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      }));
    }

    // Add custom templates
    templates = [
      ...templates,
      ...customTemplates.map(t => ({
        ...t,
        isBuiltIn: false,
      }))
    ];

    return NextResponse.json({
      success: true,
      data: templates,
      meta: {
        total: templates.length,
        builtin: includeBuiltIn ? BUILTIN_TEMPLATES.length : 0,
        custom: customTemplates.length,
      }
    });
  } catch (error) {
    console.error('Error fetching scan templates:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to fetch scan templates' },
      { status: 500 }
    );
  }
}

// ============================================================================
// POST /api/scan-templates - Create custom template
// ============================================================================

export async function POST(request: NextRequest) {
  try {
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
      tags 
    } = body;

    // Validate required fields
    if (!name || !name.trim()) {
      return NextResponse.json(
        { success: false, error: 'Template name is required' },
        { status: 400 }
      );
    }

    if (!tools || !Array.isArray(tools) || tools.length === 0) {
      return NextResponse.json(
        { success: false, error: 'At least one tool must be selected' },
        { status: 400 }
      );
    }

    // Create custom template
    const template = await db.scanTemplate.create({
      data: {
        name: name.trim(),
        description: description?.trim() || null,
        category: (category || 'CUSTOM').toUpperCase(),
        icon: icon || null,
        isBuiltIn: false,
        isActive: true,
        tools: JSON.stringify(tools),
        executionOrder: executionOrder ? JSON.stringify(executionOrder) : null,
        globalSettings: globalSettings ? JSON.stringify(globalSettings) : null,
        estimatedDuration: estimatedDuration || null,
        severityFocus: severityFocus?.toUpperCase() || null,
        tags: tags ? JSON.stringify(tags) : null,
        usageCount: 0,
      }
    });

    return NextResponse.json({
      success: true,
      data: template,
      message: 'Template created successfully'
    });
  } catch (error) {
    console.error('Error creating scan template:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to create scan template' },
      { status: 500 }
    );
  }
}
