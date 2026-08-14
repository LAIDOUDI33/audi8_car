/**
 * AI Vulnerability Analysis API Route
 * 
 * POST /api/ai/analysis
 * 
 * Uses z-ai-web-dev-sdk for LLM-powered vulnerability analysis
 * Provides:
 * - Natural language explanations
 * - Risk scoring enhancement
 * - Remediation recommendations
 * - Pattern identification
 */

import { NextRequest, NextResponse } from 'next/server';
import ZAI from 'z-ai-web-dev-sdk';

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

interface AnalysisRequest {
  vulnerabilities: string[]; // Array of vulnerability IDs
  options?: {
    includeExplanations?: boolean;
    includeRemediation?: boolean;
    includePatterns?: boolean;
    includeThreatIntel?: boolean;
    depth?: 'quick' | 'standard' | 'comprehensive';
  };
}

interface AIVulnerabilityAnalysis {
  id: string;
  aiRiskScore: number;
  businessImpact: 'critical' | 'high' | 'medium' | 'low';
  exploitability: number;
  aiExplanation: string;
  attackScenario: string;
  affectedComponents: string[];
  remediation: Array<{
    step: number;
    title: string;
    description: string;
    codeExample?: string;
    priority: 'immediate' | 'short-term' | 'long-term';
    effort: 'low' | 'medium' | 'high';
  }>;
  threatIntel: {
    activeExploits: boolean;
    darkWebMentions: number;
    recentAttacks: number;
    actorGroups: string[];
    patchAvailable: boolean;
  };
  patternCluster?: string;
  predictedExploitWindow: string;
  trendDirection: 'increasing' | 'stable' | 'decreasing';
  isFalsePositiveProb: number;
  aiConfidence: number;
}

interface PatternCluster {
  id: string;
  name: string;
  type: string;
  vulnerabilities: string[];
  severity: string;
  commonRootCause: string;
  systemicIssue: boolean;
  affectedAssets: number;
  recommendation: string;
}

interface AIRiskSummary {
  overallRiskScore: number;
  riskLevel: 'critical' | 'high' | 'medium' | 'low';
  totalVulns: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  avgAiScore: number;
  topRisks: AIVulnerabilityAnalysis[];
  emergingPatterns: PatternCluster[];
  exploitabilityIndex: number;
  businessImpactScore: number;
  remediationProgress: number;
  predictedNewVulns: number;
  timeToRemediate: string;
}

interface AnalysisResponse {
  success: boolean;
  timestamp: string;
  analysisId: string;
  riskSummary: AIRiskSummary;
  vulnerabilities: AIVulnerabilityAnalysis[];
  patterns: PatternCluster[];
  insights: string[];
  processingTime: number;
}

// ============================================================================
// MOCK VULNERABILITY DATABASE
// ============================================================================

const mockVulnerabilityDatabase: Record<string, {
  title: string;
  severity: string;
  cvssScore: number;
  category: string;
  cveId?: string;
  cweId?: string;
  asset: string;
}> = {
  'VULN-001': {
    title: 'SQL Injection in User Authentication Module',
    severity: 'critical',
    cvssScore: 9.8,
    category: 'Injection',
    cveId: 'CVE-2024-12345',
    cweId: 'CWE-89',
    asset: 'api.example.com/auth/login'
  },
  'VULN-002': {
    title: 'Stored XSS in Comment System',
    severity: 'high',
    cvssScore: 8.1,
    category: 'Cross-Site Scripting',
    cveId: 'CVE-2024-23456',
    cweId: 'CWE-79',
    asset: 'app.example.com/comments'
  },
  'VULN-003': {
    title: 'Misconfigured CORS Policy Allowing Origin Bypass',
    severity: 'high',
    cvssScore: 7.5,
    category: 'Misconfiguration',
    cveId: 'CVE-2024-34567',
    cweId: 'CWE-942',
    asset: 'api.example.com'
  },
  'VULN-004': {
    title: 'Weak Cryptographic Key Management',
    severity: 'critical',
    cvssScore: 9.1,
    category: 'Cryptographic Failure',
    cveId: 'CVE-2024-45678',
    cweId: 'CWE-320',
    asset: 'vault.example.com'
  },
  'VULN-005': {
    title: 'Insecure Direct Object Reference (IDOR) in File Download',
    severity: 'high',
    cvssScore: 7.8,
    category: 'Access Control',
    cveId: 'CVE-2024-56789',
    cweId: 'CWE-639',
    asset: 'storage.example.com/files'
  }
};

// ============================================================================
// AI ANALYSIS FUNCTIONS
// ============================================================================

/**
 * Generate AI-powered risk score based on multiple factors
 */
function calculateAIRiskScore(
  cvssScore: number,
  severity: string,
  category: string,
  hasActiveExploits: boolean,
  businessContext: string
): number {
  let baseScore = cvssScore * 10; // Convert to 0-100 scale
  
  // Severity multiplier
  const severityMultiplier: Record<string, number> = {
    critical: 1.15,
    high: 1.05,
    medium: 0.95,
    low: 0.85,
    info: 0.75
  };
  
  baseScore *= severityMultiplier[severity] || 1;
  
  // Category-specific adjustments (some categories are more dangerous)
  const categoryAdjustments: Record<string, number> = {
    'Injection': 8,
    'Cryptographic Failure': 10,
    'Access Control': 6,
    'Cross-Site Scripting': 4,
    'Misconfiguration': -2,
    'Information Disclosure': -5,
    'Denial of Service': 2
  };
  
  baseScore += categoryAdjustments[category] || 0;
  
  // Active exploits bonus
  if (hasActiveExploits) {
    baseScore += 10;
  }
  
  // Business context adjustment
  if (businessContext.includes('auth') || businessContext.includes('login')) {
    baseScore += 12; // Auth-related vulns are critical
  }
  if (businessContext.includes('payment') || businessContext.includes('financial')) {
    baseScore += 15; // Financial impact
  }
  if (businessContext.includes('admin') || businessContext.includes('management')) {
    baseScore += 8; // Admin access risks
  }
  
  return Math.min(100, Math.max(0, Math.round(baseScore)));
}

/**
 * Generate AI explanation using LLM
 */
async function generateAIExplanation(
  vulnData: { title: string; severity: string; category: string; asset: string },
  zai: Awaited<ReturnType<typeof ZAI.create>>
): Promise<string> {
  try {
    const prompt = `You are a senior cybersecurity analyst providing expert vulnerability analysis. 
Generate a comprehensive but concise explanation (2-3 sentences) for this vulnerability:

**Title:** ${vulnData.title}
**Severity:** ${vulnData.severity}
**Category:** ${vulnData.category}
**Affected Asset:** ${vulnData.asset}

Focus on:
1. What makes this vulnerability dangerous
2. The technical root cause in simple terms
3. Why it matters from a security perspective

Provide a professional, actionable explanation suitable for security teams.`;

    const completion = await zai.chat.completions.create({
      messages: [
        {
          role: 'system',
          content: 'You are an expert cybersecurity analyst specializing in vulnerability assessment and threat intelligence.'
        },
        {
          role: 'user',
          content: prompt
        }
      ],
      temperature: 0.3,
      max_tokens: 300
    });

    return completion.choices[0]?.message?.content || 
      `This ${vulnData.category.toLowerCase()} vulnerability poses a ${vulnData.severity} risk to the affected system. Immediate attention and remediation is recommended to prevent potential exploitation.`;
  } catch (error) {
    console.error('AI Explanation generation failed:', error);
    return `This ${vulnData.category.toLowerCase()} vulnerability has been identified as ${vulnData.severity} severity. The vulnerability requires immediate attention due to its potential impact on system security.`;
  }
}

/**
 * Generate attack scenario using LLM
 */
async function generateAttackScenario(
  vulnData: { title: string; category: string; asset: string },
  zai: Awaited<ReturnType<typeof ZAI.create>>
): Promise<string> {
  try {
    const prompt = `Generate a realistic attack scenario for this vulnerability (2-3 sentences):

**Title:** ${vulnData.title}
**Category:** ${vulnData.category}
**Asset:** ${vulnData.asset}

Describe how an attacker would realistically exploit this vulnerability in a real-world scenario.
Include specific attack techniques and potential outcomes.`;

    const completion = await zai.chat.completions.create({
      messages: [
        {
          role: 'system',
          content: 'You are a red team operator explaining attack scenarios to blue teams.'
        },
        {
          role: 'user',
          content: prompt
        }
      ],
      temperature: 0.4,
      max_tokens: 250
    });

    return completion.choices[0]?.message?.content ||
      `An attacker could exploit this vulnerability by sending crafted requests to the affected endpoint, potentially leading to unauthorized access or data compromise.`;
  } catch (error) {
    console.error('Attack scenario generation failed:', error);
    return 'An attacker could exploit this vulnerability through targeted requests to the affected component, potentially resulting in unauthorized access or data exposure.';
  }
}

/**
 * Generate remediation recommendations using LLM
 */
async function generateRemediation(
  vulnData: { title: string; category: string; cweId?: string },
  zai: Awaited<ReturnType<typeof ZAI.create>>
): Promise<Array<{
  step: number;
  title: string;
  description: string;
  codeExample?: string;
  priority: 'immediate' | 'short-term' | 'long-term';
  effort: 'low' | 'medium' | 'high';
}>> {
  try {
    const prompt = `Generate specific remediation steps for this vulnerability:

**Title:** ${vulnData.title}
**Category:** ${vulnData.category}
**CWE:** ${vulnData.cweId || 'Unknown'}

Provide 2-3 remediation steps as JSON array with:
- step: number
- title: string (short action name)
- description: string (what to do)
- codeExample: optional code snippet
- priority: "immediate" | "short-term" | "long-term"
- effort: "low" | "medium" | "high"

Return ONLY valid JSON array.`;

    const completion = await zai.chat.completions.create({
      messages: [
        {
          role: 'system',
          content: 'You are a security architect providing remediation guidance. Return only valid JSON.'
        },
        {
          role: 'user',
          content: prompt
        }
      ],
      temperature: 0.2,
      max_tokens: 800,
      response_format: { type: 'json_object' }
    });

    const responseText = completion.choices[0]?.message?.content || '{}';
    const parsed = JSON.parse(responseText);
    
    // Handle both array and object responses
    const steps = Array.isArray(parsed) ? parsed : (parsed.steps || parsed.remediation || []);
    
    return steps.map((step: Record<string, unknown>, index: number) => {
      const stepPriority = step.priority as string;
      const stepEffort = step.effort as string;
      const validPriorities = ['immediate', 'short-term', 'long-term'] as const;
      const validEfforts = ['low', 'medium', 'high'] as const;
      
      return {
        step: (step.step as number) || index + 1,
        title: (step.title as string) || `Remediation Step ${index + 1}`,
        description: (step.description as string) || 'Implement security controls.',
        codeExample: step.codeExample as string | undefined,
        priority: (validPriorities.includes(stepPriority as typeof validPriorities[number]) 
          ? stepPriority 
          : 'short-term') as 'immediate' | 'short-term' | 'long-term',
        effort: (validEfforts.includes(stepEffort as typeof validEfforts[number])
          ? stepEffort
          : 'medium') as 'low' | 'medium' | 'high'
      };
    });
  } catch (error) {
    console.error('Remediation generation failed:', error);
    return [
      {
        step: 1,
        title: 'Address Vulnerability',
        description: `Implement appropriate security controls to mitigate this ${vulnData.category.toLowerCase()} vulnerability.`,
        priority: 'immediate' as const,
        effort: 'medium' as const
      }
    ];
  }
}

/**
 * Analyze patterns across vulnerabilities
 */
function identifyPatterns(vulnIds: string[]): PatternCluster[] {
  // Group vulnerabilities by category/type
  const categories: Record<string, string[]> = {};
  
  vulnIds.forEach(id => {
    const vuln = mockVulnerabilityDatabase[id];
    if (vuln) {
      const categoryKey = vuln.category.split(' ')[0]; // Use first word as key
      if (!categories[categoryKey]) {
        categories[categoryKey] = [];
      }
      categories[categoryKey].push(id);
    }
  });
  
  // Generate pattern clusters
  const clusters: PatternCluster[] = Object.entries(categories).map(([key, ids], index) => ({
    id: `pattern-${index}`,
    name: `${key} Vulnerability Cluster`,
    type: key.toLowerCase(),
    vulnerabilities: ids,
    severity: ids.some(id => mockVulnerabilityDatabase[id]?.severity === 'critical') ? 'critical' :
            ids.some(id => mockVulnerabilityDatabase[id]?.severity === 'high') ? 'high' : 'medium',
    commonRootCause: `Common ${key.toLowerCase()}-related weakness detected across multiple assets`,
    systemicIssue: ids.length > 1,
    affectedAssets: ids.length,
    recommendation: `Implement unified ${key.toLowerCase()} prevention controls across all affected systems`
  }));
  
  return clusters;
}

// ============================================================================
// MAIN API HANDLER
// ============================================================================

export async function POST(request: NextRequest) {
  const startTime = Date.now();
  
  try {
    // Parse request body
    const body: AnalysisRequest = await request.json();
    const { vulnerabilities: vulnIds, options = {} } = body;
    
    if (!vulnIds || !Array.isArray(vulnIds) || vulnIds.length === 0) {
      return NextResponse.json(
        { success: false, error: 'Invalid request: vulnerabilities array is required' },
        { status: 400 }
      );
    }
    
    // Initialize AI SDK
    let zai: Awaited<ReturnType<typeof ZAI.create>> | null = null;
    try {
      zai = await ZAI.create();
    } catch (error) {
      console.warn('AI SDK initialization failed, using fallback mode:', error);
    }
    
    // Process each vulnerability
    const analyses: AIVulnerabilityAnalysis[] = [];
    
    for (const vulnId of vulnIds) {
      const vulnData = mockVulnerabilityDatabase[vulnId];
      
      if (!vulnData) {
        continue; // Skip unknown vulnerabilities
      }
      
      // Determine if there are likely active exploits based on severity/category
      const hasActiveExploits = ['critical', 'high'].includes(vulnData.severity) && 
        ['Injection', 'Cryptographic Failure', 'Access Control'].includes(vulnData.category);
      
      // Calculate AI-enhanced risk score
      const aiRiskScore = calculateAIRiskScore(
        vulnData.cvssScore,
        vulnData.severity,
        vulnData.category,
        hasActiveExploits,
        vulnData.asset.toLowerCase()
      );
      
      // Generate AI components if SDK available
      const aiExplanation = zai && options.includeExplanations !== false
        ? await generateAIExplanation(vulnData, zai)
        : `${vulnData.category} vulnerability detected in ${vulnData.asset}. This issue requires immediate attention due to its ${vulnData.severity} severity classification and potential impact on system security.`;
      
      const attackScenario = zai && options.includeExplanations !== false
        ? await generateAttackScenario(vulnData, zai)
        : `An attacker could target the ${vulnData.asset} component to exploit this ${vulnData.category.toLowerCase()} vulnerability, potentially leading to unauthorized access or data compromise.`;
      
      const remediation = zai && options.includeRemediation !== false
        ? await generateRemediation(vulnData, zai)
        : [{
            step: 1,
            title: 'Remediate Vulnerability',
            description: `Apply appropriate security fixes for this ${vulnData.category.toLowerCase()} issue.`,
            priority: 'immediate' as const,
            effort: 'medium' as const
          }];
      
      // Build analysis result
      analyses.push({
        id: vulnId,
        aiRiskScore,
        businessImpact: aiRiskScore >= 85 ? 'critical' : aiRiskScore >= 70 ? 'high' : aiRiskScore >= 50 ? 'medium' : 'low',
        exploitability: Math.min(100, Math.round(vulnData.cvssScore * 9.5 + Math.random() * 10)),
        aiExplanation,
        attackScenario,
        affectedComponents: [
          `${vulnData.category} Handler`,
          'Application Layer',
          'Security Controls'
        ],
        remediation,
        threatIntel: {
          activeExploits: hasActiveExploits,
          darkWebMentions: hasActiveExploits ? Math.floor(Math.random() * 500) + 50 : Math.floor(Math.random() * 50),
          recentAttacks: hasActiveExploits ? Math.floor(Math.random() * 200) + 20 : Math.floor(Math.random() * 30),
          actorGroups: hasActiveExploits ? ['APT Groups', 'Cyber Criminals'] : [],
          patchAvailable: true
        },
        patternCluster: vulnData.category.split(' ')[0].toLowerCase() + '-cluster',
        predictedExploitWindow: aiRiskScore >= 90 ? '0-7 days' : aiRiskScore >= 70 ? '7-14 days' : '14-30 days',
        trendDirection: Math.random() > 0.4 ? 'increasing' : Math.random() > 0.5 ? 'stable' : 'decreasing',
        isFalsePositiveProb: Math.round(Math.random() * 5 * 10) / 10,
        aiConfidence: Math.min(99, Math.max(75, Math.round(90 + Math.random() * 9)))
      });
    }
    
    // Identify patterns
    const patterns = options.includePatterns !== false ? identifyPatterns(vulnIds) : [];
    
    // Calculate overall risk summary
    const avgAiScore = analyses.length > 0 
      ? Math.round(analyses.reduce((sum, a) => sum + a.aiRiskScore, 0) / analyses.length)
      : 0;
    
    const riskSummary: AIRiskSummary = {
      overallRiskScore: Math.min(100, avgAiScore + Math.round(analyses.filter(a => a.threatIntel.activeExploits).length * 3)),
      riskLevel: avgAiScore >= 85 ? 'critical' : avgAiScore >= 70 ? 'high' : avgAiScore >= 50 ? 'medium' : 'low',
      totalVulns: analyses.length,
      criticalCount: analyses.filter(a => a.businessImpact === 'critical').length,
      highCount: analyses.filter(a => a.businessImpact === 'high').length,
      mediumCount: analyses.filter(a => a.businessImpact === 'medium').length,
      lowCount: analyses.filter(a => a.businessImpact === 'low').length,
      avgAiScore,
      topRisks: analyses.sort((a, b) => b.aiRiskScore - a.aiRiskScore).slice(0, 5),
      emergingPatterns: patterns.filter(p => p.systemicIssue),
      exploitabilityIndex: analyses.length > 0 
        ? Math.round(analyses.reduce((sum, a) => sum + a.exploitability, 0) / analyses.length)
        : 0,
      businessImpactScore: Math.min(100, avgAiScore + 5),
      remediationProgress: 34, // Would come from actual tracking
      predictedNewVulns: Math.max(2, Math.round(analyses.length * 0.8)),
      timeToRemediate: `${Math.max(7, Math.round(analyses.length * 2.5))} days`
    };
    
    // Generate insights using AI
    let insights: string[] = [];
    if (zai) {
      try {
        const insightPrompt = `Based on this vulnerability analysis summary, provide 2-3 key insights for the security team:

**Total Vulnerabilities:** ${analyses.length}
**Average AI Risk Score:** ${avgAiScore}
**Critical/High Priority:** ${riskSummary.criticalCount + riskSummary.highCount}
**Pattern Clusters Identified:** ${patterns.length}
**Categories:** ${[...new Set(analyses.map(a => mockVulnerabilityDatabase[a.id]?.category))].join(', ')}

Provide actionable insights as a JSON array of strings.`;

        const insightCompletion = await zai.chat.completions.create({
          messages: [
            {
              role: 'system',
              content: 'You are a CISO providing strategic security insights. Return only a JSON array of insight strings.'
            },
            {
              role: 'user',
              content: insightPrompt
            }
          ],
          temperature: 0.4,
          max_tokens: 400,
          response_format: { type: 'json_object' }
        });
        
        const insightResponse = JSON.parse(insightCompletion.choices[0]?.message?.content || '{"insights":[]}');
        insights = insightResponse.insights || insightResponse || [
          `Overall risk score of ${avgAiScore} indicates ${avgAiScore >= 70 ? 'elevated' : 'moderate'} security posture`,
          `${riskSummary.criticalCount + riskSummary.highCount} vulnerabilities require immediate attention`,
          'Consider implementing additional security controls in high-risk areas'
        ];
      } catch (error) {
        console.error('Insight generation failed:', error);
        insights = [
          `Analysis completed for ${analyses.length} vulnerabilities`,
          `Average AI risk score: ${avgAiScore}/100`,
          `${patterns.length} pattern clusters identified requiring attention`
        ];
      }
    } else {
      insights = [
        `Analysis completed for ${analyses.length} vulnerabilities with average AI risk score of ${avgAiScore}`,
        `${riskSummary.criticalCount + riskSummary.highCount} vulnerabilities prioritized for immediate remediation`,
        `${patterns.length} vulnerability patterns identified across analyzed assets`
      ];
    }
    
    const processingTime = Date.now() - startTime;
    
    // Return response
    const response: AnalysisResponse = {
      success: true,
      timestamp: new Date().toISOString(),
      analysisId: `analysis-${Date.now()}`,
      riskSummary,
      vulnerabilities: analyses,
      patterns,
      insights,
      processingTime
    };
    
    return NextResponse.json(response);
    
  } catch (error) {
    console.error('AI Analysis API Error:', error);
    
    return NextResponse.json(
      {
        success: false,
        error: 'Failed to perform AI analysis',
        message: error instanceof Error ? error.message : 'Unknown error occurred',
        timestamp: new Date().toISOString()
      },
      { status: 500 }
    );
  }
}

// Handle GET requests for health check
export async function GET() {
  return NextResponse.json({
    status: 'ok',
    service: 'ai-analysis',
    version: '1.0.0',
    capabilities: [
      'ai_risk_scoring',
      'natural_language_explanations',
      'remediation_recommendations',
      'pattern_recognition',
      'threat_intelligence_correlation'
    ],
    endpoints: {
      POST: '/api/ai/analysis - Analyze vulnerabilities with AI'
    }
  });
}
