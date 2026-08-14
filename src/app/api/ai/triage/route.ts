/**
 * AI Vulnerability Triage API Route
 * 
 * POST /api/ai/triage
 * 
 * Uses z-ai-web-dev-sdk for ML-style vulnerability prioritization
 * Provides:
 * - Automated triage and prioritization
 * - Business impact weighting
 * - Exploitability prediction
 * - Priority queue generation
 */

import { NextRequest, NextResponse } from 'next/server';
import ZAI from 'z-ai-web-dev-sdk';

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

interface TriageRequest {
  vulnerabilityIds: string[];
  options?: {
    includeRecommendations?: boolean;
    includePatterns?: boolean;
    businessContext?: {
      industry?: string;
      assetCriticality?: 'low' | 'medium' | 'high' | 'critical';
      complianceRequirements?: string[];
      dataSensitivity?: 'public' | 'internal' | 'confidential' | 'restricted';
    };
    customWeights?: {
      cvssWeight?: number;
      exploitabilityWeight?: number;
      businessImpactWeight?: number;
      threatIntelWeight?: number;
      assetExposureWeight?: number;
    };
  };
}

interface TriageResult {
  id: string;
  priority: number; // 1 = highest priority
  aiPriorityScore: number; // 0-100
  originalSeverity: string;
  adjustedSeverity: string;
  reason: string;
  recommendedAction: string;
  estimatedEffort: 'low' | 'medium' | 'high';
  suggestedAssignee: string;
  deadline: string;
  riskIfDelayed: string;
}

interface PrioritizedVulnerability {
  id: string;
  title: string;
  severity: string;
  cvssScore: number;
  aiRiskScore: number;
  aiPriorityScore: number;
  priority: number;
  businessImpact: string;
  exploitability: number;
  category: string;
  asset: string;
  triage: TriageResult;
}

interface PatternInsight {
  patternName: string;
  affectedCount: number;
  severity: string;
  rootCauseHypothesis: string;
  recommendedFix: string;
  estimatedRemediationTime: string;
}

interface TriageResponse {
  success: boolean;
  timestamp: string;
  triageId: string;
  summary: {
    totalProcessed: number;
    criticalPriority: number;
    highPriority: number;
    mediumPriority: number;
    lowPriority: number;
    averagePriorityScore: number;
    estimatedTotalEffort: string;
    recommendedTimeline: string;
  };
  prioritizedVulns: PrioritizedVulnerability[];
  patterns: PatternInsight[];
  recommendations: string[];
  processingTime: number;
}

// ============================================================================
// VULNERABILITY DATABASE (Extended)
// ============================================================================

const vulnerabilityDatabase: Record<string, {
  title: string;
  severity: string;
  cvssScore: number;
  category: string;
  cveId?: string;
  cweId?: string;
  asset: string;
  assetType: string;
  description: string;
}> = {
  'VULN-001': {
    title: 'SQL Injection in User Authentication Module',
    severity: 'critical',
    cvssScore: 9.8,
    category: 'Injection',
    cveId: 'CVE-2024-12345',
    cweId: 'CWE-89',
    asset: 'api.example.com/auth/login',
    assetType: 'api',
    description: 'SQL injection vulnerability in authentication endpoint'
  },
  'VULN-002': {
    title: 'Stored XSS in Comment System',
    severity: 'high',
    cvssScore: 8.1,
    category: 'Cross-Site Scripting',
    cveId: 'CVE-2024-23456',
    cweId: 'CWE-79',
    asset: 'app.example.com/comments',
    assetType: 'web',
    description: 'Persistent XSS through user comments'
  },
  'VULN-003': {
    title: 'Misconfigured CORS Policy Allowing Origin Bypass',
    severity: 'high',
    cvssScore: 7.5,
    category: 'Misconfiguration',
    cveId: 'CVE-2024-34567',
    cweId: 'CWE-942',
    asset: 'api.example.com',
    assetType: 'api',
    description: 'Overly permissive CORS configuration'
  },
  'VULN-004': {
    title: 'Weak Cryptographic Key Management',
    severity: 'critical',
    cvssScore: 9.1,
    category: 'Cryptographic Failure',
    cveId: 'CVE-2024-45678',
    cweId: 'CWE-320',
    asset: 'vault.example.com',
    assetType: 'database',
    description: 'Weak key derivation and management practices'
  },
  'VULN-005': {
    title: 'Insecure Direct Object Reference (IDOR) in File Download',
    severity: 'high',
    cvssScore: 7.8,
    category: 'Access Control',
    cveId: 'CVE-2024-56789',
    cweId: 'CWE-639',
    asset: 'storage.example.com/files',
    assetType: 'web',
    description: 'Missing authorization check on file downloads'
  },
  'VULN-006': {
    title: 'Information Disclosure via Error Messages',
    severity: 'medium',
    cvssScore: 5.3,
    category: 'Information Disclosure',
    cveId: 'CVE-2024-67890',
    cweId: 'CWE-209',
    asset: 'api.example.com',
    assetType: 'api',
    description: 'Verbose error messages exposing internal details'
  },
  'VULN-007': {
    title: 'Missing Authentication Rate Limiting',
    severity: 'high',
    cvssScore: 7.2,
    category: 'Denial of Service',
    cveId: 'CVE-2024-78901',
    cweId: 'CWE-307',
    asset: 'auth.example.com',
    assetType: 'web',
    description: 'No rate limiting on authentication endpoints'
  },
  'VULN-008': {
    title: 'Deserialization of Untrusted Data',
    severity: 'critical',
    cvssScore: 9.8,
    category: 'Injection',
    cveId: 'CVE-2024-89012',
    cweId: 'CWE-502',
    asset: 'api.example.com/integrations',
    assetType: 'api',
    description: 'Unsafe deserialization in webhook handler'
  },
  'VULN-009': {
    title: 'Hardcoded Encryption Keys in Source Code',
    severity: 'critical',
    cvssScore: 9.3,
    category: 'Cryptographic Failure',
    cveId: 'CVE-2024-90123',
    cweId: 'CWE-798',
    asset: 'github.com/company/backend',
    assetType: 'web',
    description: 'Production keys committed to source control'
  },
  'VULN-010': {
    title: 'Subdomain Takeover Vulnerability',
    severity: 'medium',
    cvssScore: 5.4,
    category: 'Misconfiguration',
    cveId: 'CVE-2024-01234',
    cweId: 'CWE-16',
    asset: 'old-staging.company.com',
    assetType: 'web',
    description: 'Dangling CNAME pointing to decommissioned service'
  }
};

// ============================================================================
// TRIAGE ALGORITHMS
// ============================================================================

/**
 * Calculate AI-priority score using weighted factors
 */
function calculatePriorityScore(
  vulnData: typeof vulnerabilityDatabase[string],
  options: TriageRequest['options']
): { score: number; factors: Record<string, number> } {
  const weights = options?.customWeights || {
    cvssWeight: 0.25,
    exploitabilityWeight: 0.20,
    businessImpactWeight: 0.25,
    threatIntelWeight: 0.15,
    assetExposureWeight: 0.15
  };

  // CVSS Factor (normalized to 0-100)
  const cvssFactor = vulnData.cvssScore * 10;

  // Exploitability Factor (based on category and severity)
  const exploitabilityMap: Record<string, number> = {
    'Injection': 95,
    'Cryptographic Failure': 75,
    'Access Control': 85,
    'Cross-Site Scripting': 90,
    'Misconfiguration': 80,
    'Information Disclosure': 70,
    'Denial of Service': 85
  };
  const exploitabilityFactor = exploitabilityMap[vulnData.category] || 70;

  // Business Impact Factor (based on asset type and context)
  const assetCriticality = options?.businessContext?.assetCriticality || 'high';
  const criticalityMultiplier: Record<string, number> = {
    low: 0.6,
    medium: 0.8,
    high: 1.0,
    critical: 1.3
  };
  
  let businessImpactFactor = 60;
  if (vulnData.asset.includes('auth') || vulnData.asset.includes('login')) {
    businessImpactFactor = 95;
  } else if (vulnData.asset.includes('api') && vulnData.severity === 'critical') {
    businessImpactFactor = 88;
  } else if (vulnData.asset.includes('vault') || vulnData.asset.includes('key')) {
    businessImpactFactor = 92;
  }
  businessImpactFactor *= criticalityMultiplier[assetCriticality];

  // Threat Intelligence Factor (simulated)
  const hasActiveExploits = ['Injection', 'Cryptographic Failure'].includes(vulnData.category) &&
    ['critical', 'high'].includes(vulnData.severity);
  const threatIntelFactor = hasActiveExploits ? 95 : 55;

  // Asset Exposure Factor (based on asset type)
  const exposureMap: Record<string, number> = {
    api: 88,
    web: 75,
    database: 82,
    network: 70,
    cloud: 80,
    container: 72
  };
  const assetExposureFactor = exposureMap[vulnData.assetType] || 70;

  // Calculate weighted score
  const factors = {
    cvss: cvssFactor,
    exploitability: exploitabilityFactor,
    businessImpact: businessImpactFactor,
    threatIntel: threatIntelFactor,
    assetExposure: assetExposureFactor
  };

  const score = Math.round(
    factors.cvss * (weights.cvssWeight ?? 0.25) +
    factors.exploitability * (weights.exploitabilityWeight ?? 0.20) +
    factors.businessImpact * (weights.businessImpactWeight ?? 0.25) +
    factors.threatIntel * (weights.threatIntelWeight ?? 0.15) +
    factors.assetExposure * (weights.assetExposureWeight ?? 0.15)
  );

  return {
    score: Math.min(100, Math.max(0, score)),
    factors
  };
}

/**
 * Determine adjusted severity based on AI analysis
 */
function getAdjustedSeverity(
  originalSeverity: string,
  aiScore: number,
  hasActiveExploits: boolean
): string {
  if (aiScore >= 90) return 'critical';
  if (aiScore >= 75) return 'high';
  if (aiScore >= 50) return 'medium';
  return 'low';
}

/**
 * Generate triage reasoning using LLM
 */
async function generateTriageReasoning(
  vulnData: typeof vulnerabilityDatabase[string],
  scoreFactors: Record<string, number>,
  aiScore: number,
  zai: Awaited<ReturnType<typeof ZAI.create>>
): Promise<{ reason: string; recommendedAction: string }> {
  try {
    const prompt = `As a senior security analyst, provide a brief triage assessment for this vulnerability:

**Vulnerability:** ${vulnData.title}
**Original Severity:** ${vulnData.severity} (CVSS: ${vulnData.cvssScore})
**Category:** ${vulnData.category}
**Asset:** ${vulnData.asset}
**AI Priority Score:** ${aiScore}/100

**Scoring Factors:**
- CVSS Contribution: ${scoreFactors.cvss.toFixed(0)}
- Exploitability: ${scoreFactors.exploitability.toFixed(0)}
- Business Impact: ${scoreFactors.businessImpact.toFixed(0)}
- Threat Intelligence: ${scoreFactors.threatIntel.toFixed(0)}
- Asset Exposure: ${scoreFactors.assetExposure.toFixed(0)}

Provide a JSON object with:
- "reason": Brief explanation of why this priority was assigned (1-2 sentences)
- "recommendedAction": Specific recommended action for the security team`;

    const completion = await zai.chat.completions.create({
      messages: [
        {
          role: 'system',
          content: 'You are an expert vulnerability triage analyst. Return only valid JSON.'
        },
        {
          role: 'user',
          content: prompt
        }
      ],
      temperature: 0.3,
      max_tokens: 300,
      response_format: { type: 'json_object' }
    });

    const result = JSON.parse(completion.choices[0]?.message?.content || '{}');
    return {
      reason: result.reason || `Priority based on combined risk factors including CVSS (${vulnData.cvssScore}), exploitability potential, and business context.`,
      recommendedAction: result.recommendedAction || 'Review and remediate according to organizational patch management policy.'
    };
  } catch (error) {
    console.error('Triage reasoning generation failed:', error);
    return {
      reason: `Priority determined by AI analysis considering CVSS score of ${vulnData.cvssScore}, ${vulnData.category} category, and affected asset criticality.`,
      recommendedAction: 'Address this vulnerability according to its prioritized severity level.'
    };
  }
}

/**
 * Suggest assignee based on vulnerability type
 */
function suggestAssignee(vulnData: typeof vulnerabilityDatabase[string]): string {
  const assigneeMap: Record<string, string> = {
    'Injection': 'Application Security Team',
    'Cross-Site Scripting': 'Frontend Security Team',
    'Misconfiguration': 'DevOps/Infrastructure Team',
    'Cryptographic Failure': 'Security Architecture Team',
    'Access Control': 'Application Security Team',
    'Information Disclosure': 'Development Team',
    'Denial of Service': 'Platform Engineering Team'
  };
  return assigneeMap[vulnData.category] || 'Security Operations';
}

/**
 * Estimate remediation effort
 */
function estimateEffort(
  vulnData: typeof vulnerabilityDatabase[string]
): 'low' | 'medium' | 'high' {
  const effortMap: Record<string, 'low' | 'medium' | 'high'> = {
    'Misconfiguration': 'low',
    'Information Disclosure': 'low',
    'Denial of Service': 'low',
    'Access Control': 'medium',
    'Cross-Site Scripting': 'medium',
    'Injection': 'high',
    'Cryptographic Failure': 'high'
  };
  return effortMap[vulnData.category] || 'medium';
}

/**
 * Calculate deadline based on priority
 */
function calculateDeadline(priority: number, effort: 'low' | 'medium' | 'high'): string {
  const baseDays = priority <= 3 ? 3 : priority <= 7 ? 7 : 14;
  const effortMultiplier = { low: 1, medium: 1.5, high: 2 };
  const days = Math.round(baseDays * effortMultiplier[effort]);
  
  const deadline = new Date();
  deadline.setDate(deadline.getDate() + days);
  return deadline.toISOString().split('T')[0];
}

/**
 * Identify patterns across vulnerabilities
 */
function identifyTriagePatterns(
  vulnIds: string[],
  vulnDataList: Array<{ id: string; data: typeof vulnerabilityDatabase[string] }>
): PatternInsight[] {
  // Group by category
  const categories: Record<string, typeof vulnDataList> = {};
  
  vulnDataList.forEach(({ id, data }) => {
    if (!categories[data.category]) {
      categories[data.category] = [];
    }
    categories[data.category].push({ id, data });
  });
  
  return Object.entries(categories)
    .filter(([, vulns]) => vulns.length > 0)
    .map(([category, vulns]) => ({
      patternName: `${category} Pattern`,
      affectedCount: vulns.length,
      severity: vulns.some(v => v.data.severity === 'critical') ? 'critical' :
              vulns.some(v => v.data.severity === 'high') ? 'high' : 'medium',
      rootCauseHypothesis: `Multiple ${category.toLowerCase()} vulnerabilities suggest systemic weakness in input validation or security controls.`,
      recommendedFix: `Implement unified ${category.toLowerCase()} prevention framework across all affected components.`,
      estimatedRemediationTime: vulns.length > 2 ? '2-4 weeks' : '1-2 weeks'
    }));
}

// ============================================================================
// MAIN API HANDLER
// ============================================================================

export async function POST(request: NextRequest) {
  const startTime = Date.now();
  
  try {
    // Parse request body
    const body: TriageRequest = await request.json();
    const { vulnerabilityIds, options = {} } = body;
    
    if (!vulnerabilityIds || !Array.isArray(vulnerabilityIds) || vulnerabilityIds.length === 0) {
      return NextResponse.json(
        { success: false, error: 'Invalid request: vulnerabilityIds array is required' },
        { status: 400 }
      );
    }
    
    // Initialize AI SDK
    let zai: Awaited<ReturnType<typeof ZAI.create>> | null = null;
    try {
      zai = await ZAI.create();
    } catch (error) {
      console.warn('AI SDK initialization failed, using algorithmic mode:', error);
    }
    
    // Process each vulnerability
    const processedVulns: Array<{
      id: string;
      data: typeof vulnerabilityDatabase[string];
      scoreResult: ReturnType<typeof calculatePriorityScore>;
    }> = [];
    
    for (const vulnId of vulnerabilityIds) {
      const vulnData = vulnerabilityDatabase[vulnId];
      
      if (!vulnData) {
        continue;
      }
      
      const scoreResult = calculatePriorityScore(vulnData, options);
      processedVulns.push({ id: vulnId, data: vulnData, scoreResult });
    }
    
    // Sort by priority score (descending)
    processedVulns.sort((a, b) => b.scoreResult.score - a.scoreResult.score);
    
    // Generate detailed triage results
    const prioritizedVulns: PrioritizedVulnerability[] = [];
    
    for (let i = 0; i < processedVulns.length; i++) {
      const { id, data: vulnData, scoreResult } = processedVulns[i];
      const priority = i + 1;
      const aiScore = scoreResult.score;
      
      // Determine active exploits status
      const hasActiveExploits = ['Injection', 'Cryptographic Failure'].includes(vulnData.category) &&
        ['critical', 'high'].includes(vulnData.severity);
      
      // Generate AI-powered reasoning if available
      let triageReasoning = {
        reason: `Priority ${priority}: Score ${aiScore}/100 based on CVSS ${vulnData.cvssScore}, ${vulnData.category} classification, and asset exposure.`,
        recommendedAction: 'Review and address according to severity-based SLA.'
      };
      
      if (zai && options.includeRecommendations !== false) {
        try {
          triageReasoning = await generateTriageReasoning(vulnData, scoreResult.factors, aiScore, zai);
        } catch (error) {
          console.error('Reasoning generation failed for', id, error);
        }
      }
      
      const effort = estimateEffort(vulnData);
      const adjustedSeverity = getAdjustedSeverity(vulnData.severity, aiScore, hasActiveExploits);
      
      // Build triage result
      const triage: TriageResult = {
        id: id,
        priority,
        aiPriorityScore: aiScore,
        originalSeverity: vulnData.severity,
        adjustedSeverity,
        reason: triageReasoning.reason,
        recommendedAction: triageReasoning.recommendedAction,
        estimatedEffort: effort,
        suggestedAssignee: suggestAssignee(vulnData),
        deadline: calculateDeadline(priority, effort),
        riskIfDelayed: aiScore >= 85 
          ? 'High probability of exploitation within 7 days' 
          : aiScore >= 65 
            ? 'Moderate risk of exploitation within 30 days' 
            : 'Low immediate risk but cumulative exposure increases over time'
      };
      
      prioritizedVulns.push({
        id,
        title: vulnData.title,
        severity: vulnData.severity,
        cvssScore: vulnData.cvssScore,
        aiRiskScore: aiScore,
        aiPriorityScore: aiScore,
        priority,
        businessImpact: aiScore >= 85 ? 'critical' : aiScore >= 70 ? 'high' : aiScore >= 50 ? 'medium' : 'low',
        exploitability: scoreResult.factors.exploitability,
        category: vulnData.category,
        asset: vulnData.asset,
        triage
      });
    }
    
    // Identify patterns
    const patterns = options.includePatterns !== false 
      ? identifyTriagePatterns(vulnerabilityIds, processedVulns)
      : [];
    
    // Generate summary statistics
    const criticalCount = prioritizedVulns.filter(v => v.triage.priority <= 3).length;
    const highCount = prioritizedVulns.filter(v => v.triage.priority > 3 && v.triage.priority <= 7).length;
    const mediumCount = prioritizedVulns.filter(v => v.triage.priority > 7 && v.triage.priority <= 12).length;
    const lowCount = prioritizedVulns.filter(v => v.triage.priority > 12).length;
    
    const avgScore = prioritizedVulns.length > 0
      ? Math.round(prioritizedVulns.reduce((sum, v) => sum + v.aiPriorityScore, 0) / prioritizedVulns.length)
      : 0;
    
    // Estimate total effort
    const totalEffortHours = prioritizedVulns.reduce((sum, v) => {
      const hours = v.triage.estimatedEffort === 'low' ? 4 : v.triage.estimatedEffort === 'medium' ? 16 : 40;
      return sum + hours;
    }, 0);
    
    // Generate recommendations
    let recommendations: string[] = [];
    if (zai) {
      try {
        const recPrompt = `Based on this vulnerability triage summary, provide 3 strategic recommendations:

**Total Vulnerabilities:** ${prioritizedVulns.length}
**Critical Priority (P1-P3):** ${criticalCount}
**High Priority (P4-P7):** ${highCount}
**Average AI Score:** ${avgScore}
**Patterns Identified:** ${patterns.length}

Return as JSON array of recommendation strings.`;

        const recCompletion = await zai.chat.completions.create({
          messages: [
            {
              role: 'system',
              content: 'You are a CISO providing strategic security recommendations. Return only a JSON array of strings.'
            },
            {
              role: 'user',
              content: recPrompt
            }
          ],
          temperature: 0.4,
          max_tokens: 350,
          response_format: { type: 'json_object' }
        });
        
        const recResult = JSON.parse(recCompletion.choices[0]?.message?.content || '{"recommendations":[]}');
        recommendations = Array.isArray(recResult) ? recResult : (recResult.recommendations || []);
      } catch (error) {
        console.error('Recommendation generation failed:', error);
      }
    }
    
    if (recommendations.length === 0) {
      recommendations = [
        `Prioritize the ${criticalCount} critical-priority vulnerabilities for immediate remediation within 72 hours`,
        `${patterns.length > 0 ? `Address identified patterns systematically to prevent similar vulnerabilities` : 'Implement code review checkpoints for high-risk vulnerability categories'}`,
        `Schedule regular re-assessment of medium and low priority items to catch any escalation in risk`
      ];
    }
    
    const processingTime = Date.now() - startTime;
    
    // Build response
    const response: TriageResponse = {
      success: true,
      timestamp: new Date().toISOString(),
      triageId: `triage-${Date.now()}`,
      summary: {
        totalProcessed: prioritizedVulns.length,
        criticalPriority: criticalCount,
        highPriority: highCount,
        mediumPriority: mediumCount,
        lowPriority: lowCount,
        averagePriorityScore: avgScore,
        estimatedTotalEffort: totalEffortHours > 40 
          ? `${Math.round(totalEffortHours / 40)} weeks` 
          : `${totalEffortHours} hours`,
        recommendedTimeline: criticalCount > 0 
          ? 'Immediate action required for P1 items; complete all critical/high within 2 weeks'
          : 'Standard 30-day remediation cycle acceptable'
      },
      prioritizedVulns,
      patterns,
      recommendations,
      processingTime
    };
    
    return NextResponse.json(response);
    
  } catch (error) {
    console.error('AI Triage API Error:', error);
    
    return NextResponse.json(
      {
        success: false,
        error: 'Failed to perform AI triage',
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
    service: 'ai-triage',
    version: '1.0.0',
    capabilities: [
      'automated_prioritization',
      'business_impact_weighting',
      'exploitability_prediction',
      'pattern_recognition',
      'effort_estimation',
      'assignee_suggestion'
    ],
    endpoints: {
      POST: '/api/ai/triage - Auto-triage and prioritize vulnerabilities'
    },
    supportedOptions: {
      includeRecommendations: 'boolean - Include AI-generated remediation recommendations',
      includePatterns: 'boolean - Identify vulnerability clusters and patterns',
      businessContext: 'object - Industry, asset criticality, compliance requirements',
      customWeights: 'object - Custom scoring weight configuration'
    }
  });
}
