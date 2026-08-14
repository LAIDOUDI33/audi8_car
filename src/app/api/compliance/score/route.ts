/**
 * Compliance Score API
 * 
 * GET /api/compliance/score - Get current compliance scores
 * POST /api/compliance/score - Recalculate scores from evidence
 * GET /api/compliance/score/export?format=pdf|csv - Export report
 */

import { NextRequest, NextResponse } from 'next/server';
import { frameworksRegistry } from '../frameworks/route';

// ============================================================================
// Types
// ============================================================================

interface ControlStatus {
  controlId: string;
  status: 'compliant' | 'partial' | 'non-compliant' | 'not-assessed';
  score: number;
  evidenceCount: number;
  lastAssessed?: string;
  notes?: string;
}

interface FrameworkScore {
  frameworkId: string;
  overallScore: number;
  weightedScore: number;
  compliantControls: number;
  partialControls: number;
  nonCompliantControls: number;
  notAssessedControls: number;
  totalControls: number;
  controlScores: ControlStatus[];
  lastCalculated: string;
  trend?: {
    previousScore: number;
    change: number;
    direction: 'up' | 'down' | 'stable';
  };
}

interface OverallHealthScore {
  overallScore: number;
  frameworkCount: number;
  averageWeightedScore: number;
  highestScore: { frameworkId: string; score: number };
  lowestScore: { frameworkId: string; score: number };
  calculatedAt: string;
}

// ============================================================================
// Mock Status Data (In production, this would come from database)
// ============================================================================

const mockControlStatuses: Record<string, ControlStatus[]> = {
  'pci-dss': [
    { controlId: 'pci-1', status: 'compliant', score: 95, evidenceCount: 3, lastAssessed: '2024-12-15' },
    { controlId: 'pci-2', status: 'compliant', score: 100, evidenceCount: 2, lastAssessed: '2024-11-20' },
    { controlId: 'pci-3', status: 'partial', score: 70, evidenceCount: 1, lastAssessed: '2024-10-05' },
    { controlId: 'pci-4', status: 'compliant', score: 98, evidenceCount: 4, lastAssessed: '2024-12-01' },
    { controlId: 'pci-5', status: 'compliant', score: 90, evidenceCount: 3, lastAssessed: '2024-12-10' },
    { controlId: 'pci-6', status: 'partial', score: 65, evidenceCount: 1, lastAssessed: '2024-09-15' },
    { controlId: 'pci-7', status: 'compliant', score: 88, evidenceCount: 3, lastAssessed: '2024-11-30' },
    { controlId: 'pci-8', status: 'compliant', score: 95, evidenceCount: 2, lastAssessed: '2024-12-05' },
    { controlId: 'pci-9', status: 'compliant', score: 92, evidenceCount: 2, lastAssessed: '2024-10-20' },
    { controlId: 'pci-10', status: 'partial', score: 72, evidenceCount: 2, lastAssessed: '2024-11-10' },
    { controlId: 'pci-11', status: 'compliant', score: 85, evidenceCount: 4, lastAssessed: '2024-12-18' },
    { controlId: 'pci-12', status: 'compliant', score: 90, evidenceCount: 3, lastAssessed: '2024-11-25' },
  ],
  'soc2': [
    { controlId: 'soc2-cc6', status: 'compliant', score: 88, evidenceCount: 4, lastAssessed: '2024-12-10' },
    { controlId: 'soc2-cc7', status: 'compliant', score: 82, evidenceCount: 3, lastAssessed: '2024-12-08' },
    { controlId: 'soc2-cc8', status: 'partial', score: 68, evidenceCount: 2, lastAssessed: '2024-10-22' },
    { controlId: 'soc2-a1', status: 'compliant', score: 90, evidenceCount: 3, lastAssessed: '2024-11-15' },
    { controlId: 'soc2-c1', status: 'compliant', score: 85, evidenceCount: 2, lastAssessed: '2024-11-28' },
    { controlId: 'soc2-c2', status: 'compliant', score: 78, evidenceCount: 3, lastAssessed: '2024-12-02' },
  ],
  'hipaa': [
    { controlId: 'hipaa-164.308', status: 'compliant', score: 85, evidenceCount: 4, lastAssessed: '2024-11-20' },
    { controlId: 'hipaa-164.308b', status: 'compliant', score: 90, evidenceCount: 3, lastAssessed: '2024-12-01' },
    { controlId: 'hipaa-164.310', status: 'compliant', score: 88, evidenceCount: 2, lastAssessed: '2024-10-15' },
    { controlId: 'hipaa-164.312a', status: 'partial', score: 72, evidenceCount: 2, lastAssessed: '2024-09-30' },
    { controlId: 'hipaa-164.312c', status: 'compliant', score: 95, evidenceCount: 3, lastAssessed: '2024-12-12' },
    { controlId: 'hipaa-164.312d', status: 'partial', score: 68, evidenceCount: 1, lastAssessed: '2024-10-25' },
  ],
  'iso27001': [
    { controlId: 'iso-5', status: 'compliant', score: 90, evidenceCount: 3, lastAssessed: '2024-11-15' },
    { controlId: 'iso-6', status: 'compliant', score: 88, evidenceCount: 2, lastAssessed: '2024-11-28' },
    { controlId: 'iso-7', status: 'compliant', score: 82, evidenceCount: 2, lastAssessed: '2024-10-10' },
    { controlId: 'iso-8', status: 'compliant', score: 78, evidenceCount: 3, lastAssessed: '2024-12-05' },
    { controlId: 'iso-8-8', status: 'partial', score: 65, evidenceCount: 1, lastAssessed: '2024-09-20' },
    { controlId: 'iso-9', status: 'compliant', score: 85, evidenceCount: 4, lastAssessed: '2024-12-08' },
    { controlId: 'iso-9-4', status: 'compliant', score: 92, evidenceCount: 2, lastAssessed: '2024-11-30' },
    { controlId: 'iso-10', status: 'compliant', score: 95, evidenceCount: 3, lastAssessed: '2024-12-14' },
  ],
  'gdpr': [
    { controlId: 'gdpr-5', status: 'compliant', score: 88, evidenceCount: 4, lastAssessed: '2024-11-20' },
    { controlId: 'gdpr-7', status: 'compliant', score: 90, evidenceCount: 3, lastAssessed: '2024-12-01' },
    { controlId: 'gdpr-13', status: 'partial', score: 72, evidenceCount: 2, lastAssessed: '2024-10-15' },
    { controlId: 'gdpr-17', status: 'compliant', score: 80, evidenceCount: 2, lastAssessed: '2024-11-10' },
    { controlId: 'gdpr-25', status: 'partial', score: 62, evidenceCount: 1, lastAssessed: '2024-09-28' },
    { controlId: 'gdpr-32', status: 'compliant', score: 85, evidenceCount: 4, lastAssessed: '2024-12-10' },
    { controlId: 'gdpr-33', status: 'compliant', score: 75, evidenceCount: 2, lastAssessed: '2024-11-05' },
  ],
  'nist-csf': [
    { controlId: 'nist-id-am', status: 'compliant', score: 82, evidenceCount: 3, lastAssessed: '2024-12-05' },
    { controlId: 'nist-id-gv', status: 'compliant', score: 88, evidenceCount: 2, lastAssessed: '2024-11-20' },
    { controlId: 'nist-pr-ac', status: 'compliant', score: 85, evidenceCount: 4, lastAssessed: '2024-12-08' },
    { controlId: 'nist-pr-ds', status: 'compliant', score: 92, evidenceCount: 3, lastAssessed: '2024-12-12' },
    { controlId: 'nist-de-cm', status: 'partial', score: 70, evidenceCount: 2, lastAssessed: '2024-10-30' },
    { controlId: 'nist-de-ae', status: 'partial', score: 65, evidenceCount: 1, lastAssessed: '2024-09-25' },
    { controlId: 'nist-rs-an', status: 'compliant', score: 78, evidenceCount: 2, lastAssessed: '2024-11-15' },
    { controlId: 'nist-rp-im', status: 'compliant', score: 80, evidenceCount: 3, lastAssessed: '2024-11-28' },
  ],
};

// Mock historical scores for trend calculation
const mockHistoricalScores: Record<string, number[]> = {
  'pci-dss': [81, 83, 84, 85, 86, 87],
  'soc2': [78, 80, 81, 82, 83, 83],
  'hipaa': [79, 80, 81, 82, 82, 83],
  'iso27081': [82, 83, 84, 85, 85, 86],
  'gdpr': [75, 76, 77, 78, 78, 79],
  'nist-csf': [76, 77, 78, 79, 79, 80],
};

// ============================================================================
// Score Calculation Engine
// ============================================================================

function calculateFrameworkScore(
  frameworkId: string,
  statuses: ControlStatus[]
): FrameworkScore {
  const framework = frameworksRegistry[frameworkId];
  
  if (!framework) {
    throw new Error(`Framework ${frameworkId} not found`);
  }

  let totalWeightedScore = 0;
  let totalWeight = 0;
  let compliantCount = 0;
  let partialCount = 0;
  let nonCompliantCount = 0;
  let notAssessedCount = 0;

  for (const control of framework.controls) {
    const weight = control.weight || 1;
    const status = statuses.find(s => s.controlId === control.id);
    
    if (!status) {
      notAssessedCount++;
      continue;
    }

    totalWeight += weight;
    totalWeightedScore += (status.score / 100) * weight;

    switch (status.status) {
      case 'compliant':
        compliantCount++;
        break;
      case 'partial':
        partialCount++;
        break;
      case 'non-compliant':
        nonCompliantCount++;
        break;
      case 'not-assessed':
        notAssessedCount++;
        break;
    }
  }

  const overallScore = Math.round((totalWeightedScore / totalWeight) * 100);
  const weightedScore = Math.round(totalWeightedScore);

  // Calculate trend
  const history = mockHistoricalScores[frameworkId] || [];
  const previousScore = history[history.length - 2] || overallScore;
  const change = overallScore - previousScore;
  const direction = change > 2 ? 'up' : change < -2 ? 'down' : 'stable';

  return {
    frameworkId,
    overallScore,
    weightedScore,
    compliantControls: compliantCount,
    partialControls: partialCount,
    nonCompliantControls: nonCompliantCount,
    notAssessedControls: notAssessedCount,
    totalControls: framework.controls.length,
    controlScores: statuses,
    lastCalculated: new Date().toISOString(),
    trend: {
      previousScore,
      change,
      direction,
    },
  };
}

function calculateOverallHealth(scores: FrameworkScore[]): OverallHealthScore {
  if (scores.length === 0) {
    return {
      overallScore: 0,
      frameworkCount: 0,
      averageWeightedScore: 0,
      highestScore: { frameworkId: '', score: 0 },
      lowestScore: { frameworkId: '', score: 0 },
      calculatedAt: new Date().toISOString(),
    };
  }

  const totalScore = scores.reduce((sum, s) => sum + s.overallScore, 0);
  const avgScore = Math.round(totalScore / scores.length);
  
  const sortedByScore = [...scores].sort((a, b) => b.overallScore - a.overallScore);

  return {
    overallScore: avgScore,
    frameworkCount: scores.length,
    averageWeightedScore: Math.round(
      scores.reduce((sum, s) => sum + s.weightedScore, 0) / scores.length
    ),
    highestScore: {
      frameworkId: sortedByScore[0].frameworkId,
      score: sortedByScore[0].overallScore,
    },
    lowestScore: {
      frameworkId: sortedByScore[scores.length - 1].frameworkId,
      score: sortedByScore[scores.length - 1].overallScore,
    },
    calculatedAt: new Date().toISOString(),
  };
}

// ============================================================================
// API Handlers
// ============================================================================

export async function GET(request: NextRequest) {
  const searchParams = request.nextUrl.searchParams;
  const frameworkId = searchParams.get('framework');
  const format = searchParams.get('format');

  try {
    // Handle export requests
    if (format === 'pdf' || format === 'csv') {
      return handleExport(format, frameworkId || 'all');
    }

    // Get scores for specific framework
    if (frameworkId && frameworkId !== 'all') {
      const statuses = mockControlStatuses[frameworkId];
      const framework = frameworksRegistry[frameworkId];

      if (!statuses || !framework) {
        return NextResponse.json(
          { error: `Framework '${frameworkId}' not found or has no score data` },
          { status: 404 }
        );
      }

      const score = calculateFrameworkScore(frameworkId, statuses);

      return NextResponse.json({
        success: true,
        data: score,
      });
    }

    // Get all framework scores + overall health
    const allScores: FrameworkScore[] = [];
    
    for (const fwId of Object.keys(mockControlStatuses)) {
      const statuses = mockControlStatuses[fwId];
      if (statuses) {
        allScores.push(calculateFrameworkScore(fwId, statuses));
      }
    }

    const healthScore = calculateOverallHealth(allScores);

    return NextResponse.json({
      success: true,
      data: {
        overallHealth: healthScore,
        frameworks: allScores.reduce((acc, score) => {
          acc[score.frameworkId] = {
            score: score.overallScore,
            compliant: score.compliantControls,
            partial: score.partialControls,
            nonCompliant: score.nonCompliantControls,
            trend: score.trend,
            lastCalculated: score.lastCalculated,
          };
          return acc;
        }, {} as Record<string, unknown>),
        details: allScores,
      },
    });
    
  } catch (error) {
    console.error('Score API error:', error);
    return NextResponse.json(
      { error: 'Internal server error calculating scores' },
      { status: 500 }
    );
  }
}

export async function POST(request: NextRequest) {
  try {
    const body = await request.json();
    const { action, frameworkId, controlUpdates } = body;

    switch (action) {
      case 'recalculate':
        // Recalculate scores for a specific framework or all
        const targetFramework = frameworkId || 'all';
        
        if (targetFramework === 'all') {
          const allScores: FrameworkScore[] = [];
          
          for (const fwId of Object.keys(mockControlStatuses)) {
            const statuses = mockControlStatuses[fwId];
            if (statuses) {
              allScores.push(calculateFrameworkScore(fwId, statuses));
            }
          }

          const healthScore = calculateOverallHealth(allScores);

          return NextResponse.json({
            success: true,
            message: 'All scores recalculated successfully',
            data: {
              overallHealth: healthScore,
              frameworks: allScores,
              recalculatedAt: new Date().toISOString(),
            },
          });
        } else {
          const statuses = mockControlStatuses[targetFramework];
          
          if (!statuses) {
            return NextResponse.json(
              { error: `Framework '${targetFramework}' not found` },
              { status: 404 }
            );
          }

          const score = calculateFrameworkScore(targetFramework, statuses);

          return NextResponse.json({
            success: true,
            message: `Score recalculated for ${targetFramework}`,
            data: score,
          });
        }

      case 'update':
        // Update individual control scores
        if (!controlUpdates || !Array.isArray(controlUpdates)) {
          return NextResponse.json(
            { error: 'controlUpdates array is required' },
            { status: 400 }
          );
        }

        // In production, this would update the database
        // Here we just validate and return what would be saved
        
        const updatedFramework = frameworkId || controlUpdates[0]?.controlId?.split('-')[0];
        
        return NextResponse.json({
          success: true,
          message: `${controlUpdates.length} control(s) updated`,
          updatedControls: controlUpdates.map(update => ({
            controlId: update.controlId,
            newStatus: update.status,
            newScore: update.score,
            updatedAt: new Date().toISOString(),
          })),
          note: 'This is a demo endpoint. In production, changes would persist to database.',
        });

      default:
        return NextResponse.json(
          { error: `Unknown action: ${action}. Use 'recalculate' or 'update'` },
          { status: 400 }
        );
    }
    
  } catch (error) {
    console.error('Score POST API error:', error);
    return NextResponse.json(
      { error: 'Internal server error' },
      { status: 500 }
    );
  }
}

// ============================================================================
// Export Handler
// ============================================================================

async function handleExport(format: string, frameworkId: string): Promise<NextResponse> {
  const timestamp = new Date().toISOString().split('T')[0];
  
  if (format === 'csv') {
    // Generate CSV export
    const headers = ['Framework', 'Control Code', 'Control Name', 'Status', 'Score (%)', 'Evidence Count', 'Last Assessed'];
    const rows: string[][] = [];

    const targetFrameworks = frameworkId === 'all' 
      ? Object.keys(mockControlStatuses)
      : [frameworkId];

    for (const fwId of targetFrameworks) {
      const framework = frameworksRegistry[fwId];
      const statuses = mockControlStatuses[fwId];
      
      if (!framework || !statuses) continue;

      for (const status of statuses) {
        const control = framework.controls.find(c => c.id === status.controlId);
        rows.push([
          framework.name,
          control?.code || status.controlId,
          control?.name || 'Unknown',
          status.status,
          String(status.score),
          String(status.evidenceCount),
          status.lastAssessed || 'Never',
        ]);
      }
    }

    const csvContent = [headers.join(','), ...rows.map(row => row.join(','))].join('\n');
    
    return new NextResponse(csvContent, {
      headers: {
        'Content-Type': 'text/csv',
        'Content-Disposition': `attachment; filename="compliance-scores-${timestamp}.csv"`,
      },
    });
  }

  // PDF generation placeholder - returns JSON with report structure
  return NextResponse.json({
    success: true,
    format: 'pdf',
    filename: `compliance-report-${timestamp}.pdf`,
    message: 'PDF generation requires a dedicated PDF service. Use the reports API for full PDF generation.',
    data: {
      title: 'Compliance Score Report',
      generatedAt: new Date().toISOString(),
      framework: frameworkId,
      summary: {
        frameworksIncluded: frameworkId === 'all' 
          ? Object.keys(mockControlStatuses).length 
          : 1,
        totalControls: Object.values(mockControlStatuses)
          .filter((_, idx) => frameworkId === 'all' || Object.keys(mockControlStatuses)[idx] === frameworkId)
          .reduce((sum, s) => sum + s.length, 0),
      },
    },
  });
}
