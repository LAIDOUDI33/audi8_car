/**
 * CI/CD Status Badge API
 * 
 * Generates Shields.io-style badges for CI/CD integration status:
 * - GET /api/cicd/badge/:id - Get status badge SVG
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';

// ============================================================================
// GET /api/cicd/badge/:id - Generate status badge
// ============================================================================

export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  try {
    const { id } = await params;
    
    // Find the integration
    const integration = await db.cicdIntegration.findUnique({
      where: { id },
      include: {
        runs: {
          orderBy: { startedAt: 'desc' },
          take: 1,
        },
      },
    });

    if (!integration) {
      // Return unknown badge
      return new NextResponse(generateBadgeSVG('security', 'unknown', '#9f9f9f'), {
        headers: {
          'Content-Type': 'image/svg+xml',
          'Cache-Control': 'no-cache',
        },
      });
    }

    if (!integration.badgeEnabled) {
      return new NextResponse(generateBadgeSVG('security', 'disabled', '#9f9f9f'), {
        headers: {
          'Content-Type': 'image/svg+xml',
          'Cache-Control': 'no-cache',
        },
      });
    }

    // Determine status and color
    const lastRun = integration.runs[0];
    let status: string;
    let color: string;

    if (!lastRun) {
      status = 'no runs';
      color = '#9f9f9f'; // gray
    } else if (lastRun.status === 'running') {
      status = 'running';
      color = '#007ec6'; // blue
    } else if (lastRun.status === 'completed') {
      // Check if it passed based on threshold
      const resultSummary = lastRun.resultSummary ? JSON.parse(lastRun.resultSummary) : null;
      
      if (resultSummary?.passed !== undefined) {
        status = resultSummary.passed ? 'passing' : 'failing';
        color = resultSummary.passed ? '#44cc11' : '#e05d44';
      } else {
        status = 'passing';
        color = '#44cc11'; // green
      }
    } else if (lastRun.status === 'failed') {
      status = 'error';
      color = '#e05d44'; // red
    } else {
      status = lastRun.status;
      color = '#9f9f9f'; // gray
    }

    const svg = generateBadgeSVG('security scan', status, color);

    return new NextResponse(svg, {
      headers: {
        'Content-Type': 'image/svg+xml',
        'Cache-Control': 'public, max-age=60', // Cache for 1 minute
      },
    });
  } catch (error) {
    console.error('Error generating badge:', error);
    
    // Return error badge
    return new NextResponse(generateBadgeSVG('security', 'error', '#e05d44'), {
      headers: {
        'Content-Type': 'image/svg+xml',
        'Cache-Control': 'no-cache',
      },
    });
  }
}

// ============================================================================
// Badge Generation Helper
// ============================================================================

function generateBadgeSVG(label: string, value: string, color: string): string {
  // Calculate text widths (approximate)
  const labelWidth = label.length * 6 + 14;
  const valueWidth = value.length * 6 + 14;
  const totalWidth = labelWidth + valueWidth;

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${totalWidth}" height="20" role="img" aria-label="${label}: ${value}">
  <linearGradient id="s" x2="0" y2="100%">
    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>
    <stop offset="1" stop-opacity=".1"/>
  </linearGradient>
  <clipPath id="r">
    <rect width="${totalWidth}" height="20" rx="4" fill="#fff"/>
  </clipPath>
  <g clip-path="url(#r)">
    <rect width="${labelWidth}" height="20" fill="#555"/>
    <rect x="${labelWidth}" width="${valueWidth}" height="20" fill="${color}"/>
    <rect width="${totalWidth}" height="20" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,sans-serif" font-size="11">
    <text x="${labelWidth / 2 + 1}" y="15" fill="#010101" fill-opacity=".3">${label}</text>
    <text x="${labelWidth / 2}" y="14">${label}</text>
    <text x="${labelWidth + valueWidth / 2 + 1}" y="15" fill="#010101" fill-opacity=".3">${value}</text>
    <text x="${labelWidth + valueWidth / 2}" y="14">${value}</text>
  </g>
</svg>`;
}
