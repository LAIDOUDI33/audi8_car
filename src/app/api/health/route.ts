/**
 * Health Check API - Production Monitoring Endpoint
 * GET /api/health
 */

import { NextResponse } from 'next/server';
import { db } from '@/lib/db';
import { TOOL_REGISTRY } from '@/lib/tool-registry';

export async function GET() {
  const startTime = Date.now();
  
  try {
    // Database connectivity check
    let dbStatus = 'connected';
    let dbRecordCount = 0;
    
    try {
      dbRecordCount = await db.asset.count();
    } catch (error) {
      dbStatus = 'error';
    }

    // Service health checks (quick sample)
    const serviceChecks = await Promise.allSettled(
      Object.entries(TOOL_REGISTRY).slice(0, 5).map(async ([name, config]) => {
        try {
          const controller = new AbortController();
          const timeout = setTimeout(() => controller.abort(), 500);
          
          const response = await fetch(`http://localhost:${config.port}/health`, {
            signal: controller.signal,
          });
          
          clearTimeout(timeout);
          return { name, status: response.ok ? 'online' : 'error' };
        } catch {
          return { name, status: 'offline' };
        }
      })
    );

    const services = serviceChecks
      .map(result => (result.status === 'fulfilled' ? result.value : null))
      .filter((s): s is NonNullable<typeof s> => s !== null);

    const onlineServices = services.filter(s => s.status === 'online').length;
    const totalServicesChecked = services.length;

    // System info
    const uptime = process.uptime();
    const memoryUsage = process.memoryUsage();
    
    const responseTime = Date.now() - startTime;

    return NextResponse.json({
      status: 'healthy',
      timestamp: new Date().toISOString(),
      version: '1.0.0',
      platform: 'SECURITI Enterprise Security Audit Platform',
      
      responseTime: `${responseTime}ms`,
      
      database: {
        status: dbStatus,
        recordCount: dbRecordCount,
      },
      
      services: {
        checked: totalServicesChecked,
        online: onlineServices,
        total: Object.keys(TOOL_REGISTRY).length,
        details: services,
      },
      
      system: {
        uptime: `${Math.floor(uptime / 60)}m ${Math.floor(uptime % 60)}s`,
        memory: {
          rss: `${Math.round(memoryUsage.rss / 1024 / 1024)}MB`,
          heapUsed: `${Math.round(memoryUsage.heapUsed / 1024 / 1024)}MB`,
          heapTotal: `${Math.round(memoryUsage.heapTotal / 1024 / 1024)}MB`,
        },
        nodeVersion: process.version,
        platform: process.platform,
      },
      
      endpoints: {
        dashboard: '/api/dashboard',
        tools: '/api/tools',
        scans: '/api/scans',
        assets: '/api/assets',
        vulnerabilities: '/api/vulnerabilities',
        reports: '/api/reports',
        health: '/api/health',
      },
    }, {
      headers: {
        'Cache-Control': 'no-store, must-revalidate',
      },
    });
  } catch (error) {
    return NextResponse.json({
      status: 'unhealthy',
      timestamp: new Date().toISOString(),
      error: error instanceof Error ? error.message : 'Unknown error',
    }, { 
      status: 503,
    });
  }
}
