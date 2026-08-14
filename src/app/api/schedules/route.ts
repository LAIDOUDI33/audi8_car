/**
 * Schedules API Route - Phase 1 Feature
 * 
 * Provides CRUD operations for scan schedules:
 * - GET: List all schedules
 * - POST: Create new schedule
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';

// GET /api/schedules - List all schedules
export async function GET(request: NextRequest) {
  try {
    const { searchParams } = new URL(request.url);
    const enabled = searchParams.get('enabled');
    
    const where: any = {};
    if (enabled === 'true') {
      where.enabled = true;
    } else if (enabled === 'false') {
      where.enabled = false;
    }
    
    const schedules = await db.schedule.findMany({
      where,
      orderBy: { createdAt: 'desc' },
    });
    
    // Calculate next run time for each schedule (simplified)
    const schedulesWithNextRun = schedules.map(schedule => ({
      ...schedule,
      nextRunAt: calculateNextRun(schedule.cronExpression, schedule.lastRunAt?.toISOString() ?? null),
    }));
    
    return NextResponse.json({
      success: true,
      schedules: schedulesWithNextRun,
      count: schedulesWithNextRun.length,
    });
  } catch (error) {
    console.error('Error fetching schedules:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to fetch schedules' },
      { status: 500 }
    );
  }
}

// POST /api/schedules - Create new schedule
export async function POST(request: NextRequest) {
  try {
    const body = await request.json();
    const { name, description, target, toolId, cronExpression, scheduleType, enabled, config } = body;
    
    // Validation
    if (!name || !target || !toolId || !cronExpression || !scheduleType) {
      return NextResponse.json(
        { success: false, error: 'Missing required fields: name, target, toolId, cronExpression, scheduleType' },
        { status: 400 }
      );
    }
    
    // Validate cron expression (basic validation)
    const cronParts = cronExpression.split(/\s+/);
    if (cronParts.length !== 5) {
      return NextResponse.json(
        { success: false, error: 'Invalid cron expression. Must have 5 parts.' },
        { status: 400 }
      );
    }
    
    // Calculate initial next run time
    const nextRunAt = calculateNextRun(cronExpression, null);
    
    const schedule = await db.schedule.create({
      data: {
        name: name.trim(),
        description: description?.trim() || null,
        target: target.trim(),
        toolId: toolId.trim(),
        cronExpression: cronExpression.trim(),
        scheduleType,
        enabled: enabled !== undefined ? enabled : true,
        config: config ? JSON.stringify(config) : null,
        nextRunAt,
      },
    });
    
    return NextResponse.json({
      success: true,
      schedule,
      message: 'Schedule created successfully',
    }, { status: 201 });
  } catch (error) {
    console.error('Error creating schedule:', error);
    
    // Handle unique constraint violations
    if (error instanceof Error && error.message.includes('Unique')) {
      return NextResponse.json(
        { success: false, error: 'A schedule with this configuration already exists' },
        { status: 409 }
      );
    }
    
    return NextResponse.json(
      { success: false, error: 'Failed to create schedule' },
      { status: 500 }
    );
  }
}

// Helper: Calculate next run time from cron expression
function calculateNextRun(cronExpression: string, lastRunAt: string | null): Date {
  const now = new Date();
  const lastRun = lastRunAt ? new Date(lastRunAt) : now;
  
  const [minute, hour, dayOfMonth, month, dayOfWeek] = cronExpression.split(/\s+/);
  
  const nextRun = new Date(lastRun > now ? lastRun : now);
  
  // Simple implementation - in production, use a proper cron library
  // This handles basic cases
  
  // If hourly
  if (minute === '*' && hour === '*') {
    nextRun.setHours(nextRun.getHours() + 1, parseInt(minute) || 0, 0, 0);
  }
  // If daily at specific time
  else if (dayOfMonth === '*' && month === '*' && dayOfWeek === '*') {
    const targetHour = parseInt(hour) || 0;
    const targetMinute = parseInt(minute) || 0;
    
    nextRun.setHours(targetHour, targetMinute, 0, 0);
    
    // If time has passed today, move to tomorrow
    if (nextRun <= now) {
      nextRun.setDate(nextRun.getDate() + 1);
    }
  }
  // Default: add 1 day
  else {
    nextRun.setDate(nextRun.getDate() + 1);
    nextRun.setHours(parseInt(hour) || 2, parseInt(minute) || 0, 0, 0);
  }
  
  return nextRun;
}
