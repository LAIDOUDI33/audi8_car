/**
 * Individual Schedule API Route - Phase 1 Feature
 * 
 * Provides operations for individual schedules:
 * - GET: Get single schedule
 * - PUT: Update schedule
 * - DELETE: Delete schedule
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';

interface RouteParams {
  params: Promise<{ id: string }>;
}

// GET /api/schedules/[id] - Get single schedule
export async function GET(request: NextRequest, { params }: RouteParams) {
  try {
    const { id } = await params;
    
    const schedule = await db.schedule.findUnique({
      where: { id },
    });
    
    if (!schedule) {
      return NextResponse.json(
        { success: false, error: 'Schedule not found' },
        { status: 404 }
      );
    }
    
    return NextResponse.json({
      success: true,
      schedule,
    });
  } catch (error) {
    console.error('Error fetching schedule:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to fetch schedule' },
      { status: 500 }
    );
  }
}

// PUT /api/schedules/[id] - Update schedule
export async function PUT(request: NextRequest, { params }: RouteParams) {
  try {
    const { id } = await params;
    const body = await request.json();
    const { name, description, target, toolId, cronExpression, scheduleType, enabled, config } = body;
    
    // Check if schedule exists
    const existingSchedule = await db.schedule.findUnique({
      where: { id },
    });
    
    if (!existingSchedule) {
      return NextResponse.json(
        { success: false, error: 'Schedule not found' },
        { status: 404 }
      );
    }
    
    // Build update data
    const updateData: any = {};
    if (name !== undefined) updateData.name = name.trim();
    if (description !== undefined) updateData.description = description?.trim() || null;
    if (target !== undefined) updateData.target = target.trim();
    if (toolId !== undefined) updateData.toolId = toolId.trim();
    if (cronExpression !== undefined) {
      updateData.cronExpression = cronExpression.trim();
      // Recalculate next run time
      updateData.nextRunAt = calculateNextRun(cronExpression.trim(), existingSchedule.lastRunAt);
    }
    if (scheduleType !== undefined) updateData.scheduleType = scheduleType;
    if (enabled !== undefined) updateData.enabled = enabled;
    if (config !== undefined) updateData.config = JSON.stringify(config);
    
    const schedule = await db.schedule.update({
      where: { id },
      data: updateData,
    });
    
    return NextResponse.json({
      success: true,
      schedule,
      message: 'Schedule updated successfully',
    });
  } catch (error) {
    console.error('Error updating schedule:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to update schedule' },
      { status: 500 }
    );
  }
}

// DELETE /api/schedules/[id] - Delete schedule
export async function DELETE(request: NextRequest, { params }: RouteParams) {
  try {
    const { id } = await params;
    
    // Check if schedule exists
    const existingSchedule = await db.schedule.findUnique({
      where: { id },
    });
    
    if (!existingSchedule) {
      return NextResponse.json(
        { success: false, error: 'Schedule not found' },
        { status: 404 }
      );
    }
    
    await db.schedule.delete({
      where: { id },
    });
    
    return NextResponse.json({
      success: true,
      message: 'Schedule deleted successfully',
    });
  } catch (error) {
    console.error('Error deleting schedule:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to delete schedule' },
      { status: 500 }
    );
  }
}

// Helper: Calculate next run time from cron expression
function calculateNextRun(cronExpression: string, lastRunAt: Date | null): Date {
  const now = new Date();
  const lastRun = lastRunAt || now;
  
  const [minute, hour] = cronExpression.split(/\s+/);
  
  const nextRun = new Date(lastRun > now ? lastRun : now);
  
  // Simple implementation
  if (minute === '*' && hour === '*') {
    nextRun.setHours(nextRun.getHours() + 1, 0, 0, 0);
  } else {
    const targetHour = parseInt(hour) || 2;
    const targetMinute = parseInt(minute) || 0;
    
    nextRun.setHours(targetHour, targetMinute, 0, 0);
    
    if (nextRun <= now) {
      nextRun.setDate(nextRun.getDate() + 1);
    }
  }
  
  return nextRun;
}
