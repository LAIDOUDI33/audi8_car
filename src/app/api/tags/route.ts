/**
 * Tags API Route - Phase 1 Feature
 * 
 * Provides CRUD operations for asset tags:
 * - GET: List all tags
 * - POST: Create new tag
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';

// GET /api/tags - List all tags
export async function GET() {
  try {
    const tags = await db.tag.findMany({
      include: {
        _count: {
          select: { assets: true },
        },
      },
      orderBy: { name: 'asc' },
    });

    const tagsWithCount = tags.map(tag => ({
      ...tag,
      assetCount: tag._count.assets,
    }));

    return NextResponse.json({
      success: true,
      tags: tagsWithCount,
      count: tagsWithCount.length,
    });
  } catch (error) {
    console.error('Error fetching tags:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to fetch tags' },
      { status: 500 }
    );
  }
}

// POST /api/tags - Create new tag
export async function POST(request: NextRequest) {
  try {
    const body = await request.json();
    const { name, color, description, category } = body;

    // Validation
    if (!name || !name.trim()) {
      return NextResponse.json(
        { success: false, error: 'Tag name is required' },
        { status: 400 }
      );
    }

    // Check for duplicate name
    const existingTag = await db.tag.findUnique({
      where: { name: name.trim() },
    });

    if (existingTag) {
      return NextResponse.json(
        { success: false, error: 'A tag with this name already exists' },
        { status: 409 }
      );
    }

    const tag = await db.tag.create({
      data: {
        name: name.trim(),
        color: color || '#3B82F6',
        description: description?.trim() || null,
        category: category?.trim() || null,
      },
    });

    return NextResponse.json({
      success: true,
      tag,
      message: 'Tag created successfully',
    }, { status: 201 });
  } catch (error) {
    console.error('Error creating tag:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to create tag' },
      { status: 500 }
    );
  }
}
