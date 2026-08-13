/**
 * Individual Tag API Route - Phase 1 Feature
 * 
 * Provides operations for individual tags:
 * - GET: Get single tag
 * - PUT: Update tag
 * - DELETE: Delete tag
 */

import { NextRequest, NextResponse } from 'next/server';
import { db } from '@/lib/db';

interface RouteParams {
  params: Promise<{ id: string }>;
}

// GET /api/tags/[id] - Get single tag with assets
export async function GET(request: NextRequest, { params }: RouteParams) {
  try {
    const { id } = await params;
    
    const tag = await db.tag.findUnique({
      where: { id },
      include: {
        assets: {
          include: {
            asset: {
              select: {
                id: true,
                ipAddress: true,
                hostname: true,
                assetType: true,
                status: true,
              },
            },
          },
        },
        _count: {
          select: { assets: true },
        },
      },
    });
    
    if (!tag) {
      return NextResponse.json(
        { success: false, error: 'Tag not found' },
        { status: 404 }
      );
    }
    
    return NextResponse.json({
      success: true,
      tag,
    });
  } catch (error) {
    console.error('Error fetching tag:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to fetch tag' },
      { status: 500 }
    );
  }
}

// PUT /api/tags/[id] - Update tag
export async function PUT(request: NextRequest, { params }: RouteParams) {
  try {
    const { id } = await params;
    const body = await request.json();
    const { name, color, description, category } = body;

    // Check if tag exists
    const existingTag = await db.tag.findUnique({
      where: { id },
    });

    if (!existingTag) {
      return NextResponse.json(
        { success: false, error: 'Tag not found' },
        { status: 404 }
      );
    }

    // Check for duplicate name (if changing name)
    if (name && name.trim() !== existingTag.name) {
      const duplicateTag = await db.tag.findUnique({
        where: { name: name.trim() },
      });

      if (duplicateTag) {
        return NextResponse.json(
          { success: false, error: 'A tag with this name already exists' },
          { status: 409 }
        );
      }
    }

    // Build update data
    const updateData: any = {};
    if (name !== undefined) updateData.name = name.trim();
    if (color !== undefined) updateData.color = color;
    if (description !== undefined) updateData.description = description?.trim() || null;
    if (category !== undefined) updateData.category = category?.trim() || null;

    const tag = await db.tag.update({
      where: { id },
      data: updateData,
    });

    return NextResponse.json({
      success: true,
      tag,
      message: 'Tag updated successfully',
    });
  } catch (error) {
    console.error('Error updating tag:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to update tag' },
      { status: 500 }
    );
  }
}

// DELETE /api/tags/[id] - Delete tag (also removes all asset associations)
export async function DELETE(request: NextRequest, { params }: RouteParams) {
  try {
    const { id } = await params;

    // Check if tag exists
    const existingTag = await db.tag.findUnique({
      where: { id },
    });

    if (!existingTag) {
      return NextResponse.json(
        { success: false, error: 'Tag not found' },
        { status: 404 }
      );
    }

    // Delete will cascade to AssetTag relations due to schema configuration
    await db.tag.delete({
      where: { id },
    });

    return NextResponse.json({
      success: true,
      message: 'Tag deleted successfully',
    });
  } catch (error) {
    console.error('Error deleting tag:', error);
    return NextResponse.json(
      { success: false, error: 'Failed to delete tag' },
      { status: 500 }
    );
  }
}
