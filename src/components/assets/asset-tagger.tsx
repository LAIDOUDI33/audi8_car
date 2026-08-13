'use client';

/**
 * Asset Tagger Component - Phase 1 Feature
 * 
 * Provides asset tagging and grouping capabilities:
 * - Create/manage color-coded tags
 * - Apply tags to assets
 * - Filter assets by tags
 * - Bulk tag operations
 */

import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from '@/components/ui/dialog';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Tag,
  Plus,
  Trash2,
  Edit2,
  Check,
  X,
  Palette,
  FolderOpen,
  Filter,
  Search,
  Loader2,
} from 'lucide-react';

// Types
interface TagItem {
  id: string;
  name: string;
  color: string;
  description: string | null;
  category: string | null;
  assetCount?: number;
}

interface AssetTagRelation {
  id: string;
  assetId: string;
  tagId: string;
}

// Predefined colors
const TAG_COLORS = [
  '#3B82F6', // Blue
  '#EF4444', // Red
  '#10B981', // Green
  '#F59E0B', // Amber
  '#8B5CF6', // Purple
  '#EC4899', // Pink
  '#06B6D4', // Cyan
  '#F97316', // Orange
  '#84CC16', // Lime
  '#6366F1', // Indigo
];

const DEFAULT_CATEGORIES = [
  'Environment',
  'Priority',
  'Team',
  'Custom',
];

export function AssetTagger() {
  const [tags, setTags] = useState<TagItem[]>([]);
  const [loading, setLoading] = useState(true);
  
  // Dialog states
  const [createDialogOpen, setCreateDialogOpen] = useState(false);
  const [editingTag, setEditingTag] = useState<TagItem | null>(null);
  
  // Form state
  const [formName, setFormName] = useState('');
  const [formColor, setFormColor] = useState(TAG_COLORS[0]);
  const [formCategory, setFormCategory] = useState('');
  const [formDescription, setFormDescription] = useState('');

  // Fetch tags
  const fetchTags = useCallback(async () => {
    try {
      setLoading(true);
      const response = await fetch('/api/tags');
      if (response.ok) {
        const data = await response.json();
        setTags(data.tags || []);
      }
    } catch (error) {
      console.error('Failed to fetch tags:', error);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchTags();
  }, [fetchTags]);

  // Reset form
  const resetForm = () => {
    setFormName('');
    setFormColor(TAG_COLORS[0]);
    setFormCategory('');
    setFormDescription('');
    setEditingTag(null);
  };

  // Create tag
  const handleCreateTag = async () => {
    if (!formName.trim()) return;

    try {
      const response = await fetch('/api/tags', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: formName.trim(),
          color: formColor,
          category: formCategory || null,
          description: formDescription || null,
        }),
      });

      if (response.ok) {
        resetForm();
        setCreateDialogOpen(false);
        fetchTags();
      }
    } catch (error) {
      console.error('Failed to create tag:', error);
    }
  };

  // Update tag
  const handleUpdateTag = async () => {
    if (!editingTag || !formName.trim()) return;

    try {
      const response = await fetch(`/api/tags/${editingTag.id}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: formName.trim(),
          color: formColor,
          category: formCategory || null,
          description: formDescription || null,
        }),
      });

      if (response.ok) {
        resetForm();
        setEditingTag(null);
        fetchTags();
      }
    } catch (error) {
      console.error('Failed to update tag:', error);
    }
  };

  // Delete tag
  const handleDeleteTag = async (tagId: string) => {
    if (!confirm('Delete this tag? It will be removed from all assets.')) return;

    try {
      const response = await fetch(`/api/tags/${tagId}`, {
        method: 'DELETE',
      });

      if (response.ok) {
        fetchTags();
      }
    } catch (error) {
      console.error('Failed to delete tag:', error);
    }
  };

  // Start editing
  const startEdit = (tag: TagItem) => {
    setEditingTag(tag);
    setFormName(tag.name);
    setFormColor(tag.color);
    setFormCategory(tag.category || '');
    setFormDescription(tag.description || '');
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h3 className="text-lg font-semibold flex items-center gap-2">
            <Tag className="h-5 w-5 text-primary" />
            Asset Tags
          </h3>
          <p className="text-sm text-muted-foreground mt-1">
            Organize assets with color-coded tags for easy filtering
          </p>
        </div>

        <Dialog open={createDialogOpen || !!editingTag} onOpenChange={(open) => {
          if (!open) {
            resetForm();
            setCreateDialogOpen(false);
          }
        }}>
          <DialogTrigger asChild onClick={() => setCreateDialogOpen(true)}>
            <Button size="sm">
              <Plus className="h-4 w-4 mr-1" />
              New Tag
            </Button>
          </DialogTrigger>
          
          <DialogContent className="max-w-md">
            <DialogHeader>
              <DialogTitle>{editingTag ? 'Edit Tag' : 'Create New Tag'}</DialogTitle>
              <DialogDescription>
                {editingTag ? 'Update tag properties' : 'Add a new tag for organizing your assets'}
              </DialogDescription>
            </DialogHeader>
            
            <div className="space-y-4 py-4">
              {/* Name */}
              <div className="space-y-2">
                <Label htmlFor="tagName">Tag Name *</Label>
                <Input
                  id="tagName"
                  placeholder="e.g., Production, Critical, DMZ"
                  value={formName}
                  onChange={(e) => setFormName(e.target.value)}
                />
              </div>

              {/* Color */}
              <div className="space-y-2">
                <Label>Color</Label>
                <div className="flex flex-wrap gap-2">
                  {TAG_COLORS.map((color) => (
                    <button
                      key={color}
                      onClick={() => setFormColor(color)}
                      className={`h-8 w-8 rounded-full transition-all ${
                        formColor === color ? 'ring-2 ring-offset-2 ring-primary scale-110' : 'hover:scale-105'
                      }`}
                      style={{ backgroundColor: color }}
                    />
                  ))}
                </div>
              </div>

              {/* Category */}
              <div className="space-y-2">
                <Label>Category (optional)</Label>
                <Select value={formCategory} onValueChange={setFormCategory}>
                  <SelectTrigger>
                    <SelectValue placeholder="Select category..." />
                  </SelectTrigger>
                  <SelectContent>
                    {DEFAULT_CATEGORIES.map((cat) => (
                      <SelectItem key={cat} value={cat}>{cat}</SelectItem>
                    ))}
                    <SelectItem value="custom">Custom...</SelectItem>
                  </SelectContent>
                </Select>
              </div>

              {/* Description */}
              <div className="space-y-2">
                <Label htmlFor="tagDesc">Description (optional)</Label>
                <Input
                  id="tagDesc"
                  placeholder="What is this tag used for?"
                  value={formDescription}
                  onChange={(e) => setFormDescription(e.target.value)}
                />
              </div>

              {/* Preview */}
              {formName && (
                <div className="flex items-center gap-2 p-3 rounded-lg bg-secondary">
                  <span>Preview:</span>
                  <Badge 
                    style={{ 
                      backgroundColor: formColor, 
                      color: 'white',
                    }}
                  >
                    {formName || 'Tag Name'}
                  </Badge>
                </div>
              )}
            </div>
            
            <DialogFooter>
              <Button variant="outline" onClick={() => {
                resetForm();
                setCreateDialogOpen(false);
              }}>
                Cancel
              </Button>
              <Button 
                onClick={editingTag ? handleUpdateTag : handleCreateTag}
                disabled={!formName.trim()}
              >
                {editingTag ? 'Update' : 'Create'} Tag
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      </div>

      {/* Tags List */}
      {loading ? (
        <Card>
          <CardContent className="flex items-center justify-center py-12">
            <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" />
          </CardContent>
        </Card>
      ) : tags.length === 0 ? (
        <Card>
          <CardContent className="flex flex-col items-center justify-center py-12 text-center">
            <Tag className="h-12 w-12 text-muted-foreground mb-4" />
            <h3 className="text-lg font-medium mb-2">No Tags Yet</h3>
            <p className="text-sm text-muted-foreground mb-4 max-w-md">
              Create tags to organize and filter your assets. Tags help you quickly identify 
              production systems, critical infrastructure, or team ownership.
            </p>
            <Button onClick={() => setCreateDialogOpen(true)}>
              <Plus className="h-4 w-4 mr-1" />
              Create Your First Tag
            </Button>
          </CardContent>
        </Card>
      ) : (
        <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
          {tags.map((tag) => (
            <Card key={tag.id} className="transition-all hover:shadow-md">
              <CardContent className="p-4">
                <div className="flex items-start justify-between">
                  <div className="flex items-center gap-3">
                    <div 
                      className="h-10 w-10 rounded-lg flex items-center justify-center"
                      style={{ backgroundColor: `${formColor}20` }}
                    >
                      <Palette 
                        className="h-5 w-5" 
                        style={{ color: tag.color }} 
                      />
                    </div>
                    
                    <div>
                      <Badge 
                        variant="outline" 
                        className="font-medium border-current"
                        style={{ 
                          color: tag.color,
                          borderColor: `${tag.color}40`,
                        }}
                      >
                        {tag.name}
                      </Badge>
                      
                      {tag.category && (
                        <p className="text-xs text-muted-foreground mt-1">
                          {tag.category}
                        </p>
                      )}
                    </div>
                  </div>
                  
                  <div className="flex items-center gap-1">
                    <Button
                      size="icon"
                      variant="ghost"
                      className="h-8 w-8"
                      onClick={() => startEdit(tag)}
                    >
                      <Edit2 className="h-4 w-4" />
                    </Button>
                    <Button
                      size="icon"
                      variant="ghost"
                      className="h-8 w-8 text-destructive hover:text-destructive"
                      onClick={() => handleDeleteTag(tag.id)}
                    >
                      <Trash2 className="h-4 w-4" />
                    </Button>
                  </div>
                </div>
                
                {tag.description && (
                  <p className="text-sm text-muted-foreground mt-3 line-clamp-2">
                    {tag.description}
                  </p>
                )}

                {tag.assetCount !== undefined && tag.assetCount > 0 && (
                  <div className="flex items-center gap-1 mt-3 text-xs text-muted-foreground">
                    <FolderOpen className="h-3 w-3" />
                    {tag.assetCount} asset{tag.assetCount !== 1 ? 's' : ''}
                  </div>
                )}
              </CardContent>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}

export default AssetTagger;
