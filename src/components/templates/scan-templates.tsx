'use client';

/**
 * Scan Templates Library Component - Phase 2 Feature 13
 * 
 * Provides comprehensive scan template management:
 * - Template library with 8 built-in templates
 * - Template cards grid with details
 * - Template editor/creator dialog
 * - Template details view (expandable)
 * - Category filtering and search
 * - Duplicate, export, import functionality
 * - One-click "Use Template" to start scan
 */

import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { Label } from '@/components/ui/label';
import { Switch } from '@/components/ui/switch';
import { Checkbox } from '@/components/ui/checkbox';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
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
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from '@/components/ui/collapsible';
import { Separator } from '@/components/ui/separator';
import { ScrollArea } from '@/components/ui/scroll-area';
import {
  Zap,
  Shield,
  Network,
  Code,
  Cloud,
  FileCheck,
  Sword,
  AlertTriangle,
  Plus,
  Edit2,
  Trash2,
  Copy,
  Download,
  Upload,
  Search,
  Filter,
  Clock,
  Layers,
  Play,
  ChevronDown,
  ChevronRight,
  ChevronUp,
  Settings,
  Star,
  Loader2,
  X,
  CheckCircle2,
  Target,
  Timer,
  Gauge,
  Tag,
  FileText,
  ExternalLink,
  MoreVertical,
  GripVertical,
} from 'lucide-react';

// ============================================================================
// Types
// ============================================================================

interface ToolConfig {
  toolId: string;
  name: string;
  enabled: boolean;
  aggressionLevel: 'LOW' | 'MEDIUM' | 'HIGH' | 'AGGRESSIVE';
  timeout: number;
  config?: Record<string, any>;
}

interface ScanTemplate {
  id: string;
  name: string;
  description: string;
  category: string;
  icon?: string;
  isBuiltIn: boolean;
  isActive: boolean;
  tools: ToolConfig[] | string;
  executionOrder?: string[] | string;
  globalSettings?: Record<string, any> | string;
  estimatedDuration?: number;
  severityFocus?: string;
  tags?: string[] | string;
  usageCount: number;
  createdAt: string;
  updatedAt: string;
}

// ============================================================================
// Constants & Configurations
// ============================================================================

const CATEGORY_CONFIG: Record<string, { label: string; color: string; icon: React.ReactNode }> = {
  QUICK: { label: 'Quick', color: 'bg-emerald-500', icon: <Zap className="h-4 w-4" /> },
  OWASP: { label: 'OWASP', color: 'bg-red-500', icon: <Shield className="h-4 w-4" /> },
  COMPREHENSIVE: { label: 'Comprehensive', color: 'bg-blue-500', icon: <Network className="h-4 w-4" /> },
  API: { label: 'API', color: 'bg-purple-500', icon: <Code className="h-4 w-4" /> },
  CLOUD: { label: 'Cloud', color: 'bg-cyan-500', icon: <Cloud className="h-4 w-4" /> },
  COMPLIANCE: { label: 'Compliance', color: 'bg-amber-500', icon: <FileCheck className="h-4 w-4" /> },
  PENTEST: { label: 'Pentest', color: 'bg-rose-500', icon: <Sword className="h-4 w-4" /> },
  CUSTOM: { label: 'Custom', color: 'bg-gray-500', icon: <Star className="h-4 w-4" /> },
};

const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: 'text-red-600 bg-red-50 border-red-200',
  HIGH: 'text-orange-600 bg-orange-50 border-orange-200',
  MEDIUM: 'text-yellow-600 bg-yellow-50 border-yellow-200',
  LOW: 'text-blue-600 bg-blue-50 border-blue-200',
  ALL: 'text-gray-600 bg-gray-50 border-gray-200',
};

const AGGRESSION_LEVELS = [
  { value: 'LOW', label: 'Low', description: 'Minimal impact, stealthy' },
  { value: 'MEDIUM', label: 'Medium', description: 'Balanced approach' },
  { value: 'HIGH', label: 'High', description: 'Thorough testing' },
  { value: 'AGGRESSIVE', label: 'Aggressive', description: 'Maximum coverage' },
];

// Tool categories for grouping in editor
const TOOL_CATEGORIES = [
  {
    name: 'Reconnaissance',
    tools: [
      { id: 'dns-enumerator', name: 'DNS Enumerator' },
      { id: 'subdomain-scanner', name: 'Subdomain Scanner' },
      { id: 'tech-detector', name: 'Technology Detector' },
      { id: 'waf-detector', name: 'WAF Detector' },
      { id: 'host-discovery', name: 'Host Discovery' },
    ],
  },
  {
    name: 'Discovery',
    tools: [
      { id: 'directory-buster', name: 'Directory Buster' },
      { id: 'fuzzer', name: 'Fuzzer' },
      { id: 'port-scanner', name: 'Port Scanner' },
      { id: 'service-fingerprinter', name: 'Service Fingerprinter' },
    ],
  },
  {
    name: 'Vulnerability Scanners',
    tools: [
      { id: 'sqli-scanner', name: 'SQL Injection Scanner' },
      { id: 'xss-scanner', name: 'XSS Scanner' },
      { id: 'ssrf-scanner', name: 'SSRF Scanner' },
      { id: 'cmdi-scanner', name: 'Command Injection Scanner' },
      { id: 'xxe-scanner', name: 'XXE Scanner' },
      { id: 'path-traversal-scanner', name: 'Path Traversal Scanner' },
      { id: 'csrf-scanner', name: 'CSRF Scanner' },
      { id: 'headers-scanner', name: 'Security Headers Scanner' },
      { id: 'auth-scanner', name: 'Authentication Scanner' },
      { id: 'disclosure-scanner', name: 'Info Disclosure Scanner' },
      { id: 'tls-analyzer', name: 'TLS Analyzer' },
    ],
  },
  {
    name: 'Attack Tools',
    tools: [
      { id: 'brute-forcer', name: 'Brute Forcer' },
      { id: 'hash-cracker', name: 'Hash Cracker' },
      { id: 'post-exploit', name: 'Post Exploitation' },
      { id: 'api-scanner', name: 'API Scanner' },
      { id: 'container-scanner', name: 'Container Scanner' },
    ],
  },
  {
    name: 'Cloud & Compliance',
    tools: [
      { id: 'cloud-scanner', name: 'Cloud Scanner' },
      { id: 'compliance-checker', name: 'Compliance Checker' },
    ],
  },
];

// ============================================================================
// Helper Functions
// ============================================================================

function parseTools(tools: ToolConfig[] | string): ToolConfig[] {
  if (Array.isArray(tools)) return tools;
  try {
    return JSON.parse(tools);
  } catch {
    return [];
  }
}

function parseStringArray(data: string[] | string | undefined): string[] {
  if (!data) return [];
  if (Array.isArray(data)) return data;
  try {
    return JSON.parse(data);
  } catch {
    return [];
  }
}

function getIconComponent(iconName?: string): React.ReactNode {
  const icons: Record<string, React.ReactNode> = {
    Zap: <Zap className="h-5 w-5" />,
    Shield: <Shield className="h-5 w-5" />,
    Network: <Network className="h-5 w-5" />,
    Code: <Code className="h-5 w-5" />,
    Cloud: <Cloud className="h-5 w-5" />,
    FileCheck: <FileCheck className="h-5 w-5" />,
    Sword: <Sword className="h-5 w-5" />,
    AlertTriangle: <AlertTriangle className="h-5 w-5" />,
    Star: <Star className="h-5 w-5" />,
  };
  return icons[iconName || ''] || <FileText className="h-5 w-5" />;
}

function formatDuration(minutes?: number): string {
  if (!minutes) return 'N/A';
  if (minutes < 60) return `${minutes} min`;
  const hours = Math.floor(minutes / 60);
  const mins = minutes % 60;
  return mins > 0 ? `${hours}h ${mins}m` : `${hours}h`;
}

// ============================================================================
// Main Component
// ============================================================================

export function ScanTemplates() {
  // State
  const [templates, setTemplates] = useState<ScanTemplate[]>([]);
  const [loading, setLoading] = useState(true);
  const [searchQuery, setSearchQuery] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('all');
  const [expandedTemplate, setExpandedTemplate] = useState<string | null>(null);

  // Dialog states
  const [createDialogOpen, setCreateDialogOpen] = useState(false);
  const [editingTemplate, setEditingTemplate] = useState<ScanTemplate | null>(null);
  const [executeDialogOpen, setExecuteDialogOpen] = useState(false);
  const [selectedTemplate, setSelectedTemplate] = useState<ScanTemplate | null>(null);
  
  // Form state for create/edit
  const [formName, setFormName] = useState('');
  const [formDescription, setFormDescription] = useState('');
  const [formCategory, setFormCategory] = useState('CUSTOM');
  const [formIcon, setFormIcon] = useState('Star');
  const [formEstimatedDuration, setFormEstimatedDuration] = useState('');
  const [formSeverityFocus, setFormSeverityFocus] = useState('ALL');
  const [formTags, setFormTags] = useState('');
  const [formTools, setFormTools] = useState<ToolConfig[]>([]);
  
  // Execute form state
  const [executeTargets, setExecuteTargets] = useState('');
  const [executeScanName, setExecuteScanName] = useState('');

  // Fetch templates
  useEffect(() => {
    fetchTemplates();
  }, []);

  const fetchTemplates = async () => {
    try {
      setLoading(true);
      const response = await fetch('/api/scan-templates');
      const result = await response.json();
      if (result.success) {
        setTemplates(result.data);
      }
    } catch (error) {
      console.error('Error fetching templates:', error);
    } finally {
      setLoading(false);
    }
  };

  // Reset form
  const resetForm = () => {
    setFormName('');
    setFormDescription('');
    setFormCategory('CUSTOM');
    setFormIcon('Star');
    setFormEstimatedDuration('');
    setFormSeverityFocus('ALL');
    setFormTags('');
    setFormTools([]);
    setEditingTemplate(null);
  };

  // Initialize tools for new template
  const initializeDefaultTools = (): ToolConfig[] => {
    return TOOL_CATEGORIES.flatMap(cat =>
      cat.tools.map(tool => ({
        toolId: tool.id,
        name: tool.name,
        enabled: false,
        aggressionLevel: 'MEDIUM' as const,
        timeout: 300,
      }))
    );
  };

  // Open create dialog with default tools
  const openCreateDialog = () => {
    resetForm();
    setFormTools(initializeDefaultTools());
    setCreateDialogOpen(true);
  };

  // Start editing template
  const startEdit = (template: ScanTemplate) => {
    setEditingTemplate(template);
    setFormName(template.name);
    setFormDescription(template.description || '');
    setFormCategory(template.category);
    setFormIcon(template.icon || 'Star');
    setFormEstimatedDuration(template.estimatedDuration?.toString() || '');
    setFormSeverityFocus(template.severityFocus || 'ALL');
    setFormTags(parseStringArray(template.tags).join(', '));
    setFormTools(parseTools(template.tools));
    setCreateDialogOpen(true);
  };

  // Toggle tool in form
  const toggleTool = (toolId: string) => {
    setFormTools(prev => prev.map(t =>
      t.toolId === toolId ? { ...t, enabled: !t.enabled } : t
    ));
  };

  // Update tool aggression level
  const updateToolAggression = (toolId: string, level: string) => {
    setFormTools(prev => prev.map(t =>
      t.toolId === toolId ? { ...t, aggressionLevel: level as ToolConfig['aggressionLevel'] } : t
    ));
  };

  // Create template
  const handleCreateTemplate = async () => {
    if (!formName.trim()) return;

    const enabledTools = formTools.filter(t => t.enabled);
    if (enabledTools.length === 0) {
      alert('Please select at least one tool');
      return;
    }

    try {
      const response = await fetch('/api/scan-templates', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: formName.trim(),
          description: formDescription.trim() || undefined,
          category: formCategory,
          icon: formIcon,
          tools: enabledTools,
          executionOrder: enabledTools.map(t => t.toolId),
          estimatedDuration: formEstimatedDuration ? parseInt(formEstimatedDuration) : undefined,
          severityFocus: formSeverityFocus,
          tags: formTags.split(',').map(t => t.trim()).filter(Boolean),
        }),
      });

      const result = await response.json();
      if (result.success) {
        resetForm();
        setCreateDialogOpen(false);
        fetchTemplates();
      } else {
        alert(result.error || 'Failed to create template');
      }
    } catch (error) {
      console.error('Error creating template:', error);
      alert('Failed to create template');
    }
  };

  // Update template
  const handleUpdateTemplate = async () => {
    if (!editingTemplate || !formName.trim()) return;

    const enabledTools = formTools.filter(t => t.enabled);
    if (enabledTools.length === 0) {
      alert('Please select at least one tool');
      return;
    }

    try {
      const response = await fetch(`/api/scan-templates/${editingTemplate.id}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: formName.trim(),
          description: formDescription.trim() || undefined,
          category: formCategory,
          icon: formIcon,
          tools: enabledTools,
          executionOrder: enabledTools.map(t => t.toolId),
          estimatedDuration: formEstimatedDuration ? parseInt(formEstimatedDuration) : undefined,
          severityFocus: formSeverityFocus,
          tags: formTags.split(',').map(t => t.trim()).filter(Boolean),
        }),
      });

      const result = await response.json();
      if (result.success) {
        resetForm();
        setCreateDialogOpen(false);
        fetchTemplates();
      } else {
        alert(result.error || 'Failed to update template');
      }
    } catch (error) {
      console.error('Error updating template:', error);
      alert('Failed to update template');
    }
  };

  // Delete template
  const handleDeleteTemplate = async (id: string) => {
    if (!confirm('Are you sure you want to delete this template?')) return;

    try {
      const response = await fetch(`/api/scan-templates/${id}`, {
        method: 'DELETE',
      });
      
      const result = await response.json();
      if (result.success) {
        fetchTemplates();
      } else {
        alert(result.error || 'Failed to delete template');
      }
    } catch (error) {
      console.error('Error deleting template:', error);
      alert('Failed to delete template');
    }
  };

  // Duplicate template
  const handleDuplicate = async (template: ScanTemplate) => {
    try {
      const response = await fetch(`/api/scan-templates/${template.id}/duplicate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });
      
      const result = await response.json();
      if (result.success) {
        fetchTemplates();
      } else {
        alert(result.error || 'Failed to duplicate template');
      }
    } catch (error) {
      console.error('Error duplicating template:', error);
      alert('Failed to duplicate template');
    }
  };

  // Open execute dialog
  const openExecuteDialog = (template: ScanTemplate) => {
    setSelectedTemplate(template);
    setExecuteTargets('');
    setExecuteScanName(`${template.name} - ${new Date().toLocaleDateString()}`);
    setExecuteDialogOpen(true);
  };

  // Execute template
  const handleExecuteTemplate = async () => {
    if (!selectedTemplate || !executeTargets.trim()) return;

    const targets = executeTargets.split('\n').map(t => t.trim()).filter(Boolean);
    
    try {
      const response = await fetch(`/api/scan-templates/${selectedTemplate.id}/execute`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          targets,
          scanName: executeScanName || undefined,
        }),
      });
      
      const result = await response.json();
      if (result.success) {
        setExecuteDialogOpen(false);
        setSelectedTemplate(null);
        alert(`Scan "${result.data.name}" created successfully!`);
        fetchTemplates(); // Refresh to update usage count
      } else {
        alert(result.error || 'Failed to execute template');
      }
    } catch (error) {
      console.error('Error executing template:', error);
      alert('Failed to execute template');
    }
  };

  // Export template
  const handleExportTemplate = (template: ScanTemplate) => {
    const exportData = {
      ...template,
      exportedAt: new Date().toISOString(),
    };
    const blob = new Blob([JSON.stringify(exportData, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `template-${template.name.replace(/\s+/g, '-').toLowerCase()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  // Filter templates
  const filteredTemplates = templates.filter(t => {
    const matchesSearch = !searchQuery ||
      t.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
      t.description.toLowerCase().includes(searchQuery.toLowerCase());
    
    const matchesCategory = categoryFilter === 'all' || t.category === categoryFilter;
    
    return matchesSearch && matchesCategory;
  });

  // Stats
  const totalTemplates = templates.length;
  const builtinCount = templates.filter(t => t.isBuiltIn).length;
  const customCount = templates.filter(t => !t.isBuiltIn).length;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between flex-wrap gap-4">
        <div>
          <h3 className="text-lg font-semibold flex items-center gap-2">
            <Layers className="h-5 w-5 text-primary" />
            Scan Templates Library
          </h3>
          <p className="text-sm text-muted-foreground mt-1">
            Pre-configured scan profiles for quick security assessments
          </p>
        </div>

        {/* Stats badges */}
        <div className="flex items-center gap-3">
          <Badge variant="outline">{totalTemplates} Total</Badge>
          <Badge variant="outline" className="text-blue-600">{builtinCount} Built-in</Badge>
          {customCount > 0 && (
            <Badge variant="outline" className="text-purple-600">{customCount} Custom</Badge>
          )}
        </div>
      </div>

      {/* Filters */}
      <Card>
        <CardContent className="p-4">
          <div className="flex flex-wrap items-center gap-4">
            {/* Search */}
            <div className="relative flex-1 min-w-[200px] max-w-[320px]">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
              <Input
                placeholder="Search templates..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="pl-9"
              />
            </div>

            {/* Category Filter */}
            <Select value={categoryFilter} onValueChange={setCategoryFilter}>
              <SelectTrigger className="w-[170px]">
                <Filter className="h-4 w-4 mr-2" />
                <SelectValue placeholder="Category" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Categories</SelectItem>
                {Object.entries(CATEGORY_CONFIG).map(([key, config]) => (
                  <SelectItem key={key} value={key}>{config.label}</SelectItem>
                ))}
              </SelectContent>
            </Select>

            {/* Create Button */}
            <Button onClick={openCreateDialog}>
              <Plus className="h-4 w-4 mr-1" />
              New Template
            </Button>
          </div>
        </CardContent>
      </Card>

      {/* Templates Grid */}
      {loading ? (
        <Card>
          <CardContent className="flex items-center justify-center py-16">
            <Loader2 className="h-8 w-8 animate-spin text-primary" />
          </CardContent>
        </Card>
      ) : filteredTemplates.length === 0 ? (
        <Card>
          <CardContent className="flex flex-col items-center justify-center py-16 text-center">
            <Layers className="h-12 w-12 text-muted-foreground mb-4" />
            <h3 className="text-lg font-medium mb-2">No Templates Found</h3>
            <p className="text-sm text-muted-foreground mb-4">
              {searchQuery || categoryFilter !== 'all'
                ? 'Try adjusting your filters.'
                : 'Get started by creating a custom scan template.'}
            </p>
            {!searchQuery && categoryFilter === 'all' && (
              <Button onClick={openCreateDialog}>
                <Plus className="h-4 w-4 mr-1" />
                Create Template
              </Button>
            )}
          </CardContent>
        </Card>
      ) : (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {filteredTemplates.map((template) => {
            const tools = parseTools(template.tools);
            const tags = parseStringArray(template.tags);
            const categoryConfig = CATEGORY_CONFIG[template.category] || CATEGORY_CONFIG.CUSTOM;
            const isExpanded = expandedTemplate === template.id;

            return (
              <Card 
                key={template.id} 
                className={`transition-all hover:shadow-lg ${!template.isActive ? 'opacity-60' : ''}`}
              >
                <CardHeader className="pb-3">
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-start gap-3 flex-1 min-w-0">
                      <div className={`p-2 rounded-lg ${categoryConfig.color} bg-opacity-10 text-white`}>
                        {getIconComponent(template.icon)}
                      </div>
                      <div className="flex-1 min-w-0">
                        <div className="flex items-center gap-2 mb-1">
                          <CardTitle className="text-base truncate">{template.name}</CardTitle>
                          {template.isBuiltIn && (
                            <Badge variant="secondary" className="text-xs px-1.5 py-0">
                              Built-in
                            </Badge>
                          )}
                        </div>
                        <CardDescription className="line-clamp-2 text-xs">
                          {template.description}
                        </CardDescription>
                      </div>
                    </div>

                    {/* Actions Menu */}
                    <DropdownMenu>
                      <DropdownMenuTrigger asChild>
                        <Button variant="ghost" size="icon" className="h-8 w-8">
                          <MoreVertical className="h-4 w-4" />
                        </Button>
                      </DropdownMenuTrigger>
                      <DropdownMenuContent align="end">
                        <DropdownMenuItem onClick={() => openExecuteDialog(template)}>
                          <Play className="h-4 w-4 mr-2" />
                          Use Template
                        </DropdownMenuItem>
                        {!template.isBuiltIn && (
                          <>
                            <DropdownMenuItem onClick={() => startEdit(template)}>
                              <Edit2 className="h-4 w-4 mr-2" />
                              Edit
                            </DropdownMenuItem>
                            <DropdownMenuItem onClick={() => handleDuplicate(template)}>
                              <Copy className="h-4 w-4 mr-2" />
                              Duplicate
                            </DropdownMenuItem>
                            <DropdownMenuSeparator />
                            <DropdownMenuItem onClick={() => handleExportTemplate(template)}>
                              <Download className="h-4 w-4 mr-2" />
                              Export
                            </DropdownMenuItem>
                            <DropdownMenuSeparator />
                            <DropdownMenuItem 
                              onClick={() => handleDeleteTemplate(template.id)}
                              className="text-destructive focus:text-destructive"
                            >
                              <Trash2 className="h-4 w-4 mr-2" />
                              Delete
                            </DropdownMenuItem>
                          </>
                        )}
                        {template.isBuiltIn && (
                          <>
                            <DropdownMenuSeparator />
                            <DropdownMenuItem onClick={() => handleDuplicate(template)}>
                              <Copy className="h-4 w-4 mr-2" />
                              Duplicate to Customize
                            </DropdownMenuItem>
                            <DropdownMenuItem onClick={() => handleExportTemplate(template)}>
                              <Download className="h-4 w-4 mr-2" />
                              Export
                            </DropdownMenuItem>
                          </>
                        )}
                      </DropdownMenuContent>
                    </DropdownMenu>
                  </div>
                </CardHeader>

                <CardContent className="space-y-3">
                  {/* Badges Row */}
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge variant="outline" className="text-xs">
                      {categoryConfig.icon}
                      <span className="ml-1">{categoryConfig.label}</span>
                    </Badge>
                    
                    <Badge variant="outline" className="text-xs">
                      <Target className="h-3 w-3 mr-1" />
                      {tools.filter(t => t.enabled).length} tools
                    </Badge>

                    {template.estimatedDuration && (
                      <Badge variant="outline" className="text-xs">
                        <Clock className="h-3 w-3 mr-1" />
                        {formatDuration(template.estimatedDuration)}
                      </Badge>
                    )}

                    {template.severityFocus && (
                      <Badge 
                        variant="outline" 
                        className={`text-xs ${SEVERITY_COLORS[template.severityFocus] || ''}`}
                      >
                        <Gauge className="h-3 w-3 mr-1" />
                        {template.severityFocus}
                      </Badge>
                    )}

                    {template.usageCount > 0 && (
                      <Badge variant="secondary" className="text-xs">
                        <Play className="h-3 w-3 mr-1" />
                        {template.usageCount} uses
                      </Badge>
                    )}
                  </div>

                  {/* Tags */}
                  {tags.length > 0 && (
                    <div className="flex flex-wrap gap-1">
                      {tags.slice(0, 3).map((tag, i) => (
                        <Badge key={i} variant="secondary" className="text-xs px-1.5 py-0">
                          <Tag className="h-3 w-3 mr-1" />
                          {tag}
                        </Badge>
                      ))}
                      {tags.length > 3 && (
                        <Badge variant="secondary" className="text-xs px-1.5 py-0">
                          +{tags.length - 3}
                        </Badge>
                      )}
                    </div>
                  )}

                  {/* Action Buttons */}
                  <div className="flex items-center gap-2 pt-2">
                    <Button 
                      size="sm" 
                      className="flex-1"
                      onClick={() => openExecuteDialog(template)}
                    >
                      <Play className="h-4 w-4 mr-1" />
                      Use Template
                    </Button>
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => setExpandedTemplate(isExpanded ? null : template.id)}
                    >
                      {isExpanded ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
                    </Button>
                  </div>

                  {/* Expanded Details */}
                  {isExpanded && (
                    <div className="mt-3 pt-3 border-t">
                      <ScrollArea className="max-h-[280px]">
                        <div className="space-y-3 pr-3">
                          {/* Selected Tools List */}
                          <div>
                            <h5 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground mb-2 flex items-center gap-1">
                              <Settings className="h-3 w-3" />
                              Selected Tools ({tools.filter(t => t.enabled).length})
                            </h5>
                            <div className="space-y-1.5">
                              {tools.filter(t => t.enabled).map((tool, i) => (
                                <div key={tool.toolId} className="flex items-center justify-between p-2 bg-muted/50 rounded-md text-xs">
                                  <div className="flex items-center gap-2">
                                    <span className="text-muted-foreground font-mono">{i + 1}.</span>
                                    <span>{tool.name}</span>
                                  </div>
                                  <div className="flex items-center gap-2">
                                    <Badge variant="outline" className="text-[10px] px-1 py-0">
                                      {tool.aggressionLevel}
                                    </Badge>
                                    <span className="text-muted-foreground">{tool.timeout}s</span>
                                  </div>
                                </div>
                              ))}
                            </div>
                          </div>

                          {/* Execution Order */}
                          {template.executionOrder && (
                            <div>
                              <h5 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground mb-2 flex items-center gap-1">
                                <GripVertical className="h-3 w-3" />
                                Execution Order
                              </h5>
                              <div className="flex flex-wrap gap-1">
                                {parseStringArray(template.executionOrder).map((toolId, i) => {
                                  const tool = tools.find(t => t.toolId === toolId);
                                  return (
                                    <Badge key={toolId} variant="outline" className="text-xs">
                                      {i + 1}. {tool?.name || toolId}
                                    </Badge>
                                  );
                                })}
                              </div>
                            </div>
                          )}

                          {/* Configuration Summary */}
                          <div>
                            <h5 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground mb-2 flex items-center gap-1">
                              <FileText className="h-3 w-3" />
                              Configuration Summary
                            </h5>
                            <div className="grid grid-cols-2 gap-2 text-xs">
                              <div className="p-2 bg-muted/30 rounded">
                                <span className="text-muted-foreground">Est. Duration:</span>
                                <span className="ml-1 font-medium">{formatDuration(template.estimatedDuration)}</span>
                              </div>
                              <div className="p-2 bg-muted/30 rounded">
                                <span className="text-muted-foreground">Severity Focus:</span>
                                <span className="ml-1 font-medium">{template.severityFocus || 'All'}</span>
                              </div>
                              <div className="p-2 bg-muted/30 rounded">
                                <span className="text-muted-foreground">Total Tools:</span>
                                <span className="ml-1 font-medium">{tools.length}</span>
                              </div>
                              <div className="p-2 bg-muted/30 rounded">
                                <span className="text-muted-foreground">Enabled:</span>
                                <span className="ml-1 font-medium">{tools.filter(t => t.enabled).length}</span>
                              </div>
                            </div>
                          </div>

                          {/* Related Frameworks (for compliance/pentest) */}
                          {(template.category === 'COMPLIANCE' || template.category === 'PENTEST') && (
                            <div>
                              <h5 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground mb-2 flex items-center gap-1">
                                <Shield className="h-3 w-3" />
                                Related Frameworks
                              </h5>
                              <div className="flex flex-wrap gap-1">
                                {template.category === 'COMPLIANCE' ? (
                                  ['PCI-DSS', 'SOC2', 'HIPAA', 'ISO-27001', 'GDPR'].map(fw => (
                                    <Badge key={fw} variant="secondary" className="text-xs">{fw}</Badge>
                                  ))
                                ) : (
                                  ['MITRE ATT&CK', 'OWASP', 'NIST'].map(fw => (
                                    <Badge key={fw} variant="secondary" className="text-xs">{fw}</Badge>
                                  ))
                                )}
                              </div>
                            </div>
                          )}
                        </div>
                      </ScrollArea>
                    </div>
                  )}
                </CardContent>
              </Card>
            );
          })}
        </div>
      )}

      {/* Create/Edit Template Dialog */}
      <Dialog open={createDialogOpen || !!editingTemplate} onOpenChange={(open) => {
        if (!open) { resetForm(); setCreateDialogOpen(false); }
      }}>
        <DialogContent className="max-w-4xl max-h-[90vh] overflow-hidden flex flex-col">
          <DialogHeader>
            <DialogTitle>
              {editingTemplate ? 'Edit Template' : 'Create Custom Template'}
            </DialogTitle>
            <DialogDescription>
              {editingTemplate
                ? 'Modify your custom scan template configuration'
                : 'Define a new pre-configured scan profile'
              }
            </DialogDescription>
          </DialogHeader>

          <div className="flex-1 overflow-y-auto space-y-6 py-4">
            {/* Basic Info */}
            <div className="space-y-4">
              <h4 className="text-sm font-medium flex items-center gap-2">
                <FileText className="h-4 w-4" />
                Basic Information
              </h4>
              
              <div className="grid grid-cols-2 gap-4">
                <div className="space-y-2">
                  <Label htmlFor="tplName">Template Name *</Label>
                  <Input
                    id="tplName"
                    placeholder="e.g., My Custom Web Scan"
                    value={formName}
                    onChange={(e) => setFormName(e.target.value)}
                  />
                </div>
                <div className="space-y-2">
                  <Label>Category</Label>
                  <Select value={formCategory} onValueChange={setFormCategory}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {Object.entries(CATEGORY_CONFIG).map(([key, config]) => (
                        <SelectItem key={key} value={key}>{config.label}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              </div>

              <div className="space-y-2">
                <Label htmlFor="tplDesc">Description</Label>
                <Textarea
                  id="tplDesc"
                  placeholder="Describe what this template scans..."
                  value={formDescription}
                  onChange={(e) => setFormDescription(e.target.value)}
                  rows={2}
                />
              </div>

              <div className="grid grid-cols-3 gap-4">
                <div className="space-y-2">
                  <Label>Icon</Label>
                  <Select value={formIcon} onValueChange={setFormIcon}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="Zap">⚡ Quick</SelectItem>
                      <SelectItem value="Shield">🛡️ Security</SelectItem>
                      <SelectItem value="Network">🌐 Network</SelectItem>
                      <SelectItem value="Code">💻 Code</SelectItem>
                      <SelectItem value="Cloud">☁️ Cloud</SelectItem>
                      <SelectItem value="FileCheck">📋 Compliance</SelectItem>
                      <SelectItem value="Sword">⚔️ Pentest</SelectItem>
                      <SelectItem value="AlertTriangle">⚠️ Critical</SelectItem>
                      <SelectItem value="Star">⭐ Custom</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-2">
                  <Label>Est. Duration (min)</Label>
                  <Input
                    type="number"
                    placeholder="e.g., 30"
                    value={formEstimatedDuration}
                    onChange={(e) => setFormEstimatedDuration(e.target.value)}
                  />
                </div>
                <div className="space-y-2">
                  <Label>Severity Focus</Label>
                  <Select value={formSeverityFocus} onValueChange={setFormSeverityFocus}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="CRITICAL">🔴 Critical Only</SelectItem>
                      <SelectItem value="HIGH">🟠 High+</SelectItem>
                      <SelectItem value="MEDIUM">🟡 Medium+</SelectItem>
                      <SelectItem value="LOW">🔵 Low+</SelectItem>
                      <SelectItem value="ALL">⚪ All Severities</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>

              <div className="space-y-2">
                <Label>Tags (comma-separated)</Label>
                <Input
                  placeholder="e.g., web, quick, initial"
                  value={formTags}
                  onChange={(e) => setFormTags(e.target.value)}
                />
              </div>
            </div>

            <Separator />

            {/* Tool Selection */}
            <div className="space-y-4">
              <h4 className="text-sm font-medium flex items-center gap-2">
                <Settings className="h-4 w-4" />
                Tool Configuration
                <Badge variant="outline" className="text-xs ml-auto">
                  {formTools.filter(t => t.enabled).length} selected
                </Badge>
              </h4>

              <div className="space-y-4">
                {TOOL_CATEGORIES.map(category => (
                  <div key={category.name}>
                    <h5 className="text-xs font-medium uppercase tracking-wide text-muted-foreground mb-2">
                      {category.name}
                    </h5>
                    <div className="space-y-2">
                      {category.tools.map(tool => {
                        const formTool = formTools.find(t => t.toolId === tool.id);
                        const isEnabled = formTool?.enabled || false;
                        
                        return (
                          <div 
                            key={tool.id} 
                            className={`flex items-center gap-3 p-3 rounded-lg border transition-colors ${
                              isEnabled ? 'border-primary/30 bg-primary/5' : 'border-border'
                            }`}
                          >
                            <Checkbox
                              checked={isEnabled}
                              onCheckedChange={() => toggleTool(tool.id)}
                            />
                            
                            <div className="flex-1 min-w-0">
                              <span className="text-sm font-medium">{tool.name}</span>
                              <span className="text-xs text-muted-foreground ml-2 font-mono">
                                {tool.id}
                              </span>
                            </div>

                            {isEnabled && (
                              <>
                                <Select
                                  value={formTool?.aggressionLevel || 'MEDIUM'}
                                  onValueChange={(val) => updateToolAggression(tool.id, val)}
                                >
                                  <SelectTrigger className="w-[120px] h-8 text-xs">
                                    <SelectValue />
                                  </SelectTrigger>
                                  <SelectContent>
                                    {AGGRESSION_LEVELS.map(level => (
                                      <SelectItem key={level.value} value={level.value} className="text-xs">
                                        {level.label}
                                      </SelectItem>
                                    ))}
                                  </SelectContent>
                                </Select>

                                <Input
                                  type="number"
                                  className="w-[80px] h-8 text-xs"
                                  placeholder="Timeout"
                                  value={formTool?.timeout || 300}
                                  onChange={(e) => {
                                    const val = parseInt(e.target.value) || 300;
                                    setFormTools(prev => prev.map(t =>
                                      t.toolId === tool.id ? { ...t, timeout: val } : t
                                    ));
                                  }}
                                />
                              </>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>

          <DialogFooter className="gap-2 pt-4 border-t">
            <Button variant="outline" onClick={() => { resetForm(); setCreateDialogOpen(false); }}>
              Cancel
            </Button>
            <Button 
              onClick={editingTemplate ? handleUpdateTemplate : handleCreateTemplate}
              disabled={!formName.trim() || formTools.filter(t => t.enabled).length === 0}
            >
              {editingTemplate ? 'Update Template' : 'Create Template'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Execute Template Dialog */}
      <Dialog open={executeDialogOpen} onOpenChange={(open) => {
        if (!open) { setSelectedTemplate(null); setExecuteDialogOpen(false); }
      }}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Play className="h-5 w-5 text-primary" />
              Execute Scan Template
            </DialogTitle>
            <DialogDescription>
              Configure and run a scan using the "{selectedTemplate?.name}" template
            </DialogDescription>
          </DialogHeader>

          {selectedTemplate && (
            <div className="space-y-4 py-4">
              {/* Template Summary */}
              <div className="p-3 bg-muted/50 rounded-lg">
                <div className="flex items-center gap-3">
                  <div className="p-2 rounded bg-primary/10 text-primary">
                    {getIconComponent(selectedTemplate.icon)}
                  </div>
                  <div className="flex-1">
                    <h5 className="font-medium text-sm">{selectedTemplate.name}</h5>
                    <p className="text-xs text-muted-foreground line-clamp-1">
                      {selectedTemplate.description}
                    </p>
                  </div>
                  <Badge variant="outline" className="text-xs">
                    {parseTools(selectedTemplate.tools).filter(t => t.enabled).length} tools
                  </Badge>
                </div>
              </div>

              {/* Scan Name */}
              <div className="space-y-2">
                <Label htmlFor="scanName">Scan Name</Label>
                <Input
                  id="scanName"
                  placeholder="My Security Scan"
                  value={executeScanName}
                  onChange={(e) => setExecuteScanName(e.target.value)}
                />
              </div>

              {/* Targets */}
              <div className="space-y-2">
                <Label htmlFor="targets">Targets (one per line)</Label>
                <Textarea
                  id="targets"
                  placeholder={"https://example.com\n192.168.1.1\ntarget.domain.com"}
                  value={executeTargets}
                  onChange={(e) => setExecuteTargets(e.target.value)}
                  rows={4}
                />
                <p className="text-xs text-muted-foreground">
                  Enter URLs, IP addresses, or hostnames (one per line)
                </p>
              </div>

              {/* Estimated Time */}
              {selectedTemplate.estimatedDuration && (
                <div className="flex items-center gap-2 text-sm text-muted-foreground">
                  <Timer className="h-4 w-4" />
                  Estimated duration: ~{formatDuration(selectedTemplate.estimatedDuration)}
                </div>
              )}
            </div>
          )}

          <DialogFooter>
            <Button variant="outline" onClick={() => setExecuteDialogOpen(false)}>
              Cancel
            </Button>
            <Button 
              onClick={handleExecuteTemplate}
              disabled={!executeTargets.trim()}
            >
              <Play className="h-4 w-4 mr-1" />
              Start Scan
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

export default ScanTemplates;
