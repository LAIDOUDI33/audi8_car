'use client';

/**
 * Custom Vulnerability Templates Component - Phase 1 Feature
 * 
 * Provides custom vulnerability template management:
 * - Create custom vulnerability definitions
 * - Template library with categories
 * - Import/export templates
 * - Apply templates to scans
 */

import React, { useState, useEffect, useCallback } from 'react';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { Label } from '@/components/ui/label';
import { Switch } from '@/components/ui/switch';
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
  FileText,
  Plus,
  Edit2,
  Trash2,
  Copy,
  Download,
  Upload,
  Search,
  Filter,
  Shield,
  AlertTriangle,
  Bug,
  Code,
  CheckCircle2,
  Star,
  FolderOpen,
  Loader2,
} from 'lucide-react';

// Types
interface VulnTemplate {
  id: string;
  name: string;
  title: string;
  description: string;
  category: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
  cvssScore?: number;
  cveId?: string;
  cweId?: string;
  owaspCategory?: string;
  remediation?: string;
  references?: string[];
  payload?: string;
  matchPattern?: string;
  isCustom: boolean;
  isActive: boolean;
  createdAt: string;
}

// Predefined severity colors
const SEVERITY_CONFIG = {
  CRITICAL: { color: 'text-red-500', bgClass: 'bg-red-500', badgeVariant: 'destructive' as const },
  HIGH: { color: 'text-orange-500', bgClass: 'bg-orange-500', badgeVariant: 'default' as const },
  MEDIUM: { color: 'text-yellow-500', bgClass: 'bg-yellow-500', badgeVariant: 'secondary' as const },
  LOW: { color: 'text-blue-500', bgClass: 'bg-blue-500', badgeVariant: 'outline' as const },
  INFO: { color: 'text-gray-500', bgClass: 'bg-gray-500', badgeVariant: 'outline' as const },
};

// Default templates (built-in)
const DEFAULT_TEMPLATES: Omit<VulnTemplate, 'id' | 'createdAt'>[] = [
  {
    name: 'sqli-error-based',
    title: 'SQL Injection (Error-Based)',
    description: 'Error-based SQL injection vulnerability that extracts data through database error messages',
    category: 'INJECTION',
    severity: 'CRITICAL',
    cvssScore: 9.8,
    cweId: 'CWE-89',
    owaspCategory: 'A03:2021',
    remediation: 'Use parameterized queries or prepared statements. Validate and sanitize all user inputs.',
    payload: "' OR 1=1--",
    isCustom: false,
    isActive: true,
  },
  {
    name: 'xss-reflected',
    title: 'Reflected Cross-Site Scripting (XSS)',
    description: 'Reflected XSS occurs when user input is returned in a response without proper encoding',
    category: 'XSS',
    severity: 'HIGH',
    cvssScore: 8.1,
    cweId: 'CWE-79',
    owaspCategory: 'A03:2021',
    remediation: 'Encode all user input before rendering. Implement Content-Security-Policy headers.',
    payload: '<script>alert(1)</script>',
    isCustom: false,
    isActive: true,
  },
  {
    name: 'xss-stored',
    title: 'Stored/Persistent Cross-Site Scripting (XSS)',
    description: 'Stored XSS occurs when malicious script is permanently stored on target server',
    category: 'XSS',
    severity: 'CRITICAL',
    cvssScore: 9.0,
    cweId: 'CWE-79',
    owaspCategory: 'A03:2021',
    remediation: 'Sanitize input on server-side. Encode output. Implement CSP.',
    payload: '<img src=x onerror=alert(1)>',
    isCustom: false,
    isActive: true,
  },
  {
    name: 'ssrf-basic',
    title: 'Server-Side Request Forgery (SSRF)',
    description: 'SSRF allows attacker to induce server-side application to make requests to unintended location',
    category: 'SSRF',
    severity: 'HIGH',
    cvssScore: 8.6,
    cweId: 'CWE-918',
    owaspCategory: 'A10:2021',
    remediation: 'Validate and sanitize all URLs. Use allowlists for permitted destinations.',
    payload: 'http://169.254.169.254/latest/meta-data/',
    isCustom: false,
    isActive: true,
  },
  {
    name: 'path-traversal',
    title: 'Path Traversal / Local File Inclusion',
    description: 'Attacker can access files outside intended directory using ../ sequences',
    category: 'PATH_TRAVERSAL',
    severity: 'HIGH',
    cvssScore: 7.5,
    cweId: 'CWE-22',
    owaspCategory: 'A01:2021',
    remediation: 'Normalize file paths. Use chroot jail. Validate user input against allowlist.',
    payload: '../../../etc/passwd',
    isCustom: false,
    isActive: true,
  },
  {
    name: 'cmd-injection',
    title: 'OS Command Injection',
    description: 'Attacker can execute arbitrary OS commands on server',
    category: 'COMMAND_INJECTION',
    severity: 'CRITICAL',
    cvssScore: 9.8,
    cweId: 'CWE-78',
    owaspCategory: 'A03:2021',
    remediation: 'Avoid OS command execution. Use language APIs instead. Never pass unsanitized input to shell.',
    payload: '; cat /etc/passwd',
    isCustom: false,
    isActive: true,
  },
];

export function CustomVulnTemplates() {
  const [templates, setTemplates] = useState<VulnTemplate[]>([]);
  const [loading, setLoading] = useState(true);
  const [searchQuery, setSearchQuery] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('all');
  const [severityFilter, setSeverityFilter] = useState('all');
  
  // Dialog states
  const [createDialogOpen, setCreateDialogOpen] = useState(false);
  const [editingTemplate, setEditingTemplate] = useState<VulnTemplate | null>(null);
  
  // Form state
  const [formName, setFormName] = useState('');
  const [formTitle, setFormTitle] = useState('');
  const [formDescription, setFormDescription] = useState('');
  const [formCategory, setFormCategory] = useState('');
  const [formSeverity, setFormSeverity] = useState<string>('MEDIUM');
  const [formCvssScore, setCvssScore] = useState('');
  const [formCweId, setCweId] = useState('');
  const [formRemediation, setFormRemediation] = useState('');
  const [formPayload, setFormPayload] = useState('');

  // Fetch templates
  useEffect(() => {
    // Initialize with default templates + any custom ones
    const customTemplates: VulnTemplate[] = []; // Could fetch from API
    const allTemplates = [...DEFAULT_TEMPLATES, ...customTemplates].map((t, i) => ({
      ...t,
      id: t.name || `template-${i}`,
      createdAt: new Date().toISOString(),
    }));
    
    setTemplates(allTemplates);
    setLoading(false);
  }, []);

  // Reset form
  const resetForm = () => {
    setFormName('');
    setFormTitle('');
    setFormDescription('');
    setFormCategory('');
    setFormSeverity('MEDIUM');
    setCvssScore('');
    setCweId('');
    setFormRemediation('');
    setFormPayload('');
    setEditingTemplate(null);
  };

  // Create template
  const handleCreateTemplate = () => {
    if (!formName.trim() || !formTitle.trim()) return;

    const newTemplate: VulnTemplate = {
      id: `custom-${Date.now()}`,
      name: formName.trim(),
      title: formTitle.trim(),
      description: formDescription.trim(),
      category: formCategory || 'CUSTOM',
      severity: formSeverity as VulnTemplate['severity'],
      cvssScore: formCvssScore ? parseFloat(formCvssScore) : undefined,
      cweId: formCweId || undefined,
      remediation: formRemediation || undefined,
      payload: formPayload || undefined,
      isCustom: true,
      isActive: true,
      createdAt: new Date().toISOString(),
    };

    setTemplates(prev => [newTemplate, ...prev]);
    resetForm();
    setCreateDialogOpen(false);
  };

  // Update template
  const handleUpdateTemplate = () => {
    if (!editingTemplate || !formTitle.trim()) return;

    setTemplates(prev => prev.map(t => 
      t.id === editingTemplate.id 
        ? {
            ...t,
            name: formName.trim() || t.name,
            title: formTitle.trim(),
            description: formDescription.trim(),
            category: formCategory || t.category,
            severity: formSeverity as VulnTemplate['severity'],
            cvssScore: formCvssScore ? parseFloat(formCvssScore) : undefined,
            cweId: formCweId || undefined,
            remediation: formRemediation || undefined,
            payload: formPayload || undefined,
          }
        : t
    ));
    
    resetForm();
    setEditingTemplate(null);
  };

  // Delete template
  const handleDeleteTemplate = (id: string) => {
    if (!confirm('Delete this template?')) return;
    setTemplates(prev => prev.filter(t => t.id !== id));
  };

  // Duplicate template
  const handleDuplicate = (template: VulnTemplate) => {
    const duplicate: VulnTemplate = {
      ...template,
      id: `copy-${Date.now()}`,
      name: `${template.name}-copy`,
      title: `${template.title} (Copy)`,
      isCustom: true,
      createdAt: new Date().toISOString(),
    };
    setTemplates(prev => [duplicate, ...prev]);
  };

  // Toggle active status
  const handleToggleActive = (id: string) => {
    setTemplates(prev => prev.map(t => 
      t.id === id ? { ...t, isActive: !t.isActive } : t
    ));
  };

  // Start editing
  const startEdit = (template: VulnTemplate) => {
    setEditingTemplate(template);
    setFormName(template.name);
    setFormTitle(template.title);
    setFormDescription(template.description);
    setFormCategory(template.category);
    setFormSeverity(template.severity);
    setCvssScore(template.cvssScore?.toString() || '');
    setCweId(template.cweId || '');
    setFormRemediation(template.remediation || '');
    setFormPayload(template.payload || '');
  };

  // Filter templates
  const filteredTemplates = templates.filter(t => {
    const matchesSearch = !searchQuery || 
      t.title.toLowerCase().includes(searchQuery.toLowerCase()) ||
      t.description.toLowerCase().includes(searchQuery.toLowerCase()) ||
      t.name.toLowerCase().includes(searchQuery.toLowerCase());
    
    const matchesCategory = categoryFilter === 'all' || t.category === categoryFilter;
    const matchesSeverity = severityFilter === 'all' || t.severity === severityFilter;
    
    return matchesSearch && matchesCategory && matchesSeverity;
  });

  // Get unique categories
  const categories = Array.from(new Set(templates.map(t => t.category)));

  // Stats
  const totalTemplates = templates.length;
  const customCount = templates.filter(t => t.isCustom).length;
  const activeCount = templates.filter(t => t.isActive).length;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between flex-wrap gap-4">
        <div>
          <h3 className="text-lg font-semibold flex items-center gap-2">
            <FileText className="h-5 w-5 text-primary" />
            Vulnerability Templates
          </h3>
          <p className="text-sm text-muted-foreground mt-1">
            Manage custom vulnerability detection templates
          </p>
        </div>

        {/* Stats badges */}
        <div className="flex items-center gap-3">
          <Badge variant="outline">{totalTemplates} Total</Badge>
          {customCount > 0 && (
            <Badge variant="outline" className="text-purple-600">{customCount} Custom</Badge>
          )}
          <Badge variant="outline" className="text-green-600">{activeCount} Active</Badge>
        </div>
      </div>

      {/* Filters */}
      <Card>
        <CardContent className="p-4">
          <div className="flex flex-wrap items-center gap-4">
            {/* Search */}
            <div className="relative flex-1 min-w-[200px] max-w-[300px]">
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
              <SelectTrigger className="w-[160px]">
                <Filter className="h-4 w-4 mr-2" />
                <SelectValue placeholder="Category" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Categories</SelectItem>
                {categories.map(cat => (
                  <SelectItem key={cat} value={cat}>{cat.replace('_', ' ')}</SelectItem>
                ))}
              </SelectContent>
            </Select>

            {/* Severity Filter */}
            <Select value={severityFilter} onValueChange={setSeverityFilter}>
              <SelectTrigger className="w-[140px]">
                <AlertTriangle className="h-4 w-4 mr-2" />
                <SelectValue placeholder="Severity" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Severities</SelectItem>
                <SelectItem value="CRITICAL">Critical</SelectItem>
                <SelectItem value="HIGH">High</SelectItem>
                <SelectItem value="MEDIUM">Medium</SelectItem>
                <SelectItem value="LOW">Low</SelectItem>
                <SelectItem value="INFO">Info</SelectItem>
              </SelectContent>
            </Select>

            {/* Create Button */}
            <Dialog open={createDialogOpen || !!editingTemplate} onOpenChange={(open) => {
              if (!open) { resetForm(); setCreateDialogOpen(false); }
            }}>
              <DialogTrigger asChild onClick={() => setCreateDialogOpen(true)}>
                <Button size="sm">
                  <Plus className="h-4 w-4 mr-1" />
                  New Template
                </Button>
              </DialogTrigger>
              
              <DialogContent className="max-w-2xl max-h-[90vh] overflow-y-auto">
                <DialogHeader>
                  <DialogTitle>{editingTemplate ? 'Edit Template' : 'Create Custom Template'}</DialogTitle>
                  <DialogDescription>
                    {editingTemplate 
                      ? 'Modify vulnerability detection template'
                      : 'Define a custom vulnerability for detection'
                    }
                  </DialogDescription>
                </DialogHeader>
                
                <div className="space-y-4 py-4">
                  {/* Name & Title */}
                  <div className="grid grid-cols-2 gap-4">
                    <div className="space-y-2">
                      <Label htmlFor="tplName">Template ID *</Label>
                      <Input
                        id="tplName"
                        placeholder="e.g., custom-xss-dom"
                        value={formName}
                        onChange={(e) => setFormName(e.target.value)}
                        disabled={!!editingTemplate}
                      />
                    </div>
                    <div className="space-y-2">
                      <Label htmlFor="tplTitle">Display Title *</Label>
                      <Input
                        id="tplTitle"
                        placeholder="e.g., DOM-based XSS"
                        value={formTitle}
                        onChange={(e) => setFormTitle(e.target.value)}
                      />
                    </div>
                  </div>

                  {/* Description */}
                  <div className="space-y-2">
                    <Label htmlFor="tplDesc">Description</Label>
                    <Textarea
                      id="tplDesc"
                      placeholder="Detailed description of this vulnerability..."
                      value={formDescription}
                      onChange={(e) => setFormDescription(e.target.value)}
                      rows={2}
                    />
                  </div>

                  {/* Category & Severity */}
                  <div className="grid grid-cols-2 gap-4">
                    <div className="space-y-2">
                      <Label>Category</Label>
                      <Input
                        placeholder="e.g., INJECTION, XSS"
                        value={formCategory}
                        onChange={(e) => setFormCategory(e.target.value.toUpperCase())}
                      />
                    </div>
                    <div className="space-y-2">
                      <Label>Severity</Label>
                      <Select value={formSeverity} onValueChange={setFormSeverity}>
                        <SelectTrigger>
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="CRITICAL">🔴 Critical</SelectItem>
                          <SelectItem value="HIGH">🟠 High</SelectItem>
                          <SelectItem value="MEDIUM">🟡 Medium</SelectItem>
                          <SelectItem value="LOW">🔵 Low</SelectItem>
                          <SelectItem value="⚪ Info</SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                  </div>

                  {/* CVSS & CWE */}
                  <div className="grid grid-cols-2 gap-4">
                    <div className="space-y-2">
                      <Label>CVSS Score (optional)</Label>
                      <Input
                        type="number"
                        min="0"
                        max="10"
                        step="0.1"
                        placeholder="0.0 - 10.0"
                        value={formCvssScore}
                        onChange={(e) => setCvssScore(e.target.value)}
                      />
                    </div>
                    <div className="space-y-2">
                      <Label>CWE ID (optional)</Label>
                      <Input
                        placeholder="e.g., CWE-89"
                        value={formCweId}
                        onChange={(e) => setCweId(e.target.value.toUpperCase())}
                      />
                    </div>
                  </div>

                  {/* Payload / Pattern */}
                  <div className="space-y-2">
                    <Label>Detection Payload / Pattern (optional)</Label>
                    <Input
                      placeholder="Test payload or regex pattern..."
                      value={formPayload}
                      onChange={(e) => setFormPayload(e.target.value)}
                    />
                  </div>

                  {/* Remediation */}
                  <div className="space-y-2">
                    <Label htmlFor="tplRemediation">Remediation Steps</Label>
                    <Textarea
                      id="tplRemediation"
                      placeholder="How to fix this vulnerability..."
                      value={formRemediation}
                      onChange={(e) => setFormRemediation(e.target.value)}
                      rows={3}
                    />
                  </div>
                </div>
                
                <DialogFooter>
                  <Button variant="outline" onClick={() => { resetForm(); setCreateDialogOpen(false); }}>
                    Cancel
                  </Button>
                  <Button 
                    onClick={editingTemplate ? handleUpdateTemplate : handleCreateTemplate}
                    disabled={!formName.trim() || !formTitle.trim()}
                  >
                    {editingTemplate ? 'Update' : 'Create'} Template
                  </Button>
                </DialogFooter>
              </DialogContent>
            </Dialog>
          </div>
        </CardContent>
      </Card>

      {/* Templates Grid */}
      {loading ? (
        <Card>
          <CardContent className="flex items-center justify-center py-12">
            <Loader2 className="h-8 w-8 animate-spin text-primary" />
          </CardContent>
        </Card>
      ) : filteredTemplates.length === 0 ? (
        <Card>
          <CardContent className="flex flex-col items-center justify-center py-12 text-center">
            <FileText className="h-12 w-12 text-muted-foreground mb-4" />
            <h3 className="text-lg font-medium mb-2">No Templates Found</h3>
            <p className="text-sm text-muted-foreground mb-4">
              {searchQuery || categoryFilter !== 'all' || severityFilter !== 'all'
                ? 'Try adjusting your filters.'
                : 'Get started by creating a custom vulnerability template.'}
            </p>
            {!searchQuery && categoryFilter === 'all' && severityFilter === 'all' && (
              <Button onClick={() => setCreateDialogOpen(true)}>
                <Plus className="h-4 w-4 mr-1" />
                Create Template
              </Button>
            )}
          </CardContent>
        </Card>
      ) : (
        <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
          {filteredTemplates.map((template) => {
            const sevConfig = SEVERITY_CONFIG[template.severity];
            
            return (
              <Card 
                key={template.id} 
                className={`transition-all hover:shadow-md ${!template.isActive ? 'opacity-60' : ''}`}
              >
                <CardContent className="p-4">
                  <div className="flex items-start justify-between gap-2 mb-3">
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2 mb-1">
                        <Badge variant={sevConfig.badgeVariant} className="text-xs">
                          {template.severity}
                        </Badge>
                        {template.isCustom && (
                          <Badge variant="outline" className="text-xs text-purple-600">
                            <Star className="h-3 w-3 mr-1" />
                            Custom
                          </Badge>
                        )}
                      </div>
                      <h4 className="font-medium text-sm truncate">{template.title}</h4>
                      <p className="text-xs text-muted-foreground font-mono">{template.name}</p>
                    </div>
                    
                    {/* Actions */}
                    <div className="flex items-center gap-1">
                      <Switch
                        checked={template.isActive}
                        onCheckedChange={() => handleToggleActive(template.id)}
                        className="scale-75"
                      />
                      <Button
                        size="icon"
                        variant="ghost"
                        className="h-7 w-7"
                        onClick={() => startEdit(template)}
                      >
                        <Edit2 className="h-3.5 w-3.5" />
                      </Button>
                      <Button
                        size="icon"
                        variant="ghost"
                        className="h-7 w-7"
                        onClick={() => handleDuplicate(template)}
                      >
                        <Copy className="h-3.5 w-3.5" />
                      </Button>
                      {template.isCustom && (
                        <Button
                          size="icon"
                          variant="ghost"
                          className="h-7 w-7 text-destructive hover:text-destructive"
                          onClick={() => handleDeleteTemplate(template.id)}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      )}
                    </div>
                  </div>
                  
                  <p className="text-xs text-muted-foreground line-clamp-2 mb-3">
                    {template.description}
                  </p>
                  
                  {/* Metadata */}
                  <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                    {template.cvssScore && (
                      <span className="flex items-center gap-1">
                        <Shield className="h-3 w-3" />
                        CVSS: {template.cvssScore}
                      </span>
                    )}
                    {template.cweId && (
                      <span>{template.cweId}</span>
                    )}
                    {template.payload && (
                      <span className="flex items-center gap-1">
                        <Code className="h-3 w-3" />
                        Has Payload
                      </span>
                    )}
                  </div>
                </CardContent>
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
}

export default CustomVulnTemplates;
