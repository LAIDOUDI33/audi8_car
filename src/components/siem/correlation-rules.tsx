'use client';

/**
 * Correlation Rules Component
 * Display, enable/disable, and edit SIEM correlation rules
 */

import React, { useState, useMemo } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { Switch } from '@/components/ui/switch';
import { ScrollArea } from '@/components/ui/scroll-area';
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
} from '@/components/ui/dialog';
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/tooltip';
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from '@/components/ui/collapsible';
import {
  CorrelationRule,
  Severity,
  SEVERITY_COLORS,
} from './siem-types';
import {
  Settings2,
  Plus,
  Edit3,
  Trash2,
  Power,
  PowerOff,
  ChevronDown,
  ChevronRight,
  AlertTriangle,
  Zap,
  Clock,
  Hash,
  Filter,
  Search,
  Save,
  X,
  GripVertical,
  ShieldAlert,
  Activity,
  Target,
  Layers,
} from 'lucide-react';

interface CorrelationRulesProps {
  rules?: CorrelationRule[];
  onRuleToggle?: (ruleId: string, enabled: boolean) => void;
  onRuleEdit?: (ruleId: string, rule: Partial<CorrelationRule>) => void;
}

// Mock data generator
function generateMockRules(): CorrelationRule[] {
  return [
    {
      id: 'rule-1',
      name: 'Brute Force Login Detection',
      enabled: true,
      description: 'Detects multiple failed login attempts from a single source within a time window',
      conditions: [
        { field: 'eventType', operator: 'equals', value: 'authentication' },
        { field: 'title', operator: 'contains', value: 'failed login' },
      ],
      timeframe: 300,
      threshold: 5,
      severity: 'high',
      triggerCount: 47,
      lastTriggered: new Date(Date.now() - 1800000).toISOString(),
      category: 'Authentication',
    },
    {
      id: 'rule-2',
      name: 'Malware Execution Alert',
      enabled: true,
      description: 'Triggers when malware signatures are detected on endpoints',
      conditions: [
        { field: 'eventType', operator: 'equals', value: 'malware' },
        { field: 'severity', operator: 'gte', value: 'high' },
      ],
      threshold: 1,
      severity: 'critical',
      triggerCount: 12,
      lastTriggered: new Date(Date.now() - 7200000).toISOString(),
      category: 'Endpoint',
    },
    {
      id: 'rule-3',
      name: 'Data Exfiltration Detection',
      enabled: true,
      description: 'Identifies potential data exfiltration based on volume and destination patterns',
      conditions: [
        { field: 'destinationIp', operator: 'matches', value: '^45\\..*' },
        { field: 'eventType', operator: 'in', value: 'file,network' },
      ],
      timeframe: 600,
      threshold: 10,
      severity: 'critical',
      triggerCount: 8,
      lastTriggered: new Date(Date.now() - 86400000).toISOString(),
      category: 'Network',
    },
    {
      id: 'rule-4',
      name: 'Privilege Escalation Monitor',
      enabled: true,
      description: 'Monitors for privilege escalation activities across the environment',
      conditions: [
        { field: 'eventType', operator: 'equals', value: 'privilege' },
        { field: 'severity', operator: 'in', value: 'critical,high' },
      ],
      threshold: 1,
      severity: 'critical',
      triggerCount: 23,
      lastTriggered: new Date(Date.now() - 3600000).toISOString(),
      category: 'Access Control',
    },
    {
      id: 'rule-5',
      name: 'Lateral Movement Detection',
      enabled: false,
      description: 'Detects lateral movement patterns using multiple authentication events',
      conditions: [
        { field: 'sourceIp', operator: 'not_in', value: '192.168.1.0/24' },
        { field: 'eventType', operator: 'equals', value: 'authentication' },
      ],
      timeframe: 900,
      threshold: 3,
      severity: 'high',
      triggerCount: 156,
      lastTriggered: new Date(Date.now() - 172800000).toISOString(),
      category: 'Network',
    },
    {
      id: 'rule-6',
      name: 'C2 Communication Pattern',
      enabled: true,
      description: 'Identifies command and control communication patterns based on beaconing behavior',
      conditions: [
        { field: 'destinationIp', operator: 'matches', value: '.*\\.onion$' },
        { field: 'source', operator: 'equals', value: 'dns' },
      ],
      timeframe: 3600,
      threshold: 20,
      severity: 'critical',
      triggerCount: 3,
      lastTriggered: new Date(Date.now() - 604800000).toISOString(),
      category: 'Threat Intelligence',
    },
    {
      id: 'rule-7',
      name: 'Credential Dumping Detection',
      enabled: true,
      description: 'Detects tools and techniques used for credential harvesting',
      conditions: [
        { field: 'title', operator: 'contains', value: 'credential' },
        { field: 'mitreTechnique', operator: 'equals', value: 'T1003' },
      ],
      threshold: 1,
      severity: 'high',
      triggerCount: 31,
      lastTriggered: new Date(Date.now() - 14400000).toISOString(),
      category: 'Credential Access',
    },
    {
      id: 'rule-8',
      name: 'Persistence Mechanism Creation',
      enabled: true,
      description: 'Monitors for creation of persistence mechanisms like scheduled tasks, registry keys',
      conditions: [
        { field: 'eventType', operator: 'equals', value: 'process' },
        { field: 'title', operator: 'contains', value: 'scheduled task' },
      ],
      timeframe: 86400,
      threshold: 2,
      severity: 'medium',
      triggerCount: 89,
      lastTriggered: new Date(Date.now() - 43200000).toISOString(),
      category: 'Persistence',
    },
    {
      id: 'rule-9',
      name: 'Defense Evasion Techniques',
      enabled: false,
      description: 'Detects attempts to evade security controls and detection mechanisms',
      conditions: [
        { field: 'mitreTactic', operator: 'equals', value: 'Defense Evasion' },
        { field: 'severity', operator: 'gte', value: 'medium' },
      ],
      timeframe: 3600,
      threshold: 3,
      severity: 'high',
      triggerCount: 64,
      lastTriggered: new Date(Date.now() - 259200000).toISOString(),
      category: 'Evasion',
    },
    {
      id: 'rule-10',
      name: 'Unusual DNS Query Patterns',
      enabled: true,
      description: 'Flags unusual DNS query patterns that may indicate tunneling or DGA activity',
      conditions: [
        { field: 'source', operator: 'equals', value: 'dns' },
        { field: 'title', operator: 'contains', value: 'DNS query' },
      ],
      timeframe: 300,
      threshold: 50,
      severity: 'low',
      triggerCount: 234,
      lastTriggered: new Date(Date.now() - 1800000).toISOString(),
      category: 'DNS',
    },
  ];
}

export function CorrelationRules({
  rules: externalRules,
  onRuleToggle,
  onRuleEdit,
}: CorrelationRulesProps) {
  const [rules, setRules] = useState<CorrelationRule[]>(externalRules || generateMockRules());
  const [searchQuery, setSearchQuery] = useState('');
  const [filterCategory, setFilterCategory] = useState<string>('all');
  const [filterEnabled, setFilterEnabled] = useState<boolean | 'all'>('all');
  const [editingRule, setEditingRule] = useState<CorrelationRule | null>(null);
  const [isCreateMode, setIsCreateMode] = useState(false);
  const [expandedRules, setExpandedRules] = useState<Set<string>>(new Set());

  // Update rules when external data changes
  React.useEffect(() => {
    if (externalRules) {
      setRules(externalRules);
    }
  }, [externalRules]);

  // Get unique categories
  const categories = useMemo(() => {
    const cats = [...new Set(rules.map(r => r.category).filter(Boolean))];
    return ['all', ...cats];
  }, [rules]);

  // Filter rules
  const filteredRules = useMemo(() => {
    return rules.filter(rule => {
      if (searchQuery.trim()) {
        const query = searchQuery.toLowerCase();
        if (!rule.name.toLowerCase().includes(query) && 
            !rule.description.toLowerCase().includes(query)) {
          return false;
        }
      }

      if (filterCategory !== 'all' && rule.category !== filterCategory) {
        return false;
      }

      if (filterEnabled !== 'all' && rule.enabled !== filterEnabled) {
        return false;
      }

      return true;
    });
  }, [rules, searchQuery, filterCategory, filterEnabled]);

  // Stats
  const stats = useMemo(() => ({
    total: rules.length,
    enabled: rules.filter(r => r.enabled).length,
    disabled: rules.filter(r => !r.enabled).length,
    totalTriggers: rules.reduce((sum, r) => sum + r.triggerCount, 0),
  }), [rules]);

  const handleToggleRule = (ruleId: string) => {
    setRules(prev => prev.map(rule =>
      rule.id === ruleId ? { ...rule, enabled: !rule.enabled } : rule
    ));
    const rule = rules.find(r => r.id === ruleId);
    onRuleToggle?.(ruleId, !rule?.enabled);
  };

  const handleSaveRule = (updatedRule: Partial<CorrelationRule>) => {
    if (isCreateMode && editingRule) {
      // Create new rule
      const newRule: CorrelationRule = {
        ...editingRule,
        ...updatedRule,
        id: `rule-${Date.now()}`,
        triggerCount: 0,
      } as CorrelationRule;
      setRules(prev => [...prev, newRule]);
    } else if (editingRule) {
      // Update existing rule
      setRules(prev => prev.map(rule =>
        rule.id === editingRule.id ? { ...rule, ...updatedRule } : rule
      ));
      onRuleEdit?.(editingRule.id, updatedRule);
    }
    setEditingRule(null);
    setIsCreateMode(false);
  };

  const handleDeleteRule = (ruleId: string) => {
    setRules(prev => prev.filter(rule => rule.id !== ruleId));
  };

  const toggleExpanded = (ruleId: string) => {
    setExpandedRules(prev => {
      const next = new Set(prev);
      if (next.has(ruleId)) {
        next.delete(ruleId);
      } else {
        next.add(ruleId);
      }
      return next;
    });
  };

  const formatTimeframe = (seconds?: number) => {
    if (!seconds) return 'Immediate';
    if (seconds < 60) return `${seconds}s`;
    if (seconds < 3600) return `${Math.floor(seconds / 60)}m`;
    return `${Math.floor(seconds / 3600)}h`;
  };

  const formatLastTriggered = (timestamp?: string) => {
    if (!timestamp) return 'Never';
    const date = new Date(timestamp);
    const now = new Date();
    const diffMs = now.getTime() - date.getTime();
    const diffMins = Math.floor(diffMs / 60000);
    const diffHours = Math.floor(diffMins / 60);
    const diffDays = Math.floor(diffHours / 24);

    if (diffMins < 1) return 'Just now';
    if (diffMins < 60) return `${diffMins}m ago`;
    if (diffHours < 24) return `${diffHours}h ago`;
    return `${diffDays}d ago`;
  };

  return (
    <TooltipProvider>
      <div className="space-y-4">
        {/* Stats Row */}
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
          <Card className="p-4">
            <div className="flex items-center gap-2">
              <Layers className="h-4 w-4 text-muted-foreground" />
              <span className="text-sm text-muted-foreground">Total Rules</span>
            </div>
            <p className="text-2xl font-bold mt-1">{stats.total}</p>
          </Card>
          <Card className="p-4 border-green-500/30 bg-green-500/5">
            <div className="flex items-center gap-2">
              <Power className="h-4 w-4 text-green-400" />
              <span className="text-sm text-muted-foreground">Enabled</span>
            </div>
            <p className="text-2xl font-bold mt-1 text-green-400">{stats.enabled}</p>
          </Card>
          <Card className="p-4 border-gray-500/30 bg-gray-500/5">
            <div className="flex items-center gap-2">
              <PowerOff className="h-4 w-4 text-gray-400" />
              <span className="text-sm text-muted-foreground">Disabled</span>
            </div>
            <p className="text-2xl font-bold mt-1 text-gray-400">{stats.disabled}</p>
          </Card>
          <Card className="p-4 border-primary/30 bg-primary/5">
            <div className="flex items-center gap-2">
              <Zap className="h-4 w-4 text-primary" />
              <span className="text-sm text-muted-foreground">Total Triggers</span>
            </div>
            <p className="text-2xl font-bold mt-1 text-primary">{stats.totalTriggers.toLocaleString()}</p>
          </Card>
        </div>

        {/* Controls */}
        <Card>
          <CardContent className="p-4">
            <div className="flex flex-wrap items-center gap-3">
              {/* Search */}
              <div className="relative flex-1 min-w-[200px] max-w-sm">
                <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                <Input
                  placeholder="Search rules..."
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  className="pl-9"
                />
              </div>

              {/* Category Filter */}
              <Select value={filterCategory} onValueChange={setFilterCategory}>
                <SelectTrigger className="w-[160px]">
                  <Filter className="h-4 w-4 mr-2" />
                  <SelectValue placeholder="Category" />
                </SelectTrigger>
                <SelectContent>
                  {categories.map(cat => (
                    <SelectItem key={cat} value={cat}>
                      {cat === 'all' ? 'All Categories' : cat}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>

              {/* Enabled Filter */}
              <Select 
                value={String(filterEnabled)} 
                onValueChange={(v) => setFilterEnabled(v === 'all' ? 'all' : v === 'true')}
              >
                <SelectTrigger className="w-[130px]">
                  <SelectValue placeholder="Status" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All Status</SelectItem>
                  <SelectItem value="true">Enabled</SelectItem>
                  <SelectItem value="false">Disabled</SelectItem>
                </SelectContent>
              </Select>

              {/* Create Rule Button */}
              <Button 
                className="gap-2 ml-auto"
                onClick={() => {
                  setIsCreateMode(true);
                  setEditingRule({
                    id: '',
                    name: '',
                    enabled: true,
                    description: '',
                    conditions: [],
                    threshold: 1,
                    severity: 'medium',
                    triggerCount: 0,
                  });
                }}
              >
                <Plus className="h-4 w-4" />
                New Rule
              </Button>
            </div>
          </CardContent>
        </Card>

        {/* Rules List */}
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-base font-semibold flex items-center gap-2">
              <Settings2 className="h-5 w-5 text-primary" />
              Correlation Rules
              <Badge variant="secondary" className="ml-2">{filteredRules.length}</Badge>
            </CardTitle>
          </CardHeader>
          <CardContent className="p-0">
            <ScrollArea className="h-[500px]">
              <div className="divide-y">
                {filteredRules.length === 0 ? (
                  <div className="text-center py-12 text-muted-foreground">
                    <Settings2 className="h-8 w-8 mx-auto mb-2 opacity-50" />
                    No rules match your current filters
                  </div>
                ) : (
                  filteredRules.map((rule) => (
                    <Collapsible
                      key={rule.id}
                      open={expandedRules.has(rule.id)}
                      onOpenChange={() => toggleExpanded(rule.id)}
                    >
                      <div className={`px-6 py-4 hover:bg-muted/30 transition-colors ${!rule.enabled ? 'opacity-60' : ''}`}>
                        <CollapsibleTrigger asChild>
                          <div className="flex items-start gap-4 w-full">
                            {/* Enable/Disable Toggle */}
                            <Switch
                              checked={rule.enabled}
                              onCheckedChange={() => handleToggleRule(rule.id)}
                              onClick={(e) => e.stopPropagation()}
                            />

                            {/* Expand/Collapse */}
                            <button className="mt-1 text-muted-foreground hover:text-foreground transition-colors">
                              {expandedRules.has(rule.id) ? (
                                <ChevronDown className="h-4 w-4" />
                              ) : (
                                <ChevronRight className="h-4 w-4" />
                              )}
                            </button>

                            {/* Rule Info */}
                            <div className="flex-1 min-w-0">
                              <div className="flex items-center gap-2 mb-1">
                                <h3 className="font-medium truncate">{rule.name}</h3>
                                <Badge 
                                  variant="outline" 
                                  className={`${SEVERITY_COLORS[rule.severity].bg} ${SEVERITY_COLORS[rule.severity].text} ${SEVERITY_COLORS[rule.severity].border} capitalize shrink-0`}
                                >
                                  {rule.severity}
                                </Badge>
                                {rule.category && (
                                  <Badge variant="secondary" className="shrink-0">
                                    {rule.category}
                                  </Badge>
                                )}
                              </div>
                              <p className="text-sm text-muted-foreground line-clamp-1">{rule.description}</p>
                              
                              {/* Meta info */}
                              <div className="flex items-center gap-4 mt-2 text-xs text-muted-foreground">
                                <span className="flex items-center gap-1">
                                  <Zap className="h-3 w-3" />
                                  {rule.triggerCount} triggers
                                </span>
                                <span className="flex items-center gap-1">
                                  <Clock className="h-3 w-3" />
                                  Window: {formatTimeframe(rule.timeframe)}
                                </span>
                                <span className="flex items-center gap-1">
                                  <Hash className="h-3 w-3" />
                                  Threshold: {rule.threshold}
                                </span>
                                <span className="flex items-center gap-1">
                                  Last: {formatLastTriggered(rule.lastTriggered)}
                                </span>
                              </div>
                            </div>

                            {/* Actions */}
                            <div className="flex items-center gap-1" onClick={(e) => e.stopPropagation()}>
                              <Tooltip>
                                <TooltipTrigger asChild>
                                  <Button
                                    variant="ghost"
                                    size="sm"
                                    className="h-8 w-8 p-0"
                                    onClick={() => {
                                      setIsCreateMode(false);
                                      setEditingRule(rule);
                                    }}
                                  >
                                    <Edit3 className="h-4 w-4" />
                                  </Button>
                                </TooltipTrigger>
                                <TooltipContent>Edit Rule</TooltipContent>
                              </Tooltip>
                              <Tooltip>
                                <TooltipTrigger asChild>
                                  <Button
                                    variant="ghost"
                                    size="sm"
                                    className="h-8 w-8 p-0 text-destructive hover:text-destructive"
                                    onClick={() => handleDeleteRule(rule.id)}
                                  >
                                    <Trash2 className="h-4 w-4" />
                                  </Button>
                                </TooltipTrigger>
                                <TooltipContent>Delete Rule</TooltipContent>
                              </Tooltip>
                            </div>
                          </div>
                        </CollapsibleTrigger>
                      </div>

                      <CollapsibleContent>
                        <div className="px-6 pb-4 pt-0 pl-16 space-y-4 border-t bg-muted/20">
                          {/* Conditions */}
                          <div>
                            <label className="text-xs font-medium text-muted-foreground uppercase tracking-wider">
                              Conditions ({rule.conditions.length})
                            </label>
                            <div className="mt-2 space-y-2">
                              {rule.conditions.map((condition, idx) => (
                                <div key={idx} className="flex items-center gap-2 bg-background p-2 rounded-md text-sm">
                                  <code className="bg-black/30 px-2 py-0.5 rounded text-xs font-mono min-w-[120px]">
                                    {condition.field}
                                  </code>
                                  <span className="text-muted-foreground text-xs uppercase">{condition.operator}</span>
                                  <code className="bg-black/30 px-2 py-0.5 rounded text-xs font-mono">
                                    "{condition.value}"
                                  </code>
                                </div>
                              ))}
                            </div>
                          </div>

                          {/* Rule Configuration */}
                          <div className="grid grid-cols-3 gap-4">
                            <div>
                              <label className="text-xs font-medium text-muted-foreground">Threshold</label>
                              <p className="text-sm font-mono">{rule.threshold} event(s)</p>
                            </div>
                            <div>
                              <label className="text-xs font-medium text-muted-foreground">Time Window</label>
                              <p className="text-sm font-mono">{formatTimeframe(rule.timeframe)}</p>
                            </div>
                            <div>
                              <label className="text-xs font-medium text-muted-foreground">Status</label>
                              <p className={`text-sm ${rule.enabled ? 'text-green-400' : 'text-gray-400'}`}>
                                {rule.enabled ? 'Active' : 'Disabled'}
                              </p>
                            </div>
                          </div>
                        </div>
                      </CollapsibleContent>
                    </Collapsible>
                  ))
                )}
              </div>
            </ScrollArea>
          </CardContent>
        </Card>

        {/* Edit/Create Rule Dialog */}
        <Dialog open={!!editingRule} onOpenChange={() => setEditingRule(null)}>
          <DialogContent className="max-w-2xl max-h-[80vh] overflow-y-auto">
            <DialogHeader>
              <DialogTitle>{isCreateMode ? 'Create New Rule' : 'Edit Rule'}</DialogTitle>
              <DialogDescription>
                {isCreateMode 
                  ? 'Configure a new correlation rule for automated alert generation.'
                  : `Editing rule: ${editingRule?.name}`
                }
              </DialogDescription>
            </DialogHeader>
            
            {editingRule && (
              <div className="space-y-4 py-4">
                {/* Basic Info */}
                <div className="space-y-2">
                  <label className="text-sm font-medium">Rule Name *</label>
                  <Input
                    value={editingRule.name || ''}
                    onChange={(e) => setEditingRule({ ...editingRule, name: e.target.value })}
                    placeholder="Enter rule name..."
                  />
                </div>

                <div className="space-y-2">
                  <label className="text-sm font-medium">Description</label>
                  <Textarea
                    value={editingRule.description || ''}
                    onChange={(e) => setEditingRule({ ...editingRule, description: e.target.value })}
                    placeholder="Describe what this rule detects..."
                    rows={3}
                  />
                </div>

                <div className="grid grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <label className="text-sm font-medium">Severity</label>
                    <Select 
                      value={editingRule.severity} 
                      onValueChange={(v) => setEditingRule({ ...editingRule, severity: v as Severity })}
                    >
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="critical">Critical</SelectItem>
                        <SelectItem value="high">High</SelectItem>
                        <SelectItem value="medium">Medium</SelectItem>
                        <SelectItem value="low">Low</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>

                  <div className="space-y-2">
                    <label className="text-sm font-medium">Category</label>
                    <Input
                      value={editingRule.category || ''}
                      onChange={(e) => setEditingRule({ ...editingRule, category: e.target.value })}
                      placeholder="e.g., Authentication, Network..."
                    />
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <label className="text-sm font-medium">Threshold (events)</label>
                    <Input
                      type="number"
                      value={editingRule.threshold}
                      onChange={(e) => setEditingRule({ ...editingRule, threshold: parseInt(e.target.value) || 1 })}
                      min={1}
                    />
                  </div>

                  <div className="space-y-2">
                    <label className="text-sm font-medium">Time Window (seconds)</label>
                    <Input
                      type="number"
                      value={editingRule.timeframe || ''}
                      onChange={(e) => setEditingRule({ ...editingRule, timeframe: parseInt(e.target.value) || undefined })}
                      placeholder="Leave empty for immediate"
                    />
                  </div>
                </div>

                {/* Conditions Preview */}
                <div className="space-y-2">
                  <label className="text-sm font-medium">Conditions</label>
                  <div className="border rounded-md p-3 bg-muted/30">
                    <p className="text-sm text-muted-foreground mb-2">
                      In production mode, this would show a visual condition builder.
                    </p>
                    {(editingRule.conditions || []).map((cond, idx) => (
                      <div key={idx} className="flex items-center gap-2 text-sm mb-1">
                        <code className="font-mono text-xs bg-background px-1 rounded">{cond.field}</code>
                        <span className="text-muted-foreground text-xs">{cond.operator}</span>
                        <code className="font-mono text-xs bg-background px-1 rounded">"{cond.value}"</code>
                      </div>
                    ))}
                    {(editingRule.conditions || []).length === 0 && (
                      <p className="text-xs text-muted-foreground italic">No conditions defined</p>
                    )}
                  </div>
                </div>
              </div>
            )}

            <DialogFooter>
              <Button variant="outline" onClick={() => setEditingRule(null)}>
                Cancel
              </Button>
              <Button onClick={() => handleSaveRule({})}>
                <Save className="h-4 w-4 mr-2" />
                {isCreateMode ? 'Create Rule' : 'Save Changes'}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      </div>
    </TooltipProvider>
  );
}

export default CorrelationRules;
