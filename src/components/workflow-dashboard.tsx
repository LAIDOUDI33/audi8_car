'use client';

import React, { useState, useEffect, useCallback } from 'react';
import { 
  Zap, Play, Pause, Trash2, Edit3, Copy, Plus, Search, Filter,
  Clock, CheckCircle2, XCircle, AlertCircle, ChevronRight, ChevronDown,
  Settings, Calendar, History, Layout, GitBranch, Workflow, Server,
  FileText, Download, Upload, Eye, RefreshCw, MoreVertical,
  ArrowRight, Circle, Square, Diamond, Timer, Variable, Webhook,
  Shield, Cloud, Radio, Lock, Bug, Target, Globe, Database, Cpu,
  Terminal, Key, Wifi, Usb, Camera, Fingerprint, BarChart3,
  Sparkles, AlertTriangle, Info, X, Save, RotateCcw, ExternalLink
} from 'lucide-react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from '@/components/ui/dialog';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Textarea } from '@/components/ui/textarea';
import { Switch } from '@/components/ui/switch';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Separator } from '@/components/ui/separator';
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from '@/components/ui/tooltip';

// Types
interface WorkflowNode {
  id: string;
  type: 'tool' | 'condition' | 'loop' | 'parallel' | 'delay' | 'variable' | 'notification';
  name: string;
  toolId?: string;
  config: Record<string, any>;
  position?: { x: number; y: number };
  nextNodes?: string[];
}

interface WorkflowConnection {
  id: string;
  sourceNodeId: string;
  targetNodeId: string;
  label?: string;
}

interface WorkflowDefinition {
  nodes: WorkflowNode[];
  connections: WorkflowConnection[];
  variables: any[];
  globalVariables: Record<string, any>;
}

interface Workflow {
  id: string;
  name: string;
  description: string;
  definition: WorkflowDefinition;
  trigger: {
    type: 'manual' | 'schedule' | 'webhook' | 'api' | 'event';
    schedule?: string;
    enabled: boolean;
  };
  status: 'draft' | 'active' | 'paused' | 'archived';
  createdAt: string;
  updatedAt: string;
  lastExecutedAt?: string;
  executionCount: number;
  tags: string[];
  icon?: string;
  category: string;
}

interface ExecutionLog {
  id: string;
  workflowId: string;
  workflowName: string;
  status: 'running' | 'completed' | 'failed' | 'cancelled' | 'timeout';
  startTime: string;
  endTime?: string;
  duration?: number;
  triggerType: string;
  steps: ExecutionStep[];
  error?: string;
}

interface ExecutionStep {
  nodeId: string;
  nodeName: string;
  status: 'pending' | 'running' | 'success' | 'failed' | 'skipped' | 'retrying';
  startTime: string;
  output?: Record<string, any>;
  error?: string;
  logs: string[];
}

interface Template {
  id: string;
  name: string;
  description: string;
  icon: string;
  category: string;
  tags: string[];
  nodeCount: number;
}

interface ToolAction {
  id: string;
  name: string;
  category: string;
  description: string;
  inputs: { name: string; type: string; required: boolean }[];
}

const WORKFLOW_PORT = 3180;

// Category icons mapping
const categoryIcons: Record<string, React.ReactNode> = {
  assessment: <Target className="w-4 h-4" />,
  pentest: <Bug className="w-4 h-4" />,
  web: <Globe className="w-4 h-4" />,
  cloud: <Cloud className="w-4 h-4" />,
  offensive: <Shield className="w-4 h-4" />,
  compliance: <FileText className="w-4 h-4" />,
  iot: <Radio className="w-4 h-4" />,
  response: <AlertTriangle className="w-4 h-4" />,
  custom: <Settings className="w-4 h-4" />
};

const statusColors: Record<string, string> = {
  draft: 'bg-gray-100 text-gray-700',
  active: 'bg-green-100 text-green-700',
  paused: 'bg-yellow-100 text-yellow-700',
  archived: 'bg-blue-100 text-blue-700'
};

const executionStatusColors: Record<string, string> = {
  running: 'bg-blue-100 text-blue-700 border-blue-300',
  completed: 'bg-green-100 text-green-700 border-green-300',
  failed: 'bg-red-100 text-red-700 border-red-300',
  cancelled: 'bg-gray-100 text-gray-700 border-gray-300',
  timeout: 'bg-orange-100 text-orange-700 border-orange-300'
};

const stepStatusColors: Record<string, string> = {
  pending: 'bg-gray-200',
  running: 'bg-blue-400 animate-pulse',
  success: 'bg-green-500',
  failed: 'bg-red-500',
  skipped: 'bg-yellow-400',
  retrying: 'bg-orange-400 animate-pulse'
};

export default function WorkflowDashboard() {
  const [activeTab, setActiveTab] = useState('workflows');
  const [workflows, setWorkflows] = useState<Workflow[]>([]);
  const [templates, setTemplates] = useState<Template[]>([]);
  const [tools, setTools] = useState<ToolAction[]>([]);
  const [executions, setExecutions] = useState<ExecutionLog[]>([]);
  const [selectedWorkflow, setSelectedWorkflow] = useState<Workflow | null>(null);
  const [isCreateDialogOpen, setIsCreateDialogOpen] = useState(false);
  const [isExecuteDialogOpen, setIsExecuteDialogOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');
  const [isLoading, setIsLoading] = useState(true);
  const [builderNodes, setBuilderNodes] = useState<WorkflowNode[]>([]);
  const [selectedNode, setSelectedNode] = useState<WorkflowNode | null>(null);

  // Fetch data
  const fetchWorkflows = useCallback(async () => {
    try {
      const res = await fetch(`/api/workflows/list?XTransformPort=${WORKFLOW_PORT}`);
      const data = await res.json();
      if (data.success) setWorkflows(data.data);
    } catch (error) {
      console.error('Failed to fetch workflows:', error);
    }
  }, []);

  const fetchTemplates = useCallback(async () => {
    try {
      const res = await fetch(`/api/templates/list?XTransformPort=${WORKFLOW_PORT}`);
      const data = await res.json();
      if (data.success) setTemplates(data.data);
    } catch (error) {
      console.error('Failed to fetch templates:', error);
    }
  }, []);

  const fetchTools = useCallback(async () => {
    try {
      const res = await fetch(`/api/actions/tools?XTransformPort=${WORKFLOW_PORT}`);
      const data = await res.json();
      if (data.success) setTools(data.data);
    } catch (error) {
      console.error('Failed to fetch tools:', error);
    }
  }, []);

  const fetchExecutions = useCallback(async () => {
    try {
      const res = await fetch(`/api/executions/list?limit=50&XTransformPort=${WORKFLOW_PORT}`);
      const data = await res.json();
      if (data.success) setExecutions(data.data);
    } catch (error) {
      console.error('Failed to fetch executions:', error);
    }
  }, []);

  useEffect(() => {
    const init = async () => {
      setIsLoading(true);
      await Promise.all([fetchWorkflows(), fetchTemplates(), fetchTools(), fetchExecutions()]);
      setIsLoading(false);
    };
    init();
  }, [fetchWorkflows, fetchTemplates, fetchTools, fetchExecutions]);

  // API calls
  const createWorkflow = async (workflowData: Partial<Workflow>) => {
    const res = await fetch(`/api/workflows/create?XTransformPort=${WORKFLOW_PORT}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(workflowData)
    });
    const data = await res.json();
    if (data.success) {
      setWorkflows(prev => [data.data, ...prev]);
      setIsCreateDialogOpen(false);
    }
    return data;
  };

  const executeWorkflow = async (id: string, variables?: Record<string, any>) => {
    const res = await fetch(`/api/workflows/${id}/execute?XTransformPort=${WORKFLOW_PORT}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ variables })
    });
    const data = await res.json();
    if (data.success) {
      setExecutions(prev => [data.data, ...prev]);
      fetchWorkflows(); // Update execution count
      setIsExecuteDialogOpen(false);
    }
    return data;
  };

  const deleteWorkflow = async (id: string) => {
    const res = await fetch(`/api/workflows/${id}?XTransformPort=${WORKFLOW_PORT}`, {
      method: 'DELETE'
    });
    const data = await res.json();
    if (data.success) {
      setWorkflows(prev => prev.filter(w => w.id !== id));
    }
    return data;
  };

  const importTemplate = async (templateId: string, customName?: string) => {
    const res = await fetch(`/api/templates/import?XTransformPort=${WORKFLOW_PORT}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ templateId, customName })
    });
    const data = await res.json();
    if (data.success) {
      setWorkflows(prev => [data.data, ...prev]);
      setActiveTab('workflows');
    }
    return data;
  };

  const duplicateWorkflow = async (id: string) => {
    const res = await fetch(`/api/workflows/${id}/duplicate?XTransformPort=${WORKFLOW_PORT}`, {
      method: 'POST'
    });
    const data = await res.json();
    if (data.success) {
      setWorkflows(prev => [data.data, ...prev]);
    }
    return data;
  };

  // Filtered workflows
  const filteredWorkflows = workflows.filter(w => {
    const matchesSearch = !searchQuery || 
      w.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
      w.description.toLowerCase().includes(searchQuery.toLowerCase()) ||
      w.tags.some(t => t.toLowerCase().includes(searchQuery.toLowerCase()));
    const matchesStatus = statusFilter === 'all' || w.status === statusFilter;
    return matchesSearch && matchesStatus;
  });

  // Workflow Builder Component
  const WorkflowBuilder = ({ workflow }: { workflow?: Workflow }) => {
    const [nodes, setNodes] = useState<WorkflowNode[]>(
      workflow?.definition.nodes || [
        { id: 'n1', type: 'tool', name: 'Start Node', toolId: 'port-scanner', config: {}, position: { x: 100, y: 150 } },
        { id: 'n2', type: 'tool', name: 'Second Node', toolId: 'web-scanner', config: {}, position: { x: 350, y: 150 } }
      ]
    );
    const [connections, setConnections] = useState<WorkflowConnection[]>(
      workflow?.definition.connections || [{ id: 'c1', sourceNodeId: 'n1', targetNodeId: 'n2' }]
    );
    const [draggingNode, setDraggingNode] = useState<string | null>(null);
    const [dragOffset, setDragOffset] = useState({ x: 0, y: 0 });
    const [showToolPalette, setShowToolPalette] = useState(true);

    const handleMouseDown = (e: React.MouseEvent, nodeId: string) => {
      const node = nodes.find(n => n.id === nodeId);
      if (node?.position) {
        setDraggingNode(nodeId);
        setDragOffset({
          x: e.clientX - node.position.x,
          y: e.clientY - node.position.y
        });
      }
    };

    const handleMouseMove = (e: React.MouseEvent) => {
      if (draggingNode) {
        setNodes(prev => prev.map(n => 
          n.id === draggingNode && n.position
            ? { ...n, position: { x: e.clientX - dragOffset.x, y: e.clientY - dragOffset.y } }
            : n
        ));
      }
    };

    const handleMouseUp = () => {
      setDraggingNode(null);
    };

    const addNode = (tool: ToolAction) => {
      const newNode: WorkflowNode = {
        id: `n${Date.now()}`,
        type: 'tool',
        name: tool.name,
        toolId: tool.id,
        config: {},
        position: { x: 200 + Math.random() * 400, y: 100 + Math.random() * 200 }
      };
      setNodes(prev => [...prev, newNode]);
    };

    const addConditionNode = () => {
      const newNode: WorkflowNode = {
        id: `n${Date.now()}`,
        type: 'condition',
        name: 'Condition',
        conditionConfig: {
          variable: '',
          operator: 'equals',
          value: '',
          truePath: '',
          falsePath: ''
        },
        position: { x: 300, y: 200 }
      };
      setNodes(prev => [...prev, newNode]);
    };

    const addParallelNode = () => {
      const newNode: WorkflowNode = {
        id: `n${Date.now()}`,
        type: 'parallel',
        name: 'Parallel Branch',
        parallelNodes: [],
        position: { x: 300, y: 200 }
      };
      setNodes(prev => [...prev, newNode]);
    };

    const deleteNode = (nodeId: string) => {
      setNodes(prev => prev.filter(n => n.id !== nodeId));
      setConnections(prev => prev.filter(c => c.sourceNodeId !== nodeId && c.targetNodeId !== nodeId));
    };

    const getNodeIcon = (type: string) => {
      switch (type) {
        case 'tool': return <Server className="w-5 h-5" />;
        case 'condition': return <Diamond className="w-5 h-5 rotate-45" />;
        case 'parallel': return <GitBranch className="w-5 h-5" />;
        case 'delay': return <Timer className="w-5 h-5" />;
        case 'variable': return <Variable className="w-5 h-5" />;
        default: return <Square className="w-5 h-5" />;
      }
    };

    const getNodeColor = (type: string) => {
      switch (type) {
        case 'tool': return 'bg-emerald-50 border-emerald-300 hover:border-emerald-500';
        case 'condition': return 'bg-amber-50 border-amber-300 hover:border-amber-500';
        case 'parallel': return 'bg-purple-50 border-purple-300 hover:border-purple-500';
        case 'delay': return 'bg-cyan-50 border-cyan-300 hover:border-cyan-500';
        default: return 'bg-gray-50 border-gray-300 hover:border-gray-500';
      }
    };

    // Render SVG connections
    const renderConnections = () => (
      <svg className="absolute inset-0 pointer-events-none" style={{ zIndex: 0 }}>
        <defs>
          <marker id="arrowhead" markerWidth="10" markerHeight="7" refX="9" refY="3.5" orient="auto">
            <polygon points="0 0, 10 3.5, 0 7" fill="#6b7280" />
          </marker>
        </defs>
        {connections.map(conn => {
          const source = nodes.find(n => n.id === conn.sourceNodeId);
          const target = nodes.find(n => n.id === conn.targetNodeId);
          if (!source?.position || !target?.position) return null;
          
          const x1 = source.position.x + 120;
          const y1 = source.position.y + 40;
          const x2 = target.position.x;
          const y2 = target.position.y + 40;
          
          return (
            <g key={conn.id}>
              <path
                d={`M ${x1} ${y1} C ${(x1 + x2) / 2} ${y1}, ${(x1 + x2) / 2} ${y2}, ${x2} ${y2}`}
                stroke="#6b7280"
                strokeWidth="2"
                fill="none"
                markerEnd="url(#arrowhead)"
              />
              {conn.label && (
                <text
                  x={(x1 + x2) / 2}
                  y={(y1 + y2) / 2 - 8}
                  textAnchor="middle"
                  fontSize="11"
                  fill="#6b7280"
                >
                  {conn.label}
                </text>
              )}
            </g>
          );
        })}
      </svg>
    );

    const toolsByCategory = tools.reduce((acc, tool) => {
      if (!acc[tool.category]) acc[tool.category] = [];
      acc[tool.category].push(tool);
      return acc;
    }, {} as Record<string, ToolAction[]>);

    return (
      <div className="flex h-[600px] border rounded-lg overflow-hidden">
        {/* Tool Palette */}
        <div className={`w-64 bg-gray-50 border-r p-4 overflow-y-auto transition-all ${showToolPalette ? '' : 'w-0 p-0 overflow-hidden'}`}>
          <div className="space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="font-semibold text-sm">Tool Palette</h3>
              <Button variant="ghost" size="sm" onClick={() => setShowToolPalette(false)}>
                <ChevronRight className="w-4 h-4" />
              </Button>
            </div>

            {/* Special Nodes */}
            <div className="space-y-2">
              <p className="text-xs font-medium text-muted-foreground uppercase">Flow Control</p>
              <Button variant="outline" size="sm" className="w-full justify-start gap-2" onClick={addConditionNode}>
                <Diamond className="w-4 h-4 rotate-45 text-amber-500" /> Condition
              </Button>
              <Button variant="outline" size="sm" className="w-full justify-start gap-2" onClick={addParallelNode}>
                <GitBranch className="w-4 h-4 text-purple-500" /> Parallel
              </Button>
            </div>

            <Separator />

            {/* Tools by Category */}
            <div className="space-y-3 max-h-[400px] overflow-y-auto">
              {Object.entries(toolsByCategory).map(([category, categoryTools]) => (
                <div key={category}>
                  <p className="text-xs font-medium text-muted-foreground capitalize mb-2">{category}</p>
                  <div className="space-y-1">
                    {categoryTools.slice(0, 6).map(tool => (
                      <button
                        key={tool.id}
                        onClick={() => addNode(tool)}
                        className="w-full text-left px-2 py-1.5 rounded text-xs hover:bg-white transition-colors flex items-center gap-2"
                      >
                        <Server className="w-3 h-3 text-emerald-500" />
                        <span className="truncate">{tool.name}</span>
                      </button>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Canvas */}
        <div 
          className="flex-1 relative bg-gray-50/50 overflow-hidden cursor-crosshair"
          onMouseMove={handleMouseMove}
          onMouseUp={handleMouseUp}
          onMouseLeave={handleMouseUp}
        >
          {!showToolPalette && (
            <Button
              variant="ghost"
              size="sm"
              className="absolute top-2 left-2 z-10"
              onClick={() => setShowToolPalette(true)}
            >
              <ChevronRight className="w-4 h-4 mr-1" /> Tools
            </Button>
          )}

          {renderConnections()}

          {/* Nodes */}
          {nodes.map(node => (
            <div
              key={node.id}
              className={`absolute cursor-move select-none ${getNodeColor(node.type)} border-2 rounded-lg p-3 min-w-[140px] shadow-sm transition-shadow hover:shadow-md ${
                selectedNode?.id === node.id ? 'ring-2 ring-primary ring-offset-2' : ''
              }`}
              style={{ left: node.position?.x || 0, top: node.position?.y || 0, zIndex: 1 }}
              onMouseDown={(e) => handleMouseDown(e, node.id)}
              onClick={() => setSelectedNode(node)}
            >
              <div className="flex items-start gap-2">
                <div className="text-gray-600 mt-0.5">{getNodeIcon(node.type)}</div>
                <div className="flex-1 min-w-0">
                  <p className="font-medium text-sm truncate">{node.name}</p>
                  <p className="text-xs text-muted-foreground truncate">{node.toolId || node.type}</p>
                </div>
                <Button
                  variant="ghost"
                  size="sm"
                  className="h-6 w-6 p-0 opacity-0 group-hover:opacity-100 hover:opacity-100"
                  onClick={(e) => { e.stopPropagation(); deleteNode(node.id); }}
                >
                  <X className="w-3 h-3" />
                </Button>
              </div>
              
              {/* Connection handles */}
              <div className="absolute right-0 top-1/2 -translate-y-1/2 translate-x-1/2 w-3 h-3 bg-gray-400 rounded-full border-2 border-white" />
              <div className="absolute left-0 top-1/2 -translate-y-1/2 -translate-x-1/2 w-3 h-3 bg-gray-400 rounded-full border-2 border-white" />
            </div>
          ))}

          {/* Empty state */}
          {nodes.length === 0 && (
            <div className="absolute inset-0 flex items-center justify-center">
              <div className="text-center space-y-3">
                <Layout className="w-12 h-12 mx-auto text-gray-300" />
                <p className="text-muted-foreground">Drag tools here to build your workflow</p>
                <Button onClick={() => setShowToolPalette(true)} variant="outline">
                  Open Tool Palette
                </Button>
              </div>
            </div>
          )}
        </div>

        {/* Node Configuration Panel */}
        {selectedNode && (
          <div className="w-72 bg-white border-l p-4 overflow-y-auto">
            <div className="flex items-center justify-between mb-4">
              <h3 className="font-semibold">Configure Node</h3>
              <Button variant="ghost" size="sm" onClick={() => setSelectedNode(null)}>
                <X className="w-4 h-4" />
              </Button>
            </div>

            <div className="space-y-4">
              <div>
                <label className="text-xs font-medium">Name</label>
                <Input
                  value={selectedNode.name}
                  onChange={(e) => {
                    const updated = { ...selectedNode, name: e.target.value };
                    setSelectedNode(updated);
                    setNodes(prev => prev.map(n => n.id === selectedNode.id ? updated : n));
                  }}
                  className="mt-1"
                />
              </div>

              {selectedNode.type === 'condition' && (
                <div className="space-y-3 p-3 bg-amber-50 rounded-lg">
                  <p className="text-xs font-medium text-amber-800">Condition Configuration</p>
                  <div>
                    <label className="text-xs">Variable</label>
                    <Input placeholder="${node.output.value}" className="mt-1 text-xs" />
                  </div>
                  <div>
                    <label className="text-xs">Operator</label>
                    <Select defaultValue="equals">
                      <SelectTrigger className="mt-1"><SelectValue /></SelectTrigger>
                      <SelectContent>
                        <SelectItem value="equals">Equals</SelectItem>
                        <SelectItem value="not_equals">Not Equals</SelectItem>
                        <SelectItem value="contains">Contains</SelectItem>
                        <SelectItem value="greater_than">Greater Than</SelectItem>
                        <SelectItem value="less_than">Less Than</SelectItem>
                        <SelectItem value="exists">Exists</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div>
                    <label className="text-xs">Value</label>
                    <Input placeholder="Comparison value" className="mt-1 text-xs" />
                  </div>
                </div>
              )}

              {selectedNode.type === 'tool' && selectedNode.toolId && (() => {
                const tool = tools.find(t => t.id === selectedNode.toolId);
                if (!tool) return null;
                return (
                  <div className="space-y-3 p-3 bg-emerald-50 rounded-lg">
                    <p className="text-xs font-medium text-emerald-800">Tool: {tool.name}</p>
                    <p className="text-xs text-emerald-600">{tool.description}</p>
                    {tool.inputs.map(input => (
                      <div key={input.name}>
                        <label className="text-xs">
                          {input.name}
                          {input.required && <span className="text-red-500 ml-1">*</span>}
                        </label>
                        <Input
                          placeholder={`${input.type}${input.required ? ' (required)' : ''}`}
                          className="mt-1 text-xs"
                          defaultValue={
                            input.name === 'url' ? '${url}' :
                            input.name === 'domain' ? '${domain}' :
                            input.name === 'target' ? '${target}' : ''
                          }
                          onChange={(e) => {
                            const updated = {
                              ...selectedNode,
                              config: { ...selectedNode.config, [input.name]: e.target.value }
                            };
                            setSelectedNode(updated);
                            setNodes(prev => prev.map(n => n.id === selectedNode.id ? updated : n));
                          }}
                        />
                      </div>
                    ))}
                  </div>
                );
              })()}

              {/* Retry Config */}
              <div className="space-y-2 p-3 bg-gray-50 rounded-lg">
                <p className="text-xs font-medium">Retry Configuration</p>
                <div className="grid grid-cols-2 gap-2">
                  <div>
                    <label className="text-xs">Max Retries</label>
                    <Input type="number" defaultValue="3" min="0" max="10" className="mt-1 text-xs" />
                  </div>
                  <div>
                    <label className="text-xs">Delay (ms)</label>
                    <Input type="number" defaultValue="1000" min="0" className="mt-1 text-xs" />
                  </div>
                </div>
              </div>
            </div>
          </div>
        )}
      </div>
    );
  };

  // Main render
  return (
    <TooltipProvider>
      <div className="min-h-screen bg-gradient-to-br from-slate-900 via-purple-900 to-slate-900 p-4 md:p-6">
        {/* Header */}
        <div className="mb-6">
          <div className="flex items-center gap-3 mb-2">
            <div className="p-2 bg-gradient-to-r from-amber-500 to-orange-500 rounded-lg">
              <Zap className="w-6 h-6 text-white" />
            </div>
            <div>
              <h1 className="text-2xl md:text-3xl font-bold text-white">Workflow Automation</h1>
              <p className="text-gray-400 text-sm">Chain security tools together in automated pipelines</p>
            </div>
          </div>
          
          {/* Stats bar */}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mt-4">
            <Card className="bg-white/10 border-white/20 backdrop-blur">
              <CardContent className="p-3 flex items-center gap-3">
                <div className="p-2 bg-green-500/20 rounded-lg">
                  <Workflow className="w-4 h-4 text-green-400" />
                </div>
                <div>
                  <p className="text-lg font-bold text-white">{workflows.length}</p>
                  <p className="text-xs text-gray-400">Workflows</p>
                </div>
              </CardContent>
            </Card>
            <Card className="bg-white/10 border-white/20 backdrop-blur">
              <CardContent className="p-3 flex items-center gap-3">
                <div className="p-2 bg-blue-500/20 rounded-lg">
                  <Play className="w-4 h-4 text-blue-400" />
                </div>
                <div>
                  <p className="text-lg font-bold text-white">{executions.filter(e => e.status === 'running').length}</p>
                  <p className="text-xs text-gray-400">Running</p>
                </div>
              </CardContent>
            </Card>
            <Card className="bg-white/10 border-white/20 backdrop-blur">
              <CardContent className="p-3 flex items-center gap-3">
                <div className="p-2 bg-emerald-500/20 rounded-lg">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                </div>
                <div>
                  <p className="text-lg font-bold text-white">{executions.filter(e => e.status === 'completed').length}</p>
                  <p className="text-xs text-gray-400">Completed</p>
                </div>
              </CardContent>
            </Card>
            <Card className="bg-white/10 border-white/20 backdrop-blur">
              <CardContent className="p-3 flex items-center gap-3">
                <div className="p-2 bg-purple-500/20 rounded-lg">
                  <Server className="w-4 h-4 text-purple-400" />
                </div>
                <div>
                  <p className="text-lg font-bold text-white">{tools.length}</p>
                  <p className="text-xs text-gray-400">Tools</p>
                </div>
              </CardContent>
            </Card>
          </div>
        </div>

        {/* Main Content */}
        <Card className="bg-white/95 backdrop-blur shadow-xl">
          <Tabs value={activeTab} onValueChange={setActiveTab} className="w-full">
            <TabsList className="grid w-full grid-cols-5 bg-gray-100 p-1 rounded-lg">
              <TabsTrigger value="workflows" className="gap-2 data-[state=active]:bg-white">
                <Layout className="w-4 h-4" /> Workflows
              </TabsTrigger>
              <TabsTrigger value="builder" className="gap-2 data-[state=active]:bg-white">
                <GitBranch className="w-4 h-4" /> Builder
              </TabsTrigger>
              <TabsTrigger value="templates" className="gap-2 data-[state=active]:bg-white">
                <Sparkles className="w-4 h-4" /> Templates
              </TabsTrigger>
              <TabsTrigger value="history" className="gap-2 data-[state=active]:bg-white">
                <History className="w-4 h-4" /> History
              </TabsTrigger>
              <TabsTrigger value="scheduler" className="gap-2 data-[state=active]:bg-white">
                <Calendar className="w-4 h-4" /> Scheduler
              </TabsTrigger>
            </TabsList>

            {/* WORKFLOWS TAB */}
            <TabsContent value="workflows" className="p-4 md:p-6">
              <div className="flex flex-col md:flex-row gap-4 mb-6">
                <div className="flex-1 relative">
                  <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-gray-400" />
                  <Input
                    placeholder="Search workflows..."
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    className="pl-10"
                  />
                </div>
                <Select value={statusFilter} onValueChange={setStatusFilter}>
                  <SelectTrigger className="w-40">
                    <Filter className="w-4 h-4 mr-2" />
                    <SelectValue placeholder="Status" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All Status</SelectItem>
                    <SelectItem value="active">Active</SelectItem>
                    <SelectItem value="draft">Draft</SelectItem>
                    <SelectItem value="paused">Paused</SelectItem>
                    <SelectItem value="archived">Archived</SelectItem>
                  </SelectContent>
                </Select>
                <Dialog open={isCreateDialogOpen} onOpenChange={setIsCreateDialogOpen}>
                  <DialogTrigger asChild>
                    <Button className="gap-2">
                      <Plus className="w-4 h-4" /> New Workflow
                    </Button>
                  </DialogTrigger>
                  <DialogContent className="max-w-md">
                    <DialogHeader>
                      <DialogTitle>Create New Workflow</DialogTitle>
                      <DialogDescription>Start building your automated security pipeline</DialogDescription>
                    </DialogHeader>
                    <form onSubmit={(e) => {
                      e.preventDefault();
                      const formData = new FormData(e.currentTarget);
                      createWorkflow({
                        name: formData.get('name') as string,
                        description: formData.get('description') as string,
                        category: formData.get('category') as string,
                        tags: (formData.get('tags') as string)?.split(',').map(t => t.trim()).filter(Boolean),
                        definition: { nodes: [], connections: [], variables: [], globalVariables: {} }
                      });
                    }} className="space-y-4">
                      <div>
                        <label className="text-sm font-medium">Name *</label>
                        <Input name="name" placeholder="My Security Workflow" required className="mt-1" />
                      </div>
                      <div>
                        <label className="text-sm font-medium">Description</label>
                        <Textarea name="description" placeholder="What does this workflow do?" className="mt-1" rows={3} />
                      </div>
                      <div>
                        <label className="text-sm font-medium">Category</label>
                        <Select name="category" defaultValue="custom">
                          <SelectTrigger className="mt-1"><SelectValue /></SelectTrigger>
                          <SelectContent>
                            <SelectItem value="assessment">Assessment</SelectItem>
                            <SelectItem value="pentest">Penetration Test</SelectItem>
                            <SelectItem value="web">Web Application</SelectItem>
                            <SelectItem value="cloud">Cloud Security</SelectItem>
                            <SelectItem value="offensive">Offensive</SelectItem>
                            <SelectItem value="compliance">Compliance</SelectItem>
                            <SelectItem value="iot">IoT Security</SelectItem>
                            <SelectItem value="custom">Custom</SelectItem>
                          </SelectContent>
                        </Select>
                      </div>
                      <div>
                        <label className="text-sm font-medium">Tags (comma-separated)</label>
                        <Input name="tags" placeholder="security, automation, pentest" className="mt-1" />
                      </div>
                      <Button type="submit" className="w-full">Create Workflow</Button>
                    </form>
                  </DialogContent>
                </Dialog>
              </div>

              {isLoading ? (
                <div className="flex items-center justify-center py-12">
                  <RefreshCw className="w-8 h-8 animate-spin text-gray-400" />
                </div>
              ) : filteredWorkflows.length === 0 ? (
                <div className="text-center py-12">
                  <Workflow className="w-16 h-16 mx-auto text-gray-300 mb-4" />
                  <h3 className="text-lg font-semibold text-gray-600 mb-2">No workflows found</h3>
                  <p className="text-gray-500 mb-4">Create a new workflow or import from templates</p>
                  <Button onClick={() => setActiveTab('templates')} variant="outline">
                    Browse Templates
                  </Button>
                </div>
              ) : (
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                  {filteredWorkflows.map(workflow => (
                    <Card key={workflow.id} className="hover:shadow-lg transition-all duration-200 group border-l-4 border-l-amber-500">
                      <CardHeader className="pb-3">
                        <div className="flex items-start justify-between">
                          <div className="flex items-center gap-2">
                            <span className="text-2xl">{workflow.icon || '⚡'}</span>
                            <div>
                              <CardTitle className="text-base">{workflow.name}</CardTitle>
                              <CardDescription className="line-clamp-2">{workflow.description}</CardDescription>
                            </div>
                          </div>
                          <Badge className={statusColors[workflow.status]}>{workflow.status}</Badge>
                        </div>
                      </CardHeader>
                      <CardContent className="pt-0">
                        <div className="flex items-center gap-2 mb-3 text-xs text-gray-500">
                          <span className="flex items-center gap-1">
                            {categoryIcons[workflow.category]}
                            {workflow.category}
                          </span>
                          <span>•</span>
                          <span>{workflow.definition.nodes?.length || 0} nodes</span>
                          <span>•</span>
                          <span>{workflow.executionCount} runs</span>
                        </div>
                        
                        <div className="flex flex-wrap gap-1 mb-4">
                          {workflow.tags.slice(0, 3).map(tag => (
                            <Badge key={tag} variant="secondary" className="text-xs">{tag}</Badge>
                          ))}
                          {workflow.tags.length > 3 && (
                            <Badge variant="secondary" className="text-xs">+{workflow.tags.length - 3}</Badge>
                          )}
                        </div>

                        <div className="flex gap-2 opacity-0 group-hover:opacity-100 transition-opacity">
                          <Dialog open={isExecuteDialogOpen && selectedWorkflow?.id === workflow.id} onOpenChange={(open) => {
                            setIsExecuteDialogOpen(open);
                            if (open) setSelectedWorkflow(workflow);
                          }}>
                            <DialogTrigger asChild>
                              <Button size="sm" className="flex-1 gap-1" variant="default">
                                <Play className="w-3 h-3" /> Run
                              </Button>
                            </DialogTrigger>
                            <DialogContent>
                              <DialogHeader>
                                <DialogTitle>Execute: {workflow.name}</DialogTitle>
                                <DialogDescription>Configure variables before running</DialogDescription>
                              </DialogHeader>
                              <div className="space-y-4">
                                <p className="text-sm text-muted-foreground">Global Variables:</p>
                                {Object.entries(workflow.definition.globalVariables || {}).length > 0 ? (
                                  Object.entries(workflow.definition.globalVariables).map(([key, value]) => (
                                    <div key={key}>
                                      <label className="text-sm font-medium">${key}</label>
                                      <Input
                                        defaultValue={value as string}
                                        onChange={(e) => {
                                          workflow.definition.globalVariables[key] = e.target.value;
                                        }}
                                        className="mt-1"
                                      />
                                    </div>
                                  ))
                                ) : (
                                  <p className="text-sm text-muted-foreground italic">No global variables defined</p>
                                )}
                                <Button
                                  onClick={() => executeWorkflow(workflow.id, workflow.definition.globalVariables)}
                                  className="w-full gap-2"
                                >
                                  <Play className="w-4 h-4" /> Start Execution
                                </Button>
                              </div>
                            </DialogContent>
                          </Dialog>
                          
                          <Button size="sm" variant="outline" className="gap-1" onClick={() => {
                            setSelectedWorkflow(workflow);
                            setActiveTab('builder');
                          }}>
                            <Edit3 className="w-3 h-3" />
                          </Button>
                          
                          <Button size="sm" variant="outline" className="gap-1" onClick={() => duplicateWorkflow(workflow.id)}>
                            <Copy className="w-3 h-3" />
                          </Button>
                          
                          <Button size="sm" variant="destructive" className="gap-1" onClick={() => deleteWorkflow(workflow.id)}>
                            <Trash2 className="w-3 h-3" />
                          </Button>
                        </div>
                      </CardContent>
                    </Card>
                  ))}
                </div>
              )}
            </TabsContent>

            {/* BUILDER TAB */}
            <TabsContent value="builder" className="p-4 md:p-6">
              <div className="mb-4 flex items-center justify-between">
                <div>
                  <h2 className="text-xl font-semibold">Visual Workflow Builder</h2>
                  <p className="text-sm text-gray-500">Drag and drop tools to create automated security pipelines</p>
                </div>
                <div className="flex gap-2">
                  <Button variant="outline" className="gap-2">
                    <Eye className="w-4 h-4" /> Preview
                  </Button>
                  <Button className="gap-2">
                    <Save className="w-4 h-4" /> Save Workflow
                  </Button>
                </div>
              </div>
              
              <WorkflowBuilder workflow={selectedWorkflow || undefined} />
            </TabsContent>

            {/* TEMPLATES TAB */}
            <TabsContent value="templates" className="p-4 md:p-6">
              <div className="mb-6">
                <h2 className="text-xl font-semibold mb-2">Workflow Templates</h2>
                <p className="text-sm text-gray-500">Pre-built security workflows for common use cases</p>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-4">
                {templates.map(template => (
                  <Card key={template.id} className="hover:shadow-lg transition-all group overflow-hidden">
                    <div className="h-24 bg-gradient-to-br from-amber-100 to-orange-100 flex items-center justify-center">
                      <span className="text-5xl">{template.icon}</span>
                    </div>
                    <CardHeader className="pb-2">
                      <div className="flex items-start justify-between">
                        <CardTitle className="text-base">{template.name}</CardTitle>
                        <Badge variant="secondary" className="text-xs">{template.nodeCount} nodes</Badge>
                      </div>
                      <CardDescription className="line-clamp-2 text-xs">{template.description}</CardDescription>
                    </CardHeader>
                    <CardContent className="pt-0">
                      <div className="flex flex-wrap gap-1 mb-3">
                        {template.tags.map(tag => (
                          <Badge key={tag} variant="outline" className="text-xs">{tag}</Badge>
                        ))}
                      </div>
                      <Button
                        size="sm"
                        className="w-full gap-2"
                        onClick={() => importTemplate(template.id)}
                      >
                        <Plus className="w-4 h-4" /> Use Template
                      </Button>
                    </CardContent>
                  </Card>
                ))}
              </div>
            </TabsContent>

            {/* HISTORY TAB */}
            <TabsContent value="history" className="p-4 md:p-6">
              <div className="flex items-center justify-between mb-6">
                <div>
                  <h2 className="text-xl font-semibold">Execution History</h2>
                  <p className="text-sm text-gray-500">View past workflow executions and their results</p>
                </div>
                <Button variant="outline" className="gap-2" onClick={fetchExecutions}>
                  <RefreshCw className="w-4 h-4" /> Refresh
                </Button>
              </div>

              {executions.length === 0 ? (
                <div className="text-center py-12">
                  <History className="w-16 h-16 mx-auto text-gray-300 mb-4" />
                  <h3 className="text-lg font-semibold text-gray-600 mb-2">No execution history</h3>
                  <p className="text-gray-500">Run a workflow to see its execution history here</p>
                </div>
              ) : (
                <div className="space-y-3">
                  {executions.map(execution => (
                    <Card key={execution.id} className="overflow-hidden">
                      <div className={`h-1 ${execution.status === 'completed' ? 'bg-green-500' : execution.status === 'failed' ? 'bg-red-500' : execution.status === 'running' ? 'bg-blue-500' : 'bg-gray-400'}`} />
                      <CardContent className="p-4">
                        <div className="flex items-center justify-between mb-3">
                          <div className="flex items-center gap-3">
                            <Badge className={executionStatusColors[execution.status]} variant="outline">
                              {execution.status === 'running' && <RefreshCw className="w-3 h-3 mr-1 animate-spin" />}
                              {execution.status === 'completed' && <CheckCircle2 className="w-3 h-3 mr-1" />}
                              {execution.status === 'failed' && <XCircle className="w-3 h-3 mr-1" />}
                              {execution.status}
                            </Badge>
                            <span className="font-medium">{execution.workflowName}</span>
                          </div>
                          <div className="flex items-center gap-3 text-sm text-gray-500">
                            <span className="flex items-center gap-1">
                              <Clock className="w-3 h-3" />
                              {new Date(execution.startTime).toLocaleString()}
                            </span>
                            {execution.duration && <span>{(execution.duration / 1000).toFixed(1)}s</span>}
                          </div>
                        </div>

                        {execution.steps.length > 0 && (
                          <div className="border rounded-lg p-3 bg-gray-50">
                            <p className="text-xs font-medium text-gray-500 mb-2">Steps ({execution.steps.length})</p>
                            <div className="flex flex-wrap gap-2">
                              {execution.steps.map((step, idx) => (
                                <Tooltip key={step.nodeId}>
                                  <TooltipTrigger asChild>
                                    <div className={`flex items-center gap-1 px-2 py-1 rounded text-xs ${stepStatusColors[step.status]} text-white`}>
                                      <Circle className="w-2 h-2 fill-current" />
                                      {step.nodeName}
                                    </div>
                                  </TooltipTrigger>
                                  <TooltipContent side="bottom" className="max-w-xs">
                                    <div className="space-y-1">
                                      <p className="font-medium">{step.nodeName}</p>
                                      <p className="text-xs">Status: {step.status}</p>
                                      {step.error && <p className="text-xs text-red-500">Error: {step.error}</p>}
                                      {step.logs.length > 0 && (
                                        <div className="text-xs bg-black/90 text-green-400 p-2 rounded mt-1 max-h-20 overflow-y-auto">
                                          {step.logs.slice(-3).map((log, i) => (
                                            <p key={i}>{log}</p>
                                          ))}
                                        </div>
                                      )}
                                    </div>
                                  </TooltipContent>
                                </Tooltip>
                              ))}
                            </div>
                          </div>
                        )}

                        {execution.error && (
                          <div className="mt-3 p-3 bg-red-50 border border-red-200 rounded-lg">
                            <p className="text-sm text-red-700 font-medium">Error:</p>
                            <p className="text-sm text-red-600">{execution.error}</p>
                          </div>
                        )}
                      </CardContent>
                    </Card>
                  ))}
                </div>
              )}
            </TabsContent>

            {/* SCHEDULER TAB */}
            <TabsContent value="scheduler" className="p-4 md:p-6">
              <div className="mb-6">
                <h2 className="text-xl font-semibold mb-2">Schedule Manager</h2>
                <p className="text-sm text-gray-500">Manage scheduled workflow runs with cron expressions</p>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                {/* Scheduled Workflows List */}
                <Card>
                  <CardHeader>
                    <CardTitle className="text-base flex items-center gap-2">
                      <Calendar className="w-4 h-4" /> Active Schedules
                    </CardTitle>
                  </CardHeader>
                  <CardContent>
                    <div className="space-y-3">
                      {workflows.filter(w => w.trigger.type === 'schedule').map(workflow => (
                        <div key={workflow.id} className="flex items-center justify-between p-3 border rounded-lg">
                          <div className="flex items-center gap-3">
                            <Switch checked={workflow.trigger.enabled} />
                            <div>
                              <p className="font-medium text-sm">{workflow.name}</p>
                              <code className="text-xs bg-gray-100 px-1 rounded">{workflow.trigger.schedule}</code>
                            </div>
                          </div>
                          <Button variant="ghost" size="sm">
                            <Settings className="w-4 h-4" />
                          </Button>
                        </div>
                      ))}
                      
                      {workflows.filter(w => w.trigger.type === 'schedule').length === 0 && (
                        <p className="text-sm text-gray-500 text-center py-4">No scheduled workflows</p>
                      )}
                    </div>
                  </CardContent>
                </Card>

                {/* Create Schedule */}
                <Card>
                  <CardHeader>
                    <CardTitle className="text-base flex items-center gap-2">
                      <Plus className="w-4 h-4" /> Schedule Workflow
                    </CardTitle>
                  </CardHeader>
                  <CardContent>
                    <div className="space-y-4">
                      <div>
                        <label className="text-sm font-medium">Select Workflow</label>
                        <Select>
                          <SelectTrigger className="mt-1"><SelectValue placeholder="Choose a workflow..." /></SelectTrigger>
                          <SelectContent>
                            {workflows.map(w => (
                              <SelectItem key={w.id} value={w.id}>{w.name}</SelectItem>
                            ))}
                          </SelectContent>
                        </Select>
                      </div>
                      
                      <div>
                        <label className="text-sm font-medium">Cron Expression</label>
                        <Input placeholder="0 2 * * *" className="mt-1" />
                        <p className="text-xs text-gray-500 mt-1">Format: minute hour day month weekday</p>
                      </div>

                      <div className="grid grid-cols-2 gap-2">
                        <Button variant="outline" size="sm" onClick={() => {}}>Daily at Midnight</Button>
                        <Button variant="outline" size="sm" onClick={() => {}}>Every Hour</Button>
                        <Button variant="outline" size="sm" onClick={() => {}}>Weekly Sunday</Button>
                        <Button variant="outline" size="sm" onClick={() => {}}>Monthly 1st</Button>
                      </div>

                      <Button className="w-full gap-2">
                        <Calendar className="w-4 h-4" /> Create Schedule
                      </Button>
                    </div>
                  </CardContent>
                </Card>
              </div>

              {/* Cron Reference */}
              <Card className="mt-6">
                <CardHeader>
                  <CardTitle className="text-base">Cron Expression Reference</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-sm">
                    <div>
                      <p className="font-medium mb-2">Common Schedules</p>
                      <ul className="space-y-1 text-gray-600">
                        <li><code className="bg-gray-100 px-1">* * * * *</code> Every minute</li>
                        <li><code className="bg-gray-100 px-1">0 * * * *</code> Every hour</li>
                        <li><code className="bg-gray-100 px-1">0 0 * * *</code> Daily midnight</li>
                        <li><code className="bg-gray-100 px-1">0 0 * * 0</code> Weekly Sunday</li>
                        <li><code className="bg-gray-100 px-1">0 0 1 * *</code> Monthly 1st</li>
                      </ul>
                    </div>
                    <div>
                      <p className="font-medium mb-2">Field Order</p>
                      <ul className="space-y-1 text-gray-600">
                        <li><strong>Minute:</strong> 0-59</li>
                        <li><strong>Hour:</strong> 0-23</li>
                        <li><strong>Day:</strong> 1-31</li>
                        <li><strong>Month:</strong> 1-12</li>
                        <li><strong>Weekday:</strong> 0-6 (Sun-Sat)</li>
                      </ul>
                    </div>
                    <div>
                      <p className="font-medium mb-2">Special Characters</p>
                      <ul className="space-y-1 text-gray-600">
                        <li><strong>*</strong> Any value</li>
                        <li><strong>,</strong> Value list</li>
                        <li><strong>-</strong> Range</li>
                        <li><strong>/</strong> Step values</li>
                      </ul>
                    </div>
                  </div>
                </CardContent>
              </Card>
            </TabsContent>
          </Tabs>
        </Card>
      </div>
    </TooltipProvider>
  );
}
