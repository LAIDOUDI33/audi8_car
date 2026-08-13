'use client';

/**
 * Service Manager Component
 * 
 * Provides a UI panel to start, stop, and monitor all 33 mini-security-scanner services
 * Features:
 * - Service status indicators (running/stopped)
 * - Start/Stop/Restart buttons for individual services
 * - Start All / Stop All bulk actions
 * - Category filtering
 * - Real-time status updates
 * - Windows startup command generation
 */

import React, { useState, useEffect, useCallback, useMemo } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Separator } from '@/components/ui/separator';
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
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from '@/components/ui/dialog';
import {
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from '@/components/ui/tabs';
import {
  Play,
  Square,
  RefreshCw,
  CheckCircle2,
  XCircle,
  Loader2,
  Server,
  Wifi,
  WifiOff,
  AlertTriangle,
  Terminal,
  Copy,
  ExternalLink,
  Filter,
  Grid3X3,
  List,
  Power,
  PowerOff,
  RotateCcw,
  Info,
  ChevronDown,
  ChevronRight,
  Shield,
  Globe,
  Bug,
  Lock,
  Database,
  Cloud,
  Container,
  Search,
  Radar,
  Crosshair,
  Fingerprint,
  Key,
  Sword,
} from 'lucide-react';

// ============================================================================
// TYPES
// ============================================================================

interface ServiceInfo {
  name: string;
  port: number;
  category: string;
  description: string;
  folderName: string;
  status: 'running' | 'stopped' | 'starting' | 'stopping' | 'error';
  pid?: number;
  startedAt?: Date;
  portInUse?: boolean;
}

interface ServicesResponse {
  services: ServiceInfo[];
  summary: {
    total: number;
    running: number;
    stopped: number;
    categories: string[];
  };
}

interface ActionResponse {
  success: boolean;
  message: string;
  command?: string;
  results?: Array<{ name: string; success: boolean; message: string }>;
  summary?: { total: number; succeeded: number; failed: number };
}

// ============================================================================
// CATEGORY CONFIGURATION
// ============================================================================

const CATEGORY_CONFIG: Record<string, { icon: React.ReactNode; color: string; label: string }> = {
  reconnaissance: { icon: <Radar className="w-4 h-4" />, color: 'bg-blue-500', label: 'Reconnaissance' },
  web: { icon: <Globe className="w-4 h-4" />, color: 'bg-orange-500', label: 'Web Security' },
  database: { icon: <Database className="w-4 h-4" />, color: 'bg-green-500', label: 'Database' },
  auth: { icon: <Lock className="w-4 h-4" />, color: 'bg-purple-500', label: 'Authentication' },
  api: { icon: <Terminal className="w-4 h-4" />, color: 'bg-cyan-500', label: 'API Security' },
  attack: { icon: <Crosshair className="w-4 h-4" />, color: 'bg-red-500', label: 'Attack Tools' },
  exploitation: { icon: <Sword className="w-4 h-4" />, color: 'bg-rose-600', label: 'Exploitation' },
  verification: { icon: <CheckCircle2 className="w-4 h-4" />, color: 'bg-teal-500', label: 'Verification' },
  analysis: { icon: <Search className="w-4 h-4" />, color: 'bg-indigo-500', label: 'Analysis' },
  testing: { icon: <Bug className="w-4 h-4" />, color: 'bg-yellow-500', label: 'Testing' },
  container: { icon: <Container className="w-4 h-4" />, color: 'bg-sky-500', label: 'Container' },
  cloud: { icon: <Cloud className="w-4 h-4" />, color: 'bg-violet-500', label: 'Cloud' },
  compliance: { icon: <Shield className="w-4 h-4" />, color: 'bg-emerald-500', label: 'Compliance' },
  network: { icon: <Wifi className="w-4 h-4" />, color: 'bg-lime-500', label: 'Network' },
  'active-directory': { icon: <Key className="w-4 h-4" />, color: 'bg-amber-700', label: 'Active Directory' },
};

// ============================================================================
// MAIN COMPONENT
// ============================================================================

export function ServiceManager() {
  // State
  const [services, setServices] = useState<ServiceInfo[]>([]);
  const [summary, setSummary] = useState<{ total: number; running: number; stopped: number; categories: string[] }>({
    total: 0,
    running: 0,
    stopped: 0,
    categories: [],
  });
  const [loading, setLoading] = useState(true);
  const [actionLoading, setActionLoading] = useState<string | null>(null);
  const [selectedCategory, setSelectedCategory] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [viewMode, setViewMode] = useState<'grid' | 'list'>('grid');
  const [expandedService, setExpandedService] = useState<string | null>(null);
  const [showCommandDialog, setShowCommandDialog] = useState(false);
  const [commandToCopy, setCommandToCopy] = useState('');
  const [lastAction, setLastAction] = useState<ActionResponse | null>(null);
  const [autoRefresh, setAutoRefresh] = useState(false);

  // Fetch services status
  const fetchServices = useCallback(async () => {
    try {
      const response = await fetch('/api/services');
      if (response.ok) {
        const data: ServicesResponse = await response.json();
        setServices(data.services);
        setSummary(data.summary);
      }
    } catch (error) {
      console.error('Failed to fetch services:', error);
    } finally {
      setLoading(false);
    }
  }, []);

  // Initial fetch and auto-refresh
  useEffect(() => {
    fetchServices();
  }, [fetchServices]);

  useEffect(() => {
    if (!autoRefresh) return;
    const interval = setInterval(fetchServices, 5000);
    return () => clearInterval(interval);
  }, [autoRefresh, fetchServices]);

  // Perform action on service(s)
  const performAction = async (action: 'start' | 'stop' | 'restart', serviceName?: string) => {
    setActionLoading(serviceName || 'all');
    
    try {
      const response = await fetch('/api/services', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action, service: serviceName || 'all' }),
      });
      
      if (response.ok) {
        const result: ActionResponse = await response.json();
        setLastAction(result);
        
        // Refresh status after a delay for services to start/stop
        setTimeout(fetchServices, serviceName ? 2000 : 4000);
      }
    } catch (error) {
      console.error('Action failed:', error);
    } finally {
      setActionLoading(null);
    }
  };

  // Generate startup command for manual execution
  const generateCommand = (serviceName: string) => {
    return `cd mini-services\\${serviceName} && bun run index.ts`;
  };

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
  };

  // Filtered services
  const filteredServices = useMemo(() => {
    let filtered = services;
    
    if (selectedCategory !== 'all') {
      filtered = filtered.filter(s => s.category === selectedCategory);
    }
    
    if (searchQuery) {
      const query = searchQuery.toLowerCase();
      filtered = filtered.filter(s =>
        s.name.toLowerCase().includes(query) ||
        s.description.toLowerCase().includes(query) ||
        s.port.toString().includes(query)
      );
    }
    
    return filtered;
  }, [services, selectedCategory, searchQuery]);

  // Group services by category
  const groupedServices = useMemo(() => {
    const groups: Record<string, ServiceInfo[]> = {};
    filteredServices.forEach(service => {
      if (!groups[service.category]) {
        groups[service.category] = [];
      }
      groups[service.category].push(service);
    });
    return groups;
  }, [filteredServices]);

  // Status badge component
  const StatusBadge = ({ status }: { status: string }) => {
    switch (status) {
      case 'running':
        return (
          <Badge variant="default" className="bg-green-500 hover:bg-green-600">
            <CheckCircle2 className="w-3 h-3 mr-1" />
            Running
          </Badge>
        );
      case 'starting':
        return (
          <Badge variant="secondary" className="bg-blue-500 text-white">
            <Loader2 className="w-3 h-3 mr-1 animate-spin" />
            Starting
          </Badge>
        );
      case 'stopping':
        return (
          <Badge variant="secondary" className="bg-yellow-500 text-white">
            <Loader2 className="w-3 h-3 mr-1 animate-spin" />
            Stopping
          </Badge>
        );
      case 'error':
        return (
          <Badge variant="destructive">
            <AlertTriangle className="w-3 h-3 mr-1" />
            Error
          </Badge>
        );
      default:
        return (
          <Badge variant="outline" className="text-gray-500">
            <XCircle className="w-3 h-3 mr-1" />
            Stopped
          </Badge>
        );
    }
  };

  // Service card component
  const ServiceCard = ({ service }: { service: ServiceInfo }) => {
    const isExpanded = expandedService === service.name;
    const categoryConfig = CATEGORY_CONFIG[service.category] || { icon: <Server />, color: 'bg-gray-500', label: service.category };
    const isLoading = actionLoading === service.name;

    return (
      <Card className={`transition-all duration-200 hover:shadow-md ${
        service.status === 'running' ? 'border-green-200 bg-green-50/50 dark:border-green-900 dark:bg-green-950/20' : ''
      }`}>
        <CardHeader className="pb-3 pt-4 px-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 min-w-0">
              <div className={`p-1.5 rounded-md text-white ${categoryConfig.color}`}>
                {categoryConfig.icon}
              </div>
              <div className="min-w-0">
                <CardTitle className="text-sm font-semibold truncate">{service.name}</CardTitle>
                <CardDescription className="text-xs truncate">{service.description}</CardDescription>
              </div>
            </div>
            <StatusBadge status={service.status} />
          </div>
        </CardHeader>
        
        <CardContent className="px-4 pb-4">
          {/* Port info */}
          <div className="flex items-center justify-between mb-3">
            <span className="text-xs text-muted-foreground flex items-center gap-1">
              <Server className="w-3 h-3" />
              Port: {service.port}
            </span>
            <span className="text-xs text-muted-foreground">
              {categoryConfig.label}
            </span>
          </div>

          {/* Action buttons */}
          <div className="flex items-center gap-2">
            {service.status === 'running' || service.status === 'starting' ? (
              <>
                <Button
                  size="sm"
                  variant="outline"
                  className="flex-1 text-xs h-8"
                  onClick={() => performAction('restart', service.name)}
                  disabled={isLoading}
                >
                  {isLoading ? (
                    <Loader2 className="w-3 h-3 mr-1 animate-spin" />
                  ) : (
                    <RotateCcw className="w-3 h-3 mr-1" />
                  )}
                  Restart
                </Button>
                <Button
                  size="sm"
                  variant="destructive"
                  className="flex-1 text-xs h-8"
                  onClick={() => performAction('stop', service.name)}
                  disabled={isLoading}
                >
                  {isLoading ? (
                    <Loader2 className="w-3 h-3 mr-1 animate-spin" />
                  ) : (
                    <Square className="w-3 h-3 mr-1" />
                  )}
                  Stop
                </Button>
              </>
            ) : (
              <>
                <Button
                  size="sm"
                  className="flex-1 text-xs h-8 bg-green-600 hover:bg-green-700"
                  onClick={() => performAction('start', service.name)}
                  disabled={isLoading}
                >
                  {isLoading ? (
                    <Loader2 className="w-3 h-3 mr-1 animate-spin" />
                  ) : (
                    <Play className="w-3 h-3 mr-1" />
                  )}
                  Start
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  className="text-xs h-8 px-3"
                  onClick={() => {
                    setCommandToCopy(generateCommand(service.folderName));
                    setShowCommandDialog(true);
                  }}
                >
                  <Terminal className="w-3 h-3" />
                </Button>
              </>
            )}
            
            {/* Expand/collapse */}
            <Button
              size="sm"
              variant="ghost"
              className="text-xs h-8 w-8 p-0"
              onClick={() => setExpandedService(isExpanded ? null : service.name)}
            >
              {isExpanded ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
            </Button>
          </div>

          {/* Expanded info */}
          {isExpanded && (
            <div className="mt-3 pt-3 border-t text-xs space-y-1">
              <div className="flex justify-between">
                <span className="text-muted-foreground">Folder:</span>
                <code className="bg-muted px-1 rounded">{service.folderName}</code>
              </div>
              <div className="flex justify-between">
                <span className="text-muted-foreground">PID:</span>
                <span>{service.pid || 'N/A'}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-muted-foreground">Started:</span>
                <span>{service.startedAt ? new Date(service.startedAt).toLocaleTimeString() : 'N/A'}</span>
              </div>
              <div className="mt-2">
                <span className="text-muted-foreground block mb-1">Manual command:</span>
                <code className="block bg-muted p-2 rounded text-[10px] break-all">
                  cd mini-services\{service.folderName} && bun run index.ts
                </code>
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    );
  };

  // Main render
  return (
    <div className="space-y-4">
      {/* Header with summary stats */}
      <Card>
        <CardHeader className="pb-4">
          <div className="flex items-center justify-between">
            <div>
              <CardTitle className="flex items-center gap-2 text-lg">
                <Server className="w-5 h-5 text-primary" />
                Security Scanner Services
              </CardTitle>
              <CardDescription className="mt-1">
                Manage the 33 mini-security-scanner services
              </CardDescription>
            </div>
            
            {/* Auto-refresh toggle */}
            <Button
              variant={autoRefresh ? "default" : "outline"}
              size="sm"
              onClick={() => setAutoRefresh(!autoRefresh)}
              className="gap-2"
            >
              <RefreshCw className={`w-4 h-4 ${autoRefresh ? 'animate-spin' : ''}`} />
              Auto-refresh
            </Button>
          </div>
        </CardHeader>
        
        <CardContent>
          {/* Summary stats */}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-4">
            <div className="flex items-center gap-2 p-3 bg-muted rounded-lg">
              <Server className="w-5 h-5 text-muted-foreground" />
              <div>
                <div className="text-2xl font-bold">{summary.total}</div>
                <div className="text-xs text-muted-foreground">Total</div>
              </div>
            </div>
            <div className="flex items-center gap-2 p-3 bg-green-50 dark:bg-green-950 rounded-lg border border-green-200 dark:border-green-800">
              <Wifi className="w-5 h-5 text-green-600" />
              <div>
                <div className="text-2xl font-bold text-green-600">{summary.running}</div>
                <div className="text-xs text-green-600">Running</div>
              </div>
            </div>
            <div className="flex items-center gap-2 p-3 bg-gray-50 dark:bg-gray-900 rounded-lg border border-gray-200 dark:border-gray-700">
              <WifiOff className="w-5 h-5 text-gray-500" />
              <div>
                <div className="text-2xl font-bold text-gray-500">{summary.stopped}</div>
                <div className="text-xs text-gray-500">Stopped</div>
              </div>
            </div>
            <div className="flex items-center gap-2 p-3 bg-primary/10 rounded-lg">
              <Power className="w-5 h-5 text-primary" />
              <div>
                <div className="text-sm font-bold">{Math.round((summary.running / Math.max(summary.total, 1)) * 100)}%</div>
                <div className="text-xs text-muted-foreground">Uptime</div>
              </div>
            </div>
          </div>

          {/* Bulk actions */}
          <div className="flex flex-wrap items-center gap-2">
            <Button
              className="gap-2 bg-green-600 hover:bg-green-700"
              onClick={() => performAction('start')}
              disabled={actionLoading === 'all'}
            >
              {actionLoading === 'all' ? (
                <Loader2 className="w-4 h-4 animate-spin" />
              ) : (
                <Power className="w-4 h-4" />
              )}
              Start All
            </Button>
            <Button
              variant="outline"
              className="gap-2"
              onClick={() => performAction('stop')}
              disabled={actionLoading === 'all'}
            >
              {actionLoading === 'all' ? (
                <Loader2 className="w-4 h-4 animate-spin" />
              ) : (
                <PowerOff className="w-4 h-4" />
              )}
              Stop All
            </Button>
            <Button
              variant="outline"
              className="gap-2"
              onClick={() => performAction('restart')}
              disabled={actionLoading === 'all'}
            >
              {actionLoading === 'all' ? (
                <Loader2 className="w-4 h-4 animate-spin" />
              ) : (
                <RotateCcw className="w-4 h-4" />
              )}
              Restart All
            </Button>
            <Separator orientation="vertical" className="h-8" />
            <Button
              variant="ghost"
              size="sm"
              onClick={fetchServices}
              className="gap-2"
            >
              <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
              Refresh
            </Button>
          </div>

          {/* Last action result */}
          {lastAction && (
            <div className={`mt-3 p-3 rounded-lg text-sm ${
              lastAction.summary?.failed === 0 ? 'bg-green-50 text-green-800 dark:bg-green-950 dark:text-green-200' : 'bg-yellow-50 text-yellow-800 dark:bg-yellow-950 dark:text-yellow-200'
            }`}>
              <strong>{lastAction.message}</strong>
              {lastAction.summary && (
                <span className="ml-2">
                  ({lastAction.summary.succeeded} succeeded, {lastAction.summary.failed} failed)
                </span>
              )}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Filters */}
      <Card>
        <CardContent className="pt-4">
          <div className="flex flex-col sm:flex-row gap-4">
            {/* Search */}
            <div className="relative flex-1">
              <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 w-4 h-4 text-muted-foreground" />
              <Input
                placeholder="Search services..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="pl-9"
              />
            </div>

            {/* Category filter */}
            <Select value={selectedCategory} onValueChange={setSelectedCategory}>
              <SelectTrigger className="w-full sm:w-[180px]">
                <Filter className="w-4 h-4 mr-2" />
                <SelectValue placeholder="Category" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Categories</SelectItem>
                {summary.categories.map(cat => (
                  <SelectItem key={cat} value={cat}>
                    {CATEGORY_CONFIG[cat]?.label || cat}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>

            {/* View mode toggle */}
            <div className="flex border rounded-md">
              <Button
                variant={viewMode === 'grid' ? 'default' : 'ghost'}
                size="sm"
                className="rounded-r-none gap-1"
                onClick={() => setViewMode('grid')}
              >
                <Grid3X3 className="w-4 h-4" />
                Grid
              </Button>
              <Button
                variant={viewMode === 'list' ? 'default' : 'ghost'}
                size="sm"
                className="rounded-l-none gap-1"
                onClick={() => setViewMode('list')}
              >
                <List className="w-4 h-4" />
                List
              </Button>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Loading state */}
      {loading && (
        <div className="flex items-center justify-center py-12">
          <Loader2 className="w-8 h-8 animate-spin text-primary" />
          <span className="ml-3 text-muted-foreground">Loading services...</span>
        </div>
      )}

      {/* Services grid/list */}
      {!loading && viewMode === 'grid' && (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-4">
          {filteredServices.map(service => (
            <ServiceCard key={service.name} service={service} />
          ))}
        </div>
      )}

      {!loading && viewMode === 'list' && (
        <Card>
          <CardContent className="p-0">
            <ScrollArea className="h-[600px]">
              <table className="w-full">
                <thead className="sticky top-0 bg-background border-b">
                  <tr>
                    <th className="text-left p-4 text-sm font-medium">Service</th>
                    <th className="text-left p-4 text-sm font-medium hidden sm:table-cell">Port</th>
                    <th className="text-left p-4 text-sm font-medium hidden md:table-cell">Category</th>
                    <th className="text-left p-4 text-sm font-medium">Status</th>
                    <th className="text-right p-4 text-sm font-medium">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredServices.map(service => {
                    const categoryConfig = CATEGORY_CONFIG[service.category];
                    const isLoading = actionLoading === service.name;
                    
                    return (
                      <tr key={service.name} className="border-b last:border-0 hover:bg-muted/50 transition-colors">
                        <td className="p-4">
                          <div className="flex items-center gap-2">
                            <div className={`p-1 rounded text-white ${categoryConfig?.color || 'bg-gray-500'}`}>
                              {categoryConfig?.icon || <Server className="w-3 h-3" />}
                            </div>
                            <div>
                              <div className="font-medium text-sm">{service.name}</div>
                              <div className="text-xs text-muted-foreground hidden sm:block">{service.description}</div>
                            </div>
                          </div>
                        </td>
                        <td className="p-4 hidden sm:table-cell">
                          <code className="text-sm bg-muted px-2 py-1 rounded">{service.port}</code>
                        </td>
                        <td className="p-4 hidden md:table-cell">
                          <Badge variant="outline" className="text-xs">
                            {categoryConfig?.label || service.category}
                          </Badge>
                        </td>
                        <td className="p-4">
                          <StatusBadge status={service.status} />
                        </td>
                        <td className="p-4 text-right">
                          <div className="flex items-center justify-end gap-1">
                            {service.status === 'running' ? (
                              <>
                                <Button
                                  size="icon"
                                  variant="ghost"
                                  className="h-8 w-8"
                                  onClick={() => performAction('restart', service.name)}
                                  disabled={isLoading}
                                >
                                  {isLoading ? <Loader2 className="w-4 h-4 animate-spin" /> : <RotateCcw className="w-4 h-4" />}
                                </Button>
                                <Button
                                  size="icon"
                                  variant="ghost"
                                  className="h-8 w-8 text-destructive hover:text-destructive"
                                  onClick={() => performAction('stop', service.name)}
                                  disabled={isLoading}
                                >
                                  <Square className="w-4 h-4" />
                                </Button>
                              </>
                            ) : (
                              <Button
                                size="icon"
                                className="h-8 w-8 bg-green-600 hover:bg-green-700"
                                onClick={() => performAction('start', service.name)}
                                disabled={isLoading}
                              >
                                {isLoading ? <Loader2 className="w-4 h-4 animate-spin" /> : <Play className="w-4 h-4" />}
                              </Button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
              
              {filteredServices.length === 0 && (
                <div className="flex flex-col items-center justify-center py-12 text-muted-foreground">
                  <Search className="w-12 h-12 mb-3 opacity-50" />
                  <p>No services found matching your criteria</p>
                </div>
              )}
            </ScrollArea>
          </CardContent>
        </Card>
      )}

      {/* Command copy dialog */}
      <Dialog open={showCommandDialog} onOpenChange={setShowCommandDialog}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Manual Startup Command</DialogTitle>
            <DialogDescription>
              If automatic startup doesn&apos;t work, you can run this command manually in your terminal.
            </DialogDescription>
          </DialogHeader>
          
          <div className="space-y-4">
            <div className="p-4 bg-muted rounded-lg">
              <code className="block text-sm break-all">{commandToCopy}</code>
            </div>
            
            <div className="flex gap-2">
              <Button
                className="flex-1 gap-2"
                onClick={() => {
                  copyToClipboard(commandToCopy);
                }}
              >
                <Copy className="w-4 h-4" />
                Copy to Clipboard
              </Button>
              <Button
                variant="outline"
                onClick={() => setShowCommandDialog(false)}
              >
                Close
              </Button>
            </div>
            
            <div className="text-sm text-muted-foreground bg-blue-50 dark:bg-blue-950 p-3 rounded-lg">
              <p className="flex items-start gap-2">
                <Info className="w-4 h-4 mt-0.5 shrink-0" />
                <span>Make sure you have <strong>Bun</strong> installed. Run <code>npm install -g bun</code> if needed.</span>
              </p>
            </div>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}

// Export default
export default ServiceManager;
