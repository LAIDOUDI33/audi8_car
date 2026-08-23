'use client';

/**
 * Alert Management Panel Component
 * Comprehensive alert handling with severity icons, expandable details, and actions
 */

import React, { useState, useMemo, useCallback } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';
import { ScrollArea } from '@/components/ui/scroll-area';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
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
import SIEMAlert, {
  Severity,
  AlertStatus,
  SEVERITY_COLORS,
  STATUS_COLORS,
} from './siem-types';
import {
  AlertTriangle,
  AlertCircle,
  CheckCircle2,
  XCircle,
  Bell,
  BellOff,
  UserCheck,
  Download,
  Search,
  Filter,
  ChevronDown,
  ChevronUp,
  Clock,
  Hash,
  Eye,
  ExternalLink,
  ArrowRight,
  ShieldAlert,
  Shield,
  Info,
  AlertOctagon,
  Bug,
  FileDown,
} from 'lucide-react';

interface AlertPanelProps {
  alerts?: SIEMAlert[];
  onAlertAction?: (alertId: string, action: 'acknowledge' | 'assign' | 'resolve' | 'suppress', payload?: string) => void;
}

// Mock data generator
function generateMockAlerts(count: number): SIEMAlert[] {
  const severities: Severity[] = ['critical', 'high', 'medium', 'low'];
  const statuses: AlertStatus[] = ['active', 'acknowledged', 'resolved', 'active'];
  const rules = [
    'Brute Force Detection',
    'Malware Execution',
    'Data Exfiltration',
    'Privilege Escalation',
    'Lateral Movement',
    'C2 Communication',
    'Credential Dumping',
    'Persistence Mechanism',
    'Defense Evasion',
    'Initial Access Attempt',
  ];
  
  const assignees = ['John Smith', 'Sarah Chen', 'Mike Johnson', '', '', ''];
  
  return Array.from({ length: count }, (_, i) => ({
    id: `alert-${Date.now()}-${i}`,
    ruleName: rules[Math.floor(Math.random() * rules.length)],
    severity: severities[Math.floor(Math.random() * severities.length)],
    status: statuses[Math.floor(Math.random() * statuses.length)],
    triggeredAt: new Date(Date.now() - Math.random() * 86400000 * 7).toISOString(),
    eventCount: Math.floor(Math.random() * 50) + 1,
    description: `Correlation rule triggered with multiple matching events. Investigation required to determine scope and impact.`,
    assignedTo: assignees[Math.floor(Math.random() * assignees.length)] || undefined,
    events: Array.from({ length: Math.floor(Math.random() * 5) + 1 }, (_, j) => `evt-${i}-${j}`),
    actions: [
      { type: 'block_ip', value: `192.168.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}` },
      { type: 'isolate_host', value: `WORKSTATION-${Math.floor(Math.random() * 100)}` },
    ],
    ...(Math.random() > 0.5 ? { acknowledgedAt: new Date(Date.now() - Math.random() * 3600000).toISOString() } : {}),
    ...(Math.random() > 0.7 ? { 
      resolvedAt: new Date(Date.now() - Math.random() * 7200000).toISOString(),
      resolvedBy: assignees[Math.floor(Math.random() * 4)]
    } : {}),
  }));
}

export function AlertPanel({
  alerts: externalAlerts,
  onAlertAction,
}: AlertPanelProps) {
  const [alerts, setAlerts] = useState<SIEMAlert[]>(externalAlerts || generateMockAlerts(25));
  const [selectedAlert, setSelectedAlert] = useState<SIEMAlert | null>(null);
  const [filterSeverity, setFilterSeverity] = useState<Severity | 'all'>('all');
  const [filterStatus, setFilterStatus] = useState<AlertStatus | 'all'>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [showAssignDialog, setShowAssignDialog] = useState(false);
  const [assignTarget, setAssignTarget] = useState<string>('');
  const [sortField, setSortField] = useState<'triggeredAt' | 'severity' | 'eventCount'>('triggeredAt');
  const [sortDirection, setSortDirection] = useState<'asc' | 'desc'>('desc');

  // Update alerts when external data changes
  React.useEffect(() => {
    if (externalAlerts) {
      setAlerts(externalAlerts);
    }
  }, [externalAlerts]);

  // Filtered and sorted alerts
  const filteredAlerts = useMemo(() => {
    let result = [...alerts];

    // Apply filters
    if (filterSeverity !== 'all') {
      result = result.filter(a => a.severity === filterSeverity);
    }

    if (filterStatus !== 'all') {
      result = result.filter(a => a.status === filterStatus);
    }

    if (searchQuery.trim()) {
      const query = searchQuery.toLowerCase();
      result = result.filter(a =>
        a.ruleName.toLowerCase().includes(query) ||
        a.description.toLowerCase().includes(query) ||
        a.id.toLowerCase().includes(query)
      );
    }

    // Sort
    result.sort((a, b) => {
      let comparison = 0;
      
      switch (sortField) {
        case 'triggeredAt':
          comparison = new Date(a.triggeredAt).getTime() - new Date(b.triggeredAt).getTime();
          break;
        case 'severity':
          const severityOrder = { critical: 4, high: 3, medium: 2, low: 1 };
          comparison = severityOrder[a.severity] - severityOrder[b.severity];
          break;
        case 'eventCount':
          comparison = a.eventCount - b.eventCount;
          break;
      }
      
      return sortDirection === 'desc' ? -comparison : comparison;
    });

    return result;
  }, [alerts, filterSeverity, filterStatus, searchQuery, sortField, sortDirection]);

  // Stats
  const stats = useMemo(() => ({
    total: alerts.length,
    active: alerts.filter(a => a.status === 'active').length,
    critical: alerts.filter(a => a.severity === 'critical' && a.status === 'active').length,
    acknowledged: alerts.filter(a => a.status === 'acknowledged').length,
    resolved: alerts.filter(a => a.status === 'resolved').length,
  }), [alerts]);

  const handleSort = (field: typeof sortField) => {
    if (sortField === field) {
      setSortDirection(d => d === 'asc' ? 'desc' : 'asc');
    } else {
      setSortField(field);
      setSortDirection('desc');
    }
  };

  const handleAlertAction = useCallback((alertId: string, action: 'acknowledge' | 'assign' | 'resolve' | 'suppress', payload?: string) => {
    setAlerts(prev => prev.map(alert => {
      if (alert.id !== alertId) return alert;

      switch (action) {
        case 'acknowledge':
          return { ...alert, status: 'acknowledged' as AlertStatus, acknowledgedAt: new Date().toISOString() };
        case 'resolve':
          return { ...alert, status: 'resolved' as AlertStatus, resolvedAt: new Date().toISOString(), resolvedBy: payload || 'Current User' };
        case 'suppress':
          return { ...alert, status: 'suppressed' as AlertStatus };
        default:
          return alert;
      }
    }));

    onAlertAction?.(alertId, action, payload);
    
    if (action === 'assign') {
      setAlerts(prev => prev.map(a => a.id === alertId ? { ...a, assignedTo: payload } : a));
    }
  }, [onAlertAction]);

  const handleExport = () => {
    const exportData = filteredAlerts.map(a => ({
      ID: a.id,
      Rule: a.ruleName,
      Severity: a.severity,
      Status: a.status,
      Triggered: a.triggeredAt,
      Events: a.eventCount,
      Assigned: a.assignedTo || 'Unassigned',
      Description: a.description,
    }));

    const csv = [
      Object.keys(exportData[0]).join(','),
      ...exportData.map(row => Object.values(row).map(v => `"${v}"`).join(','))
    ].join('\n');

    const blob = new Blob([csv], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `siem-alerts-${new Date().toISOString().split('T')[0]}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const getSeverityIcon = (severity: Severity) => {
    switch (severity) {
      case 'critical':
        return <AlertOctagon className="h-4 w-4 text-red-400" />;
      case 'high':
        return <ShieldAlert className="h-4 w-4 text-orange-400" />;
      case 'medium':
        return <AlertTriangle className="h-4 w-4 text-yellow-400" />;
      case 'low':
        return <Info className="h-4 w-4 text-blue-400" />;
      default:
        return <AlertCircle className="h-4 w-4 text-gray-400" />;
    }
  };

  const getStatusIcon = (status: AlertStatus) => {
    switch (status) {
      case 'active':
        return <Bell className="h-3.5 w-3.5" />;
      case 'acknowledged':
        return <UserCheck className="h-3.5 w-3.5" />;
      case 'resolved':
        return <CheckCircle2 className="h-3.5 w-3.5" />;
      case 'suppressed':
        return <BellOff className="h-3.5 w-3.5" />;
    }
  };

  const formatTimestamp = (timestamp: string) => {
    const date = new Date(timestamp);
    const now = new Date();
    const diffMs = now.getTime() - date.getTime();
    const diffMins = Math.floor(diffMs / 60000);
    const diffHours = Math.floor(diffMins / 60);
    const diffDays = Math.floor(diffHours / 24);

    if (diffMins < 1) return 'Just now';
    if (diffMins < 60) return `${diffMins}m ago`;
    if (diffHours < 24) return `${diffHours}h ago`;
    if (diffDays < 7) return `${diffDays}d ago`;
    
    return date.toLocaleDateString('en-US', { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
  };

  return (
    <TooltipProvider>
      <div className="space-y-4">
        {/* Summary Cards */}
        <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
          <Card className="p-4">
            <div className="flex items-center gap-2">
              <Bell className="h-4 w-4 text-muted-foreground" />
              <span className="text-sm text-muted-foreground">Total</span>
            </div>
            <p className="text-2xl font-bold mt-1">{stats.total}</p>
          </Card>
          <Card className="p-4 border-red-500/30 bg-red-500/5">
            <div className="flex items-center gap-2">
              <AlertOctagon className="h-4 w-4 text-red-400" />
              <span className="text-sm text-muted-foreground">Active Critical</span>
            </div>
            <p className="text-2xl font-bold mt-1 text-red-400">{stats.critical}</p>
          </Card>
          <Card className="p-4 border-orange-500/30 bg-orange-500/5">
            <div className="flex items-center gap-2">
              <Bell className="h-4 w-4 text-orange-400" />
              <span className="text-sm text-muted-foreground">Active</span>
            </div>
            <p className="text-2xl font-bold mt-1 text-orange-400">{stats.active}</p>
          </Card>
          <Card className="p-4 border-yellow-500/30 bg-yellow-500/5">
            <div className="flex items-center gap-2">
              <UserCheck className="h-4 w-4 text-yellow-400" />
              <span className="text-sm text-muted-foreground">Acknowledged</span>
            </div>
            <p className="text-2xl font-bold mt-1 text-yellow-400">{stats.acknowledged}</p>
          </Card>
          <Card className="p-4 border-green-500/30 bg-green-500/5">
            <div className="flex items-center gap-2">
              <CheckCircle2 className="h-4 w-4 text-green-400" />
              <span className="text-sm text-muted-foreground">Resolved</span>
            </div>
            <p className="text-2xl font-bold mt-1 text-green-400">{stats.resolved}</p>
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
                  placeholder="Search alerts..."
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  className="pl-9"
                />
              </div>

              {/* Severity Filter */}
              <Select value={filterSeverity} onValueChange={(v) => setFilterSeverity(v as Severity | 'all')}>
                <SelectTrigger className="w-[130px]">
                  <Filter className="h-4 w-4 mr-2" />
                  <SelectValue placeholder="Severity" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All Severities</SelectItem>
                  <SelectItem value="critical">Critical</SelectItem>
                  <SelectItem value="high">High</SelectItem>
                  <SelectItem value="medium">Medium</SelectItem>
                  <SelectItem value="low">Low</SelectItem>
                </SelectContent>
              </Select>

              {/* Status Filter */}
              <Select value={filterStatus} onValueChange={(v) => setFilterStatus(v as AlertStatus | 'all')}>
                <SelectTrigger className="w-[140px]">
                  <SelectValue placeholder="Status" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All Statuses</SelectItem>
                  <SelectItem value="active">Active</SelectItem>
                  <SelectItem value="acknowledged">Acknowledged</SelectItem>
                  <SelectItem value="resolved">Resolved</SelectItem>
                  <SelectItem value="suppressed">Suppressed</SelectItem>
                </SelectContent>
              </Select>

              {/* Export */}
              <Button variant="outline" size="sm" className="gap-2 ml-auto" onClick={handleExport}>
                <Download className="h-4 w-4" />
                Export CSV
              </Button>
            </div>
          </CardContent>
        </Card>

        {/* Alerts Table */}
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-base font-semibold flex items-center gap-2">
              <ShieldAlert className="h-5 w-5 text-primary" />
              Security Alerts
              <Badge variant="secondary" className="ml-2">{filteredAlerts.length}</Badge>
            </CardTitle>
          </CardHeader>
          <CardContent className="p-0">
            <ScrollArea className="h-[450px]">
              <Table>
                <TableHeader className="sticky top-0 bg-card z-10">
                  <TableRow>
                    <TableHead className="w-[50px]"></TableHead>
                    <TableHead 
                      className="w-[180px] cursor-pointer hover:bg-muted/50"
                      onClick={() => handleSort('triggeredAt')}
                    >
                      <div className="flex items-center gap-1">
                        Triggered
                        {sortField === 'triggeredAt' && (
                          <span className="text-xs">{sortDirection === 'desc' ? '↓' : '↑'}</span>
                        )}
                      </div>
                    </TableHead>
                    <TableHead>Rule / Alert</TableHead>
                    <TableHead 
                      className="w-[100px] cursor-pointer hover:bg-muted/50"
                      onClick={() => handleSort('severity')}
                    >
                      <div className="flex items-center gap-1">
                        Severity
                        {sortField === 'severity' && (
                          <span className="text-xs">{sortDirection === 'desc' ? '↓' : '↑'}</span>
                        )}
                      </div>
                    </TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead 
                      className="w-[80px] cursor-pointer hover:bg-muted/50"
                      onClick={() => handleSort('eventCount')}
                    >
                      <div className="flex items-center gap-1">
                        Events
                        {sortField === 'eventCount' && (
                          <span className="text-xs">{sortDirection === 'desc' ? '↓' : '↑'}</span>
                        )}
                      </div>
                    </TableHead>
                    <TableHead className="w-[120px]">Assigned To</TableHead>
                    <TableHead className="w-[70px]">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filteredAlerts.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={7} className="text-center py-12 text-muted-foreground">
                        <Shield className="h-8 w-8 mx-auto mb-2 opacity-50" />
                        No alerts match your current filters
                      </TableCell>
                    </TableRow>
                  ) : (
                    filteredAlerts.map((alert) => (
                      <>
                        <TableRow
                          key={alert.id}
                          className={`cursor-pointer transition-colors ${
                            selectedAlert?.id === alert.id ? 'bg-muted/50' : ''
                          } ${alert.status === 'active' && alert.severity === 'critical' ? 'animate-pulse-subtle' : ''}`}
                          onClick={() => setSelectedAlert(selectedAlert?.id === alert.id ? null : alert)}
                        >
                          <TableCell>{getSeverityIcon(alert.severity)}</TableCell>
                          <TableCell className="font-mono text-xs">
                            <Tooltip>
                              <TooltipTrigger asChild>
                                <span>{formatTimestamp(alert.triggeredAt)}</span>
                              </TooltipTrigger>
                              <TooltipContent>
                                {new Date(alert.triggeredAt).toLocaleString()}
                              </TooltipContent>
                            </Tooltip>
                          </TableCell>
                          <TableCell>
                            <div>
                              <p className="font-medium text-sm">{alert.ruleName}</p>
                              <p className="text-xs text-muted-foreground truncate max-w-[250px]">{alert.description}</p>
                            </div>
                          </TableCell>
                          <TableCell>
                            <Badge 
                              variant="outline" 
                              className={`${SEVERITY_COLORS[alert.severity].bg} ${SEVERITY_COLORS[alert.severity].text} ${SEVERITY_COLORS[alert.severity].border} capitalize`}
                            >
                              {alert.severity}
                            </Badge>
                          </TableCell>
                          <TableCell>
                            <Badge 
                              variant="outline"
                              className={`${STATUS_COLORS[alert.status].bg} ${STATUS_COLORS[alert.status].text} capitalize gap-1`}
                            >
                              {getStatusIcon(alert.status)}
                              {alert.status}
                            </Badge>
                          </TableCell>
                          <TableCell>
                            <div className="flex items-center gap-1">
                              <Hash className="h-3 w-3 text-muted-foreground" />
                              {alert.eventCount}
                            </div>
                          </TableCell>
                          <TableCell className="text-sm">
                            {alert.assignedTo ? (
                              <span className="flex items-center gap-1">
                                <UserCheck className="h-3 w-3 text-green-400" />
                                {alert.assignedTo.split(' ')[0]}
                              </span>
                            ) : (
                              <span className="text-muted-foreground">Unassigned</span>
                            )}
                          </TableCell>
                          <TableCell>
                            <div className="flex items-center gap-1" onClick={(e) => e.stopPropagation()}>
                              {alert.status === 'active' && (
                                <>
                                  <Tooltip>
                                    <TooltipTrigger asChild>
                                      <Button
                                        variant="ghost"
                                        size="sm"
                                        className="h-7 w-7 p-0 text-yellow-400 hover:text-yellow-300"
                                        onClick={() => handleAlertAction(alert.id, 'acknowledge')}
                                      >
                                        <UserCheck className="h-4 w-4" />
                                      </Button>
                                    </TooltipTrigger>
                                    <TooltipContent>Acknowledge</TooltipContent>
                                  </Tooltip>
                                  <Tooltip>
                                    <TooltipTrigger asChild>
                                      <Button
                                        variant="ghost"
                                        size="sm"
                                        className="h-7 w-7 p-0 text-blue-400 hover:text-blue-300"
                                        onClick={() => {
                                          setAssignTarget(alert.id);
                                          setShowAssignDialog(true);
                                        }}
                                      >
                                        <ArrowRight className="h-4 w-4" />
                                      </Button>
                                    </TooltipTrigger>
                                    <TooltipContent>Assign</TooltipContent>
                                  </Tooltip>
                                  <Tooltip>
                                    <TooltipTrigger asChild>
                                      <Button
                                        variant="ghost"
                                        size="sm"
                                        className="h-7 w-7 p-0 text-green-400 hover:text-green-300"
                                        onClick={() => handleAlertAction(alert.id, 'resolve')}
                                      >
                                        <CheckCircle2 className="h-4 w-4" />
                                      </Button>
                                    </TooltipTrigger>
                                    <TooltipContent>Resolve</TooltipContent>
                                  </Tooltip>
                                </>
                              )}
                              {alert.status === 'acknowledged' && (
                                <Tooltip>
                                  <TooltipTrigger asChild>
                                    <Button
                                      variant="ghost"
                                      size="sm"
                                      className="h-7 w-7 p-0 text-green-400 hover:text-green-300"
                                      onClick={() => handleAlertAction(alert.id, 'resolve')}
                                    >
                                      <CheckCircle2 className="h-4 w-4" />
                                    </Button>
                                  </TooltipTrigger>
                                  <TooltipContent>Resolve</TooltipContent>
                                </Tooltip>
                              )}
                            </div>
                          </TableCell>
                        </TableRow>

                        {/* Expanded Details */}
                        {selectedAlert?.id === alert.id && (
                          <TableRow key={`${alert.id}-details`}>
                            <TableCell colSpan={7} className="p-0">
                              <div className="bg-muted/30 p-4 border-t space-y-4">
                                <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                                  <div>
                                    <label className="text-xs text-muted-foreground">Alert ID</label>
                                    <p className="font-mono text-xs">{alert.id}</p>
                                  </div>
                                  <div>
                                    <label className="text-xs text-muted-foreground">Events Linked</label>
                                    <p className="text-sm">{alert.events.length} events</p>
                                  </div>
                                  <div>
                                    <label className="text-xs text-muted-foreground">Acknowledged At</label>
                                    <p className="text-sm">{alert.acknowledgedAt ? formatTimestamp(alert.acknowledgedAt) : 'N/A'}</p>
                                  </div>
                                  <div>
                                    <label className="text-xs text-muted-foreground">Resolved At</label>
                                    <p className="text-sm">{alert.resolvedAt ? formatTimestamp(alert.resolvedAt) : 'N/A'}</p>
                                  </div>
                                </div>

                                <div>
                                  <label className="text-xs text-muted-foreground mb-1 block">Description</label>
                                  <p className="text-sm">{alert.description}</p>
                                </div>

                                {alert.actions.length > 0 && (
                                  <div>
                                    <label className="text-xs text-muted-foreground mb-2 block">Recommended Actions</label>
                                    <div className="space-y-2">
                                      {alert.actions.map((action, idx) => (
                                        <div key={idx} className="flex items-center gap-2 bg-background/50 p-2 rounded-md">
                                          <Bug className="h-4 w-4 text-primary" />
                                          <span className="text-sm capitalize">{action.type.replace('_', ' ')}</span>
                                          <ArrowRight className="h-3 w-3 text-muted-foreground" />
                                          <code className="font-mono text-xs bg-black/30 px-2 py-0.5 rounded">{action.value}</code>
                                        </div>
                                      ))}
                                    </div>
                                  </div>
                                )}

                                <div className="flex gap-2 pt-2">
                                  {alert.status === 'active' && (
                                    <>
                                      <Button size="sm" variant="outline" className="gap-1" onClick={() => handleAlertAction(alert.id, 'acknowledge')}>
                                        <UserCheck className="h-4 w-4" /> Acknowledge
                                      </Button>
                                      <Button size="sm" variant="outline" className="gap-1" onClick={() => setShowAssignDialog(true)}>
                                        <ArrowRight className="h-4 w-4" /> Assign
                                      </Button>
                                      <Button size="sm" className="gap-1 bg-green-600 hover:bg-green-700" onClick={() => handleAlertAction(alert.id, 'resolve')}>
                                        <CheckCircle2 className="h-4 w-4" /> Resolve
                                      </Button>
                                    </>
                                  )}
                                  {alert.status === 'acknowledged' && (
                                    <Button size="sm" className="gap-1 bg-green-600 hover:bg-green-700" onClick={() => handleAlertAction(alert.id, 'resolve')}>
                                      <CheckCircle2 className="h-4 w-4" /> Resolve
                                    </Button>
                                  )}
                                </div>
                              </div>
                            </TableCell>
                          </TableRow>
                        )}
                      </>
                    ))
                  )}
                </TableBody>
              </Table>
            </ScrollArea>
          </CardContent>
        </Card>

        {/* Assign Dialog */}
        <Dialog open={showAssignDialog} onOpenChange={setShowAssignDialog}>
          <DialogContent>
            <DialogHeader>
              <DialogTitle>Assign Alert</DialogTitle>
              <DialogDescription>
                Assign this alert to an analyst for investigation.
              </DialogDescription>
            </DialogHeader>
            <div className="space-y-4 py-4">
              <div className="space-y-2">
                <label className="text-sm font-medium">Select Analyst</label>
                <Select onValueChange={(value) => {
                  handleAlertAction(assignTarget, 'assign', value);
                  setShowAssignDialog(false);
                }}>
                  <SelectTrigger>
                    <SelectValue placeholder="Choose an analyst..." />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="John Smith">John Smith</SelectItem>
                    <SelectItem value="Sarah Chen">Sarah Chen</SelectItem>
                    <SelectItem value="Mike Johnson">Mike Johnson</SelectItem>
                    <SelectItem value="Emily Davis">Emily Davis</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
          </DialogContent>
        </Dialog>
      </div>
    </TooltipProvider>
  );
}

export default AlertPanel;
