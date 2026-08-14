'use client';

/**
 * Scan Timeline Component - Phase 1 Feature
 * 
 * Visual timeline of all scans with:
 * - Group by day/week/month views
 * - Filter by scan type, status, tool
 * - Color-coded by severity/status
 * - Expandable scan details
 * - Trend indicators
 */

import React, { useState, useEffect, useMemo } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Separator } from '@/components/ui/separator';
import { Input } from '@/components/ui/input';
import {
  Clock,
  Calendar,
  Filter,
  Search,
  ChevronDown,
  ChevronRight,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Loader2,
  TrendingUp,
  TrendingDown,
  Minus,
  Zap,
  Target,
  Shield,
  Bug,
  ArrowRight,
} from 'lucide-react';

// Types
interface ScanItem {
  id: string;
  name: string;
  status: string;
  scanType: string;
  progress: number;
  totalVulns: number;
  startedAt: string | null;
  completedAt: string | null;
  createdAt: string;
  vulnsBySeverity?: string | null;
  _count?: { targets: number };
}

type TimelineGroup = 'day' | 'week' | 'month';
type StatusFilter = 'all' | 'completed' | 'running' | 'failed';

// Status config
const STATUS_CONFIG: Record<string, { icon: React.ElementType; color: string; bgClass: string }> = {
  COMPLETED: { icon: CheckCircle2, color: 'text-green-500', bgClass: 'bg-green-500' },
  RUNNING: { icon: Loader2, color: 'text-blue-500', bgClass: 'bg-blue-500' },
  FAILED: { icon: XCircle, color: 'text-red-500', bgClass: 'bg-red-500' },
  QUEUED: { icon: Clock, color: 'text-yellow-500', bgClass: 'bg-yellow-500' },
  CANCELLED: { icon: Minus, color: 'text-gray-500', bgClass: 'bg-gray-500' },
};

const SCAN_TYPE_CONFIG: Record<string, { icon: React.ElementType; color: string }> = {
  PORT_SCAN: { icon: Target, color: 'text-purple-500' },
  SERVICE_DETECT: { icon: Shield, color: 'text-blue-500' },
  WEB_SCAN: { icon: Globe, color: 'text-orange-500' },
  COMPREHENSIVE: { icon: Zap, color: 'text-red-500' },
  STEALTH: { icon: Clock, color: 'text-gray-500' },
  CUSTOM: { icon: Bug, color: 'text-teal-500' },
};

// Format date for grouping
function formatDateForGroup(dateStr: string, group: TimelineGroup): string {
  const date = new Date(dateStr);
  
  switch (group) {
    case 'day':
      return date.toLocaleDateString('en-US', { 
        weekday: 'long', 
        month: 'short', 
        day: 'numeric',
        year: 'numeric',
      });
    case 'week': {
      const startOfWeek = new Date(date);
      startOfWeek.setDate(date.getDate() - date.getDay());
      return `Week of ${startOfWeek.toLocaleDateString('en-US', { month: 'short', day: 'numeric' })}`;
    }
    case 'month':
      return date.toLocaleDateString('en-US', { 
        month: 'long', 
        year: 'numeric',
      });
    default:
      return dateStr;
  }
}

// Format time
function formatTime(dateStr: string | null): string {
  if (!dateStr) return '--:--';
  return new Date(dateStr).toLocaleTimeString('en-US', { 
    hour: '2-digit', 
    minute: '2-digit' 
  });
}

// Calculate duration
function getDuration(startedAt: string | null, completedAt: string | null): string {
  if (!startedAt) return '-';
  if (!completedAt) return 'In progress...';
  
  const duration = new Date(completedAt).getTime() - new Date(startedAt).getTime();
  const minutes = Math.floor(duration / 60000);
  
  if (minutes < 60) return `${minutes}m`;
  const hours = Math.floor(minutes / 60);
  const remainingMinutes = minutes % 60;
  return `${hours}h ${remainingMinutes}m`;
}

// Parse vuln counts
function parseVulns(vulnsStr: string | null): Record<string, number> {
  if (!vulnsStr) return { critical: 0, high: 0, medium: 0, low: 0 };
  try {
    return JSON.parse(vulnsStr);
  } catch {
    return { critical: 0, high: 0, medium: 0, low: 0 };
  }
}

// Main Component
export function ScanTimeline() {
  const [scans, setScans] = useState<ScanItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [searchQuery, setSearchQuery] = useState('');
  const [groupBy, setGroupBy] = useState<TimelineGroup>('day');
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all');
  const [typeFilter, setTypeFilter] = useState('all');
  const [expandedGroups, setExpandedGroups] = useState<Set<string>>(new Set());
  const [expandedScans, setExpandedScans] = useState<Set<string>>(new Set());

  // Fetch scans
  useEffect(() => {
    async function fetchScans() {
      try {
        setLoading(true);
        const response = await fetch('/api/scans?limit=100&sortBy=createdAt&sortOrder=desc');
        if (response.ok) {
          const data = await response.json();
          setScans(data.scans || []);
        }
      } catch (error) {
        console.error('Failed to fetch scans:', error);
      } finally {
        setLoading(false);
      }
    }
    
    fetchScans();
  }, []);

  // Filter and group scans
  const filteredAndGroupedScans = useMemo(() => {
    let filtered = [...scans];
    
    // Apply search filter
    if (searchQuery) {
      filtered = filtered.filter(s => 
        s.name.toLowerCase().includes(searchQuery.toLowerCase())
      );
    }
    
    // Apply status filter
    if (statusFilter !== 'all') {
      filtered = filtered.filter(s => s.status === statusFilter.toUpperCase());
    }
    
    // Apply type filter
    if (typeFilter !== 'all') {
      filtered = filtered.filter(s => s.scanType === typeFilter);
    }

    // Group by selected period
    const groups: Record<string, ScanItem[]> = {};
    
    filtered.forEach(scan => {
      const key = formatDateForGroup(scan.createdAt, groupBy);
      if (!groups[key]) groups[key] = [];
      groups[key].push(scan);
    });

    // Sort groups by most recent first
    const sortedGroups = Object.entries(groups).sort((a, b) => {
      const dateA = new Date(a[1][0].createdAt);
      const dateB = new Date(b[1][0].createdAt);
      return dateB.getTime() - dateA.getTime();
    });

    return sortedGroups;
  }, [scans, searchQuery, statusFilter, typeFilter, groupBy]);

  // Toggle group expansion
  const toggleGroup = (key: string) => {
    setExpandedGroups(prev => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key); else next.add(key);
      return next;
    });
  };

  // Toggle scan expansion
  const toggleScan = (id: string) => {
    setExpandedScans(prev => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id); else next.add(id);
      return next;
    });
  };

  // Calculate trend compared to previous scan
  const getTrend = (scan: ScanItem, index: number, group: ScanItem[]) => {
    if (index >= group.length - 1) return null;
    const prevVulns = parseVulns(group[index + 1].vulnsBySeverity ?? '');
    const currVulns = parseVulns(scan.vulnsBySeverity ?? '');
    const prevTotal = Object.values(prevVulns).reduce((a, b) => a + b, 0);
    const currTotal = Object.values(currVulns).reduce((a, b) => a + b, 0);
    
    if (currTotal < prevTotal) return 'improving';
    if (currTotal > prevTotal) return 'worsening';
    return 'stable';
  };

  // Stats
  const totalScans = scans.length;
  const completedScans = scans.filter(s => s.status === 'COMPLETED').length;
  const totalVulnsFound = scans.reduce((sum, s) => sum + s.totalVulns, 0);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between flex-wrap gap-4">
        <div>
          <h3 className="text-lg font-semibold flex items-center gap-2">
            <Clock className="h-5 w-5 text-primary" />
            Scan History Timeline
          </h3>
          <p className="text-sm text-muted-foreground mt-1">
            Visual history of all security scans
          </p>
        </div>
        
        {/* Stats */}
        <div className="flex items-center gap-3">
          <Badge variant="outline">{totalScans} Total Scans</Badge>
          <Badge variant="outline" className="text-green-600">{completedScans} Completed</Badge>
          <Badge variant="outline" className="text-orange-600">{totalVulnsFound} Vulns Found</Badge>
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
                placeholder="Search scans..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="pl-9"
              />
            </div>

            {/* Group By */}
            <Select value={groupBy} onValueChange={(v) => setGroupBy(v as TimelineGroup)}>
              <SelectTrigger className="w-[140px]">
                <Calendar className="h-4 w-4 mr-2" />
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="day">By Day</SelectItem>
                <SelectItem value="week">By Week</SelectItem>
                <SelectItem value="month">By Month</SelectItem>
              </SelectContent>
            </Select>

            {/* Status Filter */}
            <Select value={statusFilter} onValueChange={(v) => setStatusFilter(v as StatusFilter)}>
              <SelectTrigger className="w-[140px]">
                <Filter className="h-4 w-4 mr-2" />
                <SelectValue placeholder="Status" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Status</SelectItem>
                <SelectItem value="completed">Completed</SelectItem>
                <SelectItem value="running">Running</SelectItem>
                <SelectItem value="failed">Failed</SelectItem>
              </SelectContent>
            </Select>

            {/* Type Filter */}
            <Select value={typeFilter} onValueChange={setTypeFilter}>
              <SelectTrigger className="w-[150px]">
                <Target className="h-4 w-4 mr-2" />
                <SelectValue placeholder="Type" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Types</SelectItem>
                <SelectItem value="PORT_SCAN">Port Scan</SelectItem>
                <SelectItem value="SERVICE_DETECT">Service Detect</SelectItem>
                <SelectItem value="WEB_SCAN">Web Scan</SelectItem>
                <SelectItem value="COMPREHENSIVE">Comprehensive</SelectItem>
                <SelectItem value="STEALTH">Stealth</SelectItem>
                <SelectItem value="CUSTOM">Custom</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </CardContent>
      </Card>

      {/* Timeline */}
      {loading ? (
        <Card>
          <CardContent className="flex items-center justify-center py-12">
            <Loader2 className="h-8 w-8 animate-spin text-primary" />
          </CardContent>
        </Card>
      ) : filteredAndGroupedScans.length === 0 ? (
        <Card>
          <CardContent className="flex flex-col items-center justify-center py-12 text-center">
            <Clock className="h-12 w-12 text-muted-foreground mb-4" />
            <h3 className="text-lg font-medium mb-2">No Scans Found</h3>
            <p className="text-sm text-muted-foreground">
              {searchQuery || statusFilter !== 'all' || typeFilter !== 'all'
                ? 'Try adjusting your filters to see more results.'
                : 'No scans have been run yet. Start your first scan to see it here.'}
            </p>
          </CardContent>
        </Card>
      ) : (
        <ScrollArea className="max-h-[600px]">
          <div className="space-y-6 pr-4">
            {filteredAndGroupedScans.map(([groupName, groupScans]) => (
              <div key={groupName}>
                {/* Group Header */}
                <button
                  onClick={() => toggleGroup(groupName)}
                  className="flex items-center gap-2 mb-3 hover:text-primary transition-colors"
                >
                  {expandedGroups.has(groupName) ? (
                    <ChevronDown className="h-5 w-5" />
                  ) : (
                    <ChevronRight className="h-5 w-5" />
                  )}
                  <span className="font-medium">{groupName}</span>
                  <Badge variant="secondary" className="ml-2">
                    {groupScans.length} scan{groupScans.length > 1 ? 's' : ''}
                  </Badge>
                </button>

                {/* Timeline Items */}
                {expandedGroups.has(groupName) !== false && (
                  <div className="ml-6 border-l-2 border-border pl-6 space-y-4">
                    {groupScans.map((scan, index) => {
                      const statusConfig = STATUS_CONFIG[scan.status] || STATUS_CONFIG.QUEUED;
                      const typeConfig = SCAN_TYPE_CONFIG[scan.scanType] || SCAN_TYPE_CONFIG.CUSTOM;
                      const StatusIcon = statusConfig.icon;
                      const TypeIcon = typeConfig.icon;
                      const vulns = parseVulns(scan.vulnsBySeverity ?? '');
                      const trend = getTrend(scan, index, groupScans);
                      const isExpanded = expandedScans.has(scan.id);

                      return (
                        <div key={scan.id} className="relative">
                          {/* Timeline dot */}
                          <div className={`absolute -left-[31px] top-2 h-4 w-4 rounded-full ${statusConfig.bgClass} ring-4 ring-background`} />

                          {/* Card */}
                          <Card 
                            className={`transition-all cursor-pointer hover:shadow-md ${
                              isExpanded ? 'ring-1 ring-primary/20' : ''
                            }`}
                            onClick={() => toggleScan(scan.id)}
                          >
                            <CardContent className="p-4">
                              <div className="flex items-start justify-between gap-4">
                                <div className="flex items-start gap-3 flex-1 min-w-0">
                                  <StatusIcon className={`h-5 w-5 mt-0.5 shrink-0 ${statusConfig.color} ${
                                    scan.status === 'RUNNING' ? 'animate-spin' : ''
                                  }`} />
                                  
                                  <div className="flex-1 min-w-0">
                                    <div className="flex items-center gap-2 mb-1">
                                      <h4 className="font-medium truncate">{scan.name}</h4>
                                      <Badge variant="outline" className="text-xs shrink-0">
                                        <TypeIcon className={`h-3 w-3 mr-1 ${typeConfig.color}`} />
                                        {scan.scanType.replace('_', ' ')}
                                      </Badge>
                                      
                                      {/* Trend indicator */}
                                      {trend && (
                                        <span className={`shrink-0 ${
                                          trend === 'improving' ? 'text-green-500' :
                                          trend === 'worsening' ? 'text-red-500' : 'text-gray-400'
                                        }`}>
                                          {trend === 'improving' ? (
                                            <TrendingUp className="h-4 w-4" />
                                          ) : trend === 'worsening' ? (
                                            <TrendingDown className="h-4 w-4" />
                                          ) : (
                                            <Minus className="h-4 w-4" />
                                          )}
                                        </span>
                                      )}
                                    </div>

                                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
                                      <span>{formatTime(scan.startedAt)}</span>
                                      <span>Duration: {getDuration(scan.startedAt, scan.completedAt)}</span>
                                      <span>{scan._count?.targets || 0} target{(scan._count?.targets || 0) !== 1 ? 's' : ''}</span>
                                    </div>

                                    {/* Vuln badges */}
                                    {(vulns.critical > 0 || vulns.high > 0 || vulns.medium > 0 || vulns.low > 0) && (
                                      <div className="flex items-center gap-2 mt-2">
                                        {vulns.critical > 0 && (
                                          <Badge variant="destructive" className="text-xs px-1.5 py-0">
                                            {vulns.critical} Critical
                                          </Badge>
                                        )}
                                        {vulns.high > 0 && (
                                          <Badge className="bg-orange-500 text-xs px-1.5 py-0">
                                            {vulns.high} High
                                          </Badge>
                                        )}
                                        {vulns.medium > 0 && (
                                          <Badge variant="secondary" className="text-xs px-1.5 py-0">
                                            {vulns.medium} Medium
                                          </Badge>
                                        )}
                                        {vulns.low > 0 && (
                                          <Badge variant="outline" className="text-xs px-1.5 py-0">
                                            {vulns.low} Low
                                          </Badge>
                                        )}
                                      </div>
                                    )}
                                  </div>
                                </div>

                                <div className="text-right shrink-0">
                                  <Badge 
                                    variant={scan.status === 'COMPLETED' ? 'default' : 'secondary'}
                                    className={`${scan.status === 'FAILED' ? 'bg-red-100 text-red-700 dark:bg-red-900 dark:text-red-300' : ''}`}
                                  >
                                    {scan.status}
                                  </Badge>
                                  {scan.progress < 100 && scan.status === 'RUNNING' && (
                                    <p className="text-xs text-muted-foreground mt-1">
                                      {Math.round(scan.progress)}%
                                    </p>
                                  )}
                                </div>
                              </div>

                              {/* Expanded Details */}
                              {isExpanded && (
                                <>
                                  <Separator className="my-4" />
                                  <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm">
                                    <div>
                                      <span className="text-muted-foreground">Started:</span>
                                      <p className="font-medium">{scan.startedAt ? new Date(scan.startedAt).toLocaleString() : '-'}</p>
                                    </div>
                                    <div>
                                      <span className="text-muted-foreground">Completed:</span>
                                      <p className="font-medium">{scan.completedAt ? new Date(scan.completedAt).toLocaleString() : '-'}</p>
                                    </div>
                                    <div>
                                      <span className="text-muted-foreground">Progress:</span>
                                      <p className="font-medium">{Math.round(scan.progress)}%</p>
                                    </div>
                                    <div>
                                      <span className="text-muted-foreground">Total Vulns:</span>
                                      <p className="font-medium">{scan.totalVulns}</p>
                                    </div>
                                  </div>

                                  <div className="mt-4 flex gap-2">
                                    <Button size="sm" variant="outline">
                                      View Full Report
                                    </Button>
                                    <Button size="sm" variant="outline">
                                      Re-run Scan
                                    </Button>
                                  </div>
                                </>
                              )}
                            </CardContent>
                          </Card>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            ))}
          </div>
        </ScrollArea>
      )}
    </div>
  );
}

export default ScanTimeline;

// Need to import Globe for SCAN_TYPE_CONFIG
import { Globe } from 'lucide-react';
