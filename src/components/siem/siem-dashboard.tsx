'use client';

/**
 * SIEM Dashboard Component
 * Comprehensive Security Information and Event Management interface
 * 
 * Features:
 * - Real-time event stream with auto-scrolling and filtering
 * - Alert management with acknowledge/assign/resolve actions
 * - Correlation rules display with enable/disable toggles
 * - Interactive timeline view of events
 * - Analytics charts (source IPs, event types, severity trends, hourly volume)
 * - Collapsible sidebar with quick filters and saved searches
 * 
 * @component SIEMDashboard
 */

import React, { useState, useEffect, useCallback, useMemo } from 'react';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Separator } from '@/components/ui/separator';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/tooltip';
import {
  SIEMEvent,
  SIEMAlert,
  CorrelationRule,
  SIEMMetrics,
  Severity,
  SEVERITY_COLORS,
  generateMockEvent,
} from './siem-types';
import { EventStream } from './event-stream';
import { AlertPanel } from './alert-panel';
import { CorrelationRules } from './correlation-rules';
import { SIEMCharts } from './siem-charts';
import {
  Activity,
  AlertTriangle,
  Shield,
  Zap,
  Clock,
  Bell,
  Search,
  Filter,
  RefreshCw,
  Server,
  Wifi,
  WifiOff,
  ChevronLeft,
  ChevronRight,
  Star,
  History,
  LayoutGrid,
  List,
  BarChart3,
  Settings2,
  Eye,
  TrendingUp,
  Globe,
  ArrowUpRight,
  ArrowDownRight,
  Minus,
  Radio,
  Pause,
  Play,
  Download,
  Maximize2,
  PanelLeftClose,
  PanelLeftOpen,
} from 'lucide-react';

// ============================================================================
// Main Dashboard Component
// ============================================================================

interface SIEMDashboardProps {
  /** External events data (optional - will generate mock data if not provided) */
  events?: SIEMEvent[];
  /** External alerts data */
  alerts?: SIEMAlert[];
  /** External correlation rules */
  rules?: CorrelationRule[];
  /** Custom API endpoint for SIEM engine */
  apiEndpoint?: string;
  /** Enable auto-generation of mock events for demo */
  demoMode?: boolean;
  /** Callback when an alert action is performed */
  onAlertAction?: (alertId: string, action: string, payload?: string) => void;
}

export function SIEMDashboard({
  events: externalEvents,
  alerts: externalAlerts,
  rules: externalRules,
  apiEndpoint = '/api/tools/siem-engine/execute?XTransformPort=3084',
  demoMode = true,
  onAlertAction,
}: SIEMDashboardProps) {
  // ========================================================================
  // State Management
  // ========================================================================
  
  const [activeTab, setActiveTab] = useState('events');
  const [sidebarOpen, setSidebarOpen] = useState(true);
  const [isConnected, setIsConnected] = useState(true);
  const [lastSync, setLastSync] = useState(new Date());
  const [events, setEvents] = useState<SIEMEvent[]>(externalEvents || []);
  const [currentEps, setCurrentEps] = useState(0);
  const [selectedEvent, setSelectedEvent] = useState<SIEMEvent | null>(null);

  // Saved searches state
  const [savedSearches] = useState([
    { id: '1', name: 'Critical Auth Failures', query: 'severity:critical eventType:authentication' },
    { id: '2', name: 'Suspicious Network Activity', query: 'source:firewall severity:high' },
    { id: '3', name: 'Malware Detections', query: 'eventType:malware' },
    { id: '4', name: 'Privilege Escalation', query: 'eventType:privilege' },
  ]);

  // Quick filter state
  const [quickFilters, setQuickFilters] = useState({
    showOnlyCritical: false,
    lastHourOnly: false,
    unacknowledgedOnly: false,
  });

  // Event counter for generating unique IDs
  const eventCounterRef = useRef(0);

  // ========================================================================
  // Effects & Data Generation
  // ========================================================================

  // Simulate real-time event generation in demo mode
  useEffect(() => {
    if (!demoMode) return;

    const interval = setInterval(() => {
      eventCounterRef.current += 1;
      const newEvent = generateMockEvent(eventCounterRef.current);
      
      setEvents(prev => [newEvent, ...prev].slice(0, 500));
      setLastSync(new Date());
      
      // Update EPS (simulated)
      setCurrentEps(Math.floor(Math.random() * 50) + 10);
    }, Math.random() * 2000 + 1000); // 1-3 second intervals

    return () => clearInterval(interval);
  }, [demoMode]);

  // Update events when external data changes
  useEffect(() => {
    if (externalEvents) {
      setEvents(externalEvents);
    }
  }, [externalEvents]);

  // Simulate connection status
  useEffect(() => {
    const connectionInterval = setInterval(() => {
      setIsConnected(prev => Math.random() > 0.05 ? true : prev); // 95% uptime simulation
    }, 30000);

    return () => clearInterval(connectionInterval);
  }, []);

  // ========================================================================
  // Computed Metrics
  // ========================================================================

  const metrics: SIEMMetrics = useMemo(() => {
    const now = new Date();
    const oneHourAgo = new Date(now.getTime() - 3600000);
    const twentyFourHoursAgo = new Date(now.getTime() - 86400000);

    const eventsToday = events.filter(e => new Date(e.timestamp) > twentyFourHoursAgo).length;
    const criticalAlerts = events.filter(e => e.severity === 'critical').length;
    
    return {
      totalEvents: events.length,
      criticalAlerts,
      eps: currentEps,
      mttd: Math.floor(Math.random() * 15) + 5, // Simulated MTTD: 5-20 minutes
      activeAlerts: externalAlerts?.filter(a => a.status === 'active').length || Math.floor(criticalAlerts * 0.3),
      eventsToday,
      events24h: eventsToday,
    };
  }, [events, currentEps, externalAlerts]);

  // Recent alerts summary for sidebar
  const recentAlerts = useMemo(() => {
    if (!externalAlerts) return [];
    return externalAlerts
      .filter(a => a.status === 'active')
      .sort((a, b) => new Date(b.triggeredAt).getTime() - new Date(a.triggeredAt).getTime())
      .slice(0, 5);
  }, [externalAlerts]);

  // ========================================================================
  // Handlers
  // ========================================================================

  const handleRefresh = useCallback(() => {
    setLastSync(new Date());
    // In production, this would fetch fresh data from the API
  }, []);

  const handleExportData = useCallback(() => {
    const exportData = {
      exportTime: new Date().toISOString(),
      metrics,
      events: events.slice(0, 100),
      generatedBy: 'SECURITI SIEM Dashboard',
    };

    const blob = new Blob([JSON.stringify(exportData, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `siem-export-${new Date().toISOString().split('T')[0]}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }, [metrics, events]);

  const formatTimestamp = (date: Date) => {
    return date.toLocaleTimeString('en-US', {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    });
  };

  // ========================================================================
  // Render
  // ========================================================================

  return (
    <TooltipProvider>
      <div className="flex h-[calc(100vh-4rem)] bg-background">
        {/* ================================================================== */}
        {/* Sidebar */}
        {/* ================================================================== */}
        <aside
          className={`${
            sidebarOpen ? 'w-72' : 'w-0'
          } transition-all duration-300 overflow-hidden border-r bg-card flex-shrink-0`}
        >
          <div className="w-72 h-full flex flex-col">
            {/* Sidebar Header */}
            <div className="p-4 border-b">
              <div className="flex items-center justify-between">
                <h2 className="font-semibold text-sm">SIEM Navigator</h2>
                <Button
                  variant="ghost"
                  size="sm"
                  className="h-7 w-7 p-0"
                  onClick={() => setSidebarOpen(false)}
                >
                  <PanelLeftClose className="h-4 w-4" />
                </Button>
              </div>
            </div>

            <ScrollArea className="flex-1">
              <div className="p-4 space-y-6">
                {/* Connection Status */}
                <div>
                  <label className="text-xs font-medium text-muted-foreground uppercase tracking-wider mb-2 block">
                    Engine Status
                  </label>
                  <Card className={`p-3 ${isConnected ? 'border-green-500/30 bg-green-500/5' : 'border-red-500/30 bg-red-500/5'}`}>
                    <div className="flex items-center gap-2">
                      {isConnected ? (
                        <>
                          <Wifi className="h-4 w-4 text-green-400" />
                          <span className="text-sm text-green-400">Connected</span>
                        </>
                      ) : (
                        <>
                          <WifiOff className="h-4 w-4 text-red-400" />
                          <span className="text-sm text-red-400">Disconnected</span>
                        </>
                      )}
                      <div className="ml-auto">
                        <span className={`relative flex h-2 w-2 ${isConnected ? '' : 'animate-pulse'}`}>
                          <span className={`animate-ping absolute inline-flex h-full w-full rounded-full ${isConnected ? 'bg-green-400' : 'bg-red-400'} opacity-75`}></span>
                          <span className={`relative inline-flex rounded-full h-2 w-2 ${isConnected ? 'bg-green-500' : 'bg-red-500'}`}></span>
                        </span>
                      </div>
                    </div>
                    <p className="text-xs text-muted-foreground mt-1">
                      Port: 3084 • Last sync: {formatTimestamp(lastSync)}
                    </p>
                  </Card>
                </div>

                {/* Quick Filters */}
                <div>
                  <label className="text-xs font-medium text-muted-foreground uppercase tracking-wider mb-2 block flex items-center gap-1">
                    <Filter className="h-3 w-3" /> Quick Filters
                  </label>
                  <div className="space-y-2">
                    <button
                      onClick={() => setQuickFilters(f => ({ ...f, showOnlyCritical: !f.showOnlyCritical }))}
                      className={`w-full flex items-center gap-2 px-3 py-2 rounded-md text-sm transition-colors ${
                        quickFilters.showOnlyCritical
                          ? 'bg-red-500/15 text-red-400 border border-red-500/30'
                          : 'bg-muted hover:bg-muted/80 text-muted-foreground'
                      }`}
                    >
                      <AlertTriangle className="h-4 w-4" />
                      Critical Only
                    </button>
                    <button
                      onClick={() => setQuickFilters(f => ({ ...f, lastHourOnly: !f.lastHourOnly }))}
                      className={`w-full flex items-center gap-2 px-3 py-2 rounded-md text-sm transition-colors ${
                        quickFilters.lastHourOnly
                          ? 'bg-blue-500/15 text-blue-400 border border-blue-500/30'
                          : 'bg-muted hover:bg-muted/80 text-muted-foreground'
                      }`}
                    >
                      <Clock className="h-4 w-4" />
                      Last Hour Only
                    </button>
                    <button
                      onClick={() => setQuickFilters(f => ({ ...f, unacknowledgedOnly: !f.unacknowledgedOnly }))}
                      className={`w-full flex items-center gap-2 px-3 py-2 rounded-md text-sm transition-colors ${
                        quickFilters.unacknowledgedOnly
                          ? 'bg-orange-500/15 text-orange-400 border border-orange-500/30'
                          : 'bg-muted hover:bg-muted/80 text-muted-foreground'
                      }`}
                    >
                      <Bell className="h-4 w-4" />
                      Unacknowledged Only
                    </button>
                  </div>
                </div>

                <Separator />

                {/* Saved Searches */}
                <div>
                  <label className="text-xs font-medium text-muted-foreground uppercase tracking-wider mb-2 block flex items-center gap-1">
                    <Star className="h-3 w-3" /> Saved Searches
                  </label>
                  <div className="space-y-1">
                    {savedSearches.map(search => (
                      <button
                        key={search.id}
                        className="w-full flex items-center gap-2 px-3 py-2 rounded-md text-sm text-left hover:bg-muted transition-colors"
                      >
                        <Search className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                        <span className="truncate">{search.name}</span>
                      </button>
                    ))}
                    <button className="w-full flex items-center justify-center gap-1 px-3 py-2 rounded-md text-sm text-primary hover:bg-primary/10 transition-colors">
                      <PlusIcon className="h-3.5 w-3.5" />
                      New Search
                    </button>
                  </div>
                </div>

                <Separator />

                {/* Recent Alerts Summary */}
                <div>
                  <label className="text-xs font-medium text-muted-foreground uppercase tracking-wider mb-2 block flex items-center gap-1">
                    <History className="h-3 w-3" /> Recent Alerts
                  </label>
                  <div className="space-y-2">
                    {recentAlerts.length === 0 ? (
                      <p className="text-xs text-muted-foreground text-center py-4">
                        No recent alerts
                      </p>
                    ) : (
                      recentAlerts.map(alert => (
                        <div
                          key={alert.id}
                          className="p-2 rounded-md bg-muted/50 hover:bg-muted transition-colors cursor-pointer"
                        >
                          <div className="flex items-start gap-2">
                            <Badge
                              variant="outline"
                              className={`${SEVERITY_COLORS[alert.severity].bg} ${SEVERITY_COLORS[alert.severity].text} ${SEVERITY_COLORS[alert.severity].border} text-[10px] mt-0.5`}
                            >
                              {alert.severity.charAt(0).toUpperCase()}
                            </Badge>
                            <div className="min-w-0 flex-1">
                              <p className="text-xs font-medium truncate">{alert.ruleName}</p>
                              <p className="text-[10px] text-muted-foreground">
                                {alert.eventCount} events
                              </p>
                            </div>
                          </div>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              </div>
            </ScrollArea>
          </div>
        </aside>

        {/* ================================================================== */}
        {/* Main Content Area */}
        {/* ================================================================== */}
        <main className="flex-1 flex flex-col min-w-0 overflow-hidden">
          {/* ---------------------------------------------------------------- */}
          {/* Header Bar */}
          {/* ---------------------------------------------------------------- */}
          <header className="border-b bg-card px-6 py-3">
            <div className="flex items-center gap-4">
              {/* Sidebar Toggle */}
              {!sidebarOpen && (
                <Button
                  variant="ghost"
                  size="sm"
                  className="h-8 w-8 p-0"
                  onClick={() => setSidebarOpen(true)}
                >
                  <PanelLeftOpen className="h-4 w-4" />
                </Button>
              )}

              {/* Title & Status */}
              <div className="flex items-center gap-3">
                <Shield className="h-6 w-6 text-primary" />
                <div>
                  <h1 className="text-lg font-bold">SIEM Dashboard</h1>
                  <p className="text-xs text-muted-foreground">
                    Security Information & Event Management
                  </p>
                </div>
              </div>

              {/* Status Indicators */}
              <div className="flex items-center gap-4 ml-auto">
                {/* Engine Status */}
                <Tooltip>
                  <TooltipTrigger asChild>
                    <div className="flex items-center gap-2 px-3 py-1.5 rounded-full bg-muted text-sm">
                      <Server className="h-4 w-4 text-green-400" />
                      <span className="text-xs font-mono">{isConnected ? 'ONLINE' : 'OFFLINE'}</span>
                    </div>
                  </TooltipTrigger>
                  <TooltipContent>SIEM Engine Status</TooltipContent>
                </Tooltip>

                {/* Events Per Second */}
                <Tooltip>
                  <TooltipTrigger asChild>
                    <div className="flex items-center gap-2 px-3 py-1.5 rounded-full bg-muted text-sm">
                      <Zap className="h-4 w-4 text-yellow-400" />
                      <span className="text-xs font-mono">{metrics.eps} EPS</span>
                    </div>
                  </TooltipTrigger>
                  <TooltipContent>Events Per Second</TooltipContent>
                </Tooltip>

                {/* Active Alerts */}
                <Tooltip>
                  <TooltipTrigger asChild>
                    <div className="flex items-center gap-2 px-3 py-1.5 rounded-full bg-red-500/10 text-red-400 text-sm">
                      <Bell className="h-4 w-4" />
                      <span className="text-xs font-semibold">{metrics.activeAlerts} Active</span>
                    </div>
                  </TooltipTrigger>
                  <TooltipContent>Active Alerts</TooltipContent>
                </Tooltip>

                {/* Last Sync */}
                <Tooltip>
                  <TooltipTrigger asChild>
                    <div className="flex items-center gap-2 px-3 py-1.5 rounded-full bg-muted text-sm text-muted-foreground">
                      <RefreshCw className={`h-3.5 w-3.5 ${Date.now() - lastSync.getTime() < 5000 ? 'animate-spin' : ''}`} />
                      <span className="text-xs font-mono">{formatTimestamp(lastSync)}</span>
                    </div>
                  </TooltipTrigger>
                  <TooltipContent>Last Synchronized</TooltipContent>
                </Tooltip>

                {/* Actions */}
                <Button variant="outline" size="sm" className="gap-1" onClick={handleRefresh}>
                  <RefreshCw className="h-4 w-4" />
                  Refresh
                </Button>

                <Button variant="outline" size="sm" className="gap-1" onClick={handleExportData}>
                  <Download className="h-4 w-4" />
                  Export
                </Button>
              </div>
            </div>
          </header>

          {/* ---------------------------------------------------------------- */}
          {/* Top Metrics Row */}
          {/* ---------------------------------------------------------------- */}
          <div className="px-6 py-4 border-b bg-card/50">
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
              {/* Total Events */}
              <MetricCard
                title="Total Events (24h)"
                value={metrics.events24h.toLocaleString()}
                icon={<Activity className="h-5 w-5" />}
                trend={{ value: 12.5, direction: 'up' }}
                color="blue"
              />

              {/* Critical Alerts */}
              <MetricCard
                title="Critical Alerts"
                value={metrics.criticalAlerts.toString()}
                icon={<AlertTriangle className="h-5 w-5" />}
                trend={{ value: 3.2, direction: 'down' }}
                color="red"
              />

              {/* EPS */}
              <MetricCard
                title="Events / Second"
                value={metrics.eps.toString()}
                icon={<Zap className="h-5 w-5" />}
                trend={{ value: 5.8, direction: 'up' }}
                color="yellow"
              />

              {/* MTTD */}
              <MetricCard
                title="MTTD"
                value={`${metrics.mttd}m`}
                icon={<Clock className="h-5 w-5" />}
                trend={{ value: 18.3, direction: 'down' }}
                color="green"
                subtitle="Mean Time to Detect"
              />
            </div>
          </div>

          {/* ---------------------------------------------------------------- */}
          {/* Main Content Tabs */}
          {/* ---------------------------------------------------------------- */}
          <div className="flex-1 overflow-auto p-6">
            <Tabs value={activeTab} onValueChange={setActiveTab} className="h-full">
              <TabsList className="mb-4">
                <TabsTrigger value="events" className="gap-1.5">
                  <Radio className="h-4 w-4" />
                  Live Events
                </TabsTrigger>
                <TabsTrigger value="alerts" className="gap-1.5">
                  <Bell className="h-4 w-4" />
                  Alerts
                  {metrics.activeAlerts > 0 && (
                    <Badge variant="destructive" className="ml-1 h-5 min-w-5 text-[10px] px-1">
                      {metrics.activeAlerts}
                    </Badge>
                  )}
                </TabsTrigger>
                <TabsTrigger value="rules" className="gap-1.5">
                  <Settings2 className="h-4 w-4" />
                  Correlation Rules
                </TabsTrigger>
                <TabsTrigger value="timeline" className="gap-1.5">
                  <BarChart3 className="h-4 w-4" />
                  Timeline
                </TabsTrigger>
                <TabsTrigger value="analytics" className="gap-1.5">
                  <TrendingUp className="h-4 w-4" />
                  Analytics
                </TabsTrigger>
              </TabsList>

              {/* Live Event Stream Tab */}
              <TabsContent value="events" className="mt-0">
                <EventStream
                  events={events}
                  autoGenerate={demoMode}
                  onEventSelect={setSelectedEvent}
                />
              </TabsContent>

              {/* Alert Management Tab */}
              <TabsContent value="alerts" className="mt-0">
                <AlertPanel
                  alerts={externalAlerts}
                  onAlertAction={(id, action, payload) => onAlertAction?.(id, action, payload)}
                />
              </TabsContent>

              {/* Correlation Rules Tab */}
              <TabsContent value="rules" className="mt-0">
                <CorrelationRules
                  rules={externalRules}
                />
              </TabsContent>

              {/* Timeline View Tab */}
              <TabsContent value="timeline" className="mt-0">
                <TimelineView events={events} />
              </TabsContent>

              {/* Analytics Tab */}
              <TabsContent value="analytics" className="mt-0">
                <SIEMCharts />
              </TabsContent>
            </Tabs>
          </div>
        </main>
      </div>
    </TooltipProvider>
  );
}

// ============================================================================
// Sub-Components
// ============================================================================

// Metric Card Component
interface MetricCardProps {
  title: string;
  value: string;
  icon: React.ReactNode;
  trend?: { value: number; direction: 'up' | 'down' | 'neutral' };
  color: 'red' | 'orange' | 'yellow' | 'green' | 'blue';
  subtitle?: string;
}

function MetricCard({ title, value, icon, trend, color, subtitle }: MetricCardProps) {
  const colorClasses = {
    red: 'border-red-500/30 bg-red-500/5',
    orange: 'border-orange-500/30 bg-orange-500/5',
    yellow: 'border-yellow-500/30 bg-yellow-500/5',
    green: 'border-green-500/30 bg-green-500/5',
    blue: 'border-blue-500/30 bg-blue-500/5',
  };

  const iconColors = {
    red: 'text-red-400',
    orange: 'text-orange-400',
    yellow: 'text-yellow-400',
    green: 'text-green-400',
    blue: 'text-blue-400',
  };

  const trendColors = {
    up: trend?.value && trend.value > 0 ? 'text-red-400' : 'text-green-400',
    down: trend?.value && trend.value > 0 ? 'text-green-400' : 'text-red-400',
    neutral: 'text-gray-400',
  };

  return (
    <Card className={`p-4 ${colorClasses[color]}`}>
      <div className="flex items-start justify-between">
        <div>
          <p className="text-xs text-muted-foreground">{title}</p>
          <p className="text-2xl font-bold mt-1">{value}</p>
          {subtitle && (
            <p className="text-[10px] text-muted-foreground mt-0.5">{subtitle}</p>
          )}
        </div>
        <div className={`${iconColors[color]} opacity-80`}>
          {icon}
        </div>
      </div>
      {trend && (
        <div className={`flex items-center gap-1 mt-2 text-xs ${trendColors[trend.direction]}`}>
          {trend.direction === 'up' ? (
            <ArrowUpRight className="h-3 w-3" />
          ) : trend.direction === 'down' ? (
            <ArrowDownRight className="h-3 w-3" />
          ) : (
            <Minus className="h-3 w-3" />
          )}
          <span>{trend.value}% from last period</span>
        </div>
      )}
    </Card>
  );
}

// Timeline View Component
interface TimelineViewProps {
  events: SIEMEvent[];
}

function TimelineView({ events }: TimelineViewProps) {
  const [zoomLevel, setZoomLevel] = useState(1);
  const [selectedTimelineEvent, setSelectedTimelineEvent] = useState<string | null>(null);

  // Group events by time intervals for clustering
  const timelineClusters = useMemo(() => {
    const clusters: Array<{
      time: string;
      count: number;
      severities: Record<string, number>;
      events: SIEMEvent[];
      x: number;
    }> = [];

    const intervalMs = 3600000 / zoomLevel; // 1 hour base, adjusted by zoom
    
    // Get time range
    if (events.length === 0) return clusters;
    
    const times = events.map(e => new Date(e.timestamp).getTime());
    const minTime = Math.min(...times);
    const maxTime = Math.max(...times);
    
    // Create time slots
    let currentSlot = minTime;
    while (currentSlot <= maxTime) {
      const slotEnd = currentSlot + intervalMs;
      const slotEvents = events.filter(e => {
        const t = new Date(e.timestamp).getTime();
        return t >= currentSlot && t < slotEnd;
      });

      if (slotEvents.length > 0) {
        const severities: Record<string, number> = {};
        slotEvents.forEach(e => {
          severities[e.severity] = (severities[e.severity] || 0) + 1;
        });

        clusters.push({
          time: new Date(currentSlot).toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' }),
          count: slotEvents.length,
          severities,
          events: slotEvents.slice(0, 10), // Limit for performance
          x: ((currentSlot - minTime) / (maxTime - minTime)) * 100,
        });
      }

      currentSlot = slotEnd;
    }

    return clusters;
  }, [events, zoomLevel]);

  return (
    <div className="space-y-4">
      {/* Controls */}
      <Card>
        <CardContent className="p-4">
          <div className="flex items-center gap-4">
            <span className="text-sm font-medium">Zoom Level:</span>
            <div className="flex items-center gap-2">
              {[0.5, 1, 2, 4, 8].map(level => (
                <Button
                  key={level}
                  variant={zoomLevel === level ? 'default' : 'outline'}
                  size="sm"
                  onClick={() => setZoomLevel(level)}
                  className="min-w-[40px]"
                >
                  {level}x
                </Button>
              ))}
            </div>
            <div className="ml-auto text-sm text-muted-foreground">
              Showing {timelineClusters.length} time clusters • {Math.min(events.length, 500)} events
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Timeline Visualization */}
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-base font-semibold flex items-center gap-2">
            <BarChart3 className="h-5 w-5 text-primary" />
            Event Timeline
          </CardTitle>
        </CardHeader>
        <CardContent>
          <div className="relative h-[300px] bg-muted/30 rounded-lg p-4 overflow-x-auto">
            {/* Time axis */}
            <svg viewBox="0 0 1000 200" className="w-full h-full min-w-[600px]" preserveAspectRatio="none">
              {/* Background grid */}
              {Array.from({ length: 10 }).map((_, i) => (
                <line
                  key={i}
                  x1={i * 100 + 50}
                  y1="20"
                  x2={i * 100 + 50}
                  y2="180"
                  stroke="currentColor"
                  strokeWidth="0.5"
                  className="text-border"
                />
              ))}

              {/* Cluster bars */}
              {timelineClusters.map((cluster, idx) => {
                const maxCount = Math.max(...timelineClusters.map(c => c.count));
                const barHeight = (cluster.count / maxCount) * 140;
                const x = 50 + cluster.x * 900;
                
                // Determine dominant severity for coloring
                const dominantSeverity = Object.entries(cluster.severities)
                  .sort(([,a], [,b]) => b - a)[0]?.[0] || 'info';
                const colors = SEVERITY_COLORS[dominantSeverity as Severity];

                return (
                  <g key={idx}>
                    {/* Bar */}
                    <rect
                      x={x - 8}
                      y={180 - barHeight}
                      width="16"
                      height={barHeight}
                      fill={colors.dot.replace('bg-', '').replace('-500', '-400')}
                      rx="2"
                      className="cursor-pointer hover:opacity-80 transition-opacity"
                      onClick={() => setSelectedTimelineEvent(
                        selectedTimelineEvent === cluster.time ? null : cluster.time
                      )}
                    />
                    
                    {/* Count label if selected or large enough */}
                    {(selectedTimelineEvent === cluster.time || cluster.count > maxCount * 0.5) && (
                      <text
                        x={x}
                        y={175 - barHeight}
                        textAnchor="middle"
                        className="fill-foreground text-[10px]"
                        fontSize="9"
                      >
                        {cluster.count}
                      </text>
                    )}

                    {/* Time label */}
                    {idx % Math.ceil(timelineClusters.length / 10) === 0 && (
                      <text
                        x={x}
                        y="195"
                        textAnchor="middle"
                        className="fill-muted-foreground"
                        fontSize="8"
                      >
                        {cluster.time}
                      </text>
                    )}
                  </g>
                );
              })}

              {/* Axis line */}
              <line x1="50" y1="180" x2="950" y2="180" stroke="currentColor" strokeWidth="1" className="text-border" />
            </svg>
          </div>

          {/* Selected cluster details */}
          {selectedTimelineEvent && (() => {
            const cluster = timelineClusters.find(c => c.time === selectedTimelineEvent);
            if (!cluster) return null;

            return (
              <div className="mt-4 p-4 bg-muted/30 rounded-lg">
                <h4 className="font-medium text-sm mb-2">
                  Events at {cluster.time} ({cluster.count} total)
                </h4>
                <div className="grid grid-cols-2 md:grid-cols-4 gap-2 mb-3">
                  {Object.entries(cluster.severities).map(([sev, count]) => (
                    <div key={sev} className="flex items-center gap-2 text-xs">
                      <span className={`w-2 h-2 rounded-full ${SEVERITY_COLORS[sev as Severity].dot}`} />
                      <span className="capitalize">{sev}:</span>
                      <span className="font-mono">{count}</span>
                    </div>
                  ))}
                </div>
                <div className="max-h-40 overflow-y-auto space-y-1">
                  {cluster.events.map(event => (
                    <div key={event.id} className="flex items-center gap-2 p-2 bg-background rounded text-xs">
                      <span className={`w-1.5 h-1.5 rounded-full ${SEVERITY_COLORS[event.severity].dot}`} />
                      <span className="truncate flex-1">{event.title}</span>
                      <Badge variant="outline" className={`${SEVERITY_COLORS[event.severity].bg} ${SEVERITY_COLORS[event.severity].text} text-[10px]`}>
                        {event.severity}
                      </Badge>
                    </div>
                  ))}
                </div>
              </div>
            );
          })()}
        </CardContent>
      </Card>
    </div>
  );
}

// Plus Icon (inline to avoid import issues)
function PlusIcon(props: React.SVGProps<SVGSVGElement>) {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}>
      <path d="M5 12h14" /><path d="M12 5v14" />
    </svg>
  );
}

// Ref hook for event counter
import { useRef } from 'react';

// Default export
export default SIEMDashboard;
