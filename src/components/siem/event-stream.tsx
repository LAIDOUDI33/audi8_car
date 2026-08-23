'use client';

/**
 * Live Event Stream Component
 * Real-time SIEM event display with auto-scrolling, filtering, and severity highlighting
 */

import React, { useState, useEffect, useRef, useCallback, useMemo } from 'react';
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
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/tooltip';
import {
  SIEMEvent,
  Severity,
  EventSource,
  EventType,
  SEVERITY_COLORS,
  generateMockEvent,
} from './siem-types';
import {
  Activity,
  Pause,
  Play,
  Filter,
  Search,
  RefreshCw,
  AlertCircle,
  ChevronDown,
  ChevronUp,
  Eye,
  Copy,
  ExternalLink,
  Shield,
  Target,
  Clock,
  Globe,
  FileText,
} from 'lucide-react';

interface EventStreamProps {
  events?: SIEMEvent[];
  autoGenerate?: boolean;
  maxEvents?: number;
  onEventSelect?: (event: SIEMEvent) => void;
}

export function EventStream({
  events: externalEvents,
  autoGenerate = true,
  maxEvents = 100,
  onEventSelect,
}: EventStreamProps) {
  const [events, setEvents] = useState<SIEMEvent[]>([]);
  const [isPaused, setIsPaused] = useState(false);
  const [selectedEvent, setSelectedEvent] = useState<SIEMEvent | null>(null);
  const [filterSeverity, setFilterSeverity] = useState<Severity | 'all'>('all');
  const [filterSource, setFilterSource] = useState<EventSource | 'all'>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [timeRange, setTimeRange] = useState<'1h' | '6h' | '12h' | '24h' | 'all'>('all');
  
  const scrollRef = useRef<HTMLDivElement>(null);
  const eventCounterRef = useRef(0);

  // Generate mock events for demo
  useEffect(() => {
    if (!autoGenerate || !isPaused) return;

    const interval = setInterval(() => {
      eventCounterRef.current += 1;
      const newEvent = generateMockEvent(eventCounterRef.current);
      
      setEvents(prev => {
        const updated = [newEvent, ...prev];
        return updated.slice(0, maxEvents);
      });
    }, Math.random() * 3000 + 1000); // Random interval between 1-4 seconds

    return () => clearInterval(interval);
  }, [autoGenerate, isPaused, maxEvents]);

  // Use external events if provided
  useEffect(() => {
    if (externalEvents) {
      setEvents(externalEvents.slice(0, maxEvents));
    }
  }, [externalEvents, maxEvents]);

  // Auto-scroll to top on new events
  useEffect(() => {
    if (!isPaused && scrollRef.current && selectedEvent === null) {
      scrollRef.current.scrollTop = 0;
    }
  }, [events.length, isPaused, selectedEvent]);

  // Filter events based on current filters
  const filteredEvents = useMemo(() => {
    return events.filter(event => {
      // Severity filter
      if (filterSeverity !== 'all' && event.severity !== filterSeverity) {
        return false;
      }

      // Source filter
      if (filterSource !== 'all' && event.source !== filterSource) {
        return false;
      }

      // Time range filter
      if (timeRange !== 'all') {
        const eventTime = new Date(event.timestamp).getTime();
        const now = Date.now();
        const ranges = {
          '1h': 60 * 60 * 1000,
          '6h': 6 * 60 * 60 * 1000,
          '12h': 12 * 60 * 60 * 1000,
          '24h': 24 * 60 * 60 * 1000,
        };
        if (now - eventTime > ranges[timeRange]) {
          return false;
        }
      }

      // Search query filter
      if (searchQuery.trim()) {
        const query = searchQuery.toLowerCase();
        return (
          event.title.toLowerCase().includes(query) ||
          event.description.toLowerCase().includes(query) ||
          event.sourceIp.includes(query) ||
          (event.destinationIp && event.destinationIp.includes(query)) ||
          event.eventType.toLowerCase().includes(query)
        );
      }

      return true;
    });
  }, [events, filterSeverity, filterSource, searchQuery, timeRange]);

  const handleEventClick = useCallback((event: SIEMEvent) => {
    setSelectedEvent(selectedEvent?.id === event.id ? null : event);
    onEventSelect?.(event);
  }, [selectedEvent, onEventSelect]);

  const handleCopyLog = useCallback((log: string) => {
    navigator.clipboard.writeText(log);
  }, []);

  const getSeverityBadge = (severity: Severity) => {
    const colors = SEVERITY_COLORS[severity];
    return (
      <Badge 
        variant="outline" 
        className={`${colors.bg} ${colors.text} ${colors.border} capitalize`}
      >
        <span className={`w-2 h-2 rounded-full ${colors.dot} mr-1`} />
        {severity}
      </Badge>
    );
  };

  const formatTimestamp = (timestamp: string) => {
    const date = new Date(timestamp);
    return date.toLocaleTimeString('en-US', {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    });
  };

  const getEventTypeIcon = (type: EventType) => {
    switch (type) {
      case 'authentication':
        return <Shield className="h-4 w-4" />;
      case 'network':
        return <Globe className="h-4 w-4" />;
      case 'file':
        return <FileText className="h-4 w-4" />;
      case 'process':
        return <Activity className="h-4 w-4" />;
      default:
        return <AlertCircle className="h-4 w-4" />;
    }
  };

  // Event counts by severity
  const severityCounts = useMemo(() => {
    const counts: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    events.forEach(e => counts[e.severity]++);
    return counts;
  }, [events]);

  return (
    <TooltipProvider>
      <div className="space-y-4">
        {/* Controls Bar */}
        <Card>
          <CardContent className="p-4">
            <div className="flex flex-wrap items-center gap-3">
              {/* Pause/Play Toggle */}
              <Button
                variant={isPaused ? "default" : "outline"}
                size="sm"
                onClick={() => setIsPaused(!isPaused)}
                className="gap-2"
              >
                {isPaused ? <Play className="h-4 w-4" /> : <Pause className="h-4 w-4" />}
                {isPaused ? 'Resume' : 'Pause'}
              </Button>

              {/* Search */}
              <div className="relative flex-1 min-w-[200px] max-w-sm">
                <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
                <Input
                  placeholder="Search events..."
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
                  <SelectItem value="info">Info</SelectItem>
                </SelectContent>
              </Select>

              {/* Source Filter */}
              <Select value={filterSource} onValueChange={(v) => setFilterSource(v as EventSource | 'all')}>
                <SelectTrigger className="w-[130px]">
                  <SelectValue placeholder="Source" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All Sources</SelectItem>
                  <SelectItem value="firewall">Firewall</SelectItem>
                  <SelectItem value="ids">IDS/IPS</SelectItem>
                  <SelectItem value="endpoint">Endpoint</SelectItem>
                  <SelectItem value="ad">Active Directory</SelectItem>
                  <SelectItem value="dns">DNS</SelectItem>
                  <SelectItem value="proxy">Proxy</SelectItem>
                  <SelectItem value="mail">Mail</SelectItem>
                  <SelectItem value="cloud">Cloud</SelectItem>
                </SelectContent>
              </Select>

              {/* Time Range */}
              <Select value={timeRange} onValueChange={(v) => setTimeRange(v as typeof timeRange)}>
                <SelectTrigger className="w-[110px]">
                  <Clock className="h-4 w-4 mr-2" />
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="1h">Last Hour</SelectItem>
                  <SelectItem value="6h">6 Hours</SelectItem>
                  <SelectItem value="12h">12 Hours</SelectItem>
                  <SelectItem value="24h">24 Hours</SelectItem>
                  <SelectItem value="all">All Time</SelectItem>
                </SelectContent>
              </Select>

              {/* Event Count */}
              <div className="ml-auto text-sm text-muted-foreground">
                Showing <span className="font-medium text-foreground">{filteredEvents.length}</span> of{' '}
                <span className="font-medium text-foreground">{events.length}</span> events
              </div>
            </div>

            {/* Quick Severity Counts */}
            <div className="flex items-center gap-2 mt-3 pt-3 border-t">
              <span className="text-xs text-muted-foreground">Quick Filters:</span>
              {(['critical', 'high', 'medium', 'low', 'info'] as Severity[]).map(severity => (
                <button
                  key={severity}
                  onClick={() => setFilterSeverity(filterSeverity === severity ? 'all' : severity)}
                  className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs transition-colors ${
                    filterSeverity === severity
                      ? `${SEVERITY_COLORS[severity].bg} ${SEVERITY_COLORS[severity].text}`
                      : 'bg-muted text-muted-foreground hover:bg-muted/80'
                  }`}
                >
                  <span className={`w-1.5 h-1.5 rounded-full ${SEVERITY_COLORS[severity].dot}`} />
                  {severity.charAt(0).toUpperCase() + severity.slice(1)}
                  <span className="opacity-70">({severityCounts[severity]})</span>
                </button>
              ))}
            </div>
          </CardContent>
        </Card>

        {/* Event Table */}
        <Card>
          <CardHeader className="pb-3">
            <div className="flex items-center justify-between">
              <CardTitle className="text-base font-semibold flex items-center gap-2">
                <Activity className="h-5 w-5 text-primary" />
                Live Event Stream
                {!isPaused && (
                  <span className="flex items-center gap-1">
                    <span className="relative flex h-2 w-2">
                      <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-green-400 opacity-75"></span>
                    </span>
                    <span className="text-xs text-green-400 font-normal">LIVE</span>
                  </span>
                )}
              </CardTitle>
              <Button variant="ghost" size="sm" className="gap-1">
                <RefreshCw className="h-4 w-4" />
                Refresh
              </Button>
            </div>
          </CardHeader>
          <CardContent className="p-0">
            <ScrollArea className="h-[500px]" ref={scrollRef}>
              <Table>
                <TableHeader className="sticky top-0 bg-card z-10">
                  <TableRow>
                    <TableHead className="w-[80px]">Timestamp</TableHead>
                    <TableHead className="w-[120px]">Source IP</TableHead>
                    <TableHead className="w-[100px]">Type</TableHead>
                    <TableHead className="w-[90px]">Severity</TableHead>
                    <TableHead>Event Title</TableHead>
                    <TableHead className="w-[80px]">Details</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filteredEvents.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={6} className="text-center py-12 text-muted-foreground">
                        <AlertCircle className="h-8 w-8 mx-auto mb-2 opacity-50" />
                        No events match your current filters
                      </TableCell>
                    </TableRow>
                  ) : (
                    filteredEvents.map((event) => (
                      <>
                        <TableRow
                          key={event.id}
                          className={`cursor-pointer transition-colors ${
                            selectedEvent?.id === event.id ? 'bg-muted/50' : ''
                          }`}
                          onClick={() => handleEventClick(event)}
                        >
                          <TableCell className="font-mono text-xs">
                            {formatTimestamp(event.timestamp)}
                          </TableCell>
                          <TableCell className="font-mono text-xs">
                            {event.sourceIp}
                          </TableCell>
                          <TableCell>
                            <div className="flex items-center gap-1.5">
                              {getEventTypeIcon(event.eventType)}
                              <span className="capitalize text-xs">{event.eventType}</span>
                            </div>
                          </TableCell>
                          <TableCell>{getSeverityBadge(event.severity)}</TableCell>
                          <TableCell className="max-w-[400px]">
                            <div className="truncate" title={event.title}>
                              {event.title}
                            </div>
                          </TableCell>
                          <TableCell>
                            <Button
                              variant="ghost"
                              size="sm"
                              className="h-7 w-7 p-0"
                              onClick={(e) => {
                                e.stopPropagation();
                                handleEventClick(event);
                              }}
                            >
                              {selectedEvent?.id === event.id ? (
                                <ChevronUp className="h-4 w-4" />
                              ) : (
                                <ChevronDown className="h-4 w-4" />
                              )}
                            </Button>
                          </TableCell>
                        </TableRow>
                        
                        {/* Expanded Event Details */}
                        {selectedEvent?.id === event.id && (
                          <TableRow key={`${event.id}-details`}>
                            <TableCell colSpan={6} className="p-0">
                              <div className="bg-muted/30 p-4 border-t space-y-4">
                                <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                                  <div>
                                    <label className="text-xs text-muted-foreground">Destination IP</label>
                                    <p className="font-mono text-sm">{event.destinationIp || 'N/A'}</p>
                                  </div>
                                  <div>
                                    <label className="text-xs text-muted-foreground">Source</label>
                                    <p className="text-sm capitalize">{event.source}</p>
                                  </div>
                                  <div>
                                    <label className="text-xs text-muted-foreground">MITRE Tactic</label>
                                    <p className="text-sm">{event.mitreTactic || 'N/A'}</p>
                                  </div>
                                  <div>
                                    <label className="text-xs text-muted-foreground">MITRE Technique</label>
                                    <p className="text-sm">{event.mitreTechnique || 'N/A'} {event.mitreId || ''}</p>
                                  </div>
                                </div>
                                
                                <div>
                                  <label className="text-xs text-muted-foreground mb-1 block">Description</label>
                                  <p className="text-sm">{event.description}</p>
                                </div>

                                {event.iocs && event.iocs.length > 0 && (
                                  <div>
                                    <label className="text-xs text-muted-foreground mb-2 block flex items-center gap-1">
                                      <Target className="h-3 w-3" /> Indicators of Compromise
                                    </label>
                                    <div className="flex flex-wrap gap-2">
                                      {event.iocs.map((ioc, idx) => (
                                        <Badge key={idx} variant="outline" className="gap-1">
                                          <span className="uppercase text-xs opacity-70">{ioc.type}:</span>
                                          {ioc.value}
                                        </Badge>
                                      ))}
                                    </div>
                                  </div>
                                )}

                                {event.rawLog && (
                                  <div>
                                    <div className="flex items-center justify-between mb-1">
                                      <label className="text-xs text-muted-foreground flex items-center gap-1">
                                        <FileText className="h-3 w-3" /> Raw Log
                                      </label>
                                      <Button
                                        variant="ghost"
                                        size="sm"
                                        className="h-6 px-2 text-xs"
                                        onClick={() => handleCopyLog(event.rawLog!)}
                                      >
                                        <Copy className="h-3 w-3 mr-1" />
                                        Copy
                                      </Button>
                                    </div>
                                    <pre className="bg-black/30 p-3 rounded-md text-xs font-mono overflow-x-auto max-h-32">
                                      {event.rawLog}
                                    </pre>
                                  </div>
                                )}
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
      </div>
    </TooltipProvider>
  );
}

export default EventStream;
