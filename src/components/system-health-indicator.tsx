'use client';

/**
 * System Health Indicator Component
 * 
 * A comprehensive health monitoring component for the Enterprise Security Audit Platform.
 * Displays system status with traffic-light style indicators, service counts,
 * and quick actions for managing services.
 * 
 * Features:
 * - Main status light (green/yellow/red/gray) with glow/pulse animations
 * - Service health summary with running/total counts and progress bar
 * - Quick action buttons (Start All, Refresh, Services link)
 * - Compact (header) and Expanded (dashboard) modes
 * - Auto-refresh every 10 seconds
 * - Dark/light mode compatible
 * - Professional security-themed styling
 */

import React, { useState, useEffect, useCallback, useMemo } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Progress } from '@/components/ui/progress';
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/tooltip';
import {
  Activity,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  RefreshCw,
  Server,
  Play,
  ExternalLink,
  ChevronDown,
  ChevronUp,
  Loader2,
  Shield,
  Zap,
} from 'lucide-react';
import Link from 'next/link';
import { cn } from '@/lib/utils';

// ============================================================================
// TYPES & INTERFACES
// ============================================================================

export interface ServiceStatus {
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

export interface ServiceSummary {
  total: number;
  running: number;
  stopped: number;
  categories: string[];
}

export interface ServicesData {
  services: ServiceStatus[];
  summary: ServiceSummary;
}

export type SystemHealthStatus = 'healthy' | 'warning' | 'critical' | 'unknown';
export type Variant = 'compact' | 'expanded';

export interface SystemHealthIndicatorProps {
  /** Display variant - compact for header, expanded for dashboard */
  variant?: Variant;
  /** Additional CSS classes */
  className?: string;
  /** Custom auto-refresh interval in ms (default: 10000) */
  refreshInterval?: number;
  /** Callback when status changes */
  onStatusChange?: (status: SystemHealthStatus, data: ServicesData | null) => void;
  /** Whether to show quick actions */
  showActions?: boolean;
  /** Whether to show the expandable service list */
  showServiceList?: boolean;
}

// ============================================================================
// CONSTANTS
// ============================================================================

const TOTAL_SERVICES = 33;
const DEFAULT_REFRESH_INTERVAL = 10000;
const CRITICAL_THRESHOLD = 0.3; // Below 30% running = critical
const WARNING_THRESHOLD = 1.0; // Below 100% but above critical = warning

// ============================================================================
// STATUS DETERMINATION LOGIC
// ============================================================================

function determineSystemStatus(
  running: number,
  total: number,
  isLoading: boolean,
  hasError: boolean
): SystemHealthStatus {
  if (isLoading || total === 0) return 'unknown';
  if (hasError) return 'critical';
  
  const ratio = running / total;
  
  if (ratio === 1) return 'healthy';
  if (ratio >= CRITICAL_THRESHOLD) return 'warning';
  return 'critical';
}

// ============================================================================
// STATUS LIGHT COMPONENT
// ============================================================================

interface StatusLightProps {
  status: SystemHealthStatus;
  size?: 'sm' | 'md' | 'lg';
  isRefreshing?: boolean;
}

function StatusLight({ status, size = 'md', isRefreshing }: StatusLightProps) {
  const sizeClasses = {
    sm: 'w-3 h-3',
    md: 'w-5 h-5',
    lg: 'w-8 h-8',
  };

  const glowSizeClasses = {
    sm: 'w-4 h-4',
    md: 'w-7 h-7',
    lg: 'w-12 h-12',
  };

  const baseStyles = cn(
    'rounded-full relative transition-all duration-500 ease-in-out',
    sizeClasses[size]
  );

  const glowStyles = cn(
    'absolute inset-0 rounded-full blur-md opacity-75 transition-all duration-500',
    glowSizeClasses[size],
    '-z-10'
  );

  const statusConfig = {
    healthy: {
      bg: 'bg-emerald-500',
      glow: 'bg-emerald-400',
      animation: 'animate-pulse-slow shadow-[0_0_20px_rgba(16,185,129,0.6)]',
      label: 'All Systems Operational',
    },
    warning: {
      bg: 'bg-amber-500',
      glow: 'bg-amber-400',
      animation: 'animate-pulse-medium shadow-[0_0_20px_rgba(245,158,11,0.6)]',
      label: 'Some Services Degraded',
    },
    critical: {
      bg: 'bg-red-500',
      glow: 'bg-red-400',
      animation: 'animate-pulse-fast shadow-[0_0_20px_rgba(239,68,68,0.6)]',
      label: 'Critical System Alert',
    },
    unknown: {
      bg: 'bg-gray-400 dark:bg-gray-500',
      glow: 'bg-gray-300 dark:bg-gray-400',
      animation: 'animate-pulse-slow opacity-50',
      label: 'Checking Status...',
    },
  };

  const config = statusConfig[status];

  if (isRefreshing && status === 'unknown') {
    return (
      <div className="relative flex items-center justify-center">
        <Loader2 className={cn('animate-spin text-muted-foreground', sizeClasses[size])} />
      </div>
    );
  }

  return (
    <TooltipProvider>
      <Tooltip>
        <TooltipTrigger asChild>
          <div className={cn(baseStyles, config.bg)} />
        </TooltipTrigger>
        <TooltipContent side="bottom">
          <p>{config.label}</p>
        </TooltipContent>
      </Tooltip>
    </TooltipProvider>
  );
}

// ============================================================================
// SPARKLINE / MINI CHART COMPONENT
// ============================================================================

interface MiniSparklineProps {
  data: number[];
  height?: number;
  width?: number;
  color?: string;
}

function MiniSparkline({
  data,
  height = 24,
  width = 60,
  color = '#10b981',
}: MiniSparklineProps) {
  if (!data || data.length < 2) return null;

  const max = Math.max(...data);
  const min = Math.min(...data);
  const range = max - min || 1;

  const points = data.map((value, index) => {
    const x = (index / (data.length - 1)) * width;
    const y = height - ((value - min) / range) * height;
    return `${x},${y}`;
  });

  const pathD = `M ${points.join(' L ')}`;

  // Create area fill path
  const areaD = `${pathD} L ${width},${height} L 0,$height Z`;

  return (
    <svg
      width={width}
      height={height}
      viewBox={`0 0 ${width} ${height}`}
      className="overflow-visible"
      preserveAspectRatio="none"
    >
      {/* Area fill */}
      <path
        d={areaD}
        fill={`${color}20`}
        stroke="none"
      />
      {/* Line */}
      <path
        d={pathD}
        fill="none"
        stroke={color}
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      {/* Current value dot */}
      <circle
        cx={width}
        cy={points[points.length - 1].split(',')[1]}
        r="2.5"
        fill={color}
        className="animate-pulse-slow"
      />
    </svg>
  );
}

// ============================================================================
// SERVICE LIST ITEM COMPONENT
// ============================================================================

interface ServiceListItemProps {
  service: ServiceStatus;
  isCompact?: boolean;
}

function ServiceListItem({ service, isCompact = false }: ServiceListItemProps) {
  const statusIcons = {
    running: (
      <CheckCircle2 className="size-3.5 text-emerald-500" />
    ),
    stopped: (
      <XCircle className="size-3.5 text-red-500" />
    ),
    starting: (
      <Loader2 className="size-3.5 text-amber-500 animate-spin" />
    ),
    stopping: (
      <Loader2 className="size-3.5 text-amber-500 animate-spin" />
    ),
    error: (
      <AlertTriangle className="size-3.5 text-red-500" />
    ),
  };

  const statusBadgeVariant = {
    running: 'default' as const,
    stopped: 'destructive' as const,
    starting: 'outline' as const,
    stopping: 'outline' as const,
    error: 'destructive' as const,
  };

  const statusLabel = {
    running: 'Running',
    stopped: 'Stopped',
    starting: 'Starting...',
    stopping: 'Stopping...',
    error: 'Error',
  };

  if (isCompact) {
    return (
      <div className="flex items-center gap-2 py-1 px-2 rounded hover:bg-accent/50 transition-colors">
        {statusIcons[service.status]}
        <span className="text-xs truncate max-w-[100px]">{service.name}</span>
      </div>
    );
  }

  return (
    <div className="flex items-center justify-between py-2 px-3 rounded-lg hover:bg-accent/50 transition-colors group">
      <div className="flex items-center gap-3 min-w-0">
        {statusIcons[service.status]}
        <div className="min-w-0">
          <p className="text-sm font-medium truncate">{service.name}</p>
          <p className="text-xs text-muted-foreground truncate">
            {service.description} · Port {service.port}
          </p>
        </div>
      </div>
      <Badge
        variant={statusBadgeVariant[service.status]}
        className={cn(
          'shrink-0',
          service.status === 'running' && 'bg-emerald-500/15 text-emerald-600 border-emerald-500/30 dark:text-emerald-400'
        )}
      >
        {statusLabel[service.status]}
      </Badge>
    </div>
  );
}

// ============================================================================
// MAIN SYSTEM HEALTH INDICATOR COMPONENT
// ============================================================================

export function SystemHealthIndicator({
  variant = 'compact',
  className,
  refreshInterval = DEFAULT_REFRESH_INTERVAL,
  onStatusChange,
  showActions = true,
  showServiceList = true,
}: SystemHealthIndicatorProps) {
  // State
  const [servicesData, setServicesData] = useState<ServicesData | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [isExpanded, setIsExpanded] = useState(false);
  const [isStartingAll, setIsStartingAll] = useState(false);
  const [healthHistory, setHealthHistory] = useState<number[]>([]);

  // Computed values
  const systemStatus = useMemo<SystemHealthStatus>(() => {
    if (!servicesData) return 'unknown';
    return determineSystemStatus(
      servicesData.summary.running,
      servicesData.summary.total,
      isLoading,
      !!error
    );
  }, [servicesData, isLoading, error]);

  const runningCount = servicesData?.summary.running ?? 0;
  const totalCount = servicesData?.summary.total ?? TOTAL_SERVICES;
  const stoppedCount = totalCount - runningCount;
  const healthPercentage = totalCount > 0 ? (runningCount / totalCount) * 100 : 0;

  // Fetch services data
  const fetchServicesData = useCallback(async (isBackgroundRefresh = false) => {
    if (!isBackgroundRefresh) {
      setIsRefreshing(true);
    }
    
    try {
      const response = await fetch('/api/services', {
        method: 'GET',
        cache: 'no-store',
      });

      if (!response.ok) {
        throw new Error(`HTTP error! status: ${response.status}`);
      }

      const data: ServicesData = await response.json();
      setServicesData(data);
      setError(null);

      // Update health history for sparkline
      setHealthHistory(prev => {
        const newHistory = [...prev, data.summary.running];
        // Keep last 20 data points
        return newHistory.slice(-20);
      });
    } catch (err) {
      console.error('[SystemHealthIndicator] Failed to fetch services:', err);
      setError(err instanceof Error ? err.message : 'Failed to fetch services');
    } finally {
      setIsLoading(false);
      setIsRefreshing(false);
    }
  }, []);

  // Initial fetch
  useEffect(() => {
    fetchServicesData();
  }, [fetchServicesData]);

  // Auto-refresh
  useEffect(() => {
    const interval = setInterval(() => {
      fetchServicesData(true);
    }, refreshInterval);

    return () => clearInterval(interval);
  }, [fetchServicesData, refreshInterval]);

  // Notify parent of status changes
  useEffect(() => {
    onStatusChange?.(systemStatus, servicesData);
  }, [systemStatus, servicesData, onStatusChange]);

  // Start all services handler
  const handleStartAll = async () => {
    setIsStartingAll(true);
    try {
      const response = await fetch('/api/services', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'start', service: 'all' }),
      });

      if (!response.ok) {
        throw new Error('Failed to start services');
      }

      // Refresh status after a short delay
      setTimeout(() => fetchServicesData(), 2000);
    } catch (err) {
      console.error('[SystemHealthIndicator] Failed to start services:', err);
      setError(err instanceof Error ? err.message : 'Failed to start services');
    } finally {
      setIsStartingAll(false);
    }
  };

  // Get status-specific colors and styles
  const getStatusColors = () => {
    switch (systemStatus) {
      case 'healthy':
        return {
          border: 'border-emerald-500/30',
          bg: 'bg-emerald-500/5',
          text: 'text-emerald-600 dark:text-emerald-400',
          progress: '[&>div]:bg-emerald-500',
          badge: 'bg-emerald-500/15 text-emerald-600 border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-400',
        };
      case 'warning':
        return {
          border: 'border-amber-500/30',
          bg: 'bg-amber-500/5',
          text: 'text-amber-600 dark:text-amber-400',
          progress: '[&>div]:bg-amber-500',
          badge: 'bg-amber-500/15 text-amber-600 border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-400',
        };
      case 'critical':
        return {
          border: 'border-red-500/30',
          bg: 'bg-red-500/5',
          text: 'text-red-600 dark:text-red-400',
          progress: '[&>div]:bg-red-500',
          badge: 'bg-red-500/15 text-red-600 border-red-500/30 dark:bg-red-500/10 dark:text-red-400',
        };
      default:
        return {
          border: 'border-gray-300/30 dark:border-gray-600/30',
          bg: 'bg-gray-500/5',
          text: 'text-gray-500 dark:text-gray-400',
          progress: '[&>div]:bg-gray-400',
          badge: 'bg-gray-500/15 text-gray-600 border-gray-500/30 dark:bg-gray-500/10 dark:text-gray-400',
        };
    }
  };

  const colors = getStatusColors();

  // ==========================================================================
  // COMPACT VARIANT (for header/navbar)
  // ==========================================================================
  if (variant === 'compact') {
    return (
      <TooltipProvider>
        <Tooltip>
          <TooltipTrigger asChild>
            <Link
              href="/services"
              className={cn(
                'inline-flex items-center gap-2 px-3 py-1.5 rounded-lg border transition-all duration-300 hover:shadow-md group',
                colors.border,
                colors.bg,
                className
              )}
            >
              {/* Status Light */}
              <StatusLight status={systemStatus} size="sm" isRefreshing={isLoading} />

              {/* Count Badge */}
              <span className={cn('text-sm font-semibold tabular-nums', colors.text)}>
                {runningCount}/{totalCount}
              </span>

              {/* Pulse animation for non-healthy states */}
              {(systemStatus === 'warning' || systemStatus === 'critical') && (
                <span className="relative flex h-2 w-2 ml-1">
                  <span className={cn(
                    'animate-ping absolute inline-flex h-full w-full rounded-full opacity-75',
                    systemStatus === 'warning' ? 'bg-amber-400' : 'bg-red-400'
                  )} />
                  <span className={cn(
                    'relative inline-flex rounded-full h-2 w-2',
                    systemStatus === 'warning' ? 'bg-amber-500' : 'bg-red-500'
                  )} />
                </span>
              )}
            </Link>
          </TooltipTrigger>
          <TooltipContent side="bottom" className="max-w-xs">
            <div className="space-y-2">
              <div className="flex items-center gap-2 font-semibold">
                <Activity className="size-4" />
                System Health
              </div>
              <div className="flex items-center justify-between text-sm">
                <span>Status:</span>
                <Badge variant="outline" className={colors.badge}>
                  {systemStatus.charAt(0).toUpperCase() + systemStatus.slice(1)}
                </Badge>
              </div>
              <div className="flex items-center justify-between text-sm">
                <span>Services:</span>
                <span className="font-mono">{runningCount} / {totalCount} running</span>
              </div>
              {stoppedCount > 0 && (
                <p className="text-xs text-muted-foreground">
                  {stoppedCount} service{stoppedCount !== 1 ? 's' : ''} down
                </p>
              )}
              <p className="text-xs text-muted-foreground pt-1 border-t">
                Click to view Services page
              </p>
            </div>
          </TooltipContent>
        </Tooltip>
      </TooltipProvider>
    );
  }

  // ==========================================================================
  // EXPANDED VARIANT (for dashboard)
  // ==========================================================================
  return (
    <Card
      className={cn(
        'transition-all duration-500 overflow-hidden',
        colors.border,
        isExpanded ? 'col-span-1 md:col-span-2 lg:col-span-3' : '',
        className
      )}
    >
      <CardHeader className={cn('pb-3', colors.bg)}>
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            {/* Main Status Light */}
            <div className="relative">
              <StatusLight status={systemStatus} size="lg" isRefreshing={isLoading} />
              
              {/* Animated ring for status */}
              <div className={cn(
                'absolute inset-0 rounded-full animate-ping opacity-20',
                systemStatus === 'healthy' && 'bg-emerald-500',
                systemStatus === 'warning' && 'bg-amber-500',
                systemStatus === 'critical' && 'bg-red-500',
                systemStatus === 'unknown' && 'bg-gray-400',
              )} style={{ animationDuration: '2s' }} />
            </div>

            {/* Title and Status */}
            <div>
              <CardTitle className="flex items-center gap-2 text-base">
                <Shield className={cn('size-5', colors.text)} />
                System Health
                <Badge 
                  variant="outline" 
                  className={cn('ml-1', colors.badge)}
                >
                  {systemStatus === 'healthy' && <CheckCircle2 className="size-3 mr-1" />}
                  {systemStatus === 'warning' && <AlertTriangle className="size-3 mr-1" />}
                  {systemStatus === 'critical' && <XCircle className="size-3 mr-1" />}
                  {systemStatus === 'unknown' && <Activity className="size-3 mr-1" />}
                  {systemStatus.charAt(0).toUpperCase() + systemStatus.slice(1)}
                </Badge>
              </CardTitle>
              <p className="text-sm text-muted-foreground mt-0.5">
                {systemStatus === 'healthy' && 'All systems operational'}
                {systemStatus === 'warning' && `${stoppedCount} service${stoppedCount !== 1 ? 's' : ''} degraded`}
                {systemStatus === 'critical' && `${stoppedCount} service${stoppedCount !== 1 ? 's' : ''} down - immediate attention required`}
                {systemStatus === 'unknown' && 'Checking service status...'}
              </p>
            </div>
          </div>

          {/* Actions */}
          {showActions && (
            <div className="flex items-center gap-2">
              {/* Start All button - only show when services are down */}
              {stoppedCount > 0 && (
                <Button
                  size="sm"
                  variant="default"
                  onClick={handleStartAll}
                  disabled={isStartingAll}
                  className="gap-1.5 bg-emerald-600 hover:bg-emerald-700 text-white"
                >
                  {isStartingAll ? (
                    <>
                      <Loader2 className="size-3.5 animate-spin" />
                      Starting...
                    </>
                  ) : (
                    <>
                      <Play className="size-3.5" />
                      Start All
                    </>
                  )}
                </Button>
              )}

              {/* Refresh button */}
              <Button
                size="sm"
                variant="outline"
                onClick={() => fetchServicesData()}
                disabled={isRefreshing}
                className="gap-1.5"
              >
                <RefreshCw className={cn('size-3.5', isRefreshing && 'animate-spin')} />
                Refresh
              </Button>

              {/* Services link */}
              <Button size="sm" variant="ghost" asChild className="gap-1.5">
                <Link href="/services">
                  <Server className="size-3.5" />
                  Services
                  <ExternalLink className="size-3" />
                </Link>
              </Button>
            </div>
          )}
        </div>
      </CardHeader>

      <CardContent className="space-y-4">
        {/* Stats Row */}
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          {/* Running Count */}
          <div className="flex flex-col items-center p-3 rounded-lg bg-background border">
            <div className="flex items-center gap-1.5 mb-1">
              <CheckCircle2 className="size-4 text-emerald-500" />
              <span className="text-xs font-medium text-muted-foreground uppercase tracking-wide">Running</span>
            </div>
            <span className={cn('text-2xl font-bold tabular-nums', colors.text)}>
              {runningCount}
            </span>
          </div>

          {/* Stopped Count */}
          <div className="flex flex-col items-center p-3 rounded-lg bg-background border">
            <div className="flex items-center gap-1.5 mb-1">
              <XCircle className="size-4 text-red-500" />
              <span className="text-xs font-medium text-muted-foreground uppercase tracking-wide">Down</span>
            </div>
            <span className="text-2xl font-bold tabular-nums text-red-500">
              {stoppedCount}
            </span>
          </div>

          {/* Total Count */}
          <div className="flex flex-col items-center p-3 rounded-lg bg-background border">
            <div className="flex items-center gap-1.5 mb-1">
              <Server className="size-4 text-muted-foreground" />
              <span className="text-xs font-medium text-muted-foreground uppercase tracking-wide">Total</span>
            </div>
            <span className="text-2xl font-bold tabular-nums">
              {totalCount}
            </span>
          </div>

          {/* Health Percentage */}
          <div className="flex flex-col items-center p-3 rounded-lg bg-background border">
            <div className="flex items-center gap-1.5 mb-1">
              <Zap className="size-4 text-amber-500" />
              <span className="text-xs font-medium text-muted-foreground uppercase tracking-wide">Health</span>
            </div>
            <span className={cn('text-2xl font-bold tabular-nums', colors.text)}>
              {Math.round(healthPercentage)}%
            </span>
          </div>
        </div>

        {/* Progress Bar */}
        <div className="space-y-2">
          <div className="flex items-center justify-between text-sm">
            <span className="text-muted-foreground">Service Availability</span>
            <span className={cn('font-medium tabular-nums', colors.text)}>
              {runningCount} of {totalCount} services
            </span>
          </div>
          <Progress
            value={healthPercentage}
            className={cn('h-2.5', colors.progress)}
          />
          
          {/* Sparkline */}
          {healthHistory.length > 1 && (
            <div className="flex items-center justify-end mt-1">
              <MiniSparkline
                data={healthHistory}
                height={20}
                width={80}
                color={
                  systemStatus === 'healthy' ? '#10b981' :
                  systemStatus === 'warning' ? '#f59e0b' :
                  systemStatus === 'critical' ? '#ef4444' : '#9ca3af'
                }
              />
              <span className="text-xs text-muted-foreground ml-2">Trend</span>
            </div>
          )}
        </div>

        {/* Expandable Service List */}
        {showServiceList && servicesData && (
          <div className="border rounded-lg overflow-hidden">
            {/* Toggle Header */}
            <button
              onClick={() => setIsExpanded(!isExpanded)}
              className="w-full flex items-center justify-between p-3 bg-muted/50 hover:bg-muted transition-colors"
            >
              <span className="text-sm font-medium">
                Service List
              </span>
              <div className="flex items-center gap-2">
                <Badge variant="secondary" className="font-mono">
                  {servicesData.services.length}
                </Badge>
                {isExpanded ? (
                  <ChevronUp className="size-4 text-muted-foreground" />
                ) : (
                  <ChevronDown className="size-4 text-muted-foreground" />
                )}
              </div>
            </button>

            {/* Expandable Content */}
            {isExpanded && (
              <div className="max-h-[300px] overflow-y-auto p-2 space-y-0.5 divide-y">
                {servicesData.services
                  .sort((a, b) => {
                    // Sort by status: running first, then others
                    const statusOrder = { running: 0, starting: 1, stopping: 2, error: 3, stopped: 4 };
                    return (statusOrder[a.status] ?? 5) - (statusOrder[b.status] ?? 5);
                  })
                  .map((service) => (
                    <ServiceListItem
                      key={service.name}
                      service={service}
                    />
                  ))}
              </div>
            )}
          </div>
        )}

        {/* Last Updated */}
        <div className="flex items-center justify-between pt-2 border-t text-xs text-muted-foreground">
          <span>
            Last updated: {new Date().toLocaleTimeString()}
          </span>
          <span>
            Auto-refreshes every {refreshInterval / 1000}s
          </span>
        </div>
      </CardContent>

      {/* Custom Styles for Animations */}
      <style jsx global>{`
        @keyframes pulse-slow {
          0%, 100% { opacity: 1; transform: scale(1); }
          50% { opacity: 0.7; transform: scale(0.95); }
        }
        
        @keyframes pulse-medium {
          0%, 100% { opacity: 1; transform: scale(1); }
          50% { opacity: 0.6; transform: scale(0.92); }
        }
        
        @keyframes pulse-fast {
          0%, 100% { opacity: 1; transform: scale(1); }
          50% { opacity: 0.5; transform: scale(0.88); }
        }
        
        .animate-pulse-slow {
          animation: pulse-slow 2s ease-in-out infinite;
        }
        
        .animate-pulse-medium {
          animation: pulse-medium 1.5s ease-in-out infinite;
        }
        
        .animate-pulse-fast {
          animation: pulse-fast 1s ease-in-out infinite;
        }
      `}</style>
    </Card>
  );
}

// ============================================================================
// EXPORTS
// ============================================================================

export default SystemHealthIndicator;
