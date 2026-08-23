'use client';

/**
 * Enhanced Status Bar Component
 * SECURITI Enterprise Security Audit Platform
 * 
 * Features:
 * - Animated pulse for critical alerts
 * - Progress bar for system health
 * - Live clock with seconds
 * - Connection status indicator
 * - Quick links to important areas
 * - Glass-morphism design with smooth animations
 */

import React, { useState, useEffect, useMemo } from 'react';
import { cn } from '@/lib/utils';
import {
  Shield,
  ShieldCheck,
  ShieldAlert,
  ShieldOff,
  Activity,
  AlertTriangle,
  Bell,
  Wifi,
  WifiOff,
  Clock,
  Zap,
  Server,
  CheckCircle2,
  XCircle,
  ArrowRight,
  TrendingUp,
  TrendingDown,
  RefreshCw,
} from 'lucide-react';

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

export interface StatusBarProps {
  /** Overall system health status */
  systemHealth: 'excellent' | 'good' | 'warning' | 'critical';
  /** Number of currently active security scans */
  activeScans: number;
  /** Total vulnerability count across all assets */
  totalVulnerabilities: number;
  /** Number of critical/high severity alerts requiring attention */
  criticalAlerts: number;
  /** Timestamp of last data update */
  lastUpdate: Date;
  /** Number of currently connected services */
  connectedServices: number;
  /** Total number of configured services */
  totalServices: number;
  /** Optional click handler for alert section */
  onAlertsClick?: () => void;
  /** Optional click handler for notifications */
  onNotificationsClick?: () => void;
  /** Optional callback for refresh action */
  onRefresh?: () => void;
  /** Whether to show compact mode (for smaller screens) */
  compact?: boolean;
}

interface HealthConfig {
  color: string;
  bgColor: string;
  borderColor: string;
  textColor: string;
  icon: React.ElementType;
  label: string;
  pulseColor: string;
  gradient: string;
}

// ============================================================================
// CONFIGURATION
// ============================================================================

const HEALTH_CONFIGS: Record<string, HealthConfig> = {
  excellent: {
    color: 'text-emerald-500',
    bgColor: 'bg-emerald-500/10',
    borderColor: 'border-emerald-500/30',
    textColor: 'text-emerald-600 dark:text-emerald-400',
    icon: ShieldCheck,
    label: 'Excellent',
    pulseColor: 'bg-emerald-500',
    gradient: 'from-emerald-500 to-teal-500',
  },
  good: {
    color: 'text-blue-500',
    bgColor: 'bg-blue-500/10',
    borderColor: 'border-blue-500/30',
    textColor: 'text-blue-600 dark:text-blue-400',
    icon: Shield,
    label: 'Good',
    pulseColor: 'bg-blue-500',
    gradient: 'from-blue-500 to-cyan-500',
  },
  warning: {
    color: 'text-amber-500',
    bgColor: 'bg-amber-500/10',
    borderColor: 'border-amber-500/30',
    textColor: 'text-amber-600 dark:text-amber-400',
    icon: ShieldAlert,
    label: 'Warning',
    pulseColor: 'bg-amber-500',
    gradient: 'from-amber-500 to-orange-500',
  },
  critical: {
    color: 'text-red-500',
    bgColor: 'bg-red-500/10',
    borderColor: 'border-red-500/30',
    textColor: 'text-red-600 dark:text-red-400',
    icon: ShieldOff,
    label: 'Critical',
    pulseColor: 'bg-red-500',
    gradient: 'from-red-500 to-rose-500',
  },
};

const HEALTH_SCORES: Record<string, number> = {
  excellent: 98,
  good: 82,
  warning: 58,
  critical: 32,
};

// ============================================================================
// SUB-COMPONENTS
// ============================================================================

function LiveClock({ className }: { className?: string }) {
  const [time, setTime] = useState<Date>(new Date());

  useEffect(() => {
    const interval = setInterval(() => setTime(new Date()), 1000);
    return () => clearInterval(interval);
  }, []);

  return (
    <div className={cn('flex items-center gap-1.5 text-xs font-mono', className)}>
      <Clock className="h-3.5 w-3.5 text-muted-foreground" />
      <span className="tabular-nums">
        {time.toLocaleTimeString('en-US', { hour12: false })}
      </span>
      <span className="text-muted-foreground">
        {time.toLocaleDateString('en-US', { month: 'short', day: 'numeric' })}
      </span>
    </div>
  );
}

function ConnectionIndicator({
  connected,
  total,
}: {
  connected: number;
  total: number;
}) {
  const percentage = Math.round((connected / total) * 100);
  const isHealthy = percentage >= 90;

  return (
    <div className="flex items-center gap-2">
      <div className="flex items-center gap-1">
        {isHealthy ? (
          <Wifi className={cn('h-4 w-4', 'text-emerald-500')} />
        ) : (
          <WifiOff className={cn('h-4 w-4', 'text-amber-500')} />
        )}
      </div>
      <div className="flex flex-col">
        <span className="text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
          Services
        </span>
        <span className={cn('text-sm font-bold tabular-nums', isHealthy ? 'text-emerald-600 dark:text-emerald-400' : 'text-amber-600 dark:text-amber-400')}>
          {connected}/{total}
        </span>
      </div>
      <div className="w-12 h-1.5 bg-muted rounded-full overflow-hidden">
        <div
          className={cn(
            'h-full rounded-full transition-all duration-500 ease-out',
            isHealthy ? 'bg-gradient-to-r from-emerald-500 to-teal-500' : 'bg-gradient-to-r from-amber-500 to-orange-500'
          )}
          style={{ width: `${percentage}%` }}
        />
      </div>
    </div>
  );
}

function HealthProgressBar({
  health,
  showLabel = true,
}: {
  health: string;
  showLabel?: boolean;
}) {
  const config = HEALTH_CONFIGS[health] || HEALTH_CONFIGS.good;
  const score = HEALTH_SCORES[health] || 50;

  return (
    <div className="flex items-center gap-3">
      <div className="relative flex-1">
        {showLabel && (
          <div className="flex items-center justify-between mb-1">
            <span className="text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
              System Health
            </span>
            <span className={cn('text-xs font-bold tabular-nums', config.textColor)}>
              {score}%
            </span>
          </div>
        )}
        <div className="h-2 bg-muted rounded-full overflow-hidden">
          <div
            className={cn(
              'h-full rounded-full transition-all duration-1000 ease-out relative',
              `bg-gradient-to-r ${config.gradient}`
            )}
            style={{ width: `${score}%` }}
          >
            {/* Shimmer effect */}
            <div className="absolute inset-0 bg-gradient-to-r from-transparent via-white/20 to-transparent animate-shimmer" />
          </div>
        </div>
      </div>
    </div>
  );
}

function CriticalAlertBadge({
  count,
  onClick,
}: {
  count: number;
  onClick?: () => void;
}) {
  const hasAlerts = count > 0;

  return (
    <button
      onClick={onClick}
      className={cn(
        'relative flex items-center gap-2 px-3 py-2 rounded-xl transition-all duration-300',
        'hover:scale-105 active:scale-95',
        hasAlerts
          ? 'bg-red-500/10 border border-red-500/30 hover:bg-red-500/20'
          : 'bg-muted/50 border border-border/50 hover:bg-muted'
      )}
      aria-label={`${count} critical alerts`}
    >
      <div className="relative">
        <AlertTriangle
          className={cn(
            'h-5 w-5 transition-colors',
            hasAlerts ? 'text-red-500' : 'text-muted-foreground'
          )}
        />
        {hasAlerts && (
          <>
            <span className="absolute -top-1 -right-1 flex h-3 w-3">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-red-400 opacity-75" />
              <span className="relative inline-flex rounded-full h-3 w-3 bg-red-500" />
            </span>
          </>
        )}
      </div>
      <div className="flex flex-col items-start">
        <span className="text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
          Alerts
        </span>
        <span className={cn(
          'text-sm font-bold tabular-nums leading-none',
          hasAlerts ? 'text-red-600 dark:text-red-400' : 'text-muted-foreground'
        )}>
          {count}
        </span>
      </div>
      {hasAlerts && (
        <ArrowRight className="h-3.5 w-3.5 text-red-500 ml-1" />
      )}
    </button>
  );
}

function ActiveScansIndicator({
  count,
}: {
  count: number;
}) {
  const isActive = count > 0;

  return (
    <div className="flex items-center gap-2.5">
      <div className={cn(
        'p-2 rounded-xl transition-all duration-300',
        isActive ? 'bg-blue-500/10' : 'bg-muted/50'
      )}>
        <Activity
          className={cn(
            'h-5 w-5 transition-colors',
            isActive ? 'text-blue-500 animate-pulse' : 'text-muted-foreground'
          )}
        />
      </div>
      <div className="flex flex-col">
        <span className="text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
          Active Scans
        </span>
        <span className={cn(
          'text-lg font-bold tabular-nums leading-none',
          isActive ? 'text-blue-600 dark:text-blue-400' : 'text-muted-foreground'
        )}>
          {count}
        </span>
      </div>
    </div>
  );
}

function VulnerabilityCounter({
  count,
}: {
  count: number;
}) {
  const getSeverityColor = (c: number) => {
    if (c >= 100) return 'text-red-600 dark:text-red-400';
    if (c >= 50) return 'text-amber-600 dark:text-amber-400';
    if (c >= 10) return 'text-yellow-600 dark:text-yellow-400';
    return 'text-emerald-600 dark:text-emerald-400';
  };

  return (
    <div className="flex items-center gap-2.5">
      <div className="p-2 rounded-xl bg-violet-500/10">
        <ShieldAlert className="h-5 w-5 text-violet-500" />
      </div>
      <div className="flex flex-col">
        <span className="text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
          Vulnerabilities
        </span>
        <span className={cn('text-lg font-bold tabular-nums leading-none', getSeverityColor(count))}>
          {count.toLocaleString()}
        </span>
      </div>
    </div>
  );
}

function QuickStat({
  icon: Icon,
  value,
  label,
  trend,
  color = 'primary',
}: {
  icon: React.ElementType;
  value: string | number;
  label: string;
  trend?: 'up' | 'down' | 'neutral';
  color?: 'emerald' | 'red' | 'amber' | 'blue' | 'violet' | 'primary';
}) {
  const colors = {
    emerald: 'text-emerald-500 bg-emerald-500/10',
    red: 'text-red-500 bg-red-500/10',
    amber: 'text-amber-500 bg-amber-500/10',
    blue: 'text-blue-500 bg-blue-500/10',
    violet: 'text-violet-500 bg-violet-500/10',
    primary: 'text-primary bg-primary/10',
  };

  return (
    <div className="flex items-center gap-2 px-3 py-2 rounded-lg bg-card/50 border border-border/50">
      <div className={cn('p-1.5 rounded-md', colors[color])}>
        <Icon className="h-4 w-4" />
      </div>
      <div className="flex flex-col">
        <span className="text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
          {label}
        </span>
        <div className="flex items-center gap-1">
          <span className="text-sm font-bold tabular-nums">{value}</span>
          {trend && (
            <>
              {trend === 'up' && <TrendingUp className="h-3 w-3 text-red-500" />}
              {trend === 'down' && <TrendingDown className="h-3 w-3 text-emerald-500" />}
            </>
          )}
        </div>
      </div>
    </div>
  );
}

// ============================================================================
// MAIN COMPONENT
// ============================================================================

export function StatusBar({
  systemHealth,
  activeScans,
  totalVulnerabilities,
  criticalAlerts,
  lastUpdate,
  connectedServices,
  totalServices,
  onAlertsClick,
  onNotificationsClick,
  onRefresh,
  compact = false,
}: StatusBarProps) {
  const config = HEALTH_CONFIGS[systemHealth] || HEALTH_CONFIGS.good;
  const HealthIcon = config.icon;
  const [isRefreshing, setIsRefreshing] = useState(false);

  const handleRefresh = async () => {
    if (onRefresh) {
      setIsRefreshing(true);
      await onRefresh();
      setTimeout(() => setIsRefreshing(false), 1000);
    }
  };

  // Calculate time since last update
  const timeSinceUpdate = useMemo(() => {
    const now = new Date();
    const diff = now.getTime() - lastUpdate.getTime();
    const seconds = Math.floor(diff / 1000);
    
    if (seconds < 60) return `${seconds}s ago`;
    const minutes = Math.floor(seconds / 60);
    if (minutes < 60) return `${minutes}m ago`;
    const hours = Math.floor(minutes / 60);
    return `${hours}h ago`;
  }, [lastUpdate]);

  // Compact mode renders a single-line status bar
  if (compact) {
    return (
      <div
        className={cn(
          'flex items-center justify-between px-4 py-2',
          'bg-gradient-to-r from-card to-background',
          'border-b border-border/50',
          'backdrop-blur-xl'
        )}
        role="status"
        aria-label="System status bar"
      >
        <div className="flex items-center gap-4">
          <div className={cn('flex items-center gap-1.5', config.color)}>
            <HealthIcon className="h-4 w-4" />
            <span className="text-xs font-semibold">{config.label}</span>
          </div>
          
          <div className="hidden sm:flex items-center gap-1.5 text-xs text-muted-foreground">
            <Activity className="h-3.5 w-3.5 text-blue-500" />
            <span>{activeScans} scans</span>
          </div>

          <CriticalAlertBadge count={criticalAlerts} onClick={onAlertsClick} />
        </div>

        <div className="flex items-center gap-3">
          <LiveClock className="hidden md:flex" />
          <button
            onClick={handleRefresh}
            disabled={isRefreshing}
            className="p-1.5 rounded-lg hover:bg-muted transition-colors"
            aria-label="Refresh status"
          >
            <RefreshCw className={cn('h-4 w-4 text-muted-foreground', isRefreshing && 'animate-spin')} />
          </button>
        </div>
      </div>
    );
  }

  // Full mode renders an expanded status panel
  return (
    <div
      className={cn(
        'rounded-2xl overflow-hidden',
        'bg-gradient-to-br from-card/80 to-background/80',
        'border border-border/50',
        'backdrop-blur-xl shadow-lg',
        'transition-all duration-500'
      )}
      role="region"
      aria-label="System status dashboard"
    >
      {/* Header Section */}
      <div className="px-6 py-4 border-b border-border/50 bg-gradient-to-r from-muted/30 to-transparent">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-4">
            {/* System Health Status */}
            <div className={cn(
              'flex items-center gap-3 px-4 py-2.5 rounded-xl border',
              config.bgColor,
              config.borderColor
            )}>
              <div className="relative">
                <div className={cn(
                  'p-2 rounded-xl bg-gradient-to-br',
                  config.gradient,
                  'shadow-lg'
                )}>
                  <HealthIcon className="h-5 w-5 text-white" />
                </div>
                {systemHealth === 'critical' && (
                  <span className="absolute -top-0.5 -right-0.5 flex h-3 w-3">
                    <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-red-400 opacity-75" />
                    <span className="relative inline-flex rounded-full h-3 w-3 bg-red-500" />
                  </span>
                )}
              </div>
              <div>
                <p className="text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
                  System Status
                </p>
                <p className={cn('text-base font-bold', config.textColor)}>
                  {config.label}
                </p>
              </div>
            </div>

            {/* Last Update */}
            <div className="hidden lg:flex items-center gap-2 px-3 py-2 rounded-lg bg-muted/50">
              <Activity className="h-4 w-4 text-emerald-500" />
              <span className="text-xs text-muted-foreground">Updated {timeSinceUpdate}</span>
            </div>
          </div>

          {/* Right Side Actions */}
          <div className="flex items-center gap-3">
            <LiveClock />
            
            <button
              onClick={handleRefresh}
              disabled={isRefreshing}
              className={cn(
                'p-2.5 rounded-xl border transition-all duration-300',
                'hover:scale-105 active:scale-95',
                'bg-muted/50 border-border/50 hover:border-primary/30',
                isRefreshing && 'animate-pulse'
              )}
              aria-label="Refresh status data"
            >
              <RefreshCw className={cn('h-4 w-4 text-muted-foreground', isRefreshing && 'animate-spin')} />
            </button>
          </div>
        </div>
      </div>

      {/* Main Content Grid */}
      <div className="p-6 grid grid-cols-2 md:grid-cols-4 lg:grid-cols-6 gap-4">
        {/* Health Progress */}
        <div className="col-span-2 p-4 rounded-xl bg-card/50 border border-border/50">
          <HealthProgressBar health={systemHealth} />
          <div className="mt-3 flex items-center justify-between">
            <ConnectionIndicator connected={connectedServices} total={totalServices} />
          </div>
        </div>

        {/* Active Scans */}
        <div className="p-4 rounded-xl bg-card/50 border border-border/50 flex items-center justify-center">
          <ActiveScansIndicator count={activeScans} />
        </div>

        {/* Vulnerabilities */}
        <div className="p-4 rounded-xl bg-card/50 border border-border/50 flex items-center justify-center">
          <VulnerabilityCounter count={totalVulnerabilities} />
        </div>

        {/* Critical Alerts */}
        <div className="col-span-2 flex items-center justify-center">
          <CriticalAlertBadge count={criticalAlerts} onClick={onAlertsClick} />
        </div>
      </div>

      {/* Quick Stats Row */}
      <div className="px-6 pb-6">
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
          <QuickStat
            icon={Server}
            value={connectedServices}
            label="Connected"
            color="emerald"
            trend="up"
          />
          <QuickStat
            icon={Zap}
            value={activeScans}
            label="Running"
            color="blue"
          />
          <QuickStat
            icon={ShieldAlert}
            value={criticalAlerts}
            label="Critical"
            color={criticalAlerts > 0 ? 'red' : 'emerald'}
            trend={criticalAlerts > 0 ? 'up' : 'down'}
          />
          <QuickStat
            icon={CheckCircle2}
            value={HEALTH_SCORES[systemHealth]}
            label="Health Score"
            color={systemHealth === 'excellent' || systemHealth === 'good' ? 'emerald' : 'amber'}
          />
        </div>
      </div>
    </div>
  );
}

// ============================================================================
// DEFAULT EXPORT & VARIANTS
// ============================================================================

export default StatusBar;

/** Minimal status indicator for inline use */
export function MiniStatusIndicator({
  health,
  size = 'md',
}: {
  health: string;
  size?: 'sm' | 'md' | 'lg';
}) {
  const config = HEALTH_CONFIGS[health] || HEALTH_CONFIGS.good;
  const HealthIcon = config.icon;

  const sizes = {
    sm: { icon: 'h-3.5 w-3.5', dot: 'h-2 w-2', container: 'p-1.5' },
    md: { icon: 'h-4 w-4', dot: 'h-2.5 w-2.5', container: 'p-2' },
    lg: { icon: 'h-5 w-5', dot: 'h-3 w-3', container: 'p-2.5' },
  };

  const s = sizes[size];

  return (
    <div className={cn('inline-flex items-center gap-2 rounded-lg', config.bgColor, s.container)}>
      <HealthIcon className={cn(s.icon, config.color)} />
      <span className={cn('rounded-full', config.pulseColor, s.dot)} />
    </div>
  );
}
