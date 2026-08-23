'use client';

/**
 * Quick Actions Panel Component
 * SECURITI Enterprise Security Audit Platform
 * 
 * One-click access to common security operations with:
 * - Keyboard shortcuts support
 * - Visual feedback on hover/active states
 * - Badge notifications for pending items
 * - Grouped action categories
 * - Responsive grid layout
 * - Smooth animations and transitions
 */

import React, { useState, useCallback, useEffect } from 'react';
import { cn } from '@/lib/utils';
import {
  Radar,
  ScanLine,
  FileText,
  AlertTriangle,
  Search,
  Calendar,
  Play,
  Zap,
  Download,
  Upload,
  Settings,
  Plus,
  Target,
  Shield,
  Globe,
  Terminal,
  Clock,
  ChevronRight,
  Sparkles,
  Bug,
  Network,
  Key,
  Container,
  Cloud,
  Users,
  BarChart3,
  RefreshCw,
  Pause,
  Square,
  ExternalLink,
  Command,
  X,
} from 'lucide-react';

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

export interface QuickAction {
  /** Unique identifier for the action */
  id: string;
  /** Display label */
  label: string;
  /** Short description shown on hover */
  description?: string;
  /** Lucide icon component */
  icon: React.ElementType;
  /** Color theme for the action button */
  color?: 'emerald' | 'blue' | 'violet' | 'amber' | 'red' | 'cyan' | 'rose' | 'primary';
  /** Click handler */
  onClick: () => void;
  /** Optional keyboard shortcut (e.g., "Ctrl+N") */
  shortcut?: string;
  /** Optional badge count for notifications */
  badge?: number;
  /** Whether the action is currently disabled */
  disabled?: boolean;
  /** Whether to show a loading state */
  isLoading?: boolean;
}

interface QuickActionCategory {
  id: string;
  label: string;
  icon: React.ElementType;
  actions: QuickAction[];
}

export interface QuickActionsPanelProps {
  /** Array of quick actions to display */
  actions?: QuickAction[];
  /** Whether to show keyboard shortcuts */
  showShortcuts?: boolean;
  /** Layout variant */
  variant?: 'grid' | 'list' | 'compact' | 'horizontal';
  /** Number of columns in grid mode */
  columns?: 2 | 3 | 4;
  /** Panel title */
  title?: string;
  /** Whether actions are grouped by category */
  categorized?: boolean;
  /** Custom class name */
  className?: string;
  /** Callback when an action is triggered */
  onActionExecute?: (actionId: string) => void;
}

// ============================================================================
// COLOR CONFIGURATIONS
// ============================================================================

const COLOR_CONFIGS = {
  emerald: {
    bg: 'bg-emerald-500/10 hover:bg-emerald-500/20 border-emerald-500/20 hover:border-emerald-500/40',
    icon: 'text-emerald-600 dark:text-emerald-400',
    iconBg: 'bg-emerald-500',
    gradient: 'from-emerald-500 to-teal-500',
    shadow: 'hover:shadow-emerald-500/20',
    ring: 'focus-visible:ring-emerald-500/50',
  },
  blue: {
    bg: 'bg-blue-500/10 hover:bg-blue-500/20 border-blue-500/20 hover:border-blue-500/40',
    icon: 'text-blue-600 dark:text-blue-400',
    iconBg: 'bg-blue-500',
    gradient: 'from-blue-500 to-cyan-500',
    shadow: 'hover:shadow-blue-500/20',
    ring: 'focus-visible:ring-blue-500/50',
  },
  violet: {
    bg: 'bg-violet-500/10 hover:bg-violet-500/20 border-violet-500/20 hover:border-violet-500/40',
    icon: 'text-violet-600 dark:text-violet-400',
    iconBg: 'bg-violet-500',
    gradient: 'from-violet-500 to-purple-500',
    shadow: 'hover:shadow-violet-500/20',
    ring: 'focus-visible:ring-violet-500/50',
  },
  amber: {
    bg: 'bg-amber-500/10 hover:bg-amber-500/20 border-amber-500/20 hover:border-amber-500/40',
    icon: 'text-amber-600 dark:text-amber-400',
    iconBg: 'bg-amber-500',
    gradient: 'from-amber-500 to-orange-500',
    shadow: 'hover:shadow-amber-500/20',
    ring: 'focus-visible:ring-amber-500/50',
  },
  red: {
    bg: 'bg-red-500/10 hover:bg-red-500/20 border-red-500/20 hover:border-red-500/40',
    icon: 'text-red-600 dark:text-red-400',
    iconBg: 'bg-red-500',
    gradient: 'from-red-500 to-rose-500',
    shadow: 'hover:shadow-red-500/20',
    ring: 'focus-visible:ring-red-500/50',
  },
  cyan: {
    bg: 'bg-cyan-500/10 hover:bg-cyan-500/20 border-cyan-500/20 hover:border-cyan-500/40',
    icon: 'text-cyan-600 dark:text-cyan-400',
    iconBg: 'bg-cyan-500',
    gradient: 'from-cyan-500 to-sky-500',
    shadow: 'hover:shadow-cyan-500/20',
    ring: 'focus-visible:ring-cyan-500/50',
  },
  rose: {
    bg: 'bg-rose-500/10 hover:bg-rose-500/20 border-rose-500/20 hover:border-rose-500/40',
    icon: 'text-rose-600 dark:text-rose-400',
    iconBg: 'bg-rose-500',
    gradient: 'from-rose-500 to-pink-500',
    shadow: 'hover:shadow-rose-500/20',
    ring: 'focus-visible:ring-rose-500/50',
  },
  primary: {
    bg: 'bg-primary/10 hover:bg-primary/20 border-primary/20 hover:border-primary/40',
    icon: 'text-primary',
    iconBg: 'bg-primary',
    gradient: 'from-primary to-purple-600',
    shadow: 'hover:shadow-primary/20',
    ring: 'focus-visible:ring-primary/50',
  },
};

// ============================================================================
// DEFAULT ACTIONS
// ============================================================================

export const DEFAULT_QUICK_ACTIONS: QuickAction[] = [
  // Primary Scanning Actions
  {
    id: 'new-scan',
    label: 'New Scan',
    description: 'Start a new comprehensive security scan',
    icon: Radar,
    color: 'emerald',
    onClick: () => console.log('New Scan initiated'),
    shortcut: 'Ctrl+N',
  },
  {
    id: 'quick-port-scan',
    label: 'Quick Port Scan',
    description: 'Fast TCP/UDP port scanning',
    icon: Network,
    color: 'blue',
    onClick: () => console.log('Quick port scan initiated'),
    shortcut: 'Ctrl+P',
  },
  {
    id: 'web-scan',
    label: 'Web Scanner',
    description: 'Web application vulnerability assessment',
    icon: Globe,
    color: 'violet',
    onClick: () => console.log('Web scan initiated'),
    shortcut: 'Ctrl+W',
  },

  // Reporting & Analysis
  {
    id: 'generate-report',
    label: 'Generate Report',
    description: 'Create a comprehensive audit report',
    icon: FileText,
    color: 'amber',
    onClick: () => console.log('Report generation initiated'),
    shortcut: 'Ctrl+R',
    badge: 0,
  },
  {
    id: 'view-alerts',
    label: 'View Alerts',
    description: 'Check critical security alerts',
    icon: AlertTriangle,
    color: 'red',
    onClick: () => console.log('Viewing alerts'),
    badge: 3,
  },
  {
    id: 'analytics',
    label: 'Analytics',
    description: 'View security analytics dashboard',
    icon: BarChart3,
    color: 'cyan',
    onClick: () => console.log('Opening analytics'),
  },

  // Asset Management
  {
    id: 'asset-discovery',
    label: 'Asset Discovery',
    description: 'Discover and catalog network assets',
    icon: Search,
    color: 'emerald',
    onClick: () => console.log('Asset discovery initiated'),
    shortcut: 'Ctrl+D',
  },
  {
    id: 'schedule-task',
    label: 'Schedule Task',
    description: 'Set up automated scan schedules',
    icon: Calendar,
    color: 'violet',
    onClick: () => console.log('Task scheduler opened'),
    shortcut: 'Ctrl+S',
  },

  // Advanced Operations
  {
    id: 'ai-analysis',
    label: 'AI Analysis',
    description: 'Run AI-powered threat analysis',
    icon: Sparkles,
    color: 'amber',
    onClick: () => console.log('AI analysis initiated'),
  },
  {
    id: 'terminal',
    label: 'Terminal',
    description: 'Open command terminal interface',
    icon: Terminal,
    color: 'primary',
    onClick: () => console.log('Terminal opened'),
    shortcut: 'Ctrl+`',
  },
];

export const DEFAULT_CATEGORIES: QuickActionCategory[] = [
  {
    id: 'scanning',
    label: 'Scanning',
    icon: Radar,
    actions: [
      {
        id: 'new-scan',
        label: 'New Scan',
        description: 'Start a new comprehensive security scan',
        icon: Radar,
        color: 'emerald',
        onClick: () => {},
        shortcut: 'Ctrl+N',
      },
      {
        id: 'quick-port-scan',
        label: 'Quick Port Scan',
        description: 'Fast TCP/UDP port scanning',
        icon: Network,
        color: 'blue',
        onClick: () => {},
        shortcut: 'Ctrl+P',
      },
      {
        id: 'web-scan',
        label: 'Web Scanner',
        description: 'Web application vulnerability assessment',
        icon: Globe,
        color: 'violet',
        onClick: () => {},
      },
    ],
  },
  {
    id: 'analysis',
    label: 'Analysis',
    icon: BarChart3,
    actions: [
      {
        id: 'generate-report',
        label: 'Generate Report',
        description: 'Create comprehensive audit report',
        icon: FileText,
        color: 'amber',
        onClick: () => {},
        shortcut: 'Ctrl+R',
      },
      {
        id: 'view-alerts',
        label: 'View Alerts',
        description: 'Check critical security alerts',
        icon: AlertTriangle,
        color: 'red',
        onClick: () => {},
        badge: 3,
      },
      {
        id: 'ai-analysis',
        label: 'AI Analysis',
        description: 'AI-powered threat analysis',
        icon: Sparkles,
        color: 'violet',
        onClick: () => {},
      },
    ],
  },
  {
    id: 'management',
    label: 'Management',
    icon: Settings,
    actions: [
      {
        id: 'asset-discovery',
        label: 'Asset Discovery',
        description: 'Discover network assets',
        icon: Search,
        color: 'emerald',
        onClick: () => {},
        shortcut: 'Ctrl+D',
      },
      {
        id: 'schedule-task',
        label: 'Schedule Task',
        description: 'Automated scan scheduling',
        icon: Calendar,
        color: 'blue',
        onClick: () => {},
      },
      {
        id: 'settings',
        label: 'Settings',
        description: 'Platform configuration',
        icon: Settings,
        color: 'primary',
        onClick: () => {},
      },
    ],
  },
];

// ============================================================================
// SUB-COMPONENTS
// ============================================================================

function ActionButton({
  action,
  variant,
  showShortcuts,
  onExecute,
}: {
  action: QuickAction;
  variant: 'grid' | 'list' | 'compact' | 'horizontal';
  showShortcuts: boolean;
  onExecute: (action: QuickAction) => void;
}) {
  const [isPressed, setIsPressed] = useState(false);
  const colors = COLOR_CONFIGS[action.color || 'primary'];
  const Icon = action.icon;

  const handleClick = useCallback(() => {
    if (!action.disabled && !action.isLoading) {
      onExecute(action);
      action.onClick();
    }
  }, [action, onExecute]);

  // Grid Variant
  if (variant === 'grid') {
    return (
      <button
        onClick={handleClick}
        onMouseDown={() => setIsPressed(true)}
        onMouseUp={() => setIsPressed(false)}
        onMouseLeave={() => setIsPressed(false)}
        disabled={action.disabled || action.isLoading}
        className={cn(
          'group relative flex flex-col items-center gap-3 p-4 rounded-2xl',
          'border transition-all duration-300 ease-out',
          'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-offset-2',
          colors.bg,
          colors.shadow,
          colors.ring,
          isPressed ? 'scale-95' : 'hover:scale-[1.02]',
          (action.disabled || action.isLoading) && 'opacity-50 cursor-not-allowed'
        )}
        aria-label={action.label}
        title={action.description || action.label}
      >
        {/* Icon Container */}
        <div className={cn(
          'relative p-3 rounded-xl transition-transform duration-300',
          'bg-gradient-to-br shadow-lg',
          colors.gradient,
          'group-hover:scale-110 group-hover:rotate-3'
        )}>
          <Icon className="h-6 w-6 text-white" />
          
          {/* Loading Spinner */}
          {action.isLoading && (
            <div className="absolute inset-0 flex items-center justify-center bg-black/30 rounded-xl">
              <RefreshCw className="h-4 w-4 text-white animate-spin" />
            </div>
          )}
        </div>

        {/* Label */}
        <span className="text-sm font-semibold text-center leading-tight">
          {action.label}
        </span>

        {/* Shortcut Badge */}
        {showShortcuts && action.shortcut && (
          <span className={cn(
            'absolute top-2 right-2 px-1.5 py-0.5 rounded-md text-[10px] font-mono',
            'bg-muted/80 text-muted-foreground opacity-0 group-hover:opacity-100 transition-opacity'
          )}>
            {action.shortcut.replace('Ctrl', '⌘')}
          </span>
        )}

        {/* Notification Badge */}
        {action.badge !== undefined && action.badge > 0 && (
          <span className={cn(
            'absolute -top-1 -right-1 flex h-5 w-5 items-center justify-center',
            'rounded-full text-[10px] font-bold text-white',
            'bg-gradient-to-r', colors.gradient,
            'animate-pulse'
          )}>
            {action.badge > 9 ? '9+' : action.badge}
          </span>
        )}
      </button>
    );
  }

  // List Variant
  if (variant === 'list') {
    return (
      <button
        onClick={handleClick}
        disabled={action.disabled || action.isLoading}
        className={cn(
          'group w-full flex items-center gap-4 p-3 rounded-xl',
          'border transition-all duration-200',
          'focus-visible:outline-none focus-visible:ring-2',
          colors.bg,
          colors.ring,
          'hover:translate-x-1',
          (action.disabled || action.isLoading) && 'opacity-50 cursor-not-allowed'
        )}
        aria-label={action.label}
      >
        {/* Icon */}
        <div className={cn(
          'p-2.5 rounded-lg transition-transform duration-200',
          'bg-gradient-to-br shrink-0',
          colors.gradient,
          'group-hover:scale-110'
        )}>
          {action.isLoading ? (
            <RefreshCw className="h-5 w-5 text-white animate-spin" />
          ) : (
            <Icon className="h-5 w-5 text-white" />
          )}
        </div>

        {/* Content */}
        <div className="flex-1 text-left min-w-0">
          <div className="flex items-center gap-2">
            <span className="font-semibold text-sm truncate">{action.label}</span>
            {action.badge !== undefined && action.badge > 0 && (
              <span className={cn(
                'px-1.5 py-0.5 rounded-full text-[10px] font-bold text-white',
                'bg-gradient-to-r', colors.gradient
              )}>
                {action.badge}
              </span>
            )}
          </div>
          {action.description && (
            <p className="text-xs text-muted-foreground truncate mt-0.5">
              {action.description}
            </p>
          )}
        </div>

        {/* Shortcut */}
        {showShortcuts && action.shortcut && (
          <kbd className={cn(
            'hidden sm:inline-flex items-center px-2 py-1 rounded-md',
            'text-[10px] font-mono bg-muted border border-border/50'
          )}>
            <Command className="h-3 w-3 mr-1" />
            {action.shortcut.split('+')[1]}
          </kbd>
        )}

        {/* Arrow */}
        <ChevronRight className={cn(
          'h-4 w-4 text-muted-foreground transition-transform',
          'group-hover:translate-x-0.5'
        )} />
      </button>
    );
  }

  // Compact Variant
  if (variant === 'compact') {
    return (
      <button
        onClick={handleClick}
        disabled={action.disabled || action.isLoading}
        className={cn(
          'group inline-flex items-center gap-2 px-3 py-2 rounded-lg',
          'border transition-all duration-200',
          'focus-visible:outline-none focus-visible:ring-2',
          colors.bg,
          colors.ring,
          'hover:scale-105 active:scale-95',
          (action.disabled || action.isLoading) && 'opacity-50 cursor-not-allowed'
        )}
        aria-label={action.label}
        title={action.description || action.label}
      >
        <Icon className={cn('h-4 w-4', colors.icon)} />
        <span className="text-sm font-medium">{action.label}</span>
        {action.badge !== undefined && action.badge > 0 && (
          <span className={cn(
            'min-w-[18px] h-[18px] flex items-center justify-center',
            'rounded-full text-[10px] font-bold text-white px-1',
            'bg-gradient-to-r', colors.gradient
          )}>
            {action.badge}
          </span>
        )}
      </button>
    );
  }

  // Horizontal Variant (default)
  return (
    <button
      onClick={handleClick}
      disabled={action.disabled || action.isLoading}
      className={cn(
        'group relative flex flex-col items-center gap-2 p-3 rounded-xl min-w-[100px]',
        'border transition-all duration-300',
        'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-offset-2',
        colors.bg,
        colors.shadow,
        colors.ring,
        'hover:-translate-y-1',
        (action.disabled || action.isLoading) && 'opacity-50 cursor-not-allowed'
      )}
      aria-label={action.label}
    >
      <div className={cn(
        'p-2.5 rounded-lg bg-gradient-to-br shadow-md transition-transform duration-300',
        colors.gradient,
        'group-hover:scale-110'
      )}>
        {action.isLoading ? (
          <RefreshCw className="h-5 w-5 text-white animate-spin" />
        ) : (
          <Icon className="h-5 w-5 text-white" />
        )}
      </div>
      
      <span className="text-xs font-medium text-center whitespace-nowrap">
        {action.label}
      </span>
      
      {action.badge !== undefined && action.badge > 0 && (
        <span className="absolute -top-1 -right-1 flex h-5 w-5 items-center justify-center rounded-full bg-red-500 text-[10px] font-bold text-white animate-pulse">
          {action.badge > 9 ? '9+' : action.badge}
        </span>
      )}

      {showShortcuts && action.shortcut && (
        <span className="absolute bottom-1 right-1 text-[9px] font-mono text-muted-foreground opacity-0 group-hover:opacity-100 transition-opacity">
          {action.shortcut.replace('Ctrl', '⌘')}
        </span>
      )}
    </button>
  );
}

function CategorySection({
  category,
  variant,
  showShortcuts,
  onExecute,
}: {
  category: QuickActionCategory;
  variant: 'grid' | 'list' | 'compact' | 'horizontal';
  showShortcuts: boolean;
  onExecute: (action: QuickAction) => void;
}) {
  const CategoryIcon = category.icon;

  return (
    <div className="space-y-3">
      {/* Category Header */}
      <div className="flex items-center gap-2 px-1">
        <CategoryIcon className="h-4 w-4 text-muted-foreground" />
        <h3 className="text-sm font-semibold uppercase tracking-wider text-muted-foreground">
          {category.label}
        </h3>
        <div className="flex-1 h-px bg-border/50" />
      </div>

      {/* Actions Grid/List */}
      <div className={cn(
        variant === 'grid' && 'grid grid-cols-2 md:grid-cols-3 gap-3',
        variant === 'list' && 'space-y-2',
        variant === 'compact' && 'flex flex-wrap gap-2',
        variant === 'horizontal' && 'flex gap-3 overflow-x-auto pb-2'
      )}>
        {category.actions.map((action) => (
          <ActionButton
            key={action.id}
            action={action}
            variant={variant}
            showShortcuts={showShortcuts}
            onExecute={onExecute}
          />
        ))}
      </div>
    </div>
  );
}

// ============================================================================
// MAIN COMPONENT
// ============================================================================

export function QuickActionsPanel({
  actions = DEFAULT_QUICK_ACTIONS,
  showShortcuts = true,
  variant = 'grid',
  columns = 3,
  title = 'Quick Actions',
  categorized = false,
  className,
  onActionExecute,
}: QuickActionsPanelProps) {
  const [activeCategory, setActiveCategory] = useState<string | null>(null);

  // Handle keyboard shortcuts
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (!showShortcuts) return;

      const combo = (e.ctrlKey || e.metaKey) 
        ? `Ctrl+${e.key.toUpperCase()}` 
        : null;

      if (!combo) return;

      const matchingAction = actions.find(a => a.shortcut === combo);
      if (matchingAction && !matchingAction.disabled) {
        e.preventDefault();
        onActionExecute?.(matchingAction.id);
        matchingAction.onClick();
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [actions, showShortcuts, onActionExecute]);

  const handleActionExecute = useCallback((action: QuickAction) => {
    onActionExecute?.(action.id);
  }, [onActionExecute]);

  // Categorized view
  if (categorized) {
    const categories = categorized ? DEFAULT_CATEGORIES : [];
    
    return (
      <div
        className={cn(
          'rounded-2xl overflow-hidden',
          'bg-card/80 backdrop-blur-xl border border-border/50',
          'shadow-lg',
          className
        )}
        role="region"
        aria-label="Quick actions panel"
      >
        {/* Header */}
        <div className="px-6 py-4 border-b border-border/50 bg-gradient-to-r from-muted/30 to-transparent">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className="p-2 rounded-xl bg-gradient-to-br from-primary to-violet-600 shadow-lg">
                <Zap className="h-5 w-5 text-white" />
              </div>
              <div>
                <h2 className="font-bold text-lg">{title}</h2>
                <p className="text-xs text-muted-foreground">
                  Press {showShortcuts && '<Ctrl> + key'} for quick access
                </p>
              </div>
            </div>
            
            {/* Category Tabs */}
            <div className="hidden lg:flex items-center gap-1 p-1 rounded-lg bg-muted/50">
              {categories.map((cat) => {
                const CatIcon = cat.icon;
                return (
                  <button
                    key={cat.id}
                    onClick={() => setActiveCategory(activeCategory === cat.id ? null : cat.id)}
                    className={cn(
                      'flex items-center gap-2 px-3 py-1.5 rounded-md text-sm font-medium transition-colors',
                      activeCategory === cat.id
                        ? 'bg-background shadow-sm text-foreground'
                        : 'text-muted-foreground hover:text-foreground'
                    )}
                  >
                    <CatIcon className="h-4 w-4" />
                    <span>{cat.label}</span>
                  </button>
                );
              })}
            </div>
          </div>
        </div>

        {/* Content */}
        <div className="p-6 space-y-8">
          {(activeCategory 
            ? categories.filter(c => c.id === activeCategory)
            : categories
          ).map((category) => (
            <CategorySection
              key={category.id}
              category={category}
              variant={variant}
              showShortcuts={showShortcuts}
              onExecute={handleActionExecute}
            />
          ))}
        </div>
      </div>
    );
  }

  // Simple Grid/List View
  const gridCols = {
    2: 'grid-cols-2',
    3: 'grid-cols-2 md:grid-cols-3',
    4: 'grid-cols-2 md:grid-cols-3 lg:grid-cols-4',
  };

  return (
    <div
      className={cn(
        'rounded-2xl overflow-hidden',
        'bg-card/80 backdrop-blur-xl border border-border/50',
        'shadow-lg',
        className
      )}
      role="region"
      aria-label="Quick actions panel"
    >
      {/* Header */}
      {(title || showShortcuts) && (
        <div className="px-6 py-4 border-b border-border/50 bg-gradient-to-r from-muted/30 to-transparent">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className="p-2 rounded-xl bg-gradient-to-br from-primary to-violet-600 shadow-lg">
                <Zap className="h-5 w-5 text-white" />
              </div>
              <div>
                <h2 className="font-bold text-lg">{title}</h2>
                {showShortcuts && (
                  <p className="text-xs text-muted-foreground">
                    Keyboard shortcuts enabled
                  </p>
                )}
              </div>
            </div>
            
            {actions.some(a => a.badge && a.badge > 0) && (
              <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-amber-500/10 border border-amber-500/20">
                <AlertTriangle className="h-4 w-4 text-amber-500" />
                <span className="text-sm font-medium text-amber-600 dark:text-amber-400">
                  {actions.reduce((sum, a) => sum + (a.badge || 0), 0)} pending
                </span>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Actions */}
      <div className={cn('p-6', variant === 'grid' && gridCols[columns], variant === 'list' && 'space-y-2 px-6 py-4', variant === 'compact' && 'flex flex-wrap gap-2 p-4', variant === 'horizontal' && 'flex gap-3 p-4 overflow-x-auto')}>
        {actions.map((action) => (
          <ActionButton
            key={action.id}
            action={action}
            variant={variant}
            showShortcuts={showShortcuts}
            onExecute={handleActionExecute}
          />
        ))}
      </div>
    </div>
  );
}

// ============================================================================
// EXPORTS
// ============================================================================

export default QuickActionsPanel;

/** Floating quick action button (FAB style) */
export function FloatingQuickActions({
  actions = DEFAULT_QUICK_ACTIONS.slice(0, 5),
  onActionExecute,
}: {
  actions?: QuickAction[];
  onActionExecute?: (actionId: string) => void;
}) {
  const [isOpen, setIsOpen] = useState(false);

  return (
    <div className="fixed bottom-6 right-6 z-50">
      {/* Expanded Actions */}
      <div className={cn(
        'absolute bottom-16 right-0 flex flex-col-reverse gap-3 transition-all duration-300 origin-bottom-right',
        isOpen ? 'scale-100 opacity-100' : 'scale-0 opacity-0'
      )}>
        {actions.map((action, index) => {
          const Icon = action.icon;
          const colors = COLOR_CONFIGS[action.color || 'primary'];
          
          return (
            <button
              key={action.id}
              onClick={() => {
                onActionExecute?.(action.id);
                action.onClick();
                setIsOpen(false);
              }}
              className={cn(
                'flex items-center gap-3 pl-4 pr-5 py-3 rounded-full shadow-lg',
                'bg-card border border-border/50',
                'hover:scale-105 transition-all duration-200',
                'animate-in slide-in-from-bottom-2 fade-in',
              )}
              style={{ animationDelay: `${index * 50}ms` }}
              aria-label={action.label}
            >
              <div className={cn('p-2 rounded-full bg-gradient-to-br', colors.gradient)}>
                <Icon className="h-4 w-4 text-white" />
              </div>
              <span className="text-sm font-medium whitespace-nowrap">{action.label}</span>
              {action.shortcut && (
                <kbd className="text-[10px] font-mono text-muted-foreground ml-2">
                  {action.shortcut.replace('Ctrl', '⌘')}
                </kbd>
              )}
            </button>
          );
        })}
      </div>

      {/* Main FAB Button */}
      <button
        onClick={() => setIsOpen(!isOpen)}
        className={cn(
          'w-14 h-14 rounded-full shadow-2xl',
          'bg-gradient-to-br from-primary to-violet-600',
          'flex items-center justify-center',
          'transition-all duration-300 hover:scale-110',
          'focus-visible:outline-none focus-visible:ring-4 focus-visible:ring-primary/50',
          isOpen && 'rotate-45'
        )}
        aria-label={isOpen ? 'Close quick actions' : 'Open quick actions'}
        aria-expanded={isOpen}
      >
        {isOpen ? (
          <X className="h-6 w-6 text-white" />
        ) : (
          <Zap className="h-6 w-6 text-white" />
        )}
      </button>
    </div>
  );
}

// ============================================================================
// EXPORTS
// ============================================================================
