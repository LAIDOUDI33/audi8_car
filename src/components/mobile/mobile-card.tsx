'use client';

/**
 * MobileCard Component - Responsive Card Adapter for Mobile Views
 * 
 * Transforms table data into mobile-friendly card layouts.
 * Automatically adapts based on screen size or explicit isMobile prop.
 * 
 * Features:
 * - Converts tabular data to card format for mobile
 * - Configurable column rendering with priority
 * - Expandable rows for additional details
 * - Touch-friendly interactions (44px min tap targets)
 * - Smooth animations and transitions
 * 
 * @example
 * ```tsx
 * <MobileCard
 *   data={vulnerabilities}
 *   columns={vulnColumns}
 *   renderItem={(item) => <VulnCard item={item} />}
 *   keyExtractor={(item) => item.id}
 * />
 * ```
 */

import React, { useState, useCallback, useMemo } from 'react';
import { cn } from '@/lib/utils';
import { ChevronDown, ChevronRight, MoreVertical } from 'lucide-react';

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

export interface MobileColumn<T = any> {
  /** Unique key/field name */
  key: string;
  /** Column header label */
  header: string;
  /** Render function for the value */
  render?: (value: any, item: T) => React.ReactNode;
  /** Whether to show in card subtitle */
  isSubtitle?: boolean;
  /** Whether to show as a badge/tag */
  isBadge?: boolean;
  /** Priority: 'primary' (always shown), 'secondary' (shown when expanded) */
  priority?: 'primary' | 'secondary';
  /** Custom class for badge styling */
  badgeClassName?: string;
}

export interface MobileCardProps<T = any> {
  /** Array of data items to render as cards */
  data: T[];
  /** Column definitions */
  columns: MobileColumn<T>[];
  /** Function to extract unique key from item */
  keyExtractor: (item: T) => string;
  /** Custom render function for entire card (overrides default) */
  renderItem?: (item: T, isExpanded: boolean, onToggle: () => void) => React.ReactNode;
  /** Primary title field or render function */
  titleField?: keyof T | ((item: T) => string);
  /** Secondary subtitle field */
  subtitleField?: keyof T;
  /** Field to use for badge display */
  badgeField?: keyof T;
  /** Badge color mapping function */
  getBadgeColor?: (value: any) => string;
  /** Explicitly set mobile mode (auto-detects if not provided) */
  isMobile?: boolean;
  /** Loading state */
  isLoading?: boolean;
  /** Empty state message */
  emptyMessage?: string;
  /** Empty state icon */
  emptyIcon?: React.ReactNode;
  /** Click handler for cards */
  onItemClick?: (item: T) => void;
  /** Enable expand/collapse for secondary fields */
  expandable?: boolean;
  /** Additional class names */
  className?: string;
  /** Card additional class names */
  cardClassName?: string;
  /** Maximum height for expanded content */
  maxExpandedHeight?: number;
}

// ============================================================================
// DEFAULT COMPONENTS
// ============================================================================

interface DefaultCardProps<T> {
  item: T;
  columns: MobileColumn<T>[];
  isExpanded: boolean;
  onToggle: () => void;
  titleValue: string;
  subtitleValue?: string;
  badgeValue?: any;
  getBadgeColor?: (value: any) => string;
  onClick?: () => void;
  cardClassName?: string;
  maxExpandedHeight?: number;
}

function DefaultMobileCard<T>({
  item,
  columns,
  isExpanded,
  onToggle,
  titleValue,
  subtitleValue,
  badgeValue,
  getBadgeColor,
  onClick,
  cardClassName,
  maxExpandedHeight = 200,
}: DefaultCardProps<T>) {
  // Separate primary and secondary columns
  const primaryColumns = useMemo(() => 
    columns.filter(col => col.priority !== 'secondary'), [columns]
  );
  
  const secondaryColumns = useMemo(() => 
    columns.filter(col => col.priority === 'secondary'), [columns]
  );

  return (
    <div
      onClick={onClick}
      className={cn(
        // Base card styles
        'group relative bg-card border border-border/50 rounded-xl',
        'transition-all duration-200 ease-out',
        'hover:border-border hover:shadow-md',
        'active:scale-[0.98]',
        // Touch optimization
        'touch-manipulation',
        cardClassName
      )}
    >
      {/* Main Card Content */}
      <div className="p-4">
        {/* Header Row: Title + Badge + Expand Toggle */}
        <div className="flex items-start gap-3">
          {/* Title Section */}
          <div className="flex-1 min-w-0">
            <h3 className="text-sm font-semibold text-foreground leading-tight truncate">
              {titleValue}
            </h3>
            
            {/* Subtitle */}
            {subtitleValue && (
              <p className="text-xs text-muted-foreground mt-0.5 truncate">
                {subtitleValue}
              </p>
            )}
          </div>

          {/* Badge */}
          {badgeValue !== undefined && (
            <span className={cn(
              'inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-semibold uppercase tracking-wide shrink-0',
              getBadgeColor?.(badgeValue) || 'bg-gray-100 text-gray-600 dark:bg-gray-800 dark:text-gray-400'
            )}>
              {String(badgeValue)}
            </span>
          )}

          {/* Expand Toggle Button (if secondary content exists) */}
          {secondaryColumns.length > 0 && (
            <button
              onClick={(e) => {
                e.stopPropagation();
                onToggle();
              }}
              className="p-1 rounded-lg text-muted-foreground hover:text-foreground hover:bg-accent/50 transition-colors shrink-0"
              aria-expanded={isExpanded}
              aria-label={isExpanded ? 'Collapse details' : 'Show details'}
            >
              {isExpanded ? (
                <ChevronDown className="h-4 w-4" />
              ) : (
                <ChevronRight className="h-4 w-4" />
              )}
            </button>
          )}
        </div>

        {/* Primary Fields Grid */}
        {primaryColumns.length > 1 && (
          <div className="grid grid-cols-2 gap-x-4 gap-y-2 mt-3">
            {primaryColumns.slice(2).map((col) => {
              const value = (item as any)[col.key as keyof T];
              
              if (col.key === (titleValue as string)) return null;
              if (col.key === (subtitleValue as string)) return null;
              
              return (
                <div key={col.key} className="min-w-0">
                  <p className="text-[10px] font-medium text-muted-foreground uppercase tracking-wider truncate">
                    {col.header}
                  </p>
                  <p className="text-xs font-medium text-foreground truncate mt-0.5">
                    {col.render ? col.render(value, item) : String(value ?? '-')}
                  </p>
                </div>
              );
            })}
          </div>
        )}

        {/* Expanded Secondary Content */}
        {isExpanded && secondaryColumns.length > 0 && (
          <div 
            className={cn(
              'mt-3 pt-3 border-t border-border/50 overflow-hidden transition-all duration-300'
            )}
            style={{ maxHeight: maxExpandedHeight }}
          >
            <div className="space-y-2">
              {secondaryColumns.map((col) => {
                const value = (item as any)[col.key as keyof T];
                
                return (
                  <div key={col.key} className="flex items-start gap-2">
                    <span className="text-[10px] font-medium text-muted-foreground uppercase tracking-wider shrink-0 pt-0.5 min-w-[80px]">
                      {col.header}
                    </span>
                    <span className="text-xs text-foreground flex-1">
                      {col.render ? col.render(value, item) : String(value ?? '-')}
                    </span>
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </div>

      {/* Active State Indicator (subtle left border) */}
      <div className="absolute left-0 top-1/2 -translate-y-1/2 w-0.5 h-8 bg-primary opacity-0 group-hover:opacity-30 transition-opacity rounded-r-full" />
    </div>
  );
}

// ============================================================================
// LOADING SKELETON
// ============================================================================

function CardSkeleton() {
  return (
    <div className="bg-card border border-border/50 rounded-xl p-4 animate-pulse">
      <div className="flex items-start gap-3">
        <div className="flex-1 space-y-2">
          <div className="h-4 w-3/4 bg-muted rounded" />
          <div className="h-3 w-1/2 bg-muted rounded" />
        </div>
        <div className="h-6 w-12 bg-muted rounded-full shrink-0" />
      </div>
      <div className="grid grid-cols-2 gap-4 mt-3">
        <div className="space-y-1">
          <div className="h-3 w-16 bg-muted rounded" />
          <div className="h-3 w-24 bg-muted rounded" />
        </div>
        <div className="space-y-1">
          <div className="h-3 w-16 bg-muted rounded" />
          <div className="h-3 w-20 bg-muted rounded" />
        </div>
      </div>
    </div>
  );
}

// ============================================================================
// EMPTY STATE
// ============================================================================

function EmptyState({ message, icon }: { message: string; icon?: React.ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center py-12 px-4 text-center">
      {icon || (
        <svg 
          xmlns="http://www.w3.org/2000/svg" 
          viewBox="0 0 24 24" 
          fill="none" 
          stroke="currentColor" 
          strokeWidth="1.5" 
          strokeLinecap="round" 
          strokeLinejoin="round" 
          className="w-12 h-12 text-muted-foreground/30 mb-3"
        >
          <path d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z" />
        </svg>
      )}
      <p className="text-sm text-muted-foreground">{message}</p>
    </div>
  );
}

// ============================================================================
// MAIN MOBILE CARD COMPONENT
// ============================================================================

export function MobileCard<T extends Record<string, any>>({
  data,
  columns,
  keyExtractor,
  renderItem,
  titleField,
  subtitleField,
  badgeField,
  getBadgeColor,
  isMobile: propIsMobile,
  isLoading = false,
  emptyMessage = 'No items found',
  emptyIcon,
  onItemClick,
  expandable = true,
  className,
  cardClassName,
  maxExpandedHeight,
}: MobileCardProps<T>) {
  // Auto-detect mobile if not explicitly provided
  const [autoIsMobile, setAutoIsMobile] = useState(false);
  
  React.useEffect(() => {
    if (propIsMobile === undefined) {
      const mql = window.matchMedia('(max-width: 767px)');
      setAutoIsMobile(mql.matches);
      
      const handler = (e: MediaQueryListEvent) => setAutoIsMobile(e.matches);
      mql.addEventListener('change', handler);
      return () => mql.removeEventListener('change', handler);
    }
  }, [propIsMobile]);

  const isMobile = propIsMobile ?? autoIsMobile;
  
  // Track expanded cards
  const [expandedIds, setExpandedIds] = useState<Set<string>>(new Set());

  const toggleExpanded = useCallback((id: string) => {
    setExpandedIds(prev => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      return next;
    });
  }, []);

  // Extract values from item helpers
  const getTitleValue = useCallback((item: T): string => {
    if (!titleField) return (item.title || item.name || item.id || 'Untitled') as string;
    if (typeof titleField === 'function') return titleField(item);
    return String(item[titleField] ?? '-');
  }, [titleField]);

  const getSubtitleValue = useCallback((item: T): string | undefined => {
    if (!subtitleField) return undefined;
    const value = item[subtitleField];
    return value !== undefined ? String(value) : undefined;
  }, [subtitleField]);

  const getBadgeValue = useCallback((item: T): any => {
    if (!badgeField) return undefined;
    return item[badgeField];
  }, [badgeField]);

  // If not mobile and no custom renderer, render nothing (let table handle it)
  if (!isMobile && !renderItem) {
    return null;
  }

  // Loading state
  if (isLoading) {
    return (
      <div className={cn('space-y-3', className)}>
        {Array.from({ length: 3 }).map((_, i) => (
          <CardSkeleton key={`skeleton-${i}`} />
        ))}
      </div>
    );
  }

  // Empty state
  if (!data || data.length === 0) {
    return (
      <div className={cn(className)}>
        <EmptyState message={emptyMessage} icon={emptyIcon} />
      </div>
    );
  }

  return (
    <div className={cn('space-y-3', className)} role="list" aria-label="Items list">
      {data.map((item) => {
        const key = keyExtractor(item);
        const isExpanded = expandedIds.has(key);

        // Use custom renderer if provided
        if (renderItem) {
          return (
            <div key={key} role="listitem">
              {renderItem(item, isExpanded, () => toggleExpanded(key))}
            </div>
          );
        }

        // Default card renderer
        return (
          <div 
            key={key} 
            role="listitem"
            onClick={() => onItemClick?.(item)}
          >
            <DefaultMobileCard
              item={item}
              columns={columns}
              isExpanded={isExpanded && expandable}
              onToggle={() => toggleExpanded(key)}
              titleValue={getTitleValue(item)}
              subtitleValue={getSubtitleValue(item)}
              badgeValue={getBadgeValue(item)}
              getBadgeColor={getBadgeColor}
              cardClassName={cardClassName}
              maxExpandedHeight={maxExpandedHeight}
            />
          </div>
        );
      })}
    </div>
  );
}

// ============================================================================
// PRESET CONFIGURATIONS FOR COMMON USE CASES
// ============================================================================

/**
 * Vulnerability card configuration preset
 */
export const vulnCardConfig = {
  columns: [
    { key: 'severity', header: 'Severity', isBadge: true, priority: 'primary' },
    { key: 'title', header: 'Title', priority: 'primary' },
    { key: 'cvssScore', header: 'CVSS', priority: 'primary' },
    { key: 'category', header: 'Category', priority: 'secondary' },
    { key: 'location', header: 'Location', priority: 'secondary' },
    { key: 'discoveredAt', header: 'Discovered', priority: 'secondary' },
    { key: 'verificationStatus', header: 'Status', priority: 'secondary' },
  ] as MobileColumn[],
  getSeverityColor: (severity: string) => {
    switch (severity?.toUpperCase()) {
      case 'CRITICAL': return 'bg-red-500 text-white';
      case 'HIGH': return 'bg-orange-500 text-white';
      case 'MEDIUM': return 'bg-yellow-500 text-black';
      case 'LOW': return 'bg-blue-500 text-white';
      case 'INFO': return 'bg-gray-400 text-white';
      default: return 'bg-gray-200 text-gray-700 dark:bg-gray-700 dark:text-gray-300';
    }
  },
};

/**
 * Scan card configuration preset
 */
export const scanCardConfig = {
  columns: [
    { key: 'status', header: 'Status', isBadge: true, priority: 'primary' },
    { key: 'name', header: 'Scan Name', priority: 'primary' },
    { key: 'progress', header: 'Progress', priority: 'primary' },
    { key: 'scanType', header: 'Type', priority: 'secondary' },
    { key: 'totalVulns', header: 'Vulns Found', priority: 'secondary' },
    { key: 'startedAt', header: 'Started', priority: 'secondary' },
  ] as MobileColumn[],
  getStatusColor: (status: string) => {
    switch (status?.toUpperCase()) {
      case 'RUNNING': return 'bg-blue-500 text-white';
      case 'COMPLETED': return 'bg-green-500 text-white';
      case 'FAILED': return 'bg-red-500 text-white';
      case 'QUEUED': return 'bg-gray-400 text-white';
      case 'PAUSED': return 'bg-yellow-500 text-black';
      default: return 'bg-gray-200 text-gray-700 dark:bg-gray-700 dark:text-gray-300';
    }
  },
};

/**
 * Asset card configuration preset
 */
export const assetCardConfig = {
  columns: [
    { key: 'riskScore', header: 'Risk Score', isBadge: true, priority: 'primary' },
    { key: 'hostname', header: 'Hostname', priority: 'primary' },
    { key: 'ipAddress', header: 'IP Address', priority: 'primary' },
    { key: 'vulnCount', header: 'Vulnerabilities', priority: 'secondary' },
    { key: 'services', header: 'Services', priority: 'secondary' },
  ] as MobileColumn[],
};

// Export default
export default MobileCard;
