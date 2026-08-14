'use client';

/**
 * MobileNav Component - Bottom Tab Bar Navigation for Mobile Devices
 * 
 * A professional mobile-first navigation component that provides:
 * - Fixed bottom tab bar with 5-6 primary navigation items
 * - Active state indication with smooth animations
 * - Touch-friendly 44px minimum tap targets
 * - Optional slide-up for more items (overflow menu)
 * - Smooth transitions and haptic-like feedback
 * 
 * @example
 * ```tsx
 * <MobileNav
 *   activeView="dashboard"
 *   onViewChange={setActiveView}
 *   items={navItems}
 * />
 * ```
 */

import React, { useState, useCallback } from 'react';
import { cn } from '@/lib/utils';

// Icon types - using Lucide-style icons interface
interface NavIcon {
  active: React.ReactNode;
  inactive: React.ReactNode;
}

export interface MobileNavItem {
  id: string;
  label: string;
  icon: NavIcon | React.ElementType | string;
  badge?: number | string;
  disabled?: boolean;
}

interface MobileNavProps {
  /** Currently active view ID */
  activeView: string;
  /** Callback when navigation item is tapped */
  onViewChange: (viewId: string) => void;
  /** Navigation items to display */
  items: MobileNavItem[];
  /** Optional additional class names */
  className?: string;
  /** Whether to show the overflow "more" menu */
  showMoreMenu?: boolean;
  /** Items to show in the more menu */
  moreItems?: MobileNavItem[];
}

// Default navigation items for Security Audit Platform
export const defaultMobileNavItems: MobileNavItem[] = [
  { id: 'dashboard', label: 'Dashboard', icon: 'dashboard' },
  { id: 'scans', label: 'Scans', icon: 'scans' },
  { id: 'vulnerabilities', label: 'Vulns', icon: 'vulnerabilities' },
  { id: 'tools', label: 'Tools', icon: 'tools' },
  { id: 'reports', label: 'Reports', icon: 'reports' },
];

// Simple SVG icons for mobile nav (inline to avoid import issues)
const Icons: Record<string, { active: React.ReactNode; inactive: React.ReactNode }> = {
  dashboard: {
    active: (
      <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" className="h-5 w-5">
        <rect width="7" height="9" x="3" y="3" rx="1"/>
        <rect width="7" height="5" x="14" y="3" rx="1"/>
        <rect width="7" height="9" x="14" y="12" rx="1"/>
        <rect width="7" height="5" x="3" y="16" rx="1"/>
      </svg>
    ),
    inactive: (
      <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="h-5 w-5">
        <rect width="7" height="9" x="3" y="3" rx="1"/>
        <rect width="7" height="5" x="14" y="3" rx="1"/>
        <rect width="7" height="9" x="14" y="12" rx="1"/>
        <rect width="7" height="5" x="3" y="16" rx="1"/>
      </svg>
    ),
  },
  scans: {
    active: (
      <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" className="h-5 w-5">
        <path d="M3 7V5a2 2 0 0 1 2-2h2"/>
        <path d="M17 3h2a2 2 0 0 1 2 2v2"/>
        <path d="M21 17v2a2 2 0 0 1-2 2h-2"/>
        <path d="M7 21H5a2 2 0 0 1-2-2v-2"/>
        <path d="M8 12h8"/>
        <path d="M12 8v8"/>
      </svg>
    ),
    inactive: (
      <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="h-5 w-5">
        <path d="M3 7V5a2 2 0 0 1 2-2h2"/>
        <path d="M17 3h2a2 2 0 0 1 2 2v2"/>
        <path d="M21 17v2a2 2 0 0 1-2 2h-2"/>
        <path d="M7 21H5a2 2 0 0 1-2-2v-2"/>
        <path d="M8 12h8"/>
        <path d="M12 8v8"/>
      </svg>
    ),
  },
  vulnerabilities: {
    active: (
      <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" className="h-5 w-5">
        <path d="m12 3-1.912 5.813a2 2 0 0 1-1.275 1.275L3 12l5.813 1.912a2 2 0 0 1 1.275 1.275L12 21l1.912-5.813a2 2 0 0 1 1.275-1.275L21 12l-5.813-1.912a2 2 0 0 1-1.275-1.275L12 3Z"/>
        <path d="M12 8v4"/>
        <path d="M12 16h.01"/>
      </svg>
    ),
    inactive: (
      <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="h-5 w-5">
        <path d="m12 3-1.912 5.813a2 2 0 0 1-1.275 1.275L3 12l5.813 1.912a2 2 0 0 1 1.275 1.275L12 21l1.912-5.813a2 2 0 0 1 1.275-1.275L21 12l-5.813-1.912a2 2 0 0 1-1.275-1.275L12 3Z"/>
      </svg>
    ),
  },
  tools: {
    active: (
      <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" className="h-5 w-5">
        <path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z"/>
      </svg>
    ),
    inactive: (
      <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="h-5 w-5">
        <path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z"/>
      </svg>
    ),
  },
  reports: {
    active: (
      <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" className="h-5 w-5">
        <path d="M14.5 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7.5L14.5 2z"/>
        <polyline points="14,2 14,8 20,8"/>
        <line x1="16" x2="8" y1="13" y2="13"/>
        <line x1="16" x2="8" y1="17" y2="17"/>
        <line x1="10" x2="8" y1="9" y2="9"/>
      </svg>
    ),
    inactive: (
      <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="h-5 w-5">
        <path d="M14.5 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7.5L14.5 2z"/>
        <polyline points="14,2 14,8 20,8"/>
        <line x1="16" x2="8" y1="13" y2="13"/>
        <line x1="16" x2="8" y1="17" y2="17"/>
        <line x1="10" x2="8" y1="9" y2="9"/>
      </svg>
    ),
  },
  more: {
    active: (
      <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" className="h-5 w-5">
        <circle cx="12" cy="12" r="1"/>
        <circle cx="19" cy="12" r="1"/>
        <circle cx="5" cy="12" r="1"/>
      </svg>
    ),
    inactive: (
      <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="h-5 w-5">
        <circle cx="12" cy="12" r="1"/>
        <circle cx="19" cy="12" r="1"/>
        <circle cx="5" cy="12" r="1"/>
      </svg>
    ),
  },
};

function getIcon(iconKey: string | NavIcon | React.ElementType, isActive: boolean): React.ReactNode {
  if (typeof iconKey === 'object' && 'active' in iconKey && 'inactive' in iconKey) {
    return isActive ? iconKey.active : iconKey.inactive;
  }
  
  if (typeof iconKey === 'string' && Icons[iconKey]) {
    return isActive ? Icons[iconKey].active : Icons[iconKey].inactive;
  }
  
  // Fallback for Element type icons
  return Icons.dashboard?.inactive ?? null;
}

/**
 * MobileNav - Bottom Tab Bar Navigation Component
 */
export function MobileNav({
  activeView,
  onViewChange,
  items = defaultMobileNavItems,
  className,
  showMoreMenu = true,
  moreItems = [],
}: MobileNavProps) {
  const [isMoreOpen, setIsMoreOpen] = useState(false);
  const [tappedItem, setTappedItem] = useState<string | null>(null);

  // Determine visible items (max 5, plus optional "more" button)
  const visibleItems = items.slice(0, 5);
  const hasMore = showMoreMenu && (items.length > 5 || moreItems.length > 0);

  const handleTap = useCallback((itemId: string) => {
    if (tappedItem === itemId) return;
    
    setTappedItem(itemId);
    setTimeout(() => setTappedItem(null), 150);
    
    if (!items.find(i => i.id === itemId)?.disabled) {
      onViewChange(itemId);
    }
  }, [onViewChange, items, tappedItem]);

  const handleMoreTap = useCallback(() => {
    setTappedItem('more');
    setTimeout(() => setTappedItem(null), 150);
    setIsMoreOpen(prev => !prev);
  }, []);

  return (
    <>
      {/* Fixed Bottom Navigation Bar */}
      <nav
        className={cn(
          // Base styles
          'fixed bottom-0 left-0 right-0 z-50',
          // Visual styling
          'bg-card/95 backdrop-blur-xl border-t border-border/50',
          // Safe area for notch devices
          'pb-[env(safe-area-inset-bottom)]',
          // Touch optimization
          'touch-manipulation select-none',
          // Animation
          'animate-in slide-in-from-bottom duration-300',
          className
        )}
        role="navigation"
        aria-label="Main navigation"
      >
        {/* Navigation Items Container */}
        <div className="flex items-center justify-around px-2 py-1">
          {visibleItems.map((item) => {
            const isActive = activeView === item.id;
            const isDisabled = item.disabled;

            return (
              <button
                key={item.id}
                onClick={() => handleTap(item.id)}
                disabled={isDisabled}
                aria-label={item.label}
                aria-current={isActive ? 'page' : undefined}
                className={cn(
                  // Flex layout for vertical stacking
                  'flex flex-col items-center justify-center gap-0.5',
                  // Touch target sizing (minimum 44px)
                  'min-w-[56px] min-h-[48px] max-w-[80px]',
                  // Transitions
                  'transition-all duration-200 ease-out',
                  // States
                  isActive && 'text-primary',
                  !isActive && !isDisabled && 'text-muted-foreground hover:text-foreground active:scale-95',
                  isDisabled && 'opacity-40 cursor-not-allowed',
                  // Tap feedback
                  tappedItem === item.id && 'scale-90'
                )}
              >
                {/* Icon */}
                <span className={cn(
                  'relative transition-transform duration-200',
                  isActive && '-translate-y-0.5'
                )}>
                  {getIcon(item.icon, isActive)}
                  
                  {/* Active indicator dot */}
                  {isActive && (
                    <span className="absolute -bottom-1 left-1/2 -translate-x-1/2 w-1 h-1 rounded-full bg-primary" />
                  )}
                </span>

                {/* Label */}
                <span className={cn(
                  'text-[10px] font-medium leading-tight text-center truncate w-full px-0.5',
                  isActive && 'font-semibold',
                  !isActive && 'font-normal'
                )}>
                  {item.label}
                </span>

                {/* Badge */}
                {item.badge !== undefined && item.badge !== 0 && (
                  <span className={cn(
                    'absolute -top-0.5 right-1 min-w-[16px] h-4 px-1 rounded-full',
                    'flex items-center justify-center',
                    'text-[9px] font-bold leading-none',
                    'bg-destructive text-white',
                    'animate-in zoom-in duration-200'
                  )}>
                    {typeof item.badge === 'number' && item.badge > 99 ? '99+' : item.badge}
                  </span>
                )}
              </button>
            );
          })}

          {/* More Button */}
          {hasMore && (
            <button
              onClick={handleMoreTap}
              aria-label="More options"
              aria-expanded={isMoreOpen}
              className={cn(
                'flex flex-col items-center justify-center gap-0.5',
                'min-w-[56px] min-h-[48px] max-w-[80px]',
                'transition-all duration-200 ease-out',
                'text-muted-foreground hover:text-foreground active:scale-95',
                isMoreOpen && 'text-primary',
                tappedItem === 'more' && 'scale-90'
              )}
            >
              <span className={cn(
                'transition-transform duration-200',
                isMoreOpen && 'rotate-90 -translate-y-0.5'
              )}>
                {Icons.more?.inactive}
              </span>
              <span className="text-[10px] font-medium">More</span>
            </button>
          )}
        </div>

        {/* Home Indicator Area (iOS-style) */}
        <div className="flex justify-center pb-2 pt-1">
          <div className="w-32 h-1 rounded-full bg-muted-foreground/20" />
        </div>
      </nav>

      {/* Slide-up More Menu */}
      {isMoreOpen && (
        <>
          {/* Backdrop */}
          <div
            className="fixed inset-0 bg-black/40 z-[60] animate-in fade-in duration-200"
            onClick={() => setIsMoreOpen(false)}
          />

          {/* Menu Panel */}
          <div className="fixed bottom-[73px] left-4 right-4 z-[70] animate-in slide-in-from-bottom-4 duration-300">
            <div className="bg-card border border-border/50 rounded-2xl shadow-2xl overflow-hidden">
              {/* Handle indicator */}
              <div className="flex justify-center pt-3 pb-2">
                <div className="w-10 h-1 rounded-full bg-muted-foreground/30" />
              </div>

              {/* Menu Title */}
              <div className="px-4 pb-2">
                <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                  More Options
                </p>
              </div>

              {/* Overflow Items */}
              <div className="pb-4">
                {(items.slice(5).concat(moreItems)).map((item, index) => {
                  const isActive = activeView === item.id;
                  
                  return (
                    <button
                      key={`${item.id}-${index}`}
                      onClick={() => {
                        handleTap(item.id);
                        setIsMoreOpen(false);
                      }}
                      disabled={item.disabled}
                      className={cn(
                        'w-full flex items-center gap-3 px-4 py-3',
                        'min-h-[48px] transition-colors duration-150',
                        isActive && 'bg-primary/10 text-primary',
                        !isActive && !item.disabled && 'hover:bg-accent/50 text-foreground',
                        item.disabled && 'opacity-40 cursor-not-allowed'
                      )}
                    >
                      <span className={cn(isActive && 'text-primary')}>
                        {getIcon(item.icon, isActive)}
                      </span>
                      <span className="flex-1 text-left text-sm font-medium">{item.label}</span>
                      {isActive && (
                        <span className="w-1.5 h-1.5 rounded-full bg-primary" />
                      )}
                      {item.badge !== undefined && item.badge !== 0 && (
                        <span className="min-w-[20px] h-5 px-1.5 rounded-full bg-destructive text-white text-[10px] font-bold flex items-center justify-center">
                          {typeof item.badge === 'number' && item.badge > 99 ? '99+' : item.badge}
                        </span>
                      )}
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
        </>
      )}

      {/* Spacer to prevent content from hiding behind nav */}
      <div className="h-[72px] flex-shrink-0" aria-hidden="true" />
    </>
  );
}

// Export default
export default MobileNav;

/**
 * Hook to detect if we're on a mobile device
 * Uses CSS media query for accurate detection
 */
export function useIsMobileNav(): boolean {
  const [isMobile, setIsMobile] = React.useState(false);

  React.useEffect(() => {
    const mql = window.matchMedia('(max-width: 767px)');
    setIsMobile(mql.matches);

    const handler = (e: MediaQueryListEvent) => setIsMobile(e.matches);
    mql.addEventListener('change', handler);
    return () => mql.removeEventListener('change', handler);
  }, []);

  return isMobile;
}
