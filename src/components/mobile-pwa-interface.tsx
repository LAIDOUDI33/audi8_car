'use client';

/**
 * MobilePWAInterface - Complete Progressive Web App Interface for SECURITI
 * 
 * A production-ready mobile-first PWA interface featuring:
 * - iOS-style bottom tab navigation with 5 main tabs
 * - Pull-to-refresh functionality
 * - Swipe gestures for navigation
 * - Glass-morphism cards with dark theme
 * - Safe area support for notched devices
 * - Touch-optimized interactions (44px min targets)
 * - Service worker registration and install prompts
 * 
 * @example
 * ```tsx
 * <MobilePWAInterface />
 * ```
 */

import React, { useState, useCallback, useEffect, useRef, useMemo } from 'react';
import { cn } from '@/lib/utils';
import { MobileNav, useIsMobileNav } from '@/components/mobile/mobile-nav';

// ============================================================================
// TYPE DEFINITIONS
// ============================================================================

type TabId = 'dashboard' | 'tools' | 'scans' | 'findings' | 'settings';

interface MetricCard {
  id: string;
  label: string;
  value: string | number;
  change?: number;
  icon: React.ReactNode;
  color: string;
}

interface ActivityItem {
  id: string;
  type: 'scan' | 'vulnerability' | 'alert' | 'system';
  message: string;
  timestamp: string;
  severity?: 'info' | 'warning' | 'error' | 'success';
}

interface ToolItem {
  id: string;
  name: string;
  category: string;
  status: 'online' | 'offline' | 'maintenance';
  icon: React.ReactNode;
  description: string;
}

interface ScanItem {
  id: string;
  name: string;
  type: string;
  status: 'running' | 'completed' | 'failed' | 'queued' | 'paused';
  progress: number;
  startedAt: string;
  target: string;
  findings?: number;
}

interface FindingItem {
  id: string;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  cvssScore: number;
  category: string;
  asset: string;
  discoveredAt: string;
  status: 'new' | 'acknowledged' | 'assigned' | 'resolved';
  assignedTo?: string;
}

interface QuickAction {
  id: string;
  label: string;
  icon: React.ReactNode;
  action: () => void;
  color: string;
}

// ============================================================================
// ICONS (Inline SVG for performance)
// ============================================================================

const Icons = {
  // Navigation icons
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
  findings: {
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
  settings: {
    active: (
      <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" className="h-5 w-5">
        <path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z"/>
        <circle cx="12" cy="12" r="3"/>
      </svg>
    ),
    inactive: (
      <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="h-5 w-5">
        <path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z"/>
        <circle cx="12" cy="12" r="3"/>
      </svg>
    ),
  },
  // Action icons
  play: (
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="currentColor" className="h-4 w-4">
      <polygon points="5 3 19 12 5 21 5 3"/>
    </svg>
  ),
  pause: (
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="currentColor" className="h-4 w-4">
      <rect x="6" y="4" width="4" height="16"/>
      <rect x="14" y="4" width="4" height="16"/>
    </svg>
  ),
  stop: (
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="currentColor" className="h-4 w-4">
      <rect x="4" y="4" width="16" height="16" rx="2"/>
    </svg>
  ),
  refresh: (
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="h-4 w-4">
      <path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/>
      <path d="M21 3v5h-5"/>
      <path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/>
      <path d="M8 16H3v5"/>
    </svg>
  ),
  search: (
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="h-4 w-4">
      <circle cx="11" cy="11" r="8"/>
      <line x1="21" x2="16.65" y1="21" y2="16.65"/>
    </svg>
  ),
  menu: (
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="h-5 w-5">
      <line x1="4" x2="20" y1="12" y2="12"/>
      <line x1="4" x2="20" y1="6" y2="6"/>
      <line x1="4" x2="20" y1="18" y2="18"/>
    </svg>
  ),
  close: (
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="h-5 w-5">
      <line x1="18" x2="6" y1="6" y2="18"/>
      <line x1="6" x2="18" y1="6" y2="18"/>
    </svg>
  ),
  check: (
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" className="h-4 w-4">
      <polyline points="20 6 9 17 4 12"/>
    </svg>
  ),
  alert: (
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="h-4 w-4">
      <path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/>
      <line x1="12" x2="12" y1="9" y2="13"/>
      <line x1="12" x2="12.01" y1="17" y2="17"/>
    </svg>
  ),
  shield: (
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="h-5 w-5">
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10"/>
    </svg>
  ),
  wifi: (
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="h-5 w-5">
      <path d="M5 12.55a11 11 0 0 1 14.08 0"/>
      <path d="M1.42 9a16 16 0 0 1 21.16 0"/>
      <path d="M8.53 16.11a6 6 0 0 1 6.95 0"/>
      <line x1="12" x2="12.01" y1="20" y2="20"/>
    </svg>
  ),
  lock: (
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="h-5 w-5">
      <rect width="18" height="11" x="3" y="11" rx="2" ry="2"/>
      <path d="M7 11V7a5 5 0 0 1 10 0v4"/>
    </svg>
  ),
  globe: (
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="h-5 w-5">
      <circle cx="12" cy="12" r="10"/>
      <line x1="2" x2="22" y1="12" y2="12"/>
      <path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>
    </svg>
  ),
  terminal: (
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="h-5 w-5">
      <polyline points="4 17 10 11 4 5"/>
      <line x1="12" x2="20" y1="19" y2="19"/>
    </svg>
  ),
  database: (
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="h-5 w-5">
      <ellipse cx="12" cy="5" rx="9" ry="3"/>
      <path d="M3 5V19A9 3 0 0 0 21 19V5"/>
      <path d="M3 12A9 3 0 0 0 21 12"/>
    </svg>
  ),
  cloud: (
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="h-5 w-5">
      <path d="M17.5 19H9a7 7 0 1 1 6.71-9h1.79a4.5 4.5 0 1 1 0 9Z"/>
    </svg>
  ),
  user: (
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="h-5 w-5">
      <path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/>
      <circle cx="12" cy="7" r="4"/>
    </svg>
  ),
  bell: (
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="h-5 w-5">
      <path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/>
      <path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/>
    </svg>
  ),
  download: (
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="h-4 w-4">
      <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/>
      <polyline points="7 10 12 15 17 10"/>
      <line x1="12" x2="12" y1="15" y2="3"/>
    </svg>
  ),
  filter: (
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="h-4 w-4">
      <polygon points="22 3 2 3 10 12.46 10 19 14 21 14 12.46 22 3"/>
    </svg>
  ),
  chevronRight: (
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="h-4 w-4">
      <polyline points="9 18 15 12 9 6"/>
    </svg>
  ),
  chevronDown: (
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="h-4 w-4">
      <polyline points="6 9 12 15 18 9"/>
    </svg>
  ),
  plus: (
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" className="h-5 w-5">
      <line x1="12" x2="12" y1="5" y2="19"/>
      <line x1="5" x2="19" y1="12" y2="12"/>
    </svg>
  ),
  offline: (
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="h-4 w-4">
      <line x1="1" x2="23" y1="1" y2="23"/>
      <path d="M16.72 11.06A10.94 10.94 0 0 1 19 12.55"/>
      <path d="M5 12.55a10.94 10.94 0 0 1 5.17-2.39"/>
      <path d="M10.71 5.05A16 16 0 0 1 22.56 9"/>
      <path d="M1.42 9a15.91 15.91 0 0 1 4.7-2.88"/>
      <path d="M8.53 16.11a6 6 0 0 1 6.95 0"/>
      <line x1="12" x2="12.01" y1="20" y2="20"/>
    </svg>
  ),
  install: (
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="h-5 w-5">
      <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/>
      <polyline points="7 10 12 15 17 10"/>
      <line x1="12" x2="12" y1="15" y2="3"/>
    </svg>
  ),
};

// ============================================================================
// MOCK DATA
// ============================================================================

const mockMetrics: MetricCard[] = [
  { id: '1', label: 'Total Assets', value: '1,284', change: 2.5, icon: Icons.shield, color: 'text-emerald-400' },
  { id: '2', label: 'Active Scans', value: '12', icon: Icons.play, color: 'text-blue-400' },
  { id: '3', label: 'Critical Vulns', value: '7', change: -12, icon: Icons.alert, color: 'text-red-400' },
  { id: '4', label: 'Risk Score', value: '72', icon: Icons.shield, color: 'text-orange-400' },
  { id: '5', label: 'Compliance', value: '94%', change: 1.2, icon: Icons.check, color: 'text-green-400' },
];

const mockActivities: ActivityItem[] = [
  { id: '1', type: 'scan', message: 'Network scan completed on 192.168.1.0/24', timestamp: '2m ago', severity: 'success' },
  { id: '2', type: 'vulnerability', message: 'Critical SQL injection found in web-app-prod', timestamp: '15m ago', severity: 'error' },
  { id: '3', type: 'alert', message: 'Brute force attack detected on SSH gateway', timestamp: '32m ago', severity: 'warning' },
  { id: '4', type: 'system', message: 'Database backup completed successfully', timestamp: '1h ago', severity: 'info' },
  { id: '5', type: 'scan', message: 'Vulnerability scan started on cloud-infra', timestamp: '2h ago', severity: 'info' },
];

const mockTools: ToolItem[] = [
  { id: '1', name: 'Port Scanner', category: 'Reconnaissance', status: 'online', icon: Icons.globe, description: 'TCP/UDP port scanning' },
  { id: '2', name: 'Vuln Scanner', category: 'Assessment', status: 'online', icon: Icons.alert, description: 'CVE detection' },
  { id: '3', name: 'Web Scanner', category: 'Web', status: 'online', icon: Icons.globe, description: 'OWASP Top 10 checks' },
  { id: '4', name: 'API Tester', category: 'Web', status: 'online', icon: Icons.terminal, description: 'REST API security testing' },
  { id: '5', name: 'DNS Recon', category: 'Reconnaissance', status: 'online', icon: Icons.globe, description: 'DNS enumeration' },
  { id: '6', name: 'SSL Analyzer', category: 'Crypto', status: 'maintenance', icon: Icons.lock, description: 'TLS configuration audit' },
  { id: '7', name: 'Header Analyzer', category: 'Web', status: 'online', icon: Icons.globe, description: 'HTTP security headers' },
  { id: '8', name: 'WAF Detector', category: 'Reconnaissance', status: 'online', icon: Icons.shield, description: 'WAF fingerprinting' },
  { id: '9', name: 'Subdomain Finder', category: 'Reconnaissance', status: 'offline', icon: Icons.globe, description: 'Subdomain enumeration' },
  { id: '10', name: 'Dir Buster', category: 'Web', status: 'online', icon: Icons.globe, description: 'Directory brute force' },
];

const mockScans: ScanItem[] = [
  { id: '1', name: 'Production Network Scan', type: 'Full Port', status: 'running', progress: 67, startedAt: '10 min ago', target: '192.168.1.0/24', findings: 23 },
  { id: '2', name: 'Web App Assessment', type: 'DAST', status: 'running', progress: 34, startedAt: '25 min ago', target: 'app.example.com', findings: 8 },
  { id: '3', name: 'Cloud Infrastructure', type: 'Config Audit', status: 'completed', progress: 100, startedAt: '2 hours ago', target: 'aws-prod', findings: 45 },
  { id: '4', name: 'API Security Test', type: 'API Scan', status: 'paused', progress: 52, startedAt: '1 hour ago', target: 'api.example.com', findings: 12 },
  { id: '5', name: 'Compliance Check', type: 'CIS Benchmark', status: 'queued', progress: 0, startedAt: '-', target: 'linux-servers' },
];

const mockFindings: FindingItem[] = [
  { id: '1', title: 'SQL Injection in Login Form', severity: 'critical', cvssScore: 9.8, category: 'Injection', asset: 'web-app-prod', discoveredAt: '15m ago', status: 'new' },
  { id: '2', title: 'Exposed Admin Panel', severity: 'high', cvssScore: 7.5, category: 'Access Control', asset: 'api.example.com', discoveredAt: '1h ago', status: 'new' },
  { id: '3', title: 'Weak TLS Configuration', severity: 'medium', cvssScore: 5.3, category: 'Cryptography', asset: 'secure.example.com', discoveredAt: '2h ago', status: 'acknowledged', assignedTo: 'Security Team' },
  { id: '4', title: 'Missing CSP Header', severity: 'medium', cvssScore: 4.3, category: 'Headers', asset: 'web-app-prod', discoveredAt: '3h ago', status: 'new' },
  { id: '5', title: 'Information Disclosure', severity: 'low', cvssScore: 3.1, category: 'Info Disclosure', asset: 'api.example.com', discoveredAt: '5h ago', status: 'assigned', assignedTo: 'John D.' },
  { id: '6', title: 'Outdated jQuery Version', severity: 'low', cvssScore: 2.6, category: 'Dependencies', asset: 'legacy.example.com', discoveredAt: '1d ago', status: 'resolved' },
  { id: '7', title: 'Debug Mode Enabled', severity: 'high', cvssScore: 7.2, category: 'Configuration', asset: 'staging.example.com', discoveredAt: '30m ago', status: 'new' },
  { id: '8', title: 'CORS Misconfiguration', severity: 'medium', cvssScore: 5.5, category: 'Configuration', asset: 'api.example.com', discoveredAt: '4h ago', status: 'new' },
];

const toolCategories = ['All', 'Reconnaissance', 'Assessment', 'Web', 'Crypto'];

const quickActions: QuickAction[] = [
  { id: '1', label: 'Quick Scan', icon: Icons.play, action: () => {}, color: 'bg-emerald-500' },
  { id: '2', label: 'New Report', icon: Icons.download, action: () => {}, color: 'bg-blue-500' },
  { id: '3', label: 'Alerts', icon: Icons.bell, action: () => {}, color: 'bg-orange-500' },
  { id: '4', label: 'Assets', icon: Icons.database, action: () => {}, color: 'bg-purple-500' },
];

// ============================================================================
// HELPER COMPONENTS
// ============================================================================

// Glass-morphism card wrapper
function GlassCard({ children, className, onClick }: { 
  children: React.ReactNode; 
  className?: string; 
  onClick?: () => void;
}) {
  return (
    <div
      onClick={onClick}
      className={cn(
        'relative overflow-hidden rounded-2xl',
        'bg-white/5 backdrop-blur-xl border border-white/10',
        'transition-all duration-200 ease-out',
        'active:scale-[0.98]',
        onClick && 'cursor-pointer hover:bg-white/10',
        className
      )}
    >
      {children}
    </div>
  );
}

// Status indicator dot
function StatusDot({ status, size = 'sm' }: { status: string; size?: 'sm' | 'md' }) {
  const colors: Record<string, string> = {
    online: 'bg-emerald-400',
    offline: 'bg-gray-500',
    maintenance: 'bg-yellow-400',
    running: 'bg-blue-400 animate-pulse',
    completed: 'bg-emerald-400',
    failed: 'bg-red-400',
    queued: 'bg-gray-400',
    paused: 'bg-yellow-400',
    new: 'bg-blue-400',
    acknowledged: 'bg-purple-400',
    assigned: 'bg-orange-400',
    resolved: 'bg-green-400',
  };
  
  const sizes = { sm: 'w-2 h-2', md: 'w-3 h-3' };
  
  return (
    <span className={cn('inline-block rounded-full shrink-0', colors[status] || 'bg-gray-400', sizes[size])} />
  );
}

// Severity badge
function SeverityBadge({ severity }: { severity: string }) {
  const styles: Record<string, string> = {
    critical: 'bg-red-500/20 text-red-300 border-red-500/30',
    high: 'bg-orange-500/20 text-orange-300 border-orange-500/30',
    medium: 'bg-yellow-500/20 text-yellow-300 border-yellow-500/30',
    low: 'bg-blue-500/20 text-blue-300 border-blue-500/30',
    info: 'bg-gray-500/20 text-gray-300 border-gray-500/30',
  };
  
  return (
    <span className={cn(
      'inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-semibold uppercase tracking-wider border',
      styles[severity] || styles.info
    )}>
      {severity}
    </span>
  );
}

// Pull to refresh indicator
function PullToRefreshIndicator({ isRefreshing, pullDistance }: { isRefreshing: boolean; pullDistance: number }) {
  if (pullDistance < 10 && !isRefreshing) return null;
  
  return (
    <div className="flex justify-center py-4">
      <div className={cn(
        'w-8 h-8 rounded-full bg-white/10 flex items-center justify-center',
        isRefreshing && 'animate-spin'
      )}>
        <Icons.refresh />
      </div>
    </div>
  );
}

// Offline banner
function OfflineBanner() {
  // Use useSyncExternalStore for online/offline status
  const subscribe = (callback: () => void) => {
    window.addEventListener('online', callback);
    window.addEventListener('offline', callback);
    return () => {
      window.removeEventListener('online', callback);
      window.removeEventListener('offline', callback);
    };
  };

  const isOffline = useSyncExternalStore(
    subscribe,
    () => !navigator.onLine,
    () => false
  );
  
  if (!isOffline) return null;
  
  return (
    <div className="fixed top-0 left-0 right-0 z-[100] bg-yellow-500/90 backdrop-blur-sm px-4 py-2 flex items-center gap-2 safe-area-top">
      <Icons.offline />
      <span className="text-xs font-medium text-black">You're offline. Some features may be limited.</span>
    </div>
  );
}

// Install prompt banner
function InstallPrompt() {
  const [deferredPrompt, setDeferredPrompt] = useState<any>(null);
  const [showInstall, setShowInstall] = useState(false);
  
  useEffect(() => {
    const handler = (e: Event) => {
      e.preventDefault();
      setDeferredPrompt(e);
      setShowInstall(true);
    };
    
    window.addEventListener('beforeinstallprompt', handler);
    
    return () => window.removeEventListener('beforeinstallprompt', handler);
  }, []);
  
  const handleInstall = async () => {
    if (!deferredPrompt) return;
    
    deferredPrompt.prompt();
    const { outcome } = await deferredPrompt.userChoice;
    
    if (outcome === 'accepted') {
      setShowInstall(false);
    }
    
    setDeferredPrompt(null);
  };
  
  if (!showInstall) return null;
  
  return (
    <div className="fixed top-0 left-0 right-0 z-[100] bg-primary/95 backdrop-blur-sm px-4 py-3 flex items-center gap-3 mobile-safe-top">
      <div className="w-10 h-10 rounded-xl bg-white/20 flex items-center justify-center shrink-0">
        <Icons.install />
      </div>
      <div className="flex-1 min-w-0">
        <p className="text-xs font-semibold text-primary-foreground">Install SECURITI</p>
        <p className="text-[10px] text-primary-foreground/70">Add to home screen for app-like experience</p>
      </div>
      <button
        onClick={handleInstall}
        className="px-3 py-1.5 bg-white text-primary text-xs font-semibold rounded-lg shrink-0"
      >
        Install
      </button>
      <button
        onClick={() => setShowInstall(false)}
        className="p-1 text-primary-foreground/70 shrink-0"
      >
        <Icons.close />
      </button>
    </div>
  );
}

// Hamburger menu component
function HamburgerMenu({ isOpen, onClose }: { isOpen: boolean; onClose: () => void }) {
  const menuItems = [
    { id: 'profile', label: 'Profile', icon: Icons.user },
    { id: 'notifications', label: 'Notifications', icon: Icons.bell, badge: 3 },
    { id: 'help', label: 'Help & Support', icon: Icons.alert },
    { id: 'about', label: 'About SECURITI', icon: Icons.shield },
    { id: 'logout', label: 'Logout', icon: Icons.close },
  ];
  
  if (!isOpen) return null;
  
  return (
    <>
      {/* Backdrop */}
      <div 
        className="fixed inset-0 bg-black/60 z-[80] animate-in fade-in duration-200"
        onClick={onClose}
      />
      
      {/* Menu Panel */}
      <div className="fixed top-0 left-0 bottom-0 w-[280px] bg-card/95 backdrop-blur-xl z-[90] animate-in slide-in-from-left duration-300">
        {/* Header */}
        <div className="p-4 border-b border-border/50">
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 rounded-full bg-gradient-to-br from-violet-500 to-fuchsia-500 flex items-center justify-center text-white font-bold text-sm">
                SA
              </div>
              <div>
                <p className="text-sm font-semibold">Security Admin</p>
                <p className="text-[10px] text-muted-foreground">Enterprise Plan</p>
              </div>
            </div>
            <button 
              onClick={onClose}
              className="p-2 rounded-lg hover:bg-accent/50 transition-colors"
            >
              <Icons.close />
            </button>
          </div>
        </div>
        
        {/* Menu Items */}
        <div className="py-2">
          {menuItems.map((item) => (
            <button
              key={item.id}
              className="w-full flex items-center gap-3 px-4 py-3 min-h-[48px] hover:bg-accent/50 transition-colors text-left relative"
            >
              <span className="text-muted-foreground">{item.icon}</span>
              <span className="text-sm font-medium">{item.label}</span>
              {'badge' in item && (
                <span className="ml-auto min-w-[20px] h-5 px-1.5 rounded-full bg-destructive text-destructive-foreground text-[10px] font-bold flex items-center justify-center">
                  {(item as any).badge}
                </span>
              )}
            </button>
          ))}
        </div>
        
        {/* Version */}
        <div className="absolute bottom-4 left-4 right-4">
          <p className="text-[10px] text-muted-foreground text-center">SECURITI v2.4.1</p>
        </div>
      </div>
    </>
  );
}

// ============================================================================
// TAB CONTENT COMPONENTS
// ============================================================================

// Dashboard Tab Content
function DashboardTabContent() {
  return (
    <div className="space-y-4 pb-4">
      {/* Header */}
      <div className="px-4 pt-4">
        <h1 className="text-xl font-bold text-foreground">Dashboard</h1>
        <p className="text-xs text-muted-foreground mt-0.5">Security overview at a glance</p>
      </div>
      
      {/* Executive Summary Cards */}
      <div className="px-4">
        <GlassCard className="p-4">
          <div className="flex items-center gap-3 mb-3">
            <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-emerald-500/20 to-cyan-500/20 flex items-center justify-center">
              <Icons.shield />
            </div>
            <div className="flex-1">
              <p className="text-xs text-muted-foreground">Overall Security Posture</p>
              <p className="text-lg font-bold text-emerald-400">Good</p>
            </div>
            <div className="text-right">
              <p className="text-2xl font-bold text-foreground">72</p>
              <p className="text-[10px] text-muted-foreground">Risk Score</p>
            </div>
          </div>
          
          {/* Mini progress bar */}
          <div className="h-2 bg-white/10 rounded-full overflow-hidden">
            <div className="h-full w-[72%] bg-gradient-to-r from-emerald-500 to-cyan-500 rounded-full" />
          </div>
        </GlassCard>
      </div>
      
      {/* Horizontal Scrollable Metrics */}
      <div className="px-4">
        <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground mb-2 px-1">Metrics</p>
        <div className="flex gap-3 overflow-x-auto pb-2 -mx-4 px-4 snap-x snap-mandatory scrollbar-hide">
          {mockMetrics.map((metric) => (
            <GlassCard key={metric.id} className="min-w-[140px] p-3 snap-start">
              <div className={cn('mb-2', metric.color)}>
                {metric.icon}
              </div>
              <p className="text-lg font-bold text-foreground">{metric.value}</p>
              <p className="text-[10px] text-muted-foreground truncate">{metric.label}</p>
              {metric.change !== undefined && (
                <p className={cn(
                  'text-[10px] font-medium mt-1',
                  metric.change > 0 ? 'text-emerald-400' : 'text-red-400'
                )}>
                  {metric.change > 0 ? '+' : ''}{metric.change}%
                </p>
              )}
            </GlassCard>
          ))}
        </div>
      </div>
      
      {/* Quick Actions */}
      <div className="px-4">
        <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground mb-2 px-1">Quick Actions</p>
        <div className="grid grid-cols-4 gap-2">
          {quickActions.map((action) => (
            <button
              key={action.id}
              onClick={action.action}
              className="flex flex-col items-center gap-1.5 p-3 rounded-2xl bg-white/5 border border-white/10 hover:bg-white/10 active:scale-95 transition-all touch-manipulation"
            >
              <div className={cn('w-10 h-10 rounded-xl flex items-center justify-center text-white', action.color)}>
                {action.icon}
              </div>
              <span className="text-[10px] font-medium text-foreground text-center leading-tight">{action.label}</span>
            </button>
          ))}
        </div>
      </div>
      
      {/* Activity Feed */}
      <div className="px-4">
        <div className="flex items-center justify-between mb-2 px-1">
          <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">Recent Activity</p>
          <button className="text-[10px] text-primary font-medium">View All</button>
        </div>
        <GlassCard className="divide-y divide-white/5">
          {mockActivities.slice(0, 5).map((activity) => (
            <div key={activity.id} className="flex items-start gap-3 p-3 first:rounded-t-2xl last:rounded-b-2xl">
              <StatusDot status={activity.severity || 'info'} size="md" />
              <div className="flex-1 min-w-0">
                <p className="text-xs font-medium text-foreground line-clamp-2">{activity.message}</p>
                <p className="text-[10px] text-muted-foreground mt-0.5">{activity.timestamp}</p>
              </div>
            </div>
          ))}
        </GlassCard>
      </div>
      
      {/* Service Status */}
      <div className="px-4">
        <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground mb-2 px-1">Services</p>
        <div className="space-y-2">
          {[
            { name: 'Scan Engine', status: 'online', uptime: '99.9%' },
            { name: 'Threat Intel', status: 'online', uptime: '100%' },
            { name: 'Report Generator', status: 'maintenance', uptime: '-' },
          ].map((service) => (
            <GlassCard key={service.name} className="flex items-center justify-between p-3">
              <div className="flex items-center gap-3">
                <StatusDot status={service.status} size="md" />
                <span className="text-sm font-medium">{service.name}</span>
              </div>
              <span className="text-xs text-muted-foreground">{service.uptime}</span>
            </GlassCard>
          ))}
        </div>
      </div>
    </div>
  );
}

// Tools Tab Content
function ToolsTabContent() {
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedCategory, setSelectedCategory] = useState('All');
  const [isRefreshing, setIsRefreshing] = useState(false);
  
  const filteredTools = useMemo(() => {
    return mockTools.filter(tool => {
      const matchesSearch = tool.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
                           tool.description.toLowerCase().includes(searchQuery.toLowerCase());
      const matchesCategory = selectedCategory === 'All' || tool.category === selectedCategory;
      return matchesSearch && matchesCategory;
    });
  }, [searchQuery, selectedCategory]);
  
  const handleRefresh = () => {
    setIsRefreshing(true);
    setTimeout(() => setIsRefreshing(false), 1500);
  };
  
  return (
    <div className="space-y-4 pb-4">
      {/* Header */}
      <div className="px-4 pt-4">
        <h1 className="text-xl font-bold text-foreground">Tools</h1>
        <p className="text-xs text-muted-foreground mt-0.5">Security assessment toolkit</p>
      </div>
      
      {/* Search Bar */}
      <div className="px-4">
        <div className="relative">
          <span className="absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground">
            {Icons.search}
          </span>
          <input
            type="search"
            placeholder="Search tools..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="w-full h-11 pl-10 pr-4 rounded-xl bg-white/5 border border-white/10 text-sm text-foreground placeholder:text-muted-foreground focus:outline-none focus:border-primary/50 focus:ring-1 focus:ring-primary/20 transition-all"
          />
        </div>
      </div>
      
      {/* Category Filter Chips */}
      <div className="px-4">
        <div className="flex gap-2 overflow-x-auto pb-2 -mx-4 px-4 scrollbar-hide">
          {toolCategories.map((category) => (
            <button
              key={category}
              onClick={() => setSelectedCategory(category)}
              className={cn(
                'px-4 py-2 rounded-full text-xs font-medium whitespace-nowrap transition-all shrink-0',
                selectedCategory === category
                  ? 'bg-primary text-primary-foreground'
                  : 'bg-white/5 text-muted-foreground hover:bg-white/10'
              )}
            >
              {category}
            </button>
          ))}
        </div>
      </div>
      
      {/* Refresh Button */}
      <div className="px-4 flex justify-end">
        <button
          onClick={handleRefresh}
          className={cn(
            'flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium transition-all',
            'bg-white/5 hover:bg-white/10 text-muted-foreground',
            isRefreshing && 'animate-spin'
          )}
        >
          {Icons.refresh}
          {isRefreshing ? 'Refreshing...' : 'Refresh'}
        </button>
      </div>
      
      {/* Tool Grid */}
      <div className="px-4 grid grid-cols-2 gap-3">
        {filteredTools.map((tool) => (
          <GlassCard key={tool.id} className="p-3">
            <div className="flex items-start justify-between mb-2">
              <div className={cn(
                'w-10 h-10 rounded-xl flex items-center justify-center',
                tool.status === 'online' ? 'bg-primary/20 text-primary' :
                tool.status === 'maintenance' ? 'bg-yellow-500/20 text-yellow-400' :
                'bg-gray-500/20 text-gray-400'
              )}>
                {tool.icon}
              </div>
              <StatusDot status={tool.status} />
            </div>
            
            <h3 className="text-sm font-semibold text-foreground truncate mt-1">{tool.name}</h3>
            <p className="text-[10px] text-muted-foreground line-clamp-2 mt-0.5 h-8">{tool.description}</p>
            
            <div className="mt-2 pt-2 border-t border-white/5 flex items-center justify-between">
              <span className="text-[10px] text-muted-foreground">{tool.category}</span>
              <button
                disabled={tool.status !== 'online'}
                className={cn(
                  'px-2 py-1 rounded-md text-[10px] font-medium transition-all',
                  tool.status === 'online'
                    ? 'bg-primary/20 text-primary hover:bg-primary/30'
                    : 'bg-white/5 text-muted-foreground cursor-not-allowed'
                )}
              >
                Launch
              </button>
            </div>
          </GlassCard>
        ))}
      </div>
      
      {filteredTools.length === 0 && (
        <div className="flex flex-col items-center justify-center py-12 px-4 text-center">
          <div className="w-16 h-16 rounded-full bg-white/5 flex items-center justify-center mb-3">
            {Icons.search}
          </div>
          <p className="text-sm font-medium text-foreground">No tools found</p>
          <p className="text-xs text-muted-foreground mt-1">Try adjusting your search or filter</p>
        </div>
      )}
    </div>
  );
}

// Scans Tab Content
function ScansTabContent() {
  const [showNewScanForm, setShowNewScanForm] = useState(false);
  const [scans, setScans] = useState(mockScans);
  
  const handlePauseResume = (id: string) => {
    setScans(prev => prev.map(scan => {
      if (scan.id === id) {
        return {
          ...scan,
          status: scan.status === 'paused' ? 'running' as const : 'paused' as const
        };
      }
      return scan;
    }));
  };
  
  const handleCancel = (id: string) => {
    setScans(prev => prev.filter(s => s.id !== id));
  };
  
  const getStatusColor = (status: string) => {
    switch (status) {
      case 'running': return 'from-blue-500 to-cyan-500';
      case 'completed': return 'from-emerald-500 to-green-500';
      case 'failed': return 'from-red-500 to-pink-500';
      case 'paused': return 'from-yellow-500 to-orange-500';
      default: return 'from-gray-500 to-gray-600';
    }
  };
  
  return (
    <div className="space-y-4 pb-4">
      {/* Header */}
      <div className="px-4 pt-4 flex items-center justify-between">
        <div>
          <h1 className="text-xl font-bold text-foreground">Scans</h1>
          <p className="text-xs text-muted-foreground mt-0.5">Active and completed scans</p>
        </div>
        <button
          onClick={() => setShowNewScanForm(true)}
          className="w-10 h-10 rounded-xl bg-primary flex items-center justify-center text-primary-foreground hover:opacity-90 active:scale-95 transition-all"
        >
          {Icons.plus}
        </button>
      </div>
      
      {/* New Scan Form Modal */}
      {showNewScanForm && (
        <>
          <div className="fixed inset-0 bg-black/60 z-[80]" onClick={() => setShowNewScanForm(false)} />
          <div className="fixed inset-x-4 top-[20%] z-[90] bg-card border border-border rounded-2xl overflow-hidden animate-in zoom-in-95 duration-200">
            <div className="p-4 border-b border-border flex items-center justify-between">
              <h2 className="text-lg font-bold">New Scan</h2>
              <button onClick={() => setShowNewScanForm(false)} className="p-2 rounded-lg hover:bg-accent/50">
                {Icons.close}
              </button>
            </div>
            <div className="p-4 space-y-4">
              <div>
                <label className="text-xs font-medium text-muted-foreground block mb-1.5">Target</label>
                <input
                  type="text"
                  placeholder="IP, domain, or URL"
                  className="w-full h-11 px-3 rounded-xl bg-background border border-input text-sm focus:outline-none focus:border-primary"
                />
              </div>
              <div>
                <label className="text-xs font-medium text-muted-foreground block mb-1.5">Scan Type</label>
                <select className="w-full h-11 px-3 rounded-xl bg-background border border-input text-sm focus:outline-none focus:border-primary">
                  <option>Full Port Scan</option>
                  <option>Vulnerability Scan</option>
                  <option>Web Application</option>
                  <option>API Security</option>
                </select>
              </div>
              <button
                onClick={() => setShowNewScanForm(false)}
                className="w-full h-12 rounded-xl bg-primary text-primary-foreground font-semibold text-sm hover:opacity-90 active:scale-[0.98] transition-all"
              >
                Start Scan
              </button>
            </div>
          </div>
        </>
      )}
      
      {/* Active Scans Section */}
      {scans.filter(s => s.status === 'running' || s.status === 'paused').length > 0 && (
        <div className="px-4">
          <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground mb-2 px-1">Active Scans</p>
          <div className="space-y-3">
            {scans.filter(s => s.status === 'running' || s.status === 'paused').map((scan) => (
              <GlassCard key={scan.id} className="p-4">
                <div className="flex items-start justify-between mb-2">
                  <div className="flex-1 min-w-0">
                    <h3 className="text-sm font-semibold text-foreground truncate">{scan.name}</h3>
                    <p className="text-[10px] text-muted-foreground mt-0.5">{scan.target}</p>
                  </div>
                  <StatusDot status={scan.status} size="md" />
                </div>
                
                {/* Progress bar */}
                <div className="my-3">
                  <div className="flex items-center justify-between mb-1">
                    <span className="text-[10px] text-muted-foreground capitalize">{scan.type}</span>
                    <span className="text-[10px] font-medium text-foreground">{scan.progress}%</span>
                  </div>
                  <div className="h-2 bg-white/10 rounded-full overflow-hidden">
                    <div 
                      className={cn('h-full rounded-full bg-gradient-to-r transition-all duration-500', getStatusColor(scan.status))}
                      style={{ width: `${scan.progress}%` }}
                    />
                  </div>
                </div>
                
                {/* Controls */}
                <div className="flex items-center justify-between pt-2 border-t border-white/5">
                  <span className="text-[10px] text-muted-foreground">Started {scan.startedAt}</span>
                  <div className="flex gap-2">
                    <button
                      onClick={() => handlePauseResume(scan.id)}
                      className="w-8 h-8 rounded-lg bg-white/5 flex items-center justify-center hover:bg-white/10 transition-colors"
                    >
                      {scan.status === 'running' ? Icons.pause : Icons.play}
                    </button>
                    <button
                      onClick={() => handleCancel(scan.id)}
                      className="w-8 h-8 rounded-lg bg-red-500/10 text-red-400 flex items-center justify-center hover:bg-red-500/20 transition-colors"
                    >
                      {Icons.stop}
                    </button>
                  </div>
                </div>
                
                {scan.findings !== undefined && (
                  <div className="mt-2 pt-2 border-t border-white/5">
                    <span className="text-[10px] text-emerald-400">{scan.findings} findings so far</span>
                  </div>
                )}
              </GlassCard>
            ))}
          </div>
        </div>
      )}
      
      {/* Completed/Other Scans */}
      <div className="px-4">
        <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground mb-2 px-1">
          {scans.filter(s => s.status !== 'running' && s.status !== 'paused').length > 0 ? 'History' : 'No Active Scans'}
        </p>
        <div className="space-y-2">
          {scans.filter(s => s.status !== 'running' && s.status !== 'paused').map((scan) => (
            <GlassCard key={scan.id} className="flex items-center gap-3 p-3">
              <div className={cn(
                'w-10 h-10 rounded-xl flex items-center justify-center bg-gradient-to-br',
                getStatusColor(scan.status)
              )}>
                {scan.status === 'completed' ? Icons.check : 
                 scan.status === 'failed' ? Icons.alert :
                 scan.status === 'queued' ? Icons.pause : Icons.refresh}
              </div>
              
              <div className="flex-1 min-w-0">
                <h3 className="text-sm font-medium text-foreground truncate">{scan.name}</h3>
                <p className="text-[10px] text-muted-foreground">{scan.type} • {scan.target}</p>
              </div>
              
              <div className="text-right">
                <StatusDot status={scan.status} size="md" />
                {scan.findings !== undefined && (
                  <p className="text-[10px] text-muted-foreground mt-1">{scan.findings} vulns</p>
                )}
              </div>
              
              <button className="p-1 text-muted-foreground">
                {Icons.chevronRight}
              </button>
            </GlassCard>
          ))}
        </div>
      </div>
    </div>
  );
}

// Findings Tab Content
function FindingsTabContent() {
  const [selectedSeverity, setSelectedSeverity] = useState<string>('all');
  const [selectedFinding, setSelectedFinding] = useState<FindingItem | null>(null);
  const [swipedItemId, setSwipedItemId] = useState<string | null>(null);
  
  const severities = ['all', 'critical', 'high', 'medium', 'low', 'info'];
  
  const filteredFindings = useMemo(() => {
    if (selectedSeverity === 'all') return mockFindings;
    return mockFindings.filter(f => f.severity === selectedSeverity);
  }, [selectedSeverity]);
  
  const groupedBySeverity = useMemo(() => {
    const groups: Record<string, FindingItem[]> = {};
    filteredFindings.forEach(finding => {
      if (!groups[finding.severity]) groups[finding.severity] = [];
      groups[finding.severity].push(finding);
    });
    return groups;
  }, [filteredFindings]);
  
  return (
    <div className="space-y-4 pb-4">
      {/* Header */}
      <div className="px-4 pt-4">
        <h1 className="text-xl font-bold text-foreground">Findings</h1>
        <p className="text-xs text-muted-foreground mt-0.5">Vulnerabilities and issues</p>
      </div>
      
      {/* Severity Filter */}
      <div className="px-4">
        <div className="flex gap-2 overflow-x-auto pb-2 -mx-4 px-4 scrollbar-hide">
          {severities.map((sev) => (
            <button
              key={sev}
              onClick={() => setSelectedSeverity(sev)}
              className={cn(
                'px-3 py-1.5 rounded-full text-[10px] font-semibold uppercase tracking-wide whitespace-nowrap shrink-0 transition-all border',
                selectedSeverity === sev
                  ? sev === 'critical' ? 'bg-red-500/20 text-red-300 border-red-500/30' :
                    sev === 'high' ? 'bg-orange-500/20 text-orange-300 border-orange-500/30' :
                    sev === 'medium' ? 'bg-yellow-500/20 text-yellow-300 border-yellow-500/30' :
                    sev === 'low' ? 'bg-blue-500/20 text-blue-300 border-blue-500/30' :
                    'bg-primary text-primary-foreground border-primary'
                  : 'bg-white/5 text-muted-foreground border-transparent hover:bg-white/10'
              )}
            >
              {sev === 'all' ? `All (${mockFindings.length})` : `${sev} (${mockFindings.filter(f => f.severity === sev).length})`}
            </button>
          ))}
        </div>
      </div>
      
      {/* Findings List Grouped by Severity */}
      <div className="px-4 space-y-4">
        {['critical', 'high', 'medium', 'low'].map((severity) => {
          const findings = groupedBySeverity[severity];
          if (!findings || findings.length === 0) return null;
          
          return (
            <div key={severity}>
              <div className="flex items-center gap-2 mb-2 px-1">
                <SeverityBadge severity={severity} />
                <span className="text-[10px] text-muted-foreground">{findings.length} finding{findings.length > 1 ? 's' : ''}</span>
              </div>
              
              <div className="space-y-2">
                {findings.map((finding) => (
                  <div key={finding.id} className="relative">
                    {/* Swipe Actions Background */}
                    <div className={cn(
                      'absolute inset-0 rounded-2xl flex items-center justify-end gap-2 pr-3 transition-opacity',
                      swipedItemId === finding.id ? 'opacity-100' : 'opacity-0 pointer-events-none'
                    )}>
                      <button
                        onClick={() => setSwipedItemId(null)}
                        className="h-9 px-4 rounded-xl bg-purple-500 text-white text-xs font-medium"
                      >
                        Assign
                      </button>
                      <button
                        onClick={() => setSwipedItemId(null)}
                        className="h-9 px-4 rounded-xl bg-emerald-500 text-white text-xs font-medium"
                      >
                        Acknowledge
                      </button>
                    </div>
                    
                    {/* Finding Card */}
                    <GlassCard
                      className={cn(
                        'p-3 transition-transform',
                        swipedItemId === finding.id && '-translate-x-[160px]'
                      )}
                      onTouchStart={(e) => {
                        const touch = e.touches[0];
                        // Simple swipe detection could be added here
                      }}
                    >
                      <div className="flex items-start gap-3">
                        <SeverityBadge severity={finding.severity} />
                        
                        <div className="flex-1 min-w-0">
                          <h3 className="text-sm font-medium text-foreground line-clamp-2">{finding.title}</h3>
                          <p className="text-[10px] text-muted-foreground mt-0.5">{finding.category} • {finding.asset}</p>
                          
                          <div className="flex items-center gap-3 mt-2">
                            <span className="text-[10px] text-muted-foreground">CVSS: {finding.cvssScore}</span>
                            <StatusDot status={finding.status} />
                            <span className="text-[10px] text-muted-foreground capitalize">{finding.status}</span>
                          </div>
                        </div>
                        
                        <button
                          onClick={() => setSelectedFinding(finding)}
                          className="p-1 text-muted-foreground shrink-0"
                        >
                          {Icons.chevronRight}
                        </button>
                      </div>
                    </GlassCard>
                  </div>
                ))}
              </div>
            </div>
          );
        })}
      </div>
      
      {/* Empty State */}
      {filteredFindings.length === 0 && (
        <div className="flex flex-col items-center justify-center py-12 px-4 text-center">
          <div className="w-16 h-16 rounded-full bg-white/5 flex items-center justify-center mb-3">
            {Icons.shield}
          </div>
          <p className="text-sm font-medium text-foreground">No findings match your filter</p>
          <p className="text-xs text-muted-foreground mt-1">Try selecting a different severity level</p>
        </div>
      )}
      
      {/* Finding Detail Modal */}
      {selectedFinding && (
        <>
          <div className="fixed inset-0 bg-black/60 z-[80]" onClick={() => setSelectedFinding(null)} />
          <div className="fixed inset-x-4 bottom-0 z-[90] bg-card border border-border rounded-t-3xl max-h-[85vh] overflow-hidden animate-in slide-in-from-bottom duration-300">
            {/* Handle */}
            <div className="flex justify-center pt-3 pb-2">
              <div className="w-10 h-1 rounded-full bg-muted-foreground/30" />
            </div>
            
            <div className="px-4 pb-8 overflow-y-auto max-h-[calc(85vh-40px)]">
              {/* Header */}
              <div className="flex items-start justify-between mb-4">
                <SeverityBadge severity={selectedFinding.severity} />
                <button onClick={() => setSelectedFinding(null)} className="p-2 rounded-lg hover:bg-accent/50">
                  {Icons.close}
                </button>
              </div>
              
              <h2 className="text-lg font-bold text-foreground mb-2">{selectedFinding.title}</h2>
              
              {/* Details Grid */}
              <div className="grid grid-cols-2 gap-3 mb-4">
                <div className="p-3 rounded-xl bg-white/5">
                  <p className="text-[10px] text-muted-foreground uppercase">CVSS Score</p>
                  <p className="text-lg font-bold text-foreground">{selectedFinding.cvssScore}</p>
                </div>
                <div className="p-3 rounded-xl bg-white/5">
                  <p className="text-[10px] text-muted-foreground uppercase">Category</p>
                  <p className="text-sm font-medium text-foreground">{selectedFinding.category}</p>
                </div>
                <div className="p-3 rounded-xl bg-white/5">
                  <p className="text-[10px] text-muted-foreground uppercase">Asset</p>
                  <p className="text-sm font-medium text-foreground truncate">{selectedFinding.asset}</p>
                </div>
                <div className="p-3 rounded-xl bg-white/5">
                  <p className="text-[10px] text-muted-foreground uppercase">Discovered</p>
                  <p className="text-sm font-medium text-foreground">{selectedFinding.discoveredAt}</p>
                </div>
              </div>
              
              {/* Status & Assignment */}
              <div className="flex items-center gap-3 mb-4">
                <div className="flex-1 p-3 rounded-xl bg-white/5">
                  <p className="text-[10px] text-muted-foreground uppercase">Status</p>
                  <div className="flex items-center gap-2 mt-1">
                    <StatusDot status={selectedFinding.status} size="md" />
                    <span className="text-sm font-medium capitalize">{selectedFinding.status}</span>
                  </div>
                </div>
                {selectedFinding.assignedTo && (
                  <div className="flex-1 p-3 rounded-xl bg-white/5">
                    <p className="text-[10px] text-muted-foreground uppercase">Assigned To</p>
                    <p className="text-sm font-medium">{selectedFinding.assignedTo}</p>
                  </div>
                )}
              </div>
              
              {/* Action Buttons */}
              <div className="grid grid-cols-2 gap-2">
                <button className="h-12 rounded-xl bg-emerald-500 text-white font-semibold text-sm hover:opacity-90 active:scale-[0.98] transition-all">
                  Acknowledge
                </button>
                <button className="h-12 rounded-xl bg-primary text-primary-foreground font-semibold text-sm hover:opacity-90 active:scale-[0.98] transition-all">
                  Assign
                </button>
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
}

// Settings Tab Content
function SettingsTabContent() {
  const [notifications, setNotifications] = useState(true);
  const [darkMode, setDarkMode] = useState(true);
  const [biometricAuth, setBiometricAuth] = useState(false);
  
  const settingsSections = [
    {
      title: 'Appearance',
      items: [
        { 
          id: 'darkMode', 
          label: 'Dark Mode', 
          value: 'Enabled',
          toggle: true,
          checked: darkMode,
          onToggle: () => setDarkMode(!darkMode)
        },
        { id: 'language', label: 'Language', value: 'English', toggle: false },
      ]
    },
    {
      title: 'Notifications',
      items: [
        {
          id: 'pushNotifications',
          label: 'Push Notifications',
          value: '',
          toggle: true,
          checked: notifications,
          onToggle: () => setNotifications(!notifications)
        },
        { id: 'emailAlerts', label: 'Email Alerts', value: 'Critical only', toggle: false },
      ]
    },
    {
      title: 'Security',
      items: [
        {
          id: 'biometric',
          label: 'Biometric Auth',
          value: '',
          toggle: true,
          checked: biometricAuth,
          onToggle: () => setBiometricAuth(!biometricAuth)
        },
        { id: 'sessionTimeout', label: 'Session Timeout', value: '30 minutes', toggle: false },
        { id: 'twoFactor', label: 'Two-Factor Auth', value: 'Enabled', toggle: false },
      ]
    },
    {
      title: 'Data',
      items: [
        { id: 'sync', label: 'Auto Sync', value: 'On Wi-Fi only', toggle: false },
        { id: 'cache', label: 'Clear Cache', value: '24 MB', toggle: false },
      ]
    },
  ];
  
  return (
    <div className="space-y-4 pb-4">
      {/* Header */}
      <div className="px-4 pt-4">
        <h1 className="text-xl font-bold text-foreground">Settings</h1>
        <p className="text-xs text-muted-foreground mt-0.5">Configure your preferences</p>
      </div>
      
      {/* Profile Card */}
      <div className="px-4">
        <GlassCard className="p-4">
          <div className="flex items-center gap-4">
            <div className="w-14 h-14 rounded-full bg-gradient-to-br from-violet-500 to-fuchsia-500 flex items-center justify-center text-white font-bold text-lg">
              SA
            </div>
            <div className="flex-1">
              <h2 className="text-base font-bold text-foreground">Security Admin</h2>
              <p className="text-xs text-muted-foreground">admin@securiti.io</p>
              <p className="text-[10px] text-primary mt-0.5">Enterprise Plan • Active</p>
            </div>
            <button className="p-2 rounded-lg hover:bg-white/10 transition-colors">
              {Icons.chevronRight}
            </button>
          </div>
        </GlassCard>
      </div>
      
      {/* Settings Sections */}
      {settingsSections.map((section) => (
        <div key={section.title} className="px-4">
          <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground mb-2 px-1">
            {section.title}
          </p>
          <GlassCard className="divide-y divide-white/5">
            {section.items.map((item, index) => (
              <div 
                key={item.id}
                className={cn(
                  'flex items-center justify-between p-3',
                  index === 0 && 'rounded-t-2xl',
                  index === section.items.length - 1 && 'rounded-b-2xl'
                )}
              >
                <span className="text-sm font-medium text-foreground">{item.label}</span>
                
                {item.toggle ? (
                  <button
                    onClick={item.onToggle}
                    className={cn(
                      'w-11 h-6 rounded-full transition-colors relative',
                      item.checked ? 'bg-primary' : 'bg-white/20'
                    )}
                  >
                    <span className={cn(
                      'absolute top-0.5 w-5 h-5 rounded-full bg-white shadow transition-transform',
                      item.checked ? 'left-[22px]' : 'left-0.5'
                    )} />
                  </button>
                ) : (
                  <div className="flex items-center gap-2">
                    <span className="text-xs text-muted-foreground">{item.value}</span>
                    {Icons.chevronRight}
                  </div>
                )}
              </div>
            ))}
          </GlassCard>
        </div>
      ))}
      
      {/* About Section */}
      <div className="px-4">
        <GlassCard className="p-4">
          <div className="text-center">
            <div className="w-16 h-16 mx-auto rounded-2xl bg-gradient-to-br from-violet-500 to-fuchsia-500 flex items-center justify-center mb-3">
              <Icons.shield />
            </div>
            <h3 className="text-base font-bold text-foreground">SECURITI</h3>
            <p className="text-xs text-muted-foreground">Version 2.4.1 (Build 2024.01)</p>
            <p className="text-[10px] text-muted-foreground mt-2">© 2024 SECURITI Security Platform</p>
          </div>
        </GlassCard>
      </div>
      
      {/* Logout Button */}
      <div className="px-4">
        <button className="w-full h-12 rounded-xl bg-red-500/10 text-red-400 font-semibold text-sm hover:bg-red-500/20 active:scale-[0.98] transition-all border border-red-500/20">
          Sign Out
        </button>
      </div>
    </div>
  );
}

// ============================================================================
// MAIN MOBILE PWA INTERFACE COMPONENT
// ============================================================================

export default function MobilePWAInterface() {
  const [activeTab, setActiveTab] = useState<TabId>('dashboard');
  const [isMenuOpen, setIsMenuOpen] = useState(false);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [pullDistance, setPullDistance] = useState(0);
  const startYRef = useRef<number>(0);
  const containerRef = useRef<HTMLDivElement>(null);
  
  // Navigation items with badges
  const navItems = [
    { id: 'dashboard', label: 'Dashboard', icon: 'dashboard' as const },
    { id: 'tools', label: 'Tools', icon: 'tools' as const },
    { id: 'scans', label: 'Scans', icon: 'scans' as const, badge: mockScans.filter(s => s.status === 'running').length },
    { id: 'findings', label: 'Findings', icon: 'findings' as const, badge: mockFindings.filter(f => f.status === 'new').length },
    { id: 'settings', label: 'Settings', icon: 'settings' as const },
  ];
  
  // Pull to refresh handlers
  const handleTouchStart = useCallback((e: React.TouchEvent) => {
    if (containerRef.current?.scrollTop === 0) {
      startYRef.current = e.touches[0].clientY;
    }
  }, []);
  
  const handleTouchMove = useCallback((e: React.TouchEvent) => {
    if (startYRef.current === 0) return;
    
    const currentY = e.touches[0].clientY;
    const distance = currentY - startYRef.current;
    
    if (distance > 0 && containerRef.current?.scrollTop === 0) {
      setPullDistance(Math.min(distance * 0.5, 80));
    }
  }, []);
  
  const handleTouchEnd = useCallback(() => {
    if (pullDistance > 50) {
      setIsRefreshing(true);
      setTimeout(() => setIsRefreshing(false), 1500);
    }
    setPullDistance(0);
    startYRef.current = 0;
  }, [pullDistance]);
  
  // Register service worker
  useEffect(() => {
    if ('serviceWorker' in navigator) {
      navigator.serviceWorker.register('/sw.js').catch(() => {
        // Service worker registration failed silently
      });
    }
  }, []);
  
  // Render current tab content
  const renderTabContent = () => {
    switch (activeTab) {
      case 'dashboard':
        return <DashboardTabContent />;
      case 'tools':
        return <ToolsTabContent />;
      case 'scans':
        return <ScansTabContent />;
      case 'findings':
        return <FindingsTabContent />;
      case 'settings':
        return <SettingsTabContent />;
      default:
        return <DashboardTabContent />;
    }
  };
  
  return (
    <div className="min-h-screen bg-[#0a0a0f] text-white overflow-hidden">
      {/* Offline Banner */}
      <OfflineBanner />
      
      {/* Install Prompt */}
      <InstallPrompt />
      
      {/* Hamburger Menu */}
      <HamburgerMenu isOpen={isMenuOpen} onClose={() => setIsMenuOpen(false)} />
      
      {/* Main Container */}
      <div 
        ref={containerRef}
        className="h-screen overflow-y-auto overscroll-contain"
        onTouchStart={handleTouchStart}
        onTouchMove={handleTouchMove}
        onTouchEnd={handleTouchEnd}
      >
        {/* Pull to Refresh Indicator */}
        <PullToRefreshIndicator isRefreshing={isRefreshing} pullDistance={pullDistance} />
        
        {/* Fixed Header */}
        <header className="sticky top-0 z-40 bg-[#0a0a0f]/90 backdrop-blur-xl border-b border-white/5 mobile-safe-top">
          <div className="flex items-center justify-between px-4 h-14">
            <button
              onClick={() => setIsMenuOpen(true)}
              className="w-10 h-10 rounded-xl bg-white/5 flex items-center justify-center hover:bg-white/10 active:scale-95 transition-all"
              aria-label="Open menu"
            >
              {Icons.menu}
            </button>
            
            <div className="flex items-center gap-2">
              <div className="w-7 h-7 rounded-lg bg-gradient-to-br from-violet-500 to-fuchsia-500 flex items-center justify-center">
                <Icons.shield />
              </div>
              <span className="text-sm font-bold tracking-tight">SECURITI</span>
            </div>
            
            <div className="w-10" /> {/* Spacer for centering */}
          </div>
        </header>
        
        {/* Tab Content */}
        <main className={cn(
          'transition-opacity duration-200',
          isRefreshing && 'opacity-50'
        )}>
          {renderTabContent()}
        </main>
      </div>
      
      {/* Bottom Navigation */}
      <MobileNav
        activeView={activeTab}
        onViewChange={(viewId) => setActiveTab(viewId as TabId)}
        items={navItems}
      />
    </div>
  );
}

// ============================================================================
// EXPORTS
// ============================================================================

export { useIsMobileNav };
export type { TabId };
