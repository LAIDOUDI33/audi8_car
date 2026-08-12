import { clsx, type ClassValue } from "clsx"
import { twMerge } from "tailwind-merge"

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs))
}

// ============================================================================
// SHARED SECURITY REPORT UTILITIES
// These functions were previously duplicated across 6+ files
// ============================================================================

/**
 * Calculate risk score from severity counts (0-100 scale)
 * Standardized algorithm used across all report generators
 */
export function calculateRiskScore(severityCounts: {
  critical?: number;
  high?: number;
  medium?: number;
  low?: number;
  info?: number;
}): number {
  const c = severityCounts.critical || 0;
  const h = severityCounts.high || 0;
  const m = severityCounts.medium || 0;
  const l = severityCounts.low || 0;
  const i = severityCounts.info || 0;
  
  return Math.min(100, Math.round(c * 25 + h * 15 + m * 8 + l * 3 + i * 0.5));
}

/**
 * Get risk level label from score
 */
export function getRiskLevel(score: number): 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' {
  if (score >= 70) return 'CRITICAL';
  if (score >= 50) return 'HIGH';
  if (score >= 30) return 'MEDIUM';
  return 'LOW';
}

/**
 * Get risk level color (hex)
 */
export function getRiskColor(score: number): string {
  if (score >= 70) return '#dc2626';   // red
  if (score >= 50) return '#ea580c';   // orange
  if (score >= 30) return '#ca8a04';   // yellow
  return '#16a34a';                   // green
}

/**
 * Escape HTML entities to prevent XSS in generated reports
 */
export function escapeHtml(text: string | null | undefined): string {
  if (!text) return '';
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

/**
 * Format category name from SNAKE_CASE to Title Case
 */
export function formatCategoryName(category: string | null | undefined): string {
  if (!category) return 'Unknown';
  return category
    .split('_')
    .map(word => word.charAt(0) + word.slice(1).toLowerCase())
    .join(' ');
}

/**
 * Get CSS class name for severity badge
 */
export function getSeverityClass(severity: string | null | undefined): string {
  switch (severity?.toUpperCase()) {
    case 'CRITICAL': return 'critical';
    case 'HIGH': return 'high';
    case 'MEDIUM': return 'medium';
    case 'LOW': return 'low';
    default: return 'info';
  }
}

/**
 * Get color for CVSS score display
 */
export function getCvssColor(score: number | null | undefined): string {
  if (!score) return '#64748b'; // gray
  if (score >= 9) return '#dc2626';  // red
  if (score >= 7) return '#ea580c';  // orange
  if (score >= 4) return '#ca8a04';  // yellow
  if (score > 0) return '#2563eb';  // blue
  return '#64748b';
}

/**
 * Format verification status for display
 */
export function formatVerificationStatus(status: string | null | undefined): string {
  switch (status) {
    case 'VERIFIED_TRUE_POSITIVE': return '✅ Verified True Positive';
    case 'VERIFIED_FALSE_POSITIVE': return '❌ False Positive';
    case 'EXPLOITABLE': return '⚠️ Exploitable';
    default: return '🔄 Unverified';
  }
}

/**
 * Truncate text to max length with ellipsis
 */
export function truncate(text: string | null | undefined, maxLength: number): string {
  if (!text) return '';
  return text.length > maxLength ? text.substring(0, maxLength) + '...(truncated)' : text;
}

/**
 * Format bytes to human-readable string
 */
export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1048576).toFixed(1)} MB`;
}

/**
 * Parse JSON references string safely
 */
export function parseReferences(references: string | null): string[] {
  if (!references) return [];
  try {
    const parsed = JSON.parse(references);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return references.split(',').map(r => r.trim()).filter(Boolean);
  }
}

/**
 * Validate and sanitize pagination parameters
 */
export function validatePagination(
  limit?: string | null,
  offset?: string | null
): { limit: number; offset: number } {
  const parsedLimit = parseInt(limit || '50', 10);
  const parsedOffset = parseInt(offset || '0', 10);
  
  return {
    limit: Math.max(1, Math.min(100, isNaN(parsedLimit) ? 50 : parsedLimit)),
    offset: Math.max(0, isNaN(parsedOffset) ? 0 : parsedOffset),
  };
}

/**
 * Sanitize error messages for client response (remove stack traces, internal paths)
 */
export function sanitizeErrorMessage(error: unknown): string {
  if (typeof error === 'string') {
    // Remove common internal paths and stack traces
    return error
      .split('\n')[0] // Take only first line
      .replace(/\/home\/[^\s]+/g, '[path]')
      .replace(/at .*\(.*\)/g, '');
  }
  if (error instanceof Error) {
    return sanitizeErrorMessage(error.message);
  }
  return 'An unexpected error occurred';
}

/**
 * Standard API response helper
 */
export function apiResponse(
  success: boolean,
  data?: unknown,
  error?: string,
  status: number = 200
) {
  return Response.json(
    { success, ...(data !== undefined && { data }), ...(error && { error }) },
    { status }
  );
}
