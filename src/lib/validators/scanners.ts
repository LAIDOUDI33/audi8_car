// Scanner-specific validation schemas
// SECURITI Platform - Input Validation Layer (P3-3)

import { z } from 'zod';
import { scanTargetSchema, urlSchema, domainSchema } from './common';

// XSS Scanner
export const xssScanSchema = scanTargetSchema.extend({
  payloads: z.array(z.string().max(1000)).optional(),
  browser: z.enum(['chrome', 'firefox', 'webkit']).optional(),
});

// SQLi Scanner
export const sqliScanSchema = scanTargetSchema.extend({
  technique: z.enum(['error-based', 'blind-boolean', 'blind-time', 'union-based', 'stacked']).optional(),
  dbms: z.enum(['mysql', 'postgresql', 'mssql', 'oracle', 'sqlite', 'all']).optional().default('all'),
  level: z.enum(['low', 'medium', 'high', 'critical']).optional().default('medium'),
});

// CSRF Scanner
export const csrfScanSchema = scanTargetSchema.extend({
  formsOnly: z.boolean().default(true),
  checkTokens: z.boolean().default(true),
});

// SSRF Scanner
export const ssrfScanSchema = scanTargetSchema.extend({
  payloads: z.array(z.string()).optional(),
  checkCloudMetadata: z.boolean().default(true),
  internalIPs: z.array(z.string().ip()).optional(),
});

// Path Traversal Scanner
export const pathTraversalSchema = scanTargetSchema.extend({
  paths: z.array(z.string().max(500)).optional(),
  depth: z.coerce.number().int().min(1).max(20).default(10),
});

// Command Injection Scanner
export const cmdiScanSchema = scanTargetSchema.extend({
  os: z.enum(['linux', 'windows', 'both']).optional().default('both'),
  techniques: z.array(z.string()).optional(),
});

// Header Security Scanner
export const headerScanSchema = z.object({
  target: urlSchema.or(domainSchema),
  checkCSP: z.boolean().default(true),
  checkHSTS: z.boolean().default(true),
  checkXFrameOptions: z.boolean().default(true),
  checkCors: z.boolean().default(true),
});
