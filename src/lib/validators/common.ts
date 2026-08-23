// Common/reusable validation schemas
// SECURITI Platform - Input Validation Layer (P3-3)

import { z } from 'zod';

// URL validation (with protocol enforcement)
export const urlSchema = z.string().url().max(2048);

// Domain validation
export const domainSchema = z.string()
  .regex(/^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z]{2,})+$/)
  .max(253);

// IP address validation (IPv4 & IPv6)
export const ipSchema = z.union([
  z.string().ipv4(),
  z.string().ipv6()
]);

// Port validation
export const portSchema = z.number().int().min(1).max(65535);

// Pagination
export const paginationSchema = z.object({
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(100).default(20),
});

// Scan target input
export const scanTargetSchema = z.object({
  target: urlSchema.or(domainSchema).or(ipSchema),
  timeout: z.coerce.number().int().min(1000).max(300000).optional().default(30000),
  followRedirects: z.boolean().default(true),
  headers: z.record(z.string(), z.string()).optional().default({}),
});

// Tool execution
export const toolExecuteSchema = z.object({
  toolName: z.string().min(1).max(100).regex(/^[a-z0-9-]+$/),
  params: z.record(z.unknown()).optional().default({}),
  target: z.string().optional(),
});

// Search/query
export const searchSchema = z.object({
  query: z.string().min(1).max(500),
  filters: z.record(z.string(), z.union([z.string(), z.boolean(), z.number()])).optional(),
  sortBy: z.enum(['createdAt', 'updatedAt', 'name', 'severity']).optional(),
  sortOrder: z.enum(['asc', 'desc']).optional().default('desc'),
}).merge(paginationSchema);

// ID parameter
export const idSchema = z.string().uuid().or(z.string().regex(/^[a-zA-Z0-9_-]+$/));

// Date range
export const dateRangeSchema = z.object({
  startDate: z.coerce.date().optional(),
  endDate: z.coerce.date().optional(),
});
