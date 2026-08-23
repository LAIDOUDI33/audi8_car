// Threat Intelligence validation schemas
// SECURITI Platform - Input Validation Layer (P3-3)

import { z } from 'zod';
import { paginationSchema, dateRangeSchema } from './common';

// IOC Search
export const iocSearchSchema = z.object({
  type: z.enum(['ip', 'domain', 'url', 'hash', 'email', 'cve']),
  value: z.string().min(1).max(500),
  includeRelated: z.boolean().default(false),
});

// CVE Lookup
export const cveLookupSchema = z.object({
  cveId: z.string().regex(/^CVE-\d{4}-\d{4,}$/),
  includeCvss: z.boolean().default(true),
  includeReferences: z.boolean().default(true),
});

// Threat Feed Query
export const threatFeedSchema = z.object({
  feedType: z.enum(['ioc', 'cve', 'threat-actor', 'campaign', 'malware']),
  severity: z.enum(['low', 'medium', 'high', 'critical']).optional(),
  dateRange: dateRangeSchema.optional(),
  tags: z.array(z.string()).optional(),
}).merge(paginationSchema);
