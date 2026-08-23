// Compliance scanner validation schemas
// SECURITI Platform - Input Validation Layer (P3-3)

import { z } from 'zod';
import { urlSchema, domainSchema } from './common';

// Compliance Framework Selection
export const frameworkSchema = z.enum([
  'GDPR',
  'HIPAA',
  'PCI-DSS',
  'SOC2',
  'ISO27001',
  'NIST',
  'CCPA'
]);

// Compliance Scan
export const complianceScanSchema = z.object({
  framework: frameworkSchema,
  scope: z.array(z.string()).optional(),
  target: urlSchema.or(domainSchema).optional(),
  includeEvidence: z.boolean().default(true),
});

// Evidence Collection
export const evidenceSchema = z.object({
  controlId: z.string().min(1).max(50),
  evidence: z.union([
    z.string().max(10000),
    z.array(z.instanceof(File)),
    z.object({
      description: z.string(),
      artifacts: z.array(z.unknown()),
    })
  ]),
  status: z.enum(['pass', 'fail', 'partial', 'not-assessed']),
  notes: z.string().max(5000).optional(),
});
