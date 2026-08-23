// Cloud security validation schemas
// SECURITI Platform - Input Validation Layer (P3-3)

import { z } from 'zod';

// AWS Credentials (for scanning, NEVER stored)
export const awsCredentialsSchema = z.object({
  accessKeyId: z.string().min(16).max(128),
  secretAccessKey: z.string().min(32).max(128),
  region: z.string().regex(/^[a-z]{2}-[a-z]+-\d+$/).optional().default('us-east-1'),
  sessionToken: z.string().optional(),
}).transform((data) => ({
  ...data,
  // Mark that we received but don't log
  _hasCredentials: true,
}));

// GCP Credentials
export const gcpCredentialsSchema = z.object({
  projectId: z.string().min(1).max(100),
  credentials: z.object({
    client_email: z.string().email(),
    private_key: z.string().min(100),
  }),
});

// Azure Credentials
export const azureCredentialsSchema = z.object({
  tenantId: z.string().uuid(),
  clientId: z.string().uuid(),
  clientSecret: z.string().min(32).max(128),
  subscriptionId: z.string().regex(/^[a-f0-9-]{36}$/),
});

// Cloud Scan Request
export const cloudScanSchema = z.object({
  provider: z.enum(['aws', 'gcp', 'azure']),
  // Don't require credentials here - they come from headers
  services: z.array(z.string()).optional(),
  regions: z.array(z.string()).optional(),
  severity: z.enum(['low', 'medium', 'high', 'critical']).optional(),
});
