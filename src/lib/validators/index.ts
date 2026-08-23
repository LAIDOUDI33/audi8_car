// Main validator exports
// SECURITI Platform - Input Validation Layer (P3-3)
// Re-export everything from sub-modules

// Common schemas
export {
  urlSchema,
  domainSchema,
  ipSchema,
  portSchema,
  paginationSchema,
  scanTargetSchema,
  toolExecuteSchema,
  searchSchema,
  idSchema,
  dateRangeSchema,
} from './common';

// Scanner schemas
export {
  xssScanSchema,
  sqliScanSchema,
  csrfScanSchema,
  ssrfScanSchema,
  pathTraversalSchema,
  cmdiScanSchema,
  headerScanSchema,
} from './scanners';

// Threat Intelligence schemas
export {
  iocSearchSchema,
  cveLookupSchema,
  threatFeedSchema,
} from './threat-intel';

// Compliance schemas
export {
  frameworkSchema,
  complianceScanSchema,
  evidenceSchema,
} from './compliance';

// Cloud security schemas
export {
  awsCredentialsSchema,
  gcpCredentialsSchema,
  azureCredentialsSchema,
  cloudScanSchema,
} from './cloud';

// Middleware utilities
export {
  validateBody,
  validateQuery,
  validationErrorResponse,
} from './validation-middleware';
